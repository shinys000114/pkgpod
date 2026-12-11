// SPDX-License-Identifier: AGPL-3.0-only

//! The server as the registry's [`Host`]: its proxy engine, how blobs
//! are served, downloads counted.

use std::sync::Arc;

use futures_util::future::BoxFuture;
use http::StatusCode;
use pkgpod_base::Digest;
use pkgpod_engine::RepoInfo;
use pkgpod_engine::cache::CacheRow;
use pkgpod_proto::body::{self, Request, Response};
use pkgpod_proto::fetch;
use pkgpod_proto::rules::Failure;

use super::{Host, Names, State};
use crate::App;
use crate::serving::proxy;

impl Names for crate::routes::Table {
    fn registry(&self, host: &str, name: &[String]) -> Option<(String, String)> {
        crate::routes::Table::registry(self, host, name)
    }
}

impl Host for App {
    fn upstream_failed(&self, repo: &str, kind: Failure, why: &str) {
        proxy::log_failed(repo, kind, why);
    }

    fn answer_cut(&self, repo: &str, why: &str, left: bool) {
        proxy::answer_cut(repo, why, left);
    }

    fn upstream(
        &self,
        repo: i64,
    ) -> Result<(i64, Arc<dyn fetch::Upstream>, Vec<fetch::Fallback>), fetch::Fault> {
        let up = self.oci_upstreams.of(self, repo)?;
        // Whether it is offline, read here, off the request's thread,
        // for the lookup that follows.
        proxy::read_offline(self, repo);
        Ok(up)
    }

    fn cached(&self, repo: i64, path: &str) -> Result<Option<CacheRow>, pkgpod_proto::Failed> {
        crate::fetch::live_row(&self.engine, repo, path)
    }

    fn lookup(&self, want: fetch::Want) -> BoxFuture<'_, fetch::Answer> {
        // A blob is sent on as it comes, and a manifest by digest read
        // whole into memory: neither is read from the store after.
        let (name, offline) = self.upstreams.offline(want.key.repo);
        Box::pin(async move {
            let ends = crate::fetch::Ends::Checked;
            proxy::ask(self, name.as_deref(), want, ends, offline).await
        })
    }

    fn serve_blob(
        &self,
        file: std::path::PathBuf,
        sha: Digest,
        req: Request,
    ) -> BoxFuture<'static, Response> {
        Box::pin(async move {
            let req = req.map(axum::body::Body::new);
            crate::serving::serve_blob(&file, &sha, "blob", None, false, req)
                .await
                .map(body::boxed)
        })
    }

    fn downloaded(&self, status: StatusCode, repo: &RepoInfo, name: &str, version: &str) {
        self.stats.named_status(
            crate::serving::stats::Counts::Whole,
            status,
            repo,
            name,
            version,
        );
    }

    fn state(&self) -> &State {
        &self.oci
    }

    fn repo(&self, name: &str) -> Option<RepoInfo> {
        App::served(self, name).ok().map(|s| s.repo)
    }

    fn saw_image(&self, repo: &RepoInfo, image: &str) {
        crate::serving::cooldown::saw_name(self, repo, image);
    }
}
