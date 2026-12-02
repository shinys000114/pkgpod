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

use super::{Fetch, Fetched, Host, Names, State};
use crate::App;
use crate::serving::proxy;

impl Names for crate::routes::Table {
    fn registry(&self, host: &str, name: &[String]) -> Option<(String, String)> {
        crate::routes::Table::registry(self, host, name)
    }
}

impl Host for App {
    fn keep(&self, r: &RepoInfo, row: &CacheRow, began: Option<i64>) -> Result<bool, String> {
        proxy::keep(self, r, row, began).map_err(|e| e.to_string())
    }

    fn is_quiet(&self, repo: &str, path: &str) -> bool {
        proxy::is_quiet(repo, path)
    }

    fn quiet_secs(&self) -> i64 {
        proxy::QUIET_SECS
    }

    fn upstream_failed(&self, repo: &str, kind: Failure, why: &str) {
        proxy::log_failed(repo, kind, why);
    }

    fn waited(
        &self,
        repo: &str,
        path: &str,
        fetch: Fetch,
        got: fn(&Option<Fetched>) -> bool,
    ) -> BoxFuture<'static, Option<Option<Fetched>>> {
        let (repo, path) = (repo.to_string(), path.to_string());
        Box::pin(async move {
            proxy::waited(&repo, &path, fetch, move |g| async move { got(&g) }).await
        })
    }

    fn upstream(
        &self,
        repo: i64,
    ) -> Result<(i64, Arc<dyn fetch::Upstream>, Vec<fetch::Fallback>), fetch::Fault> {
        self.oci_upstreams.of(self, repo)
    }

    fn cached(&self, repo: i64, path: &str) -> Result<Option<CacheRow>, pkgpod_proto::Failed> {
        crate::fetch::live_row(&self.engine, repo, path)
    }

    fn lookup(&self, want: fetch::Want) -> BoxFuture<'_, fetch::Answer> {
        Box::pin(self.fetch.lookup(want))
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
}
