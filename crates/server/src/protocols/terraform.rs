// SPDX-License-Identifier: AGPL-3.0-only

//! Terraform's registry in the server: its protocol is pkgpod-terraform's
//! ([`pkgpod_terraform::protocol`]); here is what the server lends it, the
//! App as its [`Host`].

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::{Kind, RepoInfo};
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, labelled_base};

pub use pkgpod_terraform::protocol::{Host, discovery, read, signed_ok};

impl Host for crate::App {
    fn url_secret(&self) -> Option<Vec<u8>> {
        self.keys.url_secret().ok()
    }

    fn signer(&self) -> &dyn pkgpod_engine::Signer {
        self.keys.as_ref()
    }
}

/// What service discovery on `host` names to `caller`: the first of the
/// host's registries ([`crate::routes::Table::terraform_registries`])
/// the caller may read, its path, and whether every caller is told the
/// same (it is the first, and public). None when it may read none: the
/// path is then answered as if there were none, telling nothing of a
/// registry it may not read.
pub(crate) async fn discovered(
    app: &Arc<App>,
    caller: &crate::auth::Caller,
    table: &crate::routes::Table,
    host: &str,
) -> Option<(String, bool)> {
    let registries = table.terraform_registries(host);
    if registries.is_empty() {
        return None;
    }
    let (app, caller) = (app.clone(), caller.clone());
    tokio::task::spawn_blocking(move || {
        registries
            .into_iter()
            .enumerate()
            .find_map(|(i, (repo, prefix))| {
                let served = app.served(&repo).ok()?;
                let vis = crate::serving::visibility(&app, &served.repo);
                app.auth.role(&caller, &repo, vis)?;
                Some((prefix, i == 0 && vis.is_public()))
            })
    })
    .await
    .ok()
    .flatten()
}

/// The registry's reads on a Terraform repository's address; its
/// uploads are the tree's, as other formats'.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, method: &Method, _: &[String]) -> bool {
        matches!(*method, Method::GET | Method::HEAD)
    }

    fn route(&self, _: &Method, _: &[String], _: Kind) -> Route {
        pkgpod_terraform::protocol::ROUTE
    }

    /// A module archive through a signed URL needs no token.
    fn signed(&self, app: &App, repo: &RepoInfo, rel: &[String], query: &str) -> bool {
        signed_ok(app, &repo.name, &rel.join("/"), query)
    }

    fn serve(&self, app: Arc<App>, at: At, req: Request) -> BoxFuture<'static, Response> {
        Box::pin(Serving::answer(app, at, req))
    }
}

impl Serving {
    async fn answer(app: Arc<App>, at: At, req: Request) -> Response {
        let base_url = labelled_base(&at, &req);
        let At {
            served,
            rel,
            version,
            ..
        } = at;
        if rel.is_empty() {
            return client_note(
                StatusCode::OK,
                format!(
                    "{}: a Terraform/OpenTofu registry.\n\n  source = \"<host>/<namespace>/<type>\"\n\nIts providers and modules are listed in pkgpod's console.\n",
                    served.repo.name
                ),
            );
        }
        let req = req.map(pkgpod_proto::body::boxed);
        return crate::protocols::terraform::read(app, &served.repo, version, &rel, &base_url, req)
            .await
            .map(axum::body::Body::new);
    }
}
