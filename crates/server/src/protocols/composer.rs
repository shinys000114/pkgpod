// SPDX-License-Identifier: AGPL-3.0-only

//! Composer's repository is pkgpod-composer's
//! ([`pkgpod_composer::protocol`]): packages.json, p2 and the zips, from
//! the version the server found.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, labelled_base};

pub use pkgpod_composer::protocol::read;

/// The repository's reads on a Composer repository's address; its
/// uploads are the tree's, as other formats'.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, method: &Method, _: &[String]) -> bool {
        matches!(*method, Method::GET | Method::HEAD)
    }

    fn route(&self, _: &Method, _: &[String], _: Kind) -> Route {
        pkgpod_composer::protocol::ROUTE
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
                    "{}: a Composer repository.\n\n  composer config repositories.{} composer {base_url}\n\nIts packages are listed in pkgpod's console.\n",
                    served.repo.name, served.repo.name
                ),
            );
        }
        let req = req.map(pkgpod_proto::body::boxed);
        return crate::protocols::composer::read(app, &served.repo, version, &rel, &base_url, req)
            .await
            .map(axum::body::Body::new);
    }
}
