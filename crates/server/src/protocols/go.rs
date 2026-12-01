// SPDX-License-Identifier: AGPL-3.0-only

//! Go's module proxy is pkgpod-go's ([`pkgpod_go::protocol`]): list,
//! .info, .mod, .zip and @latest, from the version the server found.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, labelled_base};

pub use pkgpod_go::protocol::read;

/// The module proxy's reads on a Go repository's address; its
/// uploads are the tree's, as other formats'.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, method: &Method, _: &[String]) -> bool {
        matches!(*method, Method::GET | Method::HEAD)
    }

    fn route(&self, _: &Method, rel: &[String], _: Kind) -> Route {
        pkgpod_go::protocol::route(rel)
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
                    "{}: a Go module proxy.\n\n  GOPROXY={base_url},https://proxy.golang.org,direct\n  GONOSUMDB=<your module prefix>\n\nIts modules are listed in pkgpod's console.\n",
                    served.repo.name
                ),
            );
        }
        let req = req.map(pkgpod_proto::body::boxed);
        return crate::protocols::go::read(app, &served.repo, version, &rel, req)
            .await
            .map(axum::body::Body::new);
    }
}
