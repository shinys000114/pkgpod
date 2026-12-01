// SPDX-License-Identifier: AGPL-3.0-only

//! pub's hosted repository API is pkgpod-pub's ([`pkgpod_pub::protocol`]):
//! package documents, archives and publishing as dart pub does it, from
//! the version the server found.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, is_note, labelled_base, note_route};

pub use pkgpod_pub::protocol::{Ask, handle};

/// The hosted repository API on a pub repository's address: every
/// request there is its.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, _: &Method, _: &[String]) -> bool {
        true
    }

    fn route(&self, method: &Method, rel: &[String], _: Kind) -> Route {
        if is_note(method, rel) {
            return note_route();
        }
        pkgpod_pub::protocol::route(method, rel)
    }

    fn serve(&self, app: Arc<App>, at: At, req: Request) -> BoxFuture<'static, Response> {
        Box::pin(Serving::answer(app, at, req))
    }
}

impl Serving {
    async fn answer(app: Arc<App>, at: At, req: Request) -> Response {
        let (base_url, labelled) = (labelled_base(&at, &req), at.label.is_some());
        let At {
            served,
            role,
            caller,
            rel,
            version,
            ..
        } = at;
        if is_note(req.method(), &rel) {
            return client_note(
                StatusCode::OK,
                format!(
                    "{}: a pub repository.\n\n  dart pub token add {base_url}\n  dependencies:\n    <package>:\n      hosted: {base_url}\n      version: ^1.0.0\n\nIts packages are listed in pkgpod's console.\n",
                    served.repo.name
                ),
            );
        }
        let ask = crate::protocols::pub_api::Ask {
            repo: served.repo,
            version,
            labelled,
            rel,
            base: base_url,
            caller: crate::protocols::who(&app, &caller),
            role: role.map(Into::into),
        };
        crate::protocols::pub_api::handle(app, ask, req.map(pkgpod_proto::body::boxed))
            .await
            .map(axum::body::Body::new)
    }
}
