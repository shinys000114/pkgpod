// SPDX-License-Identifier: AGPL-3.0-only

//! npm's registry in the server: its protocol is pkgpod-npm's
//! ([`pkgpod_npm::protocol`]); here is what the server lends it, the App
//! as its [`Host`].

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::{Kind, Version};
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_base, client_note, is_note, note_route};

pub use pkgpod_npm::protocol::{Ask, Host, handle};

impl Host for crate::App {
    fn labelled(&self, repo: &str, label: &str) -> Option<Version> {
        crate::App::labelled(self, repo, label).ok()
    }
}

/// npm's registry on an npm repository's address: every request
/// there is its.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, _: &Method, _: &[String]) -> bool {
        true
    }

    fn route(&self, method: &Method, rel: &[String], _: Kind) -> Route {
        if is_note(method, rel) {
            return note_route();
        }
        pkgpod_npm::protocol::route(method, rel)
    }

    fn query(&self, method: &Method, rel: &[String]) -> bool {
        pkgpod_npm::protocol::query(method, rel)
    }

    fn serve(&self, app: Arc<App>, at: At, req: Request) -> BoxFuture<'static, Response> {
        Box::pin(Serving::answer(app, at, req))
    }
}

impl Serving {
    async fn answer(app: Arc<App>, at: At, req: Request) -> Response {
        let At {
            served,
            caller,
            rel,
            base,
            route,
            host,
            via,
            ..
        } = at;
        // Tarball URLs are absolute: the address the request
        // came in on (behind a proxy, its scheme).
        let base_url = client_base(route.as_ref(), &host, &base, &req);
        if is_note(req.method(), &rel) {
            let r = &served.repo.name;
            return client_note(
                StatusCode::OK,
                format!(
                    "{r}: an npm registry.\n\n  npm install --registry {base_url} <package>\n  npm publish --registry {base_url}\n\nIts packages are listed in pkgpod's console.\n"
                ),
            );
        }
        let ask = crate::protocols::npm::Ask {
            writer: crate::protocols::writer(&app, &served.repo, &caller, via.as_ref()),
            repo: served.repo,
            current: served.current,
            rel,
            base: base_url,
            caller: crate::protocols::who(&app, &caller),
        };
        crate::protocols::npm::handle(app, ask, req.map(pkgpod_proto::body::boxed))
            .await
            .map(axum::body::Body::new)
    }
}
