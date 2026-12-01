// SPDX-License-Identifier: AGPL-3.0-only

//! NuGet's feed in the server: its protocol is pkgpod-nuget's
//! ([`pkgpod_nuget::protocol`]), the App its host as every protocol's;
//! its key the dispatch reads, as its routes declare
//! ([`pkgpod_nuget::protocol::KEY`]).

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, is_note, labelled_base, note_route};

pub use pkgpod_nuget::protocol::{Ask, handle};

/// The feed on a NuGet repository's address: every request there
/// is its.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, _: &Method, _: &[String]) -> bool {
        true
    }

    /// Every route reads the feed's key first (the dispatch does), the
    /// note at its address too, gated on the key's role; the rest
    /// legacy, refused by the handler.
    fn route(&self, method: &Method, rel: &[String], _: Kind) -> Route {
        if is_note(method, rel) {
            return note_route().credential(pkgpod_nuget::protocol::KEY);
        }
        pkgpod_nuget::protocol::ROUTE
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
                    "{}: a NuGet feed.\n\n  dotnet nuget add source {base_url}index.json -n {}\n  dotnet nuget push <package>.nupkg -s {base_url}index.json -k <token>\n\nIts packages are listed in pkgpod's console.\n",
                    served.repo.name, served.repo.name
                ),
            );
        }
        let ask = crate::protocols::nuget::Ask {
            repo: served.repo,
            version,
            labelled,
            rel,
            base: base_url,
            caller: crate::protocols::who(&app, &caller),
            role: role.map(Into::into),
        };
        crate::protocols::nuget::handle(app, ask, req.map(pkgpod_proto::body::boxed))
            .await
            .map(axum::body::Body::new)
    }
}
