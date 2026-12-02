// SPDX-License-Identifier: AGPL-3.0-only

//! cargo's registry in the server: its protocol is pkgpod-cargo's
//! ([`pkgpod_cargo::protocol`]); here is what the server lends it, the
//! App as its [`Host`].

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, is_note, labelled_base, note_route};

pub use pkgpod_cargo::protocol::{Ask, Host, handle};

impl Host for crate::App {
    fn writers(&self, repo: &str) -> Vec<String> {
        self.auth
            .grants(Some(repo))
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.role >= crate::auth::Role::Write)
            .map(|g| g.subject)
            .collect()
    }
}

/// The registry on a cargo repository's address: every request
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
        pkgpod_cargo::protocol::route(method, rel)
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
            role,
            caller,
            rel,
            version,
            via,
            ..
        } = at;
        if is_note(req.method(), &rel) {
            let r = served.repo.name.replace('.', "-");
            return client_note(
                StatusCode::OK,
                format!(
                    "{}: a cargo registry.\n\n  # .cargo/config.toml\n  [registries.{r}]\n  index = \"sparse+{base_url}index/\"\n\n  cargo publish --registry {r}\n\nIts crates are listed in pkgpod's console.\n",
                    served.repo.name
                ),
            );
        }
        let ask = crate::protocols::cargo::Ask {
            writer: crate::protocols::writer(&app, &served.repo, &caller, via.as_ref()),
            repo: served.repo,
            version,
            rel,
            base: base_url,
            role: role.map(Into::into),
        };
        crate::protocols::cargo::handle(app, ask, req.map(pkgpod_proto::body::boxed))
            .await
            .map(axum::body::Body::new)
    }
}
