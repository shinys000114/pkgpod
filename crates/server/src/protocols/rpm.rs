// SPDX-License-Identifier: AGPL-3.0-only

//! RPM repositories in the server: their files are the tree's, and
//! beside them, the dnf repository file of each group, which the
//! server writes, and the repodata of a repository's earlier versions.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_engine::tree::Entry;
use pkgpod_proto::route::{Label, Words};
use pkgpod_proto::{Need, Route};

use crate::App;
use crate::serving::{At, client_note, labelled_base, rpm_repo_file, status};

/// A group's dnf repository file on an RPM repository's address:
/// `<address><group>.repo`; the rest is the tree's.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, method: &Method, rel: &[String]) -> bool {
        matches!(*method, Method::GET | Method::HEAD) && repo_file_group(rel).is_some()
    }

    /// A read, refused in the server's words; a leading `@<label>`
    /// names the version only before the group's file (a lone
    /// `@<group>.repo` is a group's), where the gate's label would take
    /// either (R10).
    fn route(&self, _: &Method, rel: &[String], _: Kind) -> Route {
        let label = if rel.len() == 2 {
            Label::Leading
        } else {
            Label::None
        };
        Route::new(Need::READ).label(label).words(Words::Server)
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
        // The group claims() found (its label taken off).
        let Some(group) = repo_file_group(&rel) else {
            return status(StatusCode::NOT_FOUND);
        };
        let there = version.is_some_and(|v| {
            matches!(
                app.engine
                    .objects()
                    .resolve(&v.served(), &format!("{group}/repodata/repomd.xml")),
                Ok(Some(Entry::Blob { .. }))
            )
        });
        if !there {
            return status(StatusCode::NOT_FOUND);
        }
        client_note(
            StatusCode::OK,
            rpm_repo_file(&served.repo, &base_url, group),
        )
    }
}

/// The repodata of a repository's earlier versions.
pub(crate) struct Hooks;

impl crate::registry::TreeHooks for Hooks {
    /// A repodata file named by its content: dnf reads repomd.xml, then
    /// asks for the files it lists, and a new version may come in
    /// between (as deb's by-hash names, which archives keep a while).
    fn kept_from_earlier(&self, rel: &str) -> bool {
        pkgpod_rpm::TREE.content_named.is_some_and(|f| f(rel))
    }
}

/// The group whose dnf repository file `rel` names: `<group>.repo`,
/// or `@<label>/<group>.repo`.
fn repo_file_group(rel: &[String]) -> Option<&str> {
    let group = rel.last()?.strip_suffix(".repo")?;
    (rel.len() == 1 || (rel.len() == 2 && rel[0].starts_with('@'))).then_some(group)
}
