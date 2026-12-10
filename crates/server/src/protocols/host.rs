// SPDX-License-Identifier: AGPL-3.0-only

//! The server as every format's protocol sees it: the App as their
//! common [`Host`] (its engine, its audit, its stored files served and
//! counted, bodies stored, their state kept), a request's caller as
//! their [`Who`].

use std::sync::Arc;

use pkgpod_proto::body::{self, Body, Request, Response};
use pkgpod_proto::host::{Caller, Host, Kv, Who};
use rusqlite::OptionalExtension;

use crate::App;

/// A request's caller, as a format's protocol asks of them.
struct ServerWho {
    app: Arc<App>,
    caller: crate::auth::Caller,
}

impl Who for ServerWho {
    fn anonymous(&self) -> bool {
        self.caller.is_anonymous()
    }

    fn name(&self) -> &str {
        self.caller.name()
    }

    fn role(&self, repo: &str, vis: pkgpod_proto::Visibility) -> Option<pkgpod_proto::Role> {
        self.app.auth.role(&self.caller, repo, vis).map(Into::into)
    }
}

impl From<crate::auth::Role> for pkgpod_proto::Role {
    fn from(r: crate::auth::Role) -> Self {
        use crate::auth::Role as R;
        match r {
            R::Read => pkgpod_proto::Role::Read,
            R::Write => pkgpod_proto::Role::Write,
            R::Admin => pkgpod_proto::Role::Admin,
        }
    }
}

/// A protocol's view of `caller`.
pub fn who(app: &Arc<App>, caller: &crate::auth::Caller) -> Caller {
    Arc::new(ServerWho {
        app: app.clone(),
        caller: caller.clone(),
    })
}

impl Host for App {
    fn audit(&self, actor: &str, action: &str, target: &str, detail: &str) {
        self.auth.audit(actor, action, target, detail);
    }

    /// As [`Host::audit_in`] says, and a row not written (its repository
    /// was deleted meanwhile, with what was done in it) is in the server's
    /// log instead: no write goes unrecorded.
    fn audit_in(&self, actor: &str, action: &str, repo: &pkgpod_engine::RepoInfo, detail: &str) {
        let wrote = self.engine.while_there(repo, || {
            self.auth
                .audit_repo(actor, action, repo.id, &repo.name, detail)
        });
        if let Err(e) = wrote {
            tracing::warn!(
                "not in the audit log: {actor} {action} in {} (id {}): {detail} ({e})",
                repo.name,
                repo.id
            );
        }
    }

    fn engine(&self) -> &pkgpod_engine::Engine {
        &self.engine
    }

    fn serve_counted<'a>(
        &'a self,
        repo: &'a pkgpod_engine::RepoInfo,
        path: &'a str,
        file: std::path::PathBuf,
        sha: pkgpod_base::Digest,
        name: &'a str,
        req: Request,
    ) -> futures_util::future::BoxFuture<'a, Response> {
        Box::pin(async move {
            let req = req.map(axum::body::Body::new);
            crate::serving::serve_counted(self, repo, path, &file, &sha, name, None, req)
                .await
                .map(body::boxed)
        })
    }

    fn store_body(
        &self,
        store: pkgpod_base::store::Store,
        body: Body,
        limit: u64,
    ) -> futures_util::future::BoxFuture<
        'static,
        Result<(pkgpod_base::Digest, u64), pkgpod_proto::StoreError>,
    > {
        Box::pin(crate::serving::body_to_store(
            store,
            axum::body::Body::new(body),
            limit,
        ))
    }

    fn store_failed(&self, e: &pkgpod_base::Error) -> pkgpod_proto::StoreError {
        crate::serving::store_failed(e, pkgpod_proto::StoreError::of(e))
    }

    fn failed(&self, e: &pkgpod_engine::Error) -> Option<pkgpod_proto::Failed> {
        let f = pkgpod_proto::Failed::of(e)?;
        tracing::error!("{e}");
        Some(f)
    }

    /// Its hidden and quarantined versions, as last read
    /// ([`crate::serving::withheld`]); none where they cannot be read
    /// (logged), as the indexes made before they were.
    fn hidden(&self, repo: &pkgpod_engine::RepoInfo) -> Arc<pkgpod_engine::format::Hidden> {
        match crate::serving::withheld::of(self, repo) {
            Ok(w) => w.hidden.clone(),
            Err(e) => {
                tracing::error!("{}: its states could not be read: {e}", repo.name);
                Arc::default()
            }
        }
    }

    /// As its audit row says: `held reject` (by whom, and the reason
    /// given, to its admins and its uploader) or `held expire`.
    fn held_end(&self, repo: &pkgpod_engine::RepoInfo, id: i64, who: &dyn Who) -> Option<String> {
        let head = format!("held change {id} ");
        let row: Option<(String, String, String)> = self
            .db
            .read(|c| {
                c.prepare_cached(
                    "SELECT action, actor, detail FROM audit
                     WHERE repo = ?1 AND kind = 'repo'
                       AND action IN ('held reject', 'held expire')
                       AND substr(detail, 1, length(?2)) = ?2
                     ORDER BY id DESC LIMIT 1",
                )?
                .query_row(rusqlite::params![repo.id, head], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()
            })
            .map_err(|e| tracing::error!("{}: held change {id}: {e}", repo.name))
            .ok()?;
        let (action, by, detail) = row?;
        let rest = detail.strip_prefix(&head)?;
        if action == "held expire" {
            return Some(format!("held change {id} was rejected: {rest}"));
        }
        // "of <uploader>: <summary>[ (because: <reason>)]"
        let uploader = rest.strip_prefix("of ")?.split_once(": ")?.0;
        let told = who.admin(repo) || (!who.anonymous() && who.name() == uploader);
        if !told {
            return Some(format!("held change {id} was rejected"));
        }
        let why = rest
            .rfind(" (because: ")
            .and_then(|i| rest[i + " (because: ".len()..].strip_suffix(')'));
        Some(match why {
            Some(w) => format!("held change {id} was rejected by {by}: {w}"),
            None => format!("held change {id} was rejected by {by}"),
        })
    }

    fn published_here(&self, repo: &pkgpod_engine::RepoInfo, key: &str) -> bool {
        let named = repo
            .setting_list("include")
            .iter()
            .any(|p| !p.ends_with('*') && p == key);
        !named
            && self
                .engine
                .published_here(&repo.format, key)
                .is_ok_and(|by| !by.is_empty())
    }

    fn withheld(
        &self,
        repo: &pkgpod_engine::RepoInfo,
        sha: Option<&pkgpod_base::Digest>,
        item: Option<(&str, &str)>,
    ) -> Option<Response> {
        crate::serving::withheld::refusal(self, repo, "", sha, None, item)
            .map(|r| r.map(body::boxed))
    }

    fn kv(&self, repo: &pkgpod_engine::RepoInfo) -> Box<dyn Kv + '_> {
        Box::new(super::kv::FormatState {
            app: self,
            format: repo.format.clone(),
            id: repo.id,
            repo: repo.name.clone(),
        })
    }
}
