// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's uploads held for review (`/api/v1/repos/{repo}/held`),
//! its admins': what each brings, who uploaded it, what its checks said
//! and found, its files; released (published as uploaded, its checks
//! not run again) or rejected. A held change not released goes when it
//! expires (`held_days`).

use axum::Json;
use axum::extract::{Path, Request, State};
use pkgpod_engine::held::Held;
use pkgpod_engine::tree::Entry;
use serde_json::{Value, json};

use super::{St, Who, blocking, outcome_json};
use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

/// Held change `id` of repository `repo`, which `c` administers: not
/// found where it is another repository's.
fn held_of(app: &App, c: &Caller, repo: &str, id: i64) -> Result<(pkgpod_engine::RepoInfo, Held)> {
    let r = app.repo_for(c, repo, Role::Admin)?;
    let h = match app.engine.held_one(id) {
        Ok(h) if h.repo == r.id => h,
        Ok(_) | Err(pkgpod_engine::Error::NotFound(_)) => {
            return Err(Error::NotFound(format!("no held change {id} in {repo}")));
        }
        Err(e) => return Err(e.into()),
    };
    Ok((r, h))
}

/// What a held change's checks found, each with the hook that did.
fn findings(verdicts: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for r in verdicts["results"].as_array().into_iter().flatten() {
        for f in r["findings"].as_array().into_iter().flatten() {
            let mut f = f.clone();
            if let Some(o) = f.as_object_mut() {
                o.insert("hook".into(), r["hook"].clone());
            }
            out.push(f);
        }
    }
    out
}

/// A held change as the API shows it.
pub(crate) fn held_json(h: &Held) -> Value {
    let files: Vec<Value> = h
        .changes
        .iter()
        .map(|c| match &c.new {
            Some(Entry::Blob { sha256, size, .. }) => {
                json!({"path": c.path, "sha256": sha256.hex(), "size": size})
            }
            Some(Entry::Ref { target, .. }) => json!({"path": c.path, "link": target}),
            Some(_) => json!({"path": c.path}),
            None => json!({"path": c.path, "removed": true}),
        })
        .collect();
    json!({
        "id": h.id,
        "summary": h.summary,
        "items": h.items.iter().map(|(n, v)| json!({"name": n, "version": v})).collect::<Vec<_>>(),
        "actor": h.actor,
        "origin": h.origin,
        "base": h.base,
        "verdict": h.verdicts["verdict"],
        "message": h.verdicts["message"],
        "verdicts": h.verdicts["results"],
        "findings": findings(&h.verdicts),
        "files": files,
        "created": h.created,
        "expires": h.expires,
    })
}

/// The repository's held changes, oldest first (repository admin).
pub(crate) async fn held_list(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let all = app.engine.held_changes(r.id)?;
        Ok(Json(json!(all.iter().map(held_json).collect::<Vec<_>>())))
    })
    .await
}

/// One held change (repository admin).
pub(crate) async fn held_get(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let (_, h) = held_of(app, &c, &repo, id)?;
        Ok(Json(held_json(&h)))
    })
    .await
}

/// A file a held change puts, at its path (slashes as %2F), as a
/// download (repository admin).
pub(crate) async fn held_file(
    State(app): St,
    Who(c): Who,
    Path((repo, id, path)): Path<(String, i64, String)>,
    req: Request,
) -> Result<axum::response::Response> {
    let p = path.clone();
    let (sha, file) = blocking(&app, move |app| {
        let (r, h) = held_of(app, &c, &repo, id)?;
        let p = p.trim_start_matches('/');
        let found = h.changes.iter().find_map(|c| match &c.new {
            Some(Entry::Blob { sha256, .. }) if c.path == p => Some(*sha256),
            _ => None,
        });
        let sha = found
            .ok_or_else(|| Error::NotFound(format!("held change {id} puts no file at {p}")))?;
        Ok((sha, r.store().path(&sha)))
    })
    .await?;
    let name = path.rsplit('/').next().unwrap_or("file").to_string();
    let resp = crate::serving::serve_stored(
        &file,
        &sha,
        &path,
        pkgpod_proto::cache::Class::Personal,
        req,
    )
    .await;
    Ok(super::hooks::download(resp, &name))
}

/// Publishes a held change as it was uploaded, its checks not run
/// again (repository admin): 409, naming the paths, where they changed
/// since.
pub(crate) async fn held_release(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let (r, h) = held_of(app, &c, &repo, id)?;
        let f = app.engine.format(&r.format)?.clone();
        let reads = super::deps_reads(app, &c, &r.name);
        let by = pkgpod_engine::Actor {
            admin: true,
            ..pkgpod_engine::Actor::reading(c.name(), &reads)
        };
        let pointer = pkgpod_engine::held::pointers(&*f, &h.changes);
        let out = app.engine.release(id, by, pointer)?;
        app.auth.audit_repo(
            c.name(),
            "held release",
            r.id,
            &r.name,
            &format!("held change {id} of {}: {}", h.actor, h.summary),
        );
        Ok(Json(outcome_json(&out)))
    })
    .await
}

/// Rejects a held change: it goes, never published (repository admin).
pub(crate) async fn held_reject(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let (r, _) = held_of(app, &c, &repo, id)?;
        let h = app.engine.reject(id, c.name())?;
        app.auth.audit_repo(
            c.name(),
            "held reject",
            r.id,
            &r.name,
            &format!("held change {id} of {}: {}", h.actor, h.summary),
        );
        Ok(Json(json!({"rejected": id, "summary": h.summary})))
    })
    .await
}
