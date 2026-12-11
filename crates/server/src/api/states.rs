// SPDX-License-Identifier: AGPL-3.0-only

//! What a hosted repository or a proxy does not serve, set by its
//! admins: a package version's state, `/api/v1/repos/{repo}/states`
//! (hidden: left out of the indexes, its files served still, as a yank;
//! quarantined: left out, and its files refused, 403), and a blob's
//! redaction, `/api/v1/repos/{repo}/redactions` (a file that holds a
//! secret: 410 at every address of the repository, kept for its admins
//! to look at). Each change is in the audit log and told to webhooks
//! (`state`, `redacted`, `unredacted`). A hosted repository's state
//! change publishes it again, its indexes made without the versions not
//! available ("hide hello 1.0.0"), where its format makes them as a
//! version is committed; the formats that make theirs per request read
//! the states as they do. A state set stays set where that publish
//! fails: the answer says so (`republish_failed`), and a republish of
//! the repository finishes it.
//!
//! A hosted repository's states name a package and a version as its
//! catalog does (a name given otherwise, as its format's clients take
//! it as the same, is the catalog's); a proxy's, the package in its
//! format's key of a name ([`pkgpod_engine::Format::name_key`]).

use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo, State as PkgState};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{App, Error, Result};

/// The paths of a blob a redaction lists at most.
const PATHS: usize = 20;

/// A hosted repository or a proxy that `c` administers: whose states and
/// redactions are set. A mirror serves its upstream's files as they are,
/// and a group its members' (theirs are set on them).
fn withholding(app: &App, c: &crate::auth::Caller, repo: &str) -> Result<RepoInfo> {
    let r = app.repo_for(c, repo, Role::Admin)?;
    match r.kind {
        Kind::Hosted | Kind::Proxy => Ok(r),
        k => Err(Error::Invalid(format!(
            "{repo} is a {}: only hosted repositories and proxies withhold files (set it on {})",
            k.as_str(),
            match k {
                Kind::Group => "its members",
                _ => "a hosted repository it is promoted into",
            }
        ))),
    }
}

/// Package `name` as repository `r`'s states name it: a proxy's in its
/// format's key; a hosted one's as its catalog spells it, where a
/// version `version` of it is or was there (its current catalog, its
/// first sights, its states), compared as is, else in the format's key.
fn spelled(app: &App, r: &RepoInfo, name: &str, version: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || version.trim().is_empty() {
        return Err(Error::Invalid(
            "a state is of a package's name and version".into(),
        ));
    }
    let f = app.engine.format(&r.format)?;
    let key = |n: &str| f.name_key(n).filter(|k| !k.is_empty());
    if r.kind == Kind::Proxy {
        return Ok(key(name).unwrap_or_else(|| name.to_string()));
    }
    let names: Vec<String> = app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT name FROM catalog WHERE repo = ?1 AND version = ?2
             UNION SELECT name FROM first_seen WHERE repo = ?1 AND version = ?2
             UNION SELECT name FROM pkg_state WHERE repo = ?1 AND version = ?2",
        )?;
        st.query_map(params![r.id, version], |x| x.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    if names.iter().any(|n| n == name) {
        return Ok(name.to_string());
    }
    let want = key(name);
    want.as_ref()
        .and_then(|k| names.iter().find(|n| key(n).as_ref() == Some(k)))
        .cloned()
        .ok_or_else(|| Error::NotFound(format!("{} has no version {version} of {name}", r.name)))
}

/// A repository's package versions that are not available.
pub(crate) async fn states(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = withholding(app, &c, &repo)?;
        Ok(Json(json!(app.engine.state_rows(r.id)?)))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct StateSet {
    name: String,
    version: String,
    /// hidden, quarantined or available.
    state: String,
    #[serde(default)]
    reason: String,
}

/// Sets a package version's state (`available`: none); a hosted
/// repository whose state changed is published again. A proxy's
/// version its cooldown holds back, made available, is opened early
/// ([`crate::serving::cooldown::open_early`]). A step after the state
/// is set that fails (the publish, the opening) leaves it set, audited
/// and told, and the answer says what failed and how to finish it.
pub(crate) async fn state_set(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(q): Json<StateSet>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = withholding(app, &c, &repo)?;
        let state = match q.state.as_str() {
            "available" => None,
            s => Some(PkgState::parse(s).map_err(|_| {
                Error::field("state", format!("{s:?}: hidden, quarantined or available"))
            })?),
        };
        let name = spelled(app, &r, &q.name, &q.version)?;
        let version = q.version.trim().to_string();
        let reason = q.reason.trim();
        let changed = app
            .engine
            .set_state(r.id, &name, &version, state, reason, c.name())?;
        // Lane x (P9c): opened before its cooldown ends, said in the
        // audit row's reason.
        let mut open_failed = None;
        let opened = match (state, r.kind) {
            (None, Kind::Proxy) => {
                match crate::serving::cooldown::open_early(app, &r, &name, &version) {
                    Ok(at) => at,
                    // Its state is gone already: said, as a publish
                    // that fails is.
                    Err(e) if changed => {
                        tracing::error!(
                            "{}: {name} {version} available, then opening its cooldown failed: {e}",
                            r.name
                        );
                        open_failed = Some(format!(
                            "{name} {version} is available, but its cooldown was not opened ({}): make it available again",
                            e.told()
                        ));
                        None
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => None,
        };
        let changed = changed || opened.is_some();
        let early = opened.map(|at| {
            let was = format!(
                "opened early (its cooldown held it until {})",
                crate::serving::cooldown::utc(at)
            );
            match reason {
                "" => was,
                why => format!("{was}: {why}"),
            }
        });
        let reason = early.as_deref().unwrap_or(reason);
        let what = state.map_or("available", PkgState::as_str);
        let mut published = None;
        let mut failed = None;
        if changed {
            let detail = match reason {
                "" => format!("{name} {version} {what}"),
                why => format!("{name} {version} {what}: {why}"),
            };
            app.auth
                .audit_repo(c.name(), "state", r.id, &r.name, &detail);
            let told = json!({"name": name, "version": version, "state": what,
                              "reason": reason, "actor": c.name()});
            crate::ops::webhooks::emit_or_log(app, "state", &r.name, told);
            if r.kind == Kind::Hosted {
                let summary = match state {
                    Some(PkgState::Hidden) => format!("hide {name} {version}"),
                    Some(PkgState::Quarantined) => format!("quarantine {name} {version}"),
                    None => format!("make {name} {version} available"),
                };
                // The state holds whether or not this publish does: its
                // files are refused, and the next publish leaves it out.
                match app.engine.republish_with(&r.name, c.name(), &summary) {
                    Ok(v) => published = v.map(|v| v.seq),
                    Err(e) => {
                        let e = Error::from(e);
                        tracing::error!(
                            "{}: {name} {version} {what}, then publishing it again failed: {e}",
                            r.name
                        );
                        failed = Some(format!(
                            "{name} {version} is {what}, but {} was not published again ({}): publish it again (pkgpod repo republish {})",
                            r.name,
                            e.told(),
                            r.name
                        ));
                    }
                }
            }
        }
        let mut out = json!({
            "name": name,
            "version": version,
            "state": what,
            "changed": changed,
            "published": published,
            "opened_early": opened.is_some(),
        });
        if let Some(f) = failed {
            out["republish_failed"] = json!(f);
        }
        if let Some(f) = open_failed {
            out["open_failed"] = json!(f);
        }
        Ok(Json(out))
    })
    .await
}

/// Redaction `x` of repository `r`, with the paths it held the blob at,
/// and the blob it was redacted with (`with`; null: on its own).
fn redaction_json(app: &App, r: &RepoInfo, x: &pkgpod_engine::Redaction) -> Result<Value> {
    Ok(json!({
        "sha256": x.sha256.hex(),
        "reason": x.reason,
        "actor": x.actor,
        "at": x.at,
        "paths": app.engine.blob_paths(r.id, &x.sha256, PATHS)?,
        "with": x.beside.map(|d| d.hex()),
    }))
}

/// A repository's redacted blobs, the latest first, each with the paths
/// it held them at.
pub(crate) async fn redactions(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = withholding(app, &c, &repo)?;
        let all = app.engine.redactions(r.id)?;
        let out = all
            .iter()
            .map(|x| redaction_json(app, &r, x))
            .collect::<Result<Vec<Value>>>()?;
        Ok(Json(Value::Array(out)))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct Redact {
    /// A path of the current version (its state tree, else its served
    /// one), or of a proxy's cache.
    #[serde(default)]
    path: Option<String>,
    /// The blob's sha256 (64 hex digits), one the repository holds or
    /// held.
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    reason: String,
}

/// A sha256 as given, `sha256:` before it taken too.
fn digest_of(s: &str) -> Result<Digest> {
    let s = s.trim();
    s.strip_prefix("sha256:")
        .unwrap_or(s)
        .parse()
        .map_err(|_| Error::field("sha256", format!("{s:?} is not a sha256 (64 hex digits)")))
}

/// The blob at `path` of repository `r`: its current version's state
/// tree, else its served one (a link followed); a proxy's cache row.
fn blob_at(app: &App, r: &RepoInfo, path: &str) -> Result<Option<Digest>> {
    let path = path.trim().trim_matches('/');
    if r.kind == Kind::Proxy {
        return Ok(app.engine.cache_row(r.id, path)?.and_then(|row| row.sha256));
    }
    let Some(v) = app.engine.current(r)? else {
        return Ok(None);
    };
    for root in [v.root, v.served()] {
        if let Some(Entry::Blob { sha256, .. }) =
            crate::serving::resolve_links(app.engine.objects(), &root, path)?
        {
            return Ok(Some(sha256));
        }
    }
    Ok(None)
}

/// Whether repository `r` holds or held blob `sha`: at a path of one of
/// its versions (a proxy's cache), or referenced by a blob of a version
/// it keeps (an OCI manifest's layers, [`pkgpod_engine::Format::references`]),
/// an older one's too, as its scan reads them ([`crate::jobs::scan`]).
/// A directory versions share is read once.
fn holds(app: &App, r: &RepoInfo, sha: &Digest) -> Result<bool> {
    if !app.engine.blob_paths(r.id, sha, 1)?.is_empty() {
        return Ok(true);
    }
    let f = app.engine.format(&r.format)?;
    let store = r.store();
    let objects = app.engine.objects();
    let mut seen = HashSet::new();
    let mut found = false;
    for v in app.engine.versions(&r.name)? {
        objects.reach_paths(&v.root, &mut seen, &mut |_, e, _| {
            found = found || f.references(e, &store).contains(sha);
            Ok(())
        })?;
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The blobs repository `r` serves beside blob `sha`, made from the
/// same upload ([`pkgpod_engine::Format::beside`]: a wheel's core
/// metadata), and beside those in turn (a Maven jar's signature's
/// checksums), each with its path: at the paths beside those that held
/// `sha` (20 at most), in its current version's served tree, else in a
/// kept one's ([`pkgpod_engine::Engine::held_before`]), or in a proxy's
/// cache. Never `sha` itself.
fn beside(app: &App, r: &RepoInfo, sha: &Digest) -> Result<Vec<(Digest, String)>> {
    let f = app.engine.format(&r.format)?;
    let mut out: Vec<(Digest, String)> = Vec::new();
    let mut current = None;
    let mut todo = app.engine.blob_paths(r.id, sha, PATHS)?;
    let mut looked: HashSet<String> = todo.iter().cloned().collect();
    let mut i = 0;
    while let Some(p) = todo.get(i).cloned() {
        i += 1;
        for q in f.beside(&p) {
            if !looked.insert(q.clone()) {
                continue;
            }
            let found = if r.kind == Kind::Proxy {
                app.engine.cache_row(r.id, &q)?.and_then(|row| row.sha256)
            } else {
                if current.is_none() {
                    current = Some(app.engine.current(r)?);
                }
                let now = match current.as_ref().and_then(Option::as_ref) {
                    Some(v) => app.engine.objects().resolve(&v.served(), &q)?,
                    None => None,
                };
                let now = match now {
                    Some(e @ Entry::Blob { .. }) => Some(e),
                    _ => app.engine.held_before(r, &q, i64::MAX)?,
                };
                match now {
                    Some(Entry::Blob { sha256, .. }) => Some(sha256),
                    _ => None,
                }
            };
            let Some(d) = found else {
                continue;
            };
            if d != *sha && !out.iter().any(|(x, _)| *x == d) {
                out.push((d, q.clone()));
            }
            todo.push(q);
        }
    }
    Ok(out)
}

/// Redacts a blob of the repository: by its path, or by its sha256
/// where the repository holds or held it (never one only another
/// repository on its storage names). What the repository serves beside
/// it from the same upload ([`beside`]: a wheel's core metadata, which
/// holds its README) is redacted with it, for the same reason, where it
/// is not already ([`pkgpod_engine::Engine::redact_beside`]); a file
/// redacted with another before is its own once redacted itself.
pub(crate) async fn redact(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(q): Json<Redact>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = withholding(app, &c, &repo)?;
        let sha = match (q.path.as_deref(), q.sha256.as_deref()) {
            (Some(p), None) if !p.trim().is_empty() => blob_at(app, &r, p)?
                .ok_or_else(|| Error::NotFound(format!("{repo} has no file at {}", p.trim())))?,
            (None, Some(s)) => digest_of(s)?,
            _ => {
                return Err(Error::Invalid(
                    "name the file: its path, or its sha256".into(),
                ));
            }
        };
        if !holds(app, &r, &sha)? {
            return Err(Error::NotFound(format!(
                "{repo} holds no file of sha256 {}",
                sha.hex()
            )));
        }
        let reason = q.reason.trim();
        let new = app.engine.redact(r.id, &sha, reason, c.name())?;
        let detail = match reason {
            "" => format!("sha256:{}", sha.hex()),
            why => format!("sha256:{}: {why}", sha.hex()),
        };
        app.auth
            .audit_repo(c.name(), "redact", r.id, &r.name, &detail);
        if new {
            let path = match q.path.as_deref() {
                Some(p) => Some(p.trim().trim_matches('/').to_string()),
                None => first_path(app, &r, &sha),
            };
            let told = json!({"sha256": sha.hex(), "path": path, "reason": reason,
                              "actor": c.name()});
            crate::ops::webhooks::emit_or_log(app, "redacted", &r.name, told);
        }
        let x = app
            .engine
            .redacted(r.id, &sha)?
            .ok_or_else(|| Error::NotFound(format!("sha256:{} is not redacted", sha.hex())))?;
        let mut also = Vec::new();
        for (d, path) in beside(app, &r, &sha)? {
            if app.engine.redacted(r.id, &d)?.is_some() {
                continue;
            }
            let new = app.engine.redact_beside(r.id, &d, &sha, reason, c.name())?;
            let detail = match reason {
                "" => format!("sha256:{} (beside sha256:{})", d.hex(), sha.hex()),
                why => format!("sha256:{} (beside sha256:{}): {why}", d.hex(), sha.hex()),
            };
            app.auth
                .audit_repo(c.name(), "redact", r.id, &r.name, &detail);
            if new {
                let told = json!({"sha256": d.hex(), "path": path, "reason": reason,
                                  "actor": c.name()});
                crate::ops::webhooks::emit_or_log(app, "redacted", &r.name, told);
            }
            also.push(json!({"sha256": d.hex(), "path": path}));
        }
        let mut out = redaction_json(app, &r, &x)?;
        out["new"] = json!(new);
        out["beside"] = json!(also);
        Ok(Json(out))
    })
    .await
}

/// Serves a redacted blob again, and what is served beside it from the
/// same upload ([`beside`], beside those in turn too) where that was
/// redacted with a file, not on its own, unless a file that stays
/// redacted has it beside it too: one redacted on its own (a signature
/// keeps its checksums), or another file (two wheels of a version may
/// hold the same core metadata).
pub(crate) async fn unredact(
    State(app): St,
    Who(c): Who,
    Path((repo, sha256)): Path<(String, String)>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = withholding(app, &c, &repo)?;
        let sha = digest_of(&sha256)?;
        if !app.engine.unredact(r.id, &sha)? {
            return Err(Error::NotFound(format!(
                "sha256:{} is not redacted in {repo}",
                sha.hex()
            )));
        }
        app.auth.audit_repo(
            c.name(),
            "unredact",
            r.id,
            &r.name,
            &format!("sha256:{}", sha.hex()),
        );
        let path = first_path(app, &r, &sha);
        let told = json!({"sha256": sha.hex(), "path": path, "reason": "", "actor": c.name()});
        crate::ops::webhooks::emit_or_log(app, "unredacted", &r.name, told);
        // The files beside it redacted with a file: served again with
        // it, unless what stays redacted keeps them.
        let mut lift: Vec<(Digest, String)> = Vec::new();
        for (d, path) in beside(app, &r, &sha)? {
            if app
                .engine
                .redacted(r.id, &d)?
                .is_some_and(|x| x.beside.is_some())
            {
                lift.push((d, path));
            }
        }
        let lifted = |d: &Digest| lift.iter().any(|(l, _)| l == d);
        // What stays redacted (every other file, those beside this one
        // redacted on their own too) keeps what is beside it, and that
        // in turn what is beside it.
        let mut stays: Vec<Digest> = app
            .engine
            .redactions(r.id)?
            .into_iter()
            .map(|x| x.sha256)
            .filter(|x| *x != sha && !lifted(x))
            .collect();
        let mut kept = HashSet::new();
        let mut i = 0;
        while i < stays.len() && !lift.is_empty() {
            for (d, _) in beside(app, &r, &stays[i])? {
                if kept.insert(d) && lifted(&d) {
                    stays.push(d);
                }
            }
            i += 1;
        }
        for (d, path) in &lift {
            if kept.contains(d) || !app.engine.unredact(r.id, d)? {
                continue;
            }
            let detail = format!("sha256:{} (beside sha256:{})", d.hex(), sha.hex());
            app.auth
                .audit_repo(c.name(), "unredact", r.id, &r.name, &detail);
            let told = json!({"sha256": d.hex(), "path": path, "reason": "", "actor": c.name()});
            crate::ops::webhooks::emit_or_log(app, "unredacted", &r.name, told);
        }
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// A redacted blob, for its repository's admins to look at: as an
/// attachment, kept by no cache; each download in the audit log.
pub(crate) async fn redacted_file(
    State(app): St,
    Who(c): Who,
    Path((repo, sha256)): Path<(String, String)>,
    req: Request,
) -> Result<Response> {
    let (r, sha) = blocking(&app, move |app| {
        let r = withholding(app, &c, &repo)?;
        let sha = digest_of(&sha256)?;
        if app.engine.redacted(r.id, &sha)?.is_none() {
            return Err(Error::NotFound(format!(
                "sha256:{} is not redacted in {repo}",
                sha.hex()
            )));
        }
        app.auth.audit_repo(
            c.name(),
            "redacted file read",
            r.id,
            &r.name,
            &format!("sha256:{}", sha.hex()),
        );
        Ok((r, sha))
    })
    .await?;
    let file = r.store().path(&sha);
    let name = format!("{}.bin", sha.hex());
    let mut resp =
        crate::serving::serve_stored(&file, &sha, &name, pkgpod_proto::cache::Class::Stored, req)
            .await;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if resp.status().is_success() {
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
    }
    Ok(resp.into_response())
}

#[derive(Deserialize)]
pub(crate) struct Claim {
    name: String,
}

/// Claims a package name for a hosted repository (repository admin;
/// audited): its first upload is let through though a proxy of its
/// format saw the name upstream first, and, where the repository
/// protects its names, those proxies fetch it no more.
pub(crate) async fn name_claim(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(q): Json<Claim>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        if r.kind != Kind::Hosted {
            return Err(Error::Invalid(format!(
                "{repo} is a {}: names are claimed for hosted repositories",
                r.kind.as_str()
            )));
        }
        let name = q.name.trim();
        if name.is_empty() {
            return Err(Error::field("name", "the package name to claim"));
        }
        let (key, changed) = app.engine.claim_name(&r.name, name, c.name())?;
        if changed {
            app.names_changed();
            app.auth
                .audit_repo(c.name(), "name claim", r.id, &r.name, &key);
        }
        Ok(Json(json!({"name": key, "changed": changed})))
    })
    .await
}

/// A path of repository `r` that holds or held blob `sha`, for a
/// webhook to name: none where none is found (or the lookup failed,
/// which leaves the redaction as it is).
fn first_path(app: &App, r: &RepoInfo, sha: &Digest) -> Option<String> {
    let paths = app.engine.blob_paths(r.id, sha, 1);
    paths.ok().and_then(|p| p.into_iter().next())
}

/// Releases a package name of a hosted repository (repository admin;
/// audited), once no version of it is left, none of the versions it
/// keeps either (409 while one is): the name uploaded or claimed there
/// is held no more, so proxies of its format fetch it again.
pub(crate) async fn name_release(
    State(app): St,
    Who(c): Who,
    Path((repo, name)): Path<(String, String)>,
) -> Result<Json<Value>> {
    released(app, c, repo, name).await
}

/// [`name_release`] of the package named "claim", whose path is that
/// of a claim ([`name_claim`]).
pub(crate) async fn claim_release(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    released(app, c, repo, "claim".into()).await
}

/// [`name_release`] of package `name` of `repo`, by `c`.
async fn released(
    app: Arc<App>,
    c: crate::auth::Caller,
    repo: String,
    name: String,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let key = app.engine.release_name(&r.name, &name)?;
        app.names_changed();
        app.auth
            .audit_repo(c.name(), "name release", r.id, &r.name, &key);
        Ok(Json(json!({"name": key, "released": true})))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::held::tests::{admin, queued, told_of};
    use crate::serving::proxy::tests::app;

    /// A state set, a blob redacted and served again are told to
    /// webhooks (`state`, `redacted`, `unredacted`), each once.
    #[tokio::test]
    async fn states_and_redactions_are_told_to_webhooks() {
        let (_d, app) = app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        let (sha256, size) = r.store().put_bytes(b"hello 1.0.0").unwrap();
        let up = pkgpod_engine::Upload {
            sha256,
            size,
            filename: None,
        };
        let path = "hello/1.0.0/hello.txt";
        app.engine
            .upload(&r, &up, &json!({ "path": path }), "dev")
            .unwrap();
        told_of(&app, &["state", "redacted", "unredacted"]);
        let set = |state: &str| {
            let q = json!({"name": "hello.txt", "version": "1.0.0", "state": state, "reason": "yanked"});
            state_set(
                State(app.clone()),
                Who(admin()),
                Path("acme".into()),
                Json(serde_json::from_value(q).unwrap()),
            )
        };
        for changed in [true, false] {
            let said = set("hidden").await.unwrap();
            assert_eq!(said.0["changed"], changed, "{}", said.0);
        }
        let q = json!({"path": path, "reason": "leaked"});
        let at = || Path("acme".to_string());
        for new in [true, false] {
            let red = Json(serde_json::from_value(q.clone()).unwrap());
            let said = redact(State(app.clone()), Who(admin()), at(), red)
                .await
                .unwrap();
            assert_eq!(said.0["new"], new, "{}", said.0);
        }
        let sha = Path(("acme".to_string(), sha256.hex()));
        unredact(State(app.clone()), Who(admin()), sha)
            .await
            .unwrap();
        let q = queued(&app);
        let events: Vec<&str> = q.iter().map(|p| p["event"].as_str().unwrap()).collect();
        assert_eq!(events, ["state", "redacted", "unredacted"]);
        let state = json!({"name": "hello.txt", "version": "1.0.0", "state": "hidden",
                           "reason": "yanked", "actor": "admin"});
        for (k, v) in state.as_object().unwrap() {
            assert_eq!(&q[0][k], v, "{k}: {}", q[0]);
        }
        assert_eq!(
            (&q[1]["sha256"], &q[1]["path"]),
            (&json!(sha256.hex()), &json!(path))
        );
        assert_eq!(q[1]["reason"], "leaked");
        assert_eq!(
            (&q[2]["sha256"], &q[2]["path"]),
            (&json!(sha256.hex()), &json!(path))
        );
    }
}
