// SPDX-License-Identifier: AGPL-3.0-only

//! What a hosted repository or a proxy does not serve, set by its
//! admins: a package version's state, `/api/v1/repos/{repo}/states`
//! (hidden: left out of the indexes, its files served still, as a yank;
//! quarantined: left out, and its files refused, 403), and a blob's
//! redaction, `/api/v1/repos/{repo}/redactions` (a file that holds a
//! secret: 410 at every address of the repository, kept for its admins
//! to look at). Each change is in the audit log. A hosted repository's
//! state change publishes it again, its indexes made without the
//! versions not available ("hide hello 1.0.0"), where its format makes
//! them as a version is committed; the formats that make theirs per
//! request read the states as they do.
//!
//! A hosted repository's states name a package and a version as its
//! catalog does (a name given otherwise, as its format's clients take
//! it as the same, is the catalog's); a proxy's, the package in its
//! format's key of a name ([`pkgpod_engine::Format::name_key`]).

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
/// repository whose state changed is published again.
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
        let what = state.map_or("available", PkgState::as_str);
        let mut published = None;
        if changed {
            let detail = match reason {
                "" => format!("{name} {version} {what}"),
                why => format!("{name} {version} {what}: {why}"),
            };
            app.auth
                .audit_repo(c.name(), "state", r.id, &r.name, &detail);
            if r.kind == Kind::Hosted {
                let summary = match state {
                    Some(PkgState::Hidden) => format!("hide {name} {version}"),
                    Some(PkgState::Quarantined) => format!("quarantine {name} {version}"),
                    None => format!("make {name} {version} available"),
                };
                published = app
                    .engine
                    .republish_with(&r.name, c.name(), &summary)?
                    .map(|v| v.seq);
            }
        }
        Ok(Json(json!({
            "name": name,
            "version": version,
            "state": what,
            "changed": changed,
            "published": published,
        })))
    })
    .await
}

/// Redaction `x` of repository `r`, with the paths it held the blob at.
fn redaction_json(app: &App, r: &RepoInfo, x: &pkgpod_engine::Redaction) -> Result<Value> {
    Ok(json!({
        "sha256": x.sha256.hex(),
        "reason": x.reason,
        "actor": x.actor,
        "at": x.at,
        "paths": app.engine.blob_paths(r.id, &x.sha256, PATHS)?,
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
/// its versions (a proxy's cache), or referenced by a blob of its current
/// version (an OCI manifest's layers, [`pkgpod_engine::Format::references`]).
fn holds(app: &App, r: &RepoInfo, sha: &Digest) -> Result<bool> {
    if !app.engine.blob_paths(r.id, sha, 1)?.is_empty() {
        return Ok(true);
    }
    let Some(v) = app.engine.current(r)? else {
        return Ok(false);
    };
    let f = app.engine.format(&r.format)?;
    let store = r.store();
    Ok(app
        .engine
        .objects()
        .walk(&v.root, "")?
        .iter()
        .any(|(_, e)| f.references(e, &store).contains(sha)))
}

/// Redacts a blob of the repository: by its path, or by its sha256
/// where the repository holds or held it (never one only another
/// repository on its storage names).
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
        let x = app
            .engine
            .redacted(r.id, &sha)?
            .ok_or_else(|| Error::NotFound(format!("sha256:{} is not redacted", sha.hex())))?;
        let mut out = redaction_json(app, &r, &x)?;
        out["new"] = json!(new);
        Ok(Json(out))
    })
    .await
}

/// Serves a redacted blob again.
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
            app.auth
                .audit_repo(c.name(), "name claim", r.id, &r.name, &key);
        }
        Ok(Json(json!({"name": key, "changed": changed})))
    })
    .await
}
