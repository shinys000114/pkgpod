// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's or a mirror's upstream secrets,
//! `/api/v1/repos/{repo}/secrets`: what it logs in to its upstream with,
//! one per origin (`scheme://host[:port]`, its upstream's, a mirror's
//! http(s) source's, unless another is named). Set by those who may
//! change the upstream, the repository's admins. A value is written,
//! never read back: a read shows the origin, the kind, who set it and
//! when, and whether the upstream (a proxy's fallback, a mirror's
//! source) is at that origin now (a changed upstream leaves the secret
//! unused); a fallback's origin is sent the secret for it. Sealed at
//! rest ([`crate::auth::seal`]).

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use pkgpod_base::addr::{Address, Origin, Use};
use pkgpod_engine::secrets::{SecretKind, SecretRow};
use pkgpod_engine::{Kind, RepoInfo};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::auth::seal::Secret;
use crate::{App, Error, Result};

pub fn router() -> Router<Arc<App>> {
    Router::new().route(
        "/api/v1/repos/{repo}/secrets",
        get(secrets).put(secret_set).delete(secret_remove),
    )
}

/// The origin of `text`, an address of `r`'s upstream (a mirror's
/// source).
fn origin_of(r: &RepoInfo, text: &str) -> Result<Origin> {
    let used = match r.kind {
        Kind::Mirror => Use::MirrorSource { format: &r.format },
        _ => Use::ProxyUpstream { format: &r.format },
    };
    Address::parse(text, used)
        .map_err(|e| Error::Invalid(e.to_string()))?
        .origin()
        .ok_or_else(|| Error::Invalid("an upstream secret is for an http(s) origin".into()))
}

/// The origin of `r`'s upstream now (a proxy's upstream, a mirror's
/// http(s) source), if it has one.
pub(crate) fn upstream_origin(r: &RepoInfo) -> Option<Origin> {
    let setting = match r.kind {
        Kind::Proxy => "upstream",
        Kind::Mirror => "source",
        _ => return None,
    };
    origin_of(r, r.setting_str(setting)).ok()
}

/// The origin a request names, or else `r`'s upstream's.
fn named_or_upstream(r: &RepoInfo, named: Option<&str>) -> Result<Origin> {
    match named.map(str::trim).filter(|o| !o.is_empty()) {
        Some(o) => origin_of(r, o),
        None => upstream_origin(r).ok_or_else(|| {
            Error::Invalid(format!(
                "{} has no http(s) upstream to name the origin by: give one",
                r.name
            ))
        }),
    }
}

/// The origins of `r`'s fallbacks now.
fn fallback_origins(r: &RepoInfo) -> Vec<Origin> {
    match r.kind {
        Kind::Proxy => r
            .setting_list("fallbacks")
            .iter()
            .filter_map(|f| origin_of(r, f).ok())
            .collect(),
        _ => Vec::new(),
    }
}

/// The origins a secret of `r` is sent to now: its upstream's and its
/// fallbacks'.
pub(crate) fn used_at(r: &RepoInfo) -> Vec<Origin> {
    upstream_origin(r)
        .into_iter()
        .chain(fallback_origins(r))
        .collect()
}

fn row_json(row: &SecretRow, used: &[Origin]) -> Value {
    json!({
        "origin": row.origin,
        "kind": row.kind,
        "actor": row.actor,
        "updated": row.updated,
        "used": used.iter().any(|o| o.to_string() == row.origin),
    })
}

pub(crate) async fn secrets(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let used = used_at(&r);
        let rows = app.engine.upstream_secrets(r.id)?;
        Ok(Json(Value::Array(
            rows.iter().map(|x| row_json(x, &used)).collect(),
        )))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretSet {
    /// basic or bearer.
    pub(crate) kind: String,
    /// Basic's user.
    #[serde(default)]
    pub(crate) user: Option<String>,
    /// Basic's password, or the token.
    pub(crate) secret: String,
    /// An address whose origin it is for (default: the upstream's).
    #[serde(default)]
    pub(crate) origin: Option<String>,
}

pub(crate) async fn secret_set(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(req): Json<SecretSet>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        // From the rights' check through the write: the repository is
        // the one checked.
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        if !matches!(r.kind, Kind::Proxy | Kind::Mirror) {
            return Err(Error::Invalid(format!(
                "{repo} is neither a proxy nor a mirror: upstream secrets are theirs"
            )));
        }
        let kind = SecretKind::parse(&req.kind)?;
        let secret = Secret::new(kind, req.user.as_deref(), &req.secret)?;
        let origin = named_or_upstream(&r, req.origin.as_deref())?;
        let row = app.set_upstream_secret(r.id, &origin, &secret, c.name())?;
        app.auth.audit(
            c.name(),
            "upstream secret",
            &repo,
            &format!("{kind} for {origin} set"),
        );
        Ok(Json(row_json(&row, &used_at(&r))))
    })
    .await
}

#[derive(Deserialize, Default)]
pub(crate) struct OriginQ {
    /// An address whose origin's secret goes (default: the upstream's).
    #[serde(default)]
    pub(crate) origin: Option<String>,
}

pub(crate) async fn secret_remove(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<OriginQ>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let origin = named_or_upstream(&r, q.origin.as_deref())?;
        if !app
            .engine
            .remove_upstream_secret(r.id, &origin.to_string())?
        {
            return Err(Error::NotFound(format!(
                "{repo} has no upstream secret for {origin}"
            )));
        }
        app.auth.audit(
            c.name(),
            "upstream secret",
            &repo,
            &format!("for {origin} removed"),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
