// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): the audit log, asked: `GET /api/v1/audit` (server
//! admins) and `GET /api/v1/repos/{repo}/audit` (the repository's
//! admins), with the same filters: `who` (an actor as written), `kind`
//! (what a row is done to), `repo` (the server's alone), `target` (a
//! part of it), `since` and `until` (RFC 3339, or a day `YYYY-MM-DD`
//! in UTC: `until` a day takes it whole), `before` (a row id: the page
//! after the one that ended there) and `limit` (default 100, at most
//! 500). Newest first; `next` is the `before` of the next page, null
//! after the last. A server admin's rows have their client address
//! (`addr`, D4); a repository's never, and say what they say of it as
//! its Activity tab does ([`super::repo_audit`]).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Who, blocking};
use crate::auth::{AUDIT_KINDS, AuditFind, Caller, Role};
use crate::{App, Error, Result};

/// The rows a page has unless told: as many as the console's tab shows.
pub const PAGE: usize = 100;

/// The most rows a page has.
pub const MAX_PAGE: usize = 500;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditQ {
    #[serde(default)]
    pub(crate) who: Option<String>,
    #[serde(default)]
    pub(crate) kind: Option<String>,
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) target: Option<String>,
    #[serde(default)]
    pub(crate) since: Option<String>,
    #[serde(default)]
    pub(crate) until: Option<String>,
    #[serde(default)]
    pub(crate) before: Option<i64>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
}

/// A filter given: one not empty.
fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

/// A time as the query gives it (Unix seconds): RFC 3339, or a day
/// `YYYY-MM-DD` in UTC, its start, or with `end` the start of the day
/// after (a day given as `until` is taken whole).
pub(crate) fn time_of(field: &'static str, s: &str, end: bool) -> Result<i64> {
    if let Ok(t) = s.parse::<jiff::Timestamp>() {
        return Ok(t.as_second());
    }
    let day = s.parse::<jiff::civil::Date>().map_err(|_| {
        Error::field(
            field,
            format!("{field} {s:?}: a time (RFC 3339, 2026-12-14T09:30:00Z) or a day (2026-12-14)"),
        )
    })?;
    let day = match end {
        true => day
            .tomorrow()
            .map_err(|e| Error::field(field, e.to_string()))?,
        false => day,
    };
    let t = jiff::tz::TimeZone::UTC
        .to_timestamp(day.to_datetime(jiff::civil::Time::midnight()))
        .map_err(|e| Error::field(field, e.to_string()))?;
    Ok(t.as_second())
}

impl AuditQ {
    /// What it asks for, checked: a kind there is, times read, a limit
    /// within [`MAX_PAGE`]. Lane l (P12a): the console's Server › Audit
    /// log and Activity › Audit log ask through it too.
    pub(crate) fn find(&self) -> Result<AuditFind<'_>> {
        let kind = given(&self.kind);
        if let Some(k) = kind
            && !AUDIT_KINDS.contains(&k)
        {
            return Err(Error::field(
                "kind",
                format!("kind {k:?}: one of {}", AUDIT_KINDS.join(", ")),
            ));
        }
        let limit = self.limit.unwrap_or(PAGE);
        if limit == 0 || limit > MAX_PAGE {
            return Err(Error::field(
                "limit",
                format!("limit {limit}: from 1 to {MAX_PAGE}"),
            ));
        }
        Ok(AuditFind {
            who: given(&self.who),
            kind,
            repo: given(&self.repo),
            target: given(&self.target),
            since: given(&self.since)
                .map(|s| time_of("since", s, false))
                .transpose()?,
            until: given(&self.until)
                .map(|s| time_of("until", s, true))
                .transpose()?,
            before: self.before,
            limit,
            ..AuditFind::default()
        })
    }
}

/// The answer: the rows and the next page's `before`.
fn page(rows: Vec<Value>, next: Option<i64>) -> Json<Value> {
    Json(json!({"rows": rows, "next": next}))
}

/// The server's audit log, as `q` asks (server admins), with each row's
/// client address.
pub(crate) async fn audit(
    State(app): State<Arc<App>>,
    Who(c): Who,
    Query(q): Query<AuditQ>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let f = AuditFind {
            addr: true,
            ..q.find()?
        };
        let (rows, next) = app.auth.audit_find(&f)?;
        Ok(page(rows, next))
    })
    .await
}

/// What was done to repository `repo` as `q` asks (its admins), as its
/// Activity tab shows it ([`repo_find`]).
pub(crate) async fn repo_audit(
    State(app): State<Arc<App>>,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<AuditQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        if given(&q.repo).is_some() {
            return Err(Error::field(
                "repo",
                "repo: the address names the repository already",
            ));
        }
        let (rows, next) = repo_find(app, &c, &r, &q.find()?)?;
        Ok(page(rows, next))
    })
    .await
}

/// The rows of repository `r` that `f` finds, as caller `c` is shown
/// them ([`super::repo_audit`]), never with a client address, and the
/// next page's `before`.
pub(crate) fn repo_find(
    app: &App,
    c: &Caller,
    r: &pkgpod_engine::RepoInfo,
    f: &AuditFind,
) -> Result<(Vec<Value>, Option<i64>)> {
    let f = AuditFind { repo: None, ..*f };
    repos_find(app, c, &[r], &f)
}

/// Lane l (P12a): [`repo_find`] of each of `repos` at once (those caller
/// `c` administers: the console's Activity › Audit log), `f`'s `repo`
/// narrowing them to one; a row of one renamed since they were read is
/// left out, not shown as it was written.
pub(crate) fn repos_find(
    app: &App,
    c: &Caller,
    repos: &[&pkgpod_engine::RepoInfo],
    f: &AuditFind,
) -> Result<(Vec<Value>, Option<i64>)> {
    let ids: Vec<i64> = repos.iter().map(|r| r.id).collect();
    let f = AuditFind {
        repos: Some(&ids),
        addr: false,
        ..*f
    };
    let (mut rows, next) = app.auth.audit_find(&f)?;
    rows.retain_mut(|a| {
        let Some(r) = repos.iter().find(|r| a["repo"] == r.name.as_str()) else {
            return false;
        };
        super::shown_row(app, c, r, a);
        true
    });
    Ok((rows, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Times are RFC 3339 or a day in UTC, `until` a day whole.
    #[test]
    fn audit_query_times() {
        assert_eq!(
            time_of("since", "2026-12-14", false).unwrap(),
            1_797_206_400
        );
        assert_eq!(
            time_of("until", "2026-12-14", true).unwrap(),
            1_797_206_400 + 86400
        );
        assert_eq!(
            time_of("since", "2026-12-14T01:00:00Z", false).unwrap(),
            1_797_206_400 + 3600
        );
        assert_eq!(
            time_of("since", "2026-12-14T10:00:00+09:00", false).unwrap(),
            1_797_206_400 + 3600
        );
        let e = time_of("since", "yesterday", false).unwrap_err();
        assert!(e.to_string().contains("RFC 3339"), "{e}");
    }

    /// A kind there is not, or a limit out of range, is refused.
    #[test]
    fn audit_query_checked() {
        let q = AuditQ {
            kind: Some("repos".into()),
            ..AuditQ::default()
        };
        assert!(q.find().is_err());
        for limit in [0, MAX_PAGE + 1] {
            let q = AuditQ {
                limit: Some(limit),
                ..AuditQ::default()
            };
            assert!(q.find().is_err(), "{limit}");
        }
        let q = AuditQ {
            kind: Some("repo".into()),
            target: Some(" ".into()),
            ..AuditQ::default()
        };
        let f = q.find().unwrap();
        assert_eq!((f.kind, f.target, f.limit), (Some("repo"), None, PAGE));
    }
}
