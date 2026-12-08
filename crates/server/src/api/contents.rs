// SPDX-License-Identifier: AGPL-3.0-only

//! Which packages hold a file, `/api/v1/contents?path=`: the deb
//! repositories the caller may read are looked through as the query
//! comes ([`pkgpod_deb::contents::Search`]), hosted ones by the files
//! their packages' uploads listed, mirrors by the Contents files of
//! their dists; no index is kept. Hosted repositories first, then
//! mirrors (a large one's Contents take seconds), each by name, until
//! [`LIMIT`] hits or [`TIME`]. [`AT_ONCE`] searches run at once, half
//! of them at most for one client (every caller not logged in being
//! one, [`super::places`]): anyone may search a public mirror, and one
//! more is answered 503 at once.

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use pkgpod_deb::contents::Search;
use pkgpod_engine::{Kind, RepoInfo};
use serde::Deserialize;
use serde_json::json;

use super::places::{Places, busy};
use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{Error, Result};

/// The most hits an answer has.
pub(crate) const LIMIT: usize = 200;
/// How long a search looks: what it did not reach by then is named as
/// not searched.
const TIME: Duration = Duration::from_secs(20);
/// How many searches run at once, whoever asks (one client: half).
pub(crate) const AT_ONCE: usize = 4;
/// How long one answered 503 for [`AT_ONCE`] is asked to wait.
const RETRY: &str = "5";

/// The searches running, given back as each ends (it runs on, past a
/// client that left).
static RUNNING: Places = Places::new();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContentsQ {
    path: String,
    repo: Option<String>,
    dist: Option<String>,
    arch: Option<String>,
}

/// `path` as it is matched: relative (a leading `/` or `./` dropped),
/// and whether it is matched against the whole path (it has a `/`) or
/// the file's name.
fn pattern(path: &str) -> Result<(String, bool)> {
    let mut p = path.trim();
    while let Some(rest) = p.strip_prefix("./").or_else(|| p.strip_prefix('/')) {
        p = rest;
    }
    if p.is_empty() || p.contains(['\n', '\r']) {
        return Err(Error::Invalid(format!(
            "path {path:?}: give a file's path, or a glob (* for any characters)"
        )));
    }
    Ok((p.to_string(), p.contains('/')))
}

/// Whether `pat` ([`pattern`]) matches `file`, a path as Contents
/// files have them.
fn matches(pat: &str, whole: bool, file: &str) -> bool {
    let s = if whole {
        file
    } else {
        file.rsplit('/').next().unwrap_or(file)
    };
    crate::auth::oidc::glob(pat, s)
}

/// Whether `r` is looked through: a deb hosted repository or mirror.
fn searched(r: &RepoInfo) -> bool {
    r.format == "deb" && matches!(r.kind, Kind::Hosted | Kind::Mirror)
}

/// The packages holding a file of path `path` (a glob: `*` any run of
/// characters; without `/`, of that name in any directory), in the
/// deb repositories the caller may read, or in `repo`; `dist` and
/// `arch` narrow it. Past [`AT_ONCE`] searches running, or half of
/// them the caller's client's, 503 with `Retry-After`.
pub(crate) async fn contents(
    State(app): St,
    Who(c): Who,
    Query(q): Query<ContentsQ>,
) -> Result<Response> {
    let Some(place) = RUNNING.take(&c, AT_ONCE) else {
        let words = format!(
            "searches of packages' files run now ({AT_ONCE} at once, half for one client): \
             ask again later"
        );
        return Ok(busy(&words, RETRY));
    };
    blocking(&app, move |app| {
        let _place = place;
        let (pat, whole) = pattern(&q.path)?;
        let mut repos: Vec<RepoInfo> = match &q.repo {
            Some(n) => {
                let r = app.repo_for(&c, n, Role::Read)?;
                if !searched(&r) {
                    return Err(Error::Invalid(format!(
                        "{n} is not a deb hosted repository or mirror: only their files are searched"
                    )));
                }
                vec![r]
            }
            None => app
                .engine
                .repos()?
                .into_iter()
                .filter(|r| searched(r) && crate::serving::role(app, &c, r).is_some())
                .collect(),
        };
        repos.sort_by(|a, b| {
            (a.kind != Kind::Hosted, &a.name).cmp(&(b.kind != Kind::Hosted, &b.name))
        });
        let m = |f: &str| matches(&pat, whole, f);
        let mut s = Search::new(
            &m,
            q.dist.as_deref(),
            q.arch.as_deref(),
            LIMIT,
            Instant::now() + TIME,
        );
        let mut unsearched = Vec::new();
        for r in &repos {
            if s.more {
                break;
            }
            if s.done() || app.engine.offline(&r.storage).is_some() {
                unsearched.push(r.name.clone());
                continue;
            }
            let res = match r.kind {
                Kind::Hosted => s.hosted(&app.engine, r),
                _ => s.mirror(r),
            };
            if res.is_err() || (s.late && !s.more) {
                unsearched.push(r.name.clone());
            }
        }
        Ok(Json(json!({
            "path": pat,
            "results": s.hits,
            "more": s.more,
            "unsearched": unsearched,
        }))
        .into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_patterns_by_path_glob_and_name() {
        let m = |p: &str, f: &str| {
            let (pat, whole) = pattern(p).unwrap();
            matches(&pat, whole, f)
        };
        assert!(m("/usr/bin/hello", "usr/bin/hello"));
        assert!(m("./usr/bin/hello", "usr/bin/hello"));
        assert!(!m("usr/bin/hello", "usr/bin/hello2"));
        assert!(m("usr/*/hello", "usr/local/bin/hello"));
        assert!(m("hello", "usr/bin/hello"));
        assert!(!m("hello", "usr/share/hello/marker"));
        assert!(m("libhello.so*", "usr/lib/x86_64-linux-gnu/libhello.so.1"));
        assert!(pattern(" / ").is_err());
        assert!(pattern("").is_err());
    }
}
