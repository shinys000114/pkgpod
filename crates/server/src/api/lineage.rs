// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's lineage (`GET /api/v1/repos/{repo}/lineage`): its
//! versions kept, each with its parent, whether it is the current one,
//! and the chain of where it came from, followed across repositories:
//! a promote to the version it took from, a rollback to the version it
//! went back to, a hotfix to its label's version (or the version its
//! files came from), each of those to where it came from in turn; an
//! import's to what it was before the dump. A step into a repository
//! the caller may not read, or to a version kept no more, ends it.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, Query, State};
use pkgpod_engine::{Origin, Version};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking, shown_version, version_json};
use crate::auth::{Caller, Role};
use crate::{App, Result};

#[derive(Deserialize)]
pub(crate) struct LineageQ {
    /// Only this version (a number or label).
    #[serde(default)]
    version: Option<String>,
}

/// Steps of a chain at most.
const CHAIN: usize = 20;

pub(crate) async fn lineage(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<LineageQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let admin = crate::api::admin_of(app, &c, &r);
        let current = app.engine.current(&r)?.map(|v| v.seq);
        let (list, checks) = match &q.version {
            Some(v) => {
                let v = app.engine.resolve(&repo, v)?;
                let checks = app.engine.checks(&repo, Some(v.seq))?;
                (vec![v], checks)
            }
            None => (app.engine.versions(&repo)?, app.engine.checks(&repo, None)?),
        };
        let mut reads = crate::api::Reads::new();
        let versions: Vec<Value> = list
            .into_iter()
            .map(|mut v| {
                shown_version(app, &c, &mut v);
                let chain = chain(app, &c, &repo, &v);
                let mut j = version_json(app, &c, &v, checks.get(&v.seq), &mut reads, admin);
                j["current"] = json!(Some(v.seq) == current);
                j["chain"] = json!(chain);
                j
            })
            .collect();
        Ok(Json(json!({
            "repo": repo,
            "current": current,
            "versions": versions,
        })))
    })
    .await
}

/// Where version `v` of repository `repo` came from, step by step, as
/// caller `c` is shown it (each step's origin through
/// [`shown_version`], which leaves out a repository it may not read).
fn chain(app: &App, c: &Caller, repo: &str, v: &Version) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let (mut at, mut origin) = (repo.to_string(), v.origin.clone());
    seen.insert((at.clone(), v.seq));
    while out.len() < CHAIN {
        let next = match &origin {
            Origin::Promote {
                repo: Some(r),
                version: Some(n),
            } => (r.clone(), *n),
            Origin::Hotfix {
                repo: Some(r),
                from: Some(n),
                ..
            } => (r.clone(), *n),
            Origin::Hotfix { version, .. } | Origin::Rollback { version } => (at.clone(), *version),
            // From a mirror's dist, or before a dump: no version here.
            Origin::Promote { repo: Some(r), .. } => {
                out.push(json!({"repo": r}));
                break;
            }
            Origin::Import { was: Some(w), .. } => {
                out.push(json!({"origin": w}));
                break;
            }
            _ => break,
        };
        if !seen.insert(next.clone()) {
            break;
        }
        let readable = app
            .engine
            .repo(&next.0)
            .is_ok_and(|r| crate::serving::role(app, c, &r).is_some());
        if !readable {
            break;
        }
        let Ok(mut nv) = app.engine.version(&next.0, next.1) else {
            out.push(json!({"repo": next.0, "version": next.1, "kept": false}));
            break;
        };
        shown_version(app, c, &mut nv);
        out.push(json!({
            "repo": next.0,
            "version": nv.seq,
            "created": nv.created,
            "summary": nv.summary,
            "origin": nv.origin,
        }));
        (at, origin) = (next.0, nv.origin);
    }
    out
}
