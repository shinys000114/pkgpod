// SPDX-License-Identifier: AGPL-3.0-only

//! Hotfixes (`POST /api/v1/repos/{repo}/hotfix?on=<label>&as=<label>`):
//! a plan on the version a label names, applied as a version beside the
//! current one (detached: the current one and the rolling labels stay)
//! that gets a label of its own. Its files are uploaded (a raw body or a
//! form, as an upload's, with its params) or, in a JSON body, paths of a
//! hosted repository's version (`{from, version?, paths}`): refused
//! (409, naming them) where that repository does not serve one (a file
//! redacted there, a version quarantined there). With `with_deps`
//! (deb), the packages that meet what its dists leave unmet are pulled
//! too, from that repository's version, or for uploaded files from the
//! repository's current one: of those, only versions available there
//! (not hidden, quarantined or redacted).

use std::collections::{BTreeMap, HashSet};

use axum::Json;
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use pkgpod_engine::tree::{Edit, Entry};
use pkgpod_engine::{RepoInfo, Upload, Version};
use serde::Deserialize;
use serde_json::Value;

use super::{St, Who, blocking, fenced, upload_files, upload_to};
use crate::auth::Role;
use crate::{App, Error, Result};

/// A hotfix's query (an upload's params besides, for uploaded files).
#[derive(Deserialize)]
pub(crate) struct HotfixQ {
    /// The label whose version it is made on.
    on: String,
    /// The label it gets.
    #[serde(rename = "as")]
    label: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    with_deps: Option<String>,
    #[serde(default)]
    apply: Option<String>,
}

/// The query's own names, not an upload's params.
const OWN: [&str; 5] = ["on", "as", "note", "with_deps", "apply"];

/// Where a hotfix's files come from, in a JSON body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HotfixFrom {
    /// A hosted repository of the same format, which the caller reads.
    from: String,
    /// Its version, a number or label; default: its current one.
    #[serde(default)]
    version: Option<String>,
    /// Paths of its state tree.
    paths: Vec<String>,
}

fn yes(v: &Option<String>) -> bool {
    matches!(v.as_deref(), Some("1" | "true" | "yes"))
}

/// What a hotfix is made of.
enum What {
    /// Uploaded, into the store of the repository found then, with
    /// their params.
    Files(Box<RepoInfo>, Vec<Upload>, Value),
    From(HotfixFrom),
}

pub(crate) async fn hotfix(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<HotfixQ>,
    req: Request,
) -> Result<Response> {
    let json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let what = if json {
        match Json::<HotfixFrom>::from_request(req, &()).await {
            Ok(Json(f)) => What::From(f),
            // In the API's envelope, as any body it does not take.
            Err(rejected) => return Ok(rejected.into_response()),
        }
    } else {
        let r = upload_to(&app, &c, &repo).await?;
        let (files, mut params) = upload_files(&app, &c, &r, req).await?;
        if let Value::Object(m) = &mut params {
            for k in OWN {
                m.remove(k);
            }
        }
        What::Files(Box::new(r), files, params)
    };
    let reply = blocking(&app, move |app| {
        let _held = app.hold_names();
        let (r, fence) = app.repo_to_write(&c, &repo)?;
        let reads = super::deps_reads(app, &c, &repo);
        let by = super::actor_of(app, &c, &repo, &reads);
        let with_deps = yes(&q.with_deps);
        if with_deps && r.format != "deb" {
            return Err(Error::Invalid(format!(
                "with_deps: {repo} is a {} repository; dependencies are pulled for deb packages",
                r.format
            )));
        }
        let plan = match what {
            What::Files(found, files, params) => {
                if found.id != r.id {
                    return Err(Error::Conflict(format!(
                        "{repo} was deleted and made again meanwhile; send the hotfix again"
                    )));
                }
                app.engine.check_upload(&r, &params)?;
                let f = app.engine.format(&r.format)?.clone();
                let pull = match with_deps {
                    true => app.engine.current(&r)?.map(|v| (r.clone(), v)),
                    false => None,
                };
                app.engine
                    .plan_hotfix(&repo, &q.on, &q.label, &q.note, by, |cx, e| {
                        let said = f.ingest_batch(cx, &files, &params, e)?;
                        match &pull {
                            Some((src, v)) => Ok(said + &pull_deps(app, &r, e, src, v, &reads)?),
                            None => Ok(said),
                        }
                    })?
            }
            What::From(from) => {
                let src = app.repo_for(&c, &from.from, Role::Read)?;
                if !src.kind.versioned() {
                    return Err(Error::Invalid(format!(
                        "{} is a {}: a hotfix takes paths of a hosted repository's version, or files",
                        src.name,
                        src.kind.as_str()
                    )));
                }
                if from.paths.is_empty() {
                    return Err(Error::Invalid("name the paths of the hotfix".into()));
                }
                let v = match &from.version {
                    Some(v) => app.engine.resolve(&from.from, v)?,
                    None => app
                        .engine
                        .current(&src)?
                        .ok_or_else(|| Error::Invalid(format!("{} has no versions", src.name)))?,
                };
                app.engine
                    .plan_hotfix(&repo, &q.on, &q.label, &q.note, by, |_, e| {
                        let said =
                            app.engine
                                .copy_paths(e, &from.from, Some(v.seq), &from.paths, &r)?;
                        if !with_deps {
                            return Ok(said);
                        }
                        let deps = pull_deps(app, &r, e, &src, &v, &reads)?;
                        // Before a promote's source, which the summary
                        // keeps last.
                        Ok(match pkgpod_engine::promoted_from(&said) {
                            Some((at, _)) => format!("{}{deps}{}", &said[..at], &said[at..]),
                            None => said + &deps,
                        })
                    })?
            }
        };
        fenced(fence.as_ref(), &plan)?;
        app.plan_reply(&c, plan, yes(&q.apply))
    })
    .await?;
    Ok(Json(reply).into_response())
}

/// A dist's packages that may be pulled: each at its path, with its
/// entry.
type Cands = Vec<((String, Entry), pkgpod_deb::deps::Pkg)>;

/// Rounds of pulls at most: a package pulled may need another.
const PULL_ROUNDS: usize = 8;

/// Pulls into `e`, a hotfix of deb repository `r`, from version `v` of
/// `src` the packages that meet what the dists of `e` leave unmet (in
/// the dist of the same name there: the newest available there that
/// meets each, not one hidden, quarantined or redacted), and again for
/// what those need; what it pulled, said. What `r`'s
/// `deps_from` meets is not pulled, of the repositories `reads` names
/// alone (those its caller may read: what it pulls says nothing of
/// another).
fn pull_deps(
    app: &App,
    r: &RepoInfo,
    e: &mut Edit,
    src: &RepoInfo,
    v: &Version,
    reads: &std::collections::BTreeSet<String>,
) -> pkgpod_engine::Result<String> {
    use pkgpod_deb::deps::{best, tree_pkgs, unmet_in};
    let leaves = app.engine.objects().walk(&v.root, "dists")?;
    let f = app.engine.format(&src.format)?.clone();
    let states = app.engine.states(src.id)?;
    let redacted: HashSet<pkgpod_base::Digest> = app
        .engine
        .redactions(src.id)?
        .into_iter()
        .map(|x| x.sha256)
        .collect();
    let mut by_dist: BTreeMap<String, Cands> = BTreeMap::new();
    for (path, entry, p) in tree_pkgs(leaves) {
        if matches!(&entry, Entry::Blob { sha256, .. } if redacted.contains(sha256))
            || f.catalog(&path, &entry)
                .is_some_and(|it| states.contains_key(&(it.name, it.version)))
        {
            continue;
        }
        let d = path.split('/').nth(1).unwrap_or("").to_string();
        by_dist.entry(d).or_default().push(((path, entry), p));
    }
    let mut pulled = Vec::new();
    for _ in 0..PULL_ROUNDS {
        let mut picked: Vec<(String, Entry)> = Vec::new();
        for (d, m) in unmet_in(&app.engine, r, e, Some(reads))? {
            let Some(((path, entry), p)) = by_dist.get(&d).and_then(|c| best(c, &m.needs, &m.arch))
            else {
                continue;
            };
            if picked.iter().any(|(x, _)| x == path) || e.get(path)?.is_some() {
                continue;
            }
            picked.push((path.clone(), entry.clone()));
            pulled.push(format!("{} {}", p.name, p.version));
        }
        if picked.is_empty() {
            break;
        }
        app.engine.copy_entries(e, src, &picked, r)?;
    }
    Ok(match pulled.len() {
        0 => String::new(),
        n => format!(
            " with {n} {} pulled: {}",
            if n == 1 { "dependency" } else { "dependencies" },
            pulled.join(", ")
        ),
    })
}
