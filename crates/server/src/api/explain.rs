// SPDX-License-Identifier: AGPL-3.0-only

//! Why a repository does not serve a package's versions, or serves them
//! in part, in one place (`GET /api/v1/repos/{repo}/explain?name=N
//! [&version=V]`, `pkgpod explain REPO NAME[@VERSION]`), to a reader of
//! the repository: for each version (or the one asked) its reasons,
//! each a kind and a sentence: its state (hidden, quarantined), a
//! proxy's cooldown, its files redacted, the held changes that would
//! add it; and of the name, a proxy's refusal of a name published here
//! or its `include` and `exclude` leave out, a hosted repository's
//! claim, `publish_rules` and a name fetched upstream first. Through a
//! group: which member answers for the name, as the group would
//! ([`crate::serving::group::which`]), and that member's reasons.
//!
//! A sentence is what a client is told (a 403's or a 410's words, as
//! the serving code says them), but a cooldown's, said in words with
//! the time it opens (its 403 says that time as machines read it). Who
//! set a state and when, why a version
//! is hidden, a cooldown's times and the held changes are its
//! repository's admins' alone (a member's, through a group). Nothing is
//! written and no upstream is asked.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use pkgpod_base::Digest;
use pkgpod_engine::{Format, Kind, RepoInfo};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::{Caller, Role};
use crate::serving::group::{Source, Which};
use crate::serving::{cooldown, withheld};
use crate::{App, Error, Result};

/// What explain says of version `version` of package `name` that a
/// cooldown holds back until `at`: in words, with the time in UTC.
fn held_until(name: &str, version: &str, at: i64) -> String {
    let when = jiff::Timestamp::from_second(at)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| at.to_string());
    format!("{name} {version} is held back by the cooldown until {when}")
}

#[derive(Deserialize)]
pub(crate) struct ExplainQ {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
}

/// Why repository `repo` does not serve package `name`'s versions (or
/// version `version`), as its reader `c` may be told.
pub(crate) async fn explain(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ExplainQ>,
) -> Result<Json<Value>> {
    let name = q.name.trim().to_string();
    if name.is_empty() {
        return Err(Error::field("name", "the package's name"));
    }
    let version = q
        .version
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let c2 = c.clone();
    let r = blocking(&app, move |app| app.repo_for(&c2, &repo, Role::Read)).await?;
    let out = match r.kind {
        Kind::Group => group(&app, &c, &r, &name, version.as_deref()).await?,
        _ => one(&app, &c, &r, &name, version.as_deref()).await?,
    };
    Ok(Json(out))
}

/// [`explain`] of a hosted repository, a proxy or a mirror.
async fn one(
    app: &Arc<App>,
    c: &Caller,
    r: &RepoInfo,
    asked: &str,
    version: Option<&str>,
) -> Result<Value> {
    // As the proxy answers a client: the publishing repository named to
    // who may read it.
    let published = match r.kind {
        Kind::Proxy => crate::serving::proxy::published_here(app, r, Some(c), asked).await,
        _ => None,
    };
    let (c, r) = (c.clone(), r.clone());
    let (asked, version) = (asked.to_string(), version.map(String::from));
    blocking(app, move |app| {
        explained(app, &c, &r, &asked, version.as_deref(), published)
    })
    .await
}

/// A package version's state row: its state, why, who and when.
struct StateRow {
    state: String,
    reason: String,
    actor: String,
    at: i64,
}

/// [`one`], off the async threads, `published` the proxy's refusal of
/// the name.
fn explained(
    app: &App,
    c: &Caller,
    r: &RepoInfo,
    asked: &str,
    version: Option<&str>,
    published: Option<String>,
) -> Result<Value> {
    let admin = crate::serving::role(app, c, r) == Some(Role::Admin);
    let f = app.engine.format(&r.format)?;
    let key = f.name_key(asked).filter(|k| !k.is_empty());
    // A proxy's states and first sights name a package in its format's
    // key; a hosted repository's as its catalog spells it.
    let name = match r.kind {
        Kind::Proxy => key.clone().unwrap_or_else(|| asked.to_string()),
        _ => spelled(app, r, asked, &**f)?,
    };
    let states = states_of(app, r, &name)?;
    let mut about = Vec::new();
    let mut known = BTreeSet::new();
    match r.kind {
        Kind::Proxy => {
            about.extend(filtered(r, asked, key.as_deref(), &**f));
            if let Some(by) = published {
                about.push(json!({
                    "kind": "published_here",
                    "says": format!("{by}: {} does not fetch {name} (404)", r.name),
                    "status": 404,
                }));
            }
            known.extend(app.engine.first_seen(r.id, &name)?.into_keys());
        }
        _ => {
            known.extend(catalog_versions(app, r, &name)?);
            if r.kind == Kind::Hosted
                && let Some(k) = &key
            {
                about.extend(names(app, c, r, &name, k, &**f)?);
            }
        }
    }
    known.extend(states.keys().cloned());
    // Held changes: their admins'.
    let held = match admin && r.kind == Kind::Hosted {
        true => held_of(app, r, &name, &**f)?,
        false => Vec::new(),
    };
    known.extend(held.iter().map(|(v, _)| v.clone()));
    let back = match r.kind {
        Kind::Proxy => cooldown::held_back(app, r, &name),
        _ => BTreeMap::new(),
    };
    let list: Vec<String> = match version {
        Some(v) => vec![v.to_string()],
        None => known.iter().cloned().collect(),
    };
    let mut versions = Vec::new();
    for v in &list {
        let mut rs = Vec::new();
        if let Some(st) = states.get(v) {
            rs.push(state_reason(app, r, &name, v, st, admin));
        }
        if let Some((fs, at)) = back.get(v) {
            let mut x = json!({
                "kind": "cooldown",
                "says": held_until(&name, v, *at),
                "status": 403,
                "opens": at,
            });
            if admin {
                x["first_seen"] = json!(fs.at);
                let upstream = cooldown::go_time(app, r, &name, v)
                    .or((fs.since > 0 && fs.since != fs.at).then_some(fs.since));
                x["upstream"] = json!(upstream);
            }
            rs.push(x);
        }
        for (path, sha, why) in redacted(app, r, asked, &name, v)? {
            let mut x = json!({
                "kind": "redacted",
                "says": format!("{path}: {why}"),
                "status": 410,
                "path": path,
            });
            if admin {
                x["sha256"] = json!(sha.hex());
            }
            rs.push(x);
        }
        for (_, h) in held.iter().filter(|(hv, _)| hv == v) {
            rs.push(h.clone());
        }
        if version.is_some() && rs.is_empty() && !known.contains(v) {
            let says = match r.kind {
                Kind::Proxy => format!(
                    "{} has not seen {name} {v}: its upstream is asked for it when a client asks",
                    r.name
                ),
                _ => format!("{} has no {name} {v}", r.name),
            };
            rs.push(json!({"kind": "not_here", "says": says}));
        }
        versions.push(json!({"version": v, "reasons": rs}));
    }
    Ok(json!({
        "repo": r.name,
        "kind": r.kind.as_str(),
        "format": r.format,
        "name": name,
        "admin": admin,
        "about": about,
        "versions": versions,
        "members": [],
    }))
}

/// Why proxy `r` does not ask its upstream for package `asked` (`key`
/// in its format's key), as its serving does
/// ([`crate::serving::proxy`]'s name filter): its `exclude` names it, or
/// its `include` names others only. A client is answered 404.
fn filtered(r: &RepoInfo, asked: &str, key: Option<&str>, f: &dyn Format) -> Option<Value> {
    let names = pkgpod_proto::group::Names::of(r, &|n| f.name_key(n));
    let k = key.unwrap_or(asked);
    if names.asks(k) {
        return None;
    }
    let (kind, says) = match pkgpod_proto::group::matches(&names.exclude, k) {
        true => (
            "excluded",
            format!(
                "{} never asks its upstream for {asked}: its exclude names it (404)",
                r.name
            ),
        ),
        false => (
            "not_included",
            format!(
                "{} asks its upstream only for the names its include names, not {asked} (404)",
                r.name
            ),
        ),
    };
    Some(json!({"kind": kind, "says": says, "status": 404}))
}

/// Package `asked` as hosted repository (or mirror) `r` spells it: as
/// asked where it has it so (its catalog, states or first sights), else
/// the first of its names in `f`'s key that is the same, else as asked.
fn spelled(app: &App, r: &RepoInfo, asked: &str, f: &dyn Format) -> Result<String> {
    const NAMES: &str = "SELECT name FROM catalog WHERE repo = ?1
         UNION SELECT name FROM pkg_state WHERE repo = ?1
         UNION SELECT name FROM first_seen WHERE repo = ?1";
    let Some(want) = f.name_key(asked).filter(|k| !k.is_empty()) else {
        return Ok(asked.to_string());
    };
    let there = app.db.read(|c| {
        c.prepare_cached(&format!("SELECT 1 FROM ({NAMES}) WHERE name = ?2"))?
            .exists(params![r.id, asked])
    })?;
    if there {
        return Ok(asked.to_string());
    }
    let names: Vec<String> = app.db.read(|c| {
        let mut st = c.prepare_cached(&format!("{NAMES} ORDER BY 1"))?;
        st.query_map([r.id], |x| x.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    Ok(names
        .into_iter()
        .find(|n| f.name_key(n).as_deref() == Some(want.as_str()))
        .unwrap_or_else(|| asked.to_string()))
}

/// The state rows of package `name` of repository `r`, by version.
fn states_of(app: &App, r: &RepoInfo, name: &str) -> Result<BTreeMap<String, StateRow>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT version, state, reason, actor, at FROM pkg_state
             WHERE repo = ?1 AND name = ?2",
        )?;
        st.query_map(params![r.id, name], |x| {
            Ok((
                x.get(0)?,
                StateRow {
                    state: x.get(1)?,
                    reason: x.get(2)?,
                    actor: x.get(3)?,
                    at: x.get(4)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()
    })?)
}

/// The versions of package `name` the current version of `r` lists.
fn catalog_versions(app: &App, r: &RepoInfo, name: &str) -> Result<BTreeSet<String>> {
    Ok(app.db.read(|c| {
        let mut st =
            c.prepare_cached("SELECT DISTINCT version FROM catalog WHERE repo = ?1 AND name = ?2")?;
        st.query_map(params![r.id, name], |x| x.get(0))?
            .collect::<rusqlite::Result<BTreeSet<String>>>()
    })?)
}

/// Version `v` of package `name`'s state `st`, as a reason: the words a
/// client is refused a quarantined version's file with; who set it,
/// when and why to an admin.
fn state_reason(app: &App, r: &RepoInfo, name: &str, v: &str, st: &StateRow, admin: bool) -> Value {
    let mut x = match st.state.as_str() {
        "quarantined" => {
            let says = withheld::check(app, r, "", None, None, Some((name, v)))
                .map(|(_, why)| why)
                .unwrap_or_else(|| format!("{name} {v} is quarantined"));
            json!({"kind": "quarantined", "says": says, "status": 403})
        }
        _ => json!({
            "kind": "hidden",
            "says": format!("{name} {v} is hidden: left out of the indexes, its files still served"),
        }),
    };
    if admin {
        x["reason"] = json!(st.reason);
        x["actor"] = json!(st.actor);
        x["at"] = json!(st.at);
    }
    x
}

/// The redacted files of version `v` of package `name` (`asked` as a
/// client named it) of `r`: their paths in its current version (a
/// proxy's cache), sha256 and the 410's words.
fn redacted(
    app: &App,
    r: &RepoInfo,
    asked: &str,
    name: &str,
    v: &str,
) -> Result<Vec<(String, Digest, String)>> {
    if !withheld::applies(r) {
        return Ok(Vec::new());
    }
    let q = match r.kind {
        Kind::Proxy => {
            "SELECT path, sha256 FROM cache WHERE repo = ?1 AND name IN (?2, ?3)
               AND version = ?4 AND sha256 IS NOT NULL ORDER BY path"
        }
        _ => {
            "SELECT path, sha256 FROM catalog WHERE repo = ?1 AND name IN (?2, ?3)
               AND version = ?4 AND sha256 IS NOT NULL ORDER BY path"
        }
    };
    let files: Vec<(String, Digest)> = app.db.read(|c| {
        let mut st = c.prepare_cached(q)?;
        st.query_map(params![r.id, name, asked, v], |x| {
            Ok((x.get(0)?, x.get(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    Ok(files
        .into_iter()
        .filter_map(|(path, sha)| {
            let (st, why) = withheld::check(app, r, &path, Some(&sha), None, None)?;
            (st == StatusCode::GONE).then_some((path, sha, why))
        })
        .collect())
}

/// The held changes of hosted repository `r` that would add a version
/// of package `name` (in `f`'s key the same), each as a reason of that
/// version.
fn held_of(app: &App, r: &RepoInfo, name: &str, f: &dyn Format) -> Result<Vec<(String, Value)>> {
    let key = |n: &str| f.name_key(n).filter(|k| !k.is_empty());
    let want = key(name);
    let mut out = Vec::new();
    for h in app.engine.held_changes(r.id)? {
        for (n, v) in &h.items {
            if n != name && (want.is_none() || key(n) != want) {
                continue;
            }
            let message = h.verdicts["message"].as_str().unwrap_or("");
            let says = match message {
                "" => format!("held change {} would add it", h.id),
                m => format!("held change {} would add it: {m}", h.id),
            };
            out.push((
                v.clone(),
                json!({
                    "kind": "held",
                    "says": says,
                    "id": h.id,
                    "actor": h.actor,
                    "created": h.created,
                    "expires": h.expires,
                }),
            ));
        }
    }
    Ok(out)
}

/// What hosted repository `r`'s settings and names say of package
/// `name` (`key` in its format's key): claimed, published here (its
/// format's proxies fetch it not), a new name `publish_rules` give its
/// admins, or one a proxy fetched upstream first (to be claimed first).
fn names(
    app: &App,
    c: &Caller,
    r: &RepoInfo,
    name: &str,
    key: &str,
    f: &dyn Format,
) -> Result<Vec<Value>> {
    let via: Option<String> = app.db.read(|x| {
        x.query_row(
            "SELECT via FROM names WHERE repo = ?1 AND name = ?2",
            params![r.id, key],
            |row| row.get(0),
        )
        .optional()
    })?;
    let protects = r
        .settings
        .get("protect_names")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut out = Vec::new();
    if via.as_deref() == Some("claim") {
        out.push(json!({
            "kind": "claimed",
            "says": format!(
                "{name} is claimed for {}: its first upload is let through though a proxy of {} fetched it upstream first",
                r.name, r.format
            ),
        }));
    }
    if protects && matches!(via.as_deref(), Some("upload" | "claim")) {
        out.push(json!({
            "kind": "published_here",
            "says": format!(
                "Proxies of {} do not fetch {name}: it is published here (protect_names)",
                r.format
            ),
        }));
    }
    if via.is_some() {
        return Ok(out);
    }
    if let Some(p) = publish_rule(f, &r.settings, key) {
        out.push(json!({
            "kind": "publish_rules",
            "says": format!(
                "{name} is a new name in {}, whose publish_rules ({p}) give it to its admins: an admin publishes it first",
                r.name
            ),
        }));
    }
    if protects {
        let first: Option<String> = app.db.read(|x| {
            x.query_row(
                "SELECT r.name FROM repos r
                 WHERE r.format = ?1 AND r.kind = 'proxy'
                   AND EXISTS (SELECT 1 FROM first_seen f WHERE f.repo = r.id AND f.name = ?2)
                 ORDER BY r.name LIMIT 1",
                params![r.format, key],
                |row| row.get(0),
            )
            .optional()
        })?;
        if let Some(proxy) = first {
            let shown = app
                .engine
                .repo(&proxy)
                .is_ok_and(|p| crate::serving::role(app, c, &p).is_some());
            let who = match shown {
                true => proxy,
                false => format!("a proxy of {}", r.format),
            };
            out.push(json!({
                "kind": "upstream_first",
                "says": format!(
                    "{name} came from upstream first ({who} has fetched it): to publish it here, claim it first (pkgpod names claim {} {name})",
                    r.name
                ),
            }));
        }
    }
    Ok(out)
}

/// The pattern of `publish_rules` in `settings` that package `key` (in
/// `f`'s key) matches, as it is written: a name, or a prefix ending in
/// `*` (compared in the key, as the engine compares them).
fn publish_rule(f: &dyn Format, settings: &Value, key: &str) -> Option<String> {
    let canon = |p: &str| match p.strip_suffix('*') {
        Some(pre) => {
            let k = f
                .name_key(&format!("{pre}x"))
                .and_then(|k| k.strip_suffix('x').map(str::to_string))
                .unwrap_or_else(|| pre.to_string());
            format!("{k}*")
        }
        None => f.name_key(p).unwrap_or_else(|| p.to_string()),
    };
    settings
        .get("publish_rules")?
        .as_array()?
        .iter()
        .filter_map(|x| x.get("pattern")?.as_str())
        .map(str::trim)
        .find(|p| {
            let c = canon(p);
            match c.strip_suffix('*') {
                Some(pre) => key.starts_with(pre),
                None => c == key,
            }
        })
        .map(String::from)
}

/// [`explain`] of group `g`: which member answers for package `name`,
/// as the group would, and that member's reasons, where `c` may see it.
async fn group(
    app: &Arc<App>,
    c: &Caller,
    g: &RepoInfo,
    name: &str,
    version: Option<&str>,
) -> Result<Value> {
    let (app2, c2, g2) = (app.clone(), c.clone(), g.clone());
    let admin = blocking(app, move |_| {
        Ok(crate::serving::role(&app2, &c2, &g2) == Some(Role::Admin))
    })
    .await?;
    let mut out = json!({
        "repo": g.name,
        "kind": g.kind.as_str(),
        "format": g.format,
        "name": name,
        "admin": admin,
        "about": [],
        "versions": [],
        "members": [],
    });
    let Some(w) = crate::serving::group::which(app, g, name).await else {
        out["about"] = json!([{
            "kind": "group",
            "says": format!(
                "{} answers its members' paths, not package names: explain {name} at a member",
                g.name
            ),
        }]);
        return Ok(out);
    };
    let (app2, c2, g2, n2) = (app.clone(), c.clone(), g.clone(), name.to_string());
    let (says, member) = blocking(app, move |_| {
        let (says, at) = which_words(&app2, &c2, &g2, &n2, &w);
        let m = at.map(|m| app2.engine.repo(&m)).transpose()?;
        Ok((says, m))
    })
    .await?;
    out["about"] = json!([{
        "kind": "group",
        "says": says,
        "member": member.as_ref().map(|m| &m.name),
    }]);
    if let Some(m) = member {
        out["members"] = json!([one(app, c, &m, name, version).await?]);
    }
    Ok(out)
}

/// Where package `name` comes from through group `g`, as [`which`]
/// found (`w`), in a sentence for `c`: its members named where `c` sees
/// them ([`crate::serving::group::sees_member`]). And the member found,
/// where `c` sees it.
///
/// [`which`]: crate::serving::group::which
fn which_words(
    app: &App,
    c: &Caller,
    g: &RepoInfo,
    name: &str,
    w: &Which,
) -> (String, Option<String>) {
    let seen = |i: usize| crate::serving::group::sees_member(app, c, g, &w.members[i].0);
    let named = |i: usize| match seen(i) {
        true => w.members[i].0.clone(),
        false => "a member you may not see".to_string(),
    };
    let not: Vec<String> = w
        .not
        .iter()
        .filter(|i| seen(**i))
        .map(|i| named(*i))
        .collect();
    let rest = match not.len() {
        0 => ".".to_string(),
        1 => format!(" ({} has no {name}).", not[0]),
        _ => format!(" ({} have no {name}).", not.join(", ")),
    };
    let (says, at) = match w.source {
        Source::Has(i) if w.members[i].1 == Kind::Proxy => (
            format!("{name} comes from {}, which keeps it{rest}", named(i)),
            Some(i),
        ),
        Source::Has(i) => (format!("{name} comes from {}{rest}", named(i)), Some(i)),
        Source::Upstream(i) => (
            format!(
                "{name} comes from {}, which asks its upstream when someone installs it{rest}",
                named(i)
            ),
            Some(i),
        ),
        Source::Offline(i) => (
            format!(
                "{name} comes from nowhere now: {} is offline and has not kept it{rest}",
                named(i)
            ),
            Some(i),
        ),
        Source::NotFound => (format!("No member of {} has {name}.", g.name), None),
        Source::Blocked => (format!("{} blocks {name}.", g.name), None),
        Source::Held => (
            format!(
                "{name} is one of {}'s own, which no hosted member has now: it never comes from a proxy.",
                g.name
            ),
            None,
        ),
        Source::Reserved => (
            format!(
                "{} keeps {name} for its own members: it never comes from a proxy.",
                g.name
            ),
            None,
        ),
    };
    (
        says,
        at.filter(|i| seen(*i)).map(|i| w.members[i].0.clone()),
    )
}
