// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's first sights of its upstream's versions, and its cooldown:
//! the versions published upstream fewer than `cooldown_days` ago are
//! left out of the documents its clients read and their files refused
//! (403, saying when they open), except the names `cooldown_exempt`
//! matches. A malicious release is mostly caught within days; a team
//! that waits that long installs none.
//!
//! A version's time is the upstream's publish time where its metadata
//! says one (npm's `time`, PyPI's `upload-time`), else when the proxy
//! first saw it ([`pkgpod_engine::Engine::saw_versions`]). Go's times
//! are its authors' (a commit's): they count in a module's first
//! document alone (and a version of it is as old as its `.info`, where
//! that file is kept), any later version from when the proxy saw it. A
//! module whose list is empty (it has pseudo-versions only) is first
//! seen by the first version asked of it, as old as its commit. A
//! PyPI file is dated by its own `upload-time` too: one added to an old
//! release is left out of its page and refused while it is new. The
//! versions a proxy's states hide or quarantine are left out of the same
//! documents ([`crate::serving::withheld`]). Names are in the format's
//! key ([`pkgpod_engine::Format::name_key`]), as a proxy's states name
//! them.
//!
//! What a cooldown reads it reads whole or not at all: where its rows
//! cannot be read or written, a document or a file it might hold back
//! is answered 503, never served ([`closed`]).
//!
//! An OCI proxy has no cooldown, but its first sights of an image's
//! tags are recorded as it keeps their manifests: a name a proxy saw
//! upstream first is not published here unclaimed (as any format's).
//! So is any package's, cooldown or none, once a proxy served a file of
//! one of its versions by its path, its document read or not (a Maven
//! jar a pom pins, a go module's `.mod`, an OCI manifest by its digest:
//! [`saw_name`]).
//!
//! A repository admin opens a version before its cooldown ends by making
//! it available (`pkgpod state set REPO NAME@VERSION available`,
//! [`open_early`]): its first sight is marked opened
//! ([`pkgpod_engine::first_seen::OPENED_EARLY`]), which no cooldown
//! holds back.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use axum::response::Response;
use pkgpod_base::percent::{percent_decode, percent_encode};
use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_engine::{FirstSeen, RepoInfo};
use pkgpod_proto::group::{canon_pattern, matches};
use pkgpod_proto::rules::Asked;
use serde_json::Value;

use crate::App;

/// Seconds in a day.
const DAY: i64 = 86_400;

/// Package `name` of proxy `r` in its format's key (as it is where the
/// format keeps none).
pub(crate) fn key_of(app: &App, r: &RepoInfo, name: &str) -> String {
    app.engine
        .format(&r.format)
        .ok()
        .and_then(|f| f.name_key(name))
        .filter(|k| !k.is_empty())
        .unwrap_or_else(|| name.to_string())
}

/// What a client is told where a proxy's cooldown could not be read.
const UNREAD: &str = "the proxy's cooldown could not be read; try again later";

/// A proxy's cooldown that could not be read or written (logged where
/// it was): what it might hold back is not served ([`Closed::answer`]).
#[derive(Debug)]
pub(crate) struct Closed;

impl Closed {
    /// Proxy `r`'s answer: 503, saying so.
    pub(crate) fn answer(&self, r: &RepoInfo) -> Response {
        crate::serving::withheld::refuse_in(r, StatusCode::SERVICE_UNAVAILABLE, UNREAD)
    }
}

/// What proxy `r`'s cooldown reads (`what`), not read or written (`e`,
/// logged).
pub(crate) fn closed(r: &RepoInfo, what: &str, e: impl std::fmt::Display) -> Closed {
    tracing::error!("{}: {what}: {e}", r.name);
    Closed
}

/// Whether proxy `r`'s upstream dates its versions by their authors'
/// times (go's `.info`, `@latest`), not its own.
fn authored(r: &RepoInfo) -> bool {
    r.format == "go"
}

/// A proxy's cooldown.
struct Cooldown {
    secs: i64,
    /// Its `cooldown_exempt`, in the format's key.
    exempt: Vec<String>,
}

impl Cooldown {
    /// Proxy `r`'s, where it has one (of a format whose cooldown holds
    /// versions back: [`COOLDOWN_FORMATS`]).
    fn of(app: &App, r: &RepoInfo) -> Option<Cooldown> {
        let days = r
            .settings
            .get("cooldown_days")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if days <= 0 || !COOLDOWN_FORMATS.contains(&r.format.as_str()) {
            return None;
        }
        let f = app.engine.format(&r.format).ok();
        let key = |n: &str| f.as_ref().and_then(|f| f.name_key(n));
        let exempt = r
            .setting_list("cooldown_exempt")
            .iter()
            .map(|p| canon_pattern(p, &key))
            .collect();
        Some(Cooldown {
            secs: days.saturating_mul(DAY),
            exempt,
        })
    }

    /// Whether it holds package `key` back.
    fn holds(&self, key: &str) -> bool {
        !matches(&self.exempt, key)
    }
}

/// Records the versions that document `row` of proxy `r`, just kept,
/// lists, as its format's rules read them: those not seen before are
/// first seen now. An OCI proxy's tag, its manifest kept, is its
/// image's version so seen. Logged where it fails (a name none of whose
/// sights is written has them written as they are read: [`sights`]).
/// Blocks.
pub(crate) fn saw(app: &App, r: &RepoInfo, row: &CacheRow) {
    let _ = record(app, r, row);
}

/// The packages proxies saw by a file of a version alone, each written
/// as seen once ([`saw_pinned`]): by the repository's id and the
/// package's key.
#[derive(Default)]
pub(crate) struct Pinned(std::sync::Mutex<std::collections::HashSet<(i64, String)>>);

/// Packages [`Pinned`] keeps at most: past that, it forgets them all.
const PINNED_KEPT: usize = 4096;

impl Pinned {
    fn has(&self, at: &(i64, String)) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(at)
    }

    fn keep(&self, at: (i64, String)) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= PINNED_KEPT {
            m.clear();
        }
        m.insert(at);
    }
}

/// Records that proxy `r` saw package `name` upstream, as it serves a
/// file of one of its versions by its path, its document read or not
/// (what a lock file or a pin asks for: a Maven artifact's jar, a go
/// module's `.mod` and `.zip`, an OCI image's manifest by its digest):
/// the name alone where none of its sights is written
/// ([`pkgpod_engine::Engine::saw_name`]), which dates no version (a
/// cooldown reads the package's document itself). So a hosted
/// repository publishes a package fetched upstream first only once it
/// claims it. Of a format with no package names (files), nothing. Asks
/// its upstream nothing; written once a name, what is written kept
/// ([`Pinned`]). Logged where it fails. Blocks on a name not kept.
pub(crate) fn saw_name(app: &App, r: &RepoInfo, name: &str) {
    let Some(key) = app
        .engine
        .format(&r.format)
        .ok()
        .and_then(|f| f.name_key(name))
        .filter(|k| !k.is_empty())
    else {
        return;
    };
    let at = (r.id, key);
    if app.pinned.has(&at) {
        return;
    }
    match app.engine.saw_name(at.0, &at.1) {
        Ok(_) => app.pinned.keep(at),
        Err(e) => tracing::warn!("{}: the first sight of {}: {e}", r.name, at.1),
    }
}

/// [`saw_name`], off the async threads where the name is not kept.
pub(crate) async fn saw_pinned(app: &std::sync::Arc<App>, r: &RepoInfo, name: &str) {
    let key = key_of(app, r, name);
    if name.is_empty() || app.pinned.has(&(r.id, key)) {
        return;
    }
    let (app, r, name) = (app.clone(), r.clone(), name.to_string());
    let _ = pkgpod_proto::client::spawn_blocking(move || saw_name(&app, &r, &name)).await;
}

/// The versions document `row` of proxy `r` lists, as its format's
/// rules read them, each with its upstream time where it says one: none
/// where it is no document of a package's versions, or not read.
fn listed(r: &RepoInfo, row: &CacheRow) -> Option<Vec<(String, Option<i64>)>> {
    if row.kind != CacheKind::Meta || row.name.is_empty() {
        return None;
    }
    let sha = row.sha256?;
    if r.format == "oci" {
        return (!row.version.is_empty()).then(|| vec![(row.version.clone(), None)]);
    }
    let rules = crate::registry::get().proxy_rules(&r.format)?;
    let a = Asked {
        path: row.path.clone(),
        kind: row.kind,
        name: row.name.clone(),
        version: row.version.clone(),
        count: false,
        url: None,
        expect: None,
    };
    let bytes = std::fs::read(r.store().path(&sha)).ok()?;
    rules.versions(&a, &bytes)
}

/// [`saw`]: [`Closed`] where the sights cannot be written.
fn record(app: &App, r: &RepoInfo, row: &CacheRow) -> Result<(), Closed> {
    let Some(vs) = listed(r, row) else {
        return Ok(());
    };
    let key = key_of(app, r, &row.name);
    app.engine
        .saw_versions(r.id, &key, &vs, authored(r))
        .map(drop)
        .map_err(|e| closed(r, &format!("first sights of {key}"), e))
}

/// The first sights of package `key` of proxy `r`; where it has none,
/// written first from its document kept at `doc`, if it is (one whose
/// sights were not written as it was kept). [`Closed`] where they
/// cannot be read or written.
fn sights(
    app: &App,
    r: &RepoInfo,
    key: &str,
    doc: Option<&str>,
) -> Result<BTreeMap<String, FirstSeen>, Closed> {
    let unread = |e: &dyn std::fmt::Display| closed(r, &format!("first sights of {key}"), e);
    let seen = app.engine.first_seen(r.id, key).map_err(|e| unread(&e))?;
    let Some(doc) = doc.filter(|_| seen.is_empty()) else {
        return Ok(seen);
    };
    let Some(row) = app.engine.cache_row(r.id, doc).map_err(|e| unread(&e))? else {
        return Ok(seen);
    };
    record(app, r, &row)?;
    app.engine.first_seen(r.id, key).map_err(|e| unread(&e))
}

/// Whether proxy `r` keeps the document of a package at `doc`, read,
/// and it lists no version: its upstream has the package, with nothing
/// listed to see (a go module that has only pseudo-versions, its
/// `@v/list` empty). [`Closed`] where its row cannot be read.
fn lists_none(app: &App, r: &RepoInfo, doc: Option<&str>) -> Result<bool, Closed> {
    let Some(doc) = doc else {
        return Ok(false);
    };
    let row = app
        .engine
        .cache_row(r.id, doc)
        .map_err(|e| closed(r, &format!("{doc} could not be read"), e))?;
    Ok(row
        .and_then(|row| listed(r, &row))
        .is_some_and(|vs| vs.is_empty()))
}

/// The path of the document of the package of file `a` of proxy `r`, as
/// the proxy reads it before the file (a maven file's is its artifact's
/// metadata, beside the directory its version is in).
pub(crate) fn doc_of(r: &RepoInfo, a: &Asked) -> Option<String> {
    let rules = crate::registry::get().proxy_rules(&r.format)?;
    let dir = match r.format.as_str() {
        "maven" => a.path.rsplitn(3, '/').nth(2)?.to_string(),
        _ => a.name.clone(),
    };
    rules.name_doc(&dir)
}

/// The time go's `.info` beside file `path` (a path under a module's
/// `@v/`, its list, or its `@latest`, as a request's path is encoded)
/// says version `version` (as its list names it) was made at, where
/// proxy `r` keeps that file: at the version's escaped name (go's '!'
/// before each capital). None where it keeps none, or none it can read;
/// [`Closed`] where its row cannot be read.
fn go_info_time(app: &App, r: &RepoInfo, path: &str, version: &str) -> Result<Option<i64>, Closed> {
    let dir = if let Some(d) = path.strip_suffix("@latest") {
        format!("{d}@v/")
    } else {
        let Some((d, _)) = path.rsplit_once("/@v/") else {
            return Ok(None);
        };
        format!("{d}/@v/")
    };
    let file = percent_encode(&pkgpod_go::escape(version));
    let row = app
        .engine
        .cache_row(r.id, &format!("{dir}{file}.info"))
        .map_err(|e| closed(r, &format!("the .info of {version}"), e))?;
    let Some(sha) = row.and_then(|row| row.sha256) else {
        return Ok(None);
    };
    Ok(std::fs::read(r.store().path(&sha))
        .ok()
        .and_then(|b| pkgpod_go::rules::info_time(&b)))
}

/// When version `version` of a package of proxy `r`, first seen as
/// `fs` says, opens under `c`: none where it is open now. A go version
/// of the module's first document (counted from 0, or from `@latest`'s
/// time, before the proxy first saw it) is as old as its `.info` says,
/// where that is kept beside `path` (read only where the proxy first saw
/// it within the cooldown: one published before that opened before it);
/// any other counts from its first sight at the earliest
/// ([`pkgpod_engine::Engine::saw_versions`]).
fn opens(
    app: &App,
    r: &RepoInfo,
    c: &Cooldown,
    path: &str,
    version: &str,
    fs: FirstSeen,
    now: i64,
) -> Result<Option<i64>, Closed> {
    if fs.opened_early() {
        return Ok(None);
    }
    let mut since = fs.since;
    if r.format == "go"
        && fs.since < fs.at
        && fs.at.saturating_add(c.secs) > now
        && let Some(t) = go_info_time(app, r, path, version)?
    {
        since = t;
    }
    let at = since.saturating_add(c.secs);
    Ok((at > now).then_some(at))
}

/// [`opens`] where nothing is answered (what a page or `explain` says):
/// a `.info` that could not be read is not read.
fn opens_said(
    app: &App,
    r: &RepoInfo,
    c: &Cooldown,
    path: &str,
    version: &str,
    fs: FirstSeen,
    now: i64,
) -> Option<i64> {
    opens(app, r, c, path, version, fs, now).unwrap_or_else(|_| {
        let at = fs.since.saturating_add(c.secs);
        (!fs.opened_early() && at > now).then_some(at)
    })
}

/// The files of PyPI project `name` that proxy `r` keeps its page of
/// (at `page`, as a request's path is encoded), each with its own
/// upload time where the page says it: none where the page is not kept
/// or not read; [`Closed`] where its row cannot be read.
fn pypi_files(
    app: &App,
    r: &RepoInfo,
    page: &str,
) -> Result<BTreeMap<String, Option<i64>>, Closed> {
    let row = app
        .engine
        .cache_row(r.id, page)
        .map_err(|e| closed(r, &format!("{page} could not be read"), e))?;
    let Some(sha) = row.and_then(|row| row.sha256) else {
        return Ok(BTreeMap::new());
    };
    Ok(std::fs::read(r.store().path(&sha))
        .map(|b| pkgpod_pypi::rules::file_times(&b))
        .unwrap_or_default())
}

/// The versions of package `name` (as request `path` of proxy `r` names
/// it) that the documents it serves leave out: hidden or quarantined
/// there, or held back by its cooldown; and, of a PyPI project's page
/// (at `path`), the files its cooldown holds back by their own upload
/// time, by their names (each a version's, which is not left out).
/// [`Closed`] where what it reads cannot be read. Blocks.
pub(crate) fn left_out(
    app: &App,
    r: &RepoInfo,
    name: &str,
    path: &str,
) -> Result<BTreeSet<String>, Closed> {
    let key = key_of(app, r, name);
    let mut out = match crate::serving::withheld::of(app, r) {
        Ok(w) => w.hidden.versions(&key).clone(),
        Err(e) => return Err(closed(r, "what it withholds could not be read", e)),
    };
    let Some(c) = Cooldown::of(app, r).filter(|c| c.holds(&key)) else {
        return Ok(out);
    };
    let seen = sights(app, r, &key, Some(path))?;
    let now = pkgpod_base::now();
    for (v, fs) in &seen {
        if opens(app, r, &c, path, v, *fs, now)?.is_some() {
            out.insert(v.clone());
        }
    }
    if r.format == "pypi" {
        for (file, t) in pypi_files(app, r, path)? {
            let v = pkgpod_pypi::rules::file_version(&file);
            let opened = seen.get(v).is_some_and(FirstSeen::opened_early);
            if !opened && t.is_some_and(|t| t.saturating_add(c.secs) > now) {
                out.insert(file);
            }
        }
    }
    Ok(out)
}

/// Whether proxy `r` holds back new versions of package `name`, and has
/// seen none of it yet: its document is to be read first (a file asked
/// before it, as go and maven clients ask), so its versions are seen as
/// the first document's are. Where its sights cannot be read, not:
/// [`file_opens`] refuses then.
pub(crate) fn unseen(app: &App, r: &RepoInfo, name: &str) -> bool {
    let Some(c) = Cooldown::of(app, r) else {
        return false;
    };
    let key = key_of(app, r, name);
    c.holds(&key)
        && app
            .engine
            .first_seen(r.id, &key)
            .is_ok_and(|s| s.is_empty())
}

/// Why file `a` of proxy `r` (a version's) is refused while its
/// cooldown holds it back (the 403's words, saying when it opens), where
/// it does now. A version not seen before, of a package seen, is first
/// seen now; so is one of a package whose document, kept, lists none (a
/// go module with only pseudo-versions): the package's first sight, as
/// a first document's version, dated by the time its version names
/// where it names one (a go pseudo-version's commit). Of a package not
/// seen at all (its document could not be read: none is kept), nothing
/// is written, and only a go version's `.info`, where it is kept, holds
/// it back. A PyPI file is held back by its own upload time too, as its
/// kept project page says it. [`Closed`] where what it reads or writes
/// cannot be. Blocks.
pub(crate) fn file_opens(app: &App, r: &RepoInfo, a: &Asked) -> Result<Option<String>, Closed> {
    if a.kind != CacheKind::File || a.version.is_empty() {
        return Ok(None);
    }
    let Some(c) = Cooldown::of(app, r) else {
        return Ok(None);
    };
    let key = key_of(app, r, &a.name);
    if !c.holds(&key) {
        return Ok(None);
    }
    let now = pkgpod_base::now();
    let unread = |e: &dyn std::fmt::Display| closed(r, &format!("first sights of {key}"), e);
    let doc = doc_of(r, a);
    let mut seen = sights(app, r, &key, doc.as_deref())?;
    let fs = if seen.is_empty() && !lists_none(app, r, doc.as_deref())? {
        FirstSeen { at: now, since: 0 }
    } else {
        if !seen.contains_key(&a.version) {
            let t = (r.format == "go")
                .then(|| pkgpod_go::pseudo_time(&a.version))
                .flatten();
            app.engine
                .saw_versions(r.id, &key, &[(a.version.clone(), t)], authored(r))
                .map_err(|e| unread(&e))?;
            seen = app.engine.first_seen(r.id, &key).map_err(|e| unread(&e))?;
        }
        match seen.get(&a.version) {
            Some(fs) => *fs,
            None => return Err(unread(&format!("{} is not recorded", a.version))),
        }
    };
    if fs.opened_early() {
        return Ok(None);
    }
    let at = opens(app, r, &c, &a.path, &a.version, fs, now)?;
    if r.format == "pypi" {
        let file = a.path.rsplit('/').next().unwrap_or("");
        let file = String::from_utf8_lossy(&percent_decode(file)).into_owned();
        let file = file.strip_suffix(".metadata").unwrap_or(&file).to_string();
        let page = doc.unwrap_or_default();
        let own = pypi_files(app, r, &page)?
            .get(&file)
            .copied()
            .flatten()
            .map(|t| t.saturating_add(c.secs))
            .filter(|t| *t > now && at.is_none_or(|v| *t > v));
        if let Some(t) = own {
            return Ok(Some(format!(
                "{file} of {} {} opens at {} (cooldown)",
                a.name,
                a.version,
                utc(t)
            )));
        }
    }
    Ok(at.map(|at| why(&a.name, &a.version, at)))
}

/// Why a file of version `version` of package `name` is refused while
/// its cooldown holds it back, until `at` (the 403's words).
pub(crate) fn why(name: &str, version: &str, at: i64) -> String {
    format!("{name} {version} opens at {} (cooldown)", utc(at))
}

/// A path of package `key` (in its format's key) of a proxy of
/// `format` that [`opens`] reads a go version's `.info` beside: its
/// list, encoded as a request's path is. Another format's is not read.
fn list_path(format: &str, key: &str) -> String {
    match format {
        "go" => {
            let segs: Vec<String> = key.split('/').map(percent_encode).collect();
            format!("{}/@v/list", segs.join("/"))
        }
        _ => key.to_string(),
    }
}

/// The versions of package `key` (in its format's key) of proxy `r`
/// that its cooldown holds back now, each with its first sight and
/// when it opens: none where the proxy has no cooldown or exempts the
/// name, or its sights cannot be read (logged). Reads only (a version
/// not seen is not seen now). Blocks.
pub(crate) fn held_back(app: &App, r: &RepoInfo, key: &str) -> BTreeMap<String, (FirstSeen, i64)> {
    let Some(c) = Cooldown::of(app, r).filter(|c| c.holds(key)) else {
        return BTreeMap::new();
    };
    let seen = match app.engine.first_seen(r.id, key) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("{}: first sights of {key}: {e}", r.name);
            return BTreeMap::new();
        }
    };
    let now = pkgpod_base::now();
    let path = list_path(&r.format, key);
    seen.into_iter()
        .filter_map(|(v, fs)| {
            let at = opens_said(app, r, &c, &path, &v, fs, now)?;
            Some((v, (fs, at)))
        })
        .collect()
}

/// When a go version of package `key` of proxy `r` was made, as its
/// `.info` kept beside its list says: the upstream's time of it.
pub(crate) fn go_time(app: &App, r: &RepoInfo, key: &str, version: &str) -> Option<i64> {
    (r.format == "go")
        .then(|| go_info_time(app, r, &list_path(&r.format, key), version).ok())
        .flatten()
        .flatten()
}

/// Opens version `version` of package `key` (in its format's key) of
/// proxy `r` before its cooldown ends, where the cooldown holds it back
/// now: when it would have opened. None: it was not held back (no
/// cooldown, the name exempt, the version not seen, or open already).
/// Blocks.
pub(crate) fn open_early(
    app: &App,
    r: &RepoInfo,
    key: &str,
    version: &str,
) -> crate::Result<Option<i64>> {
    let Some((_, at)) = held_back(app, r, key).remove(version) else {
        return Ok(None);
    };
    app.engine.open_early(r.id, key, version)?;
    Ok(Some(at))
}

/// The formats whose proxies' cooldown holds versions back: those whose
/// rules read a package's versions from its upstream's documents
/// ([`pkgpod_proto::rules::ProxyRules::versions`]). Another's
/// `cooldown_days` has no effect.
pub(crate) const COOLDOWN_FORMATS: [&str; 5] = ["npm", "pypi", "cargo", "go", "maven"];

/// When each version of package `name` that proxy `r`'s cooldown holds
/// back now opens, by version (`path`: a file of the package, beside
/// which go's `.info` is read): none where it has no cooldown or exempts
/// the name. What a console page says. Blocks.
pub(crate) fn opening(
    app: &App,
    r: &RepoInfo,
    name: &str,
    path: &str,
) -> std::collections::BTreeMap<String, i64> {
    let key = key_of(app, r, name);
    let Some(c) = Cooldown::of(app, r).filter(|c| c.holds(&key)) else {
        return Default::default();
    };
    let now = pkgpod_base::now();
    app.engine
        .first_seen(r.id, &key)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(v, fs)| {
            let at = opens_said(app, r, &c, path, &v, fs, now)?;
            Some((v, at))
        })
        .collect()
}

/// Time `t` (seconds since the Unix epoch) as UTC, `2026-12-17T08:00:00Z`.
pub(crate) fn utc(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|ts| ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|_| t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_of_seconds() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_796_112_000), "2026-12-01T08:00:00Z");
    }

    /// A version its cooldown holds back opens when its admin opens it:
    /// a go module's too, whose first document (its list) says no times
    /// and whose `.info`, kept, says it was made a day ago. One not held
    /// back (exempt, not seen) is not opened.
    #[test]
    fn open_early_opens_what_the_cooldown_holds_back() {
        use pkgpod_engine::cache::{CacheKind, CacheRow};
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "gp".into(),
            format: "go".into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: serde_json::json!({
                "upstream": "http://127.0.0.1:9/",
                "cooldown_days": 7,
                "cooldown_exempt": ["example.com/free"],
            }),
        };
        let r = app
            .engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let m = "example.com/hello";
        let made = pkgpod_base::now() - 86_400;
        let v = |s: &str| (s.to_string(), None);
        app.engine
            .saw_versions(r.id, m, &[v("v1.0.0"), v("v2.0.0")], true)
            .unwrap();
        assert_eq!(app.engine.first_seen(r.id, m).unwrap()["v1.0.0"].since, 0);
        for ver in ["v1.0.0", "v2.0.0"] {
            let t = utc(if ver == "v1.0.0" { made } else { 1_600_000_000 });
            let info = format!("{{\"Version\":\"{ver}\",\"Time\":\"{t}\"}}");
            let (sha, size) = r.store().put_bytes(info.as_bytes()).unwrap();
            let row = CacheRow {
                path: format!("{m}/@v/{ver}.info"),
                kind: CacheKind::Meta,
                sha256: Some(sha),
                size,
                content_type: "application/json".into(),
                etag: String::new(),
                last_modified: String::new(),
                fetched: made,
                used: made,
                pinned: false,
                name: m.into(),
                version: ver.into(),
            };
            app.engine.cache_put(&r.name, &row).unwrap();
        }
        let back = held_back(&app, &r, m);
        assert_eq!(back.keys().collect::<Vec<_>>(), ["v1.0.0"], "{back:?}");
        assert_eq!(back["v1.0.0"].1, made + 7 * DAY);
        assert_eq!(go_time(&app, &r, m, "v1.0.0"), Some(made));

        assert_eq!(
            open_early(&app, &r, m, "v1.0.0").unwrap(),
            Some(made + 7 * DAY)
        );
        assert!(held_back(&app, &r, m).is_empty());
        assert!(app.engine.first_seen(r.id, m).unwrap()["v1.0.0"].opened_early());
        assert!(
            left_out(&app, &r, m, &format!("{m}/@v/list"))
                .unwrap()
                .is_empty()
        );
        // Open already, old, not seen, exempt: nothing to open.
        assert_eq!(open_early(&app, &r, m, "v1.0.0").unwrap(), None);
        assert_eq!(open_early(&app, &r, m, "v2.0.0").unwrap(), None);
        assert_eq!(open_early(&app, &r, m, "v3.0.0").unwrap(), None);
        app.engine
            .saw_versions(r.id, "example.com/free", &[v("v1.0.0")], true)
            .unwrap();
        assert_eq!(
            open_early(&app, &r, "example.com/free", "v1.0.0").unwrap(),
            None
        );
        assert!(!app.engine.first_seen(r.id, "example.com/free").unwrap()["v1.0.0"].opened_early());
    }

    /// A proxy of `format` with a cooldown of `days`, exempting `exempt`.
    fn cooling(app: &App, name: &str, format: &str, days: i64, exempt: &[&str]) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: serde_json::json!({
                "upstream": "http://127.0.0.1:9/",
                "cooldown_days": days,
                "cooldown_exempt": exempt,
            }),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap()
    }

    /// Keeps `body` at `path` of proxy `r`, of package `name` and
    /// version `version`, of kind `kind`.
    fn kept(r: &RepoInfo, app: &App, path: &str, kind: CacheKind, nv: (&str, &str), body: &[u8]) {
        let (sha, size) = r.store().put_bytes(body).unwrap();
        let now = pkgpod_base::now();
        let row = CacheRow {
            path: path.into(),
            kind,
            sha256: Some(sha),
            size,
            content_type: "application/json".into(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: now,
            used: now,
            pinned: false,
            name: nv.0.into(),
            version: nv.1.into(),
        };
        app.engine.cache_put(&r.name, &row).unwrap();
    }

    /// A go file of `module` `version` (as its list names it), as a
    /// request asks it: its path escaped.
    fn go_file(module: &str, version: &str, ext: &str) -> Asked {
        let rel: Vec<String> = format!("{module}/@v/{}.{ext}", pkgpod_go::escape(version))
            .split('/')
            .map(String::from)
            .collect();
        crate::registry::get()
            .proxy_rules("go")
            .unwrap()
            .classify(&rel)
            .unwrap()
    }

    /// Go's times are its authors': a version of a module's first
    /// document is as old as its `.info` says, but one seen after it,
    /// by `@latest` or by its file, is held back from its first sight
    /// whatever its `.info` or `@latest` says. A version with capitals
    /// is one with its list's, its `.info` read at its escaped path.
    #[test]
    fn go_authored_times_count_in_the_first_document_alone() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = cooling(&app, "gp", "go", 7, &[]);
        let m = "example.com/hello";
        let old = 1_600_000_000;
        let info = |v: &str| format!("{{\"Version\":\"{v}\",\"Time\":\"{}\"}}", utc(old));
        let doc = |path: &str, body: String| {
            kept(&r, &app, path, CacheKind::Meta, (m, ""), body.as_bytes());
            saw(
                &app,
                &r,
                &app.engine.cache_row(r.id, path).unwrap().unwrap(),
            );
        };
        // The first document: its list, a version with capitals in it.
        doc(&format!("{m}/@v/list"), "v1.0.0\nv1.0.0-RC1\n".into());
        for v in ["v1.0.0", "v1.0.0-RC1"] {
            let a = go_file(m, v, "info");
            assert_eq!(a.version, v);
            kept(
                &r,
                &app,
                &a.path,
                CacheKind::File,
                (m, v),
                info(v).as_bytes(),
            );
        }
        assert!(
            app.engine
                .cache_row(r.id, &format!("{m}/@v/v1.0.0-%21r%21c1.info"))
                .unwrap()
                .is_some()
        );
        assert_eq!(go_time(&app, &r, m, "v1.0.0-RC1"), Some(old));
        assert!(
            held_back(&app, &r, m).is_empty(),
            "old, as their .info says"
        );
        let zip = go_file(m, "v1.0.0-RC1", "zip");
        assert_eq!(file_opens(&app, &r, &zip).unwrap(), None);

        // @latest names a version not seen, dated long ago by its author.
        doc(&format!("{m}/@latest"), info("v1.1.0"));
        let fs = app.engine.first_seen(r.id, m).unwrap()["v1.1.0"];
        assert_eq!(fs.since, fs.at);
        let a = go_file(m, "v1.1.0", "info");
        kept(
            &r,
            &app,
            &a.path,
            CacheKind::File,
            (m, "v1.1.0"),
            info("v1.1.0").as_bytes(),
        );
        let zip = go_file(m, "v1.1.0", "zip");
        let why = file_opens(&app, &r, &zip).unwrap().unwrap();
        assert_eq!(why, super::why(m, "v1.1.0", fs.at + 7 * DAY));
        let out = left_out(&app, &r, m, &format!("{m}/@v/list")).unwrap();
        assert_eq!(out.into_iter().collect::<Vec<_>>(), ["v1.1.0"]);
        // A file of a version no document listed: from now.
        let zip = go_file(m, "v1.2.0", "zip");
        assert!(file_opens(&app, &r, &zip).unwrap().is_some());
        let fs = app.engine.first_seen(r.id, m).unwrap()["v1.2.0"];
        assert_eq!(fs.since, fs.at);
    }

    /// A PyPI file is held back by its own upload time: one added to an
    /// old release is left out of the page, by its name, and refused,
    /// the version's other files served; opened early, or exempt, it is
    /// served.
    #[test]
    fn pypi_a_file_added_to_an_old_release_is_held_back() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = cooling(&app, "pp", "pypi", 7, &["acme"]);
        let fresh = pkgpod_base::now() - DAY;
        let page = |name: &str| {
            serde_json::json!({"meta": {"api-version": "1.1"}, "name": name, "files": [
                {"filename": format!("{name}-1.0.tar.gz"), "upload-time": utc(1_577_836_800)},
                {"filename": format!("{name}-1.0-py3-none-any.whl"), "upload-time": utc(fresh)},
            ]})
            .to_string()
        };
        for name in ["hello", "acme"] {
            let path = format!("simple/{name}/");
            kept(
                &r,
                &app,
                &path,
                CacheKind::Meta,
                (name, ""),
                page(name).as_bytes(),
            );
            saw(
                &app,
                &r,
                &app.engine.cache_row(r.id, &path).unwrap().unwrap(),
            );
        }
        let out = left_out(&app, &r, "hello", "simple/hello/").unwrap();
        assert_eq!(
            out.into_iter().collect::<Vec<_>>(),
            ["hello-1.0-py3-none-any.whl"]
        );
        let file = |name: &str, f: &str| Asked {
            path: format!("files/{name}/{f}"),
            kind: CacheKind::File,
            name: name.into(),
            version: "1.0".into(),
            count: true,
            url: None,
            expect: None,
        };
        let opens = utc(fresh + 7 * DAY);
        let why = format!("hello-1.0-py3-none-any.whl of hello 1.0 opens at {opens} (cooldown)");
        for f in [
            "hello-1.0-py3-none-any.whl",
            "hello-1.0-py3-none-any.whl.metadata",
        ] {
            assert_eq!(
                file_opens(&app, &r, &file("hello", f)).unwrap(),
                Some(why.clone())
            );
        }
        assert_eq!(
            file_opens(&app, &r, &file("hello", "hello-1.0.tar.gz")).unwrap(),
            None
        );
        // Exempt.
        assert!(
            left_out(&app, &r, "acme", "simple/acme/")
                .unwrap()
                .is_empty()
        );
        let f = file("acme", "acme-1.0-py3-none-any.whl");
        assert_eq!(file_opens(&app, &r, &f).unwrap(), None);
        // Opened early.
        app.engine.open_early(r.id, "hello", "1.0").unwrap();
        assert!(
            left_out(&app, &r, "hello", "simple/hello/")
                .unwrap()
                .is_empty()
        );
        let f = file("hello", "hello-1.0-py3-none-any.whl");
        assert_eq!(file_opens(&app, &r, &f).unwrap(), None);
    }

    /// Where a proxy's first sights cannot be read, nor written, what
    /// its cooldown might hold back is answered 503, never served.
    #[tokio::test]
    async fn rights_a_cooldown_that_cannot_be_read_serves_nothing() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = cooling(&app, "np", "npm", 7, &[]);
        app.engine
            .saw_versions(r.id, "hello", &[("1.0.0".into(), None)], false)
            .unwrap();
        let a = Asked {
            path: "hello/-/hello-2.0.0.tgz".into(),
            kind: CacheKind::File,
            name: "hello".into(),
            version: "2.0.0".into(),
            count: true,
            url: None,
            expect: None,
        };
        assert!(left_out(&app, &r, "hello", "hello").is_ok());
        app.db
            .write(|tx| tx.execute("ALTER TABLE first_seen RENAME TO first_seen_gone", []))
            .unwrap();
        let no = left_out(&app, &r, "hello", "hello").unwrap_err().answer(&r);
        assert_eq!(no.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(no.headers()[crate::serving::withheld::WHY], UNREAD);
        assert!(file_opens(&app, &r, &a).is_err());
        // Read, but not written: refused too.
        app.db
            .write(|tx| {
                tx.execute("ALTER TABLE first_seen_gone RENAME TO first_seen", [])?;
                tx.execute(
                    "CREATE TRIGGER no_sights BEFORE INSERT ON first_seen
                     BEGIN SELECT RAISE(FAIL, 'read only'); END",
                    [],
                )
            })
            .unwrap();
        assert!(file_opens(&app, &r, &a).is_err());
        // Nor as a name's document is kept: its sights are written as
        // they are read, or refused.
        let fresh = pkgpod_base::now() - 3_600;
        let doc = serde_json::json!({"name": "acme",
            "versions": {"1.0.0": {"name": "acme", "version": "1.0.0"}},
            "time": {"1.0.0": utc(fresh)}});
        kept(
            &r,
            &app,
            "acme",
            CacheKind::Meta,
            ("acme", ""),
            doc.to_string().as_bytes(),
        );
        saw(
            &app,
            &r,
            &app.engine.cache_row(r.id, "acme").unwrap().unwrap(),
        );
        assert!(app.engine.first_seen(r.id, "acme").unwrap().is_empty());
        assert!(left_out(&app, &r, "acme", "acme").is_err());
        let tgz = Asked {
            path: "acme/-/acme-1.0.0.tgz".into(),
            name: "acme".into(),
            version: "1.0.0".into(),
            ..a.clone()
        };
        assert!(file_opens(&app, &r, &tgz).is_err());
        app.db
            .write(|tx| tx.execute("DROP TRIGGER no_sights", []))
            .unwrap();
        assert!(file_opens(&app, &r, &a).unwrap().is_some());
        assert_eq!(
            file_opens(&app, &r, &tgz).unwrap(),
            Some(super::why("acme", "1.0.0", fresh + 7 * DAY))
        );
        let out = left_out(&app, &r, "acme", "acme").unwrap();
        assert_eq!(out.into_iter().collect::<Vec<_>>(), ["1.0.0"]);
    }

    /// An OCI proxy's tag, its manifest kept, is its image's first
    /// sight (a hosted push of the name is upstream-first then); its
    /// `cooldown_days` hold nothing back.
    #[test]
    fn oci_a_kept_tag_is_its_image_s_first_sight() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = cooling(&app, "op", "oci", 7, &[]);
        let path = "library/hello/manifests/1.0";
        kept(
            &r,
            &app,
            path,
            CacheKind::Meta,
            ("library/hello", "1.0"),
            b"{}",
        );
        saw(
            &app,
            &r,
            &app.engine.cache_row(r.id, path).unwrap().unwrap(),
        );
        let seen = app.engine.first_seen(r.id, "library/hello").unwrap();
        assert_eq!(seen.keys().collect::<Vec<_>>(), ["1.0"]);
        assert!(held_back(&app, &r, "library/hello").is_empty());
        assert!(Cooldown::of(&app, &r).is_none());
        // A tag not there (a miss) is no sight.
        let mut miss = app.engine.cache_row(r.id, path).unwrap().unwrap();
        miss.path = "library/acme/manifests/1.0".into();
        miss.name = "library/acme".into();
        miss.kind = CacheKind::Miss;
        saw(&app, &r, &miss);
        assert!(
            app.engine
                .first_seen(r.id, "library/acme")
                .unwrap()
                .is_empty()
        );
    }
}
