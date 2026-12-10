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
//! first saw it ([`pkgpod_engine::Engine::saw_versions`]); for go, the
//! time its `.info` says, where that file is kept. The versions a
//! proxy's states hide or quarantine are left out of the same documents
//! ([`crate::serving::withheld`]). Names are in the format's key
//! ([`pkgpod_engine::Format::name_key`]), as a proxy's states name them.
//!
//! A repository admin opens a version before its cooldown ends by making
//! it available (`pkgpod state REPO NAME@VERSION available`,
//! [`open_early`]): its first sight is marked opened
//! ([`pkgpod_engine::first_seen::OPENED_EARLY`]), which no cooldown
//! holds back.

use std::collections::{BTreeMap, BTreeSet};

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

/// A proxy's cooldown.
struct Cooldown {
    secs: i64,
    /// Its `cooldown_exempt`, in the format's key.
    exempt: Vec<String>,
}

impl Cooldown {
    /// Proxy `r`'s, where it has one.
    fn of(app: &App, r: &RepoInfo) -> Option<Cooldown> {
        let days = r
            .settings
            .get("cooldown_days")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if days <= 0 {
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
/// first seen now. Logged where it fails. Blocks.
pub(crate) fn saw(app: &App, r: &RepoInfo, row: &CacheRow) {
    if row.kind != CacheKind::Meta || row.name.is_empty() {
        return;
    }
    let (Some(rules), Some(sha)) = (crate::registry::get().proxy_rules(&r.format), row.sha256)
    else {
        return;
    };
    let a = Asked {
        path: row.path.clone(),
        kind: row.kind,
        name: row.name.clone(),
        version: row.version.clone(),
        count: false,
        url: None,
        expect: None,
    };
    let Ok(bytes) = std::fs::read(r.store().path(&sha)) else {
        return;
    };
    let Some(vs) = rules.versions(&a, &bytes) else {
        return;
    };
    let key = key_of(app, r, &row.name);
    if let Err(e) = app.engine.saw_versions(r.id, &key, &vs) {
        tracing::warn!("{}: first sights of {key}: {e}", r.name);
    }
}

/// The time go's `.info` beside file `path` (a path under a module's
/// `@v/`, its list, or its `@latest`) says version `version` was made
/// at, where proxy `r` keeps that file.
fn go_info_time(app: &App, r: &RepoInfo, path: &str, version: &str) -> Option<i64> {
    let dir = if let Some(d) = path.strip_suffix("@latest") {
        format!("{d}@v/")
    } else {
        let (d, _) = path.rsplit_once("/@v/")?;
        format!("{d}/@v/")
    };
    let row = app
        .engine
        .cache_row(r.id, &format!("{dir}{version}.info"))
        .ok()??;
    let bytes = std::fs::read(r.store().path(&row.sha256?)).ok()?;
    pkgpod_go::rules::info_time(&bytes)
}

/// When version `version` of a package of proxy `r`, first seen as
/// `fs` says, opens under `c`: none where it is open now. A go version's
/// time is its `.info`'s where that is kept beside `path` (read only
/// where the proxy first saw it within the cooldown: one published
/// before that opened before it).
fn opens(
    app: &App,
    r: &RepoInfo,
    c: &Cooldown,
    path: &str,
    version: &str,
    fs: FirstSeen,
    now: i64,
) -> Option<i64> {
    if fs.opened_early() {
        return None;
    }
    if r.format == "go"
        && fs.at.saturating_add(c.secs) > now
        && let Some(t) = go_info_time(app, r, path, version)
    {
        let at = t.saturating_add(c.secs);
        return (at > now).then_some(at);
    }
    let at = fs.since.saturating_add(c.secs);
    (at > now).then_some(at)
}

/// The versions of package `name` (as request `path` of proxy `r` names
/// it) that the documents it serves leave out: hidden or quarantined
/// there, or held back by its cooldown. Blocks.
pub(crate) fn left_out(app: &App, r: &RepoInfo, name: &str, path: &str) -> BTreeSet<String> {
    let key = key_of(app, r, name);
    let mut out = match crate::serving::withheld::of(app, r) {
        Ok(w) => w.hidden.versions(&key).clone(),
        Err(e) => {
            tracing::error!("{}: what it withholds could not be read: {e}", r.name);
            BTreeSet::new()
        }
    };
    let Some(c) = Cooldown::of(app, r).filter(|c| c.holds(&key)) else {
        return out;
    };
    let seen = match app.engine.first_seen(r.id, &key) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("{}: first sights of {key}: {e}", r.name);
            return out;
        }
    };
    let now = pkgpod_base::now();
    for (v, fs) in seen {
        if opens(app, r, &c, path, &v, fs, now).is_some() {
            out.insert(v);
        }
    }
    out
}

/// Whether proxy `r` holds back new versions of package `name`, and has
/// seen none of it yet: its document is to be read first (a file asked
/// before it, as go and maven clients ask), so its versions are seen as
/// the first document's are.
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

/// When file `a` of proxy `r` (a version's) opens, where its cooldown
/// holds that version back now. A version not seen before, of a package
/// seen, is first seen now; of a package not seen at all (its document
/// could not be read), nothing is written, and only a go version's
/// `.info`, where it is kept, holds it back. Blocks.
pub(crate) fn file_opens(app: &App, r: &RepoInfo, a: &Asked) -> Option<i64> {
    if a.kind != CacheKind::File || a.version.is_empty() {
        return None;
    }
    let c = Cooldown::of(app, r)?;
    let key = key_of(app, r, &a.name);
    if !c.holds(&key) {
        return None;
    }
    let now = pkgpod_base::now();
    let mut seen = app.engine.first_seen(r.id, &key).ok()?;
    if seen.is_empty() {
        let fs = FirstSeen { at: now, since: 0 };
        return opens(app, r, &c, &a.path, &a.version, fs, now);
    }
    if !seen.contains_key(&a.version) {
        let _ = app
            .engine
            .saw_versions(r.id, &key, &[(a.version.clone(), None)]);
        seen = app.engine.first_seen(r.id, &key).ok()?;
    }
    let fs = *seen.get(&a.version)?;
    opens(app, r, &c, &a.path, &a.version, fs, now)
}

/// Why a file of version `version` of package `name` is refused while
/// its cooldown holds it back, until `at` (the 403's words).
pub(crate) fn why(name: &str, version: &str, at: i64) -> String {
    format!("{name} {version} opens at {} (cooldown)", utc(at))
}

/// A path of package `key` (in its format's key) of a proxy of
/// `format` that [`opens`] reads a go version's `.info` beside: its
/// list. Another format's is not read.
fn list_path(format: &str, key: &str) -> String {
    match format {
        "go" => format!("{key}/@v/list"),
        _ => key.to_string(),
    }
}

/// The versions of package `key` (in its format's key) of proxy `r`
/// that its cooldown holds back now, each with its first sight and
/// when it opens: none where the proxy has no cooldown or exempts the
/// name. Reads only (a version not seen is not seen now). Blocks.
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
            let at = opens(app, r, &c, &path, &v, fs, now)?;
            Some((v, (fs, at)))
        })
        .collect()
}

/// When a go version of package `key` of proxy `r` was made, as its
/// `.info` kept beside its list says: the upstream's time of it.
pub(crate) fn go_time(app: &App, r: &RepoInfo, key: &str, version: &str) -> Option<i64> {
    (r.format == "go")
        .then(|| go_info_time(app, r, &list_path(&r.format, key), version))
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
            let at = opens(app, r, &c, path, &v, fs, now)?;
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
            .saw_versions(r.id, m, &[v("v1.0.0"), v("v2.0.0")])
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
        assert!(left_out(&app, &r, m, &format!("{m}/@v/list")).is_empty());
        // Open already, old, not seen, exempt: nothing to open.
        assert_eq!(open_early(&app, &r, m, "v1.0.0").unwrap(), None);
        assert_eq!(open_early(&app, &r, m, "v2.0.0").unwrap(), None);
        assert_eq!(open_early(&app, &r, m, "v3.0.0").unwrap(), None);
        app.engine
            .saw_versions(r.id, "example.com/free", &[v("v1.0.0")])
            .unwrap();
        assert_eq!(
            open_early(&app, &r, "example.com/free", "v1.0.0").unwrap(),
            None
        );
        assert!(!app.engine.first_seen(r.id, "example.com/free").unwrap()["v1.0.0"].opened_early());
    }
}
