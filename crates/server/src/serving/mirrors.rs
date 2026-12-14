// SPDX-License-Identifier: AGPL-3.0-only

//! A host's mirrors and how each stands: `/.well-known/pkgpod/mirrors.json`
//! on every serving listener, in the fields of tunasync's status JSON
//! (mirror sites build their status pages from it), and the rows the
//! host page's table shows ([`rows`]).
//!
//! A mirror's upstream is shown whole to who may write it, as
//! everywhere else; to the others, the host name alone (no path, port
//! or user), as its trace names it.
//!
//! The lag watch ([`watch`]) asks each deb mirror that has a schedule,
//! every hour, where its upstream stands: the archive serial of its
//! trace (`project/trace/master`, else the one its host wrote), one file
//! read by rsync or a GET; without traces, the `Date` of each dist's
//! Release. Where that is not what its tree holds, the mirror is behind
//! since the upstream's state was made (an upstream that has neither,
//! its dists gone, since the watch found it so); past `lag_alert_hours` (24 by
//! default, 0: never told) a `mirror-lag` webhook event says so, and
//! another once it caught up. `pkgpod_mirror_behind_seconds` and the
//! `behind` field say how long.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use pkgpod_base::addr::{Address, Use};
use pkgpod_engine::{Kind, RepoInfo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::Caller;
use crate::routes::{Hit, Table};
use crate::{App, Result};

/// The path the status JSON is served at, at a host's root.
pub const PATH: [&str; 3] = [".well-known", "pkgpod", "mirrors.json"];

/// How often the lag watch asks the upstreams.
pub const LAG_EVERY: Duration = Duration::from_secs(3600);

/// `lag_alert_hours` where a mirror does not set it.
pub const LAG_ALERT_HOURS: i64 = 24;

/// One mirror as a host lists it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Mirror {
    pub name: String,
    pub format: String,
    /// Its address on the host: `/debian/`.
    pub path: String,
    /// tunasync's word for its last sync: `success`, `failed`,
    /// `syncing`, `pre-syncing` (queued, or to run again as the server
    /// starts) or `none` (never synced: it serves no tree); `success`
    /// too where no sync is listed and it serves a tree ([`served`]).
    pub status: &'static str,
    /// When its last good sync ended (Unix seconds), as what it serves
    /// says ([`served`]).
    pub last_update: Option<i64>,
    /// When its last sync started.
    pub last_started: Option<i64>,
    /// When its last sync ended, well or not.
    pub last_ended: Option<i64>,
    /// When its schedule syncs it next.
    pub next_schedule: Option<i64>,
    /// The bytes of its tree, as its last good sync measured them.
    pub size: Option<u64>,
    /// Its source, whole to who may write it, else its host alone; empty
    /// for a directory on the server.
    pub upstream: String,
    /// How long its upstream has been ahead of it, as the lag watch
    /// last found (0: not ahead; None: not known).
    pub behind: Option<i64>,
    /// Its storage is offline: it answers 503.
    pub offline: bool,
}

impl Mirror {
    /// As tunasync's status JSON has a mirror: each time as text
    /// (`2026-12-04 09:00:00 +0000`) and as Unix seconds (`_ts`), null
    /// where there is none; the size as text (`1.2 GiB`), and
    /// pkgpod's own fields beside.
    pub fn json(&self) -> Value {
        let mut v = json!({
            "name": self.name,
            "is_master": true,
            "status": self.status,
            "upstream": self.upstream,
            "size": self.size.map(crate::serving::human),
            "size_bytes": self.size,
            "format": self.format,
            "path": self.path,
            "behind": self.behind,
            "offline": self.offline,
        });
        for (k, t) in [
            ("last_update", self.last_update),
            ("last_started", self.last_started),
            ("last_ended", self.last_ended),
            ("next_schedule", self.next_schedule),
        ] {
            v[k] = json!(t.map(text_time));
            v[format!("{k}_ts")] = json!(t);
        }
        v
    }
}

/// Unix seconds as tunasync writes a time: `2026-12-04 09:00:00 +0000`.
fn text_time(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y-%m-%d %H:%M:%S +0000").to_string())
        .unwrap_or_default()
}

/// tunasync's word for a sync's state.
fn word(state: Option<&str>) -> &'static str {
    match state {
        None => "none",
        Some("ok") => "success",
        Some("running") => "syncing",
        Some("queued" | "stopped") => "pre-syncing",
        Some(_) => "failed",
    }
}

/// Mirror `r`'s source as `caller` is shown it: whole to who may write
/// it, else its host name alone; empty for a directory on the server.
pub fn upstream_shown(app: &App, caller: &Caller, r: &RepoInfo) -> String {
    let source = r.setting_str("source").trim();
    if crate::serving::sees_upstream(app, caller, r) {
        return source.to_string();
    }
    upstream_host(r, source)
}

/// The host name of mirror `r`'s source `source` (no port, path or
/// user); empty for a directory on the server.
pub(crate) fn upstream_host(r: &RepoInfo, source: &str) -> String {
    match Address::parse(source, Use::MirrorSource { format: &r.format }) {
        Ok(Address::Http(a)) => a.host().to_string(),
        Ok(Address::Rsync(a)) => a.host().to_string(),
        Ok(Address::Registry(a)) => a.root().host().to_string(),
        Ok(Address::Local(_)) | Err(_) => String::new(),
    }
}

/// A mirror's last good sync, kept in its repository's row as a sync
/// ends well ([`keep_synced`]): its jobs are pruned past `jobs_days`
/// and are not in a dump, this is.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Synced {
    /// When it ended (Unix seconds).
    pub at: i64,
    /// Its summary, to be shown as its job's is (`whole_to()`).
    #[serde(default)]
    pub summary: String,
    /// The bytes of its tree, as the sync measured them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// The pool files its indexes list, where it counts them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<i64>,
}

/// Keeps a sync of mirror `r` that ended well at `at`, its `summary` and
/// `report`, as its last good one. Not kept (said in the server's log),
/// the sync stands all the same.
pub fn keep_synced(app: &App, r: &RepoInfo, at: i64, summary: &str, report: &Value) {
    if r.kind != Kind::Mirror {
        return;
    }
    let s = Synced {
        at,
        summary: summary.to_string(),
        bytes: report["measure"]["tree_bytes"].as_u64(),
        files: report["pool_files"].as_i64(),
    };
    let text = serde_json::to_string(&s).expect("json");
    if let Err(e) = app.engine.set_synced(r.id, Some(&text)) {
        tracing::warn!("{}: its last good sync is not kept: {e}", r.name);
    }
}

/// What mirror `r` serves: None where its tree holds nothing a client
/// gets (it never synced, or its tree is not here: taken in on another
/// storage); else its last good sync as kept, or where none is kept (a
/// tree adopted, or taken in from an older dump) the tree's own time.
/// Not its jobs, which are pruned. A few reads of the tree's top, never
/// a walk.
pub fn served(app: &App, r: &RepoInfo) -> Option<Synced> {
    let kept = app
        .engine
        .synced(r.id)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Synced>(&s).ok());
    match (tree_time(r, kept.is_none()), kept) {
        (Ok(None), _) => None,
        (Ok(Some(_)) | Err(()), Some(k)) => Some(k),
        (Ok(Some(at)), None) => Some(Synced {
            at,
            ..Synced::default()
        }),
        (Err(()), None) => None,
    }
}

/// How a mirror's syncs stand, as the status API, the metrics and the
/// schedules tell it: its last sync job (none listed once they are
/// pruned, or after a dump's import) and what it serves ([`served`]).
pub struct SyncState {
    pub last: Option<crate::jobs::Job>,
    pub good: Option<Synced>,
}

impl SyncState {
    /// Mirror `r`'s.
    pub fn of(app: &App, r: &RepoInfo) -> Result<SyncState> {
        let last = crate::jobs::list(&app.db, Some(r.id), 50)?
            .into_iter()
            .find(|j| j.kind == "sync");
        Ok(SyncState {
            last,
            good: served(app, r),
        })
    }

    /// Whether it is well: its last sync went well; or one runs, waits
    /// or was stopped with the server (run again as it starts), or none
    /// is listed, and it serves a tree.
    pub fn ok(&self) -> bool {
        match self.last.as_ref().map(|j| j.state.as_str()) {
            Some("ok") => true,
            None | Some("running" | "queued" | "stopped") => self.good.is_some(),
            _ => false,
        }
    }
}

/// How many entries of a tree's top are looked at for its time.
const TREE_TOP: usize = 256;

/// Whether mirror `r`'s tree holds what clients get, and when it was
/// written (`timed`; else 0): a deb mirror's lists (a dist's Release or
/// InRelease: its packages alone are of no use), another's entries at
/// its top, those a sync stages (`.`-names) left out. Err where the
/// tree cannot be read (its storage offline).
fn tree_time(r: &RepoInfo, timed: bool) -> std::result::Result<Option<i64>, ()> {
    let tree = r.tree_dir();
    let (dir, names): (_, &[&str]) = if r.format == "deb" {
        (tree.join("dists"), &["InRelease", "Release"])
    } else {
        (tree, &[])
    };
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && r.format == "deb" => {
            // A deb mirror's tree without dists: when the tree itself is
            // there, it serves no lists.
            return match r.tree_dir().is_dir() {
                true => Ok(None),
                false => Err(()),
            };
        }
        Err(_) => return Err(()),
    };
    let mtime = |p: &Path| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs() as i64)
    };
    let mut found: Option<i64> = None;
    for e in rd.flatten().take(TREE_TOP) {
        if e.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let at = if names.is_empty() {
            Some(e.path())
        } else {
            names.iter().map(|n| e.path().join(n)).find(|p| p.is_file())
        };
        let Some(at) = at else { continue };
        if !timed {
            return Ok(Some(0));
        }
        found = Some(found.unwrap_or(0).max(mtime(&at)));
    }
    Ok(found)
}

/// Mirror `r` (reached at `path` on the host) as `caller` is shown it,
/// with its lag as `lags` has it, at `now`: its last good sync as what
/// it serves says ([`served`]).
pub fn mirror(
    app: &App,
    caller: &Caller,
    r: &RepoInfo,
    path: &str,
    lags: &BTreeMap<i64, Lag>,
    now: i64,
) -> Result<Mirror> {
    let syncs: Vec<_> = crate::jobs::list(&app.db, Some(r.id), 50)?
        .into_iter()
        .filter(|j| j.kind == "sync")
        .collect();
    let good = served(app, r);
    let status = match syncs.first() {
        Some(j) => word(Some(&j.state)),
        None if good.is_some() => word(Some("ok")),
        None => word(None),
    };
    Ok(Mirror {
        name: r.name.clone(),
        format: r.format.clone(),
        path: path.to_string(),
        status,
        last_update: good.as_ref().map(|g| g.at),
        last_started: syncs.iter().find_map(|j| j.started),
        last_ended: syncs
            .iter()
            .find_map(|j| j.finished)
            .or(good.as_ref().map(|g| g.at)),
        next_schedule: crate::jobs::next_run_at(app, r).map(|t| t.timestamp().as_second()),
        size: good.as_ref().and_then(|g| g.bytes),
        upstream: upstream_shown(app, caller, r),
        behind: lags.get(&r.id).and_then(|l| l.behind(now)),
        offline: crate::api::storages::offline(app, r),
    })
}

/// Where repository `repo` is reached on `host`: `/<its address's
/// path>/` there, else `/<repo>/` (one without an address).
fn path_on(table: &Table, host: &str, repo: &str) -> String {
    let at = |segs: &[String]| match segs {
        [] => "/".to_string(),
        s => format!("/{}/", s.join("/")),
    };
    table
        .routes
        .iter()
        .filter(|r| r.repo == repo)
        .find(|r| reached(table, host, r.prefix(), repo))
        .map_or_else(|| format!("/{repo}/"), |r| at(r.prefix()))
}

/// Whether `prefix` on `host` reaches `repo` there, at that prefix.
fn reached(table: &Table, host: &str, prefix: &[String], repo: &str) -> bool {
    matches!(table.route(host, prefix), Hit::Repo { repo: r, base, .. } if r == repo && base == prefix)
}

/// The mirrors of `list` (path segment, repository: what a host page
/// lists) that `caller` may read, as rows, by name.
pub fn rows(app: &App, caller: &Caller, host: &str, list: &[(String, String)]) -> Vec<Mirror> {
    let Ok(table) = app.routes() else {
        return Vec::new();
    };
    let lags = lags(app);
    let now = pkgpod_base::now();
    let mut out: Vec<Mirror> = Vec::new();
    for (_, repo) in list {
        if out.iter().any(|m| &m.name == repo) {
            continue;
        }
        let Ok(s) = app.served(repo) else { continue };
        let r = &s.repo;
        if r.kind != Kind::Mirror || crate::serving::role(app, caller, r).is_none() {
            continue;
        }
        let path = path_on(&table, host, repo);
        if let Ok(m) = mirror(app, caller, r, &path, &lags, now) {
            out.push(m);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The mirrors of `host` that `caller` may read: those with an address
/// on it, or, where the caller may read nothing with one, those
/// without an address, as the host's page lists repositories (it tells
/// nothing of addresses the caller may not read).
pub fn on_host(app: &App, caller: &Caller, host: &str) -> Result<Vec<Mirror>> {
    let table = app.routes()?;
    let readable = |repo: &str| {
        app.served(repo)
            .is_ok_and(|s| crate::serving::role(app, caller, &s.repo).is_some())
    };
    let mut here: Vec<(String, String)> = table
        .routes
        .iter()
        .filter(|r| reached(&table, host, r.prefix(), &r.repo))
        .map(|r| (r.prefix().join("/"), r.repo.clone()))
        .collect();
    here.sort();
    here.dedup();
    if !here.iter().any(|(_, r)| readable(r)) {
        here = table
            .unrouted
            .iter()
            .filter(|u| reached(&table, host, std::slice::from_ref(*u), u))
            .map(|u| (u.clone(), u.clone()))
            .collect();
    }
    Ok(rows(app, caller, host, &here))
}

/// Answers `GET /.well-known/pkgpod/mirrors.json` (and HEAD): the
/// host's mirrors the caller may read ([`on_host`]), as tunasync's
/// status JSON (an array). None for any other request. Kept from shared
/// caches unless anonymous (it then lists public mirrors alone), and
/// revalidated: a sync changes it.
pub async fn answer(
    app: &Arc<App>,
    caller: &Caller,
    host: &str,
    path: &[String],
    method: &Method,
) -> Option<Response> {
    let hit = path.len() == PATH.len() && path.iter().zip(PATH).all(|(a, b)| a == b);
    if !hit || !matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    let (app2, c, h) = (app.clone(), caller.clone(), host.to_string());
    let listed = pkgpod_proto::client::spawn_blocking(move || on_host(&app2, &c, &h)).await;
    let shared = caller.user.is_none();
    let (st, body, ct) = match listed {
        Ok(Ok(list)) => {
            let v: Vec<Value> = list.iter().map(Mirror::json).collect();
            let body = serde_json::to_string_pretty(&v).unwrap_or_default() + "\n";
            (StatusCode::OK, body, "application/json")
        }
        Ok(Err(e)) => {
            if e.status().is_server_error() {
                tracing::error!("{e}");
            }
            (
                e.status(),
                format!("{}\n", e.told()),
                "text/plain; charset=utf-8",
            )
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error\n".to_string(),
            "text/plain; charset=utf-8",
        ),
    };
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = st;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    let class = if st.is_success() {
        pkgpod_proto::cache::Class::Index
    } else {
        pkgpod_proto::cache::Class::Error
    };
    pkgpod_proto::cache::set(h, class, st);
    crate::serving::sandbox(h);
    if shared {
        // Another caller is shown more.
        h.append(header::VARY, HeaderValue::from_static("Authorization"));
    } else {
        crate::serving::private(&mut r);
    }
    Some(r)
}

// ---- the lag watch ----

/// Where an archive stands: the archive serial its trace gives and when
/// that was made, or, without a trace, each dist's Release `Date`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Unix seconds, by what they date: `trace`, or a dist's name.
    #[serde(default)]
    pub dates: BTreeMap<String, i64>,
}

/// How a mirror's archive is compared with its upstream's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    /// The trace its upstream writes (`project/trace/master`, or its
    /// host's).
    Trace,
    /// Each dist's Release `Date`.
    Release,
}

/// What the lag watch last found of a mirror.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lag {
    /// When it last asked the upstream.
    pub checked: i64,
    /// The mirror's tree then.
    #[serde(default)]
    pub ours: Option<Mark>,
    /// The upstream then.
    #[serde(default)]
    pub upstream: Option<Mark>,
    /// Since when the upstream has been ahead (None: it is not): when
    /// the state it is in was made, as it says (else when the watch first
    /// found it so).
    #[serde(default)]
    pub since: Option<i64>,
    /// Whether a `mirror-lag` event said it is behind, and no other
    /// since.
    #[serde(default)]
    pub told: bool,
    /// Why the upstream could not be asked, the last time.
    #[serde(default)]
    pub error: Option<String>,
}

impl Lag {
    /// How long the upstream has been ahead at `now` (0: it is not),
    /// once the watch could compare them.
    pub fn behind(&self, now: i64) -> Option<i64> {
        self.upstream.as_ref()?;
        Some(self.since.map_or(0, |s| (now - s).max(0)))
    }
}

/// Where the watch keeps what it found (in `state`), by repository id.
const KEPT: &str = "mirrors.lag";

/// What the lag watch last found, by mirror id.
pub fn lags(app: &App) -> BTreeMap<i64, Lag> {
    crate::auth::keys::get_state(&app.db, KEPT)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// What the watch found, kept: of the mirrors still there (one deleted
/// while a round read it is not kept again). One at a time with
/// [`forget_lag`].
fn keep(app: &App, all: &mut BTreeMap<i64, Lag>) -> Result<()> {
    let _one = lag_kept();
    let there: std::collections::HashSet<i64> = app.engine.repos()?.iter().map(|r| r.id).collect();
    all.retain(|id, _| there.contains(id));
    let text = serde_json::to_string(all).expect("json");
    crate::auth::keys::set_state(&app.db, KEPT, Some(&text))
}

fn lag_kept() -> std::sync::MutexGuard<'static, ()> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the watch found of mirror `id`, deleted, goes with it.
pub fn forget_lag(app: &App, id: i64) {
    let _one = lag_kept();
    let mut all = lags(app);
    if all.remove(&id).is_some() {
        let text = serde_json::to_string(&all).expect("json");
        if let Err(e) = crate::auth::keys::set_state(&app.db, KEPT, Some(&text)) {
            tracing::warn!("mirror lag: {e}");
        }
    }
}

/// Mirror `r`'s `lag_alert_hours` in seconds (0: never told).
fn alert_after(r: &RepoInfo) -> i64 {
    let hours = r
        .settings
        .get("lag_alert_hours")
        .and_then(Value::as_i64)
        .unwrap_or(LAG_ALERT_HOURS);
    hours.max(0) * 3600
}

/// Whether the watch asks about mirror `r`: a deb mirror with a
/// schedule (one synced only when asked is behind on purpose).
fn watched(r: &RepoInfo) -> bool {
    r.kind == Kind::Mirror && r.format == "deb" && !r.setting_str("schedule").trim().is_empty()
}

/// A file of an archive, by its path below the archive's root: None
/// where there is no such file.
type Read<'a> = dyn Fn(&str) -> std::result::Result<Option<Vec<u8>>, String> + 'a;

/// `rel` under directory `root`: None where it is not there.
fn read_under(root: &Path, rel: &str) -> std::result::Result<Option<Vec<u8>>, String> {
    match std::fs::read(root.join(rel)) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{rel}: {e}")),
    }
}

/// The `Date:` of a trace's or a Release's text, in Unix seconds
/// (RFC 2822; `UTC` and `GMT` as `+0000`).
fn date_field(text: &str) -> Option<i64> {
    let d = text.lines().find_map(|l| l.strip_prefix("Date:"))?.trim();
    let d = [" UTC", " GMT", " UT"]
        .iter()
        .find_map(|z| d.strip_suffix(z))
        .map_or_else(|| d.to_string(), |b| format!("{b} +0000"));
    jiff::fmt::rfc2822::parse(&d)
        .ok()
        .map(|z| z.timestamp().as_second())
}

/// The trace of the archive `read` reads, among those whose serial is
/// its upstream's (`upstream`: the upstream's host).
fn trace_mark(read: &Read, upstream: &str) -> std::result::Result<Option<Mark>, String> {
    for p in pkgpod_mirror::trace::serial_names(upstream) {
        if let Some(b) = read(&p)? {
            let text = String::from_utf8_lossy(&b);
            let mut m = Mark {
                serial: pkgpod_mirror::trace::serial_of(&text),
                ..Default::default()
            };
            if let Some(d) = date_field(&text) {
                m.dates.insert("trace".into(), d);
            }
            if m.serial.is_some() || !m.dates.is_empty() {
                return Ok(Some(m));
            }
        }
    }
    Ok(None)
}

/// Each of `dists`' Release `Date` in the archive `read` reads (its
/// InRelease where it has no Release).
fn release_mark(read: &Read, dists: &[String]) -> std::result::Result<Option<Mark>, String> {
    let mut m = Mark::default();
    for d in dists {
        let text = match read(&format!("dists/{d}/Release"))? {
            Some(b) => String::from_utf8_lossy(&b).into_owned(),
            None => match read(&format!("dists/{d}/InRelease"))? {
                Some(b) => match pkgpod_deb::verify::inrelease_text_unverified(&b) {
                    Ok(t) => t,
                    Err(_) => continue,
                },
                None => continue,
            },
        };
        if let Some(t) = date_field(&text) {
            m.dates.insert(d.clone(), t);
        }
    }
    Ok((!m.dates.is_empty()).then_some(m))
}

/// The dists mirror `r` follows: its `dists`, else those its tree has.
fn dists_of(r: &RepoInfo) -> Vec<String> {
    let set = r.setting_list("dists");
    if !set.is_empty() {
        return set;
    }
    let mut found: Vec<String> = std::fs::read_dir(r.tree_dir().join("dists"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().join("Release").is_file())
                .filter_map(|e| e.file_name().to_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// Where mirror `r`'s tree stands, and how it is to be compared: by
/// the upstream's trace where the tree has it, else by its dists'
/// Release files.
fn our_mark(r: &RepoInfo, upstream: &str) -> Option<(By, Mark)> {
    let tree = r.tree_dir();
    let read = |rel: &str| read_under(&tree, rel);
    if let Ok(Some(m)) = trace_mark(&read, upstream) {
        return Some((By::Trace, m));
    }
    release_mark(&read, &dists_of(r))
        .ok()
        .flatten()
        .map(|m| (By::Release, m))
}

/// When the state `up` says was made, if it is ahead of `ours`: Some
/// (with when it was made, where it says) or None.
fn ahead(up: &Mark, ours: &Mark) -> Option<Option<i64>> {
    if let (Some(a), Some(b)) = (&up.serial, &ours.serial) {
        // ftpsync's serials are YYYYMMDDNN: a later one sorts after.
        let newer = a.len() > b.len() || (a.len() == b.len() && a > b);
        return newer.then(|| up.dates.values().copied().max());
    }
    let newer: Vec<i64> = up
        .dates
        .iter()
        .filter(|(k, d)| ours.dates.get(*k).is_none_or(|o| *d > o))
        .map(|(_, d)| *d)
        .collect();
    (!newer.is_empty()).then(|| newer.into_iter().min())
}

/// Asks mirror `r`'s upstream where it stands (`by`, `dists`; its
/// trace names `upstream`), as a sync of it fetches: through the
/// server's Egress at the mirror's reach, with its upstream secret.
fn upstream_mark(
    app: &App,
    r: &RepoInfo,
    by: By,
    upstream: &str,
) -> std::result::Result<Option<Mark>, String> {
    let source = crate::jobs::source_of(r)?;
    let out = crate::jobs::Fetching::of_mirror(app, r)?;
    let dists = dists_of(r);
    let mark = |read: &Read| match by {
        By::Trace => trace_mark(read, upstream),
        By::Release => release_mark(read, &dists),
    };
    match &source {
        Address::Http(a) => {
            out.check(a.host())?;
            let http = out.http(Some(a))?;
            let base = a.to_string();
            let never = std::sync::atomic::AtomicBool::new(false);
            let read = |rel: &str| {
                let url = pkgpod_mirror::fetch::join_url(&base, rel);
                match http.get(&url, &never) {
                    Ok(b) => Ok(Some(b)),
                    Err(pkgpod_mirror::fetch::FetchError::Missing(_)) => Ok(None),
                    Err(e) => Err(format!("{rel}: {e}")),
                }
            };
            mark(&read)
        }
        Address::Rsync(a) => {
            let mut m = out.rsync(a, pkgpod_mirror::rsync::Mode::Apt, &|_| {})?;
            // A file or two: not a sync's patience.
            m.io_timeout = 60;
            let scratch = lag_scratch(r);
            // In its state directory, which its delete removes: not
            // made again for a mirror deleted since (each file read
            // makes it), nor left of one deleted during a read.
            let read = |rel: &str| {
                if !app.engine.repo(&r.name).is_ok_and(|x| x.id == r.id) {
                    return Err(format!("{} was deleted", r.name));
                }
                pkgpod_mirror::rsync::read_file(&m, rel, &scratch).map_err(|e| e.to_string())
            };
            let got = mark(&read);
            drop_lag_scratch(app, r);
            got
        }
        Address::Local(dir) => {
            let root = dir.path().to_path_buf();
            mark(&|rel: &str| read_under(&root, rel))
        }
        Address::Registry(_) => Err("the source: not a mirror's".into()),
    }
}

/// Where the watch reads mirror `r`'s upstream files over rsync: in its
/// state directory.
fn lag_scratch(r: &RepoInfo) -> std::path::PathBuf {
    r.storage_path
        .join("state")
        .join(&r.name)
        .join(".pkgpod-lag")
}

/// Removes [`lag_scratch`], and the state directory it made again for
/// a mirror deleted meanwhile (only if empty: none of another's).
fn drop_lag_scratch(app: &App, r: &RepoInfo) {
    let scratch = lag_scratch(r);
    let _ = std::fs::remove_dir_all(&scratch);
    if let (Some(state), Err(pkgpod_engine::Error::NotFound(_))) =
        (scratch.parent(), app.engine.repo(&r.name))
    {
        let _ = std::fs::remove_dir(state);
    }
}

/// What the watch finds of mirror `r` at `now`, `was` what it found
/// before.
fn check(app: &App, r: &RepoInfo, was: &Lag, now: i64) -> Lag {
    let upstream = upstream_host(r, r.setting_str("source").trim());
    let Some((by, ours)) = our_mark(r, &upstream) else {
        // Nothing to compare: never synced, not known; a tree without
        // its trace and Release files for a while (what was found
        // stands, and whether it was told, else it is told again).
        let error = was
            .upstream
            .is_some()
            .then(|| "the mirror's tree has no trace or Release files to compare".to_string());
        return Lag {
            checked: now,
            error,
            ..was.clone()
        };
    };
    let up = match upstream_mark(app, r, by, &upstream) {
        Ok(Some(m)) => m,
        // An upstream with nothing where the tree has its state (its
        // dists gone or emptied: a sync of it fails, the tree stays):
        // behind it since found so, and told as late past the limit.
        Ok(None) => {
            return Lag {
                checked: now,
                ours: Some(ours),
                upstream: Some(Mark::default()),
                since: was.since.or(Some(now)),
                told: was.told,
                error: Some("the upstream has no trace or Release files to compare".into()),
            };
        }
        Err(e) => {
            // What it found before stands.
            return Lag {
                checked: now,
                error: Some(e),
                ..was.clone()
            };
        }
    };
    let since = match ahead(&up, &ours) {
        None => None,
        // Still behind the tree it was behind with: since then.
        Some(_) if was.since.is_some() && was.ours.as_ref() == Some(&ours) => was.since,
        Some(made) => Some(made.filter(|t| *t <= now).unwrap_or(now)),
    };
    Lag {
        checked: now,
        ours: Some(ours),
        upstream: Some(up),
        since,
        told: was.told,
        error: None,
    }
}

/// The `mirror-lag` event `lag` calls for, `was` what was found before:
/// `behind` once it is behind past `lag_alert_hours`, `caught-up` once
/// it is not behind after that. Marks it told once a hook has it (one
/// added later hears of a lag found before it), and not once caught
/// up; one that could not be queued is told at the next round.
fn tell(app: &App, r: &RepoInfo, lag: &mut Lag, now: i64) -> Result<usize> {
    let limit = alert_after(r);
    let behind = lag.behind(now);
    let state = match behind {
        Some(b) if limit > 0 && b >= limit && !lag.told => "behind",
        Some(0) if lag.told => "caught-up",
        _ => return Ok(0),
    };
    let serial = |m: &Option<Mark>| m.as_ref().and_then(|m| m.serial.clone());
    let payload = json!({"event": "mirror-lag", "repo": r.name, "state": state,
        "behind": behind, "limit": limit, "since": lag.since,
        "serial": serial(&lag.ours), "upstream_serial": serial(&lag.upstream), "time": now});
    let n = crate::ops::webhooks::mirror_lag(app, &r.name, &payload)?;
    lag.told = state == "behind" && n > 0;
    Ok(n)
}

/// One round of the watch at `now`: each deb mirror with a schedule
/// asked, one after another; what it found kept, and told. Blocking.
pub fn check_all(app: &App, now: i64) -> Result<()> {
    let mirrors: Vec<RepoInfo> = app.engine.repos()?.into_iter().filter(watched).collect();
    let mut all = lags(app);
    all.retain(|id, _| mirrors.iter().any(|r| r.id == *id));
    for r in &mirrors {
        let was = all.get(&r.id).cloned().unwrap_or_default();
        let mut lag = check(app, r, &was, now);
        // Deleted while it was read: neither told nor kept.
        if !app.engine.repo(&r.name).is_ok_and(|x| x.id == r.id) {
            all.remove(&r.id);
            continue;
        }
        if let Err(e) = tell(app, r, &mut lag, now) {
            tracing::warn!("mirror lag of {}: {e}", r.name);
        }
        all.insert(r.id, lag);
    }
    keep(app, &mut all)
}

/// Runs the lag watch: a round a minute after the start, then every
/// [`LAG_EVERY`], until the server stops.
pub fn watch(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            let a = app.clone();
            let round =
                pkgpod_proto::client::spawn_blocking(move || check_all(&a, pkgpod_base::now()))
                    .await;
            match round {
                Ok(Err(e)) => tracing::warn!("mirror lag: {e}"),
                Err(e) => tracing::warn!("mirror lag: {e}"),
                Ok(Ok(())) => {}
            }
            tokio::time::sleep(LAG_EVERY).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving::proxy::tests::{app, get, reply, stub};

    /// A deb mirror `name` of `source`, public, made by a server admin.
    fn deb_mirror(app: &App, name: &str, source: &str, more: Value) -> RepoInfo {
        let mut settings = json!({"source": source, "dists": ["stable"], "visibility": "public"});
        for (k, v) in more.as_object().unwrap() {
            settings[k] = v.clone();
        }
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings,
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap()
    }

    /// A Release dated `date`.
    fn release(date: &str) -> String {
        format!("Origin: acme\nSuite: stable\nDate: {date}\nSHA256:\n")
    }

    /// A sync of `r` that ended `state` at `at`, its report `report`; one
    /// that went well leaves a tree and is kept.
    fn synced(app: &App, r: &RepoInfo, state: &str, at: i64, report: Value) {
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO jobs (repo, kind, state, actor, created, started, finished, summary, report)
                     VALUES (?1, 'sync', ?2, 'test', ?3, ?3, ?4, '', ?5)",
                    rusqlite::params![r.id, state, at - 60, at, report.to_string()],
                )
            })
            .unwrap();
        if state == "ok" {
            let dist = r.tree_dir().join("dists/stable");
            std::fs::create_dir_all(&dist).unwrap();
            std::fs::write(
                dist.join("Release"),
                release("Thu, 04 Dec 2025 08:00:00 UTC"),
            )
            .unwrap();
            keep_synced(app, r, at, "", &report);
        }
    }

    /// What a mirror serves is its tree, as its last good sync kept says
    /// or else by the tree's time: not its jobs. A deb mirror's tree
    /// serves nothing without a dist's Release (its packages alone, a
    /// dist staged); kept, with its tree gone, it serves nothing either.
    #[tokio::test(flavor = "multi_thread")]
    async fn mirror_served_is_its_tree_not_its_jobs() {
        let (_d, app) = app();
        let m = deb_mirror(&app, "debian", "http://deb.example.org/debian/", json!({}));
        assert_eq!(served(&app, &m), None);
        let tree = m.tree_dir();
        std::fs::create_dir_all(tree.join("pool/main/h")).unwrap();
        std::fs::write(tree.join("pool/main/h/hello_1.0.0_all.deb"), "deb").unwrap();
        std::fs::create_dir_all(tree.join("dists/.pkgpod-tmp-stable")).unwrap();
        std::fs::write(tree.join("dists/.pkgpod-tmp-stable/Release"), "x").unwrap();
        assert_eq!(served(&app, &m), None, "packages alone, a dist staged");
        std::fs::create_dir_all(tree.join("dists/stable")).unwrap();
        std::fs::write(tree.join("dists/stable/InRelease"), "x").unwrap();
        let by_tree = served(&app, &m).expect("a dist's lists");
        assert!(by_tree.at > 0 && by_tree.summary.is_empty(), "{by_tree:?}");
        let report = json!({"measure": {"tree_bytes": 2048}, "pool_files": 1});
        keep_synced(&app, &m, 1_764_838_800, "1 file(s) downloaded", &report);
        let kept = Synced {
            at: 1_764_838_800,
            summary: "1 file(s) downloaded".into(),
            bytes: Some(2048),
            files: Some(1),
        };
        assert_eq!(served(&app, &m), Some(kept));
        std::fs::remove_dir_all(&tree).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        assert_eq!(served(&app, &m), None, "kept, its tree gone");
        // Another format: any entry at its top that is not a sync's.
        let f = pkgpod_engine::NewRepo {
            name: "files".into(),
            format: "files".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://files.example.org/"}),
        };
        let f = app
            .engine
            .create_repo_as(f, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        std::fs::create_dir_all(f.tree_dir().join(".pkgpod-part")).unwrap();
        assert_eq!(served(&app, &f), None);
        std::fs::write(f.tree_dir().join("a.txt"), "hello").unwrap();
        assert!(served(&app, &f).is_some());
    }

    /// The host's mirrors.json: tunasync's fields of each public mirror;
    /// the upstream's host alone to an anonymous caller, never its path
    /// or user, nor a private mirror; whole to a server admin, with the
    /// private one.
    #[tokio::test(flavor = "multi_thread")]
    async fn mirror_status_json_hides_the_upstream_path_from_readers() {
        let (_d, app) = app();
        let src = "http://deb.example.org:8080/debian/";
        let m = deb_mirror(&app, "debian", src, json!({"schedule": "0 */6 * * *"}));
        deb_mirror(
            &app,
            "secret",
            "http://acme.example.org/x/",
            json!({"visibility": "private"}),
        );
        let report = json!({"measure": {"tree_bytes": 3u64 << 30}});
        synced(&app, &m, "ok", 1_764_838_800, report);
        synced(&app, &m, "running", 1_764_860_400, Value::Null);
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE jobs SET finished = NULL WHERE state = 'running'",
                    [],
                )
            })
            .unwrap();
        let (st, body) = get(&app, "/.well-known/pkgpod/mirrors.json").await;
        assert_eq!(st, 200);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
        let d = &v[0];
        for (k, want) in [
            ("name", json!("debian")),
            ("status", json!("syncing")),
            ("last_update", json!("2025-12-04 09:00:00 +0000")),
            ("last_update_ts", json!(1_764_838_800)),
            ("last_started", json!("2025-12-04 14:59:00 +0000")),
            ("last_ended", json!("2025-12-04 09:00:00 +0000")),
            ("size", json!("3.0 GiB")),
            ("size_bytes", json!(3u64 << 30)),
            ("upstream", json!("deb.example.org")),
            ("path", json!("/debian/")),
            ("behind", Value::Null),
            ("offline", json!(false)),
        ] {
            assert_eq!(d[k], want, "{k}: {d}");
        }
        assert!(d["next_schedule_ts"].is_i64(), "{d}");
        for hidden in ["8080", "deb.example.org/", "secret", "acme"] {
            assert!(!text.contains(hidden), "{hidden}: {text}");
        }

        // A server admin sees the source whole, and the private mirror.
        let admin = app.auth.users().unwrap().into_iter().next().unwrap();
        let caller = Caller {
            user: Some(admin),
            scope: None,
        };
        let all = on_host(&app, &caller, "localhost").unwrap();
        let names: Vec<&str> = all.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["debian", "secret"]);
        assert_eq!(all[0].upstream, src);
        assert_eq!(all[1].status, "none");
        assert_eq!(all[1].json()["last_update"], Value::Null);
    }

    /// The answer's caching: revalidated, for anonymous callers kept
    /// apart from those with credentials; HEAD as GET.
    #[tokio::test(flavor = "multi_thread")]
    async fn mirror_status_json_is_revalidated_and_varies_on_the_caller() {
        let (_d, app) = app();
        let anon = Caller::anonymous();
        let path: Vec<String> = PATH.iter().map(|s| s.to_string()).collect();
        let r = answer(&app, &anon, "localhost", &path, &Method::HEAD)
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let h = r.headers();
        assert_eq!(h[header::CONTENT_TYPE], "application/json");
        assert_eq!(h[header::VARY], "Authorization");
        let cc = h[header::CACHE_CONTROL].to_str().unwrap();
        assert!(!cc.contains("private"), "{cc}");
        let admin = app.auth.users().unwrap().into_iter().next().unwrap();
        let caller = Caller {
            user: Some(admin),
            scope: None,
        };
        let r = answer(&app, &caller, "localhost", &path, &Method::GET)
            .await
            .unwrap();
        let cc = r.headers()[header::CACHE_CONTROL].to_str().unwrap();
        assert!(cc.contains("private"), "{cc}");
        assert!(
            answer(&app, &anon, "localhost", &path, &Method::POST)
                .await
                .is_none()
        );
        assert!(
            answer(&app, &anon, "localhost", &path[..2], &Method::GET)
                .await
                .is_none()
        );
    }

    /// Release dates compare dist by dist; serials as ftpsync writes
    /// them.
    #[test]
    fn mirror_status_marks_compare() {
        let m = |serial: Option<&str>, dates: &[(&str, i64)]| Mark {
            serial: serial.map(String::from),
            dates: dates.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        };
        let ours = m(None, &[("a", 10), ("b", 20)]);
        assert_eq!(ahead(&m(None, &[("a", 10), ("b", 20)]), &ours), None);
        assert_eq!(
            ahead(&m(None, &[("a", 15), ("b", 20)]), &ours),
            Some(Some(15))
        );
        assert_eq!(ahead(&m(None, &[("a", 5), ("b", 20)]), &ours), None);
        let ours = m(Some("2026120401"), &[("trace", 10)]);
        assert_eq!(ahead(&m(Some("2026120401"), &[("trace", 10)]), &ours), None);
        let up = m(Some("2026120402"), &[("trace", 30)]);
        assert_eq!(ahead(&up, &ours), Some(Some(30)));
        assert_eq!(ahead(&ours, &up), None);
        assert_eq!(
            date_field("x\nDate: Fri, 04 Dec 2026 01:05:07 UTC\n"),
            Some(1_796_346_307)
        );
        assert_eq!(
            date_field("Date: Fri, 04 Dec 2026 01:05:07 +0000\n"),
            Some(1_796_346_307)
        );
    }

    /// A deb mirror whose upstream's Release is newer than its own is
    /// behind since the upstream's was made: the metric says how long,
    /// and past lag_alert_hours (24) a mirror-lag event goes to the
    /// hooks that take it, once; once the tree is the upstream's again,
    /// caught-up. A mirror without a schedule is not asked; an upstream
    /// not reached leaves what was found.
    #[test]
    fn mirror_status_lag_metric_and_mirror_lag_webhook() {
        use crate::ops::webhooks;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        let day = |t: i64| {
            jiff::Timestamp::from_second(t)
                .unwrap()
                .strftime("%a, %d %b %Y %H:%M:%S UTC")
                .to_string()
        };
        let (_d, app) = app();
        let hook = |name: &str, events: &[&str]| webhooks::Hook {
            name: name.into(),
            url: "http://127.0.0.1:9/hook".into(),
            kind: "json".into(),
            secret: None,
            has_secret: false,
            events: events.iter().map(|e| e.to_string()).collect(),
            repos: Vec::new(),
            active: true,
            template: String::new(),
            content_type: String::new(),
            created: 0,
            last: None,
        };
        webhooks::put_hook(&app, hook("lag", &["mirror-lag"])).unwrap();
        webhooks::put_hook(&app, hook("jobs", &["job", "version"])).unwrap();
        // The rounds' time, read once the hooks are made: a hook takes
        // what is found from the second it was made on, so one made a
        // second later than a round would take none of it.
        let now = pkgpod_base::now();
        let made = now - 25 * 3600;
        let upstream_date = Arc::new(Mutex::new(day(made)));
        let failing = Arc::new(AtomicBool::new(false));
        let (served, fails) = (upstream_date.clone(), failing.clone());
        let up = stub(move |_, path, c| match path {
            _ if fails.load(Ordering::Relaxed) => reply(c, "503 Unavailable", b""),
            "/dists/stable/Release" => {
                let body = release(&served.lock().unwrap());
                reply(c, "200 OK", body.as_bytes());
            }
            _ => reply(c, "404 Not Found", b""),
        });
        let r = deb_mirror(&app, "debian", &up, json!({"schedule": "0 */6 * * *"}));
        deb_mirror(&app, "byhand", &up, json!({}));
        let tree = r.tree_dir().join("dists/stable");
        std::fs::create_dir_all(&tree).unwrap();
        // Ours: a day and a half older than the upstream's.
        let ours = |t: i64| std::fs::write(tree.join("Release"), release(&day(t))).unwrap();
        ours(made - 36 * 3600);
        check_all(&app, now).unwrap();
        let lag = &lags(&app)[&r.id];
        assert_eq!(lag.since, Some(made), "{lag:?}");
        assert_eq!(lag.behind(now), Some(25 * 3600));
        assert_eq!(
            lags(&app).len(),
            1,
            "the mirror without a schedule is not asked"
        );
        let admin = app.auth.users().unwrap().into_iter().next().unwrap();
        let caller = Caller {
            user: Some(admin),
            scope: None,
        };
        // The metric, as of when it is read.
        let m = crate::ops::metrics::text(&app, &caller).unwrap();
        let behind: Vec<(&str, i64)> = m
            .lines()
            .filter_map(|l| l.strip_prefix("pkgpod_mirror_behind_seconds{repo=\""))
            .map(|l| {
                let (repo, v) = l.split_once("\"} ").unwrap();
                (repo, v.parse().unwrap())
            })
            .collect();
        assert_eq!(behind.len(), 1, "{m}");
        assert_eq!(behind[0].0, "debian");
        assert!((25 * 3600..25 * 3600 + 60).contains(&behind[0].1), "{m}");
        let sent = webhooks::deliveries(&app, "lag", 10).unwrap();
        assert_eq!(sent.len(), 1, "{sent:?}");
        let p = &sent[0]["payload"];
        let said = (
            &p["event"],
            &p["repo"],
            &p["state"],
            &p["behind"],
            &p["limit"],
        );
        let want = (
            &json!("mirror-lag"),
            &json!("debian"),
            &json!("behind"),
            &json!(25 * 3600),
            &json!(24 * 3600),
        );
        assert_eq!(said, want, "{p}");
        assert_eq!(p["since"], made, "{p}");
        assert!(webhooks::deliveries(&app, "jobs", 10).unwrap().is_empty());
        // Told once.
        check_all(&app, now + 3600).unwrap();
        assert_eq!(webhooks::deliveries(&app, "lag", 10).unwrap().len(), 1);
        // The tree synced to the upstream's: caught up, told so.
        ours(made);
        check_all(&app, now + 7200).unwrap();
        assert_eq!(lags(&app)[&r.id].behind(now + 7200), Some(0));
        let sent = webhooks::deliveries(&app, "lag", 10).unwrap();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["payload"]["state"], "caught-up");
        // The upstream moves on: behind since its new Release, not told
        // before a day.
        let later = now + 3 * 3600;
        *upstream_date.lock().unwrap() = day(later);
        check_all(&app, later + 600).unwrap();
        let lag = &lags(&app)[&r.id];
        assert_eq!(lag.since, Some(later));
        assert_eq!(lag.behind(later + 600), Some(600));
        assert_eq!(webhooks::deliveries(&app, "lag", 10).unwrap().len(), 2);
        // An upstream that does not answer: what was found stands, and
        // why is kept.
        failing.store(true, Ordering::Relaxed);
        check_all(&app, later + 1200).unwrap();
        let lag = &lags(&app)[&r.id];
        assert_eq!(lag.since, Some(later), "{lag:?}");
        assert!(lag.error.as_deref().unwrap().contains("503"), "{lag:?}");
    }

    /// A lag found while no hook takes `mirror-lag` is told to one
    /// added after, once; a tree briefly without its Release files keeps
    /// what was found, and that it was told.
    #[test]
    fn mirror_status_lag_told_once_a_hook_has_it() {
        use crate::ops::webhooks;
        let day = |t: i64| {
            jiff::Timestamp::from_second(t)
                .unwrap()
                .strftime("%a, %d %b %Y %H:%M:%S UTC")
                .to_string()
        };
        let (_d, app) = app();
        let now = pkgpod_base::now();
        let made = now - 25 * 3600;
        let up_release = release(&day(made));
        let up = stub(move |_, path, c| match path {
            "/dists/stable/Release" => reply(c, "200 OK", up_release.as_bytes()),
            _ => reply(c, "404 Not Found", b""),
        });
        let r = deb_mirror(&app, "debian", &up, json!({"schedule": "0 */6 * * *"}));
        let tree = r.tree_dir().join("dists/stable");
        std::fs::create_dir_all(&tree).unwrap();
        let ours = release(&day(made - 36 * 3600));
        std::fs::write(tree.join("Release"), &ours).unwrap();
        check_all(&app, now).unwrap();
        assert!(!lags(&app)[&r.id].told, "no hook had it");

        webhooks::put_hook(
            &app,
            webhooks::Hook {
                name: "lag".into(),
                url: "http://127.0.0.1:9/hook".into(),
                kind: "json".into(),
                secret: None,
                has_secret: false,
                events: vec!["mirror-lag".into()],
                repos: Vec::new(),
                active: true,
                template: String::new(),
                content_type: String::new(),
                created: 0,
                last: None,
            },
        )
        .unwrap();
        let at = pkgpod_base::now() + 60;
        check_all(&app, at).unwrap();
        let sent = webhooks::deliveries(&app, "lag", 10).unwrap();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["payload"]["state"], "behind");
        assert!(lags(&app)[&r.id].told);

        // Its Release gone for a round: found before, told before.
        std::fs::remove_file(tree.join("Release")).unwrap();
        check_all(&app, at + 60).unwrap();
        let lag = &lags(&app)[&r.id];
        assert!(lag.told && lag.since == Some(made), "{lag:?}");
        assert!(
            lag.error.as_deref().unwrap().contains("no trace"),
            "{lag:?}"
        );
        std::fs::write(tree.join("Release"), &ours).unwrap();
        check_all(&app, at + 120).unwrap();
        assert_eq!(webhooks::deliveries(&app, "lag", 10).unwrap().len(), 1);
        assert_eq!(lags(&app)[&r.id].error, None);
    }

    /// An upstream that has none of the Release files (nor a trace) its
    /// mirror's tree has, its dists gone or emptied (a sync of it fails,
    /// the tree stays), is ahead of it since the watch found it so: past
    /// lag_alert_hours a mirror-lag event says it is behind, and once the
    /// upstream has them again as the tree does, caught-up.
    #[test]
    fn mirror_status_lag_tells_an_upstream_whose_release_files_are_gone() {
        use crate::ops::webhooks;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (_d, app) = app();
        let hook = webhooks::Hook {
            name: "lag".into(),
            url: "http://127.0.0.1:9/hook".into(),
            kind: "json".into(),
            secret: None,
            has_secret: false,
            events: vec!["mirror-lag".into()],
            repos: Vec::new(),
            active: true,
            template: String::new(),
            content_type: String::new(),
            created: 0,
            last: None,
        };
        webhooks::put_hook(&app, hook).unwrap();
        // Read once the hook is made (it takes what is found from then).
        let now = pkgpod_base::now();
        let date = "Fri, 04 Dec 2026 01:05:07 UTC";
        let gone = Arc::new(AtomicBool::new(true));
        let is_gone = gone.clone();
        let up = stub(move |_, path, c| match path {
            "/dists/stable/Release" if !is_gone.load(Ordering::Relaxed) => {
                reply(c, "200 OK", release(date).as_bytes())
            }
            _ => reply(c, "404 Not Found", b""),
        });
        let r = deb_mirror(&app, "debian", &up, json!({"schedule": "0 */6 * * *"}));
        let tree = r.tree_dir().join("dists/stable");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("Release"), release(date)).unwrap();
        check_all(&app, now).unwrap();
        let lag = &lags(&app)[&r.id];
        assert_eq!(
            (lag.since, lag.behind(now)),
            (Some(now), Some(0)),
            "{lag:?}"
        );
        let said = lag.error.as_deref().unwrap();
        assert!(said.contains("no trace or Release files"), "{lag:?}");
        assert!(webhooks::deliveries(&app, "lag", 10).unwrap().is_empty());
        // Still so a day and an hour on: behind since first found, told.
        let later = now + 25 * 3600;
        check_all(&app, later).unwrap();
        let lag = &lags(&app)[&r.id];
        assert_eq!(lag.since, Some(now), "{lag:?}");
        assert_eq!(lag.behind(later), Some(25 * 3600));
        let sent = webhooks::deliveries(&app, "lag", 10).unwrap();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["payload"]["state"], "behind", "{sent:?}");
        // The upstream has them again, as the tree does: caught up.
        gone.store(false, Ordering::Relaxed);
        check_all(&app, later + 3600).unwrap();
        let lag = &lags(&app)[&r.id];
        assert_eq!(lag.behind(later + 3600), Some(0), "{lag:?}");
        assert_eq!(lag.error, None);
        let sent = webhooks::deliveries(&app, "lag", 10).unwrap();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0]["payload"]["state"], "caught-up");
    }

    /// What the watch found of a mirror goes as it is deleted; a round
    /// that read one deleted since keeps nothing of it.
    #[test]
    fn mirror_lag_of_a_deleted_mirror_is_not_kept() {
        let (_d, app) = app();
        let ids: Vec<i64> = ["one", "two"]
            .iter()
            .map(|n| {
                let s = json!({"schedule": "0 */6 * * *"});
                deb_mirror(&app, n, "http://127.0.0.1:9/", s).id
            })
            .collect();
        check_all(&app, pkgpod_base::now()).unwrap();
        let kept = |app: &App| lags(app).keys().copied().collect::<Vec<i64>>();
        assert_eq!(kept(&app), ids);
        app.delete_repo("one", "test", true).unwrap();
        assert_eq!(kept(&app), [ids[1]]);
        // As a round that began before the delete would keep it.
        let mut all = lags(&app);
        all.insert(ids[0], Lag::default());
        keep(&app, &mut all).unwrap();
        assert_eq!(kept(&app), [ids[1]]);
    }

    /// The watch's scratch goes as it ends, and with it the state
    /// directory it made again for a mirror deleted while it read (its
    /// delete removed the one before); one still there keeps its own.
    #[test]
    fn mirror_lag_leaves_no_state_of_a_deleted_mirror() {
        let (_d, app) = app();
        let r = deb_mirror(&app, "near", "rsync://127.0.0.1:1/debian/", json!({}));
        let scratch = lag_scratch(&r);
        let state = scratch.parent().unwrap().to_path_buf();
        let read = || {
            std::fs::create_dir_all(&scratch).unwrap();
            std::fs::write(scratch.join("read"), "Date: x").unwrap();
        };
        read();
        drop_lag_scratch(&app, &r);
        assert!(!scratch.exists() && state.is_dir());
        app.delete_repo("near", "test", true).unwrap();
        assert!(!state.exists());
        read();
        drop_lag_scratch(&app, &r);
        assert!(!state.exists());
    }
}
