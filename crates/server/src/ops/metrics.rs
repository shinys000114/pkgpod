// SPDX-License-Identifier: AGPL-3.0-only

//! `/metrics` on the management listener, in Prometheus' text format.
//! Each repository's series are there for callers who may read it
//! (anonymous: the public ones), as everywhere else; the server's own
//! (its storages, their read caches and disks, requests, collections
//! and checks, settings, webhooks, the process and its cgroup) for
//! server admins alone.
//! Counters count since the process started (`pkgpod_start_time_seconds`
//! says when); the rest are gauges.

use std::fmt::Write;
use std::path::Path;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::Kind;

use crate::api::Who;
use crate::ops::disk::{DiskState, Fs, Reading};
use crate::ops::runs::{Outcome, Task};
use crate::ops::{cache, limit, runs, settings, webhooks};
use crate::{App, Result};

fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Out(String);

impl Out {
    fn help(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    fn line(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        let l: Vec<String> = labels
            .iter()
            .map(|(k, v)| format!("{k}=\"{}\"", label(v)))
            .collect();
        if l.is_empty() {
            let _ = writeln!(self.0, "{name} {v}");
        } else {
            let _ = writeln!(self.0, "{name}{{{}}} {v}", l.join(","));
        }
    }
}

pub fn text(app: &App, caller: &crate::auth::Caller) -> Result<String> {
    let mut o = Out(String::new());
    o.help("pkgpod_info", "gauge", "The running pkgpod.");
    o.line("pkgpod_info", &[("version", pkgpod_base::version())], 1);
    o.help(
        "pkgpod_start_time_seconds",
        "gauge",
        "When this process started (the counters count since).",
    );
    o.line("pkgpod_start_time_seconds", &[], app.started);
    let repos: Vec<_> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| crate::serving::role(app, caller, r).is_some())
        .collect();
    let counts = app.engine.catalog_counts()?;
    let totals = app.stats.totals();
    o.help(
        "pkgpod_repository_info",
        "gauge",
        "A repository: its format, kind and visibility (who may read it).",
    );
    for r in &repos {
        let kind = r.kind.as_str();
        let vis = crate::serving::visibility(app, r);
        o.line(
            "pkgpod_repository_info",
            &[
                ("repo", &r.name),
                ("format", &r.format),
                ("kind", kind),
                ("visibility", vis.as_str()),
            ],
            1,
        );
    }
    o.help(
        "pkgpod_repository_offline",
        "gauge",
        "1 if a repository's storage is offline (or, a group's, one it lists): it answers 503.",
    );
    for r in &repos {
        let off = crate::api::storages::offline(app, r);
        o.line(
            "pkgpod_repository_offline",
            &[("repo", &r.name)],
            u8::from(off),
        );
    }
    if caller.is_admin() {
        o.help(
            "pkgpod_storage_offline",
            "gauge",
            "1 if a storage's directory did not hold its mark as the server started.",
        );
        for s in app.engine.storage_list()? {
            let off = u8::from(s.offline.is_some());
            o.line("pkgpod_storage_offline", &[("storage", &s.name)], off);
        }
        // What the daily run last found of the audit log's hash chain.
        if let Some((at, broken)) = crate::auth::audit::last_check(&app.db) {
            o.help(
                "pkgpod_audit_chain_broken",
                "gauge",
                "1 if the daily check found an audit row changed, or one removed before it (the server's log names it).",
            );
            o.line("pkgpod_audit_chain_broken", &[], u8::from(broken > 0));
            o.help(
                "pkgpod_audit_chain_checked_timestamp_seconds",
                "gauge",
                "When the daily run last checked the audit log's hash chain.",
            );
            o.line("pkgpod_audit_chain_checked_timestamp_seconds", &[], at);
        }
        server(&mut o, app)?;
        process(&mut o, Path::new("/proc/self"), Path::new(CGROUP));
    }
    o.help(
        "pkgpod_repository_packages",
        "gauge",
        "Catalog rows (package versions, files, tags) of the current version.",
    );
    for r in &repos {
        o.line(
            "pkgpod_repository_packages",
            &[("repo", &r.name)],
            counts.get(&r.name).copied().unwrap_or(0),
        );
    }
    o.help(
        "pkgpod_repository_version",
        "gauge",
        "The current version's number.",
    );
    let mut updated = Vec::new();
    for r in repos.iter().filter(|r| r.kind.versioned()) {
        if let Some(v) = app.engine.current(r)? {
            o.line("pkgpod_repository_version", &[("repo", &r.name)], v.seq);
            updated.push((r.name.clone(), v.created));
        }
    }
    o.help(
        "pkgpod_repository_updated_timestamp_seconds",
        "gauge",
        "When the current version was made.",
    );
    for (name, t) in &updated {
        o.line(
            "pkgpod_repository_updated_timestamp_seconds",
            &[("repo", name)],
            t,
        );
    }
    let mut syncs = Vec::new();
    for r in repos.iter().filter(|r| r.kind == Kind::Mirror) {
        let jobs: Vec<_> = crate::jobs::list(&app.db, Some(r.id), 50)?
            .into_iter()
            .filter(|j| j.kind == "sync")
            .collect();
        let ok = jobs.first().map(|j| j.state.as_str());
        let last_ok = jobs
            .iter()
            .find(|j| j.state == "ok")
            .and_then(|j| j.finished);
        syncs.push((r.name.clone(), ok.map(String::from), last_ok));
    }
    o.help(
        "pkgpod_mirror_sync_ok",
        "gauge",
        "1 if a mirror's last finished sync went well.",
    );
    for (name, state, last_ok) in &syncs {
        let good = match state.as_deref() {
            Some("ok") => 1,
            Some("running" | "queued" | "stopped") if last_ok.is_some() => 1,
            _ => 0,
        };
        o.line("pkgpod_mirror_sync_ok", &[("repo", name)], good);
    }
    o.help(
        "pkgpod_mirror_last_success_timestamp_seconds",
        "gauge",
        "When a mirror's last good sync finished.",
    );
    for (name, _, last_ok) in &syncs {
        if let Some(t) = last_ok {
            o.line(
                "pkgpod_mirror_last_success_timestamp_seconds",
                &[("repo", name)],
                t,
            );
        }
    }
    let stops = crate::jobs::stops(&app.db)?;
    o.help(
        "pkgpod_jobs_stopped",
        "gauge",
        "A repository's jobs kept that the server stopped under.",
    );
    for r in &repos {
        let (stopped, _) = stops.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_jobs_stopped", &[("repo", &r.name)], stopped);
    }
    o.help(
        "pkgpod_jobs_retried",
        "gauge",
        "A repository's jobs kept that ran a stopped one again.",
    );
    for r in &repos {
        let (_, retried) = stops.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_jobs_retried", &[("repo", &r.name)], retried);
    }
    o.help(
        "pkgpod_proxy_cache_bytes",
        "gauge",
        "What a proxy keeps of files fetched from its upstream.",
    );
    for r in repos.iter().filter(|r| r.kind == Kind::Proxy) {
        let (files, _) = app.engine.cache_size(&r.name)?;
        o.line("pkgpod_proxy_cache_bytes", &[("repo", &r.name)], files);
    }
    o.help(
        "pkgpod_served_files_total",
        "counter",
        "Files served whole to a GET (indexes too).",
    );
    for r in &repos {
        let (served, _) = totals.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_served_files_total", &[("repo", &r.name)], served);
    }
    o.help(
        "pkgpod_downloads_total",
        "counter",
        "Package downloads counted (written to the statistics).",
    );
    for r in &repos {
        let (_, d) = totals.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_downloads_total", &[("repo", &r.name)], d);
    }
    Ok(o.0)
}

/// Where cgroup v2 is mounted.
const CGROUP: &str = "/sys/fs/cgroup";

/// The server's own series, but for the process's: its disks as last
/// read, its storages' read caches, its requests, its last collection
/// and scrub, its settings rows going away and its failing webhooks.
fn server(o: &mut Out, app: &App) -> Result<()> {
    disks(o, &app.disk.reading());
    storage_cache(o, &app.read_cache.report());
    requests(o, app);
    tasks(o, app)?;
    config(o, app)?;
    o.help(
        "pkgpod_webhooks_failing",
        "gauge",
        "Active webhooks whose last delivery tried did not go: failed for good, or to be tried again.",
    );
    o.line(
        "pkgpod_webhooks_failing",
        &[],
        webhooks::failing(app)?.len(),
    );
    Ok(())
}

/// A disk state's name: `ok`, `warn`, `refuse`.
fn state_name(s: DiskState) -> &'static str {
    match s {
        DiskState::Ok => "ok",
        DiskState::Warn => "warn",
        DiskState::Refuse => "refuse",
    }
}

/// A filesystem's labels: the online storages on it, by name
/// (comma-separated, as `storages` holds them), and whether the data
/// directory is.
fn fs_labels<'a>(storages: &'a str, f: &Fs) -> [(&'static str, &'a str); 2] {
    let data_dir = if f.data_dir { "true" } else { "false" };
    [("storages", storages), ("data_dir", data_dir)]
}

/// A series of each filesystem: its name, its help and its value.
type OfFs = (&'static str, &'static str, fn(&Fs) -> String);

/// Each filesystem as last read (every 30 s, and when the thresholds or
/// the storages change).
fn disks(o: &mut Out, r: &Reading) {
    let each: Vec<(String, &Fs)> = r.fs.iter().map(|f| (f.storages.join(","), f)).collect();
    let families: [OfFs; 3] = [
        (
            "pkgpod_disk_size_bytes",
            "The size of a filesystem that holds online storages or the data directory.",
            |f| f.size.to_string(),
        ),
        (
            "pkgpod_disk_free_bytes",
            "Its bytes free to the server (f_bavail).",
            |f| f.free.to_string(),
        ),
        (
            "pkgpod_disk_used_ratio",
            "How full it is as the disk thresholds read it: 1 - f_bavail/f_blocks in whole percent, rounded down, as a ratio.",
            |f| (f64::from(f.used) / 100.0).to_string(),
        ),
    ];
    for (name, help, value) in families {
        o.help(name, "gauge", help);
        for (s, f) in &each {
            o.line(name, &fs_labels(s, f), value(f));
        }
    }
    o.help(
        "pkgpod_disk_state",
        "gauge",
        "1 for its state: ok, warn (at or past disk_warn_percent) or refuse (at or past disk_refuse_percent: it takes no new bytes).",
    );
    for (s, f) in &each {
        let [a, b] = fs_labels(s, f);
        for st in [DiskState::Ok, DiskState::Warn, DiskState::Refuse] {
            let labels = [a, b, ("state", state_name(st))];
            o.line("pkgpod_disk_state", &labels, u8::from(f.state == st));
        }
    }
}

/// A series of each storage's read cache: its name, its type, its help
/// and its value.
type OfCache = (
    &'static str,
    &'static str,
    &'static str,
    fn(&cache::Report) -> String,
);

/// Each storage's read cache that `storage_cache` names
/// ([`crate::ops::cache`]), none when it names none.
fn storage_cache(o: &mut Out, all: &[cache::Report]) {
    if all.is_empty() {
        return;
    }
    let families: [OfCache; 7] = [
        (
            "pkgpod_storage_cache_up",
            "gauge",
            "1 while a storage's read cache is used: its directory checked, what it holds read, its storage online.",
            |r| u8::from(r.state == cache::Shown::Serving).to_string(),
        ),
        (
            "pkgpod_storage_cache_limit_bytes",
            "gauge",
            "Its size, as storage_cache gives it.",
            |r| r.cap.to_string(),
        ),
        (
            "pkgpod_storage_cache_size_bytes",
            "gauge",
            "The bytes it holds.",
            |r| r.bytes.to_string(),
        ),
        (
            "pkgpod_storage_cache_entries",
            "gauge",
            "The files it holds.",
            |r| r.entries.to_string(),
        ),
        (
            "pkgpod_storage_cache_hits_total",
            "counter",
            "GETs of the storage's files answered from it.",
            |r| r.hits.to_string(),
        ),
        (
            "pkgpod_storage_cache_misses_total",
            "counter",
            "GETs of the storage's files answered from the storage while it was used.",
            |r| r.misses.to_string(),
        ),
        (
            "pkgpod_storage_cache_served_bytes_total",
            "counter",
            "The bytes read from it to answer.",
            |r| r.served.to_string(),
        ),
    ];
    for (name, kind, help, value) in families {
        o.help(name, kind, help);
        for r in all {
            o.line(name, &[("storage", &r.storage)], value(r));
        }
    }
}

/// The requests each listener's limit holds, its limit and those it
/// refused: the serving listeners share one (`max_requests`), the
/// management listener has its own (the scrape itself is in it), and
/// refuses past one client address's places too.
fn requests(o: &mut Out, app: &App) {
    let pools = [
        (
            "serving",
            &app.limits.serving,
            app.limits.max_requests(&app.db),
        ),
        ("management", &app.limits.management, limit::MANAGEMENT),
    ];
    o.help(
        "pkgpod_requests_in_flight",
        "gauge",
        "Requests a listener's limit holds now, from their arrival until their answer's headers go out (the serving listeners share one).",
    );
    for (l, pool, _) in &pools {
        o.line(
            "pkgpod_requests_in_flight",
            &[("listener", l)],
            pool.in_flight(),
        );
    }
    o.help(
        "pkgpod_requests_limit",
        "gauge",
        "Requests a listener's limit takes at once (serving: max_requests, 0 for no limit).",
    );
    for (l, _, max) in &pools {
        o.line("pkgpod_requests_limit", &[("listener", l)], max);
    }
    o.help(
        "pkgpod_requests_rejected_total",
        "counter",
        "Requests answered 503 at once: past a listener's limit (reason limit), or past the management listener's per client address (reason per_address).",
    );
    for (l, pool, _) in &pools {
        o.line(
            "pkgpod_requests_rejected_total",
            &[("listener", l), ("reason", "limit")],
            pool.refused(),
        );
    }
    o.line(
        "pkgpod_requests_rejected_total",
        &[("listener", "management"), ("reason", "per_address")],
        app.limits.per_address.refused(),
    );
}

/// An outcome's name: `ok`, `problems`, `failed`.
fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Ok => "ok",
        Outcome::Problems => "problems",
        Outcome::Failed => "failed",
    }
}

/// The last garbage collection's and scrub's, once one is kept
/// ([`runs`]).
fn tasks(o: &mut Out, app: &App) -> Result<()> {
    let mut kept = Vec::new();
    for t in [Task::Gc, Task::Scrub] {
        if let Some(r) = runs::last(&app.db, t)? {
            kept.push((t.name(), r));
        }
    }
    o.help(
        "pkgpod_run_last_timestamp_seconds",
        "gauge",
        "When the last run of a server task (gc, scrub) ended, however it went.",
    );
    for (t, r) in &kept {
        o.line("pkgpod_run_last_timestamp_seconds", &[("task", t)], r.time);
    }
    o.help(
        "pkgpod_run_outcome",
        "gauge",
        "1 for how its last run went: ok (to its end, nothing left wrong), problems (to its end, something found wrong and left) or failed (not to its end).",
    );
    for (t, r) in &kept {
        for out in [Outcome::Ok, Outcome::Problems, Outcome::Failed] {
            let labels = [("task", *t), ("outcome", outcome_name(out))];
            o.line("pkgpod_run_outcome", &labels, u8::from(r.outcome == out));
        }
    }
    o.help(
        "pkgpod_run_last_success_timestamp_seconds",
        "gauge",
        "When a run of it last went ok.",
    );
    for (t, r) in &kept {
        if let Some(at) = r.ok_time {
            o.line(
                "pkgpod_run_last_success_timestamp_seconds",
                &[("task", t)],
                at,
            );
        }
    }
    o.help(
        "pkgpod_run_last_failure_timestamp_seconds",
        "gauge",
        "When a run of it last failed.",
    );
    for (t, r) in &kept {
        if let Some(at) = r.failed_time {
            o.line(
                "pkgpod_run_last_failure_timestamp_seconds",
                &[("task", t)],
                at,
            );
        }
    }
    o.help(
        "pkgpod_run_problems",
        "gauge",
        "Problems its last run left: a scrub's, after it settled what it could (proxy cache rows forgotten); a collection finds none, it fails.",
    );
    for (t, r) in &kept {
        let n = r.counts.get("problems").copied().unwrap_or(0);
        o.line("pkgpod_run_problems", &[("task", t)], n);
    }
    Ok(())
}

/// The settings rows going away, by why: `unknown_setting`, a row no
/// setting of this build names (another build's); `deprecated_setting`,
/// a setting set that is going away.
fn config(o: &mut Out, app: &App) -> Result<()> {
    let names: Vec<String> = app.db.read(|c| {
        let mut st = c.prepare("SELECT name FROM settings")?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    let known: Vec<&settings::Setting> = names.iter().filter_map(|n| settings::find(n)).collect();
    let unknown = names.len() - known.len();
    let going = known.iter().filter(|s| s.deprecated.is_some()).count();
    o.help(
        "pkgpod_config_deprecated",
        "gauge",
        "Settings rows going away: unknown_setting, rows this build does not know (another build's, not read); deprecated_setting, settings set that a later build drops.",
    );
    for (reason, n) in [("unknown_setting", unknown), ("deprecated_setting", going)] {
        o.line("pkgpod_config_deprecated", &[("reason", reason)], n);
    }
    Ok(())
}

/// What `/proc/<pid>/status`'s text says: the resident memory (bytes)
/// and the threads.
fn proc_status(text: &str) -> (Option<u64>, Option<u64>) {
    let field = |name: &str| {
        text.lines().find_map(|l| {
            let v = l.strip_prefix(name)?.strip_prefix(':')?;
            v.split_whitespace().next()?.parse::<u64>().ok()
        })
    };
    (field("VmRSS").map(|kb| kb * 1024), field("Threads"))
}

/// The cgroup v2 path in `/proc/<pid>/cgroup`'s text: its `0::` line's.
fn cgroup_path(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("0::"))
}

/// What a cgroup's `memory.stat` text says of its anonymous memory and
/// its page cache (bytes).
fn memory_stat(text: &str) -> (Option<u64>, Option<u64>) {
    let field = |name: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(' ')?;
            (k == name).then(|| v.trim().parse::<u64>().ok()).flatten()
        })
    };
    (field("anon"), field("file"))
}

/// The process's own series, from `proc` (`/proc/self`), and its
/// cgroup's memory, cgroup v2 mounted at `cgroup`: each one that can be
/// read (none of them elsewhere than Linux, the cgroup's not on cgroup v1
/// or without its memory controller).
fn process(o: &mut Out, proc: &Path, cgroup: &Path) {
    let status = std::fs::read_to_string(proc.join("status")).unwrap_or_default();
    let (rss, threads) = proc_status(&status);
    let fds = std::fs::read_dir(proc.join("fd")).map(Iterator::count).ok();
    let max_fds = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    for (name, help, v) in [
        (
            "process_resident_memory_bytes",
            "Resident memory size in bytes.",
            rss,
        ),
        (
            "process_open_fds",
            "Number of open file descriptors.",
            fds.map(|n| n as u64),
        ),
        (
            "process_max_fds",
            "Maximum number of open file descriptors (the soft limit).",
            max_fds,
        ),
        (
            "process_threads",
            "Number of OS threads in the process.",
            threads,
        ),
    ] {
        if let Some(v) = v {
            o.help(name, "gauge", help);
            o.line(name, &[], v);
        }
    }
    let at = std::fs::read_to_string(proc.join("cgroup")).unwrap_or_default();
    let Some(rel) = cgroup_path(&at) else {
        return;
    };
    let stat = cgroup
        .join(rel.trim().trim_start_matches('/'))
        .join("memory.stat");
    let Ok(stat) = std::fs::read_to_string(stat) else {
        return;
    };
    let (anon, file) = memory_stat(&stat);
    for (name, help, v) in [
        (
            "pkgpod_cgroup_memory_anon_bytes",
            "Anonymous memory of the server's cgroup (memory.stat anon): its heaps and its children's (rsync).",
            anon,
        ),
        (
            "pkgpod_cgroup_memory_file_bytes",
            "Page cache charged to the server's cgroup (memory.stat file).",
            file,
        ),
    ] {
        if let Some(v) = v {
            o.help(name, "gauge", help);
            o.line(name, &[], v);
        }
    }
}

pub async fn metrics(State(app): State<Arc<App>>, Who(c): Who) -> Result<Response> {
    let body = crate::api::blocking(&app, move |app| {
        let _ = app.stats.flush(app);
        text(app, &c)
    })
    .await?;
    let mut r = body.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Caller;
    use std::time::Duration;

    fn admin(app: &App) -> Caller {
        let user = app.auth.users().unwrap().into_iter().next().unwrap();
        assert!(user.admin);
        Caller {
            user: Some(user),
            scope: None,
        }
    }

    /// The server's own series, for a server admin alone: each
    /// filesystem's size, room and state as last read; each listener's
    /// requests; the last collection's and scrub's runs; the settings
    /// rows this build does not know; the failing webhooks; the
    /// process.
    #[test]
    fn metrics_server_admin_sees_the_server_itself() {
        let (d, app) = crate::serving::proxy::tests::app();
        let avail = crate::ops::disk::tests::fake(&app);
        app.engine
            .set_storage("big", &d.path().join("big"), false)
            .unwrap();
        // The data directory's (main's) 90% used: warned of; big's 50%.
        *avail.lock().unwrap() = (100, 500);
        app.disk.sample(&app);
        let at = |t: i64, o: Outcome| runs::Run::new(t, Duration::from_secs(1), "admin", o, "");
        runs::record(&app.db, Task::Gc, at(100, Outcome::Ok)).unwrap();
        runs::record(&app.db, Task::Gc, at(200, Outcome::Failed)).unwrap();
        let found = at(300, Outcome::Problems)
            .count("found", 5)
            .count("problems", 3);
        runs::record(&app.db, Task::Scrub, found).unwrap();
        crate::auth::keys::set_setting(&app.db, "retired_setting", Some("1")).unwrap();
        crate::auth::keys::set_setting(&app.db, "jobs_days", Some("5")).unwrap();

        let m = text(&app, &admin(&app)).unwrap();
        let main = "storages=\"main\",data_dir=\"true\"";
        let big = "storages=\"big\",data_dir=\"false\"";
        for line in [
            format!("pkgpod_disk_size_bytes{{{main}}} 4096000"),
            format!("pkgpod_disk_free_bytes{{{main}}} 409600"),
            format!("pkgpod_disk_used_ratio{{{main}}} 0.9"),
            format!("pkgpod_disk_state{{{main},state=\"ok\"}} 0"),
            format!("pkgpod_disk_state{{{main},state=\"warn\"}} 1"),
            format!("pkgpod_disk_state{{{main},state=\"refuse\"}} 0"),
            format!("pkgpod_disk_used_ratio{{{big}}} 0.5"),
            format!("pkgpod_disk_state{{{big},state=\"ok\"}} 1"),
            "pkgpod_requests_in_flight{listener=\"serving\"} 0".into(),
            "pkgpod_requests_limit{listener=\"serving\"} 256".into(),
            "pkgpod_requests_limit{listener=\"management\"} 64".into(),
            "pkgpod_requests_rejected_total{listener=\"serving\",reason=\"limit\"} 0".into(),
            "pkgpod_requests_rejected_total{listener=\"management\",reason=\"limit\"} 0".into(),
            "pkgpod_requests_rejected_total{listener=\"management\",reason=\"per_address\"} 0"
                .into(),
            "pkgpod_run_last_timestamp_seconds{task=\"gc\"} 200".into(),
            "pkgpod_run_outcome{task=\"gc\",outcome=\"failed\"} 1".into(),
            "pkgpod_run_outcome{task=\"gc\",outcome=\"ok\"} 0".into(),
            "pkgpod_run_last_success_timestamp_seconds{task=\"gc\"} 100".into(),
            "pkgpod_run_last_failure_timestamp_seconds{task=\"gc\"} 200".into(),
            "pkgpod_run_problems{task=\"gc\"} 0".into(),
            "pkgpod_run_last_timestamp_seconds{task=\"scrub\"} 300".into(),
            "pkgpod_run_outcome{task=\"scrub\",outcome=\"problems\"} 1".into(),
            "pkgpod_run_problems{task=\"scrub\"} 3".into(),
            "pkgpod_config_deprecated{reason=\"unknown_setting\"} 1".into(),
            "pkgpod_config_deprecated{reason=\"deprecated_setting\"} 0".into(),
            "pkgpod_webhooks_failing 0".into(),
        ] {
            assert!(m.lines().any(|l| l == line), "{line}:\n{m}");
        }
        // A scrub that never went ok nor failed has neither time.
        for none in [
            "pkgpod_run_last_success_timestamp_seconds{task=\"scrub\"}",
            "pkgpod_run_last_failure_timestamp_seconds{task=\"scrub\"}",
        ] {
            assert!(!m.contains(none), "{none}:\n{m}");
        }
        // Each family once, its samples together.
        let mut seen: Vec<&str> = Vec::new();
        for l in m.lines().filter(|l| !l.starts_with('#')) {
            let name = l.split(['{', ' ']).next().unwrap();
            if seen.last() != Some(&name) {
                assert!(!seen.contains(&name), "{name} twice:\n{m}");
                seen.push(name);
            }
        }

        let anon = text(&app, &Caller::anonymous()).unwrap();
        for p in [
            "pkgpod_disk_",
            "pkgpod_requests_",
            "pkgpod_run_",
            "pkgpod_config_",
            "pkgpod_webhooks_",
            "process_",
            "pkgpod_cgroup_",
        ] {
            // The cgroup's only where the machine running the test has
            // cgroup v2 with its memory controller.
            assert!(p == "pkgpod_cgroup_" || m.contains(p), "{p}:\n{m}");
            assert!(!anon.contains(p), "{p}:\n{anon}");
        }
    }

    /// The process's series from /proc: its resident memory, open file
    /// descriptors and threads; its cgroup's anonymous memory and page
    /// cache from cgroup v2's memory.stat; none of what cannot be read.
    #[test]
    fn metrics_process_and_cgroup_are_read_from_proc() {
        let d = tempfile::tempdir().unwrap();
        let proc = d.path().join("proc");
        std::fs::create_dir_all(proc.join("fd")).unwrap();
        for fd in ["0", "1", "2"] {
            std::fs::write(proc.join("fd").join(fd), "").unwrap();
        }
        std::fs::write(
            proc.join("status"),
            "Name:\tpkgpod\nVmRSSx:\t1 kB\nVmRSS:\t   2048 kB\nThreads:\t7\n",
        )
        .unwrap();
        std::fs::write(proc.join("cgroup"), "0::/system.slice/pkgpod.service\n").unwrap();
        let cg = d.path().join("cgroup");
        let unit = cg.join("system.slice/pkgpod.service");
        std::fs::create_dir_all(&unit).unwrap();
        std::fs::write(
            unit.join("memory.stat"),
            "anon 4096\nfile 8192\nanon_thp 0\nfile_mapped 12\n",
        )
        .unwrap();

        let read = |proc: &Path| {
            let mut o = Out(String::new());
            process(&mut o, proc, &cg);
            o.0
        };
        let m = read(&proc);
        for line in [
            "process_resident_memory_bytes 2097152",
            "process_open_fds 3",
            "process_threads 7",
            "pkgpod_cgroup_memory_anon_bytes 4096",
            "pkgpod_cgroup_memory_file_bytes 8192",
        ] {
            assert!(m.lines().any(|l| l == line), "{line}:\n{m}");
        }
        assert!(m.contains("# TYPE process_max_fds gauge"), "{m}");

        // cgroup v1, and a process with nothing in /proc: none.
        std::fs::write(
            proc.join("cgroup"),
            "4:memory:/system.slice/pkgpod.service\n",
        )
        .unwrap();
        assert!(!read(&proc).contains("cgroup"), "{m}");
        let m = read(&d.path().join("nothing"));
        assert!(
            !m.contains("process_open_fds") && !m.contains("process_threads"),
            "{m}"
        );
        assert!(!m.contains("resident") && !m.contains("cgroup"), "{m}");
    }
}
