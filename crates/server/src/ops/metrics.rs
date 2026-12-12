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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::{Kind, RepoInfo};
use serde_json::{Value, json};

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
    // As the status API says them: the last good sync as what each
    // serves says, not its jobs (pruned, and not in a dump).
    let mut syncs = Vec::new();
    for r in repos.iter().filter(|r| r.kind == Kind::Mirror) {
        let st = crate::serving::mirrors::SyncState::of(app, r)?;
        syncs.push((r.name.as_str(), st.ok(), st.good));
    }
    // As the status API counts them: packages by name (one in 22 files
    // is 1), files apart; a mirror the pool files its last good sync
    // counted, a group nothing of its own.
    let mut files = Vec::new();
    o.help(
        "pkgpod_repository_packages",
        "gauge",
        "Packages (names: images, a files repository's file names) of the current version.",
    );
    for r in &repos {
        let (names, rows) = counts.get(&r.name).copied().unwrap_or((0, 0));
        match r.kind {
            Kind::Group => {}
            Kind::Mirror => {
                let kept = syncs.iter().find(|s| s.0 == r.name);
                let n = kept.and_then(|s| s.2.as_ref()?.files);
                files.extend(n.map(|n| (r.name.as_str(), n)));
            }
            _ => {
                o.line("pkgpod_repository_packages", &[("repo", &r.name)], names);
                files.push((r.name.as_str(), rows));
            }
        }
    }
    o.help(
        "pkgpod_repository_files",
        "gauge",
        "Files of the current version (a package in several files counts each); a mirror's, those its last good sync counted.",
    );
    for (name, n) in &files {
        o.line("pkgpod_repository_files", &[("repo", name)], n);
    }
    // Lane d (P10b): what hosted repositories hold, and their quotas.
    o.help(
        "pkgpod_repo_bytes",
        "gauge",
        "Bytes a hosted repository holds as last measured, with what was committed since (none before its first measure).",
    );
    let mut quotas = Vec::new();
    for r in repos.iter().filter(|r| r.kind == Kind::Hosted) {
        if let Some(n) = app.engine.quota_used(r)? {
            o.line("pkgpod_repo_bytes", &[("repo", &r.name)], n);
        }
        if let Some(q) = pkgpod_engine::quota::quota_of(r) {
            quotas.push((r.name.as_str(), q));
        }
    }
    o.help(
        "pkgpod_repo_quota_bytes",
        "gauge",
        "A hosted repository's quota (quota_mib) in bytes, where it has one.",
    );
    for (name, q) in &quotas {
        o.line("pkgpod_repo_quota_bytes", &[("repo", name)], q);
    }
    o.help(
        "pkgpod_repo_quota_refusals_total",
        "counter",
        "Writes refused (507) as they would take a repository past its quota.",
    );
    let refused = crate::ops::quota::refusals(app);
    for r in repos.iter().filter(|r| r.kind == Kind::Hosted) {
        if let Some(n) = refused.get(&r.name) {
            o.line("pkgpod_repo_quota_refusals_total", &[("repo", &r.name)], n);
        }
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
    o.help(
        "pkgpod_mirror_sync_ok",
        "gauge",
        "1 if a mirror's last finished sync went well.",
    );
    for (name, ok, _) in &syncs {
        o.line("pkgpod_mirror_sync_ok", &[("repo", name)], u8::from(*ok));
    }
    o.help(
        "pkgpod_mirror_last_success_timestamp_seconds",
        "gauge",
        "When a mirror's last good sync finished.",
    );
    for (name, _, good) in &syncs {
        if let Some(t) = good.as_ref().map(|g| g.at) {
            o.line(
                "pkgpod_mirror_last_success_timestamp_seconds",
                &[("repo", name)],
                t,
            );
        }
    }
    o.help(
        "pkgpod_mirror_behind_seconds",
        "gauge",
        "How long a mirror's upstream has been ahead of it (0: it is not), as the hourly lag watch last found; a deb mirror with a schedule only.",
    );
    let lags = crate::serving::mirrors::lags(app);
    let now = pkgpod_base::now();
    for r in repos.iter().filter(|r| r.kind == Kind::Mirror) {
        if let Some(b) = lags.get(&r.id).and_then(|l| l.behind(now)) {
            o.line("pkgpod_mirror_behind_seconds", &[("repo", &r.name)], b);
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
    // Its upstream's health, as this server saw it since it started
    // (`crate::serving::health`).
    let proxies: Vec<_> = repos
        .iter()
        .filter(|r| r.kind == Kind::Proxy)
        .map(|r| (r.name.as_str(), app.upstreams.state(r.id)))
        .collect();
    o.help(
        "pkgpod_proxy_upstream_failures_total",
        "counter",
        "Requests a proxy's upstream failed (no answer, an error, what cannot be used) since the server started.",
    );
    for (name, st) in &proxies {
        o.line(
            "pkgpod_proxy_upstream_failures_total",
            &[("repo", name)],
            st.total,
        );
    }
    o.help(
        "pkgpod_proxy_upstream_failing_since_timestamp_seconds",
        "gauge",
        "Since when a proxy's upstream fails, where it has not answered since: none once it answers.",
    );
    for (name, st) in &proxies {
        if let Some(t) = st.failing_since {
            o.line(
                "pkgpod_proxy_upstream_failing_since_timestamp_seconds",
                &[("repo", name)],
                t,
            );
        }
    }
    o.help(
        "pkgpod_proxy_upstream_last_success_timestamp_seconds",
        "gauge",
        "When a proxy's upstream last answered, since the server started.",
    );
    for (name, st) in &proxies {
        if let Some(t) = st.last_ok {
            o.line(
                "pkgpod_proxy_upstream_last_success_timestamp_seconds",
                &[("repo", name)],
                t,
            );
        }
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
    let Some((anon, file)) = cgroup_memory(proc, cgroup) else {
        return;
    };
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

/// The anonymous memory and page cache of the cgroup (v2, mounted at
/// `cgroup`) of the process `proc` is of: None where it does not read.
fn cgroup_memory(proc: &Path, cgroup: &Path) -> Option<(Option<u64>, Option<u64>)> {
    let at = std::fs::read_to_string(proc.join("cgroup")).ok()?;
    let rel = cgroup_path(&at)?;
    let stat = cgroup
        .join(rel.trim().trim_start_matches('/'))
        .join("memory.stat");
    Some(memory_stat(&std::fs::read_to_string(stat).ok()?))
}

/// The resident memory (bytes) of the processes thread `tid` of this
/// process started, and of theirs, as `proc` (`/proc`) says: a sync's
/// rsync and the receiver it forks. None where `/proc` lists no
/// children (a kernel without CONFIG_PROC_CHILDREN).
fn children_rss(proc: &Path, tid: &str) -> Option<u64> {
    let first = proc.join("self/task").join(tid).join("children");
    let mut todo: Vec<String> = std::fs::read_to_string(first)
        .ok()?
        .split_whitespace()
        .map(String::from)
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut sum = 0;
    while let Some(pid) = todo.pop() {
        if !seen.insert(pid.clone()) {
            continue;
        }
        let dir = proc.join(&pid);
        let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
        sum += proc_status(&status).0.unwrap_or(0);
        for t in std::fs::read_dir(dir.join("task"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(c) = std::fs::read_to_string(t.path().join("children")) {
                todo.extend(c.split_whitespace().map(String::from));
            }
        }
    }
    Some(sum)
}

/// How often [`measured`] samples memory while a sync runs.
const SAMPLE: Duration = Duration::from_secs(5);

/// The most memory found while a job ran (bytes), sample by sample.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Peaks {
    samples: u64,
    /// The server's resident memory.
    rss: Option<u64>,
    /// The job's own child processes' (rsync's).
    children: Option<u64>,
    /// The server's cgroup's anonymous memory and page cache.
    anon: Option<u64>,
    file: Option<u64>,
}

impl Peaks {
    /// One sample, `proc` being `/proc`, `cgroup` cgroup v2's mount,
    /// `tid` the job's thread.
    fn sample(&mut self, proc: &Path, cgroup: &Path, tid: Option<&str>) {
        let up = |peak: &mut Option<u64>, v: Option<u64>| {
            if let Some(v) = v {
                *peak = Some(peak.map_or(v, |p| p.max(v)));
            }
        };
        let me = proc.join("self");
        let status = std::fs::read_to_string(me.join("status")).unwrap_or_default();
        up(&mut self.rss, proc_status(&status).0);
        up(&mut self.children, tid.and_then(|t| children_rss(proc, t)));
        let (anon, file) = cgroup_memory(&me, cgroup).unwrap_or_default();
        up(&mut self.anon, anon);
        up(&mut self.file, file);
        self.samples += 1;
    }
}

/// Samples memory every [`SAMPLE`] on a thread of its own until it is
/// stopped or dropped (a job that panics drops it).
struct Sampler {
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<Peaks>>,
}

impl Sampler {
    fn start(tid: Option<String>) -> Sampler {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("measure".into())
            .spawn(move || {
                let mut p = Peaks::default();
                loop {
                    p.sample(Path::new("/proc"), Path::new(CGROUP), tid.as_deref());
                    match rx.recv_timeout(SAMPLE) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        _ => return p,
                    }
                }
            })
            .ok();
        Sampler {
            stop: Some(tx),
            thread,
        }
    }

    fn stop(mut self) -> Peaks {
        self.stop.take();
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// How long a mirror's tree as walked stands for it: a good sync walks
/// it again once the last walk is this old.
const TREE_EVERY: i64 = 86_400;

/// A walk of a mirror's tree runs: one at a time in the server.
static WALKING: AtomicBool = AtomicBool::new(false);

/// A mirror's tree as last walked: its regular files and their bytes,
/// and when; `capped`: more files of several names than a walk
/// remembers ([`REMEMBER`]), so some may count more than once.
#[derive(serde::Serialize, serde::Deserialize)]
struct Walked {
    files: u64,
    bytes: u64,
    at: i64,
    #[serde(default)]
    capped: bool,
}

/// The server's `state` row of mirror `id`'s last walk.
fn walked_row(id: i64) -> String {
    format!("tree_walked:{id}")
}

/// The files of several names a walk remembers at most, by device and
/// inode (some tens of bytes each, 8 MiB or so in all): past them, such
/// a file is counted at each of its names in the tree.
const REMEMBER: usize = 1 << 18;

/// A tree as [`tree_size`] walked it.
#[derive(Debug, Default, PartialEq)]
struct Size {
    files: u64,
    bytes: u64,
    /// The files of several names it remembered.
    remembered: usize,
    /// More than [`REMEMBER`] were: some counted more than once.
    capped: bool,
}

/// The regular files under `root` and their bytes, links not followed,
/// a file under several names (hard links: a Debian archive's by-hash)
/// once, as far as `most` of them are remembered; None once `cancel` is
/// set. `store`: the device of the store a versioned mirror links its
/// tree's files into: a file there of two names is taken as the tree's
/// and the store's, counted and not remembered (every file of such a
/// tree has two), so the walk holds what the tree names more than once
/// alone; one the tree names twice and the store not (a rare file whose
/// content the store holds under another) counts twice.
fn tree_size(root: &Path, store: Option<u64>, most: usize, cancel: &AtomicBool) -> Option<Size> {
    use std::os::unix::fs::MetadataExt;
    let mut size = Size::default();
    let mut seen = std::collections::HashSet::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => dirs.push(e.path()),
                Ok(t) if t.is_file() => {
                    let Ok(m) = e.metadata() else { continue };
                    let linked = store == Some(m.dev()) && m.nlink() == 2;
                    if m.nlink() > 1 && !linked {
                        let ino = (m.dev(), m.ino());
                        if seen.contains(&ino) {
                            continue;
                        }
                        if seen.len() < most {
                            seen.insert(ino);
                        } else {
                            size.capped = true;
                        }
                    }
                    size.files += 1;
                    size.bytes += m.len();
                }
                _ => {}
            }
        }
    }
    size.remembered = seen.len();
    Some(size)
}

/// Mirror `r`'s tree after a good sync, as last walked, for its
/// report's `measure` (`tree_files`, `tree_bytes`, `tree_walked`: when)
/// and its log; none before the first walk. Whether a walk is due (the
/// last a day old, or none): [`walk_tree`] walks it after the job, which
/// a large tree on slow disks would hold for long.
pub fn tree_measured(app: &App, r: &RepoInfo, log: &dyn Fn(&str), rep: &mut Value) -> bool {
    let last = crate::auth::keys::get_state(&app.db, &walked_row(r.id))
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<Walked>(&v).ok());
    let now = pkgpod_base::now();
    let due = last
        .as_ref()
        .is_none_or(|w| w.at > now || now - w.at >= TREE_EVERY);
    if let Some(w) = &last {
        put_walked(rep, w);
        log(&format!(
            "the tree: {} (as walked {} s ago)",
            walked_words(w),
            now - w.at
        ));
    }
    if due {
        log("the tree is walked for its size after this sync ends");
    }
    due
}

/// A walk's figures in a sync's report.
fn put_walked(rep: &mut Value, w: &Walked) {
    let m = &mut rep["measure"];
    m["tree_files"] = json!(w.files);
    m["tree_bytes"] = json!(w.bytes);
    m["tree_walked"] = json!(w.at);
}

/// `4.0 GiB in 12 files`, and whether some were counted more than once.
fn walked_words(w: &Walked) -> String {
    let capped = match w.capped {
        true => format!(
            "; files of several names past the first {REMEMBER} counted at each name in the tree"
        ),
        false => String::new(),
    };
    format!(
        "{} in {} files{capped}",
        crate::serving::human(w.bytes),
        w.files
    )
}

/// Walks mirror `r`'s tree for its size after its sync `job`, kept at
/// `synced` ([`crate::serving::mirrors::keep_synced`]), ended well, its
/// walk due ([`tree_measured`]): unless another walk runs in the
/// server, or it stops meanwhile. The figures go to the job's report
/// and to the kept sync, while that is still this one (of a repository
/// still there), and to the job's `log`.
pub fn walk_tree(app: &App, r: &RepoInfo, job: i64, synced: i64, log: &dyn Fn(&str)) {
    if WALKING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        log("the tree is not walked: another tree is being walked");
        return;
    }
    let started = Instant::now();
    // A versioned mirror's files linked into its store, as it is now:
    // each has the store's name too.
    let store = app
        .engine
        .repo(&r.name)
        .ok()
        .filter(|n| n.id == r.id && n.versioned_mirror() && !n.setting_bool("versions_copy"))
        .and_then(|n| std::fs::metadata(n.store().root()).ok())
        .map(|m| std::os::unix::fs::MetadataExt::dev(&m));
    let size = tree_size(&r.tree_dir(), store, REMEMBER, &app.jobs.stopping);
    WALKING.store(false, Ordering::Release);
    let Some(s) = size else { return };
    let w = Walked {
        files: s.files,
        bytes: s.bytes,
        at: pkgpod_base::now(),
        capped: s.capped,
    };
    let v = serde_json::to_string(&w).expect("json");
    let kept = app.db.write(|tx| {
        crate::auth::keys::set_state_in(tx, &walked_row(r.id), Some(&v))?;
        tx.execute(
            "UPDATE jobs SET report = json_set(report, '$.measure.tree_files', ?2,
                 '$.measure.tree_bytes', ?3, '$.measure.tree_walked', ?4)
             WHERE id = ?1 AND json_valid(report)",
            rusqlite::params![job, w.files as i64, w.bytes as i64, w.at],
        )?;
        tx.execute(
            "UPDATE repos SET synced = json_set(synced, '$.bytes', ?3)
             WHERE id = ?1 AND json_valid(synced) AND json_extract(synced, '$.at') = ?2",
            rusqlite::params![r.id, synced, w.bytes as i64],
        )
    });
    if let Err(e) = kept {
        tracing::warn!("{}: its tree's size: {e}", r.name);
    }
    log(&format!(
        "the tree: {} (walked after the sync, in {} s)",
        walked_words(&w),
        started.elapsed().as_secs()
    ));
}

/// Runs job `work` of kind `kind`; a sync measured as it runs (to size
/// a large first sync, D17): its report gets `measure`, said in its log
/// too: `seconds` it took, the peaks of memory sampled every five
/// seconds (`samples`) while it ran, of the whole server (`rss_peak`,
/// its cgroup's `cgroup_anon_peak` and `cgroup_file_peak`: other jobs
/// running then count too) and of its own child processes
/// (`children_rss_peak`: rsync), each left out where it does not read.
/// A mirror's tree is [`tree_measured`] after. Other kinds run as they
/// are.
pub fn measured(
    kind: &str,
    log: &(dyn Fn(&str) + Sync),
    work: impl FnOnce() -> std::result::Result<(bool, String, Value), String>,
) -> std::result::Result<(bool, String, Value), String> {
    if kind != "sync" {
        return work();
    }
    // The job's thread: rsync is its child.
    let tid = std::fs::read_link("/proc/thread-self")
        .ok()
        .and_then(|p| p.file_name()?.to_str().map(String::from));
    let started = Instant::now();
    let sampler = Sampler::start(tid);
    let res = work();
    let peaks = sampler.stop();
    let mut m = json!({"seconds": started.elapsed().as_secs(), "samples": peaks.samples});
    for (k, v) in [
        ("rss_peak", peaks.rss),
        ("children_rss_peak", peaks.children),
        ("cgroup_anon_peak", peaks.anon),
        ("cgroup_file_peak", peaks.file),
    ] {
        if let Some(v) = v {
            m[k] = json!(v);
        }
    }
    let h = |k: &str| m[k].as_u64().map_or("-".to_string(), crate::serving::human);
    log(&format!(
        "measured: {} s; memory at most: the server {}, its rsync {}, the cgroup's anonymous {} and page cache {}",
        m["seconds"],
        h("rss_peak"),
        h("children_rss_peak"),
        h("cgroup_anon_peak"),
        h("cgroup_file_peak")
    ));
    res.map(|(ok, s, mut rep)| {
        if !rep.is_object() {
            rep = json!({});
        }
        rep["measure"] = m;
        (ok, s, rep)
    })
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

    /// A sync is measured as it runs: its report gets `measure` (how
    /// long, the memory peaks) and its log a line; one that failed to
    /// run keeps its error; a job of another kind runs as it is. A
    /// mirror's tree after a good sync is walked once a day, after its
    /// job: a file under two names counted once; the figures go to the
    /// job's report and to the kept sync while it is that job's; the
    /// last walk's figures stand meanwhile and where a walk is stopped.
    #[test]
    fn mirror_status_a_sync_is_measured() {
        use serde_json::json;
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "m".into(),
            format: "files".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/"}),
        };
        let r = app
            .engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let tree = r.tree_dir();
        std::fs::create_dir_all(tree.join("a/b")).unwrap();
        std::fs::write(tree.join("a/one"), "hello").unwrap();
        std::fs::write(tree.join("a/b/two"), "1.0").unwrap();
        std::fs::hard_link(tree.join("a/one"), tree.join("a/b/again")).unwrap();
        let lines = std::sync::Mutex::new(Vec::<String>::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let said = || lines.lock().unwrap().last().cloned().unwrap();
        let done = || Ok((true, "done".to_string(), json!({"pool_files": 2})));
        let (ok, words, mut rep) = measured("sync", &log, done).unwrap();
        assert!(ok && words == "done", "{words}");
        assert_eq!(rep["pool_files"], 2, "{rep}");
        let m = &rep["measure"];
        assert!(
            m["seconds"].is_u64() && m["samples"].as_u64() >= Some(1),
            "{m}"
        );
        assert!(m.get("tree_files").is_none(), "no walk in the sync: {m}");
        if Path::new("/proc/self/status").exists() {
            assert!(m["rss_peak"].as_u64() > Some(0), "{m}");
        }
        assert!(said().starts_with("measured: "), "{}", said());

        // Never walked: none to say, a walk due.
        assert!(tree_measured(&app, &r, &log, &mut rep));
        assert!(rep["measure"].get("tree_files").is_none(), "{rep}");
        assert!(said().contains("after this sync ends"), "{}", said());
        // The job ended, its sync kept: walked after.
        let job = |rep: &Value| -> i64 {
            app.db
                .write(|tx| {
                    tx.execute(
                        "INSERT INTO jobs (repo, kind, state, actor, created, report)
                         VALUES (?1, 'sync', 'ok', 'test', 1, ?2)",
                        rusqlite::params![r.id, rep.to_string()],
                    )?;
                    Ok::<_, rusqlite::Error>(tx.last_insert_rowid())
                })
                .unwrap()
        };
        let report = |id: i64| -> Value {
            let text: String = app
                .db
                .read(|c| c.query_row("SELECT report FROM jobs WHERE id = ?1", [id], |x| x.get(0)))
                .unwrap();
            let v: Value = serde_json::from_str(&text).unwrap();
            v["measure"].clone()
        };
        let kept = || crate::serving::mirrors::served(&app, &r).unwrap().bytes;
        let first = job(&rep);
        crate::serving::mirrors::keep_synced(&app, &r, 100, "done", &rep);
        assert_eq!(kept(), None);
        walk_tree(&app, &r, first, 100, &log);
        assert_eq!(
            said(),
            "the tree: 8 B in 2 files (walked after the sync, in 0 s)"
        );
        let m = report(first);
        assert_eq!(
            (m["tree_files"].as_u64(), m["tree_bytes"].as_u64()),
            (Some(2), Some(8))
        );
        assert!(m["tree_walked"].is_i64() && m["seconds"].is_u64(), "{m}");
        assert_eq!(kept(), Some(8));
        // Within a day the walk stands, in the next sync's report.
        std::fs::write(tree.join("a/three"), "acme").unwrap();
        let tree_of = |rep: &mut Value| {
            let due = tree_measured(&app, &r, &log, rep);
            let m = &rep["measure"];
            (due, m["tree_files"].as_u64(), m["tree_bytes"].as_u64())
        };
        let mut next = json!({"measure": {}});
        assert_eq!(tree_of(&mut next), (false, Some(2), Some(8)));
        assert!(said().contains("(as walked"), "{}", said());
        // A day after, walked again; a kept sync that is another's
        // keeps its own figures.
        let age = |by: i64| {
            let row = walked_row(r.id);
            let v = crate::auth::keys::get_state(&app.db, &row)
                .unwrap()
                .unwrap();
            let mut w: Walked = serde_json::from_str(&v).unwrap();
            w.at -= by;
            let v = serde_json::to_string(&w).unwrap();
            crate::auth::keys::set_state(&app.db, &row, Some(&v)).unwrap();
        };
        age(TREE_EVERY);
        let mut later = json!({"measure": {}});
        assert_eq!(tree_of(&mut later), (true, Some(2), Some(8)));
        let second = job(&later);
        crate::serving::mirrors::keep_synced(&app, &r, 200, "done", &later);
        walk_tree(&app, &r, second, 100, &log);
        assert_eq!(report(second)["tree_bytes"].as_u64(), Some(12));
        assert_eq!(kept(), Some(8), "not the kept sync's walk");
        // Stopped: the last walk stands.
        age(TREE_EVERY);
        app.jobs.stopping.store(true, Ordering::Relaxed);
        std::fs::write(tree.join("a/four"), "hello").unwrap();
        walk_tree(&app, &r, second, 200, &log);
        assert_eq!(
            tree_of(&mut json!({"measure": {}})),
            (true, Some(3), Some(12))
        );

        let other = || Ok((true, "imported".to_string(), Value::Null));
        let (_, _, rep) = measured("import", &log, other).unwrap();
        assert_eq!(rep, Value::Null);
        let failed = measured("sync", &log, || Err("no source".into()));
        assert_eq!(failed.unwrap_err(), "no source");
    }

    /// A versioned mirror's tree, its files linked into the store: a
    /// file of two names there is counted once and not remembered, one
    /// the tree names twice too is remembered; without the store, every
    /// file of several names is. Past the files it remembers at most, one
    /// of several names in the tree counts at each, and the walk says so.
    #[test]
    fn versioned_mirror_tree_walk_remembers_no_file_the_store_names() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let (tree, store) = (d.path().join("tree"), d.path().join("store"));
        for p in [&tree, &store] {
            std::fs::create_dir_all(p).unwrap();
        }
        let put = |name: &str, body: &str| std::fs::write(tree.join(name), body).unwrap();
        let link = |from: &Path, to: &Path| std::fs::hard_link(from, to).unwrap();
        put("a", "hello");
        link(&tree.join("a"), &store.join("a"));
        put("b", "acme");
        link(&tree.join("b"), &tree.join("b2"));
        link(&tree.join("b"), &store.join("b"));
        put("c", "1.0.0");
        let dev = std::fs::metadata(&store).unwrap().dev();
        let cancel = AtomicBool::new(false);
        let size =
            |store: Option<u64>, most: usize| tree_size(&tree, store, most, &cancel).unwrap();
        let want = |remembered: usize, capped: bool| Size {
            files: 3,
            bytes: 14,
            remembered,
            capped,
        };
        assert_eq!(size(Some(dev), REMEMBER), want(1, false));
        assert_eq!(size(None, REMEMBER), want(2, false));
        // Past what it remembers: b and b2 counted each.
        let capped = size(None, 1);
        assert!(capped.capped && capped.remembered == 1, "{capped:?}");
        assert!(capped.files == 3 || capped.files == 4, "{capped:?}");
        assert_eq!(size(None, 0).files, 4);
    }

    /// The memory of a job's processes is that of each process its
    /// thread started and of theirs, as /proc lists them; none where
    /// /proc lists no children.
    #[test]
    fn mirror_status_children_rss_follows_the_job_s_processes() {
        let d = tempfile::tempdir().unwrap();
        let proc = d.path();
        let put = |p: &str, text: &str| {
            let at = proc.join(p);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        };
        put("self/task/7/children", "100 ");
        put("100/status", "Name:\trsync\nVmRSS:\t   1000 kB\n");
        put("100/task/100/children", "101");
        put("101/status", "Name:\trsync\nVmRSS:\t    500 kB\n");
        put("101/task/101/children", "");
        assert_eq!(children_rss(proc, "7"), Some(1500 * 1024));
        assert_eq!(children_rss(proc, "8"), None);
        let mut p = Peaks::default();
        p.sample(proc, &proc.join("cgroup"), Some("7"));
        put("100/status", "VmRSS:\t   10 kB\n");
        p.sample(proc, &proc.join("cgroup"), Some("7"));
        assert_eq!((p.samples, p.children), (2, Some(1500 * 1024)));
    }
}
