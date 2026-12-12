// SPDX-License-Identifier: AGPL-3.0-only

//! The server's daily run, the first an hour after it starts: the
//! cleanup ([`cleanup::daily`]: ended jobs past `jobs_days`, the audit
//! log checked and pruned, the repositories' cleanup rules), formats'
//! state past its expiry (`kv::sweep`), sign-in flows past their end
//! ([`prune_login_flows`]), a garbage collection with a
//! grace of a day ([`runs::gc`]), hosted repositories' first sights of
//! the package versions no version they keep holds forgotten
//! ([`forget_first_seen`]), what each hosted repository holds measured
//! ([`measure_usage`]), then the scrub ([`scrub`]). The
//! audit check's run, the collection's and the scrub's are kept, a
//! failed one too ([`runs`]).
//!
//! The scrub is the engine's check ([`pkgpod_engine::Engine::check_with`])
//! of every storage online: every blob a version or a proxy's cache
//! names is there with its size, and the sha256 of the day's share of
//! them (`scrub_days` days read every blob through; 0: none) is read at
//! most [`SCRUB_RATE`] bytes a second, resting while the server is busy
//! ([`App::busy`]). A blob found damaged or missing that only proxies'
//! caches name is forgotten, its rows (its file, marked damaged, left
//! to the garbage collection), and fetched again when next asked; one a
//! version names is never moved or removed, but told: an error logged
//! with every repository, version and label that names it, an audit
//! row on each of those repositories, the scrub's run kept `problems`,
//! and a `server` event to webhooks, with what to do (upload it again,
//! or copy it back from a backup). One that could not be read is told
//! the same way, with what to look at, and nothing is done of it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pkgpod_engine::check::{Bad, CheckReport, Damage, Hash, Options};

use crate::App;
use crate::jobs::cleanup;
use crate::ops::runs::{self, Outcome, Run, Task};
use crate::ops::{settings, webhooks};
use crate::protocols::kv;

/// How long after the server starts the first run is.
const FIRST: Duration = Duration::from_secs(3600);

/// How long between two runs.
const EVERY: Duration = Duration::from_secs(86400);

/// Bytes the scrub reads each second at most, hashing.
pub const SCRUB_RATE: u64 = 50 << 20;

/// Who the daily run's collection and scrub are by.
const ACTOR: &str = "pkgpod";

/// Runs [`once`] every day, the first time an hour after start, until
/// aborted.
pub fn spawn(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut every = tokio::time::interval_at(tokio::time::Instant::now() + FIRST, EVERY);
        loop {
            every.tick().await;
            let app = app.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || once(&app)).await {
                tracing::error!("daily run: {e}");
            }
        }
    })
}

/// When the next daily run is, after `now` (seconds), as [`spawn`]
/// times it from the server's start: about, since its clock starts as
/// the server serves.
pub fn next_run(started: i64, now: i64) -> i64 {
    let (first, every) = (FIRST.as_secs() as i64, EVERY.as_secs() as i64);
    let first = started + first;
    if now < first {
        first
    } else {
        first + ((now - first) / every + 1) * every
    }
}

/// One daily run, now. Blocking.
pub fn once(app: &App) {
    // Cleanup rules first: what they remove goes with the versions
    // retention lets go.
    cleanup::daily(app);
    kv::sweep(app);
    // Lane s (P10c): sign-in flows past their end.
    prune_login_flows(app, pkgpod_base::now());
    // Logged and kept, however it went.
    let _ = runs::gc(app, ACTOR, pkgpod_engine::GRACE, false);
    // Once retention has let versions go.
    forget_first_seen(app);
    measure_usage(app);
    // Whatever the collection did: a version it could not read, the
    // scrub names too.
    scrub(app);
}

/// Lane s (P10c): removes the sign-in flows (`login_flows`: an external
/// sign-in or a link of an account begun, 10 minutes) ended by `now`,
/// which a flow begun later removes too: none is left for long where
/// no one signs in that way again. How many, logged. Blocking.
pub fn prune_login_flows(app: &App, now: i64) -> usize {
    match app
        .db
        .write(|tx| tx.execute("DELETE FROM login_flows WHERE expires <= ?1", [now]))
    {
        Ok(n) => {
            if n > 0 {
                tracing::info!("sign-in flows: {n} ended one(s) removed");
            }
            n
        }
        Err(e) => {
            tracing::warn!("sign-in flows: the ended ones not removed: {e}");
            0
        }
    }
}

/// Forgets each hosted repository's first sights of the package
/// versions no version it keeps holds, that have no state
/// ([`pkgpod_engine::Engine::forget_first_seen`]); logged. Blocking.
pub fn forget_first_seen(app: &App) {
    let repos = match app.engine.repos() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("first sights: the repositories could not be read: {e}");
            return;
        }
    };
    for r in repos
        .iter()
        .filter(|r| r.kind == pkgpod_engine::Kind::Hosted)
    {
        match app.engine.forget_first_seen(r, pkgpod_base::now()) {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                "{}: forgot the first sights of {n} package version(s) no version kept holds",
                r.name
            ),
            Err(e) => tracing::error!("{}: first sights: {e}", r.name),
        }
    }
}

/// Measures what each hosted repository holds
/// ([`pkgpod_engine::Engine::measure`]), logging one whose bytes changed
/// by more than 1 % since it was measured last; one on a
/// storage found offline keeps what was measured before. Blocking.
pub fn measure_usage(app: &App) {
    let repos = match app.engine.repos() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("usage: the repositories could not be read: {e}");
            return;
        }
    };
    for r in repos.iter().filter(|r| {
        r.kind == pkgpod_engine::Kind::Hosted && app.engine.offline(&r.storage).is_none()
    }) {
        let before = app.engine.usage(r).ok().flatten().map(|u| u.bytes);
        match app.engine.measure(r) {
            Ok(u) if moved(before, u.bytes) => tracing::info!(
                "{}: holds {} in {} blob(s) and {} version(s), was {}",
                r.name,
                crate::serving::human(u.bytes),
                u.blobs,
                u.versions,
                before.map_or("not measured".into(), crate::serving::human)
            ),
            Ok(_) => {}
            Err(e) => tracing::error!("{}: usage not measured: {e}", r.name),
        }
    }
}

/// Whether `now` bytes differ from `before` (none: not measured) by
/// more than 1 % of it; from none or nothing, any bytes do.
fn moved(before: Option<u64>, now: u64) -> bool {
    let before = before.unwrap_or(0);
    u128::from(before.abs_diff(now)) * 100 > u128::from(before)
}

/// The scrub, now, of today's share ([`Hash::of_day`]): what it found
/// forgotten (proxies' caches) or told (versions), and its run kept
/// ([`Task::Scrub`]), however it went; the run as kept. A panic is kept
/// as a failure, then goes on. Blocking.
pub fn scrub(app: &App) -> Run {
    let days = settings::SCRUB_DAYS.count(&app.db) as u64;
    let hash = Hash::of_day(pkgpod_base::now().div_euclid(86400), days);
    scrub_as(app, hash, ACTOR)
}

/// The scrub of every blob's sha256 at once, by `actor` (a server
/// admin's full check, [`crate::jobs::CHECK`]): as the daily one
/// ([`scrub`]), its run kept as the scrub's. Blocking.
pub fn scrub_all(app: &App, actor: &str) -> Run {
    scrub_as(app, Hash::All, actor)
}

/// The scrub reading `hash`'s share of the blobs through, by `actor`.
fn scrub_as(app: &App, hash: Hash, actor: &str) -> Run {
    let start = Instant::now();
    let busy = || app.busy();
    let opt = Options {
        hash,
        rate: SCRUB_RATE,
        pause: &busy,
        marks: true,
        // Its share of every blob a day, versioned mirrors' too.
        mirrors: true,
    };
    let got =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| app.engine.check_with(&opt)));
    let ended = |outcome, detail: String| {
        Run::new(pkgpod_base::now(), start.elapsed(), actor, outcome, detail)
    };
    let run = match got {
        Ok(Ok(rep)) => {
            let run = ended(Outcome::Ok, String::new());
            found(app, &rep, run)
        }
        Ok(Err(e)) => {
            tracing::error!("scrub: failed: {e}");
            ended(Outcome::Failed, e.to_string())
        }
        Err(p) => {
            let why = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            tracing::error!("scrub: panicked: {why}");
            keep(app, ended(Outcome::Failed, format!("panicked: {why}")));
            std::panic::resume_unwind(p)
        }
    };
    keep(app, run)
}

/// Keeps `run` as the scrub's; a failure to, logged.
fn keep(app: &App, run: Run) -> Run {
    match runs::record(&app.db, Task::Scrub, run.clone()) {
        Ok(kept) => kept,
        Err(e) => {
            tracing::warn!("scrub: its run not kept: {e}");
            run
        }
    }
}

/// What to do of a blob a version names, found damaged or missing: an
/// upload of the same file replaces a damaged one, which the check
/// marked so ([`pkgpod_base::store::Store::mark_damaged`]).
const ADVICE: &str = "upload it again, or copy it back from a backup";

/// What to do of a blob that could not be read: nothing was done of
/// it, unmarked, as a read error may pass (an upload of the same file
/// would take it as there).
const UNREAD_ADVICE: &str =
    "not acted on: look at its disk, then read it again with pkgpod admin check --deep";

/// What a bad blob is, in words: "blob <sha256> on storage main is
/// missing from the store".
fn blob_said(b: &Bad) -> String {
    format!(
        "blob {} on storage {} {}",
        b.sha256,
        b.storage,
        b.damage.said()
    )
}

/// Bad blobs a scrub logs an error line of each; the rest are counted.
const LOGGED: usize = 20;

/// What a repository's audit row of a scrub lists at most.
const LISTED: usize = 3;

/// `items`, the first [`LISTED`] of them, joined by `sep`, and how many
/// more there are.
fn listed(items: &[String], sep: &str) -> String {
    let mut said = items[..items.len().min(LISTED)].join(sep);
    if items.len() > LISTED {
        said += &format!("{sep}and {} more", items.len() - LISTED);
    }
    said
}

/// Acts on what the scrub `rep` found and counts it into `run`: a bad
/// blob only proxies' caches name forgotten, its rows (logged, an
/// audit row on each proxy; its file left to the collection); one a
/// version names told (logged as an error, an audit row on each
/// repository naming it, and a `server` event); one nothing names now
/// (a version pruned meanwhile) left to the collection. One that could
/// not be read is told (logged as an error; an audit row on each
/// repository whose versions name it), not forgotten. Nothing is done
/// on a storage whose directory holds its mark no more, found before or
/// after the check (its disk gone: every blob would seem missing); that
/// is told instead. The run counts the problems `found` and those left
/// after (`problems`), and is `problems` when any is left.
fn found(app: &App, rep: &CheckReport, mut run: Run) -> Run {
    let mut lost = rep.lost.clone();
    match app.engine.marks_lost() {
        Ok(now) => {
            for o in now {
                if !lost.iter().any(|l| l.storage == o.storage) {
                    lost.push(o);
                }
            }
        }
        Err(e) => tracing::warn!("scrub: the storages' marks not read again: {e}"),
    }
    let gone: BTreeSet<&str> = lost.iter().map(|o| o.storage.as_str()).collect();
    let mut forgotten = 0u64;
    // Bad blobs nothing is left to do of: forgotten, or named by nothing.
    let mut settled = 0usize;
    let mut versioned = 0usize;
    let mut unread = 0usize;
    // By repository: the cache rows forgotten there, the blobs told.
    let mut cached: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut told: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for b in &rep.bad {
        if gone.contains(b.storage.as_str()) {
            continue;
        }
        if b.uses.is_empty() && b.more == 0 {
            settled += 1;
            continue;
        }
        let said = blob_said(b);
        // A read that failed is no sign of other bytes: told only.
        if b.damage == Damage::Unreadable {
            unread += 1;
            if !b.versioned() {
                let uses: Vec<String> = b.uses.iter().map(|u| u.said()).collect();
                tracing::error!(
                    "scrub: {said}; named by {}; {UNREAD_ADVICE}",
                    uses.join("; ")
                );
                continue;
            }
        } else if b.uses.iter().any(|u| u.version.is_none()) {
            match app.engine.cache_forget_blob(&b.storage, &b.sha256) {
                Ok(rows) => {
                    forgotten += rows.len() as u64;
                    if !b.versioned() {
                        settled += 1;
                    }
                    for (repo, path) in rows {
                        cached.entry(repo).or_default().push(path);
                    }
                }
                Err(e) => tracing::warn!("scrub: {said}: its cache rows not forgotten: {e}"),
            }
        }
        if !b.versioned() {
            continue;
        }
        versioned += 1;
        let advice = if b.damage == Damage::Unreadable {
            UNREAD_ADVICE
        } else {
            ADVICE
        };
        if versioned <= LOGGED {
            let mut uses: Vec<String> = b
                .uses
                .iter()
                .filter(|u| u.version.is_some())
                .map(|u| u.said())
                .collect();
            if b.more > 0 {
                uses.push(format!("{} more versions", b.more));
            }
            tracing::error!("scrub: {said}; named by {}; {advice}", uses.join("; "));
        }
        let repos: BTreeSet<&str> = b
            .uses
            .iter()
            .filter(|u| u.version.is_some())
            .map(|u| u.repo.as_str())
            .collect();
        for repo in repos {
            let theirs: Vec<String> = b
                .uses
                .iter()
                .filter(|u| u.repo == repo && u.version.is_some())
                .map(|u| u.said())
                .collect();
            let it = format!("{said}; named by {}; {advice}", theirs.join("; "));
            told.entry(repo.to_string()).or_default().push(it);
        }
    }
    if versioned > LOGGED {
        tracing::error!(
            "scrub: and {} more blobs versions name damaged or missing",
            versioned - LOGGED
        );
    }
    // One audit row a repository a run.
    for (repo, mut paths) in cached {
        paths.sort();
        let detail = format!(
            "{} cache row(s) of blobs damaged or missing forgotten, fetched again when next asked: {}",
            paths.len(),
            listed(&paths, ", ")
        );
        tracing::warn!("scrub: {repo}: {detail}");
        app.auth.audit(ACTOR, "scrub", &repo, &detail);
    }
    for (repo, blobs) in &told {
        let detail = format!(
            "{} blob(s) damaged or missing: {}",
            blobs.len(),
            listed(blobs, ". ")
        );
        app.auth.audit(ACTOR, "scrub", repo, &detail);
    }
    for o in &lost {
        tracing::error!(
            "scrub: storage {} ({}): its directory holds its mark no more ({}), not checked: {}",
            o.storage,
            o.path.display(),
            o.why,
            o.remedy
        );
    }
    let left = rep.total.saturating_sub(settled) + lost.len();
    let mut detail = format!(
        "{} blobs checked, {} read through for their sha256 ({})",
        rep.blobs,
        rep.hashed,
        crate::serving::human(rep.hashed_bytes)
    );
    if rep.bad_total > 0 {
        detail += &format!("; {} damaged or missing", rep.bad_total);
    }
    if unread > 0 {
        detail += &format!("; {unread} could not be read, not acted on");
    }
    if forgotten > 0 {
        detail +=
            &format!("; {forgotten} proxy cache rows forgotten, fetched again when next asked");
    }
    if left > 0 {
        detail += &format!("; {left} problems left");
        if !told.is_empty() {
            let repos: Vec<&str> = told.keys().map(String::as_str).collect();
            detail += &format!(" (blobs named by {})", repos.join(", "));
        }
    }
    for o in &lost {
        detail += &format!(
            "; storage {} holds its mark no more ({}), not checked",
            o.storage, o.why
        );
    }
    for o in &rep.offline {
        detail += &format!("; storage {} offline ({}), not checked", o.storage, o.why);
    }
    run.detail = detail;
    run.outcome = if left > 0 {
        Outcome::Problems
    } else {
        Outcome::Ok
    };
    run = run
        .count("blobs", rep.blobs as u64)
        .count("hashed", rep.hashed as u64)
        .count("bytes", rep.hashed_bytes)
        .count("found", rep.total as u64)
        .count("problems", left as u64)
        .count("bad", rep.bad_total as u64)
        .count("versioned", versioned as u64)
        .count("unreadable", unread as u64)
        .count("forgotten", forgotten)
        .count("offline", rep.offline.len() as u64)
        .count("lost", lost.len() as u64)
        .count("rested", rep.rested.as_secs());
    if left > 0 {
        tracing::error!("scrub: {}", run.detail);
        let summary = format!(
            "scrub found {left} problem(s): {}; pkgpod admin check lists the files missing or marked damaged, --deep reads every file again",
            run.detail
        );
        if let Err(e) = webhooks::server_event(app, webhooks::Alert::Scrub, &summary) {
            tracing::warn!("scrub: its problems not told to webhooks: {e}");
        }
    } else {
        tracing::info!("scrub: {}", run.detail);
    }
    run
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::Entry;
    use serde_json::json;

    use super::*;

    /// Lane s (P10c): the daily run removes the sign-in flows ended, and
    /// keeps those under way.
    #[test]
    fn ended_sign_in_flows_go() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let t = pkgpod_base::now();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO idps (name, kind, config, created) VALUES ('corp', 'oidc', '{}', 0)",
                    [],
                )?;
                for (state, expires) in [("old", t - 1), ("now", t), ("on", t + 600)] {
                    tx.execute(
                        "INSERT INTO login_flows (state, idp, nonce, verifier, purpose, created, expires)
                         VALUES (?1, 1, 'n', 'v', 'login', ?2, ?3)",
                        rusqlite::params![state, t - 600, expires],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        assert_eq!(prune_login_flows(&app, t), 2);
        let left: Vec<String> = app
            .db
            .read(|c| {
                let mut st = c.prepare("SELECT state FROM login_flows")?;
                st.query_map([], |r| r.get(0))?.collect()
            })
            .unwrap();
        assert_eq!(left, ["on"]);
    }

    /// The next daily run: an hour after the start, then each day.
    #[test]
    fn the_next_run_is_an_hour_after_start_then_daily() {
        assert_eq!(next_run(1000, 1000), 4600);
        assert_eq!(next_run(1000, 4599), 4600);
        assert_eq!(next_run(1000, 4600), 4600 + 86400);
        assert_eq!(next_run(1000, 4600 + 86400 * 3 + 5), 4600 + 86400 * 4);
    }

    /// A hosted files repository `hello` with `hello.txt` in its version
    /// 2.
    fn hello(app: &App) {
        let n = pkgpod_engine::NewRepo {
            name: "hello".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.engine
            .change(&r, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"hello 1.0.0")?;
                e.put("hello.txt", Entry::blob(sha, size, json!({})))?;
                Ok("hello.txt".into())
            })
            .unwrap();
    }

    /// The daily run measures each hosted repository, an image's config
    /// and layers by their sizes too, and no proxy; a measure is news
    /// when it moves by more than 1 %.
    #[test]
    fn daily_measures_hosted_repositories_and_their_layers() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        let up =
            crate::serving::proxy::tests::proxy_repo(&app, "up", "files", "http://127.0.0.1:9/");
        let n = pkgpod_engine::NewRepo {
            name: "img".into(),
            format: "oci".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let img = app.engine.create_repo(n, "test").unwrap();
        let mut manifest = 0;
        app.engine
            .change(&img, "test", |cx, e| {
                let hex = |d: &pkgpod_base::Digest| format!("sha256:{}", d.hex());
                let (cfg, _) = cx.store.put_bytes(b"{}")?;
                let (layer, _) = cx.store.put_bytes(b"layer of acme")?;
                let body = json!({"schemaVersion": 2, "mediaType": pkgpod_oci::OCI_MANIFEST,
                    "config": {"digest": hex(&cfg), "size": 2},
                    "layers": [{"digest": hex(&layer), "size": 13}]})
                .to_string();
                let p = pkgpod_oci::parse_manifest(body.as_bytes(), None)?;
                let (d, size) = cx.store.put_bytes(body.as_bytes())?;
                manifest = size;
                e.put(
                    &pkgpod_oci::manifest_path("acme", &d),
                    Entry::blob(d, size, p.meta()),
                )?;
                Ok("push".into())
            })
            .unwrap();
        once(&app);
        let hello = app.engine.repo("hello").unwrap();
        let u = app.engine.usage(&hello).unwrap().unwrap();
        assert_eq!((u.bytes, u.blobs), (11, 1), "{u:?}");
        let u = app.engine.usage(&img).unwrap().unwrap();
        assert_eq!((u.bytes, u.blobs), (manifest + 2 + 13, 3), "{u:?}");
        assert_eq!(
            app.engine.usage(&up).unwrap(),
            None,
            "a proxy is not measured"
        );

        assert!(moved(None, 1) && !moved(None, 0));
        assert!(!moved(Some(1000), 1010) && !moved(Some(1000), 990));
        assert!(moved(Some(1000), 1011) && moved(Some(1000), 989));
        assert!(moved(Some(0), 1) && !moved(Some(0), 0));
    }

    /// The daily run keeps the audit check's run, the collection's and
    /// the scrub's after it; a collection a broken version stops is
    /// kept failed, with why, and when one last went well is kept with
    /// it; the scrub then names the version.
    #[test]
    fn runs_daily_keeps_the_check_and_the_collection_failed_or_not() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        app.auth.audit("admin", "settings", "", "hello=1");
        once(&app);
        let audit = runs::last(&app.db, Task::Audit).unwrap().unwrap();
        assert_eq!(audit.outcome, Outcome::Ok, "{audit:?}");
        assert!(audit.counts["rows"] > 0, "{audit:?}");
        let gc = runs::last(&app.db, Task::Gc).unwrap().unwrap();
        assert_eq!((gc.outcome, gc.actor.as_str()), (Outcome::Ok, "pkgpod"));
        for k in ["versions", "objects", "blobs", "bytes"] {
            assert!(gc.counts.contains_key(k), "{gc:?}");
        }
        assert_eq!(gc.ok_time, Some(gc.time));
        let scrubbed = runs::last(&app.db, Task::Scrub).unwrap().unwrap();
        assert_eq!(scrubbed.outcome, Outcome::Ok, "{scrubbed:?}");
        assert_eq!(scrubbed.actor, "pkgpod");
        assert!(scrubbed.time >= gc.time, "after the collection");
        // Its tree objects gone, from the database and from memory.
        let ids: Vec<pkgpod_base::Digest> = app
            .db
            .read(|c| {
                let mut st = c.prepare("SELECT id FROM objects")?;
                st.query_map([], |r| r.get(0))?.collect()
            })
            .unwrap();
        app.db
            .write(|tx| tx.execute("DELETE FROM objects", []))
            .unwrap();
        app.engine.objects().forget(&ids);
        once(&app);
        let failed = runs::last(&app.db, Task::Gc).unwrap().unwrap();
        assert_eq!(failed.outcome, Outcome::Failed, "{failed:?}");
        assert!(!failed.detail.is_empty() && failed.counts.is_empty());
        assert_eq!(failed.ok_time, gc.ok_time);
        assert_eq!(failed.failed_time, Some(failed.time));
        let found = runs::last(&app.db, Task::Scrub).unwrap().unwrap();
        assert_eq!(found.outcome, Outcome::Problems, "{found:?}");
        assert!(found.counts["problems"] > 0, "{found:?}");
    }

    /// A webhook `all` of every repository that takes `server`.
    fn hook_all(app: &App) {
        let h = webhooks::Hook {
            name: "all".into(),
            url: "http://127.0.0.1:9/hook".into(),
            kind: "json".into(),
            secret: None,
            has_secret: false,
            events: vec!["server".into()],
            repos: Vec::new(),
            active: true,
            template: String::new(),
            content_type: String::new(),
            created: 0,
            last: None,
        };
        webhooks::put_hook(app, h).unwrap();
    }

    /// The audit rows of `action` on repository `name`: their details.
    fn audited(app: &App, name: &str, action: &str) -> Vec<String> {
        let id = app.engine.repo(name).unwrap().id;
        let rows = app.auth.audit_for(id, 50).unwrap();
        rows.iter()
            .filter(|r| r["action"] == action)
            .map(|r| r["detail"].as_str().unwrap().to_string())
            .collect()
    }

    /// A scrub of every blob: a cached blob changed in place, that only
    /// a proxy's cache names, is forgotten (its rows and its file); one
    /// gone that a version names is told, with the version, its labels
    /// and what to do, and left where it is (the proxy's row of it
    /// forgotten all the same); the run is kept `problems` and a
    /// `server` event queued.
    #[test]
    fn scrub_forgets_bad_cached_blobs_and_tells_of_versioned_ones() {
        use pkgpod_engine::cache::{CacheKind, CacheRow};
        let (_d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        app.engine
            .label("hello", "prod", None, "", false, "test")
            .unwrap();
        crate::serving::proxy::tests::proxy_repo(&app, "up", "files", "http://127.0.0.1:9/");
        hook_all(&app);
        crate::auth::keys::set_setting(&app.db, "scrub_days", Some("1")).unwrap();
        let store = app.engine.repo("up").unwrap().store();
        let row = |path: &str, body: &[u8]| {
            let (sha, size) = store.put_bytes(body).unwrap();
            let r = CacheRow {
                path: path.into(),
                kind: CacheKind::File,
                sha256: Some(sha),
                size,
                content_type: String::new(),
                etag: String::new(),
                last_modified: String::new(),
                fetched: 1,
                used: 1,
                pinned: false,
                name: String::new(),
                version: String::new(),
            };
            app.engine.cache_put("up", &r).unwrap();
            sha
        };
        let acme = row("pkgs/acme.txt", b"acme 1.0.0");
        let hello = row("pkgs/hello.txt", b"hello 1.0.0");
        let ok = scrub(&app);
        assert_eq!(ok.outcome, Outcome::Ok, "{ok:?}");
        assert_eq!((ok.counts["blobs"], ok.counts["hashed"]), (2, 2), "{ok:?}");
        std::fs::write(store.path(&acme), "ACME 1.0.0").unwrap();
        std::fs::remove_file(store.path(&hello)).unwrap();

        let run = scrub(&app);
        assert_eq!(run.outcome, Outcome::Problems, "{run:?}");
        assert_eq!(
            runs::last(&app.db, Task::Scrub).unwrap().as_ref(),
            Some(&run)
        );
        assert_eq!(run.ok_time, ok.ok_time);
        let n = |k: &str| run.counts[k];
        assert_eq!(
            (n("bad"), n("versioned"), n("forgotten")),
            (2, 1, 2),
            "{run:?}"
        );
        // Found 2, 1 settled (forgotten with the cache rows): 1 left.
        assert_eq!((n("found"), n("problems")), (2, 1), "{run:?}");
        assert!(
            run.detail
                .contains("1 problems left (blobs named by hello)"),
            "{run:?}"
        );
        // The proxy's: forgotten, its damaged file too.
        assert!(
            app.engine
                .cache_get("up", "pkgs/acme.txt")
                .unwrap()
                .is_none()
        );
        assert!(
            app.engine
                .cache_get("up", "pkgs/hello.txt")
                .unwrap()
                .is_none()
        );
        // Its file left, marked, to the collection: a fetch writes it anew.
        assert!(store.damaged(&acme));
        store.put_bytes(b"acme 1.0.0").unwrap();
        assert_eq!(store.read(&acme).unwrap(), b"acme 1.0.0");
        // One audit row a repository.
        let up = audited(&app, "up", "scrub");
        let forgot = "2 cache row(s) of blobs damaged or missing forgotten, fetched again when next asked: pkgs/acme.txt, pkgs/hello.txt";
        assert_eq!(up, [forgot], "{up:?}");
        // The version's: told.
        let told = audited(&app, "hello", "scrub");
        let want = format!(
            "1 blob(s) damaged or missing: blob {hello} on storage main is missing from the store; named by hello version 2 (current; labels prod): hello.txt; upload it again, or copy it back from a backup"
        );
        assert_eq!(told, [want], "{told:?}");
        let sent = webhooks::deliveries(&app, "all", 10).unwrap();
        let p = &sent[0]["payload"];
        assert_eq!(
            (&p["subject"], &p["state"]),
            (&json!("scrub"), &json!("problems"))
        );
        let summary = p["summary"].as_str().unwrap();
        assert!(
            summary.starts_with("scrub found 1 problem(s): "),
            "{summary}"
        );
        let then = "; pkgpod admin check lists the files missing or marked damaged, --deep reads every file again";
        assert!(summary.ends_with(then), "{summary}");
    }

    /// A blob a check marked damaged is told by every scrub, whether it
    /// reads its share that day or not, until it is mended; a cached one
    /// that could not be read is told, and nothing done of it: its rows
    /// and file kept, unmarked.
    #[test]
    fn scrub_tells_a_marked_blob_daily_and_leaves_one_it_could_not_read() {
        use pkgpod_engine::cache::{CacheKind, CacheRow};
        let (_d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        crate::serving::proxy::tests::proxy_repo(&app, "up", "files", "http://127.0.0.1:9/");
        let sha = pkgpod_base::Digest::of(b"hello 1.0.0");
        let store = app.engine.repo("hello").unwrap().store();
        std::fs::write(store.path(&sha), "HELLO 1.0.0").unwrap();
        assert!(!app.engine.check(true).unwrap().ok());
        assert!(store.damaged(&sha));
        // Not read through today: told all the same.
        crate::auth::keys::set_setting(&app.db, "scrub_days", Some("0")).unwrap();
        let run = scrub(&app);
        assert_eq!(run.outcome, Outcome::Problems, "{run:?}");
        let n = |run: &Run, k: &str| run.counts[k];
        assert_eq!((n(&run, "hashed"), n(&run, "problems")), (0, 1), "{run:?}");
        let told = audited(&app, "hello", "scrub");
        let said = format!(
            "1 blob(s) damaged or missing: blob {sha} on storage main is marked damaged by an earlier check; named by hello version 2 (current): hello.txt; upload it again, or copy it back from a backup"
        );
        assert_eq!(told, [said], "{told:?}");

        let up = app.engine.repo("up").unwrap().store();
        let (acme, size) = up.put_bytes(b"acme 1.0.0").unwrap();
        let row = CacheRow {
            path: "pkgs/acme.txt".into(),
            kind: CacheKind::File,
            sha256: Some(acme),
            size,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: 1,
            used: 1,
            pinned: false,
            name: String::new(),
            version: String::new(),
        };
        app.engine.cache_put("up", &row).unwrap();
        let pin = ["pkgs/acme.txt".to_string()];
        assert_eq!(app.engine.cache_pin("up", &pin, true).unwrap(), 1);
        // A link to itself: no read of it goes through.
        let file = up.path(&acme);
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&file, &file).unwrap();
        let run = scrub(&app);
        assert_eq!(run.outcome, Outcome::Problems, "{run:?}");
        assert_eq!(
            (
                n(&run, "unreadable"),
                n(&run, "forgotten"),
                n(&run, "problems")
            ),
            (1, 0, 2),
            "{run:?}"
        );
        assert!(
            run.detail.contains("; 1 could not be read, not acted on"),
            "{run:?}"
        );
        let kept = app.engine.cache_get("up", "pkgs/acme.txt").unwrap();
        assert!(kept.is_some_and(|r| r.pinned));
        assert!(std::fs::symlink_metadata(&file).is_ok() && !up.damaged(&acme));
        assert!(audited(&app, "up", "scrub").is_empty());
    }

    /// A blob a version names, changed in place with its length kept, is
    /// told by the scrub (upload it again) and marked damaged: the same
    /// file uploaded again replaces it, though a file of its length is
    /// there, and the next check and scrub find it whole.
    #[test]
    fn scrub_a_damaged_blob_is_replaced_by_an_upload_of_the_same_file() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        crate::auth::keys::set_setting(&app.db, "scrub_days", Some("1")).unwrap();
        let r = app.engine.repo("hello").unwrap();
        let store = r.store();
        let sha = pkgpod_base::Digest::of(b"hello 1.0.0");
        std::fs::write(store.path(&sha), "HELLO 1.0.0").unwrap();
        let run = scrub(&app);
        assert_eq!(run.outcome, Outcome::Problems, "{run:?}");
        let told = audited(&app, "hello", "scrub");
        let said = format!("blob {sha} on storage main does not have that sha256; named by hello");
        assert!(told[0].contains(&said), "{told:?}");
        assert!(told[0].ends_with("; upload it again, or copy it back from a backup"));
        assert!(store.damaged(&sha));
        // As an upload of it stores it: the version is the same.
        let again = app.engine.change(&r, "test", |cx, e| {
            let (sha, size) = cx.store.put_bytes(b"hello 1.0.0")?;
            e.put("hello.txt", Entry::blob(sha, size, json!({})))?;
            Ok("hello.txt".into())
        });
        assert!(again.unwrap().version.is_none());
        assert_eq!(store.read(&sha).unwrap(), b"hello 1.0.0");
        assert!(!store.damaged(&sha));
        let check = app.engine.check(true).unwrap();
        assert!(check.ok(), "{:?}", check.problems);
        assert_eq!(scrub(&app).outcome, Outcome::Ok);
    }

    /// A storage offline is skipped and said so in the scrub's run; with
    /// `scrub_days` 0 no sha256 is read, every blob's presence still
    /// checked.
    #[test]
    fn scrub_skips_an_offline_storage_and_says_so() {
        let (d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        let hdd = d.path().join("hdd");
        app.engine.set_storage("hdd", &hdd, false).unwrap();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: Some("hdd".into()),
            settings: json!({}),
        };
        app.engine.create_repo(n, "test").unwrap();
        std::fs::rename(&hdd, d.path().join("hdd.away")).unwrap();
        std::fs::create_dir(&hdd).unwrap();
        app.engine.check_storages().unwrap();
        crate::auth::keys::set_setting(&app.db, "scrub_days", Some("0")).unwrap();
        let run = scrub(&app);
        assert_eq!(run.outcome, Outcome::Ok, "{run:?}");
        assert_eq!((run.counts["offline"], run.counts["hashed"]), (1, 0));
        assert_eq!(run.counts["blobs"], 1, "{run:?}");
        assert!(
            run.detail.ends_with("; storage hdd offline (its directory is empty, without its mark (not mounted?)), not checked"),
            "{run:?}"
        );
    }

    /// A storage's disk gone while the server runs (it found the storage
    /// online as it started): the scrub does nothing there, a pinned
    /// cache row of it kept, and tells that its directory holds its mark
    /// no more rather than every blob missing.
    #[test]
    fn scrub_does_nothing_on_a_storage_whose_mark_is_gone() {
        use pkgpod_engine::cache::{CacheKind, CacheRow};
        let (d, app) = crate::serving::proxy::tests::app();
        let hdd = d.path().join("hdd");
        app.engine.set_storage("hdd", &hdd, false).unwrap();
        let n = pkgpod_engine::NewRepo {
            name: "up".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: Some("hdd".into()),
            settings: json!({"upstream": "http://127.0.0.1:9/"}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let store = app.engine.repo("up").unwrap().store();
        let (sha, size) = store.put_bytes(b"hello 1.0.0").unwrap();
        let row = CacheRow {
            path: "pkgs/hello.txt".into(),
            kind: CacheKind::File,
            sha256: Some(sha),
            size,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: 1,
            used: 1,
            pinned: false,
            name: String::new(),
            version: String::new(),
        };
        app.engine.cache_put("up", &row).unwrap();
        let pin = ["pkgs/hello.txt".to_string()];
        assert_eq!(app.engine.cache_pin("up", &pin, true).unwrap(), 1);
        hook_all(&app);
        std::fs::rename(&hdd, d.path().join("hdd.away")).unwrap();
        std::fs::create_dir(&hdd).unwrap();
        let run = scrub(&app);
        assert_eq!(run.outcome, Outcome::Problems, "{run:?}");
        assert_eq!((run.counts["lost"], run.counts["bad"]), (1, 0), "{run:?}");
        let said = "; storage hdd holds its mark no more (its directory is empty, without its mark (not mounted?)), not checked";
        assert!(run.detail.contains(said), "{run:?}");
        let kept = app.engine.cache_get("up", "pkgs/hello.txt").unwrap();
        assert!(kept.is_some_and(|r| r.pinned));
        assert!(audited(&app, "up", "scrub").is_empty());
        // Nor is a blob of it forgotten when asked.
        let e = app.engine.cache_forget_blob("hdd", &sha).unwrap_err();
        assert!(e.to_string().contains("holds its mark no more"), "{e}");
        assert!(
            app.engine
                .cache_get("up", "pkgs/hello.txt")
                .unwrap()
                .is_some()
        );
        let sent = webhooks::deliveries(&app, "all", 10).unwrap();
        assert_eq!(sent[0]["payload"]["subject"], "scrub", "{sent:?}");
    }
}
