// SPDX-License-Identifier: AGPL-3.0-only

//! The server's daily run, the first an hour after it starts: the
//! cleanup ([`cleanup::daily`]: ended jobs past `jobs_days`, the audit
//! log checked and pruned, the repositories' cleanup rules), formats'
//! state past its expiry ([`kv::sweep`]), a garbage collection with a
//! grace of a day ([`runs::gc`]), then the scrub ([`scrub`]). The
//! audit check's run, the collection's and the scrub's are kept, a
//! failed one too ([`runs`]).
//!
//! The scrub is the engine's check ([`pkgpod_engine::Engine::check_with`])
//! of every storage online: every blob a version or a proxy's cache
//! names is there with its size, and the sha256 of the day's share of
//! them (`scrub_days` days read every blob through; 0: none) is read at
//! most [`SCRUB_RATE`] bytes a second, resting while the server is busy
//! ([`App::busy`]). A blob found damaged or missing that only proxies'
//! caches name is forgotten, its file with its rows, and fetched again
//! when next asked; one a version names is never moved or removed, but
//! told: an error logged with every repository, version and label that
//! names it, an audit row on each of those repositories, the scrub's
//! run kept `problems`, and a `server` event to webhooks, with what to
//! do (upload it again, or copy it back from a backup).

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

/// One daily run, now. Blocking.
pub fn once(app: &App) {
    // Cleanup rules first: what they remove goes with the versions
    // retention lets go.
    cleanup::daily(app);
    kv::sweep(app);
    // Logged and kept, however it went.
    let _ = runs::gc(app, ACTOR, pkgpod_engine::GRACE, false);
    // Whatever the collection did: a version it could not read, the
    // scrub names too.
    scrub(app);
}

/// The scrub, now, of today's share ([`Hash::of_day`]): what it found
/// forgotten (proxies' caches) or told (versions), and its run kept
/// ([`Task::Scrub`]), however it went; the run as kept. A panic is kept
/// as a failure, then goes on. Blocking.
pub fn scrub(app: &App) -> Run {
    let start = Instant::now();
    let days = settings::SCRUB_DAYS.count(&app.db) as u64;
    let hash = Hash::of_day(pkgpod_base::now().div_euclid(86400), days);
    let busy = || app.busy();
    let opt = Options {
        hash,
        rate: SCRUB_RATE,
        pause: &busy,
    };
    let got =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| app.engine.check_with(&opt)));
    let ended = |outcome, detail: String| {
        Run::new(pkgpod_base::now(), start.elapsed(), ACTOR, outcome, detail)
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

/// What to do of a blob a version names, found so.
fn advice(d: Damage) -> &'static str {
    match d {
        Damage::Missing | Damage::Size { .. } => "upload it again, or copy it back from a backup",
        // A file of the length expected is kept as it is.
        Damage::Sha256 | Damage::Unreadable => {
            "copy it back from a backup (an upload of the same file keeps the damaged copy)"
        }
    }
}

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

/// Acts on what the scrub `rep` found and counts it into `run`: a bad
/// blob only proxies' caches name forgotten, file and rows (logged, an
/// audit row on each proxy); one a version names told (logged as an
/// error, an audit row on each repository naming it, and a `server`
/// event). The run is `problems` when anything is left wrong.
fn found(app: &App, rep: &CheckReport, mut run: Run) -> Run {
    let mut forgotten = 0u64;
    let mut fixed = 0usize;
    let mut versioned = 0u64;
    // The repositories whose versions name a bad blob.
    let mut named: BTreeSet<&str> = BTreeSet::new();
    for b in &rep.bad {
        let said = blob_said(b);
        let cached = b.uses.iter().any(|u| u.version.is_none());
        if cached {
            match app
                .engine
                .cache_forget_blob(&b.storage, &b.sha256, !b.versioned())
            {
                Ok(rows) => {
                    forgotten += rows.len() as u64;
                    if !b.versioned() {
                        fixed += 1;
                    }
                    let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
                    for (repo, path) in &rows {
                        by.entry(repo).or_default().push(path);
                    }
                    for (repo, paths) in by {
                        let detail = format!(
                            "{said}: {} cache row(s) forgotten, fetched again when next asked: {}",
                            paths.len(),
                            paths.join(", ")
                        );
                        tracing::warn!("scrub: {repo}: {detail}");
                        app.auth.audit(ACTOR, "scrub", repo, &detail);
                    }
                }
                Err(e) => tracing::warn!("scrub: {said}: its cache rows not forgotten: {e}"),
            }
        }
        if !b.versioned() {
            continue;
        }
        versioned += 1;
        let advice = advice(b.damage);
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
            let detail = format!("{said}; named by {}; {advice}", theirs.join("; "));
            app.auth.audit(ACTOR, "scrub", repo, &detail);
            named.insert(repo);
        }
    }
    let left = rep.total.saturating_sub(fixed);
    let mut detail = format!(
        "{} blobs checked, {} read through for their sha256 ({})",
        rep.blobs,
        rep.hashed,
        crate::serving::human(rep.hashed_bytes)
    );
    if rep.bad_total > 0 {
        detail += &format!("; {} damaged or missing", rep.bad_total);
    }
    if forgotten > 0 {
        detail +=
            &format!("; {forgotten} proxy cache rows forgotten, fetched again when next asked");
    }
    if left > 0 {
        detail += &format!("; {left} problems left");
        if !named.is_empty() {
            let repos: Vec<&str> = named.into_iter().collect();
            detail += &format!(" (blobs named by {})", repos.join(", "));
        }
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
        .count("problems", rep.total as u64)
        .count("bad", rep.bad_total as u64)
        .count("versioned", versioned)
        .count("forgotten", forgotten)
        .count("offline", rep.offline.len() as u64)
        .count("rested", rep.rested.as_secs());
    if left > 0 {
        tracing::error!("scrub: {}", run.detail);
        let summary = format!(
            "scrub found {left} problem(s): {}; pkgpod admin check lists them",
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
            (n("bad"), n("versioned"), n("forgotten"), n("problems")),
            (2, 1, 2, 2),
            "{run:?}"
        );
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
        assert!(!store.has(&acme));
        let up = audited(&app, "up", "scrub");
        assert_eq!(up.len(), 2, "{up:?}");
        assert!(up.iter().any(|d| d.contains(&format!("blob {acme} on storage main does not have that sha256: 1 cache row(s) forgotten, fetched again when next asked: pkgs/acme.txt"))), "{up:?}");
        // The version's: told.
        let told = audited(&app, "hello", "scrub");
        let want = format!(
            "blob {hello} on storage main is missing from the store; named by hello version 2 (current; labels prod): hello.txt; upload it again, or copy it back from a backup"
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
}
