// SPDX-License-Identifier: AGPL-3.0-only

//! Republishing on the server's own, as a job of kind `republish`:
//! a repository whose Release files would lapse (a deb repository's
//! `valid_days`, its `Valid-Until`), before they do, and one whose
//! signing key is not the one it was last signed with (`key default`
//! naming another key, a key replaced, the server's RSA or usign key
//! made anew). The key each repository was last signed with is a marker
//! of the server's own (table `state`, `signed_with:<repository id>`),
//! written as its republish ends; one with none is published again
//! once, as one may have been published since the last check with a
//! key that has changed since. A republish of what is published already
//! makes no version (unless it lapses).
//!
//! The check runs as the server starts, every hour after, and after a
//! key changes ([`soon`]).

use std::sync::Arc;
use std::time::Duration;

use pkgpod_base::now;
use pkgpod_engine::{RepoInfo, Signer};
use serde_json::Value;

use crate::auth::keys::{get_state, set_state};
use crate::{App, Names, Result};

/// The kind of the jobs.
pub const KIND: &str = "republish";

/// How often the server checks.
const EVERY: Duration = Duration::from_secs(3600);

/// How long before its Release files lapse a repository is published
/// again, at most: well more than an hour, so a check never misses it.
const MARGIN: i64 = 86400;

/// Whether a version published at `created`, whose Release files are
/// valid `days` after it, is published again at `now`: in its last day
/// of validity, or the last half of it when that is shorter.
pub(crate) fn lapses(created: i64, days: i64, now: i64) -> bool {
    if days <= 0 {
        return false;
    }
    let valid = days.saturating_mul(86400);
    now >= created.saturating_add(valid) - (valid / 2).min(MARGIN)
}

/// What tells apart the key repository `r` signs with now: an OpenPGP
/// key's fingerprint (its `key` setting's, or the default's), the RSA
/// key's name (apk), the usign key's number (ipk). None when it signs
/// nothing, or its key cannot be read (its publish says why).
pub(crate) fn key_now(app: &App, r: &RepoInfo) -> Option<String> {
    if !r.kind.versioned() {
        return None;
    }
    match r.format.as_str() {
        "apk" => app.keys.rsa_key().ok().map(|k| format!("rsa {}", k.name)),
        "ipk" => app
            .keys
            .usign_key()
            .ok()
            .map(|k| format!("usign {}", k.id())),
        _ => {
            let key = r.settings.get("key").and_then(Value::as_str)?;
            if r.settings.get("sign") == Some(&Value::Bool(false)) {
                return None;
            }
            let key = Some(key.trim()).filter(|k| !k.is_empty());
            app.keys.key_id(key).map(|f| format!("openpgp {f}"))
        }
    }
}

/// The marker of the key repository `id` was last signed with.
fn marker(id: i64) -> String {
    format!("signed_with:{id}")
}

/// Why repository `r` is to be published again now, if it is.
fn why(app: &App, r: &RepoInfo) -> Result<Option<String>> {
    if !r.kind.versioned()
        || app.jobs.running(&r.name).is_some()
        || app.engine.offline(&r.storage).is_some()
    {
        return Ok(None);
    }
    let Some(cur) = app.engine.current(r)? else {
        return Ok(None);
    };
    let days = r
        .settings
        .get("valid_days")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if lapses(cur.created, days, now()) {
        return Ok(Some(format!(
            "its Release files are valid for {days} day(s) after version {}",
            cur.seq
        )));
    }
    let Some(key) = key_now(app, r) else {
        return Ok(None);
    };
    Ok(match get_state(&app.db, &marker(r.id))? {
        Some(k) if k == key => None,
        Some(_) => Some("its signing key changed".into()),
        None => Some("its signing key is not known to be its last".into()),
    })
}

/// Checks every repository, and starts a republish of each that is to
/// be published again.
pub fn check(app: &Arc<App>) {
    let repos = match app.engine.repos() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("republish check: {e}");
            return;
        }
    };
    for r in repos {
        match why(app, &r) {
            Ok(Some(why)) => {
                let names = app.hold_names();
                match start(app, &names, &r, "server", None, &why) {
                    Ok(id) => tracing::info!("{}: republish, job {id}: {why}", r.name),
                    Err(e) => tracing::warn!("{}: republish: {e}", r.name),
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("{}: republish check: {e}", r.name),
        }
    }
}

/// Starts a republish of `r` by `actor` (the job running stopped job
/// `retry_of` again, if given), `why` in its log.
pub(crate) fn start(
    app: &Arc<App>,
    names: &Names,
    r: &RepoInfo,
    actor: &str,
    retry_of: Option<i64>,
    why: &str,
) -> Result<i64> {
    let why = why.to_string();
    super::start_again(
        app,
        names,
        r.clone(),
        KIND,
        actor,
        retry_of,
        Box::new(move |app, r, _, log| {
            log(&format!("published again: {why}"));
            // Read before: a key changed meanwhile is found next time.
            let key = key_now(app, r);
            let v = app
                .engine
                .republish(&r.name, "server")
                .map_err(|e| e.to_string())?;
            if let Some(k) = key
                && let Err(e) = set_state(&app.db, &marker(r.id), Some(&k))
            {
                tracing::warn!("{}: the key it is signed with: {e}", r.name);
            }
            let summary = match v {
                Some(v) => format!("version {}", v.seq),
                None => "nothing changed".to_string(),
            };
            Ok((true, summary, Value::Null))
        }),
    )
}

/// A check off the caller's thread (a key changed).
pub fn soon(app: &Arc<App>) {
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("republish-check".into())
        .spawn(move || check(&app));
}

/// Checks as the server starts, then every hour.
pub fn worker(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(EVERY);
        loop {
            every.tick().await;
            let app2 = app.clone();
            let _ = tokio::task::spawn_blocking(move || check(&app2)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> (tempfile::TempDir, Arc<App>) {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        (d, app)
    }

    /// Job `id` once it has ended and no job runs.
    fn ended(app: &App, id: i64) -> crate::jobs::Job {
        let t = std::time::Instant::now();
        while !app.jobs.idle() {
            assert!(t.elapsed() < Duration::from_secs(20), "job {id} runs on");
            std::thread::sleep(Duration::from_millis(20));
        }
        crate::jobs::get(&app.db, id).unwrap()
    }

    /// Published again in its last day of validity, or the last half of
    /// it when that is shorter; never without a validity.
    #[test]
    fn jobs_d9_a_release_is_published_again_before_it_lapses() {
        let day = 86400;
        assert!(!lapses(0, 0, 100 * day));
        assert!(!lapses(0, 7, 6 * day - 1));
        assert!(lapses(0, 7, 6 * day));
        assert!(lapses(0, 7, 8 * day));
        assert!(!lapses(0, 1, day / 2 - 1));
        assert!(lapses(0, 1, day / 2));
        assert!(!lapses(0, -1, 100 * day));
    }

    /// A repository published with no marker is published again once:
    /// nothing changes, and its key is kept; another key as the default
    /// publishes it again; one that signs nothing is never.
    #[test]
    fn jobs_d9_the_key_a_repository_was_signed_with_is_kept() {
        let (_d, app) = app();
        app.keys
            .generate("a", "acme <a@example.invalid>", false)
            .unwrap();
        app.keys
            .generate("b", "acme <b@example.invalid>", false)
            .unwrap();
        let made = |name: &str, sign: bool| {
            let r = app
                .create_repo(
                    pkgpod_engine::NewRepo {
                        name: name.into(),
                        format: "deb".into(),
                        kind: pkgpod_engine::Kind::Hosted,
                        storage: None,
                        settings: serde_json::json!({"sign": sign}),
                    },
                    "test",
                )
                .unwrap();
            app.engine.republish(name, "test").unwrap();
            app.engine.repo(&r.name).unwrap()
        };
        let signed = made("hello", true);
        let plain = made("acme", false);
        assert_eq!(key_now(&app, &plain), None);
        assert!(why(&app, &plain).unwrap().is_none());
        assert!(why(&app, &signed).unwrap().is_some());
        let run = |r: &RepoInfo| {
            let id = start(&app, &app.hold_names(), r, "server", None, "test").unwrap();
            ended(&app, id)
        };
        let j = run(&signed);
        assert_eq!(
            (j.state.as_str(), j.summary.as_str()),
            ("ok", "nothing changed")
        );
        assert!(why(&app, &signed).unwrap().is_none());
        app.keys.set_default("b").unwrap();
        assert_eq!(
            why(&app, &signed).unwrap().as_deref(),
            Some("its signing key changed")
        );
        let j = run(&signed);
        assert_eq!(j.state, "ok", "{j:?}");
        assert!(why(&app, &signed).unwrap().is_none());
    }
}
