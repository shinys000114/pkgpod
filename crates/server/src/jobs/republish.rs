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
//! makes no version (unless it lapses). An OpenPGP key's marker is the
//! digest of the public keys as served (`key.asc`), not their
//! fingerprints alone: a key imported again under its fingerprint (its
//! expiry extended, its self-signatures made anew, as the doctor's fix
//! of a weak one says) is published again too.
//!
//! The check runs as the server starts, every hour after, and after a
//! key changes ([`soon`]). It first ends the rotations of signing keys
//! whose days are over (`end_rotations`): the next key takes the old
//! one's place, as the default and in the `key` setting of each
//! repository that named it. A rotation's start and end change the keys
//! a deb repository signs with (both, then the next alone), so what they
//! sign is published again.
//!
//! A republish the server stopped under (killed as it ran, out of
//! memory say) is run again as one of its chain ([`super::STARTS`]),
//! whether the start's [`super::requeue`] or a check finds it. A chain
//! that has started that many times holds the repository's republishes
//! (`republish_held:<repository id>` in `state`): the check starts none
//! of it, else every start of the server would start one again, until a
//! republish by hand (`by_hand`) publishes it.

use std::sync::Arc;
use std::time::Duration;

use pkgpod_base::{Digest, now};
use pkgpod_engine::RepoInfo;
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

use crate::auth::keys::{Rotation, ended, get_state, set_state};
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

/// What tells apart the key repository `r` signs with now: the OpenPGP
/// keys' fingerprints (its `key` setting's, or the default's, and during
/// its rotation the next key's too) and the digest of their public keys
/// as `key.asc` serves them, the RSA key's name (apk), the usign key's
/// number (ipk). None when it signs nothing, or its key cannot be read
/// (its publish says why).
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
            // One reading: the fingerprints of the keys armored.
            let signers = app.keys.signers(key).ok().filter(|s| !s.is_empty())?;
            let public = pkgpod_deb::sign::armored_public_keys(&signers).ok()?;
            let f = pkgpod_deb::sign::fingerprints(&signers).join(",");
            Some(format!("openpgp {f} {}", Digest::of(&public).hex()))
        }
    }
}

/// The marker of the key repository `id` was last signed with.
fn marker(id: i64) -> String {
    format!("signed_with:{id}")
}

/// The mark of repository `id`, whose republishes the stop guard holds:
/// the last job of the chain.
fn held(id: i64) -> String {
    format!("republish_held:{id}")
}

/// The stop guard failed republish `job` of repository `repo`: the
/// server republishes it no more until it is published by hand.
pub(crate) fn hold(app: &App, repo: i64, job: i64) -> Result<()> {
    set_state(&app.db, &held(repo), Some(&job.to_string()))
}

/// The newest republish of repository `repo`, if it was stopped and no
/// job runs it again yet: the chain a check runs it in.
fn stopped(app: &App, repo: i64) -> Result<Option<i64>> {
    Ok(app.db.read(|c| {
        c.query_row(
            "SELECT j.id, j.state FROM jobs j WHERE j.repo = ?1 AND j.kind = ?2
             ORDER BY j.id DESC LIMIT 1",
            rusqlite::params![repo, KIND],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map(|j| j.filter(|(_, state)| state == "stopped").map(|(id, _)| id))
    })?)
}

/// A republish of `r` by hand, by `actor`: what the server's would do,
/// its key kept as the one `r` was last signed with, and the server's
/// republishes of `r` no longer held.
pub(crate) fn by_hand(
    app: &App,
    r: &RepoInfo,
    actor: &str,
) -> Result<Option<pkgpod_engine::Version>> {
    let key = key_now(app, r);
    let v = app.engine.republish(&r.name, actor)?;
    let kept = match key {
        Some(k) => set_state(&app.db, &marker(r.id), Some(&k)),
        None => Ok(()),
    };
    if let Err(e) = kept.and_then(|_| set_state(&app.db, &held(r.id), None)) {
        tracing::warn!("{}: after its republish by hand: {e}", r.name);
    }
    Ok(v)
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

/// Ends each rotation of a signing key whose days are over: the next
/// key takes the old one's place, as the default where the old one was
/// and in the `key` setting of each repository that named it; then the
/// rotation goes. One that fails is tried again at the next check
/// (meanwhile the next key signs alone, [`crate::auth::keys::Keys::signers`]).
pub(crate) fn end_rotations(app: &App) {
    let rotations = match app.keys.rotations() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("key rotations: {e}");
            return;
        }
    };
    for r in rotations.into_iter().filter(|r| ended(r.ends, now())) {
        if let Err(e) = end_rotation(app, &r, "server") {
            tracing::warn!("key {}: the end of its rotation to {}: {e}", r.from, r.to);
        }
    }
}

/// Ends rotation `r` now, as its end does: the next key in its place
/// as the default and as the key of the repositories that named it,
/// audited under `actor` (`server` at its end). Lane p (P12a): a
/// server admin's End now too ([`crate::api::rotation`]). Lane s
/// (P12b): each repository's settings are changed as any other change
/// of them is, held ([`App::hold_settings`]) and read again once held,
/// so that neither change writes over the other.
pub(crate) fn end_rotation(app: &App, r: &Rotation, actor: &str) -> Result<()> {
    let named = |repo: &RepoInfo| {
        let names = repo.settings.get("key").and_then(Value::as_str);
        names.map(str::trim) == Some(r.from.as_str())
    };
    let mut moved = Vec::new();
    for repo in app.engine.repos()?.into_iter().filter(|x| named(x)) {
        let _names = app.hold_names();
        let _settings = app.hold_settings(&repo.name);
        match app.engine.repo(&repo.name) {
            Ok(now) if named(&now) => {}
            Ok(_) | Err(pkgpod_engine::Error::NotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        }
        app.engine
            .update_settings(&repo.name, &json!({"key": r.to}))?;
        moved.push(repo.name);
    }
    let default = app.keys.get(&r.from)?.default;
    if default {
        app.keys.set_default(&r.to)?;
    }
    app.keys.end_rotation(&r.from)?;
    let mut detail = format!("{} signs in its place", r.to);
    if default {
        detail.push_str("; the default now");
    }
    if !moved.is_empty() {
        detail.push_str(&format!("; the key of {}", moved.join(" ")));
    }
    app.auth.audit(actor, "key rotation end", &r.from, &detail);
    tracing::info!("key {}: rotation ended, {detail}", r.from);
    Ok(())
}

/// Checks every repository, and starts a republish of each that is to
/// be published again.
pub fn check(app: &Arc<App>) {
    end_rotations(app);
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
                if let Err(e) = begin(app, &r, &why) {
                    tracing::warn!("{}: republish: {e}", r.name);
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("{}: republish check: {e}", r.name),
        }
    }
}

/// Starts the republish of `r` a check found due for `why`: none while
/// the stop guard holds its republishes; one its last stopped republish
/// runs again in, if it was; else a new one.
fn begin(app: &Arc<App>, r: &RepoInfo, why: &str) -> Result<()> {
    if let Some(job) = get_state(&app.db, &held(r.id))? {
        tracing::warn!(
            "{}: not published again ({why}): the server stopped during its republishes \
             {} times (job {job}); `pkgpod repo republish {}` publishes it by hand, and lets \
             the server do so again",
            r.name,
            super::STARTS,
            r.name
        );
        return Ok(());
    }
    if let Some(job) = stopped(app, r.id)? {
        return super::again(app, job, r.id, KIND);
    }
    let names = app.hold_names();
    let id = start(app, &names, r, "server", None, why)?;
    tracing::info!("{}: republish, job {id}: {why}", r.name);
    Ok(())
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
    use pkgpod_engine::Signer as _;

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

    /// Jobs of kind republish of the repository of id `repo`: (state,
    /// started, retry_of); returns their ids.
    fn rows(app: &App, repo: i64, rows: &[(&str, Option<i64>, Option<i64>)]) -> Vec<i64> {
        app.db
            .write(|tx| {
                let mut ids = Vec::new();
                for (state, started, retry_of) in rows {
                    tx.execute(
                        "INSERT INTO jobs (repo, kind, state, actor, created, started, retry_of)
                         VALUES (?1, ?2, ?3, 'server', 1, ?4, ?5)",
                        rusqlite::params![repo, KIND, state, started, retry_of],
                    )?;
                    ids.push(tx.last_insert_rowid());
                }
                Ok::<_, rusqlite::Error>(ids)
            })
            .unwrap()
    }

    /// A signed deb repository `name`, published, its key not known.
    fn signed(app: &Arc<App>, name: &str) -> RepoInfo {
        app.create_repo(
            pkgpod_engine::NewRepo {
                name: name.into(),
                format: "deb".into(),
                kind: pkgpod_engine::Kind::Hosted,
                storage: None,
                settings: serde_json::json!({}),
            },
            "test",
        )
        .unwrap();
        app.engine.republish(name, "test").unwrap();
        app.engine.repo(name).unwrap()
    }

    /// A key rotated to another: both sign deb Release files until its
    /// end (one signature, where one is made, the old key's); then the
    /// next alone, at once, and the check gives it the old key's place
    /// (the default, the key a repository named) and ends the rotation.
    #[test]
    fn deb_key_rotation_signs_with_both_then_the_next_in_place() {
        use crate::Error;
        let (_d, app) = app();
        let k = &app.keys;
        for n in ["a", "b", "c"] {
            k.generate(n, &format!("acme <{n}@example.invalid>"), false)
                .unwrap();
        }
        let fpr = |n: &str| k.get(n).unwrap().fingerprint;
        app.create_repo(
            pkgpod_engine::NewRepo {
                name: "own".into(),
                format: "deb".into(),
                kind: pkgpod_engine::Kind::Hosted,
                storage: None,
                settings: serde_json::json!({"key": "a"}),
            },
            "test",
        )
        .unwrap();
        for (to, days) in [("a", 30), ("b", 0), ("b", 366), ("nope", 30)] {
            assert!(k.rotate("a", to, days).is_err(), "{to} {days}");
        }
        let r = k.rotate("a", "b", 30).unwrap();
        assert!(r.ends >= now() + 30 * 86400 - 60, "{r:?}");
        // One rotation of a key at a time; neither goes meanwhile.
        for (from, to) in [("a", "c"), ("b", "c"), ("c", "a")] {
            let e = k.rotate(from, to, 30).unwrap_err();
            assert!(matches!(e, Error::Conflict(_)), "{from} {to}: {e}");
        }
        for n in ["a", "b"] {
            assert!(matches!(k.remove(n), Err(Error::Conflict(_))), "{n}");
        }
        assert_eq!(k.fingerprints(None), vec![fpr("a"), fpr("b")]);
        assert_eq!(k.key_id(Some("a")), Some(fpr("a")));
        assert_eq!(k.fingerprints(Some("c")), vec![fpr("c")]);
        assert_eq!(k.get("a").unwrap().rotation, Some(r));
        // Taken back: one signs again.
        k.cancel_rotation("a").unwrap();
        assert_eq!(k.fingerprints(None), vec![fpr("a")]);
        assert!(k.cancel_rotation("a").is_err());
        k.rotate("a", "b", 30).unwrap();
        end_rotations(&app);
        assert_eq!(k.rotations().unwrap().len(), 1, "not over yet");
        // Over: the next alone, at once; then in the old one's place.
        crate::auth::keys::set_setting(&app.db, "key_rotations", Some("a:b:1")).unwrap();
        assert_eq!(k.fingerprints(None), vec![fpr("b")]);
        assert_eq!(k.key_id(Some("a")), Some(fpr("b")));
        end_rotations(&app);
        assert!(k.rotations().unwrap().is_empty());
        assert!(k.get("b").unwrap().default);
        assert_eq!(app.engine.repo("own").unwrap().setting_str("key"), "b");
        assert_eq!(k.fingerprints(Some("a")), vec![fpr("a")]);
        k.remove("a").unwrap();
    }

    /// Lane s (P12b): a rotation ended while a change of the settings
    /// of a repository that names its key is under way: the end waits for
    /// that change, having read nothing, then gives the repository the
    /// next key in the settings it wrote, so both stay.
    #[tokio::test(flavor = "multi_thread")]
    async fn settings_race_a_rotation_end_keeps_a_change_made_meanwhile() {
        use axum::Json;
        use axum::extract::{Path, Query, State};
        let (_d, app) = app();
        for n in ["a", "b"] {
            app.keys
                .generate(n, &format!("acme <{n}@example.invalid>"), false)
                .unwrap();
        }
        app.create_repo(
            pkgpod_engine::NewRepo {
                name: "own".into(),
                format: "deb".into(),
                kind: pkgpod_engine::Kind::Hosted,
                storage: None,
                settings: json!({"key": "a"}),
            },
            "test",
        )
        .unwrap();
        app.keys.rotate("a", "b", 30).unwrap();
        let user = app.auth.users().unwrap().into_iter().next().unwrap();
        let admin = crate::auth::Caller {
            user: Some(user),
            scope: None,
        };
        let change = crate::api::repo_patch(
            State(app.clone()),
            crate::api::Who(admin),
            Path("own".into()),
            Query(Default::default()),
            Json(crate::api::PatchReq {
                settings: json!({"description": "hello"}),
                ..Default::default()
            }),
        );
        let a = app.clone();
        let end = async move {
            crate::api::blocking(&a, |app| {
                let r = app.keys.rotations()?.remove(0);
                end_rotation(app, &r, "admin").map(|_| Json(json!(r.to)))
            })
            .await
        };
        let (changed, ended) = crate::tests::settings_race(&app, "own", change, end).await;
        changed.unwrap();
        assert_eq!(ended.unwrap(), json!("b"));
        let own = app.engine.repo("own").unwrap();
        assert_eq!(own.setting_str("key"), "b");
        assert_eq!(own.setting_str("description"), "hello");
        assert!(app.keys.rotations().unwrap().is_empty());
    }

    /// A republish the server stopped under three times (it was killed
    /// as each ran) fails, and the checks start none after it: not the
    /// one as the server starts, which would start it with every start.
    /// A republish by hand publishes it, and lets the server again.
    #[test]
    fn jobs_d4_a_republish_that_stops_the_server_is_held_after_three_starts() {
        let (_d, app) = app();
        app.keys
            .generate("a", "acme <a@example.invalid>", false)
            .unwrap();
        app.keys
            .generate("b", "acme <b@example.invalid>", false)
            .unwrap();
        let r = signed(&app, "hello");
        let a = rows(&app, r.id, &[("stopped", Some(1), None)])[0];
        let b = rows(&app, r.id, &[("stopped", Some(2), Some(a))])[0];
        let c = rows(&app, r.id, &[("stopped", Some(3), Some(b))])[0];
        assert!(why(&app, &r).unwrap().is_some());
        let ids = |app: &App| -> Vec<i64> {
            crate::jobs::list(&app.db, Some(r.id), 50)
                .unwrap()
                .iter()
                .map(|j| j.id)
                .collect()
        };
        for _ in 0..2 {
            check(&app);
            assert!(app.jobs.idle(), "a republish started");
            assert_eq!(ids(&app), [c, b, a]);
        }
        let j = crate::jobs::get(&app.db, c).unwrap();
        assert_eq!(
            (j.state.as_str(), j.summary.as_str()),
            (
                "failed",
                "the server stopped during it 3 times: not started again"
            )
        );
        // By hand: its key is known; another key is published again.
        by_hand(&app, &r, "admin").unwrap();
        assert!(why(&app, &r).unwrap().is_none());
        app.keys.set_default("b").unwrap();
        check(&app);
        let j = ended(&app, ids(&app)[0]);
        assert_eq!(
            (j.state.as_str(), j.retry_of, j.actor.as_str()),
            ("ok", None, "server"),
            "{j:?}"
        );
    }

    /// A stopped republish that the start did not run again (its storage
    /// was offline then, say) is run again by a check in its chain.
    #[test]
    fn jobs_d4_a_check_runs_a_stopped_republish_in_its_chain() {
        let (_d, app) = app();
        app.keys
            .generate("a", "acme <a@example.invalid>", false)
            .unwrap();
        let r = signed(&app, "hello");
        let a = rows(&app, r.id, &[("stopped", Some(1), None)])[0];
        check(&app);
        let jobs = crate::jobs::list(&app.db, Some(r.id), 50).unwrap();
        let j = ended(&app, jobs[0].id);
        assert_eq!((j.state.as_str(), j.retry_of), ("ok", Some(a)), "{j:?}");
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
