// SPDX-License-Identifier: AGPL-3.0-only

use super::{Database, Test, file, put, rollback};
use pkgpod_model::{
    Actor, Distribution, DistributionInput, Distributions, Error, ForkInput, Governance, Grant,
    Identity, Repository, SourceInput, Sources,
};

const HOST: &str = "packages.example.test";
const URL: &str = "https://origin.example.test/packages/";

fn proposal(mode: &str, base: u64, time: i64) -> (SourceInput, Distribution) {
    let config = DistributionInput {
        version: base,
        format: "files".into(),
        host: HOST.into(),
        prefix: String::new(),
        host_key: false,
        repo_key: false,
        apt_policy: None,
        key_routes: None,
        central_key: false,
        key: String::new(),
        apt_selections: Vec::new(),
        additional_suites: Vec::new(),
        suite: String::new(),
        components: vec![],
        architectures: vec![],
    };
    let input = SourceInput {
        files_mode: String::new(),
        images: vec![],
        name: mode.into(),
        mode: mode.into(),
        url: URL.into(),
        key_armor: String::new(),
        interval: if mode == "proxy" { 0 } else { 60 },
        config: config.clone(),
    };
    let release = Distribution {
        repo: mode.into(),
        config: DistributionInput {
            version: base + 1,
            ..config
        },
        fingerprint: String::new(),
        created_at: time,
        generation: format!("release-{time}"),
    };
    (input, release)
}

#[test]
fn retaining_the_apt_signer_does_not_advance_an_unchanged_mirror() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let (mut input, mut release) = proposal("mirror", 0, 100);
    for cfg in [&mut input.config, &mut release.config] {
        cfg.format = "deb".into();
        cfg.suite = "stable".into();
        cfg.key = "upstream".into();
    }
    release.fingerprint = "fixture".into();
    let index = file("dists/stable/InRelease", "signed");
    db.sync_source(&input, &release, &[], std::slice::from_ref(&index))?;
    input.config.version = 1;
    release.config.version = 2;
    release.generation = "refresh".into();
    let entries = [index, file("", "signer")];
    assert_eq!(db.sync_source(&input, &release, &[], &entries)?.version, 1);
    assert_eq!(db.apt_history("mirror")?.len(), 1);
    Ok(())
}

#[test]
fn unchanged_checks_keep_the_active_generation_and_refresh_schedule() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let (original, first) = proposal("mirror", 0, 100);
    let mut files = [file("one", "a"), file("two", "bb")];
    let source = db.sync_source(&original, &first, &files, &files)?;
    assert_eq!((source.version, source.files, source.bytes), (1, 2, 3));
    assert!(db.due_sources(159)?.is_empty());
    assert_eq!(db.due_sources(160)?, [source]);
    db.source_failed("mirror", 1, 160, "unavailable")?;
    assert_eq!(db.source("mirror")?.last_error, "unavailable");
    let (input, check) = proposal("mirror", 1, 220);
    files.reverse();
    let checked = db.sync_source(&input, &check, &files, &files)?;
    assert_eq!(checked.input, original);
    assert_eq!((checked.version, checked.checked_at), (1, 220));
    assert!(checked.last_error.is_empty());
    assert!(db.due_sources(279)?.is_empty());
    assert_eq!(db.sources()?, [checked]);
    assert_eq!(db.distribution("mirror")?, Some(first));
    assert_eq!(db.versions("mirror", None, 10)?.len(), 1);
    assert_eq!(db.proxy_url(&files[0])?, None);

    let (_, next) = proposal("mirror", 1, 280);
    let current = db.sync_source(&input, &next, &files[..1], &files[..1])?;
    assert_eq!((current.version, current.files, current.bytes), (2, 1, 2));
    assert_eq!(db.file("mirror", Some(1), "one")?, files[1]);
    assert!(matches!(
        db.file("mirror", None, "one"),
        Err(Error::NotFound)
    ));
    assert!(matches!(db.public_file(HOST, "one"), Err(Error::NotFound)));
    assert!(matches!(
        db.sync_source(&input, &next, &files, &files),
        Err(Error::Conflict(2))
    ));
    assert!(matches!(
        db.source_failed("mirror", 1, 300, "late"),
        Err(Error::Conflict(2))
    ));
    assert_eq!(db.source("mirror")?, current);
    Ok(())
}

#[test]
fn historical_proxy_objects_and_editable_forks_survive_reopen() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    let (original, first) = proposal("proxy", 0, 100);
    let old = file("pool/archive", "original");
    let entries = [old.clone(), file("manifest.json", "generated")];
    db.sync_source(&original, &first, &entries[..1], &entries)?;
    let (input, next) = proposal("proxy", 1, 200);
    db.sync_source(&input, &next, &[], &[])?;
    assert!(db.due_sources(99999)?.is_empty());
    let fork = ForkInput {
        name: "local".into(),
        version: 1,
    };
    assert_eq!(db.fork("proxy", &fork)?.version, 1);
    assert!(matches!(db.fork("proxy", &fork), Err(Error::Exists)));
    drop(db);

    let db = Database::open(&path)?;
    let renamed = file("remapped/archive", "original");
    assert_eq!(
        db.proxy_url(&renamed)?,
        Some((URL.into(), old.path.clone()))
    );
    assert_eq!(db.proxy_url(&entries[1])?, None);
    assert_eq!(db.snapshot("local", None)?.files, [old]);
    assert_eq!(db.distribution("local")?, None);
    assert!(matches!(db.source("local"), Err(Error::NotFound)));
    db.publish("local", &put(1, "edited", &[("pool/archive", "ours")]))?;
    assert!(db.snapshot("proxy", None)?.files.is_empty());
    let (name, version): (String, u64) = db.pool.writer.lock().unwrap().query_row(
        "SELECT r.name,f.source_version FROM fork_origins f JOIN repositories r ON r.id=f.source",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!((name, version), ("proxy".into(), 1));
    db.set_policy("local", true)?;
    let fork = ForkInput {
        name: "other".into(),
        version: 2,
    };
    assert!(matches!(db.fork("local", &fork), Err(Error::Forbidden)));
    Ok(())
}

#[test]
fn sources_are_read_only_and_workers_refresh_existing_declarations_only() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.initialize("owner", "test-hash")?;
    db.login("owner", "test-hash", "owner-session", 3600)?;
    let admin = db.scoped(Actor::Session("owner-session".into()));
    let worker = db.worker();
    let (original, first) = proposal("mirror", 0, 100);
    assert!(matches!(
        worker.sync_source(&original, &first, &[], &[]),
        Err(Error::Forbidden)
    ));
    admin.sync_source(&original, &first, &[], &[])?;
    assert!(matches!(worker.sources(), Err(Error::Forbidden)));
    assert!(matches!(worker.create("new"), Err(Error::Forbidden)));
    assert!(matches!(
        admin.stage("mirror", "a", 1),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        admin.publish("mirror", &put(1, "edit", &[("a", "a")])),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        admin.rollback("mirror", &rollback(1, 0)),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        admin.set_policy("mirror", true),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        admin.publish_distribution(&first, &[], Some(&first.generation)),
        Err(Error::Forbidden)
    ));
    admin.create_user("alice", "test-hash", false)?;
    let mut grant = Grant {
        subject: "user".into(),
        name: "alice".into(),
        role: "publisher".into(),
    };
    assert!(matches!(
        admin.set_grants("mirror", &[grant.clone()]),
        Err(Error::Forbidden)
    ));
    grant.role = "reader".into();
    admin.set_grants("mirror", &[grant])?;
    let (mut input, next) = proposal("mirror", 1, 160);
    input.url.push_str("other/");
    assert!(matches!(
        worker.sync_source(&input, &next, &[], &[]),
        Err(Error::Forbidden)
    ));
    input.url = URL.into();
    worker.source_failed("mirror", 1, 160, "offline")?;
    assert_eq!(db.due_sources(220)?[0].last_error, "offline");
    let files = [file("new", "entry")];
    let saved = worker.sync_source(&input, &next, &files, &files)?;
    assert_eq!(saved.version, 2);
    assert_eq!(admin.source("mirror")?, saved);
    Ok(())
}

#[test]
fn v5_upgrade_and_atomic_failure_during_release() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let prior = rusqlite::Connection::open(&path)?;
    for sql in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
        include_str!("../distribution.sql"),
        include_str!("../groups.sql"),
    ] {
        prior.execute_batch(sql)?;
    }
    prior.pragma_update(None, "application_id", crate::APPLICATION)?;
    prior.pragma_update(None, "user_version", 5)?;
    prior.execute("INSERT INTO repositories(name) VALUES ('old')", [])?;
    drop(prior);
    let db = Database::open(&path)?;
    assert!(db.sources()?.is_empty());
    db.publish("old", &put(0, "edit", &[("a", "a")]))?;
    db.pool.writer.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER fail_release BEFORE INSERT ON main.release_files
         WHEN NEW.path = 'reject' BEGIN SELECT RAISE(FAIL, 'release'); END;",
    )?;
    let (input, release) = proposal("mirror", 0, 100);
    let bad = [file("reject", "fail")];
    assert!(matches!(
        db.sync_source(&input, &release, &bad, &bad),
        Err(Error::Internal(_))
    ));
    assert!(matches!(db.snapshot("mirror", None), Err(Error::NotFound)));
    let good = [file("ok", "new")];
    let first = db.sync_source(&input, &release, &good, &good)?;
    let (input, next) = proposal("mirror", 1, 200);
    assert!(matches!(
        db.sync_source(&input, &next, &bad, &bad),
        Err(Error::Internal(_))
    ));
    assert_eq!(db.source("mirror")?, first);
    assert_eq!(db.distribution("mirror")?, Some(release));
    assert_eq!(db.public_file(HOST, "ok")?, good[0]);
    assert_eq!(db.snapshot("mirror", None)?.files, good);
    Ok(())
}

#[test]
fn alert_on_consecutive_failed_checks_and_recover_after_verified_sync() -> Test {
    use pkgpod_model::{AlertRule, Alerts};
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let (original, first) = proposal("mirror", 0, 100);
    let files = [file("one", "a")];
    db.sync_source(&original, &first, &files, &files)?;
    let rule = AlertRule {
        id: "consecutive".into(),
        revision: 0,
        target: "mirror".into(),
        enabled: true,
        event: "sync.failed".into(),
        action: "inbox".into(),
        threshold: 2,
        recover: 0,
        delay: 0,
        repeat: 0,
        severity: "warning".into(),
        owner: "operators".into(),
    };
    db.alert_rule(&rule)?;
    db.alert_rule(&AlertRule {
        id: "overdue".into(),
        event: "sync.overdue".into(),
        threshold: 120,
        recover: 60,
        ..rule
    })?;
    db.source_failed("mirror", 1, 160, "offline")?;
    let first = db.alert_process()?;
    assert_eq!(first.rules[0].state, "watching");
    assert_eq!(first.rules[1].state, "open");
    db.source_failed("mirror", 1, 220, "offline")?;
    db.source_failed("mirror", 1, 280, "offline")?;
    let second = db.alert_process()?;
    assert_eq!(second.rules[0].metric, 3);
    assert_eq!(second.rules[0].state, "open");
    assert_eq!(
        second
            .history
            .iter()
            .filter(|n| n.action == "opened")
            .count(),
        2
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let (input, check) = proposal("mirror", 1, now);
    db.sync_source(&input, &check, &files, &files)?;
    // A fresh check must be recorded before the next periodic evaluation.
    let pending: i64 = db.pool.writer.lock().unwrap().query_row(
        "SELECT count(*) FROM alert_signals WHERE rule='overdue' AND NOT consumed AND value<=60",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(pending, 1);
    let fixed = db.alert_process()?;
    assert!(fixed.rules.iter().all(|s| s.state == "resolved"));
    assert_eq!(fixed, db.alert_process()?);
    Ok(())
}

#[test]
fn scheduled_sync_coalesces_and_fences_an_interrupted_attempt() -> Test {
    use pkgpod_model::{PreparedSync, SyncQueue};
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let (input, release) = proposal("mirror", 0, 100);
    let first = [file("one", "first")];
    db.sync_source(&input, &release, &first, &first)?;
    let worker = db.worker();
    worker.schedule_syncs()?;
    worker.schedule_syncs()?;
    assert_eq!(db.queue(0, 10)?.len(), 1);
    assert!(worker.claim_sync(true)?.is_none());
    db.write(|db| {
        db.execute("UPDATE sync_jobs SET queued_at=queued_at-301", [])
            .map_err(crate::storage)?;
        Ok(())
    })?;
    let old = worker.claim_sync(true)?.unwrap();
    worker.recover_syncs()?;
    let current = worker.claim_sync(false)?.unwrap();
    let (input, release) = proposal("mirror", 1, 200);
    let files = vec![file("one", "next")];
    let prepared = PreparedSync {
        input,
        release,
        entries: files.clone(),
        files,
    };
    assert!(matches!(
        worker.publish_sync(&old, &prepared),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        worker.fail_sync(&old, "late"),
        Err(Error::Policy(_))
    ));
    assert_eq!(db.source("mirror")?.version, 1);
    worker.publish_sync(&current, &prepared)?;
    assert_eq!(db.source("mirror")?.version, 2);
    let job = db.sync_job(1)?;
    assert_eq!(job.result_version, Some(2));
    assert_eq!(job.generation, 2);
    assert_eq!(job.attempts[0].state, "interrupted");
    assert_eq!(job.attempts[1].state, "succeeded");
    Ok(())
}
