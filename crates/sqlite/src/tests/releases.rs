// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, Test, file, put};
use pkgpod_model::{
    Actor, BundleInput, Error, Grant, Identity, Pin, Promotion, Releases, Repository, ShareInput,
    TokenInput,
};
use std::sync::Barrier;
use std::thread;

fn seed(db: &Database) -> Test {
    for repo in ["one", "two"] {
        db.create(repo)?;
        db.publish(repo, &put(0, "first", &[("hello", "first")]))?;
        db.publish(repo, &put(1, "more", &[("other", "second")]))?;
    }
    Ok(())
}

fn link() -> ShareInput {
    ShareInput {
        version: 2,
        path: "hello".into(),
        ttl: 60,
    }
}

fn pins(name: &str) -> BundleInput {
    BundleInput {
        name: name.into(),
        pins: vec![
            Pin {
                repo: "two".into(),
                version: 1,
            },
            Pin {
                repo: "one".into(),
                version: 2,
            },
        ],
    }
}

fn promote(bundle: &str, base: u64) -> Promotion {
    Promotion {
        bundle: bundle.into(),
        base,
    }
}

#[test]
fn file_links_are_pinned_expiring_and_revocable_across_restarts() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    seed(&db)?;
    let id = "a".repeat(32);
    let digest = "b".repeat(64);
    let mut input = link();
    for ttl in [0, 59, 604801, u64::MAX] {
        input.ttl = ttl;
        assert!(matches!(
            db.share("one", &input, &id, &digest),
            Err(Error::Invalid(_))
        ));
    }
    input.ttl = 604800;
    let share = db.share("one", &input, &id, &digest)?;
    assert_eq!(share.file, file("hello", "first"));
    assert_eq!(share.owner, "dev");
    assert_eq!(share.version, 2);
    db.publish("one", &put(2, "update", &[("hello", "changed")]))?;
    drop(db);

    let db = Database::open(&path)?;
    assert_eq!(db.shares("one")?, std::slice::from_ref(&share));
    assert_eq!(db.shared_file(&digest)?, share.file);
    assert!(matches!(
        db.share("one", &input, &id, &digest),
        Err(Error::Reused)
    ));
    assert!(matches!(db.revoke_share("two", &id), Err(Error::NotFound)));
    db.revoke_share("one", &id)?;
    assert!(db.shares("one")?.is_empty());
    assert!(matches!(db.shared_file(&digest), Err(Error::NotFound)));

    let second = "d".repeat(64);
    db.share("one", &input, &"c".repeat(32), &second)?;
    db.pool
        .writer
        .lock()
        .unwrap()
        .execute("UPDATE shares SET expires_at=unixepoch()", [])?;
    assert!(matches!(db.shared_file(&second), Err(Error::NotFound)));
    assert!(db.shares("one")?.is_empty());
    let mut remove = put(3, "remove", &[]);
    remove.delete.push("hello".into());
    db.publish("one", &remove)?;
    input.version = 4;
    assert!(matches!(
        db.share("one", &input, &id, &digest),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn sharing_uses_the_issuers_current_role_and_policy() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    seed(&db)?;
    let dev = "e".repeat(64);
    db.share("one", &link(), &"f".repeat(32), &dev)?;
    db.initialize("owner", "test-hash")?;
    assert!(matches!(db.shared_file(&dev), Err(Error::NotFound)));
    db.login("owner", "test-hash", "admin-session", 3600)?;
    let owner = db.scoped(Actor::Session("admin-session".into()));
    owner.create_user("maintainer", "test-hash", false)?;
    db.login("maintainer", "test-hash", "login", 3600)?;
    let user = db.scoped(Actor::Session("login".into()));
    owner.create_team("build")?;
    owner.set_grants(
        "one",
        &[Grant {
            subject: "team".into(),
            name: "build".into(),
            role: "maintainer".into(),
        }],
    )?;
    let id = "a".repeat(32);
    let digest = "b".repeat(64);
    assert!(matches!(
        user.share("one", &link(), &id, &digest),
        Err(Error::Forbidden)
    ));
    owner.set_members("build", &["maintainer".into()])?;
    let share = user.share("one", &link(), &id, &digest)?;
    assert_eq!(share.owner, "maintainer");
    assert_eq!(db.shared_file(&digest)?, share.file);
    user.issue_token(
        &TokenInput {
            repo: "one".into(),
            role: "maintainer".into(),
            ttl_seconds: 600,
        },
        "scope",
    )?;
    let token = db.scoped(Actor::Session("scope".into()));
    assert!(matches!(
        token.share("one", &link(), &id, &digest),
        Err(Error::Forbidden)
    ));
    assert!(matches!(token.shares("one"), Err(Error::Forbidden)));
    assert!(matches!(
        token.revoke_share("one", &id),
        Err(Error::Forbidden)
    ));
    assert!(matches!(user.bundles(), Err(Error::Forbidden)));
    assert!(matches!(
        user.promote("stable", &promote("a", 0)),
        Err(Error::Forbidden)
    ));
    owner.set_members("build", &[])?;
    assert!(matches!(db.shared_file(&digest), Err(Error::NotFound)));
    owner.set_members("build", &["maintainer".into()])?;
    assert_eq!(db.shared_file(&digest)?, share.file);
    owner.set_enabled("maintainer", false)?;
    assert!(matches!(db.shared_file(&digest), Err(Error::NotFound)));
    owner.set_enabled("maintainer", true)?;
    owner.set_policy("one", true)?;
    assert!(matches!(db.shared_file(&digest), Err(Error::NotFound)));
    assert!(matches!(
        owner.share("one", &link(), &id, &digest),
        Err(Error::Forbidden)
    ));
    assert!(owner.shares("one")?.contains(&share));
    owner.revoke_share("one", &id)?;
    owner.set_policy("one", false)?;
    assert!(matches!(db.shared_file(&digest), Err(Error::NotFound)));
    Ok(())
}

#[test]
fn bundles_are_immutable_and_channel_replays_do_not_move_the_head() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    seed(&db)?;
    let digest = "a".repeat(64);
    let mut input = pins("a");
    let first = db.freeze(&input, &digest)?;
    input.pins.reverse();
    assert_eq!(input.pins, first.pins);
    assert_eq!(db.freeze(&input, &digest)?, first);
    assert!(matches!(
        db.freeze(&input, &"b".repeat(64)),
        Err(Error::Reused)
    ));
    input.pins[0].version = 1;
    assert!(matches!(db.freeze(&input, &digest), Err(Error::Reused)));
    input.name = "b".into();
    let second = db.freeze(&input, &"b".repeat(64))?;
    assert_eq!(db.bundles()?, [first.clone(), second.clone()]);
    let stable = db.promote("stable", &promote("a", 0))?;
    assert_eq!(stable.bundle, first);
    assert_eq!(stable.generation, 1);
    db.set_policy("two", true)?;
    assert!(matches!(
        db.promote("stable", &promote("b", 1)),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        db.freeze(&pins("protected"), &digest),
        Err(Error::Forbidden)
    ));
    db.set_policy("two", false)?;
    let next = db.promote("stable", &promote("b", 1))?;
    assert_eq!(next.generation, 2);
    assert_eq!(next.bundle, second);
    let other = db.promote("test", &promote("a", 0))?;
    drop(db);

    let db = Database::open(&path)?;
    assert_eq!(db.channel("stable", Some(1))?, stable);
    assert_eq!(db.promote("stable", &promote("a", 0))?, stable);
    assert_eq!(db.promote("stable", &promote("b", 1))?, next);
    assert!(matches!(
        db.promote("stable", &promote("b", 0)),
        Err(Error::Conflict(2))
    ));
    assert!(matches!(
        db.channel("stable", Some(3)),
        Err(Error::NotFound)
    ));
    assert_eq!(db.channel("stable", None)?, next);
    assert_eq!(db.channels()?, [next, other]);
    assert_eq!(db.bundle("a")?, first);
    Ok(())
}

#[test]
fn concurrent_promotions_have_one_winner_and_invalid_pins_leave_no_bundle() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    seed(&db)?;
    let digest = "a".repeat(64);
    for (repo, version) in [("one", 2), ("two", 0), ("missing", 1), ("two", 3)] {
        let mut invalid = pins("broken");
        invalid.pins[0] = Pin {
            repo: repo.into(),
            version,
        };
        assert!(db.freeze(&invalid, &digest).is_err());
    }
    assert!(db.bundles()?.is_empty());
    let other = Database::open(&path)?;
    db.freeze(&pins("a"), &digest)?;
    db.freeze(&pins("b"), &digest)?;
    let gate = Barrier::new(2);
    let switch = |db: &Database, name: &str| {
        gate.wait();
        db.promote("prod", &promote(name, 0))
    };
    let (left, right) = thread::scope(|s| {
        let left = s.spawn(|| switch(&db, "a"));
        let right = switch(&other, "b");
        (left.join().unwrap(), right)
    });
    let winner = match (left, right) {
        (Ok(channel), Err(Error::Conflict(1))) | (Err(Error::Conflict(1)), Ok(channel)) => channel,
        pair => panic!("unexpected outcomes {pair:?}"),
    };
    assert_eq!(db.channels()?, [winner]);
    Ok(())
}

#[test]
fn v7_migration_preserves_repositories_and_bundle_creation_is_atomic() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = rusqlite::Connection::open(&path)?;
    for schema in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
        include_str!("../distribution.sql"),
        include_str!("../groups.sql"),
        include_str!("../sources.sql"),
        include_str!("../retention.sql"),
    ] {
        old.execute_batch(schema)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 7)?;
    old.execute("INSERT INTO repositories(name) VALUES ('existing')", [])?;
    drop(old);
    let db = Database::open(&path)?;
    assert_eq!(db.repos()?[0].name, "existing");
    assert!(db.shares("existing")?.is_empty());
    seed(&db)?;
    db.pool.writer.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER fail_second_pin BEFORE INSERT ON main.bundle_pins
         WHEN NEW.bundle='partial' AND NEW.repo=(SELECT id FROM repositories WHERE name='two')
         BEGIN SELECT RAISE(FAIL,'pin'); END;",
    )?;
    let digest = "b".repeat(64);
    assert!(matches!(
        db.freeze(&pins("partial"), &digest),
        Err(Error::Internal(_))
    ));
    drop(db);
    let db = Database::open(&path)?;
    let saved = db.freeze(&pins("partial"), &digest)?;
    assert_eq!(saved.pins.len(), 2);
    Ok(())
}

#[test]
fn channel_rules_queue_one_delivery_per_change_at_the_original_destination() -> Test {
    use pkgpod_model::{AlertRule, Alerts};
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    seed(&db)?;
    db.freeze(&pins("a"), &"a".repeat(64))?;
    let mut next = pins("b");
    next.pins[1].version = 1;
    db.freeze(&next, &"b".repeat(64))?;
    db.promote("stable", &promote("a", 0))?;
    let rule = AlertRule {
        id: "stable".into(),
        revision: 0,
        target: "stable".into(),
        enabled: true,
        event: "channel.changed".into(),
        action: "webhook".into(),
        threshold: 2,
        recover: 0,
        delay: 0,
        repeat: 0,
        severity: "info".into(),
        owner: "ops".into(),
    };
    assert!(db.alert_rule(&rule).is_err());
    // Only the local outbox is exercised. This test never starts a sender.
    db.pool.writer.lock().unwrap().execute(
        "INSERT INTO webhook_subscription(singleton,target) VALUES(1,zeroblob(32))",
        [],
    )?;
    db.alert_rule(&rule)?;
    let release = db.promote("stable", &promote("b", 1))?;
    assert_eq!(release, db.promote("stable", &promote("b", 1))?);
    db.pool
        .writer
        .lock()
        .unwrap()
        .execute("UPDATE webhook_subscription SET target=randomblob(32)", [])?;
    let report = db.alert_process()?;
    assert_eq!(report, db.alert_process()?);
    assert_eq!(report.history[0].action, "matched");
    assert_eq!(report.history[0].status.reference, "b");
    assert_eq!(report.history[0].delivery_id.len(), 32);
    let queued: i64 = db.pool.writer.lock().unwrap().query_row(
        "SELECT count(*) FROM webhook_deliveries WHERE target=zeroblob(32)
         AND json_extract(payload,'$.event')='alert.changed'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(queued, 1);
    Ok(())
}
