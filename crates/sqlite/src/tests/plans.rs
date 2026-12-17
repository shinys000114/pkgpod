// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Barrier;
use std::thread;

use pkgpod_model::{Error, PlanInput, Repository};
use rusqlite::Connection;

use super::{Database, Test, put, rollback};

fn seed(db: &Database) -> Result<PlanInput, Error> {
    db.create("a")?;
    db.publish("a", &put(0, "first", &[("x", "one")]))?;
    db.publish("a", &put(1, "second", &[("x", "two"), ("y", "two")]))?;
    Ok(PlanInput {
        repo: "a".into(),
        base: 2,
        target: 1,
        request_id: rollback(2, 1).request_id,
    })
}

#[test]
fn preview_has_no_writes_and_reservation_is_immutable() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let mut input = seed(&db)?;
    let writes = db.pool.writer.lock().unwrap().total_changes();
    let preview = db.preview(&input)?;
    assert_eq!(preview.changes, db.diff("a", 2, 1)?);
    assert_eq!(db.pool.writer.lock().unwrap().total_changes(), writes);
    let saved = db.save_plan(&input)?;
    assert_eq!(saved.preview, preview);
    assert!(saved.result.is_none());
    assert_eq!(db.save_plan(&input)?, saved);
    assert!(matches!(
        db.job("a", &input.request_id),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        db.rollback("a", &rollback(2, 1)),
        Err(Error::Reused)
    ));
    assert!(matches!(
        db.publish("a", &put(2, &input.request_id, &[("z", "Z")])),
        Err(Error::Reused)
    ));
    input.target = 0;
    assert!(matches!(db.save_plan(&input), Err(Error::Reused)));
    input.request_id = "second".into();
    assert!(matches!(db.save_plan(&input), Err(Error::Reused)));
    db.publish("a", &put(2, "third", &[("x", "three")]))?;
    assert!(matches!(
        db.apply_plan(&saved.plan_id),
        Err(Error::Conflict(3))
    ));
    assert_eq!(db.plan(&saved.plan_id)?, saved);
    assert!(matches!(db.plan("missing"), Err(Error::NotFound)));
    assert!(matches!(db.apply_plan("missing"), Err(Error::NotFound)));
    Ok(())
}

#[test]
fn expiry_disallows_new_work_but_preserves_committed_receipt_after_restart() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    let mut input = seed(&db)?;
    let probe = Connection::open(&path)?;
    let now = || probe.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0));
    let before = now()?;
    let plan = db.save_plan(&input)?;
    assert!((before + 3600..=now()? + 3600).contains(&plan.expires_at));
    let expire = |id: &str| {
        probe.execute(
            "UPDATE rollback_plans SET expires_at = unixepoch() WHERE plan_id = ?1",
            [id],
        )
    };
    expire(&plan.plan_id)?;
    assert!(matches!(db.apply_plan(&plan.plan_id), Err(Error::Expired)));
    let prior = db.save_plan(&input)?;
    assert_eq!(prior.plan_id, plan.plan_id);
    assert!(prior.expires_at <= now()?);
    assert_eq!(db.snapshot("a", None)?.version, 2);

    input.request_id = "new-review".into();
    let saved = db.save_plan(&input)?;
    drop(db);
    let db = Database::open(&path)?;
    assert_eq!(db.plan(&saved.plan_id)?, saved);
    let result = db.apply_plan(&saved.plan_id)?;
    assert_eq!(result.version, 3);
    assert_eq!(result.rollback_from, Some(1));
    assert_eq!(
        db.snapshot("a", None)?.files,
        db.snapshot("a", Some(1))?.files
    );
    expire(&saved.plan_id)?;
    db.publish("a", &put(3, "later", &[("x", "newer")]))?;
    drop(probe);
    drop(db);

    let db = Database::open(&path)?;
    assert_eq!(db.apply_plan(&saved.plan_id)?, result);
    assert_eq!(db.plan(&saved.plan_id)?.result, Some(result.clone()));
    assert_eq!(db.save_plan(&input)?.result, Some(result));
    assert_eq!(db.snapshot("a", None)?.version, 4);
    Ok(())
}

#[test]
fn failed_apply_then_concurrent_retry_writes_a_single_result() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let first = Database::open(&path)?;
    let second = Database::open(&path)?;
    let input = seed(&first)?;
    let id = first.save_plan(&input)?.plan_id;
    first.pool.writer.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER block_event BEFORE INSERT ON main.outbox
         BEGIN SELECT RAISE(FAIL, 'event unavailable'); END;",
    )?;
    assert!(matches!(first.apply_plan(&id), Err(Error::Internal(_))));
    assert!(second.plan(&id)?.result.is_none());
    assert_eq!(second.snapshot("a", None)?.version, 2);
    first
        .pool
        .writer
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.block_event")?;

    let start = Barrier::new(2);
    let (a, b) = thread::scope(|scope| {
        let other = scope.spawn(|| {
            start.wait();
            second.apply_plan(&id)
        });
        start.wait();
        let local = first.apply_plan(&id);
        (local, other.join().unwrap())
    });
    let receipt = a?;
    assert_eq!(b?, receipt);
    assert_eq!(first.rollback("a", &rollback(2, 1))?, receipt);
    assert_eq!(second.versions("a", None, 10)?.len(), 3);
    let probe = first.pool.writer.lock().unwrap();
    for table in ["jobs", "audit", "outbox"] {
        let sql = format!("SELECT count(*) FROM {table}");
        assert_eq!(probe.query_row(&sql, [], |r| r.get::<_, u64>(0))?, 3);
    }
    Ok(())
}

#[test]
fn upgrading_a_populated_v1_preserves_files_and_existing_jobs() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = Connection::open(&path)?;
    old.execute_batch(include_str!("../schema.sql"))?;
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 1)?;
    old.execute_batch(
        "INSERT INTO repositories VALUES (1, 'a', 1);
         INSERT INTO jobs VALUES (1, 'existing', zeroblob(32), 1, 1234, NULL);
         INSERT INTO versions VALUES (1, 1, 'existing');
         INSERT INTO entries VALUES (1, 'old', 1, NULL, hex(zeroblob(32)), 9);",
    )?;
    drop(old);
    let db = Database::open(&path)?;
    assert_eq!(
        db.pool
            .writer
            .lock()
            .unwrap()
            .pragma_query_one::<i32>(None, "user_version")?,
        crate::SCHEMA
    );
    assert_eq!(db.job("a", "existing")?.created_at, 1234);
    let input = PlanInput {
        repo: "a".into(),
        base: 1,
        target: 0,
        request_id: "empty".into(),
    };
    let plan = db.save_plan(&input)?;
    assert_eq!(db.apply_plan(&plan.plan_id)?.version, 2);
    assert!(db.snapshot("a", None)?.files.is_empty());
    assert_eq!(db.file("a", Some(1), "old")?.size, 9);
    Ok(())
}
