// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, Test, put};
use pkgpod_model::{Error, PlanInput, RecoverInput, Recycle, Repository, Standards, TrashInput};

#[test]
fn restore_keeps_identity_and_archive_after_restart() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    db.create("a")?;
    db.publish("a", &put(0, "first", &[("hello", "world")]))?;
    let previous = db.snapshot("a", None)?;
    let input = TrashInput {
        days: 30,
        expected_version: 1,
    };
    let id = db.discard("a", &input)?.id;
    drop(db);
    let db = Database::open(&path)?;
    assert!(db.repos()?.is_empty());
    assert!(matches!(db.snapshot("a", Some(1)), Err(Error::NotFound)));
    assert!(matches!(db.create("a"), Err(Error::Exists)));
    let record = &db.trash()?[0];
    assert_eq!(record.eligible_at - record.deleted_at, 30 * 86400);
    assert_eq!(db.recover("a", &RecoverInput { id })?.head, 1);
    assert_eq!(db.snapshot("a", None)?, previous);
    assert!(db.settings("a")?.archived);
    assert!(matches!(
        db.publish("a", &put(1, "second", &[("add", "no")])),
        Err(Error::Policy(_))
    ));
    let next = db.discard("a", &input)?.id;
    assert_ne!(next, id);
    assert!(matches!(
        db.recover("a", &RecoverInput { id }),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn pending_rollback_and_changed_head_prevent_removal() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("a")?;
    db.publish("a", &put(0, "first", &[("a", "one")]))?;
    let mut input = TrashInput {
        days: 1,
        expected_version: 0,
    };
    assert!(matches!(db.discard("a", &input), Err(Error::Conflict(1))));
    input.expected_version = 1;
    let plan = db.save_plan(&PlanInput {
        repo: "a".into(),
        base: 1,
        target: 0,
        request_id: "rollback".into(),
    })?;
    assert!(matches!(db.discard("a", &input), Err(Error::Policy(_))));
    assert!(!db.settings("a")?.archived);
    db.apply_plan(&plan.plan_id)?;
    input.expected_version = 2;
    db.discard("a", &input)?;
    Ok(())
}
