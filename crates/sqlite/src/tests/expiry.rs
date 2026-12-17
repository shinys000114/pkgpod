// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, Test, put};
use pkgpod_model::{ExpiryInput, Lifecycle, PlanInput, Recycle, Repository, RetentionRule};

fn schedule(repo: &str) -> ExpiryInput {
    ExpiryInput {
        action: "set".into(),
        repo: repo.into(),
        branch: String::new(),
        expected_version: 1,
        expires_at: 4102444800,
        id: 0,
        reason: String::new(),
    }
}

#[test]
fn expiry_timer_rechecks_plans_and_preserves_journal() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    for name in ["open", "free"] {
        db.create(name)?;
        db.publish(name, &put(0, "one", &[("path", "text")]))?;
        db.expiry(&schedule(name))?;
    }
    let plan = db.save_plan(&PlanInput {
        repo: "open".into(),
        base: 1,
        target: 0,
        request_id: "undo".into(),
    })?;
    db.pool
        .writer
        .lock()
        .unwrap()
        .execute("UPDATE expiry SET expires_at=1", [])?;
    db.expire_due()?;
    assert_eq!(db.trash()?[0].repo, "free");
    let held = db.expiries()?;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].state, "held");
    assert!(held[0].reason.contains("rollback"));
    db.apply_plan(&plan.plan_id)?;
    drop(db);
    let db = Database::open(&path)?;
    db.expire_due()?;
    db.expire_due()?;
    assert_eq!(db.trash()?.len(), 2);
    assert_eq!(db.trash()?[0].version, 2);
    assert!(db.expiries()?.is_empty());
    Ok(())
}

#[test]
fn expiry_retention_uses_union_and_preserves_snapshot_bodies() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("a")?;
    for i in 0..4 {
        db.publish("a", &put(i, &format!("p{i}"), &[("doc", &i.to_string())]))?;
    }
    db.pool.writer.lock().unwrap().execute(
        "UPDATE jobs SET created_at=unixepoch()-86400*7 WHERE version<=2",
        [],
    )?;
    let rule = RetentionRule {
        branch: "main".into(),
        path: String::new(),
        keep_last: 1,
        keep_days: 1,
        revision: 0,
    };
    let rows = db.preview_retention("a", &rule)?;
    assert_eq!(rows[1].reason, "recent_days");
    assert!(!rows[2].keep);
    let saved = db.set_retention(
        "a",
        &RetentionRule {
            keep_last: 3,
            ..rule.clone()
        },
    )?;
    let rows = db.preview_retention("a", &saved)?;
    assert_eq!(rows[2].reason, "recent_count");
    let paths = db.preview_retention(
        "a",
        &RetentionRule {
            path: "doc".into(),
            ..rule
        },
    )?;
    assert!(!paths[2].keep && paths[2].body_required);
    assert!(!paths[3].keep && !paths[3].body_required);
    assert_eq!(db.snapshot("a", Some(1))?.files.len(), 1);
    Ok(())
}
