// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{Actor, Audit, Error, Governance, Grant, Identity, PlanInput, Repository};

use super::{Database, Test, put, rollback};

fn login(db: &Database, name: &str) -> pkgpod_model::Result<Database> {
    let digest = format!("fixture-{name}");
    db.login(name, "test-hash", &digest, 3600)?;
    Ok(db.scoped(Actor::Session(digest)))
}

fn grant(subject: &str, name: &str, role: &str) -> Grant {
    Grant {
        subject: subject.into(),
        name: name.into(),
        role: role.into(),
    }
}

#[test]
fn team_rights_and_staging_are_rechecked_per_publication() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.initialize("owner", "test-hash")?;
    let owner = login(&db, "owner")?;
    owner.create_user("writer", "test-hash", false)?;
    let writer = login(&db, "writer")?;
    let repo = owner.create("files")?;
    owner.create("separate")?;
    owner.create_team("builders")?;
    owner.set_grants("files", &[grant("team", "builders", "publisher")])?;
    assert!(writer.repos()?.is_empty());
    owner.set_members("builders", &["writer".into()])?;
    assert_eq!(writer.repos()?, [repo]);
    let publication = put(0, "request", &[("tool", "one")]);
    let entry = &publication.put[0];
    owner.stage("files", &entry.sha256, entry.size)?;
    assert!(matches!(
        writer.publish("files", &publication),
        Err(Error::Forbidden)
    ));
    writer.stage("files", &entry.sha256, entry.size)?;
    owner.set_members("builders", &[])?;
    assert!(matches!(
        writer.publish("files", &publication),
        Err(Error::Forbidden)
    ));
    owner.set_members("builders", &["writer".into()])?;
    let published = writer.publish("files", &publication)?;
    assert_eq!(published.version, 1);
    assert!(matches!(
        owner.publish("separate", &publication),
        Err(Error::Forbidden)
    ));
    let mut delete = put(1, "remove", &[]);
    delete.delete.push("tool".into());
    assert!(matches!(
        writer.publish("files", &delete),
        Err(Error::Forbidden)
    ));
    owner.set_grants("files", &[grant("user", "writer", "maintainer")])?;
    assert_eq!(writer.publish("files", &delete)?.version, 2);
    db.pool.writer.lock().unwrap().execute(
        "UPDATE staged_objects SET expires_at = unixepoch() WHERE owner = 'writer'",
        [],
    )?;
    assert_eq!(writer.publish("files", &publication)?, published);
    let again = put(2, "again", &[("tool", "one")]);
    assert!(matches!(
        writer.publish("files", &again),
        Err(Error::Forbidden)
    ));
    writer.stage("files", &entry.sha256, entry.size)?;
    assert_eq!(writer.publish("files", &again)?.version, 3);
    Ok(())
}

#[test]
fn protected_rollbacks_require_a_current_independent_approval() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.initialize("owner", "test-hash")?;
    let owner = login(&db, "owner")?;
    owner.create_user("reviewer", "test-hash", false)?;
    let reviewer = login(&db, "reviewer")?;
    owner.create("files")?;
    let seed = put(0, "seed", &[("tool", "one")]);
    owner.stage("files", &seed.put[0].sha256, seed.put[0].size)?;
    owner.publish("files", &seed)?;
    owner.set_policy("files", true)?;
    owner.set_grants("files", &[grant("user", "reviewer", "approver")])?;
    assert!(matches!(
        owner.rollback("files", &rollback(1, 0)),
        Err(Error::ApprovalRequired)
    ));
    let id = owner
        .save_plan(&PlanInput {
            repo: "files".into(),
            base: 1,
            target: 0,
            request_id: "reviewed".into(),
        })?
        .plan_id;
    assert!(matches!(owner.approve(&id), Err(Error::Forbidden)));
    assert!(matches!(
        owner.apply_plan(&id),
        Err(Error::ApprovalRequired)
    ));
    let review = reviewer.approve(&id)?;
    assert_eq!(review.requester, "owner");
    assert_eq!(review.approvers, ["reviewer"]);
    assert!(review.approved && review.required);
    assert_eq!(reviewer.approve(&id)?, review);
    owner.set_policy("files", false)?;
    owner.set_policy("files", true)?;
    assert!(!owner.review(&id)?.approved);
    assert!(matches!(
        owner.apply_plan(&id),
        Err(Error::ApprovalRequired)
    ));
    reviewer.approve(&id)?;
    owner.set_grants("files", &[grant("user", "reviewer", "reader")])?;
    assert!(matches!(
        owner.apply_plan(&id),
        Err(Error::ApprovalRequired)
    ));
    assert!(matches!(reviewer.plan(&id), Err(Error::Forbidden)));
    owner.set_grants("files", &[grant("user", "reviewer", "approver")])?;
    assert!(reviewer.approve(&id)?.approved);
    let result = owner.apply_plan(&id)?;
    assert_eq!(result.version, 2);
    assert_eq!(owner.apply_plan(&id)?, result);
    assert_eq!(reviewer.plan(&id)?.result, Some(result));
    let page = owner.audit_page(None, None, 10)?;
    let record = &page.entries[1];
    assert_eq!(record.plan_id.as_ref(), Some(&id));
    assert_eq!(record.approvers, ["reviewer"]);
    assert_eq!(record.requester.as_deref(), Some("owner"));
    assert_eq!(
        (record.previous, record.version, record.rollback_from),
        (1, 2, Some(0))
    );
    assert_eq!(owner.audit_report()?, page.report);
    assert!(owner.snapshot("files", None)?.files.is_empty());
    Ok(())
}

#[test]
fn v2_pending_plan_survives_upgrade_in_a_development_catalog() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = rusqlite::Connection::open(&path)?;
    old.execute_batch(include_str!("../schema.sql"))?;
    old.execute_batch(include_str!("../plans.sql"))?;
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 2)?;
    old.execute_batch(
        "INSERT INTO repositories VALUES (1, 'a', 1);
         INSERT INTO jobs VALUES (1, 'seed', zeroblob(32), 1, 1234, NULL);
         INSERT INTO versions VALUES (1, 1, 'seed');
         INSERT INTO entries VALUES (1, 'old', 1, NULL, hex(zeroblob(32)), 9);
         INSERT INTO rollback_plans VALUES ('saved', 1, 'reset', 1, 0, unixepoch()+3600);",
    )?;
    drop(old);
    let db = Database::open(&path)?;
    assert_eq!(db.plan("saved")?.preview.changes.len(), 1);
    assert_eq!(db.apply_plan("saved")?.version, 2);
    db.initialize("owner", "test-hash")?;
    let owner = login(&db, "owner")?;
    assert_eq!(owner.file("a", Some(1), "old")?.size, 9);
    assert_eq!(owner.plan("saved")?.result.unwrap().version, 2);
    Ok(())
}

#[test]
fn selected_restore_checks_the_source_scope_and_policy() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.initialize("owner", "test-hash")?;
    let owner = login(&db, "owner")?;
    owner.create("files")?;
    for op in [
        put(0, "first", &[("a%/file", "old"), ("abc/file", "first")]),
        put(
            1,
            "second",
            &[
                ("a%/file", "new"),
                ("abc/file", "second"),
                ("a%/extra", "added"),
            ],
        ),
    ] {
        for file in &op.put {
            owner.stage("files", &file.sha256, file.size)?;
        }
        owner.publish("files", &op)?;
    }
    let mut op = pkgpod_model::Restore {
        base: 2,
        target: 1,
        request_id: "restore-folder".into(),
        path: "missing/".into(),
        delete: true,
    };
    assert!(matches!(owner.restore("files", &op), Err(Error::NotFound)));
    op.path = "a%/".into();
    owner.set_policy("files", true)?;
    assert!(matches!(
        owner.restore("files", &op),
        Err(Error::ApprovalRequired)
    ));
    owner.set_policy("files", false)?;
    let receipt = owner.restore("files", &op)?;
    assert_eq!(receipt.version, 3);
    assert_eq!(owner.restore("files", &op)?, receipt);
    assert_eq!(
        owner.file("files", None, "abc/file")?,
        super::file("abc/file", "second")
    );
    assert_eq!(
        owner.file("files", None, "a%/file")?,
        super::file("a%/file", "old")
    );
    assert!(matches!(
        owner.file("files", None, "a%/extra"),
        Err(Error::NotFound)
    ));
    op.delete = false;
    assert!(matches!(owner.restore("files", &op), Err(Error::Reused)));
    Ok(())
}
