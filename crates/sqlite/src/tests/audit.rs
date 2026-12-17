// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, Test, put};
use pkgpod_model::{Audit, Repository};
use rusqlite::Connection;

#[test]
fn audit_backfills_old_jobs_and_carries_the_pruned_anchor_forward() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = Connection::open(&path)?;
    old.execute_batch(include_str!("../schema.sql"))?;
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 1)?;
    old.execute_batch(
        "INSERT INTO repositories VALUES (1,'r',1);
        INSERT INTO jobs VALUES (1,'old',zeroblob(32),1,1234,NULL);
        INSERT INTO versions VALUES (1,1,'old');
        INSERT INTO outbox(repo,version) VALUES(1,1);
        INSERT INTO audit(repo,request_id,previous) VALUES(1,'old',0);",
    )?;
    drop(old);
    let db = Database::open(&path)?;
    let old = db.audit_report()?;
    assert_eq!(old.keep_days, 0);
    assert_eq!(old.head.seq, 1);
    db.check_publication_history()?;
    let input = db.audit_preview(30)?;
    assert_eq!(input.through, old.head);
    assert_eq!(db.audit_report()?, old);
    let retained = db.audit_apply(&input)?;
    assert_eq!(retained.anchor, retained.head);
    assert!(db.audit_page(None, None, 1)?.entries.is_empty());
    assert!(db.job("r", "old").is_ok());
    drop(db);
    let db = Database::open(&path)?;
    let update = put(1, "new", &[("doc", "current")]);
    db.publish("r", &update)?;
    db.publish("r", &update)?;
    db.publish("r", &put(2, "same", &[("doc", "current")]))?;
    let page = db.audit_page(None, None, 256)?;
    assert_eq!(page.report, db.audit_report()?);
    assert_eq!(page.report.anchor, old.head);
    assert_eq!(page.report.keep_days, 30);
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].event_id, Some(2));
    assert_eq!(page.entries[1].event_id, None);
    assert_eq!(page.entries[1].version, 2);
    assert!(db.audit_apply(&input).is_err());
    assert_eq!(db.audit_apply(&db.audit_preview(0)?)?.keep_days, 0);
    Ok(())
}

#[test]
fn audit_detects_incomplete_chains_before_retention() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("r")?;
    db.publish("r", &put(0, "one", &[("a", "a")]))?;
    db.publish("r", &put(1, "two", &[("b", "b")]))?;
    let input = db.audit_preview(1)?;
    for sql in [
        "UPDATE audit SET previous=5 WHERE seq=1",
        "DELETE FROM audit WHERE seq=2",
    ] {
        let mut conn = db.pool.writer.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(sql, [])?;
        assert!(crate::audit::verify(&tx).is_err());
        tx.rollback()?;
    }
    db.audit_apply(&input)?;
    assert_eq!(db.audit_report()?.head.seq, 2);
    Ok(())
}
