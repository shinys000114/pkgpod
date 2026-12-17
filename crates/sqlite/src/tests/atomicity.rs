// SPDX-License-Identifier: AGPL-3.0-only

use std::env;
use std::process::{self, Command};

use pkgpod_model::{Error, Publish, Repository};

use super::{Database, Test, file, put};

fn initial() -> Publish {
    put(0, "initial", &[("change", "old"), ("remove", "old")])
}

fn batch() -> Publish {
    let mut op = put(1, "batch", &[("add", "new"), ("change", "new")]);
    op.delete.push("remove".into());
    op
}

// Check the public view first, then the metadata invisible through that view.
// In particular a rolled-back job must not leave an event ready for dispatch.
fn assert_state(db: &Database, committed: bool) -> Test {
    let head = if committed { 2 } else { 1 };
    let current = db.snapshot("a", None)?;
    assert_eq!(current.version, head);
    assert_eq!(db.snapshot("a", Some(1))?.files, initial().put);
    assert_eq!(db.versions("a", None, 10)?.len() as u64, head);
    if committed {
        assert_eq!(current.files, batch().put);
        assert_eq!(db.file("a", None, "change")?, file("change", "new"));
        assert!(matches!(db.file("a", None, "remove"), Err(Error::NotFound)));
        assert_eq!(db.job("a", "batch")?.version, 2);
    } else {
        assert_eq!(current.files, initial().put);
        assert!(matches!(db.snapshot("a", Some(2)), Err(Error::NotFound)));
        assert!(matches!(db.job("a", "batch"), Err(Error::NotFound)));
    }
    let probe = db.pool.writer.lock().unwrap();
    for table in ["jobs", "versions", "audit", "outbox"] {
        let sql = format!("SELECT count(*) FROM {table}");
        assert_eq!(
            probe.query_row(&sql, [], |r| r.get::<_, u64>(0))?,
            head,
            "{table}"
        );
    }
    for (sql, expected) in [
        ("SELECT count(*) FROM entries WHERE version = 2", 3),
        ("SELECT count(*) FROM entries WHERE until = 2", 2),
        ("SELECT count(*) FROM pending", 0),
        ("SELECT count(*) FROM pragma_foreign_key_check", 0),
    ] {
        assert_eq!(
            probe.query_row(sql, [], |r| r.get::<_, i64>(0))?,
            if committed { expected } else { 0 },
            "{sql}"
        );
    }
    Ok(())
}

#[test]
fn failure_mid_insert_or_at_commit_preserves_prior_snapshot() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("a")?;
    db.publish("a", &initial())?;

    for (trigger, message) in [
        // FAIL leaves earlier rows of this statement in the transaction.
        // Only rolling back the transaction can remove those writes.
        (
            "CREATE TEMP TRIGGER fault BEFORE INSERT ON main.entries
          WHEN EXISTS (SELECT 1 FROM entries WHERE repo = NEW.repo AND version = NEW.version)
          BEGIN SELECT RAISE(FAIL, 'second row'); END;",
            "second row",
        ),
        // A deferred constraint lets every publication statement succeed
        // but forces the outer COMMIT to fail.
        (
            "CREATE TEMP TABLE absent(id INTEGER PRIMARY KEY);
          CREATE TEMP TABLE guard(id INTEGER REFERENCES absent(id) DEFERRABLE INITIALLY DEFERRED);
          CREATE TEMP TRIGGER fault AFTER INSERT ON main.outbox
          BEGIN INSERT INTO guard VALUES (NEW.version); END;",
            "FOREIGN KEY constraint failed",
        ),
    ] {
        db.pool.writer.lock().unwrap().execute_batch(trigger)?;
        let result = db.publish("a", &batch());
        assert!(
            matches!(&result, Err(Error::Internal(reason)) if reason.contains(message)),
            "expected {message}, got {result:?}"
        );
        db.pool
            .writer
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER temp.fault")?;
        assert_state(&db, false)?;
    }
    assert_eq!(db.publish("a", &batch())?.version, 2);
    assert_state(&db, true)
}

#[test]
fn restart_at_commit_boundary() -> Test {
    const PHASE: &str = "PKGPOD_SQLITE_TEST_EXIT_PHASE";
    const BEFORE: i32 = 81;
    const AFTER: i32 = 82;

    if let Ok(phase) = env::var(PHASE) {
        // Child only. Leave the writer and its transaction alive at process
        // exit. Neither hook returns control to the publishing call.
        let db = Database::open("state")?;
        {
            let mut writer = db.pool.writer.lock().unwrap();
            match phase.as_str() {
                "before" => writer.commit_hook(Some(|| -> bool { process::exit(BEFORE) }))?,
                "after" => writer.wal_hook(Some(
                    |_: &mut rusqlite::hooks::Wal, _| -> rusqlite::Result<()> {
                        process::exit(AFTER)
                    },
                ))?,
                _ => panic!("invalid phase"),
            }
        }
        db.publish("a", &batch())?;
        panic!("publication returned without reaching the {phase} hook");
    }

    for (phase, code) in [("before", BEFORE), ("after", AFTER)] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state");
        let db = Database::open(&path)?;
        db.create("a")?;
        db.publish("a", &initial())?;
        drop(db);

        let child = Command::new(env::current_exe()?)
            .current_dir(dir.path())
            .args([
                "--exact",
                "tests::atomicity::restart_at_commit_boundary",
                "--nocapture",
            ])
            .env(PHASE, phase)
            .output()?;
        assert_eq!(child.status.code(), Some(code), "{phase}: {child:?}");

        let db = Database::open(&path)?;
        assert_state(&db, code == AFTER)?;
        let retry = db.publish("a", &batch())?;
        assert_eq!(retry.version, 2);
        assert_eq!(db.job("a", "batch")?, retry);
        assert_state(&db, true)?;
    }
    Ok(())
}
