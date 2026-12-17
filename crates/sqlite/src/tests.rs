// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Barrier;
use std::thread;

use pkgpod_model::{Entry, Error, Publish, Repository, Rollback};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::{Database, Head};

mod atomicity;
mod audit;
mod distribution;
mod expiry;
mod fold;
mod groups;
mod merge;
mod permissions;
mod plans;
mod recycle;
mod releases;
mod retention;
mod sources;
mod standards;

type Test = Result<(), Box<dyn std::error::Error>>;

fn file(path: &str, text: &str) -> Entry {
    Entry {
        path: path.into(),
        sha256: hex::encode(Sha256::digest(text.as_bytes())),
        size: text.len() as u64,
    }
}

fn put(base: u64, request_id: &str, entries: &[(&str, &str)]) -> Publish {
    Publish {
        base,
        request_id: request_id.into(),
        put: entries
            .iter()
            .map(|(path, text)| file(path, text))
            .collect(),
        delete: Vec::new(),
    }
}

fn rollback(base: u64, target: u64) -> Rollback {
    Rollback {
        base,
        target,
        request_id: format!("restore-{base}-{target}"),
    }
}

#[test]
fn search_preserves_order_unicode_history_and_digest_prefixes() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("a")?;
    db.publish(
        "a",
        &put(
            0,
            "original",
            &[("first/Äpfel", "a"), ("second/Äpfel", "b"), ("aaa", "c")],
        ),
    )?;
    let mut changed = put(1, "later", &[("new", "z")]);
    changed.delete.push("first/Äpfel".into());
    db.publish("a", &changed)?;
    let hash = file("aaa", "c").sha256;
    for version in [Some(0), Some(1), Some(2), None] {
        let snapshot = db.snapshot("a", version)?;
        use pkgpod_model::SearchMode::{Exact, Prefix};
        for (mode, term) in [
            (Exact, "first/Äpfel"),
            (Exact, "first/äpfel"),
            (Prefix, "second/Ä"),
            (Prefix, "first/"),
            (Prefix, "a%"),
            (Prefix, "b"),
            (Exact, &hash),
        ] {
            let result = db.search_snapshot("a", version, term, mode, 1)?;
            let expected: Vec<_> = snapshot
                .files
                .iter()
                .filter(|f| {
                    if mode == Exact {
                        f.path == term
                    } else {
                        f.path.starts_with(term)
                    }
                })
                .take(1)
                .cloned()
                .collect();
            assert_eq!(result.files, expected);
        }
        for term in ["äpfel", "second", "missing", &hash[..18]] {
            for limit in [0, 1, 50] {
                let matches = db.search_snapshot(
                    "a",
                    version,
                    term,
                    pkgpod_model::SearchMode::Contains,
                    limit,
                )?;
                let expected: Vec<_> = snapshot
                    .files
                    .iter()
                    .filter(|entry| {
                        entry.path.to_lowercase().contains(term) || entry.sha256.starts_with(term)
                    })
                    .take(limit)
                    .cloned()
                    .collect();
                assert_eq!(matches.version, snapshot.version);
                assert_eq!(matches.files, expected);
            }
        }
    }
    Ok(())
}

#[test]
fn snapshots_preserve_unchanged_entries_and_deletion_intervals() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("a")?;
    db.publish("a", &put(0, "first", &[("b", "B"), ("a", "A"), ("c", "")]))?;
    let mut op = put(1, "second", &[("a", "A2"), ("d", "D"), ("c", "")]);
    op.delete.push("b".into());
    db.publish("a", &op)?;
    let diff = db.diff("a", 1, 2)?;
    assert_eq!(
        diff.iter().map(|v| v.path.as_str()).collect::<Vec<_>>(),
        ["a", "b", "d"]
    );
    assert_eq!(diff[0].before, Some(file("a", "A")));
    assert_eq!(diff[0].after, Some(file("a", "A2")));
    assert!(diff[1].after.is_none());
    assert!(diff[2].before.is_none());

    let saved = db.rollback("a", &rollback(2, 1))?;
    assert_eq!(saved.version, 3);
    assert_eq!(saved.rollback_from, Some(1));
    assert_eq!(
        db.snapshot("a", None)?.files,
        db.snapshot("a", Some(1))?.files
    );
    assert_eq!(db.file("a", Some(2), "a")?, file("a", "A2"));
    assert!(matches!(db.file("a", Some(2), "b"), Err(Error::NotFound)));
    assert!(matches!(db.file("a", Some(1), "d"), Err(Error::NotFound)));
    assert!(db.diff("a", 1, 3)?.is_empty());
    assert_eq!(db.history("a", "c", None, 100)?.len(), 1);
    let deleted = db.history("a", "b", Some(3), 1)?;
    assert_eq!(deleted[0].version, 2);
    assert!(deleted[0].entry.is_none());
    assert_eq!(db.versions("a", None, 1)?, [saved]);
    let second = db.versions("a", Some(3), 1)?;
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].request_id, "second");
    assert!(db.versions("a", Some(0), 100)?.is_empty());

    assert_eq!(db.rollback("a", &rollback(3, 1))?.version, 4);
    assert_eq!(db.rollback("a", &rollback(4, 0))?.version, 5);
    assert!(db.snapshot("a", None)?.files.is_empty());
    assert!(db.snapshot("a", Some(0))?.files.is_empty());
    assert!(matches!(db.snapshot("a", Some(6)), Err(Error::NotFound)));
    Ok(())
}

#[test]
fn retry_after_restart_uses_recorded_result_and_is_scoped_to_repository() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    db.create("a")?;
    db.create("b")?;
    assert!(matches!(db.create("a"), Err(Error::Exists)));
    let original = put(0, "upload", &[("a", "A")]);
    let receipt = db.publish("a", &original)?;
    drop(db); // response was lost
    let db = Database::open(&path)?;
    let same = put(1, "same", &[("a", "A")]);
    let unchanged = db.publish("a", &same)?;
    assert_eq!(unchanged.version, 1);
    assert_eq!(db.publish("a", &same)?, unchanged);
    assert_eq!(db.job("a", "same")?, unchanged);
    db.publish("a", &put(1, "overwrite", &[("a", "next")]))?;
    assert_eq!(db.publish("a", &original)?, receipt);
    assert_eq!(db.versions("a", None, 100)?.len(), 2);
    let other = put(0, "upload", &[("a", "other")]);
    assert!(matches!(db.publish("a", &other), Err(Error::Reused)));
    assert_eq!(db.publish("b", &other)?.version, 1);
    assert_eq!(db.file("b", None, "a")?, file("a", "other"));
    assert_eq!(db.file("a", None, "a")?, file("a", "next"));
    Ok(())
}

#[test]
fn partial_request_and_failed_audit_or_outbox_leave_no_publication() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    db.create("a")?;
    let op = put(0, "batch", &[("a", "A"), ("b", "B")]);
    let mut invalid = op.clone();
    invalid.delete.push("missing".into());
    assert!(matches!(db.publish("a", &invalid), Err(Error::NotFound)));
    invalid.delete = vec!["a".into()];
    assert!(matches!(db.publish("a", &invalid), Err(Error::Invalid(_))));
    let probe = Connection::open(path)?;
    for table in ["audit", "outbox"] {
        probe.execute_batch(&format!(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(ABORT, 'forced failure'); END;"
        ))?;
        assert!(matches!(db.publish("a", &op), Err(Error::Internal(_))));
        probe.execute_batch("DROP TRIGGER fail_insert")?;
        assert_eq!(db.snapshot("a", None)?.version, 0);
        assert!(db.versions("a", None, 10)?.is_empty());
        assert!(matches!(db.job("a", "batch"), Err(Error::NotFound)));
    }
    assert_eq!(db.publish("a", &op)?.version, 1);
    assert_eq!(db.snapshot("a", None)?.files, op.put);
    for sql in ["SELECT count(*) FROM outbox", "SELECT count(*) FROM audit"] {
        assert_eq!(probe.query_row(sql, [], |r| r.get::<_, i64>(0))?, 1);
    }
    Ok(())
}

#[test]
fn concurrent_connections_publish_once_and_old_reader_keeps_its_snapshot() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let left = Database::open(&path)?;
    let right = Database::open(&path)?;
    left.create("a")?;
    let start = Barrier::new(2);
    let (a, b) = thread::scope(|scope| {
        let a = scope.spawn(|| {
            start.wait();
            left.publish("a", &put(0, "left", &[("a", "L")]))
        });
        start.wait();
        let b = right.publish("a", &put(0, "right", &[("a", "R")]));
        (a.join().unwrap(), b)
    });
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Error::Conflict(1))) | (Err(Error::Conflict(1)), Ok(_))
    ));
    left.read(|reader| {
        assert_eq!(Head::lookup(reader, "a")?.number, 1);
        right.publish("a", &put(1, "third", &[("a", "new")]))?;
        assert_eq!(Head::lookup(reader, "a")?.number, 1);
        Ok(())
    })?;
    assert_eq!(left.file("a", None, "a")?, file("a", "new"));
    Ok(())
}

#[test]
fn sqlite_configuration_and_schema_identity() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    {
        let writer = db.pool.writer.lock().unwrap();
        let mode: String = writer.pragma_query_one(None, "journal_mode")?;
        let synchronous: i32 = writer.pragma_query_one(None, "synchronous")?;
        assert_eq!(mode, "wal");
        assert_eq!(synchronous, 2);
        writer.pragma_update(None, "user_version", 999)?;
    }
    drop(db);
    assert!(Database::open(path).is_err());
    let unrelated = dir.path().join("other");
    Connection::open(&unrelated)?.execute_batch("CREATE TABLE inventory(id INTEGER)")?;
    assert!(Database::open(unrelated).is_err());
    Ok(())
}

#[test]
fn diff_uses_endpoint_contents_in_either_direction() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("a")?;
    db.publish("a", &put(0, "create", &[("x", "first")]))?;
    db.publish(
        "a",
        &put(1, "replace", &[("x", "next"), ("y", "short-lived")]),
    )?;
    let mut remove = put(2, "remove", &[("z", "last")]);
    remove.delete.extend(["x".into(), "y".into()]);
    db.publish("a", &remove)?;
    let diff = db.diff("a", 3, 1)?;
    assert_eq!(diff.len(), 2);
    assert_eq!(diff[0].before, None);
    assert_eq!(diff[0].after, Some(file("x", "first")));
    assert_eq!(diff[1].before, Some(file("z", "last")));
    assert_eq!(diff[1].after, None);
    assert!(db.diff("a", 2, 2)?.is_empty());
    let reverse = db.diff("a", 1, 3)?;
    assert_eq!(reverse.len(), diff.len());
    for (a, b) in diff.iter().zip(reverse) {
        assert_eq!(a.before, b.after);
        assert_eq!(a.after, b.before);
    }
    Ok(())
}

#[test]
fn branch_interleaving_reuses_objects_and_keeps_first_parent_history() -> Test {
    use pkgpod_model::{BranchMerge, BranchPublish, Branches, RefEdit};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("catalog");
    let db = Database::open(&path)?;
    db.create("a")?;
    db.publish("a", &put(0, "first", &[("x", "x"), ("y", "y")]))?;
    let edit = |action: &str, expected, version| RefEdit {
        name: "work".into(),
        action: action.into(),
        expected,
        version,
    };
    db.edit_ref("a", &edit("branch", 0, 1))?;
    let mut change = put(1, "work", &[("x", "w")]);
    change.delete.push("y".into());
    let publish = BranchPublish {
        branch: "work".into(),
        change,
    };
    assert_eq!(db.branch_publish("a", &publish)?.version, 2);
    assert_eq!(db.snapshot("a", None)?.version, 1);
    assert_eq!(db.publish("a", &put(1, "main", &[("z", "z")]))?.version, 3);
    assert_eq!(db.snapshot("a", None)?.files.len(), 3);
    assert_eq!(db.history("a", "x", None, 10)?.len(), 1);
    assert_eq!(db.history("a", "y", None, 10)?.len(), 1);
    let merge = BranchMerge {
        branch: "main".into(),
        base: 3,
        version: 2,
        request_id: "combine".into(),
        resolutions: vec![],
    };
    assert_eq!(db.branch_preview("a", &merge)?.ancestor, 1);
    let result = db.branch_merge("a", &merge)?;
    assert_eq!(result.version, 4);
    assert_eq!(
        db.snapshot("a", None)?.files,
        vec![file("x", "w"), file("z", "z")]
    );
    assert_eq!(
        db.history("a", "x", None, 10)?
            .iter()
            .map(|r| r.version)
            .collect::<Vec<_>>(),
        vec![4, 1]
    );
    assert_eq!(
        db.branch_merge(
            "a",
            &BranchMerge {
                base: 4,
                request_id: "again".into(),
                ..merge.clone()
            }
        )?
        .version,
        4
    );
    db.edit_ref("a", &edit("default", 4, 2))?;
    drop(db);
    let db = Database::open(path)?;
    assert_eq!(db.snapshot("a", None)?.files, vec![file("x", "w")]);
    assert_eq!(db.branch_merge("a", &merge)?, result);
    assert_eq!(db.publish("a", &put(2, "work2", &[("x", "t")]))?.version, 5);
    assert_eq!(
        db.history("a", "x", None, 10)?
            .iter()
            .map(|r| r.version)
            .collect::<Vec<_>>(),
        vec![5, 2, 1]
    );
    assert_eq!(db.snapshot("a", Some(3))?.files.len(), 3);
    assert_eq!(db.rollback("a", &rollback(5, 1))?.version, 6);
    assert_eq!(
        db.snapshot("a", Some(1))?.files,
        db.snapshot("a", None)?.files
    );
    Ok(())
}

#[test]
fn a_busy_reader_does_not_block_an_idle_slot() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let busy = db.pool.readers[0].lock().unwrap();
    db.pool.next.store(0, std::sync::atomic::Ordering::Relaxed);
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = db.clone();
    let task = thread::spawn(move || {
        let _ = sender.send(reader.repos().is_ok());
    });
    let ready = receiver.recv_timeout(std::time::Duration::from_secs(3));
    drop(busy);
    task.join().unwrap();
    assert_eq!(ready, Ok(true));
    Ok(())
}
