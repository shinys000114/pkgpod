// SPDX-License-Identifier: AGPL-3.0-only
use super::{APPLICATION, Checked, SCHEMA, new_file, regular};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{Duration, Instant},
};

fn reader(path: &Path) -> Checked<Connection> {
    if regular(path).map_err(|e| format!("cannot read catalog {}: {e}", path.display()))? == 0 {
        return Err("empty catalog file".into());
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    crate::configure(&conn)?;
    Ok(conn)
}

fn schema(db: &Connection) -> Checked<i32> {
    let app: i32 = db.pragma_query_one(None, "application_id")?;
    let schema: i32 = db.pragma_query_one(None, "user_version")?;
    if app != APPLICATION || !(1..=SCHEMA).contains(&schema) {
        return Err(
            format!("unrecognized application or unsupported catalog schema {schema}").into(),
        );
    }
    Ok(schema)
}

pub(super) fn snapshot(source: &Path, out: &Path) -> Checked<()> {
    let mut source = reader(source)?;
    let tx = source.transaction()?;
    // Pin the read snapshot before the first step. Concurrent WAL writes can
    // continue without repeatedly restarting a long-running backup.
    schema(&tx)?;
    let file = new_file(out)?;
    let mut dest = Connection::open_with_flags(out, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    {
        let copier = Backup::new(&tx, &mut dest)?;
        let mut progress = Instant::now();
        loop {
            match copier.step(256)? {
                StepResult::Done => break,
                StepResult::More => progress = Instant::now(),
                StepResult::Busy | StepResult::Locked
                    if progress.elapsed() < Duration::from_secs(5) =>
                {
                    std::thread::sleep(Duration::from_millis(25));
                }
                _ => return Err("SQLite backup stalled on a locked database".into()),
            }
        }
    }
    tx.commit()?;
    let journal: String =
        dest.pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err("could not create a standalone catalog".into());
    }
    crate::configure(&dest)?;
    // Upgrade only the private copy. Never let the normal open-or-create
    // path initialize an empty source or migrate the live server.
    schema(&dest)?;
    crate::migrate(&mut dest)?;
    // SQLite omits CHECK expressions when opening a database read-only.
    // Run integrity_check on the writable private copy to include them.
    integrity(&dest)?;
    dest.close().map_err(|(_, e)| e)?;
    file.sync_all()?;
    Ok(())
}

fn integrity(db: &Connection) -> Checked<()> {
    let result: String = db.pragma_query_one(None, "integrity_check")?;
    if result != "ok" {
        return Err(format!("catalog integrity check failed: {result}").into());
    }
    if db.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("catalog foreign key check failed".into());
    }
    Ok(())
}

// Format 1 was first emitted by schema 10. Freeze the sorted catalog
// layout for each supported version, so verification can inspect old
// backups read-only, without copying or upgrading large databases.
// The migration test prints the digest for each new schema.
pub(super) fn expected_layout(version: i32) -> Option<&'static str> {
    match version {
        10 => Some("a4f6f2b49fcdd24656f3fffe2b0590ad11925b6c787822b89f6900f0d8f23a6c"),
        11 => Some("56b3abc04237f2f3c48ea52ee21f66d9cf112dcd826771a42dc17369817ab5a1"),
        12 => Some("0c9f2e1ccf2e5d6a045bf6577a00637f9a4b9def15b4917fa7e5b03abbd0a34e"),
        _ => None,
    }
}

pub(super) fn inspect(path: &Path, expected: i32) -> Checked<Connection> {
    let db = reader(path)?;
    if schema(&db)? != expected {
        return Err("backup catalog schema does not match manifest".into());
    }
    let journal: String = db.pragma_query_one(None, "journal_mode")?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err("backup catalog is not standalone".into());
    }
    integrity(&db)?;
    // A partially initialized catalog might still have the right PRAGMA
    // values and no broken rows. Check its table layout against migrations.
    if expected_layout(expected) != Some(layout(&db)?.as_str()) {
        return Err("incomplete or unsupported catalog table layout".into());
    }
    Ok(db)
}

fn layout(db: &Connection) -> Checked<String> {
    let rows: Vec<(String, String, String)> = db
        .prepare(
            "SELECT t.name, c.name, c.type FROM sqlite_schema t, pragma_table_info(t.name) c
         WHERE t.type='table' AND t.name NOT LIKE 'sqlite_%' ORDER BY t.name,c.cid",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&rows)?)))
}

#[test]
fn backup_layout_matches_current_migrations() {
    let mut model = Connection::open_in_memory().unwrap();
    crate::migrate(&mut model).unwrap();
    let digest = layout(&model).unwrap();
    assert_eq!(expected_layout(SCHEMA), Some(digest.as_str()));
    for version in 10..=SCHEMA {
        assert!(expected_layout(version).is_some());
    }
}
