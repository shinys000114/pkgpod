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
    snapshot_at(source, out, || Ok(()))
}

pub(super) fn snapshot_at(
    source: &Path,
    out: &Path,
    pinned: impl FnOnce() -> Checked<()>,
) -> Checked<()> {
    snapshot_steps(source, out, 256, pinned, || Ok(()))
}

fn snapshot_steps(
    source: &Path,
    out: &Path,
    pages: i32,
    pinned: impl FnOnce() -> Checked<()>,
    mut on_progress: impl FnMut() -> Checked<()>,
) -> Checked<()> {
    let mut source = reader(source)?;
    let tx = source.transaction()?;
    // Pin the read snapshot before the first step. Concurrent WAL writes can
    // continue without repeatedly restarting a long-running backup.
    schema(&tx)?;
    pinned()?;
    let file = new_file(out)?;
    let mut dest = Connection::open_with_flags(out, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    {
        let copier = Backup::new(&tx, &mut dest)?;
        let mut progress = Instant::now();
        loop {
            match copier.step(pages)? {
                StepResult::Done => break,
                StepResult::More => {
                    on_progress()?;
                    progress = Instant::now();
                }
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
    // Freeze retention in the private copy. Verifying the archive later must
    // enumerate exactly the same pending objects even after their deadline.
    dest.execute(
        "UPDATE submissions SET state='expired'
         WHERE state='pending' AND id NOT IN (SELECT id FROM live_submissions)",
        [],
    )?;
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
        13 => Some("7b676dbd6d6048ecb55ef67d227d59d48643de4a18073ddc792faeaf1da1e88d"),
        14 => Some("e3977a300ef7dac6648c35701c8639ad64858db9de7c6458e5a58e09e3585896"),
        15 => Some("2b71eeb00fd633cc9efed9477f232ea3d53a4d1d98b190aa63be3aa0da3fcdfb"),
        16 => Some("453307e0c75e89c4817ae653369065165d994750fc70b97ef52775728af79087"),
        17 => Some("bea4e83420cb6a0ff6804795cac396abb07f4efd1c57bb7871bd9466f9113613"),
        18 => Some("8fdbbae5ad6604895f6a59544f648f50393d111cf07f6a5a4ecc5f735734beaf"),
        19 => Some("68796b40b5615b032cd31d0783915c2237e756475ecab8810770a43624eacb6b"),
        20 => Some("6a08b34080bd75a508fb1eeb63e8b986eefec57de8fe48047e7c3d633619b181"),
        21 => Some("17f7c2151a6e65770510d89a8b00132011e853c126ead236dc236604f30878ff"),
        22 => Some("537d99d71f012e9203c1cc11bcce771d31bed8a1fa60000ffbef60abe71e86c9"),
        23 => Some("63636ce409801b48418d796dd72eaec6272fea801d5ab4cfe8136860acc06c51"),
        24 => Some("eb5c3b4e9dba2c1275c6e7305c70afccf007f4df6a9079b34896215913bd1d8e"),
        25 => Some("15df6f2e5956c6b98b03a6be0ef0086dd2caf2daa7483dca5017715724d85579"),
        26 => Some("489605512352182288a351e877a89a47388074ce42532fbca27b834aef559de0"),
        27 => Some("e4d59a97c81f08f2e4017b41f3840a41421346d2cc346ac0ad5a7ad0483bbac0"),
        28 => Some("b386abdd85969ded138563de4f8694f2e25babedcd5c9cfa0e5b590c364ea15e"),
        29 => Some("9be132203ac96fd8b1e2c06083d975464f613d9930fbeb0c9fb1b22f14cd3ed3"),
        30 => Some("3e34f072dbac2c4669bee763100241ef7a69a5534bbd597e00c3b1a595736e46"),
        31 => Some("f8eb65bb08b3042236332fd695f7e4f81aa2d9da3ecaed6672490313f7a8c746"),
        32 => Some("a1d9c294e89b30de75b976c21a53b76f5a84ba6597d8ce51c33070135412eae9"),
        33 => Some("a1d9c294e89b30de75b976c21a53b76f5a84ba6597d8ce51c33070135412eae9"),
        34 => Some("fe0a319d49d4003949354a24c4eada5aac6a75d7d8cd6d9207c6ca48c716120f"),
        36 => Some("d3ce7889b52bb57259176066791396a1ffafa075cff255d0e98b6584b8d61485"),
        37 => Some("fe8c0a5b497f48f50260ed824815f2adbfc9200a26972731bacd4aa0a180df17"),
        38 => Some("cf356c5fe1fefc1898a2b4597ca878b7d02f8a3b2553a0c0ba71ef9c5023e4d6"),
        35 => Some("68049e2656dc0ecaf307850d31361cce95880eabc3805b9e13b624fed0dd821b"),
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
    if expected >= 21 {
        crate::audit::verify(&db)?;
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

#[test]
fn commit_between_copy_steps_does_not_restart_or_change_snapshot() -> Checked<()> {
    use pkgpod_model::Repository;
    let root = tempfile::tempdir()?;
    let source = root.path().join("catalog.sqlite");
    let dest = root.path().join("snapshot.sqlite");
    let db = crate::Database::open(&source)?;
    db.create("initial")?;
    let writer = Connection::open(&source)?;
    // Fail immediately if the copy holds a conflicting lock. One page
    // per step guarantees the commit lands inside the copy on a tiny DB.
    writer.busy_timeout(Duration::ZERO)?;
    let mut committed = false;
    snapshot_steps(
        &source,
        &dest,
        1,
        || Ok(()),
        || {
            if !committed {
                let start = Instant::now();
                writer.execute("INSERT INTO repositories(name) VALUES('later')", [])?;
                eprintln!("WAL commit between backup steps: {:?}", start.elapsed());
                committed = true;
            }
            Ok(())
        },
    )?;
    assert!(committed);
    assert_eq!(db.repos()?.len(), 2);
    let copy = inspect(&dest, SCHEMA)?;
    assert_eq!(
        copy.query_row("SELECT group_concat(name) FROM repositories", [], |r| {
            r.get::<_, String>(0)
        })?,
        "initial"
    );
    Ok(())
}
