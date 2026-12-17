// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

#[test]
fn initialized_empty_catalog_is_backed_up_and_restored() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let _db = crate::Database::open(root.join(DB)).unwrap();
    let backup = root.join("backup");
    let out = root.join("out");
    let report = create(root, &backup, &[]).unwrap();
    assert_eq!(report.objects, 0);
    assert_eq!(check_live(root, &[]).unwrap(), report);
    assert_eq!(verify(&backup).unwrap(), report);
    assert_eq!(restore(&backup, &out).unwrap(), report);
    assert!(crate::Database::open(out.join(DB)).is_ok());
}

#[test]
fn never_initializes_missing_or_unrecognized_sources() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    let out = path.join("backup");
    assert!(check_live(path, &[]).is_err());
    assert!(create(path, &out, &[]).is_err());
    assert!(!path.join(DB).exists());
    let conn = rusqlite::Connection::open(path.join(DB)).unwrap();
    conn.execute_batch("CREATE TABLE unrelated(a TEXT);")
        .unwrap();
    assert!(create(path, &out, &[]).is_err());
    conn.pragma_update(None, "application_id", APPLICATION)
        .unwrap();
    for version in [0, SCHEMA, SCHEMA + 1] {
        conn.pragma_update(None, "user_version", version).unwrap();
        assert!(create(path, &out, &[]).is_err());
        assert!(!out.exists());
    }
}

#[test]
fn migration_is_private_and_failure_never_publishes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    let conn = rusqlite::Connection::open(path.join(DB)).unwrap();
    conn.execute_batch(include_str!("../schema.sql")).unwrap();
    conn.pragma_update(None, "application_id", APPLICATION)
        .unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    let good = path.join("good");
    let bad = path.join("bad");
    assert_eq!(create(path, &good, &[]).unwrap().schema, SCHEMA);
    assert_eq!(
        conn.pragma_query_one::<i32>(None, "user_version").unwrap(),
        1
    );
    conn.execute_batch("CREATE TABLE rollback_plans(placeholder TEXT)")
        .unwrap();
    assert!(create(path, &bad, &[]).is_err());
    assert!(!bad.exists());
    assert!(verify(&good).is_ok());
}

#[test]
fn rejects_foreign_key_and_integrity_errors() {
    for (sql, message) in [
        (
            "PRAGMA foreign_keys=OFF; INSERT INTO versions(repo,version,request_id) VALUES(99,1,'broken')",
            "foreign key",
        ),
        (
            "PRAGMA ignore_check_constraints=ON; INSERT INTO repositories(name,head) VALUES('a',-1)",
            "integrity",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        drop(crate::Database::open(path.join(DB)).unwrap());
        let db = rusqlite::Connection::open(path.join(DB)).unwrap();
        db.execute_batch(sql).unwrap();
        let out = path.join("backup");
        let error = create(path, &out, &[]).unwrap_err();
        assert!(error.contains(message), "{error}");
        assert!(!out.exists());
    }
}

#[test]
fn backup_snapshot_excludes_uncommitted_writer_and_preserves_wal() {
    use pkgpod_model::Repository;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    let db = crate::Database::open(path.join(DB)).unwrap();
    db.create("first").unwrap();
    let mut writer = rusqlite::Connection::open(path.join(DB)).unwrap();
    let tx = writer.transaction().unwrap();
    tx.execute("INSERT INTO repositories(name) VALUES('pending')", [])
        .unwrap();
    let backup = path.join("backup");
    create(path, &backup, &[]).unwrap();
    tx.commit().unwrap();
    let restored = path.join("restored");
    restore(&backup, &restored).unwrap();
    assert_eq!(db.repos().unwrap().len(), 2);
    let copy = crate::Database::open(restored.join(DB)).unwrap();
    assert_eq!(copy.repos().unwrap().len(), 1);
    assert_eq!(copy.repos().unwrap()[0].name, "first");
    assert!(create(path, &backup, &[]).is_err());
    assert!(restore(&backup, &restored).is_err());
}

#[test]
fn concurrent_destination_creation_is_not_overwritten() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("new");
    let conflict = publish(&target, |stage| {
        fs::create_dir(&target)?;
        fs::write(stage.join("data"), b"never published")?;
        Ok(Report {
            coverage: None,
            objects: 0,
            object_bytes: 0,
            database_bytes: 0,
            keys: 0,
            schema: SCHEMA,
        })
    });
    assert!(conflict.is_err());
    assert_eq!(fs::read_dir(target).unwrap().count(), 0);
}

#[test]
fn proxy_needs_a_materialized_body_and_names_the_missing_version() {
    use pkgpod_model::{Entry, Publish, Repository};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    let db = crate::Database::open(path.join(DB)).unwrap();
    db.create("upstream").unwrap();
    let sha = hex::encode(Sha256::digest(b"abc"));
    db.publish(
        "upstream",
        &Publish {
            base: 0,
            request_id: "sync".into(),
            put: vec![Entry {
                path: "package.zip".into(),
                size: 3,
                sha256: sha.clone(),
            }],
            delete: Vec::new(),
        },
    )
    .unwrap();
    let conn = rusqlite::Connection::open(path.join(DB)).unwrap();
    conn.execute_batch(
        "INSERT INTO sources(repo,declaration,mode,base_url,interval,checked_at,manifest,files,bytes)
        SELECT id,'{}','proxy','http://127.0.0.1/',0,0,zeroblob(32),1,3 FROM repositories"
    ).unwrap();
    let out = path.join("backup");
    let error = create(path, &out, &[]).unwrap_err();
    assert!(
        error.contains("proxy upstream version 1")
            && error.contains("package.zip")
            && error.contains("Fetch"),
        "{error}"
    );
    assert!(!out.exists());
    let shard = path.join("objects").join(&sha[..2]);
    fs::create_dir_all(&shard).unwrap();
    fs::write(shard.join(&sha), b"abc").unwrap();
    assert_eq!(create(path, &out, &[]).unwrap().objects, 1);
    assert_eq!(verify(&out).unwrap().object_bytes, 3);
}

#[test]
fn sealed_backups_require_a_supported_matching_catalog() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    drop(crate::Database::open(root.join(DB)).unwrap());
    let backup = root.join("backup");
    let out = root.join("out");
    create(root, &backup, &[]).unwrap();
    let mut manifest = read_manifest(&backup).unwrap();
    // Isolate version and layout checks from checksum validation. Even a
    // correctly sealed copy cannot stand in for an older schema.
    let reject = |manifest: &Manifest, reason: &str| {
        let bytes = serde_json::to_vec_pretty(manifest).unwrap();
        let digest = hex::encode(Sha256::digest(&bytes));
        fs::write(backup.join(MANIFEST), bytes).unwrap();
        fs::write(backup.join(COMPLETE), format!("{digest}\n")).unwrap();
        for result in [verify(&backup), restore(&backup, &out)] {
            let error = result.unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        assert!(!out.exists());
    };
    for version in (0..10).chain([SCHEMA + 1]) {
        manifest.report.schema = version;
        reject(&manifest, "unsupported backup");
    }
    manifest.report.schema = 10;
    reject(&manifest, "does not match manifest");
    let path = backup.join(DB);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.pragma_update(None, "user_version", 10).unwrap();
    drop(db);
    reject(&manifest, "catalog checksum mismatch");
    let original = fs::read(&path).unwrap();
    manifest.catalog_sha256 = hex::encode(Sha256::digest(&original));
    reject(&manifest, "catalog table layout");
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn reconciliation_holds_unconfirmed_work_and_preserves_receipts() -> Checked<()> {
    use crate::{Database, webhook::Queue};
    use pkgpod_model::{Branches, RefEdit, Repository};

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("source");
    fs::create_dir(&root)?;
    let db = Database::open(root.join(DB))?;
    let queue = Queue::subscribe(db.clone(), Some([7; 32]), true)?.unwrap();
    db.create("files")?;
    for name in ["sent", "waiting"] {
        db.edit_ref(
            "files",
            &RefEdit {
                name: name.into(),
                action: "branch".into(),
                expected: 0,
                version: 0,
            },
        )?;
    }
    let point = tmp.path().join("point");
    create(&root, &point, &[])?;
    let event = queue.claim()?.unwrap();
    queue.finish(&event, Some(204))?;
    let evidence = tmp.path().join("record.json");
    reconcile::evidence(&point, &root, &evidence)?;
    let preview = reconcile::preview(&point, &evidence)?;
    let review = preview["review"]["external"].as_array().unwrap();
    assert_eq!(review.len(), 2);
    assert!(
        review
            .iter()
            .any(|r| r["observed"] == "delivered" && r["backup"] == "unconfirmed")
    );
    assert!(review.iter().any(|r| r["observed"] == "unconfirmed"));
    let restored = tmp.path().join("restored");
    restore_checked(
        &point,
        &restored,
        Some((&evidence, preview["digest"].as_str().unwrap())),
    )?;
    let copy = Database::open(restored.join(DB))?;
    let after = Queue::subscribe(copy, Some([7; 32]), true)?.unwrap();
    assert!(after.claim()?.is_none());
    assert!(queue.claim()?.is_some());
    verify(&point)?;
    Ok(())
}
