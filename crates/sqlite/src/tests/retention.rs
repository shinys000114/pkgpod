// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    Database, Test,
    distribution::{HOST, release},
    file, put,
};
use pkgpod_model::{Distributions, Entry, Error, Repository};

fn index(format: &str, prefix: &str, body: &str) -> Entry {
    let mut entry = file("", body);
    entry.path = match format {
        "deb" => format!(
            "{prefix}dists/stable/main/binary-amd64/by-hash/SHA256/{}",
            entry.sha256
        ),
        "rpm" => format!("{prefix}repodata/{}-primary.xml.gz", entry.sha256),
        _ => unreachable!(),
    };
    entry
}

fn missing(db: &Database, path: &str) {
    assert!(
        matches!(db.public_file(HOST, path), Err(Error::NotFound)),
        "{path}"
    );
}

#[test]
fn only_matching_immutable_indexes_survive_the_switch_until_expiry() -> Test {
    for format in ["deb", "rpm"] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state");
        let db = Database::open(&path)?;
        db.create("os")?;
        let mut first = release("os", "published", "one");
        first.config.format = format.into();
        first.config.repo_key = true;
        first.config.host_key = true;
        first.config.central_key = true;
        let valid = index(format, "published/", "signed bytes");
        let mismatched = file(&index(format, "published/", "mismatch").path, "other");
        let mutable = match format {
            "deb" => "published/dists/stable/InRelease",
            _ => "published/repodata/repomd.xml",
        };
        let old = [
            valid.clone(),
            mismatched,
            file(mutable, "old"),
            file("published/key.asc", "key"),
            file("_key.asc", "key"),
            file("keys/test/key.asc", "key"),
        ];
        db.publish_distribution(&first, &old, None)?;
        let mut next = release("os", "published", "two");
        next.config.format = format.into();
        db.publish_distribution(&next, &[], Some("one"))?;
        drop(db);

        let db = Database::open(&path)?;
        assert_eq!(db.public_file(HOST, &valid.path)?, valid);
        for hidden in &old[1..] {
            missing(&db, &hidden.path);
        }
        // The release's created_at is an old fixture time, independent of
        // the actual switch time. Expiry at the current second is exclusive.
        {
            let writer = db.pool.writer.lock().unwrap();
            let ttl: i64 = writer.query_row(
                "SELECT retain_until - unixepoch() FROM releases WHERE generation='one'",
                [],
                |r| r.get(0),
            )?;
            assert!((86300..=86400).contains(&ttl));
            writer.execute(
                "UPDATE releases SET retain_until=unixepoch() WHERE generation='one'",
                [],
            )?;
        }
        missing(&db, &valid.path);
    }
    Ok(())
}

#[test]
fn old_packages_must_be_raw_and_unambiguous_and_active_always_wins() -> Test {
    for (format, filename) in [
        ("deb", "pool/main/tool.deb"),
        ("deb", "pool/main/tool.dsc"),
        ("deb", "pool/main/tool.orig.tar.gz"),
        ("rpm", "Packages/tool.rpm"),
    ] {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("state"))?;
        db.create("os")?;
        let stable = filename.replace("tool", "unique");
        let public = format!("p/{filename}");
        let other = format!("p/{stable}");
        let metadata = format!("p/generated-{filename}");
        let mut generation = release("os", "p", "one");
        generation.config.format = format.into();
        generation.config.version = 1;
        db.publish(
            "os",
            &put(0, "first", &[(filename, "v1"), (&stable, "same")]),
        )?;
        let first = [
            file(&public, "v1"),
            file(&other, "same"),
            file(&metadata, "generated"),
        ];
        db.publish_distribution(&generation, &first, None)?;
        db.publish("os", &put(1, "second", &[(filename, "v2")]))?;
        generation.config.version = 2;
        generation.generation = "two".into();
        let second = [file(&public, "v2"), file(&other, "same")];
        db.publish_distribution(&generation, &second, Some("one"))?;
        assert_eq!(db.public_file(HOST, &public)?, second[0]);
        missing(&db, &metadata);
        let first_deadline: i64 = db.pool.writer.lock().unwrap().query_row(
            "UPDATE releases SET retain_until=unixepoch()+1000 WHERE generation='one'
             RETURNING retain_until",
            [],
            |row| row.get(0),
        )?;
        generation.config.version = 0;
        generation.generation = "empty".into();
        db.publish_distribution(&generation, &[], Some("two"))?;
        let unchanged: i64 = db.pool.writer.lock().unwrap().query_row(
            "SELECT retain_until FROM releases WHERE generation='one'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(first_deadline, unchanged);
        assert_eq!(db.public_file(HOST, &other)?, first[1]);
        missing(&db, &public);
        db.pool.writer.lock().unwrap().execute(
            "UPDATE releases SET retain_until=1 WHERE generation='one'",
            [],
        )?;
        assert_eq!(db.public_file(HOST, &public)?, second[0]);
    }
    Ok(())
}

#[test]
fn moving_a_mount_permanently_ends_earlier_grace_periods() -> Test {
    for change in ["prefix", "host", "format"] {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("state"))?;
        db.create("os")?;
        let old = index("deb", "", "old");
        let mut first = release("os", "", "one");
        first.config.repo_key = true;
        db.publish_distribution(&first, &[old.clone(), file("key.asc", "key")], None)?;
        let next = release("os", "", "two");
        db.publish_distribution(&next, &[], Some("one"))?;
        assert_eq!(db.public_file(HOST, &old.path)?, old);
        let mut moved = release("os", "", "moved");
        match change {
            "prefix" => moved.config.prefix = "other".into(),
            "host" => moved.config.host = "other.example.test".into(),
            _ => moved.config.format = "files".into(),
        }
        db.publish_distribution(&moved, &[], Some("two"))?;
        missing(&db, &old.path);
        db.publish_distribution(&release("os", "", "back"), &[], Some("moved"))?;
        missing(&db, &old.path);
    }
    Ok(())
}

#[test]
fn v6_migration_does_not_reopen_old_generations_or_retain_files_mounts() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = rusqlite::Connection::open(&path)?;
    for sql in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
        include_str!("../distribution.sql"),
        include_str!("../groups.sql"),
        include_str!("../sources.sql"),
    ] {
        old.execute_batch(sql)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 6)?;
    old.execute("INSERT INTO repositories(name) VALUES ('os')", [])?;
    let mut config = release("os", "", "legacy").config;
    config.repo_key = true;
    let config = serde_json::to_string(&config)?;
    let legacy = index("deb", "", "retired");
    for (id, active) in [(1, false), (2, true)] {
        old.execute("INSERT INTO releases(id,repo,generation,host,prefix,config,fingerprint,created_at,active)
                     VALUES (?1,1,?1,?2,'',?3,'legacy',1234,?4)",
                      rusqlite::params![id,HOST,config,active])?;
    }
    old.execute(
        "INSERT INTO release_files VALUES(1,?1,?2,?3,0)",
        rusqlite::params![legacy.path, legacy.sha256, legacy.size],
    )?;
    let signer = file("key.asc", "original certificate");
    let signed = file("dists/stable/InRelease", "signed metadata");
    for entry in [&signer, &signed] {
        old.execute(
            "INSERT INTO release_files VALUES(1,?1,?2,?3,0)",
            rusqlite::params![entry.path, entry.sha256, entry.size],
        )?;
    }
    drop(old);
    let db = Database::open(&path)?;
    missing(&db, &legacy.path);
    missing(&db, &signer.path);
    missing(&db, "");
    let (recorded, cert) = db.apt_proof("os", "1")?;
    assert_eq!(recorded, signed);
    assert_eq!(cert.sha256, signer.sha256);
    assert!(db.apt_history("os")?[0].available);
    let hidden = index("deb", "", "user file");
    let mut files = release("os", "", "files");
    files.config.format = "files".into();
    files.config.version = 1;
    db.publish("os", &put(0, "upload", &[(&hidden.path, "user file")]))?;
    db.publish_distribution(&files, std::slice::from_ref(&hidden), Some("2"))?;
    files.config.version = 0;
    files.generation = "empty".into();
    db.publish_distribution(&files, &[], Some("files"))?;
    missing(&db, &hidden.path);
    Ok(())
}
