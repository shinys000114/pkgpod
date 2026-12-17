// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Barrier;
use std::thread;

use pkgpod_model::{
    Actor, Distribution, DistributionInput, Distributions, Error, Identity, Repository,
};

use super::{Database, Test, file, put};

pub(super) const HOST: &str = "pkg.example.test:8443";

pub(super) fn release(repo: &str, prefix: &str, generation: &str) -> Distribution {
    Distribution {
        repo: repo.into(),
        config: DistributionInput {
            version: 0,
            format: "deb".into(),
            suite: "stable".into(),
            components: vec!["main".into()],
            architectures: vec!["amd64".into()],
            key: "test".into(),
            host: HOST.into(),
            prefix: prefix.into(),
            host_key: false,
            repo_key: false,
            central_key: false,
        },
        fingerprint: "fixture".into(),
        created_at: 1234,
        generation: generation.into(),
    }
}

#[test]
fn published_tree_stays_pinned_and_replacing_it_keeps_old_metadata() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    db.create("a")?;
    assert!(db.distribution("a")?.is_none());
    let mut first = release("a", "odroid", "first");
    first.config.version = 1;
    first.config.repo_key = true;
    let package = "pool/main/a.deb";
    let public = "odroid/pool/main/a.deb";
    let files = [file(public, "one"), file("odroid/key.asc", "key")];
    assert!(matches!(
        db.publish_distribution(&first, &files, None),
        Err(Error::NotFound)
    ));
    db.publish("a", &put(0, "create", &[(package, "one")]))?;
    db.publish_distribution(&first, &files, None)?;
    db.publish(
        "a",
        &put(1, "work", &[(package, "two"), ("other", "private")]),
    )?;
    assert_eq!(db.public_file(HOST, public)?, files[0]);
    for (host, key) in [
        (HOST, "odroid/other"),
        (HOST, package),
        ("pkg.example.test", public),
    ] {
        assert!(matches!(db.public_file(host, key), Err(Error::NotFound)));
    }
    let mut next = first.clone();
    next.generation = "next".into();
    assert_eq!(
        db.publish_distribution(&next, &files, Some("first"))?,
        first
    );
    next.config.version = 2;
    next.config.repo_key = false;
    let new_files = [file(public, "two")];
    assert!(matches!(
        db.publish_distribution(&next, &new_files, None),
        Err(Error::Conflict(1))
    ));
    db.publish_distribution(&next, &new_files, Some("first"))?;
    drop(db);

    let db = Database::open(&path)?;
    assert_eq!(db.distribution("a")?, Some(next.clone()));
    assert_eq!(db.distributions()?, [next]);
    assert_eq!(db.public_file(HOST, public)?, new_files[0]);
    assert!(matches!(
        db.public_file(HOST, "odroid/key.asc"),
        Err(Error::NotFound)
    ));
    let probe = db.pool.writer.lock().unwrap();
    let old: i64 = probe.query_row(
        "SELECT count(*) FROM releases r JOIN release_files f ON r.id = f.release
         WHERE r.active = 0 AND r.source_version = 1 AND r.generation = 'first'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(old, 2);
    Ok(())
}

#[test]
fn overlapping_mounts_share_only_intentional_identical_key_bodies() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    for name in ["root", "a", "b"] {
        db.create(name)?;
    }
    let root = release("root", "", "root");
    let mut a = release("a", "child", "first");
    a.config.host_key = true;
    a.config.central_key = true;
    let mut b = release("b", "sibling", "second");
    b.config.host_key = true;
    b.config.central_key = true;
    let keys = [file("_key.asc", "same"), file("keys/test/key.asc", "same")];
    let mut files = keys.to_vec();
    files.push(file("child/index", "shared"));
    assert!(db.publish_distribution(&a, &keys[..1], None).is_err());
    assert!(
        db.publish_distribution(
            &a,
            &[keys[0].clone(), file(&keys[1].path, "different")],
            None
        )
        .is_err()
    );
    db.publish_distribution(&a, &files, None)?;
    // A root mount may serve distinct paths, but cannot claim a child file
    // or treat a public key as an ordinary object, even at the same digest.
    for entry in &files {
        assert!(matches!(
            db.publish_distribution(&root, std::slice::from_ref(entry), None),
            Err(Error::Invalid(_))
        ));
    }
    let repeated = file("other", "same");
    assert!(
        db.publish_distribution(&root, &[repeated.clone(), repeated], None)
            .is_err()
    );
    db.publish_distribution(&root, &[file("index", "A")], None)?;
    assert!(
        db.publish_distribution(
            &b,
            &[
                file(&keys[0].path, "different"),
                file(&keys[1].path, "different")
            ],
            None
        )
        .is_err()
    );
    db.publish_distribution(&b, &keys, None)?;
    let moved = release("a", "sibling", "moved");
    assert!(db.publish_distribution(&moved, &[], Some("first")).is_err());
    assert_eq!(db.distribution("a")?, Some(a));
    assert_eq!(db.public_file(HOST, "child/index")?, files[2]);
    db.publish_distribution(&release("a", "new", "replace"), &[], Some("first"))?;
    assert!(matches!(
        db.public_file(HOST, "child/index"),
        Err(Error::NotFound)
    ));
    for key in &keys {
        assert_eq!(&db.public_file(HOST, &key.path)?, key);
    }
    db.publish_distribution(&release("b", "sibling", "remove"), &[], Some("second"))?;
    for key in &keys {
        assert!(matches!(
            db.public_file(HOST, &key.path),
            Err(Error::NotFound)
        ));
    }
    Ok(())
}

#[test]
fn compare_and_swap_selects_one_generation_across_connections() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    let other = Database::open(&path)?;
    db.create("a")?;
    db.publish_distribution(&release("a", "one", "start"), &[], None)?;
    let start = Barrier::new(2);
    let update = |db: &Database, name: &str| {
        start.wait();
        db.publish_distribution(
            &release("a", name, name),
            &[file(&format!("{name}/index"), name)],
            Some("start"),
        )
    };
    let (left, right) = thread::scope(|scope| {
        let left = scope.spawn(|| update(&db, "two"));
        let right = update(&other, "three");
        (left.join().unwrap(), right)
    });
    let (won, lost) = match (left, right) {
        (Ok(_), Err(Error::Conflict(0))) => ("two", "three"),
        (Err(Error::Conflict(0)), Ok(_)) => ("three", "two"),
        pair => panic!("unexpected result {pair:?}"),
    };
    assert_eq!(db.distribution("a")?.unwrap().generation, won);
    let key = format!("{won}/index");
    assert_eq!(db.public_file(HOST, &key)?, file(&key, won));
    assert!(matches!(
        db.public_file(HOST, &format!("{lost}/index")),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn v3_migration_and_admin_only_publication() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = rusqlite::Connection::open(&path)?;
    for schema in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
    ] {
        old.execute_batch(schema)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 3)?;
    old.execute("INSERT INTO repositories(name) VALUES ('a')", [])?;
    drop(old);

    let db = Database::open(&path)?;
    db.initialize("owner", "test-hash")?;
    db.login("owner", "test-hash", "owner-session", 3600)?;
    let owner = db.scoped(Actor::Session("owner-session".into()));
    owner.create_user("reader", "test-hash", false)?;
    db.login("reader", "test-hash", "reader-session", 3600)?;
    let reader = db.scoped(Actor::Session("reader-session".into()));
    let candidate = release("a", "", "first");
    let index = [file("index", "public")];
    assert!(matches!(reader.distribution("a"), Err(Error::Forbidden)));
    assert!(matches!(reader.distributions(), Err(Error::Forbidden)));
    assert!(matches!(
        reader.publish_distribution(&candidate, &index, None),
        Err(Error::Forbidden)
    ));
    owner.set_policy("a", true)?;
    assert!(matches!(
        owner.publish_distribution(&candidate, &index, None),
        Err(Error::Forbidden)
    ));
    owner.set_policy("a", false)?;
    owner.publish_distribution(&candidate, &index, None)?;
    assert_eq!(db.public_file(HOST, "index")?, index[0]);
    assert_eq!(reader.public_file(HOST, "index")?, index[0]);
    Ok(())
}
