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
            apt_selections: Vec::new(),
            additional_suites: Vec::new(),
            suite: "stable".into(),
            components: vec!["main".into()],
            architectures: vec!["amd64".into()],
            key: "test".into(),
            host: HOST.into(),
            prefix: prefix.into(),
            host_key: false,
            repo_key: false,
            apt_policy: None,
            key_routes: None,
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
    assert!(matches!(reader.profiles(), Err(Error::Forbidden)));
    assert!(matches!(
        reader.save_profile(&pkgpod_model::ProfileInput {
            name: "a".into(),
            format: "deb".into(),
            browse: true,
            expected_revision: Some(0)
        }),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        reader.published_page(&pkgpod_model::PublishedQuery {
            name: "a".into(),
            directory: String::new(),
            after: String::new(),
            generation: None
        }),
        Err(Error::Forbidden)
    ));
    assert!(matches!(reader.distribution("a"), Err(Error::Forbidden)));
    assert!(matches!(reader.distributions(), Err(Error::Forbidden)));
    assert!(matches!(reader.apt_history("a"), Err(Error::Forbidden)));
    assert!(matches!(
        reader.apt_proof("a", "first"),
        Err(Error::Forbidden)
    ));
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
    use pkgpod_model::{Addresses, Grant};
    assert!(reader.readable_profiles()?.is_empty());
    assert!(matches!(reader.recommended("a"), Err(Error::Forbidden)));
    owner.create("hidden")?;
    owner.create_team("qa")?;
    owner.set_members("qa", &["reader".into()])?;
    owner.set_grants(
        "a",
        &[Grant {
            subject: "team".into(),
            name: "qa".into(),
            role: "reader".into(),
        }],
    )?;
    let visible = reader.readable_profiles()?;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].name, "a");
    assert_eq!(reader.recommended("a")?.config.suite, "stable");
    assert!(matches!(reader.distribution("a"), Err(Error::Forbidden)));
    owner.set_members("qa", &[])?;
    assert!(reader.readable_profiles()?.is_empty());
    assert!(matches!(reader.recommended("a"), Err(Error::Forbidden)));
    Ok(())
}

#[test]
fn apt_policy_migration_pins_only_unambiguous_fork_origins() -> Test {
    use pkgpod_model::{ForkInput, Sources};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    db.create("origin")?;
    let mut first = release("origin", "archive", "first");
    first.config.version = 1;
    let original = file("archive/dists/stable/InRelease", "manual");
    db.publish("origin", &put(0, "one", &[("pool/main/a.deb", "one")]))?;
    db.publish_distribution(&first, std::slice::from_ref(&original), None)?;
    db.fork(
        "origin",
        &ForkInput {
            name: "copy".into(),
            version: 1,
        },
    )?;
    assert_eq!(db.apt_origin("copy")?, Some(original.clone()));
    drop(db);
    // The v16 fork record included only the parent repository and version.
    let replay_origin_migration = || -> Test {
        let prior = rusqlite::Connection::open(&path)?;
        // Replay only this migration. Later schemas add unrelated columns.
        prior.execute_batch("ALTER TABLE fork_origins DROP COLUMN apt_release")?;
        prior.execute_batch(include_str!("../apt_origin.sql"))?;
        Ok(())
    };
    replay_origin_migration()?;
    let db = Database::open(&path)?;
    assert_eq!(db.apt_origin("copy")?, Some(original.clone()));
    let mut second = first.clone();
    second.generation = "second".into();
    second.config.apt_policy = Some("upgrades".into());
    let replacement = file("archive/dists/stable/InRelease", "upgrades");
    db.publish_distribution(&second, &[replacement], Some("first"))?;
    assert_eq!(db.apt_origin("copy")?, Some(original));
    drop(db);
    replay_origin_migration()?;
    let db = Database::open(&path)?;
    assert_eq!(db.apt_origin("copy")?, None);
    Ok(())
}

#[test]
fn download_page_requires_a_matching_active_public_file() -> Test {
    use pkgpod_model::{
        CenterItem, CenterPage, Centers, PROJECT_CATALOG, ProjectCatalog, Projects,
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("catalog");
    let db = Database::open(&path)?;
    let catalog: ProjectCatalog = serde_json::from_str(PROJECT_CATALOG)?;
    let spec = catalog.examples.iter().find(|p| p.id == "release").unwrap();
    db.project_apply(&db.project_preview(spec)?)?;
    let repo = "pkgpod-deb";
    let package = "pool/main/app.deb";
    let public = format!("apt/{package}");
    db.publish(repo, &put(0, "build", &[(package, "one")]))?;
    let mut page = CenterPage {
        id: "product".into(),
        project: "release".into(),
        revision: 0,
        title: "Product".into(),
        visibility: "public".into(),
        host: HOST.into(),
        mount: "downloads".into(),
        items: vec![CenterItem {
            label: "First".into(),
            stage: "stable".into(),
            platform: "Linux".into(),
            architecture: "amd64".into(),
            notes: String::new(),
            repo: repo.into(),
            version: 1,
            generation: "first".into(),
            path: public.clone(),
            bundle: String::new(),
            channel: String::new(),
        }],
    };
    assert!(db.center_save(&page).is_err());
    let mut first = release(repo, "apt", "first");
    first.config.version = 1;
    let entry = file(&public, "one");
    db.publish_distribution(&first, std::slice::from_ref(&entry), None)?;
    page.items[0].path = package.into();
    assert!(db.center_save(&page).is_err());
    page.items[0].path = public.clone();
    let saved = db.center_save(&page)?;
    assert!(matches!(db.center_save(&page), Err(Error::Conflict(1))));
    assert!(db.public_center("other.example", "downloads")?.is_none());
    drop(db);
    let db = Database::open(&path)?;
    let listing = db.public_center(HOST, "downloads")?.unwrap();
    assert_eq!(listing.items[0].file, Some(entry));
    db.publish(repo, &put(1, "update", &[(package, "two")]))?;
    first.generation = "second".into();
    first.config.version = 2;
    db.publish_distribution(&first, &[file(&public, "two")], Some("first"))?;
    assert!(
        db.public_center(HOST, "downloads")?
            .unwrap()
            .items
            .is_empty()
    );
    db.center_save(&CenterPage {
        visibility: "closed".into(),
        ..saved
    })?;
    assert!(db.public_center(HOST, "downloads")?.is_none());
    assert_eq!(db.public_file(HOST, &public)?, file(&public, "two"));
    Ok(())
}

#[test]
fn apt_history_selects_the_suite_within_each_generation() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("archive")?;
    let mut first = release("archive", "debian", "one");
    first.config.additional_suites.push("testing".into());
    let cert = file("", "first signer");
    let stable = file("debian/dists/stable/InRelease", "original stable");
    let testing = file("debian/dists/testing/InRelease", "original testing");
    db.publish_distribution(
        &first,
        &[stable.clone(), testing.clone(), cert.clone()],
        None,
    )?;
    let mut next = release("archive", "debian", "two");
    next.config.suite = "testing".into();
    let replacement = file("debian/dists/testing/InRelease", "new testing");
    db.publish_distribution(
        &next,
        &[replacement.clone(), file("", "later signer")],
        Some("one"),
    )?;

    let defaults = db.apt_history("archive")?;
    assert_eq!(defaults.len(), 2);
    assert_eq!(defaults[0].sha256, replacement.sha256);
    assert_eq!(defaults[1].sha256, stable.sha256);
    let selected = db.apt_history_for("archive", Some("testing"))?;
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0], defaults[0]);
    assert_eq!(selected[1].generation, defaults[1].generation);
    assert_eq!(selected[1].sha256, testing.sha256);
    assert!(!selected[1].active && selected[1].available);
    assert_eq!(db.apt_proof("archive", "one")?, (stable, cert.clone()));
    assert_eq!(
        db.apt_proof_for("archive", "one", Some("testing"))?,
        (testing, cert)
    );
    assert_eq!(
        db.apt_history_for("archive", Some("stable"))?,
        vec![defaults[1].clone()]
    );
    assert!(matches!(
        db.apt_proof_for("archive", "two", Some("stable")),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn directory_indexes_follow_one_active_mount_and_skip_subtrees() -> Test {
    use pkgpod_model::{ProfileInput, PublishedQuery};
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    let mut input = ProfileInput {
        name: "archive".into(),
        format: "deb".into(),
        browse: false,
        expected_revision: None,
    };
    let created = db.save_profile(&input)?;
    let mut files: Vec<_> = (0..120)
        .map(|n| file(&format!("linux/pool/pkg-{n:03}.deb"), "package"))
        .collect();
    files.extend([
        file("linux/dists/current/InRelease", "index"),
        file("linux/pool0", "sibling"),
    ]);
    db.publish_distribution(&release("archive", "linux", "one"), &files, None)?;
    assert!(matches!(
        db.public_directory(HOST, "linux", ""),
        Err(Error::NotFound)
    ));
    let q = PublishedQuery {
        name: "archive".into(),
        directory: "pool".into(),
        after: String::new(),
        generation: Some("one".into()),
    };
    let page = db.published_page(&q)?;
    assert_eq!(page.items.len(), 100);
    assert!(page.more);
    input.browse = true;
    input.expected_revision = Some(created.revision);
    db.save_profile(&input)?;
    assert!(matches!(db.save_profile(&input), Err(Error::Conflict(2))));
    for path in ["linux/", "linux"] {
        let top = db.public_directory(HOST, path, "")?;
        assert_eq!(
            top.items
                .iter()
                .map(|i| i.path.as_str())
                .collect::<Vec<_>>(),
            ["dists/", "pool/", "pool0"]
        );
    }
    let last = db.public_directory(HOST, "linux/pool/", &page.items[99].path)?;
    assert_eq!(last.items.len(), 20);
    assert!(!last.more);
    assert_eq!(last.items[0].path, "pkg-100.deb");
    for path in [
        "",
        "lin",
        "linux-other",
        "linux//pool",
        "linux/../pool",
        "linux/pool0",
    ] {
        assert!(matches!(
            db.public_directory(HOST, path, ""),
            Err(Error::NotFound)
        ));
    }
    assert!(matches!(
        db.public_directory("another.test", "linux", ""),
        Err(Error::NotFound)
    ));
    db.publish_distribution(
        &release("archive", "", "two"),
        &[file("root/a", "a")],
        Some("one"),
    )?;
    assert!(db.published_page(&q).is_err());
    assert_eq!(db.public_directory(HOST, "", "")?.items[0].path, "root/");
    assert!(db.public_directory(HOST, "linux", "").is_err());
    Ok(())
}
