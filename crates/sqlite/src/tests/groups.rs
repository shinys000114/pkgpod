// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{
    Actor, Distribution, DistributionInput, Distributions, Entry, Error, Governance, Group,
    GroupInput, GroupMember, GroupPreview, Groups, Identity, Origin, Preference, Repository,
    Selection,
};

use super::{Database, Test, file, put, rollback};

const HOST: &str = "group.example.test";

fn source(repo: &str, version: u64, body: &str) -> Origin {
    Origin {
        repo: repo.into(),
        version,
        file: file("tool", body),
    }
}

fn seed(db: &Database) -> Test {
    for name in ["a", "b"] {
        db.create(name)?;
        db.publish(name, &put(0, "first", &[("tool", "same")]))?;
    }
    db.publish("b", &put(1, "second", &[("tool", "updated")]))?;
    Ok(())
}

fn candidate(base: u64, target: u64) -> (Group, Vec<Entry>) {
    let left = source("a", 1, "same");
    let right = source("b", target, if target == 1 { "same" } else { "updated" });
    let preferred = if target == 1 {
        Vec::new()
    } else {
        vec![Preference {
            package: "tool".into(),
            repo: "b".into(),
        }]
    };
    let config = DistributionInput {
        version: base,
        format: "files".into(),
        host: HOST.into(),
        prefix: "all".into(),
        host_key: false,
        repo_key: false,
        apt_policy: None,
        key_routes: None,
        central_key: false,
        key: String::new(),
        apt_selections: Vec::new(),
        additional_suites: Vec::new(),
        suite: String::new(),
        components: vec![],
        architectures: vec![],
    };
    let members = [&left, &right]
        .iter()
        .map(|origin| GroupMember {
            repo: origin.repo.clone(),
            version: origin.version,
        })
        .collect();
    let selection = Selection {
        package: "tool".into(),
        version: String::new(),
        architecture: String::new(),
        preferred: preferred.first().map(|p| p.repo.clone()),
        candidates: vec![left.clone(), right.clone()],
        path: "tool".into(),
        selected: Some(if target == 1 { left } else { right.clone() }),
    };
    let preview = GroupPreview {
        input: GroupInput {
            live_proxy: String::new(),
            write_target: String::new(),
            name: "all".into(),
            config: config.clone(),
            members,
            preferred,
        },
        choices: vec![selection],
        conflicts: 0,
    };
    let distribution = Distribution {
        repo: "all".into(),
        config: DistributionInput {
            version: base + 1,
            ..config
        },
        fingerprint: String::new(),
        created_at: 1234,
        generation: format!("generation-{base}"),
    };
    let files = vec![Entry {
        path: "all/tool".into(),
        ..right.file
    }];
    (
        Group {
            preview,
            distribution,
        },
        files,
    )
}

#[test]
fn replay_keeps_the_original_group_and_history_across_reopen() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    seed(&db)?;
    let (one, entries) = candidate(0, 1);
    db.publish_group(&one, &entries)?;
    let mut retry = one.clone();
    retry.preview.input.members.reverse();
    retry.distribution.generation = "simulated-new-signature".into();
    assert_eq!(db.publish_group(&retry, &entries)?, one);
    let (stale, updated) = candidate(0, 2);
    assert!(matches!(
        db.publish_group(&stale, &updated),
        Err(Error::Conflict(1))
    ));
    let (two, updated) = candidate(1, 2);
    db.publish_group(&two, &updated)?;
    drop(db);

    let db = Database::open(&path)?;
    assert_eq!(db.publish_group(&one, &entries)?, one);
    assert_eq!(db.group("all", Some(1))?, one);
    assert_eq!(db.group("all", None)?, two);
    assert_eq!(db.groups()?, [two]);
    assert_eq!(db.file("all", Some(1), "tool")?, file("tool", "same"));
    assert_eq!(db.file("all", None, "tool")?, file("tool", "updated"));
    assert_eq!(db.public_file(HOST, "all/tool")?, updated[0]);
    assert_eq!(db.versions("all", None, 10)?.len(), 2);
    let refs = db.pool.writer.lock().unwrap().query_row(
        "SELECT count(*) FROM group_members",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    assert_eq!(refs, 4);
    Ok(())
}

#[test]
fn conflicts_and_failed_provenance_leave_the_previous_release_intact() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    seed(&db)?;
    let (one, entries) = candidate(0, 1);
    let mut conflict = one.clone();
    conflict.preview.conflicts = 1;
    conflict.preview.choices[0].selected = None;
    assert!(matches!(
        db.publish_group(&conflict, &entries),
        Err(Error::Conflict(0))
    ));
    assert!(db.repos()?.iter().all(|repo| !repo.group));
    db.publish_group(&one, &entries)?;
    let (two, updated) = candidate(1, 2);
    assert!(db.publish_group(&two, &entries).is_err());
    db.pool.writer.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER fail_pin BEFORE INSERT ON main.group_members
         BEGIN SELECT RAISE(FAIL, 'pin failed'); END;",
    )?;
    assert!(matches!(
        db.publish_group(&two, &updated),
        Err(Error::Internal(_))
    ));
    assert_eq!(db.group("all", None)?, one);
    assert_eq!(db.distribution("all")?, Some(one.distribution));
    assert_eq!(db.snapshot("all", None)?.version, 1);
    assert_eq!(db.public_file(HOST, "all/tool")?, entries[0]);
    db.pool
        .writer
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.fail_pin")?;
    assert_eq!(db.publish_group(&two, &updated)?, two);
    Ok(())
}

#[test]
fn registry_group_rejects_renamed_source_and_keeps_generated_routes_public_only() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    seed(&db)?;
    let (mut one, mut entries) = candidate(0, 1);
    one.preview.input.config.format = "npm".into();
    one.distribution.config.format = "npm".into();
    let mut renamed = one.clone();
    renamed.preview.choices[0].path = "different".into();
    renamed.preview.choices[0].package = "different".into();
    let mut changed = entries.clone();
    changed[0].path = "all/different".into();
    assert!(matches!(
        db.publish_group(&renamed, &changed),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(db.group("all", None), Err(Error::NotFound)));

    let index = file("all/generated", "registry index");
    entries.push(index.clone());
    db.publish_group(&one, &entries)?;
    assert_eq!(db.public_file(HOST, "all/generated")?, index);
    assert_eq!(db.snapshot("all", None)?.files, vec![file("tool", "same")]);
    Ok(())
}

#[test]
fn group_names_are_reserved_and_not_ordinary_write_targets() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    seed(&db)?;
    let (one, entries) = candidate(0, 1);
    db.set_policy("a", true)?;
    assert!(matches!(
        db.publish_group(&one, &entries),
        Err(Error::Forbidden)
    ));
    db.set_policy("a", false)?;
    db.publish_group(&one, &entries)?;
    assert!(db.repos()?.iter().any(|r| r.name == "all" && r.group));
    let rights = db.access("all")?;
    assert!(rights.read && !rights.publish && !rights.release && !rights.manage);
    assert!(matches!(db.create("all"), Err(Error::Exists)));
    assert!(matches!(
        db.stage("all", &entries[0].sha256, entries[0].size),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        db.publish("all", &put(1, "third", &[("tool", "manual")])),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        db.rollback("all", &rollback(1, 0)),
        Err(Error::Forbidden)
    ));
    assert!(matches!(db.set_policy("all", true), Err(Error::Forbidden)));
    assert!(matches!(db.set_grants("all", &[]), Err(Error::Forbidden)));
    assert!(matches!(
        db.publish_distribution(&one.distribution, &entries, Some("generation-0")),
        Err(Error::Forbidden)
    ));
    let (mut nested, _) = candidate(1, 2);
    nested.preview.input.members[0].repo = "all".into();
    assert!(matches!(
        db.publish_group(&nested, &entries),
        Err(Error::Forbidden)
    ));
    db.initialize("owner", "test-hash")?;
    db.login("owner", "test-hash", "session", 3600)?;
    let owner = db.scoped(Actor::Session("session".into()));
    owner.create_user("reader", "test-hash", false)?;
    db.login("reader", "test-hash", "reader-session", 3600)?;
    let reader = db.scoped(Actor::Session("reader-session".into()));
    assert!(matches!(reader.groups(), Err(Error::Forbidden)));
    assert!(matches!(
        reader.group("all", Some(1)),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        reader.publish_group(&one, &entries),
        Err(Error::Forbidden)
    ));
    assert_eq!(reader.public_file(HOST, "all/tool")?, entries[0]);
    Ok(())
}

#[test]
fn v4_upgrade_preserves_regular_repositories_and_group_replacement_handles_removals() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let old = rusqlite::Connection::open(&path)?;
    for schema in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
        include_str!("../distribution.sql"),
    ] {
        old.execute_batch(schema)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 4)?;
    old.execute("INSERT INTO repositories(name) VALUES ('old')", [])?;
    drop(old);

    let db = Database::open(&path)?;
    assert!(!db.repos()?[0].group);
    db.publish("old", &put(0, "write", &[("test", "content")]))?;
    seed(&db)?;
    let (one, entries) = candidate(0, 1);
    db.publish_group(&one, &entries)?;
    for (name, head) in [("a", 1), ("b", 2)] {
        db.rollback(name, &rollback(head, 0))?;
    }
    let (mut two, _) = candidate(1, 1);
    two.preview.input.members[0].version = 2;
    two.preview.input.members[1].version = 3;
    two.preview.choices.clear();
    db.publish_group(&two, &[])?;
    assert_eq!(db.group("all", Some(1))?, one);
    assert_eq!(db.group("all", None)?, two);
    assert_eq!(db.file("all", Some(1), "tool")?, file("tool", "same"));
    assert!(db.snapshot("all", None)?.files.is_empty());
    assert!(matches!(
        db.public_file(HOST, "all/tool"),
        Err(Error::NotFound)
    ));
    assert!(db.history("all", "tool", None, 1)?[0].entry.is_none());
    Ok(())
}
