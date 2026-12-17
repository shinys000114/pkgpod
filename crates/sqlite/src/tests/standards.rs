// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    Database, Test,
    distribution::{HOST, release},
    file, put, rollback,
};
use pkgpod_model::{
    Actor, Distributions, Error, ForkInput, Grant, Identity, MergeInput, Merges, PlanInput,
    PublishRules, Repository, SettingsInput, SourceInput, Sources, Standards, TemplateCreate,
    TemplateInput,
};
use std::{sync::Barrier, thread};

fn input(base: u64) -> SettingsInput {
    SettingsInput {
        base,
        archived: false,
        rules: PublishRules {
            max_file_bytes: 0,
            immutable: false,
            required_paths: vec![],
        },
    }
}
fn definition(base: u64) -> TemplateInput {
    TemplateInput {
        name: "builds".into(),
        base,
        description: "Release files".into(),
        rules: PublishRules {
            max_file_bytes: 4,
            immutable: true,
            required_paths: vec!["manifest".into()],
        },
    }
}
fn create(name: &str, version: u64) -> TemplateCreate {
    TemplateCreate {
        name: name.into(),
        template: "builds".into(),
        version,
    }
}

#[test]
fn template_creation_pins_settings_retirement_does_not_modify_consumers() -> Test {
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    let db = Database::open(&path)?;
    let first = db.define_template(&definition(0))?;
    assert_eq!((first.version, first.uses), (1, 0));
    assert!(matches!(
        db.define_template(&definition(0)),
        Err(Error::Conflict(1))
    ));
    let mut newer = definition(1);
    newer.rules = input(0).rules;
    db.define_template(&newer)?;
    let repo = db.create_from_template(&create("stable", 1))?;
    assert_eq!(repo.head, 0);
    assert!(db.grants("stable")?.is_empty());
    assert!(!db.access("stable")?.approval_required);
    assert!(matches!(
        db.create_from_template(&create("stable", 2)),
        Err(Error::Exists)
    ));
    let settings = db.settings("stable")?;
    assert_eq!(settings.revision, 1);
    assert_eq!(settings.template, "builds");
    assert_eq!(settings.template_version, 1);
    assert_eq!(settings.rules, first.rules);
    let retired = db.retire_template("builds", 1)?;
    assert_eq!(retired.uses, 1);
    assert!(retired.retired);
    assert!(matches!(
        db.create_from_template(&create("other", 1)),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        db.create_from_template(&create("other", 3)),
        Err(Error::NotFound)
    ));
    assert_eq!(db.settings("stable")?, settings);
    db.retire_template("builds", 2)?;
    db.define_template(&definition(2))?;
    let custom = db.set_settings("stable", &input(1))?;
    assert_eq!(custom.template_version, 1);
    assert_eq!(custom.revision, 2);
    drop(db);
    let db = Database::open(&path)?;
    assert_eq!(db.settings("stable")?, custom);
    let history = db.templates()?;
    assert_eq!(history.len(), 3);
    assert_eq!(history[2], retired);
    assert_eq!(history[0].version, 3);
    assert!(history[1].retired);
    Ok(())
}

#[test]
fn resulting_tree_is_checked_before_publication_and_rollback() -> Test {
    let root = tempfile::tempdir()?;
    let db = Database::open(root.path().join("state"))?;
    db.define_template(&definition(0))?;
    db.create_from_template(&create("stable", 1))?;
    for files in [vec![("x", "a")], vec![("manifest", "large")]] {
        assert!(matches!(
            db.publish("stable", &put(0, "first", &files)),
            Err(Error::Policy(_))
        ));
        assert!(matches!(db.job("stable", "first"), Err(Error::NotFound)));
    }
    db.publish("stable", &put(0, "first", &[("manifest", "okay")]))?;
    let unchanged = db.publish("stable", &put(1, "same", &[("manifest", "okay")]))?;
    assert_eq!(unchanged.version, 1);
    db.publish("stable", &put(1, "second", &[("x", "new")]))?;
    assert!(matches!(
        db.publish("stable", &put(2, "edit", &[("x", "edit")])),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        db.rollback("stable", &rollback(2, 1)),
        Err(Error::Policy(_))
    ));
    let mut delete = put(2, "delete", &[]);
    delete.delete.push("x".into());
    assert!(matches!(
        db.publish("stable", &delete),
        Err(Error::Policy(_))
    ));
    let mut rules = input(1);
    rules.rules.max_file_bytes = 1;
    rules.rules.required_paths = vec!["manifest".into()];
    db.set_settings("stable", &rules)?;
    // The older four-byte manifest remains readable without being changed.
    db.publish("stable", &delete)?;
    delete.base = 3;
    delete.request_id = "remove-required".into();
    delete.delete = vec!["manifest".into()];
    assert!(matches!(
        db.publish("stable", &delete),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        db.rollback("stable", &rollback(3, 0)),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        db.rollback("stable", &rollback(3, 2)),
        Err(Error::Policy(_))
    ));
    assert_eq!(
        db.file("stable", None, "manifest")?,
        file("manifest", "okay")
    );
    assert_eq!(db.snapshot("stable", None)?.version, 3);
    Ok(())
}

#[test]
fn archive_freezes_content_and_distribution_then_resumes_after_unarchive() -> Test {
    let root = tempfile::tempdir()?;
    let db = Database::open(root.path().join("state"))?;
    db.create("repo")?;
    let one = put(0, "one", &[("x", "A")]);
    let receipt = db.publish("repo", &one)?;
    let mut distribution = release("repo", "public", "a");
    distribution.config.version = 1;
    let files = [file("public/x", "A")];
    db.publish_distribution(&distribution, &files, None)?;
    db.fork(
        "repo",
        &ForkInput {
            name: "fork".into(),
            version: 1,
        },
    )?;
    db.publish("fork", &put(1, "edit", &[("x", "XX")]))?;
    let merge = MergeInput {
        branch: "fork".into(),
        version: 2,
        base: 1,
        request_id: "merge".into(),
        resolutions: vec![],
    };
    let plan = db.save_plan(&PlanInput {
        repo: "repo".into(),
        base: 1,
        target: 0,
        request_id: "plan".into(),
    })?;
    let mut settings = input(0);
    settings.archived = true;
    db.set_settings("repo", &settings)?;
    assert_eq!(db.public_file(HOST, "public/x")?, files[0]);
    assert_eq!(db.file("repo", None, "x")?, file("x", "A"));
    assert_eq!(db.publish("repo", &one)?, receipt);
    assert!(matches!(
        db.publish("repo", &put(1, "new", &[("y", "Y")])),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        db.apply_plan(&plan.plan_id),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        db.rollback("repo", &rollback(1, 0)),
        Err(Error::Policy(_))
    ));
    assert!(matches!(db.merge("repo", &merge), Err(Error::Policy(_))));
    let next = release("repo", "public", "b");
    assert!(matches!(
        db.publish_distribution(&next, &[], Some("a")),
        Err(Error::Policy(_))
    ));
    assert_eq!(db.distribution("repo")?, Some(distribution));
    settings.base = 1;
    settings.archived = false;
    settings.rules.immutable = true;
    db.set_settings("repo", &settings)?;
    assert!(matches!(db.merge("repo", &merge), Err(Error::Policy(_))));
    settings.base = 2;
    settings.rules.immutable = false;
    settings.rules.max_file_bytes = 1;
    db.set_settings("repo", &settings)?;
    assert!(matches!(db.merge("repo", &merge), Err(Error::Policy(_))));
    db.set_settings("repo", &input(3))?;
    assert_eq!(db.merge("repo", &merge)?.version, 2);
    db.publish_distribution(&next, &[], Some("a"))?;
    Ok(())
}

#[test]
fn repository_settings_require_manage_and_instance_templates_require_admin() -> Test {
    let root = tempfile::tempdir()?;
    let db = Database::open(root.path().join("state"))?;
    db.initialize("owner", "hash")?;
    db.login("owner", "hash", "owner-session", 600)?;
    let admin = db.scoped(Actor::Session("owner-session".into()));
    admin.create("repo")?;
    admin.create_user("member", "hash", false)?;
    db.login("member", "hash", "member-session", 600)?;
    let member = db.scoped(Actor::Session("member-session".into()));
    let grant = |role: &str| Grant {
        subject: "user".into(),
        name: "member".into(),
        role: role.into(),
    };
    assert!(matches!(member.settings("repo"), Err(Error::Forbidden)));
    admin.set_grants("repo", &[grant("reader")])?;
    assert_eq!(member.settings("repo")?.revision, 0);
    assert!(matches!(
        member.set_settings("repo", &input(0)),
        Err(Error::Forbidden)
    ));
    admin.set_grants("repo", &[grant("repository_admin")])?;
    admin.set_policy("repo", true)?;
    member.set_settings("repo", &input(0))?;
    assert!(member.access("repo")?.approval_required);
    assert!(matches!(
        member.define_template(&definition(0)),
        Err(Error::Forbidden)
    ));
    admin.define_template(&definition(0))?;
    assert!(matches!(member.templates(), Err(Error::Forbidden)));
    assert!(matches!(
        member.create_from_template(&create("repo2", 1)),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        member.retire_template("builds", 1),
        Err(Error::Forbidden)
    ));
    Ok(())
}

#[test]
fn invalid_rules_and_concurrent_revisions_are_rejected() -> Test {
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    let db = Database::open(&path)?;
    db.create("repo")?;
    for paths in [
        vec!["".into()],
        vec!["dup".into(), "dup".into()],
        (0..33).map(|n| n.to_string()).collect(),
    ] {
        let mut settings = input(0);
        settings.rules.required_paths = paths;
        assert!(matches!(
            db.set_settings("repo", &settings),
            Err(Error::Invalid(_))
        ));
    }
    let mut oversized = definition(0);
    oversized.rules.max_file_bytes = u64::MAX;
    assert!(matches!(
        db.define_template(&oversized),
        Err(Error::Invalid(_))
    ));
    let other = Database::open(&path)?;
    let gate = Barrier::new(2);
    let update = |db: &Database, archived| {
        let mut settings = input(0);
        settings.archived = archived;
        gate.wait();
        db.set_settings("repo", &settings)
    };
    let (a, b) = thread::scope(|s| {
        let a = s.spawn(|| update(&db, true));
        let b = update(&other, false);
        (a.join().unwrap(), b)
    });
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Error::Conflict(1))) | (Err(Error::Conflict(1)), Ok(_))
    ));
    assert_eq!(db.settings("repo")?.revision, 1);
    Ok(())
}

#[test]
fn read_only_sources_and_groups_do_not_accept_hosted_settings() -> Test {
    let root = tempfile::tempdir()?;
    let db = Database::open(root.path().join("state"))?;
    let mut dist = release("mirror", "mirror", "one");
    let origin = SourceInput {
        files_mode: String::new(),
        images: vec![],
        name: "mirror".into(),
        mode: "mirror".into(),
        url: "https://example.test/".into(),
        interval: 0,
        key_armor: String::new(),
        config: dist.config.clone(),
    };
    dist.config.version = 1;
    db.sync_source(&origin, &dist, &[], &[])?;
    db.pool.writer.lock().unwrap().execute(
        "INSERT INTO repositories(name,is_group) VALUES('grouped',1)",
        [],
    )?;
    for repo in ["mirror", "grouped"] {
        assert!(matches!(db.settings(repo), Err(Error::Forbidden)));
        assert!(matches!(
            db.set_settings(repo, &input(0)),
            Err(Error::Forbidden)
        ));
    }
    Ok(())
}

#[test]
fn v10_upgrade_and_template_creation_rollback_preserve_existing_repositories() -> Test {
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    let old = rusqlite::Connection::open(&path)?;
    for sql in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
        include_str!("../distribution.sql"),
        include_str!("../groups.sql"),
        include_str!("../sources.sql"),
        include_str!("../retention.sql"),
        include_str!("../releases.sql"),
        include_str!("../merge.sql"),
        include_str!("../webhook.sql"),
    ] {
        old.execute_batch(sql)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 10)?;
    old.execute("INSERT INTO repositories(name) VALUES('existing')", [])?;
    drop(old);
    let db = Database::open(&path)?;
    let defaults = db.settings("existing")?;
    assert_eq!(defaults.revision, 0);
    assert_eq!(defaults.template, "");
    assert_eq!(defaults.template_version, 0);
    assert_eq!(defaults.rules, input(0).rules);
    db.define_template(&definition(0))?;
    db.pool.writer.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER fail_settings BEFORE INSERT ON main.repository_settings
         BEGIN SELECT RAISE(FAIL, 'settings'); END;",
    )?;
    assert!(matches!(
        db.create_from_template(&create("fresh", 1)),
        Err(Error::Internal(_))
    ));
    assert!(matches!(db.settings("fresh"), Err(Error::NotFound)));
    assert_eq!(db.templates()?[0].uses, 0);
    drop(db);
    Database::open(&path)?.create_from_template(&create("fresh", 1))?;
    Ok(())
}
