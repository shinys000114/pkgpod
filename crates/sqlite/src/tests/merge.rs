// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, Test, file, put};
use pkgpod_model::{
    Actor, Error, ForkInput, Grant, Identity, MergeInput, Merges, PlanInput, Repository,
    Resolution, Sources,
};
use std::{sync::Barrier, thread};

fn fork(db: &Database, version: u64) -> Test {
    db.fork(
        "parent",
        &ForkInput {
            name: "branch".into(),
            version,
        },
    )?;
    Ok(())
}

fn merge(base: u64, version: u64, key: &str) -> MergeInput {
    MergeInput {
        branch: "branch".into(),
        base,
        version,
        request_id: key.into(),
        resolutions: vec![],
    }
}

fn choose(path: &str, side: &str) -> Resolution {
    Resolution {
        path: path.into(),
        side: side.into(),
    }
}

fn seed(db: &Database) -> Test {
    db.create("parent")?;
    db.publish("parent", &put(0, "seed", &[("path", "base")]))?;
    fork(db, 1)?;
    db.publish("branch", &put(1, "first", &[("path", "new")]))?;
    Ok(())
}

#[test]
fn three_way_merge_resolves_both_delete_directions_and_preserves_snapshots() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("parent")?;
    db.publish("parent", &put(0, "initial", &[("untouched", "same")]))?;
    db.publish(
        "parent",
        &put(
            1,
            "base",
            &[("a", "old"), ("b", "old"), ("c", "old"), ("d", "old")],
        ),
    )?;
    fork(&db, 2)?;
    let mut parent = put(
        2,
        "local",
        &[
            ("a", "left"),
            ("b", "left"),
            ("local", "ours"),
            ("same", "yes"),
        ],
    );
    parent.delete.push("c".into());
    db.publish("parent", &parent)?;
    let mut branch = put(
        1,
        "incoming",
        &[
            ("a", "right"),
            ("c", "right"),
            ("remote", "theirs"),
            ("same", "yes"),
        ],
    );
    branch.delete = vec!["b".into(), "d".into()];
    db.publish("branch", &branch)?;
    let mut input = merge(3, 2, "resolve");
    let preview = db.merge_preview("parent", &input)?;
    assert_eq!(preview.ancestor, 2);
    assert_eq!(preview.conflicts, 3);
    assert_eq!(
        preview
            .entries
            .iter()
            .map(|e| (e.path.as_str(), e.side.as_str()))
            .collect::<Vec<_>>(),
        [
            ("a", "conflict"),
            ("b", "conflict"),
            ("c", "conflict"),
            ("d", "incoming"),
            ("local", "current"),
            ("remote", "incoming"),
            ("same", "current")
        ]
    );
    let a = &preview.entries[0];
    assert_eq!(a.ancestor, Some(file("a", "old")));
    assert_eq!(a.current, Some(file("a", "left")));
    assert_eq!(a.incoming, Some(file("a", "right")));
    assert!(preview.entries[1].incoming.is_none());
    assert!(preview.entries[2].current.is_none());
    assert!(matches!(
        db.merge("parent", &input),
        Err(Error::Conflict(3))
    ));
    assert!(matches!(db.job("parent", "resolve"), Err(Error::NotFound)));
    assert_eq!(db.snapshot("parent", None)?.version, 3);
    for bad in [
        vec![choose("a", "current"), choose("a", "incoming")],
        vec![choose("local", "incoming")],
        vec![choose("unknown", "current")],
        vec![choose("a", "both")],
    ] {
        input.resolutions = bad;
        assert!(matches!(db.merge("parent", &input), Err(Error::Invalid(_))));
    }
    input.resolutions = vec![
        choose("a", "current"),
        choose("b", "incoming"),
        choose("c", "incoming"),
    ];
    assert_eq!(db.merge_preview("parent", &input)?.conflicts, 0);
    // The branch can move after preview, but the reviewed version remains pinned.
    db.publish("branch", &put(2, "after", &[("remote", "later")]))?;
    let receipt = db.merge("parent", &input)?;
    assert_eq!(receipt.version, 4);
    assert_eq!(db.file("parent", None, "a")?, file("a", "left"));
    assert!(matches!(db.file("parent", None, "b"), Err(Error::NotFound)));
    assert!(matches!(db.file("parent", None, "d"), Err(Error::NotFound)));
    assert_eq!(db.file("parent", None, "c")?, file("c", "right"));
    assert_eq!(db.file("parent", None, "remote")?, file("remote", "theirs"));
    assert_eq!(db.file("parent", Some(3), "b")?, file("b", "left"));
    assert_eq!(db.file("branch", None, "remote")?, file("remote", "later"));
    assert_eq!(db.history("parent", "same", None, 10)?.len(), 1);
    assert_eq!(db.merge("parent", &input)?, receipt);
    input.resolutions[0].side = "incoming".into();
    assert!(matches!(db.merge("parent", &input), Err(Error::Reused)));
    Ok(())
}

#[test]
fn merge_lineage_survives_restart_and_prevents_reapplying_old_fork_changes() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    seed(&db)?;
    let first = merge(1, 2, "one");
    let result = db.merge("parent", &first)?;
    db.publish("branch", &put(2, "next", &[("path", "newer")]))?;
    drop(db);
    let db = Database::open(&path)?;
    let next = merge(2, 3, "two");
    let preview = db.merge_preview("parent", &next)?;
    assert_eq!(preview.ancestor, 2);
    assert_eq!(preview.conflicts, 0);
    assert_eq!(preview.entries[0].ancestor, Some(file("path", "new")));
    assert_eq!(db.merge("parent", &next)?.version, 3);
    assert_eq!(db.merge("parent", &first)?, result);
    assert_eq!(db.merge("parent", &merge(3, 2, "old"))?.version, 3);
    assert_eq!(db.file("parent", None, "path")?, file("path", "newer"));
    let parents: (u64, u64) = db.pool.writer.lock().unwrap().query_row(
        "SELECT parent_version,branch_version FROM merge_parents WHERE version=3",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(parents, (2, 3));
    db.publish("branch", &put(3, "again", &[("path", "change")]))?;
    db.publish("parent", &put(3, "ours", &[("path", "keep")]))?;
    let mut prefer = merge(4, 4, "keep");
    prefer.resolutions.push(choose("path", "current"));
    assert_eq!(db.merge("parent", &prefer)?.version, 5);
    assert_eq!(db.merge("parent", &merge(5, 4, "already"))?.version, 5);
    assert_eq!(db.file("parent", None, "path")?, file("path", "keep"));
    Ok(())
}

#[test]
fn merge_rechecks_direct_team_and_protected_permissions() -> Test {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    seed(&db)?;
    db.initialize("admin", "test-hash")?;
    db.login("admin", "test-hash", "owner", 3600)?;
    let owner = db.scoped(Actor::Session("owner".into()));
    owner.create_user("editor", "hash", false)?;
    db.login("editor", "hash", "session", 3600)?;
    let editor = db.scoped(Actor::Session("session".into()));
    let access = |role: &str| Grant {
        subject: "user".into(),
        name: "editor".into(),
        role: role.into(),
    };
    owner.set_grants("parent", &[access("publisher")])?;
    owner.set_grants("branch", &[access("reader")])?;
    let input = merge(1, 2, "team");
    assert!(matches!(
        editor.merge_preview("parent", &input),
        Err(Error::Forbidden)
    ));
    owner.set_grants("parent", &[access("maintainer")])?;
    assert_eq!(editor.merge_preview("parent", &input)?.conflicts, 0);
    owner.create_team("readers")?;
    owner.set_grants(
        "branch",
        &[Grant {
            subject: "team".into(),
            name: "readers".into(),
            role: "reader".into(),
        }],
    )?;
    assert!(matches!(
        editor.merge("parent", &input),
        Err(Error::Forbidden)
    ));
    owner.set_members("readers", &["editor".into()])?;
    for name in ["parent", "branch"] {
        owner.set_policy(name, true)?;
        assert!(matches!(
            editor.merge("parent", &input),
            Err(Error::Forbidden)
        ));
        owner.set_policy(name, false)?;
    }
    assert_eq!(editor.merge("parent", &input)?.version, 2);
    assert!(matches!(owner.merge("parent", &input), Err(Error::Reused)));
    owner.set_members("readers", &[])?;
    assert!(matches!(
        editor.merge("parent", &input),
        Err(Error::Forbidden)
    ));
    Ok(())
}

#[test]
fn concurrent_parent_changes_use_compare_and_swap_and_respect_reserved_jobs() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let db = Database::open(&path)?;
    seed(&db)?;
    db.create("unrelated")?;
    assert!(matches!(
        db.merge("unrelated", &merge(0, 2, "x")),
        Err(Error::Invalid(_))
    ));
    db.save_plan(&PlanInput {
        repo: "parent".into(),
        base: 1,
        target: 0,
        request_id: "held".into(),
    })?;
    assert!(matches!(
        db.merge("parent", &merge(1, 2, "held")),
        Err(Error::Reused)
    ));
    let other = Database::open(&path)?;
    let gate = Barrier::new(2);
    let (a, b) = thread::scope(|s| {
        let writer = s.spawn(|| {
            gate.wait();
            other.publish("parent", &put(1, "changed", &[("new", "new")]))
        });
        gate.wait();
        (
            db.merge("parent", &merge(1, 2, "merge")),
            writer.join().unwrap(),
        )
    });
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Error::Conflict(2))) | (Err(Error::Conflict(2)), Ok(_))
    ));
    assert!(matches!(
        db.merge_preview("parent", &merge(1, 2, "stale")),
        Err(Error::Conflict(2))
    ));
    assert_eq!(db.snapshot("parent", None)?.version, 2);
    Ok(())
}

#[test]
fn v8_upgrade_and_failed_lineage_write_roll_back_together() -> Test {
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
        include_str!("../retention.sql"),
        include_str!("../releases.sql"),
    ] {
        old.execute_batch(sql)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 8)?;
    drop(old);
    let db = Database::open(&path)?;
    seed(&db)?;
    db.pool.writer.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER fail_merge BEFORE INSERT ON main.merge_parents
         BEGIN SELECT RAISE(FAIL, 'merge'); END;",
    )?;
    let input = merge(1, 2, "recover");
    assert!(matches!(
        db.merge("parent", &input),
        Err(Error::Internal(_))
    ));
    assert_eq!(db.file("parent", None, "path")?, file("path", "base"));
    assert!(matches!(db.job("parent", "recover"), Err(Error::NotFound)));
    drop(db);
    let db = Database::open(&path)?;
    assert_eq!(db.merge("parent", &input)?.version, 2);
    Ok(())
}
