// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, Test, file, put, rollback};
use pkgpod_model::{
    Actor, Error, FoldInput, Folds, Grant, Identity, PlanInput, Publish, PublishRules, Repository,
    SettingsInput, Standards,
};

fn input(base: u64, id: &str, directory: &str) -> FoldInput {
    FoldInput {
        base,
        request_id: id.into(),
        directory: directory.into(),
    }
}

fn fixture() -> Result<(tempfile::TempDir, Database), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("state"))?;
    db.create("docs")?;
    Ok((dir, db))
}

#[test]
fn folding_tracks_every_source_in_date_order_across_restarts_and_reuploads() -> Test {
    let (dir, db) = fixture()?;
    let files = [
        ("m/a-20241201.img.xz", "latest"),
        ("m/a_20240229.img.xz", "first"),
        ("m/20240229-a.img.xz", "first"),
        ("m/sub/20250302-report.pdf", "report"),
        ("more/test-20241101.txt", "out"),
    ];
    db.publish("docs", &put(0, "upload", &files))?;
    let original = db.snapshot("docs", None)?;
    let op = input(1, "fold", "/m/");
    let preview = db.fold_preview("docs", &op)?;
    assert_eq!(preview.moves.len(), 4);
    assert!(preview.skipped.is_empty());
    assert_eq!(db.snapshot("docs", None)?, original);
    assert!(matches!(db.job("docs", "fold"), Err(Error::NotFound)));
    let receipt = db.fold_dates("docs", &op)?;
    assert_eq!(receipt.version, 5);
    assert_eq!(db.snapshot("docs", Some(1))?, original);
    for (idx, source) in [2, 1, 0, 3].into_iter().enumerate() {
        let target = if source == 3 {
            "m/sub/report.pdf"
        } else {
            "m/a.img.xz"
        };
        let (path, data) = files[source];
        let version = idx as u64 + 2;
        let movement = &preview.moves[idx];
        assert_eq!(movement.version, version);
        assert_eq!(movement.target, target);
        assert_eq!(movement.source, file(path, data));
        assert_eq!(db.file("docs", Some(version), target)?, file(target, data));
        assert_eq!(db.file("docs", Some(version - 1), path)?, file(path, data));
        assert!(matches!(
            db.file("docs", Some(version), path),
            Err(Error::NotFound)
        ));
        let deleted = db.history("docs", path, None, 1)?.remove(0);
        assert_eq!(deleted.version, version);
        assert_eq!(deleted.entry, None);
    }
    let prior = db.history("docs", "m/a.img.xz", None, 20)?;
    assert_eq!(
        prior.iter().map(|r| r.version).collect::<Vec<_>>(),
        [4, 3, 2]
    );
    assert_eq!(prior[1].entry, prior[2].entry);
    db.publish("docs", &put(5, "another", &[(files[0].0, "replacement")]))?;
    drop(db);
    let db = Database::open(dir.path().join("state"))?;
    assert_eq!(db.fold_dates("docs", &op)?, receipt);
    assert_eq!(db.history("docs", "m/a.img.xz", None, 20)?, prior);
    let again = input(6, "again", "m");
    assert_eq!(db.fold_preview("docs", &again)?.skipped, ["m/a.img.xz"]);
    assert_eq!(db.fold_dates("docs", &again)?.version, 6);
    assert_eq!(
        db.file("docs", None, files[0].0)?,
        file(files[0].0, "replacement")
    );
    assert_eq!(db.history("docs", "m/a.img.xz", None, 20)?, prior);
    assert!(matches!(
        db.fold_dates("docs", &input(6, "fold", "m")),
        Err(Error::Reused)
    ));
    assert!(matches!(
        db.fold_dates("docs", &input(1, "stale", "m")),
        Err(Error::Conflict(6))
    ));
    db.rollback("docs", &rollback(6, 1))?;
    assert_eq!(db.snapshot("docs", None)?.files, original.files);
    Ok(())
}

#[test]
fn scan_skips_occupied_paths_and_preserves_unicode_and_non_dates() -> Test {
    let (_dir, db) = fixture()?;
    let mut files = vec![
        "x-20250101",
        "x",
        "y-20250101",
        "y/nested",
        "a20250101.txt",
        "a-202501010.txt",
        "20250101",
        "20250101.pdf",
        "bad-20230229",
        "bad-19000229",
        "bad-21000229",
        "bad-18991231",
        "20250101보고서.pdf",
        "보고서20250101.pdf",
        "e\u{301}20250101.pdf",
        "🦀20250101",
        "20250101-../name",
        "release-20241201/sub",
    ];
    let valid = [
        ("folder/보고서—20261201.pdf", "folder/보고서.pdf"),
        ("file_20000229_b", "file_b"),
        ("old-20250101-20250103.txt", "old-20250101.txt"),
        ("20230501-🦀", "🦀"),
    ];
    files.extend(valid.iter().map(|(path, _)| *path));
    db.publish(
        "docs",
        &put(
            0,
            "upload",
            &files.iter().map(|p| (*p, "bytes")).collect::<Vec<_>>(),
        ),
    )?;
    let op = input(1, "fold", "");
    let preview = db.fold_preview("docs", &op)?;
    assert_eq!(preview.skipped, ["x", "y"]);
    assert_eq!(preview.moves.len(), valid.len());
    for (source, target) in valid {
        assert!(
            preview
                .moves
                .iter()
                .any(|m| m.source.path == source && m.target == target)
        );
    }
    assert!(matches!(
        db.fold_dates("docs", &input(1, "bad", "../folder")),
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[test]
fn a_late_policy_failure_rolls_back_the_entire_fold_and_allows_retry() -> Test {
    let (_dir, db) = fixture()?;
    db.publish(
        "docs",
        &put(
            0,
            "upload",
            &[("a-20241201", "a"), ("a-20241202", "larger")],
        ),
    )?;
    let original = db.snapshot("docs", None)?;
    let op = input(1, "fold", "");
    let mut policy = SettingsInput {
        base: 0,
        archived: false,
        rules: PublishRules {
            max_file_bytes: 2,
            required_paths: vec![],
            immutable: false,
        },
    };
    let settings = db.set_settings("docs", &policy)?;
    assert!(matches!(db.fold_dates("docs", &op), Err(Error::Policy(_))));
    assert_eq!(db.snapshot("docs", None)?, original);
    assert_eq!(db.versions("docs", None, 20)?.len(), 1);
    assert!(db.history("docs", "a", None, 20)?.is_empty());
    assert!(matches!(db.job("docs", "fold"), Err(Error::NotFound)));
    policy.base = settings.revision;
    policy.rules.max_file_bytes = 0;
    policy.archived = true;
    policy.base = db.set_settings("docs", &policy)?.revision;
    assert!(matches!(db.fold_dates("docs", &op), Err(Error::Policy(_))));
    assert!(matches!(
        db.fold_preview("docs", &op),
        Err(Error::Policy(_))
    ));
    policy.archived = false;
    db.set_settings("docs", &policy)?;
    assert_eq!(db.fold_dates("docs", &op)?.version, 3);
    Ok(())
}

#[test]
fn folding_requires_maintenance_and_respects_reserved_jobs_and_protection() -> Test {
    let (_dir, db) = fixture()?;
    db.publish("docs", &put(0, "upload", &[("a-20241201", "a")]))?;
    let op = input(1, "fold", "");
    let plan = PlanInput {
        repo: "docs".into(),
        base: 1,
        target: 0,
        request_id: "reserved".into(),
    };
    db.save_plan(&plan)?;
    assert!(matches!(
        db.fold_dates("docs", &input(1, "reserved", "")),
        Err(Error::Reused)
    ));
    db.initialize("admin", "a")?;
    db.login("admin", "a", "admin", 600)?;
    let admin = db.scoped(Actor::Session("admin".into()));
    admin.create_user("member", "m", false)?;
    db.login("member", "m", "member", 600)?;
    let member = db.scoped(Actor::Session("member".into()));
    let grant = |role: &str| Grant {
        name: "member".into(),
        subject: "user".into(),
        role: role.into(),
    };
    admin.set_grants("docs", &[grant("publisher")])?;
    assert!(matches!(
        member.fold_preview("docs", &op),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        member.fold_dates("docs", &op),
        Err(Error::Forbidden)
    ));
    admin.set_grants("docs", &[grant("maintainer")])?;
    admin.set_policy("docs", true)?;
    assert!(matches!(
        member.fold_dates("docs", &op),
        Err(Error::Forbidden)
    ));
    admin.set_policy("docs", false)?;
    assert_eq!(member.fold_dates("docs", &op)?.version, 2);
    assert!(matches!(admin.fold_dates("docs", &op), Err(Error::Reused)));
    Ok(())
}

#[test]
fn excessive_dated_file_count_rejects_the_whole_operation() -> Test {
    let (_dir, db) = fixture()?;
    db.publish(
        "docs",
        &Publish {
            base: 0,
            request_id: "upload".into(),
            delete: vec![],
            put: (0..=1000)
                .map(|i| file(&format!("path-{i}-20261201"), "data"))
                .collect(),
        },
    )?;
    let op = input(1, "fold", "");
    assert!(matches!(
        db.fold_preview("docs", &op),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(db.fold_dates("docs", &op), Err(Error::Invalid(_))));
    assert_eq!(db.snapshot("docs", None)?.version, 1);
    Ok(())
}
