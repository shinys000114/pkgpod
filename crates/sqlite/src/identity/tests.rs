// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Database, Head, access};
use pkgpod_model::{Actor, Error, Grant, Identity, Repository, TokenInput};
use tempfile::{TempDir, tempdir};

fn active(db: &Database, digest: &str) -> Database {
    db.scoped(Actor::Session(digest.into()))
}

fn fixture() -> (TempDir, Database, Database, Database) {
    let dir = tempdir().unwrap();
    let db = Database::open(dir.path().join("db")).unwrap();
    db.initialize("admin", "first-hash").unwrap();
    db.login("admin", "first-hash", "admin-session", 3600)
        .unwrap();
    let admin = active(&db, "admin-session");
    admin.create_user("me", "second-hash", false).unwrap();
    db.login("me", "second-hash", "me-session", 3600).unwrap();
    let me = active(&db, "me-session");
    admin.create("files").unwrap();
    admin.create("more").unwrap();
    (dir, db, admin, me)
}

fn grant(subject: &str, name: &str, role: &str) -> Grant {
    Grant {
        subject: subject.into(),
        name: name.into(),
        role: role.into(),
    }
}

fn scope(role: &str) -> TokenInput {
    TokenInput {
        repo: "files".into(),
        role: role.into(),
        ttl_seconds: 900,
    }
}

#[test]
fn initialization_and_account_state_survive_restart() {
    let (dir, db, admin, me) = fixture();
    assert!(matches!(db.initialize("again", "hash"), Err(Error::Exists)));
    assert!(matches!(db.me(), Err(Error::Unauthenticated)));
    assert!(matches!(me.users(), Err(Error::Forbidden)));
    assert!(admin.set_enabled("admin", false).is_err());
    assert!(admin.me().unwrap().admin);
    assert_eq!(admin.users().unwrap().len(), 2);
    assert_eq!(
        db.password_hash("me").unwrap().as_deref(),
        Some("second-hash")
    );
    admin.set_enabled("me", false).unwrap();
    assert_eq!(db.password_hash("me").unwrap(), None);
    assert!(matches!(
        db.login("me", "second-hash", "new", 3600),
        Err(Error::Unauthenticated)
    ));
    let reopened = Database::open(dir.path().join("db")).unwrap();
    assert!(reopened.initialized().unwrap());
    assert_eq!(
        active(&reopened, "admin-session").me().unwrap(),
        admin.me().unwrap()
    );
    admin.set_enabled("me", true).unwrap();
    assert!(matches!(me.me(), Err(Error::Unauthenticated)));
    db.login("me", "second-hash", "new", 3600).unwrap();
    active(&db, "new").logout().unwrap();
    assert!(matches!(
        active(&db, "new").me(),
        Err(Error::Unauthenticated)
    ));
}

#[test]
fn direct_and_team_roles_are_additive_and_replacements_are_atomic() {
    let (_dir, _db, admin, me) = fixture();
    assert!(me.repos().unwrap().is_empty());
    admin.create_team("editors").unwrap();
    let team = admin.set_members("editors", &["me".into()]).unwrap();
    let original = admin
        .set_grants(
            "files",
            &[
                grant("team", "editors", "maintainer"),
                grant("user", "me", "reader"),
                grant("user", "me", "approver"),
            ],
        )
        .unwrap();
    let rights = me.access("files").unwrap();
    assert!(rights.read && rights.approve && rights.maintain && rights.publish);
    assert!(!rights.manage && !rights.release);
    assert_eq!(me.repos().unwrap().len(), 1);
    assert!(
        admin
            .set_members("editors", &["admin".into(), "missing".into()])
            .is_err()
    );
    assert_eq!(admin.teams().unwrap(), vec![team]);
    assert!(
        admin
            .set_grants(
                "files",
                &[
                    grant("user", "me", "reader"),
                    grant("team", "missing", "publisher")
                ]
            )
            .is_err()
    );
    assert_eq!(admin.grants("files").unwrap(), original);
    admin.set_members("editors", &[]).unwrap();
    let rights = me.access("files").unwrap();
    assert!(rights.read && rights.approve && !rights.publish);
    admin.set_grants("files", &[]).unwrap();
    assert!(me.repos().unwrap().is_empty());
}

#[test]
fn scoped_tokens_follow_live_grants_and_never_exceed_their_ceiling() {
    let (_dir, db, admin, me) = fixture();
    admin
        .set_grants("files", &[grant("user", "me", "publisher")])
        .unwrap();
    admin
        .set_grants("more", &[grant("user", "me", "reader")])
        .unwrap();
    assert!(matches!(
        me.issue_token(&scope("maintainer"), "unused"),
        Err(Error::Forbidden)
    ));
    let expires = me.issue_token(&scope("publisher"), "token").unwrap();
    let info = me.tokens().unwrap().remove(0);
    assert_eq!(info.expires_at, expires);
    assert_ne!(info.id, "token");
    let token = active(&db, "token");
    assert_eq!(token.repos().unwrap().len(), 1);
    assert!(token.access("files").unwrap().publish);
    admin
        .set_grants("files", &[grant("user", "me", "reader")])
        .unwrap();
    assert!(!token.access("files").unwrap().publish);
    let context = token.request_context().unwrap();
    assert_eq!(context.account_role, "user");
    assert_eq!(context.request_role, "reader");
    assert_eq!(context.token_role.as_deref(), Some("publisher"));
    assert_eq!(context.rights, Some(token.access("files").unwrap()));
    admin
        .set_grants("files", &[grant("user", "me", "repository_admin")])
        .unwrap();
    let rights = token.access("files").unwrap();
    assert!(rights.publish);
    assert!(!rights.release && !rights.manage && !rights.maintain && !rights.approve);
    assert!(matches!(token.tokens(), Err(Error::Forbidden)));
    assert!(matches!(admin.revoke_token(&info.id), Err(Error::NotFound)));
    me.revoke_token(&info.id).unwrap();
    assert!(me.tokens().unwrap().is_empty());
    assert!(matches!(token.me(), Err(Error::Unauthenticated)));
}

#[test]
fn admin_tokens_are_scoped_and_expire_on_database_time() {
    let (_dir, db, admin, _me) = fixture();
    admin
        .issue_token(&scope("release_manager"), "release")
        .unwrap();
    let token = active(&db, "release");
    assert!(!token.me().unwrap().admin);
    let context = token.request_context().unwrap();
    assert_eq!(context.account_role, "administrator");
    assert_eq!(context.request_role, "release_manager");
    assert_eq!(context.repo.as_deref(), Some("files"));
    assert!(matches!(token.users(), Err(Error::Forbidden)));
    assert_eq!(token.repos().unwrap().len(), 1);
    let rights = token.access("files").unwrap();
    assert!(rights.release && !rights.publish && !rights.approve);
    db.write(|tx| {
        tx.execute(
            "UPDATE sessions SET expires_at = unixepoch() WHERE digest = 'release'",
            [],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(matches!(token.me(), Err(Error::Unauthenticated)));
    assert!(admin.tokens().unwrap().is_empty());
}

#[test]
fn changing_policy_advances_revision_but_repeating_it_is_idempotent() {
    let (_dir, db, admin, me) = fixture();
    let revision = || {
        db.read(|tx| access::revision(tx, Head::lookup(tx, "files")?.id))
            .unwrap()
    };
    assert_eq!(revision(), 0);
    assert!(matches!(
        me.set_policy("files", true),
        Err(Error::Forbidden)
    ));
    assert!(admin.set_policy("files", true).unwrap().approval_required);
    admin.set_policy("files", true).unwrap();
    assert_eq!(revision(), 1);
    admin.set_policy("files", false).unwrap();
    admin.set_policy("files", true).unwrap();
    assert_eq!(revision(), 3);
}

#[test]
fn owned_ci_identity_remains_separate_and_expires_on_catalog_time() {
    use pkgpod_model::{ServiceInput, ServiceIssue};
    let (_dir, db, admin, _me) = fixture();
    let input = ServiceInput {
        kind: "ci".into(),
        owner_type: "admin".into(),
        owner: "admin".into(),
        repo: "files".into(),
        role: "publisher".into(),
        enabled: true,
        revision: 0,
        expires_at: 4102444800,
    };
    let account = admin.set_service("worker", &input).unwrap();
    assert_eq!(account.config.revision, 1);
    assert_eq!(admin.people().unwrap().users.len(), 2);
    assert_eq!(db.password_hash("worker").unwrap(), None);
    admin.create_team("engineering").unwrap();
    assert!(
        admin
            .set_members("engineering", &["worker".into()])
            .is_err()
    );
    assert!(
        admin
            .set_grants("files", &[grant("user", "worker", "publisher")])
            .is_err()
    );
    assert!(matches!(
        admin.set_enabled("worker", false),
        Err(Error::NotFound)
    ));
    let issue = ServiceIssue {
        revision: 1,
        ttl_seconds: 60,
    };
    admin.issue_service("worker", &issue, "pipeline").unwrap();
    let job = active(&db, "pipeline");
    assert_eq!(job.me().unwrap().name, "worker");
    assert!(job.access("files").unwrap().publish);
    db.pool
        .writer
        .lock()
        .unwrap()
        .execute(
            "UPDATE service_accounts SET expires_at=unixepoch() WHERE name='worker'",
            [],
        )
        .unwrap();
    assert_eq!(admin.services().unwrap()[0].state, "expired");
    assert!(admin.issue_service("worker", &issue, "expired").is_err());
    assert_eq!(admin.service_tokens("worker").unwrap(), []);
}

#[test]
fn directory_membership_lifetimes_are_independent() -> Result<(), Box<dyn std::error::Error>> {
    use pkgpod_model::{Directory, DirectoryInput, DirectoryRule};
    let (dir, _db, admin, me) = fixture();
    admin.create_team("local")?;
    admin.create_team("remote")?;
    admin.set_members("local", &["me".into()])?;
    admin.set_grants("files", &[grant("team", "remote", "publisher")])?;
    let mut input = DirectoryInput {
        action: "sync".into(),
        user: "me".into(),
        provider: "first".into(),
        subject: "sub-1".into(),
        groups: vec!["build".into()],
        rules: ["local", "remote"]
            .map(|t| DirectoryRule {
                group: "build".into(),
                team: t.into(),
            })
            .into(),
    };
    let first = admin.directory_preview(&input)?;
    assert_eq!(first.added, ["remote"]);
    assert_eq!(first.retained, ["local"]);
    assert_eq!(first.scopes[0].after, ["publisher"]);
    assert!(me.repos()?.is_empty());
    assert!(admin.directory_links()?.is_empty());
    admin.directory_apply(&first)?;
    assert!(me.access("files")?.publish);
    assert_eq!(admin.people()?.teams[1].members, ["me"]);
    assert!(admin.teams()?[1].members.is_empty());
    assert!(admin.directory_apply(&first).is_err());
    input.provider = "second".into();
    let next = admin.directory_preview(&input)?;
    assert!(next.added.is_empty());
    admin.directory_apply(&next)?;
    admin.set_enabled("me", false)?;
    input.groups.clear();
    input.rules.clear();
    input.action = "unlink".into();
    let plan = admin.directory_preview(&input)?;
    assert!(!plan.enabled);
    assert_eq!(plan.retained, ["local", "remote"]);
    admin.directory_apply(&plan)?;
    assert_eq!(admin.directory_links()?.len(), 1);
    input.provider = "first".into();
    let stale = admin.directory_preview(&input)?;
    admin.set_enabled("me", true)?;
    assert!(admin.directory_apply(&stale).is_err());
    let unlink = admin.directory_preview(&input)?;
    assert_eq!(unlink.removed, ["remote"]);
    assert_eq!(unlink.retained, ["local"]);
    admin.directory_apply(&unlink)?;
    let reopened = Database::open(dir.path().join("db"))?;
    let admin = active(&reopened, "admin-session");
    assert!(admin.directory_links()?.is_empty());
    assert_eq!(admin.teams()?, admin.people()?.teams);
    Ok(())
}

#[test]
fn oidc_session_lifetime_follows_the_subject_link() -> Result<(), Box<dyn std::error::Error>> {
    use pkgpod_model::{Directory, DirectoryInput};
    let (_dir, db, admin, me) = fixture();
    let mut input = DirectoryInput {
        action: "sync".into(),
        user: "me".into(),
        provider: "https://issuer.example".into(),
        subject: "staff-1".into(),
        groups: Vec::new(),
        rules: Vec::new(),
    };
    admin.directory_apply(&admin.directory_preview(&input)?)?;
    assert_eq!(me.oidc_account(&input.provider)?.unwrap().last_login, None);
    db.oidc_login(&input.provider, &input.subject, "oidc-session", 3600)?;
    let oidc = active(&db, "oidc-session");
    assert_eq!(oidc.me()?, me.me()?);
    let account = oidc.oidc_account(&input.provider)?.unwrap();
    assert!(account.last_login.is_some());
    input.groups.push("build".into());
    admin.directory_apply(&admin.directory_preview(&input)?)?;
    assert_eq!(oidc.oidc_account(&input.provider)?, Some(account));
    input.action = "unlink".into();
    input.groups.clear();
    admin.directory_apply(&admin.directory_preview(&input)?)?;
    assert_eq!(me.oidc_account(&input.provider)?, None);
    assert_eq!(me.me()?.name, "me");
    assert!(matches!(oidc.me(), Err(Error::Unauthenticated)));
    Ok(())
}

#[test]
fn separate_protection_grants_follow_membership_and_never_reach_tokens() {
    use pkgpod_model::{PublishRules, SettingsInput, Standards};
    let (_dir, db, admin, me) = fixture();
    let owner = admin.access("files").unwrap();
    assert!(owner.unprotect && !owner.permanent_delete);
    admin.create_team("review").unwrap();
    admin.set_members("review", &["me".into()]).unwrap();
    let manage = grant("user", "me", "repository_admin");
    let reserved = grant("user", "me", "permanent_delete");
    let unprotect = grant("team", "review", "unprotect");
    admin
        .set_grants("files", std::slice::from_ref(&manage))
        .unwrap();
    let rights = me.access("files").unwrap();
    assert!(rights.manage && !rights.unprotect && !rights.permanent_delete);
    admin.set_policy("files", true).unwrap();
    let mut edit = SettingsInput {
        base: 0,
        archived: false,
        rules: PublishRules {
            immutable: true,
            required_paths: vec![],
            max_file_bytes: 0,
        },
    };
    edit.base = me.set_settings("files", &edit).unwrap().revision;
    edit.rules.immutable = false;

    admin
        .set_grants("files", &[manage.clone(), reserved.clone()])
        .unwrap();
    let rights = me.access("files").unwrap();
    assert!(rights.permanent_delete && !rights.unprotect);
    assert!(matches!(
        me.set_policy("files", false),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        me.set_settings("files", &edit),
        Err(Error::Forbidden)
    ));

    admin
        .set_grants("files", &[manage, reserved, unprotect])
        .unwrap();
    let rights = me.access("files").unwrap();
    assert!(rights.permanent_delete && rights.unprotect && rights.approval_required);
    assert!(matches!(
        me.set_policy("files", true),
        Err(Error::Forbidden)
    ));
    for role in ["unprotect", "permanent_delete"] {
        assert!(matches!(
            me.issue_token(&scope(role), "special"),
            Err(Error::Invalid(_))
        ));
    }
    me.issue_token(&scope("maintainer"), "maintain").unwrap();
    let token = active(&db, "maintain");
    let rights = token.access("files").unwrap();
    assert!(!rights.permanent_delete && !rights.unprotect && rights.maintain);
    assert!(matches!(
        token.set_policy("files", false),
        Err(Error::Forbidden)
    ));
    assert!(!me.set_settings("files", &edit).unwrap().rules.immutable);
    assert!(!me.set_policy("files", false).unwrap().approval_required);
    admin.set_members("review", &[]).unwrap();
    let remaining = me.access("files").unwrap();
    assert!(remaining.permanent_delete && !remaining.unprotect);
    assert!(matches!(
        me.set_policy("files", false),
        Err(Error::Forbidden)
    ));
}

#[test]
fn widening_grants_preserves_previous_roles_and_memberships()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("db");
    let old = rusqlite::Connection::open(&file)?;
    for sql in [
        include_str!("../schema.sql"),
        include_str!("../plans.sql"),
        include_str!("../identity.sql"),
        include_str!("../permissions.sql"),
    ] {
        old.execute_batch(sql)?;
    }
    old.pragma_update(None, "application_id", crate::APPLICATION)?;
    old.pragma_update(None, "user_version", 3)?;
    old.execute_batch(
        "INSERT INTO repositories(id,name) VALUES(1,'files');
         INSERT INTO users(name,password_hash,admin) VALUES('me','test-hash',0);
         INSERT INTO teams(name) VALUES('review');
         INSERT INTO team_members(team,member) VALUES('review','me');
         INSERT INTO repo_grants(repo,user_name,role) VALUES(1,'me','approver');
         INSERT INTO repo_grants(repo,team_name,role) VALUES(1,'review','publisher');",
    )?;
    drop(old);
    let reopened = Database::open(&file)?;
    reopened.login("me", "test-hash", "session", 3600)?;
    let rights = active(&reopened, "session").access("files")?;
    assert!(rights.approve && rights.publish && !rights.manage);
    assert!(!rights.unprotect && !rights.permanent_delete);
    Ok(())
}
