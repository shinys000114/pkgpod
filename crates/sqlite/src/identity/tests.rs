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
