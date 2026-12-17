// SPDX-License-Identifier: AGPL-3.0-only
use crate::Database;
use pkgpod_model::{Actor, Error, Identity, Repository, TokenInput};
use tempfile::TempDir;

fn session(db: &Database, digest: &str) -> Database {
    db.scoped(Actor::Session(digest.into()))
}

fn fixture() -> (TempDir, Database, Database, Database) {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("catalog.sqlite")).unwrap();
    db.initialize("admin", "hash-a").unwrap();
    db.login("admin", "hash-a", "session-a", 3600).unwrap();
    let admin = session(&db, "session-a");
    admin.create_user("member", "hash-b", false).unwrap();
    db.login("member", "hash-b", "session-b", 3600).unwrap();
    let member = session(&db, "session-b");
    (dir, db, admin, member)
}

#[test]
fn only_the_owner_with_a_current_password_can_manage_passkeys() {
    let (_dir, db, admin, member) = fixture();
    let id = "a".repeat(64);
    let add = |actor: &Database, hash| actor.add_passkey("member", hash, &id, "Laptop", "data");
    assert!(matches!(add(&admin, "hash-b"), Err(Error::Forbidden)));
    assert!(matches!(add(&member, "old"), Err(Error::Unauthenticated)));
    let key = add(&member, "hash-b").unwrap();
    assert_eq!(key.label, "Laptop");
    assert_eq!(member.passkeys().unwrap(), [key]);
    assert!(admin.passkeys().unwrap().is_empty());
    assert!(matches!(
        admin.add_passkey("admin", "hash-a", &id, "Phone", "data"),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        admin.remove_passkey("admin", "hash-a", &id),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        member.remove_passkey("member", "old", &id),
        Err(Error::Unauthenticated)
    ));

    admin.create("test").unwrap();
    let scope = TokenInput {
        repo: "test".into(),
        role: "reader".into(),
        ttl_seconds: 600,
    };
    admin.issue_token(&scope, "scoped").unwrap();
    let token = session(&db, "scoped");
    assert!(matches!(token.passkeys(), Err(Error::Forbidden)));
    assert!(matches!(
        token.passkey_credentials("member"),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        token.add_passkey("admin", "hash-a", &id, "Phone", "data"),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        token.remove_passkey("admin", "hash-a", &id),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        token.passkey_login("member", &id, "data", "next", "login", 600),
        Err(Error::Forbidden)
    ));
    member.remove_passkey("member", "hash-b", &id).unwrap();
    assert!(member.passkeys().unwrap().is_empty());
    assert!(matches!(
        db.passkey_login("member", &id, "data", "next", "login", 600),
        Err(Error::Unauthenticated)
    ));
}

#[test]
fn registration_limits_are_per_user_and_labels_are_measured_in_bytes() {
    let (_dir, _db, admin, member) = fixture();
    let add = |number, label: &str| {
        member.add_passkey("member", "hash-b", &format!("{number:064x}"), label, "data")
    };
    assert!(matches!(add(0, &"키".repeat(27)), Err(Error::Invalid(_))));
    assert!(matches!(add(0, ""), Err(Error::Invalid(_))));
    for number in 0..16 {
        add(number, &"x".repeat(80)).unwrap();
    }
    assert!(matches!(add(16, "Laptop"), Err(Error::Policy(_))));
    assert_eq!(member.passkeys().unwrap().len(), 16);
    admin
        .add_passkey("admin", "hash-a", &"f".repeat(64), "Phone", "data")
        .unwrap();
    member
        .remove_passkey("member", "hash-b", &"0".repeat(64))
        .unwrap();
    add(16, "Laptop").unwrap();
}

#[test]
fn login_compares_the_verified_record_and_commits_the_counter_with_the_session() {
    let (dir, db, admin, member) = fixture();
    let id = "a".repeat(64);
    member
        .add_passkey("member", "hash-b", &id, "Phone", "one")
        .unwrap();
    let other = Database::open(dir.path().join("catalog.sqlite")).unwrap();
    let [(stored, previous)] = &other.passkey_credentials("member").unwrap()[..] else {
        panic!("expected one passkey")
    };
    assert_eq!(stored, &id);
    // Failing the second statement must leave the previous counter intact.
    assert!(
        db.passkey_login("member", &id, previous, "two", "session-a", 600)
            .is_err()
    );
    assert!(matches!(
        db.passkey_login("member", &id, previous, "two", "first", 0),
        Err(Error::Invalid(_))
    ));
    db.passkey_login("member", &id, previous, "two", "first", 600)
        .unwrap();
    assert_eq!(session(&other, "first").me().unwrap(), member.me().unwrap());
    assert!(matches!(
        other.passkey_login("member", &id, previous, "three", "stale", 600),
        Err(Error::Unauthenticated)
    ));
    assert!(matches!(
        session(&db, "stale").me(),
        Err(Error::Unauthenticated)
    ));
    // Some authenticators retain the same serialized credential on success.
    other
        .passkey_login("member", &id, "two", "two", "again", 600)
        .unwrap();
    admin.set_enabled("member", false).unwrap();
    assert!(other.passkey_credentials("member").unwrap().is_empty());
    assert!(matches!(
        other.passkey_login("member", &id, "two", "three", "disabled", 600),
        Err(Error::Unauthenticated)
    ));
    admin.set_enabled("member", true).unwrap();
    assert!(matches!(
        session(&db, "disabled").me(),
        Err(Error::Unauthenticated)
    ));
    assert_eq!(
        db.passkey_credentials("member").unwrap(),
        [(id, "two".into())]
    );
}

#[test]
fn backup_preserves_the_credential_at_its_snapshot_counter() {
    let (dir, db, _admin, member) = fixture();
    let id = "c".repeat(64);
    let key = member
        .add_passkey("member", "hash-b", &id, "Phone", "counter-1")
        .unwrap();
    let backup = dir.path().join("backup");
    let restored = dir.path().join("restored");
    let report = crate::backup::create(dir.path(), &backup, &[]).unwrap();
    db.passkey_login("member", &id, "counter-1", "counter-2", "live", 600)
        .unwrap();
    assert_eq!(crate::backup::restore(&backup, &restored).unwrap(), report);
    let copy = Database::open(restored.join("catalog.sqlite")).unwrap();
    assert_eq!(
        copy.passkey_credentials("member").unwrap(),
        [(id, "counter-1".into())]
    );
    assert_eq!(session(&copy, "session-b").passkeys().unwrap(), [key]);
}
