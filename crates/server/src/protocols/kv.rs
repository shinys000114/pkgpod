// SPDX-License-Identifier: AGPL-3.0-only

//! Formats' own state of their repositories ([`Kv`]): the server keeps
//! it, each repository's for as long as that repository lives.
//!
//! Every format's is in one table, `format_state`: a row by format,
//! repository (its id) and key, with the value as the format gave it
//! (bytes, the server reads nothing in them), the time it was put and
//! the time it expires, as the format gave it (none: it does not).
//! A row past its expiry is not there to the format, and garbage
//! collection drops it ([`sweep`]). OCI keeps there the blobs uploaded
//! to a repository, for as long as one nothing names is kept, and what
//! a held change that ended unreleased brought alone, which the server
//! writes as it ends ([`crate::protocols::oci::held_ended`]), and for a
//! day the manifests its checks let be published, which the server
//! writes as they judge ([`crate::hooks::gate`]).
//!
//! A format's handle is bound to its repository's format, which the
//! server takes from the repository: no format names another's state.
//! Rows are by the repository's id, which the engine gives no other
//! repository, a deleted one's neither, and go with the repository (the
//! database drops them with its row). A format's handle is of the
//! repository its request found: a put that comes after that one was
//! deleted (an upload begun before) lands nowhere, though one of the
//! same name was made meanwhile.
//!
//! What a format keeps of a held change (galaxy: its import task's
//! artifact), at [`pkgpod_proto::host::held_key`], goes with the
//! change's end ([`held_ended`]), and a dump carries it with the change
//! while it is held.

use pkgpod_proto::Failed;
use pkgpod_proto::host::Kv;
use rusqlite::{OptionalExtension, params};

use crate::App;

/// A format's state of one repository, kept in the server's database.
pub(super) struct FormatState<'a> {
    pub(super) app: &'a App,
    /// The repository's format, whose state it is.
    pub(super) format: String,
    /// The repository, as the request found it: its id and name.
    pub(super) id: i64,
    pub(super) repo: String,
}

impl FormatState<'_> {
    /// What the format is told of the database's failure `e` to `what`:
    /// the server logs it; the format is told fixed words.
    fn failed(&self, what: &str, e: &rusqlite::Error) -> Failed {
        tracing::error!(
            "{} state of {} (id {}): {what}: {e}",
            self.format,
            self.repo,
            self.id
        );
        Failed {
            full: pkgpod_base::db_full(e),
        }
    }
}

impl Kv for FormatState<'_> {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT value FROM format_state
                     WHERE repo = ?1 AND format = ?2 AND key = ?3
                       AND (expires IS NULL OR expires > ?4)",
                    params![self.id, self.format, key, pkgpod_base::now()],
                    |r| r.get(0),
                )
                .optional()
            })
            .ok()
            .flatten()
    }

    fn has(&self, key: &str) -> bool {
        self.app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT 1 FROM format_state
                     WHERE repo = ?1 AND format = ?2 AND key = ?3
                       AND (expires IS NULL OR expires > ?4)",
                    params![self.id, self.format, key, pkgpod_base::now()],
                    |_| Ok(()),
                )
            })
            .is_ok()
    }

    fn put(&self, key: &str, value: &[u8], expires: Option<i64>) -> Result<(), Failed> {
        // One statement, so the repository is there when the row goes in
        // (writes are one at a time: a delete is before or after it).
        let n = self
            .app
            .db
            .write(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO format_state (format, repo, key, value, created, expires)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6
                     WHERE EXISTS (SELECT 1 FROM repos WHERE id = ?2)",
                    params![
                        self.format,
                        self.id,
                        key,
                        value,
                        pkgpod_base::now(),
                        expires
                    ],
                )
            })
            .map_err(|e| self.failed("put", &e))?;
        if n == 0 {
            tracing::warn!(
                "{} state of {} (id {}) not kept: the repository was deleted",
                self.format,
                self.repo,
                self.id
            );
            return Err(Failed::default());
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), Failed> {
        self.app
            .db
            .write(|tx| {
                tx.execute(
                    "DELETE FROM format_state WHERE repo = ?1 AND format = ?2 AND key = ?3",
                    params![self.id, self.format, key],
                )
            })
            .map(drop)
            .map_err(|e| self.failed("delete", &e))
    }
}

/// Drops every format's state past its expiry, as garbage is
/// collected; how many rows (none if it could not, which it logs).
/// Blocks.
pub(crate) fn sweep(app: &App) -> usize {
    app.db
        .write(|tx| {
            tx.execute(
                "DELETE FROM format_state WHERE expires <= ?1",
                [pkgpod_base::now()],
            )
        })
        .unwrap_or_else(|e| {
            tracing::error!("dropping the formats' expired state: {e}");
            0
        })
}

/// What formats keep of held change `h` of repository `repo` as it
/// ends at `now`, in `tx` (the transaction that ends it): dropped where
/// it was `released` (its upload is published: nothing to tell);
/// rejected or expired, kept to tell how it ended for as long as the
/// audit row that says so ([`pkgpod_proto::host::Host::held_end`]) is
/// kept, `audit_days`, or, where audit rows are kept for good (0, the
/// default), for as long as the change was held (its `held_days`).
pub(crate) fn held_ended(
    tx: &rusqlite::Transaction,
    repo: i64,
    h: &pkgpod_engine::held::Held,
    released: bool,
    now: i64,
) -> rusqlite::Result<()> {
    let key = pkgpod_proto::host::held_key(h.id);
    if released {
        tx.execute(
            "DELETE FROM format_state WHERE repo = ?1 AND key = ?2",
            params![repo, key],
        )?;
        return Ok(());
    }
    let kept = match crate::ops::settings::AUDIT_DAYS.count_read_in(tx) {
        0 => h
            .expires
            .map(|t| t - h.created)
            .filter(|s| *s > 0)
            .unwrap_or(14 * 86_400),
        days => days * 86_400,
    };
    tx.execute(
        "UPDATE format_state SET expires = ?3 WHERE repo = ?1 AND key = ?2",
        params![repo, key, now + kept],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::{Kind, NewRepo, RepoInfo};
    use pkgpod_proto::Failed;
    use pkgpod_proto::host::Host;
    use rusqlite::OptionalExtension;
    use serde_json::json;

    use crate::App;
    use crate::serving::proxy::tests::app;

    fn make_of(app: &App, name: &str, format: &str) -> crate::Result<RepoInfo> {
        app.create_repo(
            NewRepo {
                name: name.into(),
                format: format.into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            },
            "test",
        )
    }

    fn make(app: &App, name: &str) -> crate::Result<RepoInfo> {
        make_of(app, name, "oci")
    }

    /// The rows kept of the repository of id `repo`, whatever the
    /// format.
    fn kept_of(app: &App, repo: i64) -> i64 {
        app.db
            .read(|c| {
                c.query_row(
                    "SELECT count(*) FROM format_state WHERE repo = ?1",
                    [repo],
                    |r| r.get(0),
                )
            })
            .unwrap()
    }

    /// The row of format `format`, repository `repo` and key `key`, as
    /// kept: its value, when it was put and when it expires.
    fn row(app: &App, format: &str, repo: i64, key: &str) -> Option<(Vec<u8>, i64, Option<i64>)> {
        app.db
            .read(|c| {
                c.query_row(
                    "SELECT value, created, expires FROM format_state
                     WHERE format = ?1 AND repo = ?2 AND key = ?3",
                    rusqlite::params![format, repo, key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
            })
            .unwrap()
    }

    /// What a format puts is its own and its repository's, kept with its
    /// value and the time it was put, and goes when the repository is
    /// deleted, whatever the format.
    #[test]
    fn a_formats_state_is_its_repositorys_until_it_is_deleted() {
        let (_d, app) = app();
        let (img, other) = (make(&app, "img").unwrap(), make(&app, "other").unwrap());
        let cpp = make_of(&app, "cpp", "conan").unwrap();
        let t0 = pkgpod_base::now();
        let (hex, hex2) = ("ab".repeat(32), "cd".repeat(32));
        let oci = app.kv(&img);
        assert!(!oci.has(&hex));
        oci.put(&hex, b"", None).unwrap();
        oci.put(&hex, b"", None).unwrap();
        assert!(oci.has(&hex));
        assert!(!oci.has(&hex2));
        assert!(!app.kv(&other).has(&hex), "another repository's");
        // Every format's is kept, each its repository's.
        let conan = app.kv(&cpp);
        conan.put(&hex, b"hello", None).unwrap();
        assert!(conan.has(&hex), "conan's state is kept too");
        assert!(!app.kv(&other).has(&hex), "another repository's");
        conan.put(&hex, b"acme 1.0.0", None).unwrap();
        conan.put("hello", b"", None).unwrap();
        app.kv(&other).put(&hex, b"", None).unwrap();
        // One row a key, the value last put, no expiry.
        type Row = (String, String, String, Vec<u8>, i64, Option<i64>);
        let rows: Vec<Row> = app
            .db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT f.format, r.name, f.key, f.value, f.created, f.expires
                     FROM format_state f JOIN repos r ON r.id = f.repo
                     ORDER BY f.format, r.name, f.key",
                )?;
                st.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        let kept: Vec<(&str, &str, &str, &[u8])> = rows
            .iter()
            .map(|(f, r, k, v, _, _)| (f.as_str(), r.as_str(), k.as_str(), v.as_slice()))
            .collect();
        assert_eq!(
            kept,
            [
                ("conan", "cpp", hex.as_str(), &b"acme 1.0.0"[..]),
                ("conan", "cpp", "hello", b""),
                ("oci", "img", &hex, b""),
                ("oci", "other", &hex, b""),
            ]
        );
        let t1 = pkgpod_base::now();
        for (.., created, expires) in &rows {
            assert!((t0..=t1).contains(created), "{created}");
            assert_eq!(*expires, None);
        }
        // Deleted: every format's is gone with it.
        app.engine.delete_repo("img").unwrap();
        assert_eq!(kept_of(&app, img.id), 0, "a deleted repository's is gone");
        assert!(!oci.has(&hex));
        assert!(app.kv(&other).has(&hex), "the others' stay");
        assert!(conan.has(&hex), "the others' stay");
        app.engine.delete_repo("cpp").unwrap();
        assert_eq!(kept_of(&app, cpp.id), 0, "conan's goes with its repository");
    }

    /// A put that comes after its repository was deleted (an upload
    /// begun before the delete) lands nowhere, though a repository of
    /// that name was made again meanwhile, with the same id as SQLite
    /// would give it (the deleted one had the largest): that one holds
    /// none of it and keeps its own.
    #[test]
    fn a_late_put_is_not_a_later_repositorys_of_its_name() {
        let (_d, app) = app();
        make(&app, "other").unwrap();
        let old = make(&app, "img").unwrap();
        let late = app.kv(&old);
        let (hex, hex2) = ("ab".repeat(32), "cd".repeat(32));
        late.put(&hex2, b"", None).unwrap();
        app.engine.delete_repo("img").unwrap();
        assert_eq!(
            late.put(&hex, b"", None),
            Err(Failed::default()),
            "the repository is deleted"
        );
        let new = make(&app, "img").unwrap();
        assert!(
            late.put(&hex, b"", None).is_err(),
            "the old one is still deleted"
        );
        assert!(!late.has(&hex2), "the old one holds nothing");
        assert_eq!(late.get(&hex2), None, "the old one holds nothing");
        let now = app.kv(&new);
        assert!(
            !now.has(&hex),
            "a put after the delete is not the new one's"
        );
        assert_eq!(kept_of(&app, old.id), 0);
        assert_ne!(new.id, old.id, "an id names one repository");
        // The new one's own puts land.
        now.put(&hex2, b"", None).unwrap();
        assert!(now.has(&hex2));
        assert!(!late.has(&hex2), "the old one holds nothing still");
        assert_eq!(late.delete(&hex2), Ok(()), "nothing to drop");
        assert!(now.has(&hex2), "a late delete is not the new one's");
    }

    /// A repository deleted by the engine alone (as an import that
    /// failed deletes the one it half made) takes its state with it: one
    /// made again under its name has none of it. Making a repository
    /// whose name is taken drops nothing.
    #[test]
    fn rekey_a_deleted_repositorys_state_goes_with_it() {
        let (_d, app) = app();
        let old = make(&app, "img").unwrap();
        let hex = "ab".repeat(32);
        app.kv(&old).put(&hex, b"", None).unwrap();
        app.kv(&old).put("hello", b"acme", None).unwrap();
        assert_eq!(kept_of(&app, old.id), 2);
        app.engine.delete_repo("img").unwrap();
        assert_eq!(kept_of(&app, old.id), 0, "gone with its repository");
        let new = make(&app, "img").unwrap();
        assert!(!app.kv(&new).has(&hex), "the deleted one's");
        assert!(!app.kv(&new).has("hello"), "the deleted one's");
        app.kv(&new).put(&hex, b"", None).unwrap();
        assert!(make(&app, "img").is_err(), "img is there");
        assert!(app.kv(&new).has(&hex), "the live one's stays");
        // No row of a repository that is not there.
        let orphan = app.db.write(|tx| {
            tx.execute(
                "INSERT INTO format_state (format, repo, key, value, created)
                 VALUES ('oci', ?1, 'x', x'', 0)",
                [old.id],
            )
        });
        assert!(orphan.is_err(), "a row of a deleted repository");
    }

    /// A value past its expiry is not there, to `has` and `get` alike,
    /// though its row is still kept; one that has not expired, or has
    /// no expiry, is. Garbage collection's sweep drops the expired rows
    /// of every repository and format, and only those.
    #[test]
    fn kv_a_value_past_its_expiry_is_not_there_and_is_swept() {
        let (_d, app) = app();
        let (img, cpp) = (
            make(&app, "img").unwrap(),
            make_of(&app, "cpp", "conan").unwrap(),
        );
        let (oci, conan) = (app.kv(&img), app.kv(&cpp));
        let now = pkgpod_base::now();
        oci.put("never", b"hello", None).unwrap();
        oci.put("later", b"acme", Some(now + 3600)).unwrap();
        oci.put("now", b"1.0.0", Some(now)).unwrap();
        oci.put("past", b"1.0.0", Some(now - 1)).unwrap();
        conan.put("past", b"acme", Some(1)).unwrap();
        conan.put("later", b"acme", Some(now + 60)).unwrap();
        assert_eq!(oci.get("never").as_deref(), Some(&b"hello"[..]));
        assert_eq!(oci.get("later").as_deref(), Some(&b"acme"[..]));
        assert!(oci.has("never") && oci.has("later") && conan.has("later"));
        for (kv, key) in [(&oci, "now"), (&oci, "past"), (&conan, "past")] {
            assert!(!kv.has(key), "{key}: expired");
            assert_eq!(kv.get(key), None, "{key}: expired");
        }
        assert_eq!(kept_of(&app, img.id) + kept_of(&app, cpp.id), 6);
        assert_eq!(super::sweep(&app), 3, "the expired rows");
        assert_eq!(row(&app, "oci", img.id, "past"), None);
        assert_eq!(row(&app, "oci", img.id, "now"), None);
        assert_eq!(row(&app, "conan", cpp.id, "past"), None);
        assert_eq!(kept_of(&app, img.id) + kept_of(&app, cpp.id), 3);
        assert!(oci.has("never") && oci.has("later") && conan.has("later"));
        assert_eq!(super::sweep(&app), 0, "nothing more");
        // An expired key put again is there again.
        oci.put("past", b"1.0.1", Some(now + 60)).unwrap();
        assert_eq!(oci.get("past").as_deref(), Some(&b"1.0.1"[..]));
    }

    /// A put keeps the expiry it is given, in place of the one the key
    /// had (none too), with its value and the time it was put.
    #[test]
    fn kv_put_keeps_the_expiry_it_is_given() {
        let (_d, app) = app();
        let img = make(&app, "img").unwrap();
        let kv = app.kv(&img);
        let t0 = pkgpod_base::now();
        let (t1, t2) = (t0 + 86_400, t0 + 60);
        let expiry = || row(&app, "oci", img.id, "hello").map(|(_, _, e)| e);
        kv.put("hello", b"acme", Some(t1)).unwrap();
        assert_eq!(expiry(), Some(Some(t1)));
        kv.put("hello", b"acme", Some(t2)).unwrap();
        assert_eq!(expiry(), Some(Some(t2)), "an earlier one too");
        kv.put("hello", b"1.0.0", None).unwrap();
        assert_eq!(expiry(), Some(None), "none: it does not expire");
        kv.put("hello", b"1.0.1", Some(t1)).unwrap();
        let (value, created, expires) = row(&app, "oci", img.id, "hello").unwrap();
        assert_eq!((value.as_slice(), expires), (&b"1.0.1"[..], Some(t1)));
        assert!((t0..=pkgpod_base::now()).contains(&created), "{created}");
        assert_eq!(kv.get("hello").as_deref(), Some(&b"1.0.1"[..]));
    }

    /// A delete drops its key, and that alone: the repository's other
    /// keys stay, another repository's same key too. A key not held is
    /// no error.
    #[test]
    fn kv_delete_drops_a_key() {
        let (_d, app) = app();
        let (img, other) = (make(&app, "img").unwrap(), make(&app, "other").unwrap());
        let kv = app.kv(&img);
        kv.put("hello", b"acme", None).unwrap();
        kv.put("acme", b"hello", Some(pkgpod_base::now() + 60))
            .unwrap();
        app.kv(&other).put("hello", b"acme", None).unwrap();
        assert_eq!(kv.delete("hello"), Ok(()));
        assert!(!kv.has("hello"));
        assert_eq!(kv.get("hello"), None);
        assert_eq!(row(&app, "oci", img.id, "hello"), None, "its row is gone");
        assert!(kv.has("acme"), "its other key stays");
        assert!(app.kv(&other).has("hello"), "another repository's stays");
        assert_eq!(kv.delete("hello"), Ok(()), "not held");
        assert_eq!(kv.delete("1.0.0"), Ok(()), "never held");
        assert_eq!(kept_of(&app, img.id), 1);
    }

    /// A repository's handle is its format's: a row another format keeps
    /// of the same repository, under the same key, is not there to it.
    /// It neither reads, replaces nor drops that row.
    #[test]
    fn kv_another_formats_key_is_unreachable() {
        let (_d, app) = app();
        let img = make(&app, "img").unwrap();
        // conan's row of img, as the database would hold it.
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO format_state (format, repo, key, value, created)
                     VALUES ('conan', ?1, 'hello', CAST('acme' AS BLOB), 0)",
                    [img.id],
                )
            })
            .unwrap();
        let kv = app.kv(&img);
        assert!(!kv.has("hello"), "conan's");
        assert_eq!(kv.get("hello"), None, "conan's");
        assert_eq!(kv.delete("hello"), Ok(()));
        let conans = || row(&app, "conan", img.id, "hello");
        assert_eq!(conans(), Some((b"acme".to_vec(), 0, None)), "not dropped");
        kv.put("hello", b"1.0.0", Some(1)).unwrap();
        assert_eq!(conans(), Some((b"acme".to_vec(), 0, None)), "not replaced");
        assert!(!kv.has("hello"), "its own has expired");
        assert_eq!(super::sweep(&app), 1, "its own alone");
        assert_eq!(conans(), Some((b"acme".to_vec(), 0, None)), "not swept");
        kv.put("hello", b"1.0.0", None).unwrap();
        assert_eq!(kv.get("hello").as_deref(), Some(&b"1.0.0"[..]));
        assert_eq!(kept_of(&app, img.id), 2, "one row of each format");
    }
}
