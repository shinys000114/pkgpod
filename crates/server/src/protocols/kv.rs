// SPDX-License-Identifier: AGPL-3.0-only

//! Formats' own state of their repositories ([`Kv`]): the server keeps
//! it, each repository's for as long as that repository lives.
//!
//! Every format's is in one table, `format_state`: a row by format,
//! repository (its name) and key, with the value as the format gave it
//! (bytes, the server reads nothing in them) and the time it was put.
//! OCI keeps the blobs uploaded to a repository there, by their
//! digest's hex, with an empty value. No format asks for an expiry
//! yet: `expires` is left empty and nothing reads it.
//!
//! Rows are by name, but a format's handle is of one repository, the
//! one its request found (its id, which the engine gives no other while
//! the server runs): it reads and puts rows only while that repository
//! is there. So a put that comes after the repository was deleted (an
//! upload begun before) lands nowhere, though one of the same name was
//! made meanwhile. The rows go when the repository is deleted; if that
//! fails, they are dropped before a repository of that name is made.

use pkgpod_proto::host::Kv;
use rusqlite::params;

use crate::App;

/// Format `format`'s state of one repository, kept in the server's
/// database.
pub(super) struct FormatState<'a> {
    pub(super) app: &'a App,
    pub(super) format: &'static str,
    /// The repository, as the request found it: its id and name.
    pub(super) id: i64,
    pub(super) repo: String,
}

impl Kv for FormatState<'_> {
    fn has(&self, key: &str) -> bool {
        self.app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT 1 FROM format_state WHERE repo = ?1 AND format = ?2 AND key = ?3
                     AND EXISTS (SELECT 1 FROM repos WHERE id = ?4 AND name = ?1)",
                    params![self.repo, self.format, key, self.id],
                    |_| Ok(()),
                )
            })
            .is_ok()
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), String> {
        // One statement, so the repository is there when the row goes in
        // (writes are one at a time: a delete is before or after it).
        let n = self
            .app
            .db
            .write(|tx| {
                tx.execute(
                    "INSERT OR REPLACE INTO format_state (format, repo, key, value, created)
                     SELECT ?1, ?2, ?3, ?4, ?5
                     WHERE EXISTS (SELECT 1 FROM repos WHERE id = ?6 AND name = ?2)",
                    params![
                        self.format,
                        self.repo,
                        key,
                        value,
                        pkgpod_base::now(),
                        self.id
                    ],
                )
            })
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("{} was deleted", self.repo));
        }
        Ok(())
    }
}

/// Drops every format's state kept under `repo`'s name, unless a
/// repository of that name is there: when it is deleted, and again
/// before one of that name is made (what a delete whose drop failed
/// left is not the new one's). The server makes and deletes
/// repositories one at a time ([`App::create_repo`]), so neither comes
/// between the other's steps.
pub(crate) fn forget(app: &App, repo: &str) -> crate::Result<()> {
    app.db.write(|tx| {
        tx.execute(
            "DELETE FROM format_state WHERE repo = ?1
             AND NOT EXISTS (SELECT 1 FROM repos WHERE name = ?1)",
            [repo],
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::{Kind, NewRepo, RepoInfo};
    use pkgpod_proto::host::Host;
    use serde_json::json;

    use crate::App;
    use crate::serving::proxy::tests::app;

    fn make(app: &App, name: &str) -> crate::Result<RepoInfo> {
        app.create_repo(
            NewRepo {
                name: name.into(),
                format: "oci".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            },
            "test",
        )
    }

    /// The rows kept under `repo`'s name, whatever the format.
    fn kept_under(app: &App, repo: &str) -> i64 {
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

    /// What a format puts is its own and its repository's, kept with its
    /// value and the time it was put, and goes when the repository is
    /// deleted, whatever the format.
    #[test]
    fn a_formats_state_is_its_repositorys_until_it_is_deleted() {
        let (_d, app) = app();
        let (img, other) = (make(&app, "img").unwrap(), make(&app, "other").unwrap());
        let t0 = pkgpod_base::now();
        let (hex, hex2) = ("ab".repeat(32), "cd".repeat(32));
        let oci = app.kv("oci", &img);
        assert!(!oci.has(&hex));
        oci.put(&hex, b"").unwrap();
        oci.put(&hex, b"").unwrap();
        assert!(oci.has(&hex));
        assert!(!oci.has(&hex2));
        assert!(!app.kv("oci", &other).has(&hex), "another repository's");
        // Every format's is kept, each apart.
        let conan = app.kv("conan", &other);
        conan.put(&hex, b"hello").unwrap();
        assert!(conan.has(&hex), "conan's state is kept too");
        assert!(!app.kv("oci", &other).has(&hex), "another format's");
        assert!(!app.kv("conan", &img).has(&hex), "another format's");
        conan.put(&hex, b"acme 1.0.0").unwrap();
        app.kv("conan", &img).put("hello", b"").unwrap();
        app.kv("oci", &other).put(&hex, b"").unwrap();
        // One row a key, the value last put, no expiry.
        type Row = (String, String, String, Vec<u8>, i64, Option<i64>);
        let rows: Vec<Row> = app
            .db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT format, repo, key, value, created, expires FROM format_state
                     ORDER BY format, repo, key",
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
                ("conan", "img", "hello", &b""[..]),
                ("conan", "other", &hex, b"acme 1.0.0"),
                ("oci", "img", &hex, b""),
                ("oci", "other", &hex, b""),
            ]
        );
        let t1 = pkgpod_base::now();
        for (.., created, expires) in &rows {
            assert!((t0..=t1).contains(created), "{created}");
            assert_eq!(*expires, None);
        }
        // Deleted (as the API does): every format's is gone.
        app.engine.delete_repo("img").unwrap();
        super::forget(&app, "img").unwrap();
        assert_eq!(kept_under(&app, "img"), 0, "a deleted repository's is gone");
        assert!(!oci.has(&hex));
        assert!(app.kv("oci", &other).has(&hex), "the others' stay");
        assert!(conan.has(&hex), "the others' stay");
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
        let late = app.kv("oci", &old);
        let (hex, hex2) = ("ab".repeat(32), "cd".repeat(32));
        late.put(&hex2, b"").unwrap();
        app.engine.delete_repo("img").unwrap();
        super::forget(&app, "img").unwrap();
        assert!(late.put(&hex, b"").is_err(), "the repository is deleted");
        let new = make(&app, "img").unwrap();
        assert!(late.put(&hex, b"").is_err(), "the old one is still deleted");
        assert!(!late.has(&hex2), "the old one holds nothing");
        let now = app.kv("oci", &new);
        assert!(
            !now.has(&hex),
            "a put after the delete is not the new one's"
        );
        assert_eq!(kept_under(&app, "img"), 0);
        assert_ne!(new.id, old.id, "an id names one repository");
        // The new one's own puts land, and a forget from the old one's
        // delete coming late leaves them.
        now.put(&hex2, b"").unwrap();
        super::forget(&app, "img").unwrap();
        assert!(now.has(&hex2));
        assert!(!late.has(&hex2), "the old one holds nothing still");
    }

    /// Rows a deleted repository left (its forget failed) do not count
    /// for one made again under its name: making it drops them first.
    /// Making a repository whose name is taken drops nothing.
    #[test]
    fn rows_a_failed_forget_left_are_not_a_new_repositorys() {
        let (_d, app) = app();
        let old = make(&app, "img").unwrap();
        let hex = "ab".repeat(32);
        app.kv("oci", &old).put(&hex, b"").unwrap();
        // Deleted, its forget failed.
        app.engine.delete_repo("img").unwrap();
        assert_eq!(kept_under(&app, "img"), 1);
        let new = make(&app, "img").unwrap();
        assert!(
            !app.kv("oci", &new).has(&hex),
            "the deleted one's is not its"
        );
        assert_eq!(
            kept_under(&app, "img"),
            0,
            "dropped when img was made again"
        );
        app.kv("oci", &new).put(&hex, b"").unwrap();
        assert!(make(&app, "img").is_err(), "img is there");
        assert!(app.kv("oci", &new).has(&hex), "the live one's stays");
    }
}
