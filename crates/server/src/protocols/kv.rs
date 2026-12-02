// SPDX-License-Identifier: AGPL-3.0-only

//! Formats' own state of their repositories ([`Kv`]): the server keeps
//! it, each repository's for as long as that repository lives.
//!
//! Every format's is in one table, `format_state`: a row by format,
//! repository (its id) and key, with the value as the format gave it
//! (bytes, the server reads nothing in them) and the time it was put.
//! OCI keeps the blobs uploaded to a repository there, by their
//! digest's hex, with an empty value. No format asks for an expiry
//! yet: `expires` is left empty and nothing reads it.
//!
//! Rows are by the repository's id, which the engine gives no other
//! repository, a deleted one's neither, and go with the repository (the
//! database drops them with its row). A format's handle is of the
//! repository its request found: a put that comes after that one was
//! deleted (an upload begun before) lands nowhere, though one of the
//! same name was made meanwhile.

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
                    "SELECT 1 FROM format_state WHERE repo = ?1 AND format = ?2 AND key = ?3",
                    params![self.id, self.format, key],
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
                     WHERE EXISTS (SELECT 1 FROM repos WHERE id = ?2)",
                    params![self.format, self.id, key, value, pkgpod_base::now()],
                )
            })
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("{} was deleted", self.repo));
        }
        Ok(())
    }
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
        // Deleted: every format's is gone with it.
        app.engine.delete_repo("img").unwrap();
        assert_eq!(kept_of(&app, img.id), 0, "a deleted repository's is gone");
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
        assert!(late.put(&hex, b"").is_err(), "the repository is deleted");
        let new = make(&app, "img").unwrap();
        assert!(late.put(&hex, b"").is_err(), "the old one is still deleted");
        assert!(!late.has(&hex2), "the old one holds nothing");
        let now = app.kv("oci", &new);
        assert!(
            !now.has(&hex),
            "a put after the delete is not the new one's"
        );
        assert_eq!(kept_of(&app, old.id), 0);
        assert_ne!(new.id, old.id, "an id names one repository");
        // The new one's own puts land.
        now.put(&hex2, b"").unwrap();
        assert!(now.has(&hex2));
        assert!(!late.has(&hex2), "the old one holds nothing still");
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
        app.kv("oci", &old).put(&hex, b"").unwrap();
        app.kv("conan", &old).put("hello", b"acme").unwrap();
        assert_eq!(kept_of(&app, old.id), 2);
        app.engine.delete_repo("img").unwrap();
        assert_eq!(kept_of(&app, old.id), 0, "gone with its repository");
        let new = make(&app, "img").unwrap();
        assert!(!app.kv("oci", &new).has(&hex), "the deleted one's");
        assert!(!app.kv("conan", &new).has("hello"), "the deleted one's");
        app.kv("oci", &new).put(&hex, b"").unwrap();
        assert!(make(&app, "img").is_err(), "img is there");
        assert!(app.kv("oci", &new).has(&hex), "the live one's stays");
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
}
