// SPDX-License-Identifier: AGPL-3.0-only

//! Formats' own state of their repositories ([`Kv`]): the server keeps
//! it, and drops a repository's when the repository is deleted.
//!
//! Every format's is in one table, `format_state`: a row by format,
//! repository (its name) and key, with the value as the format gave it
//! (bytes, the server reads nothing in them) and the time it was put.
//! OCI keeps the blobs uploaded to a repository there, by their
//! digest's hex, with an empty value. No format asks for an expiry
//! yet: `expires` is left empty and nothing reads it.

use pkgpod_proto::host::Kv;
use rusqlite::params;

use crate::App;

/// Format `format`'s state, kept in the server's database.
pub(super) struct FormatState<'a> {
    pub(super) app: &'a App,
    pub(super) format: &'static str,
}

impl Kv for FormatState<'_> {
    fn has(&self, repo: &str, key: &str) -> bool {
        self.app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT 1 FROM format_state WHERE format = ?1 AND repo = ?2 AND key = ?3",
                    params![self.format, repo, key],
                    |_| Ok(()),
                )
            })
            .is_ok()
    }

    fn put(&self, repo: &str, key: &str, value: &[u8]) {
        let _ = self.app.db.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO format_state (format, repo, key, value, created)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![self.format, repo, key, value, pkgpod_base::now()],
            )
        });
    }
}

/// Drops every format's state of `repo` (it is deleted), so that one
/// made again under its name starts with none.
pub(crate) fn forget(app: &App, repo: &str) {
    let _ = app
        .db
        .write(|tx| tx.execute("DELETE FROM format_state WHERE repo = ?1", [repo]));
}

#[cfg(test)]
mod tests {
    use pkgpod_proto::host::Host;

    use crate::serving::proxy::tests::app;

    /// What a format puts is its own and its repository's, kept with its
    /// value and the time it was put, and goes when the repository is
    /// deleted, whatever the format.
    #[test]
    fn a_formats_state_is_its_repositorys_until_it_is_deleted() {
        let (_d, app) = app();
        let t0 = pkgpod_base::now();
        let (hex, other) = ("ab".repeat(32), "cd".repeat(32));
        let oci = app.kv("oci");
        assert!(!oci.has("img", &hex));
        oci.put("img", &hex, b"");
        oci.put("img", &hex, b"");
        assert!(oci.has("img", &hex));
        assert!(!oci.has("img", &other));
        assert!(!oci.has("other", &hex), "another repository's");
        // Every format's is kept, each apart.
        let conan = app.kv("conan");
        conan.put("other", &hex, b"hello");
        assert!(conan.has("other", &hex), "conan's state is kept too");
        assert!(!oci.has("other", &hex), "another format's");
        assert!(!conan.has("img", &hex), "another format's");
        conan.put("other", &hex, b"acme 1.0.0");
        conan.put("img", "hello", b"");
        oci.put("other", &hex, b"");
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
        super::forget(&app, "img");
        assert!(!oci.has("img", &hex), "a deleted repository's is gone");
        assert!(!conan.has("img", "hello"), "every format's");
        assert!(oci.has("other", &hex), "the others' stay");
        assert!(conan.has("other", &hex), "the others' stay");
    }
}
