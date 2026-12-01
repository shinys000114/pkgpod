// SPDX-License-Identifier: AGPL-3.0-only

//! Formats' own state of their repositories ([`Kv`]): the server keeps
//! it, and drops a repository's when the repository is deleted.
//!
//! Only OCI keeps any yet (the blobs uploaded to a repository), in
//! `oci_uploads` as before: a key is a digest's hex, `created` the time
//! it was put, and the value (OCI's is empty) is not stored. This is
//! the bridge to one `format_state` table of every format, which keeps
//! the value too; until it is there, another format's state is none.

use pkgpod_proto::host::Kv;
use rusqlite::params;

use crate::App;

/// Format `format`'s state, kept in the server's database.
pub(super) struct FormatState<'a> {
    pub(super) app: &'a App,
    pub(super) format: &'static str,
}

impl FormatState<'_> {
    /// Whether this format's state is kept (OCI's, in `oci_uploads`).
    fn kept(&self) -> bool {
        self.format == "oci"
    }
}

impl Kv for FormatState<'_> {
    fn has(&self, repo: &str, key: &str) -> bool {
        self.kept()
            && self
                .app
                .db
                .read(|c| {
                    c.query_row(
                        "SELECT 1 FROM oci_uploads WHERE repo = ?1 AND digest = ?2",
                        params![repo, key],
                        |_| Ok(()),
                    )
                })
                .is_ok()
    }

    fn put(&self, repo: &str, key: &str, _value: &[u8]) {
        if !self.kept() {
            return;
        }
        let _ = self.app.db.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO oci_uploads (repo, digest, created) VALUES (?1, ?2, ?3)",
                params![repo, key, pkgpod_base::now()],
            )
        });
    }
}

/// Drops every format's state of `repo` (it is deleted), so that one
/// made again under its name starts with none.
pub(crate) fn forget(app: &App, repo: &str) {
    let _ = app
        .db
        .write(|tx| tx.execute("DELETE FROM oci_uploads WHERE repo = ?1", [repo]));
}

#[cfg(test)]
mod tests {
    use pkgpod_proto::host::Host;

    use crate::serving::proxy::tests::app;

    /// What a format puts is its own and its repository's, and goes
    /// when the repository is deleted.
    #[test]
    fn a_formats_state_is_its_repositorys_until_it_is_deleted() {
        let (_d, app) = app();
        let (hex, other) = ("ab".repeat(32), "cd".repeat(32));
        let oci = app.kv("oci");
        assert!(!oci.has("img", &hex));
        oci.put("img", &hex, b"");
        oci.put("img", &hex, b"");
        assert!(oci.has("img", &hex));
        assert!(!oci.has("img", &other));
        assert!(!oci.has("other", &hex), "another repository's");
        // Another format's state is not OCI's.
        let conan = app.kv("conan");
        conan.put("other", &hex, b"hello");
        assert!(!oci.has("other", &hex), "another format's");
        oci.put("other", &hex, b"");
        super::forget(&app, "img");
        assert!(!oci.has("img", &hex), "a deleted repository's is gone");
        assert!(oci.has("other", &hex), "the others' stay");
    }
}
