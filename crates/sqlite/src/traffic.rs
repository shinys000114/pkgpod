// SPDX-License-Identifier: AGPL-3.0-only
//! Attribute transfer limits without changing session or publication checks.
use crate::{Database, access, storage};
use pkgpod_model::Result;
use rusqlite::{OptionalExtension, params};

impl Database {
    pub fn transfer_identity(&self) -> Result<(String, Vec<String>)> {
        self.read(|db| {
            let name = access::session(db, &self.actor)?.name;
            let teams = db
                .prepare_cached("SELECT team FROM team_members WHERE member=?1")
                .map_err(storage)?
                .query_map([&name], |row| row.get(0))
                .map_err(storage)?
                .collect::<rusqlite::Result<_>>()
                .map_err(storage)?;
            Ok((name, teams))
        })
    }

    pub fn public_transfer_repo(
        &self,
        host: &str,
        path: &str,
        sha: &str,
    ) -> Result<Option<String>> {
        self.read(|db| {
            let (host, path, _) = crate::addresses::resolve(db, host, path)?;
            db.query_row(
                "SELECT r.name FROM release_files f JOIN releases d ON d.id=f.release
             JOIN repositories r ON d.repo=r.id
             WHERE coalesce(f.key_host,d.host)=?1 AND f.path=?2 AND f.sha256=?3
             ORDER BY d.active DESC,d.id DESC LIMIT 1",
                params![host, path, sha],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)
        })
    }

    pub fn share_transfer_repo(&self, digest: &str) -> Result<String> {
        self.read(|db| {
            db.query_row(
                "SELECT r.name FROM shares s JOIN repositories r ON r.id=s.repo WHERE s.digest=?1",
                [digest],
                |row| row.get(0),
            )
            .map_err(storage)
        })
    }
}
