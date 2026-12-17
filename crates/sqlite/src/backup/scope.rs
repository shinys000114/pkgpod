// SPDX-License-Identifier: AGPL-3.0-only
//! The catalog and key set always describe one complete point in time.
//! A scope changes only which immutable bodies travel with it.
use super::Checked;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Full,
    Metadata,
    ExcludeProxy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub mode: Mode,
    pub repositories: Vec<String>,
}

impl Scope {
    pub(super) fn full(&self) -> bool {
        self.mode == Mode::Full && self.repositories.is_empty()
    }

    pub(super) fn validate(&self, db: &Connection) -> Checked<()> {
        if self.mode == Mode::Metadata && !self.repositories.is_empty() {
            return Err("metadata mode never includes bodies; remove --repo".into());
        }
        let mut seen = std::collections::HashSet::new();
        for name in &self.repositories {
            if !pkgpod_model::valid_repo(name) || !seen.insert(name) {
                return Err(format!("invalid or repeated backup repository: {name}").into());
            }
            if !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM repositories WHERE name=?1)",
                [name],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(format!("unknown backup repository: {name}").into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub scope: Scope,
    pub external_objects: u64,
    pub external_bytes: u64,
    pub refetchable_objects: u64,
    pub refetchable_bytes: u64,
}

impl Coverage {
    pub(super) fn record(&mut self, size: u64, proxy: bool) -> Checked<()> {
        let (n, bytes) = if proxy {
            (&mut self.refetchable_objects, &mut self.refetchable_bytes)
        } else {
            (&mut self.external_objects, &mut self.external_bytes)
        };
        *n += 1;
        *bytes = bytes
            .checked_add(size)
            .ok_or("omitted object size overflow")?;
        Ok(())
    }
}
