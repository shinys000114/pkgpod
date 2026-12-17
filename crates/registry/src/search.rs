// SPDX-License-Identifier: AGPL-3.0-only
//! Emit one row per package in the final publication, after group selection.
//! The HTTP handler filters and pages this immutable, name-ordered set.

use crate::Index;
use serde::{Deserialize, Serialize};

pub const NPM: &str = "-/v1/search";
pub const CARGO: &str = "api/v1/crates";
pub const LIMIT: usize = 16 << 20;

#[derive(Serialize, Deserialize)]
pub struct Row {
    pub name: String,
    pub version: String,
    pub description: String,
    pub keywords: Vec<String>,
}

impl Row {
    pub(crate) fn new<'a>(
        name: &str,
        version: &str,
        description: &str,
        keywords: impl Iterator<Item = &'a str>,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            description: description.chars().take(1024).collect(),
            keywords: keywords
                .take(32)
                .map(|k| k.chars().take(64).collect())
                .collect(),
        }
    }
}

pub(crate) fn save(index: &mut Index, path: String, mut rows: Vec<Row>) -> Result<(), String> {
    rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let data = serde_json::to_vec(&rows).map_err(|e| e.to_string())?;
    if data.len() > LIMIT {
        return Err("Search metadata exceeds 16 MiB".into());
    }
    index.assets.insert(path, data);
    Ok(())
}
