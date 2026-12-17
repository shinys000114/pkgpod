// SPDX-License-Identifier: AGPL-3.0-only
//! Operators opt individual releases in. Public names and notes are explicit.
use super::{Distribution, Entry, Result};
use serde::{Deserialize, Serialize};

record!(CenterItem {
    label: String,
    stage: String,
    platform: String,
    architecture: String,
    notes: String,
    repo: String,
    version: u64,
    generation: String,
    path: String,
    bundle: String,
    channel: String
});
record!(CenterPage {
    id: String, revision: u64, project: String, title: String,
    visibility: String, host: String, mount: String, items: Vec<CenterItem>
});

// The internal rendering model must never be serialized for public visitors.
pub struct CenterListing {
    pub title: String,
    pub items: Vec<CenterResource>,
}
pub struct CenterResource {
    pub item: CenterItem,
    pub file: Option<Entry>,
    pub release: Option<Distribution>,
    pub recommended: bool,
}

pub trait Centers: Send + Sync {
    fn centers(&self) -> Result<Vec<CenterPage>>;
    fn center_save(&self, page: &CenterPage) -> Result<CenterPage>;
    fn internal_center(&self, id: &str) -> Result<CenterListing>;
    fn public_center(&self, host: &str, mount: &str) -> Result<Option<CenterListing>>;
}
