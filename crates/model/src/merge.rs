// SPDX-License-Identifier: AGPL-3.0-only
//! Compare a pinned fork snapshot with its direct parent, then atomically
//! merge into that parent if its head is still the reviewed version.
use super::{Entry, Result, Version};
use serde::{Deserialize, Serialize};

record!(MergeInput {
    branch: String,
    version: u64,
    base: u64,
    request_id: String,
    resolutions: Vec<Resolution>
});
record!(Resolution {
    path: String,
    side: String
});
record!(MergeEntry {
    path: String,
    ancestor: Option<Entry>,
    current: Option<Entry>,
    incoming: Option<Entry>,
    side: String
});
record!(MergePreview {
    ancestor: u64,
    entries: Vec<MergeEntry>,
    conflicts: u64
});

pub trait Merges: Send + Sync {
    fn merge_preview(&self, repo: &str, input: &MergeInput) -> Result<MergePreview>;
    fn merge(&self, repo: &str, input: &MergeInput) -> Result<Version>;
}
