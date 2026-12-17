// SPDX-License-Identifier: AGPL-3.0-only
//! Named heads share the same immutable repository version space.
use super::{MergePreview, Publish, Resolution, Result, Version};
use serde::{Deserialize, Serialize};

record!(Reference {
    name: String,
    kind: String,
    version: u64
});
record!(References {
    default_branch: String,
    refs: Vec<Reference>
});
record!(RefEdit {
    action: String,
    name: String,
    expected: u64,
    version: u64
});
record!(BranchPublish {
    branch: String,
    change: Publish
});
record!(BranchMerge {
    branch: String,
    version: u64,
    base: u64,
    request_id: String,
    resolutions: Vec<Resolution>
});

record!(BranchSelection {
    action:String,
    paths:Vec<String>,
    source:BranchMerge
});

pub trait Branches: Send + Sync {
    fn references(&self, repo: &str) -> Result<References>;
    fn edit_ref(&self, repo: &str, edit: &RefEdit) -> Result<References>;
    fn branch_publish(&self, repo: &str, input: &BranchPublish) -> Result<Version>;
    fn selection_preview(&self, repo: &str, input: &BranchSelection) -> Result<MergePreview>;
    fn select_changes(&self, repo: &str, input: &BranchSelection) -> Result<Version>;
    fn branch_preview(&self, repo: &str, input: &BranchMerge) -> Result<MergePreview>;
    fn branch_merge(&self, repo: &str, input: &BranchMerge) -> Result<Version>;
}
