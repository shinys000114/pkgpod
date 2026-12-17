// SPDX-License-Identifier: AGPL-3.0-only
//! Administrator-controlled expiry and non-destructive retention previews.
use super::Result;
use serde::{Deserialize, Serialize};

record!(ExpiryInput {
    action: String,
    repo: String,
    branch: String,
    expected_version: u64,
    expires_at: i64,
    id: u64,
    reason: String
});
record!(Expiry {
    id: u64,
    repo: String,
    branch: String,
    version: u64,
    expires_at: i64,
    state: String,
    reason: String,
    eligible_at: i64
});
record!(RetentionRule {
    branch: String,
    path: String,
    keep_last: u64,
    keep_days: u64,
    revision: u64
});
record!(RetentionDecision {
    version: u64,
    created_at: i64,
    keep: bool,
    reason: String,
    body_required: bool
});

pub trait Lifecycle: Send + Sync {
    fn expiries(&self) -> Result<Vec<Expiry>>;
    fn expiry(&self, input: &ExpiryInput) -> Result<Vec<Expiry>>;
    fn retention_rules(&self, repo: &str) -> Result<Vec<RetentionRule>>;
    fn set_retention(&self, repo: &str, input: &RetentionRule) -> Result<RetentionRule>;
    fn preview_retention(
        &self,
        repo: &str,
        input: &RetentionRule,
    ) -> Result<Vec<RetentionDecision>>;
}
