// SPDX-License-Identifier: AGPL-3.0-only
//! Instance-level changes with single-use, restart-safe receipts.
use super::{Distribution, Entry, Result, SourceInput};
use serde::{Deserialize, Serialize};

record!(OperationInput {
    action: String,
    target: String,
    base: u64,
    subject: String,
    request_id: String
});
record!(OperationPreview {
    input: OperationInput,
    previous: String,
    digest: String,
    policy: String,
    summary: String
});
record!(OperationResult {
    version: u64,
    applied_at: i64,
    actor: String
});
record!(OperationPlan {
    plan_id: String,
    requester: String,
    expires_at: i64,
    preview: OperationPreview,
    result: Option<OperationResult>
});

record!(WebhookEvent {
    seq: u64,
    delivery_id: String,
    event: String,
    created_at: i64,
    state: String,
    attempts: u64,
    next_attempt: Option<i64>,
    delivered_at: Option<i64>
});
record!(WebhookAttempt {
    attempt: u64,
    started_at: i64,
    finished_at: Option<i64>,
    status: Option<u16>
});
record!(WebhookDetail {
    delivery: WebhookEvent,
    payload: String,
    history: Vec<WebhookAttempt>
});
record!(WebhookRetry {
    expected_attempt: u64
});

pub trait Webhooks: Send + Sync {
    fn webhook_events(&self, after: u64, limit: u32) -> Result<Vec<WebhookEvent>>;
    fn webhook_detail(&self, id: &str) -> Result<WebhookDetail>;
    fn webhook_retry(&self, id: &str, expected_attempt: u64) -> Result<WebhookEvent>;
}

/// Prepared inside the server only. No caller-supplied file inventory.
#[derive(Serialize, Deserialize)]
pub struct PreparedSync {
    pub input: SourceInput,
    pub release: Distribution,
    pub files: Vec<Entry>,
    pub entries: Vec<Entry>,
}

pub trait Operations: Send + Sync {
    fn operation_pending(&self) -> Result<Vec<OperationPlan>>;
    fn operation_reject(&self, id: &str) -> Result<OperationPlan>;
    fn operation_preview(&self, input: &OperationInput) -> Result<OperationPreview>;
    fn operation_save(&self, input: &OperationInput) -> Result<OperationPlan>;
    fn operation_plan(&self, id: &str) -> Result<OperationPlan>;
    fn operation_source(&self, id: &str) -> Result<Option<SourceInput>>;
    fn operation_group(&self, id: &str) -> Result<Option<super::GroupInput>>;
    fn operation_publish_group(
        &self,
        id: &str,
        group: &super::Group,
        entries: &[Entry],
    ) -> Result<OperationPlan>;
    fn operation_apply(&self, id: &str, sync: Option<&PreparedSync>) -> Result<OperationPlan>;
}
