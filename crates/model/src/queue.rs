// SPDX-License-Identifier: AGPL-3.0-only
use super::Result;
use serde::{Deserialize, Serialize};

record!(SyncEdge {
    id: u64,
    on: String
});
record!(QueueInput {
    repo: String,
    version: u64,
    request_id: String,
    priority: u64,
    approval_required: bool,
    after: Vec<SyncEdge>
});
record!(QueueDecision { action: String });
record!(SyncAttempt {
    seq: u64,
    generation: u64,
    started_at: i64,
    ended_at: Option<i64>,
    state: String
});
record!(SyncParent {
    id: u64,
    repo: String,
    state: String,
    result_version: Option<u64>
});
record!(SyncJob {
    id: u64,
    input: QueueInput,
    owner: String,
    reviewer: String,
    queued_at: i64,
    state: String,
    generation: u64,
    result_version: Option<u64>,
    reason: String,
    ended_at: Option<i64>,
    parents: Vec<SyncParent>,
    attempts: Vec<SyncAttempt>
});

pub trait SyncQueue: Send + Sync {
    fn queue(&self, after: u64, limit: u64) -> Result<Vec<SyncJob>>;
    fn sync_job(&self, id: u64) -> Result<SyncJob>;
    fn enqueue(&self, input: QueueInput) -> Result<SyncJob>;
    fn decide(&self, id: u64, input: QueueDecision) -> Result<SyncJob>;
}
