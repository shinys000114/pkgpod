// SPDX-License-Identifier: AGPL-3.0-only
use super::Result;
use serde::{Deserialize, Serialize};

record!(CheckTool {
    name: String,
    kind: String,
    revision: u64,
    ttl: u64
});
record!(GatePolicy{channel:String,revision:u64,tools:Vec<CheckTool>});
record!(GateTarget {
    channel: String,
    bundle: String
});
record!(CheckRecord {
    channel: String,
    bundle: String,
    digest: String,
    policy: u64,
    tool: String,
    revision: u64,
    request_id: String,
    previous: u64,
    outcome: String,
    detail: String
});
record!(CheckStatus {
    tool: CheckTool,
    sequence: u64,
    outcome: String,
    detail: String,
    actor: String,
    created_at: i64,
    expires_at: i64,
    request_id: String
});
record!(GateReport{channel:String,bundle:String,digest:String,policy:u64,decision:String,checks:Vec<CheckStatus>});

pub trait Gates: Send + Sync {
    fn gate_policy(&self, name: &str) -> Result<GatePolicy>;
    fn set_gate(&self, input: &GatePolicy) -> Result<GatePolicy>;
    fn check_result(&self, sequence: u64) -> Result<CheckRecord>;
    fn gate_report(&self, input: &GateTarget) -> Result<GateReport>;
    fn record_check(&self, input: &CheckRecord) -> Result<CheckStatus>;
}
