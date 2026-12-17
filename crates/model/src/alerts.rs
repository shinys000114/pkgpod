// SPDX-License-Identifier: AGPL-3.0-only
//! Admin rules observe committed state. Trials never write signals or notices.
use super::Result;
use serde::{Deserialize, Serialize};

record!(AlertRule {
    id: String,
    revision: u64,
    enabled: bool,
    event: String,
    target: String,
    threshold: u64,
    recover: u64,
    delay: u64,
    repeat: u64,
    severity: String,
    action: String,
    owner: String
});
record!(AlertStatus {
    rule: AlertRule,
    target_id: u64,
    state: String,
    metric: u64,
    incident: u64,
    count: u64,
    first: i64,
    last: i64,
    sent: i64,
    muted_until: i64,
    reason: String,
    note: String,
    owner: String,
    signal: u64,
    reference: String
});
record!(AlertTrial {
    rule: AlertRule, samples: Vec<u64>, elapsed: u64
});
record!(AlertControl {
    id: String,
    revision: u64,
    incident: u64,
    action: String,
    owner: String,
    note: String,
    until: i64
});
record!(AlertNotice {
    seq: u64,
    created_at: i64,
    actor: String,
    action: String,
    delivery_id: String,
    status: AlertStatus
});
record!(AlertReport {
    rules: Vec<AlertStatus>, history: Vec<AlertNotice>, reviews: Vec<AlertNotice>
});

pub trait Alerts: Send + Sync {
    fn alerts(&self) -> Result<AlertReport>;
    fn alert_rule(&self, input: &AlertRule) -> Result<AlertStatus>;
    fn alert_trial(&self, input: &AlertTrial) -> Result<AlertReport>;
    fn alert_control(&self, input: &AlertControl) -> Result<AlertStatus>;
    fn alert_process(&self) -> Result<AlertReport>;
}
