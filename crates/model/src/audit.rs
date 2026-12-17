// SPDX-License-Identifier: AGPL-3.0-only
//! Version one of the publication audit chain and its portable export.
use super::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

record!(AuditPoint {
    seq: u64,
    digest: String
});
record!(AuditReport {
    anchor: AuditPoint,
    head: AuditPoint,
    keep_days: u64
});
record!(AuditEntry {
    seq:u64, created_at:i64, repo:String, request_id:String,
    requester:Option<String>, plan_id:Option<String>, approvers:Vec<String>,
    previous:u64, version:u64, rollback_from:Option<u64>, event_id:Option<u64>,
    digest:String
});
record!(AuditPage { report:AuditReport, entries:Vec<AuditEntry> });
record!(AuditPolicy { keep_days: u64 });
record!(AuditPreview {
    keep_days: u64,
    previous_days: u64,
    anchor: AuditPoint,
    through: AuditPoint
});

impl AuditEntry {
    /// SHA256 over compact UTF-8 JSON. Use an array to freeze field order
    /// independently of object key ordering and external field names.
    pub fn checksum(&self, preceding: &str) -> String {
        let bytes = serde_json::to_vec(&(
            "pkgpod.audit.v1",
            preceding,
            self.seq,
            self.created_at,
            &self.repo,
            &self.request_id,
            &self.requester,
            &self.plan_id,
            &self.approvers,
            self.previous,
            self.version,
            self.rollback_from,
            self.event_id,
        ))
        .expect("audit fields serialize without custom types");
        hex::encode(Sha256::digest(bytes))
    }
}

impl AuditPoint {
    pub fn advance(&mut self, row: &AuditEntry) -> Result<()> {
        if self.seq.checked_add(1) != Some(row.seq) || row.checksum(&self.digest) != row.digest {
            return Err(Error::Policy(format!(
                "Audit chain mismatch after record {}",
                self.seq
            )));
        }
        self.seq = row.seq;
        self.digest.clone_from(&row.digest);
        Ok(())
    }
}

pub trait Audit: Send + Sync {
    fn audit_report(&self) -> Result<AuditReport>;
    fn audit_page(&self, after: Option<u64>, through: Option<u64>, limit: u64)
    -> Result<AuditPage>;
    fn audit_preview(&self, days: u64) -> Result<AuditPreview>;
    fn audit_apply(&self, input: &AuditPreview) -> Result<AuditReport>;
}
