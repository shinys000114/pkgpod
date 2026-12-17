// SPDX-License-Identifier: AGPL-3.0-only
use super::{Entry, Result, Version};
use serde::{Deserialize, Serialize};

record!(FileRequestInput {
    title:String, description:String, directory:String, recipient:Option<String>,
    ttl:u64, max_files:u64, max_file_bytes:u64, max_total_bytes:u64, retain_seconds:u64
});
record!(FileRequest {
    id:String, input:FileRequestInput, owner:String, expires_at:i64, closed_at:Option<i64>,
    accepting:bool, reserved:u64, reserved_bytes:u64, pending:u64, pending_bytes:u64
});
record!(IssuedRequest {
    request: FileRequest,
    path: String
});
record!(UploadInvitation {
    title: String,
    description: String,
    expires_at: i64,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_files: u64,
    chunk_bytes: u64
});
record!(SubmitFile {
    key: String,
    name: String,
    sha256: String,
    size: u64
});
record!(FileReceipt {
    id: String,
    state: String,
    offset: u64,
    size: u64,
    sha256: String
});
record!(SubmissionStatus {
    id: String,
    state: String
});
record!(Submission {
    id:String, file:Entry, state:String, received_at:Option<i64>, version:Option<u64>,
    conflict:bool, policy:String
});
record!(Inbox {request:FileRequest, head:u64, submissions:Vec<Submission>});
record!(ReviewFiles {request_id:String, base:u64, approve:bool, ids:Vec<String>});
record!(FileDecision {count:u64, version:Option<Version>});

pub trait FileRequests: Send + Sync {
    fn issue_request(
        &self,
        repo: &str,
        id: &str,
        digest: &str,
        input: &FileRequestInput,
    ) -> Result<FileRequest>;
    fn file_requests(&self, repo: &str) -> Result<Vec<FileRequest>>;
    fn inbox(&self, repo: &str, id: &str) -> Result<Inbox>;
    fn close_request(&self, repo: &str, id: &str) -> Result<FileRequest>;
    fn review_files(&self, repo: &str, id: &str, review: &ReviewFiles) -> Result<FileDecision>;
}
