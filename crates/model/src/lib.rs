// SPDX-License-Identifier: AGPL-3.0-only
//! Portable Files repository contract. Versions are local to a single repository.
use serde::{Deserialize, Serialize};

macro_rules! record {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $(pub $field: $ty),* }
    };
}
mod distribution;
pub use distribution::*;
mod source;
pub use source::*;
mod releases;
pub use releases::*;
mod fold;
pub use fold::*;
mod merge;
pub use merge::*;
mod standards;
pub use standards::*;
mod identity;
pub use identity::*;

record!(UploadInput {
    sha256: String,
    size: u64
});
record!(UploadStatus {
    id: String,
    sha256: String,
    size: u64,
    offset: u64
});
record!(Repo {
    name: String,
    head: u64,
    group: bool
});
record!(Create { name: String });
record!(Entry {
    path: String,
    sha256: String,
    size: u64
});
record!(Publish {base:u64,request_id:String,put:Vec<Entry>,delete:Vec<String>});
record!(Rollback {
    base: u64,
    request_id: String,
    target: u64
});
record!(Version {version:u64,created_at:i64,request_id:String,rollback_from:Option<u64>});
record!(Snapshot {version:u64,files:Vec<Entry>});
record!(Change {path:String,before:Option<Entry>,after:Option<Entry>});
record!(Revision {version:u64,entry:Option<Entry>});
record!(PlanInput {
    repo: String,
    base: u64,
    target: u64,
    request_id: String
});
record!(Preview { repo:String, base:u64, target:u64, request_id:String, changes:Vec<Change> });
record!(Plan { plan_id:String, expires_at:i64, preview:Preview, result:Option<Version> });
record!(Problem {
    r#type: String,
    title: String,
    status: u16,
    detail: String,
    request_id: String,
    code: String,
    message: String
});

impl Problem {
    pub fn new(status: u16, code: &str, message: String, request_id: String) -> Self {
        let title = match status {
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            410 => "Gone",
            413 => "Content Too Large",
            415 => "Unsupported Media Type",
            416 => "Range Not Satisfiable",
            422 => "Unprocessable Content",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            _ => "Request failed",
        };
        Self {
            r#type: "about:blank".to_string(),
            title: title.into(),
            status,
            code: code.into(),
            detail: message.clone(),
            message,
            request_id,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Policy(String),
    #[error("authentication required")]
    Unauthenticated,
    #[error("permission denied")]
    Forbidden,
    #[error("an approved rollback plan is required")]
    ApprovalRequired,
    #[error("not found")]
    NotFound,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("version conflict: current version is {0}")]
    Conflict(u64),
    #[error("request ID has already been used for a different operation")]
    Reused,
    #[error("repository already exists")]
    Exists,
    #[error("the reviewed plan has expired")]
    Expired,
    #[error("storage failure: {0}")]
    Internal(String),
}
pub type Result<T> = std::result::Result<T, Error>;
pub trait Repository: Send + Sync + 'static {
    fn preview(&self, input: &PlanInput) -> Result<Preview>;
    fn save_plan(&self, input: &PlanInput) -> Result<Plan>;
    fn plan(&self, id: &str) -> Result<Plan>;
    fn apply_plan(&self, id: &str) -> Result<Version>;
    fn create(&self, name: &str) -> Result<Repo>;
    fn repos(&self) -> Result<Vec<Repo>>;
    fn publish(&self, name: &str, op: &Publish) -> Result<Version>;
    fn rollback(&self, name: &str, op: &Rollback) -> Result<Version>;
    fn snapshot(&self, name: &str, version: Option<u64>) -> Result<Snapshot>;
    fn file(&self, name: &str, version: Option<u64>, path: &str) -> Result<Entry>;
    fn versions(&self, name: &str, before: Option<u64>, limit: u32) -> Result<Vec<Version>>;
    fn history(
        &self,
        name: &str,
        path: &str,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<Revision>>;
    fn diff(&self, name: &str, from: u64, to: u64) -> Result<Vec<Change>>;
    fn job(&self, name: &str, request_id: &str) -> Result<Version>;
}

/// Logical paths are relative names, not filesystem paths. Preserve Unicode
/// and spaces as provided so lookups do not silently change an object key.
pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.chars().any(|c| c.is_control() || c == '\\')
        && path
            .split('/')
            .all(|s| !matches!(s, "" | "." | "..") && s.len() <= 255)
}

pub fn valid_repo(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn valid_request_id(id: &str) -> bool {
    (1..=80).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_names_distinct() {
        assert!(valid_repo("ppa.1-main"));
        assert!(!valid_repo("a/b"));
        assert!(valid_path("릴리즈/empty + sample.txt"));
        assert!(valid_path("_notes.txt"));
        for name in ["", "a//b", "a/.", "a/..", "a/", "/a"] {
            assert!(!valid_path(name));
        }
    }
}
