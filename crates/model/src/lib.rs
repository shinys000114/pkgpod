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
mod branding;
pub use branding::*;
mod expiry;
pub use expiry::*;
mod directory;
pub use directory::*;
mod downloads;
pub use downloads::*;
pub mod dsc;

mod alerts;
pub use alerts::*;
mod requests;
pub use requests::*;
mod refs;
mod trash;
pub use refs::*;
pub use trash::*;

mod addresses;
pub use addresses::*;
mod centers;
pub use centers::*;
mod github;
pub use github::*;
mod delegation;
pub use delegation::*;
mod package;
pub use package::*;
mod projects;
pub use projects::*;
mod audit;
mod gates;
mod jobs;
pub use audit::*;
pub use gates::*;
pub use jobs::*;
mod operations;
pub use operations::*;
mod distribution;
pub use distribution::*;
mod queue;
pub use queue::*;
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

record!(UploadLimits {
    object_bytes:u64,file_bytes:u64,chunk_bytes:u64,publish_json_bytes:u64,
    changes:u64,idle_seconds:u64,checkpoint_seconds:u64,
    registry_bytes:u64,registry_files:u64,registry_formats:Vec<String>,
    metadata_bytes:u64,oci_layer_bytes:u64,oci_manifest_bytes:u64
});
record!(StartupEntry {
    name: String,
    format: String,
    environment: String,
    saved: Option<String>,
    active: Option<String>,
    next: Option<String>,
    source: String,
    active_source: Option<String>,
    changed: bool,
    overridden: Vec<String>,
    applies: String
});
record!(StartupReport {
    config: String,
    config_source: String,
    present: bool,
    check: String,
    error: Option<String>,
    settings: Vec<StartupEntry>,
    management: Option<String>,
    distribution: Option<String>
});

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
pub const REPOSITORY_FORMATS: &[&str] = &[
    "files",
    "deb",
    "rpm",
    "apk",
    "arch",
    "ipk",
    "oci",
    "pypi",
    "npm",
    "cargo",
    "maven",
    "go",
    "gems",
    "nuget",
    "composer",
    "pub",
    "cran",
    "conda",
    "helm",
    "terraform",
    "galaxy",
    "conan",
    "swift",
];

record!(PublishedQuery {
    name: String, directory: String, after: String, generation: Option<String>
});
record!(PublishedItem {
    path: String,
    sha256: String,
    size: u64
});
record!(PublishedPage {
    directory: String, generation: String, items: Vec<PublishedItem>, more: bool
});
record!(RepositoryProfile {
    name: String, format: String, mode: String, browse: bool, revision: u64,
    published: Option<String>, version: Option<u64>
});
record!(ProfileInput {
    name: String, format: String, browse: bool, expected_revision: Option<u64>
});
record!(Repo {
    name: String,
    head: u64,
    group: bool
});
// Directory-only access never implies a repository-wide permission.
record!(RepositoryContext {
    session: Session,
    repo: Repo,
    profile: Option<RepositoryProfile>,
    access: Option<Access>,
    settings: Option<Settings>,
    paths: Option<Vec<PathGrant>>
});
record!(Create { name: String });
record!(Entry {
    path: String,
    sha256: String,
    size: u64
});
record!(Publish {base:u64,request_id:String,put:Vec<Entry>,delete:Vec<String>});
record!(Restore {
    base: u64,
    request_id: String,
    target: u64,
    path: String,
    delete: bool
});

impl Restore {
    /// A trailing slash selects a subtree. A bare slash selects all paths.
    pub fn validate(&self) -> Result<()> {
        if !valid_request_id(&self.request_id)
            || (self.path != "/" && !valid_path(self.path.strip_suffix('/').unwrap_or(&self.path)))
            || (self.delete && !self.path.ends_with('/'))
        {
            return Err(Error::Invalid(
                "expected a file or directory ending in / and a request ID".into(),
            ));
        }
        Ok(())
    }

    pub fn includes(&self, path: &str) -> bool {
        self.path == "/"
            || if self.path.ends_with('/') {
                path.starts_with(&self.path)
            } else {
                path == self.path
            }
    }
}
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
            429 => "Too Many Requests",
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
    #[error("Request limit reached. Retry in the next minute.")]
    RateLimited,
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
    #[error("Stored check result {sequence} could not be decoded ({reason})")]
    CheckEvidence { sequence: u64, reason: &'static str },
    #[error("stored check read failed: {0}")]
    CheckRead(String),
    #[error("storage failure: {0}")]
    Internal(String),
}
pub type Result<T> = std::result::Result<T, Error>;

/// Maximum streamed Files object size. Format-specific parsing limits are separate.
pub const MAX_FILE_BYTES: u64 = 10 << 30;
/// Maximum number of file changes in one publication.
pub const MAX_PUBLISH_CHANGES: usize = 1000;
/// Maximum encoded management JSON request size, including the envelope.
pub const MAX_JSON_BYTES: usize = 2 << 20;

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SearchMode {
    #[default]
    Contains,
    Exact,
    Prefix,
}

/// All filters apply before the visible row limit. The cursor is exclusive.
pub enum FileMatch<'a> {
    Search(SearchMode, &'a str),
    /// Case-sensitive substring of the path, used by MCP.
    Literal(&'a str),
    /// Lowercase substring of either path or digest, used by the console.
    Browse(&'a str),
}

pub trait Repository: Send + Sync + 'static {
    fn preview(&self, input: &PlanInput) -> Result<Preview>;
    fn save_plan(&self, input: &PlanInput) -> Result<Plan>;
    fn plan(&self, id: &str) -> Result<Plan>;
    fn apply_plan(&self, id: &str) -> Result<Version>;
    fn create(&self, name: &str) -> Result<Repo>;
    fn published_page(&self, query: &PublishedQuery) -> Result<PublishedPage>;
    /// Discovery for full-repository readers. Path grants alone do not qualify.
    fn readable_profiles(&self) -> Result<Vec<RepositoryProfile>>;
    fn profiles(&self) -> Result<Vec<RepositoryProfile>>;
    fn save_profile(&self, input: &ProfileInput) -> Result<RepositoryProfile>;
    /// Current session and selected repository, evaluated together.
    fn repository_context(&self, name: &str) -> Result<RepositoryContext>;
    fn repos(&self) -> Result<Vec<Repo>>;
    fn named_repo(&self, name: &str) -> Result<Vec<Repo>>;
    fn publish(&self, name: &str, op: &Publish) -> Result<Version>;
    fn restore(&self, name: &str, op: &Restore) -> Result<Version>;
    fn rollback(&self, name: &str, op: &Rollback) -> Result<Version>;
    fn snapshot(&self, name: &str, version: Option<u64>) -> Result<Snapshot>;
    /// Ordered visible paths. Contains expects a lowercased term and also matches digest prefixes.
    fn search_snapshot(
        &self,
        name: &str,
        version: Option<u64>,
        term: &str,
        mode: SearchMode,
        limit: usize,
    ) -> Result<Snapshot> {
        self.file_window(name, version, FileMatch::Search(mode, term), "", limit)
    }
    fn file_window(
        &self,
        name: &str,
        version: Option<u64>,
        filter: FileMatch<'_>,
        after: &str,
        limit: usize,
    ) -> Result<Snapshot>;
    fn file(&self, name: &str, version: Option<u64>, path: &str) -> Result<Entry>;
    fn versions(&self, name: &str, before: Option<u64>, limit: u32) -> Result<Vec<Version>>;
    fn history(
        &self,
        name: &str,
        path: &str,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<Revision>>;
    fn diff(&self, name: &str, from: u64, to: u64) -> Result<Vec<Change>> {
        self.diff_page(name, from, to, None, None)
    }
    fn diff_page(
        &self,
        name: &str,
        from: u64,
        to: u64,
        after: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<Change>>;
    fn jobs(&self, name: &str, kind: JobKind, before: Option<u64>, limit: u32) -> Result<JobPage>;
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
