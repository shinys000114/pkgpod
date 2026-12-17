// SPDX-License-Identifier: AGPL-3.0-only
use super::Result;
use serde::{Deserialize, Serialize};
#[derive(Clone)]
pub enum Actor {
    Development,
    Session(String),
    Delegated(String),
    /// A validated OAuth subject mapped by the administrator for remote MCP.
    Mcp {
        name: String,
        expires_at: i64,
    },
}

record!(Session {
    name: String,
    admin: bool,
    dev: bool
});
// Keep the login, session, team and grant wire formats unchanged.
record!(RequestContext {
    name: String,
    account_role: String,
    request_role: String,
    token_role: Option<String>,
    repo: Option<String>,
    rights: Option<Access>
});
record!(People {
    users: Vec<User>,
    teams: Vec<Team>,
    repositories: Vec<RepositoryRoles>
});
record!(RepositoryRoles {
    repo: String,
    kind: String,
    archived: bool,
    direct_upload: bool,
    write_target: String,
    group_upload: String,
    grants: Vec<GrantDetails>
});
record!(GrantDetails {
    grant: Grant,
    rights: Access,
    permanent_delete: bool,
    change_approval: bool
});
record!(OkResult { ok: bool });
record!(PasskeyInfo {
    id: String,
    label: String,
    created_at: i64
});
record!(User {
    name: String,
    admin: bool,
    enabled: bool
});
record!(Enabled { enabled: bool });
record!(Team {name:String,members:Vec<String>});
record!(Members {members:Vec<String>});
record!(Access {
    read: bool,
    publish: bool,
    maintain: bool,
    release: bool,
    approve: bool,
    manage: bool,
    permanent_delete: bool,
    unprotect: bool,
    approval_required: bool
});
record!(Grant {
    subject: String,
    name: String,
    role: String
});
record!(Grants {grants:Vec<Grant>});
record!(PathGrant {
    subject: String,
    name: String,
    prefix: String,
    role: String
});
record!(PathRules {revision:u64,grants:Vec<PathGrant>});
record!(Policy {
    approval_required: bool
});
record!(Review {requester:String,approvers:Vec<String>,required:bool,approved:bool});
record!(TokenInfo {
    id: String,
    repo: String,
    role: String,
    expires_at: i64
});
record!(TokenInput {
    repo: String,
    role: String,
    ttl_seconds: u32
});
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub name: String,
    pub password: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    pub name: String,
    pub password: String,
    pub admin: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    pub token: String,
    pub expires_at: i64,
}

record!(ServiceInput {
    kind: String,
    owner_type: String,
    owner: String,
    repo: String,
    role: String,
    expires_at: i64,
    enabled: bool,
    revision: u64
});
record!(ServiceAccount {
    name: String,
    config: ServiceInput,
    state: String,
    created_by: String,
    updated_by: String
});
record!(ServiceIssue {
    revision: u64,
    ttl_seconds: u32
});
record!(ServiceDisable { revision: u64 });

pub trait Identity: Send + Sync {
    fn services(&self) -> Result<Vec<ServiceAccount>>;
    fn set_service(&self, name: &str, input: &ServiceInput) -> Result<ServiceAccount>;
    fn disable_service(&self, name: &str, revision: u64) -> Result<ServiceAccount>;
    fn service_tokens(&self, name: &str) -> Result<Vec<TokenInfo>>;
    fn issue_service(&self, name: &str, input: &ServiceIssue, digest: &str) -> Result<i64>;
    fn revoke_service(&self, name: &str, id: &str) -> Result<()>;
    fn initialized(&self) -> Result<bool>;
    fn initialize(&self, name: &str, password_hash: &str) -> Result<()>;
    fn password_hash(&self, name: &str) -> Result<Option<String>>;
    fn login(&self, name: &str, verified_hash: &str, digest: &str, ttl_seconds: u32)
    -> Result<i64>;
    fn logout(&self) -> Result<()>;
    fn me(&self) -> Result<Session>;
    fn request_context(&self) -> Result<RequestContext>;
    fn people(&self) -> Result<People>;
    fn users(&self) -> Result<Vec<User>>;
    fn create_user(&self, name: &str, password_hash: &str, admin: bool) -> Result<User>;
    fn set_enabled(&self, name: &str, enabled: bool) -> Result<User>;
    fn teams(&self) -> Result<Vec<Team>>;
    fn create_team(&self, name: &str) -> Result<Team>;
    fn set_members(&self, name: &str, members: &[String]) -> Result<Team>;
    fn access(&self, repo: &str) -> Result<Access>;
    fn path_rules(&self, name: &str, input: Option<PathRules>) -> Result<PathRules>;
    fn oci_catalog(&self) -> Result<Vec<String>>;
    fn oci_access(&self, repo: &str, image: &str) -> Result<Access>;
    fn oci_snapshot(&self, repo: &str, image: &str) -> Result<super::Snapshot>;
    fn oci_blob(&self, repo: &str, image: &str, hash: &str) -> Result<Option<super::Entry>>;
    fn oci_publish(
        &self,
        repo: &str,
        image: &str,
        op: &super::Publish,
        mount: Option<(&str, &str)>,
    ) -> Result<super::Version>;
    fn can_stage_file(&self, name: &str) -> Result<bool>;
    fn can_publish_files(&self, name: &str, op: &super::Publish) -> Result<bool>;
    fn grants(&self, repo: &str) -> Result<Vec<Grant>>;
    fn set_grants(&self, repo: &str, grants: &[Grant]) -> Result<Vec<Grant>>;
    fn set_policy(&self, repo: &str, required: bool) -> Result<Access>;
    fn tokens(&self) -> Result<Vec<TokenInfo>>;
    fn issue_token(&self, input: &TokenInput, digest: &str) -> Result<i64>;
    fn revoke_token(&self, id: &str) -> Result<()>;
}
pub trait Governance: Send + Sync {
    fn stage(&self, repo: &str, sha256: &str, size: u64) -> Result<()>;
    fn review(&self, id: &str) -> Result<Review>;
    fn approve(&self, id: &str) -> Result<Review>;
}
