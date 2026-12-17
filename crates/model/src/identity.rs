// SPDX-License-Identifier: AGPL-3.0-only
use super::Result;
use serde::{Deserialize, Serialize};
#[derive(Clone)]
pub enum Actor {
    Development,
    Session(String),
}

record!(Session {
    name: String,
    admin: bool,
    dev: bool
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
    approval_required: bool
});
record!(Grant {
    subject: String,
    name: String,
    role: String
});
record!(Grants {grants:Vec<Grant>});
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

pub trait Identity: Send + Sync {
    fn initialized(&self) -> Result<bool>;
    fn initialize(&self, name: &str, password_hash: &str) -> Result<()>;
    fn password_hash(&self, name: &str) -> Result<Option<String>>;
    fn login(&self, name: &str, verified_hash: &str, digest: &str, ttl_seconds: u32)
    -> Result<i64>;
    fn logout(&self) -> Result<()>;
    fn me(&self) -> Result<Session>;
    fn users(&self) -> Result<Vec<User>>;
    fn create_user(&self, name: &str, password_hash: &str, admin: bool) -> Result<User>;
    fn set_enabled(&self, name: &str, enabled: bool) -> Result<User>;
    fn teams(&self) -> Result<Vec<Team>>;
    fn create_team(&self, name: &str) -> Result<Team>;
    fn set_members(&self, name: &str, members: &[String]) -> Result<Team>;
    fn access(&self, repo: &str) -> Result<Access>;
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
