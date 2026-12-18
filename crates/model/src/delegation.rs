// SPDX-License-Identifier: AGPL-3.0-only
//! A delegation is an explicit ceiling. Roles are never expanded on the wire.
use super::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub name: String,
    pub audience: String,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    pub repos: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub publish_packages: Vec<String>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    pub ttl_seconds: u32,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub requests_per_minute: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_utc_hours: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_concurrency: Option<u8>,
    #[serde(default)]
    pub idle_seconds: u32,
    #[serde(default)]
    pub upload_bytes: u64,
}

record!(DelegationInfo {id:String,owner:String,policy:Delegation,expires_at:i64,last_used:Option<i64>,last_ip:Option<String>,published_bytes:u64});
record!(Decision {repo:String,action:String,path:Option<String>,allowed:bool,reason:String});
record!(DelegationEvent {
    event: String,
    at: i64,
    peer: String,
    operation: String
});
record!(Reduction {
    actions: Vec<String>,
    tools: Vec<String>,
    repos: Vec<String>
});
record!(Rotation { grace_seconds: u32 });
pub const READ: &str = "artifact.read";
pub const DOWNLOAD: &str = "artifact.download";
pub const CREATE: &str = "artifact.create";
pub const OVERWRITE: &str = "artifact.overwrite";
pub const DELETE: &str = "artifact.delete";
pub const COMPARE: &str = "version.compare";
pub const PLAN: &str = "version.rollback.plan";
pub const APPLY: &str = "version.rollback.apply";
pub const APT_REFRESH: &str = "apt.refresh";
pub const ACTIONS: &[&str] = &[
    READ,
    DOWNLOAD,
    CREATE,
    OVERWRITE,
    DELETE,
    COMPARE,
    PLAN,
    APPLY,
    APT_REFRESH,
];

pub fn tool_permission(tool: &str) -> Option<&'static str> {
    Some(match tool {
        "version_list" | "artifact_history" | "instance_info" | "repository_list"
        | "repository_get" | "policy_explain" | "artifact_search" | "artifact_get"
        | "artifact_verify" => READ,
        "version_diff" => COMPARE,
        "change_preview" => PLAN,
        "plan_get" | "plan_create" => PLAN,
        "plan_apply" => APPLY,
        _ => return None,
    })
}
impl Delegation {
    pub fn has(&self, action: &str) -> bool {
        self.actions.iter().any(|a| a == action)
    }
    pub fn directories(&self) -> Result<Vec<String>> {
        let mut dirs = self.prefixes.clone();
        for selector in &self.packages {
            let (format, name) = selector
                .split_once(':')
                .ok_or_else(|| Error::Invalid("Use format:selector".into()))?;
            dirs.push(super::package_prefix(format, name)?);
        }
        Ok(dirs)
    }
}

pub trait Delegations: Send + Sync {
    fn preview_delegation(&self, p: Delegation) -> Result<Vec<Decision>>;
    fn issue_delegation(&self, p: Delegation, digest: &str) -> Result<i64>;
    fn delegation_permissions(&self, id: &str) -> Result<Vec<Decision>>;
    fn delegations(&self) -> Result<Vec<DelegationInfo>>;
    fn revoke_delegation(&self, id: &str, family: bool) -> Result<()>;
    fn reduce_delegation(&self, id: &str, remove: Reduction) -> Result<Vec<Decision>>;
    fn rotate_delegation(&self, id: &str, digest: &str, grace: u32) -> Result<i64>;
    fn delegation_history(&self, id: &str) -> Result<Vec<DelegationEvent>>;
}
