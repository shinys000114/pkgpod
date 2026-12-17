// SPDX-License-Identifier: AGPL-3.0-only
//! Reviewed GitHub App inventory. Contains no login or installation credentials.
use super::Result;
use serde::{Deserialize, Serialize};

record!(GithubRepository {
    id: u64,
    full_name: String,
    private: bool
});
record!(GithubInventory {
    installation:u64, app_id:u64, bot_id:u64, account:String, state:String,
    events:bool, repositories:Vec<GithubRepository>
});
record!(GithubRefresh {
    base: u64,
    inventory: GithubInventory
});
record!(GithubTarget {repository_id:u64,pkgpod:String,workflow_id:u64,features:Vec<String>});
record!(GithubSelection {base:u64,installation:u64,enabled:bool,targets:Vec<GithubTarget>});
record!(GithubStatus {
    repository_id: u64,
    feature: String,
    state: String,
    sequence: u64
});
record!(GithubReport {base:u64,installation:u64,updates:Vec<GithubStatus>});
record!(GithubConnection {
    revision:u64, inventory:GithubInventory, enabled:bool, targets:Vec<GithubTarget>,
    statuses:Vec<GithubStatus>, unavailable:Vec<String>, updated_at:i64, reported_at:Option<i64>, actor:String
});
pub trait GithubApps: Send + Sync {
    fn github_link(
        &self,
        repo: &str,
        installation: u64,
        repository: u64,
        report: Option<GithubReport>,
    ) -> Result<GithubConnection>;
    fn github_apps(&self) -> Result<Vec<GithubConnection>>;
    fn github_refresh(&self, input: GithubRefresh) -> Result<GithubConnection>;
    fn github_select(&self, input: GithubSelection) -> Result<GithubConnection>;
    fn github_report(&self, input: GithubReport) -> Result<GithubConnection>;
}
