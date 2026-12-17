// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit membership snapshots. No field contains provider credentials.
use super::Result;
use serde::{Deserialize, Serialize};

record!(DirectoryRule {
    group: String,
    team: String
});
record!(DirectoryInput {
    action: String,
    user: String,
    provider: String,
    subject: String,
    groups: Vec<String>,
    rules: Vec<DirectoryRule>
});
record!(DirectoryLink {
    user: String,
    provider: String,
    subject: String,
    synced_at: i64,
    rules: Vec<DirectoryRule>,
    teams: Vec<String>
});
record!(DirectoryScope {
    repo: String,
    before: Vec<String>,
    after: Vec<String>
});
record!(DirectoryPreview {
    input: DirectoryInput,
    previous: Option<DirectoryLink>,
    revision: u64,
    enabled: bool,
    admin: bool,
    manual: Vec<String>,
    managed: Vec<String>,
    added: Vec<String>,
    removed: Vec<String>,
    retained: Vec<String>,
    suspended: Vec<String>,
    scopes: Vec<DirectoryScope>
});

record!(OidcAccount {
    issuer: String,
    subject: String,
    last_login: Option<i64>
});

pub trait Directory: Send + Sync {
    fn oidc_account(&self, provider: &str) -> Result<Option<OidcAccount>>;
    fn directory_links(&self) -> Result<Vec<DirectoryLink>>;
    fn directory_preview(&self, input: &DirectoryInput) -> Result<DirectoryPreview>;
    fn directory_apply(&self, preview: &DirectoryPreview) -> Result<DirectoryPreview>;
}
