// SPDX-License-Identifier: AGPL-3.0-only
use super::{Entry, Result};
use serde::{Deserialize, Serialize};
record!(ShareInput {
    version: u64,
    path: String,
    ttl: u64
});
record!(Share {
    id: String,
    repo: String,
    version: u64,
    file: Entry,
    owner: String,
    expires_at: i64
});
record!(NewShare {
    share: Share,
    path: String
});
record!(Pin {
    repo: String,
    version: u64
});
record!(BundleInput {name:String,pins:Vec<Pin>});
record!(Bundle {name:String,pins:Vec<Pin>,author:String,created_at:i64,digest:String});
record!(Promotion {
    bundle: String,
    base: u64
});
record!(Channel {
    name: String,
    generation: u64,
    bundle: Bundle,
    author: String,
    created_at: i64
});
record!(Hit {
    repo: String,
    version: u64,
    file: Entry
});
pub trait Releases: Send + Sync {
    fn share(&self, repo: &str, input: &ShareInput, id: &str, digest: &str) -> Result<Share>;
    fn shares(&self, repo: &str) -> Result<Vec<Share>>;
    fn revoke_share(&self, repo: &str, id: &str) -> Result<()>;
    fn shared_file(&self, digest: &str) -> Result<Entry>;
    fn bundle(&self, name: &str) -> Result<Bundle>;
    fn bundles(&self) -> Result<Vec<Bundle>>;
    fn freeze(&self, input: &BundleInput, digest: &str) -> Result<Bundle>;
    fn channels(&self) -> Result<Vec<Channel>>;
    fn channel(&self, name: &str, generation: Option<u64>) -> Result<Channel>;
    fn promote(&self, name: &str, input: &Promotion) -> Result<Channel>;
}
