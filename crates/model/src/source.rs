// SPDX-License-Identifier: AGPL-3.0-only
use super::{Distribution, DistributionInput, Entry, Result};
use serde::{Deserialize, Serialize};

record!(SourceInput {
    name: String,
    mode: String,
    url: String,
    key_armor: String,
    interval: u64,
    config: DistributionInput
});
record!(Source {
    input: SourceInput,
    version: u64,
    checked_at: i64,
    last_error: String,
    files: u64,
    bytes: u64
});
record!(SyncInput { version: u64 });
record!(ForkInput {
    name: String,
    version: u64
});
record!(Forked {
    name: String,
    source: String,
    source_version: u64,
    version: u64
});
pub trait Sources: Send + Sync {
    fn sources(&self) -> Result<Vec<Source>>;
    fn source(&self, name: &str) -> Result<Source>;
    fn sync_source(
        &self,
        input: &SourceInput,
        release: &Distribution,
        files: &[Entry],
        entries: &[Entry],
    ) -> Result<Source>;
    fn source_failed(&self, name: &str, version: u64, checked_at: i64, message: &str)
    -> Result<()>;
    fn fork(&self, name: &str, input: &ForkInput) -> Result<Forked>;
}
