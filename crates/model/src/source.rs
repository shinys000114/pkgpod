// SPDX-License-Identifier: AGPL-3.0-only
use super::{Distribution, DistributionInput, Entry, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceInput {
    pub name: String,
    pub mode: String,
    pub url: String,
    pub key_armor: String,
    pub interval: u64,
    pub config: DistributionInput,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub files_mode: String,
}
impl SourceInput {
    pub fn pull_through(&self) -> bool {
        self.config.format == "oci" && self.mode == "proxy" && self.images == ["*"]
    }
    pub fn validate_files_mode(&self) -> Result<()> {
        match (
            self.config.format.as_str(),
            self.mode.as_str(),
            self.files_mode.as_str(),
        ) {
            (_, _, "") | ("files", "mirror", "directory") | ("files", "proxy", "on-demand") => {
                Ok(())
            }
            _ => Err(super::Error::Invalid(
                "Use directory for a Files mirror or on-demand for a Files proxy".into(),
            )),
        }
    }
}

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
pub fn registry_proxy(format: &str) -> bool {
    matches!(
        format,
        "pypi"
            | "npm"
            | "cargo"
            | "go"
            | "maven"
            | "pub"
            | "nuget"
            | "gems"
            | "terraform"
            | "conan"
            | "swift"
            | "composer"
            | "galaxy"
    )
}

pub trait Sources: Send + Sync {
    fn sources(&self) -> Result<Vec<Source>>;
    fn source(&self, name: &str) -> Result<Source>;
    /// Read only the current, committed mirror inventory during an incremental sync.
    fn source_files(&self, name: &str, version: u64) -> Result<Vec<Entry>>;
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
