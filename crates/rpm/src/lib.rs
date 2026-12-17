// SPDX-License-Identifier: AGPL-3.0-only
//! Stream RPM headers and payload digests, then compile a deterministic rpm-md index.
//! Tag numbers and XML layout adapted from pkgpod fa6741e, crates/formats/rpm/src/{lib,header}.rs.
//! Metadata generation does not establish trust in the package signer.
#![forbid(unsafe_code)]

mod catalog;
mod header;
mod metadata;
pub mod upstream;
mod version;
pub use version::compare_evr;
#[cfg(test)]
mod tests;

use std::io::Read;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("RPM read/write: {0}")]
    Io(#[from] std::io::Error),
    #[error("RPM metadata exceeds the per-package limit")]
    Output(#[from] std::fmt::Error),
    #[error("RPM: {0}")]
    Invalid(String),
}

type Result<T> = std::result::Result<T, Error>;

fn bad(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

#[derive(Clone, Debug)]
pub struct Package {
    pub name: String,
    pub epoch: u64,
    pub version: String,
    pub release: String,
    pub architecture: String,
    pub sha256: String,
    pub size: u64,
    pub path: String,
    parts: [String; 3],
}

impl Package {
    pub fn evr(&self) -> String {
        let prefix = if self.epoch == 0 {
            String::new()
        } else {
            format!("{}:", self.epoch)
        };
        format!("{prefix}{}-{}", self.version, self.release)
    }
    fn cmp_nevra(&self, other: &Self) -> std::cmp::Ordering {
        self.name
            .cmp(&other.name)
            .then_with(|| self.epoch.cmp(&other.epoch))
            .then_with(|| version::part(&self.version, &other.version))
            .then_with(|| version::part(&self.release, &other.release))
            .then_with(|| self.architecture.cmp(&other.architecture))
    }

    /// Total uncompressed bytes contributed to the three metadata streams.
    pub fn metadata_bytes(&self) -> usize {
        self.parts.iter().map(String::len).sum()
    }
}

/// Read one RPM, retaining its metadata only. Path is the actual unescaped
/// repository-relative download path, independent of the package's NEVRA.
pub fn read(reader: impl Read, path: &str) -> std::result::Result<Package, String> {
    if path.len() > 4096
        || path.split('/').any(|p| matches!(p, "" | "." | ".."))
        || path.chars().any(|c| c == '\\' || c.is_control())
    {
        return Err("RPM: expected a relative package path".into());
    }
    header::read(reader)
        .and_then(|rpm| metadata::package(rpm, path))
        .map_err(|e| e.to_string())
}

/// Build repomd.xml plus content-addressed primary, filelists and other data.
/// Sign repomd.xml only after every input and conflict check has succeeded.
pub fn build(
    packages: Vec<Package>,
    unix_seconds: i64,
) -> std::result::Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    catalog::build(packages, unix_seconds).map_err(|e| e.to_string())
}
