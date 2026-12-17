// SPDX-License-Identifier: AGPL-3.0-only
//! Operator-controlled transfer settings never enter source declarations.
use super::{ApiResult, upstream};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policies {
    pub(super) rsync: Vec<Mirror>,
    registry: Vec<super::registry_auth::Registry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Mirror {
    pub url: String,
    pub staging: PathBuf,
    pub executable: Option<PathBuf>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub bandwidth_kib: u32,
}
pub(super) fn rsync_url(url: &reqwest::Url, raw: &str) -> bool {
    url.scheme() == "rsync"
        && raw == url.as_str()
        && raw.starts_with("rsync://")
        && pkgpod_model::valid_path(url.path().trim_matches('/'))
        && !url.path().starts_with("//")
        && url
            .path()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/._+-".contains(&c))
}

impl Policies {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let err = "Invalid upstream policy file";
        if !std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= 256 * 1024) {
            return Err(err.into());
        }
        let raw = std::fs::read_to_string(path).map_err(|_| err)?;
        let rules: Self = toml::from_str(&raw).map_err(|_| err)?;
        let mut roots = std::collections::HashSet::new();
        let mut urls = std::collections::HashSet::new();
        for r in &rules.registry {
            r.validate()?;
            if !urls.insert(&r.url) {
                return Err("Duplicate registry policy".into());
            }
        }
        for r in &rules.rsync {
            if r.executable
                .as_ref()
                .is_some_and(|p| !p.is_absolute() || !p.is_file())
            {
                return Err("Expected an absolute rsync executable".into());
            }
            if !super::base(&r.url).is_some_and(|url| url.scheme() == "rsync")
                || !r.staging.is_absolute()
                || !r.staging.is_dir()
                || r.staging.canonicalize().map_err(|_| err)? != r.staging
                || !roots.insert(&r.staging)
                || !urls.insert(&r.url)
                || r.include.len() + r.exclude.len() > 256
                || r.include
                    .iter()
                    .chain(&r.exclude)
                    .any(|s| s.is_empty() || s.len() > 1024 || s.chars().any(char::is_control))
            {
                return Err("Each rsync policy needs a unique approved URL, a dedicated canonical staging directory and valid filters".into());
            }
        }
        Ok(rules)
    }
    pub(super) fn registry(&self, base: &str) -> Option<&super::registry_auth::Registry> {
        self.registry.iter().find(|r| r.url == base)
    }
    pub(super) fn mirror(&self, base: &str) -> ApiResult<&Mirror> {
        self.rsync
            .iter()
            .find(|m| m.url == base)
            .ok_or_else(|| super::bad("Configure staging for this rsync URL in --upstream-config"))
    }
    pub(super) async fn file(&self, base: &str, path: &str) -> ApiResult<Option<tokio::fs::File>> {
        if !pkgpod_model::valid_path(path) {
            return Err(upstream("Invalid rsync path"));
        }
        let file = self.mirror(base)?.root().join(path);
        match tokio::fs::symlink_metadata(&file).await {
            Ok(m) if m.is_file() && tokio::fs::canonicalize(&file).await? == file => {
                Ok(Some(tokio::fs::File::open(file).await?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(upstream("Invalid rsync object")),
        }
    }
    pub(super) async fn metadata(
        &self,
        base: &str,
        path: &str,
        limit: u64,
    ) -> ApiResult<Option<Vec<u8>>> {
        use tokio::io::AsyncReadExt;
        let Some(file) = self.file(base, path).await? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        file.take(limit + 1).read_to_end(&mut buf).await?;
        if buf.len() as u64 > limit {
            return Err(upstream("Oversized rsync metadata"));
        }
        Ok(Some(buf))
    }
}
impl Mirror {
    pub(super) fn root(&self) -> PathBuf {
        use sha2::{Digest, Sha256};
        self.staging.join(format!(
            "pkgpod-{}",
            hex::encode(Sha256::digest(self.url.as_bytes()))
        ))
    }
}
