// SPDX-License-Identifier: AGPL-3.0-only
//! Read a pinned input set and generate all package routes before switching
//! the public release. Aliases keep the original object digest.
use super::{Service, guide};
use crate::error::{ApiResult, bad, internal};
use pkgpod_model::{DistributionInput, Entry, valid_path};
use pkgpod_registry::Artifact;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tokio::io::AsyncReadExt;

pub(super) fn supports(format: &str) -> bool {
    format == "terraform" || pkgpod_registry::FORMATS.contains(&format)
}

pub(super) enum Output {
    Preview,
    Publish,
}

impl Output {
    async fn asset(&self, s: &Service, path: String, data: &[u8]) -> ApiResult<Entry> {
        match self {
            // Check generated routes and collisions without persisting indexes.
            Self::Preview => Ok(Entry {
                path,
                size: data.len() as u64,
                sha256: hex::encode(Sha256::digest(data)),
            }),
            Self::Publish => super::build::save(s, path, data).await,
        }
    }
}

pub(super) async fn generate(
    s: &Service,
    c: &DistributionInput,
    files: Vec<Entry>,
    output: Output,
) -> ApiResult<(Vec<Entry>, String)> {
    let prefix = guide::prefix(c);
    let base = format!("{}://{}/{}", s.scheme, c.host, prefix);
    let format = c.format.clone();
    let mut inputs = Vec::new();
    let mut mapped = BTreeMap::new();
    let mut remaining = crate::transfer::INDEX_BYTES as u64;
    if files.len() > crate::transfer::INDEX_FILES {
        return Err(bad("Registry input exceeds 10000 files"));
    }
    for entry in files {
        remaining = remaining
            .checked_sub(entry.size)
            .ok_or_else(|| bad("Registry input exceeds 128 MiB"))?;
        let mut data = Vec::with_capacity(entry.size as usize);
        let mut read = s.store.read(&entry.sha256, entry.size, None).await?;
        read.reader.read_to_end(&mut data).await.map_err(internal)?;
        if data.len() as u64 != entry.size || hex::encode(Sha256::digest(&data)) != entry.sha256 {
            return Err(bad("Stored package does not match its digest"));
        }
        if mapped.insert(entry.path.clone(), entry.clone()).is_some() {
            return Err(bad("Duplicate registry input path"));
        }
        inputs.push(Artifact { entry, data });
    }
    let key = c.key.clone();
    let keys = s.signing.clone();
    let (index, fingerprint, armor) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        if format != "terraform" {
            return Ok((
                pkgpod_registry::build(&format, &base, &inputs)?,
                String::new(),
                String::new(),
            ));
        }
        let (fingerprint, armor) = if key.is_empty() {
            (String::new(), String::new())
        } else {
            (
                keys.public(&key)?.fingerprint,
                String::from_utf8(keys.armor(&key)?).map_err(|_| "Invalid signing certificate")?,
            )
        };
        let signing = (!key.is_empty()).then_some((fingerprint.as_str(), armor.as_str()));
        let index = pkgpod_registry::terraform::build(&base, &inputs, signing, |b| {
            keys.sign_binary(&key, b)
        })?;
        Ok((index, fingerprint, armor))
    })
    .await
    .map_err(internal)?
    .map_err(bad)?;
    if index.assets.len() + index.aliases.len() > 100000 {
        return Err(bad("Too many generated routes"));
    }
    for (path, source) in index.aliases {
        let entry = mapped
            .get(&source)
            .ok_or_else(|| bad("Unknown source for package alias"))?
            .clone();
        if let Some(prior) = mapped.insert(path.clone(), entry.clone())
            && prior.sha256 != entry.sha256
        {
            return Err(bad(format!("Ambiguous package alias: {path}")));
        }
    }
    let mut remaining = crate::transfer::INDEX_BYTES;
    for (path, data) in index.assets {
        remaining = remaining
            .checked_sub(data.len())
            .ok_or_else(|| bad("Generated indexes exceed 128 MiB"))?;
        let entry = output.asset(s, path.clone(), &data).await?;
        if let Some(prev) = mapped.insert(path.clone(), entry.clone())
            && prev.sha256 != entry.sha256
        {
            return Err(bad(format!(
                "Generated index collides with a package: {path}"
            )));
        }
    }
    let mut entries = Vec::with_capacity(mapped.len());
    for (name, mut entry) in mapped {
        entry.path = format!("{prefix}{name}");
        if !valid_path(&entry.path) {
            return Err(bad("Invalid registry route"));
        }
        guide::check_mount(&entry.path)?;
        entries.push(entry);
    }
    if c.format == "terraform" {
        let discovery = serde_json::json!({"modules.v1":format!("/{prefix}v1/modules/"),"providers.v1":format!("/{prefix}v1/providers/")});
        entries.push(
            output
                .asset(
                    s,
                    ".well-known/terraform.json".into(),
                    discovery.to_string().as_bytes(),
                )
                .await?,
        );
        for path in guide::key_paths(c) {
            if !valid_path(&path) || entries.iter().any(|entry| entry.path == path) {
                return Err(bad("Invalid or duplicate Terraform key route"));
            }
            guide::check_mount(&path)?;
            entries.push(output.asset(s, path, armor.as_bytes()).await?);
        }
    }
    Ok((entries, fingerprint))
}

pub(super) fn listing(format: &str, path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    match format {
        "go" => path.ends_with("/@v/list"),
        "conan" => matches!(name, "search" | "revisions" | "files"),
        "swift" => !name.contains('.'),
        "nuget" => name == "index.json",
        _ => false,
    }
}

pub(super) fn content_type(format: &str, path: &str) -> Option<&'static str> {
    if path.ends_with(".asc") {
        return Some("application/pgp-keys");
    }
    if format == "terraform" {
        return Some(
            if path.ends_with(".json") || path.contains("/v1/") || path.starts_with("v1/") {
                "application/json"
            } else {
                "application/octet-stream"
            },
        );
    }
    if !pkgpod_registry::FORMATS.contains(&format) {
        return None;
    }
    let name = path.rsplit('/').next().unwrap_or("");
    Some(match format {
        "conan" if matches!(name, "search" | "latest" | "revisions" | "files") => {
            "application/json"
        }
        "swift" if name.ends_with(".zip") => "application/zip",
        "swift" if name.ends_with(".swift") => "text/x-swift",
        "swift" => "application/json",
        "pypi" if path.ends_with("/index.html") => "text/html; charset=utf-8",
        "pypi" if path.ends_with("/index.json") => "application/vnd.pypi.simple.v1+json",
        "pypi" if path.ends_with(".metadata") => "text/plain; charset=utf-8",
        "npm" if !path.ends_with(".tgz") => "application/json",
        "helm" if path.ends_with(".yaml") => "application/x-yaml",
        "maven" if path.ends_with(".xml") || path.ends_with(".pom") => "application/xml",
        "go" if name == "@latest" || name.ends_with(".info") => "application/json",
        "go" if name == "list" || name.ends_with(".mod") => "text/plain",
        "cargo" if name != "download" && !name.ends_with(".crate") => "text/plain",
        "galaxy" | "pub" if !path.ends_with(".tar.gz") => "application/json",
        "nuget" if path.ends_with(".nuspec") => "application/xml",
        "nuget" if path.ends_with(".sha512") => "text/plain",
        "gems" if matches!(name, "names" | "versions") || path.starts_with("info/") => "text/plain",
        _ if path.ends_with(".json") => "application/json",
        _ => "application/octet-stream",
    })
}
