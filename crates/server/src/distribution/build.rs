// SPDX-License-Identifier: AGPL-3.0-only
use super::{DistributionInput, Service, registry};
use crate::error::{ApiResult, bad, internal};
use pkgpod_model::Entry;
use std::collections::BTreeMap;

type Assets = BTreeMap<String, Vec<u8>>;
enum Index {
    Apt(Vec<pkgpod_deb::Package>),
    Rpm(Vec<pkgpod_rpm::Package>),
}

impl Index {
    fn push(&mut self, file: std::fs::File, entry: &Entry) -> Result<usize, String> {
        let reader = std::io::BufReader::new(file);
        let same = |hash: &str, size| hash == entry.sha256 && size == entry.size;
        match self {
            Self::Apt(packages) => {
                let component = entry
                    .path
                    .strip_prefix("pool/")
                    .and_then(|p| p.split_once('/'))
                    .ok_or("Expected pool/COMPONENT/NAME.deb")?
                    .0;
                let package = pkgpod_deb::Package::read(reader, &entry.path, component)?;
                if !same(&package.sha256, package.size) {
                    return Err("Package content changed".into());
                }
                let size = package.metadata_bytes();
                packages.push(package);
                Ok(size)
            }
            Self::Rpm(packages) => {
                if !entry.path.starts_with("Packages/") || !entry.path.ends_with(".rpm") {
                    return Err("Expected Packages/NAME.rpm".into());
                }
                let package = pkgpod_rpm::read(reader, &entry.path)?;
                if !same(&package.sha256, package.size) {
                    return Err("Package content changed".into());
                }
                let size = package.metadata_bytes();
                packages.push(package);
                Ok(size)
            }
        }
    }

    fn sign(
        self,
        config: &DistributionInput,
        keys: &pkgpod_sign::Keyring,
        now: i64,
    ) -> Result<(Assets, String, Vec<u8>), String> {
        let key = &config.key;
        let public = keys.public(key)?;
        let files = match self {
            Self::Apt(packages) => {
                let mut assets = pkgpod_deb::build(
                    &config.suite,
                    &config.components,
                    &config.architectures,
                    packages,
                    now,
                )?;
                let dir = format!("dists/{}", config.suite);
                let release = assets
                    .get(&format!("{dir}/Release"))
                    .ok_or("Missing Release")?;
                let clear = keys.sign(key, release, true)?;
                let detached = keys.sign(key, release, false)?;
                assets.insert(format!("{dir}/InRelease"), clear);
                assets.insert(format!("{dir}/Release.gpg"), detached);
                assets
            }
            Self::Rpm(packages) => {
                let mut assets = pkgpod_rpm::build(packages, now)?;
                let release = assets
                    .get("repodata/repomd.xml")
                    .ok_or("Missing repomd.xml")?;
                let signature = keys.sign(key, release, false)?;
                assets.insert("repodata/repomd.xml.asc".into(), signature);
                assets
            }
        };
        Ok((files, public.fingerprint, keys.armor(key)?))
    }
}

pub(super) async fn save(s: &Service, path: String, bytes: &[u8]) -> ApiResult<Entry> {
    let blob = s.store.put(bytes, bytes.len() as u64).await?;
    Ok(Entry {
        path,
        sha256: blob.sha256,
        size: blob.size,
    })
}

pub(super) async fn compile(
    s: &Service,
    config: &DistributionInput,
    mut files: Vec<Entry>,
    now: i64,
) -> ApiResult<(Vec<Entry>, String)> {
    let prefix = super::guide::prefix(config);
    if config.format == "files" {
        for f in &mut files {
            f.path.insert_str(0, &prefix);
            super::guide::check_mount(&f.path)?;
            s.store.verify(&f.sha256, f.size).await?;
        }
        return Ok((files, String::new()));
    }
    if registry::supports(&config.format) {
        return registry::generate(s, config, files, registry::Output::Publish).await;
    }
    let mut index = if config.format == "deb" {
        Index::Apt(Vec::new())
    } else {
        Index::Rpm(Vec::new())
    };
    let mut bytes = 0usize;
    for f in &mut files {
        let reader = s
            .store
            .read(&f.sha256, f.size, None)
            .await?
            .reader
            .into_inner()
            .into_std()
            .await;
        let entry = f.clone();
        let (next, size) = tokio::task::spawn_blocking(move || {
            let size = index.push(reader, &entry);
            (index, size)
        })
        .await
        .map_err(internal)?;
        index = next;
        bytes = bytes.saturating_add(size.map_err(bad)?);
        if bytes > 128 * 1024 * 1024 {
            return Err(bad("Repository metadata exceeds 128 MiB"));
        }
        f.path.insert_str(0, &prefix);
    }
    let keys = s.signing.clone();
    let cfg = config.clone();
    let (assets, fingerprint, armor) =
        tokio::task::spawn_blocking(move || index.sign(&cfg, &keys, now))
            .await
            .map_err(internal)?
            .map_err(bad)?;
    for (path, data) in assets {
        files.push(save(s, format!("{prefix}{path}"), &data).await?);
    }
    for path in super::guide::key_paths(config) {
        files.push(save(s, path, &armor).await?);
    }
    Ok((files, fingerprint))
}
