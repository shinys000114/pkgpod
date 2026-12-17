// SPDX-License-Identifier: AGPL-3.0-only
use super::{DistributionInput, Service, registry};
use crate::error::{ApiResult, bad, internal};
use pkgpod_model::Entry;
use std::collections::BTreeMap;

type Assets = BTreeMap<String, Vec<u8>>;
struct SignedIndex {
    assets: Assets,
    fingerprint: String,
    armor: Vec<u8>,
    signer: Vec<u8>,
}
enum Index {
    Apt(Vec<pkgpod_deb::Package>, pkgpod_deb::SourceFiles),
    Rpm(Vec<pkgpod_rpm::Package>),
}

impl Index {
    fn push(&mut self, file: std::fs::File, entry: &Entry) -> Result<usize, String> {
        let reader = std::io::BufReader::new(file);
        let same = |hash: &str, size| hash == entry.sha256 && size == entry.size;
        match self {
            Self::Apt(packages, sources) => {
                if !entry.path.ends_with(".deb") {
                    return sources.push(reader, entry);
                }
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
    ) -> Result<SignedIndex, String> {
        let key = &config.key;
        let public = keys.public(key)?;
        let files = match self {
            Self::Apt(mut packages, sources) => {
                packages.extend(sources.packages()?);
                sign_suites(config, packages, keys, now)?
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
        let (armor, signer) = certificate(config, keys)?;
        Ok(SignedIndex {
            assets: files,
            fingerprint: public.fingerprint,
            armor,
            signer,
        })
    }
}

pub(super) fn pool_suite(path: &str) -> Option<&str> {
    let (_, rest) = path.strip_prefix("pool/")?.split_once('/')?;
    rest.split_once('/').map(|(suite, _)| suite)
}

// The original single-suite layout is unchanged. In a multi-suite
// publication every package must belong to exactly one configured suite.
fn sign_suites(
    config: &DistributionInput,
    packages: Vec<pkgpod_deb::Package>,
    keys: &pkgpod_sign::Keyring,
    now: i64,
) -> Result<Assets, String> {
    let mut suites = config
        .apt_suites()
        .map(|suite| (suite, Vec::new()))
        .collect::<BTreeMap<_, _>>();
    for package in packages {
        let suite = if config.additional_suites.is_empty() {
            &config.suite
        } else {
            pool_suite(&package.path).ok_or("Expected pool/COMPONENT/SUITE/NAME")?
        };
        suites
            .get_mut(suite)
            .ok_or_else(|| {
                format!(
                    "Expected pool/COMPONENT/SUITE/NAME with a configured APT suite: {}",
                    package.path
                )
            })?
            .push(package);
    }
    let mut output = Assets::new();
    let mut remaining = pkgpod_deb::OUTPUT_LIMIT;
    for (suite, packages) in suites {
        let mut assets = pkgpod_deb::build_bounded(
            suite,
            &config.components,
            &config.architectures,
            packages,
            now,
            config.apt_policy.as_deref().unwrap_or("automatic"),
            remaining,
        )?;
        let dir = format!("dists/{suite}");
        let release = assets
            .get(&format!("{dir}/Release"))
            .ok_or("Missing Release")?;
        let clear = keys.sign(&config.key, release, true)?;
        let detached = keys.sign(&config.key, release, false)?;
        assets.insert(format!("{dir}/InRelease"), clear);
        assets.insert(format!("{dir}/Release.gpg"), detached);
        for data in assets.values() {
            remaining = remaining
                .checked_sub(data.len())
                .ok_or("Signed APT metadata exceeds 256 MiB")?;
        }
        output.append(&mut assets);
    }
    Ok(output)
}

pub(super) fn certificate(
    config: &DistributionInput,
    keys: &pkgpod_sign::Keyring,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let key = &config.key;
    let signer = keys.armor(key)?;
    let mut armor = signer.clone();
    if let Some(r) = config
        .key_routes
        .as_ref()
        .filter(|r| !r.extra_key.is_empty())
    {
        if keys.public(&r.extra_key)?.fingerprint == keys.public(key)?.fingerprint {
            return Err("Choose two distinct certificate fingerprints for rotation".into());
        }
        let other = keys.armor(&r.extra_key)?;
        // Preserve identical bytes when the signer switches mid-transition.
        let (a, b) = if r.extra_key < *key {
            (other, armor)
        } else {
            (armor, other)
        };
        armor = a;
        if !armor.ends_with(b"\n") {
            armor.push(b'\n');
        }
        armor.extend(b);
    }
    Ok((armor, signer))
}

pub(super) async fn save(s: &Service, path: String, bytes: &[u8]) -> ApiResult<Entry> {
    let blob = s.store.put(bytes, bytes.len() as u64).await?;
    Ok(Entry {
        path,
        sha256: blob.sha256,
        size: blob.size,
    })
}

async fn inspect(s: &Service, config: &DistributionInput, files: &[Entry]) -> ApiResult<Index> {
    let mut index = if config.format == "deb" {
        Index::Apt(Vec::new(), pkgpod_deb::SourceFiles::default())
    } else {
        Index::Rpm(Vec::new())
    };
    let mut bytes = 0usize;
    for f in files {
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
        if bytes > crate::transfer::INDEX_BYTES {
            return Err(bad("Repository metadata exceeds 128 MiB"));
        }
    }
    Ok(index)
}

// Groups keep the descriptor's original names. Validate those selections
// together before offering a plan that could mix conflicting source sets.
pub(super) async fn preview_sources(
    s: &Service,
    config: &DistributionInput,
    files: &[Entry],
) -> ApiResult<()> {
    let index = inspect(s, config, files).await?;
    let config = config.clone();
    tokio::task::spawn_blocking(move || {
        let Index::Apt(mut packages, sources) = index else {
            return Err("Expected APT source group".to_string());
        };
        packages.extend(sources.packages()?);
        pkgpod_deb::build(
            &config.suite,
            &config.components,
            &config.architectures,
            packages,
            0,
        )
        .map(|_| ())
    })
    .await
    .map_err(internal)?
    .map_err(bad)
}

pub(super) async fn compile(
    s: &Service,
    config: &DistributionInput,
    mut files: Vec<Entry>,
    now: i64,
) -> ApiResult<(Vec<Entry>, String)> {
    let prefix = super::guide::prefix(config);
    if matches!(config.format.as_str(), "files" | "oci") {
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
    let index = inspect(s, config, &files).await?;
    for f in &mut files {
        f.path.insert_str(0, &prefix);
    }
    let keys = s.signing.clone();
    let cfg = config.clone();
    let SignedIndex {
        assets,
        fingerprint,
        armor,
        signer,
    } = tokio::task::spawn_blocking(move || index.sign(&cfg, &keys, now))
        .await
        .map_err(internal)?
        .map_err(bad)?;
    for (path, data) in assets {
        files.push(save(s, format!("{prefix}{path}"), &data).await?);
    }
    if config.format == "deb" {
        // A non-routable release record retains the signer alone, even when
        // no key URLs are enabled or the live keyring holds two certificates.
        let cert = &signer;
        files.push(save(s, String::new(), cert).await?);
    }
    for path in super::guide::key_paths(config) {
        files.push(save(s, path, &armor).await?);
    }
    Ok((files, fingerprint))
}
