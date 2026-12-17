// SPDX-License-Identifier: AGPL-3.0-only
//! Build a closed set of allowed downloads from metadata before making any
//! of it public. The upstream package index and original signature stay paired.
use super::{ApiResult, Service, SourceInput, guide, internal, upstream};
use pkgpod_model::{Entry, valid_path};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

mod apt;
pub use apt::InspectApt;
pub(super) use apt::MAX_FILES as MAX_APT_FILES;
mod arch;
pub(super) mod cran;
mod feeds;
mod helm;

const MAX_MOUNTED_BYTES: usize = 128 << 20;
const MAX_MOUNTED_PATH: usize = 4096;
const MANIFEST: u64 = 8 << 20;
const INDEX: u64 = 64 << 20;
const MAX_FILES: usize = 10000;
const OBJECT: u64 = 256 << 20;

#[derive(Default)]
pub(super) struct Archive {
    pub files: Vec<Entry>,
    pub entries: Vec<Entry>,
    pub fingerprint: String,
}

async fn parse<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(internal)?
        .map_err(upstream)
}

async fn save(s: &Service, path: String, data: &[u8]) -> ApiResult<Entry> {
    let blob = s.store.put(data, data.len() as u64).await?;
    Ok(Entry {
        path,
        sha256: blob.sha256,
        size: blob.size,
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    files: Vec<Entry>,
}

pub(super) async fn read(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    crate::traffic::mirror(&s.remote.traffic, &input.name, fetch(s, input)).await
}

async fn fetch(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let c = &input.config;
    let prefix = guide::prefix(c);
    let stage = if input.url.starts_with("rsync://") {
        s.remote.approved(&input.url)?;
        Some(super::rsync::stage(s, input).await?)
    } else {
        None
    };
    let mut archive = match c.format.as_str() {
        "files" if stage.is_some() => Archive {
            files: super::rsync::files(s, input).await?,
            ..Archive::default()
        },
        "files" if input.files_mode == "on-demand" => Archive::default(),
        "files" if input.files_mode == "directory" => Archive {
            files: super::directory::mirror(s, input).await?,
            ..Archive::default()
        },
        "files" => {
            let raw = s
                .remote
                .metadata(&input.url, "manifest.json", MANIFEST)
                .await?;
            let manifest: Manifest = serde_json::from_slice(&raw)
                .map_err(|_| upstream("Expected manifest.json with a files array"))?;
            Archive {
                files: manifest.files,
                ..Archive::default()
            }
        }
        "oci" if input.pull_through() => {
            let name = input.name.clone();
            let version = c.version;
            let files = if version == 0 {
                Vec::new()
            } else {
                s.query(move |db| db.source_files(&name, version)).await?
            };
            Archive {
                files,
                ..Archive::default()
            }
        }
        "oci" => Archive {
            files: crate::oci::fetch(&s.store, &s.remote, input).await?,
            ..Archive::default()
        },
        "deb" => apt::read(s, input).await?,
        "rpm" => rpm(s, input).await?,
        "apk" => apk(s, input).await?,
        "arch" => arch::read(s, input).await?,
        "helm" => helm::read(s, input).await?,
        "cran" => cran::read(s, input).await?,
        "ipk" => feeds::ipk(s, input).await?,
        "conda" => feeds::conda(s, input).await?,
        f if pkgpod_model::registry_proxy(f) && input.mode == "proxy" => Archive::default(),
        _ => return Err(upstream("Unknown source format")),
    };
    // Avoid a second map and cloned strings for large catalogs.
    archive.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    archive.files.dedup();
    let limit = match c.format.as_str() {
        "deb" => apt::MAX_FILES,
        "files" if input.files_mode == "directory" => 100_000,
        _ => MAX_FILES,
    };
    if archive.files.len() > limit {
        return Err(upstream(format!(
            "Select a smaller source (at most {limit} files)"
        )));
    }
    if archive.files.windows(2).any(|w| w[0].path == w[1].path) {
        return Err(upstream("Ambiguous source path"));
    }
    // A long prefix is repeated in every public address. Account for the
    // mounted paths before allocating the second set of catalog entries.
    let mut mounted_bytes = 0usize;
    let mut mounted = prefix.clone();
    for file in &archive.files {
        mounted.truncate(prefix.len());
        mounted.push_str(&file.path);
        mounted_bytes += mounted.len();
        if mounted_bytes > MAX_MOUNTED_BYTES || mounted.len() > MAX_MOUNTED_PATH {
            return Err(upstream("Source exceeds the mounted path limit"));
        }
        guide::check_mount(&mounted)?;
        if !valid_path(&file.path)
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || file.size
                > match c.format.as_str() {
                    "oci" => crate::transfer::LAYER_BYTES,
                    "files" | "deb" => pkgpod_model::MAX_FILE_BYTES,
                    _ => OBJECT,
                }
        {
            return Err(upstream("Invalid path, size or SHA-256 in source"));
        }
    }
    for entry in &mut archive.entries {
        entry.path.insert_str(0, &prefix);
        guide::check_mount(&entry.path)?;
    }
    // Release the previous mirror inventory and transfer queue before
    // duplicating pool paths for the public distribution.
    if input.mode == "mirror" && c.format == "deb" {
        if stage.is_some() {
            super::rsync::pool(s, input, &archive.files).await?;
        }
        apt::mirror(s, input, &archive.files).await?;
    }
    // APT can have a million paths. Defer its derived public entries
    // until the catalog process owns the inventory.
    if c.format != "deb" {
        mount(&mut archive.entries, &archive.files, &prefix);
    }
    if c.format == "terraform" {
        let discovery = serde_json::json!({
            "modules.v1":format!("/{prefix}v1/modules/"),
            "providers.v1":format!("/{prefix}v1/providers/"),
        });
        archive.entries.push(
            save(
                s,
                ".well-known/terraform.json".into(),
                discovery.to_string().as_bytes(),
            )
            .await?,
        );
    }
    if c.format == "deb" {
        archive
            .entries
            .push(save(s, String::new(), input.key_armor.as_bytes()).await?);
    }
    for path in guide::key_paths(c) {
        archive
            .entries
            .push(save(s, path, input.key_armor.as_bytes()).await?);
    }
    if input.mode == "mirror" && c.format != "deb" && input.files_mode != "directory" {
        for file in &archive.files {
            if c.format == "oci" {
                if let Some((image, _)) = file
                    .path
                    .strip_prefix("oci/")
                    .and_then(|p| p.split_once("/@/blobs/"))
                {
                    let mut remote = file.clone();
                    remote.path = format!("{image}/blobs/sha256:{}", file.sha256);
                    s.remote.ensure(&s.store, &remote, Some(&input.url)).await?;
                }
            } else {
                s.remote.ensure(&s.store, file, Some(&input.url)).await?;
            }
        }
    }
    Ok(archive)
}

pub(super) fn mount(entries: &mut Vec<Entry>, files: &[Entry], prefix: &str) {
    entries.extend(files.iter().map(|file| {
        let mut path = String::with_capacity(prefix.len() + file.path.len());
        path.push_str(prefix);
        path.push_str(&file.path);
        Entry {
            path,
            sha256: file.sha256.clone(),
            size: file.size,
        }
    }));
}

async fn index(s: &Service, input: &SourceInput, entry: &Entry) -> ApiResult<Vec<u8>> {
    if entry.size > INDEX {
        return Err(upstream("Index exceeds 64 MiB"));
    }
    let raw = s
        .remote
        .metadata(&input.url, &entry.path, entry.size)
        .await?;
    if raw.len() as u64 != entry.size || hex::encode(Sha256::digest(&raw)) != entry.sha256 {
        return Err(upstream("Index does not match signed metadata"));
    }
    s.store.put(&raw[..], entry.size).await?;
    Ok(raw)
}

async fn rpm(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let path = "repodata/repomd.xml";
    let signature = "repodata/repomd.xml.asc";
    let xml = s.remote.metadata(&input.url, path, MANIFEST).await?;
    let sig = s.remote.metadata(&input.url, signature, 256 << 10).await?;
    let key = input.key_armor.clone();
    let (fingerprint, primary, indexes, xml, sig) = parse(move || {
        let fingerprint = pkgpod_sign::verify_detached(&key, &xml, &sig)?;
        Ok((
            fingerprint,
            pkgpod_rpm::upstream::primary(&xml)?,
            pkgpod_rpm::upstream::indexes(&xml)?,
            xml,
            sig,
        ))
    })
    .await?;
    let mut out = Archive {
        fingerprint,
        entries: vec![
            save(s, path.into(), &xml).await?,
            save(s, signature.into(), &sig).await?,
        ],
        files: vec![],
    };
    let mut bytes = 0u64;
    for entry in indexes {
        bytes = bytes.saturating_add(entry.size);
        if bytes > 128 << 20 || out.entries.len() > 256 {
            return Err(upstream("RPM metadata limit exceeded"));
        }
        let data = index(s, input, &entry).await?;
        if entry == primary {
            let name = entry.path.clone();
            out.files = parse(move || pkgpod_rpm::upstream::packages(&name, &data)).await?;
        }
        out.entries.push(entry);
    }
    Ok(out)
}

// APKINDEX v2 supplies the control checksum, not the SHA-256 of the
// complete archive. Fetch every selected body before publishing a mirror.
async fn apk(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    use pkgpod_registry::apk_source;
    let mut archive = Archive::default();
    let mut budget = 128_u64 << 20;
    for arch in &input.config.architectures {
        let path = format!("{arch}/APKINDEX.tar.gz");
        let data = s.remote.metadata(&input.url, &path, MANIFEST).await?;
        let manifest = format!("{arch}/APKINDEX.pkgpod.json");
        let arch = arch.clone();
        let (data, packages) = parse(move || {
            let packages = apk_source::index(&data, &arch)?;
            Ok((data, packages))
        })
        .await?;
        archive.entries.push(save(s, path, &data).await?);
        if archive.files.len() + packages.len() > MAX_FILES {
            return Err(upstream("Select a smaller APK source"));
        }
        let start = archive.files.len();
        if input.mode == "proxy" {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Hashes {
                index_sha256: String,
                files: BTreeMap<String, String>,
            }
            let raw = s.remote.metadata(&input.url, &manifest, MANIFEST).await?;
            let mut hashes: Hashes = serde_json::from_slice(&raw)
                .map_err(|_| upstream("Expected an APKINDEX.pkgpod.json sidecar"))?;
            if hashes.index_sha256 != hex::encode(Sha256::digest(&data))
                || hashes.files.len() != packages.len()
            {
                return Err(upstream("APK hash list does not match the upstream index"));
            }
            for package in packages {
                let sha256 = hashes
                    .files
                    .remove(&package.path)
                    .ok_or_else(|| upstream("Missing APK object hash"))?;
                archive.files.push(Entry {
                    path: package.path,
                    size: package.size,
                    sha256,
                });
            }
            archive.entries.push(save(s, manifest, &raw).await?);
            continue;
        }
        for package in packages {
            budget = budget
                .checked_sub(package.size)
                .ok_or_else(|| upstream("APK mirror exceeds 128 MiB"))?;
            let bytes = s
                .remote
                .metadata(&input.url, &package.path, package.size)
                .await?;
            let (bytes, entry) = parse(move || {
                let entry = apk_source::verify(&package, &bytes)?;
                Ok((bytes, entry))
            })
            .await?;
            s.store
                .put_verified(bytes.as_slice(), entry.size, &entry.sha256)
                .await?;
            archive.files.push(entry);
        }
        let hashes = archive.files[start..]
            .iter()
            .map(|f| (f.path.clone(), f.sha256.clone()))
            .collect();
        let raw = pkgpod_registry::apk::sidecar(&data, &hashes).map_err(upstream)?;
        archive.entries.push(save(s, manifest, &raw).await?);
    }
    Ok(archive)
}
