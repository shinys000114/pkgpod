// SPDX-License-Identifier: AGPL-3.0-only
//! Build a closed set of allowed downloads from metadata before making any
//! of it public. The upstream package index and original signature stay paired.
use super::{ApiResult, Service, SourceInput, guide, internal, upstream};
use pkgpod_model::{Entry, valid_path};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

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
    let c = &input.config;
    let prefix = guide::prefix(c);
    let mut archive = match c.format.as_str() {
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
        "deb" => apt(s, input).await?,
        "rpm" => rpm(s, input).await?,
        "apk" => apk(s, input).await?,
        _ => return Err(upstream("Unknown source format")),
    };
    let mut files = BTreeMap::new();
    for file in archive.files.drain(..) {
        if !valid_path(&file.path)
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || file.size > OBJECT
        {
            return Err(upstream("Invalid path, size or SHA-256 in source"));
        }
        if let Some(other) = files.insert(file.path.clone(), file.clone())
            && other != file
        {
            return Err(upstream("Ambiguous source path"));
        }
        if files.len() > MAX_FILES {
            return Err(upstream("Select a smaller source (at most 10000 files)"));
        }
    }
    archive.files = files.into_values().collect();
    archive.entries.extend(archive.files.iter().cloned());
    for entry in &mut archive.entries {
        entry.path.insert_str(0, &prefix);
        guide::check_mount(&entry.path)?;
    }
    for path in guide::key_paths(c) {
        archive
            .entries
            .push(save(s, path, input.key_armor.as_bytes()).await?);
    }
    if input.mode == "mirror" {
        for file in &archive.files {
            s.remote.ensure(&s.store, file, Some(&input.url)).await?;
        }
    }
    Ok(archive)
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

async fn apt(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let c = &input.config;
    let dir = format!("dists/{}/", c.suite);
    let path = format!("{dir}InRelease");
    let signed = s.remote.metadata(&input.url, &path, MANIFEST).await?;
    let key = input.key_armor.clone();
    let suite = c.suite.clone();
    let (fingerprint, indexes, signed) = parse(move || {
        let (fingerprint, release) = pkgpod_sign::verify_clear(&key, &signed)?;
        let text = std::str::from_utf8(&release).map_err(|_| "Invalid APT Release text")?;
        if !text.lines().any(|v| {
            v.strip_prefix("Suite:")
                .or_else(|| v.strip_prefix("Codename:"))
                .is_some_and(|s| s.trim() == suite)
        }) {
            return Err("Unexpected APT suite".into());
        }
        Ok((
            fingerprint,
            pkgpod_deb::upstream::indexes(&release)?,
            signed,
        ))
    })
    .await?;
    let mut out = Archive {
        fingerprint,
        entries: vec![save(s, path, &signed).await?],
        files: vec![],
    };
    // A Release can include the digest of a plain Packages file even
    // when only the compressed forms are available on the server.
    let mut variants = BTreeMap::<String, Vec<Entry>>::new();
    let mut aliases = HashSet::new();
    let mut bytes = 0u64;
    for entry in indexes {
        let Some((parent, _)) = entry.path.rsplit_once('/') else {
            continue;
        };
        let Some((component, arch)) = parent.split_once("/binary-") else {
            continue;
        };
        if !c.components.iter().any(|v| v == component)
            || (arch != "all" && !c.architectures.iter().any(|v| v == arch))
        {
            continue;
        }
        bytes = bytes.saturating_add(entry.size);
        if bytes > 128 << 20 {
            return Err(upstream("Select fewer APT components or architectures"));
        }
        variants.entry(parent.to_owned()).or_default().push(entry);
        if variants.len() > 128 {
            return Err(upstream("Too many APT index variants"));
        }
    }
    for (parent, mut entries) in variants.clone() {
        entries.sort_by_key(|e| e.path.ends_with("/Packages"));
        let mut unpacked: Option<Vec<u8>> = None;
        for mut entry in entries {
            let alias = format!("{dir}{parent}/by-hash/SHA256/{}", entry.sha256);
            entry.path.insert_str(0, &dir);
            let plain = entry.path.ends_with("/Packages");
            let data = if plain && let Some(ref raw) = unpacked {
                s.store
                    .put_verified(&raw[..], entry.size, &entry.sha256)
                    .await
                    .map_err(|_| upstream("APT Packages differs from signed checksum"))?;
                None
            } else {
                Some(index(s, input, &entry).await?)
            };
            if let Some(data) = data {
                let path = entry.path.clone();
                let decoded = parse(move || pkgpod_deb::upstream::unpack(&path, &data)).await?;
                if unpacked.as_ref().is_some_and(|first| *first != decoded) {
                    return Err(upstream("APT Packages variants disagree"));
                }
                unpacked = Some(decoded);
            }
            if aliases.insert(alias.clone()) {
                out.entries.push(Entry {
                    path: alias,
                    ..entry.clone()
                });
            }
            out.entries.push(entry);
        }
        let raw = unpacked.ok_or_else(|| upstream("Empty APT index set"))?;
        out.files
            .extend(parse(move || pkgpod_deb::upstream::packages("Packages", &raw)).await?);
        if out.files.len() > MAX_FILES * 4 {
            return Err(upstream("Too many APT records"));
        }
    }
    if variants.is_empty()
        || c.components.iter().any(|comp| {
            c.architectures.iter().any(|arch| {
                arch != "all" && !variants.contains_key(&format!("{comp}/binary-{arch}"))
            })
        })
    {
        return Err(upstream("Selected APT indexes are absent"));
    }
    Ok(out)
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
    }
    Ok(archive)
}
