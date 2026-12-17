// SPDX-License-Identifier: AGPL-3.0-only
//! Portable, content-addressed release snapshots. Only validated SHA-256
//! strings are used as local object names. Repository paths remain metadata.
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

use pkgpod_model::{Bundle, BundleInput, Create, Entry, Pin, Publish, Repo, Snapshot, Version};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    display::{Row, print},
    http::{Api, Error, Result, checked, file_path, read, repo_name},
};

const FORMAT: &str = "pkgpod-bundle-v1";
const MAX_MANIFEST: u64 = 64 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    format: String,
    pub(crate) name: String,
    pub(crate) digest: String,
    pub(crate) members: Vec<Member>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Member {
    pub(crate) pin: Pin,
    pub(crate) files: Vec<Entry>,
}

#[derive(Serialize)]
struct Receipt<'a> {
    name: &'a str,
    digest: &'a str,
    repositories: usize,
    files: usize,
    objects: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<Bundle>,
}

impl Row for Receipt<'_> {
    const HEADER: &'static str = "SOURCE\tSHA256\tREPOSITORIES\tFILES\tOBJECTS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.name, self.digest, self.repositories, self.files, self.objects
        )?;
        if let Some(bundle) = &self.bundle {
            writeln!(out, "{}", Bundle::HEADER)?;
            bundle.row(out)?;
        }
        Ok(())
    }
}

fn receipt(manifest: &Manifest, objects: usize, bundle: Option<Bundle>, json: bool) -> Result<()> {
    print(
        &Receipt {
            name: &manifest.name,
            digest: &manifest.digest,
            repositories: manifest.members.len(),
            files: manifest.members.iter().map(|m| m.files.len()).sum(),
            objects,
            bundle,
        },
        json,
    )
}

// Match the server's sha256("pkgpod-bundle-v1\n" || [pin, entries] || "\n" ...).
fn digest<'a>(pins: impl IntoIterator<Item = &'a Pin>, members: &[Member]) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(FORMAT.as_bytes());
    hash.update(b"\n");
    for (pin, member) in pins.into_iter().zip(members) {
        hash.update(serde_json::to_vec(&(pin, &member.files)).map_err(io::Error::other)?);
        hash.update(b"\n");
    }
    Ok(hex::encode(hash.finalize()))
}

// Canonical ordering also rules out duplicate pins and file paths.
fn metadata<'a>(manifest: &'a Manifest, expected: Option<&str>) -> Result<BTreeMap<&'a str, u64>> {
    repo_name(&manifest.name)?;
    if manifest.format != FORMAT || !(1..=32).contains(&manifest.members.len()) {
        return Err(Error::input("invalid bundle format or member count"));
    }
    let mut objects = BTreeMap::new();
    let mut previous = "";
    for Member { pin, files } in &manifest.members {
        repo_name(&pin.repo)?;
        if pin.repo.as_str() <= previous || pin.version == 0 || pin.version > i64::MAX as u64 {
            return Err(Error::input(
                "expected sorted unique repository pins at positive versions",
            ));
        }
        previous = &pin.repo;
        let mut previous_path = "";
        for file in files {
            file_path(&file.path)?;
            if file.path.as_str() <= previous_path {
                return Err(Error::input("expected sorted unique paths"));
            }
            previous_path = &file.path;
            let sha = file.sha256.as_str();
            if sha.len() != 64
                || !sha
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                || objects
                    .insert(sha, file.size)
                    .is_some_and(|size| size != file.size)
            {
                return Err(Error::input("invalid SHA-256 or inconsistent object size"));
            }
        }
    }
    let pins = manifest.members.iter().map(|m| &m.pin);
    if digest(pins, &manifest.members)? != manifest.digest
        || expected.is_some_and(|s| s != manifest.digest)
    {
        return Err(Error::input("bundle digest mismatch"));
    }
    Ok(objects)
}

fn regular(path: &Path, max: u64) -> Result<File> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
    if !meta.is_file() || meta.len() > max {
        return Err(Error::input(format!(
            "expected a regular file of at most {max} bytes: {}",
            path.display()
        )));
    }
    Ok(File::open(path)?)
}

fn check_object(dir: &Path, sha: &str, size: u64) -> Result<()> {
    let mut file = regular(&dir.join(sha), size)?.take(size.saturating_add(1));
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut read = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        hash.update(&buf[..n]);
    }
    if read != size || hex::encode(hash.finalize()) != sha {
        return Err(Error::input(format!(
            "object size or digest mismatch: {sha}"
        )));
    }
    Ok(())
}

fn load(dir: &Path, expected: Option<&str>) -> Result<(Manifest, usize)> {
    let mut data = Vec::new();
    regular(&dir.join("manifest.json"), MAX_MANIFEST)?
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_MANIFEST {
        return Err(Error::input("manifest exceeds 64 MiB"));
    }
    let manifest: Manifest = serde_json::from_slice(&data)
        .map_err(|e| Error::input(format!("invalid bundle manifest: {e}")))?;
    let objects = metadata(&manifest, expected)?;
    let folder = dir.join("objects");
    if !folder.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(Error::input("expected an objects directory"));
    }
    for item in fs::read_dir(&folder)? {
        let item = item?;
        if !item
            .file_name()
            .to_str()
            .is_some_and(|name| objects.contains_key(name))
        {
            return Err(Error::input("unlisted entry in objects directory"));
        }
    }
    for (&sha, &size) in &objects {
        check_object(&folder, sha, size)?;
    }
    let count = objects.len();
    Ok((manifest, count))
}

pub(crate) fn verify(dir: &Path, expected: Option<&str>, json: bool) -> Result<()> {
    let (manifest, count) = load(dir, expected)?;
    receipt(&manifest, count, None, json)
}

fn publish_directory(source: &Path, target: &Path) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, source, CWD, target, RenameFlags::NOREPLACE)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        // Windows refuses to replace an existing directory in a rename.
        fs::rename(source, target)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )))]
    {
        let _ = (source, target);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "atomic directory publication unavailable",
        ))
    }
}

pub(crate) async fn pinned(api: &Api, name: &str) -> Result<(Manifest, usize)> {
    repo_name(name)?;
    let bundle: Bundle = read(api.client.get(api.item("bundles", name)?)).await?;
    let mut manifest = Manifest {
        format: FORMAT.into(),
        name: name.into(),
        digest: bundle.digest,
        members: Vec::new(),
    };
    for pin in bundle.pins {
        let request = api
            .client
            .get(api.repo(&pin.repo, "files")?)
            .query(&[("version", pin.version)]);
        let mut snapshot: Snapshot = read(request).await?;
        if snapshot.version != pin.version {
            return Err(Error::protocol("wrong repository version returned"));
        }
        snapshot.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        manifest.members.push(Member {
            pin,
            files: snapshot.files,
        });
    }
    manifest
        .members
        .sort_unstable_by(|a, b| a.pin.repo.cmp(&b.pin.repo));
    let count = metadata(&manifest, None)?.len();
    Ok((manifest, count))
}

/// Download only manifests' unique objects. The declared byte count is a
/// hard write limit, including for streaming responses without Content-Length.
pub(crate) async fn download_objects(api: &Api, manifest: &Manifest, folder: &Path) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut downloaded = HashSet::new();
    for Member { pin, files } in &manifest.members {
        for file in files {
            if !downloaded.insert(&file.sha256) {
                continue;
            }
            let request = api
                .client
                .get(api.repo(&pin.repo, "download")?)
                .query(&[("path", &file.path)])
                .query(&[("version", pin.version)]);
            let mut response = checked(request).await?;
            if response.status() != reqwest::StatusCode::OK
                || response.content_length().is_some_and(|n| n != file.size)
            {
                return Err(Error::protocol("unexpected object response or size"));
            }
            let target = folder.join(&file.sha256);
            let mut output = tokio::fs::File::create_new(&target).await?;
            let mut remaining = file.size;
            while let Some(chunk) = response.chunk().await? {
                remaining = remaining
                    .checked_sub(chunk.len() as u64)
                    .ok_or_else(|| Error::protocol("object exceeds its declared size"))?;
                output.write_all(&chunk).await?;
            }
            output.flush().await?;
            output.sync_all().await?;
            drop(output);
            check_object(folder, &file.sha256, file.size)?;
        }
    }
    Ok(())
}

pub(crate) async fn export(api: &Api, name: &str, target: &Path, json: bool) -> Result<()> {
    if target.try_exists()? || target.is_symlink() {
        return Err(Error::input("bundle output directory already exists"));
    }
    let (manifest, count) = pinned(api, name).await?;
    let bytes = serde_json::to_vec(&manifest).map_err(io::Error::other)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err(Error::input("manifest exceeds 64 MiB"));
    }
    let parent = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::tempdir_in(parent)?;
    let folder = stage.path().join("objects");
    fs::create_dir(&folder)?;
    download_objects(api, &manifest, &folder).await?;
    let mut output = File::create_new(stage.path().join("manifest.json"))?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    drop(output);
    #[cfg(unix)]
    for path in [&folder, stage.path()] {
        File::open(path)?.sync_all()?;
    }
    publish_directory(stage.path(), target)?;
    let _ = stage.keep();
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    receipt(&manifest, count, None, json)
}

// Even a batch of maximum-length JSON-escaped paths fits in the API's
// 2 MiB JSON request limit. A snapshot may span many publications.
const BATCH: usize = 200;

fn operation(digest: &str, version: u64) -> String {
    format!("import-{digest}-{version}")
}

async fn upload(api: &Api, repo: &str, objects: &Path, entries: &[Entry]) -> Result<()> {
    #[derive(Deserialize)]
    struct Staged {
        size: u64,
        sha256: String,
    }
    let mut seen = HashSet::new();
    for entry in entries {
        if !seen.insert(&entry.sha256) {
            continue;
        }
        let file = regular(&objects.join(&entry.sha256), entry.size)?;
        let request = api
            .client
            .put(api.root.join("blobs").expect("constant URL"))
            .query(&[("repo", repo)])
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest::header::CONTENT_LENGTH, entry.size)
            .body(tokio::fs::File::from_std(file));
        let staged: Staged = read(request).await?;
        if staged.size != entry.size || staged.sha256 != entry.sha256 {
            return Err(Error::protocol(
                "staged object differs from the offline manifest",
            ));
        }
    }
    Ok(())
}

async fn preflight(api: &Api, input: &BundleInput, manifest: &Manifest) -> Result<HashSet<String>> {
    let bundles: Vec<Bundle> = read(
        api.client
            .get(api.root.join("bundles").expect("constant URL")),
    )
    .await?;
    if bundles
        .iter()
        .any(|b| b.name == input.name && b.pins != input.pins)
    {
        return Err(Error::input(
            "bundle name already exists with different pins",
        ));
    }
    let repos: Vec<Repo> = read(api.client.get(api.repos())).await?;
    let mut completed = HashSet::new();
    for (pin, member) in input.pins.iter().zip(&manifest.members) {
        let Some(repo) = repos.iter().find(|r| r.name == pin.repo) else {
            continue;
        };
        let conflict = || {
            Error::input(format!(
                "repository {} already exists, choose a fresh prefix",
                pin.repo
            ))
        };
        // A replay may reuse a finished repository but must never write to it.
        if repo.group || repo.head != pin.version {
            return Err(conflict());
        }
        let mut jobs = api.repo(&pin.repo, "jobs")?;
        jobs.path_segments_mut()
            .expect("HTTP URL")
            .push(&operation(&manifest.digest, pin.version));
        let result: Version = read(api.client.get(jobs)).await?;
        let mut state: Snapshot = read(api.client.get(api.repo(&pin.repo, "files")?)).await?;
        state.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        if result.version != pin.version
            || state.version != pin.version
            || state.files != member.files
        {
            return Err(conflict());
        }
        completed.insert(pin.repo.clone());
    }
    Ok(completed)
}

pub(crate) async fn import(
    api: &Api,
    dir: &Path,
    prefix: &str,
    expected: Option<&str>,
    json: bool,
) -> Result<()> {
    // Verify the entire input and every destination before any remote mutations.
    let (manifest, count) = load(dir, expected)?;
    let prepared = prepare(api, &manifest, prefix).await?;
    restore(api, &dir.join("objects"), &manifest, count, prepared, json).await
}

pub(crate) struct Prepared {
    input: BundleInput,
    completed: HashSet<String>,
}

pub(crate) async fn prepare(api: &Api, manifest: &Manifest, prefix: &str) -> Result<Prepared> {
    repo_name(prefix)?;
    let name = format!("{prefix}-{}", manifest.name);
    repo_name(&name)?;
    let mut pins = Vec::new();
    for member in &manifest.members {
        let repo = format!("{prefix}-{}", member.pin.repo);
        repo_name(&repo)?;
        if member.files.is_empty()
            || member
                .files
                .iter()
                .any(|file| file.size > pkgpod_model::MAX_FILE_BYTES)
        {
            return Err(Error::input(
                "import requires nonempty snapshots with objects up to 10 GiB",
            ));
        }
        pins.push(Pin {
            repo,
            version: member.files.len().div_ceil(BATCH) as u64,
        });
    }
    let input = BundleInput { name, pins };
    let completed = preflight(api, &input, manifest).await?;
    Ok(Prepared { input, completed })
}

pub(crate) async fn restore(
    api: &Api,
    objects: &Path,
    manifest: &Manifest,
    count: usize,
    prepared: Prepared,
    json: bool,
) -> Result<()> {
    let Prepared { input, completed } = prepared;
    for (pin, member) in input.pins.iter().zip(&manifest.members) {
        if completed.contains(&pin.repo) {
            continue;
        }
        let repo: Repo = read(api.client.post(api.repos()).json(&Create {
            name: pin.repo.clone(),
        }))
        .await?;
        if repo.name != pin.repo || repo.head != 0 || repo.group {
            return Err(Error::protocol("expected a new, empty repository"));
        }
        for (batch, files) in member.files.chunks(BATCH).enumerate() {
            upload(api, &pin.repo, objects, files).await?;
            let base = batch as u64;
            let publication = Publish {
                base,
                request_id: operation(&manifest.digest, base + 1),
                put: files.to_vec(),
                delete: Vec::new(),
            };
            let version: Version = read(
                api.client
                    .post(api.repo(&pin.repo, "publish")?)
                    .json(&publication),
            )
            .await?;
            if version.version != base + 1 {
                return Err(Error::protocol("unexpected imported version"));
            }
        }
    }
    let request = api
        .client
        .post(api.root.join("bundles").expect("constant URL"))
        .json(&input);
    let bundle: Bundle = read(request).await?;
    // A restored release has different repository names and version numbers.
    // Recompute the destination digest over the original snapshot contents.
    if bundle.name != input.name
        || bundle.pins != input.pins
        || bundle.digest != digest(&input.pins, &manifest.members)?
    {
        return Err(Error::protocol("unexpected imported bundle"));
    }
    receipt(manifest, count, Some(bundle), json)
}
