// SPDX-License-Identifier: AGPL-3.0-only
//! Offline restore and online, self-contained snapshots. The immutable SQLite
//! snapshot is also the object inventory, so the manifest need not hold a
//! second in-memory list of every file in repository history.

mod catalog;
mod content;
#[cfg(test)]
mod tests;

use super::{APPLICATION, SCHEMA};
use content::Operation;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

type Checked<T> = Result<T, Box<dyn std::error::Error>>;

const DB: &str = "catalog.sqlite";
const MANIFEST: &str = "manifest.json";
const COMPLETE: &str = "COMPLETE";
const FORMAT: u32 = 1;
const MAX_MANIFEST: u64 = 16 << 20;

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: i32,
    pub objects: u64,
    pub object_bytes: u64,
    pub keys: u64,
    pub database_bytes: u64,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    application_id: i32,
    catalog_sha256: String,
    key_sha256: BTreeMap<String, String>,
    report: Report,
}

fn directory(path: &Path) -> Checked<()> {
    if !path.symlink_metadata()?.is_dir() {
        return Err(format!("expected directory: {}", path.display()).into());
    }
    Ok(())
}

fn regular(path: &Path) -> Checked<u64> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() {
        return Err(format!("expected regular file: {}", path.display()).into());
    }
    Ok(meta.len())
}

fn new_file(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn sync_dir(_path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(_path)?.sync_all()?;
    Ok(())
}

fn init_directory(path: &Path) -> io::Result<()> {
    let mut options = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut options, 0o700);
    options.create(path)
}

fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = new_file(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn publish(out: &Path, build: impl FnOnce(&Path) -> Checked<Report>) -> Checked<Report> {
    if out.try_exists()? {
        return Err(format!("destination already exists: {}", out.display()).into());
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let stage = builder.prefix(".pkgpod-copy-").tempdir_in(parent)?;
    let report = build(stage.path())?;
    sync_dir(stage.path())?;
    // Do not replace even an empty directory created by another process after
    // the initial check. Stage alongside the destination for atomic visibility.
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, stage.path(), CWD, out, RenameFlags::NOREPLACE)?;
    }
    #[cfg(target_os = "windows")]
    fs::rename(stage.path(), out)?;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "windows"
    )))]
    return Err("atomic no-replace directory publication is unsupported on this platform".into());
    let _ = stage.keep();
    sync_dir(parent)?;
    Ok(report)
}

fn read_manifest(root: &Path) -> Checked<Manifest> {
    directory(root)?;
    for item in fs::read_dir(root)? {
        let item = item?;
        if !matches!(
            item.file_name().to_str(),
            Some(DB | MANIFEST | COMPLETE | "objects" | "keys")
        ) {
            return Err(format!("unexpected backup file: {}", item.path().display()).into());
        }
    }
    let marker = root.join(COMPLETE);
    let path = root.join(MANIFEST);
    if regular(&marker).ok() != Some(65) || !matches!(regular(&path), Ok(1..=MAX_MANIFEST)) {
        return Err("backup incomplete: missing or invalid completion marker or manifest".into());
    }
    let bytes = fs::read(path)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    if fs::read(marker)? != format!("{digest}\n").as_bytes() {
        return Err("backup manifest checksum mismatch".into());
    }
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    if manifest.format != FORMAT
        || manifest.application_id != APPLICATION
        || catalog::expected_layout(manifest.report.schema).is_none()
    {
        return Err("unsupported backup format, application or catalog schema".into());
    }
    Ok(manifest)
}

fn check(root: &Path) -> Checked<Manifest> {
    let manifest = read_manifest(root)?;
    let db_path = root.join(DB);
    let digest = content::transfer(&db_path, None, manifest.report.database_bytes)?;
    if digest != manifest.catalog_sha256 {
        return Err("backup catalog checksum mismatch".into());
    }
    let db = catalog::inspect(&db_path, manifest.report.schema)?;
    let keys = content::keys(&db, root, None)?;
    if keys != manifest.key_sha256 || keys.len() as u64 != manifest.report.keys {
        return Err("backup signing key set or checksum mismatch".into());
    }
    let (count, bytes) = content::objects(&db, root, &[], Operation::VerifyArchive)?;
    if count != manifest.report.objects || bytes != manifest.report.object_bytes {
        return Err("backup object inventory mismatch".into());
    }
    Ok(manifest)
}

/// Verify all references using a private catalog snapshot. Only the database
/// and signing keys use temporary space. Object bodies are hashed in place.
pub fn check_live(root: &Path, volumes: &[PathBuf]) -> Result<Report, String> {
    fn run(root: &Path, volumes: &[PathBuf]) -> Checked<Report> {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let stage = builder.prefix("pkgpod-check-").tempdir()?;
        let path = stage.path().join(DB);
        catalog::snapshot(&root.join(DB), &path)?;
        let db = catalog::inspect(&path, SCHEMA)?;
        let keys = content::keys(&db, root, Some(stage.path()))?;
        let (objects, object_bytes) = content::objects(&db, root, volumes, Operation::CheckLive)?;
        Ok(Report {
            schema: SCHEMA,
            objects,
            object_bytes,
            keys: keys.len() as u64,
            database_bytes: regular(&path)?,
        })
    }
    run(root, volumes).map_err(|e| e.to_string())
}

/// Online snapshot. Missing proxy content blocks publication: a successful
/// backup can be restored without an upstream server or a local cache.
pub fn create(root: &Path, out: &Path, volumes: &[PathBuf]) -> Result<Report, String> {
    publish(out, |stage| {
        let path = stage.join(DB);
        catalog::snapshot(&root.join(DB), &path)?;
        let db = catalog::inspect(&path, SCHEMA)?;
        let keys = content::keys(&db, root, Some(stage))?;
        let (objects, object_bytes) = content::objects(&db, root, volumes, Operation::Copy(stage))?;
        drop(db);
        let size = regular(&path)?;
        let report = Report {
            schema: SCHEMA,
            objects,
            object_bytes,
            keys: keys.len() as u64,
            database_bytes: size,
        };
        let manifest = Manifest {
            format: FORMAT,
            application_id: APPLICATION,
            catalog_sha256: content::transfer(&path, None, size)?,
            key_sha256: keys,
            report: report.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err("backup manifest too large".into());
        }
        write(&stage.join(MANIFEST), &bytes)?;
        let digest = hex::encode(Sha256::digest(&bytes));
        write(&stage.join(COMPLETE), format!("{digest}\n").as_bytes())?;
        Ok(report)
    })
    .map_err(|e| e.to_string())
}

/// Validate a completed backup in place. Nothing is created in the backup.
pub fn verify(backup: &Path) -> Result<Report, String> {
    check(backup).map(|m| m.report).map_err(|e| e.to_string())
}

/// Verify everything before even creating the staging directory. Recheck
/// digests during copying and derive paths from the copied catalog.
/// Preserve the catalog byte-for-byte. Normal server startup migrates the
/// restored copy transactionally, without writing to the backup.
pub fn restore(backup: &Path, out: &Path) -> Result<Report, String> {
    let manifest = check(backup).map_err(|e| e.to_string())?;
    publish(out, |stage| {
        let path = stage.join(DB);
        if content::transfer(
            &backup.join(DB),
            Some(&path),
            manifest.report.database_bytes,
        )? != manifest.catalog_sha256
        {
            return Err("catalog changed during restore".into());
        }
        let db = catalog::inspect(&path, manifest.report.schema)?;
        if content::keys(&db, backup, Some(stage))? != manifest.key_sha256 {
            return Err("signing keys changed during restore".into());
        }
        content::objects(&db, backup, &[], Operation::Copy(stage))?;
        Ok(manifest.report)
    })
    .map_err(|e| e.to_string())
}
