// SPDX-License-Identifier: AGPL-3.0-only

//! Immutable, content-addressed objects across local filesystems.
//!
//! A successful put makes an object durable, not visible in a repository.
//! A transaction can reference it only after put returns. Cancellation during
//! the final filesystem operation can leave a complete but unreferenced object.

#![forbid(unsafe_code)]

mod cache;
mod capacity;
pub mod cleanup;
pub use cache::CacheStatus;
pub use capacity::Capacity;
#[cfg(test)]
mod media_tests;
pub mod placement;
mod range;
#[cfg(test)]
mod tests;
mod volume;
pub use volume::check_layout;

use std::fs;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use volume::Disk;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempPath};
use tokio::fs::File;
#[cfg(test)]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, Take};

const CHUNK: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("byte range is not satisfiable")]
    Range,
    #[error("object exceeds the configured size limit")]
    TooLarge,
    #[error("expected a lowercase SHA-256 digest")]
    InvalidDigest,
    #[error("stored object does not match its expected contents")]
    Corrupt,
    #[error("upload stream interrupted: {0}")]
    Input(#[source] io::Error),
    #[error("storage I/O: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Blob {
    pub sha256: String,
    pub size: u64,
}

/// The returned reader is bound to one open file, even if the repository
/// publishes a new version while the client is downloading.
#[derive(Debug)]
pub struct Read {
    pub reader: Take<File>,
    pub start: u64,
    pub len: u64,
    pub total: u64,
    pub partial: bool,
}

#[derive(Debug, Clone)]
pub struct Store {
    disks: Arc<[Disk]>,
    io_ms: Arc<std::sync::atomic::AtomicU64>,
    reserve_bytes: u64,
    cache: Option<Arc<cache::Cache>>,
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}

impl Store {
    /// Peak staging write, flush or source-open latency in this process.
    pub fn take_io_ms(&self) -> u64 {
        self.io_ms.swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    fn observe_io(&self, start: std::time::Instant) {
        self.io_ms.fetch_max(
            start.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    /// Synchronous final check for the catalog writer. The cache is disposable.
    pub fn check_media(&self) -> io::Result<()> {
        for disk in self.disks.iter() {
            disk.check()?;
        }
        Ok(())
    }

    pub fn open(root: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with(root.as_ref(), &[], None, 0)
    }

    /// Extra volume and SSD roots must already be mounted. Only the primary
    /// directory may be created. Every registered data volume must be present
    /// on restart, while the disposable cache can be omitted.
    pub fn open_with(
        root: &Path,
        volumes: &[PathBuf],
        cache: Option<&Path>,
        cache_bytes: u64,
    ) -> Result<Self, Error> {
        Self::open_reserved(root, volumes, cache, cache_bytes, 0)
    }

    /// Keep a minimum free-space floor on each canonical filesystem. Reads
    /// remain available when the floor is already reached at startup.
    pub fn open_reserved(
        root: &Path,
        volumes: &[PathBuf],
        cache: Option<&Path>,
        cache_bytes: u64,
        reserve_bytes: u64,
    ) -> Result<Self, Error> {
        #[cfg(not(unix))]
        if reserve_bytes != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "disk reserves require filesystem capacity support",
            )
            .into());
        }
        if cache.is_some() && cache_bytes == 0 {
            return Err(io::Error::other("expected positive cache size").into());
        }
        let (disks, cache) = volume::configure(root, volumes, cache)?;
        let cache = cache
            .map(|disk| {
                let floor = if disks.iter().any(|d| d.device_id() == disk.device_id()) {
                    reserve_bytes
                } else {
                    0
                };
                cache::Cache::open(disk, cache_bytes, floor)
            })
            .transpose()?
            .map(Arc::new);
        Ok(Self {
            disks: disks.into(),
            io_ms: Default::default(),
            reserve_bytes,
            cache,
        })
    }

    #[cfg(test)]
    fn path(&self, digest: &str) -> Result<PathBuf, Error> {
        if !valid_digest(digest) {
            return Err(Error::InvalidDigest);
        }
        Ok(self.disks[0].path(digest))
    }

    /// Receive at most one extra byte to distinguish EOF at the exact limit
    /// from an oversized stream. No bytes beyond the limit go to disk.
    pub async fn put(&self, reader: impl AsyncRead + Unpin, max_bytes: u64) -> Result<Blob, Error> {
        self.ingest(reader, max_bytes, None).await
    }

    /// Only link an upstream object after verifying its index declaration.
    pub async fn put_verified(
        &self,
        reader: impl AsyncRead + Unpin,
        size: u64,
        sha256: &str,
    ) -> Result<Blob, Error> {
        self.ingest(reader, size, Some(sha256)).await
    }

    async fn ingest(
        &self,
        mut reader: impl AsyncRead + Unpin,
        max_bytes: u64,
        expected: Option<&str>,
    ) -> Result<Blob, Error> {
        let store = self.clone();
        let incoming = blocking(move || {
            store.disks[0].check()?;
            let _metadata = store.reserve_staging(1)?;
            Ok(NamedTempFile::new_in(&store.disks[0].root)?)
        })
        .await?;
        let (mut file, temp) = incoming.into_parts();
        let mut hash = Sha256::new();
        let mut size = 0u64;
        let mut buf = vec![0; CHUNK];
        loop {
            let left = max_bytes - size;
            let room = left.saturating_add(1).min(CHUNK as u64) as usize;
            let n = reader.read(&mut buf[..room]).await.map_err(Error::Input)?;
            if n == 0 {
                break;
            }
            if n as u64 > left {
                return Err(Error::TooLarge);
            }
            hash.update(&buf[..n]);
            // Reserve the actual chunk, never the maximum upload limit.
            // Run admission and write together: cancelling the async future
            // cannot release a reservation before its blocking write ends.
            let store = self.clone();
            (file, buf) = blocking(move || {
                let _reservation = store.reserve_staging(n as u64)?;
                let start = std::time::Instant::now();
                let written = io::Write::write_all(&mut file, &buf[..n]);
                store.observe_io(start);
                written?;
                Ok((file, buf))
            })
            .await?;
            size += n as u64;
        }
        let sha256 = hex::encode(hash.finalize());
        if expected.is_some_and(|digest| digest != sha256 || size != max_bytes) {
            return Err(Error::Corrupt);
        }
        let store = self.clone();
        let blob = Blob { sha256, size };
        blocking(move || {
            let start = std::time::Instant::now();
            let synced = file.sync_all();
            store.observe_io(start);
            synced?;
            drop(file);
            store.publish(temp, &blob)?;
            Ok(blob)
        })
        .await
    }

    fn publish(&self, temp: TempPath, blob: &Blob) -> Result<(), Error> {
        let hash = &blob.sha256;
        let _guard = self.disks[0].lock(false)?;
        if let Some(policy) = placement::policy::load(&self.disks)? {
            return policy.publish(&self.disks, blob, &temp, self.reserve_bytes);
        }
        // Search before placement: adding a disk must not move or duplicate
        // an existing object. Offline roots could contain this digest.
        for disk in self.disks.iter() {
            if let Some(mut file) = disk.object(hash)? {
                copy_verified(&mut file, &mut io::sink(), hash, blob.size)?;
                return durable(disk, hash);
            }
        }

        // Writers with the same membership always select the same shard.
        let bucket = u64::from_str_radix(&hash[..16], 16).map_err(|_| Error::InvalidDigest)?;
        let idx = (bucket % self.disks.len() as u64) as usize;
        let disk = &self.disks[idx];
        disk.check()?;
        let staged = if idx == 0 {
            temp
        } else {
            // A hard link cannot span devices. Copy into a temporary file
            // on the selected disk and verify it before the atomic link.
            self.disks[0].check()?;
            let mut src = fs::File::open(&temp)?;
            let _reservation = capacity::reserve(disk, blob.size, self.reserve_bytes)?;
            let mut out = NamedTempFile::new_in(&disk.root)?;
            copy_verified(&mut src, &mut out, hash, blob.size)?;
            out.as_file().sync_all()?;
            temp.close()?;
            out.into_temp_path()
        };
        disk.check()?;
        let dest = disk.path(hash);
        let shard = dest.parent().expect("digest paths have a shard directory");
        // Leave one allocation unit for the shard and directory entry.
        let _metadata = capacity::reserve(disk, 1, self.reserve_bytes)?;
        match fs::create_dir(shard) {
            Ok(()) => (),
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(shard)?.is_dir() => {}
            Err(e) => return Err(e.into()),
        }
        disk.check()?;
        match fs::hard_link(&staged, &dest) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let mut file = disk.object(hash)?.ok_or(Error::Corrupt)?;
                copy_verified(&mut file, &mut io::sink(), hash, blob.size)?;
            }
            Err(e) => return Err(e.into()),
        }
        staged.close()?;
        durable(disk, hash)
    }

    fn canonical(
        &self,
        digest: &str,
        size: u64,
        require_copies: bool,
    ) -> Result<(fs::File, &Disk), Error> {
        if !valid_digest(digest) {
            return Err(Error::InvalidDigest);
        }
        // A move may switch to a root already passed in this search.
        // Keep the selected file open as the move releases the old name.
        #[cfg(unix)]
        let _location = self.disks[0].lock(false)?;
        self.disks[0].check()?;
        if let Some(policy) = placement::policy::load(&self.disks)? {
            return policy.open(
                &self.disks,
                digest,
                size,
                self.reserve_bytes,
                require_copies,
            );
        }
        let mut offline = None;
        for disk in self.disks.iter() {
            // Healthy disks remain readable while a sibling is offline.
            match disk.object(digest) {
                Ok(Some(file)) => {
                    if file.metadata()?.len() != size {
                        return Err(Error::Corrupt);
                    }
                    return Ok((file, disk));
                }
                Ok(None) => (),
                Err(e) => offline = Some(e),
            }
        }
        Err(offline
            .unwrap_or_else(|| io::ErrorKind::NotFound.into())
            .into())
    }

    /// Check an already verified, unchanged publication without hashing the
    /// entire mirror at every poll. This does not replace a content scrub.
    pub async fn check_present(&self, sha256: &str, expected_size: u64) -> Result<bool, Error> {
        let store = self.clone();
        let hash = sha256.to_owned();
        blocking(move || match store.canonical(&hash, expected_size, true) {
            Ok((_, disk)) => {
                disk.check()?;
                Ok(true)
            }
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        })
        .await
    }

    /// Verification always reads the authoritative data volume.
    pub async fn verify(&self, sha256: &str, expected_size: u64) -> Result<(), Error> {
        let store = self.clone();
        let hash = sha256.to_owned();
        blocking(move || {
            let (mut file, disk) = store.canonical(&hash, expected_size, true)?;
            copy_verified(&mut file, &mut io::sink(), &hash, expected_size)?;
            disk.check()?;
            Ok(())
        })
        .await
    }

    /// Bind one open handle to each read. A range may populate the SSD
    /// only with a complete verified object, never with a partial response.
    pub async fn read(
        &self,
        sha256: &str,
        expected_size: u64,
        range: Option<&str>,
    ) -> Result<Read, Error> {
        if !valid_digest(sha256) {
            return Err(Error::InvalidDigest);
        }
        let (start, len) = match range {
            Some(value) => range::parse(value, expected_size)?,
            None => (0, expected_size),
        };
        let store = self.clone();
        let hash = sha256.to_owned();
        let file = blocking(move || {
            let start = std::time::Instant::now();
            let opened = store.canonical(&hash, expected_size, false);
            store.observe_io(start);
            let (source, disk) = opened?;
            let file = match &store.cache {
                Some(cache) => cache.read(source, &hash, expected_size)?,
                None => source,
            };
            disk.check()?;
            Ok(file)
        })
        .await?;
        let mut file = File::from_std(file);
        if start > 0 {
            file.seek(SeekFrom::Start(start)).await?;
        }
        Ok(Read {
            reader: file.take(len),
            start,
            len,
            total: expected_size,
            partial: range.is_some(),
        })
    }
}

fn durable(disk: &Disk, hash: &str) -> Result<(), Error> {
    // Sync on reuse as another writer may be between link and sync.
    disk.check()?;
    sync_directory(&disk.root.join(&hash[..2]))?;
    sync_directory(&disk.root)?;
    disk.check()?;
    Ok(())
}

fn copy_verified(
    input: &mut fs::File,
    out: &mut impl io::Write,
    hash: &str,
    size: u64,
) -> Result<(), Error> {
    use io::Read as _;
    let mut digest = Sha256::new();
    let mut buf = [0; CHUNK];
    let mut remaining = size;
    loop {
        let room = remaining.saturating_add(1).min(CHUNK as u64) as usize;
        let n = input.read(&mut buf[..room])?;
        if n == 0 {
            break;
        }
        if n as u64 > remaining {
            return Err(Error::Corrupt);
        }
        digest.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    if remaining != 0 || hex::encode(digest.finalize()) != hash {
        return Err(Error::Corrupt);
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(io::Error::other)?
}

fn identity(root: &Path) -> io::Result<(u64, u64)> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() {
        return Err(io::Error::other("expected storage directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    Ok((0, 0))
}

fn sync_directory(_dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(_dir)?.sync_all()?;
    Ok(())
}
