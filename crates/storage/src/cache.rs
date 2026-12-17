// SPDX-License-Identifier: AGPL-3.0-only
//! Optional, disposable SSD copies. Only files in our dedicated directory
//! participate in eviction; a cached object can never satisfy verification.
use super::{Error, capacity, copy_verified, valid_digest, volume::Disk};

use std::{
    fs,
    io::{self, Seek, Write},
    sync::atomic::{AtomicU64, Ordering},
};
use tempfile::NamedTempFile;

const MAX_ENTRIES: usize = 16_384;

#[derive(Debug)]
pub(super) struct Cache {
    mount: Disk,
    directory: Disk,
    limit: u64,
    reserve_bytes: u64,
    hits: AtomicU64,
    misses: AtomicU64,
    fallbacks: AtomicU64,
}

impl Cache {
    pub fn open(mount: Disk, limit: u64, reserve_bytes: u64) -> io::Result<Self> {
        mount.check()?;
        let path = mount.root.join(".pkgpod-cache");
        match fs::create_dir(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let directory = Disk::existing(&path)?;
        mount.check()?;
        Ok(Self {
            mount,
            directory,
            limit,
            reserve_bytes,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
        })
    }

    fn check(&self) -> io::Result<()> {
        self.mount.check()?;
        self.directory.check()
    }

    fn hit(&self, hash: &str, size: u64) -> io::Result<Option<fs::File>> {
        self.check()?;
        let path = self.directory.root.join(hash);
        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        if !meta.is_file() || meta.len() != size {
            return Ok(None);
        }
        let mut file = fs::File::open(path)?;
        if copy_verified(&mut file, &mut io::sink(), hash, size).is_err() {
            return Ok(None);
        }
        self.check()?;
        file.rewind()?;
        Ok(Some(file))
    }

    // Oldest insertion first, with a fixed cap on the number of entries
    // considered as well as the byte budget. Never scan on a hit.
    fn make_room(&self, hash: &str, size: u64) -> io::Result<()> {
        self.check()?;
        let mut used = 0u64;
        let mut entries = vec![];
        for (n, item) in fs::read_dir(&self.directory.root)?.enumerate() {
            if n >= MAX_ENTRIES + 32 {
                return Err(io::Error::other("cache directory over limit"));
            }
            let item = item?;
            let name = item.file_name();
            let Some(name) = name.to_str().filter(|s| valid_digest(s)) else {
                continue;
            };
            let meta = fs::symlink_metadata(item.path())?;
            if !meta.is_file() {
                continue;
            }
            if name == hash {
                self.check()?;
                fs::remove_file(item.path())?;
                continue;
            }
            entries.push((meta.modified()?, item.path(), meta.len()));
            used = used.saturating_add(meta.len());
        }
        if used <= self.limit - size && entries.len() < MAX_ENTRIES {
            return Ok(());
        }
        entries.sort_unstable();
        let mut remaining = entries.len();
        for (_, path, bytes) in entries {
            if used <= self.limit - size && remaining < MAX_ENTRIES {
                break;
            }
            self.check()?;
            fs::remove_file(path)?;
            used -= bytes;
            remaining -= 1;
        }
        Ok(())
    }

    fn fetch(&self, source: &mut fs::File, hash: &str, size: u64) -> Result<fs::File, Error> {
        if let Some(file) = self.hit(hash, size)? {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(file);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        // Keep eviction and insertion serialized across stores, but never
        // queue foreground reads behind an unrelated multi-GiB copy.
        #[cfg(unix)]
        let _guard = {
            self.check()?;
            let lock = fs::File::open(&self.directory.root)?;
            lock.try_lock().map_err(io::Error::from)?;
            self.check()?;
            lock
        };
        #[cfg(not(unix))]
        let _guard = self.directory.lock(true)?;
        if let Some(file) = self.hit(hash, size)? {
            return Ok(file);
        }
        self.make_room(hash, size)?;
        self.check()?;
        // A cache on the same filesystem as a canonical volume must not
        // spend its reserve. Capacity errors fall back to the source.
        let _reservation = capacity::reserve(&self.directory, size, self.reserve_bytes)?;
        let mut tmp = NamedTempFile::new_in(&self.directory.root)?;
        copy_verified(source, &mut tmp, hash, size)?;
        tmp.flush()?;
        tmp.rewind()?;
        self.check()?;
        let file = tmp
            .persist_noclobber(self.directory.root.join(hash))
            .map_err(io::Error::from)?;
        self.check()?;
        Ok(file)
    }

    pub fn read(&self, mut source: fs::File, hash: &str, size: u64) -> Result<fs::File, Error> {
        if size != 0 && size <= self.limit {
            match self.fetch(&mut source, hash, size) {
                Ok(file) => return Ok(file),
                // A detached or full SSD must not interrupt access to an
                // intact canonical copy, even after a partial cache write.
                Err(Error::Io(_)) => {
                    self.fallbacks.fetch_add(1, Ordering::Relaxed);
                    source.rewind()?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(source)
    }
}

/// A cache samples eligible reads on the first lookup. Empty and oversized
/// files bypass it. Counters start at process startup. Availability is
/// checked separately so collecting metrics never scans the cache tree.
#[derive(Debug, serde::Serialize)]
pub struct CacheStatus {
    pub online: bool,
    pub limit_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub fallbacks: u64,
}

impl super::Store {
    pub fn cache_status(&self) -> Option<CacheStatus> {
        self.cache.as_ref().map(|cache| CacheStatus {
            online: cache.check().is_ok(),
            limit_bytes: cache.limit,
            hits: cache.hits.load(Ordering::Relaxed),
            misses: cache.misses.load(Ordering::Relaxed),
            fallbacks: cache.fallbacks.load(Ordering::Relaxed),
        })
    }
}
