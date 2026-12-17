// SPDX-License-Identifier: AGPL-3.0-only
//! Offline garbage collection. The caller owns the exclusive catalog lock
//! and revalidates the preview digest against a new scan before applying it.
//! Only verified objects at canonical paths are eligible. Neither staging
//! areas, upload sessions, cache files nor empty directories are removed.

use crate::{
    copy_verified, identity, valid_digest,
    volume::{self, Disk},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufReader, BufWriter, Seek, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const GRACE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Serialize)]
pub struct Plan {
    pub digest: String,
    pub objects: u64,
    pub bytes: u64,
    #[serde(skip)]
    disks: Vec<Disk>,
    #[serde(skip)]
    candidates: fs::File,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Stamp {
    size: u64,
    modified: i128,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    changed: (i64, i64),
}

fn nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(t) => t.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

impl Stamp {
    fn get(meta: &fs::Metadata, device: u64) -> io::Result<Option<Self>> {
        if !meta.is_file() {
            return Ok(None);
        }
        #[cfg(unix)]
        if meta.dev() != device || meta.nlink() != 1 {
            return Ok(None);
        }
        #[cfg(not(unix))]
        let _ = device;
        Ok(Some(Self {
            size: meta.len(),
            modified: nanos(meta.modified()?),
            #[cfg(unix)]
            inode: meta.ino(),
            #[cfg(unix)]
            changed: (meta.ctime(), meta.ctime_nsec()),
        }))
    }

    fn hash(&self, digest: &mut Sha256) {
        digest.update(self.size.to_le_bytes());
        digest.update(self.modified.to_le_bytes());
        #[cfg(unix)]
        {
            digest.update(self.inode.to_le_bytes());
            digest.update(self.changed.0.to_le_bytes());
            digest.update(self.changed.1.to_le_bytes());
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Candidate {
    disk: usize,
    shard: (u64, u64),
    hash: String,
    stamp: Stamp,
}

fn changed() -> io::Error {
    io::Error::other("object or shard changed since inventory")
}

impl Candidate {
    // Relocations use the same file and directory checks as cleanup, but
    // require a verified replacement instead of an unreferenced digest.
    pub(super) fn verified(disk: &Disk, hash: &str) -> io::Result<Option<Self>> {
        let Some(mut file) = disk.object(hash)? else {
            return Ok(None);
        };
        let shard = identity(&disk.root.join(&hash[..2]))?;
        if shard.0 != disk.device_id() {
            return Err(changed());
        }
        let stamp = Stamp::get(&file.metadata()?, disk.device_id())?.ok_or_else(changed)?;
        copy_verified(&mut file, &mut io::sink(), hash, stamp.size).map_err(io::Error::other)?;
        let entry = Self {
            disk: 0,
            shard,
            hash: hash.to_owned(),
            stamp,
        };
        entry.check(disk)?;
        Ok(Some(entry))
    }

    pub(super) fn size(&self) -> u64 {
        self.stamp.size
    }

    pub(super) fn fingerprint(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(self.shard.0.to_le_bytes());
        digest.update(self.shard.1.to_le_bytes());
        self.stamp.hash(&mut digest);
        hex::encode(digest.finalize())
    }

    pub(super) fn check(&self, disk: &Disk) -> io::Result<()> {
        disk.check()?;
        let path = disk.path(&self.hash);
        if identity(path.parent().ok_or_else(changed)?)? != self.shard
            || Stamp::get(&fs::symlink_metadata(&path)?, disk.device_id())?.as_ref()
                != Some(&self.stamp)
        {
            return Err(changed());
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn unlink(&self, disk: &Disk, removed: &mut u64) -> io::Result<()> {
        self.unlink_pinned(disk, removed)?.sync_all()
    }

    #[cfg(unix)]
    fn unlink_pinned(&self, disk: &Disk, removed: &mut u64) -> io::Result<fs::File> {
        use rustix::fs::{self as at, AtFlags, Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let shard = fs::File::from(at::open(
            disk.root.join(&self.hash[..2]),
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        let meta = shard.metadata()?;
        if (meta.dev(), meta.ino()) != self.shard {
            return Err(changed());
        }
        let file = fs::File::from(at::openat(
            &shard,
            self.hash.as_str(),
            flags | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        if Stamp::get(&file.metadata()?, disk.device_id())?.as_ref() != Some(&self.stamp) {
            return Err(changed());
        }
        // Keep the parent directory pinned even if the mount is detached.
        at::unlinkat(&shard, self.hash.as_str(), AtFlags::empty())?;
        *removed += 1;
        Ok(shard)
    }

    #[cfg(not(unix))]
    pub(super) fn unlink(&self, disk: &Disk, removed: &mut u64) -> io::Result<()> {
        fs::remove_file(disk.path(&self.hash))?;
        *removed += 1;
        Ok(())
    }
}

// Candidates are already ordered by disk and shard. Keep one directory
// pinned and bound the unsynced tail, including on an early error. A crash
// may leave garbage to rescan, never an unflushed successful cleanup.
#[cfg(unix)]
struct PendingDirectory {
    id: (u64, u64),
    file: fs::File,
    count: u32,
}

#[cfg(unix)]
fn flush(pending: &mut Option<PendingDirectory>) -> io::Result<()> {
    if let Some(directory) = pending.take() {
        directory.file.sync_all()?;
    }
    Ok(())
}

impl Plan {
    /// Call only on a fresh, token-confirmed plan with the exclusive lock
    /// held continuously from catalog inventory through final unlink.
    pub fn apply(self) -> io::Result<()> {
        self.apply_counted(&mut 0)
    }
    pub fn apply_counted(mut self, removed: &mut u64) -> io::Result<()> {
        // Check the entire private spool, including its digest, before
        // the first unlink. Each entry is rechecked just before removal.
        let mut hash = fingerprint(&self.disks)?;
        for item in candidates(&mut self.candidates)? {
            let item = item?;
            if !valid_digest(&item.hash) {
                return Err(changed());
            }
            item.check(self.disks.get(item.disk).ok_or_else(changed)?)?;
            update(&mut hash, &item);
        }
        if hex::encode(hash.finalize()) != self.digest {
            return Err(changed());
        }
        #[cfg(unix)]
        let mut pending: Option<PendingDirectory> = None;
        let result = candidates(&mut self.candidates)?.try_for_each(|item| {
            let item = item?;
            let disk = self.disks.get(item.disk).ok_or_else(changed)?;
            if !valid_digest(&item.hash) {
                return Err(changed());
            }
            item.check(disk)?;
            #[cfg(unix)]
            {
                if pending
                    .as_ref()
                    .is_some_and(|p| p.id != item.shard || p.count >= 128)
                {
                    flush(&mut pending)?;
                }
                let file = item.unlink_pinned(disk, removed)?;
                pending
                    .get_or_insert(PendingDirectory {
                        id: item.shard,
                        file,
                        count: 0,
                    })
                    .count += 1;
            }
            #[cfg(not(unix))]
            item.unlink(disk, removed)?;
            Ok(())
        });
        #[cfg(unix)]
        flush(&mut pending)?;
        result
    }
}

fn candidates(file: &mut fs::File) -> io::Result<impl Iterator<Item = io::Result<Candidate>> + '_> {
    file.rewind()?;
    Ok(serde_json::Deserializer::from_reader(BufReader::new(file))
        .into_iter::<Candidate>()
        .map(|item| item.map_err(io::Error::other)))
}

fn fingerprint(disks: &[Disk]) -> io::Result<Sha256> {
    let mut hash = Sha256::new();
    hash.update(b"pkgpod-cleanup-v1\0");
    hash.update((disks.len() as u64).to_le_bytes());
    for disk in disks {
        disk.check()?;
        let (dev, ino) = identity(&disk.root)?;
        hash.update(dev.to_le_bytes());
        hash.update(ino.to_le_bytes());
        hash.update(Sha256::digest(disk.root.as_os_str().as_encoded_bytes()));
        hash.update(Sha256::digest(disk.marker_bytes()));
    }
    Ok(hash)
}

fn update(hash: &mut Sha256, item: &Candidate) {
    hash.update((item.disk as u64).to_le_bytes());
    hash.update(item.shard.0.to_le_bytes());
    hash.update(item.shard.1.to_le_bytes());
    hash.update(item.hash.as_bytes());
    item.stamp.hash(hash);
}

pub fn scan(
    root: &Path,
    volumes: &[PathBuf],
    mut is_live: impl FnMut(&str) -> io::Result<bool>,
) -> io::Result<Plan> {
    let disks = volume::existing(root, volumes)?;
    let cutoff = nanos(SystemTime::now()) - GRACE.as_nanos() as i128;
    let mut bytes = 0u64;
    // The primary and each extra volume have only 256 canonical shards.
    // Sort one shard at a time and spool verified candidates to a private
    // temporary file. This preserves the original preview digest order.
    let mut total = 0u64;
    let mut digest = fingerprint(&disks)?;
    let mut spool = BufWriter::new(tempfile::tempfile()?);
    for (index, disk) in disks.iter().enumerate() {
        let mut prefixes = vec![];
        for shard in fs::read_dir(&disk.root)? {
            let shard = shard?;
            let Ok(name) = shard.file_name().into_string() else {
                continue;
            };
            if name.len() == 2
                && name
                    .bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
                && shard.file_type()?.is_dir()
            {
                prefixes.push(name);
            }
        }
        prefixes.sort_unstable();
        for prefix in prefixes {
            let shard = disk.root.join(&prefix);
            disk.check()?;
            let id = identity(&shard)?;
            if id.0 != disk.device_id() {
                continue;
            }
            let mut batch = vec![];
            for object in fs::read_dir(&shard)? {
                let object = object?;
                let name = object.file_name();
                let Some(name) = name
                    .to_str()
                    .filter(|n| n.starts_with(&prefix) && valid_digest(n))
                else {
                    continue;
                };
                let Some(stamp) =
                    Stamp::get(&fs::symlink_metadata(object.path())?, disk.device_id())?
                else {
                    continue;
                };
                if stamp.modified > cutoff || is_live(name)? {
                    continue;
                }
                // Preserve unknown content even when its name resembles a hash.
                let mut file = disk.object(name)?.ok_or_else(changed)?;
                match copy_verified(&mut file, &mut io::sink(), name, stamp.size) {
                    Ok(()) => (),
                    Err(crate::Error::Corrupt) => continue,
                    Err(e) => return Err(io::Error::other(e)),
                }
                let candidate = Candidate {
                    disk: index,
                    shard: id,
                    hash: name.to_owned(),
                    stamp,
                };
                candidate.check(disk)?;
                bytes = bytes
                    .checked_add(candidate.stamp.size)
                    .ok_or_else(|| io::Error::other("cleanup inventory size overflow"))?;
                batch.push(candidate);
            }
            batch.sort_unstable_by(|a, b| a.hash.cmp(&b.hash));
            total += batch.len() as u64;
            for item in batch {
                update(&mut digest, &item);
                serde_json::to_writer(&mut spool, &item)?;
                spool.write_all(b"\n")?;
            }
        }
    }
    for disk in &disks {
        disk.check()?
    }
    Ok(Plan {
        digest: hex::encode(digest.finalize()),
        objects: total,
        bytes,
        disks,
        candidates: spool.into_inner().map_err(|e| e.into_error())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use tempfile::tempdir;

    fn object(root: &Path, body: &[u8], old: bool) -> PathBuf {
        let hash = hex::encode(Sha256::digest(body));
        let shard = root.join(&hash[..2]);
        fs::create_dir_all(&shard).unwrap();
        let path = shard.join(hash);
        fs::write(&path, body).unwrap();
        if old {
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - GRACE - Duration::from_secs(5))
                .unwrap();
        }
        path
    }

    #[test]
    fn only_old_verified_unreferenced_bodies_are_eligible() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let old = object(root, b"obsolete", true);
        let new = object(root, b"recent", false);
        let live = object(root, b"live", true);
        let stage = object(&root.join("staging"), b"stage", true);
        let unknown = root.join("other");
        fs::write(&unknown, b"not an object").unwrap();
        let mismatch = object(root, b"mismatch", true);
        let fake = mismatch.parent().unwrap().join(format!(
            "{}{}",
            &mismatch.file_name().unwrap().to_str().unwrap()[..2],
            "f".repeat(62)
        ));
        fs::rename(mismatch, &fake).unwrap();
        let plan = || {
            scan(root, &[], |name| {
                Ok(name == live.file_name().unwrap().to_str().unwrap())
            })
            .unwrap()
        };
        let first = plan();
        assert_eq!((first.objects, first.bytes), (1, 8));
        assert_eq!(first.digest, plan().digest);
        assert_eq!(
            serde_json::to_value(&first)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            3
        );
        assert!(old.exists());
        first.apply().unwrap();
        assert!(!old.exists());
        for path in [&new, &live, &stage, &unknown, &fake] {
            assert!(path.is_file())
        }
        assert_eq!(plan().objects, 0);
    }

    #[test]
    fn cleanup_spans_multiple_batches_and_preserves_the_live_file() {
        let dir = tempdir().unwrap();
        let live = object(dir.path(), b"keep", true);
        // More than 128 entries in one shard plus a second shard.
        let mut count = 0;
        for n in 0..200_000u32 {
            let body = n.to_le_bytes();
            if Sha256::digest(body)[0] == 0 {
                object(dir.path(), &body, true);
                count += 1;
                if count == 130 {
                    break;
                }
            }
        }
        object(dir.path(), b"other", true);
        let plan = scan(dir.path(), &[], |hash| {
            Ok(hash == live.file_name().unwrap().to_str().unwrap())
        })
        .unwrap();
        assert_eq!(plan.objects, 131);
        let mut removed = 0;
        plan.apply_counted(&mut removed).unwrap();
        assert_eq!(removed, 131);
        assert_eq!(fs::read(live).unwrap(), b"keep");
        assert_eq!(scan(dir.path(), &[], |_| Ok(false)).unwrap().objects, 1);
    }

    #[test]
    fn interrupted_spool_cannot_authorize_partial_removal() {
        let dir = tempdir().unwrap();
        let a = object(dir.path(), b"first", true);
        let b = object(dir.path(), b"second", true);
        let plan = scan(dir.path(), &[], |_| Ok(false)).unwrap();
        assert_eq!(plan.objects, 2);
        plan.candidates.set_len(0).unwrap();
        assert!(plan.apply().is_err());
        assert!(a.exists() && b.exists());
    }

    #[test]
    fn preflight_stops_before_removing_any_stale_plan() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let a = object(root, b"a", true);
        let b = object(root, b"b", true);
        let plan = scan(root, &[], |_| Ok(false)).unwrap();
        assert_eq!(plan.objects, 2);
        fs::write(&b, b"x").unwrap();
        assert_ne!(plan.digest, scan(root, &[], |_| Ok(false)).unwrap().digest);
        assert!(plan.apply().is_err());
        assert!(a.exists() && b.exists());
        assert!(
            scan(root, &[], |_| Err(io::Error::other(
                "interrupted inventory"
            )))
            .is_err()
        );
        assert!(a.exists());
    }

    #[test]
    fn read_only_membership_and_stable_volume_order() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("objects");
        assert!(scan(&root, &[], |_| Ok(false)).is_err());
        assert!(!root.exists());
        let a = temp.path().join("first");
        let b = temp.path().join("second");
        let unknown = temp.path().join("unused");
        for dir in [&a, &b, &unknown] {
            fs::create_dir(dir).unwrap()
        }
        let roots = [a.clone(), b.clone()];
        Store::open_with(&root, &roots, None, 0).unwrap();
        let file = object(&a, b"old", true);
        let preview = |v: &[PathBuf]| scan(&root, v, |_| Ok(false));
        assert!(preview(&[]).is_err());
        assert!(preview(&[a.clone(), unknown.clone()]).is_err());
        assert_eq!(fs::read_dir(unknown).unwrap().count(), 0);
        let plan = preview(&roots).unwrap();
        assert_eq!(plan.objects, 1);
        assert_eq!(preview(&[b.clone(), a]).unwrap().digest, plan.digest);
        fs::remove_file(b.join(".pkgpod-volume")).unwrap();
        assert!(preview(&roots).is_err());
        assert!(!b.join(".pkgpod-volume").exists());
        assert!(plan.apply().is_err());
        assert!(file.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn skip_links_and_refuse_substituted_shards() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let root = dir.path();
        let external = tempdir().unwrap();
        let linked = object(external.path(), b"external", true);
        let name = linked.file_name().unwrap().to_str().unwrap();
        let shard = root.join(&name[..2]);
        fs::create_dir_all(&shard).unwrap();
        symlink(&linked, shard.join(name)).unwrap();
        let shared = object(root, b"shared", true);
        fs::hard_link(&shared, root.join("other-link")).unwrap();
        assert_eq!(scan(root, &[], |_| Ok(false)).unwrap().objects, 0);
        let old = object(root, b"old", true);
        let plan = scan(root, &[], |_| Ok(false)).unwrap();
        let folder = old.parent().unwrap();
        let moved = root.join("moved");
        fs::rename(folder, &moved).unwrap();
        symlink(&moved, folder).unwrap();
        assert!(plan.apply().is_err());
        assert!(old.exists() && linked.exists() && shared.exists());
    }
}
