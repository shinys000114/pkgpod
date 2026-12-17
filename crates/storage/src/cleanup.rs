// SPDX-License-Identifier: AGPL-3.0-only
//! Offline garbage collection. The caller owns the exclusive catalog lock
//! and revalidates the preview digest against a new scan before applying it.
//! Only verified objects at canonical paths are eligible. Neither staging
//! areas, upload sessions, cache files nor empty directories are removed.

use crate::{
    copy_verified, identity, valid_digest,
    volume::{self, Disk},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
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
    candidates: Vec<Candidate>,
}

#[derive(Debug, PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: SystemTime,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    changed: (i64, i64),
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
            modified: meta.modified()?,
            #[cfg(unix)]
            inode: meta.ino(),
            #[cfg(unix)]
            changed: (meta.ctime(), meta.ctime_nsec()),
        }))
    }

    fn hash(&self, digest: &mut Sha256) {
        digest.update(self.size.to_le_bytes());
        let nanos = match self.modified.duration_since(UNIX_EPOCH) {
            Ok(t) => t.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        };
        digest.update(nanos.to_le_bytes());
        #[cfg(unix)]
        {
            digest.update(self.inode.to_le_bytes());
            digest.update(self.changed.0.to_le_bytes());
            digest.update(self.changed.1.to_le_bytes());
        }
    }
}

#[derive(Debug)]
struct Candidate {
    disk: usize,
    shard: (u64, u64),
    hash: String,
    stamp: Stamp,
}

fn changed() -> io::Error {
    io::Error::other("object or shard changed since cleanup scan")
}

impl Candidate {
    fn check(&self, disk: &Disk) -> io::Result<()> {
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
    fn unlink(&self, disk: &Disk, removed: &mut u64) -> io::Result<()> {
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
        shard.sync_all()
    }

    #[cfg(not(unix))]
    fn unlink(&self, disk: &Disk, removed: &mut u64) -> io::Result<()> {
        fs::remove_file(disk.path(&self.hash))?;
        *removed += 1;
        Ok(())
    }
}

impl Plan {
    /// Call only on a fresh, token-confirmed plan with the exclusive lock
    /// held continuously from catalog inventory through final unlink.
    pub fn apply(self) -> io::Result<()> {
        self.apply_counted(&mut 0)
    }
    pub fn apply_counted(self, removed: &mut u64) -> io::Result<()> {
        // Preflight the complete plan before mutating any volume.
        for disk in &self.disks {
            disk.check()?
        }
        for item in &self.candidates {
            item.check(&self.disks[item.disk])?
        }
        for item in &self.candidates {
            let disk = &self.disks[item.disk];
            item.check(disk)?;
            item.unlink(disk, removed)?;
        }
        Ok(())
    }
}

fn fingerprint(disks: &[Disk], items: &[Candidate]) -> io::Result<String> {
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
    for item in items {
        hash.update((item.disk as u64).to_le_bytes());
        hash.update(item.shard.0.to_le_bytes());
        hash.update(item.shard.1.to_le_bytes());
        hash.update(item.hash.as_bytes());
        item.stamp.hash(&mut hash);
    }
    Ok(hex::encode(hash.finalize()))
}

pub fn scan(
    root: &Path,
    volumes: &[PathBuf],
    mut is_live: impl FnMut(&str) -> io::Result<bool>,
) -> io::Result<Plan> {
    let disks = volume::existing(root, volumes)?;
    let now = SystemTime::now();
    let mut bytes = 0u64;
    let mut candidates = vec![];
    for (index, disk) in disks.iter().enumerate() {
        for shard in fs::read_dir(&disk.root)? {
            let shard = shard?;
            let prefix = shard.file_name();
            let Some(prefix) = prefix.to_str().filter(|p| {
                p.len() == 2
                    && p.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            }) else {
                continue;
            };
            if !shard.file_type()?.is_dir() {
                continue;
            }
            disk.check()?;
            let id = identity(&shard.path())?;
            if id.0 != disk.device_id() {
                continue;
            }
            for object in fs::read_dir(shard.path())? {
                let object = object?;
                let name = object.file_name();
                let Some(name) = name
                    .to_str()
                    .filter(|n| n.starts_with(prefix) && valid_digest(n))
                else {
                    continue;
                };
                let Some(stamp) =
                    Stamp::get(&fs::symlink_metadata(object.path())?, disk.device_id())?
                else {
                    continue;
                };
                if !now
                    .duration_since(stamp.modified)
                    .is_ok_and(|age| age >= GRACE)
                    || is_live(name)?
                {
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
                candidates.push(candidate);
            }
        }
    }
    candidates.sort_unstable_by(|a, b| (a.disk, &a.hash).cmp(&(b.disk, &b.hash)));
    Ok(Plan {
        digest: fingerprint(&disks, &candidates)?,
        objects: candidates.len() as u64,
        bytes,
        disks,
        candidates,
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
