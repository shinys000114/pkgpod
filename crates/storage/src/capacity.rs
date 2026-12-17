// SPDX-License-Identifier: AGPL-3.0-only
//! A filesystem can back several canonical roots and the cache. Account in
//! filesystem blocks across all Store instances in this process. External
//! writers remain subject to the filesystem's own allocation rules.
use crate::{Error, Store, volume::Disk};
use std::sync::atomic::Ordering;
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, Weak},
};

/// One canonical volume. Available space excludes blocks reserved for the OS.
/// Usable space is further reduced by the configured floor and in-flight writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Capacity {
    /// Index of the first configured volume on this filesystem.
    pub filesystem_index: u64,
    pub attached: bool,
    /// Both identity and capacity were verified for this sample.
    pub online: bool,
    /// Last successful sample left less than one block above the floor.
    pub reserve_blocked: bool,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub in_flight_bytes: u64,
    pub usable_bytes: u64,
}

struct Space {
    total: u64,
    available: u64,
    block: u64,
}

#[cfg(unix)]
fn space(disk: &Disk) -> io::Result<Space> {
    let stats = rustix::fs::statvfs(&disk.root)?;
    let block = if stats.f_frsize == 0 {
        stats.f_bsize
    } else {
        stats.f_frsize
    };
    if block == 0 {
        return Err(io::Error::other("unknown filesystem allocation unit"));
    }
    Ok(Space {
        total: stats.f_blocks.saturating_mul(block),
        available: stats.f_bavail.saturating_mul(block),
        block,
    })
}

#[cfg(not(unix))]
fn space(_: &Disk) -> io::Result<Space> {
    Err(io::ErrorKind::Unsupported.into())
}

// Share an accounting lock by device, without making an unavailable
// filesystem block writes to independent devices. The global lookup happens
// only when opening a root, never during statvfs or data I/O.
pub(super) fn account(device: u64) -> Arc<Mutex<u64>> {
    static ACCOUNTS: Mutex<BTreeMap<u64, Weak<Mutex<u64>>>> = Mutex::new(BTreeMap::new());
    let mut accounts = ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = accounts.get(&device).and_then(Weak::upgrade) {
        return existing;
    }
    accounts.retain(|_, counter| counter.strong_count() > 0);
    let new = Arc::new(Mutex::new(0));
    accounts.insert(device, Arc::downgrade(&new));
    new
}

#[derive(Debug)]
pub(super) struct Reservation {
    account: Arc<Mutex<u64>>,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        *self.account.lock().unwrap_or_else(|e| e.into_inner()) -= self.bytes;
    }
}

fn full() -> io::Error {
    io::Error::new(
        io::ErrorKind::StorageFull,
        "write would reduce free space below the configured reserve",
    )
}

/// The free space sample and reservation must be serialized. A stale
/// sample from before another writer dropped its guard would overcommit.
pub(super) fn reserve(disk: &Disk, bytes: u64, floor: u64) -> io::Result<Option<Reservation>> {
    reserve_with(disk, bytes, floor, space)
}

fn sample(
    disk: &Disk,
    held: u64,
    floor: u64,
    measure: impl FnOnce(&Disk) -> io::Result<Space>,
) -> io::Result<Space> {
    let space = measure(disk)?;
    disk.check()?;
    let blocked =
        floor > 0 && space.available.saturating_sub(held).saturating_sub(floor) < space.block;
    disk.reserve_blocked.store(blocked, Ordering::Relaxed);
    Ok(space)
}

fn reserve_with(
    disk: &Disk,
    bytes: u64,
    floor: u64,
    measure: impl FnOnce(&Disk) -> io::Result<Space>,
) -> io::Result<Option<Reservation>> {
    // Even when admission checks are disabled the staging path must
    // still belong to the registered volume.
    disk.check()?;
    if floor == 0 {
        return Ok(None);
    }
    let mut held = disk.account.lock().unwrap_or_else(|e| e.into_inner());
    let space = sample(disk, *held, floor, measure)?;
    let bytes = bytes
        .checked_next_multiple_of(space.block)
        .ok_or_else(full)?;
    let total = held.checked_add(bytes).ok_or_else(full)?;
    if space
        .available
        .checked_sub(total)
        .is_none_or(|free| free < floor)
    {
        return Err(full());
    }
    *held = total;
    Ok(Some(Reservation {
        account: disk.account.clone(),
        bytes,
    }))
}

impl Store {
    /// Reserve primary staging space until the caller's write completes.
    /// The guard is released on drop, including on a failed or canceled write.
    /// A zero floor disables admission checks and reservation tracking.
    pub fn reserve_staging(&self, bytes: u64) -> Result<impl Send + 'static + use<>, Error> {
        Ok(reserve(&self.disks[0], bytes, self.reserve_bytes)?)
    }

    /// Primary first, then canonical volumes in placement order. A detached
    /// mount keeps its slot and reports offline instead of its parent device.
    /// Distinct roots on one filesystem report the same backing capacity.
    pub fn capacity(&self) -> Vec<Capacity> {
        self.capacity_with(space)
    }

    fn capacity_with(&self, measure: impl Fn(&Disk) -> io::Result<Space>) -> Vec<Capacity> {
        let mut roots = BTreeMap::new();
        self.disks
            .iter()
            .enumerate()
            .map(|(index, disk)| {
                let filesystem_index = *roots.entry(disk.device_id()).or_insert(index as u64);
                let offline = Capacity {
                    filesystem_index,
                    reserve_bytes: self.reserve_bytes,
                    reserve_blocked: disk.reserve_blocked.load(Ordering::Relaxed),
                    ..Capacity::default()
                };
                if disk.check().is_err() {
                    return offline;
                }
                let held = disk.account.lock().unwrap_or_else(|e| e.into_inner());
                let Ok(space) = sample(disk, *held, self.reserve_bytes, &measure) else {
                    return Capacity {
                        attached: disk.check().is_ok(),
                        reserve_blocked: disk.reserve_blocked.load(Ordering::Relaxed),
                        ..offline
                    };
                };
                let held = *held;
                Capacity {
                    filesystem_index,
                    attached: true,
                    online: true,
                    reserve_blocked: disk.reserve_blocked.load(Ordering::Relaxed),
                    total_bytes: space.total,
                    available_bytes: space.available,
                    reserve_bytes: self.reserve_bytes,
                    in_flight_bytes: held,
                    usable_bytes: space
                        .available
                        .saturating_sub(self.reserve_bytes)
                        .saturating_sub(held),
                }
            })
            .collect()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, sync::Barrier, thread};
    use tempfile::tempdir;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn missing_measurement_preserves_denial_until_fresh_headroom() {
        let _test = CLAIM_TEST.lock().await;
        let root = tempdir().unwrap();
        let store = Store::open_reserved(root.path(), &[], None, 0, 1024).unwrap();
        let disk = &store.disks[0];
        // Only simulate the free-space query. No disk filling or device
        // changes. An unavailable measurement must also reject new writes.
        let low = |_: &Disk| {
            Ok(Space {
                total: 8192,
                available: 1400,
                block: 512,
            })
        };
        let high = |_: &Disk| {
            Ok(Space {
                total: 8192,
                available: 8192,
                block: 512,
            })
        };
        let missing = |_: &Disk| Err(io::Error::other("measurement unavailable"));
        assert!(reserve_with(disk, 1, 1024, low).is_err());
        let state = store.capacity_with(missing)[0];
        assert!(state.attached && !state.online && state.reserve_blocked);
        assert!(reserve_with(disk, 1, 1024, missing).is_err());
        assert!(store.capacity_with(missing)[0].reserve_blocked);
        assert!(store.capacity_with(low)[0].reserve_blocked);
        let recovered = store.capacity_with(high)[0];
        assert!(recovered.attached && recovered.online && !recovered.reserve_blocked);
        assert!(reserve_with(disk, 1, 1024, high).is_ok());
        assert!(!store.capacity_with(missing)[0].reserve_blocked);
    }

    // These tests use the temporary filesystem's shared accounting object.
    static CLAIM_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn oversized_floor_rejects_writes_without_interrupting_canonical_reads() {
        let primary = tempdir().unwrap();
        let cache = tempdir().unwrap();
        let store = Store::open(primary.path()).unwrap();
        let blob = store.put(&b"abc"[..], 3).await.unwrap();
        let guarded =
            Store::open_reserved(primary.path(), &[], Some(cache.path()), 1024, u64::MAX).unwrap();
        let volume = guarded.capacity()[0];
        assert!(volume.online);
        assert_eq!(volume.usable_bytes, 0);
        assert_eq!(volume.reserve_bytes, u64::MAX);
        let before = fs::read_dir(primary.path()).unwrap().count();
        for body in [&b"new"[..], &b""[..]] {
            assert!(matches!(guarded.put(body,u64::MAX).await,
                Err(Error::Io(e)) if e.kind()==io::ErrorKind::StorageFull));
        }
        assert_eq!(fs::read_dir(primary.path()).unwrap().count(), before);
        let mut bytes = Vec::new();
        guarded
            .read(&blob.sha256, blob.size, None)
            .await
            .unwrap()
            .reader
            .read_to_end(&mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes, b"abc");
        assert_eq!(
            fs::read_dir(cache.path().join(".pkgpod-cache"))
                .unwrap()
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn concurrent_virtual_claims_share_a_device_and_drop_releases_space() {
        let _test = CLAIM_TEST.lock().await;
        let primary = tempdir().unwrap();
        let extra = tempdir().unwrap();
        let open = || {
            Store::open_reserved(primary.path(), &[extra.path().to_owned()], None, 0, 1).unwrap()
        };
        let a = open();
        let b = open();
        let volumes = a.capacity();
        assert_eq!(volumes.len(), 2);
        assert!(
            volumes
                .iter()
                .all(|v| v.online && v.total_bytes >= v.available_bytes)
        );
        assert_eq!(volumes[0].usable_bytes, volumes[0].available_bytes - 1);
        assert!(
            matches!(a.reserve_staging(u64::MAX),Err(Error::Io(e)) if e.kind()==io::ErrorKind::StorageFull)
        );

        // Reserve two thirds of free space on paper only. Hold both results
        // until all contenders finish, so exactly one request can succeed.
        let bytes = volumes[0].available_bytes / 3 * 2;
        let gate = Barrier::new(2);
        let claims = thread::scope(|scope| {
            let first = scope.spawn(|| {
                gate.wait();
                a.reserve_staging(bytes)
            });
            gate.wait();
            let second = b.reserve_staging(bytes);
            [first.join().unwrap(), second]
        });
        assert_eq!(claims.iter().filter(|r| r.is_ok()).count(), 1);
        let volumes = b.capacity();
        assert!(volumes[0].in_flight_bytes >= bytes);
        assert_eq!(volumes[0].in_flight_bytes, volumes[1].in_flight_bytes);
        drop(claims);
        assert_eq!(a.capacity()[0].in_flight_bytes, 0);
        // A small stream must not reserve its advertised maximum.
        let saved = b.put(&b"vol"[..], u64::MAX).await.unwrap();
        assert_eq!(saved.size, 3);
        assert_eq!(b.capacity()[0].in_flight_bytes, 0);

        let guard = b.reserve_staging(1).unwrap();
        let task = tokio::spawn(async move {
            let _held = guard;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(a.capacity()[0].in_flight_bytes, 0);
    }

    #[test]
    fn replaced_root_has_no_reported_capacity() {
        let outer = tempdir().unwrap();
        let root = outer.path().join("primary");
        let store = Store::open(&root).unwrap();
        assert!(store.capacity()[0].online);
        fs::rename(&root, outer.path().join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        assert_eq!(store.capacity()[0], Capacity::default());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn secondary_is_checked_before_copying_from_primary() {
        let _test = CLAIM_TEST.lock().await;
        let primary = tempdir().unwrap();
        let Ok(extra) = tempfile::tempdir_in("/dev/shm") else {
            return;
        };
        let roots = [extra.path().to_owned()];
        let store = Store::open_with(primary.path(), &roots, None, 0).unwrap();
        let volumes = store.capacity();
        let floor = volumes[1].total_bytes.saturating_add(1);
        if volumes[0].available_bytes <= floor.saturating_add(1 << 20) {
            return;
        }
        let guarded = Store::open_reserved(primary.path(), &roots, None, 0, floor).unwrap();
        // 'vol' is placed on the second canonical root, 'abc' on the first.
        assert!(
            matches!(guarded.put(&b"vol"[..],3).await,Err(Error::Io(e)) if e.kind()==io::ErrorKind::StorageFull)
        );
        assert_eq!(fs::read_dir(extra.path()).unwrap().count(), 1);
        assert_eq!(fs::read_dir(primary.path()).unwrap().count(), 1);
        guarded.put(&b"abc"[..], 3).await.unwrap();
    }
}
