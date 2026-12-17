// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use tempfile::tempdir;

fn path(root: &Path, blob: &Blob) -> PathBuf {
    root.join(&blob.sha256[..2]).join(&blob.sha256)
}

async fn bytes(store: &Store, blob: &Blob, range: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    store
        .read(&blob.sha256, blob.size, range)
        .await
        .unwrap()
        .reader
        .read_to_end(&mut out)
        .await
        .unwrap();
    out
}

#[tokio::test]
async fn placement_survives_adding_and_reordering_volumes() {
    let primary = tempdir().unwrap();
    let extras = tempdir().unwrap();
    let root = primary.path();
    let first = extras.path().join("a");
    let second = extras.path().join("b");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let old = Store::open(root).unwrap();
    let old_blob = old.put(&b"foo"[..], 3).await.unwrap();
    let store = Store::open_with(root, std::slice::from_ref(&first), None, 0).unwrap();
    // "foo" would now belong on the second disk, but already exists.
    assert_eq!(store.put(&b"foo"[..], 3).await.unwrap(), old_blob);
    assert!(!path(&first, &old_blob).exists());
    assert!(old.put(&b"vol"[..], 3).await.is_err());
    let (left, right) = tokio::join!(store.put(&b"vol"[..], 3), store.put(&b"vol"[..], 3));
    let vol = left.unwrap();
    assert_eq!(vol, right.unwrap());
    assert!(path(&first, &vol).exists());
    assert!(!path(root, &vol).exists());

    let store = Store::open_with(root, &[second.clone(), first.clone()], None, 0).unwrap();
    assert_eq!(store.put(&b"vol"[..], 3).await.unwrap(), vol);
    assert!(!path(root, &vol).exists());
    let new_blob = store.put(&b"xyz"[..], 3).await.unwrap();
    assert!(path(&second, &new_blob).exists());
    let reopened = Store::open_with(root, &[first, second], None, 0).unwrap();
    for blob in [old_blob, vol, new_blob] {
        reopened.verify(&blob.sha256, blob.size).await.unwrap()
    }
    assert!(Store::open(root).is_err());
}

#[tokio::test]
async fn missing_or_replaced_mount_is_never_recreated_or_used() {
    let temp = tempdir().unwrap();
    let primary = temp.path().join("objects");
    let extra = temp.path().join("drive");
    let open = || Store::open_with(&primary, std::slice::from_ref(&extra), None, 0);
    assert!(open().is_err());
    assert!(!extra.exists());
    fs::create_dir(&extra).unwrap();
    let store = open().unwrap();
    let off = store.put(&b"vol"[..], 3).await.unwrap();
    let on = store.put(&b"abc"[..], 3).await.unwrap();
    let original = temp.path().join("original");
    fs::rename(&extra, &original).unwrap();
    assert!(open().is_err());
    assert!(store.put(&b"new"[..], 3).await.is_err());
    assert!(!extra.exists());
    fs::create_dir(&extra).unwrap();
    assert!(store.read(&off.sha256, off.size, None).await.is_err());
    assert_eq!(bytes(&store, &on, None).await, b"abc");
    assert!(store.put(&b"vol"[..], 3).await.is_err());
    assert!(!path(&primary, &off).exists());
    assert!(open().is_err());
    assert_eq!(fs::read_dir(&extra).unwrap().count(), 0);
    fs::remove_dir(&extra).unwrap();
    fs::rename(original, &extra).unwrap();
    assert_eq!(bytes(&open().unwrap(), &off, None).await, b"vol");
}

#[test]
fn overlapping_or_foreign_roots_are_refused() {
    let root = tempdir().unwrap();
    let other = tempdir().unwrap();
    let vol = tempdir().unwrap();
    let cache = tempdir().unwrap();
    let extra = [vol.path().to_path_buf()];
    assert!(Store::open_with(root.path(), &extra, Some(vol.path()), 1024).is_err());
    assert!(Store::open_with(root.path(), &[], Some(root.path()), 1024).is_err());
    assert!(Store::open_with(root.path(), &extra, Some(cache.path()), 0).is_err());
    Store::open_with(root.path(), &extra, Some(cache.path()), 1024).unwrap();
    assert!(Store::open_with(other.path(), &extra, None, 0).is_err());
    assert!(Store::open(vol.path()).is_err());
    assert!(Store::open_with(other.path(), &[], Some(cache.path()), 1024).is_err());
}

#[tokio::test]
async fn corrupt_cache_is_repaired_from_canonical_and_cannot_replace_it() {
    let primary = tempdir().unwrap();
    let cache = tempdir().unwrap();
    let open = || Store::open_with(primary.path(), &[], Some(cache.path()), 16).unwrap();
    let store = open();
    let blob = store.put(&b"abc"[..], 3).await.unwrap();
    let cached = cache.path().join(".pkgpod-cache").join(&blob.sha256);
    assert!(!cached.exists());
    assert_eq!(bytes(&store, &blob, Some("bytes=1-1")).await, b"b");
    assert_eq!(fs::read(&cached).unwrap(), b"abc");
    fs::write(&cached, b"bad").unwrap();
    assert_eq!(bytes(&open(), &blob, None).await, b"abc");
    assert_eq!(fs::read(&cached).unwrap(), b"abc");
    let authoritative = path(primary.path(), &blob);
    fs::write(&authoritative, b"bad").unwrap();
    assert!(matches!(
        store.verify(&blob.sha256, blob.size).await,
        Err(Error::Corrupt)
    ));
    fs::remove_file(authoritative).unwrap();
    assert!(store.read(&blob.sha256, blob.size, None).await.is_err());
}

#[tokio::test]
async fn eviction_only_on_fill_and_oversize_bypass() {
    let primary = tempdir().unwrap();
    let cache = tempdir().unwrap();
    let store = Store::open_with(primary.path(), &[], Some(cache.path()), 3).unwrap();
    let dir = cache.path().join(".pkgpod-cache");
    let a = store.put(&b"abc"[..], 3).await.unwrap();
    let b = store.put(&b"def"[..], 3).await.unwrap();
    let large = store.put(&b"large"[..], 5).await.unwrap();
    let unrelated = cache.path().join("0".repeat(64));
    fs::write(&unrelated, b"unrelated").unwrap();
    assert_eq!(bytes(&store, &a, None).await, b"abc");
    assert_eq!(bytes(&store, &large, Some("bytes=0-1")).await, b"la");
    assert!(dir.join(&a.sha256).exists());
    assert!(!dir.join(&large.sha256).exists());
    assert_eq!(bytes(&store, &b, None).await, b"def");
    assert!(!dir.join(&a.sha256).exists());
    assert!(dir.join(&b.sha256).exists());
    assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");
}

#[tokio::test]
async fn detached_cache_never_receives_objects_and_is_optional_after_restart() {
    let temp = tempdir().unwrap();
    let primary = temp.path().join("objects");
    let cache = temp.path().join("cache");
    fs::create_dir(&cache).unwrap();
    let store = Store::open_with(&primary, &[], Some(&cache), 3).unwrap();
    let blob = store.put(&b"abc"[..], 3).await.unwrap();
    fs::rename(&cache, temp.path().join("old")).unwrap();
    fs::create_dir(&cache).unwrap();
    assert_eq!(bytes(&store, &blob, None).await, b"abc");
    assert!(Store::open_with(&primary, &[], Some(&cache), 3).is_err());
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
    assert_eq!(
        bytes(&Store::open(&primary).unwrap(), &blob, None).await,
        b"abc"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn publication_across_filesystems() {
    use std::os::unix::fs::MetadataExt;
    let primary = tempdir().unwrap();
    let Ok(extra) = tempfile::tempdir_in("/dev/shm") else {
        return;
    };
    if fs::metadata(primary.path()).unwrap().dev() == fs::metadata(extra.path()).unwrap().dev() {
        return;
    }
    let store = Store::open_with(primary.path(), &[extra.path().to_owned()], None, 0).unwrap();
    let blob = store.put(&b"vol"[..], 3).await.unwrap();
    assert!(path(extra.path(), &blob).exists());
    assert!(!path(primary.path(), &blob).exists());
    assert_eq!(bytes(&store, &blob, Some("bytes=1-")).await, b"ol");
}

#[tokio::test]
async fn staging_rechecks_primary_on_each_reservation_even_without_a_floor() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("objects");
    let parked = temp.path().join("original");
    let store = Store::open(&root).unwrap();
    let blob = store.put(&b"old"[..], 3).await.unwrap();
    fs::rename(&root, &parked).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(store.reserve_staging(1).is_err());
    assert!(store.put(&b"new"[..], 3).await.is_err());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    fs::remove_dir(&root).unwrap();
    fs::rename(&parked, &root).unwrap();
    assert_eq!(bytes(&store, &blob, None).await, b"old");
}

#[cfg(unix)]
#[tokio::test]
async fn busy_cache_fill_does_not_block_other_reads() {
    let primary = tempdir().unwrap();
    let cache = tempdir().unwrap();
    let store = Store::open_with(primary.path(), &[], Some(cache.path()), 32).unwrap();
    let blob = store.put(&b"abc"[..], 3).await.unwrap();
    let dir = cache.path().join(".pkgpod-cache");
    let lock = fs::File::open(&dir).unwrap();
    lock.lock().unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        bytes(&store, &blob, None),
    )
    .await;
    drop(lock);
    assert_eq!(result.unwrap(), b"abc");
    assert_eq!(store.cache_status().unwrap().fallbacks, 1);
    assert!(!dir.join(&blob.sha256).exists());
    assert_eq!(bytes(&store, &blob, None).await, b"abc");
    assert!(dir.join(&blob.sha256).exists());
}
