// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use tempfile::tempdir;

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[tokio::test]
async fn known_digest_reopens_and_returns_only_the_requested_bytes() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let blob = store.put(&b"abc"[..], 3).await.unwrap();
    assert_eq!(blob.sha256, ABC);
    assert_eq!(blob.size, 3);

    let store = Store::open(dir.path()).unwrap();
    store.verify(ABC, 3).await.unwrap();
    for (header, start, bytes) in [
        (None, 0, "abc"),
        (Some("bytes=1-1"), 1, "b"),
        (Some("bytes=1-"), 1, "bc"),
        (Some("bytes=-1"), 2, "c"),
        (Some("bytes=-123"), 0, "abc"),
        (Some("BYTES=2-55"), 2, "c"),
    ] {
        let mut response = store.read(ABC, 3, header).await.unwrap();
        assert_eq!(response.partial, header.is_some());
        assert_eq!(response.start, start);
        assert_eq!(response.len, bytes.len() as u64);
        assert_eq!(response.total, 3);
        let mut data = Vec::new();
        response.reader.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, bytes.as_bytes());
    }
}

#[test]
fn strict_ranges_handle_extreme_offsets() {
    for invalid in [
        "bytes=1-2,3-4",
        "bytes=3-",
        "bytes=2-1",
        "bytes=+1-2",
        "bytes=0-+1",
        "bytes=1--",
        "bytes=-0",
        "bytes=-",
        "items=0-1",
        "bytes= 0-1",
        "bytes=18446744073709551616-",
    ] {
        assert!(
            matches!(range::parse(invalid, 3), Err(Error::Range)),
            "{invalid}"
        );
    }
    assert_eq!(
        range::parse("bytes=1-18446744073709551616", 3).unwrap(),
        (1, 2)
    );
    assert_eq!(
        range::parse("bytes=-18446744073709551616", 3).unwrap(),
        (0, 3)
    );
    assert_eq!(range::parse("bytes=0-", u64::MAX).unwrap(), (0, u64::MAX));
}

#[tokio::test]
async fn empty_blob_has_no_satisfiable_range() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let blob = store.put(&b""[..], 0).await.unwrap();
    let read = store.read(&blob.sha256, 0, None).await.unwrap();
    assert_eq!(read.len, 0);
    assert!(matches!(
        store.read(&blob.sha256, 0, Some("bytes=0-")).await,
        Err(Error::Range)
    ));
}

#[tokio::test]
async fn oversize_stops_at_one_extra_byte_and_drops_the_temp() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let data = vec![0u8; CHUNK * 3];
    let mut input = data.as_slice();
    assert!(matches!(
        store.put(&mut input, CHUNK as u64).await,
        Err(Error::TooLarge)
    ));
    assert_eq!(input.len(), 2 * CHUNK - 1);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn failed_input_after_a_chunk_is_distinct_from_too_large() {
    struct Broken;
    impl AsyncRead for Broken {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
        }
    }
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let input = (&b"abc"[..]).chain(Broken);
    assert!(
        matches!(store.put(input, 3).await, Err(Error::Input(e)) if e.kind()==io::ErrorKind::ConnectionReset)
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn aborted_upload_drops_the_unpublished_temp() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let (mut writer, reader) = tokio::io::duplex(1);
    let task = tokio::spawn(async move { store.put(reader, 3).await });
    // The second byte cannot be written before the store consumes the first.
    writer.write_all(b"ab").await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn racing_duplicates_share_one_verified_file() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let data = vec![42; CHUNK * 3 + 5];
    let (a, b) = tokio::join!(
        store.put(&data[..], u64::MAX),
        store.put(&data[..], u64::MAX),
    );
    let blob = a.unwrap();
    assert_eq!(blob, b.unwrap());
    let path = store.path(&blob.sha256).unwrap();
    assert_eq!(fs::read(&path).unwrap(), data);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[tokio::test]
async fn reject_wrong_length_and_never_replace_a_corrupt_existing_object() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.put(&b"abc"[..], 3).await.unwrap();
    assert!(matches!(
        store.read(ABC, 2, None).await,
        Err(Error::Corrupt)
    ));
    assert!(matches!(
        store.verify(&ABC.to_uppercase(), 3).await,
        Err(Error::InvalidDigest)
    ));
    let path = store.path(ABC).unwrap();
    fs::write(&path, b"bad").unwrap();
    assert!(matches!(store.verify(ABC, 3).await, Err(Error::Corrupt)));
    assert!(matches!(
        store.put(&b"abc"[..], 3).await,
        Err(Error::Corrupt)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"bad");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn replaced_root_is_not_recreated_or_used() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("store");
    let store = Store::open(&root).unwrap();
    fs::rename(&root, dir.path().join("old")).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(matches!(store.put(&b"abc"[..], 3).await, Err(Error::Io(_))));
    assert_eq!(fs::read_dir(root).unwrap().count(), 0);
}

#[tokio::test]
async fn wrong_length_or_digest_leaves_no_cache_entry() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    for (size, digest) in [(4, ABC), (3, &"0".repeat(64)[..])] {
        assert!(matches!(
            store.put_verified(&b"abc"[..], size, digest).await,
            Err(Error::Corrupt)
        ));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    store.put_verified(&b"abc"[..], 3, ABC).await.unwrap();
    store.verify(ABC, 3).await.unwrap();
}
