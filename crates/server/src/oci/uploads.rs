// SPDX-License-Identifier: AGPL-3.0-only
//! Durable OCI uploads. Only a successful chunk checkpoint moves the offset.
//! Any unacknowledged suffix is discarded when the next request resumes.

use super::{Failure, Image, Result, digest, fail, lookup, parse_image, publish};
use crate::Service;
use axum::{
    body::Body,
    extract::{Query, Request},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use pkgpod_model::Entry;
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    fs::{self, File},
    io::{AsyncSeekExt, AsyncWriteExt},
    sync::Mutex,
};

use crate::transfer::{CHECKPOINT as MAX_IDLE, LAYER_BYTES as MAX_LAYER};

#[derive(Deserialize)]
struct Params {
    digest: Option<String>,
    mount: Option<String>,
    from: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    owner: String,
    development: bool,
    image: String,
    offset: u64,
}

pub(crate) struct Uploads {
    root: PathBuf,
    locks: [Arc<Mutex<()>>; 64],
}

fn unknown() -> Failure {
    fail(
        StatusCode::NOT_FOUND,
        "BLOB_UPLOAD_UNKNOWN",
        "Unknown upload",
    )
}

fn invalid(message: &'static str) -> Failure {
    fail(StatusCode::BAD_REQUEST, "BLOB_UPLOAD_INVALID", message)
}

fn valid(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn fresh_id() -> io::Result<String> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("upload ID generation failed"))?;
    Ok(hex::encode(id))
}

impl Uploads {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(path)?;
        // Startup has exclusive access to the upload area. Ignore unrelated
        // files, and sweep only abandoned sessions in our own namespace.
        for child in std::fs::read_dir(path)? {
            let child = child?;
            if !child.file_type()?.is_dir() || !child.file_name().to_str().is_some_and(valid) {
                continue;
            }
            let modified = child.metadata()?.modified()?;
            if modified.elapsed().is_ok_and(|age| age > MAX_IDLE) {
                std::fs::remove_dir_all(child.path())?;
            }
        }
        Ok(Self {
            root: path.to_owned(),
            locks: std::array::from_fn(|_| Arc::new(Mutex::new(()))),
        })
    }
}

async fn sync_directory(_path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(_path).await?.sync_all().await?;
    Ok(())
}

impl Checkpoint {
    async fn load(dir: &Path, owner: &str, development: bool, image: &str) -> Result<Self> {
        let path = dir.join("checkpoint");
        let bytes = match fs::read(&path).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(unknown()),
            other => other?,
        };
        let state: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if state.offset > MAX_LAYER {
            return Err(invalid("Invalid upload checkpoint"));
        }
        if state.owner != owner || state.development != development || state.image != image {
            return Err(unknown());
        }
        if fs::metadata(path)
            .await?
            .modified()?
            .elapsed()
            .is_ok_and(|age| age > MAX_IDLE)
        {
            fs::remove_dir_all(dir).await?;
            return Err(unknown());
        }
        Ok(state)
    }

    async fn save(&self, dir: &Path) -> io::Result<()> {
        let path = dir.join("pending");
        let mut file = File::create(&path).await?;
        file.write_all(&serde_json::to_vec(self)?).await?;
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        fs::rename(path, dir.join("checkpoint")).await?;
        sync_directory(dir).await
    }

    async fn append(
        &mut self,
        dir: &Path,
        body: Body,
        count: Option<u64>,
        finalize: bool,
    ) -> Result<()> {
        let mut file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("body"))
            .await?;
        if file.metadata().await?.len() < self.offset {
            return Err(io::Error::other("upload shorter than its checkpoint").into());
        }
        file.set_len(self.offset).await?;
        file.seek(io::SeekFrom::Start(self.offset)).await?;
        let result = receive(&mut file, body, self.offset, count).await;
        // Await the final filesystem write even if the input stream ended
        // prematurely. Only then can the last checkpoint be restored.
        file.flush().await?;
        let size = match result {
            Ok(size) => size,
            Err(e) => {
                file.set_len(self.offset).await?;
                return Err(e);
            }
        };
        self.offset = size;
        // PUT may carry a final chunk. It must be retryable at the previous
        // offset if digest verification or publication subsequently fails.
        if !finalize {
            file.sync_all().await?;
            self.save(dir).await?;
        }
        Ok(())
    }
}

async fn receive(file: &mut File, body: Body, offset: u64, count: Option<u64>) -> Result<u64> {
    let mut input = crate::transfer::input(body);
    let mut size = offset;
    while let Some(data) = input.next().await {
        let data = data.map_err(crate::transfer::failure)?;
        if data.len() as u64 > MAX_LAYER - size {
            return Err(fail(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SIZE_INVALID",
                "Layer exceeds 4 GiB",
            ));
        }
        size += data.len() as u64;
        if count.is_some_and(|n| size - offset > n) {
            return Err(invalid("Chunk exceeds the specified length"));
        }
        file.write_all(&data).await?;
    }
    if count.is_some_and(|n| size - offset != n) {
        return Err(invalid("Chunk does not match the specified length"));
    }
    Ok(size)
}

fn decimal(value: &str) -> Option<u64> {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

fn expected(headers: &HeaderMap, offset: u64) -> std::result::Result<Option<u64>, ()> {
    let length = headers
        .get(header::CONTENT_LENGTH)
        .map(|v| decimal(v.to_str().map_err(|_| ())?).ok_or(()))
        .transpose()?;
    let Some(raw) = headers.get(header::CONTENT_RANGE) else {
        return Ok(length);
    };
    let raw = raw.to_str().map_err(|_| ())?;
    let (first, last) = raw.split_once('-').ok_or(())?;
    let end = decimal(last).ok_or(())?;
    let count = end
        .checked_sub(offset)
        .and_then(|n| n.checked_add(1))
        .ok_or(())?;
    if decimal(first) != Some(offset) || length.is_some_and(|n| n != count) {
        return Err(());
    }
    Ok(Some(count))
}

fn progress(image: &Image, id: &str, offset: u64, status: StatusCode) -> Response {
    let mut response = if status == StatusCode::RANGE_NOT_SATISFIABLE {
        fail(
            status,
            "BLOB_UPLOAD_INVALID",
            "Resume at the current upload offset",
        )
        .into_response()
    } else {
        status.into_response()
    };
    let headers = response.headers_mut();
    headers.insert(
        header::LOCATION,
        format!("{}/blobs/uploads/{id}", image.url())
            .parse()
            .expect("image URL"),
    );
    headers.insert("docker-upload-uuid", id.parse().expect("hex ID"));
    headers.insert(
        header::RANGE,
        format!("0-{}", offset.saturating_sub(1))
            .parse()
            .expect("range"),
    );
    response
}

async fn link(
    s: &Service,
    image: &Image,
    hash: &str,
    size: u64,
    source: Option<Image>,
) -> Result<Response> {
    let path = image.path(&format!("blobs/{hash}"));
    publish(
        s,
        image,
        vec![Entry {
            path,
            sha256: hash.into(),
            size,
        }],
        vec![],
        vec![],
        source,
    )
    .await?;
    let digest = format!("sha256:{hash}");
    Ok((
        StatusCode::CREATED,
        [
            ("location", format!("{}/blobs/{digest}", image.url())),
            ("docker-content-digest", digest),
        ],
    )
        .into_response())
}

async fn mount(s: &Service, image: &Image, from: &str, value: &str) -> Result<Option<Response>> {
    let source = parse_image(from)?;
    let hash = digest(value)?;
    if let Some(blob) = lookup(s, &source, hash, true).await? {
        s.store.verify(hash, blob.size).await?;
        return link(s, image, hash, blob.size, Some(source))
            .await
            .map(Some);
    }
    Ok(None)
}

async fn complete(
    s: &Service,
    image: &Image,
    hash: &str,
    size: u64,
    reader: impl tokio::io::AsyncRead + Unpin,
) -> Result<Response> {
    match s.store.put_verified(reader, size, hash).await {
        Err(pkgpod_storage::Error::Corrupt) => Err(fail(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "Uploaded bytes differ from the digest",
        )),
        Err(e) => Err(e.into()),
        Ok(_) => link(s, image, hash, size, None).await,
    }
}

pub(super) async fn handle(
    s: &Service,
    image: &Image,
    id: Option<&str>,
    req: Request,
) -> Result<Response> {
    let Query(params) = Query::<Params>::try_from_uri(req.uri())
        .map_err(|_| invalid("Invalid upload arguments"))?;
    let new = id.is_none();
    match (new, req.method()) {
        (true, &Method::POST)
        | (false, &Method::PATCH | &Method::PUT | &Method::GET | &Method::DELETE) => {}
        _ => {
            return Err(fail(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "Invalid upload method",
            ));
        }
    }
    if new
        && let (Some(from), Some(value)) = (&params.from, &params.mount)
        && let Some(created) = mount(s, image, from, value).await?
    {
        return Ok(created);
    }
    let hash = match *req.method() {
        Method::PUT => Some(digest(params.digest.as_deref().unwrap_or(""))?),
        Method::POST => params.digest.as_deref().map(digest).transpose()?,
        _ => None,
    };
    let id = match id {
        Some(id) if valid(id) => id.to_owned(),
        Some(_) => return Err(unknown()),
        None => fresh_id()?,
    };
    let dir = s.uploads.root.join(&id);
    let lock = s.uploads.locks[usize::from_str_radix(&id[..2], 16).expect("hex ID") % 64]
        .clone()
        .lock_owned()
        .await;
    let owner = s.query(|db| db.me()).await?;
    let mut state = if new {
        Checkpoint {
            owner: owner.name,
            development: owner.dev,
            image: image.url(),
            offset: 0,
        }
    } else {
        Checkpoint::load(&dir, &owner.name, owner.dev, &image.url()).await?
    };
    if req.method() == Method::GET {
        return Ok(progress(image, &id, state.offset, StatusCode::NO_CONTENT));
    }
    if req.method() == Method::DELETE {
        fs::remove_dir_all(&dir).await?;
        sync_directory(&s.uploads.root).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let Ok(count) = expected(req.headers(), state.offset) else {
        return Ok(progress(
            image,
            &id,
            state.offset,
            StatusCode::RANGE_NOT_SATISFIABLE,
        ));
    };
    if count.is_some_and(|n| n > MAX_LAYER - state.offset) {
        return Err(fail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "SIZE_INVALID",
            "Layer exceeds 4 GiB",
        ));
    }
    // Single-request uploads with a known length can go straight to
    // durable storage without a second full-sized copy in the session area.
    if new && let (Some(hash), Some(size)) = (hash, count) {
        let stream = crate::transfer::input(req.into_body());
        return complete(
            s,
            image,
            hash,
            size,
            tokio_util::io::StreamReader::new(stream),
        )
        .await;
    }
    if new {
        fs::create_dir(&dir).await?;
        sync_directory(&s.uploads.root).await?;
    }
    let dest = dir.clone();
    let finalize = hash.is_some();
    // Keep the per-session lock across cancellation: a pending filesystem
    // write must complete before a retry can truncate an uncommitted suffix.
    let (result, size, _lock) = tokio::spawn(async move {
        let result = state.append(&dest, req.into_body(), count, finalize).await;
        (result, state.offset, lock)
    })
    .await
    .map_err(io::Error::other)?;
    if let Err(e) = result {
        if new {
            let _ = fs::remove_dir_all(&dir).await;
        }
        return Err(e);
    }
    let Some(hash) = hash else {
        return Ok(progress(image, &id, size, StatusCode::ACCEPTED));
    };
    let file = File::open(dir.join("body")).await?;
    let result = complete(s, image, hash, size, file).await;
    if (new || result.is_ok())
        && let Err(error) = fs::remove_dir_all(&dir).await
    {
        eprintln!("pkgpod: OCI upload cleanup failed: {error}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Checkpoint {
        Checkpoint {
            owner: "bob".into(),
            development: false,
            image: "/v2/registry/tools".into(),
            offset: 0,
        }
    }

    async fn reopen(dir: &Path) -> Checkpoint {
        Checkpoint::load(dir, "bob", false, "/v2/registry/tools")
            .await
            .expect("a resumable session")
    }

    #[tokio::test]
    async fn interrupted_layer_preserves_checkpoint_and_reports_stream_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut session = state();
        session
            .append(path, Body::from("ok"), Some(2), false)
            .await
            .unwrap();
        let broken = Body::from_stream(futures_util::stream::iter([
            Ok(axum::body::Bytes::from_static(b"a")),
            Err(io::Error::from(io::ErrorKind::ConnectionReset)),
        ]));
        let err = session.append(path, broken, None, false).await.unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::BAD_REQUEST, "BLOB_UPLOAD_INVALID")
        );
        assert_eq!(reopen(path).await.offset, 2);
        assert_eq!(fs::read(path.join("body")).await.unwrap(), b"ok");
    }

    #[tokio::test]
    async fn resume_after_uncommitted_suffix_and_failed_finalization() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut first = state();
        assert!(
            first
                .append(path, Body::from("abc"), Some(3), false)
                .await
                .is_ok()
        );
        // The stored file can be longer than its checkpoint after a crash.
        fs::write(path.join("body"), b"abc-not-yet-acknowledged")
            .await
            .unwrap();
        let mut second = reopen(path).await;
        assert_eq!(second.offset, 3);
        assert!(
            second
                .append(path, Body::from("xyz"), Some(3), true)
                .await
                .is_ok()
        );
        assert_eq!(fs::read(path.join("body")).await.unwrap(), b"abcxyz");
        let mut retry = reopen(path).await;
        assert_eq!(retry.offset, 3);
        assert!(
            retry
                .append(path, Body::from("de"), Some(2), false)
                .await
                .is_ok()
        );
        assert_eq!(reopen(path).await.offset, 5);
        assert_eq!(fs::read(path.join("body")).await.unwrap(), b"abcde");
    }

    #[tokio::test]
    async fn short_chunk_preserves_offset_and_only_its_owner_can_resume() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut session = state();
        assert!(
            session
                .append(path, Body::from("part1"), None, false)
                .await
                .is_ok()
        );
        assert!(
            session
                .append(path, Body::from("short"), Some(8), false)
                .await
                .is_err()
        );
        assert_eq!(reopen(path).await.offset, 5);
        assert_eq!(fs::read(path.join("body")).await.unwrap(), b"part1");
        assert!(
            Checkpoint::load(path, "alice", false, &session.image)
                .await
                .is_err()
        );
        assert!(
            Checkpoint::load(path, "bob", true, &session.image)
                .await
                .is_err()
        );
        assert!(
            Checkpoint::load(path, "bob", false, "/v2/registry/other")
                .await
                .is_err()
        );
    }

    #[test]
    fn inclusive_chunk_ranges_require_the_current_offset_and_length() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_RANGE, "8-10".parse().unwrap());
        assert_eq!(expected(&headers, 8), Ok(Some(3)));
        assert!(expected(&headers, 7).is_err());
        headers.insert(header::CONTENT_LENGTH, "2".parse().unwrap());
        assert!(expected(&headers, 8).is_err());
        headers.insert(
            header::CONTENT_RANGE,
            "0-18446744073709551615".parse().unwrap(),
        );
        assert!(expected(&headers, 0).is_err());
    }

    #[test]
    fn sweep_expired_uploads_only() {
        let temp = tempfile::tempdir().unwrap();
        let expired = temp.path().join(fresh_id().unwrap());
        let fresh = temp.path().join(fresh_id().unwrap());
        let unrelated = temp.path().join("unrelated");
        for dir in [&expired, &fresh, &unrelated] {
            std::fs::create_dir(dir).unwrap();
        }
        for dir in [&expired, &unrelated] {
            std::fs::File::open(dir)
                .unwrap()
                .set_modified(std::time::SystemTime::UNIX_EPOCH)
                .unwrap();
        }
        Uploads::open(temp.path()).unwrap();
        assert!(fresh.is_dir() && unrelated.is_dir());
        assert!(!expired.exists());
    }
}
