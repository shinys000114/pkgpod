// SPDX-License-Identifier: AGPL-3.0-only
//! Reissuing begin discovers the last synced byte. The ID binds the repository,
//! identity and full content digest. Acknowledgement follows the durable checkpoint.
use super::{
    Params, Payload, Service, body,
    error::{ApiError, ApiResult, bad, internal},
    files::MAX_OBJECT,
    m, params,
};
use axum::{
    Json,
    body::Body,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
};
use pkgpod_storage::{Blob, Error};
use serde::Deserialize;
use std::{
    io,
    path::{Path as FsPath, PathBuf},
    time::Duration,
};
use tokio::{
    fs::{self, File},
    io::{AsyncSeekExt, AsyncWriteExt},
    sync::Mutex,
};

const MAX_CHUNK: usize = 8 << 20;
const IDLE: Duration = Duration::from_secs(86400);
pub(super) struct Staging {
    root: PathBuf,
    locks: [Mutex<()>; 64],
}
fn valid(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
impl Staging {
    pub(super) fn open(root: PathBuf) -> io::Result<Self> {
        std::fs::create_dir_all(&root)?;
        for entry in std::fs::read_dir(&root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && entry.file_name().to_str().is_some_and(valid)
                && entry
                    .metadata()?
                    .modified()?
                    .elapsed()
                    .is_ok_and(|d| d > IDLE)
            {
                std::fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(Self {
            root,
            locks: std::array::from_fn(|_| Mutex::new(())),
        })
    }
    async fn lock(&self, id: &str) -> ApiResult<tokio::sync::MutexGuard<'_, ()>> {
        if !valid(id) {
            return Err(m::Error::NotFound.into());
        }
        let i = u8::from_str_radix(&id[..2], 16).map_err(internal)?;
        Ok(self.locks[usize::from(i) % 64].lock().await)
    }
}
async fn scope(s: &Service, repo: String) -> ApiResult<String> {
    s.query(move |db| {
        if !db.access(&repo)?.publish {
            return Err(m::Error::Forbidden);
        }
        let me = db.me()?;
        Ok(format!("{}:{}:{}", me.dev, me.name, repo))
    })
    .await
}
fn identifier(scope: &str, sha: &str, size: u64) -> String {
    crate::auth::digest(&format!("{scope}:{sha}:{size}"))
}
fn conflict() -> ApiError {
    ApiError(
        StatusCode::CONFLICT,
        "upload_offset",
        "Resume from the current upload offset".into(),
    )
}
async fn save(dir: &FsPath, status: &m::UploadStatus) -> io::Result<()> {
    let tmp = dir.join("pending");
    let mut file = File::create(&tmp).await?;
    file.write_all(&serde_json::to_vec(status)?).await?;
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    fs::rename(tmp, dir.join("state")).await?;
    #[cfg(unix)]
    File::open(dir).await?.sync_all().await?;
    Ok(())
}
async fn load(dir: &FsPath, scope: &str, id: &str) -> ApiResult<Option<m::UploadStatus>> {
    let path = dir.join("state");
    let bytes = match fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(internal(e)),
    };
    let status: m::UploadStatus = serde_json::from_slice(&bytes).map_err(internal)?;
    if status.id != id || identifier(scope, &status.sha256, status.size) != id {
        return Err(m::Error::NotFound.into());
    }
    if fs::metadata(path)
        .await
        .map_err(internal)?
        .modified()
        .map_err(internal)?
        .elapsed()
        .is_ok_and(|d| d > IDLE)
    {
        fs::remove_dir_all(dir).await.map_err(internal)?;
        return Ok(None);
    }
    Ok(Some(status))
}
pub(super) async fn begin(
    s: Service,
    Path(repo): Path<String>,
    input: Payload<m::UploadInput>,
) -> ApiResult<Json<m::UploadStatus>> {
    let m::UploadInput { sha256, size } = body(input)?;
    if !valid(&sha256) || size > MAX_OBJECT {
        return Err(bad("Expected a SHA-256 digest and at most 256 MiB"));
    }
    let scope = scope(&s, repo).await?;
    let id = identifier(&scope, &sha256, size);
    let _guard = s.staging.lock(&id).await?;
    let dir = s.staging.root.join(&id);
    if let Some(status) = load(&dir, &scope, &id).await? {
        return Ok(Json(status));
    }
    fs::create_dir_all(&dir).await.map_err(internal)?;
    File::create(dir.join("body"))
        .await
        .map_err(internal)?
        .sync_all()
        .await
        .map_err(internal)?;
    let status = m::UploadStatus {
        id,
        sha256,
        size,
        offset: 0,
    };
    save(&dir, &status).await.map_err(internal)?;
    #[cfg(unix)]
    File::open(&s.staging.root)
        .await
        .map_err(internal)?
        .sync_all()
        .await
        .map_err(internal)?;
    Ok(Json(status))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offset {
    offset: u64,
}
pub(super) async fn append(
    s: Service,
    Path((repo, id)): Path<(String, String)>,
    query: Params<Offset>,
    headers: HeaderMap,
    input: Body,
) -> ApiResult<Json<m::UploadStatus>> {
    let offset = params(query)?.offset;
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/octet-stream")
    {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content_type",
            "Expected application/octet-stream".into(),
        ));
    }
    let scope = scope(&s, repo).await?;
    let _guard = s.staging.lock(&id).await?;
    let dir = s.staging.root.join(&id);
    let mut state = load(&dir, &scope, &id).await?.ok_or(m::Error::NotFound)?;
    if state.offset != offset {
        return Err(conflict());
    }
    let bytes = axum::body::to_bytes(input, MAX_CHUNK).await.map_err(|e| {
        use std::error::Error as _;
        if e.source()
            .is_some_and(|e| e.is::<http_body_util::LengthLimitError>())
        {
            ApiError::from(Error::TooLarge)
        } else {
            bad("Upload stream was interrupted")
        }
    })?;
    if bytes.is_empty() || offset + bytes.len() as u64 > state.size {
        return Err(bad("Chunk does not fit remaining upload"));
    }
    let store = s.store.clone();
    let needed = bytes.len() as u64;
    let _reservation = tokio::task::spawn_blocking(move || store.reserve_staging(needed))
        .await
        .map_err(internal)??;
    let mut file = File::options()
        .write(true)
        .open(dir.join("body"))
        .await
        .map_err(internal)?;
    if file.metadata().await.map_err(internal)?.len() < offset {
        return Err(internal("Short upload checkpoint"));
    }
    file.set_len(offset).await.map_err(internal)?;
    file.seek(io::SeekFrom::Start(offset))
        .await
        .map_err(internal)?;
    file.write_all(&bytes).await.map_err(internal)?;
    file.flush().await.map_err(internal)?;
    file.sync_all().await.map_err(internal)?;
    state.offset += bytes.len() as u64;
    save(&dir, &state).await.map_err(internal)?;
    Ok(Json(state))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish {}
pub(super) async fn finish(
    s: Service,
    Path((repo, id)): Path<(String, String)>,
    input: Payload<Finish>,
) -> ApiResult<Json<Blob>> {
    body(input)?;
    let scope = scope(&s, repo.clone()).await?;
    let _guard = s.staging.lock(&id).await?;
    let dir = s.staging.root.join(&id);
    let state = load(&dir, &scope, &id).await?.ok_or(m::Error::NotFound)?;
    if state.offset != state.size {
        return Err(conflict());
    }
    let file = File::open(dir.join("body")).await.map_err(internal)?;
    let blob = match s.store.put_verified(file, state.size, &state.sha256).await {
        Ok(blob) => blob,
        Err(Error::Corrupt) => {
            fs::remove_dir_all(dir).await.map_err(internal)?;
            return Err(bad("Upload digest did not match. Start a new upload."));
        }
        Err(e) => return Err(e.into()),
    };
    let hash = blob.sha256.clone();
    s.query(move |db| db.stage(&repo, &hash, blob.size)).await?;
    if let Err(e) = fs::remove_dir_all(dir).await {
        eprintln!("Removing finished upload: {e}")
    }
    Ok(Json(blob))
}
