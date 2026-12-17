// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit version pins throughout. Inspection and TAR creation never
//! request missing bytes from a remote source or retain temporary files.
use super::{
    Payload, Service, body,
    error::{ApiError, ApiResult, bad, internal},
    m,
};
use axum::{
    Json,
    body::Body,
    extract::Path,
    http::{StatusCode, header},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use pkgpod_registry::browse;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io};
use tokio::{io::AsyncReadExt, sync::Semaphore};

const MAX_BYTES: u64 = 16 << 20;
const MAX_FILES: usize = 128;
static SLOTS: Semaphore = Semaphore::const_new(2);

async fn selection(
    s: &Service,
    repo: String,
    input: m::DownloadSelection,
) -> ApiResult<m::DownloadList> {
    let m::DownloadSelection { version, paths } = input;
    if version == 0 || !(1..=1000).contains(&paths.len()) || paths.iter().any(|p| !m::valid_path(p))
    {
        return Err(bad(
            "Select a published version and 1–1000 relative file paths",
        ));
    }
    let set: BTreeSet<_> = paths.iter().map(String::as_str).collect();
    if paths.len() != set.len() {
        return Err(bad("Duplicate file path"));
    }
    let distinct = set.iter().all(|path| {
        path.match_indices('/')
            .all(|(i, _)| !set.contains(&path[..i]))
    });
    let name = repo.clone();
    let snapshot = s.query(move |db| db.snapshot(&name, Some(version))).await?;
    let mut items = Vec::with_capacity(paths.len());
    let mut size = 0u64;
    for file in snapshot
        .files
        .into_iter()
        .filter(|file| set.contains(file.path.as_str()))
    {
        size = size
            .checked_add(file.size)
            .ok_or_else(|| bad("Selection is too large"))?;
        let escaped = utf8_percent_encode(&file.path, NON_ALPHANUMERIC);
        let url = format!("/api/v1/repos/{repo}/download?version={version}&path={escaped}");
        items.push(m::DownloadItem { file, url });
    }
    if items.len() != paths.len() {
        return Err(m::Error::NotFound.into());
    }
    items.sort_by(|a, b| a.file.path.cmp(&b.file.path));
    Ok(m::DownloadList {
        repo,
        version,
        items,
        size,
        archive_limit_bytes: MAX_BYTES,
        archive_limit_files: MAX_FILES as u64,
        archive_available: distinct && paths.len() <= MAX_FILES && size <= MAX_BYTES,
    })
}

pub(super) async fn manifest(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<m::DownloadSelection>,
) -> ApiResult<Json<m::DownloadList>> {
    selection(&s, repo, body(payload)?).await.map(Json)
}

async fn local(s: &Service, file: &m::Entry) -> ApiResult<Option<Vec<u8>>> {
    let mut object = match s.store.read(&file.sha256, file.size, None).await {
        Err(pkgpod_storage::Error::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        result => result?,
    };
    let mut bytes = Vec::with_capacity(file.size as usize);
    object
        .reader
        .read_to_end(&mut bytes)
        .await
        .map_err(internal)?;
    if bytes.len() as u64 != file.size || hex::encode(Sha256::digest(&bytes)) != file.sha256 {
        return Err(bad(format!(
            "Content differs from recorded digest: {}",
            file.path
        )));
    }
    Ok(Some(bytes))
}

pub(super) async fn archive(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<m::DownloadSelection>,
) -> ApiResult<Response> {
    let list = selection(&s, repo, body(payload)?).await?;
    if !list.archive_available {
        return Err(bad(
            "Use individual links for a large selection or conflicting paths",
        ));
    }
    let slot = SLOTS.acquire().await.map_err(internal)?;
    let mut files = Vec::new();
    for item in &list.items {
        let data = local(&s, &item.file).await?.ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "not_cached",
                format!("Original file not stored locally: {}", item.file.path),
            )
        })?;
        files.push((item.file.path.clone(), data));
    }
    let manifest = serde_json::to_vec(&list).map_err(internal)?;
    let (data, hash) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let data = browse::bundle(&manifest, &files).map_err(internal)?;
        let hash = hex::encode(Sha256::digest(&data));
        Ok::<_, ApiError>((data, hash))
    })
    .await
    .map_err(internal)??;
    Response::builder()
        .header(header::CONTENT_TYPE, "application/x-tar")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"pkgpod-v{}.tar\"", list.version),
        )
        .header(header::CONTENT_LENGTH, data.len())
        .header(header::CACHE_CONTROL, "private, no-store")
        .header("x-checksum-sha256", hash)
        .body(Body::from(data))
        .map_err(internal)
}

fn display(preview: &mut m::FilePreview, bytes: &[u8]) {
    if bytes.len() >= 33
        && bytes.len() <= 4 << 20
        && bytes.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && bytes[16..24]
            .as_chunks::<4>()
            .0
            .iter()
            .all(|n| (1..=4096).contains(&u32::from_be_bytes(*n)))
    {
        preview.kind = "png".into();
        preview.content = STANDARD.encode(bytes);
        return;
    }
    let prefix = &bytes[..bytes.len().min(browse::TEXT)];
    let text = match std::str::from_utf8(prefix) {
        Ok(text) => text,
        Err(err) if err.error_len().is_none() && prefix.len() < bytes.len() => {
            std::str::from_utf8(&prefix[..err.valid_up_to()]).unwrap()
        }
        _ => return,
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return;
    }
    preview.kind = "text".into();
    preview.truncated = text.len() < bytes.len();
    preview.content = text.into();
}

fn inspect(
    mut preview: m::FilePreview,
    bytes: Vec<u8>,
    member: String,
) -> ApiResult<m::FilePreview> {
    if preview.file.path.to_ascii_lowercase().ends_with(".rpm") {
        if !member.is_empty() {
            return Err(bad("RPM header only"));
        }
        let (members, truncated) =
            pkgpod_rpm::installed(&bytes, browse::MAX_ENTRIES).map_err(bad)?;
        preview.kind = "rpm".into();
        preview.members = members;
        preview.truncated = truncated;
    } else if let Some(list) =
        browse::inspect(&bytes, &preview.file.path, &member).map_err(|e| bad(e.to_string()))?
    {
        if member.is_empty() {
            preview.kind = "archive".into();
            preview.members = list.files;
            preview.truncated = list.truncated;
        } else {
            display(&mut preview, &list.selected.ok_or(m::Error::NotFound)?);
        }
    } else if member.is_empty() {
        display(&mut preview, &bytes);
    } else {
        return Err(bad("Not an inspectable package"));
    }
    Ok(preview)
}

pub(super) async fn preview(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<m::PreviewInput>,
) -> ApiResult<Json<m::FilePreview>> {
    let m::PreviewInput {
        version,
        path,
        member,
    } = body(payload)?;
    if version == 0 || !m::valid_path(&path) || (!member.is_empty() && !m::valid_path(&member)) {
        return Err(bad("Expected a published version and relative paths"));
    }
    let file = s
        .query(move |db| db.file(&repo, Some(version), &path))
        .await?;
    let mut output = m::FilePreview {
        version,
        file,
        kind: "unsupported".into(),
        content: String::new(),
        truncated: false,
        members: vec![],
    };
    if output.file.size > MAX_BYTES {
        output.kind = "too_large".into();
        return Ok(Json(output));
    }
    let slot = SLOTS.acquire().await.map_err(internal)?;
    let Some(bytes) = local(&s, &output.file).await? else {
        output.kind = "not_cached".into();
        return Ok(Json(output));
    };
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        inspect(output, bytes, member).map(Json)
    })
    .await
    .map_err(internal)?
}
