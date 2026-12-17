// SPDX-License-Identifier: AGPL-3.0-only
use std::{collections::HashSet, io};

use axum::{
    Json,
    body::Body,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::TryStreamExt;
use pkgpod_storage::{Blob, Error};
use serde::Deserialize;
use tokio_util::io::{ReaderStream, StreamReader};

use super::{
    Params, Payload, Service, body,
    error::{ApiError, ApiResult, bad, internal},
    m, params, request_id,
};

pub(super) const MAX_OBJECT: u64 = 256 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stage {
    repo: Option<String>,
}

pub(super) async fn upload(
    s: Service,
    query: Params<Stage>,
    headers: HeaderMap,
    input: Body,
) -> ApiResult<Json<Blob>> {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/octet-stream")
    {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content_type",
            "expected application/octet-stream".into(),
        ));
    }
    let repo = params(query)?.repo;
    if let Some(name) = repo.clone() {
        if !s.query(move |db| db.access(&name)).await?.publish {
            return Err(m::Error::Forbidden.into());
        }
    } else if !s.dev {
        return Err(bad("A staging repository is required"));
    }
    let reader = StreamReader::new(input.into_data_stream().map_err(io::Error::other));
    let blob = s.store.put(reader, MAX_OBJECT).await?;
    if let Some(name) = repo {
        let hash = blob.sha256.clone();
        s.query(move |db| db.stage(&name, &hash, blob.size)).await?;
    }
    Ok(Json(blob))
}

pub(super) async fn publish(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Publish>,
) -> ApiResult<Json<m::Version>> {
    let op = body(input)?;
    request_id(&op.request_id)?;
    if !(1..=1000).contains(&(op.put.len() + op.delete.len())) {
        return Err(bad("Expected 1–1000 changes"));
    }
    let mut seen = HashSet::new();
    for path in op.put.iter().map(|file| &file.path).chain(&op.delete) {
        if !m::valid_path(path) || !seen.insert(path) {
            return Err(bad("Invalid or duplicate path"));
        }
    }
    let repo = name.clone();
    let access = s.query(move |db| db.access(&repo)).await?;
    if !access.publish || (!op.delete.is_empty() && !access.maintain) {
        return Err(m::Error::Forbidden.into());
    }
    let mut verified = HashSet::new();
    for file in &op.put {
        if !verified.insert((&file.sha256, file.size)) {
            continue;
        }
        match s.store.verify(&file.sha256, file.size).await {
            Err(Error::Corrupt) => {
                return Err(bad("Object does not match the declared size or digest"));
            }
            Err(Error::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {
                return Err(bad("Stage each object before publishing"));
            }
            result => result?,
        }
    }
    s.query(move |db| db.publish(&name, &op)).await.map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    version: Option<u64>,
}
pub(super) async fn snapshot(
    s: Service,
    Path(name): Path<String>,
    query: Params<Pin>,
) -> ApiResult<Json<m::Snapshot>> {
    let pin = params(query)?;
    s.query(move |db| db.snapshot(&name, pin.version))
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Download {
    version: Option<u64>,
    path: String,
}
pub(super) async fn download(
    s: Service,
    Path(name): Path<String>,
    query: Params<Download>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let p = params(query)?;
    if !m::valid_path(&p.path) {
        return Err(bad("Invalid file path"));
    }
    let file = s
        .query(move |db| db.file(&name, p.version, &p.path))
        .await?;
    send(&s.store, &s.remote, file, &headers).await
}

pub(super) async fn send(
    store: &pkgpod_storage::Store,
    remote: &super::source::Remote,
    file: m::Entry,
    headers: &HeaderMap,
) -> ApiResult<Response> {
    let range = headers
        .get(header::RANGE)
        .map(|v| v.to_str().map_err(|_| bad("Invalid Range")))
        .transpose()?;
    let mut result = store.read(&file.sha256, file.size, range).await;
    if matches!(&result, Err(Error::Io(e)) if e.kind()==io::ErrorKind::NotFound) {
        remote.ensure(store, &file, None).await?;
        result = store.read(&file.sha256, file.size, range).await;
    }
    let read = match result {
        Err(Error::Range) => {
            return Ok((
                [(header::CONTENT_RANGE, format!("bytes */{}", file.size))],
                ApiError::from(Error::Range),
            )
                .into_response());
        }
        other => other?,
    };
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, "attachment")
        .header(header::CONTENT_LENGTH, read.len)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, format!("\"{}\"", file.sha256));
    if read.partial {
        response = response.status(StatusCode::PARTIAL_CONTENT).header(
            header::CONTENT_RANGE,
            format!(
                "bytes {}-{}/{}",
                read.start,
                read.start + read.len - 1,
                read.total
            ),
        );
    }
    response
        .body(Body::from_stream(ReaderStream::new(read.reader)))
        .map_err(internal)
}

pub(super) async fn fold_preview(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::FoldInput>,
) -> ApiResult<Json<m::FoldPreview>> {
    let input = body(payload)?;
    request_id(&input.request_id)?;
    s.query(move |db| db.fold_preview(&name, &input))
        .await
        .map(Json)
}
pub(super) async fn fold_dates(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::FoldInput>,
) -> ApiResult<Json<m::Version>> {
    let input = body(payload)?;
    request_id(&input.request_id)?;
    s.query(move |db| db.fold_dates(&name, &input))
        .await
        .map(Json)
}
