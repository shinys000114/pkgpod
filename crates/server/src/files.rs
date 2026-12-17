// SPDX-License-Identifier: AGPL-3.0-only
use std::{collections::HashSet, io};

use axum::{
    Json,
    body::Body,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use pkgpod_storage::{Blob, Error};
use serde::Deserialize;
use tokio_util::io::{ReaderStream, StreamReader};

use super::{
    Params, Payload, Service, body,
    error::{ApiError, ApiResult, bad, internal},
    m, params, request_id,
};

pub(super) use m::MAX_FILE_BYTES as MAX_OBJECT;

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
        if !s.query(move |db| db.can_stage_file(&name)).await? {
            return Err(m::Error::Forbidden.into());
        }
    } else if !s.dev {
        return Err(bad("A staging repository is required"));
    }
    let reader = StreamReader::new(crate::transfer::input(input));
    let blob = s.store.put(reader, MAX_OBJECT).await?;
    if let Some(name) = repo {
        let hash = blob.sha256.clone();
        s.query(move |db| db.stage(&name, &hash, blob.size)).await?;
    }
    Ok(Json(blob))
}

pub(super) async fn restore(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Restore>,
) -> ApiResult<Json<m::Version>> {
    let op = body(input)?;
    op.validate()?;
    let target = op.target;
    let repo = name.clone();
    let files = s
        .query(move |db| {
            let rights = db.access(&repo)?;
            if !rights.publish || !rights.release || (op.delete && !rights.maintain) {
                return Err(m::Error::Forbidden);
            }
            db.snapshot(&repo, Some(target))
        })
        .await?
        .files;
    let mut verified = HashSet::new();
    for file in files {
        if op.includes(&file.path) && verified.insert(file.sha256.clone()) {
            s.store.verify(&file.sha256, file.size).await?;
        }
    }
    s.query(move |db| db.restore(&name, &op)).await.map(Json)
}

pub(super) async fn publish(
    s: Service,
    auth: Option<axum::Extension<super::delegation::Authorized>>,
    Path(name): Path<String>,
    input: Payload<m::Publish>,
) -> ApiResult<Json<m::Version>> {
    let op = body(input)?;
    verify_publish(&s, &name, &op).await?;
    if let Some(axum::Extension(auth)) = auth {
        super::delegated_packages::verify(&s, &op, &auth.1.publish_packages).await?;
    }
    s.query(move |db| db.publish(&name, &op)).await.map(Json)
}

pub(super) async fn verify_publish(s: &Service, name: &str, op: &m::Publish) -> ApiResult<()> {
    request_id(&op.request_id)?;
    if !(1..=crate::transfer::MAX_CHANGES).contains(&(op.put.len() + op.delete.len())) {
        return Err(bad("Expected 1–1000 changes"));
    }
    let mut seen = HashSet::new();
    for path in op.put.iter().map(|file| &file.path).chain(&op.delete) {
        if !m::valid_path(path) || !seen.insert(path) {
            return Err(bad("Invalid or duplicate path"));
        }
    }
    let repo = name.to_owned();
    let proposed = op.clone();
    if !s
        .query(move |db| db.can_publish_files(&repo, &proposed))
        .await?
    {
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
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    version: Option<u64>,
    limit: Option<usize>,
    after: Option<String>,
    #[serde(default)]
    mode: Match,
    #[serde(default)]
    q: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Match {
    #[default]
    Contains,
    Prefix,
    Exact,
    Literal,
}
pub(super) async fn snapshot(
    s: Service,
    Path(name): Path<String>,
    query: Params<Pin>,
) -> ApiResult<Json<m::Snapshot>> {
    let pin = params(query)?;
    if pin.limit.is_some_and(|n| !(1..=1000).contains(&n)) || pin.q.len() > 4096 {
        return Err(bad(
            "Expected a limit of 1–1000 and at most 4096 query bytes",
        ));
    }
    if let Some(cursor) = &pin.after
        && (pin.version.is_none() || pin.limit.is_none() || !m::valid_path(cursor))
    {
        return Err(bad(
            "Use a valid file path, version and limit to continue a listing",
        ));
    }
    s.query(move |db| {
        let q = pin.q;
        let lower;
        let filter = match pin.mode {
            Match::Contains => {
                lower = q.to_lowercase();
                m::FileMatch::Browse(&lower)
            }
            Match::Prefix => m::FileMatch::Search(m::SearchMode::Prefix, &q),
            Match::Exact => m::FileMatch::Search(m::SearchMode::Exact, &q),
            Match::Literal => m::FileMatch::Literal(&q),
        };
        db.file_window(
            &name,
            pin.version,
            filter,
            pin.after.as_deref().unwrap_or(""),
            pin.limit.unwrap_or(usize::MAX),
        )
    })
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
    let etag = format!("\"{}\"", file.sha256);
    let range = headers
        .get(header::RANGE)
        .filter(|_| {
            headers
                .get(header::IF_RANGE)
                .is_none_or(|value| value == etag.as_str())
        })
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
        .header(header::ETAG, etag);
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
        .body(Body::from_stream(ReaderStream::with_capacity(
            read.reader,
            read.len.clamp(1, 64 * 1024) as usize,
        )))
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
