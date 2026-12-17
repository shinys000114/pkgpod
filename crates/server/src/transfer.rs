// SPDX-License-Identifier: AGPL-3.0-only
//! Per-read idle timeout shared by Files staging and both OCI push paths.
//! Time spent waiting for storage does not count against network progress.
use crate::{
    Service,
    error::{ApiError, ApiResult},
    files::MAX_OBJECT,
    m,
};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::Path,
    http::StatusCode,
};
use futures_util::{Stream, StreamExt, stream};
use std::{io, time::Duration};

pub(super) const MAX_CHUNK: usize = 8 << 20;
pub(super) const MAX_CHANGES: usize = m::MAX_PUBLISH_CHANGES;
pub(super) const MAX_JSON: usize = m::MAX_JSON_BYTES;
pub(super) const INDEX_BYTES: usize = 128 << 20;
pub(super) const INDEX_FILES: usize = 10_000;
pub(super) const LAYER_BYTES: u64 = 4 << 30;
pub(super) const MANIFEST_BYTES: usize = 4 << 20;
pub(super) const CHECKPOINT: Duration = Duration::from_secs(86400);
const IDLE: Duration = Duration::from_secs(60);

pub(super) async fn limits(
    s: Service,
    Path(name): Path<String>,
) -> ApiResult<Json<m::UploadLimits>> {
    let rule = s
        .query(move |db| db.settings(&name))
        .await?
        .rules
        .max_file_bytes;
    Ok(Json(m::UploadLimits {
        object_bytes: MAX_OBJECT,
        file_bytes: if rule == 0 {
            MAX_OBJECT
        } else {
            rule.min(MAX_OBJECT)
        },
        chunk_bytes: MAX_CHUNK as u64,
        publish_json_bytes: MAX_JSON as u64,
        changes: MAX_CHANGES as u64,
        idle_seconds: IDLE.as_secs(),
        checkpoint_seconds: CHECKPOINT.as_secs(),
        registry_bytes: INDEX_BYTES as u64,
        registry_files: INDEX_FILES as u64,
        registry_formats: pkgpod_registry::FORMATS
            .iter()
            .copied()
            .chain(["terraform"])
            .map(str::to_owned)
            .collect(),
        metadata_bytes: INDEX_BYTES as u64,
        oci_layer_bytes: LAYER_BYTES,
        oci_manifest_bytes: MANIFEST_BYTES as u64,
    }))
}

fn timed(body: Body, idle: Duration) -> impl Stream<Item = io::Result<Bytes>> + Unpin {
    Box::pin(stream::try_unfold(
        body.into_data_stream(),
        move |mut input| async move {
            tokio::time::timeout(idle, async {
                while let Some(frame) = input.next().await {
                    let data = frame.map_err(io::Error::other)?;
                    if !data.is_empty() {
                        return Ok(Some((data, input)));
                    }
                }
                Ok(None)
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        },
    ))
}

pub(super) fn input(body: Body) -> impl Stream<Item = io::Result<Bytes>> + Unpin {
    timed(body, IDLE)
}

pub(super) fn failure(err: io::Error) -> ApiError {
    if err.kind() == io::ErrorKind::TimedOut {
        ApiError(
            StatusCode::REQUEST_TIMEOUT,
            "upload_timeout",
            "Upload idle timeout".into(),
        )
    } else {
        ApiError(
            StatusCode::BAD_REQUEST,
            "upload_interrupted",
            "Upload stream was interrupted".into(),
        )
    }
}

pub(super) async fn bounded(body: Body, limit: usize) -> ApiResult<Vec<u8>> {
    let mut data = Vec::new();
    let mut input = input(body);
    while let Some(frame) = input.next().await {
        let bytes = frame.map_err(failure)?;
        if bytes.len() > limit - data.len() {
            return Err(pkgpod_storage::Error::TooLarge.into());
        }
        data.extend_from_slice(&bytes);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn distinguishes_idle_interrupted_and_oversize() {
        let stalled = Body::from_stream(stream::pending::<io::Result<Bytes>>());
        let timeout = timed(stalled, Duration::ZERO)
            .next()
            .await
            .unwrap()
            .unwrap_err();
        let err = ApiError::from(pkgpod_storage::Error::Input(timeout));
        assert_eq!(
            (err.0, err.1),
            (StatusCode::REQUEST_TIMEOUT, "upload_timeout")
        );
        let broken = Body::from_stream(stream::iter([
            Ok(Bytes::from_static(b"ok")),
            Err(io::Error::from(io::ErrorKind::ConnectionReset)),
        ]));
        let err = bounded(broken, 2).await.unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::BAD_REQUEST, "upload_interrupted")
        );
        let err = bounded(Body::from("abc"), 2).await.unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
        assert_eq!(bounded(Body::from("ok"), 2).await.ok().unwrap(), b"ok");
    }
}
