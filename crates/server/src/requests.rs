// SPDX-License-Identifier: AGPL-3.0-only
//! Keep the link-only submission surface separate from authenticated review.
use crate::{
    App, Params, Payload, Service, auth, body,
    error::{ApiResult, internal},
    files, m,
    releases::secret,
    resumable,
};
use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use pkgpod_sqlite::Database;

pub(super) async fn issue(
    s: Service,
    State(app): State<App>,
    Path(repo): Path<String>,
    payload: Payload<m::FileRequestInput>,
) -> ApiResult<Json<m::IssuedRequest>> {
    let input = body(payload)?;
    let token = secret::<32>()?;
    let digest = auth::digest(&token);
    let id = secret::<16>()?;
    let request = s
        .query(move |db| db.issue_request(&repo, &id, &digest, &input))
        .await?;
    // Session cookies apply to the management API only. Keep named users
    // on that origin, including when the two listeners are split.
    let origin = if request.input.recipient.is_some() {
        "/api/v1"
    } else {
        app.startup.distribution_origin()
    };
    Ok(Json(m::IssuedRequest {
        request,
        path: format!("{origin}/r/{token}"),
    }))
}
pub(super) async fn list(
    s: Service,
    Path(repo): Path<String>,
) -> ApiResult<Json<Vec<m::FileRequest>>> {
    s.query(move |db| db.file_requests(&repo)).await.map(Json)
}
pub(super) async fn inbox(
    s: Service,
    Path((repo, id)): Path<(String, String)>,
) -> ApiResult<Json<m::Inbox>> {
    s.query(move |db| db.inbox(&repo, &id)).await.map(Json)
}
pub(super) async fn close(
    s: Service,
    Path((repo, id)): Path<(String, String)>,
) -> ApiResult<Json<m::FileRequest>> {
    s.query(move |db| db.close_request(&repo, &id))
        .await
        .map(Json)
}
pub(super) async fn inspect(
    s: Service,
    Path((repo, id, receipt)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let file = s
        .query(move |db| {
            db.inbox(&repo, &id)?
                .submissions
                .into_iter()
                .find(|item| item.state == "pending" && item.id == receipt)
                .map(|item| item.file)
                .ok_or(m::Error::NotFound)
        })
        .await?;
    files::send(&s.store, &s.remote, file, &headers).await
}
pub(super) async fn review(
    s: Service,
    Path((repo, id)): Path<(String, String)>,
    payload: Payload<m::ReviewFiles>,
) -> ApiResult<Json<m::FileDecision>> {
    let input = body(payload)?;
    if input.approve {
        let name = repo.clone();
        let key = id.clone();
        let folder = s.query(move |db| db.inbox(&name, &key)).await?;
        for item in folder.submissions {
            if item.state == "pending" && input.ids.contains(&item.id) {
                s.store.verify(&item.file.sha256, item.file.size).await?;
            }
        }
    }
    s.query(move |db| db.review_files(&repo, &id, &input))
        .await
        .map(Json)
}

pub(super) async fn page(State(app): State<App>) -> ApiResult<Html<String>> {
    let brand = super::branding::current(&app).await?;
    Ok(Html(
        include_str!("../../../console/receive.html")
            .replace(
                "pkgpod ·",
                &format!("{} ·", super::branding::escape(&brand.name)),
            )
            .replace(
                "· pkgpod",
                &format!("· {}", super::branding::escape(&brand.name)),
            )
            .replace(
                "</head>",
                &format!("{}</head>", super::branding::icon(&brand)),
            )
            .replace(
                "/* LANGUAGE */",
                include_str!("../../../console/language.js"),
            ),
    ))
}
fn visitor(app: &App, headers: &HeaderMap) -> Database {
    let session = auth::credential(headers)
        .map(auth::digest)
        .unwrap_or_default();
    app.database.scoped(m::Actor::Session(session))
}
pub(super) async fn details(
    State(app): State<App>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<m::UploadInvitation>> {
    let db = visitor(&app, &headers);
    let invite = tokio::task::spawn_blocking(move || db.invitation(&auth::digest(&token)))
        .await
        .map_err(internal)??;
    let rule = invite.input;
    Ok(Json(m::UploadInvitation {
        title: rule.title,
        description: rule.description,
        expires_at: invite.expires_at,
        max_file_bytes: rule.max_file_bytes,
        max_total_bytes: rule.max_total_bytes,
        max_files: rule.max_files,
        chunk_bytes: crate::transfer::MAX_CHUNK as u64,
    }))
}
pub(super) async fn begin(
    State(app): State<App>,
    Path(token): Path<String>,
    headers: HeaderMap,
    payload: Payload<m::SubmitFile>,
) -> ApiResult<Json<m::FileReceipt>> {
    let input = body(payload)?;
    let db = visitor(&app, &headers);
    let mut receipt = tokio::task::spawn_blocking(move || {
        let id = auth::digest(&format!("file-request:{token}:{}", input.key));
        let free = app
            .store
            .capacity()
            .first()
            .map_or(0, |disk| disk.usable_bytes);
        db.reserve_submission(&auth::digest(&token), &id, &input, free)
    })
    .await
    .map_err(internal)??;
    if receipt.state == "uploading" {
        receipt.offset = resumable::start(
            &app.staging,
            &receipt.id,
            receipt.sha256.clone(),
            receipt.size,
        )
        .await?
        .offset;
    }
    Ok(Json(receipt))
}
async fn submission(db: Database, token: String, id: String) -> ApiResult<m::FileReceipt> {
    Ok(
        tokio::task::spawn_blocking(move || db.submission(&auth::digest(&token), &id))
            .await
            .map_err(internal)??,
    )
}
pub(super) async fn append(
    State(app): State<App>,
    Path((token, id)): Path<(String, String)>,
    query: Params<resumable::Offset>,
    headers: HeaderMap,
    input: Body,
) -> ApiResult<Json<m::FileReceipt>> {
    let mut receipt = submission(visitor(&app, &headers), token, id).await?;
    if receipt.state != "uploading" {
        return Err(m::Error::Reused.into());
    }
    let upload = resumable::identifier(&receipt.id, &receipt.sha256, receipt.size);
    receipt.offset = resumable::append_to(
        &app.staging,
        &app.store,
        &receipt.id,
        upload,
        query,
        headers,
        input,
    )
    .await?
    .offset;
    Ok(Json(receipt))
}
// Status is always read through the same invitation and receipt pair.
// Neither the repository nor its other submissions are part of this view.
pub(super) async fn status(
    State(app): State<App>,
    Path((token, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let receipt = submission(visitor(&app, &headers), token, id).await?;
    let state = m::SubmissionStatus {
        id: receipt.id,
        state: receipt.state,
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(state)).into_response())
}

fn finish_response(receipt: m::FileReceipt) -> Response {
    if receipt.state == "pending" {
        // Resolve against /finish on either listener, without echoing
        // the invitation path into the Location header.
        (
            StatusCode::ACCEPTED,
            [(header::LOCATION, "status"), (header::RETRY_AFTER, "30")],
            Json(receipt),
        )
            .into_response()
    } else {
        Json(receipt).into_response()
    }
}

pub(super) async fn finish(
    State(app): State<App>,
    Path((token, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let db = visitor(&app, &headers);
    let receipt = submission(db.clone(), token.clone(), id.clone()).await?;
    if receipt.state != "uploading" {
        return Ok(finish_response(receipt));
    }
    let upload = resumable::identifier(&receipt.id, &receipt.sha256, receipt.size);
    let received = resumable::finish_for(
        &app.staging,
        &app.store,
        &receipt.id,
        upload,
        async move |_| {
            tokio::task::spawn_blocking(move || db.receive_submission(&auth::digest(&token), &id))
                .await
                .map_err(internal)?
                .map_err(Into::into)
        },
    )
    .await?;
    Ok(finish_response(received))
}
