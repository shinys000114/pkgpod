// SPDX-License-Identifier: AGPL-3.0-only
//! Pin content independently of the working repository head. The digest
//! commits to canonical paths, repository identities, versions and bodies.
use crate::{
    App, Params, Payload, Service, auth, body,
    distribution::admin,
    error::{ApiResult, bad, internal},
    files, params,
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use pkgpod_model::{self as m, Error, Releases};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub(super) fn secret<const N: usize>() -> ApiResult<String> {
    let mut data = [0u8; N];
    getrandom::fill(&mut data).map_err(internal)?;
    Ok(hex::encode(data))
}

pub(super) async fn share(
    s: Service,
    State(app): State<App>,
    Path(repo): Path<String>,
    payload: Payload<m::ShareInput>,
) -> ApiResult<Json<m::NewShare>> {
    let input = body(payload)?;
    if !m::valid_path(&input.path) || input.version == 0 || !(60..=604800).contains(&input.ttl) {
        return Err(bad(
            "Choose a pinned file and a lifetime from 60 to 604800 seconds",
        ));
    }
    let token = secret::<32>()?;
    let id = secret::<16>()?;
    let digest = auth::digest(&token);
    let share = s
        .query(move |db| db.share(&repo, &input, &id, &digest))
        .await?;
    Ok(Json(m::NewShare {
        share,
        path: format!("{}/s/{token}", app.startup.distribution_origin()),
    }))
}
pub(super) async fn shares(s: Service, Path(repo): Path<String>) -> ApiResult<Json<Vec<m::Share>>> {
    s.query(move |db| db.shares(&repo)).await.map(Json)
}
pub(super) async fn revoke(
    s: Service,
    Path((repo, id)): Path<(String, String)>,
) -> ApiResult<Json<m::OkResult>> {
    s.query(move |db| db.revoke_share(&repo, &id)).await?;
    Ok(Json(m::OkResult { ok: true }))
}
pub(super) async fn shared(
    State(app): State<App>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::NotFound.into());
    }
    let enabled = app.remote.traffic.enabled();
    let (file, repo) = tokio::task::spawn_blocking(move || -> m::Result<_> {
        let digest = auth::digest(&token);
        let file = app.database.shared_file(&digest)?;
        let repo = if enabled {
            Some(app.database.share_transfer_repo(&digest)?)
        } else {
            None
        };
        Ok((file, repo))
    })
    .await
    .map_err(internal)??;
    if let Some(repo) = repo {
        crate::traffic::repository(repo);
    }
    let mut r = files::send(&app.store, &app.remote, file, &headers).await?;
    r.headers_mut().insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    Ok(r)
}

pub(super) async fn bundle(s: Service, Path(name): Path<String>) -> ApiResult<Json<m::Bundle>> {
    s.query(move |db| db.bundle(&name)).await.map(Json)
}
pub(super) async fn bundles(s: Service) -> ApiResult<Json<Vec<m::Bundle>>> {
    s.query(|db| db.bundles()).await.map(Json)
}

pub(super) async fn freeze(
    s: Service,
    payload: Payload<m::BundleInput>,
) -> ApiResult<Json<m::Bundle>> {
    admin(&s).await?;
    let mut input = body(payload)?;
    input.pins.sort_unstable_by(|a, b| a.repo.cmp(&b.repo));
    if !m::valid_repo(&input.name)
        || !(1..=32).contains(&input.pins.len())
        || input.pins.windows(2).any(|p| p[0].repo == p[1].repo)
        || input
            .pins
            .iter()
            .any(|p| !m::valid_repo(&p.repo) || p.version == 0 || p.version > i64::MAX as u64)
    {
        return Err(bad("Pin 1–32 distinct repositories at positive versions"));
    }
    let mut hash = Sha256::new();
    hash.update(b"pkgpod-bundle-v1\n");
    let mut verified = HashSet::new();
    for pin in &input.pins {
        let name = pin.repo.clone();
        let version = pin.version;
        let mut snapshot = s
            .query(move |db| {
                if db.access(&name)?.approval_required {
                    return Err(Error::Forbidden);
                }
                db.snapshot(&name, Some(version))
            })
            .await?;
        snapshot.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        hash.update(serde_json::to_vec(&(pin, &snapshot.files)).map_err(internal)?);
        hash.update(b"\n");
        for file in snapshot.files {
            if verified.insert((file.sha256.clone(), file.size)) {
                s.remote.ensure(&s.store, &file, None).await?;
            }
        }
    }
    let digest = hex::encode(hash.finalize());
    s.query(move |db| db.freeze(&input, &digest))
        .await
        .map(Json)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Generation {
    generation: Option<u64>,
}
pub(super) async fn channels(s: Service) -> ApiResult<Json<Vec<m::Channel>>> {
    s.query(|db| db.channels()).await.map(Json)
}
pub(super) async fn channel(
    s: Service,
    Path(name): Path<String>,
    query: Params<Generation>,
) -> ApiResult<Json<m::Channel>> {
    let generation = params(query)?.generation;
    s.query(move |db| db.channel(&name, generation))
        .await
        .map(Json)
}
pub(super) async fn promote(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::Promotion>,
) -> ApiResult<Json<m::Channel>> {
    let input = body(payload)?;
    if !m::valid_repo(&name) || !m::valid_repo(&input.bundle) || input.base >= i64::MAX as u64 {
        return Err(bad("Invalid channel, bundle or base generation"));
    }
    s.query(move |db| db.promote(&name, &input)).await.map(Json)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Search {
    #[serde(default)]
    mode: m::SearchMode,
    q: String,
    repo: Option<String>,
    version: Option<u64>,
    limit: Option<usize>,
}

pub(super) async fn search(s: Service, query: Params<Search>) -> ApiResult<Json<Vec<m::Hit>>> {
    let search = params(query)?;
    let (q, max_bytes) = match search.mode {
        m::SearchMode::Contains => (search.q.trim().to_lowercase(), 1024),
        _ => (search.q, 4096),
    };
    let limit = search.limit.unwrap_or(100);
    if !(1..=500).contains(&limit)
        || q.is_empty()
        || q.len() > max_bytes
        || (search.version.is_some() && search.repo.is_none())
    {
        return Err(bad(
            "Specify a query, a limit of 1–500, and a repository for a pinned search",
        ));
    }
    s.query(move |db| {
        let names = if let Some(name) = search.repo {
            vec![name]
        } else {
            db.repos()?.into_iter().map(|r| r.name).collect()
        };
        let mut hits = Vec::new();
        for repo in names {
            let state =
                db.search_snapshot(&repo, search.version, &q, search.mode, limit - hits.len())?;
            hits.extend(state.files.into_iter().map(|file| m::Hit {
                repo: repo.clone(),
                version: state.version,
                file,
            }));
            if hits.len() == limit {
                break;
            }
        }
        Ok(hits)
    })
    .await
    .map(Json)
}

pub(super) async fn preview_merge(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<m::MergeInput>,
) -> ApiResult<Json<m::MergePreview>> {
    let input = body(payload)?;
    crate::request_id(&input.request_id)?;
    s.query(move |db| db.merge_preview(&repo, &input))
        .await
        .map(Json)
}

pub(super) async fn merge(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<m::MergeInput>,
) -> ApiResult<Json<m::Version>> {
    let input = body(payload)?;
    crate::request_id(&input.request_id)?;
    s.query(move |db| db.merge(&repo, &input)).await.map(Json)
}
