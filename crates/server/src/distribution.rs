// SPDX-License-Identifier: AGPL-3.0-only
//! Publish a complete, signed file mapping for an explicitly selected version.
mod build;
pub(crate) mod groups;
pub(crate) mod guide;
mod registry;
mod select;
use super::{
    App, Payload, Service, body,
    error::{ApiResult, bad, internal},
    files,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, header},
    response::Response,
};
use pkgpod_model::{self as m, Distribution, DistributionInput, Distributions, Error, KeyInfo};
use std::time::{SystemTime, UNIX_EPOCH};

fn info(key: pkgpod_sign::PublicKey) -> KeyInfo {
    KeyInfo {
        id: key.id,
        uid: key.uid,
        fingerprint: key.fingerprint,
    }
}
pub(crate) async fn admin(s: &Service) -> ApiResult<()> {
    if !s.query(|db| db.me()).await?.admin {
        return Err(Error::Forbidden.into());
    }
    Ok(())
}
pub(super) async fn keys(s: Service) -> ApiResult<Json<Vec<KeyInfo>>> {
    admin(&s).await?;
    let keys = tokio::task::spawn_blocking(move || s.signing.list())
        .await
        .map_err(internal)?
        .map_err(internal)?;
    Ok(Json(keys.into_iter().map(info).collect()))
}
pub(super) async fn generate(
    s: Service,
    payload: Payload<m::KeyInput>,
) -> ApiResult<Json<KeyInfo>> {
    admin(&s).await?;
    let input = body(payload)?;
    let permit = s.compiling.acquire_owned().await.map_err(internal)?;
    let key = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        s.signing.generate(&input.id, &input.uid)
    })
    .await
    .map_err(internal)?
    .map_err(|msg| {
        if msg == "signing key ID already exists" {
            Error::Exists.into()
        } else {
            bad(msg)
        }
    })?;
    Ok(Json(info(key)))
}
pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<Distribution>>> {
    s.query(|db| db.distributions()).await.map(Json)
}
pub(super) async fn current(s: Service, Path(name): Path<String>) -> ApiResult<Json<Distribution>> {
    Ok(Json(
        s.query(move |db| db.distribution(&name))
            .await?
            .ok_or(Error::NotFound)?,
    ))
}
pub(super) async fn install(s: Service, path: Path<String>) -> ApiResult<Json<m::InstallGuide>> {
    let scheme = s.scheme;
    let Json(release) = current(s, path).await?;
    Ok(Json(guide::generate(release, scheme)))
}
pub(super) async fn deploy(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<DistributionInput>,
) -> ApiResult<Json<Distribution>> {
    let config = body(payload)?;
    admin(&s).await?;
    guide::validate(&config)?;
    let name = repo.clone();
    let active = s.query(move |db| db.distribution(&name)).await?;
    if let Some(old) = &active
        && old.config == config
    {
        return Ok(Json(old.clone()));
    }
    let previous = active.map(|d| d.generation);
    let _permit = s.compiling.acquire().await.map_err(internal)?;
    let name = repo.clone();
    let snapshot = s
        .query(move |db| {
            if db.access(&name)?.approval_required {
                return Err(Error::Forbidden);
            }
            db.snapshot(&name, Some(config.version))
        })
        .await?;
    let (release, entries) = prepare(&s, repo, config, snapshot.files).await?;
    s.query(move |db| db.publish_distribution(&release, &entries, previous.as_deref()))
        .await
        .map(Json)
}

async fn prepare(
    s: &Service,
    repo: String,
    config: DistributionInput,
    files: Vec<m::Entry>,
) -> ApiResult<(Distribution, Vec<m::Entry>)> {
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(internal)?
        .as_secs() as i64;
    let (entries, fingerprint) = build::compile(s, &config, files, created_at).await?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(internal)?;
    let release = Distribution {
        repo,
        config,
        fingerprint,
        created_at,
        generation: hex::encode(random),
    };
    Ok((release, entries))
}

pub(super) async fn public(
    State(app): State<App>,
    Path(path): Path<String>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| bad("Expected a host"))?
        .to_ascii_lowercase();
    let json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/vnd.pypi.simple.v1+json"));
    let swift = uri
        .query()
        .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("swift-version=")))
        .filter(|v| {
            v.len() < 32
                && v.split('.')
                    .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(str::to_owned);
    let authority = host.clone();
    let (file, format) = tokio::task::spawn_blocking(move || {
        if let Some(swift) = swift
            && let Some(prefix) = path.strip_suffix("/Package.swift")
        {
            match app
                .database
                .public_resource(&host, &format!("{prefix}/Package@swift-{swift}.swift"))
            {
                Ok((entry, format)) if format == "swift" => return Ok((entry, format)),
                Err(Error::NotFound) => (),
                Err(e) => return Err(e),
                _ => (),
            }
        }
        if path.ends_with('/') {
            if json
                && let Ok((entry, format)) = app
                    .database
                    .public_resource(&host, &format!("{path}index.json"))
                && format == "pypi"
            {
                return Ok((entry, format));
            }
            return app
                .database
                .public_resource(&host, &format!("{path}index.html"));
        }
        app.database.public_resource(&host, &path)
    })
    .await
    .map_err(internal)??;
    if format == "terraform"
        && let Some(name) = file.path.strip_suffix("/download")
        && let Some((before, tail)) = format!("/{name}").rsplit_once("/v1/modules/")
    {
        use axum::response::IntoResponse;
        let target = format!("{}://{authority}{before}/modules/{tail}.tar.gz", app.scheme);
        let mut response = axum::http::StatusCode::NO_CONTENT.into_response();
        response
            .headers_mut()
            .insert("x-terraform-get", target.parse().map_err(internal)?);
        return Ok(response);
    }
    let kind = registry::content_type(&format, &file.path);
    let zip = format == "swift" && file.path.ends_with(".zip");
    let sha = file.sha256.clone();
    let mut response = files::send(&app.store, &app.remote, file, &headers).await?;
    if let Some(kind) = kind {
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static(kind),
        );
    }
    if format == "conan" {
        response.headers_mut().insert(
            "x-conan-server-capabilities",
            axum::http::HeaderValue::from_static("revisions"),
        );
    }
    if format == "swift" {
        use base64::Engine;
        response
            .headers_mut()
            .insert("content-version", axum::http::HeaderValue::from_static("1"));
        if zip {
            let digest = base64::engine::general_purpose::STANDARD
                .encode(hex::decode(sha).map_err(internal)?);
            response.headers_mut().insert(
                "digest",
                format!("sha-256={digest}").parse().map_err(internal)?,
            );
        }
    }
    if format == "pypi" {
        response
            .headers_mut()
            .insert(header::VARY, axum::http::HeaderValue::from_static("Accept"));
    }
    Ok(response)
}
