// SPDX-License-Identifier: AGPL-3.0-only
//! Publish a complete, signed file mapping for an explicitly selected version.
mod build;
pub(super) mod galaxy;
pub(crate) mod groups;
pub(crate) mod guide;
pub(crate) mod proof;
mod registry;
mod search;
pub(crate) use search::npm_results;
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
    response::{IntoResponse, Response},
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
    let Path(name) = path;
    let release = s.query(move |db| db.recommended(&name)).await?;
    install_guide(s, release).await
}

async fn install_guide(s: Service, release: Distribution) -> ApiResult<Json<m::InstallGuide>> {
    let mut result = guide::generate(release, s.scheme);
    if let Some(r) = result
        .distribution
        .config
        .key_routes
        .as_ref()
        .filter(|r| !r.extra_key.is_empty())
    {
        let id = r.extra_key.clone();
        result.extra_fingerprint = tokio::task::spawn_blocking(move || s.signing.public(&id))
            .await
            .map_err(internal)?
            .map_err(bad)?
            .fingerprint;
    }
    Ok(Json(result))
}

// Keep an existing suite's local choice, including the historical automatic
// default. A newly published suite may copy the fork's original signed policy.
async fn resolve_policy(
    s: &Service,
    repo: &str,
    config: &mut DistributionInput,
    active: Option<&Distribution>,
) -> ApiResult<()> {
    if config.format != "deb" {
        return Ok(());
    }
    if config.apt_policy.is_none()
        && let Some(previous) = active
        && previous.config.format == "deb"
        && previous.config.suite == config.suite
    {
        config.apt_policy.clone_from(&previous.config.apt_policy);
        return Ok(());
    }
    if !matches!(config.apt_policy.as_deref(), None | Some("inherit")) {
        return Ok(());
    }
    let name = repo.to_owned();
    let origin = s.query(move |db| db.apt_origin(&name)).await?;
    if let Some(origin) = origin {
        let text = proof::text(s, origin, 16 << 20).await?;
        let policy = pkgpod_deb::upstream::policy(&text).map_err(bad)?;
        if config.apt_policy.is_some() || policy != "automatic" {
            config.apt_policy = Some(policy.into());
        }
    } else if config.apt_policy.is_some() {
        return Err(bad("This fork has no pinned APT release to inherit"));
    }
    Ok(())
}

/// Address and guide preview only. Recheck collisions atomically at activation.
pub(super) async fn preview(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<DistributionInput>,
) -> ApiResult<Json<m::InstallGuide>> {
    use sha2::{Digest, Sha256};
    admin(&s).await?;
    let mut config = body(payload)?;
    guide::validate(&config)?;
    if config.format == "deb" {
        let name = repo.clone();
        let active = s.query(move |db| db.distribution(&name)).await?;
        resolve_policy(&s, &repo, &mut config, active.as_ref()).await?;
    }
    let keys = s.signing.clone();
    let cfg = config.clone();
    let (fingerprint, digest, signer) =
        tokio::task::spawn_blocking(move || -> Result<_, String> {
            if cfg.key.is_empty() {
                return Ok((String::new(), String::new(), String::new()));
            }
            let (ring, signer) = build::certificate(&cfg, &keys)?;
            Ok((
                keys.public(&cfg.key)?.fingerprint,
                hex::encode(Sha256::digest(ring)),
                hex::encode(Sha256::digest(signer)),
            ))
        })
        .await
        .map_err(internal)?
        .map_err(bad)?;
    let name = repo.clone();
    let cfg = config.clone();
    let fp = fingerprint.clone();
    s.query(move |db| db.check_key_paths(&name, &cfg, &digest, (&fp, &signer)))
        .await?;
    install_guide(
        s,
        Distribution {
            repo,
            config,
            fingerprint,
            created_at: 0,
            generation: String::new(),
        },
    )
    .await
}
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AptRefresh {
    version: u64,
}

pub(super) async fn refresh_apt(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<AptRefresh>,
) -> ApiResult<Json<AptRefresh>> {
    let input = body(payload)?;
    let version = input.version;
    let name = repo.clone();
    let _permit = s.compiling.acquire().await.map_err(internal)?;
    let (active, files) = s
        .query(move |db| db.apt_refresh_input(&name, version))
        .await?;
    if active.config.version != version {
        let mut config = active.config;
        config.version = version;
        let (release, entries) = prepare(&s, repo, config, files).await?;
        s.query(move |db| db.publish_distribution(&release, &entries, Some(&active.generation)))
            .await?;
    }
    Ok(Json(input))
}
pub(super) async fn deploy(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<DistributionInput>,
) -> ApiResult<Json<Distribution>> {
    let mut config = body(payload)?;
    admin(&s).await?;
    if config.format == "oci" {
        return Err(bad("Publish hosted OCI images through /v2/"));
    }
    guide::validate(&config)?;
    let name = repo.clone();
    let active = s.query(move |db| db.distribution(&name)).await?;
    resolve_policy(&s, &repo, &mut config, active.as_ref()).await?;
    if let Some(old) = &active
        && old.config == config
    {
        return Ok(Json(old.clone()));
    }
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
    if config.format == "deb"
        && config.additional_suites.is_empty()
        && let Some(old) = active
            .as_ref()
            .filter(|d| !d.config.additional_suites.is_empty())
        && snapshot.files.iter().any(|file| {
            build::pool_suite(&file.path).is_some_and(|suite| {
                suite != config.suite && old.config.apt_suites().any(|s| s == suite)
            })
        })
    {
        return Err(bad(
            "Remove packages from retired APT suites before publishing a single suite",
        ));
    }
    let previous = active.map(|d| d.generation);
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
    let mount = path.strip_suffix('/').unwrap_or(&path);
    if (mount == "downloads" || mount.starts_with("downloads/"))
        && let Some(page) = crate::centers::public(&app, &host, mount).await?
    {
        return Ok(page.into_response());
    }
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
    let swift_query = swift.clone();
    let authority = host.clone();
    let requested_path = path.clone();
    let db = app.database.clone();
    let published = tokio::task::spawn_blocking(move || {
        if let Some(swift) = swift
            && let Some(prefix) = path.strip_suffix("/Package.swift")
        {
            match db.public_resource(&host, &format!("{prefix}/Package@swift-{swift}.swift")) {
                Ok((entry, format)) if format == "swift" => return Ok((entry, format)),
                Err(Error::NotFound) => (),
                Err(e) => return Err(e),
                _ => (),
            }
        }
        if path.ends_with('/') {
            if json {
                match db.public_resource(&host, &format!("{path}index.json")) {
                    Ok((entry, format)) if format == "pypi" => return Ok((entry, format)),
                    Ok(_) | Err(Error::NotFound) => (),
                    Err(err) => return Err(err),
                }
            }
            return db.public_resource(&host, &format!("{path}index.html"));
        }
        db.public_resource(&host, &path)
    })
    .await
    .map_err(internal)?;
    let (file, format) = match published {
        Ok(record) => {
            if app.remote.traffic.enabled() {
                let db = app.database.clone();
                let host = authority.clone();
                let file = record.0.clone();
                if let Some(repo) = tokio::task::spawn_blocking(move || {
                    db.public_transfer_repo(&host, &file.path, &file.sha256)
                })
                .await
                .map_err(internal)??
                {
                    crate::traffic::repository(repo);
                }
            }
            record
        }
        Err(Error::NotFound) => {
            if !json
                && let Some(page) =
                    crate::centers::directory(&app, &headers, &uri, &authority, &requested_path)
                        .await?
            {
                return Ok(page.into_response());
            }
            if requested_path.ends_with(pkgpod_registry::search::NPM)
                || requested_path.ends_with(pkgpod_registry::search::CARGO)
            {
                return super::source::registry::search(&app, authority, requested_path, &uri)
                    .await;
            }
            match super::source::registry::lookup(
                &app,
                authority.clone(),
                requested_path,
                json,
                swift_query.as_deref(),
                &uri,
            )
            .await
            {
                Err(err)
                    if err.0 == axum::http::StatusCode::NOT_FOUND
                        && !json
                        && crate::centers::wants_html(&headers) =>
                {
                    return Ok(crate::centers::unavailable(&headers));
                }
                result => result?,
            }
        }
        Err(err) => return Err(err.into()),
    };
    if format == "galaxy" && galaxy::listing(&file.path) {
        return galaxy::respond(&app.store, file, &uri).await;
    }
    if format == "nuget"
        && file.path.rsplit('/').next() == Some(pkgpod_registry::nuget::search::ROUTE)
    {
        return search::nuget_query(&app.store, file, &uri).await;
    }
    if let Some(kind) = search::Kind::detect(&format, &file.path) {
        return search::respond(&app.store, kind, file, &uri).await;
    }
    if format == "terraform"
        && let Some(name) = uri.path().trim_start_matches('/').strip_suffix("/download")
        && let Some((before, tail)) = format!("/{name}").rsplit_once("/v1/modules/")
    {
        let suffix = if file.path.ends_with(".zip") {
            "zip"
        } else {
            "tar.gz"
        };
        let target = format!(
            "{}://{authority}{before}/modules/{tail}.{suffix}",
            app.scheme
        );
        let mut response = axum::http::StatusCode::NO_CONTENT.into_response();
        response
            .headers_mut()
            .insert("x-terraform-get", target.parse().map_err(internal)?);
        return Ok(response);
    }
    // Static listing routes stream through the normal file handler. Confirm
    // the stored digest before sending a successful response, including when
    // a wrong but equal-length object looks like a valid empty listing.
    if registry::listing(&format, &file.path) {
        app.store.verify(&file.sha256, file.size).await?;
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
