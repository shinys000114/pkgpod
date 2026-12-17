// SPDX-License-Identifier: AGPL-3.0-only
//! Publish selected R source records. Mirrors rebuild from DESCRIPTION.
//! Proxies pin the selected DCF index and check bodies on demand.
use super::{ApiResult, Archive, MANIFEST, Service, SourceInput, parse, save, upstream};
use crate::{App, internal};
use pkgpod_model::{Distributions, Entry, Error};
use pkgpod_registry::{Artifact, cran};
use pkgpod_sqlite::registry_cache::RegistryMount;
use tokio::io::AsyncReadExt;

const PACKAGE: u64 = 128 << 20;
const LISTING: u64 = 32 << 20;

pub(super) async fn read(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let (bytes, compressed) = if let Some(bytes) = s
        .remote
        .optional_metadata(&input.url, "src/contrib/PACKAGES.gz", MANIFEST)
        .await?
    {
        (bytes, true)
    } else {
        (
            s.remote
                .metadata(&input.url, "src/contrib/PACKAGES", 32 << 20)
                .await?,
            false,
        )
    };
    let selectors = input.config.components.clone();
    let packages = parse(move || cran::source::select(&bytes, compressed, &selectors)).await?;
    if input.mode == "proxy" {
        let index = parse(move || cran::source::proxy_index(packages)).await?;
        let mut archive = Archive::default();
        for (path, bytes) in index.assets {
            if bytes.len() as u64 > LISTING {
                return Err(upstream("CRAN proxy listing exceeds 32 MiB"));
            }
            archive.entries.push(save(s, path, &bytes).await?);
        }
        return Ok(archive);
    }
    let mut budget = PACKAGE;
    let mut artifacts = Vec::new();
    let mut archive = Archive::default();
    for package in packages {
        let data = s.remote.metadata(&input.url, &package.path, budget).await?;
        budget -= data.len() as u64;
        let path = package.path.clone();
        let data = parse(move || {
            cran::source::check(&package, &data)?;
            Ok(data)
        })
        .await?;
        let entry = save(s, path, &data).await?;
        archive.files.push(entry.clone());
        artifacts.push(Artifact { entry, data });
    }
    let index = parse(move || cran::build("", &artifacts)).await?;
    if !index.aliases.is_empty() {
        return Err(upstream(
            "R package name or version disagrees with PACKAGES",
        ));
    }
    for (path, bytes) in index.assets {
        archive.entries.push(save(s, path, &bytes).await?);
    }
    Ok(archive)
}

async fn local(app: &App, file: &Entry, limit: u64) -> ApiResult<Vec<u8>> {
    if file.size > limit {
        return Err(upstream("CRAN object exceeds size limit"));
    }
    let mut raw = Vec::with_capacity(file.size as usize);
    let mut stored = app.store.read(&file.sha256, file.size, None).await?;
    stored
        .reader
        .read_to_end(&mut raw)
        .await
        .map_err(internal)?;
    Ok(raw)
}

/// The public PACKAGES file, not a fresh upstream request or the cache,
/// determines which names and checksums the active generation permits.
/// The registry key lock covers both verification and the first fill.
pub(in crate::source) async fn lookup(
    app: &App,
    mount: &RegistryMount,
    path: &str,
) -> ApiResult<Entry> {
    if !path.starts_with("src/contrib/") || !path.ends_with(".tar.gz") {
        return Err(Error::NotFound.into());
    }
    let config = &mount.input.config;
    let host = config.host.clone();
    let index = format!("{}src/contrib/PACKAGES", super::guide::prefix(config));
    let db = app.database.clone();
    let (listing, format) = tokio::task::spawn_blocking(move || db.public_resource(&host, &index))
        .await
        .map_err(internal)??;
    if format != "cran" {
        return Err(Error::NotFound.into());
    }
    let raw = local(app, &listing, LISTING).await?;
    let selectors = config.components.clone();
    let records = parse(move || cran::source::select(&raw, false, &selectors)).await?;
    let package = records
        .into_iter()
        .find(|p| p.path == path)
        .ok_or(Error::NotFound)?;
    let db = app.database.clone();
    let id = mount.id;
    let key = path.to_owned();
    let cached = tokio::task::spawn_blocking(move || db.cached_package(id, &key))
        .await
        .map_err(internal)??;
    if let Some(hit) = cached {
        // A later index may have reused the filename with a different digest.
        let bytes = local(app, &hit.file, PACKAGE).await?;
        parse(move || cran::source::check(&package, &bytes)).await?;
        return Ok(hit.file);
    }
    let bytes = app.remote.metadata(&mount.input.url, path, PACKAGE).await?;
    let bytes = parse(move || {
        cran::source::verify(&package, &bytes)?;
        Ok(bytes)
    })
    .await?;
    let blob = app.store.put(bytes.as_slice(), PACKAGE).await?;
    let file = Entry {
        path: path.into(),
        sha256: blob.sha256,
        size: blob.size,
    };
    let db = app.database.clone();
    Ok(
        tokio::task::spawn_blocking(move || db.cache_package(id, &file, false).map(|_| file))
            .await
            .map_err(internal)??,
    )
}
