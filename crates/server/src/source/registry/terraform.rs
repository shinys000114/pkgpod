// SPDX-License-Identifier: AGPL-3.0-only
//! Terraform v1 registry services. Resolve the upstream descriptor before
//! admitting any immutable archives, never proxy an arbitrary asset path.
use super::{
    ApiResult, App, BODY, Entry, Error, INDEX, Kind, RegistryMount, Remote, StatusCode, Url, Value,
    guide, internal, part, upstream,
};
use futures_util::TryStreamExt;
use reqwest::Response;
use std::io;
use tokio::io::AsyncReadExt;

pub(super) fn classify(p: &[&str]) -> Option<Kind> {
    if !p.iter().all(|v| part(v) && v.len() <= 255) {
        return None;
    }
    match p {
        ["v1", "modules", _, _, _, "versions"] | ["v1", "providers", _, _, "versions"] => {
            Some(Kind::Index)
        }
        ["v1", "modules", _, _, _, _, "download"]
        | ["v1", "providers", _, _, _, "download", _, _] => Some(Kind::Object),
        ["modules", _, _, _, file] if file.ends_with(".tar.gz") || file.ends_with(".zip") => {
            Some(Kind::Object)
        }
        ["providers", _, _, _, name]
            if matches!(*name, "SHA256SUMS" | "SHA256SUMS.sig") || name.ends_with(".zip") =>
        {
            Some(Kind::Object)
        }
        _ => None,
    }
}

fn delegated(remote: &Remote, origin: &Url, value: &str) -> ApiResult<Url> {
    origin
        .join(value)
        .ok()
        .filter(|url| remote.approved_asset(url))
        .ok_or_else(|| upstream("Terraform service or asset needs an approved HTTP(S) base URL"))
}

// An explicitly configured registry prefix can also expose v1 directly.
async fn endpoint(remote: &Remote, mount: &RegistryMount, path: &str) -> ApiResult<Url> {
    let origin = remote.approved(&mount.input.url)?;
    let relative = path.strip_prefix("v1/").ok_or(Error::NotFound)?;
    let (kind, tail) = relative.split_once('/').ok_or(Error::NotFound)?;
    let discovery = ".well-known/terraform.json";
    let Some(bytes) = remote
        .optional_metadata(origin.as_str(), discovery, 256 << 10)
        .await?
    else {
        return delegated(remote, &origin, path);
    };
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|_| upstream("Invalid Terraform service discovery"))?;
    let root = origin.join(discovery).map_err(internal)?;
    let service = doc[format!("{kind}.v1")].as_str().ok_or(Error::NotFound)?;
    let base = delegated(remote, &root, service)?;
    if !base.path().ends_with('/') {
        return Err(upstream("Expected a Terraform v1 service directory"));
    }
    delegated(remote, &base, tail)
}

async fn request(remote: &Remote, url: Url) -> ApiResult<Response> {
    let response = remote
        .client
        .get(url)
        .send()
        .await
        .map_err(|_| upstream("Terraform request failed"))?;
    match response.status() {
        StatusCode::OK | StatusCode::NO_CONTENT => Ok(response),
        StatusCode::NOT_FOUND | StatusCode::GONE => Err(Error::NotFound.into()),
        _ => Err(upstream(
            "Terraform upstream did not return a complete response",
        )),
    }
}

async fn metadata(remote: &Remote, url: Url) -> ApiResult<Vec<u8>> {
    let mut response = request(remote, url).await?;
    if response.content_length().is_some_and(|n| n > INDEX) {
        return Err(upstream("Terraform document too large"));
    }
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| upstream("Incomplete Terraform metadata"))?
    {
        if (data.len() + chunk.len()) as u64 > INDEX {
            return Err(upstream("Terraform document too large"));
        }
        crate::traffic::receive(chunk.len()).await;
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

async fn put(app: &App, path: String, data: &[u8]) -> ApiResult<Entry> {
    let blob = app.store.put(data, INDEX).await?;
    Ok(Entry {
        path,
        sha256: blob.sha256,
        size: blob.size,
    })
}

async fn archive(app: &App, url: Url, path: String) -> ApiResult<Entry> {
    if !pkgpod_model::valid_path(&path) {
        return Err(upstream("Terraform archive path exceeds cache limits"));
    }
    let response = request(&app.remote, url).await?;
    if response.content_length().is_some_and(|n| n > BODY) {
        return Err(upstream("Terraform archive too large"));
    }
    let reader = tokio_util::io::StreamReader::new(Box::pin(
        response
            .bytes_stream()
            .and_then(crate::traffic::received)
            .map_err(io::Error::other),
    ));
    let blob = app.store.put(reader, BODY).await?;
    let mut source = app.store.read(&blob.sha256, blob.size, None).await?;
    let mut magic = [0u8; 4];
    source
        .reader
        .read_exact(&mut magic)
        .await
        .map_err(|_| upstream("Incomplete Terraform archive"))?;
    if (path.ends_with(".zip") && &magic != b"PK\x03\x04")
        || (path.ends_with(".tar.gz") && !magic.starts_with(&[0x1f, 0x8b, 8]))
    {
        return Err(upstream("Expected a Terraform ZIP or gzip archive"));
    }
    Ok(Entry {
        path,
        sha256: blob.sha256,
        size: blob.size,
    })
}

// Persist the archive under its stable local URL. Repeated requests for
// the protocol's 204 route can then work even with the origin offline.
pub(super) async fn module(app: &App, mount: &RegistryMount, path: &str) -> ApiResult<Entry> {
    let id = mount.id;
    let stem = path
        .strip_prefix("v1/")
        .and_then(|s| s.strip_suffix("/download"))
        .ok_or(Error::NotFound)?;
    let db = app.database.clone();
    let key = stem.to_owned();
    let hit = tokio::task::spawn_blocking(move || -> pkgpod_model::Result<_> {
        for ext in ["tar.gz", "zip"] {
            if let Some(hit) = db.cached_package(id, &format!("{key}.{ext}"))? {
                return Ok(Some(hit.file));
            }
        }
        Ok(None)
    })
    .await
    .map_err(internal)??;
    if let Some(file) = hit {
        return Ok(file);
    }
    let remote = &app.remote;
    let route = endpoint(remote, mount, path).await?;
    let _permit = remote.requests.acquire().await.map_err(internal)?;
    let response = request(remote, route.clone()).await?;
    let location = response
        .headers()
        .get("x-terraform-get")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| upstream("Expected X-Terraform-Get with a direct archive URL"))?;
    let target = delegated(remote, &route, location)?;
    let extension = if target.path().ends_with(".zip") {
        "zip"
    } else if target.path().ends_with(".tar.gz") || target.path().ends_with(".tgz") {
        "tar.gz"
    } else {
        return Err(upstream(
            "Terraform modules require a direct .tar.gz or .zip archive",
        ));
    };
    let file = archive(app, target, format!("{stem}.{extension}")).await?;
    let db = app.database.clone();
    Ok(
        tokio::task::spawn_blocking(move || db.cache_package(id, &file, false).map(|_| file))
            .await
            .map_err(internal)??,
    )
}

pub(super) async fn fetch(
    app: &App,
    mount: &RegistryMount,
    path: &str,
    kind: Kind,
) -> ApiResult<Entry> {
    // Local archive and verification URLs are cache hits only.
    if !path.starts_with("v1/") {
        return Err(Error::NotFound.into());
    }
    let remote = &app.remote;
    let route = endpoint(remote, mount, path).await?;
    let _permit = remote.requests.acquire().await.map_err(internal)?;
    let raw = metadata(remote, route.clone()).await?;
    let mut doc: Value =
        serde_json::from_slice(&raw).map_err(|_| upstream("Expected Terraform registry JSON"))?;
    if kind == Kind::Index {
        let versions = if path.starts_with("v1/modules/") {
            &doc["modules"][0]["versions"]
        } else {
            &doc["versions"]
        };
        if !versions
            .as_array()
            .is_some_and(|rows| rows.iter().all(|v| v["version"].as_str().is_some_and(part)))
        {
            return Err(upstream("Invalid Terraform version list"));
        }
        return put(app, path.into(), &raw).await;
    }

    let p: Vec<_> = path.split('/').collect();
    let [
        "v1",
        "providers",
        namespace,
        provider,
        version,
        "download",
        os,
        arch,
    ] = p.as_slice()
    else {
        return Err(Error::NotFound.into());
    };
    let filename = format!("terraform-provider-{provider}_{version}_{os}_{arch}.zip");
    if doc["filename"] != filename || doc["os"] != *os || doc["arch"] != *arch {
        return Err(upstream("Provider platform or filename mismatch"));
    }
    let digest = doc["shasum"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| upstream("Expected a provider SHA-256 digest"))?
        .to_ascii_lowercase();
    let asset = |key: &str| {
        delegated(
            remote,
            &route,
            doc[key]
                .as_str()
                .ok_or_else(|| upstream("Missing provider asset URL"))?,
        )
    };
    let package = asset("download_url")?;
    let checksums = metadata(remote, asset("shasums_url")?).await?;
    let signature = metadata(remote, asset("shasums_signature_url")?).await?;
    let keys = doc["signing_keys"]["gpg_public_keys"]
        .as_array()
        .filter(|keys| (1..=8).contains(&keys.len()))
        .ok_or_else(|| upstream("Expected provider signing keys"))?
        .clone();
    let (checksums, signature) = tokio::task::spawn_blocking(move || {
        let verified = keys.iter().any(|key| {
            let Some(armor) = key["ascii_armor"].as_str() else {
                return false;
            };
            let Some(id) = key["key_id"].as_str() else {
                return false;
            };
            id.len() >= 16
                && pkgpod_sign::verify_detached(armor, &checksums, &signature).is_ok_and(
                    |fingerprint| {
                        fingerprint
                            .to_ascii_uppercase()
                            .ends_with(&id.to_ascii_uppercase())
                    },
                )
        });
        verified.then_some((checksums, signature))
    })
    .await
    .map_err(internal)?
    .ok_or_else(|| upstream("Provider checksum signature did not verify"))?;
    let sums =
        std::str::from_utf8(&checksums).map_err(|_| upstream("Invalid provider checksums"))?;
    let mut matching = sums.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let hash = fields.next()?;
        let name = fields.next()?.trim_start_matches('*');
        (name == filename && fields.next().is_none()).then_some(hash)
    });
    if matching.next() != Some(digest.as_str()) || matching.next().is_some() {
        return Err(upstream("Provider digest does not match signed checksums"));
    }
    let dir = format!("providers/{namespace}/{provider}/{version}");
    let archive = archive(app, package, format!("{dir}/{filename}")).await?;
    if archive.sha256 != digest {
        return Err(upstream("Provider archive failed SHA-256 verification"));
    }
    let sums = put(app, format!("{dir}/SHA256SUMS"), &checksums).await?;
    let sig = put(app, format!("{dir}/SHA256SUMS.sig"), &signature).await?;
    let c = &mount.input.config;
    let base = format!("{}://{}/{}", app.scheme, c.host, guide::prefix(c));
    doc["download_url"] = format!("{base}{}", archive.path).into();
    doc["shasums_url"] = format!("{base}{}", sums.path).into();
    doc["shasums_signature_url"] = format!("{base}{}", sig.path).into();
    let file = put(
        app,
        path.into(),
        &serde_json::to_vec(&doc).map_err(internal)?,
    )
    .await?;
    let db = app.database.clone();
    let id = mount.id;
    Ok(tokio::task::spawn_blocking(move || {
        db.cache_packages(id, &[archive, sums, sig, file.clone()], false)
            .map(|_| file)
    })
    .await
    .map_err(internal)??)
}
