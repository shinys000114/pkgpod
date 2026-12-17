// SPDX-License-Identifier: AGPL-3.0-only
//! Swift Package Registry v1. Cache the release and selected manifest under
//! distinct snapshot paths, regardless of the client's URL spelling.
use super::{ApiResult, App, Entry, Error, Kind, Url, Value, internal, upstream};
use pkgpod_registry::swift::{valid_package, valid_version, variant};
use tokio::io::AsyncReadExt;

pub(super) fn canonical(path: &str, query: Option<&str>) -> ApiResult<String> {
    let mut parts = path.splitn(3, '/');
    let scope = parts.next().ok_or(Error::NotFound)?;
    let name = parts.next().ok_or(Error::NotFound)?;
    if !valid_package(scope, name) {
        return Err(Error::NotFound.into());
    }
    let package = format!("{scope}/{name}").to_ascii_lowercase();
    let Some(suffix) = parts.next() else {
        return Ok(package);
    };
    if let Some(version) = query
        && let Some(release) = suffix.strip_suffix("/Package.swift")
    {
        return Ok(format!("{package}/{release}/Package@swift-{version}.swift"));
    }
    // The extensionless metadata endpoint and its JSON alias share a pin.
    let suffix = suffix
        .strip_suffix(".json")
        .filter(|v| valid_version(v))
        .unwrap_or(suffix);
    Ok(format!("{package}/{suffix}"))
}

pub(super) fn classify(parts: &[&str]) -> Option<Kind> {
    match parts {
        [_, _] => Some(Kind::Index),
        [_, _, archive] if archive.strip_suffix(".zip").is_some_and(valid_version) => {
            Some(Kind::Object)
        }
        [_, _, version] if valid_version(version) => Some(Kind::SwiftRelease),
        [_, _, version, file]
            if valid_version(version) && (*file == "Package.swift" || variant(file)) =>
        {
            Some(Kind::Object)
        }
        _ => None,
    }
}

pub(super) fn request_url(url: &mut Url, path: &str) -> ApiResult<()> {
    if let Some((_, suffix)) = path.rsplit_once("/Package@swift-")
        && let Some(version) = suffix.strip_suffix(".swift")
    {
        url.path_segments_mut()
            .map_err(|_| upstream("Invalid Swift registry base"))?
            .pop()
            .push("Package.swift");
        url.query_pairs_mut().append_pair("swift-version", version);
    }
    Ok(())
}

pub(super) fn accept(path: &str) -> &'static str {
    if path.ends_with(".zip") {
        "application/vnd.swift.registry.v1+zip"
    } else if path.ends_with(".swift") {
        "application/vnd.swift.registry.v1+swift"
    } else {
        "application/vnd.swift.registry.v1+json"
    }
}

fn archive(doc: &Value) -> ApiResult<&Value> {
    let mut resources = doc["resources"]
        .as_array()
        .ok_or_else(|| upstream("Missing Swift release resources"))?
        .iter()
        .filter(|r| r["name"] == "source-archive");
    let resource = resources
        .next()
        .ok_or_else(|| upstream("Missing Swift source archive"))?;
    if resources.next().is_some()
        || resource["type"] != "application/zip"
        || !resource["checksum"]
            .as_str()
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(upstream("Invalid Swift archive type or checksum"));
    }
    Ok(resource)
}

pub(super) fn rewrite(origin: &Url, request: &Url, base: &str, doc: &mut Value) -> ApiResult<()> {
    let path = request
        .as_str()
        .strip_prefix(origin.as_str())
        .ok_or_else(|| upstream("Invalid Swift package URL"))?;
    let rewrite_url = |link: &mut Value, expected: &str| -> ApiResult<()> {
        let target = link
            .as_str()
            .and_then(|s| request.join(s).ok())
            .ok_or_else(|| upstream("Invalid Swift release URL"))?;
        let relative = target
            .as_str()
            .strip_prefix(origin.as_str())
            .ok_or_else(|| upstream("Swift release URL outside the configured registry"))?;
        let relative = percent_encoding::percent_decode_str(relative)
            .decode_utf8()
            .map_err(|_| upstream("Invalid Swift URL"))?;
        if canonical(&relative, None).ok().as_deref() != Some(expected) {
            return Err(upstream(
                "Swift URL does not match the requested package and version",
            ));
        }
        *link = Value::String(format!("{base}{expected}"));
        Ok(())
    };
    if path.split('/').count() == 2 {
        let releases = doc
            .get_mut("releases")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| upstream("Expected Swift registry releases"))?;
        for (version, release) in releases {
            if !valid_version(version) {
                return Err(upstream("Invalid Swift release version"));
            }
            if let Some(link) = release.get_mut("url") {
                rewrite_url(link, &format!("{path}/{version}"))?;
            } else if !release["problem"].is_object() {
                return Err(upstream("Missing Swift release URL"));
            }
        }
        return Ok(());
    }
    let (package, version) = path
        .rsplit_once('/')
        .ok_or_else(|| upstream("Invalid Swift release"))?;
    if doc["version"] != version
        || !doc["id"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(&package.replace('/', ".")))
    {
        return Err(upstream("Mismatched Swift release identity"));
    }
    archive(doc)?;
    if let Some(resources) = doc["resources"].as_array_mut() {
        for resource in resources {
            if resource["name"] == "source-archive"
                && let Some(link) = resource.get_mut("url")
            {
                rewrite_url(link, &format!("{path}.zip"))?;
            }
        }
    }
    Ok(())
}

pub(super) async fn check(app: &App, release: Entry, file: &Entry) -> ApiResult<()> {
    let mut data = Vec::with_capacity(release.size as usize);
    app.store
        .read(&release.sha256, release.size, None)
        .await?
        .reader
        .read_to_end(&mut data)
        .await
        .map_err(internal)?;
    let expected = tokio::task::spawn_blocking(move || {
        let doc: Value = serde_json::from_slice(&data).map_err(internal)?;
        let resource = archive(&doc)?;
        Ok::<_, crate::error::ApiError>((
            resource["checksum"].as_str().unwrap().to_owned(),
            resource["size"].as_u64(),
        ))
    })
    .await
    .map_err(internal)??;
    if !expected.0.eq_ignore_ascii_case(&file.sha256)
        || expected.1.is_some_and(|size| size != file.size)
    {
        return Err(upstream(
            "Swift archive does not match its release checksum or size",
        ));
    }
    Ok(())
}
