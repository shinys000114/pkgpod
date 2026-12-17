// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only pub, NuGet v3 and RubyGems routes. Advertise only resources
//! served through this mount, keeping package metadata and body URLs local.
use super::{ApiResult, Kind, Url, Value, part, upstream};

pub(super) fn classify(format: &str, pieces: &[&str]) -> Option<Kind> {
    use Kind::*;
    if !pieces.iter().all(|p| part(p)) {
        return None;
    }
    match (format, pieces) {
        ("pub", ["api", "packages", _] | ["api", "packages", _, "versions", _]) => Some(Index),
        ("pub", ["api", "archives", file]) if file.ends_with(".tar.gz") => Some(Object),
        ("nuget", ["index.json"] | ["v3-flatcontainer", _, "index.json"]) => Some(Index),
        ("nuget", ["v3-flatcontainer", id, version, file])
            if *file == format!("{id}.{version}.nupkg")
                || *file == format!("{id}.{version}.nupkg.sha512")
                || *file == format!("{id}.nuspec") =>
        {
            Some(Object)
        }
        ("nuget", ["registration", _, item] | ["registration", _, "page", _, item])
            if item.ends_with(".json") =>
        {
            Some(Index)
        }
        (
            "gems",
            [
                "versions"
                | "names"
                | "specs.4.8.gz"
                | "latest_specs.4.8.gz"
                | "prerelease_specs.4.8.gz",
            ]
            | ["info", _],
        ) => Some(Index),
        ("gems", ["quick", "Marshal.4.8", file]) if file.ends_with(".gemspec.rz") => Some(Index),
        ("gems", ["gems", file]) if file.ends_with(".gem") => Some(Object),
        _ => None,
    }
}

pub(super) fn pub_index(
    doc: &mut Value,
    link: impl Fn(&mut Value) -> ApiResult<()>,
) -> ApiResult<()> {
    let rewrite = |record: &mut Value| {
        let value = record
            .get_mut("archive_url")
            .ok_or_else(|| upstream("Missing pub archive URL"))?;
        link(value)
    };
    if let Some(versions) = doc.get_mut("versions") {
        for record in versions
            .as_array_mut()
            .ok_or_else(|| upstream("Invalid pub version list"))?
        {
            rewrite(record)?;
        }
        if !doc["latest"].is_null() {
            rewrite(&mut doc["latest"])?;
        }
        Ok(())
    } else {
        rewrite(doc)
    }
}

pub(super) fn nuget(origin: &Url, request: &Url, base: &str, doc: &mut Value) -> ApiResult<()> {
    if request.as_str().strip_prefix(origin.as_str()) == Some("index.json") {
        let resources = doc["resources"]
            .as_array_mut()
            .ok_or_else(|| upstream("Expected NuGet service resources"))?;
        let mut flat = false;
        resources.retain_mut(|item| {
            let kind = item["@type"].as_str().unwrap_or_default().split('/').next();
            let folder = match kind {
                Some("PackageBaseAddress") => "v3-flatcontainer/",
                Some("RegistrationsBaseUrl") => "registration/",
                _ => return false,
            };
            let Some(url) = item["@id"].as_str().and_then(|s| request.join(s).ok()) else {
                return false;
            };
            if url.as_str().strip_prefix(origin.as_str()) != Some(folder) {
                return false;
            }
            item["@id"] = Value::String(format!("{base}{folder}"));
            flat |= folder == "v3-flatcontainer/";
            true
        });
        if !flat {
            return Err(upstream(
                "Expected a v3-flatcontainer/ at the NuGet registry root",
            ));
        }
        return Ok(());
    }
    if request
        .as_str()
        .strip_prefix(origin.as_str())
        .is_some_and(|s| s.starts_with("v3-flatcontainer/"))
    {
        if !doc["versions"].is_array() {
            return Err(upstream("Invalid NuGet version list"));
        }
        return Ok(());
    }
    registration(origin, request, base, doc)
}

fn registration(origin: &Url, request: &Url, base: &str, value: &mut Value) -> ApiResult<()> {
    match value {
        Value::Array(items) => {
            for item in items {
                registration(origin, request, base, item)?;
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                if matches!(key.as_str(), "@id" | "registration" | "packageContent") {
                    let url = item
                        .as_str()
                        .and_then(|s| request.join(s).ok())
                        .ok_or_else(|| upstream("Invalid NuGet resource link"))?;
                    let path = url
                        .as_str()
                        .strip_prefix(origin.as_str())
                        .ok_or_else(|| upstream("NuGet link outside configured registry"))?;
                    let raw = path.split('#').next().unwrap_or_default();
                    if super::classify("nuget", raw).is_none() {
                        return Err(upstream("Unsupported NuGet resource"));
                    }
                    *item = Value::String(format!("{base}{path}"));
                } else {
                    registration(origin, request, base, item)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
