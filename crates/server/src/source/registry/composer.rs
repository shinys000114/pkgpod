// SPDX-License-Identifier: AGPL-3.0-only
//! Composer v2 repositories serving full p2 records and release ZIPs.
use super::{ApiResult, Kind, Url, Value, json, part, upstream};

pub(super) fn classify(pieces: &[&str]) -> Option<Kind> {
    match pieces {
        ["packages.json"] => Some(Kind::Index),
        ["p2", vendor, file] if part(vendor) => {
            let stem = file.strip_suffix(".json")?;
            part(stem.strip_suffix("~dev").unwrap_or(stem)).then_some(Kind::Index)
        }
        ["files", vendor, name, file]
            if part(vendor) && part(name) && part(file.strip_suffix(".zip")?) =>
        {
            Some(Kind::Object)
        }
        _ => None,
    }
}

pub(super) fn rewrite(
    origin: &Url,
    request: &Url,
    base: &str,
    doc: &mut Value,
    archive: impl Fn(&mut Value) -> ApiResult<()>,
) -> ApiResult<()> {
    let path = request
        .as_str()
        .strip_prefix(origin.as_str())
        .unwrap_or_default();
    if path == "packages.json" {
        let template = doc["metadata-url"]
            .as_str()
            .and_then(|s| request.join(s).ok())
            .ok_or_else(|| upstream("Expected a Composer v2 metadata URL"))?;
        if template.as_str().strip_prefix(origin.as_str()) != Some("p2/%package%.json") {
            return Err(upstream("Expected a local p2/%package%.json template"));
        }
        let mut root = json!({"packages": [], "metadata-url": format!("{base}p2/%package%.json")});
        for key in ["available-packages", "available-package-patterns"] {
            if doc[key].is_array() {
                root[key] = doc[key].take();
            }
        }
        *doc = root;
        return Ok(());
    }
    let stem = path
        .strip_prefix("p2/")
        .and_then(|s| s.strip_suffix(".json"))
        .ok_or_else(|| upstream("Expected a p2 package page"))?;
    let name = stem.strip_suffix("~dev").unwrap_or(stem);
    if !doc["minified"].is_null() {
        return Err(upstream("Expected full Composer release records"));
    }
    let releases = doc["packages"]
        .get_mut(name)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| upstream("Missing Composer package records"))?;
    for item in releases.iter_mut() {
        if item["name"] != name || item["dist"]["type"] != "zip" {
            return Err(upstream("Expected a named Composer ZIP release"));
        }
        archive(&mut item["dist"]["url"])?;
        if let Some(fields) = item.as_object_mut() {
            fields.remove("source");
            fields.remove("repositories");
        }
    }
    *doc = json!({"packages": {(name): std::mem::take(releases)}});
    Ok(())
}
