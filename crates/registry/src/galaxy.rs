// SPDX-License-Identifier: AGPL-3.0-only
//! Static Galaxy v3 discovery and collection pages. URL and metadata
//! conventions follow pkgpod fa6741e, crates/formats/galaxy/src/protocol.rs.
use crate::{Artifact, Index, npm::tar_metadata};
use semver::Version;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn name(info: &Value, field: &str) -> Result<String, String> {
    info[field]
        .as_str()
        .filter(|s| {
            s.len() <= 64
                && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_owned)
        .ok_or_else(|| format!("Invalid Galaxy {field}"))
}

fn manifest(data: &[u8]) -> Result<(String, String, Version, Value), String> {
    let mut doc: Value = serde_json::from_slice(data).map_err(|e| format!("MANIFEST.json: {e}"))?;
    let mut info = doc
        .get_mut("collection_info")
        .ok_or("Missing collection_info")?
        .take();
    let ns = name(&info, "namespace")?;
    let collection = name(&info, "name")?;
    let raw = info["version"]
        .as_str()
        .filter(|v| v.len() <= 128)
        .ok_or("Missing Galaxy version")?;
    let version = Version::parse(raw).map_err(|e| e.to_string())?;
    if info["dependencies"].is_null() {
        info["dependencies"] = json!({});
    }
    if !info["dependencies"].is_object() {
        return Err("Expected Galaxy dependency map".into());
    }
    Ok((ns, collection, version, info))
}

fn page(index: &mut Index, path: &str, doc: Value) {
    index
        .assets
        .insert(format!("{path}index.html"), doc.to_string().into_bytes());
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut groups: BTreeMap<(String, String), BTreeMap<Version, Value>> = BTreeMap::new();
    let mut budget = 512 << 20;
    let mut remaining = 32usize << 20;
    let timestamp = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|e| e.to_string())?;
    for file in files.iter().filter(|f| f.entry.path.ends_with(".tar.gz")) {
        let raw = tar_metadata(&file.data, &mut budget, |p| p == "MANIFEST.json")
            .map_err(|e| format!("MANIFEST.json: {e}"))?;
        remaining = remaining
            .checked_sub(raw.len())
            .ok_or("Galaxy metadata exceeds 32 MiB")?;
        let (ns, name, version, metadata) = manifest(&raw)?;
        let path = format!("api/v3/collections/{ns}/{name}/");
        let url = format!("{base}{path}");
        let filename = format!("{ns}-{name}-{version}.tar.gz");
        let download = format!("download/{filename}");
        let detail = format!("{path}versions/{version}/");
        let summary = json!({"version":version.to_string(),"href":format!("{base}{detail}"),
            "created_at":timestamp,"updated_at":timestamp});
        let versions = groups.entry((ns.clone(), name.clone())).or_default();
        if versions.insert(version, summary.clone()).is_some() {
            return Err(format!("Duplicate Galaxy release {filename}"));
        }
        if file.entry.path != download {
            index
                .aliases
                .insert(download.clone(), file.entry.path.clone());
        }
        let mut body = summary;
        body["namespace"] = json!({"name":ns});
        body["collection"] = json!({"name":name,"href":url});
        body["download_url"] = json!(format!("{base}{download}"));
        body["artifact"] =
            json!({"filename":filename,"sha256":file.entry.sha256,"size":file.entry.size});
        body["metadata"] = metadata;
        body["signatures"] = json!([]);
        page(&mut index, &detail, body);
    }
    if groups.is_empty() {
        return Err("Expected Galaxy .tar.gz collections".into());
    }
    for (prefix, relative) in [("", "api/v3/"), ("api/", "v3/")] {
        page(
            &mut index,
            prefix,
            json!({"available_versions":{"v3":relative},"server_version":"pkgpod","description":"pkgpod Galaxy"}),
        );
    }
    page(
        &mut index,
        "api/v3/",
        json!({"collections":format!("{base}api/v3/collections/")}),
    );
    let mut list = Vec::new();
    for ((ns, name), versions) in groups {
        let path = format!("api/v3/collections/{ns}/{name}/");
        let href = format!("{base}{path}");
        let data: Vec<_> = versions.into_values().rev().collect();
        let collection = json!({"href":href,"namespace":ns,"name":name,"deprecated":false,
          "versions_url":format!("{href}versions/"),"highest_version":data[0],
          "created_at":timestamp,"updated_at":timestamp});
        page(&mut index, &path, collection.clone());
        list.push(collection);
        listing(&mut index, base, &format!("{path}versions/"), data);
    }
    listing(&mut index, base, "api/v3/collections/", list);
    Ok(index)
}

fn listing(index: &mut Index, base: &str, path: &str, data: Vec<Value>) {
    let url = format!("{base}{path}");
    page(
        index,
        path,
        json!({"meta":{"count":data.len()},
        "links":{"first":url,"last":url,"previous":null,"next":null},"data":data}),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_and_dependencies() {
        let manifest_data=br#"{"collection_info":{"name":"app","namespace":"lab","version":"1.2.3","dependencies":{"lab.lib":">=1.0.0"}}}"#;
        let (ns, name, version, meta) = manifest(manifest_data).unwrap();
        assert_eq!(format!("{ns}.{name}:{version}"), "lab.app:1.2.3");
        assert_eq!(meta["dependencies"]["lab.lib"], ">=1.0.0");
        assert!(manifest(b"{}").is_err());
    }
}
