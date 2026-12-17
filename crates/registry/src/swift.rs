// SPDX-License-Identifier: AGPL-3.0-only
//! Swift Package Registry v1 read endpoints. The snapshot path specifies the
//! identity that a registry publish request would carry in its URL. Archive
//! layout and release resources follow pkgpod's original crates/formats/swift.

use crate::{Artifact, Index, zip};
use semver::Version;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
};

const MAX_FILES: u64 = 100_000;
const MAX_MANIFEST: u64 = 1 << 20;
const DEFAULT: &str = "Package.swift";

/// Accept the same package identities for hosted archives and registry reads.
pub fn valid_package(scope: &str, name: &str) -> bool {
    let valid = |s: &str, max, extra: &[u8]| {
        s.len() <= max
            && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    valid(scope, 39, b"-") && valid(name, 100, b"-_")
}

pub fn valid_version(value: &str) -> bool {
    value.len() <= 128 && Version::parse(value).is_ok()
}

fn identity(path: &str) -> Result<(String, String, Version), String> {
    let mut parts = path.split('/');
    let (Some(scope), Some(name), Some(file), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("expected scope/name/version.zip".into());
    };
    if !valid_package(scope, name) {
        return Err("invalid Swift scope or package name".into());
    }
    let v = file
        .strip_suffix(".zip")
        .filter(|v| v.len() <= 128)
        .and_then(|v| Version::parse(v).ok())
        .ok_or("expected a Swift semantic version and .zip extension")?;
    Ok((scope.to_ascii_lowercase(), name.to_ascii_lowercase(), v))
}

pub fn variant(name: &str) -> bool {
    let Some(v) = name
        .strip_prefix("Package@swift-")
        .and_then(|n| n.strip_suffix(".swift"))
    else {
        return false;
    };
    v.split('.').count() <= 3
        && v.split('.')
            .all(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn manifests(data: &[u8], budget: &mut usize) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let members =
        zip::directory(&mut Cursor::new(data), MAX_FILES, true).map_err(|e| e.to_string())?;
    if members.len() as u64 > MAX_FILES {
        return Err("too many Swift archive members".into());
    }
    let mut names = BTreeSet::new();
    let mut expanded = 0u64;
    let mut roots = Vec::new();
    for m in &members {
        expanded = expanded.saturating_add(m.size);
        if expanded > 512 << 20 || m.encrypted() || !matches!(m.method, 0 | 8) {
            return Err("unsupported Swift zip member or expanded size".into());
        }
        let path = m.name.strip_suffix('/').unwrap_or(&m.name);
        if !pkgpod_model::valid_path(path) || !names.insert(path) {
            return Err("invalid or duplicate Swift archive path".into());
        }
        let (dir, name) = m.name.rsplit_once('/').unwrap_or(("", &m.name));
        if name == DEFAULT && !dir.contains('/') {
            roots.push(dir);
        }
    }
    // Package.swift at the root takes precedence over nested examples.
    let prefix = match roots.as_slice() {
        [] => return Err("missing Package.swift in Swift archive".into()),
        dirs if dirs.contains(&"") => String::new(),
        [dir] => format!("{dir}/"),
        _ => return Err("multiple Swift packages in one archive".into()),
    };
    let mut out = BTreeMap::new();
    for m in &members {
        let Some(file) = m.name.strip_prefix(&prefix) else {
            continue;
        };
        if file != DEFAULT && !variant(file) {
            continue;
        }
        if out.len() >= 17 {
            return Err("too many Swift manifest variants".into());
        }
        let raw = zip::read(data, m, MAX_MANIFEST).map_err(|e| e.to_string())?;
        *budget = budget
            .checked_sub(raw.len())
            .ok_or("Swift manifests exceed 16 MiB")?;
        let text = std::str::from_utf8(&raw).map_err(|_| "manifest must be UTF-8")?;
        if text.trim().is_empty() {
            return Err("empty Swift manifest".into());
        }
        out.insert(file.to_owned(), raw);
    }
    Ok(out)
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut packages = BTreeMap::<String, BTreeSet<Version>>::new();
    let mut budget = 16 << 20;
    for file in files {
        let path = &file.entry.path;
        let (scope, name, v) = identity(path).map_err(|e| format!("{path}: {e}"))?;
        let package = format!("{scope}/{name}");
        let route = format!("{package}/{v}");
        if !packages.entry(package).or_default().insert(v.clone()) {
            return Err(format!("duplicate Swift release {route}"));
        }
        for (filename, bytes) in
            manifests(&file.data, &mut budget).map_err(|e| format!("{path}: {e}"))?
        {
            index.assets.insert(format!("{route}/{filename}"), bytes);
        }
        let archive = format!("{route}.zip");
        if &archive != path {
            index.aliases.insert(archive, path.clone());
        }
        let release = json!({
            "id": format!("{scope}.{name}"), "version":v.to_string(),
            "resources":[{"name":"source-archive", "type":"application/zip",
                "checksum": file.entry.sha256, "size":file.entry.size}],
            "metadata":{}
        })
        .to_string()
        .into_bytes();
        if index
            .assets
            .insert(format!("{route}.json"), release.clone())
            .is_some()
            || index.assets.insert(route, release).is_some()
        {
            return Err("ambiguous Swift release and JSON endpoint".into());
        }
    }
    for (name, versions) in packages {
        let releases: BTreeMap<_, _> = versions
            .into_iter()
            .map(|v| (v.to_string(), json!({"url":format!("{base}{name}/{v}")})))
            .collect();
        index
            .assets
            .insert(name, json!({"releases":releases}).to_string().into_bytes());
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::Entry;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    fn package(path: &str) -> Artifact {
        let data = zip::make(&[
            ("Hello/Package.swift", b"// swift-tools-version:5.9\n", true),
            (
                "Hello/Package@swift-5.7.swift",
                b"// swift-tools-version:5.7\n",
                false,
            ),
            ("Hello/Tests/Package.swift", b"nested fixture", false),
        ]);
        Artifact {
            entry: Entry {
                path: path.into(),
                size: data.len() as u64,
                sha256: hex::encode(Sha256::digest(&data)),
            },
            data,
        }
    }

    #[test]
    fn extracts_versioned_manifests_and_links_to_the_unmodified_zip() {
        let files = [
            package("Team/Hello/1.0.0.zip"),
            package("team/hello/1.2.0-rc.1.zip"),
        ];
        let index = build("https://example.org/swift/", &files).unwrap();
        assert_eq!(index.aliases["team/hello/1.0.0.zip"], files[0].entry.path);
        assert_eq!(
            index.assets["team/hello/1.0.0/Package@swift-5.7.swift"],
            b"// swift-tools-version:5.7\n"
        );
        let list: Value = serde_json::from_slice(&index.assets["team/hello"]).unwrap();
        assert_eq!(
            list["releases"]["1.2.0-rc.1"]["url"],
            "https://example.org/swift/team/hello/1.2.0-rc.1"
        );
        let release: Value = serde_json::from_slice(&index.assets["team/hello/1.0.0"]).unwrap();
        assert_eq!(release["resources"][0]["checksum"], files[0].entry.sha256);
    }

    #[test]
    fn refuses_ambiguous_packages_and_invalid_coordinates() {
        assert!(identity("team/hello/v1.zip").is_err());
        assert!(identity("invalid_scope/hello/1.0.0.zip").is_err());
        assert!(
            build(
                "",
                &[
                    package("Team/Hello/1.0.0.zip"),
                    package("team/hello/1.0.0.zip")
                ]
            )
            .is_err()
        );
        assert!(
            build(
                "",
                &[
                    package("team/hello/1.0.0-beta.zip"),
                    package("team/hello/1.0.0-beta.json.zip")
                ]
            )
            .is_err()
        );
        let ambiguous = zip::make(&[
            ("a/Package.swift", b"one", false),
            ("b/Package.swift", b"two", true),
        ]);
        let mut budget = 10;
        assert!(manifests(&ambiguous, &mut budget).is_err());
        assert!(manifests(&package("team/hello/1.0.0.zip").data, &mut budget).is_err());
    }
}
