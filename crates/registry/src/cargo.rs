// SPDX-License-Identifier: AGPL-3.0-only
//! Cargo's sparse index. The sharding and canonical name rules follow
//! pkgpod's original crates/formats/cargo. For snapshot uploads there is
//! no publish envelope, so derive dependency records from Cargo.toml.

use crate::{Artifact, Index, npm::tar_metadata, search};
use semver::{Version, VersionReq};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{cell::OnceCell, collections::BTreeMap};

#[derive(Deserialize)]
struct Manifest {
    package: Package,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    target: BTreeMap<String, Dependencies>,
    #[serde(flatten)]
    common: Dependencies,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Package {
    name: String,
    version: String,
    description: Option<String>,
    #[serde(default)]
    keywords: Vec<String>,
    links: Option<String>,
    rust_version: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct Dependencies {
    dependencies: BTreeMap<String, Dependency>,
    #[serde(alias = "dev_dependencies")]
    dev_dependencies: BTreeMap<String, Dependency>,
    #[serde(alias = "build_dependencies")]
    build_dependencies: BTreeMap<String, Dependency>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Dependency {
    Short(String),
    Table(Detail),
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
struct Detail {
    version: String,
    package: Option<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    features: Vec<String>,
    #[serde(alias = "default_features")]
    default_features: Option<bool>,
    registry_index: Option<String>,
    registry: Option<String>,
}

fn valid_name(s: &str) -> bool {
    s.len() <= 64
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn shard(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    match n.len() {
        1 => format!("1/{n}"),
        2 => format!("2/{n}"),
        3 => format!("3/{}/{n}", &n[..1]),
        _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
    }
}

impl Dependencies {
    fn add(self, target: Option<&str>, out: &mut Vec<Value>) -> Result<(), String> {
        for (kind, entries) in [
            ("normal", self.dependencies),
            ("build", self.build_dependencies),
            ("dev", self.dev_dependencies),
        ] {
            for (name, dep) in entries {
                let d = match dep {
                    Dependency::Short(version) => Detail {
                        version,
                        ..Default::default()
                    },
                    Dependency::Table(d) => d,
                };
                if !valid_name(&name)
                    || d.package.as_deref().is_some_and(|s| !valid_name(s))
                    || VersionReq::parse(&d.version).is_err()
                {
                    return Err(format!("invalid Cargo dependency {name}"));
                }
                if out.len() >= 4096 || target.is_some_and(|t| t.len() > 1024) {
                    return Err("Cargo dependency metadata too large".into());
                }
                // cargo package normalizes an explicit alternate registry to
                // registry-index. An ordinary manifest dependency uses crates.io.
                let registry = match (d.registry_index, d.registry.as_deref()) {
                    (Some(url), _) => url,
                    (None, None | Some("crates-io")) => {
                        "https://github.com/rust-lang/crates.io-index".into()
                    }
                    _ => return Err("expected normalized Cargo.toml with registry-index".into()),
                };
                out.push(json!({"name": name,"package":d.package,"req":d.version,
                    "optional":d.optional,"features":d.features,"default_features":d.default_features.unwrap_or(true),
                    "kind":kind, "target":target, "registry":registry}));
            }
        }
        Ok(())
    }
}

fn manifest(file: &Artifact, budget: &mut u64) -> Result<Manifest, String> {
    if !file.entry.path.ends_with(".crate") {
        return Err("expected a .crate file".into());
    }
    let root = OnceCell::new();
    let data = tar_metadata(&file.data, budget, |path| {
        if let Some((dir, "Cargo.toml")) = path.split_once('/') {
            let _ = root.set(dir.to_owned());
            true
        } else {
            false
        }
    })
    .map_err(|e| e.to_string())?;
    let doc: Manifest = toml::from_slice(&data)
        .map_err(|e| format!("invalid packaged Cargo.toml: {}", e.message()))?;
    let pkg = &doc.package;
    if !valid_name(&pkg.name)
        || pkg.version.len() > 128
        || root.into_inner() != Some(format!("{}-{}", pkg.name, pkg.version))
    {
        return Err("expected <name>-<version>/Cargo.toml matching the package".into());
    }
    Ok(doc)
}

fn line(doc: Manifest, checksum: &str) -> Result<Vec<u8>, String> {
    let mut deps = vec![];
    doc.common.add(None, &mut deps)?;
    for (target, group) in doc.target {
        group.add(Some(&target), &mut deps)?;
    }
    let (extended, classic): (BTreeMap<_, _>, BTreeMap<_, _>) =
        doc.features.into_iter().partition(|(_, values)| {
            values
                .iter()
                .any(|s| s.starts_with("dep:") || s.contains("?/"))
        });
    let mut record = json!({
        "name":doc.package.name, "vers":doc.package.version, "deps":deps, "cksum":checksum,
        "features":classic,"yanked":false, "links":doc.package.links,
    });
    if !extended.is_empty() {
        record["v"] = json!(2);
        record["features2"] = json!(extended);
    }
    if let Some(version) = doc.package.rust_version {
        record["rust_version"] = json!(version);
    }
    let mut bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut names = BTreeMap::new();
    let mut rows = BTreeMap::<String, (Version, search::Row)>::new();
    let mut crates = BTreeMap::<String, BTreeMap<Version, Vec<u8>>>::new();
    let mut scans = 512 << 20;
    let mut budget: usize = 16 << 20;
    for file in files {
        let path = &file.entry.path;
        let doc = manifest(file, &mut scans).map_err(|e| format!("{path}: {e}"))?;
        let name = &doc.package.name;
        let canonical = name.to_ascii_lowercase().replace('-', "_");
        if names
            .insert(canonical, name.clone())
            .is_some_and(|old| old != *name)
        {
            return Err(format!("conflicting Cargo crate spelling: {name}"));
        }
        let mut v = Version::parse(&doc.package.version).map_err(|e| format!("{path}: {e}"))?;
        let download = format!("crates/{name}/{v}/download");
        // Build metadata does not designate a distinct release for Cargo.
        v.build = semver::BuildMetadata::EMPTY;
        let versions = crates.entry(shard(name)).or_default();
        if versions.contains_key(&v) {
            return Err(format!("duplicate Cargo release {name} {v}"));
        }
        // Prefer stable releases in results even if a later prerelease is indexed.
        if rows
            .get(name)
            .is_none_or(|(old, _)| (v.pre.is_empty(), &v) > (old.pre.is_empty(), old))
        {
            let row = search::Row::new(
                name,
                &doc.package.version,
                doc.package.description.as_deref().unwrap_or_default(),
                doc.package.keywords.iter().map(String::as_str),
            );
            rows.insert(name.clone(), (v.clone(), row));
        }
        let bytes = line(doc, &file.entry.sha256)?;
        budget = budget
            .checked_sub(bytes.len())
            .ok_or("Cargo index exceeds 16 MiB")?;
        versions.insert(v, bytes);
        index.aliases.insert(download, path.clone());
    }
    for (path, versions) in crates {
        index
            .assets
            .insert(path, versions.into_values().flatten().collect());
    }
    // At a host root /api/v1 belongs to the management API.
    let root = base
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.trim_end_matches('/').contains('/'));
    let prefix = if root { "-/cargo/" } else { "" };
    let api = format!("{base}{prefix}");
    search::save(
        &mut index,
        format!("{prefix}{}", search::CARGO),
        rows.into_values().map(|(_, row)| row).collect(),
    )?;
    let config = json!({"dl":format!("{base}crates"),"api":api.trim_end_matches('/')});
    index
        .assets
        .insert("config.json".into(), config.to_string().into_bytes());
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use pkgpod_model::Entry;
    use sha2::{Digest, Sha256};

    fn package(version: &str) -> Artifact {
        let text = format!(
            r#"[package]
name = "pod-foo"
version = "{version}"
rust-version = "1.82"
[dependencies]
bar = {{ package = "other", optional = true, version = "^1", default-features = false }}
[features]
extra = ["dep:bar"]
[target.'cfg(unix)'.build-dependencies]
build = "2"
"#
        );
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        let mut h = tar::Header::new_gnu();
        h.set_size(text.len() as u64);
        h.set_mode(0o644);
        tar.append_data(
            &mut h,
            format!("pod-foo-{version}/Cargo.toml"),
            text.as_bytes(),
        )
        .unwrap();
        let data = tar.into_inner().unwrap().finish().unwrap();
        Artifact {
            entry: Entry {
                path: format!("incoming/{version}.crate"),
                sha256: hex::encode(Sha256::digest(&data)),
                size: data.len() as u64,
            },
            data,
        }
    }

    #[test]
    fn sparse_records_preserve_dependencies_and_feature_syntax() {
        let files = [package("1.10.0"), package("1.2.0")];
        let index = build("https://example.org/cargo/", &files).unwrap();
        let first = index.assets["po/d-/pod-foo"]
            .split(|b| *b == b'\n')
            .next()
            .unwrap();
        let record: Value = serde_json::from_slice(first).unwrap();
        assert_eq!(record["cksum"], files[1].entry.sha256);
        assert_eq!(record["rust_version"], "1.82");
        assert_eq!(record["features2"]["extra"][0], "dep:bar");
        assert_eq!(record["deps"][0]["package"], "other");
        assert_eq!(record["deps"][0]["default_features"], false);
        assert_eq!(record["deps"][1]["target"], "cfg(unix)");
        assert_eq!(record["deps"][1]["kind"], "build");
        assert_eq!(
            index.aliases["crates/pod-foo/1.10.0/download"],
            files[0].entry.path
        );
    }

    #[test]
    fn shards_and_version_conflicts() {
        assert_eq!(shard("A"), "1/a");
        assert_eq!(shard("Ab"), "2/ab");
        assert_eq!(shard("AbC"), "3/a/abc");
        assert!(build("", &[package("1.0.0"), package("1.0.0+build")]).is_err());
    }
}
