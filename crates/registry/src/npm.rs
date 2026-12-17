// SPDX-License-Identifier: AGPL-3.0-only
//! npm packuments built from npm pack tarballs. Name validation follows
//! pkgpod's original crates/formats/npm/src/lib.rs conventions.
use crate::{Artifact, Index, search};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use semver::Version;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};

use pkgpod_model::valid_npm_name as valid_name;

// Shared with Python sdists. Inspect headers without expanding GNU/PAX
// extensions. Stream through the gzip trailer to check its integrity.
pub(crate) fn tar_metadata(
    data: &[u8],
    budget: &mut u64,
    wanted: impl Fn(&str) -> bool,
) -> io::Result<Vec<u8>> {
    let max = (*budget).min(256 << 20);
    let mut reader = GzDecoder::new(data).take(max + 1);
    let mut archive = tar::Archive::new(&mut reader);
    let mut metadata = None;
    for (i, entry) in archive.entries()?.raw(true).enumerate() {
        if i >= 100_000 {
            return Err(io::Error::other("too many archive members"));
        }
        let mut entry = entry?;
        let path = entry.path_bytes();
        let Ok(path) = std::str::from_utf8(&path) else {
            continue;
        };
        if !wanted(path.strip_prefix("./").unwrap_or(path)) {
            continue;
        }
        if metadata.is_some() || !entry.header().entry_type().is_file() || entry.size() > 1 << 20 {
            return Err(io::Error::other(
                "expected a single regular metadata file of at most 1 MiB",
            ));
        }
        let mut raw = Vec::new();
        entry.read_to_end(&mut raw)?;
        if raw.len() as u64 != entry.size() {
            return Err(io::Error::other("truncated metadata"));
        }
        metadata = Some(raw);
    }
    io::copy(&mut reader, &mut io::sink())?;
    if reader.limit() == 0 {
        return Err(io::Error::other("archive expansion limit exceeded"));
    }
    *budget -= max + 1 - reader.limit();
    metadata.ok_or_else(|| io::Error::other("missing package metadata"))
}

fn package(file: &Artifact, budget: &mut u64) -> Result<Vec<u8>, String> {
    if !file.entry.path.ends_with(".tgz") && !file.entry.path.ends_with(".tar.gz") {
        return Err("expected .tgz or .tar.gz".into());
    }
    tar_metadata(&file.data, budget, |p| p == "package/package.json").map_err(|e| e.to_string())
}

fn encode(value: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut idx = Index::default();
    let mut packages: BTreeMap<String, BTreeMap<Version, Value>> = BTreeMap::new();
    let mut scans = 512 << 20;
    let mut metadata = 0;
    for file in files {
        let path = &file.entry.path;
        let bytes = package(file, &mut scans).map_err(|e| format!("{path}: {e}"))?;
        metadata += bytes.len();
        if metadata > 8 << 20 {
            return Err("npm package metadata exceeds 8 MiB".into());
        }
        let mut doc: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("{path}: package.json: {e}"))?;
        let name = doc["name"]
            .as_str()
            .filter(|s| valid_name(s))
            .ok_or_else(|| format!("{path}: invalid npm name"))?
            .to_owned();
        let version = doc["version"]
            .as_str()
            .filter(|s| s.len() <= 256)
            .and_then(|s| Version::parse(s).ok())
            .ok_or_else(|| format!("{path}: invalid npm version"))?;
        let short = name.rsplit('/').next().unwrap_or(&name);
        let tarball = format!("{name}/-/{short}-{version}.tgz");
        if !pkgpod_model::valid_path(&tarball) {
            return Err(format!("{path}: tarball name too long"));
        }
        if &tarball != path {
            idx.aliases.insert(tarball.clone(), path.clone());
        }
        doc["_id"] = json!(format!("{name}@{version}"));
        doc["dist"] = json!({
            "tarball":format!("{base}{tarball}"),
            "shasum":hex::encode(Sha1::digest(&file.data)),
            "integrity":format!("sha512-{}",STANDARD.encode(Sha512::digest(&file.data)))
        });
        let versions = packages.entry(name.clone()).or_default();
        if versions.contains_key(&version) {
            return Err(format!("duplicate npm release {name}@{version}"));
        }
        idx.assets
            .insert(format!("{name}/{version}"), encode(&doc)?);
        versions.insert(version, doc);
    }
    let mut rows = Vec::new();
    for (name, versions) in packages {
        // npm install with no selector prefers stable versions. Use the
        // highest prerelease only when no stable release exists.
        let latest = versions
            .keys()
            .rev()
            .find(|v| v.pre.is_empty())
            .or_else(|| versions.keys().next_back())
            .ok_or("missing npm versions")?;
        let doc = &versions[latest];
        let keywords = doc["keywords"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .chain(
                doc["keywords"]
                    .as_str()
                    .into_iter()
                    .flat_map(str::split_whitespace),
            );
        rows.push(search::Row::new(
            &name,
            &latest.to_string(),
            doc["description"].as_str().unwrap_or_default(),
            keywords,
        ));
        let tags = json!({"latest":latest.to_string()});
        idx.assets
            .insert(format!("{name}/latest"), encode(&versions[latest])?);
        idx.assets
            .insert(format!("-/package/{name}/dist-tags"), encode(&tags)?);
        let versions = versions
            .into_iter()
            .map(|(v, doc)| (v.to_string(), doc))
            .collect();
        let mut packument = json!({"_id":name,"name":name,"dist-tags":tags});
        packument["versions"] = Value::Object(versions);
        idx.assets.insert(name, encode(&packument)?);
    }
    search::save(&mut idx, search::NPM.into(), rows)?;
    idx.assets.insert("-/ping".into(), b"{}".to_vec());
    Ok(idx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn tarball(version: &str) -> Artifact {
        let raw = encode(&json!({"name":"@demo/lib","version":version,"dist":{"tarball":"old"}}))
            .unwrap();
        let mut out = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        let mut header = tar::Header::new_gnu();
        header.set_size(raw.len() as u64);
        header.set_cksum();
        out.append_data(&mut header, "package/package.json", &raw[..])
            .unwrap();
        let data = out.into_inner().unwrap().finish().unwrap();
        Artifact {
            entry: pkgpod_model::Entry {
                path: format!("{version}.tgz"),
                size: data.len() as u64,
                sha256: String::new(),
            },
            data,
        }
    }
    #[test]
    fn stable_wins_and_dependencies_have_digests() {
        let files = ["1.0.10", "2.0.0-beta.1", "1.0.9"].map(tarball);
        let idx = build("/npm/", &files).unwrap();
        let doc: Value = serde_json::from_slice(&idx.assets["@demo/lib"]).unwrap();
        assert_eq!(doc["dist-tags"]["latest"], "1.0.10");
        let dist = &doc["versions"]["1.0.10"]["dist"];
        assert_eq!(dist["tarball"], "/npm/@demo/lib/-/lib-1.0.10.tgz");
        assert_eq!(idx.aliases["@demo/lib/-/lib-1.0.10.tgz"], "1.0.10.tgz");
        assert_eq!(dist["shasum"], hex::encode(Sha1::digest(&files[0].data)));
    }
    #[test]
    fn rejects_duplicates_truncation_and_invalid_names() {
        assert!(build("/", &[tarball("1.0.0"), tarball("1.0.0")]).is_err());
        assert!(build("/", &[tarball("not-a-version")]).is_err());
        let mut bad = tarball("1.0.0");
        assert!(package(&bad, &mut 512).is_err());
        bad.data.pop();
        assert!(build("/", &[bad]).is_err());
        for invalid in ["@demo/../test", "@/demo", "Bad", "-/api", ".invalid"] {
            assert!(!valid_name(invalid))
        }
    }
}
