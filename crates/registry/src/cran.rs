// SPDX-License-Identifier: AGPL-3.0-only
//! R source repositories. Index only the newest version per package.
#[path = "cran_source.rs"]
pub mod source;
use crate::{Artifact, Index};
use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use md5::{Digest, Md5};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    time::Instant,
};

// The three native tar readers (R, Conda, Dart) share a per-build budget,
// including bytes skipped on the way to metadata and after its last header.
pub(super) struct TarBudget {
    remaining: u64,
    metadata: u64,
    entries: usize,
    start: Instant,
}
impl TarBudget {
    pub(super) fn new() -> Self {
        Self {
            remaining: 256 << 20,
            metadata: 8 << 20,
            entries: 100_000,
            start: Instant::now(),
        }
    }

    pub(super) fn read(
        &mut self,
        reader: impl Read,
        matches: impl Fn(&str) -> bool,
    ) -> Result<(String, String), String> {
        let mut input = reader.take(self.remaining + 1);
        let mut archive = tar::Archive::new(&mut input);
        let mut found = None;
        let invalid = |e: io::Error| format!("invalid package archive: {e}");
        // Metadata has a short prescribed path in every format. Raw iteration
        // avoids materializing arbitrary GNU/PAX extension payloads.
        for entry in archive.entries().map_err(invalid)?.raw(true) {
            if self.entries == 0 || self.start.elapsed().as_secs() > 20 {
                return Err("archive scan budget exceeded".into());
            }
            self.entries -= 1;
            let mut entry = entry.map_err(invalid)?;
            let path = entry.path_bytes();
            let Ok(path) = std::str::from_utf8(&path) else {
                continue;
            };
            let path = path.trim_start_matches("./");
            if !matches(path) {
                continue;
            }
            if found.is_some() || !entry.header().entry_type().is_file() {
                return Err("expected exactly one regular metadata file".into());
            }
            let path = path.to_owned();
            if entry.size() > self.metadata.min(512 << 10) {
                return Err("package metadata exceeds limit".into());
            }
            self.metadata -= entry.size();
            let mut text = String::new();
            entry.read_to_string(&mut text).map_err(invalid)?;
            if text.len() as u64 != entry.size() {
                return Err("truncated package metadata".into());
            }
            found = Some((path, text));
        }
        // Consume the compression trailer so a truncated stream is rejected.
        io::copy(&mut input, &mut io::sink()).map_err(invalid)?;
        self.remaining = input
            .limit()
            .checked_sub(1)
            .ok_or("archive exceeds expansion limit")?;
        found.ok_or_else(|| "missing package metadata".into())
    }
}

const FIELDS: &[&str] = &[
    "Package",
    "Version",
    "Priority",
    "Depends",
    "Imports",
    "LinkingTo",
    "Suggests",
    "Enhances",
    "License",
    "License_is_FOSS",
    "License_restricts_use",
    "OS_type",
    "Archs",
    "NeedsCompilation",
];

fn description(text: &str) -> Result<BTreeMap<&str, String>, String> {
    let mut fields = BTreeMap::new();
    let mut last: Option<&mut String> = None;
    for line in text.trim_end().lines() {
        if line.starts_with([' ', '\t']) {
            let value = last
                .as_deref_mut()
                .ok_or("orphan DESCRIPTION continuation")?;
            value.push(' ');
            value.push_str(line.trim());
        } else {
            let (key, value) = line.split_once(':').ok_or("invalid DESCRIPTION field")?;
            if fields.contains_key(key) {
                return Err(format!("duplicate DESCRIPTION field {key}"));
            }
            last = Some(fields.entry(key).or_insert_with(|| value.trim().to_owned()));
        }
    }
    Ok(fields)
}

fn version_key(version: &str) -> Result<Vec<u32>, String> {
    let mut parts = version
        .split(['.', '-'])
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid R version".to_string());
            }
            p.parse::<u32>()
                .map_err(|_| "invalid R version number".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if parts.len() < 2 {
        return Err("R versions need at least two components".into());
    }
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Ok(parts)
}

struct Package<'a> {
    filename: String,
    source: &'a str,
    stanza: String,
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut budget = TarBudget::new();
    let mut packages: BTreeMap<String, BTreeMap<Vec<u32>, Package<'_>>> = BTreeMap::new();
    for file in files {
        if !file.entry.path.ends_with(".tar.gz") {
            return Err("expected R source .tar.gz".into());
        }
        let (path, text) = budget.read(MultiGzDecoder::new(&file.data[..]), |path| {
            path.split_once('/')
                .is_some_and(|(_, tail)| tail == "DESCRIPTION")
        })?;
        let fields = description(&text)?;
        let name = fields.get("Package").ok_or("missing Package")?;
        let version = fields.get("Version").ok_or("missing Version")?;
        if name.len() < 2
            || !name.as_bytes()[0].is_ascii_alphabetic()
            || name.ends_with('.')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
            || path != format!("{name}/DESCRIPTION")
            || name.len() + version.len() > 240
        {
            return Err("invalid R package name or DESCRIPTION location".into());
        }
        let mut stanza = String::new();
        for key in FIELDS {
            if let Some(value) = fields.get(key).filter(|v| !v.is_empty()) {
                stanza.push_str(&format!("{key}: {value}\n"));
            }
        }
        stanza.push_str(&format!(
            "MD5sum: {}\n",
            hex::encode(Md5::digest(&file.data))
        ));
        let package = Package {
            filename: format!("{name}_{version}.tar.gz"),
            source: &file.entry.path,
            stanza,
        };
        if packages
            .entry(name.clone())
            .or_default()
            .insert(version_key(version)?, package)
            .is_some()
        {
            return Err(format!("duplicate R package {name} {version}"));
        }
    }
    let mut index = Index::default();
    let mut listing = String::new();
    for (name, versions) in packages {
        for (i, p) in versions.into_values().rev().enumerate() {
            let path = if i == 0 {
                listing.push_str(&p.stanza);
                listing.push('\n');
                format!("src/contrib/{}", p.filename)
            } else {
                format!("src/contrib/Archive/{name}/{}", p.filename)
            };
            if path != p.source {
                index.aliases.insert(path, p.source.to_owned());
            }
        }
    }
    package_index(index, listing)
}

fn package_index(mut index: Index, listing: String) -> Result<Index, String> {
    let mut zip = GzEncoder::new(Vec::new(), Compression::fast());
    zip.write_all(listing.as_bytes())
        .map_err(|e| e.to_string())?;
    index.assets.insert(
        "src/contrib/PACKAGES.gz".into(),
        zip.finish().map_err(|e| e.to_string())?,
    );
    index
        .assets
        .insert("src/contrib/PACKAGES".into(), listing.into_bytes());
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source_archive(data: &[u8], copies: usize) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for _ in 0..copies {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, "example/DESCRIPTION", data)
                .unwrap();
        }
        tar.into_inner().unwrap()
    }
    #[test]
    fn metadata_member_is_unique_and_charged_to_the_budget() {
        let one = source_archive(b"Package: example", 1);
        let two = source_archive(b"Package: example", 2);
        let matches = |p: &str| p == "example/DESCRIPTION";
        let mut budget = TarBudget::new();
        budget.remaining = one.len() as u64;
        let (_, text) = budget.read(&one[..], matches).unwrap();
        assert_eq!(text, "Package: example");
        assert_eq!(budget.remaining, 0);
        assert!(budget.read(&one[..], matches).is_err());
        assert!(TarBudget::new().read(&two[..], matches).is_err());
    }
    #[test]
    fn description_requires_the_last_field_within_the_member_limit() {
        let file = |len: usize, truncate: bool| {
            let mut data = b"Package: example\nVersion: 1.0\nDescription: ".to_vec();
            let end = b"\nImports: stats\n";
            data.resize(len - end.len(), b'x');
            data.extend_from_slice(end);
            let mut raw = source_archive(&data, 1);
            if truncate {
                raw.truncate(512 + len - end.len());
            }
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&raw).unwrap();
            let bytes = encoder.finish().unwrap();
            Artifact {
                entry: pkgpod_model::Entry {
                    path: "example.tar.gz".into(),
                    size: bytes.len() as u64,
                    sha256: "0".repeat(64),
                },
                data: bytes,
            }
        };
        let max = 512 << 10;
        let valid = build("", &[file(max, false)]).unwrap();
        let index = std::str::from_utf8(&valid.assets["src/contrib/PACKAGES"]).unwrap();
        assert!(index.contains("Imports: stats"));
        for incomplete in [file(max + 1, false), file(max, true)] {
            assert!(build("", &[incomplete]).is_err());
        }
    }

    #[test]
    fn numeric_r_versions() {
        assert!(version_key("1.10").unwrap() > version_key("1.9-3").unwrap());
        assert_eq!(version_key("1-0").unwrap(), version_key("1.0.0").unwrap());
        assert!(version_key("1.").is_err());
    }
    #[test]
    fn dcf_continuations() {
        assert_eq!(
            description("Imports: R,\n  stats\n").unwrap()["Imports"],
            "R, stats"
        );
        assert!(description("Package: one\nPackage: two").is_err());
    }
}
