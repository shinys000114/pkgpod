// SPDX-License-Identifier: AGPL-3.0-only
//! Read R DCF package records, including folded dependency fields.
use super::{FIELDS, Index, MultiGzDecoder, TarBudget, description, package_index, version_key};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::{collections::BTreeSet, io::Read};

pub struct Package {
    pub path: String,
    md5: String,
    sha256: Option<String>,
    name: String,
    version: String,
    stanza: String,
}

pub fn select(bytes: &[u8], gzip: bool, selectors: &[String]) -> Result<Vec<Package>, String> {
    let mut raw = Vec::new();
    let bytes = if gzip {
        MultiGzDecoder::new(bytes)
            .take((32 << 20) + 1)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        if raw.len() > 32 << 20 {
            return Err("PACKAGES expands beyond 32 MiB".into());
        }
        &raw
    } else {
        bytes
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|e| e.to_string())?
        .replace("\r\n", "\n");
    let mut matched = BTreeSet::new();
    let mut selected = Vec::new();
    for stanza in text.split("\n\n").map(str::trim).filter(|s| !s.is_empty()) {
        let fields = description(stanza)?;
        let name = fields.get("Package").ok_or("Missing Package field")?;
        let version = fields.get("Version").ok_or("Missing Version field")?;
        let exact = format!("{name}@{version}");
        let Some(selector) = selectors.iter().find(|s| *s == name || *s == &exact) else {
            continue;
        };
        matched.insert(selector);
        version_key(version)?;
        if !pkgpod_model::valid_repo(name)
            || name.len() < 2
            || !name.as_bytes()[0].is_ascii_alphabetic()
            || name.ends_with('.')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
            || name.len() + version.len() > 240
            || fields.contains_key("Path")
            || fields.contains_key("File")
        {
            return Err("Expected a canonical CRAN src/contrib filename".into());
        }
        let md5 = fields
            .get("MD5sum")
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("Expected MD5sum in PACKAGES")?
            .to_ascii_lowercase();
        let mut sha256 = None;
        for key in ["SHA256", "SHA256sum"] {
            if let Some(value) = fields.get(key) {
                let hash = value.to_ascii_lowercase();
                if hash.len() != 64
                    || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                    || sha256.as_ref().is_some_and(|prior| prior != &hash)
                {
                    return Err("Invalid or conflicting SHA-256 field in PACKAGES".into());
                }
                sha256 = Some(hash);
            }
        }
        // Emit only fields used by the local R source repository. Keep folded
        // dependency fields intact and never forward a remote download path.
        let mut stanza = String::new();
        for field in FIELDS {
            if let Some(value) = fields.get(field).filter(|v| !v.is_empty()) {
                stanza.push_str(&format!("{field}: {value}\n"));
            }
        }
        stanza.push_str(&format!("MD5sum: {md5}\n"));
        if let Some(hash) = &sha256 {
            stanza.push_str(&format!("SHA256: {hash}\n"));
        }
        selected.push(Package {
            name: name.clone(),
            version: version.clone(),
            stanza,
            sha256,
            path: format!("src/contrib/{name}_{version}.tar.gz"),
            md5,
        });
        if selected.len() > 128 {
            return Err("Select at most 128 R source versions".into());
        }
    }
    if matched.len() != selectors.len() || selected.is_empty() {
        return Err("A selected R package is missing from PACKAGES".into());
    }
    Ok(selected)
}

pub fn proxy_index(mut packages: Vec<Package>) -> Result<Index, String> {
    packages.sort_by(|a, b| a.name.cmp(&b.name));
    if packages.windows(2).any(|p| p[0].name == p[1].name) {
        return Err("Select one indexed version per CRAN proxy package".into());
    }
    let mut listing = String::new();
    for p in packages {
        listing.push_str(&p.stanza);
        listing.push('\n');
    }
    package_index(Index::default(), listing)
}

pub fn verify(package: &Package, bytes: &[u8]) -> Result<(), String> {
    check(package, bytes)?;
    let (path, text) = TarBudget::new().read(MultiGzDecoder::new(bytes), |p| {
        p.split_once('/')
            .is_some_and(|(_, tail)| tail == "DESCRIPTION")
    })?;
    let fields = description(&text)?;
    if path != format!("{}/DESCRIPTION", package.name)
        || fields.get("Package") != Some(&package.name)
        || fields.get("Version") != Some(&package.version)
    {
        return Err("R DESCRIPTION disagrees with PACKAGES".into());
    }
    Ok(())
}

pub fn check(package: &Package, bytes: &[u8]) -> Result<(), String> {
    if let Some(hash) = &package.sha256
        && hex::encode(Sha256::digest(bytes)) != *hash
    {
        return Err(format!("PACKAGES SHA-256 mismatch for {}", package.path));
    }
    if hex::encode(Md5::digest(bytes)) != package.md5 {
        return Err(format!("PACKAGES MD5sum mismatch for {}", package.path));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dcf_selector_keeps_the_declared_checksum() {
        let raw=b"Package: demo\r\nVersion: 1.10\r\nDepends: stats,\r\n   utils\r\nMD5sum: 900150983cd24fb0d6963f7d28e17f72\r\n\r\nPackage: other\r\nVersion: 1.0\r\n";
        let records = select(raw, false, &["demo@1.10".into()]).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, "src/contrib/demo_1.10.tar.gz");
        check(&records[0], b"abc").unwrap();
        assert!(check(&records[0], b"other").is_err());
        assert!(select(raw, false, &["other".into()]).is_err());
        assert!(select(raw, false, &["demo@1.1".into()]).is_err());
    }

    #[test]
    fn proxy_preserves_optional_sha256_and_folded_dependencies() {
        let sha = hex::encode(Sha256::digest(b"abc"));
        let record = format!(
            "Package: demo\nVersion: 1.0\nImports: stats,\n utils\nMD5sum: 900150983cd24fb0d6963f7d28e17f72\nSHA256sum: {sha}\n"
        );
        let names = ["demo".to_owned()];
        let records = select(record.as_bytes(), false, &names).unwrap();
        let index = proxy_index(records).unwrap();
        let text = std::str::from_utf8(&index.assets["src/contrib/PACKAGES"]).unwrap();
        assert!(text.contains("Imports: stats, utils\n"));
        assert!(text.contains(&format!("SHA256: {sha}\n")));
        let selected = select(&index.assets["src/contrib/PACKAGES.gz"], true, &names).unwrap();
        check(&selected[0], b"abc").unwrap();
        let changed = text.replace(&sha, &"0".repeat(64));
        let selected = select(changed.as_bytes(), false, &names).unwrap();
        assert!(check(&selected[0], b"abc").is_err());
        let duplicate = format!("{record}\n{record}");
        assert!(proxy_index(select(duplicate.as_bytes(), false, &names).unwrap()).is_err());
        let conflicting = format!("{record}SHA256: {}\n", "0".repeat(64));
        assert!(select(conflicting.as_bytes(), false, &names).is_err());
    }
}
