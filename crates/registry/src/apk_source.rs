// SPDX-License-Identifier: AGPL-3.0-only
//! Eager mirrors of pkgpod-generated Alpine v2 indexes. Q1 covers only the
//! gzip control member. The embedded datahash covers the remaining payload.
//! Neither checksum authenticates the origin of this unsigned format.

use crate::{apk, pkginfo::Info};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::bufread::GzDecoder;
use pkgpod_model::Entry;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};

const MAX_INDEX: u64 = 64 << 20;
const MAX_PACKAGE: u64 = 128 << 20;
const MAX_FILES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub checksum: String,
    stanza_hash: [u8; 32],
}

fn unpack(data: &[u8]) -> io::Result<String> {
    let bad = || io::Error::other("expected a pkgpod APKINDEX.tar.gz");
    let mut source = GzDecoder::new(data).take(MAX_INDEX + 4096);
    let mut text = String::new();
    {
        let mut tar = tar::Archive::new(&mut source);
        let mut entries = tar.entries()?.raw(true);
        for wanted in ["DESCRIPTION", "APKINDEX"] {
            let mut entry = entries.next().ok_or_else(bad)??;
            if !entry.header().entry_type().is_file() || entry.path_bytes() != wanted.as_bytes() {
                return Err(bad());
            }
            let size = entry.size();
            if wanted == "DESCRIPTION" {
                if size != 7 {
                    return Err(bad());
                }
                let mut label = [0; 7];
                entry.read_exact(&mut label)?;
                if label != *b"pkgpod\n" {
                    return Err(bad());
                }
            } else {
                if size == 0 || size > MAX_INDEX {
                    return Err(bad());
                }
                entry.read_to_string(&mut text)?;
                if text.len() as u64 != size {
                    return Err(bad());
                }
            }
        }
        if entries.next().is_some() {
            return Err(bad());
        }
    }
    // The tar iterator consumes the first end block. Consume the second one
    // and the gzip trailer to verify the CRC and reject additional members.
    let mut end = [0; 512];
    source.read_exact(&mut end)?;
    if end != [0; 512]
        || source.read(&mut end)? != 0
        || source.limit() == 0
        || !source.into_inner().into_inner().is_empty()
    {
        return Err(bad());
    }
    Ok(text)
}

fn atom(value: &str) -> bool {
    (1..=200).contains(&value.len())
        && !value.starts_with(['-', '.'])
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-_.@:~".contains(&b))
}

fn record(raw: &str, arch: &str) -> Result<Package, String> {
    // The hosted compiler writes these five identity fields in fixed order.
    let mut lines = raw.split('\n');
    let mut field = |prefix: &str| {
        lines
            .next()
            .and_then(|v| v.strip_prefix(prefix))
            .ok_or("invalid APKINDEX identity fields")
    };
    let checksum = field("C:")?;
    let name = field("P:")?;
    let version = field("V:")?;
    let target = field("A:")?;
    let size = field("S:")?
        .parse::<u64>()
        .map_err(|_| "invalid APKINDEX size")?;
    if !atom(name)
        || !atom(version)
        || !version.as_bytes()[0].is_ascii_digit()
        || target != arch
        || size == 0
        || size > MAX_PACKAGE
    {
        return Err("invalid APK package name, version, architecture or size".into());
    }
    if checksum.len() != 30
        || !checksum.starts_with("Q1")
        || !STANDARD.decode(&checksum[2..]).is_ok_and(|v| v.len() == 20)
    {
        return Err("expected APK v2 Q1 checksum".into());
    }
    let mut seen = [false; 128];
    for line in lines {
        let [key, b':', ..] = line.as_bytes() else {
            return Err("invalid APKINDEX field".into());
        };
        if !b"ITULomtckDpir".contains(key) || std::mem::replace(&mut seen[*key as usize], true) {
            return Err("unexpected or duplicated APKINDEX field".into());
        }
    }
    let path = format!("{arch}/{name}-{version}.apk");
    if !pkgpod_model::valid_path(&path) {
        return Err("invalid APKINDEX path".into());
    }
    Ok(Package {
        name: name.into(),
        path,
        size,
        checksum: checksum.into(),
        stanza_hash: Sha256::digest(raw.as_bytes()).into(),
    })
}

pub fn index(data: &[u8], arch: &str) -> Result<Vec<Package>, String> {
    if data.len() as u64 > MAX_INDEX
        || arch.is_empty()
        || arch.len() > 64
        || !arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("invalid APK index size or architecture".into());
    }
    let text = unpack(data).map_err(|e| e.to_string())?;
    let mut packages = BTreeMap::new();
    for raw in text
        .strip_suffix("\n\n")
        .ok_or("truncated APKINDEX")?
        .split("\n\n")
    {
        if packages.len() >= MAX_FILES {
            return Err("APKINDEX exceeds 10000 packages".into());
        }
        let pkg = record(raw, arch)?;
        if packages.insert(pkg.path.clone(), pkg).is_some() {
            return Err("duplicate APKINDEX download path".into());
        }
    }
    Ok(packages.into_values().collect())
}

/// Validate the compressed control bytes, data, and exact hosted stanza
/// before accepting a whole-archive SHA-256 for the local object store.
pub fn verify(pkg: &Package, data: &[u8]) -> Result<Entry, String> {
    if data.len() as u64 != pkg.size || pkg.size > MAX_PACKAGE {
        return Err("APK body does not match indexed size".into());
    }
    let (arch, _) = pkg.path.split_once('/').ok_or("invalid APK path")?;
    let mut input = data;
    let mut budget = 4 << 20;
    for _ in 0..2 {
        let (raw, control) = apk::member(&mut input, &mut budget).map_err(|e| e.to_string())?;
        let Some(metadata) = apk::metadata(&control).map_err(|e| e.to_string())? else {
            continue;
        };
        let checksum = format!("Q1{}", STANDARD.encode(sha1::Sha1::digest(raw)));
        if checksum != pkg.checksum {
            return Err("APK control checksum mismatch".into());
        }
        let info = Info::parse(&metadata)?;
        if !input.starts_with(&[0x1f, 0x8b])
            || info.join("datahash", " ") != hex::encode(Sha256::digest(input))
        {
            return Err("missing or inconsistent APK datahash".into());
        }
        if info.get("pkgname") != pkg.name
            || ![arch, "noarch"].contains(&info.get("arch"))
            || format!("{arch}/{}-{}.apk", pkg.name, info.get("pkgver")) != pkg.path
        {
            return Err("APK identity does not match index".into());
        }
        let stanza = apk::stanza(&info, pkg.size, &checksum, arch);
        let hash: [u8; 32] = Sha256::digest(stanza.trim_end_matches('\n').as_bytes()).into();
        if hash != pkg.stanza_hash {
            return Err("APK metadata does not match index".into());
        }
        return Ok(Entry {
            path: pkg.path.clone(),
            size: pkg.size,
            sha256: hex::encode(Sha256::digest(data)),
        });
    }
    Err("missing APK v2 control member".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, pkginfo};

    fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = pkginfo::archive();
        for (path, data) in files {
            pkginfo::append(&mut out, path, data).unwrap();
        }
        pkginfo::finish(out).unwrap()
    }

    fn apk(arch: &str, body: &[u8], hash: bool) -> Artifact {
        let payload = tar(&[("usr/share/test", body)]);
        let mut text =
            format!("pkgname = demo\npkgver = 1.0-r0\narch = {arch}\ndepend = lib-test\n");
        if hash {
            text.push_str(&format!(
                "datahash = {}\n",
                hex::encode(Sha256::digest(&payload))
            ));
        }
        let mut data = tar(&[(".SIGN.RSA.local", b"signature")]);
        data.extend(tar(&[(".PKGINFO", text.as_bytes())]));
        data.extend(payload);
        Artifact {
            entry: Entry {
                path: format!("{arch}.apk"),
                size: data.len() as u64,
                sha256: hex::encode(Sha256::digest(&data)),
            },
            data,
        }
    }

    fn archive(text: &str) -> Vec<u8> {
        tar(&[("DESCRIPTION", b"pkgpod\n"), ("APKINDEX", text.as_bytes())])
    }

    #[test]
    fn specific_and_noarch_have_one_hydratable_winner_per_path() {
        let files = [
            apk("x86_64", b"native", true),
            apk("noarch", b"portable", true),
        ];
        let hosted = apk::build("", &files).unwrap();
        for (arch, file) in [("x86_64", &files[0]), ("aarch64", &files[1])] {
            let raw = &hosted.assets[&format!("{arch}/APKINDEX.tar.gz")];
            let parsed = index(raw, arch).unwrap();
            assert_eq!(parsed.len(), 1);
            let pkg = &parsed[0];
            assert_eq!(pkg.path, format!("{arch}/demo-1.0-r0.apk"));
            assert_eq!(verify(pkg, &file.data).unwrap().sha256, file.entry.sha256);
            let mut changed = file.data.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(verify(pkg, &changed).unwrap_err().contains("datahash"));
            let mut control = file.data.as_slice();
            apk::member(&mut control, &mut 1_000_000).unwrap();
            let mut changed = file.data.clone();
            // Change only the gzip mtime. The uncompressed control is identical.
            changed[file.data.len() - control.len() + 4] ^= 1;
            assert!(
                verify(pkg, &changed)
                    .unwrap_err()
                    .contains("control checksum")
            );
        }
    }

    #[test]
    fn rejects_conflicts_and_metadata_mismatches() {
        let files = [apk("x86_64", b"native", true)];
        let hosted = apk::build("", &files).unwrap();
        let raw = &hosted.assets["x86_64/APKINDEX.tar.gz"];
        let text = unpack(raw).unwrap();
        let conflict = text.replace("D:lib-test", "D:other");
        assert!(index(&archive(&format!("{text}{conflict}")), "x86_64").is_err());
        let pkg = index(&archive(&conflict), "x86_64").unwrap();
        assert!(verify(&pkg[0], &files[0].data).is_err());
        assert!(index(raw, "aarch64").is_err());
        assert!(index(&raw[..raw.len() - 1], "x86_64").is_err());
        assert!(index(&archive(&text.replace("P:demo", "P:bad/name")), "x86_64").is_err());
        assert!(index(&archive(&text.replace("C:Q1", "C:Q2")), "x86_64").is_err());
    }

    #[test]
    fn requires_datahash_to_accept_payloads() {
        let files = [apk("x86_64", b"native", false)];
        let hosted = apk::build("", &files).unwrap();
        let packages = index(&hosted.assets["x86_64/APKINDEX.tar.gz"], "x86_64").unwrap();
        assert!(
            verify(&packages[0], &files[0].data)
                .unwrap_err()
                .contains("datahash")
        );
    }
}
