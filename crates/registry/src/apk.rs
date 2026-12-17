// SPDX-License-Identifier: AGPL-3.0-only
//! Alpine v2 APKINDEX. Adapted from pkgpod's original crates/formats/apk.
use crate::{
    Artifact, Index,
    pkginfo::{self, Info},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::bufread::GzDecoder;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

struct Package<'a> {
    file: &'a Artifact,
    info: Info,
    checksum: String,
}

pub(super) fn member<'a>(
    input: &mut &'a [u8],
    budget: &mut u64,
) -> io::Result<(&'a [u8], Vec<u8>)> {
    let max = (*budget).min(2 << 20);
    let mut decoder = GzDecoder::new(*input);
    let mut bytes = Vec::new();
    decoder.by_ref().take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other("APK control exceeds metadata budget"));
    }
    *budget -= bytes.len() as u64;
    let rest = decoder.into_inner();
    let raw = &input[..input.len() - rest.len()];
    *input = rest;
    Ok((raw, bytes))
}

pub(super) fn metadata(data: &[u8]) -> io::Result<Option<String>> {
    let mut archive = tar::Archive::new(data);
    let mut info = None;
    let mut signature = false;
    for item in archive.entries()?.raw(true) {
        let mut item = item?;
        let path = item.path_bytes();
        if path.starts_with(b".SIGN.") {
            signature = true;
        } else if path == &b".PKGINFO"[..] {
            if info.is_some() || !item.header().entry_type().is_file() || item.size() > 256 << 10 {
                return Err(io::Error::other("expected one .PKGINFO of at most 256 KiB"));
            }
            let mut text = String::new();
            item.read_to_string(&mut text)?;
            info = Some(text);
        }
    }
    if signature == info.is_some() {
        return Err(io::Error::other("expected APK signature or .PKGINFO"));
    }
    Ok(info)
}

fn package<'a>(file: &'a Artifact, budget: &mut u64) -> Result<Package<'a>, String> {
    let mut input = file.data.as_slice();
    if input.starts_with(b"ADB") {
        return Err("only APK v2 is supported".into());
    }
    for _ in 0..2 {
        let (control, bytes) = member(&mut input, budget).map_err(|e| e.to_string())?;
        let Some(text) = metadata(&bytes).map_err(|e| e.to_string())? else {
            continue;
        };
        let info = Info::parse(&text)?;
        let arch = info.get("arch");
        if !arch
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
            || !info.get("pkgver").as_bytes()[0].is_ascii_digit()
        {
            return Err("invalid APK architecture or version".into());
        }
        let hash = info.get("datahash");
        if !input.starts_with(&[0x1f, 0x8b])
            || (!hash.is_empty() && hash != hex::encode(Sha256::digest(input)))
        {
            return Err("missing or inconsistent APK data".into());
        }
        // Q1 is defined by APK v2 over the exact compressed control member.
        let checksum = format!("Q1{}", STANDARD.encode(sha1::Sha1::digest(control)));
        return Ok(Package {
            file,
            info,
            checksum,
        });
    }
    Err("missing APK control".into())
}

pub(super) fn stanza(info: &Info, size: u64, checksum: &str, arch: &str) -> String {
    let mut out = format!(
        "C:{}\nP:{}\nV:{}\nA:{}\nS:{}\n",
        checksum,
        info.get("pkgname"),
        info.get("pkgver"),
        arch,
        size
    );
    for (label, key) in [
        ('I', "size"),
        ('T', "pkgdesc"),
        ('U', "url"),
        ('L', "license"),
        ('o', "origin"),
        ('m', "maintainer"),
        ('t', "builddate"),
        ('c', "commit"),
        ('k', "provider_priority"),
        ('D', "depend"),
        ('p', "provides"),
        ('i', "install_if"),
        ('r', "replaces"),
    ] {
        let value = info.join(key, " ");
        if !value.is_empty() {
            out.push_str(&format!("{label}:{value}\n"));
        }
    }
    out.push('\n');
    out
}

fn index(text: &str) -> io::Result<Vec<u8>> {
    let mut out = pkginfo::archive();
    pkginfo::append(&mut out, "DESCRIPTION", b"pkgpod\n")?;
    pkginfo::append(&mut out, "APKINDEX", text.as_bytes())?;
    pkginfo::finish(out)
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut budget = 64 << 20;
    let mut packages = BTreeMap::new();
    let mut arches = BTreeSet::new();
    for file in files {
        if !file.entry.path.ends_with(".apk") {
            return Err("expected an .apk file".into());
        }
        let pkg = package(file, &mut budget).map_err(|e| format!("{}: {e}", file.entry.path))?;
        let name = format!("{}-{}.apk", pkg.info.get("pkgname"), pkg.info.get("pkgver"));
        let arch = pkg.info.get("arch").to_owned();
        if arch != "noarch" {
            arches.insert(arch.clone());
        }
        // A multi-architecture mirror stores shared noarch packages in
        // each selected tree. Keep every input path but index those bytes
        // once. Distinct payloads for one identity remain ambiguous.
        if let Some(previous) = packages
            .entry(arch)
            .or_insert_with(BTreeMap::new)
            .insert(name, pkg)
            && previous.file.data != file.data
        {
            return Err("duplicate APK package identity".into());
        }
    }
    let common = packages.remove("noarch").unwrap_or_default();
    if !common.is_empty() {
        arches.extend(["x86_64".into(), "aarch64".into()]);
    }
    if arches.is_empty() || arches.len() > 32 {
        return Err("expected 1 to 32 APK architectures".into());
    }
    let mut output = Index::default();
    let mut remaining = 64 << 20;
    for arch in arches {
        // Pick both the checksum and body from one winner per filename.
        let mut selected: BTreeMap<_, _> = common.iter().collect();
        if let Some(specific) = packages.get(&arch) {
            selected.extend(specific);
        }
        let mut text = String::new();
        let mut hashes = BTreeMap::new();
        for (name, pkg) in selected {
            let path = format!("{arch}/{name}");
            let record = stanza(&pkg.info, pkg.file.entry.size, &pkg.checksum, &arch);
            if remaining < record.len() || output.aliases.len() >= 65536 {
                return Err("APK index exceeds metadata budget".into());
            }
            remaining -= record.len();
            text.push_str(&record);
            hashes.insert(path.clone(), pkg.file.entry.sha256.clone());
            if path != pkg.file.entry.path {
                output.aliases.insert(path, pkg.file.entry.path.clone());
            }
        }
        let data = index(&text).map_err(|e| e.to_string())?;
        output.assets.insert(
            format!("{arch}/APKINDEX.pkgpod.json"),
            sidecar(&data, &hashes)?,
        );
        output
            .assets
            .insert(format!("{arch}/APKINDEX.tar.gz"), data);
    }
    Ok(output)
}

/// Q1 covers the control stream only. Bind full object hashes to the exact
/// compressed index so lazy clients can reject mismatched generations.
pub fn sidecar(index: &[u8], hashes: &BTreeMap<String, String>) -> Result<Vec<u8>, String> {
    let digest = hex::encode(Sha256::digest(index));
    serde_json::to_vec(&serde_json::json!({"index_sha256":digest,"files":hashes}))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signature_is_separate_from_control() {
        let mut bytes = Vec::new();
        for (name, value) in [
            (".SIGN.RSA.test", b"sig".as_slice()),
            (".PKGINFO", b"pkgname = demo"),
        ] {
            let mut out = pkginfo::archive();
            pkginfo::append(&mut out, name, value).unwrap();
            bytes.extend(pkginfo::finish(out).unwrap());
        }
        let mut input = bytes.as_slice();
        let mut budget = 4096;
        let (_, sig) = member(&mut input, &mut budget).unwrap();
        assert!(metadata(&sig).unwrap().is_none());
        let (_, control) = member(&mut input, &mut budget).unwrap();
        assert_eq!(metadata(&control).unwrap().unwrap(), "pkgname = demo");
        assert!(input.is_empty());
    }
}
