// SPDX-License-Identifier: AGPL-3.0-only
//! Pacman sync and file databases. Adapted from pkgpod's original crates/formats/arch.
use crate::{
    Artifact, Index,
    pkginfo::{self, Info},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

fn decoder<'a>(data: &'a [u8], path: &str) -> io::Result<Box<dyn Read + 'a>> {
    if path.ends_with(".pkg.tar.zst") {
        let mut d = zstd::stream::read::Decoder::new(data)?;
        d.window_log_max(27)?;
        Ok(Box::new(d))
    } else if path.ends_with(".pkg.tar.gz") {
        Ok(Box::new(flate2::read::GzDecoder::new(data)))
    } else if path.ends_with(".pkg.tar.xz") {
        let stream =
            liblzma::stream::Stream::new_stream_decoder(128 << 20, 0).map_err(io::Error::other)?;
        Ok(Box::new(liblzma::read::XzDecoder::new_stream(data, stream)))
    } else if path.ends_with(".pkg.tar") {
        Ok(Box::new(data))
    } else {
        Err(io::Error::other("expected .pkg.tar[.zst|.xz|.gz]"))
    }
}

fn metadata(file: &Artifact, budget: &mut u64) -> io::Result<(Info, String)> {
    let max = (*budget).min(256 << 20);
    let mut input = decoder(&file.data, &file.entry.path)?.take(max + 1);
    let mut archive = tar::Archive::new(&mut input);
    let mut info = None;
    let mut listing = String::from("%FILES%\n");
    for (n, entry) in archive.entries()?.enumerate() {
        if n >= 100_000 {
            return Err(io::Error::other("too many Arch package entries"));
        }
        let mut entry = entry?;
        let bytes = entry.path_bytes();
        let path = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        let path = path.strip_prefix("./").unwrap_or(path);
        if path == ".PKGINFO" {
            if info.is_some() || !entry.header().entry_type().is_file() || entry.size() > 256 << 10
            {
                return Err(io::Error::other("expected one .PKGINFO of at most 256 KiB"));
            }
            let mut text = String::new();
            entry.read_to_string(&mut text)?;
            if text.len() as u64 != entry.size() {
                return Err(io::Error::other("truncated .PKGINFO"));
            }
            info = Some(Info::parse(&text).map_err(io::Error::other)?);
        } else if !path.starts_with('.') && !path.is_empty() {
            if path.len() > 4096 || path.contains(['\n', '\r', '\0']) || listing.len() > 16 << 20 {
                return Err(io::Error::other("invalid or oversized file list"));
            }
            listing.push_str(path.trim_end_matches('/'));
            if entry.header().entry_type().is_dir() {
                listing.push('/');
            }
            listing.push('\n');
        }
    }
    io::copy(&mut input, &mut io::sink())?;
    if input.limit() == 0 {
        return Err(io::Error::other("Arch package exceeds archive budget"));
    }
    *budget -= max + 1 - input.limit();
    let info = info.ok_or_else(|| io::Error::other("missing .PKGINFO"))?;
    Ok((info, listing))
}

fn description(file: &Artifact, filename: &str, info: &Info, signature: Option<&[u8]>) -> String {
    let mut out = format!(
        "%FILENAME%\n{filename}\n\n%CSIZE%\n{}\n\n%SHA256SUM%\n{}\n\n",
        file.entry.size, file.entry.sha256
    );
    if let Some(bytes) = signature {
        out.push_str(&format!("%PGPSIG%\n{}\n\n", STANDARD.encode(bytes)));
    }
    for (section, key) in [
        ("NAME", "pkgname"),
        ("BASE", "pkgbase"),
        ("VERSION", "pkgver"),
        ("DESC", "pkgdesc"),
        ("GROUPS", "group"),
        ("ISIZE", "size"),
        ("URL", "url"),
        ("LICENSE", "license"),
        ("ARCH", "arch"),
        ("BUILDDATE", "builddate"),
        ("PACKAGER", "packager"),
        ("REPLACES", "replaces"),
        ("CONFLICTS", "conflict"),
        ("PROVIDES", "provides"),
        ("DEPENDS", "depend"),
        ("OPTDEPENDS", "optdepend"),
        ("MAKEDEPENDS", "makedepend"),
        ("CHECKDEPENDS", "checkdepend"),
    ] {
        let value = info.join(key, "\n");
        if !value.is_empty() {
            out.push_str(&format!("%{section}%\n{value}\n\n"));
        }
    }
    out
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut signatures = BTreeMap::new();
    let mut packages = BTreeMap::new();
    for file in files {
        if let Some(key) = file.entry.path.strip_suffix(".sig") {
            if file.data.is_empty() || file.data.len() > 16 << 10 {
                return Err("expected an Arch package signature of at most 16 KiB".into());
            }
            signatures.insert(key, file.data.as_slice());
        } else {
            packages.insert(file.entry.path.as_str(), file);
        }
    }
    // Pacman has one active version of each name in a sync database.
    let mut names = BTreeSet::new();
    let mut db = pkginfo::archive();
    let mut listing = pkginfo::archive();
    let mut budget = 512 << 20;
    for (path, file) in packages {
        let (info, contents) = metadata(file, &mut budget).map_err(|e| format!("{path}: {e}"))?;
        let name = info.get("pkgname");
        if !names.insert(name.to_owned()) {
            return Err(format!("duplicate Arch package name: {name}"));
        }
        let filename = path.rsplit('/').next().unwrap_or_default();
        if !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+@~:".contains(&b))
        {
            return Err("invalid Arch package filename".into());
        }
        let signature = signatures.remove(path);
        if filename != path {
            if index
                .aliases
                .insert(filename.to_owned(), path.to_owned())
                .is_some()
            {
                return Err("duplicate Arch package filename".into());
            }
            if signature.is_some() {
                index
                    .aliases
                    .insert(format!("{filename}.sig"), format!("{path}.sig"));
            }
        }
        let dir = format!("{name}-{}", info.get("pkgver"));
        let desc = description(file, filename, &info, signature);
        for builder in [&mut db, &mut listing] {
            pkginfo::append(builder, &format!("{dir}/desc"), desc.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        pkginfo::append(&mut listing, &format!("{dir}/files"), contents.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if names.is_empty() || !signatures.is_empty() {
        return Err("expected Arch packages with matching optional .sig files".into());
    }
    for (name, builder) in [("pkgpod.db", db), ("pkgpod.files", listing)] {
        index.assets.insert(
            name.into(),
            pkginfo::finish(builder).map_err(|e| e.to_string())?,
        );
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pkginfo_requires_the_last_field_within_the_member_limit() {
        let file = |len: usize, truncate: bool| {
            let mut data = b"pkgname = sample\npkgver = 1.0-1\narch = any\n#".to_vec();
            let end = b"\ndepend = final-library\n";
            data.resize(len - end.len(), b'x');
            data.extend_from_slice(end);
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            tar.append_data(&mut header, ".PKGINFO", data.as_slice())
                .unwrap();
            let mut bytes = tar.into_inner().unwrap();
            if truncate {
                bytes.truncate(512 + len - end.len());
            }
            Artifact {
                entry: pkgpod_model::Entry {
                    path: "sample.pkg.tar".into(),
                    size: bytes.len() as u64,
                    sha256: "0".repeat(64),
                },
                data: bytes,
            }
        };
        let max = 256 << 10;
        let valid = file(max, false);
        let index = build("", &[valid]).unwrap();
        let bytes = &index.assets["pkgpod.db"];
        let mut db = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
        let mut desc = String::new();
        db.entries()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .read_to_string(&mut desc)
            .unwrap();
        assert!(desc.contains("%DEPENDS%\nfinal-library\n"));
        for incomplete in [file(max + 1, false), file(max, true)] {
            assert!(build("", &[incomplete]).is_err());
        }
    }

    #[test]
    fn zstd_and_xz_packages() {
        let mut b = tar::Builder::new(Vec::new());
        let info = b"pkgname = fixture\npkgver = 1.0-1\narch = any\n";
        let mut h = tar::Header::new_gnu();
        h.set_size(info.len() as u64);
        b.append_data(&mut h, ".PKGINFO", info.as_slice()).unwrap();
        let raw = b.into_inner().unwrap();
        let zst = zstd::encode_all(raw.as_slice(), 1).unwrap();
        let mut xz = liblzma::read::XzEncoder::new(raw.as_slice(), 1);
        let mut compressed = Vec::new();
        xz.read_to_end(&mut compressed).unwrap();
        for (suffix, data) in [("zst", zst), ("xz", compressed)] {
            let entry = pkgpod_model::Entry {
                path: format!("test.pkg.tar.{suffix}"),
                size: data.len() as u64,
                sha256: "0".repeat(64),
            };
            let file = Artifact { entry, data };
            assert!(metadata(&file, &mut 256).is_err());
            assert_eq!(
                metadata(&file, &mut 65536).unwrap().0.get("pkgname"),
                "fixture"
            );
        }
    }
}
