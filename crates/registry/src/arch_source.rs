// SPDX-License-Identifier: AGPL-3.0-only
//! Pacman mirrors must agree on every package description in both indexes.
//! Preserve the index bytes for pacman. Only packages and package signatures
//! become editable files when the user forks a pinned mirror version.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use pkgpod_model::{Entry, valid_path};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

#[derive(Debug)]
pub struct Package {
    name: String,
    pub entry: Entry,
    pub signature: Option<Vec<u8>>,
}

fn description(text: &str, directory: &str) -> Result<Package, String> {
    let mut fields = BTreeMap::new();
    for section in text.trim_end().split("\n\n") {
        let (key, value) = section.split_once('\n').ok_or("invalid Arch descriptor")?;
        if fields.insert(key, value).is_some() {
            return Err(format!("duplicate Arch field {key}"));
        }
    }
    let get = |name: &str| {
        fields
            .get(name)
            .copied()
            .ok_or_else(|| format!("missing Arch {name}"))
    };
    let path = get("%FILENAME%")?;
    let sha256 = get("%SHA256SUM%")?;
    let size = get("%CSIZE%")?
        .parse::<u64>()
        .map_err(|_| "invalid Arch package size")?;
    if directory != format!("{}-{}", get("%NAME%")?, get("%VERSION%")?)
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+@~:".contains(&b))
        || ![".pkg.tar.zst", ".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar"]
            .iter()
            .any(|suffix| path.ends_with(suffix))
        || size == 0
        || size > 256 << 20
        || sha256.len() != 64
        || !sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!("invalid Arch package record in {directory}"));
    }
    let signature = fields
        .get("%PGPSIG%")
        .map(|data| {
            STANDARD
                .decode(data)
                .ok()
                .filter(|s| (1..=16384).contains(&s.len()))
                .ok_or("invalid Arch package signature")
        })
        .transpose()?;
    Ok(Package {
        name: get("%NAME%")?.to_owned(),
        entry: Entry {
            path: path.to_owned(),
            sha256: sha256.to_ascii_lowercase(),
            size,
        },
        signature,
    })
}

fn decoder(data: &[u8]) -> io::Result<Box<dyn Read + '_>> {
    if data.starts_with(&[0x1f, 0x8b]) {
        Ok(Box::new(flate2::read::MultiGzDecoder::new(data)))
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut d = zstd::stream::read::Decoder::new(data)?;
        d.window_log_max(27)?;
        Ok(Box::new(d))
    } else if data.starts_with(b"\xfd7zXZ\0") {
        let stream =
            liblzma::stream::Stream::new_stream_decoder(128 << 20, 0).map_err(io::Error::other)?;
        Ok(Box::new(liblzma::read::XzDecoder::new_stream(data, stream)))
    } else {
        Ok(Box::new(data))
    }
}

#[derive(Default)]
struct Index {
    descriptions: BTreeMap<String, [u8; 32]>,
    packages: Vec<Package>,
}

fn read(data: &[u8], listing: bool) -> io::Result<Index> {
    let mut input = decoder(data)?.take((256 << 20) + 1);
    let mut index = Index::default();
    let mut files = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut filenames = BTreeSet::new();
    for (n, item) in tar::Archive::new(&mut input).entries()?.enumerate() {
        let mut item = item?;
        if n >= 40_000 {
            return Err(io::Error::other("too many Arch database records"));
        }
        if item.header().entry_type().is_dir() {
            continue;
        }
        let raw = item.path_bytes();
        let path = std::str::from_utf8(&raw)
            .map_err(io::Error::other)?
            .trim_start_matches("./");
        let (directory, kind) = path
            .split_once('/')
            .ok_or_else(|| io::Error::other("invalid Arch database path"))?;
        if !valid_path(directory) || !item.header().entry_type().is_file() {
            return Err(io::Error::other("invalid Arch database entry"));
        }
        let dir = directory.to_owned();
        match kind {
            "desc" if item.size() <= 256 << 10 && index.packages.len() < 10_000 => {
                let mut text = String::new();
                item.read_to_string(&mut text)?;
                let pkg = description(&text, &dir).map_err(io::Error::other)?;
                if !names.insert(pkg.name.clone())
                    || !filenames.insert(pkg.entry.path.clone())
                    || index
                        .descriptions
                        .insert(dir, Sha256::digest(text).into())
                        .is_some()
                {
                    return Err(io::Error::other(
                        "duplicate Arch descriptor or package filename",
                    ));
                }
                index.packages.push(pkg);
            }
            "files" if listing && files.insert(dir) => {
                let mut header = [0; 8];
                item.read_exact(&mut header)?;
                if &header != b"%FILES%\n" {
                    return Err(io::Error::other("invalid Arch file list"));
                }
            }
            _ => {
                return Err(io::Error::other(
                    "unexpected or oversized Arch database entry",
                ));
            }
        }
    }
    // Finish the decoder even after tar's end marker, including gzip's CRC.
    let mut buf = [0; 8192];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Err(io::Error::other("unexpected data after Arch database"));
        }
    }
    if input.limit() == 0
        || index.packages.is_empty()
        || (listing && !index.descriptions.keys().eq(files.iter()))
    {
        return Err(io::Error::other(
            "empty, incomplete or oversized Arch database",
        ));
    }
    Ok(index)
}

pub fn packages(db: &[u8], files: &[u8]) -> Result<Vec<Package>, String> {
    let db = read(db, false).map_err(|e| format!("Arch .db: {e}"))?;
    let listing = read(files, true).map_err(|e| format!("Arch .files: {e}"))?;
    if db.descriptions != listing.descriptions {
        return Err("Arch .db and .files describe different packages".into());
    }
    Ok(db.packages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkginfo;

    fn index(listing: bool, version: u8, hash: &str) -> Vec<u8> {
        let mut archive = pkginfo::archive();
        let dir = format!("sample-{version}-1");
        let desc = format!(
            "%FILENAME%\n{dir}-any.pkg.tar.zst\n\n%NAME%\nsample\n\n%VERSION%\n{version}-1\n\n%CSIZE%\n108\n\n%SHA256SUM%\n{hash}\n\n%PGPSIG%\nYWJj\n\n"
        );
        pkginfo::append(&mut archive, &format!("{dir}/desc"), desc.as_bytes()).unwrap();
        if listing {
            pkginfo::append(&mut archive, &format!("{dir}/files"), b"%FILES%\nusr/\n").unwrap();
        }
        pkginfo::finish(archive).unwrap()
    }

    #[test]
    fn pacman_indexes_require_identical_descriptors_and_complete_archives() {
        let hash = "12".repeat(32);
        let db = index(false, 1, &hash);
        let files = index(true, 1, &hash);
        let items = packages(&db, &files).unwrap();
        assert_eq!(items[0].entry.path, "sample-1-1-any.pkg.tar.zst");
        assert_eq!(items[0].signature.as_deref(), Some(b"abc".as_slice()));
        assert!(packages(&db, &db).is_err());
        assert!(packages(&db, &index(true, 2, &hash)).is_err());
        assert!(packages(&db, &index(true, 1, &"34".repeat(32))).is_err());
        assert!(packages(&db, &files[..files.len() - 1]).is_err());
        assert!(packages(&index(false, 1, "bad"), &index(true, 1, "bad")).is_err());
    }
}
