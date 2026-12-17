// SPDX-License-Identifier: AGPL-3.0-only
//! Read selected regular files in memory. Never unpack to disk or recurse.
use crate::zip;
use pkgpod_model::{ArchiveMember, valid_path};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{self, Cursor, Read},
    time::{Duration, Instant},
};

const EXPANDED: u64 = 32 << 20;
pub const MAX_ENTRIES: usize = 2048;
pub const TEXT: usize = 64 << 10;

#[derive(Default)]
pub struct Listing {
    pub files: Vec<ArchiveMember>,
    pub truncated: bool,
    pub selected: Option<Vec<u8>>,
}

fn add(list: &mut Listing, path: &str, selected: &str, data: Vec<u8>) -> io::Result<()> {
    let path = path.strip_prefix("./").unwrap_or(path);
    if !valid_path(path) {
        return Err(io::Error::other("invalid member name"));
    }
    list.files.push(ArchiveMember {
        path: path.to_owned(),
        size: data.len() as u64,
        sha256: hex::encode(Sha256::digest(&data)),
    });
    if path == selected {
        list.selected = Some(data);
    }
    Ok(())
}

fn tar_data<'a>(data: &'a [u8], name: &str) -> io::Result<Box<dyn Read + 'a>> {
    if name.ends_with(".gz") || name.ends_with(".tgz") || name.ends_with(".crate") {
        Ok(Box::new(flate2::read::GzDecoder::new(data)))
    } else if name.ends_with(".xz") {
        let stream =
            liblzma::stream::Stream::new_stream_decoder(64 << 20, 0).map_err(io::Error::other)?;
        Ok(Box::new(liblzma::read::XzDecoder::new_stream(data, stream)))
    } else if name.ends_with(".zst") {
        let mut decoder = zstd::stream::read::Decoder::new(data)?;
        decoder.window_log_max(25)?;
        Ok(Box::new(decoder))
    } else if name.ends_with(".bz2") {
        Ok(Box::new(bzip2::read::BzDecoder::new(data)))
    } else if name.ends_with(".tar") {
        Ok(Box::new(data))
    } else {
        Err(io::Error::other("unsupported tar codec"))
    }
}

fn tar_files(data: &[u8], name: &str, selected: &str, deadline: Instant) -> io::Result<Listing> {
    let mut list = Listing::default();
    let mut remaining = EXPANDED;
    let mut archive = tar::Archive::new(tar_data(data, name)?.take(EXPANDED + 1));
    for (i, entry) in archive.entries()?.enumerate() {
        if i >= MAX_ENTRIES || Instant::now() > deadline {
            list.truncated = true;
            break;
        }
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            list.truncated = true;
            continue;
        }
        if entry.size() > remaining {
            list.truncated = true;
            break;
        }
        remaining -= entry.size();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if bytes.len() as u64 != entry.size() {
            return Err(io::Error::other("short tar entry"));
        }
        let path = entry.path_bytes();
        add(
            &mut list,
            std::str::from_utf8(&path).map_err(io::Error::other)?,
            selected,
            bytes,
        )?;
    }
    Ok(list)
}

fn debian(data: &[u8], selected: &str, deadline: Instant) -> io::Result<Listing> {
    let mut archive = ar::Archive::new(data);
    let mut control = false;
    for index in 0..64 {
        let Some(entry) = archive.next_entry() else {
            break;
        };
        let mut entry = entry?;
        let name = std::str::from_utf8(entry.header().identifier())
            .map_err(io::Error::other)?
            .to_owned();
        if index == 0 {
            let mut version = [0; 4];
            if name != "debian-binary"
                || entry.read_exact(&mut version).is_err()
                || version != *b"2.0\n"
            {
                return Err(io::Error::other("invalid Debian package"));
            }
        } else if name.starts_with("control.tar") {
            control = true;
        } else if name.starts_with("data.tar") && control {
            let mut input = Vec::new();
            entry.read_to_end(&mut input)?;
            return tar_files(&input, &name, selected, deadline);
        }
    }
    Err(io::Error::other("Debian package has no data archive"))
}

pub fn inspect(data: &[u8], path: &str, selected: &str) -> io::Result<Option<Listing>> {
    let name = path.to_ascii_lowercase();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut list = if [".zip", ".whl", ".jar", ".nupkg", ".war", ".aar"]
        .iter()
        .any(|s| name.ends_with(s))
    {
        let mut list = Listing::default();
        let mut remaining = EXPANDED;
        let members = zip::directory(&mut Cursor::new(data), MAX_ENTRIES as u64, true)
            .map_err(io::Error::other)?;
        for (i, entry) in members.into_iter().enumerate() {
            if i >= MAX_ENTRIES || Instant::now() > deadline || entry.size > remaining {
                list.truncated = true;
                break;
            }
            if entry.name.ends_with('/') {
                continue;
            }
            if entry.encrypted() || !matches!(entry.method, 0 | 8) {
                list.truncated = true;
                continue;
            }
            let bytes = zip::read(data, &entry, remaining).map_err(io::Error::other)?;
            remaining -= entry.size;
            add(&mut list, &entry.name, selected, bytes)?;
        }
        list
    } else if name.ends_with(".deb") || name.ends_with(".udeb") {
        debian(data, selected, deadline)?
    } else if [
        ".tar", ".tgz", ".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2", ".crate",
    ]
    .iter()
    .any(|s| name.ends_with(s))
    {
        tar_files(data, &name, selected, deadline)?
    } else {
        return Ok(None);
    };
    list.files.sort_by(|a, b| a.path.cmp(&b.path));
    if list.files.windows(2).any(|w| w[0].path == w[1].path) {
        return Err(io::Error::other("duplicate member name"));
    }
    Ok(Some(list))
}

/// Keep the manifest in a namespace separate from the repository tree.
pub fn bundle(manifest: &[u8], files: &[(String, Vec<u8>)]) -> io::Result<Vec<u8>> {
    let paths: BTreeSet<_> = files.iter().map(|(name, _)| name.as_str()).collect();
    if paths.len() != files.len()
        || paths.iter().any(|name| {
            !valid_path(name)
                || name
                    .match_indices('/')
                    .any(|(at, _)| paths.contains(&name[..at]))
        })
    {
        return Err(io::Error::other("ambiguous archive paths"));
    }
    let mut output = tar::Builder::new(Vec::new());
    for (path, bytes) in std::iter::once(("MANIFEST.json".to_owned(), manifest)).chain(
        files
            .iter()
            .map(|(name, data)| (format!("files/{name}"), data.as_slice())),
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mtime(0);
        header.set_mode(0o644);
        output.append_data(&mut header, path, bytes)?;
    }
    output.into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkginfo;

    #[test]
    fn reads_regular_members_without_unpacking() {
        let mut archive = pkginfo::archive();
        pkginfo::append(&mut archive, "package/test.txt", b"first").unwrap();
        let data = pkginfo::finish(archive).unwrap();
        for name in ["release.tgz", "demo.tar.gz", "pkg.crate"] {
            let listing = inspect(&data, name, "package/test.txt").unwrap().unwrap();
            assert_eq!(listing.selected.unwrap(), b"first");
            assert_eq!(listing.files[0].size, 5);
        }
        let mut data_pkg = Vec::new();
        {
            let mut builder = ar::Builder::new(&mut data_pkg);
            for (name, bytes) in [
                ("debian-binary", b"2.0\n".as_slice()),
                ("control.tar.gz", data.as_slice()),
                ("data.tar.gz", data.as_slice()),
            ] {
                builder
                    .append(
                        &ar::Header::new(name.as_bytes().to_vec(), bytes.len() as u64),
                        bytes,
                    )
                    .unwrap();
            }
        }
        let listing = inspect(&data_pkg, "pool/app.deb", "package/test.txt")
            .unwrap()
            .unwrap();
        assert_eq!(listing.selected.unwrap(), b"first");
    }

    #[test]
    fn tar_manifest_and_selection_are_distinct() {
        let files = [
            ("MANIFEST.json".into(), b"original".to_vec()),
            ("nested/file.txt".into(), b"hello".to_vec()),
        ];
        let raw = bundle(b"{}", &files).unwrap();
        assert_eq!(bundle(b"{}", &files).unwrap(), raw);
        let listing = inspect(&raw, "selection.tar", "files/MANIFEST.json")
            .unwrap()
            .unwrap();
        assert_eq!(listing.selected.unwrap(), b"original");
        assert_eq!(listing.files.len(), 3);
        assert!(bundle(b"{}", &[("a".into(), vec![]), ("a/b".into(), vec![])]).is_err());
    }
}
