// SPDX-License-Identifier: AGPL-3.0-only
//! Shared .PKGINFO and database archive support for Arch and Alpine.
//! Adapted from pkgpod's original crates/formats/{apk,arch}.
use flate2::{Compression, write::GzEncoder};
use std::{collections::BTreeMap, io};

#[derive(Default)]
pub(crate) struct Info(BTreeMap<String, Vec<String>>);

impl Info {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut info = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or("invalid .PKGINFO field")?;
            let value = value.trim();
            if value.contains(['\0', '\r']) {
                return Err("invalid .PKGINFO value".into());
            }
            info.0
                .entry(key.trim().to_owned())
                .or_default()
                .push(value.to_owned());
        }
        for key in ["pkgname", "pkgver", "arch"] {
            let value = info.get(key);
            if value.is_empty()
                || value.len() > 200
                || value.starts_with(['-', '.'])
                || info.0[key].len() != 1
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"+-_.@:~".contains(&c))
            {
                return Err(format!("invalid .PKGINFO {key}"));
            }
        }
        Ok(info)
    }

    pub(crate) fn get(&self, key: &str) -> &str {
        self.0
            .get(key)
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or_default()
    }

    pub(crate) fn join(&self, key: &str, sep: &str) -> String {
        self.0.get(key).map(|v| v.join(sep)).unwrap_or_default()
    }
}

pub(crate) type Archive = tar::Builder<GzEncoder<Vec<u8>>>;

pub(crate) fn archive() -> Archive {
    tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()))
}

pub(crate) fn append(out: &mut Archive, path: &str, data: &[u8]) -> io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    out.append_data(&mut header, path, data)
}

pub(crate) fn finish(out: Archive) -> io::Result<Vec<u8>> {
    out.into_inner()?.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_dependency_and_unique_identity() {
        let info = "pkgname = lib\npkgver = 1.0-1\narch = any\ndepend = liba>=1\ndepend = libb";
        assert_eq!(
            Info::parse(info).unwrap().join("depend", " "),
            "liba>=1 libb"
        );
        assert!(Info::parse(&format!("{info}\narch = any")).is_err());
    }
}
