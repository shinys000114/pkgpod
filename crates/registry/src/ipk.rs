// SPDX-License-Identifier: AGPL-3.0-only
//! opkg Packages feeds for OpenWrt and ar-style IPKs. Adapted from
//! pkgpod's original crates/formats/ipk.
use crate::{Artifact, Index, npm::tar_metadata};
use flate2::{Compression, write::GzEncoder};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
};

fn ar_control(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut archive = ar::Archive::new(data);
    let mut control = None;
    let mut members = 0;
    while let Some(entry) = archive.next_entry() {
        let mut entry = entry?;
        members += 1;
        if members > 32 {
            return Err(io::Error::other("too many IPK members"));
        }
        if entry.header().identifier() == b"control.tar.gz" {
            if control.is_some() || entry.header().size() > 1 << 20 {
                return Err(io::Error::other(
                    "expected one control.tar.gz of at most 1 MiB",
                ));
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            control = Some(bytes);
        }
    }
    control.ok_or_else(|| io::Error::other("missing control.tar.gz"))
}

fn control(data: &[u8], budget: &mut u64) -> io::Result<String> {
    let inner = if data.starts_with(b"!<arch>\n") {
        ar_control(data)?
    } else {
        tar_metadata(data, budget, |name| name == "control.tar.gz")?
    };
    // One gzip-compressed control archive per IPK. Limit auxiliary
    // control scripts as well as the control paragraph itself.
    let mut inner_budget = (*budget).min(4 << 20);
    let before = inner_budget;
    let raw = tar_metadata(&inner, &mut inner_budget, |path| path == "control")?;
    *budget -= before - inner_budget;
    String::from_utf8(raw).map_err(io::Error::other)
}

fn paragraph(text: &str) -> Result<Vec<(&str, String)>, String> {
    let mut fields: Vec<(&str, String)> = Vec::new();
    let mut names = BTreeSet::new();
    for line in text.trim_end().lines() {
        if line.is_empty() || line.contains(['\r', '\0']) {
            return Err("expected a single IPK control paragraph".into());
        }
        if line.starts_with([' ', '\t']) {
            let (_, value) = fields.last_mut().ok_or("unexpected IPK continuation")?;
            value.push('\n');
            value.push_str(line);
        } else {
            let (name, value) = line.split_once(':').ok_or("invalid IPK control field")?;
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || !names.insert(name.to_ascii_lowercase())
            {
                return Err("duplicate or invalid IPK field".into());
            }
            fields.push((name, value.trim().to_owned()));
        }
    }
    Ok(fields)
}

fn stanza(text: &str, file: &Artifact) -> Result<(String, String), String> {
    let fields = paragraph(text)?;
    let required = |key: &str| {
        fields
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, v)| v.as_str())
            .filter(|v| {
                !v.is_empty()
                    && v.len() <= 200
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".+_-~:".contains(&b))
            })
            .ok_or_else(|| format!("missing or invalid IPK {key}"))
    };
    let name = required("Package")?;
    let version = required("Version")?;
    let arch = required("Architecture")?;
    let version = version.split_once(':').map_or(version, |(_, v)| v);
    let filename = format!("{name}_{version}_{arch}.ipk");
    let mut out = String::new();
    let mut description = None;
    for (name, value) in fields {
        match name.to_ascii_lowercase().as_str() {
            "filename" | "size" | "md5sum" | "sha1sum" | "sha256sum" => (),
            "description" => description = Some(value),
            _ => out.push_str(&format!("{name}: {value}\n")),
        }
    }
    out.push_str(&format!(
        "Filename: {filename}\nSize: {}\nSHA256sum: {}\n",
        file.entry.size, file.entry.sha256
    ));
    if let Some(description) = description {
        out.push_str(&format!("Description: {description}\n"));
    }
    out.push('\n');
    Ok((filename, out))
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut packages = String::new();
    let mut names = BTreeSet::new();
    let mut budget = 512 << 20;
    for file in files {
        if !file.entry.path.ends_with(".ipk") {
            return Err("expected an .ipk file".into());
        }
        let text =
            control(&file.data, &mut budget).map_err(|e| format!("{}: {e}", file.entry.path))?;
        let (name, record) = stanza(&text, file)?;
        if !names.insert(name.clone()) {
            return Err("duplicate IPK filename".into());
        }
        if packages.len() + record.len() > 32 << 20 {
            return Err("IPK index exceeds metadata budget".into());
        }
        if name != file.entry.path {
            index.aliases.insert(name, file.entry.path.clone());
        }
        packages.push_str(&record);
    }
    if packages.is_empty() {
        return Err("expected at least one IPK package".into());
    }
    index
        .assets
        .insert("Packages.gz".into(), gzip(packages.as_bytes())?);
    index
        .assets
        .insert("Packages".into(), packages.into_bytes());
    Ok(index)
}

/// Keep the exact plain index, including its line endings, for opkg signature verification.
pub fn gzip(packages: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = GzEncoder::new(Vec::new(), Compression::default());
    output.write_all(packages).map_err(|e| e.to_string())?;
    output.finish().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ar_package_and_multiline_description() {
        let mut control = crate::pkginfo::archive();
        let text =
            "Package: demo\nVersion: 2:1-r1\nArchitecture: all\nDescription: first\n second\n";
        crate::pkginfo::append(&mut control, "control", text.as_bytes()).unwrap();
        let data = crate::pkginfo::finish(control).unwrap();
        let mut builder = ar::Builder::new(Vec::new());
        builder
            .append(
                &ar::Header::new(b"control.tar.gz".to_vec(), data.len() as u64),
                data.as_slice(),
            )
            .unwrap();
        let raw = builder.into_inner().unwrap();
        assert_eq!(super::control(&raw, &mut 65536).unwrap(), text);
        assert!(super::control(&raw, &mut 128).is_err());
        assert_eq!(paragraph(text).unwrap().last().unwrap().1, "first\n second");
        assert!(paragraph("Package: a\n\nPackage: b").is_err());
    }
}
