// SPDX-License-Identifier: AGPL-3.0-only
//! Produce Sources stanzas without editing or re-signing the maintainer's
//! descriptor. Only the archive Release is signed by the repository key.
use crate::{Package, label};
use md5::Md5;
use pkgpod_model::Entry;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use pkgpod_model::dsc::{self, Descriptor, MAX_DSC, checksums, filename, paragraph, rows};

#[derive(Default)]
pub struct SourceFiles {
    descriptors: BTreeMap<String, String>,
    files: BTreeMap<String, (Entry, String)>,
}

impl SourceFiles {
    /// MD5 is required for Debian's legacy Files field. Authenticate inputs
    /// independently against both the pinned SHA256 and the .dsc SHA256.
    pub fn push(&mut self, mut reader: impl Read, file: &Entry) -> Result<usize, String> {
        let path = &file.path;
        if !path.starts_with("pool/")
            || path.split('/').count() < 3
            || !path.split('/').all(filename)
            || path.ends_with(".deb")
        {
            return Err(format!(
                "Expected pool/COMPONENT/.../NAME for source input {path}"
            ));
        }
        let dsc = path.ends_with(".dsc");
        let mut body = Vec::new();
        let mut sha = Sha256::new();
        let mut md5 = Md5::new();
        let mut size = 0;
        let mut buf = [0; 65536];
        loop {
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            size += n as u64;
            sha.update(&buf[..n]);
            md5.update(&buf[..n]);
            if dsc {
                if size > MAX_DSC as u64 {
                    return Err("Debian descriptor exceeds 1 MiB".into());
                }
                body.extend_from_slice(&buf[..n]);
            }
        }
        if size != file.size || hex::encode(sha.finalize()) != file.sha256 {
            return Err(format!("Source input {path} differs from pinned bytes"));
        }
        let retained = body.capacity() + 3 * path.len() + 256;
        if dsc {
            self.descriptors.insert(
                path.clone(),
                String::from_utf8(body).map_err(|_| "Expected UTF-8 .dsc")?,
            );
        }
        self.files
            .insert(path.clone(), (file.clone(), hex::encode(md5.finalize())));
        Ok(retained)
    }

    pub fn packages(self) -> Result<Vec<Package>, String> {
        let mut used = BTreeSet::new();
        let mut packages = Vec::new();
        for (path, body) in &self.descriptors {
            let (directory, name) = path.rsplit_once('/').ok_or("Missing source directory")?;
            let component = directory.split('/').nth(1).ok_or("Missing component")?;
            if !label(component) {
                return Err("Invalid source component".into());
            }
            let Descriptor {
                clear,
                fields,
                source,
                version,
                mut sums,
                mut legacy,
                ..
            } = dsc::parse(body, directory).map_err(|e| format!("{path}: {e}"))?;
            let (descriptor, _) = &self.files[path];
            sums.insert(name.into(), descriptor.clone());
            let mut files = String::from("Files:\n");
            let mut sha = String::from("Checksums-Sha256:\n");
            for (filename, expected) in sums {
                let (actual, md5) = self
                    .files
                    .get(&expected.path)
                    .ok_or_else(|| format!("Missing source input {}", expected.path))?;
                if actual != &expected {
                    return Err(format!("Mismatched source input {}", expected.path));
                }
                if filename != name
                    && let Some(ref mut old) = legacy
                    && old.remove(&filename) != Some((md5.clone(), actual.size))
                {
                    return Err(format!("Inconsistent Files entry in {path}"));
                }
                used.insert(&actual.path);
                files.push_str(&format!(" {md5} {} {filename}\n", actual.size));
                sha.push_str(&format!(" {} {} {filename}\n", actual.sha256, actual.size));
            }
            if legacy.is_some_and(|v| !v.is_empty()) {
                return Err(format!("Incomplete SHA256 coverage in {path}"));
            }
            let mut metadata = format!("Directory: {directory}\n{files}{sha}");
            // Keep spelling, folding and order of maintainer metadata.
            let mut keep = false;
            for line in clear.lines() {
                if !line.starts_with([' ', '\t']) {
                    keep = line.split_once(':').is_some_and(|(field, _)| {
                        let key = field.to_ascii_lowercase();
                        fields.contains_key(&key)
                            && !matches!(
                                key.as_str(),
                                "package" | "directory" | "filename" | "size" | "md5sum" | "sha256"
                            )
                            && !key.starts_with("checksums-")
                    });
                }
                if keep {
                    metadata.push_str(line);
                    metadata.push('\n');
                }
            }
            packages.push(Package {
                name: source,
                version,
                component: component.into(),
                architecture: "source".into(),
                path: path.clone(),
                size: descriptor.size,
                sha256: descriptor.sha256.clone(),
                fields: metadata,
            });
        }
        if let Some(path) = self.files.keys().find(|p| !used.contains(p)) {
            return Err(format!("Source input {path} has no matching .dsc"));
        }
        Ok(packages)
    }
}

pub(crate) fn listed(text: &str) -> Result<Vec<Entry>, String> {
    let mut fields = paragraph(text)?;
    let directory = fields
        .remove("directory")
        .ok_or("Missing source Directory")?;
    let directory = directory.strip_prefix("./").unwrap_or(&directory);
    if !pkgpod_model::valid_path(directory)
        || directory.split('/').next().is_some_and(|s| s.contains(':'))
        || !directory.split('/').all(filename)
    {
        return Err("Invalid source Directory".into());
    }
    let entries = checksums(&mut fields, directory)?;
    if entries.len() < 2 || entries.keys().filter(|n| n.ends_with(".dsc")).count() != 1 {
        return Err("Expected one descriptor and its source archives".into());
    }
    if let Some(files) = fields.remove("files") {
        let listed = rows(files, 32)?;
        if listed.len() != entries.len()
            || listed
                .iter()
                .any(|(name, (_, size))| entries.get(name).is_none_or(|file| file.size != *size))
        {
            return Err("Sources Files and SHA256 lists disagree".into());
        }
    }
    Ok(entries.into_values().collect())
}
