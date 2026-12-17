// SPDX-License-Identifier: AGPL-3.0-only
//! Hosted Debian packages and unsigned APT metadata. The caller signs the
//! exact bytes of dists/<suite>/Release and publishes the whole tree at once.

mod archive;
mod index;
mod source;
pub use source::SourceFiles;
#[cfg(test)]
mod tests;
pub mod upstream;
mod version;

pub use index::{OUTPUT_LIMIT, build, build_bounded, build_with_policy};
pub use version::compare as compare_versions;

use std::collections::BTreeSet;
use std::io::Read;

#[derive(Clone, Debug)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub component: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    fields: String,
}

impl Package {
    /// Approximate retained memory of the parsed record, excluding the
    /// package body, which has already been consumed by the streaming reader.
    pub fn metadata_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.name.capacity()
            + self.version.capacity()
            + self.architecture.capacity()
            + self.component.capacity()
            + self.path.capacity()
            + self.sha256.capacity()
            + self.fields.capacity()
    }

    /// Inspect one package in a single pass. The Filename comes from the
    /// actual repository path, which can differ from a dpkg-generated name.
    pub fn read(input: impl Read, path: &str, component: &str) -> Result<Self, String> {
        if !label(component) {
            return Err("invalid APT component".into());
        }
        if !path.starts_with("pool/")
            || !path.ends_with(".deb")
            || path.len() > 4096
            || !path.split('/').all(|s| {
                !matches!(s, "" | "." | "..")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+-.:_~".contains(&b))
            })
        {
            return Err("expected a relative pool/...deb path".into());
        }
        let (text, sha256, size) = archive::inspect(input).map_err(|e| format!("{path}: {e}"))?;
        let mut package = Self {
            name: String::new(),
            version: String::new(),
            architecture: String::new(),
            component: component.into(),
            path: path.into(),
            size,
            sha256,
            fields: String::new(),
        };
        package.control(&text).map_err(|e| format!("{path}: {e}"))?;
        Ok(package)
    }

    // Preserve multiline descriptions and package-specific fields. Regenerate
    // identity fields once, and source file metadata from the actual stream.
    fn control(&mut self, text: &str) -> Result<(), &'static str> {
        let mut seen = BTreeSet::new();
        let mut retain = false;
        let mut folded = false;
        for line in text.trim_end_matches(['\r', '\n']).lines() {
            if line.trim().is_empty() || line.contains(['\r', '\0']) {
                return Err("expected one control paragraph");
            }
            if line.starts_with([' ', '\t']) {
                if !folded {
                    return Err("invalid continuation in control file");
                }
            } else {
                let (key, value) = line.split_once(':').ok_or("invalid control field")?;
                if key.is_empty()
                    || key.starts_with(['-', '#'])
                    || !key.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err("invalid control field name");
                }
                let key = key.to_ascii_lowercase();
                if seen.len() >= 1024 || !seen.insert(key.clone()) {
                    return Err("too many or duplicate control fields");
                }
                retain = false;
                folded = false;
                let value = value.trim();
                match key.as_str() {
                    "package" => self.name = value.to_ascii_lowercase(),
                    "version" => self.version = value.into(),
                    "architecture" => self.architecture = value.into(),
                    "filename" | "size" | "md5sum" | "sha1" | "sha256" | "sha512" => folded = true,
                    _ => {
                        retain = true;
                        folded = true;
                    }
                }
            }
            if retain {
                self.fields.push_str(line);
                self.fields.push('\n');
            }
        }
        if !self.name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        {
            return Err("invalid or missing Package field");
        }
        if version::problem(&self.version).is_some() {
            return Err("invalid or missing Version field");
        }
        if !architecture(&self.architecture) {
            return Err("invalid or missing Architecture field");
        }
        Ok(())
    }
}

fn label(value: &str) -> bool {
    value.len() <= 128
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
}

fn architecture(value: &str) -> bool {
    !matches!(value, "source" | "any")
        && label(value)
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
