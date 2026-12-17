// SPDX-License-Identifier: AGPL-3.0-only
//! Pure Debian control parsing shared by the CLI and the archive compiler.
//! Reading the cleartext wrapper does not validate a maintainer's signature.
//! Version validation adapted from pkgpod fa6741e, crates/formats/deb/src/version.rs.
use crate::Entry;
use std::collections::BTreeMap;

pub const MAX_DSC: usize = 1 << 20;

pub fn filename(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.:_~".contains(&b))
}

fn cleartext(body: &str) -> Result<String, String> {
    let body = body.replace("\r\n", "\n");
    let Some(signed) = body.strip_prefix("-----BEGIN PGP SIGNED MESSAGE-----\n") else {
        return Ok(body);
    };
    let (_, text) = signed
        .split_once("\n\n")
        .ok_or("Malformed clear-signed .dsc")?;
    let (text, sig) = text
        .split_once("\n-----BEGIN PGP SIGNATURE-----\n")
        .ok_or("Missing .dsc signature")?;
    if !sig.trim_end().ends_with("-----END PGP SIGNATURE-----") {
        return Err("Truncated .dsc signature".into());
    }
    Ok(text
        .lines()
        .map(|l| l.strip_prefix("- ").unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n"))
}

pub fn paragraph(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut fields = BTreeMap::<String, String>::new();
    let mut last = None;
    for line in text.trim_end_matches(['\r', '\n']).lines() {
        if line.trim().is_empty() || line.contains(['\r', '\0']) {
            return Err("Expected one source paragraph".into());
        }
        if line.starts_with([' ', '\t']) {
            let value: &mut String = last.as_deref_mut().ok_or("Orphan source continuation")?;
            value.push('\n');
            value.push_str(line);
        } else {
            let (key, value) = line.split_once(':').ok_or("Invalid source field")?;
            if key.is_empty() || !key.bytes().all(|c| c.is_ascii_graphic()) || fields.len() >= 1024
            {
                return Err("Invalid or excessive source fields".into());
            }
            let key = key.to_ascii_lowercase();
            if fields.insert(key.clone(), value.trim().into()).is_some() {
                return Err("Duplicate source field".into());
            }
            last = fields.get_mut(&key);
        }
    }
    Ok(fields)
}

pub fn rows(data: String, len: usize) -> Result<BTreeMap<String, (String, u64)>, String> {
    let mut result = BTreeMap::new();
    for line in data.trim().lines() {
        let mut row = line.split_ascii_whitespace();
        let hash = row.next().ok_or("Missing source digest")?;
        let size = row
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or("Invalid source size")?;
        let name = row.next().ok_or("Missing source filename")?;
        if row.next().is_some()
            || !filename(name)
            || hash.len() != len
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || result
                .insert(name.into(), (hash.to_ascii_lowercase(), size))
                .is_some()
        {
            return Err("Invalid or duplicate source checksum row".into());
        }
    }
    Ok(result)
}

pub fn checksums(
    fields: &mut BTreeMap<String, String>,
    directory: &str,
) -> Result<BTreeMap<String, Entry>, String> {
    let rows = rows(
        fields
            .remove("checksums-sha256")
            .ok_or("Missing source SHA256 checksums")?,
        64,
    )?;
    Ok(rows
        .into_iter()
        .map(|(name, (sha256, size))| {
            let path = if directory.is_empty() {
                name.clone()
            } else {
                format!("{directory}/{name}")
            };
            (name, Entry { path, sha256, size })
        })
        .collect())
}

/// What dpkg finds wrong with a version (`parseversion`, with the
/// warnings dpkg-deb refuses to build), or None. Blanks around it are
/// refused too: the version is part of the pool file's name.
pub fn version_problem(v: &str) -> Option<&'static str> {
    if v.is_empty() {
        return Some("empty");
    }
    if v.contains(char::is_whitespace) {
        return Some("it has spaces");
    }
    let rest = match v.split_once(':') {
        Some((epoch, rest)) => {
            match epoch.parse::<i32>() {
                Ok(n) if n >= 0 && epoch.bytes().all(|b| b.is_ascii_digit()) => {}
                _ if epoch.is_empty() => return Some("the epoch is empty"),
                Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => {
                    return Some("the epoch is too big");
                }
                _ => return Some("the epoch is not a number"),
            }
            if rest.is_empty() {
                return Some("nothing after the epoch");
            }
            rest
        }
        None => v,
    };
    let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, ""));
    if rest.ends_with('-') {
        return Some("the revision is empty");
    }
    if !upstream.starts_with(|c: char| c.is_ascii_digit()) {
        return Some("it does not start with a digit");
    }
    if !upstream
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".+~-:".contains(c))
    {
        return Some("it has a character other than letters, digits and . + ~ - :");
    }
    if !revision
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".+~".contains(c))
    {
        return Some("its revision has a character other than letters, digits and . + ~");
    }
    None
}

pub struct Descriptor {
    pub source: String,
    pub version: String,
    pub clear_signed: bool,
    pub clear: String,
    pub fields: BTreeMap<String, String>,
    pub sums: BTreeMap<String, Entry>,
    pub legacy: Option<BTreeMap<String, (String, u64)>>,
}

pub fn parse(body: &str, directory: &str) -> Result<Descriptor, String> {
    if body.len() > MAX_DSC {
        return Err("Debian descriptor exceeds 1 MiB".into());
    }
    let clear = cleartext(body)?;
    let mut fields = paragraph(&clear)?;
    let source = fields.remove("source").ok_or("Missing Source field")?;
    let version = fields.remove("version").ok_or("Missing Version field")?;
    if !source.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        || !source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
        || version_problem(&version).is_some()
    {
        return Err("Invalid Source or Version in descriptor".into());
    }
    let sums = checksums(&mut fields, directory)?;
    let legacy = fields.remove("files").map(|s| rows(s, 32)).transpose()?;
    if sums.is_empty()
        || sums
            .keys()
            .any(|v| v.ends_with(".dsc") || v.ends_with(".deb"))
    {
        return Err("Invalid source companion list".into());
    }

    if let Some(files) = &legacy
        && (files.len() != sums.len()
            || files
                .iter()
                .any(|(name, (_, size))| sums.get(name).is_none_or(|file| file.size != *size)))
    {
        return Err("Descriptor Files and SHA256 lists disagree".into());
    }
    Ok(Descriptor {
        source,
        version,
        clear_signed: body.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"),
        clear,
        fields,
        sums,
        legacy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_requires_unambiguous_companions() {
        let header = "Source: sample\nVersion: 1.2-3\nChecksums-Sha256:\n";
        let row = format!(" {} 10 sample_1.2.orig.tar.gz\n", "a".repeat(64));
        let body = format!("{header}{row}");
        let dsc = parse(&body, "incoming").unwrap();
        assert_eq!(
            dsc.sums["sample_1.2.orig.tar.gz"].path,
            "incoming/sample_1.2.orig.tar.gz"
        );
        assert!(!dsc.clear_signed);
        assert!(parse(header, "").is_err());
        assert!(parse(&format!("{body}{row}"), "").is_err());
        assert!(parse(&body.replace("sample_", "elsewhere/sample_"), "").is_err());
        let extra = format!("Files:\n {} 11 sample_1.2.orig.tar.gz\n", "b".repeat(32));
        assert!(parse(&format!("{body}{extra}"), "").is_err());
    }
}
