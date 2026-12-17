// SPDX-License-Identifier: AGPL-3.0-only
//! Maven 2 layout. The path is authoritative because parent POMs and
//! properties may supply a project's group and version at resolution time.
use crate::{Artifact, Index, zip};
use quick_xml::{Reader, events::Event};
use sha2::Digest;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

fn checksums(out: &mut Index, path: &str, data: &[u8]) {
    for (kind, hash) in [
        ("sha512", hex::encode(sha2::Sha512::digest(data))),
        ("sha256", hex::encode(sha2::Sha256::digest(data))),
        ("sha1", hex::encode(sha1::Sha1::digest(data))),
        ("md5", hex::encode(md5::Md5::digest(data))),
    ] {
        out.assets
            .insert(format!("{path}.{kind}"), hash.into_bytes());
    }
}

fn metadata(out: &mut Index, prefix: &str, xml: String) {
    let path = format!("{prefix}/maven-metadata.xml");
    checksums(out, &path, xml.as_bytes());
    out.assets.insert(path, xml.into_bytes());
}

fn pom(data: &[u8]) -> Result<(), String> {
    if data.len() > 4 << 20 {
        return Err("Maven POM exceeds 4 MiB".into());
    }
    let mut reader = Reader::from_reader(data);
    reader.config_mut().expand_empty_elements = true;
    let mut root = false;
    let mut depth = 0usize;
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) => {
                if depth == 0 {
                    if root || e.local_name().as_ref() != "project" {
                        return Err("Expected a Maven project".into());
                    }
                    root = true;
                }
                depth += 1;
                if depth > 128 {
                    return Err("Maven POM nested too deeply".into());
                }
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::DocType(_) => return Err("Maven POM cannot include a DTD".into()),
            Event::Eof if root && depth == 0 => return Ok(()),
            Event::Eof => return Err("Incomplete Maven POM".into()),
            _ => {}
        }
    }
}

fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+~".contains(&b))
}

#[derive(Default)]
struct Versions<'a> {
    all: BTreeSet<&'a str>,
    snapshots: BTreeMap<&'a str, Snapshot<'a>>,
}

#[derive(Default)]
struct Snapshot<'a> {
    // Track the latest build separately for the POM, JAR and each classifier.
    builds: BTreeMap<(&'a str, &'a str), (&'a str, u64)>,
}

impl<'a> Snapshot<'a> {
    fn add(&mut self, suffix: &'a str) -> Result<(), String> {
        let error = || "Expected a timestamped Maven snapshot".to_owned();
        let (timestamp, rest) = suffix.split_once('-').ok_or_else(error)?;
        if timestamp.len() != 15
            || timestamp.as_bytes()[8] != b'.'
            || !timestamp
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 8 || b.is_ascii_digit())
        {
            return Err(error());
        }
        let end = rest.find(|c: char| !c.is_ascii_digit()).ok_or_else(error)?;
        let build = rest[..end].parse::<u64>().map_err(|_| error())?;
        let (label, extension) = parts(&rest[end..])?;
        self.builds
            .entry((label, extension))
            .and_modify(|old| *old = (*old).max((timestamp, build)))
            .or_insert((timestamp, build));
        Ok(())
    }
    fn xml(&self, header: &str, base: &str) -> String {
        let (timestamp, number) = self
            .builds
            .values()
            .max()
            .expect("at least one snapshot file");
        let updated = timestamp.replace('.', "");
        let mut xml = format!(
            "{header}<version>{base}-SNAPSHOT</version><versioning><snapshot><timestamp>{timestamp}</timestamp><buildNumber>{number}</buildNumber></snapshot><lastUpdated>{updated}</lastUpdated><snapshotVersions>"
        );
        for ((label, extension), (timestamp, number)) in &self.builds {
            xml.push_str("<snapshotVersion>");
            if !label.is_empty() {
                let _ = write!(xml, "<classifier>{label}</classifier>");
            }
            let _ = write!(
                xml,
                "<extension>{extension}</extension><value>{base}-{timestamp}-{number}</value><updated>{}</updated></snapshotVersion>",
                timestamp.replace('.', "")
            );
        }
        xml.push_str("</snapshotVersions></versioning></metadata>\n");
        xml
    }
}

fn parts(suffix: &str) -> Result<(&str, &str), String> {
    if let Some((label, extension)) = suffix.split_once('.')
        && !extension.is_empty()
        && (label.is_empty() || label.starts_with('-') && label.len() > 1)
    {
        return Ok((label.trim_start_matches('-'), extension));
    }
    Err("Expected a Maven artifact extension and optional classifier".into())
}

fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    // Numeric segments must compare numerically (1.10 after 1.9).
    let split = |c: char| c == '.' || c == '-';
    let mut left = a.split(split);
    let mut right = b.split(split);
    loop {
        let order = match (left.next(), right.next()) {
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(i), Ok(j)) => i.cmp(&j),
                (Ok(_), _) => Ordering::Greater,
                (_, Ok(_)) => Ordering::Less,
                _ => x.cmp(y),
            },
            (Some(x), None) => {
                return if x.starts_with(|c: char| c.is_ascii_digit()) {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (None, Some(_)) => return version_cmp(b, a).reverse(),
            (None, None) => return a.cmp(b),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    build_at(files, time::OffsetDateTime::now_utc())
}

/// On-demand indexes need a stable publication time: Maven may request
/// metadata and its companion checksums in separate HTTP transactions.
pub fn build_at(files: &[Artifact], now: time::OffsetDateTime) -> Result<Index, String> {
    let mut out = Index::default();
    let mut catalog = BTreeMap::<&str, Versions>::new();
    for item in files {
        let path = &item.entry.path;
        let invalid =
            || format!("Expected GROUP/PACKAGE/VERSION/PACKAGE-VERSION[-CLASSIFIER].EXT: {path}");
        let (dir, file) = path.rsplit_once('/').ok_or_else(invalid)?;
        let (prefix, version) = dir.rsplit_once('/').ok_or_else(invalid)?;
        let (_, artifact) = prefix.rsplit_once('/').ok_or_else(invalid)?;
        if !path.split('/').all(valid)
            || ["sha1", "sha256", "sha512", "md5"].contains(&file.rsplit('.').next().unwrap_or(""))
        {
            return Err(invalid());
        }
        let versions = catalog.entry(prefix).or_default();
        versions.all.insert(version);
        if let Some(suffix) = file.strip_prefix(&format!("{artifact}-{version}")) {
            parts(suffix)?;
        } else if let Some(base) = version.strip_suffix("-SNAPSHOT") {
            let suffix = file
                .strip_prefix(&format!("{artifact}-{base}-"))
                .ok_or_else(invalid)?;
            versions.snapshots.entry(base).or_default().add(suffix)?;
        } else {
            return Err(invalid());
        }
        if file.ends_with(".pom") {
            pom(&item.data)?;
        }
        if file.ends_with(".jar") {
            zip::members(&item.data).map_err(|e| e.to_string())?;
        }
        checksums(&mut out, path, &item.data);
    }
    let updated = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    for (prefix, versions) in catalog {
        let (group, artifact) = prefix.rsplit_once('/').expect("validated coordinates");
        let group = group.replace('/', ".");
        let header = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata modelVersion=\"1.1.0\"><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        );
        let mut all: Vec<_> = versions.all.into_iter().collect();
        all.sort_by(|a, b| version_cmp(a, b));
        let mut xml = format!(
            "{header}<versioning><latest>{}</latest>",
            all.last().expect("a version")
        );
        if let Some(release) = all.iter().rev().find(|v| !v.ends_with("-SNAPSHOT")) {
            let _ = write!(xml, "<release>{release}</release>");
        }
        xml.push_str("<versions>");
        for version in all {
            let _ = write!(xml, "<version>{version}</version>");
        }
        let _ = writeln!(
            xml,
            "</versions><lastUpdated>{updated}</lastUpdated></versioning></metadata>"
        );
        metadata(&mut out, prefix, xml);
        for (base, snapshot) in versions.snapshots {
            metadata(
                &mut out,
                &format!("{prefix}/{base}-SNAPSHOT"),
                snapshot.xml(&header, base),
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamped_classifier_and_release_order() {
        let mut s = Snapshot::default();
        s.add("20261201.010203-1.pom").unwrap();
        s.add("20261201.010204-2-sources.jar").unwrap();
        assert!(s.add("wrong.jar").is_err());
        let xml = s.xml("<metadata>", "1.0");
        assert!(xml.contains("<classifier>sources</classifier>"));
        assert!(xml.contains("<value>1.0-20261201.010203-1</value>"));
        assert!(version_cmp("1.10", "1.9").is_gt());
        assert!(version_cmp("2.0-SNAPSHOT", "2.0").is_lt());
        assert!(pom(b"<project>").is_err());
    }
}
