// SPDX-License-Identifier: AGPL-3.0-only
//! Classic Helm chart repository. Chart fields follow the original pkgpod
//! crates/formats/helm/src/lib.rs conventions. OCI charts use the OCI service.
#[path = "helm_source.rs"]
pub mod source;
use crate::{Artifact, Index, npm::tar_metadata};
use semver::Version;
use serde_json::{Value, json};
use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
};
use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, Parser},
};

// Helm's package writer emits expanded metadata. Never materialize an
// unbounded alias graph or excessively deep document when reading the index.
fn parse(raw: &[u8]) -> Result<Yaml, String> {
    let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
    let mut parser = Parser::new_from_str(text);
    let mut depth = 0usize;
    for _ in 0..100_000 {
        match parser.next_token().map_err(|e| e.to_string())?.0 {
            Event::StreamEnd => {
                let mut docs = YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
                if docs.len() != 1 {
                    return Err("Expected one Chart.yaml document".into());
                }
                return Ok(docs.remove(0));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                depth += 1;
                if depth > 64 {
                    return Err("Chart metadata nesting exceeds 64".into());
                }
            }
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            Event::Alias(_) => return Err("Expand aliases in Chart.yaml before packaging".into()),
            _ => {}
        }
    }
    Err("Too many Chart.yaml events".into())
}

fn convert(y: &Yaml, field: &str) -> Value {
    // Kubernetes labels, application versions and annotation values may
    // look numeric, but Helm requires strings (notably appVersion: 1.10).
    match y {
        Yaml::String(s) | Yaml::Real(s) => json!(s),
        Yaml::Integer(i) => json!(i.to_string()),
        Yaml::Boolean(b) if matches!(field, "deprecated" | "enabled") => json!(b),
        Yaml::Boolean(b) => json!(b.to_string()),
        Yaml::Array(a) => Value::Array(a.iter().map(|value| convert(value, field)).collect()),
        Yaml::Hash(h) => Value::Object(
            h.iter()
                .filter_map(|(k, v)| {
                    let name = k.as_str()?;
                    Some((
                        name.to_owned(),
                        convert(
                            v,
                            if field == "annotations" {
                                "annotation"
                            } else {
                                name
                            },
                        ),
                    ))
                })
                .collect(),
        ),
        _ => Value::Null,
    }
}

// Helm accepts one to three numeric components and an optional lowercase
// v. Coerce only the comparison key. Archive and provenance filenames are
// signed with the original label, which must also remain in the index.
fn chart_version(label: &str) -> Result<Version, String> {
    let label = label.strip_prefix('v').unwrap_or(label);
    let (core, suffix) = label.split_at(label.find(['-', '+']).unwrap_or(label.len()));
    let mut numbers = [0u64; 3];
    for (index, part) in core.split('.').enumerate() {
        let value = numbers
            .get_mut(index)
            .ok_or("Too many chart version components")?;
        *value = part
            .parse()
            .map_err(|_| "Invalid chart version component")?;
    }
    let [major, minor, patch] = numbers;
    Version::parse(&format!("{major}.{minor}.{patch}{suffix}")).map_err(|e| e.to_string())
}

fn chart(
    data: &[u8],
    budget: &mut u64,
    metadata: &mut usize,
) -> Result<(String, Version, Value), String> {
    let directory = OnceCell::new();
    let raw = tar_metadata(data, budget, |path| {
        let Some((dir, "Chart.yaml")) = path.split_once('/') else {
            return false;
        };
        let _ = directory.set(dir.to_owned());
        true
    })
    .map_err(|e| format!("Chart.yaml: {e}"))?;
    *metadata = metadata
        .checked_sub(raw.len())
        .ok_or("Chart metadata exceeds 32 MiB")?;
    let meta = convert(&parse(&raw)?, "");
    let name = meta["name"].as_str().ok_or("Missing chart name")?;
    if name.len() > 128
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        || directory.get().map(String::as_str) != Some(name)
    {
        return Err("Chart name must match the top-level directory".into());
    }
    if !matches!(meta["apiVersion"].as_str(), Some("v1" | "v2")) {
        return Err("Expected Helm chart API v1 or v2".into());
    }
    let version = meta["version"]
        .as_str()
        .filter(|s| s.len() <= 128)
        .ok_or("Missing chart version")?;
    let parsed = chart_version(version)?;
    Ok((name.to_string(), parsed, meta))
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut groups: BTreeMap<String, BTreeMap<Version, Value>> = BTreeMap::new();
    let mut signatures: BTreeSet<_> = files
        .iter()
        .filter(|f| f.entry.path.ends_with(".tgz.prov"))
        .filter_map(|f| f.entry.path.strip_suffix(".prov"))
        .collect();
    let mut budget = 512 << 20;
    let mut metadata = 32 << 20;
    for file in files.iter().filter(|f| f.entry.path.ends_with(".tgz")) {
        let (name, version, mut meta) = chart(&file.data, &mut budget, &mut metadata)?;
        let label = meta["version"].as_str().ok_or("Missing chart version")?;
        let url = format!("charts/{name}-{label}.tgz");
        let path = &file.entry.path;
        if *path != url {
            index.aliases.insert(url.clone(), path.clone());
        }
        if signatures.remove(path.as_str()) && *path != url {
            index
                .aliases
                .insert(format!("{url}.prov"), format!("{path}.prov"));
        }
        meta["digest"] = json!(file.entry.sha256);
        meta["urls"] = json!([url]);
        if groups
            .entry(name.clone())
            .or_default()
            .insert(version, meta)
            .is_some()
        {
            return Err(format!("Duplicate chart version for {name}"));
        }
    }
    if groups.is_empty() || !signatures.is_empty() {
        return Err("Expected .tgz charts with matching .tgz.prov files".into());
    }
    let entries: BTreeMap<_, _> = groups
        .into_iter()
        .map(|(name, versions)| (name, versions.into_values().rev().collect::<Vec<_>>()))
        .collect();
    // JSON is a YAML subset supported by Helm's index reader.
    let doc = json!({"apiVersion":"v1","entries":entries});
    index
        .assets
        .insert("index.yaml".into(), doc.to_string().into_bytes());
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_labels_match_full_versions() {
        for (short, full) in [
            ("1", "1.0.0"),
            ("1.2", "1.2.0"),
            ("v01.002.00", "1.2.0"),
            ("1+build.4", "1.0.0+build.4"),
            ("v1.2-rc.1+build.4", "1.2.0-rc.1+build.4"),
        ] {
            assert_eq!(chart_version(short).unwrap(), Version::parse(full).unwrap());
        }
        for invalid in [
            "", "v", "V1", "1.", ".2", "1..2", "1.2.3.4", "1.2-02", "1.2+", "1.2rc",
        ] {
            assert!(chart_version(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn string_fields_and_flags() {
        let yaml =
            parse(b"appVersion: 1.10\ndeprecated: true\nannotations:\n  ready: true\n").unwrap();
        assert_eq!(
            convert(&yaml, ""),
            json!({"appVersion":"1.10","deprecated":true,"annotations":{"ready":"true"}})
        );
    }
}
