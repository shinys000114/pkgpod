// SPDX-License-Identifier: AGPL-3.0-only
//! Hosted pub v2. Keep every pubspec (including dependencies) in the listing.
use crate::{Artifact, Index, cran::TarBudget, yanks};
use flate2::read::MultiGzDecoder;
use semver::Version;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, Parser},
};

fn as_json(yaml: &Yaml) -> Result<Value, String> {
    Ok(match yaml {
        Yaml::String(s) => json!(s),
        Yaml::Integer(i) => json!(i),
        Yaml::Real(s) => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .ok_or("nonfinite number in pubspec")?,
        Yaml::Boolean(b) => json!(b),
        Yaml::Null => Value::Null,
        Yaml::Array(a) => Value::Array(a.iter().map(as_json).collect::<Result<_, _>>()?),
        Yaml::Hash(map) => {
            let mut result = serde_json::Map::new();
            for (k, v) in map {
                let key = k.as_str().ok_or("pubspec keys must be strings")?;
                result.insert(key.to_owned(), as_json(v)?);
            }
            Value::Object(result)
        }
        _ => return Err("unsupported pubspec value".into()),
    })
}

fn parse(text: &str) -> Result<(String, Version, Value), String> {
    // Bound event count, nesting and references before allocating a YAML tree.
    let mut parser = Parser::new_from_str(text);
    let mut depth = 0usize;
    for count in 0.. {
        if count >= 50000 {
            return Err("too many pubspec nodes".into());
        }
        match parser.next_token().map_err(|e| e.to_string())?.0 {
            Event::StreamEnd => break,
            Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) => {
                depth += 1;
                if depth > 48 || anchor != 0 {
                    return Err("expected an expanded pubspec with depth at most 48".into());
                }
            }
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            Event::Alias(_) => return Err("expand aliases before packaging pubspec.yaml".into()),
            _ => {}
        }
    }
    let docs = YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    let [doc] = docs.as_slice() else {
        return Err("expected one pubspec document".into());
    };
    let spec = as_json(doc)?;
    let name = spec["name"].as_str().ok_or("missing pubspec name")?;
    if name.is_empty()
        || name.len() > 64
        || name.as_bytes()[0].is_ascii_digit()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("invalid Dart package name".into());
    }
    let version = spec["version"]
        .as_str()
        .filter(|s| s.len() <= 128)
        .ok_or("expected a pubspec version")?;
    let version = Version::parse(version).map_err(|e| e.to_string())?;
    Ok((name.to_owned(), version, spec))
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut packages: BTreeMap<String, BTreeMap<Version, Value>> = BTreeMap::new();
    let mut budget = TarBudget::new();
    let published = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|e| e.to_string())?;
    let mut withdrawals = yanks::Yanks::read(files, false)?;
    for file in files.iter().filter(|f| f.entry.path != yanks::PATH) {
        if !file.entry.path.ends_with(".tar.gz") {
            return Err("expected a Dart package .tar.gz".into());
        }
        let (_, text) =
            budget.read(MultiGzDecoder::new(&file.data[..]), |p| p == "pubspec.yaml")?;
        let (name, version, spec) = parse(&text)?;
        let archive = format!("api/archives/{name}-{version}.tar.gz");
        let retracted = withdrawals
            .reason(&name, &version.to_string(), None)
            .is_some();
        let doc = json!({
            "version":version.to_string(),"pubspec":spec,
            "archive_url":format!("{base}{archive}"), "archive_sha256":file.entry.sha256,
            "published":published,"retracted":retracted
        });
        let route = format!("api/packages/{name}/versions/{version}");
        if packages
            .entry(name)
            .or_default()
            .insert(version, doc)
            .is_some()
        {
            return Err(format!("duplicate pub package at {route}"));
        }
        if archive != file.entry.path {
            index.aliases.insert(archive, file.entry.path.clone());
        }
    }
    withdrawals.check()?;
    for (name, versions) in packages {
        let route = format!("api/packages/{name}");
        for (version, doc) in &versions {
            index.assets.insert(
                format!("{route}/versions/{version}"),
                serde_json::to_vec(doc).map_err(|e| e.to_string())?,
            );
        }
        let latest = versions
            .iter()
            .filter(|(_, doc)| doc["retracted"] == false)
            .max_by_key(|(v, _)| (v.pre.is_empty(), *v))
            .map(|(_, doc)| doc);
        let listing =
            json!({"name":name,"latest":latest,"versions":versions.values().collect::<Vec<_>>()});
        index.assets.insert(
            route,
            serde_json::to_vec(&listing).map_err(|e| e.to_string())?,
        );
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pubspec_metadata() {
        let (_, version, spec) = parse(concat!(
            "name: demo_library\nversion: 1.2.3+4\n",
            "environment:\n  sdk: ^3.0.0\n",
            "dependencies:\n  http: ^1.5.0\n",
        ))
        .unwrap();
        assert_eq!(version.build.as_str(), "4");
        assert_eq!(spec["dependencies"]["http"], "^1.5.0");
    }
    #[test]
    fn invalid_names_and_versions() {
        for doc in [
            "name: 1demo\nversion: 1.0.0",
            "name: demo\nversion: 1.2",
            "name: demo\nversion: 1.2.3\n---\nother: doc",
        ] {
            assert!(parse(doc).is_err());
        }
    }
}
