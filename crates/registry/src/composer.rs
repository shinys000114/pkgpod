// SPDX-License-Identifier: AGPL-3.0-only
//! Static Composer v2 metadata. Version normalization follows pkgpod fa6741e,
//! crates/formats/composer/src/lib.rs.
use crate::{Artifact, Index, zip};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::io::Cursor;

fn package_name(name: &str) -> bool {
    let valid = |part: &str| {
        part.len() <= 128
            && part
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
    };
    name.split_once('/')
        .is_some_and(|(vendor, package)| valid(vendor) && valid(package))
}

/// Composer's normalized version, as its VersionParser::normalize makes
/// it: four numbers and a stability suffix (`1.2` -> `1.2.0.0`,
/// `v1.0.0-b.1` -> `1.0.0.0-beta1`). Spellings that normalize the same
/// are one version to composer, so an upload is found by this. Numbers
/// are read as numbers (composer keeps `1.02` and `beta01` as written,
/// but compares them equal to `1.2` and `beta1`). Dev versions and build
/// metadata (`+...`) are refused.
fn normalize(v: &str) -> Result<String, String> {
    let bad = || format!("invalid Composer release version: {v:?}");
    let s = v.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    // Up to four numbers; a `.` before anything but a digit starts the
    // suffix (`1.0.0.beta1`).
    let mut n = Vec::new();
    let mut rest = s;
    loop {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end == 0 {
            return Err(bad());
        }
        n.push(rest[..end].parse::<u64>().map_err(|_| bad())?);
        rest = &rest[end..];
        match rest.strip_prefix('.') {
            Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => rest = r,
            _ => break,
        }
    }
    if n.len() > 4 {
        return Err(bad());
    }
    n.resize(4, 0);
    let out = n.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
    // [._-]?, then a stability word and its numbers ([.-]?digits, any
    // number of times), as composer's pattern has them; the first word
    // the rest fits wins, as there.
    let rest = rest.strip_prefix(['.', '_', '-']).unwrap_or(rest);
    if rest.is_empty() {
        return Ok(out);
    }
    let numbers = |t: &str| {
        let mut t = t;
        while !t.is_empty() {
            t = t.strip_prefix(['.', '-']).unwrap_or(t);
            let d = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
            if d == 0 {
                return false;
            }
            t = &t[d..];
        }
        true
    };
    let (word, num) = [
        "stable", "beta", "b", "RC", "alpha", "a", "patch", "pl", "p",
    ]
    .iter()
    .find_map(|w| {
        let (head, tail) = rest.split_at_checked(w.len())?;
        (head.eq_ignore_ascii_case(w) && numbers(tail)).then_some((head, tail))
    })
    .ok_or_else(bad)?;
    // Composer drops a stable suffix only spelt in lower case (and its
    // numbers with it); STABLE is a suffix like the others.
    if word == "stable" {
        return Ok(out);
    }
    let lower = word.to_ascii_lowercase();
    let word = match lower.as_str() {
        "a" => "alpha",
        "b" => "beta",
        "p" | "pl" => "patch",
        "rc" => "RC",
        w => w,
    };
    // Its numbers as numbers too, joined by dots: composer keeps
    // beta01 and alpha2.1-3 as written, but compares them equal to beta1
    // and alpha2.1.3.
    let num = num
        .split(['.', '-'])
        .filter(|x| !x.is_empty())
        .map(|x| x.parse::<u64>().map(|x| x.to_string()).map_err(|_| bad()))
        .collect::<Result<Vec<_>, _>>()?
        .join(".");
    Ok(format!("{out}-{word}{num}"))
}

fn metadata(data: &[u8], budget: &mut u64) -> Result<Value, String> {
    let members =
        zip::directory(&mut Cursor::new(data), 100_000, true).map_err(|e| e.to_string())?;
    if members.len() > 100_000 {
        return Err("Too many Composer archive entries".into());
    }
    let mut roots = members.iter().filter(|m| {
        m.name == "composer.json"
            || m.name
                .split_once('/')
                .is_some_and(|(dir, rest)| !dir.is_empty() && rest == "composer.json")
    });
    let first = roots.next().ok_or("ZIP has no top-level composer.json")?;
    if roots.next().is_some() {
        return Err("Multiple candidate composer.json files".into());
    }
    let raw = zip::read(data, first, (*budget).min(1 << 20)).map_err(|e| e.to_string())?;
    *budget -= raw.len() as u64;
    serde_json::from_slice(&raw).map_err(|e| format!("composer.json: {e}"))
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut packages: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let mut budget = 32 << 20;
    for file in files.iter().filter(|f| f.entry.path.ends_with(".zip")) {
        let mut meta = metadata(&file.data, &mut budget)?;
        let name = meta["name"]
            .as_str()
            .filter(|n| package_name(n))
            .ok_or("Expected Composer vendor/package")?
            .to_string();
        let version = meta["version"]
            .as_str()
            .map(str::trim)
            .filter(|v| v.len() <= 128)
            .ok_or("Set version in composer.json")?
            .to_string();
        let normalized = normalize(&version)?;
        let path = format!("files/{name}/{version}.zip");
        if path != file.entry.path {
            index.aliases.insert(path.clone(), file.entry.path.clone());
        }
        let fields = meta
            .as_object_mut()
            .ok_or("Expected composer.json object")?;
        fields.remove("repositories");
        fields.remove("source");
        meta["version"] = json!(version);
        meta["version_normalized"] = json!(normalized);
        // Composer's shasum field is specifically a SHA-1 of the ZIP bytes.
        meta["dist"] = json!({"type":"zip","url":format!("{base}{path}"),
                           "shasum":hex::encode(Sha1::digest(&file.data))});
        if packages
            .entry(name.clone())
            .or_default()
            .insert(normalized, meta)
            .is_some()
        {
            return Err(format!("Duplicate Composer version {name} {version}"));
        }
    }
    if packages.is_empty() {
        return Err("Expected at least one Composer ZIP archive".into());
    }
    let root = json!({"packages":[],"metadata-url":format!("{base}p2/%package%.json"),
                    "available-packages":packages.keys().collect::<Vec<_>>()});
    index
        .assets
        .insert("packages.json".into(), root.to_string().into_bytes());
    for (name, versions) in packages {
        let releases = versions.into_values().collect::<Vec<_>>();
        for (suffix, rows) in [("", releases), ("~dev", Vec::new())] {
            let page = json!({"packages":{(name.clone()):rows}});
            index.assets.insert(
                format!("p2/{name}{suffix}.json"),
                page.to_string().into_bytes(),
            );
        }
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn archive(version: &str) -> Artifact {
        let content =
            json!({"name":"lab/lib","version":version,"require":{"php":">=8"}}).to_string();
        let data = zip::make(&[("release/composer.json", content.as_bytes(), true)]);
        Artifact {
            entry: pkgpod_model::Entry {
                path: format!("lib-{version}.zip"),
                size: data.len() as u64,
                sha256: "".into(),
            },
            data,
        }
    }
    #[test]
    fn release_metadata_and_duplicates() {
        let index = build("https://example.test/", &[archive("v1.2")]).unwrap();
        let page: Value = serde_json::from_slice(&index.assets["p2/lab/lib.json"]).unwrap();
        let item = &page["packages"]["lab/lib"][0];
        assert_eq!(item["version_normalized"], "1.2.0.0");
        assert_eq!(item["require"]["php"], ">=8");
        assert_eq!(
            item["dist"]["url"],
            "https://example.test/files/lab/lib/v1.2.zip"
        );
        assert_eq!(index.aliases["files/lab/lib/v1.2.zip"], "lib-v1.2.zip");
        assert!(build("/", &[archive("1.2"), archive("v1.2.0")]).is_err());
        assert!(build("/", &[archive("dev-main")]).is_err());
    }
}
