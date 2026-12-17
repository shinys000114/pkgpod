// SPDX-License-Identifier: AGPL-3.0-only
//! Build per-platform channel metadata from Conda v1 and v2 archives.
use crate::{Artifact, Index, cran::TarBudget, zip};
use bzip2::read::BzDecoder;
use md5::{Digest, Md5};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Cursor;

fn record(file: &Artifact, budget: &mut TarBudget) -> Result<Value, String> {
    let raw = &file.data;
    let index = |path: &str| path == "info/index.json";
    let (_, text) = if file.entry.path.ends_with(".tar.bz2") {
        budget.read(BzDecoder::new(&raw[..]), index)?
    } else if file.entry.path.ends_with(".conda") {
        let members = zip::directory(&mut Cursor::new(raw), 16, true).map_err(|e| e.to_string())?;
        if members.len() > 16 {
            return Err("unexpected .conda members".into());
        }
        let mut infos = members
            .iter()
            .filter(|m| m.name.starts_with("info-") && m.name.ends_with(".tar.zst"));
        let info = infos.next().ok_or("missing .conda info tarball")?;
        if infos.next().is_some()
            || !members
                .iter()
                .any(|m| m.name.starts_with("pkg-") && m.name.ends_with(".tar.zst"))
        {
            return Err("expected one .conda info tarball and a package tarball".into());
        }
        let compressed = zip::read(raw, info, 16 << 20).map_err(|e| e.to_string())?;
        let mut data =
            zstd::stream::read::Decoder::new(&compressed[..]).map_err(|e| e.to_string())?;
        data.window_log_max(26).map_err(|e| e.to_string())?;
        budget.read(data, index)?
    } else {
        return Err("expected .conda or .tar.bz2".into());
    };
    let mut value: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid info/index.json: {e}"))?;
    if !value["build_number"].is_u64()
        || value
            .get("depends")
            .is_some_and(|v| !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
    {
        return Err("invalid Conda build_number or dependencies".into());
    }
    value["size"] = json!(file.entry.size);
    value["md5"] = json!(hex::encode(Md5::digest(raw)));
    value["sha256"] = json!(file.entry.sha256);
    Ok(value)
}

fn part<'a>(record: &'a Value, key: &str) -> Result<&'a str, String> {
    record[key]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && !s.starts_with(['.', '-'])
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-!".contains(&b))
        })
        .ok_or_else(|| format!("invalid info/index.json {key}"))
}

fn repodata(subdir: &str) -> Value {
    json!({"info":{"subdir":subdir},"packages":{},"packages.conda":{},"removed":[],"repodata_version":1})
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut budget = TarBudget::new();
    let mut channels = BTreeMap::new();
    // Clients request both noarch and the active platform, even if one is empty.
    for subdir in [
        "noarch",
        "linux-64",
        "linux-aarch64",
        "osx-64",
        "osx-arm64",
        "win-64",
    ] {
        channels.insert(subdir.to_string(), repodata(subdir));
    }
    for file in files {
        let mut data = record(file, &mut budget)?;
        if data.get("subdir").is_none() {
            // Older packages record the platform only in their channel path.
            let (dir, _) = file
                .entry
                .path
                .rsplit_once('/')
                .ok_or("missing Conda subdir")?;
            data["subdir"] = json!(dir.rsplit('/').next());
        }
        let subdir = part(&data, "subdir")?;
        let name = part(&data, "name")?;
        let version = part(&data, "version")?;
        let build = part(&data, "build")?;
        let (ext, field) = if file.entry.path.ends_with(".conda") {
            ("conda", "packages.conda")
        } else {
            ("tar.bz2", "packages")
        };
        let filename = format!("{name}-{version}-{build}.{ext}");
        if filename.len() > 255 {
            return Err("Conda filename too long".into());
        }
        let target = format!("{subdir}/{filename}");
        let channel = channels
            .entry(subdir.into())
            .or_insert_with(|| repodata(subdir));
        if !channel[field][&filename].is_null() {
            return Err(format!("duplicate Conda package {target}"));
        }
        channel[field][filename] = data;
        if target != file.entry.path {
            index.aliases.insert(target, file.entry.path.clone());
        }
    }
    for (subdir, channel) in channels {
        let bytes = serde_json::to_vec(&channel).map_err(|e| e.to_string())?;
        let zst = zstd::stream::encode_all(&bytes[..], 1).map_err(|e| e.to_string())?;
        index
            .assets
            .insert(format!("{subdir}/repodata.json.zst"), zst);
        index
            .assets
            .insert(format!("{subdir}/repodata.json"), bytes);
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_channel_includes_both_indexes() {
        let index = build("", &[]).unwrap();
        for subdir in ["noarch", "linux-64"] {
            let bytes = &index.assets[&format!("{subdir}/repodata.json")];
            let compressed = &index.assets[&format!("{subdir}/repodata.json.zst")];
            assert_eq!(&zstd::stream::decode_all(&compressed[..]).unwrap(), bytes);
            let value: Value = serde_json::from_slice(bytes).unwrap();
            assert_eq!(value["info"]["subdir"], subdir);
            assert!(value["packages.conda"].is_object());
        }
    }
    #[test]
    fn valid_parts() {
        assert!(part(&json!({"version":"1!2.3+local"}), "version").is_ok());
        assert!(part(&json!({"build":"build 2"}), "build").is_err());
    }
}
