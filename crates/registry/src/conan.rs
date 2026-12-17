// SPDX-License-Identifier: AGPL-3.0-only
//! Conan 2 remote (REST v2). Input paths retain pkgpod's original
//! crates/formats/conan layout: name/version/user/channel/rrev/file, or
//! name/version/user/channel/rrev/packages/pid/prev/file. Use "_" for
//! absent user/channel. Times come from the immutable revision manifests.
use crate::{Artifact, Index};
use md5::{Digest, Md5};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

type Files<'a> = BTreeMap<&'a str, &'a Artifact>;
type Packages<'a> = BTreeMap<&'a str, BTreeMap<&'a str, Files<'a>>>;
#[derive(Default)]
struct Recipe<'a> {
    files: Files<'a>,
    packages: Packages<'a>,
}

pub fn valid_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 101
        && !s.starts_with(['.', '-', '+'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
}
pub fn valid_revision(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn metadata<'a>(files: &Files<'a>, name: &str) -> Result<&'a str, String> {
    let file = files.get(name).ok_or_else(|| format!("missing {name}"))?;
    if file.data.len() > 1 << 20 {
        return Err(format!("{name} exceeds 1 MiB"));
    }
    std::str::from_utf8(&file.data).map_err(|_| format!("expected UTF-8 in {name}"))
}

// Conan records MD5 for each uncompressed member, including symlink
// targets. Check these against the manifest without extracting any files.
fn archive(
    name: &str,
    data: &[u8],
    prefix: &str,
    checks: &mut BTreeMap<&str, &str>,
    budget: &mut u64,
) -> io::Result<()> {
    let decoder: Box<dyn Read + '_> = if name.ends_with(".tgz") {
        Box::new(flate2::read::MultiGzDecoder::new(data))
    } else if name.ends_with(".txz") {
        let stream =
            liblzma::stream::Stream::new_stream_decoder(128 << 20, liblzma::stream::CONCATENATED)?;
        Box::new(liblzma::read::XzDecoder::new_stream(data, stream))
    } else if name.ends_with(".tzst") {
        let mut d = zstd::stream::read::Decoder::new(data)?;
        d.window_log_max(26)?;
        Box::new(d)
    } else {
        return Err(io::Error::other("invalid Conan archive extension"));
    };
    let max = (*budget).min(256 << 20);
    let mut reader = decoder.take(max + 1);
    let mut archive = tar::Archive::new(&mut reader);
    for (i, entry) in archive.entries()?.enumerate() {
        if i >= 100_000 {
            return Err(io::Error::other("too many archive entries"));
        }
        let mut entry = entry?;
        let ty = entry.header().entry_type();
        if ty.is_dir() {
            continue;
        }
        let path = entry.path_bytes();
        let path = std::str::from_utf8(&path).map_err(io::Error::other)?;
        let path = format!("{prefix}{}", path.strip_prefix("./").unwrap_or(path));
        let check = checks
            .remove(path.as_str())
            .ok_or_else(|| io::Error::other("unexpected archive member"))?;
        let mut hash = Md5::new();
        if ty.is_file() {
            let mut buffer = [0; 32768];
            loop {
                let n = entry.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
            }
        } else if ty.is_symlink() {
            hash.update(
                entry
                    .link_name_bytes()
                    .ok_or_else(|| io::Error::other("missing symlink target"))?,
            );
        } else {
            return Err(io::Error::other("unsupported Conan archive member"));
        }
        if hex::encode(hash.finalize()) != check {
            return Err(io::Error::other("archive member digest mismatch"));
        }
    }
    io::copy(&mut reader, &mut io::sink())?;
    if reader.limit() == 0 {
        return Err(io::Error::other("Conan archive expansion limit exceeded"));
    }
    *budget -= max + 1 - reader.limit();
    Ok(())
}

fn verify(files: &Files<'_>, rev: &str, package: bool, budget: &mut u64) -> Result<i64, String> {
    let mut lines = metadata(files, "conanmanifest.txt")?.lines();
    let seconds = lines
        .next()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&s| s >= 0)
        .ok_or("invalid Conan timestamp")?;
    let mut checks = BTreeMap::new();
    for line in lines {
        let (path, md5) = line
            .rsplit_once(": ")
            .ok_or("invalid Conan manifest entry")?;
        if !pkgpod_model::valid_path(path)
            || md5.len() != 32
            || !md5.bytes().all(|b| b.is_ascii_hexdigit())
            || checks.insert(path, md5).is_some()
        {
            return Err("invalid or duplicate Conan manifest entry".into());
        }
    }
    // Conan normally uses the MD5 summary as its revision. SCM recipe
    // revisions instead use a source control commit ID.
    if package || rev.len() == 32 {
        let mut digest = Md5::new();
        for (path, md5) in &checks {
            digest.update(format!("{path}: {md5}\n"))
        }
        if hex::encode(digest.finalize()) != rev {
            return Err("revision and Conan manifest differ".into());
        }
    }
    let primary = if package {
        "conaninfo.txt"
    } else {
        "conanfile.py"
    };
    let data = &files
        .get(primary)
        .ok_or_else(|| format!("missing {primary}"))?
        .data;
    if checks.remove(primary) != Some(hex::encode(Md5::digest(data)).as_str()) {
        return Err(format!("{primary} checksum mismatch"));
    }
    let mut groups = std::collections::BTreeSet::new();
    for (&name, artifact) in files {
        if name == "conanmanifest.txt" || name == primary {
            continue;
        }
        let group = name.rsplit_once('.').ok_or("unexpected revision file")?.0;
        let prefix = match (package, group) {
            (true, "conan_package") | (false, "conan_export") => "",
            (false, "conan_sources") => "export_source/",
            _ => return Err(format!("unexpected Conan file {name}")),
        };
        if !groups.insert(group) {
            return Err("duplicate Conan archive".into());
        }
        archive(name, &artifact.data, prefix, &mut checks, budget)
            .map_err(|e| format!("{name}: {e}"))?;
    }
    if !checks.is_empty() || (package && !groups.contains("conan_package")) {
        return Err("incomplete Conan revision".into());
    }
    Ok(seconds)
}

// Preserve the settings, options and direct requirements used by
// conan list queries, following the original Conan package index.
fn info(text: &str) -> Value {
    let mut output = json!({});
    let mut section = "";
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s;
            continue;
        }
        match section {
            "settings" | "options" => {
                if let Some((k, v)) = line.split_once('=') {
                    output[section][k.trim()] = json!(v.trim());
                }
            }
            "requires" => {
                if output[section].is_null() {
                    output[section] = json!([])
                }
                if let Some(values) = output[section].as_array_mut() {
                    values.push(json!(line))
                }
            }
            _ => {}
        }
    }
    output
}

fn asset(index: &mut Index, path: String, value: &Value) -> Result<(), String> {
    index
        .assets
        .insert(path, serde_json::to_vec(value).map_err(|e| e.to_string())?);
    Ok(())
}

fn link(index: &mut Index, dir: &str, files: &Files<'_>) -> Result<(), String> {
    let mut listing = json!({});
    for (&name, file) in files {
        listing[name] = json!({});
        index
            .aliases
            .insert(format!("{dir}/files/{name}"), file.entry.path.clone());
    }
    asset(index, format!("{dir}/files"), &json!({"files":listing}))
}

fn revisions<'a>(
    index: &mut Index,
    dir: &str,
    reference: &str,
    mut values: Vec<(i64, &'a str)>,
) -> Result<&'a str, String> {
    values.sort_unstable_by(|a, b| b.cmp(a));
    let latest = values.first().ok_or("missing revision")?.1;
    let mut items = vec![];
    for (seconds, id) in values {
        let time = OffsetDateTime::from_unix_timestamp(seconds)
            .map_err(|e| e.to_string())?
            .format(&Rfc3339)
            .map_err(|e| e.to_string())?;
        items.push(json!({"time":time,"revision":id}));
    }
    asset(index, format!("{dir}/latest"), &items[0])?;
    asset(index, format!("{dir}/revisions/latest"), &items[0])?;
    asset(
        index,
        format!("{dir}/revisions"),
        &json!({"reference":reference,"revisions":items}),
    )?;
    Ok(latest)
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut recipes: BTreeMap<_, BTreeMap<&str, Recipe<'_>>> = BTreeMap::new();
    for file in files {
        let path = &file.entry.path;
        let parts: Vec<_> = path.split('/').collect();
        let &[name, version, user, channel, rrev, ref tail @ ..] = parts.as_slice() else {
            return Err(format!("invalid Conan path {path}"));
        };
        if ![name, version, user, channel].into_iter().all(valid_part) || !valid_revision(rrev) {
            return Err("invalid Conan reference".into());
        }
        let recipe = recipes
            .entry((name, version, user, channel))
            .or_default()
            .entry(rrev)
            .or_default();
        let (group, filename) = match *tail {
            [filename] => (&mut recipe.files, filename),
            ["packages", pid, prev, filename] if valid_revision(pid) && valid_revision(prev) => (
                recipe
                    .packages
                    .entry(pid)
                    .or_default()
                    .entry(prev)
                    .or_default(),
                filename,
            ),
            _ => return Err(format!("invalid Conan path {path}")),
        };
        if group.insert(filename, file).is_some() {
            return Err(format!("duplicate Conan file {path}"));
        }
    }
    let mut index = Index::default();
    index.assets.insert("v1/ping".into(), b"{}".to_vec());
    let mut refs = vec![];
    let mut budget = 512 << 20;
    for ((name, version, user, channel), recipes) in recipes {
        let reference = match (user, channel) {
            ("_", "_") => format!("{name}/{version}"),
            (user, "_") => format!("{name}/{version}@{user}"),
            _ => format!("{name}/{version}@{user}/{channel}"),
        };
        let dir = format!("v2/conans/{name}/{version}/{user}/{channel}");
        let mut history = vec![];
        for (rrev, recipe) in recipes {
            let recipe_dir = format!("{dir}/revisions/{rrev}");
            history.push((verify(&recipe.files, rrev, false, &mut budget)?, rrev));
            link(&mut index, &recipe_dir, &recipe.files)?;
            let mut search = json!({});
            for (pid, packages) in recipe.packages {
                let pkg_dir = format!("{recipe_dir}/packages/{pid}");
                let mut versions = vec![];
                for (&prev, files) in &packages {
                    versions.push((verify(files, prev, true, &mut budget)?, prev));
                    link(&mut index, &format!("{pkg_dir}/revisions/{prev}"), files)?;
                }
                let pref = format!("{reference}#{rrev}:{pid}");
                let newest = revisions(&mut index, &pkg_dir, &pref, versions)?;
                search[pid] = info(metadata(&packages[newest], "conaninfo.txt")?);
            }
            asset(&mut index, format!("{recipe_dir}/search"), &search)?;
        }
        let newest = revisions(&mut index, &dir, &reference, history)?;
        let search = index.assets[&format!("{dir}/revisions/{newest}/search")].clone();
        index.assets.insert(format!("{dir}/search"), search);
        refs.push(reference);
    }
    asset(
        &mut index,
        "v2/conans/search".into(),
        &json!({"results":refs}),
    )?;
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe(time: i64, content: &str) -> (String, Vec<Artifact>) {
        let sums = format!("conanfile.py: {}\n", hex::encode(Md5::digest(content)));
        let revision = hex::encode(Md5::digest(&sums));
        let files = [
            ("conanfile.py", content.as_bytes().to_vec()),
            ("conanmanifest.txt", format!("{time}\n{sums}").into_bytes()),
        ]
        .into_iter()
        .map(|(path, data)| {
            let entry = pkgpod_model::Entry {
                path: format!("demo/1.0/dev/stable/{revision}/{path}"),
                size: data.len() as u64,
                sha256: String::new(),
            };
            Artifact { entry, data }
        })
        .collect();
        (revision, files)
    }
    #[test]
    fn latest_is_by_manifest_time_and_files_have_revision_aliases() {
        let (new, mut files) = recipe(100, "new");
        let (old, older) = recipe(25, "old");
        files.extend(older);
        let idx = build("/conan/", &files).unwrap();
        let dir = "v2/conans/demo/1.0/dev/stable";
        let read = |path: &str| {
            serde_json::from_slice::<Value>(&idx.assets[&format!("{dir}/{path}")]).unwrap()
        };
        assert_eq!(read("latest")["revision"], new);
        assert_eq!(read("revisions")["reference"], "demo/1.0@dev/stable");
        assert_eq!(read("revisions")["revisions"][1]["revision"], old);
        assert_eq!(
            idx.aliases[&format!("{dir}/revisions/{new}/files/conanfile.py")],
            files[0].entry.path
        );
    }

    #[test]
    fn missing_or_mismatched_files_fail_the_whole_index() {
        let (_, mut files) = recipe(12, "content");
        assert!(build("/", &files[..1]).is_err());
        files[0].data.push(0);
        assert!(build("/", &files).is_err());
        assert_eq!(
            info("[settings]\nos=Linux\n[options]\nshared=True\n[requires]\ndemo/1.0\n"),
            json!({"settings":{"os":"Linux"},"options":{"shared":"True"},"requires":["demo/1.0"]})
        );
    }
}
