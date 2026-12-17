// SPDX-License-Identifier: AGPL-3.0-only
//! Go module proxy layout, adapted from pkgpod's crates/formats/go.
//! Upload a module zip as produced by x/mod/zip. The archive root identifies
//! the module and version even if the uploaded filename is unrelated.

use crate::{Artifact, Index, zip};
use semver::Version;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
};

const MAX_MOD: u64 = 16 << 20;
const MAX_MEMBERS: u64 = 100_000;

fn escape(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            escaped.push('!');
        }
        escaped.push(c.to_ascii_lowercase());
    }
    escaped
}

fn version(path: &str, tag: &str) -> Result<Version, String> {
    let host = path.split('/').next().unwrap_or_default();
    if path.len() > 512
        || !host.contains('.')
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-".contains(&c))
        || path.split('/').any(|p| {
            p.is_empty()
                || p.starts_with('.')
                || p.ends_with('.')
                || !p
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
        })
    {
        return Err("invalid Go module path".into());
    }
    let v = tag
        .strip_prefix('v')
        .and_then(|s| Version::parse(s).ok())
        .ok_or("expected a Go module version (v1.2.3)")?;
    let compatible = v.build.is_empty();
    let ok = if path.starts_with("gopkg.in/") {
        path.trim_end_matches("-unstable")
            .ends_with(&format!(".v{}", v.major))
            && compatible
    } else if let Some((_, major)) = path.rsplit_once("/v")
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        compatible && v.major >= 2 && major == v.major.to_string()
    } else if v.major >= 2 {
        v.build.as_str() == "incompatible"
    } else {
        compatible
    };
    if !ok {
        return Err(format!("{path}@{tag}: version does not match module path"));
    }
    Ok(v)
}

fn pseudo_time(v: &Version) -> Option<String> {
    let (head, rev) = v.pre.as_str().rsplit_once('-')?;
    let ts = head.rsplit('.').next()?;
    if ts.len() != 14
        || !ts.bytes().all(|b| b.is_ascii_digit())
        || rev.len() != 12
        || !rev.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &ts[..4],
        &ts[4..6],
        &ts[6..8],
        &ts[8..10],
        &ts[10..12],
        &ts[12..]
    ))
}

fn parse(data: &[u8]) -> Result<(String, Version, Vec<u8>), String> {
    let members =
        zip::directory(&mut Cursor::new(data), MAX_MEMBERS, true).map_err(|e| e.to_string())?;
    if members.len() as u64 > MAX_MEMBERS {
        return Err("too many Go module zip entries".into());
    }
    let (module, tag) = members
        .first()
        .and_then(|m| m.name.split_once('@'))
        .and_then(|(module, tail)| Some((module, tail.split_once('/')?.0)))
        .ok_or("expected <module>@<version>/ in Go module zip")?;
    let v = version(module, tag)?;
    let prefix = format!("{module}@{tag}/");
    let mut size = 0u64;
    let mut names = BTreeSet::new();
    let mut gomod = None;
    for member in &members {
        let name = member
            .name
            .strip_prefix(&prefix)
            .ok_or("mixed Go module roots")?;
        size = size.saturating_add(member.size);
        if size > 500 << 20 || member.encrypted() || !matches!(member.method, 0 | 8) {
            return Err("unsupported Go module zip member or expanded size".into());
        }
        if name.is_empty() {
            continue;
        }
        let path = name.strip_suffix('/').unwrap_or(name);
        if !pkgpod_model::valid_path(path) || !names.insert(path.to_lowercase()) {
            return Err("invalid or duplicate Go module zip path".into());
        }
        if path
            .rsplit('/')
            .next()
            .is_some_and(|p| p.eq_ignore_ascii_case("go.mod"))
        {
            if name != "go.mod" {
                return Err("expected go.mod only at module root".into());
            }
            let raw = zip::read(data, member, MAX_MOD).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8 in go.mod")?;
            let mut directives = text.lines().filter_map(|line| {
                let line = line.split("//").next()?.trim();
                let rest = line.strip_prefix("module")?;
                rest.starts_with([' ', '\t'])
                    .then(|| rest.trim().trim_matches(['"', '`']))
            });
            if directives.next() != Some(module) || directives.next().is_some() {
                return Err("go.mod and zip module path disagree".into());
            }
            gomod = Some(raw);
        }
    }
    // Older modules may predate go.mod. Go proxies synthesize one for them.
    Ok((
        module.to_owned(),
        v,
        gomod.unwrap_or_else(|| format!("module {module}\n").into_bytes()),
    ))
}

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut modules = BTreeMap::<String, BTreeSet<Version>>::new();
    let mut budget: usize = 32 << 20;
    for f in files {
        if !f.entry.path.ends_with(".zip") {
            return Err("expected a Go module .zip".into());
        }
        let (module, v, gomod) = parse(&f.data)?;
        budget = budget
            .checked_sub(gomod.len())
            .ok_or("Go metadata exceeds 32 MiB")?;
        let root = escape(&module);
        let path = format!("{root}/@v/{}", escape(&format!("v{v}")));
        if !modules.entry(root).or_default().insert(v.clone()) {
            return Err(format!("duplicate module {module}@v{v}"));
        }
        let archive = format!("{path}.zip");
        if archive != f.entry.path {
            index.aliases.insert(archive, f.entry.path.clone());
        }
        index.assets.insert(format!("{path}.mod"), gomod);
        // A tagged archive has no authoritative commit time. The protocol
        // permits omitting it; a pseudo-version encodes the exact UTC time.
        let mut info = json!({"Version":format!("v{v}")});
        if let Some(time) = pseudo_time(&v) {
            info["Time"] = json!(time);
        }
        index
            .assets
            .insert(format!("{path}.info"), info.to_string().into_bytes());
    }
    for (module, versions) in modules {
        let mut list = String::new();
        for v in &versions {
            if pseudo_time(v).is_none() {
                list.push_str(&format!("v{v}\n"));
            }
        }
        index
            .assets
            .insert(format!("{module}/@v/list"), list.into_bytes());
        // Ordered versions make equal-priority ties select the highest tag.
        let v = versions
            .iter()
            .max_by_key(|v| {
                let time = pseudo_time(v);
                (v.pre.is_empty(), time.is_none(), time)
            })
            .expect("nonempty version set");
        let info = format!("{module}/@v/{}.info", escape(&format!("v{v}")));
        index
            .assets
            .insert(format!("{module}/@latest"), index.assets[&info].clone());
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::Entry;

    fn archive(tag: &str) -> Artifact {
        let name = format!("example.com/Tools@{tag}/go.mod");
        let data = zip::make(&[(&name, b"module example.com/Tools\n", true)]);
        Artifact {
            entry: Entry {
                path: format!("{tag}.zip"),
                sha256: "0".repeat(64),
                size: data.len() as u64,
            },
            data,
        }
    }

    #[test]
    fn escaped_names_sorted_versions_latest_release_and_pseudo_time() {
        let files = [
            "v1.11.0",
            "v1.3.0",
            "v1.12.0-RC",
            "v1.12.0-0.20250601080910-abc123abc123",
        ]
        .map(archive);
        let index = build("", &files).unwrap();
        assert_eq!(
            index.assets["example.com/!tools/@v/list"],
            b"v1.3.0\nv1.11.0\nv1.12.0-RC\n"
        );
        assert_eq!(
            index.assets["example.com/!tools/@latest"],
            index.assets["example.com/!tools/@v/v1.11.0.info"]
        );
        assert_eq!(
            index.aliases["example.com/!tools/@v/v1.12.0-!r!c.zip"],
            "v1.12.0-RC.zip"
        );
        let info: serde_json::Value = serde_json::from_slice(
            &index.assets["example.com/!tools/@v/v1.12.0-0.20250601080910-abc123abc123.info"],
        )
        .unwrap();
        assert_eq!(info["Time"], "2025-06-01T08:09:10Z");
    }

    #[test]
    fn path_version_and_declared_module_must_agree() {
        assert!(version("example.com/lib/v2", "v2.0.0").is_ok());
        assert!(version("example.com/lib", "v2.0.0").is_err());
        assert!(version("example.com/lib/v2", "v1.0.0").is_err());
        assert!(
            parse(&zip::make(&[(
                "example.com/lib@v1.0.0/go.mod",
                b"module example.com/other",
                false
            )]))
            .is_err()
        );
        assert!(build("", &[archive("v1.0.0"), archive("v1.0.0")]).is_err());
    }
}
