// SPDX-License-Identifier: AGPL-3.0-only
//! Python Simple Repository pages (HTML and JSON) and core metadata.
//! Name normalization and distribution identity checks adapted from
//! pkgpod's original crates/formats/pypi/src/dist.rs.
use crate::{Artifact, Index, npm::tar_metadata, yanks, zip};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::Cursor};

pub(crate) fn normalized(name: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut separator = false;
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            if separator {
                out.push('-')
            }
            out.push(byte.to_ascii_lowercase() as char);
            separator = false;
        } else if b"._-".contains(&byte) && !out.is_empty() {
            separator = true
        } else {
            return Err("invalid Python project name".into());
        }
    }
    if separator || out.is_empty() || name.len() > 200 {
        return Err("invalid Python project name".into());
    }
    Ok(out)
}

struct Metadata {
    project: String,
    version: String,
    requires_python: Option<String>,
}

impl Metadata {
    fn parse(raw: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(raw).map_err(|_| "core metadata must be UTF-8")?;
        let mut fields: [Option<String>; 3] = [None, None, None];
        let mut current: Option<usize> = None;
        for line in text.lines() {
            if line.is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                if let Some(field) = current.and_then(|i| fields[i].as_mut()) {
                    field.push(' ');
                    field.push_str(line.trim());
                }
                continue;
            }
            let (key, value) = line.split_once(':').ok_or("malformed metadata header")?;
            current = ["Name", "Version", "Requires-Python"]
                .iter()
                .position(|k| key.eq_ignore_ascii_case(k));
            if let Some(i) = current
                && fields[i].replace(value.trim().to_owned()).is_some()
            {
                return Err("duplicate core metadata header".into());
            }
        }
        let [name, version, requires_python] = fields;
        let project = normalized(&name.ok_or("missing Name")?)?;
        let version = version.ok_or("missing Version")?;
        if version.is_empty()
            || version.len() > 128
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+!-".contains(&b))
        {
            return Err("invalid Python version".into());
        }
        if requires_python
            .as_ref()
            .is_some_and(|v| v.len() > 4096 || v.chars().any(char::is_control))
        {
            return Err("invalid Requires-Python".into());
        }
        Ok(Self {
            project,
            version,
            requires_python,
        })
    }

    fn matches(&self, project: &str, version: &str) -> Result<(), String> {
        if normalized(project)? != self.project || version != self.version {
            return Err("filename and core metadata differ".into());
        }
        Ok(())
    }
}

fn wheel(stem: &str, data: &[u8]) -> Result<(Metadata, Vec<u8>), String> {
    let parts: Vec<_> = stem.split('-').collect();
    if !matches!(parts.len(), 5 | 6)
        || parts.iter().any(|p| p.is_empty())
        || (parts.len() == 6 && !parts[2].as_bytes()[0].is_ascii_digit())
    {
        return Err("invalid wheel filename".into());
    }
    let members =
        zip::directory(&mut Cursor::new(data), 100_000, true).map_err(|e| e.to_string())?;
    if members.len() > 100_000 {
        return Err("too many wheel members".into());
    }
    let mut candidates = members.iter().filter_map(|m| {
        let dir = m.name.strip_suffix(".dist-info/METADATA")?;
        (!dir.contains('/')).then_some((m, dir))
    });
    let (member, dir) = candidates.next().ok_or("missing .dist-info/METADATA")?;
    if candidates.next().is_some() {
        return Err("ambiguous wheel metadata".into());
    }
    let raw = zip::read(data, member, 1 << 20).map_err(|e| e.to_string())?;
    let metadata = Metadata::parse(&raw)?;
    metadata.matches(parts[0], parts[1])?;
    let (name, version) = dir.split_once('-').ok_or("invalid dist-info directory")?;
    metadata.matches(name, version)?;
    Ok((metadata, raw))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(title: &str) -> String {
    format!(
        "<!doctype html><html><head><title>{title}</title><meta name=\"pypi:repository-version\" content=\"1.0\"></head><body>\n"
    )
}

fn insert(index: &mut Index, dir: &str, html: String, json: Value) -> Result<(), String> {
    index.assets.insert(
        format!("{dir}/index.html"),
        (html + "</body></html>\n").into_bytes(),
    );
    index.assets.insert(
        format!("{dir}/index.json"),
        serde_json::to_vec(&json).map_err(|e| e.to_string())?,
    );
    Ok(())
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index, String> {
    let mut index = Index::default();
    let mut projects: BTreeMap<String, BTreeMap<&str, (String, Value)>> = BTreeMap::new();
    let mut scans = 512 << 20;
    let mut sidecars = 0;
    let mut withdrawals = yanks::Yanks::read(files, true)?;
    for file in files.iter().filter(|f| f.entry.path != yanks::PATH) {
        let path = &file.entry.path;
        let name = path.rsplit('/').next().ok_or("missing filename")?;
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+!-".contains(&b))
        {
            return Err(format!("{path}: invalid distribution filename"));
        }
        let (metadata, sidecar) = if let Some(stem) = name.strip_suffix(".whl") {
            let (m, raw) = wheel(stem, &file.data).map_err(|e| format!("{name}: {e}"))?;
            (m, Some(raw))
        } else if let Some(stem) = name.strip_suffix(".tar.gz") {
            let expected = format!("{stem}/PKG-INFO");
            let raw = tar_metadata(&file.data, &mut scans, |p| p == expected)
                .map_err(|e| format!("{name}: {e}"))?;
            let m = Metadata::parse(&raw)?;
            let (project, version) = stem.rsplit_once('-').ok_or("invalid sdist filename")?;
            m.matches(project, version)?;
            // sdist build metadata may be dynamic. Only wheels advertise
            // a sidecar with the exact metadata a client will install.
            (m, None)
        } else {
            return Err(format!("{name}: expected .whl or .tar.gz"));
        };
        let project = metadata.project;
        let location = format!("packages/{project}/{name}");
        if &location != path {
            index.aliases.insert(location.clone(), path.clone());
        }
        let url = format!("{base}{location}");
        let hash = &file.entry.sha256;
        let mut item =
            json!({"filename":name,"url":url,"hashes":{"sha256":hash},"size":file.entry.size});
        let mut attrs = String::new();
        if let Some(reason) = withdrawals.reason(&project, &metadata.version, Some(name)) {
            attrs += &format!(" data-yanked=\"{}\"", escape(reason));
            item["yanked"] = if reason.is_empty() {
                json!(true)
            } else {
                json!(reason)
            };
        } else {
            item["yanked"] = json!(false);
        }
        if let Some(spec) = metadata.requires_python {
            attrs += &format!(" data-requires-python=\"{}\"", escape(&spec));
            item["requires-python"] = json!(spec);
        }
        if let Some(raw) = sidecar {
            sidecars += raw.len();
            if sidecars > 32 << 20 {
                return Err("wheel metadata exceeds 32 MiB".into());
            }
            let sha = hex::encode(Sha256::digest(&raw));
            attrs += &format!(
                " data-core-metadata=\"sha256={sha}\" data-dist-info-metadata=\"sha256={sha}\""
            );
            item["core-metadata"] = json!({"sha256":sha});
            item["dist-info-metadata"] = json!({"sha256":sha});
            index.assets.insert(format!("{location}.metadata"), raw);
        }
        let link = format!(
            "<a href=\"{}#sha256={hash}\"{attrs}>{name}</a><br>\n",
            escape(&url)
        );
        if projects
            .entry(project)
            .or_default()
            .insert(name, (link, item))
            .is_some()
        {
            return Err(format!("duplicate distribution {name}"));
        }
    }
    withdrawals.check()?;
    let mut root = page("Simple index");
    let mut names = vec![];
    for (project, artifacts) in projects {
        let mut html = page(&project);
        let mut items = vec![];
        for (link, item) in artifacts.into_values() {
            html += &link;
            items.push(item);
        }
        root += &format!("<a href=\"{project}/\">{project}</a><br>\n");
        names.push(json!({"name":project}));
        insert(
            &mut index,
            &format!("simple/{project}"),
            html,
            json!({"meta":{"api-version":"1.0"},"name":project,"files":items}),
        )?;
    }
    insert(
        &mut index,
        "simple",
        root,
        json!({"meta":{"api-version":"1.0"},"projects":names}),
    )?;
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    const META: &[u8] =
        b"Metadata-Version: 2.1\nName: Demo._pkg\nVersion: 1.2\nRequires-Python: >=3.8,<4\n\nBody";
    fn file() -> Artifact {
        let data = zip::make(&[("demo_pkg-1.2.dist-info/METADATA", META, true)]);
        let entry = pkgpod_model::Entry {
            path: "demo_pkg-1.2-py3-none-any.whl".into(),
            sha256: hex::encode(Sha256::digest(&data)),
            size: data.len() as u64,
        };
        Artifact { entry, data }
    }
    #[test]
    fn html_json_and_core_metadata_agree() {
        let idx = build("/pypi/", &[file()]).unwrap();
        let html = std::str::from_utf8(&idx.assets["simple/demo-pkg/index.html"]).unwrap();
        assert!(html.contains("data-requires-python=\"&gt;=3.8,&lt;4\""));
        let json: Value =
            serde_json::from_slice(&idx.assets["simple/demo-pkg/index.json"]).unwrap();
        let item = &json["files"][0];
        assert_eq!(
            item["core-metadata"]["sha256"],
            hex::encode(Sha256::digest(META))
        );
        assert_eq!(item["requires-python"], ">=3.8,<4");
        let url = item["url"].as_str().unwrap();
        assert!(html.contains(url));
        let path = url.strip_prefix("/pypi/").unwrap();
        assert_eq!(idx.assets[&format!("{path}.metadata")], META);
        assert_eq!(idx.aliases[path], file().entry.path);
    }
    #[test]
    fn duplicate_files_and_mismatched_names_are_rejected() {
        assert!(build("/", &[file(), file()]).is_err());
        let mut f = file();
        f.entry.path = "other-1.2-py3-none-any.whl".into();
        assert!(build("/", &[f]).is_err());
        assert!(Metadata::parse(b"Name: a\nName: b\nVersion: 1").is_err());
    }
}
