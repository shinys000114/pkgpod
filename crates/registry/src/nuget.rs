// SPDX-License-Identifier: AGPL-3.0-only
//! NuGet v3 discovery, search, flat container and registration pages.
pub mod search;
use crate::{Artifact, Index, zip};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use quick_xml::events::Event;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::{cmp::Ordering, collections::BTreeMap};
const MAX_NUSPEC: u64 = 1 << 20;
type Result<T> = std::result::Result<T, String>;
fn invalid(message: impl Into<String>) -> String {
    message.into()
}
/// A package id: letters, digits, `._-`, at most 100.
fn check_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 100
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(invalid(format!("{id:?} is not a package id")))
    }
}

/// A NuGet version: up to four numbers, a prerelease, metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    nums: [u64; 4],
    pre: String,
}

impl Version {
    fn parse(s: &str) -> Result<Version> {
        let bad = || invalid(format!("{s:?} is not a package version"));
        let s = s.trim();
        if s.len() > 128 || s.ends_with('-') || s.ends_with('+') {
            return Err(bad());
        }
        let s = s.split_once('+').map_or(s, |x| x.0);
        let (nums_s, pre) = s.split_once('-').map_or((s, ""), |(a, b)| (a, b));
        let parts: Vec<&str> = nums_s.split('.').collect();
        if parts.is_empty() || parts.len() > 4 {
            return Err(bad());
        }
        let mut nums = [0u64; 4];
        for (i, p) in parts.iter().enumerate() {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            nums[i] = p.parse().map_err(|_| bad())?;
        }
        if !pre.is_empty()
            && (pre.split('.').any(str::is_empty)
                || !pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        {
            return Err(bad());
        }
        Ok(Version {
            nums,
            pre: pre.to_ascii_lowercase(),
        })
    }

    /// Normalized: three numbers (a fourth when not 0), the prerelease,
    /// no metadata, no leading zeros.
    fn normalized(&self) -> String {
        let [a, b, c, d] = self.nums;
        let mut s = if d != 0 {
            format!("{a}.{b}.{c}.{d}")
        } else {
            format!("{a}.{b}.{c}")
        };
        if !self.pre.is_empty() {
            s.push('-');
            s.push_str(&self.pre);
        }
        s
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        self.nums
            .cmp(&o.nums)
            .then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                _ => {
                    let p = |s: &str| semver::Prerelease::new(&s.to_ascii_lowercase()).ok();
                    match (p(&self.pre), p(&o.pre)) {
                        (Some(a), Some(b)) => a.cmp(&b),
                        _ => self
                            .pre
                            .to_ascii_lowercase()
                            .cmp(&o.pre.to_ascii_lowercase()),
                    }
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// What a .nuspec says.
#[derive(Debug, Clone, Default)]
struct Nuspec {
    id: String,
    version: String,
    authors: String,
    description: String,
    title: String,
    tags: String,
    project_url: String,
    /// (target framework, [(id, range)]).
    groups: Vec<(String, Vec<(String, String)>)>,
    /// The names its `<packageTypes>` give (`SymbolsPackage` for a
    /// symbol package).
    package_types: Vec<String>,
}

impl Nuspec {
    /// Whether it says it is a symbol package (.snupkg).
    fn symbols(&self) -> bool {
        self.package_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case("SymbolsPackage"))
    }
}

fn attr(e: &quick_xml::events::BytesStart, name: &str) -> String {
    e.attributes()
        .flatten()
        .find(|a| a.key.local_name().as_ref() == name)
        .and_then(|a| {
            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned())
        })
        .unwrap_or_default()
}

/// The text a reference stands for (`amp`, `#38`, `#x26`).
fn reference(name: &str) -> String {
    let code = match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => name.strip_prefix('#').and_then(|n| {
            match n.strip_prefix('x').or_else(|| n.strip_prefix('X')) {
                Some(h) => u32::from_str_radix(h, 16).ok(),
                None => n.parse().ok(),
            }
            .and_then(char::from_u32)
        }),
    };
    code.map_or_else(|| format!("&{name};"), String::from)
}

/// Reads a .nuspec's metadata.
fn parse_nuspec(xml: &[u8]) -> Result<Nuspec> {
    let mut r = quick_xml::Reader::from_reader(xml);
    let mut n = Nuspec::default();
    r.config_mut().expand_empty_elements = true;
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut ungrouped = Vec::new();
    let mut group: Option<(String, Vec<(String, String)>)> = None;
    let mut root = false;
    let mut count = 0;
    let mut buf = Vec::new();
    loop {
        count += 1;
        if count > 65536 || path.len() > 64 {
            return Err("NuGet metadata is too complex".into());
        }
        let ev = r
            .read_event_into(&mut buf)
            .map_err(|e| invalid(format!("the .nuspec: {e}")))?;
        match ev {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_string();
                if path.is_empty() {
                    if root || name != "package" {
                        return Err("Expected one NuGet package".into());
                    }
                    root = true;
                }
                if name == "dependency"
                    && path
                        .last()
                        .is_some_and(|p| p == "dependencies" || p == "group")
                {
                    let d = (attr(&e, "id"), attr(&e, "version"));
                    check_id(&d.0)?;
                    match &mut group {
                        Some((_, ds)) => ds.push(d),
                        None => ungrouped.push(d),
                    }
                }
                if name == "group" && path.last().is_some_and(|p| p == "dependencies") {
                    group = Some((attr(&e, "targetFramework"), Vec::new()));
                }
                if name == "packageType" && path.last().is_some_and(|p| p == "packageTypes") {
                    n.package_types.push(attr(&e, "name"));
                }
                path.push(name);
                text.clear();
            }
            Event::DocType(_) => return Err("Unsupported NuGet DTD".into()),
            Event::CData(t) => text.push_str(&t.into_inner()),
            Event::Text(t) => text.push_str(&t.into_inner()),
            Event::GeneralRef(g) => text.push_str(&reference(&g.into_inner())),
            Event::End(e) => {
                let name = e.local_name().as_ref().to_string();
                if path.len() == 3 && path[1] == "metadata" {
                    let v = text.trim().to_string();
                    match name.as_str() {
                        "id" if n.id.is_empty() => n.id = v,
                        "version" if n.version.is_empty() => n.version = v,
                        "id" | "version" => return Err("Repeated NuGet coordinate".into()),
                        "authors" => n.authors = v,
                        "description" => n.description = v,
                        "title" => n.title = v,
                        "tags" => n.tags = v,
                        "projectUrl" => n.project_url = v,
                        _ => {}
                    }
                }
                if name == "group"
                    && let Some(g) = group.take()
                {
                    n.groups.push(g);
                }
                path.pop();
                text.clear();
            }
            Event::Eof if path.is_empty() && root => break,
            Event::Eof => return Err("Incomplete NuGet metadata".into()),
            _ => {}
        }
        buf.clear();
    }
    if !ungrouped.is_empty() {
        n.groups.push((String::new(), ungrouped));
    }
    Ok(n)
}

/// Reads a .nupkg: a zip with `<id>.nuspec` at its top.
fn read_nupkg(data: &[u8]) -> Result<(Nuspec, Vec<u8>)> {
    let members = zip::members(data).map_err(|e| invalid(e.to_string()))?;
    let mut candidates = members
        .iter()
        .filter(|m| !m.name.contains('/') && m.name.to_ascii_lowercase().ends_with(".nuspec"));
    let m = candidates.next().ok_or("Missing top-level .nuspec")?;
    if candidates.next().is_some() {
        return Err("Multiple top-level .nuspec files".into());
    }
    let xml = zip::read(data, m, MAX_NUSPEC).map_err(|e| invalid(e.to_string()))?;
    let n = parse_nuspec(&xml)?;
    check_id(&n.id)?;
    if n.symbols() {
        return Err("NuGet symbol packages require a separate symbol server".into());
    }
    Ok((n, xml))
}

fn emit(index: &mut Index, name: String, value: &Value) -> Result<()> {
    index
        .assets
        .insert(name, serde_json::to_vec(value).map_err(|e| e.to_string())?);
    Ok(())
}

pub fn build(base: &str, files: &[Artifact]) -> Result<Index> {
    let mut out = Index::default();
    let mut versions = BTreeMap::<String, BTreeMap<Version, (Value, search::Release)>>::new();
    let mut remaining = 24usize << 20;
    emit(
        &mut out,
        "index.json".into(),
        &json!({
            "version":"3.0.0",
            "resources":[
                {"@id":format!("{base}v3-flatcontainer/"),"@type":"PackageBaseAddress/3.0.0"},
                {"@id":format!("{base}registration/"),"@type":"RegistrationsBaseUrl/3.6.0"},
                {"@id":format!("{base}registration/"),"@type":"RegistrationsBaseUrl"},
                {"@id":format!("{base}{}",search::ROUTE),"@type":"SearchQueryService"}
            ]
        }),
    )?;
    for item in files {
        if !item.entry.path.to_ascii_lowercase().ends_with(".nupkg") {
            return Err("Expected a .nupkg file".into());
        }
        let (spec, xml) = read_nupkg(&item.data)?;
        remaining = remaining
            .checked_sub(xml.len())
            .ok_or("Combined NuGet metadata exceeds 24 MiB")?;
        let id = spec.id.to_ascii_lowercase();
        let version = Version::parse(&spec.version)?;
        let v = version.normalized();
        let by_id = versions.entry(id.clone()).or_default();
        if by_id.contains_key(&version) {
            return Err(format!("Duplicate NuGet package: {id} {v}"));
        }
        let prefix = format!("v3-flatcontainer/{id}/{v}/");
        let package = format!("{prefix}{id}.{v}.nupkg");
        let url = format!("{base}{package}");
        let reg = format!("registration/{id}/");
        let leaf_url = format!("{base}{reg}{v}.json");
        let hit = search::Release::new(
            &spec,
            &v,
            format!("{base}{reg}index.json"),
            leaf_url.clone(),
        );
        let hash = STANDARD.encode(Sha512::digest(&item.data));
        let groups=spec.groups.into_iter().map(|(target,ds)|{
            let deps=ds.into_iter().map(|(name,range)|json!({
              "id":name,"range":range,"registration":format!("{base}registration/{}/index.json",name.to_ascii_lowercase())
            })).collect::<Vec<_>>();
            let mut group=json!({"dependencies":deps});
            if !target.is_empty(){group["targetFramework"]=json!(target);}
            group
        }).collect::<Vec<_>>();
        let leaf = json!({"@id":leaf_url,"listed":true,"packageContent":url,
            "registration":format!("{base}{reg}index.json"),
            "catalogEntry":{"@id":leaf_url, "id":spec.id, "version":v,
                "authors":spec.authors,"description":spec.description,"title":spec.title,
                "tags":spec.tags,"projectUrl":spec.project_url,"listed":true,"packageContent":url,
                "packageHash":hash,"packageHashAlgorithm":"SHA512","packageSize":item.entry.size,
                "dependencyGroups":groups}});
        emit(&mut out, format!("{reg}{v}.json"), &leaf)?;
        out.assets.insert(format!("{prefix}{id}.nuspec"), xml);
        out.assets
            .insert(format!("{package}.sha512"), hash.into_bytes());
        if item.entry.path != package {
            out.aliases.insert(package, item.entry.path.clone());
        }
        by_id.insert(version, (leaf, hit));
    }
    let mut rows = Vec::with_capacity(versions.len());
    for (id, entries) in versions {
        let tags = entries.keys().map(Version::normalized).collect::<Vec<_>>();
        emit(
            &mut out,
            format!("v3-flatcontainer/{id}/index.json"),
            &json!({"versions":tags}),
        )?;
        let reg = format!("registration/{id}/index.json");
        let (items, hits): (Vec<_>, Vec<_>) = entries.into_values().unzip();
        rows.push(hits);
        let lower = &tags[0];
        let upper = &tags[tags.len() - 1];
        emit(
            &mut out,
            reg.clone(),
            &json!({"@id":format!("{base}{reg}"),"count":1,
            "items":[{"@id":format!("{base}{reg}#page/{lower}/{upper}"),"count":items.len(),
                "lower":lower,"upper":upper,"items":items}]}),
        )?;
    }
    search::save(&mut out, rows)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nuspec_and_normalized_identity() {
        let n=parse_nuspec(br#"<package><metadata><id>My.Test</id><version>1.02</version><dependencies><group targetFramework="net8.0"><dependency id="Core" version="[1.0,2.0)" /></group></dependencies></metadata></package>"#).unwrap();
        assert_eq!(n.groups[0].1[0].0, "Core");
        assert_eq!(Version::parse(&n.version).unwrap().normalized(), "1.2.0");
        assert_eq!(
            Version::parse("2.1.2.0-Beta.4+ci").unwrap().normalized(),
            "2.1.2-beta.4"
        );
        assert!(parse_nuspec(b"<package>").is_err());
        assert!(read_nupkg(b"not a package").is_err());
    }
}
