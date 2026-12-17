// SPDX-License-Identifier: AGPL-3.0-only
//! Terraform module and provider registries, v1. Protocol fields and archive
//! conventions adapted from pkgpod's original crates/formats/terraform.
use crate::{Artifact, Index, zip};
use semver::Version;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Read},
};

fn part(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

fn platform(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn version(text: &str) -> Result<Version, String> {
    Version::parse(text).map_err(|e| format!("invalid Terraform version: {e}"))
}

fn check_module(data: &[u8], budget: &mut u64) -> io::Result<()> {
    let limit = (*budget).min(128 << 20);
    let mut reader = flate2::read::GzDecoder::new(data).take(limit + 1);
    let mut archive = tar::Archive::new(&mut reader);
    let mut found = false;
    for (i, item) in archive.entries()?.raw(true).enumerate() {
        if i >= 50_000 {
            return Err(io::Error::other("too many module files"));
        }
        let item = item?;
        if !item.header().entry_type().is_file() {
            continue;
        }
        let path = item.path_bytes();
        let path = std::str::from_utf8(&path).map_err(io::Error::other)?;
        let path = path.strip_prefix("./").unwrap_or(path);
        if !pkgpod_model::valid_path(path) {
            return Err(io::Error::other("invalid module path"));
        }
        if !path.contains('/')
            && [".tf", ".tf.json", ".tofu", ".tofu.json"]
                .iter()
                .any(|ext| path.ends_with(ext))
        {
            found = true;
        }
    }
    // Read through the gzip trailer even when configuration was found early.
    io::copy(&mut reader, &mut io::sink())?;
    if reader.limit() == 0 {
        return Err(io::Error::other("module expansion limit exceeded"));
    }
    *budget -= limit + 1 - reader.limit();
    if !found {
        return Err(io::Error::other(
            "expected .tf or .tofu configuration in the module root",
        ));
    }
    Ok(())
}

fn check_provider(
    data: &[u8],
    kind: &str,
    release: &str,
    os: &str,
    budget: &mut u64,
) -> Result<&'static str, String> {
    let members = zip::directory(&mut Cursor::new(data), 1024, true).map_err(|e| e.to_string())?;
    if members.len() > 1024 {
        return Err("too many provider zip members".into());
    }
    let expected = format!("terraform-provider-{kind}_v{release}");
    let mut protocol = None;
    let mut names = BTreeSet::new();
    let mut remaining = (*budget).min(256 << 20);
    for member in members {
        let name = member.name.as_str();
        if !pkgpod_model::valid_path(name.trim_end_matches('/'))
            || !names.insert(member.name.clone())
        {
            return Err("invalid or duplicate provider zip path".into());
        }
        // Check each member's uncompressed size and CRC before signing.
        zip::read(data, &member, remaining).map_err(|e| e.to_string())?;
        remaining -= member.size;
        *budget -= member.size;
        if !name.starts_with("terraform-provider-") {
            continue;
        }
        if protocol.is_some() || member.size == 0 {
            return Err("expected one nonempty provider program".into());
        }
        let program = if os == "windows" {
            name.strip_suffix(".exe").unwrap_or(name)
        } else {
            name
        };
        protocol = match program.strip_prefix(&expected) {
            Some("" | "_x5") => Some("5.0"),
            Some("_x6") => Some("6.0"),
            _ => return Err(format!("expected {expected} in provider zip")),
        };
    }
    protocol.ok_or_else(|| format!("missing {expected} in provider zip"))
}

struct Package<'a> {
    os: &'a str,
    arch: &'a str,
    filename: &'a str,
    protocol: &'static str,
    file: &'a Artifact,
}

type Releases<'a> = BTreeMap<Version, BTreeMap<&'a str, Package<'a>>>;

fn encode(value: Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&value).map_err(|e| e.to_string())
}

pub fn build(
    base: &str,
    files: &[Artifact],
    key: Option<(&str, &str)>,
    sign: impl Fn(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Index, String> {
    let mut modules: BTreeMap<String, BTreeSet<Version>> = BTreeMap::new();
    let mut providers: BTreeMap<String, Releases<'_>> = BTreeMap::new();
    let mut budget = 512 << 20;
    if files.is_empty() {
        return Err("expected a Terraform module or provider".into());
    }
    for file in files {
        let path = file.entry.path.as_str();
        match path.split('/').collect::<Vec<_>>()[..] {
            ["modules", ns, name, system, archive] if part(ns) && part(name) && part(system) => {
                let release = version(
                    archive
                        .strip_suffix(".tar.gz")
                        .ok_or("expected a module .tar.gz")?,
                )?;
                check_module(&file.data, &mut budget).map_err(|e| format!("{path}: {e}"))?;
                if !modules
                    .entry(format!("modules/{ns}/{name}/{system}"))
                    .or_default()
                    .insert(release)
                {
                    return Err("duplicate Terraform module version".into());
                }
            }
            ["providers", ns, kind, release, filename] if part(ns) && part(kind) => {
                if key.is_none() {
                    return Err("Terraform providers require a signing key".into());
                }
                let parsed = version(release)?;
                let prefix = format!("terraform-provider-{kind}_{release}_");
                let (os, arch) = filename
                    .strip_prefix(&prefix)
                    .and_then(|suffix| suffix.strip_suffix(".zip"))
                    .and_then(|suffix| suffix.split_once('_'))
                    .filter(|(os, arch)| platform(os) && platform(arch))
                    .ok_or("invalid Terraform provider filename or platform")?;
                let protocol = check_provider(&file.data, kind, release, os, &mut budget)
                    .map_err(|e| format!("{path}: {e}"))?;
                let pkg = Package {
                    os,
                    arch,
                    filename,
                    protocol,
                    file,
                };
                if providers
                    .entry(format!("providers/{ns}/{kind}"))
                    .or_default()
                    .entry(parsed)
                    .or_default()
                    .insert(filename, pkg)
                    .is_some()
                {
                    return Err("duplicate Terraform provider platform".into());
                }
            }
            _ => return Err(format!("unexpected Terraform archive path: {path}")),
        }
    }

    let mut index = Index::default();
    for (path, releases) in modules {
        let mut versions = Vec::new();
        for release in releases.iter().rev() {
            versions.push(json!({"version":release.to_string()}));
            // The HTTP layer emits X-Terraform-Get for these empty routes.
            index
                .assets
                .insert(format!("v1/{path}/{release}/download"), Vec::new());
        }
        index.assets.insert(
            format!("v1/{path}/versions"),
            encode(json!({"modules":[{"versions":versions}]}))?,
        );
    }
    if providers.is_empty() {
        return Ok(index);
    }
    let (fingerprint, armor) = key.ok_or("Terraform providers require a signing key")?;
    if fingerprint.len() < 16
        || !fingerprint.bytes().all(|c| c.is_ascii_hexdigit())
        || armor.is_empty()
    {
        return Err("invalid Terraform signing key".into());
    }
    let id = fingerprint[fingerprint.len() - 16..].to_ascii_uppercase();
    let base = base.trim_end_matches('/');
    let mut remaining = 128usize << 20;
    for (path, releases) in providers {
        let mut versions = Vec::new();
        for (version, packages) in releases.iter().rev() {
            let dir = format!("{path}/{version}");
            let mut sums = String::new();
            let mut platforms = Vec::new();
            let mut protocols = BTreeSet::new();
            for package in packages.values() {
                let Package {
                    os,
                    arch,
                    filename,
                    protocol,
                    file,
                } = package;
                let entry = &file.entry;
                sums.push_str(&format!("{}  {filename}\n", entry.sha256));
                platforms.push(json!({"os":os,"arch":arch}));
                protocols.insert(protocol);
                let data = encode(json!({
                    "os":os, "arch":arch, "filename":filename,"protocols":[protocol],
                    "download_url":format!("{base}/{}",entry.path),
                    "shasums_url":format!("{base}/{dir}/SHA256SUMS"),
                    "shasums_signature_url":format!("{base}/{dir}/SHA256SUMS.sig"),
                    "shasum":entry.sha256,
                    "signing_keys":{"gpg_public_keys":[{"key_id":id,"ascii_armor":armor}]}
                }))?;
                remaining = remaining
                    .checked_sub(data.len())
                    .ok_or("Terraform metadata limit exceeded")?;
                index
                    .assets
                    .insert(format!("v1/{dir}/download/{os}/{arch}"), data);
            }
            // Each signed checksum document covers exactly one provider release.
            let signature = sign(sums.as_bytes())?;
            if signature.is_empty() {
                return Err("empty provider checksum signature".into());
            }
            index
                .assets
                .insert(format!("{dir}/SHA256SUMS"), sums.into_bytes());
            index
                .assets
                .insert(format!("{dir}/SHA256SUMS.sig"), signature);
            versions.push(
                json!({"version":version.to_string(),"protocols":protocols,"platforms":platforms}),
            );
        }
        index.assets.insert(
            format!("v1/{path}/versions"),
            encode(json!({"versions":versions}))?,
        );
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn artifact(path: &str, data: Vec<u8>) -> Artifact {
        Artifact {
            entry: pkgpod_model::Entry {
                path: path.into(),
                size: data.len() as u64,
                sha256: hex::encode(Sha256::digest(&data)),
            },
            data,
        }
    }

    #[test]
    fn module_semver_and_complete_archive() {
        let files = ["1.3.0", "1.10.0"].map(|v| {
            let mut tar = crate::pkginfo::archive();
            crate::pkginfo::append(&mut tar, "main.tf", b"variable \"foo\" {}").unwrap();
            artifact(
                &format!("modules/ns/demo/local/{v}.tar.gz"),
                crate::pkginfo::finish(tar).unwrap(),
            )
        });
        let index = build("https://test/", &files, None, |_| {
            panic!("module needs no signer")
        })
        .unwrap();
        let versions: Value =
            serde_json::from_slice(&index.assets["v1/modules/ns/demo/local/versions"]).unwrap();
        assert_eq!(versions["modules"][0]["versions"][0]["version"], "1.10.0");
        assert!(index.assets["v1/modules/ns/demo/local/1.3.0/download"].is_empty());
        let mut truncated = files[0].data.clone();
        truncated.pop();
        assert!(check_module(&truncated, &mut 4096).is_err());
        assert!(check_module(&files[0].data, &mut 512).is_err());
    }

    #[test]
    fn sign_once_for_all_provider_platforms() {
        let files =
            [("linux", "amd64", ""), ("darwin", "arm64", "_x6")].map(|(os, arch, suffix)| {
                let path = format!(
                    "providers/ns/demo/1.2.0/terraform-provider-demo_1.2.0_{os}_{arch}.zip"
                );
                let program = format!("terraform-provider-demo_v1.2.0{suffix}");
                artifact(&path, zip::make(&[(&program, b"provider", true)]))
            });
        assert!(build("https://test/", &files, None, |_| panic!()).is_err());
        let key = Some(("00112233445566778899aabbccddeeff", "armor"));
        let index = build("https://test/infra/", &files, key, |bytes| {
            Ok(Sha256::digest(bytes).to_vec())
        })
        .unwrap();
        let sums = &index.assets["providers/ns/demo/1.2.0/SHA256SUMS"];
        assert_eq!(sums,&format!("{}  terraform-provider-demo_1.2.0_darwin_arm64.zip\n{}  terraform-provider-demo_1.2.0_linux_amd64.zip\n",files[1].entry.sha256,files[0].entry.sha256).into_bytes());
        assert_eq!(
            index.assets["providers/ns/demo/1.2.0/SHA256SUMS.sig"],
            Sha256::digest(sums).to_vec()
        );
        let entry: Value = serde_json::from_slice(
            &index.assets["v1/providers/ns/demo/1.2.0/download/linux/amd64"],
        )
        .unwrap();
        assert_eq!(
            entry["signing_keys"]["gpg_public_keys"][0]["key_id"],
            "8899AABBCCDDEEFF"
        );
        assert_eq!(
            entry["download_url"],
            format!("https://test/infra/{}", files[0].entry.path)
        );
        let versions: Value =
            serde_json::from_slice(&index.assets["v1/providers/ns/demo/versions"]).unwrap();
        assert_eq!(versions["versions"][0]["protocols"], json!(["5.0", "6.0"]));
    }

    #[test]
    fn exact_program_name_and_budget() {
        let data = zip::make(&[("terraform-provider-demo_v1.2.0", b"provider", false)]);
        assert!(check_provider(&data, "dem", "1.2.0", "linux", &mut 100).is_err());
        assert!(check_provider(&data, "demo", "1.2.1", "linux", &mut 100).is_err());
        assert!(check_provider(&data, "demo", "1.2.0", "linux", &mut 2).is_err());
    }
}
