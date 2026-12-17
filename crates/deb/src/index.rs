// SPDX-License-Identifier: AGPL-3.0-only
//! Debian ordering and UTC date formatting adapted from pkgpod fa6741e,
//! crates/formats/deb/src/index.rs.

use crate::{Package, architecture, label, version};
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use time::{OffsetDateTime, format_description::well_known::Rfc2822};

type Files = BTreeMap<String, Vec<u8>>;

// This compiler returns the complete tree in memory, including by-hash
// aliases. Reject a larger generation before sending it to the signer.
pub const OUTPUT_LIMIT: usize = 256 << 20;
const TOO_LARGE: &str = "generated APT metadata exceeds 256 MiB";

/// Compile binary and source indices for one suite, returning paths relative to the
/// distribution root. An explicit "all" architecture selects a dedicated
/// index. Otherwise each native Packages index contains Architecture: all.
pub fn build(
    suite: &str,
    components: &[String],
    architectures: &[String],
    packages: Vec<Package>,
    unix_seconds: i64,
) -> Result<Files, String> {
    build_with_policy(
        suite,
        components,
        architectures,
        packages,
        unix_seconds,
        "automatic",
    )
}

/// Generate the policy fields before producing any archive signatures.
pub fn build_with_policy(
    suite: &str,
    components: &[String],
    architectures: &[String],
    packages: Vec<Package>,
    unix_seconds: i64,
    policy: &str,
) -> Result<Files, String> {
    build_bounded(
        suite,
        components,
        architectures,
        packages,
        unix_seconds,
        policy,
        OUTPUT_LIMIT,
    )
}

/// Limit a later suite to the unused portion of a shared publication budget.
pub fn build_bounded(
    suite: &str,
    components: &[String],
    architectures: &[String],
    mut packages: Vec<Package>,
    unix_seconds: i64,
    policy: &str,
    remaining: usize,
) -> Result<Files, String> {
    let flags = match policy {
        "automatic" => "",
        "manual" => "NotAutomatic: yes\n",
        "upgrades" => "NotAutomatic: yes\nButAutomaticUpgrades: yes\n",
        _ => return Err("Invalid APT policy".into()),
    };
    if components.len().saturating_mul(architectures.len()) > 4096 {
        return Err("more than 4096 APT index targets".into());
    }
    if !label(suite)
        || !valid_list(components, label)
        || !valid_list(architectures, |a| a == "source" || architecture(a))
    {
        return Err("invalid or duplicate suite, component or architecture".into());
    }
    let date = OffsetDateTime::from_unix_timestamp(unix_seconds)
        .map_err(|e| e.to_string())?
        .format(&Rfc2822)
        .map_err(|e| e.to_string())?;
    let date = date.replace(" +0000", " UTC");
    let binary = architectures
        .iter()
        .filter(|a| *a != "source")
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let field = if binary.is_empty() {
        String::new()
    } else {
        format!("Architectures: {binary}\n")
    };
    let mut release = format!(
        "Origin: pkgpod\nLabel: pkgpod\nSuite: {suite}\nCodename: {suite}\nDate: {date}\nAcquire-By-Hash: yes\n{flags}{field}Components: {}\nSHA256:\n",
        components.join(" ")
    );
    sort_and_check(&mut packages, components, architectures)?;
    let mut remaining = remaining.min(OUTPUT_LIMIT);
    let mut bodies = partition(packages, architectures, &mut remaining)?;
    let mut files = Files::new();
    for component in components {
        for arch in architectures {
            let (dir, index) = if arch == "source" {
                (format!("{component}/source"), "Sources")
            } else {
                (format!("{component}/binary-{arch}"), "Packages")
            };
            let body = bodies.remove(&dir).unwrap_or_default();
            let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
            compressed.write_all(&body).map_err(|e| e.to_string())?;
            let gz = compressed.finish().map_err(|e| e.to_string())?;
            remaining = remaining.checked_sub(2 * gz.len()).ok_or(TOO_LARGE)?;
            for (name, bytes) in [(index.to_string(), body), (format!("{index}.gz"), gz)] {
                let hash = hex::encode(Sha256::digest(&bytes));
                release.push_str(&format!(" {hash} {} {dir}/{name}\n", bytes.len()));
                let prefix = format!("dists/{suite}/{dir}");
                files.insert(format!("{prefix}/by-hash/SHA256/{hash}"), bytes.clone());
                files.insert(format!("{prefix}/{name}"), bytes);
            }
        }
    }
    if release.len() > remaining {
        return Err(TOO_LARGE.into());
    }
    files.insert(format!("dists/{suite}/Release"), release.into_bytes());
    Ok(files)
}

fn partition(
    packages: Vec<Package>,
    architectures: &[String],
    remaining: &mut usize,
) -> Result<Files, String> {
    let separate_all = architectures.iter().any(|a| a == "all");
    let mut bodies = Files::new();
    for p in packages {
        if p.architecture == "source" {
            let stanza = format!(
                "Package: {}\nVersion: {}\n{}\n",
                p.name, p.version, p.fields
            );
            *remaining = remaining.checked_sub(2 * stanza.len()).ok_or(TOO_LARGE)?;
            bodies
                .entry(format!("{}/source", p.component))
                .or_default()
                .extend_from_slice(stanza.as_bytes());
            continue;
        }
        let targets = if p.architecture == "all" && !separate_all {
            architectures
        } else {
            std::slice::from_ref(&p.architecture)
        };
        let stanza = format!(
            "Package: {}\nVersion: {}\nArchitecture: {}\n{}Filename: {}\nSize: {}\nSHA256: {}\n\n",
            p.name, p.version, p.architecture, p.fields, p.path, p.size, p.sha256
        );
        for arch in targets.iter().filter(|arch| *arch != "source") {
            *remaining = remaining.checked_sub(2 * stanza.len()).ok_or(TOO_LARGE)?;
            let key = format!("{}/binary-{arch}", p.component);
            bodies
                .entry(key)
                .or_default()
                .extend_from_slice(stanza.as_bytes());
        }
    }
    Ok(bodies)
}

fn valid_list(names: &[String], valid: fn(&str) -> bool) -> bool {
    let mut seen = BTreeSet::new();
    !names.is_empty() && names.iter().all(|name| valid(name) && seen.insert(name))
}

fn sort_and_check(
    packages: &mut Vec<Package>,
    components: &[String],
    architectures: &[String],
) -> Result<(), String> {
    let mut paths = BTreeMap::new();
    for p in packages.iter() {
        if !components.contains(&p.component)
            || (p.architecture == "all" && architectures.iter().all(|a| a == "source"))
            || (p.architecture != "all" && !architectures.contains(&p.architecture))
        {
            return Err(format!(
                "{}: component or architecture outside the selected suite",
                p.path
            ));
        }
        if paths
            .insert(&p.path, &p.sha256)
            .is_some_and(|old| old != &p.sha256)
        {
            return Err(format!("different package hashes at {}", p.path));
        }
    }
    packages.sort_unstable_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| version::compare(&b.version, &a.version))
            .then_with(|| a.architecture.cmp(&b.architecture))
            .then_with(|| a.component.cmp(&b.component))
            .then_with(|| a.path.cmp(&b.path))
    });
    for (a, b) in packages.iter().zip(packages.iter().skip(1)) {
        if a.name == b.name
            && a.architecture == b.architecture
            && version::compare(&a.version, &b.version).is_eq()
            && a.sha256 != b.sha256
        {
            return Err(format!(
                "conflicting {} {} {} packages at {} and {}",
                a.name, a.version, a.architecture, a.path, b.path
            ));
        }
    }
    // The hash covers the whole control paragraph. Keep one deterministic
    // filename per component even if multiple members provided the same file.
    packages.dedup_by(|a, b| a.component == b.component && a.sha256 == b.sha256);
    Ok(())
}
