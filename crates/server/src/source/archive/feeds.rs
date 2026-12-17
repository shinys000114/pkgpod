// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded opkg feeds and Conda subdirectories. The original index is
//! published together with the exact set of package bytes it describes.
use super::{
    ApiResult, Archive, Entry, INDEX, MAX_FILES, Service, SourceInput, parse, save, upstream,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) async fn ipk(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let gz = s
        .remote
        .optional_metadata(&input.url, "Packages.gz", INDEX)
        .await?;
    let plain = s
        .remote
        .optional_metadata(&input.url, "Packages", INDEX)
        .await?;
    let (plain, gz, files) = parse(move || {
        let (plain, gz) = match (plain, gz) {
            (None, None) => return Err("Expected Packages or Packages.gz".into()),
            (Some(plain), None) => {
                let gz = pkgpod_registry::ipk::gzip(&plain)?;
                (plain, gz)
            }
            (expected, Some(gz)) => {
                let plain = pkgpod_deb::upstream::unpack("Packages.gz", &gz)?;
                if expected.is_some_and(|raw| raw != plain) {
                    return Err("Packages and Packages.gz disagree".into());
                }
                (plain, gz)
            }
        };
        let files = pkgpod_deb::upstream::opkg(&plain)?;
        if files.iter().any(|f| !f.path.ends_with(".ipk")) {
            return Err("Expected .ipk package names".into());
        }
        Ok((plain, gz, files))
    })
    .await?;
    let mut entries = vec![
        save(s, "Packages".into(), &plain).await?,
        save(s, "Packages.gz".into(), &gz).await?,
    ];
    // Packages.sig commonly uses usign, not OpenPGP. Never claim that
    // copying the detached signature authenticates the feed server-side.
    if let Some(signature) = s
        .remote
        .optional_metadata(&input.url, "Packages.sig", 256 << 10)
        .await?
    {
        entries.push(save(s, "Packages.sig".into(), &signature).await?);
    }
    Ok(Archive {
        entries,
        files,
        ..Archive::default()
    })
}

#[derive(Deserialize)]
struct Package {
    size: u64,
    sha256: String,
    subdir: Option<String>,
}
#[derive(Deserialize)]
struct RepoData {
    info: Option<Info>,
    packages: Option<BTreeMap<String, Package>>,
    #[serde(default, rename = "packages.conda")]
    modern: Option<BTreeMap<String, Package>>,
}
#[derive(Deserialize)]
struct Info {
    subdir: Option<String>,
}

fn repodata(raw: &[u8], platform: &str) -> Result<Vec<Entry>, String> {
    let data: RepoData = serde_json::from_slice(raw)
        .map_err(|_| "Expected Conda repodata.json with package sizes and SHA-256 digests")?;
    if data.packages.is_none() && data.modern.is_none() {
        return Err("Missing Conda package maps".into());
    }
    if data
        .info
        .and_then(|info| info.subdir)
        .is_some_and(|dir| dir != platform)
    {
        return Err("Mismatched Conda subdirectory".into());
    }
    let mut files = Vec::new();
    for (table, suffix) in [(data.packages, ".tar.bz2"), (data.modern, ".conda")] {
        for (name, record) in table.into_iter().flatten() {
            if !name.ends_with(suffix)
                || name.contains(['/', '?', '#'])
                || record.subdir.is_some_and(|dir| dir != platform)
            {
                return Err("Invalid Conda package location".into());
            }
            files.push(Entry {
                path: format!("{platform}/{name}"),
                size: record.size,
                sha256: record.sha256.to_ascii_lowercase(),
            });
        }
    }
    Ok(files)
}

pub(super) async fn conda(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let mut platforms: BTreeSet<_> = input
        .config
        .architectures
        .iter()
        .map(String::as_str)
        .collect();
    if platforms.is_empty() {
        platforms.insert("linux-64");
    }
    platforms.insert("noarch");
    let mut archive = Archive::default();
    let mut budget = INDEX;
    for platform in platforms {
        let path = format!("{platform}/repodata.json");
        let raw = s.remote.metadata(&input.url, &path, budget).await?;
        budget = budget.saturating_sub(raw.len() as u64);
        archive.entries.push(save(s, path, &raw).await?);
        let platform = platform.to_owned();
        archive
            .files
            .extend(parse(move || repodata(&raw, &platform)).await?);
        if archive.files.len() > MAX_FILES {
            return Err(upstream("Select a smaller Conda channel"));
        }
    }
    Ok(archive)
}
