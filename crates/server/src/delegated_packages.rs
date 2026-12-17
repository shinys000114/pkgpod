// SPDX-License-Identifier: AGPL-3.0-only
//! Publication-only package ceilings use the same parsers as distribution.
//! Directory selection controls reads independently. A restricted writer may
//! only add files, never replace a path belonging to another project.
use super::{
    Service,
    error::{ApiResult, bad, internal},
    m,
};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read};

pub(super) async fn verify(
    service: &Service,
    op: &m::Publish,
    selectors: &[String],
) -> ApiResult<()> {
    if selectors.is_empty() {
        return Ok(());
    }
    if !op.delete.is_empty() || op.put.is_empty() {
        return Err(m::Error::Forbidden.into());
    }
    for file in &op.put {
        let permit = service
            .compiling
            .clone()
            .acquire_owned()
            .await
            .map_err(internal)?;
        let reader = service
            .store
            .read(&file.sha256, file.size, None)
            .await?
            .reader
            .into_inner()
            .into_std()
            .await;
        let entry = file.clone();
        let (package, arch) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            inspect(reader, &entry)
        })
        .await
        .map_err(internal)?
        .ok_or_else(|| bad("Cannot verify package identity or digest"))?;
        if !selectors.iter().any(|v| {
            v == &package
                || arch
                    .as_ref()
                    .is_some_and(|a| v == &format!("{package}:{a}"))
        }) {
            return Err(m::Error::Forbidden.into());
        }
    }
    Ok(())
}

fn inspect(file: std::fs::File, entry: &m::Entry) -> Option<(String, Option<String>)> {
    let path = &entry.path;
    let mut reader = BufReader::new(file);
    if path.ends_with(".deb") {
        let component = path.strip_prefix("pool/")?.split_once('/')?.0;
        let p = pkgpod_deb::Package::read(reader, path, component).ok()?;
        return (p.size == entry.size && p.sha256 == entry.sha256)
            .then(|| (format!("deb:{}", p.name), Some(p.architecture)));
    }
    if path.starts_with("Packages/") && path.ends_with(".rpm") {
        let p = pkgpod_rpm::read(reader, path).ok()?;
        return (p.size == entry.size && p.sha256 == entry.sha256)
            .then(|| (format!("rpm:{}", p.name), Some(p.architecture)));
    }
    let format = if path.ends_with(".tgz") {
        "helm"
    } else if path.ends_with(".crate") {
        "cargo"
    } else if path.ends_with(".whl") || path.ends_with(".tar.gz") {
        "pypi"
    } else {
        return None;
    };
    const LIMIT: u64 = 64 << 20;
    if entry.size > LIMIT {
        return None;
    }
    let mut data = Vec::new();
    reader
        .by_ref()
        .take(entry.size + 1)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() as u64 != entry.size || hex::encode(Sha256::digest(&data)) != entry.sha256 {
        return None;
    }
    let artifact = pkgpod_registry::Artifact {
        entry: entry.clone(),
        data,
    };
    let index =
        pkgpod_registry::build(format, "https://registry.invalid/local/", &[artifact]).ok()?;
    let name = match format {
        "helm" => {
            let doc: serde_json::Value =
                serde_json::from_slice(index.assets.get("index.yaml")?).ok()?;
            doc["entries"].as_object()?.keys().next()?.clone()
        }
        "cargo" => {
            let mut rows: Vec<pkgpod_registry::search::Row> =
                serde_json::from_slice(index.assets.get(pkgpod_registry::search::CARGO)?).ok()?;
            rows.pop()?.name
        }
        "pypi" => index
            .assets
            .keys()
            .find_map(|key| key.strip_prefix("simple/")?.strip_suffix("/index.json"))?
            .to_string(),
        _ => return None,
    };
    Some((format!("{format}:{name}"), None))
}
