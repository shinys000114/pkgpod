// SPDX-License-Identifier: AGPL-3.0-only
//! Classic Helm repositories only. Rewrite selected chart URLs relative to
//! the local index. Retain exact chart bytes and optional provenance files.
use super::{
    ApiResult, Archive, Entry, MANIFEST, Service, SourceInput, parse, save, upstream, valid_path,
};
use pkgpod_registry::helm::source;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

fn path(base: &reqwest::Url, raw: &str) -> Option<String> {
    let target = base.join(raw).ok()?;
    let relative = target.as_str().strip_prefix(base.as_str())?;
    (valid_path(relative)
        && relative.ends_with(".tgz")
        && relative
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+/".contains(&b)))
    .then(|| relative.to_owned())
}

pub(super) async fn read(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let base = s.remote.approved(&input.url)?;
    let raw = s
        .remote
        .metadata(&input.url, "index.yaml", MANIFEST)
        .await?;
    let selected = input.config.components.clone();
    let charts = parse(move || source::select(&raw, &selected)).await?;
    let mut archive = Archive::default();
    let mut entries = BTreeMap::<String, Vec<Value>>::new();
    let mut paths = HashSet::new();
    let mut budget = 128u64 << 20;
    for chart in charts {
        let mut item = chart.metadata;
        let route = item["urls"]
            .as_array()
            .and_then(|urls| {
                urls.iter()
                    .filter_map(Value::as_str)
                    .find_map(|u| path(&base, u))
            })
            .ok_or_else(|| {
                upstream("Choose charts with .tgz URLs under the approved repository base")
            })?;
        if !paths.insert(route.clone()) {
            return Err(upstream("Duplicate chart URL"));
        }
        let digest = item["digest"]
            .as_str()
            .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| upstream("Expected a SHA-256 chart digest"))?
            .to_ascii_lowercase();
        let entry = if input.mode == "proxy" {
            let size = s.remote.chart_size(&input.url, &route).await?;
            Entry {
                path: route.clone(),
                size,
                sha256: digest,
            }
        } else {
            let data = s.remote.metadata(&input.url, &route, budget).await?;
            budget -= data.len() as u64;
            let name = chart.name.clone();
            let label = chart.label;
            let data = parse(move || {
                if hex::encode(Sha256::digest(&data)) != digest {
                    return Err("Helm chart digest mismatch".into());
                }
                source::verify(&data, &name, &label)?;
                Ok(data)
            })
            .await?;
            save(s, route.clone(), &data).await?
        };
        archive.files.push(entry);
        let sidecar = format!("{route}.prov");
        if let Some(bytes) = s
            .remote
            .optional_metadata(&input.url, &sidecar, budget.min(1 << 20))
            .await?
        {
            budget -= bytes.len() as u64;
            archive.files.push(save(s, sidecar, &bytes).await?);
        }
        item["urls"] = json!([route]);
        entries.entry(chart.name).or_default().push(item);
    }
    let index = parse(move || source::index(entries)).await?;
    archive
        .entries
        .push(save(s, "index.yaml".into(), &index).await?);
    Ok(archive)
}
