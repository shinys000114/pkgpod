// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::http::read;
use pkgpod_model::{Bundle, Channel, Snapshot};

async fn by_digest(api: &Api, manifest: &offline::Manifest, digest: &str) -> Result<Value> {
    if !manifest
        .members
        .iter()
        .any(|m| m.files.iter().any(|f| f.sha256 == digest))
    {
        return Err(Error::input(
            "expected an exact file SHA-256 in this bundle",
        ));
    }
    // Look up a distinct repository version once, even when many bundles
    // share it. This bound concerns additional snapshots, not the target.
    let mut references = BTreeMap::new();
    let matched = |files: &[Entry]| {
        files
            .iter()
            .filter(|e| e.sha256 == digest)
            .map(|f| f.path.clone())
            .collect::<Vec<_>>()
    };
    for member in &manifest.members {
        references.insert(
            (member.pin.repo.clone(), member.pin.version),
            matched(&member.files),
        );
    }
    let bundles: Vec<Bundle> = read(api.client.get(api.root.join("bundles").unwrap())).await?;
    let channels: Vec<Channel> = read(api.client.get(api.root.join("channels").unwrap())).await?;
    let mut budget = 128;
    let mut skipped = 0;
    let mut hits = vec![];
    let mut names = HashSet::new();
    for bundle in &bundles {
        for pin in &bundle.pins {
            let key = (pin.repo.clone(), pin.version);
            if !references.contains_key(&key) {
                if budget == 0 {
                    skipped += 1;
                    continue;
                }
                budget -= 1;
                let snap: Snapshot = read(
                    api.client
                        .get(api.repo(&pin.repo, "files")?)
                        .query(&[("version", pin.version)]),
                )
                .await?;
                if snap.version != pin.version {
                    return Err(Error::protocol("wrong repository version returned"));
                }
                references.insert(key.clone(), matched(&snap.files));
            }
            let paths = &references[&key];
            if !paths.is_empty() {
                names.insert(&bundle.name);
                hits.push(
                    json!({"bundle":bundle.name,"digest":bundle.digest,"pin":pin,"paths":paths}),
                );
            }
        }
    }
    let channels = channels
        .iter()
        .filter(|c| names.contains(&c.bundle.name))
        .map(|c| json!({"channel":c.name,"generation":c.generation,"bundle":c.bundle.name}))
        .collect::<Vec<_>>();
    Ok(
        json!({"bundle":manifest.name,"digest":manifest.digest,"sha256":digest,
        "references":hits,"channels":channels,"unchecked_pins":skipped,
        "scope":"Exact file references in visible bundle pins and observed channel heads. At most 128 additional snapshots. No installation inference."}),
    )
}

pub(crate) async fn report(
    api: &Api,
    name: &str,
    dependency: Option<String>,
    sha256: Option<String>,
    ecosystem: Option<String>,
    resolved: Option<String>,
    json: bool,
) -> Result<()> {
    let (manifest, _) = offline::pinned(api, name).await?;
    let report = if let Some(digest) = sha256 {
        by_digest(api, &manifest, &digest).await?
    } else {
        let target = dependency
            .filter(|n| !n.trim().is_empty())
            .ok_or_else(|| Error::input("expected a dependency name"))?;
        let inv = inventory(api, &manifest).await?;
        let mut locked = vec![];
        let mut declared = vec![];
        let mut unknown = vec![];
        for row in inv.relations {
            if ecosystem.as_ref().is_some_and(|e| row["ecosystem"] != *e) {
                continue;
            }
            let same = if row["ecosystem"] == "nuget" {
                row["dependency"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&target))
            } else {
                row["dependency"] == target
            };
            if !same
                || resolved
                    .as_ref()
                    .is_some_and(|v| row["resolved_version"] != *v)
            {
                continue;
            }
            match row["state"].as_str() {
                Some("locked") => locked.push(row),
                Some("declared") => declared.push(row),
                _ => unknown.push(row),
            }
        }
        json!({"bundle":name,"digest":manifest.digest,"dependency":target,"ecosystem":ecosystem,
            "resolved_version":resolved,"locked":locked,"declared_candidates":declared,"unresolved":unknown,
            "scope":SCOPE,"direct_only":true})
    };
    details(&report, json)
}
