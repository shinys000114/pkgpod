// SPDX-License-Identifier: AGPL-3.0-only
//! A pull is admitted only after the OCI handler has checked host and access.
//! Serialize each repository's read/merge/commit cycle, never a SQLite writer
//! transaction across network I/O. Other processes still use version checks.
use super::{ApiResult, App, Distribution, internal, now, upstream};
use pkgpod_model::Sources;
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Default)]
pub(super) struct Cache {
    slots: [Mutex<HashMap<String, Instant>>; 32],
}

pub(crate) async fn resolve(
    app: &App,
    repo: &str,
    image: &str,
    reference: &str,
    cached: bool,
) -> ApiResult<bool> {
    let slot = repo
        .bytes()
        .fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize))
        % 32;
    let key = format!("{repo}/{image}@{reference}");
    let mut deadlines = app.remote.pulls.slots[slot].lock().await;
    if deadlines.get(&key).is_some_and(|t| *t > Instant::now()) {
        // A concurrent pull may already have committed after our snapshot.
        return Ok(true);
    }
    let name = repo.to_owned();
    let db = app.database.worker();
    let Some(source) = tokio::task::spawn_blocking(move || db.active_pull_source(&name))
        .await
        .map_err(internal)??
    else {
        return Ok(false);
    };
    let mut input = source.input;
    input.config.version = source.version;
    let policy = app.remote.policies.registry(&input.url);
    let ttl = policy.and_then(|p| p.tag_ttl).unwrap_or(300);
    let limit = policy.and_then(|p| p.max_bytes).unwrap_or(64 << 30);
    let mut request = input.clone();
    let sep = if reference.contains(':') { '@' } else { ':' };
    request.images = vec![format!("{image}{sep}{reference}")];
    let _permit = app.remote.sync.acquire().await.map_err(internal)?;
    let links = match crate::oci::fetch(&app.store, &app.remote, &request).await {
        Ok(links) => links,
        Err(e) if cached && e.1 == "registry_unavailable" => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(internal)?;
    let db = app.database.worker();
    tokio::task::spawn_blocking(move || {
        let mut files = db
            .source_files(&input.name, input.config.version)?
            .into_iter()
            .map(|e| (e.path.clone(), e))
            .collect::<BTreeMap<_, _>>();
        for link in links {
            files.insert(link.path.clone(), link);
        }
        if files.len() > 10_000 {
            return Err(upstream("OCI proxy link budget exceeded"));
        }
        let files: Vec<_> = files.into_values().collect();
        let mut objects = HashMap::new();
        for e in &files {
            if let Some(size) = objects.insert(&e.sha256, e.size)
                && size != e.size
            {
                return Err(upstream("Inconsistent OCI object size"));
            }
        }
        if objects
            .values()
            .try_fold(0u64, |sum, n| sum.checked_add(*n))
            .is_none_or(|n| n > limit)
        {
            return Err(upstream("OCI proxy byte budget exceeded"));
        }
        let mut entries = Vec::new();
        super::archive::mount(&mut entries, &files, &super::guide::prefix(&input.config));
        let mut config = input.config.clone();
        config.version += 1;
        let release = Distribution {
            repo: input.name.clone(),
            config,
            created_at: now(),
            generation: hex::encode(nonce),
            fingerprint: String::new(),
        };
        db.sync_source(&input, &release, &files, &entries)?;
        Ok(())
    })
    .await
    .map_err(internal)??;
    if deadlines.len() >= 512 {
        deadlines.clear();
    }
    deadlines.insert(key, Instant::now() + Duration::from_secs(ttl));
    Ok(true)
}
