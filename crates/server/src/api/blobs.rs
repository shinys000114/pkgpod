// SPDX-License-Identifier: AGPL-3.0-only

//! Where and when a blob appeared, `/api/v1/blobs/{sha256}`: each path
//! of a repository's served trees that has held the file with that
//! sha256, from the version that first held it there, and which of the
//! versions kept now hold it (the current one, their labels). Only the
//! repositories the caller may read are looked through: a blob no such
//! repository has held is answered as one not there (404), whoever else
//! holds it.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use pkgpod_base::Digest;
use pkgpod_engine::RepoInfo;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::{Error, Result};

/// The paths that held blob `sha256` (64 hex digits, `sha256:` before
/// them taken too), the earliest first.
pub(crate) async fn blob(
    State(app): St,
    Who(c): Who,
    Path(sha256): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let d: Digest = sha256
            .parse()
            .map_err(|_| Error::Invalid(format!("{sha256:?} is not a sha256 (64 hex digits)")))?;
        let mut readable: HashMap<String, Option<RepoInfo>> = HashMap::new();
        let mut seen = Vec::new();
        for s in app.engine.seen(&d)? {
            let r = readable.entry(s.repo.clone()).or_insert_with(|| {
                app.engine
                    .repo(&s.repo)
                    .ok()
                    .filter(|r| crate::serving::role(app, &c, r).is_some())
            });
            let Some(r) = r else { continue };
            let held = app.engine.holding(r, &s.path, &d)?;
            let mut labels: Vec<String> = held.iter().flat_map(|v| v.labels.clone()).collect();
            labels.sort();
            seen.push(json!({
                "repo": r.name,
                "format": r.format,
                "path": s.path,
                "version": s.version,
                "added": s.added,
                // Held by the current version (the newest that holds it
                // may be a hotfix's, never current).
                "current": held.iter().any(|v| Some(v.id) == r.current),
                "versions": held.iter().map(|v| v.seq).collect::<Vec<_>>(),
                "labels": labels,
            }));
        }
        if seen.is_empty() {
            return Err(Error::NotFound(format!(
                "no repository you may read has held sha256:{}",
                d.hex()
            )));
        }
        Ok(Json(json!({"sha256": d.hex(), "seen": seen})))
    })
    .await
}
