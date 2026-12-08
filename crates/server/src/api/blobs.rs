// SPDX-License-Identifier: AGPL-3.0-only

//! Where and when a blob appeared, `/api/v1/blobs/{sha256}`: each path
//! of a repository's served trees that has held the file with that
//! sha256, from the version that first held it there, and which of the
//! versions kept now hold it (the current one, their labels). Only the
//! repositories the caller may read are looked through: a blob no such
//! repository has held is answered as one not there (404), whoever else
//! holds it. Each repository's kept versions are read once, and
//! [`PER_REPO`] of its paths at most are looked up in them: past those,
//! `more` counts the paths of each repository not listed (a mirror that
//! keeps its syncs names a common file, the empty one say, at hundreds
//! of paths).

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Path, State};
use pkgpod_base::Digest;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Version};
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::{Error, Result};

/// The paths of one repository listed at most.
pub(crate) const PER_REPO: usize = 50;

/// The paths that held blob `sha256` (64 hex digits, `sha256:` before
/// them taken too), the earliest first; [`PER_REPO`] of a repository at
/// most, `more` counting the others by repository.
pub(crate) async fn blob(
    State(app): St,
    Who(c): Who,
    Path(sha256): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let d: Digest = sha256
            .parse()
            .map_err(|_| Error::Invalid(format!("{sha256:?} is not a sha256 (64 hex digits)")))?;
        // A repository the caller reads, its kept versions (read once),
        // and how many of its paths were listed.
        type Read = (RepoInfo, Vec<Version>, usize);
        let mut readable: HashMap<String, Option<Read>> = HashMap::new();
        let mut seen = Vec::new();
        let mut more: BTreeMap<String, usize> = BTreeMap::new();
        for s in app.engine.seen(&d)? {
            let r = match readable.get_mut(&s.repo) {
                Some(r) => r,
                None => {
                    let r = app
                        .engine
                        .repo(&s.repo)
                        .ok()
                        .filter(|r| crate::serving::role(app, &c, r).is_some());
                    let r = match r {
                        Some(r) => {
                            let kept = app.engine.versions(&r.name)?;
                            Some((r, kept, 0))
                        }
                        None => None,
                    };
                    readable.entry(s.repo.clone()).or_insert(r)
                }
            };
            let Some((r, kept, listed)) = r else { continue };
            if *listed >= PER_REPO {
                *more.entry(r.name.clone()).or_default() += 1;
                continue;
            }
            *listed += 1;
            // The versions kept that hold it there, newest first.
            let mut held: Vec<&Version> = Vec::new();
            for v in kept.iter() {
                if let Some(Entry::Blob { sha256, .. }) =
                    app.engine.objects().resolve(&v.served(), &s.path)?
                    && sha256 == d
                {
                    held.push(v);
                }
            }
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
        let more: Vec<Value> = more
            .into_iter()
            .map(|(repo, paths)| json!({"repo": repo, "paths": paths}))
            .collect();
        Ok(Json(json!({"sha256": d.hex(), "seen": seen, "more": more})))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Caller;
    use pkgpod_engine::{Kind, NewRepo};

    /// A blob held at more paths of one repository than are listed:
    /// [`PER_REPO`] of them, the earliest first, and `more` counts the
    /// others of that repository; one of a few paths lists them all and
    /// is not in `more`; one the caller may not read is in neither.
    #[tokio::test(flavor = "multi_thread")]
    async fn blobs_api_lists_50_paths_of_a_repository_and_counts_the_rest() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let body = b"hello 1.0.0";
        for (name, vis, paths) in [
            ("acme", "public", 53),
            ("hello", "public", 2),
            ("corp", "private", 4),
        ] {
            let n = NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: serde_json::json!({"visibility": vis}),
            };
            let r = app.engine.create_repo(n, "test").unwrap();
            let (sha256, size) = r.store().put_bytes(body).unwrap();
            let up = pkgpod_engine::Upload {
                sha256,
                size,
                filename: None,
            };
            for i in 0..paths {
                let p = json!({"path": format!("docs/{i:02}/hello.txt")});
                app.engine.upload(&r, &up, &p, "test").unwrap();
            }
        }
        let d = Digest::of(body);
        let got = blob(
            State(app.clone()),
            Who(Caller::anonymous()),
            Path(format!("sha256:{}", d.hex())),
        )
        .await
        .unwrap()
        .0;
        let seen = got["seen"].as_array().unwrap();
        let of = |repo: &str| -> Vec<&str> {
            seen.iter()
                .filter(|s| s["repo"] == repo)
                .map(|s| s["path"].as_str().unwrap())
                .collect()
        };
        let acme = of("acme");
        let first: Vec<String> = (0..PER_REPO)
            .map(|i| format!("docs/{i:02}/hello.txt"))
            .collect();
        assert_eq!(acme, first, "{got}");
        assert_eq!(of("hello"), ["docs/00/hello.txt", "docs/01/hello.txt"]);
        assert!(of("corp").is_empty(), "{got}");
        assert_eq!(got["more"], json!([{"repo": "acme", "paths": 3}]), "{got}");
        // Every path of acme listed held it from the version that put it
        // there (the first, made with it, is empty); the current
        // version holds them all.
        let held = seen.iter().filter(|s| s["repo"] == "acme");
        for (i, s) in held.enumerate() {
            assert_eq!(s["version"], i as i64 + 2, "{s}");
            assert_eq!(s["current"], true, "{s}");
        }
    }
}
