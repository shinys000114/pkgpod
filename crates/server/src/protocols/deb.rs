// SPDX-License-Identifier: AGPL-3.0-only

//! deb's own answers in its repositories' trees: a re-signing mirror's
//! Release files and key, signed with our key in place of the
//! upstream's; a hosted repository's at its snapshot addresses, signed
//! as it signs now and without an end of validity; and the by-hash
//! names of a hosted repository's earlier indexes.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_base::Digest;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo, Version};

use crate::App;
use crate::serving::{content_type, inm_matches, status, tree_class};

/// A re-signing mirror's Release files and key, a hosted repository's
/// at its snapshot addresses, and its earlier indexes' by-hash names.
pub(crate) struct Hooks;

impl crate::registry::TreeHooks for Hooks {
    fn mirror_file<'a>(
        &'a self,
        app: &'a Arc<App>,
        repo: &'a RepoInfo,
        rel: &'a [String],
        head: bool,
        inm: Option<String>,
    ) -> BoxFuture<'a, Option<Response>> {
        Box::pin(async move {
            if !repo.setting_bool("resign") {
                return None;
            }
            resigned(app, repo, rel, head, inm).await
        })
    }

    /// An index's by-hash name: apt reads InRelease, then asks by hash
    /// for the indexes it lists, and a new version may come in between
    /// (Debian's archive keeps the by-hash files it replaced a while for
    /// this).
    fn kept_from_earlier(&self, rel: &str) -> bool {
        pkgpod_deb::TREE.content_named.is_some_and(|f| f(rel))
    }

    /// A hosted version's Release files and key at a snapshot address:
    /// apt takes the version for as long as it is kept, signed by the
    /// key the repository has now ([`snapshot`]).
    fn snapshot_file<'a>(
        &'a self,
        app: &'a Arc<App>,
        repo: &'a RepoInfo,
        version: &'a Version,
        rel: &'a [String],
        head: bool,
        inm: Option<String>,
    ) -> BoxFuture<'a, Option<Response>> {
        Box::pin(async move {
            if repo.kind != Kind::Hosted {
                return None;
            }
            snapshot(app, repo, version, rel, head, inm).await
        })
    }
}

/// The files a hosted deb repository serves at a snapshot address in
/// place of the version's: `key.asc`, the keys that sign now, and a
/// dist's Release files where the version signed them (it holds the
/// dist's InRelease), its Release without `Valid-Until` (the address
/// does not expire) and signed by the repository's key as it is now,
/// so a key rotated since signs it ([`crate::jobs::resign`]). A
/// component's Release, which the dist's lists by its hash, stays as
/// it is. `None`: from the tree, as where signing fails (no key now),
/// which is logged.
async fn snapshot(
    app: &Arc<App>,
    repo: &RepoInfo,
    version: &Version,
    rel: &[String],
    head: bool,
    inm: Option<String>,
) -> Option<Response> {
    let name = rel.last()?.clone();
    let is_key = rel.len() == 1 && name == "key.asc";
    let in_dist = rel.len() >= 3 && rel[0] == "dists" && crate::jobs::resign::replaced(&name);
    if !is_key && !in_dist {
        return None;
    }
    let key = Some(repo.setting_str("key").to_string()).filter(|k| !k.is_empty());
    let dir = rel[..rel.len() - 1].join("/");
    let (app2, repo2, root) = (app.clone(), repo.clone(), version.served());
    let body = tokio::task::spawn_blocking(move || -> crate::Result<Option<Vec<u8>>> {
        let objects = app2.engine.objects();
        let blob = |path: &str| -> crate::Result<Option<Digest>> {
            Ok(match objects.resolve(&root, path)? {
                Some(Entry::Blob { sha256, .. }) => Some(sha256),
                _ => None,
            })
        };
        if is_key {
            if blob("key.asc")?.is_none() {
                return Ok(None);
            }
            let k = app2.resigner.public_key(&app2.keys, key.as_deref())?;
            return Ok(Some(k.to_vec()));
        }
        let (Some(release), Some(_)) = (
            blob(&format!("{dir}/Release"))?,
            blob(&format!("{dir}/InRelease"))?,
        ) else {
            return Ok(None);
        };
        let text = repo2.store().read(&release)?;
        let s = app2.resigner.snapshot(&app2.keys, key.as_deref(), &text)?;
        Ok(Some(match name.as_str() {
            "InRelease" => s.inrelease.clone(),
            "Release.gpg" => s.gpg.clone(),
            _ => s.release.clone(),
        }))
    })
    .await;
    let body = match body {
        Ok(Ok(Some(b))) => b,
        Ok(Ok(None)) => return None,
        Ok(Err(e)) => {
            tracing::warn!("{}: signing a snapshot's {}: {e}", repo.name, rel.join("/"));
            return None;
        }
        Err(_) => return Some(status(StatusCode::INTERNAL_SERVER_ERROR)),
    };
    Some(answer(repo, rel, body, head, inm, true))
}

/// The files a re-signed deb mirror serves instead of its tree's: the
/// Release files of its dists and `key.asc`. `None`: from the tree.
async fn resigned(
    app: &Arc<App>,
    repo: &pkgpod_engine::RepoInfo,
    rel: &[String],
    head: bool,
    inm: Option<String>,
) -> Option<Response> {
    let name = rel.last()?.clone();
    let key = Some(repo.setting_str("key").to_string()).filter(|k| !k.is_empty());
    let keyring = repo.setting_str("keyring").to_string();
    let is_key = rel.len() == 1 && name == "key.asc";
    // Only the Release files of the dists followed (dists/<dist>/, where
    // a dist may have a slash), not a component's.
    let in_dist = rel.len() >= 3
        && rel[0] == "dists"
        && crate::jobs::resign::replaced(&name)
        && !rel.iter().any(|s| s.starts_with('.'))
        && {
            let dist = rel[1..rel.len() - 1].join("/");
            repo.settings["dists"]
                .as_array()
                .is_some_and(|a| a.iter().any(|d| d.as_str() == Some(dist.as_str())))
        };
    if !is_key && !in_dist {
        return None;
    }
    let tree = repo.tree_dir();
    let dir = tree.join(rel[..rel.len() - 1].join("/"));
    let app2 = app.clone();
    let body = tokio::task::spawn_blocking(move || -> crate::Result<Option<Vec<u8>>> {
        if is_key {
            return Ok(Some(
                app2.resigner
                    .public_key(&app2.keys, key.as_deref())?
                    .to_vec(),
            ));
        }
        Ok(app2
            .resigner
            .dist(&app2.keys, key.as_deref(), &keyring, &dir)?
            .map(|s| match name.as_str() {
                "InRelease" => s.inrelease.clone(),
                "Release.gpg" => s.gpg.clone(),
                _ => s.release.clone(),
            }))
    })
    .await;
    let body = match body {
        Ok(Ok(Some(b))) => b,
        Ok(Ok(None)) => return Some(status(StatusCode::NOT_FOUND)),
        Ok(Err(e)) => {
            tracing::warn!("{}: re-signing: {e}", repo.name);
            return Some(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        Err(_) => return Some(status(StatusCode::INTERNAL_SERVER_ERROR)),
    };
    Some(answer(repo, rel, body, head, inm, false))
}

/// The answer of a file made for the request, `body`, at `rel`: its
/// ETag the body's SHA-256, a 304 where `inm` matches it, no body to a
/// HEAD; its Cache-Control a stored version's file's (`stored`) or the
/// tree's ([`tree_class`]).
fn answer(
    repo: &RepoInfo,
    rel: &[String],
    body: Vec<u8>,
    head: bool,
    inm: Option<String>,
    stored: bool,
) -> Response {
    let rel_s = rel.join("/");
    let etag = format!("\"{}\"", Digest::of(&body).hex());
    let fresh = inm.as_deref().is_some_and(|v| inm_matches(v, &etag));
    let len = body.len();
    let mut r = if head || fresh {
        Response::new(Body::empty())
    } else {
        Response::new(Body::from(body))
    };
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(&rel_s)),
    );
    pkgpod_proto::cache::set(h, tree_class(&repo.format, &rel_s, stored), StatusCode::OK);
    h.insert(header::ETAG, HeaderValue::from_str(&etag).expect("hex"));
    if fresh {
        // The 200's validators and Cache-Control, nothing of its body.
        return pkgpod_proto::reply::not_modified(r).map(Body::new);
    }
    r
}
