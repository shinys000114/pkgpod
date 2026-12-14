// SPDX-License-Identifier: AGPL-3.0-only

//! deb's own answers in its repositories' trees: a re-signing mirror's
//! Release files and key, signed with our key in place of the
//! upstream's; a hosted repository's at its snapshot addresses, signed
//! as it signs now and without an end of validity, and a re-signing
//! mirror's versions' so too; and the by-hash names of earlier
//! indexes.

use std::path::Path;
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
    /// key the repository has now ([`snapshot`]); a re-signed mirror's
    /// version's so too ([`mirror_snapshot`]).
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
            match repo.kind {
                Kind::Hosted => snapshot(app, repo, version, rel, head, inm).await,
                Kind::Mirror if repo.setting_bool("resign") => {
                    mirror_snapshot(app, repo, version, rel, head, inm).await
                }
                _ => None,
            }
        })
    }
}

/// Whether `rel` is a Release file of a dist (`dists/<dist>/`, where a
/// dist may have a slash) or of a component, none under a dot-name: what
/// [`followed_release`] looks at.
fn dist_release(rel: &[String]) -> bool {
    rel.len() >= 3
        && rel[0] == "dists"
        && rel.last().is_some_and(|n| crate::jobs::resign::replaced(n))
        && !rel.iter().any(|s| s.starts_with('.'))
}

/// Whether `rel` is a Release file of a dist re-signed mirror `repo`
/// follows, not a component's ([`dist_release`]): of a dist its `dists`
/// names, or of the directory one of those is a link to (`real`: where
/// `dists/<dist>` comes to, its links followed, as a path of the tree),
/// as a link dist (`stable`) is exported, and may be asked for, by its
/// codename's path. `real` is asked only where no name is the dist's.
fn followed_release(
    repo: &RepoInfo,
    rel: &[String],
    real: impl Fn(&str) -> Option<String>,
) -> bool {
    if !dist_release(rel) {
        return false;
    }
    let dist = rel[1..rel.len() - 1].join("/");
    let named: Vec<&str> = repo.settings["dists"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str())
        .collect();
    if named.contains(&dist.as_str()) {
        return true;
    }
    let at = format!("dists/{dist}");
    named.iter().any(|d| real(d).is_some_and(|r| r == at))
}

/// Where `dists/<dist>` of the tree in `tree` comes to, its links
/// followed, as a path of the tree; none where it is not in it.
fn tree_real(tree: &Path, dist: &str) -> Option<String> {
    let root = std::fs::canonicalize(tree).ok()?;
    let at = std::fs::canonicalize(tree.join("dists").join(dist)).ok()?;
    let rel = at.strip_prefix(&root).ok()?;
    rel.to_str().map(String::from)
}

/// The files a re-signed mirror serves at a snapshot address of one of
/// its versions (it keeps its syncs) in place of the version's: as
/// [`resigned`] does in its tree, `key.asc`, the keys that sign now,
/// and the Release files of the dists it follows, made of the
/// upstream's the version holds (checked against its keyring as the
/// version was made, else as it is now), without `Valid-Until` and
/// signed with its key as it is now, as a hosted version's are at such
/// an address ([`snapshot`]). Never the upstream's signature: where
/// signing fails, 503, as in its tree.
async fn mirror_snapshot(
    app: &Arc<App>,
    repo: &RepoInfo,
    version: &Version,
    rel: &[String],
    head: bool,
    inm: Option<String>,
) -> Option<Response> {
    let name = rel.last()?.clone();
    let is_key = rel.len() == 1 && name == "key.asc";
    if !is_key && !dist_release(rel) {
        return None;
    }
    let key = Some(repo.setting_str("key").to_string()).filter(|k| !k.is_empty());
    let keyring = repo.setting_str("keyring").to_string();
    let dir = rel[..rel.len() - 1].join("/");
    let what = format!("{} version {} {dir}", repo.name, version.seq);
    let snapshots = pkgpod_deb::format::mirror_snapshots(&repo.settings);
    let (app2, repo2, root, id) = (app.clone(), repo.clone(), version.served(), version.id);
    let rel2 = rel.to_vec();
    // None: not one it makes (from the version); Some(None): not there.
    type Made = Option<Option<Vec<u8>>>;
    let body = pkgpod_proto::client::spawn_blocking(move || -> crate::Result<Made> {
        if is_key {
            let k = app2.resigner.public_key(&app2.keys, key.as_deref())?;
            return Ok(Some(Some(k)));
        }
        let objects = app2.engine.objects();
        let real = |d: &str| match objects.follow(&root, &format!("dists/{d}")) {
            Ok(Some((at, Entry::Dir { .. }))) => Some(at),
            _ => None,
        };
        if !followed_release(&repo2, &rel2, real) {
            return Ok(None);
        }
        // Its links followed: a dist may be one (stable, of a codename).
        let read = |file: &str| -> crate::Result<Option<Vec<u8>>> {
            let at = format!("{dir}/{file}");
            match crate::serving::resolve_links(app2.engine.objects(), &root, &at)? {
                Some(Entry::Blob { sha256, .. }) => Ok(Some(repo2.store().read(&sha256)?)),
                _ => Ok(None),
            }
        };
        let (inrelease, release, gpg) =
            (read("InRelease")?, read("Release")?, read("Release.gpg")?);
        let files = (inrelease.as_deref(), release.as_deref(), gpg.as_deref());
        let checked = app2.engine.release_checked(id)?;
        let signed = app2.resigner.mirror_snapshot(
            &app2.keys,
            key.as_deref(),
            &keyring,
            files,
            &checked,
            &what,
            snapshots.as_deref(),
        )?;
        Ok(Some(signed.map(|s| match name.as_str() {
            "InRelease" => s.inrelease.clone(),
            "Release.gpg" => s.gpg.clone(),
            _ => s.release.clone(),
        })))
    })
    .await;
    let body = match signed(app, repo, body) {
        Ok(Ok(Some(Some(b)))) => b,
        Ok(Ok(Some(None))) => return Some(status(StatusCode::NOT_FOUND)),
        Ok(Ok(None)) => return None,
        Ok(Err(e)) => {
            if app.resigner.warn_once(&repo.name) {
                tracing::warn!("{}: re-signing a version: {e}{ONCE}", repo.name);
            }
            return Some(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        Err(_) => return Some(status(StatusCode::INTERNAL_SERVER_ERROR)),
    };
    Some(answer(repo, rel, body, head, inm, true))
}

/// The files a hosted deb repository serves at a snapshot address in
/// place of the version's: `key.asc`, the keys that sign now, and a
/// dist's Release files where the version signed them (it holds the
/// dist's InRelease), its Release without `Valid-Until` (the address
/// does not expire) and signed by the repository's key as it is now,
/// so a key rotated since signs it ([`crate::jobs::resign`]). A
/// component's Release, which the dist's lists by its hash, stays as
/// it is. `None`: from the tree, as where signing fails (no key now),
/// which is logged once until it signs again, not at every request.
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
    let body = pkgpod_proto::client::spawn_blocking(move || -> crate::Result<Option<Vec<u8>>> {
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
    let body = match signed(app, repo, body) {
        Ok(Ok(Some(b))) => b,
        Ok(Ok(None)) => return None,
        Ok(Err(e)) => {
            if app.resigner.warn_once(&repo.name) {
                let at = rel.join("/");
                tracing::warn!(
                    "{}: signing a snapshot's {at}: {e} (served as the version holds it){ONCE}",
                    repo.name
                );
            }
            return None;
        }
        Err(_) => return Some(status(StatusCode::INTERNAL_SERVER_ERROR)),
    };
    Some(answer(repo, rel, body, head, inm, true))
}

/// The files a re-signed deb mirror serves instead of its tree's: the
/// Release files of its dists and `key.asc`. `None`: from the tree. One
/// that keeps its syncs names where its snapshots are in its Release
/// files, as a hosted repository with an address does
/// ([`pkgpod_deb::format::mirror_snapshots`]).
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
    // Only the Release files of the dists followed.
    if !is_key && !dist_release(rel) {
        return None;
    }
    let tree = repo.tree_dir();
    let dir = tree.join(rel[..rel.len() - 1].join("/"));
    let snapshots = pkgpod_deb::format::mirror_snapshots(&repo.settings);
    let (app2, repo2, rel2) = (app.clone(), repo.clone(), rel.to_vec());
    // None: not one it makes (from the tree); Some(None): not there.
    type Made = Option<Option<Vec<u8>>>;
    let body = pkgpod_proto::client::spawn_blocking(move || -> crate::Result<Made> {
        if is_key {
            let k = app2.resigner.public_key(&app2.keys, key.as_deref())?;
            return Ok(Some(Some(k)));
        }
        if !followed_release(&repo2, &rel2, |d| tree_real(&tree, d)) {
            return Ok(None);
        }
        Ok(Some(
            app2.resigner
                .dist(
                    &app2.keys,
                    key.as_deref(),
                    &keyring,
                    &dir,
                    snapshots.as_deref(),
                )?
                .map(|s| match name.as_str() {
                    "InRelease" => s.inrelease.clone(),
                    "Release.gpg" => s.gpg.clone(),
                    _ => s.release.clone(),
                }),
        ))
    })
    .await;
    let body = match signed(app, repo, body) {
        Ok(Ok(Some(Some(b)))) => b,
        Ok(Ok(Some(None))) => return Some(status(StatusCode::NOT_FOUND)),
        Ok(Ok(None)) => return None,
        Ok(Err(e)) => {
            if app.resigner.warn_once(&repo.name) {
                tracing::warn!("{}: re-signing: {e}{ONCE}", repo.name);
            }
            return Some(status(StatusCode::SERVICE_UNAVAILABLE));
        }
        Err(_) => return Some(status(StatusCode::INTERNAL_SERVER_ERROR)),
    };
    Some(answer(repo, rel, body, head, inm, false))
}

/// What the log adds to a failure to sign: it is not logged again.
const ONCE: &str = "; not logged again until it signs";

/// `body`, the outcome of signing what repository `repo` serves: once
/// it signs again, its next failure is logged
/// ([`crate::jobs::resign::Resigner::warn_once`]).
fn signed<T>(
    app: &App,
    repo: &RepoInfo,
    body: std::result::Result<crate::Result<T>, tokio::task::JoinError>,
) -> std::result::Result<crate::Result<T>, tokio::task::JoinError> {
    if let Ok(Ok(_)) = &body {
        app.resigner.signed_again(&repo.name);
    }
    body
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(p: &str) -> Vec<String> {
        p.split('/').map(String::from).collect()
    }

    /// A re-signed mirror's dist named by a link (`stable`) is re-signed
    /// at its codename's path too, as an export walks the tree by it and
    /// a client may ask by it; a dist not followed, a component's
    /// Release, a dot-name's or another file are not.
    #[test]
    fn export_resigns_the_codename_a_link_dist_names() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().join("trees").join("mir");
        std::fs::create_dir_all(tree.join("dists/bookworm/main")).unwrap();
        std::fs::create_dir_all(tree.join("dists/trixie")).unwrap();
        std::os::unix::fs::symlink("bookworm", tree.join("dists/stable")).unwrap();
        let repo = RepoInfo {
            id: 1,
            name: "mir".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: "main".into(),
            storage_path: d.path().to_path_buf(),
            settings: serde_json::json!({"dists": ["stable"]}),
            current: None,
            created: 0,
        };
        let real = |dist: &str| tree_real(&tree, dist);
        let followed = |p: &str| followed_release(&repo, &rel(p), real);
        for p in [
            "dists/stable/InRelease",
            "dists/bookworm/InRelease",
            "dists/bookworm/Release",
            "dists/bookworm/Release.gpg",
        ] {
            assert!(followed(p), "{p}");
        }
        for p in [
            "dists/trixie/InRelease",
            "dists/bookworm/main/Release",
            "dists/.x/InRelease",
            "dists/bookworm/Contents-amd64.gz",
            "key.asc",
        ] {
            assert!(!followed(p), "{p}");
        }
        assert_eq!(real("stable").as_deref(), Some("dists/bookworm"));
        assert_eq!(real("bookworm").as_deref(), Some("dists/bookworm"));
        assert_eq!(real("nope"), None);
    }
}
