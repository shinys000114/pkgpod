// SPDX-License-Identifier: AGPL-3.0-only

//! What a repository does not serve, whichever of its addresses asks:
//! the blobs redacted in it (410 Gone) and the files of its package
//! versions quarantined (403 Forbidden), each answer saying why in its
//! body (plain, or where the format's client reads it: `refuse_in()`)
//! and in `X-Pkgpod-Why`; and the package versions its
//! indexes leave out (hidden and quarantined ones), which the formats
//! that make their indexes per request read
//! ([`pkgpod_proto::host::Host::hidden`]). A hidden version's files are
//! served still, as a yanked one's are.
//!
//! A quarantined version's files are refused in every version the
//! repository keeps (its labels', its numbered ones'), and so are the
//! files served beside them (a wheel's core metadata, a NuGet package's
//! nuspec, a source package's tarballs): by their blobs, as the state
//! trees of those versions name them
//! ([`pkgpod_engine::Engine::quarantined_files`]).
//!
//! What is read of a repository is kept while its state generation is
//! the same ([`pkgpod_engine::Engine::state_generation`], raised in the
//! transaction of each change, whichever process makes it): a request
//! reads that number alone, and the rows only after a change. The files
//! of its quarantined versions are kept while its versions are the same
//! too ([`pkgpod_engine::Engine::state_marks`]), which only a request
//! that needs those files reads: one for a file of a hosted repository
//! with a version quarantined. Mirrors and groups withhold nothing of
//! their own (a group's members withhold theirs, read through them).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_engine::format::Hidden;
use pkgpod_engine::state::QuarantinedFiles;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo, State, States};

use crate::{App, Result};

/// The header that says why a file is not served.
pub(crate) const WHY: &str = "x-pkgpod-why";

/// What one repository withholds, as of its state generation.
pub struct Withheld {
    generation: i64,
    /// Its package versions not available, by (name, version).
    states: Arc<States>,
    /// The same, as its indexes leave them out.
    pub(crate) hidden: Arc<Hidden>,
    /// Its redacted blobs, each with why.
    redacted: Arc<HashMap<Digest, String>>,
    /// The blobs of its quarantined versions in every version it keeps
    /// ([`Withheld::files`]), read when a file is first checked.
    files: Mutex<Option<Files>>,
}

/// The blobs of a repository's quarantined versions in every version it
/// keeps, with the number of its last version made and how many it kept
/// as they were read: good while those are the same.
struct Files {
    marks: (i64, i64),
    blobs: Arc<QuarantinedFiles>,
}

impl Withheld {
    /// Why version `version` of package `name` is quarantined, if it is.
    pub(crate) fn quarantined(&self, name: &str, version: &str) -> Option<&str> {
        match self.states.get(&(name.to_string(), version.to_string())) {
            Some((State::Quarantined, why)) => Some(why),
            _ => None,
        }
    }

    /// Whether any of its package versions is quarantined.
    pub(crate) fn any_quarantined(&self) -> bool {
        self.states.values().any(|(s, _)| *s == State::Quarantined)
    }

    /// Why blob `sha` is redacted, if it is.
    pub(crate) fn redacted(&self, sha: &Digest) -> Option<&str> {
        self.redacted.get(sha).map(String::as_str)
    }

    /// The blobs of its quarantined package versions in every version
    /// repository `repo` keeps, with their versions: a hosted one's,
    /// read the first time they are asked for and again once its
    /// versions changed (one made, one let go); none of a proxy's,
    /// which keeps no versions. Blocks.
    fn files(&self, app: &App, repo: &RepoInfo) -> Result<Arc<QuarantinedFiles>> {
        if repo.kind != Kind::Hosted {
            return Ok(Arc::default());
        }
        // The marks first, before the lock (other checks of this
        // repository need not wait on the read): versions read after them
        // are as new as they say, or newer (then the next request reads
        // them again).
        let (_, last, count) = app.engine.state_marks(repo.id)?;
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = files.as_ref()
            && f.marks == (last, count)
        {
            return Ok(f.blobs.clone());
        }
        let quarantined: HashSet<(String, String)> = self
            .states
            .iter()
            .filter(|(_, (s, _))| *s == State::Quarantined)
            .map(|(k, _)| k.clone())
            .collect();
        let blobs = Arc::new(app.engine.quarantined_files(repo, &quarantined)?);
        *files = Some(Files {
            marks: (last, count),
            blobs: blobs.clone(),
        });
        Ok(blobs)
    }
}

/// What the server read of each repository it withholds things of, by
/// its id (`of()`).
#[derive(Default)]
pub struct Kept(Mutex<HashMap<i64, Arc<Withheld>>>);

/// What repository `repo` withholds now: read again only where its state
/// generation changed since it was last read (one number read, the rows
/// only then); the files of its quarantined versions, where its
/// versions changed too ([`Withheld::files`]). Blocks.
pub(crate) fn of(app: &App, repo: &RepoInfo) -> Result<Arc<Withheld>> {
    // The generation first: rows read after it are as new as it says, or
    // newer (then the next request reads them again).
    let generation = app.engine.state_generation(repo.id)?;
    {
        let kept = app.withheld.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = kept.get(&repo.id)
            && w.generation == generation
        {
            return Ok(w.clone());
        }
    }
    let states = app.engine.states(repo.id)?;
    let hidden = Arc::new(states.keys().cloned().collect::<Hidden>());
    let redacted = app
        .engine
        .redactions(repo.id)?
        .into_iter()
        .map(|r| (r.sha256, r.reason))
        .collect();
    let w = Arc::new(Withheld {
        generation,
        states: Arc::new(states),
        hidden,
        redacted: Arc::new(redacted),
        files: Mutex::new(None),
    });
    let mut kept = app.withheld.0.lock().unwrap_or_else(|e| e.into_inner());
    // A repository gone (deleted) leaves its row: ids are never given
    // again, and what is kept of one is small; dropped once many are.
    if kept.len() > 4096 {
        kept.clear();
    }
    kept.insert(repo.id, w.clone());
    Ok(w)
}

/// Whether repository `repo` withholds files of its own: a hosted one
/// or a proxy.
pub(crate) fn applies(repo: &RepoInfo) -> bool {
    matches!(repo.kind, Kind::Hosted | Kind::Proxy)
}

/// A header value of `why`: its control and non-ASCII characters as `?`,
/// at most 200 characters.
pub(crate) fn header_of(why: &str) -> HeaderValue {
    let s: String = why
        .chars()
        .take(200)
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect();
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static("withheld"))
}

/// The answer of `status` that refuses a file, saying `why` (its body
/// and `X-Pkgpod-Why`), kept by no cache: the state may change.
pub(crate) fn refuse(status: StatusCode, why: &str) -> Response {
    let mut r = (status, format!("{why}\n")).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(WHY, header_of(why));
    r
}

/// [`refuse`], its body as repository `repo`'s clients read why from
/// it: npm shows a refusal's reason only from a JSON body's `error`, so
/// an npm repository's is `{"error": why}`; any other's is plain text.
pub(crate) fn refuse_in(repo: &RepoInfo, status: StatusCode, why: &str) -> Response {
    if repo.format != "npm" {
        return refuse(status, why);
    }
    let body = serde_json::json!({ "error": why }).to_string();
    let mut r = (status, body).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(WHY, header_of(why));
    r
}

/// Why a blob redacted for `reason` is not served.
fn redacted_why(reason: &str) -> String {
    said("redacted", reason)
}

/// Why a file of version `version` of package `name`, quarantined for
/// `reason`, is not served.
fn quarantined_why(name: &str, version: &str, reason: &str) -> String {
    said(&format!("{name} {version} is quarantined"), reason)
}

/// `what`, and `reason` after it where there is one.
fn said(what: &str, reason: &str) -> String {
    match reason.trim() {
        "" => what.to_string(),
        r => format!("{what}: {r}"),
    }
}

/// Whether the file of blob `sha` (none: not a blob) of repository
/// `repo` is refused, at `path` of the tree it is read from (its entry
/// `entry` where the caller has it; "" where it has none), a file of
/// package version `item` (its name and version as the format's catalog
/// names them) where the caller knows it: 410 where the blob is
/// redacted there; 403 where the package version it is a file of is
/// quarantined, as `item` says, else as the versions it keeps name the
/// blob (a file of that version, or one served beside it, in any of
/// them: [`Withheld::files`]), else as the format reads `entry` at
/// `path` (its catalog row there, or the version its layout puts a file
/// there of, as a file made beside a version's files is: a Maven file's
/// checksums, a Terraform provider version's sums), else as the current
/// version's catalog lists `path` or `sha`. With why. None: it is
/// served. A repository whose rows cannot be read refuses (500). Blocks.
pub(crate) fn check(
    app: &App,
    repo: &RepoInfo,
    path: &str,
    sha: Option<&Digest>,
    entry: Option<&Entry>,
    item: Option<(&str, &str)>,
) -> Option<(StatusCode, String)> {
    if !applies(repo) {
        return None;
    }
    let w = match of(app, repo) {
        Ok(w) => w,
        Err(e) => {
            tracing::error!("{}: what it withholds could not be read: {e}", repo.name);
            return Some((
                StatusCode::INTERNAL_SERVER_ERROR,
                "what is withheld could not be read".into(),
            ));
        }
    };
    if let Some(why) = sha.and_then(|d| w.redacted(d)) {
        return Some((StatusCode::GONE, redacted_why(why)));
    }
    if !w.any_quarantined() {
        return None;
    }
    let found = match item {
        Some((n, v)) => Some((n.to_string(), v.to_string())),
        None => {
            let files = match sha.map(|_| w.files(app, repo)).transpose() {
                Ok(f) => f,
                Err(e) => {
                    tracing::error!("{}: its versions could not be read: {e}", repo.name);
                    return Some((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "what is withheld could not be read".into(),
                    ));
                }
            };
            let kept = files.zip(sha).and_then(|(f, d)| f.get(d).cloned());
            kept.or_else(|| {
                let f = app.engine.format(&repo.format).ok()?;
                let e = entry?;
                let it = f
                    .catalog(path, e)
                    .or_else(|| f.file_of(path, e, &|_| None))?;
                Some((it.name, it.version))
            })
            .or_else(|| match app.engine.catalog_item(repo.id, path, sha) {
                Ok(x) => x,
                Err(e) => {
                    tracing::error!("{}: its catalog could not be read: {e}", repo.name);
                    None
                }
            })
        }
    };
    let (name, version) = found?;
    w.quarantined(&name, &version)
        .map(|why| (StatusCode::FORBIDDEN, quarantined_why(&name, &version, why)))
}

/// [`check`]'s answer: the refusal, if the file is refused, in the body
/// its clients read ([`refuse_in`]).
pub(crate) fn refusal(
    app: &App,
    repo: &RepoInfo,
    path: &str,
    sha: Option<&Digest>,
    entry: Option<&Entry>,
    item: Option<(&str, &str)>,
) -> Option<Response> {
    check(app, repo, path, sha, entry, item).map(|(st, why)| refuse_in(repo, st, &why))
}

/// [`refusal`] on an async request's thread, where its caller holds no
/// `Arc` of the server to send off it: the runtime told first, so its
/// other tasks move to another thread meanwhile (a runtime of one
/// thread, a test's, reads it in place).
pub(crate) fn refusal_in_place(
    app: &App,
    repo: &RepoInfo,
    path: &str,
    sha: Option<&Digest>,
) -> Option<Response> {
    if !applies(repo) {
        return None;
    }
    let read = || refusal(app, repo, path, sha, None, None);
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(read),
        _ => read(),
    }
}

/// Whether repository `repo` redacts any blob, as an async request asks
/// it (off its thread); where that cannot be read, as if it did: a files
/// proxy then takes a file whole and checks it before it answers, never
/// streaming one redacted.
pub(crate) async fn redacts_any(app: &Arc<App>, repo: &RepoInfo) -> bool {
    if !applies(repo) {
        return false;
    }
    let (app, r) = (app.clone(), repo.clone());
    pkgpod_proto::client::spawn_blocking(move || !of(&app, &r).is_ok_and(|w| w.redacted.is_empty()))
        .await
        .unwrap_or(true)
}

/// [`refusal`] as an async request asks it: off its thread.
pub(crate) async fn refusal_of(
    app: &Arc<App>,
    repo: &RepoInfo,
    path: &str,
    sha: Option<Digest>,
    entry: Option<Entry>,
) -> Option<Response> {
    if !applies(repo) {
        return None;
    }
    let (app, r, path) = (app.clone(), repo.clone(), path.to_string());
    pkgpod_proto::client::spawn_blocking(move || {
        refusal(&app, &r, &path, sha.as_ref(), entry.as_ref(), None)
    })
    .await
    .unwrap_or_else(|_| {
        Some(refuse_in(
            repo,
            StatusCode::INTERNAL_SERVER_ERROR,
            "what is withheld could not be read",
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header says why in visible ASCII, cut short; the body says it
    /// whole.
    #[test]
    fn why_in_the_header_and_the_body() {
        let r = refuse(StatusCode::GONE, &redacted_why("holds a key\nnext line é"));
        assert_eq!(r.status(), StatusCode::GONE);
        assert_eq!(
            r.headers()[WHY].to_str().unwrap(),
            "redacted: holds a key?next line ?"
        );
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        let r = refuse(
            StatusCode::FORBIDDEN,
            &quarantined_why("hello", "1.0.0", ""),
        );
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.headers()[WHY], "hello 1.0.0 is quarantined");
        let long = "x".repeat(500);
        assert_eq!(refuse(StatusCode::GONE, &long).headers()[WHY].len(), 200);
    }

    /// An npm repository's refusal says why in a JSON body's `error`,
    /// which npm shows, with the same status and header; another
    /// format's in plain text.
    #[tokio::test]
    async fn npm_reads_why_from_a_json_error() {
        let repo = |format: &str| RepoInfo {
            id: 1,
            name: "acme".into(),
            format: format.into(),
            kind: Kind::Hosted,
            storage: "main".into(),
            storage_path: std::path::PathBuf::new(),
            settings: serde_json::json!({}),
            current: None,
            created: 0,
        };
        let why = quarantined_why("hello", "1.0.0", "a bad build");
        let r = refuse_in(&repo("npm"), StatusCode::FORBIDDEN, &why);
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let h = r.headers().clone();
        assert_eq!(h[header::CONTENT_TYPE], "application/json");
        assert_eq!(h[WHY], "hello 1.0.0 is quarantined: a bad build");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v, serde_json::json!({"error": why}));
        let r = refuse_in(&repo("pypi"), StatusCode::FORBIDDEN, &why);
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
    }
}
