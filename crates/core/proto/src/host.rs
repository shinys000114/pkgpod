// SPDX-License-Identifier: AGPL-3.0-only

//! What a format's protocol asks of the server it runs in ([`Host`];
//! a format adds what only it needs), the state of its repositories
//! the server keeps for it ([`Kv`]), the caller it answers ([`Who`])
//! and what a request writes through ([`Writes`]).

use std::path::PathBuf;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use pkgpod_base::Digest;
use pkgpod_engine::{Cx, Edit, Outcome, RepoInfo, Upload};
use serde_json::Value;

use crate::body::{Body, Request, Response};
use crate::{Role, Visibility};

/// Who asks, as a format's protocol sees them.
pub trait Who: Send + Sync {
    /// No credentials at all with the request (clients such as Docker
    /// send theirs only after a 401). A trust rule's token without a
    /// user is not anonymous: it logged in, with its rule's rights.
    fn anonymous(&self) -> bool;
    /// The name what they do is recorded under.
    fn name(&self) -> &str;
    /// Their role on `repo`, of effective visibility `vis` (a public one
    /// is read by anyone, an internal one by any caller with a user).
    /// Blocks.
    fn role(&self, repo: &str, vis: Visibility) -> Option<Role>;
    /// Whether they are an admin of hosted repository `repo`, which
    /// rules on what they may replace or publish
    /// ([`pkgpod_engine::Actor::admin`]). Blocks.
    fn admin(&self, repo: &RepoInfo) -> bool {
        self.role(&repo.name, Visibility::of(repo)) == Some(Role::Admin)
    }
}

/// The caller of a request.
pub type Caller = Arc<dyn Who>;

/// A change of a repository's tree ([`Writes::change`]): it edits the
/// current tree and says what it did, the version's summary.
pub type Edits<'a> = Box<dyn FnOnce(&Cx, &mut Edit) -> pkgpod_engine::Result<String> + 'a>;

/// What a request writes into the repository it found, as its caller:
/// the server hands one out with the request, and a format's protocol
/// makes its versions through it, not through [`Host::engine`], so
/// that every write of a request passes one place. Each call writes
/// into the repository the request found, as
/// [`pkgpod_engine::Engine::change`] does (once that one is deleted,
/// [`pkgpod_engine::Error::Deleted`]), and a write that made a version
/// is recorded under `action`, bound to that repository as
/// [`Host::audit_in`] records; one that changed nothing (what was there
/// already) writes no row. The engine's errors come back as they are,
/// for the format to answer in its words.
pub trait Writes: Send + Sync {
    /// The repository written, as the request found it.
    fn repo(&self) -> &RepoInfo;
    /// Makes a version of the repository's tree as `f` edits it.
    /// Blocks.
    fn change(&self, action: &str, f: Edits<'_>) -> pkgpod_engine::Result<Outcome>;
    /// Takes in `up`, a file already in the repository's store, as its
    /// format takes an upload with `params` in. Blocks.
    fn upload(&self, action: &str, up: &Upload, params: &Value) -> pkgpod_engine::Result<Outcome>;
}

/// What a request writes through.
pub type Writer = Arc<dyn Writes>;

/// What every format's protocol asks of the server.
pub trait Host: Send + Sync {
    /// Records what `actor` did to `target` (what is done in a
    /// repository: [`Host::audit_in`]). Blocks.
    fn audit(&self, actor: &str, action: &str, target: &str, detail: &str);
    /// Records what `actor` did in repository `repo`, the one the request
    /// found, while it is there: its delete waits for the row, which so
    /// comes before the delete's and is never one of a repository made
    /// again under its name. Once `repo` is deleted, with what was done
    /// in it, the row is not written: this default drops it, and an
    /// implementation may log it elsewhere instead. Blocks.
    fn audit_in(&self, actor: &str, action: &str, repo: &pkgpod_engine::RepoInfo, detail: &str) {
        let _ = self
            .engine()
            .while_there(repo, || self.audit(actor, action, &repo.name, detail));
    }
    /// The repositories, formats and their states.
    fn engine(&self) -> &pkgpod_engine::Engine;
    /// Answers a request for a file of `repo` (`sha`, stored at `file`;
    /// at `path` in its tree, or "" where it has none), named `name` to
    /// the client, as stored files are served (ranges, validators), and
    /// counts it.
    fn serve_counted<'a>(
        &'a self,
        repo: &'a pkgpod_engine::RepoInfo,
        path: &'a str,
        file: PathBuf,
        sha: Digest,
        name: &'a str,
        req: Request,
    ) -> BoxFuture<'a, Response>;
    /// Writes a request's body, of at most `limit` bytes, into `store`:
    /// its digest and size; or why it did not, the client's fault or the
    /// store's, answered with [`StoreError::status`].
    fn store_body(
        &self,
        store: pkgpod_base::store::Store,
        body: Body,
        limit: u64,
    ) -> BoxFuture<'static, Result<(Digest, u64), StoreError>>;
    /// What answers the store's failure `e` to take what a format writes
    /// into it itself (an upload in parts): the server logs `e`, with the
    /// path it names; the error returned names none.
    fn store_failed(&self, e: &pkgpod_base::Error) -> StoreError;
    /// What answers the engine's error `e` when it is the server's own
    /// failure (its store, its database, its data), not the client's
    /// ([`pkgpod_engine::Error::is_client`]): the server logs `e`, with
    /// the path it may name; the [`Failed`] returned names none. `None`:
    /// the client's, answered in its words with the format's 4xx.
    fn failed(&self, e: &pkgpod_engine::Error) -> Option<Failed>;
    /// The state its format keeps of repository `repo`, the one the
    /// request found (not another made later under its name). The
    /// server takes the format from the repository: no format names
    /// another's state.
    fn kv(&self, repo: &pkgpod_engine::RepoInfo) -> Box<dyn Kv + '_>;
    /// The package versions the indexes a format makes per request of
    /// repository `repo` leave out (an npm packument, a cargo index
    /// file, a go version list, a NuGet flat container and
    /// registration): its hidden and quarantined ones, as its catalog
    /// names them ([`pkgpod_engine::format::Hidden`]). None by default.
    /// Blocks.
    fn hidden(&self, repo: &pkgpod_engine::RepoInfo) -> Arc<pkgpod_engine::format::Hidden> {
        let _ = repo;
        static NONE: std::sync::LazyLock<Arc<pkgpod_engine::format::Hidden>> =
            std::sync::LazyLock::new(Arc::default);
        NONE.clone()
    }
    /// The answer that refuses a file of repository `repo` that a format
    /// serves itself (not through [`Host::serve_counted`]: an OCI
    /// manifest, a proxied one): blob `sha` (none: not a blob), a file
    /// of package version `item` (its name and version as the format's
    /// catalog names them, a proxy's in its key of the name) where the
    /// format knows it. 410 where the blob is redacted there, 403 where
    /// the version is quarantined, with why; none: it is served. None by
    /// default. Blocks.
    fn withheld(
        &self,
        repo: &pkgpod_engine::RepoInfo,
        sha: Option<&Digest>,
        item: Option<(&str, &str)>,
    ) -> Option<Response> {
        let _ = (repo, sha, item);
        None
    }
    /// Whether proxy `repo` leaves package `key` (in its format's key)
    /// to a hosted repository of its format that publishes it and
    /// protects its names: not fetched then. None by default. Blocks.
    fn published_here(&self, repo: &pkgpod_engine::RepoInfo, key: &str) -> bool {
        let _ = (repo, key);
        false
    }
    // Lane u (P9d): how a held change ended.
    /// How held change `id` of repository `repo` ended without a
    /// version, in words for `who`: rejected (by whom and why to the
    /// repository's admins and to who uploaded it) or past its time;
    /// none where nothing says it was (it is held still, or was
    /// released). None by default. Blocks.
    fn held_end(&self, repo: &pkgpod_engine::RepoInfo, id: i64, who: &dyn Who) -> Option<String> {
        let _ = (repo, id, who);
        None
    }
}

/// Why a request's body was not stored ([`Host::store_body`]): the
/// client's fault, answered as a bad upload is, or the store's, a 5xx.
#[derive(Debug)]
pub enum StoreError {
    /// The body is larger than its limit, in bytes.
    TooLarge(u64),
    /// The body could not be read to its end (cut short): why.
    Body(String),
    /// The store could not take it; `full`, its disk (or quota) is. What
    /// failed names a path in the store: the server logs it, and the
    /// client is not told it.
    Store { full: bool },
}

impl StoreError {
    /// The store's failure of `kind` (none: not an I/O error).
    pub fn store(kind: Option<std::io::ErrorKind>) -> StoreError {
        use std::io::ErrorKind::{QuotaExceeded, StorageFull};
        StoreError::Store {
            full: matches!(kind, Some(StorageFull | QuotaExceeded)),
        }
    }

    /// The store's failure `e`.
    pub fn of(e: &pkgpod_base::Error) -> StoreError {
        StoreError::store(match e {
            pkgpod_base::Error::IoAt { source, .. } | pkgpod_base::Error::Io(source) => {
                Some(source.kind())
            }
            _ => None,
        })
    }

    /// Whether the client is at fault, not the server.
    pub fn is_client(&self) -> bool {
        !matches!(self, StoreError::Store { .. })
    }

    /// What answers it: the client's fault 400; the store's 507
    /// Insufficient Storage when it is full, 500 otherwise.
    pub fn status(&self) -> http::StatusCode {
        match self {
            StoreError::Store { full: true } => http::StatusCode::INSUFFICIENT_STORAGE,
            StoreError::Store { full: false } => http::StatusCode::INTERNAL_SERVER_ERROR,
            _ => http::StatusCode::BAD_REQUEST,
        }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::TooLarge(limit) => write!(f, "the upload is larger than {limit} bytes"),
            StoreError::Body(why) => f.write_str(why),
            StoreError::Store { full: true } => {
                f.write_str("the server has no room for the upload")
            }
            StoreError::Store { full: false } => {
                f.write_str("the server could not store the upload")
            }
        }
    }
}

impl std::error::Error for StoreError {}

/// The server's own failure as a client is told it ([`Host::failed`]):
/// 507 Insufficient Storage when a disk (or a quota) it writes to is
/// full, 500 otherwise, in fixed words that name nothing of the server
/// (which logs what failed). A task that panicked is the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Failed {
    pub full: bool,
}

impl Failed {
    /// The engine's error `e`, if it is the server's own failure.
    pub fn of(e: &pkgpod_engine::Error) -> Option<Failed> {
        (!e.is_client()).then(|| Failed { full: e.full() })
    }

    pub fn status(&self) -> http::StatusCode {
        if self.full {
            http::StatusCode::INSUFFICIENT_STORAGE
        } else {
            http::StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.full {
            "insufficient storage"
        } else {
            "internal error"
        })
    }
}

/// A format's own state of one repository, which the server keeps:
/// values by key, with the time each was put and the time it expires,
/// if it was given one. A value past that time is not there (the
/// server drops it when it collects garbage). The state is that
/// repository's only while it lives: once it is deleted, the state is
/// gone, a put fails and nothing is held, even if a repository of the
/// same name is made meanwhile (that one starts with none). So no
/// format drops anything itself. `pkgpod admin export` does not carry
/// it: keep there only what may be lost. One key is the server's to
/// keep too: what a format keeps of a held change, at [`held_key`].
pub trait Kv {
    /// The value at `key`, if the repository holds it and it has not
    /// expired (none if it cannot be read, or the repository is
    /// deleted). Blocks.
    fn get(&self, key: &str) -> Option<Vec<u8>>;
    /// Whether the repository holds `key`, not expired (not if it cannot
    /// be read, or the repository is deleted). Blocks.
    fn has(&self, key: &str) -> bool;
    /// Holds `value` at `key` as of now, in place of what was there,
    /// until `expires` (seconds since the Unix epoch, as
    /// [`pkgpod_base::now`]; none: while the repository lives). If it
    /// could not be written or the repository is deleted, the server
    /// logs why and gives what to answer: [`Failed`], in fixed words.
    /// Blocks.
    fn put(&self, key: &str, value: &[u8], expires: Option<i64>) -> Result<(), Failed>;
    /// Drops `key`, if it is held; [`Failed`] as for [`Kv::put`] if it
    /// could not be. Blocks.
    fn delete(&self, key: &str) -> Result<(), Failed>;
}

/// The key of what a format keeps of held change `id` ([`Kv`]): put
/// with no expiry as the change is held, it goes with the change's end
/// (at once where it was released; else a while after, to tell how it
/// ended: [`Host::held_end`]), and a dump carries it with the change
/// while it is held.
pub fn held_key(id: i64) -> String {
    format!("held/{id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client's faults are 400s in their own words; the store's are
    /// a 507 when its disk or quota is full, a 500 otherwise, and their
    /// words name nothing of the store.
    #[test]
    fn store_error_status_and_words() {
        use std::io::ErrorKind;
        let cut = StoreError::Body("the body was cut short".into());
        assert_eq!(cut.status(), http::StatusCode::BAD_REQUEST);
        assert!(cut.is_client());
        assert_eq!(cut.to_string(), "the body was cut short");
        let big = StoreError::TooLarge(5);
        assert_eq!(big.status(), http::StatusCode::BAD_REQUEST);
        assert_eq!(big.to_string(), "the upload is larger than 5 bytes");
        for (kind, want) in [
            (Some(ErrorKind::StorageFull), 507),
            (Some(ErrorKind::QuotaExceeded), 507),
            (Some(ErrorKind::PermissionDenied), 500),
            (Some(ErrorKind::NotADirectory), 500),
            (None, 500),
        ] {
            let e = StoreError::store(kind);
            assert_eq!(e.status().as_u16(), want, "{kind:?}");
            assert!(!e.is_client(), "{kind:?}");
            assert!(!e.to_string().contains('/'), "{kind:?}: {e}");
        }
        // ENOSPC writing a file of the store's.
        let full = pkgpod_base::Error::io(
            std::path::Path::new("/srv/data/store/tmp/.tmpAbC123"),
            std::io::Error::from(ErrorKind::StorageFull),
        );
        let e = StoreError::of(&full);
        assert_eq!(e.status(), http::StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(e.to_string(), "the server has no room for the upload");
        let e = StoreError::of(&pkgpod_base::Error::Io(ErrorKind::Other.into()));
        assert_eq!(e.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(e.to_string(), "the server could not store the upload");
    }

    /// The engine's errors: the client's are not the server's failures;
    /// the server's are a 507 when a disk is full, a 500 otherwise, in
    /// fixed words that name no path.
    #[test]
    fn error_bodies_name_no_path() {
        use pkgpod_engine::Error as E;
        use std::io::ErrorKind;
        let at = |kind: ErrorKind| {
            E::Base(pkgpod_base::Error::io(
                std::path::Path::new("/srv/data/storages/main/store/tmp"),
                kind.into(),
            ))
        };
        for e in [
            E::Invalid("hello 1.0.0 is not a gem".into()),
            E::NotFound("app@sha256:00".into()),
            E::Conflict("hello 1.0.0 is there".into()),
            E::Deleted("no repository hello".into()),
        ] {
            assert_eq!(Failed::of(&e), None, "{e}");
        }
        for (e, want) in [
            (at(ErrorKind::PermissionDenied), (500, "internal error")),
            (at(ErrorKind::StorageFull), (507, "insufficient storage")),
            (at(ErrorKind::QuotaExceeded), (507, "insufficient storage")),
            (
                E::Corrupt("label without version".into()),
                (500, "internal error"),
            ),
        ] {
            let f = Failed::of(&e).unwrap_or_else(|| panic!("{e}: the client's"));
            assert_eq!((f.status().as_u16(), f.to_string().as_str()), want, "{e}");
        }
        assert_eq!(Failed::default().status().as_u16(), 500);
    }
}
