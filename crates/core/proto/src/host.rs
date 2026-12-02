// SPDX-License-Identifier: AGPL-3.0-only

//! What a format's protocol asks of the server it runs in ([`Host`];
//! a format adds what only it needs), the state of its repositories
//! the server keeps for it ([`Kv`]) and the caller it answers
//! ([`Who`]).

use std::path::PathBuf;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use pkgpod_base::Digest;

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
}

/// The caller of a request.
pub type Caller = Arc<dyn Who>;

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
        repo: &'a str,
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
    /// Format `format`'s state of repository `repo`, the one the request
    /// found (not another made later under its name).
    fn kv(&self, format: &'static str, repo: &pkgpod_engine::RepoInfo) -> Box<dyn Kv + '_>;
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

/// A format's own state of one repository, which the server keeps:
/// values by key, with the time each was put. It is that repository's
/// only while it lives: once it is deleted, the state is gone, a put
/// fails and nothing is held, even if a repository of the same name is
/// made meanwhile (that one starts with none). So no format drops
/// anything itself. `pkgpod admin export` does not carry it: keep there
/// only what may be lost.
pub trait Kv {
    /// Whether the repository holds `key` (not if it cannot be read, or
    /// the repository is deleted). Blocks.
    fn has(&self, key: &str) -> bool;
    /// Holds `value` at `key` as of now, in place of what was there; an
    /// error if it could not be written or the repository is deleted.
    /// Blocks.
    fn put(&self, key: &str, value: &[u8]) -> Result<(), String>;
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
}
