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
    /// its digest and size.
    fn store_body(
        &self,
        store: pkgpod_base::store::Store,
        body: Body,
        limit: u64,
    ) -> BoxFuture<'static, Result<(Digest, u64), String>>;
    /// Format `format`'s state of repository `repo`, the one the request
    /// found (not another made later under its name).
    fn kv(&self, format: &'static str, repo: &pkgpod_engine::RepoInfo) -> Box<dyn Kv + '_>;
}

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
