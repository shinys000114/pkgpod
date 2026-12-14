// SPDX-License-Identifier: AGPL-3.0-only

//! A portable dump of a server's data (`admin export`): what a pkgpod
//! with another database schema can take in again, where a backup only
//! goes back into the schema that made it.
//!
//! Rows are written by name, not by id: the server's people (with their
//! recovery codes' hashes, security keys and accounts at sign-in
//! integrations), rights, sign-in integrations (with their group rules),
//! pages, settings, listeners and hooks, its signing keys' files, each
//! hosted repository's current state tree (a line per entry, with when
//! its catalog row came in) and the versions of its files it keeps,
//! each proxy's cache rows, the names each repository has held (and by
//! what kind of commit), when it first saw each package version, the
//! states of its package versions, its redacted blobs and its held
//! changes (with the blobs they put, and what their format keeps of
//! them). Secrets kept sealed (users' authenticator seeds, sign-in
//! integrations' secrets, proxies' upstream secrets) only when asked
//! (`--secrets`), unsealed: the import seals them with its own key;
//! else an enrolment in an authenticator app is not taken in (its user
//! turns it on again) and the others are set again. Not in a dump, on
//! purpose: sessions, sign-ins and device logins under way, jobs and
//! their logs, formats' other state of their repositories (as OCI's
//! uploads), webhook deliveries, publish tokens, versions before the
//! current one and the labels on them (a protected one only when asked:
//! the export is refused otherwise), a mirror's versions and labels (of
//! one that keeps its syncs), the paths that held each blob (an import
//! holds those of the tree it takes in), the OIDC tokens exchanged and
//! the API tokens trust rules gave for them, login locks, the server's
//! own markers; API tokens and share links, downloads and the audit log
//! only when asked.
//! A mirror's received tree stays where it is: a repository of the same
//! name on the same storage serves it again.
//!
//! Everything is read from one copy of the database, taken first, so a
//! server changing it meanwhile cannot tear the dump. `DUMP.json` is
//! written last: a dump without it is not whole.
//!
//! Layout (format 1):
//!
//! ```text
//! DUMP.json                 format, made_by, made, source_schema, options,
//!                           repositories, counts, missing blobs
//! server.json               users, teams, members (with their roles and
//!                           the integration that added them: source),
//!                           grants (destroy: whether an admin one may
//!                           destroy), trust rules, webhooks, hooks, host
//!                           pages, settings, listeners, badge tokens,
//!                           keys, idps (sign-in integrations; has_secret,
//!                           and their secret in hex with --secrets),
//!                           idp_group_rules, identities, user_totp (an
//!                           authenticator app's enrolment; its seed in
//!                           hex with --secrets), recovery_codes (their
//!                           hashes), webauthn_keys (credential and
//!                           public key in hex) (tokens, with a host
//!                           token's master token by its hash: parent,
//!                           and share links, by their hashes, with
//!                           --tokens)
//! keys/ rsa/                the signing keys' files, as in the data directory
//! storages.json             [{name, path}]
//! repos/<name>/repo.json    format, kind, storage, settings, created,
//!                           its upstream generation, a mirror's last
//!                           good sync (synced), current version
//!                           (where it came from: origin; what its
//!                           checks found: checks), its labels
//!                           (protected or not, pinned or rolling), the
//!                           origins and kinds of its upstream secrets
//!                           (their values, unsealed in hex as `secret`,
//!                           with --secrets only), the highest version
//!                           numbers given at paths whose newest file
//!                           version was deleted (history_seq: path, seq)
//! repos/<name>/tree.jsonl   a line per entry of the current state tree
//! repos/<name>/cache.jsonl  a proxy's cache, a line per row (with the
//!                           fetch it came from: seq, gen)
//! repos/<name>/names.jsonl  the names it has held, when any: name (its
//!                           format's key), first (when), origin (a
//!                           group's: the member that held it), via
//!                           (the kind of commit that first wrote it)
//! repos/<name>/history.jsonl the versions of its files it keeps, when
//!                           any (a files repository's): path, seq,
//!                           sha256, size, added, name, meta
//! repos/<name>/first_seen.jsonl when it first saw each package version,
//!                           when any: name, version, at, since
//! repos/<name>/states.jsonl its package versions not available, when
//!                           any: name, version, state, reason, actor, at
//! repos/<name>/redactions.jsonl its blobs not served, when any: sha256,
//!                           reason, actor, at, beside (the blob it was
//!                           redacted with; null: on its own)
//! repos/<name>/rejected.jsonl an OCI registry's manifests and blobs not
//!                           served by their digest, as held changes
//!                           that ended unreleased brought them alone,
//!                           when any: sha256, at
//! repos/<name>/held.jsonl   its held changes, when any: id, base,
//!                           changes, items, actor, origin, provenance,
//!                           verdicts, summary, created, expires, and
//!                           format_state (what its format keeps of it,
//!                           in hex: a galaxy import's task; none in a
//!                           dump an older build made)
//! downloads.jsonl           with --downloads
//! audit.jsonl               with --audit (kept, not imported): each row
//!                           with its kind, repository id, hash and
//!                           client address (addr)
//! blobs/<aa>/<sha256>       with --blobs link|copy: the blobs named
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pkgpod_base::Digest;
use pkgpod_base::db::Db;
use pkgpod_base::store::Store;
use pkgpod_engine::{Entry, Objects};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::auth::seal::Bound;
use crate::{App, Error, Result};

mod load;

pub(crate) use load::shell;
pub use load::{ImportOptions, ImportReport, RepoReport, import};

/// The dump format this build writes.
pub const FORMAT: i64 = 1;

/// What becomes of the blobs a dump names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blobs {
    /// Not in the dump: the import finds them in the stores it is given.
    None,
    /// Hard-linked into the dump (same filesystem; refused otherwise).
    Link,
    /// Copied into the dump.
    Copy,
}

impl Blobs {
    pub fn parse(s: &str) -> Result<Blobs> {
        match s {
            "none" => Ok(Blobs::None),
            "link" => Ok(Blobs::Link),
            "copy" => Ok(Blobs::Copy),
            _ => Err(Error::Invalid(format!("blobs {s:?}: none, link or copy"))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Blobs::None => "none",
            Blobs::Link => "link",
            Blobs::Copy => "copy",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExportOptions {
    pub blobs: Blobs,
    /// API tokens (their hashes) too.
    pub tokens: bool,
    /// The secrets kept sealed too, unsealed: users' authenticator
    /// seeds, sign-in integrations' secrets, proxies' upstream secrets.
    pub secrets: bool,
    pub downloads: bool,
    pub audit: bool,
    /// Leave out protected labels on versions before the current one
    /// (a dump holds the current version only); else they refuse the
    /// export.
    pub drop_protected_labels: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct ExportReport {
    pub repos: usize,
    /// Lines of the hosted repositories' trees.
    pub entries: u64,
    pub cache_rows: u64,
    /// Names the repositories have held.
    pub names: u64,
    /// Versions of files the repositories keep.
    pub history: u64,
    /// Package versions first seen, not available, blobs redacted and
    /// changes held.
    pub first_seen: u64,
    pub states: u64,
    pub redactions: u64,
    pub held: u64,
    /// An OCI registry's digests a rejected push brought alone.
    pub rejected: u64,
    /// Blobs named (once per storage), and their bytes.
    pub blobs: u64,
    pub bytes: u64,
    /// Of those, put into the dump by a hard link, by a copy.
    pub linked: u64,
    pub copied: u64,
    pub missing: Vec<Missing>,
    pub warnings: Vec<String>,
}

/// A blob the dump names that its storage does not have whole.
#[derive(Debug, Clone, Serialize)]
pub struct Missing {
    pub repo: String,
    /// The entry or cache row that names it.
    pub path: String,
    pub sha256: String,
    pub problem: String,
}

fn io(p: &Path, e: std::io::Error) -> Error {
    Error::Invalid(format!("{}: {e}", p.display()))
}

fn mkdir(p: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| io(p, e))
}

/// A new file, readable by its owner only (it may hold password hashes,
/// webhook secrets, keys).
fn create(p: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| io(p, e))
}

fn write_json(p: &Path, v: &impl Serialize) -> Result<()> {
    let mut f = create(p)?;
    let mut b = serde_json::to_vec_pretty(v).map_err(|e| Error::Invalid(e.to_string()))?;
    b.push(b'\n');
    f.write_all(&b).map_err(|e| io(p, e))?;
    f.sync_all().map_err(|e| io(p, e))
}

/// A file of JSON lines.
struct Lines {
    path: PathBuf,
    w: std::io::BufWriter<std::fs::File>,
    n: u64,
}

impl Lines {
    fn create(path: PathBuf) -> Result<Lines> {
        let w = std::io::BufWriter::new(create(&path)?);
        Ok(Lines { path, w, n: 0 })
    }

    fn push(&mut self, v: &impl Serialize) -> Result<()> {
        serde_json::to_writer(&mut self.w, v).map_err(|e| Error::Invalid(e.to_string()))?;
        self.w.write_all(b"\n").map_err(|e| io(&self.path, e))?;
        self.n += 1;
        Ok(())
    }

    fn finish(self) -> Result<u64> {
        let f = self
            .w
            .into_inner()
            .map_err(|e| io(&self.path, e.into_error()))?;
        f.sync_all().map_err(|e| io(&self.path, e))?;
        Ok(self.n)
    }
}

fn value_of(v: ValueRef) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => i.into(),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(pkgpod_base::digest::hex(b)),
    }
}

/// Each row of `sql`, as an object by column name (blobs as hex).
fn each(
    c: &Connection,
    sql: &str,
    p: impl rusqlite::Params,
    f: &mut dyn FnMut(Map<String, Value>) -> Result<()>,
) -> Result<()> {
    let mut st = c.prepare(sql)?;
    let names: Vec<String> = st.column_names().map(str::to_string).collect();
    let mut q = st.query(p)?;
    while let Some(r) = q.next()? {
        let mut m = Map::new();
        for (i, n) in names.iter().enumerate() {
            m.insert(n.clone(), value_of(r.get_ref(i)?));
        }
        f(m)?;
    }
    Ok(())
}

fn rows(c: &Connection, sql: &str) -> Result<Vec<Value>> {
    let mut v = Vec::new();
    each(c, sql, [], &mut |m| {
        v.push(Value::Object(m));
        Ok(())
    })?;
    Ok(v)
}

/// The server's rows, by name: (key in server.json, query).
const SERVER: &[(&str, &str)] = &[
    (
        "users",
        "SELECT name, password, admin, disabled, created FROM users ORDER BY name",
    ),
    ("teams", "SELECT name, created FROM teams ORDER BY name"),
    (
        "team_members",
        "SELECT t.name AS team, u.name AS user, m.role, i.name AS source FROM team_members m
         JOIN teams t ON t.id = m.team JOIN users u ON u.id = m.user
         LEFT JOIN idps i ON i.id = m.source
         ORDER BY t.name, u.name",
    ),
    (
        "grants",
        "SELECT ifnull(r.name, '*') AS repo, u.name AS user, t.name AS team, g.role, g.destroy
         FROM grants g LEFT JOIN repos r ON r.id = g.repo
         LEFT JOIN users u ON u.id = g.user LEFT JOIN teams t ON t.id = g.team
         ORDER BY 1, u.name, t.name",
    ),
    (
        "trust_rules",
        "SELECT r.name, r.issuer, r.audience, r.claims, u.name AS user, r.repos, r.write,
                r.minutes, r.created, r.used
         FROM trust_rules r LEFT JOIN users u ON u.id = r.user ORDER BY r.name",
    ),
    (
        "webhooks",
        "SELECT name, url, kind, secret, events, repos, active, template, content_type, created
         FROM webhooks ORDER BY name",
    ),
    (
        "hooks",
        "SELECT name, kind, argv, url, timeout_secs, secret, created FROM hooks ORDER BY name",
    ),
    (
        "host_pages",
        "SELECT host, title, header, footer, updated, actor FROM host_pages ORDER BY host",
    ),
    ("settings", "SELECT name, value FROM settings ORDER BY name"),
    (
        "listeners",
        "SELECT name, addr, cert, key, enabled FROM listeners ORDER BY name",
    ),
    (
        "badge_tokens",
        "SELECT repo, token, created FROM badge_tokens ORDER BY repo",
    ),
    (
        "keys",
        "SELECT name, fingerprint, uid FROM keys ORDER BY name",
    ),
    (
        "idp_group_rules",
        "SELECT i.name AS idp, r.pattern, t.name AS team, r.role FROM idp_group_rules r
         JOIN idps i ON i.id = r.idp JOIN teams t ON t.id = r.team
         ORDER BY i.name, r.id",
    ),
    (
        "identities",
        "SELECT u.name AS user, i.name AS idp, x.subject, x.username, x.created, x.used
         FROM identities x JOIN users u ON u.id = x.user JOIN idps i ON i.id = x.idp
         ORDER BY u.name, i.name",
    ),
    (
        "recovery_codes",
        "SELECT u.name AS user, r.hash, r.used FROM recovery_codes r
         JOIN users u ON u.id = r.user ORDER BY u.name, r.hash",
    ),
    (
        "webauthn_keys",
        "SELECT u.name AS user, k.name, k.credential, k.public_key, k.alg, k.sign_count,
                k.created, k.used
         FROM webauthn_keys k JOIN users u ON u.id = k.user ORDER BY u.name, k.id",
    ),
];

/// Users' authenticator apps (`user_totp`), each its seed unsealed (in
/// hex) with `secrets`: by the user's name.
fn seeds(app: &App, c: &Connection, secrets: bool) -> Result<Vec<Value>> {
    let mut st = c.prepare(
        "SELECT t.user, u.name, t.seed, t.confirmed, t.last_step, t.created
         FROM user_totp t JOIN users u ON u.id = t.user ORDER BY u.name",
    )?;
    type Row = (i64, String, Vec<u8>, Option<i64>, Option<i64>, i64);
    let found: Vec<Row> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    found
        .into_iter()
        .map(|(id, user, sealed, confirmed, last_step, created)| {
            let mut v = json!({
                "user": user,
                "confirmed": confirmed,
                "last_step": last_step,
                "created": created,
            });
            if secrets {
                let plain = app
                    .open_for(Bound::Seed(id), &sealed)
                    .map_err(|e| Error::Invalid(format!("{user}'s authenticator seed: {e}")))?;
                v["seed"] = pkgpod_base::digest::hex(&plain).into();
            }
            Ok(v)
        })
        .collect()
}

/// Sign-in integrations (`idps`), each its secret unsealed (in hex)
/// with `secrets`; whether it has one in any case.
fn idps(app: &App, c: &Connection, secrets: bool) -> Result<Vec<Value>> {
    let mut st = c.prepare(
        "SELECT id, name, kind, config, secret, auto_signup, allow_http, enabled, created
         FROM idps ORDER BY name",
    )?;
    type Row = (
        i64,
        String,
        String,
        String,
        Option<Vec<u8>>,
        i64,
        i64,
        i64,
        i64,
    );
    let found: Vec<Row> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    found
        .into_iter()
        .map(
            |(id, name, kind, config, sealed, signup, http, enabled, created)| {
                let mut v = json!({
                    "name": name,
                    "kind": kind,
                    "config": config,
                    "has_secret": sealed.is_some(),
                    "auto_signup": signup,
                    "allow_http": http,
                    "enabled": enabled,
                    "created": created,
                });
                if let (true, Some(sealed)) = (secrets, sealed) {
                    let plain = app
                        .open_for(Bound::Idp(id), &sealed)
                        .map_err(|e| Error::Invalid(format!("sign-in {name}'s secret: {e}")))?;
                    v["secret"] = pkgpod_base::digest::hex(&plain).into();
                }
                Ok(v)
            },
        )
        .collect()
}

/// The API tokens a dump made with `--tokens` carries: those of users
/// and logins, master and host tokens (a host token's master by its
/// hash: `parent`), and repositories' (of no user: `user` null). One a
/// trust rule gave is not (the rule is made again from the dump, and a
/// CI job exchanges its OIDC token anew). A master token comes before
/// its host tokens, made after it.
const TOKENS: &str = "SELECT u.name AS user, k.name, k.hash, k.kind, k.repos, k.role, k.destroy,
            (SELECT p.hash FROM tokens p WHERE p.id = k.parent) AS parent, k.host, k.expires,
            k.created, k.used, k.used_addr
     FROM tokens k LEFT JOIN users u ON u.id = k.user WHERE k.kind != 'trust' ORDER BY k.id";

/// The share links a dump made with `--tokens` carries, as its API
/// tokens: by their hashes, of repositories by name.
const SHARE_LINKS: &str =
    "SELECT s.hash, r.name AS repo, s.path, s.expires, s.max_uses, s.uses, s.actor, s.created,
            s.note
     FROM share_links s JOIN repos r ON r.id = s.repo ORDER BY s.id";

/// Tables a dump carries (some only in part, or when asked) and tables
/// it leaves out on purpose; every table of the schema is one or the
/// other (a test holds new tables to this).
pub const CARRIED: &[&str] = &[
    "users",
    // Their seeds only when asked (--secrets): else left out.
    "user_totp",
    "recovery_codes",
    "webauthn_keys",
    // Their secrets only when asked (--secrets).
    "idps",
    "identities",
    "idp_group_rules",
    "teams",
    "team_members",
    "grants",
    "tokens",
    "trust_rules",
    "webhooks",
    "host_pages",
    "settings",
    "listeners",
    "badge_tokens",
    "keys",
    "downloads",
    "audit",
    "storages",
    "repos",
    "versions",
    // With the current version, as what its checks found.
    "checks",
    "labels",
    "objects",
    "catalog",
    "cache",
    "names",
    "file_history",
    "file_history_seq",
    "first_seen",
    "pkg_state",
    "redactions",
    // With the blobs their changes put.
    "held",
    "hooks",
    // As API tokens: only when asked.
    "share_links",
    // Only when asked (--secrets); else which there were, to set again.
    "upstream_secrets",
];
pub const LEFT_OUT: &[&str] = &[
    // The paths that held each blob name versions a dump does not
    // hold: the import's commit of the current tree writes its own.
    "seen",
    "schema",
    "sessions",
    // Sign-ins at integrations and device logins under way: minutes
    // long, begun again.
    "login_flows",
    "device_codes",
    "jobs",
    // But what a format keeps of a held change, carried with it, and
    // what an OCI registry refuses as a rejected push brought it alone
    // (rejected.jsonl).
    "format_state",
    "webhook_deliveries",
    "publish_tokens",
    "oidc_seen",
    "login_locks",
    // The server's own markers: the new data makes its own.
    "state",
    // What a hosted repository holds: measured again after an import.
    "repo_usage",
    // SQLite's last ids given (of repositories, versions, labels, jobs,
    // webhook deliveries); a new database gives its own.
    "sqlite_sequence",
];

/// Copies the regular files under `from` (if it exists) into `to`, each
/// readable by its owner only.
fn copy_files(from: &Path, to: &Path) -> Result<u64> {
    let rd = match std::fs::read_dir(from) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(io(from, e)),
    };
    mkdir(to)?;
    let mut n = 0;
    for d in rd {
        let d = d.map_err(|e| io(from, e))?;
        let (src, dst) = (d.path(), to.join(d.file_name()));
        let ft = d.file_type().map_err(|e| io(&src, e))?;
        if ft.is_dir() {
            n += copy_files(&src, &dst)?;
        } else if ft.is_file() {
            let mut r = std::fs::File::open(&src).map_err(|e| io(&src, e))?;
            let mut w = create(&dst)?;
            std::io::copy(&mut r, &mut w).map_err(|e| io(&dst, e))?;
            w.sync_all().map_err(|e| io(&dst, e))?;
            n += 1;
        }
    }
    Ok(n)
}

/// Every entry of the tree `id` that is not a directory, with its path,
/// in path order (as [`Objects::walk`], without holding them all; the
/// engine keeps no empty directories).
fn walk(
    objs: &Objects,
    id: &Digest,
    prefix: &str,
    f: &mut dyn FnMut(&str, &Entry) -> Result<()>,
) -> Result<()> {
    for (name, e) in objs.get(id)?.iter() {
        let p = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        match e {
            Entry::Dir { id } => walk(objs, id, &p, f)?,
            e => f(&p, e)?,
        }
    }
    Ok(())
}

/// A tree line: the entry as the engine encodes it (`t` blob, ref or
/// value), with its path.
fn tree_line(path: &str, e: &Entry, added: Option<i64>) -> Result<Map<String, Value>> {
    let mut m = match serde_json::to_value(e).map_err(|e| Error::Invalid(e.to_string()))? {
        Value::Object(m) => m,
        v => return Err(Error::Invalid(format!("{path}: entry encoded as {v}"))),
    };
    m.insert("p".into(), path.into());
    if let Some(a) = added {
        m.insert("added".into(), a.into());
    }
    Ok(m)
}

/// The rows of `sql` (of repository `repo`, its `?1`) as the lines of
/// file `p`, each first given to `f`; the file is made only when there
/// is a row. How many.
fn lines_of(
    c: &Connection,
    sql: &str,
    repo: i64,
    p: &Path,
    f: &mut dyn FnMut(&mut Map<String, Value>) -> Result<()>,
) -> Result<u64> {
    let mut l: Option<Lines> = None;
    each(c, sql, [repo], &mut |mut m| {
        f(&mut m)?;
        let l = match &mut l {
            Some(l) => l,
            None => l.insert(Lines::create(p.to_path_buf())?),
        };
        l.push(&m)
    })?;
    l.map_or(Ok(0), Lines::finish)
}

/// The paths a held change's `changes` (as JSON: each a path, the entry
/// it held and the one it gets) put an entry at, with those entries.
pub(crate) fn held_puts(changes: &Value) -> std::result::Result<Vec<(String, Entry)>, String> {
    let Some(list) = changes.as_array() else {
        return Err("its changes are not a list".into());
    };
    let mut out = Vec::new();
    for c in list {
        let path = c.get("path").and_then(Value::as_str).unwrap_or_default();
        if path.is_empty() {
            return Err("a change without its path".into());
        }
        match c.get("new") {
            None | Some(Value::Null) => {}
            Some(e) => {
                let e: Entry =
                    serde_json::from_value(e.clone()).map_err(|e| format!("{path}: {e}"))?;
                out.push((path.to_string(), e));
            }
        }
    }
    Ok(out)
}

/// A blob the dump names: where it should be, and who names it.
struct Named {
    store: PathBuf,
    size: Option<u64>,
    repo: String,
    path: String,
}

struct Repo {
    id: i64,
    name: String,
    format: String,
    kind: String,
    storage: String,
    settings: String,
    current: Option<i64>,
    created: i64,
    upstream_gen: i64,
    /// A mirror's last good sync, as kept.
    synced: Option<String>,
}

/// Writes a dump of `app`'s data into `to`, which must not exist or be
/// empty; refused while a storage is offline
/// (`crate::jobs::backup::refuse_offline`).
pub fn export(
    app: &App,
    to: &Path,
    opt: ExportOptions,
    log: &mut dyn FnMut(&str),
) -> Result<ExportReport> {
    crate::jobs::backup::refuse_offline(app, "exported")?;
    let mut rep = ExportReport::default();
    if to.exists()
        && std::fs::read_dir(to)
            .map_err(|e| io(to, e))?
            .next()
            .is_some()
    {
        return Err(Error::Invalid(format!("{}: not empty", to.display())));
    }
    mkdir(to)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io(to, e))?;
    }
    // The copy of the database everything is read from; it holds
    // sessions and token hashes, so it goes on every way out (the
    // directory is dropped after the handles on it).
    let snap_dir = tempfile::Builder::new()
        .prefix(".snapshot")
        .tempdir_in(to)
        .map_err(|e| io(to, e))?;
    let snap = snap_dir.path().join("pkgpod.db");
    app.db.backup(&snap)?;
    let db = Arc::new(Db::open(&snap)?);
    let objs = Objects::new(db.clone());
    let c = Connection::open_with_flags(&snap, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    log("database copied");
    // A protected label is one a repository admin said must stay: one a
    // dump cannot hold (on a version before the current one) is left
    // out only when asked, before anything is written.
    if !opt.drop_protected_labels {
        let mut st = c.prepare(
            "SELECT r.name, l.name, v.seq
             FROM labels l JOIN repos r ON r.id = l.repo JOIN versions v ON v.id = l.version
             WHERE l.protected AND (l.version IS NOT r.current OR r.kind = 'mirror')
             ORDER BY r.name, l.name",
        )?;
        let held: Vec<String> = st
            .query_map([], |x| {
                Ok(format!(
                    "{}: label {} on version {}",
                    x.get::<_, String>(0)?,
                    x.get::<_, String>(1)?,
                    x.get::<_, i64>(2)?
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        if !held.is_empty() {
            return Err(Error::Conflict(format!(
                "protected labels on versions before the current one or a mirror's, which a \
                 dump does not hold: {}; unprotect them, or leave them out with \
                 --drop-protected-labels",
                held.join(", ")
            )));
        }
    }

    let mut schema = BTreeMap::new();
    each(
        &c,
        "SELECT component, applied FROM schema ORDER BY component",
        [],
        &mut |m| {
            if let (Some(Value::String(k)), Some(v)) = (m.get("component"), m.get("applied")) {
                schema.insert(k.clone(), v.clone());
            }
            Ok(())
        },
    )?;

    // The server's rows.
    let mut server = Map::new();
    for (key, sql) in SERVER {
        let mut rows = rows(&c, sql)?;
        if *key == "settings" {
            // Those a dump carries; one this build does not know is
            // written as it is, for the import to name.
            rows.retain(|r| {
                r["name"]
                    .as_str()
                    .and_then(crate::ops::settings::find)
                    .is_none_or(|s| s.dump)
            });
        }
        server.insert((*key).into(), Value::Array(rows));
    }
    // With their secrets only when asked: one that does not open (its
    // key gone, or another's) stops the export.
    server.insert("idps".into(), Value::Array(idps(app, &c, opt.secrets)?));
    server.insert(
        "user_totp".into(),
        Value::Array(seeds(app, &c, opt.secrets)?),
    );
    if opt.tokens {
        server.insert("tokens".into(), Value::Array(rows(&c, TOKENS)?));
        server.insert("share_links".into(), Value::Array(rows(&c, SHARE_LINKS)?));
    }
    // How many there are, in any case: an import says to make them again.
    let tokens: i64 = c.query_row(
        "SELECT count(*) FROM tokens WHERE kind != 'trust'",
        [],
        |r| r.get(0),
    )?;
    write_json(&to.join("server.json"), &server)?;
    let keys = copy_files(app.keys.dir(), &to.join("keys"))?
        + copy_files(&app.cfg.data_dir.join("rsa"), &to.join("rsa"))?;
    for k in server["keys"].as_array().into_iter().flatten() {
        let name = k["name"].as_str().unwrap_or_default();
        if !to.join("keys").join(format!("{name}.asc")).is_file() {
            rep.warnings.push(format!(
                "key {name} has no secret key file: it is not in the dump"
            ));
        }
    }
    log(&format!("server rows written, {keys} key file(s) copied"));
    if opt.downloads {
        let mut l = Lines::create(to.join("downloads.jsonl"))?;
        each(
            &c,
            "SELECT repo, day, name, version, n FROM downloads ORDER BY repo, day, name, version",
            [],
            &mut |m| l.push(&m),
        )?;
        let n = l.finish()?;
        log(&format!("{n} download count(s) written"));
    }
    if opt.audit {
        let mut l = Lines::create(to.join("audit.jsonl"))?;
        each(
            &c,
            "SELECT id, time, actor, action, kind, target, repo, detail,
                    CASE WHEN hash IS NOT NULL THEN lower(hex(hash)) END AS hash, addr
             FROM audit ORDER BY id",
            [],
            &mut |m| l.push(&m),
        )?;
        let n = l.finish()?;
        log(&format!("{n} audit record(s) written"));
    }

    // Storages, then the repositories.
    let storages = rows(&c, "SELECT name, path FROM storages ORDER BY name")?;
    write_json(&to.join("storages.json"), &storages)?;
    let paths: HashMap<String, PathBuf> = storages
        .iter()
        .filter_map(|s| Some((s["name"].as_str()?.into(), s["path"].as_str()?.into())))
        .collect();
    let repos: Vec<Repo> = {
        let mut st = c.prepare(
            "SELECT id, name, format, kind, storage, settings, current, created, upstream_gen,
                    synced
             FROM repos ORDER BY name",
        )?;
        st.query_map([], |r| {
            Ok(Repo {
                id: r.get(0)?,
                name: r.get(1)?,
                format: r.get(2)?,
                kind: r.get(3)?,
                storage: r.get(4)?,
                settings: r.get(5)?,
                current: r.get(6)?,
                created: r.get(7)?,
                upstream_gen: r.get(8)?,
                synced: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let mut named: HashMap<(String, Digest), Named> = HashMap::new();
    for r in &repos {
        let dir = to.join("repos").join(&r.name);
        mkdir(&dir)?;
        let store = paths
            .get(&r.storage)
            .map(|p| p.join("store"))
            .ok_or_else(|| Error::Invalid(format!("{}: no storage {}", r.name, r.storage)))?;
        let settings: Value = serde_json::from_str(&r.settings)
            .map_err(|e| Error::Invalid(format!("{}: its settings are not JSON: {e}", r.name)))?;
        let versions: i64 = c.query_row(
            "SELECT count(*) FROM versions WHERE repo = ?1",
            [r.id],
            |x| x.get(0),
        )?;
        // A mirror's versions are not in a dump: its received tree is
        // served again where it is, and its next sync makes the first
        // version after an import.
        let mirror = r.kind == "mirror";
        let current = match r.current {
            None => None,
            Some(_) if mirror => None,
            Some(id) => c
                .query_row(
                    "SELECT v.seq, v.root, v.created, v.actor, v.summary, v.origin, k.body
                     FROM versions v LEFT JOIN checks k ON k.id = v.checks WHERE v.id = ?1",
                    [id],
                    |x| {
                        let json = |s: Option<String>| {
                            s.and_then(|s| serde_json::from_str::<Value>(&s).ok())
                        };
                        Ok((
                            x.get::<_, i64>(0)?,
                            x.get::<_, Digest>(1)?,
                            x.get::<_, i64>(2)?,
                            x.get::<_, String>(3)?,
                            x.get::<_, String>(4)?,
                            json(x.get(5)?).unwrap_or(Value::Null),
                            json(x.get(6)?).unwrap_or(Value::Null),
                        ))
                    },
                )
                .optional()?,
        };
        let mut labels = Vec::new();
        {
            let mut st = c.prepare(
                "SELECT l.name, l.note, l.created, l.actor, v.seq, l.version IS ?2, l.protected,
                        l.kind
                 FROM labels l JOIN versions v ON v.id = l.version
                 WHERE l.repo = ?1 ORDER BY l.name",
            )?;
            let mut q = st.query(rusqlite::params![r.id, r.current])?;
            while let Some(x) = q.next()? {
                let (name, seq): (String, i64) = (x.get(0)?, x.get(4)?);
                if mirror {
                    rep.warnings.push(format!(
                        "{}: label {name} is on version {seq} of a mirror, whose versions are \
                         not in a dump",
                        r.name
                    ));
                } else if x.get::<_, bool>(5)? {
                    labels.push(json!({
                        "name": name,
                        "note": x.get::<_, String>(1)?,
                        "created": x.get::<_, i64>(2)?,
                        "actor": x.get::<_, String>(3)?,
                        "protected": x.get::<_, bool>(6)?,
                        "kind": x.get::<_, String>(7)?,
                    }));
                } else {
                    let protected = if x.get::<_, bool>(6)? {
                        "protected "
                    } else {
                        ""
                    };
                    rep.warnings.push(format!(
                        "{}: {protected}label {name} is on version {seq}, not the current one: \
                         it is not in the dump",
                        r.name
                    ));
                }
            }
        }
        // The highest number given at each path whose newest file
        // version was deleted, which is not given again (a path may
        // have no version left).
        let mut history_seq = Vec::new();
        each(
            &c,
            "SELECT path, seq FROM file_history_seq WHERE repo = ?1 ORDER BY path",
            [r.id],
            &mut |m| {
                history_seq.push(Value::Object(m));
                Ok(())
            },
        )?;
        // Its upstream secrets: which there were, so that the import
        // says to set them again; their values (unsealed) only when
        // asked.
        let mut secrets = Vec::new();
        {
            let mut st = c.prepare(
                "SELECT origin, kind, secret FROM upstream_secrets WHERE repo = ?1
                 ORDER BY origin",
            )?;
            let mut q = st.query([r.id])?;
            while let Some(x) = q.next()? {
                let (origin, kind): (String, String) = (x.get(0)?, x.get(1)?);
                let mut v = json!({"origin": origin, "kind": kind});
                if opt.secrets {
                    let sealed: Vec<u8> = x.get(2)?;
                    let k = pkgpod_engine::secrets::SecretKind::parse(&kind)?;
                    let plain = app
                        .open_upstream_secret(r.id, &origin, k, &sealed)
                        .map_err(|e| {
                            Error::Invalid(format!("{}: upstream secret for {origin}: {e}", r.name))
                        })?;
                    v["secret"] = pkgpod_base::digest::hex(&plain).into();
                }
                secrets.push(v);
            }
        }
        let cur = current
            .as_ref()
            .map(|(seq, root, created, actor, summary, origin, checks)| {
                json!({
                    "seq": seq,
                    "root": root,
                    "created": created,
                    "actor": actor,
                    "summary": summary,
                    "origin": origin,
                    "checks": checks,
                })
            });
        write_json(
            &dir.join("repo.json"),
            &json!({
                "name": r.name,
                "format": r.format,
                "kind": r.kind,
                "storage": r.storage,
                "settings": settings,
                "created": r.created,
                "upstream_gen": r.upstream_gen,
                "synced": r
                    .synced
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok()),
                "upstream_secrets": secrets,
                "versions": versions,
                "current": cur,
                "labels": labels,
                "history_seq": history_seq,
            }),
        )?;
        let mut need = |d: Digest, size: Option<u64>, path: &str| {
            named
                .entry((r.storage.clone(), d))
                .or_insert_with(|| Named {
                    store: store.clone(),
                    size,
                    repo: r.name.clone(),
                    path: path.into(),
                });
        };
        if let Some((_, root, ..)) = &current {
            let mut added = HashMap::new();
            each(
                &c,
                "SELECT path, added FROM catalog WHERE repo = ?1",
                [r.id],
                &mut |m| {
                    if let (Some(Value::String(p)), Some(a)) = (m.get("path"), m.get("added")) {
                        added.insert(p.clone(), a.as_i64().unwrap_or(0));
                    }
                    Ok(())
                },
            )?;
            let f = app.engine.format(&r.format)?.clone();
            let st = Store::new(&store);
            let mut l = Lines::create(dir.join("tree.jsonl"))?;
            walk(&objs, root, "", &mut |p, e| {
                if let Entry::Blob { sha256, size, .. } = e {
                    need(*sha256, Some(*size), p);
                    for d in f.references(e, &st) {
                        need(d, None, p);
                    }
                }
                l.push(&tree_line(p, e, added.get(p).copied())?)
            })?;
            rep.entries += l.finish()?;
        }
        if r.kind == "proxy" {
            let mut l = Lines::create(dir.join("cache.jsonl"))?;
            each(
                &c,
                "SELECT path, kind, sha256, size, content_type, etag, last_modified, fetched,
                        used, pinned, name, version, seq, gen
                 FROM cache WHERE repo = ?1 ORDER BY path",
                [r.id],
                &mut |m| {
                    if let Some(d) = m
                        .get("sha256")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<Digest>().ok())
                    {
                        need(d, None, m["path"].as_str().unwrap_or_default());
                    }
                    l.push(&m)
                },
            )?;
            rep.cache_rows += l.finish()?;
        }
        // The names it has held (a hosted repository's, and those a
        // group kept of members that left it), which keep a group's
        // proxies from them: written when it holds any.
        rep.names += lines_of(
            &c,
            "SELECT name, first, origin, via FROM names WHERE repo = ?1 ORDER BY name",
            r.id,
            &dir.join("names.jsonl"),
            &mut |_| Ok(()),
        )?;
        // The versions of its files it keeps, whose blobs no version of
        // it may name: written when it keeps any.
        let mut l: Option<Lines> = None;
        each(
            &c,
            "SELECT path, seq, sha256, size, added, name, meta FROM file_history
             WHERE repo = ?1 ORDER BY path, seq",
            [r.id],
            &mut |mut m| {
                let path = m["path"].as_str().unwrap_or_default().to_string();
                if let Some(d) = m
                    .get("sha256")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<Digest>().ok())
                {
                    need(d, m.get("size").and_then(Value::as_u64), &path);
                }
                // Its metadata as JSON, not as the text it is kept in.
                if let Some(Value::String(t)) = m.get("meta") {
                    let v = serde_json::from_str(t).unwrap_or(Value::Null);
                    m.insert("meta".into(), v);
                }
                let l = match &mut l {
                    Some(l) => l,
                    None => l.insert(Lines::create(dir.join("history.jsonl"))?),
                };
                l.push(&m)
            },
        )?;
        if let Some(l) = l {
            rep.history += l.finish()?;
        }
        // When it first saw each package version, which a cooldown
        // counts from (a proxy's, whose cache may be emptied, too), the
        // states of its package versions and its redacted blobs: each
        // written when it has any.
        rep.first_seen += lines_of(
            &c,
            "SELECT name, version, at, since FROM first_seen WHERE repo = ?1
             ORDER BY name, version",
            r.id,
            &dir.join("first_seen.jsonl"),
            &mut |_| Ok(()),
        )?;
        rep.states += lines_of(
            &c,
            "SELECT name, version, state, reason, actor, at FROM pkg_state WHERE repo = ?1
             ORDER BY name, version",
            r.id,
            &dir.join("states.jsonl"),
            &mut |_| Ok(()),
        )?;
        rep.redactions += lines_of(
            &c,
            "SELECT sha256, reason, actor, at, beside FROM redactions WHERE repo = ?1
             ORDER BY sha256",
            r.id,
            &dir.join("redactions.jsonl"),
            &mut |_| Ok(()),
        )?;
        // What an OCI registry refuses by its digest, as a held change
        // that ended unreleased brought it alone: its tree may name it
        // still (an index's child pushed by its digest).
        rep.rejected += lines_of(
            &c,
            "SELECT key, created AS at FROM format_state
             WHERE repo = ?1 AND format = 'oci' AND key LIKE 'rejected/%' ORDER BY key",
            r.id,
            &dir.join("rejected.jsonl"),
            &mut |m| {
                let key = m.remove("key").unwrap_or_default();
                let d = key
                    .as_str()
                    .and_then(pkgpod_oci::protocol::rejected_of)
                    .ok_or_else(|| Error::Invalid(format!("{}: state {key}", r.name)))?;
                m.insert("sha256".into(), Value::String(d.hex()));
                Ok(())
            },
        )?;
        // Its held changes, and the blobs they put (with what those
        // reference), which no version may name; with what its format
        // keeps of each (galaxy: the task of its import), at its key
        // (pkgpod_proto::host::held_key).
        let f = app.engine.format(&r.format)?.clone();
        let st = Store::new(&store);
        rep.held += lines_of(
            &c,
            "SELECT id, base, changes, items, actor, origin, provenance, admin, verdicts,
                    summary, created, expires,
                    (SELECT hex(s.value) FROM format_state s
                     WHERE s.repo = held.repo AND s.key = 'held/' || held.id) AS format_state
             FROM held WHERE repo = ?1 ORDER BY id",
            r.id,
            &dir.join("held.jsonl"),
            &mut |m| {
                let id = m["id"].as_i64().unwrap_or_default();
                if m.get("format_state").is_some_and(Value::is_null) {
                    m.remove("format_state");
                }
                // Its JSON columns as JSON, not as the text they are
                // kept in.
                for k in ["changes", "items", "origin", "provenance", "verdicts"] {
                    if let Some(Value::String(t)) = m.get(k) {
                        let v = serde_json::from_str(t).map_err(|e| {
                            Error::Invalid(format!("{}: held change {id}: its {k}: {e}", r.name))
                        })?;
                        m.insert(k.into(), v);
                    }
                }
                for (p, e) in held_puts(&m["changes"])
                    .map_err(|e| Error::Invalid(format!("{}: held change {id}: {e}", r.name)))?
                {
                    if let Entry::Blob { sha256, size, .. } = &e {
                        let at = format!("held change {id}: {p}");
                        need(*sha256, Some(*size), &at);
                        for d in f.references(&e, &st) {
                            need(d, None, &at);
                        }
                    }
                }
                Ok(())
            },
        )?;
        rep.repos += 1;
    }
    log(&format!(
        "{} repositories written ({} tree entries, {} cache rows, {} names held, {} file versions)",
        rep.repos, rep.entries, rep.cache_rows, rep.names, rep.history
    ));
    if rep.first_seen + rep.states + rep.redactions + rep.held + rep.rejected > 0 {
        log(&format!(
            "{} versions first seen, {} states, {} redactions, {} held changes, {} rejected digests written",
            rep.first_seen, rep.states, rep.redactions, rep.held, rep.rejected
        ));
    }
    drop(c);
    drop(objs);
    drop(db);
    snap_dir.close().map_err(|e| io(to, e))?;

    // The blobs named: each in its storage, whole; with link or copy,
    // once into the dump.
    let mut order: Vec<(&(String, Digest), &Named)> = named.iter().collect();
    order.sort_by(|a, b| (&a.1.repo, &a.1.path, a.0).cmp(&(&b.1.repo, &b.1.path, b.0)));
    let mut put: HashSet<Digest> = HashSet::new();
    for ((_, d), n) in order {
        let store = Store::new(&n.store);
        let src = store.path(d);
        let problem = match std::fs::metadata(&src) {
            Ok(m) if !m.is_file() => Some("not a file".to_string()),
            Ok(m) if n.size.is_some_and(|s| s != m.len()) => Some(format!(
                "{} bytes, not {}",
                m.len(),
                n.size.unwrap_or_default()
            )),
            // Its bytes not its sha256's, as a check found: none to
            // carry, nor to link into the dump as good.
            Ok(_) if store.damaged(d) => Some(format!(
                "marked damaged by a check ({}.damaged beside it): upload it again, or copy it back from a backup and run pkgpod admin check --deep",
                d.hex()
            )),
            Ok(m) => {
                rep.blobs += 1;
                rep.bytes += m.len();
                None
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Some(format!("not in {}", n.store.display()))
            }
            Err(e) => Some(e.to_string()),
        };
        if let Some(problem) = problem {
            rep.missing.push(Missing {
                repo: n.repo.clone(),
                path: n.path.clone(),
                sha256: d.hex(),
                problem,
            });
            continue;
        }
        if opt.blobs == Blobs::None || !put.insert(*d) {
            continue;
        }
        let dst = Store::new(to.join("blobs")).path(d);
        mkdir(dst.parent().expect("blob path has a parent"))?;
        if opt.blobs == Blobs::Link {
            // Never a silent copy: on another filesystem that could be
            // far more bytes than meant.
            std::fs::hard_link(&src, &dst).map_err(|e| {
                Error::Invalid(format!(
                    "linking {} into the dump: {e} (put the dump on the storage's filesystem, or use --blobs copy)",
                    src.display()
                ))
            })?;
            rep.linked += 1;
        } else {
            let mut r = std::fs::File::open(&src).map_err(|e| io(&src, e))?;
            let mut w = create(&dst)?;
            std::io::copy(&mut r, &mut w).map_err(|e| io(&dst, e))?;
            w.sync_all().map_err(|e| io(&dst, e))?;
            rep.copied += 1;
        }
    }
    if opt.blobs != Blobs::None {
        log(&format!(
            "{} blob(s) linked, {} copied",
            rep.linked, rep.copied
        ));
    }

    write_json(
        &to.join("DUMP.json"),
        &json!({
            "format": FORMAT,
            "made_by": pkgpod_base::version(),
            "made": pkgpod_base::now(),
            "data_dir": app.cfg.data_dir,
            "source_schema": schema,
            "options": {
                "blobs": opt.blobs.as_str(),
                "tokens": opt.tokens,
                "secrets": opt.secrets,
                "downloads": opt.downloads,
                "audit": opt.audit,
            },
            "repos": repos.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            "counts": {
                "tokens": tokens,
                "entries": rep.entries,
                "cache_rows": rep.cache_rows,
                "names": rep.names,
                "history": rep.history,
                "first_seen": rep.first_seen,
                "states": rep.states,
                "redactions": rep.redactions,
                "held": rep.held,
                "rejected": rep.rejected,
                "blobs": rep.blobs,
                "bytes": rep.bytes,
            },
            "missing": rep.missing,
        }),
    )?;
    std::fs::File::open(to)
        .and_then(|d| d.sync_all())
        .map_err(|e| io(to, e))?;
    Ok(rep)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(super) fn app(d: &Path) -> Arc<App> {
        App::open(crate::config::Config {
            data_dir: d.join("data"),
            ..Default::default()
        })
        .unwrap()
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    pub(super) fn json_file(p: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    pub(super) fn lines(p: &Path) -> Vec<Map<String, Value>> {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Every table is carried or left out on purpose: a new table must
    /// be put in one list (and the dump taught to carry it).
    #[test]
    fn every_table_is_carried_or_left_out() {
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        let tables: Vec<String> = app
            .db
            .read(|c| {
                let mut st =
                    c.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?;
                st.query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()
            })
            .unwrap();
        for t in &tables {
            assert!(
                CARRIED.contains(&t.as_str()) != LEFT_OUT.contains(&t.as_str()),
                "table {t}: in neither list of the dump, or in both"
            );
        }
        for t in CARRIED.iter().chain(LEFT_OUT) {
            assert!(tables.iter().any(|x| x == t), "no table {t} any more");
        }
    }

    /// What [`seed`] made that tests look for.
    pub(super) struct Seeded {
        pub slow: PathBuf,
        pub cached: Digest,
    }

    /// Data of every kind a dump carries: a second storage (`slow`), a
    /// user in a team with grants, a token, a trust rule without a user,
    /// a webhook, a page, a key, download counts; a hosted files tree
    /// `tree` on `slow` in three versions with labels; a proxy `prox`
    /// with a pinned file and a miss.
    pub(super) fn seed(app: &App, d: &Path) -> Seeded {
        // A second storage, a user in a team with grants, a token, a
        // trust rule without a user, a webhook, a page, what fetches may
        // reach, a key.
        let slow = d.join("slow");
        std::fs::create_dir_all(&slow).unwrap();
        app.engine.set_storage("slow", &slow, false).unwrap();
        app.auth
            .create_user("alice", "a long password", false)
            .unwrap();
        app.auth.create_team("dev", None).unwrap();
        app.auth
            .change_member(
                "dev",
                "alice",
                crate::auth::MemberChange::Join,
                crate::auth::ChangedBy::ServerAdmin,
            )
            .unwrap();
        app.auth
            .grant("*", "user:alice", crate::auth::Role::Read)
            .unwrap();
        app.auth
            .create_token(
                "alice",
                "laptop",
                &["tree".into()],
                crate::auth::Role::Read,
                None,
                crate::auth::TokenKind::User,
            )
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute_batch(
                    "INSERT INTO trust_rules (name, issuer, audience, claims, user, repos, write, minutes, created)
                       VALUES ('ci', 'https://issuer.example.invalid', 'aud', '{\"ref\":\"main\"}', NULL, '[\"tree\"]', 1, 15, 1);
                     INSERT INTO webhooks (name, url, kind, secret, events, repos, active, created)
                       VALUES ('hook', 'https://hooks.example.invalid/x', 'json', 's3cret', '*', '*', 1, 2);
                     INSERT INTO host_pages (host, title, header, footer, updated, actor)
                       VALUES ('pkgs.example.invalid', 'Packages', '# Hello', '', 3, 'admin');
                     INSERT INTO downloads (repo, day, name, version, n) VALUES ('tree', 20000, 'c.txt', '', 4);
                     INSERT INTO settings (name, value) VALUES
                       ('upstream_allow', '*.corp.example.invalid, 10.20.0.0/16'),
                       ('egress_proxy', 'http://proxy.example.invalid:3128/');",
                )
            })
            .unwrap();
        app.auth.audit("admin", "test", "x", "");
        app.keys
            .generate("main", "Test <test@example.invalid>", false)
            .unwrap();
        app.keys.url_secret().unwrap();

        // A hosted tree in three versions: nested files, a link, a value;
        // a label on an older version and one on the current.
        let n = pkgpod_engine::NewRepo {
            name: "tree".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: Some("slow".into()),
            settings: json!({"visibility": "public"}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.auth
            .grant("tree", "team:dev", crate::auth::Role::Write)
            .unwrap();
        let put = |path: &'static str, body: &'static [u8]| {
            app.engine
                .change(&r, "test", |cx, e| {
                    let (sha, size) = cx.store.put_bytes(body)?;
                    e.put(
                        path,
                        Entry::blob(sha, size, json!({"mtime": 1_700_000_000})),
                    )?;
                    if path == "a/b/c.txt" {
                        e.put(
                            "a/latest",
                            Entry::Ref {
                                target: "a/b/c.txt".into(),
                            },
                        )?;
                        e.put(
                            "a/note",
                            Entry::Value {
                                value: json!({"k": [1, "two"]}),
                            },
                        )?;
                    }
                    Ok(format!("put {path}"))
                })
                .unwrap()
        };
        put("a/b/c.txt", b"hello");
        app.engine
            .label("tree", "old", None, "", false, "test")
            .unwrap();
        put("d.txt", b"world");
        put("gone.txt", b"lost");
        app.engine
            .label("tree", "now", None, "the newest", false, "test")
            .unwrap();
        // A rolling label, and what the checks of the current version
        // found.
        let rolling = pkgpod_engine::LabelSet {
            kind: pkgpod_engine::LabelKind::Rolling,
            ..Default::default()
        };
        app.engine
            .set_label("tree", "edge", &rolling, "test")
            .unwrap();
        app.engine
            .set_checks("tree", 4, &json!({"deps": "ok"}))
            .unwrap();

        // A proxy's cache: a file and a miss.
        let n = pkgpod_engine::NewRepo {
            name: "prox".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: json!({"upstream": "http://127.0.0.1:9/", "visibility": "internal"}),
        };
        let prox = app.engine.create_repo(n, "test").unwrap();
        // Its address changed once (the rows are the second upstream's),
        // by a server admin.
        app.engine
            .update_settings_as(
                "prox",
                &json!({"upstream": "http://127.0.0.1:10/"}),
                pkgpod_engine::Trust::Admin,
            )
            .unwrap();
        let (sha, size) = prox.store().put_bytes(b"cached").unwrap();
        let row = |path: &str, sha256: Option<Digest>, kind| pkgpod_engine::cache::CacheRow {
            path: path.into(),
            kind,
            sha256,
            size: if sha256.is_some() { size } else { 0 },
            content_type: "application/octet-stream".into(),
            etag: "\"e\"".into(),
            last_modified: String::new(),
            fetched: 10,
            used: 11,
            pinned: false,
            name: String::new(),
            version: String::new(),
        };
        app.engine
            .cache_put(
                "prox",
                &row("x.img", Some(sha), pkgpod_engine::cache::CacheKind::File),
            )
            .unwrap();
        app.engine
            .cache_put(
                "prox",
                &row("nope.img", None, pkgpod_engine::cache::CacheKind::Miss),
            )
            .unwrap();

        app.engine
            .cache_pin("prox", &["x.img".into()], true)
            .unwrap();
        // What it logs in to its upstream with.
        let up = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:10/",
            pkgpod_base::addr::Use::ProxyUpstream { format: "files" },
        )
        .unwrap()
        .origin()
        .unwrap();
        let secret = crate::auth::seal::Secret::new(
            pkgpod_engine::secrets::SecretKind::Basic,
            Some("acme"),
            "hello-pass",
        )
        .unwrap();
        app.set_upstream_secret(prox.id, &up, &secret, "admin")
            .unwrap();
        Seeded { slow, cached: sha }
    }

    #[test]
    fn a_dump_carries_the_data_by_name() {
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        let Seeded { slow, cached: sha } = seed(&app, d.path());
        // A blob lost from the store.
        let lost = Digest::of(b"lost");
        std::fs::remove_file(Store::new(slow.join("store")).path(&lost)).unwrap();

        // A token the trust rule gave: not in the dump, nor counted.
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO tokens (user, name, hash, kind, rule, repos, role, expires,
                       created, claims)
                     SELECT u.id, 'ci', zeroblob(32), 'trust', r.id, '[\"tree\"]', 'write',
                       4000000000, 5, '{}'
                     FROM users u, trust_rules r WHERE u.name = 'alice' AND r.name = 'ci'",
                    [],
                )
            })
            .unwrap();

        let to = d.path().join("dump");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            tokens: true,
            secrets: false,
            downloads: true,
            audit: true,
            drop_protected_labels: false,
        };
        let rep = export(&app, &to, opt, &mut |_| {}).unwrap();

        // Whole, private, and no copy of the database left in it.
        let top: Vec<String> = std::fs::read_dir(&to)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!top.iter().any(|n| n.starts_with(".snapshot")), "{top:?}");
        assert_eq!(mode(&to), 0o700);
        for f in [
            "DUMP.json",
            "server.json",
            "keys/main.asc",
            "repos/tree/tree.jsonl",
        ] {
            assert_eq!(mode(&to.join(f)), 0o600, "{f}");
        }
        let dump = json_file(&to.join("DUMP.json"));
        assert_eq!(dump["format"], 1);
        let (engine, server): (i64, i64) = app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT applied FROM schema WHERE component = 'engine'),
                            (SELECT applied FROM schema WHERE component = 'server')",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(
            dump["source_schema"],
            json!({"engine": engine, "server": server})
        );
        assert_eq!(dump["repos"], json!(["prox", "tree"]));

        // The server's rows, by name.
        let s = json_file(&to.join("server.json"));
        let alice = s["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == "alice")
            .unwrap();
        assert!(alice["password"].as_str().unwrap().starts_with("$argon2"));
        assert_eq!(
            s["team_members"],
            json!([{"team": "dev", "user": "alice", "role": "member", "source": null}])
        );
        let grants = s["grants"].as_array().unwrap();
        assert!(grants.contains(
            &json!({"repo": "tree", "user": null, "team": "dev", "role": "write", "destroy": 1})
        ));
        assert!(grants.contains(
            &json!({"repo": "*", "user": "alice", "team": null, "role": "read", "destroy": 1})
        ));
        assert_eq!(s["trust_rules"][0]["user"], Value::Null);
        assert_eq!(s["trust_rules"][0]["claims"], "{\"ref\":\"main\"}");
        assert_eq!(s["webhooks"][0]["secret"], "s3cret");
        assert_eq!(s["host_pages"][0]["header"], "# Hello");
        assert_eq!(s["tokens"][0]["user"], "alice");
        assert_eq!(s["tokens"][0]["hash"].as_str().unwrap().len(), 64);
        let kinds: Vec<&Value> = s["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| &t["kind"])
            .collect();
        assert_eq!(kinds, [&json!("user")], "{}", s["tokens"]);
        assert_eq!(dump["counts"]["tokens"], 1, "{}", dump["counts"]);
        assert_eq!(s["keys"][0]["name"], "main");
        assert!(
            s["listeners"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["name"] == "default")
        );
        assert_eq!(lines(&to.join("downloads.jsonl")).len(), 1);
        let audit = lines(&to.join("audit.jsonl"));
        assert!(!audit.is_empty());
        for k in ["id", "kind", "repo", "hash", "addr"] {
            assert!(audit.iter().all(|l| l.contains_key(k)), "{k}: {audit:?}");
        }
        let chained = |l: &Map<String, Value>| l["hash"].as_str().is_some_and(|h| h.len() == 64);
        assert!(audit.iter().any(chained), "{audit:?}");
        let storages = json_file(&to.join("storages.json"));
        assert!(
            storages
                .as_array()
                .unwrap()
                .contains(&json!({"name": "slow", "path": slow.to_string_lossy()}))
        );

        // The hosted tree: the current version, its label only; the
        // lines make the same tree again.
        let r = json_file(&to.join("repos/tree/repo.json"));
        assert_eq!(r["storage"], "slow");
        assert_eq!(r["settings"]["visibility"], "public");
        // The empty first version, then the three puts.
        assert_eq!(r["versions"], 4);
        assert_eq!(r["current"]["seq"], 4);
        assert_eq!(r["current"]["summary"], "put gone.txt");
        assert_eq!(r["current"]["origin"], json!({"kind": "change"}));
        assert_eq!(r["current"]["checks"], json!({"deps": "ok"}));
        assert_eq!(
            r["labels"],
            json!([
                {"name": "edge", "note": "", "created": r["labels"][0]["created"], "actor": "test", "protected": false, "kind": "rolling"},
                {"name": "now", "note": "the newest", "created": r["labels"][1]["created"], "actor": "test", "protected": false, "kind": "pinned"},
            ])
        );
        assert!(
            rep.warnings.iter().any(|w| w.contains("label old")),
            "{:?}",
            rep.warnings
        );
        let tree = lines(&to.join("repos/tree/tree.jsonl"));
        let paths: Vec<&str> = tree.iter().map(|l| l["p"].as_str().unwrap()).collect();
        assert_eq!(
            paths,
            ["a/b/c.txt", "a/latest", "a/note", "d.txt", "gone.txt"]
        );
        assert_eq!(tree[1]["t"], "ref");
        assert_eq!(tree[2]["value"], json!({"k": [1, "two"]}));
        assert_eq!(tree[0]["meta"]["mtime"], 1_700_000_000);
        // Each file came in with its own version, not all at once.
        assert!(tree[0]["added"].as_i64().unwrap() > 0);
        assert!(tree[1].get("added").is_none());
        let db2 = Arc::new(Db::open(&d.path().join("again.db")).unwrap());
        pkgpod_engine::schema::migrate(&db2).unwrap();
        let objs = Objects::new(db2);
        let mut e = pkgpod_engine::Edit::new(&objs, pkgpod_engine::tree::empty());
        for mut l in tree.clone() {
            let p = l.remove("p").unwrap();
            l.remove("added");
            let entry: Entry = serde_json::from_value(Value::Object(l)).unwrap();
            e.put(p.as_str().unwrap(), entry).unwrap();
        }
        assert_eq!(json!(e.finish().unwrap()), r["current"]["root"]);

        // The proxy: its rows, a miss with no blob. Not whether its
        // address is trusted (a server admin set it here): every address
        // an import takes in is, as a server admin's, who imports it.
        let p = json_file(&to.join("repos/prox/repo.json"));
        for r in [&r, &p] {
            assert!(r.get("addr_trusted").is_none(), "{r}");
        }
        assert_eq!(p["upstream_gen"], 1);
        assert_eq!(r["upstream_gen"], 0);
        // Which upstream secrets it had, not what they are: no file of
        // the dump holds one, nor its key.
        assert_eq!(
            p["upstream_secrets"],
            json!([{"origin": "http://127.0.0.1:10", "kind": "basic"}])
        );
        assert_eq!(r["upstream_secrets"], json!([]));
        assert!(!to.join(crate::auth::seal::KEY_FILE).exists());
        let mut files = vec![to.clone()];
        while let Some(f) = files.pop() {
            if f.is_dir() {
                files.extend(std::fs::read_dir(&f).unwrap().map(|e| e.unwrap().path()));
            } else {
                let b = std::fs::read(&f).unwrap();
                let has = b.windows(10).any(|w| w == b"hello-pass");
                assert!(!has, "{} holds the secret", f.display());
            }
        }
        let cache = lines(&to.join("repos/prox/cache.jsonl"));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache[0]["path"], "nope.img");
        assert_eq!(cache[0]["sha256"], Value::Null);
        assert_eq!(cache[1]["sha256"], sha.hex());
        // With the fetch each came from: the miss was kept last.
        assert_eq!((&cache[0]["gen"], &cache[1]["gen"]), (&json!(1), &json!(1)));
        assert!(cache[0]["seq"].as_i64() > cache[1]["seq"].as_i64());
        assert!(!to.join("repos/prox/tree.jsonl").exists());

        // Blobs: the lost one reported, the others copied.
        assert_eq!(rep.missing.len(), 1, "{:?}", rep.missing);
        assert_eq!(rep.missing[0].repo, "tree");
        assert_eq!(rep.missing[0].path, "gone.txt");
        assert_eq!(dump["missing"][0]["sha256"], lost.hex());
        let blobs = Store::new(to.join("blobs"));
        for b in [&b"hello"[..], b"world", b"cached"] {
            assert!(blobs.has(&Digest::of(b)));
        }
        assert!(!blobs.has(&lost));
        assert_eq!(rep.copied, 3);
    }

    /// A protected label on a version before the current one, which a
    /// dump does not hold, stops the export before anything is written,
    /// named; asked to leave it out, the export warns of it as protected.
    #[test]
    fn a_protected_label_a_dump_cannot_hold_refuses_the_export() {
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        seed(&app, d.path());
        app.engine.set_label_protected("tree", "old", true).unwrap();
        let mut opt = ExportOptions {
            blobs: Blobs::None,
            tokens: false,
            secrets: false,
            downloads: false,
            audit: false,
            drop_protected_labels: false,
        };
        let to = d.path().join("dump");
        let e = export(&app, &to, opt, &mut |_| {}).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        let e = e.to_string();
        assert!(e.contains("tree: label old on version 2"), "{e}");
        assert!(e.contains("--drop-protected-labels"), "{e}");
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 0, "written");
        opt.drop_protected_labels = true;
        let rep = export(&app, &to, opt, &mut |_| {}).unwrap();
        let said = "tree: protected label old is on version 2, not the current one";
        assert!(
            rep.warnings.iter().any(|w| w.starts_with(said)),
            "{:?}",
            rep.warnings
        );
        let r = json_file(&to.join("repos/tree/repo.json"));
        // Those on the current version: now, edge.
        assert_eq!(r["labels"].as_array().unwrap().len(), 2, "{r}");
    }

    /// A dump with links shares the store's files; it never falls back
    /// to copying.
    #[test]
    fn linked_blobs_are_the_stores_files() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        let n = pkgpod_engine::NewRepo {
            name: "tree".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.engine
            .change(&r, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"one")?;
                e.put("one", Entry::blob(sha, size, Value::Null))?;
                Ok("one".into())
            })
            .unwrap();
        let to = d.path().join("dump");
        let opt = ExportOptions {
            blobs: Blobs::Link,
            tokens: false,
            secrets: false,
            downloads: false,
            audit: false,
            drop_protected_labels: false,
        };
        let rep = export(&app, &to, opt, &mut |_| {}).unwrap();
        assert_eq!((rep.linked, rep.copied), (1, 0));
        let sha = Digest::of(b"one");
        let a = std::fs::metadata(r.store().path(&sha)).unwrap();
        let b = std::fs::metadata(Store::new(to.join("blobs")).path(&sha)).unwrap();
        assert_eq!(a.ino(), b.ino());
        let s = json_file(&to.join("server.json"));
        assert!(s.get("tokens").is_none());
        assert!(!to.join("downloads.jsonl").exists());
        // A second export into the same, now full, directory: refused.
        assert!(export(&app, &to, opt, &mut |_| {}).is_err());
    }

    /// A blob a check marked damaged is not carried as good: listed
    /// missing, with why, and neither linked nor copied into the dump.
    #[test]
    fn scrub_an_export_lists_a_blob_marked_damaged_as_missing() {
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        let n = pkgpod_engine::NewRepo {
            name: "tree".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.engine
            .change(&r, "test", |cx, e| {
                for body in ["hello 1.0.0", "acme 1.0.0"] {
                    let (sha, size) = cx.store.put_bytes(body.as_bytes())?;
                    e.put(body, Entry::blob(sha, size, Value::Null))?;
                }
                Ok("two".into())
            })
            .unwrap();
        let store = r.store();
        let sha = Digest::of(b"hello 1.0.0");
        std::fs::write(store.path(&sha), b"HELLO 1.0.0").unwrap();
        store.mark_damaged(&sha).unwrap();
        for (blobs, dir) in [(Blobs::Link, "link"), (Blobs::Copy, "copy")] {
            let to = d.path().join(dir);
            let opt = ExportOptions {
                blobs,
                tokens: false,
                secrets: false,
                downloads: false,
                audit: false,
                drop_protected_labels: false,
            };
            let rep = export(&app, &to, opt, &mut |_| {}).unwrap();
            assert_eq!((rep.blobs, rep.linked + rep.copied), (1, 1), "{dir}");
            assert_eq!(rep.missing.len(), 1, "{dir}: {:?}", rep.missing);
            let m = &rep.missing[0];
            assert_eq!(
                (m.path.as_str(), m.sha256.clone()),
                ("hello 1.0.0", sha.hex())
            );
            assert!(m.problem.starts_with("marked damaged by a check"), "{m:?}");
            let dumped = Store::new(to.join("blobs"));
            assert!(!dumped.has(&sha) && dumped.has(&Digest::of(b"acme 1.0.0")));
            let dump = json_file(&to.join("DUMP.json"));
            assert_eq!(dump["missing"][0]["sha256"], sha.hex());
        }
    }
}
