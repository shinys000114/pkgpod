// SPDX-License-Identifier: AGPL-3.0-only

//! Taking a dump in (`admin import`), into a new data directory, in the
//! order things depend on each other: storages, signing keys, the
//! server's rows (in one transaction, before any repository), then the
//! repositories, each whole or not at all, groups after their members,
//! then the grants on them (a repository's by its id here) and the API
//! tokens and share links of a dump made with `--tokens` (whose entries
//! name them).
//!
//! A repository holds again the names its tree has, as its commit of
//! the tree goes in, then those the dump says it held (`names.jsonl`,
//! none in a dump an older build made), each from when the old server
//! first held it and by the kind of commit it came in by there. So too
//! when it first saw each package version (the dump's times, not the
//! import's) and its held changes, under their ids, each with the blobs
//! its changes put (one whose blobs are nowhere is left out, said) and
//! what its format keeps of it (`format_state`, none in a dump an older
//! build made: a galaxy import's task then tells nothing of its end).
//! Its package versions' states and its redacted blobs (each whether
//! its blob is anywhere or not: one that comes back is not served) go
//! in before its tree, so the indexes its commit publishes leave out
//! what is not available, and no redacted file is served meanwhile.
//! Its tree's commit is an import's version, which names the version it
//! was and where that came from, and keeps what its checks found; it
//! holds the paths of its tree that held each blob, as of itself. Its labels come back on it as they were (pinned or rolling,
//! protected or not, when set and by whom), whatever the repository's
//! label settings ask of a label set by hand.
//!
//! The blobs a repository's tree names are put in its storage before
//! the tree: kept when the store has them whole (and not marked damaged
//! by a check), else taken from the dump's `blobs/` or the stores
//! given, hard-linked or else copied (and hashed on the way); one there
//! cut short or marked is written over with the copy. Trust rules (and
//! the tokens they gave) are not taken in: they are made again, and the
//! import says what to make. API tokens are taken in from a dump made
//! with `--tokens`, else made again too. The secrets a dump made with
//! `--secrets` holds unsealed (users' authenticator seeds, sign-in
//! integrations' secrets, proxies' upstream secrets) are sealed with
//! this server's key (made then), each bound to its row here; from
//! another dump, an authenticator app's enrolment is left out (its user
//! turns it on again: recovery codes and security keys come all the
//! same) and the other secrets are set again, each said, and counted.
//!
//! Every address the dump holds is read again first, as this pkgpod
//! reads addresses: one it refuses stops the import before anything is
//! written, naming each. The addresses taken in are a server admin's
//! (who imports): trusted, and the repositories whose address is on an
//! internal network are named. The storage `main`
//! stays in the new data directory; other storages keep the dump's
//! paths unless told otherwise, so a mirror's tree there is served as
//! it is. One taken over in place keeps the old server's mark (or none):
//! the import names it, and the server finds it offline until it is
//! adopted.

use std::collections::{HashMap, HashSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};

use pkgpod_base::Digest;
use pkgpod_base::addr::{Address, Use};
use pkgpod_base::store::Store;
use pkgpod_engine::cache::{CacheKind, CacheRow, Stamped};
use pkgpod_engine::{Entry, Kind, Label, LabelKind, NewRepo, Origin};
use pkgpod_net::Reach;
use rusqlite::{OptionalExtension, Transaction};
use serde::Serialize;
use serde_json::{Map, Value};

use super::{FORMAT, copy_files, io};
use crate::auth::seal::Bound;
use crate::{App, Error, Result};

#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Store directories (a storage's `store/`) to take blobs from that
    /// the dump does not hold.
    pub blobs_from: Vec<PathBuf>,
    /// Storages put somewhere else than the dump says.
    pub storages: Vec<(String, PathBuf)>,
    /// Keep the new data directory's listeners, not the dump's.
    pub keep_listeners: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct RepoReport {
    pub name: String,
    pub kind: String,
    pub entries: u64,
    /// Blobs its storage had already, hard-linked in, copied in.
    pub present: u64,
    pub linked: u64,
    pub copied: u64,
    pub cache_rows: u64,
    /// Cache rows left out: their blob was nowhere.
    pub cache_skipped: u64,
    /// Versions of its files taken in.
    pub history: u64,
    /// Package versions first seen, not available, blobs redacted and
    /// changes held, taken in.
    pub first_seen: u64,
    pub states: u64,
    pub redactions: u64,
    pub held: u64,
    /// An OCI registry's digests a rejected push brought alone.
    pub rejected: u64,
    /// Whether its tree is the one exported (the same root).
    pub same_root: Option<bool>,
}

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub repos: Vec<RepoReport>,
    /// Repositories not taken in, and why.
    pub failed: Vec<(String, String)>,
    /// What to make again by hand.
    pub remake: Vec<String>,
    /// Users, listeners and grants taken in.
    pub users: usize,
    pub listeners: usize,
    pub grants: usize,
    /// API tokens taken in (of a dump made with `--tokens`).
    pub tokens: usize,
    /// Share links taken in (of a dump made with `--tokens`).
    pub share_links: usize,
    /// Users' authenticator apps taken in, and those left out (a dump
    /// made without `--secrets` holds no seed).
    pub enrolments: usize,
    pub enrolments_left_out: usize,
    /// Sealed secrets (sign-in integrations', proxies' upstream ones)
    /// taken in, and those left out (to set again).
    pub secrets: usize,
    pub secrets_left_out: usize,
    /// Repositories taken in whose address (a mirror's source, a
    /// proxy's upstream) is, or resolves to, one on an internal network
    /// that `upstream_allow` does not list: `repo: setting address`.
    /// Fetched from as a server admin's address, which they all are.
    pub internal: Vec<String>,
    /// What the check after the import found.
    pub problems: Vec<String>,
    /// The storages the server will find offline as it starts: those
    /// taken over in place, whose directory holds files and not the new
    /// data's mark (the old server's, or none), used once adopted.
    pub offline: Vec<pkgpod_engine::check::Offline>,
    pub warnings: Vec<String>,
}

impl ImportReport {
    /// What was taken in, counted, as the import's audit row says it:
    /// the repositories (and those not taken in), their entries, blobs
    /// and proxies' cache rows, the server's users, listeners, grants,
    /// tokens and share links, the authenticator apps and sealed secrets
    /// (and those left out), and the problems and warnings it gave.
    pub fn counts(&self) -> String {
        let sum = |f: fn(&RepoReport) -> u64| self.repos.iter().map(f).sum::<u64>();
        format!(
            "{} repositories taken in, {} not; {} entries, blobs {} there, {} linked, {} copied; \
             {} cache rows ({} left out); {} users, {} listeners, {} grants, {} API tokens, \
             {} share links; {} authenticator apps ({} left out), {} secrets ({} left out); \
             {} problems, {} warnings",
            self.repos.len(),
            self.failed.len(),
            sum(|r| r.entries),
            sum(|r| r.present),
            sum(|r| r.linked),
            sum(|r| r.copied),
            sum(|r| r.cache_rows),
            sum(|r| r.cache_skipped),
            self.users,
            self.listeners,
            self.grants,
            self.tokens,
            self.share_links,
            self.enrolments,
            self.enrolments_left_out,
            self.secrets,
            self.secrets_left_out,
            self.problems.len(),
            self.warnings.len(),
        )
    }
}

fn bad(p: &Path, what: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("{}: {what}", p.display()))
}

fn read_json(p: &Path) -> Result<Value> {
    let b = std::fs::read(p).map_err(|e| io(p, e))?;
    serde_json::from_slice(&b).map_err(|e| bad(p, e))
}

/// The lines of a JSON-lines file; none if it is not there.
fn read_lines(p: &Path) -> Result<Vec<Map<String, Value>>> {
    let f = match std::fs::File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(p, e)),
    };
    let mut out = Vec::new();
    for (i, l) in std::io::BufReader::new(f).lines().enumerate() {
        let l = l.map_err(|e| io(p, e))?;
        if l.trim().is_empty() {
            continue;
        }
        match serde_json::from_str(&l) {
            Ok(Value::Object(m)) => out.push(m),
            Ok(_) => return Err(bad(p, format!("line {}: not an object", i + 1))),
            Err(e) => return Err(bad(p, format!("line {}: {e}", i + 1))),
        }
    }
    Ok(out)
}

fn rows<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid(format!("dump: {key} missing in {v}")))
}

fn sql(v: Option<&Value>) -> rusqlite::types::Value {
    use rusqlite::types::Value as V;
    match v {
        None | Some(Value::Null) => V::Null,
        Some(Value::Bool(b)) => V::Integer(*b as i64),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(V::Integer)
            .unwrap_or_else(|| V::Real(n.as_f64().unwrap_or_default())),
        Some(Value::String(s)) => V::Text(s.clone()),
        Some(v) => V::Text(v.to_string()),
    }
}

/// Inserts `row`'s `cols` into `table`.
fn insert(tx: &Transaction, table: &str, cols: &[&str], row: &Value) -> rusqlite::Result<usize> {
    let marks: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let q = format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        cols.join(", "),
        marks.join(", ")
    );
    let vals: Vec<rusqlite::types::Value> = cols.iter().map(|c| sql(row.get(*c))).collect();
    tx.execute(&q, rusqlite::params_from_iter(vals))
}

/// A word for a shell command line, quoted when it needs to be.
pub(crate) fn shell(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:=,@+-".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// The command that makes a trust rule of the dump again.
fn trust_command(r: &Value) -> Result<String> {
    let mut c = format!(
        "pkgpod trust create {} --issuer {} --audience {}",
        shell(text(r, "name")?),
        shell(text(r, "issuer")?),
        shell(text(r, "audience")?)
    );
    let claims: Map<String, Value> = serde_json::from_str(text(r, "claims")?)
        .map_err(|e| Error::Invalid(format!("trust rule claims: {e}")))?;
    for (k, v) in claims {
        let v = v.as_str().map_or_else(|| v.to_string(), str::to_string);
        c.push_str(&format!(" --claim {}", shell(&format!("{k}={v}"))));
    }
    if let Some(u) = r.get("user").and_then(Value::as_str) {
        c.push_str(&format!(" --user {}", shell(u)));
    }
    let repos: Vec<String> = serde_json::from_str(text(r, "repos")?)
        .map_err(|e| Error::Invalid(format!("trust rule repos: {e}")))?;
    c.push_str(&format!(" --repos {}", shell(&repos.join(","))));
    if r.get("write").and_then(Value::as_i64) == Some(0) {
        c.push_str(" --read-only");
    }
    if let Some(m) = r.get("minutes").and_then(Value::as_i64) {
        c.push_str(&format!(" --expires {m}m"));
    }
    Ok(c)
}

/// Takes the dump at `from` into `app`, whose data must be new: no
/// repositories, and no user but the first admin made with it.
pub fn import(
    app: &App,
    from: &Path,
    opt: &ImportOptions,
    log: &mut dyn FnMut(&str),
) -> Result<ImportReport> {
    let mut rep = ImportReport::default();
    let dump = read_json(&from.join("DUMP.json"))?;
    if dump.get("format").and_then(Value::as_i64) != Some(FORMAT) {
        return Err(Error::Invalid(format!(
            "{}: a dump of format {}, this pkgpod reads format {FORMAT}",
            from.display(),
            dump.get("format").unwrap_or(&Value::Null)
        )));
    }
    if !app.engine.repos()?.is_empty() || app.auth.users()?.len() > 1 {
        return Err(Error::Invalid(format!(
            "{}: has repositories or users already; an import goes into a new data directory",
            app.cfg.data_dir.display()
        )));
    }
    let made_by = text(&dump, "made_by")?.to_string();
    let server = read_json(&from.join("server.json"))?;
    let mut repos = Vec::new();
    for name in rows(&dump, "repos") {
        let name = name
            .as_str()
            .ok_or_else(|| Error::Invalid("dump: a repository's name is not text".into()))?;
        pkgpod_engine::check_name("repository", name)?;
        let r = read_json(&from.join("repos").join(name).join("repo.json"))?;
        repos.push((name.to_string(), r));
    }
    repos.sort_by_key(|(_, r)| r["kind"] == "group");
    // Before anything is written.
    let addrs = readdress(app, &server, &repos)?;

    // Storages: main is the new data directory's; the others where the
    // dump has them, unless they were inside the old data directory.
    let storages = read_json(&from.join("storages.json"))?;
    let storages = storages.as_array().map_or(&[][..], Vec::as_slice);
    let names: Vec<&str> = storages
        .iter()
        .filter_map(|s| s.get("name").and_then(Value::as_str))
        .collect();
    for (name, _) in &opt.storages {
        if name == "main" {
            return Err(Error::Invalid(
                "the storage main stays in the new data directory".into(),
            ));
        }
        if !names.contains(&name.as_str()) {
            return Err(Error::Invalid(format!("the dump has no storage {name}")));
        }
    }
    let old_dir = dump
        .get("data_dir")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    for s in storages {
        let name = text(s, "name")?;
        if name == "main" {
            continue;
        }
        let path = match opt.storages.iter().find(|(n, _)| n == name) {
            Some((_, p)) => p.clone(),
            None => {
                let p = PathBuf::from(text(s, "path")?);
                if old_dir.as_ref().is_some_and(|d| p.starts_with(d)) {
                    return Err(Error::Invalid(format!(
                        "storage {name} was in the old data directory ({}): say where it is now with --storage {name}=PATH",
                        p.display()
                    )));
                }
                p
            }
        };
        // A new storage of the new data: no repository holds it yet.
        app.engine.set_storage(name, &path, false)?;
    }
    log("storages set");

    // Keys, each loaded (with its passphrase) and its fingerprint the
    // dump's; the server's other keys before anything could make new
    // ones.
    for k in rows(&server, "keys") {
        let name = text(k, "name")?;
        let asc = from.join("keys").join(format!("{name}.asc"));
        if !asc.is_file() {
            rep.warnings.push(format!(
                "key {name} has no secret key file in the dump: it is not taken in"
            ));
            continue;
        }
        let data = std::fs::read(&asc).map_err(|e| io(&asc, e))?;
        let pass = std::fs::read_to_string(from.join("keys").join(format!("{name}.pass"))).ok();
        let got = app.keys.import(name, &data, pass.as_deref(), false)?;
        let want = text(k, "fingerprint")?;
        if got.fingerprint != want {
            return Err(Error::Invalid(format!(
                "key {name}: fingerprint {}, the dump says {want}",
                got.fingerprint
            )));
        }
    }
    copy_files(&from.join("rsa"), &app.cfg.data_dir.join("rsa"))?;
    log("keys taken in");

    // The server's rows, in one transaction.
    let users = rows(&server, "users");
    let named_admin = users.iter().any(|u| u["name"] == "admin");
    let any_admin = users.iter().any(|u| u["admin"].as_i64() == Some(1));
    let downloads = read_lines(&from.join("downloads.jsonl"))?;
    let mut unknown = Vec::new();
    let mut refused = Vec::new();
    let (mut enrolments, mut enrolments_left) = (0, Vec::new());
    let (mut secrets, mut secrets_left) = (0, Vec::new());
    app.db.write(|tx| {
        for u in users {
            tx.execute(
                "INSERT INTO users (name, password, admin, disabled, created)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(name) DO UPDATE SET password = excluded.password,
                   admin = excluded.admin, disabled = excluded.disabled, created = excluded.created",
                rusqlite::params_from_iter(
                    ["name", "password", "admin", "disabled", "created"].map(|c| sql(u.get(c))),
                ),
            )?;
        }
        if !named_admin && any_admin {
            // The first admin made with the new data is not the old
            // server's.
            tx.execute("DELETE FROM users WHERE name = 'admin'", [])?;
        }
        for t in rows(&server, "teams") {
            insert(tx, "teams", &["name", "created"], t)?;
        }
        // Sign-in integrations before the members they added.
        for i in rows(&server, "idps") {
            let name = text(i, "name")?;
            insert(
                tx,
                "idps",
                &[
                    "name",
                    "kind",
                    "config",
                    "auto_signup",
                    "allow_http",
                    "enabled",
                    "created",
                ],
                i,
            )?;
            let id = tx.last_insert_rowid();
            match i.get("secret").and_then(Value::as_str) {
                Some(h) => {
                    let plain = unhex(h)
                        .ok_or_else(|| Error::Invalid(format!("sign-in {name}: its secret is not hex")))?;
                    let sealed = app.seal_for(Bound::Idp(id), &plain)?;
                    tx.execute("UPDATE idps SET secret = ?1 WHERE id = ?2", rusqlite::params![sealed, id])?;
                    secrets += 1;
                }
                None if i.get("has_secret").and_then(Value::as_bool) == Some(true) => {
                    secrets_left.push(format!(
                        "the secret of sign-in {name} is not in a dump made without --secrets: set it again"
                    ));
                }
                None => {}
            }
        }
        for m in rows(&server, "team_members") {
            // An older dump's members are members, added by hand.
            let n = tx.execute(
                "INSERT INTO team_members (team, user, role, source)
                 SELECT t.id, u.id, ifnull(?3, 'member'), (SELECT id FROM idps WHERE name = ?4)
                 FROM teams t, users u WHERE t.name = ?1 AND u.name = ?2",
                rusqlite::params![
                    sql(m.get("team")),
                    sql(m.get("user")),
                    sql(m.get("role")),
                    sql(m.get("source"))
                ],
            )?;
            if n == 0 {
                return Err(Error::Invalid(format!("team member {m}: no such team or user")));
            }
        }
        for r in rows(&server, "idp_group_rules") {
            let n = tx.execute(
                "INSERT INTO idp_group_rules (idp, pattern, team, role)
                 SELECT i.id, ?2, t.id, ?4 FROM idps i, teams t WHERE i.name = ?1 AND t.name = ?3",
                rusqlite::params![
                    sql(r.get("idp")),
                    sql(r.get("pattern")),
                    sql(r.get("team")),
                    sql(r.get("role"))
                ],
            )?;
            if n == 0 {
                return Err(Error::Invalid(format!("group rule {r}: no such sign-in or team")));
            }
        }
        for x in rows(&server, "identities") {
            let n = tx.execute(
                "INSERT INTO identities (user, idp, subject, username, created, used)
                 SELECT u.id, i.id, ?3, ?4, ?5, ?6 FROM users u, idps i
                 WHERE u.name = ?1 AND i.name = ?2",
                rusqlite::params_from_iter(
                    ["user", "idp", "subject", "username", "created", "used"].map(|c| sql(x.get(c))),
                ),
            )?;
            if n == 0 {
                return Err(Error::Invalid(format!("identity {x}: no such user or sign-in")));
            }
        }
        for c in rows(&server, "recovery_codes") {
            let n = tx.execute(
                "INSERT INTO recovery_codes (user, hash, used)
                 SELECT id, ?2, ?3 FROM users WHERE name = ?1",
                rusqlite::params![sql(c.get("user")), sql(c.get("hash")), sql(c.get("used"))],
            )?;
            if n == 0 {
                return Err(Error::Invalid(format!("a recovery code of {}: no such user", c["user"])));
            }
        }
        for k in rows(&server, "webauthn_keys") {
            let user = text(k, "user")?;
            // Bytes, as they are kept (a lookup by credential compares
            // them), not their hex.
            let bytes = |c: &str| {
                k.get(c).and_then(Value::as_str).and_then(unhex).ok_or_else(|| {
                    Error::Invalid(format!("a security key of {user}: its {c} is not hex"))
                })
            };
            let (credential, public_key) = (bytes("credential")?, bytes("public_key")?);
            let n = tx.execute(
                "INSERT INTO webauthn_keys (user, name, credential, public_key, alg, sign_count,
                                            created, used)
                 SELECT id, ?2, ?3, ?4, ?5, ifnull(?6, 0), ?7, ?8 FROM users WHERE name = ?1",
                rusqlite::params![
                    user,
                    sql(k.get("name")),
                    credential,
                    public_key,
                    sql(k.get("alg")),
                    sql(k.get("sign_count")),
                    sql(k.get("created")),
                    sql(k.get("used"))
                ],
            )?;
            if n == 0 {
                return Err(Error::Invalid(format!("a security key of {user}: no such user")));
            }
        }
        // An authenticator app comes with its seed, sealed for its user
        // here; without one (a dump made without --secrets), its user
        // turns it on again.
        for t in rows(&server, "user_totp") {
            let user = text(t, "user")?;
            let Some(h) = t.get("seed").and_then(Value::as_str) else {
                enrolments_left.push(user.to_string());
                continue;
            };
            let seed = unhex(h)
                .ok_or_else(|| Error::Invalid(format!("{user}'s authenticator seed is not hex")))?;
            let id: i64 = tx
                .query_row("SELECT id FROM users WHERE name = ?1", [user], |r| r.get(0))
                .optional()?
                .ok_or_else(|| Error::Invalid(format!("an authenticator of {user}: no such user")))?;
            let sealed = app.seal_for(Bound::Seed(id), &seed)?;
            tx.execute(
                "INSERT INTO user_totp (user, seed, confirmed, last_step, created)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    id,
                    sealed,
                    sql(t.get("confirmed")),
                    sql(t.get("last_step")),
                    sql(t.get("created"))
                ],
            )?;
            enrolments += 1;
        }
        for w in rows(&server, "webhooks") {
            let mut w = w.clone();
            if let Some(url) = w.get("name").and_then(|n| addrs.hooks.get(n.as_str()?)) {
                w["url"] = Value::String(url.clone());
            }
            // An older dump's hooks have no template.
            for k in ["template", "content_type"] {
                if w.get(k).is_none_or(Value::is_null) {
                    w[k] = Value::String(String::new());
                }
            }
            insert(
                tx,
                "webhooks",
                &[
                    "name",
                    "url",
                    "kind",
                    "secret",
                    "events",
                    "repos",
                    "active",
                    "template",
                    "content_type",
                    "created",
                ],
                &w,
            )?;
        }
        for h in rows(&server, "hooks") {
            let mut h = h.clone();
            if let Some(url) = h.get("name").and_then(|n| addrs.checks.get(n.as_str()?)) {
                h["url"] = Value::String(url.clone());
            }
            insert(
                tx,
                "hooks",
                &[
                    "name",
                    "kind",
                    "argv",
                    "url",
                    "timeout_secs",
                    "secret",
                    "created",
                ],
                &h,
            )?;
        }
        for h in rows(&server, "host_pages") {
            insert(
                tx,
                "host_pages",
                &["host", "title", "header", "footer", "updated", "actor"],
                h,
            )?;
        }
        for b in rows(&server, "badge_tokens") {
            insert(tx, "badge_tokens", &["repo", "token", "created"], b)?;
        }
        for s in rows(&server, "settings") {
            let name = text(s, "name")?;
            let Some(setting) = crate::ops::settings::find(name) else {
                unknown.push(name.to_string());
                continue;
            };
            if !setting.dump {
                // The new data's own, as an export leaves it out.
                continue;
            }
            // Each read again, as this build reads it: what fetches may
            // reach, which proxies' word on a client's address is taken,
            // a count in its bounds.
            let v = match s.get("value") {
                Some(Value::String(v)) => v.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            match setting.read(&v) {
                Ok(Some(v)) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO settings (name, value) VALUES (?1, ?2)",
                        rusqlite::params![name, v],
                    )?;
                }
                Ok(None) => {}
                Err(e) => refused.push(format!("{e}; the setting is left out")),
            }
        }
        if !opt.keep_listeners {
            tx.execute("DELETE FROM listeners", [])?;
            for l in rows(&server, "listeners") {
                insert(tx, "listeners", &["name", "addr", "cert", "key", "enabled"], l)?;
            }
        }
        for d in &downloads {
            insert(
                tx,
                "downloads",
                &["repo", "day", "name", "version", "n"],
                &Value::Object(d.clone()),
            )?;
        }
        // The server's own markers are not in a dump: the new data makes
        // its own. The counts taken in are whole since the first day they
        // hold (the old server counted from then, or before).
        let first = downloads
            .iter()
            .filter_map(|d| d.get("day").and_then(Value::as_i64))
            .min();
        if let Some(day) = first {
            crate::auth::keys::set_state_in(
                tx,
                crate::serving::stats::SINCE,
                Some(&day.to_string()),
            )?;
        }
        Ok::<_, Error>(())
    })?;
    // Fetches go by what fetches may reach as taken in, logins by the
    // proxies trusted.
    app.egress_changed()?;
    app.auth.trusted_changed();
    for n in unknown {
        rep.warnings.push(format!(
            "setting {n} is not one this pkgpod knows: left out"
        ));
    }
    rep.warnings.extend(refused);
    if named_admin || any_admin {
        let pw = app.cfg.data_dir.join("admin-password");
        match std::fs::remove_file(&pw) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(&pw, e)),
        }
    } else {
        rep.warnings.push(
            "the dump has no admin: the new data's first admin stays (its password is in admin-password)"
                .into(),
        );
    }
    rep.enrolments = enrolments;
    rep.enrolments_left_out = enrolments_left.len();
    if !enrolments_left.is_empty() {
        rep.remake.push(format!(
            "{} authenticator app(s) not taken in (a dump made without --secrets holds no seed): \
             {} turn two-step sign-in on again",
            enrolments_left.len(),
            enrolments_left.join(", ")
        ));
    }
    rep.secrets = secrets;
    rep.secrets_left_out = secrets_left.len();
    rep.remake.extend(secrets_left);
    for r in rows(&server, "trust_rules") {
        // A rule this cannot read is said as it is.
        rep.remake
            .push(trust_command(r).unwrap_or_else(|_| format!("the trust rule {r}")));
    }
    // A dump made without --tokens holds none: say how many to make.
    let tokens = dump["counts"]["tokens"].as_u64().unwrap_or_default();
    if server.get("tokens").is_none() && tokens > 0 {
        rep.remake.push(format!(
            "{tokens} API token(s) of the old server are not taken in: make new ones (pkgpod token create)"
        ));
    }
    rep.users = users.len();
    rep.listeners = match opt.keep_listeners {
        true => 0,
        false => rows(&server, "listeners").len(),
    };
    log(&format!(
        "{} user(s), {} listener(s){} taken in",
        users.len(),
        rows(&server, "listeners").len(),
        if opt.keep_listeners {
            " (the new data's kept)"
        } else {
            ""
        }
    ));

    // Repositories, groups after their members.
    let mut sources = vec![Store::new(from.join("blobs"))];
    sources.extend(opt.blobs_from.iter().map(Store::new));
    sources.retain(|s| s.root().is_dir());
    for (name, r) in &repos {
        match import_repo(app, from, name, r, &made_by, &sources, &mut rep.warnings) {
            Ok(x) => {
                log(&format!("{name}: taken in"));
                rep.repos.push(x);
                let (set, left) = upstream_secrets(app, name, r)?;
                rep.secrets += set;
                rep.secrets_left_out += left.len();
                rep.remake.extend(left);
            }
            Err(e) => {
                // Not half there (what is kept of it by its id goes
                // with it).
                if app.engine.repo(name).is_ok() {
                    let _ = app.engine.delete_repo(name);
                }
                log(&format!("{name}: not taken in: {e}"));
                rep.failed.push((name.clone(), e.to_string()));
            }
        }
    }
    rep.grants = grants(app, &server, &mut rep.warnings)?;
    log(&format!("{} grant(s) taken in", rep.grants));
    if server.get("tokens").is_some() {
        rep.tokens = take_tokens(app, &server, &mut rep.warnings)?;
        log(&format!("{} API token(s) taken in", rep.tokens));
    }
    if server.get("share_links").is_some() {
        rep.share_links = take_share_links(app, &server, &mut rep.warnings)?;
        log(&format!("{} share link(s) taken in", rep.share_links));
    }

    match internal(app, &addrs.fetched, &rep.repos) {
        Ok(v) => rep.internal = v,
        Err(e) => rep
            .warnings
            .push(format!("which addresses are on an internal network: {e}")),
    }

    let check = app.engine.check(false)?;
    let more = check.more();
    rep.problems = check.problems;
    if more > 0 {
        rep.problems.push(format!("... and {more} more problems"));
    }
    // Read only, after the check, which goes over them all: the import
    // itself writes to a storage taken over in place.
    match app.engine.marks_lost() {
        Ok(off) => rep.offline = off,
        Err(e) => rep
            .warnings
            .push(format!("reading the storages' marks: {e}")),
    }
    // The new data's audit log (the dump's is not taken in) starts with
    // what was taken in, by whoever runs the server's commands on its
    // host.
    app.auth.audit("host", AUDIT_ACTION, "", &rep.counts());
    Ok(rep)
}

/// The audit row of an import (of kind server).
const AUDIT_ACTION: &str = "admin import";

/// The addresses of a dump, read again as this pkgpod reads them.
struct Readdressed {
    /// Each repository's address it fetches from (a mirror's source, a
    /// proxy's upstream): the repository, the setting, the address.
    fetched: Vec<(String, &'static str, Address)>,
    /// Each webhook's URL in its normal form, by the hook's name.
    hooks: HashMap<String, String>,
    /// Each HTTP hook's (of those that check uploads), as a webhook's.
    checks: HashMap<String, String>,
}

/// Reads every address of the dump again, as this pkgpod reads them:
/// each repository's address settings (for its format and kind; one
/// whose format or kind this pkgpod does not know is left to fail on
/// its own), each webhook's URL and each HTTP hook's. Refused, when one
/// is, naming each (never with more of the text than the parser's
/// words quote).
fn readdress(app: &App, server: &Value, repos: &[(String, Value)]) -> Result<Readdressed> {
    let mut out = Readdressed {
        fetched: Vec::new(),
        hooks: HashMap::new(),
        checks: HashMap::new(),
    };
    let mut refused = Vec::new();
    for (name, r) in repos {
        let kind = match r.get("kind").and_then(Value::as_str).map(Kind::parse) {
            Some(Ok(k)) => k,
            _ => continue,
        };
        let format = r.get("format").and_then(Value::as_str).unwrap_or("");
        let Ok(fields) = app.engine.fields(format, kind) else {
            continue;
        };
        let fetched = crate::serving::fetched_settings(kind);
        for f in &fields {
            let Some(u) = f.addr else {
                continue;
            };
            let texts: Vec<&str> = match r["settings"].get(f.name) {
                Some(Value::String(t)) => vec![t],
                Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            for t in texts.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
                match Address::parse(t, u) {
                    Ok(a) if fetched.contains(&f.name) => {
                        out.fetched.push((name.clone(), f.name, a));
                    }
                    Ok(_) => {}
                    Err(e) => refused.push(format!("{name}: setting {}: {e}", f.name)),
                }
            }
        }
    }
    for w in rows(server, "webhooks") {
        let name = w.get("name").and_then(Value::as_str).unwrap_or("");
        let url = w.get("url").and_then(Value::as_str).unwrap_or("");
        match Address::parse(url.trim(), Use::Webhook) {
            Ok(a) => {
                out.hooks.insert(name.to_string(), a.to_string());
            }
            Err(e) => refused.push(format!("webhook {name}: {e}")),
        }
    }
    for h in rows(server, "hooks") {
        let name = h.get("name").and_then(Value::as_str).unwrap_or("");
        let Some(url) = h.get("url").and_then(Value::as_str) else {
            continue;
        };
        match Address::parse(url.trim(), Use::Webhook) {
            Ok(a) => {
                out.checks.insert(name.to_string(), a.to_string());
            }
            Err(e) => refused.push(format!("hook {name}: {e}")),
        }
    }
    if !refused.is_empty() {
        return Err(Error::Invalid(format!(
            "{} address(es) of the dump are not ones this pkgpod takes; correct them in the dump and import again:\n  {}",
            refused.len(),
            refused.join("\n  ")
        )));
    }
    Ok(out)
}

/// Of `fetched`, the addresses of repositories taken in (`taken`)
/// whose host is, or resolves only to, addresses an address anyone may
/// set does not reach (public ones and what `upstream_allow` lists):
/// `repo: setting address`. A name that does not resolve here is not
/// named.
fn internal(
    app: &App,
    fetched: &[(String, &'static str, Address)],
    taken: &[RepoReport],
) -> std::result::Result<Vec<String>, String> {
    let egress = app.egress();
    let checks = async {
        let mut out = Vec::new();
        for (repo, key, addr) in fetched {
            if !taken.iter().any(|t| t.name == *repo) {
                continue;
            }
            let Some(host) = crate::api::trust::host_of(addr) else {
                continue;
            };
            if egress.check(&host, Reach::Public).await.is_err() {
                out.push(format!("{repo}: {key} {addr}"));
            }
        }
        out
    };
    crate::jobs::block_on(checks)
}

/// Repository `name`'s upstream secrets (`repo.json`'s
/// `upstream_secrets`), taken in: each a dump made with `--secrets`
/// holds, sealed with this server's key; how many, and the commands
/// that set the others again (a dump names them but does not hold
/// them).
fn upstream_secrets(app: &App, name: &str, r: &Value) -> Result<(usize, Vec<String>)> {
    let mut set = 0;
    let mut again = Vec::new();
    for x in rows(r, "upstream_secrets") {
        let kind = x["kind"].as_str().unwrap_or_default();
        let origin = x["origin"].as_str().unwrap_or_default();
        if let Some(h) = x.get("secret").and_then(Value::as_str) {
            let k = pkgpod_engine::secrets::SecretKind::parse(kind)?;
            let plain = unhex(h).ok_or_else(|| {
                Error::Invalid(format!("{name}: upstream secret for {origin}: not hex"))
            })?;
            let id = app.engine.repo(name)?.id;
            app.put_upstream_secret(id, origin, k, &plain, "host")?;
            set += 1;
            continue;
        }
        let user = if kind == "basic" { " --user USER" } else { "" };
        again.push(format!(
            "pkgpod repo secret set {name} {kind}{user} --origin {origin} (its upstream secret is not in a dump made without --secrets)"
        ));
    }
    Ok((set, again))
}

/// Puts blob `d` in `store`: there already (whole, and not marked
/// damaged by a check), or from the first of `sources` that has it so.
/// One there but cut short, or marked, is written anew from that copy
/// (its sha256 checked), which drops the mark.
fn place(
    store: &Store,
    sources: &[Store],
    d: &Digest,
    size: Option<u64>,
    path: &str,
    out: &mut RepoReport,
) -> Result<()> {
    let whole = |s: &Store| {
        std::fs::metadata(s.path(d)).is_ok_and(|m| m.is_file() && size.is_none_or(|n| n == m.len()))
            && !s.damaged(d)
    };
    let dst = store.path(d);
    if whole(store) {
        // Its time is now: a collection's grace covers it until the new
        // version names it.
        store.keep(d);
        out.present += 1;
        return Ok(());
    }
    let there = dst.exists();
    for s in sources {
        if !whole(s) {
            continue;
        }
        let src = s.path(d);
        if there {
            store.put_copy(&src, d)?;
            out.copied += 1;
            return Ok(());
        }
        let dir = dst.parent().expect("blob path has a parent");
        std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
        if std::fs::hard_link(&src, &dst).is_ok() {
            out.linked += 1;
        } else {
            let mut inc = store.incoming()?;
            let mut f = std::fs::File::open(&src).map_err(|e| io(&src, e))?;
            std::io::copy(&mut f, &mut inc).map_err(|e| io(&src, e))?;
            store.commit(inc, Some(d))?;
            out.copied += 1;
        }
        return Ok(());
    }
    let here = if !there {
        "not in its store"
    } else if store.damaged(d) {
        "marked damaged by a check in its store"
    } else {
        "not whole in its store"
    };
    // A dump made with export's default, --blobs none, needs the old
    // server's stores.
    let hint = match sources.is_empty() {
        true => {
            "; this dump holds no blobs (export --blobs none, the default, writes none) \
             and no store was given: name the old server's stores with --blobs-from \
             (a storage's store/, as <old data directory>/storages/main/store)"
        }
        false => "",
    };
    Err(Error::Invalid(format!(
        "blob {d} of {path} is {here}, and not in the dump or in the stores given (--blobs-from){hint}"
    )))
}

/// Takes in the dump's grants, once the repositories are: each on the
/// repository of its name here (or on every one, `*`). One on a
/// repository not taken in is left out, said in `warnings`. Returns how
/// many were taken in.
fn grants(app: &App, server: &Value, warnings: &mut Vec<String>) -> Result<usize> {
    app.db.write(|tx| {
        let mut n = 0;
        for g in rows(server, "grants") {
            let repo = text(g, "repo")?;
            let id: Option<i64> = if repo == "*" {
                None
            } else {
                let found = tx
                    .query_row("SELECT id FROM repos WHERE name = ?1", [repo], |r| r.get(0))
                    .optional()?;
                let Some(id) = found else {
                    warnings.push(format!(
                        "the grant on {repo} to {} is left out: {repo} was not taken in",
                        subject(g)
                    ));
                    continue;
                };
                Some(id)
            };
            // An older dump's admin grants may destroy, as new ones do.
            tx.execute(
                "INSERT INTO grants (repo, user, team, role, destroy) VALUES (?1,
                   (SELECT id FROM users WHERE name = ?2), (SELECT id FROM teams WHERE name = ?3), ?4,
                   ifnull(?5, 1))",
                rusqlite::params![
                    id,
                    sql(g.get("user")),
                    sql(g.get("team")),
                    sql(g.get("role")),
                    sql(g.get("destroy"))
                ],
            )?;
            n += 1;
        }
        Ok::<_, Error>(n)
    })
}

/// Takes in the API tokens of a dump made with `--tokens`, after the
/// repositories their entries name: each as the old server kept it,
/// its hash (its secret works as before), user (by name), name, kind,
/// role, entries and times; an expired one stays expired. An entry is
/// read as `token create` reads it, and one this build refuses, or of a
/// repository not taken in, is dropped (a warning each). Left out, with
/// a warning each: one whose user is not here, one this build cannot
/// read (a dump has no token a trust rule gave, which is no user's or
/// login's kind), and one left with no entry of those it had (it would
/// name every repository of its user). How many it took in.
fn take_tokens(app: &App, server: &Value, warnings: &mut Vec<String>) -> Result<usize> {
    app.db.write(|tx| {
        let mut n = 0;
        for t in rows(server, "tokens") {
            let name = t.get("name").and_then(Value::as_str).unwrap_or("?");
            let who = match t.get("user").and_then(Value::as_str) {
                Some(u) => format!("API token {name} of {u}"),
                None => format!("API token {name}"),
            };
            let mut dropped = Vec::new();
            let k = match kept_token(tx, t, &mut dropped)? {
                Ok(k) => k,
                Err(why) => {
                    warnings.push(format!("{who} is left out: {why}"));
                    continue;
                }
            };
            for d in dropped {
                warnings.push(format!("{who} drops entry {d}"));
            }
            if crate::auth::insert_kept_token(tx, &k)? {
                n += 1;
            } else {
                warnings.push(format!(
                    "{who} is left out: a token of its hash is here already"
                ));
            }
        }
        Ok::<_, Error>(n)
    })
}

/// Token row `t` of a dump as this build keeps it, the entries it
/// dropped in `dropped` (each with why); or why it is left out.
fn kept_token(
    tx: &Transaction,
    t: &Value,
    dropped: &mut Vec<String>,
) -> Result<std::result::Result<crate::auth::KeptToken, String>> {
    use crate::auth::{Role, TokenKind};
    let s = |k: &str| t.get(k).and_then(Value::as_str);
    // A repository's token is of no user, and reads that repository
    // alone.
    let of_repo = s("kind") == Some("repo");
    let user_id = match (s("user"), of_repo) {
        (None, true) => None,
        (Some(_), true) => return Ok(Err("a repository's token names a user".into())),
        (None, false) => return Ok(Err("it names no user".into())),
        (Some(user), false) => {
            let found = tx
                .query_row("SELECT id FROM users WHERE name = ?1", [user], |r| r.get(0))
                .optional()?;
            let Some(id) = found else {
                return Ok(Err(format!("its user {user} is not in the dump")));
            };
            Some(id)
        }
    };
    let name = s("name").unwrap_or_default().trim();
    if name.is_empty() {
        return Ok(Err("it has no name".into()));
    }
    let Some(hash) = s("hash").and_then(|h| h.parse().ok()) else {
        return Ok(Err("its hash is not a sha256".into()));
    };
    let kind = match s("kind") {
        Some("user") => TokenKind::User,
        Some("login") => TokenKind::Login,
        Some("repo") => TokenKind::Repo,
        Some("master") => TokenKind::Master,
        Some("host") => TokenKind::Host,
        Some(k) => return Ok(Err(format!("its kind {k} is not one this pkgpod knows"))),
        None => return Ok(Err("it has no kind".into())),
    };
    // A host token's master token is taken in before it (the dump
    // lists it first), found by its hash.
    let (parent, host) = match (kind, s("parent"), s("host")) {
        (TokenKind::Host, Some(p), Some(h)) => {
            let Ok(p) = p.parse::<Digest>() else {
                return Ok(Err("its master token's hash is not a sha256".into()));
            };
            let found = tx
                .query_row(
                    "SELECT id FROM tokens WHERE hash = ?1 AND kind = 'master' AND user IS ?2",
                    rusqlite::params![p, user_id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?;
            let Some(id) = found else {
                return Ok(Err("its master token was not taken in".into()));
            };
            (Some(id), Some(h.to_string()))
        }
        (TokenKind::Host, _, _) => {
            return Ok(Err("a host token names no master token or host".into()));
        }
        (_, None, None) => (None, None),
        _ => return Ok(Err("only a host token names a master token or host".into())),
    };
    let Some(role) = s("role").and_then(|r| Role::parse(r).ok()) else {
        return Ok(Err(match s("role") {
            Some(r) => format!("its role {r} is not one this pkgpod knows"),
            None => "it has no role".into(),
        }));
    };
    let Some(created) = t.get("created").and_then(Value::as_i64) else {
        return Ok(Err("it says not when it was made".into()));
    };
    let Some(had) = s("repos").and_then(|r| serde_json::from_str::<Vec<String>>(r).ok()) else {
        return Ok(Err("its repositories are not a list".into()));
    };
    let mut repos: Vec<String> = Vec::new();
    for e in &had {
        let e = match crate::auth::scope_entry(e) {
            Ok(e) => e,
            // It names the entry.
            Err(why) => {
                dropped.push(why.to_string());
                continue;
            }
        };
        let repo = crate::auth::entry_repo(&e);
        let there = tx
            .query_row("SELECT 1 FROM repos WHERE name = ?1", [repo], |_| Ok(()))
            .optional()?
            .is_some();
        if !there {
            dropped.push(format!("{e}: its repository was not taken in"));
        } else if !repos.contains(&e) {
            repos.push(e);
        }
    }
    if !had.is_empty() && repos.is_empty() {
        return Ok(Err(format!(
            "none of its entries is left ({})",
            std::mem::take(dropped).join("; ")
        )));
    }
    if of_repo && (repos.len() != 1 || repos[0].contains(':') || role != Role::Read) {
        return Ok(Err(
            "a repository's token reads one repository, whole, and no more".into(),
        ));
    }
    if kind == TokenKind::Master && role != Role::Read {
        return Ok(Err("a master token's role is read".into()));
    }
    Ok(Ok(crate::auth::KeptToken {
        user: user_id,
        name: name.to_string(),
        hash,
        kind,
        repos,
        role,
        // An older dump's tokens may not destroy, as new ones may not
        // unless asked.
        destroy: t.get("destroy").and_then(Value::as_i64).unwrap_or(0) != 0,
        parent,
        host,
        expires: t.get("expires").and_then(Value::as_i64),
        created,
        used: t.get("used").and_then(Value::as_i64),
        used_addr: s("used_addr").map(str::to_string),
    }))
}

/// A grant's subject as the dump names it: `user:x` or `team:y`.
fn subject(g: &Value) -> String {
    match (
        g.get("user").and_then(Value::as_str),
        g.get("team").and_then(Value::as_str),
    ) {
        (Some(u), _) => format!("user:{u}"),
        (_, Some(t)) => format!("team:{t}"),
        _ => "nobody".into(),
    }
}

/// Repository `name`'s settings in its `repo.json` `r`, as this pkgpod
/// names them: the build before the schema baseline says `"public":
/// true` or `false` where this one says `visibility`, taken as
/// `public` or `private` (said in `warnings`) when the dump gives no
/// `visibility`.
fn repo_settings(name: &str, r: &Value, warnings: &mut Vec<String>) -> Value {
    let mut s = r.get("settings").cloned().unwrap_or(Value::Null);
    if let Value::Object(m) = &mut s
        && !m.contains_key("visibility")
        && let Some(public) = m.get("public").and_then(Value::as_bool)
    {
        m.remove("public");
        let vis = if public { "public" } else { "private" };
        m.insert("visibility".into(), Value::from(vis));
        warnings.push(format!(
            "{name}: setting public {public} taken as visibility {vis}"
        ));
    }
    // Files' overwrite and maven's redeploy: replace says who replaces
    // a package version's file now (on, anyone who writes).
    for old in ["overwrite", "redeploy"] {
        if let Value::Object(m) = &mut s
            && let Some(on) = m.get(old).and_then(Value::as_bool)
        {
            m.remove(old);
            if on && !m.contains_key("replace") {
                m.insert("replace".into(), Value::from("write"));
                warnings.push(format!("{name}: setting {old} true taken as replace write"));
            } else {
                warnings.push(format!(
                    "{name}: setting {old} {on} left out: replace says who replaces a file"
                ));
            }
        }
    }
    s
}

fn import_repo(
    app: &App,
    from: &Path,
    name: &str,
    r: &Value,
    made_by: &str,
    sources: &[Store],
    warnings: &mut Vec<String>,
) -> Result<RepoReport> {
    let kind = Kind::parse(text(r, "kind")?)?;
    // As the engine makes it, not as the API does (which drops what is
    // kept by the name first): the data is new, and what the dump keeps
    // by this name, taken in above (a badge token, downloads), is this
    // repository's. Its grants come after it.
    // Its addresses as a server admin's, who imports it; a group's
    // members as the group reads them (one not there and their order
    // taken, the rest checked as at create).
    let info = app.engine.create_repo_imported(
        NewRepo {
            name: name.into(),
            format: text(r, "format")?.into(),
            kind,
            storage: Some(text(r, "storage")?.into()),
            settings: repo_settings(name, r, warnings),
        },
        "import",
    )?;
    if let Some(t) = r.get("created").and_then(Value::as_i64) {
        app.engine.set_created(name, t)?;
    }
    // Before the cache rows, which were fetched under it.
    if let Some(g) = r.get("upstream_gen").and_then(Value::as_i64) {
        app.engine.restore_upstream_gen(name, g)?;
    }
    // A mirror's last good sync: what it serves says it synced then (its
    // jobs are not in a dump), where its tree is.
    if let Some(v) = r
        .get("synced")
        .filter(|v| v.is_object() && kind == Kind::Mirror)
    {
        app.engine.set_synced(info.id, Some(&v.to_string()))?;
    }
    let mut out = RepoReport {
        name: name.into(),
        kind: kind.as_str().into(),
        ..Default::default()
    };
    let dir = from.join("repos").join(name);
    let store = info.store();
    let mut seen: HashSet<Digest> = HashSet::new();
    // Its states and redactions before its tree: the indexes its commit
    // publishes leave out what is hidden or quarantined, and no file
    // redacted is served a moment.
    (out.states, out.redactions) = states(
        app,
        &info,
        &dir.join("states.jsonl"),
        &dir.join("redactions.jsonl"),
    )?;
    // So is what an OCI registry refuses by its digest, as a rejected
    // push brought it alone: its tree may name it.
    out.rejected = rejected(app, &info, &dir.join("rejected.jsonl"))?;
    match kind {
        Kind::Hosted => {
            let f = app.engine.format(&info.format)?.clone();
            let mut entries = Vec::new();
            let mut added = Vec::new();
            for mut l in read_lines(&dir.join("tree.jsonl"))? {
                let p = match l.remove("p") {
                    Some(Value::String(p)) => p,
                    _ => return Err(Error::Invalid(format!("{name}: a tree line has no path"))),
                };
                if let Some(a) = l.remove("added").and_then(|v| v.as_i64()) {
                    added.push((p.clone(), a));
                }
                let e: Entry = serde_json::from_value(Value::Object(l))
                    .map_err(|e| Error::Invalid(format!("{name}: {p}: {e}")))?;
                if e.is_dir() {
                    return Err(Error::Invalid(format!("{name}: {p}: a directory line")));
                }
                if let Entry::Blob { sha256, size, .. } = &e {
                    if seen.insert(*sha256) {
                        place(&store, sources, sha256, Some(*size), &p, &mut out)?;
                    }
                    for d in f.references(&e, &store) {
                        if seen.insert(d) {
                            place(&store, sources, &d, None, &p, &mut out)?;
                        }
                    }
                }
                entries.push((p, e));
            }
            out.entries = entries.len() as u64;
            if !entries.is_empty() {
                let cur = &r["current"];
                let seq = cur["seq"].as_i64().unwrap_or(0);
                let was = serde_json::from_value::<Origin>(cur["origin"].clone()).ok();
                // The same tree as the empty one made with the repository
                // is no new version, and no failure. Marked a dump's: it
                // puts back what was, judged as no caller's.
                let made = app.engine.change(&info, "import", |_, e| {
                    e.set_origin(Origin::Import {
                        dump: true,
                        version: Some(seq),
                        was: was.map(Box::new),
                    });
                    for (p, entry) in entries {
                        e.put(&p, entry)?;
                    }
                    Ok(format!(
                        "imported from a dump by pkgpod {made_by} (was version {seq})"
                    ))
                })?;
                if let (Some(v), Some(checks)) = (made.version, cur.get("checks"))
                    && !checks.is_null()
                {
                    app.engine.set_checks(name, v.seq, checks)?;
                }
            }
            let n = app.engine.set_added(name, &added)?;
            if n != added.len() {
                warnings.push(format!(
                    "{name}: {} of {} files had no catalog row to take their time",
                    added.len() - n,
                    added.len()
                ));
            }
            out.history = file_history(app, name, &dir.join("history.jsonl"), |d, size, p| {
                if seen.insert(*d) {
                    place(&store, sources, d, Some(size), p, &mut out)?;
                }
                Ok(())
            })?;
            history_seq(app, &info, r)?;
            let now = app.engine.repo(name)?;
            if let (Some(v), Some(root)) = (
                app.engine.current(&now)?,
                r["current"].get("root").and_then(Value::as_str),
            ) {
                out.same_root = Some(v.root.hex() == root);
            }
            for l in rows(r, "labels") {
                let label = Label {
                    name: text(l, "name")?.into(),
                    version: 0,
                    note: l.get("note").and_then(Value::as_str).unwrap_or("").into(),
                    created: l
                        .get("created")
                        .and_then(Value::as_i64)
                        .unwrap_or_else(pkgpod_base::now),
                    protected: l.get("protected").and_then(Value::as_bool) == Some(true),
                    kind: LabelKind::parse(l.get("kind").and_then(Value::as_str).unwrap_or("")),
                };
                let actor = l.get("actor").and_then(Value::as_str).unwrap_or("import");
                app.engine.restore_label(name, &label, actor)?;
            }
        }
        Kind::Proxy => {
            let mut keep = Vec::new();
            for l in read_lines(&dir.join("cache.jsonl"))? {
                let l = Value::Object(l);
                let sha256 = match l.get("sha256").and_then(Value::as_str) {
                    None => None,
                    Some(s) => Some(
                        s.parse::<Digest>()
                            .map_err(|_| Error::Invalid(format!("{name}: cache sha256 {s:?}")))?,
                    ),
                };
                let path = text(&l, "path")?.to_string();
                if let Some(d) = &sha256
                    && !seen.contains(d)
                {
                    if place(&store, sources, d, None, &path, &mut out).is_err() {
                        out.cache_skipped += 1;
                        continue;
                    }
                    seen.insert(*d);
                }
                let int = |k: &str| l.get(k).and_then(Value::as_i64).unwrap_or(0);
                let s = |k: &str| l.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                keep.push(Stamped {
                    row: CacheRow {
                        path,
                        kind: CacheKind::parse(&s("kind")),
                        sha256,
                        size: int("size").max(0) as u64,
                        content_type: s("content_type"),
                        etag: s("etag"),
                        last_modified: s("last_modified"),
                        fetched: int("fetched"),
                        used: int("used"),
                        pinned: int("pinned") != 0,
                        name: s("name"),
                        version: s("version"),
                    },
                    seq: int("seq"),
                    upstream_gen: int("gen"),
                });
            }
            app.engine.cache_restore(name, &keep)?;
            out.cache_rows = keep.len() as u64;
            if out.cache_skipped > 0 {
                warnings.push(format!(
                    "{name}: {} cache row(s) left out, their blobs nowhere (fetched again when asked)",
                    out.cache_skipped
                ));
            }
        }
        Kind::Mirror => {
            let t = info.tree_dir();
            let has = std::fs::read_dir(&t).is_ok_and(|mut d| d.next().is_some());
            if !has {
                warnings.push(format!(
                    "{name}: its tree {} is empty: sync it",
                    t.display()
                ));
            }
        }
        Kind::Group => warnings.extend(group_read(app, &info)),
    }
    held_names(app, &info, &dir.join("names.jsonl"))?;
    out.first_seen = first_seen(app, &info, &dir.join("first_seen.jsonl"))?;
    let f = app.engine.format(&info.format)?.clone();
    let mut put = |d: &Digest, size: Option<u64>, p: &str| {
        if !seen.contains(d) {
            place(&store, sources, d, size, p, &mut out)?;
            seen.insert(*d);
        }
        Ok(())
    };
    let held = held_changes(
        app,
        &info,
        r,
        &dir.join("held.jsonl"),
        warnings,
        &mut put,
        &|e| f.references(e, &store),
    )?;
    out.held = held;
    Ok(out)
}

/// Takes in when repository `r` first saw each package version, the
/// lines of `p` (none if it is not there): the dump's times in place of
/// those its tree's commit wrote. How many.
fn first_seen(app: &App, r: &pkgpod_engine::RepoInfo, p: &Path) -> Result<u64> {
    let mut rows = Vec::new();
    for l in read_lines(p)? {
        let s = |k: &str| l.get(k).and_then(Value::as_str);
        let n = |k: &str| l.get(k).and_then(Value::as_i64);
        match (s("name"), s("version"), n("at"), n("since")) {
            (Some(name), Some(version), Some(at), Some(since)) if !name.is_empty() => {
                rows.push((name.to_string(), version.to_string(), at, since))
            }
            _ => {
                return Err(bad(
                    p,
                    format!(
                        "a line without its name, version or times: {}",
                        Value::Object(l.clone())
                    ),
                ));
            }
        }
    }
    if rows.is_empty() {
        return Ok(0);
    }
    app.db.write(|tx| {
        let mut st = tx.prepare_cached(
            "INSERT INTO first_seen (repo, name, version, at, since) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (repo, name, version) DO UPDATE SET at = excluded.at,
                 since = excluded.since",
        )?;
        for (name, version, at, since) in &rows {
            st.execute(rusqlite::params![r.id, name, version, at, since])?;
        }
        Ok::<_, Error>(())
    })?;
    Ok(rows.len() as u64)
}

/// Takes in what OCI registry `r` refuses by its digest, as a held
/// change that ended unreleased brought it alone
/// ([`pkgpod_oci::protocol::rejected_key`]), the lines of `p` (none if
/// it is not there, as in a dump an older build made): under `r`'s id,
/// as they were. How many.
fn rejected(app: &App, r: &pkgpod_engine::RepoInfo, p: &Path) -> Result<u64> {
    let mut rows = Vec::new();
    for l in read_lines(p)? {
        let d = l
            .get("sha256")
            .and_then(Value::as_str)
            .and_then(|h| h.parse::<Digest>().ok());
        match (d, l.get("at").and_then(Value::as_i64)) {
            (Some(d), Some(at)) => rows.push((pkgpod_oci::protocol::rejected_key(&d), at)),
            _ => {
                return Err(bad(
                    p,
                    format!(
                        "a line without its sha256 or time: {}",
                        Value::Object(l.clone())
                    ),
                ));
            }
        }
    }
    if rows.is_empty() {
        return Ok(0);
    }
    if r.format != "oci" {
        return Err(bad(p, format!("{} is no OCI registry", r.name)));
    }
    app.db.write(|tx| {
        let mut st = tx.prepare_cached(
            "INSERT OR REPLACE INTO format_state (format, repo, key, value, created, expires)
             VALUES (?1, ?2, ?3, x'', ?4, NULL)",
        )?;
        for (key, at) in &rows {
            st.execute(rusqlite::params![r.format, r.id, key, at])?;
        }
        Ok::<_, Error>(())
    })?;
    Ok(rows.len() as u64)
}

/// Takes in the states of repository `r`'s package versions and its
/// redacted blobs, the lines of `states` and `redactions` (none where
/// one is not there), in one transaction that raises its state
/// generation. How many of each.
fn states(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    states: &Path,
    redactions: &Path,
) -> Result<(u64, u64)> {
    let mut st = Vec::new();
    for l in read_lines(states)? {
        let s = |k: &str| l.get(k).and_then(Value::as_str);
        match (
            s("name"),
            s("version"),
            s("state"),
            l.get("at").and_then(Value::as_i64),
        ) {
            (Some(name), Some(version), Some(state @ ("hidden" | "quarantined")), Some(at))
                if !name.is_empty() =>
            {
                st.push((
                    name.to_string(),
                    version.to_string(),
                    state.to_string(),
                    s("reason").unwrap_or_default().to_string(),
                    s("actor").unwrap_or("import").to_string(),
                    at,
                ))
            }
            _ => {
                return Err(bad(
                    states,
                    format!(
                        "a line without its name, version, state (hidden or quarantined) or time: {}",
                        Value::Object(l.clone())
                    ),
                ));
            }
        }
    }
    let mut red = Vec::new();
    for l in read_lines(redactions)? {
        let s = |k: &str| l.get(k).and_then(Value::as_str);
        match (
            s("sha256").and_then(|h| h.parse::<Digest>().ok()),
            l.get("at").and_then(Value::as_i64),
        ) {
            (Some(d), Some(at)) => red.push((
                d,
                s("reason").unwrap_or_default().to_string(),
                s("actor").unwrap_or("import").to_string(),
                at,
                // Redacted with another blob; else on its own, where
                // it stays redacted.
                s("beside").and_then(|h| h.parse::<Digest>().ok()),
            )),
            _ => {
                return Err(bad(
                    redactions,
                    format!(
                        "a line without its sha256 or time: {}",
                        Value::Object(l.clone())
                    ),
                ));
            }
        }
    }
    if st.is_empty() && red.is_empty() {
        return Ok((0, 0));
    }
    app.db.write(|tx| {
        let mut ins = tx.prepare_cached(
            "INSERT OR REPLACE INTO pkg_state (repo, name, version, state, reason, actor, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (name, version, state, reason, actor, at) in &st {
            ins.execute(rusqlite::params![
                r.id, name, version, state, reason, actor, at
            ])?;
        }
        let mut ins = tx.prepare_cached(
            "INSERT OR REPLACE INTO redactions (repo, sha256, reason, actor, at, beside)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for (d, reason, actor, at, beside) in &red {
            ins.execute(rusqlite::params![r.id, d, reason, actor, at, beside])?;
        }
        tx.execute(
            "UPDATE repos SET state_gen = state_gen + 1 WHERE id = ?1",
            [r.id],
        )?;
        Ok::<_, Error>(())
    })?;
    Ok((st.len() as u64, red.len() as u64))
}

/// Puts a blob (its sha256, its size where known) a dump's line at a
/// path names in a repository's storage ([`place`]).
type Place<'a> = dyn FnMut(&Digest, Option<u64>, &str) -> Result<()> + 'a;

/// Takes in repository `r`'s held changes (its `repo.json` `j`), the
/// lines of `p` (none if it is not there), each under its id, its blobs
/// (and what they reference, `refs`) put in its storage first by
/// `place`. One whose blobs are nowhere is left out, said in
/// `warnings`. Its base is the version the import made where it was the
/// dump's current one; else not known here. How many.
fn held_changes(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    j: &Value,
    p: &Path,
    warnings: &mut Vec<String>,
    place: &mut Place<'_>,
    refs: &dyn Fn(&Entry) -> Vec<Digest>,
) -> Result<u64> {
    let lines = read_lines(p)?;
    if lines.is_empty() {
        return Ok(0);
    }
    let was = j["current"].get("seq").and_then(Value::as_i64);
    let now = app
        .engine
        .current(&app.engine.repo(&r.name)?)?
        .map(|v| v.seq);
    let mut n = 0;
    for l in lines {
        let l = Value::Object(l);
        let id = l.get("id").and_then(Value::as_i64);
        let created = l.get("created").and_then(Value::as_i64);
        let (Some(id), Some(created)) = (id, created) else {
            return Err(bad(p, format!("a line without its id or time: {l}")));
        };
        let puts = super::held_puts(&l["changes"])
            .map_err(|e| bad(p, format!("held change {id}: {e}")))?;
        let mut lost = None;
        for (path, e) in &puts {
            let Entry::Blob { sha256, size, .. } = e else {
                continue;
            };
            let at = format!("held change {id}: {path}");
            let mut need = vec![(*sha256, Some(*size))];
            need.extend(refs(e).into_iter().map(|d| (d, None)));
            if let Some(e) = need
                .into_iter()
                .find_map(|(d, size)| place(&d, size, &at).err())
            {
                lost = Some(e);
                break;
            }
        }
        if let Some(e) = lost {
            warnings.push(format!("{}: held change {id} is left out: {e}", r.name));
            continue;
        }
        let base = l
            .get("base")
            .and_then(Value::as_i64)
            .filter(|b| Some(*b) == was)
            .and(now);
        let text = |k: &str| match l.get(k) {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.to_string()),
        };
        let s = |k: &str| l.get(k).and_then(Value::as_str).unwrap_or_default();
        // Whether its uploader administered the repository: not unless
        // said (a dump an older build made).
        let admin = match l.get("admin") {
            Some(Value::Bool(b)) => *b,
            Some(v) => v.as_i64().is_some_and(|n| n != 0),
            None => false,
        };
        // What its format keeps of it, as the old server kept it.
        let kept = match l.get("format_state") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(unhex)
                    .ok_or_else(|| bad(p, format!("held change {id}: format_state {v}")))?,
            ),
        };
        app.db.write(|tx| {
            tx.execute(
                "INSERT INTO held (id, repo, base, changes, items, actor, origin, provenance,
                                   verdicts, summary, created, expires, admin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                rusqlite::params![
                    id,
                    r.id,
                    base,
                    text("changes").unwrap_or_else(|| "[]".into()),
                    text("items").unwrap_or_else(|| "[]".into()),
                    s("actor"),
                    text("origin").unwrap_or_else(|| r#"{"kind":"upload"}"#.into()),
                    text("provenance"),
                    text("verdicts").unwrap_or_else(|| "{}".into()),
                    s("summary"),
                    created,
                    l.get("expires").and_then(Value::as_i64),
                    admin,
                ],
            )?;
            if let Some(v) = &kept {
                tx.execute(
                    "INSERT INTO format_state (format, repo, key, value, created)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        r.format,
                        r.id,
                        pkgpod_proto::host::held_key(id),
                        v,
                        pkgpod_base::now()
                    ],
                )?;
            }
            Ok::<_, rusqlite::Error>(())
        })?;
        n += 1;
    }
    Ok(n)
}

/// The bytes of hex `s` (either case); none if it is not hex.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Takes in the share links of a dump made with `--tokens`, after the
/// repositories they are of: each as the old server kept it (its hash,
/// path, times and uses). One of a repository not taken in, or whose
/// hash is not a sha256, is left out (a warning each). How many.
fn take_share_links(app: &App, server: &Value, warnings: &mut Vec<String>) -> Result<usize> {
    app.db.write(|tx| {
        let mut n = 0;
        for l in rows(server, "share_links") {
            let repo = l.get("repo").and_then(Value::as_str).unwrap_or("?");
            let path = l.get("path").and_then(Value::as_str).unwrap_or("?");
            let who = format!("share link of {repo} {path}");
            let Some(hash) = l
                .get("hash")
                .and_then(Value::as_str)
                .and_then(|h| h.parse::<Digest>().ok())
            else {
                warnings.push(format!("{who} is left out: its hash is not a sha256"));
                continue;
            };
            let id: Option<i64> = tx
                .query_row("SELECT id FROM repos WHERE name = ?1", [repo], |r| r.get(0))
                .optional()?;
            let Some(id) = id else {
                warnings.push(format!("{who} is left out: {repo} was not taken in"));
                continue;
            };
            tx.execute(
                "INSERT INTO share_links (hash, repo, path, expires, max_uses, uses, actor,
                                          created, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ifnull(?6, 0), ?7, ?8, ifnull(?9, ''))",
                rusqlite::params![
                    hash,
                    id,
                    path,
                    sql(l.get("expires")),
                    sql(l.get("max_uses")),
                    sql(l.get("uses")),
                    sql(l.get("actor")),
                    sql(l.get("created")),
                    sql(l.get("note")),
                ],
            )?;
            n += 1;
        }
        Ok::<_, Error>(n)
    })
}

/// Takes in the versions of files repository `name` keeps, the lines of
/// `p` (none if it is not there), in place of those its tree's commit
/// made; `place` puts each blob in its storage first. How many.
fn file_history(
    app: &App,
    name: &str,
    p: &Path,
    mut place: impl FnMut(&Digest, u64, &str) -> Result<()>,
) -> Result<u64> {
    let mut rows = Vec::new();
    for l in read_lines(p)? {
        let l = Value::Object(l);
        let bad_line = || bad(p, format!("a line without its path, number or sha256: {l}"));
        let path = l.get("path").and_then(Value::as_str).ok_or_else(bad_line)?;
        let seq = l.get("seq").and_then(Value::as_i64).ok_or_else(bad_line)?;
        let sha256: Digest = l
            .get("sha256")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad_line)?;
        let size = l.get("size").and_then(Value::as_u64).unwrap_or(0);
        let meta = l.get("meta").cloned().unwrap_or(Value::Null);
        let added = l.get("added").and_then(Value::as_i64).unwrap_or(0);
        let fname = match l.get("name").and_then(Value::as_str) {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => pkgpod_engine::history::name_of(path, &meta),
        };
        place(&sha256, size, path)?;
        rows.push(pkgpod_engine::FileVersion {
            seq,
            path: path.to_string(),
            name: fname,
            date: String::new(),
            sha256,
            size,
            added,
            meta,
            current: false,
        });
    }
    if rows.is_empty() {
        return Ok(0);
    }
    Ok(app.engine.restore_history(name, &rows)? as u64)
}

/// Puts back the highest version numbers given at paths of repository
/// `info` whose newest version was deleted (`history_seq` of its
/// `repo.json` `r`), after its versions ([`file_history`], which drops
/// those its commit wrote): a deleted version's number is not given
/// again.
fn history_seq(app: &App, info: &pkgpod_engine::RepoInfo, r: &Value) -> Result<()> {
    let mut seqs = Vec::new();
    for x in rows(r, "history_seq") {
        let (Some(path), Some(seq)) = (
            x.get("path").and_then(Value::as_str),
            x.get("seq").and_then(Value::as_i64),
        ) else {
            return Err(Error::Invalid(format!(
                "{}: history_seq: an entry without its path or number: {x}",
                info.name
            )));
        };
        seqs.push((path, seq));
    }
    if seqs.is_empty() {
        return Ok(());
    }
    app.db.write(|tx| {
        let mut ins = tx.prepare_cached(
            "INSERT INTO file_history_seq (repo, path, seq) VALUES (?1, ?2, ?3)
             ON CONFLICT (repo, path) DO UPDATE SET seq = max(seq, excluded.seq)",
        )?;
        for (path, seq) in &seqs {
            ins.execute(rusqlite::params![info.id, path, seq])?;
        }
        Ok::<_, rusqlite::Error>(())
    })?;
    Ok(())
}

/// Takes in the names repository `r` has held, the lines of `p` (none
/// if it is not there): each as the old server held it, from when it
/// first did and by the kind of commit it came in by there; one its
/// tree's commit holds again keeps the earlier time and the dump's kind
/// (where the dump says one): an import's commit is not how it came.
fn held_names(app: &App, r: &pkgpod_engine::RepoInfo, p: &Path) -> Result<()> {
    let mut rows = Vec::new();
    for l in read_lines(p)? {
        let name = l.get("name").and_then(Value::as_str).unwrap_or("");
        let first = l.get("first").and_then(Value::as_i64);
        let origin = l.get("origin").and_then(Value::as_str).unwrap_or("");
        let via = l.get("via").and_then(Value::as_str).unwrap_or("");
        match first {
            Some(first) if !name.is_empty() => {
                rows.push((name.to_string(), first, origin.to_string(), via.to_string()))
            }
            _ => {
                return Err(bad(
                    p,
                    format!(
                        "a line without a name or when it was first held: {}",
                        Value::Object(l)
                    ),
                ));
            }
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    app.db.write(|tx| {
        let mut st = tx.prepare_cached(
            "INSERT INTO names (repo, name, first, origin, via) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(repo, name) DO UPDATE SET first = min(first, excluded.first),
                 via = CASE WHEN excluded.via = '' THEN via ELSE excluded.via END",
        )?;
        for (name, first, origin, via) in &rows {
            st.execute(rusqlite::params![r.id, name, first, origin, via])?;
        }
        Ok::<_, Error>(())
    })?;
    app.names_changed();
    Ok(())
}

/// What the import says of group `g` taken in, where it is read other
/// than its list says: each member not there, which it reads without
/// (one of the dump that was not taken in, or not in it; one pinned at
/// a label the import did not take in, as a dump holds the labels of
/// current versions alone), and the order it reads them in where that
/// is not the list's (a proxy listed before a hosted or mirror member
/// is asked after them). Its members' labels are taken in before it:
/// groups come after every other repository.
fn group_read(app: &App, g: &pkgpod_engine::RepoInfo) -> Vec<String> {
    let name = &g.name;
    let listed = g.setting_list("members");
    let look = |m: &str, label: Option<&str>| {
        let r = app.engine.repo(m).ok()?;
        let entry = match label {
            None => m.to_string(),
            Some(l) => {
                let labels = app.engine.labels(m).ok()?;
                labels
                    .iter()
                    .any(|x| x.name == l)
                    .then(|| format!("{m}@{l}"))?
            }
        };
        Some((entry, r))
    };
    let read: Vec<String> = pkgpod_engine::read_members(g, look, |(_, r)| r)
        .into_iter()
        .map(|(entry, _)| entry)
        .collect();
    let mut out: Vec<String> = listed
        .iter()
        .filter(|m| !read.contains(m))
        .map(|m| match pkgpod_engine::group::member_entry(m) {
            (n, Some(l)) if app.engine.repo(n).is_ok() => {
                format!("{name}: its member {n} has no label {l}: it is read without it")
            }
            _ => format!("{name}: its member {m} is not there: it is read without it"),
        })
        .collect();
    let kept: Vec<&String> = listed.iter().filter(|m| read.contains(m)).collect();
    if kept.iter().zip(&read).any(|(a, b)| *a != b) {
        out.push(format!(
            "{name}: its members are read hosted and mirror ones first: {}",
            read.join(", ")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Seeded, json_file, lines, seed};
    use super::super::{Blobs, ExportOptions, export};
    use super::*;
    use crate::ops::settings::{EGRESS_PROXY, TRUSTED_PROXIES, UPSTREAM_ALLOW};
    use serde_json::json;
    use std::sync::Arc;

    fn open(dir: &Path) -> Arc<App> {
        App::open(crate::config::Config {
            data_dir: dir.to_path_buf(),
            ..Default::default()
        })
        .unwrap()
    }

    fn all() -> ExportOptions {
        ExportOptions {
            blobs: Blobs::None,
            tokens: true,
            secrets: false,
            downloads: true,
            audit: false,
            drop_protected_labels: false,
        }
    }

    /// An authenticator seed, of 20 bytes.
    const SEED: &[u8] = b"hello-seed-0123456789";

    /// An authenticator's check for the tests: 123456 with [`SEED`].
    fn double(seed: &[u8], code: &str, now: i64, _: Option<i64>) -> Option<i64> {
        (seed == SEED && code == "123456").then_some(now / 30)
    }

    /// To [`seed`]'s data, what two-step and outside sign-ins keep:
    /// alice's authenticator app (its seed sealed), a recovery code and
    /// a security key; a sign-in integration `corp` with a sealed
    /// secret, a group rule and alice's account there, which put her in
    /// team `ops`; an admin grant that may not destroy; a master token
    /// and a host token it made.
    fn seed_sign_in(app: &App) {
        let alice: i64 = app
            .db
            .read(|c| {
                c.query_row("SELECT id FROM users WHERE name = 'alice'", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        app.auth.create_team("ops", None).unwrap();
        app.auth
            .grant("tree", "user:alice", crate::auth::Role::Admin)
            .unwrap();
        let seed = app.seal_for(Bound::Seed(alice), SEED).unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO user_totp (user, seed, confirmed, last_step, created)
                     VALUES (?1, ?2, 5, 6, 4)",
                    rusqlite::params![alice, seed],
                )?;
                tx.execute_batch(
                    "INSERT INTO recovery_codes (user, hash, used)
                       SELECT id, 'aa00', NULL FROM users WHERE name = 'alice';
                     INSERT INTO webauthn_keys (user, name, credential, public_key, alg, sign_count,
                                                created)
                       SELECT id, 'key', X'0102', X'0a0b', -7, 3, 7 FROM users WHERE name = 'alice';
                     INSERT INTO idps (name, kind, config, created)
                       VALUES ('corp', 'oidc', '{\"issuer\":\"https://id.example.invalid\"}', 8);
                     INSERT INTO idp_group_rules (idp, pattern, team, role)
                       SELECT i.id, 'dev*', t.id, 'member' FROM idps i, teams t
                       WHERE i.name = 'corp' AND t.name = 'ops';
                     INSERT INTO identities (user, idp, subject, username, created)
                       SELECT u.id, i.id, 'sub-1', 'alice.a', 9 FROM users u, idps i
                       WHERE u.name = 'alice' AND i.name = 'corp';
                     INSERT INTO team_members (team, user, role, source)
                       SELECT t.id, u.id, 'member', i.id FROM teams t, users u, idps i
                       WHERE t.name = 'ops' AND u.name = 'alice' AND i.name = 'corp';
                     UPDATE grants SET destroy = 0 WHERE role = 'admin';
                     INSERT INTO tokens (user, name, hash, kind, repos, role, created)
                       SELECT id, 'fleet', zeroblob(32), 'master', '[]', 'read', 10
                       FROM users WHERE name = 'alice';
                     INSERT INTO tokens (user, name, hash, kind, parent, host, repos, role, destroy,
                                         created, used_addr)
                       SELECT user, 'fleet web1', X'0101010101010101010101010101010101010101010101010101010101010101',
                              'host', id, 'web1', '[]', 'read', 1, 11, '127.0.0.1'
                       FROM tokens WHERE name = 'fleet';",
                )
            })
            .unwrap();
        let id: i64 = app
            .db
            .read(|c| c.query_row("SELECT id FROM idps WHERE name = 'corp'", [], |r| r.get(0)))
            .unwrap();
        let secret = app.seal_for(Bound::Idp(id), b"hello-idp-secret").unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE idps SET secret = ?1 WHERE id = ?2",
                    rusqlite::params![secret, id],
                )
            })
            .unwrap();
    }

    /// Every file under `dir`, read.
    fn every_file(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    todo.push(p);
                } else {
                    out.push((p.clone(), std::fs::read(&p).unwrap()));
                }
            }
        }
        out
    }

    /// Made with `--secrets`, a dump carries the sealed secrets
    /// unsealed (its directory the owner's alone), and the import seals
    /// each with its own key, for its row there: the seed, the sign-in
    /// secret and the upstream secret open as they were, and the rest
    /// of the sign-in rows come by name.
    #[test]
    fn a_dump_with_secrets_carries_them_and_the_import_seals_them_anew() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        seed_sign_in(&old);
        let dump = d.path().join("dump");
        let opt = ExportOptions {
            secrets: true,
            ..all()
        };
        export(&old, &dump, opt, &mut |_| {}).unwrap();
        let mode = std::fs::metadata(&dump).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(!dump.join(crate::auth::seal::KEY_FILE).exists());
        assert_eq!(
            json_file(&dump.join("DUMP.json"))["options"]["secrets"],
            true
        );
        let server = json_file(&dump.join("server.json"));
        let hex = pkgpod_base::digest::hex;
        assert_eq!(server["user_totp"][0]["seed"], hex(SEED));
        assert_eq!(server["user_totp"][0]["user"], "alice");
        assert_eq!(server["idps"][0]["secret"], hex(b"hello-idp-secret"));
        let prox = json_file(&dump.join("repos/prox/repo.json"));
        assert_eq!(
            prox["upstream_secrets"][0]["secret"],
            hex(b"acme:hello-pass")
        );

        let cfg = crate::config::Config {
            data_dir: d.path().join("new"),
            ..Default::default()
        };
        let new = App::open_with_totp(cfg, double).unwrap();
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_eq!(
            (
                rep.enrolments,
                rep.enrolments_left_out,
                rep.secrets,
                rep.secrets_left_out
            ),
            (1, 0, 2, 0)
        );
        assert!(
            rep.counts()
                .contains("; 1 authenticator apps (0 left out), 2 secrets (0 left out); "),
            "{}",
            rep.counts()
        );
        // Only the trust rule is made again.
        assert_eq!(rep.remake.len(), 1, "{:?}", rep.remake);
        assert_ne!(
            std::fs::read(old.secrets_key()).unwrap(),
            std::fs::read(new.secrets_key()).unwrap()
        );

        // Sealed again, with the new key, each for its row here.
        let (alice, sealed, confirmed, last_step): (i64, Vec<u8>, i64, i64) = new
            .db
            .read(|c| {
                c.query_row(
                    "SELECT t.user, t.seed, t.confirmed, t.last_step FROM user_totp t
                     JOIN users u ON u.id = t.user WHERE u.name = 'alice'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
            })
            .unwrap();
        assert_eq!(new.open_for(Bound::Seed(alice), &sealed).unwrap(), SEED);
        assert!(new.open_for(Bound::Seed(alice + 1), &sealed).is_err());
        assert_eq!((confirmed, last_step), (5, 6));
        // Her authenticator's code signs her in, against the new key.
        let user = new.auth.user("alice").unwrap();
        assert_eq!(new.second_step(&user, "123456", "api", ""), Ok("totp"));
        let (idp, sealed): (i64, Vec<u8>) = new
            .db
            .read(|c| {
                c.query_row("SELECT id, secret FROM idps WHERE name = 'corp'", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
            })
            .unwrap();
        assert_eq!(
            new.open_for(Bound::Idp(idp), &sealed).unwrap(),
            b"hello-idp-secret"
        );
        let up = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:10/",
            pkgpod_base::addr::Use::ProxyUpstream { format: "files" },
        )
        .unwrap()
        .origin()
        .unwrap();
        let prox_id = new.engine.repo("prox").unwrap().id;
        let want = crate::auth::seal::Secret::new(
            pkgpod_engine::secrets::SecretKind::Basic,
            Some("acme"),
            "hello-pass",
        )
        .unwrap();
        assert_eq!(new.upstream_secret(prox_id, &up).unwrap(), Some(want));

        // The rest, by name; a security key found by its credential's
        // bytes.
        let q = |sql: &str| -> String {
            new.db
                .read(|c| c.query_row(sql, [], |r| r.get::<_, String>(0)))
                .unwrap()
        };
        assert_eq!(
            q("SELECT name FROM webauthn_keys WHERE credential = X'0102' AND public_key = X'0a0b'"),
            "key"
        );
        assert_eq!(q("SELECT hash FROM recovery_codes"), "aa00");
        assert_eq!(
            q(
                "SELECT x.subject || ' ' || x.username || ' ' || u.name FROM identities x
               JOIN users u ON u.id = x.user"
            ),
            "sub-1 alice.a alice"
        );
        assert_eq!(
            q(
                "SELECT r.pattern || ' ' || t.name || ' ' || r.role FROM idp_group_rules r
               JOIN teams t ON t.id = r.team"
            ),
            "dev* ops member"
        );
        assert_eq!(
            q(
                "SELECT t.name || ' ' || ifnull(i.name, '-') FROM team_members m
               JOIN teams t ON t.id = m.team LEFT JOIN idps i ON i.id = m.source
               ORDER BY t.name LIMIT 1 OFFSET 1"
            ),
            "ops corp"
        );
        assert_eq!(
            q("SELECT group_concat(role || destroy, ' ') FROM
               (SELECT role, destroy FROM grants WHERE user IS NOT NULL ORDER BY role)"),
            "admin0 read1"
        );
        assert_eq!(
            q(
                "SELECT h.host || ' ' || p.name || ' ' || h.destroy || ' ' || h.used_addr
               FROM tokens h JOIN tokens p ON p.id = h.parent WHERE h.kind = 'host'"
            ),
            "web1 fleet 1 127.0.0.1"
        );
        assert_eq!(rep.tokens, 3);
    }

    /// Made without `--secrets`, a dump holds no secret, sealed or not;
    /// the import leaves out the authenticator app (its recovery code
    /// and security key come) and says what to turn on and set again.
    #[test]
    fn a_dump_without_secrets_holds_none_and_says_what_to_set_again() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        seed_sign_in(&old);
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let hex = pkgpod_base::digest::hex;
        let sealed: Vec<Vec<u8>> = old
            .db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT seed FROM user_totp), (SELECT secret FROM idps)",
                    [],
                    |r| Ok(vec![r.get(0)?, r.get(1)?]),
                )
            })
            .unwrap();
        let words: Vec<String> = [SEED, b"hello-idp-secret", b"acme:hello-pass"]
            .iter()
            .map(|b| hex(b))
            .chain(sealed.iter().map(|b| hex(b)))
            .chain(["hello-idp-secret".into(), "hello-pass".into()])
            .collect();
        for (p, body) in every_file(&dump) {
            let body = String::from_utf8_lossy(&body);
            for w in &words {
                assert!(!body.contains(w.as_str()), "{} holds {w}", p.display());
            }
        }
        let server = json_file(&dump.join("server.json"));
        assert_eq!(server["idps"][0]["has_secret"], true);

        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(
            (
                rep.enrolments,
                rep.enrolments_left_out,
                rep.secrets,
                rep.secrets_left_out
            ),
            (0, 1, 0, 2)
        );
        assert!(
            rep.counts()
                .contains("; 0 authenticator apps (1 left out), 0 secrets (2 left out); "),
            "{}",
            rep.counts()
        );
        let said = |w: &str| rep.remake.iter().any(|m| m.contains(w));
        assert!(
            said("1 authenticator app(s) not taken in"),
            "{:?}",
            rep.remake
        );
        assert!(
            said("alice turn two-step sign-in on again"),
            "{:?}",
            rep.remake
        );
        assert!(
            said("the secret of sign-in corp is not in a dump"),
            "{:?}",
            rep.remake
        );
        assert!(
            said("pkgpod repo secret set prox basic"),
            "{:?}",
            rep.remake
        );
        let n = |sql: &str| -> i64 { new.db.read(|c| c.query_row(sql, [], |r| r.get(0))).unwrap() };
        assert_eq!(n("SELECT count(*) FROM user_totp"), 0);
        assert_eq!(n("SELECT count(*) FROM recovery_codes"), 1);
        assert_eq!(n("SELECT count(*) FROM webauthn_keys"), 1);
        assert_eq!(n("SELECT count(*) FROM idps WHERE secret IS NULL"), 1);
        assert_eq!(n("SELECT count(*) FROM identities"), 1);
    }

    /// A dump with a sealed secret that does not open (its key gone) is
    /// not made with `--secrets`: nothing is left out unsaid.
    #[test]
    fn a_dump_with_secrets_stops_at_one_that_does_not_open() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        old.auth
            .create_user("alice", "a long password", false)
            .unwrap();
        let alice: i64 = old
            .db
            .read(|c| {
                c.query_row("SELECT id FROM users WHERE name = 'alice'", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        let seed = old.seal_for(Bound::Seed(alice), SEED).unwrap();
        old.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO user_totp (user, seed, created) VALUES (?1, ?2, 1)",
                    rusqlite::params![alice, seed],
                )
            })
            .unwrap();
        let key = old.secrets_key();
        drop(old);
        std::fs::remove_file(&key).unwrap();
        let old = super::super::tests::app(d.path());
        let opt = ExportOptions {
            secrets: true,
            ..all()
        };
        let err = export(&old, &d.path().join("dump"), opt, &mut |_| {})
            .unwrap_err()
            .to_string();
        assert!(err.contains("alice's authenticator seed"), "{err}");
        // Without --secrets it is made, the enrolment left out.
        export(&old, &d.path().join("bare"), all(), &mut |_| {}).unwrap();
    }

    /// A dump of the build before sign-in integrations (no source of a
    /// member, no destroy of a grant or a token, no sign-in rows) is
    /// taken in: members by hand, admin grants that may destroy, tokens
    /// that may not.
    #[test]
    fn an_older_dump_without_the_sign_in_rows_is_taken_in() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        old.auth
            .grant("tree", "user:alice", crate::auth::Role::Admin)
            .unwrap();
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let p = dump.join("server.json");
        let mut server = json_file(&p);
        for k in [
            "idps",
            "idp_group_rules",
            "identities",
            "user_totp",
            "recovery_codes",
            "webauthn_keys",
        ] {
            server.as_object_mut().unwrap().remove(k);
        }
        for (table, cols) in [
            ("team_members", &["source"][..]),
            ("grants", &["destroy"][..]),
            ("tokens", &["destroy", "parent", "host", "used_addr"][..]),
        ] {
            for r in server[table].as_array_mut().unwrap() {
                for c in cols {
                    assert!(
                        r.as_object_mut().unwrap().remove(*c).is_some(),
                        "{table} {c}"
                    );
                }
            }
        }
        std::fs::write(&p, serde_json::to_vec(&server).unwrap()).unwrap();
        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_eq!((rep.enrolments_left_out, rep.secrets_left_out), (0, 1));
        let n = |sql: &str| -> i64 { new.db.read(|c| c.query_row(sql, [], |r| r.get(0))).unwrap() };
        assert_eq!(n("SELECT count(*) FROM grants WHERE destroy != 1"), 0);
        assert_eq!(n("SELECT count(*) FROM grants WHERE role = 'admin'"), 1);
        assert_eq!(
            n("SELECT count(*) FROM team_members WHERE source IS NOT NULL"),
            0
        );
        assert_eq!(n("SELECT count(*) FROM tokens WHERE destroy = 0"), 1);
    }

    /// Exported, taken in elsewhere and exported again, the data is the
    /// same: the server's rows, the trees with their times, the cache.
    #[test]
    fn a_dump_taken_in_is_the_data_exported() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let Seeded { slow, cached } = seed(&old, d.path());
        let one = d.path().join("one");
        export(&old, &one, all(), &mut |_| {}).unwrap();

        // The new data: main is its own (blobs come from the old main's
        // store), slow is taken over where it is.
        let new_dir = d.path().join("new");
        let new = open(&new_dir);
        assert!(new_dir.join("admin-password").exists());
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &one, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        let tree = rep.repos.iter().find(|r| r.name == "tree").unwrap();
        assert_eq!(tree.same_root, Some(true));
        assert_eq!((tree.present, tree.linked, tree.copied), (3, 0, 0));
        // A grant on a repository is on the one of its name here.
        let on_tree: Option<i64> = new
            .db
            .read(|c| {
                c.query_row("SELECT repo FROM grants WHERE team IS NOT NULL", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(on_tree, Some(new.engine.repo("tree").unwrap().id));
        let prox = rep.repos.iter().find(|r| r.name == "prox").unwrap();
        assert_eq!(
            (prox.cache_rows, prox.linked, prox.cache_skipped),
            (2, 1, 0)
        );
        // The first admin of the new data is the old one now.
        assert!(!new_dir.join("admin-password").exists());
        assert_eq!(rep.remake.len(), 2, "{:?}", rep.remake);
        assert_eq!(
            rep.remake[0],
            "pkgpod trust create ci --issuer https://issuer.example.invalid --audience aud \
             --claim ref=main --repos tree --expires 15m"
        );
        // The token, taken in.
        assert_eq!(rep.tokens, 1);
        // What was taken in is the new data's first audit row: by the
        // host, of the server, with the counts the import gives.
        let audit = new.auth.audit_log(10).unwrap();
        assert_eq!(audit.len(), 1, "{audit:?}");
        let row = &audit[0];
        assert_eq!(
            (&row["actor"], &row["action"], &row["kind"], &row["target"]),
            (
                &json!("host"),
                &json!("admin import"),
                &json!("server"),
                &json!("")
            ),
            "{row}"
        );
        assert_eq!(row["detail"], rep.counts(), "{row}");
        let n = rep.repos.len();
        let said = format!("{n} repositories taken in, 0 not; ");
        assert!(rep.counts().starts_with(&said), "{}", rep.counts());
        let users = format!("; {} users, ", rep.users);
        assert!(
            rep.users > 0 && rep.counts().contains(&users),
            "{}",
            rep.counts()
        );
        assert!(
            rep.counts().contains(", 1 API tokens, "),
            "{}",
            rep.counts()
        );
        assert!(
            rep.counts().ends_with("; 0 problems, 0 warnings"),
            "{}",
            rep.counts()
        );
        // The proxy's upstream secret is set again: none was taken in.
        assert_eq!(
            rep.remake[1],
            "pkgpod repo secret set prox basic --user USER --origin http://127.0.0.1:10 \
             (its upstream secret is not in a dump made without --secrets)"
        );
        let prox_id = new.engine.repo("prox").unwrap().id;
        assert!(new.engine.upstream_secrets(prox_id).unwrap().is_empty());
        assert!(Store::new(new_dir.join("storages/main/store")).has(&cached));
        assert_eq!(
            new.engine.storages().unwrap(),
            vec![
                ("main".to_string(), new_dir.join("storages/main")),
                ("slow".to_string(), slow.clone()),
            ]
        );

        // Storage slow, taken over in place, adopted: else it is offline,
        // and no dump is made.
        new.engine.adopt_storage("slow").unwrap();
        let two = d.path().join("two");
        export(&new, &two, all(), &mut |_| {}).unwrap();
        let (a, b) = (
            json_file(&one.join("server.json")),
            json_file(&two.join("server.json")),
        );
        for k in [
            "users",
            "teams",
            "team_members",
            "grants",
            "webhooks",
            "host_pages",
            "settings",
            "listeners",
            "badge_tokens",
            "keys",
            "tokens",
        ] {
            assert_eq!(a[k], b[k], "{k}");
        }
        // Made again, not taken in.
        assert_eq!(b["trust_rules"], json!([]));
        assert_eq!(
            lines(&one.join("downloads.jsonl")),
            lines(&two.join("downloads.jsonl"))
        );
        for f in ["repos/tree/tree.jsonl", "repos/prox/cache.jsonl"] {
            assert_eq!(lines(&one.join(f)), lines(&two.join(f)), "{f}");
        }
        let (a, b) = (
            json_file(&one.join("repos/tree/repo.json")),
            json_file(&two.join("repos/tree/repo.json")),
        );
        for k in ["format", "kind", "storage", "settings", "created"] {
            assert_eq!(a[k], b[k], "{k}");
        }
        assert_eq!(a["current"]["root"], b["current"]["root"]);
        let (pa, pb) = (
            json_file(&one.join("repos/prox/repo.json")),
            json_file(&two.join("repos/prox/repo.json")),
        );
        for k in ["settings", "upstream_gen"] {
            assert_eq!(pa[k], pb[k], "prox {k}");
        }
        assert_eq!(pb["upstream_gen"], json!(1));
        // Its address trusted, as every one an import takes in.
        assert!(new.engine.addr_trusted(prox_id).unwrap());
        // The rows' fetches are as they were (the lines compared above),
        // and one sent now is later.
        let last = lines(&two.join("repos/prox/cache.jsonl"))
            .iter()
            .filter_map(|l| l["seq"].as_i64())
            .max()
            .unwrap();
        assert!(new.engine.next_seq() > last);
        let label = |r: &Value| {
            r["labels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| {
                    let f = |k: &str| l[k].clone();
                    (
                        f("name"),
                        f("note"),
                        f("actor"),
                        f("protected"),
                        f("kind"),
                        f("created"),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(label(&a), label(&b));
        assert!(
            b["current"]["summary"]
                .as_str()
                .unwrap()
                .contains("(was version 4)")
        );
        // An import's version, marked a dump's: the one it was, and
        // where that came from; what its checks found.
        assert_eq!(
            b["current"]["origin"],
            json!({"kind": "import", "dump": true, "version": 4, "was": {"kind": "change"}})
        );
        assert_eq!(b["current"]["checks"], a["current"]["checks"]);
        // The paths of the tree that held each blob, as of the version
        // the import made.
        let seq = b["current"]["seq"].as_i64().unwrap();
        let seen: Vec<(String, String, i64)> = new
            .engine
            .seen(&Digest::of(b"hello"))
            .unwrap()
            .into_iter()
            .map(|s| (s.repo, s.path, s.version))
            .collect();
        assert_eq!(seen, [("tree".to_string(), "a/b/c.txt".to_string(), seq)]);
        // The rolling label follows the import's next version.
        let r = new.engine.repo("tree").unwrap();
        new.engine
            .change(&r, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"more")?;
                e.put("more.txt", Entry::blob(sha, size, Value::Null))?;
                Ok("put more.txt".into())
            })
            .unwrap();
        let edge = new.engine.resolve("tree", "edge").unwrap().seq;
        assert_eq!(edge, seq + 1);
        let keys = |p: &Path| json_file(&p.join("server.json"))["keys"].clone();
        assert_eq!(keys(&one), keys(&two));
        assert_eq!(
            std::fs::read(one.join("rsa/server.secret")).unwrap(),
            new.keys.url_secret().unwrap()
        );
    }

    /// The API tokens of a dump made with --tokens are taken in after
    /// the repositories: each works with its secret as before, for its
    /// user, with its entries (a prefix entry as it was) and its times;
    /// an expired one stays expired. An entry of a repository not taken
    /// in, or one this build refuses, is dropped; a token left with
    /// none, one of a kind this build does not take (a trust rule's,
    /// which no dump carries), one of a user not in the dump and one of
    /// a hash here already are left out. Each is said.
    #[test]
    fn dump_tokens_are_taken_in_and_work_with_their_secrets() {
        use crate::auth::{Role, TokenKind};
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        let make = |name: &str, repos: &[&str], role, expires| {
            let repos: Vec<String> = repos.iter().map(|r| r.to_string()).collect();
            let (secret, _) = old
                .auth
                .create_token("alice", name, &repos, role, expires, TokenKind::User)
                .unwrap();
            secret
        };
        let pre = make("pre", &["tree:monthly/", "prox"], Role::Write, None);
        let late = make("late", &["tree"], Role::Read, Some(1));
        let one = d.path().join("one");
        export(&old, &one, all(), &mut |_| {}).unwrap();
        // Rows of a token of each case left: the seed's token (laptop)
        // with another name, user, kind, entries or hash.
        let sj = one.join("server.json");
        let mut server = json_file(&sj);
        let laptop = server["tokens"][0].clone();
        assert_eq!(laptop["name"], "laptop");
        let row = |name: &str, user: &str, kind: &str, repos: &str, hash: &str| {
            let mut r = laptop.clone();
            for (k, v) in [
                ("name", name),
                ("user", user),
                ("kind", kind),
                ("repos", repos),
                ("hash", hash),
            ] {
                r[k] = v.into();
            }
            r
        };
        let h = |c: &str| c.repeat(64);
        let more = [
            row(
                "part",
                "alice",
                "user",
                r#"["tree","gone","tree"]"#,
                &h("a"),
            ),
            row("gone", "alice", "user", r#"["gone:monthly/"]"#, &h("b")),
            row("bad", "alice", "user", r#"["tree:../x"]"#, &h("c")),
            row("x", "bob", "user", "[]", &h("d")),
            row("ci", "alice", "trust", r#"["tree"]"#, &h("e")),
            row(
                "again",
                "alice",
                "login",
                "[]",
                laptop["hash"].as_str().unwrap(),
            ),
        ];
        server["tokens"].as_array_mut().unwrap().extend(more);
        std::fs::write(&sj, serde_json::to_vec(&server).unwrap()).unwrap();

        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &one, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(rep.tokens, 4, "laptop, pre, late, part");
        let w = &rep.warnings;
        assert_eq!(w.len(), 6, "{w:?}");
        assert_eq!(
            w[0],
            "API token part of alice drops entry gone: its repository was not taken in"
        );
        assert_eq!(
            w[1],
            "API token gone of alice is left out: none of its entries is left \
             (gone:monthly/: its repository was not taken in)"
        );
        assert!(
            w[2].starts_with(
                "API token bad of alice is left out: none of its entries is left (tree:../x: "
            ) && !w[2].contains("tree:../x: tree:../x"),
            "{w:?}"
        );
        assert_eq!(
            w[3],
            "API token x of bob is left out: its user bob is not in the dump"
        );
        assert_eq!(
            w[4],
            "API token ci of alice is left out: its kind trust is not one this pkgpod knows"
        );
        assert_eq!(
            w[5],
            "API token again of alice is left out: a token of its hash is here already"
        );
        assert!(
            !rep.remake.iter().any(|m| m.contains("API token")),
            "{:?}",
            rep.remake
        );

        // As they were, times too (before a use sets one).
        let rows = |a: &App| {
            let mut v: Vec<_> = a
                .auth
                .tokens(Some("alice"))
                .unwrap()
                .into_iter()
                .map(|t| {
                    (
                        t.name, t.kind, t.repos, t.role, t.expires, t.created, t.used,
                    )
                })
                .collect();
            v.sort();
            v
        };
        let mut was = rows(&old);
        was.push((
            "part".into(),
            "user".into(),
            vec!["tree".into()],
            Role::Read,
            None,
            laptop["created"].as_i64().unwrap(),
            None,
        ));
        was.sort();
        assert_eq!(rows(&new), was);
        // Each works with its secret, its entries as they were; the
        // expired one does not.
        let c = new.auth.token(&pre).expect("pre works");
        let scope = c.scope.as_ref().unwrap();
        assert_eq!(scope.repos, ["tree:monthly/", "prox"]);
        assert_eq!(scope.role, Role::Write);
        assert_eq!(c.fence("tree").unwrap().prefixes(), ["monthly/"]);
        assert!(new.auth.token(&late).is_none(), "late has expired");
    }

    /// A team's admins, a protected label and a template hook come
    /// back as they were, exported again the same.
    #[test]
    fn schema_a_dump_keeps_team_admins_protected_labels_and_templates() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        old.engine.set_label_protected("tree", "now", true).unwrap();
        old.db
            .write(|tx| {
                tx.execute_batch(
                    "UPDATE team_members SET role = 'admin';
                     INSERT INTO webhooks (name, url, kind, secret, events, repos, active,
                                           template, content_type, created)
                       VALUES ('chat', 'https://chat.example.invalid/in', 'template', '', '*',
                               '*', 1, '{\"text\": \"{{event}} {{repo}}\"}',
                               'application/json', 3);",
                )
            })
            .unwrap();
        let one = d.path().join("one");
        export(&old, &one, all(), &mut |_| {}).unwrap();
        let s = json_file(&one.join("server.json"));
        assert_eq!(s["team_members"][0]["role"], "admin");
        let r = json_file(&one.join("repos/tree/repo.json"));
        assert_eq!(
            (&r["labels"][1]["name"], &r["labels"][1]["protected"]),
            (&json!("now"), &json!(true))
        );

        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &one, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        let got: (String, bool, String, String) = new
            .db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT role FROM team_members),
                            (SELECT l.protected FROM labels l JOIN repos r ON r.id = l.repo
                             WHERE r.name = 'tree' AND l.name = 'now'),
                            w.template, w.content_type
                     FROM webhooks w WHERE w.name = 'chat'",
                    [],
                    |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
                )
            })
            .unwrap();
        assert_eq!(
            got,
            (
                "admin".to_string(),
                true,
                "{\"text\": \"{{event}} {{repo}}\"}".to_string(),
                "application/json".to_string()
            )
        );
        // Storage slow, taken over in place, adopted: else it is offline,
        // and no dump is made.
        new.engine.adopt_storage("slow").unwrap();
        let two = d.path().join("two");
        export(&new, &two, all(), &mut |_| {}).unwrap();
        let (a, b) = (
            json_file(&one.join("server.json")),
            json_file(&two.join("server.json")),
        );
        assert_eq!(a["team_members"], b["team_members"]);
        assert_eq!(a["webhooks"], b["webhooks"]);
        assert_eq!(
            json_file(&two.join("repos/tree/repo.json"))["labels"][1]["protected"],
            true
        );
    }

    #[test]
    fn an_import_goes_into_new_data_only() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        // Not over data that has repositories.
        let e = import(&old, &dump, &ImportOptions::default(), &mut |_| {}).unwrap_err();
        assert!(e.to_string().contains("new data directory"), "{e}");
        // Not main elsewhere, nor a storage the dump does not have.
        let new = open(&d.path().join("new"));
        for (name, why) in [("main", "stays"), ("nope", "no storage nope")] {
            let opt = ImportOptions {
                storages: vec![(name.into(), d.path().join("x"))],
                ..Default::default()
            };
            let e = import(&new, &dump, &opt, &mut |_| {}).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
        }
        // A storage that was inside the old data directory must be
        // given its place.
        old.engine
            .set_storage("inside", &d.path().join("data/inside"), false)
            .unwrap();
        let dump2 = d.path().join("dump2");
        export(&old, &dump2, all(), &mut |_| {}).unwrap();
        let e = import(&new, &dump2, &ImportOptions::default(), &mut |_| {}).unwrap_err();
        assert!(e.to_string().contains("--storage inside=PATH"), "{e}");
    }

    /// The settings' list ties the API and a dump: every setting the API
    /// sets, set through it to a value not its default, is shown as set
    /// and nothing else is; every one a dump carries (the default
    /// signing key's and its rotation too) is taken in as it was and
    /// shown so. A setting added to the list needs its value here.
    #[test]
    fn settings_every_one_goes_through_the_api_and_a_dump() {
        use crate::api::{Who, settings_get, settings_patch};
        use crate::ops::settings::{Change, Kind, LIST, api};
        use axum::Json;
        use axum::extract::{Query, State};
        let set = json!({
            "downloads_days": 400,
            "syncs_per_storage": 3,
            "jobs_days": 30,
            "audit_days": 400,
            "schedules_paused": true,
            "console_url": "https://pkg.example.org",
            "public_pages": "console",
            "ci_action": "acme/pkgpod@v1",
            "upstream_allow": ["mirror.lan", "10.20.0.0/16"],
            "egress_proxy": "http://proxy.example.org:3128/",
            "trusted_proxies": ["192.0.2.7"],
            "two_factor": "admins",
            "disk_warn_percent": 0,
            "disk_refuse_percent": 0,
            "max_requests": 1000,
            "scrub_days": 7,
            "backup_dir": "/srv/backups",
            "storage_cache": ["main=/srv/cache/acme:5"],
            // Lane c (P10b).
            "device_login": true,
            "token_idle_days": 400,
            // Lane d (P10b).
            "quota_default_mib": 5,
            // Lane k (P12a).
            "brand_name": "Packages here",
            "brand_accent": "teal",
        });
        let mut named: Vec<&str> = set
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut listed: Vec<&str> = api().map(|s| s.name).collect();
        named.sort_unstable();
        listed.sort_unstable();
        assert_eq!(named, listed);
        for s in api() {
            let v = &set[s.name];
            let default = match s.kind {
                Kind::Count { default, .. } => json!(default),
                Kind::Flag => json!(false),
                Kind::Text(_) => Value::Null,
                Kind::Items(_) => json!([]),
            };
            assert_ne!(v, &default, "{}: its default", s.name);
        }

        let admin = |app: &App| {
            let user = app.auth.users().unwrap().into_iter().find(|u| u.admin);
            Who(crate::auth::Caller { user, scope: None })
        };
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        for k in ["main", "next"] {
            old.keys
                .generate(k, "Test <test@example.invalid>", false)
                .unwrap();
        }
        old.keys.rotate("main", "next", 30).unwrap();
        // Lane k (P12a): a logo, set by its call.
        let svg = b"<svg xmlns='http://www.w3.org/2000/svg'/>";
        crate::ops::brand::set_logo(&old, &admin(&old).0, svg).unwrap();
        // The import blocks on a runtime of its own.
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Fewer days kept are asked first (lane d, P10b).
        let patch = |confirm| {
            let req = Change::of(set.clone()).unwrap();
            let q = crate::destroy::ConfirmQ { confirm };
            settings_patch(State(old.clone()), admin(&old), Query(q), Json(req))
        };
        let id = match rt.block_on(patch(None)) {
            Err(crate::Error::ConfirmRequired { confirm, .. }) => confirm,
            other => panic!("{:?}", other.map(|j| j.0)),
        };
        let Json(v) = rt.block_on(patch(Some(id))).unwrap();
        assert_eq!(v, set);

        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &ImportOptions::default(), &mut |_| {}).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        let stored = |app: &App, name| crate::auth::keys::get_setting(&app.db, name).unwrap();
        for s in LIST.iter().filter(|s| s.dump) {
            let was = stored(&old, s.name);
            assert!(was.is_some(), "{}: not set", s.name);
            assert_eq!(stored(&new, s.name), was, "{}", s.name);
        }
        let get = settings_get(State(new.clone()), admin(&new));
        let Json(v) = rt.block_on(get).unwrap();
        assert_eq!(v, set);
    }

    /// What fetches may reach, and the proxies trusted to say a login's
    /// address, come over read again by this build: a value it refuses
    /// is left out, and said in the setting's own words; one it reads
    /// is stored as it would store it.
    #[test]
    fn egress_settings_of_a_dump_are_read_again() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let set = |n, v| crate::auth::keys::set_setting(&old.db, n, Some(v)).unwrap();
        // As a build that read them stored them.
        set(UPSTREAM_ALLOW.name, "mirror.lan, 10.0.0.1/8");
        set(EGRESS_PROXY.name, "HTTP://Proxy.Example.org:3128");
        set(TRUSTED_PROXIES.name, " 192.0.2.7/32,, ::ffff:192.0.2.8 ");
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &ImportOptions::default(), &mut |_| {}).unwrap();
        let said: Vec<&String> = rep
            .warnings
            .iter()
            .filter(|w| w.contains("setting"))
            .collect();
        assert_eq!(
            said,
            [
                "\"10.0.0.1/8\" in upstream_allow: the address has bits set past the prefix; \
              the setting is left out"
            ],
            "{:?}",
            rep.warnings
        );
        let get = |n| crate::auth::keys::get_setting(&new.db, n).unwrap();
        assert_eq!(get(UPSTREAM_ALLOW.name), None);
        assert_eq!(
            get(EGRESS_PROXY.name).as_deref(),
            Some("http://proxy.example.org:3128/")
        );
        assert_eq!(
            get(TRUSTED_PROXIES.name).as_deref(),
            Some("192.0.2.7, 192.0.2.8")
        );
        assert_eq!(
            new.auth.trusted_proxies().items(),
            ["192.0.2.7", "192.0.2.8"]
        );
        // One this build refuses.
        set(TRUSTED_PROXIES.name, "192.0.2.7/24");
        let dump = d.path().join("dump2");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let new = open(&d.path().join("new2"));
        let rep = import(&new, &dump, &ImportOptions::default(), &mut |_| {}).unwrap();
        let said = "\"192.0.2.7/24\" in trusted_proxies: the address has bits set past the prefix; \
                    the setting is left out";
        assert!(rep.warnings.iter().any(|w| w == said), "{:?}", rep.warnings);
        assert_eq!(
            crate::auth::keys::get_setting(&new.db, TRUSTED_PROXIES.name).unwrap(),
            None
        );
    }

    /// Each repository's visibility goes into its repo.json and comes
    /// back as it was: a public one, an internal one, and a private one
    /// (the default, written out as such).
    #[test]
    fn visibility_surface_a_dump_carries_each_repository_s_visibility() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        let n = NewRepo {
            name: "plain".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        old.engine.create_repo(n, "test").unwrap();
        let one = d.path().join("one");
        export(&old, &one, all(), &mut |_| {}).unwrap();
        let want = [
            ("tree", "public"),
            ("prox", "internal"),
            ("plain", "private"),
        ];
        for (r, vis) in want {
            let j = json_file(&one.join(format!("repos/{r}/repo.json")));
            assert_eq!(j["settings"]["visibility"], vis, "{r}");
        }
        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &one, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        for (r, vis) in want {
            let info = new.engine.repo(r).unwrap();
            assert_eq!(pkgpod_proto::Visibility::of(&info).as_str(), vis, "{r}");
        }
    }

    /// The build before the schema baseline wrote `"public": true` or
    /// `false`, not `visibility`: taken as public or private, said once
    /// a repository; a `visibility` given is kept, and "public" beside
    /// it is left for the settings' check to refuse.
    #[test]
    fn visibility_surface_a_dump_s_public_setting_is_its_visibility() {
        let mut w = Vec::new();
        for (public, vis) in [(true, "public"), (false, "private")] {
            let r = json!({"settings": {"public": public, "urls": []}});
            let s = repo_settings("hello", &r, &mut w);
            assert_eq!(s, json!({"visibility": vis, "urls": []}));
        }
        assert_eq!(
            w,
            [
                "hello: setting public true taken as visibility public",
                "hello: setting public false taken as visibility private",
            ]
        );
        w.clear();
        let r = json!({"settings": {"public": true, "visibility": "internal"}});
        assert_eq!(repo_settings("acme", &r, &mut w), r["settings"]);
        let r = json!({"settings": {"visibility": "internal"}});
        assert_eq!(repo_settings("acme", &r, &mut w), r["settings"]);
        assert_eq!(repo_settings("acme", &json!({}), &mut w), Value::Null);
        assert!(w.is_empty(), "{w:?}");
    }

    /// A dump the last build before the schema baseline made (the bridge
    /// build, from data of every kind but keys) is taken in whole by
    /// this one: kept in the repository, so that every edit of the
    /// baseline still takes in what the old servers export.
    #[test]
    fn a_dump_of_the_build_before_the_baseline_is_taken_in() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/bridge-dump");
        let made_by = json_file(&fixture.join("DUMP.json"))["made_by"].clone();
        assert!(made_by.as_str().unwrap().contains("cfa57e1"), "{made_by}");
        let d = tempfile::tempdir().unwrap();
        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            storages: vec![("hdd".into(), d.path().join("hdd"))],
            ..Default::default()
        };
        let rep = import(&new, &fixture, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        // The markers it kept among its settings, which the new data
        // makes for itself; each repository's "public", its visibility.
        let mut said: Vec<String> = [
            "downloads_since",
            "listeners_initialized",
            "webhooks.cursor",
        ]
        .iter()
        .map(|n| format!("setting {n} is not one this pkgpod knows: left out"))
        .collect();
        for r in ["cloud", "files", "py"] {
            said.push(format!(
                "{r}: setting public true taken as visibility public"
            ));
            if r == "files" {
                said.push(
                    "files: setting overwrite false left out: replace says who replaces a file"
                        .into(),
                );
            }
        }
        assert_eq!(rep.warnings, said);
        let names: Vec<&str> = rep.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["cloud", "files", "py"]);
        for r in names {
            let j = json_file(&fixture.join(format!("repos/{r}/repo.json")));
            assert_eq!(j["settings"]["public"], true, "{r}: as the bridge wrote it");
            let info = new.engine.repo(r).unwrap();
            assert_eq!(
                pkgpod_proto::Visibility::of(&info).as_str(),
                "public",
                "{r}"
            );
            assert!(info.settings.get("public").is_none(), "{r}");
        }
        for r in &rep.repos {
            if r.kind == "hosted" {
                assert_eq!(r.same_root, Some(true), "{}", r.name);
            }
        }
        let py = rep.repos.iter().find(|r| r.name == "py").unwrap();
        // The wheel and its metadata file, which only the entry names.
        assert_eq!((py.entries, py.linked + py.copied), (1, 2));
        assert!(
            rep.remake[0].starts_with("pkgpod trust create publish "),
            "{:?}",
            rep.remake
        );
        assert!(
            rep.remake[1].starts_with("2 API token(s)"),
            "{:?}",
            rep.remake
        );
        // People and rights by name; a password that still logs in.
        assert!(
            new.auth
                .login("alice", "fixture password 1", "api", "")
                .is_ok()
        );
        let grants = new.auth.grants(None).unwrap();
        assert_eq!(grants.len(), 2, "{grants:?}");
        assert_eq!(
            crate::serving::stats::days_kept(&new),
            30,
            "settings taken in"
        );
        // When files came in, the label, the pin.
        let lines = super::super::tests::lines(&fixture.join("repos/files/tree.jsonl"));
        let rows = new.engine.catalog_rows("files").unwrap();
        for l in lines.iter().filter(|l| l.contains_key("added")) {
            let row = rows.iter().find(|r| r.path == l["p"]).unwrap();
            assert_eq!(json!(row.added), l["added"], "{}", row.path);
        }
        assert!(new.engine.resolve("files", "stable").is_ok());
        // What the build before them had not: its defaults.
        let defaults: (String, bool, String, String) = new
            .db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT role FROM team_members),
                            (SELECT protected FROM labels WHERE name = 'stable'),
                            w.template, w.content_type
                     FROM webhooks w WHERE w.name = 'hook'",
                    [],
                    |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
                )
            })
            .unwrap();
        assert_eq!(
            defaults,
            ("member".into(), false, String::new(), String::new())
        );
        assert!(
            new.engine
                .cache_get("cloud", "b.img")
                .unwrap()
                .unwrap()
                .pinned
        );
    }

    /// A repository whose blobs are nowhere is not taken in, and the rest
    /// are.
    #[test]
    fn a_repository_without_its_blobs_is_left_out_whole() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let Seeded { slow, .. } = seed(&old, d.path());
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let new = open(&d.path().join("new"));
        // slow is put elsewhere, with no blobs; main's are not given.
        let opt = ImportOptions {
            storages: vec![("slow".into(), d.path().join("slow2"))],
            ..Default::default()
        };
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert_eq!(rep.failed.len(), 1, "{:?}", rep.failed);
        assert_eq!(rep.failed[0].0, "tree");
        // The dump holds none: the old stores are needed.
        let why = &rep.failed[0].1;
        assert!(why.contains("this dump holds no blobs"), "{why}");
        assert!(why.ends_with("name the old server's stores with --blobs-from (a storage's store/, as <old data directory>/storages/main/store)"), "{why}");
        assert!(new.engine.repo("tree").is_err());
        // Its grant left out with it, said; the one on every repository
        // taken in.
        let grants = new.auth.grants(None).unwrap();
        let on: Vec<&str> = grants.iter().map(|g| g.repo.as_str()).collect();
        assert_eq!(on, ["*"], "{grants:?}");
        let said = "the grant on tree to team:dev is left out: tree was not taken in";
        assert!(rep.warnings.iter().any(|w| w == said), "{:?}", rep.warnings);
        // The proxy is there, its row without a blob left out.
        let prox = rep.repos.iter().find(|r| r.name == "prox").unwrap();
        assert_eq!((prox.cache_rows, prox.cache_skipped), (1, 1));
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        assert!(slow.join("store").is_dir());
    }

    /// A blob of a storage taken over in place that a check marked
    /// damaged is not taken as there: the import writes a good copy over
    /// it (from the dump here), its mark dropped. A copy marked damaged
    /// is no good copy: with no other, the repository is left out.
    #[test]
    fn scrub_an_import_replaces_a_blob_marked_damaged() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let Seeded { slow, .. } = seed(&old, d.path());
        let dump = d.path().join("dump");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            ..all()
        };
        export(&old, &dump, opt, &mut |_| {}).unwrap();
        let store = Store::new(slow.join("store"));
        let sha = Digest::of(b"hello");
        std::fs::write(store.path(&sha), b"HELLO").unwrap();
        store.mark_damaged(&sha).unwrap();
        let dumped = Store::new(dump.join("blobs"));
        dumped.mark_damaged(&sha).unwrap();
        let opt = ImportOptions {
            blobs_from: vec![slow.join("store")],
            ..Default::default()
        };
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        let said = format!(
            "blob {sha} of a/b/c.txt is marked damaged by a check in its store, and not in the dump or in the stores given (--blobs-from)"
        );
        assert_eq!(rep.failed, [("tree".to_string(), said)]);
        assert_eq!(store.read(&sha).unwrap(), b"HELLO");

        dumped.unmark(&sha).unwrap();
        let new = open(&d.path().join("new2"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        let tree = rep.repos.iter().find(|r| r.name == "tree").unwrap();
        assert_eq!(tree.copied, 1, "{tree:?}");
        assert_eq!(store.read(&sha).unwrap(), b"hello");
        assert!(!store.damaged(&sha));
    }

    /// A storage taken over in place holds the old server's mark: the
    /// import names it as the server will find it as it starts, offline
    /// until adopted, with the command that adopts it, and checks what
    /// it took in there. One put where nothing was is the new data's.
    #[test]
    fn dump_names_an_import_says_which_storages_it_left_offline() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let Seeded { slow, .. } = seed(&old, d.path());
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let main = d.path().join("data/storages/main/store");
        let opt = ImportOptions {
            blobs_from: vec![main.clone()],
            ..Default::default()
        };
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.problems.is_empty(), "{:?}", rep.problems);
        let said: Vec<String> = rep.offline.iter().map(|o| o.said()).collect();
        assert_eq!(
            said,
            [format!(
                "storage slow ({}) is offline: its directory holds another storage's mark; \
                 if the files are this storage's, adopt them (pkgpod storage adopt slow); \
                 else set it where its files are",
                slow.display()
            )]
        );
        assert_eq!(rep.offline[0].repos, 1);
        assert!(new.engine.adopt_storage("slow").unwrap().is_some());
        assert!(new.engine.marks_lost().unwrap().is_empty());

        // Put in a directory not there, its blobs copied in: marked.
        let opt = ImportOptions {
            blobs_from: vec![main, slow.join("store")],
            storages: vec![("slow".into(), d.path().join("slow2"))],
            ..Default::default()
        };
        let new = open(&d.path().join("new2"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.offline.is_empty(), "{:?}", rep.offline);
    }

    /// Every address a dump takes in is a server admin's: trusted,
    /// whether the old server trusted it or not (a dump does not say),
    /// and in its normal form (a webhook's too).
    /// The repositories fetching from an internal network that
    /// upstream_allow does not list are named.
    #[test]
    fn import_addr_dump_addresses_are_trusted_and_internal_ones_named() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        // Set by others than a server admin: not trusted there.
        for (name, source) in [
            ("inside", "rsync://127.0.0.1/up/"),
            ("listed", "http://10.20.0.5/files/"),
        ] {
            let n = NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Mirror,
                storage: None,
                settings: json!({ "source": source }),
            };
            old.engine.create_repo(n, "test").unwrap();
        }
        old.db
            .write(|tx| {
                tx.execute_batch(
                    "INSERT INTO webhooks (name, url, kind, secret, events, repos, active, created)
                       VALUES ('loud', 'HTTPS://Hooks.Example.invalid:443/y', 'json', '', '*', '*', 1, 2);",
                )
            })
            .unwrap();
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        for r in new.engine.repos().unwrap() {
            assert!(new.engine.addr_trusted(r.id).unwrap(), "{}", r.name);
        }
        assert_eq!(
            rep.internal,
            [
                "inside: source rsync://127.0.0.1/up/",
                "prox: upstream http://127.0.0.1:10/"
            ]
        );
        let url: String = new
            .db
            .read(|c| {
                c.query_row("SELECT url FROM webhooks WHERE name = 'loud'", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(url, "https://hooks.example.invalid/y");
    }

    /// A mirror's last good sync goes over with it (its jobs do not), so
    /// the tree it serves there is not taken for one never synced.
    #[test]
    fn dump_carries_a_mirror_s_last_good_sync() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        let n = NewRepo {
            name: "fm".into(),
            format: "files".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({ "source": "http://files.example.invalid/" }),
        };
        let fm = old.engine.create_repo(n, "test").unwrap();
        let report = json!({"measure": {"tree_bytes": 5}});
        crate::serving::mirrors::keep_synced(&old, &fm, 1_764_838_800, "1 file", &report);
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let want = json!({"at": 1_764_838_800, "summary": "1 file", "bytes": 5});
        assert_eq!(json_file(&dump.join("repos/fm/repo.json"))["synced"], want);
        assert!(json_file(&dump.join("repos/tree/repo.json"))["synced"].is_null());
        let new = open(&d.path().join("new"));
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        let id = new.engine.repo("fm").unwrap().id;
        let kept: Value = serde_json::from_str(&new.engine.synced(id).unwrap().unwrap()).unwrap();
        assert_eq!(kept, want);
        let tree = new.engine.repo("tree").unwrap().id;
        assert_eq!(new.engine.synced(tree).unwrap(), None);
    }

    /// An address of a dump this pkgpod refuses stops the import before
    /// anything is written, and every one is named, never with what may
    /// be a secret.
    #[test]
    fn import_addr_dump_with_a_refused_address_is_not_taken_in() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        let edit = |p: &Path, f: &dyn Fn(&mut Value)| {
            let mut v = json_file(p);
            f(&mut v);
            std::fs::write(p, serde_json::to_vec(&v).unwrap()).unwrap();
        };
        edit(&dump.join("repos/prox/repo.json"), &|v| {
            v["settings"]["upstream"] = json!("https://u:a/secret@127.0.0.1:10/");
        });
        edit(&dump.join("repos/tree/repo.json"), &|v| {
            v["settings"]["urls"] = json!([
                "https://pkgs.example.invalid/x/",
                "ftp://pkgs.example.invalid/"
            ]);
        });
        edit(&dump.join("server.json"), &|v| {
            v["webhooks"][0]["url"] = json!("https://hooks.example.invalid/a/../b");
        });
        let new = open(&d.path().join("new"));
        let e = import(&new, &dump, &ImportOptions::default(), &mut |_| {})
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("3 address(es) of the dump"), "{e}");
        for said in [
            "\n  prox: setting upstream: an address takes no user or password",
            "\n  tree: setting urls: \"ftp://pkgs.example.invalid/\": ",
            "\n  webhook hook: \"https://hooks.example.invalid/a/../b\": ",
        ] {
            assert!(e.contains(said), "{said:?} in {e}");
        }
        assert!(!e.contains("secret"), "{e}");
        assert!(new.engine.repos().unwrap().is_empty());
        let storages = new.engine.storages().unwrap();
        assert!(storages.iter().all(|(n, _)| n != "slow"), "{storages:?}");
        assert_eq!(new.auth.users().unwrap().len(), 1);
    }

    /// The server's own markers are not in a dump: an import starts with
    /// those the new data makes (its default listener's), and the counts
    /// it takes in are whole since the first day they hold.
    #[test]
    fn state_an_import_makes_its_own_markers() {
        use crate::auth::keys::{get_setting, set_state};
        use crate::serving::stats::{SINCE, counted_since, today};
        let markers = [
            "console_logged_in",
            SINCE,
            "listeners_initialized",
            "webhooks.cursor",
        ];
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        for m in markers {
            set_state(&old.db, m, Some("7")).unwrap();
        }
        // Counted the last three days.
        old.db
            .write(|tx| tx.execute("UPDATE downloads SET day = ?1", [today() - 3]))
            .unwrap();
        let with = d.path().join("with");
        export(&old, &with, all(), &mut |_| {}).unwrap();
        let without = d.path().join("without");
        let opt = ExportOptions {
            downloads: false,
            ..all()
        };
        export(&old, &without, opt, &mut |_| {}).unwrap();
        for dump in [&with, &without] {
            let server = json_file(&dump.join("server.json"));
            assert!(server.get("state").is_none());
            let names: Vec<&str> = server["settings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["name"].as_str().unwrap())
                .collect();
            for m in markers {
                assert!(!names.contains(&m), "{m}: {names:?}");
            }
        }

        let state = |app: &App| -> Vec<(String, String)> {
            app.db
                .read(|c| {
                    let mut st = c.prepare("SELECT name, value FROM state ORDER BY name")?;
                    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
        };
        let mine = ("listeners_initialized".to_string(), "1".to_string());
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let new = open(&d.path().join("new"));
        let rep = import(&new, &with, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        let since = (SINCE.to_string(), (today() - 3).to_string());
        assert_eq!(state(&new), [since, mine.clone()]);
        assert_eq!(counted_since(&new), Some(today() - 3));
        for m in markers {
            assert_eq!(get_setting(&new.db, m).unwrap(), None, "{m}");
        }

        // Without the counts, counting begins with the new data.
        let bare = open(&d.path().join("bare"));
        let rep = import(&bare, &without, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(state(&bare), [mine]);
        bare.stats.flush(&bare).unwrap();
        assert_eq!(counted_since(&bare), Some(today()));
    }

    /// A group a dump lists is taken in as it is read: a proxy listed
    /// before a hosted member and a member not there are kept as listed,
    /// and the import says how the group reads them; a member of
    /// another format, or a group, leaves that group out, said, as the
    /// API refuses them.
    #[test]
    fn group_check_import_takes_a_group_as_it_is_read() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let make = |name: &str, format: &str, kind, settings: Value| {
            let n = NewRepo {
                name: name.into(),
                format: format.into(),
                kind,
                storage: None,
                settings,
            };
            old.engine.create_repo(n, "test").unwrap();
        };
        make("h", "files", Kind::Hosted, json!({}));
        let up = json!({"upstream": "http://127.0.0.1:9/"});
        make("px", "files", Kind::Proxy, up);
        make("n", "npm", Kind::Hosted, json!({}));
        for g in ["g", "gn", "gg"] {
            make(g, "files", Kind::Group, json!({"members": ["h", "px"]}));
        }
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        // As a dump of another server may list them.
        let listed = |g: &str, ms: Value| {
            let p = dump.join("repos").join(g).join("repo.json");
            let mut r = json_file(&p);
            r["settings"]["members"] = ms;
            std::fs::write(&p, r.to_string()).unwrap();
        };
        listed("g", json!(["px", "gone", "h"]));
        listed("gn", json!(["h", "n"]));
        listed("gg", json!(["h", "g"]));
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &Default::default(), &mut |_| {}).unwrap();
        let members = new.engine.repo("g").unwrap().setting_list("members");
        assert_eq!(members, ["px", "gone", "h"]);
        for said in [
            "g: its member gone is not there: it is read without it",
            "g: its members are read hosted and mirror ones first: h, px",
        ] {
            assert!(rep.warnings.iter().any(|w| w == said), "{:?}", rep.warnings);
        }
        let mut failed = rep.failed.clone();
        failed.sort();
        assert_eq!(
            failed,
            [
                ("gg".into(), "g is a group: groups are not members".into()),
                ("gn".into(), "n is of format npm, not files".into()),
            ]
        );
        assert!(new.engine.repo("gn").is_err() && new.engine.repo("gg").is_err());
    }

    /// A group's members pinned at labels come back pinned: the members'
    /// labels are taken in before the group (groups come after every
    /// other repository), so a pin of a label on its member's current
    /// version is as it was, and still keeps the label from being
    /// removed. One on an older version, which a dump does not hold
    /// (the export says so), is kept and read without, the import says.
    #[test]
    fn group_pin_comes_back_from_a_dump() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let make = |name: &str, kind, settings: Value| {
            let n = NewRepo {
                name: name.into(),
                format: "files".into(),
                kind,
                storage: None,
                settings,
            };
            old.engine.create_repo(n, "test").unwrap()
        };
        let put = |r: &pkgpod_engine::RepoInfo, path: &str, body: &'static [u8]| {
            old.engine
                .change(r, "test", |cx, e| {
                    let (sha, size) = cx.store.put_bytes(body)?;
                    e.put(path, Entry::blob(sha, size, json!({})))?;
                    Ok(format!("put {path}"))
                })
                .unwrap();
        };
        let h = make("h", Kind::Hosted, json!({}));
        let h2 = make("h2", Kind::Hosted, json!({}));
        put(&h, "a.txt", b"one");
        old.engine
            .label("h", "stable", None, "", false, "test")
            .unwrap();
        put(&h2, "b.txt", b"one");
        old.engine
            .label("h2", "old", None, "", false, "test")
            .unwrap();
        put(&h2, "b.txt", b"two");
        let err = make_err(&old, json!({"members": ["h@stable", "h2@old", "h2"]}));
        assert!(err.starts_with("h2 is listed more than once"), "{err}");
        make("g", Kind::Group, json!({"members": ["h@stable", "h2@old"]}));
        let dump = d.path().join("dump");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            ..all()
        };
        let rep = export(&old, &dump, opt, &mut |_| {}).unwrap();
        let said = "h2: label old is on version 2, not the current one: it is not in the dump";
        assert!(rep.warnings.iter().any(|w| w == said), "{:?}", rep.warnings);
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &Default::default(), &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        let g = new.engine.repo("g").unwrap();
        assert_eq!(g.setting_list("members"), ["h@stable", "h2@old"]);
        let said = "g: its member h2 has no label old: it is read without it";
        assert!(rep.warnings.iter().any(|w| w == said), "{:?}", rep.warnings);
        let v = new.engine.resolve("h", "stable").unwrap();
        assert_eq!(Some(v.id), new.engine.repo("h").unwrap().current);
        let err = new.engine.unlabel("h", "stable").unwrap_err();
        assert!(matches!(err, pkgpod_engine::Error::Conflict(_)), "{err:?}");
    }

    /// The error of making files group `gx` with `settings` in `app`.
    fn make_err(app: &App, settings: Value) -> String {
        let n = NewRepo {
            name: "gx".into(),
            format: "files".into(),
            kind: Kind::Group,
            storage: None,
            settings,
        };
        app.engine.create_repo(n, "test").unwrap_err().to_string()
    }

    /// The names each repository has held come back as the old server
    /// held them, from when it first did (`names.jsonl`): a name a
    /// hosted repository held and no longer has, and one a group kept of
    /// a member that left it, as well as each its tree has, which the
    /// tree's commit holds again. A dump an older build made, without
    /// the file, holds again the names of each hosted tree alone, from
    /// the import on.
    #[test]
    fn dump_names_an_import_holds_the_names_the_old_server_held() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let make = |name: &str, kind, settings: Value| {
            let n = NewRepo {
                name: name.into(),
                format: "pypi".into(),
                kind,
                storage: None,
                settings,
            };
            old.engine.create_repo(n, "test").unwrap();
        };
        make("py", Kind::Hosted, json!({}));
        make("py2", Kind::Hosted, json!({}));
        make("g", Kind::Group, json!({"members": ["py", "py2"]}));
        // Project `name` 1.0 of `repo` at `path`; or none there.
        let put = |repo: &str, path: &str, name: Option<&str>| {
            let r = old.engine.repo(repo).unwrap();
            let (sha, size) = r.store().put_bytes(path.as_bytes()).unwrap();
            old.engine
                .change(&r, "test", |_, e| {
                    match name {
                        Some(n) => {
                            let meta = json!({"name": n, "version": "1.0"});
                            e.put(path, Entry::blob(sha, size, meta))?;
                        }
                        None => {
                            e.remove(path)?;
                        }
                    }
                    Ok("test".into())
                })
                .unwrap();
        };
        put(
            "py",
            "hello-world/hello_world-1.0.tar.gz",
            Some("Hello_World"),
        );
        put("py", "gone/gone-1.0.tar.gz", Some("gone"));
        put("py", "gone/gone-1.0.tar.gz", None);
        put("py2", "acme/acme-1.0.tar.gz", Some("acme"));
        old.engine
            .update_settings("g", &json!({"members": ["py"]}))
            .unwrap();
        // Held well before the import, so that a time it gives is told
        // from the old server's.
        old.db
            .write(|tx| tx.execute("UPDATE names SET first = first - 1000", []))
            .unwrap();
        let rows = |app: &App, repo: &str| -> Vec<(String, i64, String)> {
            app.db
                .read(|c| {
                    let mut st = c.prepare(
                        "SELECT n.name, n.first, n.origin FROM names n
                         JOIN repos r ON r.id = n.repo WHERE r.name = ?1 ORDER BY n.name",
                    )?;
                    st.query_map([repo], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
        };
        let repos = ["py", "py2", "g"];
        let was = repos.map(|r| rows(&old, r));
        let named = |v: &[(String, i64, String)]| -> Vec<(String, String)> {
            v.iter().map(|(n, _, o)| (n.clone(), o.clone())).collect()
        };
        let pair = |n: &str, o: &str| (n.to_string(), o.to_string());
        assert_eq!(named(&was[0]), [pair("gone", ""), pair("hello-world", "")]);
        assert_eq!(named(&was[2]), [pair("acme", "py2")]);
        let dump = d.path().join("dump");
        let rep = export(&old, &dump, all(), &mut |_| {}).unwrap();
        assert_eq!(rep.names, 4);
        let l = lines(&dump.join("repos/g/names.jsonl"));
        assert_eq!(
            Value::Array(l.into_iter().map(Value::Object).collect()),
            json!([{"name": "acme", "first": was[2][0].1, "origin": "py2", "via": "change"}])
        );
        assert_eq!(json_file(&dump.join("DUMP.json"))["counts"]["names"], 4);

        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(repos.map(|r| rows(&new, r)), was);
        // How each came in there, not by the import's commit.
        let via = |app: &App, repo: &str| -> Vec<(String, String)> {
            app.db
                .read(|c| {
                    let mut st = c.prepare(
                        "SELECT n.name, n.via FROM names n
                         JOIN repos r ON r.id = n.repo WHERE r.name = ?1 ORDER BY n.name",
                    )?;
                    st.query_map([repo], |x| Ok((x.get(0)?, x.get(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
        };
        assert_eq!(
            via(&new, "py"),
            [pair("gone", "change"), pair("hello-world", "change")]
        );
        assert_eq!(via(&new, "g"), [pair("acme", "change")]);
        let ids = |app: &App, r: &[&str]| -> Vec<i64> {
            r.iter().map(|r| app.engine.repo(r).unwrap().id).collect()
        };
        let held =
            |app: &App, r: &[&str], k: &str| app.engine.held(&ids(app, r), &[k.into()]).unwrap();
        assert!(held(&new, &["py"], "gone"), "gone before the export");
        assert!(held(&new, &["g"], "acme"), "the group's");

        // A dump an older build made: no names but the trees'.
        for r in repos {
            std::fs::remove_file(dump.join("repos").join(r).join("names.jsonl")).unwrap();
        }
        let bare = open(&d.path().join("bare"));
        let rep = import(&bare, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert!(held(&bare, &["py"], "hello-world"));
        assert!(held(&bare, &["py2"], "acme"));
        assert!(!held(&bare, &["py"], "gone"), "gone before the export");
        assert!(!held(&bare, &["g"], "acme"), "the group's");
        let now = rows(&bare, "py");
        assert_eq!(named(&now), [pair("hello-world", "")]);
        assert_eq!(via(&bare, "py"), [pair("hello-world", "import")]);
        assert!(now[0].1 > was[0][1].1, "{now:?} {was:?}");
    }

    /// A dump's states and redactions go in before its tree: the index
    /// the import's commit publishes leaves out a quarantined version,
    /// and a redacted file is withheld from the start, one redacted with
    /// another still beside it.
    #[test]
    fn dump_states_go_in_before_the_tree_is_published() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let n = NewRepo {
            name: "py".into(),
            format: "pypi".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = old.engine.create_repo(n, "test").unwrap();
        old.engine
            .change(&r, "test", |cx, e| {
                for v in ["1.0", "2.0"] {
                    let path = format!("hello/hello-{v}.tar.gz");
                    let (sha, size) = cx.store.put_bytes(path.as_bytes())?;
                    let meta = json!({"name": "hello", "version": v});
                    e.put(&path, Entry::blob(sha, size, meta))?;
                }
                Ok("put".into())
            })
            .unwrap();
        let q = Some(pkgpod_engine::State::Quarantined);
        old.engine
            .set_state(r.id, "hello", "1.0", q, "a bad build", "admin")
            .unwrap();
        let two = Digest::of(b"hello/hello-2.0.tar.gz");
        old.engine
            .redact(r.id, &two, "holds a key", "admin")
            .unwrap();
        let one = Digest::of(b"hello/hello-1.0.tar.gz");
        old.engine
            .redact_beside(r.id, &one, &two, "holds a key", "admin")
            .unwrap();
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();

        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        let py = new.engine.repo("py").unwrap();
        let vs = new.engine.versions("py").unwrap();
        let made = vs
            .iter()
            .find(|v| matches!(v.origin, Origin::Import { .. }))
            .expect("the import's version");
        let view = made.view.expect("pypi publishes pages");
        let Some(Entry::Blob { sha256, .. }) = new
            .engine
            .objects()
            .resolve(&view, "simple/hello/index.html")
            .unwrap()
        else {
            panic!("no page of hello");
        };
        let page = std::fs::read_to_string(py.store().path(&sha256)).unwrap();
        assert!(page.contains("hello-2.0.tar.gz"), "{page}");
        assert!(!page.contains("hello-1.0.tar.gz"), "{page}");
        let w = crate::serving::withheld::of(&new, &py).unwrap();
        assert_eq!(w.redacted(&two), Some("holds a key"));
        assert_eq!(w.quarantined("hello", "1.0"), Some("a bad build"));
        let with = |x: &Digest| new.engine.redacted(py.id, x).unwrap().unwrap().beside;
        assert_eq!((with(&two), with(&one)), (None, Some(two)));
    }

    /// The versions of files a files repository keeps go with its dump
    /// (`history.jsonl`) and their blobs with them, which no version of
    /// the repository names any more (retention took those): a file's
    /// and a removed file's come back as they were, numbers, names and
    /// times, and are served from the new store.
    #[test]
    fn history_a_dump_carries_the_versions_of_files() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let n = NewRepo {
            name: "storage".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"keep_versions": 0, "keep_days": 0, "file_history": ["monthly/=0"]}),
        };
        let r = old.engine.create_repo(n, "test").unwrap();
        let up = |path: &str, body: &str, name: &str| {
            let (sha256, size) = r.store().put_bytes(body.as_bytes()).unwrap();
            let up = pkgpod_engine::Upload {
                sha256,
                size,
                filename: None,
            };
            let p = json!({"path": path, "name": name, "mtime": 1_700_000_000});
            old.engine.upload(&r, &up, &p, "test").unwrap();
        };
        for m in ["10", "11", "12"] {
            up(
                "monthly/hello.img",
                &format!("hello {m}"),
                &format!("hello-2026{m}01.img"),
            );
        }
        up("monthly/gone.img", "gone 1", "");
        up("monthly/gone.img", "gone 2", "");
        let p = old
            .engine
            .plan_remove("storage", &["monthly/gone.img".into()], "test")
            .unwrap();
        old.engine.apply(&p, "test").unwrap();
        old.engine.gc(std::time::Duration::ZERO, false).unwrap();
        assert_eq!(old.engine.versions("storage").unwrap().len(), 1);
        let was = old.engine.history_rows("storage").unwrap();
        assert_eq!(was.len(), 5);
        assert!(
            was.iter()
                .any(|v| v.current && v.name == "hello-20261201.img")
        );

        let dump = d.path().join("dump");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            ..all()
        };
        let rep = export(&old, &dump, opt, &mut |_| {}).unwrap();
        assert_eq!(rep.history, 5);
        assert!(rep.missing.is_empty(), "{:?}", rep.missing);
        assert_eq!(json_file(&dump.join("DUMP.json"))["counts"]["history"], 5);
        let l = lines(&dump.join("repos/storage/history.jsonl"));
        assert_eq!(l[0]["path"], "monthly/gone.img");
        assert_eq!(l[4]["name"], "hello-20261201.img");
        assert_eq!(l[4]["meta"]["mtime"], 1_700_000_000);

        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &ImportOptions::default(), &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(rep.repos[0].history, 5);
        assert_eq!(new.engine.history_rows("storage").unwrap(), was);
        let store = new.engine.repo("storage").unwrap().store();
        for v in &was {
            assert!(store.has(&v.sha256), "{}: {}", v.path, v.seq);
        }
    }

    /// The highest number given at a path whose newest version was
    /// deleted goes with a dump (`history_seq` in repo.json), one of a
    /// path with no version left too: after the import the next version
    /// there numbers on from it, and no deleted one's number is given
    /// again.
    #[test]
    fn history_a_dump_carries_the_numbers_of_deleted_versions() {
        fn up(app: &App, path: &str, body: &str) {
            let r = app.engine.repo("storage").unwrap();
            let (sha256, size) = r.store().put_bytes(body.as_bytes()).unwrap();
            let up = pkgpod_engine::Upload {
                sha256,
                size,
                filename: None,
            };
            let p = json!({ "path": path });
            app.engine.upload(&r, &up, &p, "test").unwrap();
        }
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let n = NewRepo {
            name: "storage".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"file_history": ["monthly/=0"]}),
        };
        old.engine.create_repo(n, "test").unwrap();
        // hello.img in two versions, gone.img in one; both removed, then
        // each newest version deleted.
        up(&old, "monthly/hello.img", "hello 1");
        up(&old, "monthly/hello.img", "hello 2");
        up(&old, "monthly/gone.img", "gone 1");
        let paths = ["monthly/hello.img".to_string(), "monthly/gone.img".into()];
        let p = old.engine.plan_remove("storage", &paths, "test").unwrap();
        old.engine.apply(&p, "test").unwrap();
        let r = old.engine.repo("storage").unwrap();
        old.engine
            .delete_file_version(&r, "monthly/hello.img", 2)
            .unwrap();
        old.engine
            .delete_file_version(&r, "monthly/gone.img", 1)
            .unwrap();

        let dump = d.path().join("dump");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            ..all()
        };
        export(&old, &dump, opt, &mut |_| {}).unwrap();
        assert_eq!(
            json_file(&dump.join("repos/storage/repo.json"))["history_seq"],
            json!([
                {"path": "monthly/gone.img", "seq": 1},
                {"path": "monthly/hello.img", "seq": 2},
            ])
        );
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &ImportOptions::default(), &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(rep.repos[0].history, 1);
        up(&new, "monthly/hello.img", "hello 3");
        up(&new, "monthly/gone.img", "gone 2");
        let seqs: Vec<(String, i64)> = new
            .engine
            .history_rows("storage")
            .unwrap()
            .into_iter()
            .map(|v| (v.path, v.seq))
            .collect();
        let at = |p: &str, n| (format!("monthly/{p}"), n);
        assert_eq!(
            seqs,
            [at("gone.img", 2), at("hello.img", 1), at("hello.img", 3)]
        );
    }

    /// A line of names.jsonl without a name or its time leaves its
    /// repository out, named, as any line of the dump it cannot read.
    #[test]
    fn dump_names_a_name_without_its_time_leaves_the_repository_out() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        seed(&old, d.path());
        let dump = d.path().join("dump");
        export(&old, &dump, all(), &mut |_| {}).unwrap();
        std::fs::write(
            dump.join("repos/tree/names.jsonl"),
            "{\"name\": \"hello\"}\n",
        )
        .unwrap();
        let opt = ImportOptions {
            blobs_from: vec![d.path().join("data/storages/main/store")],
            ..Default::default()
        };
        let new = open(&d.path().join("new"));
        let rep = import(&new, &dump, &opt, &mut |_| {}).unwrap();
        assert_eq!(rep.failed.len(), 1, "{:?}", rep.failed);
        assert_eq!(rep.failed[0].0, "tree");
        assert!(
            rep.failed[0]
                .1
                .ends_with("a line without a name or when it was first held: {\"name\":\"hello\"}"),
            "{:?}",
            rep.failed
        );
        assert!(new.engine.repo("tree").is_err());
    }

    /// What a repository keeps of its packages and blobs besides its
    /// tree goes over with it: when each version was first seen (a
    /// proxy's too), the versions not available, the blobs redacted (one
    /// whose blob is nowhere too, so that it is not served if it comes
    /// back) and the changes held, under their ids, with the blobs they
    /// put (one whose blobs are nowhere left out, said) and what their
    /// format keeps of them (none of other keys; a dump an older build
    /// made, without it, is taken in too); the kind of commit each name
    /// came in by; the hooks, and with --tokens the share links.
    /// Exported again, they are the same.
    #[test]
    fn dump_carries_states_redactions_holds_and_hooks() {
        let d = tempfile::tempdir().unwrap();
        let old = super::super::tests::app(d.path());
        let make = |name: &str, kind: Kind, settings: Value| {
            let n = NewRepo {
                name: name.into(),
                format: "files".into(),
                kind,
                storage: None,
                settings,
            };
            old.engine.create_repo(n, "test").unwrap()
        };
        let tree = make("tree", Kind::Hosted, json!({}));
        let prox = make(
            "prox",
            Kind::Proxy,
            json!({"upstream": "http://127.0.0.1:9/"}),
        );
        old.engine
            .change(&tree, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"hello 1.0.0")?;
                e.put("hello-1.0.0.txt", Entry::blob(sha, size, Value::Null))?;
                Ok("put hello".into())
            })
            .unwrap();
        let shown = Digest::of(b"hello 1.0.0");
        // Put by a held change: in the store, named by no version.
        let (put, size) = tree.store().put_bytes(b"acme 2.0.0").unwrap();
        let (lost, nowhere) = (Digest::of(b"acme 3.0.0"), Digest::of(b"gone"));
        let held = |sha: &Digest| {
            json!([
                {"path": "acme-2.0.0.txt", "old": null,
                 "new": {"t": "blob", "sha256": sha, "size": size}},
                {"path": "hello-1.0.0.txt",
                 "old": {"t": "blob", "sha256": shown, "size": 11}, "new": null},
            ])
            .to_string()
        };
        old.db
            .write(|tx| {
                let ins = "INSERT INTO held (id, repo, base, changes, items, actor, origin,
                                             provenance, verdicts, summary, created, expires,
                                             admin)
                           VALUES (?1, ?2, 2, ?3, '[[\"acme\",\"2.0.0\"]]', 'dev',
                                   '{\"kind\":\"upload\"}', '{\"ref\":\"main\"}',
                                   '{\"secrets\":\"quarantine\"}', 'upload acme', 7, ?4, 1)";
                tx.execute(ins, rusqlite::params![5, tree.id, held(&put), 100])?;
                tx.execute(ins, rusqlite::params![6, tree.id, held(&lost), None::<i64>])?;
                let (t, x) = (tree.id, prox.id);
                tx.execute(
                    "INSERT INTO first_seen (repo, name, version, at, since) VALUES
                       (?1, 'hello', '1.0.0', 10, 10), (?2, 'left-pad', '1.0.0', 20, 0),
                       (?2, 'left-pad', '1.1.0', 30, 25)",
                    [t, x],
                )?;
                tx.execute(
                    "INSERT INTO pkg_state (repo, name, version, state, reason, actor, at)
                       VALUES (?1, 'hello', '1.0.0', 'quarantined', 'a secret', 'admin', 40),
                              (?2, 'left-pad', '1.1.0', 'hidden', '', 'admin', 41)",
                    [t, x],
                )?;
                tx.execute(
                    "INSERT INTO redactions (repo, sha256, reason, actor, at)
                       VALUES (?1, ?2, 'holds a key', 'admin', 50), (?1, ?3, '', 'admin', 51)",
                    rusqlite::params![t, shown, nowhere],
                )?;
                tx.execute(
                    "INSERT INTO names (repo, name, first, via) VALUES (?1, 'hello', 3, 'upload')",
                    [t],
                )?;
                tx.execute(
                    "INSERT INTO share_links (hash, repo, path, expires, max_uses, uses, actor,
                                              created, note)
                       VALUES (?1, ?2, 'hello-1.0.0.txt', 4000000000, 3, 1, 'admin', 5, 'acme')",
                    rusqlite::params![Digest::of(b"link"), t],
                )?;
                tx.execute_batch(
                    "INSERT INTO hooks (name, kind, argv, url, timeout_secs, secret, created)
                       VALUES ('scan', 'command', '[\"/usr/bin/true\"]', NULL, 30, '', 1),
                              ('remote', 'http', NULL, 'HTTPS://Scan.Example.invalid:443/in', 60,
                               's3cret', 2);
                     UPDATE repos SET state_gen = 3;",
                )?;
                // What the format keeps of held changes 5 and 6, and of
                // something else.
                tx.execute(
                    "INSERT INTO format_state (format, repo, key, value, created)
                       VALUES ('files', ?1, 'held/5', CAST('bf8c7909f61c7719' AS BLOB), 8),
                              ('files', ?1, 'held/6', x'00ff', 8),
                              ('files', ?1, 'uploads/1', x'01', 8)",
                    [t],
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let one = d.path().join("one");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            ..all()
        };
        let rep = export(&old, &one, opt, &mut |_| {}).unwrap();
        // The tree's commit's, and the proxy's.
        assert_eq!(
            (rep.first_seen, rep.states, rep.redactions, rep.held),
            (4, 2, 2, 2)
        );
        let held_lines = lines(&one.join("repos/tree/held.jsonl"));
        assert_eq!(held_lines.len(), 2);
        assert_eq!(held_lines[0]["admin"], 1);
        assert_eq!(held_lines[0]["changes"][0]["path"], "acme-2.0.0.txt");
        assert_eq!(held_lines[0]["provenance"], json!({"ref": "main"}));
        assert_eq!(held_lines[0]["items"], json!([["acme", "2.0.0"]]));
        let hex = pkgpod_base::digest::hex(b"bf8c7909f61c7719").to_uppercase();
        assert_eq!(held_lines[0]["format_state"], json!(hex));
        assert_eq!(held_lines[1]["format_state"], "00FF");
        assert!(Store::new(one.join("blobs")).has(&put));
        assert_eq!(rep.missing.len(), 1, "{:?}", rep.missing);
        assert_eq!(rep.missing[0].path, "held change 6: acme-2.0.0.txt");
        let s = json_file(&one.join("server.json"));
        assert_eq!(s["hooks"].as_array().unwrap().len(), 2);
        assert_eq!(s["share_links"][0]["repo"], "tree");
        assert_eq!(s["share_links"][0]["hash"], Digest::of(b"link").hex());
        // Without --tokens, no share link.
        let bare = d.path().join("bare");
        let opt = ExportOptions {
            tokens: false,
            ..all()
        };
        export(&old, &bare, opt, &mut |_| {}).unwrap();
        assert!(
            json_file(&bare.join("server.json"))
                .get("share_links")
                .is_none()
        );

        let new = open(&d.path().join("new"));
        let rep = import(&new, &one, &ImportOptions::default(), &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(rep.share_links, 1);
        let left = "tree: held change 6 is left out: blob ";
        assert_eq!(
            rep.warnings.iter().filter(|w| w.starts_with(left)).count(),
            1,
            "{:?}",
            rep.warnings
        );
        let t = rep.repos.iter().find(|r| r.name == "tree").unwrap();
        assert_eq!((t.first_seen, t.states, t.redactions, t.held), (2, 1, 2, 1));
        // The same rows, by repository name.
        let q = |a: &App, sql: &str| a.db.read(|c| super::super::rows(c, sql)).unwrap();
        for sql in [
            "SELECT r.name, f.name, f.version, f.at, f.since FROM first_seen f
             JOIN repos r ON r.id = f.repo ORDER BY 1, 2, 3",
            "SELECT r.name, s.name, s.version, s.state, s.reason, s.actor, s.at FROM pkg_state s
             JOIN repos r ON r.id = s.repo ORDER BY 1, 2, 3",
            "SELECT r.name, x.sha256, x.reason, x.actor, x.at FROM redactions x
             JOIN repos r ON r.id = x.repo ORDER BY 1, 2",
            "SELECT r.name, n.name, n.first, n.via FROM names n
             JOIN repos r ON r.id = n.repo ORDER BY 1, 2",
            "SELECT r.name, h.id, h.changes, h.items, h.actor, h.origin, h.provenance,
                    h.verdicts, h.summary, h.created, h.expires, h.admin
             FROM held h JOIN repos r ON r.id = h.repo WHERE h.id = 5",
            "SELECT s.hash, r.name, s.path, s.expires, s.max_uses, s.uses, s.actor, s.created,
                    s.note FROM share_links s JOIN repos r ON r.id = s.repo",
        ] {
            let was = q(&old, sql);
            assert!(!was.is_empty(), "{sql}");
            let mut was = Value::Array(was);
            if sql.contains("FROM held") {
                // Its JSON as this build writes it.
                for k in ["changes", "items", "origin", "provenance", "verdicts"] {
                    let v: Value = serde_json::from_str(was[0][k].as_str().unwrap()).unwrap();
                    was[0][k] = Value::String(v.to_string());
                }
            }
            assert_eq!(Value::Array(q(&new, sql)), was, "{sql}");
        }
        // Held on the version the dump held, the import's here.
        let now = new
            .engine
            .current(&new.engine.repo("tree").unwrap())
            .unwrap();
        let base: Option<i64> = new
            .db
            .read(|c| c.query_row("SELECT base FROM held", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(base, now.map(|v| v.seq));
        assert!(new.engine.repo("tree").unwrap().store().has(&put));
        let state_gen = |a: &App, r: &str| -> i64 {
            a.db.read(|c| {
                c.query_row("SELECT state_gen FROM repos WHERE name = ?1", [r], |x| {
                    x.get(0)
                })
            })
            .unwrap()
        };
        assert!(state_gen(&new, "tree") > 0 && state_gen(&new, "prox") > 0);
        let hooks = q(
            &new,
            "SELECT name, kind, argv, url, timeout_secs, secret, created FROM hooks ORDER BY name",
        );
        assert_eq!(hooks[0]["url"], "https://scan.example.invalid/in");
        assert_eq!(hooks[0]["secret"], "s3cret");
        assert_eq!(hooks[1]["argv"], "[\"/usr/bin/true\"]");
        // What the format kept of the held change taken in, as it was;
        // nothing of the one left out, nor of other keys.
        let kept = |a: &App| -> Vec<(String, String, Vec<u8>, Option<i64>)> {
            a.db.read(|c| {
                let mut st = c.prepare(
                    "SELECT s.format, s.key, s.value, s.expires FROM format_state s
                     JOIN repos r ON r.id = s.repo WHERE r.name = 'tree' ORDER BY s.key",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect()
            })
            .unwrap()
        };
        let task = b"bf8c7909f61c7719".to_vec();
        assert_eq!(
            kept(&new),
            [("files".into(), "held/5".into(), task.clone(), None)]
        );
        // A dump an older build made holds none: taken in all the same.
        let older = d.path().join("older");
        let opt = ExportOptions {
            blobs: Blobs::Copy,
            ..all()
        };
        export(&old, &older, opt, &mut |_| {}).unwrap();
        let held = older.join("repos/tree/held.jsonl");
        let without: String = lines(&held)
            .into_iter()
            .map(|mut l| {
                assert!(l.remove("format_state").is_some());
                format!("{}\n", Value::Object(l))
            })
            .collect();
        std::fs::write(&held, without).unwrap();
        let other = open(&d.path().join("other"));
        let rep = import(&other, &older, &ImportOptions::default(), &mut |_| {}).unwrap();
        assert!(rep.failed.is_empty(), "{:?}", rep.failed);
        assert_eq!(rep.repos.iter().find(|r| r.name == "tree").unwrap().held, 1);
        assert!(other.engine.held_one(5).is_ok());
        assert!(kept(&other).is_empty());

        // Exported again: the same.
        let two = d.path().join("two");
        export(&new, &two, all(), &mut |_| {}).unwrap();
        for f in [
            "repos/tree/first_seen.jsonl",
            "repos/prox/first_seen.jsonl",
            "repos/tree/states.jsonl",
            "repos/prox/states.jsonl",
            "repos/tree/redactions.jsonl",
            "repos/tree/names.jsonl",
        ] {
            assert_eq!(lines(&one.join(f)), lines(&two.join(f)), "{f}");
        }
        let (a, b) = (
            json_file(&one.join("server.json")),
            json_file(&two.join("server.json")),
        );
        assert_eq!(a["share_links"], b["share_links"]);
        assert_eq!(b["hooks"][1], a["hooks"][1]);

        // Taken in, the held change is the engine's to release.
        let h = new.engine.held_one(5).unwrap();
        assert_eq!(h.items, [("acme".to_string(), "2.0.0".to_string())]);
        let out = new
            .engine
            .release(
                5,
                "admin",
                |_| false,
                None,
                &pkgpod_engine::held::unrecorded,
            )
            .unwrap();
        assert_eq!(out.version.unwrap().actor, "dev");
        let tree = new.engine.repo("tree").unwrap();
        let root = new.engine.current(&tree).unwrap().unwrap().root;
        let paths: Vec<String> = new
            .engine
            .objects()
            .walk(&root, "")
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(paths, ["acme-2.0.0.txt"]);
    }
}
