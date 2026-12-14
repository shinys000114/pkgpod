// SPDX-License-Identifier: AGPL-3.0-only

//! What is wrong with the server, told and never fixed: each finding
//! ([`Item`]) ok, a warning or a failure, with the command or step that
//! fixes it. Three callers:
//!
//! - `pkgpod admin doctor` ([`offline`]), on the server's host, the
//!   server stopped or running: the configuration file, the data
//!   directory (its owner and modes), the database (it opens, its schema
//!   is this build's, `quick_check`), the storages' marks, the disks,
//!   the signing keys and their expiry, what apt's signature policy
//!   refuses of them and of every deb mirror's keyring apt reads, the
//!   deb repositories whose Snapshots line apt ignores, the TLS files,
//!   the listeners' addresses (free, when the server is stopped), the
//!   limit of open files, the admin-password file, the kernel's clock,
//!   the last collections and checks, and the settings. It only reads,
//!   and opens the database only as the data directory's owner (root's
//!   would leave files the server cannot write).
//! - `GET /api/v1/doctor` ([`running`], server admins): the same of the
//!   running server, and what only it knows: its listeners' errors,
//!   storages offline since it started or whose mark went since, the
//!   storages' read caches (used, or why not), jobs running long,
//!   whether proxies' and mirrors' upstreams answer (a `HEAD` each,
//!   [`UPSTREAM_WAIT`] at most; warnings only), password logins through
//!   a proxy `trusted_proxies` does not list, and failing webhooks.
//! - the console's Server page, its Health ([`quick`]), and the
//!   band of the server's matters under its top bar: the disks, the
//!   storages offline, the last runs and the clock, read without a
//!   request out.
//!
//! `pkgpod doctor` adds what its own host finds (the server reached,
//! TLS, the versions, its token's expiry, the clocks' difference) and,
//! for a server admin, the API's. A failure exits 1, warnings alone 0
//! (`--strict`: 1).

use std::net::{SocketAddr, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pkgpod_base::db::Db;
use pkgpod_engine::{DiskState, Engine, Kind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::keys::Keys;
use crate::config::Config;
use crate::ops::disk::{self, Reading};
use crate::ops::listeners::{self, Listener};
use crate::ops::runs::{self, Outcome, Task};
use crate::ops::settings;
use crate::{App, schema};

/// The least limit of open files the server is to have.
pub const NOFILE: u64 = 65536;

/// A signing key that expires sooner than this (seconds) is warned of.
const KEY_SOON: i64 = 30 * 86400;

/// A job running longer than this (seconds) is warned of.
const LONG_JOB: i64 = 6 * 3600;

/// A daily run whose last went this long ago (seconds) is warned of.
const RUN_STALE: i64 = 3 * 86400;

/// How long an upstream has to answer a `HEAD`.
pub const UPSTREAM_WAIT: Duration = Duration::from_secs(5);

/// Upstreams asked at once.
const UPSTREAMS_AT_ONCE: usize = 8;

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    /// Works, but not as it should: exits 0, 1 with `--strict`.
    Warn,
    /// Broken: exits 1.
    Fail,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// What was checked: `database`, `storage`, `disk`, `key`, ...
    pub id: String,
    /// Which of them, where there are several (a storage's name, what a
    /// disk holds); empty for one of the whole server.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub of: String,
    pub level: Level,
    /// What was found, in words.
    pub said: String,
    /// The command, or step, that fixes it; none when nothing is to be
    /// done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

impl Item {
    fn new(id: &str, level: Level, said: impl Into<String>, remedy: Option<String>) -> Item {
        Item {
            id: id.to_string(),
            of: String::new(),
            level,
            said: said.into(),
            remedy,
        }
    }

    pub fn ok(id: &str, said: impl Into<String>) -> Item {
        Item::new(id, Level::Ok, said, None)
    }

    pub fn warn(id: &str, said: impl Into<String>, remedy: impl Into<String>) -> Item {
        Item::new(id, Level::Warn, said, Some(remedy.into()))
    }

    pub fn fail(id: &str, said: impl Into<String>, remedy: impl Into<String>) -> Item {
        Item::new(id, Level::Fail, said, Some(remedy.into()))
    }

    /// The item, of `of`.
    pub fn of(mut self, of: impl Into<String>) -> Item {
        self.of = of.into();
        self
    }

    /// What it says on a line: `storage big: its directory is empty`.
    pub fn line(&self) -> String {
        match self.of.as_str() {
            "" => format!("{}: {}", self.id, self.said),
            of => format!("{} {of}: {}", self.id, self.said),
        }
    }
}

/// The worst level of `items` (ok for none).
pub fn worst(items: &[Item]) -> Level {
    items.iter().map(|i| i.level).max().unwrap_or(Level::Ok)
}

/// A report of `items` as JSON: its worst level as `status`, and the
/// items.
pub fn report(items: &[Item]) -> Value {
    json!({"status": worst(items), "items": items})
}

/// An error with the errors under it: `error sending request: ...:
/// Connection refused`.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut at = e.source();
    while let Some(c) = at {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        at = c.source();
    }
    s
}

/// Unix seconds as a date: `2026-12-03 10:00 UTC`.
fn date(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| t.to_string())
}

/// Unix seconds as a day: `2026-12-03`.
fn day(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y-%m-%d").to_string())
        .unwrap_or_else(|_| t.to_string())
}

/// A mode's permission bits, as `chmod` takes them: `0750`.
fn octal(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

/// The name of user `uid` (`/etc/passwd`), else its number.
fn user_name(uid: u32) -> String {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() > 2 && f[2] == uid.to_string())
        .map_or_else(|| format!("uid {uid}"), |f| f[0].to_string())
}

// ---- the host ----

/// The configuration file at `path`, read: a failure, and None, when it
/// does not read (nothing else can be checked then).
fn config(path: &Path, out: &mut Vec<Item>) -> Option<Config> {
    let cfg = match Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            out.push(Item::fail(
                "config",
                e,
                "fix the file: its keys are data_dir, listen, tls_cert, tls_key and log",
            ));
            return None;
        }
    };
    match std::fs::metadata(path) {
        Ok(m) if m.mode() & 0o002 != 0 => out.push(Item::warn(
            "config",
            format!(
                "{} may be written by anyone (mode {})",
                path.display(),
                octal(m.mode())
            ),
            format!("chmod o-w {}", path.display()),
        )),
        Ok(_) => out.push(Item::ok("config", format!("{} read", path.display()))),
        Err(_) => out.push(Item::ok(
            "config",
            format!("no {}: the defaults", path.display()),
        )),
    }
    Some(cfg)
}

/// The data directory: there, a directory, owned by the user it is
/// checked as (this process's euid), writable and closed to others.
/// Whether the database may be opened: only by the directory's owner,
/// when `strict` (an admin command); a running server is told of
/// another owner, as it may write there through its group.
fn data_dir(cfg: &Config, strict: bool, out: &mut Vec<Item>) -> bool {
    let dir = &cfg.data_dir;
    let m = match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => m,
        Ok(_) => {
            out.push(Item::fail(
                "data_dir",
                format!("{} is not a directory", dir.display()),
                "set data_dir in the configuration file to the server's directory",
            ));
            return false;
        }
        Err(e) => {
            out.push(Item::fail(
                "data_dir",
                format!("{}: {e}", dir.display()),
                "pkgpod serve makes a new one; pkgpod admin restore or admin import fills one",
            ));
            return false;
        }
    };
    let me = rustix::process::geteuid().as_raw();
    let owner = user_name(m.uid());
    if m.uid() != me {
        let said = format!(
            "{} is {owner}'s, and this runs as {}",
            dir.display(),
            user_name(me)
        );
        if strict {
            out.push(Item::fail(
                "data_dir",
                format!(
                    "{said}: the database is not opened (its files would be left as this user's)"
                ),
                format!("sudo -u {owner} pkgpod admin doctor"),
            ));
            return false;
        }
        out.push(Item::warn(
            "data_dir",
            said,
            format!("chown -R {} {}", user_name(me), dir.display()),
        ));
    } else if rustix::fs::access(dir, rustix::fs::Access::WRITE_OK).is_err() {
        out.push(Item::fail(
            "data_dir",
            format!(
                "{} is not writable (mode {})",
                dir.display(),
                octal(m.mode())
            ),
            format!("chmod u+rwx {}", dir.display()),
        ));
    }
    if m.mode() & 0o007 != 0 {
        out.push(Item::warn(
            "data_dir",
            format!(
                "{} is open to others (mode {}): the database and keys are the server's",
                dir.display(),
                octal(m.mode())
            ),
            format!("chmod -R o-rwx {}", dir.display()),
        ));
    } else if m.uid() == me {
        out.push(Item::ok(
            "data_dir",
            format!("{}: {owner}'s, mode {}", dir.display(), octal(m.mode())),
        ));
    }
    true
}

/// The pkgpod that holds data directory `dir` (its lock file names it),
/// if one runs: read without taking the lock, which a server starting
/// meanwhile would find taken.
fn holder(dir: &Path) -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(dir.join("pkgpod.lock"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    (pid != std::process::id() && comm.trim() == "pkgpod").then_some(pid)
}

/// The soft limit of open files of process `pid` (None: none), from
/// `/proc/<pid>/limits`; Err when it cannot be read.
fn nofile_of(pid: u32) -> Result<Option<u64>, ()> {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).map_err(|_| ())?;
    let line = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .ok_or(())?;
    match line.split_whitespace().next() {
        Some("unlimited") => Ok(None),
        Some(n) => n.parse().map(Some).map_err(|_| ()),
        None => Err(()),
    }
}

/// The limit of open files `limit` (None: none) of `whose`.
fn open_files(limit: Option<u64>, whose: &str) -> Item {
    match limit {
        Some(n) if n < NOFILE => Item::warn(
            "open_files",
            format!("{n}, {whose}, under {NOFILE}: every connection takes one"),
            format!(
                "LimitNOFILE={NOFILE} in the service's unit (systemctl edit pkgpod), then restart it"
            ),
        ),
        Some(n) => Item::ok("open_files", format!("{n}, {whose}")),
        None => Item::ok("open_files", format!("no limit, {whose}")),
    }
}

/// This process's limit of open files (None: none).
fn own_nofile() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

/// Whether the kernel's clock is synchronized (by NTP), as adjtimex(2)
/// says: None when it cannot be read.
fn clock_synced() -> Option<bool> {
    // SAFETY: a timex of zeros asks for nothing to be changed (modes
    // 0); the kernel only writes its state into it.
    let mut t: libc::timex = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::adjtimex(&mut t) };
    if r < 0 {
        return None;
    }
    Some(r != libc::TIME_ERROR && t.status & libc::STA_UNSYNC == 0)
}

/// The kernel's clock, as [`clock_synced`] finds it.
fn clock(synced: Option<bool>) -> Item {
    match synced {
        Some(true) => Item::ok("clock", "synchronized"),
        Some(false) => Item::warn(
            "clock",
            "the kernel's clock is not synchronized: one-time codes, tokens' and signatures' times drift",
            "synchronize it with NTP (timedatectl set-ntp true, or chrony)",
        ),
        None => Item::warn(
            "clock",
            "whether the kernel's clock is synchronized cannot be read",
            "check that NTP runs (timedatectl)",
        ),
    }
}

/// The first admin's password file, which the first start writes: one
/// still there is a password anyone who reads the file has.
fn admin_password(cfg: &Config) -> Item {
    let p = cfg.data_dir.join("admin-password");
    if p.exists() {
        Item::warn(
            "admin_password",
            format!("{} is still there", p.display()),
            format!(
                "change the password (pkgpod user passwd, as admin), then rm {}",
                p.display()
            ),
        )
    } else {
        Item::ok("admin_password", "the first start's file is gone")
    }
}

// ---- the database ----

/// The database file, opened read-only: its schema and `quick_check`;
/// then the database, if it is this build's (None otherwise: nothing in
/// it can be read as this build reads it).
fn database(cfg: &Config, out: &mut Vec<Item>) -> Option<Arc<Db>> {
    use rusqlite::{Connection, OpenFlags};
    let path = cfg.db_path();
    let m = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            out.push(Item::fail(
                "database",
                format!("{}: {e}", path.display()),
                "pkgpod serve makes a new one; pkgpod admin restore or admin import fills one",
            ));
            return None;
        }
    };
    if m.mode() & 0o007 != 0 {
        out.push(Item::warn(
            "database",
            format!(
                "{} is open to others (mode {})",
                path.display(),
                octal(m.mode())
            ),
            format!("chmod o-rwx {}", path.display()),
        ));
    }
    let c = match Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(e) => {
            out.push(Item::fail(
                "database",
                format!("{} does not open: {e}", path.display()),
                "restore the last backup (pkgpod admin restore DIR) into an empty data directory",
            ));
            return None;
        }
    };
    let _ = c.busy_timeout(Duration::from_secs(30));
    out.push(Item::ok("database", format!("{} opens", path.display())));
    if !schema_of(&c, out) {
        return None;
    }
    out.push(integrity(&c));
    match Db::open(&path) {
        Ok(db) => Some(Arc::new(db)),
        Err(e) => {
            out.push(Item::fail(
                "database",
                e.to_string(),
                "restore the last backup (pkgpod admin restore DIR) into an empty data directory",
            ));
            None
        }
    }
}

/// The schema of the database of `c`: this build's, or its steps still
/// to apply, or another build's (false: nothing to read further).
fn schema_of(c: &rusqlite::Connection, out: &mut Vec<Item>) -> bool {
    match schema::steps_left(c) {
        Ok(0) => {
            out.push(Item::ok("schema", "this build's (the digests match)"));
            true
        }
        Ok(n) => {
            out.push(Item::warn(
                "schema",
                format!("{n} steps of this build's schema not applied yet"),
                "back it up (pkgpod admin backup DIR); pkgpod serve applies them as it starts",
            ));
            true
        }
        Err(e) => {
            out.push(Item::fail(
                "schema",
                e.to_string(),
                "pkgpod admin export with the pkgpod that made it, then pkgpod admin import with this one into a new data directory",
            ));
            false
        }
    }
}

/// SQLite's `quick_check` of the database of `c`.
fn integrity(c: &rusqlite::Connection) -> Item {
    let rows: rusqlite::Result<Vec<String>> = c
        .prepare("PRAGMA quick_check(5)")
        .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect());
    match rows {
        Ok(r) if r == ["ok"] => Item::ok("integrity", "quick_check: ok"),
        Ok(r) => Item::fail(
            "integrity",
            format!("quick_check: {}", r.join("; ")),
            "restore the last backup (pkgpod admin restore DIR); or export what still reads (pkgpod admin export DIR) and import it into a new data directory",
        ),
        Err(e) => Item::fail(
            "integrity",
            format!("quick_check did not run: {e}"),
            "restore the last backup (pkgpod admin restore DIR)",
        ),
    }
}

// ---- what the database holds ----

/// Each storage as a start now would find it, by its mark: online, or
/// offline with why and what to do. Returns the online ones too (name,
/// directory).
fn storages_now(db: &Db, out: &mut Vec<Item>) -> Vec<(String, PathBuf)> {
    let rows: rusqlite::Result<Vec<(String, String, String)>> = db.read(|c| {
        let mut st = c.prepare("SELECT name, path, id FROM storages ORDER BY name")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            out.push(Item::fail(
                "storage",
                format!("the storages do not read: {e}"),
                "pkgpod admin check",
            ));
            return Vec::new();
        }
    };
    let mut online = Vec::new();
    for (name, path, id) in rows {
        let path = PathBuf::from(path);
        match pkgpod_engine::storage_problem(&path, &id) {
            Some(why) => out.push(
                Item::fail(
                    "storage",
                    offline_said(&why),
                    Engine::storage_remedy(&name, &why),
                )
                .of(&name),
            ),
            None => {
                out.push(Item::ok("storage", format!("online ({})", path.display())).of(&name));
                online.push((name, path));
            }
        }
    }
    online
}

/// What is said of a storage offline for `why`.
fn offline_said(why: &str) -> String {
    format!("offline: {why}; its repositories answer 503")
}

/// Each filesystem of reading `r`: ok, warned of, or past the limit of
/// new bytes.
fn disks(r: &Reading) -> Vec<Item> {
    let remedy = "free room: remove what is not needed (pkgpod cleanup, then pkgpod gc), or move a storage to a larger disk";
    r.fs.iter()
        .map(|f| {
            let figures = format!(
                "{} free of {}, {}% used",
                crate::serving::human(f.free),
                crate::serving::human(f.size),
                f.used
            );
            match f.state {
                DiskState::Ok => Item::ok("disk", figures),
                DiskState::Warn => Item::warn(
                    "disk",
                    format!("{figures}, at or past disk_warn_percent ({}%)", r.warn),
                    remedy,
                ),
                DiskState::Refuse => Item::fail(
                    "disk",
                    format!(
                        "{figures}, at or past disk_refuse_percent ({}%): no new bytes go there",
                        r.refuse
                    ),
                    remedy,
                ),
            }
            .of(f.names())
        })
        .collect()
}

/// The disk thresholds stored: `disk_warn_percent`, `disk_refuse_percent`.
fn thresholds(db: &Db) -> (u8, u8) {
    let count = |s: &settings::Setting| u8::try_from(s.count(db)).unwrap_or(0);
    (
        count(&settings::DISK_WARN_PERCENT),
        count(&settings::DISK_REFUSE_PERCENT),
    )
}

/// Each signing key: its secret key file there and closed to others,
/// and how long it signs.
fn keys(k: &Keys, now: i64) -> Vec<Item> {
    let mut out = Vec::new();
    if let Ok(m) = std::fs::metadata(k.dir())
        && m.mode() & 0o077 != 0
    {
        out.push(Item::warn(
            "key",
            format!(
                "{} is open to more than its owner (mode {})",
                k.dir().display(),
                octal(m.mode())
            ),
            format!("chmod 700 {}", k.dir().display()),
        ));
    }
    let list = match k.list() {
        Ok(l) => l,
        Err(e) => {
            out.push(Item::fail(
                "key",
                format!("the keys do not read: {e}"),
                "pkgpod admin check",
            ));
            return out;
        }
    };
    if list.is_empty() {
        out.push(Item::ok(
            "key",
            "none (a repository that signs needs one: pkgpod key generate)",
        ));
    }
    for key in list {
        let file = k.secret_file(&key.name);
        let again = format!("pkgpod key import {} FILE --replace", key.name);
        if key.missing {
            out.push(
                Item::fail(
                    "key",
                    format!(
                        "its secret key file {} is not there: what it signs is not published",
                        file.display()
                    ),
                    format!(
                        "{again} (FILE: the key, as gpg --export-secret-keys --armor writes it)"
                    ),
                )
                .of(&key.name),
            );
            continue;
        }
        if let Ok(m) = std::fs::metadata(&file)
            && m.mode() & 0o077 != 0
        {
            out.push(
                Item::warn(
                    "key",
                    format!(
                        "{} is open to more than its owner (mode {})",
                        file.display(),
                        octal(m.mode())
                    ),
                    format!("chmod 600 {}", file.display()),
                )
                .of(&key.name),
            );
        }
        let renew = format!(
            "extend it (gpg --quick-set-expire {} 1y) and {again}; or make another (pkgpod key generate {} UID --replace) and give clients its public key",
            key.fingerprint, key.name
        );
        let default = if key.default { ", the default" } else { "" };
        let item = match k.expires(&key.name) {
            Err(e) => Item::fail(
                "key",
                format!("its secret key does not read: {e}"),
                again.clone(),
            ),
            Ok(Some(t)) if t <= now => Item::fail(
                "key",
                format!("expired on {}: clients refuse what it signs", date(t)),
                renew,
            ),
            Ok(Some(t)) if t - now < KEY_SOON => {
                Item::warn("key", format!("expires on {}{default}", date(t)), renew)
            }
            Ok(Some(t)) => Item::ok(
                "key",
                format!("{}, expires on {}{default}", key.fingerprint, date(t)),
            ),
            Ok(None) => Item::ok("key", format!("{}, no expiry{default}", key.fingerprint)),
        };
        out.push(item.of(&key.name));
        // What of it apt's signature policy refuses, or will.
        let ring = k
            .public_key(Some(&key.name))
            .ok()
            .and_then(|b| pkgpod_deb::verify::Keyring::from_bytes(&b).ok());
        for w in ring.map(|r| r.apt_policy_own(now)).unwrap_or_default() {
            let fix = if w.resign {
                format!(
                    "give it new self-signatures in gpg (gpg --quick-set-expire {} 1y, and again with '*' for its subkeys: SHA-256 or better), then {again}",
                    key.fingerprint
                )
            } else {
                format!(
                    "make another key (pkgpod key generate NEW UID) and move to it: pkgpod key rotate {} --to NEW",
                    key.name
                )
            };
            out.push(policy(&w, now, "key", fix).of(&key.name));
        }
    }
    out
}

/// A finding of apt's signature policy ([`pkgpod_deb::verify::Weak`]):
/// a failure once apt refuses it, a warning before (of a mirror's
/// keyring, a warning always: [`keyrings`]).
fn policy(w: &pkgpod_deb::verify::Weak, now: i64, id: &str, fix: String) -> Item {
    if w.from <= now {
        let since = match w.from {
            0 => String::new(),
            t => format!(" since {}", day(t)),
        };
        let said = format!("{}: {}: apt refuses what it signs{since}", w.key, w.what);
        Item::fail(id, said, fix)
    } else {
        let said = format!(
            "{}: {}: apt refuses what it signs from {}",
            w.key,
            w.what,
            day(w.from)
        );
        Item::warn(id, said, fix)
    }
}

/// Every deb mirror's `keyring` that apt on the clients reads (the
/// upstream's keys, of a mirror that does not sign again) by apt's
/// signature policy: what it refuses, or will. A re-signed mirror's
/// clients check the server's key instead, and an rpm mirror's no apt.
/// Warnings only, even once apt refuses a key: the key is the
/// upstream's, which the server cannot mend, and each client's apt
/// applies its own policy (an older release's apt none). A keyring that
/// does not read fails. Read from the database, the server running or
/// not.
fn keyrings(db: &Db, now: i64) -> Vec<Item> {
    let rows: rusqlite::Result<Vec<(String, String)>> = db.read(|c| {
        let mut st = c.prepare(
            "SELECT name, settings FROM repos WHERE kind = 'mirror' AND format = 'deb' ORDER BY name",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            return vec![Item::fail(
                "keyring",
                format!("the mirrors do not read: {e}"),
                "pkgpod admin check",
            )];
        }
    };
    let mut out = Vec::new();
    let mut checked = 0;
    for (name, settings) in rows {
        let settings: Value = serde_json::from_str(&settings).unwrap_or_default();
        let text = settings["keyring"].as_str().unwrap_or("").trim();
        if text.is_empty() || settings["resign"] == Value::Bool(true) {
            continue;
        }
        checked += 1;
        let fix = format!(
            "the upstream's key: add its new key to the keyring (pkgpod repo set {name} keyring=\"$(cat OLD.asc NEW.asc)\"), keeping the old one only while the upstream still signs with it (the syncs kept need neither: they were checked as they were made), or ask the upstream to replace it"
        );
        match pkgpod_deb::verify::Keyring::from_bytes(text.as_bytes()) {
            Ok(ring) => out.extend(ring.apt_policy(now).iter().map(|w| {
                let mut item = policy(w, now, "keyring", fix.clone()).of(&name);
                item.level = Level::Warn;
                item
            })),
            Err(e) => {
                out.push(Item::fail("keyring", format!("it does not read: {e}"), fix).of(&name))
            }
        }
    }
    if out.is_empty() {
        out.push(Item::ok(
            "keyring",
            format!("{checked} mirror keyring(s), none that apt's signature policy refuses"),
        ));
    }
    out
}

/// Every mirror whose `schedule` this build does not read (one kept
/// from before, or an import's): it never syncs by its schedule, and
/// the scheduler warns of it once per start. Read from the database,
/// the server running or not.
fn schedules(db: &Db) -> Vec<Item> {
    let rows: rusqlite::Result<Vec<(String, String)>> = db.read(|c| {
        let mut st =
            c.prepare("SELECT name, settings FROM repos WHERE kind = 'mirror' ORDER BY name")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            return vec![Item::fail(
                "schedule",
                format!("the mirrors do not read: {e}"),
                "pkgpod admin check",
            )];
        }
    };
    let mut out = Vec::new();
    let mut read = 0;
    for (name, settings) in rows {
        let settings: Value = serde_json::from_str(&settings).unwrap_or_default();
        let expr = settings["schedule"].as_str().unwrap_or("").trim();
        if expr.is_empty() {
            continue;
        }
        match crate::jobs::cron::Cron::parse(expr) {
            Ok(_) => read += 1,
            Err(e) => {
                let said = format!("its schedule does not read, so it never syncs by it: {e}");
                let fix = format!(
                    "pkgpod repo set {name} schedule=\"0 */6 * * *\" (five fields: minute hour day month weekday)"
                );
                out.push(Item::fail("schedule", said, fix).of(&name));
            }
        }
    }
    if out.is_empty() {
        out.push(Item::ok(
            "schedule",
            format!("{read} mirror schedule(s), each read"),
        ));
    }
    out
}

/// Every deb repository whose Release files have, or would have, a
/// `Snapshots:` field apt reads none of
/// ([`pkgpod_deb::format::snapshots_ignored`]): a hosted one with urls
/// where a dist's Release has neither an Origin nor a Label, the dist's
/// own or the repository's, as its current version publishes it (apt
/// ignores the field), and a re-signed mirror that keeps its syncs, with
/// urls, where the upstream's Release of a dist it follows has neither
/// an Origin nor a Label (the field is left out of that dist's,
/// [`pkgpod_deb::format::unnamed_dists`]). Warnings only; read from the
/// database and the mirrors' trees, the server running or not.
fn snapshots(db: &Arc<Db>) -> Vec<Item> {
    // Name, kind, settings, its storage's directory, its current tree.
    type Row = (String, String, String, String, Option<pkgpod_base::Digest>);
    let rows: rusqlite::Result<Vec<Row>> = db.read(|c| {
        let mut st = c.prepare(
            "SELECT r.name, r.kind, r.settings, s.path, v.root FROM repos r
             JOIN storages s ON s.name = r.storage
             LEFT JOIN versions v ON v.id = r.current
             WHERE r.format = 'deb' AND r.kind IN ('hosted', 'mirror') ORDER BY r.name",
        )?;
        st.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect()
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            return vec![Item::fail(
                "snapshots",
                format!("the deb repositories do not read: {e}"),
                "pkgpod admin check",
            )];
        }
    };
    let objects = pkgpod_engine::Objects::new(db.clone());
    let mut out = Vec::new();
    for (name, kind, settings, storage, root) in &rows {
        let settings: Value = serde_json::from_str(settings).unwrap_or_default();
        if kind == "mirror" {
            // Its tree, as the engine names it (RepoInfo::tree_dir).
            let tree = Path::new(storage).join("trees").join(name);
            let dists = pkgpod_deb::format::unnamed_dists(&tree, &settings);
            if !dists.is_empty() {
                let said = format!(
                    "the upstream's Release of {} has neither Origin nor Label: its Release files have no Snapshots: field, which apt would ignore (apt update --snapshot reads the current sync)",
                    dists.join(", ")
                );
                let fix = "pin a sync by its address in the sources line: @<label>/ or @<time>/ after the mirror's address";
                out.push(Item::warn("snapshots", said, fix).of(name));
            }
            continue;
        }
        // Its dists, as its current version has them.
        let dists = root
            .and_then(|root| {
                let mut e = pkgpod_engine::Edit::new(&objects, root);
                pkgpod_deb::format::dists(&mut e).ok()
            })
            .unwrap_or_default();
        if let Some((said, fix)) =
            pkgpod_deb::format::hosted_snapshots_ignored(name, &settings, &dists)
        {
            let fix = format!(
                "{fix} (clients that read it before may need apt-get update --allow-releaseinfo-change-origin once)"
            );
            out.push(Item::warn("snapshots", said, fix).of(name));
        }
    }
    if out.is_empty() {
        out.push(Item::ok(
            "snapshots",
            format!(
                "{} deb hosted or mirror repositor(ies), none whose Snapshots line apt ignores",
                rows.len()
            ),
        ));
    }
    out
}

/// The TLS files of the management listener (the configuration's) and
/// of each serving listener: they load as a certificate and its key,
/// the key closed to others. Their expiry is not read.
fn tls(cfg: &Config, all: &[Listener]) -> Vec<Item> {
    let mut out = Vec::new();
    let mut each = |of: &str, cert: &str, key: &str, remedy: String| {
        if cert.is_empty() && key.is_empty() {
            return;
        }
        let item = if cert.is_empty() || key.is_empty() {
            Item::fail(
                "tls",
                "a certificate without its key, or a key without its certificate",
                remedy,
            )
        } else {
            match listeners::tls_acceptor(Path::new(cert), Path::new(key)) {
                Err(e) => Item::fail("tls", e, remedy),
                Ok(_) => match std::fs::metadata(key) {
                    Ok(m) if m.mode() & 0o007 != 0 => Item::warn(
                        "tls",
                        format!("{key} is open to others (mode {})", octal(m.mode())),
                        format!("chmod o-rwx {key}"),
                    ),
                    _ => Item::ok("tls", format!("{cert} and its key load")),
                },
            }
        };
        out.push(item.of(of));
    };
    let path = |p: &Option<PathBuf>| {
        p.as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    };
    each(
        "management",
        &path(&cfg.tls_cert),
        &path(&cfg.tls_key),
        "set tls_cert and tls_key in the configuration file to PEM files that load".into(),
    );
    for l in all.iter().filter(|l| l.enabled) {
        each(
            &l.name,
            &l.cert,
            &l.key,
            format!(
                "pkgpod listener set {} {} --cert FILE --key FILE (PEM files that load)",
                l.name, l.addr
            ),
        );
    }
    out
}

/// The addresses of the management listener (`listen`) and of each
/// serving listener: each read, none taking another's port; with `bind`
/// (the server stopped), each tried.
fn addresses(cfg: &Config, all: &[Listener], bind: bool) -> Vec<Item> {
    let mut out = Vec::new();
    let mut taken: Vec<(String, SocketAddr)> = Vec::new();
    let mut each = |name: &str, addr: &str, remedy: String| {
        let resolved: Vec<SocketAddr> = match addr.to_socket_addrs() {
            Ok(a) => a.collect(),
            Err(e) => {
                out.push(Item::fail("listener", format!("{addr}: {e}"), remedy).of(name));
                return;
            }
        };
        // Port 0: any the system gives, none taken twice.
        let clash = taken.iter().find(|(_, t)| {
            resolved
                .iter()
                .any(|a| a.port() != 0 && listeners::clash(*a, *t))
        });
        if let Some((other, _)) = clash {
            out.push(
                Item::fail(
                    "listener",
                    format!("{addr} takes the port of {other}"),
                    remedy,
                )
                .of(name),
            );
            return;
        }
        taken.extend(resolved.iter().map(|a| (name.to_string(), *a)));
        if !bind {
            out.push(Item::ok("listener", addr.to_string()).of(name));
            return;
        }
        let tried = resolved
            .iter()
            .map(|a| std::net::TcpListener::bind(a).map(drop))
            .find(Result::is_err)
            .unwrap_or(Ok(()));
        use std::io::ErrorKind as E;
        let item = match tried {
            Ok(()) => Item::ok("listener", format!("{addr}: free")),
            Err(e) if e.kind() == E::AddrInUse => Item::fail(
                "listener",
                format!("{addr} is in use by another program"),
                format!("stop it; or {remedy}"),
            ),
            Err(e) if e.kind() == E::PermissionDenied => Item::ok(
                "listener",
                format!(
                    "{addr}: a port below 1024, not tried (the service's unit gives CAP_NET_BIND_SERVICE)"
                ),
            ),
            Err(e) if e.kind() == E::AddrNotAvailable => Item::fail(
                "listener",
                format!("{addr}: no such address on this host"),
                remedy,
            ),
            Err(e) => Item::warn("listener", format!("{addr}: {e}"), remedy),
        };
        out.push(item.of(name));
    };
    each(
        "management",
        &cfg.listen,
        "set listen in the configuration file to another host:port".into(),
    );
    for l in all {
        if !l.enabled {
            continue;
        }
        each(
            &l.name,
            &l.addr,
            format!("pkgpod listener set {} HOST:PORT (another address)", l.name),
        );
    }
    out
}

/// The last run of the garbage collection, the scrub and the audit
/// log's check (one item each, by the task's name): failed or finding
/// problems is a failure, none for [`RUN_STALE`] a warning.
fn last_runs(db: &Db, now: i64) -> Vec<Item> {
    Task::ALL
        .iter()
        .map(|&task| {
            let id = task.name();
            let r = match runs::last(db, task) {
                Ok(Some(r)) => r,
                Ok(None) => return Item::ok(id, "not yet (daily, from an hour after the start)"),
                Err(e) => return Item::fail(id, format!("its last run does not read: {e}"), "pkgpod admin check"),
            };
            let at = date(r.time);
            let check = match task {
                Task::Gc => "pkgpod admin check names the versions that do not read; nothing is collected until they do",
                Task::Scrub => "pkgpod admin check names what each damaged or missing file affects: upload it again, or copy it back from a backup",
                Task::Audit => "pkgpod admin check names the first row changed; the log is not pruned until its chain is whole",
            };
            match r.outcome {
                Outcome::Failed => Item::fail(id, format!("{at} · failed: {}", r.detail), check),
                // How many are left, where the run counts them (the
                // scrub's, after what it settled).
                Outcome::Problems => {
                    let left = match r.counts.get("problems") {
                        Some(n) => format!("{n} problem(s) left"),
                        None => "problems".to_string(),
                    };
                    Item::fail(id, format!("{at} · {left}: {}", r.detail), check)
                }
                Outcome::Ok if now - r.time > RUN_STALE => Item::warn(
                    id,
                    format!("{at} · none since"),
                    "the server's daily run does it: is the server running? (pkgpod gc, or pkgpod cleanup for the audit log, runs one now)",
                ),
                Outcome::Ok if r.detail.is_empty() => Item::ok(id, format!("{at} · ok")),
                Outcome::Ok => Item::ok(id, format!("{at} · {}", r.detail)),
            }
        })
        .collect()
}

/// Settings rows going away or that no setting of this build names, and
/// `console_url`.
fn stored_settings(db: &Db) -> Vec<Item> {
    let mut out = Vec::new();
    match settings::deprecated(db) {
        Ok(rows) if rows.is_empty() => {
            out.push(Item::ok("settings", "none going away, none unknown"));
        }
        Ok(rows) => {
            for (name, why) in rows {
                let item = if why == settings::UNKNOWN {
                    Item::warn(
                        "settings",
                        "no setting of this build: not read, and an import leaves it out",
                        format!(
                            "nothing needs it; to remove it, with the server stopped: sqlite3 {} \"DELETE FROM settings WHERE name = '{name}'\"",
                            db.path().display()
                        ),
                    )
                } else {
                    Item::warn(
                        "settings",
                        format!("going away: {why}"),
                        "set what replaces it, then clear it (pkgpod settings set --help says how)",
                    )
                };
                out.push(item.of(name));
            }
        }
        Err(e) => out.push(Item::fail(
            "settings",
            format!("they do not read: {e}"),
            "pkgpod admin check",
        )),
    }
    out.push(match settings::CONSOLE_URL.text(db) {
        Some(u) => Item::ok("console_url", u),
        None => Item::warn(
            "console_url",
            "not set: the CLI's install script and the CI examples name whatever address a request came to",
            "pkgpod settings set --console-url https://pkg.example.org (the console's public address)",
        ),
    });
    out
}

// ---- `pkgpod admin doctor` ----

/// `pkgpod admin doctor` with configuration file `path`: what the host
/// and the data say, the server stopped or running. Only reads.
pub fn offline(path: &Path) -> Vec<Item> {
    let mut out = Vec::new();
    let Some(cfg) = config(path, &mut out) else {
        return out;
    };
    let owner = data_dir(&cfg, true, &mut out);
    let running = holder(&cfg.data_dir);
    match running {
        Some(pid) => {
            out.push(Item::ok(
                "server",
                format!("running (pid {pid}): pkgpod doctor, as a server admin, asks it what only it knows"),
            ));
            out.push(match nofile_of(pid) {
                Ok(n) => open_files(n, &format!("the server's (pid {pid})")),
                Err(()) => Item::warn(
                    "open_files",
                    format!("/proc/{pid}/limits does not read"),
                    "cat /proc/PID/limits as root",
                ),
            });
        }
        None => {
            out.push(Item::ok("server", "not running"));
            out.push(open_files(
                own_nofile(),
                "this command's (the service's is its unit's LimitNOFILE=)",
            ));
        }
    }
    out.push(clock(clock_synced()));
    if cfg.data_dir.is_dir() {
        out.push(admin_password(&cfg));
    }
    if !owner {
        return out;
    }
    let Some(db) = database(&cfg, &mut out) else {
        return out;
    };
    let online = storages_now(&db, &mut out);
    let (warn, refuse) = thresholds(&db);
    let reading = disk::measure(&disk::statvfs, &cfg.data_dir, online, warn, refuse);
    out.extend(disks(&reading));
    match listeners::list(&db) {
        Ok(all) => {
            out.extend(addresses(&cfg, &all, running.is_none()));
            out.extend(tls(&cfg, &all));
        }
        Err(e) => out.push(Item::fail(
            "listener",
            format!("they do not read: {e}"),
            "pkgpod admin check",
        )),
    }
    let k = Keys::new(
        db.clone(),
        &cfg.data_dir.join("keys"),
        &cfg.data_dir.join("rsa"),
    );
    let now = pkgpod_base::now();
    out.extend(keys(&k, now));
    out.extend(keyrings(&db, now));
    out.extend(schedules(&db));
    out.extend(snapshots(&db));
    out.extend(last_runs(&db, now));
    out.extend(stored_settings(&db));
    out
}

// ---- `GET /api/v1/doctor` ----

/// The running server's storages: those it found offline as it started,
/// and those online whose mark is gone since (a disk unmounted under
/// it: what is written goes to the mount point).
fn storages_running(app: &App) -> Vec<Item> {
    let list = match app.engine.storage_list() {
        Ok(l) => l,
        Err(e) => {
            return vec![Item::fail(
                "storage",
                format!("the storages do not read: {e}"),
                "pkgpod admin check",
            )];
        }
    };
    list.into_iter()
        .map(|s| {
            let item = match (&s.offline, pkgpod_engine::storage_problem(&s.path, &s.id)) {
                (Some(why), _) => Item::fail("storage", offline_said(why), Engine::storage_remedy(&s.name, why)),
                (None, Some(why)) => Item::fail(
                    "storage",
                    format!("online since the start, but now {why}: what is written goes to the directory as it is"),
                    "stop the server, mount its disk, and start the server again",
                ),
                (None, None) => Item::ok("storage", format!("online ({})", s.path.display())),
            };
            item.of(&s.name)
        })
        .collect()
}

/// The running server's serving listeners: each listening, starting (its
/// address held), failed, or disabled.
fn listening(app: &App, all: &[Listener]) -> Vec<Item> {
    all.iter()
        .map(|l| {
            let remedy = || {
                format!(
                    "pkgpod listener set {} HOST:PORT (another address, or files that load); pkgpod job log --grep listener",
                    l.name
                )
            };
            let item = if !l.enabled {
                Item::ok("listener", format!("{}: disabled", l.addr))
            } else if app.listeners.is_running(&l.name) {
                Item::ok("listener", format!("{}: listening", l.addr))
            } else if let Some(e) = app.listeners.error(&l.name) {
                Item::fail("listener", format!("{}: {e}", l.addr), remedy())
            } else {
                Item::warn(
                    "listener",
                    format!("{}: not listening yet (its address may be held)", l.addr),
                    remedy(),
                )
            };
            item.of(&l.name)
        })
        .collect()
}

/// Jobs running longer than [`LONG_JOB`].
fn long_jobs(app: &App, now: i64) -> Vec<Item> {
    let f = crate::jobs::Filter {
        state: Some("running".into()),
        ..Default::default()
    };
    let running = match crate::jobs::find(&app.db, &f, 1000) {
        Ok(j) => j,
        Err(e) => {
            return vec![Item::fail(
                "jobs",
                format!("they do not read: {e}"),
                "pkgpod admin check",
            )];
        }
    };
    let long: Vec<Item> = running
        .iter()
        .filter(|j| j.started.is_some_and(|t| now - t > LONG_JOB))
        .map(|j| {
            let since = j.started.unwrap_or(now);
            Item::warn(
                "jobs",
                format!(
                    "{} of {}, running for {} hours (since {})",
                    j.kind,
                    j.repo,
                    (now - since) / 3600,
                    date(since)
                ),
                format!(
                    "pkgpod job show {} shows its log; pkgpod job cancel {} stops it",
                    j.id, j.id
                ),
            )
            .of(format!("#{}", j.id))
        })
        .collect();
    if long.is_empty() {
        return vec![Item::ok(
            "jobs",
            format!(
                "{} running, none for more than {} hours",
                running.len(),
                LONG_JOB / 3600
            ),
        )];
    }
    long
}

/// Password logins through a proxy `trusted_proxies` does not list
/// ([`crate::auth::lockout::forwarded`]).
fn proxies(app: &App) -> Item {
    let trusted = app.auth.trusted_proxies();
    let Some(f) = crate::auth::lockout::forwarded(app) else {
        return Item::ok(
            "trusted_proxies",
            "no password login came with X-Forwarded-For from a proxy not listed",
        );
    };
    let peer = f
        .peer
        .map_or("an address not known".to_string(), |p| p.to_string());
    let per = crate::ops::limit::PER_ADDRESS;
    let (said, list) = if trusted.is_empty() {
        (
            format!(
                "is unset: failed logins are counted, and locked, by user alone, and the management listener's limit of {per} requests at once per client address is off"
            ),
            peer.clone(),
        )
    } else {
        (
            format!(
                "does not list it: its clients' failed logins are counted as its own, and they share its {per} requests at once on the management listener"
            ),
            format!("{trusted}, {peer}"),
        )
    };
    Item::warn(
        "trusted_proxies",
        format!(
            "a password login came with X-Forwarded-For from {peer} ({}), and trusted_proxies {said}",
            date(f.time)
        ),
        format!("pkgpod settings set --trusted-proxies '{list}' (if that is your reverse proxy)"),
    )
}

/// Webhooks whose last delivery tried did not go.
fn hooks(app: &App) -> Item {
    match crate::ops::webhooks::failing(app) {
        Ok(f) if f.is_empty() => Item::ok("webhooks", "none failing"),
        Ok(f) => Item::warn(
            "webhooks",
            format!("failing: {}", f.join(", ")),
            "pkgpod webhook deliveries NAME says why; once the receiver is fixed, pkgpod webhook retry NAME ID",
        ),
        Err(e) => Item::fail(
            "webhooks",
            format!("they do not read: {e}"),
            "pkgpod admin check",
        ),
    }
}

/// The running server's checks but its upstreams'. Blocking.
fn here(app: &App) -> Vec<Item> {
    let mut out = Vec::new();
    let now = pkgpod_base::now();
    data_dir(&app.cfg, false, &mut out);
    out.push(open_files(own_nofile(), "the server's"));
    out.push(clock(clock_synced()));
    out.push(admin_password(&app.cfg));
    match app.db.read(|c| {
        let mut items = Vec::new();
        schema_of(c, &mut items);
        items.push(integrity(c));
        Ok::<_, rusqlite::Error>(items)
    }) {
        Ok(items) => out.extend(items),
        Err(e) => out.push(Item::fail(
            "database",
            format!("it does not read: {e}"),
            "pkgpod job log --level error",
        )),
    }
    out.extend(storages_running(app));
    out.extend(crate::ops::cache::doctor(app));
    out.extend(disks(&app.disk.reading()));
    match listeners::list(&app.db) {
        Ok(all) => {
            out.extend(listening(app, &all));
            // Clashes only: their addresses are the server's.
            out.extend(
                addresses(&app.cfg, &all, false)
                    .into_iter()
                    .filter(|i| i.level != Level::Ok),
            );
            out.extend(tls(&app.cfg, &all));
        }
        Err(e) => out.push(Item::fail(
            "listener",
            format!("they do not read: {e}"),
            "pkgpod admin check",
        )),
    }
    out.extend(keys(&app.keys, now));
    out.extend(keyrings(&app.db, now));
    out.extend(schedules(&app.db));
    out.extend(snapshots(&app.db));
    out.extend(last_runs(&app.db, now));
    out.extend(long_jobs(app, now));
    out.push(hooks(app));
    out.extend(stored_settings(&app.db));
    out.push(proxies(app));
    out
}

/// A proxy's upstream or a mirror's http(s) source: the repository, the
/// address, and whether a server admin set it (its host may then be
/// internal).
type Upstream = (String, pkgpod_base::addr::HttpAddr, bool);

/// Every proxy's upstream (an OCI proxy's registry's root) and every
/// mirror's http(s) source. Blocking.
fn upstreams_of(app: &App) -> Vec<Upstream> {
    use pkgpod_base::addr::{Address, Use};
    // Name, format, kind, settings, addr_trusted.
    type Row = (String, String, String, String, bool);
    let rows: rusqlite::Result<Vec<Row>> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT name, format, kind, settings, addr_trusted FROM repos
             WHERE kind IN ('proxy', 'mirror') ORDER BY name",
        )?;
        st.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect()
    });
    let mut out = Vec::new();
    for (name, format, kind, settings, trusted) in rows.unwrap_or_default() {
        let settings: Value = serde_json::from_str(&settings).unwrap_or_default();
        let (key, usage) = if kind == Kind::Proxy.as_str() {
            ("upstream", Use::ProxyUpstream { format: &format })
        } else {
            ("source", Use::MirrorSource { format: &format })
        };
        let addr = match Address::parse(settings[key].as_str().unwrap_or(""), usage) {
            Ok(Address::Http(a)) => a,
            Ok(Address::Registry(r)) => r.root().clone(),
            _ => continue,
        };
        out.push((name, addr, trusted));
    }
    out
}

/// Whether each upstream answers a `HEAD` within [`UPSTREAM_WAIT`]
/// (any answer: it is reached), [`UPSTREAMS_AT_ONCE`] at once, as the
/// repository's fetches reach it: warnings only.
async fn upstreams(app: &Arc<App>) -> Vec<Item> {
    use futures_util::StreamExt;
    use pkgpod_net::{Options, Reach, Scope};
    let a = app.clone();
    let all = tokio::task::spawn_blocking(move || upstreams_of(&a))
        .await
        .unwrap_or_default();
    let egress = app.egress();
    let opts = Options::new(format!("pkgpod/{}", pkgpod_base::version())).timeout(UPSTREAM_WAIT);
    let n = all.len();
    let asked = futures_util::stream::iter(all.into_iter().map(|(name, addr, trusted)| {
        let egress = egress.clone();
        let opts = opts.clone();
        async move {
            let reach = if trusted { Reach::Internal } else { Reach::Public };
            let scope = Scope::of(addr.host(), reach);
            let sent = match egress.client(scope, &opts) {
                Ok(c) => match c.head(&addr) {
                    Ok(r) => tokio::time::timeout(UPSTREAM_WAIT, r.send())
                        .await
                        .map_err(|_| format!("no answer within {} s", UPSTREAM_WAIT.as_secs()))
                        .and_then(|r| r.map(drop).map_err(|e| chain(&e))),
                    Err(e) => Err(e.to_string()),
                },
                Err(e) => Err(e.to_string()),
            };
            sent.err().map(|e| {
                Item::warn(
                    "upstream",
                    format!("{}: not reached: {e}", addr.url()),
                    "check the address, the network, and upstream_allow and egress_proxy (pkgpod settings set); its fetches fail meanwhile",
                )
                .of(name)
            })
        }
    }))
    .buffer_unordered(UPSTREAMS_AT_ONCE)
    .collect::<Vec<Option<Item>>>()
    .await;
    let mut failed: Vec<Item> = asked.into_iter().flatten().collect();
    if failed.is_empty() {
        return vec![Item::ok(
            "upstream",
            format!("{n} proxies' and mirrors' upstreams answered"),
        )];
    }
    failed.sort_by(|a, b| a.of.cmp(&b.of));
    failed
}

/// `GET /api/v1/doctor`: the running server's checks.
pub async fn running(app: &Arc<App>) -> Vec<Item> {
    let a = app.clone();
    let mut out = match tokio::task::spawn_blocking(move || here(&a)).await {
        Ok(items) => items,
        Err(e) => vec![Item::fail(
            "doctor",
            format!("the checks failed: {e}"),
            "pkgpod job log --level error",
        )],
    };
    out.extend(upstreams(app).await);
    out
}

// ---- the console ----

/// The console's quick checks, on the Server page's Health and in
/// the admins' notices: the disks as last read, the storages offline,
/// the last runs and the kernel's clock. Blocking (it reads the
/// database), and nothing more.
pub fn quick(app: &App) -> Vec<Item> {
    let mut out = disks(&app.disk.reading());
    let offline: Vec<Item> = match app.engine.storage_list() {
        Ok(l) => l
            .iter()
            .filter_map(|s| {
                let why = s.offline.as_ref()?;
                Some(
                    Item::fail(
                        "storage",
                        offline_said(why),
                        Engine::storage_remedy(&s.name, why),
                    )
                    .of(&s.name),
                )
            })
            .collect(),
        Err(e) => vec![Item::fail(
            "storage",
            format!("the storages do not read: {e}"),
            "pkgpod admin check",
        )],
    };
    if offline.is_empty() {
        out.push(Item::ok("storage", "all online"));
    }
    out.extend(offline);
    out.extend(last_runs(&app.db, pkgpod_base::now()));
    out.push(clock(clock_synced()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first item of `id` (of `of`, when given) among `items`.
    fn find<'a>(items: &'a [Item], id: &str, of: &str) -> &'a Item {
        items
            .iter()
            .find(|i| i.id == id && (of.is_empty() || i.of == of))
            .unwrap_or_else(|| panic!("no {id} {of} in {items:#?}"))
    }

    /// A server's data, as a new one has it, with the disk thresholds
    /// off (how full the machine's disk is is no test's) and its
    /// listener on a port any test may take; its configuration file.
    fn data() -> (tempfile::TempDir, Arc<App>, PathBuf) {
        let (d, app) = crate::serving::proxy::tests::app();
        for s in [&settings::DISK_WARN_PERCENT, &settings::DISK_REFUSE_PERCENT] {
            crate::auth::keys::set_setting(&app.db, s.name, Some("0")).unwrap();
        }
        let l = Listener {
            name: "default".into(),
            addr: "127.0.0.1:0".into(),
            cert: String::new(),
            key: String::new(),
            enabled: true,
        };
        listeners::set(&app.db, &l).unwrap();
        // As the server's umask (0027) makes it.
        use std::os::unix::fs::PermissionsExt;
        let closed = std::fs::Permissions::from_mode(0o640);
        std::fs::set_permissions(app.cfg.db_path(), closed).unwrap();
        let cfg = d.path().join("pkgpod.toml");
        let text = format!(
            "data_dir = \"{}\"\nlisten = \"127.0.0.1:0\"\n",
            app.cfg.data_dir.display()
        );
        std::fs::write(&cfg, text).unwrap();
        (d, app, cfg)
    }

    #[test]
    fn doctor_report_is_its_worst() {
        assert_eq!(worst(&[]), Level::Ok);
        let items = [
            Item::ok("disk", "1 GiB free").of("the data directory"),
            Item::warn("clock", "not synchronized", "timedatectl set-ntp true"),
        ];
        assert_eq!(worst(&items), Level::Warn);
        assert_eq!(items[0].line(), "disk the data directory: 1 GiB free");
        let v = report(&items);
        assert_eq!(v["status"], "warn");
        assert_eq!(
            v["items"][0],
            json!({"id": "disk", "of": "the data directory", "level": "ok", "said": "1 GiB free"})
        );
        assert_eq!(v["items"][1]["remedy"], "timedatectl set-ntp true");
        let back: Vec<Item> = serde_json::from_value(v["items"].clone()).unwrap();
        assert_eq!(back, items);
    }

    /// `admin doctor` of a new server's data: what is wrong with it said
    /// with its fix, nothing fixed; a storage whose mark is gone fails,
    /// as a start would find it, and stays so.
    #[test]
    fn doctor_offline_reads_and_fixes_nothing() {
        let (_d, app, cfg) = data();
        let items = offline(&cfg);
        for (id, of) in [
            ("config", ""),
            ("data_dir", ""),
            ("server", ""),
            ("database", ""),
            ("schema", ""),
            ("integrity", ""),
            ("storage", "main"),
            ("disk", ""),
            ("listener", "management"),
            ("listener", "default"),
            ("key", ""),
            ("gc", ""),
            ("scrub", ""),
            ("audit", ""),
            ("settings", ""),
        ] {
            assert_eq!(
                find(&items, id, of).level,
                Level::Ok,
                "{id} {of}: {items:#?}"
            );
        }
        assert_eq!(
            find(&items, "listener", "default").said,
            "127.0.0.1:0: free"
        );
        let pw = find(&items, "admin_password", "");
        assert_eq!(pw.level, Level::Warn);
        assert!(pw.remedy.as_ref().unwrap().contains("rm "), "{pw:?}");
        let url = find(&items, "console_url", "");
        assert_eq!(url.level, Level::Warn);
        assert!(
            url.remedy
                .as_ref()
                .unwrap()
                .starts_with("pkgpod settings set --console-url")
        );

        let main = app.cfg.default_storage();
        let mark = main.join(pkgpod_engine::MARK);
        std::fs::remove_file(&mark).unwrap();
        let items = offline(&cfg);
        let s = find(&items, "storage", "main");
        assert_eq!(s.level, Level::Fail);
        assert!(
            s.said.starts_with("offline: its directory is empty"),
            "{s:?}"
        );
        assert_eq!(
            s.remedy.as_deref(),
            Some("mount its disk and start the server again")
        );
        std::fs::write(main.join("hello"), "1.0.0").unwrap();
        let s = offline(&cfg)
            .into_iter()
            .find(|i| i.id == "storage")
            .unwrap();
        assert!(s.remedy.unwrap().contains("pkgpod storage adopt main"));
        assert!(!mark.exists(), "never fixed");
        assert_eq!(worst(&offline(&cfg)), Level::Fail);
    }

    /// What is stored: a row no setting names, a failed collection, a
    /// scrub's problems left, a key without its secret key file.
    #[test]
    fn doctor_offline_reads_what_is_stored() {
        let (_d, app, cfg) = data();
        crate::auth::keys::set_setting(&app.db, "hello", Some("1")).unwrap();
        let run = |outcome, detail| {
            runs::Run::new(
                pkgpod_base::now(),
                Duration::ZERO,
                "pkgpod",
                outcome,
                detail,
            )
        };
        let failed = run(Outcome::Failed, "a tree object is missing");
        runs::record(&app.db, Task::Gc, failed).unwrap();
        let found = run(Outcome::Problems, "2 damaged or missing; 1 problems left")
            .count("found", 2)
            .count("problems", 1);
        runs::record(&app.db, Task::Scrub, found).unwrap();
        app.keys
            .generate("acme", "acme <acme@example.invalid>", false)
            .unwrap();
        let items = offline(&cfg);
        let s = find(&items, "settings", "hello");
        assert_eq!(s.level, Level::Warn);
        assert!(s.said.starts_with("no setting of this build"), "{s:?}");
        let gc = find(&items, "gc", "");
        assert_eq!(gc.level, Level::Fail);
        assert!(
            gc.said.ends_with(" · failed: a tree object is missing"),
            "{gc:?}"
        );
        let scrub = find(&items, "scrub", "");
        assert_eq!(scrub.level, Level::Fail);
        assert!(
            scrub
                .said
                .ends_with(" · 1 problem(s) left: 2 damaged or missing; 1 problems left"),
            "{scrub:?}"
        );
        let k = find(&items, "key", "acme");
        assert_eq!(k.level, Level::Ok);
        assert!(k.said.ends_with(", no expiry, the default"), "{k:?}");

        std::fs::remove_file(app.keys.secret_file("acme")).unwrap();
        let items = offline(&cfg);
        let k = find(&items, "key", "acme");
        assert_eq!(k.level, Level::Fail);
        assert!(
            k.remedy
                .as_ref()
                .unwrap()
                .starts_with("pkgpod key import acme FILE --replace")
        );
    }

    /// A database another build's schema made: said so, with the move
    /// to this build; nothing of it read further.
    #[test]
    fn doctor_offline_stops_at_another_schema() {
        let (_d, app, cfg) = data();
        let c = rusqlite::Connection::open(app.cfg.db_path()).unwrap();
        c.execute(
            "UPDATE schema SET digest = 'hello' WHERE component = 'server'",
            [],
        )
        .unwrap();
        let items = offline(&cfg);
        let s = find(&items, "schema", "");
        assert_eq!(s.level, Level::Fail);
        assert!(
            s.remedy.as_ref().unwrap().contains("pkgpod admin import"),
            "{s:?}"
        );
        assert!(!items.iter().any(|i| i.id == "storage"), "{items:#?}");
    }

    /// A configuration file that does not read: that alone.
    #[test]
    fn doctor_offline_without_its_configuration() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("pkgpod.toml");
        std::fs::write(&cfg, "hello = 1\n").unwrap();
        let items = offline(&cfg);
        assert_eq!(items.len(), 1, "{items:#?}");
        assert_eq!(items[0].level, Level::Fail);
    }

    /// `good`'s public key, armored, its self-signatures said to be
    /// made with SHA-1 (the byte that names their digest changed: the
    /// policy reads what a signature says, it checks none).
    fn sha1_signed(good: &pkgpod_deb::sign::PgpKey) -> String {
        use base64::Engine as _;
        let mut b = good.binary_public().unwrap();
        let (mut i, mut sigs) = (0, 0);
        while i < b.len() {
            // A new-format packet header: its tag, then its length.
            assert_eq!(b[i] & 0xc0, 0xc0, "a new-format packet at {i}");
            let tag = b[i] & 0x3f;
            let (len, head) = match b[i + 1] {
                l @ 0..=191 => (usize::from(l), 2),
                l @ 192..=223 => (
                    (usize::from(l) - 192) * 256 + usize::from(b[i + 2]) + 192,
                    3,
                ),
                255 => {
                    let n = u32::from_be_bytes(b[i + 2..i + 6].try_into().unwrap());
                    (n as usize, 6)
                }
                l => panic!("a partial length {l}"),
            };
            if tag == 2 {
                // Version 4: version, type, key algorithm, digest.
                assert_eq!(b[i + head], 4);
                b[i + head + 3] = 2;
                sigs += 1;
            }
            i += head + len;
        }
        assert!(sigs > 0);
        let text = base64::engine::general_purpose::STANDARD.encode(&b);
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n",
            lines.join("\n")
        )
    }

    /// A hosted deb repository with urls but neither origin nor label is
    /// warned of (apt ignores its Snapshots line), with the fix; one
    /// with either, or without urls, is not. A dist of one with an
    /// origin is warned of where its Release has neither field (its own
    /// set to none), the dist named, with the fix of its own.
    #[test]
    fn doctor_warns_of_a_snapshot_line_apt_ignores() {
        let (_d, app, _cfg) = data();
        for (name, settings) in [
            ("bare", json!({"urls": "https://pkg.example.org/bare/"})),
            (
                "named",
                json!({"urls": "https://pkg.example.org/named/", "origin": "acme"}),
            ),
            (
                "labelled",
                json!({"urls": "https://pkg.example.org/l/", "label": "Acme"}),
            ),
            ("local", json!({})),
        ] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "deb".into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let items = snapshots(&app.db);
        assert_eq!(items.len(), 1, "{items:#?}");
        let w = find(&items, "snapshots", "bare");
        assert_eq!(w.level, Level::Warn);
        assert!(w.said.contains("apt ignores the Snapshots: field"), "{w:?}");
        let fix = w.remedy.as_deref().unwrap();
        assert!(fix.starts_with("pkgpod repo set bare origin=bare"), "{fix}");
        app.engine
            .update_settings("bare", &json!({"label": "Acme"}))
            .unwrap();
        let items = snapshots(&app.db);
        assert_eq!(find(&items, "snapshots", "").level, Level::Ok, "{items:#?}");

        app.engine
            .update_settings("named", &json!({"sign": false}))
            .unwrap();
        let dist = |name: &str, origin: &str, label: &str| {
            let p = json!({"name": name, "origin": origin, "label": label});
            app.engine
                .op("named", "dist-set", &p, "test", true)
                .unwrap();
        };
        dist("jammy", "", "");
        dist("noble", "none", "none");
        let items = snapshots(&app.db);
        assert_eq!(items.len(), 1, "{items:#?}");
        let w = find(&items, "snapshots", "named");
        assert_eq!(w.level, Level::Warn);
        assert!(w.said.contains("Release files of dist noble have"), "{w:?}");
        let fix = w.remedy.as_deref().unwrap();
        let want = "pkgpod op named dist-set name=noble origin=named";
        assert!(fix.starts_with(want), "{fix}");
        dist("noble", "", "none");
        let items = snapshots(&app.db);
        assert_eq!(find(&items, "snapshots", "").level, Level::Ok, "{items:#?}");
    }

    /// A re-signed mirror that keeps its syncs, with urls, whose
    /// upstream's Release of a dist has neither an Origin nor a Label is
    /// warned of (its Release files have no Snapshots line), the dist
    /// named, with how to pin a sync instead, in both doctors; once that
    /// Release names one, not.
    #[test]
    fn doctor_warns_of_a_mirror_snapshots_line_left_out() {
        let (_d, app, cfg) = data();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "dists": ["stable"]}),
        };
        app.engine.create_repo(n, "test").unwrap();
        // As it would be stored with its keyring and key.
        let settings = json!({
            "source": "http://127.0.0.1:9/", "dists": ["stable"], "versions": true,
            "resign": true, "urls": ["https://pkg.example.org/acme/"],
        });
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = ?1 WHERE name = 'acme'",
                    [settings.to_string()],
                )
            })
            .unwrap();
        let dist = app
            .engine
            .repo("acme")
            .unwrap()
            .tree_dir()
            .join("dists/stable");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("Release"), "Suite: stable\nCodename: stable\n").unwrap();
        let check = |items: &[Item]| {
            let w = find(items, "snapshots", "acme");
            assert_eq!(w.level, Level::Warn, "{w:?}");
            let said = "the upstream's Release of stable has neither Origin nor Label";
            assert!(w.said.starts_with(said), "{w:?}");
            let fix = w.remedy.as_deref().unwrap();
            assert!(fix.contains("@<label>/ or @<time>/"), "{fix}");
        };
        check(&snapshots(&app.db));
        check(&offline(&cfg));
        std::fs::write(dist.join("Release"), "Origin: Acme\nSuite: stable\n").unwrap();
        let items = snapshots(&app.db);
        assert_eq!(find(&items, "snapshots", "").level, Level::Ok, "{items:#?}");
    }

    /// A deb mirror's keyring whose key's self-signature is made with
    /// SHA-1 is a warning, not a failure (the key is the upstream's),
    /// though apt refuses what that key signs since 2026-02-01, with the
    /// mirror named and the fix, in both doctors; a key as pkgpod makes
    /// one passes, the server's own too. The same keyring of a re-signed
    /// deb mirror, or of an rpm mirror, is none of apt's.
    #[test]
    fn doctor_warns_of_a_sha1_signed_mirror_keyring() {
        let (_d, app, cfg) = data();
        let good = pkgpod_deb::sign::PgpKey::generate("acme <acme@example.org>").unwrap();
        let fine = String::from_utf8(good.armored_public().unwrap()).unwrap();
        let old = sha1_signed(&good);
        let rows = [
            ("good", "deb", fine),
            ("old", "deb", old.clone()),
            ("resigned", "deb", old.clone()),
            ("hello", "rpm", old),
        ];
        for (name, format, keyring) in rows {
            let settings = match format {
                "deb" => {
                    json!({"source": "http://127.0.0.1:9/", "dists": ["x"], "keyring": keyring})
                }
                _ => json!({"source": "http://127.0.0.1:9/", "keyring": keyring}),
            };
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: format.into(),
                kind: Kind::Mirror,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = json_set(settings, '$.resign', json('true'))
                     WHERE name = 'resigned'",
                    [],
                )
            })
            .unwrap();
        app.keys
            .generate("main", "acme <acme@example.org>", false)
            .unwrap();
        let fpr = good.fingerprint();
        let check = |items: &[Item]| {
            let k = find(items, "keyring", "old");
            assert_eq!(k.level, Level::Warn, "{k:?}");
            let fails = items
                .iter()
                .filter(|i| i.id == "keyring" && i.level == Level::Fail);
            assert_eq!(fails.count(), 0, "{items:#?}");
            let said = format!(
                "{fpr}: its self-signature on user ID \"acme <acme@example.org>\" is made with SHA-1: apt refuses what it signs since 2026-02-01"
            );
            assert_eq!(k.said, said);
            let fix = k.remedy.as_deref().unwrap();
            assert!(fix.contains("pkgpod repo set old keyring="), "{fix}");
            let other = items.iter().filter(|i| i.id == "keyring" && i.of != "old");
            assert_eq!(other.count(), 0, "{items:#?}");
            let keys = items.iter().filter(|i| i.id == "key" && i.of == "main");
            assert!(keys.clone().all(|i| i.level == Level::Ok), "{items:#?}");
            assert_eq!(keys.count(), 1, "{items:#?}");
        };
        let mut items = keyrings(&app.db, pkgpod_base::now());
        items.extend(keys(&app.keys, pkgpod_base::now()));
        check(&items);
        check(&offline(&cfg));
        // None refused: one line says how many were read.
        app.engine.delete_repo("old").unwrap();
        let items = keyrings(&app.db, pkgpod_base::now());
        assert_eq!(items.len(), 1, "{items:#?}");
        assert_eq!(items[0].level, Level::Ok);
        let ok = "1 mirror keyring(s), none that apt's signature policy refuses";
        assert_eq!(items[0].said, ok);
    }

    /// A mirror whose schedule this build does not read (one kept from
    /// before) fails, named, with the fix, in both doctors; one it reads
    /// passes.
    #[test]
    fn doctor_fails_a_mirror_schedule_it_does_not_read() {
        let (_d, app, cfg) = data();
        for name in ["good", "old"] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Mirror,
                storage: None,
                settings: json!({"source": "http://127.0.0.1:9/", "schedule": "@daily"}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let items = schedules(&app.db);
        assert_eq!(items.len(), 1, "{items:#?}");
        assert_eq!(items[0].said, "2 mirror schedule(s), each read");
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = json_set(settings, '$.schedule', '0 25 * * *')
                     WHERE name = 'old'",
                    [],
                )
            })
            .unwrap();
        let check = |items: &[Item]| {
            let s = find(items, "schedule", "old");
            assert_eq!(s.level, Level::Fail, "{s:?}");
            assert!(s.said.contains("never syncs by it"), "{s:?}");
            let fix = s.remedy.as_deref().unwrap();
            assert!(fix.contains("pkgpod repo set old schedule="), "{fix}");
            let other = items.iter().filter(|i| i.id == "schedule" && i.of != "old");
            assert_eq!(other.count(), 0, "{items:#?}");
        };
        check(&schedules(&app.db));
        check(&offline(&cfg));
    }

    /// The running server's own: a storage whose mark went since it
    /// started, a login through a proxy it does not trust, a job running
    /// long, an upstream that does not answer, and the console's subset.
    #[tokio::test(flavor = "multi_thread")]
    async fn doctor_running_tells_what_only_it_knows() {
        let (_d, app, _cfg) = data();
        app.engine.check_storages().unwrap();
        let dead = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let up = format!("http://{dead}/");
        let p = crate::serving::proxy::tests::proxy_repo(&app, "hello", "files", &up);
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", "192.0.2.7".parse().unwrap());
        let peer = Some("10.0.0.9".parse().unwrap());
        assert_eq!(crate::auth::lockout::client_of(&app, peer, &h), "");
        let long_ago = pkgpod_base::now() - LONG_JOB - 60;
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO jobs (repo, kind, state, actor, created, started)
                     VALUES (?1, 'sync', 'running', 'test', ?2, ?2)",
                    rusqlite::params![p.id, long_ago],
                )
            })
            .unwrap();
        std::fs::remove_file(app.cfg.default_storage().join(pkgpod_engine::MARK)).unwrap();

        let items = running(&app).await;
        let s = find(&items, "storage", "main");
        assert_eq!(s.level, Level::Fail);
        assert!(
            s.said
                .starts_with("online since the start, but now its directory is empty"),
            "{s:?}"
        );
        let t = find(&items, "trusted_proxies", "");
        assert_eq!(t.level, Level::Warn);
        assert!(
            t.said.contains("from 10.0.0.9") && t.said.contains("is unset"),
            "{t:?}"
        );
        let off = "limit of 8 requests at once per client address is off";
        assert!(t.said.contains(off), "{t:?}");
        assert_eq!(
            t.remedy.as_deref(),
            Some(
                "pkgpod settings set --trusted-proxies '10.0.0.9' (if that is your reverse proxy)"
            )
        );
        let j = items
            .iter()
            .find(|i| i.id == "jobs" && i.level == Level::Warn)
            .unwrap();
        assert!(
            j.said.starts_with("sync of hello, running for 6 hours"),
            "{j:?}"
        );
        let u = find(&items, "upstream", "hello");
        assert_eq!(u.level, Level::Warn);
        assert!(u.said.starts_with(&format!("{up}: not reached")), "{u:?}");
        for id in [
            "schema",
            "integrity",
            "webhooks",
            "console_url",
            "open_files",
            "clock",
        ] {
            find(&items, id, "");
        }

        app.disk.sample(&app);
        let quick = quick(&app);
        let ids: std::collections::BTreeSet<&str> = quick.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            ids,
            ["audit", "clock", "disk", "gc", "scrub", "storage"].into()
        );
        // As the server found it at its start.
        assert_eq!(find(&quick, "storage", "").said, "all online");
    }
}
