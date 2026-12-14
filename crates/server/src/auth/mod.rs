// SPDX-License-Identifier: AGPL-3.0-only

//! Users, teams, rights, tokens and console sessions.
//!
//! Rights: a server admin may do everything. Others get a role per
//! repository (read < write < admin) from grants to themselves or their
//! teams; a grant on `*` covers every repository. A public repository
//! may be read by anyone, an internal one by every caller with a user.
//! A token acts for its user, limited to the repositories it names (all
//! if none) and to its role: read, write, or admin (when asked for): on
//! a repository it does the least of its role and its user's. Only a
//! server admin's of role admin naming no repository acts as one. A
//! token that names a repository only by `repo:prefix/` entries reads
//! it, and writes a files repository only under those prefixes
//! ([`Fence`]).

pub mod audit;
pub mod device;
pub mod factors;
pub mod hosts;
pub mod keys;
// Lane b (P10b): passwords an LDAP directory checks.
pub mod ldap;
pub mod lockout;
pub mod oidc;
pub mod repo_token;
pub mod rsa_key;
pub mod seal;
pub mod sessions;
pub mod steps;
pub mod usign_key;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use pkgpod_base::db::Db;
use pkgpod_base::{now, random_hex};
use pkgpod_proto::Visibility;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{Error, Result};
use lockout::Refused;
pub use steps::TotpCheck;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Read,
    Write,
    Admin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Read => "read",
            Role::Write => "write",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Result<Role> {
        Ok(match s {
            "read" => Role::Read,
            "write" => Role::Write,
            "admin" => Role::Admin,
            _ => {
                return Err(Error::Invalid(format!(
                    "unknown role {s:?}: read, write or admin"
                )));
            }
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    #[serde(skip)]
    pub id: i64,
    pub name: String,
    pub admin: bool,
    pub disabled: bool,
    pub created: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Team {
    pub name: String,
    /// Its members, its admins among them.
    pub members: Vec<String>,
    /// Those of its members who manage it: its members and their roles.
    pub admins: Vec<String>,
}

/// What a member is to a team.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamRole {
    Member,
    /// Manages the team's members and their roles.
    Admin,
}

/// Who changes a team's members ([`Auth::change_member`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangedBy {
    /// A server admin, who may take a team's last admin away.
    ServerAdmin,
    /// The user of this id, as one of the team's admins: refused unless
    /// they are one as the change is made.
    TeamAdmin(i64),
}

/// A change of a team's members ([`Auth::change_member`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberChange {
    /// In the team as a member; one in it already keeps their role.
    Join,
    /// Out of the team, an admin of it too.
    Leave,
    /// An admin of the team, put in it if not yet.
    Admin,
    /// A member of the team, no longer an admin; must be in it.
    Unadmin,
}

#[derive(Debug, Clone, Serialize)]
pub struct Grant {
    pub repo: String,
    /// `user:<name>` or `team:<name>`.
    pub subject: String,
    pub role: Role,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TokenInfo {
    pub id: i64,
    pub user: String,
    pub name: String,
    /// How it was made: user (token create), login (pkgpod login),
    /// trust (a trust rule's, for a CI's OIDC token), master (one that
    /// makes host tokens) or host (one a master token made).
    pub kind: String,
    /// Repositories it may be used for, each whole (`repo`) or by path
    /// prefixes (`repo:prefix/`, see [`Fence`]); empty: all the user's.
    pub repos: Vec<String>,
    /// The most it may do, whatever its user may.
    pub role: Role,
    /// It may do what cannot be undone, as its user may.
    pub destroy: bool,
    pub expires: Option<i64>,
    pub created: i64,
    pub used: Option<i64>,
    /// The client address of its last use, where the server knew it
    /// (as login locks count it, [`lockout::client_addr`]).
    pub used_addr: Option<String>,
    /// A host token's host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// A master token's host tokens, by host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<TokenInfo>>,
}

/// How a token was made (its row's `kind` and `rule`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// By `token create`: the API, the console.
    User,
    /// By `pkgpod login`.
    Login,
    /// Given by the trust rule of this id for a CI's OIDC token.
    Trust { rule: i64 },
    /// A repository's, of no user: it reads that repository alone
    /// ([`repo_token`]).
    Repo,
    /// One that only makes host tokens (of role read); it reads
    /// nothing itself.
    Master,
    /// One a master token (its row's `parent`) made for one host (its
    /// row's `host`).
    Host,
}

impl TokenKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenKind::User => "user",
            TokenKind::Login => "login",
            TokenKind::Trust { .. } => "trust",
            TokenKind::Repo => "repo",
            TokenKind::Master => "master",
            TokenKind::Host => "host",
        }
    }

    fn rule(self) -> Option<i64> {
        match self {
            TokenKind::Trust { rule } => Some(rule),
            _ => None,
        }
    }
}

/// What a token limits its user to.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// The repositories it names: `repo` whole, or `repo:prefix/`, a
    /// repository it writes only under that path ([`Caller::fence`]).
    pub repos: Vec<String>,
    /// The most it may do on a repository, whatever its user may; only
    /// a server admin's of `admin` naming no repository acts as one.
    pub role: Role,
    /// Given for a CI job's OIDC token (a trust rule): it changes no
    /// trust rule, whatever its user may.
    pub exchanged: bool,
    /// A publisher token, of a trust rule without a user (`trust:<rule>`):
    /// it writes (or reads) its repositories and nothing else, whoever
    /// is granted what.
    pub publisher: Option<String>,
    /// When the token stops working, if it does: a token it makes
    /// stops then too.
    pub expires: Option<i64>,
    /// Where what it deploys comes from, for a token a trust rule gave:
    /// what its CI job's OIDC token said of it, kept with the token (its
    /// row's `claims`), which the versions it makes keep.
    pub provenance: Option<Arc<serde_json::Value>>,
    /// The token's id (a row of `tokens`); none for a repository's or a
    /// publisher token.
    pub id: Option<i64>,
    /// It may do what cannot be undone, as its user may
    /// ([`Auth::may_destroy`]).
    pub destroy: bool,
    /// Lane s (P10c): when it was made, of a row of `tokens` (none for
    /// a repository's or a publisher token), read with the rest: what
    /// tells whether its end is told to its client
    /// ([`crate::ops::token_care::ends_soon`]) with no read of its own.
    pub made: Option<i64>,
}

/// Who makes a request.
#[derive(Debug, Clone, Default)]
pub struct Caller {
    pub user: Option<User>,
    pub scope: Option<Scope>,
}

impl Caller {
    /// A caller without credentials.
    pub fn anonymous() -> Caller {
        Caller::default()
    }

    /// Whether the caller sent no credentials at all: the one question
    /// every place that asks an anonymous caller to log in (401) asks.
    /// A trust rule's token without a user is not anonymous: it logged
    /// in, as `trust:<rule>`, with its rule's rights and no other.
    pub fn is_anonymous(&self) -> bool {
        self.user.is_none() && self.scope.is_none()
    }

    pub fn name(&self) -> &str {
        match (&self.user, &self.scope) {
            (Some(u), _) => u.name.as_str(),
            (
                None,
                Some(Scope {
                    publisher: Some(p), ..
                }),
            ) => p.as_str(),
            _ => "anonymous",
        }
    }

    /// Whether the caller's token, if it is limited to some
    /// repositories, names `repo` (whole or by a path prefix): one that
    /// names none reaches every repository, but a publisher token's (a
    /// trust rule's) reaches none.
    pub fn in_scope(&self, repo: &str) -> bool {
        self.scope.as_ref().is_none_or(|s| {
            s.repos.iter().any(|r| entry_repo(r) == repo)
                || (s.repos.is_empty() && s.publisher.is_none())
        })
    }

    /// Where the caller's token writes `repo`, if it names it only by
    /// `repo:prefix/` entries: under those prefixes alone. None: it
    /// names it whole or names no repository, or there is no token.
    /// Such a token reads the repository ([`Auth::role`]) and writes
    /// only where a write checks its paths ([`Auth::fenced_role`]).
    pub fn fence(&self, repo: &str) -> Option<Fence> {
        let s = self.scope.as_ref().filter(|s| s.publisher.is_none())?;
        let mut prefixes = Vec::new();
        for e in &s.repos {
            match e.split_once(':') {
                None if e == repo => return None,
                Some((r, p)) if r == repo => prefixes.push(p.to_string()),
                _ => {}
            }
        }
        (!prefixes.is_empty()).then(|| Fence {
            repo: repo.to_string(),
            prefixes,
        })
    }

    /// A server admin, not limited by a token: a session or a password
    /// of one, or a token of role admin that names no repository.
    pub fn is_admin(&self) -> bool {
        self.user.as_ref().is_some_and(|u| u.admin)
            && self
                .scope
                .as_ref()
                .is_none_or(|s| s.repos.is_empty() && s.role == Role::Admin)
    }
}

/// The paths of a repository a token writes under, where it names the
/// repository only by `repo:prefix/` entries ([`Caller::fence`]): a
/// files repository's, whose every write is checked against them (an
/// upload's or a PUT's path and link, the paths an operation or a
/// removal changes); nowhere else, and in no other format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    repo: String,
    /// Each ends in `/`.
    prefixes: Vec<String>,
}

impl Fence {
    pub fn prefixes(&self) -> &[String] {
        &self.prefixes
    }

    /// Whether `path` (a file's, or a directory's ending in `/`) is
    /// under one of the prefixes.
    pub fn covers(&self, path: &str) -> bool {
        let p = path.trim_start_matches('/');
        self.prefixes.iter().any(|x| p.starts_with(x.as_str()))
    }

    /// Refuses the first of `paths` that is under none of the prefixes
    /// (403).
    pub fn check<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
        match paths.into_iter().find(|p| !self.covers(p)) {
            None => Ok(()),
            Some(p) => Err(Error::Forbidden(format!(
                "this token may write only under {}, not at {p}",
                self.said()
            ))),
        }
    }

    /// Its entries, as the token names them.
    pub fn said(&self) -> String {
        let all: Vec<String> = self
            .prefixes
            .iter()
            .map(|p| format!("{}:{p}", self.repo))
            .collect();
        all.join(", ")
    }
}

/// The repository a token's entry names: `repo`, or `repo:prefix/`'s.
pub fn entry_repo(entry: &str) -> &str {
    entry.split_once(':').map_or(entry, |(r, _)| r)
}

/// A token's entry as it is kept: `repo`, or `repo:prefix/` with its
/// prefix a path of the repository (no leading `/`, one at its end,
/// segments a file's path may have). Surrounding blanks are dropped.
pub fn scope_entry(entry: &str) -> Result<String> {
    let entry = entry.trim();
    let Some((repo, prefix)) = entry.split_once(':') else {
        return Ok(entry.to_string());
    };
    let p = prefix.trim().trim_matches('/');
    if p.is_empty() {
        return Err(Error::field(
            "repos",
            format!("{entry}: a path prefix after ':' (repo:dir/), or the repository alone"),
        ));
    }
    pkgpod_files::check_path(p).map_err(|e| Error::field("repos", format!("{entry}: {e}")))?;
    Ok(format!("{}:{p}/", repo.trim()))
}

/// Whether entry `e` reaches no more than one of `of`: the same
/// repository whole, or under a prefix one of them has (a token makes
/// one of its own entries or narrower ones, never wider).
pub fn entry_within(e: &str, of: &[String]) -> bool {
    let (repo, prefix) = (entry_repo(e), e.split_once(':').map(|x| x.1));
    of.iter().any(|o| match o.split_once(':') {
        None => o == repo,
        Some((r, p)) => r == repo && prefix.is_some_and(|x| x.starts_with(p)),
    })
}

/// Token prefix: lets a password field tell a token from a password.
pub const TOKEN_PREFIX: &str = "pkgpod_";

/// Random base62 characters of a token, after its prefix (178 bits).
const TOKEN_RANDOM: usize = 30;

/// Base62 characters of a token's checksum, after the random ones: the
/// CRC32 of those, most significant first, `0` filled.
const TOKEN_CHECK: usize = 6;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// A new token (an API token or a publisher token): `pkgpod_`, 30
/// random base62 characters and their checksum in 6 more. A leak
/// scanner tells one by its shape and checksum offline, and a token
/// mistyped is refused before the database is read ([`well_formed`]).
pub(crate) fn new_token() -> String {
    let mut random = String::with_capacity(TOKEN_RANDOM);
    while random.len() < TOKEN_RANDOM {
        // 248 is 4 * 62: the bytes above it would favour the first
        // characters.
        for b in rand::random::<[u8; 32]>() {
            if b < 248 && random.len() < TOKEN_RANDOM {
                random.push(BASE62[usize::from(b % 62)] as char);
            }
        }
    }
    let check = token_check(&random);
    let check = std::str::from_utf8(&check).expect("base62");
    format!("{TOKEN_PREFIX}{random}{check}")
}

/// The checksum of a token's random characters: their CRC32 in base62.
fn token_check(random: &str) -> [u8; TOKEN_CHECK] {
    let mut n = crc32fast::hash(random.as_bytes());
    let mut out = [b'0'; TOKEN_CHECK];
    for c in out.iter_mut().rev() {
        *c = BASE62[(n % 62) as usize];
        n /= 62;
    }
    out
}

/// Whether `token` has the shape of one pkgpod makes (`new_token`):
/// its prefix, 30 base62 characters and their checksum. Anything else
/// (a typo, an older shape) is no token, told without the database.
pub fn well_formed(token: &str) -> bool {
    let Some(rest) = token.strip_prefix(TOKEN_PREFIX) else {
        return false;
    };
    rest.len() == TOKEN_RANDOM + TOKEN_CHECK
        && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        && token_check(&rest[..TOKEN_RANDOM]) == rest.as_bytes()[TOKEN_RANDOM..]
}

/// Days a login token (`pkgpod login`) lasts at most, and by default.
pub const LOGIN_DAYS: i64 = 90;

pub fn check_user_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))
    {
        return Err(Error::Invalid(format!(
            "invalid name {name:?}: letters, digits, '-', '_', '.', '@'"
        )));
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String> {
    if password.chars().count() < 8 {
        return Err(Error::Invalid(
            "a password needs at least 8 characters".into(),
        ));
    }
    // A login reads such a password as a token, so it could never log in.
    if password.starts_with(TOKEN_PREFIX) {
        return Err(Error::Invalid(format!(
            "a password may not begin with {TOKEN_PREFIX}: tokens do"
        )));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| Error::Invalid(format!("hashing the password: {e}")))
}

/// Password checks at once: each takes ~19 MiB and a fraction of a
/// second on purpose, so a flood of guesses waits its turn instead of
/// taking the machine.
const CHECKS_AT_ONCE: usize = 4;

/// How long a check waits for its turn before it counts as failed.
const CHECK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

fn verify_password(password: &str, hash: &str) -> bool {
    static SLOTS: (Mutex<usize>, std::sync::Condvar) = (Mutex::new(0), std::sync::Condvar::new());
    let (lock, cv) = &SLOTS;
    {
        let busy = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (mut busy, to) = cv
            .wait_timeout_while(busy, CHECK_WAIT, |b| *b >= CHECKS_AT_ONCE)
            .unwrap_or_else(|e| e.into_inner());
        if to.timed_out() && *busy >= CHECKS_AT_ONCE {
            return false;
        }
        *busy += 1;
    }
    let ok = PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    });
    *lock.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
    cv.notify_one();
    ok
}

/// Hash of a password nobody has, checked for unknown users so a failed
/// login takes the same time either way.
fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password(&random_hex(16)).expect("hashing"))
}

fn sha(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}

/// Where a token deploys from, as its row's `claims` keep it: none for
/// none, or for a value this build does not read.
fn provenance(claims: Option<String>) -> Option<Arc<serde_json::Value>> {
    let v: serde_json::Value = serde_json::from_str(&claims?).ok()?;
    v.is_object().then(|| Arc::new(v))
}

pub struct Auth {
    db: Arc<Db>,
    /// Digests of (user, hash, password) already verified: apt sends many
    /// requests and argon2 is slow on purpose.
    verified: Mutex<HashSet<[u8; 32]>>,
    failed: Mutex<Failed>,
    /// The warnings of failed-login rows the database refused
    /// ([`Auth::held_back`]).
    held_said: Mutex<HeldSaid>,
    /// Failed password logins in a row, by user and client address
    /// ([`lockout`]).
    counts: lockout::Counts,
    /// The proxies `trusted_proxies` lists, once read.
    trusted: RwLock<Option<Arc<lockout::Nets>>>,
    /// Checks an authenticator app's code against its seed at a time,
    /// past the last step taken: the step it matched
    /// ([`steps::TotpCheck`]).
    pub totp_check: steps::TotpCheck,
    /// The file the first admin's password was written to
    /// ([`Auth::bootstrap`]): deleted once that password changes, by
    /// whatever way ([`Auth::set_password`]).
    pub admin_file: Option<std::path::PathBuf>,
}

/// What is left to do after a right password ([`Auth::sign_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing: signed in.
    Done,
    /// A second step: an authenticator app's code, a recovery code or
    /// a security key.
    Second,
    /// Turning a second step on, which the server asks of the user
    /// (`two_factor`) before anything else.
    Enroll,
}

/// A console session's state: its second step still to come, only
/// turning one on, or signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Pending,
    Enroll,
    Full,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Pending => "pending",
            SessionState::Enroll => "enroll",
            SessionState::Full => "full",
        }
    }

    fn parse(s: &str) -> Option<SessionState> {
        match s {
            "pending" => Some(SessionState::Pending),
            "enroll" => Some(SessionState::Enroll),
            "full" => Some(SessionState::Full),
            _ => None,
        }
    }
}

/// A session as a sign-in makes it ([`Auth::start_session`]).
#[derive(Debug, Clone)]
pub struct NewSession<'a> {
    pub state: SessionState,
    /// How it was made: password, totp, recovery, webauthn, sso, ldap,
    /// device (the column's set).
    pub method: &'static str,
    /// The client's address, as login locks count it
    /// ([`lockout::client_addr`]).
    pub addr: &'a str,
    /// Its user agent (cut to [`MAX_UA`] characters).
    pub ua: &'a str,
}

/// The most of a user agent a session keeps.
pub const MAX_UA: usize = 200;

/// How long a full console session lasts, in seconds.
pub const SESSION_SECS: i64 = 12 * 3600;

/// What a password check found.
enum Checked {
    /// Right, and nothing more to ask: no second step, none to turn on.
    Ok(Caller),
    /// Right, and its user signs in in two steps.
    Second(Caller),
    /// Right, and its user must turn two-step sign-in on first.
    Enroll(Caller),
    /// Logins locked until then.
    Locked(i64),
    /// Wrong: who `name` is for the audit ("" a user, or "unknown
    /// users"), and whether it is a user's.
    Wrong { who: &'static str, user: bool },
}

/// The seconds left of a lock until `until` at `now` (one at least).
fn left(until: i64, now: i64) -> u64 {
    (until - now).max(1) as u64
}

/// Failed logins by (user, who, where), each counted in an audit row.
type Failed = HashMap<FailedKey, Failures>;

/// Whose failed logins a row counts, and where: the user (empty for
/// unknown users and tokens, which `who` names), who, where.
type FailedKey = (String, &'static str, &'static str);

/// The warnings of failed-login rows the database refused: when the last
/// was logged, and the refusals not logged since.
#[derive(Default)]
struct HeldSaid {
    at: Option<i64>,
    more: u64,
}

/// Failed logins of a user (or of unknown users, or of tokens) at one
/// place.
struct Failures {
    /// The audit row counting them; none while the database refuses it
    /// (it is tried again now and then, with the count then).
    id: Option<i64>,
    /// When the first was.
    first: i64,
    n: u64,
    /// The count the row says, and when it was written.
    shown: u64,
    written: i64,
}

/// Failed logins of a user at one place within this many seconds of
/// the first are counted in one audit row.
const FAILED_ROW_SECS: i64 = 3600;

/// After the first few, a row's count is written at most this often:
/// a token or a disabled user is refused without a password check, so
/// failures can come as fast as requests do.
const FAILED_WRITE_SECS: i64 = 10;

/// Lane s (P10c): while the database refuses failed-login rows, the
/// warning that says so is logged at most this often, for all of them
/// together: a flood of failures logs one line a minute, not one each.
const HELD_SAID_SECS: i64 = 60;

/// What a failed-login audit row says: where, how many times, and who
/// unless it names the user.
fn failed_detail(who: &str, surface: &str, n: u64) -> String {
    let times = if n == 1 { "time" } else { "times" };
    if who.is_empty() {
        format!("{surface}, {n} {times}")
    } else {
        format!("{surface}, {n} {times}, {who}")
    }
}

/// Logs an audit row the database did not take (`e`): `actor` did
/// `action` to `target`, with `detail`.
fn not_in_log(actor: &str, action: &str, target: &str, detail: &str, e: &dyn std::fmt::Display) {
    // An empty target (the server's) or detail leaves no gap.
    let sp = |s: &str| if s.is_empty() { "" } else { " " };
    tracing::warn!(
        "not in the audit log: {actor} {action}{}{target}: {detail}{}({e})",
        sp(target),
        sp(detail)
    );
}

/// Writes the failed-login counts held back every
/// `FAILED_WRITE_SECS`: a burst that stops is counted whole without a
/// failure after it.
pub fn failed_writer(app: Arc<crate::App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let every = std::time::Duration::from_secs(FAILED_WRITE_SECS as u64);
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            let app = app.clone();
            let _ = tokio::task::spawn_blocking(move || app.auth.flush_failed()).await;
        }
    })
}

/// Logs the failed logins of tokens at `surface` as their row is
/// written: each of the first ten, then with the count now and then.
fn log_tokens(who: &str, surface: &str, n: u64) {
    if who == "tokens" {
        let times = if n == 1 { "time" } else { "times" };
        tracing::warn!("failed login: a token on {surface} ({n} {times})");
    }
}

const USER_COLS: &str = "id, name, admin, disabled, created";

fn row_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        name: r.get(1)?,
        admin: r.get(2)?,
        disabled: r.get(3)?,
        created: r.get(4)?,
    })
}

impl Auth {
    pub fn new(db: Arc<Db>) -> Auth {
        Auth {
            db,
            verified: Mutex::new(HashSet::new()),
            failed: Mutex::new(HashMap::new()),
            held_said: Mutex::new(HeldSaid::default()),
            counts: lockout::Counts::default(),
            trusted: RwLock::new(None),
            totp_check: crate::mfa::totp::verify,
            admin_file: None,
        }
    }

    // ---- users ----

    pub fn users(&self) -> Result<Vec<User>> {
        Ok(self.db.read(|c| {
            let mut st = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY name"))?;
            let v = st
                .query_map([], row_user)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?)
    }

    pub fn user(&self, name: &str) -> Result<User> {
        self.db
            .read(|c| {
                c.query_row(
                    &format!("SELECT {USER_COLS} FROM users WHERE name = ?1"),
                    [name],
                    row_user,
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no user {name}")))
    }

    pub fn create_user(&self, name: &str, password: &str, admin: bool) -> Result<User> {
        check_user_name(name)?;
        let hash = hash_password(password)?;
        self.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO users (name, password, admin, created) VALUES (?1, ?2, ?3, ?4)",
                    params![name, hash, admin, now()],
                )
            })
            .map_err(|e| unique(e, &format!("user {name} exists")))?;
        self.user(name)
    }

    /// Sets `name`'s password. Its console sessions end with it, and an
    /// authenticator app not confirmed yet, and
    /// its tokens too (every one: logins', token create's, trust rules')
    /// when `drop_tokens` says, at once. Returns how many tokens went.
    pub fn set_password(&self, name: &str, password: &str, drop_tokens: bool) -> Result<usize> {
        let hash = hash_password(password)?;
        let first_admin = self.first_admin_file(name, password);
        let dropped = self.db.write(|tx| {
            let Some(id) = tx
                .query_row("SELECT id FROM users WHERE name = ?1", [name], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
            else {
                return Ok(None);
            };
            tx.execute(
                "UPDATE users SET password = ?1 WHERE id = ?2",
                params![hash, id],
            )?;
            tx.execute("DELETE FROM sessions WHERE user = ?1", [id])?;
            // An authenticator app being set up goes too: one begun by
            // whoever knew the old password is not turned on later.
            tx.execute(
                "DELETE FROM user_totp WHERE user = ?1 AND confirmed IS NULL",
                [id],
            )?;
            let n = if drop_tokens {
                tx.execute("DELETE FROM tokens WHERE user = ?1", [id])?
            } else {
                0
            };
            Ok::<_, rusqlite::Error>(Some(n))
        })?;
        let dropped = dropped.ok_or_else(|| Error::NotFound(format!("no user {name}")))?;
        if let Some(f) = first_admin {
            match std::fs::remove_file(&f) {
                Ok(()) => tracing::info!("{}: the first admin's password changed", f.display()),
                Err(e) => tracing::warn!("{}: {e}", f.display()),
            }
        }
        Ok(dropped)
    }

    /// The file of the first admin's password ([`Auth::admin_file`]),
    /// if it is there and holds the password `name` signs in with now,
    /// not `new`.
    fn first_admin_file(&self, name: &str, new: &str) -> Option<std::path::PathBuf> {
        let f = self.admin_file.as_ref()?;
        let pw = std::fs::read_to_string(f).ok()?;
        if pw.trim() == new {
            return None;
        }
        let hash: Option<String> = self
            .db
            .read(|c| {
                c.query_row("SELECT password FROM users WHERE name = ?1", [name], |r| {
                    r.get(0)
                })
                .optional()
            })
            .ok()??;
        verify_password(pw.trim(), &hash?).then(|| f.clone())
    }

    /// Changes the admin and disabled flags; the last enabled admin stays.
    /// A user made a server admin loses its tokens of role admin that
    /// name no repository, in the same transaction: made as a
    /// repository admin's, they would act as a server admin's from now
    /// on, which nobody chose ([`Caller::is_admin`]); the user makes a
    /// new one (`pkgpod login --admin`). Lane y (P10d): a user disabled
    /// loses its sessions, its approved device codes and the links it
    /// began; its linked accounts stay, so that each signs nobody in
    /// while it is disabled. Let back in, it loses them: links do not
    /// come back. The user as changed, how many tokens went, and how
    /// many linked accounts.
    pub fn set_flags(
        &self,
        name: &str,
        admin: Option<bool>,
        disabled: Option<bool>,
    ) -> Result<(User, usize, usize)> {
        let u = self.user(name)?;
        let admin = admin.unwrap_or(u.admin);
        let disabled = disabled.unwrap_or(u.disabled);
        if u.admin && !u.disabled && (!admin || disabled) {
            self.keep_an_admin(&u)?;
        }
        let (gone, unlinked) = self.db.write(|tx| {
            // Read again here: a promotion is counted once, and so is a
            // letting back in.
            let (was, was_off): (bool, bool) = tx.query_row(
                "SELECT admin, disabled FROM users WHERE id = ?1",
                [u.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            tx.execute(
                "UPDATE users SET admin = ?1, disabled = ?2 WHERE id = ?3",
                params![admin, disabled, u.id],
            )?;
            // Lane p (P10e): let back in, what was begun or approved
            // as them while they were out goes too (a sign-in, a device
            // approval or a link under way as they were locked out), so
            // that none comes back to life with them.
            if disabled || was_off {
                tx.execute("DELETE FROM sessions WHERE user = ?1", [u.id])?;
                tx.execute("DELETE FROM device_codes WHERE user = ?1", [u.id])?;
                tx.execute("DELETE FROM login_flows WHERE user = ?1", [u.id])?;
            }
            let unlinked = if was_off && !disabled {
                tx.execute("DELETE FROM identities WHERE user = ?1", [u.id])?
            } else {
                0
            };
            if admin && !was {
                let gone = tx.execute(
                    "DELETE FROM tokens WHERE user = ?1 AND role = 'admin' AND repos = '[]'",
                    [u.id],
                )?;
                return Ok((gone, unlinked));
            }
            Ok::<_, rusqlite::Error>((0, unlinked))
        })?;
        Ok((self.user(name)?, gone, unlinked))
    }

    /// Lane p (P10e): whether user `id` may sign in (not disabled) yet
    /// has no way to: no password of its own, and no account linked at
    /// an enabled sign-in integration (an LDAP one's included). So is
    /// one who had none but linked accounts once let back in
    /// ([`Auth::set_flags`] unlinks them), or once a server admin
    /// unlinks the last; warned of, not refused.
    pub fn no_way_in(&self, id: i64) -> Result<bool> {
        Ok(self
            .db
            .read(|c| {
                c.query_row(
                    "SELECT NOT u.disabled AND u.password IS NULL AND NOT EXISTS (
                     SELECT 1 FROM identities i JOIN idps d ON d.id = i.idp
                     WHERE i.user = u.id AND d.enabled)
                 FROM users u WHERE u.id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()
            })?
            .unwrap_or(false))
    }

    pub(crate) fn keep_an_admin(&self, u: &User) -> Result<()> {
        let others: i64 = self.db.read(|c| {
            c.query_row(
                "SELECT count(*) FROM users WHERE admin AND NOT disabled AND id != ?1",
                [u.id],
                |r| r.get(0),
            )
        })?;
        if others == 0 {
            return Err(Error::Invalid(format!(
                "{} is the last admin; make another user admin first",
                u.name
            )));
        }
        Ok(())
    }

    pub fn delete_user(&self, name: &str) -> Result<()> {
        let u = self.user(name)?;
        if u.admin && !u.disabled {
            self.keep_an_admin(&u)?;
        }
        self.db
            .write(|tx| tx.execute("DELETE FROM users WHERE id = ?1", [u.id]))?;
        Ok(())
    }

    /// Creates `admin` with a random password if there are no users,
    /// writing the password to `file` (mode 0600). Returns whether it did.
    pub fn bootstrap(&self, file: &Path) -> Result<bool> {
        if !self.users()?.is_empty() {
            return Ok(false);
        }
        let pw = random_hex(12);
        self.create_user("admin", &pw, true)?;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(file)
            .map_err(|e| Error::Invalid(format!("{}: {e}", file.display())))?;
        writeln!(f, "{pw}").map_err(|e| Error::Invalid(e.to_string()))?;
        Ok(true)
    }

    // ---- authentication ----

    /// Checks a user name and password (or token), given at `surface`
    /// (api, console, serving) from client address `addr`
    /// ([`lockout::client_addr`]) where one step is all that is asked
    /// (HTTP Basic): a right password of a user who signs in in two
    /// steps, or must turn that on first, is refused
    /// ([`Refused::SecondFactor`], [`Refused::Enroll`]). A failure is
    /// logged and audited, and a password's counted toward a lock
    /// ([`lockout`]).
    pub fn login(
        &self,
        name: &str,
        password: &str,
        surface: &'static str,
        addr: &str,
    ) -> Result<Caller, Refused> {
        self.login_at(name, password, surface, addr, now())
    }

    /// [`Auth::login`] at time `now`.
    fn login_at(
        &self,
        name: &str,
        password: &str,
        surface: &'static str,
        addr: &str,
        now: i64,
    ) -> Result<Caller, Refused> {
        match self.sign_in_at(name, password, surface, addr, now)? {
            (c, Step::Done) => Ok(c),
            (_, Step::Second) => Err(Refused::SecondFactor),
            (_, Step::Enroll) => Err(Refused::Enroll),
        }
    }

    /// Checks a user name and password (or token) as [`Auth::login`]
    /// does, where a second step may follow: the caller, and what is
    /// still to do. A token is all there is to do.
    pub fn sign_in(
        &self,
        name: &str,
        password: &str,
        surface: &'static str,
        addr: &str,
    ) -> Result<(Caller, Step), Refused> {
        // Lane b (P10b): a sign-in may ask an LDAP directory; Basic not.
        ldap::binding(|| self.sign_in_at(name, password, surface, addr, now()))
    }

    /// [`Auth::sign_in`] at time `now`.
    fn sign_in_at(
        &self,
        name: &str,
        password: &str,
        surface: &'static str,
        addr: &str,
        now: i64,
    ) -> Result<(Caller, Step), Refused> {
        if password.starts_with(TOKEN_PREFIX) {
            // A token is not guessed: not counted toward a lock.
            return match self.token_login(name, password, addr) {
                Some(c) => Ok((c, Step::Done)),
                None => {
                    self.login_failed(name, "tokens", surface);
                    Err(Refused::Wrong(Duration::ZERO))
                }
            };
        }
        let mut key = lockout::key(name, addr);
        let (who, user) = match self.check_password(name, password, &mut key, now) {
            Checked::Ok(c) => return Ok((c, Step::Done)),
            Checked::Second(c) => return Ok((c, Step::Second)),
            Checked::Enroll(c) => return Ok((c, Step::Enroll)),
            Checked::Locked(until) => return Err(Refused::Locked(left(until, now))),
            Checked::Wrong { who, user } => (who, user),
        };
        self.login_failed(name, who, surface);
        match self.counts.failed(&key, now, user) {
            (n, None) => Err(Refused::Wrong(lockout::delay(n))),
            (n, Some((until, started))) => {
                if started {
                    self.lock(&key, user, n, until, surface, now);
                }
                Err(Refused::Locked(left(until, now)))
            }
        }
    }

    /// A password check of `name` from the client of `key`, at `now`.
    /// A lock is checked before the password, a cached one's too, and
    /// again after it: a failure meanwhile may have started one. A name
    /// no user has is counted by the name it stands for, which `key`
    /// becomes ([`ldap::unknown`]).
    fn check_password(
        &self,
        name: &str,
        password: &str,
        key: &mut lockout::Key,
        now: i64,
    ) -> Checked {
        let held = self.counts.held(key, now);
        // A lock no row says is the memory's alone: an unknown user's, or
        // one whose row was not written.
        if let Some((until, false)) = held {
            return Checked::Locked(until);
        }
        // A user without a password (one who signs in only through a
        // sign-in integration) is told a wrong one, after a check of the
        // same length. Whether the user signs in in two steps, and the
        // server's policy, in the same statement: it runs for every
        // request a password makes.
        type Row = (User, Option<String>, Option<i64>, bool, Option<String>);
        let row: Option<Row> = match self.db.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {USER_COLS}, password,
                        (SELECT until FROM login_locks WHERE user = ?1 AND addr = ?2 AND until > ?3),
                        EXISTS (SELECT 1 FROM user_totp t
                                WHERE t.user = users.id AND t.confirmed IS NOT NULL)
                          OR EXISTS (SELECT 1 FROM webauthn_keys k WHERE k.user = users.id),
                        (SELECT value FROM settings WHERE name = ?4)
                 FROM users WHERE name = ?1"
            ))?
            .query_row(
                params![name, key.1, now, crate::ops::settings::TWO_FACTOR.name],
                |r| Ok((row_user(r)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
            )
            .optional()
        }) {
            Ok(r) => r,
            Err(_) => {
                return Checked::Wrong {
                    who: "unknown users",
                    user: false,
                };
            }
        };
        let Some((user, hash, locked, two_step, policy)) = row else {
            // A user deleted since its lock: locked as one unknown is.
            if let Some((until, _)) = held {
                return Checked::Locked(until);
            }
            // Lane b (P10b): an LDAP integration's user to be; lane y
            // (P10d): counted and locked by the name it stands for.
            return ldap::unknown(self, name, password, key, now);
        };
        if let Some(until) = locked {
            return Checked::Locked(until);
        }
        if held.is_some() {
            // Its row is gone: the lock was lifted (pkgpod admin unlock),
            // and the count goes with it.
            self.counts.clear(key);
        }
        if user.disabled {
            // As long as a password check, so time does not tell a
            // disabled name from an unknown one.
            verify_password(password, dummy_hash());
            return Checked::Wrong {
                who: "",
                user: true,
            };
        }
        let Some(hash) = hash else {
            // Lane b (P10b): a user an LDAP directory checks.
            if let Some(c) =
                ldap::user(self, &user, password, key, now, two_step, policy.as_deref())
            {
                return c;
            }
            verify_password(password, dummy_hash());
            return Checked::Wrong {
                who: "",
                user: true,
            };
        };
        // A user who signs in in two steps, or must turn that on first:
        // the password checked whole (no remembered one: turning a
        // second step on stops a password remembered before at once),
        // and counted when wrong, before anything says so.
        let enroll = !two_step && steps::policy_covers(policy.as_deref(), user.admin);
        if two_step || enroll {
            if !verify_password(password, &hash) {
                return Checked::Wrong {
                    who: "",
                    user: true,
                };
            }
            if let Some((until, _)) = self.counts.held(key, now) {
                return Checked::Locked(until);
            }
            self.counts.clear(key);
            let c = Caller {
                user: Some(user),
                scope: None,
            };
            return if two_step {
                Checked::Second(c)
            } else {
                Checked::Enroll(c)
            };
        }
        let digest: [u8; 32] = {
            let mut h = Sha256::new();
            for part in [name, &hash, password] {
                h.update(part.as_bytes());
                h.update([0]);
            }
            h.finalize().into()
        };
        let seen = self
            .verified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&digest);
        if !seen {
            if !verify_password(password, &hash) {
                return Checked::Wrong {
                    who: "",
                    user: true,
                };
            }
            let mut v = self.verified.lock().unwrap_or_else(|e| e.into_inner());
            if v.len() >= 4096 {
                v.clear();
            }
            v.insert(digest);
        }
        if let Some((until, _)) = self.counts.held(key, now) {
            return Checked::Locked(until);
        }
        self.counts.clear(key);
        Checked::Ok(Caller {
            user: Some(user),
            scope: None,
        })
    }

    /// Locks `key`'s logins until `until`, after `n` failures at
    /// `surface`: logged, and for a `user` (an existing one: no row for
    /// a name that is not, so that guesses do not fill the table) a
    /// `login_locks` row, which a restart keeps, and an audit row.
    fn lock(
        &self,
        key: &lockout::Key,
        user: bool,
        n: u32,
        until: i64,
        surface: &'static str,
        now: i64,
    ) {
        let (name, addr) = key;
        let from = if addr.is_empty() {
            "every address".to_string()
        } else {
            addr.clone()
        };
        let mins = lockout::LOCK_SECS / 60;
        tracing::warn!(
            "logins locked for {mins} minutes: user {name:?} from {from}, {n} failures on {surface}"
        );
        if !user {
            return;
        }
        let written = self.db.write(|tx| {
            tx.execute("DELETE FROM login_locks WHERE until <= ?1", [now])?;
            tx.execute(
                "INSERT OR REPLACE INTO login_locks (user, addr, until, failures)
                 VALUES (?1, ?2, ?3, ?4)",
                params![name, addr, until, n],
            )
        });
        match written {
            Ok(_) => self.counts.written(key, until),
            Err(e) => tracing::warn!("the login lock of {name:?} is in memory alone: {e}"),
        }
        let detail = format!("{surface}, {n} failures, from {from}");
        self.audit("anonymous", "login lock", name, &detail);
    }

    /// Lifts the login locks of `user`, from every address, and clears
    /// its counts; returns how many locks there were.
    pub fn unlock(&self, user: &str) -> Result<usize> {
        self.user(user)?;
        let now = now();
        let mut addrs: Vec<String> = self.db.write(|tx| {
            tx.execute("DELETE FROM login_locks WHERE until <= ?1", [now])?;
            let mut st =
                tx.prepare("DELETE FROM login_locks WHERE user IN (?1, ?1 || ?2) RETURNING addr")?;
            let v = st
                .query_map([user, lockout::CODE_SUFFIX], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        addrs.extend(self.counts.clear_user(user, now));
        addrs.sort();
        addrs.dedup();
        Ok(addrs.len())
    }

    /// The proxies the server setting `trusted_proxies` lists, read once
    /// and again after [`Auth::trusted_changed`]; none for a value this
    /// build does not read (logged).
    pub fn trusted_proxies(&self) -> Arc<lockout::Nets> {
        if let Some(n) = self
            .trusted
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return n.clone();
        }
        let name = crate::ops::settings::TRUSTED_PROXIES.name;
        let n = match keys::get_setting(&self.db, name) {
            Ok(v) => v
                .map(|v| {
                    lockout::Nets::parse(v.split(',')).unwrap_or_else(|e| {
                        tracing::error!("{e}: no proxy is trusted until it is set again");
                        lockout::Nets::default()
                    })
                })
                .unwrap_or_default(),
            // Not kept: read again next time.
            Err(e) => {
                tracing::warn!("{name}: {e}");
                return Arc::default();
            }
        };
        let n = Arc::new(n);
        *self.trusted.write().unwrap_or_else(|e| e.into_inner()) = Some(n.clone());
        n
    }

    /// `trusted_proxies` was set: it is read again.
    pub fn trusted_changed(&self) {
        *self.trusted.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// A failed login: a warning in the log, and an audit row per user and
    /// place that counts them (unknown names share one, tokens another, so
    /// guesses at names do not fill the audit log).
    fn login_failed(&self, name: &str, who: &'static str, surface: &'static str) {
        let shown: String = name.chars().take(64).collect();
        // A token is refused without a password check, as fast as a
        // client sends it (a revoked one, in a loop): its failures are
        // logged as their row is written instead.
        if who != "tokens" {
            tracing::warn!("failed login: user {shown:?} on {surface}");
        }
        let target = if who.is_empty() { shown } else { String::new() };
        self.count_failed(target, who, surface, now());
    }

    /// A token sent alone (as Bearer, as cargo sends one, as an API key)
    /// at `surface`: the caller it stands for. A refusal is a failed
    /// login, as one of a token sent as a password is.
    pub fn token_at(&self, token: &str, surface: &'static str) -> Option<Caller> {
        self.token_seen(token, surface, "")
    }

    /// [`Auth::token_at`] from client address `addr` (as login locks
    /// count it, [`lockout::client_addr`]; "" where it is not known),
    /// which its row keeps as its last use's.
    pub fn token_seen(&self, token: &str, surface: &'static str, addr: &str) -> Option<Caller> {
        let c = self.token_from(token, addr);
        if c.is_none() {
            self.login_failed("", "tokens", surface);
        }
        c
    }

    /// Counts a failed login in its audit row. A count held back is
    /// written with the next failure, of anyone, [`FAILED_WRITE_SECS`]
    /// later, or by [`Auth::flush_failed`]: a burst that stops is still
    /// counted whole. A row the database does not take is held as a
    /// count is, the failures after it counted in it without a write of
    /// their own, and tried again as often; a row or a count still not
    /// taken is in the server's log instead, as [`Auth::audit`]'s rows
    /// are, when it is let go: none is dropped unsaid.
    fn count_failed(&self, target: String, who: &'static str, surface: &'static str, now: i64) {
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        let key = (target, who, surface);
        // Counted before the rows are written: a write this failure
        // brings about then has it in.
        let counted = match failed.get_mut(&key) {
            Some(f) if f.first > now - FAILED_ROW_SECS => {
                f.n += 1;
                true
            }
            _ => false,
        };
        self.write_held(&mut failed, now, false);
        if counted {
            return;
        }
        if failed.len() >= 1024 {
            self.let_all_go(&mut failed, now);
        }
        let mut f = Failures {
            id: None,
            first: now,
            n: 1,
            shown: 0,
            written: now,
        };
        if let Err(e) = self.write_failed(&key, &mut f, now) {
            self.held_back(&key, f.n, &e, now);
        }
        failed.insert(key, f);
    }

    /// Logs a failed-login row (`key`, its count `n`) the database does
    /// not take (`e`) yet, at `now`: it is held, and tried again now and
    /// then. While the database refuses every row, one line every
    /// [`HELD_SAID_SECS`] at most for all of them together, which says
    /// how many refusals went unsaid since the last (a row never taken
    /// is in the log whole when it is let go): failures at many users
    /// or places do not flood the log.
    fn held_back(&self, key: &FailedKey, n: u64, e: &dyn std::fmt::Display, now: i64) {
        let mut said = self.held_said.lock().unwrap_or_else(|e| e.into_inner());
        if said
            .at
            .is_some_and(|at| (at..at + HELD_SAID_SECS).contains(&now))
        {
            said.more += 1;
            return;
        }
        let more = std::mem::take(&mut said.more);
        said.at = Some(now);
        let (target, who, surface) = key;
        let sp = if target.is_empty() { "" } else { " " };
        let detail = failed_detail(who, surface, n);
        let also = match more {
            0 => String::new(),
            n => format!("; {n} more held back since, not logged"),
        };
        tracing::warn!(
            "not in the audit log yet: anonymous login failed{sp}{target}: {detail} ({e}){also}"
        );
    }

    /// Writes the failed-login counts held back, so none waits for a
    /// later failure; the server does every `FAILED_WRITE_SECS`. A
    /// write that fails is tried again the next time.
    pub fn flush_failed(&self) {
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        self.write_held(&mut failed, now(), true);
    }

    /// Writes the failed-login counts held back a last time and lets
    /// them go, as the server stops: one the database does not take is
    /// logged.
    pub fn end_failed(&self) {
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        self.let_all_go(&mut failed, now());
    }

    /// Writes the counts of the first ten failures of a row, those last
    /// written [`FAILED_WRITE_SECS`] ago or more, or `all` (a write that
    /// fails is tried again later); a row the database refused is tried
    /// again [`FAILED_WRITE_SECS`] after, or with `all`. Rows past their
    /// [`FAILED_ROW_SECS`] are written a last time and let go
    /// ([`Auth::let_go`]).
    fn write_held(&self, failed: &mut Failed, now: i64, all: bool) {
        let mut refused = Vec::new();
        failed.retain(|key, f| {
            let done = f.first <= now - FAILED_ROW_SECS;
            let due = f.written <= now - FAILED_WRITE_SECS;
            if done {
                self.let_go(key, f, now);
            } else if f.id.is_none() {
                if (all || due)
                    && let Err(e) = self.write_failed(key, f, now)
                {
                    refused.push((key.clone(), f.n, e));
                }
            } else if all || f.n <= 10 || due {
                let _ = self.write_failed(key, f, now);
            }
            !done
        });
        // In the order of their keys, whatever the map's.
        refused.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, n, e) in refused {
            self.held_back(&key, n, &e, now);
        }
    }

    /// Lets every row of `failed` go, each written a last time.
    fn let_all_go(&self, failed: &mut Failed, now: i64) {
        for (key, mut f) in failed.drain() {
            self.let_go(&key, &mut f, now);
        }
    }

    /// Writes the count of `f` a last time, as its row is let go: one the
    /// database does not take is in the server's log instead.
    fn let_go(&self, key: &FailedKey, f: &mut Failures, now: i64) {
        if let Err(e) = self.write_failed(key, f, now) {
            let detail = failed_detail(key.1, key.2, f.n);
            not_in_log("anonymous", "login failed", &key.0, &detail, &e);
        }
    }

    /// Writes the count of `f` to its audit row, when the row says less,
    /// or the row with it, when it has none yet. A try is a write, taken
    /// or not: the next is [`FAILED_WRITE_SECS`] after, but for a row's
    /// first ten.
    fn write_failed(&self, key: &FailedKey, f: &mut Failures, now: i64) -> rusqlite::Result<()> {
        if f.shown == f.n {
            return Ok(());
        }
        let (target, who, surface) = key;
        log_tokens(who, surface, f.n);
        let detail = failed_detail(who, surface, f.n);
        f.written = now;
        let id = self.db.write(|tx| match f.id {
            // The one row whose detail changes: the hash chain leaves its
            // count out ([`audit`]).
            Some(id) => tx
                .execute(
                    "UPDATE audit SET detail = ?1 WHERE id = ?2",
                    params![detail, id],
                )
                .map(|_| id),
            // Of every client of its user: no one address.
            None => audit::append_at(
                tx,
                f.first,
                ("anonymous", "login failed", "user", target, None, &detail),
                None,
            ),
        })?;
        (f.id, f.shown) = (Some(id), f.n);
        Ok(())
    }

    /// A token given as a password, with the user name its client sent.
    fn token_login(&self, name: &str, password: &str, addr: &str) -> Option<Caller> {
        let c = self.token_from(password, addr)?;
        // "__token__" as PyPI clients (twine, uv) send it; a publisher
        // token by its name (trust:<rule>) too.
        if name.is_empty() || name == c.name() || name == "token" || name == "__token__" {
            return Some(c);
        }
        None
    }

    /// The caller a token stands for. One not of a token's shape is
    /// refused before the database is read.
    pub fn token(&self, token: &str) -> Option<Caller> {
        self.token_from(token, "")
    }

    /// [`Auth::token`], sent from client address `addr` ("": not known).
    fn token_from(&self, token: &str, addr: &str) -> Option<Caller> {
        if !well_formed(token) {
            return None;
        }
        let h = sha(token);
        let t = now();
        type Row = (
            User,
            String,
            String,
            Option<i64>,
            i64,
            Option<i64>,
            bool,
            Option<String>,
            bool,
            i64,
        );
        // One statement, kept prepared: it runs for every request a
        // token makes. A master token makes host tokens and reads
        // nothing itself ([`hosts`]): refused as an unknown one is.
        let found: Option<Row> = self
            .db
            .read(|c| {
                c.prepare_cached(
                    "SELECT u.id, u.name, u.admin, u.disabled, u.created, t.repos, t.role, t.expires, t.id, t.used,
                            t.kind = 'trust', t.claims, t.destroy, t.created
                     FROM tokens t JOIN users u ON u.id = t.user
                     WHERE t.hash = ?1 AND t.kind != 'master'",
                )?
                .query_row([&h], |r| {
                    let t = (r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?);
                    Ok((
                        row_user(r)?,
                        t.0,
                        t.1,
                        t.2,
                        t.3,
                        t.4,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                    ))
                })
                .optional()
            })
            .ok()?;
        // `exchanged`: a trust rule gave it, for a CI's OIDC token.
        let Some((user, repos, role, expires, id, used, exchanged, claims, destroy, made)) = found
        else {
            return self
                .repo_token(&h, t)
                .or_else(|| self.publisher_token(&h, t));
        };
        if user.disabled || expires.is_some_and(|e| e <= t) {
            return None;
        }
        // Of role admin, it is its user's admin where the user is one
        // ([`Auth::role`]), and a server admin only of a server admin's
        // ([`Caller::is_admin`]).
        let role = Role::parse(&role).ok()?;
        // "Last used" to the minute, and from where: no write on every
        // request apt makes, and none while another write holds the
        // database (the request would wait for it).
        if used.is_none_or(|u| u < t - 60) {
            let addr = (!addr.is_empty()).then_some(addr);
            let _ = self.db.try_write(|tx| {
                tx.execute(
                    "UPDATE tokens SET used = ?1, used_addr = ?2 WHERE id = ?3",
                    params![t, addr, id],
                )
            });
        }
        Some(Caller {
            user: Some(user),
            scope: Some(Scope {
                repos: serde_json::from_str(&repos).unwrap_or_default(),
                role,
                exchanged,
                publisher: None,
                expires,
                provenance: provenance(claims),
                id: Some(id),
                destroy,
                made: Some(made),
            }),
        })
    }

    /// A publisher token: what its rule gives now (a rule removed or
    /// changed takes its tokens' rights with it).
    fn publisher_token(&self, hash: &[u8], t: i64) -> Option<Caller> {
        type Row = (String, String, bool, i64, Option<String>);
        let (rule, repos, write, expires, claims): Row = self
            .db
            .read(|c| {
                c.prepare_cached(
                    "SELECT r.name, r.repos, r.write, p.expires, p.claims FROM publish_tokens p
                     JOIN trust_rules r ON r.id = p.rule
                     WHERE p.hash = ?1 AND p.expires > ?2 AND r.user IS NULL",
                )?
                .query_row(params![hash, t], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()
            })
            .ok()??;
        Some(Caller {
            user: None,
            scope: Some(Scope {
                repos: serde_json::from_str(&repos).unwrap_or_default(),
                role: if write { Role::Write } else { Role::Read },
                exchanged: true,
                publisher: Some(format!("trust:{rule}")),
                expires: Some(expires),
                provenance: provenance(claims),
                id: None,
                destroy: false,
                made: None,
            }),
        })
    }

    // ---- tokens ----

    /// Makes a token of role `role`, made as `kind` says (a trust rule's
    /// are given by [`oidc`]); returns it (shown once) and its record.
    /// It does nothing that cannot be undone ([`Auth::create_token_with`]).
    pub fn create_token(
        &self,
        user: &str,
        name: &str,
        repos: &[String],
        role: Role,
        expires: Option<i64>,
        kind: TokenKind,
    ) -> Result<(String, TokenInfo)> {
        self.create_token_with(user, name, repos, role, expires, kind, false)
    }

    /// [`Auth::create_token`], of a token that may do what cannot be
    /// undone, as its user may, with `destroy` ([`Auth::may_destroy`]):
    /// only one made by token create or pkgpod login. A master token
    /// reads at most, and destroys nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn create_token_with(
        &self,
        user: &str,
        name: &str,
        repos: &[String],
        role: Role,
        expires: Option<i64>,
        kind: TokenKind,
        destroy: bool,
    ) -> Result<(String, TokenInfo)> {
        let u = self.user(user)?;
        if name.trim().is_empty() {
            return Err(Error::Invalid("a token needs a name".into()));
        }
        if destroy && !matches!(kind, TokenKind::User | TokenKind::Login) {
            return Err(Error::Invalid(format!(
                "a {} token never destroys: only one made by token create or pkgpod login may",
                kind.as_str()
            )));
        }
        if kind == TokenKind::Master && role != Role::Read {
            return Err(Error::Invalid(
                "a master token reads at most: it makes host tokens of role read".into(),
            ));
        }
        if matches!(kind, TokenKind::Host | TokenKind::Repo) {
            return Err(Error::Invalid(format!(
                "a {} token is not made so",
                kind.as_str()
            )));
        }
        let (token, id) = self.db.write(|tx| {
            // Lane p (P10e): the user read again where its token is
            // made: one locked out since (a sign-in or a device's login
            // under way meanwhile) gets none, as lock out deleted the
            // rest of theirs.
            out_since(tx, u.id)?;
            let (token, id) = insert_token(tx, u.id, name, repos, role, expires, kind, None)?;
            if destroy {
                tx.execute("UPDATE tokens SET destroy = 1 WHERE id = ?1", [id])?;
            }
            Ok::<_, Error>((token, id))
        })?;
        let info = self
            .token_info(id)?
            .ok_or_else(|| Error::Invalid("token vanished".into()))?;
        Ok((token, info))
    }

    /// Tokens of a user (or everyone's), a master token's host tokens
    /// with it ([`TokenInfo::hosts`]), not on their own.
    pub fn tokens(&self, user: Option<&str>) -> Result<Vec<TokenInfo>> {
        let all = match user {
            Some(u) => self.token_rows("WHERE u.name = ?1", &[u])?,
            None => self.token_rows("", &[])?,
        };
        let mut hosts: HashMap<i64, Vec<TokenInfo>> = HashMap::new();
        let mut out = Vec::new();
        for (t, parent) in all {
            match parent {
                Some(p) => hosts.entry(p).or_default().push(t),
                None => out.push(t),
            }
        }
        for t in &mut out {
            if t.kind == "master" {
                let mut h = hosts.remove(&t.id).unwrap_or_default();
                h.sort_by(|a, b| a.host.cmp(&b.host));
                t.hosts = Some(h);
            }
        }
        Ok(out)
    }

    /// Token `id`'s record (a host token's too), if there is one of a
    /// user.
    pub fn token_info(&self, id: i64) -> Result<Option<TokenInfo>> {
        let id = id.to_string();
        let mut v = self.token_rows("WHERE t.id = ?1", &[&id])?;
        Ok(v.pop().map(|(mut t, _)| {
            if t.kind == "master" {
                t.hosts = self
                    .tokens(Some(&t.user))
                    .ok()
                    .and_then(|all| all.into_iter().find(|m| m.id == t.id))
                    .and_then(|m| m.hosts);
            }
            t
        }))
    }

    /// The user tokens `filter` (a WHERE clause of `t`, the tokens, and
    /// `u`, their users) finds, each with its master token's id if it
    /// has one, by user and age.
    fn token_rows(&self, filter: &str, p: &[&str]) -> Result<Vec<(TokenInfo, Option<i64>)>> {
        let q = format!(
            "SELECT t.id, u.name, t.name, t.repos, t.role, t.expires, t.created, t.used, t.kind,
                    t.destroy, t.used_addr, t.host, t.parent
             FROM tokens t JOIN users u ON u.id = t.user {filter} ORDER BY u.name, t.created, t.id"
        );
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(&q)?;
            let v = st
                .query_map(rusqlite::params_from_iter(p), |r| {
                    let repos: String = r.get(3)?;
                    let role: String = r.get(4)?;
                    let t = TokenInfo {
                        id: r.get(0)?,
                        user: r.get(1)?,
                        name: r.get(2)?,
                        kind: r.get(8)?,
                        repos: serde_json::from_str(&repos).unwrap_or_default(),
                        role: Role::parse(&role).unwrap_or(Role::Read),
                        destroy: r.get(9)?,
                        expires: r.get(5)?,
                        created: r.get(6)?,
                        used: r.get(7)?,
                        used_addr: r.get(10)?,
                        host: r.get(11)?,
                        hosts: None,
                    };
                    Ok((t, r.get(12)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?)
    }

    /// Deletes a token; `user`, if given, must own it. Its owner's name.
    /// A repository's token is its repository's to revoke
    /// ([`Auth::revoke_repo_token`]), not this.
    pub fn delete_token(&self, id: i64, user: Option<&str>) -> Result<String> {
        let owner = self.db.write(|tx| {
            let owner: Option<String> = tx
                .query_row(
                    "SELECT COALESCE(u.name, '') FROM tokens t LEFT JOIN users u ON u.id = t.user
                     WHERE t.id = ?1 AND (?2 IS NULL OR u.name = ?2) AND t.kind != 'repo'",
                    params![id, user],
                    |r| r.get(0),
                )
                .optional()?;
            if owner.is_some() {
                tx.execute("DELETE FROM tokens WHERE id = ?1", [id])?;
            }
            Ok::<_, rusqlite::Error>(owner)
        })?;
        owner.ok_or_else(|| Error::NotFound(format!("no token {id}")))
    }

    /// Lane s (P11a): of token `id` (a row of `tokens`), its kind, its
    /// name and the trust rule that gave it, if one did.
    pub fn token_brief(&self, id: i64) -> Result<Option<(String, String, Option<String>)>> {
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT t.kind, t.name, r.name FROM tokens t
                 LEFT JOIN trust_rules r ON r.id = t.rule WHERE t.id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
        })?)
    }

    /// Lane s (P11a): deletes publisher token `token` (a trust rule's
    /// of no user): whether it was there.
    pub fn delete_publisher_token(&self, token: &str) -> Result<bool> {
        let h = sha(token);
        let n = self
            .db
            .write(|tx| tx.execute("DELETE FROM publish_tokens WHERE hash = ?1", [&h]))?;
        Ok(n > 0)
    }

    // ---- sessions ----

    /// A console session: (cookie value, CSRF token).
    pub fn create_session(&self, user: &User) -> Result<(String, String)> {
        let id = random_hex(24);
        let csrf = random_hex(16);
        let t = now();
        self.db.write(|tx| {
            tx.execute("DELETE FROM sessions WHERE expires < ?1", [t])?;
            out_since(tx, user.id)?;
            tx.execute(
                "INSERT INTO sessions (hash, user, csrf, method, created, expires)
                 VALUES (?1, ?2, ?3, 'password', ?4, ?5)",
                params![sha(&id), user.id, csrf, t, t + 12 * 3600],
            )?;
            Ok::<_, Error>(())
        })?;
        Ok((id, csrf))
    }

    /// A console session made at sign-in, as `s` says: (cookie value,
    /// CSRF token). One whose second step is still to come, or that may
    /// only turn one on, lasts 5 minutes; a full one 12 hours.
    pub fn start_session(&self, user: &User, s: &NewSession) -> Result<(String, String)> {
        let id = random_hex(24);
        let csrf = random_hex(16);
        let t = now();
        let lasts = match s.state {
            SessionState::Full => SESSION_SECS,
            SessionState::Pending | SessionState::Enroll => steps::STEP_SECS,
        };
        let ua: String = s.ua.chars().take(MAX_UA).collect();
        self.db.write(|tx| {
            tx.execute("DELETE FROM sessions WHERE expires < ?1", [t])?;
            // Lane p (P10e): `user` as the sign-in read it; one locked
            // out since gets no session ([`out_since`]).
            out_since(tx, user.id)?;
            tx.execute(
                "INSERT INTO sessions (hash, user, csrf, state, method, addr, ua, created, expires,
                                       used)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?8)",
                params![
                    sha(&id),
                    user.id,
                    csrf,
                    s.state.as_str(),
                    s.method,
                    (!s.addr.is_empty()).then_some(s.addr),
                    ua,
                    t,
                    t + lasts
                ],
            )?;
            Ok::<_, Error>(())
        })?;
        Ok((id, csrf))
    }

    /// The user and CSRF token of a full session ([`SessionState::Full`]):
    /// what the console and the API take. One whose second step is to
    /// come is not ([`Auth::session_state`]).
    pub fn session(&self, id: &str) -> Option<(User, String)> {
        match self.session_state(id)? {
            (u, csrf, SessionState::Full) => Some((u, csrf)),
            _ => None,
        }
    }

    /// The user, CSRF token and state of a session, of any state; its
    /// last use noted, to the minute.
    pub fn session_state(&self, id: &str) -> Option<(User, String, SessionState)> {
        let h = sha(id);
        let t = now();
        let (user, csrf, state, used): (User, String, String, Option<i64>) = self
            .db
            .read(|c| {
                c.prepare_cached(
                    "SELECT u.id, u.name, u.admin, u.disabled, u.created, s.csrf, s.state, s.used
                     FROM sessions s JOIN users u ON u.id = s.user
                     WHERE s.hash = ?1 AND s.expires > ?2 AND NOT u.disabled",
                )?
                .query_row(params![h, t], |r| {
                    Ok((row_user(r)?, r.get(5)?, r.get(6)?, r.get(7)?))
                })
                .optional()
            })
            .ok()
            .flatten()?;
        // As a token's: no write on every request, and none while
        // another write holds the database.
        if used.is_none_or(|u| u < t - 60) {
            let _ = self.db.try_write(|tx| {
                tx.execute(
                    "UPDATE sessions SET used = ?1 WHERE hash = ?2",
                    params![t, h],
                )
            });
        }
        Some((user, csrf, SessionState::parse(&state)?))
    }

    /// Makes the session of cookie value `id` a full one (its second
    /// step taken, or one just turned on), made by `method`, for
    /// [`SESSION_SECS`] from now: whether it was one still to finish.
    pub fn finish_session(&self, id: &str, method: &'static str) -> Result<bool> {
        let t = now();
        let n = self.db.write(|tx| {
            tx.execute(
                "UPDATE sessions SET state = 'full', method = ?2, expires = ?3, used = ?4,
                     challenge = NULL
                 WHERE hash = ?1 AND state != 'full' AND expires > ?4",
                params![sha(id), method, t + SESSION_SECS, t],
            )
        })?;
        Ok(n == 1)
    }

    pub fn end_session(&self, id: &str) {
        let _ = self
            .db
            .write(|tx| tx.execute("DELETE FROM sessions WHERE hash = ?1", [sha(id)]));
    }

    // ---- teams ----

    pub fn teams(&self) -> Result<Vec<Team>> {
        self.teams_named(None)
    }

    /// The team named `name`.
    pub fn team(&self, name: &str) -> Result<Team> {
        self.teams_named(Some(name))?
            .pop()
            .ok_or_else(|| Error::NotFound(format!("no team {name}")))
    }

    fn teams_named(&self, name: Option<&str>) -> Result<Vec<Team>> {
        const COLS: &str = "SELECT t.name,
                (SELECT group_concat(u.name, ' ') FROM team_members m
                   JOIN users u ON u.id = m.user WHERE m.team = t.id),
                (SELECT group_concat(u.name, ' ') FROM team_members m
                   JOIN users u ON u.id = m.user WHERE m.team = t.id AND m.role = 'admin')
             FROM teams t";
        // A statement each, which SQLite plans with its index.
        let (q, p): (String, Vec<&str>) = match name {
            Some(n) => (format!("{COLS} WHERE t.name = ?1"), vec![n]),
            None => (format!("{COLS} ORDER BY t.name"), vec![]),
        };
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(&q)?;
            let names = |m: Option<String>| {
                let mut v: Vec<String> = m
                    .unwrap_or_default()
                    .split(' ')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                v.sort();
                v
            };
            let v = st
                .query_map(rusqlite::params_from_iter(p), |r| {
                    Ok(Team {
                        name: r.get(0)?,
                        members: names(r.get(1)?),
                        admins: names(r.get(2)?),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?)
    }

    /// What user `user` (an id) is to team `team`: nothing when not in
    /// it.
    pub fn team_role(&self, team: &str, user: i64) -> Result<Option<TeamRole>> {
        self.db.read(|c| {
            let t = team_id(c, team)?;
            let role: Option<String> = c
                .query_row(
                    "SELECT role FROM team_members WHERE team = ?1 AND user = ?2",
                    params![t, user],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(role.map(|r| match r.as_str() {
                "admin" => TeamRole::Admin,
                _ => TeamRole::Member,
            }))
        })
    }

    /// Whether user `user` (an id) is an admin of some team; false when
    /// the database does not say.
    pub fn is_team_admin(&self, user: i64) -> bool {
        self.db
            .read(|c| {
                c.prepare_cached(
                    "SELECT 1 FROM team_members WHERE user = ?1 AND role = 'admin' LIMIT 1",
                )?
                .exists([user])
            })
            .unwrap_or(false)
    }

    /// When each of `users` last logged in to the console (its `login`
    /// audit rows, by their target's index), by name: none for one who
    /// never did, or whose rows are pruned.
    pub fn last_logins(&self, users: &[&str]) -> Result<HashMap<String, i64>> {
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(
                "SELECT max(time) FROM audit WHERE target = ?1 AND action = 'login'",
            )?;
            let mut out = HashMap::new();
            for u in users {
                let t: Option<i64> = st.query_row([u], |r| r.get(0))?;
                if let Some(t) = t {
                    out.insert(u.to_string(), t);
                }
            }
            Ok::<_, rusqlite::Error>(out)
        })?)
    }

    /// Team `team`'s grants: what it reaches, a repository or `*` and
    /// the role on it, by repository name.
    pub fn team_grants(&self, team: &str) -> Result<Vec<Grant>> {
        Ok(self
            .grants(None)?
            .into_iter()
            .filter(|g| g.subject.strip_prefix("team:") == Some(team))
            .collect())
    }

    /// Makes team `name`, with `admin` as its first admin if given.
    pub fn create_team(&self, name: &str, admin: Option<&str>) -> Result<()> {
        check_user_name(name)?;
        self.db.write(|tx| {
            tx.execute(
                "INSERT INTO teams (name, created) VALUES (?1, ?2)",
                params![name, now()],
            )
            .map_err(|e| unique(e, &format!("team {name} exists")))?;
            if let Some(a) = admin {
                let u = user_id(tx, a)?;
                tx.execute(
                    "INSERT INTO team_members (team, user, role) VALUES (?1, ?2, 'admin')",
                    params![tx.last_insert_rowid(), u],
                )?;
            }
            Ok::<_, Error>(())
        })
    }

    pub fn delete_team(&self, name: &str) -> Result<()> {
        let n = self
            .db
            .write(|tx| tx.execute("DELETE FROM teams WHERE name = ?1", [name]))?;
        if n == 0 {
            return Err(Error::NotFound(format!("no team {name}")));
        }
        Ok(())
    }

    /// Changes `user`'s place in team `team` `by` a server admin or one
    /// of its admins, in one write with the checks: the team's admin is
    /// one as the change is made (one not in the team is told there is
    /// no such team, as of a team there is not, before whether `user`
    /// is a user), and its last admin is taken away (out, or made a
    /// member) by a server admin only. Returns what changed, as its
    /// audit row says it (`+dev`, `-dev`, `+dev admin`, `dev admin`,
    /// `dev member`), or nothing when nothing did.
    pub fn change_member(
        &self,
        team: &str,
        user: &str,
        change: MemberChange,
        by: ChangedBy,
    ) -> Result<Option<String>> {
        use MemberChange::*;
        let no_team = || Error::NotFound(format!("no team {team}"));
        self.db.write(|tx| {
            let t = team_id(tx, team)?;
            if let ChangedBy::TeamAdmin(me) = by {
                let role: Option<String> = tx
                    .query_row(
                        "SELECT role FROM team_members WHERE team = ?1 AND user = ?2",
                        params![t, me],
                        |r| r.get(0),
                    )
                    .optional()?;
                match role.as_deref() {
                    Some("admin") => {}
                    Some(_) => {
                        return Err(Error::Forbidden(format!(
                            "only team {team}'s admins and server admins change its members"
                        )));
                    }
                    None => return Err(no_team()),
                }
            }
            let by_server_admin = by == ChangedBy::ServerAdmin;
            let u = user_id(tx, user)?;
            let (role, ruled): (Option<String>, bool) = tx
                .query_row(
                    "SELECT role, source IS NOT NULL FROM team_members WHERE team = ?1 AND user = ?2",
                    params![t, u],
                    |r| Ok((Some(r.get(0)?), r.get(1)?)),
                )
                .optional()?
                .unwrap_or((None, false));
            let admin = role.as_deref() == Some("admin");
            if admin && matches!(change, Leave | Unadmin) && !by_server_admin {
                let admins: i64 = tx.query_row(
                    "SELECT count(*) FROM team_members WHERE team = ?1 AND role = 'admin'",
                    [t],
                    |r| r.get(0),
                )?;
                if admins == 1 {
                    return Err(Error::Forbidden(format!(
                        "{user} is the last admin of team {team}: only a server admin takes that away"
                    )));
                }
            }
            // Set by hand: a sign-in integration's group rules no longer
            // change it (its source cleared).
            let set = |role: &str| {
                tx.execute(
                    "INSERT INTO team_members (team, user, role) VALUES (?1, ?2, ?3)
                     ON CONFLICT (team, user) DO UPDATE SET role = excluded.role, source = NULL",
                    params![t, u, role],
                )
            };
            Ok(match (change, role.is_some(), admin) {
                (Join, false, _) => {
                    set("member")?;
                    Some(format!("+{user}"))
                }
                (Leave, true, _) => {
                    tx.execute(
                        "DELETE FROM team_members WHERE team = ?1 AND user = ?2",
                        params![t, u],
                    )?;
                    Some(format!("-{user}"))
                }
                (Admin, false, _) => {
                    set("admin")?;
                    Some(format!("+{user} admin"))
                }
                (Admin, true, false) => {
                    set("admin")?;
                    Some(format!("{user} admin"))
                }
                (Unadmin, false, _) => {
                    return Err(Error::NotFound(format!("{user} is not in team {team}")));
                }
                (Unadmin, true, true) => {
                    set("member")?;
                    Some(format!("{user} member"))
                }
                // A place a group rule gave, joined or made admin by hand:
                // the hand's now, so the next sign-in leaves it.
                (Join, true, _) | (Admin, true, true) if ruled => {
                    tx.execute(
                        "UPDATE team_members SET source = NULL WHERE team = ?1 AND user = ?2",
                        params![t, u],
                    )?;
                    Some(format!("{user} kept by hand"))
                }
                (Join, true, _) | (Leave, false, _) | (Admin, true, true) | (Unadmin, true, false) => {
                    None
                }
            })
        })
    }

    // ---- grants ----

    fn subject_ids(&self, subject: &str) -> Result<(Option<i64>, Option<i64>)> {
        let (kind, name) = subject.split_once(':').ok_or_else(|| {
            Error::Invalid(format!("subject {subject:?}: user:<name> or team:<name>"))
        })?;
        match kind {
            "user" => Ok((Some(self.user(name)?.id), None)),
            "team" => {
                let id = self
                    .db
                    .read(|c| {
                        c.query_row("SELECT id FROM teams WHERE name = ?1", [name], |r| r.get(0))
                            .optional()
                    })?
                    .ok_or_else(|| Error::NotFound(format!("no team {name}")))?;
                Ok((None, Some(id)))
            }
            _ => Err(Error::Invalid(format!(
                "subject {subject:?}: user:<name> or team:<name>"
            ))),
        }
    }

    /// Gives `subject` (`user:x`, `team:y`) `role` on repository `repo`
    /// (or `*`, every repository): on the one of that name as the
    /// write finds it, whose grant goes with it.
    pub fn grant(&self, repo: &str, subject: &str, role: Role) -> Result<()> {
        self.grant_with(repo, subject, role, true)
    }

    /// [`Auth::grant`], an admin grant that may destroy or not, in the
    /// same write (the flag means nothing on another role's: kept at
    /// its default). A grant the subject has there is changed in place,
    /// its row kept with whatever else it holds; else one is made.
    pub fn grant_with(&self, repo: &str, subject: &str, role: Role, destroy: bool) -> Result<()> {
        let (u, t) = self.subject_ids(subject)?;
        let destroy = role != Role::Admin || destroy;
        self.db.write(|tx| {
            let id = grant_repo(tx, repo)?;
            // Lane s (P10c): an UPDATE, then an INSERT where none was
            // there: the table's four partial unique indexes give an
            // upsert no one conflict target (`*` is a NULL repository).
            let changed = tx.execute(
                "UPDATE grants SET role = ?4, destroy = ?5
                 WHERE repo IS ?1 AND user IS ?2 AND team IS ?3",
                params![id, u, t, role.as_str(), destroy],
            )?;
            if changed == 0 {
                tx.execute(
                    "INSERT INTO grants (repo, user, team, role, destroy) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![id, u, t, role.as_str(), destroy],
                )?;
            }
            Ok::<_, Error>(())
        })
    }

    pub fn revoke(&self, repo: &str, subject: &str) -> Result<()> {
        let (u, t) = self.subject_ids(subject)?;
        let n = self.db.write(|tx| {
            let id = grant_repo(tx, repo)?;
            Ok::<_, Error>(tx.execute(
                "DELETE FROM grants WHERE repo IS ?1 AND user IS ?2 AND team IS ?3",
                params![id, u, t],
            )?)
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("{subject} has no grant on {repo}")));
        }
        Ok(())
    }

    /// Grants on repository `repo` (or `*`: those on every repository;
    /// all, for `None`), each naming its repository (or `*`).
    pub fn grants(&self, repo: Option<&str>) -> Result<Vec<Grant>> {
        const COLS: &str = "SELECT ifnull(r.name, '*'),
                    CASE WHEN g.user IS NOT NULL THEN 'user:' || u.name ELSE 'team:' || t.name END,
                    g.role
             FROM grants g LEFT JOIN repos r ON r.id = g.repo
               LEFT JOIN users u ON u.id = g.user LEFT JOIN teams t ON t.id = g.team";
        // A statement each, which SQLite plans with its index.
        let (q, p): (String, Vec<&str>) = match repo {
            Some("*") => (format!("{COLS} WHERE g.repo IS NULL ORDER BY 1, 2"), vec![]),
            Some(r) => (
                format!(
                    "{COLS} WHERE g.repo = (SELECT id FROM repos WHERE name = ?1) ORDER BY 1, 2"
                ),
                vec![r],
            ),
            None => (format!("{COLS} ORDER BY 1, 2"), vec![]),
        };
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(&q)?;
            let v = st
                .query_map(rusqlite::params_from_iter(p), |r| {
                    let role: String = r.get(2)?;
                    Ok(Grant {
                        repo: r.get(0)?,
                        subject: r.get(1)?,
                        role: Role::parse(&role).unwrap_or(Role::Read),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?)
    }

    /// The role `c` has on `repo`, whose effective visibility is `vis`
    /// (`crate::serving::visibility`): a public one is read by anyone,
    /// an internal one by every caller with a user (a session, a
    /// password, a user's token that names it or no repository). A token
    /// that names it only by path prefixes ([`Caller::fence`]) reads it
    /// at most: a write that checks those paths asks
    /// [`Auth::fenced_role`].
    pub fn role(&self, c: &Caller, repo: &str, vis: Visibility) -> Option<Role> {
        let role = self.role_of(c, repo, vis);
        if c.fence(repo).is_some() {
            return role.map(|r| r.min(Role::Read));
        }
        role
    }

    /// The role `c` has on `repo` at a path its token's prefixes cover
    /// ([`Caller::fence`]): [`Auth::role`] without that cap, write at
    /// most. Only a write that checks its paths against the fence asks.
    pub fn fenced_role(&self, c: &Caller, repo: &str, vis: Visibility) -> Option<Role> {
        self.role_of(c, repo, vis).map(|r| r.min(Role::Write))
    }

    /// [`Auth::role`], a token's path prefixes counted as its whole
    /// repository.
    fn role_of(&self, c: &Caller, repo: &str, vis: Visibility) -> Option<Role> {
        let floor = vis.is_public().then_some(Role::Read);
        // A publisher token: its rule's repositories, never more than
        // write; no grant counts (an empty list is none), and an
        // internal repository is not one of them by being internal.
        if let Some(s) = c.scope.as_ref().filter(|s| s.publisher.is_some()) {
            let mine = s.repos.iter().any(|r| r == repo);
            let role = mine.then_some(s.role.min(Role::Write));
            return role.max(floor);
        }
        let Some(u) = &c.user else {
            return floor;
        };
        // A token is limited to the repositories it names (all if none):
        // out of them it reads what anyone may, an internal one not.
        let in_scope = c.in_scope(repo);
        let floor = if vis == Visibility::Internal && in_scope {
            Some(Role::Read)
        } else {
            floor
        };
        let mut role = if u.admin {
            Some(Role::Admin)
        } else {
            let best: Option<String> = self
                .db
                .read(|db| {
                    db.query_row(
                        "SELECT role FROM grants g
                         WHERE (g.repo IS NULL OR g.repo = (SELECT id FROM repos WHERE name = ?1))
                           AND (g.user = ?2 OR g.team IN (SELECT team FROM team_members WHERE user = ?2))
                         ORDER BY CASE role WHEN 'admin' THEN 3 WHEN 'write' THEN 2 ELSE 1 END DESC LIMIT 1",
                        params![repo, u.id],
                        |r| r.get(0),
                    )
                    .optional()
                })
                .ok()
                .flatten();
            best.and_then(|r| Role::parse(&r).ok())
        };
        // A token's role is its ceiling.
        if let Some(s) = &c.scope {
            if !in_scope {
                role = None;
            }
            role = role.map(|r| r.min(s.role));
        }
        role.max(floor)
    }

    /// Whether `c` may do what cannot be undone to repository `repo`
    /// (delete it, a file version, keep fewer versions): a server admin,
    /// or one with an admin grant on it that may destroy (theirs, a
    /// team's, or on every repository); through a token, only one made
    /// to (its `destroy`) that names the repository. A publisher token
    /// never; lane p (P10e): nor one of role read or write, whatever
    /// its `destroy` says (none is made so any more).
    pub fn may_destroy(&self, c: &Caller, repo: &str) -> bool {
        let Some(u) = &c.user else {
            return false;
        };
        if let Some(s) = &c.scope
            && (!s.destroy || s.publisher.is_some() || s.role != Role::Admin || !c.in_scope(repo))
        {
            return false;
        }
        if u.admin {
            return true;
        }
        self.db
            .read(|db| {
                db.query_row(
                    "SELECT EXISTS (SELECT 1 FROM grants g
                     WHERE (g.repo IS NULL OR g.repo = (SELECT id FROM repos WHERE name = ?1))
                       AND (g.user = ?2 OR g.team IN (SELECT team FROM team_members WHERE user = ?2))
                       AND g.role = 'admin' AND g.destroy)",
                    params![repo, u.id],
                    |r| r.get(0),
                )
            })
            .unwrap_or(false)
    }

    // ---- audit ----

    /// Writes an audit row: `actor` did `action` to `target`, of the kind
    /// the action says (`audit_kind`); one done to a repository names
    /// the repository of that name as the write finds it, by its id. A
    /// row the database does not take (busy, disk full) is in the
    /// server's log instead, as one of a deleted repository's is
    /// ([`pkgpod_proto::host::Host::audit_in`]): no action goes
    /// unrecorded, and what was done is neither undone nor refused. The
    /// row is chained to the one before (`audit::append`).
    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str) {
        let kind = audit_kind(action);
        let wrote = self.db.write(|tx| {
            let repo: Option<i64> = if kind == "repo" {
                tx.query_row("SELECT id FROM repos WHERE name = ?1", [target], |r| {
                    r.get(0)
                })
                .optional()?
            } else {
                None
            };
            audit::append(tx, now(), actor, action, kind, target, repo, detail)
        });
        if let Err(e) = wrote {
            not_in_log(actor, action, target, detail, &e);
        }
    }

    /// Writes an audit row of what `actor` did to repository `name` of
    /// id `repo`, there or deleted (its delete's own row): [`Auth::audit`]
    /// for a repository its caller holds.
    pub fn audit_repo(&self, actor: &str, action: &str, repo: i64, name: &str, detail: &str) {
        let wrote = self
            .db
            .write(|tx| audit::append(tx, now(), actor, action, "repo", name, Some(repo), detail));
        if let Err(e) = wrote {
            not_in_log(actor, action, name, detail, &e);
        }
    }

    /// The server's audit log, newest first ([`Auth::audit_find`]).
    pub fn audit_log(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let f = AuditFind {
            limit,
            ..AuditFind::default()
        };
        Ok(self.audit_find(&f)?.0)
    }

    /// What was done to the repository of id `repo`, newest first: its
    /// rows alone, by its id, which no other repository has, its share
    /// links' with them, and of nothing else of its name (a user, a
    /// webhook).
    pub fn audit_for(&self, repo: i64, limit: usize) -> Result<Vec<serde_json::Value>> {
        self.audit_for_each(&[repo], limit)
    }

    /// [`Auth::audit_for`] of the repositories of ids `repos` at once:
    /// the newest `limit` rows of them all, in one query.
    pub fn audit_for_each(&self, repos: &[i64], limit: usize) -> Result<Vec<serde_json::Value>> {
        let f = AuditFind {
            repos: Some(repos),
            limit,
            ..AuditFind::default()
        };
        Ok(self.audit_find(&f)?.0)
    }

    /// Lane s (P11a): the audit rows `f` finds, newest first, at most
    /// its limit, and the id to ask before for the next ones (none: no
    /// more). Lane l (P12a): asked `after` a row, the rows just newer
    /// than it (still newest first), and the id to ask after for the
    /// newer ones still (none: no more). Every reader of the log reads through this: the API's,
    /// the console's Server > Audit and a repository's Activity.
    pub fn audit_find(&self, f: &AuditFind) -> Result<(Vec<serde_json::Value>, Option<i64>)> {
        use rusqlite::types::Value as V;
        // Only the conditions given, so that an index serves those that
        // have one (a repository's rows, by audit_repo); each `?` of one
        // stands for its value.
        let mut wher = String::new();
        let mut p: Vec<V> = Vec::new();
        let mut cond = |c: &str, v: V| {
            p.push(v);
            wher.push_str(if wher.is_empty() { " WHERE " } else { " AND " });
            wher.push_str(&c.replace('?', &format!("?{}", p.len())));
        };
        if let Some(r) = f.repos {
            let ids = serde_json::to_string(r).unwrap_or_else(|_| "[]".into());
            cond(
                "a.repo IN (SELECT value FROM json_each(?)) AND a.kind IN ('repo', 'share')",
                V::Text(ids),
            );
        }
        if let Some(w) = f.who {
            cond("a.actor = ?", V::Text(w.into()));
        }
        if let Some(k) = f.kind {
            cond("a.kind = ?", V::Text(k.into()));
        }
        if let Some(r) = f.repo {
            // By its name now; a deleted one's rows by the name they name.
            cond(
                "(r.name = ? OR (r.name IS NULL AND a.kind = 'repo' AND a.target = ?))",
                V::Text(r.into()),
            );
        }
        if let Some(t) = f.target {
            cond(
                "a.target LIKE ? ESCAPE '\\'",
                V::Text(format!("%{}%", like_escaped(t))),
            );
        }
        if let Some(t) = f.since {
            cond("a.time >= ?", V::Integer(t));
        }
        if let Some(t) = f.until {
            cond("a.time < ?", V::Integer(t));
        }
        if let Some(id) = f.before {
            cond("a.id < ?", V::Integer(id));
        }
        if let Some(id) = f.after {
            cond("a.id > ?", V::Integer(id));
        }
        // One more than asked: whether there are more.
        let limit = f.limit.max(1);
        p.push(V::Integer((limit + 1) as i64));
        let order = if f.after.is_some() { "ASC" } else { "DESC" };
        let q = format!(
            "{AUDIT_ROWS}{wher} ORDER BY a.id {order} LIMIT ?{}",
            p.len()
        );
        let mut rows = self.audit_rows(&q, rusqlite::params_from_iter(p), f.addr)?;
        let next = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().and_then(|r| r["id"].as_i64())
        } else {
            None
        };
        if f.after.is_some() {
            rows.reverse();
        }
        Ok((rows, next))
    }

    fn audit_rows(
        &self,
        q: &str,
        p: impl rusqlite::Params,
        addr: bool,
    ) -> Result<Vec<serde_json::Value>> {
        Ok(self.db.read(|c| {
            let mut st = c.prepare(q)?;
            let v = st
                .query_map(p, |r| {
                    let mut v = serde_json::json!({
                        "id": r.get::<_, i64>(0)?,
                        "time": r.get::<_, i64>(1)?,
                        "actor": r.get::<_, String>(2)?,
                        "action": r.get::<_, String>(3)?,
                        "kind": r.get::<_, String>(4)?,
                        "target": r.get::<_, String>(5)?,
                        "repo": r.get::<_, Option<String>>(6)?,
                        "detail": r.get::<_, String>(7)?,
                    });
                    // Server admins' alone (D4): asked for by them.
                    if addr {
                        v["addr"] = serde_json::json!(r.get::<_, Option<String>>(8)?);
                    }
                    Ok(v)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?)
    }
}

/// Lane s (P11a): what [`Auth::audit_find`] finds: rows of actor `who`
/// (as written), of `kind` ([`AUDIT_KINDS`]), of repository `repo` (by
/// its name now, or a deleted one's rows by the name they name), whose
/// target holds `target`, written from `since` and before `until`
/// (Unix seconds), older than row `before`; of the repositories of ids
/// `repos` alone (and their share links), if given; at most `limit`;
/// with the client address where `addr` (a server admin's read).
/// Lane l (P12a): or newer than row `after`, the page of rows just
/// above it (the console's Newer).
#[derive(Debug, Default, Clone, Copy)]
pub struct AuditFind<'a> {
    pub who: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub repo: Option<&'a str>,
    pub target: Option<&'a str>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub before: Option<i64>,
    pub after: Option<i64>,
    pub repos: Option<&'a [i64]>,
    pub limit: usize,
    pub addr: bool,
}

/// `s` with what LIKE reads as a wildcard (and the escape) escaped by a
/// backslash.
fn like_escaped(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Audit rows as the API gives them ([`Auth::audit_log`]): what kind of
/// thing each is done to, and the repository it is done to (or whose
/// share link) by its name now (none for a row of something else, or of
/// one deleted since).
const AUDIT_ROWS: &str =
    "SELECT a.id, a.time, a.actor, a.action, a.kind, a.target, r.name, a.detail,
            a.addr
     FROM audit a LEFT JOIN repos r ON r.id = a.repo AND a.kind IN ('repo', 'share')";

/// The kinds of thing an audit row is done to (`audit_kind`), as the
/// schema has them.
pub const AUDIT_KINDS: &[&str] = &[
    "repo", "user", "team", "host", "webhook", "hook", "trust", "listener", "key", "storage",
    "share", "signin", "server",
];

/// What an audit row of `action` is done to (its `kind`): a user (its
/// target is the user's name), a team, a host's page, a webhook, a
/// hook (of the checks before or after publishing), a trust rule (a
/// token given by one names the rule), a listener, a key,
/// a storage, or the server (target ""). Every other action, a
/// format's included, is done to the repository its target names.
pub(crate) fn audit_kind(action: &str) -> &'static str {
    match action {
        "user create" | "user change" | "user delete" | "password" | "login" | "login failed"
        | "login password" | "login lock" | "login unlock" | "logout" | "token create"
        | "token delete" => "user",
        // Lane a (P10b): two-step sign-in turned on and off, reset.
        "two-step on" | "two-step off" | "two-step reset" | "recovery codes" => "user",
        "team create" | "team delete" | "team member" => "team",
        "host page" | "host page remove" => "host",
        "webhook" | "webhook remove" => "webhook",
        // A server hook, of the checks before or after publishing.
        "hook" | "hook remove" => "hook",
        "trust rule" | "trust rule remove" | "trust token" | "trust pin" => "trust",
        // Lane s (P11a): a trust rule's token of no user, deleted by
        // itself.
        "trust token delete" => "trust",
        "listener" | "listener delete" => "listener",
        "key import" | "key generate" | "key default" | "key delete" | "key rotate"
        | "key rotate cancel" | "key rotation end" => "key",
        "storage" | "storage delete" | "storage adopt" => "storage",
        "settings" | "gc" | "jobs pruned" | "audit pruned" | "disk" | "check" | "backup"
        | "admin import" => "server",
        // Lane a (P12b): the first admin's password file, deleted from
        // the console's checklist.
        "admin password file delete" => "server",
        // Lane c (P10b): a device's login approved or denied, a token
        // revoked unused, a user offboarded.
        "device approve" | "device deny" | "token revoke" | "user offboard" => "user",
        _ => "repo",
    }
}

/// Lane p (P10e): refuses, in the transaction that would make a session
/// or a token of user `id`, one that is locked out (or gone) by now: a
/// sign-in or a device's login read the user before a lock out that
/// wrote first would otherwise leave one, dead while they are out and
/// alive again once they are let back in.
fn out_since(tx: &rusqlite::Transaction, id: i64) -> Result<()> {
    let off: Option<bool> = tx
        .query_row("SELECT disabled FROM users WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    match off {
        Some(false) => Ok(()),
        _ => Err(Error::Forbidden(
            "this account is disabled: ask a server admin".into(),
        )),
    }
}

/// Makes a token of user `user` in `tx`, made as `kind` says, of role
/// `role`; returns it (shown once) and its id. `claims`: where a trust
/// rule's token deploys from ([`Scope::provenance`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_token(
    tx: &rusqlite::Transaction,
    user: i64,
    name: &str,
    repos: &[String],
    role: Role,
    expires: Option<i64>,
    kind: TokenKind,
    claims: Option<&serde_json::Value>,
) -> rusqlite::Result<(String, i64)> {
    let token = new_token();
    tx.execute(
        "INSERT INTO tokens (user, name, hash, kind, rule, repos, role, expires, created, claims)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            user,
            name.trim(),
            sha(&token),
            kind.as_str(),
            kind.rule(),
            serde_json::to_string(repos).expect("list"),
            role.as_str(),
            expires,
            now(),
            claims.map(serde_json::Value::to_string),
        ],
    )?;
    Ok((token, tx.last_insert_rowid()))
}

/// A token as a dump keeps it, which an import puts back
/// ([`insert_kept_token`]).
pub(crate) struct KeptToken {
    /// Its user's id here; none for a repository's token.
    pub user: Option<i64>,
    pub name: String,
    /// The sha256 of its secret, as kept: the secret works as before.
    pub hash: pkgpod_base::Digest,
    pub kind: TokenKind,
    /// Its entries as they are kept ([`scope_entry`]); empty: all the
    /// user's repositories.
    pub repos: Vec<String>,
    pub role: Role,
    /// It may do what cannot be undone, as its user may.
    pub destroy: bool,
    /// A host token's master token (its id here) and host.
    pub parent: Option<i64>,
    pub host: Option<String>,
    pub expires: Option<i64>,
    pub created: i64,
    pub used: Option<i64>,
    /// The client address of its last use.
    pub used_addr: Option<String>,
}

/// Puts token `t` in `tx` as a dump kept it. False when a token of its
/// hash is here already, or one of its master token for its host.
pub(crate) fn insert_kept_token(
    tx: &rusqlite::Transaction,
    t: &KeptToken,
) -> rusqlite::Result<bool> {
    let n = tx.execute(
        "INSERT INTO tokens (user, name, hash, kind, rule, parent, host, repos, role, destroy,
                             expires, created, used, used_addr)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) ON CONFLICT DO NOTHING",
        params![
            t.user,
            t.name,
            t.hash,
            t.kind.as_str(),
            t.kind.rule(),
            t.parent,
            t.host,
            serde_json::to_string(&t.repos).expect("list"),
            t.role.as_str(),
            t.destroy,
            t.expires,
            t.created,
            t.used,
            t.used_addr,
        ],
    )?;
    Ok(n == 1)
}

/// Makes a publisher token for a rule without a user in `tx`, which
/// deploys from where `claims` say ([`Scope::provenance`]); returns it
/// (shown once).
pub(crate) fn insert_publisher_token(
    tx: &rusqlite::Transaction,
    rule_id: i64,
    expires: i64,
    claims: Option<&serde_json::Value>,
) -> rusqlite::Result<String> {
    let token = new_token();
    let now = now();
    tx.execute("DELETE FROM publish_tokens WHERE expires < ?1", [now])?;
    tx.execute(
        "INSERT INTO publish_tokens (hash, rule, expires, created, claims)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            sha(&token),
            rule_id,
            expires,
            now,
            claims.map(serde_json::Value::to_string)
        ],
    )?;
    Ok(token)
}

/// The id of repository `repo` as `tx` finds it, for a grant; None for
/// `*`, every repository.
fn grant_repo(tx: &rusqlite::Transaction, repo: &str) -> Result<Option<i64>> {
    if repo == "*" {
        return Ok(None);
    }
    tx.query_row("SELECT id FROM repos WHERE name = ?1", [repo], |r| r.get(0))
        .optional()?
        .map(Some)
        .ok_or_else(|| Error::NotFound(format!("no repository {repo}")))
}

/// The id of team `team` as `c` finds it.
fn team_id(c: &rusqlite::Connection, team: &str) -> Result<i64> {
    c.query_row("SELECT id FROM teams WHERE name = ?1", [team], |r| r.get(0))
        .optional()?
        .ok_or_else(|| Error::NotFound(format!("no team {team}")))
}

/// The id of user `user` as `c` finds it.
fn user_id(c: &rusqlite::Connection, user: &str) -> Result<i64> {
    c.query_row("SELECT id FROM users WHERE name = ?1", [user], |r| r.get(0))
        .optional()?
        .ok_or_else(|| Error::NotFound(format!("no user {user}")))
}

fn unique(e: rusqlite::Error, msg: &str) -> Error {
    match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Error::Conflict(msg.to_string())
        }
        e => e.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> (tempfile::TempDir, Auth) {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        // The engine's tables too: grants are of its repositories.
        pkgpod_engine::schema::migrate(&db).unwrap();
        (d, Auth::new(db))
    }

    /// Makes repository `name`'s row, as the engine does; its id.
    fn repo(a: &Auth, name: &str) -> i64 {
        a.db.write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO storages (name, path) VALUES ('main', '/nonexistent')",
                [],
            )?;
            tx.execute(
                "INSERT INTO repos (name, format, kind, storage, settings, created)
                 VALUES (?1, 'files', 'hosted', 'main', '{}', 0)",
                [name],
            )?;
            Ok::<_, rusqlite::Error>(tx.last_insert_rowid())
        })
        .unwrap()
    }

    /// Each change of a team's members says what it did, and a change
    /// that did nothing says nothing: joining keeps an admin's role,
    /// leaving is of one in the team, a first admin comes with the team.
    #[test]
    fn teams_member_changes_say_what_they_did() {
        use MemberChange::*;
        let (_d, a) = auth();
        for u in ["hello", "dev"] {
            a.create_user(u, "password1", false).unwrap();
        }
        assert!(matches!(
            a.create_team("acme", Some("nobody")),
            Err(Error::NotFound(_))
        ));
        assert!(a.teams().unwrap().is_empty(), "made with its admin or not");
        a.create_team("acme", Some("hello")).unwrap();
        let hello = a.user("hello").unwrap().id;
        let dev = a.user("dev").unwrap().id;
        assert_eq!(a.team_role("acme", hello).unwrap(), Some(TeamRole::Admin));
        let by = ChangedBy::TeamAdmin(hello);
        let did = |u: &str, c: MemberChange| a.change_member("acme", u, c, by).unwrap();
        assert_eq!(did("dev", Join).as_deref(), Some("+dev"));
        assert_eq!(did("dev", Join), None);
        assert_eq!(did("dev", Admin).as_deref(), Some("dev admin"));
        assert_eq!(did("dev", Admin), None);
        assert_eq!(did("dev", Join), None, "an admin stays one");
        assert_eq!(a.team_role("acme", dev).unwrap(), Some(TeamRole::Admin));
        assert_eq!(did("dev", Unadmin).as_deref(), Some("dev member"));
        assert_eq!(did("dev", Unadmin), None);
        assert_eq!(did("dev", Leave).as_deref(), Some("-dev"));
        assert_eq!(did("dev", Leave), None);
        assert_eq!(a.team_role("acme", dev).unwrap(), None);
        assert_eq!(did("dev", Admin).as_deref(), Some("+dev admin"));
        let t = a.team("acme").unwrap();
        let both = vec!["dev".to_string(), "hello".to_string()];
        assert_eq!((t.members, t.admins), (both.clone(), both));
        for (team, user, said) in [
            ("acme", "nobody", "no user nobody"),
            ("nosuch", "dev", "no team nosuch"),
        ] {
            let e = a.change_member(team, user, Join, ChangedBy::ServerAdmin);
            assert_eq!(e.unwrap_err().to_string(), said);
        }
        a.change_member("acme", "dev", Leave, ChangedBy::ServerAdmin)
            .unwrap();
        let e = a
            .change_member("acme", "dev", Unadmin, ChangedBy::ServerAdmin)
            .unwrap_err();
        assert_eq!(e.to_string(), "dev is not in team acme");
        assert!(matches!(
            a.team_role("nosuch", dev),
            Err(Error::NotFound(_))
        ));
    }

    /// The last admin of a team is taken away (out, or made a member)
    /// by a server admin only; with another admin, by a team admin too.
    #[test]
    fn teams_the_last_admin_is_a_server_admins_to_take_away() {
        use MemberChange::*;
        let (_d, a) = auth();
        for u in ["hello", "dev"] {
            a.create_user(u, "password1", false).unwrap();
        }
        a.create_team("acme", Some("hello")).unwrap();
        let hello = ChangedBy::TeamAdmin(a.user("hello").unwrap().id);
        let dev = ChangedBy::TeamAdmin(a.user("dev").unwrap().id);
        for c in [Leave, Unadmin] {
            let e = a.change_member("acme", "hello", c, hello).unwrap_err();
            let said = "hello is the last admin of team acme: only a server admin takes that away";
            assert!(matches!(&e, Error::Forbidden(m) if m == said), "{e}");
        }
        assert_eq!(a.team("acme").unwrap().admins, ["hello"]);
        a.change_member("acme", "dev", Admin, hello).unwrap();
        a.change_member("acme", "hello", Unadmin, dev).unwrap();
        assert!(a.change_member("acme", "dev", Leave, dev).is_err());
        a.change_member("acme", "dev", Leave, ChangedBy::ServerAdmin)
            .unwrap();
        let t = a.team("acme").unwrap();
        assert_eq!((t.members, t.admins), (vec!["hello".to_string()], vec![]));
    }

    /// A team admin's role is read in the write that makes their
    /// change, not before it: one made a member meanwhile changes
    /// nothing, and one taken out is told there is no such team, before
    /// whether the user named is one.
    #[test]
    fn teams_an_admin_s_role_is_read_with_the_change() {
        use MemberChange::*;
        let (_d, a) = auth();
        for u in ["hello", "dev", "ops"] {
            a.create_user(u, "password1", false).unwrap();
        }
        a.create_team("acme", Some("hello")).unwrap();
        let hello = ChangedBy::TeamAdmin(a.user("hello").unwrap().id);
        let dev = ChangedBy::TeamAdmin(a.user("dev").unwrap().id);
        a.change_member("acme", "dev", Admin, hello).unwrap();
        // dev, an admin as the request began, is made a member first.
        a.change_member("acme", "dev", Unadmin, hello).unwrap();
        let e = a.change_member("acme", "ops", Join, dev).unwrap_err();
        let said = "only team acme's admins and server admins change its members";
        assert!(matches!(&e, Error::Forbidden(m) if m == said), "{e}");
        a.change_member("acme", "dev", Leave, hello).unwrap();
        for user in ["ops", "nobody"] {
            let e = a.change_member("acme", user, Join, dev).unwrap_err();
            assert!(
                matches!(&e, Error::NotFound(m) if m == "no team acme"),
                "{e}"
            );
        }
        assert_eq!(a.team("acme").unwrap().members, ["hello"]);
    }

    /// What a team reaches: its grants, on a repository or on all, and
    /// no other subject's.
    #[test]
    fn teams_what_a_team_reaches_is_its_grants() {
        let (_d, a) = auth();
        a.create_user("hello", "password1", false).unwrap();
        a.create_team("acme", None).unwrap();
        a.create_team("ci", None).unwrap();
        repo(&a, "web");
        repo(&a, "tools");
        a.grant("web", "team:acme", Role::Write).unwrap();
        a.grant("*", "team:acme", Role::Read).unwrap();
        a.grant("tools", "team:ci", Role::Admin).unwrap();
        a.grant("tools", "user:hello", Role::Admin).unwrap();
        let reach: Vec<(String, Role)> = a
            .team_grants("acme")
            .unwrap()
            .into_iter()
            .map(|g| (g.repo, g.role))
            .collect();
        let want = [
            ("*".to_string(), Role::Read),
            ("web".to_string(), Role::Write),
        ];
        assert_eq!(reach, want);
    }

    /// A token's row says how it was made, and its role what `write`
    /// says.
    #[test]
    fn schema_token_rows_say_what_they_are() {
        let (_d, a) = auth();
        a.create_user("hello", "password1", false).unwrap();
        a.create_token("hello", "made", &[], Role::Read, None, TokenKind::User)
            .unwrap();
        a.create_token("hello", "cli", &[], Role::Write, None, TokenKind::Login)
            .unwrap();
        let rows: Vec<(String, String, Option<i64>, String)> =
            a.db.read(|c| {
                let mut st = c.prepare("SELECT name, kind, rule, role FROM tokens ORDER BY id")?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect()
            })
            .unwrap();
        let want = |n: &str, k: &str, r: &str| (n.to_string(), k.to_string(), None, r.to_string());
        assert_eq!(
            rows,
            [want("made", "user", "read"), want("cli", "login", "write")]
        );
    }

    /// An audit row says what its action is done to (its kind), and one
    /// done to a repository which one, by its id: the one of its name
    /// as the row is written, or the one its writer holds (a deleted
    /// repository's own delete). Names are shared across kinds.
    #[test]
    fn rekey_an_audit_row_says_what_it_is_done_to() {
        let (_d, a) = auth();
        let hello = repo(&a, "hello");
        a.create_user("hello", "password1", false).unwrap();
        for (action, target) in [
            ("user create", "hello"),
            ("team member", "hello"),
            ("host page", "hello.example.invalid"),
            ("webhook", "hello"),
            ("hook remove", "hello"),
            ("trust token", "hello"),
            ("listener", "hello"),
            ("key generate", "hello"),
            ("storage", "hello"),
            ("settings", ""),
            ("gc", ""),
            ("disk", ""),
            ("admin import", ""),
            ("repo create", "hello"),
            ("upload", "hello"),
            ("grant", "*"),
            ("upload", "acme"),
        ] {
            a.audit("admin", action, target, "");
        }
        a.audit_repo("admin", "repo delete", hello, "hello", "");
        assert!(a.login("hello", "wrong-password", "api", "").is_err());
        let rows: Vec<(String, String, Option<i64>)> =
            a.db.read(|c| {
                let mut st = c.prepare("SELECT action, kind, repo FROM audit ORDER BY id")?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect()
            })
            .unwrap();
        let k = |x: &str, y: &str, r: Option<i64>| (x.to_string(), y.to_string(), r);
        assert_eq!(
            rows,
            [
                k("user create", "user", None),
                k("team member", "team", None),
                k("host page", "host", None),
                k("webhook", "webhook", None),
                k("hook remove", "hook", None),
                k("trust token", "trust", None),
                k("listener", "listener", None),
                k("key generate", "key", None),
                k("storage", "storage", None),
                k("settings", "server", None),
                k("gc", "server", None),
                k("disk", "server", None),
                k("admin import", "server", None),
                k("repo create", "repo", Some(hello)),
                k("upload", "repo", Some(hello)),
                // Every repository's grant, and a name no repository has.
                k("grant", "repo", None),
                k("upload", "repo", None),
                k("repo delete", "repo", Some(hello)),
                k("login failed", "user", None),
            ]
        );
        // hello's Activity: its own rows, not the user hello's.
        let shown: Vec<String> = a
            .audit_for(hello, 50)
            .unwrap()
            .iter()
            .map(|r| r["action"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(shown, ["repo delete", "upload", "repo create"]);
        // The log says of each row what it is done to, and a
        // repository's row the repository by its name now: none for
        // hello deleted, whose name another has since.
        a.db.write(|tx| tx.execute("DELETE FROM repos WHERE id = ?1", [hello]))
            .unwrap();
        let again = repo(&a, "hello");
        a.audit("admin", "upload", "hello", "");
        use serde_json::{Value, json};
        let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let log: Vec<(String, String, Value)> = a
            .audit_log(5)
            .unwrap()
            .iter()
            .map(|r| (s(&r["action"]), s(&r["kind"]), r["repo"].clone()))
            .collect();
        let k = |x: &str, y: &str, r: Value| (x.to_string(), y.to_string(), r);
        assert_eq!(
            log,
            [
                k("upload", "repo", json!("hello")),
                k("login failed", "user", Value::Null),
                k("repo delete", "repo", Value::Null),
                k("upload", "repo", Value::Null),
                k("grant", "repo", Value::Null),
            ]
        );
        assert_eq!(a.audit_for(again, 50).unwrap().len(), 1);
        assert!(log.iter().all(|x| AUDIT_KINDS.contains(&x.1.as_str())));
    }

    /// A grant is of the repository its write found, by its id, and
    /// goes with it: one made again under its name has none. A grant on
    /// `*` is one per subject, as one on a repository is.
    #[test]
    fn rekey_a_grant_goes_with_its_repository() {
        use Visibility::*;
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        a.create_team("ci", None).unwrap();
        let old = repo(&a, "hello");
        a.grant("hello", "user:dev", Role::Admin).unwrap();
        a.grant("hello", "user:dev", Role::Write).unwrap();
        a.grant("hello", "team:ci", Role::Read).unwrap();
        let dev = a.login("dev", "password2", "api", "").unwrap();
        assert_eq!(a.role(&dev, "hello", Private), Some(Role::Write));
        assert_eq!(a.grants(Some("hello")).unwrap().len(), 2);
        let ids: Vec<Option<i64>> =
            a.db.read(|c| {
                let mut st = c.prepare("SELECT repo FROM grants")?;
                st.query_map([], |r| r.get(0))?.collect()
            })
            .unwrap();
        assert_eq!(ids, [Some(old), Some(old)]);
        // Deleted (as the engine deletes it): its grants go with it.
        a.db.write(|tx| tx.execute("DELETE FROM repos WHERE id = ?1", [old]))
            .unwrap();
        assert!(a.grants(None).unwrap().is_empty());
        assert!(matches!(
            a.grant("hello", "user:dev", Role::Read),
            Err(Error::NotFound(_))
        ));
        let new = repo(&a, "hello");
        assert_ne!(new, old);
        assert_eq!(a.role(&dev, "hello", Private), None, "the deleted one's");
        assert!(a.grants(Some("hello")).unwrap().is_empty());
        // Every repository's: one a subject.
        a.grant("*", "user:dev", Role::Write).unwrap();
        a.grant("*", "user:dev", Role::Read).unwrap();
        a.grant("*", "team:ci", Role::Read).unwrap();
        let every = a.grants(Some("*")).unwrap();
        let shown: Vec<(&str, &str, Role)> = every
            .iter()
            .map(|g| (g.repo.as_str(), g.subject.as_str(), g.role))
            .collect();
        assert_eq!(
            shown,
            [("*", "team:ci", Role::Read), ("*", "user:dev", Role::Read)]
        );
        assert_eq!(a.role(&dev, "hello", Private), Some(Role::Read));
        a.revoke("*", "user:dev").unwrap();
        assert!(a.revoke("*", "user:dev").is_err());
        assert_eq!(a.grants(None).unwrap().len(), 1);
    }

    /// Lane s (P10c): a grant given again is changed in place, on a
    /// repository and on `*`, of a user and of a team: its row stays
    /// (its rowid), and its destroy follows only an admin grant's ask,
    /// back at the default on another role.
    #[test]
    fn a_grant_given_again_keeps_its_row() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        a.create_team("ci", None).unwrap();
        repo(&a, "hello");
        let row = |repo: &str, subject: &str| -> (i64, String, bool) {
            let (kind, name) = subject.split_once(':').unwrap();
            a.db.read(|c| {
                c.query_row(
                    "SELECT g.rowid, g.role, g.destroy FROM grants g
                     LEFT JOIN users u ON u.id = g.user LEFT JOIN teams t ON t.id = g.team
                     WHERE (CASE WHEN ?1 = '*' THEN g.repo IS NULL
                            ELSE g.repo = (SELECT id FROM repos WHERE name = ?1) END)
                       AND ((?2 = 'user' AND u.name = ?3) OR (?2 = 'team' AND t.name = ?3))",
                    params![repo, kind, name],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
            })
            .unwrap()
        };
        for (repo, subject) in [
            ("hello", "user:dev"),
            ("hello", "team:ci"),
            ("*", "user:dev"),
            ("*", "team:ci"),
        ] {
            a.grant_with(repo, subject, Role::Admin, false).unwrap();
            let (id, role, destroy) = row(repo, subject);
            assert_eq!(
                (role.as_str(), destroy),
                ("admin", false),
                "{repo} {subject}"
            );
            a.grant_with(repo, subject, Role::Write, false).unwrap();
            assert_eq!(
                row(repo, subject),
                (id, "write".into(), true),
                "{repo} {subject}"
            );
            a.grant_with(repo, subject, Role::Admin, true).unwrap();
            assert_eq!(row(repo, subject), (id, "admin".into(), true));
            a.grant_with(repo, subject, Role::Admin, false).unwrap();
            assert_eq!(row(repo, subject), (id, "admin".into(), false));
        }
        assert_eq!(a.grants(None).unwrap().len(), 4);
    }

    /// A token's `repo:prefix/` entry is kept with its prefix ending in
    /// `/`; a token names a repository by it (it reads it), writes it
    /// only under its prefixes where a write checks them (the fence),
    /// and a whole entry of the same repository lifts the fence. A
    /// token makes one of its entries or narrower ones only.
    #[test]
    fn token_prefix_entries_fence_and_role() {
        use Visibility::*;
        assert_eq!(
            scope_entry(" storage:/monthly ").unwrap(),
            "storage:monthly/"
        );
        assert_eq!(scope_entry("storage:a/b/").unwrap(), "storage:a/b/");
        assert_eq!(scope_entry("storage").unwrap(), "storage");
        for bad in ["storage:", "storage:/", "storage:a/../b", "storage:a//b"] {
            assert!(scope_entry(bad).is_err(), "{bad}");
        }
        let of = ["storage:monthly/".to_string(), "ppa".to_string()];
        assert!(entry_within("storage:monthly/", &of));
        assert!(entry_within("storage:monthly/acme/", &of));
        assert!(entry_within("ppa", &of) && entry_within("ppa:pool/", &of));
        assert!(!entry_within("storage", &of));
        assert!(!entry_within("storage:monthly2/", &of));
        assert!(!entry_within("storage:status/", &of));

        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        repo(&a, "storage");
        repo(&a, "ppa");
        a.grant("storage", "user:dev", Role::Write).unwrap();
        a.grant("ppa", "user:dev", Role::Read).unwrap();
        let token = |repos: &[&str], role: Role| {
            let repos: Vec<String> = repos.iter().map(|r| r.to_string()).collect();
            let (t, _) = a
                .create_token("dev", "t", &repos, role, None, TokenKind::User)
                .unwrap();
            a.token(&t).unwrap()
        };
        let t = token(
            &["storage:monthly/", "storage:status/", "ppa:pool/"],
            Role::Admin,
        );
        assert!(t.in_scope("storage") && t.in_scope("ppa") && !t.in_scope("other"));
        let f = t.fence("storage").unwrap();
        assert_eq!(f.prefixes(), ["monthly/", "status/"]);
        assert!(f.covers("monthly/acme/hello-1.0.0.img") && f.covers("/status/x"));
        assert!(!f.covers("monthly") && !f.covers("monthly2/x") && !f.covers("top.txt"));
        let e = f.check(["monthly/a", "other/b"]).unwrap_err().to_string();
        assert_eq!(
            e,
            "this token may write only under storage:monthly/, storage:status/, not at other/b"
        );
        assert!(t.fence("other").is_none());
        // It reads; where its paths are checked it writes, never more,
        // and never more than its user.
        assert_eq!(a.role(&t, "storage", Private), Some(Role::Read));
        assert_eq!(a.fenced_role(&t, "storage", Private), Some(Role::Write));
        assert_eq!(a.fenced_role(&t, "ppa", Private), Some(Role::Read));
        assert_eq!(a.role(&t, "other", Private), None);
        assert!(!t.is_admin());
        // Named whole too: no fence, its role as ever.
        let t = token(&["storage", "storage:monthly/"], Role::Write);
        assert!(t.fence("storage").is_none());
        assert_eq!(a.role(&t, "storage", Private), Some(Role::Write));
    }

    #[test]
    fn roles_from_grants_teams_tokens_and_public() {
        use Visibility::*;
        let (_d, a) = auth();
        a.create_user("root", "password1", true).unwrap();
        a.create_user("dev", "password2", false).unwrap();
        a.create_user("ops", "password3", false).unwrap();
        a.create_team("ci", None).unwrap();
        a.change_member("ci", "ops", MemberChange::Join, ChangedBy::ServerAdmin)
            .unwrap();
        repo(&a, "ppa");
        a.grant("ppa", "user:dev", Role::Write).unwrap();
        a.grant("*", "team:ci", Role::Read).unwrap();
        let dev = a.login("dev", "password2", "api", "").unwrap();
        let ops = a.login("ops", "password3", "api", "").unwrap();
        let root = a.login("root", "password1", "api", "").unwrap();
        assert!(a.login("dev", "wrong-password", "api", "").is_err());
        assert!(a.login("nobody", "password2", "api", "").is_err());
        assert_eq!(a.role(&dev, "ppa", Private), Some(Role::Write));
        assert_eq!(a.role(&dev, "other", Private), None);
        assert_eq!(a.role(&dev, "other", Public), Some(Role::Read));
        assert_eq!(a.role(&ops, "anything", Private), Some(Role::Read));
        assert_eq!(a.role(&root, "x", Private), Some(Role::Admin));
        assert_eq!(a.role(&Caller::anonymous(), "x", Private), None);

        // A read-only token for one repository.
        let (tok, info) = a
            .create_token(
                "dev",
                "ci",
                &["ppa".into()],
                Role::Read,
                None,
                TokenKind::User,
            )
            .unwrap();
        assert_eq!(info.role, Role::Read);
        let t = a.login("", &tok, "api", "").unwrap();
        assert_eq!(a.role(&t, "ppa", Private), Some(Role::Read));
        assert_eq!(a.role(&t, "other", Public), Some(Role::Read));
        assert_eq!(a.role(&t, "other", Private), None);
        assert!(a.login("someone-else", &tok, "api", "").is_err());
        // An admin's scoped token is no server admin, nor is one that
        // writes: only one of role admin for every repository is.
        let (rt, _) = a
            .create_token(
                "root",
                "x",
                &["ppa".into()],
                Role::Admin,
                None,
                TokenKind::User,
            )
            .unwrap();
        assert!(!a.token(&rt).unwrap().is_admin());
        assert!(root.is_admin());
        let (wt, _) = a
            .create_token("root", "w", &[], Role::Write, None, TokenKind::User)
            .unwrap();
        let wt = a.token(&wt).unwrap();
        assert!(!wt.is_admin());
        assert_eq!(a.role(&wt, "ppa", Private), Some(Role::Write));
        let (at, _) = a
            .create_token("root", "a", &[], Role::Admin, None, TokenKind::User)
            .unwrap();
        assert!(a.token(&at).unwrap().is_admin());
        // Any user's token may be of role admin: it does what its user
        // may, an admin where the user is one, and is no server admin.
        repo(&a, "own");
        a.grant("own", "user:dev", Role::Admin).unwrap();
        let (dt, dinfo) = a
            .create_token("dev", "a", &[], Role::Admin, None, TokenKind::User)
            .unwrap();
        assert_eq!(dinfo.role, Role::Admin);
        let dt = a.token(&dt).unwrap();
        assert!(!dt.is_admin());
        assert_eq!(a.role(&dt, "own", Private), Some(Role::Admin));
        assert_eq!(a.role(&dt, "ppa", Private), Some(Role::Write));
        assert_eq!(a.role(&dt, "other", Private), None);
        // A user no longer a server admin keeps the token, which is then
        // as the user is: no server admin, no role without a grant.
        a.create_user("root2", "password4", true).unwrap();
        a.set_flags("root", Some(false), None).unwrap();
        let down = a.token(&at).unwrap();
        assert!(!down.is_admin());
        assert_eq!(down.scope.as_ref().unwrap().role, Role::Admin);
        assert_eq!(a.role(&down, "ppa", Private), None);
        // Expired tokens do not work.
        let (old, _) = a
            .create_token("dev", "old", &[], Role::Write, Some(1), TokenKind::User)
            .unwrap();
        assert!(a.token(&old).is_none());
        assert!(a.delete_token(info.id, Some("root")).is_err());
        assert_eq!(a.delete_token(info.id, None).unwrap(), "dev");
        assert!(a.token(&tok).is_none());
    }

    /// An internal repository: read by every caller with a user (a
    /// session or password, a token that names it or none), not by an
    /// anonymous one, a token scoped to other repositories or a trust
    /// rule's token without a user for another repository; a grant
    /// still gives more than read.
    #[test]
    fn internal_repositories_are_read_by_every_user() {
        use Visibility::*;
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        repo(&a, "ppa");
        a.grant("ppa", "user:dev", Role::Write).unwrap();
        let dev = a.login("dev", "password2", "api", "").unwrap();
        assert_eq!(a.role(&dev, "acme", Internal), Some(Role::Read));
        assert_eq!(a.role(&dev, "ppa", Internal), Some(Role::Write));
        assert_eq!(a.role(&Caller::anonymous(), "acme", Internal), None);
        assert_eq!(
            a.role(&Caller::anonymous(), "acme", Public),
            Some(Role::Read)
        );
        // A token for every repository of its user, and one for ppa.
        let (all, _) = a
            .create_token("dev", "all", &[], Role::Read, None, TokenKind::User)
            .unwrap();
        let all = a.token(&all).unwrap();
        assert_eq!(a.role(&all, "acme", Internal), Some(Role::Read));
        let (one, _) = a
            .create_token(
                "dev",
                "one",
                &["ppa".into()],
                Role::Write,
                None,
                TokenKind::User,
            )
            .unwrap();
        let one = a.token(&one).unwrap();
        assert_eq!(a.role(&one, "ppa", Internal), Some(Role::Write));
        assert_eq!(a.role(&one, "acme", Internal), None);
        assert_eq!(a.role(&one, "acme", Public), Some(Role::Read));
        // A trust rule's token without a user: its rule's repositories.
        let trust = |write| Caller {
            user: None,
            scope: Some(Scope {
                repos: vec!["ppa".into()],
                role: if write { Role::Write } else { Role::Read },
                publisher: Some("trust:ci".into()),
                ..Scope::default()
            }),
        };
        assert_eq!(a.role(&trust(false), "ppa", Internal), Some(Role::Read));
        assert_eq!(a.role(&trust(true), "ppa", Private), Some(Role::Write));
        assert_eq!(a.role(&trust(true), "acme", Internal), None);
        assert_eq!(a.role(&trust(true), "acme", Public), Some(Role::Read));
    }

    /// A token is `pkgpod_`, 30 random base62 characters and their
    /// CRC32 in 6 more: any one character changed (a typo) is no token,
    /// refused without a read of the database, though a row of its hash
    /// were there. An older shape is no token either.
    #[test]
    fn tokens_shape_and_checksum() {
        let (_d, a) = auth();
        a.create_user("hello", "password1", false).unwrap();
        let (tok, info) = a
            .create_token("hello", "t", &[], Role::Read, None, TokenKind::User)
            .unwrap();
        assert!(tok.starts_with("pkgpod_") && tok.len() == 7 + 36, "{tok}");
        assert!(tok[7..].bytes().all(|b| b.is_ascii_alphanumeric()), "{tok}");
        assert!(well_formed(&tok));
        assert!(a.token(&tok).is_some());
        let mut typos = 0;
        for i in 7..tok.len() {
            for &c in BASE62.iter().filter(|&&c| c != tok.as_bytes()[i]) {
                let mut t = tok.clone().into_bytes();
                t[i] = c;
                let t = String::from_utf8(t).unwrap();
                assert!(!well_formed(&t), "{t}");
                typos += 1;
            }
        }
        assert_eq!(typos, 36 * 61);
        // A typo whose hash a row holds is still refused: it is not read.
        let typo = format!(
            "{}{}",
            &tok[..10],
            if &tok[10..11] == "a" { "b" } else { "a" }
        ) + &tok[11..];
        a.db.write(|tx| {
            tx.execute(
                "INSERT INTO tokens (user, name, hash, kind, repos, role, created)
                 SELECT user, 'typo', ?1, kind, repos, role, created FROM tokens WHERE id = ?2",
                params![sha(&typo), info.id],
            )
        })
        .unwrap();
        assert!(a.token(&typo).is_none());
        // Shapes that are not a token's.
        let old = format!("{TOKEN_PREFIX}{}", random_hex(20));
        for t in [
            old.as_str(),
            &tok[..tok.len() - 1],
            &format!("{tok}0"),
            &tok[7..],
            &format!("pkgpod-{}", &tok[7..]),
            &format!("{}-{}", &tok[..20], &tok[21..]),
        ] {
            assert!(!well_formed(t), "{t}");
        }
        // Each new one random, and of the same shape: a publisher's too.
        let more: HashSet<String> = (0..200).map(|_| new_token()).collect();
        assert_eq!(more.len(), 200);
        assert!(more.iter().all(|t| well_formed(t)));
        let p = a
            .db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO trust_rules (id, name, issuer, audience, claims, repos, write,
                                              minutes, created)
                     VALUES (1, 'ci', 'https://issuer.example.invalid', 'aud', '{}', '[]', 1, 15, 1)",
                    [],
                )?;
                insert_publisher_token(tx, 1, now() + 600, None)
            })
            .unwrap();
        assert!(well_formed(&p), "{p}");
    }

    /// A user made a server admin loses its tokens of role admin that
    /// name no repository, of every kind, and keeps the others; made one
    /// again, or no longer one, nothing goes.
    #[test]
    fn tokens_admin_naming_no_repository_go_with_a_promotion() {
        let (_d, a) = auth();
        a.create_user("root", "password1", true).unwrap();
        a.create_user("dev", "password2", false).unwrap();
        repo(&a, "ppa");
        let mk = |name: &str, repos: &[String], role: Role, kind: TokenKind| {
            a.create_token("dev", name, repos, role, None, kind)
                .unwrap()
                .0
        };
        let ppa = vec!["ppa".to_string()];
        let gone = [
            mk("a", &[], Role::Admin, TokenKind::User),
            mk("l", &[], Role::Admin, TokenKind::Login),
        ];
        let kept = [
            mk("p", &ppa, Role::Admin, TokenKind::User),
            mk("w", &[], Role::Write, TokenKind::Login),
            mk("r", &[], Role::Read, TokenKind::User),
        ];
        let (u, n, _) = a.set_flags("dev", Some(true), None).unwrap();
        assert!(u.admin);
        assert_eq!(n, 2);
        assert!(gone.iter().all(|t| a.token(t).is_none()));
        assert!(kept.iter().all(|t| a.token(t).is_some()));
        // One made now is a server admin's, and stays.
        let now = mk("b", &[], Role::Admin, TokenKind::User);
        assert!(a.token(&now).unwrap().is_admin());
        assert_eq!(a.set_flags("dev", Some(true), None).unwrap().1, 0);
        assert_eq!(a.set_flags("dev", None, Some(false)).unwrap().1, 0);
        assert_eq!(a.set_flags("dev", Some(false), None).unwrap().1, 0);
        assert!(!a.token(&now).unwrap().is_admin());
        assert!(a.token(&now).is_some());
    }

    /// A storage's rows are the storage's, whatever repository has its
    /// name: its adoption's too, which no repository's Activity shows.
    #[test]
    fn audit_storage_adopt_is_the_storage_s() {
        let (_d, a) = auth();
        let id = repo(&a, "hdd");
        for action in ["storage", "storage delete", "storage adopt"] {
            assert_eq!(audit_kind(action), "storage", "{action}");
            a.audit("admin", action, "hdd", "");
        }
        assert!(a.audit_for(id, 10).unwrap().is_empty());
        let log = a.audit_log(10).unwrap();
        assert_eq!(log.len(), 3);
        for row in &log {
            assert_eq!(
                (&row["kind"], &row["repo"]),
                (&serde_json::json!("storage"), &serde_json::Value::Null)
            );
        }
        let repos: i64 =
            a.db.read(|c| c.query_row("SELECT count(repo) FROM audit", [], |r| r.get(0)))
                .unwrap();
        assert_eq!(repos, 0);
    }

    #[test]
    fn last_admin_stays_and_sessions() {
        let (d, a) = auth();
        assert!(a.bootstrap(&d.path().join("pw")).unwrap());
        assert!(!a.bootstrap(&d.path().join("pw")).unwrap());
        let pw = std::fs::read_to_string(d.path().join("pw")).unwrap();
        assert!(a.login("admin", pw.trim(), "api", "").is_ok());
        assert!(a.set_flags("admin", Some(false), None).is_err());
        assert!(a.delete_user("admin").is_err());
        let u = a.user("admin").unwrap();
        let (sid, csrf) = a.create_session(&u).unwrap();
        assert_eq!(a.session(&sid).unwrap().1, csrf);
        let (tok, _) = a
            .create_token("admin", "cli", &[], Role::Admin, None, TokenKind::Login)
            .unwrap();
        assert_eq!(a.set_password("admin", "new-password", false).unwrap(), 0);
        assert!(a.session(&sid).is_none(), "a password change ends sessions");
        assert!(a.token(&tok).is_some(), "and keeps tokens if asked");
        let (sid, _) = a.create_session(&u).unwrap();
        assert_eq!(a.set_password("admin", "new-password", true).unwrap(), 1);
        assert!(a.session(&sid).is_none());
        assert!(a.token(&tok).is_none(), "or drops them");
        assert!(matches!(
            a.set_password("nobody", "new-password", true),
            Err(Error::NotFound(_))
        ));
        assert!(a.create_user("x", "short", false).is_err());
        assert!(a.create_user("bad name", "long-enough", false).is_err());
        // It would be read as a token, never as a password.
        assert!(a.create_user("x", "pkgpod_long-enough", false).is_err());
        assert!(
            a.set_password("admin", "pkgpod_long-enough", false)
                .is_err()
        );
    }

    #[test]
    fn failed_logins_are_audited_counted() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        for _ in 0..3 {
            assert!(a.login("dev", "wrong-password", "api", "").is_err());
        }
        assert!(a.login("dev", "wrong-password", "console", "").is_err());
        assert!(a.login("nobody", "password2", "api", "").is_err());
        assert!(a.login("someone", "password2", "api", "").is_err());
        assert!(a.login("dev", "pkgpod_not-a-token", "serving", "").is_err());
        // Refused without a password check, as fast as they come: the
        // count is written for the first ten, then now and then.
        for _ in 0..19 {
            assert!(a.login("dev", "pkgpod_not-a-token", "serving", "").is_err());
        }
        assert!(a.login("dev", "password2", "api", "").is_ok());
        let rows = || -> Vec<String> {
            a.audit_log(10)
                .unwrap()
                .iter()
                .filter(|r| r["action"] == "login failed")
                .map(|r| format!("{} {}", r["target"], r["detail"]))
                .collect()
        };
        assert_eq!(
            rows(),
            [
                r#""" "serving, 10 times, tokens""#,
                r#""" "api, 2 times, unknown users""#,
                r#""dev" "console, 1 time""#,
                r#""dev" "api, 3 times""#,
            ]
        );
        // What was held back is written by a flush, with no failure
        // after it.
        a.flush_failed();
        assert_eq!(
            rows(),
            [
                r#""" "serving, 20 times, tokens""#,
                r#""" "api, 2 times, unknown users""#,
                r#""dev" "console, 1 time""#,
                r#""dev" "api, 3 times""#,
            ]
        );
    }

    /// Password logins: answered later from the third failure in a row,
    /// locked past ten for 15 minutes (the right password too), an
    /// unknown name the same; a success clears the count; tokens are
    /// not counted.
    #[test]
    fn login_lock_slows_then_locks() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        let t = now();
        let login =
            |n: &str, pw: &str, addr: &str, at: i64| a.login_at(n, pw, "api", addr, at).err();
        let wrong = |n: &str, at: i64| login(n, "wrong-password", "", at);
        let secs = |s| Some(Refused::Wrong(Duration::from_secs(s)));
        assert_eq!([wrong("dev", t), wrong("dev", t)], [secs(0), secs(0)]);
        assert_eq!(wrong("dev", t), secs(1));
        // A success clears the count.
        assert_eq!(login("dev", "password2", "", t), None);
        let said: Vec<_> = (0..10).map(|_| wrong("dev", t)).collect();
        let waits = [0, 0, 1, 2, 4, 8, 8, 8, 8, 8].map(secs);
        assert_eq!(said, waits);
        assert_eq!(wrong("dev", t), Some(Refused::Locked(900)));
        // Locked: the right password too, but not from elsewhere.
        assert_eq!(
            login("dev", "password2", "", t + 60),
            Some(Refused::Locked(840))
        );
        assert_eq!(login("dev", "password2", "192.0.2.1", t + 60), None);
        // An unknown name: the same answers.
        let said: Vec<_> = (0..11).map(|_| wrong("nobody", t)).collect();
        assert_eq!(said[..10], waits);
        assert_eq!(said[10], Some(Refused::Locked(900)));
        assert_eq!(
            login("nobody", "password2", "", t + 1),
            Some(Refused::Locked(899))
        );
        // A token is not guessed: never locked.
        for _ in 0..20 {
            assert_eq!(login("dev", "pkgpod_not-a-token", "192.0.2.2", t), secs(0));
        }
        assert_eq!(login("dev", "password2", "192.0.2.2", t), None);
        // Over, the count starts again.
        assert_eq!(login("dev", "password2", "", t + 900), None);
        assert_eq!(wrong("dev", t + 900), secs(0));
    }

    /// A user with no password (one who signs in through a sign-in
    /// integration) is told a wrong one, whatever is tried, and the try
    /// counts as a user's failure.
    #[test]
    fn login_of_a_user_without_a_password_is_wrong() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        a.db.write(|tx| tx.execute("UPDATE users SET password = NULL WHERE name = 'dev'", []))
            .unwrap();
        let t = now();
        let secs = |s| Some(Refused::Wrong(Duration::from_secs(s)));
        let said: Vec<_> = ["password2", "", "wrong-password"]
            .iter()
            .map(|pw| a.login_at("dev", pw, "api", "", t).err())
            .collect();
        assert_eq!(said, [secs(0), secs(0), secs(1)]);
        for _ in 0..7 {
            assert!(a.login_at("dev", "password2", "api", "", t).is_err());
        }
        assert_eq!(
            a.login_at("dev", "password2", "api", "", t).err(),
            Some(Refused::Locked(900))
        );
        let locked: Option<i64> =
            a.db.read(|c| c.query_row("SELECT until FROM login_locks", [], |r| r.get(0)))
                .unwrap();
        assert_eq!(locked, Some(t + 900), "a user's lock, as a row");
    }

    /// A user's lock is a row (a name that is no user's gets none), kept
    /// across a restart, its expired ones purged; unlock lifts it, in
    /// another process too, and the count goes with it.
    #[test]
    fn login_lock_rows_and_unlock() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        let t = now();
        let lock = |a: &Auth, n: &str, addr: &str, at: i64| {
            for _ in 0..11 {
                let _ = a.login_at(n, "wrong-password", "api", addr, at);
            }
        };
        lock(&a, "dev", "", t - 1000);
        lock(&a, "dev", "", t);
        lock(&a, "dev", "192.0.2.1", t);
        lock(&a, "nobody", "", t);
        let rows = || -> Vec<(String, String, i64, i64)> {
            a.db.read(|c| {
                let mut st =
                    c.prepare("SELECT user, addr, until, failures FROM login_locks ORDER BY addr")?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
        };
        let until = t + lockout::LOCK_SECS;
        assert_eq!(
            rows(),
            [
                ("dev".into(), "".into(), until, 11),
                ("dev".into(), "192.0.2.1".into(), until, 11)
            ]
        );
        let audited: Vec<String> = a
            .audit_log(20)
            .unwrap()
            .iter()
            .filter(|r| r["action"] == "login lock")
            .map(|r| format!("{} {}", r["target"], r["detail"]))
            .collect();
        assert_eq!(
            audited,
            [
                r#""dev" "api, 11 failures, from 192.0.2.1""#,
                r#""dev" "api, 11 failures, from every address""#,
                r#""dev" "api, 11 failures, from every address""#,
            ]
        );
        // Another process (a restart) reads the rows.
        let b = Auth::new(a.db.clone());
        let locked = b.login_at("dev", "password2", "api", "", t + 1).err();
        assert_eq!(locked, Some(Refused::Locked(lockout::LOCK_SECS as u64 - 1)));
        assert!(b.login_at("nobody", "x", "api", "", t + 1).is_err());
        // Lifted by another (pkgpod admin unlock), this one finds the
        // row gone: the lock and its count go.
        assert_eq!(b.unlock("dev").unwrap(), 2);
        assert!(rows().is_empty());
        assert!(a.login_at("dev", "password2", "api", "", t + 2).is_ok());
        let again = a.login_at("dev", "wrong-password", "api", "", t + 2);
        assert_eq!(again.err(), Some(Refused::Wrong(Duration::ZERO)));
        assert!(a.unlock("nobody").is_err(), "no such user");
    }

    /// A count held back is written by the next failure a while later,
    /// that failure counted in it, or by a flush with no failure after.
    #[test]
    fn held_back_failures_are_written() {
        let (_d, a) = auth();
        let rows = || -> Vec<String> {
            a.audit_log(10)
                .unwrap()
                .iter()
                .map(|r| r["detail"].as_str().unwrap().to_string())
                .collect()
        };
        let t = now();
        for _ in 0..12 {
            a.count_failed(String::new(), "tokens", "api", t);
        }
        assert_eq!(rows(), ["api, 10 times, tokens"]);
        a.count_failed(String::new(), "tokens", "api", t + FAILED_WRITE_SECS + 1);
        assert_eq!(rows(), ["api, 13 times, tokens"]);
        for _ in 0..5 {
            a.count_failed(String::new(), "tokens", "api", t + FAILED_WRITE_SECS + 2);
        }
        assert_eq!(rows(), ["api, 13 times, tokens"]);
        a.flush_failed();
        assert_eq!(rows(), ["api, 18 times, tokens"]);
        // A token sent alone and refused counts as one sent as a
        // password does.
        assert!(a.token_at("pkgpod_not-a-token", "api").is_none());
        a.flush_failed();
        assert_eq!(rows(), ["api, 19 times, tokens"]);
        assert!(a.token_at("pkgpod_not-a-token", "serving").is_none());
        assert_eq!(rows(), ["serving, 1 time, tokens", "api, 19 times, tokens"]);
    }

    /// A failed-login row or count the database does not take is kept
    /// to be written again, or in the server's log once it is let go,
    /// worded as [`Auth::audit`]'s: a row tried again now and then, not
    /// on each failure, the count of a row past its hour, those of the
    /// rows let go when they are 1024, those left when the server stops.
    /// None is dropped unsaid. While rows are refused, one warning every
    /// [`HELD_SAID_SECS`] at most says so for all of them.
    #[test]
    fn login_rows_kept() {
        use tracing_subscriber::layer::SubscriberExt;
        let (_d, a) = auth();
        // The database refuses `what` (INSERT, UPDATE) on the audit log.
        let refuse = |what: &str, on: bool| {
            let sql = if on {
                format!(
                    "CREATE TRIGGER no_{what} BEFORE {what} ON audit
                     BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END"
                )
            } else {
                format!("DROP TRIGGER no_{what}")
            };
            a.db.write(|tx| tx.execute_batch(&sql)).unwrap();
        };
        let rows = || -> Vec<String> {
            a.audit_log(10)
                .unwrap()
                .iter()
                .map(|r| format!("{} {}", r["target"], r["detail"]))
                .collect()
        };
        let w = crate::serving::proxy::tests::Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let logged = || {
            let mut l = std::mem::take(&mut *w.0.lock().unwrap());
            l.sort();
            l
        };
        let full = "(database or disk is full)";
        let t = now();
        let later = t + FAILED_ROW_SECS + 1;
        refuse("INSERT", true);
        // Tracing keeps a callsite's interest from its first use: used
        // once, then its interest made again here, it is logged.
        a.count_failed("ops".into(), "", "api", t - HELD_SAID_SECS);
        a.end_failed();
        tracing::callsite::rebuild_interest_cache();
        logged();
        // A row refused is held with its count: a warning as it is
        // refused, none and no write for the failures counted in it
        // meanwhile; tried again a while after, or by a flush. Of rows
        // refused together, one warning says so.
        for _ in 0..3 {
            a.count_failed("dev".into(), "", "api", t);
        }
        a.count_failed(String::new(), "unknown users", "api", t);
        let yet =
            |what: &str| format!("not in the audit log yet: anonymous login failed{what} {full}");
        assert_eq!(logged(), [yet(" dev: api, 1 time")]);
        a.count_failed("dev".into(), "", "api", t + 1);
        assert_eq!(logged(), Vec::<String>::new(), "held, not tried again");
        // Tried again together a while after: within HELD_SAID_SECS of
        // that warning, none, however many rows are refused.
        a.count_failed("dev".into(), "", "api", t + FAILED_WRITE_SECS);
        a.count_failed("ann".into(), "", "api", t + FAILED_WRITE_SECS + 1);
        assert_eq!(logged(), Vec::<String>::new(), "one warning a minute");
        // A flush a minute after tries them all again: the first by its
        // key warned of, with the count of those not logged since.
        a.write_held(&mut a.failed.lock().unwrap(), t + HELD_SAID_SECS, true);
        let more = |n| format!("; {n} more held back since, not logged");
        let again = yet(": api, 1 time, unknown users");
        assert_eq!(logged(), [format!("{again}{}", more(4))]);
        assert!(rows().is_empty());
        // Taken, each row says all it held.
        refuse("INSERT", false);
        a.flush_failed();
        assert_eq!(logged(), Vec::<String>::new());
        let mut r = rows();
        r.sort();
        assert_eq!(
            r,
            [
                r#""" "api, 1 time, unknown users""#,
                r#""ann" "api, 1 time""#,
                r#""dev" "api, 5 times""#
            ]
        );
        a.end_failed();
        a.db.write(|tx| tx.execute("DELETE FROM audit", []))
            .unwrap();
        // A count not written is kept and written again; let go past its
        // hour, it is logged.
        a.count_failed("dev".into(), "", "api", t);
        refuse("UPDATE", true);
        a.count_failed("dev".into(), "", "api", t);
        a.flush_failed();
        assert_eq!(logged(), Vec::<String>::new(), "kept, not let go");
        assert_eq!(rows(), [r#""dev" "api, 1 time""#]);
        refuse("UPDATE", false);
        a.flush_failed();
        assert_eq!(rows(), [r#""dev" "api, 2 times""#]);
        refuse("UPDATE", true);
        a.count_failed("dev".into(), "", "api", t);
        a.count_failed("ops".into(), "", "api", later);
        assert_eq!(
            logged(),
            [format!(
                "not in the audit log: anonymous login failed dev: api, 3 times {full}"
            )]
        );
        assert_eq!(
            rows(),
            [r#""ops" "api, 1 time""#, r#""dev" "api, 2 times""#]
        );
        // At 1024 rows every one is let go: those not written are logged.
        a.count_failed("ops".into(), "", "api", later);
        {
            let mut failed = a.failed.lock().unwrap();
            for i in failed.len()..1024 {
                let f = Failures {
                    id: Some(0),
                    first: later,
                    n: 1,
                    shown: 1,
                    written: later,
                };
                failed.insert((format!("u{i}"), "", "api"), f);
            }
        }
        a.count_failed("qa".into(), "", "api", later);
        assert_eq!(
            logged(),
            [format!(
                "not in the audit log: anonymous login failed ops: api, 2 times {full}"
            )]
        );
        assert_eq!(a.failed.lock().unwrap().len(), 1);
        // So are those left when the server stops.
        a.count_failed("qa".into(), "", "api", later);
        a.end_failed();
        assert_eq!(
            logged(),
            [format!(
                "not in the audit log: anonymous login failed qa: api, 2 times {full}"
            )]
        );
        assert!(a.failed.lock().unwrap().is_empty());
        assert_eq!(
            rows(),
            [
                r#""qa" "api, 1 time""#,
                r#""ops" "api, 1 time""#,
                r#""dev" "api, 2 times""#
            ]
        );
    }

    /// An audit row the database does not take (busy, disk full) is in
    /// the server's log instead, with what was done, by whom, to what,
    /// and why it was not written: no action goes unrecorded.
    #[test]
    fn a_row_an_audit_write_fails_on_is_logged() {
        use tracing_subscriber::layer::SubscriberExt;
        let (_d, a) = auth();
        a.db.write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER no_room BEFORE INSERT ON audit
                 BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END",
            )
        })
        .unwrap();
        let w = crate::serving::proxy::tests::Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        // Tracing keeps a callsite's interest from its first use: used
        // once, then its interest made again here, it is logged.
        a.audit("dev", "upload", "hello", "hello-1.0.0.txt");
        tracing::callsite::rebuild_interest_cache();
        w.0.lock().unwrap().clear();
        a.audit("dev", "upload", "hello", "hello-1.0.0.txt");
        a.audit("admin", "settings", "", "");
        assert_eq!(
            *w.0.lock().unwrap(),
            [
                "not in the audit log: dev upload hello: hello-1.0.0.txt (database or disk is full)",
                "not in the audit log: admin settings: (database or disk is full)",
            ],
            "a row not written is logged"
        );
        assert!(a.audit_log(10).unwrap().is_empty());
    }

    /// Lane p (P10e): a sign-in, a device's login or a link that read
    /// the user before a lock out written first, and writes after it,
    /// leaves them nothing that works once they are let back in: no
    /// session and no token is made of one locked out by then, and what
    /// was approved or begun as them meanwhile goes as they come back.
    #[test]
    fn a_lock_out_meanwhile_leaves_no_session_or_token() {
        let (_d, a) = auth();
        a.create_user("dev", "dev-password-1", false).unwrap();
        // Read by a sign-in, a device's login, a link under way...
        let stale = a.user("dev").unwrap();
        let device = a.device_start("box", "").unwrap();
        a.db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO idps (name, kind, config, created) VALUES ('hub', 'github', '{}', 0)",
            )
        })
        .unwrap();
        // ... as a server admin locks dev out.
        a.set_flags("dev", None, Some(true)).unwrap();
        let s = NewSession {
            state: SessionState::Full,
            method: "password",
            addr: "",
            ua: "",
        };
        for e in [
            a.start_session(&stale, &s).unwrap_err(),
            a.create_session(&stale).unwrap_err(),
            a.create_token_with(
                "dev",
                "cli",
                &[],
                Role::Write,
                None,
                TokenKind::Login,
                false,
            )
            .unwrap_err(),
        ] {
            assert_eq!(e.status(), axum::http::StatusCode::FORBIDDEN, "{e}");
        }
        // The approval and the link land while dev is out.
        a.device_decide(&device.user_code, &stale, true).unwrap();
        a.db.write(|tx| {
            tx.execute(
                "INSERT INTO identities (user, idp, subject, username, created)
                 SELECT ?1, id, 's1', 'dev-gh', 0 FROM idps WHERE name = 'hub'",
                [stale.id],
            )
        })
        .unwrap();

        // Let back in: none of it works.
        let (_, _, unlinked) = a.set_flags("dev", None, Some(false)).unwrap();
        assert_eq!(unlinked, 1);
        assert!(matches!(
            a.device_poll(&device.device_code).unwrap(),
            device::Poll::Expired
        ));
        let left: (i64, i64) =
            a.db.read(|c| {
                c.query_row(
                    "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM tokens)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(left, (0, 0));
        // Now dev signs in again, as before.
        assert!(a.create_session(&a.user("dev").unwrap()).is_ok());
    }

    /// Lane s (P11a): the log asked by actor, kind, repository, a part
    /// of the target (wildcards taken as text), time and a page's end;
    /// the next page's cursor; the client address only when asked.
    #[test]
    fn audit_find_filters_pages_and_keeps_addresses_apart() {
        let (_d, a) = auth();
        let rows = [
            (100, "ann", "upload", "repo", "acme", Some(7)),
            (200, "bob", "upload", "repo", "acme", Some(7)),
            (300, "ann", "user add", "user", "dev_1", None),
            (400, "ann", "settings", "server", "", None),
            (500, "bob", "upload", "repo", "hello", Some(8)),
            (600, "ann", "user add", "user", "dev%2", None),
        ];
        a.db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO storages (name, path) VALUES ('main', '/nowhere');
                 INSERT INTO repos (id, name, format, kind, storage, settings, created)
                 VALUES (7, 'acme', 'files', 'hosted', 'main', '{}', 1),
                        (8, 'hello', 'files', 'hosted', 'main', '{}', 1)",
            )?;
            for (t, actor, action, kind, target, repo) in rows {
                let row = (actor, action, kind, target, repo, "d");
                audit::append_at(tx, t, row, Some("192.0.2.7"))?;
            }
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
        let ids = |f: AuditFind| -> (Vec<i64>, Option<i64>) {
            let (rows, next) = a.audit_find(&f).unwrap();
            (
                rows.iter().map(|r| r["id"].as_i64().unwrap()).collect(),
                next,
            )
        };
        let all = AuditFind {
            limit: 100,
            ..AuditFind::default()
        };
        assert_eq!(ids(all), (vec![6, 5, 4, 3, 2, 1], None));
        let f = AuditFind {
            who: Some("ann"),
            kind: Some("user"),
            ..all
        };
        assert_eq!(ids(f).0, vec![6, 3]);
        let f = AuditFind {
            repo: Some("acme"),
            ..all
        };
        assert_eq!(ids(f).0, vec![2, 1]);
        // % and _ are text, not wildcards.
        let f = AuditFind {
            target: Some("v%"),
            ..all
        };
        assert_eq!(ids(f).0, vec![6]);
        let f = AuditFind {
            target: Some("v_"),
            ..all
        };
        assert_eq!(ids(f).0, vec![3]);
        let f = AuditFind {
            since: Some(200),
            until: Some(500),
            ..all
        };
        assert_eq!(ids(f).0, vec![4, 3, 2]);
        // Pages of two, each asked before the last one's end.
        let f = AuditFind { limit: 2, ..all };
        assert_eq!(ids(f), (vec![6, 5], Some(5)));
        let f = AuditFind {
            limit: 2,
            before: Some(5),
            ..all
        };
        assert_eq!(ids(f), (vec![4, 3], Some(3)));
        let f = AuditFind {
            limit: 2,
            before: Some(3),
            ..all
        };
        assert_eq!(ids(f), (vec![2, 1], None));
        // Lane l (P12a): newer pages, each asked after the last one's
        // start, still newest first.
        let f = AuditFind {
            limit: 2,
            after: Some(1),
            ..all
        };
        assert_eq!(ids(f), (vec![3, 2], Some(3)));
        let f = AuditFind {
            limit: 2,
            after: Some(4),
            ..all
        };
        assert_eq!(ids(f), (vec![6, 5], None));
        // A repository's rows, by id.
        let f = AuditFind {
            repos: Some(&[8]),
            ..all
        };
        assert_eq!(ids(f).0, vec![5]);
        // The address only where asked for.
        let (rows, _) = a.audit_find(&all).unwrap();
        assert!(rows.iter().all(|r| r.get("addr").is_none()), "{rows:?}");
        let (rows, _) = a.audit_find(&AuditFind { addr: true, ..all }).unwrap();
        assert!(rows.iter().all(|r| r["addr"] == "192.0.2.7"), "{rows:?}");
    }
}
