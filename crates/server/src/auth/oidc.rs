// SPDX-License-Identifier: AGPL-3.0-only

//! Trusted publishing: a CI job proves who it is with the OIDC token its
//! CI gives it (GitHub Actions' among them) and gets a short-lived pkgpod
//! token in exchange, as a trust rule allows. No long-lived secret is
//! kept in the CI.
//!
//! A rule names an issuer, the audience the token must be made for, the
//! claims it must carry (`repository`, `ref`, `workflow_ref`,
//! `environment`, …; `*` matches any run of characters), the pkgpod user
//! whose token is given, the repositories it is limited to and how long
//! it lasts. The token can never do more than its user may.
//!
//! The issuer's keys come from its OpenID discovery document (https, or
//! http on the loopback for tests); a token is checked for its
//! signature (RS256 or ES256), issuer, audience, expiry, and is used
//! once.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use pkgpod_base::addr::{Address, Host, HttpAddr, Use};
use pkgpod_net::{Client, Egress, Options, Scope};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::auth::Role;
use crate::{App, Error, Result};

/// GitHub Actions' issuer.
pub const GITHUB: &str = "https://token.actions.githubusercontent.com";
/// The claims a GitHub rule is pinned to by the first token it accepts
/// ([`pin`]): GitHub's ids of the repository and its owner, which a
/// repository deleted and made again under the same name does not have.
const PINNED: [&str; 2] = ["repository_id", "repository_owner_id"];
/// Clock skew allowed on `exp` and `nbf`.
const LEEWAY: i64 = 60;
/// The furthest a token's `exp` may be, in seconds from now: a CI's
/// lasts minutes, and one that lasts long could be kept and used later
/// (it also bounds how long `oidc_seen` keeps one).
const MAX_LIFE: i64 = 3600;
/// How long an issuer's keys are used before they are asked for again.
const KEYS_KEPT: Duration = Duration::from_secs(600);
/// How often at most an issuer's keys are asked for again for a token
/// whose key is not among them: else any caller could make the server
/// ask with every token it sends.
const KEYS_ASKED_AGAIN: Duration = Duration::from_secs(60);
/// The most an issuer's discovery document or key set may take.
const MAX_DOC: usize = 1 << 20;
/// The claims of a CI job's token that a version it deploys keeps, as
/// where it came from ([`provenance`]): GitHub's names, which other
/// CIs share in part.
const PROVENANCE: [&str; 6] = [
    "repository",
    "workflow",
    "workflow_ref",
    "ref",
    "sha",
    "run_id",
];
/// The most of a claim a version keeps, in bytes.
const MAX_PROVENANCE: usize = 512;

/// A trust rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default = "github")]
    pub issuer: String,
    /// The audience the token must be made for: as sent, or left out
    /// the rule's own (one changed), else the server's `console_url` as
    /// it is when the rule is made ([`put_rule`]).
    #[serde(default)]
    pub audience: String,
    /// Claim -> pattern; all must match.
    pub claims: BTreeMap<String, String>,
    /// The pkgpod user whose token is given; empty: none, a publisher
    /// token (its repositories written to, or read, and nothing else).
    #[serde(default)]
    pub user: String,
    /// What the token is limited to.
    pub repos: Vec<String>,
    #[serde(default = "yes")]
    pub write: bool,
    /// The token's life.
    #[serde(default = "fifteen")]
    pub minutes: i64,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub used: Option<i64>,
}

fn github() -> String {
    GITHUB.into()
}
fn yes() -> bool {
    true
}
fn fifteen() -> i64 {
    15
}

/// Whether `pat` (`*`: any run of characters) matches all of `s`.
pub fn glob(pat: &str, s: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == s;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !s.starts_with(first) || s.len() < first.len() + last.len() || !s.ends_with(last) {
        return false;
    }
    let mut rest = &s[first.len()..s.len() - last.len()];
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    true
}

/// A claim as text (strings as they are, numbers and booleans written).
fn claim_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Where a deploy made with the token given for a CI job's `claims`
/// comes from: those of [`PROVENANCE`] they have, as text (each cut to
/// [`MAX_PROVENANCE`] bytes); None when they have none.
fn provenance(claims: &Value) -> Option<Value> {
    let m: serde_json::Map<String, Value> = PROVENANCE
        .iter()
        .filter_map(|k| {
            let mut v = claims.get(*k).and_then(claim_text)?;
            let mut end = v.len().min(MAX_PROVENANCE);
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            v.truncate(end);
            Some((k.to_string(), Value::String(v)))
        })
        .collect();
    (!m.is_empty()).then_some(Value::Object(m))
}

impl Rule {
    /// Whether the token's claims satisfy every claim of the rule.
    pub fn matches(&self, claims: &Value) -> bool {
        self.claims.iter().all(|(k, pat)| {
            claims
                .get(k)
                .and_then(claim_text)
                .is_some_and(|v| glob(pat, &v))
        })
    }

    /// Whether `o` says what this says (when made and used aside).
    fn says_as(&self, o: &Rule) -> bool {
        self.name == o.name
            && self.issuer == o.issuer
            && self.audience == o.audience
            && self.claims == o.claims
            && self.user == o.user
            && self.repos == o.repos
            && self.write == o.write
            && self.minutes == o.minutes
    }
}

/// An issuer's address: https, or http on the loopback (tests, a local
/// CI); never with a user or password in it.
fn check_issuer(url: &str) -> Result<()> {
    match Address::parse(url, Use::OidcIssuer) {
        Ok(_) => Ok(()),
        Err(e) => Err(Error::Invalid(format!("issuer: {e}"))),
    }
}

// ---- rules ----

/// Rules as [`rule_row`] reads them, with their ids and user ids after.
const RULES: &str =
    "SELECT r.name, r.issuer, r.audience, r.claims, COALESCE(u.name, ''), r.repos, r.write,
        r.minutes, r.created, r.used, r.id, r.user
     FROM trust_rules r LEFT JOIN users u ON u.id = r.user";

fn rule_row(r: &rusqlite::Row) -> rusqlite::Result<Rule> {
    Ok(Rule {
        name: r.get(0)?,
        issuer: r.get(1)?,
        audience: r.get(2)?,
        claims: serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default(),
        user: r.get(4)?,
        repos: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
        write: r.get(6)?,
        minutes: r.get(7)?,
        created: r.get(8)?,
        used: r.get(9)?,
    })
}

pub fn rules(app: &App) -> Result<Vec<Rule>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare(&format!("{RULES} ORDER BY r.name"))?;
        st.query_map([], rule_row)?
            .collect::<rusqlite::Result<Vec<_>>>()
    })?)
}

/// Adds a rule, or replaces the one of the same name.
pub fn put_rule(app: &App, mut r: Rule) -> Result<Rule> {
    r.name = r.name.trim().to_string();
    if r.name.is_empty()
        || !r
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(Error::Invalid(
            "a rule's name: letters, digits, '-', '_', '.'".into(),
        ));
    }
    r.issuer = r.issuer.trim().trim_end_matches('/').to_string();
    check_issuer(&r.issuer)?;
    r.claims
        .retain(|k, v| !k.trim().is_empty() && !v.trim().is_empty());
    // Who it trusts is said by at least one claim that is not a bare *.
    if !r.claims.values().any(|v| v.chars().any(|c| c != '*')) {
        return Err(Error::Invalid(
            "a rule needs a claim that names who it trusts (repository=owner/name, say)".into(),
        ));
    }
    if r.issuer == GITHUB
        && !["repository", "repository_id", "sub"]
            .iter()
            .any(|k| r.claims.get(*k).is_some_and(|v| !v.contains('*')))
    {
        return Err(Error::Invalid(
            "a GitHub rule names its repository (repository=owner/name, no *): \
             any repository could otherwise ask"
                .into(),
        ));
    }
    if r.repos.is_empty() {
        return Err(Error::Invalid(
            "a rule names the repositories its tokens are for".into(),
        ));
    }
    // The rule there is: names it had stay, a repository deleted since
    // included, and so does its audience when none is sent.
    let stored: Option<(String, String)> = app.db.read(|c| {
        c.query_row(
            "SELECT repos, audience FROM trust_rules WHERE name = ?1",
            [&r.name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
    })?;
    let had: Vec<String> = stored
        .as_ref()
        .and_then(|(s, _)| serde_json::from_str(s).ok())
        .unwrap_or_default();
    r.audience = r.audience.trim().to_string();
    if r.audience.is_empty() {
        // The server's address as it is now, kept as it is: a later
        // change of console_url leaves the CI's audience as it was.
        r.audience = match (stored, crate::ops::cli_dl::console_url(app)) {
            (Some((_, a)), _) => a,
            (None, Some(url)) => url,
            (None, None) => {
                return Err(Error::field(
                    "audience",
                    "a rule needs an audience: give one, or set the server's console_url \
                     (pkgpod settings --console-url), which a rule made without one takes",
                ));
            }
        };
    }
    for repo in r.repos.iter().filter(|x| !had.contains(x)) {
        app.engine
            .repo(repo)
            .map_err(|_| Error::NotFound(format!("no repository {repo:?}")))?;
    }
    if !(1..=60).contains(&r.minutes) {
        return Err(Error::Invalid("a token lasts 1 to 60 minutes".into()));
    }
    r.user = r.user.trim().to_string();
    let uid = if r.user.is_empty() {
        None
    } else {
        let u = app.auth.user(&r.user)?;
        if u.disabled {
            return Err(Error::Invalid(format!("user {} is disabled", r.user)));
        }
        Some(u.id)
    };
    let now = pkgpod_base::now();
    app.db.write(|tx| {
        // An edit keeps the rule's id: its tokens are not deleted with
        // it, as they are when it is removed.
        let id: i64 = tx.query_row(
            "INSERT INTO trust_rules (name, issuer, audience, claims, user, repos, write, minutes, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(name) DO UPDATE SET issuer = ?2, audience = ?3, claims = ?4, user = ?5,
               repos = ?6, write = ?7, minutes = ?8
             RETURNING id",
            params![
                r.name,
                r.issuer,
                r.audience.trim(),
                serde_json::to_string(&r.claims).expect("map"),
                uid,
                serde_json::to_string(&r.repos).expect("list"),
                r.write,
                r.minutes,
                now
            ],
            |row| row.get(0),
        )?;
        // Tokens it gave under what it said before go with the change:
        // a rule saved again gives new ones under what it says now.
        tx.execute("DELETE FROM publish_tokens WHERE rule = ?1", [id])?;
        tx.execute("DELETE FROM tokens WHERE rule = ?1", [id])
    })?;
    rules(app)?
        .into_iter()
        .find(|x| x.name == r.name)
        .ok_or_else(|| Error::Invalid("rule vanished".into()))
}

/// A repository deleted: rules without a user name it no more (one
/// made again by that name gets no publisher), and those left with no
/// repository go.
pub fn forget_repo(app: &App, repo: &str) -> Result<()> {
    for r in rules(app)?
        .into_iter()
        .filter(|r| r.user.is_empty() && r.repos.iter().any(|x| x == repo))
    {
        let left: Vec<&String> = r.repos.iter().filter(|x| *x != repo).collect();
        app.db.write(|tx| {
            if left.is_empty() {
                tx.execute("DELETE FROM trust_rules WHERE name = ?1", [&r.name])
            } else {
                tx.execute(
                    "UPDATE trust_rules SET repos = ?1 WHERE name = ?2",
                    params![serde_json::to_string(&left).expect("list"), r.name],
                )
            }
        })?;
    }
    Ok(())
}

/// Removes a rule; the tokens it gave go with it (the tables' cascade).
pub fn remove_rule(app: &App, name: &str) -> Result<()> {
    let n = app
        .db
        .write(|tx| tx.execute("DELETE FROM trust_rules WHERE name = ?1", [name]))?;
    if n == 0 {
        return Err(Error::NotFound(format!("no trust rule {name:?}")));
    }
    Ok(())
}

/// The name the tokens of a user that `rule` gives are shown by, before
/// the CI's claims: a label only (the rule they go with is their row's
/// `rule`).
fn token_name(rule: &str) -> String {
    format!("trust:{rule}")
}

// ---- tokens ----

/// A JSON Web Key, as far as RS256 and ES256 need it.
#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
    #[serde(default)]
    crv: String,
    #[serde(default)]
    x: String,
    #[serde(default)]
    y: String,
}

/// Issuers' keys (the tokens already exchanged are in the database:
/// [`seen_before`]).
#[derive(Default)]
pub struct Verifier {
    keys: Mutex<HashMap<String, (Instant, Vec<Jwk>)>>,
    /// When an issuer's keys were last asked for again for an unknown key.
    asked: Mutex<HashMap<String, Instant>>,
    /// When asking an issuer for its keys last failed, and why.
    failed: Mutex<HashMap<String, (Instant, String)>>,
    /// One asking at a time per issuer: who comes meanwhile without
    /// fresh keys waits, then takes what it got.
    asking: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// A client issuers are asked by at `scope`: the server's Egress, held
/// to what that reaches (no cloud metadata service, say). An issuer is
/// a server admin's address (trust rules are theirs to set), asked at
/// [`Scope::Admin`].
fn client(egress: &Egress, scope: Scope) -> std::result::Result<Client, String> {
    let opts =
        Options::new(format!("pkgpod/{}", pkgpod_base::version())).timeout(Duration::from_secs(10));
    egress
        .client(scope, &opts)
        .map_err(|e| format!("an HTTP client: {e}"))
}

/// `url`, which an issuer's address or document names: https, or http
/// on the loopback, as an issuer; a query is its own.
fn named(url: &str) -> std::result::Result<HttpAddr, String> {
    let a = match Address::parse(url, Use::Named) {
        Ok(Address::Http(a)) => a,
        Ok(_) => return Err(format!("{url}: not an http(s) URL")),
        Err(e) => return Err(e.to_string()),
    };
    let loopback = match a.host() {
        Host::Dns(n) => n == "localhost",
        h => h.ip().is_some_and(|ip| ip.is_loopback()),
    };
    if !(a.secure() || loopback) {
        return Err(format!(
            "{url}: an https address (http only on the loopback)"
        ));
    }
    Ok(a)
}

/// A JSON document of at most [`MAX_DOC`] bytes, at `url`.
async fn fetch_json(client: &Client, url: &str) -> std::result::Result<Value, String> {
    let addr = named(url)?;
    let mut r = client
        .get(&addr)
        .map_err(|e| e.to_string())?
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| match pkgpod_net::refused(&e) {
            Some(r) => r.to_string(),
            None => e.to_string(),
        })?;
    let mut body = Vec::new();
    while let Some(c) = r.chunk().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&c);
        if body.len() > MAX_DOC {
            return Err(format!("{url}: more than {MAX_DOC} bytes"));
        }
    }
    serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
}

/// An issuer's keys, from the key set its discovery document names,
/// asked for through `egress`. That address is the document's: it is
/// asked at the issuer's reach on the issuer's own origin, and at
/// public reach elsewhere, as the URLs a proxy's documents name are.
async fn fetch_keys(egress: &Egress, issuer: &str) -> std::result::Result<Vec<Jwk>, String> {
    let own = named(issuer)?.origin();
    let admin = client(egress, Scope::Admin)?;
    let doc = fetch_json(
        &admin,
        &format!("{issuer}/.well-known/openid-configuration"),
    )
    .await?;
    let uri = doc["jwks_uri"]
        .as_str()
        .ok_or("no jwks_uri in its discovery document")?;
    let at = named(uri).map_err(|e| format!("jwks_uri: {e}"))?;
    let keys = if at.origin() == own {
        admin
    } else {
        client(egress, Scope::Public)?
    };
    let set = fetch_json(&keys, uri)
        .await
        .map_err(|e| format!("jwks_uri: {e}"))?;
    Ok(serde_json::from_value(set["keys"].clone()).unwrap_or_default())
}

fn b64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| Error::Forbidden("the OIDC token is not well formed".into()))
}

impl Verifier {
    /// The issuer's keys (from its discovery document), fetched again
    /// when old or when asked to (that at most every
    /// [`KEYS_ASKED_AGAIN`]); after a failure, not asked for again
    /// within that either.
    async fn keys(&self, egress: &Egress, issuer: &str, again: bool) -> Result<Vec<Jwk>> {
        let fail = |e: String| Error::Forbidden(format!("the issuer's keys: {e}"));
        // Keys kept fresh need no wait behind an asking (one any caller
        // can bring about with a key the issuer does not have).
        {
            let kept = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, k)) = kept.get(issuer)
                && !again
                && at.elapsed() < KEYS_KEPT
            {
                return Ok(k.clone());
            }
        }
        // Other tokens that come while the issuer is asked wait for its
        // answer (or its timeout) and take that, instead of asking each.
        let one = self
            .asking
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(issuer.to_string())
            .or_default()
            .clone();
        let _one = one.lock().await;
        {
            let kept = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            let kept = kept.get(issuer);
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            let lately = asked
                .get(issuer)
                .is_some_and(|t| t.elapsed() < KEYS_ASKED_AGAIN);
            match kept {
                Some((at, k)) if !again && at.elapsed() < KEYS_KEPT => return Ok(k.clone()),
                Some((_, k)) if again && lately => return Ok(k.clone()),
                _ => {}
            }
            // An issuer that failed (down, or a rule's address wrong) is
            // not asked again at once either: else any caller could make
            // the server ask it with every token it sends.
            let failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((t, e)) = failed.get(issuer)
                && t.elapsed() < KEYS_ASKED_AGAIN
            {
                return Err(fail(e.clone()));
            }
            if again {
                asked.insert(issuer.to_string(), Instant::now());
            }
        }
        let keys = match fetch_keys(egress, issuer).await {
            Ok(k) => k,
            Err(e) => {
                self.failed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(issuer.to_string(), (Instant::now(), e.clone()));
                return Err(fail(e));
            }
        };
        self.failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(issuer);
        self.keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(issuer.to_string(), (Instant::now(), keys.clone()));
        Ok(keys)
    }

    /// The claims of a token whose signature, issuer and times hold;
    /// `issuers`: the ones some rule names, whose keys are asked for
    /// through `egress`.
    pub async fn verify(&self, egress: &Egress, jwt: &str, issuers: &[String]) -> Result<Value> {
        let bad = || Error::Forbidden("the OIDC token is not well formed".into());
        let mut parts = jwt.trim().split('.');
        let (Some(h), Some(p), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        let header: Value = serde_json::from_slice(&b64(h)?).map_err(|_| bad())?;
        let claims: Value = serde_json::from_slice(&b64(p)?).map_err(|_| bad())?;
        let sig = b64(sig)?;
        let iss = claims["iss"]
            .as_str()
            .ok_or_else(bad)?
            .trim_end_matches('/');
        if !issuers.iter().any(|i| i == iss) {
            return Err(Error::Forbidden(format!(
                "no trust rule names the issuer {iss}"
            )));
        }
        let alg = header["alg"].as_str().unwrap_or("");
        let kid = header["kid"].as_str().unwrap_or("");
        let input = format!("{h}.{p}");
        let mut ok = false;
        for again in [false, true] {
            let keys = self.keys(egress, iss, again).await?;
            let mut found = keys
                .iter()
                .filter(|k| kid.is_empty() || k.kid == kid)
                .peekable();
            if found.peek().is_none() {
                continue;
            }
            ok = found.any(|k| check(alg, k, input.as_bytes(), &sig));
            break;
        }
        if !ok {
            return Err(Error::Forbidden(
                "the OIDC token's signature does not verify with its issuer's keys".into(),
            ));
        }
        let now = pkgpod_base::now();
        let exp = claims["exp"].as_i64().ok_or_else(bad)?;
        if exp + LEEWAY < now {
            return Err(Error::Forbidden("the OIDC token has expired".into()));
        }
        if exp - LEEWAY > now + MAX_LIFE {
            return Err(Error::Forbidden(
                "the OIDC token expires more than an hour from now: ask the CI for one that \
                 lasts less"
                    .into(),
            ));
        }
        if claims["nbf"].as_i64().is_some_and(|n| n - LEEWAY > now) {
            return Err(Error::Forbidden("the OIDC token is not valid yet".into()));
        }
        Ok(claims)
    }
}

/// Whether an OIDC token, by any of its `ids` (its issuer and what it
/// signs, its issuer and jti), was exchanged before; remembers every
/// one (`oidc_seen`, by its sha256) until `expires`, whichever was seen,
/// in one write that is kept either way. The rows of tokens expired go
/// with it. In the database, so that a restart forgets none.
fn seen_before(app: &App, ids: &[String], expires: i64) -> Result<bool> {
    let now = pkgpod_base::now();
    Ok(app.db.write(|tx| {
        tx.execute("DELETE FROM oidc_seen WHERE expires < ?1", [now])?;
        let mut seen = false;
        for id in ids {
            let h = sha2::Sha256::digest(id.as_bytes()).to_vec();
            let n = tx.execute(
                "INSERT OR IGNORE INTO oidc_seen (id, expires) VALUES (?1, ?2)",
                params![h, expires],
            )?;
            seen |= n == 0;
        }
        Ok::<_, rusqlite::Error>(seen)
    })?)
}

/// Whether `sig` is `alg`'s signature of `input` by key `k`.
fn check(alg: &str, k: &Jwk, input: &[u8], sig: &[u8]) -> bool {
    let hash = sha2::Sha256::digest(input);
    let d = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .ok()
    };
    match (alg, k.kty.as_str()) {
        ("RS256", "RSA") => {
            let (Some(n), Some(e)) = (d(&k.n), d(&k.e)) else {
                return false;
            };
            let Ok(key) = rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(&n),
                rsa::BigUint::from_bytes_be(&e),
            ) else {
                return false;
            };
            let scheme = rsa::Pkcs1v15Sign {
                hash_len: Some(32),
                prefix: crate::auth::rsa_key::SHA256_PREFIX.into(),
            };
            key.verify(scheme, &hash, sig).is_ok()
        }
        ("ES256", "EC") if k.crv == "P-256" => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            let (Some(x), Some(y)) = (d(&k.x), d(&k.y)) else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let point = p256::EncodedPoint::from_affine_coordinates(
                p256::FieldBytes::from_slice(&x),
                p256::FieldBytes::from_slice(&y),
                false,
            );
            let (Ok(key), Ok(sig)) = (
                p256::ecdsa::VerifyingKey::from_encoded_point(&point),
                p256::ecdsa::Signature::from_slice(sig),
            ) else {
                return false;
            };
            key.verify_prehash(&hash, &sig).is_ok()
        }
        _ => false,
    }
}

/// Exchanges a CI's OIDC token for a pkgpod token, as a trust rule
/// allows (`rule`: the one to use when several match).
pub async fn exchange(app: &Arc<App>, jwt: &str, rule: Option<&str>) -> Result<Value> {
    let all = {
        let app2 = app.clone();
        crate::api::blocking(app, move |_| rules(&app2)).await?
    };
    let issuers: Vec<String> = all.iter().map(|r| r.issuer.clone()).collect();
    let claims = app.oidc.verify(&app.egress(), jwt, &issuers).await?;
    let iss = claims["iss"].as_str().unwrap_or("").trim_end_matches('/');
    let auds: Vec<String> = match &claims["aud"] {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    };
    let found: Vec<&Rule> = all
        .iter()
        .filter(|r| r.issuer == iss && auds.contains(&r.audience) && r.matches(&claims))
        .filter(|r| rule.is_none_or(|n| r.name == n))
        .collect();
    let who = ["repository", "ref", "workflow_ref", "environment", "sub"]
        .iter()
        .filter_map(|k| {
            claims
                .get(*k)
                .and_then(claim_text)
                .map(|v| format!("{k}={v}"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let r = match found.as_slice() {
        [] => {
            return Err(Error::Forbidden(format!(
                "no trust rule matches this token (audience {}; {who})",
                auds.join(", ")
            )));
        }
        [r] => (*r).clone(),
        many => {
            return Err(Error::Invalid(format!(
                "several trust rules match ({}): name one with rule",
                many.iter()
                    .map(|r| r.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    };
    let exp = claims["exp"].as_i64().unwrap_or(0);
    // By what is signed, not by the signature (it can be written in more
    // than one way for the same token), and by its jti if it has one (the
    // issuer's word that it is one token, whatever else differs).
    let signed = jwt.trim().rsplit_once('.').map_or("", |x| x.0);
    let id = pkgpod_base::digest::hex(&sha2::Sha256::digest(signed.as_bytes()));
    let mut ids = vec![format!("{iss} {id}")];
    if let Some(j) = claims["jti"].as_str() {
        ids.push(format!("{iss} jti {j}"));
    }
    // Remembered before the token is given: one whose giving fails is
    // used up all the same.
    let until = exp + LEEWAY;
    if crate::api::blocking(app, move |app| seen_before(app, &ids, until)).await? {
        return Err(Error::Forbidden(
            "this OIDC token was exchanged already: ask the CI for a new one".into(),
        ));
    }
    let (r2, who2, c2) = (r.clone(), who.clone(), claims.clone());
    let (token, info, pinned) =
        crate::api::blocking(app, move |app| give(app, &r2, &who2, &c2)).await?;
    let actor = if r.user.is_empty() {
        format!("trust:{}", r.name)
    } else {
        r.user.clone()
    };
    if let Some(p) = pinned {
        app.auth.audit(&actor, "trust pin", &r.name, &p);
    }
    app.auth.audit(&actor, "trust token", &r.name, &who);
    Ok(json!({
        "token": token,
        "expires": info,
        "user": (!r.user.is_empty()).then_some(&r.user),
        "repos": r.repos,
        "write": r.write,
        "rule": r.name,
    }))
}

/// Whether rule `stored`, read where a token is given, is rule `r` the
/// CI's `claims` matched: says the same, or has only been pinned
/// meanwhile ([`pin`], by another token of the same ids).
fn same_rule(stored: &Rule, r: &Rule, claims: &Value) -> bool {
    if stored.says_as(r) {
        return true;
    }
    let mut unpinned = stored.clone();
    for k in PINNED.iter().filter(|k| !r.claims.contains_key(**k)) {
        unpinned.claims.remove(*k);
    }
    stored.issuer == GITHUB && stored.matches(claims) && unpinned.says_as(r)
}

/// Pins GitHub rule `id` (saying `said`) to the first token it accepts
/// (`claims`): each of [`PINNED`] it does not name is added as the
/// token has it, so that a token of another repository of the same
/// name (one deleted and made again) no longer matches. Not an edit:
/// its tokens stay. Returns what was added.
fn pin(
    tx: &rusqlite::Transaction,
    id: i64,
    said: &BTreeMap<String, String>,
    claims: &Value,
) -> rusqlite::Result<Option<String>> {
    let mut now = said.clone();
    let mut added = Vec::new();
    for k in PINNED.iter().filter(|k| !said.contains_key(**k)) {
        if let Some(v) = claims.get(*k).and_then(claim_text)
            && !v.is_empty()
            && !v.contains('*')
        {
            added.push(format!("{k}={v}"));
            now.insert(k.to_string(), v);
        }
    }
    if added.is_empty() {
        return Ok(None);
    }
    tx.execute(
        "UPDATE trust_rules SET claims = ?1 WHERE id = ?2",
        params![serde_json::to_string(&now).expect("map"), id],
    )?;
    Ok(Some(added.join(" ")))
}

/// Makes the token rule `r` gives for a CI's claims (`claims`, `who` as
/// they are shown), which keeps where it deploys from ([`provenance`]);
/// returns it, when it expires, and what a GitHub rule was pinned to by
/// it ([`pin`]).
fn give(
    app: &App,
    r: &Rule,
    who: &str,
    claims: &Value,
) -> Result<(String, Option<i64>, Option<String>)> {
    let now = pkgpod_base::now();
    let expires = now + r.minutes * 60;
    // The claims cut to fit, never the rule's name it is shown by.
    let mut name = format!("{} ", token_name(&r.name));
    let mut end = who.len().min(200usize.saturating_sub(name.len()));
    while !who.is_char_boundary(end) {
        end -= 1;
    }
    name.push_str(&who[..end]);
    // Kept with the token: what it deploys keeps it, a restart between
    // or not.
    let from = provenance(claims);
    let given = app.db.write(|tx| {
        // Old exchanged tokens go: one is made for every CI run.
        tx.execute(
            "DELETE FROM tokens WHERE kind = 'trust' AND expires < ?1",
            [now - 86400],
        )?;
        // The rule read again where its token is made: one changed or
        // removed while the CI's token was checked gives none, else the
        // token would outlive those the change took away (a change after
        // this transaction takes it away too).
        let found = tx
            .query_row(&format!("{RULES} WHERE r.name = ?1"), [&r.name], |x| {
                Ok((rule_row(x)?, x.get::<_, i64>(10)?, x.get(11)?))
            })
            .optional()?;
        let Some((stored, id, user)) = found.filter(|(now_r, ..)| same_rule(now_r, r, claims))
        else {
            return Err(Error::Forbidden(format!(
                "the trust rule {} changed meanwhile: ask again",
                r.name
            )));
        };
        tx.execute(
            "UPDATE trust_rules SET used = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        let pinned = if stored.issuer == GITHUB {
            pin(tx, id, &stored.claims, claims)?
        } else {
            None
        };
        let token = match user {
            // A publisher token: checked against its rule when used.
            None => crate::auth::insert_publisher_token(tx, id, expires, from.as_ref())?,
            Some(u) => {
                let kind = crate::auth::TokenKind::Trust { rule: id };
                let role = if r.write { Role::Write } else { Role::Read };
                let at = Some(expires);
                crate::auth::insert_token(tx, u, &name, &r.repos, role, at, kind, from.as_ref())?.0
            }
        };
        Ok((token, pinned))
    })?;
    Ok((given.0, Some(expires), given.1))
}

/// Whether a trust rule of this name exists (for the console).
pub fn has_rule(app: &App, name: &str) -> bool {
    app.db
        .read(|c| {
            c.query_row("SELECT 1 FROM trust_rules WHERE name = ?1", [name], |_| {
                Ok(())
            })
            .optional()
        })
        .ok()
        .flatten()
        .is_some()
}

/// A fake issuer for tests: a fixed P-256 key, its discovery document
/// and keys, and tokens it signs.
#[cfg(any(test, feature = "testutil"))]
pub mod testutil {
    use base64::Engine as _;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use serde_json::{Value, json};
    use sha2::Digest as _;

    pub struct Issuer {
        key: p256::ecdsa::SigningKey,
        pub url: String,
    }

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    impl Issuer {
        pub fn new(url: &str) -> Issuer {
            let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("a key");
            Issuer {
                key,
                url: url.trim_end_matches('/').to_string(),
            }
        }

        pub fn discovery(&self) -> Value {
            json!({"issuer": self.url, "jwks_uri": format!("{}/keys", self.url)})
        }

        pub fn jwks(&self) -> Value {
            let p = self.key.verifying_key().to_encoded_point(false);
            json!({"keys": [{
                "kty": "EC", "crv": "P-256", "kid": "test", "alg": "ES256", "use": "sig",
                "x": b64(p.x().expect("x")), "y": b64(p.y().expect("y")),
            }]})
        }

        /// A token with these claims (iss, iat and exp added when absent).
        pub fn token(&self, mut claims: Value) -> String {
            let now = pkgpod_base::now();
            let m = claims.as_object_mut().expect("an object");
            m.entry("iss").or_insert(json!(self.url));
            m.entry("iat").or_insert(json!(now));
            m.entry("exp").or_insert(json!(now + 300));
            let h = b64(br#"{"alg":"ES256","kid":"test","typ":"JWT"}"#);
            let p = b64(claims.to_string().as_bytes());
            let hash = sha2::Sha256::digest(format!("{h}.{p}").as_bytes());
            let sig: p256::ecdsa::Signature = self.key.sign_prehash(&hash).expect("signs");
            format!("{h}.{p}.{}", b64(&sig.to_bytes()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("refs/tags/v*", "refs/tags/v1.2"));
        assert!(!glob("refs/tags/v*", "refs/heads/v1"));
        assert!(glob(
            "org/repo/.github/workflows/release.yml@*",
            "org/repo/.github/workflows/release.yml@refs/tags/v1"
        ));
        assert!(glob("a*b*c", "aXXbYYc") && !glob("a*b*c", "aXXcYYb"));
        assert!(glob("exact", "exact") && !glob("exact", "exactly"));
        assert!(glob("*", "") && !glob("ab*ba", "aba"));
    }

    /// A deploy keeps the claims that say where it came from, as text,
    /// each cut to its bound; none other, and nothing of a token that
    /// says none of them.
    #[test]
    fn provenance_of_a_ci_job_s_claims() {
        let long = format!("refs/heads/{}", "é".repeat(400));
        let claims = json!({
            "iss": GITHUB, "aud": "pkgpod", "sub": "repo:acme/hello:ref:refs/heads/main",
            "repository": "acme/hello", "repository_id": "1", "workflow": "Release",
            "workflow_ref": "acme/hello/.github/workflows/release.yml@refs/tags/v1.0.0",
            "ref": long, "sha": "0123456789abcdef0123456789abcdef01234567",
            "run_id": 42, "actor": "acme",
        });
        let p = provenance(&claims).unwrap();
        let keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, PROVENANCE);
        assert_eq!(p["run_id"], "42");
        assert_eq!(p["workflow"], "Release");
        let cut = p["ref"].as_str().unwrap();
        assert!(cut.len() <= MAX_PROVENANCE && cut.len() > MAX_PROVENANCE - 2);
        assert!(long.starts_with(cut));
        assert_eq!(provenance(&json!({"aud": "pkgpod", "sub": "x"})), None);
    }

    #[test]
    fn rules_match_claims() {
        let r = Rule {
            name: "r".into(),
            issuer: GITHUB.into(),
            audience: "https://pkg.example.org".into(),
            claims: [
                ("repository".to_string(), "org/repo".to_string()),
                ("ref".to_string(), "refs/tags/v*".to_string()),
                ("repository_id".to_string(), "42".to_string()),
            ]
            .into(),
            user: "ci".into(),
            repos: vec!["ppa".into()],
            write: true,
            minutes: 15,
            created: 0,
            used: None,
        };
        let ok = json!({"repository": "org/repo", "ref": "refs/tags/v1.0", "repository_id": 42});
        assert!(r.matches(&ok));
        for bad in [
            json!({"repository": "org/repo2", "ref": "refs/tags/v1.0", "repository_id": 42}),
            json!({"repository": "org/repo", "ref": "refs/heads/master", "repository_id": 42}),
            json!({"repository": "org/repo", "ref": "refs/tags/v1.0", "repository_id": 43}),
            json!({"repository": "org/repo", "ref": "refs/tags/v1.0"}),
        ] {
            assert!(!r.matches(&bad), "{bad}");
        }
    }

    #[test]
    fn issuers_are_https_or_loopback() {
        assert!(check_issuer(GITHUB).is_ok());
        assert!(check_issuer("http://127.0.0.1:8080").is_ok());
        assert!(check_issuer("http://localhost/x").is_ok());
        assert!(check_issuer("http://example.org").is_err());
        assert!(check_issuer("http://127.0.0.1.example.org").is_err());
        assert!(check_issuer("ftp://x").is_err());
        assert!(check_issuer("http://[::1]:8080").is_ok());
        // What reads as the loopback to a prefix check, but is not.
        assert!(check_issuer("http://localhost:80@example.invalid").is_err());
        assert!(check_issuer("http://127.0.0.1@example.invalid/").is_err());
        assert!(check_issuer("http://[::ffff:1.2.3.4]").is_err());
        assert!(check_issuer("http://[2001:db8::1]/").is_err());
        assert!(check_issuer("https://user:pass@token.example.org").is_err());
        assert!(check_issuer("https://").is_err());
    }

    /// A token naming a key its issuer does not have makes the server
    /// ask for the keys again, but not for every such token.
    #[tokio::test]
    async fn unknown_keys_are_asked_for_seldom() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let iss = testutil::Issuer::new(&url);
        let (doc, jwks) = (iss.discovery().to_string(), iss.jwks().to_string());
        let asked = Arc::new(AtomicUsize::new(0));
        let a2 = asked.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { continue };
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                a2.fetch_add(1, Ordering::SeqCst);
                let body = if line.contains("openid-configuration") {
                    &doc
                } else {
                    &jwks
                };
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let v = Verifier::default();
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let t = iss.token(json!({"aud": "pkgpod"}));
        let rest = t.split_once('.').unwrap().1;
        let other = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"ES256","kid":"other","typ":"JWT"}"#);
        let issuers = [url.clone()];
        for _ in 0..5 {
            assert!(
                v.verify(&egress, &format!("{other}.{rest}"), &issuers)
                    .await
                    .is_err()
            );
        }
        // The two documents once, and once again for the unknown key.
        assert_eq!(asked.load(Ordering::SeqCst), 4);
        assert!(v.verify(&egress, &t, &issuers).await.is_ok());
        assert_eq!(asked.load(Ordering::SeqCst), 4);
    }

    /// A token a rule with a user gives is a trust token of that rule,
    /// writing or reading as the rule says.
    #[test]
    fn schema_a_rule_s_token_is_of_its_rule() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        app.engine
            .create_repo(
                pkgpod_engine::NewRepo {
                    name: "hello".into(),
                    format: "files".into(),
                    kind: pkgpod_engine::Kind::Hosted,
                    storage: None,
                    settings: json!({}),
                },
                "test",
            )
            .unwrap();
        app.auth.create_user("ci", "password1", false).unwrap();
        let rule = |name: &str, write| Rule {
            name: name.into(),
            issuer: "http://127.0.0.1:1".into(),
            audience: "https://pkg.example.org".into(),
            claims: [("repository".to_string(), "acme/hello".to_string())].into(),
            user: "ci".into(),
            repos: vec!["hello".into()],
            write,
            minutes: 30,
            created: 0,
            used: None,
        };
        for (name, write, role) in [("rel", true, "write"), ("look", false, "read")] {
            let r = put_rule(&app, rule(name, write)).unwrap();
            give(&app, &r, "", &json!({"repository": "acme/hello"})).unwrap();
            let row: (String, i64, String, Option<i64>) = app
                .db
                .read(|c| {
                    c.query_row(
                        "SELECT t.kind, t.rule, t.role, t.expires FROM tokens t
                         JOIN trust_rules r ON r.id = t.rule WHERE r.name = ?1",
                        [name],
                        |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
                    )
                })
                .unwrap();
            let id: i64 = app
                .db
                .read(|c| {
                    c.query_row("SELECT id FROM trust_rules WHERE name = ?1", [name], |x| {
                        x.get(0)
                    })
                })
                .unwrap();
            assert_eq!((row.0.as_str(), row.1, row.2.as_str()), ("trust", id, role));
            assert!(row.3.is_some());
        }
    }

    /// A rule changed or removed while a CI's token was checked gives
    /// no token: it would outlive the ones the change took away.
    #[test]
    fn a_rule_changed_meanwhile_gives_no_token() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        app.engine
            .create_repo(
                pkgpod_engine::NewRepo {
                    name: "r1".into(),
                    format: "files".into(),
                    kind: pkgpod_engine::Kind::Hosted,
                    storage: None,
                    settings: json!({}),
                },
                "test",
            )
            .unwrap();
        app.auth.create_user("ci", "password1", false).unwrap();
        let rule = Rule {
            name: "rel".into(),
            issuer: "http://127.0.0.1:1".into(),
            audience: "https://pkg.example.org".into(),
            claims: [("repository".to_string(), "me/x".to_string())].into(),
            user: "ci".into(),
            repos: vec!["r1".into()],
            write: true,
            minutes: 30,
            created: 0,
            used: None,
        };
        let me_x = json!({"repository": "me/x"});
        let refused = |r: &Rule| match give(&app, r, "repository=me/x", &me_x) {
            Err(Error::Forbidden(_)) => true,
            Err(e) => panic!("{e}"),
            Ok(_) => false,
        };
        let tokens = || app.auth.tokens(Some("ci")).unwrap().len();
        // Removed.
        let seen = put_rule(&app, rule.clone()).unwrap();
        remove_rule(&app, "rel").unwrap();
        assert!(refused(&seen));
        assert_eq!(tokens(), 0);
        // Made to read only, or to trust another repository.
        let seen = put_rule(&app, rule.clone()).unwrap();
        put_rule(
            &app,
            Rule {
                write: false,
                ..rule.clone()
            },
        )
        .unwrap();
        assert!(refused(&seen));
        let seen = put_rule(&app, rule.clone()).unwrap();
        let mut other = rule.clone();
        other.claims.insert("repository".into(), "me/y".into());
        put_rule(&app, other).unwrap();
        assert!(refused(&seen));
        assert_eq!(tokens(), 0);
        // As it was read: given.
        let seen = put_rule(&app, rule.clone()).unwrap();
        let (t, ..) = give(&app, &seen, "repository=me/x", &me_x).unwrap();
        assert!(app.auth.token(&t).is_some());
        // A publisher's rule the same.
        let publ = Rule {
            name: "pub".into(),
            user: String::new(),
            ..rule.clone()
        };
        let seen = put_rule(&app, publ.clone()).unwrap();
        put_rule(
            &app,
            Rule {
                write: false,
                ..publ.clone()
            },
        )
        .unwrap();
        assert!(refused(&seen));
        let seen = put_rule(&app, publ).unwrap();
        let (t, ..) = give(&app, &seen, "", &me_x).unwrap();
        assert!(app.auth.token(&t).is_some());
    }

    /// An app with repository `r1`, user `ci`, and a rule `name` of
    /// `issuer` trusting acme/hello for them, as sent.
    fn app_with_rule(d: &std::path::Path, name: &str, issuer: &str) -> (Arc<App>, Rule) {
        let app = App::open(crate::config::Config {
            data_dir: d.join("data"),
            ..Default::default()
        })
        .unwrap();
        app.engine
            .create_repo(
                pkgpod_engine::NewRepo {
                    name: "r1".into(),
                    format: "files".into(),
                    kind: pkgpod_engine::Kind::Hosted,
                    storage: None,
                    settings: json!({}),
                },
                "test",
            )
            .unwrap();
        app.auth.create_user("ci", "password1", false).unwrap();
        let rule = Rule {
            name: name.into(),
            issuer: issuer.into(),
            audience: "https://pkg.example.org".into(),
            claims: [("repository".to_string(), "acme/hello".to_string())].into(),
            user: "ci".into(),
            repos: vec!["r1".into()],
            write: true,
            minutes: 15,
            created: 0,
            used: None,
        };
        (app, rule)
    }

    /// A GitHub rule without GitHub's ids of the repository and its
    /// owner takes them from the first token it gives one for: a token
    /// of other ids (a repository of that name made again) no longer
    /// matches it. One given meanwhile by the rule as it was read is
    /// given for the same ids alone. Saved again without them, the rule
    /// is pinned again by its next token; other issuers' rules never.
    #[test]
    fn oidc_d7_github_rule_pinned_by_its_first_token() {
        let d = tempfile::tempdir().unwrap();
        let (app, rule) = app_with_rule(d.path(), "rel", GITHUB);
        let token = |id: &str| json!({"repository": "acme/hello", "repository_id": id, "repository_owner_id": 7});
        let read = put_rule(&app, rule.clone()).unwrap();
        let (t, _, pinned) = give(&app, &read, "", &token("101")).unwrap();
        assert!(app.auth.token(&t).is_some());
        let said = "repository_id=101 repository_owner_id=7";
        assert_eq!(pinned.as_deref(), Some(said));
        let now = rules(&app).unwrap().remove(0);
        let claims: Vec<String> = now.claims.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let want = [
            "repository=acme/hello",
            "repository_id=101",
            "repository_owner_id=7",
        ];
        assert_eq!(claims, want);
        assert!(now.matches(&token("101")) && !now.matches(&token("202")));
        // As read before the pin: the same ids given, others refused.
        let (_, _, again) = give(&app, &read, "", &token("101")).unwrap();
        assert_eq!(again, None);
        assert!(matches!(
            give(&app, &read, "", &token("202")),
            Err(Error::Forbidden(_))
        ));
        // The pin is no edit: the tokens given stay.
        assert_eq!(app.auth.tokens(Some("ci")).unwrap().len(), 2);
        // Saved again without the ids (a repository made again): the
        // next token pins it.
        let read = put_rule(&app, rule.clone()).unwrap();
        let (_, _, pinned) = give(&app, &read, "", &token("202")).unwrap();
        assert_eq!(
            pinned.as_deref(),
            Some("repository_id=202 repository_owner_id=7")
        );
        // Another issuer's rule is not pinned.
        let other = put_rule(
            &app,
            Rule {
                name: "gitea".into(),
                issuer: "https://ci.example.org".into(),
                ..rule
            },
        )
        .unwrap();
        let (_, _, pinned) = give(&app, &other, "", &token("303")).unwrap();
        assert_eq!(pinned, None);
        assert_eq!(rules(&app).unwrap()[0].claims.len(), 1);
    }

    /// A rule made without an audience takes the server's console_url
    /// as it is then (none set: refused, naming the field), and keeps
    /// it: a later console_url is not followed, and an edit without
    /// one keeps the rule's own.
    #[test]
    fn oidc_d7_audience_is_the_console_url_when_made() {
        let d = tempfile::tempdir().unwrap();
        let (app, rule) = app_with_rule(d.path(), "rel", GITHUB);
        let none = Rule {
            audience: String::new(),
            ..rule
        };
        match put_rule(&app, none.clone()) {
            Err(Error::Field { field, message }) => {
                assert_eq!(field, "audience");
                assert!(message.contains("console_url"), "{message}");
            }
            r => panic!("{r:?}"),
        }
        let url = crate::ops::settings::CONSOLE_URL.name;
        crate::auth::keys::set_setting(&app.db, url, Some("https://pkg.example.org")).unwrap();
        let r = put_rule(&app, none.clone()).unwrap();
        assert_eq!(r.audience, "https://pkg.example.org");
        crate::auth::keys::set_setting(&app.db, url, Some("https://other.example.org")).unwrap();
        let edited = Rule {
            minutes: 20,
            ..none.clone()
        };
        let r = put_rule(&app, edited).unwrap();
        assert_eq!(
            (r.audience.as_str(), r.minutes),
            ("https://pkg.example.org", 20)
        );
        let new = Rule {
            name: "rel2".into(),
            ..none
        };
        assert_eq!(
            put_rule(&app, new).unwrap().audience,
            "https://other.example.org"
        );
    }

    /// The OIDC tokens exchanged are remembered in the database by
    /// their ids' digests until they expire: one seen by any id is
    /// refused, after a restart too, and every id is remembered; the
    /// expired go.
    #[test]
    fn oidc_seen_kept_in_the_database() {
        let d = tempfile::tempdir().unwrap();
        let open = || {
            App::open(crate::config::Config {
                data_dir: d.path().join("data"),
                ..Default::default()
            })
            .unwrap()
        };
        let app = open();
        let now = pkgpod_base::now();
        let ids = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let signed = ids(&["https://ci.example signed-a", "https://ci.example jti 1"]);
        assert!(!seen_before(&app, &signed, now + 300).unwrap());
        assert!(seen_before(&app, &signed, now + 300).unwrap());
        // Signed otherwise, the same jti: refused, and remembered.
        let other = ids(&["https://ci.example signed-b", "https://ci.example jti 1"]);
        assert!(seen_before(&app, &other, now + 300).unwrap());
        assert!(seen_before(&app, &other[..1], now + 300).unwrap());
        drop(app);
        let app = open();
        assert!(seen_before(&app, &signed[..1], now + 300).unwrap());
        let rows = || -> i64 {
            app.db
                .read(|c| c.query_row("SELECT count(*) FROM oidc_seen", [], |r| r.get(0)))
                .unwrap()
        };
        assert_eq!(rows(), 3);
        assert!(!seen_before(&app, &ids(&["https://ci.example old"]), now - 1).unwrap());
        assert_eq!(rows(), 4);
        assert!(!seen_before(&app, &ids(&["https://ci.example new"]), now + 300).unwrap());
        assert_eq!(rows(), 4, "the expired one went");
    }

    /// An issuer is asked through the Egress: though a server admin set
    /// it, the key set its document names is not fetched from a cloud
    /// metadata service.
    #[tokio::test]
    async fn egress_oidc_keys_never_come_from_a_metadata_service() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let doc = json!({"issuer": url, "jwks_uri": "https://169.254.169.254/keys"}).to_string();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { continue };
                let mut r = BufReader::new(conn.try_clone().unwrap());
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{doc}",
                    doc.len()
                );
            }
        });
        let v = Verifier::default();
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let t = testutil::Issuer::new(&url).token(json!({"aud": "pkgpod"}));
        let e = v.verify(&egress, &t, &[url]).await.unwrap_err().to_string();
        let why = "169.254.169.254: an internal address is for server admins (or upstream_allow)";
        assert!(e.ends_with(why), "{e}");
    }

    /// The key set's address the issuer's document names is read as
    /// such: its query is kept; http is taken on the loopback only.
    #[tokio::test]
    async fn egress_oidc_jwks_uri_is_a_named_address() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let iss = testutil::Issuer::new(&url);
        let keys_at = std::sync::Arc::new(std::sync::Mutex::new(format!("{url}/keys?v=1")));
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (doc_url, jwks, a2) = (url.clone(), iss.jwks().to_string(), asked.clone());
        let k2 = keys_at.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { continue };
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                a2.lock().unwrap().push(path.clone());
                let body = if path.contains("openid-configuration") {
                    let at = k2.lock().unwrap().clone();
                    json!({"issuer": doc_url, "jwks_uri": at}).to_string()
                } else {
                    jwks.clone()
                };
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let t = iss.token(json!({"aud": "pkgpod"}));
        let v = Verifier::default();
        v.verify(&egress, &t, std::slice::from_ref(&url))
            .await
            .unwrap();
        assert!(asked.lock().unwrap().contains(&"/keys?v=1".to_string()));
        // http elsewhere than the loopback: not asked.
        *keys_at.lock().unwrap() = "http://keys.example.org/keys".into();
        let v = Verifier::default();
        let e = v.verify(&egress, &t, &[url]).await.unwrap_err().to_string();
        assert!(
            e.contains("jwks_uri: http://keys.example.org/keys: an https address"),
            "{e}"
        );
    }

    /// The key set's address is the issuer's document's: off the
    /// issuer's own origin (another port on its host too) it is asked
    /// at public reach, so an internal one is refused unless
    /// upstream_allow lists it; on that origin it is asked as the issuer
    /// is.
    #[tokio::test]
    async fn egress_oidc_jwks_uri_elsewhere_is_at_public_reach() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        /// Answers every request with `body`, counting them.
        fn serve(l: std::net::TcpListener, body: String, asked: Arc<AtomicUsize>) {
            std::thread::spawn(move || {
                for conn in l.incoming() {
                    let Ok(mut conn) = conn else { continue };
                    let mut r = BufReader::new(conn.try_clone().unwrap());
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                    }
                    asked.fetch_add(1, Ordering::SeqCst);
                    let _ = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
        }
        let (l, k) = (
            std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        );
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let keys = format!("http://127.0.0.1:{}/keys", k.local_addr().unwrap().port());
        let iss = testutil::Issuer::new(&url);
        let doc = json!({"issuer": url, "jwks_uri": keys}).to_string();
        let (by_doc, by_keys) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        serve(l, doc, by_doc.clone());
        serve(k, iss.jwks().to_string(), by_keys.clone());
        let t = iss.token(json!({"aud": "pkgpod"}));
        let issuers = std::slice::from_ref(&url);
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let e = Verifier::default()
            .verify(&egress, &t, issuers)
            .await
            .unwrap_err()
            .to_string();
        let why =
            "jwks_uri: 127.0.0.1: an internal address is for server admins (or upstream_allow)";
        assert!(e.ends_with(why), "{e}");
        assert_eq!(by_doc.load(Ordering::SeqCst), 1);
        assert_eq!(by_keys.load(Ordering::SeqCst), 0);
        // Listed, it is asked.
        let allow = pkgpod_net::Allow::parse(["127.0.0.1"]).unwrap();
        let egress = Egress::new(allow, None);
        Verifier::default()
            .verify(&egress, &t, issuers)
            .await
            .unwrap();
        assert_eq!(by_keys.load(Ordering::SeqCst), 1);
    }

    /// Keys kept fresh are used while their issuer is asked (for a key
    /// it does not have, say), not after that is answered.
    #[tokio::test]
    async fn kept_keys_do_not_wait_for_an_asking() {
        let url = "http://127.0.0.1:1";
        let iss = testutil::Issuer::new(url);
        let v = Verifier::default();
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let keys: Vec<Jwk> = serde_json::from_value(iss.jwks()["keys"].clone()).unwrap();
        v.keys
            .lock()
            .unwrap()
            .insert(url.into(), (Instant::now(), keys));
        let one = v
            .asking
            .lock()
            .unwrap()
            .entry(url.into())
            .or_default()
            .clone();
        let _asking = one.lock().await;
        let t = iss.token(json!({"aud": "pkgpod"}));
        let issuers = [url.to_string()];
        let r = tokio::time::timeout(Duration::from_secs(5), v.verify(&egress, &t, &issuers)).await;
        assert!(r.expect("it waited for the asking").is_ok());
    }

    /// An issuer that fails is not asked again for every token, whether
    /// they come at once or one after another.
    #[tokio::test]
    async fn failing_issuers_are_asked_seldom() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let asked = Arc::new(AtomicUsize::new(0));
        let a2 = asked.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { continue };
                let mut r = BufReader::new(conn.try_clone().unwrap());
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                a2.fetch_add(1, Ordering::SeqCst);
                // Slow, so tokens sent at once all come while it answers.
                std::thread::sleep(Duration::from_millis(300));
                let _ = write!(
                    conn,
                    "HTTP/1.1 500 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
            }
        });
        let v = Verifier::default();
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let t = testutil::Issuer::new(&url).token(json!({"aud": "pkgpod"}));
        let issuers = [url.clone()];
        let (a, b, c) = tokio::join!(
            v.verify(&egress, &t, &issuers),
            v.verify(&egress, &t, &issuers),
            v.verify(&egress, &t, &issuers)
        );
        for r in [a, b, c] {
            let e = r.unwrap_err().to_string();
            assert!(e.contains("500"), "{e}");
        }
        for _ in 0..3 {
            let e = v
                .verify(&egress, &t, &issuers)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains("500"), "{e}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn signatures() {
        let iss = testutil::Issuer::new("http://127.0.0.1:1");
        let t = iss.token(json!({"aud": "pkgpod"}));
        let keys: Vec<Jwk> = serde_json::from_value(iss.jwks()["keys"].clone()).unwrap();
        let (h, rest) = t.split_once('.').unwrap();
        let (p, s) = rest.split_once('.').unwrap();
        let input = format!("{h}.{p}");
        let sig = b64(s).unwrap();
        assert!(check("ES256", &keys[0], input.as_bytes(), &sig));
        // Another payload, or another algorithm named: no.
        assert!(!check("ES256", &keys[0], b"x.y", &sig));
        assert!(!check("RS256", &keys[0], input.as_bytes(), &sig));
        assert!(!check("none", &keys[0], input.as_bytes(), &[]));
        // RS256 with a key made here.
        let k = crate::auth::rsa_key::RsaKey::generate_for_tests();
        let jwk = Jwk {
            kty: "RSA".into(),
            kid: "r".into(),
            n: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k.n()),
            e: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k.e()),
            crv: String::new(),
            x: String::new(),
            y: String::new(),
        };
        let sig = k.sign(b"a.b").unwrap();
        assert!(check("RS256", &jwk, b"a.b", &sig));
        assert!(!check("RS256", &jwk, b"a.c", &sig));
    }
}
