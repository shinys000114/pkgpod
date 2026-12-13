// SPDX-License-Identifier: AGPL-3.0-only

//! The authorization code flow of OAuth 2.0 and OpenID Connect with
//! PKCE (RFC 7636), and GitHub's users, organizations and teams.

use base64::Engine as _;
use pkgpod_base::addr::HttpAddr;
use pkgpod_net::{Client, Egress, Scope};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde_json::Value;
use sha2::Digest as _;

use super::{ExternalUser, IdpConfig, Kind, Start};
use crate::auth::oidc::{self, Verifier};

/// Google's issuer.
const GOOGLE: &str = "https://accounts.google.com";
/// The most of a provider's words about an error that is said again.
const MAX_SAID: usize = 200;
/// The entries of a page of a GitHub list, and the most pages read.
const PER_PAGE: usize = 100;
const MAX_PAGES: usize = 10;
/// The version of GitHub's REST API asked for.
const GITHUB_API: &str = "2022-11-28";

/// What the browser came back with, and what was kept for it.
pub(super) struct Return<'a> {
    pub code: &'a str,
    pub verifier: &'a str,
    pub nonce: &'a str,
    pub redirect_uri: &'a str,
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// 32 random bytes in base64url: a state, a nonce or a PKCE verifier
/// (43 characters, each safe in a URL).
fn random() -> String {
    b64(&rand::random::<[u8; 32]>())
}

/// The PKCE challenge of `verifier` (S256).
fn challenge(verifier: &str) -> String {
    b64(&sha2::Sha256::digest(verifier.as_bytes()))
}

/// `s` form-encoded: letters, digits and "-._~" as they are, every
/// other byte %-escaped (a '+' too, which a form reads as a space).
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// `pairs` form-encoded.
fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// `url`, an address of the provider (`what` it is): https, or http on
/// the loopback; plain http elsewhere only with `allow_http`, which a
/// refusal says.
fn address(url: &str, allow_http: bool, what: &str) -> Result<HttpAddr, String> {
    oidc::named(url, allow_http).map_err(|e| {
        if !allow_http && oidc::named(url, true).is_ok() {
            format!(
                "{what}: {e}; plain http elsewhere is taken only when this sign-in allows it, \
                 and its client secret then goes unencrypted"
            )
        } else {
            format!("{what}: {e}")
        }
    })
}

/// `at` with `pairs` added to its query.
fn with_query(at: &HttpAddr, pairs: &[(&str, &str)]) -> String {
    let mut u = at.url();
    let ours = form(pairs);
    let q = match u.query() {
        Some(q) if !q.is_empty() => format!("{q}&{ours}"),
        _ => ours,
    };
    u.set_query(Some(&q));
    u.to_string()
}

/// The issuer of an OpenID sign-in of `kind`.
fn issuer(kind: Kind, cfg: &IdpConfig) -> Result<String, String> {
    if kind == Kind::Google {
        return Ok(GOOGLE.into());
    }
    let i = cfg.issuer.trim().trim_end_matches('/');
    if i.is_empty() {
        return Err("a sign-in of this kind needs its provider's issuer".into());
    }
    Ok(i.into())
}

/// The scopes a sign-in of `kind` asks for: its kind's, then the
/// config's.
fn scopes(kind: Kind, cfg: &IdpConfig) -> String {
    let mut all: Vec<&str> = match kind {
        Kind::Github => vec!["user:email", "read:org"],
        Kind::Gitea => vec!["openid", "profile", "email", "groups"],
        _ => vec!["openid", "profile", "email"],
    };
    for s in cfg.scopes.iter().flat_map(|s| s.split_whitespace()) {
        if !all.contains(&s) {
            all.push(s);
        }
    }
    all.join(" ")
}

/// GitHub's addresses.
#[derive(Debug, PartialEq, Eq)]
struct Github {
    authorize: String,
    token: String,
    api: String,
}

/// github.com's addresses, or those of the Enterprise Server at `base`.
fn github(base: &str) -> Github {
    let base = base.trim().trim_end_matches('/');
    if base.is_empty() {
        return Github {
            authorize: "https://github.com/login/oauth/authorize".into(),
            token: "https://github.com/login/oauth/access_token".into(),
            api: "https://api.github.com".into(),
        };
    }
    Github {
        authorize: format!("{base}/login/oauth/authorize"),
        token: format!("{base}/login/oauth/access_token"),
        api: format!("{base}/api/v3"),
    }
}

pub(super) async fn start(
    egress: &Egress,
    keys: &Verifier,
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    redirect_uri: &str,
) -> Result<Start, String> {
    let client_id = cfg.client_id.trim();
    if client_id.is_empty() {
        return Err("a sign-in needs the client id its provider gave".into());
    }
    oidc::named(redirect_uri, true).map_err(|e| format!("redirect_uri: {e}"))?;
    let at = match kind {
        Kind::Ldap => return Err("an LDAP sign-in takes a password, not a provider's page".into()),
        Kind::Github => address(&github(&cfg.enterprise_url).authorize, allow_http, "GitHub")?,
        _ => {
            let iss = issuer(kind, cfg)?;
            address(&iss, allow_http, "the issuer")?;
            let doc = keys
                .discovery(egress, &iss, allow_http)
                .await
                .map_err(|e| e.to_string())?;
            let ep = doc
                .authorization_endpoint
                .ok_or("the provider's discovery document names no authorization_endpoint")?;
            address(&ep, allow_http, "its authorization_endpoint")?
        }
    };
    let (state, nonce, verifier) = (random(), random(), random());
    let (scope, ch) = (scopes(kind, cfg), challenge(&verifier));
    let mut q = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", scope.as_str()),
        ("state", state.as_str()),
    ];
    if kind != Kind::Github {
        q.push(("nonce", nonce.as_str()));
    }
    q.extend([
        ("code_challenge", ch.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    Ok(Start {
        url: with_query(&at, &q),
        state,
        nonce,
        verifier,
    })
}

pub(super) async fn finish(
    egress: &Egress,
    keys: &Verifier,
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    secret: &str,
    at: &Return<'_>,
) -> Result<ExternalUser, String> {
    let client_id = cfg.client_id.trim();
    if client_id.is_empty() {
        return Err("a sign-in needs the client id its provider gave".into());
    }
    if at.code.is_empty() {
        return Err("the provider sent no code back".into());
    }
    if at.verifier.is_empty() {
        return Err("no PKCE verifier was kept for this sign-in".into());
    }
    match kind {
        Kind::Ldap => Err("an LDAP sign-in takes a password, not a provider's page".into()),
        Kind::Github => finish_github(egress, cfg, allow_http, secret, at).await,
        _ => finish_oidc(egress, keys, kind, cfg, allow_http, secret, at).await,
    }
}

/// How a client authenticates at a token endpoint.
#[derive(Debug, PartialEq, Eq)]
enum Auth {
    /// Its id and secret as HTTP Basic credentials.
    Basic,
    /// Its id (and secret, when it has one) in the form.
    Post,
}

/// How to authenticate at a token endpoint whose discovery document
/// names `methods`: client_secret_basic when it names none (the
/// default) or that; else client_secret_post. A client without a
/// secret (a public one) names itself in the form.
fn auth(methods: &[String], secret: &str) -> Result<Auth, String> {
    let says = |m: &str| methods.iter().any(|x| x == m);
    if secret.is_empty() {
        Ok(Auth::Post)
    } else if methods.is_empty() || says("client_secret_basic") {
        Ok(Auth::Basic)
    } else if says("client_secret_post") {
        Ok(Auth::Post)
    } else {
        Err(format!(
            "its token endpoint takes neither client_secret_basic nor client_secret_post \
             (it takes {})",
            methods.join(", ")
        ))
    }
}

/// `what`, then what the provider's answer `v` says of an error, cut.
fn refusal(what: &str, v: &Value) -> String {
    let mut s = what.to_string();
    let said = [&v["error"], &v["error_description"], &v["message"]]
        .into_iter()
        .filter_map(Value::as_str)
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(": ");
    if !said.is_empty() {
        let mut end = said.len().min(MAX_SAID);
        while !said.is_char_boundary(end) {
            end -= 1;
        }
        s.push_str(": ");
        s.extend(said[..end].chars().filter(|c| !c.is_control()));
    }
    s
}

/// The JSON answer of `rb`, a request to `url`; refused (in `what`'s
/// words) when its status is not a success or it says an error.
async fn answer(rb: reqwest::RequestBuilder, url: &str, what: &str) -> Result<Value, String> {
    let r = rb
        .send()
        .await
        .map_err(|e| format!("{url}: {}", oidc::unsent(e)))?;
    let status = r.status();
    match oidc::json_body(r, url).await {
        Ok(v) if status.is_success() && v.get("error").is_none() => Ok(v),
        Ok(v) => Err(refusal(&format!("{what} ({})", status.as_u16()), &v)),
        Err(_) if !status.is_success() => Err(format!("{what} ({})", status.as_u16())),
        Err(e) => Err(e),
    }
}

/// Trades a code at the token endpoint `at` (`url`) with the form
/// `body` and, when given, a client's id and secret as Basic
/// credentials (form-encoded, as RFC 6749 has them): the answer, which
/// gives an access token.
async fn trade(
    client: &Client,
    at: &HttpAddr,
    url: &str,
    body: String,
    basic: Option<(&str, &str)>,
) -> Result<Value, String> {
    let mut rb = client
        .post(at)
        .map_err(|e| format!("{url}: {e}"))?
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body);
    if let Some((id, secret)) = basic {
        rb = rb.basic_auth(enc(id), Some(enc(secret)));
    }
    let v = answer(rb, url, "its token endpoint refused the code").await?;
    if v["access_token"].as_str().is_none_or(str::is_empty) {
        return Err("its token endpoint gave no access token".into());
    }
    Ok(v)
}

/// The JSON answer at `at` (`url`) for the bearer of `token`; GitHub's
/// API asked as it asks.
async fn read(
    client: &Client,
    at: &HttpAddr,
    url: &str,
    token: &str,
    github: bool,
) -> Result<Value, String> {
    let mut rb = client
        .get(at)
        .map_err(|e| format!("{url}: {e}"))?
        .header(AUTHORIZATION, format!("Bearer {token}"));
    rb = if github {
        rb.header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API)
    } else {
        rb.header(ACCEPT, "application/json")
    };
    answer(rb, url, &format!("{url} refused")).await
}

/// Group names from a claim: a string or a list of them, each once.
/// Lane a (P10e): none (no list read) for a claim of no such shape
/// (a number, an object, a list of objects alone), which would read as
/// no groups and take its user out of the teams the rules gave. Null is
/// an empty list: Gitea and Forgejo write a user in no organization's
/// groups as null.
fn group_names(v: &Value) -> Option<Vec<String>> {
    let all: Vec<&str> = match v {
        Value::String(s) => vec![s.as_str()],
        Value::Null => Vec::new(),
        Value::Array(a) => {
            let names: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            if names.is_empty() && !a.is_empty() {
                return None;
            }
            names
        }
        _ => return None,
    };
    let mut out: Vec<String> = Vec::new();
    for g in all {
        if !g.is_empty() && !out.iter().any(|x| x == g) {
            out.push(g.to_string());
        }
    }
    Some(out)
}

/// The address claims say, unless they say it is not verified.
fn email(c: &Value) -> Option<String> {
    let unverified = c["email_verified"] == false || c["email_verified"] == "false";
    c["email"]
        .as_str()
        .filter(|e| !e.is_empty() && !unverified)
        .map(String::from)
}

async fn finish_oidc(
    egress: &Egress,
    keys: &Verifier,
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    secret: &str,
    at: &Return<'_>,
) -> Result<ExternalUser, String> {
    let client_id = cfg.client_id.trim();
    let iss = issuer(kind, cfg)?;
    let own = address(&iss, allow_http, "the issuer")?.origin();
    // What the issuer's own origin serves is asked as the issuer is;
    // elsewhere at public reach, as its keys are.
    let reach = |a: &HttpAddr| {
        let s = if a.origin() == own {
            Scope::Admin
        } else {
            Scope::Public
        };
        oidc::client(egress, s)
    };
    let doc = keys
        .discovery(egress, &iss, allow_http)
        .await
        .map_err(|e| e.to_string())?;
    let url = doc
        .token_endpoint
        .as_deref()
        .ok_or("the provider's discovery document names no token_endpoint")?;
    let ep = address(url, allow_http, "its token_endpoint")?;
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", at.code),
        ("redirect_uri", at.redirect_uri),
        ("code_verifier", at.verifier),
    ];
    let basic = match auth(&doc.token_auth_methods, secret)? {
        Auth::Basic => Some((client_id, secret)),
        Auth::Post => {
            pairs.push(("client_id", client_id));
            if !secret.is_empty() {
                pairs.push(("client_secret", secret));
            }
            None
        }
    };
    let tokens = trade(&reach(&ep)?, &ep, url, form(&pairs), basic).await?;
    let id_token = tokens["id_token"]
        .as_str()
        .ok_or("its token endpoint gave no ID token")?;
    let claims = keys
        .verify_id_token(egress, id_token, &iss, client_id, at.nonce, allow_http)
        .await
        .map_err(|e| e.to_string())?;
    let subject = claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("the ID token names no subject (sub)")?
        .to_string();
    let claim = match kind {
        Kind::Gitea => "groups",
        Kind::Oidc => cfg.groups_claim.trim(),
        _ => "",
    };
    // None where the provider gives no list: neither the ID token nor
    // userinfo has the claim, or not as groups (a list it gives, even
    // empty, is a list).
    let groups = if claim.is_empty() {
        None
    } else if let Some(g) = claims.get(claim).and_then(group_names) {
        Some(g)
    } else if let Some(url) = doc.userinfo_endpoint.as_deref() {
        let ep = address(url, allow_http, "its userinfo_endpoint")?;
        let token = tokens["access_token"].as_str().unwrap_or("");
        let info = read(&reach(&ep)?, &ep, url, token, false).await?;
        if info["sub"].as_str() != Some(subject.as_str()) {
            return Err("its userinfo answer is of another subject than the ID token".into());
        }
        info.get(claim).and_then(group_names)
    } else {
        None
    };
    let email = email(&claims);
    let username = claims["preferred_username"]
        .as_str()
        .or_else(|| email.as_deref().and_then(|e| e.split('@').next()))
        .filter(|s| !s.is_empty())
        .unwrap_or(&subject)
        .to_string();
    Ok(ExternalUser {
        subject,
        username,
        email,
        groups,
    })
}

/// The entries of the GitHub list at `path` of the API at `api`, page
/// after page; refused when there are more than the pages read take.
async fn pages(
    client: &Client,
    api: &str,
    path: &str,
    token: &str,
    allow_http: bool,
) -> Result<Vec<Value>, String> {
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let url = format!("{api}{path}?per_page={PER_PAGE}&page={page}");
        let at = address(&url, allow_http, "GitHub")?;
        let v = read(client, &at, &url, token, true).await?;
        let list = v
            .as_array()
            .ok_or_else(|| format!("{api}{path}: not a list"))?;
        all.extend(list.iter().cloned());
        if list.len() < PER_PAGE {
            return Ok(all);
        }
    }
    Err(format!(
        "{api}{path}: more than {} entries",
        PER_PAGE * MAX_PAGES
    ))
}

async fn finish_github(
    egress: &Egress,
    cfg: &IdpConfig,
    allow_http: bool,
    secret: &str,
    at: &Return<'_>,
) -> Result<ExternalUser, String> {
    let gh = github(&cfg.enterprise_url);
    let ep = address(&gh.token, allow_http, "GitHub")?;
    // Every address is one the admin set (github.com's, or theirs).
    let client = oidc::client(egress, Scope::Admin)?;
    let mut pairs = vec![("client_id", cfg.client_id.trim())];
    if !secret.is_empty() {
        pairs.push(("client_secret", secret));
    }
    pairs.extend([
        ("code", at.code),
        ("redirect_uri", at.redirect_uri),
        ("code_verifier", at.verifier),
    ]);
    let tokens = trade(&client, &ep, &gh.token, form(&pairs), None).await?;
    let token = tokens["access_token"].as_str().unwrap_or("");
    let api = |path: &str| {
        let url = format!("{}{path}", gh.api);
        address(&url, allow_http, "GitHub").map(|a| (a, url))
    };
    let (a, url) = api("/user")?;
    let user = read(&client, &a, &url, token, true).await?;
    let subject = match &user["id"] {
        Value::Number(n) => n.to_string(),
        _ => return Err(format!("{url} names no id")),
    };
    let username = user["login"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{url} names no login"))?
        .to_string();
    // The primary address when it is verified (scope user:email), else
    // the profile's public one.
    let (a, url) = api("/user/emails")?;
    let primary = read(&client, &a, &url, token, true)
        .await
        .ok()
        .and_then(|v| {
            v.as_array()?
                .iter()
                .find(|e| e["primary"] == true && e["verified"] == true)?["email"]
                .as_str()
                .map(String::from)
        });
    let email = primary.or_else(|| {
        user["email"]
            .as_str()
            .filter(|e| !e.is_empty())
            .map(String::from)
    });
    let mut groups: Vec<String> = Vec::new();
    for o in pages(&client, &gh.api, "/user/orgs", token, allow_http).await? {
        if let Some(org) = o["login"].as_str() {
            groups.push(org.to_string());
        }
    }
    for t in pages(&client, &gh.api, "/user/teams", token, allow_http).await? {
        if let (Some(org), Some(team)) = (t["organization"]["login"].as_str(), t["slug"].as_str()) {
            groups.push(format!("{org}:{team}"));
        }
    }
    let mut once: Vec<String> = Vec::new();
    for g in groups {
        if !once.contains(&g) {
            once.push(g);
        }
    }
    Ok(ExternalUser {
        subject,
        username,
        email,
        groups: Some(once),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;
    use crate::auth::oidc::testutil::{Idp, Request, decode_form, serve};
    use crate::sso;

    const BACK: &str = "https://pkg.example.org/c/sso/back";

    /// RFC 7636's own pair (appendix B); states, nonces and verifiers
    /// are 43 URL-safe characters, never twice the same.
    #[test]
    fn pkce_is_rfc_7636_s256() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let (a, b) = (random(), random());
        assert_ne!(a, b);
        for r in [a, b] {
            assert_eq!(r.len(), 43);
            assert!(
                r.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            );
        }
    }

    /// A '+' or an '@' (a client secret's, say) is escaped: a form
    /// reads a bare '+' as a space.
    #[test]
    fn forms_escape_all_but_unreserved() {
        assert_eq!(enc("a+b c@d~e-f_g.h/é"), "a%2Bb%20c%40d~e-f_g.h%2F%C3%A9");
        assert_eq!(form(&[("a b", "1+1"), ("x", "")]), "a%20b=1%2B1&x=");
        let back = decode_form(&form(&[("s", "p+w@x y&z=1")]));
        assert_eq!(back["s"], "p+w@x y&z=1");
    }

    /// GitHub's addresses: github.com's, or an Enterprise Server's
    /// (its API under /api/v3).
    #[test]
    fn github_addresses() {
        let gh = github("");
        assert_eq!(gh.authorize, "https://github.com/login/oauth/authorize");
        assert_eq!(gh.token, "https://github.com/login/oauth/access_token");
        assert_eq!(gh.api, "https://api.github.com");
        let ghe = github(" https://github.example.org/ ");
        assert_eq!(
            ghe,
            Github {
                authorize: "https://github.example.org/login/oauth/authorize".into(),
                token: "https://github.example.org/login/oauth/access_token".into(),
                api: "https://github.example.org/api/v3".into(),
            }
        );
    }

    #[test]
    fn scopes_of_each_kind() {
        let mut cfg = IdpConfig::default();
        assert_eq!(scopes(Kind::Google, &cfg), "openid profile email");
        assert_eq!(scopes(Kind::Gitea, &cfg), "openid profile email groups");
        assert_eq!(scopes(Kind::Github, &cfg), "user:email read:org");
        cfg.scopes = vec!["read_api email".into(), "groups".into()];
        assert_eq!(
            scopes(Kind::Oidc, &cfg),
            "openid profile email read_api groups"
        );
    }

    /// Basic unless the provider names only post; a public client
    /// (no secret) names itself in the form.
    #[test]
    fn client_authentication_as_discovery_says() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(auth(&[], "s"), Ok(Auth::Basic));
        let both = m(&["client_secret_post", "client_secret_basic"]);
        assert_eq!(auth(&both, "s"), Ok(Auth::Basic));
        assert_eq!(auth(&m(&["client_secret_post"]), "s"), Ok(Auth::Post));
        assert_eq!(auth(&m(&["client_secret_basic"]), ""), Ok(Auth::Post));
        let e = auth(&m(&["private_key_jwt"]), "s").unwrap_err();
        assert!(e.contains("private_key_jwt"), "{e}");
    }

    /// https, or http on the loopback; http elsewhere only when the
    /// sign-in allows it, which the refusal says.
    #[test]
    fn addresses_are_https_unless_allowed() {
        assert!(address("https://id.example.org", false, "x").is_ok());
        assert!(address("http://127.0.0.1:8080", false, "x").is_ok());
        let e = address("http://gitea.example.org", false, "the issuer").unwrap_err();
        assert!(e.starts_with("the issuer: http://gitea.example.org"), "{e}");
        assert!(e.contains("only when this sign-in allows it"), "{e}");
        assert!(address("http://gitea.example.org", true, "x").is_ok());
        let e = address("ftp://gitea.example.org", true, "x").unwrap_err();
        assert!(!e.contains("allows it"), "{e}");
    }

    fn cfg(kind: Kind, idp: &Idp) -> IdpConfig {
        IdpConfig {
            client_id: "pkgpod".into(),
            issuer: if kind == Kind::Github {
                String::new()
            } else {
                format!("{}/", idp.url)
            },
            ..Default::default()
        }
    }

    /// A Gitea sign-in from start to finish: the authorization URL
    /// asks for the code flow with PKCE, the state and nonce; the code
    /// is traded with Basic credentials (its discovery document names
    /// no method) and the PKCE verifier; the user and groups come from
    /// the ID token. The code is used once.
    #[tokio::test]
    async fn a_gitea_sign_in() {
        let idp = Idp::new("pkgpod", "s3cret+/=", &[]);
        let cfg = cfg(Kind::Gitea, &idp);
        let s = sso::start(Kind::Gitea, &cfg, false, BACK).await.unwrap();
        let q = decode_form(s.url.split_once('?').unwrap().1);
        assert_eq!(q["state"], s.state);
        assert_eq!(q["nonce"], s.nonce);
        assert_eq!(q["code_challenge"], challenge(&s.verifier));
        assert_eq!(q["redirect_uri"], BACK);
        assert_eq!(q["scope"], "openid profile email groups");
        assert!(s.state != s.nonce && s.nonce != s.verifier);
        let claims = json!({
            "sub": "17", "preferred_username": "hello", "email": "hello@example.org",
            "email_verified": true, "groups": ["acme", "acme:devs", "acme"],
        });
        let code = idp.consent(&s.url, claims, json!({}));
        let finish = |code: String| {
            let (cfg, s) = (cfg.clone(), s.clone());
            async move {
                sso::finish(
                    Kind::Gitea,
                    &cfg,
                    false,
                    "s3cret+/=",
                    &code,
                    &s.verifier,
                    &s.nonce,
                    BACK,
                )
                .await
            }
        };
        let u = finish(code.clone()).await.unwrap();
        assert_eq!(
            u,
            ExternalUser {
                subject: "17".into(),
                username: "hello".into(),
                email: Some("hello@example.org".into()),
                groups: Some(vec!["acme".into(), "acme:devs".into()]),
            }
        );
        assert_eq!(idp.auth_seen(), ["client_secret_basic"]);
        let e = finish(code).await.unwrap_err();
        assert!(
            e.contains("invalid_grant") && e.contains("unknown or used"),
            "{e}"
        );
    }

    /// A provider that names client_secret_post alone is sent the
    /// client's secret in the form; a wrong secret is refused by it.
    #[tokio::test]
    async fn client_secret_post_when_discovery_says_so() {
        let idp = Idp::new("pkgpod", "hello", &["client_secret_post"]);
        let cfg = cfg(Kind::Oidc, &idp);
        for (secret, ok) in [("hello", true), ("other", false)] {
            let s = sso::start(Kind::Oidc, &cfg, false, BACK).await.unwrap();
            let code = idp.consent(&s.url, json!({"sub": "1"}), json!({}));
            let r = sso::finish(
                Kind::Oidc,
                &cfg,
                false,
                secret,
                &code,
                &s.verifier,
                &s.nonce,
                BACK,
            )
            .await;
            match r {
                Ok(u) => assert!(ok && u.groups.is_none() && u.username == "1", "{u:?}"),
                Err(e) => assert!(!ok && e.contains("invalid_client"), "{e}"),
            }
        }
        assert_eq!(
            idp.auth_seen(),
            ["client_secret_post", "client_secret_post"]
        );
    }

    /// What the provider refuses, and ID tokens that are not of this
    /// sign-in: of another nonce or none, for another client, for
    /// several without naming this one as `azp`, expired, of another
    /// issuer, without a time of issue.
    #[tokio::test]
    async fn bad_codes_and_tokens_are_refused() {
        let idp = Idp::new("pkgpod", "hello", &[]);
        let cfg = cfg(Kind::Oidc, &idp);
        let now = pkgpod_base::now();
        let run = |claims: Value, nonce: Option<&'static str>, verifier: Option<&'static str>| {
            let cfg = cfg.clone();
            let idp = &idp;
            async move {
                let s = sso::start(Kind::Oidc, &cfg, false, BACK).await.unwrap();
                let code = idp.consent(&s.url, claims, json!({}));
                let (n, v) = (nonce.unwrap_or(&s.nonce), verifier.unwrap_or(&s.verifier));
                sso::finish(Kind::Oidc, &cfg, false, "hello", &code, v, n, BACK)
                    .await
                    .unwrap_err()
            }
        };
        let sub = |more: Value| {
            let mut c = json!({"sub": "1"});
            c.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            c
        };
        let cases: Vec<(Value, Option<&str>, Option<&str>, &str)> = vec![
            (
                sub(json!({})),
                None,
                Some("not-the-verifier"),
                "not of the challenge",
            ),
            (sub(json!({})), Some("other"), None, "its nonce differs"),
            (sub(json!({"nonce": null})), None, None, "its nonce differs"),
            (
                sub(json!({"aud": "other"})),
                None,
                None,
                "not for the client pkgpod",
            ),
            (
                sub(json!({"aud": ["other", "pkgpod"]})),
                None,
                None,
                "several audiences",
            ),
            (
                sub(json!({"aud": ["other", "pkgpod"], "azp": "other"})),
                None,
                None,
                "was given to other",
            ),
            (
                sub(json!({"exp": now - 3600, "iat": now - 7200})),
                None,
                None,
                "has expired",
            ),
            (
                sub(json!({"iss": "http://127.0.0.1:1"})),
                None,
                None,
                "is of the issuer",
            ),
            (sub(json!({"iat": null})), None, None, "no time of issue"),
            (json!({}), None, None, "no subject"),
        ];
        for (claims, nonce, verifier, why) in cases {
            let e = run(claims.clone(), nonce, verifier).await;
            assert!(e.contains(why), "{claims}: {e}");
        }
        // Several audiences, this one as azp: taken.
        let s = sso::start(Kind::Oidc, &cfg, false, BACK).await.unwrap();
        let c = sub(json!({"aud": ["other", "pkgpod"], "azp": "pkgpod"}));
        let code = idp.consent(&s.url, c, json!({}));
        sso::finish(
            Kind::Oidc,
            &cfg,
            false,
            "hello",
            &code,
            &s.verifier,
            &s.nonce,
            BACK,
        )
        .await
        .unwrap();
    }

    /// Any OpenID provider's groups come from the claim the config
    /// names: in the ID token (GitLab's groups_direct), or else from
    /// userinfo (GitLab's groups), whose subject must be the token's.
    /// None named: none read. An unverified address is not taken.
    #[tokio::test]
    async fn generic_groups_from_the_named_claim() {
        let idp = Idp::new("pkgpod", "hello", &[]);
        let mut cfg = cfg(Kind::Oidc, &idp);
        let run = |cfg: IdpConfig, claims: Value, info: Value| {
            let idp = &idp;
            async move {
                let s = sso::start(Kind::Oidc, &cfg, false, BACK).await.unwrap();
                let code = idp.consent(&s.url, claims, info);
                sso::finish(
                    Kind::Oidc,
                    &cfg,
                    false,
                    "hello",
                    &code,
                    &s.verifier,
                    &s.nonce,
                    BACK,
                )
                .await
            }
        };
        let token = json!({
            "sub": "7", "email": "hello@example.org", "email_verified": false,
            "groups_direct": ["acme/devs"],
        });
        let info = json!({"sub": "7", "groups": ["acme", "acme/devs"]});
        let u = run(cfg.clone(), token.clone(), info.clone()).await.unwrap();
        assert!(u.groups.is_none() && u.email.is_none(), "{u:?}");
        assert_eq!(u.username, "7");
        cfg.groups_claim = "groups_direct".into();
        let u = run(cfg.clone(), token.clone(), info.clone()).await.unwrap();
        assert_eq!(u.groups.unwrap(), ["acme/devs"]);
        cfg.groups_claim = "groups".into();
        let u = run(cfg.clone(), token.clone(), info).await.unwrap();
        assert_eq!(u.groups.unwrap(), ["acme", "acme/devs"]);
        let other = json!({"sub": "8", "groups": ["acme"]});
        let e = run(cfg.clone(), token.clone(), other).await.unwrap_err();
        assert!(e.contains("another subject"), "{e}");
        // Neither has it: no list, which leaves teams as they are; an
        // empty one is a list.
        let u = run(cfg.clone(), token.clone(), json!({"sub": "7"}))
            .await
            .unwrap();
        assert!(u.groups.is_none());
        let u = run(cfg.clone(), token, json!({"sub": "7", "groups": []}))
            .await
            .unwrap();
        assert_eq!(u.groups, Some(vec![]));
        // Lane a (P10e): a claim of no groups' shape is no list read,
        // not an empty one; the ID token's of none, userinfo is asked.
        let bare = json!({"sub": "7"});
        for odd in [json!(7), json!({"a": 1}), json!([{"name": "acme"}])] {
            let info = json!({"sub": "7", "groups": odd});
            let u = run(cfg.clone(), bare.clone(), info).await.unwrap();
            assert!(u.groups.is_none(), "{odd}: {u:?}");
        }
        let token = json!({"sub": "7", "groups": [7]});
        let info = json!({"sub": "7", "groups": ["acme"]});
        let u = run(cfg.clone(), token, info).await.unwrap();
        assert_eq!(u.groups.unwrap(), ["acme"]);
        // Null is no groups (Gitea's user in no organization), so one
        // who left the last group is taken out of the teams it gave.
        let info = json!({"sub": "7", "groups": null});
        let u = run(cfg.clone(), bare.clone(), info).await.unwrap();
        assert_eq!(u.groups, Some(vec![]));
        // An ID token's null reads as no claim there: userinfo is asked.
        let token = json!({"sub": "7", "groups": null});
        let info = json!({"sub": "7", "groups": ["acme"]});
        let u = run(cfg, token, info).await.unwrap();
        assert_eq!(u.groups.unwrap(), ["acme"]);
    }

    /// What a sign-in cannot begin with, before any request.
    #[tokio::test]
    async fn starts_refused_up_front() {
        let mut cfg = IdpConfig {
            client_id: "pkgpod".into(),
            issuer: "http://gitea.example.org".into(),
            ..Default::default()
        };
        let e = sso::start(Kind::Gitea, &cfg, false, BACK)
            .await
            .unwrap_err();
        assert!(e.contains("only when this sign-in allows it"), "{e}");
        let e = sso::start(Kind::Ldap, &cfg, false, BACK).await.unwrap_err();
        assert!(e.contains("password"), "{e}");
        let e = sso::start(Kind::Gitea, &cfg, false, "/c/back")
            .await
            .unwrap_err();
        assert!(e.starts_with("redirect_uri:"), "{e}");
        cfg.issuer.clear();
        let e = sso::start(Kind::Oidc, &cfg, false, BACK).await.unwrap_err();
        assert!(e.contains("issuer"), "{e}");
        cfg.client_id.clear();
        let e = sso::start(Kind::Github, &cfg, false, BACK)
            .await
            .unwrap_err();
        assert!(e.contains("client id"), "{e}");
    }

    /// A discovery document that says it is another issuer's is not
    /// followed.
    #[tokio::test]
    async fn discovery_of_another_issuer_is_refused() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let a2 = asked.clone();
        let url = serve(move |url| {
            let doc = json!({"issuer": "http://127.0.0.1:1", "jwks_uri": format!("{url}/keys")});
            move |req: &Request| {
                a2.lock().unwrap().push(req.target.clone());
                (200, doc.clone())
            }
        });
        let cfg = IdpConfig {
            client_id: "pkgpod".into(),
            issuer: url.clone(),
            ..Default::default()
        };
        let e = sso::start(Kind::Oidc, &cfg, false, BACK).await.unwrap_err();
        assert!(e.contains(&format!("discovery document of {url}")), "{e}");
        // Its keys are not asked for.
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked, ["/.well-known/openid-configuration"]);
    }

    /// What a fake GitHub saw and holds.
    #[derive(Default)]
    struct Hub {
        challenge: String,
        asked: Vec<String>,
        teams_fail: bool,
    }

    /// A fake GitHub Enterprise Server: its token endpoint (which
    /// answers 200 with an error, as GitHub does) and API.
    fn fake_github(hub: Arc<Mutex<Hub>>) -> String {
        serve(move |_| {
            move |req: &Request| {
                let mut h = hub.lock().unwrap();
                h.asked.push(format!("{} {}", req.method, req.target));
                if req.method == "POST" && req.path() == "/login/oauth/access_token" {
                    let f = req.form();
                    let ok = f["client_id"] == "pkgpod"
                        && f["client_secret"] == "hello"
                        && f["code"] == "c0de"
                        && f["redirect_uri"] == BACK
                        && challenge(&f["code_verifier"]) == h.challenge
                        && req.header("accept") == Some("application/json");
                    return if ok {
                        (
                            200,
                            json!({"access_token": "t0ken", "token_type": "bearer", "scope": "read:org,user:email"}),
                        )
                    } else {
                        (
                            200,
                            json!({"error": "bad_verification_code", "error_description": "The code passed is incorrect or expired."}),
                        )
                    };
                }
                if req.header("authorization") != Some("Bearer t0ken")
                    || req.header("x-github-api-version") != Some(GITHUB_API)
                {
                    return (401, json!({"message": "Bad credentials"}));
                }
                let q = req.query();
                let page = q.get("page").map(String::as_str);
                match req.path() {
                    "/api/v3/user" => (200, json!({"id": 4242, "login": "hello", "email": null})),
                    "/api/v3/user/emails" => (
                        200,
                        json!([
                            {"email": "old@example.org", "primary": false, "verified": true},
                            {"email": "hello@example.org", "primary": true, "verified": true},
                        ]),
                    ),
                    "/api/v3/user/orgs" if page == Some("1") => {
                        let orgs: Vec<Value> = (0..PER_PAGE)
                            .map(|i| json!({"login": format!("org{i}")}))
                            .collect();
                        (200, json!(orgs))
                    }
                    "/api/v3/user/orgs" => (200, json!([{"login": "acme"}])),
                    "/api/v3/user/teams" if h.teams_fail => {
                        (500, json!({"message": "Server Error"}))
                    }
                    "/api/v3/user/teams" => (
                        200,
                        json!([{"slug": "devs", "name": "Devs", "organization": {"login": "acme"}}]),
                    ),
                    _ => (404, json!({"message": "Not Found"})),
                }
            }
        })
    }

    /// A GitHub sign-in: no nonce asked; the code traded with the
    /// client's secret and the PKCE verifier; the user from /user, the
    /// verified primary address, organizations and teams (each list
    /// read page after page) as "org" and "org:team". A list that
    /// cannot be read fails the sign-in; so does a code GitHub refuses
    /// (with a 200).
    #[tokio::test]
    async fn a_github_enterprise_sign_in() {
        let hub = Arc::new(Mutex::new(Hub::default()));
        let url = fake_github(hub.clone());
        let cfg = IdpConfig {
            client_id: "pkgpod".into(),
            enterprise_url: url.clone(),
            ..Default::default()
        };
        let s = sso::start(Kind::Github, &cfg, false, BACK).await.unwrap();
        let (at, q) = s.url.split_once('?').unwrap();
        assert_eq!(at, format!("{url}/login/oauth/authorize"));
        let q = decode_form(q);
        assert!(!q.contains_key("nonce"));
        assert_eq!(q["scope"], "user:email read:org");
        assert_eq!(q["code_challenge_method"], "S256");
        hub.lock().unwrap().challenge = q["code_challenge"].clone();
        let finish = |code: &'static str| {
            let (cfg, s) = (cfg.clone(), s.clone());
            async move {
                sso::finish(
                    Kind::Github,
                    &cfg,
                    false,
                    "hello",
                    code,
                    &s.verifier,
                    &s.nonce,
                    BACK,
                )
                .await
            }
        };
        let u = finish("c0de").await.unwrap();
        assert_eq!(u.subject, "4242");
        assert_eq!(u.username, "hello");
        assert_eq!(u.email.as_deref(), Some("hello@example.org"));
        let groups = u.groups.unwrap();
        assert_eq!(groups.len(), PER_PAGE + 2);
        assert_eq!(groups[0], "org0");
        assert_eq!(&groups[PER_PAGE..], ["acme", "acme:devs"]);
        let asked = hub.lock().unwrap().asked.clone();
        assert!(asked.contains(&"GET /api/v3/user/orgs?per_page=100&page=2".to_string()));
        assert!(!asked.iter().any(|a| a.contains("page=3")), "{asked:?}");
        hub.lock().unwrap().teams_fail = true;
        let e = finish("c0de").await.unwrap_err();
        assert!(e.contains("/api/v3/user/teams") && e.contains("500"), "{e}");
        let e = finish("wrong").await.unwrap_err();
        assert!(e.contains("bad_verification_code"), "{e}");
    }
}
