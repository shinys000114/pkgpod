// SPDX-License-Identifier: AGPL-3.0-only

//! Sign-in through another service: an identity provider a server
//! admin sets up (Google, GitHub, Gitea or Forgejo, or any OpenID
//! Connect provider), or an LDAP directory, which takes a password
//! ([`ldap`]).
//!
//! These take the authorization code flow with PKCE (S256), a state
//! and a nonce: [`start`] makes the address the browser is sent to and
//! what to keep until it comes back to `redirect_uri` with a code;
//! [`finish`] trades the code for tokens and says who signed in. An
//! OpenID provider's ID token is checked by the [`Verifier`] (its
//! signature, issuer, audience, nonce and times); GitHub gives none,
//! and the user is read from its API.
//!
//! - Google: the issuer `https://accounts.google.com`; no groups.
//! - Gitea and Forgejo: the issuer the admin gives (its discovery
//!   document at `/.well-known/openid-configuration`); groups from the
//!   `groups` claim (scope `groups`), "org" and "org:team".
//! - Any OpenID provider: its issuer; groups from the claim the
//!   config names ([`IdpConfig::groups_claim`]), in the ID token, or
//!   else in the userinfo answer (whose subject must be the token's).
//!   GitLab: `groups_direct` (in the ID token, the groups the user is
//!   a direct member of) or `groups` (from userinfo).
//! - GitHub: github.com, or a GitHub Enterprise Server
//!   ([`IdpConfig::enterprise_url`]). The user comes from `/user`
//!   (subject: its numeric id; user name: its login), the groups from
//!   `/user/orgs` and `/user/teams` (scope `read:org`), as "org" and
//!   "org:team" (the team's slug), as Gitea names them.
//!
//! A group read that fails fails the sign-in: the groups of a sign-in
//! decide its user's teams ([`map_groups`]), and an empty list would
//! take them away.
//!
//! Addresses are https, or http on the loopback; plain http elsewhere
//! only for a sign-in its admin lets use it (`allow_http`), whose
//! client secret then goes unencrypted.
//!
//! [`start`] and [`finish`] ask through an egress of the default rules
//! (no `egress_proxy`, no `upstream_allow`) and keep the providers'
//! keys here; [`start_with`] and [`finish_with`] take the server's
//! ([`crate::App::egress`]) and a [`Verifier`] of the caller's.

pub mod accounts;
pub mod ldap;
mod oauth;
pub mod store;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use pkgpod_net::Egress;
use serde::{Deserialize, Serialize};

use crate::auth::oidc::Verifier;

/// How a sign-in reaches its provider, as a server admin sets it (the
/// JSON kept with it). Its client secret is kept apart, sealed, and so
/// are whether it may use plain http and how its groups map to teams.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdpConfig {
    /// The client id the provider gave the server.
    pub client_id: String,
    /// The provider's issuer: Gitea and Forgejo, and any OpenID
    /// provider (Google's is fixed).
    pub issuer: String,
    /// A GitHub Enterprise Server's address (`https://github.example.org`);
    /// empty: github.com.
    pub enterprise_url: String,
    /// Scopes asked for besides those of the kind.
    pub scopes: Vec<String>,
    /// Any OpenID provider: the claim its groups are in (empty: none
    /// are read).
    pub groups_claim: String,
    /// An LDAP directory's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ldap: Option<ldap::LdapConfig>,
}

/// The kinds of sign-in (as kept: google, github, gitea, oidc, ldap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Google,
    Github,
    /// Gitea and Forgejo.
    Gitea,
    /// Any OpenID Connect provider.
    Oidc,
    Ldap,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Google,
        Kind::Github,
        Kind::Gitea,
        Kind::Oidc,
        Kind::Ldap,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Google => "google",
            Kind::Github => "github",
            Kind::Gitea => "gitea",
            Kind::Oidc => "oidc",
            Kind::Ldap => "ldap",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// A sign-in begun: the address to send the browser to, and what to
/// keep until it comes back (the state it brings, the nonce its ID
/// token must carry, the PKCE verifier [`finish`] sends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    pub url: String,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}

/// Who signed in, as the provider says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUser {
    /// The provider's id of the user, which does not change.
    pub subject: String,
    /// The user's name there (Google: the address' part before '@').
    pub username: String,
    /// The user's address, unless the provider says it is unverified.
    pub email: Option<String>,
    /// The groups the user is in ("org", "org:team"); none when the
    /// provider gives no list (Google, a provider without the claim),
    /// which leaves its user's teams as they are; an empty list read
    /// takes the user out of the teams a sign-in's rules gave.
    pub groups: Option<Vec<String>>,
}

/// The issuers' keys and discovery documents [`start`] and [`finish`]
/// keep.
static KEYS: LazyLock<Verifier> = LazyLock::new(Verifier::default);

/// The egress [`start`] and [`finish`] ask through.
fn egress() -> Egress {
    Egress::new(pkgpod_net::Allow::default(), None)
}

/// Begins a sign-in of `kind`, whose browser is to come back to
/// `redirect_uri`, through the default egress ([`start_with`]).
pub async fn start(
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    redirect_uri: &str,
) -> Result<Start, String> {
    start_with(&egress(), &KEYS, kind, cfg, allow_http, redirect_uri).await
}

/// Begins a sign-in of `kind`, asking through `egress` and `keys`.
pub async fn start_with(
    egress: &Egress,
    keys: &Verifier,
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    redirect_uri: &str,
) -> Result<Start, String> {
    oauth::start(egress, keys, kind, cfg, allow_http, redirect_uri).await
}

/// Ends a sign-in [`start`] began: trades `code` (the browser brought
/// it to `redirect_uri`) for who signed in, with the `verifier` and
/// `nonce` kept, through the default egress ([`finish_with`]).
#[allow(clippy::too_many_arguments)]
pub async fn finish(
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    client_secret: &str,
    code: &str,
    verifier: &str,
    nonce: &str,
    redirect_uri: &str,
) -> Result<ExternalUser, String> {
    let e = egress();
    let at = oauth::Return {
        code,
        verifier,
        nonce,
        redirect_uri,
    };
    oauth::finish(&e, &KEYS, kind, cfg, allow_http, client_secret, &at).await
}

/// [`finish`], asking through `egress` and `keys`.
#[allow(clippy::too_many_arguments)]
pub async fn finish_with(
    egress: &Egress,
    keys: &Verifier,
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    client_secret: &str,
    code: &str,
    verifier: &str,
    nonce: &str,
    redirect_uri: &str,
) -> Result<ExternalUser, String> {
    let at = oauth::Return {
        code,
        verifier,
        nonce,
        redirect_uri,
    };
    oauth::finish(egress, keys, kind, cfg, allow_http, client_secret, &at).await
}

/// The teams a user of `groups` is in by a sign-in's `rules` (pattern,
/// team id, role; `*` in a pattern matches any run of characters,
/// letters as they are written): each team once, by its id, with the
/// higher role of the rules that match (admin over member).
pub fn map_groups(rules: &[(String, i64, String)], groups: &[String]) -> Vec<(i64, String)> {
    let rank = |r: &str| u8::from(r == "admin");
    let mut teams: BTreeMap<i64, String> = BTreeMap::new();
    for (pat, team, role) in rules {
        if !groups.iter().any(|g| crate::auth::oidc::glob(pat, g)) {
            continue;
        }
        let had = teams.entry(*team).or_insert_with(|| role.clone());
        if rank(role) > rank(had) {
            *had = role.clone();
        }
    }
    teams.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_are_kept_by_name() {
        for k in Kind::ALL {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
            let j = serde_json::to_string(&k).unwrap();
            assert_eq!(j, format!("\"{}\"", k.as_str()));
        }
        assert_eq!(Kind::parse("Google"), None);
        assert_eq!(Kind::parse("saml"), None);
    }

    /// The config is plain JSON, every field optional; one it does not
    /// know is refused.
    #[test]
    fn configs_read_as_written() {
        let c: IdpConfig =
            serde_json::from_str(r#"{"client_id": "hello", "issuer": "https://id.example.org"}"#)
                .unwrap();
        assert_eq!(c.client_id, "hello");
        assert!(c.scopes.is_empty() && c.groups_claim.is_empty());
        let back: IdpConfig = serde_json::from_value(serde_json::to_value(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        assert!(serde_json::from_str::<IdpConfig>(r#"{"client_secret": "x"}"#).is_err());
        // An LDAP sign-in's settings are in their own object, left out
        // of the others'.
        assert!(serde_json::to_value(&c).unwrap().get("ldap").is_none());
        let l: IdpConfig = serde_json::from_str(
            r#"{"ldap": {"url": "ldaps://ldap.example.org", "user_dn": "uid={user},dc=example,dc=org"}}"#,
        )
        .unwrap();
        assert_eq!(l.ldap.unwrap().url, "ldaps://ldap.example.org");
        assert!(serde_json::from_str::<IdpConfig>(r#"{"ldap": {"password": "x"}}"#).is_err());
    }

    /// A team comes once, with the higher role of the rules matching
    /// any group; patterns match all of a group, letters as written.
    #[test]
    fn groups_map_to_teams() {
        let rules = |r: &[(&str, i64, &str)]| -> Vec<(String, i64, String)> {
            r.iter()
                .map(|(p, t, role)| (p.to_string(), *t, role.to_string()))
                .collect()
        };
        let groups: Vec<String> = ["acme", "acme:devs", "acme:ops", "other:devs"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let r = rules(&[
            ("acme:*", 1, "member"),
            ("acme:ops", 1, "admin"),
            ("acme", 2, "member"),
            ("*:devs", 3, "member"),
            ("Acme", 4, "admin"),
            ("acme:dev", 5, "member"),
            ("hello", 6, "admin"),
        ]);
        let want = vec![
            (1, "admin".to_string()),
            (2, "member".to_string()),
            (3, "member".to_string()),
        ];
        assert_eq!(map_groups(&r, &groups), want);
        // The higher role whatever the rules' order.
        let r = rules(&[("acme:ops", 1, "admin"), ("acme:*", 1, "member")]);
        assert_eq!(map_groups(&r, &groups), vec![(1, "admin".to_string())]);
        assert!(map_groups(&r, &[]).is_empty());
    }
}
