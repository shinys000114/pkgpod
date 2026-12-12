// SPDX-License-Identifier: AGPL-3.0-only

//! The sign-in integrations a server admin sets (`idps`) and their
//! group rules (`idp_group_rules`), as the API reads and changes them.
//!
//! An integration of an outside provider (Google, GitHub, Gitea or
//! Forgejo, any OpenID provider) sends people back to
//! `<console_url>/login/sso/<name>/callback`, made of the server
//! setting `console_url` alone (never of a request's Host or
//! X-Forwarded-* headers): it is refused until that is set. Its
//! addresses are https, or http on the loopback; plain http elsewhere
//! only with `allow_http`, which says its client secret then crosses
//! the network unencrypted. An LDAP integration's directory is its
//! `ldap` settings' ([`super::ldap`]).
//!
//! Its client secret (or LDAP service password) is kept sealed with the
//! server's key, bound to its row, and never answered: an answer says
//! whether it is set. Nothing here reaches the provider: what is set is
//! checked as it is written. Lane y (P10d): a change of where the
//! provider is (its issuer, a GitHub Enterprise address, a directory's
//! url) takes the secret again, which is not sent to a new address
//! unasked; its linked accounts stay, which the answer warns of: right
//! only if the new address is the same provider's.
//!
//! Changes are audited, of kind `signin`.

use pkgpod_base::db::Db;
use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{IdpConfig, Kind};
use crate::auth::seal::Bound;
use crate::{App, Error, Result};

/// A sign-in integration as kept.
#[derive(Debug, Clone)]
pub struct Integration {
    pub id: i64,
    pub name: String,
    pub kind: Kind,
    pub config: IdpConfig,
    /// Its client secret or service password, sealed.
    pub secret: Option<Vec<u8>>,
    pub auto_signup: bool,
    pub allow_http: bool,
    pub enabled: bool,
    pub created: i64,
}

impl Integration {
    /// Whether it signs people in at an outside provider's pages (not
    /// with a password, as LDAP does).
    pub fn oauth(&self) -> bool {
        self.kind != Kind::Ldap
    }

    /// Where its provider sends people back to, with `console` the
    /// server's `console_url`.
    pub fn redirect_uri(&self, console: &str) -> String {
        format!(
            "{}/login/sso/{}/callback",
            console.trim_end_matches('/'),
            self.name
        )
    }

    /// Its secret, opened; none when none is set.
    pub fn secret(&self, app: &App) -> Result<Option<String>> {
        let Some(sealed) = &self.secret else {
            return Ok(None);
        };
        let plain = app.open_for(Bound::Idp(self.id), sealed)?;
        String::from_utf8(plain)
            .map(Some)
            .map_err(|_| Error::Invalid(format!("{}: its secret is not text", self.name)))
    }

    /// As the API answers it: never its secret, only whether it is set.
    pub fn view(&self, console: Option<&str>, rules: usize) -> Value {
        json!({
            "name": self.name,
            "kind": self.kind,
            "config": self.config,
            "secret_set": self.secret.is_some(),
            "auto_signup": self.auto_signup,
            "allow_http": self.allow_http,
            "enabled": self.enabled,
            "created": self.created,
            "redirect_uri": console.filter(|_| self.oauth()).map(|c| self.redirect_uri(c)),
            "rules": rules,
        })
    }
}

const COLS: &str = "id, name, kind, config, secret, auto_signup, allow_http, enabled, created";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Integration> {
    let bad = |i: usize, e: String| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, e.into())
    };
    let kind: String = r.get(2)?;
    let config: String = r.get(3)?;
    Ok(Integration {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: Kind::parse(&kind).ok_or_else(|| bad(2, format!("kind {kind:?}")))?,
        config: serde_json::from_str(&config).map_err(|e| bad(3, e.to_string()))?,
        secret: r.get(4)?,
        auto_signup: r.get(5)?,
        allow_http: r.get(6)?,
        enabled: r.get(7)?,
        created: r.get(8)?,
    })
}

/// Every integration, by name.
pub fn all(db: &Db) -> Result<Vec<Integration>> {
    Ok(db.read(|c| {
        c.prepare(&format!("SELECT {COLS} FROM idps ORDER BY name"))?
            .query_map([], row)?
            .collect()
    })?)
}

/// The integration of `name`.
pub fn named(db: &Db, name: &str) -> Result<Integration> {
    db.read(|c| {
        c.query_row(
            &format!("SELECT {COLS} FROM idps WHERE name = ?1"),
            [name],
            row,
        )
        .optional()
    })?
    .ok_or_else(|| Error::NotFound(format!("no sign-in integration {name}")))
}

/// Writes an audit row of kind `kind` (a sign-in integration's change
/// is of kind `signin`, a linked account's of kind `user`, a team's
/// member of kind `team`); logged when the database does not take it.
pub fn audit(db: &Db, actor: &str, action: &str, kind: &str, target: &str, detail: &str) {
    let wrote = db.write(|tx| {
        crate::auth::audit::append(tx, now(), actor, action, kind, target, None, detail)
    });
    if let Err(e) = wrote {
        tracing::warn!("not in the audit log: {actor} {action} {target}: {detail} ({e})");
    }
}

/// `patch` merged into `base` as a JSON merge patch (RFC 7396): an
/// object's members replaced one by one, objects within merged, null
/// taking a member out.
fn merged(base: &Value, patch: &Value) -> Value {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            let mut out = b.clone();
            for (k, v) in p {
                if v.is_null() {
                    out.remove(k);
                } else {
                    let m = merged(out.get(k).unwrap_or(&Value::Null), v);
                    out.insert(k.clone(), m);
                }
            }
            Value::Object(out)
        }
        (_, p) => p.clone(),
    }
}

/// `url`, an address of a provider (`what` it is), checked as a sign-in
/// asks it to be: https, or http on the loopback, or with `allow_http`
/// any http. Nothing is resolved.
fn address(url: &str, allow_http: bool, what: &str) -> Result<()> {
    use crate::auth::oidc::named;
    match named(url, allow_http) {
        Ok(_) => Ok(()),
        Err(e) if !allow_http && named(url, true).is_ok() => Err(Error::field(
            "config",
            format!(
                "{what}: {e}; plain http elsewhere only with allow_http, and the client secret \
                 then crosses the network unencrypted"
            ),
        )),
        Err(e) => Err(Error::field("config", format!("{what}: {e}"))),
    }
}

/// What a sign-in of `kind` with `cfg` needs, checked before it is
/// kept: refused when it could not work; else the warnings it is kept
/// with. `secret`: whether it has a client secret (or LDAP service
/// password); `console`: the server's `console_url`.
pub fn check(
    name: &str,
    kind: Kind,
    cfg: &IdpConfig,
    allow_http: bool,
    secret: bool,
    console: Option<&str>,
) -> Result<Vec<String>> {
    if kind == Kind::Ldap {
        let l = cfg.ldap.as_ref().ok_or_else(|| {
            Error::field(
                "config",
                "an LDAP sign-in's settings go in config.ldap: its url, and a user_dn template \
                 or a bind_dn that searches",
            )
        })?;
        if allow_http {
            return Err(Error::field(
                "allow_http",
                "allow_http is for a provider's web addresses: a directory on the loopback takes \
                 plain LDAP with config.ldap.plain",
            ));
        }
        super::ldap::check(l, secret).map_err(|e| Error::field("config", e))?;
        return Ok(Vec::new());
    }
    if cfg.ldap.is_some() {
        return Err(Error::field(
            "config",
            "config.ldap is for an LDAP sign-in alone",
        ));
    }
    let Some(console) = console else {
        return Err(Error::Invalid(format!(
            "set console_url first: the provider sends people back to \
             <console_url>/login/sso/{name}/callback, made of it alone"
        )));
    };
    crate::ops::cli_dl::check_console_url(console)?;
    if cfg.client_id.trim().is_empty() {
        return Err(Error::field(
            "config",
            "config.client_id: the client id the provider gave",
        ));
    }
    let issuer = cfg.issuer.trim();
    match kind {
        Kind::Google | Kind::Github if !issuer.is_empty() => {
            return Err(Error::field(
                "config",
                format!(
                    "config.issuer: {}'s addresses are known; leave it out",
                    kind.as_str()
                ),
            ));
        }
        Kind::Gitea | Kind::Oidc if issuer.is_empty() => {
            return Err(Error::field(
                "config",
                "config.issuer: the provider's address (its discovery document is at \
                 <issuer>/.well-known/openid-configuration)",
            ));
        }
        Kind::Gitea | Kind::Oidc => address(issuer, allow_http, "config.issuer")?,
        _ => {}
    }
    let enterprise = cfg.enterprise_url.trim();
    if !enterprise.is_empty() {
        if kind != Kind::Github {
            return Err(Error::field(
                "config",
                "config.enterprise_url is for a GitHub sign-in alone",
            ));
        }
        address(enterprise, allow_http, "config.enterprise_url")?;
    }
    if !cfg.groups_claim.trim().is_empty() && kind != Kind::Oidc {
        return Err(Error::field(
            "config",
            "config.groups_claim is for a generic OpenID sign-in (Gitea and Forgejo name theirs \
             groups; Google gives none; GitHub's come from its API)",
        ));
    }
    if !secret && kind != Kind::Oidc {
        return Err(Error::field(
            "secret",
            "the client secret the provider gave with the client id",
        ));
    }
    let mut warn = Vec::new();
    if allow_http {
        warn.push(format!(
            "allow_http: {name}'s addresses may be plain http, and its client secret and the \
             codes it trades then cross the network unencrypted"
        ));
    }
    Ok(warn)
}

/// A new integration, as the API takes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    pub name: String,
    pub kind: Kind,
    #[serde(default)]
    pub config: IdpConfig,
    /// Its client secret or service password (written only).
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub auto_signup: bool,
    #[serde(default)]
    pub allow_http: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// A change of an integration, as the API takes it: what is left out
/// stays.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    /// Merged into its config (RFC 7396: null takes a member out).
    #[serde(default)]
    pub config: Option<Value>,
    /// A new secret; empty: none.
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub auto_signup: Option<bool>,
    #[serde(default)]
    pub allow_http: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `s` as kept: none when empty.
fn secret_of(s: Option<String>) -> Option<String> {
    s.filter(|s| !s.is_empty())
}

/// Adds an integration by `actor` (a server admin): it, and the
/// warnings it was kept with.
pub fn create(app: &App, actor: &str, n: New) -> Result<(Integration, Vec<String>)> {
    let name = n.name.trim().to_string();
    crate::auth::check_user_name(&name).map_err(|e| Error::field("name", e))?;
    let secret = secret_of(n.secret);
    let console = crate::ops::cli_dl::console_url(app);
    let warn = check(
        &name,
        n.kind,
        &n.config,
        n.allow_http,
        secret.is_some(),
        console.as_deref(),
    )?;
    let config = serde_json::to_string(&n.config).expect("a config is JSON");
    let id = app.db.write(|tx| {
        let id: Option<i64> = tx
            .query_row(
                "INSERT INTO idps (name, kind, config, auto_signup, allow_http, enabled, created)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (name) DO NOTHING RETURNING id",
                params![
                    name,
                    n.kind.as_str(),
                    config,
                    n.auto_signup,
                    n.allow_http,
                    n.enabled,
                    now()
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Err(Error::Conflict(format!(
                "there is a sign-in integration {name}"
            )));
        };
        if let Some(s) = &secret {
            let sealed = app.seal_for(Bound::Idp(id), s.as_bytes())?;
            tx.execute(
                "UPDATE idps SET secret = ?1 WHERE id = ?2",
                params![sealed, id],
            )?;
        }
        Ok(id)
    })?;
    let detail = format!(
        "{}{}{}{}",
        n.kind.as_str(),
        if n.auto_signup { ", auto sign-up" } else { "" },
        if n.allow_http { ", plain http" } else { "" },
        if n.enabled { "" } else { ", disabled" },
    );
    audit(&app.db, actor, "signin", "signin", &name, &detail);
    let i = by_id(&app.db, id)?;
    Ok((i, warn))
}

fn by_id(db: &Db, id: i64) -> Result<Integration> {
    Ok(db.read(|c| c.query_row(&format!("SELECT {COLS} FROM idps WHERE id = ?1"), [id], row))?)
}

/// Changes integration `name` by `actor`: it, and the warnings it is
/// kept with.
pub fn change(app: &App, actor: &str, name: &str, p: Patch) -> Result<(Integration, Vec<String>)> {
    let i = named(&app.db, name)?;
    let config = match &p.config {
        None => i.config.clone(),
        Some(patch) if patch.is_object() => {
            let base = serde_json::to_value(&i.config).expect("a config is JSON");
            serde_json::from_value(merged(&base, patch))
                .map_err(|e| Error::field("config", format!("config: {e}")))?
        }
        Some(_) => return Err(Error::field("config", "config: an object")),
    };
    let allow_http = p.allow_http.unwrap_or(i.allow_http);
    let moved = moved(&i.config, &config);
    if !moved.is_empty() && i.secret.is_some() && p.secret.is_none() {
        return Err(Error::field(
            "secret",
            format!(
                "{} changes where {name} is: give its secret again with it (pkgpod signin set \
                 {name} --secret); the one kept is not sent to a new address",
                moved.join(" and ")
            ),
        ));
    }
    let has_secret = match &p.secret {
        None => i.secret.is_some(),
        Some(s) => !s.is_empty(),
    };
    let console = crate::ops::cli_dl::console_url(app);
    let mut warn = check(
        name,
        i.kind,
        &config,
        allow_http,
        has_secret,
        console.as_deref(),
    )?;
    if !moved.is_empty() {
        let linked: i64 = app.db.read(|c| {
            c.query_row(
                "SELECT count(*) FROM identities WHERE idp = ?1",
                [i.id],
                |r| r.get(0),
            )
        })?;
        if linked > 0 {
            let n = match linked {
                1 => format!("1 linked account of {name} stays"),
                n => format!("{n} linked accounts of {name} stay"),
            };
            warn.push(format!(
                "{n} linked. That is right only if the new address is the same provider; for \
                 another provider, remove {name} and add it again, so that nobody there signs \
                 in as someone here."
            ));
        }
    }
    let mut said = Vec::new();
    if config != i.config {
        said.push("config".to_string());
    }
    let sealed = match &p.secret {
        None => i.secret.clone(),
        Some(s) => {
            said.push(
                if s.is_empty() {
                    "secret removed"
                } else {
                    "secret"
                }
                .to_string(),
            );
            secret_of(Some(s.clone()))
                .map(|s| app.seal_for(Bound::Idp(i.id), s.as_bytes()))
                .transpose()?
        }
    };
    let flag = |v: Option<bool>, was: bool, on: &str, off: &str, said: &mut Vec<String>| {
        let now = v.unwrap_or(was);
        if now != was {
            said.push(if now { on } else { off }.to_string());
        }
        now
    };
    let auto_signup = flag(
        p.auto_signup,
        i.auto_signup,
        "auto sign-up",
        "no auto sign-up",
        &mut said,
    );
    flag(
        p.allow_http,
        i.allow_http,
        "plain http",
        "https only",
        &mut said,
    );
    let enabled = flag(p.enabled, i.enabled, "enabled", "disabled", &mut said);
    let text = serde_json::to_string(&config).expect("a config is JSON");
    app.db.write(|tx| {
        tx.execute(
            "UPDATE idps SET config = ?1, secret = ?2, auto_signup = ?3, allow_http = ?4,
                    enabled = ?5
             WHERE id = ?6",
            params![text, sealed, auto_signup, allow_http, enabled, i.id],
        )
    })?;
    if !said.is_empty() {
        audit(&app.db, actor, "signin", "signin", name, &said.join(", "));
    }
    Ok((by_id(&app.db, i.id)?, warn))
}

/// Which of where the provider is `new` changes from `old`: its issuer,
/// its GitHub Enterprise address, its directory's url.
fn moved(old: &IdpConfig, new: &IdpConfig) -> Vec<&'static str> {
    let url = |c: &IdpConfig| c.ldap.as_ref().map(|l| l.url.trim().to_string());
    let mut out = Vec::new();
    if old.issuer.trim() != new.issuer.trim() {
        out.push("config.issuer");
    }
    if old.enterprise_url.trim() != new.enterprise_url.trim() {
        out.push("config.enterprise_url");
    }
    if url(old) != url(new) {
        out.push("config.ldap.url");
    }
    out
}

/// Removes integration `name` by `actor`: its linked accounts and its
/// group rules go with it, and so do the team members its rules put in
/// teams.
pub fn remove(app: &App, actor: &str, name: &str) -> Result<()> {
    let gone = app
        .db
        .write(|tx| tx.execute("DELETE FROM idps WHERE name = ?1", [name]))?;
    if gone == 0 {
        return Err(Error::NotFound(format!("no sign-in integration {name}")));
    }
    audit(&app.db, actor, "signin remove", "signin", name, "");
    Ok(())
}

/// A group rule: members of the outside groups `pattern` matches (`*`
/// any run of characters) are put in team `team` as `role`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub pattern: String,
    pub team: String,
    #[serde(default = "member")]
    pub role: String,
}

fn member() -> String {
    "member".into()
}

/// The longest pattern a rule takes.
const MAX_PATTERN: usize = 256;

/// The group rules of integration `idp` (its id), in order, with each
/// team's id.
pub fn rules_of(db: &Db, idp: i64) -> Result<Vec<(Rule, i64)>> {
    Ok(db.read(|c| {
        c.prepare(
            "SELECT r.pattern, t.name, r.role, t.id FROM idp_group_rules r
             JOIN teams t ON t.id = r.team WHERE r.idp = ?1 ORDER BY r.id",
        )?
        .query_map([idp], |r| {
            Ok((
                Rule {
                    pattern: r.get(0)?,
                    team: r.get(1)?,
                    role: r.get(2)?,
                },
                r.get(3)?,
            ))
        })?
        .collect()
    })?)
}

/// How many group rules each integration has, by id.
pub fn rule_counts(db: &Db) -> Result<std::collections::HashMap<i64, usize>> {
    Ok(db.read(|c| {
        c.prepare("SELECT idp, count(*) FROM idp_group_rules GROUP BY idp")?
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as usize)))?
            .collect()
    })?)
}

/// Sets the group rules of integration `name` by `actor`, in place of
/// those it had: they, as kept.
pub fn set_rules(app: &App, actor: &str, name: &str, rules: Vec<Rule>) -> Result<Vec<Rule>> {
    let i = named(&app.db, name)?;
    for (n, r) in rules.iter().enumerate() {
        let at = |why: &str| Error::field("rules", format!("rule {}: {why}", n + 1));
        if r.pattern.trim().is_empty() || r.pattern.len() > MAX_PATTERN {
            return Err(at(&format!(
                "a group pattern of 1 to {MAX_PATTERN} characters"
            )));
        }
        if !matches!(r.role.as_str(), "member" | "admin") {
            return Err(at(&format!("role {:?}: member or admin", r.role)));
        }
    }
    app.db.write(|tx| {
        tx.execute("DELETE FROM idp_group_rules WHERE idp = ?1", [i.id])?;
        for r in &rules {
            let team: Option<i64> = tx
                .query_row("SELECT id FROM teams WHERE name = ?1", [&r.team], |x| {
                    x.get(0)
                })
                .optional()?;
            let team = team.ok_or_else(|| Error::NotFound(format!("no team {}", r.team)))?;
            tx.execute(
                "INSERT INTO idp_group_rules (idp, pattern, team, role) VALUES (?1, ?2, ?3, ?4)",
                params![i.id, r.pattern.trim(), team, r.role],
            )?;
        }
        Ok::<_, Error>(())
    })?;
    let said: Vec<String> = rules
        .iter()
        .map(|r| format!("{}={}:{}", r.pattern.trim(), r.team, r.role))
        .collect();
    let detail = if said.is_empty() {
        "none".to_string()
    } else {
        said.join(" ")
    };
    audit(&app.db, actor, "signin groups", "signin", name, &detail);
    Ok(rules_of(&app.db, i.id)?.into_iter().map(|x| x.0).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lane y (P10d): a change of where the provider is takes the
    /// secret again, and warns that the linked accounts stay; another
    /// change keeps the secret it has.
    #[test]
    fn a_new_address_takes_the_secret_again() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let cfg = |j: Value| serde_json::from_value::<IdpConfig>(j).unwrap();
        let dir = New {
            name: "dir".into(),
            kind: Kind::Ldap,
            config: cfg(json!({"ldap": {"url": "ldaps://ldap.example.org",
                                        "bind_dn": "cn=svc", "base": "dc=example,dc=org"}})),
            secret: Some("svc-secret".into()),
            auto_signup: false,
            allow_http: false,
            enabled: true,
        };
        create(&app, "admin", dir).unwrap();
        let patch = |config: Value, secret: Option<&str>| Patch {
            config: Some(config),
            secret: secret.map(String::from),
            ..Default::default()
        };
        let to = |url: &str| json!({"ldap": {"url": url}});
        let e = change(
            &app,
            "admin",
            "dir",
            patch(to("ldaps://ldap.acme.example"), None),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("config.ldap.url") && e.contains("--secret"),
            "{e}"
        );
        let i = named(&app.db, "dir").unwrap();
        assert_eq!(i.config.ldap.unwrap().url, "ldaps://ldap.example.org");
        // Another setting keeps the secret.
        let base = json!({"ldap": {"base": "ou=people,dc=example,dc=org"}});
        let (i, w) = change(&app, "admin", "dir", patch(base, None)).unwrap();
        assert!(i.secret.is_some() && w.is_empty(), "{w:?}");
        // Given again: changed, with nobody linked to warn of.
        let (_, w) = change(
            &app,
            "admin",
            "dir",
            patch(to("ldaps://ldap2.example.org"), Some("s2")),
        )
        .unwrap();
        assert!(w.is_empty(), "{w:?}");
        app.auth
            .create_user("hello", "hello-password", false)
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO identities (user, idp, subject, created)
                     SELECT u.id, i.id, 'uid=hello', 0 FROM users u, idps i
                     WHERE u.name = 'hello' AND i.name = 'dir'",
                    [],
                )
            })
            .unwrap();
        let (_, w) = change(
            &app,
            "admin",
            "dir",
            patch(to("ldaps://ldap3.example.org"), Some("s3")),
        )
        .unwrap();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].starts_with("1 linked account of dir stays linked.")
                && w[0].contains("only if the new address is the same provider;"),
            "{w:?}"
        );
        // An issuer the same.
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO settings (name, value) VALUES ('console_url', 'https://pkg.example.org')",
                    [],
                )
            })
            .unwrap();
        let corp = New {
            name: "corp".into(),
            kind: Kind::Gitea,
            config: cfg(json!({"client_id": "hello", "issuer": "https://git.example.org"})),
            secret: Some("client-secret".into()),
            auto_signup: false,
            allow_http: false,
            enabled: true,
        };
        create(&app, "admin", corp).unwrap();
        let away = json!({"issuer": "https://git.acme.example"});
        let e = change(&app, "admin", "corp", patch(away.clone(), None))
            .unwrap_err()
            .to_string();
        assert!(e.contains("config.issuer"), "{e}");
        assert!(change(&app, "admin", "corp", patch(away, Some("other-secret"))).is_ok());
    }

    #[test]
    fn merge_patches_replace_merge_and_remove() {
        let base = json!({"client_id": "a", "scopes": ["x"], "ldap": {"url": "u", "plain": true}});
        let p = json!({"client_id": "b", "scopes": null, "ldap": {"plain": null, "base": "dc=x"}});
        assert_eq!(
            merged(&base, &p),
            json!({"client_id": "b", "ldap": {"url": "u", "base": "dc=x"}})
        );
    }

    /// What a sign-in needs is checked as it is set, nothing resolved:
    /// a console address for a provider's, its client's id and secret,
    /// its issuer where it has one, https unless allow_http (which is
    /// warned of), an LDAP directory's settings.
    #[test]
    fn integrations_are_checked_as_set() {
        let console = Some("https://pkg.example.org");
        let cfg = |j: Value| serde_json::from_value::<IdpConfig>(j).unwrap();
        let gitea = cfg(json!({"client_id": "hello", "issuer": "https://git.example.org"}));
        let ok =
            |k, c: &IdpConfig, http, secret, console| check("corp", k, c, http, secret, console);
        assert_eq!(
            ok(Kind::Gitea, &gitea, false, true, console).unwrap(),
            Vec::<String>::new()
        );
        let e = ok(Kind::Gitea, &gitea, false, true, None)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("set console_url first") && e.contains("/login/sso/corp/callback"),
            "{e}"
        );
        let e = ok(Kind::Gitea, &gitea, false, false, console)
            .unwrap_err()
            .to_string();
        assert!(e.contains("client secret"), "{e}");
        assert!(ok(Kind::Oidc, &gitea, false, false, console).is_ok());
        let plain = cfg(json!({"client_id": "hello", "issuer": "http://git.example.org"}));
        let e = ok(Kind::Gitea, &plain, false, true, console)
            .unwrap_err()
            .to_string();
        assert!(e.contains("allow_http") && e.contains("unencrypted"), "{e}");
        let w = ok(Kind::Gitea, &plain, true, true, console).unwrap();
        assert!(w[0].contains("unencrypted"), "{w:?}");
        let looped = cfg(json!({"client_id": "hello", "issuer": "http://127.0.0.1:9"}));
        assert!(ok(Kind::Oidc, &looped, false, false, console).is_ok());
        let e = ok(Kind::Google, &gitea, false, true, console)
            .unwrap_err()
            .to_string();
        assert!(e.contains("leave it out"), "{e}");
        let google = cfg(json!({"client_id": "hello"}));
        assert!(ok(Kind::Google, &google, false, true, console).is_ok());
        assert!(ok(Kind::Gitea, &google, false, true, console).is_err());
        let ldap = cfg(json!({"ldap": {"url": "ldaps://ldap.example.org",
                                       "user_dn": "uid={user},dc=example,dc=org"}}));
        assert!(ok(Kind::Ldap, &ldap, false, false, None).is_ok());
        assert!(ok(Kind::Ldap, &ldap, true, false, None).is_err());
        assert!(ok(Kind::Ldap, &google, false, false, None).is_err());
        assert!(ok(Kind::Gitea, &ldap, false, true, console).is_err());
        let svc = cfg(
            json!({"ldap": {"url": "ldaps://ldap.example.org", "bind_dn": "cn=svc",
                                      "base": "dc=example,dc=org"}}),
        );
        let e = ok(Kind::Ldap, &svc, false, false, None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("password"), "{e}");
        assert!(ok(Kind::Ldap, &svc, false, true, None).is_ok());
    }
}
