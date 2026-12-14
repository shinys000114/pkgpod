// SPDX-License-Identifier: AGPL-3.0-only

//! `pkgpod signin`: sign-in integrations (server admins), their group
//! rules.

use clap::Subcommand;
use reqwest::Method;
use serde_json::{Map, Value, json};

use super::{Ctx, s, table, when};
use crate::client::{CliError, enc};
use crate::term;

/// `pkgpod signin list|show|create|set|delete|group`.
#[derive(Subcommand)]
pub enum SigninCmd {
    /// The sign-in integrations, none's secret.
    List,
    /// One integration: its settings, where its provider sends people
    /// back to, whether its secret is set.
    Show { name: String },
    /// Create an integration. Google and GitHub need the client id and
    /// secret the provider gave (asked for, or --secret-stdin), Gitea
    /// and Forgejo (gitea) their issuer too, any OpenID provider (oidc)
    /// its issuer; console_url must be set first. An LDAP directory
    /// (ldap) takes its settings by --config ldap.KEY=VALUE.
    ///
    /// pkgpod signin create corp --kind gitea --client-id pkgpod --issuer https://git.example.org
    ///
    /// pkgpod signin create dir --kind ldap --config ldap.url=ldaps://ldap.example.org
    ///   --config 'ldap.user_dn=uid={user},ou=people,dc=example,dc=org'
    Create {
        name: String,
        /// google, github, gitea (Gitea and Forgejo), oidc or ldap.
        #[arg(long, value_parser = ["google", "github", "gitea", "oidc", "ldap"])]
        kind: String,
        #[command(flatten)]
        set: Settings,
        /// No secret: a public client of an OpenID provider, an LDAP
        /// directory bound to as each user.
        #[arg(long, conflicts_with = "secret_stdin")]
        no_secret: bool,
        /// Read the secret from stdin.
        #[arg(long)]
        secret_stdin: bool,
    },
    /// Change an integration: what is given, the rest as it is.
    Set {
        name: String,
        #[command(flatten)]
        set: Settings,
        /// Set a new secret (asked for on the terminal).
        #[arg(long)]
        secret: bool,
        /// Set a new secret, read from stdin.
        #[arg(long, conflicts_with = "secret")]
        secret_stdin: bool,
        /// Remove its secret.
        #[arg(long, conflicts_with_all = ["secret", "secret_stdin"])]
        no_secret: bool,
        /// Offered and taken (true), or not (false).
        #[arg(long)]
        enabled: Option<bool>,
    },
    /// Delete an integration: its users' linked accounts go, and the
    /// team members its group rules added (shown and asked first).
    Delete {
        name: String,
        #[command(flatten)]
        yes: super::Yes,
    },
    /// An integration's group rules: list them, set them all, delete
    /// them all.
    #[command(subcommand)]
    Group(GroupCmd),
}

/// `pkgpod signin group list|set|delete`.
#[derive(Subcommand)]
pub enum GroupCmd {
    /// An integration's group rules.
    List { name: String },
    /// Set an integration's group rules, in place of all it had: members
    /// of the outside groups PATTERN matches (* any run of characters)
    /// are put in TEAM, as its admins with :admin.
    ///
    /// pkgpod signin group set corp 'acme:devs=devs' 'acme:ops=ops:admin'
    Set {
        name: String,
        #[arg(required = true, value_name = "PATTERN=TEAM[:admin]")]
        rules: Vec<String>,
    },
    /// Delete every group rule of an integration.
    Delete {
        name: String,
        #[command(flatten)]
        yes: super::Yes,
    },
}

/// What `add` and `set` set.
#[derive(clap::Args)]
pub struct Settings {
    /// The client id the provider gave.
    #[arg(long)]
    client_id: Option<String>,
    /// The provider's issuer (Gitea, Forgejo, any OpenID provider).
    #[arg(long)]
    issuer: Option<String>,
    /// A GitHub Enterprise Server's address.
    #[arg(long)]
    enterprise_url: Option<String>,
    /// An OpenID provider's claim of groups (GitLab: groups_direct).
    #[arg(long)]
    groups_claim: Option<String>,
    /// Any setting of its config: KEY=VALUE, ldap.KEY=VALUE for an LDAP
    /// directory's (true, false and numbers as they are); KEY= takes it
    /// out.
    #[arg(long = "config", value_name = "KEY=VALUE")]
    config: Vec<String>,
    /// One who signs in there first, with no account linked, is made a
    /// user (true), or not (false).
    #[arg(long)]
    auto_signup: Option<bool>,
    /// Its addresses may be plain http: its secret then crosses the
    /// network unencrypted.
    #[arg(long)]
    allow_http: Option<bool>,
}

impl Settings {
    /// The config these say, as a JSON merge patch.
    fn config(&self) -> Result<Value, CliError> {
        let mut m = Map::new();
        for (k, v) in [
            ("client_id", &self.client_id),
            ("issuer", &self.issuer),
            ("enterprise_url", &self.enterprise_url),
            ("groups_claim", &self.groups_claim),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
        let mut v = Value::Object(m);
        for kv in &self.config {
            let (k, val) = kv
                .split_once('=')
                .ok_or_else(|| CliError::usage(format!("--config {kv:?}: KEY=VALUE")))?;
            let val = match val {
                "" => Value::Null,
                "true" | "false" => json!(val == "true"),
                n if n.parse::<u64>().is_ok() => json!(n.parse::<u64>().unwrap_or(0)),
                t => json!(t),
            };
            match k.split_once('.') {
                Some((outer, inner)) => {
                    let o = v
                        .as_object_mut()
                        .expect("an object")
                        .entry(outer)
                        .or_insert_with(|| json!({}));
                    if !o.is_object() {
                        *o = json!({});
                    }
                    o[inner] = val;
                }
                None => v[k] = val,
            }
        }
        Ok(v)
    }
}

/// `v` (a config patch) with its null members taken out: what a new
/// integration is sent.
fn without_nulls(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .filter(|(_, x)| !x.is_null())
                .map(|(k, x)| (k, without_nulls(x)))
                .collect(),
        ),
        v => v,
    }
}

fn read_secret(stdin: bool, name: &str, what: &str) -> Result<String, CliError> {
    if stdin {
        term::read_stdin_line().map_err(|e| CliError::other(format!("reading the {what}: {e}")))
    } else {
        term::secret(&format!("The {what} of {name}: "), "--secret-stdin", what)
    }
}

/// What a secret of `kind` is called.
fn secret_word(kind: &str) -> &'static str {
    if kind == "ldap" {
        "service account's password"
    } else {
        "client secret"
    }
}

fn show(v: &Value) {
    println!("{} ({})", s(&v["name"]), s(&v["kind"]));
    let yn = |b: &Value| if b == &json!(true) { "yes" } else { "no" };
    println!("  enabled: {}", yn(&v["enabled"]));
    println!("  auto sign-up: {}", yn(&v["auto_signup"]));
    if v["allow_http"] == json!(true) {
        println!("  plain http: allowed");
    }
    println!(
        "  secret: {}",
        if v["secret_set"] == json!(true) {
            "set"
        } else {
            "not set"
        }
    );
    if let Some(r) = v["redirect_uri"].as_str() {
        println!("  redirect URI: {r}");
    }
    let mut lines = Vec::new();
    config_lines(&v["config"], "", &mut lines);
    for l in lines {
        println!("  {l}");
    }
    println!("  group rules: {}", v["rules"].as_u64().unwrap_or(0));
    for w in v["warnings"].as_array().into_iter().flatten() {
        eprintln!("warning: {}", s(w));
    }
}

/// `config`'s members that are set, as KEY: VALUE lines.
fn config_lines(config: &Value, at: &str, out: &mut Vec<String>) {
    for (k, x) in config.as_object().into_iter().flatten() {
        match x {
            Value::Object(_) => config_lines(x, &format!("{at}{k}."), out),
            Value::String(t) if t.is_empty() => {}
            Value::Array(a) if a.is_empty() => {}
            Value::Bool(false) => {}
            Value::Number(n) if n.as_u64() == Some(0) => {}
            Value::String(t) => out.push(format!("{at}{k}: {t}")),
            x => out.push(format!("{at}{k}: {x}")),
        }
    }
}

pub(super) fn run(x: &Ctx, cmd: SigninCmd) -> Result<(), CliError> {
    let c = &x.c;
    let at = |name: &str| format!("/api/v1/signin/{}", enc(name));
    match cmd {
        SigninCmd::List => {
            let v = c.get("/api/v1/signin")?;
            x.rows("", |r| s(&r["name"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "NAME".into(),
                    "KIND".into(),
                    "ENABLED".into(),
                    "AUTO SIGN-UP".into(),
                    "SECRET".into(),
                    "RULES".into(),
                    "CREATED".into(),
                ]];
                for i in v.as_array().into_iter().flatten() {
                    let yn = |b: &Value| if b == &json!(true) { "yes" } else { "no" };
                    rows.push(vec![
                        s(&i["name"]),
                        s(&i["kind"]),
                        yn(&i["enabled"]).into(),
                        yn(&i["auto_signup"]).into(),
                        if i["secret_set"] == json!(true) {
                            "set".into()
                        } else {
                            "-".into()
                        },
                        i["rules"].as_u64().unwrap_or(0).to_string(),
                        when(i["created"].as_i64()),
                    ]);
                }
                table(rows);
            });
        }
        SigninCmd::Show { name } => {
            let v = c.get(&at(&name))?;
            x.print(&v, show);
        }
        SigninCmd::Create {
            name,
            kind,
            set,
            no_secret,
            secret_stdin,
        } => {
            let config = without_nulls(set.config()?);
            // Refused before the secret is asked for: a name of an
            // integration there is.
            if c.get("/api/v1/signin")?
                .as_array()
                .into_iter()
                .flatten()
                .any(|i| i["name"] == json!(name))
            {
                return Err(CliError::other(format!(
                    "there is a sign-in integration {name}"
                )));
            }
            let needs = kind != "ldap" || config["ldap"]["bind_dn"].is_string();
            let secret = if no_secret || (!needs && !secret_stdin) {
                None
            } else {
                Some(read_secret(secret_stdin, &name, secret_word(&kind))?)
            };
            let mut body = json!({"name": name, "kind": kind, "config": config});
            if let Some(sec) = secret {
                body["secret"] = json!(sec);
            }
            for (k, v) in [
                ("auto_signup", set.auto_signup),
                ("allow_http", set.allow_http),
            ] {
                if let Some(v) = v {
                    body[k] = json!(v);
                }
            }
            let v = c.post("/api/v1/signin", &body)?;
            x.print(&v, show);
        }
        SigninCmd::Set {
            name,
            set,
            secret,
            secret_stdin,
            no_secret,
            enabled,
        } => {
            let config = set.config()?;
            let mut body = json!({});
            if config.as_object().is_some_and(|m| !m.is_empty()) {
                body["config"] = config;
            }
            for (k, v) in [
                ("auto_signup", set.auto_signup),
                ("allow_http", set.allow_http),
                ("enabled", enabled),
            ] {
                if let Some(v) = v {
                    body[k] = json!(v);
                }
            }
            if no_secret {
                body["secret"] = json!("");
            } else if secret || secret_stdin {
                let kind = c.get(&at(&name))?["kind"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                body["secret"] = json!(read_secret(secret_stdin, &name, secret_word(&kind))?);
            }
            if body.as_object().is_some_and(|m| m.is_empty()) {
                return Err(CliError::usage(
                    "nothing to change: give a setting, --enabled, or a secret",
                ));
            }
            let v = c.send(Method::PATCH, &at(&name), &body)?;
            x.print(&v, show);
        }
        SigninCmd::Delete { name, yes } => {
            let r = crate::confirm::send(
                c,
                Method::DELETE,
                &at(&name),
                &Value::Null,
                yes.yes,
                &format!("Delete sign-in integration {name}?"),
                "not deleted",
            )?;
            let text = format!("sign-in integration {name} deleted");
            x.done(&r, json!({"deleted": name}), &text);
        }
        SigninCmd::Group(g) => {
            let (name, rules) = match g {
                GroupCmd::List { name } => (name, None),
                GroupCmd::Set { name, rules } => (name, Some(rules)),
                GroupCmd::Delete { name, yes } => {
                    let q = format!("Delete every group rule of {name}?");
                    term::ask(yes.yes, &q, "not deleted")?;
                    (name, Some(Vec::new()))
                }
            };
            let path = format!("{}/groups", at(&name));
            let listing = rules.is_none();
            let v = if let Some(rules) = rules {
                let mut list = Vec::new();
                for r in &rules {
                    let (pattern, team) = r
                        .rsplit_once('=')
                        .ok_or_else(|| CliError::usage(format!("{r:?}: PATTERN=TEAM[:admin]")))?;
                    let (team, role) = match team.split_once(':') {
                        Some((t, "admin")) => (t, "admin"),
                        Some((t, "member")) => (t, "member"),
                        Some(_) => {
                            return Err(CliError::usage(format!(
                                "{r:?}: the role after the team is admin or member"
                            )));
                        }
                        None => (team, "member"),
                    };
                    list.push(json!({"pattern": pattern, "team": team, "role": role}));
                }
                c.send(Method::PUT, &path, &json!(list))?
            } else {
                c.get(&path)?
            };
            let human = |v: &Value| {
                let list = v.as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    println!("{name}: no group rules");
                    return;
                }
                let mut rows = vec![vec!["PATTERN".into(), "TEAM".into(), "ROLE".into()]];
                for r in list {
                    rows.push(vec![s(&r["pattern"]), s(&r["team"]), s(&r["role"])]);
                }
                table(rows);
            };
            match listing {
                true => x.rows("", |r| s(&r["pattern"])).print(&v, human),
                false => x.print(&v, human),
            }
        }
    }
    Ok(())
}

/// `pkgpod user identity list [USER]`, `pkgpod user identity delete ID
/// [--user USER]`.
pub(super) fn identities(
    x: &Ctx,
    name: Option<String>,
    unlink: Option<i64>,
) -> Result<(), CliError> {
    let at = match &name {
        Some(n) => format!("/api/v1/users/{}/identities", enc(n)),
        None => "/api/v1/me/identities".to_string(),
    };
    let who = name.as_deref().unwrap_or("you");
    if let Some(id) = unlink {
        let v =
            x.c.send(Method::DELETE, &format!("{at}/{id}"), &Value::Null)?;
        let Some(name) = &name else {
            let text = format!("linked account {id} of {who} unlinked");
            x.done(&v, json!({"unlinked": id}), &text);
            return Ok(());
        };
        // Lane a (P10e): a server admin's unlink says when it left the
        // user no way to sign in, as `user set` does (a warning).
        x.print(&v, |v| {
            println!("linked account {id} of {name} unlinked");
            if v["no_way_in"] == true {
                println!(
                    "warning: {name} has no way to sign in: no password, and no linked \
                     account; give it a password (pkgpod user set {name} --password), then \
                     it links its accounts again"
                );
            }
        });
        return Ok(());
    }
    let v = x.c.get(&at)?;
    x.rows("", |r| s(&r["id"])).print(&v, |v| {
        let list = v.as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            println!("{who}: no linked accounts");
            return;
        }
        let mut rows = vec![vec![
            "ID".into(),
            "INTEGRATION".into(),
            "ACCOUNT".into(),
            "LINKED".into(),
            "LAST USED".into(),
        ]];
        for i in list {
            rows.push(vec![
                i["id"].to_string(),
                s(&i["integration"]),
                i["username"]
                    .as_str()
                    .unwrap_or(&s(&i["subject"]))
                    .to_string(),
                when(i["created"].as_i64()),
                when(i["used"].as_i64()),
            ]);
        }
        table(rows);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Flags and --config KEY=VALUE make one merge patch: values typed,
    /// dotted keys within their object, an empty value a removal.
    #[test]
    fn settings_make_a_config_patch() {
        let set = Settings {
            client_id: Some("hello".into()),
            issuer: None,
            enterprise_url: None,
            groups_claim: None,
            config: vec![
                "ldap.url=ldaps://ldap.example.org".into(),
                "ldap.plain=true".into(),
                "ldap.timeout=5".into(),
                "scopes=".into(),
            ],
            auto_signup: None,
            allow_http: None,
        };
        let v = set.config().unwrap();
        assert_eq!(
            v,
            json!({"client_id": "hello", "scopes": null,
                   "ldap": {"url": "ldaps://ldap.example.org", "plain": true, "timeout": 5}})
        );
        assert_eq!(
            without_nulls(v),
            json!({"client_id": "hello",
                   "ldap": {"url": "ldaps://ldap.example.org", "plain": true, "timeout": 5}})
        );
    }
}
