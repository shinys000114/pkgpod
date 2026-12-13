// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P10c): Server → Sign-in. Who must give a second step
//! (`two_factor`, with who has not set one up), the services people sign
//! in with ([`crate::sso::store`]: added, changed, turned off, removed
//! as the 428 asks) and the teams their groups put them in, device
//! login, tokens deleted unused (`token_idle_days`, with what would go
//! tonight), and the reverse proxies trusted (with where this request
//! came from). Each change goes through the API's handler.

use super::*;
use crate::ops::settings::{self, Change, Val};
use crate::sso::store;

/// A service people sign in with, as its row says it.
pub struct IntRow {
    pub name: String,
    pub kind: &'static str,
    /// Its issuer, Enterprise address or directory.
    pub at: String,
    pub linked: String,
    pub rules: String,
    pub signup: &'static str,
    pub on: bool,
    /// Change…'s drawer, filled (data-fill).
    pub change: String,
}

/// A kind of service, as Add a service offers it.
pub struct KindTile {
    pub value: &'static str,
    pub words: &'static str,
    pub about: &'static str,
}

const KINDS: [KindTile; 5] = [
    KindTile {
        value: "github",
        words: "GitHub",
        about: "github.com, or your own GitHub Enterprise",
    },
    KindTile {
        value: "google",
        words: "Google",
        about: "Google accounts; no groups",
    },
    KindTile {
        value: "gitea",
        words: "Gitea or Forgejo",
        about: "Your own server",
    },
    KindTile {
        value: "oidc",
        words: "OpenID Connect",
        about: "Keycloak, GitLab, Authentik and others",
    },
    KindTile {
        value: "ldap",
        words: "LDAP",
        about: "A directory's passwords, in the login form",
    },
];

fn kind_words(k: crate::sso::Kind) -> &'static str {
    KINDS
        .iter()
        .find(|t| t.value == k.as_str())
        .map_or("", |t| t.words)
}

#[derive(Template)]
#[template(path = "server_signin.html")]
pub(crate) struct SigninPage {
    pub(crate) s: Shell,
    pub(crate) tab: &'static str,
    pub(crate) data_dir: String,
    pub(crate) management: String,
    pub(crate) console_url: String,
    /// off, admins, everyone.
    pub(crate) two_factor: String,
    pub(crate) two_preview: String,
    pub(crate) rows: Vec<IntRow>,
    pub(crate) kinds: &'static [KindTile],
    /// Add a service's drawer, emptied (data-fill).
    pub(crate) add: String,
    /// The start of a service's address to send people back to.
    pub(crate) back_to: String,
    pub(crate) rules: String,
    pub(crate) device: bool,
    pub(crate) idle_days: i64,
    pub(crate) idle_preview: String,
    pub(crate) proxies: String,
    pub(crate) proxy_line: String,
}

pub(crate) async fn server_signin(State(app): St, v: Viewer, req: Request) -> Response {
    let s = v.shell("server").await;
    page(s, signin_page(app, v, req).await)
}

async fn signin_page(app: Arc<App>, v: Viewer, req: Request) -> Result<Response> {
    app.require_admin(&v.caller)?;
    let peer = crate::auth::lockout::peer_of(req.extensions());
    let proxy_line = proxy_line(&app, peer, req.headers());
    let two_factor = settings::TWO_FACTOR
        .text(&app.db)
        .unwrap_or_else(|| "off".into());
    let two_preview = two_words(&app, &v, &two_factor).await;
    let idle_days = settings::TOKEN_IDLE_DAYS.count(&app.db);
    let idle_preview = idle_words(&app, &v, idle_days).await;
    let app2 = app.clone();
    let (rows, first) = api::blocking(&app, move |_| int_rows(&app2)).await?;
    let rules = rules_part(&app, &first, String::new()).await;
    let console_url = crate::ops::cli_dl::console_url(&app).unwrap_or_default();
    Ok(render(&SigninPage {
        s: v.shell("server").await,
        tab: "signin",
        data_dir: app.cfg.data_dir.display().to_string(),
        management: app.cfg.listen.clone(),
        two_factor,
        two_preview,
        rows,
        kinds: &KINDS,
        add: fill_of(None),
        back_to: format!("{}/login/sso/", console_url.trim_end_matches('/')),
        console_url,
        rules,
        device: settings::DEVICE_LOGIN.flag(&app.db),
        idle_days,
        idle_preview,
        proxies: settings::TRUSTED_PROXIES
            .text(&app.db)
            .unwrap_or_default()
            .replace(',', ", "),
        proxy_line,
    }))
}

/// The integrations' rows, and the first one's name (whose rules are
/// shown first). Blocking.
fn int_rows(app: &App) -> Result<(Vec<IntRow>, String)> {
    let all = store::all(&app.db)?;
    let rules = store::rule_counts(&app.db)?;
    let linked: HashMap<i64, u64> = app.db.read(|c| {
        c.prepare("SELECT idp, count(*) FROM identities GROUP BY idp")?
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?
            .collect::<rusqlite::Result<_>>()
    })?;
    let count = crate::destroy::count;
    let rows = all
        .iter()
        .map(|i| IntRow {
            name: i.name.clone(),
            kind: kind_words(i.kind),
            at: match (&i.config.ldap, i.kind) {
                (Some(l), _) => l.url.clone(),
                (None, crate::sso::Kind::Github) => i.config.enterprise_url.clone(),
                _ => i.config.issuer.clone(),
            },
            linked: match linked.get(&i.id).copied().unwrap_or(0) {
                0 => "Nobody yet".into(),
                n => count(n, "account", "accounts"),
            },
            rules: match rules.get(&i.id).copied().unwrap_or(0) {
                0 => String::new(),
                n => count(n as u64, "group rule", "group rules"),
            },
            signup: match i.auto_signup {
                true => "Get an account at their first sign-in",
                false => "Need an account here first",
            },
            on: i.enabled,
            change: fill_of(Some(i)),
        })
        .collect();
    let first = all.first().map(|i| i.name.clone()).unwrap_or_default();
    Ok((rows, first))
}

/// The drawer's fields for `i` (Change…), or empty (Add a service).
fn fill_of(i: Option<&store::Integration>) -> String {
    let on = |b: bool| if b { "on" } else { "" };
    let Some(i) = i else {
        return json!({
            "for": "add", "mode": "add", "kind": "oidc", "name": "", "client_id": "",
            "secret": "", "issuer": "", "enterprise_url": "", "groups_claim": "",
            "allow_http": "", "auto_signup": "", "ldap_url": "", "ldap_find": "dn",
            "ldap_user_dn": "", "ldap_bind_dn": "", "ldap_base": "", "ldap_filter": "",
            "ldap_group_attr": "", "ldap_group_filter": "", "has_secret": "",
        })
        .to_string();
    };
    let l = i.config.ldap.clone().unwrap_or_default();
    json!({
        "for": "change", "mode": "change", "kind": i.kind.as_str(), "name": i.name,
        "client_id": i.config.client_id, "secret": "", "issuer": i.config.issuer,
        "enterprise_url": i.config.enterprise_url, "groups_claim": i.config.groups_claim,
        "allow_http": on(i.allow_http), "auto_signup": on(i.auto_signup),
        "ldap_url": l.url,
        "ldap_find": if l.bind_dn.is_empty() { "dn" } else { "search" },
        "ldap_user_dn": l.user_dn, "ldap_bind_dn": l.bind_dn, "ldap_base": l.base,
        "ldap_filter": l.filter, "ldap_group_attr": l.group_attr,
        "ldap_group_filter": l.group_filter,
        "has_secret": if i.secret.is_some() {
            "Set: leave empty to keep it, unless you change where the service is."
        } else {
            ""
        },
    })
    .to_string()
}

// ---- where this request came from ----

/// Where the request at `peer` with `h` came from, as the setting
/// `trusted_proxies` reads it.
fn proxy_line(app: &App, peer: Option<std::net::IpAddr>, h: &HeaderMap) -> String {
    let Some(peer) = peer.map(|p| p.to_canonical()) else {
        return String::new();
    };
    let trusted = app.auth.trusted_proxies();
    let forwarded: Vec<&str> = h
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let told = forwarded.join(", ");
    if trusted.is_empty() {
        return match told.is_empty() {
            true => format!(
                "This page came straight from {peer}: no proxy is trusted, and none said who you are."
            ),
            false => format!(
                "This page came through {peer}, which is not trusted: its X-Forwarded-For ({told}) is not taken, so failed logins are counted by person alone."
            ),
        };
    }
    let client = crate::auth::lockout::client_addr(&trusted, Some(peer), h);
    match (trusted.holds(peer), told.is_empty()) {
        (true, _) => {
            format!("This page came through {peer}, which is trusted: you are at {client}.")
        }
        (false, true) => format!("This page came straight from {peer}: you are at {client}."),
        (false, false) => format!(
            "This page came through {peer}, which is not trusted: its X-Forwarded-For ({told}) is not taken, and you are at {client}."
        ),
    }
}

// ---- previews ----

#[derive(Deserialize)]
pub(crate) struct TwoQ {
    #[serde(default)]
    two_factor: String,
}

/// Who `value` of `two_factor` asks to set a second step up, in words.
async fn two_words(app: &Arc<App>, v: &Viewer, value: &str) -> String {
    let q = serde_json::from_value(json!({ "value": value })).expect("a query");
    let users = match api::two_step::two_factor_preview(State(app.clone()), v.who(), Query(q)).await
    {
        Ok(Json(r)) => r["users"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str().map(String::from))
            .collect::<Vec<_>>(),
        Err(e) => return e.to_string(),
    };
    let names = names_of(&users);
    match (value, users.len()) {
        ("off", _) => "Nobody is asked. Those who have it on keep it.".into(),
        ("admins", 0) => "Every server admin has set one up.".into(),
        ("admins", 1) => format!("1 server admin has not set one up: {names}."),
        ("admins", n) => format!("{n} server admins have not set one up: {names}."),
        (_, 0) => "Everyone who signs in with a password has set one up.".into(),
        (_, 1) => format!("1 person has not set one up: {names}."),
        (_, n) => format!("{n} people have not set one up: {names}."),
    }
}

/// Up to ten names, the others counted.
fn names_of(all: &[String]) -> String {
    let mut out = all.iter().take(10).cloned().collect::<Vec<_>>().join(", ");
    if all.len() > 10 {
        out.push_str(&format!(" and {} more", all.len() - 10));
    }
    out
}

pub(crate) async fn two_preview(State(app): St, v: Viewer, Query(q): Query<TwoQ>) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let value = match q.two_factor.trim() {
        "" => settings::TWO_FACTOR
            .text(&app.db)
            .unwrap_or_else(|| "off".into()),
        t => t.to_ascii_lowercase(),
    };
    preview(two_words(&app, &v, &value).await)
}

#[derive(Deserialize)]
pub(crate) struct IdleQ {
    #[serde(default)]
    token_idle_days: String,
}

/// What `token_idle_days` at `days` would delete tonight, in words.
async fn idle_words(app: &Arc<App>, v: &Viewer, days: i64) -> String {
    if days == 0 {
        return "Off: tokens are kept however long nobody uses them.".into();
    }
    let q = serde_json::from_value(json!({ "days": days })).expect("a query");
    let list = match api::access::token_idle_preview(State(app.clone()), v.who(), Query(q)).await {
        Ok(Json(r)) => r["tokens"].as_array().cloned().unwrap_or_default(),
        Err(e) => return e.to_string(),
    };
    let now = pkgpod_base::now();
    let words: Vec<String> = list
        .iter()
        .map(|t| {
            let used = match t["used"].as_i64() {
                Some(u) => format!("last used {}", ago(u, now)),
                None => "never used".into(),
            };
            format!(
                "{} ({}, {used})",
                t["name"].as_str().unwrap_or(""),
                t["user"].as_str().unwrap_or("")
            )
        })
        .collect();
    let with = crate::destroy::count(days as u64, "day", "days");
    match words.len() {
        0 => format!("With {with}, no token would go tonight."),
        1 => format!(
            "With {with}, 1 token would go tonight: {}.",
            names_of(&words)
        ),
        n => format!(
            "With {with}, {n} tokens would go tonight: {}.",
            names_of(&words)
        ),
    }
}

pub(crate) async fn idle_preview(State(app): St, v: Viewer, Query(q): Query<IdleQ>) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let days = match q.token_idle_days.trim() {
        "" => settings::TOKEN_IDLE_DAYS.count(&app.db),
        t => match t.parse::<i64>() {
            Ok(d) if (0..=3650).contains(&d) => d,
            _ => return preview("Days: 0 (never) to 3650.".into()),
        },
    };
    preview(idle_words(&app, &v, days).await)
}

/// A preview's line.
fn preview(text: String) -> Response {
    Html(format!(
        "<p class=\"preview\">{}</p>",
        askama::filters::escape(&text, askama::filters::Html)
            .map(|e| e.to_string())
            .unwrap_or_default()
    ))
    .into_response()
}

// ---- the settings ----

/// Two-step sign-in, Devices, Unused tokens and Reverse proxies: each
/// form sends its own field (Devices: `_device`, its box ticked or not).
pub(crate) async fn signin_settings(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let has = |k: &str| form.iter().any(|(n, _)| n == k);
    let mut req = Change(Vec::new());
    let mut said = Vec::new();
    if has("two_factor") {
        let t = form_get(&form, "two_factor").trim().to_ascii_lowercase();
        said.push(match t.as_str() {
            "admins" => "two-step sign-in is asked of server admins",
            "everyone" => "two-step sign-in is asked of everyone who signs in with a password",
            _ => "two-step sign-in is asked of nobody",
        });
        req.0.push((&settings::TWO_FACTOR, Val::Text(t)));
    }
    if has("_device") {
        let on = has("device_login");
        said.push(match on {
            true => "devices may log in with a code",
            false => "devices log in with a token pasted in",
        });
        req.0.push((&settings::DEVICE_LOGIN, Val::Flag(on)));
    }
    if has("token_idle_days") {
        let Ok(d) = form_get(&form, "token_idle_days").trim().parse::<i64>() else {
            return msg(false, "Days: a whole number, 0 for never.");
        };
        said.push(match d {
            0 => "tokens are kept however long unused",
            _ => "tokens unused that long are deleted each night",
        });
        req.0.push((&settings::TOKEN_IDLE_DAYS, Val::Count(d)));
    }
    if has("trusted_proxies") {
        let items = form_get(&form, "trusted_proxies")
            .split([',', ' ', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        said.push("the trusted proxies");
        req.0.push((&settings::TRUSTED_PROXIES, Val::Items(items)));
    }
    if req.0.is_empty() {
        return msg(false, "Nothing to save.");
    }
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    match api::settings_patch(State(app), v.who(), Query(q), Json(req)).await {
        Ok(_) => super::states::done_again(&format!("Saved: {}.", said.join("; "))),
        Err(e @ Error::ConfirmRequired { .. }) => {
            super::confirm::or_err(e, "/c/signin/settings", &form, "Save")
        }
        Err(e) => err_part(e),
    }
}

// ---- the services ----

/// The config Add a service and Change… send, of kind `kind`.
fn config_of(form: &[(String, String)], kind: crate::sso::Kind) -> Value {
    let f = |k: &str| form_get(form, k).trim().to_string();
    if kind == crate::sso::Kind::Ldap {
        let search = f("ldap_find") == "search";
        return json!({ "ldap": {
            "url": f("ldap_url"),
            "user_dn": if search { String::new() } else { f("ldap_user_dn") },
            "bind_dn": if search { f("ldap_bind_dn") } else { String::new() },
            "base": f("ldap_base"),
            "filter": f("ldap_filter"),
            "group_attr": f("ldap_group_attr"),
            "group_filter": f("ldap_group_filter"),
        }});
    }
    json!({
        "client_id": f("client_id"),
        "issuer": f("issuer"),
        "enterprise_url": f("enterprise_url"),
        "groups_claim": f("groups_claim"),
    })
}

/// Add a service.
pub(crate) async fn signin_add(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let Some(kind) = crate::sso::Kind::parse(form_get(&form, "kind")) else {
        return msg(false, "Pick the kind of service.");
    };
    let name = form_get(&form, "name").trim().to_string();
    let config = match serde_json::from_value(config_of(&form, kind)) {
        Ok(c) => c,
        Err(e) => return msg(false, e.to_string()),
    };
    let secret = form_get(&form, "secret").to_string();
    let n = store::New {
        name: name.clone(),
        kind,
        config,
        secret: (!secret.is_empty()).then_some(secret),
        auto_signup: !form_get(&form, "auto_signup").is_empty(),
        allow_http: !form_get(&form, "allow_http").is_empty(),
        enabled: true,
    };
    match api::signin::signin_create(State(app), v.who(), Json(n)).await {
        Ok((_, Json(r))) => super::states::done_again(&added_words(&name, kind, &r)),
        Err(e) => err_part(e),
    }
}

fn added_words(name: &str, kind: crate::sso::Kind, r: &Value) -> String {
    let mut t = match kind {
        crate::sso::Kind::Ldap => {
            format!("Added {name}. Its people sign in with its passwords in the login form.")
        }
        _ => format!("Added {name}. The login page offers it now."),
    };
    for w in r["warnings"].as_array().into_iter().flatten() {
        t.push(' ');
        t.push_str(w.as_str().unwrap_or(""));
    }
    t
}

/// Change… (the drawer, `mode=change`), or Turn off / Turn on alone
/// (`enabled`).
pub(crate) async fn signin_change(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let has = |k: &str| form.iter().any(|(n, _)| n == k);
    let enabled = has("enabled").then(|| form_get(&form, "enabled") == "true");
    let mut p = store::Patch {
        config: None,
        secret: None,
        auto_signup: None,
        allow_http: None,
        enabled,
    };
    if form_get(&form, "mode") == "change" {
        let app2 = app.clone();
        let n2 = name.clone();
        let kind = match api::blocking(&app, move |_| Ok(store::named(&app2.db, &n2)?.kind)).await {
            Ok(k) => k,
            Err(e) => return err_part(e),
        };
        p.config = Some(config_of(&form, kind));
        // Empty: the secret it has is kept.
        let secret = form_get(&form, "secret");
        p.secret = (!secret.is_empty()).then(|| secret.to_string());
        p.auto_signup = Some(has("auto_signup"));
        if kind != crate::sso::Kind::Ldap {
            p.allow_http = Some(has("allow_http"));
        }
    }
    let said = match enabled {
        Some(true) => format!("Turned {name} on. The login page offers it again."),
        Some(false) => format!("Turned {name} off. Links and team places stay."),
        None => format!("Changed {name}."),
    };
    match api::signin::signin_patch(State(app), v.who(), Path(name), Json(p)).await {
        // Lane y (P10d): what the change warns of (linked accounts kept
        // at a new address), said with it.
        Ok(Json(r)) => {
            let mut said = said;
            for w in r["warnings"].as_array().into_iter().flatten() {
                said.push(' ');
                said.push_str(w.as_str().unwrap_or(""));
            }
            super::states::done_again(&said)
        }
        Err(e) => err_part(e),
    }
}

/// Remove…: asked first where it unlinks anyone or takes a team place
/// (with Turn off instead), at once where it does neither.
pub(crate) async fn signin_remove(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    let at = format!("/c/signin/{}/delete", crate::serving::percent_encode(&name));
    match api::signin::signin_delete(State(app), v.who(), Path(name.clone()), Query(q)).await {
        Ok(_) => super::states::done_again(&format!("Removed {name}.")),
        Err(e) => super::confirm::or_err(e, &at, &form, "Remove"),
    }
}

// ---- teams from groups ----

/// A group rule as its row says it.
pub struct RuleRow {
    pub pattern: String,
    pub team: String,
    pub role: &'static str,
    /// Who it put in the team now.
    pub now: String,
}

/// Lane a (P10e): a team the service's rules put people in, which no
/// rule of it gives any more, and who is still there by them: taken out
/// at their next sign-in through it that reads their groups.
pub struct LeftRow {
    pub team: String,
    pub now: String,
}

#[derive(Template)]
#[template(path = "server_signin_rules.html")]
struct RulesPart {
    /// The service shown (empty: there is none).
    name: String,
    names: Vec<String>,
    rows: Vec<RuleRow>,
    /// The places of rules removed since ([`LeftRow`]).
    left: Vec<LeftRow>,
    teams: Vec<String>,
    /// A refusal of the last change.
    said: String,
}

/// The group rules of service `name` (the first one's where empty),
/// drawn, `said` over them.
async fn rules_part(app: &Arc<App>, name: &str, said: String) -> String {
    let (app2, name) = (app.clone(), name.to_string());
    let part = api::blocking(app, move |_| {
        let app = &app2;
        let names: Vec<String> = store::all(&app.db)?.into_iter().map(|i| i.name).collect();
        let name = match name.is_empty() {
            true => names.first().cloned().unwrap_or_default(),
            false => name,
        };
        let mut rows = Vec::new();
        let mut left: Vec<(String, Vec<String>)> = Vec::new();
        if !name.is_empty() {
            let i = store::named(&app.db, &name)?;
            let rules = store::rules_of(&app.db, i.id)?;
            let places: Vec<(i64, String, String)> = app.db.read(|c| {
                c.prepare(
                    "SELECT m.team, t.name, u.name FROM team_members m
                     JOIN teams t ON t.id = m.team JOIN users u ON u.id = m.user
                     WHERE m.source = ?1 ORDER BY t.name, u.name",
                )?
                .query_map([i.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()
            })?;
            for (team, team_name, user) in places {
                if rules.iter().any(|(_, t)| *t == team) {
                    continue;
                }
                match left.last_mut() {
                    Some((t, who)) if *t == team_name => who.push(user),
                    _ => left.push((team_name, vec![user])),
                }
            }
            for (r, team) in rules {
                let now: Vec<String> = app.db.read(|c| {
                    c.prepare(
                        "SELECT u.name FROM team_members m JOIN users u ON u.id = m.user
                         WHERE m.team = ?1 AND m.source = ?2 ORDER BY u.name",
                    )?
                    .query_map([team, i.id], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()
                })?;
                rows.push(RuleRow {
                    pattern: r.pattern,
                    team: r.team,
                    role: if r.role == "admin" { "Admin" } else { "Member" },
                    now: match now.is_empty() {
                        true => "nobody yet".into(),
                        false => names_of(&now),
                    },
                });
            }
        }
        Ok(RulesPart {
            name,
            names,
            rows,
            left: left
                .into_iter()
                .map(|(team, who)| LeftRow {
                    team,
                    now: names_of(&who),
                })
                .collect(),
            teams: app.auth.teams()?.into_iter().map(|t| t.name).collect(),
            said,
        })
    })
    .await;
    match part {
        Ok(p) => p.render().unwrap_or_default(),
        Err(e) => format!(
            "<p class=\"error\">{}</p>",
            askama::filters::escape(&e.to_string(), askama::filters::Html)
                .map(|e| e.to_string())
                .unwrap_or_default()
        ),
    }
}

#[derive(Deserialize)]
pub(crate) struct RulesQ {
    #[serde(default)]
    name: String,
}

pub(crate) async fn rules_get(State(app): St, v: Viewer, Query(q): Query<RulesQ>) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    Html(rules_part(&app, &q.name, String::new()).await).into_response()
}

/// Add rule (`pattern`, `team`, `role`) or Remove (`remove`, the rule's
/// place from 1): the service's rules again.
pub(crate) async fn rules_change(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let (app2, n2) = (app.clone(), name.clone());
    let rules = api::blocking(&app, move |_| {
        let i = store::named(&app2.db, &n2)?;
        Ok(store::rules_of(&app2.db, i.id)?
            .into_iter()
            .map(|x| x.0)
            .collect::<Vec<_>>())
    })
    .await;
    let mut rules = match rules {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    match form_get(&form, "remove").parse::<usize>() {
        Ok(n) if (1..=rules.len()).contains(&n) => {
            rules.remove(n - 1);
        }
        Ok(_) => return msg(false, "There is no such rule."),
        Err(_) => rules.push(store::Rule {
            pattern: form_get(&form, "pattern").trim().to_string(),
            team: form_get(&form, "team").trim().to_string(),
            role: match form_get(&form, "role") {
                "admin" => "admin".into(),
                _ => "member".into(),
            },
        }),
    }
    let said = match api::signin::signin_groups_put(
        State(app.clone()),
        v.who(),
        Path(name.clone()),
        Json(rules),
    )
    .await
    {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    };
    Html(rules_part(&app, &name, said).await).into_response()
}
