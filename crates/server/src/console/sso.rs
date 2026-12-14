// SPDX-License-Identifier: AGPL-3.0-only

//! Signing in through a sign-in integration (lane b, P10b): what the
//! login page offers ([`login_ways`]; lane a, P10e: drawn by the page
//! itself, plain links that need no script), the way to the provider
//! and back, and My account's linked accounts.
//!
//! `GET /login/sso/<name>` keeps a flow (`login_flows`, 10 minutes)
//! and sends the browser to the provider, which sends it back to
//! `<console_url>/login/sso/<name>/callback` (of the setting alone,
//! never of the request's Host or X-Forwarded-* headers). The flow is
//! bound to the browser that began it: a cookie of its own (HttpOnly,
//! SameSite=Lax; over https `__Host-`, so that no other host, a sibling
//! subdomain's included, can plant one) holds a secret the flow is kept
//! by, with its state (`sha256(state "\n" secret)`), so a callback
//! another browser brings (a link someone was sent) finds no flow. A
//! callback takes its flow once.
//!
//! Lane y (P10d): flows under way are capped per client address (where
//! one is known, [`crate::auth::lockout::client_addr`]), the oldest of
//! that address going, and per integration far above it, so that one
//! client's flood pushes out its own flows, not others'.
//!
//! The session cookie is SameSite=Strict, so the browser, back from
//! another site, would not send it along a redirect: the callback
//! answers a page that sets it and moves on from there, same-site.

use std::sync::LazyLock;

use base64::Engine as _;
use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};

use super::login::{cookie_header, secure};
use super::*;
use crate::auth::lockout::ClientAddr;
use crate::auth::oidc::Verifier;
use crate::auth::{NewSession, SessionState, User};
use crate::sso::accounts;
use crate::sso::store::{self, Integration};

/// The providers' keys and discovery documents the console's sign-ins
/// keep: their own, not the trust rules' ([`App::oidc`]).
static KEYS: LazyLock<Verifier> = LazyLock::new(Verifier::default);

/// The flow cookie, over http and https: `__Host-`, for the whole host
/// (Path=/) and with no Domain, as the session's.
const FLOW_COOKIE: &str = "pkgpod_sso";
const SECURE_FLOW_COOKIE: &str = "__Host-pkgpod_sso";

/// How long a flow is kept for its callback.
const FLOW_SECS: i64 = 600;

/// The most flows an integration keeps under way: past it, the oldest
/// go.
const MAX_FLOWS: i64 = 10_000;

/// The most flows a client address keeps under way: past it, its
/// oldest go.
const MAX_FLOWS_PER_ADDR: i64 = 50;

/// A session's life (as a password's at the console).
const SESSION_SECS: i64 = 12 * 3600;

#[derive(Template)]
#[template(path = "sso.html")]
struct SsoPage {
    css: &'static str,
    /// Lane s (P12b): the server's name, logo and accent, as on the
    /// login page.
    brand: crate::ops::brand::Brand,
    title: String,
    text: String,
    error: bool,
    link: String,
    link_text: String,
    /// Where the page moves on to at once.
    refresh: Option<String>,
}

/// A page saying why a sign-in stopped, with a link back to log in.
async fn stopped(app: &Arc<App>, status: StatusCode, text: impl Into<String>) -> Response {
    stopped_to(app, status, text, "/login", "Back to the login page").await
}

async fn stopped_to(
    app: &Arc<App>,
    status: StatusCode,
    text: impl Into<String>,
    link: &str,
    link_text: &str,
) -> Response {
    let mut r = render(&SsoPage {
        css: css_path(),
        brand: super::brand::brand_of(app).await,
        title: "Not signed in".into(),
        text: text.into(),
        error: true,
        link: link.into(),
        link_text: link_text.into(),
        refresh: None,
    });
    *r.status_mut() = status;
    r
}

/// A page that moves on to `to` (a page of the console's) at once.
async fn moved_on(
    app: &Arc<App>,
    title: &str,
    text: String,
    to: &str,
    link_text: &str,
) -> Response {
    render(&SsoPage {
        css: css_path(),
        brand: super::brand::brand_of(app).await,
        title: title.into(),
        text,
        error: false,
        link: to.into(),
        link_text: link_text.into(),
        refresh: Some(to.into()),
    })
}

fn flow_cookie(sec: bool) -> &'static str {
    if sec { SECURE_FLOW_COOKIE } else { FLOW_COOKIE }
}

/// The flow cookie's header: `value` for [`FLOW_SECS`], empty to clear
/// it.
fn flow_cookie_header(sec: bool, value: &str) -> HeaderValue {
    let age = if value.is_empty() { 0 } else { FLOW_SECS };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}{}",
        flow_cookie(sec),
        if sec { "; Secure" } else { "" }
    ))
    .expect("cookie value")
}

/// A flow cookie's secret, and where to go once signed in: `secret` or
/// `secret.<base64url of next>`; none when it is not one.
fn flow_of(cookie: &str) -> Option<(String, String)> {
    let (secret, next) = cookie.split_once('.').unwrap_or((cookie, ""));
    let ok = secret.len() == 32 && secret.bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return None;
    }
    let next = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(next)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|n| local_path(&n))
        .unwrap_or_default();
    Some((secret.to_string(), next))
}

/// What a flow is kept by: its state with the browser's secret.
fn flow_key(state: &str, secret: &str) -> String {
    pkgpod_base::Digest::of(format!("{state}\n{secret}").as_bytes()).hex()
}

/// The user of the request's session, a full one.
fn signed_in(app: &App, h: &HeaderMap) -> Option<User> {
    let sid = api::cookie(h, api::session_cookie(app, h))?;
    app.auth.session(&sid).map(|(u, _)| u)
}

/// The integrations of a provider My account offers to link an account
/// at: enabled, when `console_url` is set (as [`login_ways`] offers
/// them at the login page).
fn offered(app: &App) -> Result<Vec<Integration>> {
    if crate::ops::cli_dl::console_url(app).is_none() {
        return Ok(Vec::new());
    }
    Ok(store::all(&app.db)?
        .into_iter()
        .filter(|i| i.enabled && i.oauth())
        .collect())
}

/// What the login page offers besides the password (lane a, P10c):
/// the integrations to continue with ([`offered`]), and the enabled
/// LDAP integrations whose people type their directory's password in
/// its form. None when they cannot be read (logged).
pub(crate) fn login_ways(app: &App) -> (Vec<String>, Vec<String>) {
    let all = match store::all(&app.db) {
        Ok(all) => all,
        Err(e) => {
            tracing::warn!("sign-in integrations: {e}");
            return (Vec::new(), Vec::new());
        }
    };
    let console = crate::ops::cli_dl::console_url(app).is_some();
    let (mut sso, mut ldap) = (Vec::new(), Vec::new());
    for i in all.into_iter().filter(|i| i.enabled) {
        if !i.oauth() {
            ldap.push(i.name);
        } else if console {
            sso.push(i.name);
        }
    }
    (sso, ldap)
}

#[derive(Deserialize, Default)]
pub(crate) struct StartQ {
    #[serde(default)]
    next: String,
    /// A signed-in user's linking of an account there.
    #[serde(default)]
    link: Option<String>,
}

/// Begins a sign-in through integration `name` (or, `?link=1`, a
/// signed-in user's linking of an account there): keeps the flow, sets
/// the browser's flow cookie, and sends it to the provider.
pub(crate) async fn sso_start(
    State(app): St,
    Path(name): Path<String>,
    Query(q): Query<StartQ>,
    ClientAddr(addr): ClientAddr,
    h: HeaderMap,
) -> Response {
    let sec = secure(&app, &h);
    let n = name.clone();
    let i = match api::blocking(&app, move |app| store::named(&app.db, &n)).await {
        Ok(i) if i.enabled && i.oauth() => i,
        Ok(_) | Err(Error::NotFound(_)) => {
            return stopped(
                &app,
                StatusCode::NOT_FOUND,
                format!("There is no sign-in integration {name} to sign in with."),
            )
            .await;
        }
        Err(e) => return stopped(&app, e.status(), told(e)).await,
    };
    let Some(console) = crate::ops::cli_dl::console_url(&app) else {
        return stopped(
            &app,
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "Signing in with {name} is not set up yet: a server admin must set the console \
                 address (console_url) first."
            ),
        )
        .await;
    };
    let link = q.link.as_deref().is_some_and(|l| !l.is_empty() && l != "0");
    let user = match (link, signed_in(&app, &h)) {
        (false, _) => None,
        (true, Some(u)) => Some(u),
        (true, None) => {
            return stopped_to(
                &app,
                StatusCode::UNAUTHORIZED,
                format!("Log in first, then link your {name} account under My account."),
                "/login?next=/account",
                "Log in",
            )
            .await;
        }
    };
    let back = i.redirect_uri(&console);
    let start =
        match crate::sso::start_with(&app.egress(), &KEYS, i.kind, &i.config, i.allow_http, &back)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("sign-in {name}: {e}");
                return stopped(
                    &app,
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "{name} could not be reached: {e}. Try again later, or ask a server \
                         admin to check the sign-in integration."
                    ),
                )
                .await;
            }
        };
    // One secret for the flows a browser has under way (two tabs).
    let secret = api::cookie(&h, flow_cookie(sec))
        .and_then(|c| flow_of(&c))
        .map(|(s, _)| s)
        .unwrap_or_else(|| pkgpod_base::random_hex(16));
    let next = if user.is_some() {
        "/account".to_string()
    } else {
        local_path(&q.next).unwrap_or_default()
    };
    let cookie = if next.is_empty() {
        secret.clone()
    } else {
        format!(
            "{secret}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(next.as_bytes())
        )
    };
    let key = flow_key(&start.state, &secret);
    let (id, purpose, uid) = (
        i.id,
        if user.is_some() { "link" } else { "login" },
        user.as_ref().map(|u| u.id),
    );
    let addr = (!addr.is_empty()).then_some(addr);
    let kept = api::blocking(&app, move |app| {
        let t = now();
        app.db.write(|tx| {
            tx.execute("DELETE FROM login_flows WHERE expires <= ?1", [t])?;
            tx.execute(
                "INSERT INTO login_flows (state, idp, nonce, verifier, purpose, user, created,
                                          expires, addr)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    key,
                    id,
                    start.nonce,
                    start.verifier,
                    purpose,
                    uid,
                    t,
                    t + FLOW_SECS,
                    addr
                ],
            )?;
            if let Some(a) = &addr {
                tx.execute(
                    "DELETE FROM login_flows WHERE addr = ?1 AND state IN (
                         SELECT state FROM login_flows WHERE addr = ?1
                         ORDER BY rowid DESC LIMIT -1 OFFSET ?2)",
                    params![a, MAX_FLOWS_PER_ADDR],
                )?;
            }
            tx.execute(
                "DELETE FROM login_flows WHERE idp = ?1 AND state IN (
                     SELECT state FROM login_flows WHERE idp = ?1
                     ORDER BY rowid DESC LIMIT -1 OFFSET ?2)",
                params![id, MAX_FLOWS],
            )?;
            Ok(())
        })
    })
    .await;
    if let Err(e) = kept {
        return stopped(&app, e.status(), told(e)).await;
    }
    let mut r = Redirect::to(&start.url).into_response();
    r.headers_mut()
        .append(header::SET_COOKIE, flow_cookie_header(sec, &cookie));
    r
}

#[derive(Deserialize, Default)]
pub(crate) struct CallbackQ {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// A flow taken.
struct Flow {
    nonce: String,
    verifier: String,
    /// The user linking an account; none for a sign-in.
    user: Option<i64>,
}

/// Where the provider sends the browser back to: takes the flow this
/// browser began, asks the provider who signed in, and signs them in
/// (or links the account).
pub(crate) async fn sso_callback(
    State(app): St,
    Path(name): Path<String>,
    Query(q): Query<CallbackQ>,
    ClientAddr(addr): ClientAddr,
    h: HeaderMap,
) -> Response {
    let sec = secure(&app, &h);
    let mut r = callback(&app, &name, q, &addr, &h, sec).await;
    // Used, or of no use: a new sign-in begins with a new one.
    if api::cookie(&h, flow_cookie(sec)).is_some() {
        r.headers_mut()
            .append(header::SET_COOKIE, flow_cookie_header(sec, ""));
    }
    r
}

async fn callback(
    app: &Arc<App>,
    name: &str,
    q: CallbackQ,
    addr: &str,
    h: &HeaderMap,
    sec: bool,
) -> Response {
    let gone = || {
        stopped(
            app,
            StatusCode::BAD_REQUEST,
            "This sign-in was not begun in this browser, was used already, or took longer than \
             10 minutes. Start again from the login page.",
        )
    };
    let Some((secret, next)) = api::cookie(h, flow_cookie(sec)).and_then(|c| flow_of(&c)) else {
        return gone().await;
    };
    let key = flow_key(&q.state, &secret);
    let n = name.to_string();
    let taken = api::blocking(app, move |app| {
        let flow = app.db.write(|tx| {
            tx.query_row(
                "DELETE FROM login_flows
                 WHERE state = ?1 AND idp = (SELECT id FROM idps WHERE name = ?2) AND expires > ?3
                 RETURNING nonce, verifier, user",
                params![key, n, now()],
                |r| {
                    Ok(Flow {
                        nonce: r.get(0)?,
                        verifier: r.get(1)?,
                        user: r.get(2)?,
                    })
                },
            )
            .optional()
        })?;
        let i = store::named(&app.db, &n)?;
        Ok((flow, i))
    })
    .await;
    let (flow, i) = match taken {
        Ok((Some(f), i)) => (f, i),
        Ok((None, _)) | Err(Error::NotFound(_)) => return gone().await,
        Err(e) => return stopped(app, e.status(), told(e)).await,
    };
    let start_again = "Start again from the login page, or sign in another way.";
    if let Some(e) = q.error.as_deref() {
        let why = q
            .error_description
            .as_deref()
            .filter(|d| !d.is_empty())
            .unwrap_or(e);
        return stopped(
            app,
            StatusCode::FORBIDDEN,
            format!("{name} did not sign you in: {why}. {start_again}"),
        )
        .await;
    }
    if !i.enabled || !i.oauth() {
        return stopped(
            app,
            StatusCode::FORBIDDEN,
            format!("Signing in with {name} was turned off. Sign in another way."),
        )
        .await;
    }
    let Some(console) = crate::ops::cli_dl::console_url(app) else {
        return stopped(
            app,
            StatusCode::SERVICE_UNAVAILABLE,
            format!("Signing in with {name} is not set up: the console address is not set."),
        )
        .await;
    };
    let client_secret = match i.secret(app) {
        Ok(s) => s.unwrap_or_default(),
        Err(e) => return stopped(app, e.status(), told(e)).await,
    };
    let ext = match crate::sso::finish_with(
        &app.egress(),
        &KEYS,
        i.kind,
        &i.config,
        i.allow_http,
        &client_secret,
        &q.code,
        &flow.verifier,
        &flow.nonce,
        &i.redirect_uri(&console),
    )
    .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("sign-in {name}: {e}");
            return stopped(
                app,
                StatusCode::BAD_GATEWAY,
                format!("{name} did not sign you in: {e}. {start_again}"),
            )
            .await;
        }
    };
    match flow.user {
        Some(uid) => link(app, i, ext, uid).await,
        None => sign_in(app, i, ext, addr, h, sec, &next).await,
    }
}

/// Links account `ext` to the user of id `uid`, who began it.
async fn link(app: &Arc<App>, i: Integration, ext: crate::sso::ExternalUser, uid: i64) -> Response {
    let name = i.name.clone();
    let done = api::blocking(app, move |app| {
        let user: Option<String> = app.db.read(|c| {
            c.query_row(
                "SELECT name FROM users WHERE id = ?1 AND NOT disabled",
                [uid],
                |r| r.get(0),
            )
            .optional()
        })?;
        let user = app
            .auth
            .user(&user.ok_or_else(|| Error::Forbidden("Your account is disabled.".into()))?)?;
        accounts::link(app, &user.name, &user, &i, &ext)?;
        Ok(ext.username)
    })
    .await;
    match done {
        Ok(there) => {
            moved_on(
                app,
                "Linked",
                format!("Your {name} account {there} is linked: you can sign in with it now."),
                "/account",
                "Back to My account",
            )
            .await
        }
        Err(e) => stopped_to(app, e.status(), told(e), "/account", "Back to My account").await,
    }
}

/// Signs in the user account `ext` is linked to (or makes one, with
/// `auto_signup`), sets their teams by the groups, and moves on.
async fn sign_in(
    app: &Arc<App>,
    i: Integration,
    ext: crate::sso::ExternalUser,
    addr: &str,
    h: &HeaderMap,
    sec: bool,
    next: &str,
) -> Response {
    let name = i.name.clone();
    let found = api::blocking(app, move |app| {
        let user = match accounts::user_of(&app.db, &app.auth, &i, &ext.subject)? {
            Some(u) if u.disabled => {
                return Err(Error::Forbidden(
                    "Your account is disabled. Ask a server admin.".into(),
                ));
            }
            Some(u) => {
                accounts::used(&app.db, &i, &ext)?;
                u
            }
            None if i.auto_signup => {
                accounts::sign_up(&app.db, &app.auth, &i, &ext).map_err(|e| match e {
                    Error::Conflict(m) => Error::Forbidden(m),
                    e => e,
                })?
            }
            None => {
                return Err(Error::Forbidden(format!(
                    "No account is linked to this {} account. Sign in another way and link it \
                     under My account.",
                    i.name
                )));
            }
        };
        accounts::sync_groups(&app.db, &i, &user, ext.groups.as_deref())?;
        Ok(user)
    })
    .await;
    let user = match found {
        Ok(u) => u,
        Err(e) => return stopped(app, e.status(), told(e)).await,
    };
    let ua = h
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let new = NewSession {
        state: SessionState::Full,
        method: "sso",
        addr,
        ua,
    };
    let (sid, _) = match app.auth.start_session(&user, &new) {
        Ok(s) => s,
        Err(e) => return stopped(app, e.status(), told(e)).await,
    };
    app.auth
        .audit(&user.name, "login", &user.name, &format!("console, {name}"));
    super::login::mark_logged_in(app);
    let to = if next.is_empty() { "/" } else { next };
    let mut r = moved_on(
        app,
        "Signed in",
        format!("Signed in as {} with {name}.", user.name),
        to,
        "Go on",
    )
    .await;
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(api::session_cookie(app, h), &sid, SESSION_SECS, sec),
    );
    r
}

/// A linked account on My account.
struct LinkedRow {
    id: i64,
    integration: String,
    username: String,
    created: String,
    used: String,
}

/// My account's linked accounts (lane b, P10b; lane a, P10c: unlinked
/// there, but not the last way in, whose Unlink is off with why).
#[derive(Template)]
#[template(path = "sso_linked.html")]
struct LinkedPart {
    rows: Vec<LinkedRow>,
    /// The integrations the user may link an account at: name, link.
    offers: Vec<(String, String)>,
    /// Lane a (P10e): the enabled LDAP integrations the user may link
    /// their entry at, with its name and password there.
    dirs: Vec<String>,
    /// The user has a password here: linking an entry takes it away,
    /// their current password asked first (or one of their steps).
    password: bool,
    /// The user signs in in two steps: linking an entry asks one of
    /// them, as `account_step.html` does ([`super::account::StepWays`]).
    two_step: bool,
    me: super::account::StepWays,
    /// Why Unlink is off (empty: it is not): the only way in of one
    /// who has no password.
    why_off: String,
}

/// My account's linked accounts of `user`, who has a `password` (or
/// not) and the accounts `mine`, drawn.
pub(crate) fn linked_html(
    app: &App,
    user: &User,
    password: bool,
    mine: &[accounts::Identity],
) -> Result<String> {
    let t = app.auth.two_step(user)?;
    let me = super::account::StepWays {
        keys: t.keys.iter().map(|k| k.id).collect(),
        keys_ok: app.relying_party().is_ok(),
        app: t.app,
    };
    let two_step = app.auth.two_step_on(user.id)?;
    let offers = offered(app)?
        .into_iter()
        .filter(|i| !mine.iter().any(|m| m.integration == i.name))
        .map(|i| {
            let href = format!("/login/sso/{}?link=1", i.name);
            (i.name, href)
        })
        .collect();
    let dirs = store::all(&app.db)?
        .into_iter()
        .filter(|i| i.enabled && !i.oauth())
        .filter(|i| !mine.iter().any(|m| m.integration == i.name))
        .map(|i| i.name)
        .collect();
    let why_off = match mine {
        [only] if !password => {
            if only.kind == "ldap" {
                "How you sign in: link another account first.".to_string()
            } else {
                "Your only way to sign in: set a password, or link another account, first."
                    .to_string()
            }
        }
        _ => String::new(),
    };
    let part = LinkedPart {
        rows: mine
            .iter()
            .map(|m| LinkedRow {
                id: m.id,
                integration: m.integration.clone(),
                username: m.username.clone().unwrap_or_default(),
                created: when(Some(m.created)),
                used: when(m.used),
            })
            .collect(),
        offers,
        dirs,
        password,
        two_step,
        me,
        why_off,
    };
    Ok(part.render().unwrap_or_else(|e| {
        tracing::error!("template: {e}");
        String::new()
    }))
}

/// My account's linked accounts (the section of the page, alone).
pub(crate) async fn linked_part(State(app): St, v: Viewer) -> Response {
    let Who(c) = v.who();
    let got = api::blocking(&app, move |app| {
        let user = app.require_user(&c)?;
        let mine = accounts::of_user(app, user.id)?;
        let password = app.auth.has_password(user.id)?;
        linked_html(app, user, password, &mine)
    })
    .await;
    match got {
        Ok(h) => Html(h).into_response(),
        Err(e) => err_part(e),
    }
}

/// Lane a (P10e): Link NAME… of an LDAP integration: the signed-in
/// person's entry there, by its name and password, bound at the
/// directory ([`crate::auth::ldap::entry`]: counted as a sign-in with
/// that name is) and linked as an outside provider's account is
/// ([`accounts::link`]: refused when it is another user's; audited),
/// whether the integration lets new people in or not. Their password
/// here goes with it: a directory's user holds none (its password is
/// the directory's), and two that both sign in would be weaker than
/// one. So it asks what a password change asks ([`api::my_password`]):
/// their current password before the directory is asked, or, if they
/// sign in in two steps (one with no password too, as adding a way in
/// does), one of their current steps once the entry is known to be
/// linkable; their sessions then end, their tokens stay.
pub(crate) async fn link_directory(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
    ClientAddr(addr): ClientAddr,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let Some(user) = v.caller.user.clone() else {
        return err_part(Error::Unauthorized);
    };
    let typed = form_get(&form, "user").to_string();
    let password = form_get(&form, "password").to_string();
    let (n, me) = (name.clone(), user.clone());
    let found = api::blocking(&app, move |app| {
        let i = match store::named(&app.db, &n) {
            Ok(i) if i.enabled && !i.oauth() => i,
            Ok(_) | Err(Error::NotFound(_)) => {
                return Err(Error::NotFound(format!(
                    "there is no directory {n} to link an account at"
                )));
            }
            Err(e) => return Err(e),
        };
        let has = app.auth.has_password(me.id)?;
        Ok((i, has, app.auth.two_step_on(me.id)?))
    })
    .await;
    let (i, has, two_step) = match found {
        Ok(f) => f,
        Err(e) => return err_part(e),
    };
    // The current password first: it costs nothing, and the directory's
    // bind, which clears the count of the name typed (the person's own,
    // often), would otherwise clear its wrong guesses each time.
    if !two_step
        && has
        && let Err(e) = api::current_password(&app, &user.name, form_get(&form, "old"), &addr).await
    {
        return err_part(e);
    }
    let (me, at) = (user.clone(), addr.clone());
    let bound = api::blocking(&app, move |app| {
        let ext = crate::auth::ldap::entry(&app.auth, &i, &typed, &password, &at)?;
        accounts::may_link(app, &me, &i, &ext)?;
        Ok((i, ext))
    })
    .await;
    let (i, ext) = match bound {
        Ok(b) => b,
        Err(e) => {
            return match crate::auth::lockout::after_delay(e).await {
                Error::LoginFailed(_) => msg(
                    false,
                    format!("{name} does not know that user name and password."),
                ),
                e => err_part(e),
            };
        }
    };
    // A step last: a code or a touch is spent, so not on an entry the
    // directory refused or that cannot be linked.
    if two_step {
        let sid = api::cookie(&headers, api::session_cookie(&app, &headers)).unwrap_or_default();
        let (step, me, at) = (super::account::step_of(&form), user.clone(), addr.clone());
        let checked =
            api::blocking(&app, move |app| app.step_for_change(&me, &sid, &step, &at)).await;
        if let Err(e) = checked {
            return err_part(crate::auth::lockout::after_delay(e).await);
        }
    }
    let me = user.clone();
    let done = api::blocking(&app, move |app| {
        accounts::link_as(app, &me.name, &me, &i, &ext, has)?;
        Ok(ext.username)
    })
    .await;
    match done {
        Ok(there) if has => {
            let mut r = msg(
                true,
                format!(
                    "Linked your {name} account {there}. Log in again with your {name} password."
                ),
            );
            r.headers_mut()
                .insert("HX-Redirect", HeaderValue::from_static("/login"));
            r
        }
        Ok(there) => super::states::done_again(&format!("Linked your {name} account {there}.")),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_cookies_hold_a_secret_and_a_page_of_the_console() {
        let s = "0123456789abcdef0123456789abcdef";
        assert_eq!(flow_of(s), Some((s.to_string(), String::new())));
        let next = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("/r/web?x=1");
        assert_eq!(
            flow_of(&format!("{s}.{next}")),
            Some((s.to_string(), "/r/web?x=1".to_string()))
        );
        // Elsewhere is nowhere.
        let away = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("//evil.example");
        assert_eq!(flow_of(&format!("{s}.{away}")).unwrap().1, "");
        assert_eq!(flow_of("short"), None);
        assert_eq!(flow_of(&"z".repeat(32)), None);
        assert_ne!(flow_key("st", s), flow_key("st", &"1".repeat(32)));
    }
}
