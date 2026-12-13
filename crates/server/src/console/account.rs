// SPDX-License-Identifier: AGPL-3.0-only

//! Your account and tokens; how you sign in (lane a, P10c): two-step
//! sign-in (an authenticator app, security keys, recovery codes), the
//! password, linked accounts and where you are signed in. Each change
//! of one's second steps asks one current step, as the API does: a
//! code (from the app, or a recovery code) or a security key's touch,
//! whose answer the page's script puts in the form.

use super::*;
use crate::api::two_step::{self, Assertion, Own, StepReq};
use crate::auth::SessionState;
use crate::auth::lockout::ClientAddr;

// ---- account ----

#[derive(Template)]
#[template(path = "account.html")]
pub(crate) struct AccountPage {
    pub(crate) s: Shell,
    /// Lane p (P10e): one's tokens as People's drawer lists them, a
    /// master's host tokens under it.
    pub(crate) tokens: Vec<super::person::TokGroup>,
    /// Repositories a token can be limited to.
    pub(crate) repos: Vec<String>,
    /// Lane p (P10e): the Make a token drawer's tick: one may delete
    /// something for good, and so may a token of theirs (with Manage).
    pub(crate) may_destroy: bool,
    /// Lane a (P10c): how the user signs in.
    pub(crate) me: Me,
}

/// A security key on My account.
pub(crate) struct KeyRow {
    pub(crate) id: i64,
    pub(crate) name: String,
    /// When it was added (a day), and last used (how long ago, or
    /// "never").
    pub(crate) added: String,
    pub(crate) used: String,
}

/// A console session on My account ([`browser_of`], [`method_words`]).
pub(crate) struct SessionRow {
    pub(crate) id: String,
    pub(crate) browser: String,
    pub(crate) addr: String,
    pub(crate) signed_in: String,
    pub(crate) how: String,
    pub(crate) used: String,
    pub(crate) current: bool,
}

/// How the user signs in, as My account shows it (lane a, P10c).
pub(crate) struct Me {
    /// A password of their own.
    pub(crate) password: bool,
    /// A directory's user: the LDAP integration whose password they
    /// sign in with (empty: none).
    pub(crate) ldap: String,
    /// The integration of their one linked account that is no
    /// directory (empty: none, or more than one), for the words of
    /// one who has no password and of a session made through it.
    pub(crate) sso: String,
    pub(crate) app: bool,
    /// When the authenticator app was turned on (a day).
    pub(crate) app_since: String,
    pub(crate) keys: Vec<KeyRow>,
    /// Recovery codes not used yet.
    pub(crate) codes: i64,
    /// The server's two_factor asks a second step of the user.
    pub(crate) required: bool,
    /// Whom the server's two_factor asks, in words (empty: nobody).
    pub(crate) policy: &'static str,
    /// Security keys can be used here (the console's address is set).
    pub(crate) keys_ok: bool,
    /// The linked accounts' section, drawn ([`super::sso::linked_html`]).
    pub(crate) linked: String,
    pub(crate) sessions: Vec<SessionRow>,
}

impl Me {
    /// Two-step sign-in is on: an app or a key.
    pub(crate) fn on(&self) -> bool {
        self.app || !self.keys.is_empty()
    }

    /// One second step only: removing it turns two-step sign-in off.
    pub(crate) fn last(&self) -> bool {
        usize::from(self.app) + self.keys.len() == 1
    }

    /// The last second step is kept: the server asks one of the user.
    pub(crate) fn kept(&self) -> bool {
        self.required && self.last()
    }

    /// Other sessions than this one.
    pub(crate) fn others(&self) -> usize {
        self.sessions.iter().filter(|s| !s.current).count()
    }

    /// No recovery codes: the codes' screen of Add a security key, which
    /// the page's script fills with those a first key comes with.
    pub(crate) fn no_codes(&self) -> Vec<String> {
        Vec::new()
    }

    /// "your 1 recovery code", "your 2 recovery codes".
    pub(crate) fn codes_words(&self) -> String {
        match self.codes {
            1 => "your 1 recovery code".into(),
            n => format!("your {n} recovery codes"),
        }
    }
}

/// A browser, in words, from what it says it is (its User-Agent):
/// "Firefox on Linux"; a program by its first word ("curl").
pub(crate) fn browser_of(ua: &str) -> String {
    let has = |w: &str| ua.contains(w);
    let browser = if has("Edg/") {
        "Edge".to_string()
    } else if has("Firefox/") || has("FxiOS/") {
        "Firefox".to_string()
    } else if has("Chrome/") || has("CriOS/") || has("Chromium/") {
        "Chrome".to_string()
    } else if has("Safari/") {
        "Safari".to_string()
    } else {
        let first = ua.split(['/', ' ']).next().unwrap_or("").trim();
        if first.is_empty() || first == "Mozilla" {
            return "A browser".into();
        }
        return first.chars().take(40).collect();
    };
    let os = if has("Android") {
        "Android"
    } else if has("iPhone") || has("iPad") {
        "iOS"
    } else if has("Windows") {
        "Windows"
    } else if has("Mac OS X") || has("Macintosh") {
        "macOS"
    } else if has("CrOS") {
        "ChromeOS"
    } else if has("Linux") {
        "Linux"
    } else {
        return browser;
    };
    format!("{browser} on {os}")
}

/// How a session signed in, in words: its `method` as recorded; `ldap`
/// and `sso` name the user's directory and linked account where known.
pub(crate) fn method_words(method: &str, ldap: &str, sso: &str) -> String {
    match method {
        "password" => "password".into(),
        "ldap" if !ldap.is_empty() => format!("{ldap} password"),
        "ldap" => "directory password".into(),
        "totp" => "password and authenticator app".into(),
        "recovery" => "password and recovery code".into(),
        "webauthn" => "password and security key".into(),
        "sso" if !sso.is_empty() => sso.into(),
        "sso" => "a linked account".into(),
        m => m.into(),
    }
}

/// The day of `t`: 2026-12-12.
fn day(t: i64) -> String {
    when(Some(t)).chars().take(10).collect()
}

/// How the user signs in ([`Me`]), as `sid`'s session sees it.
fn me_of(app: &App, user: &crate::auth::User, sid: Option<&str>) -> Result<Me> {
    let t = app.auth.two_step(user)?;
    let now = pkgpod_base::now();
    let password = app.auth.has_password(user.id)?;
    let mine = crate::sso::accounts::of_user(app, user.id)?;
    let ldap = if !password {
        mine.iter()
            .find(|i| i.kind == "ldap")
            .map(|i| i.integration.clone())
            .unwrap_or_default()
    } else {
        String::new()
    };
    // Named only when it is the one: a session says no more than
    // that it came through a linked account.
    let sso = match mine
        .iter()
        .filter(|i| i.kind != "ldap")
        .collect::<Vec<_>>()
        .as_slice()
    {
        [one] => one.integration.clone(),
        _ => String::new(),
    };
    let app_since: Option<i64> = app.db.read(|c| {
        use rusqlite::OptionalExtension;
        c.query_row(
            "SELECT confirmed FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL",
            [user.id],
            |r| r.get(0),
        )
        .optional()
    })?;
    let policy =
        match crate::auth::keys::get_setting(&app.db, crate::ops::settings::TWO_FACTOR.name)?
            .as_deref()
        {
            Some("admins") => "server admins",
            Some("everyone") => "everyone",
            _ => "",
        };
    let sessions = app
        .auth
        .sessions_of(user.id, sid)?
        .into_iter()
        .filter(|s| s.state == "full")
        .map(|s| SessionRow {
            browser: browser_of(s.ua.as_deref().unwrap_or("")),
            addr: s.addr.clone().unwrap_or_default(),
            signed_in: when(Some(s.created)),
            how: method_words(&s.method, &ldap, &sso),
            used: if s.current {
                "now".into()
            } else {
                s.used.map_or_else(|| "never".into(), |u| since(u, now))
            },
            current: s.current,
            id: s.id,
        })
        .collect();
    Ok(Me {
        password,
        sso,
        app: t.app,
        app_since: app_since.map(day).unwrap_or_default(),
        keys: t
            .keys
            .into_iter()
            .map(|k| KeyRow {
                id: k.id,
                name: k.name,
                added: day(k.created),
                used: k.used.map_or_else(|| "never".into(), |u| since(u, now)),
            })
            .collect(),
        codes: t.recovery_codes,
        required: t.required,
        policy,
        keys_ok: app.relying_party().is_ok(),
        linked: super::sso::linked_html(app, user, password, &mine)?,
        sessions,
        ldap,
    })
}

/// A token just made, shown once with a button to copy it.
#[derive(Template)]
#[template(path = "token_made.html")]
pub(crate) struct TokenMade {
    pub(crate) token: String,
}

pub(crate) async fn account_page(st: St, v: Viewer, h: HeaderMap) -> Response {
    let s = v.shell("account").await;
    page(s, account_page_of(st, v, h).await)
}

async fn account_page_of(State(app): St, v: Viewer, h: HeaderMap) -> Result<Response> {
    let list = json_of(api::repos(State(app.clone()), v.who()).await)?;
    let repos: Vec<String> = list
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| s(&r["name"]))
        .collect();
    let user = v.caller.user.clone().ok_or(Error::Unauthorized)?;
    let sid = api::cookie(&h, api::session_cookie(&app, &h));
    let (c, names) = (v.caller.clone(), repos.clone());
    let (me, tokens, may_destroy) = api::blocking(&app, move |app| {
        let tokens = super::person::token_groups(app, &user.name, pkgpod_base::now())?;
        // As People's drawer offers the tick ([`super::people`]).
        let may = c.is_admin() || names.iter().any(|r| app.auth.may_destroy(&c, r));
        Ok((me_of(app, &user, sid.as_deref())?, tokens, may))
    })
    .await?;
    Ok(render(&AccountPage {
        s: v.shell("account").await,
        tokens,
        repos,
        may_destroy,
        me,
    }))
}

pub(crate) async fn password(
    State(app): St,
    v: Viewer,
    addr: crate::auth::lockout::ClientAddr,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if form_get(&form, "new") != form_get(&form, "again") {
        return msg(false, "The new passwords differ.");
    }
    // Lane a (P10c): one who had none sets one (no current password).
    let id = v.caller.user.as_ref().map_or(0, |u| u.id);
    let had = api::blocking(&app, move |app| app.auth.has_password(id))
        .await
        .unwrap_or(true);
    // Lane p (P10e): a first password of one who signs in in two
    // steps carries one of them (the form's, as for a change of steps).
    let step = step_of(&form);
    let req = api::PasswordReq {
        old: form_get(&form, "old").to_string(),
        new: form_get(&form, "new").to_string(),
        revoke_tokens: form_get(&form, "revoke_tokens") == "on",
        code: step.code,
        key: step.key,
    };
    match api::my_password(State(app), v.who(), addr, headers, Json(req)).await {
        Ok(_) => {
            let mut r = msg(
                true,
                if had {
                    "Password changed. Log in again."
                } else {
                    "Password set. Log in again, with it or with your linked account."
                },
            );
            r.headers_mut()
                .insert("HX-Redirect", HeaderValue::from_static("/login"));
            r
        }
        Err(e) => err_part(e),
    }
}

pub(crate) async fn token_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Ticked boxes, or names written out.
    let repos: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "repos")
        .flat_map(|(_, v)| v.split([',', ' ']))
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect();
    let req = api::TokenReq {
        name: form_get(&form, "name").to_string(),
        repos,
        role: match form_get(&form, "role") {
            "" => Role::Read,
            r => match Role::parse(r) {
                Ok(r) => r,
                Err(e) => return err_part(e),
            },
        },
        expires_days: form_get(&form, "expires_days").parse().ok(),
        login: false,
    };
    match api::token_create(State(app), v.who(), Json(req)).await {
        Ok((_, Json(t))) => render(&TokenMade {
            token: s(&t["token"]),
        }),
        Err(e) => err_part(e),
    }
}

/// Lane p (P10e): master token `id` with host tokens, of `c`'s (or
/// anyone's, to a server admin): its name and its hosts. None for
/// another token, a master with no host yet, or one `c` may not delete
/// (the delete refuses that as before).
fn master_of(app: &App, c: &Caller, id: i64) -> Result<Option<(String, Vec<String>)>> {
    let Some(t) = app.auth.token_info(id)? else {
        return Ok(None);
    };
    let mine = c.user.as_ref().is_some_and(|u| u.name == t.user);
    let hosts: Vec<String> = t
        .hosts
        .iter()
        .flatten()
        .filter_map(|h| h.host.clone())
        .collect();
    if t.kind != "master" || hosts.is_empty() || !(mine || c.is_admin()) {
        return Ok(None);
    }
    Ok(Some((t.name, hosts)))
}

/// Lane p (P10e): deleting master `name` (token `id`) with `hosts`,
/// asked first as what cannot be undone is
/// ([`crate::destroy::confirmed`]): each host is refused from then on.
fn ask_master(
    app: &App,
    c: &Caller,
    id: i64,
    (name, hosts): (&str, &[String]),
    confirm: Option<&str>,
) -> Result<()> {
    let call = crate::destroy::call("POST", &format!("/c/tokens/{id}/delete"), &Value::Null);
    crate::destroy::confirmed(app, c, &call, confirm, || {
        let n = crate::destroy::count(hosts.len() as u64, "host token", "host tokens");
        let said = format!(
            "Deleting {name} deletes its {n}: {} {} refused from now on, and {} a new one only \
             from another master token.",
            and_words(hosts),
            if hosts.len() == 1 { "is" } else { "are" },
            if hosts.len() == 1 { "gets" } else { "get" },
        );
        let names: Vec<String> = hosts.iter().map(|h| format!("host token {h}")).collect();
        Ok(Some((said, json!({"hosts": hosts, "names": names}))))
    })
}

/// A token deleted. Lane p (P10e): a master token with host tokens is
/// asked first, in the confirm panel (as what cannot be undone is);
/// done, its rows go together (the tbody `tok-<id>`) and a toast says
/// so.
pub(crate) async fn token_delete(
    State(app): St,
    v: Viewer,
    Path(id): Path<i64>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Said under the tokens; the rows stay.
    let beside = |mut r: Response| {
        let h = r.headers_mut();
        h.insert("HX-Retarget", HeaderValue::from_static("#tokens-result"));
        h.insert("HX-Reswap", HeaderValue::from_static("innerHTML"));
        r
    };
    let (c, confirm) = (v.caller.clone(), super::confirm::id_of(&form));
    let asked = api::blocking(&app, move |app| {
        let Some((name, hosts)) = master_of(app, &c, id)? else {
            return Ok(None);
        };
        let asked = ask_master(app, &c, id, (&name, &hosts), confirm.as_deref());
        Ok(Some((name, hosts.len(), asked)))
    })
    .await;
    let master = match asked {
        Ok(Some((name, n, Ok(())))) => Some((name, n)),
        Ok(Some((name, n, Err(e)))) => {
            let path = format!("/c/tokens/{id}/delete");
            let hosts = crate::destroy::count(n as u64, "host token", "host tokens");
            let title = format!("Delete {name} and its {hosts}?");
            let label = format!("Delete all {}", n + 1);
            let r = super::confirm::or_err_titled(e, &path, &form, &label, &title);
            return beside(r);
        }
        Ok(None) => None,
        Err(e) => return beside(err_part(e)),
    };
    match (
        api::token_delete(State(app), v.who(), Path(id)).await,
        master,
    ) {
        // Nothing in place of its row: the row goes.
        (Ok(_), None) => StatusCode::OK.into_response(),
        (Ok(_), Some((name, n))) => {
            let gone = format!("<div hx-swap-oob=\"delete:#tok-{id}\"></div>");
            let mut r = Html(gone).into_response();
            let hosts = crate::destroy::count(n as u64, "host token", "host tokens");
            let toast = format!("Deleted {name} and its {hosts}.");
            super::plans::triggered(&mut r, json!({ "pkgpod-toast": toast }));
            r
        }
        (Err(e), _) => beside(err_part(e)),
    }
}

// ---- lane a (P10c): one's second steps, linked accounts, sessions ----

/// The session asking, as the API's caller of one's own second steps: a
/// full one ([`Viewer`] takes no other).
fn own_of(app: &App, v: &Viewer, h: &HeaderMap) -> Result<Own> {
    let user = v.caller.user.clone().ok_or(Error::Unauthorized)?;
    let sid = api::cookie(h, api::session_cookie(app, h)).ok_or(Error::Unauthorized)?;
    Ok(Own {
        user,
        state: SessionState::Full,
        sid,
    })
}

/// The current step a form sends: a security key's answer (the page's
/// script put it in the hidden fields), else the code typed.
pub(super) fn step_of(form: &[(String, String)]) -> StepReq {
    let key = match form_get(form, "credential_id") {
        "" => None,
        id => Some(Assertion {
            credential_id: id.to_string(),
            client_data_json: form_get(form, "client_data_json").to_string(),
            authenticator_data: form_get(form, "authenticator_data").to_string(),
            signature: form_get(form, "signature").to_string(),
            next: String::new(),
        }),
    };
    StepReq {
        code: form_get(form, "code").to_string(),
        key,
    }
}

/// `r` swapped into `target` (the whole of a drawer's or a modal's
/// body) in place of the form's result.
fn into(mut r: Response, target: &'static str) -> Response {
    let h = r.headers_mut();
    h.insert("HX-Retarget", HeaderValue::from_static(target));
    h.insert("HX-Reswap", HeaderValue::from_static("innerHTML"));
    r
}

/// The recovery codes, shown once in place of what made them.
fn codes_part(codes: Vec<String>, fresh: bool, target: &'static str) -> Response {
    into(
        render(&super::second::CodesPart {
            codes,
            go: "/account".into(),
            fresh,
            page: false,
        }),
        target,
    )
}

/// An authenticator app to set up, in its drawer: its QR code and key
/// (the one this session is setting up, if it is), and the form for its
/// first code.
#[derive(Template)]
#[template(path = "account_app.html")]
struct AppPart {
    qr: String,
    secret: String,
}

impl AppPart {
    fn of(e: two_step::Enrolment) -> AppPart {
        AppPart {
            qr: e.qr,
            secret: e.secret,
        }
    }
}

/// P10d (lane x): the drawer of Set up… of one who has a security key:
/// one current step first ([`me_totp_begin`]), the app to set up then
/// in its place.
#[derive(Template)]
#[template(path = "account_app_step.html")]
struct AppStepPart {
    me: StepWays,
}

/// The ways a current step may be given, as `account_step.html` asks
/// for one: the user's security keys (where they can be used here) and
/// authenticator app.
pub(super) struct StepWays {
    pub(super) keys: Vec<i64>,
    pub(super) keys_ok: bool,
    pub(super) app: bool,
}

pub(crate) async fn me_app_part(State(app): St, v: Viewer, h: HeaderMap) -> Response {
    let own = match own_of(&app, &v, &h) {
        Ok(o) => o,
        Err(e) => return err_part(e),
    };
    let part = api::blocking(&app, move |app| {
        let t = app.auth.two_step(&own.user)?;
        if !t.app && !t.keys.is_empty() {
            return Ok(Err(StepWays {
                keys: t.keys.iter().map(|k| k.id).collect(),
                keys_ok: app.relying_party().is_ok(),
                app: false,
            }));
        }
        Ok(Ok(app.totp_enrolment(&own.user, &own.sid, false)?))
    })
    .await;
    match part {
        Ok(Ok(e)) => render(&AppPart::of(e)),
        Ok(Err(me)) => render(&AppStepPart { me }),
        Err(e) => err_part(e),
    }
}

/// P10d (lane x): Set up… of one who has a second step on, one of them
/// given: the app to set up, in place of the form that asked.
pub(crate) async fn me_totp_begin(
    State(app): St,
    v: Viewer,
    h: HeaderMap,
    ClientAddr(addr): ClientAddr,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let own = match own_of(&app, &v, &h) {
        Ok(o) => o,
        Err(e) => return err_part(e),
    };
    let step = step_of(&form);
    let made = api::blocking(&app, move |app| {
        app.totp_setup(&own.user, &own.sid, &step, &addr, false)
    })
    .await;
    match made {
        Ok(e) => into(render(&AppPart::of(e)), "#totp-app"),
        Err(e) => err_part(crate::auth::lockout::after_delay(e).await),
    }
}

/// Set up…: the app's first code turns it on; the recovery codes come
/// with the user's first second step.
pub(crate) async fn me_totp_confirm(
    State(app): St,
    v: Viewer,
    h: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let own = match own_of(&app, &v, &h) {
        Ok(o) => o,
        Err(e) => return err_part(e),
    };
    let code = form_get(&form, "code").to_string();
    let confirmed = api::blocking(&app, move |app| {
        app.totp_confirm(&own.user, &own.sid, &code)
    })
    .await;
    match confirmed {
        Ok(codes) if codes.is_empty() => {
            super::states::done_again("Turned on your authenticator app.")
        }
        Ok(codes) => codes_part(codes, false, "#totp-body"),
        Err(e) => err_part(e),
    }
}

/// Turn off…: the app, one current step given.
pub(crate) async fn me_totp_delete(
    State(app): St,
    v: Viewer,
    h: HeaderMap,
    ClientAddr(addr): ClientAddr,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let own = match own_of(&app, &v, &h) {
        Ok(o) => o,
        Err(e) => return err_part(e),
    };
    let step = step_of(&form);
    match two_step::totp_delete(State(app), own, ClientAddr(addr), Json(step)).await {
        Ok(_) => super::states::done_again("Turned off your authenticator app."),
        Err(e) => err_part(e),
    }
}

/// Make new codes…: one current step given, the new codes shown once.
pub(crate) async fn me_codes_new(
    State(app): St,
    v: Viewer,
    h: HeaderMap,
    ClientAddr(addr): ClientAddr,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let own = match own_of(&app, &v, &h) {
        Ok(o) => o,
        Err(e) => return err_part(e),
    };
    let step = step_of(&form);
    match two_step::recovery_codes_new(State(app), own, ClientAddr(addr), Json(step)).await {
        Ok(Json(v)) => codes_part(strs(&v["recovery_codes"]), true, "#newcodes-body"),
        Err(e) => err_part(e),
    }
}

/// Rename…: a security key's name, to tell one's keys apart.
pub(crate) async fn me_key_rename(
    State(app): St,
    v: Viewer,
    Path(id): Path<i64>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let Some(user) = v.caller.user.clone() else {
        return err_part(Error::Unauthorized);
    };
    let name = form_get(&form, "name").to_string();
    let done = api::blocking(&app, move |app| {
        let name = crate::auth::factors::key_name(&name)?;
        app.auth.rename_key(user.id, id, &name)
    })
    .await;
    match done {
        Ok(k) => super::states::done_again(&format!("Renamed the security key {}.", k.name)),
        Err(e) => err_part(e),
    }
}

/// Remove…: a security key, one current step given (its own touch
/// does).
pub(crate) async fn me_key_delete(
    State(app): St,
    v: Viewer,
    h: HeaderMap,
    ClientAddr(addr): ClientAddr,
    Path(id): Path<i64>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let own = match own_of(&app, &v, &h) {
        Ok(o) => o,
        Err(e) => return err_part(e),
    };
    let step = step_of(&form);
    match two_step::key_delete(
        State(app),
        own,
        ClientAddr(addr),
        Path(id),
        Some(Json(step)),
    )
    .await
    {
        Ok(_) => super::states::done_again("Removed the security key."),
        Err(e) => err_part(e),
    }
}

/// Unlink…: one's linked account; not the last way in
/// ([`crate::sso::accounts::unlink`] refuses it).
pub(crate) async fn me_identity_delete(State(app): St, v: Viewer, Path(id): Path<i64>) -> Response {
    let Some(user) = v.caller.user.clone() else {
        return err_part(Error::Unauthorized);
    };
    let done = api::blocking(&app, move |app| {
        let name = crate::sso::accounts::of_user(app, user.id)?
            .into_iter()
            .find(|i| i.id == id)
            .map(|i| i.integration)
            .unwrap_or_default();
        crate::sso::accounts::unlink(app, &user.name, &user, id, true)?;
        Ok(name)
    })
    .await;
    match done {
        Ok(name) => super::states::done_again(&format!("Unlinked your {name} account.")),
        Err(e) => err_part(e),
    }
}

/// Log out: another session of one's own; its row goes.
pub(crate) async fn me_session_end(State(app): St, v: Viewer, Path(id): Path<String>) -> Response {
    let Some(user) = v.caller.user.clone() else {
        return err_part(Error::Unauthorized);
    };
    let i2 = id.clone();
    let browser = api::blocking(&app, move |app| {
        Ok(app
            .auth
            .sessions_of(user.id, None)?
            .into_iter()
            .find(|s| s.id == i2.to_lowercase())
            .map(|s| browser_of(s.ua.as_deref().unwrap_or(""))))
    })
    .await;
    let Ok(Some(browser)) = browser else {
        return err_part(Error::NotFound(
            "that browser is signed in no more: reload the page".into(),
        ));
    };
    match api::sessions::my_session_end(State(app), v.who(), Path(id)).await {
        Ok(_) => {
            let mut r = StatusCode::OK.into_response();
            super::plans::triggered(
                &mut r,
                json!({ "pkgpod-toast": format!("Logged out {browser}.") }),
            );
            r
        }
        Err(e) => err_part(e),
    }
}

/// Log out everywhere else: one's other sessions.
pub(crate) async fn me_sessions_end(State(app): St, v: Viewer, h: HeaderMap) -> Response {
    match api::sessions::my_sessions_end(State(app), v.who(), h).await {
        Ok(Json(v)) => super::states::done_again(&match v["ended"].as_u64().unwrap_or(0) {
            0 => "You are signed in nowhere else.".to_string(),
            1 => "Logged out 1 other browser.".to_string(),
            n => format!("Logged out {n} other browsers."),
        }),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browsers_and_ways_in_words() {
        let ff = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
        assert_eq!(browser_of(ff), "Firefox on Linux");
        let chrome = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) \
                      Chrome/131.0 Mobile Safari/537.36";
        assert_eq!(browser_of(chrome), "Chrome on Android");
        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 \
                      (KHTML, like Gecko) Version/17.2 Safari/605.1.15";
        assert_eq!(browser_of(safari), "Safari on macOS");
        let edge = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36 Edg/131.0";
        assert_eq!(browser_of(edge), "Edge on Windows");
        assert_eq!(browser_of("curl/8.5.0"), "curl");
        assert_eq!(browser_of(""), "A browser");
        assert_eq!(method_words("ldap", "corp-ldap", ""), "corp-ldap password");
        assert_eq!(method_words("sso", "", "corp-sso"), "corp-sso");
        assert_eq!(method_words("sso", "", ""), "a linked account");
        assert_eq!(
            method_words("webauthn", "", ""),
            "password and security key"
        );
    }
}
