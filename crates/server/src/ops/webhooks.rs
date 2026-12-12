// SPDX-License-Identifier: AGPL-3.0-only

//! Outgoing webhooks: what happens on the server sent to other services
//! as it happens, so a deploy can follow a publish, or a team hear of a
//! sync that failed.
//!
//! Events: `version` (a new version of a repository: an upload, an
//! operation, a promotion, a rollback, a cleanup; `detached` for a
//! hotfix's, made beside the current one), `label` (a label set; and a
//! rolling label that followed a new version, `rolling`), `unlabel` (a
//! label taken off), `delete` (a repository deleted), `held`,
//! `released` and `rejected` (a change held for review, and what became
//! of it), `state` (a package version hidden, quarantined or available
//! again), `redacted` and `unredacted` (a file),
//! `job` (a sync or import that ended; `job-failed` for those that did
//! not end well only), `upstream` (a proxy's source, its upstream or
//! a fallback, that began to fail, `failing`, as its `fallbacks` rule
//! rests it; and one that answers again after, `recovered`) and
//! `server` (the server's own alerts: a disk past a threshold or below
//! them again, a scrub's problems, a failed garbage collection;
//! [`server_event`]) and `mirror-lag` (a mirror behind its upstream
//! past its `lag_alert_hours`, `behind`, and `caught-up` after;
//! [`mirror_lag`]). A hook takes some of them, for all repositories or
//! some; `server` only a hook of every repository. Those the watch
//! cannot find in the database ([`EMITTED`]) are told by what does them
//! ([`emit`]).
//!
//! A hook's kind says how a delivery is sent:
//!
//! - `json`: the event as JSON, signed when the hook has a secret:
//!   `X-Pkgpod-Signature-256: sha256=<HMAC-SHA256 of "<time>.<body>">`,
//!   where `<time>` is `X-Pkgpod-Timestamp`, the Unix seconds the
//!   delivery was sent at (each attempt its own), so a receiver can
//!   refuse one sent again long after.
//! - `github`: a `repository_dispatch` to a GitHub repository (its URL
//!   `https://api.github.com/repos/<owner>/<name>/dispatches`; the secret
//!   is a token that may dispatch): `event_type` `pkgpod-<event>`, the
//!   event as `client_payload`, so a workflow `on: repository_dispatch`
//!   runs.
//! - `slack`: a line of text to a Slack (or compatible) incoming webhook.
//! - `template`: the hook's own body, its placeholders (`{{event}}`,
//!   `{{repo}}`, `{{version}}`, `{{summary}}`, `{{actor}}`, `{{time}}`,
//!   `{{url}}`) filled in, as its content type: to Discord, Mattermost,
//!   ntfy and the like with no service in between. A value is
//!   JSON-escaped where the content type is JSON, else put in as it is;
//!   there are no conditions or loops, and a placeholder of another name
//!   is refused when the hook is saved. Signed as `json` is, with a
//!   secret.
//!
//! Events are found by watching the database (versions and labels past
//! the last id sent, ids no row is given again; ended jobs), so none is
//! missed whatever made it, as the fetch coordinator tells them (a
//! proxy's sources: one `failing` an hour at most for each proxy,
//! another held until the hour is over and sent then, as of when it
//! began, if the source still fails, and a `recovered` only after a
//! `failing` sent, to the hooks it went to), and as the server tells
//! its alerts (each change of a thing's state, the same state again
//! once a UTC day at most, queued at once). Each becomes a delivery per
//! hook that was there when it happened (from the second the hook was
//! made on), tried at once and again after 1, 5, 30 minutes and 2 hours
//! when it fails; deliveries are kept 30 days. A round's deliveries are
//! written with where the watch stands after them: the events of a
//! round that failed are read again.

use std::collections::{HashMap, hash_map};
use std::sync::Arc;
use std::time::Duration;

use pkgpod_base::addr::{Address, HttpAddr, Use};
use pkgpod_net::{Client, Options, Scope};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::fetch::SourceChange;
use crate::hooks::after::NewVersion;
use crate::{App, Error, Result};

pub const EVENTS: &[&str] = &[
    "version",
    "label",
    "job",
    "job-failed",
    "upstream",
    "server",
    "mirror-lag",
    "unlabel",
    "delete",
    "held",
    "released",
    "rejected",
    "state",
    "redacted",
    "unredacted",
    // Lane c (P10b): a token ending, of no repository.
    "token",
    // Lane d (P10b): a repository's quota crossed.
    "quota",
];
/// The events of a repository told by what does them ([`emit`]): no
/// row of the database says they happened.
pub const EMITTED: &[&str] = &[
    "unlabel",
    "delete",
    "held",
    "released",
    "rejected",
    "state",
    "redacted",
    "unredacted",
    // Lane d (P10b).
    "quota",
];
pub const KINDS: &[&str] = &["json", "github", "slack", "template"];
/// What a template may hold, each as `{{name}}`.
pub const PLACEHOLDERS: &[&str] = &[
    "event", "repo", "version", "summary", "actor", "time", "url",
];
/// The largest template, in bytes.
const MAX_TEMPLATE: usize = 16 << 10;
/// When a failed delivery is tried again (after the first attempt).
pub(crate) const RETRY: &[i64] = &[60, 300, 1800, 7200];
const KEPT_DAYS: i64 = 30;
/// How often a proxy's sources may be told failing: once an hour.
const UPSTREAM_EVERY: i64 = 3600;

/// A webhook. `secret` is never shown; `has_secret` says whether one is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub name: String,
    pub url: String,
    #[serde(default = "json_kind")]
    pub kind: String,
    /// On a change: absent keeps the one set, "" removes it.
    #[serde(default, skip_serializing)]
    pub secret: Option<String>,
    #[serde(default)]
    pub has_secret: bool,
    pub events: Vec<String>,
    /// Empty: every repository.
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default = "yes")]
    pub active: bool,
    /// A template hook's body, its placeholders filled in at each
    /// delivery; "" for the other kinds.
    #[serde(default)]
    pub template: String,
    /// What a template hook's body is sent as (Content-Type; left out:
    /// application/json); "" for the other kinds.
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub created: i64,
    /// The last delivery: its state and when.
    #[serde(default)]
    pub last: Option<Value>,
}

fn json_kind() -> String {
    "json".into()
}
fn yes() -> bool {
    true
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `X-Pkgpod-Signature-256` of `body` sent at `time` (Unix seconds,
/// `X-Pkgpod-Timestamp`): `sha256=` and the HMAC-SHA256 of
/// `<time>.<body>` with the secret, in hex.
pub fn signature(secret: &str, time: i64, body: &str) -> String {
    let signed = format!("{time}.{body}");
    format!(
        "sha256={}",
        hex(&crate::mfa::hmac::sha256(
            secret.as_bytes(),
            signed.as_bytes()
        ))
    )
}

// ---- hooks ----

pub fn hooks(app: &App) -> Result<Vec<Hook>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT h.name, h.url, h.kind, h.secret != '', h.events, h.repos, h.active, h.created,
                    h.template, h.content_type,
                    (SELECT json_object('state', d.state, 'status', d.status, 'time', COALESCE(d.done, d.created), 'event', d.event)
                     FROM webhook_deliveries d WHERE d.hook = h.id ORDER BY d.id DESC LIMIT 1)
             FROM webhooks h ORDER BY h.name",
        )?;
        st.query_map([], |r| {
            Ok(Hook {
                name: r.get(0)?,
                url: r.get(1)?,
                kind: r.get(2)?,
                secret: None,
                has_secret: r.get(3)?,
                events: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                repos: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
                active: r.get(6)?,
                created: r.get(7)?,
                template: r.get(8)?,
                content_type: r.get(9)?,
                last: r
                    .get::<_, Option<String>>(10)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?)
}

/// Adds a hook, or changes the one of the same name.
pub fn put_hook(app: &App, mut h: Hook) -> Result<Hook> {
    h.name = h.name.trim().to_string();
    if h.name.is_empty()
        || !h
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(Error::Invalid(
            "a webhook's name: letters, digits, '-', '_', '.'".into(),
        ));
    }
    h.url = webhook_url(&h.url)
        .map_err(|e| Error::Invalid(format!("a webhook's URL: {e}")))?
        .to_string();
    if !KINDS.contains(&h.kind.as_str()) {
        return Err(Error::Invalid(format!(
            "kind {:?}: {}",
            h.kind,
            KINDS.join(", ")
        )));
    }
    h.events.retain(|e| !e.trim().is_empty());
    if h.events.is_empty() {
        return Err(Error::Invalid(format!(
            "a webhook needs events: {}",
            EVENTS.join(", ")
        )));
    }
    if let Some(e) = h.events.iter().find(|e| !EVENTS.contains(&e.as_str())) {
        return Err(Error::Invalid(format!(
            "event {e:?}: {}",
            EVENTS.join(", ")
        )));
    }
    if !h.repos.is_empty() && h.events.iter().any(|e| e == "server") {
        return Err(Error::field(
            "repos",
            "event server is the server's, of no repository: a webhook of every repository \
             takes it, one of some repositories does not",
        ));
    }
    // Lane c (P10b): a token ending is of no repository either.
    if !h.repos.is_empty() && h.events.iter().any(|e| e == "token") {
        return Err(Error::field(
            "repos",
            "event token is of a user's token, of no repository: a webhook of every repository \
             takes it, one of some repositories does not",
        ));
    }
    check_template(&mut h)?;
    // Names it already had stay, a repository deleted since included
    // (one made again by that name is sent for again).
    let had: Vec<String> = app
        .db
        .read(|c| {
            c.query_row(
                "SELECT repos FROM webhooks WHERE name = ?1",
                [&h.name],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    for r in h.repos.iter().filter(|r| !had.contains(r)) {
        app.engine
            .repo(r)
            .map_err(|_| Error::NotFound(format!("no repository {r:?}")))?;
    }
    // The hook as it was, changed, and its deliveries not sent yet
    // settled, in one write.
    app.db.write(|tx| {
        let was: Option<(String, String, String)> = tx
            .query_row(
                "SELECT url, kind, secret FROM webhooks WHERE name = ?1",
                [&h.name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let secret = match (&h.secret, &was) {
            (Some(s), _) => s.trim().to_string(),
            // The secret kept goes nowhere else: not to another origin
            // (a token sent as Bearer), nor as another kind's.
            (None, Some((url, kind, k)))
                if !k.is_empty() && (*kind != h.kind || origin(url) != origin(&h.url)) =>
            {
                return Err(Error::field(
                    "secret",
                    "sent to another origin or as another kind, the webhook needs its secret \
                     given again, or none: the one kept is not sent elsewhere",
                ));
            }
            (None, Some((_, _, k))) => k.clone(),
            (None, None) => String::new(),
        };
        if h.kind == "github" && secret.is_empty() {
            return Err(Error::Invalid(
                "a github webhook's secret is a token that may dispatch to the repository".into(),
            ));
        }
        tx.execute(
            "INSERT INTO webhooks (name, url, kind, secret, events, repos, active, template,
               content_type, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(name) DO UPDATE SET url = ?2, kind = ?3, secret = ?4, events = ?5,
               repos = ?6, active = ?7, template = ?8, content_type = ?9",
            params![
                h.name,
                h.url,
                h.kind,
                secret,
                serde_json::to_string(&h.events).expect("list"),
                serde_json::to_string(&h.repos).expect("list"),
                h.active,
                h.template,
                h.content_type,
                pkgpod_base::now()
            ],
        )?;
        // Queued for where it went: not sent to where it goes now.
        if was.is_some_and(|(url, kind, _)| url != h.url || kind != h.kind) {
            tx.execute(
                "UPDATE webhook_deliveries SET state = 'failed', next_try = NULL, done = ?1,
                   error = ?2
                 WHERE state = 'pending' AND hook = (SELECT id FROM webhooks WHERE name = ?3)",
                params![pkgpod_base::now(), NOT_SENT, h.name],
            )?;
        }
        Ok::<_, Error>(())
    })?;
    hooks(app)?
        .into_iter()
        .find(|x| x.name == h.name)
        .ok_or_else(|| Error::Invalid("webhook vanished".into()))
}

/// Why a delivery queued before its hook's URL or kind changed is not
/// sent.
const NOT_SENT: &str = "not sent: the webhook's URL or kind changed after it was queued";

/// The origin of hook URL `url`, as kept (None: none is read from it).
fn origin(url: &str) -> Option<pkgpod_base::addr::Origin> {
    webhook_url(url).ok().map(|a| a.origin())
}

/// A template hook's body and content type as they are kept: a body
/// whose placeholders are all known, of a content type that may be
/// sent (application/json where none is given). The other kinds have
/// neither.
fn check_template(h: &mut Hook) -> Result<()> {
    h.content_type = h.content_type.trim().to_string();
    if h.kind != "template" {
        if !h.template.is_empty() || !h.content_type.is_empty() {
            return Err(Error::field(
                "template",
                format!(
                    "a {} webhook sends no template: a template is for kind template",
                    h.kind
                ),
            ));
        }
        return Ok(());
    }
    if h.template.trim().is_empty() {
        return Err(Error::field(
            "template",
            format!(
                "a template webhook needs a template: the body it sends, with {}",
                placeholders()
            ),
        ));
    }
    if h.template.len() > MAX_TEMPLATE {
        return Err(Error::field(
            "template",
            format!("a template of {} KiB at most", MAX_TEMPLATE >> 10),
        ));
    }
    pieces(&h.template).map_err(|e| Error::field("template", e))?;
    if h.content_type.is_empty() {
        h.content_type = "application/json".into();
    }
    let ct = &h.content_type;
    let fine = ct.contains('/')
        && ct.chars().all(|c| c.is_ascii() && !c.is_ascii_control())
        && http::HeaderValue::from_str(ct).is_ok();
    if !fine {
        return Err(Error::field(
            "content_type",
            format!("content type {ct:?}: a media type, as text/plain; charset=utf-8"),
        ));
    }
    Ok(())
}

/// The placeholders, as a template writes them.
fn placeholders() -> String {
    PLACEHOLDERS
        .iter()
        .map(|p| format!("{{{{{p}}}}}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A piece of a template: text as it is, or a placeholder's name.
#[derive(Debug, PartialEq)]
enum Piece<'a> {
    Text(&'a str),
    Field(&'static str),
}

/// Template `t` in pieces: `{{name}}` (spaces inside allowed) is a
/// placeholder, which must be one of [`PLACEHOLDERS`]; a `}}` alone is
/// text (JSON is full of them).
fn pieces(t: &str) -> std::result::Result<Vec<Piece<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = t;
    while let Some(i) = rest.find("{{") {
        out.push(Piece::Text(&rest[..i]));
        let inside = &rest[i + 2..];
        let Some(j) = inside.find("}}") else {
            return Err(format!(
                "the template's {{{{ at byte {} has no }}}} after it",
                t.len() - rest.len() + i
            ));
        };
        let name = inside[..j].trim();
        let Some(known) = PLACEHOLDERS.iter().find(|p| **p == name) else {
            return Err(format!(
                "the template has {{{{{name}}}}}, no placeholder: {}",
                placeholders()
            ));
        };
        out.push(Piece::Field(known));
        rest = &inside[j + 2..];
    }
    out.push(Piece::Text(rest));
    Ok(out)
}

/// Whether content type `ct` is JSON (application/json, or `+json`).
fn is_json(ct: &str) -> bool {
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

/// Template `t` filled in for a delivery of `event` (payload `p`):
/// each placeholder once, what it is filled with never read again;
/// JSON-escaped where `json` (to go between quotes), else as it is.
/// `console` is the console's address, where it is set.
fn render(t: &str, json: bool, event: &str, p: &Value, console: Option<&str>) -> String {
    let Ok(pieces) = pieces(t) else {
        // Checked when the hook was saved.
        return t.to_string();
    };
    let mut out = String::with_capacity(t.len());
    for piece in pieces {
        match piece {
            Piece::Text(x) => out.push_str(x),
            Piece::Field(name) => {
                let v = fill(name, event, p, console);
                if json {
                    let quoted = Value::String(v).to_string();
                    out.push_str(&quoted[1..quoted.len() - 1]);
                } else {
                    out.push_str(&v);
                }
            }
        }
    }
    out
}

/// What placeholder `name` is for a delivery of `event`: the delivery's
/// event (`job-failed` for a job that failed), the repository (none
/// for a ping or the server's own), the version number (a version's, a
/// label's; a package's version, of `state`), what happened in a few words (never empty), who did it,
/// when (RFC 3339, UTC), the repository's page in the console (the
/// console where it is not a repository's; none where `console_url` is
/// not set).
fn fill(name: &str, event: &str, p: &Value, console: Option<&str>) -> String {
    let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
    match name {
        "event" => event.to_string(),
        "repo" => s("repo"),
        "version" => match &p["version"] {
            Value::Number(n) => n.to_string(),
            Value::String(v) => v.clone(),
            _ => String::new(),
        },
        "summary" => summary(p),
        "actor" => s("actor"),
        "time" => p["time"]
            .as_i64()
            .and_then(|t| jiff::Timestamp::from_second(t).ok())
            .map(|t| t.to_string())
            .unwrap_or_default(),
        "url" => match (console, s("repo")) {
            (None, _) => String::new(),
            (Some(c), r) if r.is_empty() => c.to_string(),
            (Some(c), r) => format!("{c}/r/{r}"),
        },
        _ => String::new(),
    }
}

pub fn remove_hook(app: &App, name: &str) -> Result<()> {
    let n = app
        .db
        .write(|tx| tx.execute("DELETE FROM webhooks WHERE name = ?1", [name]))?;
    if n == 0 {
        return Err(Error::NotFound(format!("no webhook {name:?}")));
    }
    Ok(())
}

fn hook_id(app: &App, name: &str) -> Result<i64> {
    app.db
        .read(|c| {
            c.query_row("SELECT id FROM webhooks WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .optional()
        })?
        .ok_or_else(|| Error::NotFound(format!("no webhook {name:?}")))
}

/// A hook's recent deliveries, newest first.
pub fn deliveries(app: &App, name: &str, limit: usize) -> Result<Vec<Value>> {
    let id = hook_id(app, name)?;
    delivery_rows(app, To::Webhook(id), limit)
}

/// Whose deliveries [`delivery_rows`] reads: a webhook's or a server
/// hook's (after publishing), by its id.
#[derive(Debug, Clone, Copy)]
pub(crate) enum To {
    Webhook(i64),
    ServerHook(i64),
}

/// The recent deliveries to `to`, newest first, at most `limit`: each
/// as the API lists a webhook's.
pub(crate) fn delivery_rows(app: &App, to: To, limit: usize) -> Result<Vec<Value>> {
    let (q, id) = match to {
        To::Webhook(id) => (
            "SELECT id, event, state, attempts, status, error, created, next_try, done, payload
             FROM webhook_deliveries WHERE hook = ?1 ORDER BY id DESC LIMIT ?2",
            id,
        ),
        To::ServerHook(id) => (
            "SELECT id, event, state, attempts, status, error, created, next_try, done, payload
             FROM webhook_deliveries WHERE server_hook = ?1 ORDER BY id DESC LIMIT ?2",
            id,
        ),
    };
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(q)?;
        st.query_map(params![id, limit as i64], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "event": r.get::<_, String>(1)?,
                "state": r.get::<_, String>(2)?,
                "attempts": r.get::<_, i64>(3)?,
                "status": r.get::<_, Option<i64>>(4)?,
                "error": r.get::<_, String>(5)?,
                "created": r.get::<_, i64>(6)?,
                "next_try": r.get::<_, Option<i64>>(7)?,
                "done": r.get::<_, Option<i64>>(8)?,
                "payload": serde_json::from_str::<Value>(&r.get::<_, String>(9)?).unwrap_or(Value::Null),
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?)
}

/// Queues a delivery for one hook.
fn queue(app: &App, hook: i64, event: &str, payload: &Value) -> Result<i64> {
    Ok(app.db.write(|tx| queue_in(tx, hook, event, payload))?)
}

/// [`queue`], in a write.
fn queue_in(
    tx: &rusqlite::Transaction,
    hook: i64,
    event: &str,
    payload: &Value,
) -> rusqlite::Result<i64> {
    tx.execute(
        "INSERT INTO webhook_deliveries (hook, event, payload, state, attempts, created, next_try)
         VALUES (?1, ?2, ?3, 'pending', 0, ?4, ?4)",
        params![hook, event, payload.to_string(), pkgpod_base::now()],
    )?;
    Ok(tx.last_insert_rowid())
}

/// The active hooks whose last delivery tried did not go: failed for
/// good, or to be tried again (one never tried, as a delivery its
/// hook's change left unsent, says nothing of the receiver), by name.
/// How many hooks fail is how many it names.
pub fn failing(app: &App) -> Result<Vec<String>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT h.name FROM webhooks h
             WHERE h.active = 1
               AND (SELECT d.state FROM webhook_deliveries d
                    WHERE d.hook = h.id AND d.attempts > 0
                    ORDER BY d.id DESC LIMIT 1) IN ('failed', 'pending')
             ORDER BY h.name",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?)
}

// ---- the server's own ----

/// What a `server` event tells of ([`server_event`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert<'a> {
    /// A filesystem's state changed: `of` is what is on it
    /// ([`crate::ops::disk::Fs::names`]); its state `warn`, `refuse`,
    /// or `clear` (ok again).
    Disk {
        of: &'a str,
        state: crate::ops::disk::DiskState,
    },
    /// A scrub found blobs damaged or missing: `problems`.
    Scrub,
    /// A garbage collection failed: `failed`.
    Gc,
}

impl Alert<'_> {
    /// What it is of: `disk`, `scrub`, `gc`.
    pub fn subject(&self) -> &'static str {
        match self {
            Alert::Disk { .. } => "disk",
            Alert::Scrub => "scrub",
            Alert::Gc => "gc",
        }
    }

    /// The state it tells.
    pub fn state(&self) -> &'static str {
        use crate::ops::disk::DiskState;
        match self {
            Alert::Disk { state, .. } => match state {
                DiskState::Ok => "clear",
                DiskState::Warn => "warn",
                DiskState::Refuse => "refuse",
            },
            Alert::Scrub => "problems",
            Alert::Gc => "failed",
        }
    }

    /// What it tells of: its subject, and for a disk what is on the
    /// filesystem.
    fn thing(&self) -> String {
        match self {
            Alert::Disk { of, .. } => format!("disk {of}"),
            _ => self.subject().to_string(),
        }
    }
}

/// The marker (in `state`) of the alerts told today: of each thing
/// ([`Alert::thing`]), the last state told and the UTC day (Unix days)
/// it was told.
const TOLD: &str = "webhooks.server";

/// Tells `alert` to the active hooks of every repository that take
/// `server` (a hook of some repositories never does), `summary` saying
/// what happened in a few words. A state other than the last told of
/// its thing is told at once, so the receiver's last word is the
/// thing's state (a disk that refuses again after a clear is told so);
/// the last state told again is sent to none that UTC day, and once the
/// next. Queued at once, sent with the watch's next round. How many
/// hooks it was queued for.
pub fn server_event(app: &App, alert: Alert, summary: &str) -> Result<usize> {
    server_event_at(app, alert, summary, pkgpod_base::now())
}

/// [`server_event`], at `now`.
fn server_event_at(app: &App, alert: Alert, summary: &str, now: i64) -> Result<usize> {
    let (thing, state) = (alert.thing(), alert.state());
    let day = now.div_euclid(86400);
    let mut payload = json!({"event": "server", "subject": alert.subject(),
        "state": state, "summary": summary, "time": now});
    if let Alert::Disk { of, .. } = alert {
        payload["of"] = json!(of);
    }
    app.db.write(|tx| {
        let mut told: HashMap<String, (String, i64)> = tx
            .query_row("SELECT value FROM state WHERE name = ?1", [TOLD], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if told.get(&thing) == Some(&(state.to_string(), day)) {
            return Ok(0);
        }
        // Hooks made by now, of every repository, that take it.
        let hooks: Vec<(i64, Vec<String>, Vec<String>)> = {
            let mut st = tx.prepare(
                "SELECT id, events, repos FROM webhooks WHERE active = 1 AND created <= ?1",
            )?;
            st.query_map([now], |r| {
                Ok((
                    r.get(0)?,
                    serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                    serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut n = 0;
        for (id, events, repos) in hooks {
            if repos.is_empty() && events.iter().any(|e| e == "server") {
                queue_in(tx, id, "server", &payload)?;
                n += 1;
            }
        }
        // Today's only: a state told on a day gone is told again, and
        // another is told anyway.
        told.retain(|_, (_, d)| *d == day);
        told.insert(thing, (state.to_string(), day));
        let kept = serde_json::to_string(&told).expect("json");
        crate::auth::keys::set_state_in(tx, TOLD, Some(&kept))?;
        Ok::<_, Error>(n)
    })
}

// Lane c (P10b).
/// Tells of a token ending (`payload`, event `token`,
/// [`crate::ops::token_care::tell_ending`]) to the active hooks of every
/// repository that take `token`: queued at once, sent with the watch's
/// next round. How many hooks it was queued for.
pub fn token_event(app: &App, payload: &Value) -> Result<usize> {
    let now = pkgpod_base::now();
    app.db.write(|tx| {
        let hooks: Vec<(i64, Vec<String>, Vec<String>)> = {
            let mut st = tx.prepare(
                "SELECT id, events, repos FROM webhooks WHERE active = 1 AND created <= ?1",
            )?;
            st.query_map([now], |r| {
                Ok((
                    r.get(0)?,
                    serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                    serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut n = 0;
        for (id, events, repos) in hooks {
            if repos.is_empty() && events.iter().any(|e| e == "token") {
                queue_in(tx, id, "token", payload)?;
                n += 1;
            }
        }
        Ok::<_, Error>(n)
    })
}

/// Tells what the mirror lag watch found of mirror `repo` (payload
/// `payload`, its `time` when it was found) to the active hooks made
/// by then that take `mirror-lag`, of every repository or of it: queued
/// at once, sent with the watch's next round. How many hooks it was
/// queued for.
pub fn mirror_lag(app: &App, repo: &str, payload: &Value) -> Result<usize> {
    let e = Event::at("mirror-lag", repo, payload.clone());
    let to = fan_out(app, std::slice::from_ref(&e), None)?;
    Ok(to.first().map_or(0, Vec::len))
}

/// Tells `event` (one of [`EMITTED`]) of repository `repo` to the
/// active webhooks made by then that take it, of every repository or of
/// `repo`: queued at once, sent with the watch's next round. `payload`
/// says what happened (an object, or null for nothing more); its
/// `event` and `repo` are set here, and its `time` (Unix seconds) unless
/// it has one. The repository is not looked up: one deleted is told of.
/// Not in a write of the database (it writes). How many webhooks it was
/// queued for.
///
/// What each event's payload holds besides, as its caller gives it:
///
/// - `unlabel`: `label`, `version` (the number it named), `actor`;
/// - `delete`: `actor`;
/// - `held`: `id` (the held change), `summary`, `reason`, `actor`;
/// - `released`: `id`, `version` (the number of the version it made),
///   `actor`;
/// - `rejected`: `id`, `reason`, `actor` (`pkgpod` for one that
///   expired);
/// - `state`: `name`, `version` (the package's), `state` (`hidden`,
///   `quarantined`, `available`), `reason`, `actor`;
/// - `redacted`, `unredacted`: `sha256`, `path` (where known),
///   `reason`, `actor`.
pub fn emit(app: &App, event: &str, repo: &str, payload: Value) -> Result<usize> {
    let Some(event) = EMITTED.iter().find(|e| **e == event) else {
        return Err(Error::Invalid(format!(
            "event {event:?}: {}",
            EMITTED.join(", ")
        )));
    };
    let mut p = match payload {
        Value::Object(m) => m,
        Value::Null => serde_json::Map::new(),
        other => {
            return Err(Error::Invalid(format!(
                "event {event}: a payload is a JSON object, not {other}"
            )));
        }
    };
    p.insert("event".into(), json!(event));
    p.insert("repo".into(), json!(repo));
    let time = p
        .get("time")
        .and_then(Value::as_i64)
        .unwrap_or_else(pkgpod_base::now);
    p.insert("time".into(), json!(time));
    let e = Event::at(event, repo, Value::Object(p));
    let to = fan_out(app, std::slice::from_ref(&e), None)?;
    Ok(to.first().map_or(0, Vec::len))
}

/// [`emit`], what fails logged: an event lost is not what it tells of
/// undone.
pub fn emit_or_log(app: &App, event: &str, repo: &str, payload: Value) {
    if let Err(e) = emit(app, event, repo, payload) {
        tracing::warn!("{repo}: webhooks of {event}: {e}");
    }
}

/// A ping to one hook, delivered with the next round.
pub fn ping(app: &App, name: &str) -> Result<i64> {
    let id = hook_id(app, name)?;
    queue(
        app,
        id,
        "ping",
        &json!({"event": "ping", "hook": name, "time": pkgpod_base::now()}),
    )
}

/// A delivery again, at once.
pub fn retry(app: &App, name: &str, delivery: i64) -> Result<()> {
    let id = hook_id(app, name)?;
    retry_of(app, To::Webhook(id), name, delivery)
}

/// Delivery `delivery` of `to` (named `name`) again, at once, whatever
/// its state: to the hook as it is now (one that failed as its URL
/// changed goes where it goes now). One of another hook's, or of none,
/// is not found.
pub(crate) fn retry_of(app: &App, to: To, name: &str, delivery: i64) -> Result<()> {
    let (q, id) = match to {
        To::Webhook(id) => (
            "UPDATE webhook_deliveries SET state = 'pending', next_try = ?1, done = NULL
             WHERE id = ?2 AND hook = ?3",
            id,
        ),
        To::ServerHook(id) => (
            "UPDATE webhook_deliveries SET state = 'pending', next_try = ?1, done = NULL
             WHERE id = ?2 AND server_hook = ?3",
            id,
        ),
    };
    let n = app
        .db
        .write(|tx| tx.execute(q, params![pkgpod_base::now(), delivery, id]))?;
    if n == 0 {
        return Err(Error::NotFound(format!("no delivery {delivery} of {name}")));
    }
    Ok(())
}

// ---- events ----

/// Where the watch stands: the last version and label seen; jobs by
/// when they ended (and those sent that second, as several end in one).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Cursor {
    version: i64,
    label: i64,
    #[serde(default)]
    job_time: i64,
    #[serde(default)]
    job_ids: Vec<i64>,
}

/// The marker (in `state`) that holds the [`Cursor`].
const CURSOR: &str = "webhooks.cursor";

/// An event of a round, for the hooks that take it.
#[derive(Debug, Clone)]
struct Event {
    /// The deliveries' event: `job-failed` for a job that failed.
    kind: String,
    repo: String,
    payload: Value,
    /// A hook made after this second does not take it: when it
    /// happened (a `recovered`: when its `failing` did).
    from: i64,
    /// The hooks it goes to, if not all that take it: those a
    /// `recovered`'s `failing` went to.
    only: Option<Vec<i64>>,
    /// The source a `failing` tells of: where it went is kept for its
    /// `recovered` ([`Gate::record`]).
    failing: Option<SourceKey>,
    /// The new version a `version` tells of: the repository's hooks
    /// after publish are told too ([`crate::hooks::after`]).
    version: Option<NewVersion>,
}

impl Event {
    /// What happened at `time` (the payload's), for every hook made by
    /// then that takes it.
    fn at(kind: &str, repo: &str, payload: Value) -> Event {
        Event {
            kind: kind.to_string(),
            repo: repo.to_string(),
            from: payload["time"].as_i64().unwrap_or(0),
            payload,
            only: None,
            failing: None,
            version: None,
        }
    }
}

/// The events since the cursor, and the cursor after them, to be saved
/// with their deliveries ([`fan_out`]) if it moved. A new cursor starts
/// at what is there now: no history is sent.
fn scan(app: &App) -> Result<(Vec<Event>, Option<Cursor>)> {
    let cur: Option<Cursor> =
        crate::auth::keys::get_state(&app.db, CURSOR)?.and_then(|s| serde_json::from_str(&s).ok());
    let now_max = |sql: &str| -> Result<i64> {
        Ok(app
            .db
            .read(|c| c.query_row(sql, [], |r| r.get::<_, Option<i64>>(0)))?
            .unwrap_or(0))
    };
    let Some(mut cur) = cur else {
        let c = Cursor {
            version: now_max("SELECT MAX(id) FROM versions")?,
            label: now_max("SELECT MAX(id) FROM labels")?,
            job_time: now_max("SELECT MAX(finished) FROM jobs")?,
            job_ids: Vec::new(),
        };
        crate::auth::keys::set_state(
            &app.db,
            CURSOR,
            Some(&serde_json::to_string(&c).expect("json")),
        )?;
        return Ok((Vec::new(), None));
    };
    let mut out = Vec::new();
    // The labels there were before this round's.
    let labels_before = cur.label;
    type VersionRow = (i64, String, String, i64, String, String, i64, bool, i64);
    let versions: Vec<VersionRow> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT v.id, r.name, r.format, v.seq, v.summary, v.actor, v.created, v.detached,
                    v.repo
             FROM versions v JOIN repos r ON r.id = v.repo WHERE v.id > ?1 ORDER BY v.id LIMIT 500",
        )?;
        st.query_map([cur.version], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    for (id, repo, format, seq, summary, actor, time, detached, repo_id) in versions {
        cur.version = id;
        // A detached version (a hotfix on a label) is not the current
        // one: a deploy that follows the current version skips it.
        let mut e = Event::at(
            "version",
            &repo,
            json!({"event": "version", "repo": repo, "format": format, "version": seq,
                   "detached": detached, "summary": summary, "actor": actor, "time": time}),
        );
        e.version = Some(NewVersion {
            repo: repo_id,
            id,
            time,
        });
        out.push(e);
        // The rolling labels followed it, in place (their rows kept):
        // those there before this round and rolling still (one set
        // since is told as set).
        if !detached {
            for label in rolling(app, repo_id, labels_before)? {
                out.push(Event::at(
                    "label",
                    &repo,
                    json!({"event": "label", "repo": repo, "label": label, "version": seq,
                           "rolling": true, "actor": actor, "time": time}),
                ));
            }
        }
    }
    let labels: Vec<(i64, String, String, i64, String, i64)> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT l.id, r.name, l.name, v.seq, l.actor, l.created
             FROM labels l JOIN repos r ON r.id = l.repo JOIN versions v ON v.id = l.version
             WHERE l.id > ?1 ORDER BY l.id LIMIT 500",
        )?;
        st.query_map([cur.label], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    for (id, repo, label, seq, actor, time) in labels {
        cur.label = id;
        out.push(Event::at(
            "label",
            &repo,
            json!({"event": "label", "repo": repo, "label": label, "version": seq,
                   "actor": actor, "time": time}),
        ));
    }
    // Jobs in the order they ended, whatever their ids (a long sync
    // that still runs holds none back).
    let jobs: Vec<(i64, String, String, String, String, i64, String)> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT j.id, r.name, j.kind, j.state, j.summary, j.finished, j.actor
             FROM jobs j JOIN repos r ON r.id = j.repo
             WHERE j.finished >= ?1 ORDER BY j.finished, j.id LIMIT 500",
        )?;
        st.query_map([cur.job_time], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    for (id, repo, kind, state, summary, time, actor) in jobs {
        if time == cur.job_time && cur.job_ids.contains(&id) {
            continue;
        }
        if time > cur.job_time {
            cur.job_time = time;
            cur.job_ids.clear();
        }
        cur.job_ids.push(id);
        out.push(Event::at(
            if state == "ok" { "job" } else { "job-failed" },
            &repo,
            json!({"event": "job", "repo": repo, "job": id, "kind": kind, "state": state,
                   "summary": summary, "actor": actor, "time": time}),
        ));
    }
    let moved = (!out.is_empty()).then_some(cur);
    Ok((out, moved))
}

/// The rolling labels of repository `repo` (its id) of an id up to
/// `upto`, by name.
fn rolling(app: &App, repo: i64, upto: i64) -> Result<Vec<String>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT name FROM labels WHERE repo = ?1 AND kind = 'rolling' AND id <= ?2
             ORDER BY name",
        )?;
        st.query_map(params![repo, upto], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?)
}

/// A source as the [`Gate`] keys it: proxy, generation, fallback.
type SourceKey = (i64, i64, Option<String>);

fn source_key(c: &SourceChange) -> SourceKey {
    (c.repo, c.generation, c.fallback.clone())
}

/// What the [`Gate`] tells of a source: the change, when it happened
/// (when the gate was given it, within the second), and for a
/// `recovered` the hooks its `failing` went to and when that happened.
#[derive(Debug, Clone, PartialEq)]
struct Told {
    change: SourceChange,
    at: i64,
    to: Option<(Vec<i64>, i64)>,
}

/// Which of what proxies' sources did ([`SourceChange`]) is told, and
/// when: one `failing` an hour at most for each proxy; another (a source
/// that fails again, or another source) is held until the proxy's hour
/// is over, then told if the source did not answer meanwhile, as of when
/// it began to fail. A `recovered` is told only for a source whose
/// `failing` was, and only to the hooks that `failing` went to, so a
/// receiver sees them in pairs, and an outage after a flap is told late
/// but never lost. What it keeps of a proxy deleted since, or of an
/// upstream it left, goes ([`Gate::keep_only`]).
#[derive(Default)]
struct Gate {
    /// When each proxy's last `failing` was told.
    last: HashMap<i64, i64>,
    /// The sources whose `failing` was told and that did not answer
    /// since: when it happened, and the hooks it went to, once the
    /// round's fan-out says ([`Gate::record`]).
    told: HashMap<SourceKey, (i64, Option<Vec<i64>>)>,
    /// The `failing`s not told yet, and when each happened, oldest
    /// first.
    held: Vec<(SourceChange, i64)>,
    /// The `recovered`s of sources whose `failing` was told in the same
    /// round: told the next, once where that went is known.
    next: Vec<(SourceChange, i64)>,
}

impl Gate {
    /// What of `changes`, which happened at `now` (Unix seconds), is
    /// told now, what was held and may be told now first.
    fn pass(&mut self, changes: Vec<SourceChange>, now: i64) -> Vec<Told> {
        self.last.retain(|_, t| now - *t < UPSTREAM_EVERY);
        // An upstream changed: what its proxy's sources did before is
        // over (no answer comes for them).
        for c in &changes {
            let older = |k: (i64, i64)| k.0 == c.repo && k.1 < c.generation;
            self.held.retain(|(h, _)| !older((h.repo, h.generation)));
            self.next.retain(|(h, _)| !older((h.repo, h.generation)));
            self.told.retain(|t, _| !older((t.0, t.1)));
        }
        let mut out = Vec::new();
        let next = std::mem::take(&mut self.next);
        let held = std::mem::take(&mut self.held);
        let new = changes.into_iter().map(|c| (c, now));
        for (c, at) in next.into_iter().chain(held).chain(new) {
            let key = source_key(&c);
            if !c.failing {
                // Answered before its failing was told: nothing to tell.
                if let Some(i) = self.held.iter().position(|(h, _)| source_key(h) == key) {
                    self.held.remove(i);
                    continue;
                }
                match self.told.get(&key) {
                    Some((_, Some(_))) => {
                        let to = self
                            .told
                            .remove(&key)
                            .and_then(|(since, to)| Some((to?, since)));
                        out.push(Told { change: c, at, to });
                    }
                    Some((_, None)) => self.next.push((c, at)),
                    None => {}
                }
            } else if let hash_map::Entry::Vacant(e) = self.last.entry(c.repo) {
                e.insert(now);
                self.told.insert(key, (at, None));
                out.push(Told {
                    change: c,
                    at,
                    to: None,
                });
            } else {
                self.held.push((c, at));
            }
        }
        out
    }

    /// The `failing` of source `key` told this round went to `hooks`
    /// (none where its round's fan-out failed): its `recovered` goes to
    /// them alone.
    fn record(&mut self, key: &SourceKey, hooks: Vec<i64>) {
        if let Some((_, to @ None)) = self.told.get_mut(key) {
            *to = Some(hooks);
        }
    }

    /// The proxies it keeps a source of, told or held.
    fn repos(&self) -> Vec<i64> {
        let mut v: Vec<i64> = self.told.keys().map(|t| t.0).collect();
        v.extend(self.held.iter().chain(&self.next).map(|(h, _)| h.repo));
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Of the sources it keeps, those of the proxies in `now` at the
    /// generation `now` gives each (the upstream it has now), as
    /// [`generations`] read them for [`Gate::repos`]: no answer comes
    /// for those of a proxy deleted since or of an upstream it left,
    /// which would stay told for good, or be told late for nothing.
    fn keep_only(&mut self, now: &HashMap<i64, i64>) {
        let live = |repo: i64, generation: i64| now.get(&repo) == Some(&generation);
        self.told.retain(|t, _| live(t.0, t.1));
        self.held.retain(|(h, _)| live(h.repo, h.generation));
        self.next.retain(|(h, _)| live(h.repo, h.generation));
    }
}

/// The upstream generation now of each of proxies `repos` there still
/// is (a deleted one is left out).
fn generations(app: &App, repos: &[i64]) -> Result<HashMap<i64, i64>> {
    let mut out = HashMap::new();
    for &r in repos {
        match app.engine.upstream_gen(r) {
            Ok(g) => {
                out.insert(r, g);
            }
            Err(pkgpod_engine::Error::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

/// `upstream` events of what proxies' sources did: the repository and
/// the origin, no more (where the fetch did not know the origin, it is
/// the upstream's as set), and when it happened. A proxy deleted since,
/// or whose upstream changed since, tells nothing.
fn upstream_events(app: &App, told: &[Told]) -> Result<Vec<Event>> {
    let mut out = Vec::new();
    for Told { change: c, at, to } in told {
        let Some(now) = crate::fetch::upstream_now(app, c.repo)? else {
            continue;
        };
        if now.generation != c.generation {
            continue;
        }
        let origin = match (&c.origin, &c.fallback) {
            (Some(o), _) => Some(o.clone()),
            (None, None) => now.upstream.as_ref().map(|u| u.origin().to_string()),
            (None, Some(_)) => None,
        };
        let Some(origin) = origin else {
            continue;
        };
        let state = if c.failing { "failing" } else { "recovered" };
        let mut e = Event::at(
            "upstream",
            &now.name,
            json!({"event": "upstream", "repo": now.name, "origin": origin, "state": state,
                   "time": at}),
        );
        if c.failing {
            e.failing = Some(source_key(c));
        } else {
            // To the hooks its failing went to, made by then (not one
            // made since under a removed one's id).
            let (hooks, since) = to.clone().unwrap_or_default();
            e.only = Some(hooks);
            e.from = since;
        }
        out.push(e);
    }
    Ok(out)
}

/// Queues the events for the hooks that take them, and saves `cursor`
/// (where the watch stands after them) with them, in one write: the
/// events of a round that failed are read again. A hook takes what
/// happened from the second it was made on, never what happened before,
/// however late the watch reads it; a `recovered`, if it took its
/// `failing`. Returns the hooks each event was queued for.
fn fan_out(app: &App, events: &[Event], cursor: Option<&Cursor>) -> Result<Vec<Vec<i64>>> {
    if events.is_empty() && cursor.is_none() {
        return Ok(Vec::new());
    }
    // The new versions' hooks after publish, queued with them.
    let new: Vec<(usize, (&str, NewVersion))> = events
        .iter()
        .enumerate()
        .filter_map(|(i, e)| Some((i, (e.repo.as_str(), e.version?))))
        .collect();
    let told = crate::hooks::after::targets(app, &new.iter().map(|(_, v)| *v).collect::<Vec<_>>())?;
    let after: HashMap<usize, (i64, Vec<i64>)> = new
        .iter()
        .zip(told)
        .map(|((i, (_, v)), to)| (*i, (v.id, to)))
        .collect();
    let all: Vec<(i64, Vec<String>, Vec<String>, i64)> = app.db.read(|c| {
        let mut st =
            c.prepare("SELECT id, events, repos, created FROM webhooks WHERE active = 1")?;
        st.query_map([], |r| {
            Ok((
                r.get(0)?,
                serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
                serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                r.get(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    app.db.write(|tx| {
        let mut sent = Vec::with_capacity(events.len());
        for (i, e) in events.iter().enumerate() {
            let mut to = Vec::new();
            for (id, evs, repos, created) in &all {
                // job-failed is a job too: a hook on job takes it.
                let wants = evs
                    .iter()
                    .any(|x| *x == e.kind || (x == "job" && e.kind == "job-failed"));
                let here = repos.is_empty() || repos.contains(&e.repo);
                let took =
                    e.from >= *created && e.only.as_ref().is_none_or(|only| only.contains(id));
                if wants && here && took {
                    queue_in(tx, *id, &e.kind, &e.payload)?;
                    to.push(*id);
                }
            }
            if let Some((version, hooks)) = after.get(&i) {
                for h in hooks {
                    crate::hooks::after::queue_in(tx, *h, *version, &e.kind, &e.payload)?;
                }
            }
            sent.push(to);
        }
        if let Some(c) = cursor {
            let c = serde_json::to_string(c).expect("json");
            crate::auth::keys::set_state_in(tx, CURSOR, Some(&c))?;
        }
        Ok::<_, Error>(sent)
    })
}

/// A webhook's URL, read as one: http(s), a query allowed, no user or
/// password.
fn webhook_url(text: &str) -> std::result::Result<HttpAddr, String> {
    match Address::parse(text.trim(), Use::Webhook) {
        Ok(Address::Http(a)) => Ok(a),
        Ok(_) => Err("a URL is http(s)://host/path".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// The client deliveries go out by: the server's Egress, at the reach
/// of a server admin's address (webhooks are theirs to set), held to
/// what that reaches still (no cloud metadata service, say).
fn client(app: &App) -> std::result::Result<Client, String> {
    let opts = Options::new(format!("pkgpod-webhook/{}", pkgpod_base::version()))
        .timeout(Duration::from_secs(15));
    app.egress()
        .client(Scope::Admin, &opts)
        .map_err(|e| format!("an HTTP client: {e}"))
}

/// Why a request got no answer: what the Egress refused, in its words;
/// else the error, its URL without its query and its user and password
/// (a hook's address may carry a token), as a delivery keeps it.
fn unanswered(mut e: reqwest::Error) -> String {
    if let Some(r) = pkgpod_net::refused(&e) {
        return r.to_string();
    }
    if let Some(u) = e.url_mut() {
        bare_url(u);
    }
    e.to_string()
}

/// `u` without its query, fragment, user and password.
fn bare_url(u: &mut reqwest::Url) {
    u.set_query(None);
    u.set_fragment(None);
    let _ = u.set_username("");
    let _ = u.set_password(None);
}

/// What happened, in a few words and never none, without the
/// repository: a template's `{{summary}}`.
fn summary(p: &Value) -> String {
    let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
    match p["event"].as_str().unwrap_or("") {
        "version" if !s("summary").is_empty() => s("summary"),
        "version" => format!("version {}", p["version"]),
        "label" if p["rolling"] == true => {
            format!("rolling label {} on version {}", s("label"), p["version"])
        }
        "label" => format!("label {} on version {}", s("label"), p["version"]),
        "unlabel" if p["version"].is_i64() => {
            format!("label {} taken off version {}", s("label"), p["version"])
        }
        "unlabel" => format!("label {} taken off", s("label")),
        "delete" => "repository deleted".to_string(),
        "held" => because(format!("change {} held for review", p["id"]), &s("reason")),
        "released" if p["version"].is_i64() => format!(
            "held change {} released as version {}",
            p["id"], p["version"]
        ),
        "released" => format!("held change {} released", p["id"]),
        "rejected" => because(format!("held change {} rejected", p["id"]), &s("reason")),
        "state" => because(
            format!("{} {} {}", s("name"), s("version"), s("state")),
            &s("reason"),
        ),
        "redacted" | "unredacted" => {
            let what = match s("path") {
                p if p.is_empty() => s("sha256"),
                p => p,
            };
            let did = if s("event") == "redacted" {
                "redacted"
            } else {
                "redacted no more"
            };
            because(format!("{what} {did}"), &s("reason"))
        }
        "job" if s("summary").is_empty() => format!("{} {}", s("kind"), s("state")),
        "job" => format!("{} {}: {}", s("kind"), s("state"), s("summary")),
        "ping" => format!("pkgpod webhook {}: ping", s("hook")),
        "upstream" => format!("upstream {}: {}", s("origin"), s("state")),
        "mirror-lag" if s("state") == "behind" => format!(
            "{} hours behind its upstream (lag_alert_hours: {})",
            p["behind"].as_i64().unwrap_or(0) / 3600,
            p["limit"].as_i64().unwrap_or(0) / 3600
        ),
        "mirror-lag" => "caught up with its upstream".to_string(),
        "server" if !s("summary").is_empty() => s("summary"),
        "server" => format!("pkgpod: {} {}", s("subject"), s("state")),
        // Lane c (P10b).
        "token" => format!(
            "token {} of {} ends in {} day{}",
            s("name"),
            s("user"),
            p["days"],
            if p["days"] == 1 { "" } else { "s" }
        ),
        e => format!("pkgpod: {e}"),
    }
}

/// `what`, and `why` after it where there is one.
fn because(what: String, why: &str) -> String {
    match why.trim() {
        "" => what,
        why => format!("{what}: {why}"),
    }
}

/// A line of text for chat hooks.
fn text(p: &Value) -> String {
    let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
    match p["event"].as_str().unwrap_or("") {
        "version" => format!(
            "{}: version {}{} by {}: {}",
            s("repo"),
            p["version"],
            if p["detached"] == true {
                " (detached, not current)"
            } else {
                ""
            },
            s("actor"),
            s("summary")
        ),
        _ if s("repo").is_empty() => summary(p),
        _ => format!("{}: {}", s("repo"), summary(p)),
    }
}

/// Where a delivery goes, and how: a hook as [`deliver`] reads it.
struct Target {
    url: String,
    kind: String,
    secret: String,
    template: String,
    content_type: String,
}

/// Sends one delivery of `event` (payload `p`) to `to` through
/// `client`; `console` is the console's address, where it is set. Ok
/// (status) when the receiver took it.
async fn send(
    client: &Client,
    to: &Target,
    id: i64,
    event: &str,
    p: &Value,
    console: Option<&str>,
) -> std::result::Result<u16, (Option<u16>, String)> {
    let post = webhook_url(&to.url)
        .and_then(|a| client.post(&a).map_err(|e| e.to_string()))
        .map_err(|e| (None, e))?;
    let mut content_type = "application/json";
    let (body, mut req) = match to.kind.as_str() {
        "github" => {
            let b =
                json!({"event_type": format!("pkgpod-{event}"), "client_payload": p}).to_string();
            let r = post
                .bearer_auth(&to.secret)
                .header("accept", "application/vnd.github+json");
            (b, r)
        }
        "slack" => (json!({"text": text(p)}).to_string(), post),
        "template" => {
            content_type = &to.content_type;
            let json = is_json(content_type);
            (render(&to.template, json, event, p, console), post)
        }
        _ => (p.to_string(), post),
    };
    // The time of this attempt: one tried again hours later is signed
    // afresh.
    let time = pkgpod_base::now();
    req = req
        .header("content-type", content_type)
        .header("x-pkgpod-event", event)
        .header("x-pkgpod-delivery", id.to_string())
        .header("x-pkgpod-timestamp", time.to_string());
    if matches!(to.kind.as_str(), "json" | "template") && !to.secret.is_empty() {
        req = req.header("x-pkgpod-signature-256", signature(&to.secret, time, &body));
    }
    match req.body(body).send().await {
        Ok(r) if r.status().is_success() => Ok(r.status().as_u16()),
        Ok(r) => {
            let st = r.status().as_u16();
            let mut t = r.text().await.unwrap_or_default();
            if let Some((i, _)) = t.char_indices().nth(300) {
                t.truncate(i);
            }
            Err((Some(st), format!("answered {st}: {}", t.trim())))
        }
        Err(e) => Err((None, unanswered(e))),
    }
}

/// Delivers what is due.
async fn deliver(app: &Arc<App>) -> Result<usize> {
    let app2 = app.clone();
    type Due = (i64, Target, String, String, i64);
    let (due, console): (Vec<Due>, Option<String>) = crate::api::blocking(app, move |_| {
        let due = app2.db.read(|c| {
            let mut st = c.prepare(
                "SELECT d.id, h.url, h.kind, h.secret, h.template, h.content_type, d.event,
                        d.payload, d.attempts
                 FROM webhook_deliveries d JOIN webhooks h ON h.id = d.hook
                 WHERE d.state = 'pending' AND d.next_try <= ?1 ORDER BY d.id LIMIT 20",
            )?;
            st.query_map([pkgpod_base::now()], |r| {
                Ok((
                    r.get(0)?,
                    Target {
                        url: r.get(1)?,
                        kind: r.get(2)?,
                        secret: r.get(3)?,
                        template: r.get(4)?,
                        content_type: r.get(5)?,
                    },
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let console = match due.is_empty() {
            true => None,
            false => crate::ops::cli_dl::console_url(&app2),
        };
        Ok((due, console))
    })
    .await?;
    let n = due.len();
    if n == 0 {
        return Ok(0);
    }
    // Made for these: the Egress may have been made again since.
    let client = client(app);
    for (id, to, event, payload, attempts) in due {
        let p: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
        let got = match &client {
            Ok(c) => send(c, &to, id, &event, &p, console.as_deref()).await,
            Err(e) => Err((None, e.clone())),
        };
        let now = pkgpod_base::now();
        let tries = attempts + 1;
        let (state, status, error, next): (&str, Option<i64>, String, Option<i64>) = match got {
            Ok(st) => ("ok", Some(st as i64), String::new(), None),
            Err((st, e)) => match RETRY.get(attempts as usize) {
                Some(after) => ("pending", st.map(i64::from), e, Some(now + after)),
                None => ("failed", st.map(i64::from), e, None),
            },
        };
        let app2 = app.clone();
        crate::api::blocking(app, move |_| {
            app2.db.write(|tx| {
                // Not pending again once failed meanwhile (its hook
                // changed): it would go where the hook goes now.
                tx.execute(
                    "UPDATE webhook_deliveries SET state = ?1, attempts = ?2, status = ?3, error = ?4,
                       next_try = ?5, done = CASE WHEN ?1 = 'pending' THEN NULL ELSE ?6 END
                     WHERE id = ?7 AND (state = 'pending' OR ?1 != 'pending')",
                    params![state, tries, status, error, next, now, id],
                )
            })?;
            Ok(())
        })
        .await?;
    }
    Ok(n)
}

/// Watches for events and delivers them, every second, until the
/// server stops.
pub fn worker(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut rounds: u64 = 0;
        let mut gate = Gate::default();
        let hooks_running = crate::hooks::after::Running::default();
        loop {
            tick.tick().await;
            rounds += 1;
            let sources = gate.pass(app.fetch.source_changes(), pkgpod_base::now());
            // The failings told now: where each went is kept for its
            // recovered (nowhere, where the round fails).
            let mut failing: HashMap<SourceKey, Vec<i64>> = sources
                .iter()
                .filter(|t| t.change.failing)
                .map(|t| (source_key(&t.change), Vec::new()))
                .collect();
            let watched = gate.repos();
            let app2 = app.clone();
            let found = tokio::task::spawn_blocking(move || {
                // Where the gate keeps anything, its proxies as they are now.
                let now = (!watched.is_empty()).then(|| generations(&app2, &watched));
                let sent = scan(&app2).and_then(|(mut ev, cursor)| {
                    ev.extend(upstream_events(&app2, &sources)?);
                    let to = fan_out(&app2, &ev, cursor.as_ref())?;
                    Ok(ev
                        .into_iter()
                        .zip(to)
                        .filter_map(|(e, to)| Some((e.failing?, to)))
                        .collect::<Vec<_>>())
                });
                (now, sent)
            })
            .await;
            if let Ok((now, sent)) = found {
                match now {
                    Some(Ok(now)) => gate.keep_only(&now),
                    Some(Err(e)) => tracing::warn!("webhooks: {e}"),
                    None => {}
                }
                match sent {
                    Ok(sent) => failing.extend(sent),
                    Err(e) => tracing::warn!("webhooks: {e}"),
                }
            }
            for (key, hooks) in failing {
                gate.record(&key, hooks);
            }
            if let Err(e) = deliver(&app).await {
                tracing::warn!("webhooks: {e}");
            }
            if let Err(e) = crate::hooks::after::deliver(&app, &hooks_running).await {
                tracing::warn!("hooks after publish: {e}");
            }
            // Old deliveries go, once an hour.
            if rounds % 3600 == 1 {
                let app2 = app.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    app2.db.write(|tx| {
                        tx.execute(
                            "DELETE FROM webhook_deliveries WHERE state != 'pending' AND created < ?1",
                            [pkgpod_base::now() - KEPT_DAYS * 86400],
                        )
                    })
                })
                .await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A delivery is signed with the time it is sent: the HMAC of
    /// "<time>.<body>", as a receiver computes it.
    #[test]
    fn hooks_sign_the_time_and_the_body() {
        assert_eq!(
            signature("s3cret", 1700000000, r#"{"event":"ping"}"#),
            "sha256=6846770b4cb3a67aa55cb7edb85678c8c36b8caf1022a60693ee1a47db73c48d"
        );
        assert_ne!(
            signature("s3cret", 1700000001, r#"{"event":"ping"}"#),
            signature("s3cret", 1700000000, r#"{"event":"ping"}"#)
        );
    }

    /// A webhook's URL is kept in its normal form, its query too; one
    /// with a user or password is refused without being echoed.
    #[test]
    fn egress_webhook_urls_are_read_as_addresses() {
        let url = webhook_url(" HTTPS://Hooks.Example.org:443/x?a=1 ").unwrap();
        assert_eq!(url.to_string(), "https://hooks.example.org/x?a=1");
        let e = webhook_url("https://u:secret@hooks.example.org/").unwrap_err();
        assert!(!e.contains("secret"), "{e}");
        assert!(webhook_url("ftp://hooks.example.org/").is_err());
    }

    /// Deliveries go out through the Egress: though a server admin set
    /// the URL, a cloud metadata service is not posted to.
    #[tokio::test]
    async fn egress_webhooks_never_reach_a_metadata_service() {
        let egress = pkgpod_net::Egress::new(pkgpod_net::Allow::default(), None);
        let opts = Options::new("pkgpod-test").timeout(Duration::from_secs(5));
        let c = egress.client(Scope::Admin, &opts).unwrap();
        let to = Target {
            url: "http://169.254.169.254/latest/".into(),
            kind: "json".into(),
            secret: String::new(),
            template: String::new(),
            content_type: String::new(),
        };
        let e = send(&c, &to, 1, "ping", &json!({}), None).await;
        let why = "169.254.169.254: an internal address is for server admins (or upstream_allow)";
        assert_eq!(e, Err((None, why.to_string())));
    }

    /// A delivery that got no answer keeps why without the URL's query,
    /// which may carry a token.
    #[tokio::test]
    async fn hooks_unanswered_keep_no_query() {
        let egress = pkgpod_net::Egress::new(pkgpod_net::Allow::default(), None);
        let opts = Options::new("pkgpod-test").timeout(Duration::from_secs(5));
        let c = egress.client(Scope::Admin, &opts).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let to = Target {
            url: format!("http://127.0.0.1:{port}/hook?token=s3cret#x"),
            kind: "json".into(),
            secret: String::new(),
            template: String::new(),
            content_type: String::new(),
        };
        let Err((None, why)) = send(&c, &to, 1, "ping", &json!({}), None).await else {
            panic!("answered");
        };
        assert!(why.contains(&format!("127.0.0.1:{port}/hook")), "{why}");
        assert!(!why.contains("s3cret") && !why.contains("token"), "{why}");
    }

    /// A webhook `name` of `kind` for `events`, of every repository.
    fn hook(name: &str, kind: &str, events: &[&str]) -> Hook {
        Hook {
            name: name.into(),
            url: "http://127.0.0.1:9/hook".into(),
            kind: kind.into(),
            secret: None,
            has_secret: false,
            events: events.iter().map(|e| e.to_string()).collect(),
            repos: Vec::new(),
            active: true,
            template: String::new(),
            content_type: String::new(),
            created: 0,
            last: None,
        }
    }

    /// A hosted files repository `name`, made now (its version 1).
    fn hosted(app: &App, name: &str) {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
    }

    /// The server's alerts go to the active hooks of every repository
    /// that take `server`, each change of a thing's state at once, the
    /// last state told again once a UTC day; a hook of some repositories
    /// cannot take them.
    #[test]
    fn hooks_server_go_to_hooks_of_every_repository_each_change() {
        use crate::ops::disk::DiskState;
        let (_d, app) = crate::serving::proxy::tests::app();
        hosted(&app, "hello");
        put_hook(&app, hook("all", "json", &["server", "version"])).unwrap();
        put_hook(&app, hook("ver", "json", &["version"])).unwrap();
        let mut off = hook("off", "json", &["server"]);
        off.active = false;
        put_hook(&app, off).unwrap();
        let mut some = hook("some", "json", &["server"]);
        some.repos = vec!["hello".into()];
        let e = put_hook(&app, some).unwrap_err();
        assert!(e.to_string().contains("every repository"), "{e}");
        assert!(matches!(e, Error::Field { ref field, .. } if field == "repos"));
        let now = pkgpod_base::now();
        let day = now - now.rem_euclid(86400) + 86400;
        let sent = |name: &str| -> Vec<Value> {
            let mut v = deliveries(&app, name, 50).unwrap();
            v.retain(|d| d["event"] == "server");
            v
        };
        let gc = "garbage collection failed: hello";
        assert_eq!(server_event_at(&app, Alert::Gc, gc, now).unwrap(), 1);
        let got = sent("all");
        assert_eq!(got.len(), 1, "{got:?}");
        let p = &got[0]["payload"];
        let said = (&p["subject"], &p["state"], &p["summary"], &p["time"]);
        assert_eq!(
            said,
            (&json!("gc"), &json!("failed"), &json!(gc), &json!(now))
        );
        assert!(p.get("repo").is_none(), "{p}");
        assert!(sent("ver").is_empty() && sent("off").is_empty());
        // The same state again that day: told to none.
        assert_eq!(server_event_at(&app, Alert::Gc, gc, now + 1).unwrap(), 0);
        // Another filesystem's, or another state of one: told, each
        // change that day, so a disk that refuses again after a clear
        // is not left at clear; its last state again: to none.
        let disk = |of, state| Alert::Disk { of, state };
        let main = "storage main and the data directory";
        let told = |state, said, at| server_event_at(&app, disk(main, state), said, at).unwrap();
        assert_eq!(told(DiskState::Warn, "86%", now), 1);
        let big = disk("storage big", DiskState::Warn);
        assert_eq!(server_event_at(&app, big, "90%", now).unwrap(), 1);
        assert_eq!(told(DiskState::Refuse, "96%", now), 1);
        assert_eq!(told(DiskState::Ok, "50%", now), 1);
        assert_eq!(told(DiskState::Refuse, "96%", now), 1);
        assert_eq!(told(DiskState::Refuse, "97%", now + 1), 0);
        let got = sent("all");
        assert_eq!(got.len(), 6, "{got:?}");
        let p = &got[0]["payload"];
        let last = (&p["state"], &p["of"], &p["summary"]);
        assert_eq!(last, (&json!("refuse"), &json!(main), &json!("96%")));
        // The next UTC day, the last state told again, once.
        assert_eq!(told(DiskState::Refuse, "97%", day), 1);
        assert_eq!(told(DiskState::Refuse, "97%", day + 1), 0);
        assert_eq!(server_event_at(&app, Alert::Gc, gc, day).unwrap(), 1);
        assert_eq!(
            server_event_at(&app, Alert::Scrub, "1 blob", day).unwrap(),
            1
        );
        // A chat line and a template say what happened.
        let p = &sent("all")[0]["payload"];
        assert_eq!(text(p), "1 blob");
        let t = "{{event}}|{{repo}}|{{summary}}|{{actor}}|{{url}}";
        let console = Some("https://pkg.example.org");
        let filled = render(t, false, "server", p, console);
        assert_eq!(filled, "server||1 blob||https://pkg.example.org");
    }

    /// A hook fails while the last delivery tried to it did not go
    /// (failed, or to be tried again); one never tried says nothing,
    /// and an inactive hook is none.
    #[test]
    fn hooks_server_failing_are_those_whose_last_try_failed() {
        let (_d, app) = crate::serving::proxy::tests::app();
        // Each hook, whether active, and its deliveries, oldest first:
        // (state, attempts).
        type Sent<'a> = &'a [(&'a str, i64)];
        let hooks: [(&str, bool, Sent); 6] = [
            ("again", true, &[("failed", 5), ("ok", 1)]),
            ("retried", true, &[("ok", 1), ("pending", 1)]),
            ("unsent", true, &[("ok", 1), ("failed", 0)]),
            ("gone", true, &[("ok", 1), ("failed", 5), ("pending", 0)]),
            ("off", false, &[("failed", 5)]),
            ("quiet", true, &[]),
        ];
        for (name, active, sent) in hooks {
            let mut h = hook(name, "json", &["version"]);
            h.active = active;
            put_hook(&app, h).unwrap();
            let id = hook_id(&app, name).unwrap();
            for (state, attempts) in sent {
                let d = queue(&app, id, "version", &json!({})).unwrap();
                app.db
                    .write(|tx| {
                        tx.execute(
                            "UPDATE webhook_deliveries SET state = ?1, attempts = ?2 WHERE id = ?3",
                            params![state, attempts, d],
                        )
                    })
                    .unwrap();
            }
        }
        assert_eq!(failing(&app).unwrap(), ["gone", "retried"]);
    }

    /// A hook takes what happened from the second it was made on: a
    /// version of an earlier second the watch reads only after the hook
    /// was made is sent to none.
    #[test]
    fn hooks_take_only_what_happened_after_they_were_made() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(scan(&app).unwrap().0.is_empty());
        let h = put_hook(&app, hook("h", "json", &["version"])).unwrap();
        hosted(&app, "old");
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE versions SET created = ?1
                     WHERE repo = (SELECT id FROM repos WHERE name = 'old')",
                    [h.created - 1],
                )
            })
            .unwrap();
        hosted(&app, "new");
        let (events, cursor) = scan(&app).unwrap();
        assert_eq!(events.len(), 2, "{events:?}");
        // Read again until the round's deliveries are written.
        assert_eq!(scan(&app).unwrap().0.len(), 2);
        let to = fan_out(&app, &events, cursor.as_ref()).unwrap();
        let id = hook_id(&app, "h").unwrap();
        assert_eq!(to, [Vec::<i64>::new(), vec![id]]);
        let sent = deliveries(&app, "h", 10).unwrap();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["payload"]["repo"], "new", "{sent:?}");
        let (events, cursor) = scan(&app).unwrap();
        assert!(events.is_empty() && cursor.is_none(), "{events:?}");
    }

    /// A new version of hosted files repository `repo`, with `path`.
    fn put(app: &App, repo: &str, path: &str) {
        let r = app.engine.repo(repo).unwrap();
        app.engine
            .change(&r, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"hello")?;
                e.put(path, pkgpod_engine::Entry::blob(sha, size, Value::Null))?;
                Ok(format!("put {path}"))
            })
            .unwrap();
    }

    /// The events `scan` finds, with its cursor saved after them as a
    /// round does ([`fan_out`]), so the next call finds only newer ones.
    fn seen(app: &App) -> Vec<Event> {
        let (events, cursor) = scan(app).unwrap();
        fan_out(app, &events, cursor.as_ref()).unwrap();
        events
    }

    /// The labels set that `scan` finds, by name.
    fn labels_set(app: &App) -> Vec<String> {
        let events = seen(app);
        let labels = events.iter().filter(|e| e.kind == "label");
        labels
            .map(|e| e.payload["label"].as_str().unwrap().into())
            .collect()
    }

    /// A label taken off and set again, of the same name, is a label
    /// set: sent, though it is the newest label and none was set
    /// between. One moved by force is sent too.
    #[test]
    fn webhooks_a_label_set_again_after_it_was_taken_off_is_sent() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(seen(&app).is_empty());
        hosted(&app, "acme");
        app.engine
            .label("acme", "rel", None, "", false, "test")
            .unwrap();
        assert_eq!(labels_set(&app), ["rel"]);
        app.engine.unlabel("acme", "rel").unwrap();
        app.engine
            .label("acme", "rel", None, "again", false, "test")
            .unwrap();
        assert_eq!(labels_set(&app), ["rel"], "set again: not sent");
        put(&app, "acme", "a.txt");
        app.engine
            .label("acme", "rel", None, "", true, "test")
            .unwrap();
        assert_eq!(labels_set(&app), ["rel"], "moved: not sent");
    }

    /// Versions and labels made after the repository that held the
    /// newest of them was deleted are sent: no id is given again.
    #[test]
    fn webhooks_versions_after_a_deleted_repositorys_are_sent() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(seen(&app).is_empty());
        hosted(&app, "old");
        put(&app, "old", "a.txt");
        app.engine
            .label("old", "rel", None, "", false, "test")
            .unwrap();
        let ev = seen(&app);
        assert_eq!(ev.len(), 3, "{ev:?}");
        app.engine.delete_repo("old").unwrap();
        hosted(&app, "new");
        app.engine
            .label("new", "rel", None, "", false, "test")
            .unwrap();
        let events = seen(&app);
        let said: Vec<(&str, &str)> = events
            .iter()
            .map(|e| (e.kind.as_str(), e.repo.as_str()))
            .collect();
        assert_eq!(said, [("version", "new"), ("label", "new")]);
    }

    /// A hook changed to send elsewhere, to another origin or as another
    /// kind, needs its secret given again (or none): the one kept is not
    /// sent there. What was queued for it before it goes elsewhere is
    /// not sent; a change of anything else keeps both.
    #[test]
    fn hooks_sent_elsewhere_need_their_secret_again() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let save = |url: &str, kind: &str, secret: Option<&str>| {
            let mut h = hook("h", kind, &["version"]);
            h.url = url.into();
            h.secret = secret.map(String::from);
            if kind == "template" {
                h.template = "{{event}}".into();
            }
            put_hook(&app, h)
        };
        let pending = || -> Vec<(String, String)> {
            deliveries(&app, "h", 10)
                .unwrap()
                .iter()
                .map(|d| {
                    let s = |k: &str| d[k].as_str().unwrap_or("").to_string();
                    (s("state"), s("error"))
                })
                .collect()
        };
        let h = save("http://127.0.0.1:9/hook", "json", Some("s3cret")).unwrap();
        assert!(h.has_secret);
        ping(&app, "h").unwrap();
        // Its events: the same receiver, its secret and what is queued kept.
        let mut more = hook("h", "json", &["version", "label"]);
        more.url = "http://127.0.0.1:9/hook".into();
        assert!(put_hook(&app, more).unwrap().has_secret);
        assert_eq!(pending(), [("pending".into(), String::new())]);
        // Another path of the same origin: its secret kept, what was
        // queued not sent there.
        let h = save("http://127.0.0.1:9/other", "json", None).unwrap();
        assert!(h.has_secret);
        assert_eq!(pending(), [("failed".into(), NOT_SENT.into())]);
        ping(&app, "h").unwrap();
        for (url, kind) in [
            ("http://127.0.0.1:10/other", "json"),
            ("https://127.0.0.1:9/other", "json"),
            ("http://127.0.0.1:9/other", "template"),
        ] {
            let e = save(url, kind, None).unwrap_err();
            assert!(
                matches!(&e, Error::Field { field, .. } if field == "secret"),
                "{url} {kind}: {e:?}"
            );
        }
        let kept = hooks(&app).unwrap();
        assert_eq!(kept[0].url, "http://127.0.0.1:9/other");
        assert_eq!(pending()[0], ("pending".into(), String::new()));
        // Given again, or none.
        let h = save("http://127.0.0.1:10/other", "json", Some("other")).unwrap();
        assert!(h.has_secret);
        assert_eq!(pending()[0], ("failed".into(), NOT_SENT.into()));
        let h = save("http://127.0.0.1:9/other", "template", Some("")).unwrap();
        assert!(!h.has_secret);
        // With none kept, nothing to keep from elsewhere.
        assert!(save("http://127.0.0.1:11/x", "json", None).is_ok());
    }

    /// A template hook is saved with a template whose placeholders are
    /// all known, of a content type that may be sent (JSON where none
    /// is given); another kind with none.
    #[test]
    fn hooks_templates_are_checked_when_saved() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let save = |kind: &str, template: &str, ct: &str| {
            let mut h = hook("t", kind, &["version"]);
            h.template = template.into();
            h.content_type = ct.into();
            put_hook(&app, h)
        };
        let field = |e: Error| match e {
            Error::Field { field, message } => (field, message),
            e => panic!("{e:?}"),
        };
        let body = r#"{"content": "{{ repo }}: {{summary}}", "embeds": [{"x": {}}]}"#;
        let h = save("template", body, "").unwrap();
        assert_eq!(
            (h.template.as_str(), h.content_type.as_str()),
            (body, "application/json")
        );
        let h = save("template", "{{event}}", " text/plain; charset=utf-8 ").unwrap();
        assert_eq!(h.content_type, "text/plain; charset=utf-8");
        let (f, m) = field(save("template", "{{repo}} {{branch}}", "").unwrap_err());
        assert_eq!(f, "template");
        assert!(m.contains("{{branch}}") && m.contains("{{actor}}"), "{m}");
        let (f, m) = field(save("template", "{{repo}} {{repo", "").unwrap_err());
        assert!(f == "template" && m.contains("byte 9"), "{m}");
        let (f, _) = field(save("template", "  ", "").unwrap_err());
        assert_eq!(f, "template");
        let (f, _) = field(save("template", &"x".repeat(MAX_TEMPLATE + 1), "").unwrap_err());
        assert_eq!(f, "template");
        for ct in ["text", "text/plain\r\nx-a: b", "text/plaïn"] {
            let (f, _) = field(save("template", "{{event}}", ct).unwrap_err());
            assert_eq!(f, "content_type", "{ct}");
        }
        let (f, m) = field(save("json", "{{event}}", "").unwrap_err());
        assert!(f == "template" && m.contains("kind template"), "{m}");
        assert!(save("json", "", "text/plain").is_err());
        // Saved as another kind: the template goes.
        let h = save("json", "", "").unwrap();
        assert_eq!((h.template.as_str(), h.content_type.as_str()), ("", ""));
    }

    /// A template is filled in one pass (what a placeholder is filled
    /// with is never read again), JSON-escaped where the content type is
    /// JSON, as it is elsewhere; every placeholder has a value for every
    /// event, a ping's included.
    #[test]
    fn hooks_templates_fill_their_placeholders() {
        let v = json!({"event": "version", "repo": "acme", "format": "files", "version": 3,
                       "summary": "upload \"a\".txt {{repo}}\nline", "actor": "admin",
                       "time": 1700000000});
        let t = r#"{"text": "{{event}} {{repo}}@{{version}} {{summary}} by {{actor}} at {{time}} {{url}}"}"#;
        let console = Some("https://pkg.example.org");
        let json_body = render(t, true, "version", &v, console);
        let parsed: Value = serde_json::from_str(&json_body).unwrap();
        assert_eq!(
            parsed["text"],
            "version acme@3 upload \"a\".txt {{repo}}\nline by admin at \
             2023-11-14T22:13:20Z https://pkg.example.org/r/acme"
        );
        let plain = render("{{repo}}: {{summary}}", false, "version", &v, None);
        assert_eq!(plain, "acme: upload \"a\".txt {{repo}}\nline");
        assert!(is_json("Application/JSON; charset=utf-8"));
        assert!(is_json("application/vnd.acme+json"));
        assert!(!is_json("text/plain"));
        let all = "{{event}}|{{repo}}|{{version}}|{{summary}}|{{actor}}|{{time}}|{{url}}";
        let ping = json!({"event": "ping", "hook": "chat", "time": 1700000000});
        assert_eq!(
            render(all, false, "ping", &ping, None),
            "ping|||pkgpod webhook chat: ping||2023-11-14T22:13:20Z|"
        );
        let job = json!({"event": "job", "repo": "debian", "job": 7, "kind": "sync",
                         "state": "failed", "summary": "", "actor": "", "time": 1700000000});
        assert_eq!(
            render(all, false, "job-failed", &job, console),
            "job-failed|debian||sync failed||2023-11-14T22:13:20Z|https://pkg.example.org/r/debian"
        );
        let label = json!({"event": "label", "repo": "acme", "label": "rel-1", "version": 2,
                           "actor": "admin", "time": 1700000000});
        assert_eq!(
            render("{{summary}}", false, "label", &label, None),
            "label rel-1 on version 2"
        );
    }

    /// The gate passes `changes` at `now`, and the round sends each
    /// failing told to hook 7: what it told, and when each happened.
    fn round(g: &mut Gate, changes: Vec<SourceChange>, now: i64) -> Vec<(SourceChange, i64)> {
        let told = g.pass(changes, now);
        for t in &told {
            if t.change.failing {
                assert_eq!(t.to, None);
                g.record(&source_key(&t.change), vec![7]);
            } else {
                assert_eq!(t.to.as_ref().map(|t| &t.0), Some(&vec![7]), "{t:?}");
            }
        }
        told.into_iter().map(|t| (t.change, t.at)).collect()
    }

    /// A proxy's sources are told failing once an hour at most for
    /// the proxy, whichever fails: another failing is held until the
    /// hour is over and told then, as of when it began, if its source
    /// did not answer meanwhile; recovered only after a failing told, to
    /// where that went.
    #[test]
    fn hooks_upstream_failing_is_told_once_an_hour_a_proxy() {
        let c = |repo: i64, fallback: Option<&str>, failing: bool| SourceChange {
            repo,
            generation: 0,
            fallback: fallback.map(String::from),
            origin: None,
            failing,
        };
        let fb = Some("http://127.0.0.1:8/");
        let mut g = Gate::default();
        // The upstream fails, then a fallback: the first is told, the
        // other held; the fallback answers before its hour: never told.
        let told = round(&mut g, vec![c(1, None, true), c(1, fb, true)], 0);
        assert_eq!(told, [(c(1, None, true), 0)]);
        let told = round(&mut g, vec![c(1, fb, false), c(1, None, false)], 60);
        assert_eq!(told, [(c(1, None, false), 60)]);
        // Failing again within the hour (a flap, then an outage): held,
        // and told once the hour is over, as of when it began; another
        // proxy's at once.
        let told = round(&mut g, vec![c(1, None, true), c(2, None, true)], 120);
        assert_eq!(told, [(c(2, None, true), 120)]);
        assert!(round(&mut g, vec![], 3599).is_empty());
        assert_eq!(round(&mut g, vec![], 3600), [(c(1, None, true), 120)]);
        // A second source failing meanwhile: held an hour more.
        assert!(round(&mut g, vec![c(1, fb, true)], 3700).is_empty());
        let told = round(&mut g, vec![c(1, None, false)], 3800);
        assert_eq!(told, [(c(1, None, false), 3800)]);
        assert!(round(&mut g, vec![], 7199).is_empty());
        assert_eq!(round(&mut g, vec![], 7200), [(c(1, fb, true), 3700)]);
        let told = round(&mut g, vec![c(1, fb, false)], 7300);
        assert_eq!(told, [(c(1, fb, false), 7300)]);
        // Held, then the proxy's upstream changed: forgotten.
        assert!(round(&mut g, vec![c(1, None, true)], 7400).is_empty());
        let mut next = c(1, None, true);
        next.generation = 1;
        assert!(round(&mut g, vec![next.clone()], 7500).is_empty());
        assert_eq!(round(&mut g, vec![], 10800), [(next, 7500)]);
        assert!(g.held.is_empty(), "{:?}", g.held);
    }

    /// A source that fails and answers within a round: its recovered
    /// waits for the round after, once where its failing went is known,
    /// and goes there alone (nowhere, where the failing went nowhere).
    #[test]
    fn hooks_upstream_recovered_goes_where_its_failing_went() {
        let c = |failing: bool| SourceChange {
            repo: 1,
            generation: 0,
            fallback: None,
            origin: None,
            failing,
        };
        let mut g = Gate::default();
        let told = g.pass(vec![c(true), c(false)], 0);
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!((told[0].change.failing, told[0].at), (true, 0));
        assert_eq!(g.repos(), [1]);
        g.record(&source_key(&c(true)), vec![3, 5]);
        let told = g.pass(vec![], 1);
        assert_eq!(
            told,
            [Told {
                change: c(false),
                at: 0,
                to: Some((vec![3, 5], 0))
            }]
        );
        // Its failing's round failed: sent to none.
        let told = g.pass(vec![c(true)], 4000);
        assert_eq!(told.len(), 1, "{told:?}");
        g.record(&source_key(&c(true)), vec![]);
        let told = g.pass(vec![c(false)], 4001);
        assert_eq!(told[0].to, Some((vec![], 4000)));
        assert!(g.repos().is_empty());
    }

    /// What the gate keeps of a source whose proxy's upstream changed
    /// while it failed, with no change of the new one since, or whose
    /// proxy was deleted, goes: a failing told, and one held. The
    /// proxies' sources of their upstream as it is stay.
    #[test]
    fn hooks_upstream_sources_of_an_upstream_left_are_forgotten() {
        let c = |repo: i64, fallback: Option<&str>| SourceChange {
            repo,
            generation: 0,
            fallback: fallback.map(String::from),
            origin: None,
            failing: true,
        };
        let fb = Some("http://127.0.0.1:8/");
        let mut g = Gate::default();
        let told = round(
            &mut g,
            vec![c(1, None), c(1, fb), c(2, None), c(3, None)],
            0,
        );
        assert_eq!(told, [(c(1, None), 0), (c(2, None), 0), (c(3, None), 0)]);
        assert_eq!(g.repos(), [1, 2, 3]);
        // 1's upstream changed, 2 was deleted, 3 is as it was.
        g.keep_only(&HashMap::from([(1, 1), (3, 0)]));
        assert_eq!(g.repos(), [3]);
        assert!(g.held.is_empty(), "{:?}", g.held);
        // An answer of the upstream 1 left tells nothing; 3's is told.
        let mut back = vec![c(1, None), c(3, None)];
        back.iter_mut().for_each(|x| x.failing = false);
        assert_eq!(round(&mut g, back.clone(), 60), [(back[1].clone(), 60)]);
        assert!(g.repos().is_empty());
    }

    /// An upstream event names the proxy and the origin, no more: the
    /// one the fetch asked, or the upstream's as set where it does not
    /// know it. A proxy deleted since, or whose upstream changed since,
    /// tells nothing.
    #[test]
    fn hooks_upstream_events_name_the_repository_and_the_origin() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let up = "http://127.0.0.1:9/registry/";
        let r = crate::serving::proxy::tests::proxy_repo(&app, "acme", "npm", up);
        let made = put_hook(&app, hook("up", "json", &["upstream"]))
            .unwrap()
            .created;
        let id = hook_id(&app, "up").unwrap();
        let c =
            |repo: i64, fallback: Option<&str>, origin: Option<&str>, failing: bool| SourceChange {
                repo,
                generation: 0,
                fallback: fallback.map(String::from),
                origin: origin.map(String::from),
                failing,
            };
        let fb = "https://registry.example.org/y";
        let mut older = c(r.id, None, Some("http://127.0.0.1:6"), true);
        older.generation = -1;
        let t = |change: SourceChange, at: i64, to: Option<Vec<i64>>| Told {
            change,
            at,
            to: to.map(|to| (to, made)),
        };
        let told = [
            t(c(r.id, None, None, true), made + 5, None),
            t(
                c(r.id, Some(fb), Some("https://registry.example.org"), false),
                made + 7,
                Some(vec![id]),
            ),
            t(
                c(r.id + 100, None, Some("http://127.0.0.1:7"), true),
                made,
                None,
            ),
            t(older, made, None),
        ];
        let events = upstream_events(&app, &told).unwrap();
        assert_eq!(events[0].failing, Some(source_key(&told[0].change)));
        assert_eq!(fan_out(&app, &events, None).unwrap(), [vec![id], vec![id]]);
        let sent = deliveries(&app, "up", 10).unwrap();
        let payload = |i: usize| {
            let mut p = sent[i]["payload"].clone();
            p.as_object_mut().unwrap().remove("time").unwrap()
        };
        // When it happened, not when it is sent.
        assert_eq!((payload(1), payload(0)), (json!(made + 5), json!(made + 7)));
        let payload = |i: usize| {
            let mut p = sent[i]["payload"].clone();
            p.as_object_mut().unwrap().remove("time");
            p
        };
        let failing = json!({"event": "upstream", "repo": "acme",
                             "origin": "http://127.0.0.1:9", "state": "failing"});
        assert_eq!(payload(1), failing);
        let recovered = json!({"event": "upstream", "repo": "acme",
                               "origin": "https://registry.example.org", "state": "recovered"});
        assert_eq!(payload(0), recovered);
        assert_eq!(sent[1]["event"], "upstream");
        let line = text(&sent[1]["payload"]);
        assert_eq!(line, "acme: upstream http://127.0.0.1:9: failing");

        // A source that began to fail before the hook was made (its
        // failing held, told after): not sent to it, nor the recovered
        // of a failing it was not sent, nor one of a failing before it
        // was made that went to a removed hook of its id.
        let recovered = c(r.id, Some(fb), Some("https://registry.example.org"), false);
        let told = [
            t(c(r.id, None, None, true), made - 1, None),
            t(recovered.clone(), made + 9, Some(vec![])),
            Told {
                change: recovered,
                at: made + 9,
                to: Some((vec![id], made - 1)),
            },
        ];
        let events = upstream_events(&app, &told).unwrap();
        assert_eq!(events.len(), 3, "{events:?}");
        let none: Vec<i64> = Vec::new();
        assert_eq!(
            fan_out(&app, &events, None).unwrap(),
            [none.clone(), none.clone(), none]
        );
        assert_eq!(deliveries(&app, "up", 10).unwrap().len(), 2);
    }

    /// A hotfix's version is made beside the current one: its `version`
    /// event says `detached`, so a deploy that follows the current
    /// version does not take it for one; the others say they are not.
    #[test]
    fn webhooks_version_of_a_hotfix_is_detached() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(seen(&app).is_empty());
        hosted(&app, "acme");
        app.engine
            .label("acme", "rel", None, "", false, "test")
            .unwrap();
        put(&app, "acme", "a.txt");
        let plan = app
            .engine
            .plan_hotfix("acme", "rel", "rel-1", "", "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"fix")?;
                e.put(
                    "fix.txt",
                    pkgpod_engine::Entry::blob(sha, size, Value::Null),
                )?;
                Ok("put fix.txt".into())
            })
            .unwrap();
        app.engine.apply(&plan, "test").unwrap();
        let events = seen(&app);
        let versions: Vec<(i64, bool)> = events
            .iter()
            .filter(|e| e.kind == "version")
            .map(|e| {
                let p = &e.payload;
                (p["version"].as_i64().unwrap(), p["detached"] == true)
            })
            .collect();
        assert_eq!(versions, [(1, false), (2, false), (3, true)], "{events:?}");
        let hotfix = &events
            .iter()
            .rfind(|e| e.kind == "version")
            .unwrap()
            .payload;
        assert_eq!(
            text(hotfix),
            format!(
                "acme: version 3 (detached, not current) by test: {}",
                hotfix["summary"].as_str().unwrap()
            )
        );
    }

    #[test]
    fn chat_lines() {
        let t = text(
            &json!({"event": "job", "repo": "debian", "kind": "sync", "state": "failed", "summary": "rsync exited 23"}),
        );
        assert_eq!(t, "debian: sync failed: rsync exited 23");
    }

    /// The events told by what does them go at once to the active
    /// hooks that take them, of every repository or of that one, with
    /// the event, the repository and the time set (a time given kept:
    /// a hook made after it is not told); one the watch finds cannot be
    /// told so, nor a payload that is no object. Each has a summary of
    /// its own.
    #[test]
    fn webhooks_emitted_events_are_queued_for_the_hooks_that_take_them() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hosted(&app, "acme");
        put_hook(&app, hook("all", "json", &["held", "rejected"])).unwrap();
        let mut acme = hook("acme", "slack", &["held", "state", "delete"]);
        acme.repos = vec!["acme".into()];
        put_hook(&app, acme).unwrap();
        put_hook(&app, hook("none", "json", &["version"])).unwrap();
        let held = json!({"id": 3, "summary": "upload hello", "reason": "a key", "actor": "dev"});
        assert_eq!(emit(&app, "held", "acme", held).unwrap(), 2);
        assert_eq!(emit(&app, "held", "other", json!({"id": 4})).unwrap(), 1);
        assert_eq!(emit(&app, "delete", "other", Value::Null).unwrap(), 0);
        // Its time kept: a hook made after it is not told of it.
        let at =
            |t: i64| json!({"name": "hello", "version": "1.0.0", "state": "hidden", "time": t});
        assert_eq!(emit(&app, "state", "acme", at(7)).unwrap(), 0);
        let t = pkgpod_base::now() + 60;
        assert_eq!(emit(&app, "state", "acme", at(t)).unwrap(), 1);
        for bad in ["version", "label", "server", "nope"] {
            let e = emit(&app, bad, "acme", Value::Null).unwrap_err();
            assert!(
                e.to_string().contains("unlabel, delete, held"),
                "{bad}: {e}"
            );
        }
        assert!(emit(&app, "held", "acme", json!([1])).is_err());
        let queued: Vec<(String, Value)> = app
            .db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT w.name, d.payload FROM webhook_deliveries d
                     JOIN webhooks w ON w.id = d.hook ORDER BY d.id",
                )?;
                st.query_map([], |r| {
                    let p: String = r.get(1)?;
                    Ok((r.get(0)?, serde_json::from_str(&p).unwrap()))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        let to: Vec<&str> = queued.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(to, ["all", "acme", "all", "acme"]);
        let p = &queued[0].1;
        assert_eq!(p["event"], "held");
        assert_eq!(p["repo"], "acme");
        assert_eq!(p["id"], 3);
        assert!(p["time"].as_i64().unwrap() > 0);
        assert_eq!(queued[3].1["time"], t);
        assert_eq!(summary(p), "change 3 held for review: a key");
        assert_eq!(summary(&queued[3].1), "hello 1.0.0 hidden");
        let says = |p: Value| summary(&p);
        assert_eq!(
            says(json!({"event": "released", "id": 3, "version": 9})),
            "held change 3 released as version 9"
        );
        assert_eq!(
            says(json!({"event": "rejected", "id": 3, "reason": "expired after 7 days"})),
            "held change 3 rejected: expired after 7 days"
        );
        assert_eq!(
            says(json!({"event": "unlabel", "label": "rel", "version": 2})),
            "label rel taken off version 2"
        );
        assert_eq!(
            says(json!({"event": "redacted", "path": "a/key.txt", "sha256": "ab"})),
            "a/key.txt redacted"
        );
        assert_eq!(
            says(json!({"event": "unredacted", "sha256": "ab", "reason": "no key"})),
            "ab redacted no more: no key"
        );
        assert_eq!(says(json!({"event": "delete"})), "repository deleted");
        assert_eq!(
            text(
                &json!({"event": "state", "repo": "acme", "name": "hello", "version": "1.0.0",
                         "state": "quarantined"})
            ),
            "acme: hello 1.0.0 quarantined"
        );
        assert_eq!(
            fill("version", "state", &json!({"version": "1.0.0"}), None),
            "1.0.0"
        );
    }

    /// A rolling label that follows a new version is told as a label
    /// set, `rolling`, with each version it follows after the round it
    /// was set in (a detached one it does not follow); a pinned label
    /// is not told again.
    #[test]
    fn webhooks_rolling_labels_are_told_as_they_follow() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(seen(&app).is_empty());
        hosted(&app, "acme");
        let rolling = pkgpod_engine::LabelSet {
            version: None,
            note: "",
            force: false,
            kind: pkgpod_engine::LabelKind::Rolling,
        };
        app.engine
            .set_label("acme", "edge", &rolling, "test")
            .unwrap();
        app.engine
            .label("acme", "rel", None, "", false, "test")
            .unwrap();
        let first: Vec<String> = seen(&app).iter().map(|e| e.kind.clone()).collect();
        assert_eq!(first, ["version", "label", "label"]);
        put(&app, "acme", "a.txt");
        put(&app, "acme", "b.txt");
        let events = seen(&app);
        let got: Vec<(String, Value, Value)> = events
            .iter()
            .map(|e| {
                (
                    e.kind.clone(),
                    e.payload["version"].clone(),
                    e.payload["label"].clone(),
                )
            })
            .collect();
        let want = |k: &str, v: i64, l: Value| (k.to_string(), json!(v), l);
        assert_eq!(
            got,
            [
                want("version", 2, Value::Null),
                want("label", 2, json!("edge")),
                want("version", 3, Value::Null),
                want("label", 3, json!("edge")),
            ]
        );
        assert_eq!(events[1].payload["rolling"], true);
        assert_eq!(events[1].payload["actor"], "test");
        assert_eq!(
            summary(&events[1].payload),
            "rolling label edge on version 2"
        );
    }

    /// A command hook `name` of the server's, running `script` with sh,
    /// made at `created`.
    fn server_hook(app: &App, name: &str, script: &str, created: i64) {
        let argv = json!(["/bin/sh", "-c", script]).to_string();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO hooks (name, kind, argv, timeout_secs, created)
                     VALUES (?1, 'command', ?2, 30, ?3)",
                    params![name, argv, created],
                )
            })
            .unwrap();
    }

    /// The deliveries to hooks after publish, oldest first: (hook,
    /// state, attempts, error, version number).
    fn told(app: &App) -> Vec<(String, String, i64, String, i64)> {
        app.db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT k.name, d.state, d.attempts, d.error, json_extract(d.payload, '$.version')
                     FROM webhook_deliveries d JOIN hooks k ON k.id = d.server_hook ORDER BY d.id",
                )?;
                st.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    }

    /// The hooks a hosted repository names in hooks_after, made by
    /// then, are told of each new version of it, each a delivery of its
    /// own, a command given the version's event; what one notes is kept
    /// with the version's checks, and one that fails is tried again
    /// later. A hook not named, or made after, is told nothing; so is a
    /// hook of another repository's versions.
    #[tokio::test]
    async fn hooks_after_are_told_of_new_versions_and_their_notes_kept() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(seen(&app).is_empty());
        let now = pkgpod_base::now();
        let notes = r#"read -r l; v=$(echo "$l" | sed 's/.*"version":\([0-9]*\).*/\1/')
            case "$l" in *'"event":"version"'*'"repo":"acme"'*) ;; *) exit 4;; esac
            echo "{\"notes\": [\"seen $v\"]}""#;
        server_hook(&app, "notes", notes, now - 10);
        server_hook(&app, "broken", "echo 'no database' >&2; exit 3", now - 10);
        server_hook(&app, "idle", "exit 0", now - 10);
        server_hook(&app, "late", "exit 0", now + 3600);
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({"hooks_after": ["notes", "broken", "late", "notes"]}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        hosted(&app, "other");
        put(&app, "acme", "a.txt");
        put(&app, "other", "b.txt");
        seen(&app);
        let queued: Vec<(String, i64)> = told(&app).into_iter().map(|t| (t.0, t.4)).collect();
        let want = [("notes", 1), ("broken", 1), ("notes", 2), ("broken", 2)];
        assert_eq!(queued, want.map(|(h, v)| (h.to_string(), v)));
        let running = crate::hooks::after::Running::default();
        let started = crate::hooks::after::deliver(&app, &running).await.unwrap();
        assert_eq!(started, 4);
        let t = std::time::Instant::now();
        while !running.lock().unwrap().is_empty() {
            assert!(t.elapsed() < Duration::from_secs(30), "hooks still run");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let checks = app.engine.checks("acme", None).unwrap();
        assert_eq!(
            checks.get(&2),
            Some(&json!({"hooks": {"notes": ["seen 2"]}}))
        );
        assert_eq!(
            checks.get(&1),
            Some(&json!({"hooks": {"notes": ["seen 1"]}}))
        );
        assert!(app.engine.checks("other", None).unwrap().is_empty());
        let after: Vec<(String, String, i64, String)> = told(&app)
            .into_iter()
            .map(|t| (t.0, t.1, t.2, t.3))
            .collect();
        let row =
            |h: &str, st: &str, err: &str| (h.to_string(), st.to_string(), 1, err.to_string());
        let failed = "exited with 3: no database";
        assert_eq!(
            after,
            [
                row("notes", "ok", ""),
                row("broken", "pending", failed),
                row("notes", "ok", ""),
                row("broken", "pending", failed)
            ]
        );
        // Not due again before its retry.
        assert_eq!(
            crate::hooks::after::deliver(&app, &running).await.unwrap(),
            0
        );
        // A hook's names are checked as settings are saved.
        let check = |v: Value| crate::hooks::after::check_names(&app, &v);
        assert!(check(json!({"hooks_after": ["notes", "idle"]})).is_ok());
        assert!(check(json!({"hooks_after": "notes, idle"})).is_ok());
        let e = check(json!({"hooks_after": "notes,nope"})).unwrap_err();
        assert!(
            matches!(e, Error::Field { ref field, .. } if field == "hooks_after"),
            "{e}"
        );
        assert!(e.to_string().contains("no hook \"nope\""), "{e}");
    }

    /// A hook's deliveries after publishing are listed as a webhook's
    /// are, newest first, its own alone: an HTTP hook that got no
    /// answer keeps why without its address (whose query may carry a
    /// token). A hook the server does not have has none to list.
    #[tokio::test]
    async fn hooks_after_deliveries_are_listed_without_their_address() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert!(seen(&app).is_empty());
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("http://127.0.0.1:{port}/hook?token=s3cret");
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO hooks (name, kind, url, timeout_secs, created)
                     VALUES ('away', 'http', ?1, 5, 0)",
                    [&url],
                )
            })
            .unwrap();
        server_hook(&app, "idle", "exit 0", 0);
        put_hook(&app, hook("w", "json", &["version"])).unwrap();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({"hooks_after": ["away"]}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        put(&app, "acme", "a.txt");
        seen(&app);
        let running = crate::hooks::after::Running::default();
        assert_eq!(
            crate::hooks::after::deliver(&app, &running).await.unwrap(),
            2
        );
        let t = std::time::Instant::now();
        while !running.lock().unwrap().is_empty() {
            assert!(t.elapsed() < Duration::from_secs(30), "hooks still run");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let v = crate::hooks::after::deliveries(&app, "away", 50).unwrap();
        let versions: Vec<&Value> = v.iter().map(|d| &d["payload"]["version"]).collect();
        assert_eq!(versions, [&json!(2), &json!(1)], "{v:?}");
        for d in &v {
            assert_eq!(
                (&d["state"], &d["attempts"]),
                (&json!("pending"), &json!(1))
            );
            assert_eq!(
                (&d["event"], &d["status"]),
                (&json!("version"), &Value::Null)
            );
            assert!(d["next_try"].as_i64().is_some(), "{d}");
            let why = d["error"].as_str().unwrap();
            assert!(!why.is_empty(), "{d}");
            for no in ["s3cret", "token", "/hook"] {
                assert!(!why.contains(no), "{no}: {why}");
            }
        }
        // Not a webhook's, nor another hook's.
        assert!(deliveries(&app, "w", 50).unwrap().len() >= 2);
        let idle = crate::hooks::after::deliveries(&app, "idle", 50).unwrap();
        assert!(idle.is_empty(), "{idle:?}");
        let e = crate::hooks::after::deliveries(&app, "nope", 50).unwrap_err();
        assert!(matches!(e, Error::NotFound(_)), "{e}");
    }

    /// A hook's delivery after publishing is sent again as a webhook's
    /// is: due at once, whatever its state, its tries kept. One of
    /// another hook's, a webhook's or none is not found, nor a hook's
    /// by a webhook's name, and nothing changes.
    #[test]
    fn hooks_after_deliveries_are_sent_again_as_a_webhooks_are() {
        let (_d, app) = crate::serving::proxy::tests::app();
        server_hook(&app, "tell", "exit 0", 0);
        server_hook(&app, "other", "exit 0", 0);
        put_hook(&app, hook("w", "json", &["version"])).unwrap();
        let (told, other) = app
            .db
            .write(|tx| {
                let id = |n: &str| {
                    tx.query_row("SELECT id FROM hooks WHERE name = ?1", [n], |r| {
                        r.get::<_, i64>(0)
                    })
                };
                let p = json!({"event": "version", "repo": "acme", "version": 1});
                let told = crate::hooks::after::queue_in(tx, id("tell")?, 1, "version", &p)?;
                let other = crate::hooks::after::queue_in(tx, id("other")?, 1, "version", &p)?;
                tx.execute(
                    "UPDATE webhook_deliveries SET state = 'failed', attempts = 5,
                       next_try = NULL, done = 1, error = 'exited with 3' WHERE id = ?1",
                    [told],
                )?;
                Ok::<_, rusqlite::Error>((told, other))
            })
            .unwrap();
        let pinged = ping(&app, "w").unwrap();
        type Row = (String, i64, Option<i64>, Option<i64>);
        let row = |id: i64| -> Row {
            app.db
                .read(|c| {
                    c.query_row(
                        "SELECT state, attempts, next_try, done FROM webhook_deliveries
                         WHERE id = ?1",
                        [id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                })
                .unwrap()
        };
        let rows = || [row(told), row(other), row(pinged)];
        let before = rows();
        let again = crate::hooks::after::retry;
        for (name, id) in [
            ("other", told),
            ("tell", other),
            ("tell", pinged),
            ("tell", 999_999),
            ("nope", told),
        ] {
            let e = again(&app, name, id).unwrap_err();
            assert!(matches!(e, Error::NotFound(_)), "{name} {id}: {e}");
        }
        let e = retry(&app, "w", told).unwrap_err();
        assert!(matches!(e, Error::NotFound(_)), "{e}");
        assert_eq!(rows(), before);
        let now = pkgpod_base::now();
        again(&app, "tell", told).unwrap();
        let (state, tries, next, done) = row(told);
        assert_eq!((state.as_str(), tries, done), ("pending", 5, None));
        assert!(next.is_some_and(|t| t >= now && t <= now + 5), "{next:?}");
        assert_eq!(rows()[1..], before[1..]);
    }
}
