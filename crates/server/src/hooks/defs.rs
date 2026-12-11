// SPDX-License-Identifier: AGPL-3.0-only

//! Hooks as server admins define them (the `hooks` table): a command,
//! run on this host with no shell, or an HTTP endpoint, each with how
//! long it may take. Repositories pick the ones they run by name
//! (`hooks_before`; `hooks_after`). An HTTP hook's secret is kept as a
//! webhook's is and never shown back: [`HookDef::has_secret`] says
//! whether it has one. A hook a repository runs is not removed. An HTTP
//! hook is added only where the server has a `console_url`, the
//! address it downloads files from ([`super::gate::NO_CONSOLE_URL`]).

use std::time::Duration;

use pkgpod_base::addr::{Address, Use};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Hook, HookKind};
use crate::{App, Error, Result};

/// The settings of a repository that name the hooks it runs.
pub const PICKED_IN: [&str; 2] = ["hooks_before", "hooks_after"];

/// How long a hook may take unless told, and at most.
pub const TIMEOUT: i64 = 60;
pub const MAX_TIMEOUT: i64 = 600;

/// A hook as the API shows it and takes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDef {
    pub name: String,
    /// `command` or `http`; left out, the one its argv or URL says.
    #[serde(default)]
    pub kind: String,
    /// A command's program and arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// An HTTP hook's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// An HTTP hook's secret, which signs its requests: given, never
    /// shown; on a change, left out keeps the one set and "" removes it.
    #[serde(default, skip_serializing)]
    pub secret: Option<String>,
    #[serde(default)]
    pub has_secret: bool,
    /// Seconds it may take: 1 to 600, 60 unless told.
    #[serde(default)]
    pub timeout_secs: Option<i64>,
    #[serde(default)]
    pub created: i64,
    /// The repositories that run it.
    #[serde(default)]
    pub used_by: Vec<String>,
}

/// A change of a hook: what is left out stays.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookChange {
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<i64>,
}

fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(Error::field(
            "name",
            "a hook's name: letters, digits, '-', '_', '.', at most 64",
        ))
    }
}

/// An HTTP hook's address, as a webhook's is checked: http(s), in its
/// normal form.
fn check_url(url: &str) -> Result<String> {
    match Address::parse(url.trim(), Use::Webhook) {
        Ok(Address::Http(a)) => Ok(a.to_string()),
        Ok(_) => Err(Error::field("url", "a hook's URL is http(s)://host/path")),
        Err(e) => Err(Error::field("url", format!("a hook's URL: {e}"))),
    }
}

fn check_argv(argv: &[String]) -> Result<()> {
    if argv.first().is_none_or(|p| p.trim().is_empty()) {
        return Err(Error::field(
            "argv",
            "a command hook runs a program: name it",
        ));
    }
    Ok(())
}

fn check_timeout(t: i64) -> Result<()> {
    if !(1..=MAX_TIMEOUT).contains(&t) {
        return Err(Error::field(
            "timeout_secs",
            format!("a hook's time is 1 to {MAX_TIMEOUT} seconds"),
        ));
    }
    Ok(())
}

type Row = (
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
    String,
    i64,
);

const COLS: &str = "name, kind, argv, url, timeout_secs, secret, created";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn def_of((name, kind, argv, url, timeout, secret, created): Row, used_by: Vec<String>) -> HookDef {
    HookDef {
        name,
        kind,
        argv: argv.and_then(|a| serde_json::from_str(&a).ok()),
        url,
        secret: None,
        has_secret: !secret.is_empty(),
        timeout_secs: Some(timeout),
        created,
        used_by,
    }
}

fn rows(app: &App, name: Option<&str>) -> Result<Vec<Row>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(&format!(
            "SELECT {COLS} FROM hooks WHERE ?1 IS NULL OR name = ?1 ORDER BY name"
        ))?;
        st.query_map([name], row)?
            .collect::<rusqlite::Result<Vec<_>>>()
    })?)
}

/// The repositories that run hook `name`, by name.
pub fn used_by(app: &App, name: &str) -> Result<Vec<String>> {
    Ok(app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| {
            PICKED_IN
                .iter()
                .any(|k| r.setting_list(k).iter().any(|h| h == name))
        })
        .map(|r| r.name)
        .collect())
}

/// Every hook, with the repositories that run each.
pub fn list(app: &App) -> Result<Vec<HookDef>> {
    let repos = app.engine.repos()?;
    Ok(rows(app, None)?
        .into_iter()
        .map(|r| {
            let used = repos
                .iter()
                .filter(|x| PICKED_IN.iter().any(|k| x.setting_list(k).contains(&r.0)))
                .map(|x| x.name.clone())
                .collect();
            def_of(r, used)
        })
        .collect())
}

/// Hook `name`, as shown.
pub fn get(app: &App, name: &str) -> Result<HookDef> {
    let r = rows(app, Some(name))?
        .pop()
        .ok_or_else(|| Error::NotFound(format!("no hook {name}")))?;
    Ok(def_of(r, used_by(app, name)?))
}

/// Hook `name` as it is run, its secret too; none where there is none.
pub fn load(app: &App, name: &str) -> Result<Option<Hook>> {
    let Some((name, kind, argv, url, timeout, secret, _)) = rows(app, Some(name))?.pop() else {
        return Ok(None);
    };
    let kind = match (kind.as_str(), argv, url) {
        ("command", Some(argv), _) => HookKind::Command {
            argv: serde_json::from_str(&argv)
                .map_err(|e| Error::Invalid(format!("hook {name}: its argv: {e}")))?,
        },
        ("http", _, Some(url)) => HookKind::Http { url, secret },
        _ => return Err(Error::Invalid(format!("hook {name}: kind {kind}"))),
    };
    Ok(Some(Hook {
        name,
        kind,
        timeout: Duration::from_secs(timeout.clamp(1, MAX_TIMEOUT) as u64),
    }))
}

/// Adds hook `d` (a name not taken).
pub fn create(app: &App, mut d: HookDef) -> Result<HookDef> {
    d.name = d.name.trim().to_string();
    check_name(&d.name)?;
    let kind = match (d.kind.as_str(), &d.argv, &d.url) {
        ("" | "command", Some(_), None) => "command",
        ("" | "http", None, Some(_)) => "http",
        ("command" | "http" | "", _, _) => {
            return Err(Error::Invalid(
                "a hook is a command (argv) or an HTTP endpoint (url): give one".into(),
            ));
        }
        (k, _, _) => {
            return Err(Error::field("kind", format!("kind {k:?}: command or http")));
        }
    };
    if let Some(a) = &d.argv {
        check_argv(a)?;
    }
    let url = d.url.as_deref().map(check_url).transpose()?;
    // It could not download what it checks.
    if kind == "http" {
        super::gate::http_hooks_reach(app)?;
    }
    let timeout = d.timeout_secs.unwrap_or(TIMEOUT);
    check_timeout(timeout)?;
    let secret = match kind {
        "http" => d.secret.as_deref().unwrap_or("").trim().to_string(),
        _ if d.secret.as_deref().is_some_and(|s| !s.is_empty()) => {
            return Err(Error::field("secret", "a command hook has no secret"));
        }
        _ => String::new(),
    };
    let argv = d
        .argv
        .as_ref()
        .map(|a| serde_json::to_string(a).expect("a list"));
    let made = app.db.write(|tx| {
        tx.execute(
            "INSERT INTO hooks (name, kind, argv, url, timeout_secs, secret, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(name) DO NOTHING",
            params![d.name, kind, argv, url, timeout, secret, pkgpod_base::now()],
        )
    })?;
    if made == 0 {
        return Err(Error::Conflict(format!(
            "there is a hook {} already: change it (PATCH), or remove it first",
            d.name
        )));
    }
    get(app, &d.name)
}

/// Changes hook `name` as `c` says; what it leaves out stays.
pub fn change(app: &App, name: &str, c: HookChange) -> Result<HookDef> {
    let (_, kind, ..) = rows(app, Some(name))?
        .pop()
        .ok_or_else(|| Error::NotFound(format!("no hook {name}")))?;
    match kind.as_str() {
        "command" if c.url.is_some() || c.secret.is_some() => {
            return Err(Error::Invalid(format!(
                "{name} is a command hook: it has no url or secret (remove it and add it again)"
            )));
        }
        "http" if c.argv.is_some() => {
            return Err(Error::Invalid(format!(
                "{name} is an HTTP hook: it runs no command (remove it and add it again)"
            )));
        }
        _ => {}
    }
    if let Some(a) = &c.argv {
        check_argv(a)?;
    }
    let url = c.url.as_deref().map(check_url).transpose()?;
    if let Some(t) = c.timeout_secs {
        check_timeout(t)?;
    }
    let argv = c
        .argv
        .as_ref()
        .map(|a| serde_json::to_string(a).expect("a list"));
    let secret = c.secret.as_deref().map(str::trim);
    app.db.write(|tx| {
        let was: Option<(i64, Option<String>)> = tx
            .query_row("SELECT id, url FROM hooks WHERE name = ?1", [name], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        tx.execute(
            "UPDATE hooks SET argv = coalesce(?2, argv), url = coalesce(?3, url),
               secret = coalesce(?4, secret), timeout_secs = coalesce(?5, timeout_secs)
             WHERE name = ?1",
            params![name, argv, url, secret, c.timeout_secs],
        )?;
        // Queued for where it went: not sent to where it goes now, as a
        // webhook's are not.
        if let (Some((id, old)), Some(new)) = (was, &url)
            && old.as_ref() != Some(new)
        {
            tx.execute(
                "UPDATE webhook_deliveries SET state = 'failed', next_try = NULL, done = ?1,
                   error = ?2
                 WHERE state = 'pending' AND server_hook = ?3",
                params![pkgpod_base::now(), NOT_SENT, id],
            )?;
        }
        Ok::<_, rusqlite::Error>(())
    })?;
    get(app, name)
}

/// Why a delivery after publishing, queued before its HTTP hook's URL
/// changed, is not sent.
pub const NOT_SENT: &str = "not sent: the hook's URL changed after it was queued";

/// Removes hook `name`, unless a repository runs it (the refusal names
/// them).
pub fn remove(app: &App, name: &str) -> Result<()> {
    let used = used_by(app, name)?;
    if !used.is_empty() {
        return Err(Error::Conflict(format!(
            "hook {name} is named in hooks_before or hooks_after of {}: take it out of their settings first",
            used.join(", ")
        )));
    }
    let n = app
        .db
        .write(|tx| tx.execute("DELETE FROM hooks WHERE name = ?1", [name]))?;
    if n == 0 {
        return Err(Error::NotFound(format!("no hook {name}")));
    }
    Ok(())
}

/// Refuses repository settings `s` that name a hook there is not (in
/// [`PICKED_IN`]).
pub fn check_picked(app: &App, s: &Value) -> Result<()> {
    for key in PICKED_IN {
        let names: Vec<String> = match s.get(key) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            Some(Value::String(t)) => pkgpod_engine::settings::list_items(t)
                .into_iter()
                .map(String::from)
                .collect(),
            _ => continue,
        };
        if names.is_empty() {
            continue;
        }
        let have: Vec<String> = rows(app, None)?.into_iter().map(|r| r.0).collect();
        if let Some(n) = names.iter().find(|n| !have.contains(n)) {
            return Err(Error::field(
                key,
                format!("there is no hook {n:?} (pkgpod hooks list)"),
            ));
        }
    }
    Ok(())
}
