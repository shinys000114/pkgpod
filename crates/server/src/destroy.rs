// SPDX-License-Identifier: AGPL-3.0-only

//! Lane d (P10b): what cannot be undone is asked for twice. A call of a
//! Destroy route ([`crate::classes`]), or of one in `DESTROYS_WHEN`
//! whose body would destroy, first answers 428, code
//! `confirm_required`, with what it would lose (`loss`: its `names` in
//! words, and what each kind counts) and an id (`confirm`); the same
//! call again with `?confirm=<id>` does it. An id is kept
//! [`CONFIRM_FOR`] seconds, for the caller (user and token) it was given
//! to, the route and the body it was given for, and serves once.
//!
//! Who may call a route is checked first, as the call itself is: one
//! that may not is refused as before, told nothing of what it holds.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Caller;
use crate::{App, Error, Result};

/// How long a confirm id serves, in seconds.
pub const CONFIRM_FOR: i64 = 600;

/// The ids given and not used yet.
#[derive(Default)]
pub struct Confirms(Mutex<HashMap<String, Pending>>);

struct Pending {
    who: String,
    call: String,
    at: i64,
}

/// The query of a call that destroys: the id its first answer gave.
#[derive(Deserialize, Default, Clone)]
pub struct ConfirmQ {
    #[serde(default)]
    pub confirm: Option<String>,
}

impl ConfirmQ {
    pub fn id(&self) -> Option<&str> {
        self.confirm.as_deref().filter(|c| !c.is_empty())
    }
}

/// Who a confirm id is for: the user, and the token it came with.
fn who(c: &Caller) -> String {
    let token = c.scope.as_ref().and_then(|s| s.id);
    format!(
        "{}#{}",
        c.name(),
        token.map_or(String::new(), |t| t.to_string())
    )
}

/// What `c` loses by call `call` (its method, path and body, as the
/// server read them), confirmed by `confirm`: Ok where the id is the
/// one given for this call, or where `loss` finds nothing lost (None);
/// else 428 with the loss and a new id.
pub fn confirmed(
    app: &App,
    c: &Caller,
    call: &str,
    confirm: Option<&str>,
    loss: impl FnOnce() -> Result<Option<(String, Value)>>,
) -> Result<()> {
    let now = pkgpod_base::now();
    let me = who(c);
    let mut stale = false;
    {
        let mut m = app.confirms.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, p| p.at + CONFIRM_FOR >= now);
        if let Some(id) = confirm {
            match m.get(id) {
                Some(p) if p.who == me && p.call == call => {
                    m.remove(id);
                    return Ok(());
                }
                _ => stale = true,
            }
        }
    }
    let Some((said, loss)) = loss()? else {
        return Ok(());
    };
    let id = pkgpod_base::random_hex(16);
    app.confirms
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            id.clone(),
            Pending {
                who: me,
                call: call.to_string(),
                at: now,
            },
        );
    let again = if stale {
        "That confirm id is not this call's, or was used or is older than 10 minutes. "
    } else {
        ""
    };
    Err(Error::ConfirmRequired {
        message: format!(
            "{again}{said} This cannot be undone: send the same call again with ?confirm={id} within 10 minutes to do it."
        ),
        said,
        loss: Box::new(loss),
        confirm: id,
    })
}

/// The call key of `method` at `path` with `body`.
pub fn call(method: &str, path: &str, body: &Value) -> String {
    format!("{method} {path}\n{body}")
}

/// `n` things in words: "1 version", "3 versions".
pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// An engine loss as answered: its fields, and its words.
pub fn engine_loss(what: &str, l: &pkgpod_engine::loss::Loss) -> (String, Value) {
    let mut parts = Vec::new();
    if l.versions > 0 {
        parts.push(count(l.versions, "version", "versions"));
    }
    if l.held > 0 {
        parts.push(count(l.held, "held change", "held changes"));
    }
    if !l.unmeasured && (l.files > 0 || parts.is_empty()) {
        parts.push(format!(
            "{} ({})",
            count(l.files, "file", "files"),
            crate::serving::human(l.bytes)
        ));
    }
    let said = format!("{what} loses {}.", parts.join(", "));
    (said, json!(l))
}

/// The loss of deleting user `name`: its grants, tokens and teams.
pub fn user_loss(app: &App, name: &str) -> Result<(String, Value)> {
    app.auth.user(name)?;
    let subject = format!("user:{name}");
    let grants: Vec<Value> = app
        .auth
        .grants(None)?
        .into_iter()
        .filter(|g| g.subject == subject)
        .map(|g| json!({"repo": g.repo, "role": g.role.as_str()}))
        .collect();
    let tokens = app.auth.tokens(Some(name))?.len() as u64;
    let teams: Vec<String> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT t.name FROM team_members m JOIN teams t ON t.id = m.team
             JOIN users u ON u.id = m.user WHERE u.name = ?1 ORDER BY t.name",
        )?;
        st.query_map([name], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    let mut names: Vec<String> = grants
        .iter()
        .map(|g| {
            format!(
                "{} on {}",
                g["role"].as_str().unwrap_or(""),
                g["repo"].as_str().unwrap_or("")
            )
        })
        .collect();
    names.extend(teams.iter().map(|t| format!("member of team {t}")));
    if tokens > 0 {
        names.push(count(tokens, "token", "tokens"));
    }
    let said = format!(
        "Deleting user {name} takes away {}, {} and {}.",
        count(grants.len() as u64, "grant", "grants"),
        count(tokens, "token", "tokens"),
        count(teams.len() as u64, "team membership", "team memberships"),
    );
    Ok((
        said,
        json!({"grants": grants, "tokens": tokens, "teams": teams, "names": names}),
    ))
}

/// The loss of deleting team `name`: its grants and its members' place.
pub fn team_loss(app: &App, name: &str) -> Result<(String, Value)> {
    let subject = format!("team:{name}");
    let members: Vec<String> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT u.name FROM team_members m JOIN teams t ON t.id = m.team
             JOIN users u ON u.id = m.user WHERE t.name = ?1 ORDER BY u.name",
        )?;
        st.query_map([name], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    let there: bool = app.db.read(|c| {
        c.query_row(
            "SELECT EXISTS (SELECT 1 FROM teams WHERE name = ?1)",
            [name],
            |r| r.get(0),
        )
    })?;
    if !there {
        return Err(Error::NotFound(format!("no team {name}")));
    }
    let grants: Vec<Value> = app
        .auth
        .grants(None)?
        .into_iter()
        .filter(|g| g.subject == subject)
        .map(|g| json!({"repo": g.repo, "role": g.role.as_str()}))
        .collect();
    let mut names: Vec<String> = grants
        .iter()
        .map(|g| {
            format!(
                "{} on {}",
                g["role"].as_str().unwrap_or(""),
                g["repo"].as_str().unwrap_or("")
            )
        })
        .collect();
    if !members.is_empty() {
        names.push(format!("the place of {} in it", members.join(", ")));
    }
    let said = format!(
        "Deleting team {name} takes away {} from {}.",
        count(grants.len() as u64, "grant", "grants"),
        count(members.len() as u64, "member", "members"),
    );
    Ok((
        said,
        json!({"grants": grants, "members": members, "names": names}),
    ))
}

/// The loss of a key `name` removed or replaced (`how`): the
/// repositories that sign with it.
pub fn key_loss(how: &str, name: &str, repos: &[String]) -> (String, Value) {
    let said = if repos.is_empty() {
        format!("{how} key {name} loses its secret key for good; no repository signs with it.")
    } else {
        format!(
            "{how} key {name} loses its secret key for good: {} sign with it ({}).",
            count(repos.len() as u64, "repository", "repositories"),
            repos.join(", ")
        )
    };
    let names: Vec<String> = repos.iter().map(|r| format!("{r} signs with it")).collect();
    (said, json!({"repos": repos, "names": names}))
}

/// The days settings that keep fewer rows with change `set` (name, the
/// value now, the value asked): downloads_days (0 removes them all),
/// jobs_days and audit_days (0 keeps all).
pub fn days_loss(set: &[(&str, i64, i64)]) -> Option<(String, Value)> {
    let fewer: Vec<&(&str, i64, i64)> = set
        .iter()
        .filter(|(name, was, now)| match *name {
            "downloads_days" => now < was,
            _ => *now > 0 && (*was == 0 || now < was),
        })
        .collect();
    if fewer.is_empty() {
        return None;
    }
    let what = |name: &str| match name {
        "downloads_days" => "download counts",
        "jobs_days" => "ended jobs",
        _ => "audit log entries",
    };
    let names: Vec<String> = fewer
        .iter()
        .map(|(name, was, now)| {
            let kept = if *was == 0 {
                "all kept".to_string()
            } else {
                format!("{was} days kept")
            };
            if *now == 0 {
                format!("every one of the {} ({kept})", what(name))
            } else {
                format!("{} older than {now} days ({kept})", what(name))
            }
        })
        .collect();
    let settings: Vec<Value> = fewer
        .iter()
        .map(|(name, was, now)| json!({"name": name, "from": was, "to": now}))
        .collect();
    let said = format!("This removes {}.", names.join("; "));
    Some((said, json!({"settings": settings, "names": names})))
}
