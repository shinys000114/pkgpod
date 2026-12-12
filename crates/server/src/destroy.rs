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
//! Then the right to destroy: to a repository, [`Auth::may_destroy`]
//! (a server admin, or an admin grant that may destroy; through a
//! token, one made to); to the server's own (users, teams, keys, days
//! of records), its callers as before, a token made to destroy. One
//! without it is refused 403, code `destroy_required`, before anything
//! is said of what would be lost.
//!
//! [`Auth::may_destroy`]: crate::auth::Auth::may_destroy

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Digest as _;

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
    confirmed_if(app, c, call, confirm, loss, || Ok(()))
}

/// [`confirmed`] of a call that needs the right `right` checks where it
/// destroys: before its loss is told, and again when its id comes back
/// (a right may go meanwhile).
pub fn confirmed_if(
    app: &App,
    c: &Caller,
    call: &str,
    confirm: Option<&str>,
    loss: impl FnOnce() -> Result<Option<(String, Value)>>,
    right: impl FnOnce() -> Result<()>,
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
                    drop(m);
                    return right();
                }
                _ => stale = true,
            }
        }
    }
    let Some((said, loss)) = loss()? else {
        return Ok(());
    };
    right()?;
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

/// The call key of `method` at `path` with `body`: its body hashed, so
/// that what an id is kept for holds no secret a body sends (a key's).
pub fn call(method: &str, path: &str, body: &Value) -> String {
    let h = sha2::Sha256::digest(body.to_string().as_bytes());
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    format!("{method} {path} {hex}")
}

/// Lane d (P10b): that `c` may destroy in repository `repo`
/// ([`crate::auth::Auth::may_destroy`]).
pub fn may_repo(app: &App, c: &Caller, repo: &str) -> Result<()> {
    if app.auth.may_destroy(c, repo) {
        return Ok(());
    }
    Err(refused(c, Some(repo)))
}

/// Lane d (P10b): that `c`, who may call a route of the server's own
/// that destroys, may destroy: a token only if made to.
pub fn may_server(c: &Caller) -> Result<()> {
    match &c.scope {
        Some(s) if !s.destroy || s.publisher.is_some() => Err(refused(c, None)),
        _ => Ok(()),
    }
}

/// The refusal of what cannot be undone to `c` (in `repo`).
pub fn refused(c: &Caller, repo: Option<&str>) -> Error {
    let token = c.scope.as_ref();
    let msg = match (token, repo) {
        (Some(s), _) if s.publisher.is_some() => {
            "a trusted publishing token may not do what cannot be undone".to_string()
        }
        (Some(s), _) if !s.destroy => "this token may not do what cannot be undone: log in \
             with pkgpod login --destroy (a login token for a day), or make one with \
             pkgpod token create --destroy"
            .to_string(),
        (_, Some(r)) => format!(
            "{} may not do what cannot be undone to {r}: a server admin may, or one whose \
             admin grant on it may destroy (pkgpod grant set {r} user:{} admin)",
            c.name(),
            c.name()
        ),
        (_, None) => format!("{} may not do what cannot be undone", c.name()),
    };
    Error::DestroyRequired(msg)
}

/// Lane d (P10b): whether grant `subject` (`user:<name>` or
/// `team:<name>`) on `repo` (`*`: every repository) may destroy.
pub fn grant_destroys(app: &App, repo: &str, subject: &str) -> Result<bool> {
    let (kind, name) = subject.split_once(':').unwrap_or(("", subject));
    Ok(app.db.read(|c| {
        c.query_row(
            "SELECT ifnull(max(g.destroy), 0) FROM grants g
             LEFT JOIN users u ON u.id = g.user LEFT JOIN teams t ON t.id = g.team
             WHERE g.role = 'admin'
               AND (CASE WHEN ?1 = '*' THEN g.repo IS NULL
                    ELSE g.repo = (SELECT id FROM repos WHERE name = ?1) END)
               AND ((?2 = 'user' AND u.name = ?3) OR (?2 = 'team' AND t.name = ?3))",
            rusqlite::params![repo, kind, name],
            |r| r.get::<_, i64>(0),
        )
    })? != 0)
}

/// Lane d (P10b): makes grant `subject` on `repo` (as [`grant_destroys`]
/// names it) destroy or not.
pub fn set_grant_destroys(app: &App, repo: &str, subject: &str, destroy: bool) -> Result<()> {
    let (kind, name) = subject.split_once(':').unwrap_or(("", subject));
    app.db.write(|tx| {
        tx.execute(
            "UPDATE grants SET destroy = ?4
             WHERE (CASE WHEN ?1 = '*' THEN repo IS NULL
                    ELSE repo = (SELECT id FROM repos WHERE name = ?1) END)
               AND ((?2 = 'user' AND user = (SELECT id FROM users WHERE name = ?3))
                 OR (?2 = 'team' AND team = (SELECT id FROM teams WHERE name = ?3)))",
            rusqlite::params![repo, kind, name, destroy],
        )
    })?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Scope, User};

    fn boss(scope: Option<Scope>) -> Caller {
        Caller {
            user: Some(User {
                id: 1,
                name: "boss".into(),
                admin: true,
                disabled: false,
                created: 0,
            }),
            scope,
        }
    }

    /// The server's own destroys: a session may, a token only if made
    /// to (and never a publisher's); the refusal says how to get one.
    #[test]
    fn a_token_destroys_only_if_made_to() {
        assert!(may_server(&boss(None)).is_ok());
        let made = Scope {
            destroy: true,
            ..Default::default()
        };
        assert!(may_server(&boss(Some(made))).is_ok());
        let e = may_server(&boss(Some(Scope::default()))).unwrap_err();
        assert_eq!(e.code(), "destroy_required");
        assert_eq!(e.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(e.to_string().contains("pkgpod login --destroy"), "{e}");
        let publisher = Scope {
            destroy: true,
            publisher: Some("trust:ci".into()),
            ..Default::default()
        };
        assert!(may_server(&boss(Some(publisher))).is_err());
    }

    /// A call's key holds no body it was sent, only its hash; another
    /// body is another call.
    #[test]
    fn a_calls_key_hashes_its_body() {
        let secret = json!({"secret_key": "made-up-secret"});
        let k = call("PUT", "/api/v1/keys/k", &secret);
        assert!(!k.contains("made-up-secret"), "{k}");
        assert_ne!(
            k,
            call("PUT", "/api/v1/keys/k", &json!({"secret_key": "other"}))
        );
        assert_eq!(k, call("PUT", "/api/v1/keys/k", &secret));
    }
}
