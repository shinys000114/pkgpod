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

use crate::auth::{Caller, Role};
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
/// that destroys, may destroy: a token only if made to, and (lane p,
/// P10e) only of role admin, whatever its `destroy` says.
pub fn may_server(c: &Caller) -> Result<()> {
    match &c.scope {
        Some(s) if !s.destroy || s.publisher.is_some() || s.role != Role::Admin => {
            Err(refused(c, None))
        }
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
             with pkgpod login --admin --destroy (a login token for a day), or make one with \
             pkgpod token create --destroy"
            .to_string(),
        // Lane p (P10e): none made so any more; one made before is
        // refused as plainly.
        (Some(s), _) if s.role != Role::Admin => {
            "this token may not do what cannot be undone: it is not of role admin".to_string()
        }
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

/// The loss of deleting user `name`: its grants, tokens and teams;
/// lane s (P10c): its linked accounts and console sessions where it
/// has any, and the repositories it is the only admin of, left with
/// none; lane y (P10d): the trust rules that act as it, which go with
/// it.
pub fn user_loss(app: &App, name: &str) -> Result<(String, Value)> {
    let u = app.auth.user(name)?;
    let subject = format!("user:{name}");
    let grants: Vec<Value> = app
        .auth
        .grants(None)?
        .into_iter()
        .filter(|g| g.subject == subject)
        .map(|g| json!({"repo": g.repo, "role": g.role.as_str()}))
        .collect();
    let tokens = app.auth.tokens(Some(name))?.len() as u64;
    let now = pkgpod_base::now();
    let (teams, identities, sessions, alone, trust) = app.db.read(|c| {
        let strings = |q: &str| -> rusqlite::Result<Vec<String>> {
            let mut st = c.prepare(q)?;
            st.query_map([u.id], |r| r.get(0))?.collect()
        };
        let teams = strings(
            "SELECT t.name FROM team_members m JOIN teams t ON t.id = m.team
             WHERE m.user = ?1 ORDER BY t.name",
        )?;
        let identities = strings(
            "SELECT i.name || ' (' || coalesce(x.username, x.subject) || ')' FROM identities x
               JOIN idps i ON i.id = x.idp WHERE x.user = ?1 ORDER BY i.name",
        )?;
        let sessions: i64 = c.query_row(
            "SELECT count(*) FROM sessions WHERE user = ?1 AND expires > ?2",
            rusqlite::params![u.id, now],
            |r| r.get(0),
        )?;
        let sessions = sessions as u64;
        let trust = strings("SELECT name FROM trust_rules WHERE user = ?1 ORDER BY name")?;
        let alone = only_admin_of(c, u.id)?;
        Ok::<_, rusqlite::Error>((teams, identities, sessions, alone, trust))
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
    names.extend(identities.iter().map(|i| format!("linked account at {i}")));
    if sessions > 0 {
        names.push(count(sessions, "console session", "console sessions"));
    }
    names.extend(trust.iter().map(|t| format!("trust rule {t} acting as it")));
    names.extend(alone.iter().map(|r| format!("{r} left with no admin")));
    let mut parts = vec![
        count(grants.len() as u64, "grant", "grants"),
        count(tokens, "token", "tokens"),
        count(teams.len() as u64, "team membership", "team memberships"),
    ];
    if !identities.is_empty() {
        let n = identities.len() as u64;
        parts.push(count(n, "linked account", "linked accounts"));
    }
    if sessions > 0 {
        parts.push(count(sessions, "console session", "console sessions"));
    }
    if !trust.is_empty() {
        let n = trust.len() as u64;
        parts.push(count(
            n,
            "trust rule acting as it",
            "trust rules acting as it",
        ));
    }
    let mut said = format!("Deleting user {name} takes away {}.", and_list(&parts));
    if !alone.is_empty() {
        said += &format!(" It leaves {} with no admin.", and_list(&alone));
    }
    Ok((
        said,
        json!({"grants": grants, "tokens": tokens, "teams": teams, "identities": identities,
               "sessions": sessions, "trust_rules": trust, "only_admin_of": alone,
               "names": names}),
    ))
}

/// `items` in words: "a", "a and b", "a, b and c".
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The repositories user `user` (its id) is the only admin of, by a
/// grant of its own or of a team of its, on each or on every one: no
/// other enabled user is, by theirs (a server admin is not counted).
/// As the offboarding plan reads them (api/access.rs).
fn only_admin_of(c: &rusqlite::Connection, user: i64) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare(
        "SELECT DISTINCT r.name FROM repos r
         WHERE (EXISTS (SELECT 1 FROM grants g WHERE (g.repo = r.id OR g.repo IS NULL)
                        AND g.user = ?1 AND g.role = 'admin')
             OR EXISTS (SELECT 1 FROM grants g JOIN team_members m ON m.team = g.team
                        WHERE (g.repo = r.id OR g.repo IS NULL) AND m.user = ?1
                          AND g.role = 'admin'))
           AND NOT EXISTS (SELECT 1 FROM grants g JOIN users o ON o.id = g.user
                           WHERE (g.repo = r.id OR g.repo IS NULL) AND g.role = 'admin'
                             AND o.id != ?1 AND NOT o.disabled)
           AND NOT EXISTS (SELECT 1 FROM grants g JOIN team_members m ON m.team = g.team
                             JOIN users o ON o.id = m.user
                           WHERE (g.repo = r.id OR g.repo IS NULL) AND g.role = 'admin'
                             AND o.id != ?1 AND NOT o.disabled)
         ORDER BY r.name",
    )?;
    st.query_map([user], |r| r.get(0))?.collect()
}

/// The loss of deleting team `name`: its grants and its members' place;
/// lane y (P10d): the sign-in group rules that put people in it, which
/// go with it.
pub fn team_loss(app: &App, name: &str) -> Result<(String, Value)> {
    let subject = format!("team:{name}");
    let (members, rules) = app.db.read(|c| {
        let strings = |q: &str| -> rusqlite::Result<Vec<String>> {
            let mut st = c.prepare(q)?;
            st.query_map([name], |r| r.get(0))?.collect()
        };
        let members = strings(
            "SELECT u.name FROM team_members m JOIN teams t ON t.id = m.team
             JOIN users u ON u.id = m.user WHERE t.name = ?1 ORDER BY u.name",
        )?;
        let rules = strings(
            "SELECT i.name || ': ' || g.pattern FROM idp_group_rules g
               JOIN idps i ON i.id = g.idp JOIN teams t ON t.id = g.team
             WHERE t.name = ?1 ORDER BY i.name, g.id",
        )?;
        Ok::<_, rusqlite::Error>((members, rules))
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
    names.extend(rules.iter().map(|r| format!("sign-in rule {r}")));
    let mut said = format!(
        "Deleting team {name} takes away {} from {}.",
        count(grants.len() as u64, "grant", "grants"),
        count(members.len() as u64, "member", "members"),
    );
    if !rules.is_empty() {
        let n = rules.len() as u64;
        said += &format!(
            " It removes {} that put people in it at sign-in.",
            count(n, "group rule", "group rules")
        );
    }
    Ok((
        said,
        json!({"grants": grants, "members": members, "rules": rules, "names": names}),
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
            role: Role::Admin,
            ..Default::default()
        };
        assert!(may_server(&boss(Some(made))).is_ok());
        // Lane p (P10e): of role write, its destroy does nothing.
        let writes = Scope {
            destroy: true,
            role: Role::Write,
            ..Default::default()
        };
        let e = may_server(&boss(Some(writes))).unwrap_err();
        assert_eq!(e.code(), "destroy_required");
        assert!(e.to_string().contains("not of role admin"), "{e}");
        let e = may_server(&boss(Some(Scope::default()))).unwrap_err();
        assert_eq!(e.code(), "destroy_required");
        assert_eq!(e.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(
            e.to_string().contains("pkgpod login --admin --destroy"),
            "{e}"
        );
        let publisher = Scope {
            destroy: true,
            role: Role::Admin,
            publisher: Some("trust:ci".into()),
            ..Default::default()
        };
        assert!(may_server(&boss(Some(publisher))).is_err());
    }

    /// Lane s (P10c): deleting a user names its linked accounts, its
    /// console sessions and the repositories it is the only admin of,
    /// besides its grants, tokens and teams; lane y (P10d): and the
    /// trust rules acting as it. With none of those, the sentence is as
    /// it was. Deleting a team names the sign-in group rules that put
    /// people in it.
    #[test]
    fn a_users_loss_names_links_sessions_and_lone_repositories() {
        use crate::auth::{NewSession, Role, SessionState, TokenKind};
        let (_d, app) = crate::serving::proxy::tests::app();
        for name in ["acme", "debs"] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: pkgpod_engine::Kind::Hosted,
                storage: None,
                settings: json!({}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let bob = app
            .auth
            .create_user("bob", "bob-password-1", false)
            .unwrap();
        app.auth
            .create_user("carol", "carol-password-1", false)
            .unwrap();
        app.auth.grant("acme", "user:bob", Role::Admin).unwrap();
        app.auth.grant("debs", "user:bob", Role::Admin).unwrap();
        app.auth.grant("debs", "user:carol", Role::Admin).unwrap();
        app.auth.create_team("qa", Some("bob")).unwrap();
        app.auth
            .create_token("bob", "ci", &[], Role::Read, None, TokenKind::User)
            .unwrap();
        let s = NewSession {
            state: SessionState::Full,
            method: "password",
            addr: "",
            ua: "",
        };
        app.auth.start_session(&bob, &s).unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO idps (name, kind, config, created) VALUES ('corp', 'oidc', '{}', 0)",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO identities (user, idp, subject, username, created)
                     VALUES (?1, 1, 'sub-1', 'bob', 0)",
                    [bob.id],
                )?;
                tx.execute(
                    "INSERT INTO trust_rules (name, issuer, audience, claims, user, repos, write,
                                              minutes, created)
                     VALUES ('ci-publish', 'https://ci.example.org', 'pkgpod', '{}', ?1, '[]',
                             1, 10, 0)",
                    [bob.id],
                )?;
                tx.execute(
                    "INSERT INTO idp_group_rules (idp, pattern, team, role)
                     SELECT 1, 'eng-*', id, 'member' FROM teams WHERE name = 'qa'",
                    [],
                )
            })
            .unwrap();
        let (said, loss) = user_loss(&app, "bob").unwrap();
        assert_eq!(
            said,
            "Deleting user bob takes away 2 grants, 1 token, 1 team membership, \
             1 linked account, 1 console session and 1 trust rule acting as it. \
             It leaves acme with no admin."
        );
        let names = loss["names"].to_string();
        for n in [
            "linked account at corp (bob)",
            "1 console session",
            "trust rule ci-publish acting as it",
            "acme left with no admin",
        ] {
            assert!(names.contains(n), "{n}: {names}");
        }
        assert!(!names.contains("debs left"), "{names}");
        assert_eq!(loss["only_admin_of"], json!(["acme"]));
        assert_eq!(loss["trust_rules"], json!(["ci-publish"]));
        let (said, _) = user_loss(&app, "carol").unwrap();
        assert_eq!(
            said,
            "Deleting user carol takes away 1 grant, 0 tokens and 0 team memberships."
        );
        let (said, loss) = team_loss(&app, "qa").unwrap();
        assert_eq!(
            said,
            "Deleting team qa takes away 0 grants from 1 member. \
             It removes 1 group rule that put people in it at sign-in."
        );
        assert_eq!(loss["rules"], json!(["corp: eng-*"]));
        assert!(
            loss["names"]
                .to_string()
                .contains("sign-in rule corp: eng-*"),
            "{loss}"
        );
        app.auth.create_team("ops", None).unwrap();
        let (said, loss) = team_loss(&app, "ops").unwrap();
        assert_eq!(
            said,
            "Deleting team ops takes away 0 grants from 0 members."
        );
        assert_eq!(loss["rules"], json!([]));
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
