// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): the credential a request is made with, told
//! (`GET /api/v1/me`) and deleted (`DELETE /api/v1/me/token`, what a
//! client's logout calls). Every kind is told alike: a console session,
//! a user's password, and each kind of token (a user's, a login's, a
//! trust rule's for a user (exchanged), a host's, a repository's, and a
//! trust rule's of no user); nothing secret.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::{Caller, entry_repo};
use crate::{App, Error, Result};

/// The credential a request was made with.
#[derive(Debug)]
enum Sent {
    /// A console session's cookie.
    Session,
    /// A user's name and password (HTTP Basic).
    Password,
    /// A row of `tokens` of a user: its id, kind (`user`, `login`,
    /// `trust` (a trust rule gave it for a CI job's OIDC token) or
    /// `host`), name, and the trust rule that gave it.
    Token {
        id: i64,
        kind: String,
        name: String,
        rule: Option<String>,
    },
    /// A repository's token: its id (none once deleted meanwhile), name
    /// and repository.
    Repo {
        id: Option<i64>,
        name: String,
        repo: String,
    },
    /// A trust rule's token of no user (`trust:<rule>`).
    Publisher { rule: String },
}

impl Sent {
    /// Its kind, as the answers name it.
    fn kind(&self) -> &str {
        match self {
            Sent::Session => "session",
            Sent::Password => "password",
            Sent::Token { kind, .. } => kind,
            Sent::Repo { .. } => "repo",
            Sent::Publisher { .. } => "publisher",
        }
    }
}

/// What caller `c`, of a request with headers `h`, sent.
fn sent_of(app: &App, c: &Caller, h: &HeaderMap) -> Result<Sent> {
    let Some(s) = &c.scope else {
        return Ok(if h.contains_key(header::AUTHORIZATION) {
            Sent::Password
        } else {
            Sent::Session
        });
    };
    if let Some(id) = s.id {
        // Deleted since it was read: it is no credential now.
        let (kind, name, rule) = app.auth.token_brief(id)?.ok_or(Error::Unauthorized)?;
        return Ok(Sent::Token {
            id,
            kind,
            name,
            rule,
        });
    }
    let named = s.publisher.as_deref().unwrap_or_default();
    if c.is_repo_token() {
        let name = named
            .strip_suffix(crate::auth::repo_token::MARK)
            .unwrap_or(named);
        let repo = s.repos.first().map(|e| entry_repo(e)).unwrap_or_default();
        return Ok(Sent::Repo {
            id: app.auth.repo_token_id(repo, name)?,
            name: name.to_string(),
            repo: repo.to_string(),
        });
    }
    Ok(Sent::Publisher {
        rule: named.strip_prefix("trust:").unwrap_or(named).to_string(),
    })
}

/// The caller: their user (none for a repository's token, or a trust
/// rule's of no user), and what they sent: its kind, id, name, the
/// trust rule or repository it stands for, the most it may do, the
/// repositories it is limited to, when it ends and whether it may
/// destroy.
pub(crate) async fn me(State(app): St, Who(c): Who, h: HeaderMap) -> Result<Json<Value>> {
    if c.is_anonymous() {
        return Err(Error::Unauthorized);
    }
    blocking(&app, move |app| {
        let sent = sent_of(app, &c, &h)?;
        let s = c.scope.as_ref();
        let (id, name, rule, repo) = match &sent {
            Sent::Token { id, name, rule, .. } => {
                (Some(*id), Some(name.clone()), rule.clone(), None)
            }
            Sent::Repo { id, name, repo } => (*id, Some(name.clone()), None, Some(repo.clone())),
            Sent::Publisher { rule } => (None, None, Some(rule.clone()), None),
            Sent::Session | Sent::Password => (None, None, None, None),
        };
        Ok(Json(json!({
            "user": c.user,
            "token": s.is_some(),
            "expires": s.and_then(|s| s.expires),
            "kind": sent.kind(),
            "id": id,
            "name": name,
            "rule": rule,
            "repo": repo,
            "role": s.map(|s| s.role),
            "repos": s.map(|s| s.repos.clone()).unwrap_or_default(),
            "destroy": s.map(|s| s.destroy),
        })))
    })
    .await
}

/// Deletes the token the request is made with, whatever its kind,
/// audited as its kind's deletes are; a session or a password is no
/// token (400).
pub(crate) async fn me_token_delete(
    State(app): St,
    Who(c): Who,
    h: HeaderMap,
) -> Result<StatusCode> {
    if c.is_anonymous() {
        return Err(Error::Unauthorized);
    }
    blocking(&app, move |app| {
        match sent_of(app, &c, &h)? {
            Sent::Session | Sent::Password => {
                return Err(Error::Invalid(
                    "not a token: this request is signed in with a session or a password, \
                     which has no token to delete"
                        .into(),
                ));
            }
            Sent::Token { id, .. } => {
                let whose = app.auth.delete_token(id, None)?;
                app.auth
                    .audit(c.name(), "token delete", &whose, &id.to_string());
            }
            Sent::Repo { id, name, repo } => {
                let gone = || Error::Unauthorized;
                let r = app.engine.repo(&repo).map_err(|_| gone())?;
                app.auth
                    .revoke_repo_token(&repo, id.ok_or_else(gone)?)?
                    .ok_or_else(gone)?;
                let detail = format!("{name}{}", crate::auth::repo_token::MARK);
                app.auth
                    .audit_repo(c.name(), "repo token revoke", r.id, &repo, &detail);
            }
            Sent::Publisher { rule } => {
                let token = sent_token(&h).ok_or(Error::Unauthorized)?;
                if !app.auth.delete_publisher_token(&token)? {
                    return Err(Error::Unauthorized);
                }
                app.auth.audit(c.name(), "trust token delete", &rule, "");
            }
        }
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// The token a request's Authorization header carries, as the server
/// takes one ([`crate::serving::basic_caller`]): Bearer or Token, alone
/// (as cargo sends it), or as a Basic password.
fn sent_token(h: &HeaderMap) -> Option<String> {
    use base64::Engine;
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    if let Some(t) = v
        .strip_prefix("Bearer ")
        .or_else(|| v.strip_prefix("Token "))
    {
        return Some(t.trim().to_string());
    }
    if v.starts_with(crate::auth::TOKEN_PREFIX) {
        return Some(v.trim().to_string());
    }
    let b = base64::engine::general_purpose::STANDARD
        .decode(v.strip_prefix("Basic ")?.trim())
        .ok()?;
    let s = String::from_utf8(b).ok()?;
    Some(s.split_once(':')?.1.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The token is read from each of the places a client sends it.
    #[test]
    fn sent_token_read_as_clients_send_it() {
        use base64::Engine;
        let t = "pkgpod_hello";
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("__token__:{t}"));
        for v in [
            format!("Bearer {t}"),
            format!("Token {t}"),
            t.to_string(),
            format!("Basic {basic}"),
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, v.parse().unwrap());
            assert_eq!(sent_token(&h).as_deref(), Some(t), "{v}");
        }
        assert_eq!(sent_token(&HeaderMap::new()), None);
    }
}
