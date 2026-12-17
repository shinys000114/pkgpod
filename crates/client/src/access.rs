// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, BufRead, IsTerminal, Write};

use pkgpod_model as model;
use reqwest::RequestBuilder;
use serde::{Serialize, de::DeserializeOwned};

use crate::access_args::{Identity, Permissions, Team, Token, User};
use crate::display::{DisplayRows, print, print_json};
use crate::http::{Api, Error, Result, read, repo_name};

/// Read one line from redirected stdin. Never accept the password as an argument.
pub fn read_password() -> std::result::Result<String, String> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err("redirect or pipe a UTF-8 password to standard input".into());
    }
    password_line(input.lock())
}

fn password_line(input: impl BufRead) -> std::result::Result<String, String> {
    let mut data = Vec::new();
    // Allow CRLF and read one extra byte to detect an overlong input line.
    input
        .take(1027)
        .read_until(b'\n', &mut data)
        .map_err(|_| "unable to read password from stdin")?;
    if data.last() == Some(&b'\n') {
        data.pop();
        if data.last() == Some(&b'\r') {
            data.pop();
        }
    }
    if !(12..=1024).contains(&data.len()) {
        return Err("expected a password of 12–1024 UTF-8 bytes".into());
    }
    String::from_utf8(data).map_err(|_| "password must be UTF-8".into())
}

async fn show<T: DeserializeOwned + DisplayRows + Serialize>(
    request: RequestBuilder,
    json: bool,
) -> Result<()> {
    print(&read::<T>(request).await?, json)
}

// Only login and explicit token creation use this output path.
async fn issued(request: RequestBuilder, json: bool) -> Result<()> {
    let result: model::Issued = read(request).await?;
    if json {
        print_json(&result)
    } else {
        writeln!(io::stdout().lock(), "{}", result.token)?;
        Ok(())
    }
}

pub(crate) async fn identity(api: &Api, command: Identity, json: bool) -> Result<()> {
    let client = &api.client;
    let route = |path: &'static str| api.root.join(path).expect("constant relative URL");
    match command {
        Identity::Login { name, .. } => {
            let input = model::Login {
                name,
                password: read_password().map_err(Error::input)?,
            };
            issued(client.post(route("auth/cli")).json(&input), json).await
        }
        Identity::Whoami => show::<model::Session>(client.get(route("auth/me")), json).await,
        Identity::Logout => {
            show::<model::OkResult>(
                client
                    .post(route("auth/logout"))
                    .json(&serde_json::json!({})),
                json,
            )
            .await
        }
        Identity::User(User::List) => {
            show::<Vec<model::User>>(client.get(route("users")), json).await
        }
        Identity::User(User::Create { name, admin, .. }) => {
            let input = model::NewUser {
                name,
                admin,
                password: read_password().map_err(Error::input)?,
            };
            show::<model::User>(client.post(route("users")).json(&input), json).await
        }
        Identity::User(User::SetEnabled { name, enabled }) => {
            let request = client
                .put(api.item("users", &name)?)
                .json(&model::Enabled { enabled });
            show::<model::User>(request, json).await
        }
        Identity::Team(Team::List) => {
            show::<Vec<model::Team>>(client.get(route("teams")), json).await
        }
        Identity::Team(Team::Create { name }) => {
            show::<model::Team>(
                client.post(route("teams")).json(&model::Create { name }),
                json,
            )
            .await
        }
        Identity::Team(Team::SetMembers {
            name,
            member: members,
            ..
        }) => {
            let request = client
                .put(api.item("teams", &name)?)
                .json(&model::Members { members });
            show::<model::Team>(request, json).await
        }
        Identity::Token(Token::List) => {
            show::<Vec<model::TokenInfo>>(client.get(route("tokens")), json).await
        }
        Identity::Token(Token::Create {
            repo,
            role,
            ttl_seconds,
        }) => {
            repo_name(&repo)?;
            let input = model::TokenInput {
                repo,
                role,
                ttl_seconds,
            };
            issued(client.post(route("tokens")).json(&input), json).await
        }
        Identity::Token(Token::Revoke { id }) => {
            show::<model::OkResult>(client.delete(api.item("tokens", &id)?), json).await
        }
    }
}

pub(crate) async fn permissions(api: &Api, command: Permissions, json: bool) -> Result<()> {
    let client = &api.client;
    match command {
        Permissions::Access { name } => {
            show::<model::Access>(client.get(api.repo(&name, "access")?), json).await
        }
        Permissions::Grants { name } => {
            show::<Vec<model::Grant>>(client.get(api.repo(&name, "grants")?), json).await
        }
        Permissions::SetGrants {
            name,
            grant: grants,
            ..
        } => {
            let request = client
                .put(api.repo(&name, "grants")?)
                .json(&model::Grants { grants });
            show::<Vec<model::Grant>>(request, json).await
        }
        Permissions::SetPolicy {
            name,
            approval_required,
        } => {
            let request = client
                .put(api.repo(&name, "policy")?)
                .json(&model::Policy { approval_required });
            show::<model::Access>(request, json).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_keeps_spaces_and_only_strips_line_endings() {
        let line = b"  abc def ghi   \r\nnext line";
        assert_eq!(password_line(&line[..]).unwrap(), "  abc def ghi   ");
        assert_eq!(password_line(&vec![b'x'; 1024][..]).unwrap().len(), 1024);
        assert!(password_line(&vec![b'x'; 1025][..]).is_err());
        assert!(password_line(&b"short"[..]).is_err());
    }
}
