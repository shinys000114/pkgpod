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
pub(crate) async fn issued(request: RequestBuilder, json: bool) -> Result<()> {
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
        Identity::Whoami { details: false } => {
            show::<model::Session>(client.get(route("auth/me")), json).await
        }
        Identity::Whoami { details: true } => {
            show::<model::RequestContext>(client.get(route("auth/context")), json).await
        }
        Identity::People { user, team } => {
            let mut view: model::People = read(client.get(route("people"))).await?;
            if let Some(name) = &user {
                view.users.retain(|u| u.name == *name);
                if view.users.is_empty() {
                    return Err(Error::input("unknown user"));
                }
                view.teams.retain(|t| t.members.contains(name));
            } else if let Some(name) = &team {
                view.teams.retain(|t| t.name == *name);
                let selected = view
                    .teams
                    .first()
                    .ok_or_else(|| Error::input("unknown team"))?;
                view.users.retain(|u| selected.members.contains(&u.name));
            }
            if user.is_some() || team.is_some() {
                for r in &mut view.repositories {
                    r.grants.retain(|d| {
                        let g = &d.grant;
                        if g.subject == "team" {
                            view.teams.iter().any(|t| t.name == g.name)
                        } else {
                            user.as_ref() == Some(&g.name)
                        }
                    });
                }
                view.repositories.retain(|r| !r.grants.is_empty());
            }
            print(&view, json)
        }
        Identity::Logout => {
            show::<model::OkResult>(
                client
                    .post(route("auth/logout"))
                    .json(&serde_json::json!({})),
                json,
            )
            .await
        }
        Identity::Service(action) => crate::services::run(api, action, json).await,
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
        Identity::Token(Token::Delegate(p)) => crate::delegation::issue(api, *p, json).await,
        Identity::Token(Token::Delegated) => {
            show::<Vec<model::DelegationInfo>>(client.get(route("delegations")), json).await
        }
        Identity::Token(Token::Permissions { id }) => {
            show::<Vec<model::Decision>>(client.get(child(api, &id, "permissions")?), json).await
        }
        Identity::Token(Token::History { id }) => {
            show::<Vec<model::DelegationEvent>>(client.get(child(api, &id, "history")?), json).await
        }
        Identity::Token(Token::Rotate { id, grace_seconds }) => {
            issued(
                client
                    .post(child(api, &id, "rotate")?)
                    .json(&model::Rotation { grace_seconds }),
                json,
            )
            .await
        }
        Identity::Token(Token::Restrict {
            id,
            actions,
            tools,
            repos,
        }) => {
            let request = client
                .post(child(api, &id, "restrict")?)
                .json(&model::Reduction {
                    actions,
                    tools,
                    repos,
                });
            show::<Vec<model::Decision>>(request, json).await
        }
        Identity::Token(Token::Retire { id, family }) => {
            show::<model::OkResult>(
                client
                    .delete(api.item("delegations", &id)?)
                    .query(&[("family", family)]),
                json,
            )
            .await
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

fn child(api: &Api, id: &str, op: &str) -> Result<reqwest::Url> {
    let mut url = api.item("delegations", id)?;
    url.path_segments_mut().unwrap().push(op);
    Ok(url)
}

fn path_rules(
    repo: &str,
    revision: u64,
    mut grants: Vec<model::PathGrant>,
    packages: Vec<model::PathGrant>,
) -> Result<model::PathRules> {
    for grant in packages {
        if let Some(image) = grant
            .prefix
            .strip_prefix("oci/")
            .and_then(|p| p.strip_suffix("/@"))
            && (!model::valid_oci_component(repo) || repo.len() + 1 + image.len() > 255)
        {
            return Err(Error::input(
                "expected a lower-case OCI repository/image of at most 255 bytes",
            ));
        }
        grants.push(grant);
    }
    Ok(model::PathRules { revision, grants })
}

pub(crate) async fn permissions(api: &Api, command: Permissions, json: bool) -> Result<()> {
    let client = &api.client;
    match command {
        Permissions::Access { name } => {
            show::<model::Access>(client.get(api.repo(&name, "access")?), json).await
        }
        Permissions::Paths { name } => {
            print_json(&read::<model::PathRules>(client.get(api.repo(&name, "paths")?)).await?)
        }
        Permissions::SetPaths {
            name,
            revision,
            grant,
            package_grant,
            ..
        } => {
            let rules = path_rules(&name, revision, grant, package_grant)?;
            let request = client.put(api.repo(&name, "paths")?).json(&rules);
            print_json(&read::<model::PathRules>(request).await?)
        }
        Permissions::Grants {
            name,
            details: true,
        } => {
            let view: model::People =
                read(client.get(api.root.join("people").expect("constant relative URL"))).await?;
            let repo = view
                .repositories
                .into_iter()
                .find(|repo| repo.repo == name)
                .ok_or_else(|| Error::input("unknown repository"))?;
            print(&repo.grants, json)
        }
        Permissions::Grants {
            name,
            details: false,
        } => show::<Vec<model::Grant>>(client.get(api.repo(&name, "grants")?), json).await,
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
    fn package_grants_share_the_directory_rules_request() {
        let directory = model::PathGrant {
            subject: "team".into(),
            name: "qa".into(),
            role: "reader".into(),
            prefix: "reports".into(),
        };
        let package = model::PathGrant {
            prefix: model::package_prefix("oci", "tools/base").unwrap(),
            ..directory.clone()
        };
        let rules =
            path_rules("builds", 7, vec![directory.clone()], vec![package.clone()]).unwrap();
        assert_eq!(rules.revision, 7);
        assert_eq!(rules.grants, vec![directory, package.clone()]);
        let long_image = model::PathGrant {
            prefix: model::package_prefix("oci", &"x".repeat(249)).unwrap(),
            ..package
        };
        assert!(path_rules("builds", 7, vec![], vec![long_image]).is_err());
        assert!(
            path_rules("builds", 7, vec![], vec![])
                .unwrap()
                .grants
                .is_empty()
        );
    }

    #[test]
    fn password_keeps_spaces_and_only_strips_line_endings() {
        let line = b"  abc def ghi   \r\nnext line";
        assert_eq!(password_line(&line[..]).unwrap(), "  abc def ghi   ");
        assert_eq!(password_line(&vec![b'x'; 1024][..]).unwrap().len(), 1024);
        assert!(password_line(&vec![b'x'; 1025][..]).is_err());
        assert!(password_line(&b"short"[..]).is_err());
    }
}
