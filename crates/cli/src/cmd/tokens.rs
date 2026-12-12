// SPDX-License-Identifier: AGPL-3.0-only

//! Tokens of more kinds: the token list with a master token's hosts,
//! master tokens and tokens that may destroy made, and a host's token
//! from a master token (`pkgpod token host`).

use serde_json::{Value, json};

use super::{Ctx, s, table, when};
use crate::client::CliError;

/// The token list (the API's answer `v`): a master token's host tokens
/// under it, each with its last use and where from.
pub(super) fn list(v: &Value) {
    let mut rows = vec![vec![
        "ID".into(),
        "USER".into(),
        "NAME".into(),
        "KIND".into(),
        "REPOS".into(),
        "ROLE".into(),
        "EXPIRES".into(),
        "USED".into(),
        "FROM".into(),
    ]];
    let row = |t: &Value, name: String| {
        let repos: Vec<String> = t["repos"].as_array().into_iter().flatten().map(s).collect();
        let role = if t["destroy"] == true {
            format!("{}+destroy", s(&t["role"]))
        } else {
            s(&t["role"])
        };
        vec![
            s(&t["id"]),
            s(&t["user"]),
            name,
            s(&t["kind"]),
            if repos.is_empty() {
                "*".into()
            } else {
                repos.join(",")
            },
            role,
            when(t["expires"].as_i64()),
            when(t["used"].as_i64()),
            s(&t["used_addr"]),
        ]
    };
    for t in v.as_array().into_iter().flatten() {
        rows.push(row(t, s(&t["name"])));
        for h in t["hosts"].as_array().into_iter().flatten() {
            rows.push(row(h, format!("  {}", s(&h["host"]))));
        }
    }
    table(rows);
}

/// What `pkgpod token create` sends besides its name, repositories,
/// role and days: a master token's kind, destroy.
pub(super) fn create_body(body: &mut Value, master: bool, destroy: bool) {
    if master {
        body["kind"] = json!("master");
    }
    if destroy {
        body["destroy"] = json!(true);
    }
}

/// `pkgpod token host`: the token of `host` the master token sent makes,
/// printed alone, or as an apt auth.conf.d file for the repository at
/// `apt_auth`.
pub(super) fn host(
    x: &Ctx,
    host: &str,
    apt_auth: Option<&str>,
    expires_days: Option<i64>,
) -> Result<(), CliError> {
    let file = apt_auth.map(apt_file).transpose()?;
    let v = x.c.post(
        "/api/v1/tokens/host",
        &json!({"host": host, "expires_days": expires_days}),
    )?;
    x.print(&v, |v| {
        let token = s(&v["token"]);
        match &file {
            Some((name, machine)) => print!("{}", apt_auth_text(name, machine, &token)),
            None => println!("{token}"),
        }
    });
    Ok(())
}

/// The file name and `machine` of an apt auth.conf.d file for the
/// repository at `url`: `pkgpod-<repo>.conf`, `<repo>` its address's
/// last path segment, and the address without its last `/` (apt takes
/// an entry with a scheme for that scheme alone).
fn apt_file(url: &str) -> Result<(String, String), CliError> {
    let u = url.trim().trim_end_matches('/');
    let (scheme, rest) = u
        .split_once("://")
        .filter(|(sc, _)| matches!(*sc, "http" | "https"))
        .ok_or_else(|| {
            CliError::usage(format!(
                "--apt-auth {url}: a repository's address, http(s)://host/path"
            ))
        })?;
    let repo = rest
        .split_once('/')
        .map(|(_, p)| p.rsplit('/').next().unwrap_or(""))
        .filter(|r| !r.is_empty())
        .unwrap_or("repo");
    let name: String = repo
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    Ok((format!("pkgpod-{name}.conf"), format!("{scheme}://{rest}")))
}

/// An apt auth.conf.d file `name` giving `token` for `machine`.
fn apt_auth_text(name: &str, machine: &str, token: &str) -> String {
    format!(
        "# /etc/apt/auth.conf.d/{name} (owned by root, mode 0600)\n\
         machine {machine}\nlogin token\npassword {token}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An apt auth file is named after the repository's last path
    /// segment and names its address as given, its scheme kept.
    #[test]
    fn host_apt_auth_file_names_the_repository() {
        assert_eq!(
            apt_file("https://pkg.example.org/team/ppa/").unwrap(),
            (
                "pkgpod-ppa.conf".to_string(),
                "https://pkg.example.org/team/ppa".to_string()
            )
        );
        let (name, machine) = apt_file("http://127.0.0.1:8080/hello").unwrap();
        assert_eq!(
            (name.as_str(), machine.as_str()),
            ("pkgpod-hello.conf", "http://127.0.0.1:8080/hello")
        );
        assert!(apt_file("pkg.example.org/ppa").is_err());
        let text = apt_auth_text("pkgpod-ppa.conf", "https://pkg.example.org/ppa", "t");
        assert!(text.ends_with("machine https://pkg.example.org/ppa\nlogin token\npassword t\n"));
    }
}
