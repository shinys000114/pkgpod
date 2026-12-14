// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): the credential in use: `pkgpod whoami` tells what it
//! stands for and where it came from (`GET /api/v1/me`), `pkgpod
//! logout` deletes it on the server (`DELETE /api/v1/me/token`) and
//! forgets the saved one.

use reqwest::Method;
use serde_json::{Value, json};

use super::{Ctx, s, when};
use crate::client::{CliError, Saved, load_saved, save, saved_path};

/// Where the token a command sends came from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Source {
    /// None is sent.
    None,
    /// `--token`.
    Flag,
    /// `PKGPOD_TOKEN`.
    Env,
    /// The saved login (client.json).
    Saved,
    /// The CI's OIDC token, exchanged at the first call (and saved).
    Oidc,
}

impl Source {
    /// Of a token given on the command line or in the environment
    /// (`given`, which clap reads from either) or none, and the token
    /// sent (`sent`: the given one, the saved one, or none).
    pub(crate) fn of(given: Option<&str>, sent: Option<&str>) -> Source {
        let env = std::env::var("PKGPOD_TOKEN").ok();
        match (given, sent) {
            (_, None) => Source::None,
            (Some(g), _) if env.as_deref() == Some(g) => Source::Env,
            (Some(_), _) => Source::Flag,
            (None, Some(_)) => Source::Saved,
        }
    }

    /// In words.
    fn said(self) -> String {
        match self {
            Source::None => "none".into(),
            Source::Flag => "--token".into(),
            Source::Env => "PKGPOD_TOKEN".into(),
            Source::Saved => saved_path().display().to_string(),
            Source::Oidc => format!(
                "the CI's OIDC token, exchanged for this run (saved in {})",
                saved_path().display()
            ),
        }
    }

    /// As the JSON answers name it.
    fn key(self) -> &'static str {
        match self {
            Source::None => "none",
            Source::Flag => "flag",
            Source::Env => "env",
            Source::Saved => "client.json",
            Source::Oidc => "oidc",
        }
    }
}

/// What the credential stands for, in words: a user, a repository's
/// token, a trust rule's of no user.
fn who(v: &Value) -> String {
    if let Some(u) = v["user"]["name"].as_str() {
        let admin = if v["user"]["admin"] == true {
            " (server admin)"
        } else {
            ""
        };
        return format!("{u}{admin}");
    }
    match v["kind"].as_str() {
        Some("repo") => format!("a token of repository {}", s(&v["repo"])),
        Some("publisher") => format!("trust rule {}", s(&v["rule"])),
        _ => "-".into(),
    }
}

/// `pkgpod whoami`.
pub(super) fn whoami(x: &Ctx) -> Result<(), CliError> {
    let c = &x.c;
    let from = x.from();
    if !c.has_auth() {
        return Err(CliError {
            code: 7,
            message: format!("not logged in at {} (pkgpod login)", c.base),
        });
    }
    let (st, mut v) = c.send_status(Method::GET, "/api/v1/me", &Value::Null)?;
    if st == 401 {
        return Err(CliError {
            code: 7,
            message: format!(
                "the token from {} is not taken at {}: it expired or was deleted (pkgpod login)",
                from.said(),
                c.base
            ),
        });
    }
    if st != 200 {
        return Err(c.refusal(st, &v));
    }
    v["server"] = json!(c.base);
    v["from"] = json!(from.key());
    x.print(&v, |v| {
        println!("{} at {}", who(v), s(&v["server"]));
        let mut token = format!("token {}", s(&v["id"]));
        if let Some(n) = v["name"].as_str().filter(|n| !n.is_empty()) {
            token.push_str(&format!(" ({n})"));
        }
        let role = v["role"].as_str().unwrap_or("-");
        println!("{token}, kind {}, role {role}", s(&v["kind"]));
        if let Some(r) = v["rule"].as_str()
            && v["kind"] != "publisher"
        {
            println!("given by trust rule {r}");
        }
        let repos = super::strs(&v["repos"]);
        println!(
            "repositories: {}",
            match repos.is_empty() {
                true => "every one its user may reach".to_string(),
                false => repos.join(", "),
            }
        );
        println!(
            "ends: {}",
            match v["expires"].as_i64() {
                Some(t) => when(Some(t)),
                None => "never".into(),
            }
        );
        if v["destroy"] == true {
            println!("may do what cannot be undone (destroy)");
        }
        println!("from {}", from.said());
    });
    Ok(())
}

/// `pkgpod logout`: the token sent deleted on the server, then the
/// saved one forgotten here; one the server knows no more is forgotten
/// too. A token given in PKGPOD_TOKEN or with --token is deleted on the
/// server, and the variable said to be still set.
pub(super) fn logout(x: &Ctx) -> Result<(), CliError> {
    let c = &x.c;
    let from = x.from();
    if !c.has_auth() {
        let v = json!({"server": c.base, "deleted": false, "forgotten": false});
        x.done(&v, v.clone(), &format!("not logged in at {}", c.base));
        return Ok(());
    }
    // What it is, to say what was deleted; a token gone is no error.
    let (st, me) = c.send_status(Method::GET, "/api/v1/me", &Value::Null)?;
    let known = match st {
        200 => true,
        401 => false,
        _ => return Err(c.refusal(st, &me)),
    };
    if known {
        let (st, v) = c.send_status(Method::DELETE, "/api/v1/me/token", &Value::Null)?;
        match st {
            200..=299 | 401 => {}
            _ => return Err(c.refusal(st, &v)),
        }
    }
    // The saved one, where it is the one sent: forgotten, the server's
    // address kept (pkgpod login asks it again).
    let forgotten = if from == Source::Saved {
        let s = load_saved().unwrap_or_default();
        Some(save(&Saved {
            url: s.url,
            token: String::new(),
            expires: None,
        })?)
    } else {
        None
    };
    let token = match me["id"].as_i64() {
        Some(id) => format!("token {id}"),
        None => "the token".into(),
    };
    let v = json!({
        "server": c.base,
        "deleted": known,
        "id": me["id"],
        "user": me["user"],
        "forgotten": forgotten.is_some(),
        "saved_in": forgotten,
        "from": from.key(),
    });
    let mut text = match known {
        true => format!("logged out of {}: {token} deleted on the server", c.base),
        false => format!(
            "logged out of {}: the server knows the token no more (expired or deleted)",
            c.base
        ),
    };
    if let Some(p) = &forgotten {
        text.push_str(&format!(", removed from {}", p.display()));
    }
    x.done(&v, v.clone(), &text);
    match from {
        Source::Env => eprintln!("PKGPOD_TOKEN is still set: unset it (it works no more)"),
        Source::Flag => eprintln!("the token given with --token works no more"),
        _ => {}
    }
    Ok(())
}
