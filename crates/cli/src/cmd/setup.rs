// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): `pkgpod repo setup R`: the line that sets a machine
//! up to install from a repository, its `setup.sh` piped to `sh` (with
//! a placeholder for the read token a private one needs); `--script`
//! the script itself, fetched from the repository's address.

use clap::Args;
use serde_json::json;

use super::{Ctx, print_json, s, strs};
use crate::client::{CliError, enc};

/// `pkgpod repo setup`.
#[derive(Args)]
pub(crate) struct SetupArgs {
    /// A hosted deb, rpm or apk repository, or a deb mirror signed
    /// again with the server's key (resign).
    repo: String,
    /// The repository's address as machines reach it (default: its
    /// first urls; one without urls is at /REPO/ on every serving
    /// listener).
    #[arg(long, value_name = "URL")]
    address: Option<String>,
    /// Print the script itself (fetched from the address) instead of
    /// the line that runs it.
    #[arg(long)]
    script: bool,
}

/// The host of address `url`, in lower case.
fn host(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    u.host_str().map(str::to_ascii_lowercase)
}

/// `pkgpod repo setup`.
pub(super) fn run(x: &Ctx, a: SetupArgs) -> Result<(), CliError> {
    let repo = &a.repo;
    let v = x.c.get(&format!("/api/v1/repos/{}", enc(repo)))?;
    let (format, kind) = (s(&v["format"]), s(&v["kind"]));
    let resigned = v["settings"]["resign"] == true;
    let offered = match (format.as_str(), kind.as_str()) {
        ("deb" | "rpm" | "apk", "hosted") => true,
        ("deb", "mirror") => resigned,
        _ => false,
    };
    if !offered {
        return Err(CliError {
            code: 4,
            message: format!(
                "{repo} is a {format} {kind} repository: setup.sh is made for hosted deb, rpm \
                 and apk repositories, and deb mirrors signed again with our key (resign)"
            ),
        });
    }
    let urls = strs(&v["settings"]["urls"]);
    let address = a
        .address
        .clone()
        .or_else(|| urls.first().cloned())
        .map(|u| match u.ends_with('/') {
            true => u,
            false => format!("{u}/"),
        });
    let read = match v["effective_visibility"].as_str() {
        Some(r) => r,
        None => v["visibility"].as_str().unwrap_or_default(),
    };
    let private = read != "public";
    if a.script {
        let Some(address) = address else {
            return Err(CliError::usage(format!(
                "{repo} has no urls: give the address machines reach it at with --address \
                 (on every serving listener it is at /{repo}/)"
            )));
        };
        return script(x, repo, &address, &urls);
    }
    let at = address
        .clone()
        .unwrap_or_else(|| format!("<serving address>/{repo}/"));
    let line = match private {
        true => format!(
            "curl -fsSL -u \"token:$PKGPOD_TOKEN\" {at}setup.sh | sudo PKGPOD_TOKEN=\"$PKGPOD_TOKEN\" sh"
        ),
        false => format!("curl -fsSL {at}setup.sh | sudo sh"),
    };
    if x.json {
        print_json(&json!({"repo": repo, "address": address, "private": private, "line": line}));
        return Ok(());
    }
    // Printed with -q too: it is what was asked for.
    println!("{line}");
    if address.is_none() {
        eprintln!(
            "{repo} has no urls: put the address machines reach it at in its place (--address \
             prints it so)"
        );
    }
    if private {
        eprintln!(
            "{repo} is {read}: set PKGPOD_TOKEN to a read token of it first (pkgpod repo token \
             create {repo} <name>)"
        );
    }
    Ok(())
}

/// Prints the setup.sh of `repo` at `address`, sending the credential
/// in use only where the address is on the server's host or one of
/// the repository's addresses (`urls`).
fn script(x: &Ctx, repo: &str, address: &str, urls: &[String]) -> Result<(), CliError> {
    let url = format!("{address}setup.sh");
    let to = host(&url);
    let ours = to.is_some() && (to == host(&x.c.base) || urls.iter().any(|u| host(u) == to));
    let (st, text) = x.c.fetch(&url, ours)?;
    if st != 200 {
        let withheld = match x.c.has_auth() && !ours {
            true => format!(
                " (no credential was sent: {} is neither the server's host nor one of {repo}'s \
                 urls)",
                to.unwrap_or_default()
            ),
            false => String::new(),
        };
        return Err(CliError {
            code: match st {
                404 => 4,
                401 | 403 => 7,
                _ => 1,
            },
            message: format!("{url} answered {st}{withheld}"),
        });
    }
    if x.json {
        print_json(&json!({"repo": repo, "address": address, "script": text}));
    } else {
        print!("{text}");
    }
    Ok(())
}
