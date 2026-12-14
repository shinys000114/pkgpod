// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): `pkgpod repo address check R`: whether each of a
//! repository's addresses (its urls) reaches it on this server
//! (`POST /api/v1/repos/{repo}/addresses/check`), a line each with the
//! reason; exit 1 where one does not.

use clap::Subcommand;
use serde_json::Value;

use super::{Ctx, s};
use crate::client::{CliError, enc};

/// `pkgpod repo address`.
#[derive(Subcommand)]
pub(crate) enum AddressCmd {
    /// Check each address of a repository (its urls; its admins): what
    /// its name resolves to, TLS, and whether a request to it reaches
    /// this repository on this server. Exits 1 where one does not.
    ///
    /// pkgpod repo address check ppa
    Check { repo: String },
}

/// One address's check in a line: the address, whether it reaches the
/// repository here, why, and what its name resolved to and TLS said.
fn line(a: &Value) -> String {
    let mut seen = Vec::new();
    let ips: Vec<String> = super::strs(&a["dns"]);
    if !ips.is_empty() {
        seen.push(ips.join(" "));
    }
    if let Some(t) = a["tls"].as_str() {
        seen.push(format!("TLS {t}"));
    }
    let seen = match seen.is_empty() {
        true => String::new(),
        false => format!(" ({})", seen.join("; ")),
    };
    let mark = if a["reaches"] == true { "ok" } else { "FAIL" };
    format!("{mark} {}: {}{seen}", s(&a["address"]), s(&a["reason"]))
}

/// `pkgpod repo address`.
pub(super) fn run(x: &Ctx, cmd: AddressCmd) -> Result<(), CliError> {
    let AddressCmd::Check { repo } = cmd;
    let v = x.c.post(
        &format!("/api/v1/repos/{}/addresses/check", enc(&repo)),
        &Value::Null,
    )?;
    let list = v["addresses"].as_array().cloned().unwrap_or_default();
    x.print(&v, |v| {
        if let Some(n) = v["note"].as_str() {
            println!("{n}");
        }
        for a in &list {
            println!("{}", line(a));
        }
    });
    let failed = list.iter().filter(|a| a["reaches"] != true).count();
    if failed > 0 {
        return Err(CliError::other(format!(
            "{failed} of {} address(es) of {repo} do not reach it here",
            list.len()
        )));
    }
    Ok(())
}
