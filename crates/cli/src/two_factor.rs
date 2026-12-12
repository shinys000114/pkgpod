// SPDX-License-Identifier: AGPL-3.0-only

//! Who the server's `two_factor` set to a value would ask to turn
//! two-step sign-in on before their password does anything else (lane
//! a, P10b): said before `pkgpod settings --two-factor` changes it.

use crate::client::{CliError, Client, enc};

/// Prints, on stderr (stdout keeps the command's own answer), the
/// users `two_factor` set to `value` would ask to turn two-step sign-in
/// on: enabled, with a password, without a second step yet.
// Called from `settings set` when it sets two_factor (P10b integration).
#[allow(dead_code)]
pub(crate) fn print_two_factor_preview(c: &Client, value: &str) -> Result<(), CliError> {
    let v = c.get(&format!(
        "/api/v1/settings/two-factor-preview?value={}",
        enc(value)
    ))?;
    let users: Vec<&str> = v["users"]
        .as_array()
        .map(|a| a.iter().filter_map(|u| u.as_str()).collect())
        .unwrap_or_default();
    if value == "off" {
        return Ok(());
    }
    if users.is_empty() {
        eprintln!("two_factor {value}: everyone it names has two-step sign-in on already");
        return Ok(());
    }
    eprintln!(
        "two_factor {value}: these users must turn two-step sign-in on (in the console) \
         before their password does anything else:"
    );
    for u in users {
        eprintln!("  {u}");
    }
    Ok(())
}
