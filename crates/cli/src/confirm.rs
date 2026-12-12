// SPDX-License-Identifier: AGPL-3.0-only

//! Lane d (P10b): a call that cannot be undone. The server answers the
//! first call with what it would lose and an id; this shows what goes,
//! asks on the terminal unless -y was given, and sends the call again
//! with the id.

use reqwest::Method;
use serde_json::Value;

use crate::client::{CliError, Client};
use crate::term;

/// The names of what goes shown at most.
const NAMES: usize = 50;

/// Sends `m` `path` with `body` by `c`; where the server asks first, what
/// goes is shown on standard error and, unless `yes`, `question` is
/// asked (no terminal: not done, `not` said).
pub fn send(
    c: &Client,
    m: Method,
    path: &str,
    body: &Value,
    yes: bool,
    question: &str,
    not: &str,
) -> Result<Value, CliError> {
    let asked = match c.send_or_ask(m.clone(), path, body)? {
        Ok(v) => return Ok(v),
        Err(v) => v,
    };
    let error = asked["error"].as_str().unwrap_or_default();
    let said = error
        .split(" This cannot be undone")
        .next()
        .unwrap_or(error);
    eprintln!("{said}");
    let names = asked["loss"]["names"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for n in names.iter().take(NAMES) {
        eprintln!("  {}", n.as_str().unwrap_or_default());
    }
    if names.len() > NAMES {
        eprintln!("  and {} more", names.len() - NAMES);
    }
    if !yes && !term::confirm(&format!("{question} This cannot be undone.")) {
        return Err(CliError::usage(format!(
            "{not} (use -y to skip the question)"
        )));
    }
    let id = asked["confirm"].as_str().unwrap_or_default();
    let sep = if path.contains('?') { '&' } else { '?' };
    c.send(m, &format!("{path}{sep}confirm={id}"), body)
}
