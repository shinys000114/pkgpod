// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): `pkgpod upload --dry-run`: the upload sent with
//! `dry_run=1`, so the server runs it up to its commit and commits
//! nothing; what each file was read as, and whether it would go in or
//! why not. Exit 0 where every one would, else the exit code of the
//! real refusal.

use serde_json::Value;

use super::{Ctx, s};
use crate::client::CliError;

/// Query `q` of an upload, asking for a dry run.
pub(super) fn query(q: String) -> String {
    match q.is_empty() {
        true => "dry_run=1".into(),
        false => format!("{q}&dry_run=1"),
    }
}

/// What file `f` of an answer was read as, in a line.
fn file_line(f: &Value) -> String {
    let what: Vec<String> = [&f["name"], &f["version"]]
        .into_iter()
        .map(s)
        .filter(|t| !t.is_empty())
        .collect();
    let what = match what.is_empty() {
        true => String::new(),
        false => format!("{}, ", what.join(" ")),
    };
    let replaces = match f["replaces"] == true {
        true => ", replacing the file there",
        false => "",
    };
    format!(
        "  {} ({what}{} bytes){replaces}",
        s(&f["path"]),
        s(&f["size"])
    )
}

/// One dry run's answer `v` of the upload of `label`, as a person reads
/// it.
fn show(label: &str, v: &Value) {
    let summary = match s(&v["summary"]) {
        t if t.is_empty() => t,
        t => format!(": {t}"),
    };
    match v["would"].as_str() {
        Some("publish") => println!("{label}: would go in{summary}"),
        Some("hold") => println!("{label}: would be {}", s(&v["message"])),
        Some("nothing") => println!("{label}: would change nothing{summary}"),
        _ => println!("{label}: would be refused: {}", s(&v["error"])),
    }
    for f in v["files"].as_array().into_iter().flatten() {
        println!("{}", file_line(f));
    }
}

/// Reports the answers of the dry runs of an upload (each with what it
/// sent, `label`): an array of them with --json.
pub(super) fn report(x: &Ctx, answers: Vec<(String, Value)>) -> Result<(), CliError> {
    let all = Value::Array(answers.iter().map(|(_, v)| v.clone()).collect());
    x.print(&all, |_| {
        for (label, v) in &answers {
            show(label, v);
        }
        println!("a dry run: nothing was uploaded");
    });
    let refused: Vec<&(String, Value)> = answers
        .iter()
        .filter(|(_, v)| v["would"] == "refuse")
        .collect();
    let Some((label, first)) = refused.first() else {
        return Ok(());
    };
    let e =
        x.c.refusal(first["status"].as_u64().unwrap_or(0) as u16, first);
    let message = match (answers.len(), refused.len()) {
        (1, _) => format!(
            "{label} would be refused: {} (a dry run: nothing was uploaded)",
            e.message
        ),
        (n, k) => format!(
            "{k} of {n} uploads would be refused, the first {label}: {} (a dry run: nothing \
             was uploaded)",
            e.message
        ),
    };
    Err(CliError {
        code: e.code,
        message,
    })
}
