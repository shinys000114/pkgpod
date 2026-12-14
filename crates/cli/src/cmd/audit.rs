// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): `pkgpod audit`: the audit log, as `GET /api/v1/audit`
//! (server admins, with each row's client address) or `GET
//! /api/v1/repos/{repo}/audit` (a repository's admins) find it, a page
//! at a time (`--older` the next) or every page up to [`ALL`] rows.

use clap::Args;
use reqwest::Method;
use serde_json::{Value, json};

use super::{Ctx, s, table, when};
use crate::client::{CliError, enc};

/// The most rows `--all` reads.
const ALL: usize = 10_000;

/// The rows a page of `--all` asks for (the server's most).
const PAGE: usize = 500;

#[derive(Args)]
pub(crate) struct AuditArgs {
    /// One repository's rows, as its admins are shown them (a server
    /// admin is shown the client addresses too).
    #[arg(long, short)]
    repo: Option<String>,
    /// Rows of this actor, as written (a user, trust:<rule>, host).
    #[arg(long)]
    who: Option<String>,
    /// Rows of what is done to this kind of thing: repo, user, team,
    /// host, webhook, hook, trust, listener, key, storage, share,
    /// signin or server.
    #[arg(long)]
    kind: Option<String>,
    /// Rows whose target holds this.
    #[arg(long)]
    target: Option<String>,
    /// From this time on: RFC 3339 (2026-12-14T09:30:00Z) or a day
    /// (2026-12-14, in UTC).
    #[arg(long)]
    since: Option<String>,
    /// Before this time (a day: up to its end).
    #[arg(long)]
    until: Option<String>,
    /// Rows a page: 1 to 500 (default: 100).
    #[arg(long)]
    limit: Option<usize>,
    /// The page of older rows that follows the one that ended at row
    /// ID (as a page's last line says: --older ID).
    #[arg(long, value_name = "ID", conflicts_with = "all")]
    older: Option<i64>,
    /// Every page, newest first, up to 10000 rows.
    #[arg(long)]
    all: bool,
}

impl AuditArgs {
    /// The query of the filters (not `repo`), a page before row `before`.
    fn query(&self, before: Option<i64>, limit: Option<usize>) -> String {
        let mut q = Vec::new();
        for (k, v) in [
            ("who", &self.who),
            ("kind", &self.kind),
            ("target", &self.target),
            ("since", &self.since),
            ("until", &self.until),
        ] {
            if let Some(v) = v {
                q.push(format!("{k}={}", enc(v)));
            }
        }
        if let Some(n) = limit {
            q.push(format!("limit={n}"));
        }
        if let Some(b) = before {
            q.push(format!("before={b}"));
        }
        q.join("&")
    }
}

/// `pkgpod audit`.
pub(super) fn run(x: &Ctx, a: AuditArgs) -> Result<(), CliError> {
    let c = &x.c;
    // A repository's rows: a server admin's, with the client addresses,
    // where it is one; else as the repository's admins are shown them.
    let mut at = match &a.repo {
        Some(r) => format!("/api/v1/audit?repo={}&", enc(r)),
        None => "/api/v1/audit?".to_string(),
    };
    let limit = if a.all { Some(PAGE) } else { a.limit };
    let page = |at: &str, before: Option<i64>| {
        let q = a.query(before, limit);
        c.send_status(Method::GET, &format!("{at}{q}"), &Value::Null)
    };
    let (mut st, mut v) = page(&at, a.older)?;
    if st == 403
        && let Some(r) = &a.repo
    {
        at = format!("/api/v1/repos/{}/audit?", enc(r));
        (st, v) = page(&at, a.older)?;
    }
    if st != 200 {
        return Err(c.refusal(st, &v));
    }
    let mut rows: Vec<Value> = v["rows"].as_array().cloned().unwrap_or_default();
    let mut next = v["next"].as_i64();
    let mut cut = false;
    if a.all {
        while let Some(before) = next {
            if rows.len() >= ALL {
                cut = true;
                break;
            }
            let (st, v) = page(&at, Some(before))?;
            if st != 200 {
                return Err(c.refusal(st, &v));
            }
            rows.extend(v["rows"].as_array().cloned().unwrap_or_default());
            next = v["next"].as_i64();
        }
        rows.truncate(ALL);
    }
    let v = json!({"rows": rows, "next": next});
    x.rows("rows", |r| s(&r["id"])).print(&v, |v| {
        let rows = v["rows"].as_array().cloned().unwrap_or_default();
        if rows.is_empty() {
            println!("no rows");
            return;
        }
        // The client address, where the server sends it (to server
        // admins).
        let addr = rows.iter().any(|r| r.get("addr").is_some());
        let mut head = vec!["TIME", "ACTOR", "ACTION", "KIND", "TARGET"];
        if addr {
            head.push("ADDRESS");
        }
        head.push("DETAIL");
        let mut out = vec![head.into_iter().map(String::from).collect()];
        for r in &rows {
            let mut line = vec![
                when(r["time"].as_i64()),
                s(&r["actor"]),
                s(&r["action"]),
                s(&r["kind"]),
                match r["target"].as_str() {
                    Some("") | None => "-".into(),
                    Some(t) => t.to_string(),
                },
            ];
            if addr {
                line.push(s(&r["addr"]));
            }
            line.push(s(&r["detail"]));
            out.push(line);
        }
        table(out);
    });
    if let Some(n) = next {
        // Where the next page starts, for a person (not with --json or
        // -q, whose answer has it).
        if !x.json && !x.quiet {
            match cut {
                true => println!("... the first {ALL} rows; older ones: --older {n}"),
                false => println!("older rows: --older {n}"),
            }
        }
    }
    Ok(())
}
