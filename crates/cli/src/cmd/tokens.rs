// SPDX-License-Identifier: AGPL-3.0-only

//! Tokens of more kinds: the token list with a master token's hosts,
//! master tokens and tokens that may destroy made, and a host's token
//! from a master token (`pkgpod token host`).

use serde_json::{Value, json};

use super::{Ctx, Out, enc, s, table, when};
use crate::client::{CliError, Client, Saved, save};
use crate::term;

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
    x.show(&v, |v| {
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

/// `pkgpod login --device`: codes asked of the server at `url`, the
/// address and code to approve them at printed, then asks until someone
/// approves (the token saved) or denies, or the code expires.
pub(super) fn login_device(url: &str, out: Out) -> Result<(), CliError> {
    use std::io::Write;
    let c = Client::new(url, None)?;
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let host = match host.trim() {
        "" => "cli",
        h => h,
    };
    let v = c.post("/api/v1/device", &json!({ "name": host }))?;
    let (Some(code), Some(device)) = (v["user_code"].as_str(), v["device_code"].as_str()) else {
        return Err(CliError::other("no device code in the reply"));
    };
    let ask = format!(
        "To log in, open {} and approve code {code} (signed in to the console),
         or open {} and type it. Waiting for {} minutes ...",
        s(&v["verification_uri_complete"]),
        s(&v["verification_uri"]),
        v["expires_in"].as_i64().unwrap_or(600) / 60
    );
    // Shown with --json and -q too: on stderr then, stdout kept for them.
    match out.plain() {
        true => println!("{ask}"),
        false => eprintln!("{ask}"),
    }
    let _ = std::io::stdout().flush();
    let http = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .user_agent(concat!("pkgpod/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| CliError::other(e.to_string()))?;
    let mut wait = v["interval"].as_u64().unwrap_or(5).max(1);
    let ends = std::time::Instant::now()
        + std::time::Duration::from_secs(v["expires_in"].as_u64().unwrap_or(600));
    loop {
        std::thread::sleep(std::time::Duration::from_secs(wait));
        let r = http
            .post(format!("{}/api/v1/device/token", c.base))
            .json(&json!({ "device_code": device }))
            .send()
            .map_err(|e| CliError::other(format!("{}: {e}", c.base)))?;
        let ok = r.status().is_success();
        let v: Value = r.json().unwrap_or(Value::Null);
        if ok {
            let token = v["token"]
                .as_str()
                .ok_or_else(|| CliError::other("no token in the reply"))?;
            let p = save(&Saved {
                url: c.base.clone(),
                token: token.to_string(),
                expires: None,
            })?;
            let who = json!({
                "user": v["info"]["user"], "expires": v["info"]["expires"], "saved_in": p,
            });
            if out.logged_in(&who) {
                return Ok(());
            }
            println!(
                "logged in as {} until {}; token saved in {}",
                s(&v["info"]["user"]),
                when(v["info"]["expires"].as_i64()),
                p.display()
            );
            return Ok(());
        }
        match v["code"].as_str() {
            Some("authorization_pending") if std::time::Instant::now() < ends => {}
            Some("slow_down") => wait += 5,
            Some("access_denied") => return Err(CliError::other("the device's login was denied")),
            Some("expired_token") | Some("authorization_pending") => {
                return Err(CliError::other(
                    "the code expired before anyone approved it: run pkgpod login --device again",
                ));
            }
            _ => {
                return Err(CliError::other(format!(
                    "the server refused: {}",
                    v["error"].as_str().unwrap_or("no reason given")
                )));
            }
        }
    }
}

/// `pkgpod access review [REPO]`: who and what reaches the repository
/// (or every one), each with its last use and flags.
pub(super) fn review(x: &Ctx, repo: Option<&str>) -> Result<(), CliError> {
    let path = match repo {
        Some(r) => format!("/api/v1/access-review?repo={}", enc(r)),
        None => "/api/v1/access-review".into(),
    };
    let v = x.c.get(&path)?;
    x.print(&v, |v| {
        let mut rows = vec![vec![
            "KIND".into(),
            "SUBJECT".into(),
            "REPO".into(),
            "ROLE".into(),
            "LAST USED".into(),
            "FLAGS".into(),
            "DETAIL".into(),
        ]];
        let items = v["items"].as_array().cloned().unwrap_or_default();
        for i in &items {
            let flags: Vec<String> = i["flags"].as_array().into_iter().flatten().map(s).collect();
            rows.push(vec![
                s(&i["kind"]),
                s(&i["subject"]),
                s(&i["repo"]),
                s(&i["role"]),
                when(i["last_used"].as_i64()),
                if flags.is_empty() {
                    "-".into()
                } else {
                    flags.join(",")
                },
                s(&i["detail"]),
            ]);
        }
        table(rows);
        let flagged = items
            .iter()
            .filter(|i| i["flags"].as_array().is_some_and(|f| !f.is_empty()))
            .count();
        println!("{} entries, {flagged} flagged", items.len());
    });
    Ok(())
}

/// `pkgpod user offboard USER`: the plan shown, then applied once asked
/// (or with `--yes`).
pub(super) fn offboard(x: &Ctx, user: &str, yes: bool) -> Result<(), CliError> {
    let path = format!("/api/v1/users/{}/offboard", enc(user));
    let plan = x.c.get(&path)?;
    let show = |v: &Value| {
        println!("{}", s(&v["summary"]));
        for (k, words) in [
            ("tokens", "tokens revoked"),
            (
                "identities",
                "linked accounts kept until let back in, then unlinked",
            ),
            ("teams", "teams left"),
        ] {
            let l: Vec<String> = v[k].as_array().into_iter().flatten().map(s).collect();
            if !l.is_empty() {
                println!("  {words}: {}", l.join(", "));
            }
        }
        for (k, words) in [
            ("trust_rules", "trust rules acting as it (left as they are)"),
            (
                "only_admin_of",
                "repositories it alone administers (left as they are)",
            ),
        ] {
            let l: Vec<String> = v[k].as_array().into_iter().flatten().map(s).collect();
            if !l.is_empty() {
                println!("  note: {words}: {}", l.join(", "));
            }
        }
    };
    if let Some(why) = plan["refused"].as_str() {
        x.print(&plan, show);
        return Err(CliError::usage(why.to_string()));
    }
    if !yes {
        if x.json {
            println!("{}", serde_json::to_string_pretty(&plan).expect("json"));
            return Ok(());
        }
        // With -q too where it is asked about.
        if !x.quiet || term::interactive() {
            show(&plan);
        }
        if !term::interactive() {
            return Err(CliError::usage(
                "not offboarded: no terminal to ask on (run again with -y to apply)",
            ));
        }
        if !term::confirm("Offboard?") {
            if !x.quiet {
                println!("not applied (run again with -y to apply)");
            }
            return Ok(());
        }
    }
    let done = x.c.post(&path, &Value::Null)?;
    x.print(&done, |v| {
        println!("offboarded {}: {}", s(&v["user"]), s(&v["summary"]));
    });
    Ok(())
}

/// What `token_idle_days` at `days` would revoke, printed on stderr
/// (stdout keeps the command's own answer): for `pkgpod settings set
/// --token-idle-days N` to show before it sets it (as for two_factor).
pub(crate) fn idle_preview(c: &Client, days: i64) -> Result<usize, CliError> {
    let v = c.get(&format!("/api/v1/settings/token-idle-preview?days={days}"))?;
    let list = v["tokens"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        eprintln!("token_idle_days {days} would revoke no token now");
        return Ok(0);
    }
    eprintln!(
        "token_idle_days {days} would have the daily cleanup revoke {} token(s) unused for {days} days:",
        list.len()
    );
    for t in &list {
        let used = match t["used"].as_i64() {
            Some(u) => format!("last used {}", when(Some(u))),
            None => format!("never used (made {})", when(t["created"].as_i64())),
        };
        let from = match s(&t["used_addr"]) {
            a if a.is_empty() => String::new(),
            a => format!(" from {a}"),
        };
        eprintln!(
            "  {} {} {} ({}), {used}{from}",
            s(&t["id"]),
            s(&t["user"]),
            s(&t["name"]),
            s(&t["kind"])
        );
    }
    Ok(list.len())
}

/// Warns on stderr, once a run, where the server says the token sent
/// ends soon (`pkgpod-token-ends`, within 7 days).
pub(crate) fn warn_token_ends(h: &reqwest::header::HeaderMap) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some(t) = h
        .get("pkgpod-token-ends")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<i64>().ok())
    else {
        return;
    };
    if WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = (t - now + 86399).max(0) / 86400;
    eprintln!(
        "pkgpod: warning: this token ends in {days} day{} ({}): log in again (pkgpod login) \
         or make a new one",
        if days == 1 { "" } else { "s" },
        when(Some(t))
    );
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
