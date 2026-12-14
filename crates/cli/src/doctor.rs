// SPDX-License-Identifier: AGPL-3.0-only

//! `pkgpod doctor` and `pkgpod admin doctor`: what is wrong, each
//! finding with the command that fixes it; nothing is fixed. A failure
//! exits 1, warnings alone 0 (`--strict`: 1).

#[cfg(feature = "server")]
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use pkgpod_base::doctor::{Item, Level, report};
use serde_json::Value;

use crate::client::{CliError, Client};

/// The clocks may differ by this many seconds, either way.
const SKEW: i64 = 30;

/// A token that stops working sooner than this (seconds) is warned of.
const TOKEN_SOON: i64 = 7 * 86400;

/// `pkgpod admin doctor` of configuration file `config`.
#[cfg(feature = "server")]
pub(crate) fn admin(config: &Path, json: bool, quiet: bool, strict: bool) -> Result<(), CliError> {
    finish(
        pkgpod_server::ops::doctor::offline(config),
        json,
        quiet,
        strict,
    )
}

/// Prints `items` (as a report with `json`; with `quiet` the warnings
/// and failures alone) and exits as they say: 1 on a failure, and with
/// `strict` on a warning.
fn finish(items: Vec<Item>, json: bool, quiet: bool, strict: bool) -> Result<(), CliError> {
    let count = |l: Level| items.iter().filter(|i| i.level == l).count();
    let (warns, fails) = (count(Level::Warn), count(Level::Fail));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report(&items)).expect("json")
        );
    } else {
        for i in items.iter().filter(|i| !quiet || i.level != Level::Ok) {
            let level = match i.level {
                Level::Ok => "ok",
                Level::Warn => "warn",
                Level::Fail => "FAIL",
            };
            println!("{level:<5} {}", i.line());
            if let Some(r) = &i.remedy {
                println!("      fix: {r}");
            }
        }
        if !quiet {
            println!("{}, {}", plural(fails, "failure"), plural(warns, "warning"));
        }
    }
    if fails > 0 {
        return Err(CliError::other(plural(fails, "failure")));
    }
    if strict && warns > 0 {
        return Err(CliError::other(format!(
            "{} (--strict)",
            plural(warns, "warning")
        )));
    }
    Ok(())
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// Now on this host's clock, in seconds.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// An HTTP `Date` (`Wed, 03 Dec 2026 10:00:00 GMT`) in Unix seconds.
fn http_date(s: &str) -> Option<i64> {
    let t = jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(s)
        .ok()?;
    Some(t.as_second())
}

/// How far the server's clock is ahead of this host's (behind: less than
/// 0), in seconds: its `date` (whole seconds, taken while it answered)
/// less the middle of the request on this host's clock, from `sent` to
/// `got`. Its `Date` is cut to the second, so half a second of it is no
/// difference.
fn skew(date: i64, sent: f64, got: f64) -> i64 {
    let mid = (sent + got) / 2.0;
    (date as f64 + 0.5 - mid).round() as i64
}

/// The clocks' difference `s` (the server's ahead) as an item.
fn clock_item(s: i64) -> Item {
    if s.abs() <= SKEW {
        return Item::ok(
            "clock_skew",
            format!("this host's clock and the server's differ by {} s", s.abs()),
        );
    }
    let way = if s > 0 { "behind" } else { "ahead of" };
    Item::warn(
        "clock_skew",
        format!(
            "this host's clock is {} s {way} the server's: one-time codes and tokens' times are read by the server's",
            s.abs()
        ),
        "synchronize both clocks with NTP (timedatectl set-ntp true, or chrony)",
    )
}

/// The CLI's version and the server's `server`: equal, a hand build's
/// (0.0.0, not compared), or another.
fn version_item(cli: &str, server: &str, base: &str) -> Item {
    let hand = |v: &str| v.starts_with("0.0.0");
    if hand(cli) || hand(server) {
        return Item::warn(
            "version",
            format!("a hand build (0.0.0) is not compared: this CLI {cli}, the server {server}"),
            format!("use a release, or the server's own CLI ({base}/cli/pkgpod)"),
        );
    }
    if cli == server {
        return Item::ok("version", format!("{cli}, as the server's"));
    }
    Item::warn(
        "version",
        format!("this CLI {cli}, the server {server}"),
        format!("curl -fsSL {base}/cli/install.sh | sh (the server's own CLI)"),
    )
}

/// The token's expiry as the server's status says it (`user` who it is,
/// `expires` when it stops working), at `now`.
fn token_item(status: &Value, now: i64) -> Item {
    let user = status["user"].as_str().unwrap_or("?");
    let again = format!("pkgpod login -u {user} (a new token)");
    match status["expires"].as_i64() {
        None => Item::ok("token", format!("{user}'s, it does not expire")),
        Some(t) => {
            let on = jiff::Timestamp::from_second(t)
                .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_default();
            if t - now < TOKEN_SOON {
                Item::warn("token", format!("{user}'s expires on {on}"), again)
            } else {
                Item::ok("token", format!("{user}'s expires on {on}"))
            }
        }
    }
}

/// Whether `url`'s host is this one (the loopback).
fn loopback(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    let host = u.host_str().unwrap_or("").trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback())
}

/// `pkgpod doctor` against the server of `c`.
pub(crate) fn client(c: &Client, json: bool, quiet: bool, strict: bool) -> Result<(), CliError> {
    let mut items = Vec::new();
    let base = c.base.clone();
    let mut sent = now();
    let mut first = c.get_dated("/api/v1/status");
    // A token refused (expired, deleted): what else there is to see,
    // seen without it.
    if let Err(e) = &first
        && e.code == 7
        && c.has_auth()
    {
        items.push(Item::fail(
            "token",
            format!("the server refused it: {}", e.message),
            "pkgpod login -u USER (a new token), or give another with --token",
        ));
        sent = now();
        first = c.anonymous().get_dated("/api/v1/status");
    }
    let got = now();
    let (status, date) = match first {
        Ok(x) => x,
        Err(e) => {
            let tls = ["certificate", "tls", "ssl", "handshake"]
                .iter()
                .any(|w| e.message.to_ascii_lowercase().contains(w));
            let remedy = if tls {
                "the server's certificate is not trusted here: give it one for its name from a CA this host trusts (a reverse proxy such as Caddy gets one), or add its CA to this host's store"
            } else {
                "is the server running (systemctl status pkgpod)? is the address right (--url, PKGPOD_URL, the saved login)?"
            };
            items.push(Item::fail(
                if tls { "https" } else { "reach" },
                e.message,
                remedy,
            ));
            return finish(items, json, quiet, strict);
        }
    };
    let server = status["pkgpod"].as_str().unwrap_or("?").to_string();
    items.push(Item::ok(
        "reach",
        format!(
            "{base} answers (pkgpod {server}), in {} ms",
            ((got - sent) * 1000.0) as u64
        ),
    ));
    items.push(if base.starts_with("https://") {
        Item::ok("https", "the server's certificate is trusted here")
    } else if loopback(&base) {
        Item::ok("https", "plain http to this host")
    } else {
        Item::warn(
            "https",
            "plain http: passwords and tokens cross the network as they are",
            "reach the API over https (a reverse proxy in front: docs/operations.md, Behind a reverse proxy)",
        )
    });
    items.push(version_item(pkgpod_base::version(), &server, &base));
    let token_ok = !items.iter().any(|i| i.id == "token");
    if c.has_auth() && token_ok {
        items.push(token_item(&status, now() as i64));
    } else if !c.has_auth() {
        items.push(Item::ok("token", "none sent (not logged in: pkgpod login)"));
    }
    items.push(match date.as_deref().and_then(http_date) {
        Some(d) => clock_item(skew(d, sent, got)),
        None => Item::warn(
            "clock_skew",
            "the server's answer has no Date: the clocks are not compared",
            "let the Date header through the proxy in front",
        ),
    });
    if token_ok && status["admin"] == true {
        match c.get("/api/v1/doctor") {
            Ok(v) => match serde_json::from_value::<Vec<Item>>(v["items"].clone()) {
                Ok(server) => items.extend(server),
                Err(e) => items.push(Item::warn(
                    "doctor",
                    format!("the server's checks do not read: {e}"),
                    "use a CLI of the server's version",
                )),
            },
            Err(e) => items.push(Item::warn(
                "doctor",
                format!("the server's checks did not answer: {}", e.message),
                "pkgpod job log --level error",
            )),
        }
    }
    finish(items, json, quiet, strict)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's Date, read; the clocks' difference from the middle
    /// of the request, within 30 s either way ok, past it a warning
    /// saying which way.
    #[test]
    fn doctor_clock_skew_from_the_date() {
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:10 GMT"), Some(10));
        assert_eq!(http_date("yesterday"), None);
        assert_eq!(skew(1000, 999.0, 1001.0), 1);
        assert_eq!(skew(1000, 1000.2, 1000.6), 0);
        assert_eq!(skew(1040, 1000.0, 1000.1), 40);
        assert_eq!(clock_item(30).level, Level::Ok);
        assert_eq!(clock_item(-30).level, Level::Ok);
        let ahead = clock_item(-31);
        assert_eq!(ahead.level, Level::Warn);
        assert!(ahead.said.contains("31 s ahead of"), "{}", ahead.said);
        assert!(clock_item(45).said.contains("45 s behind"));
    }

    /// A hand build is not compared; others are.
    #[test]
    fn doctor_versions_compared_but_hand_builds() {
        let base = "https://pkg.example.org";
        assert_eq!(version_item("1.0.0", "1.0.0", base).level, Level::Ok);
        let other = version_item("1.0.0", "1.1.0", base);
        assert_eq!(other.level, Level::Warn);
        assert!(other.remedy.unwrap().contains("/cli/install.sh"));
        let hand = version_item("0.0.0 (abc)", "1.0.0", base);
        assert!(
            hand.said.starts_with("a hand build (0.0.0)"),
            "{}",
            hand.said
        );
    }

    /// A token without an expiry, one far off, one within a week.
    #[test]
    fn doctor_token_expiry() {
        let now = 1_000_000;
        let st = |e: Value| serde_json::json!({"user": "acme", "expires": e});
        assert_eq!(token_item(&st(Value::Null), now).level, Level::Ok);
        let far = token_item(&st((now + 30 * 86400).into()), now);
        assert_eq!(far.level, Level::Ok);
        let soon = token_item(&st((now + 86400).into()), now);
        assert_eq!(soon.level, Level::Warn);
        assert_eq!(soon.remedy.unwrap(), "pkgpod login -u acme (a new token)");
    }

    #[test]
    fn doctor_plain_http_to_this_host_only() {
        for u in [
            "http://127.0.0.1:8090",
            "http://localhost:8090",
            "http://[::1]:8090",
        ] {
            assert!(loopback(u), "{u}");
        }
        for u in ["http://pkg.example.org", "http://10.0.0.1", "nonsense"] {
            assert!(!loopback(u), "{u}");
        }
    }
}
