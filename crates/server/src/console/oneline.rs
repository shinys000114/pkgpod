// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): How to install's One line (a repository's setup.sh,
//! piped to sh as root, the script folded below it to read first) and,
//! in its settings, its saved addresses checked from the server itself,
//! with how to point a name at it.

use super::*;
use crate::serving::html;
use pkgpod_engine::RepoInfo;

/// How to install's One line way for `r` at `base` (its address as How
/// to install gives it): the command, with `<token>` where a private
/// one takes a read token, and the script it runs; none where `r` has
/// no setup.sh (not a hosted deb, rpm or apk repository, nor a deb
/// mirror it signs).
pub(crate) fn one_line(app: &App, r: &RepoInfo, base: &str) -> Option<(Method, String)> {
    let version = app.engine.current(r).ok().flatten();
    let script = crate::serving::setup::script(app, r, version.as_ref(), base)?;
    let cmd = match crate::serving::visibility(app, r).is_public() {
        true => format!("curl -fsSL {base}setup.sh | sudo sh"),
        false => format!(
            "curl -fsSL -u \"token:<token>\" {base}setup.sh | sudo PKGPOD_TOKEN=\"<token>\" sh"
        ),
    };
    let n = &r.name;
    let lead = match r.format.as_str() {
        "deb" => format!(
            "On Debian or Ubuntu, as root: it adds {n}'s address for apt, with its signing key where it signs, then runs apt-get update."
        ),
        "rpm" => format!(
            "On Fedora, RHEL and the like, as root: it adds a .repo file for {n}, then refreshes dnf's cache."
        ),
        _ => format!(
            "On Alpine, as root: it adds {n}'s signing key and address for apk, then runs apk update."
        ),
    };
    let way = Method {
        id: "oneline",
        label: "One line",
        lead,
        steps: vec![UseLine {
            label: "Run it as root".into(),
            text: cmd,
        }],
    };
    Some((way, script))
}

/// How to point a name at the server, for a repository's address: the
/// DNS records and the Caddy site that sends it here.
pub(crate) struct PointHere {
    pub dns: String,
    pub caddy: String,
    /// Where Caddy sends it: the serving listener as it is bound.
    pub to: String,
}

/// How to point the name of `r`'s first address (else an example name;
/// an address names no host) at the server: its serving listener as it
/// is bound, the loopback where it is bound to every address. Its
/// public address is not the server's to know: the records say where it
/// goes.
pub(crate) fn point_here(app: &App, r: &RepoInfo) -> PointHere {
    let name = r
        .setting_list("urls")
        .first()
        .and_then(|u| u.split_once("://"))
        .and_then(|(_, rest)| rest.split(['/', ':']).next())
        .filter(|h| !h.is_empty() && !h.starts_with('[') && h.parse::<std::net::IpAddr>().is_err())
        .unwrap_or("packages.example.org")
        .to_string();
    let l = crate::ops::listeners::list(&app.db)
        .ok()
        .and_then(|v| v.into_iter().find(|l| l.enabled));
    let to = match &l {
        Some(l) => {
            let addr = match l.addr.rsplit_once(':') {
                Some(("0.0.0.0" | "" | "*", p)) => format!("127.0.0.1:{p}"),
                Some(("[::]", p)) => format!("[::1]:{p}"),
                _ => l.addr.clone(),
            };
            match l.cert.is_empty() {
                true => addr,
                false => format!("https://{addr}"),
            }
        }
        None => "<this server's serving address>".into(),
    };
    PointHere {
        dns: format!(
            "{name}.  300  IN  A     <this server's public IPv4 address>\n{name}.  300  IN  AAAA  <its public IPv6 address, if it has one>"
        ),
        caddy: format!("{name} {{\n\treverse_proxy {to}\n}}"),
        to,
    }
}

/// A line of an address's check: done well (`Some(true)`), not
/// (`Some(false)`), or not tried; what was checked; what was found.
struct Row {
    ok: Option<bool>,
    what: &'static str,
    said: String,
}

/// The lines of the check `a` of address `u` (as the API answers it).
fn rows_of(u: &str, a: &Value) -> Vec<Row> {
    let host = u
        .split_once("://")
        .map_or(u, |(_, r)| r)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let name = match host.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') && p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => host.clone(),
    };
    let reason = a["reason"].as_str().unwrap_or("").to_string();
    let not = |what| Row {
        ok: None,
        what,
        said: "not checked".into(),
    };
    let mut rows = Vec::new();
    match a["dns"].as_array() {
        Some(ips) => {
            let ips: Vec<&str> = ips.iter().filter_map(Value::as_str).collect();
            rows.push(Row {
                ok: Some(true),
                what: "Name resolves",
                said: format!("{name} → {}", ips.join(", ")),
            });
        }
        None => {
            rows.push(Row {
                ok: Some(false),
                what: "Name resolves",
                said: reason,
            });
            rows.push(not("TLS"));
            rows.push(not("Reaches this server"));
            return rows;
        }
    }
    let secure = u.starts_with("https://");
    let tls = a["tls"].as_str().unwrap_or("");
    let tls_failed = tls.starts_with("TLS: ");
    rows.push(match (secure, tls) {
        (_, "ok") => Row {
            ok: Some(true),
            what: "TLS",
            said: format!("a certificate for {name} this server trusts"),
        },
        _ if tls_failed => Row {
            ok: Some(false),
            what: "TLS",
            said: tls.trim_start_matches("TLS: ").to_string(),
        },
        (false, _) => Row {
            ok: None,
            what: "TLS",
            said: "plain http: no certificate".into(),
        },
        (true, _) => not("TLS"),
    });
    rows.push(match (a["reaches"].as_bool(), tls_failed) {
        (Some(true), _) => Row {
            ok: Some(true),
            what: "Reaches this server",
            said: reason,
        },
        (_, true) => not("Reaches this server"),
        _ => Row {
            ok: Some(false),
            what: "Reaches this server",
            said: reason,
        },
    });
    rows
}

/// `POST /c/r/{repo}/addresses/check`: one of `repo`'s saved addresses
/// (form field `address`) checked from the server itself, as the API
/// checks them all: its name, its certificate, whether it reaches this
/// repository here; to the repository's admins.
pub(crate) async fn address_check(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let want = form_get(&form, "address").trim().to_string();
    let res = crate::api::addresses::addresses_check(State(app), v.who(), Path(repo.clone())).await;
    let Json(v) = match res {
        Ok(j) => j,
        Err(e) => return err_part(e),
    };
    let all = v["addresses"].as_array().cloned().unwrap_or_default();
    let found = all.iter().find(|a| a["address"] == want.as_str());
    let Some(a) = found else {
        let said = match (
            v["note"].as_str(),
            all.iter().find(|a| a["address"].is_null()),
        ) {
            (Some(n), _) => format!("{n}."),
            (_, Some(t)) => format!("{}.", t["reason"].as_str().unwrap_or("not checked")),
            _ => format!(
                "{want} is not one of {repo}'s saved addresses: save it first, then check it."
            ),
        };
        return Html(format!("<p class=\"empty-hint\">{}</p>", html(&said))).into_response();
    };
    let mut o = String::from("<ul class=\"checked\">");
    for r in rows_of(&want, a) {
        let (cls, mark, word) = match r.ok {
            Some(true) => ("y", "✓", "Done"),
            Some(false) => ("n", "✗", "Failed"),
            None => ("m", "–", "Not checked"),
        };
        o.push_str(&format!(
            "<li><span class=\"{cls}\" aria-hidden=\"true\">{mark}</span><b><span class=\"offscreen\">{word}: </span>{}</b><span>{}</span></li>",
            r.what,
            html(&r.said)
        ));
    }
    o.push_str("</ul><p class=\"empty-hint\">Checked just now, from this server itself: a machine elsewhere may see it otherwise.</p>");
    Html(o).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A check's answer read as its lines: a name that does not resolve
    /// stops there; a certificate refused is said once, under TLS.
    #[test]
    fn oneline_check_rows() {
        let a = json!({"dns": ["127.0.0.1"], "tls": null, "reaches": true, "reason": "it reaches this repository here"});
        let rows = rows_of("http://127.0.0.1:8080/web/", &a);
        let said: Vec<_> = rows.iter().map(|r| (r.ok, r.said.as_str())).collect();
        assert_eq!(
            said,
            [
                (Some(true), "127.0.0.1 → 127.0.0.1"),
                (None, "plain http: no certificate"),
                (Some(true), "it reaches this repository here"),
            ]
        );
        let a = json!({"dns": null, "tls": null, "reaches": false, "reason": "the name x.test does not resolve"});
        let rows = rows_of("https://x.test/", &a);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            (rows[0].ok, rows[1].ok, rows[2].ok),
            (Some(false), None, None)
        );
        let a = json!({"dns": ["10.0.0.1"], "tls": "TLS: the certificate is for another name", "reaches": false, "reason": "TLS: the certificate is for another name"});
        let rows = rows_of("https://x.test/", &a);
        assert_eq!(rows[1].said, "the certificate is for another name");
        assert_eq!((rows[1].ok, rows[2].ok), (Some(false), None));
    }
}
