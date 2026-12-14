// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): `POST /api/v1/repos/{repo}/addresses/check`: whether
//! each address of a repository (its `urls`) reaches it here. For each:
//! what its name resolves to, whether TLS is right (https), and whether
//! a request to it arrives at this server's repository: a one-time
//! token is kept in memory and `<address>.pkgpod-check/<token>` fetched
//! through the server's egress client, which the serving layer answers
//! (200 and a word only it knows) for a live token of that repository
//! alone ([`Checks::answer`]). A refusal by the egress rules is a
//! result. Time-boxed, one check of a repository at a time.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use pkgpod_base::addr::{Address, Host, HttpAddr, Use};
use pkgpod_net::{Options, Scope};
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{Error, Result};

/// The directory of a repository's address an address check asks.
pub(crate) const CHECK_DIR: &str = ".pkgpod-check";

/// How long one address is waited for.
const WAIT: Duration = Duration::from_secs(5);

/// How long a whole check may take.
const BOX: Duration = Duration::from_secs(30);

/// The address checks running: their tokens (each a repository's, and
/// the word its answer is), and the repositories checked.
#[derive(Default)]
pub struct Checks {
    tokens: Mutex<HashMap<String, (i64, String, Instant)>>,
    running: Mutex<HashSet<i64>>,
}

/// A repository's check running, ended when dropped.
struct Running<'a> {
    checks: &'a Checks,
    repo: i64,
    token: String,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.checks
            .tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.token);
        self.checks
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.repo);
    }
}

impl Checks {
    /// A check of repository `repo` (its id) begun, with a token kept
    /// for it, and the word its answer is: refused while one is
    /// running.
    fn begin(&self, repo: i64, name: &str) -> Result<(Running<'_>, String, String)> {
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if !running.insert(repo) {
            return Err(Error::Conflict(format!(
                "a check of {name}'s addresses is running: wait for its answer"
            )));
        }
        drop(running);
        let (token, word) = (pkgpod_base::random_hex(16), pkgpod_base::random_hex(16));
        let until = Instant::now() + BOX;
        let mut tokens = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        tokens.retain(|_, (_, _, t)| *t > Instant::now());
        tokens.insert(token.clone(), (repo, word.clone(), until));
        let r = Running {
            checks: self,
            repo,
            token: token.clone(),
        };
        Ok((r, token, word))
    }

    /// What the serving layer answers at `<repository address>
    /// .pkgpod-check/<token>` of repository `repo` (its id): 200 and the
    /// check's word for a live token of that repository, else nothing
    /// (it is answered as any other path is).
    pub(crate) fn answer(&self, repo: i64, token: &str) -> Option<Response> {
        let tokens = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        let (r, word, until) = tokens.get(token)?;
        if *r != repo || *until <= Instant::now() {
            return None;
        }
        let mut res = word.clone().into_response();
        res.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        Some(res)
    }
}

/// `POST /api/v1/repos/{repo}/addresses/check`: each of the
/// repository's addresses (`urls`), checked; to its admins.
pub(crate) async fn addresses_check(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    let r = blocking(&app, move |app| app.repo_for(&c, &repo, Role::Admin)).await?;
    let urls: Vec<String> = r.setting_list("urls");
    let (run, token, word) = app.address_checks.begin(r.id, &r.name)?;
    let egress = app.egress();
    let opts = Options::new(format!("pkgpod-check/{}", pkgpod_base::version()))
        .connect_timeout(WAIT)
        .timeout(WAIT);
    let client = egress
        .client(Scope::Public, &opts)
        .map_err(|e| Error::Invalid(format!("an HTTP client: {e}")))?;
    let mut out = Vec::new();
    let checked = tokio::time::timeout(BOX, async {
        for u in &urls {
            out.push(one(&client, u, &token, &word).await);
        }
    })
    .await;
    if checked.is_err() {
        out.push(json!({"address": null, "reaches": false, "reason": format!("the check took longer than {} s: stopped", BOX.as_secs())}));
    }
    drop(run);
    let note = match urls.is_empty() {
        true => Some(format!(
            "{} has no addresses of its own (urls): it is served at the server's address alone",
            r.name
        )),
        false => None,
    };
    let ok = !out.is_empty() && out.iter().all(|a| a["reaches"] == true);
    Ok(Json(json!({
        "repo": r.name,
        "ok": ok,
        "note": note,
        "addresses": out,
    })))
}

/// What a check of address `u` says, its request asking for `token` and
/// expecting `word`.
async fn one(client: &pkgpod_net::Client, u: &str, token: &str, word: &str) -> Value {
    let mut v = json!({"address": u, "dns": null, "tls": null, "reaches": false, "status": null});
    let bad = |mut v: Value, why: String| {
        v["reason"] = json!(why);
        v
    };
    let addr: HttpAddr = match Address::parse(&format!("{u}{CHECK_DIR}/{token}"), Use::Webhook) {
        Ok(Address::Http(a)) => a,
        _ => return bad(v, "not an http(s) address".into()),
    };
    // Its name, and what it resolves to.
    match addr.host() {
        Host::Dns(name) => {
            let at =
                tokio::time::timeout(WAIT, tokio::net::lookup_host((name.as_str(), addr.port())));
            match at.await {
                Ok(Ok(ips)) => {
                    let mut ips: Vec<String> = ips.map(|a| a.ip().to_string()).collect();
                    ips.sort();
                    ips.dedup();
                    v["dns"] = json!(ips);
                }
                Ok(Err(e)) => return bad(v, format!("the name {name} does not resolve: {e}")),
                Err(_) => {
                    return bad(
                        v,
                        format!("the name {name}: no answer in {} s", WAIT.as_secs()),
                    );
                }
            }
        }
        h => v["dns"] = json!([h.to_string().trim_matches(['[', ']'])]),
    }
    let req = match client.get(&addr) {
        Ok(r) => r,
        Err(e) => return bad(v, format!("pkgpod's egress rules refuse it: {e}")),
    };
    let res = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let why = said(&e, addr.secure(), &mut v);
            return bad(v, why);
        }
    };
    if addr.secure() || res.url().scheme() == "https" {
        v["tls"] = json!("ok");
    }
    let st = res.status().as_u16();
    v["status"] = json!(st);
    let to_https = res.url().scheme() == "https" && !addr.secure();
    let body = tokio::time::timeout(WAIT, res.bytes()).await;
    let here = st == 200 && matches!(&body, Ok(Ok(b)) if b.as_ref() == word.as_bytes());
    if here {
        v["reaches"] = json!(true);
        v["reason"] = json!(match to_https {
            true => "it reaches this repository here (redirected to https)",
            false => "it reaches this repository here",
        });
        return v;
    }
    let why = match st {
        200 => "the name points elsewhere: a server that is not this one answers it".to_string(),
        s => format!(
            "the name points elsewhere: {s} from a server that is not this one, or not at this repository's address"
        ),
    };
    bad(v, why)
}

/// Why request error `e` was had, in plain words; the TLS result kept
/// in `v` for an https address (`secure`).
fn said(e: &reqwest::Error, secure: bool, v: &mut Value) -> String {
    let mut chain = Vec::new();
    let mut at: Option<&dyn std::error::Error> = Some(e);
    while let Some(x) = at {
        if let Some(r) = x.downcast_ref::<pkgpod_net::Refused>() {
            return format!("pkgpod's egress rules refuse it: {r}");
        }
        chain.push(x.to_string());
        at = x.source();
    }
    let all = chain.join(": ").to_ascii_lowercase();
    if e.is_timeout() {
        return format!("no answer in {} s", WAIT.as_secs());
    }
    let tls = |why: &str, v: &mut Value| {
        let s = format!("TLS: {why}");
        v["tls"] = json!(s);
        s
    };
    if all.contains("notvalidforname") || all.contains("not valid for name") {
        return tls("the certificate is for another name", v);
    }
    if all.contains("unknownissuer") || all.contains("unknown issuer") {
        return tls("the certificate is not signed by a known authority", v);
    }
    if all.contains("expired") {
        return tls("the certificate has expired", v);
    }
    if secure && (all.contains("certificate") || all.contains("tls") || all.contains("handshake")) {
        return tls(
            &format!(
                "no secure connection ({})",
                chain.last().cloned().unwrap_or_default()
            ),
            v,
        );
    }
    if all.contains("connection refused") {
        return "nothing answers there: connection refused".into();
    }
    if e.is_redirect() {
        return format!(
            "its redirects were not followed: {}",
            chain.last().cloned().unwrap_or_default()
        );
    }
    format!("no answer: {}", chain.last().cloned().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A token is answered for its repository alone, while its check
    /// runs; a second check of the repository waits for the first.
    #[test]
    fn check_tokens_answered_for_their_repository_while_they_run() {
        let c = Checks::default();
        let (run, token, word) = c.begin(7, "acme").unwrap();
        assert!(matches!(c.begin(7, "acme"), Err(Error::Conflict(_))));
        assert!(c.answer(8, &token).is_none());
        assert!(c.answer(7, "other").is_none());
        assert!(c.answer(7, &token).is_some());
        assert_ne!(word, token);
        let (other, _, _) = c.begin(8, "web").unwrap();
        drop(run);
        assert!(c.answer(7, &token).is_none());
        c.begin(7, "acme").unwrap();
        drop(other);
    }
}
