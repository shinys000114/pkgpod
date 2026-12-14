// SPDX-License-Identifier: AGPL-3.0-only

//! HTTP client for the server's API, and the saved login.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::Method;
use reqwest::blocking::{RequestBuilder, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// An error, with the exit code it gives.
#[derive(Debug)]
pub struct CliError {
    pub code: u8,
    pub message: String,
}

impl CliError {
    pub fn other(m: impl Into<String>) -> Self {
        CliError {
            code: 1,
            message: m.into(),
        }
    }
    pub fn usage(m: impl Into<String>) -> Self {
        CliError {
            code: 2,
            message: m.into(),
        }
    }
}

/// Exit codes: 1 other, 2 usage or invalid request, 3 conflict (the
/// repository changed: plan again), 4 not found, 7 not allowed.
fn code_for(status: u16) -> u8 {
    match status {
        400 | 422 => 2,
        409 | 412 => 3,
        404 => 4,
        401 | 403 => 7,
        _ => 1,
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Saved {
    pub url: String,
    pub token: String,
    /// Lane c (P11b): when a token the CI's OIDC token was exchanged
    /// for ends (Unix seconds); none for another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

pub fn saved_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("pkgpod").join("client.json")
}

pub fn load_saved() -> Option<Saved> {
    serde_json::from_slice(&fs::read(saved_path()).ok()?).ok()
}

pub fn save(s: &Saved) -> Result<PathBuf, CliError> {
    let p = saved_path();
    let dir = p.parent().expect("has parent");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| CliError::other(format!("{}: {e}", dir.display())))?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&p)
        .map_err(|e| CliError::other(format!("{}: {e}", p.display())))?;
    f.write_all(serde_json::to_string_pretty(s).expect("json").as_bytes())
        .map_err(|e| CliError::other(e.to_string()))?;
    Ok(p)
}

/// Lane c (P11b): what gets a token at the first call that would send
/// one, where none was given (the CI's OIDC token, exchanged).
type Lazy = Box<dyn Fn() -> Option<String>>;

pub struct Client {
    pub base: String,
    auth: Option<(String, Option<String>)>,
    http: reqwest::blocking::Client,
    lazy: Option<Lazy>,
    got: std::cell::OnceCell<Option<(String, Option<String>)>>,
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        cur = c.source();
    }
    s
}

/// How often a request answered 503 with `Retry-After` (the server is
/// busy: past its limit of requests at once) is sent again, and how
/// long it waits for that in all, at most.
const RETRIES: u32 = 3;
const RETRY_WAIT: Duration = Duration::from_secs(30);

/// How long a 503 answer `r` asks to wait before asking again: its
/// `Retry-After` in seconds; none for another answer, or one without.
fn retry_after(r: &Response) -> Option<Duration> {
    if r.status() != reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return None;
    }
    let secs = r.headers().get(reqwest::header::RETRY_AFTER)?;
    secs.to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

/// What the server's error envelope `v` says: its error, with its id
/// (the server's log line of it has the id too).
fn told(v: &Value) -> Option<String> {
    let e = v["error"].as_str()?;
    Some(match v["id"].as_str() {
        Some(id) => format!("{e} (error id {id})"),
        None => e.to_string(),
    })
}

impl Client {
    /// `auth`: a token (`(token, None)`) or a user and password.
    pub fn new(url: &str, auth: Option<(String, Option<String>)>) -> Result<Client, CliError> {
        let base = url.trim_end_matches('/').to_string();
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(CliError::usage(format!(
                "{url:?}: the server is an http:// or https:// URL"
            )));
        }
        let http = reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(None)
            // What is asking, in the server's and a proxy's logs.
            .user_agent(concat!("pkgpod/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| CliError::other(chain(&e)))?;
        Ok(Client {
            base,
            auth,
            http,
            lazy: None,
            got: Default::default(),
        })
    }

    /// Lane c (P11b): the client, `lazy` getting its token at the first
    /// call that would send one.
    pub fn with_lazy_token(mut self, lazy: impl Fn() -> Option<String> + 'static) -> Client {
        self.lazy = Some(Box::new(lazy));
        self
    }

    /// The credential sent: the one given, or the one got lazily.
    fn auth(&self) -> Option<&(String, Option<String>)> {
        if self.auth.is_some() {
            return self.auth.as_ref();
        }
        let lazy = self.lazy.as_ref()?;
        self.got.get_or_init(|| lazy().map(|t| (t, None))).as_ref()
    }

    /// Lane c (P11b): the token sent (none where a password is).
    pub fn token(&self) -> Option<&str> {
        match self.auth() {
            Some((t, None)) => Some(t),
            _ => None,
        }
    }

    fn req(&self, m: Method, path: &str) -> RequestBuilder {
        let b = self.http.request(m, format!("{}{path}", self.base));
        match self.auth() {
            Some((t, None)) => b.bearer_auth(t),
            Some((u, Some(p))) => b.basic_auth(u, Some(p)),
            None => b,
        }
    }

    /// Sends the request `make` makes, and again, made anew, while it is
    /// answered 503 with a `Retry-After` that fits: [`RETRIES`] times and
    /// [`RETRY_WAIT`] in all at most. A wait longer than what is left
    /// (a proxy in front may ask for minutes) is not waited for.
    fn sent(
        &self,
        make: impl Fn() -> Result<RequestBuilder, CliError>,
    ) -> Result<Result<Response, reqwest::Error>, CliError> {
        let mut waited = Duration::ZERO;
        for _ in 0..RETRIES {
            let r = make()?.send();
            let wait = r.as_ref().ok().and_then(retry_after);
            match wait {
                Some(w) if waited + w <= RETRY_WAIT => {
                    drop(r);
                    std::thread::sleep(w);
                    waited += w;
                }
                _ => return Ok(r),
            }
        }
        Ok(make()?.send())
    }

    fn finish(&self, r: Result<Response, reqwest::Error>) -> Result<Value, CliError> {
        let r = r.map_err(|e| CliError::other(format!("{}: {}", self.base, chain(&e))))?;
        // Lane c (P10b): the token ending soon, said once.
        crate::cmd::warn_token_ends(r.headers());
        let status = r.status();
        // A proxy in front answering for itself (a challenge for bots).
        let challenged = r
            .headers()
            .get("cf-mitigated")
            .is_some_and(|v| v.as_bytes() == b"challenge");
        let text = r.text().map_err(|e| CliError::other(chain(&e)))?;
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| told(&v))
                .unwrap_or_else(|| not_pkgpod(status, &text, challenged, &self.base));
            return Err(CliError {
                code: code_for(status.as_u16()),
                message: msg,
            });
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).or(Ok(Value::String(text)))
    }

    pub fn get(&self, path: &str) -> Result<Value, CliError> {
        self.finish(self.sent(|| Ok(self.req(Method::GET, path)))?)
    }

    /// [`Client::get`], with the answer's `Date` header (the server's
    /// clock), if it has one.
    pub fn get_dated(&self, path: &str) -> Result<(Value, Option<String>), CliError> {
        let r = self.sent(|| Ok(self.req(Method::GET, path)))?;
        let date = r.as_ref().ok().and_then(|r| {
            let d = r.headers().get(reqwest::header::DATE)?;
            d.to_str().ok().map(String::from)
        });
        Ok((self.finish(r)?, date))
    }

    /// Lane c (P11b): `GET url`, an address of its own (a repository's
    /// on a serving listener), with the credential in use where `auth`:
    /// its status and text.
    pub fn fetch(&self, url: &str, auth: bool) -> Result<(u16, String), CliError> {
        let r = self.sent(|| {
            let b = self.http.get(url);
            Ok(match (self.auth(), auth) {
                (Some((t, None)), true) => b.bearer_auth(t),
                (Some((u, Some(p))), true) => b.basic_auth(u, Some(p)),
                _ => b,
            })
        })?;
        let r = r.map_err(|e| CliError::other(format!("{url}: {}", chain(&e))))?;
        let status = r.status().as_u16();
        let text = r.text().map_err(|e| CliError::other(chain(&e)))?;
        Ok((status, text))
    }

    /// Whether a token or a password is sent.
    pub fn has_auth(&self) -> bool {
        self.auth().is_some()
    }

    /// The same client, sending no token or password.
    pub fn anonymous(&self) -> Client {
        Client {
            base: self.base.clone(),
            auth: None,
            http: self.http.clone(),
            lazy: None,
            got: Default::default(),
        }
    }

    /// A list, and whether the server had more than it sent (it cut the
    /// list at its limit).
    pub fn get_list(&self, path: &str) -> Result<(Value, bool), CliError> {
        let r = self.sent(|| Ok(self.req(Method::GET, path)))?;
        let more = r.as_ref().is_ok_and(|r| {
            r.headers()
                .get(pkgpod_base::wire::MORE)
                .is_some_and(|v| v.as_bytes() == b"true")
        });
        Ok((self.finish(r)?, more))
    }

    pub fn get_text(&self, path: &str) -> Result<String, CliError> {
        match self.get(path)? {
            Value::String(s) => Ok(s),
            v => Ok(v.to_string()),
        }
    }

    pub fn send(&self, m: Method, path: &str, body: &Value) -> Result<Value, CliError> {
        let r = self.sent(|| {
            let b = self.req(m.clone(), path);
            Ok(if body.is_null() { b } else { b.json(body) })
        })?;
        self.finish(r)
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, CliError> {
        self.send(Method::POST, path, body)
    }

    /// A POST of `body` whatever it is answered: the status and the JSON
    /// (the error envelope too, its `code` with it); only a request that
    /// gets no answer is an error.
    pub fn post_status(&self, path: &str, body: &Value) -> Result<(u16, Value), CliError> {
        self.send_status(Method::POST, path, body)
    }

    // Lane c (P11b): what a call is answered, whatever it is (a stale
    // list's 409 names its field; a token gone is 401).
    /// [`Client::post_status`] of any method; a null `body` sends none.
    pub fn send_status(
        &self,
        m: Method,
        path: &str,
        body: &Value,
    ) -> Result<(u16, Value), CliError> {
        let r = self.sent(|| {
            let b = self.req(m.clone(), path);
            Ok(if body.is_null() { b } else { b.json(body) })
        })?;
        let r = r.map_err(|e| CliError::other(format!("{}: {}", self.base, chain(&e))))?;
        let status = r.status().as_u16();
        let text = r.text().map_err(|e| CliError::other(chain(&e)))?;
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
    }

    /// What an error envelope `v` of `status` says, as [`Client::send`]
    /// says it.
    pub fn refusal(&self, status: u16, v: &Value) -> CliError {
        CliError {
            code: code_for(status),
            message: told(v).unwrap_or_else(|| format!("{} answered {status}", self.base)),
        }
    }

    // == lane d (P10b): a call that cannot be undone ==
    /// [`Client::send`], where the server asks first (428, code
    /// confirm_required): Ok(Err(its answer)), with what the call would
    /// lose and the id that does it ([`crate::confirm`]).
    pub fn send_or_ask(
        &self,
        m: Method,
        path: &str,
        body: &Value,
    ) -> Result<Result<Value, Value>, CliError> {
        let r = self.sent(|| {
            let b = self.req(m.clone(), path);
            Ok(if body.is_null() { b } else { b.json(body) })
        })?;
        match r {
            Ok(r) if r.status().as_u16() == 428 => {
                let text = r.text().map_err(|e| CliError::other(chain(&e)))?;
                match serde_json::from_str::<Value>(&text) {
                    Ok(v) if v["code"] == "confirm_required" => Ok(Err(v)),
                    _ => Err(CliError::other(format!("{}: 428 {text}", self.base))),
                }
            }
            r => self.finish(r).map(Ok),
        }
    }

    /// That `repo` is there and may be uploaded to, asked before an
    /// upload: a server that refuses one answers before it reads the
    /// body and closes the connection, and its answer is then mostly lost
    /// to the error of sending the rest. The repository, as the API
    /// shows it.
    pub fn may_upload(&self, repo: &str) -> Result<Value, CliError> {
        let v = self.get(&format!("/api/v1/repos/{}", enc(repo)))?;
        // A token that writes it only under some paths: the server
        // checks where the upload goes.
        let under = v["writes_under"].as_array().is_some_and(|a| !a.is_empty());
        if v["role"] != "read" || under {
            return Ok(v);
        }
        Err(CliError {
            code: code_for(403),
            message: match self.auth() {
                None => format!("{repo}: uploading needs a login (pkgpod login) or a token"),
                Some(_) => format!("you may only read {repo}: uploading needs write"),
            },
        })
    }

    /// Sends files as one multipart upload into `repo` (other params in
    /// `query`), with `headers` (its conditions).
    pub fn upload_many(
        &self,
        repo: &str,
        query: &str,
        files: &[std::path::PathBuf],
        headers: &[(&str, String)],
    ) -> Result<Value, CliError> {
        let path = format!("/api/v1/repos/{}/upload?{query}", enc(repo));
        let r = self.sent(|| {
            let mut form = reqwest::blocking::multipart::Form::new();
            for f in files {
                form = form
                    .file("file", f)
                    .map_err(|e| CliError::other(format!("{}: {e}", f.display())))?;
            }
            let mut b = self.req(Method::POST, &path).multipart(form);
            for (k, v) in headers {
                b = b.header(*k, v);
            }
            Ok(b)
        })?;
        self.finish_upload(repo, r)
    }

    /// Streams a file as the raw body of an upload into `repo`, with
    /// `headers` (its conditions).
    pub fn upload(
        &self,
        repo: &str,
        query: &str,
        file: &Path,
        headers: &[(&str, String)],
    ) -> Result<Value, CliError> {
        let path = format!("/api/v1/repos/{}/upload?{query}", enc(repo));
        let r = self.sent(|| {
            let f = fs::File::open(file)
                .map_err(|e| CliError::other(format!("{}: {e}", file.display())))?;
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            let body = reqwest::blocking::Body::sized(f, len);
            let mut b = self
                .req(Method::POST, &path)
                .header("content-type", "application/octet-stream");
            for (k, v) in headers {
                b = b.header(*k, v);
            }
            Ok(b.body(body))
        })?;
        self.finish_upload(repo, r)
    }

    /// Sends files as one multipart form to `path` of the API, about
    /// repository `repo` (a hotfix of it), as [`Client::upload_many`]
    /// sends an upload's.
    pub fn post_files(
        &self,
        repo: &str,
        path: &str,
        files: &[std::path::PathBuf],
    ) -> Result<Value, CliError> {
        let r = self.sent(|| {
            let mut form = reqwest::blocking::multipart::Form::new();
            for f in files {
                form = form
                    .file("file", f)
                    .map_err(|e| CliError::other(format!("{}: {e}", f.display())))?;
            }
            Ok(self.req(Method::POST, path).multipart(form))
        })?;
        self.finish_upload(repo, r)
    }

    /// GETs `path` into `out` as it comes: the bytes written, and the
    /// answer's headers. An error answer is the API's error, as
    /// [`Client::get`] tells it; a body cut short fails.
    pub fn download(
        &self,
        path: &str,
        out: &mut dyn Write,
    ) -> Result<(u64, reqwest::header::HeaderMap), CliError> {
        let r = self.sent(|| Ok(self.req(Method::GET, path)))?;
        let mut r = match r {
            Ok(r) if r.status().is_success() => r,
            r => {
                return Err(match self.finish(r) {
                    Err(e) => e,
                    Ok(_) => CliError::other(format!("{}: no answer", self.base)),
                });
            }
        };
        let headers = r.headers().clone();
        let n = r
            .copy_to(out)
            .map_err(|e| CliError::other(format!("{}: {}", self.base, chain(&e))))?;
        Ok((n, headers))
    }

    /// An upload's answer; when the connection was closed before the
    /// whole body was sent, the server's reason if it now refuses what
    /// [`Client::may_upload`] allowed, else most likely a proxy in front.
    fn finish_upload(
        &self,
        repo: &str,
        r: Result<Response, reqwest::Error>,
    ) -> Result<Value, CliError> {
        match r {
            Err(e) if !e.is_connect() => {
                self.may_upload(repo)?;
                Err(CliError::other(format!(
                    "{}: the connection was closed before the whole upload was sent; a \
                     proxy in front may limit the size of a request (Cloudflare: 100 MB): \
                     upload through an address without it",
                    self.base
                )))
            }
            r => self.finish(r),
        }
    }
}

/// Whether two server URLs name the same server: scheme, host and port
/// (a default port written or not, a host in any case).
pub fn same_server(a: &str, b: &str) -> bool {
    match (reqwest::Url::parse(a), reqwest::Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin().is_tuple() && a.origin() == b.origin(),
        _ => false,
    }
}

/// Percent-encodes a query or path component.
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// An error reply that is not pkgpod's (no JSON error): said shortly, and
/// what to do when a proxy in front stopped the request.
fn not_pkgpod(status: reqwest::StatusCode, text: &str, challenged: bool, base: &str) -> String {
    let html = text.trim_start().starts_with('<');
    let code = status.as_u16();
    // The code alone where it has no name (a proxy's own, as 524).
    let status = match status.canonical_reason() {
        Some(r) => format!("{code} {r}"),
        None => code.to_string(),
    };
    if challenged || (html && text.contains("Just a moment") && text.contains("challenge")) {
        return format!(
            "{status} from a proxy in front of {base}, not from pkgpod: it asks for a browser \
             challenge (Cloudflare's bot protection). Let API requests through it (a rule \
             that skips the challenge for /api/), or use an address without it"
        );
    }
    // A proxy's limits. pkgpod never answers 504, 522 or 524 itself, and
    // its own 413 (a JSON body over the API's limit) is plain text, not
    // a page.
    match code {
        413 if html => {
            return format!(
                "{status} from a proxy in front of {base}, not from pkgpod: it refused the \
                 size of the request (Cloudflare: 100 MB). Upload through an address \
                 without it"
            );
        }
        504 | 524 => {
            return format!(
                "{status} from a proxy in front of {base}, not from pkgpod: it stopped \
                 waiting for the answer (Cloudflare waits 100 s), but the server may still \
                 finish the request: look with pkgpod job list or pkgpod versions before trying \
                 again, and send long calls to an address without it"
            );
        }
        522 => {
            return format!(
                "{status} from a proxy in front of {base}, not from pkgpod: it could not \
                 reach the server"
            );
        }
        _ => {}
    }
    if html {
        return format!("{status} from {base}, not from pkgpod (an HTML page: a proxy in front?)");
    }
    let t = text.trim();
    match t.char_indices().nth(300) {
        Some((i, _)) => format!("{status}: {}…", &t[..i]),
        None => format!("{status}: {t}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_not_from_pkgpod() {
        let st = reqwest::StatusCode::FORBIDDEN;
        let page = "<!DOCTYPE html><html><head><title>Just a moment...</title>\
                    <script src=\"/cdn-cgi/challenge-platform/x\"></script>";
        let m = not_pkgpod(st, page, false, "https://pkg.example.org");
        assert!(m.contains("not from pkgpod") && m.contains("/api/"), "{m}");
        assert!(!m.contains("DOCTYPE"), "{m}");
        let m = not_pkgpod(st, "<html>nginx</html>", false, "https://x");
        assert!(m.contains("an HTML page"), "{m}");
        let long = "é".repeat(400);
        let m = not_pkgpod(st, &long, false, "https://x");
        assert!(m.ends_with('…') && m.chars().count() < 340, "{m}");
        assert_eq!(
            not_pkgpod(st, " short ", false, "https://x"),
            "403 Forbidden: short"
        );
        // A proxy's limits: what it did, and what the server may still do.
        let code = |n| reqwest::StatusCode::from_u16(n).unwrap();
        let m = not_pkgpod(code(524), "<html>timeout</html>", false, "https://x");
        assert!(
            m.starts_with("524 from a proxy") && m.contains("may still finish"),
            "{m}"
        );
        let m = not_pkgpod(code(504), "gateway timeout", false, "https://x");
        assert!(m.contains("may still finish"), "{m}");
        let m = not_pkgpod(code(522), "<html></html>", false, "https://x");
        assert!(
            m.contains("could not reach") && !m.contains("finish"),
            "{m}"
        );
        let m = not_pkgpod(code(413), "<html>too large</html>", false, "https://x");
        assert!(m.contains("size") && m.contains("100 MB"), "{m}");
        let own = "Failed to buffer the request body: length limit exceeded";
        assert_eq!(
            not_pkgpod(code(413), own, false, "https://x"),
            format!("413 Payload Too Large: {own}")
        );
        assert_eq!(not_pkgpod(code(599), "x", false, "https://x"), "599: x");
    }

    /// The server's envelope is told with its id; an older answer of
    /// words alone as it is.
    #[test]
    fn errors_are_told_with_their_id() {
        let v = serde_json::json!({"error": "no repository acme", "code": "not_found",
                                   "class": "permanent", "id": "3f9a0c21b7d4"});
        assert_eq!(
            told(&v).unwrap(),
            "no repository acme (error id 3f9a0c21b7d4)"
        );
        let v = serde_json::json!({"error": "no repository acme"});
        assert_eq!(told(&v).unwrap(), "no repository acme");
        assert_eq!(told(&serde_json::json!({"errors": []})), None);
    }

    /// A server on the loopback that answers each request with the next
    /// of `answers` (status, Retry-After), then closes the connection:
    /// its address, and the bodies of the requests it was sent.
    fn scripted(
        answers: Vec<(u16, Option<&'static str>)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Read};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            for (status, after) in answers {
                let (c, _) = l.accept().unwrap();
                let mut r = BufReader::new(c);
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(n) = lower.strip_prefix("content-length:") {
                        len = n.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                g.lock().unwrap().push(String::from_utf8(body).unwrap());
                let said = if status == 200 {
                    "{}".to_string()
                } else {
                    r#"{"error": "the server is busy: try again in a second", "code": "unavailable", "class": "transient", "id": "0123456789ab"}"#.to_string()
                };
                let after = after.map_or(String::new(), |a| format!("Retry-After: {a}\r\n"));
                let head = format!(
                    "HTTP/1.1 {status} X\r\n{after}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    said.len()
                );
                let mut c = r.into_inner();
                std::io::Write::write_all(&mut c, format!("{head}{said}").as_bytes()).unwrap();
            }
        });
        (url, got)
    }

    /// A 503 with Retry-After is asked again after it, made anew (a
    /// body sent again whole), three times at most and 30 seconds in
    /// all; one without it, or asking for longer than is left, is not.
    #[test]
    fn limit_a_busy_server_is_asked_again() {
        let busy = (503, Some("0"));
        let ok = (200, None);
        let (url, got) = scripted(vec![busy, busy, busy, ok]);
        let c = Client::new(&url, None).unwrap();
        assert_eq!(c.get("/api/v1/status").unwrap(), serde_json::json!({}));
        assert_eq!(got.lock().unwrap().len(), 4);

        let (url, got) = scripted(vec![busy, busy, busy, busy, ok]);
        let c = Client::new(&url, None).unwrap();
        let e = c.get("/api/v1/status").unwrap_err();
        assert_eq!(
            e.message,
            "the server is busy: try again in a second (error id 0123456789ab)"
        );
        assert_eq!(got.lock().unwrap().len(), 4);

        for first in [(503, None), (503, Some("31")), (503, Some("soon"))] {
            let (url, got) = scripted(vec![first, ok]);
            let c = Client::new(&url, None).unwrap();
            assert!(c.get("/api/v1/status").is_err(), "{first:?}");
            assert_eq!(got.lock().unwrap().len(), 1, "{first:?}");
        }

        // A second's wait, waited; the body sent again.
        let (url, got) = scripted(vec![(503, Some("1")), ok]);
        let c = Client::new(&url, None).unwrap();
        let t = std::time::Instant::now();
        let body = serde_json::json!({"name": "acme"});
        c.post("/api/v1/repos", &body).unwrap();
        assert!(t.elapsed() >= Duration::from_secs(1));
        let sent = got.lock().unwrap().clone();
        assert_eq!(sent, [body.to_string(), body.to_string()]);
    }

    #[test]
    fn the_same_server() {
        for (a, b) in [
            ("https://pkg.example.org", "https://pkg.example.org/"),
            ("https://pkg.example.org", "https://PKG.example.org:443"),
            ("http://127.0.0.1:8090", "HTTP://127.0.0.1:8090/api"),
        ] {
            assert!(same_server(a, b), "{a} {b}");
        }
        for (a, b) in [
            ("https://pkg.example.org", "http://pkg.example.org"),
            ("https://pkg.example.org", "https://pkg.example.org:8090"),
            (
                "https://pkg.example.org",
                "https://pkg.example.org.evil.test",
            ),
            ("http://127.0.0.1:8090", "http://localhost:8090"),
            ("", ""),
        ] {
            assert!(!same_server(a, b), "{a} {b}");
        }
    }
}
