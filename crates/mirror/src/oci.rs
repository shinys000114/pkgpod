// SPDX-License-Identifier: AGPL-3.0-only

//! A registry client for importing chosen images, and for proxies:
//! manifests and blobs over the distribution spec's `/v2/` API, with
//! the authentication registries ask for: a Bearer token from the realm
//! a 401 names (Docker Hub, GitLab, ...; anonymous or with credentials),
//! kept by that realm and the token's scope, or Basic. What it asks
//! comes to one of three ([`Asked`]): found, not there ([`missing`]), or
//! failed ([`Fault`]).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header::{ACCEPT, WWW_AUTHENTICATE};
use sha2::Digest as _;

use crate::Error;

/// What a manifest GET accepts.
pub const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.docker.distribution.manifest.v2+json";

/// Largest manifest read: as large as pkgpod takes one pushed.
pub const MAX_MANIFEST: u64 = 4 << 20;

/// Largest token reply read: a token, and a few words about it.
pub const MAX_TOKEN_REPLY: u64 = 64 << 10;

/// An image reference split: registry base URL, name, tag or digest.
#[derive(Debug, Clone, PartialEq)]
pub struct ImageRef {
    pub base: String,
    pub name: String,
    pub reference: String,
}

/// Reads `name[:tag|@digest]` against a registry `source`
/// (`https://host`, `http://host:port`, or `docker.io`, which is Docker
/// Hub, where single names are under `library/`).
pub fn parse_ref(source: &str, image: &str) -> Result<ImageRef, Error> {
    let source = source.trim().trim_end_matches('/');
    let hub = matches!(
        source,
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    ) || source.ends_with("://docker.io")
        || source.ends_with("://registry-1.docker.io");
    let base = if hub {
        "https://registry-1.docker.io".to_string()
    } else if source.starts_with("http://") || source.starts_with("https://") {
        source.to_string()
    } else {
        format!("https://{source}")
    };
    let (name, reference) = if let Some((n, d)) = image.split_once('@') {
        (n.to_string(), d.to_string())
    } else {
        match image.rsplit_once(':') {
            Some((n, t)) if !t.contains('/') => (n.to_string(), t.to_string()),
            _ => (image.to_string(), "latest".to_string()),
        }
    };
    let name = if hub && !name.contains('/') {
        format!("library/{name}")
    } else {
        name
    };
    if name.is_empty() || reference.is_empty() {
        return Err(Error::Config(format!(
            "{image:?}: name[:tag] or name@sha256:..."
        )));
    }
    Ok(ImageRef {
        base,
        name,
        reference,
    })
}

/// A challenge's `key="value"` parameters.
fn params(h: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = h;
    while let Some((k, v)) = rest.split_once('=') {
        let k = k.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let v = v.trim_start();
        let (val, tail) = if let Some(q) = v.strip_prefix('"') {
            match q.find('"') {
                Some(i) => (&q[..i], &q[i + 1..]),
                None => (q, ""),
            }
        } else {
            match v.find(',') {
                Some(i) => (&v[..i], &v[i..]),
                None => (v, ""),
            }
        };
        out.insert(k, val.to_string());
        rest = tail;
    }
    out
}

/// Why a registry did not give what it was asked for, where that is not
/// that it has nothing there.
#[derive(Debug, Clone, PartialEq)]
pub enum Fault {
    /// No answer: not reached, not in time, or cut off.
    Unanswered(String),
    /// It answered with this error status (and not that it has nothing
    /// there): a server error, 429, or a refusal of its credentials.
    Answered(u16, String),
    /// What it sent is not the digest asked for.
    Digest(String),
    /// What it sent cannot be used: larger than is taken, or a token
    /// reply with no token.
    Unusable(String),
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Unanswered(e)
            | Fault::Answered(_, e)
            | Fault::Digest(e)
            | Fault::Unusable(e) => f.write_str(e),
        }
    }
}

/// What asking a registry for something came to: it, that the registry
/// has nothing there ([`missing`]; what it said), or why it could not
/// be had.
#[derive(Debug, PartialEq)]
pub enum Asked<T> {
    Found(T),
    Missing(String),
    Failed(Fault),
}

impl<T> Asked<T> {
    /// What was found, or an error that says why not (an import's).
    pub fn found(self) -> Result<T, Error> {
        match self {
            Asked::Found(x) => Ok(x),
            Asked::Missing(e) => Err(Error::Upstream(e)),
            Asked::Failed(f) => Err(Error::Upstream(f.to_string())),
        }
    }
}

/// Why a request has no answer to read, as [`Asked`] says it.
enum Lack {
    Missing(String),
    Failed(Fault),
}

impl<T> From<Lack> for Asked<T> {
    fn from(l: Lack) -> Asked<T> {
        match l {
            Lack::Missing(e) => Asked::Missing(e),
            Lack::Failed(f) => Asked::Failed(f),
        }
    }
}

/// Whether a registry's error answer, of status `status` with the error
/// codes `codes` (its body's), says it has nothing there: 404 or 410,
/// or a client error whose code says the name, the manifest or the blob
/// is unknown. To a client that gave it no `credentials`, so is a 401
/// or 403 that says DENIED or UNAUTHORIZED: anonymous Docker Hub answers
/// so for a repository it does not have. To one that did, that is a
/// refusal of its credentials, a failure; and so is anything else: a
/// server error (whatever its code says), 429, another refusal.
pub fn missing(status: u16, codes: &[String], credentials: bool) -> bool {
    let has = |want: &[&str]| codes.iter().any(|c| want.contains(&c.as_str()));
    let client = (400..500).contains(&status) && status != 429;
    matches!(status, 404 | 410)
        || (client && has(&["NAME_UNKNOWN", "MANIFEST_UNKNOWN", "BLOB_UNKNOWN"]))
        || (!credentials && matches!(status, 401 | 403) && has(&["DENIED", "UNAUTHORIZED"]))
}

/// The codes of a registry's error body (`{"errors": [{"code": ...}]}`),
/// of its first 64 KiB.
fn error_codes(resp: Response) -> Vec<String> {
    let mut body = Vec::new();
    let _ = resp.take(64 << 10).read_to_end(&mut body);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    v["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["code"].as_str().map(String::from))
        .collect()
}

/// A registry's client: its credentials, and the Bearer tokens its
/// registry handed out.
pub struct Registry {
    client: Client,
    creds: Option<(String, String)>,
    tokens: Mutex<Tokens>,
}

/// Bearer tokens by the realm that gave them and their scope, and the
/// realm and scope each name's challenge named (its requests carry that
/// token before they are challenged again).
#[derive(Default)]
struct Tokens {
    by_scope: HashMap<(String, String), String>,
    of_name: HashMap<String, (String, String)>,
}

impl Registry {
    pub fn new(creds: Option<(String, String)>) -> Result<Registry, Error> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(3600))
            .user_agent(concat!("pkgpod/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Upstream(e.to_string()))?;
        Ok(Registry {
            client,
            creds,
            tokens: Mutex::new(Tokens::default()),
        })
    }

    fn authorize(&self, r: RequestBuilder, name: &str) -> RequestBuilder {
        let t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        match t.of_name.get(name).and_then(|k| t.by_scope.get(k)) {
            Some(tok) => r.bearer_auth(tok),
            None => r,
        }
    }

    /// Registry error answer `resp` to `what`: that it has nothing there
    /// ([`missing`]), or a failure.
    fn refused(&self, what: &str, resp: Response) -> Lack {
        let st = resp.status();
        let codes = error_codes(resp);
        // A refusal of a client without credentials says what it lacks.
        let refusal = matches!(st.as_u16(), 401 | 403) && self.creds.is_none();
        let why = match refusal {
            true => format!("{what}: {st}: the registry needs credentials"),
            false => format!("{what}: {st}"),
        };
        if missing(st.as_u16(), &codes, self.creds.is_some()) {
            Lack::Missing(why)
        } else {
            Lack::Failed(Fault::Answered(st.as_u16(), why))
        }
    }

    /// Answers a 401's challenge (by `until`): whether to try again (a
    /// token was had), or why there is nothing to have.
    fn challenge(&self, resp: &Response, name: &str, until: Option<Instant>) -> Result<bool, Lack> {
        let Some(h) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
        else {
            return Ok(false);
        };
        let (scheme, rest) = h.split_once(' ').unwrap_or((h, ""));
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Ok(false);
        }
        let p = params(rest);
        let unusable = |e: String| Lack::Failed(Fault::Unusable(format!("token: {e}")));
        let realm = p
            .get("realm")
            .ok_or_else(|| unusable("a Bearer challenge without a realm".into()))?
            .clone();
        let scope = p
            .get("scope")
            .cloned()
            .unwrap_or_else(|| format!("repository:{name}:pull"));
        let mut q: Vec<(&str, String)> = vec![];
        if let Some(s) = p.get("service") {
            q.push(("service", s.clone()));
        }
        q.push(("scope", scope.clone()));
        let mut req = by(self.client.get(&realm).query(&q), until);
        if let Some((u, pw)) = &self.creds {
            req = req.basic_auth(u, Some(pw));
        }
        let r = req
            .send()
            .map_err(|e| Lack::Failed(Fault::Unanswered(format!("token: {e}"))))?;
        if !r.status().is_success() {
            return Err(self.refused("token", r));
        }
        let body = read_up_to(r, MAX_TOKEN_REPLY, "token")?;
        let v: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| unusable(e.to_string()))?;
        let tok = v["token"]
            .as_str()
            .or_else(|| v["access_token"].as_str())
            .ok_or_else(|| unusable("the reply has no token".into()))?;
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        let key = (realm, scope);
        t.by_scope.insert(key.clone(), tok.to_string());
        t.of_name.insert(name.to_string(), key);
        Ok(true)
    }

    /// GET with the authentication the registry asks for, given up at
    /// `until` (otherwise at the client's hour): its answer, or why
    /// there is none to read (a token it asked for not had).
    fn get(
        &self,
        url: &str,
        name: &str,
        accept: Option<&str>,
        until: Option<Instant>,
    ) -> Result<Response, Lack> {
        let build = |basic: bool| {
            let mut r = by(self.client.get(url), until);
            if let Some(a) = accept {
                r = r.header(ACCEPT, a);
            }
            if basic && let Some((u, p)) = &self.creds {
                return r.basic_auth(u, Some(p));
            }
            self.authorize(r, name)
        };
        let send = |r: RequestBuilder| {
            r.send()
                .map_err(|e| Lack::Failed(Fault::Unanswered(format!("{url}: {e}"))))
        };
        let resp = send(build(false))?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }
        let basic = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h.to_ascii_lowercase().starts_with("basic"));
        if basic {
            // Without credentials, the 401 is the answer.
            if self.creds.is_none() {
                return Ok(resp);
            }
            return send(build(true));
        }
        if self.challenge(&resp, name, until)? {
            return send(build(false));
        }
        Ok(resp)
    }

    /// Whether it asks with credentials of its own.
    pub fn credentials(&self) -> bool {
        self.creds.is_some()
    }

    /// A manifest: (body, media type, `sha256:<hex>`). A digest
    /// reference is checked against the body.
    pub fn manifest(
        &self,
        r: &ImageRef,
        reference: &str,
    ) -> Result<(Vec<u8>, String, String), Error> {
        self.ask_manifest(r, reference, None).found()
    }

    /// [`Registry::manifest`], as it came: given up after `within` if
    /// given, a token it asks for and all, for a caller that cannot wait
    /// the client's hour (which is for blobs; a manifest is small).
    pub fn ask_manifest(
        &self,
        r: &ImageRef,
        reference: &str,
        within: Option<Duration>,
    ) -> Asked<(Vec<u8>, String, String)> {
        let until = within.map(|w| Instant::now() + w);
        let url = format!("{}/v2/{}/manifests/{reference}", r.base, r.name);
        let resp = match self.get(&url, &r.name, Some(ACCEPT_MANIFESTS), until) {
            Ok(resp) => resp,
            Err(lack) => return lack.into(),
        };
        if !resp.status().is_success() {
            return self.refused(&url, resp).into();
        }
        let mt = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let body = match read_up_to(resp, MAX_MANIFEST, &url) {
            Ok(body) => body,
            Err(lack) => return lack.into(),
        };
        let digest = format!(
            "sha256:{}",
            pkgpod_base::digest::hex(&sha2::Sha256::digest(&body))
        );
        if reference.starts_with("sha256:") && reference != digest {
            return Asked::Failed(Fault::Digest(format!("{url}: the body is {digest}")));
        }
        Asked::Found((body, mt, digest))
    }

    /// Streams blob `digest` into `w`; its size. The caller checks the
    /// digest of what it wrote.
    pub fn blob(&self, r: &ImageRef, digest: &str, w: &mut impl Write) -> Result<u64, Error> {
        self.ask_blob(r, digest, u64::MAX, w)?.found()
    }

    /// [`Registry::blob`], as it came, of at most `max` bytes (one its
    /// length says is larger is not read, one that comes larger is read
    /// no further: a failure); an error only where `w` could not be
    /// written (what failed here, not the registry).
    pub fn ask_blob(
        &self,
        r: &ImageRef,
        digest: &str,
        max: u64,
        w: &mut impl Write,
    ) -> std::io::Result<Asked<u64>> {
        let url = format!("{}/v2/{}/blobs/{digest}", r.base, r.name);
        let mut resp = match self.get(&url, &r.name, None, None) {
            Ok(resp) => resp,
            Err(lack) => return Ok(lack.into()),
        };
        if !resp.status().is_success() {
            return Ok(self.refused(&url, resp).into());
        }
        let large = || Asked::Failed(Fault::Unusable(format!("{url}: larger than {max} bytes")));
        if resp.content_length().is_some_and(|n| n > max) {
            return Ok(large());
        }
        let mut buf = vec![0u8; 64 << 10];
        let mut n = 0u64;
        loop {
            let k = match resp.read(&mut buf) {
                Ok(0) => return Ok(Asked::Found(n)),
                Ok(k) => k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Ok(Asked::Failed(Fault::Unanswered(format!("{url}: {e}")))),
            };
            n += k as u64;
            if n > max {
                return Ok(large());
            }
            w.write_all(&buf[..k])?;
        }
    }
}

/// `resp`'s body (of what `what` names), at most `max` bytes: one its
/// length says is larger is not read, and one that comes larger is read
/// no further.
fn read_up_to(resp: Response, max: u64, what: &str) -> Result<Vec<u8>, Lack> {
    let large = || Lack::Failed(Fault::Unusable(format!("{what}: larger than {max} bytes")));
    if resp.content_length().is_some_and(|n| n > max) {
        return Err(large());
    }
    let mut body = Vec::new();
    if let Err(e) = resp.take(max + 1).read_to_end(&mut body) {
        return Err(Lack::Failed(Fault::Unanswered(format!("{what}: {e}"))));
    }
    if body.len() as u64 > max {
        return Err(large());
    }
    Ok(body)
}

/// `r`, to be done by `until` (its body read too) if given.
fn by(r: RequestBuilder, until: Option<Instant>) -> RequestBuilder {
    match until {
        Some(t) => r.timeout(t.saturating_duration_since(Instant::now())),
        None => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs() {
        let r = parse_ref("docker.io", "alpine").unwrap();
        assert_eq!(r.base, "https://registry-1.docker.io");
        assert_eq!(r.name, "library/alpine");
        assert_eq!(r.reference, "latest");
        let r = parse_ref("http://127.0.0.1:5000/", "team/app:1.0").unwrap();
        assert_eq!(
            (r.base.as_str(), r.name.as_str(), r.reference.as_str()),
            ("http://127.0.0.1:5000", "team/app", "1.0")
        );
        let d = format!("sha256:{}", "a".repeat(64));
        let r = parse_ref("ghcr.io", &format!("o/x@{d}")).unwrap();
        assert_eq!(
            (r.base.as_str(), r.reference.as_str()),
            ("https://ghcr.io", d.as_str())
        );
    }

    #[test]
    fn challenges() {
        let p = params(
            r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
        );
        assert_eq!(p["realm"], "https://auth.docker.io/token");
        assert_eq!(p["service"], "registry.docker.io");
        assert_eq!(p["scope"], "repository:library/alpine:pull");
    }

    /// A registry that hangs, at its answer, at the token it asks for or
    /// in the body: a manifest asked for within a time is given up then,
    /// a failure (not that it is not there).
    #[test]
    fn manifests_given_up_in_time() {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let realm = base.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let realm = realm.clone();
                std::thread::spawn(move || {
                    let mut line = String::new();
                    let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                    let _ = r.read_line(&mut line);
                    let mut h = String::new();
                    while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                        h.clear();
                    }
                    let head = if line.contains("/v2/token/") {
                        format!(
                            "401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}/token\"\r\nContent-Length: 0"
                        )
                    } else if line.contains("/v2/body/") {
                        "200 OK\r\nContent-Length: 100".to_string()
                    } else {
                        // At its answer, or at the token.
                        String::new()
                    };
                    if !head.is_empty() {
                        let _ = write!(c, "HTTP/1.1 {head}\r\n\r\n");
                    }
                    std::thread::sleep(Duration::from_secs(30));
                });
            }
        });
        let reg = std::sync::Arc::new(Registry::new(None).unwrap());
        for name in ["answer/app", "token/app", "body/app"] {
            let r = parse_ref(&base, name).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let reg = reg.clone();
            std::thread::spawn(move || {
                let within = Some(Duration::from_secs(1));
                let _ = tx.send(reg.ask_manifest(&r, "1.0", within));
            });
            let got = rx.recv_timeout(Duration::from_secs(10));
            assert!(
                matches!(got, Ok(Asked::Failed(Fault::Unanswered(_)))),
                "{name}: {got:?}"
            );
        }
    }

    /// A stand-in registry at the base URL returned: `answer` gives a
    /// request's path and Authorization its reply, whole; the
    /// connection is closed after it.
    fn stand_in(answer: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static) -> String {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let answer = std::sync::Arc::new(answer);
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let answer = answer.clone();
                std::thread::spawn(move || {
                    let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                    let mut line = String::new();
                    let _ = r.read_line(&mut line);
                    let mut auth = String::new();
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':')
                            && k.eq_ignore_ascii_case("authorization")
                        {
                            auth = v.trim().to_string();
                        }
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                    let _ = c.write_all(&answer(&path, &auth));
                });
            }
        });
        base
    }

    /// A reply of `head` (its status and header lines) and `body`, its
    /// length said (`Some`, what it says) or not.
    fn reply(head: &str, body: &[u8], said: Option<u64>) -> Vec<u8> {
        let len = said.map_or(String::new(), |n| format!("Content-Length: {n}\r\n"));
        let mut out = format!("HTTP/1.1 {head}\r\n{len}Connection: close\r\n\r\n").into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// The image `name`/app's manifest `1` at registry `up`, asked for.
    fn ask(reg: &Registry, up: &str, name: &str) -> Asked<(Vec<u8>, String, String)> {
        let r = parse_ref(up, &format!("{name}/app:1")).unwrap();
        reg.ask_manifest(&r, "1", Some(Duration::from_secs(20)))
    }

    /// A token reply is read up to 64 KiB: one larger is not used, nor
    /// read further, nor read at all where its length says so, and the
    /// manifest it was for is a failure (not that it is not there). One
    /// of 64 KiB is used.
    #[test]
    fn caps_a_token_reply_past_64_kib_is_not_read() {
        let base = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
        let b2 = base.clone();
        let up = stand_in(move |path, auth| {
            if let Some(rest) = path.strip_prefix("/token/") {
                let mut tok = br#"{"token":"T"}"#.to_vec();
                let max = MAX_TOKEN_REPLY as usize;
                return match rest.split('?').next().unwrap_or("") {
                    "fit" => {
                        tok.resize(max, b' ');
                        reply("200 OK", &tok, None)
                    }
                    "big" => {
                        tok.resize(max + 1, b' ');
                        reply("200 OK", &tok, None)
                    }
                    _ => reply("200 OK", &tok, Some(MAX_TOKEN_REPLY + 1)),
                };
            }
            if auth == "Bearer T" {
                return reply("200 OK", b"{}", Some(2));
            }
            let n = path.trim_start_matches("/v2/").split('/').next().unwrap();
            let realm = format!("{}/token/{n}", b2.get().unwrap());
            let head = format!("401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}\"");
            reply(&head, b"", Some(0))
        });
        base.set(up.clone()).unwrap();
        let reg = Registry::new(None).unwrap();
        assert!(matches!(ask(&reg, &up, "fit"), Asked::Found(_)));
        for n in ["big", "said"] {
            let got = ask(&reg, &up, n);
            assert!(
                matches!(got, Asked::Failed(Fault::Unusable(_))),
                "{n}: {got:?}"
            );
        }
    }

    /// A manifest is read up to 4 MiB: one larger is a failure, read no
    /// further, nor read at all where its length says so. One of 4 MiB
    /// is had.
    #[test]
    fn caps_a_manifest_past_4_mib_is_not_read() {
        let up = stand_in(|path, _| {
            let max = MAX_MANIFEST as usize;
            match path.trim_start_matches("/v2/").split('/').next() {
                Some("fit") => reply("200 OK", &vec![b' '; max], None),
                Some("big") => reply("200 OK", &vec![b' '; max + 1], None),
                _ => reply("200 OK", b"{}", Some(MAX_MANIFEST + 1)),
            }
        });
        let reg = Registry::new(None).unwrap();
        let Asked::Found((body, _, _)) = ask(&reg, &up, "fit") else {
            panic!("fit: not had");
        };
        assert_eq!(body.len() as u64, MAX_MANIFEST);
        for n in ["big", "said"] {
            let got = ask(&reg, &up, n);
            assert!(
                matches!(got, Asked::Failed(Fault::Unusable(_))),
                "{n}: {got:?}"
            );
        }
    }

    /// A blob is read up to the limit it is asked with: one larger is a
    /// failure, read no further (nothing past the limit written), nor
    /// read at all where its length says so. One of the limit is had.
    #[test]
    fn caps_a_blob_past_its_limit_is_not_read() {
        let up = stand_in(|path, _| {
            let body = vec![7u8; 100];
            match path.trim_start_matches("/v2/").split('/').next() {
                Some("fit") => reply("200 OK", &body, None),
                Some("big") => reply("200 OK", &[&body[..], &body[..]].concat(), None),
                _ => reply("200 OK", b"", Some(1 << 40)),
            }
        });
        let reg = Registry::new(None).unwrap();
        let d = format!("sha256:{}", "0".repeat(64));
        let blob = |name: &str, w: &mut Vec<u8>| {
            let r = parse_ref(&up, &format!("{name}/app")).unwrap();
            reg.ask_blob(&r, &d, 100, w).unwrap()
        };
        let mut w = Vec::new();
        assert_eq!(blob("fit", &mut w), Asked::Found(100));
        for n in ["big", "said"] {
            let mut w = Vec::new();
            let got = blob(n, &mut w);
            assert!(
                matches!(got, Asked::Failed(Fault::Unusable(_))),
                "{n}: {got:?}"
            );
            assert!(w.len() <= 100, "{n}: {} bytes written", w.len());
        }
    }

    /// What a registry's error answer says: that it has nothing there
    /// (404, 410, a client error whose code says unknown; to an
    /// anonymous client a 401 or 403 that says DENIED or UNAUTHORIZED),
    /// or a failure (a server error whatever its code, 429, a refusal
    /// of credentials it was given, a refusal that says nothing).
    #[test]
    fn oci_upstream_missing_or_failed() {
        let c = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for (status, codes, anonymous, with_creds) in [
            (404, c(&[]), true, true),
            (410, c(&[]), true, true),
            (404, c(&["MANIFEST_UNKNOWN"]), true, true),
            (400, c(&["NAME_UNKNOWN"]), true, true),
            (400, c(&["BLOB_UNKNOWN"]), true, true),
            (401, c(&["UNAUTHORIZED"]), true, false),
            (403, c(&["DENIED"]), true, false),
            (401, c(&["x", "DENIED"]), true, false),
            (401, c(&[]), false, false),
            (403, c(&["TOOMANYREQUESTS"]), false, false),
            (400, c(&["MANIFEST_INVALID"]), false, false),
            (429, c(&["MANIFEST_UNKNOWN"]), false, false),
            (500, c(&[]), false, false),
            (502, c(&["BLOB_UNKNOWN"]), false, false),
            (503, c(&["NAME_UNKNOWN"]), false, false),
        ] {
            let at = format!("{status} {codes:?}");
            assert_eq!(missing(status, &codes, false), anonymous, "{at} anonymous");
            assert_eq!(
                missing(status, &codes, true),
                with_creds,
                "{at} with credentials"
            );
        }
    }

    /// A stand-in registry whose every name needs a token of its own
    /// scope, from its realm: `tok-<name>`. It has blob `sha256:0...` of
    /// `found` alone, answers 404 for `gone`, and its error `answer` for
    /// the others. What it was asked: the path, and the Authorization.
    fn tokened(
        answer: &'static str,
        error: &'static str,
    ) -> (String, std::sync::Arc<Mutex<Vec<String>>>) {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (b2, s2) = (base.clone(), seen.clone());
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut first = String::new();
                let _ = r.read_line(&mut first);
                let mut auth = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        auth = v.trim().to_string();
                    }
                }
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                s2.lock().unwrap().push(format!("{path} [{auth}]"));
                let send = |c: &mut std::net::TcpStream, st: &str, hdr: &str, body: &str| {
                    let _ = write!(
                        c,
                        "HTTP/1.1 {st}\r\n{hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                };
                if let Some(q) = path.strip_prefix("/token?") {
                    let scope = q
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("scope="))
                        .unwrap();
                    let name = scope.split("%3A").nth(1).unwrap().replace("%2F", "/");
                    let body = format!(r#"{{"token":"tok-{name}"}}"#);
                    send(&mut c, "200 OK", "", &body);
                    continue;
                }
                let name = path
                    .trim_start_matches("/v2/")
                    .split("/blobs/")
                    .next()
                    .unwrap();
                if auth != format!("Bearer tok-{name}") {
                    let hdr = format!(
                        "WWW-Authenticate: Bearer realm=\"{b2}/token\",scope=\"repository:{name}:pull\"\r\n"
                    );
                    send(&mut c, "401 Unauthorized", &hdr, "");
                } else if name == "found" {
                    send(&mut c, "200 OK", "", "blob");
                } else if name == "gone" {
                    send(&mut c, "404 Not Found", "", "");
                } else {
                    let body = format!(r#"{{"errors":[{{"code":"{error}"}}]}}"#);
                    send(&mut c, answer, "", &body);
                }
            }
        });
        (base, seen)
    }

    /// A registry that asks for Basic credentials a client has not: the
    /// error an import is told says so, whatever its body's code (the
    /// proxy's reading of it, not there or a failure, aside).
    #[test]
    fn a_refusal_without_credentials_says_so() {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for (i, mut c) in l.incoming().flatten().enumerate() {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut h = String::new();
                while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                    h.clear();
                }
                let body = if i == 0 {
                    ""
                } else {
                    r#"{"errors":[{"code":"UNAUTHORIZED"}]}"#
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let reg = Registry::new(None).unwrap();
        let r = parse_ref(&base, "app").unwrap();
        for _ in 0..2 {
            let e = reg.manifest(&r, "1.0").unwrap_err().to_string();
            assert!(
                e.ends_with("401 Unauthorized: the registry needs credentials"),
                "{e}"
            );
        }
    }

    /// A Bearer token is kept by its realm and scope: a name's requests
    /// carry its own, asked for once, never another name's.
    #[test]
    fn oci_upstream_tokens_by_realm_and_scope() {
        let (base, seen) = tokened("500 Internal Server Error", "UNKNOWN");
        let reg = Registry::new(None).unwrap();
        let d = format!("sha256:{}", "0".repeat(64));
        for name in ["found", "gone", "found"] {
            let r = parse_ref(&base, name).unwrap();
            let got = reg.ask_blob(&r, &d, u64::MAX, &mut Vec::new()).unwrap();
            let want = if name == "found" { 4 } else { 0 };
            match got {
                Asked::Found(n) => assert_eq!((name, n), ("found", want)),
                Asked::Missing(_) => assert_eq!(name, "gone"),
                Asked::Failed(f) => panic!("{name}: {f}"),
            }
        }
        let seen = seen.lock().unwrap().clone();
        let tokens: Vec<&String> = seen.iter().filter(|s| s.starts_with("/token")).collect();
        assert_eq!(tokens.len(), 2, "{seen:?}");
        assert!(
            tokens[0].contains("scope=repository%3Afound%3Apull"),
            "{seen:?}"
        );
        assert!(
            tokens[1].contains("scope=repository%3Agone%3Apull"),
            "{seen:?}"
        );
        for s in &seen {
            if s.contains("/v2/gone/") {
                assert!(!s.contains("tok-found"), "{seen:?}");
            }
            if s.contains("/v2/found/") {
                assert!(!s.contains("tok-gone"), "{seen:?}");
            }
        }
        // Found the second time with the token kept: no challenge.
        let last = &seen[seen.len() - 1];
        assert!(last.ends_with("[Bearer tok-found]"), "{seen:?}");
    }

    /// Blobs answered as the registry says: a refusal of the anonymous
    /// client (401 UNAUTHORIZED after its token, as Docker Hub answers a
    /// repository it does not have) is that it is not there; a server
    /// error is a failure; what cannot be written here is an error of
    /// its own, not the registry's.
    #[test]
    fn oci_upstream_blobs_three_ways() {
        let d = format!("sha256:{}", "0".repeat(64));
        let (base, _) = tokened("401 Unauthorized", "UNAUTHORIZED");
        let reg = Registry::new(None).unwrap();
        let r = parse_ref(&base, "other").unwrap();
        let got = reg.ask_blob(&r, &d, u64::MAX, &mut Vec::new()).unwrap();
        assert!(matches!(got, Asked::Missing(_)), "{got:?}");
        let with = Registry::new(Some(("hello".into(), "acme".into()))).unwrap();
        let got = with.ask_blob(&r, &d, u64::MAX, &mut Vec::new()).unwrap();
        assert!(
            matches!(got, Asked::Failed(Fault::Answered(401, _))),
            "{got:?}"
        );
        let (base, _) = tokened("503 Service Unavailable", "UNAVAILABLE");
        let r = parse_ref(&base, "other").unwrap();
        let got = reg.ask_blob(&r, &d, u64::MAX, &mut Vec::new()).unwrap();
        assert!(
            matches!(got, Asked::Failed(Fault::Answered(503, _))),
            "{got:?}"
        );
        // A writer that fails: its error, the registry's answer unread.
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let r = parse_ref(&base, "found").unwrap();
        let e = reg.ask_blob(&r, &d, u64::MAX, &mut Full).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
    }
}
