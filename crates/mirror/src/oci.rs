// SPDX-License-Identifier: AGPL-3.0-only

//! A registry client for importing chosen images, and for proxies:
//! manifests and blobs over the distribution spec's `/v2/` API, asked
//! through a client of the server's Egress (async; an import asks
//! through [`Blocking`]), with the authentication registries ask for: a
//! Bearer token from the realm a 401 names (Docker Hub, GitLab, ...;
//! anonymous or with credentials), kept by that realm and the token's
//! scope for the names asked last, or Basic. Credentials go to the registry itself, and to a
//! token realm only of the registry's own registrable domain
//! ([`realm_takes_credentials`]). What it asks comes to one of three
//! ([`Asked`]): found, not there ([`missing`]), or failed ([`Fault`]).

use std::collections::HashMap;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pkgpod_base::addr::{Address, Host, HttpAddr, RegistryAddr, Use};
use reqwest::header::{CONTENT_TYPE, HeaderMap, WWW_AUTHENTICATE};
use reqwest::{Method, RequestBuilder, Response, StatusCode};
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

/// Of an error answer, what is read for its codes.
const MAX_ERROR: u64 = 64 << 10;

/// An image reference split: the registry's root, the image's name
/// there and here, and its tag or digest.
#[derive(Debug, Clone, PartialEq)]
pub struct ImageRef {
    pub root: HttpAddr,
    /// The name at the registry.
    pub name: String,
    /// The name an import gives it: as at the registry (on Docker Hub a
    /// single name under `library/`), without the registry's path.
    pub image: String,
    /// A tag, or a `sha256:` digest.
    pub reference: String,
}

/// Reads `name[:tag|@sha256:<hex>]` (`latest` without either) against
/// registry `reg`, whose path is put before the name there (and on
/// Docker Hub a single name is under `library/`). A digest of another
/// algorithm, or a tag that is not one, is refused.
pub fn parse_ref(reg: &RegistryAddr, image: &str) -> Result<ImageRef, Error> {
    let (name, reference, ok) = match image.split_once('@') {
        Some((n, d)) => (n, d, is_sha256(d)),
        None => match image.rsplit_once(':') {
            Some((n, t)) if !t.contains('/') => (n, t, is_tag(t)),
            _ => (image, "latest", true),
        },
    };
    if name.is_empty() || !ok {
        return Err(Error::Config(format!(
            "{image:?}: name[:tag] or name@sha256:<hex>"
        )));
    }
    let there = upstream_name(reg, name);
    Ok(ImageRef {
        root: reg.root().clone(),
        image: match reg.prefix().is_empty() {
            true => there.clone(),
            false => name.to_string(),
        },
        name: there,
        reference: reference.to_string(),
    })
}

/// Whether `s` is a `sha256:` digest: 64 lowercase hex digits.
fn is_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Whether `s` is a tag: `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
fn is_tag(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}

/// The name a proxy's image `image` has at its upstream registry `reg`:
/// under the upstream's name components, and on Docker Hub a single
/// name under `library/`.
pub fn upstream_name(reg: &RegistryAddr, image: &str) -> String {
    let mut name = reg.prefix().join("/");
    if !name.is_empty() {
        name.push('/');
    }
    name.push_str(image);
    if reg.hub() && !name.contains('/') {
        name.insert_str(0, "library/");
    }
    name
}

/// Whether the credentials of the registry at `registry` may go to the
/// token realm `realm` its challenge names: where the realm's host is
/// the registry's own registrable domain (by the public suffix list:
/// Docker Hub's `registry-1.docker.io` and `auth.docker.io` share
/// `docker.io`; a host written as an address only itself), and never
/// over http from a registry asked over https.
pub fn realm_takes_credentials(registry: &HttpAddr, realm: &HttpAddr) -> bool {
    (realm.secure() || !registry.secure()) && same_site(registry.host(), realm.host())
}

/// Whether two hosts are of one registrable domain: the same name, or
/// names whose registrable domains are one; the same address.
fn same_site(a: &Host, b: &Host) -> bool {
    match (a, b) {
        (Host::Dns(x), Host::Dns(y)) => {
            let (x, y) = (x.trim_end_matches('.'), y.trim_end_matches('.'));
            x == y
                || matches!(
                    (psl::domain_str(x), psl::domain_str(y)),
                    (Some(p), Some(q)) if p == q
                )
        }
        _ => matches!(
            (a.ip(), b.ip()),
            (Some(x), Some(y)) if x.to_canonical() == y.to_canonical()
        ),
    }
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
    /// Not asked: the address is outside what the client may reach, or
    /// a redirect it does not follow.
    Refused(String),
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
            Fault::Refused(e)
            | Fault::Unanswered(e)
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
#[derive(Debug, PartialEq)]
pub enum Lack {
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
async fn error_codes(mut resp: Response) -> Vec<String> {
    let mut body = Vec::new();
    while (body.len() as u64) < MAX_ERROR {
        match resp.chunk().await {
            Ok(Some(c)) => body.extend_from_slice(&c),
            _ => break,
        }
    }
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    v["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["code"].as_str().map(String::from))
        .collect()
}

/// A media type as an answer's Content-Type gives it, its parameters
/// left out.
pub fn media_type(h: &HeaderMap) -> String {
    h.get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// What a registry is asked with: Basic's user and password, or a token
/// sent as a Bearer one.
#[derive(Clone, PartialEq, Eq)]
pub enum Creds {
    Basic { user: String, password: String },
    Bearer(String),
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Creds::Basic { .. } => "Creds(basic)",
            Creds::Bearer(_) => "Creds(bearer)",
        })
    }
}

/// A registry's client: a client of the Egress (which addresses it
/// reaches), its credentials, and the Bearer tokens its registry handed
/// out.
pub struct Registry {
    client: pkgpod_net::Client,
    creds: Option<Creds>,
    tokens: Mutex<Tokens>,
}

/// Image names whose tokens a client keeps at most: those asked last.
const MAX_TOKENS: usize = 256;

/// Bearer tokens by the realm that gave them and their scope, and the
/// realm and scope each name's challenge named (its requests carry that
/// token before they are challenged again), for the [`MAX_TOKENS`] names
/// used last: a name asked again after its token went is challenged
/// again. A token no name kept names goes.
#[derive(Default)]
struct Tokens {
    by_scope: HashMap<(String, String), String>,
    /// A name's realm and scope, and when it was used last (`tick`).
    of_name: HashMap<String, ((String, String), u64)>,
    tick: u64,
}

impl Tokens {
    /// The token kept for `name`'s requests, if one is: used now.
    fn get(&mut self, name: &str) -> Option<String> {
        self.tick += 1;
        let (key, used) = self.of_name.get_mut(name)?;
        *used = self.tick;
        self.by_scope.get(key).cloned()
    }

    /// Keeps `token` of realm and scope `key` for `name`'s requests,
    /// letting the names used least recently go past [`MAX_TOKENS`].
    fn put(&mut self, name: &str, key: (String, String), token: String) {
        self.tick += 1;
        self.by_scope.insert(key.clone(), token);
        if let Some((old, _)) = self.of_name.insert(name.to_string(), (key, self.tick)) {
            self.unnamed(old);
        }
        while self.of_name.len() > MAX_TOKENS {
            let Some(last) = self
                .of_name
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(n, _)| n.clone())
            else {
                break;
            };
            if let Some((old, _)) = self.of_name.remove(&last) {
                self.unnamed(old);
            }
        }
    }

    /// Drops the token of `key` if no name names it now.
    fn unnamed(&mut self, key: (String, String)) {
        if !self.of_name.values().any(|(k, _)| *k == key) {
            self.by_scope.remove(&key);
        }
    }
}

/// An error and those under it, in one line.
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

/// Why a request of `what` got no answer: not asked where the Egress
/// refused it (an address outside the reach, a redirect it does not
/// follow), else not reached or not in time.
fn unanswered(what: &str, e: &reqwest::Error) -> Lack {
    Lack::Failed(match pkgpod_net::refused(e) {
        Some(r) => Fault::Refused(format!("{what}: {r}")),
        None => Fault::Unanswered(format!("{what}: {}", chain(e))),
    })
}

/// How a request is authenticated.
#[derive(Clone, Copy, PartialEq)]
enum Auth<'a> {
    /// The name's token, else a Bearer secret, else nothing.
    Kept,
    /// The Basic credentials.
    Basic,
    /// This token, just had for the name.
    Token(&'a str),
}

impl Registry {
    /// Asks through `client`, made by the server's Egress for the
    /// registry, with `creds` if given.
    pub fn new(client: pkgpod_net::Client, creds: Option<Creds>) -> Registry {
        Registry {
            client,
            creds,
            tokens: Mutex::new(Tokens::default()),
        }
    }

    /// Whether it asks with credentials of its own.
    pub fn credentials(&self) -> bool {
        self.creds.is_some()
    }

    /// The token kept for image `name`'s requests, if one is.
    fn token(&self, name: &str) -> Option<String> {
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        t.get(name)
    }

    /// A request of `url`, its host checked by the Egress first.
    fn request(&self, method: &Method, url: &HttpAddr) -> Result<RequestBuilder, Lack> {
        self.client
            .request(method.clone(), url)
            .map_err(|e| Lack::Failed(Fault::Refused(format!("{url}: {e}"))))
    }

    async fn send(
        &self,
        method: &Method,
        url: &HttpAddr,
        name: &str,
        headers: &HeaderMap,
        auth: Auth<'_>,
    ) -> Result<Response, Lack> {
        let mut r = self.request(method, url)?.headers(headers.clone());
        let token = match auth {
            Auth::Token(t) => Some(t.to_string()),
            _ => self.token(name),
        };
        r = match (auth, &self.creds, token) {
            (Auth::Basic, Some(Creds::Basic { user, password }), _) => {
                r.basic_auth(user, Some(password))
            }
            (_, _, Some(tok)) => r.bearer_auth(tok),
            (_, Some(Creds::Bearer(tok)), None) => r.bearer_auth(tok),
            _ => r,
        };
        r.send().await.map_err(|e| unanswered(&url.to_string(), &e))
    }

    /// `method` of `url` (of image `name`), with `headers`, and the
    /// authentication the registry asks for: its answer, of whatever
    /// status (a 401 the registry still gives), or why there is none to
    /// read (a token it asked for not had).
    pub async fn ask(
        &self,
        method: Method,
        url: &HttpAddr,
        name: &str,
        headers: &HeaderMap,
    ) -> Result<Response, Lack> {
        let resp = self.send(&method, url, name, headers, Auth::Kept).await?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }
        let Some(h) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
        else {
            return Ok(resp);
        };
        let (scheme, rest) = h.split_once(' ').unwrap_or((&h, ""));
        if scheme.eq_ignore_ascii_case("basic") {
            // Without Basic credentials, the 401 is the answer.
            if !matches!(self.creds, Some(Creds::Basic { .. })) {
                return Ok(resp);
            }
            drop(resp);
            return self.send(&method, url, name, headers, Auth::Basic).await;
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Ok(resp);
        }
        drop(resp);
        // Asked with the token had, which another name's may have let
        // go from those kept meanwhile.
        let token = self.challenge(rest, url, name).await?;
        self.send(&method, url, name, headers, Auth::Token(&token))
            .await
    }

    /// Answers a Bearer challenge (its parameters `rest`) to a request
    /// of `at` for image `name`: a token from its realm, kept and
    /// returned; or why there is none to have. The realm is given the
    /// Basic credentials only where it is the registry's own
    /// ([`realm_takes_credentials`]).
    async fn challenge(&self, rest: &str, at: &HttpAddr, name: &str) -> Result<String, Lack> {
        let p = params(rest);
        let unusable = |e: String| Lack::Failed(Fault::Unusable(format!("token: {e}")));
        let realm = p
            .get("realm")
            .ok_or_else(|| unusable("a Bearer challenge without a realm".into()))?
            .clone();
        let realm_at = match Address::parse(&realm, Use::Named) {
            Ok(Address::Http(a)) => a,
            _ => return Err(unusable("the realm is not an http(s) address".into())),
        };
        let scope = p
            .get("scope")
            .cloned()
            .unwrap_or_else(|| format!("repository:{name}:pull"));
        let mut q: Vec<(&str, String)> = vec![];
        if let Some(s) = p.get("service") {
            q.push(("service", s.clone()));
        }
        q.push(("scope", scope.clone()));
        let mut req = self.request(&Method::GET, &realm_at)?.query(&q);
        if let Some(Creds::Basic { user, password }) = &self.creds
            && realm_takes_credentials(at, &realm_at)
        {
            req = req.basic_auth(user, Some(password));
        }
        let r = req.send().await.map_err(|e| unanswered("token", &e))?;
        if !r.status().is_success() {
            return Err(self.refused("token", r).await);
        }
        let body = read_up_to(r, MAX_TOKEN_REPLY, "token").await?;
        let v: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| unusable(e.to_string()))?;
        let tok = v["token"]
            .as_str()
            .or_else(|| v["access_token"].as_str())
            .ok_or_else(|| unusable("the reply has no token".into()))?;
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        t.put(name, (realm, scope), tok.to_string());
        Ok(tok.to_string())
    }

    /// Registry error answer `resp` to `what`: that it has nothing there
    /// ([`missing`]), or a failure.
    pub async fn refused(&self, what: &str, resp: Response) -> Lack {
        let st = resp.status();
        let codes = error_codes(resp).await;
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

    /// A manifest: (body, media type, `sha256:<hex>`). A digest
    /// reference is checked against the body; one that is neither a tag
    /// nor a sha256 digest (an index's child of another algorithm) is
    /// not asked for.
    pub async fn manifest(
        &self,
        r: &ImageRef,
        reference: &str,
    ) -> Asked<(Vec<u8>, String, String)> {
        if !is_tag(reference) && !is_sha256(reference) {
            return Asked::Failed(Fault::Unusable(format!(
                "{reference:?} is neither a tag nor a sha256 digest"
            )));
        }
        let url = match image_url(r, &format!("manifests/{reference}")) {
            Ok(u) => u,
            Err(lack) => return lack.into(),
        };
        let mut h = HeaderMap::new();
        h.insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static(ACCEPT_MANIFESTS),
        );
        let resp = match self.ask(Method::GET, &url, &r.name, &h).await {
            Ok(resp) => resp,
            Err(lack) => return lack.into(),
        };
        if !resp.status().is_success() {
            return self.refused(&url.to_string(), resp).await.into();
        }
        let mt = media_type(resp.headers());
        let body = match read_up_to(resp, MAX_MANIFEST, &url.to_string()).await {
            Ok(body) => body,
            Err(lack) => return lack.into(),
        };
        let digest = format!(
            "sha256:{}",
            pkgpod_base::digest::hex(&sha2::Sha256::digest(&body))
        );
        if is_sha256(reference) && reference != digest {
            return Asked::Failed(Fault::Digest(format!("{url}: the body is {digest}")));
        }
        Asked::Found((body, mt, digest))
    }

    /// Blob `digest` of at most `max` bytes, written to `w` as it comes:
    /// its size (the caller checks the digest of what it wrote). One its
    /// length says is larger is not read, one that comes larger is read
    /// no further: a failure. An error only where `w` could not be
    /// written (what failed here, not the registry).
    pub async fn blob(
        &self,
        r: &ImageRef,
        digest: &str,
        max: u64,
        w: &mut impl Write,
    ) -> std::io::Result<Asked<u64>> {
        let url = match image_url(r, &format!("blobs/{digest}")) {
            Ok(u) => u,
            Err(lack) => return Ok(lack.into()),
        };
        let mut resp = match self
            .ask(Method::GET, &url, &r.name, &HeaderMap::new())
            .await
        {
            Ok(resp) => resp,
            Err(lack) => return Ok(lack.into()),
        };
        if !resp.status().is_success() {
            return Ok(self.refused(&url.to_string(), resp).await.into());
        }
        let large = || Asked::Failed(Fault::Unusable(format!("{url}: larger than {max} bytes")));
        if resp.content_length().is_some_and(|n| n > max) {
            return Ok(large());
        }
        let mut n = 0u64;
        loop {
            let c = match resp.chunk().await {
                Ok(None) => return Ok(Asked::Found(n)),
                Ok(Some(c)) => c,
                Err(e) => return Ok(Asked::Failed(Fault::Unanswered(format!("{url}: {e}")))),
            };
            n += c.len() as u64;
            if n > max {
                return Ok(large());
            }
            w.write_all(&c)?;
        }
    }
}

/// The address of `what` (`manifests/<ref>`, `blobs/<digest>`) of image
/// `r`.
fn image_url(r: &ImageRef, what: &str) -> Result<HttpAddr, Lack> {
    r.root
        .join(&format!("v2/{}/{what}", r.name))
        .map_err(|e| Lack::Failed(Fault::Refused(e.to_string())))
}

/// `resp`'s body (of what `what` names), at most `max` bytes: one its
/// length says is larger is not read, and one that comes larger is read
/// no further.
async fn read_up_to(mut resp: Response, max: u64, what: &str) -> Result<Vec<u8>, Lack> {
    let large = || Lack::Failed(Fault::Unusable(format!("{what}: larger than {max} bytes")));
    if resp.content_length().is_some_and(|n| n > max) {
        return Err(large());
    }
    let mut body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(None) => return Ok(body),
            Ok(Some(c)) => {
                if (body.len() + c.len()) as u64 > max {
                    return Err(large());
                }
                body.extend_from_slice(&c);
            }
            Err(e) => return Err(Lack::Failed(Fault::Unanswered(format!("{what}: {e}")))),
        }
    }
}

/// A registry's client for a caller outside tokio (an import's job):
/// each call waits for the async one, on a runtime of its own, and
/// gives it up as soon as its job is cancelled. Made, used and dropped
/// outside any runtime.
pub struct Blocking {
    reg: Registry,
    rt: tokio::runtime::Runtime,
}

impl Blocking {
    pub fn new(reg: Registry) -> Result<Blocking, Error> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Blocking { reg, rt })
    }

    /// Waits for `f`, or gives it up once `cancel` is set (looked at
    /// every 100 ms, while it waits for the registry as while it reads):
    /// [`Error::Interrupted`].
    fn until<T>(&self, cancel: &AtomicBool, f: impl Future<Output = T>) -> Result<T, Error> {
        self.rt.block_on(async {
            tokio::pin!(f);
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    out = &mut f => return Ok(out),
                    _ = tick.tick() => if cancel.load(Ordering::Relaxed) {
                        return Err(Error::Interrupted);
                    },
                }
            }
        })
    }

    /// [`Registry::manifest`], or why not.
    pub fn manifest(
        &self,
        r: &ImageRef,
        reference: &str,
        cancel: &AtomicBool,
    ) -> Result<(Vec<u8>, String, String), Error> {
        self.until(cancel, self.reg.manifest(r, reference))?.found()
    }

    /// [`Registry::blob`] of at most `max` bytes, or why not.
    pub fn blob(
        &self,
        r: &ImageRef,
        digest: &str,
        max: u64,
        cancel: &AtomicBool,
        w: &mut impl Write,
    ) -> Result<u64, Error> {
        self.until(cancel, self.reg.blob(r, digest, max, w))??
            .found()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client of the Egress that reaches any address (the stand-ins
    /// are on the loopback).
    fn client() -> pkgpod_net::Client {
        pkgpod_net::Egress::new(pkgpod_net::Allow::default(), None)
            .client(
                pkgpod_net::Scope::Admin,
                &pkgpod_net::Options::new("pkgpod-test"),
            )
            .unwrap()
    }

    fn registry(creds: Option<Creds>) -> Registry {
        Registry::new(client(), creds)
    }

    fn basic() -> Option<Creds> {
        Some(Creds::Basic {
            user: "hello".into(),
            password: "acme".into(),
        })
    }

    /// An import's source `t`, a registry.
    fn source(t: &str) -> RegistryAddr {
        match Address::parse(t, Use::Import { format: "oci" }) {
            Ok(Address::Registry(r)) => r,
            a => panic!("{t}: {a:?}"),
        }
    }

    /// An import's image is asked for at the registry's root, under its
    /// path (it was put before `/v2/`), and named here as there without
    /// it; on Docker Hub a single name is under `library/`. A digest is
    /// a sha256 one and a tag a tag (a sha512 digest was taken, and kept
    /// as a tag).
    #[test]
    fn oci_import_ref_at_the_registry_s_root_under_its_path() {
        let d = format!("sha256:{}", "a".repeat(64));
        for (src, image, (url, here, reference)) in [
            (
                "docker.io",
                "alpine",
                (
                    "https://registry-1.docker.io/v2/library/alpine/manifests/latest",
                    "library/alpine",
                    "latest",
                ),
            ),
            (
                "docker.io/library",
                "alpine:3.20",
                (
                    "https://registry-1.docker.io/v2/library/alpine/manifests/3.20",
                    "alpine",
                    "3.20",
                ),
            ),
            (
                "http://127.0.0.1:5000/",
                "team/app:1.0",
                (
                    "http://127.0.0.1:5000/v2/team/app/manifests/1.0",
                    "team/app",
                    "1.0",
                ),
            ),
            (
                "https://registry.example.org/team",
                "app:1.0",
                (
                    "https://registry.example.org/v2/team/app/manifests/1.0",
                    "app",
                    "1.0",
                ),
            ),
            (
                "ghcr.io/acme/x",
                &format!("hello@{d}"),
                (
                    &format!("https://ghcr.io/v2/acme/x/hello/manifests/{d}")[..],
                    "hello",
                    &d[..],
                ),
            ),
        ] {
            let r = parse_ref(&source(src), image).unwrap();
            let at = image_url(&r, &format!("manifests/{}", r.reference)).unwrap();
            assert_eq!(
                (
                    at.to_string().as_str(),
                    r.image.as_str(),
                    r.reference.as_str()
                ),
                (url, here, reference),
                "{src} {image}"
            );
        }
        let reg = source("https://registry.example.org");
        for image in [
            &format!("app@sha512:{}", "a".repeat(128)),
            &format!("app@sha256:{}", "a".repeat(63)),
            &format!("app@sha256:{}", "A".repeat(64)),
            "app@1.0",
            "app:.hidden",
            "app:",
            "",
            ":1.0",
            &format!("@{d}"),
        ] {
            assert!(parse_ref(&reg, image).is_err(), "{image}");
        }
    }

    /// A manifest of a reference that is neither a tag nor a sha256
    /// digest (an index's child of another algorithm) is not asked for.
    #[tokio::test]
    async fn oci_import_ref_a_digest_of_another_algorithm_is_not_asked() {
        let seen = Seen::default();
        let s2 = seen.clone();
        let up = stand_in(move |path, _| {
            s2.lock().unwrap().push(path.to_string());
            reply("200 OK", b"{}", Some(2))
        });
        let r = parse_ref(&source(&up), "app:1.0").unwrap();
        let reg = registry(None);
        for re in [&format!("sha512:{}", "a".repeat(128)), "sha256:aa", ""] {
            let got = reg.manifest(&r, re).await;
            assert!(
                matches!(got, Asked::Failed(Fault::Unusable(_))),
                "{re}: {got:?}"
            );
        }
        assert!(seen.lock().unwrap().is_empty());
        assert!(matches!(reg.manifest(&r, "1.0").await, Asked::Found(_)));
    }

    /// A proxy's image is under its upstream's name components; on
    /// Docker Hub a single name is under `library/`.
    #[test]
    fn oci_fetch_upstream_names() {
        let reg = |t: &str| match Address::parse(t, Use::ProxyUpstream { format: "oci" }) {
            Ok(Address::Registry(r)) => r,
            a => panic!("{t}: {a:?}"),
        };
        for (up, image, name) in [
            ("docker.io", "alpine", "library/alpine"),
            ("docker.io", "acme/hello", "acme/hello"),
            ("docker.io/library", "alpine", "library/alpine"),
            ("ghcr.io", "hello", "hello"),
            ("ghcr.io/acme", "hello", "acme/hello"),
            ("http://127.0.0.1:5000/x", "team/app", "x/team/app"),
        ] {
            assert_eq!(upstream_name(&reg(up), image), name, "{up} {image}");
        }
    }

    /// Credentials go to a token realm of the registry's own
    /// registrable domain only, never from https to http: Docker Hub's
    /// two hosts share docker.io; a realm of another domain (NVIDIA's),
    /// under another name of a public suffix (co.uk, github.io), or at
    /// another address is not given them.
    #[test]
    fn oci_fetch_realms_take_credentials_of_their_registry_s_domain() {
        let at = |t: &str| match Address::parse(t, Use::Named) {
            Ok(Address::Http(a)) => a,
            a => panic!("{t}: {a:?}"),
        };
        for (registry, realm, takes) in [
            (
                "https://registry-1.docker.io/v2/",
                "https://auth.docker.io/token",
                true,
            ),
            ("https://ghcr.io/v2/", "https://ghcr.io/token", true),
            (
                "https://registry.gitlab.com/v2/",
                "https://gitlab.com/jwt/auth",
                true,
            ),
            (
                "https://registry.acme.co.uk/v2/",
                "https://auth.acme.co.uk/token",
                true,
            ),
            (
                "https://nvcr.io/v2/",
                "https://authn.nvidia.com/token",
                false,
            ),
            ("https://acme.co.uk/v2/", "https://hello.co.uk/token", false),
            (
                "https://acme.github.io/v2/",
                "https://hello.github.io/token",
                false,
            ),
            (
                "https://registry-1.docker.io/v2/",
                "http://auth.docker.io/token",
                false,
            ),
            ("http://127.0.0.1:5000/v2/", "http://127.0.0.1:5001/t", true),
            (
                "http://127.0.0.1:5000/v2/",
                "http://127.0.0.2:5000/t",
                false,
            ),
            (
                "http://127.0.0.1:5000/v2/",
                "http://localhost:5000/t",
                false,
            ),
            ("http://[::1]:5000/v2/", "http://[::1]:5001/t", true),
            ("http://localhost:5000/v2/", "http://localhost:5001/t", true),
            ("http://hello:5000/v2/", "http://acme:5000/t", false),
            ("http://acme.test/v2/", "https://acme.test/t", true),
        ] {
            assert_eq!(
                realm_takes_credentials(&at(registry), &at(realm)),
                takes,
                "{registry} {realm}"
            );
        }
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
    async fn ask(reg: &Registry, up: &str, name: &str) -> Asked<(Vec<u8>, String, String)> {
        let r = parse_ref(&source(up), &format!("{name}/app:1")).unwrap();
        reg.manifest(&r, "1").await
    }

    /// A token reply is read up to 64 KiB: one larger is not used, nor
    /// read further, nor read at all where its length says so, and the
    /// manifest it was for is a failure (not that it is not there). One
    /// of 64 KiB is used.
    #[tokio::test]
    async fn caps_a_token_reply_past_64_kib_is_not_read() {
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
        let reg = registry(None);
        assert!(matches!(ask(&reg, &up, "fit").await, Asked::Found(_)));
        for n in ["big", "said"] {
            let reg = registry(None);
            let got = ask(&reg, &up, n).await;
            assert!(
                matches!(got, Asked::Failed(Fault::Unusable(_))),
                "{n}: {got:?}"
            );
        }
    }

    /// A manifest is read up to 4 MiB: one larger is a failure, read no
    /// further, nor read at all where its length says so. One of 4 MiB
    /// is had.
    #[tokio::test]
    async fn caps_a_manifest_past_4_mib_is_not_read() {
        let up = stand_in(|path, _| {
            let max = MAX_MANIFEST as usize;
            match path.trim_start_matches("/v2/").split('/').next() {
                Some("fit") => reply("200 OK", &vec![b' '; max], None),
                Some("big") => reply("200 OK", &vec![b' '; max + 1], None),
                _ => reply("200 OK", b"{}", Some(MAX_MANIFEST + 1)),
            }
        });
        let reg = registry(None);
        let Asked::Found((body, _, _)) = ask(&reg, &up, "fit").await else {
            panic!("fit: not had");
        };
        assert_eq!(body.len() as u64, MAX_MANIFEST);
        for n in ["big", "said"] {
            let got = ask(&reg, &up, n).await;
            assert!(
                matches!(got, Asked::Failed(Fault::Unusable(_))),
                "{n}: {got:?}"
            );
        }
    }

    /// A blob is read up to the limit it is asked with: one larger is a
    /// failure, read no further (nothing past the limit written), nor
    /// read at all where its length says so. One of the limit is had.
    #[tokio::test]
    async fn caps_a_blob_past_its_limit_is_not_read() {
        let up = stand_in(|path, _| {
            let body = vec![7u8; 100];
            match path.trim_start_matches("/v2/").split('/').next() {
                Some("fit") => reply("200 OK", &body, None),
                Some("big") => reply("200 OK", &[&body[..], &body[..]].concat(), None),
                _ => reply("200 OK", b"", Some(1 << 40)),
            }
        });
        let reg = registry(None);
        let d = format!("sha256:{}", "0".repeat(64));
        for (name, want) in [("fit", Some(100)), ("big", None), ("said", None)] {
            let r = parse_ref(&source(&up), &format!("{name}/app")).unwrap();
            let mut w = Vec::new();
            let got = reg.blob(&r, &d, 100, &mut w).await.unwrap();
            match want {
                Some(n) => assert_eq!(got, Asked::Found(n)),
                None => assert!(
                    matches!(got, Asked::Failed(Fault::Unusable(_))),
                    "{name}: {got:?}"
                ),
            }
            assert!(w.len() <= 100, "{name}: {} bytes written", w.len());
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

    /// What a stand-in was asked: each request's path, and its
    /// Authorization in brackets.
    type Seen = std::sync::Arc<Mutex<Vec<String>>>;

    /// A stand-in registry whose every name needs a token of its own
    /// scope, from its realm (at `realm_host`, its port: `127.0.0.1` or
    /// `localhost`): `tok-<name>`. It has blob `sha256:0...` of `found`
    /// alone, answers 404 for `gone`, and its error `answer` for the
    /// others. What it was asked.
    fn tokened(answer: &'static str, error: &'static str, realm_host: &str) -> (String, Seen) {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let realm = format!("http://{realm_host}:{port}/token");
        let seen = Seen::default();
        let s2 = seen.clone();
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
                        "WWW-Authenticate: Bearer realm=\"{realm}\",scope=\"repository:{name}:pull\"\r\n"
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
        let reg = Blocking::new(registry(None)).unwrap();
        let r = parse_ref(&source(&base), "app").unwrap();
        for _ in 0..2 {
            let e = reg.manifest(&r, "1.0", &AtomicBool::new(false));
            let e = e.unwrap_err().to_string();
            assert!(
                e.ends_with("401 Unauthorized: the registry needs credentials"),
                "{e}"
            );
        }
    }

    /// An import's blob is given up as soon as its job is cancelled, as
    /// it is read (it was read to its end): what was read so far is
    /// written, and the connection is closed with the client.
    #[test]
    fn oci_import_cancel_while_a_blob_is_read() {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let (cut, closed) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let Some(Ok(mut c)) = l.incoming().next() else {
                return;
            };
            let mut r = std::io::BufReader::new(c.try_clone().unwrap());
            let mut h = String::new();
            while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                h.clear();
            }
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                1u64 << 30
            );
            let at = std::time::Instant::now();
            while c.write_all(&[7u8; 1024]).is_ok() && at.elapsed().as_secs() < 30 {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = cut.send(at.elapsed());
        });
        let reg = Blocking::new(registry(None)).unwrap();
        let r = parse_ref(&source(&base), "app").unwrap();
        let d = format!("sha256:{}", "0".repeat(64));
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            c2.store(true, Ordering::Relaxed);
        });
        let (at, mut w) = (std::time::Instant::now(), Vec::new());
        let got = reg.blob(&r, &d, u64::MAX, &cancel, &mut w);
        assert!(matches!(got, Err(Error::Interrupted)), "{got:?}");
        assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
        assert!(!w.is_empty());
        // Its connection goes with the client's runtime, as the job
        // ends.
        drop(reg);
        let sent = closed.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(sent < Duration::from_secs(20), "{sent:?}");
    }

    /// A Bearer token is kept by its realm and scope: a name's requests
    /// carry its own, asked for once, never another name's.
    #[tokio::test]
    async fn oci_upstream_tokens_by_realm_and_scope() {
        let (base, seen) = tokened("500 Internal Server Error", "UNKNOWN", "127.0.0.1");
        let reg = registry(None);
        let d = format!("sha256:{}", "0".repeat(64));
        for name in ["found", "gone", "found"] {
            let r = parse_ref(&source(&base), name).unwrap();
            let got = reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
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

    /// A client keeps the tokens of the 256 names used last: one used
    /// again stays, the one used least recently goes past them, and a
    /// token goes when no name kept names it (the last of its names
    /// gone, or a name's new scope's). They were all kept until the
    /// client went.
    #[test]
    fn oci_upstream_tokens_kept_are_bounded() {
        let key = |i: usize| ("realm".to_string(), format!("repository:n{i}:pull"));
        let tok = |i: usize| Some(format!("tok-{i}"));
        let mut t = Tokens::default();
        for i in 0..MAX_TOKENS {
            t.put(&format!("n{i}"), key(i), format!("tok-{i}"));
        }
        assert_eq!(t.get("n0"), tok(0));
        t.put("new", key(MAX_TOKENS), format!("tok-{MAX_TOKENS}"));
        assert_eq!(
            (t.of_name.len(), t.by_scope.len()),
            (MAX_TOKENS, MAX_TOKENS)
        );
        assert_eq!(t.get("n1"), None);
        assert!(!t.by_scope.contains_key(&key(1)));
        assert_eq!(t.get("n0"), tok(0));
        assert_eq!(t.get("new"), tok(MAX_TOKENS));
        // A token two names share stays while one of them does.
        let mut t = Tokens::default();
        t.put("a", key(0), "tok-0".into());
        t.put("b", key(0), "tok-0".into());
        for i in 1..MAX_TOKENS {
            t.put(&format!("n{i}"), key(i), format!("tok-{i}"));
        }
        assert!(!t.of_name.contains_key("a"));
        assert_eq!(t.get("b"), tok(0));
        assert_eq!(
            (t.of_name.len(), t.by_scope.len()),
            (MAX_TOKENS, MAX_TOKENS)
        );
        // A name's new scope: the token of its old one goes.
        t.put("b", key(9000), "tok-9000".into());
        assert!(!t.by_scope.contains_key(&key(0)));
        assert_eq!(t.get("b"), tok(9000));
    }

    /// Basic credentials go to the token realm where it is the
    /// registry's own (here the same address), and nowhere else: a
    /// realm at another host (`localhost`, of the same server) is asked
    /// for an anonymous token. The registry is never sent them where it
    /// asks for a token.
    #[tokio::test]
    async fn oci_fetch_basic_credentials_go_to_the_registry_s_realm_only() {
        let d = format!("sha256:{}", "0".repeat(64));
        let hello = "Basic aGVsbG86YWNtZQ==";
        for (realm_host, sent) in [("127.0.0.1", true), ("localhost", false)] {
            let (base, seen) = tokened("500 Internal Server Error", "UNKNOWN", realm_host);
            let reg = registry(basic());
            let r = parse_ref(&source(&base), "found").unwrap();
            let got = reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
            assert_eq!(got, Asked::Found(4), "{realm_host}");
            let seen = seen.lock().unwrap().clone();
            let token: Vec<&String> = seen.iter().filter(|s| s.starts_with("/token")).collect();
            assert_eq!(token.len(), 1, "{seen:?}");
            let want = if sent {
                format!("[{hello}]")
            } else {
                "[]".into()
            };
            assert!(token[0].ends_with(&want), "{realm_host}: {seen:?}");
            for s in seen.iter().filter(|s| s.starts_with("/v2/")) {
                assert!(!s.contains(hello), "{realm_host}: {seen:?}");
            }
        }
    }

    /// A Bearer secret is sent to the registry itself, and a realm is
    /// asked without it.
    #[tokio::test]
    async fn oci_fetch_a_bearer_secret_goes_to_the_registry() {
        let (base, seen) = tokened("500 Internal Server Error", "UNKNOWN", "127.0.0.1");
        let reg = registry(Some(Creds::Bearer("made-up-word".into())));
        let r = parse_ref(&source(&base), "found").unwrap();
        let d = format!("sha256:{}", "0".repeat(64));
        let got = reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
        assert_eq!(got, Asked::Found(4));
        let seen = seen.lock().unwrap().clone();
        assert!(seen[0].ends_with("[Bearer made-up-word]"), "{seen:?}");
        let token: Vec<&String> = seen.iter().filter(|s| s.starts_with("/token")).collect();
        assert!(token.iter().all(|s| s.ends_with("[]")), "{seen:?}");
    }

    /// A blob the registry sends elsewhere (a CDN's host) is asked
    /// there without the registry's credentials (A21): they go with no
    /// redirect to another origin.
    #[tokio::test]
    async fn oci_fetch_a_redirect_elsewhere_carries_no_credentials() {
        let base = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
        let seen = Seen::default();
        let (b2, s2) = (base.clone(), seen.clone());
        let up = stand_in(move |path, auth| {
            s2.lock().unwrap().push(format!("{path} [{auth}]"));
            if path.starts_with("/cdn/") {
                return reply("200 OK", b"blob", Some(4));
            }
            let port = b2.get().unwrap().rsplit(':').next().unwrap().to_string();
            let head = format!("302 Found\r\nLocation: http://localhost:{port}/cdn/blob");
            reply(&head, b"", Some(0))
        });
        base.set(up.clone()).unwrap();
        let d = format!("sha256:{}", "0".repeat(64));
        for creds in [Some(Creds::Bearer("made-up-word".into())), basic()] {
            seen.lock().unwrap().clear();
            let reg = registry(creds.clone());
            let r = parse_ref(&source(&up), "found").unwrap();
            let got = reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
            assert_eq!(got, Asked::Found(4), "{creds:?}");
            let seen = seen.lock().unwrap().clone();
            assert_eq!(
                seen.last().map(String::as_str),
                Some("/cdn/blob []"),
                "{seen:?}"
            );
        }
        // The registry itself was sent its Bearer secret.
        let reg = registry(Some(Creds::Bearer("made-up-word".into())));
        let r = parse_ref(&source(&up), "found").unwrap();
        seen.lock().unwrap().clear();
        reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
        let first = seen.lock().unwrap()[0].clone();
        assert!(first.ends_with("[Bearer made-up-word]"), "{first}");
    }

    /// Blobs answered as the registry says: a refusal of the anonymous
    /// client (401 UNAUTHORIZED after its token, as Docker Hub answers a
    /// repository it does not have) is that it is not there; a server
    /// error is a failure; what cannot be written here is an error of
    /// its own, not the registry's.
    #[tokio::test]
    async fn oci_upstream_blobs_three_ways() {
        let d = format!("sha256:{}", "0".repeat(64));
        let (base, _) = tokened("401 Unauthorized", "UNAUTHORIZED", "127.0.0.1");
        let reg = registry(None);
        let r = parse_ref(&source(&base), "other").unwrap();
        let got = reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
        assert!(matches!(got, Asked::Missing(_)), "{got:?}");
        let with = registry(basic());
        let got = with.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
        assert!(
            matches!(got, Asked::Failed(Fault::Answered(401, _))),
            "{got:?}"
        );
        let (base, _) = tokened("503 Service Unavailable", "UNAVAILABLE", "127.0.0.1");
        let r = parse_ref(&source(&base), "other").unwrap();
        let got = reg.blob(&r, &d, u64::MAX, &mut Vec::new()).await.unwrap();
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
        let r = parse_ref(&source(&base), "found").unwrap();
        let e = reg.blob(&r, &d, u64::MAX, &mut Full).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
    }

    /// An address the client may not reach is not asked: a failure of
    /// its own (not that the image is not there).
    #[tokio::test]
    async fn oci_fetch_an_address_out_of_reach_is_not_asked() {
        let public = pkgpod_net::Egress::new(pkgpod_net::Allow::default(), None)
            .client(
                pkgpod_net::Scope::Public,
                &pkgpod_net::Options::new("pkgpod-test"),
            )
            .unwrap();
        let reg = Registry::new(public, None);
        let up = stand_in(|_, _| reply("200 OK", b"{}", Some(2)));
        let got = ask(&reg, &up, "hello").await;
        assert!(matches!(got, Asked::Failed(Fault::Refused(_))), "{got:?}");
    }
}
