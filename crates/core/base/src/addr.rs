// SPDX-License-Identifier: AGPL-3.0-only

//! Addresses pkgpod fetches from or is reached at, read once.
//!
//! An address is parsed where it is set, for what it is for ([`Use`]),
//! and kept in its normal form (the [`Address`]'s `Display`): what
//! fetches takes the typed value, never the text. An http(s) address is
//! read by the parser the HTTP client uses (`url`, WHATWG). Before it,
//! text that parser would silently repair is refused: whitespace and
//! control characters, `\`, anything but `//` after the scheme, and `%`
//! or `@` before the first `/` (a user or a password however written).
//! What it reads the same either way is normalised: the case of the
//! scheme and host, a default port, IDNA names, numeric IPv4 forms
//! (`0x7f.1` is `127.0.0.1`) and, on a base, the final `/`. rsync and
//! bare registry forms have a narrower grammar of their own, which
//! refuses what it does not know.
//!
//! No type has a place for a password, so none is kept or shown, and an
//! error quotes the text only when it cannot hold one. [`class`] sorts
//! an IP address into the classes the reach of a fetch is decided by.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// What an address is for: which forms it may take and which rules
/// apply to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use<'a> {
    /// A mirror's `source`: http(s) or rsync, and for deb a directory
    /// on the server.
    MirrorSource { format: &'a str },
    /// A proxy's `upstream`: http(s), and for OCI a registry. A path
    /// segment may hold an `@` (npm scopes).
    ProxyUpstream { format: &'a str },
    /// What an import reads: a registry for OCI; an http(s) archive or a
    /// directory for deb; else http(s), rsync or a directory.
    Import { format: &'a str },
    /// One of a repository's own addresses (`urls`): http(s), where an
    /// `@label` segment would pick a version, so none is taken.
    Served,
    /// A URL that upstream metadata or a redirect names: http(s), with
    /// a query if it has one; a fragment, which is not sent, is dropped.
    Named,
    /// A webhook's URL: http(s), with a query if it has one.
    Webhook,
    /// An OIDC issuer: https, or http on the loopback.
    OidcIssuer,
}

/// The forms an address takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Http,
    Rsync,
    Local,
    Registry,
}

impl Use<'_> {
    /// Whether the address is a base others are joined to: its path
    /// ends with `/`, and empty segments are dropped.
    fn base(self) -> bool {
        matches!(
            self,
            Use::MirrorSource { .. } | Use::ProxyUpstream { .. } | Use::Import { .. } | Use::Served
        )
    }

    /// Whether it names a registry (OCI's upstreams and imports).
    fn registry(self) -> bool {
        matches!(
            self,
            Use::ProxyUpstream { format: "oci" } | Use::Import { format: "oci" }
        )
    }

    fn takes(self, k: Kind) -> bool {
        match k {
            Kind::Registry => self.registry(),
            _ if self.registry() => false,
            Kind::Http => true,
            Kind::Rsync => {
                matches!(self, Use::MirrorSource { .. })
                    || matches!(self, Use::Import { format } if format != "deb")
            }
            Kind::Local => matches!(
                self,
                Use::MirrorSource { format: "deb" } | Use::Import { .. }
            ),
        }
    }

    /// What it takes, in words.
    fn expects(self) -> &'static str {
        match self {
            Use::MirrorSource { format: "deb" } => {
                "a source is http(s)://…, rsync://host/module/, host::module or file:///dir/"
            }
            Use::MirrorSource { .. } => {
                "a source is http(s)://…, rsync://host/module/ or host::module"
            }
            Use::ProxyUpstream { format: "oci" } | Use::Import { format: "oci" } => {
                "a registry is host[:port][/name] or http(s)://host[:port][/name]"
            }
            Use::ProxyUpstream { .. } => "an upstream is http(s)://host/path/",
            Use::Import { format: "deb" } => {
                "an import reads an http(s) archive or a directory on the server"
            }
            Use::Import { .. } => {
                "a source is http(s)://…, rsync://host/module/, host::module or a directory on the server"
            }
            Use::Served => "an address is http(s)://host/path/",
            Use::Named | Use::Webhook => "a URL is http(s)://host/path",
            Use::OidcIssuer => "an issuer is an https address (http only on the loopback)",
        }
    }
}

const CREDENTIALS: &str = "an address takes no user or password";
const RSYNC_USER: &str = "an rsync address takes a user name alone, no password";
const SPACES: &str = "an address holds no whitespace, control character or '\\'";
const SCHEME_RELATIVE: &str = "an address names its scheme (//host/ is not a directory)";
const DOTS: &str = "the path may not hold '.' or '..'";
const NO_QUERY: &str = "an address takes no query or fragment";
const PORT: &str = "a port is a number from 1 to 65535";

/// A refused address: why, and the text when it cannot hold a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrError {
    why: &'static str,
    shown: Option<String>,
}

impl AddrError {
    /// Quotes `text` if it may, up to a query or a fragment, which may
    /// hold a token.
    fn new(why: &'static str, text: &str) -> Self {
        let shown = quotable(text).then(|| match text.find(['?', '#']) {
            Some(i) => format!("{}{}…", &text[..i], &text[i..i + 1]),
            None => text.to_string(),
        });
        AddrError { why, shown }
    }

    /// Why it was refused, in fixed words.
    pub fn why(&self) -> &'static str {
        self.why
    }

    /// The refused text, if it may be quoted.
    pub fn shown(&self) -> Option<&str> {
        self.shown.as_deref()
    }
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.shown {
            Some(s) => write!(f, "{s:?}: {}", self.why),
            None => f.write_str(self.why),
        }
    }
}

impl std::error::Error for AddrError {}

impl From<AddrError> for crate::Error {
    fn from(e: AddrError) -> Self {
        crate::Error::Invalid(e.to_string())
    }
}

/// Whether an error may quote `text`: not when it has an `@`, nor a `:`
/// other than a parsed `scheme://` address's (`https://u:secret/x` does
/// not parse, `u:secret::m` is no such address).
fn quotable(text: &str) -> bool {
    !text.contains('@')
        && (!text.contains(':') || (text.contains("://") && url::Url::parse(text).is_ok()))
}

/// A host: a DNS name (lowercase ASCII, IDNA applied) or an IP literal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Dns(String),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl Host {
    /// `raw` read as the URL parser reads a host (case, IDNA, numeric
    /// IPv4 forms, `[v6]`), if it is a plain name or an address.
    fn parse(raw: &str) -> Option<Host> {
        Host::of(url::Host::parse(raw).ok()?)
    }

    fn of<S: AsRef<str>>(h: url::Host<S>) -> Option<Host> {
        match h {
            url::Host::Domain(d) => name_ok(d.as_ref()).then(|| Host::Dns(d.as_ref().to_string())),
            url::Host::Ipv4(a) => Some(Host::V4(a)),
            url::Host::Ipv6(a) => Some(Host::V6(a)),
        }
    }

    /// The address of a literal; a name is resolved where it is used.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Host::Dns(_) => None,
            Host::V4(a) => Some(IpAddr::V4(*a)),
            Host::V6(a) => Some(IpAddr::V6(*a)),
        }
    }

    /// Whether it is the loopback, by its name or its address.
    fn loopback(&self) -> bool {
        match self {
            Host::Dns(n) => n == "localhost",
            Host::V4(a) => a.is_loopback(),
            Host::V6(a) => a.is_loopback(),
        }
    }
}

impl fmt::Display for Host {
    /// As the URL writes it (`[::ffff:7f00:1]`, not std's dotted form).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Dns(n) => f.write_str(n),
            Host::V4(a) => fmt::Display::fmt(&url::Host::<&str>::Ipv4(*a), f),
            Host::V6(a) => fmt::Display::fmt(&url::Host::<&str>::Ipv6(*a), f),
        }
    }
}

/// A host name as kept: dot-separated labels of lowercase letters,
/// digits, `-` and `_`, none starting or ending with `-`, and an
/// optional final dot.
fn name_ok(name: &str) -> bool {
    let n = name.strip_suffix('.').unwrap_or(name);
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// Scheme, host and port: what a secret or a client is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    secure: bool,
    host: Host,
    port: u16,
}

impl Origin {
    /// https, not http.
    pub fn secure(&self) -> bool {
        self.secure
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port, the scheme's default included.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, default) = if self.secure {
            ("https", 443)
        } else {
            ("http", 80)
        };
        write!(f, "{scheme}://{}", self.host)?;
        if self.port != default {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

/// An http(s) address. There is no user or password in it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpAddr {
    secure: bool,
    host: Host,
    /// The port, unless it is the scheme's default.
    port: Option<u16>,
    /// The path's segments, as the URL writes them (%-escaped).
    segs: Vec<String>,
    /// Whether the path ends with `/`.
    dir: bool,
    /// The query, which only named URLs and webhooks take.
    query: Option<String>,
}

impl HttpAddr {
    /// https, not http.
    pub fn secure(&self) -> bool {
        self.secure
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port, the scheme's default included.
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(if self.secure { 443 } else { 80 })
    }

    /// The path's segments, %-escaped, without the final empty one of a
    /// directory.
    pub fn segments(&self) -> &[String] {
        &self.segs
    }

    /// Whether the path ends with `/`.
    pub fn is_dir(&self) -> bool {
        self.dir
    }

    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    pub fn origin(&self) -> Origin {
        Origin {
            secure: self.secure,
            host: self.host.clone(),
            port: self.port(),
        }
    }

    /// The URL a client is given: the only way to one.
    pub fn url(&self) -> url::Url {
        url::Url::parse(&self.to_string()).expect("an address in its normal form parses")
    }

    /// `rel` (a link in a document at this address, or a redirect's
    /// `Location`) read against it, checked as any URL a document names.
    pub fn join(&self, rel: &str) -> Result<HttpAddr, AddrError> {
        let why = Use::Named.expects();
        let u = self.url().join(rel).map_err(|_| AddrError::new(why, rel))?;
        match Address::parse(u.as_str(), Use::Named)? {
            Address::Http(h) => Ok(h),
            _ => Err(AddrError::new(why, rel)),
        }
    }
}

impl fmt::Display for HttpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.origin(), self.segs.join("/"))?;
        if self.dir && !self.segs.is_empty() {
            f.write_str("/")?;
        }
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        Ok(())
    }
}

/// An rsync daemon's directory: `rsync://[user@]host[:port]/module/path/`
/// (`[user@]host::module/path` is read as the same). The user is a name
/// alone; its password, if any, comes from elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RsyncAddr {
    user: Option<String>,
    host: Host,
    /// The port, unless it is rsync's 873.
    port: Option<u16>,
    /// Empty for a daemon's list of modules (`rsync://host/`).
    module: String,
    path: Vec<String>,
}

impl RsyncAddr {
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port, 873 included.
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(873)
    }

    pub fn module(&self) -> &str {
        &self.module
    }

    /// The directory in the module.
    pub fn path(&self) -> &[String] {
        &self.path
    }
}

impl fmt::Display for RsyncAddr {
    /// Always a directory (`/` at the end): what is in it is mirrored.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rsync://")?;
        if let Some(u) = &self.user {
            write!(f, "{u}@")?;
        }
        write!(f, "{}", self.host)?;
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        f.write_str("/")?;
        let module = Some(&self.module).filter(|m| !m.is_empty());
        for s in module.into_iter().chain(&self.path) {
            write!(f, "{s}/")?;
        }
        Ok(())
    }
}

/// An OCI registry, and the name components images are under there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegistryAddr {
    /// The registry's root (`https://host[:port]/`).
    root: HttpAddr,
    prefix: Vec<String>,
}

/// Docker Hub's names, which all mean its registry.
const HUB: [&str; 3] = ["docker.io", "index.docker.io", "registry-1.docker.io"];

impl RegistryAddr {
    /// The registry's root, as an http(s) address.
    pub fn root(&self) -> &HttpAddr {
        &self.root
    }

    pub fn origin(&self) -> Origin {
        self.root.origin()
    }

    /// The name components every image is under.
    pub fn prefix(&self) -> &[String] {
        &self.prefix
    }

    /// Whether it is Docker Hub, where a single name is under `library/`.
    pub fn hub(&self) -> bool {
        self.root.secure && self.root.port.is_none() && self.root.host == Host::Dns(HUB[2].into())
    }
}

impl fmt::Display for RegistryAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.root.origin())?;
        for c in &self.prefix {
            write!(f, "/{c}")?;
        }
        Ok(())
    }
}

/// A directory on the server: absolute, with no `.` or `..` component,
/// not resolved (what uses it does that).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LocalPath(PathBuf);

impl LocalPath {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl fmt::Display for LocalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/", self.0.display())
    }
}

/// An address, parsed for a [`Use`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    /// `http(s)://host[:port]/path/`: mirrors, proxies, imports, URLs
    /// that metadata names, webhooks, OIDC issuers.
    Http(HttpAddr),
    /// `rsync://[user@]host[:port]/module/path/` or
    /// `[user@]host::module/path`: mirrors and imports.
    Rsync(RsyncAddr),
    /// `/dir` or `file:///dir`: imports, and deb mirrors' sources.
    Local(LocalPath),
    /// `docker.io`, `ghcr.io/team`, `https://host:5000/team`: OCI
    /// upstreams and imports.
    Registry(RegistryAddr),
}

impl Address {
    /// Reads `text` as an address for `u`, or says why not without
    /// quoting what may be a secret.
    pub fn parse(text: &str, u: Use) -> Result<Address, AddrError> {
        read(text, u).map_err(|why| AddrError::new(why, text))
    }

    /// Scheme, host and port of an http(s) address or a registry
    /// (Docker Hub's names all have one).
    pub fn origin(&self) -> Option<Origin> {
        match self {
            Address::Http(h) => Some(h.origin()),
            Address::Registry(r) => Some(r.origin()),
            Address::Rsync(_) | Address::Local(_) => None,
        }
    }

    /// The address as one may see it: its normal form (with a query
    /// left out, which may hold a token), or `(hidden)`.
    pub fn shown(&self, may_see: bool) -> Cow<'static, str> {
        if !may_see {
            return Cow::Borrowed("(hidden)");
        }
        match self {
            Address::Http(h) if h.query.is_some() => {
                let bare = HttpAddr {
                    query: None,
                    ..h.clone()
                };
                Cow::Owned(format!("{bare}?…"))
            }
            a => Cow::Owned(a.to_string()),
        }
    }
}

impl fmt::Display for Address {
    /// The normal form, which is what is stored: it parses back to the
    /// same address.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Http(a) => fmt::Display::fmt(a, f),
            Address::Rsync(a) => fmt::Display::fmt(a, f),
            Address::Local(a) => fmt::Display::fmt(a, f),
            Address::Registry(a) => fmt::Display::fmt(a, f),
        }
    }
}

/// The scheme `text` starts with, lowercase, if it starts with one.
fn scheme_of(text: &str) -> Option<String> {
    let (s, _) = text.split_once(':')?;
    let ok = s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    ok.then(|| s.to_ascii_lowercase())
}

fn read(text: &str, u: Use) -> Result<Address, &'static str> {
    let at = |why| if text.contains('@') { CREDENTIALS } else { why };
    if text.is_empty() {
        return Err(u.expects());
    }
    // A directory's name may hold a space (not at its end); nothing
    // else may, nor a character some reader drops or reads as '/'.
    let path = text.starts_with('/') && !text.starts_with("//");
    if text.ends_with(' ')
        || text
            .chars()
            .any(|c| c.is_control() || c == '\\' || (c.is_whitespace() && !(path && c == ' ')))
    {
        return Err(at(SPACES));
    }
    if text.starts_with("//") {
        return Err(at(SCHEME_RELATIVE));
    }
    let form = match scheme_of(text).as_deref() {
        Some("http" | "https") if u.registry() => Form::RegistryUrl,
        Some("http" | "https") => Form::Http,
        Some("rsync") => Form::RsyncUrl,
        Some("file") => Form::File,
        _ if path => Form::Path,
        _ if text.contains("://") => return Err(at(u.expects())),
        _ if text.contains("::") => Form::RsyncDaemon,
        _ if u.registry() => Form::RegistryBare,
        _ => return Err(at(u.expects())),
    };
    if !u.takes(form.kind()) {
        return Err(u.expects());
    }
    Ok(match form {
        Form::Http => Address::Http(http(text, u)?),
        Form::RsyncUrl => Address::Rsync(rsync_url(text)?),
        Form::RsyncDaemon => Address::Rsync(rsync_daemon(text)?),
        Form::File => Address::Local(file_url(text)?),
        Form::Path => Address::Local(local(text)?),
        Form::RegistryUrl => Address::Registry(registry(text, u, true)?),
        Form::RegistryBare => Address::Registry(registry(text, u, false)?),
    })
}

/// How an address is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Http,
    RsyncUrl,
    RsyncDaemon,
    File,
    Path,
    RegistryUrl,
    RegistryBare,
}

impl Form {
    fn kind(self) -> Kind {
        match self {
            Form::Http => Kind::Http,
            Form::RsyncUrl | Form::RsyncDaemon => Kind::Rsync,
            Form::File | Form::Path => Kind::Local,
            Form::RegistryUrl | Form::RegistryBare => Kind::Registry,
        }
    }
}

/// `scheme://host[:port]/path[?query]`, the scheme http or https.
fn http(text: &str, u: Use) -> Result<HttpAddr, &'static str> {
    let at = |why| if text.contains('@') { CREDENTIALS } else { why };
    let rest = text.split_once(':').map_or("", |(_, r)| r);
    // Exactly two slashes: the parser skips more (http:///u:p@h/ is
    // u:p@h) and supplies missing ones.
    let Some(rest) = rest.strip_prefix("//").filter(|r| !r.starts_with('/')) else {
        return Err(at("an address is scheme://host/…"));
    };
    // Up to the first '/', where a password may hold a '?' or a '#'
    // (https://u:12#p@h/ is port 12 to the parser): no '@', and no
    // escape a host or a user could be written with.
    let auth = &rest[..rest.find('/').unwrap_or(rest.len())];
    if auth.contains('@') {
        return Err(CREDENTIALS);
    }
    if auth.contains('%') {
        return Err("a host is written without %-escapes");
    }
    // What the parser cannot read and holds an '@' may hold a password
    // (https://u:a/b@h/: the '/' is in it).
    let url = url::Url::parse(text).map_err(|_| at(u.expects()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CREDENTIALS);
    }
    let host = url
        .host()
        .and_then(Host::of)
        .ok_or("a host is a name or an IP address")?;
    if url.port() == Some(0) {
        return Err(PORT);
    }
    // The path as written must be the path read: the parser drops dot
    // segments (also %2e ones) and escapes what it does not take.
    let tail = &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..];
    let raw = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
    if raw.split('/').any(|s| {
        let s = s.to_ascii_lowercase().replace("%2e", ".");
        s == "." || s == ".."
    }) {
        return Err(DOTS);
    }
    if url.path() != raw && !(raw.is_empty() && url.path() == "/") {
        return Err("the path holds a character to write %-escaped");
    }
    if (url.fragment().is_some() && u != Use::Named)
        || (url.query().is_some() && !matches!(u, Use::Named | Use::Webhook))
    {
        return Err(NO_QUERY);
    }
    let secure = url.scheme() == "https";
    if u == Use::OidcIssuer && !secure && !host.loopback() {
        return Err(u.expects());
    }
    let mut segs: Vec<String> = url
        .path_segments()
        .map(|s| s.map(String::from).collect())
        .unwrap_or_default();
    let dir = if u.base() {
        segs.retain(|s| !s.is_empty());
        true
    } else if segs.last().is_some_and(|s| s.is_empty()) {
        segs.pop();
        true
    } else {
        false
    };
    let refused = |s: &String| match u {
        Use::MirrorSource { .. } | Use::ProxyUpstream { .. } | Use::Named => false,
        Use::Served => s.starts_with('@'),
        _ => s.contains('@'),
    };
    if segs.iter().any(refused) {
        return Err("the path may not hold '@…'");
    }
    Ok(HttpAddr {
        secure,
        host,
        port: url.port(),
        segs,
        dir,
        query: url.query().filter(|q| !q.is_empty()).map(String::from),
    })
}

/// A registry: `http(s)://host[:port][/name]` with `url`, else bare
/// `host[:port][/name]` (lowercase, https).
fn registry(text: &str, u: Use, url: bool) -> Result<RegistryAddr, &'static str> {
    let a = if url {
        http(text, u)?
    } else {
        if text.contains('@') {
            return Err(CREDENTIALS);
        }
        let t = text.strip_suffix('/').unwrap_or(text);
        let hostport = &t[..t.find('/').unwrap_or(t.len())];
        let (host, port) = match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        let ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            && port.is_none_or(|p| {
                !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
            });
        if !ok {
            return Err(u.expects());
        }
        http(&format!("https://{t}/"), u)?
    };
    if !a.segs.iter().all(|c| component_ok(c)) {
        return Err("a registry's path is image name components (lowercase)");
    }
    let hub = a.port.is_none() && HUB.iter().any(|h| a.host == Host::Dns((*h).into()));
    let root = HttpAddr {
        secure: a.secure || hub,
        host: if hub {
            Host::Dns(HUB[2].into())
        } else {
            a.host
        },
        port: a.port,
        segs: Vec::new(),
        dir: true,
        query: None,
    };
    Ok(RegistryAddr {
        root,
        prefix: a.segs,
    })
}

/// An OCI name component: lowercase letters and digits, separated by
/// `.`, `_`, `__` or a run of `-`.
fn component_ok(c: &str) -> bool {
    let b = c.as_bytes();
    let alnum = |x: &u8| x.is_ascii_lowercase() || x.is_ascii_digit();
    if !b.first().is_some_and(alnum) || !b.last().is_some_and(alnum) {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if alnum(&b[i]) {
            i += 1;
            continue;
        }
        match b[i] {
            b'.' => i += 1,
            b'_' => i += if b.get(i + 1) == Some(&b'_') { 2 } else { 1 },
            b'-' => {
                while b.get(i) == Some(&b'-') {
                    i += 1;
                }
            }
            _ => return false,
        }
        if !b.get(i).is_some_and(alnum) {
            return false;
        }
    }
    true
}

const RSYNC: &str = "an rsync address is rsync://host/module/ or host::module";

/// `rsync://[user@]host[:port][/module[/path]]`.
fn rsync_url(text: &str) -> Result<RsyncAddr, &'static str> {
    let rest = text
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("rsync://"))
        .map(|_| &text[8..])
        .filter(|r| !r.is_empty() && !r.starts_with('/'))
        .ok_or(RSYNC)?;
    let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (user, hostport) = match auth.split_once('@') {
        Some((u, h)) => (Some(rsync_user(u)?), h),
        None => (None, auth),
    };
    let (h, port) = if hostport.starts_with('[') {
        hostport.split_at(hostport.find(']').ok_or(RSYNC)? + 1)
    } else {
        hostport.split_at(hostport.find(':').unwrap_or(hostport.len()))
    };
    let host = rsync_host(h)?;
    let port = match port {
        "" => None,
        p => Some(port_of(p.strip_prefix(':').ok_or(RSYNC)?)?),
    };
    let (module, path) = rsync_path(path)?;
    Ok(RsyncAddr {
        user,
        host,
        port: port.filter(|&p| p != 873),
        module,
        path,
    })
}

/// `[user@]host::module[/path]`: an `@` before the host's end is the
/// user's, and a host followed by one `:` would be a remote shell's.
fn rsync_daemon(text: &str) -> Result<RsyncAddr, &'static str> {
    let read = || -> Result<RsyncAddr, &'static str> {
        let end = text.find([':', '/']).unwrap_or(text.len());
        let (user, rest) = match text[..end].split_once('@') {
            Some((u, _)) => (Some(rsync_user(u)?), &text[u.len() + 1..]),
            None => (None, text),
        };
        let (h, after) = if rest.starts_with('[') {
            rest.split_at(rest.find(']').ok_or(RSYNC)? + 1)
        } else {
            rest.split_at(rest.find([':', '/']).unwrap_or(rest.len()))
        };
        let host = rsync_host(h)?;
        let m = after
            .strip_prefix("::")
            .filter(|m| !m.is_empty() && !m.starts_with('/'))
            .ok_or(RSYNC)?;
        let (module, path) = rsync_path(m)?;
        Ok(RsyncAddr {
            user,
            host,
            port: None,
            module,
            path,
        })
    };
    // What is before the module may be a user and a password.
    read().map_err(|why| {
        let before = text.split("::").next().unwrap_or("");
        if why == RSYNC && before.contains('@') {
            RSYNC_USER
        } else {
            why
        }
    })
}

/// A user name: letters, digits, `.`, `_` and `-`, not an option.
fn rsync_user(u: &str) -> Result<String, &'static str> {
    let ok = !u.is_empty()
        && !u.starts_with('-')
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then(|| u.to_string()).ok_or(RSYNC_USER)
}

/// A name (not an option) or a bracketed IPv6 literal, read as the URL
/// parser reads a host (`0x7f.1` is 127.0.0.1, as rsync's resolver
/// reads it too).
fn rsync_host(h: &str) -> Result<Host, &'static str> {
    let ok = match h.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        Some(v6) => v6.parse::<Ipv6Addr>().is_ok(),
        None => {
            !h.is_empty()
                && !h.starts_with(['-', '.'])
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        }
    };
    if !ok {
        return Err(RSYNC);
    }
    Host::parse(h).ok_or(RSYNC)
}

fn port_of(d: &str) -> Result<u16, &'static str> {
    if d.is_empty() || d.len() > 5 || !d.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PORT);
    }
    d.parse::<u16>().ok().filter(|&p| p != 0).ok_or(PORT)
}

/// The module and the directory in it; empty segments are dropped.
fn rsync_path(p: &str) -> Result<(String, Vec<String>), &'static str> {
    let mut segs = p.split('/').filter(|s| !s.is_empty()).map(String::from);
    let module = segs.next().unwrap_or_default();
    let path: Vec<String> = segs.collect();
    if module == "." || module == ".." || path.iter().any(|s| s == "." || s == "..") {
        return Err(DOTS);
    }
    Ok((module, path))
}

const LOCAL: &str = "a directory on the server is /dir/ or file:///dir/";

/// `file:///dir`, %-escapes read.
fn file_url(text: &str) -> Result<LocalPath, &'static str> {
    let rest = text
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("file://"))
        .map(|_| &text[7..])
        .ok_or(LOCAL)?;
    if !rest.starts_with('/') {
        return Err("a file address is file:///dir/, with no host");
    }
    if rest.contains(['?', '#']) {
        return Err(NO_QUERY);
    }
    let path = String::from_utf8(crate::percent::percent_decode(rest)).map_err(|_| LOCAL)?;
    local(&path)
}

/// `/dir`: `/` and a name (`//host/` is scheme-relative, not a path).
fn local(path: &str) -> Result<LocalPath, &'static str> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(LOCAL);
    }
    // Written plain or escaped in a file:// address alike, so that the
    // normal form (plain) reads back.
    if path
        .chars()
        .any(|c| c.is_control() || c == '\\' || (c.is_whitespace() && c != ' '))
    {
        return Err(SPACES);
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Err(LOCAL);
    }
    if segs.iter().any(|s| *s == "." || *s == "..") {
        return Err(DOTS);
    }
    Ok(LocalPath(PathBuf::from(format!("/{}", segs.join("/")))))
}

/// What an IP address is, for the reach of a fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetClass {
    /// 0.0.0.0/8, `::`.
    Unspecified,
    /// 127.0.0.0/8, `::1`.
    Loopback,
    /// 10/8, 172.16/12, 192.168/16; fc00::/7 (and the old site-local
    /// fec0::/10).
    Private,
    /// 100.64/10.
    SharedCgnat,
    /// 169.254/16, fe80::/10.
    LinkLocal,
    /// Cloud metadata services: 169.254.169.254, 169.254.170.2,
    /// 100.100.100.200, 168.63.129.16, fd00:ec2::254.
    Metadata,
    /// Documentation, benchmarking, multicast and future-use ranges, and
    /// the broadcast address.
    Reserved,
    Global,
}

const METADATA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
];
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

/// The class of `ip`. An IPv6 address that carries an IPv4 one
/// (`::ffff:a.b.c.d`, `::a.b.c.d`, SIIT's `::ffff:0:a.b.c.d`, NAT64's
/// 64:ff9b::/96 and 64:ff9b:1::/48, 6to4's 2002::/16, Teredo's
/// 2001::/32) is of the class of the IPv4 address.
pub fn class(ip: IpAddr) -> NetClass {
    match ip {
        IpAddr::V4(a) => class_v4(a),
        IpAddr::V6(a) => class_v6(a),
    }
}

fn class_v4(a: Ipv4Addr) -> NetClass {
    let n = u32::from(a);
    let within = |net: [u8; 4], len: u32| (n ^ u32::from(Ipv4Addr::from(net))) >> (32 - len) == 0;
    if METADATA_V4.contains(&a) {
        NetClass::Metadata
    } else if within([0, 0, 0, 0], 8) {
        NetClass::Unspecified
    } else if within([127, 0, 0, 0], 8) {
        NetClass::Loopback
    } else if within([10, 0, 0, 0], 8)
        || within([172, 16, 0, 0], 12)
        || within([192, 168, 0, 0], 16)
    {
        NetClass::Private
    } else if within([100, 64, 0, 0], 10) {
        NetClass::SharedCgnat
    } else if within([169, 254, 0, 0], 16) {
        NetClass::LinkLocal
    } else if within([192, 0, 0, 0], 24)
        || within([192, 0, 2, 0], 24)
        || within([198, 18, 0, 0], 15)
        || within([198, 51, 100, 0], 24)
        || within([203, 0, 113, 0], 24)
        // Multicast (224/4), future use (240/4) and the broadcast address.
        || within([224, 0, 0, 0], 3)
    {
        NetClass::Reserved
    } else {
        NetClass::Global
    }
}

fn class_v6(a: Ipv6Addr) -> NetClass {
    let s = a.segments();
    if a == METADATA_V6 {
        return NetClass::Metadata;
    }
    if a.is_unspecified() {
        return NetClass::Unspecified;
    }
    if a.is_loopback() {
        return NetClass::Loopback;
    }
    if let Some(v4) = embedded_v4(a) {
        return class_v4(v4);
    }
    if s[0] & 0xfe00 == 0xfc00 || s[0] & 0xffc0 == 0xfec0 {
        NetClass::Private
    } else if s[0] & 0xffc0 == 0xfe80 {
        NetClass::LinkLocal
    } else if s[0] & 0xff00 == 0xff00
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || s[..4] == [0x0100, 0, 0, 0]
    {
        NetClass::Reserved
    } else {
        NetClass::Global
    }
}

/// The IPv4 address an IPv6 one carries, where it carries one: what a
/// translator or tunnel on the way sends it to.
fn embedded_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = a.segments();
    let o = a.octets();
    let last = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    if s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0) {
        // Mapped (::ffff:a.b.c.d) or compatible (::a.b.c.d).
        Some(last)
    } else if s[..6] == [0, 0, 0, 0, 0xffff, 0] {
        // SIIT's IPv4-translated (::ffff:0:a.b.c.d).
        Some(last)
    } else if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || s[..3] == [0x64, 0xff9b, 1] {
        // NAT64: the well-known prefix, and the local-use one read as
        // its /96 form is (the IPv4 address in the last 32 bits).
        Some(last)
    } else if s[0] == 0x2002 {
        // 6to4.
        Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
    } else if s[..2] == [0x2001, 0] {
        // Teredo: the client's address, in the last 32 bits inverted.
        Some(Ipv4Addr::from(!u32::from(last)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIRROR: Use<'static> = Use::MirrorSource { format: "files" };
    const MIRROR_DEB: Use<'static> = Use::MirrorSource { format: "deb" };
    const PROXY: Use<'static> = Use::ProxyUpstream { format: "files" };
    const PROXY_OCI: Use<'static> = Use::ProxyUpstream { format: "oci" };
    const IMPORT: Use<'static> = Use::Import { format: "files" };

    /// Every use that takes an http(s) address.
    const HTTP_USES: [Use<'static>; 9] = [
        MIRROR,
        MIRROR_DEB,
        PROXY,
        IMPORT,
        Use::Import { format: "deb" },
        Use::Served,
        Use::Named,
        Use::Webhook,
        Use::OidcIssuer,
    ];

    /// Refused, and neither the error's words nor its debug form hold
    /// the secret.
    fn refused(text: &str, u: Use) -> AddrError {
        let e = Address::parse(text, u).expect_err(text);
        for out in [e.to_string(), format!("{e:?}")] {
            assert!(!out.to_lowercase().contains("secret"), "{text:?}: {out}");
        }
        e
    }

    /// Refused with an `@` in it: not quoted at all.
    fn refused_unquoted(text: &str, u: Use) -> AddrError {
        let e = refused(text, u);
        assert_eq!(e.shown(), None, "{text:?} quoted");
        e
    }

    /// Accepted, and its normal form reads back the same.
    fn ok(text: &str, u: Use) -> Address {
        let a = Address::parse(text, u).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        let stored = a.to_string();
        assert_eq!(
            Address::parse(&stored, u).as_ref(),
            Ok(&a),
            "{text:?} as {stored:?}"
        );
        if let Address::Http(h) = &a {
            assert_eq!(h.url().as_str(), stored, "{text:?}");
        }
        a
    }

    fn http(a: Address) -> HttpAddr {
        match a {
            Address::Http(h) => h,
            a => panic!("{a:?} is not http"),
        }
    }

    #[test]
    fn addr_a01_extra_slashes_are_refused_as_credentials() {
        for t in [
            "http:///u:secret@h.example.org/",
            "HTTPS:///u:secret@h.example.org/",
        ] {
            let e = refused_unquoted(t, PROXY);
            assert_eq!(e.why(), CREDENTIALS, "{t:?}");
        }
    }

    #[test]
    fn addr_a02_a_password_with_a_slash_is_not_quoted() {
        for t in [
            "https://u:a/secret@h.example.org/",
            "https://u:ab/secret@h.example.org/d/",
        ] {
            for u in [MIRROR_DEB, IMPORT] {
                let e = refused_unquoted(t, u);
                assert_eq!(e.why(), CREDENTIALS, "{t:?}");
            }
        }
    }

    #[test]
    fn addr_a03_scheme_relative_is_refused_in_every_reading() {
        for u in [IMPORT, MIRROR_DEB, PROXY_OCI] {
            let e = refused_unquoted("//u:secret@h.example.org/x", u);
            assert_eq!(e.why(), CREDENTIALS);
        }
        assert_eq!(refused("//h.example.org/x", IMPORT).why(), SCHEME_RELATIVE);
    }

    #[test]
    fn addr_a04_a_bare_registry_with_a_user_is_refused() {
        for t in [
            "u:secret@ghcr.io/x",
            "u:a/secret@ghcr.io",
            "/u:secret@ghcr.io",
            "u:secret@ghcr.io/x://y",
            "/u:12#secret@ghcr.io",
            "u:12#secret@ghcr.io/x://y",
            "https://u:secret@ghcr.io/team",
        ] {
            refused_unquoted(t, PROXY_OCI);
            refused_unquoted(t, Use::Import { format: "oci" });
        }
    }

    #[test]
    fn addr_a05_a_password_with_a_fragment_is_refused() {
        for t in [
            "https://u:12#secret@h.example.org/",
            "http:///u:12#secret@h.example.org/",
            "https://u:12?secret@h.example.org/",
            "https://u:ab?secret@h.example.org/",
            "http:/u:12?secret@h.example.org/",
            "http:u:12#secret@h.example.org/",
        ] {
            for u in HTTP_USES {
                refused_unquoted(t, u);
            }
        }
    }

    #[test]
    fn addr_a06_what_the_parser_would_repair_is_refused() {
        for t in [
            "https:\\\\u:secret@h.example.org/",
            "http:\\\\u:12#secret@h.example.org/",
            "http:\\\\u:secret@h.example.org\\",
            "ht\ttp://u:secret@h.example.org/",
            "ht\ttp:///u:12#secret@h.example.org/",
            "\u{1}http://u:12#secret@h.example.org/",
            " https://u:secret@h.example.org/ ",
            "http://u%3Asecret@h.example.org/",
            "https://u%3Asecret@h.example.org/",
            "https://u:se%2Fcret@h.example.org/",
            "HTTP://U:SECRET@H.EXAMPLE.ORG/",
            "http://u:secret@h.example.org/",
            "http:/u:secret@h.example.org/",
            "http:u:secret@h.example.org/",
            "https://u@h.example.org/",
        ] {
            for u in HTTP_USES {
                refused_unquoted(t, u);
            }
        }
        // Without a user: refused all the same, and quoted where it
        // holds no ':' a password could follow.
        for t in [
            "https:\\\\h.example.org/",
            "http://h.example.org\\x/",
            "http://h.example.org/a\tb/",
            "http://h%2eexample.org/",
            "http:/h.example.org/",
            "http:h.example.org/",
            "http:///h.example.org/",
        ] {
            refused(t, MIRROR);
        }
        let e = refused("https://exa mple.org/", MIRROR);
        assert_eq!(e.why(), SPACES);
    }

    #[test]
    fn addr_a07_rsync_takes_a_user_name_alone() {
        for t in [
            "rsync://u:secret@h.example.org/m/",
            "u:secret@h.example.org::m",
            "rsync://u:a/secret@h.example.org/m/",
            "rsync://u%3Asecret@h.example.org/m/",
            "RSYNC://u:secret@h.example.org/m/",
            "rsync:/u:secret@h.example.org/m/",
            "rs\tync://u:secret@h.example.org/m/",
            "u:a/secret@h.example.org::m",
            "u:secret@[::1]::m",
        ] {
            refused_unquoted(t, MIRROR);
        }
        let a = ok("rsync://user@h.example.org/m/", MIRROR);
        assert_eq!(a.to_string(), "rsync://user@h.example.org/m/");
        let a = ok("user@h.example.org::mod", MIRROR);
        assert_eq!(a.to_string(), "rsync://user@h.example.org/mod/");
        // An '@' in the module's path is the path's.
        for (t, stored) in [
            (
                "rsync://u@h.example.org:873/m/a@b/",
                "rsync://u@h.example.org/m/a@b/",
            ),
            ("rsync://[::1]:8873/m/a@b/", "rsync://[::1]:8873/m/a@b/"),
            ("h.example.org::mod/a@b/", "rsync://h.example.org/mod/a@b/"),
        ] {
            assert_eq!(ok(t, MIRROR).to_string(), stored, "{t:?}");
        }
    }

    #[test]
    fn addr_a08_other_schemes_are_refused() {
        refused_unquoted("ftp://u:secret@h.example.org/", MIRROR);
        refused_unquoted("sftp://u:secret@h.example.org/", MIRROR);
        refused_unquoted("file://u:secret@h.example.org/x/", MIRROR_DEB);
        let e = refused("ftp://h.example.org/", MIRROR);
        assert_eq!(e.shown(), Some("ftp://h.example.org/"));
        assert!(e.to_string().contains("ftp://h.example.org/"), "{e}");
    }

    /// The rows the old hand-written reader of mirror and import sources
    /// was pinned with: each is read as the kind it read it as.
    #[test]
    fn addr_a09_sources_split_as_before() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Source {
            Http,
            Rsync,
            Invalid,
        }
        for (s, kind) in [
            ("https://deb.debian.org/debian/", Source::Http),
            ("http://[::1]:19070/", Source::Http),
            ("http://[fe80::1]/x::y", Source::Http),
            ("rsync://mirror.example.org/debian/", Source::Rsync),
            ("rsync://u@mirror.example.org:8873/debian/", Source::Rsync),
            ("rsync://[::1]:8873/up/", Source::Rsync),
            ("rsync://mirror.example.org", Source::Rsync),
            ("mirror.example.org::debian", Source::Rsync),
            ("u@mirror.example.org::debian/dists/", Source::Rsync),
            ("mirror.example.org::debian/a@b/", Source::Rsync),
            ("rsync://mirror.example.org/debian/a@b/", Source::Rsync),
            ("u@[::1]::up/", Source::Rsync),
            ("[::1]::up/", Source::Rsync),
            ("h:/p::", Source::Invalid),
            ("host:/var/lib/::", Source::Invalid),
            ("localhost:/etc", Source::Invalid),
            ("-e sh::x", Source::Invalid),
            ("--rsh=x::y", Source::Invalid),
            ("a/b::c", Source::Invalid),
            ("h::", Source::Invalid),
            ("::m", Source::Invalid),
            ("rsync://h:x/", Source::Invalid),
            ("rsync://h:/", Source::Invalid),
            ("rsync://-h/", Source::Invalid),
            ("rsync://a b/", Source::Invalid),
            ("rsync://[::1/", Source::Invalid),
            ("[zz]::m", Source::Invalid),
            ("u:p@h::m", Source::Invalid),
            ("ftp://h/", Source::Invalid),
            ("", Source::Invalid),
        ] {
            match (kind, Address::parse(s, MIRROR)) {
                (Source::Http, Ok(Address::Http(_)))
                | (Source::Rsync, Ok(Address::Rsync(_)))
                | (Source::Invalid, Err(_)) => {}
                (_, got) => panic!("{s:?}: {got:?}"),
            }
            if kind != Source::Invalid {
                ok(s, MIRROR);
            }
        }
        // A daemon's list of modules, and a directory in a module.
        let a = ok("rsync://mirror.example.org", MIRROR);
        assert_eq!(a.to_string(), "rsync://mirror.example.org/");
        let Address::Rsync(r) = ok("RSYNC://u@[::1]:873/m//a/b", MIRROR) else {
            panic!()
        };
        assert_eq!(r.to_string(), "rsync://u@[::1]/m/a/b/");
        assert_eq!((r.user(), r.port(), r.module()), (Some("u"), 873, "m"));
        assert_eq!(r.path(), ["a", "b"]);
        assert_eq!(
            ok("rsync://0x7f.1:8873/m/", MIRROR).to_string(),
            "rsync://127.0.0.1:8873/m/"
        );
        for t in [
            "rsync://h/m/../x/",
            "h::m/./x",
            "rsync://h:0/m/",
            "rsync://h:65536/m/",
            "rsync://-e@h/m/",
            "h::/x",
        ] {
            refused(t, MIRROR);
        }
    }

    #[test]
    fn addr_a10_the_normal_form_is_stored() {
        let a = ok("HTTPS://Deb.Debian.org:443/debian", MIRROR_DEB);
        assert_eq!(a.to_string(), "https://deb.debian.org/debian/");
        for (t, stored) in [
            ("http://H.example.org:80/x", "http://h.example.org/x/"),
            ("http://h.example.org:8080", "http://h.example.org:8080/"),
            ("https://h.example.org//a//b", "https://h.example.org/a/b/"),
            ("http://bücher.example/", "http://xn--bcher-kva.example/"),
            ("http://[::1]:19070/up", "http://[::1]:19070/up/"),
            (
                "https://h.example.org/a%20b/",
                "https://h.example.org/a%20b/",
            ),
        ] {
            assert_eq!(ok(t, MIRROR).to_string(), stored, "{t:?}");
        }
        // Not a base: the path as written.
        for (t, u) in [
            ("https://h.example.org/hook", Use::Webhook),
            ("https://h.example.org/a//b", Use::Named),
            ("https://id.example.org/realms/x", Use::OidcIssuer),
            ("https://id.example.org/realms/x/", Use::OidcIssuer),
        ] {
            assert_eq!(ok(t, u).to_string(), t);
        }
        for t in [
            "http://h.example.org/a/../b",
            "http://h.example.org/a/%2e%2E/b",
            "http://h.example.org/./b",
            "http://h.example.org/a/.",
        ] {
            assert_eq!(refused(t, MIRROR).why(), DOTS, "{t:?}");
        }
        for t in [
            "http://h.example.org/?q",
            "http://h.example.org/x#f",
            "http://h.example.org?q",
            "http://h.example.org/x?",
            "https://deb.example.org/debian?a@b",
        ] {
            assert_eq!(refused(t, MIRROR).why(), NO_QUERY, "{t:?}");
        }
        for t in [
            "http://h.example.org/ä/",
            "http://h.example.org/a\"b/",
            "http://h.example.org:0/",
            "http://h.example.org:99999/",
            "http://-h.example.org/",
            "http://h!.example.org/",
            "http://h.example.org:x/",
        ] {
            refused(t, MIRROR);
        }
    }

    #[test]
    fn addr_a11_docker_hub_has_one_origin() {
        let mut seen = Vec::new();
        for t in [
            "docker.io",
            "index.docker.io",
            "https://registry-1.docker.io",
            "registry-1.docker.io/",
            "http://docker.io",
        ] {
            let Address::Registry(r) = ok(t, PROXY_OCI) else {
                panic!("{t:?}")
            };
            assert!(r.hub(), "{t:?}");
            assert_eq!(r.origin().to_string(), "https://registry-1.docker.io");
            seen.push(r);
        }
        assert!(seen.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(seen[0].to_string(), "https://registry-1.docker.io");
        let Address::Registry(r) = ok("docker.io/library", PROXY_OCI) else {
            panic!()
        };
        assert_eq!((r.hub(), r.prefix()), (true, &["library".to_string()][..]));
        for (t, stored) in [
            ("ghcr.io/team", "https://ghcr.io/team"),
            ("ghcr.io/team/", "https://ghcr.io/team"),
            ("localhost:5000/team", "https://localhost:5000/team"),
            ("127.0.0.1:5000", "https://127.0.0.1:5000"),
            ("http://localhost:5000/a/b-c", "http://localhost:5000/a/b-c"),
            ("HTTPS://GHCR.io:443/x__y", "https://ghcr.io/x__y"),
            ("docker.io:5000", "https://docker.io:5000"),
        ] {
            let Address::Registry(r) = ok(t, PROXY_OCI) else {
                panic!("{t:?}")
            };
            assert_eq!(r.to_string(), stored, "{t:?}");
            assert!(!r.hub(), "{t:?}");
        }
        for t in [
            "ghcr.io/Team",
            "ghcr.io:x/",
            "GHCR.io",
            "ghcr.io/team/a@b",
            "ghcr.io/-x",
            "ghcr.io/a..b",
            "https://ghcr.io/x?y",
            "[::1]:5000",
        ] {
            refused(t, PROXY_OCI);
        }
    }

    #[test]
    fn addr_a12_an_at_segment_is_an_upstreams_not_an_own_address() {
        let t = "https://h.example.org/@scope/x/";
        assert_eq!(ok(t, PROXY).to_string(), t);
        assert_eq!(ok(t, Use::Named).to_string(), t);
        assert_eq!(ok(t, MIRROR).to_string(), t);
        let deb = "https://deb.example.org/a@b/";
        assert_eq!(ok(deb, MIRROR_DEB).to_string(), deb);
        refused(t, Use::Served);
        assert_eq!(
            ok("https://h.example.org/a@b/", Use::Served).to_string(),
            "https://h.example.org/a@b/"
        );
        for u in [IMPORT, Use::Webhook, Use::OidcIssuer] {
            refused("https://h.example.org/a@b/", u);
        }
    }

    #[test]
    fn addr_a13_a_directory_on_the_server() {
        for t in ["/srv/x", "file:///srv/x", "FILE:///srv//x/", "/srv/x/"] {
            let Address::Local(p) = ok(t, IMPORT) else {
                panic!("{t:?}")
            };
            assert_eq!(p.path(), Path::new("/srv/x"), "{t:?}");
            assert_eq!(p.to_string(), "/srv/x/");
        }
        let Address::Local(p) = ok("file:///srv/a%20b/c%25d", IMPORT) else {
            panic!()
        };
        assert_eq!(p.path(), Path::new("/srv/a b/c%d"));
        assert_eq!(ok("/srv/a b/", IMPORT).to_string(), "/srv/a b/");
        // An '@' in a directory's name is no user's.
        for t in ["/srv/a@b/", "file:///srv/a@b/"] {
            for u in [IMPORT, MIRROR_DEB] {
                assert_eq!(ok(t, u).to_string(), "/srv/a@b/", "{t:?}");
            }
        }
        assert_eq!(ok("file:///srv/x%20/", IMPORT).to_string(), "/srv/x /");
        assert_eq!(refused("//h/x", IMPORT).why(), SCHEME_RELATIVE);
        for t in [
            "/a/../b",
            "/a/./b",
            "file:///srv/%2e%2e/x",
            "file:///srv/x/..",
            "file://h/x",
            "file:////h/x",
            "file:///srv/x?y",
            "file:///srv/%00/",
            "/",
            "file:///",
            "/srv/x ",
            "/srv/a\tb",
            // Escaped, what the plain form does not take either.
            "file:///srv/a%5Cb",
            "file:///srv/a%E3%80%80b",
            "file:///srv/a%09b",
        ] {
            refused(t, IMPORT);
        }
    }

    /// Where each form is taken: what callers take today.
    #[test]
    fn addr_forms_by_use() {
        let http = "https://h.example.org/x/";
        let rsync = "rsync://h.example.org/m/";
        let local = "/srv/x/";
        let registry = "ghcr.io/team";
        for (u, takes) in [
            (MIRROR, [true, true, false, false]),
            (
                Use::MirrorSource { format: "rpm" },
                [true, true, false, false],
            ),
            (MIRROR_DEB, [true, true, true, false]),
            (PROXY, [true, false, false, false]),
            (PROXY_OCI, [true, false, false, true]),
            (IMPORT, [true, true, true, false]),
            (Use::Import { format: "deb" }, [true, false, true, false]),
            (Use::Import { format: "oci" }, [true, false, false, true]),
            (Use::Served, [true, false, false, false]),
            (Use::Named, [true, false, false, false]),
            (Use::Webhook, [true, false, false, false]),
            (Use::OidcIssuer, [true, false, false, false]),
        ] {
            for (t, want) in [http, rsync, local, registry].into_iter().zip(takes) {
                assert_eq!(Address::parse(t, u).is_ok(), want, "{t:?} for {u:?}");
            }
        }
        // An OCI upstream or import given as a URL is a registry.
        assert!(matches!(
            Address::parse(http, PROXY_OCI),
            Ok(Address::Registry(_))
        ));
    }

    /// Numeric hosts reach the reach check as the address they are.
    const LOOPBACKS: [&str; 5] = [
        "http://127.0.0.1/",
        "http://2130706433/",
        "http://0x7f.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://localhost./",
    ];

    #[test]
    fn addr_a14_loopback_however_written_is_not_public() {
        for t in LOOPBACKS {
            let h = http(ok(t, PROXY));
            match h.host() {
                Host::Dns(n) => assert_eq!(n, "localhost."),
                host => {
                    let ip = host.ip().unwrap();
                    assert_eq!(class(ip), NetClass::Loopback, "{t:?}");
                    assert_ne!(class(ip), NetClass::Global);
                }
            }
        }
        assert_eq!(
            ok("http://2130706433/", PROXY).to_string(),
            "http://127.0.0.1/"
        );
        assert_eq!(ok("http://0177.1/", PROXY).to_string(), "http://127.0.0.1/");
        assert_eq!(
            ok("http://[::ffff:127.0.0.1]/", PROXY).to_string(),
            "http://[::ffff:7f00:1]/"
        );
    }

    #[test]
    fn addr_a15_loopback_is_an_internal_class() {
        // Internal reach refuses only Unspecified, Reserved and Metadata.
        for t in LOOPBACKS {
            if let Some(ip) = http(ok(t, PROXY)).host().ip() {
                assert!(
                    !matches!(
                        class(ip),
                        NetClass::Unspecified | NetClass::Reserved | NetClass::Metadata
                    ),
                    "{t:?}"
                );
            }
        }
    }

    #[test]
    fn addr_a16_metadata_services_are_their_own_class() {
        for t in [
            "http://169.254.169.254/",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:169.254.169.254]/",
            "http://2852039166/",
            "http://100.100.100.200/",
            "http://168.63.129.16/",
            "http://169.254.170.2/",
        ] {
            let ip = http(ok(t, PROXY)).host().ip().unwrap();
            assert_eq!(class(ip), NetClass::Metadata, "{t:?}");
        }
    }

    #[test]
    fn addr_classes() {
        use NetClass::*;
        for (ip, c) in [
            ("0.0.0.0", Unspecified),
            ("0.1.2.3", Unspecified),
            ("::", Unspecified),
            ("127.0.0.1", Loopback),
            ("127.255.0.9", Loopback),
            ("::1", Loopback),
            ("10.0.0.5", Private),
            ("172.16.0.1", Private),
            ("172.31.255.255", Private),
            ("172.32.0.1", Global),
            ("192.168.1.1", Private),
            ("fc00::1", Private),
            ("fd12::1", Private),
            ("fec0::1", Private),
            ("100.64.0.1", SharedCgnat),
            ("100.127.255.255", SharedCgnat),
            ("100.128.0.1", Global),
            ("169.254.1.1", LinkLocal),
            ("fe80::1", LinkLocal),
            ("febf::1", LinkLocal),
            ("169.254.169.254", Metadata),
            ("fd00:ec2::254", Metadata),
            ("192.0.0.8", Reserved),
            ("192.0.2.1", Reserved),
            ("198.18.0.1", Reserved),
            ("198.19.255.255", Reserved),
            ("198.51.100.1", Reserved),
            ("203.0.113.1", Reserved),
            ("224.0.0.1", Reserved),
            ("239.255.255.250", Reserved),
            ("240.0.0.1", Reserved),
            ("255.255.255.255", Reserved),
            ("ff02::1", Reserved),
            ("2001:db8::1", Reserved),
            ("100::1", Reserved),
            ("::ffff:10.0.0.5", Private),
            ("::10.0.0.5", Private),
            ("::0.0.0.0", Unspecified),
            ("64:ff9b::7f00:1", Loopback),
            ("64:ff9b::a9fe:a9fe", Metadata),
            ("2002:7f00:1::1", Loopback),
            ("2002:c0a8:101::", Private),
            ("::ffff:0:127.0.0.1", Loopback),
            ("::ffff:0:a9fe:a9fe", Metadata),
            ("::ffff:0:8.8.8.8", Global),
            ("64:ff9b:1::7f00:1", Loopback),
            ("64:ff9b:1:ab::c0a8:101", Private),
            ("64:ff9b:1::1", Unspecified),
            ("64:ff9b:1::808:808", Global),
            ("2001::80ff:fffe", Loopback),
            ("2001:0:4136:e378:8000:63bf:3f57:fefe", Private),
            ("2001::5601:5601", Metadata),
            ("2001::f7f7:f7f7", Global),
            ("1.1.1.1", Global),
            ("8.8.8.8", Global),
            ("2606:4700::1111", Global),
            ("64:ff9b:2::7f00:1", Global),
            ("2001:1::80ff:fffe", Global),
        ] {
            assert_eq!(class(ip.parse().unwrap()), c, "{ip}");
        }
    }

    #[test]
    fn addr_origins_and_what_is_shown() {
        let a = ok("https://h.example.org:8443/x", PROXY);
        let o = a.origin().unwrap();
        assert_eq!(o.to_string(), "https://h.example.org:8443");
        assert_eq!((o.secure(), o.port()), (true, 8443));
        assert_eq!(
            ok("http://h.example.org/x", PROXY).origin().unwrap().port(),
            80
        );
        assert_eq!(ok("rsync://h.example.org/m/", MIRROR).origin(), None);
        assert_eq!(ok("/srv/x", IMPORT).origin(), None);
        assert_eq!(a.shown(true), "https://h.example.org:8443/x/");
        assert_eq!(a.shown(false), "(hidden)");
        let w = ok("https://h.example.org/hook?token=abc", Use::Webhook);
        assert_eq!(w.to_string(), "https://h.example.org/hook?token=abc");
        assert_eq!(w.shown(true), "https://h.example.org/hook?…");
    }

    #[test]
    fn addr_named_urls_and_joins() {
        let base = http(ok("https://h.example.org/simple/x/", PROXY));
        for (rel, want) in [
            (
                "../../files/x.whl#sha256=00",
                "https://h.example.org/files/x.whl",
            ),
            ("/a/b.tgz", "https://h.example.org/a/b.tgz"),
            ("y.html", "https://h.example.org/simple/x/y.html"),
            (
                "https://cdn.example.org/d/x.tgz?sig=1",
                "https://cdn.example.org/d/x.tgz?sig=1",
            ),
            (
                "//cdn.example.org/@s/x.tgz",
                "https://cdn.example.org/@s/x.tgz",
            ),
        ] {
            assert_eq!(base.join(rel).unwrap().to_string(), want, "{rel:?}");
        }
        for rel in [
            "//u:secret@cdn.example.org/x",
            "https://u:secret@cdn.example.org/x",
            "https:\\\\u:secret@cdn.example.org/x",
            "ht\ttps://u:secret@cdn.example.org/x",
        ] {
            let e = base.join(rel).expect_err(rel);
            assert!(!e.to_string().contains("secret"), "{e}");
            assert_eq!(e.shown(), None);
        }
        for rel in [
            "ftp://cdn.example.org/x",
            "file:///etc/passwd",
            "javascript:x",
        ] {
            base.join(rel).expect_err(rel);
        }
        let n = http(ok("https://h.example.org/x.whl#sha256=00", Use::Named));
        assert_eq!((n.query(), n.is_dir()), (None, false));
        assert_eq!(n.segments(), ["x.whl"]);
    }

    #[test]
    fn addr_oidc_issuers() {
        for t in [
            "https://id.example.org/",
            "http://localhost:8080/realms/x",
            "http://127.0.0.1:9000",
            "http://[::1]:9000/",
        ] {
            ok(t, Use::OidcIssuer);
        }
        for t in [
            "http://id.example.org/",
            "http://10.0.0.5/",
            "https://id.example.org/?x",
        ] {
            refused(t, Use::OidcIssuer);
        }
    }

    #[test]
    fn addr_errors_quote_only_what_holds_no_secret() {
        let e = refused("http://h.example.org/a/../b", MIRROR);
        assert_eq!(e.shown(), Some("http://h.example.org/a/../b"));
        assert_eq!(
            e.to_string(),
            "\"http://h.example.org/a/../b\": the path may not hold '.' or '..'"
        );
        // A ':' a password could follow, in what is no parsed address.
        for t in ["https://u:secret/x/../y", "u:secret::m", "localhost:/etc"] {
            assert_eq!(refused(t, MIRROR).shown(), None, "{t:?}");
        }
        assert_eq!(
            refused("ghcr.io/Team", PROXY_OCI).shown(),
            Some("ghcr.io/Team")
        );
        let e = refused("https://h.example.org/a/../hook?token=secret", Use::Webhook);
        assert_eq!(e.shown(), Some("https://h.example.org/a/../hook?…"));
        let e: crate::Error = refused_unquoted("http:///u:secret@h/", PROXY).into();
        assert!(!e.to_string().contains("secret"), "{e}");
    }
}
