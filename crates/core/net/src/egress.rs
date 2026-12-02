// SPDX-License-Identifier: AGPL-3.0-only

//! The clients fetches go out by, the check of an address where it is
//! set, and the address an rsync is run against.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use pkgpod_base::addr::{AddrError, Address, Host, HttpAddr, RsyncAddr, Use};
use reqwest::{Method, RequestBuilder, redirect};

use crate::allow::Allow;
use crate::policy::{Policy, Reach, Refused, Scope};

/// What a lookup of a name gives.
pub type Lookup = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;

/// What turns host names into addresses: the system's resolver, or a
/// made-up one in tests.
pub trait Names: Send + Sync + 'static {
    fn lookup(&self, name: &str) -> Lookup;
}

/// The system's resolver (`getaddrinfo`, on the blocking pool).
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Names for System {
    fn lookup(&self, name: &str) -> Lookup {
        let name = name.to_string();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(addrs.map(|a| a.ip()).collect())
        })
    }
}

/// The server's `egress_proxy`: an http(s) proxy every HTTP fetch goes
/// through, in place of the `HTTP(S)_PROXY` of the environment, which
/// are never read.
///
/// The proxy resolves the names it is given, so the reach of a fetch is
/// then checked weaker: by the name alone (not a single label, nor
/// under `localhost`, `local`, `internal` or `arpa`, unless the name is
/// trusted or listed), and by the address when the host is one. rsync
/// does not go through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy(HttpAddr);

/// A proxy address that cannot be taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    #[error(transparent)]
    Addr(#[from] AddrError),
    #[error("a proxy is http(s)://host[:port]/, with no path or query")]
    Form,
}

impl Proxy {
    pub fn parse(text: &str) -> Result<Proxy, ProxyError> {
        match Address::parse(text, Use::Webhook)? {
            Address::Http(a) if a.segments().is_empty() && a.query().is_none() => Ok(Proxy(a)),
            _ => Err(ProxyError::Form),
        }
    }

    pub fn addr(&self) -> &HttpAddr {
        &self.0
    }
}

impl fmt::Display for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// How a client is made, beyond its reach.
#[derive(Debug, Clone)]
pub struct Options {
    user_agent: String,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    timeout: Option<Duration>,
}

impl Options {
    pub fn new(user_agent: impl Into<String>) -> Options {
        Options {
            user_agent: user_agent.into(),
            connect_timeout: None,
            read_timeout: None,
            timeout: None,
        }
    }

    pub fn connect_timeout(mut self, d: Duration) -> Options {
        self.connect_timeout = Some(d);
        self
    }

    /// How long a read may wait for the next bytes.
    pub fn read_timeout(mut self, d: Duration) -> Options {
        self.read_timeout = Some(d);
        self
    }

    /// How long a whole request may take, its body included.
    pub fn timeout(mut self, d: Duration) -> Options {
        self.timeout = Some(d);
        self
    }
}

/// What a check where an address is set found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// The host is, or resolves to, an address within the reach.
    Reachable,
    /// The name did not resolve here, or a proxy resolves it: fetches
    /// decide.
    Unresolved,
}

/// The only maker of outbound HTTP clients, and of the address an
/// rsync is run against. Each client is held to a [`Scope`]: which
/// hosts it reaches at which [`Reach`].
#[derive(Clone)]
pub struct Egress {
    allow: Arc<Allow>,
    proxy: Option<Proxy>,
    names: Arc<dyn Names>,
}

impl fmt::Debug for Egress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Egress")
            .field("allow", &self.allow)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

impl Egress {
    /// Fetches with the system's resolver, `upstream_allow` and the
    /// `egress_proxy`, if one is set.
    pub fn new(allow: Allow, proxy: Option<Proxy>) -> Egress {
        Egress::with_names(allow, proxy, Arc::new(System))
    }

    /// The same, with `names` resolving names.
    pub fn with_names(allow: Allow, proxy: Option<Proxy>, names: Arc<dyn Names>) -> Egress {
        Egress {
            allow: Arc::new(allow),
            proxy,
            names,
        }
    }

    /// The server's `upstream_allow`.
    pub fn allow(&self) -> &Allow {
        &self.allow
    }

    /// The server's `egress_proxy`, if one is set.
    pub fn proxy(&self) -> Option<&Proxy> {
        self.proxy.as_ref()
    }

    fn policy(&self, scope: Scope, proxied: bool) -> Policy {
        Policy {
            allow: self.allow.clone(),
            proxy: self
                .proxy
                .as_ref()
                .filter(|_| proxied)
                .map(|p| p.0.host().clone()),
            scope,
        }
    }

    /// A client held to `scope`. Its resolver drops the addresses
    /// outside the reach (at connect time, so a name that resolves
    /// elsewhere later is checked again); a request's host, when it is
    /// an address, which no resolver sees, is checked before it is sent;
    /// a redirect is followed at most [`crate::MAX_REDIRECTS`] times,
    /// never from https to http, each hop's host checked the same way.
    /// No proxy but the `egress_proxy` is used, and no `Referer` is sent.
    pub fn client(&self, scope: Scope, opts: &Options) -> Result<Client, reqwest::Error> {
        let policy = Arc::new(self.policy(scope, true));
        let hops = policy.clone();
        let mut b = reqwest::Client::builder()
            .user_agent(opts.user_agent.as_str())
            .redirect(redirect::Policy::custom(move |a| {
                match hops.hop(a.url(), a.previous()) {
                    Ok(()) => a.follow(),
                    Err(e) => a.error(e),
                }
            }))
            .referer(false)
            .dns_resolver(Resolver {
                policy: policy.clone(),
                names: self.names.clone(),
            });
        b = match &self.proxy {
            Some(p) => b.proxy(reqwest::Proxy::all(p.0.url())?),
            None => b.no_proxy(),
        };
        if let Some(d) = opts.connect_timeout {
            b = b.connect_timeout(d);
        }
        if let Some(d) = opts.read_timeout {
            b = b.read_timeout(d);
        }
        if let Some(d) = opts.timeout {
            b = b.timeout(d);
        }
        Ok(Client {
            http: b.build()?,
            policy,
        })
    }

    /// The check where an address is set, for a good message (fetches
    /// enforce): refused when the host is, or resolves only to,
    /// addresses outside `reach`.
    pub async fn check(&self, host: &Host, reach: Reach) -> Result<Checked, Refused> {
        let p = self.policy(Scope::of(host, reach), true);
        p.target(host)?;
        let Host::Dns(name) = host else {
            return Ok(Checked::Reachable);
        };
        if p.proxy.is_some() {
            return Ok(Checked::Unresolved);
        }
        match self.names.lookup(name).await {
            Ok(ips) if !ips.is_empty() => p.resolved(name, ips).map(|_| Checked::Reachable),
            _ => Ok(Checked::Unresolved),
        }
    }

    /// The address to run rsync against for `addr` at `reach`: its host
    /// resolved here and checked like an HTTP fetch's, then written as
    /// the address (the daemon protocol does not carry the name). rsync
    /// connects by itself, never through the `egress_proxy`.
    ///
    /// A name that resolves to several addresses within the reach (an
    /// IPv6 and an IPv4 one, say) gets the first that takes a
    /// connection, tried in order as rsync tries them; when none does,
    /// the first, whose failure rsync then reports.
    pub async fn rsync_target(
        &self,
        addr: &RsyncAddr,
        reach: Reach,
    ) -> Result<RsyncTarget, Refused> {
        let host = addr.host();
        let p = self.policy(Scope::of(host, reach), false);
        let ip = match (host, host.ip()) {
            (_, Some(ip)) => {
                p.target(host)?;
                ip
            }
            (Host::Dns(name), None) => {
                let ips = self
                    .names
                    .lookup(name)
                    .await
                    .map_err(|_| Refused::Unresolved(name.clone()))?;
                answering(&p.resolved(name, ips)?, addr.port(), RSYNC_CONNECT).await
            }
            (_, None) => return Err(Refused::Unresolved(host.to_string())),
        };
        let ip = ip.to_canonical();
        let mut url = String::from("rsync://");
        if let Some(u) = addr.user() {
            url.push_str(u);
            url.push('@');
        }
        match ip {
            IpAddr::V4(a) => url.push_str(&format!("{a}:{}/", addr.port())),
            IpAddr::V6(a) => url.push_str(&format!("[{a}]:{}/", addr.port())),
        }
        let module = Some(addr.module()).filter(|m| !m.is_empty());
        for s in module
            .into_iter()
            .chain(addr.path().iter().map(String::as_str))
        {
            url.push_str(s);
            url.push('/');
        }
        Ok(RsyncTarget { url, address: ip })
    }
}

/// How long a connection to one of a name's addresses is waited for
/// before the next is tried: rsync's `--contimeout` as pkgpod runs it.
const RSYNC_CONNECT: Duration = Duration::from_secs(30);

/// The first of `ips` (one or more) that takes a connection on `port`
/// within `wait`, tried in order; the first when none does. A single
/// address is not tried: rsync connects to it and says how that went.
async fn answering(ips: &[IpAddr], port: u16, wait: Duration) -> IpAddr {
    if ips.len() > 1 {
        for ip in ips {
            let dial = tokio::net::TcpStream::connect(SocketAddr::new(*ip, port));
            if let Ok(Ok(_)) = tokio::time::timeout(wait, dial).await {
                return *ip;
            }
        }
    }
    ips[0]
}

/// What rsync is run against: an address, not a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsyncTarget {
    url: String,
    address: IpAddr,
}

impl RsyncTarget {
    /// `rsync://[user@]address:port/module/path/`, in place of the
    /// source.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The address in [`RsyncTarget::url`]: what the source's host
    /// resolved to here (an IPv4 address as such, never mapped).
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// The rsync program at `program` with its environment cleared but
    /// for `PATH`: no `RSYNC_PROXY`, `RSYNC_CONNECT_PROG` or `RSYNC_RSH`
    /// takes it elsewhere than the address, no `RSYNC_PASSWORD` of the
    /// server's goes to whoever runs that daemon, no `~/.popt` is read,
    /// and it runs in the C locale. What it needs is added after.
    pub fn command(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            c.env("PATH", path);
        }
        c
    }
}

/// An HTTP client held to a scope: requests are made from a checked
/// address only.
#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    policy: Arc<Policy>,
}

impl Client {
    /// A request to `addr`, its host checked first when it is an
    /// address (or, through a proxy, a name).
    pub fn request(&self, method: Method, addr: &HttpAddr) -> Result<RequestBuilder, Refused> {
        self.policy.target(addr.host())?;
        Ok(self.http.request(method, addr.url()))
    }

    pub fn get(&self, addr: &HttpAddr) -> Result<RequestBuilder, Refused> {
        self.request(Method::GET, addr)
    }

    pub fn head(&self, addr: &HttpAddr) -> Result<RequestBuilder, Refused> {
        self.request(Method::HEAD, addr)
    }

    pub fn post(&self, addr: &HttpAddr) -> Result<RequestBuilder, Refused> {
        self.request(Method::POST, addr)
    }

    pub fn scope(&self) -> &Scope {
        &self.policy.scope
    }
}

/// The resolver of a client: what a name resolves to, less what the
/// client's reach does not take.
struct Resolver {
    policy: Arc<Policy>,
    names: Arc<dyn Names>,
}

impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = self.policy.clone();
        let names = self.names.clone();
        let name = name.as_str().to_string();
        Box::pin(async move {
            let ips = names.lookup(&name).await?;
            let ok = policy.resolved(&name, ips)?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ok.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::policy::refused;

    /// Made-up names: an unknown one does not resolve (no test reaches
    /// the system's resolver).
    #[derive(Default)]
    struct Fake {
        map: Mutex<HashMap<String, Vec<IpAddr>>>,
        asked: Mutex<Vec<String>>,
    }

    impl Fake {
        fn set(&self, name: &str, ips: &[&str]) {
            let ips = ips.iter().map(|s| s.parse().unwrap()).collect();
            self.map.lock().unwrap().insert(name.to_string(), ips);
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Names for Fake {
        fn lookup(&self, name: &str) -> Lookup {
            self.asked.lock().unwrap().push(name.to_string());
            let got = self.map.lock().unwrap().get(name).cloned();
            let name = name.to_string();
            Box::pin(
                async move { got.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, name)) },
            )
        }
    }

    fn egress(fake: &Arc<Fake>, allow: &[&str], proxy: Option<&str>) -> Egress {
        let allow = Allow::parse(allow.iter().copied()).unwrap();
        let proxy = proxy.map(|p| Proxy::parse(p).unwrap());
        Egress::with_names(allow, proxy, fake.clone())
    }

    fn opts() -> Options {
        Options::new("pkgpod-test")
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
    }

    fn upstream(text: &str) -> HttpAddr {
        match Address::parse(text, Use::ProxyUpstream { format: "files" }).unwrap() {
            Address::Http(a) => a,
            a => panic!("{a}"),
        }
    }

    fn rsync(text: &str) -> RsyncAddr {
        match Address::parse(text, Use::MirrorSource { format: "files" }).unwrap() {
            Address::Rsync(a) => a,
            a => panic!("{a}"),
        }
    }

    /// A server on the loopback that answers each request by its target
    /// and keeps the request lines it was sent.
    struct Stub {
        port: u16,
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl Stub {
        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    async fn stub(answer: impl Fn(u16, &str) -> String + Send + Sync + 'static) -> Stub {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(answer);
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (answer, log) = (answer.clone(), log.clone());
                tokio::spawn(async move {
                    let head = read_head(&mut s).await;
                    let line = head.lines().next().unwrap_or("").to_string();
                    let target = line.split(' ').nth(1).unwrap_or("").to_string();
                    log.lock().unwrap().push(line);
                    let _ = s.write_all(answer(port, &target).as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        Stub { port, seen }
    }

    async fn read_head(s: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn moved(to: &str) -> String {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    /// The literal forms of the loopback (A14, A15), each on the stub's
    /// port.
    fn loopbacks(port: u16) -> Vec<String> {
        [
            "http://127.0.0.1",
            "http://2130706433",
            "http://0x7f.1",
            "http://[::ffff:127.0.0.1]",
        ]
        .iter()
        .map(|h| format!("{h}:{port}/"))
        .collect()
    }

    /// A14: at Public reach the loopback is refused before anything is
    /// sent, written as an address in any form or as a name that
    /// resolves to it; where it is set too.
    #[tokio::test]
    async fn net_a14_loopback_refused_at_public_reach() {
        let fake = Arc::new(Fake::default());
        fake.set("localhost.", &["127.0.0.1", "::1"]);
        let eg = egress(&fake, &[], None);
        let s = stub(|_, _| ok("hello")).await;
        let c = eg.client(Scope::Public, &opts()).unwrap();
        for text in loopbacks(s.port) {
            let a = upstream(&text);
            assert!(matches!(c.get(&a), Err(Refused::Internal(_))), "{text}");
            let e = eg.check(a.host(), Reach::Public).await.unwrap_err();
            assert!(matches!(e, Refused::Internal(_)), "{text}");
        }
        let a = upstream(&format!("http://localhost.:{}/", s.port));
        let e = c.get(&a).unwrap().send().await.unwrap_err();
        assert_eq!(refused(&e), Some(&Refused::Internal("localhost.".into())));
        let e = eg.check(a.host(), Reach::Public).await.unwrap_err();
        assert_eq!(e, Refused::Internal("localhost.".into()));
        assert!(s.seen().is_empty(), "{:?}", s.seen());
    }

    /// A15: the same addresses at Internal reach, from the trusted host,
    /// are fetched.
    #[tokio::test]
    async fn net_a15_loopback_fetched_from_the_trusted_host() {
        let fake = Arc::new(Fake::default());
        fake.set("localhost.", &["127.0.0.1"]);
        let eg = egress(&fake, &[], None);
        let s = stub(|_, _| ok("hello")).await;
        let mut texts = loopbacks(s.port);
        texts.push(format!("http://localhost.:{}/", s.port));
        for text in &texts {
            let a = upstream(text);
            let scope = Scope::of(a.host(), Reach::Internal);
            let c = eg.client(scope, &opts()).unwrap();
            let r = c.get(&a).unwrap().send().await.unwrap();
            assert_eq!(r.text().await.unwrap(), "hello", "{text}");
            assert_eq!(
                eg.check(a.host(), Reach::Internal).await,
                Ok(Checked::Reachable)
            );
        }
        assert_eq!(s.seen().len(), texts.len());
    }

    /// A17: a name that resolved to a public address where it was set
    /// and to the loopback when it is fetched is refused at connect.
    #[tokio::test]
    async fn net_a17_rebound_name_refused_at_connect() {
        let fake = Arc::new(Fake::default());
        fake.set("mirror.example", &["1.2.3.4"]);
        let eg = egress(&fake, &[], None);
        let host = Host::Dns("mirror.example".into());
        assert_eq!(eg.check(&host, Reach::Public).await, Ok(Checked::Reachable));
        let s = stub(|_, _| ok("hello")).await;
        fake.set("mirror.example", &["127.0.0.1"]);
        let a = upstream(&format!("http://mirror.example:{}/dists/", s.port));
        let c = eg.client(Scope::Public, &opts()).unwrap();
        let e = c.get(&a).unwrap().send().await.unwrap_err();
        assert_eq!(
            refused(&e),
            Some(&Refused::Internal("mirror.example".into()))
        );
        assert!(s.seen().is_empty());
        // A name that does not resolve is left to fetches where it is set.
        let gone = Host::Dns("gone.example".into());
        assert_eq!(
            eg.check(&gone, Reach::Public).await,
            Ok(Checked::Unresolved)
        );
        assert_eq!(
            fake.asked().last().map(String::as_str),
            Some("gone.example")
        );
    }

    /// A18: a redirect from the trusted upstream to another internal
    /// host (written as an address or as a name) is not followed, and
    /// nothing is fetched from there; within the upstream it is.
    #[tokio::test]
    async fn net_a18_redirect_to_internal_refused() {
        let fake = Arc::new(Fake::default());
        fake.set("upstream.example", &["127.0.0.1"]);
        fake.set("internal.example", &["127.0.0.1"]);
        let eg = egress(&fake, &[], None);
        let s = stub(|port, target| match target {
            "/to-literal" => moved(&format!("http://127.0.0.1:{port}/secret")),
            "/to-name" => moved(&format!("http://internal.example:{port}/secret")),
            "/to-self" => moved(&format!("http://upstream.example:{port}/fine")),
            "/to-v6" => moved(&format!("http://[::1]:{port}/secret")),
            _ => ok("hello"),
        })
        .await;
        let base = format!("http://upstream.example:{}/", s.port);
        let up = upstream(&base);
        let c = eg
            .client(Scope::of(up.host(), Reach::Internal), &opts())
            .unwrap();
        let at = |p: &str| up.join(p).unwrap();
        for (path, host) in [
            ("to-literal", "127.0.0.1"),
            ("to-name", "internal.example"),
            ("to-v6", "[::1]"),
        ] {
            let e = c.get(&at(path)).unwrap().send().await.unwrap_err();
            assert_eq!(refused(&e), Some(&Refused::Internal(host.into())), "{path}");
        }
        let r = c.get(&at("to-self")).unwrap().send().await.unwrap();
        assert_eq!(r.text().await.unwrap(), "hello");
        let seen = s.seen();
        assert!(seen.iter().all(|l| !l.contains("/secret")), "{seen:?}");
        assert!(seen.iter().any(|l| l.contains("/fine")), "{seen:?}");
    }

    /// Five redirects are followed, a sixth is not.
    #[tokio::test]
    async fn net_redirects_five_followed_six_refused() {
        let fake = Arc::new(Fake::default());
        let eg = egress(&fake, &[], None);
        let s = stub(|port, target| {
            let n: u32 = target.trim_start_matches("/hop/").parse().unwrap_or(0);
            if n == 0 {
                ok("hello")
            } else {
                moved(&format!("http://127.0.0.1:{port}/hop/{}", n - 1))
            }
        })
        .await;
        let up = upstream(&format!("http://127.0.0.1:{}/", s.port));
        let c = eg.client(Scope::Admin, &opts()).unwrap();
        let r = c
            .get(&up.join("hop/5").unwrap())
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r.text().await.unwrap(), "hello");
        assert_eq!(s.seen().len(), 6);
        let e = c
            .get(&up.join("hop/6").unwrap())
            .unwrap()
            .send()
            .await
            .unwrap_err();
        assert_eq!(refused(&e), Some(&Refused::Redirects));
        assert_eq!(s.seen().len(), 12, "the sixth redirect is not followed");
    }

    /// With an `egress_proxy`, fetches go through it (named by an
    /// address or by an internal name), names are not resolved here and
    /// are checked by their form, and addresses still by their class.
    #[tokio::test]
    async fn net_egress_proxy_carries_fetches() {
        let proxy = stub(|_, target| ok(&format!("via proxy: {target}"))).await;
        let fake = Arc::new(Fake::default());
        fake.set("proxy.lan", &["127.0.0.1"]);
        for at in [
            format!("http://127.0.0.1:{}/", proxy.port),
            format!("http://proxy.lan:{}/", proxy.port),
        ] {
            let eg = egress(&fake, &[], Some(&at));
            let c = eg.client(Scope::Public, &opts()).unwrap();
            let a = upstream("http://deb.example/debian/");
            let r = c.get(&a.join("dists/x/Release").unwrap()).unwrap();
            let body = r.send().await.unwrap().text().await.unwrap();
            assert_eq!(body, "via proxy: http://deb.example/debian/dists/x/Release");
            for bad in ["http://localhost/", "http://intranet/", "http://10.0.0.5/"] {
                let e = c.get(&upstream(bad)).unwrap_err();
                assert!(matches!(e, Refused::Internal(_)), "{bad}");
            }
            let lan = upstream("http://intranet/pool/");
            let t = eg
                .client(Scope::of(lan.host(), Reach::Internal), &opts())
                .unwrap();
            let body = t.get(&lan).unwrap().send().await.unwrap();
            assert_eq!(
                body.text().await.unwrap(),
                "via proxy: http://intranet/pool/"
            );
            assert_eq!(
                eg.check(&Host::Dns("deb.example".into()), Reach::Public)
                    .await,
                Ok(Checked::Unresolved)
            );
        }
        // Only the proxy's name was ever resolved here.
        assert!(
            fake.asked().iter().all(|n| n == "proxy.lan"),
            "{:?}",
            fake.asked()
        );
        assert_eq!(proxy.seen().len(), 4);
    }

    #[test]
    fn net_egress_proxy_is_an_origin() {
        let p = Proxy::parse("HTTP://Proxy.LAN:3128").unwrap();
        assert_eq!(p.to_string(), "http://proxy.lan:3128/");
        let allow = Allow::parse(["mirror.lan"]).unwrap();
        let e = Egress::new(allow.clone(), Some(p.clone()));
        assert_eq!((e.allow(), e.proxy()), (&allow, Some(&p)));
        assert_eq!(Egress::new(Allow::default(), None).proxy(), None);
        for bad in [
            "http://proxy.lan:3128/x/",
            "http://proxy.lan:3128/?a=b",
            "socks5://proxy.lan:1080",
            "http://user:secret@proxy.lan:3128",
            "proxy.lan:3128",
        ] {
            let e = Proxy::parse(bad).unwrap_err();
            assert!(!e.to_string().contains("secret"), "{bad}: {e}");
        }
    }

    /// rsync is run against an address: a name resolved here and held
    /// to the reach like a fetch, with the user and the port kept.
    #[tokio::test]
    async fn net_rsync_target_is_a_checked_address() {
        let fake = Arc::new(Fake::default());
        fake.set("rsync.example", &["127.0.0.1", "203.0.113.9", "1.2.3.4"]);
        fake.set("local.example", &["127.0.0.1"]);
        fake.set("v6.example", &["::1"]);
        let eg = egress(&fake, &["192.0.2.0/24"], None);
        let t = eg
            .rsync_target(&rsync("rsync://rsync.example/debian/pool/"), Reach::Public)
            .await
            .unwrap();
        assert_eq!(t.url(), "rsync://1.2.3.4:873/debian/pool/");
        let t = eg
            .rsync_target(&rsync("mirror@local.example::debian"), Reach::Internal)
            .await
            .unwrap();
        assert_eq!(t.url(), "rsync://mirror@127.0.0.1:873/debian/");
        let t = eg
            .rsync_target(&rsync("rsync://v6.example:8873/m/a/b/"), Reach::Internal)
            .await
            .unwrap();
        assert_eq!(t.url(), "rsync://[::1]:8873/m/a/b/");
        assert_eq!(t.address(), IpAddr::from(std::net::Ipv6Addr::LOCALHOST));
        let t = eg
            .rsync_target(&rsync("rsync://192.0.2.7/"), Reach::Public)
            .await
            .unwrap();
        assert_eq!(t.url(), "rsync://192.0.2.7:873/");
        for (src, why) in [
            (
                "rsync://local.example/m/",
                Refused::Internal("local.example".into()),
            ),
            ("rsync://10.0.0.5/m/", Refused::Internal("10.0.0.5".into())),
            ("rsync://[::1]/m/", Refused::Internal("[::1]".into())),
            (
                "rsync://gone.example/m/",
                Refused::Unresolved("gone.example".into()),
            ),
        ] {
            let e = eg
                .rsync_target(&rsync(src), Reach::Public)
                .await
                .unwrap_err();
            assert_eq!(e, why, "{src}");
        }
    }

    /// A name with several addresses within the reach gets the first
    /// that takes a connection, in order (one of a dual-stack host whose
    /// first address is not reached here); the first when none does.
    /// Only loopback addresses are dialled.
    #[tokio::test]
    async fn import_addr_rsync_target_tries_each_address_in_order() {
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap().port();
        let fake = Arc::new(Fake::default());
        fake.set("dual.example", &["127.0.0.2", "127.0.0.1"]);
        fake.set("none.example", &["127.0.0.2", "127.0.0.3"]);
        fake.set("first.example", &["127.0.0.1", "127.0.0.2"]);
        let eg = egress(&fake, &[], None);
        for (name, at) in [
            ("dual.example", "127.0.0.1"),
            ("none.example", "127.0.0.2"),
            ("first.example", "127.0.0.1"),
        ] {
            let src = rsync(&format!("rsync://{name}:{port}/m/"));
            let t = eg.rsync_target(&src, Reach::Internal).await.unwrap();
            assert_eq!(t.url(), format!("rsync://{at}:{port}/m/"), "{name}");
            assert_eq!(t.address().to_string(), at, "{name}");
        }
        // Those outside the reach are not tried.
        let t = eg
            .rsync_target(&rsync("rsync://dual.example/m/"), Reach::Public)
            .await;
        assert_eq!(t, Err(Refused::Internal("dual.example".into())));
    }

    /// The rsync command has nothing of the server's environment but
    /// `PATH`.
    #[test]
    fn net_rsync_command_environment_cleared() {
        let t = RsyncTarget {
            url: "rsync://1.2.3.4:873/m/".into(),
            address: [1, 2, 3, 4].into(),
        };
        let out = t.command(Path::new("/usr/bin/env")).output().unwrap();
        assert!(out.status.success());
        let env = String::from_utf8(out.stdout).unwrap();
        let names: Vec<&str> = env.lines().filter_map(|l| l.split('=').next()).collect();
        let want: Vec<&str> = std::env::var_os("PATH")
            .map(|_| "PATH")
            .into_iter()
            .collect();
        assert_eq!(names, want, "{env}");
    }

    /// A22: `HTTP(S)_PROXY` and `ALL_PROXY` in the environment are not
    /// used. The test binary is run again with them set from the start
    /// (setting them here would race the other tests), pointing at a
    /// listener that counts what reaches it.
    #[test]
    fn net_a22_environment_proxy_ignored() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                count.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(ok("proxy").as_bytes());
            }
        });
        let proxy = format!("http://127.0.0.1:{port}");
        let child = format!(
            "{}::net_a22_child",
            module_path!().split_once("::").unwrap().1
        );
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", &child, "--nocapture", "--test-threads=1"])
            .env("PKGPOD_NET_A22", "1");
        for v in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
            cmd.env_remove(v);
        }
        for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            cmd.env(v, &proxy).env(v.to_ascii_lowercase(), &proxy);
        }
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.contains("net_a22: ran") && text.contains("1 passed"),
            "{text}"
        );
        // Only the plain client, the control, reached the proxy.
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// What `net_a22_environment_proxy_ignored` runs; on its own it does
    /// nothing.
    #[tokio::test]
    async fn net_a22_child() {
        if std::env::var_os("PKGPOD_NET_A22").is_none() {
            return;
        }
        let s = stub(|_, _| ok("upstream")).await;
        let at = format!("http://127.0.0.1:{}/", s.port);
        // The control: a client left to its defaults takes the proxy.
        let plain = reqwest::Client::new().get(&at).send().await.unwrap();
        assert_eq!(plain.text().await.unwrap(), "proxy");
        let eg = egress(&Arc::new(Fake::default()), &[], None);
        let c = eg.client(Scope::Admin, &opts()).unwrap();
        let r = c.get(&upstream(&at)).unwrap().send().await.unwrap();
        assert_eq!(r.text().await.unwrap(), "upstream");
        assert_eq!(s.seen().len(), 1);
        println!("net_a22: ran");
    }
}
