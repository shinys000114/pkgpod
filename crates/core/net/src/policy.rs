// SPDX-License-Identifier: AGPL-3.0-only

//! What a fetch may reach: the one decision the resolver, the check of
//! a request's host, each redirect and the rsync target all make.

use std::net::IpAddr;
use std::sync::Arc;

use pkgpod_base::addr::{Address, Host, NetClass, Use, class};
use reqwest::Url;

use crate::allow::{Allow, bare};

/// The most redirects one fetch follows.
pub const MAX_REDIRECTS: usize = 5;

/// Which addresses a fetch from a host may connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// Global addresses, and what `upstream_allow` lists.
    Public,
    /// Also the loopback and the private, shared (100.64/10) and
    /// link-local networks. Never the unspecified address; a reserved
    /// range or a cloud metadata service only where `upstream_allow`
    /// lists it.
    Internal,
}

/// The hosts a client fetches from at [`Reach::Internal`]; every other
/// host is at [`Reach::Public`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// No host: addresses anyone with a repository may set.
    Public,
    /// The host of an address a server admin set (a proxy's upstream or
    /// a mirror's source they last changed, their import). The hosts its
    /// documents and redirects name elsewhere are at Public reach. Trust
    /// is by host, not by port: a resolver is told names only.
    Trusted(Host),
    /// Every host: what only server admins set for the server itself
    /// (webhooks, the OIDC issuer).
    Admin,
}

impl Scope {
    /// The scope of fetches from `host` at `reach`.
    pub fn of(host: &Host, reach: Reach) -> Scope {
        match reach {
            Reach::Public => Scope::Public,
            Reach::Internal => Scope::Trusted(host.clone()),
        }
    }

    /// The reach of fetches from `host`.
    pub fn reach(&self, host: &Host) -> Reach {
        match self {
            Scope::Public => Reach::Public,
            Scope::Admin => Reach::Internal,
            Scope::Trusted(h) if same(h, host) => Reach::Internal,
            Scope::Trusted(_) => Reach::Public,
        }
    }
}

/// Whether two hosts are one: names but for a final dot, addresses as
/// the IPv4 address an IPv4-mapped one is.
fn same(a: &Host, b: &Host) -> bool {
    match (a, b) {
        (Host::Dns(x), Host::Dns(y)) => bare(x).eq_ignore_ascii_case(bare(y)),
        _ => match (a.ip(), b.ip()) {
            (Some(x), Some(y)) => x.to_canonical() == y.to_canonical(),
            _ => false,
        },
    }
}

/// Why a fetch was not made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The host is, or resolves only to, addresses outside the reach.
    #[error("{0}: an internal address is for server admins (or upstream_allow)")]
    Internal(String),
    #[error("more than {MAX_REDIRECTS} redirects")]
    Redirects,
    #[error("a redirect from https to http")]
    Downgrade,
    /// A redirect to what is not an http(s) address to fetch (another
    /// scheme, a user or a password, ...), in fixed words.
    #[error("a redirect elsewhere than an http(s) address: {0}")]
    Location(String),
    /// The name resolves to no address (nothing to check it by).
    #[error("{0}: the name does not resolve")]
    Unresolved(String),
}

/// What `e` or an error under it says was refused, if it was.
pub fn refused<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a Refused> {
    let mut at = Some(e);
    while let Some(e) = at {
        if let Some(r) = e.downcast_ref::<Refused>() {
            return Some(r);
        }
        at = e.source();
    }
    None
}

/// Top-level names under which a name is internal by its form: when a
/// proxy resolves names, the name is all there is to check.
const INTERNAL_TLDS: [&str; 4] = ["localhost", "local", "internal", "arpa"];

/// The rules one client fetches by.
#[derive(Debug, Clone)]
pub(crate) struct Policy {
    pub allow: Arc<Allow>,
    /// The `egress_proxy`'s host: then names are resolved there, not
    /// here, and are checked by the name alone.
    pub proxy: Option<Host>,
    pub scope: Scope,
}

impl Policy {
    /// Whether `ip` may be connected to at `reach`.
    pub fn ip_ok(&self, ip: IpAddr, reach: Reach) -> bool {
        let ip = ip.to_canonical();
        match class(ip) {
            NetClass::Unspecified => false,
            NetClass::Metadata => self.allow.lists(ip),
            _ if self.allow.covers(ip) => true,
            NetClass::Global => true,
            NetClass::Reserved => false,
            NetClass::Loopback
            | NetClass::Private
            | NetClass::SharedCgnat
            | NetClass::LinkLocal => reach == Reach::Internal,
        }
    }

    /// The reach of fetches from `host`: the scope's, or Internal for a
    /// name `upstream_allow` lists.
    pub fn reach(&self, host: &Host) -> Reach {
        match host {
            Host::Dns(n) if self.allow.names(n) => Reach::Internal,
            _ => self.scope.reach(host),
        }
    }

    /// The check of a request's or a redirect's host before anything is
    /// sent: an address by its class (a connection to one is never
    /// resolved); a name by its form when a proxy resolves it; else a
    /// name is left to the resolver, where the addresses are seen.
    pub fn target(&self, host: &Host) -> Result<(), Refused> {
        let reach = self.reach(host);
        let ok = match host {
            Host::Dns(n) => self.proxy.is_none() || name_ok(n, reach),
            _ => host.ip().is_some_and(|ip| self.ip_ok(ip, reach)),
        };
        ok.then_some(())
            .ok_or_else(|| Refused::Internal(host.to_string()))
    }

    /// The addresses `name` resolved to that may be connected to. The
    /// proxy's own name may resolve to any.
    pub fn resolved(&self, name: &str, ips: Vec<IpAddr>) -> Result<Vec<IpAddr>, Refused> {
        if ips.is_empty() {
            return Err(Refused::Unresolved(name.to_string()));
        }
        let host = Host::Dns(name.to_ascii_lowercase());
        if self.proxy.as_ref().is_some_and(|p| same(p, &host)) {
            return Ok(ips);
        }
        let reach = self.reach(&host);
        let ok: Vec<IpAddr> = ips
            .into_iter()
            .filter(|ip| self.ip_ok(*ip, reach))
            .collect();
        if ok.is_empty() {
            return Err(Refused::Internal(name.to_string()));
        }
        Ok(ok)
    }

    /// Whether a redirect to `next` is followed, after the requests to
    /// `previous` (the first one included).
    pub fn hop(&self, next: &Url, previous: &[Url]) -> Result<(), Refused> {
        if previous.len() > MAX_REDIRECTS {
            return Err(Refused::Redirects);
        }
        let addr = match Address::parse(next.as_str(), Use::Named) {
            Ok(Address::Http(a)) => a,
            Ok(_) => return Err(Refused::Location("not an http(s) address".into())),
            Err(e) => return Err(Refused::Location(e.to_string())),
        };
        if previous.last().is_some_and(|p| p.scheme() == "https") && !addr.secure() {
            return Err(Refused::Downgrade);
        }
        self.target(addr.host())
    }
}

/// Whether a name may be fetched from at `reach` when only the name is
/// seen: at Public reach, not a single label (a search domain makes it
/// a local one) nor a name under a top-level name kept for local use.
fn name_ok(name: &str, reach: Reach) -> bool {
    if reach == Reach::Internal {
        return true;
    }
    match bare(name).rsplit_once('.') {
        Some((_, tld)) => !INTERNAL_TLDS.iter().any(|t| tld.eq_ignore_ascii_case(t)),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(scope: Scope, allow: &[&str]) -> Policy {
        Policy {
            allow: Arc::new(Allow::parse(allow.iter().copied()).unwrap()),
            proxy: None,
            scope,
        }
    }

    fn host(text: &str) -> Host {
        match Address::parse(text, Use::Named).unwrap() {
            Address::Http(a) => a.host().clone(),
            a => panic!("{a}"),
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    /// A14 and A15 as the decision itself: the literal forms of the
    /// loopback, at Public reach and at the trusted host's Internal one.
    #[test]
    fn net_a14_a15_literal_loopback_by_reach() {
        for text in [
            "http://127.0.0.1/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::1]/",
        ] {
            let h = host(text);
            assert!(h.ip().is_some(), "{text} is a literal");
            let e = policy(Scope::Public, &[]).target(&h).unwrap_err();
            assert!(matches!(e, Refused::Internal(_)), "{text}: {e}");
            assert!(e.to_string().contains("server admins"), "{e}");
            policy(Scope::Trusted(h.clone()), &[]).target(&h).unwrap();
            policy(Scope::Admin, &[]).target(&h).unwrap();
            // Trust is the trusted host's alone.
            let other = host("http://upstream.example/");
            policy(Scope::Trusted(other), &[]).target(&h).unwrap_err();
        }
    }

    /// A16: a metadata service is refused at Internal reach unless
    /// `upstream_allow` lists its own address; a network around it does
    /// not open it. Decided here, so no test connects to one.
    #[test]
    fn net_a16_metadata_only_where_listed() {
        for (text, own) in [
            ("http://169.254.169.254/", "169.254.169.254/32"),
            ("http://[fd00:ec2::254]/", "fd00:ec2::254"),
            ("http://[::ffff:169.254.169.254]/", "169.254.169.254"),
        ] {
            let h = host(text);
            for scope in [Scope::Trusted(h.clone()), Scope::Admin, Scope::Public] {
                let e = policy(scope.clone(), &[]).target(&h).unwrap_err();
                assert!(matches!(e, Refused::Internal(_)), "{text} {scope:?}");
                let wide = ["169.254.0.0/16", "fd00::/8", "0.0.0.0/0", "::/0"];
                policy(scope.clone(), &wide).target(&h).unwrap_err();
                policy(scope, &[own]).target(&h).unwrap();
            }
            // A name that resolves to one is refused as well.
            let p = policy(Scope::Admin, &[]);
            let ip = h.ip().unwrap();
            let e = p.resolved("meta.example", vec![ip]).unwrap_err();
            assert_eq!(e, Refused::Internal("meta.example".into()));
            let listed = policy(Scope::Admin, &[own]);
            assert_eq!(listed.resolved("meta.example", vec![ip]).unwrap(), [ip]);
        }
    }

    #[test]
    fn net_reach_by_class() {
        let p = policy(Scope::Public, &[]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for (a, public, internal) in [
            ("1.2.3.4", true, true),
            ("2606:4700::1", true, true),
            ("10.0.0.5", false, true),
            ("172.16.0.1", false, true),
            ("192.168.1.1", false, true),
            ("100.64.0.1", false, true),
            ("169.254.1.1", false, true),
            ("fe80::1", false, true),
            ("fc00::1", false, true),
            ("127.0.0.1", false, true),
            ("::1", false, true),
            ("0.0.0.0", false, false),
            ("::", false, false),
            ("192.0.2.1", false, false),
            ("224.0.0.1", false, false),
            ("255.255.255.255", false, false),
            ("ff02::1", false, false),
            ("169.254.169.254", false, false),
            ("::ffff:10.0.0.5", false, true),
            ("64:ff9b::7f00:1", false, true),
        ] {
            assert_eq!(p.ip_ok(ip(a), Reach::Public), public, "{a} public");
            assert_eq!(p.ip_ok(ip(a), Reach::Internal), internal, "{a} internal");
        }
        // A listed network is reached at either reach, a reserved one
        // too; the unspecified address never is.
        let p = policy(Scope::Public, &["10.0.0.0/8", "192.0.2.0/24", "0.0.0.0/0"]);
        assert!(p.ip_ok(ip("10.1.2.3"), Reach::Public));
        assert!(p.ip_ok(ip("::ffff:10.1.2.3"), Reach::Public));
        assert!(p.ip_ok(ip("192.0.2.9"), Reach::Public));
        assert!(!p.ip_ok(ip("0.0.0.0"), Reach::Internal));
    }

    #[test]
    fn net_resolved_keeps_only_what_the_reach_allows() {
        let p = policy(Scope::Public, &[]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // DNS rebinding's mixed answer: the internal one is dropped.
        let got = p
            .resolved("mixed.example", vec![ip("127.0.0.1"), ip("1.2.3.4")])
            .unwrap();
        assert_eq!(got, [ip("1.2.3.4")]);
        assert_eq!(
            p.resolved("gone.example", vec![]).unwrap_err(),
            Refused::Unresolved("gone.example".into())
        );
        // The trusted name, and a name upstream_allow lists, reach the
        // private networks; a name next to them does not.
        let t = policy(
            Scope::Trusted(host("http://mirror.lan/")),
            &["*.corp.example"],
        );
        t.resolved("mirror.lan", vec![ip("10.0.0.5")]).unwrap();
        t.resolved("MIRROR.LAN.", vec![ip("10.0.0.5")]).unwrap();
        t.resolved("pkg.corp.example", vec![ip("10.0.0.6")])
            .unwrap();
        t.resolved("other.lan", vec![ip("10.0.0.5")]).unwrap_err();
        // A listed name opens no metadata service.
        t.resolved("pkg.corp.example", vec![ip("169.254.169.254")])
            .unwrap_err();
    }

    /// A18 as the decision: a redirect from a public upstream to a
    /// private address is not followed. No test connects to one.
    #[test]
    fn net_a18_redirect_to_private_refused() {
        let first = [url("https://deb.example/debian/")];
        for scope in [Scope::Public, Scope::Trusted(host("https://deb.example/"))] {
            let p = policy(scope, &[]);
            for next in [
                "http://10.0.0.5/x",
                "https://10.0.0.5/x",
                "https://127.0.0.1/x",
                "https://[::1]/x",
                "https://169.254.169.254/latest/meta-data/",
                "https://2130706433/x",
            ] {
                let e = p.hop(&url(next), &first).unwrap_err();
                assert!(
                    matches!(e, Refused::Internal(_) | Refused::Downgrade),
                    "{next}: {e}"
                );
            }
            // To another public host, as mirrors and registries do.
            p.hop(&url("https://cdn.example.net/pool/a.deb"), &first)
                .unwrap();
        }
        // The trusted internal host may redirect within itself.
        let lan = policy(Scope::Trusted(host("http://10.0.0.5/")), &[]);
        lan.hop(&url("http://10.0.0.5/b"), &[url("http://10.0.0.5/a")])
            .unwrap();
        lan.hop(&url("http://10.0.0.6/b"), &[url("http://10.0.0.5/a")])
            .unwrap_err();
    }

    #[test]
    fn net_redirects_at_most_five_never_down_to_http() {
        let p = policy(Scope::Public, &[]);
        let next = url("https://b.example/x");
        let chain: Vec<Url> = (0..=MAX_REDIRECTS)
            .map(|i| url(&format!("https://a.example/{i}")))
            .collect();
        // The n-th redirect sees n requests before it.
        for n in 1..=MAX_REDIRECTS {
            p.hop(&next, &chain[..n]).unwrap();
        }
        assert_eq!(
            p.hop(&next, &chain[..MAX_REDIRECTS + 1]).unwrap_err(),
            Refused::Redirects
        );
        let https = [url("https://a.example/")];
        let http = [url("http://a.example/")];
        assert_eq!(
            p.hop(&url("http://a.example/x"), &https).unwrap_err(),
            Refused::Downgrade
        );
        p.hop(&url("https://a.example/x"), &http).unwrap();
        p.hop(&url("http://b.example/x"), &http).unwrap();
        // What is not an http(s) address to fetch, said in fixed words.
        for next in [
            "ftp://a.example/x",
            "file:///etc/passwd",
            "https://user:secret@a.example/x",
            "https://user@a.example/x",
        ] {
            let e = p.hop(&url(next), &https).unwrap_err();
            assert!(matches!(e, Refused::Location(_)), "{next}: {e}");
            assert!(!e.to_string().contains("secret"), "{e}");
        }
    }

    /// A signed CDN address (a long query, escapes, `~`, `//`, a
    /// fragment) is a redirect like any other.
    #[test]
    fn net_redirect_to_a_signed_cdn_address_followed() {
        let p = policy(Scope::Public, &[]);
        let next = url(
            "https://cdn-lfs.example.net/repos//a1/b2/c3~d.tar.gz?response-content-disposition=attachment%3B+filename%3D%22x.tgz%22&X-Amz-Credential=AK%2F20261202%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=0f9e&Expires=1764633600&token=~abc_-.#part",
        );
        p.hop(
            &next,
            &[url("https://registry.example/v2/x/blobs/sha256:00")],
        )
        .unwrap();
        p.hop(
            &url("https://objects.example.net/@scope/pkg/-/pkg-1.0.0.tgz"),
            &[url("https://registry.example/@scope%2fpkg")],
        )
        .unwrap();
    }

    #[test]
    fn net_names_by_form_when_a_proxy_resolves_them() {
        let mut p = policy(Scope::Public, &["build.lan"]);
        p.proxy = Some(host("http://proxy.lan:3128/"));
        for bad in [
            "localhost",
            "localhost.",
            "a.localhost",
            "intranet",
            "printer.local",
            "metadata.google.internal",
            "router.home.arpa",
            "1.0.0.127.in-addr.arpa",
        ] {
            let e = p.target(&Host::Dns(bad.into())).unwrap_err();
            assert_eq!(e, Refused::Internal(bad.into()));
        }
        p.target(&Host::Dns("deb.example".into())).unwrap();
        p.target(&Host::Dns("build.lan".into())).unwrap();
        p.target(&host("http://10.0.0.5/")).unwrap_err();
        // The trusted host is at Internal reach, by name too.
        p.scope = Scope::Trusted(Host::Dns("intranet".into()));
        p.target(&Host::Dns("intranet".into())).unwrap();
        // The proxy's own name resolves to what it resolves to.
        let ip: IpAddr = "10.0.0.3".parse().unwrap();
        assert_eq!(p.resolved("proxy.lan", vec![ip]).unwrap(), [ip]);
        // Without a proxy a name is left to the resolver.
        p.proxy = None;
        p.scope = Scope::Public;
        p.target(&Host::Dns("localhost".into())).unwrap();
        p.resolved("localhost", vec!["127.0.0.1".parse().unwrap()])
            .unwrap_err();
    }

    #[test]
    fn net_refused_is_found_under_other_errors() {
        #[derive(Debug, thiserror::Error)]
        #[error("outer")]
        struct Outer(#[source] Box<dyn std::error::Error + Send + Sync>);
        let e = Outer(Box::new(Refused::Downgrade));
        assert_eq!(refused(&e), Some(&Refused::Downgrade));
        let io = std::io::Error::other("x");
        assert_eq!(refused(&io), None);
    }
}
