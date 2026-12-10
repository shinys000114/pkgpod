// SPDX-License-Identifier: AGPL-3.0-only

//! Which repository a request on a serving listener is for.
//!
//! Each repository lists its addresses (`urls`). A request goes to the
//! repository whose address has its host (with the port, if the address
//! names one) and the longest matching path prefix. Repositories without
//! addresses are reached at `/<name>/` on every serving listener.

use std::collections::BTreeSet;

use pkgpod_base::addr::{AddrError, Address, HttpAddr, Use};
use pkgpod_base::percent::percent_decode;
use pkgpod_engine::RepoInfo;

use crate::registry::{HostClaim, Registry};

/// One address of a repository: where it is served, as its `urls`
/// setting has it, parsed ([`Use::Served`]).
#[derive(Debug, Clone, PartialEq)]
pub struct ServedAt {
    /// The address, which ends with `/`.
    pub at: HttpAddr,
    /// Lowercase host, with `:port` if the address names one other than
    /// its scheme's default: what a request's `Host` is matched with.
    pub host: String,
    /// The path's segments %-decoded, as a request's are.
    prefix: Vec<String>,
    pub repo: String,
}

impl ServedAt {
    /// Reads `u`, one of `repo`'s own addresses.
    pub fn parse(u: &str, repo: &str) -> Result<ServedAt, AddrError> {
        let Address::Http(at) = Address::parse(u.trim(), Use::Served)? else {
            unreachable!("a served address is http(s)");
        };
        let o = at.origin();
        let host = if names_port(&at) {
            format!("{}:{}", o.host(), o.port())
        } else {
            o.host().to_string()
        };
        let prefix = at
            .segments()
            .iter()
            .map(|x| String::from_utf8(percent_decode(x)).unwrap_or_else(|_| x.clone()))
            .collect();
        Ok(ServedAt {
            at,
            host,
            prefix,
            repo: repo.to_string(),
        })
    }

    /// Whether it names a port (not its scheme's default): then a
    /// request on another port of its host is not for it.
    pub fn names_port(&self) -> bool {
        names_port(&self.at)
    }

    pub fn scheme(&self) -> &'static str {
        if self.at.secure() { "https" } else { "http" }
    }

    /// The path's segments, as requests' are read (%-decoded).
    pub fn prefix(&self) -> &[String] {
        &self.prefix
    }

    /// The address as a URL, ending with `/`.
    pub fn url(&self) -> String {
        self.at.to_string()
    }
}

fn names_port(at: &HttpAddr) -> bool {
    at.port() != if at.secure() { 443 } else { 80 }
}

#[derive(Debug, Default)]
pub struct Table {
    pub routes: Vec<ServedAt>,
    /// Repositories without addresses.
    pub unrouted: BTreeSet<String>,
    /// OCI repositories (reached through `/v2/` at a host root).
    pub oci: BTreeSet<String>,
    /// Terraform repositories (found through `/.well-known/terraform.json`
    /// at a host root).
    pub terraform: BTreeSet<String>,
}

/// What a request resolved to.
#[derive(Debug, PartialEq)]
pub enum Hit {
    /// A repository; `rel` the path inside it; `base` how far the request
    /// path matched (segments), for links.
    Repo {
        repo: String,
        rel: Vec<String>,
        base: Vec<String>,
        route: Option<ServedAt>,
    },
    /// The root of a host (or of a listener without routes), or a
    /// shared prefix: the repositories there.
    Index(Listing),
    None,
}

/// What a host's root or a shared prefix lists (path segment,
/// repository): the addresses on the host there, and at a host's root
/// the repositories without an address that are reached there, which it
/// lists to a caller who may read none of the first (none below a
/// prefix). So a host whose addresses are all private lists an
/// anonymous caller what a host without addresses does.
#[derive(Debug, PartialEq, Default)]
pub struct Listing {
    pub here: Vec<(String, String)>,
    pub unrouted: Vec<(String, String)>,
}

fn host_matches(route_host: &str, req_host: &str) -> bool {
    if strip_port(route_host) != route_host {
        route_host == req_host
    } else {
        strip_port(req_host) == route_host
    }
}

/// `host` without a `:port` (`[v6]:port` keeps the brackets).
/// The host name of a Host header (without its port).
pub fn host_name(h: &str) -> &str {
    strip_port(h)
}

fn strip_port(h: &str) -> &str {
    if h.starts_with('[') {
        return match h.find(']') {
            Some(i) => &h[..=i],
            None => h,
        };
    }
    match h.rsplit_once(':') {
        Some((a, p))
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !a.contains(':') =>
        {
            a
        }
        _ => h,
    }
}

impl Table {
    pub fn build(registry: &Registry, repos: &[RepoInfo]) -> Table {
        let mut t = Table::default();
        for r in repos {
            match registry.claim(&r.format) {
                Some(HostClaim::V2) => {
                    t.oci.insert(r.name.clone());
                }
                Some(HostClaim::TerraformDiscovery) => {
                    t.terraform.insert(r.name.clone());
                }
                None => {}
            }
            let urls = r.setting_list("urls");
            if urls.is_empty() {
                t.unrouted.insert(r.name.clone());
                continue;
            }
            // Kept in their normal form: one that does not read is
            // none.
            t.routes
                .extend(urls.iter().filter_map(|u| ServedAt::parse(u, &r.name).ok()));
        }
        t
    }

    /// The Terraform registries service discovery may name on `host`,
    /// in the order it asks them (repository, its path there: `/` or
    /// `/<segments>/`): those with an address on the host, the shortest
    /// path first, then those without addresses, by name. Discovery
    /// names the first its caller may read.
    pub fn terraform_registries(&self, host: &str) -> Vec<(String, String)> {
        let host = host.to_ascii_lowercase();
        let path = |segs: &[String]| {
            if segs.is_empty() {
                "/".to_string()
            } else {
                format!("/{}/", segs.join("/"))
            }
        };
        let mut routed: Vec<&ServedAt> = self
            .routes
            .iter()
            .filter(|r| self.terraform.contains(&r.repo) && host_matches(&r.host, &host))
            .collect();
        routed.sort_by_key(|r| r.prefix().len());
        let unrouted = self.unrouted.iter().filter(|r| self.terraform.contains(*r));
        routed
            .into_iter()
            .map(|r| (r.repo.clone(), path(r.at.segments())))
            .chain(unrouted.map(|r| (r.clone(), path(std::slice::from_ref(r)))))
            .collect()
    }

    // Lane w (P9f): a share link's address.
    /// Repository `repo`'s first address (its `urls` setting's first that
    /// reads), if it has one.
    pub fn first_of(&self, repo: &str) -> Option<&ServedAt> {
        self.routes.iter().find(|r| r.repo == repo)
    }

    /// Whether repository `repo` has an address on `host` (a request's
    /// Host header).
    pub fn serves_on(&self, repo: &str, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.routes
            .iter()
            .any(|r| r.repo == repo && host_matches(&r.host, &host))
    }

    /// Another repository already has this address (a host without a
    /// port is that host on every port).
    pub fn taken(&self, url: &str, by_other_than: &str) -> Option<String> {
        let at = ServedAt::parse(url, by_other_than).ok()?;
        self.routes
            .iter()
            .find(|r| {
                (host_matches(&r.host, &at.host) || host_matches(&at.host, &r.host))
                    && r.prefix() == at.prefix()
                    && r.repo != by_other_than
            })
            .map(|r| r.repo.clone())
    }

    /// Does `/v2/` on `host` belong to the OCI registry: an OCI
    /// repository has an address on it, or one without addresses is
    /// reached on every host?
    /// Whether an OCI repository has an address on `host` (a registry
    /// put there on purpose).
    pub fn has_addressed_registry(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.routes
            .iter()
            .any(|r| self.oci.contains(&r.repo) && host_matches(&r.host, &host))
    }

    pub fn is_oci(&self, repo: &str) -> bool {
        self.oci.contains(repo)
    }

    pub fn has_registry(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.routes
            .iter()
            .any(|r| self.oci.contains(&r.repo) && host_matches(&r.host, &host))
            || self.unrouted.iter().any(|r| self.oci.contains(r))
    }

    /// The OCI repository holding the image `name` (segments) on `host`,
    /// and the image's name in it: the repository whose address is the
    /// longest prefix of the name (a host root: all of it), else one
    /// without addresses named by the name's first segment.
    pub fn registry(&self, host: &str, name: &[String]) -> Option<(String, String)> {
        let host = host.to_ascii_lowercase();
        let best = self
            .routes
            .iter()
            .filter(|r| self.oci.contains(&r.repo) && host_matches(&r.host, &host))
            .filter(|r| name.len() > r.prefix().len() && name[..r.prefix().len()] == r.prefix()[..])
            .max_by_key(|r| r.prefix().len());
        if let Some(r) = best {
            return Some((r.repo.clone(), name[r.prefix().len()..].join("/")));
        }
        let first = name.first()?;
        (name.len() > 1 && self.unrouted.contains(first) && self.oci.contains(first))
            .then(|| (first.clone(), name[1..].join("/")))
    }

    pub fn route(&self, host: &str, path: &[String]) -> Hit {
        let host = host.to_ascii_lowercase();
        let on_host: Vec<&ServedAt> = self
            .routes
            .iter()
            .filter(|r| host_matches(&r.host, &host))
            .collect();
        let best = on_host
            .iter()
            .filter(|r| {
                path.len() >= r.prefix().len() && path[..r.prefix().len()] == r.prefix()[..]
            })
            .max_by_key(|r| r.prefix().len());
        if let Some(r) = best {
            return Hit::Repo {
                repo: r.repo.clone(),
                rel: path[r.prefix().len()..].to_vec(),
                base: r.prefix().to_vec(),
                route: Some((*r).clone()),
            };
        }
        if let Some(first) = path.first()
            && self.unrouted.contains(first)
        {
            return Hit::Repo {
                repo: first.clone(),
                rel: path[1..].to_vec(),
                base: vec![first.clone()],
                route: None,
            };
        }
        if path.is_empty() {
            let mut here: Vec<(String, String)> = on_host
                .iter()
                .filter_map(|r| r.prefix().first().map(|p| (p.clone(), r.repo.clone())))
                .collect();
            here.sort();
            here.dedup();
            // Not one whose every path an address of the host takes.
            let unrouted = self
                .unrouted
                .iter()
                .filter(|u| !on_host.iter().any(|r| r.prefix() == [u.as_str()]))
                .map(|u| (u.clone(), u.clone()))
                .collect();
            return Hit::Index(Listing { here, unrouted });
        }
        // Inside a host's shared prefix (mirror.example.org/ubuntu-x/...):
        // a listing of what lies below, if anything.
        let below: Vec<(String, String)> = on_host
            .iter()
            .filter(|r| r.prefix().len() > path.len() && r.prefix()[..path.len()] == path[..])
            .map(|r| (r.prefix()[path.len()].clone(), r.repo.clone()))
            .collect();
        if !below.is_empty() {
            return Hit::Index(Listing {
                here: below,
                unrouted: Vec::new(),
            });
        }
        Hit::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(routes: &[(&str, &str)], unrouted: &[&str]) -> Table {
        let mut t = Table::default();
        for (u, r) in routes {
            t.routes.push(ServedAt::parse(u, r).unwrap());
        }
        t.unrouted = unrouted.iter().map(|s| s.to_string()).collect();
        t
    }

    fn p(s: &str) -> Vec<String> {
        s.split('/')
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    }

    fn repo(h: Hit) -> (String, Vec<String>) {
        match h {
            Hit::Repo { repo, rel, .. } => (repo, rel),
            h => panic!("{h:?}"),
        }
    }

    /// A repository's first address, and the hosts it has one on (a
    /// host without a port is that host on every port).
    #[test]
    fn a_repositorys_first_address_and_hosts() {
        let tab = t(
            &[
                ("https://files.acme.test/", "docs"),
                ("http://mirror.acme.test:8080/docs/", "docs"),
                ("https://files.acme.test/js/", "js"),
            ],
            &["plain"],
        );
        assert_eq!(tab.first_of("docs").unwrap().host, "files.acme.test");
        assert!(tab.first_of("plain").is_none());
        assert!(tab.serves_on("docs", "FILES.acme.test:8443"));
        assert!(tab.serves_on("docs", "mirror.acme.test:8080"));
        assert!(!tab.serves_on("docs", "mirror.acme.test:8081"));
        assert!(!tab.serves_on("plain", "files.acme.test"));
        assert!(!tab.serves_on("js", "mirror.acme.test:8080"));
    }

    #[test]
    fn hosts_prefixes_ports_and_fallback() {
        let tab = t(
            &[
                ("https://ppa.example.org/", "ppa"),
                ("https://mirror.example.org/ubuntu/", "ubuntu"),
                ("https://mirror.example.org/ubuntu/ports/", "ports"),
                ("https://mirror.example.org/debian", "debian"),
                ("http://10.0.0.8:18082/", "ported"),
            ],
            &["scratch"],
        );
        assert_eq!(
            repo(tab.route("ppa.example.org", &p("dists/noble/InRelease"))),
            ("ppa".into(), p("dists/noble/InRelease"))
        );
        assert_eq!(repo(tab.route("PPA.example.org:443", &p("x"))).0, "ppa");
        assert_eq!(
            repo(tab.route("mirror.example.org", &p("ubuntu/dists/x"))).0,
            "ubuntu"
        );
        assert_eq!(
            repo(tab.route("mirror.example.org", &p("ubuntu/ports/dists/x"))),
            ("ports".into(), p("dists/x"))
        );
        assert_eq!(repo(tab.route("10.0.0.8:18082", &p("pool/a"))).0, "ported");
        // A route with a port does not match another port.
        assert_eq!(tab.route("10.0.0.8:9999", &p("pool/a")), Hit::None);
        // Unrouted repositories at /<name>/ on any host.
        assert_eq!(
            repo(tab.route("anything", &p("scratch/a/b"))),
            ("scratch".into(), p("a/b"))
        );
        // The root of a shared host lists its repositories, and those
        // without an address, which it lists to who reads none of them.
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            tab.route("mirror.example.org", &[]),
            Hit::Index(Listing {
                here: vec![
                    pair("debian", "debian"),
                    pair("ubuntu", "ports"),
                    pair("ubuntu", "ubuntu"),
                ],
                unrouted: vec![pair("scratch", "scratch")],
            })
        );
        assert_eq!(
            tab.route("unknown.example.org", &[]),
            Hit::Index(Listing {
                here: Vec::new(),
                unrouted: vec![pair("scratch", "scratch")],
            })
        );
        // Not one whose every path an address of the host takes.
        let shadowed = t(
            &[("https://h.example.org/scratch/", "other")],
            &["scratch", "tmp"],
        );
        assert_eq!(
            shadowed.route("h.example.org", &[]),
            Hit::Index(Listing {
                here: vec![pair("scratch", "other")],
                unrouted: vec![pair("tmp", "tmp")],
            })
        );
        assert_eq!(tab.route("mirror.example.org", &p("nothing")), Hit::None);
        assert_eq!(
            tab.taken("https://mirror.example.org/debian/", "x"),
            Some("debian".into())
        );
        assert_eq!(
            tab.taken("https://mirror.example.org/debian/", "debian"),
            None
        );
    }

    /// Discovery asks a host's Terraform registries, the shortest path
    /// first, then those without addresses, by name; no other format.
    #[test]
    fn terraform_registries_in_discovery_order() {
        let mut tab = t(
            &[
                ("https://tf.example.org/z/long/", "long"),
                ("https://tf.example.org/short/", "short"),
                ("https://other.example.org/", "elsewhere"),
                ("https://tf.example.org/", "files"),
            ],
            &["tfb", "tfa", "scratch"],
        );
        for r in ["long", "short", "elsewhere", "tfa", "tfb"] {
            tab.terraform.insert(r.to_string());
        }
        let pairs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        assert_eq!(
            tab.terraform_registries("TF.example.org:443"),
            pairs(&[
                ("short", "/short/"),
                ("long", "/z/long/"),
                ("tfa", "/tfa/"),
                ("tfb", "/tfb/")
            ])
        );
        assert_eq!(
            tab.terraform_registries("unknown.example.org"),
            pairs(&[("tfa", "/tfa/"), ("tfb", "/tfb/")])
        );
        assert_eq!(
            tab.terraform_registries("other.example.org"),
            pairs(&[("elsewhere", "/"), ("tfa", "/tfa/"), ("tfb", "/tfb/")])
        );
    }

    /// A repository's own address is parsed as one: its normal form
    /// (the host's case, a default port, the final `/`), and what an
    /// address may not be is refused, a password without being quoted.
    #[test]
    fn addr_setting_served_at() {
        let at = ServedAt::parse("HTTPS://PPA.Example.org:443/a/b", "ppa").unwrap();
        assert_eq!(
            (
                at.scheme(),
                at.host.as_str(),
                at.prefix(),
                at.url().as_str()
            ),
            (
                "https",
                "ppa.example.org",
                &["a".to_string(), "b".to_string()][..],
                "https://ppa.example.org/a/b/"
            )
        );
        let at = ServedAt::parse("http://10.0.0.8:18082", "ported").unwrap();
        assert_eq!(
            (at.host.as_str(), at.url().as_str()),
            ("10.0.0.8:18082", "http://10.0.0.8:18082/")
        );
        let at = ServedAt::parse("http://[::1]:8080/x/", "v6").unwrap();
        assert_eq!(at.host, "[::1]:8080");
        assert!(at.names_port());
        let at = ServedAt::parse("http://[::1]/x/", "v6").unwrap();
        assert_eq!(at.host, "[::1]");
        assert!(!at.names_port());
        // Its path is matched as requests' are read, %-decoded, and
        // written as the address has it.
        let at = ServedAt::parse("http://h.example.org/a%20b/%C3%A4", "sp").unwrap();
        assert_eq!(at.prefix(), ["a b", "ä"]);
        assert_eq!(at.url(), "http://h.example.org/a%20b/%C3%A4/");
        let tab = t(&[("http://h.example.org/a%20b/", "sp")], &[]);
        assert_eq!(
            repo(tab.route("h.example.org", &["a b".into(), "x".into()])),
            ("sp".into(), p("x"))
        );
        // A default port written is none: the address is on every port
        // of its host, as one without is.
        let tab = t(&[("https://h.example.org:443/x/", "x")], &[]);
        assert_eq!(repo(tab.route("h.example.org", &p("x/a"))).0, "x");
        assert_eq!(repo(tab.route("h.example.org:8443", &p("x/a"))).0, "x");
        assert_eq!(tab.taken("HTTPS://H.example.org/x", "y"), Some("x".into()));
        for u in [
            "ppa.example.org",
            "ftp://x/",
            "https:///x",
            "https://h/a/../b",
            "https://h/@x/",
            "https://h/?q",
        ] {
            assert!(ServedAt::parse(u, "r").is_err(), "{u}");
        }
        for u in [
            "https://user:secret@h/",
            "https://user:se#cret@h/",
            "ftp://user:secret@h/",
            "http:///user:secret@h/",
            "http:/user:secret@h/",
            "user:secret@ghcr.io/x://y",
        ] {
            let e = ServedAt::parse(u, "r").unwrap_err().to_string();
            assert!(!e.contains("secret"), "{e}");
        }
    }
}
