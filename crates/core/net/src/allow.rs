// SPDX-License-Identifier: AGPL-3.0-only

//! The server's `upstream_allow`: host names and networks every fetch
//! may reach, whoever set the address.

use std::fmt;
use std::net::IpAddr;

/// What `upstream_allow` lists: host names (`mirror.lan`, or
/// `*.corp.example` for the names under it), networks
/// (`10.20.0.0/16`) and single addresses (`10.20.0.5`).
///
/// A listed name is fetched from at internal reach (the loopback and
/// private networks), wherever it resolves. A listed network is reached
/// whoever set the address, a reserved range too. The unspecified
/// address never is, and a cloud metadata service only when its own
/// address is listed (`169.254.169.254`, or as a `/32`): a network
/// around it (`169.254.0.0/16`) does not open it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allow {
    /// Exact names, without a final dot.
    names: Vec<String>,
    /// `*.suffix` rules, kept as `.suffix`.
    suffixes: Vec<String>,
    /// Networks: an address with its host bits clear, and the length
    /// of its prefix.
    nets: Vec<(IpAddr, u8)>,
}

/// An item `upstream_allow` cannot take.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{item:?} in upstream_allow: {why}")]
pub struct AllowError {
    item: String,
    why: &'static str,
}

impl Allow {
    /// Reads the items of `upstream_allow`; empty ones are skipped.
    pub fn parse<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Allow, AllowError> {
        let mut a = Allow::default();
        for raw in items {
            let item = raw.trim();
            if item.is_empty() {
                continue;
            }
            let err = |why| AllowError {
                item: item.to_string(),
                why,
            };
            if let Some((ip, len)) = item.split_once('/') {
                let ip: IpAddr = ip.parse().map_err(|_| err(NET))?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                let len: u8 = len
                    .parse()
                    .ok()
                    .filter(|l| *l <= max && !len.starts_with('+'))
                    .ok_or(err(NET))?;
                if masked(ip, len) != ip {
                    return Err(err("the address has bits set past the prefix"));
                }
                a.nets.push((ip, len));
            } else if let Ok(ip) = item.parse::<IpAddr>() {
                let len = if ip.is_ipv4() { 32 } else { 128 };
                a.nets.push((ip, len));
            } else if let Some(rest) = item.strip_prefix("*.") {
                let n = name(rest).ok_or(err(NAME))?;
                a.suffixes.push(format!(".{n}"));
            } else {
                a.names.push(name(item).ok_or(err(NAME))?);
            }
        }
        Ok(a)
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.suffixes.is_empty() && self.nets.is_empty()
    }

    /// The items in their normal form: the names, the `*.` rules, then
    /// the networks (a single address without its prefix). Read again,
    /// they are the same list.
    pub fn items(&self) -> Vec<String> {
        let names = self.names.iter().cloned();
        let suffixes = self.suffixes.iter().map(|s| format!("*{s}"));
        let nets = self.nets.iter().map(|(ip, len)| {
            if u32::from(*len) == width(*ip) {
                ip.to_string()
            } else {
                format!("{ip}/{len}")
            }
        });
        names.chain(suffixes).chain(nets).collect()
    }

    /// Whether `name` is listed, by itself or under a `*.` rule.
    pub(crate) fn names(&self, name: &str) -> bool {
        let n = bare(name);
        self.names.iter().any(|x| x.eq_ignore_ascii_case(n))
            || self.suffixes.iter().any(|s| {
                n.len() > s.len()
                    && n.is_char_boundary(n.len() - s.len())
                    && n[n.len() - s.len()..].eq_ignore_ascii_case(s)
            })
    }

    /// Whether a listed network holds `ip`.
    pub(crate) fn covers(&self, ip: IpAddr) -> bool {
        self.nets
            .iter()
            .any(|(net, len)| net.is_ipv4() == ip.is_ipv4() && masked(ip, *len) == *net)
    }

    /// Whether `ip` is listed as a single address.
    pub(crate) fn lists(&self, ip: IpAddr) -> bool {
        self.nets
            .iter()
            .any(|(net, len)| *net == ip && u32::from(*len) == width(ip))
    }
}

impl fmt::Display for Allow {
    /// The items in their normal form, separated by `, `.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.items().join(", "))
    }
}

const NET: &str = "a network is an address, a '/' and the length of its prefix";
const NAME: &str = "a name is a host name, or '*.' and the name the hosts are under";

/// A host name as the URL parser reads it (lowercase, IDNA), without a
/// final dot, if it is one.
fn name(raw: &str) -> Option<String> {
    match url::Host::parse(raw).ok()? {
        url::Host::Domain(d) => {
            let d = bare(&d).to_string();
            let ok = !d.is_empty()
                && d.split('.').all(|l| {
                    !l.is_empty()
                        && l.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                        })
                });
            ok.then_some(d)
        }
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
    }
}

/// `name` without its final dot.
pub(crate) fn bare(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

fn width(ip: IpAddr) -> u32 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// `ip` with the bits past a prefix of `len` (at most its width)
/// cleared.
fn masked(ip: IpAddr, len: u8) -> IpAddr {
    let len = u32::from(len);
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - len.min(32)).unwrap_or(0);
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - len.min(128)).unwrap_or(0);
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn net_allow_reads_names_networks_and_addresses() {
        let a = Allow::parse([
            "Mirror.LAN.",
            " *.corp.example ",
            "",
            "10.20.0.0/16",
            "fd00:1::/32",
            "192.168.1.5",
            "169.254.169.254/32",
        ])
        .unwrap();
        assert_eq!(
            a.to_string(),
            "mirror.lan, *.corp.example, 10.20.0.0/16, fd00:1::/32, 192.168.1.5, 169.254.169.254"
        );
        assert!(a.names("mirror.lan") && a.names("mirror.lan.") && a.names("MIRROR.lan"));
        assert!(a.names("pkg.corp.example") && a.names("a.b.corp.example."));
        assert!(!a.names("corp.example") && !a.names("xcorp.example"));
        assert!(!a.names("mirror.lan.evil.example") && !a.names("evil-mirror.lan"));
        assert!(a.covers(ip("10.20.255.1")) && !a.covers(ip("10.21.0.1")));
        assert!(a.covers(ip("fd00:1:ffff::1")) && !a.covers(ip("fd00:2::1")));
        assert!(a.lists(ip("192.168.1.5")) && a.lists(ip("169.254.169.254")));
        assert!(
            !a.lists(ip("10.20.0.0")),
            "a network is not a single address"
        );
        assert!(Allow::parse(["0.0.0.0/0"]).unwrap().covers(ip("8.8.8.8")));
        assert!(Allow::parse(Vec::<&str>::new()).unwrap().is_empty());
        // The items read again are the same list.
        let items = a.items();
        assert_eq!(items.len(), 6);
        assert_eq!(Allow::parse(items.iter().map(String::as_str)).unwrap(), a);
        assert!(Allow::default().items().is_empty());
    }

    /// An address is held against the networks of its own family only,
    /// whatever their prefixes.
    #[test]
    fn net_allow_networks_of_the_other_family_hold_nothing() {
        let a = Allow::parse(["fd00:ec2::254", "fd00:1::/48", "::/0", "10.0.0.0/8"]).unwrap();
        for v4 in ["1.2.3.4", "10.0.0.5", "0.0.0.0"] {
            assert_eq!(a.covers(ip(v4)), v4 == "10.0.0.5", "{v4}");
            assert!(!a.lists(ip(v4)), "{v4}");
        }
        let b = Allow::parse(["10.0.0.0/8", "0.0.0.0/0", "192.0.2.1"]).unwrap();
        for v6 in ["::a00:5", "fd00::1", "::"] {
            assert!(!b.covers(ip(v6)), "{v6}");
        }
        assert!(a.covers(ip("fd00:1:0:ffff::1")) && a.covers(ip("2001:db8::1")));
    }

    #[test]
    fn net_allow_refuses_what_it_cannot_read() {
        for bad in [
            "*",
            "*.",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "fd00::/129",
            "host/8",
            "a..b",
            "a b",
            "http://h/",
            "[::1]",
            "u:p@h",
            "h:80",
        ] {
            let e = Allow::parse([bad]).unwrap_err();
            assert!(e.to_string().contains("upstream_allow"), "{bad}: {e}");
        }
    }
}
