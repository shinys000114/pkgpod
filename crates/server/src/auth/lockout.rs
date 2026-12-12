// SPDX-License-Identifier: AGPL-3.0-only

//! Password logins slowed down and locked after failures: the
//! console's, and a password sent in Basic to the API or a serving
//! listener (tokens are not: a token is never guessed).
//!
//! Failures are counted by user and client address, in memory. From the
//! third in a row the answer waits ([`delay`]: 1 s, doubling to 8 s);
//! past ten, logins of that user from that address are locked for
//! [`LOCK_SECS`]: every one is answered 429 with the time left, the
//! right password too. A success clears the count. A name that is no
//! user's is counted and locked the same, in memory alone; an existing
//! user's lock is also a row of `login_locks`, which a restart keeps
//! and `pkgpod admin unlock` removes.
//!
//! The client address is the peer's; behind a proxy the server setting
//! `trusted_proxies` lists, the one that proxy saw (`X-Forwarded-For`).
//! An IPv6 client is its /64, which one host is commonly given whole.
//! Without `trusted_proxies` it is none: a user's failures are counted
//! and locked from every address at once. The management listener's
//! limit of requests at once per client address
//! ([`crate::ops::limit::PER_ADDRESS`]) takes the same address, and is
//! off without one.
//!
//! The counts held are bounded (`MAX_COUNTS`): past it, the idle go,
//! then a quarter: names that are no user's first, locked or not, then
//! users' (whose locks are rows too), each oldest first, locks last. A
//! guesser who floods new names takes out its own kind's counts, not an
//! existing user's; an unknown name's lock may go early then. A typed
//! name that no user may have (`#`, a space, too long:
//! [`crate::auth::check_user_name`]) is counted under one name for them
//! all ([`NOT_A_NAME`]), never its own.
//!
//! Lane x (P10d): wrong second-step codes are counted apart from
//! passwords, by the same rules, in counts of their own that no typed
//! name reaches: by user and client address, and by user from every
//! address, so that more than ten for a user lock that user's code step
//! wherever it is asked from (a code's six digits leave no room for a
//! budget per address). The count of every address is never pushed out
//! by others: there is one per user at most, and only a right password
//! reaches it.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;

use crate::{App, Error, Result};

/// Failures in a row from which the answer waits.
const DELAYED_FROM: u32 = 3;
/// The longest an answer waits, in seconds.
const MAX_DELAY: u64 = 8;
/// Failures in a row past which logins are locked.
const LOCKED_AFTER: u32 = 10;
/// How long a lock lasts, in seconds.
pub const LOCK_SECS: i64 = 15 * 60;
/// A count with no failure for this long starts again.
const IDLE_SECS: i64 = LOCK_SECS;
/// The most counts held; past it, the idle go, then a quarter of them:
/// names that are no user's first, then users', each oldest first,
/// locks last.
const MAX_COUNTS: usize = 16384;
/// The name a count keeps of a typed name no user may have: one for
/// them all (no user's name holds a space or parentheses).
pub(crate) const NOT_A_NAME: &str = "(not a user name)";

/// Why a login was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Wrong: answered once this has passed.
    Wrong(Duration),
    /// Locked for this many seconds more.
    Locked(u64),
    /// The password was right, and its user signs in in two steps: a
    /// second is asked where one is not (HTTP Basic: a token is).
    SecondFactor,
    /// The password was right, and its user must turn two-step sign-in
    /// on first (the server's `two_factor`).
    Enroll,
}

impl From<Refused> for Error {
    fn from(r: Refused) -> Error {
        match r {
            Refused::Wrong(d) => Error::LoginFailed(d),
            Refused::Locked(s) => Error::LoginLocked(s),
            Refused::SecondFactor | Refused::Enroll => Error::TokenRequired,
        }
    }
}

/// How long the answer to the `n`th failure in a row waits.
pub fn delay(n: u32) -> Duration {
    if n < DELAYED_FROM {
        return Duration::ZERO;
    }
    let s = 1u64
        .checked_shl(n - DELAYED_FROM)
        .unwrap_or(MAX_DELAY)
        .min(MAX_DELAY);
    Duration::from_secs(s)
}

/// `e` once the wait a failed login asks for has passed: a refused
/// password's (or second step's) answer waits on the async threads,
/// holding nothing.
pub async fn after_delay(e: Error) -> Error {
    if let Error::LoginFailed(d) | Error::SecondFactor(d) = e
        && !d.is_zero()
    {
        tokio::time::sleep(d).await;
    }
    e
}

/// The networks `trusted_proxies` lists: an address with its host bits
/// clear, and the length of its prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nets(Vec<(IpAddr, u8)>);

impl Nets {
    /// Reads networks (`10.0.0.0/8`) and addresses (`127.0.0.1`, as a
    /// network of one); empty items are skipped.
    pub fn parse<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Nets> {
        let mut out = Vec::new();
        for raw in items {
            let item = raw.trim();
            if item.is_empty() {
                continue;
            }
            let bad = |why: &str| Error::Invalid(format!("{item:?} in trusted_proxies: {why}"));
            let (ip, len) = match item.split_once('/') {
                Some((ip, len)) => {
                    let ip: IpAddr = ip.parse().map_err(|_| bad(NET))?;
                    let len: u8 = len
                        .parse()
                        .ok()
                        .filter(|l| u32::from(*l) <= width(ip) && !len.starts_with('+'))
                        .ok_or_else(|| bad(NET))?;
                    (ip, len)
                }
                None => {
                    let ip: IpAddr = item.parse().map_err(|_| bad(NET))?;
                    (ip, width(ip) as u8)
                }
            };
            // An IPv4 address written as IPv6 is the IPv4 one, as a
            // peer's is ([`Nets::holds`]).
            let (ip, len) = match ip.to_canonical() {
                v4 @ IpAddr::V4(_) if ip.is_ipv6() && len >= 96 => (v4, len - 96),
                _ => (ip, len),
            };
            if masked(ip, len) != ip {
                return Err(bad("the address has bits set past the prefix"));
            }
            out.push((ip, len));
        }
        Ok(Nets(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The items in their normal form (an address alone without its
    /// prefix).
    pub fn items(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|(ip, len)| {
                if u32::from(*len) == width(*ip) {
                    ip.to_string()
                } else {
                    format!("{ip}/{len}")
                }
            })
            .collect()
    }

    /// Whether a network listed holds `ip`.
    pub fn holds(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0
            .iter()
            .any(|(net, len)| net.is_ipv4() == ip.is_ipv4() && masked(ip, *len) == *net)
    }
}

impl fmt::Display for Nets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.items().join(", "))
    }
}

const NET: &str = "a network is an address, a '/' and the length of its prefix";

fn width(ip: IpAddr) -> u32 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// `ip` with the bits past a prefix of `len` cleared.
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

/// `items` as `trusted_proxies` is stored (the reverse proxies whose
/// `X-Forwarded-For` says who a client is, as networks and addresses):
/// their normal form, separated by `, `; None for no item (the setting
/// is cleared).
pub fn check_trusted<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Option<String>> {
    let n = Nets::parse(items)?;
    Ok((!n.is_empty()).then(|| n.to_string()))
}

/// The peer address of a request, as the listener gave it (none where
/// no listener did: a test's request).
pub fn peer_of(ext: &axum::http::Extensions) -> Option<IpAddr> {
    ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

/// One hop of `X-Forwarded-For`: an address, perhaps with a port.
fn hop(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .map(|ip| ip.to_canonical())
}

/// The client address failed logins are counted by, and the management
/// listener's requests at once are limited by
/// ([`crate::ops::limit::PER_ADDRESS`]): none without `trusted`
/// proxies; else the peer's, or, from a trusted proxy, the last hop of
/// `X-Forwarded-For` that is not one (the first are the client's to
/// write). An IPv6 address is its /64 (`2001:db8::/64`): one host is
/// commonly given a /64 whole, and would otherwise have as many counts
/// (and places) as it takes addresses.
pub fn client_addr(trusted: &Nets, peer: Option<IpAddr>, h: &HeaderMap) -> String {
    if trusted.is_empty() {
        return String::new();
    }
    let Some(mut ip) = peer.map(|p| p.to_canonical()) else {
        return String::new();
    };
    if trusted.holds(ip) {
        let hops: Vec<&str> = h
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .collect();
        for h in hops.iter().rev() {
            // One that is no address ends the hops told by trusted
            // proxies: the one that told it is the client.
            let Some(a) = hop(h) else { break };
            ip = a;
            if !trusted.holds(a) {
                break;
            }
        }
    }
    match ip {
        IpAddr::V6(_) => format!("{}/64", masked(ip, 64)),
        IpAddr::V4(_) => ip.to_string(),
    }
}

/// A request that came with `X-Forwarded-For` from a peer the setting
/// `trusted_proxies` does not list (none listed when it is unset): its
/// header was not taken, so the client address of a login through a
/// reverse proxy was the proxy's, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forwarded {
    /// The peer (none where no listener gave one).
    pub peer: Option<IpAddr>,
    /// When (Unix seconds).
    pub time: i64,
}

/// The client address of a request with a password ([`client_addr`]) to
/// `app`; one whose `X-Forwarded-For` was not taken is kept as the last
/// such ([`forwarded`]).
pub fn client_of(app: &App, peer: Option<IpAddr>, h: &HeaderMap) -> String {
    let trusted = app.auth.trusted_proxies();
    if h.contains_key("x-forwarded-for") && !peer.is_some_and(|p| trusted.holds(p)) {
        let seen = Forwarded {
            peer: peer.map(|p| p.to_canonical()),
            time: pkgpod_base::now(),
        };
        *app.auth
            .counts
            .fwd
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(seen);
    }
    client_addr(&trusted, peer, h)
}

/// The last request with a password whose `X-Forwarded-For` was not
/// taken ([`client_of`]), since the server started.
pub fn forwarded(app: &App) -> Option<Forwarded> {
    *app.auth
        .counts
        .fwd
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The client address of a request ([`client_of`]), for a handler that
/// checks a password.
pub struct ClientAddr(pub String);

impl FromRequestParts<Arc<App>> for ClientAddr {
    type Rejection = Infallible;

    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self, Infallible> {
        Ok(ClientAddr(client_of(
            app,
            peer_of(&p.extensions),
            &p.headers,
        )))
    }
}

/// Whose failed logins a count is: a user name and a client address.
pub(crate) type Key = (String, String);

/// The key of `name`'s logins from `addr`: a name that no user may
/// have is [`NOT_A_NAME`], so that none is a user's code key or says
/// whose codes fail.
pub(crate) fn key(name: &str, addr: &str) -> Key {
    let name = if super::check_user_name(name).is_ok() {
        name
    } else {
        NOT_A_NAME
    };
    (name.to_string(), addr.to_string())
}

/// What a user's second steps (codes) are counted by from `addr`: apart
/// from their passwords ([`Counts::codes`]), by the same rules.
pub(crate) fn code_key(name: &str, addr: &str) -> Key {
    let (name, addr) = key(name, addr);
    (format!("{name}{CODE_SUFFIX}"), addr)
}

/// The keys a user's wrong code from `addr` is counted under: the
/// user's from every address first, then from `addr` (one key without
/// an address: they are the same).
pub(crate) fn code_keys(name: &str, addr: &str) -> Vec<Key> {
    let mut keys = vec![code_key(name, "")];
    if !addr.is_empty() {
        keys.push(code_key(name, addr));
    }
    keys
}

/// What [`code_key`] adds to a user's name (no user's name holds '#').
pub(crate) const CODE_SUFFIX: &str = "#2fa";

/// Failed logins in a row of one key.
struct Count {
    failures: u32,
    /// When the last was.
    last: i64,
    /// Locked until then (0: not locked).
    until: i64,
    /// A `login_locks` row says the lock too (an existing user's,
    /// written): one gone says it was lifted.
    row: bool,
    /// The name is an existing user's: its count goes after those of
    /// names that are not when counts are many.
    user: bool,
}

/// Failed logins counted: passwords' and second steps' apart; and the
/// last request whose `X-Forwarded-For` was not taken ([`client_of`]).
pub(crate) struct Counts {
    pw: Tally,
    codes: Tally,
    fwd: Mutex<Option<Forwarded>>,
}

impl Default for Counts {
    fn default() -> Counts {
        Counts {
            pw: Tally::default(),
            codes: Tally {
                keep_every: true,
                ..Tally::default()
            },
            fwd: Mutex::new(None),
        }
    }
}

impl Counts {
    /// Wrong second-step codes' counts ([`code_keys`]).
    pub(crate) fn codes(&self) -> &Tally {
        &self.codes
    }

    /// Passwords' lock on `key` ([`Tally::held`]).
    pub(crate) fn held(&self, key: &Key, now: i64) -> Option<(i64, bool)> {
        self.pw.held(key, now)
    }

    /// A password's failure counted ([`Tally::failed`]).
    pub(crate) fn failed(&self, key: &Key, now: i64, user: bool) -> (u32, Option<(i64, bool)>) {
        self.pw.failed(key, now, user)
    }

    /// Notes that a row says `key`'s lock until `until`: a code key's
    /// (only they end with [`CODE_SUFFIX`]: a typed name with `#` is
    /// [`NOT_A_NAME`]) or a password's.
    pub(crate) fn written(&self, key: &Key, until: i64) {
        if key.0.ends_with(CODE_SUFFIX) {
            self.codes.written(key, until)
        } else {
            self.pw.written(key, until)
        }
    }

    /// Clears a password's count of `key`.
    pub(crate) fn clear(&self, key: &Key) {
        self.pw.clear(key)
    }

    /// Clears every count of `user`, its codes' too; returns the
    /// addresses of the locks it held at `now`.
    pub(crate) fn clear_user(&self, user: &str, now: i64) -> Vec<String> {
        let mut locked = self.pw.clear_user(user, now);
        locked.extend(self.codes.clear_user(user, now));
        locked
    }
}

/// Failed logins of one kind counted, by key.
#[derive(Default)]
pub(crate) struct Tally {
    map: Mutex<HashMap<Key, Count>>,
    /// Counts of every address (an empty one) are never pushed out by
    /// others: second steps', one per user.
    keep_every: bool,
}

impl Tally {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Count>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The lock on `key` at `now`: until when, and whether a row says
    /// it too. A count whose lock ended, or idle for [`IDLE_SECS`],
    /// starts again.
    pub(crate) fn held(&self, key: &Key, now: i64) -> Option<(i64, bool)> {
        let mut m = self.map();
        let c = m.get(key)?;
        if c.until > now {
            return Some((c.until, c.row));
        }
        if c.until != 0 || c.last <= now - IDLE_SECS {
            m.remove(key);
        }
        None
    }

    /// Counts a failure of `key` at `now`, its name an existing user's
    /// or not (`user`): the failures in a row, and the lock on it, if
    /// any, with whether this failure started it.
    pub(crate) fn failed(&self, key: &Key, now: i64, user: bool) -> (u32, Option<(i64, bool)>) {
        let mut m = self.map();
        if m.len() >= MAX_COUNTS && !m.contains_key(key) {
            m.retain(|_, c| c.until > now || c.last > now - IDLE_SECS);
            if m.len() >= MAX_COUNTS {
                // A quarter goes: names that are no user's first, locked
                // or not (a flood may lock each), then users', each the
                // oldest first, locks last. As many go whatever their
                // times (a flood within one second has them all alike).
                let keep_every = self.keep_every;
                let mut order: Vec<((bool, bool, i64), Key)> = m
                    .iter()
                    .filter(|(k, _)| !(keep_every && k.1.is_empty()))
                    .map(|(k, c)| ((c.user, c.until > now, c.last), k.clone()))
                    .collect();
                order.sort_unstable();
                for (_, k) in order.into_iter().take(MAX_COUNTS / 4) {
                    m.remove(&k);
                }
            }
        }
        let c = m.entry(key.clone()).or_insert(Count {
            failures: 0,
            last: now,
            until: 0,
            row: false,
            user,
        });
        c.user = user;
        if (c.until != 0 && c.until <= now) || c.last <= now - IDLE_SECS {
            (c.failures, c.until, c.row) = (0, 0, false);
        }
        c.failures += 1;
        c.last = now;
        if c.until > now {
            return (c.failures, Some((c.until, false)));
        }
        if c.failures > LOCKED_AFTER {
            (c.until, c.row) = (now + LOCK_SECS, false);
            return (c.failures, Some((c.until, true)));
        }
        (c.failures, None)
    }

    /// Notes that a row says `key`'s lock until `until`.
    pub(crate) fn written(&self, key: &Key, until: i64) {
        if let Some(c) = self.map().get_mut(key)
            && c.until == until
        {
            c.row = true;
        }
    }

    /// Clears `key`'s count: a success, or a lock lifted.
    pub(crate) fn clear(&self, key: &Key) {
        self.map().remove(key);
    }

    /// Clears every count of `user`; returns the addresses of the locks
    /// it held at `now`.
    pub(crate) fn clear_user(&self, user: &str, now: i64) -> Vec<String> {
        let mut locked = Vec::new();
        self.map().retain(|(u, addr), c| {
            if u != user && u.strip_suffix(CODE_SUFFIX) != Some(user) {
                return true;
            }
            if c.until > now {
                locked.push(addr.clone());
            }
            false
        });
        locked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn login_lock_delays_double_to_eight_seconds() {
        let d: Vec<u64> = (1..=12).map(|n| delay(n).as_secs()).collect();
        assert_eq!(d, [0, 0, 1, 2, 4, 8, 8, 8, 8, 8, 8, 8]);
        assert_eq!(delay(u32::MAX), Duration::from_secs(8));
    }

    #[test]
    fn login_lock_trusted_proxies_read_networks_and_addresses() {
        let n = Nets::parse([
            " 127.0.0.1 ",
            "",
            "10.0.0.0/8",
            "fd00::/8",
            "::ffff:192.0.2.1",
            "::ffff:192.168.0.0/112",
        ])
        .unwrap();
        let normal = "127.0.0.1, 10.0.0.0/8, fd00::/8, 192.0.2.1, 192.168.0.0/16";
        assert_eq!(n.to_string(), normal);
        assert!(n.holds(ip("10.1.2.3")) && n.holds(ip("::ffff:10.1.2.3")));
        assert!(n.holds(ip("fd12::1")) && !n.holds(ip("fe80::1")));
        assert!(!n.holds(ip("11.0.0.1")) && !n.holds(ip("127.0.0.2")));
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "proxy.lan",
            "10.0.0.0/",
        ] {
            assert!(Nets::parse([bad]).is_err(), "{bad}");
        }
        assert_eq!(check_trusted([" ", ""]).unwrap(), None);
    }

    #[test]
    fn login_lock_client_is_the_last_hop_not_a_trusted_proxy() {
        let trusted = Nets::parse(["127.0.0.1", "10.0.0.0/8"]).unwrap();
        let xff = |v: &[&str]| {
            let mut h = HeaderMap::new();
            for x in v {
                h.append("x-forwarded-for", x.parse().unwrap());
            }
            h
        };
        let lo = Some(ip("127.0.0.1"));
        let at = |peer, h: &HeaderMap| client_addr(&trusted, peer, h);
        // The client writes the first hops: the last not trusted is it.
        let h = xff(&["198.51.100.7, 203.0.113.9", "10.1.1.1"]);
        assert_eq!(at(lo, &h), "203.0.113.9");
        // No hop but trusted ones: the first that says.
        assert_eq!(at(lo, &xff(&["10.2.2.2"])), "10.2.2.2");
        // Words where an address goes: the proxy that passed them on.
        assert_eq!(at(lo, &xff(&["nonsense, 10.2.2.2"])), "10.2.2.2");
        // An IPv6 client is its /64.
        assert_eq!(at(lo, &xff(&["[2001:db8::5]:443"])), "2001:db8::/64");
        // From a peer not trusted, its own address, whatever it says.
        let peer = Some(ip("::ffff:192.0.2.4"));
        assert_eq!(at(peer, &xff(&["10.2.2.2"])), "192.0.2.4");
        assert_eq!(at(lo, &HeaderMap::new()), "127.0.0.1");
        // Without trusted proxies (or a peer): none.
        assert_eq!(client_addr(&Nets::default(), lo, &h), "");
        assert_eq!(at(None, &h), "");
    }

    /// An IPv6 client is counted by its /64: the addresses of one are
    /// one client, another /64's another; IPv4 is counted as it is.
    #[test]
    fn login_lock_ipv6_clients_are_counted_by_their_64() {
        let trusted = Nets::parse(["::1"]).unwrap();
        let none = HeaderMap::new();
        let at = |peer: &str| client_addr(&trusted, Some(ip(peer)), &none);
        let one = at("2001:db8:1:2:aaaa::1");
        assert_eq!(one, "2001:db8:1:2::/64");
        assert_eq!(at("2001:db8:1:2:ffff:ffff:ffff:ffff"), one);
        assert_eq!(at("2001:db8:1:3::1"), "2001:db8:1:3::/64");
        assert_eq!(at("::ffff:192.0.2.4"), "192.0.2.4");
        assert_eq!(at("192.0.2.5"), "192.0.2.5");
        // Eleven wrong passwords from addresses of one /64 lock it.
        let c = Counts::default();
        let t = 1_000_000;
        let mut last = (0, None);
        for i in 0..11u32 {
            let k = key("dev", &at(&format!("2001:db8:1:2::{i:x}")));
            last = c.failed(&k, t, true);
        }
        assert_eq!(last, (11, Some((t + LOCK_SECS, true))));
        let k = key("dev", &at("2001:db8:1:2:9999::1"));
        assert!(c.held(&k, t).is_some());
        assert!(c.held(&key("dev", &at("2001:db8:1:3::1")), t).is_none());
    }

    #[test]
    fn login_lock_counts_lock_and_start_again() {
        let c = Counts::default();
        let k = key("dev", "");
        let t = 1_000_000;
        for n in 1..=10 {
            assert_eq!(c.failed(&k, t, true), (n, None));
        }
        assert_eq!(c.held(&k, t), None);
        let until = t + LOCK_SECS;
        assert_eq!(c.failed(&k, t, true), (11, Some((until, true))));
        assert_eq!(c.failed(&k, t + 1, true), (12, Some((until, false))));
        assert_eq!(c.held(&k, t + 1), Some((until, false)));
        c.written(&k, until);
        assert_eq!(c.held(&k, until - 1), Some((until, true)));
        // Ended, the count starts again.
        assert_eq!(c.held(&k, until), None);
        assert_eq!(c.failed(&k, until, true), (1, None));
        // Idle as long, too; a success clears it.
        assert_eq!(c.failed(&k, until + IDLE_SECS, true), (1, None));
        c.clear(&k);
        assert_eq!(c.failed(&k, until + IDLE_SECS, true), (1, None));
        // Another address is another count; a user's go together.
        let other = key("dev", "192.0.2.1");
        for _ in 0..11 {
            c.failed(&other, t, true);
        }
        assert_eq!(c.clear_user("dev", t), ["192.0.2.1"]);
        assert_eq!(c.held(&other, t), None);
    }

    #[test]
    fn login_lock_counts_are_bounded() {
        let c = Counts::default();
        let t = 1_000_000;
        for i in 0..MAX_COUNTS {
            c.failed(&key(&format!("u{i}"), ""), t + i as i64, true);
        }
        let locked = key("u0", "");
        for _ in 0..11 {
            c.failed(&locked, t, true);
        }
        c.failed(&key("one-more", ""), t + 20, true);
        let left = c.pw.map().len();
        assert!(left <= MAX_COUNTS * 3 / 4 + 1, "{left}");
        assert!(c.held(&locked, t + 20).is_some(), "a lock stays");
    }

    /// Counts made at one second fill the memory too: a quarter goes
    /// all the same, and it stays bounded.
    #[test]
    fn login_lock_counts_of_one_second_are_bounded() {
        let c = Counts::default();
        let t = 1_000_000;
        for i in 0..MAX_COUNTS + MAX_COUNTS / 2 {
            c.failed(&key(&format!("x{i}"), "192.0.2.1"), t, false);
            assert!(c.pw.map().len() <= MAX_COUNTS, "{i}");
        }
    }

    /// A guesser stopped short of a user's lock floods the memory with
    /// names that are no user's: those counts go, not the user's, which
    /// locks at its next failures as if nothing came between.
    #[test]
    fn login_lock_counts_of_unknown_names_go_first() {
        let c = Counts::default();
        let t = 1_000_000;
        let dev = key("dev", "192.0.2.1");
        for n in 1..=9 {
            assert_eq!(c.failed(&dev, t, true), (n, None));
        }
        for i in 0..2 * MAX_COUNTS {
            let k = key(&format!("x{i}"), "192.0.2.1");
            c.failed(&k, t + 1 + (i % 7) as i64, false);
            assert!(c.pw.map().len() <= MAX_COUNTS, "{i}");
        }
        assert_eq!(c.failed(&dev, t + 10, true), (10, None));
        let until = t + 11 + LOCK_SECS;
        assert_eq!(c.failed(&dev, t + 11, true), (11, Some((until, true))));
    }

    /// Lane x (P10d): a user's count of wrong codes from every address
    /// is never pushed out by counts of addresses, however many come
    /// after it: its eleventh failure locks.
    #[test]
    fn login_lock_a_user_s_codes_of_every_address_stay() {
        let c = Counts::default();
        let codes = c.codes();
        let t = 1_000_000;
        let every = code_key("dev", "");
        assert_eq!(code_keys("dev", ""), std::slice::from_ref(&every));
        for n in 1..=10 {
            assert_eq!(codes.failed(&every, t, true), (n, None));
        }
        for i in 0..2 * MAX_COUNTS {
            let k = code_key("dev", &format!("2001:db8:{i:x}::/64"));
            for _ in 0..2 {
                codes.failed(&k, t + 1, true);
            }
            assert!(codes.map().len() <= MAX_COUNTS + 1, "{i}");
        }
        let until = t + 2 + LOCK_SECS;
        assert_eq!(codes.failed(&every, t + 2, true), (11, Some((until, true))));
        // Apart from passwords': a password's count of dev is not it.
        assert!(c.held(&key("dev", ""), t + 2).is_none());
        c.written(&every, until);
        assert_eq!(codes.held(&every, t + 3), Some((until, true)));
        assert_eq!(c.clear_user("dev", t + 3), [""]);
    }

    /// Lane x (P10d): a typed name no user may have is one key for them
    /// all; a user's name is its own.
    #[test]
    fn login_lock_names_no_user_may_have_share_one_key() {
        for odd in ["dev#2fa", "dev 2fa", "", "-dev", &"x".repeat(65)] {
            assert_eq!(
                key(odd, "192.0.2.1"),
                (NOT_A_NAME.into(), "192.0.2.1".into())
            );
        }
        assert_eq!(key("Dev.Ops@x", ""), ("Dev.Ops@x".into(), String::new()));
        assert_eq!(
            code_keys("dev", "192.0.2.1"),
            [code_key("dev", ""), code_key("dev", "192.0.2.1")]
        );
        assert!(!NOT_A_NAME.ends_with(CODE_SUFFIX));
    }

    /// Names that are no user's, each locked by eleven failures, go
    /// before a user's count that is not locked.
    #[test]
    fn login_lock_counts_of_locked_unknown_names_go_before_a_user_s() {
        let c = Counts::default();
        let t = 1_000_000;
        let dev = key("dev", "192.0.2.1");
        for n in 1..=9 {
            assert_eq!(c.failed(&dev, t, true), (n, None));
        }
        for i in 0..MAX_COUNTS - 1 {
            let k = key(&format!("x{i}"), "192.0.2.1");
            for _ in 0..11 {
                c.failed(&k, t + 1, false);
            }
        }
        assert!(c.held(&key("x0", "192.0.2.1"), t + 1).is_some());
        c.failed(&key("one-more", "192.0.2.1"), t + 2, false);
        assert!(c.pw.map().len() <= MAX_COUNTS * 3 / 4 + 1);
        assert_eq!(c.failed(&dev, t + 3, true), (10, None));
    }
}
