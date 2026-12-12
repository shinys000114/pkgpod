// SPDX-License-Identifier: AGPL-3.0-only

//! LDAP sign-in: a user name and password, checked by binding to a
//! directory as the user (ldap3, over LDAPS or StartTLS).
//!
//! The user's entry is found one of two ways:
//! - a DN template ([`LdapConfig::user_dn`],
//!   `uid={user},ou=people,dc=example,dc=org`, the name escaped as a
//!   DN value), bound to at once, then read as the user;
//! - a service account ([`LdapConfig::bind_dn`], its password kept
//!   apart) that searches [`LdapConfig::base`] with
//!   [`LdapConfig::filter`] (`(uid={user})`, the name escaped as a
//!   filter value) for exactly one entry, reads the user's groups,
//!   then binds as that entry with the user's password.
//!
//! The user name is the entry's `uid` (or the attribute named), the
//! address its `mail`; the subject its DN, or an attribute that stays
//! when the entry is moved (`entryUUID` in OpenLDAP, `objectGUID` in
//! Active Directory). Groups are named by the first value of each DN
//! in `memberOf`, or come from a group search with its own base and
//! filter (`(&(objectClass=groupOfNames)(member={dn}))`, or
//! `(memberUid={user})`). Examples:
//!
//! - OpenLDAP: `user_dn` `uid={user},ou=people,dc=example,dc=org`,
//!   `subject_attr` `entryUUID`, `group_base`
//!   `ou=groups,dc=example,dc=org`, `group_filter`
//!   `(&(objectClass=groupOfNames)(member={dn}))`.
//! - Active Directory: `bind_dn` of a service account, `base`
//!   `dc=example,dc=org`, `filter`
//!   `(&(objectClass=user)(sAMAccountName={user}))`, `username_attr`
//!   `sAMAccountName`, `subject_attr` `objectGUID`; groups from
//!   `memberOf`.
//!
//! An empty password is refused before anything is sent: a simple bind
//! without one is an anonymous (or unauthenticated) bind, which many
//! directories take. A wrong password and an unknown user are refused
//! in the same words, [`REFUSED`]; the directory's other failures say
//! what they are. A group read that fails fails the sign-in.
//!
//! `ldaps://`, or `ldap://` with StartTLS; plain `ldap://` only for a
//! directory on the loopback whose config says so (a test's).
//! Certificates are checked against the system's roots. Connecting
//! (with StartTLS) and each operation have [`LdapConfig::timeout`],
//! and the whole sign-in a few times that. The directory is reached
//! directly, not through the server's egress (no `egress_proxy`).
//!
//! [`login`] is called by the password check, which is synchronous, on
//! the blocking pool, under `tokio::runtime::Handle::current().block_on`.
//! It never blocks a thread itself (no `block_on`, no blocking I/O) and
//! drives its connection inside its own future, not on a task of its
//! own; ldap3 starts one task for StartTLS, which a multi-thread
//! runtime (the server's) runs while the caller blocks. A caller must
//! not block the only thread of a current-thread runtime on it.

use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures_util::FutureExt as _;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, dn_escape, ldap_escape};
use serde::{Deserialize, Serialize};

use super::{ExternalUser, IdpConfig};

/// The refusal of a wrong password and of an unknown user alike.
pub const REFUSED: &str = "wrong user name or password";
/// The seconds of a timeout when the config says none, and the most
/// it may say.
const TIMEOUT: u64 = 10;
const MAX_TIMEOUT: u64 = 300;
/// The longest user name sent.
const MAX_USER: usize = 256;

/// How an LDAP sign-in reaches its directory ([`IdpConfig::ldap`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapConfig {
    /// `ldaps://host[:port]`, or `ldap://host[:port]` (with StartTLS).
    pub url: String,
    /// Plain `ldap://` without StartTLS: for a directory on the
    /// loopback alone.
    pub plain: bool,
    /// The user's DN, `{user}` for the name: bound to directly.
    pub user_dn: String,
    /// A service account's DN, which searches for the user (its
    /// password is kept apart).
    pub bind_dn: String,
    /// Where users are searched.
    pub base: String,
    /// What users are searched with, `{user}` for the name; default
    /// `(uid={user})`.
    pub filter: String,
    /// The attribute of the user name; default `uid`.
    pub username_attr: String,
    /// The attribute of the address; default `mail`.
    pub email_attr: String,
    /// The attribute of the subject; default: none, the entry's DN.
    pub subject_attr: String,
    /// The attribute naming the user's groups by DN, without a group
    /// search; default `memberOf`.
    pub group_attr: String,
    /// A group search: where (default: [`LdapConfig::base`]).
    pub group_base: String,
    /// A group search's filter, `{dn}` for the user's DN and `{user}`
    /// for its name; empty: groups come from `group_attr`.
    pub group_filter: String,
    /// The attribute of a group's name; default `cn`.
    pub group_name_attr: String,
    /// Seconds for connecting and for each operation; default 10, at
    /// most 300.
    pub timeout: u64,
}

/// How the user's entry is found.
enum Find<'a> {
    /// By the DN template.
    Direct(&'a str),
    /// By a service account's search.
    Search {
        dn: &'a str,
        password: &'a str,
        base: &'a str,
        filter: &'a str,
    },
}

/// What a sign-in does, from a config checked before anything is sent.
struct Plan<'a> {
    l: &'a LdapConfig,
    url: &'a str,
    starttls: bool,
    find: Find<'a>,
    timeout: Duration,
}

fn or<'a>(s: &'a str, default: &'a str) -> &'a str {
    match s.trim() {
        "" => default,
        s => s,
    }
}

/// Whether `host` (of an LDAP URL) is the loopback.
fn loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl<'a> Plan<'a> {
    fn of(l: &'a LdapConfig, service_password: Option<&'a str>) -> Result<Plan<'a>, String> {
        let url = l.url.trim();
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("{url:?}: an ldaps:// or ldap:// address"))?;
        let hostport = rest.strip_suffix('/').unwrap_or(rest);
        if hostport.is_empty() || hostport.contains(['/', '?', '#', '@', '%']) {
            return Err(format!(
                "{url}: an ldaps:// or ldap:// address of a host alone"
            ));
        }
        let host = match hostport.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(""),
            None => hostport.split(':').next().unwrap_or(""),
        };
        let starttls = match scheme.to_ascii_lowercase().as_str() {
            "ldaps" => false,
            "ldap" if l.plain && !loopback(host) => {
                return Err(format!(
                    "{url}: plain LDAP (without StartTLS) is for a directory on the loopback alone"
                ));
            }
            "ldap" => !l.plain,
            _ => return Err(format!("{url}: an ldaps:// or ldap:// address")),
        };
        let find = if !l.user_dn.trim().is_empty() {
            let t = l.user_dn.trim();
            if !t.contains("{user}") {
                return Err("user_dn: a DN template with {user} in it".into());
            }
            Find::Direct(t)
        } else if !l.bind_dn.trim().is_empty() {
            let password = service_password
                .filter(|p| !p.is_empty())
                .ok_or("the service account (bind_dn) needs its password")?;
            let filter = or(&l.filter, "(uid={user})");
            if !filter.contains("{user}") {
                return Err("filter: a filter with {user} in it".into());
            }
            let base = l.base.trim();
            if base.is_empty() {
                return Err("base: where users are searched".into());
            }
            Find::Search {
                dn: l.bind_dn.trim(),
                password,
                base,
                filter,
            }
        } else {
            return Err(
                "an LDAP sign-in needs a DN template (user_dn) or a service account \
                        (bind_dn) to find users by"
                    .into(),
            );
        };
        if !l.group_filter.trim().is_empty() && or(&l.group_base, &l.base).is_empty() {
            return Err("group_base: where groups are searched".into());
        }
        let secs = match l.timeout {
            0 => TIMEOUT,
            s => s.min(MAX_TIMEOUT),
        };
        Ok(Plan {
            l,
            url,
            starttls,
            find,
            timeout: Duration::from_secs(secs),
        })
    }

    /// The attributes read of the user's entry.
    fn attrs(&self) -> Vec<&'a str> {
        let l = self.l;
        let mut a = vec![or(&l.username_attr, "uid"), or(&l.email_attr, "mail")];
        if !l.subject_attr.trim().is_empty() {
            a.push(l.subject_attr.trim());
        }
        if l.group_filter.trim().is_empty() {
            a.push(or(&l.group_attr, "memberOf"));
        }
        a
    }
}

/// `template` with each of `vals`' names replaced by its value, in one
/// pass: a value holding a name is not replaced again.
fn fill(template: &str, vals: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut rest = template;
    'outer: while !rest.is_empty() {
        for (name, v) in vals {
            if let Some(after) = rest.strip_prefix(name) {
                out.push_str(v);
                rest = after;
                continue 'outer;
            }
        }
        let c = rest.chars().next().expect("not empty");
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// The value of the first attribute of DN `dn` (RFC 4514 escapes
/// read): a group's name.
fn first_value(dn: &str) -> String {
    let b = dn.as_bytes();
    let mut out = Vec::new();
    let mut seen_eq = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b',' | b'+' => break,
            b'=' if !seen_eq => {
                seen_eq = true;
                i += 1;
                continue;
            }
            b'\\' => {
                let hex = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match (hex, b.get(i + 1)) {
                    (Some(v), _) => {
                        i += 3;
                        if seen_eq {
                            out.push(v);
                        }
                        continue;
                    }
                    (None, Some(&c)) => {
                        i += 2;
                        if seen_eq {
                            out.push(c);
                        }
                        continue;
                    }
                    (None, None) => break,
                }
            }
            c => {
                if seen_eq {
                    out.push(c);
                }
            }
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

/// The values of attribute `name` of `e` (names compared without case),
/// binary ones in hex.
fn values(e: &SearchEntry, name: &str) -> Vec<String> {
    if let Some((_, v)) = e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        return v.clone();
    }
    e.bin_attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.iter().map(|b| pkgpod_base::digest::hex(b)).collect())
        .unwrap_or_default()
}

/// What the directory said of an operation that failed.
fn said(e: ldap3::LdapError) -> String {
    match e {
        ldap3::LdapError::Timeout { .. } => "no answer in time".into(),
        e => e.to_string(),
    }
}

/// Binds as `dn`: [`REFUSED`] when the directory says the credentials
/// are wrong or the entry is not there.
async fn bind(ldap: &mut Ldap, dn: &str, password: &str, t: Duration) -> Result<(), String> {
    let r = ldap
        .with_timeout(t)
        .simple_bind(dn, password)
        .await
        .map_err(|e| format!("a bind: {}", said(e)))?;
    match r.rc {
        0 => Ok(()),
        32 | 49 => Err(REFUSED.into()),
        rc => Err(format!("the directory refused the bind ({rc}: {})", r.text)),
    }
}

/// The entries `filter` finds under `base`, with `attrs`.
async fn search(
    ldap: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
    t: Duration,
) -> Result<Vec<SearchEntry>, String> {
    let (found, _) = ldap
        .with_timeout(t)
        .search(base, scope, filter, attrs)
        .await
        .and_then(|r| r.success())
        .map_err(|e| format!("a search of {base}: {}", said(e)))?;
    Ok(found.into_iter().map(SearchEntry::construct).collect())
}

/// The groups of the user of entry `e` (user name `user`).
async fn groups(
    ldap: &mut Ldap,
    p: &Plan<'_>,
    e: &SearchEntry,
    user: &str,
    t: Duration,
) -> Result<Vec<String>, String> {
    let l = p.l;
    let names: Vec<String> = if l.group_filter.trim().is_empty() {
        values(e, or(&l.group_attr, "memberOf"))
            .iter()
            .map(|dn| first_value(dn))
            .collect()
    } else {
        let f = fill(
            l.group_filter.trim(),
            &[
                ("{dn}", &ldap_escape(&e.dn)),
                ("{user}", &ldap_escape(user)),
            ],
        );
        let name = or(&l.group_name_attr, "cn");
        let base = or(&l.group_base, &l.base);
        search(ldap, base, Scope::Subtree, &f, &[name], t)
            .await?
            .iter()
            .map(|g| {
                values(g, name)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| first_value(&g.dn))
            })
            .collect()
    };
    let mut once: Vec<String> = Vec::new();
    for n in names {
        if !n.is_empty() && !once.contains(&n) {
            once.push(n);
        }
    }
    Ok(once)
}

/// The sign-in's steps on a connection: the user's entry found and
/// bound to, and read.
async fn steps(
    ldap: &mut Ldap,
    p: &Plan<'_>,
    user: &str,
    password: &str,
) -> Result<ExternalUser, String> {
    let (t, attrs) = (p.timeout, p.attrs());
    let name_of = |e: &SearchEntry| {
        values(e, or(&p.l.username_attr, "uid"))
            .into_iter()
            .next()
            .unwrap_or_else(|| user.to_string())
    };
    let (entry, groups) = match p.find {
        Find::Direct(template) => {
            let dn = fill(template, &[("{user}", &dn_escape(user))]);
            bind(ldap, &dn, password, t).await?;
            let entry = search(ldap, &dn, Scope::Base, "(objectClass=*)", &attrs, t)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| format!("the entry {dn} cannot be read"))?;
            let g = groups(ldap, p, &entry, &name_of(&entry), t).await?;
            (entry, g)
        }
        Find::Search {
            dn,
            password: service,
            base,
            filter,
        } => {
            bind(ldap, dn, service, t)
                .await
                .map_err(|e| format!("the service account's bind: {e}"))?;
            let f = fill(filter, &[("{user}", &ldap_escape(user))]);
            let mut found = search(ldap, base, Scope::Subtree, &f, &attrs, t).await?;
            let entry = match found.len() {
                0 => return Err(REFUSED.into()),
                1 => found.remove(0),
                n => return Err(format!("{n} directory entries match this user name")),
            };
            // Read as the service account, which may read groups where
            // the user may not; given only once the user's bind holds.
            let g = groups(ldap, p, &entry, &name_of(&entry), t).await?;
            bind(ldap, &entry.dn, password, t).await?;
            (entry, g)
        }
    };
    let subject = match p.l.subject_attr.trim() {
        "" => entry.dn.clone(),
        a => values(&entry, a)
            .into_iter()
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("the entry {} has no {a}", entry.dn))?,
    };
    Ok(ExternalUser {
        subject,
        username: name_of(&entry),
        email: values(&entry, or(&p.l.email_attr, "mail"))
            .into_iter()
            .find(|m| !m.is_empty()),
        groups: Some(groups),
    })
}

/// Refused when a sign-in could not work with directory settings `l`,
/// as [`login`] checks them before anything is sent;
/// `service_password`: whether its service account's password is set.
pub fn check(l: &LdapConfig, service_password: bool) -> Result<(), String> {
    Plan::of(l, service_password.then_some("set")).map(|_| ())
}

/// Signs `user` in with `password` at the sign-in's directory;
/// `service_password`: its service account's, when it has one.
pub async fn login(
    cfg: &IdpConfig,
    service_password: Option<&str>,
    user: &str,
    password: &str,
) -> Result<ExternalUser, String> {
    let l = cfg
        .ldap
        .as_ref()
        .ok_or("this sign-in has no LDAP settings")?;
    // An empty password would be an anonymous bind, which many
    // directories take: refused before anything is sent.
    if user.is_empty() || password.is_empty() || user.len() > MAX_USER {
        return Err(REFUSED.into());
    }
    let p = Plan::of(l, service_password)?;
    let whole = p.timeout * 6;
    let run = async {
        let settings = LdapConnSettings::new()
            .set_conn_timeout(p.timeout)
            .set_starttls(p.starttls);
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, p.url)
            .await
            .map_err(|e| format!("{}: {}", p.url, said(e)))?;
        // The connection is driven here, beside the steps; it ends once
        // they unbind and drop their handle.
        let work = async move {
            let r = steps(&mut ldap, &p, user, password).await;
            let _ = ldap.with_timeout(p.timeout).unbind().await;
            r
        };
        let (_, r) = tokio::join!(conn.drive(), work);
        r
    };
    // ldap3 panics on some answers it cannot read (a directory's, not
    // ours): a failed sign-in, not a failed task.
    match tokio::time::timeout(whole, AssertUnwindSafe(run).catch_unwind()).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(format!("{}: an answer that cannot be read", l.url.trim())),
        Err(_) => Err(format!(
            "{}: no answer in {} seconds",
            l.url.trim(),
            whole.as_secs()
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use super::*;

    const ALICE: &str = "uid=alice,ou=people,dc=example,dc=org";
    const SVC: &str = "cn=svc,ou=system,dc=example,dc=org";

    // ---- a fake directory: LDAP's BER over a loopback socket ----

    /// One BER element at the start of `b`: its tag, its content, and
    /// the bytes it takes.
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], usize)> {
        let tag = *b.first()?;
        let first = *b.get(1)? as usize;
        let (len, head) = if first < 0x80 {
            (first, 2)
        } else {
            let n = first & 0x7f;
            let mut len = 0usize;
            for i in 0..n {
                len = len << 8 | *b.get(2 + i)? as usize;
            }
            (len, 2 + n)
        };
        Some((tag, b.get(head..head + len)?, head + len))
    }

    /// The elements of a constructed element's content.
    fn items(mut b: &[u8]) -> Vec<(u8, &[u8])> {
        let mut out = Vec::new();
        while let Some((t, c, n)) = tlv(b) {
            out.push((t, c));
            b = &b[n..];
        }
        out
    }

    fn put(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len: Vec<u8> = n
                .to_be_bytes()
                .into_iter()
                .skip_while(|b| *b == 0)
                .collect();
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
        out.extend_from_slice(content);
        out
    }

    fn int(tag: u8, n: i64) -> Vec<u8> {
        let mut b = n.to_be_bytes().to_vec();
        while b.len() > 1 && b[0] == 0 && b[1] & 0x80 == 0 {
            b.remove(0);
        }
        put(tag, &b)
    }

    fn text(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }

    /// An LDAPResult of `rc`, as op `op` (a response's tag).
    fn result(op: u8, rc: i64, said: &str) -> Vec<u8> {
        let c = [int(0x0a, rc), put(0x04, b""), put(0x04, said.as_bytes())].concat();
        put(op, &c)
    }

    /// A search filter as the directory got it.
    #[derive(Debug, Clone, PartialEq)]
    enum Filter {
        And(Vec<Filter>),
        Or(Vec<Filter>),
        Not(Box<Filter>),
        Eq(String, String),
        Present(String),
        Other(u8),
    }

    fn filter(tag: u8, c: &[u8]) -> Filter {
        let all = |c| items(c).into_iter().map(|(t, c)| filter(t, c)).collect();
        match tag {
            0xa0 => Filter::And(all(c)),
            0xa1 => Filter::Or(all(c)),
            0xa2 => {
                let (t, c) = items(c)[0];
                Filter::Not(Box::new(filter(t, c)))
            }
            0xa3 => {
                let i = items(c);
                Filter::Eq(text(i[0].1), text(i[1].1))
            }
            0x87 => Filter::Present(text(c)),
            t => Filter::Other(t),
        }
    }

    struct Entry {
        dn: &'static str,
        password: Option<&'static str>,
        attrs: Vec<(&'static str, Vec<&'static str>)>,
    }

    fn directory() -> Vec<Entry> {
        vec![
            Entry {
                dn: ALICE,
                password: Some("hello123"),
                attrs: vec![
                    ("objectClass", vec!["person"]),
                    ("uid", vec!["alice"]),
                    ("mail", vec!["alice@example.org"]),
                    ("entryUUID", vec!["0f5e6a52-1b2c-4d3e-8f90-a1b2c3d4e5f6"]),
                    (
                        "memberOf",
                        vec![
                            "cn=devs,ou=groups,dc=example,dc=org",
                            "cn=ops\\2c eu,ou=groups,dc=example,dc=org",
                        ],
                    ),
                ],
            },
            Entry {
                dn: "uid=bob,ou=people,dc=example,dc=org",
                password: Some("bob12345"),
                attrs: vec![("objectClass", vec!["person"]), ("uid", vec!["bob"])],
            },
            Entry {
                dn: SVC,
                password: Some("svcpass"),
                attrs: vec![("objectClass", vec!["account"]), ("cn", vec!["svc"])],
            },
            Entry {
                dn: "cn=devs,ou=groups,dc=example,dc=org",
                password: None,
                attrs: vec![
                    ("objectClass", vec!["groupOfNames"]),
                    ("cn", vec!["devs"]),
                    ("member", vec![ALICE]),
                    ("memberUid", vec!["alice"]),
                ],
            },
            Entry {
                dn: "cn=ops,ou=groups,dc=example,dc=org",
                password: None,
                attrs: vec![
                    ("objectClass", vec!["groupOfNames"]),
                    ("cn", vec!["ops"]),
                    ("member", vec![ALICE, "uid=bob,ou=people,dc=example,dc=org"]),
                    ("memberUid", vec!["alice", "bob"]),
                ],
            },
        ]
    }

    fn matches(f: &Filter, e: &Entry) -> bool {
        let has = |a: &str| -> Vec<&'static str> {
            e.attrs
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(a))
                .flat_map(|(_, v)| v.iter().copied())
                .collect()
        };
        match f {
            Filter::And(fs) => fs.iter().all(|f| matches(f, e)),
            Filter::Or(fs) => fs.iter().any(|f| matches(f, e)),
            Filter::Not(f) => !matches(f, e),
            Filter::Eq(a, v) => has(a).iter().any(|x| x.eq_ignore_ascii_case(v)),
            Filter::Present(a) => !has(a).is_empty(),
            Filter::Other(_) => false,
        }
    }

    fn in_scope(dn: &str, base: &str, scope: i64) -> bool {
        let (dn, base) = (dn.to_ascii_lowercase(), base.to_ascii_lowercase());
        dn == base || (scope != 0 && dn.ends_with(&format!(",{base}")))
    }

    /// What the fake directory got.
    #[derive(Default, Debug)]
    struct Seen {
        connections: usize,
        binds: Vec<String>,
        filters: Vec<Filter>,
        starttls: usize,
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Mode {
        /// Answers binds and searches; refuses StartTLS.
        Answer,
        /// Reads, never answers.
        Silent,
    }

    /// A fake directory on a loopback port: its `ldap://` address, and
    /// what it gets.
    fn fake(mode: Mode) -> (String, Arc<Mutex<Seen>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ldap://127.0.0.1:{}", l.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(conn) = conn else { continue };
                s2.lock().unwrap().connections += 1;
                let s3 = s2.clone();
                std::thread::spawn(move || session(conn, mode, &s3));
            }
        });
        (url, seen)
    }

    /// One connection's messages, answered.
    fn session(mut conn: TcpStream, mode: Mode, seen: &Mutex<Seen>) {
        let dir = directory();
        let mut buf = Vec::new();
        let mut bound = false;
        loop {
            let parsed = tlv(&buf).map(|(tag, m, n)| {
                let it = items(m);
                let id = it[0].1.iter().fold(0i64, |a, b| a << 8 | i64::from(*b));
                (tag, id, it[1].0, it[1].1.to_vec(), n)
            });
            let Some((0x30, id, op, c, n)) = parsed else {
                let mut chunk = [0u8; 4096];
                match conn.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(k) => buf.extend_from_slice(&chunk[..k]),
                }
                continue;
            };
            buf.drain(..n);
            if mode == Mode::Silent {
                continue;
            }
            let mut send = |reply: Vec<u8>| {
                let m = put(0x30, &[int(0x02, id), reply].concat());
                conn.write_all(&m).is_ok()
            };
            let mut s = seen.lock().unwrap();
            let ok = match op {
                // A bind: an anonymous one (no name, no password)
                // taken, as many directories take it.
                0x60 => {
                    let it = items(&c);
                    let (name, pw) = (text(it[1].1), text(it[2].1));
                    s.binds.push(name.clone());
                    let good = (name.is_empty() && pw.is_empty())
                        || (!pw.is_empty()
                            && dir.iter().any(|e| {
                                e.dn.eq_ignore_ascii_case(&name) && e.password == Some(pw.as_str())
                            }));
                    bound = good && !name.is_empty();
                    send(result(0x61, if good { 0 } else { 49 }, ""))
                }
                0x63 => {
                    let it = items(&c);
                    let (base, scope) = (text(it[0].1), i64::from(it[1].1[0]));
                    let f = filter(it[6].0, it[6].1);
                    let want: Vec<String> = items(it[7].1).iter().map(|(_, a)| text(a)).collect();
                    s.filters.push(f.clone());
                    if !bound {
                        send(result(0x65, 50, "bind first"));
                        continue;
                    }
                    let mut ok = true;
                    for e in dir
                        .iter()
                        .filter(|e| in_scope(e.dn, &base, scope) && matches(&f, e))
                    {
                        let attrs: Vec<u8> = e
                            .attrs
                            .iter()
                            .filter(|(k, _)| want.iter().any(|w| w.eq_ignore_ascii_case(k)))
                            .flat_map(|(k, vs)| {
                                let vals: Vec<u8> =
                                    vs.iter().flat_map(|v| put(0x04, v.as_bytes())).collect();
                                put(0x30, &[put(0x04, k.as_bytes()), put(0x31, &vals)].concat())
                            })
                            .collect();
                        let entry = [put(0x04, e.dn.as_bytes()), put(0x30, &attrs)].concat();
                        ok &= send(put(0x64, &entry));
                    }
                    ok && send(result(0x65, 0, ""))
                }
                // StartTLS: not offered.
                0x77 => {
                    s.starttls += 1;
                    send(result(0x78, 2, "StartTLS is not offered"))
                }
                // An unbind, or what is not answered.
                _ => false,
            };
            if !ok {
                return;
            }
        }
    }

    fn cfg(url: &str, l: LdapConfig) -> IdpConfig {
        IdpConfig {
            ldap: Some(LdapConfig {
                url: url.into(),
                plain: true,
                timeout: 5,
                ..l
            }),
            ..Default::default()
        }
    }

    fn direct() -> LdapConfig {
        LdapConfig {
            user_dn: "uid={user},ou=people,dc=example,dc=org".into(),
            ..Default::default()
        }
    }

    fn searched() -> LdapConfig {
        LdapConfig {
            bind_dn: SVC.into(),
            base: "ou=people,dc=example,dc=org".into(),
            group_base: "ou=groups,dc=example,dc=org".into(),
            group_filter: "(&(objectClass=groupOfNames)(member={dn}))".into(),
            ..Default::default()
        }
    }

    #[test]
    fn templates_and_group_names() {
        let f = fill(
            "(&(member={dn})(uid={user}))",
            &[("{dn}", "cn={user}"), ("{user}", "x")],
        );
        assert_eq!(f, "(&(member=cn={user})(uid=x))");
        assert_eq!(first_value("cn=ops\\2c eu,ou=groups"), "ops, eu");
        assert_eq!(
            first_value("CN=Domain Users,CN=Users,DC=example"),
            "Domain Users"
        );
        assert_eq!(first_value("cn=a\\,b+uid=x,dc=y"), "a,b");
    }

    /// A timeout the config leaves out is the default; one too long is
    /// cut to the most.
    #[test]
    fn timeouts_are_bounded() {
        let at = |timeout| {
            let l = LdapConfig {
                url: "ldaps://ldap.example.org".into(),
                timeout,
                ..direct()
            };
            Plan::of(&l, None).unwrap().timeout.as_secs()
        };
        assert_eq!((at(0), at(3), at(u64::MAX)), (TIMEOUT, 3, MAX_TIMEOUT));
    }

    /// A DN template's bind: the entry read as the user, its groups
    /// from memberOf (an escaped comma read), its subject the DN or the
    /// attribute named. A wrong password and an unknown user are
    /// refused alike.
    #[tokio::test]
    async fn a_direct_bind() {
        let (url, seen) = fake(Mode::Answer);
        let c = cfg(&url, direct());
        let u = login(&c, None, "alice", "hello123").await.unwrap();
        let want = ExternalUser {
            subject: ALICE.into(),
            username: "alice".into(),
            email: Some("alice@example.org".into()),
            groups: Some(vec!["devs".into(), "ops, eu".into()]),
        };
        assert_eq!(u, want);
        let l = LdapConfig {
            subject_attr: "entryUUID".into(),
            ..direct()
        };
        let u = login(&cfg(&url, l), None, "alice", "hello123")
            .await
            .unwrap();
        assert_eq!(u.subject, "0f5e6a52-1b2c-4d3e-8f90-a1b2c3d4e5f6");
        let u = login(&c, None, "bob", "bob12345").await.unwrap();
        // Of no group: an empty list, read.
        assert!(u.groups == Some(vec![]) && u.email.is_none(), "{u:?}");
        for (user, pw) in [("alice", "wrong"), ("nobody", "hello123")] {
            assert_eq!(login(&c, None, user, pw).await.unwrap_err(), REFUSED);
        }
        let last = seen.lock().unwrap().binds.last().cloned();
        assert_eq!(
            last.as_deref(),
            Some("uid=nobody,ou=people,dc=example,dc=org")
        );
    }

    /// A user name is escaped as a DN value: it cannot make the
    /// template name another entry (the service account's, here).
    #[tokio::test]
    async fn names_are_escaped_in_the_dn() {
        let (url, seen) = fake(Mode::Answer);
        let l = LdapConfig {
            user_dn: "cn={user},dc=example,dc=org".into(),
            ..Default::default()
        };
        let e = login(&cfg(&url, l), None, "svc,ou=system", "svcpass").await;
        assert_eq!(e.unwrap_err(), REFUSED);
        let binds = seen.lock().unwrap().binds.clone();
        assert_eq!(binds, ["cn=svc\\2cou\\3dsystem,dc=example,dc=org"]);
    }

    /// A service account's search for exactly one entry, the groups
    /// read by a group search ({dn} or {user}), then the user's bind.
    /// An unknown user is refused as a wrong password is, with no bind
    /// but the service account's; a wrong service password says so.
    #[tokio::test]
    async fn a_searched_bind() {
        let (url, seen) = fake(Mode::Answer);
        let c = cfg(&url, searched());
        let u = login(&c, Some("svcpass"), "alice", "hello123")
            .await
            .unwrap();
        assert_eq!((u.subject.as_str(), u.username.as_str()), (ALICE, "alice"));
        assert_eq!(u.groups.unwrap(), ["devs", "ops"]);
        let binds = std::mem::take(&mut seen.lock().unwrap().binds);
        assert_eq!(binds, [SVC, ALICE]);
        let refused = login(&c, Some("svcpass"), "alice", "wrong").await;
        assert_eq!(refused.unwrap_err(), REFUSED);
        let refused = login(&c, Some("svcpass"), "nobody", "hello123").await;
        assert_eq!(refused.unwrap_err(), REFUSED);
        let binds = std::mem::take(&mut seen.lock().unwrap().binds);
        assert_eq!(binds, [SVC, ALICE, SVC]);
        let e = login(&c, Some("nope"), "alice", "hello123")
            .await
            .unwrap_err();
        assert_eq!(e, format!("the service account's bind: {REFUSED}"));
        let l = LdapConfig {
            group_filter: "(memberUid={user})".into(),
            ..searched()
        };
        let u = login(&cfg(&url, l), Some("svcpass"), "bob", "bob12345")
            .await
            .unwrap();
        assert_eq!(u.groups.unwrap(), ["ops"]);
        // A filter that finds several entries names no one.
        let l = LdapConfig {
            filter: "(|(uid={user})(objectClass=person))".into(),
            ..searched()
        };
        let e = login(&cfg(&url, l), Some("svcpass"), "alice", "hello123").await;
        assert_eq!(e.unwrap_err(), "2 directory entries match this user name");
    }

    /// A user name is escaped as a filter value: the directory gets an
    /// equality match of the name as typed, which finds no one.
    #[tokio::test]
    async fn names_are_escaped_in_filters() {
        let (url, seen) = fake(Mode::Answer);
        let c = cfg(&url, searched());
        for user in ["*", "alice)(uid=*", "*)(|(objectClass=*", "a\\2a"] {
            let e = login(&c, Some("svcpass"), user, "hello123").await;
            assert_eq!(e.unwrap_err(), REFUSED, "{user}");
            let f = seen.lock().unwrap().filters.pop();
            assert_eq!(f, Some(Filter::Eq("uid".into(), user.into())));
        }
        let binds = seen.lock().unwrap().binds.clone();
        assert!(binds.iter().all(|b| b == SVC), "{binds:?}");
    }

    /// What is refused before anything is sent: an empty password (an
    /// anonymous bind) or user name, a service account without its
    /// password, plain LDAP off the loopback, another scheme, no way
    /// to find users, no LDAP settings.
    #[tokio::test]
    async fn refused_before_connecting() {
        let (url, seen) = fake(Mode::Answer);
        let d = cfg(&url, direct());
        assert_eq!(login(&d, None, "alice", "").await.unwrap_err(), REFUSED);
        assert_eq!(login(&d, None, "", "hello123").await.unwrap_err(), REFUSED);
        let long = "a".repeat(MAX_USER + 1);
        assert_eq!(
            login(&d, None, &long, "hello123").await.unwrap_err(),
            REFUSED
        );
        let s = cfg(&url, searched());
        for pw in [None, Some("")] {
            let e = login(&s, pw, "alice", "hello123").await.unwrap_err();
            assert!(e.contains("needs its password"), "{e}");
        }
        let cases = [
            ("ldap://ldap.example.org", "loopback alone"),
            ("ldapi:///run/slapd.sock", "an ldaps:// or ldap:// address"),
            ("ldap://127.0.0.1:1/dc=example,dc=org", "a host alone"),
            ("127.0.0.1:389", "an ldaps:// or ldap:// address"),
        ];
        for (u, why) in cases {
            let e = login(&cfg(u, direct()), None, "alice", "hello123").await;
            let e = e.unwrap_err();
            assert!(e.contains(why), "{u}: {e}");
        }
        let none = cfg(&url, LdapConfig::default());
        let e = login(&none, None, "alice", "hello123").await.unwrap_err();
        assert!(e.contains("DN template"), "{e}");
        let e = login(&IdpConfig::default(), None, "alice", "hello123").await;
        assert!(e.unwrap_err().contains("no LDAP settings"));
        assert_eq!(seen.lock().unwrap().connections, 0);
    }

    /// ldap:// asks for StartTLS unless plain: a directory that refuses
    /// it gets no bind.
    #[tokio::test]
    async fn no_bind_without_starttls() {
        let (url, seen) = fake(Mode::Answer);
        let mut c = cfg(&url, direct());
        c.ldap.as_mut().unwrap().plain = false;
        let e = login(&c, None, "alice", "hello123").await.unwrap_err();
        assert!(e.starts_with(&url), "{e}");
        let s = seen.lock().unwrap();
        assert_eq!((s.starttls, s.binds.len()), (1, 0));
    }

    /// A directory that does not answer is given up on in about the
    /// timeout.
    #[tokio::test]
    async fn a_silent_directory_times_out() {
        let (url, _) = fake(Mode::Silent);
        let mut c = cfg(&url, direct());
        c.ldap.as_mut().unwrap().timeout = 1;
        let t = Instant::now();
        let e = login(&c, None, "alice", "hello123").await.unwrap_err();
        assert!(e.contains("no answer in time"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    /// As the password check calls it: on the blocking pool, blocking
    /// on it, StartTLS (which ldap3 runs as a task) included.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn login_from_a_blocking_thread() {
        let (url, _) = fake(Mode::Answer);
        let plain = cfg(&url, direct());
        let mut tls = plain.clone();
        tls.ldap.as_mut().unwrap().plain = false;
        let r = tokio::task::spawn_blocking(move || {
            let h = tokio::runtime::Handle::current();
            let ok = h.block_on(login(&plain, None, "alice", "hello123"));
            let refused = h.block_on(login(&tls, None, "alice", "hello123"));
            (ok, refused)
        });
        let r = tokio::time::timeout(Duration::from_secs(20), r).await;
        let (ok, refused) = r.expect("no deadlock").unwrap();
        assert_eq!(ok.unwrap().username, "alice");
        assert!(refused.unwrap_err().starts_with(&url));
    }
}
