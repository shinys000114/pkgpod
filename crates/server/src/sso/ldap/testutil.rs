// SPDX-License-Identifier: AGPL-3.0-only

//! A fake LDAP directory on a loopback port, for tests: LDAP's BER by
//! hand, binds and searches answered from a few entries (alice,
//! hello123, in groups devs and "ops, eu"; bob, bob12345; a service
//! account, svcpass), StartTLS refused; and what it got.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// The user alice's entry (password hello123).
pub const ALICE: &str = "uid=alice,ou=people,dc=example,dc=org";
/// The service account's entry (password svcpass).
pub const SVC: &str = "cn=svc,ou=system,dc=example,dc=org";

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
pub enum Filter {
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
pub struct Seen {
    pub connections: usize,
    pub binds: Vec<String>,
    pub filters: Vec<Filter>,
    pub starttls: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// Answers binds and searches; refuses StartTLS.
    Answer,
    /// Reads, never answers.
    Silent,
}

/// A fake directory on a loopback port: its `ldap://` address, and
/// what it gets.
pub fn fake(mode: Mode) -> (String, Arc<Mutex<Seen>>) {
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
