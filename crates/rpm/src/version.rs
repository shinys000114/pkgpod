// SPDX-License-Identifier: AGPL-3.0-only
//! RPM compares numeric runs by value, ignores separators and orders
//! prereleases (~) before, and snapshots (^) just after, a base version.
use std::cmp::Ordering;

fn number(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn separator(c: char) -> bool {
    !c.is_ascii_alphanumeric() && c != '~' && c != '^'
}

pub(crate) fn part(mut a: &str, mut b: &str) -> Ordering {
    loop {
        a = a.trim_start_matches(separator);
        b = b.trim_start_matches(separator);
        match (a.as_bytes().first(), b.as_bytes().first()) {
            (Some(b'~'), Some(b'~')) | (Some(b'^'), Some(b'^')) => {
                a = &a[1..];
                b = &b[1..];
                continue;
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            (None, _) | (_, None) => return a.len().cmp(&b.len()),
            (Some(b'^'), _) => return Ordering::Less,
            (_, Some(b'^')) => return Ordering::Greater,
            _ => {}
        }
        let digits = a.as_bytes()[0].is_ascii_digit();
        if digits != b.as_bytes()[0].is_ascii_digit() {
            return if digits {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let run = |c: &u8| {
            if digits {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        let (x, rest_a) = a.split_at(a.bytes().take_while(run).count());
        let (y, rest_b) = b.split_at(b.bytes().take_while(run).count());
        let cmp = if digits { number(x, y) } else { x.cmp(y) };
        if !cmp.is_eq() {
            return cmp;
        }
        a = rest_a;
        b = rest_b;
    }
}

fn split(evr: &str) -> (&str, &str, &str) {
    let (epoch, rest) = evr.split_once(':').unwrap_or(("0", evr));
    let (version, release) = rest.rsplit_once('-').unwrap_or((rest, ""));
    (epoch, version, release)
}

/// Compare two [epoch:]version-release package identifiers.
pub fn compare_evr(a: &str, b: &str) -> Ordering {
    let (ea, va, ra) = split(a);
    let (eb, vb, rb) = split(b);
    number(ea, eb)
        .then_with(|| part(va, vb))
        .then_with(|| part(ra, rb))
}

#[test]
fn package_identity_and_order() {
    assert!(compare_evr("1.01-02", "0:1.1-2").is_eq());
    assert!(compare_evr("2.fc4-1", "2_fc4-1").is_eq());
    let sorted = ["1~rc1-1", "1-1", "1^snapshot-1", "1.1-1", "1.1-12", "1:0-1"];
    for pair in sorted.windows(2) {
        assert!(compare_evr(pair[0], pair[1]).is_lt());
        assert!(compare_evr(pair[1], pair[0]).is_gt());
    }
}
