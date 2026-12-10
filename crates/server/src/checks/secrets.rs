// SPDX-License-Identifier: AGPL-3.0-only

//! The secret rules: credentials whose shape alone tells them (and,
//! for the tokens that carry one, a checksum), so that what a rule
//! finds is a secret with next to no false alarms. There are no
//! regular expressions: each rule is a prefix and a matcher written
//! out by hand, and a token is told apart from a longer word around it
//! (no letter, digit or `_` just before or after it).
//!
//! A file is read as bytes, whatever it holds: a token built into a
//! program is found as one in a text file is. Three files are also
//! read by their name: `.npmrc`, `.pypirc` and `.netrc`. A `.env` has
//! no rule of its own: its lines are read with every other rule, as
//! every file's are.

use crate::auth::{TOKEN_PREFIX, well_formed};

/// A rule: its id, as findings name it, and what it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub what: &'static str,
}

/// Every rule, in the order they are told.
pub const RULES: &[Rule] = &[
    Rule {
        id: "pkgpod-token",
        what: "a pkgpod token: pkgpod_, 30 base62 characters and their CRC32 in 6 more, checked",
    },
    Rule {
        id: "github-token",
        what: "a GitHub token (ghp_, gho_, ghu_, ghs_, ghr_): 36 base62 characters, \
               the last 6 the CRC32 of the 30 before them, checked",
    },
    Rule {
        id: "github-pat",
        what: "a GitHub fine-grained token: github_pat_ and 82 of A-Z a-z 0-9 _",
    },
    Rule {
        id: "npm-token",
        what: "an npm token: npm_ and 36 base62 characters with a checksum as GitHub's, checked",
    },
    Rule {
        id: "gitlab-token",
        what: "a GitLab personal access token: glpat- and at least 20 of A-Z a-z 0-9 _ -",
    },
    Rule {
        id: "pypi-token",
        what: "a PyPI API token: pypi-AgEIcHlwaS5vcmc and at least 50 base64url characters",
    },
    Rule {
        id: "slack-token",
        what: "a Slack token (xoxb-, xoxp-, xoxa-, xoxr-): two or more groups of 8 to 16 \
               digits and a last group of at least 20 letters and digits",
    },
    Rule {
        id: "aws-access-key",
        what: "an AWS access key id (AKIA or ASIA and 16 of A-Z 0-9) with a 40-character \
               secret of A-Z a-z 0-9 / + within 200 bytes of it",
    },
    Rule {
        id: "private-key",
        what: "a private key: a -----BEGIN ... PRIVATE KEY----- line and a base64 body \
               after it (public keys and certificates are not)",
    },
    Rule {
        id: "npmrc-token",
        what: "an .npmrc whose _authToken is set (not empty, not ${VAR})",
    },
    Rule {
        id: "pypirc-password",
        what: "a .pypirc whose password is set",
    },
    Rule {
        id: "netrc-password",
        what: "a .netrc (or _netrc) with a password",
    },
];

/// What a rule found in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// From 1.
    pub line: u64,
    pub rule: &'static str,
    /// The first 4 characters of the value and "…".
    pub preview: String,
}

/// The most hits told of one file; a file with more is told with these.
pub const MAX_HITS: usize = 100;

/// What the rules find in `data`, a file whose own name (no directory)
/// is `name`, in the order it holds them.
pub fn scan(name: &str, data: &[u8]) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut lines = Lines::default();
    let mut i = 0;
    while i < data.len() && hits.len() < MAX_HITS {
        let found = match data[i] {
            b'p' => {
                token(data, i, TOKEN_PREFIX.as_bytes(), "pkgpod-token").or_else(|| pypi(data, i))
            }
            b'g' => github(data, i)
                .or_else(|| github_pat(data, i))
                .or_else(|| gitlab(data, i)),
            b'n' => token(data, i, b"npm_", "npm-token"),
            b'x' => slack(data, i),
            b'A' => aws(data, i),
            b'-' => private_key(data, i),
            _ => None,
        };
        match found {
            Some(m) => {
                hits.push(Hit {
                    line: lines.at(data, i),
                    rule: m.rule,
                    preview: m.preview,
                });
                i = m.end.max(i + 1);
            }
            None => i += 1,
        }
    }
    let named = match name {
        ".npmrc" => npmrc(data),
        ".pypirc" => pypirc(data),
        ".netrc" | "_netrc" => netrc(data),
        _ => Vec::new(),
    };
    // A token another rule found on the line already says it.
    for h in named {
        if hits.len() < MAX_HITS && !hits.iter().any(|x| x.line == h.line) {
            hits.push(h);
        }
    }
    hits
}

/// A match: by which rule, where it ends and its preview.
struct Match {
    rule: &'static str,
    end: usize,
    preview: String,
}

/// The line of a place in a file, counted on from the last one asked.
#[derive(Default)]
struct Lines {
    at: usize,
    newlines: u64,
}

impl Lines {
    fn at(&mut self, data: &[u8], i: usize) -> u64 {
        if i < self.at {
            *self = Lines::default();
        }
        self.newlines += data[self.at..i].iter().filter(|&&b| b == b'\n').count() as u64;
        self.at = i;
        self.newlines + 1
    }
}

/// The first 4 characters of `value` and "…": never the whole of it.
pub fn preview(value: &[u8]) -> String {
    let mut p: String = String::from_utf8_lossy(value).chars().take(4).collect();
    p.push('…');
    p
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// How many bytes from `at` on are `ok`.
fn run(data: &[u8], at: usize, ok: impl Fn(u8) -> bool) -> usize {
    data.get(at..)
        .map_or(0, |s| s.iter().take_while(|&&b| ok(b)).count())
}

/// Whether `prefix` starts at `i`, a word of its own there.
fn starts(data: &[u8], i: usize, prefix: &[u8]) -> bool {
    data[i..].starts_with(prefix) && (i == 0 || !is_word(data[i - 1]))
}

/// A token of the shape pkgpod's are (`pkgpod_`, `ghp_`, `npm_`, ...):
/// `prefix`, 30 base62 characters and their CRC32 in base62 in 6 more,
/// checked as the server checks its own ([`well_formed`]).
fn token(data: &[u8], i: usize, prefix: &[u8], rule: &'static str) -> Option<Match> {
    if !starts(data, i, prefix) {
        return None;
    }
    let from = i + prefix.len();
    let n = run(data, from, |b| b.is_ascii_alphanumeric());
    let end = from + n;
    if n != 36 || data.get(end).is_some_and(|&b| is_word(b)) {
        return None;
    }
    let rest = std::str::from_utf8(&data[from..end]).ok()?;
    well_formed(&format!("{TOKEN_PREFIX}{rest}")).then(|| Match {
        rule,
        end,
        preview: preview(&data[i..end]),
    })
}

fn github(data: &[u8], i: usize) -> Option<Match> {
    let p: &[u8] = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"]
        .into_iter()
        .find(|p| data[i..].starts_with(*p))?;
    token(data, i, p, "github-token")
}

/// `github_pat_` and exactly 82 of `[A-Za-z0-9_]`.
fn github_pat(data: &[u8], i: usize) -> Option<Match> {
    let p = b"github_pat_";
    if !starts(data, i, p) {
        return None;
    }
    let n = run(data, i + p.len(), is_word);
    let end = i + p.len() + n;
    (n == 82).then(|| Match {
        rule: "github-pat",
        end,
        preview: preview(&data[i..end]),
    })
}

/// `prefix` and at least `min` of `ok`.
fn at_least(
    data: &[u8],
    i: usize,
    prefix: &[u8],
    min: usize,
    ok: impl Fn(u8) -> bool,
    rule: &'static str,
) -> Option<Match> {
    if !starts(data, i, prefix) {
        return None;
    }
    let n = run(data, i + prefix.len(), ok);
    let end = i + prefix.len() + n;
    (n >= min).then(|| Match {
        rule,
        end,
        preview: preview(&data[i..end]),
    })
}

fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn gitlab(data: &[u8], i: usize) -> Option<Match> {
    at_least(data, i, b"glpat-", 20, base64url, "gitlab-token")
}

/// A PyPI token is a macaroon whose first bytes say pypi.org.
fn pypi(data: &[u8], i: usize) -> Option<Match> {
    at_least(
        data,
        i,
        b"pypi-AgEIcHlwaS5vcmc",
        50,
        base64url,
        "pypi-token",
    )
}

/// `xoxb-`, `xoxp-`, `xoxa-` or `xoxr-`; maybe a one-digit version
/// (`xoxa-2-`); two or more groups of 8 to 16 digits; a last group of
/// 20 to 128 letters and digits; all joined by `-`.
fn slack(data: &[u8], i: usize) -> Option<Match> {
    let kind = data.get(i + 3)?;
    if !starts(data, i, b"xox") || !b"bpar".contains(kind) || data.get(i + 4) != Some(&b'-') {
        return None;
    }
    let mut at = i + 5;
    let mut groups: Vec<(usize, bool)> = Vec::new();
    loop {
        let n = run(data, at, |b| b.is_ascii_alphanumeric());
        if n == 0 {
            break;
        }
        groups.push((n, data[at..at + n].iter().all(u8::is_ascii_digit)));
        at += n;
        let more =
            data.get(at) == Some(&b'-') && data.get(at + 1).is_some_and(u8::is_ascii_alphanumeric);
        if groups.len() >= 8 || !more {
            break;
        }
        at += 1;
    }
    if data.get(at).is_some_and(|&b| is_word(b)) {
        return None;
    }
    let mut g = &groups[..];
    if g.first() == Some(&(1, true)) {
        g = &g[1..];
    }
    let (last, ids) = g.split_last()?;
    let shaped = ids.len() >= 2
        && ids
            .iter()
            .all(|&(n, digits)| digits && (8..=16).contains(&n))
        && (20..=128).contains(&last.0);
    shaped.then(|| Match {
        rule: "slack-token",
        end: at,
        preview: preview(&data[i..at]),
    })
}

fn aws_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'/' || b == b'+'
}

/// An access key id with its secret near: the id alone is no secret.
fn aws(data: &[u8], i: usize) -> Option<Match> {
    if !(starts(data, i, b"AKIA") || starts(data, i, b"ASIA")) {
        return None;
    }
    let n = run(data, i + 4, |b| {
        b.is_ascii_uppercase() || b.is_ascii_digit()
    });
    let end = i + 4 + n;
    if n != 16 || data.get(end).is_some_and(|&b| is_word(b)) {
        return None;
    }
    let id = &data[i..end];
    // AWS's own documented example, in many packages' tests and docs.
    if id.ends_with(b"EXAMPLE") {
        return None;
    }
    let secret = aws_secret(data, i, end)?;
    Some(Match {
        rule: "aws-access-key",
        end,
        preview: format!("{} and {}", preview(id), preview(secret)),
    })
}

/// A secret access key within 200 bytes of the id at `from..to`: 40 of
/// `[A-Za-z0-9/+]` exactly, with an upper and a lower case letter (a
/// hex digest is none), not followed by base64 padding.
fn aws_secret(data: &[u8], from: usize, to: usize) -> Option<&[u8]> {
    // Where a secret may start: its end 200 bytes before the id at
    // most, its start 200 bytes after it.
    let lo = from.saturating_sub(200 + 40);
    let hi = (to + 201).min(data.len());
    let mut j = lo;
    while j < hi {
        if !aws_char(data[j]) || (j > 0 && aws_char(data[j - 1])) {
            j += 1;
            continue;
        }
        let n = run(data, j, aws_char);
        let end = j + n;
        let s = &data[j..end];
        if n == 40
            && end + 200 >= from
            && data.get(end) != Some(&b'=')
            && s.iter().any(u8::is_ascii_uppercase)
            && s.iter().any(u8::is_ascii_lowercase)
            && !s.ends_with(b"EXAMPLEKEY")
        {
            return Some(s);
        }
        j = end;
    }
    None
}

/// Where a line break at `j` ends: a real one, or one written `\n` in a
/// string (a key in JSON or in source).
fn newline(data: &[u8], j: usize) -> Option<usize> {
    let rest = data.get(j..)?;
    [&b"\r\n"[..], b"\n", b"\\r\\n", b"\\n"]
        .into_iter()
        .find(|nl| rest.starts_with(nl))
        .map(|nl| j + nl.len())
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// A `-----BEGIN <label>PRIVATE KEY-----` line (`[A-Z ]*` before
/// `PRIVATE KEY`) and a key after it: maybe header lines (`Proc-Type:`)
/// and a blank one, then at least 64 base64 characters. A header with
/// no key after it is a program's constant, not a key.
fn private_key(data: &[u8], i: usize) -> Option<Match> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";
    if !data[i..].starts_with(BEGIN) {
        return None;
    }
    let at = i + BEGIN.len();
    let n = run(data, at, |b| b.is_ascii_uppercase() || b == b' ');
    let label = &data[at..at + n];
    if !label.ends_with(b"PRIVATE KEY") || !data[at + n..].starts_with(DASHES) {
        return None;
    }
    let mut j = newline(data, at + n + DASHES.len())?;
    // RFC 1421 headers of an encrypted key, then a blank line.
    let mut headers = 0;
    while headers < 4 {
        let line = run(data, j, |b| b != b'\n' && b != b'\\');
        let text = &data[j..j + line];
        if !(text.first().is_some_and(u8::is_ascii_alphabetic) && text.contains(&b':')) {
            break;
        }
        j = newline(data, j + line)?;
        headers += 1;
    }
    if headers > 0 {
        j = newline(data, j)?;
    }
    let mut body = Vec::with_capacity(64);
    while body.len() < 64 {
        if let Some(next) = newline(data, j) {
            j = next;
        } else if matches!(data.get(j), Some(b' ' | b'\t')) {
            // A key indented in a YAML block scalar or a heredoc.
            j += 1;
        } else if data.get(j).is_some_and(|&b| is_base64(b)) {
            body.push(data[j]);
            j += 1;
        } else {
            break;
        }
    }
    (body.len() >= 64).then(|| Match {
        rule: "private-key",
        end: at + n,
        preview: preview(&body),
    })
}

/// A file's lines, from 1, without their line breaks.
fn lines(data: &[u8]) -> impl Iterator<Item = (u64, &[u8])> {
    data.split(|&b| b == b'\n')
        .enumerate()
        .map(|(n, l)| (n as u64 + 1, l.strip_suffix(b"\r").unwrap_or(l)))
}

fn trim(b: &[u8]) -> &[u8] {
    b.trim_ascii()
}

/// A setting's value as written: no quotes around it, and nothing when
/// it names a variable to fill in (`${NPM_TOKEN}`, `$TOKEN`).
fn value(v: &[u8]) -> Option<&[u8]> {
    let mut v = trim(v);
    for q in *b"\"'" {
        if v.len() >= 2 && v[0] == q && v[v.len() - 1] == q {
            v = trim(&v[1..v.len() - 1]);
        }
    }
    (!v.is_empty() && v[0] != b'$').then_some(v)
}

fn comment(line: &[u8]) -> bool {
    matches!(trim(line).first(), Some(b'#' | b';'))
}

/// `_authToken=<value>`, alone or after a registry
/// (`//registry.npmjs.org/:_authToken=`).
fn npmrc(data: &[u8]) -> Vec<Hit> {
    const KEY: &[u8] = b"_authToken";
    let mut out = Vec::new();
    for (n, line) in lines(data) {
        if comment(line) {
            continue;
        }
        let Some(k) = line.windows(KEY.len()).position(|w| w == KEY) else {
            continue;
        };
        let rest = trim(&line[k + KEY.len()..]);
        let Some(v) = rest.strip_prefix(b"=").and_then(value) else {
            continue;
        };
        out.push(Hit {
            line: n,
            rule: "npmrc-token",
            preview: preview(v),
        });
    }
    out
}

/// `password = <value>` (or `password: <value>`), as configparser reads
/// it.
fn pypirc(data: &[u8]) -> Vec<Hit> {
    let mut out = Vec::new();
    for (n, line) in lines(data) {
        if comment(line) {
            continue;
        }
        let Some(d) = line.iter().position(|&b| b == b'=' || b == b':') else {
            continue;
        };
        if !trim(&line[..d]).eq_ignore_ascii_case(b"password") {
            continue;
        }
        if let Some(v) = value(&line[d + 1..]) {
            out.push(Hit {
                line: n,
                rule: "pypirc-password",
                preview: preview(v),
            });
        }
    }
    out
}

/// `password <value>`: tokens, on one line or over several.
fn netrc(data: &[u8]) -> Vec<Hit> {
    let mut out = Vec::new();
    let mut after_password = false;
    for (n, line) in lines(data) {
        if comment(line) {
            continue;
        }
        for word in line
            .split(u8::is_ascii_whitespace)
            .filter(|w| !w.is_empty())
        {
            if after_password {
                out.push(Hit {
                    line: n,
                    rule: "netrc-password",
                    preview: preview(word),
                });
            }
            after_password = word == b"password";
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A token's 36 characters after its prefix, with a good checksum:
    /// a new pkgpod token's, made now (the checksum is GitHub's and
    /// npm's too). No file holds a whole token.
    fn checked_part() -> String {
        crate::auth::new_token()[TOKEN_PREFIX.len()..].to_string()
    }

    /// The same characters, the last one changed: a checksum that fails.
    fn broken(part: &str) -> String {
        let (head, last) = part.split_at(part.len() - 1);
        format!("{head}{}", if last == "A" { "B" } else { "A" })
    }

    fn rules(name: &str, text: &str) -> Vec<&'static str> {
        scan(name, text.as_bytes()).iter().map(|h| h.rule).collect()
    }

    #[test]
    fn every_rule_has_an_id_of_its_own() {
        let mut ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), RULES.len());
    }

    /// pkgpod, GitHub and npm tokens are found by their checksum: a
    /// character changed and they are none.
    #[test]
    fn checksummed_tokens_pass_and_fail() {
        let part = checked_part();
        let bad = broken(&part);
        for (prefix, rule) in [
            (TOKEN_PREFIX, "pkgpod-token"),
            ("ghp_", "github-token"),
            ("gho_", "github-token"),
            ("ghu_", "github-token"),
            ("ghs_", "github-token"),
            ("ghr_", "github-token"),
            ("npm_", "npm-token"),
        ] {
            let text = format!("first line\nTOKEN={prefix}{part}\n");
            let hits = scan("config", text.as_bytes());
            assert_eq!(hits.len(), 1, "{prefix}");
            assert_eq!(hits[0].rule, rule);
            assert_eq!(hits[0].line, 2);
            assert_eq!(hits[0].preview, format!("{}…", &prefix[..4]));
            assert!(rules("config", &format!("TOKEN={prefix}{bad}\n")).is_empty());
            // Part of a longer word is no token.
            assert!(rules("config", &format!("x{prefix}{part}")).is_empty());
            assert!(rules("config", &format!("{prefix}{part}x")).is_empty());
        }
    }

    #[test]
    fn shaped_tokens_are_found_at_their_length() {
        let pat = |n: usize| format!("github_pat_{}_{}", "A1b2".repeat(5) + "AB", "c".repeat(n));
        assert_eq!(rules("f", &pat(59)), ["github-pat"]);
        assert!(rules("f", &pat(58)).is_empty());
        assert!(rules("f", &pat(60)).is_empty());

        let gl = |n: usize| {
            format!(
                "token: glpat-{}\n",
                "x1-_".repeat(n / 4) + &"y".repeat(n % 4)
            )
        };
        assert_eq!(rules("f", &gl(20)), ["gitlab-token"]);
        assert!(rules("f", &gl(19)).is_empty());

        let macaroon = ["pypi-", "AgEIcHlwaS5vcmc"].concat();
        let py = |n: usize| format!("password = {macaroon}{}\n", "Ab1_-".repeat(n / 5));
        assert_eq!(rules("f", &py(50)), ["pypi-token"]);
        assert!(rules("f", &py(45)).is_empty());
    }

    #[test]
    fn slack_tokens_by_their_digit_groups() {
        let tail = "Ab3".repeat(8);
        let (g12, g13) = ("123456".repeat(2), "1234567890123");
        for kind in ["b", "p", "a", "r"] {
            let t = format!("SLACK=xox{kind}-{g12}-{g13}-{tail}\n");
            assert_eq!(rules("f", &t), ["slack-token"], "{kind}");
        }
        let user = format!("xoxp-1234567890-1234567890-1234567890-{}", "0f".repeat(16));
        assert_eq!(rules("f", &user), ["slack-token"]);
        assert_eq!(
            rules("f", &format!("xoxa-2-12345678-87654321-{tail}")),
            ["slack-token"]
        );
        for not in [
            format!("xoxb-{tail}"),
            format!("xoxb-{g12}-{tail}"),
            format!("xoxb-12345-{g13}-{tail}"),
            format!("xoxb-{g12}-{g13}-short"),
            format!("xoxz-{g12}-{g13}-{tail}"),
        ] {
            assert!(rules("f", &not).is_empty(), "{not}");
        }
    }

    #[test]
    fn aws_keys_only_with_their_secret_near() {
        let id = ["AK", "IA", "Q7ZX3MBV2LKD9HTE"].concat();
        let secret = "Ab1/".repeat(10);
        let pair =
            format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n");
        let hits = scan("credentials", pair.as_bytes());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "aws-access-key");
        assert_eq!(hits[0].line, 2);
        assert_eq!(hits[0].preview, "AKIA… and Ab1/…");
        // The secret before the id counts too; ASIA ids are temporary keys'.
        let sts = ["AS", "IA", "Q7ZX3MBV2LKD9HTE"].concat();
        assert_eq!(rules("f", &format!("{secret} {sts}")), ["aws-access-key"]);
        // An id alone, a secret far away, a digest, AWS's own example.
        assert!(rules("f", &format!("key {id}\n")).is_empty());
        let far = format!("{id}{}{secret}", " ".repeat(201));
        assert!(rules("f", &far).is_empty());
        let near = format!("{id}{}{secret}", " ".repeat(200));
        assert_eq!(rules("f", &near), ["aws-access-key"]);
        let digest = "0123456789abcdef0123456789abcdef01234567";
        assert!(rules("f", &format!("{id} {digest}")).is_empty());
        let example = ["AK", "IA", "IOSFODNN7", "EXAMPLE"].concat();
        assert!(rules("f", &format!("{example} {secret}")).is_empty());
        // 41 characters are not a secret of 40.
        assert!(rules("f", &format!("{id} {secret}x")).is_empty());
    }

    /// A PEM header, made of parts: no file holds one whole.
    fn pem(label: &str) -> String {
        ["-----", "BEGIN ", label, "-----"].concat()
    }

    #[test]
    fn private_keys_but_not_public_ones() {
        let body = "TUlJRXZnSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NCS2d3Z2dTa0FnRUFBb0lC\n".repeat(3);
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
        ] {
            let text = format!("x\n{}\n{body}", pem(label));
            let hits = scan("key.pem", text.as_bytes());
            assert_eq!(hits.len(), 1, "{label}");
            assert_eq!((hits[0].rule, hits[0].line), ("private-key", 2));
            assert_eq!(hits[0].preview, "TUlJ…");
        }
        // An encrypted key's headers, a key in JSON with its line breaks
        // written \n.
        let enc = format!(
            "{}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\n{body}",
            pem("RSA PRIVATE KEY")
        );
        assert_eq!(rules("f", &enc), ["private-key"]);
        let json = format!(
            r#"{{"private_key": "{}\n{}\n"}}"#,
            pem("PRIVATE KEY"),
            body.replace('\n', "\\n")
        );
        assert_eq!(rules("account.json", &json), ["private-key"]);
        let yaml = format!(
            "key: |\n  {}\n  {}",
            pem("EC PRIVATE KEY"),
            body.replace('\n', "\n  ")
        );
        assert_eq!(rules("values.yaml", &yaml), ["private-key"]);
        // Public keys, certificates, a header with no key after it.
        for label in [
            "PUBLIC KEY",
            "RSA PUBLIC KEY",
            "CERTIFICATE",
            "PGP PUBLIC KEY BLOCK",
        ] {
            assert!(
                rules("f", &format!("{}\n{body}", pem(label))).is_empty(),
                "{label}"
            );
        }
        let constant = format!("const HEADER: &str = \"{}\";\n", pem("RSA PRIVATE KEY"));
        assert!(rules("lib.rs", &constant).is_empty());
        assert!(rules("f", &format!("{}\nshort\n", pem("PRIVATE KEY"))).is_empty());
    }

    #[test]
    fn npmrc_pypirc_and_netrc_by_name() {
        let npmrc = "registry=https://registry.example.org/\n\
                     //registry.example.org/:_authToken=s3cr3tvalue\n\
                     //other.example.org/:_authToken=${NPM_TOKEN}\n\
                     //third.example.org/:_authToken=\n\
                     # _authToken=commented\n";
        let hits = scan(".npmrc", npmrc.as_bytes());
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].rule, hits[0].line), ("npmrc-token", 2));
        assert_eq!(hits[0].preview, "s3cr…");
        // Only a file of that name.
        assert!(rules("npmrc.txt", npmrc).is_empty());

        let pypirc = "[pypi]\nusername = acme\npassword = hello-world\n[test]\npassword =\n";
        let hits = scan(".pypirc", pypirc.as_bytes());
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (hits[0].rule, hits[0].line, hits[0].preview.as_str()),
            ("pypirc-password", 3, "hell…")
        );

        let netrc = "machine example.org login acme password hello\nmachine other.example.org\n  login a\n  password\n  world\n";
        let hits: Vec<_> = scan(".netrc", netrc.as_bytes())
            .into_iter()
            .map(|h| (h.line, h.preview))
            .collect();
        assert_eq!(hits, [(1, "hell…".to_string()), (5, "worl…".to_string())]);
        assert_eq!(rules("_netrc", netrc).len(), 2);

        // A token in an .npmrc is told once, by its own rule.
        let t = format!("//registry.npmjs.org/:_authToken=npm_{}\n", checked_part());
        assert_eq!(rules(".npmrc", &t), ["npm-token"]);
    }

    /// A .env's lines are read with the rules every file is.
    #[test]
    fn env_files_by_the_other_rules() {
        let env = format!(
            "APP=acme\nGITHUB_TOKEN=ghp_{}\nNPM_TOKEN=${{NPM_TOKEN}}\n",
            checked_part()
        );
        let hits = scan(".env", env.as_bytes());
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].rule, hits[0].line), ("github-token", 2));
    }

    #[test]
    fn previews_never_hold_the_value() {
        let part = checked_part();
        let id = ["AK", "IA", "Q7ZX3MBV2LKD9HTE"].concat();
        let secret = "Ab1/".repeat(10);
        let text = format!("ghp_{part}\n{id} {secret}\n_authToken=hello-acme\n");
        let hits = scan(".npmrc", text.as_bytes());
        assert_eq!(hits.len(), 3);
        let all = format!("{hits:?}");
        for value in [&part[..8], &id[4..], &secret[4..], "o-acme"] {
            assert!(!all.contains(value), "{value} in {all}");
        }
    }

    #[test]
    fn binary_files_and_many_hits() {
        let part = checked_part();
        let mut data = vec![0u8, 0xff, 0x7f];
        data.extend_from_slice(format!("npm_{part}").as_bytes());
        data.extend_from_slice(&[0, 1, 2]);
        assert_eq!(scan("a.out", &data).len(), 1);
        let many = format!("npm_{part}\n").repeat(MAX_HITS + 5);
        assert_eq!(scan("f", many.as_bytes()).len(), MAX_HITS);
    }
}
