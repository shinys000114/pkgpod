// SPDX-License-Identifier: AGPL-3.0-only

//! What the format modules share: fixtures (repositories, tokens,
//! uploads, archives, a TLS listener, a client's output), and the checks
//! that are one table over formats.

use std::path::Path;
use std::process::{Command, Output};

use reqwest::blocking::Body;

use crate::common::*;

/// Creates a repository: `spec` is what `pkgpod repo create` takes, split
/// at spaces ("pp -f pypi -k proxy -s visibility=public").
#[track_caller]
pub(crate) fn repo(s: &Server, spec: &str) {
    let mut args = vec!["repo", "create"];
    args.extend(spec.split_whitespace());
    s.cli(&args).unwrap();
}

/// [`repo`] of each of `specs`.
#[track_caller]
pub(crate) fn repos(s: &Server, specs: &[&str]) {
    for spec in specs {
        repo(s, spec);
    }
}

/// A user `name`, whose password is `<name>-password`.
#[track_caller]
pub(crate) fn user(s: &Server, name: &str) {
    let password = format!("{name}-password");
    s.cli_in(&["user", "add", name, "--password-stdin"], &password)
        .unwrap();
}

/// A token `name` for `repos` (comma-separated), which may write there
/// when `write`.
#[track_caller]
pub(crate) fn token(s: &Server, name: &str, repos: &str, write: bool) -> String {
    let mut args = vec!["token", "create", name, "--repos", repos];
    if write {
        args.push("--write");
    }
    s.cli(&args).unwrap().trim().to_string()
}

/// [`repo`], and a token "ci" that may write to it.
#[track_caller]
pub(crate) fn repo_token(s: &Server, spec: &str) -> String {
    repo(s, spec);
    token(s, "ci", spec.split_whitespace().next().unwrap(), true)
}

/// Whether a command succeeded, and what it said (stdout, then stderr).
pub(crate) fn outcome(o: Output) -> (bool, String) {
    let out = String::from_utf8_lossy(&o.stdout);
    let err = String::from_utf8_lossy(&o.stderr);
    (o.status.success(), format!("{out}{err}"))
}

/// `PUT path` at the serving listener with `body`, the token as Basic
/// credentials (user "token"): the status and the text.
pub(crate) fn put_as(s: &Server, path: &str, tok: &str, body: impl Into<Body>) -> (u16, String) {
    let r = reqwest::blocking::Client::new().put(s.url(path));
    let r = r.basic_auth("token", Some(tok)).body(body).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// `GET path` at the serving listener, the token as Basic credentials:
/// the status and the text.
pub(crate) fn get_as(s: &Server, path: &str, tok: &str) -> (u16, String) {
    get(&s.url(path), Some(("token", tok)))
}

/// `url` (http) with the token as its credentials (user "token").
pub(crate) fn with_token(url: &str, tok: &str) -> String {
    url.replacen("http://", &format!("http://token:{tok}@"), 1)
}

/// The signing key "main", made by the server.
#[track_caller]
pub(crate) fn main_key(s: &Server) {
    let who = "pkgpod e2e <e2e@example.invalid>";
    s.cli(&["key", "generate", "main", who]).unwrap();
}

/// A listener "tls" of `s` on a port of its own, with a certificate for
/// `name` (an IP address or a DNS name) that openssl makes, `dir`/ca.pem
/// (its key `dir`/key.pem): the port.
#[track_caller]
pub(crate) fn tls_listener(s: &mut Server, dir: &Path, name: &str) -> u16 {
    let (cert, key) = (dir.join("ca.pem"), dir.join("key.pem"));
    let kind = if name.parse::<std::net::IpAddr>().is_ok() {
        "IP"
    } else {
        "DNS"
    };
    let mut c = Command::new("openssl");
    c.args([
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    ])
    .args(["-subj", &format!("/CN={name}")])
    .args(["-addext", &format!("subjectAltName={kind}:{name}")])
    .arg("-keyout")
    .arg(&key)
    .arg("-out")
    .arg(&cert);
    let (ok, out) = outcome(c.output().unwrap());
    assert!(ok, "{out}");
    let port = free_port();
    let at = format!("127.0.0.1:{port}");
    let (cert, key) = (cert.to_str().unwrap(), key.to_str().unwrap());
    s.cli(&["listener", "set", "tls", &at, "--cert", cert, "--key", key])
        .unwrap();
    s.wait_listening(port, Some("tls"));
    port
}

/// A console page as a new admin, "viewer", sees it.
pub(crate) fn console_page(s: &Server, path: &str) -> String {
    let (c, sid, _) = console_session(s, "viewer", "viewer-password");
    let r = c.get(format!("{}{path}", s.api));
    let r = r.header("cookie", format!("pkgpod_session={sid}"));
    r.send().unwrap().text().unwrap()
}
