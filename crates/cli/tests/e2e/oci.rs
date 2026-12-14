// SPDX-License-Identifier: AGPL-3.0-only

//! OCI registries: the protocol, proxies and groups, imports, with
//! docker.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

const OCI_YEAR: &str = "public, max-age=31536000, immutable";

/// The digest of `b`.
fn digest_of(b: &[u8]) -> String {
    format!("sha256:{}", pkgpod_deb::hash::hash_bytes(b).sha256)
}

/// An image index of `children`: each a manifest's digest, its size and
/// the architecture it is of, if any.
fn image_index(children: &[(&str, usize, Option<&str>)]) -> String {
    let kids: Vec<String> = children
        .iter()
        .map(|(d, n, arch)| {
            let platform = arch
                .map(|a| format!(r#","platform":{{"os":"linux","architecture":"{a}"}}"#))
                .unwrap_or_default();
            format!(r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{n}{platform}}}"#)
        })
        .collect();
    format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{}]}}"#,
        kids.join(",")
    )
}

/// A registry request `m` of `path` by `who`, with If-None-Match `inm`.
fn reg_ask(who: &Reg, m: Method, path: &str, inm: Option<&str>) -> Seen {
    let mut r = who.req(m, path);
    if let Some(e) = inm {
        r = r.header("if-none-match", e);
    }
    seen(r.send().unwrap())
}

/// A GET of the blob at `path` by `reg` is told the blob is unknown.
fn blob_unknown(reg: &Reg, path: &str) {
    let r = reg.req(Method::GET, path).send().unwrap();
    assert_eq!(r.status().as_u16(), 404, "{path}");
    let body = r.text().unwrap();
    assert!(body.contains("BLOB_UNKNOWN"), "{path}: {body}");
}

/// An OCI error answer: (status, challenge, the error's code).
type Refused = (u16, Option<String>, Option<String>);

/// An answer of `status` with the error `code`: with the registry's
/// challenge when it is a 401, else none.
fn refused(status: u16, code: &str) -> Refused {
    let challenge = (status == 401).then(|| "Basic realm=\"pkgpod\"".to_string());
    (status, challenge, Some(code.to_string()))
}

/// A request `m` of `p` with a `{}` body by `who`: "anonymous", the
/// user dev or rd (whose password is `<user>-password`), or "admin",
/// by the token `admin`.
fn ask_oci(s: &Server, m: &Method, p: &str, who: &str, admin: &str) -> Refused {
    let b = reqwest::blocking::Client::new()
        .request(m.clone(), s.url(p))
        .body("{}");
    let b = match who {
        "anonymous" => b,
        "admin" => b.basic_auth("token", Some(admin)),
        u => b.basic_auth(u, Some(format!("{u}-password"))),
    };
    let r = b.send().unwrap();
    let challenge = r.headers().get("www-authenticate");
    let challenge = challenge.map(|v| v.to_str().unwrap().to_string());
    let st = r.status().as_u16();
    let v: Value = r.json().unwrap();
    let code = v["errors"][0]["code"].as_str().map(String::from);
    (st, challenge, code)
}

/// An OCI proxy's or group's write: an anonymous caller is asked to log
/// in (docker sends its credentials after a 401), and any who logged in
/// and may read it is told it is read through (405 UNSUPPORTED), a
/// reader as an admin; who may not read a private group finds no
/// repository there.
#[test]
fn oci_anon_write_to_a_proxy_or_group_and_a_reader_s() {
    let s = Server::start();
    s.cli_in(
        &["user", "create", "dev", "--password-stdin"],
        "dev-password",
    )
    .unwrap();
    s.mkrepo("mine --format oci -s visibility=public");
    let up = format!("upstream=http://127.0.0.1:{}/img", dead_port());
    s.mkrepo(&format!(
        "op --format oci -k proxy -s {up} -s visibility=public"
    ));
    s.mkrepo("og --format oci -k group -s members=mine,op -s visibility=public");
    s.mkrepo("ogp --format oci -k group -s members=mine -s visibility=private");
    let admin = s.mktoken("a --write");
    let ask = |m: &Method, p: &str, who: &str| ask_oci(&s, m, p, who, &admin);
    for repo in ["op", "og"] {
        for (m, p) in [
            (Method::POST, format!("/v2/{repo}/w/blobs/uploads/")),
            (Method::PUT, format!("/v2/{repo}/w/manifests/1")),
            (Method::DELETE, format!("/v2/{repo}/w/manifests/1")),
        ] {
            for (who, want) in [
                ("anonymous", refused(401, "UNAUTHORIZED")),
                ("dev", refused(405, "UNSUPPORTED")),
                ("admin", refused(405, "UNSUPPORTED")),
            ] {
                assert_eq!(ask(&m, &p, who), want, "{m} {p} {who}");
            }
        }
    }
    let p = "/v2/ogp/w/blobs/uploads/";
    for (who, want) in [
        ("anonymous", refused(401, "UNAUTHORIZED")),
        ("dev", refused(404, "NAME_UNKNOWN")),
        ("admin", refused(405, "UNSUPPORTED")),
    ] {
        assert_eq!(ask(&Method::POST, p, who), want, "POST {p} {who}");
    }
}

/// An image name that is not one (400 NAME_INVALID) is told only to a
/// caller the rights let through. One they refuse is answered as at a
/// valid name: who has no role on a private repository is not told it
/// is there by its name check (asked to log in when anonymous, else
/// told no repository holds the name), and a write by one who may not
/// write is refused first (401, 403, or 405 at a proxy or a group).
#[test]
fn oci_name_invalid_only_after_the_rights() {
    let s = Server::start();
    for u in ["dev", "rd"] {
        let pw = format!("{u}-password");
        s.cli_in(&["user", "create", u, "--password-stdin"], &pw)
            .unwrap();
    }
    s.mkrepo("opub --format oci -s visibility=public");
    s.mkrepo("opriv --format oci -s visibility=private");
    let up = format!("upstream=http://127.0.0.1:{}/img", dead_port());
    s.mkrepo(&format!(
        "op --format oci -k proxy -s {up} -s visibility=public"
    ));
    s.mkrepo("og --format oci -k group -s members=opub,op -s visibility=public");
    s.cli(&["grant", "set", "opriv", "user:rd", "read"])
        .unwrap();
    let admin = s.mktoken("a --write");
    let ask = |m: Method, p: &str, who: &str| ask_oci(&s, &m, p, who, &admin);
    let unauthorized = refused(401, "UNAUTHORIZED");
    let (hidden, invalid) = (refused(404, "NAME_UNKNOWN"), refused(400, "NAME_INVALID"));
    let (denied, read_through) = (refused(403, "DENIED"), refused(405, "UNSUPPORTED"));
    // A private repository, to who has no role on it: as at a valid
    // name, a read and a write alike.
    let (at, up_at) = ("/v2/opriv/App/manifests/1", "/v2/opriv/App/blobs/uploads/x");
    assert_eq!(ask(Method::GET, at, "anonymous"), unauthorized, "GET {at}");
    assert_eq!(ask(Method::GET, at, "dev"), hidden, "GET {at} dev");
    assert_eq!(ask(Method::PATCH, up_at, "dev"), hidden, "PATCH {up_at}");
    for who in ["anonymous", "dev"] {
        for (m, p) in [(Method::GET, at), (Method::PATCH, up_at)] {
            let valid = p.replace("/App/", "/app/");
            let want = ask(m.clone(), &valid, who);
            assert_eq!(ask(m.clone(), p, who), want, "{m} {p} {who}");
        }
    }
    // Who may read it is told the name is not an image's.
    for who in ["rd", "admin"] {
        assert_eq!(ask(Method::GET, at, who), invalid, "GET {at} {who}");
    }
    // A write: refused first to who may not write.
    let at = "/v2/opub/App/manifests/1";
    for (who, want) in [
        ("anonymous", &unauthorized),
        ("dev", &denied),
        ("rd", &denied),
        ("admin", &invalid),
    ] {
        assert_eq!(&ask(Method::PUT, at, who), want, "PUT {at} {who}");
    }
    assert_eq!(ask(Method::GET, at, "anonymous"), invalid, "GET {at}");
    // A proxy and a group are read through, whatever the name; a read
    // is told it is not an image's, without asking an upstream.
    for repo in ["op", "og"] {
        let at = format!("/v2/{repo}/App/manifests/1");
        for (who, want) in [
            ("anonymous", &unauthorized),
            ("dev", &read_through),
            ("admin", &read_through),
        ] {
            assert_eq!(&ask(Method::PUT, &at, who), want, "PUT {at} {who}");
        }
        assert_eq!(ask(Method::GET, &at, "anonymous"), invalid, "GET {at}");
    }
}

/// A name no repository holds is answered as a private repository is to
/// who has no role on it (the rule: as if it were not there), byte for
/// byte but the name, at every kind of request, a read or a write: an
/// anonymous caller is asked to log in, one who logged in is told no
/// repository holds the name. The server's own 404 at a name of none
/// told the two apart, and so that the private one is there. Where the
/// host's root is another format's repository, /v2/ that no registry
/// claims is still that repository's.
#[test]
fn oci_unknown_name_is_answered_as_a_private_repository() {
    let s = Server::start();
    s.cli_in(
        &["user", "create", "dev", "--password-stdin"],
        "dev-password",
    )
    .unwrap();
    s.mkrepo("opriv --format oci -s visibility=private");
    s.mkrepo("site --format files -s visibility=public -s urls=http://files.test/");
    let c = reqwest::blocking::Client::new();
    // (status, the headers but Date, the body)
    type Answer = (u16, Vec<(String, String)>, String);
    let ask = |m: &Method, p: &str, who: Option<&str>, body: &str, host: Option<&str>| -> Answer {
        let mut b = c.request(m.clone(), s.url(p));
        if !body.is_empty() {
            b = b.body(body.to_string());
        }
        if let Some(h) = host {
            b = b.header("host", h);
        }
        if let Some(u) = who {
            b = b.basic_auth(u, Some(format!("{u}-password")));
        }
        let r = b.send().unwrap();
        (r.status().as_u16(), headers_but_date(&r), r.text().unwrap())
    };
    // The same answer, the private repository's name put in its place.
    let named = |(st, hd, body): Answer| -> Answer {
        let n = |v: String| v.replace("opriv", "onone");
        let hd = hd.into_iter().map(|(k, v)| (k, n(v))).collect();
        (st, hd, n(body))
    };
    let zero = format!("sha256:{}", "0".repeat(64));
    let kinds = [
        (Method::GET, "app/manifests/1".to_string(), ""),
        (Method::HEAD, "app/manifests/1".to_string(), ""),
        (Method::GET, format!("app/blobs/{zero}"), ""),
        (Method::HEAD, format!("app/blobs/{zero}"), ""),
        (Method::GET, "app/tags/list".to_string(), ""),
        (Method::GET, format!("app/referrers/{zero}"), ""),
        (Method::POST, "app/blobs/uploads/".to_string(), "layer"),
        (Method::PATCH, "app/blobs/uploads/x".to_string(), "layer"),
        (Method::PUT, "app/manifests/1".to_string(), "{}"),
        (Method::DELETE, "app/manifests/1".to_string(), ""),
    ];
    for (m, rel, body) in &kinds {
        for who in [None, Some("dev")] {
            let private = ask(m, &format!("/v2/opriv/{rel}"), who, body, None);
            let unknown = ask(m, &format!("/v2/onone/{rel}"), who, body, None);
            assert_eq!(unknown, named(private), "{m} {rel} {who:?}");
        }
    }
    // What they are: the registry's challenge, and its NAME_UNKNOWN.
    let at = "/v2/onone/app/manifests/1";
    let (st, hd, _) = ask(&Method::GET, at, None, "", None);
    assert_eq!(st, 401);
    assert!(hd.contains(&("www-authenticate".into(), "Basic realm=\"pkgpod\"".into())));
    assert!(hd.contains(&("vary".into(), "Authorization".into())));
    let (st, hd, body) = ask(&Method::GET, at, Some("dev"), "", None);
    assert_eq!(st, 404, "{body}");
    let version: (String, String) = (
        "docker-distribution-api-version".into(),
        "registry/2.0".into(),
    );
    assert!(hd.contains(&version), "{hd:?}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["errors"][0]["code"], "NAME_UNKNOWN", "{body}");
    let message = &v["errors"][0]["message"];
    assert_eq!(message, "no repository holds onone/app", "{body}");
    // A file tree at a host's root keeps the /v2/ no registry claims.
    for who in [None, Some("dev")] {
        let (st, hd, body) = ask(&Method::GET, at, who, "", Some("files.test"));
        assert_eq!(st, 404, "{who:?}: {body}");
        assert!(!hd.iter().any(|(k, _)| *k == version.0), "{who:?}: {hd:?}");
    }
}

/// Whether docker is here and runs.
fn docker_runs() -> bool {
    let probe = Command::new("docker").arg("info").output();
    probe.is_ok_and(|o| o.status.success())
}

/// docker with a config directory of its own under `dir`; the tags it
/// names are removed before and when it is dropped, also when an
/// assertion fails, and no other.
struct Docker {
    dir: PathBuf,
    tags: Vec<String>,
}

impl Docker {
    fn new(dir: PathBuf, tags: &[String]) -> Docker {
        std::fs::create_dir_all(dir.join("cfg")).unwrap();
        let tags = tags.to_vec();
        let d = Docker { dir, tags };
        for t in &d.tags {
            d.run(&["rmi", "-f", t]);
        }
        d
    }

    /// docker `args`, with `stdin` if given: (ok, output).
    fn run_in(&self, args: &[&str], stdin: Option<&str>) -> (bool, String) {
        use std::io::Write;
        let mut c = Command::new("docker");
        c.env("DOCKER_CONFIG", self.dir.join("cfg"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        if let Some(i) = stdin {
            ch.stdin.take().unwrap().write_all(i.as_bytes()).unwrap();
        }
        drop(ch.stdin.take());
        let o = ch.wait_with_output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout) + String::from_utf8_lossy(&o.stderr);
        (o.status.success(), out.into_owned())
    }

    fn run(&self, args: &[&str]) -> (bool, String) {
        self.run_in(args, None)
    }

    /// docker `args`, which must succeed: its output.
    fn ok(&self, args: &[&str]) -> String {
        let (ok, out) = self.run(args);
        assert!(ok, "docker {args:?}: {out}");
        out
    }

    fn login(&self, host: &str, tok: &str) {
        let args = ["login", host, "-u", "token", "--password-stdin"];
        let (ok, out) = self.run_in(&args, Some(tok));
        assert!(ok, "{out}");
    }

    /// An image `tag` built here, from nothing (no network), whose
    /// /hello.txt says `text`.
    fn build(&self, tag: &str, text: &str) {
        let d = self
            .dir
            .join(format!("ctx-{}", tag.replace(['/', ':'], "_")));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("hello.txt"), text).unwrap();
        let file = "FROM scratch\nCOPY hello.txt /hello.txt\n";
        std::fs::write(d.join("Dockerfile"), file).unwrap();
        self.ok(&["build", "-q", "-t", tag, d.to_str().unwrap()]);
    }

    /// The /hello.txt of image `tag`.
    fn content(&self, tag: &str) -> String {
        let id = self.ok(&["create", tag, "/x"]).trim().to_string();
        let (ok, out) = self.run(&["cp", &format!("{id}:/hello.txt"), "-"]);
        self.run(&["rm", &id]);
        assert!(ok, "{out}");
        out
    }
}

impl Drop for Docker {
    fn drop(&mut self) {
        for t in &self.tags {
            self.run(&["rmi", "-f", t]);
        }
    }
}

/// An OCI proxy of another pkgpod's registry, and a group of a hosted
/// registry and the proxy, with docker.
#[test]
fn oci_proxy_and_group_with_docker() {
    if !docker_runs() {
        return;
    }
    let up = Server::start();
    up.mkrepo("img --format oci -s visibility=public");
    let ut = up.mktoken("w --repos img --write");
    let s = Server::start();
    s.mkrepo("mine --format oci -s visibility=public");
    let st = s.mktoken("w --repos mine --write");
    let upstream = format!("upstream=http://127.0.0.1:{}/img", up.serve_port);
    s.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s visibility=public"
    ));
    s.mkrepo("og --format oci -k group -s members=mine,op -s visibility=public");
    let unique = format!("pkgpod {} {}", up.serve_port, s.serve_port);
    let uhost = format!("127.0.0.1:{}", up.serve_port);
    let host = format!("127.0.0.1:{}", s.serve_port);
    let tags = [
        format!("{uhost}/img/up:1"),
        format!("{host}/mine/own:1"),
        format!("{host}/op/up:1"),
        format!("{host}/og/up:1"),
        format!("{host}/og/own:1"),
    ];
    let d = Docker::new(s.dir.path().join("docker"), &tags);
    // Upstream: an image pushed there.
    d.login(&uhost, &ut);
    d.build(&tags[0], &format!("{unique} upstream"));
    d.ok(&["push", &tags[0]]);
    d.run(&["rmi", "-f", &tags[0]]);
    // Ours: one pushed to the hosted member.
    d.login(&host, &st);
    d.build(&tags[1], &format!("{unique} ours"));
    d.ok(&["push", &tags[1]]);
    d.run(&["rmi", "-f", &tags[1]]);
    d.run(&["logout", &host]);
    // Through the proxy, anonymous.
    d.ok(&["pull", &tags[2]]);
    assert!(d.content(&tags[2]).contains(&format!("{unique} upstream")));
    let cache = s.json(&["cache", "list", "op"]).to_string();
    assert!(
        cache.contains("up/manifests/1") && cache.contains("up/blobs/sha256:"),
        "{cache}"
    );
    // Through the group: ours from the hosted member, the other through
    // the proxy.
    d.ok(&["pull", &tags[4]]);
    assert!(d.content(&tags[4]).contains(&format!("{unique} ours")));
    d.ok(&["pull", &tags[3]]);
    // With the upstream gone, from the cache (tags as they were).
    s.cli(&["repo", "set", "op", "metadata_minutes=0"]).unwrap();
    drop(up);
    for t in &tags[2..4] {
        d.run(&["rmi", "-f", t]);
    }
    d.ok(&["pull", &tags[2]]);
    assert!(d.content(&tags[2]).contains(&format!("{unique} upstream")));
    // Pushing to the proxy or the group is refused.
    assert!(!d.run(&["push", &tags[3]]).0);
    // A pinned tag keeps its manifests and layers over the size limit;
    // what the cache names passes the deep check.
    let out = s.cli(&["cache", "pin", "op", "up/manifests/1"]).unwrap();
    let n: usize = out.split_whitespace().next().unwrap().parse().unwrap();
    assert!(n >= 1, "the tag's manifest and what it names: {out}");
    // (docker fetched only what its own store lacked: what the cached
    // manifests name and the cache has is pinned.)
    let cache = s.json(&["cache", "list", "op"]);
    let rows = cache["rows"].as_array().unwrap();
    let pinned = rows.iter().filter(|r| r["pinned"] == true).count();
    assert!(pinned >= 1 && n >= pinned, "{cache}");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && !out.contains("missing"), "{out}");
    // A registry named by its host, as docker names it.
    s.mkrepo("hub --format oci -k proxy -s upstream=docker.io");
}

/// A group of registries with a private member, as
/// [`effective_public_group_with_a_private_member_is_read_as_private`]
/// has it of every format: what a tag names, the tags list and a blob
/// there are each caller's own, varying by Authorization; a group of
/// public members is kept by any.
#[test]
fn oci_groups_with_a_private_member_are_kept_by_clients_only() {
    let s = Server::start();
    // opriv is made private once the public group lists it.
    s.mkrepo("opriv --format oci -s visibility=public");
    s.mkrepo("opub --format oci -s visibility=public");
    s.mkrepo("ogrp --format oci -k group -s members=opriv,opub -s visibility=public");
    s.mkrepo("oall --format oci -k group -s members=opub -s visibility=public");
    s.cli(&["repo", "set", "opriv", "visibility=private"])
        .unwrap();
    let tok = s.mktoken("ci --repos opriv,opub,ogrp --write");
    let (reg, anon) = (Reg::of(&s, Some(&tok)), Reg::of(&s, None));
    let (_, _, layer) = reg.push_image("opriv/app", "1", b"PRIVATE-LAYER");
    reg.push_image("opub/app", "1", b"PUBLIC-SQUAT!");
    let private_layer = format!("/v2/ogrp/app/blobs/{layer}");
    for (m, path) in [
        (Method::GET, "/v2/ogrp/app/manifests/1"),
        (Method::HEAD, "/v2/ogrp/app/manifests/1"),
        (Method::GET, "/v2/ogrp/app/tags/list"),
        (Method::GET, private_layer.as_str()),
    ] {
        for who in [&anon, &reg] {
            let r = reg_ask(who, m.clone(), path, None);
            let at = format!("{m} {path} with credentials: {}", who.tok.is_some());
            assert!(
                r.vary.contains("Authorization"),
                "{at}: {} {}",
                r.status,
                r.vary
            );
            if r.status == 200 {
                let mine = r.cache == "no-cache" || r.cache.starts_with("private");
                assert!(mine, "{at}: {}", r.cache);
            }
        }
    }
    let r = reg_ask(&anon, Method::GET, "/v2/oall/app/manifests/1", None);
    assert_eq!(
        (r.status, r.cache.as_str(), r.vary.as_str()),
        (200, "no-cache", "")
    );
}

/// What a tag names, and the tags list, change in place: asked again
/// each time.
#[test]
fn oci_tags_are_revalidated() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    let tok = s.mktoken("ci --repos img --write");
    let reg = Reg::of(&s, Some(&tok));
    let (_, _, layer) = reg.push_image("img/app", "1.0", &[7u8; 1000]);
    for path in ["/v2/img/app/manifests/1.0", "/v2/img/app/tags/list"] {
        let r = reg_ask(&reg, Method::GET, path, None);
        let ok = (r.status, r.cache.as_str());
        assert_eq!(ok, (200, "private, no-cache"), "{path}");
        assert!(r.vary.contains("Authorization"), "{path}: {}", r.vary);
    }
    let r = reg_ask(
        &reg,
        Method::GET,
        &format!("/v2/img/app/blobs/{layer}"),
        None,
    );
    assert_eq!(r.status, 200);
    assert!(r.cache.starts_with("private"), "{}", r.cache);
}

/// What a registry names by its content, a blob and a manifest by its
/// digest, never changes: a public repository's are kept a year by any
/// cache, never asked again (`immutable`), a HEAD's and a 304's saying
/// so too; an answer to a request with credentials by its client alone.
#[test]
fn oci_cache_a_public_blob_is_immutable() {
    let s = Server::start();
    s.mkrepo("opub --format oci -s visibility=public");
    let tok = s.mktoken("ci --repos opub --write");
    let (reg, anon) = (Reg::of(&s, Some(&tok)), Reg::of(&s, None));
    let (m, digest, layer) = reg.push_image("opub/app", "1.0.0", b"hello layer");
    let blob = format!("/v2/opub/app/blobs/{layer}");
    let by_digest = format!("/v2/opub/app/manifests/{digest}");
    for path in [&blob, &by_digest] {
        let ok = reg_ask(&anon, Method::GET, path, None);
        let got = (ok.status, ok.cache.as_str(), ok.vary.as_str());
        assert_eq!(got, (200, OCI_YEAR, ""), "{path}");
        assert!(!ok.etag.is_empty(), "{path}");
        for (m, inm, st) in [
            (Method::HEAD, None, 200),
            (Method::GET, Some(ok.etag.as_str()), 304),
            (Method::HEAD, Some(ok.etag.as_str()), 304),
        ] {
            let r = reg_ask(&anon, m.clone(), path, inm);
            assert_eq!(
                (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
                (st, OCI_YEAR, "", ok.etag.as_str()),
                "{m} {path} If-None-Match {inm:?}"
            );
        }
        let r = reg_ask(&reg, Method::GET, path, None);
        let mine = (r.status, r.cache.as_str());
        let want = (200, "private, max-age=31536000, immutable");
        assert_eq!(mine, want, "{path} with credentials");
        assert!(r.vary.contains("Authorization"), "{path}: {}", r.vary);
    }
    // A manifest's ETag is its digest.
    let r = reg_ask(&anon, Method::GET, &by_digest, None);
    assert_eq!(r.etag, format!("\"{digest}\""));
    assert_eq!(r.body, m);
}

/// A repository that is not public has its blobs and manifests by
/// digest kept by its client alone (`private`, varying by
/// Authorization), for a year as a public one's; so has a group with
/// such a member, which passes its member's answer on.
#[test]
fn oci_cache_a_private_blob_is_private() {
    let s = Server::start();
    s.mkrepo("opriv --format oci");
    s.mkrepo("ogrp --format oci -k group -s members=opriv");
    let tok = s.mktoken("ci --repos opriv,ogrp --write");
    let reg = Reg::of(&s, Some(&tok));
    let (_, digest, layer) = reg.push_image("opriv/app", "1.0.0", b"hello layer");
    let mine = "private, max-age=31536000, immutable";
    for repo in ["opriv", "ogrp"] {
        for path in [
            format!("/v2/{repo}/app/blobs/{layer}"),
            format!("/v2/{repo}/app/manifests/{digest}"),
        ] {
            for m in [Method::GET, Method::HEAD] {
                let r = reg_ask(&reg, m.clone(), &path, None);
                assert_eq!((r.status, r.cache.as_str()), (200, mine), "{m} {path}");
                assert!(r.vary.contains("Authorization"), "{m} {path}: {}", r.vary);
                let n = reg_ask(&reg, m.clone(), &path, Some(&r.etag));
                assert_eq!((n.status, n.cache.as_str()), (304, mine), "{m} {path}");
                assert!(n.vary.contains("Authorization"), "{m} {path}: {}", n.vary);
            }
            let r = reg_ask(&Reg::of(&s, None), Method::GET, &path, None);
            assert_eq!(r.status, 401, "{path}");
        }
    }
}

/// What a tag names changes in place: asked again each time
/// (`no-cache`), by its ETag, the manifest's digest, which an
/// If-None-Match names to be answered 304 with the ETag and the
/// Cache-Control, no body; a HEAD has the GET's headers. A tag pushed
/// again names another manifest: the old ETag gets it whole.
#[test]
fn oci_cache_a_manifest_by_tag_is_revalidated_by_its_etag() {
    let s = Server::start();
    s.mkrepo("opub --format oci -s visibility=public");
    let tok = s.mktoken("ci --repos opub --write");
    let (reg, anon) = (Reg::of(&s, Some(&tok)), Reg::of(&s, None));
    let (m, digest, _) = reg.push_image("opub/app", "1.0.0", b"hello layer");
    let path = "/v2/opub/app/manifests/1.0.0";
    let etag = format!("\"{digest}\"");
    let r = reg_ask(&anon, Method::GET, path, None);
    assert_eq!(
        (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
        (200, "no-cache", "", etag.as_str())
    );
    assert_eq!(r.body, m);
    let h = anon.req(Method::HEAD, path).send().unwrap();
    assert_eq!(h.status().as_u16(), 200);
    for k in [
        "content-type",
        "content-length",
        "docker-content-digest",
        "etag",
        "cache-control",
    ] {
        assert!(h.headers().contains_key(k), "HEAD {k}");
    }
    assert_eq!(h.headers()["content-length"], m.len().to_string().as_str());
    assert_eq!(h.headers()["etag"], etag.as_str());
    let weak = format!("W/{etag}");
    for m in [Method::GET, Method::HEAD] {
        for inm in [etag.as_str(), weak.as_str(), "\"other\", *"] {
            let r = anon.req(m.clone(), path).header("if-none-match", inm);
            let r = r.send().unwrap();
            let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
            let got = (
                r.status().as_u16(),
                h("cache-control"),
                h("etag"),
                h("docker-content-digest"),
                h("content-type"),
            );
            let no_cache = Some("no-cache".to_string());
            let want = (
                304,
                no_cache,
                Some(etag.clone()),
                Some(digest.clone()),
                None,
            );
            assert_eq!(got, want, "{m} {inm}");
            assert!(r.bytes().unwrap().is_empty(), "{m} {inm}");
        }
    }
    // With credentials: the client's alone, revalidated all the same.
    let r = reg_ask(&reg, Method::GET, path, Some(&etag));
    assert_eq!((r.status, r.cache.as_str()), (304, "private, no-cache"));
    assert!(r.vary.contains("Authorization"), "{}", r.vary);
    // Pushed again: the tag names another manifest.
    let (m2, digest2, _) = reg.push_image("opub/app", "1.0.0", b"hello again");
    assert_ne!(digest2, digest);
    let r = reg_ask(&anon, Method::GET, path, Some(&etag));
    assert_eq!(
        (r.status, r.etag.as_str(), r.body.as_str()),
        (200, format!("\"{digest2}\"").as_str(), m2.as_str())
    );
}

/// A proxy's manifest is answered as a hosted repository's: by a tag
/// revalidated by its ETag, the digest (none was sent), a 304 to an
/// If-None-Match that names it; by its digest, and its blobs, kept a
/// year. A public group passes either on, its hosted member's and its
/// proxy's alike.
#[test]
fn oci_cache_a_proxied_manifest_has_an_etag() {
    let up = Server::start();
    up.mkrepo("img --format oci -s visibility=public");
    let ut = up.mktoken("w --repos img --write");
    let upreg = Reg::of(&up, Some(&ut));
    let (_, digest, layer) = upreg.push_image("img/app", "1.0.0", b"hello layer");
    let s = Server::start();
    s.mkrepo("mine --format oci -s visibility=public");
    let upstream = format!("upstream=http://127.0.0.1:{}/img", up.serve_port);
    s.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s visibility=public"
    ));
    s.mkrepo("og --format oci -k group -s members=mine,op -s visibility=public");
    let wt = s.mktoken("w --repos mine --write");
    let reg = Reg::of(&s, Some(&wt));
    let (_, own_digest, own_layer) = reg.push_image("mine/own", "1.0.0", b"own layer!!");
    let anon = Reg::of(&s, None);
    for (path, digest, layer) in [
        ("/v2/op/app", &digest, &layer),
        ("/v2/og/app", &digest, &layer),
        ("/v2/og/own", &own_digest, &own_layer),
    ] {
        let etag = format!("\"{digest}\"");
        let tag = format!("{path}/manifests/1.0.0");
        for m in [Method::GET, Method::HEAD] {
            for (inm, st) in [(None, 200), (Some(etag.as_str()), 304)] {
                let r = reg_ask(&anon, m.clone(), &tag, inm);
                assert_eq!(
                    (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
                    (st, "no-cache", "", etag.as_str()),
                    "{m} {tag} If-None-Match {inm:?}"
                );
            }
        }
        for named in [
            format!("{path}/manifests/{digest}"),
            format!("{path}/blobs/{layer}"),
        ] {
            let r = reg_ask(&anon, Method::GET, &named, None);
            let got = (r.status, r.cache.as_str(), r.vary.as_str());
            assert_eq!(got, (200, OCI_YEAR, ""), "{named}: {}", r.body);
            let n = reg_ask(&anon, Method::GET, &named, Some(&r.etag));
            assert_eq!((n.status, n.cache.as_str()), (304, OCI_YEAR), "{named}");
        }
    }
}

/// A pin of an OCI proxy's tag reaches what the tag names, which the
/// cache keeps in rows of their own: its manifest by its digest (which
/// another tag of the same manifest, asked for later, names now), the
/// manifest's config and layers; an index's platform manifests, and
/// theirs; the tag is pinned itself (it was not). An unpin lets them
/// go; an evict of a tag removes it alone.
#[test]
fn oci_pin_a_proxy_tag_reaches_what_it_names() {
    let up = Server::start();
    up.mkrepo("img --format oci -s visibility=public");
    let ut = up.mktoken("w --repos img --write");
    let upreg = Reg::of(&up, Some(&ut));
    let (m1, d1, l1) = upreg.push_image("img/app", "1.0.0", b"hello layer");
    assert_eq!(
        upreg.manifest("img/app", "latest", OCI_M, &m1),
        (201, d1.clone())
    );
    let (m2, d2, l2) = upreg.push_image("img/app", "amd64", b"acme amd64 layer");
    let (m3, d3, l3) = upreg.push_image("img/app", "arm64", b"acme arm64 layer");
    let ix = image_index(&[
        (&d2, m2.len(), Some("amd64")),
        (&d3, m3.len(), Some("arm64")),
    ]);
    let (st, dix) = upreg.manifest("img/app", "multi", OCI_INDEX, &ix);
    assert_eq!(st, 201, "{dix}");
    let cfg = digest_of(b"{}");
    let s = Server::start();
    let upstream = format!("upstream=http://127.0.0.1:{}/img", up.serve_port);
    s.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s visibility=public"
    ));
    let anon = Reg::of(&s, None);
    let asked = [
        "app/manifests/1.0.0".to_string(),
        "app/manifests/latest".to_string(),
        "app/manifests/multi".to_string(),
        format!("app/manifests/{d2}"),
        format!("app/manifests/{d3}"),
        format!("app/blobs/{cfg}"),
        format!("app/blobs/{l1}"),
        format!("app/blobs/{l2}"),
        format!("app/blobs/{l3}"),
    ];
    for p in &asked {
        let r = reg_ask(&anon, Method::GET, &format!("/v2/op/{p}"), None);
        assert_eq!(r.status, 200, "{p}: {}", r.body);
    }
    cached_all(&s, "op", &asked.iter().collect::<Vec<_>>());
    // The image's manifest by its digest is named by the later tag.
    let cache = s.json(&["cache", "list", "op"]);
    let by_digest = format!("app/manifests/{d1}");
    let rows = cache["rows"].as_array().unwrap();
    let row = rows.iter().find(|r| r["path"] == by_digest.as_str());
    assert_eq!(row.unwrap()["version"], "latest", "{cache}");
    // The cache's paths, and those of them pinned.
    let paths = |pinned: bool| -> Vec<String> {
        let cache = s.json(&["cache", "list", "op"]);
        let mut v: Vec<String> = cache["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| !pinned || r["pinned"] == true)
            .map(|r| r["path"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    let sorted = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v
    };
    assert_eq!(paths(true), Vec::<String>::new());
    s.cli(&["cache", "pin", "op", "app/manifests/1.0.0"])
        .unwrap();
    let image = [
        "app/manifests/1.0.0".to_string(),
        format!("app/manifests/{d1}"),
        format!("app/blobs/{cfg}"),
        format!("app/blobs/{l1}"),
    ];
    assert_eq!(paths(true), sorted(&image));
    s.cli(&["cache", "unpin", "op", "app/manifests/1.0.0"])
        .unwrap();
    assert_eq!(paths(true), Vec::<String>::new());
    s.cli(&["cache", "pin", "op", "app/manifests/multi"])
        .unwrap();
    let index = [
        "app/manifests/multi".to_string(),
        format!("app/manifests/{dix}"),
        format!("app/manifests/{d2}"),
        format!("app/manifests/{d3}"),
        format!("app/blobs/{cfg}"),
        format!("app/blobs/{l2}"),
        format!("app/blobs/{l3}"),
    ];
    assert_eq!(paths(true), sorted(&index));
    let all = paths(false);
    assert!(all.contains(&"app/manifests/multi".to_string()), "{all:?}");
    s.cli(&["cache", "evict", "op", "app/manifests/multi", "-y"])
        .unwrap();
    let left: Vec<String> = all
        .into_iter()
        .filter(|p| p != "app/manifests/multi")
        .collect();
    assert_eq!(paths(false), left);
    assert_eq!(paths(true), sorted(&index[1..]));
}

/// An unpin of an OCI proxy's tag lets go only what no other pinned
/// tag reaches: the config and the layer another pinned tag's image
/// shares stay pinned, and so does a manifest another pinned tag names
/// (they were unpinned with the tag), and a platform manifest a pinned
/// index names stays pinned when it is unpinned itself. A pinned tag is
/// pinned itself. A pin reaches the manifest its tag names now, not one
/// an earlier fetch of the tag kept (it reached that too).
#[test]
fn oci_pin_shared_config_and_layers_stay_pinned_while_another_tag_reaches_them() {
    let up = Server::start();
    up.mkrepo("img --format oci -s visibility=public");
    let ut = up.mktoken("w --repos img --write");
    let upreg = Reg::of(&up, Some(&ut));
    // Two images of one config and one shared layer, each with a
    // layer of its own, and an index of both.
    let cfg = upreg.blob("img/app", b"{}");
    let shared = upreg.blob("img/app", b"hello shared layer");
    let mut images = Vec::new();
    for (tag, own) in [("1.0.0", "hello one"), ("2.0.0", "acme two")] {
        let l = upreg.blob("img/app", own.as_bytes());
        let m = image_manifest(&cfg, &[(&shared, 18), (&l, own.len())], None);
        let (st, d) = upreg.manifest("img/app", tag, OCI_M, &m);
        assert_eq!(st, 201, "{d}");
        images.push((m, d, l));
    }
    let (m1, d1, l1) = images[0].clone();
    let (m2, d2, l2) = images[1].clone();
    let ix = image_index(&[
        (&d1, m1.len(), Some("amd64")),
        (&d2, m2.len(), Some("arm64")),
    ]);
    let (st, dix) = upreg.manifest("img/app", "multi", OCI_INDEX, &ix);
    assert_eq!(st, 201, "{dix}");
    let s = Server::start();
    let upstream = format!("upstream=http://127.0.0.1:{}/img", up.serve_port);
    s.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s metadata_minutes=0 -s visibility=public"
    ));
    let anon = Reg::of(&s, None);
    let pull = |p: &str| {
        let r = reg_ask(&anon, Method::GET, &format!("/v2/op/{p}"), None);
        assert_eq!(r.status, 200, "{p}: {}", r.body);
    };
    let tag = |t: &str| format!("app/manifests/{t}");
    let (t1, t2, tm) = (tag("1.0.0"), tag("2.0.0"), tag("multi"));
    let (m_1, m_2, m_ix) = (tag(&d1), tag(&d2), tag(&dix));
    let blob = |d: &str| format!("app/blobs/{d}");
    let (b_cfg, b_sh, b_1, b_2) = (blob(&cfg), blob(&shared), blob(&l1), blob(&l2));
    let pulled = [&t1, &t2, &tm, &b_cfg, &b_sh, &b_1, &b_2];
    for p in pulled {
        pull(p);
    }
    cached_all(&s, "op", &pulled);
    let pinned = || -> Vec<String> {
        let cache = s.json(&["cache", "list", "op"]);
        let mut v: Vec<String> = cache["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["pinned"] == true)
            .map(|r| r["path"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    let sorted = |v: &[&String]| {
        let mut v: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        v.sort();
        v
    };
    let cache = |action: &str, p: &str| {
        s.cli(&["cache", action, "op", p]).unwrap();
    };
    cache("pin", &t1);
    cache("pin", &t2);
    let both = [&t1, &t2, &m_1, &m_2, &b_cfg, &b_sh, &b_1, &b_2];
    assert_eq!(pinned(), sorted(&both));
    // The first tag's image goes; what the second's shares stays.
    cache("unpin", &t1);
    let second = [&t2, &m_2, &b_cfg, &b_sh, &b_2];
    assert_eq!(pinned(), sorted(&second));
    cache("unpin", &t2);
    assert_eq!(pinned(), Vec::<String>::new());
    // A platform manifest a pinned index names stays pinned; with the
    // index, what the tag still pinned reaches stays.
    cache("pin", &tm);
    cache("pin", &t2);
    let all = [&tm, &t2, &m_ix, &m_1, &m_2, &b_cfg, &b_sh, &b_1, &b_2];
    assert_eq!(pinned(), sorted(&all));
    cache("unpin", &m_1);
    assert_eq!(pinned(), sorted(&all));
    cache("unpin", &tm);
    assert_eq!(pinned(), sorted(&second));
    // A tag moved upstream: its pin reaches what it names now, not the
    // manifest an earlier fetch of it kept.
    cache("unpin", &t2);
    assert_eq!(
        upreg.manifest("img/app", "2.0.0", OCI_M, &m1),
        (201, d1.clone())
    );
    pull(&t2);
    cache("pin", &t2);
    let first = [&m_1, &b_cfg, &b_sh, &b_1];
    assert_eq!(pinned(), sorted(&[&[&t2], &first[..]].concat()));
    // Two tags of one manifest: the other one keeps it.
    assert_eq!(
        upreg.manifest("img/app", "also", OCI_M, &m1),
        (201, d1.clone())
    );
    let ta = tag("also");
    pull(&ta);
    cache("pin", &ta);
    cache("unpin", &t2);
    assert_eq!(pinned(), sorted(&[&[&ta], &first[..]].concat()));
    cache("unpin", &ta);
    assert_eq!(pinned(), Vec::<String>::new());
}

/// The server's own failures are told in words that name nothing of
/// the server: a manifest's push and delete the database does not record
/// answer 500 UNKNOWN "internal error".
#[test]
fn oci_error_bodies_name_no_path() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    let tok = s.mktoken("ci --repos img --write");
    let reg = Reg::of(&s, Some(&tok));
    let cfg = reg.blob("img/app", b"{}");
    let m = image_manifest(&cfg, &[], None);
    assert_eq!(reg.manifest("img/app", "1.0", OCI_M, &m).0, 201);
    no_versions(&s);
    let error =
        json!({"errors": [{"code": "UNKNOWN", "message": "internal error", "detail": null}]});
    let r = reg
        .req(Method::DELETE, "/v2/img/app/manifests/1.0")
        .send()
        .unwrap();
    let failed = (500, error);
    assert_eq!((r.status().as_u16(), r.json::<Value>().unwrap()), failed);
    let (st, said) = reg.manifest("img/app", "1.1", OCI_M, &m);
    assert_eq!((st, serde_json::from_str::<Value>(&said).unwrap()), failed);
}

#[test]
fn oci_registry_protocol() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let v2 = s.cli(&["repo", "create", "v2", "--format", "files"]);
    assert!(v2.is_err(), "v2 is kept");
    let tok = s.mktoken("ci --repos img --write");
    let tok2 = s.mktoken("ci2 --repos other --write");
    let (reg, anon) = (Reg::of(&s, Some(&tok)), Reg::of(&s, None));
    let get = |path: &str| reg.req(Method::GET, path).send().unwrap();
    // The version check: 401 with a challenge without credentials.
    let r = anon.req(Method::GET, "/v2/").send().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let challenge = r.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.starts_with("Basic"), "{challenge}");
    assert_eq!(reg.status(Method::GET, "/v2/"), 200);

    let cfg = reg.blob("img/app", b"{}");
    let layer = reg.blob("img/app", &vec![7u8; 100_000]);
    // A manifest naming a blob not uploaded is refused.
    let missing = format!("sha256:{}", "e".repeat(64));
    let lost = image_manifest(&cfg, &[(&missing, 1)], None);
    let (st, body) = reg.manifest("img/app", "1.0", OCI_M, &lost);
    assert_eq!(st, 400);
    assert!(body.contains("MANIFEST_BLOB_UNKNOWN"), "{body}");
    let m = image_manifest(&cfg, &[(&layer, 100_000)], None);
    let (st, digest) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    // Pull by tag and by digest.
    let r = get("/v2/img/app/manifests/1.0");
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-type"], OCI_M);
    assert_eq!(r.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(r.text().unwrap(), m);
    let by_digest = format!("/v2/img/app/manifests/{digest}");
    assert_eq!(reg.status(Method::HEAD, &by_digest), 200);
    // Pulls counted: a GET of the tagged manifest by tag or by digest;
    // not a HEAD, nor its blobs.
    assert_eq!(reg.status(Method::GET, &by_digest), 200);
    let d = s.json(&["downloads", "img"]);
    assert_eq!(d["total"], 2, "{d}");
    assert_eq!(d["packages"][0]["name"], "app", "{d}");
    assert_eq!(d["packages"][0]["version"], "1.0", "{d}");
    let r = reg.req(Method::GET, &format!("/v2/img/app/blobs/{layer}"));
    let r = r.header("range", "bytes=0-9").send().unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().unwrap().as_ref(), &[7u8; 10]);
    // A signature referring to it, and the referrers API.
    let sig_cfg = reg.blob("img/app", b"{\"sig\":1}");
    let sig_m = image_manifest(&sig_cfg, &[], Some(&digest));
    let (st, sig) = reg.manifest("img/app", &digest_of(sig_m.as_bytes()), OCI_M, &sig_m);
    assert_eq!(st, 201, "{sig}");
    let refs: Value = get(&format!("/v2/img/app/referrers/{digest}"))
        .json()
        .unwrap();
    assert_eq!(refs["manifests"][0]["digest"], sig.as_str(), "{refs}");
    // An index, whose children must be there.
    for (child, want) in [(&missing, 400), (&digest, 201)] {
        let index = image_index(&[(child, 1, None)]);
        let st = reg.manifest("img/app", "multi", OCI_INDEX, &index).0;
        assert_eq!(st, want, "an index of {child}");
    }
    // Tags, paged.
    for t in ["a", "b", "c"] {
        assert_eq!(reg.manifest("img/app", t, OCI_M, &m).0, 201);
    }
    let r = get("/v2/img/app/tags/list?n=2");
    assert!(r.headers()["link"].to_str().unwrap().contains("last=a"));
    let t: Value = r.json().unwrap();
    assert_eq!(t["tags"], json!(["1.0", "a"]));
    let t: Value = get("/v2/img/app/tags/list?last=b").json().unwrap();
    assert_eq!(t["tags"], json!(["c", "multi"]));
    // A manifest a tag names cannot be removed by path; by the API its
    // tags go with it.
    let path = format!("app/_manifests/{digest}");
    assert!(s.cli(&["rm", "img", &path, "-y"]).is_err());
    assert_eq!(reg.status(Method::DELETE, "/v2/img/app/manifests/c"), 202);
    assert_eq!(reg.status(Method::GET, "/v2/img/app/manifests/c"), 404);
    // A delete by digest too; each is in the Activity.
    let at = format!("/v2/img/app/manifests/{sig}");
    assert_eq!(reg.status(Method::DELETE, &at), 202);
    let mut rows = audited_rows(&s, "img", "delete");
    rows.sort();
    assert_eq!(rows, [format!("delete app@{sig}"), "untag app:c".into()]);

    // Docker's own schema2 manifests, as the classic image store pushes
    // them; a blob of a few MiB in chunks; references checked.
    let big = reg.blob("img/d2", &vec![3u8; 5 << 20]);
    let c2 = reg.blob("img/d2", b"{\"d2\":1}");
    let d2m = "application/vnd.docker.distribution.manifest.v2+json";
    let schema2 = format!(
        r#"{{"schemaVersion":2,"mediaType":"{d2m}","config":{{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"{c2}","size":8}},"layers":[{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"{big}","size":{}}}]}}"#,
        5 << 20
    );
    assert_eq!(reg.manifest("img/d2", "latest", d2m, &schema2).0, 201);
    let r = get("/v2/img/d2/manifests/latest");
    assert_eq!(r.headers()["content-type"], d2m);
    assert_eq!(r.text().unwrap(), schema2);
    let r = get(&format!("/v2/img/d2/blobs/{big}"));
    assert_eq!(r.bytes().unwrap().len(), 5 << 20);
    for bad in ["sha256:xyz", "-bad", "sha512:aa"] {
        let at = format!("/v2/img/d2/manifests/{bad}");
        assert_eq!(reg.status(Method::GET, &at), 400, "{bad}");
    }

    // Open uploads are bounded per repository; those finished above do
    // not count.
    let mut started = 0;
    loop {
        let st = reg.status(Method::POST, "/v2/img/many/blobs/uploads/");
        if st != 202 {
            assert_eq!(st, 429);
            break;
        }
        started += 1;
        assert!(started <= 64, "no bound");
    }
    assert_eq!(started, 64);

    // Another repository: neither sees nor mounts img's blobs without
    // read access to img.
    let reg2 = Reg::of(&s, Some(&tok2));
    let theirs = format!("/v2/other/x/blobs/{layer}");
    assert_eq!(reg2.status(Method::GET, &theirs), 404);
    let mount = format!("/v2/other/x/blobs/uploads/?mount={layer}&from=img/app");
    let st = reg2.status(Method::POST, &mount);
    assert_eq!(st, 202, "no mount: a new upload instead");
    // With read access to both, the mount is made.
    let both = s.mktoken("both --repos img,other --write");
    assert_eq!(Reg::of(&s, Some(&both)).status(Method::POST, &mount), 201);
    assert_eq!(reg2.status(Method::HEAD, &theirs), 200);
    // Writing without the right: 403 for a known caller, 401 without.
    let uploads = "/v2/img/app/blobs/uploads/";
    let st = reg2.status(Method::POST, uploads);
    assert_eq!(st, 404, "img is not other's to see");
    assert_eq!(anon.status(Method::POST, uploads), 401);
    // Every push was a version; the catalog has the tags.
    let found = s.json(&["search", "app"]);
    assert!(found.to_string().contains("multi"), "{found}");
}

/// A mount's `from` is a name of the registry the request came to: a
/// registry at some host's root does not take every name.
#[test]
fn oci_mounts_name_a_repository_of_the_same_registry() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    s.mkrepo("rooted --format oci -s urls=http://reg.test/");
    let tok = s.mktoken("ci --repos img,other,rooted --write");
    let reg = Reg::of(&s, Some(&tok));
    let mount = |reg: &Reg, into: &str, d: &str, from: &str| {
        let at = format!("/v2/{into}/blobs/uploads/?mount={d}&from={from}");
        reg.status(Method::POST, &at)
    };
    let layer = reg.blob("img/app", b"a layer to mount");
    assert_eq!(mount(&reg, "other/x", &layer, "img/app"), 201);
    let mounted = format!("/v2/other/x/blobs/{layer}");
    assert_eq!(reg.status(Method::HEAD, &mounted), 200);
    // On the rooted registry's host, its own names: img/app there is
    // rooted's (which has no such blob), so no mount.
    let rooted = Reg {
        host: Some("reg.test"),
        ..Reg::of(&s, Some(&tok))
    };
    assert_eq!(mount(&rooted, "y", &layer, "img/app"), 202);
    let own = rooted.blob("app", b"a layer of rooted's");
    assert_eq!(mount(&rooted, "z", &own, "app"), 201);
}

/// A layer a check found changed in place (its length kept), and so
/// marked damaged, is not here to the registry: a HEAD of it (what a
/// push asks first) and a GET answer BLOB_UNKNOWN, a mount from it
/// starts an upload instead, and a manifest naming it waits for it. The
/// push of it again replaces it and drops the mark.
#[test]
fn scrub_oci_a_layer_marked_damaged_is_pushed_again() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let tok = s.mktoken("ci --repos img,other --write");
    let reg = Reg::of(&s, Some(&tok));
    let body = b"hello layer 1.0.0";
    let (m, _, layer) = reg.push_image("img/app", "1.0.0", body);
    let path = format!("/v2/img/app/blobs/{layer}");
    assert_eq!(reg.status(Method::HEAD, &path), 200);
    let hex = layer.strip_prefix("sha256:").unwrap();
    let store = s.dir.path().join("data/storages/main/store");
    let file = store.join(&hex[..2]).join(hex);
    std::fs::write(&file, b"HELLO LAYER 1.0.0").unwrap();
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(!ok && out.contains("does not have that sha256"), "{out}");
    let mark = file.with_extension("damaged");
    assert!(mark.exists(), "{out}");

    assert_eq!(reg.status(Method::HEAD, &path), 404);
    blob_unknown(&reg, &path);
    let mount = format!("/v2/other/x/blobs/uploads/?mount={layer}&from=img/app");
    assert_eq!(reg.status(Method::POST, &mount), 202);
    let (st, said) = reg.manifest("img/app", "1.0.1", OCI_M, &m);
    assert!(
        st == 400 && said.contains("MANIFEST_BLOB_UNKNOWN"),
        "{said}"
    );

    // Pushed again, as a client does after the HEAD.
    assert_eq!(reg.blob("img/app", body), layer);
    assert!(!mark.exists());
    let r = reg.req(Method::GET, &path).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().as_ref(), body);
    assert_eq!(reg.manifest("img/app", "1.0.1", OCI_M, &m).0, 201);
    assert_eq!(reg.status(Method::POST, &mount), 201);
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok, "{out}");
}

/// A blob uploaded to a repository, which no manifest names yet, is
/// that repository's alone and only while it lives: another repository
/// does not serve it by its digest, and a repository deleted and made
/// again under the same name has had nothing uploaded.
#[test]
fn oci_uploads_are_their_repositorys_until_it_is_deleted() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let tok = s.mktoken("ci --repos img,other --write");
    let reg = Reg::of(&s, Some(&tok));
    // One in chunks, one in a single request.
    let chunked: &[u8] = b"hello, a layer of acme 1.0.0";
    let layer = reg.blob("img/app", chunked);
    let single: &[u8] = b"hello, acme 1.0.0 in one request";
    let one = digest_of(single);
    let at = format!("/v2/img/app/blobs/uploads/?digest={one}");
    let r = reg.req(Method::POST, &at).body(single.to_vec()).send();
    assert_eq!(r.unwrap().status().as_u16(), 201);
    let r = reg.req(Method::GET, &format!("/v2/img/app/blobs/{layer}"));
    let r = r.send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().as_ref(), chunked);
    // A mount of `d` from `repo`/app into `repo`/copy.
    let mount = |reg: &Reg, repo: &str, d: &str| {
        let at = format!("/v2/{repo}/copy/blobs/uploads/?mount={d}&from={repo}/app");
        reg.status(Method::POST, &at)
    };
    for d in [&layer, &one] {
        let at = |repo: &str| format!("/v2/{repo}/app/blobs/{d}");
        assert_eq!(reg.status(Method::HEAD, &at("img")), 200, "{d}");
        // Mounted into another image of its own.
        assert_eq!(mount(&reg, "img", d), 201, "{d}");
        // Not another repository's, to a caller who may write both.
        blob_unknown(&reg, &at("other"));
        assert_eq!(reg.status(Method::HEAD, &at("other")), 404);
        let st = mount(&reg, "other", d);
        assert_eq!(st, 202, "no mount of {d}: a new upload instead");
    }
    // The same bytes uploaded to other are other's (and stay stored
    // when img goes).
    assert_eq!(reg.blob("other/app", chunked), layer);
    assert_eq!(reg.blob("other/app", single), one);

    // Deleted and made again: what was uploaded before is not its.
    s.cli(&["repo", "delete", "img", "-y"]).unwrap();
    s.mkrepo("img --format oci");
    let tok2 = s.mktoken("ci2 --repos img,other --write");
    let reg2 = Reg::of(&s, Some(&tok2));
    for d in [&layer, &one] {
        let at = |repo: &str| format!("/v2/{repo}/app/blobs/{d}");
        blob_unknown(&reg2, &at("img"));
        assert_eq!(reg2.status(Method::HEAD, &at("other")), 200);
        assert_eq!(mount(&reg2, "img", d), 202, "{d}");
    }
    // A blob uploaded now is its; a manifest naming an old one is not.
    let cfg = reg2.blob("img/app", b"{}");
    let at = format!("/v2/img/app/blobs/{cfg}");
    assert_eq!(reg2.status(Method::HEAD, &at), 200);
    let m = image_manifest(&cfg, &[(&layer, chunked.len())], None);
    let (st, body) = reg2.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("MANIFEST_BLOB_UNKNOWN"), "{body}");
}

/// A deleted repository's format state goes with it, and is not the
/// state of one made again under its name: the registry neither serves
/// nor mounts a blob uploaded to the deleted one, though its bytes are
/// in the store. What is uploaded to the new one is its.
#[test]
fn oci_rekey_format_state_of_a_deleted_repository_is_not_a_new_ones() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let tok = s.mktoken("ci --repos img,other --write");
    // The bytes are in the store, uploaded to img and other.
    let data: &[u8] = b"hello, a layer of acme 1.0.0";
    let reg = Reg::of(&s, Some(&tok));
    let layer = reg.blob("img/app", data);
    assert_eq!(reg.blob("other/app", data), layer);
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    let kept = |q: &str| -> i64 { c.query_row(q, [], |r| r.get(0)).unwrap() };
    let old = kept("SELECT id FROM repos WHERE name = 'img'");
    let of_old = format!("SELECT count(*) FROM format_state WHERE repo = {old}");
    assert_eq!(kept(&of_old), 1, "img's upload");
    s.cli(&["repo", "delete", "img", "-y"]).unwrap();
    assert_eq!(kept(&of_old), 0, "gone with img");
    s.mkrepo("img --format oci");
    let tok2 = s.mktoken("ci2 --repos img,other --write");
    let reg2 = Reg::of(&s, Some(&tok2));
    let at = format!("/v2/img/app/blobs/{layer}");
    blob_unknown(&reg2, &at);
    assert_eq!(reg2.status(Method::HEAD, &at), 404);
    let mount = format!("/v2/other/copy/blobs/uploads/?mount={layer}&from=img/app");
    let st = reg2.status(Method::POST, &mount);
    assert_eq!(st, 202, "no mount from img: a new upload instead");
    // Uploaded to the new img: its.
    assert_eq!(reg2.blob("img/app", data), layer);
    assert_eq!(reg2.status(Method::HEAD, &at), 200);
}

/// A blob uploaded to a repository, in one request, in parts or
/// mounted, is recorded in its format state at `uploads/<hex>`, until
/// garbage collection's grace (a day) is past. Past it, the repository
/// neither serves the blob nor takes a manifest naming it, and garbage
/// collection drops the record; uploaded again, the blob is its again.
#[test]
fn oci_kv_an_upload_is_recorded_until_the_gc_grace() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let tok = s.mktoken("ci --repos img,other --write");
    let reg = Reg::of(&s, Some(&tok));
    let data: &[u8] = b"hello, a layer of acme 1.0.0";
    let layer = digest_of(data);
    let one = reg
        .req(
            Method::POST,
            &format!("/v2/img/app/blobs/uploads/?digest={layer}"),
        )
        .body(data.to_vec())
        .send()
        .unwrap();
    assert_eq!(one.status().as_u16(), 201, "in one request");
    let cfg = reg.blob("img/app", b"{}");
    let mount = format!("/v2/other/app/blobs/uploads/?mount={layer}&from=img/app");
    assert_eq!(reg.status(Method::POST, &mount), 201, "mounted");
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    // (repository, key, how long it is kept) of every row OCI keeps.
    let rows = || -> Vec<(String, String, i64)> {
        let mut st = c
            .prepare(
                "SELECT r.name, f.key, f.expires - f.created
                 FROM format_state f JOIN repos r ON r.id = f.repo
                 WHERE f.format = 'oci' ORDER BY r.name, f.key",
            )
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let key = |d: &str| format!("uploads/{}", d.trim_start_matches("sha256:"));
    let mut want = vec![
        ("img".to_string(), key(&layer)),
        ("img".to_string(), key(&cfg)),
        ("other".to_string(), key(&layer)),
    ];
    want.sort();
    let kept = rows();
    let got: Vec<(String, String)> = kept
        .iter()
        .map(|(r, k, _)| (r.clone(), k.clone()))
        .collect();
    assert_eq!(got, want);
    for (repo, key, secs) in &kept {
        // The time it expires is taken just before the time it is put.
        assert!((86_399..=86_400).contains(secs), "{repo} {key}: {secs}");
    }
    let at = format!("/v2/img/app/blobs/{layer}");
    assert_eq!(reg.status(Method::HEAD, &at), 200);

    // Past its time, img's are not there; other's are.
    sql(
        &s,
        "UPDATE format_state SET expires = 1
         WHERE repo = (SELECT id FROM repos WHERE name = 'img')",
    );
    blob_unknown(&reg, &at);
    assert_eq!(reg.status(Method::HEAD, &at), 404);
    let m = image_manifest(&cfg, &[(&layer, data.len())], None);
    let (st, body) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("MANIFEST_BLOB_UNKNOWN"), "{body}");
    let other_at = format!("/v2/other/app/blobs/{layer}");
    assert_eq!(reg.status(Method::HEAD, &other_at), 200);
    // Garbage collection drops the expired records alone.
    s.cli(&["gc"]).unwrap();
    let left: Vec<(String, String)> = rows().into_iter().map(|(r, k, _)| (r, k)).collect();
    assert_eq!(left, [("other".to_string(), key(&layer))]);

    // Uploaded again: served, and a manifest naming it taken.
    assert_eq!(reg.blob("img/app", data), layer);
    assert_eq!(reg.blob("img/app", b"{}"), cfg);
    assert_eq!(reg.status(Method::HEAD, &at), 200);
    let (st, body) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{body}");
}

/// An upload the server could not record is not one: in one request,
/// in parts or mounted, the registry answers 500 in fixed words, never
/// the database's, and does not serve the blob. Recorded once the
/// database takes it, the blob is served.
#[test]
fn oci_kv_an_upload_not_recorded_is_a_500_in_fixed_words() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let tok = s.mktoken("ci --repos img,other --write");
    let reg = Reg::of(&s, Some(&tok));
    let data: &[u8] = b"hello, a layer of acme 1.0.0";
    let layer = reg.blob("other/app", data);
    let secret = "database disk image at /srv/acme/pkgpod.db is malformed";
    sql(
        &s,
        &format!(
            "CREATE TRIGGER no_record BEFORE INSERT ON format_state
               BEGIN SELECT RAISE(ABORT, '{secret}'); END;"
        ),
    );
    let one = || {
        reg.req(
            Method::POST,
            &format!("/v2/img/app/blobs/uploads/?digest={layer}"),
        )
        .body(data.to_vec())
        .send()
        .unwrap()
    };
    let parts = || {
        let r = reg
            .req(Method::POST, "/v2/img/app/blobs/uploads/")
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 202);
        let loc = r.headers()["location"].to_str().unwrap().to_string();
        let r = reg
            .req(Method::PATCH, &loc)
            .body(data.to_vec())
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 202);
        reg.req(Method::PUT, &format!("{loc}?digest={layer}"))
            .send()
            .unwrap()
    };
    let mounted = || {
        reg.req(
            Method::POST,
            &format!("/v2/img/app/blobs/uploads/?mount={layer}&from=other/app"),
        )
        .send()
        .unwrap()
    };
    let at = format!("/v2/img/app/blobs/{layer}");
    for (how, r) in [
        ("in one request", one()),
        ("in parts", parts()),
        ("mounted", mounted()),
    ] {
        assert_eq!(r.status().as_u16(), 500, "{how}");
        assert!(r.headers().get("location").is_none(), "{how}");
        let body: Value = r.json().unwrap();
        assert_eq!(
            body,
            json!({"errors": [{"code": "UNKNOWN", "message": "internal error", "detail": null}]}),
            "{how}"
        );
        blob_unknown(&reg, &at);
    }
    sql(&s, "DROP TRIGGER no_record;");
    assert_eq!(reg.status(Method::HEAD, &at), 404, "nothing recorded");
    let r = one();
    assert_eq!(r.status().as_u16(), 201);
    assert_eq!(reg.status(Method::HEAD, &at), 200);
}

/// An upload begun in a repository since deleted is unknown to one made
/// again under its name, to a writer of that one who holds the old
/// upload's address: neither finished (the new repository would serve
/// a blob never uploaded to it), continued, read nor cancelled there.
/// It is dropped, and does not count against the new one's uploads.
#[test]
fn oci_uploads_begun_in_a_deleted_repository_are_unknown_in_a_new_one() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    let tok = s.mktoken("ci --repos img --write");
    let reg = Reg::of(&s, Some(&tok));
    let data: &[u8] = b"hello, a layer of acme 1.0.0";
    let d = digest_of(data);
    let start = |reg: &Reg| {
        reg.req(Method::POST, "/v2/img/app/blobs/uploads/")
            .send()
            .unwrap()
    };
    // Four begun with a first chunk, and as many more as a repository
    // may have open.
    let begun: Vec<String> = (0..4)
        .map(|_| {
            let r = start(&reg);
            assert_eq!(r.status().as_u16(), 202);
            let loc = r.headers()["location"].to_str().unwrap().to_string();
            let r = reg.req(Method::PATCH, &loc).header("content-range", "0-4");
            let r = r.body(data[..5].to_vec()).send().unwrap();
            assert_eq!(r.status().as_u16(), 202);
            loc
        })
        .collect();
    for _ in 4..64 {
        assert_eq!(start(&reg).status().as_u16(), 202);
    }
    let st = start(&reg).status().as_u16();
    assert_eq!(st, 429, "img's uploads at the bound");

    s.cli(&["repo", "delete", "img", "-y"]).unwrap();
    s.mkrepo("img --format oci");
    let tok2 = s.mktoken("ci2 --repos img --write");
    let reg2 = Reg::of(&s, Some(&tok2));
    // The old uploads, none used yet, do not count against the new
    // img's: it may begin its own.
    let st = start(&reg2).status().as_u16();
    assert_eq!(st, 202, "the old uploads are not img's");
    let unknown = |r: reqwest::blocking::Response, what: &str| {
        assert_eq!(r.status().as_u16(), 404, "{what} of an old upload");
        let body = r.text().unwrap();
        assert!(body.contains("BLOB_UPLOAD_UNKNOWN"), "{what}: {body}");
    };
    let finish = format!("{}?digest={d}", begun[0]);
    let rest = |m: Method, at: &str| reg2.req(m, at).body(data[5..].to_vec()).send().unwrap();
    unknown(rest(Method::PUT, &finish), "PUT");
    unknown(rest(Method::PATCH, &begun[1]), "PATCH");
    unknown(reg2.req(Method::GET, &begun[2]).send().unwrap(), "GET");
    unknown(
        reg2.req(Method::DELETE, &begun[3]).send().unwrap(),
        "DELETE",
    );
    // Dropped: asked again, still unknown.
    unknown(rest(Method::PUT, &finish), "PUT again");
    let at = format!("/v2/img/app/blobs/{d}");
    let st = reg2.status(Method::HEAD, &at);
    assert_eq!(st, 404, "a blob never uploaded to img");
    // Its own uploads are its.
    assert_eq!(reg2.blob("img/app", data), d);
    assert_eq!(reg2.status(Method::HEAD, &at), 200);
}

#[test]
fn oci_upload_sessions_referrers_and_index_children() {
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("other --format oci");
    let tok = s.mktoken("ci --repos img --write");
    let tok2 = s.mktoken("ci2 --repos other --write");
    let (reg, reg2) = (Reg::of(&s, Some(&tok)), Reg::of(&s, Some(&tok2)));
    // An upload session is its repository's: another repository's
    // writer cannot cancel it, and an unknown one is not cancelled.
    let r = reg.req(Method::POST, "/v2/img/app/blobs/uploads/");
    let r = r.send().unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let id = r.headers()["docker-upload-uuid"].to_str().unwrap();
    let theirs = format!("/v2/other/x/blobs/uploads/{id}");
    let mine = format!("/v2/img/app/blobs/uploads/{id}");
    assert_eq!(reg2.status(Method::DELETE, &theirs), 404);
    assert_eq!(reg.status(Method::GET, &mine), 204, "still open");
    assert_eq!(reg.status(Method::DELETE, &mine), 204);
    assert_eq!(reg.status(Method::DELETE, &mine), 404);

    // A referrer's annotations are in its descriptor.
    let cfg = reg.blob("img/app", b"{}");
    let m = image_manifest(&cfg, &[], None);
    let (st, digest) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    let sig = image_manifest(&cfg, &[], Some(&digest));
    let sig = format!(
        r#"{},"annotations":{{"org.example.signer":"ci"}}}}"#,
        &sig[..sig.len() - 1]
    );
    let sig_digest = digest_of(sig.as_bytes());
    assert_eq!(reg.manifest("img/app", &sig_digest, OCI_M, &sig).0, 201);
    let refs = reg.req(Method::GET, &format!("/v2/img/app/referrers/{digest}"));
    let refs: Value = refs.send().unwrap().json().unwrap();
    let signer = &refs["manifests"][0]["annotations"]["org.example.signer"];
    assert_eq!(signer, "ci", "{refs}");

    // A manifest an index lists stays: a conflict that names the index,
    // not a denial.
    let index = image_index(&[(&digest, 1, None)]);
    let (st, idx) = reg.manifest("img/app", "multi", OCI_INDEX, &index);
    assert_eq!(st, 201, "{idx}");
    let at = format!("/v2/img/app/manifests/{digest}");
    let r = reg.req(Method::DELETE, &at).send().unwrap();
    let st = r.status().as_u16();
    let body = r.text().unwrap();
    assert_eq!(st, 409, "{body}");
    assert!(
        body.contains("MANIFEST_INVALID") && body.contains(&idx[7..]),
        "{body}"
    );
    assert_eq!(reg.status(Method::GET, &at), 200);
}

#[test]
fn oci_with_docker() {
    if !docker_runs() {
        return;
    }
    let s = Server::start();
    s.mkrepo("img --format oci");
    s.mkrepo("pub --format oci -s visibility=public");
    s.mkrepo("copy --format oci");
    let tok = s.mktoken("ci --repos img,pub,copy --write");
    let host = format!("127.0.0.1:{}", s.serve_port);
    let mine = ["img/hello:1", "pub/hello:1", "copy/hello:1"].map(|t| format!("{host}/{t}"));
    let d = Docker::new(s.dir.path().join("docker"), &mine);
    let unique = format!("pkgpod {}", s.serve_port);
    let has = |tag: &str, what: &str| {
        let content = d.content(tag);
        assert!(
            content.contains(&format!("{unique} {what}")),
            "{tag}: {content}"
        );
    };

    // A private repository: login with a token, push, remove, pull.
    d.login(&host, &tok);
    d.build(&mine[0], &format!("{unique} one"));
    d.ok(&["push", &mine[0]]);
    d.run(&["rmi", "-f", &mine[0]]);
    d.ok(&["pull", &mine[0]]);
    has(&mine[0], "one");
    // Pushed again with other content, then rolled back: the old one.
    let first = s.json(&["versions", "img"])[0]["seq"].as_i64().unwrap();
    d.build(&mine[0], &format!("{unique} two"));
    d.ok(&["push", &mine[0]]);
    let plan = s
        .cli(&["rollback", "img", &first.to_string(), "-y"])
        .unwrap();
    assert!(!plan.contains("not applied"), "{plan}");
    d.run(&["rmi", "-f", &mine[0]]);
    d.ok(&["pull", &mine[0]]);
    has(&mine[0], "one");
    // Promoted into another repository, pulled from there.
    s.cli(&["promote", "img", "copy", "hello", "-y"]).unwrap();
    d.ok(&["pull", &mine[2]]);
    has(&mine[2], "one");

    // A public repository: pushed with the token, pulled without, and
    // no push without.
    d.build(&mine[1], &format!("{unique} public"));
    d.ok(&["push", &mine[1]]);
    d.run(&["logout", &host]);
    d.run(&["rmi", "-f", &mine[1]]);
    d.ok(&["pull", &mine[1]]);
    has(&mine[1], "public");
    d.build(&mine[1], &format!("{unique} anonymous"));
    let (ok, out) = d.run(&["push", &mine[1]]);
    assert!(!ok, "anonymous push: {out}");
}

#[test]
fn oci_import_of_chosen_images() {
    let s = Server::start();
    s.mkrepo("src --format oci");
    s.mkrepo("dst --format oci");
    let tok = s.mktoken("ci --repos src,dst --write");
    let reg = Reg::of(&s, Some(&tok));
    // A two-platform image upstream.
    let mut kids = Vec::new();
    for arch in ["amd64", "arm64"] {
        let cfg = reg.blob("src/app", format!("{{\"arch\":\"{arch}\"}}").as_bytes());
        let layer = reg.blob("src/app", format!("layer for {arch}").as_bytes());
        let m = image_manifest(&cfg, &[(&layer, 13)], None);
        let (st, d) = reg.manifest("src/app", &digest_of(m.as_bytes()), OCI_M, &m);
        assert_eq!(st, 201, "{d}");
        kids.push((d, m.len(), arch));
    }
    let kids: Vec<_> = kids
        .iter()
        .map(|(d, n, a)| (d.as_str(), *n, Some(*a)))
        .collect();
    let (st, idx) = reg.manifest("src/app", "multi", OCI_INDEX, &image_index(&kids));
    assert_eq!(st, 201, "{idx}");

    let source = s.url("");
    // An import of src/app:multi with `more`, and the token when `login`.
    let import = |more: &[&str], login: bool| {
        let mut a = vec!["import", "dst", source.as_str(), "--image", "src/app:multi"];
        a.extend_from_slice(more);
        if login {
            a.extend(["--username", "token"]);
        }
        a.push("--wait");
        s.cli_in(&a, if login { tok.as_str() } else { "" })
    };
    // Without credentials a private registry says no: the job fails.
    assert!(import(&[], false).is_err());
    // All platforms: the index as it was, with its children.
    let out = import(&[], true).unwrap();
    assert!(out.contains("imported 1 image(s)"), "{out}");
    let r = reg.req(Method::GET, "/v2/dst/src/app/manifests/multi");
    let r = r.send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["docker-content-digest"], idx.as_str());
    // One platform, under a path: its manifest is the image.
    let out = import(&["--platform", "linux/arm64", "--path", "only-arm"], true).unwrap();
    assert!(out.contains("imported"), "{out}");
    let r = reg.req(Method::GET, "/v2/dst/only-arm/src/app/manifests/multi");
    let r = r.send().unwrap();
    assert_eq!(r.headers()["content-type"], OCI_M);
    let body: Value = r.json().unwrap();
    let layer = body["layers"][0]["digest"].as_str().unwrap();
    let r = reg.req(
        Method::GET,
        &format!("/v2/dst/only-arm/src/app/blobs/{layer}"),
    );
    assert_eq!(r.send().unwrap().text().unwrap(), "layer for arm64");
    // A platform the image does not have fails the job.
    assert!(import(&["--platform", "linux/s390x"], true).is_err());
}

/// An import from a registry with a path asks for its images under it
/// at the registry's root (it asked at `<path>/v2/`, which no registry
/// answers) and names them here without it. A digest is a sha256 one
/// (one of another algorithm was fetched unchecked and kept as a tag
/// named for it) and a tag a tag: else the import is refused before a
/// job starts.
#[test]
fn oci_import_ref_under_a_registry_s_path_and_sha256_digests_only() {
    let s = Server::start();
    s.mkrepo("team --format oci -s visibility=public");
    s.mkrepo("dst --format oci -s visibility=public");
    let tok = s.mktoken("ci --repos team --write");
    let (_, d, layer) = Reg::of(&s, Some(&tok)).push_image("team/app", "1.0", b"hello layer");
    let source = s.url("/team");
    let import = |image: &str, more: &[&str]| {
        let mut a = vec!["import", "dst", source.as_str(), "--image", image];
        a.extend_from_slice(more);
        s.cli(&a)
    };
    let out = import("app:1.0", &["--wait"]).unwrap();
    assert!(out.contains("imported 1 image(s)"), "{out}");
    assert!(out.contains("/v2/team/app/manifests/1.0"), "{out}");
    let get = |p: &str| send_as(Method::GET, &s.url(p), Who::Anon, "");
    let r = get("/v2/dst/app/manifests/1.0");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.h("docker-content-digest"), Some(d.clone()));
    assert_eq!(
        get(&format!("/v2/dst/app/blobs/{layer}")).body,
        "hello layer"
    );
    // By its digest, under a path here: the manifest, and no tag.
    let by_digest = format!("app@{d}");
    let out = import(&by_digest, &["--path", "kept", "--wait"]).unwrap();
    assert!(out.contains("imported 1 image(s)"), "{out}");
    assert_eq!(get(&format!("/v2/dst/kept/app/manifests/{d}")).status, 200);
    let tags: Value = serde_json::from_str(&get("/v2/dst/kept/app/tags/list").body).unwrap();
    assert_eq!(tags["tags"], json!([]), "{tags}");
    // Another algorithm's digest, a tag that is not one: refused.
    let sha512 = format!("app@sha512:{}", "a".repeat(128));
    for image in [sha512.as_str(), "app:.hidden", "app@1.0"] {
        let e = import(image, &[]).unwrap_err();
        assert!(e.contains("name@sha256"), "{image}: {e}");
    }
    let jobs = s.json(&["job", "list", "dst"]);
    assert_eq!(jobs.as_array().map(Vec::len), Some(2), "{jobs}");
}

/// A registry for imports whose layers come slowly: image `slow`'s
/// layer is a GiB it sends 1 KiB at a time, `big`'s one its length says
/// is over 16 GiB, sent the same way. When it began to send a layer,
/// and how long it sent it before its writes failed (the connection
/// closed).
#[allow(clippy::type_complexity)]
fn dribbling_registry() -> (
    String,
    std::sync::Arc<std::sync::Mutex<(Option<std::time::Instant>, Option<std::time::Duration>)>>,
) {
    use std::io::{BufRead, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::Mutex::new((None, None)));
    let s2 = seen.clone();
    let cfg = digest_of(b"{}");
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (seen, cfg) = (s2.clone(), cfg.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                let mut h = String::new();
                while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                    h.clear();
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let name = path.trim_start_matches("/v2/").split('/').next();
                let layer = digest_of(format!("{} layer", name.unwrap_or("")).as_bytes());
                let send = |c: &mut std::net::TcpStream, head: &str, body: &[u8]| {
                    let _ = write!(
                        c,
                        "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(body);
                };
                if path.contains("/manifests/") {
                    let m = image_manifest(&cfg, &[(&layer, 1 << 30)], None);
                    let head = format!("200 OK\r\nContent-Type: {OCI_M}");
                    return send(&mut c, &head, m.as_bytes());
                }
                if path.ends_with(&cfg) {
                    return send(&mut c, "200 OK", b"{}");
                }
                if !path.ends_with(&layer) {
                    return send(&mut c, "404 Not Found", b"");
                }
                let len: u64 = if name == Some("big") {
                    17 << 30
                } else {
                    1 << 30
                };
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n");
                let at = std::time::Instant::now();
                seen.lock().unwrap().0 = Some(at);
                while c.write_all(&[7u8; 1024]).is_ok() && at.elapsed().as_secs() < 60 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                seen.lock().unwrap().1 = Some(at.elapsed());
            });
        }
    });
    (base, seen)
}

/// An import is cancelled while it reads a blob (it was looked at only
/// between blobs, so a slow layer was read to its end), and it closes
/// the connection; a blob larger than a push may be (16 GiB) is not
/// read (it was taken whatever its size), and the import fails.
#[test]
fn oci_import_cancel_while_a_blob_is_read_and_a_blob_past_16_gib() {
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.mkrepo("dst --format oci");
    let (up, seen) = dribbling_registry();
    let state = |id: &str| -> (String, String) {
        let j = s.json(&["job", "show", id]);
        let f = |k: &str| j[k].as_str().unwrap_or("").to_string();
        (f("state"), f("summary"))
    };
    let ended = |id: &str| -> (String, String) {
        let t = Instant::now();
        loop {
            let st = state(id);
            if !matches!(st.0.as_str(), "queued" | "running") {
                return st;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "job {id}: {st:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let start = |image: &str| -> String {
        let out = s.cli(&["import", "dst", &up, "--image", image]).unwrap();
        out.split_whitespace().nth(1).unwrap().to_string()
    };
    let id = start("slow:1.0");
    let t = Instant::now();
    while seen.lock().unwrap().0.is_none() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "the layer is not asked"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    s.cli(&["job", "cancel", &id]).unwrap();
    let cancelled = Instant::now();
    assert_eq!(ended(&id).0, "cancelled");
    assert!(cancelled.elapsed() < Duration::from_secs(5));
    let t = Instant::now();
    while seen.lock().unwrap().1.is_none() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "the layer is still read"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Nothing of it is kept.
    let r = send_as(
        Method::GET,
        &s.url("/v2/dst/slow/manifests/1.0"),
        Who::Anon,
        "",
    );
    assert_ne!(r.status, 200);
    // A layer its length says is past 16 GiB is not read.
    *seen.lock().unwrap() = (None, None);
    let id = start("big:1.0");
    let (st, summary) = ended(&id);
    assert_eq!(st, "failed", "{summary}");
    assert!(summary.contains("larger than"), "{summary}");
}

#[test]
fn oci_at_a_host_root() {
    let s = Server::start();
    s.mkrepo("rootreg --format oci -s urls=http://reg.test/");
    // A file tree at another host's root, with a registry under a path
    // on that host too.
    s.mkrepo("site --format files -s visibility=public -s urls=http://both.test/");
    s.mkrepo("imgs --format oci -s urls=http://both.test/team/");
    let tok = s.mktoken("ci --repos rootreg,imgs,site --write");
    for (host, name) in [("reg.test", "app"), ("both.test", "team/app")] {
        let reg = Reg {
            host: Some(host),
            ..Reg::of(&s, Some(&tok))
        };
        // The version check, before any login and with one.
        let anon = Reg {
            host: Some(host),
            ..Reg::of(&s, None)
        };
        let r = anon.req(Method::GET, "/v2/").send().unwrap();
        assert_eq!(r.status().as_u16(), 401, "{host}");
        let challenge = r.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("Basic"), "{host}: {challenge}");
        let r = reg.req(Method::GET, "/v2/").send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{host}: {}", r.text().unwrap());
        let cfg = reg.blob(name, b"{}");
        let layer = reg.blob(name, b"layer");
        let m = image_manifest(&cfg, &[(&layer, 5)], None);
        let (st, out) = reg.manifest(name, "1.0", OCI_M, &m);
        assert_eq!(st, 201, "{host}: {out}");
    }
    // The file tree at both.test's root is served as before.
    let c = reqwest::blocking::Client::new();
    let r = c.put(s.url("/hello.txt")).header("host", "both.test");
    let r = r.basic_auth("token", Some(&tok)).body("hi").send().unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let r = c.get(s.url("/hello.txt")).header("host", "both.test");
    assert_eq!(r.send().unwrap().text().unwrap(), "hi");
}

#[test]
fn oci_with_docker_on_its_own_host() {
    if !docker_runs() {
        return;
    }
    // A registry at a host's root, as docker.example.org would be; docker
    // talks plain HTTP to localhost only, so the host is localhost:<port>.
    let s = Server::start();
    let host = format!("localhost:{}", s.serve_port);
    s.mkrepo(&format!("images --format oci -s urls=http://{host}/"));
    let tok = s.mktoken("ci --repos images --write");
    let image = format!("{host}/app:1");
    let d = Docker::new(s.dir.path().join("docker"), std::slice::from_ref(&image));
    d.build(&image, "own host");
    d.login(&host, &tok);
    d.ok(&["push", &image]);
    d.ok(&["rmi", &image]);
    d.ok(&["pull", &image]);
    // Its address is that host's: by another, the image is not there.
    let r = reqwest::blocking::Client::new()
        .get(s.url("/v2/images/app/tags/list"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_ne!(r.status().as_u16(), 200);
}

/// What a stand-in registry is asked: each request's path, and its
/// Authorization (empty if none).
type Asked = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// A stand-in registry, at the base URL returned: `answer` gives the
/// status line, the header lines and the body to a request's path and
/// Authorization.
fn stand_in(
    answer: impl Fn(&str, &str) -> (&'static str, String, Vec<u8>) + Send + Sync + 'static,
) -> (String, Asked) {
    use std::io::{BufRead, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let asked = Asked::default();
    let (answer, log) = (std::sync::Arc::new(answer), asked.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (answer, log) = (answer.clone(), log.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    return;
                }
                let mut auth = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        auth = v.trim().to_string();
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push((path.clone(), auth.clone()));
                let (st, hdrs, body) = answer(&path, &auth);
                let _ = write!(
                    c,
                    "HTTP/1.1 {st}\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all(&body);
            });
        }
    });
    (base, asked)
}

/// A registry's error body with `code`.
fn oci_error(code: &str) -> Vec<u8> {
    json!({"errors": [{"code": code, "message": "said so", "detail": null}]})
        .to_string()
        .into_bytes()
}

/// An anonymous `m` of `p`: its status, and its error's code and words
/// (a HEAD's: none).
fn oci_said(s: &Server, m: Method, p: &str) -> (u16, String, String) {
    let r = send_as(m, &s.url(p), Who::Anon, "");
    let v: Value = serde_json::from_str(&r.body).unwrap_or_default();
    let e = &v["errors"][0];
    let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
    (r.status, s("code"), s("message"))
}

/// An OCI proxy's upstream answers in three ways: what it has, that it
/// has nothing there (404 or 410, an unknown code, and to a proxy that
/// holds no credentials a 401 or 403 that says UNAUTHORIZED or DENIED,
/// as anonymous Docker Hub answers a repository it does not have), or a
/// failure (a server error, 429, not there at all). Not there is a 404,
/// a manifest's and a blob's alike (a blob's was a 502); a failure is
/// the proxy's own 502, a manifest's too (it was a 404, so a group went
/// on to its next member), in words that name no address.
#[test]
fn oci_upstream_not_there_is_404_and_a_failure_502() {
    let s = Server::start();
    let (up, _) = stand_in(|path, _| {
        let image = path.trim_start_matches("/v2/x/").split('/').next();
        let blob = path.contains("/blobs/");
        let unknown = if blob {
            "BLOB_UNKNOWN"
        } else {
            "MANIFEST_UNKNOWN"
        };
        match image.unwrap_or("") {
            "gone" => ("404 Not Found", String::new(), oci_error(unknown)),
            "went" => ("410 Gone", String::new(), Vec::new()),
            "named" => ("400 Bad Request", String::new(), oci_error("NAME_UNKNOWN")),
            "denied" => ("401 Unauthorized", String::new(), oci_error("UNAUTHORIZED")),
            "forbidden" => ("403 Forbidden", String::new(), oci_error("DENIED")),
            "limited" => (
                "429 Too Many Requests",
                String::new(),
                oci_error("TOOMANYREQUESTS"),
            ),
            "refused" => ("401 Unauthorized", String::new(), Vec::new()),
            // A pkgpod proxy's own failure: a code that says unknown,
            // which a server error does not mean.
            "relayed" => ("502 Bad Gateway", String::new(), oci_error(unknown)),
            _ => ("500 Internal Server Error", String::new(), Vec::new()),
        }
    });
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    let dead = format!("http://127.0.0.1:{}", dead_port());
    s.mkrepo(&format!(
        "odead --format oci -k proxy -s upstream={dead} -s visibility=public"
    ));
    let blob = format!("blobs/sha256:{}", "0".repeat(64));
    let failed = "the proxy's upstream could not be asked";
    for image in ["gone", "went", "named", "denied", "forbidden"] {
        for (what, code) in [("manifests/1", "MANIFEST_UNKNOWN"), (&blob, "BLOB_UNKNOWN")] {
            let p = format!("/v2/op/{image}/{what}");
            assert_eq!(oci_said(&s, Method::GET, &p).0, 404, "{p}");
            assert_eq!(oci_said(&s, Method::GET, &p).1, code, "{p}");
            assert_eq!(oci_said(&s, Method::HEAD, &p).0, 404, "HEAD {p}");
        }
    }
    for p in [
        "/v2/op/limited/manifests/1",
        "/v2/op/refused/manifests/1",
        "/v2/op/relayed/manifests/1",
        "/v2/op/broken/manifests/1",
        "/v2/odead/app/manifests/1",
    ] {
        let said = oci_said(&s, Method::GET, p);
        assert_eq!(said, (502, "UNKNOWN".into(), failed.into()), "{p}");
        assert_eq!(oci_said(&s, Method::HEAD, p).0, 502, "HEAD {p}");
    }
    for image in ["op/limited", "op/relayed", "op/broken", "odead/app"] {
        let p = format!("/v2/{image}/{blob}");
        let said = oci_said(&s, Method::GET, &p);
        assert_eq!(said, (502, "BLOB_UNKNOWN".into(), failed.into()), "{p}");
    }
}

/// What a proxy fetched but could not keep is the server's failure, not
/// its upstream's: a 500 (a 507 when the disk is full), in words that
/// name no path, where it was a 502 BLOB_UNKNOWN (a blob) or a 500 that
/// said what failed (a manifest). Once the store takes them again, the
/// same requests are answered.
#[test]
fn oci_upstream_a_store_failure_is_the_server_s() {
    let s = Server::start();
    let layer = b"hello layer".to_vec();
    let d = digest_of(&layer);
    let m = image_manifest(&d, &[(&d, layer.len())], None);
    let (dm, l2) = (d.clone(), layer.clone());
    let (up, asked) = stand_in(move |path, _| {
        if path == "/v2/x/app/manifests/1" {
            let ct = format!("Content-Type: {OCI_M}\r\n");
            return ("200 OK", ct, m.clone().into_bytes());
        }
        if path == format!("/v2/x/app/blobs/{dm}") {
            return ("200 OK", String::new(), l2.clone());
        }
        ("404 Not Found", String::new(), Vec::new())
    });
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    let store = s.dir.path().join("data/storages/main/store");
    std::fs::create_dir_all(&store).unwrap();
    store_unwritable(&s);
    let blob = format!("/v2/op/app/blobs/{d}");
    for p in ["/v2/op/app/manifests/1", blob.as_str()] {
        let said = oci_said(&s, Method::GET, p);
        assert_eq!(
            said,
            (500, "UNKNOWN".into(), "internal error".into()),
            "{p}"
        );
    }
    // The manifest was had: it is the store that failed.
    let asked = asked.lock().unwrap().clone();
    assert!(
        asked.iter().any(|(p, _)| p == "/v2/x/app/manifests/1"),
        "{asked:?}"
    );
    std::fs::remove_file(store.join("tmp")).unwrap();
    for p in ["/v2/op/app/manifests/1", blob.as_str()] {
        assert_eq!(oci_said(&s, Method::GET, p).0, 200, "{p}");
    }
}

/// That the upstream has no such tag is kept as what a tag names is:
/// while the upstream cannot be asked, the tag is still not there, a
/// 404 (docker asks such tags as it pulls: the referrers' fallback,
/// `sha256-<hex>`), where a tag never asked is the proxy's 502.
#[test]
fn oci_upstream_a_tag_not_there_is_kept_while_it_fails() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = Server::start();
    let down = std::sync::Arc::new(AtomicBool::new(false));
    let down2 = down.clone();
    let (up, _) = stand_in(move |_, _| {
        if down2.load(Ordering::Relaxed) {
            ("500 Internal Server Error", String::new(), Vec::new())
        } else {
            (
                "404 Not Found",
                String::new(),
                oci_error("MANIFEST_UNKNOWN"),
            )
        }
    });
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s metadata_minutes=0 -s visibility=public"
    ));
    let tag = format!("/v2/op/app/manifests/sha256-{}", "1".repeat(64));
    assert_eq!(oci_said(&s, Method::GET, &tag).0, 404);
    down.store(true, Ordering::Relaxed);
    let said = oci_said(&s, Method::GET, &tag);
    assert_eq!((said.0, said.1.as_str()), (404, "MANIFEST_UNKNOWN"));
    assert_eq!(oci_said(&s, Method::GET, "/v2/op/app/manifests/2").0, 502);
}

/// A group asks its proxies, after its hosted members, as their
/// upstreams answer: what a tag names is the first member's that has
/// it, so a hosted member that has it answers before a proxy is asked,
/// a proxy whose upstream says it has not goes on to the next member,
/// and one whose upstream cannot be asked ends the search with its 502
/// (a later member's image of the name is not served instead; it used
/// to be, as the proxy said 404). What a digest names is the same
/// wherever it is found: a failing proxy goes on too, and the group
/// answers 502 only where no member has it and a proxy failed, else 404
/// (a blob the upstream had not was a 502 that ended the search).
#[test]
fn oci_upstream_a_group_follows_the_tag_and_digest_rules() {
    let s = Server::start();
    // It leaves its image names to proxies (protect_names off): theirs
    // are asked for app too.
    s.mkrepo("img --format oci -s visibility=public -s protect_names=false");
    let tok = s.mktoken("ci --repos img --write");
    let (_, md, layer) = Reg::of(&s, Some(&tok)).push_image("img/app", "1", b"hello layer");
    let (none, _) = stand_in(|_, _| ("404 Not Found", String::new(), oci_error("NAME_UNKNOWN")));
    let other = b"acme layer".to_vec();
    let od = digest_of(&other);
    let (od2, other2) = (od.clone(), other.clone());
    let (has, _) = stand_in(move |path, _| {
        if path == format!("/v2/x/app/blobs/{od2}") {
            return ("200 OK", String::new(), other2.clone());
        }
        (
            "404 Not Found",
            String::new(),
            oci_error("MANIFEST_UNKNOWN"),
        )
    });
    let dead = format!("http://127.0.0.1:{}", dead_port());
    for (name, up) in [
        ("pnone", format!("{none}/x")),
        ("phas", format!("{has}/x")),
        ("pdead", dead),
    ] {
        s.mkrepo(&format!(
            "{name} --format oci -k proxy -s upstream={up} -s visibility=public"
        ));
    }
    for (g, members) in [
        ("gnone", "img,pnone"),
        ("gdead", "img,pdead"),
        ("gdeadonly", "pdead"),
        ("gnoneonly", "pnone"),
        ("gtwo", "pdead,phas"),
        ("gnext", "pnone,phas"),
    ] {
        s.mkrepo(&format!(
            "{g} --format oci -k group -s members={members} -s visibility=public"
        ));
    }
    let failed = "the proxy's upstream could not be asked";
    let get = |p: &str| oci_said(&s, Method::GET, p);
    for (p, want) in [
        // The hosted member's, before a proxy is asked.
        ("/v2/gnone/app/manifests/1".to_string(), 200),
        (format!("/v2/gnone/app/manifests/{md}"), 200),
        (format!("/v2/gnone/app/blobs/{layer}"), 200),
        ("/v2/gdead/app/manifests/1".to_string(), 200),
        (format!("/v2/gdead/app/blobs/{layer}"), 200),
        // Not there upstream: the next member.
        (format!("/v2/gnext/app/blobs/{od}"), 200),
        ("/v2/gnone/other/manifests/1".to_string(), 404),
        // A tag where a proxy fails: its 502.
        ("/v2/gdead/other/manifests/1".to_string(), 502),
        ("/v2/gtwo/app/manifests/1".to_string(), 502),
        // A digest where a proxy fails: the next member.
        (format!("/v2/gtwo/app/blobs/{od}"), 200),
        // No member has it: 502 where a proxy failed, else 404.
        (format!("/v2/gdeadonly/app/blobs/{layer}"), 502),
        (format!("/v2/gdeadonly/app/manifests/{md}"), 502),
        (format!("/v2/gnoneonly/app/blobs/{layer}"), 404),
        (format!("/v2/gnoneonly/app/manifests/{md}"), 404),
        ("/v2/gnoneonly/app/manifests/1".to_string(), 404),
    ] {
        let said = get(&p);
        assert_eq!(said.0, want, "{p}: {said:?}");
        if want == 502 {
            assert_eq!(said.2, failed, "{p}");
        }
        assert_eq!(oci_said(&s, Method::HEAD, &p).0, want, "HEAD {p}");
    }
    // What a group answered from the next member is that member's.
    let r = send_as(
        Method::GET,
        &s.url(&format!("/v2/gtwo/app/blobs/{od}")),
        Who::Anon,
        "",
    );
    assert_eq!(r.body.as_bytes(), other.as_slice());
}

/// A hosted member that has the image holds it for the group: a digest
/// it lacks is its 404 (BLOB_UNKNOWN, MANIFEST_UNKNOWN), and no proxy
/// after it is asked, its upstream failing or having the digest (it
/// went on to them). An image no hosted member has goes on past a proxy
/// that failed, as a digest names the same content anywhere: a group
/// answers 502 where no member has the digest and a proxy failed, 404
/// where none failed, and what a later proxy's upstream has.
#[test]
fn oci_group_502_where_a_proxy_failed_and_a_hosted_member_lacks_the_digest() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public");
    let tok = s.mktoken("ci --repos img --write");
    Reg::of(&s, Some(&tok)).push_image("img/app", "1", b"hello layer");
    let (none, _) = stand_in(|_, _| ("404 Not Found", String::new(), oci_error("NAME_UNKNOWN")));
    let other = b"acme layer".to_vec();
    let od = digest_of(&other);
    let (od2, other2) = (od.clone(), other.clone());
    let (has, asked) = stand_in(move |path, _| {
        if path.ends_with(&format!("/blobs/{od2}")) {
            return ("200 OK", String::new(), other2.clone());
        }
        ("404 Not Found", String::new(), oci_error("BLOB_UNKNOWN"))
    });
    let dead = format!("http://127.0.0.1:{}", dead_port());
    for (name, up) in [
        ("pnone", format!("{none}/x")),
        ("phas", format!("{has}/x")),
        ("pdead", dead),
    ] {
        s.mkrepo(&format!(
            "{name} --format oci -k proxy -s upstream={up} -s visibility=public"
        ));
    }
    for (g, members) in [
        ("gdead", "img,pdead"),
        ("gnone", "img,pnone"),
        ("ghas", "img,phas"),
    ] {
        s.mkrepo(&format!(
            "{g} --format oci -k group -s members={members} -s visibility=public"
        ));
    }
    let unknown = format!("sha256:{}", "1".repeat(64));
    let failed = "the proxy's upstream could not be asked";
    for (g, image, what, want) in [
        (
            "gdead",
            "app",
            format!("blobs/{unknown}"),
            (404, "BLOB_UNKNOWN"),
        ),
        (
            "gdead",
            "app",
            format!("manifests/{unknown}"),
            (404, "MANIFEST_UNKNOWN"),
        ),
        ("ghas", "app", format!("blobs/{od}"), (404, "BLOB_UNKNOWN")),
        (
            "gdead",
            "other",
            format!("blobs/{unknown}"),
            (502, "BLOB_UNKNOWN"),
        ),
        (
            "gdead",
            "other",
            format!("manifests/{unknown}"),
            (502, "UNKNOWN"),
        ),
        (
            "gnone",
            "other",
            format!("blobs/{unknown}"),
            (404, "NAME_UNKNOWN"),
        ),
        (
            "ghas",
            "other",
            format!("blobs/{unknown}"),
            (404, "NAME_UNKNOWN"),
        ),
        ("ghas", "other", format!("blobs/{od}"), (200, "")),
    ] {
        let p = format!("/v2/{g}/{image}/{what}");
        let said = oci_said(&s, Method::GET, &p);
        assert_eq!((said.0, said.1.as_str()), want, "{p}: {said:?}");
        if want.0 == 502 {
            assert_eq!(said.2, failed, "{p}");
        }
        assert_eq!(oci_said(&s, Method::HEAD, &p).0, want.0, "HEAD {p}");
    }
    let held: Vec<String> = asked
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.0.clone())
        .filter(|p| p.contains("/app/"))
        .collect();
    assert!(held.is_empty(), "{held:?}");
    let r = send_as(
        Method::GET,
        &s.url(&format!("/v2/ghas/other/blobs/{od}")),
        Who::Anon,
        "",
    );
    assert_eq!(r.body.as_bytes(), other.as_slice());
}

/// A manifest's reference is checked before a proxy sends it upstream:
/// one that is neither a tag nor a sha256 digest (a digest of the wrong
/// length, a tag that starts with a dot) is answered 400, as a hosted
/// repository answers it, through a group too, and the upstream is not
/// asked (it was, and its answer relayed).
#[test]
fn oci_upstream_a_reference_is_checked_before_it_is_sent() {
    let s = Server::start();
    let (up, asked) = stand_in(|_, _| ("404 Not Found", String::new(), oci_error("NAME_UNKNOWN")));
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    s.mkrepo("og --format oci -k group -s members=op -s visibility=public");
    let short = format!("sha256:{}", "a".repeat(60));
    let long = "t".repeat(129);
    for repo in ["op", "og"] {
        for (re, code) in [
            (short.as_str(), "DIGEST_INVALID"),
            ("sha512:abc", "TAG_INVALID"),
            (".hidden", "TAG_INVALID"),
            ("-x", "TAG_INVALID"),
            (long.as_str(), "TAG_INVALID"),
        ] {
            let p = format!("/v2/{repo}/app/manifests/{re}");
            let said = oci_said(&s, Method::GET, &p);
            assert_eq!((said.0, said.1.as_str()), (400, code), "{p}");
        }
    }
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
    // A tag is sent.
    assert_eq!(oci_said(&s, Method::GET, "/v2/op/app/manifests/1.0").0, 404);
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// A stand-in registry, like Docker Hub, that hands out the Bearer token
/// `word` at its realm and serves `x/app:1` (`manifest`) to it alone.
/// What it was asked.
fn tokened_registry(word: &'static str, manifest: String) -> (String, Asked) {
    let base = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let base2 = base.clone();
    let (up, asked) = stand_in(move |path, auth| {
        if path.starts_with("/token") {
            return (
                "200 OK",
                String::new(),
                format!(r#"{{"token":"{word}"}}"#).into_bytes(),
            );
        }
        if auth != format!("Bearer {word}") {
            let realm = format!("{}/token", base2.get().unwrap());
            let challenge = format!(
                "WWW-Authenticate: Bearer realm=\"{realm}\",scope=\"repository:x/app:pull\"\r\n"
            );
            return ("401 Unauthorized", challenge, oci_error("UNAUTHORIZED"));
        }
        if path == "/v2/x/app/manifests/1" {
            let ct = format!("Content-Type: {OCI_M}\r\n");
            return ("200 OK", ct, manifest.clone().into_bytes());
        }
        (
            "404 Not Found",
            String::new(),
            oci_error("MANIFEST_UNKNOWN"),
        )
    });
    base.set(up.clone()).unwrap();
    (up, asked)
}

/// A proxy's Bearer token goes only to the upstream that gave it: once
/// the upstream is another, the new one is asked with a token of its
/// own, never the old one's, for the same image (A20: the client and
/// its tokens were the proxy's, kept by image name).
#[test]
fn oci_upstream_a_token_is_never_sent_to_another_upstream() {
    let s = Server::start();
    let cfg = digest_of(b"{}");
    let (a, _) = tokened_registry("made-up-word-a", image_manifest(&cfg, &[], None));
    let (b, asked_b) = tokened_registry("made-up-word-b", image_manifest(&cfg, &[], None));
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={a}/x -s metadata_minutes=0 -s visibility=public"
    ));
    assert_eq!(oci_said(&s, Method::GET, "/v2/op/app/manifests/1").0, 200);
    s.cli(&["repo", "set", "op", &format!("upstream={b}/x")])
        .unwrap();
    assert_eq!(oci_said(&s, Method::GET, "/v2/op/app/manifests/1").0, 200);
    let asked = asked_b.lock().unwrap().clone();
    assert!(!asked.is_empty());
    for (path, auth) in &asked {
        assert!(!auth.contains("made-up-word-a"), "{path}: {asked:?}");
    }
}

/// A proxy fetches a blob up to 16 GiB, as an upload takes one: one
/// whose length says more is not read at all (its connection is closed
/// at once, where the proxy waited for its body for up to an hour), and
/// is the proxy's 502, kept nowhere.
#[test]
fn oci_upstream_caps_a_blob_past_16_gib_is_not_read() {
    use std::io::{BufRead, Write};
    let s = Server::start();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up = format!("http://{}", l.local_addr().unwrap());
    // Whether the proxy closed the connection, rather than leave it
    // open for the body.
    let closed = std::sync::Arc::new(std::sync::Mutex::new(None::<bool>));
    let closed2 = closed.clone();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let closed = closed2.clone();
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut h = String::new();
                while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                    h.clear();
                }
                let n = (16u64 << 30) + 1;
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
                c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                    .unwrap();
                *closed.lock().unwrap() = Some(closed_after(&mut c).0);
            });
        }
    });
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    let p = format!("/v2/op/app/blobs/{}", digest_of(b"hello layer"));
    let failed = "the proxy's upstream could not be asked";
    let said = oci_said(&s, Method::GET, &p);
    assert_eq!(said, (502, "BLOB_UNKNOWN".into(), failed.into()));
    let t = std::time::Instant::now();
    let closed = loop {
        if let Some(c) = *closed.lock().unwrap() {
            break c;
        }
        assert!(t.elapsed().as_secs() < 30, "the upstream was not asked");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(closed, "the proxy waited for the body");
    assert_eq!(s.json(&["cache", "list", "op"])["rows"], json!([]));
}

/// A proxy reads a manifest up to 4 MiB, and the token its registry
/// hands out from a reply of up to 64 KiB: one larger is the proxy's
/// 502, and nothing of that image is kept. A reply of 64 KiB is used.
#[test]
fn oci_upstream_caps_a_manifest_and_a_token_reply() {
    let s = Server::start();
    let m = image_manifest(&digest_of(b"{}"), &[], None);
    let base = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let base2 = base.clone();
    let (up, _) = stand_in(move |path, auth| {
        let ct = format!("Content-Type: {OCI_M}\r\n");
        if let Some(rest) = path.strip_prefix("/token/") {
            let mut tok = br#"{"token":"made-up-word"}"#.to_vec();
            tok.resize((64 << 10) + usize::from(rest.starts_with("big")), b' ');
            return ("200 OK", String::new(), tok);
        }
        let image = path.trim_start_matches("/v2/x/").split('/').next();
        let image = image.unwrap_or("").to_string();
        if image == "huge" {
            return ("200 OK", ct, vec![b' '; (4 << 20) + 1]);
        }
        if auth != "Bearer made-up-word" {
            let realm = format!("{}/token/{image}", base2.get().unwrap());
            let challenge = format!("WWW-Authenticate: Bearer realm=\"{realm}\"\r\n");
            return ("401 Unauthorized", challenge, oci_error("UNAUTHORIZED"));
        }
        ("200 OK", ct, m.clone().into_bytes())
    });
    base.set(up.clone()).unwrap();
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    assert_eq!(oci_said(&s, Method::GET, "/v2/op/fit/manifests/1").0, 200);
    let failed = "the proxy's upstream could not be asked";
    for image in ["big", "huge"] {
        let p = format!("/v2/op/{image}/manifests/1");
        let said = oci_said(&s, Method::GET, &p);
        assert_eq!(said, (502, "UNKNOWN".into(), failed.into()), "{p}");
    }
    let rows = s.json(&["cache", "list", "op"])["rows"].clone();
    let kept: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    assert!(!kept.is_empty(), "{rows}");
    assert!(kept.iter().all(|p| p.starts_with("fit/")), "{rows}");
}

/// Waits until proxy `repo`'s cache lists each of `paths`, and returns
/// its rows: a blob (or a manifest by digest) fetched as it is sent is
/// kept just after its client had it whole.
pub(crate) fn cached_all(s: &Server, repo: &str, paths: &[&String]) -> Value {
    let t = std::time::Instant::now();
    loop {
        let rows = s.json(&["cache", "list", repo])["rows"].clone();
        let have: Vec<&str> = rows
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["path"].as_str())
            .collect();
        let missing: Vec<&&String> = paths
            .iter()
            .filter(|p| !have.contains(&p.as_str()))
            .collect();
        if missing.is_empty() {
            return rows;
        }
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "not kept: {missing:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// What a stand-in registry was asked: each request's method, path and
/// Authorization (empty if none).
type Heard = std::sync::Arc<std::sync::Mutex<Vec<(String, String, String)>>>;

/// A stand-in registry like [`stand_in`], that also hears each
/// request's method; its base URL is given to `answer` too (a realm's).
fn stand_in_heard(
    answer: impl Fn(&str, &str, &str, &str) -> (&'static str, String, Vec<u8>) + Send + Sync + 'static,
) -> (String, Heard) {
    use std::io::{BufRead, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let heard = Heard::default();
    let (answer, log, b2) = (std::sync::Arc::new(answer), heard.clone(), base.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (answer, log, base) = (answer.clone(), log.clone(), b2.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    return;
                }
                let mut auth = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        auth = v.trim().to_string();
                    }
                }
                let mut it = line.split_whitespace();
                let m = it.next().unwrap_or("").to_string();
                let path = it.next().unwrap_or("").to_string();
                log.lock()
                    .unwrap()
                    .push((m.clone(), path.clone(), auth.clone()));
                let (st, hdrs, body) = answer(&base, &m, &path, &auth);
                let _ = write!(
                    c,
                    "HTTP/1.1 {st}\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if m != "HEAD" {
                    let _ = c.write_all(&body);
                }
            });
        }
    });
    (base, heard)
}

/// A HEAD of a blob an OCI proxy does not keep asks its upstream for
/// the HEAD alone (the whole blob was fetched for it), and answers its
/// length and digest; nothing is kept. One the upstream has not is a
/// 404 (its error's code read from a GET of it, the HEAD's having no
/// body). A GET then fetches and keeps it (once it is stored, which
/// may be after its client had it whole).
#[test]
fn oci_fetch_a_head_of_a_blob_not_kept_asks_its_upstream_for_the_head() {
    let s = Server::start();
    let layer = b"hello acme layer".to_vec();
    let d = digest_of(&layer);
    let (d2, l2) = (d.clone(), layer.clone());
    let (up, heard) = stand_in_heard(move |_, _, path, _| {
        if path == format!("/v2/x/app/blobs/{d2}") {
            return ("200 OK", String::new(), l2.clone());
        }
        ("400 Bad Request", String::new(), oci_error("BLOB_UNKNOWN"))
    });
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    let p = format!("/v2/op/app/blobs/{d}");
    let r = send_as(Method::HEAD, &s.url(&p), Who::Anon, "");
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-length"), Some(layer.len().to_string()));
    assert_eq!(r.h("docker-content-digest"), Some(d.clone()));
    let asked = heard.lock().unwrap().clone();
    let want = format!("/v2/x/app/blobs/{d}");
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!((asked[0].0.as_str(), asked[0].1.as_str()), ("HEAD", &*want));
    assert_eq!(s.json(&["cache", "list", "op"])["rows"], json!([]));
    // Not there: a 404, as a GET's.
    let gone = format!("/v2/op/gone/blobs/{d}");
    assert_eq!(oci_said(&s, Method::HEAD, &gone).0, 404);
    // A GET fetches it, then it is kept.
    let r = send_as(Method::GET, &s.url(&p), Who::Anon, "");
    assert_eq!((r.status, r.body.as_bytes()), (200, layer.as_slice()));
    let rows = cached_all(&s, "op", &[&format!("app/blobs/{d}")]);
    let paths: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "file")
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, [format!("app/blobs/{d}")], "{rows}");
    let gets = heard
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, path, _)| m == "GET" && *path == want)
        .count();
    assert_eq!(gets, 1);
}

/// An OCI proxy's upstream secret (Basic) logs it in: sent to its
/// registry's token realm where that is of the registry's own
/// registrable domain (here its address), never to a realm elsewhere
/// (here `localhost`, another host of the same server), which is asked
/// for an anonymous token; never to the registry itself, which asked
/// for a token. A refusal of a proxy that holds a secret is a failure
/// (502), where without one it says the image is not there (404).
#[test]
fn oci_fetch_a_secret_goes_to_the_registry_s_own_realm_only() {
    let s = Server::start();
    let m = image_manifest(&digest_of(b"{}"), &[], None);
    // Its token realm at `realm_host` (of its own port).
    let registry = |realm_host: &'static str| {
        let m = m.clone();
        stand_in_heard(move |base, _, path, auth| {
            if path.starts_with("/token") {
                let tok = r#"{"token":"made-up-word"}"#;
                return ("200 OK", String::new(), tok.as_bytes().to_vec());
            }
            if auth != "Bearer made-up-word" {
                let port = base.rsplit(':').next().unwrap();
                let challenge = format!(
                    "WWW-Authenticate: Bearer realm=\"http://{realm_host}:{port}/token\",scope=\"repository:x/app:pull\"\r\n"
                );
                return ("401 Unauthorized", challenge, oci_error("UNAUTHORIZED"));
            }
            let ct = format!("Content-Type: {OCI_M}\r\n");
            ("200 OK", ct, m.clone().into_bytes())
        })
    };
    let hello = "Basic aGVsbG86YWNtZQ==";
    for (name, realm_host, sent) in [("own", "127.0.0.1", true), ("away", "localhost", false)] {
        let (up, heard) = registry(realm_host);
        s.mkrepo(&format!(
            "{name} --format oci -k proxy -s upstream={up}/x -s visibility=public"
        ));
        let set = ["repo", "secret", "set", name, "basic", "--user", "hello"];
        s.cli_in(&[&set[..], &["--secret-stdin"]].concat(), "acme")
            .unwrap();
        let p = format!("/v2/{name}/app/manifests/1");
        assert_eq!(oci_said(&s, Method::GET, &p).0, 200, "{name}");
        let heard = heard.lock().unwrap().clone();
        let token: Vec<&String> = heard
            .iter()
            .filter(|(_, path, _)| path.starts_with("/token"))
            .map(|(_, _, auth)| auth)
            .collect();
        assert_eq!(token.len(), 1, "{name}: {heard:?}");
        let want = if sent { hello } else { "" };
        assert_eq!(token[0], want, "{name}: {heard:?}");
        assert!(
            heard
                .iter()
                .filter(|(_, path, _)| path.starts_with("/v2/"))
                .all(|(_, _, auth)| auth != hello),
            "{name}: {heard:?}"
        );
    }
    // Refused whatever it is asked: with a secret a failure, without one
    // not there.
    let (up, _) = stand_in(|_, _| ("401 Unauthorized", String::new(), oci_error("UNAUTHORIZED")));
    for (name, secret, want) in [("osecret", true, 502), ("oanon", false, 404)] {
        s.mkrepo(&format!(
            "{name} --format oci -k proxy -s upstream={up}/x -s visibility=public"
        ));
        if secret {
            let set = ["repo", "secret", "set", name, "basic", "--user", "hello"];
            s.cli_in(&[&set[..], &["--secret-stdin"]].concat(), "acme")
                .unwrap();
        }
        let p = format!("/v2/{name}/app/manifests/1");
        assert_eq!(oci_said(&s, Method::GET, &p).0, want, "{name}");
    }
}

/// An OCI proxy's fallbacks are registries: a blob, or a manifest by
/// digest, comes from one where the upstream fails (a 503), under the
/// fallback's own name for the image, and is kept; a tag's manifest
/// from the upstream alone, and nothing the upstream has not (a 404)
/// is asked of a fallback. A fallback a server admin set is reached on
/// its own internal host (localhost, the upstream being at 127.0.0.1),
/// and its secret goes to its own origin.
#[test]
fn fallback_an_oci_blob_comes_from_a_fallback_registry() {
    let s = Server::start_without_allow();
    let layer = b"hello layer".to_vec();
    let d = digest_of(&layer);
    let m = image_manifest(&d, &[(&d, layer.len())], None);
    // Another manifest, asked for by its digest alone.
    let other = image_manifest(&d, &[], None);
    let dm = digest_of(other.as_bytes());
    let zero = format!("sha256:{}", "0".repeat(64));
    let (tag, bz) = (m.clone(), zero.clone());
    let (up, up_asked) = stand_in(move |path, _| {
        if path == "/v2/x/app/manifests/1" {
            let ct = format!("Content-Type: {OCI_M}\r\n");
            return ("200 OK", ct, tag.clone().into_bytes());
        }
        if path.ends_with(&bz) {
            return ("404 Not Found", String::new(), oci_error("BLOB_UNKNOWN"));
        }
        ("503 Service Unavailable", String::new(), Vec::new())
    });
    let (fm, l2, dl) = (other.clone(), layer.clone(), d.clone());
    let dm2 = dm.clone();
    let (fb, fb_asked) = stand_in(move |path, _| {
        if path == format!("/v2/y/app/blobs/{dl}") {
            return ("200 OK", String::new(), l2.clone());
        }
        if path == format!("/v2/y/app/manifests/{dm2}") {
            let ct = format!("Content-Type: {OCI_M}\r\n");
            return ("200 OK", ct, fm.clone().into_bytes());
        }
        (
            "404 Not Found",
            String::new(),
            oci_error("MANIFEST_UNKNOWN"),
        )
    });
    let fb = fb.replace("127.0.0.1", "localhost");
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream={up}/x -s fallbacks={fb}/y -s visibility=public"
    ));
    let set = [
        "repo",
        "secret",
        "set",
        "op",
        "bearer",
        "--origin",
        &fb,
        "--secret-stdin",
    ];
    s.cli_in(&set, "hello").unwrap();
    let get = |p: &str| send_as(Method::GET, &s.url(p), Who::Anon, "");
    // Not there upstream: not there, no fallback asked.
    assert_eq!(get(&format!("/v2/op/app/blobs/{zero}")).status, 404);
    assert!(fb_asked.lock().unwrap().is_empty());
    let r = get("/v2/op/app/manifests/1");
    assert_eq!((r.status, r.body.as_str()), (200, m.as_str()));
    let r = get(&format!("/v2/op/app/blobs/{d}"));
    assert_eq!((r.status, r.body.as_bytes()), (200, &layer[..]));
    let r = get(&format!("/v2/op/app/manifests/{dm}"));
    assert_eq!((r.status, r.body.as_str()), (200, other.as_str()));
    let theirs = fb_asked.lock().unwrap().clone();
    assert_eq!(
        theirs,
        [
            (format!("/v2/y/app/blobs/{d}"), "Bearer hello".to_string()),
            (format!("/v2/y/app/manifests/{dm}"), "Bearer hello".into())
        ]
    );
    let mine = up_asked.lock().unwrap().clone();
    assert!(mine.iter().all(|(_, auth)| auth.is_empty()), "{mine:?}");
    // Kept: asked of no one again.
    let r = get(&format!("/v2/op/app/blobs/{d}"));
    assert_eq!(r.status, 200);
    assert_eq!(fb_asked.lock().unwrap().len(), 2);
}

/// An OCI group's reserved images (`reserve`) come from no proxy, by tag
/// and by digest, and its blocked ones (`block`) from no member; a proxy
/// with an `include` list is asked only for the images it lists. None
/// of these asks an upstream; another image comes from the proxy as
/// before.
#[test]
fn choose_an_oci_group_asks_no_upstream_for_kept_or_blocked_images() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public");
    let tok = s.mktoken("ci --repos img --write");
    Reg::of(&s, Some(&tok)).push_image("img/evil", "1", b"evil layer");
    let (up, asked) = stand_in(|_, _| {
        (
            "404 Not Found",
            String::new(),
            oci_error("MANIFEST_UNKNOWN"),
        )
    });
    s.mkrepo(&format!(
        "px --format oci -k proxy -s upstream={up}/x -s visibility=public"
    ));
    s.mkrepo(&format!(
        "pv --format oci -k proxy -s upstream={up}/v -s visibility=public -s include=vendor/*"
    ));
    s.mkrepo(
        "g --format oci -k group -s members=img,px -s visibility=public -s reserve=acme/* -s block=evil",
    );
    s.mkrepo("gv --format oci -k group -s members=img,pv -s visibility=public");
    let digest = format!("sha256:{}", "1".repeat(64));
    let kept = "kept for this group's own members; not looked up upstream";
    for (p, want) in [
        (
            "/v2/g/acme/app/manifests/1".to_string(),
            format!("g: acme/app: {kept}"),
        ),
        (
            format!("/v2/g/acme/app/blobs/{digest}"),
            format!("g: acme/app: {kept}"),
        ),
        (
            "/v2/g/evil/manifests/1".to_string(),
            "g: evil: blocked in this group".to_string(),
        ),
    ] {
        let said = oci_said(&s, Method::GET, &p);
        assert_eq!(said, (404, "NAME_UNKNOWN".into(), want), "{p}");
    }
    assert_eq!(oci_said(&s, Method::GET, "/v2/gv/hello/manifests/1").0, 404);
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
    assert_eq!(oci_said(&s, Method::GET, "/v2/g/hello/manifests/1").0, 404);
    assert_eq!(
        oci_said(&s, Method::GET, "/v2/gv/vendor/kit/manifests/1").0,
        404
    );
    let paths: Vec<String> = asked.lock().unwrap().iter().map(|a| a.0.clone()).collect();
    assert_eq!(
        paths,
        ["/v2/x/hello/manifests/1", "/v2/v/vendor/kit/manifests/1"]
    );
}

/// A push the repository's checks hold for review: its manifest PUT by
/// tag (an index, its children pushed by digest before it) is answered
/// 201 as a push is, so docker's push ends well, and again while it is
/// held; the tag is not moved, so a pull of it fails, until the held
/// change is released; then the image is pulled.
#[test]
fn oci_push_held_for_review_with_docker() {
    if !docker_runs() {
        return;
    }
    let s = Server::start();
    s.mkrepo("mine --format oci -s visibility=public");
    let tok = s.mktoken("w --repos mine --write");
    crate::held::hold_uploads(&s, "mine");
    let host = format!("127.0.0.1:{}", s.serve_port);
    let tag = format!("{host}/mine/held:1");
    let d = Docker::new(s.dir.path().join("docker"), std::slice::from_ref(&tag));
    d.login(&host, &tok);
    d.build(&tag, &format!("pkgpod held {}", s.serve_port));
    let out = d.ok(&["push", &tag]);
    eprintln!("docker push, held: {out}");
    let again = d.ok(&["push", &tag]);
    eprintln!("docker push again, held: {again}");
    d.run(&["rmi", "-f", &tag]);
    let (ok, out) = d.run(&["pull", &tag]);
    assert!(!ok, "pulled before its release: {out}");
    assert!(crate::held::release_all(&s, "mine") > 0);
    d.ok(&["pull", &tag]);
    assert!(d.content(&tag).contains("pkgpod held"));
}

/// A proxy's quarantined tag refuses the layers only it reaches, as of
/// what the proxy keeps of the image's tags now, the answer read once
/// and kept: quarantined, its layer is refused at once, and again;
/// available, served; quarantined again, refused. A layer a tag that is
/// not quarantined reaches stays served throughout, until that tag's
/// row goes (refused then, with the config, as no kept tag reaches them
/// but the quarantined one) or that tag is quarantined too; fetched
/// again, or available, it is served.
#[test]
fn oci_proxy_quarantine_follows_the_tags_it_keeps() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let cfg = reg.blob("img/app", b"{}");
    let shared = b"hello shared layer";
    let ls = reg.blob("img/app", shared);
    let mut platforms = Vec::new();
    let mut own = Vec::new();
    for layer in [&b"hello amd64"[..], b"hello arm64"] {
        let l = reg.blob("img/app", layer);
        let m = image_manifest(&cfg, &[(&l, layer.len()), (&ls, shared.len())], None);
        let d = digest_of(m.as_bytes());
        assert_eq!(reg.manifest("img/app", &d, OCI_M, &m).0, 201);
        platforms.push(format!(
            r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{}}}"#,
            m.len()
        ));
        own.push((d, l));
    }
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{}]}}"#,
        platforms.join(",")
    );
    assert_eq!(reg.manifest("img/app", "multi", OCI_INDEX, &index).0, 201);
    let fixed = image_manifest(&cfg, &[(&ls, shared.len())], None);
    assert_eq!(reg.manifest("img/app", "1.1", OCI_M, &fixed).0, 201);

    let p = Server::start();
    let upstream = format!("upstream=http://127.0.0.1:{}/img", s.serve_port);
    p.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s visibility=public"
    ));
    let preg = Reg::of(&p, None);
    let get = |path: &str| seen(preg.req(Method::GET, path).send().unwrap());
    let (amd, layer) = (&own[0].0, &own[0].1);
    let kept: Vec<String> = [
        "app/manifests/multi".to_string(),
        format!("app/manifests/{amd}"),
        "app/manifests/1.1".to_string(),
    ]
    .into();
    for path in &kept {
        assert_eq!(get(&format!("/v2/op/{path}")).status, 200, "{path}");
    }
    cached_all(&p, "op", &kept.iter().collect::<Vec<_>>());
    let (own_layer, shared_layer) = (
        format!("/v2/op/app/blobs/{layer}"),
        format!("/v2/op/app/blobs/{ls}"),
    );
    let refused = |path: &str, tag: &str| {
        let r = get(path);
        assert_eq!(r.status, 403, "{path}: {}", r.body);
        assert!(
            r.body.contains(&format!("app {tag} is quarantined")),
            "{path}: {}",
            r.body
        );
    };
    let served = |path: &str| {
        let r = get(path);
        assert_eq!(r.status, 200, "{path}: {}", r.body);
    };

    cli_ok(&p, "state set op app@multi quarantined --reason broken");
    for _ in 0..2 {
        refused(&own_layer, "multi");
        served(&shared_layer);
    }
    cli_ok(&p, "state set op app@multi available");
    served(&own_layer);
    served(&shared_layer);
    cli_ok(&p, "state set op app@multi quarantined --reason broken");
    refused(&own_layer, "multi");
    served(&shared_layer);

    // The other tag's row goes: no kept tag but the quarantined one
    // reaches the shared layer.
    p.cli(&["cache", "evict", "op", "app/manifests/1.1", "-y"])
        .unwrap();
    refused(&shared_layer, "multi");
    refused(&format!("/v2/op/app/blobs/{cfg}"), "multi");
    served("/v2/op/app/manifests/1.1");
    cached_all(&p, "op", &[&"app/manifests/1.1".to_string()]);
    served(&shared_layer);

    // The other tag quarantined too, then available.
    cli_ok(&p, "state set op app@1.1 quarantined --reason old");
    let r = get(&shared_layer);
    assert_eq!(r.status, 403, "{}", r.body);
    cli_ok(&p, "state set op app@1.1 available");
    served(&shared_layer);
    refused(&own_layer, "multi");
}
