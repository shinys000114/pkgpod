// SPDX-License-Identifier: AGPL-3.0-only

//! Why a version is not served (`pkgpod explain`, lane x of P9c): the
//! reasons a hosted repository, a proxy and a group give, in the words
//! their clients are refused with; and a proxy's version opened before
//! its cooldown ends (`pkgpod state set … available`).

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// npm's publish of `name` `version` to `repo` with token `w`: its
/// status (201, or 202 where it is held).
fn publish(s: &Server, w: &str, repo: &str, name: &str, version: &str) -> u16 {
    let tgz = format!("{name} {version}").into_bytes();
    let file = format!("{name}-{version}.tgz");
    let doc = json!({
        "name": name,
        "versions": {version: {"name": name, "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/{repo}/{name}")))
        .bearer_auth(w)
        .json(&doc)
        .send()
        .unwrap();
    r.status().as_u16()
}

/// The sha256 of `data`, in hex.
fn sha_of(data: &[u8]) -> String {
    pkgpod_deb::hash::hash_bytes(data).sha256
}

/// `GET /api/v1/repos/{repo}/explain?{q}` by `who`: its answer.
fn explained(s: &Server, who: Who, repo: &str, q: &str) -> Value {
    let url = format!("{}/api/v1/repos/{repo}/explain?{q}", s.api);
    let r = send_as(Method::GET, &url, who, "");
    assert_eq!(r.status, 200, "{}", r.body);
    serde_json::from_str(&r.body).unwrap()
}

/// The reasons `v` gives for version `version`.
fn reasons<'a>(v: &'a Value, version: &str) -> &'a Vec<Value> {
    v["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["version"] == version)
        .unwrap_or_else(|| panic!("{version}: {v}"))["reasons"]
        .as_array()
        .unwrap()
}

/// The versions of npm package `name` that `repo`'s packument lists.
fn npm_versions(s: &Server, repo: &str, name: &str) -> Vec<String> {
    let r = send_as(
        Method::GET,
        &s.url(&format!("/{repo}/{name}")),
        Who::Anon,
        "",
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    let mut vs: Vec<String> = v["versions"].as_object().unwrap().keys().cloned().collect();
    vs.sort();
    vs
}

fn utc(t: i64, fmt: &str) -> String {
    jiff::Timestamp::from_second(t)
        .unwrap()
        .strftime(fmt)
        .to_string()
}

/// A hosted registry's reasons, each in the words its client is
/// refused with: a quarantined version (403), a hidden one, a redacted
/// file (410), a held upload, a name claimed or given to the admins by
/// publish_rules. Its admin is told who and when, and the held change;
/// a reader is not, nor why a version is hidden. Through a group, the
/// member that has the name answers, named to who may read it.
#[test]
fn explain_a_hosted_registry_and_a_group() {
    let s = Server::start();
    add_users(&s, &["dev", "guest"]);
    cli_ok(&s, "repo create js --format npm");
    cli_ok(&s, "grant set js user:dev read");
    let w = cli_token(&s, "w --repos js --write");
    for v in ["1.0.0", "1.1.0", "2.0.0", "3.0.0"] {
        assert_eq!(publish(&s, &w, "js", "hello", v), 201);
    }
    s.cli(&[
        "state",
        "set",
        "js",
        "hello@1.0.0",
        "quarantined",
        "--reason",
        "a bad build",
    ])
    .unwrap();
    s.cli(&[
        "state",
        "set",
        "js",
        "hello@1.1.0",
        "hidden",
        "--reason",
        "old api",
    ])
    .unwrap();
    let sha = sha_of(b"hello 2.0.0");
    s.cli(&[
        "redaction",
        "create",
        "js",
        &format!("sha256:{sha}"),
        "--reason",
        "holds a key",
    ])
    .unwrap();
    // An upload held for review.
    let say = "echo '{\"result\":\"quarantine\",\"message\":\"q looked\"}'";
    s.cli(&["hook", "create", "q", "--command", "/bin/sh", "-c", say])
        .unwrap();
    cli_ok(&s, "repo set js hooks_before=q");
    assert_eq!(publish(&s, &w, "js", "hello", "4.0.0"), 202);

    let pw = admin_password(&s);
    let admin = Who::Pw("admin", &pw);
    let v = explained(&s, admin, "js", "name=hello");
    assert_eq!(v["admin"], true, "{v}");
    let q = &reasons(&v, "1.0.0")[0];
    let tgz = |v: &str| {
        let url = s.url(&format!("/js/hello/-/hello-{v}.tgz"));
        send_as(Method::GET, &url, Who::User("dev"), "")
    };
    let r = tgz("1.0.0");
    assert_eq!(r.status, 403);
    assert_eq!(q["kind"], "quarantined", "{v}");
    assert_eq!(q["says"].as_str(), r.h("x-pkgpod-why").as_deref());
    assert_eq!(
        (&q["actor"], &q["reason"]),
        (&json!("admin"), &json!("a bad build"))
    );
    let h = &reasons(&v, "1.1.0")[0];
    assert_eq!(
        (&h["kind"], &h["reason"]),
        (&json!("hidden"), &json!("old api"))
    );
    let x = &reasons(&v, "2.0.0")[0];
    let r = tgz("2.0.0");
    assert_eq!(r.status, 410);
    assert_eq!(x["kind"], "redacted", "{v}");
    let said = x["says"].as_str().unwrap();
    assert!(said.ends_with(&r.h("x-pkgpod-why").unwrap()), "{said}");
    assert_eq!(x["sha256"], sha.as_str());
    assert!(reasons(&v, "3.0.0").is_empty(), "{v}");
    let held = &reasons(&v, "4.0.0")[0];
    assert_eq!(held["kind"], "held", "{v}");
    assert!(
        held["says"]
            .as_str()
            .unwrap()
            .ends_with("would add it: q: q looked"),
        "{held}"
    );
    assert_eq!(held["actor"], "admin", "the token's user");

    // A reader: what a client is told.
    let v = explained(&s, Who::User("dev"), "js", "name=hello");
    assert_eq!(v["admin"], false, "{v}");
    let all: Vec<&str> = v["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["version"].as_str().unwrap())
        .collect();
    assert_eq!(all, ["1.0.0", "1.1.0", "2.0.0", "3.0.0"], "no held change");
    for x in v["versions"].as_array().unwrap() {
        for r in x["reasons"].as_array().unwrap() {
            for k in ["actor", "at", "reason", "sha256"] {
                assert!(r.get(k).is_none(), "{k}: {r}");
            }
        }
    }
    assert_eq!(
        reasons(&v, "1.1.0")[0]["says"],
        "hello 1.1.0 is hidden: left out of the indexes, its files still served"
    );
    // One who may not read it is told nothing of it.
    let url = format!("{}/api/v1/repos/js/explain?name=hello", s.api);
    assert_eq!(
        send_as(Method::GET, &url, Who::User("guest"), "").status,
        404
    );

    // The CLI: one version, a version it has not, a name it has not.
    let out = cli_ok(&s, "explain js hello@1.0.0");
    assert!(
        out.contains("1.0.0  quarantined: hello 1.0.0 is quarantined: a bad build (by admin"),
        "{out}"
    );
    let out = cli_ok(&s, "explain js hello@3.0.0");
    assert!(out.contains("hello 3.0.0 is served"), "{out}");
    let out = cli_ok(&s, "explain js hello@9.9.9");
    assert!(out.contains("not_here: js has no hello 9.9.9"), "{out}");
    let out = cli_ok(&s, "explain js nothing");
    assert!(out.contains("no version of it is known here"), "{out}");

    // Names: claimed (and so not fetched by npm's proxies); a new name
    // publish_rules give to the admins.
    cli_ok(&s, "name claim js acme");
    let v = explained(&s, Who::User("dev"), "js", "name=acme");
    let kinds: Vec<&Value> = v["about"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| &a["kind"])
        .collect();
    assert_eq!(kinds, [&json!("claimed"), &json!("published_here")], "{v}");
    let rules = json!({"settings": {"publish_rules": [{"pattern": "corp-*", "role": "admin"}]}});
    let r = reqwest::blocking::Client::new()
        .patch(format!("{}/api/v1/repos/js", s.api))
        .basic_auth("admin", Some(&pw))
        .json(&rules)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    let v = explained(&s, Who::User("dev"), "js", "name=corp-tool");
    assert_eq!(v["about"][0]["kind"], "publish_rules", "{v}");
    assert!(
        v["about"][0]["says"].as_str().unwrap().contains("(corp-*)"),
        "{v}"
    );

    // Through a group: the member that has it, and its reasons; to a
    // reader of the group alone, the member unnamed.
    cli_ok(&s, "repo set js hooks_before=");
    cli_ok(&s, "repo create all --format npm -k group -s members=js");
    cli_ok(&s, "grant set all user:dev read");
    cli_ok(&s, "grant set all user:guest read");
    let v = explained(&s, Who::User("dev"), "all", "name=hello&version=1.0.0");
    assert_eq!(v["about"][0]["says"], "hello comes from js.", "{v}");
    assert_eq!(v["about"][0]["member"], "js");
    let m = &v["members"][0];
    assert_eq!(m["repo"], "js", "{v}");
    assert_eq!(reasons(m, "1.0.0")[0]["kind"], "quarantined");
    let v = explained(&s, Who::User("guest"), "all", "name=hello&version=1.0.0");
    assert_eq!(
        v["about"][0]["says"], "hello comes from a member you may not see.",
        "{v}"
    );
    assert_eq!(v["members"], json!([]));
    let out = cli_ok(&s, "explain all hello@1.0.0");
    assert!(out.contains("hello comes from js."), "{out}");
    assert!(out.contains("    1.0.0  quarantined: "), "{out}");
    // A group of a format that answers paths, not names.
    cli_ok(&s, "repo create docs --format files");
    cli_ok(
        &s,
        "repo create both --format files -k group -s members=docs",
    );
    let v = explained(&s, admin, "both", "name=hello");
    assert!(
        v["about"][0]["says"]
            .as_str()
            .unwrap()
            .contains("not package names"),
        "{v}"
    );
}

/// A proxy's cooldown, explained in words with the time it opens, which
/// its 403 says too (its first sight and the upstream's time to its
/// admin); a version opened early
/// by its admin (`pkgpod state set … available`) is listed and served, and
/// the audit says so. A name a hosted registry publishes is refused by
/// the proxy, as its 404 says.
#[test]
fn npm_proxy_cooldown_opened_early() {
    let fresh = pkgpod_base_now() - 86_400;
    let (port, _) = stub_upstream_at(|port| {
        let mut files = Vec::new();
        for name in ["hello", "acme"] {
            let mut versions = serde_json::Map::new();
            for v in ["1.0.0", "2.0.0"] {
                let tgz = format!("http://127.0.0.1:{port}/{name}/-/{name}-{v}.tgz");
                versions.insert(
                    v.into(),
                    json!({"name": name, "version": v, "dist": {"tarball": tgz}}),
                );
                files.push((
                    format!("/{name}/-/{name}-{v}.tgz"),
                    format!("{name} {v}").into_bytes(),
                ));
            }
            let doc = json!({
                "name": name,
                "versions": versions,
                "time": {
                    "1.0.0": "2020-01-01T00:00:00.000Z",
                    "2.0.0": utc(fresh, "%Y-%m-%dT%H:%M:%S.000Z"),
                },
                "dist-tags": {"latest": "2.0.0"},
            });
            files.push((format!("/{name}"), doc.to_string().into_bytes()));
        }
        files
    });
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=30"
        ),
    );
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0"]);
    let r = send_as(
        Method::GET,
        &s.url("/np/hello/-/hello-2.0.0.tgz"),
        Who::Anon,
        "",
    );
    assert_eq!(r.status, 403, "{}", r.body);
    let why = r.h("x-pkgpod-why").unwrap();

    let opens = fresh + 30 * 86_400;
    let at = utc(opens, "%Y-%m-%dT%H:%M:%SZ");
    assert_eq!(why, format!("hello 2.0.0 opens at {at} (cooldown)"));
    let said = format!(
        "hello 2.0.0 is held back by the cooldown until {}",
        utc(opens, "%Y-%m-%d %H:%M UTC")
    );
    let pw = admin_password(&s);
    let v = explained(&s, Who::Pw("admin", &pw), "np", "name=hello");
    assert!(reasons(&v, "1.0.0").is_empty(), "{v}");
    let c = &reasons(&v, "2.0.0")[0];
    assert_eq!(
        (&c["kind"], c["says"].as_str()),
        (&json!("cooldown"), Some(said.as_str()))
    );
    assert_eq!(c["opens"], fresh + 30 * 86_400);
    assert_eq!(c["upstream"], fresh);
    assert!(c["first_seen"].as_i64().unwrap() >= fresh, "{c}");
    // Anyone who reads it: what its client is told, no more.
    let v = explained(&s, Who::Anon, "np", "name=hello&version=2.0.0");
    let c = &reasons(&v, "2.0.0")[0];
    assert_eq!(c["says"].as_str(), Some(said.as_str()));
    assert!(
        c.get("first_seen").is_none() && c.get("upstream").is_none(),
        "{c}"
    );

    let out = s
        .cli(&[
            "state",
            "set",
            "np",
            "hello@2.0.0",
            "available",
            "--reason",
            "a fix we need",
        ])
        .unwrap();
    assert!(
        out.contains("hello 2.0.0: available (opened before its cooldown ended)"),
        "{out}"
    );
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0", "2.0.0"]);
    let r = send_as(
        Method::GET,
        &s.url("/np/hello/-/hello-2.0.0.tgz"),
        Who::Anon,
        "",
    );
    assert_eq!((r.status, r.body.as_str()), (200, "hello 2.0.0"));
    let until = utc(fresh + 30 * 86_400, "%Y-%m-%dT%H:%M:%SZ");
    assert_eq!(
        audited_rows(&s, "np", "state"),
        [format!(
            "hello 2.0.0 available: opened early (its cooldown held it until {until}): a fix we need"
        )]
    );
    let v = explained(&s, Who::Anon, "np", "name=hello");
    assert!(reasons(&v, "2.0.0").is_empty(), "{v}");
    let out = cli_ok(&s, "state set np hello@2.0.0 available");
    assert!(out.contains("(already)"), "{out}");
    // Another version, of another name, is held back still.
    assert_eq!(npm_versions(&s, "np", "acme"), ["1.0.0"]);

    // A name a hosted registry publishes: the proxy's 404, as it says
    // it.
    cli_ok(&s, "repo create js --format npm");
    let w = cli_token(&s, "w --repos js --write");
    assert_eq!(publish(&s, &w, "js", "left-pad", "1.0.0"), 201);
    let r = send_as(
        Method::GET,
        &s.url("/np/left-pad"),
        Who::Pw("admin", &pw),
        "",
    );
    assert_eq!(r.status, 404);
    let v = explained(&s, Who::Pw("admin", &pw), "np", "name=left-pad");
    let a = &v["about"][0];
    assert_eq!(a["kind"], "published_here", "{v}");
    let said = a["says"].as_str().unwrap();
    assert!(said.starts_with(&r.h("x-pkgpod-why").unwrap()), "{said}");
    assert_eq!(
        said,
        "published here by js (once no version js keeps has it: pkgpod name release js left-pad): np does not fetch left-pad (404)"
    );
}

/// A proxy's name filters, explained as its 404 is answered: a name its
/// exclude names is never asked upstream, nor one its include leaves
/// out; one it includes has no such reason. Nothing is asked upstream.
#[test]
fn explain_a_proxys_name_filters() {
    let s = Server::start();
    cli_ok(
        &s,
        "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:9/ \
         -s include=@acme/*,acme-secret -s exclude=acme-secret",
    );
    add_users(&s, &["dev"]);
    cli_ok(&s, "grant set np user:dev read");
    let about = |name: &str| {
        let v = explained(&s, Who::User("dev"), "np", &format!("name={name}"));
        v["about"].as_array().unwrap().clone()
    };
    let a = about("acme-secret");
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!(
        (&a[0]["kind"], &a[0]["status"]),
        (&json!("excluded"), &json!(404))
    );
    assert_eq!(
        a[0]["says"],
        "np never asks its upstream for acme-secret: its exclude names it (404)"
    );
    let a = about("left-pad");
    assert_eq!(a[0]["kind"], "not_included", "{a:?}");
    assert!(
        a[0]["says"]
            .as_str()
            .unwrap()
            .contains("not left-pad (404)"),
        "{a:?}"
    );
    assert_eq!(about("@acme/tool"), Vec::<Value>::new());
    let r = send_as(Method::GET, &s.url("/np/left-pad"), Who::User("dev"), "");
    assert_eq!(r.status, 404, "{}", r.body);
}
