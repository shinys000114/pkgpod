// SPDX-License-Identifier: AGPL-3.0-only

//! The API: its OpenAPI description, status, badges and metrics, download
//! counts, settings and inputs it refuses, webhooks.

use std::process::Command;
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{build_deb, have};
use serde_json::{Value, json};

use crate::common::*;

/// What would break something is refused, or done whole: a signing key
/// replaced or deleted while repositories use it, settings changed in
/// part, a listener on an address in use. A change taken back, or one
/// that changes nothing, is not audited; lists say when they were cut;
/// jobs page back; a proxy forgets what its old upstream gave.
#[test]
fn changes_that_would_break_something() {
    use reqwest::Method;
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = As::User("admin", pw.trim());
    let get_as = |p: &str| call(&s, Method::GET, p, admin, Value::Null);
    let audited = |target: &str, action: &str| -> Vec<String> {
        get_as("/api/v1/audit")
            .1
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["target"] == target && r["action"] == action)
            .map(|r| r["detail"].as_str().unwrap().to_string())
            .collect()
    };

    // Taken back (its republish failed: no key to sign with), or with
    // nothing changed: not audited.
    s.cli(&["repo", "create", "unsigned", "-s", "sign=false"])
        .unwrap();
    s.cli(&["op", "unsigned", "dist-set", "name=x", "-y"])
        .unwrap();
    assert!(s.cli(&["repo", "set", "unsigned", "sign=true"]).is_err());
    s.cli(&["repo", "set", "unsigned", "description=D"])
        .unwrap();
    s.cli(&["repo", "set", "unsigned", "description=D"])
        .unwrap();
    let a = audited("unsigned", "repo settings");
    assert_eq!(a.len(), 1, "{a:?}");
    assert!(a[0].contains("description"), "{a:?}");

    // A key is not replaced by a key of the same name unless asked; one
    // whose secret key file is gone is imported again.
    let fpr = |name: &str| {
        s.json(&["key", "list"])
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["name"] == name)
            .map(|k| k["fingerprint"].as_str().unwrap().to_string())
    };
    s.cli(&["key", "generate", "main", "A <a@example.invalid>"])
        .unwrap();
    let first = fpr("main");
    let e = s
        .cli(&["key", "generate", "main", "B <b@example.invalid>"])
        .unwrap_err();
    assert!(e.contains("exists") && e.contains("--replace"), "{e}");
    assert_eq!(fpr("main"), first);
    let other = pkgpod_deb::testutil::TestKey::new().unwrap();
    let file = s.dir.path().join("other.asc");
    std::fs::write(&file, other.key.armored_secret().unwrap()).unwrap();
    let file = file.to_str().unwrap();
    assert!(s.cli(&["key", "import", "main", file]).is_err());
    assert_eq!(fpr("main"), first);
    s.cli(&["key", "import", "main", file, "--replace"])
        .unwrap();
    assert_eq!(fpr("main").as_deref(), Some(other.fpr.as_str()));
    std::fs::remove_file(s.dir.path().join("data/keys/main.asc")).unwrap();
    s.cli(&["key", "import", "main", file]).unwrap();
    s.cli(&[
        "key",
        "generate",
        "main",
        "C <c@example.invalid>",
        "--replace",
    ])
    .unwrap();
    assert_ne!(fpr("main").as_deref(), Some(other.fpr.as_str()));

    // A key a repository names, or the default a signing repository
    // relies on, is deleted only when forced.
    s.cli(&["key", "generate", "second", "S <s@example.invalid>"])
        .unwrap();
    s.cli(&["repo", "create", "named", "-s", "key=second"])
        .unwrap();
    let e = s.cli(&["key", "delete", "second"]).unwrap_err();
    assert!(
        e.starts_with("exit status: 3") && e.contains("named"),
        "{e}"
    );
    s.cli(&["key", "delete", "second", "--force"]).unwrap();
    s.cli(&["repo", "create", "signs"]).unwrap();
    let e = s.cli(&["key", "delete", "main"]).unwrap_err();
    assert!(
        e.contains("signs") && !e.contains("unsigned") && !e.contains("named"),
        "{e}"
    );
    assert!(fpr("main").is_some());

    // Settings change whole, or not at all.
    let e = s
        .cli(&[
            "settings",
            "--downloads-days",
            "5",
            "--syncs-per-storage",
            "100",
        ])
        .unwrap_err();
    assert!(e.contains("syncs_per_storage"), "{e}");
    assert_eq!(s.json(&["settings"])["downloads_days"], 365);

    // An address in use: the management listener's, another listener's;
    // a listener set again where it is, as it is.
    let mport = s.api.rsplit(':').next().unwrap().to_string();
    let e = s
        .cli(&["listener", "set", "extra", &format!("127.0.0.1:{mport}")])
        .unwrap_err();
    assert!(e.starts_with("exit status: 3"), "{e}");
    let here = format!("127.0.0.1:{}", s.serve_port);
    let e = s.cli(&["listener", "set", "extra", &here]).unwrap_err();
    assert!(e.contains("default"), "{e}");
    s.cli(&["listener", "set", "default", &here]).unwrap();
    // A host name, as the addresses binding it takes.
    let e = s
        .cli(&["listener", "set", "extra", &format!("localhost:{mport}")])
        .unwrap_err();
    assert!(e.contains("management listener"), "{e}");
    let there = format!("localhost:{}", s.serve_port);
    let e = s.cli(&["listener", "set", "extra", &there]).unwrap_err();
    assert!(e.contains("default"), "{e}");
    let named = format!("localhost:{}", free_port());
    s.cli(&["listener", "set", "named", &named]).unwrap();
    let e = s
        .cli(&[
            "listener",
            "set",
            "extra",
            &named.replace("localhost", "0.0.0.0"),
        ])
        .unwrap_err();
    assert!(e.contains("named"), "{e}");
    s.cli(&["listener", "delete", "named"]).unwrap();

    // Lists cut at their limit say so.
    s.cli(&["repo", "create", "many", "-f", "files"]).unwrap();
    for n in ["one", "two", "three"] {
        let f = s.dir.path().join(format!("{n}.txt"));
        std::fs::write(&f, n).unwrap();
        s.cli(&[
            "upload",
            "many",
            f.to_str().unwrap(),
            "-s",
            &format!("path=lib/{n}.txt"),
        ])
        .unwrap();
    }
    let (st, v, h) = get_as("/api/v1/repos/many/packages?limit=2");
    assert_eq!((st, v.as_array().map(Vec::len)), (200, Some(2)), "{v}");
    assert_eq!(h.get("x-pkgpod-more").unwrap(), "true");
    let (_, v, h) = get_as("/api/v1/repos/many/packages?limit=3");
    assert_eq!(v.as_array().map(Vec::len), Some(3), "{v}");
    assert!(h.get("x-pkgpod-more").is_none());
    let (_, v, h) = get_as("/api/v1/search?q=.txt&limit=2");
    assert_eq!(v.as_array().map(Vec::len), Some(2), "{v}");
    assert_eq!(h.get("x-pkgpod-more").unwrap(), "true");
    let out = s
        .cli(&["repo", "packages", "many", "--limit", "2"])
        .unwrap();
    assert!(out.contains("more"), "{out}");
    let out = s.cli(&["search", ".txt", "--limit", "2"]).unwrap();
    assert!(out.contains("more"), "{out}");
    let out = s.cli(&["search", ".txt"]).unwrap();
    assert!(!out.contains("more"), "{out}");

    // Jobs: paged back, by a state and kind that are checked.
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=x",
    ])
    .unwrap();
    for _ in 0..2 {
        assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    }
    let ids = |v: &Value| -> Vec<i64> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|j| j["id"].as_i64().unwrap())
            .collect()
    };
    let all = ids(&s.json(&["jobs", "mir"]));
    assert_eq!(all.len(), 2, "{all:?}");
    // Its next sync, as the API gives times: unix seconds.
    s.cli(&["repo", "set", "mir", "schedule=0 3 * * *"])
        .unwrap();
    let st = s.json(&["status", "mir"]);
    assert!(st["sync"]["next"].is_i64(), "{st}");
    let (st, v, _) = get_as(&format!("/api/v1/jobs?before={}", all[0]));
    assert_eq!((st, ids(&v)), (200, vec![all[1]]), "{v}");
    for q in ["state=done", "kind=build"] {
        let (st, v, _) = get_as(&format!("/api/v1/jobs?{q}"));
        assert_eq!(st, 400, "{q}: {v}");
    }
    let (_, v, _) = get_as(&format!("/api/v1/repos/mir/jobs?limit=1&before={}", all[0]));
    assert_eq!(ids(&v), vec![all[1]], "{v}");
    assert_eq!(ids(&s.json(&["jobs", "mir", "-n", "1"])), vec![all[0]]);
    let before = all[0].to_string();
    assert_eq!(ids(&s.json(&["jobs", "--before", &before])), vec![all[1]]);

    // A proxy whose upstream changes forgets what the old one gave.
    for (r, text) in [("up1", "one"), ("up2", "two")] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "files",
            "-s",
            "visibility=public",
        ])
        .unwrap();
        for name in ["a.txt", "b.txt"] {
            let f = s.dir.path().join(format!("{r}-{name}"));
            std::fs::write(&f, text).unwrap();
            s.cli(&[
                "upload",
                r,
                f.to_str().unwrap(),
                "-s",
                &format!("path={name}"),
            ])
            .unwrap();
        }
    }
    s.cli(&[
        "repo",
        "create",
        "p",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={}", s.url("/up1/")),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    assert_eq!(get(&s.url("/p/a.txt"), None).1, "one");
    assert_eq!(get(&s.url("/p/b.txt"), None).1, "one");
    let (_, v, _) = get_as("/api/v1/repos/p/cache?limit=1");
    assert_eq!(v["rows"].as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v["more"], true, "{v}");
    s.cli(&["repo", "set", "p", &format!("upstream={}", s.url("/up2/"))])
        .unwrap();
    assert_eq!(get(&s.url("/p/a.txt"), None).1, "two");
}

/// What would mean nothing is refused rather than read as something
/// else: a token that expires in no days (it never expired), one for a
/// repository there is not, a log of no lines (it gave one), a negative
/// number in a settings form.
#[test]
fn inputs_that_mean_nothing_are_refused() {
    use reqwest::Method;
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = As::User("admin", pw.trim());
    s.cli(&[
        "repo",
        "create",
        "pub",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "create", "priv", "-f", "files"]).unwrap();
    s.cli_in(
        &["user", "add", "eve", "--password-stdin"],
        "eve-password-1",
    )
    .unwrap();
    let eve = As::User("eve", "eve-password-1");
    let mk = |who, body: Value| call(&s, Method::POST, "/api/v1/tokens", who, body);
    for days in [0, -1, 36501, i64::MAX] {
        let (st, v, _) = mk(admin, json!({"name": "t", "expires_days": days}));
        assert_eq!(st, 400, "{days}: {v}");
    }
    let (st, v, _) = mk(admin, json!({"name": "t", "expires_days": 1}));
    assert_eq!(st, 201, "{v}");
    assert!(v["info"]["expires"].as_i64().is_some(), "{v}");
    let e = s
        .cli(&["token", "create", "x", "--expires-days", "0"])
        .unwrap_err();
    assert!(e.contains("expires_days"), "{e}");
    // A repository there is not, and one the user may not read, alike.
    let (st, nope, _) = mk(eve, json!({"name": "t", "repos": ["pub", "nope"]}));
    assert_eq!(st, 404, "{nope}");
    let (st, hidden, _) = mk(eve, json!({"name": "t", "repos": ["priv"]}));
    assert_eq!(st, 404, "{hidden}");
    assert_eq!(
        nope["error"].as_str().unwrap().replace("nope", "priv"),
        hidden["error"].as_str().unwrap()
    );
    let (st, v, _) = mk(eve, json!({"name": "t", "repos": ["pub"]}));
    assert_eq!(st, 201, "{v}");
    assert!(s.cli(&["token", "create", "x", "--repos", "nope"]).is_err());
    let names: Vec<Value> = s
        .json(&["token", "list", "--all"])
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].clone())
        .collect();
    assert!(!names.contains(&json!("x")), "{names:?}");
    // No lines of the log.
    let (st, v, _) = call(&s, Method::GET, "/api/v1/logs?limit=0", admin, Value::Null);
    assert_eq!(st, 400, "{v}");
    assert!(s.cli(&["logs", "-n", "0"]).is_err());
    assert!(s.cli(&["logs", "-n", "1", "--level", "trace"]).is_ok());
    // The console's number fields take no negative number.
    let (c, sid, _) = console_session(&s, "ad", "ad-password-1");
    let page = c
        .get(format!("{}/r/pub/settings", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let field = page
        .split("<input type=\"number\" name=\"keep_versions\"")
        .nth(1)
        .and_then(|t| t.split('>').next())
        .unwrap_or_else(|| panic!("{page}"));
    assert!(field.contains("min=\"0\""), "{field}");
}

/// A settings change that republishes answers with the version it made.
#[test]
fn a_settings_change_answers_with_its_version() {
    use reqwest::Method;
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = As::User("admin", pw.trim());
    // A Release field: published, so the change is a version.
    s.cli(&["repo", "create", "d", "-s", "sign=false"]).unwrap();
    s.cli(&["op", "d", "dist-set", "name=x", "-y"]).unwrap();
    let get = || call(&s, Method::GET, "/api/v1/repos/d", admin, Value::Null).1;
    let before = get()["version"].as_i64().unwrap();
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/d",
        admin,
        json!({"settings": {"origin": "Us"}}),
    );
    assert_eq!(st, 200, "{v}");
    let after = get()["version"].as_i64().unwrap();
    assert!(after > before, "{before} {after}");
    assert_eq!(v["version"], json!(after), "{v}");
}

/// Calls the API and checks each reply against the OpenAPI document.
struct Checked<'a> {
    s: &'a Server,
    doc: Value,
    c: reqwest::blocking::Client,
    admin: String,
    seen: std::cell::RefCell<std::collections::BTreeSet<(String, String)>>,
}

impl Checked<'_> {
    /// A request as admin.
    fn req(&self, m: &str, path: &str) -> reqwest::blocking::RequestBuilder {
        self.anon(m, path).basic_auth("admin", Some(&self.admin))
    }

    fn anon(&self, m: &str, path: &str) -> reqwest::blocking::RequestBuilder {
        let m = reqwest::Method::from_bytes(m.to_uppercase().as_bytes()).unwrap();
        self.c.request(m, format!("{}{path}", self.s.api))
    }

    /// Sends `r` (method `m` on the path template `tmpl`); checks the
    /// reply against what the document says for its status.
    fn check(&self, m: &str, tmpl: &str, r: reqwest::blocking::RequestBuilder) -> (u16, Value) {
        let r = r.send().unwrap();
        let st = r.status().as_u16();
        let ct = r
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let text = r.text().unwrap();
        let at = format!("{m} {tmpl} -> {st}");
        let op = self
            .doc
            .pointer(&format!(
                "/paths/{}/{m}",
                tmpl.replace('~', "~0").replace('/', "~1")
            ))
            .unwrap_or_else(|| panic!("{m} {tmpl} is not documented"));
        let rs = &op["responses"];
        let mut resp = match rs.get(st.to_string()) {
            Some(x) => x,
            None if st >= 400 => &rs["default"],
            None => panic!("{at}: status not documented: {text}"),
        };
        if let Some(p) = resp["$ref"].as_str() {
            resp = self.doc.pointer(&p[1..]).expect("response $ref");
        }
        self.seen
            .borrow_mut()
            .insert((m.to_string(), tmpl.to_string()));
        let Some(content) = resp.get("content").and_then(Value::as_object) else {
            assert!(text.is_empty(), "{at}: documented without a body: {text}");
            return (st, Value::Null);
        };
        let (mime, media) = content
            .iter()
            .find(|(k, _)| ct.starts_with(k.as_str()))
            .unwrap_or_else(|| panic!("{at}: content type {ct:?} not documented"));
        let v = if mime == "application/json" {
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{at}: {e}: {text}"))
        } else {
            Value::String(text)
        };
        if let Err(e) = validate(&self.doc, &media["schema"], &v, "") {
            panic!("{at}: {e}");
        }
        (st, v)
    }

    /// As admin, with a JSON body if given; the status must be `want`.
    fn ok(&self, m: &str, tmpl: &str, path: &str, body: Option<Value>, want: u16) -> Value {
        let mut r = self.req(m, path);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let (st, v) = self.check(m, tmpl, r);
        assert_eq!(st, want, "{m} {path}: {v}");
        v
    }
}

#[test]
fn openapi_describes_what_the_api_sends() {
    use serde_json::json;
    let s = Server::start();
    let c = reqwest::blocking::Client::new();
    let doc: Value = c
        .get(format!("{}/api/v1/openapi.json", s.api))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    let admin = std::fs::read_to_string(s.dir.path().join("data/admin-password"))
        .unwrap()
        .trim()
        .to_string();
    let a = Checked {
        s: &s,
        doc: doc.clone(),
        c,
        admin,
        seen: Default::default(),
    };
    let tools = have("dpkg-deb") && have("gpg");

    let (st, _) = a.check(
        "get",
        "/api/v1/openapi.json",
        a.anon("get", "/api/v1/openapi.json"),
    );
    assert_eq!(st, 200);
    let (st, v) = a.check("get", "/api/v1/status", a.anon("get", "/api/v1/status"));
    assert_eq!((st, &v["user"]), (200, &Value::Null));
    let v = a.ok("get", "/api/v1/status", "/api/v1/status", None, 200);
    assert_eq!(v["user"], "admin");
    let v = a.ok("get", "/api/v1/formats", "/api/v1/formats", None, 200);
    assert!(!v.as_array().unwrap().is_empty());

    // Repositories.
    let repos = "/api/v1/repos";
    for (body, name) in [
        (
            json!({"name": "web", "format": "deb", "settings": {"sign": false}}),
            "web",
        ),
        (
            json!({"name": "b", "format": "deb", "kind": "hosted", "storage": null, "settings": {"sign": false}}),
            "b",
        ),
        (
            json!({"name": "imp", "format": "deb", "settings": {"sign": false}}),
            "imp",
        ),
        (
            json!({"name": "mir", "format": "deb", "kind": "mirror", "settings": {"source": "http://127.0.0.1:9/", "dists": ["x"]}}),
            "mir",
        ),
    ] {
        let v = a.ok("post", repos, repos, Some(body), 201);
        assert_eq!(v["name"], name);
    }
    let v = a.ok("get", repos, repos, None, 200);
    assert_eq!(v.as_array().unwrap().len(), 4);
    let repo = "/api/v1/repos/{repo}";
    let web = a.ok("get", repo, "/api/v1/repos/web", None, 200);
    let v = a.ok(
        "patch",
        repo,
        "/api/v1/repos/web",
        Some(json!({"settings": {"description": "web packages"}})),
        200,
    );
    assert_eq!(v["settings"]["description"], "web packages");

    // Plans: kept, shown, applied; or applied at once.
    let ops = "/api/v1/repos/{repo}/ops/{op}";
    let v = a.ok(
        "post",
        ops,
        "/api/v1/repos/web/ops/dist-set",
        Some(json!({"name": "noble", "components": ["main"]})),
        200,
    );
    let id = v["plan"].as_str().expect("a kept plan").to_string();
    assert!(v["total_changes"].as_u64().unwrap() > 0, "{v}");
    let v = a.ok(
        "get",
        "/api/v1/plans/{id}",
        &format!("/api/v1/plans/{id}"),
        None,
        200,
    );
    assert!(!v["changes"].as_array().unwrap().is_empty());
    let v = a.ok(
        "post",
        "/api/v1/plans/{id}/apply",
        &format!("/api/v1/plans/{id}/apply"),
        None,
        200,
    );
    assert!(v["version"].is_i64(), "{v}");
    let v = a.ok(
        "post",
        ops,
        "/api/v1/repos/web/ops/dist-set?apply=1",
        Some(json!({"name": "jammy"})),
        200,
    );
    assert_eq!(v["applied"], true);

    // Uploads, raw and as a form.
    let upload = "/api/v1/repos/{repo}/upload";
    if have("dpkg-deb") {
        let debs = s.dir.path().join("debs");
        std::fs::create_dir_all(&debs).unwrap();
        let one = build_deb(&debs, "hello-api", "1.0", "all", "xz", "");
        let r = a
            .req(
                "post",
                "/api/v1/repos/web/upload?filename=hello-api_1.0_all.deb&dists=noble",
            )
            .header("content-type", "application/octet-stream")
            .body(std::fs::read(&one).unwrap());
        let (st, v) = a.check("post", upload, r);
        assert_eq!(st, 200, "{v}");
        assert_eq!(v.as_array().unwrap().len(), 1);
        let two = build_deb(&debs, "hello-api", "2.0", "all", "xz", "");
        let form = reqwest::blocking::multipart::Form::new()
            .text("dists", "noble")
            .file("file", &two)
            .unwrap();
        let (st, v) = a.check(
            "post",
            upload,
            a.req("post", "/api/v1/repos/web/upload").multipart(form),
        );
        assert_eq!(st, 200, "{v}");
        assert!(v[0]["version"].is_i64(), "{v}");
    }

    // Versions, diffs, trees, packages.
    let v = a.ok(
        "get",
        "/api/v1/repos/{repo}/versions",
        "/api/v1/repos/web/versions",
        None,
        200,
    );
    let vs = v.as_array().unwrap();
    assert!(vs.len() >= 2, "{v}");
    let oldest = vs.last().unwrap()["seq"].as_i64().unwrap();
    let v = a.ok(
        "get",
        "/api/v1/repos/{repo}/versions/{seq}",
        &format!("/api/v1/repos/web/versions/{oldest}"),
        None,
        200,
    );
    assert_eq!(v["seq"], oldest);
    let v = a.ok(
        "get",
        "/api/v1/repos/{repo}/diff",
        &format!("/api/v1/repos/web/diff?from={oldest}"),
        None,
        200,
    );
    assert!(!v["changes"].as_array().unwrap().is_empty(), "{v}");
    let tree = "/api/v1/repos/{repo}/tree";
    let v = a.ok("get", tree, "/api/v1/repos/web/tree?path=", None, 200);
    let entries = v["entries"].as_array().unwrap();
    assert!(!entries.is_empty(), "{v}");
    let top = entries[0]["name"].as_str().unwrap().to_string();
    let v = a.ok("get", tree, "/api/v1/repos/web/tree?served=1", None, 200);
    assert!(!v["entries"].as_array().unwrap().is_empty(), "{v}");
    if have("dpkg-deb") {
        // Down to the files, with their metadata; every kind of entry.
        let mut dirs = vec![String::new()];
        let mut kinds = std::collections::BTreeSet::new();
        let mut file = None;
        while let Some(path) = dirs.pop() {
            let v = a.ok(
                "get",
                tree,
                &format!("/api/v1/repos/web/tree?path={path}"),
                None,
                200,
            );
            for e in v["entries"].as_array().unwrap() {
                let name = e["name"].as_str().unwrap();
                kinds.insert(e["type"].as_str().unwrap().to_string());
                match e["type"].as_str() {
                    Some("dir") => dirs.push(format!("{path}{name}/")),
                    Some("file") if file.is_none() => file = Some(e.clone()),
                    _ => {}
                }
            }
        }
        let file = file.expect("a file in the tree");
        assert!(kinds.contains("dir"), "{kinds:?}");
        assert!(file["sha256"].is_string(), "{file}");
    }
    let mtree = s.dir.path().join("data/storages/main/trees/mir");
    std::fs::create_dir_all(mtree.join("dists")).unwrap();
    std::fs::write(mtree.join("README"), "mirror\n").unwrap();
    let v = a.ok("get", tree, "/api/v1/repos/mir/tree", None, 200);
    let es = v["entries"].as_array().unwrap();
    assert_eq!(es.len(), 2, "{v}");
    assert!(es[1]["mtime"].is_i64(), "{v}");
    let v = a.ok(
        "get",
        "/api/v1/repos/{repo}/packages",
        "/api/v1/repos/web/packages?q=hello&limit=10",
        None,
        200,
    );
    let v2 = a.ok(
        "get",
        "/api/v1/search",
        "/api/v1/search?q=hello&repo=web",
        None,
        200,
    );
    let d = a.ok(
        "get",
        "/api/v1/repos/{repo}/downloads",
        "/api/v1/repos/web/downloads?days=7&name=hello",
        None,
        200,
    );
    assert_eq!(d["daily"].as_array().unwrap().len(), 7, "{d}");
    let st = a.ok(
        "get",
        "/api/v1/repos/{repo}/status",
        "/api/v1/repos/web/status?package=hello",
        None,
        200,
    );
    assert_eq!(st["repo"], "web", "{st}");
    let bt = "/api/v1/repos/{repo}/badge-token";
    let t = a.ok("get", bt, "/api/v1/repos/web/badge-token", None, 200);
    assert!(t["token"].is_null(), "{t}");
    let t = a.ok("post", bt, "/api/v1/repos/web/badge-token", None, 200);
    assert!(t["token"].is_string(), "{t}");
    a.ok("delete", bt, "/api/v1/repos/web/badge-token", None, 204);
    let cl = a.ok(
        "post",
        "/api/v1/repos/{repo}/cleanup",
        "/api/v1/repos/web/cleanup",
        None,
        200,
    );
    assert_eq!(cl["notes"][0], "no cleanup rules are set", "{cl}");
    let all = a.ok("post", "/api/v1/cleanup", "/api/v1/cleanup", None, 200);
    assert!(all.is_array(), "{all}");
    s.cli(&[
        "repo",
        "create",
        "gp",
        "-f",
        "go",
        "-k",
        "proxy",
        "-s",
        "upstream=http://127.0.0.1:9/",
    ])
    .unwrap();
    let cl = a.ok(
        "get",
        "/api/v1/repos/{repo}/cache",
        "/api/v1/repos/gp/cache",
        None,
        200,
    );
    assert_eq!(cl["rows"], serde_json::json!([]), "{cl}");
    let ca = "/api/v1/repos/{repo}/cache/{action}";
    let p = a.ok(
        "post",
        ca,
        "/api/v1/repos/gp/cache/pin",
        Some(serde_json::json!({"paths": ["x"]})),
        200,
    );
    assert_eq!(p["changed"], 0, "{p}");
    let p = a.ok(
        "post",
        ca,
        "/api/v1/repos/gp/cache/prefetch",
        Some(serde_json::json!({"paths": ["example.com/x/@v/list"]})),
        200,
    );
    assert!(p[0]["state"].as_str().unwrap().starts_with("failed"), "{p}");
    let st = a.ok("get", "/api/v1/settings", "/api/v1/settings", None, 200);
    assert_eq!(st["downloads_days"], 365, "{st}");
    let st = a.ok(
        "patch",
        "/api/v1/settings",
        "/api/v1/settings",
        Some(json!({"downloads_days": 400})),
        200,
    );
    assert_eq!(st["downloads_days"], 400, "{st}");
    if have("dpkg-deb") {
        assert!(!v.as_array().unwrap().is_empty());
        assert!(!v2.as_array().unwrap().is_empty());
    }

    // More plans.
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/remove",
        "/api/v1/repos/web/remove",
        Some(json!({"paths": [top]})),
        200,
    );
    assert!(v["plan"].is_string(), "{v}");
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/rollback",
        "/api/v1/repos/web/rollback",
        Some(json!({"version": oldest.to_string()})),
        200,
    );
    assert!(v["plan"].is_string(), "{v}");
    a.ok(
        "post",
        ops,
        "/api/v1/repos/b/ops/dist-set?apply=yes",
        Some(json!({"name": "noble"})),
        200,
    );
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/promote",
        "/api/v1/repos/b/promote",
        Some(json!({"from": "web", "paths": [top]})),
        200,
    );
    assert!(v["plan"].is_string(), "{v}");
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/republish",
        "/api/v1/repos/web/republish",
        None,
        200,
    );
    // Publishing the same again makes no version.
    assert_eq!(v, json!({"version": null}));
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/labels",
        "/api/v1/repos/web/labels",
        Some(json!({"name": "stable", "note": "for the API test"})),
        200,
    );
    assert_eq!(v["labels"], json!(["stable"]));
    a.ok(
        "delete",
        "/api/v1/repos/{repo}/labels/{label}",
        "/api/v1/repos/web/labels/stable",
        None,
        204,
    );

    // People and rights.
    let v = a.ok(
        "post",
        "/api/v1/users",
        "/api/v1/users",
        Some(json!({"name": "dev", "password": "dev-password-1"})),
        201,
    );
    assert_eq!(v["admin"], false);
    let v = a.ok(
        "patch",
        "/api/v1/users/{user}",
        "/api/v1/users/dev",
        Some(json!({"disabled": false, "admin": null})),
        200,
    );
    assert_eq!(v["name"], "dev");
    let v = a.ok("get", "/api/v1/users", "/api/v1/users", None, 200);
    assert_eq!(v.as_array().unwrap().len(), 2);
    let v = a.ok("get", "/api/v1/me", "/api/v1/me", None, 200);
    assert_eq!(
        (&v["user"]["name"], &v["token"]),
        (&json!("admin"), &json!(false))
    );
    let (st, v) = a.check(
        "get",
        "/api/v1/me",
        a.anon("get", "/api/v1/me")
            .basic_auth("dev", Some("dev-password-1")),
    );
    assert_eq!((st, &v["user"]["name"]), (200, &json!("dev")));
    let (st, _) = a.check(
        "post",
        "/api/v1/me/password",
        a.anon("post", "/api/v1/me/password")
            .basic_auth("dev", Some("dev-password-1"))
            .json(&json!({"old": "dev-password-1", "new": "dev-password-2"})),
    );
    assert_eq!(st, 204);
    a.ok(
        "post",
        "/api/v1/teams",
        "/api/v1/teams",
        Some(json!({"name": "devs"})),
        201,
    );
    let member = "/api/v1/teams/{team}/members/{user}";
    a.ok("put", member, "/api/v1/teams/devs/members/dev", None, 204);
    let v = a.ok("get", "/api/v1/teams", "/api/v1/teams", None, 200);
    assert_eq!(v, json!([{"name": "devs", "members": ["dev"]}]));
    let grants = "/api/v1/repos/{repo}/grants";
    a.ok(
        "put",
        grants,
        "/api/v1/repos/web/grants",
        Some(json!({"subject": "team:devs", "role": "read"})),
        204,
    );
    let v = a.ok("get", grants, "/api/v1/repos/web/grants", None, 200);
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    a.ok(
        "delete",
        "/api/v1/repos/{repo}/grants/{subject}",
        "/api/v1/repos/web/grants/team:devs",
        None,
        204,
    );
    let tokens = "/api/v1/tokens";
    let v = a.ok(
        "post",
        tokens,
        tokens,
        Some(json!({"name": "ci", "repos": ["web"], "write": true, "expires_days": 30})),
        201,
    );
    let tid = v["info"]["id"].as_i64().unwrap();
    assert!(v["info"]["expires"].is_i64(), "{v}");
    let (st, v) = a.check(
        "get",
        "/api/v1/me",
        a.anon("get", "/api/v1/me")
            .bearer_auth(v["token"].as_str().unwrap()),
    );
    assert_eq!((st, &v["token"]), (200, &json!(true)));
    // The CLI's login made one too.
    let v = a.ok("get", tokens, tokens, None, 200);
    assert_eq!(v.as_array().unwrap().len(), 2, "{v}");
    let v = a.ok("get", tokens, "/api/v1/tokens?all=1", None, 200);
    let ci = v.as_array().unwrap().iter().find(|t| t["id"] == tid);
    assert!(ci.expect("the new token")["used"].is_i64(), "{v}");
    a.ok(
        "delete",
        "/api/v1/tokens/{id}",
        &format!("/api/v1/tokens/{tid}"),
        None,
        204,
    );
    // Trusted publishing: a rule, a CI's token exchanged by it, the rule
    // removed.
    let (issuer, iss) = fake_issuer(json!({}));
    let trust = "/api/v1/trust";
    let v = a.ok(
        "post",
        trust,
        trust,
        Some(
            json!({"name": "ci", "issuer": issuer, "claims": {"repository": "org/app"},
                    "user": "dev", "repos": ["web"]}),
        ),
        201,
    );
    assert_eq!(
        (&v["minutes"], &v["audience"]),
        (&json!(15), &json!("pkgpod"))
    );
    let v = a.ok("get", trust, trust, None, 200);
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    let oidc = "/api/v1/oidc/token";
    let (st, v) = a.check(
        "post",
        oidc,
        a.anon("post", oidc).json(&json!({
            "token": iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": "o"}))
        })),
    );
    assert_eq!((st, &v["user"]), (200, &json!("dev")), "{v}");
    a.ok(
        "delete",
        "/api/v1/trust/{name}",
        "/api/v1/trust/ci",
        None,
        204,
    );
    let v = a.ok("get", "/api/v1/cli", "/api/v1/cli", None, 200);
    assert!(v["sha256"].as_str().is_some_and(|h| h.len() == 64), "{v}");
    // A host's page: set, listed, removed.
    let v = a.ok(
        "put",
        "/api/v1/hosts/{host}",
        "/api/v1/hosts/pkg.example.org",
        Some(json!({"title": "Packages", "header": "# Hello"})),
        200,
    );
    assert_eq!(
        (&v["host"], &v["footer"]),
        (&json!("pkg.example.org"), &json!(""))
    );
    a.ok(
        "patch",
        "/api/v1/repos/{repo}",
        "/api/v1/repos/mir",
        Some(json!({"settings": {"schedule": "0 */6 * * *"}})),
        200,
    );
    let v = a.ok(
        "get",
        "/api/v1/logs",
        "/api/v1/logs?level=info&limit=5",
        None,
        200,
    );
    assert!(v["entries"].as_array().unwrap().len() <= 5, "{v}");
    let v = a.ok("get", "/api/v1/schedules", "/api/v1/schedules", None, 200);
    let m = &v["mirrors"].as_array().unwrap()[0];
    assert_eq!(
        (&m["repo"], &m["schedule"]),
        (&json!("mir"), &json!("0 */6 * * *"))
    );
    assert_eq!(v["planned"].as_array().unwrap().len(), 4, "{v}");
    let v = a.ok("get", "/api/v1/hosts", "/api/v1/hosts", None, 200);
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .any(|h| h["page"]["title"] == "Packages"),
        "{v}"
    );
    a.ok(
        "delete",
        "/api/v1/hosts/{host}",
        "/api/v1/hosts/pkg.example.org",
        None,
        204,
    );
    // Webhooks: one to nowhere, pinged, its delivery sent again, removed.
    let wh = "/api/v1/webhooks";
    let v = a.ok(
        "post",
        wh,
        wh,
        Some(json!({"name": "w", "url": "http://127.0.0.1:1/", "events": ["version"], "secret": "k"})),
        201,
    );
    assert_eq!(
        (&v["has_secret"], &v["kind"]),
        (&json!(true), &json!("json"))
    );
    a.ok("get", wh, wh, None, 200);
    let v = a.ok(
        "post",
        "/api/v1/webhooks/{name}/ping",
        "/api/v1/webhooks/w/ping",
        None,
        202,
    );
    let did = v["delivery"].as_i64().unwrap();
    let v = a.ok(
        "get",
        "/api/v1/webhooks/{name}/deliveries",
        "/api/v1/webhooks/w/deliveries",
        None,
        200,
    );
    assert_eq!(v[0]["id"], json!(did), "{v}");
    a.ok(
        "post",
        "/api/v1/webhooks/{name}/deliveries/{id}/retry",
        &format!("/api/v1/webhooks/w/deliveries/{did}/retry"),
        None,
        202,
    );
    a.ok(
        "delete",
        "/api/v1/webhooks/{name}",
        "/api/v1/webhooks/w",
        None,
        204,
    );
    a.ok(
        "delete",
        member,
        "/api/v1/teams/devs/members/dev",
        None,
        204,
    );
    a.ok(
        "delete",
        "/api/v1/teams/{team}",
        "/api/v1/teams/devs",
        None,
        204,
    );
    a.ok(
        "delete",
        "/api/v1/users/{user}",
        "/api/v1/users/dev",
        None,
        204,
    );

    // The server.
    let v = a.ok("get", "/api/v1/listeners", "/api/v1/listeners", None, 200);
    assert_eq!(v[0]["running"], true, "{v}");
    let listener = "/api/v1/listeners/{name}";
    a.ok(
        "put",
        listener,
        "/api/v1/listeners/extra",
        Some(json!({"addr": format!("127.0.0.1:{}", free_port()), "enabled": false})),
        204,
    );
    a.ok("delete", listener, "/api/v1/listeners/extra", None, 204);
    {
        let v = a.ok(
            "post",
            "/api/v1/keys/{name}/generate",
            "/api/v1/keys/main/generate",
            Some(json!({"uid": "pkgpod api <api@example.invalid>"})),
            200,
        );
        assert_eq!(v["uid"], "pkgpod api <api@example.invalid>");
        // A key made elsewhere, imported armored.
        let other = pkgpod_deb::testutil::TestKey::new().unwrap();
        let key = "/api/v1/keys/{name}";
        let v = a.ok(
            "put",
            key,
            "/api/v1/keys/again",
            Some(json!({"secret_key": other.key.armored_secret().unwrap()})),
            200,
        );
        assert_eq!(v["name"], "again");
        assert_eq!(v["fingerprint"], other.fpr);
        a.ok(
            "post",
            "/api/v1/keys/{name}/default",
            "/api/v1/keys/main/default",
            None,
            204,
        );
        let v = a.ok("get", "/api/v1/keys", "/api/v1/keys", None, 200);
        assert_eq!(v.as_array().unwrap().len(), 2, "{v}");
        let v = a.ok(
            "get",
            "/api/v1/keys/{name}/public",
            "/api/v1/keys/main/public",
            None,
            200,
        );
        assert!(v.as_str().unwrap().contains("BEGIN PGP PUBLIC KEY"));
        let v = a.ok(
            "get",
            "/api/v1/repos/{repo}/key",
            "/api/v1/repos/web/key",
            None,
            200,
        );
        assert!(v.as_str().unwrap().contains("BEGIN PGP PUBLIC KEY"));
        a.ok("delete", key, "/api/v1/keys/again", None, 204);
    }
    let v = a.ok("get", "/api/v1/storages", "/api/v1/storages", None, 200);
    assert_eq!(v[0]["name"], "main", "{v}");
    let storage = "/api/v1/storages/{name}";
    let extra = s.dir.path().join("extra-storage");
    a.ok(
        "put",
        storage,
        "/api/v1/storages/extra",
        Some(json!({"path": extra.to_str().unwrap()})),
        204,
    );
    a.ok("delete", storage, "/api/v1/storages/extra", None, 204);

    // Jobs: a sync and an import of upstreams that are not there.
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/sync",
        "/api/v1/repos/mir/sync",
        None,
        202,
    );
    let sync = v["job"].as_i64().unwrap();
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/import",
        "/api/v1/repos/imp/import",
        Some(json!({"source": "http://127.0.0.1:9/", "dists": ["x"]})),
        202,
    );
    let import = v["job"].as_i64().unwrap();
    for id in [sync, import] {
        let t = Instant::now();
        loop {
            let v = a.ok(
                "get",
                "/api/v1/jobs/{id}",
                &format!("/api/v1/jobs/{id}"),
                None,
                200,
            );
            if v["state"] != "running" {
                assert_eq!(v["state"], "failed", "{v}");
                assert!(v["finished"].is_i64(), "{v}");
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(30), "job {id} still runs");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    // Its log from a byte on, and all of it as text.
    let v = a.ok(
        "get",
        "/api/v1/jobs/{id}",
        &format!("/api/v1/jobs/{sync}?from=0&max=100"),
        None,
        200,
    );
    assert_eq!(v["log_from"], 0, "{v}");
    let v = a.ok(
        "get",
        "/api/v1/jobs/{id}/log",
        &format!("/api/v1/jobs/{sync}/log"),
        None,
        200,
    );
    assert!(
        v.as_str()
            .is_some_and(|t| t.contains("sync of mir started")),
        "{v}"
    );
    let (st, v) = a.check(
        "post",
        "/api/v1/jobs/{id}/cancel",
        a.req("post", &format!("/api/v1/jobs/{sync}/cancel")),
    );
    assert_eq!(st, 409, "not running any more: {v}");
    let v = a.ok(
        "get",
        "/api/v1/repos/{repo}/jobs",
        "/api/v1/repos/mir/jobs",
        None,
        200,
    );
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    let v = a.ok("get", "/api/v1/jobs", "/api/v1/jobs", None, 200);
    assert_eq!(v.as_array().unwrap().len(), 2, "{v}");
    let v = a.ok(
        "post",
        "/api/v1/gc",
        "/api/v1/gc",
        Some(json!({"dry_run": true})),
        200,
    );
    assert_eq!(v["dry_run"], true);
    let v = a.ok("get", "/api/v1/audit", "/api/v1/audit", None, 200);
    assert!(v.as_array().unwrap().len() > 10, "{v}");

    // Errors are documented too.
    let v = a.ok("get", repo, "/api/v1/repos/nothing", None, 404);
    assert!(v["error"].as_str().unwrap().contains("nothing"), "{v}");
    let (st, _) = a.check("get", "/api/v1/users", a.anon("get", "/api/v1/users"));
    assert_eq!(st, 401);
    let v = a.ok(
        "post",
        "/api/v1/repos/{repo}/sync",
        "/api/v1/repos/web/sync",
        None,
        400,
    );
    assert!(v["error"].is_string(), "{v}");

    // Rejected before the handler: plain text.
    for (m, tmpl, path, body, want) in [
        (
            "delete",
            "/api/v1/tokens/{id}",
            "/api/v1/tokens/abc",
            None,
            400,
        ),
        (
            "get",
            "/api/v1/repos/{repo}/diff",
            "/api/v1/repos/web/diff",
            None,
            400,
        ),
        ("post", repos, repos, Some(json!({"name": "c"})), 422),
        (
            "post",
            repos,
            repos,
            Some(json!({"name": 1, "format": "deb"})),
            422,
        ),
    ] {
        let v = a.ok(m, tmpl, path, body, want);
        assert!(v.as_str().is_some_and(|t| !t.is_empty()), "{m} {path}: {v}");
    }
    let (st, v) = a.check(
        "post",
        repos,
        a.req("post", repos)
            .header("content-type", "application/json")
            .body("{"),
    );
    assert_eq!(st, 400, "{v}");
    let (st, v) = a.check("post", repos, a.req("post", repos).body("{}"));
    assert_eq!(st, 415, "{v}");

    a.ok("delete", repo, "/api/v1/repos/b", None, 204);
    a.ok("delete", repo, "/api/v1/repos/mir?remove_tree=1", None, 204);
    assert!(!mtree.exists());

    // Every route was called.
    if tools {
        let mut all = std::collections::BTreeSet::new();
        for (p, item) in doc["paths"].as_object().unwrap() {
            for m in item.as_object().unwrap().keys() {
                all.insert((m.clone(), p.clone()));
            }
        }
        let seen = a.seen.borrow();
        let missed: Vec<_> = all.difference(&seen).collect();
        assert!(missed.is_empty(), "not called: {missed:?}");
    }

    // And the checks catch what does not match.
    let schema = json!({"$ref": "#/components/schemas/Repo"});
    assert_eq!(validate(&doc, &schema, &web, ""), Ok(()));
    let mut bad = web.clone();
    bad.as_object_mut().unwrap().remove("name");
    assert!(validate(&doc, &schema, &bad, "").is_err(), "missing name");
    let mut bad = web.clone();
    bad["version"] = json!("one");
    assert!(
        validate(&doc, &schema, &bad, "").is_err(),
        "version not a number"
    );
    let mut bad = web.clone();
    bad["kind"] = json!("other");
    assert!(
        validate(&doc, &schema, &bad, "").is_err(),
        "kind not a kind"
    );
    let mut bad = web.clone();
    bad["role"] = json!("owner");
    assert!(
        validate(&doc, &schema, &bad, "").is_err(),
        "role not a role"
    );
    let list = json!({"type": "array", "items": schema});
    assert!(
        validate(&doc, &list, &json!([web, {}]), "").is_err(),
        "an item"
    );
    let reply = json!({"$ref": "#/components/schemas/PlanReply"});
    assert!(
        validate(&doc, &reply, &json!({"summary": "x"}), "").is_err(),
        "neither"
    );
    let job = json!({"$ref": "#/components/schemas/JobDetail"});
    let mut j = a.ok(
        "get",
        "/api/v1/jobs/{id}",
        &format!("/api/v1/jobs/{import}"),
        None,
        200,
    );
    j.as_object_mut().unwrap().remove("log");
    assert!(validate(&doc, &job, &j, "").is_err(), "allOf: no log");
}

/// Downloads: what counts, and that the counts outlive a restart.
#[test]
fn download_counts() {
    let mut s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "f",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "create", "other", "-f", "files"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "f,other", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // No pooled connections: the server restarts on the same port.
    let c = reqwest::blocking::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    for (repo, path) in [
        ("f", "tool/1.2/tool.tar.gz"),
        ("f", "docs/readme.txt"),
        ("other", "secret.txt"),
    ] {
        let r = c
            .put(s.url(&format!("/{repo}/{path}")))
            .basic_auth("token", Some(&tok))
            .body("0123456789")
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
    }
    let port = s.serve_port;
    let get = |path: &str, h: &[(&str, &str)]| {
        let mut b = c.get(format!("http://127.0.0.1:{port}{path}"));
        for (k, v) in h {
            b = b.header(*k, *v);
        }
        let r = b.send().unwrap();
        let st = r.status().as_u16();
        let etag = r
            .headers()
            .get("etag")
            .map(|v| v.to_str().unwrap().to_string());
        let _ = r.bytes();
        (st, etag)
    };
    let tool = "/f/tool/1.2/tool.tar.gz";
    let (st, etag) = get(tool, &[]);
    assert_eq!(st, 200);
    let etag = etag.unwrap();
    // Counted: whole files, a range from the start, a range whose
    // If-Range no longer holds (the whole file again).
    assert_eq!(get(tool, &[]).0, 200);
    assert_eq!(get(tool, &[("range", "bytes=0-3")]).0, 206);
    assert_eq!(
        get(tool, &[("range", "bytes=4-"), ("if-range", "\"other\"")]).0,
        200
    );
    // Not counted: HEAD, 304, a resumed range, listings, refusals.
    assert_eq!(c.head(s.url(tool)).send().unwrap().status(), 200);
    assert_eq!(get(tool, &[("if-none-match", &etag)]).0, 304);
    assert_eq!(get(tool, &[("range", "bytes=4-")]).0, 206);
    assert_eq!(get("/f/tool/1.2/", &[]).0, 200);
    assert_eq!(get("/other/secret.txt", &[]).0, 401);
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);

    let d = s.json(&["downloads", "f"]);
    assert_eq!(d["total"], 5, "{d}");
    assert_eq!(d["packages"][0]["name"], "tool.tar.gz", "{d}");
    assert_eq!(d["packages"][0]["version"], "1.2", "{d}");
    assert_eq!(d["packages"][0]["n"], 4, "{d}");
    assert_eq!(d["packages"][1]["name"], "readme.txt", "{d}");
    assert_eq!(d["daily"].as_array().unwrap().len(), 30);
    let one = s.json(&["downloads", "f", "--name", "readme.txt", "--days", "1"]);
    assert_eq!(one["total"], 1, "{one}");
    let out = s
        .cli(&["downloads", "f", "--name", "readme.txt", "--days", "1"])
        .unwrap();
    assert!(out.starts_with("1 download in 1 day\n"), "{out}");
    assert_eq!(s.json(&["downloads", "other"])["total"], 0);
    // Only who may read the repository sees its counts.
    let reader = s
        .cli(&["token", "create", "r", "--repos", "other"])
        .unwrap()
        .trim()
        .to_string();
    let base = s.api.clone();
    let api = |path: &str, t: &str| {
        c.get(format!("{base}{path}"))
            .bearer_auth(t)
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(api("/api/v1/repos/other/downloads", &reader), 200);
    assert!(api("/api/v1/repos/f/downloads?days=0", &reader) == 400);
    assert_eq!(api("/api/v1/settings", &reader), 403);

    // Counted a moment ago and not read yet: written when the server
    // stops.
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);
    Command::new("kill")
        .arg(s.child.id().to_string())
        .status()
        .unwrap();
    let _ = s.child.wait();
    s.restart();
    let d = s.json(&["downloads", "f"]);
    assert_eq!(d["total"], 6, "{d}");

    // Kept 0 days: nothing counted.
    let out = s.cli(&["settings", "--downloads-days", "0"]).unwrap();
    assert!(out.contains("downloads_days = 0"), "{out}");
    assert!(s.cli(&["settings", "--downloads-days", "9999"]).is_err());
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);
    assert_eq!(s.json(&["downloads", "f"])["total"], 0);
    s.cli(&["settings", "--downloads-days", "365"]).unwrap();

    // A deleted repository's counts go with it.
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);
    assert_eq!(s.json(&["downloads", "f"])["total"], 1);
    s.cli(&["repo", "delete", "f", "-y"]).unwrap();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    assert_eq!(s.json(&["downloads", "f"])["total"], 0);
}

/// A repository's status, its badges (open when public, behind the
/// badge token when not) and /metrics.
#[test]
fn status_badges_and_metrics() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "pub",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "create", "priv", "-f", "files"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    for (repo, path) in [
        ("pub", "tool/1.2/tool.tar.gz"),
        ("pub", "tool/1.10/tool.tar.gz"),
        ("pub", "tool/1.10-rc1/tool.tar.gz"),
        ("priv", "secret/2.0/secret.bin"),
    ] {
        let r = c
            .put(s.url(&format!("/{repo}/{path}")))
            .basic_auth("token", Some(&tok))
            .body("x")
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
    }
    assert_eq!(
        c.get(s.url("/pub/tool/1.2/tool.tar.gz"))
            .send()
            .unwrap()
            .status(),
        200
    );

    // Status: the version, packages, downloads; a package's latest by
    // the format's order (1.10 after 1.10-rc1 after 1.2).
    let st = s.json(&["status", "pub", "--package", "tool.tar.gz"]);
    assert_eq!(st["version"]["seq"], 4, "{st}");
    assert_eq!(st["packages"], 3, "{st}");
    assert_eq!(st["downloads"], 1, "{st}");
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["sync"], Value::Null, "{st}");
    assert_eq!(st["package"]["latest"], "1.10", "{st}");
    assert_eq!(st["package"]["versions"], 3, "{st}");
    let out = s.cli(&["status", "pub"]).unwrap();
    assert!(out.contains("3 packages, 1 download in 30 days"), "{out}");
    let out = s
        .cli(&["status", "pub", "--package", "tool.tar.gz"])
        .unwrap();
    let dl = &st["package"]["downloads"];
    let dl = format!("{dl} download{}", if dl == 1 { "" } else { "s" });
    assert!(out.contains(&format!("3 versions, {dl}\n")), "{out}");

    // Badges of a public repository: anyone.
    let badge = |path: &str| {
        let r = c
            .get(s.url(&format!("/.well-known/pkgpod/badges/{path}")))
            .send()
            .unwrap();
        let st = r.status().as_u16();
        let ct = r
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        (st, ct, r.text().unwrap())
    };
    let (st, ct, svg) = badge("pub/version.svg?package=tool.tar.gz");
    assert_eq!(
        (st, ct.as_str()),
        (200, "image/svg+xml; charset=utf-8"),
        "{svg}"
    );
    assert!(svg.starts_with("<svg") && svg.contains(">1.10<"), "{svg}");
    assert!(badge("pub/status.svg").2.contains(">version 4<"));
    assert!(badge("pub/downloads.svg").2.contains(">1/month<"));
    assert!(badge("pub/packages.svg").2.contains(">3<"));
    // Asked again each time (a CDN in front keeps nothing), answered 304
    // while it is the same.
    let r = c
        .get(s.url("/.well-known/pkgpod/badges/pub/status.svg"))
        .send()
        .unwrap();
    assert_eq!(r.headers()["cache-control"], "no-cache");
    let etag = r.headers()["etag"].to_str().unwrap().to_string();
    let r = c
        .get(s.url("/.well-known/pkgpod/badges/pub/status.svg"))
        .header("if-none-match", &etag)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 304);
    let r = c
        .get(s.url("/.well-known/pkgpod/badges/pub/downloads.svg"))
        .header("if-none-match", &etag)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "another badge, another tag");
    // What is put in is escaped.
    let (_, _, svg) = badge("pub/packages.svg?label=%3Cscript%3Ex");
    assert!(
        svg.contains("&lt;script&gt;x") && !svg.contains("<script"),
        "{svg}"
    );
    assert_eq!(badge("pub/version.svg").0, 400);
    assert_eq!(badge("pub/nothing.svg").0, 404);

    // A private repository's: not there without its badge token, as if
    // it did not exist; nor with another token.
    let (st, _, none) = badge("nosuch/status.svg");
    assert_eq!(st, 404);
    let (st, _, body) = badge("priv/status.svg");
    assert_eq!((st, body.as_str()), (404, none.as_str()));
    assert_eq!(badge(&format!("priv/status.svg?token={tok}")).0, 404);
    assert!(s.json(&["badge", "priv"])["token"].is_null());
    let bt = s.json(&["badge", "priv", "--new"])["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _, svg) = badge(&format!("priv/version.svg?package=secret.bin&token={bt}"));
    assert_eq!(st, 200);
    assert!(svg.contains(">2.0<"), "{svg}");
    // The badge token opens nothing else.
    for (who, pw) in [("token", bt.as_str()), ("admin", bt.as_str())] {
        let r = c
            .get(s.url("/priv/secret/2.0/secret.bin"))
            .basic_auth(who, Some(pw))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 401, "{who}");
    }
    let r = c
        .get(format!("{}/api/v1/repos/priv/status", s.api))
        .bearer_auth(&bt)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // A new one: the old one stops working; removed: none works.
    let bt2 = s.json(&["badge", "priv", "--new"])["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(bt, bt2);
    assert_eq!(badge(&format!("priv/status.svg?token={bt}")).0, 404);
    assert_eq!(badge(&format!("priv/status.svg?token={bt2}")).0, 200);
    s.cli(&["badge", "priv", "--remove"]).unwrap();
    assert_eq!(badge(&format!("priv/status.svg?token={bt2}")).0, 404);
    // Only a repository admin manages it.
    let reader = s
        .cli(&["token", "create", "r", "--repos", "priv"])
        .unwrap()
        .trim()
        .to_string();
    let r = c
        .post(format!("{}/api/v1/repos/priv/badge-token", s.api))
        .bearer_auth(&reader)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // /metrics: the repositories the caller may read.
    let metrics = |t: Option<&str>| {
        let mut b = c.get(format!("{}/metrics", s.api));
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        let r = b.send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert!(
            r.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/plain; version=0.0.4")
        );
        r.text().unwrap()
    };
    let anon = metrics(None);
    assert!(
        anon.contains("pkgpod_repository_packages{repo=\"pub\"} 3"),
        "{anon}"
    );
    assert!(
        anon.contains("pkgpod_downloads_total{repo=\"pub\"} 1"),
        "{anon}"
    );
    assert!(
        anon.contains("pkgpod_served_files_total{repo=\"pub\"} 1"),
        "{anon}"
    );
    assert!(!anon.contains("priv"), "{anon}");
    let all = metrics(Some(&tok));
    assert!(
        all.contains("pkgpod_repository_version{repo=\"priv\"} 2"),
        "{all}"
    );
    // As Prometheus reads it.
    let imgs = images_here(&["prom/prometheus:v3.5.0"]);
    if let Some(img) = imgs.first() {
        let dir = s.dir.path().join("prom");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("m.txt"), &all).unwrap();
        let (ok, out) = docker_sh_in(img, Some(&dir), "promtool check metrics < m.txt");
        assert!(ok, "{out}");
    }
}

/// Webhooks and trust rules from the console: several repositories
/// ticked on the Server page, or one made from a repository's page.
#[test]
fn webhooks_and_trust_for_some_repositories() {
    use std::sync::atomic::AtomicU16;
    let s = Server::start();
    for r in ["a", "b", "c"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    let (url, got) = receiver(std::sync::Arc::new(AtomicU16::new(200)));
    let (c, sid, csrf) = console_session(&s, "ops", "ops-password");
    let post = |path: &str, form: &[(&str, &str)]| {
        let r = c
            .post(format!("{}{path}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap();
        let refreshed = r.headers().contains_key("hx-refresh");
        (refreshed, r.text().unwrap())
    };
    let page = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let two = format!("{url}/two");
    let (ok, t) = post(
        "/c/webhooks",
        &[
            ("name", "two"),
            ("url", &two),
            ("events", "version"),
            ("repos", "a"),
            ("repos", "b"),
        ],
    );
    assert!(ok, "{t}");
    // Nothing ticked is not every repository.
    let (ok, t) = post(
        "/c/webhooks",
        &[("name", "none"), ("url", &two), ("events", "version")],
    );
    assert!(!ok && t.contains("tick the repositories"), "{t}");
    let every = format!("{url}/every");
    let (ok, _) = post(
        "/c/webhooks",
        &[
            ("name", "every"),
            ("url", &every),
            ("events", "version"),
            ("repos", "*"),
        ],
    );
    assert!(ok);
    let hooks = s.json(&["webhook", "list"]);
    let repos = |n: &str| {
        hooks
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["name"] == n)
            .unwrap()["repos"]
            .clone()
    };
    assert_eq!(repos("two"), json!(["a", "b"]));
    assert_eq!(repos("every"), json!([]));
    // What happens to a and b is sent; c's is not.
    let f = s.dir.path().join("x.txt");
    std::fs::write(&f, "x").unwrap();
    for r in ["c", "a", "b"] {
        s.cli(&["upload", r, f.to_str().unwrap()]).unwrap();
    }
    let t0 = Instant::now();
    loop {
        // Each uploaded to (version 2). Whether its making (version 1),
        // before the hooks were, is sent depends on whether the worker
        // looked in between.
        let n = |p: &str| {
            got.lock()
                .unwrap()
                .iter()
                .filter(|g| g.0 == p && g.2.contains("\"version\":2"))
                .count()
        };
        if n("/every") >= 3 && n("/two") >= 2 {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "{:?}",
            got.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let to_two: Vec<String> = got
        .lock()
        .unwrap()
        .iter()
        .filter(|g| g.0 == "/two")
        .map(|g| {
            serde_json::from_str::<Value>(&g.2).unwrap()["repo"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let mut seen = to_two.clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen, ["a", "b"], "{to_two:?}");
    // The Server page fills the form from a name, ticks included.
    let pubs = page("/admin/server/publishing");
    assert!(
        pubs.contains(r#"data-for="hook-name" data-value="two""#)
            && pubs.contains("&#34;repos&#34;:[&#34;a&#34;,&#34;b&#34;]"),
        "{pubs}"
    );
    // A repository's page lists what is sent for it, and makes one for it
    // alone, new only.
    let set = page("/r/a/settings");
    assert!(
        set.contains("<legend>Repository</legend>") && !set.contains("Who has access"),
        "{set}"
    );
    let sa = page("/r/a/access");
    assert!(
        sa.contains("<b>two</b>") && sa.contains("<b>every</b>"),
        "{sa}"
    );
    let sc = page("/r/c/access");
    assert!(
        !sc.contains("<b>two</b>") && sc.contains("<b>every</b>"),
        "{sc}"
    );
    let (ok, t) = post(
        "/c/webhooks",
        &[
            ("name", "two"),
            ("url", &two),
            ("events", "version"),
            ("repos", "c"),
            ("new", "1"),
        ],
    );
    assert!(!ok && t.contains("there is a webhook"), "{t}");
    assert_eq!(repos("two"), json!(["a", "b"]));
    let (ok, _) = post(
        "/c/webhooks",
        &[
            ("name", "c-only"),
            ("url", &two),
            ("events", "label"),
            ("repos", "c"),
            ("new", "1"),
        ],
    );
    assert!(ok);
    assert!(page("/r/c/access").contains("<b>c-only</b>"));
    // Trust rules: ticked repositories; none is refused.
    s.cli_in(&["user", "add", "ci", "--password-stdin"], "ci-password-1")
        .unwrap();
    let (ok, t) = post(
        "/c/trust",
        &[
            ("name", "pub"),
            ("github", "o/r"),
            ("user", "ci"),
            ("repos", "a"),
            ("repos", "b"),
            ("minutes", "15"),
        ],
    );
    assert!(ok, "{t}");
    let (ok, t) = post(
        "/c/trust",
        &[
            ("name", "none"),
            ("github", "o/r"),
            ("user", "ci"),
            ("minutes", "15"),
        ],
    );
    assert!(!ok && t.contains("tick the repositories"), "{t}");
    let rules = s.json(&["trust", "list"]);
    assert_eq!(rules[0]["repos"], json!(["a", "b"]), "{rules}");
    assert!(page("/r/b/access").contains("<b>pub</b>"));
    assert!(!page("/r/c/access").contains("<b>pub</b>"));
    // A repository deleted: lists that name it are kept, and save again.
    s.cli(&["repo", "delete", "b", "-y"]).unwrap();
    s.cli(&[
        "webhook", "add", "two", &two, "--events", "version", "--repos", "a,b",
    ])
    .unwrap();
    let (ok, t) = post(
        "/c/trust",
        &[
            ("name", "pub"),
            ("github", "o/r"),
            ("user", "ci"),
            ("repos", "a"),
            ("repos", "b"),
            ("minutes", "15"),
        ],
    );
    assert!(ok, "{t}");
    let e = s
        .cli(&[
            "webhook", "add", "two", &two, "--events", "version", "--repos", "a,zz",
        ])
        .unwrap_err();
    assert!(e.contains("no repository"), "{e}");
}

/// Outgoing webhooks: what they send, signed; failures tried again.
#[test]
fn webhooks_send_what_happens() {
    use std::sync::atomic::{AtomicU16, Ordering};
    let s = Server::start();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "m",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:1/x/",
    ])
    .unwrap();
    let status = std::sync::Arc::new(AtomicU16::new(200));
    let (url, got) = receiver(status.clone());
    let add = |args: &[&str], secret: &str| {
        let mut a = vec!["webhook", "add"];
        a.extend_from_slice(args);
        if secret.is_empty() {
            s.cli(&a).unwrap()
        } else {
            a.push("--secret-stdin");
            s.cli_in(&a, secret).unwrap()
        }
    };
    let out = add(
        &[
            "all",
            &format!("{url}/all"),
            "--events",
            "version,label,job",
        ],
        "s3cret",
    );
    assert!(out.contains("(with a secret)"), "{out}");
    add(
        &[
            "fails",
            &format!("{url}/fails"),
            "--events",
            "job-failed",
            "--repos",
            "m",
        ],
        "",
    );
    add(
        &[
            "gh",
            &format!("{url}/repos/o/r/dispatches"),
            "--kind",
            "github",
            "--events",
            "version",
            "--repos",
            "f",
        ],
        "ghtoken",
    );
    add(
        &[
            "chat",
            &format!("{url}/slack"),
            "--kind",
            "slack",
            "--events",
            "job-failed",
        ],
        "",
    );
    let e = s
        .cli(&["webhook", "add", "bad", "ftp://x", "--events", "version"])
        .unwrap_err();
    assert!(e.contains("http(s)"), "{e}");
    let e = s
        .cli(&["webhook", "add", "bad", "http://x", "--events", "nothing"])
        .unwrap_err();
    assert!(e.contains("event \"nothing\""), "{e}");

    // Waits for a delivery to `path` carrying `what`.
    let wait = |path: &str, what: &str| {
        let t = Instant::now();
        loop {
            if let Some(x) = got
                .lock()
                .unwrap()
                .iter()
                .find(|(p, _, b)| p == path && b.contains(what))
            {
                return x.clone();
            }
            assert!(
                t.elapsed() < Duration::from_secs(15),
                "no {what} to {path}: {:?}",
                got.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let header = |h: &[(String, String)], k: &str| {
        h.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    s.cli(&["webhook", "ping", "all"]).unwrap();
    let (_, h, _) = wait("/all", "\"ping\"");
    assert_eq!(header(&h, "x-pkgpod-event"), "ping");

    // A new version: signed JSON, and a repository_dispatch.
    let file = s.dir.path().join("a.txt");
    std::fs::write(&file, "a").unwrap();
    s.cli(&["upload", "f", file.to_str().unwrap()]).unwrap();
    let (_, h, body) = wait("/all", "a.txt");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (v["repo"].as_str(), v["event"].as_str()),
        (Some("f"), Some("version"))
    );
    assert!(v["summary"].as_str().unwrap().contains("a.txt"), "{v}");
    let mac = pkgpod_server::ops::webhooks::hmac_sha256(b"s3cret", body.as_bytes());
    let hexmac: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        header(&h, "x-pkgpod-signature-256"),
        format!("sha256={hexmac}")
    );
    let (_, h, body) = wait("/repos/o/r/dispatches", "a.txt");
    assert!(body.contains("\"event_type\":\"pkgpod-version\""), "{body}");
    assert_eq!(header(&h, "authorization"), "Bearer ghtoken");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["client_payload"]["repo"], "f", "{v}");
    // A label.
    s.cli(&["label", "f", "rel-1"]).unwrap();
    wait("/all", "\"rel-1\"");
    // A sync that fails: to job, job-failed and chat hooks.
    let _ = s.cli(&["sync", "m", "--wait"]);
    let (_, _, body) = wait("/fails", "\"failed\"");
    assert!(body.contains("\"repo\":\"m\""), "{body}");
    wait("/all", "\"failed\"");
    let (_, _, body) = wait("/slack", "m: sync failed");
    assert!(body.starts_with("{\"text\":"), "{body}");

    // A receiver that fails: kept pending with its answer, then sent again.
    status.store(500, Ordering::Relaxed);
    let before = got.lock().unwrap().len();
    s.cli(&["upload", "f", file.to_str().unwrap(), "-s", "path=b.txt"])
        .unwrap();
    let t = Instant::now();
    let failed = loop {
        let d = s.json(&["webhook", "deliveries", "all"]);
        if let Some(x) = d
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["attempts"] == json!(1) && x["state"] == "pending")
        {
            break x.clone();
        }
        assert!(t.elapsed() < Duration::from_secs(15), "{d}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(got.lock().unwrap().len() > before);
    assert_eq!(failed["status"], json!(500), "{failed}");
    assert!(
        failed["error"].as_str().unwrap().contains("answered 500"),
        "{failed}"
    );
    assert!(
        failed["next_try"].as_i64().unwrap() > pkgpod_base_now() + 30,
        "{failed}"
    );
    status.store(200, Ordering::Relaxed);
    s.cli(&["webhook", "retry", "all", &failed["id"].to_string()])
        .unwrap();
    let t = Instant::now();
    loop {
        let d = s.json(&["webhook", "deliveries", "all"]);
        let x = d
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == failed["id"])
            .unwrap()
            .clone();
        if x["state"] == "ok" {
            assert_eq!(x["attempts"], json!(2));
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(15), "{x}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let list = s.cli(&["webhook", "list"]).unwrap();
    assert!(
        list.contains("all") && list.contains("gh") && list.contains("version ok"),
        "{list}"
    );
    // Server admins only; a removed hook sends nothing more.
    s.cli_in(
        &["user", "add", "u", "--password-stdin"],
        "u-password-12345",
    )
    .unwrap();
    let r = reqwest::blocking::Client::new()
        .get(format!("{}/api/v1/webhooks", s.api))
        .basic_auth("u", Some("u-password-12345"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    s.cli(&["webhook", "remove", "gh"]).unwrap();
    assert!(!s.cli(&["webhook", "list"]).unwrap().contains("dispatches"));
}

/// What the server would otherwise ignore or take as it is: a misspelt
/// upload or operation parameter (left out, it widens what is done), a
/// password in a mirror's source or a proxy's upstream (settings are
/// shown to readers), a grace period that overflows.
#[test]
fn misspelt_parameters_and_secrets_in_addresses_are_refused() {
    let s = Server::start();
    s.cli(&["repo", "create", "t", "-f", "files"]).unwrap();
    let f = s.dir.path().join("f.txt");
    std::fs::write(&f, "x").unwrap();
    let f = f.to_str().unwrap();
    let e = s.cli(&["upload", "t", f, "-s", "pth=a/"]).unwrap_err();
    assert!(
        e.contains("no parameter \"pth\"") && e.contains("path, replace, link"),
        "{e}"
    );
    let e = s
        .cli(&["upload", "t", f, "-s", "path=a/", "-s", "replace=maybe"])
        .unwrap_err();
    assert!(e.contains("true or false"), "{e}");
    s.cli(&["upload", "t", f, "-s", "path=a/"]).unwrap();
    // The same over PUT.
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let put = |q: &str| {
        reqwest::blocking::Client::new()
            .put(s.url(&format!("/t/b/f.txt{q}")))
            .basic_auth("admin", Some(pw.trim()))
            .body("y")
            .send()
            .unwrap()
    };
    let r = put("?rplace=true");
    assert_eq!(r.status().as_u16(), 400);
    let body = r.text().unwrap();
    assert!(body.contains("rplace"), "{body}");
    assert_eq!(put("?replace=true").status().as_u16(), 201);
    // mtime is an upload parameter too, from the CLI and over PUT.
    s.cli(&["upload", "t", f, "-s", "path=m/", "-s", "mtime=1700000000"])
        .unwrap();
    let c = reqwest::blocking::Client::new();
    let r = c
        .put(s.url("/t/p/f.txt?mtime=1600000000"))
        .basic_auth("admin", Some(pw.trim()))
        .body("y")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    for (path, when) in [
        ("/t/m/f.txt", "Tue, 14 Nov 2023 22:13:20 GMT"),
        ("/t/p/f.txt", "Sun, 13 Sep 2020 12:26:40 GMT"),
    ] {
        let r = c
            .get(s.url(path))
            .basic_auth("admin", Some(pw.trim()))
            .send()
            .unwrap();
        assert_eq!(r.headers()["last-modified"], when, "{path}");
    }
    // But not one after what an HTTP date can say: the file could not
    // be served.
    let e = s
        .cli(&[
            "upload",
            "t",
            f,
            "-s",
            "path=y/",
            "-s",
            "mtime=253402300800",
        ])
        .unwrap_err();
    assert!(e.contains("9999"), "{e}");
    let r = c
        .put(s.url("/t/y/f.txt?mtime=9223372036854775807"))
        .basic_auth("admin", Some(pw.trim()))
        .body("y")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    s.cli(&[
        "upload",
        "t",
        f,
        "-s",
        "path=y/",
        "-s",
        "mtime=253402300799",
    ])
    .unwrap();
    let r = c
        .get(s.url("/t/y/f.txt"))
        .basic_auth("admin", Some(pw.trim()))
        .send()
        .unwrap();
    assert_eq!(
        r.headers()["last-modified"],
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
    // Nor one that is not whole seconds, which is not taken as now:
    // the file's own time would be lost without a word.
    for m in ["abc", "1e3", "1700000000.5", "99999999999999999999"] {
        let e = s
            .cli(&[
                "upload",
                "t",
                f,
                "-s",
                "path=z/",
                "-s",
                &format!("mtime={m}"),
            ])
            .unwrap_err();
        assert!(e.contains("z/f.txt: mtime"), "{m}: {e}");
    }
    let r = c
        .put(s.url("/t/z/f.txt?mtime=1.5"))
        .basic_auth("admin", Some(pw.trim()))
        .body("y")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let body = r.text().unwrap();
    assert!(body.contains("z/f.txt: mtime"), "{body}");
    // Empty is now.
    s.cli(&["upload", "t", f, "-s", "path=z/", "-s", "mtime="])
        .unwrap();
    // And operations.
    let e = s
        .cli(&["op", "t", "move", "from=a", "too=c", "-y"])
        .unwrap_err();
    assert!(e.contains("no parameter \"too\""), "{e}");
    for (kind, setting, address) in [
        ("mirror", "source", "https://u:secret@files.example.org/"),
        ("mirror", "source", "http:///u:secret@files.example.org/"),
        ("mirror", "source", "https://u:a/secret@files.example.org/"),
        ("mirror", "source", "http:///u:12#secret@files.example.org/"),
        ("proxy", "upstream", "https://u:secret@files.example.org/"),
        ("proxy", "upstream", "http:///u:secret@files.example.org/"),
        ("proxy", "upstream", "http:/u:secret@files.example.org/"),
        ("proxy", "upstream", "https://u:a/secret@files.example.org/"),
    ] {
        let e = s
            .cli(&[
                "repo",
                "create",
                kind,
                "-f",
                "files",
                "-k",
                kind,
                "-s",
                &format!("{setting}={address}"),
            ])
            .unwrap_err();
        assert!(
            e.contains("no user or password") && !e.contains("secret"),
            "{e}"
        );
    }
    // A registry named by its host, with a :// further on.
    let e = s
        .cli(&[
            "repo",
            "create",
            "proxy",
            "-f",
            "oci",
            "-k",
            "proxy",
            "-s",
            "upstream=u:secret@ghcr.io/x://y",
        ])
        .unwrap_err();
    assert!(
        e.contains("no user or password") && !e.contains("secret"),
        "{e}"
    );
    // Whatever the source's scheme, also in a deb mirror, which checks
    // no more of its source (a file:/// one is a server admin's).
    for (format, address) in [
        ("deb", "rsync://u:secret@files.example.org/m/"),
        ("deb", "rsync://u:a/secret@files.example.org/m/"),
        ("deb", "ftp://u:secret@files.example.org/x/"),
        ("deb", "sftp://u:secret@files.example.org/"),
        ("deb", "u:secret@files.example.org::m"),
        ("deb", "//u:secret@files.example.org/x/"),
        ("rpm", "u:secret@files.example.org::m"),
        ("files", "rsync://u%3Asecret@files.example.org/m/"),
    ] {
        let e = s
            .cli(&[
                "repo",
                "create",
                "mirror",
                "-f",
                format,
                "-k",
                "mirror",
                "-s",
                &format!("source={address}"),
            ])
            .unwrap_err();
        assert!(
            e.contains("no user or password") && !e.contains("secret"),
            "{address}: {e}"
        );
    }
    // A user name alone is no secret to rsync, which takes the password
    // from elsewhere.
    for (name, format, address) in [
        ("dm", "deb", "rsync://u@files.example.org/m/"),
        ("fm", "files", "u@files.example.org::m/a@b/"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "mirror",
            "-s",
            &format!("source={address}"),
        ])
        .unwrap();
    }
    // An upstream is not one of our addresses, where '@label' picks a
    // version: its path may have an @ segment (npm scopes, a directory
    // named @latest), and what is under it is fetched.
    s.cli(&[
        "repo",
        "create",
        "up",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["upload", "up", f, "-s", "path=d/@x/"]).unwrap();
    for (name, format, upstream) in [
        ("fp", "files", s.url("/up/d/@x/")),
        ("np", "npm", "https://files.example.org/@scope/".to_string()),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={upstream}"),
        ])
        .unwrap();
    }
    let r = c
        .get(s.url("/fp/f.txt"))
        .basic_auth("admin", Some(pw.trim()))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "x");
    let e = s
        .cli(&["repo", "set", "fp", "urls=https://files.example.org/@x/"])
        .unwrap_err();
    assert!(e.contains("'@...'"), "{e}");
    let e = s
        .cli(&["gc", "--grace-hours", "3000000000000000"])
        .unwrap_err();
    assert!(e.contains("at most"), "{e}");
}
