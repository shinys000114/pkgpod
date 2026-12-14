// SPDX-License-Identifier: AGPL-3.0-only

//! The API: its OpenAPI description, status, badges and metrics, download
//! counts, settings and inputs it refuses, webhooks.

use std::process::Command;
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{build_deb, have};
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// What fetches from elsewhere may reach (`upstream_allow`) and the
/// proxy they go through (`egress_proxy`) are server settings. A new
/// server has neither, a test server the loopback allowed. A server
/// admin sets them, shown in their normal form as they are fetched by;
/// a call with a value refused changes nothing and names no password;
/// others may not set them; they are kept over a restart; "" clears
/// them.
#[test]
fn egress_settings_are_server_admins_and_kept() {
    let egress = |s: &Server| {
        let v = s.json(&["settings", "show"]);
        (v["upstream_allow"].clone(), v["egress_proxy"].clone())
    };
    let new = Server::start_without_allow();
    assert_eq!(egress(&new), (json!([]), Value::Null));
    drop(new);
    let mut s = Server::start();
    assert_eq!(egress(&s), (json!(["127.0.0.1", "::1"]), Value::Null));

    let set = [
        "settings",
        "set",
        "--upstream-allow",
        "10.20.0.0/16, Mirror.LAN., *.corp.example",
        "--egress-proxy",
        "HTTP://Proxy.LAN:3128",
    ];
    let out = s.cli(&set).unwrap();
    let shown = out.contains("upstream_allow = mirror.lan, *.corp.example, 10.20.0.0/16\n")
        && out.contains("egress_proxy = http://proxy.lan:3128/\n");
    assert!(shown, "{out}");
    let want = (
        json!(["mirror.lan", "*.corp.example", "10.20.0.0/16"]),
        json!("http://proxy.lan:3128/"),
    );
    assert_eq!(egress(&s), want);
    let rows = audited_rows(&s, "", "settings");
    let audited = rows.contains(&"upstream_allow=mirror.lan, *.corp.example, 10.20.0.0/16".into())
        && rows.contains(&"egress_proxy=http://proxy.lan:3128/".into());
    assert!(audited, "{rows:?}");

    for (flag, bad) in [
        ("--upstream-allow", "10.0.0.1/8"),
        ("--upstream-allow", "http://mirror.lan/"),
        ("--egress-proxy", "socks5://proxy.lan:1080"),
        ("--egress-proxy", "http://proxy.lan:3128/path/"),
        ("--egress-proxy", "http://user:secret@proxy.lan:3128"),
    ] {
        let e = s
            .cli(&["settings", "set", "--jobs-days", "5", flag, bad])
            .unwrap_err();
        let named = e.contains(&flag[2..].replace('-', "_"));
        assert!(named && !e.contains("secret"), "{bad}: {e}");
    }
    assert_eq!(egress(&s), want);
    assert_ne!(s.json(&["settings", "show"])["jobs_days"], 5);

    add_users(&s, &["ann"]);
    let ann = As::User("ann", "ann-password");
    let body = json!({"upstream_allow": ["0.0.0.0/0"], "egress_proxy": ""});
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/settings", ann, body);
    assert_eq!(st, 403, "{v}");

    s.restart();
    assert_eq!(egress(&s), want);
    let out = s
        .cli(&[
            "settings",
            "set",
            "--upstream-allow",
            "",
            "--egress-proxy",
            "",
        ])
        .unwrap();
    let cleared = out.contains("upstream_allow = \n") && out.contains("egress_proxy = \n");
    assert!(cleared, "{out}");
    assert_eq!(egress(&s), (json!([]), Value::Null));
}

/// What would break something is refused, or done whole: a signing key
/// replaced or deleted while repositories use it, settings changed in
/// part, a listener on an address in use. A change taken back, or one
/// that changes nothing, is not audited; lists say when they were cut;
/// jobs page back; a proxy forgets what its old upstream gave.
#[test]
fn changes_that_would_break_something() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let get_as = |p: &str| call(&s, Method::GET, p, admin, Value::Null);

    // Taken back (its republish failed: no key to sign with), or with
    // nothing changed: not audited.
    s.mkrepo("unsigned -s sign=false");
    s.cli(&["op", "unsigned", "dist-set", "name=x", "-y"])
        .unwrap();
    assert!(s.cli(&["repo", "set", "unsigned", "sign=true"]).is_err());
    for _ in 0..2 {
        s.cli(&["repo", "set", "unsigned", "description=D"])
            .unwrap();
    }
    let a = audited_rows(&s, "unsigned", "repo settings");
    assert_eq!(a.len(), 1, "{a:?}");
    assert!(a[0].contains("description"), "{a:?}");

    // A key is not replaced by a key of the same name unless asked; one
    // whose secret key file is gone is imported again.
    let fpr = |name: &str| {
        let keys = s.json(&["key", "list"]);
        let key = keys.as_array().unwrap().iter().find(|k| k["name"] == name);
        key.map(|k| k["fingerprint"].as_str().unwrap().to_string())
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
    s.cli(&["key", "import", "main", file, "--replace", "-y"])
        .unwrap();
    assert_eq!(fpr("main").as_deref(), Some(other.fpr.as_str()));
    std::fs::remove_file(s.dir.path().join("data/keys/main.asc")).unwrap();
    s.cli(&["key", "import", "main", file]).unwrap();
    let uid = "C <c@example.invalid>";
    s.cli(&["key", "generate", "main", uid, "--replace", "-y"])
        .unwrap();
    assert_ne!(fpr("main").as_deref(), Some(other.fpr.as_str()));

    // A key a repository names, or the default a signing repository
    // relies on, is deleted only when forced.
    s.cli(&["key", "generate", "second", "S <s@example.invalid>"])
        .unwrap();
    s.mkrepo("named -s key=second");
    let e = s.cli(&["key", "delete", "second"]).unwrap_err();
    let refused = e.starts_with("exit status: 3") && e.contains("named");
    assert!(refused, "{e}");
    s.cli(&["key", "delete", "second", "--force", "-y"])
        .unwrap();
    s.mkrepo("signs");
    let e = s.cli(&["key", "delete", "main"]).unwrap_err();
    let named = e.contains("signs") && !e.contains("unsigned") && !e.contains("named");
    assert!(named, "{e}");
    assert!(fpr("main").is_some());

    // Settings change whole, or not at all.
    let both = [
        "settings",
        "set",
        "--downloads-days",
        "5",
        "--syncs-per-storage",
        "100",
    ];
    let e = s.cli(&both).unwrap_err();
    assert!(e.contains("syncs_per_storage"), "{e}");
    assert_eq!(s.json(&["settings", "show"])["downloads_days"], 365);

    // An address in use: the management listener's, another listener's;
    // a listener set again where it is, as it is; a host name, as the
    // addresses binding it take.
    let listener = |name: &str, addr: &str| s.cli(&["listener", "set", name, addr]);
    let mport = s.api.rsplit(':').next().unwrap().to_string();
    let e = listener("extra", &format!("127.0.0.1:{mport}")).unwrap_err();
    assert!(e.starts_with("exit status: 3"), "{e}");
    let here = format!("127.0.0.1:{}", s.serve_port);
    listener("default", &here).unwrap();
    let named = format!("localhost:{}", free_port());
    listener("named", &named).unwrap();
    for (addr, said) in [
        (here.clone(), "default"),
        (format!("localhost:{mport}"), "management listener"),
        (format!("localhost:{}", s.serve_port), "default"),
        (named.replace("localhost", "0.0.0.0"), "named"),
    ] {
        let e = listener("extra", &addr).unwrap_err();
        assert!(e.contains(said), "{addr}: {e}");
    }
    s.cli(&["listener", "delete", "named", "-y"]).unwrap();

    // Lists cut at their limit say so.
    s.mkrepo("many --format files");
    for n in ["one", "two", "three"] {
        s.upload_text("many", &format!("lib/{n}.txt"), n);
    }
    for (path, n, more) in [
        ("/api/v1/repos/many/packages?limit=2", 2, true),
        ("/api/v1/repos/many/packages?limit=3", 3, false),
        ("/api/v1/search?q=.txt&limit=2", 2, true),
    ] {
        let (st, v, h) = get_as(path);
        let got = (st, v.as_array().map(Vec::len));
        assert_eq!(got, (200, Some(n)), "{path}: {v}");
        let said = h.get("x-pkgpod-more").map(|v| v.to_str().unwrap());
        assert_eq!(said, more.then_some("true"), "{path}");
    }
    for (args, more) in [
        (&["repo", "packages", "many", "--limit", "2"][..], true),
        (&["search", ".txt", "--limit", "2"], true),
        (&["search", ".txt"], false),
    ] {
        let out = s.cli(args).unwrap();
        assert_eq!(out.contains("more"), more, "{args:?}: {out}");
    }

    // Jobs: paged back, by a state and kind that are checked.
    s.mkrepo("mir -k mirror -s source=http://127.0.0.1:9/ -s dists=x");
    for _ in 0..2 {
        assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    }
    let ids = |v: &Value| -> Vec<i64> {
        let jobs = v.as_array().unwrap().iter();
        jobs.map(|j| j["id"].as_i64().unwrap()).collect()
    };
    let all = ids(&s.json(&["job", "list", "mir"]));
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
    assert_eq!(
        ids(&s.json(&["job", "list", "mir", "-n", "1"])),
        vec![all[0]]
    );
    let before = all[0].to_string();
    assert_eq!(
        ids(&s.json(&["job", "list", "--before", &before])),
        vec![all[1]]
    );

    // A proxy whose upstream changes forgets what the old one gave.
    for (r, text) in [("up1", "one"), ("up2", "two")] {
        s.mkrepo(&format!("{r} --format files -s visibility=public"));
        for name in ["a.txt", "b.txt"] {
            s.upload_text(r, name, text);
        }
    }
    let up1 = s.url("/up1/");
    s.mkrepo(&format!(
        "p --format files -k proxy -s upstream={up1} -s visibility=public"
    ));
    assert_eq!(get(&s.url("/p/a.txt"), None).1, "one");
    assert_eq!(get(&s.url("/p/b.txt"), None).1, "one");
    let (_, v, _) = get_as("/api/v1/repos/p/cache?limit=1");
    assert_eq!(v["rows"].as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v["more"], true, "{v}");
    let up2 = format!("upstream={}", s.url("/up2/"));
    s.cli(&["repo", "set", "p", &up2]).unwrap();
    assert_eq!(get(&s.url("/p/a.txt"), None).1, "two");
}

/// What would mean nothing is refused rather than read as something
/// else: a token that expires in no days (it never expired), one for a
/// repository there is not, a log of no lines (it gave one), a negative
/// number in a settings form.
#[test]
fn inputs_that_mean_nothing_are_refused() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    s.mkrepo("pub --format files -s visibility=public");
    s.mkrepo("priv --format files");
    s.cli_in(
        &["user", "create", "eve", "--password-stdin"],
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
        .cli(&["token", "create", "x", "--expires", "0d"])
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
    let tokens = s.json(&["token", "list", "--all"]);
    let names: Vec<&Value> = tokens
        .as_array()
        .unwrap()
        .iter()
        .map(|t| &t["name"])
        .collect();
    assert!(!names.contains(&&json!("x")), "{names:?}");
    // No lines of the log.
    let (st, v, _) = call(&s, Method::GET, "/api/v1/logs?limit=0", admin, Value::Null);
    assert_eq!(st, 400, "{v}");
    assert!(s.cli(&["job", "log", "-n", "0"]).is_err());
    assert!(
        s.cli(&["job", "log", "-n", "1", "--level", "trace"])
            .is_ok()
    );
    // The console's number fields take no negative number.
    let page = Browser::admin(&s, "ad", "ad-password-1").page("/r/pub/settings");
    let at = page
        .find("name=\"keep_versions\"")
        .unwrap_or_else(|| panic!("{page}"));
    let start = page[..at].rfind("<input").unwrap();
    let field = &page[start..at + page[at..].find('>').unwrap()];
    assert!(field.contains("type=\"number\" min=\"0\""), "{field}");
}

/// A settings change that republishes answers with the version it made.
#[test]
fn a_settings_change_answers_with_its_version() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    // A Release field: published, so the change is a version.
    s.mkrepo("d -s sign=false");
    s.cli(&["op", "d", "dist-set", "name=x", "-y"]).unwrap();
    let version = || {
        let v = call(&s, Method::GET, "/api/v1/repos/d", admin, Value::Null).1;
        v["version"].as_i64().unwrap()
    };
    let before = version();
    let origin = json!({"settings": {"origin": "Us"}});
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/d", admin, origin);
    assert_eq!(st, 200, "{v}");
    let after = version();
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
        let m = Method::from_bytes(m.to_uppercase().as_bytes()).unwrap();
        self.c.request(m, format!("{}{path}", self.s.api))
    }

    /// The documented path template that `path` is of: of those it
    /// matches, the one with the most fixed segments.
    fn template(&self, path: &str) -> String {
        let segs: Vec<&str> = path.split('/').collect();
        let fixed = |t: &str| t.split('/').filter(|x| !x.starts_with('{')).count();
        let matching: Vec<&String> = self.doc["paths"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|t| {
                let ts: Vec<&str> = t.split('/').collect();
                let same = |(t, s): (&&str, &&str)| t.starts_with('{') || t == s;
                ts.len() == segs.len() && ts.iter().zip(&segs).all(same)
            })
            .collect();
        let most = matching.iter().map(|t| fixed(t)).max();
        let best: Vec<_> = matching.iter().filter(|t| Some(fixed(t)) == most).collect();
        assert_eq!(best.len(), 1, "{path} is documented once: {matching:?}");
        best[0].to_string()
    }

    /// Sends `r`; checks the reply against what the document says for
    /// its method, path and status.
    fn check(&self, r: reqwest::blocking::RequestBuilder) -> (u16, Value) {
        let r = r.build().unwrap();
        let m = r.method().as_str().to_lowercase();
        let tmpl = self.template(r.url().path());
        let r = self.c.execute(r).unwrap();
        let st = r.status().as_u16();
        let ct = r.headers().get("content-type");
        let ct = ct
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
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
        self.seen.borrow_mut().insert((m.clone(), tmpl));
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
    fn ok(&self, m: &str, path: &str, body: Option<Value>, want: u16) -> Value {
        let send = |path: &str| {
            let mut r = self.req(m, path);
            if let Some(b) = &body {
                r = r.json(b);
            }
            self.check(r)
        };
        let (mut st, mut v) = send(path);
        // Lane d (P10b): a call that destroys is asked first (its 428
        // checked against the document too); the same call with its id
        // does it.
        if want != 428
            && let Some(id) = confirm_id(st, &v)
        {
            (st, v) = send(&with_confirm(path, &id));
        }
        assert_eq!(st, want, "{m} {path}: {v}");
        v
    }

    /// A GET as admin, answered 200.
    fn get(&self, path: &str) -> Value {
        self.ok("get", path, None, 200)
    }
}

#[test]
fn openapi_describes_what_the_api_sends() {
    let s = Server::start();
    let c = reqwest::blocking::Client::new();
    let doc: Value = c
        .get(format!("{}/api/v1/openapi.json", s.api))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    let admin = admin_password(&s);
    let a = Checked {
        s: &s,
        doc: doc.clone(),
        c,
        admin,
        seen: Default::default(),
    };
    let tools = have("dpkg-deb") && have("gpg");
    let len = |v: &Value| v.as_array().unwrap().len();

    let (st, _) = a.check(a.anon("get", "/api/v1/openapi.json"));
    assert_eq!(st, 200);
    let (st, v) = a.check(a.anon("get", "/api/v1/status"));
    assert_eq!((st, &v["user"]), (200, &Value::Null));
    assert_eq!(a.get("/api/v1/status")["user"], "admin");
    assert!(len(&a.get("/api/v1/formats")) > 0);
    // Lane s (P11a): presets, and the settings described.
    assert!(len(&a.get("/api/v1/presets")) > 10);
    assert!(len(&a.get("/api/v1/settings/schema")) > 10);

    // Repositories.
    let repos = "/api/v1/repos";
    for body in [
        json!({"name": "web", "format": "deb", "settings": {"sign": false}}),
        json!({"name": "b", "format": "deb", "kind": "hosted", "storage": null,
               "settings": {"sign": false}}),
        json!({"name": "imp", "format": "deb", "settings": {"sign": false}}),
        json!({"name": "mir", "format": "deb", "kind": "mirror",
               "settings": {"source": "http://127.0.0.1:9/", "dists": ["x"]}}),
    ] {
        let v = a.ok("post", repos, Some(body.clone()), 201);
        assert_eq!(v["name"], body["name"]);
    }
    assert_eq!(len(&a.get(repos)), 4);
    let web = a.get("/api/v1/repos/web");
    let description = json!({"settings": {"description": "web packages"}});
    let v = a.ok("patch", "/api/v1/repos/web", Some(description), 200);
    assert_eq!(v["settings"]["description"], "web packages");

    // Plans: kept, shown, applied; or applied at once.
    let noble = json!({"name": "noble", "components": ["main"]});
    let v = a.ok("post", "/api/v1/repos/web/ops/dist-set", Some(noble), 200);
    let id = v["plan"].as_str().expect("a kept plan").to_string();
    assert!(v["total_changes"].as_u64().unwrap() > 0, "{v}");
    let v = a.get(&format!("/api/v1/plans/{id}"));
    assert!(len(&v["changes"]) > 0, "{v}");
    let v = a.ok("post", &format!("/api/v1/plans/{id}/apply"), None, 200);
    assert!(v["version"].is_i64(), "{v}");
    let jammy = json!({"name": "jammy"});
    let v = a.ok(
        "post",
        "/api/v1/repos/web/ops/dist-set?apply=1",
        Some(jammy),
        200,
    );
    assert_eq!(v["applied"], true);

    // Uploads, raw and as a form.
    if have("dpkg-deb") {
        let debs = s.dir.path().join("debs");
        std::fs::create_dir_all(&debs).unwrap();
        let one = build_deb(&debs, "hello-api", "1.0", "all", "xz", "");
        let at = "/api/v1/repos/web/upload?filename=hello-api_1.0_all.deb&dists=noble";
        let r = a.req("post", at);
        let r = r.header("content-type", "application/octet-stream");
        let (st, v) = a.check(r.body(std::fs::read(&one).unwrap()));
        assert_eq!(st, 200, "{v}");
        assert_eq!(len(&v), 1);
        let two = build_deb(&debs, "hello-api", "2.0", "all", "xz", "");
        let form = reqwest::blocking::multipart::Form::new()
            .text("dists", "noble")
            .file("file", &two)
            .unwrap();
        let r = a.req("post", "/api/v1/repos/web/upload").multipart(form);
        let (st, v) = a.check(r);
        assert_eq!(st, 200, "{v}");
        assert!(v[0]["version"].is_i64(), "{v}");
    }

    // Versions, diffs, trees, packages.
    let v = a.get("/api/v1/repos/web/versions");
    let vs = v.as_array().unwrap();
    assert!(vs.len() >= 2, "{v}");
    let oldest = vs.last().unwrap()["seq"].as_i64().unwrap();
    let v = a.get(&format!("/api/v1/repos/web/versions/{oldest}"));
    assert_eq!(v["seq"], oldest);
    let v = a.get(&format!("/api/v1/repos/web/diff?from={oldest}"));
    assert!(len(&v["changes"]) > 0, "{v}");
    let v = a.get(&format!("/api/v1/repos/web/diff?from={oldest}&by=package"));
    if have("dpkg-deb") {
        assert_eq!(v["packages"][0]["package"], "hello-api", "{v}");
    }
    let by = format!("/api/v1/repos/web/diff?from={oldest}&by=size");
    assert_eq!(a.ok("get", &by, None, 400)["field"], "by");
    let v = a.get("/api/v1/repos/web/lineage");
    assert_eq!(v["versions"][0]["current"], true, "{v}");
    let v = a.get("/api/v1/repos/web/tree?path=");
    assert!(len(&v["entries"]) > 0, "{v}");
    let top = v["entries"][0]["name"].as_str().unwrap().to_string();
    let v = a.get("/api/v1/repos/web/tree?served=1");
    assert!(len(&v["entries"]) > 0, "{v}");
    if have("dpkg-deb") {
        // Down to the files, with their metadata; every kind of entry.
        let mut dirs = vec![String::new()];
        let mut kinds = std::collections::BTreeSet::new();
        let mut file = None;
        while let Some(path) = dirs.pop() {
            let v = a.get(&format!("/api/v1/repos/web/tree?path={path}"));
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
    let v = a.get("/api/v1/repos/mir/tree");
    assert_eq!(len(&v["entries"]), 2, "{v}");
    assert!(v["entries"][1]["mtime"].is_i64(), "{v}");
    let packages = a.get("/api/v1/repos/web/packages?q=hello&limit=10");
    let found = a.get("/api/v1/search?q=hello&repo=web");
    // Which packages hold a file (the mirror's tree has no dist).
    let held = a.get("/api/v1/contents?path=/usr/share/hello-api/*&arch=amd64");
    if have("dpkg-deb") {
        assert_eq!(held["results"][0]["package"], "hello-api", "{held}");
    }
    let d = a.get("/api/v1/repos/web/downloads?days=7&name=hello");
    assert_eq!(len(&d["daily"]), 7, "{d}");
    let st = a.get("/api/v1/repos/web/status?package=hello");
    assert_eq!(st["repo"], "web", "{st}");
    let bt = "/api/v1/repos/web/badge-token";
    assert!(a.get(bt)["token"].is_null());
    assert!(a.ok("post", bt, None, 200)["token"].is_string());
    a.ok("delete", bt, None, 204);
    // A version's state, and a redacted file.
    if have("dpkg-deb") {
        let st = "/api/v1/repos/web/states";
        let hide = json!({"name": "hello-api", "version": "1.0", "state": "hidden"});
        assert_eq!(a.ok("put", st, Some(hide), 200)["changed"], true);
        assert_eq!(len(&a.get(st)), 1);
        let back = json!({"name": "hello-api", "version": "1.0", "state": "available"});
        a.ok("put", st, Some(back), 200);
        let deb = s.dir.path().join("debs/hello-api_1.0_all-xz.deb");
        let sha = pkgpod_deb::hash::hash_bytes(&std::fs::read(deb).unwrap()).sha256;
        let rd = "/api/v1/repos/web/redactions";
        let v = a.ok(
            "post",
            rd,
            Some(json!({"sha256": sha, "reason": "a test"})),
            200,
        );
        assert_eq!(v["new"], true, "{v}");
        assert_eq!(len(&a.get(rd)), 1);
        let (st, _) = a.check(a.req("get", &format!("{rd}/{sha}/file")));
        assert_eq!(st, 200);
        a.ok("delete", &format!("{rd}/{sha}"), None, 204);
    }
    // A package name claimed for a hosted registry.
    let js = json!({"name": "js", "format": "npm"});
    a.ok("post", repos, Some(js), 201);
    let claim = "/api/v1/repos/js/names/claim";
    let v = a.ok("post", claim, Some(json!({"name": "hello-api"})), 200);
    assert_eq!(v, json!({"name": "hello-api", "changed": true}));
    // Released: it has no version of it.
    let v = a.ok("delete", "/api/v1/repos/js/names/hello-api", None, 200);
    assert_eq!(v, json!({"name": "hello-api", "released": true}));
    // Lane u (P9d): a package named "claim", at the path of a claim.
    a.ok("post", claim, Some(json!({"name": "claim"})), 200);
    let v = a.ok("delete", claim, None, 200);
    assert_eq!(v, json!({"name": "claim", "released": true}));
    let cl = a.ok("post", "/api/v1/repos/web/cleanup", None, 200);
    assert_eq!(cl["notes"][0], "no cleanup rules are set", "{cl}");
    // A plan kept, with its id: every field it has is described.
    let mut sent: Vec<&str> = cl.as_object().unwrap().keys().map(String::as_str).collect();
    sent.sort_unstable();
    let fields = [
        "base",
        "changes",
        "notes",
        "plan",
        "removals",
        "repo",
        "summary",
        "total_changes",
        "warnings",
    ];
    assert_eq!(sent, fields, "{cl}");
    // Applied at once: what was done, as described.
    let done = a.ok("post", "/api/v1/repos/web/cleanup?apply=1", None, 200);
    assert_eq!(done["applied"], true, "{done}");
    let all = a.ok("post", "/api/v1/cleanup", None, 200);
    let what: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["repo"].as_str().unwrap())
        .collect();
    assert_eq!(what[..2], ["(job logs)", "(audit log)"], "{all}");
    s.mkrepo("gp --format go -k proxy -s upstream=http://127.0.0.1:9/");
    assert_eq!(a.get("/api/v1/repos/gp/cache")["rows"], json!([]));
    let x = json!({"paths": ["x"]});
    let p = a.ok("post", "/api/v1/repos/gp/cache/pin", Some(x), 200);
    assert_eq!(p["changed"], 0, "{p}");
    let list = json!({"paths": ["example.com/x/@v/list"]});
    let p = a.ok("post", "/api/v1/repos/gp/cache/prefetch", Some(list), 200);
    assert!(p[0]["state"].as_str().unwrap().starts_with("failed"), "{p}");
    // An upstream secret: set, listed without its value, removed.
    let secrets = "/api/v1/repos/gp/secrets";
    let basic = json!({"kind": "basic", "user": "acme", "secret": "hello-pass"});
    let v = a.ok("put", secrets, Some(basic), 200);
    let said = (&v["origin"], &v["kind"], &v["used"]);
    assert_eq!(
        said,
        (&json!("http://127.0.0.1:9"), &json!("basic"), &json!(true))
    );
    let v = a.get(secrets);
    assert_eq!(len(&v), 1);
    assert!(!v.to_string().contains("hello-pass"), "{v}");
    a.ok(
        "delete",
        &format!("{secrets}?origin=http://127.0.0.1:9/"),
        None,
        204,
    );
    assert_eq!(a.get("/api/v1/settings")["downloads_days"], 365);
    let days = json!({"downloads_days": 400});
    let st = a.ok("patch", "/api/v1/settings", Some(days), 200);
    assert_eq!(st["downloads_days"], 400, "{st}");
    let proxy = json!({"egress_proxy": "http://proxy.lan:3128"});
    let st = a.ok("patch", "/api/v1/settings", Some(proxy), 200);
    assert_eq!(st["egress_proxy"], "http://proxy.lan:3128/", "{st}");
    let none = json!({"egress_proxy": ""});
    a.ok("patch", "/api/v1/settings", Some(none), 200);
    if have("dpkg-deb") {
        assert!(len(&packages) > 0 && len(&found) > 0, "{packages} {found}");
    }

    // More plans.
    let paths = json!({"paths": [top]});
    let v = a.ok("post", "/api/v1/repos/web/remove", Some(paths), 200);
    assert!(v["plan"].is_string(), "{v}");
    let version = json!({"version": oldest.to_string()});
    let v = a.ok("post", "/api/v1/repos/web/rollback", Some(version), 200);
    assert!(v["plan"].is_string(), "{v}");
    let noble = json!({"name": "noble"});
    a.ok(
        "post",
        "/api/v1/repos/b/ops/dist-set?apply=yes",
        Some(noble),
        200,
    );
    let from = json!({"from": "web", "paths": [top]});
    let v = a.ok("post", "/api/v1/repos/b/promote", Some(from), 200);
    assert!(v["plan"].is_string(), "{v}");
    // Publishing the same again makes no version.
    let v = a.ok("post", "/api/v1/repos/web/republish", None, 200);
    assert_eq!(v, json!({"version": null}));
    let label = json!({"name": "stable", "note": "for the API test"});
    let v = a.ok("post", "/api/v1/repos/web/labels", Some(label), 200);
    assert_eq!(v["labels"], json!(["stable"]));
    // A hotfix on it, from paths of a repository's version: a plan.
    let from = json!({"from": "web", "paths": [top]});
    let at = "/api/v1/repos/web/hotfix?on=stable&as=stable-fix";
    let v = a.ok("post", at, Some(from), 200);
    assert!(v["plan"].is_string(), "{v}");
    let stable = "/api/v1/repos/web/labels/stable";
    let v = a.ok("patch", stable, Some(json!({"protected": true})), 200);
    assert_eq!(v["protected"], true, "{v}");
    let v = a.get("/api/v1/repos/web/labels");
    assert_eq!(
        (&v[0]["name"], &v[0]["protected"]),
        (&json!("stable"), &json!(true))
    );
    a.ok("delete", stable, None, 409);
    a.ok("patch", stable, Some(json!({"protected": false})), 200);
    a.ok("delete", stable, None, 204);

    // People and rights.
    let dev = json!({"name": "dev", "password": "dev-password-1"});
    assert_eq!(
        a.ok("post", "/api/v1/users", Some(dev), 201)["admin"],
        false
    );
    let unchanged = json!({"disabled": false, "admin": null});
    let v = a.ok("patch", "/api/v1/users/dev", Some(unchanged), 200);
    assert_eq!(v["name"], "dev");
    let v = a.ok("delete", "/api/v1/users/dev/locks", None, 200);
    assert_eq!((&v["user"], &v["unlocked"]), (&json!("dev"), &json!(0)));
    assert_eq!(len(&a.get("/api/v1/users")), 2);
    let v = a.get("/api/v1/me");
    assert_eq!(
        (&v["user"]["name"], &v["token"]),
        (&json!("admin"), &json!(false))
    );
    let as_dev = |m: &str, path: &str| a.anon(m, path).basic_auth("dev", Some("dev-password-1"));
    let (st, v) = a.check(as_dev("get", "/api/v1/me"));
    assert_eq!((st, &v["user"]["name"]), (200, &json!("dev")));
    let new = json!({"old": "dev-password-1", "new": "dev-password-2"});
    let (st, _) = a.check(as_dev("post", "/api/v1/me/password").json(&new));
    assert_eq!(st, 204);
    a.ok("post", "/api/v1/teams", Some(json!({"name": "devs"})), 201);
    a.ok("put", "/api/v1/teams/devs/members/dev", None, 204);
    a.ok("put", "/api/v1/teams/devs/admins/dev", None, 204);
    let v = a.get("/api/v1/teams");
    let devs = json!({"name": "devs", "members": ["dev"], "admins": ["dev"]});
    assert_eq!(v, json!([devs]));
    a.ok("delete", "/api/v1/teams/devs/admins/dev", None, 204);
    let grants = "/api/v1/repos/web/grants";
    let read = json!({"subject": "team:devs", "role": "read"});
    a.ok("put", grants, Some(read), 204);
    assert_eq!(len(&a.get(grants)), 1);
    let v = a.get("/api/v1/teams/devs");
    let said = (&v["admins"], &v["grants"]);
    let reach = json!([{"repo": "web", "role": "read"}]);
    assert_eq!(said, (&json!([]), &reach), "{v}");
    a.ok("delete", "/api/v1/repos/web/grants/team:devs", None, 204);
    let tokens = "/api/v1/tokens";
    let ci = json!({"name": "ci", "repos": ["web"], "role": "write", "expires_days": 30});
    let v = a.ok("post", tokens, Some(ci), 201);
    let tid = v["info"]["id"].as_i64().unwrap();
    assert!(v["info"]["expires"].is_i64(), "{v}");
    let bearer = v["token"].as_str().unwrap();
    let (st, v) = a.check(a.anon("get", "/api/v1/me").bearer_auth(bearer));
    assert_eq!((st, &v["token"]), (200, &json!(true)));
    // The CLI's login made one too.
    assert_eq!(len(&a.get(tokens)), 2);
    let v = a.get("/api/v1/tokens?all=1");
    let ci = v.as_array().unwrap().iter().find(|t| t["id"] == tid);
    assert!(ci.expect("the new token")["used"].is_i64(), "{v}");
    a.ok("delete", &format!("/api/v1/tokens/{tid}"), None, 204);
    // Lane s (P11a): a token deletes itself.
    let v = a.ok("post", tokens, Some(json!({"name": "gone"})), 201);
    let gone = v["token"].as_str().unwrap();
    let (st, v) = a.check(a.anon("get", "/api/v1/me").bearer_auth(gone));
    assert_eq!(
        (st, &v["kind"], &v["name"]),
        (200, &json!("user"), &json!("gone"))
    );
    let (st, _) = a.check(a.anon("delete", "/api/v1/me/token").bearer_auth(gone));
    assert_eq!(st, 204);
    // Trusted publishing: a rule, a CI's token exchanged by it, the rule
    // removed.
    let (issuer, iss) = fake_issuer(json!({}));
    let rule = json!({"name": "ci", "issuer": issuer, "claims": {"repository": "org/app"},
                      "user": "dev", "repos": ["web"]});
    // Made without an audience: refused while the server has no
    // console_url, then it takes the console_url as it is.
    let (st, v) = a.check(a.req("post", "/api/v1/trust").json(&rule));
    assert_eq!((st, &v["field"]), (400, &json!("audience")), "{v}");
    let console_url = |u: &str| json!({ "console_url": u });
    let aud = "https://pkg.example.org";
    a.ok("patch", "/api/v1/settings", Some(console_url(aud)), 200);
    let v = a.ok("post", "/api/v1/trust", Some(rule), 201);
    a.ok("patch", "/api/v1/settings", Some(console_url("")), 200);
    let said = (&v["minutes"], &v["audience"]);
    assert_eq!(said, (&json!(15), &json!(aud)));
    assert_eq!(len(&a.get("/api/v1/trust")), 1);
    let claims = json!({"aud": aud, "repository": "org/app", "jti": "o"});
    let exchange = json!({"token": iss.token(claims)});
    let (st, v) = a.check(a.anon("post", "/api/v1/oidc/token").json(&exchange));
    assert_eq!((st, &v["user"]), (200, &json!("dev")), "{v}");
    // A login token for a password (P10a).
    let login = json!({"user": "admin", "password": a.admin, "name": "cli acme"});
    let (st, v) = a.check(a.anon("post", "/api/v1/login").json(&login));
    assert_eq!((st, &v["info"]["kind"]), (201, &json!("login")), "{v}");
    a.ok("delete", "/api/v1/trust/ci", None, 204);
    let v = a.get("/api/v1/cli");
    assert!(v["sha256"].as_str().is_some_and(|h| h.len() == 64), "{v}");
    // A host's page: set, listed, removed.
    let page = json!({"title": "Packages", "header": "# Hello"});
    let v = a.ok("put", "/api/v1/hosts/pkg.example.org", Some(page), 200);
    let said = (&v["host"], &v["footer"]);
    assert_eq!(said, (&json!("pkg.example.org"), &json!("")));
    let schedule = json!({"settings": {"schedule": "0 */6 * * *"}});
    a.ok("patch", "/api/v1/repos/mir", Some(schedule), 200);
    let v = a.get("/api/v1/logs?level=info&limit=5");
    assert!(len(&v["entries"]) <= 5, "{v}");
    let v = a.get("/api/v1/schedules");
    let m = &v["mirrors"][0];
    assert_eq!(
        (&m["repo"], &m["schedule"]),
        (&json!("mir"), &json!("0 */6 * * *"))
    );
    assert_eq!(len(&v["planned"]), 4, "{v}");
    let v = a.get("/api/v1/hosts");
    let titled = v
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["page"]["title"] == "Packages");
    assert!(titled, "{v}");
    a.ok("delete", "/api/v1/hosts/pkg.example.org", None, 204);
    // Webhooks: one to nowhere, pinged, its delivery sent again, removed.
    let hook = json!({"name": "w", "url": "http://127.0.0.1:1/", "events": ["version"],
                      "secret": "k"});
    let v = a.ok("post", "/api/v1/webhooks", Some(hook), 201);
    let said = (&v["has_secret"], &v["kind"]);
    assert_eq!(said, (&json!(true), &json!("json")));
    a.get("/api/v1/webhooks");
    let v = a.ok("post", "/api/v1/webhooks/w/ping", None, 202);
    let did = v["delivery"].as_i64().unwrap();
    let v = a.get("/api/v1/webhooks/w/deliveries");
    assert_eq!(v[0]["id"], json!(did), "{v}");
    let retry = format!("/api/v1/webhooks/w/deliveries/{did}/retry");
    a.ok("post", &retry, None, 202);
    for gone in [
        "/api/v1/webhooks/w",
        "/api/v1/teams/devs/members/dev",
        "/api/v1/teams/devs",
        "/api/v1/users/dev",
    ] {
        a.ok("delete", gone, None, 204);
    }

    // The server.
    assert_eq!(a.get("/api/v1/listeners")[0]["running"], true);
    let addr = format!("127.0.0.1:{}", free_port());
    let off = json!({"addr": addr, "enabled": false});
    a.ok("put", "/api/v1/listeners/extra", Some(off), 204);
    a.ok("delete", "/api/v1/listeners/extra", None, 204);
    let uid = json!({"uid": "pkgpod api <api@example.invalid>"});
    let v = a.ok("post", "/api/v1/keys/main/generate", Some(uid), 200);
    assert_eq!(v["uid"], "pkgpod api <api@example.invalid>");
    // A key made elsewhere, imported armored.
    let other = pkgpod_deb::testutil::TestKey::new().unwrap();
    let secret = json!({"secret_key": other.key.armored_secret().unwrap()});
    let v = a.ok("put", "/api/v1/keys/again", Some(secret), 200);
    assert_eq!(v["name"], "again");
    assert_eq!(v["fingerprint"], other.fpr);
    a.ok("post", "/api/v1/keys/main/default", None, 204);
    assert_eq!(len(&a.get("/api/v1/keys")), 2);
    for public in ["/api/v1/keys/main/public", "/api/v1/repos/web/key"] {
        let v = a.get(public);
        let armored = v.as_str().unwrap().contains("BEGIN PGP PUBLIC KEY");
        assert!(armored, "{public}: {v}");
    }
    // A rotation of main to again, taken back before again goes.
    let to = json!({"to": "again", "days": 7});
    let v = a.ok("post", "/api/v1/keys/main/rotate", Some(to), 200);
    assert_eq!(v["rotation"]["to"], "again", "{v}");
    a.ok("delete", "/api/v1/keys/main/rotate", None, 204);
    // Lane p (P12a): one ended now, the next key in its place.
    let to = json!({"to": "main", "days": 7});
    a.ok("post", "/api/v1/keys/again/rotate", Some(to), 200);
    let v = a.ok("post", "/api/v1/keys/again/rotate/end", None, 200);
    assert_eq!(v["name"], "main", "{v}");
    a.ok("delete", "/api/v1/keys/again", None, 204);
    assert_eq!(a.get("/api/v1/storages")[0]["name"], "main");
    let extra = s.dir.path().join("extra-storage");
    let path = json!({"path": extra.to_str().unwrap()});
    a.ok("put", "/api/v1/storages/extra", Some(path), 204);
    let adopted = a.ok("post", "/api/v1/storages/extra/adopt", None, 200);
    assert_eq!(adopted["replaced"], json!(null), "{adopted}");
    a.ok("delete", "/api/v1/storages/extra", None, 204);

    // Jobs: a sync and an import of upstreams that are not there.
    let sync = a.ok("post", "/api/v1/repos/mir/sync", None, 202)["job"]
        .as_i64()
        .unwrap();
    let source = json!({"source": "http://127.0.0.1:9/", "dists": ["x"]});
    let import = a.ok("post", "/api/v1/repos/imp/import", Some(source), 202)["job"]
        .as_i64()
        .unwrap();
    for id in [sync, import] {
        let t = Instant::now();
        loop {
            let v = a.get(&format!("/api/v1/jobs/{id}"));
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
    let v = a.get(&format!("/api/v1/jobs/{sync}?from=0&max=100"));
    assert_eq!(v["log_from"], 0, "{v}");
    let v = a.get(&format!("/api/v1/jobs/{sync}/log"));
    let started = v
        .as_str()
        .is_some_and(|t| t.contains("sync of mir started"));
    assert!(started, "{v}");
    let cancel = format!("/api/v1/jobs/{sync}/cancel");
    a.ok("post", &cancel, None, 409);
    assert_eq!(len(&a.get("/api/v1/repos/mir/jobs")), 1);
    assert_eq!(len(&a.get("/api/v1/jobs")), 2);
    // A scan for secrets, which finds none there.
    let scan = a.ok("post", "/api/v1/repos/web/scan", None, 202)["job"]
        .as_i64()
        .unwrap();
    let t = Instant::now();
    let v = loop {
        let v = a.get(&format!("/api/v1/jobs/{scan}"));
        if v["state"] != "running" {
            break v;
        }
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "job {scan} still runs"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(
        (&v["state"], &v["kind"]),
        (&json!("ok"), &json!("scan")),
        "{v}"
    );
    assert_eq!(v["report"]["findings"], json!([]), "{v}");
    let v = a.ok("post", "/api/v1/gc", Some(json!({"dry_run": true})), 200);
    assert_eq!(v["dry_run"], true);
    // The server's own jobs: a full check; a backup, refused while no
    // backup directory is set.
    let v = a.ok("post", "/api/v1/check", None, 202);
    assert!(v["job"].is_i64(), "{v}");
    let v = a.ok("post", "/api/v1/backup", None, 400);
    assert!(v["error"].as_str().unwrap().contains("backup_dir"), "{v}");
    assert!(len(&a.get("/api/v1/audit")["rows"]) > 10);
    // Lane s (P11a): a repository's own rows, by the same filters.
    let v = a.get("/api/v1/repos/web/audit?kind=repo&limit=2");
    assert!(len(&v["rows"]) > 0 && v["rows"][0]["repo"] == "web", "{v}");
    let v = a.get("/api/v1/doctor");
    assert!(len(&v["items"]) > 10, "{v}");

    // Errors are documented too.
    let v = a.ok("get", "/api/v1/repos/nothing", None, 404);
    assert!(v["error"].as_str().unwrap().contains("nothing"), "{v}");
    assert_eq!(a.check(a.anon("get", "/api/v1/users")).0, 401);
    let v = a.ok("post", "/api/v1/repos/web/sync", None, 400);
    assert!(v["error"].is_string(), "{v}");

    // Rejected before the handler: the same envelope.
    for (m, path, body, want, code) in [
        ("delete", "/api/v1/tokens/abc", None, 400, "invalid_path"),
        ("get", "/api/v1/repos/web/diff", None, 400, "missing_field"),
        // (A repository's format may come from a preset, lane s
        // (P11a): a user's password is missing here.)
        (
            "post",
            "/api/v1/users",
            Some(json!({"name": "c"})),
            422,
            "missing_field",
        ),
        (
            "post",
            repos,
            Some(json!({"name": 1, "format": "deb"})),
            422,
            "invalid_value",
        ),
    ] {
        let v = a.ok(m, path, body, want);
        assert!(
            v["error"].as_str().is_some_and(|t| !t.is_empty()),
            "{m} {path}: {v}"
        );
        assert_eq!(v["code"], code, "{m} {path}: {v}");
    }
    let r = a
        .req("post", repos)
        .header("content-type", "application/json");
    let (st, v) = a.check(r.body("{"));
    assert_eq!((st, &v["code"]), (400, &json!("invalid_json")), "{v}");
    let (st, v) = a.check(a.req("post", repos).body("{}"));
    assert_eq!(
        (st, &v["code"]),
        (415, &json!("unsupported_media_type")),
        "{v}"
    );

    // A file's versions, as a files repository keeps them.
    let fh = json!({"name": "fh", "format": "files", "settings": {"file_history": ["m/=0"]}});
    a.ok("post", repos, Some(fh), 201);
    for body in ["one", "two"] {
        let r = a.req(
            "post",
            "/api/v1/repos/fh/upload?path=m/x.txt&name=x-20261201.txt",
        );
        let r = r.header("content-type", "application/octet-stream");
        let (st, v) = a.check(r.body(body));
        assert_eq!(st, 200, "{v}");
    }
    let v = a.get("/api/v1/repos/fh/history?path=m/x.txt");
    assert_eq!(len(&v["versions"]), 2, "{v}");
    assert_eq!(v["versions"][0]["current"], true, "{v}");
    // Where a file appeared, by its sha256.
    let two: String = {
        use sha2::Digest as _;
        let d = sha2::Sha256::digest(b"two");
        d.iter().map(|b| format!("{b:02x}")).collect()
    };
    let v = a.get(&format!("/api/v1/blobs/{two}"));
    assert_eq!(
        (&v["seen"][0]["repo"], &v["seen"][0]["path"]),
        (&json!("fh"), &json!("m/x.txt")),
        "{v}"
    );
    let v = a.ok(
        "delete",
        "/api/v1/repos/fh/history?path=m/x.txt&version=1",
        None,
        200,
    );
    assert_eq!(v["deleted"]["seq"], 1, "{v}");
    a.ok("delete", "/api/v1/repos/fh", None, 204);

    // A version as a tar; none of a mirror, which keeps no versions.
    let export = format!("/api/v1/repos/web/export?version={oldest}");
    let (st, _) = a.check(a.req("get", &export));
    assert_eq!(st, 200);
    a.ok("get", "/api/v1/repos/mir/export", None, 409);
    // Its signed state; none of a mirror that keeps no versions.
    let (st, v) = a.check(a.req("get", "/api/v1/repos/web/state"));
    assert_eq!(st, 200, "{v}");
    assert!(
        v.as_str().unwrap().contains("BEGIN PGP SIGNED MESSAGE"),
        "{v}"
    );
    a.ok("get", "/api/v1/repos/mir/state", None, 404);

    a.ok("delete", "/api/v1/repos/b", None, 204);
    a.ok("delete", "/api/v1/repos/mir?remove_tree=1", None, 204);
    assert!(!mtree.exists());

    // Lane g: hooks, and the uploads they hold for review (put by a
    // tree PUT, which the document does not describe).
    let code = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200));
    let (url, got) = receiver(code);
    let say = "echo '{\"result\":\"quarantine\"}'";
    let q = json!({"name": "q", "argv": ["/bin/sh", "-c", say]});
    a.ok("post", "/api/v1/hooks", Some(q), 201);
    // An HTTP hook downloads the files from the console_url.
    let base = json!({ "console_url": s.api });
    a.ok("patch", "/api/v1/settings", Some(base), 200);
    let hook = json!({"name": "web", "url": url, "secret": "hello"});
    let v = a.ok("post", "/api/v1/hooks", Some(hook), 201);
    assert_eq!(
        (&v["kind"], &v["has_secret"]),
        (&json!("http"), &json!(true))
    );
    assert!(v.get("secret").is_none(), "{v}");
    assert_eq!(len(&a.get("/api/v1/hooks")), 2);
    let v = a.ok(
        "patch",
        "/api/v1/hooks/web",
        Some(json!({"timeout_secs": 5})),
        200,
    );
    assert_eq!(v["timeout_secs"], 5, "{v}");
    let v = a.ok("post", "/api/v1/hooks/q/test", None, 200);
    assert_eq!(v["verdict"], "quarantine", "{v}");
    let gh = json!({"name": "gh", "format": "files",
                    "settings": {"hooks_before": ["q", "web"], "hooks_on_failure": "pass"}});
    a.ok("post", repos, Some(gh), 201);
    let put = |path: &str| -> i64 {
        let r = a.c.put(s.url(&format!("/gh/{path}")));
        let r = r.basic_auth("admin", Some(&a.admin)).body("hello\n");
        let r = r.send().unwrap();
        assert_eq!(r.status().as_u16(), 202);
        r.headers()["x-pkgpod-held"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    };
    let (one, two) = (put("a.txt"), put("b.txt"));
    assert_eq!(len(&a.get("/api/v1/repos/gh/held")), 2);
    let v = a.get(&format!("/api/v1/repos/gh/held/{one}"));
    assert_eq!(v["files"][0]["path"], "a.txt", "{v}");
    let file = format!("/api/v1/repos/gh/held/{one}/files/a.txt");
    assert_eq!(a.check(a.req("get", &file)), (200, json!("hello\n")));
    let input: Value = serde_json::from_str(&got.lock().unwrap()[0].2).unwrap();
    let at = input["files"][0]["url"].as_str().unwrap().to_string();
    assert_eq!(a.check(a.c.get(&at)), (200, json!("hello\n")));
    let v = a.ok(
        "post",
        &format!("/api/v1/repos/gh/held/{one}/release"),
        None,
        200,
    );
    assert!(v["version"].is_i64(), "{v}");
    let v = a.ok(
        "post",
        &format!("/api/v1/repos/gh/held/{two}/reject"),
        None,
        200,
    );
    assert_eq!(v["rejected"], two, "{v}");
    a.ok("delete", "/api/v1/hooks/q", None, 409);
    let off = json!({"settings": {"hooks_before": []}});
    a.ok("patch", "/api/v1/repos/gh", Some(off), 200);
    a.ok("delete", "/api/v1/hooks/q", None, 204);

    // Lane x (P9c): why a version is not served (claimed again: lane
    // b's names release above let it go).
    a.ok("post", claim, Some(json!({"name": "hello-api"})), 200);
    let v = a.get("/api/v1/repos/js/explain?name=hello-api&version=1.0.0");
    assert_eq!(v["about"][0]["kind"], "claimed", "{v}");
    assert_eq!(v["versions"][0]["reasons"][0]["kind"], "not_here", "{v}");
    // Lane x (P9c): a share link to a file.
    a.ok(
        "post",
        repos,
        Some(json!({"name": "sh", "format": "files"})),
        201,
    );
    let r = a.c.put(s.url("/sh/a.txt"));
    let r = r.basic_auth("admin", Some(&a.admin)).body("hello\n");
    assert_eq!(r.send().unwrap().status().as_u16(), 201);
    let link = json!({"path": "a.txt", "max_uses": 1, "note": "hello"});
    let v = a.ok("post", "/api/v1/repos/sh/share", Some(link), 201);
    assert!(v["token"].is_string(), "{v}");
    let listed = a.get("/api/v1/repos/sh/share");
    assert_eq!(listed[0]["path"], "a.txt", "{listed}");
    let gone = format!("/api/v1/repos/sh/share/{}", v["id"]);
    a.ok("delete", &gone, None, 204);
    // Lane x (P9c): a repository token.
    let rt = "/api/v1/repos/sh/tokens";
    let v = a.ok(
        "post",
        rt,
        Some(json!({"name": "ci", "expires_in": 3600})),
        201,
    );
    assert_eq!(v["info"]["repo"], "sh", "{v}");
    assert_eq!(len(&a.get(rt)), 1);
    a.ok("delete", &format!("{rt}/{}", v["info"]["id"]), None, 204);
    // Lane h (P9g): a hook's deliveries after publishing (none: no
    // repository names it in hooks_after).
    assert_eq!(len(&a.get("/api/v1/hooks/web/deliveries")), 0);
    // Lane h (P9h): so none of them is sent again.
    a.ok("post", "/api/v1/hooks/web/deliveries/1/retry", None, 404);
    // Lane b (P10b): a sign-in integration (console_url is set above)
    // and its group rules.
    let si = "/api/v1/signin";
    let corp = json!({"name": "corp", "kind": "oidc",
                      "config": {"client_id": "pkgpod", "issuer": "https://id.example.org"}});
    let v = a.ok("post", si, Some(corp), 201);
    assert_eq!(v["secret_set"], false, "{v}");
    assert_eq!(len(&a.get(si)), 1);
    a.get("/api/v1/signin/corp");
    let p = json!({"secret": "hello", "auto_signup": true});
    let v = a.ok("patch", "/api/v1/signin/corp", Some(p), 200);
    assert_eq!(v["secret_set"], true, "{v}");
    a.ok("post", "/api/v1/teams", Some(json!({"name": "sso"})), 201);
    let rules = json!([{"pattern": "acme:*", "team": "sso", "role": "admin"}]);
    a.ok("put", "/api/v1/signin/corp/groups", Some(rules), 200);
    assert_eq!(len(&a.get("/api/v1/signin/corp/groups")), 1);
    a.ok("delete", "/api/v1/signin/corp", None, 204);
    // Lane a (P10b): one's own two-step sign-in, from a console session.
    s.add_user("tess", &[]);
    let (_, sid, csrf) = console_login(&s, "tess", "tess-password");
    let own = |m: &str, p: &str| {
        a.anon(m, p)
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
    };
    let (st, v) = a.check(own("get", "/api/v1/me/two-step"));
    assert_eq!((st, &v["app"]), (200, &json!(false)), "{v}");
    let (st, v) = a.check(own("post", "/api/v1/me/totp"));
    assert_eq!(st, 201, "{v}");
    let phone = crate::twostep::Phone::of(v["secret"].as_str().unwrap());
    let code = json!({"code": phone.code()});
    let (st, v) = a.check(own("post", "/api/v1/me/totp/confirm").json(&code));
    assert_eq!((st, len(&v["recovery_codes"])), (200, 10), "{v}");
    let code = json!({"code": phone.code()});
    let (st, v) = a.check(own("post", "/api/v1/me/recovery-codes").json(&code));
    assert_eq!((st, len(&v["recovery_codes"])), (200, 10), "{v}");
    let code = json!({"code": phone.code()});
    let (st, v) = a.check(own("delete", "/api/v1/me/totp").json(&code));
    assert_eq!(st, 204, "{v}");
    // Security keys, with a key in software, for the console's address.
    let api = json!({"console_url": s.api});
    a.ok("patch", "/api/v1/settings", Some(api), 200);
    let (st, o) = a.check(own("post", "/api/v1/me/keys/options"));
    assert_eq!(st, 200, "{o}");
    let key = pkgpod_server::mfa::soft_key::SoftKey::new(1);
    let mut body = key.register(&o, &s.api);
    body["name"] = json!("Blue key");
    let (st, v) = a.check(own("post", "/api/v1/me/keys").json(&body));
    assert_eq!((st, &v["key"]["name"]), (201, &json!("Blue key")), "{v}");
    let k = format!("/api/v1/me/keys/{}", v["key"]["id"]);
    let named = json!({"name": "Red key"});
    let (st, v) = a.check(own("patch", &k).json(&named));
    assert_eq!((st, &v["name"]), (200, &json!("Red key")), "{v}");
    // Lane a (P10c): removed with a touch of the key.
    let (st, o) = a.check(own("post", "/api/v1/me/keys/challenge"));
    assert_eq!(st, 200, "{o}");
    let touch = json!({"key": key.assert(&o, &s.api)});
    let (st, _) = a.check(own("delete", &k).json(&touch));
    assert_eq!(st, 204);
    a.ok(
        "patch",
        "/api/v1/settings",
        Some(json!({"console_url": ""})),
        200,
    );
    // Lane a (P10b): sessions, a server admin's resets, the preview.
    let (st, v) = a.check(own("get", "/api/v1/me/sessions"));
    assert_eq!((st, &v[0]["current"]), (200, &json!(true)), "{v}");
    let (st, v) = a.check(own("delete", "/api/v1/me/sessions"));
    assert_eq!((st, &v["ended"]), (200, &json!(0)), "{v}");
    let (st, _) = a.check(own("delete", "/api/v1/me/sessions/0123456789abcdef"));
    assert_eq!(st, 404);
    let preview = "/api/v1/settings/two-factor-preview?value=admins";
    let (st, v) = a.check(a.req("get", preview));
    assert_eq!((st, &v["users"][0]), (200, &json!("admin")), "{v}");
    let (st, v) = a.check(a.req("delete", "/api/v1/users/tess/two-step"));
    assert_eq!((st, &v["app"]), (200, &json!(false)), "{v}");
    let (st, v) = a.check(a.req("delete", "/api/v1/users/tess/sessions"));
    assert_eq!((st, &v["ended"]), (200, &json!(1)), "{v}");
    // Lane b (P10b): linked accounts (the admin has none).
    assert_eq!(len(&a.get("/api/v1/me/identities")), 0);
    a.ok("delete", "/api/v1/me/identities/1", None, 404);
    assert_eq!(len(&a.get("/api/v1/users/admin/identities")), 0);
    a.ok("delete", "/api/v1/users/admin/identities/1", None, 404);
    // Lane c (P10b): a master token's token for a host, listed under
    // its master; one that may destroy.
    let ask = json!({"name": "fleet", "kind": "master"});
    let m = a.ok("post", "/api/v1/tokens", Some(ask), 201);
    let ask = json!({"host": "web1"});
    let host = a.anon("post", "/api/v1/tokens/host");
    let (st, v) = a.check(host.bearer_auth(m["token"].as_str().unwrap()).json(&ask));
    assert_eq!((st, &v["replaced"]), (201, &json!(false)), "{v}");
    let ask = json!({"name": "rm", "role": "admin", "destroy": true});
    let d = a.ok("post", "/api/v1/tokens", Some(ask), 201);
    assert_eq!(d["info"]["destroy"], true, "{d}");
    let listed = a.get("/api/v1/tokens");
    let hosts = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == m["info"]["id"]);
    assert_eq!(hosts.unwrap()["hosts"][0]["host"], "web1", "{listed}");
    // Lane c (P10b): a device's login, off, then asked and pending.
    let ask = json!({"name": "box"});
    let (st, _) = a.check(a.anon("post", "/api/v1/device").json(&ask));
    assert_eq!(st, 403);
    let on = json!({"device_login": true, "console_url": s.api});
    a.ok("patch", "/api/v1/settings", Some(on), 200);
    let (st, v) = a.check(a.anon("post", "/api/v1/device").json(&ask));
    assert_eq!(st, 200, "{v}");
    let poll = json!({"device_code": v["device_code"]});
    let (st, v) = a.check(a.anon("post", "/api/v1/device/token").json(&poll));
    assert_eq!(
        (st, &v["code"]),
        (400, &json!("authorization_pending")),
        "{v}"
    );
    let off = json!({"device_login": false, "console_url": ""});
    a.ok("patch", "/api/v1/settings", Some(off), 200);
    // Lane c (P10b): tokens' and people's care.
    let v = a.get("/api/v1/settings/token-idle-preview?days=30");
    assert!(v["tokens"].is_array(), "{v}");
    let v = a.get("/api/v1/access-review");
    let admins = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "admin");
    assert!(admins.count() > 0, "{v}");
    let v = a.get("/api/v1/access-review?repo=web");
    assert_eq!(v["repo"], "web", "{v}");
    s.add_user("leaving", &[]);
    let v = a.get("/api/v1/users/leaving/offboard");
    assert_eq!(
        (&v["disable"], &v["applied"]),
        (&json!(true), &json!(false)),
        "{v}"
    );
    let v = a.ok("post", "/api/v1/users/leaving/offboard", None, 200);
    assert_eq!(v["applied"], true, "{v}");
    // Lane d (P10b): what a repository holds, and its quota.
    let v = a.get("/api/v1/repos/sh/usage");
    assert_eq!(
        (&v["quota"], &v["measured"]),
        (&Value::Null, &Value::Null),
        "{v}"
    );
    let v = a.ok("post", "/api/v1/repos/sh/usage/measure", None, 200);
    assert_eq!((&v["bytes"], &v["level"]), (&json!(6), &Value::Null), "{v}");
    // Lane s (P11a): a repository's addresses checked (none here).
    let v = a.ok("post", "/api/v1/repos/sh/addresses/check", None, 200);
    assert_eq!((&v["repo"], &v["ok"]), (&json!("sh"), &json!(false)), "{v}");
    // Lane k (P12a): the server's logo, set and taken away.
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"/>";
    let r = a.req("put", "/api/v1/settings/logo");
    let (st, v) = a.check(r.header("content-type", "image/svg+xml").body(svg));
    assert_eq!((st, &v["logo"]["kind"]), (200, &json!("svg")), "{v}");
    let v = a.ok("delete", "/api/v1/settings/logo", None, 200);
    assert_eq!(v["logo"], Value::Null, "{v}");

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
    for (field, value, why) in [
        ("version", json!("one"), "version not a number"),
        ("kind", json!("other"), "kind not a kind"),
        ("role", json!("owner"), "role not a role"),
    ] {
        let mut bad = web.clone();
        bad[field] = value;
        assert!(validate(&doc, &schema, &bad, "").is_err(), "{why}");
    }
    let list = json!({"type": "array", "items": schema});
    let items = json!([web, {}]);
    assert!(validate(&doc, &list, &items, "").is_err(), "an item");
    let reply = json!({"$ref": "#/components/schemas/PlanReply"});
    let neither = json!({"summary": "x"});
    assert!(validate(&doc, &reply, &neither, "").is_err(), "neither");
    let job = json!({"$ref": "#/components/schemas/JobDetail"});
    let mut j = a.get(&format!("/api/v1/jobs/{import}"));
    j.as_object_mut().unwrap().remove("log");
    assert!(validate(&doc, &job, &j, "").is_err(), "allOf: no log");
}

/// Downloads: what counts, and that the counts outlive a restart.
#[test]
fn download_counts() {
    let mut s = Server::start();
    s.mkrepo("f --format files -s visibility=public");
    s.mkrepo("other --format files");
    let tok = s.mktoken("ci --repos f,other --write");
    for (repo, path) in [
        ("f", "tool/1.2/tool.tar.gz"),
        ("f", "docs/readme.txt"),
        ("other", "secret.txt"),
    ] {
        let at = s.url(&format!("/{repo}/{path}"));
        assert_eq!(put_with(&at, ("token", &tok), "0123456789").0, 201);
    }
    // No pooled connections: the server restarts on the same port.
    let c = reqwest::blocking::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let port = s.serve_port;
    let get = |path: &str, h: &[(&str, &str)]| {
        let mut b = c.get(format!("http://127.0.0.1:{port}{path}"));
        for (k, v) in h {
            b = b.header(*k, *v);
        }
        let r = b.send().unwrap();
        let st = r.status().as_u16();
        let etag = r.headers().get("etag");
        let etag = etag.map(|v| v.to_str().unwrap().to_string());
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
    let stale = [("range", "bytes=4-"), ("if-range", "\"other\"")];
    assert_eq!(get(tool, &stale).0, 200);
    // Not counted: HEAD, 304, a resumed range, listings, refusals.
    assert_eq!(c.head(s.url(tool)).send().unwrap().status(), 200);
    assert_eq!(get(tool, &[("if-none-match", &etag)]).0, 304);
    assert_eq!(get(tool, &[("range", "bytes=4-")]).0, 206);
    assert_eq!(get("/f/tool/1.2/", &[]).0, 200);
    assert_eq!(get("/other/secret.txt", &[]).0, 401);
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);

    let d = s.json(&["downloads", "f"]);
    assert_eq!(d["total"], 5, "{d}");
    let tool_row = &d["packages"][0];
    let row = (&tool_row["name"], &tool_row["version"], &tool_row["n"]);
    assert_eq!(
        row,
        (&json!("tool.tar.gz"), &json!("1.2"), &json!(4)),
        "{d}"
    );
    assert_eq!(d["packages"][1]["name"], "readme.txt", "{d}");
    assert_eq!(d["daily"].as_array().unwrap().len(), 30);
    let readme = ["downloads", "f", "--name", "readme.txt", "--days", "1"];
    let one = s.json(&readme);
    assert_eq!(one["total"], 1, "{one}");
    let out = s.cli(&readme).unwrap();
    assert!(out.starts_with("1 download in 1 day\n"), "{out}");
    assert_eq!(s.json(&["downloads", "other"])["total"], 0);
    // Only who may read the repository sees its counts.
    let reader = s.mktoken("r --repos other");
    let api = |path: &str| {
        let r = c.get(format!("{}{path}", s.api)).bearer_auth(&reader);
        r.send().unwrap().status().as_u16()
    };
    assert_eq!(api("/api/v1/repos/other/downloads"), 200);
    assert_eq!(api("/api/v1/repos/f/downloads?days=0"), 400);
    assert_eq!(api("/api/v1/settings"), 403);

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
    let out = s
        .cli(&["settings", "set", "--downloads-days", "0", "-y"])
        .unwrap();
    assert!(out.contains("downloads_days = 0"), "{out}");
    assert!(
        s.cli(&["settings", "set", "--downloads-days", "9999"])
            .is_err()
    );
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);
    assert_eq!(s.json(&["downloads", "f"])["total"], 0);
    s.cli(&["settings", "set", "--downloads-days", "365"])
        .unwrap();

    // A deleted repository's counts go with it.
    assert_eq!(get("/f/docs/readme.txt", &[]).0, 200);
    assert_eq!(s.json(&["downloads", "f"])["total"], 1);
    s.cli(&["repo", "delete", "f", "-y"]).unwrap();
    s.mkrepo("f --format files");
    assert_eq!(s.json(&["downloads", "f"])["total"], 0);
}

/// A download is named as it is served: a file removed right after,
/// before the counts are written, is still counted as what it was.
#[test]
fn counts_a_file_removed_right_after_its_download() {
    let s = Server::start();
    s.mkrepo("f --format files");
    let tok = s.mktoken("ci --repos f --write");
    let path = "hello/1.0.0/hello.tar.gz";
    let at = s.url(&format!("/f/{path}"));
    assert_eq!(put_with(&at, ("token", &tok), "hello").0, 201);
    assert_eq!(get(&at, Some(("token", &tok))).0, 200);
    s.cli(&["rm", "f", path, "-y"]).unwrap();
    assert_eq!(get(&at, Some(("token", &tok))).0, 404);
    let d = s.json(&["downloads", "f"]);
    assert_eq!(d["total"], 1, "{d}");
    let row = &d["packages"][0];
    let named = (&row["name"], &row["version"], &row["n"]);
    let want = (&json!("hello.tar.gz"), &json!("1.0.0"), &json!(1));
    assert_eq!(named, want, "{d}");
}

/// A repository's status, its badges (open when public, behind the
/// badge token when not) and /metrics.
#[test]
fn status_badges_and_metrics() {
    let s = Server::start();
    s.mkrepo("pub --format files -s visibility=public");
    s.mkrepo("priv --format files");
    let tok = s.mktoken("ci --write");
    for (repo, path) in [
        ("pub", "tool/1.2/tool.tar.gz"),
        ("pub", "tool/1.10/tool.tar.gz"),
        ("pub", "tool/1.10-rc1/tool.tar.gz"),
        ("priv", "secret/2.0/secret.bin"),
    ] {
        let at = s.url(&format!("/{repo}/{path}"));
        assert_eq!(put_with(&at, ("token", &tok), "x").0, 201, "{path}");
    }
    assert_eq!(get(&s.url("/pub/tool/1.2/tool.tar.gz"), None).0, 200);

    // Status: the version, packages by name (one, in three files) and
    // files, downloads; a package's latest by the format's order (1.10
    // after 1.10-rc1 after 1.2).
    let st = s.json(&["status", "pub", "--package", "tool.tar.gz"]);
    for (field, want) in [
        ("version/seq", json!(4)),
        ("packages", json!(1)),
        ("files", json!(3)),
        ("downloads", json!(1)),
        ("ok", json!(true)),
        ("sync", Value::Null),
        ("package/latest", json!("1.10")),
        ("package/versions", json!(3)),
    ] {
        let got = field.split('/').fold(&st, |v, k| &v[k]);
        assert_eq!(got, &want, "{field}: {st}");
    }
    let out = s.cli(&["status", "pub"]).unwrap();
    assert!(out.contains("3 files, 1 download in 30 days"), "{out}");
    let out = s
        .cli(&["status", "pub", "--package", "tool.tar.gz"])
        .unwrap();
    let dl = &st["package"]["downloads"];
    let dl = format!("{dl} download{}", if dl == 1 { "" } else { "s" });
    assert!(out.contains(&format!("3 versions, {dl}\n")), "{out}");

    // Badges of a public repository: anyone.
    let c = reqwest::blocking::Client::new();
    let badge_at = |path: &str| s.url(&format!("/.well-known/pkgpod/badges/{path}"));
    let badge = |path: &str| {
        let r = c.get(badge_at(path)).send().unwrap();
        let st = r.status().as_u16();
        let ct = r.headers().get("content-type");
        let ct = ct
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        (st, ct, r.text().unwrap())
    };
    let (st, ct, svg) = badge("pub/version.svg?package=tool.tar.gz");
    let svg_type = "image/svg+xml; charset=utf-8";
    assert_eq!((st, ct.as_str()), (200, svg_type), "{svg}");
    assert!(svg.starts_with("<svg") && svg.contains(">1.10<"), "{svg}");
    assert!(badge("pub/status.svg").2.contains(">version 4<"));
    assert!(badge("pub/downloads.svg").2.contains(">1/month<"));
    let files = badge("pub/packages.svg").2;
    assert!(
        files.contains(">files<") && files.contains(">3<"),
        "{files}"
    );
    // Asked again each time (a CDN in front keeps nothing), answered 304
    // while it is the same.
    let status = seen(c.get(badge_at("pub/status.svg")).send().unwrap());
    assert_eq!(status.cache, "no-cache");
    let again = |path: &str| {
        let r = c.get(badge_at(path)).header("if-none-match", &status.etag);
        r.send().unwrap().status().as_u16()
    };
    assert_eq!(again("pub/status.svg"), 304);
    assert_eq!(
        again("pub/downloads.svg"),
        200,
        "another badge, another tag"
    );
    // What is put in is escaped.
    let (_, _, svg) = badge("pub/packages.svg?label=%3Cscript%3Ex");
    let escaped = svg.contains("&lt;script&gt;x") && !svg.contains("<script");
    assert!(escaped, "{svg}");
    assert_eq!(badge("pub/version.svg").0, 400);
    assert_eq!(badge("pub/nothing.svg").0, 404);

    // A private repository's: not there without its badge token, as if
    // it did not exist; nor with another token.
    let (st, _, none) = badge("nosuch/status.svg");
    assert_eq!(st, 404);
    let (st, _, body) = badge("priv/status.svg");
    assert_eq!((st, body.as_str()), (404, none.as_str()));
    assert_eq!(badge(&format!("priv/status.svg?token={tok}")).0, 404);
    assert!(s.json(&["badge", "show", "priv"])["token"].is_null());
    let new_badge_token = || {
        let v = s.json(&["badge", "create", "priv", "-y"]);
        v["token"].as_str().unwrap().to_string()
    };
    let bt = new_badge_token();
    let (st, _, svg) = badge(&format!("priv/version.svg?package=secret.bin&token={bt}"));
    assert_eq!(st, 200);
    assert!(svg.contains(">2.0<"), "{svg}");
    // The badge token opens nothing else.
    for who in ["token", "admin"] {
        let (st, _) = get(&s.url("/priv/secret/2.0/secret.bin"), Some((who, &bt)));
        assert_eq!(st, 401, "{who}");
    }
    let r = c.get(format!("{}/api/v1/repos/priv/status", s.api));
    assert_eq!(r.bearer_auth(&bt).send().unwrap().status().as_u16(), 401);
    // A new one: the old one stops working; removed: none works.
    let bt2 = new_badge_token();
    assert_ne!(bt, bt2);
    assert_eq!(badge(&format!("priv/status.svg?token={bt}")).0, 404);
    assert_eq!(badge(&format!("priv/status.svg?token={bt2}")).0, 200);
    s.cli(&["badge", "delete", "priv", "-y"]).unwrap();
    assert_eq!(badge(&format!("priv/status.svg?token={bt2}")).0, 404);
    // Only a repository admin manages it.
    let reader = s.mktoken("r --repos priv");
    let r = c.post(format!("{}/api/v1/repos/priv/badge-token", s.api));
    assert_eq!(
        r.bearer_auth(&reader).send().unwrap().status().as_u16(),
        403
    );

    // /metrics: the repositories the caller may read; packages by
    // name, as the status counts them, and files apart.
    let metrics = |t: Option<&str>| {
        let mut b = c.get(format!("{}/metrics", s.api));
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        let r = b.send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let ct = r.headers()["content-type"].to_str().unwrap();
        assert!(ct.starts_with("text/plain; version=0.0.4"), "{ct}");
        r.text().unwrap()
    };
    let anon = metrics(None);
    for line in [
        "pkgpod_repository_packages{repo=\"pub\"} 1",
        "pkgpod_repository_files{repo=\"pub\"} 3",
        "pkgpod_downloads_total{repo=\"pub\"} 1",
        "pkgpod_served_files_total{repo=\"pub\"} 1",
    ] {
        assert!(anon.contains(line), "{line}: {anon}");
    }
    assert!(!anon.contains("priv"), "{anon}");
    let all = metrics(Some(&tok));
    let line = "pkgpod_repository_version{repo=\"priv\"} 2";
    assert!(all.contains(line), "{all}");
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
        s.mkrepo(&format!("{r} --format files"));
    }
    // The hooks are made a second later at least: what was made before
    // (each repository's version 1) is sent to none.
    let made = pkgpod_base_now();
    while pkgpod_base_now() == made {
        std::thread::sleep(Duration::from_millis(50));
    }
    let (url, got) = receiver(std::sync::Arc::new(AtomicU16::new(200)));
    let console = Browser::admin(&s, "ops", "ops-password");
    // A webhook posted from the console, with `ticked` repositories, as
    // new only if `new`: whether the page is refreshed, and the answer.
    let hook = |name: &str, to: &str, events: &str, ticked: &[&str], new: bool| {
        let mut form = vec![("name", name), ("url", to), ("events", events)];
        form.extend(ticked.iter().map(|r| ("repos", *r)));
        if new {
            form.push(("new", "1"));
        }
        console.post("/c/webhooks", &form)
    };
    let (two, every) = (format!("{url}/two"), format!("{url}/every"));
    let (ok, t) = hook("two", &two, "version", &["a", "b"], false);
    assert!(ok, "{t}");
    // Nothing ticked is not every repository.
    let (ok, t) = hook("none", &two, "version", &[], false);
    assert!(!ok && t.contains("tick the repositories"), "{t}");
    let (ok, t) = hook("every", &every, "version", &["*"], false);
    assert!(ok, "{t}");
    let repos = |n: &str| {
        let hooks = s.json(&["webhook", "list"]);
        let hook = hooks.as_array().unwrap().iter().find(|h| h["name"] == n);
        hook.unwrap()["repos"].clone()
    };
    assert_eq!(repos("two"), json!(["a", "b"]));
    assert_eq!(repos("every"), json!([]));
    // What happens to a and b is sent; c's is not.
    for r in ["c", "a", "b"] {
        s.upload_text(r, "x.txt", "x");
    }
    let t0 = Instant::now();
    loop {
        // Each uploaded to (version 2).
        let n = |p: &str| {
            let got = got.lock().unwrap();
            let to = got
                .iter()
                .filter(|g| g.0 == p && g.2.contains("\"version\":2"));
            to.count()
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
    let mut to_two: Vec<String> = got
        .lock()
        .unwrap()
        .iter()
        .filter(|g| g.0 == "/two")
        .map(|g| {
            let v: Value = serde_json::from_str(&g.2).unwrap();
            v["repo"].as_str().unwrap().to_string()
        })
        .collect();
    to_two.sort();
    assert_eq!(to_two, ["a", "b"]);
    let before = got
        .lock()
        .unwrap()
        .iter()
        .any(|g| g.2.contains("\"version\":1"));
    assert!(!before, "{:?}", got.lock().unwrap());
    // The Server page fills the form from a name, ticks included.
    let pubs = console.page("/admin/server/publishing");
    assert!(
        pubs.contains(r#"data-for="hook-name" data-value="two""#)
            && pubs.contains("&#34;repos&#34;:[&#34;a&#34;,&#34;b&#34;]"),
        "{pubs}"
    );
    // A repository's page lists what is sent for it, and makes one for it
    // alone, new only: in its settings, under who can use it.
    let set = console.page("/r/a/settings");
    let listed = set.contains("<h2>Basics</h2>")
        && set.contains("id=\"repo-webhooks\"")
        && set.contains("<b>two</b>");
    assert!(listed, "{set}");
    let sa = console.page("/r/a/access");
    assert!(
        sa.contains("<b>two</b>") && sa.contains("<b>every</b>"),
        "{sa}"
    );
    let sc = console.page("/r/c/access");
    assert!(
        !sc.contains("<b>two</b>") && sc.contains("<b>every</b>"),
        "{sc}"
    );
    let (ok, t) = hook("two", &two, "version", &["c"], true);
    assert!(!ok && t.contains("there is a webhook"), "{t}");
    assert_eq!(repos("two"), json!(["a", "b"]));
    let (ok, t) = hook("c-only", &two, "label", &["c"], true);
    assert!(ok, "{t}");
    assert!(console.page("/r/c/access").contains("<b>c-only</b>"));
    // Trust rules: ticked repositories; none is refused.
    s.cli_in(
        &["user", "create", "ci", "--password-stdin"],
        "ci-password-1",
    )
    .unwrap();
    let trust = |name: &str, ticked: &[&str]| {
        let mut form = vec![("name", name), ("github", "o/r"), ("user", "ci")];
        form.push(("audience", "pkgpod"));
        form.extend(ticked.iter().map(|r| ("repos", *r)));
        form.push(("minutes", "15"));
        console.post("/c/trust", &form)
    };
    let (ok, t) = trust("pub", &["a", "b"]);
    assert!(ok, "{t}");
    let (ok, t) = trust("none", &[]);
    assert!(!ok && t.contains("tick the repositories"), "{t}");
    let rules = s.json(&["trust", "list"]);
    assert_eq!(rules[0]["repos"], json!(["a", "b"]), "{rules}");
    assert!(console.page("/r/b/access").contains("<b>pub</b>"));
    assert!(!console.page("/r/c/access").contains("<b>pub</b>"));
    // A repository deleted: lists that name it are kept, and save again.
    s.cli(&["repo", "delete", "b", "-y"]).unwrap();
    let add = |repos: &str| {
        let a = [
            "webhook", "create", "two", &two, "--events", "version", "--repos", repos,
        ];
        s.cli(&a)
    };
    add("a,b").unwrap();
    let (ok, t) = trust("pub", &["a", "b"]);
    assert!(ok, "{t}");
    let e = add("a,zz").unwrap_err();
    assert!(e.contains("no repository"), "{e}");
}

/// Outgoing webhooks: what they send, signed; failures tried again.
#[test]
fn webhooks_send_what_happens() {
    use std::sync::atomic::{AtomicU16, Ordering};
    let s = Server::start();
    s.mkrepo("f --format files");
    s.mkrepo("m --format files -k mirror -s source=http://127.0.0.1:1/x/");
    let status = std::sync::Arc::new(AtomicU16::new(200));
    let (url, got) = receiver(status.clone());
    // A webhook added with the CLI's arguments, split at spaces, and a
    // secret if not empty.
    let add = |args: &str, secret: &str| {
        let mut a = vec!["webhook", "create"];
        a.extend(args.split_whitespace());
        if secret.is_empty() {
            s.cli(&a).unwrap()
        } else {
            a.push("--secret-stdin");
            s.cli_in(&a, secret).unwrap()
        }
    };
    let out = add(
        &format!("all {url}/all --events version,label,job"),
        "s3cret",
    );
    assert!(out.contains("(with a secret)"), "{out}");
    add(
        &format!("fails {url}/fails --events job-failed --repos m"),
        "",
    );
    let gh = format!("gh {url}/repos/o/r/dispatches --kind github");
    add(&format!("{gh} --events version --repos f"), "ghtoken");
    add(
        &format!("chat {url}/slack --kind slack --events job-failed"),
        "",
    );
    for (to, events, said) in [
        ("ftp://x", "version", "http(s)"),
        ("http://x", "nothing", "event \"nothing\""),
    ] {
        let e = s.cli(&["webhook", "create", "bad", to, "--events", events]);
        let e = e.unwrap_err();
        assert!(e.contains(said), "{e}");
    }

    // Waits for a delivery to `path` carrying `what`.
    let wait = |path: &str, what: &str| {
        let t = Instant::now();
        loop {
            let all = got.lock().unwrap().clone();
            if let Some(x) = all.iter().find(|(p, _, b)| p == path && b.contains(what)) {
                return x.clone();
            }
            assert!(
                t.elapsed() < Duration::from_secs(15),
                "no {what} to {path}: {all:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let header = |h: &[(String, String)], k: &str| {
        let v = h.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        v.unwrap_or_default()
    };
    s.cli(&["webhook", "ping", "all"]).unwrap();
    let (_, h, _) = wait("/all", "\"ping\"");
    assert_eq!(header(&h, "x-pkgpod-event"), "ping");

    // A new version: signed JSON, and a repository_dispatch.
    s.upload_text("f", "a.txt", "a");
    let (_, h, body) = wait("/all", "a.txt");
    let v: Value = serde_json::from_str(&body).unwrap();
    let said = (v["repo"].as_str(), v["event"].as_str());
    assert_eq!(said, (Some("f"), Some("version")));
    assert!(v["summary"].as_str().unwrap().contains("a.txt"), "{v}");
    // Signed with the time it was sent: the HMAC of "<time>.<body>", as
    // a receiver checks it, the time within its window.
    let time = header(&h, "x-pkgpod-timestamp");
    let sent: i64 = time.parse().unwrap();
    assert!((pkgpod_base_now() - sent).abs() <= 300, "{time}");
    let signed = format!("{time}.{body}");
    let mac = pkgpod_server::mfa::hmac::sha256(b"s3cret", signed.as_bytes());
    let hexmac: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    let signature = header(&h, "x-pkgpod-signature-256");
    assert_eq!(signature, format!("sha256={hexmac}"));
    let (_, h, body) = wait("/repos/o/r/dispatches", "a.txt");
    assert!(body.contains("\"event_type\":\"pkgpod-version\""), "{body}");
    assert_eq!(header(&h, "authorization"), "Bearer ghtoken");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["client_payload"]["repo"], "f", "{v}");
    // A label.
    s.cli(&["label", "set", "f", "rel-1"]).unwrap();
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
    s.upload_text("f", "b.txt", "a");
    // The delivery of `all` that `pick` finds, waited for.
    let delivery = |pick: &dyn Fn(&Value) -> bool| {
        let t = Instant::now();
        loop {
            let d = s.json(&["webhook", "deliveries", "all"]);
            if let Some(x) = d.as_array().unwrap().iter().find(|x| pick(x)) {
                return x.clone();
            }
            assert!(t.elapsed() < Duration::from_secs(15), "{d}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let failed = delivery(&|x| x["attempts"] == json!(1) && x["state"] == "pending");
    assert!(got.lock().unwrap().len() > before);
    assert_eq!(failed["status"], json!(500), "{failed}");
    let error = failed["error"].as_str().unwrap();
    assert!(error.contains("answered 500"), "{failed}");
    let next = failed["next_try"].as_i64().unwrap();
    assert!(next > pkgpod_base_now() + 30, "{failed}");
    status.store(200, Ordering::Relaxed);
    s.cli(&["webhook", "retry", "all", &failed["id"].to_string()])
        .unwrap();
    let sent = delivery(&|x| x["id"] == failed["id"] && x["state"] == "ok");
    assert_eq!(sent["attempts"], json!(2), "{sent}");
    let list = s.cli(&["webhook", "list"]).unwrap();
    let listed = list.contains("all") && list.contains("gh") && list.contains("version ok");
    assert!(listed, "{list}");
    // Server admins only; a removed hook sends nothing more.
    s.cli_in(
        &["user", "create", "u", "--password-stdin"],
        "u-password-12345",
    )
    .unwrap();
    let (st, _) = get(
        &format!("{}/api/v1/webhooks", s.api),
        Some(("u", "u-password-12345")),
    );
    assert_eq!(st, 403);
    s.cli(&["webhook", "delete", "gh", "-y"]).unwrap();
    assert!(!s.cli(&["webhook", "list"]).unwrap().contains("dispatches"));
}

/// A webhook moved to another origin needs its secret given again, from
/// the console too, or none (`No secret`): the one kept is not sent
/// there.
#[test]
fn webhooks_moved_elsewhere_need_their_secret_again() {
    let s = Server::start();
    let console = Browser::admin(&s, "ops", "ops-password");
    let post = |url: &str, more: &[(&str, &str)]| {
        let mut form = vec![
            ("name", "h"),
            ("url", url),
            ("events", "version"),
            ("repos", "*"),
        ];
        form.extend(more);
        console.post("/c/webhooks", &form)
    };
    let secret = |s: &Server| s.json(&["webhook", "list"])[0]["has_secret"].clone();
    let (ok, t) = post("http://127.0.0.1:9/hook", &[("secret", "s3cret")]);
    assert!(ok, "{t}");
    let (ok, t) = post("http://127.0.0.1:9/other", &[]);
    assert!(ok, "{t}");
    assert_eq!(secret(&s), true);
    let (ok, t) = post("http://127.0.0.1:10/other", &[]);
    assert!(!ok && t.contains("secret given again"), "{t}");
    let e = s
        .cli(&[
            "webhook",
            "create",
            "h",
            "http://127.0.0.1:10/other",
            "--events",
            "version",
        ])
        .unwrap_err();
    assert!(e.contains("secret given again"), "{e}");
    let (ok, t) = post("http://127.0.0.1:10/other", &[("no_secret", "on")]);
    assert!(ok, "{t}");
    assert_eq!(secret(&s), false);
}

/// A template webhook sends its own body, its placeholders filled in:
/// JSON-escaped for a JSON receiver (a chat's), as they are for a text
/// one, with its content type. A placeholder it does not know is
/// refused when it is saved, and a ping goes through it too.
#[test]
fn webhooks_of_a_template_send_their_own_body() {
    use std::sync::atomic::AtomicU16;
    let s = Server::start();
    s.mkrepo("f --format files");
    let (url, got) = receiver(std::sync::Arc::new(AtomicU16::new(200)));
    let file = |name: &str, body: &str| {
        let p = s.dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p.to_str().unwrap().to_string()
    };
    let chat = file(
        "chat.json",
        r#"{"content": "**{{repo}}** {{event}} {{version}}: {{summary}} ({{actor}}, {{time}})"}"#,
    );
    let note = file("note.txt", "{{ repo }}: {{summary}}\n");
    let bad = file("bad.json", r#"{"content": "{{repo}} {{branch}}"}"#);
    // A template webhook `name` to `path` of the receiver.
    let add = |name: &str, path: &str, template: &str, more: &[&str]| {
        let to = format!("{url}/{path}");
        let mut a = vec!["webhook", "create", name, &to, "--kind", "template"];
        a.extend(["--template", template, "--events", "version"]);
        a.extend(more);
        s.cli(&a)
    };
    let e = add("bad", "bad", &bad, &[]).unwrap_err();
    assert!(e.contains("{{branch}}") && e.contains("{{summary}}"), "{e}");
    add("chat", "chat", &chat, &[]).unwrap();
    let text = ["--content-type", "text/plain; charset=utf-8"];
    add("note", "note", &note, &text).unwrap();
    // A template is for kind template.
    let to = format!("{url}/json");
    let a = [
        "webhook",
        "create",
        "j",
        &to,
        "--template",
        &chat,
        "--events",
        "version",
    ];
    let e = s.cli(&a).unwrap_err();
    assert!(e.contains("kind template"), "{e}");
    let hooks = s.json(&["webhook", "list"]);
    let listed = |n: &str| {
        let h = hooks.as_array().unwrap().iter().find(|h| h["name"] == n);
        h.unwrap().clone()
    };
    assert_eq!(listed("chat")["content_type"], "application/json");
    let shown = (
        listed("note")["template"].clone(),
        listed("note")["content_type"].clone(),
    );
    assert_eq!(shown, (json!("{{ repo }}: {{summary}}\n"), json!(text[1])));

    // Waits for a delivery to `path` carrying `what`.
    let wait = |path: &str, what: &str| {
        let t = Instant::now();
        loop {
            let all = got.lock().unwrap().clone();
            if let Some(x) = all.iter().find(|(p, _, b)| p == path && b.contains(what)) {
                return x.clone();
            }
            assert!(
                t.elapsed() < Duration::from_secs(15),
                "no {what} to {path}: {all:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let header = |h: &[(String, String)], k: &str| {
        let v = h.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        v.unwrap_or_default()
    };
    s.cli(&["webhook", "ping", "chat"]).unwrap();
    let (_, h, body) = wait("/chat", "ping");
    let v: Value = serde_json::from_str(&body).unwrap();
    let said = v["content"].as_str().unwrap();
    assert!(
        said.starts_with("**** ping : pkgpod webhook chat: ping (, 20"),
        "{said}"
    );
    assert_eq!(header(&h, "content-type"), "application/json");
    s.upload_text("f", "a.txt", "a");
    let (_, _, body) = wait("/chat", "a.txt");
    let v: Value = serde_json::from_str(&body).unwrap();
    let said = v["content"].as_str().unwrap();
    let filled = said.starts_with("**f** version 2: ") && said.ends_with("Z)");
    assert!(filled && said.contains("a.txt"), "{said}");
    let (_, h, body) = wait("/note", "a.txt");
    assert!(body.starts_with("f: ") && body.ends_with('\n'), "{body:?}");
    assert_eq!(header(&h, "content-type"), text[1]);
}

/// What the server would otherwise ignore or take as it is: a misspelt
/// upload or operation parameter (left out, it widens what is done), a
/// password in a mirror's source or a proxy's upstream (settings are
/// shown to readers), a grace period that overflows.
#[test]
fn misspelt_parameters_and_secrets_in_addresses_are_refused() {
    let s = Server::start();
    s.mkrepo("t --format files");
    let f = s.dir.path().join("f.txt");
    std::fs::write(&f, "x").unwrap();
    let f = f.to_str().unwrap();
    // An upload of f.txt with the CLI's arguments, split at spaces.
    let upload = |args: &str| {
        let mut a = vec!["upload", "t", f];
        a.extend(args.split_whitespace());
        s.cli(&a)
    };
    let create = |args: &str| {
        let mut a = vec!["repo", "create"];
        a.extend(args.split_whitespace());
        s.cli(&a)
    };
    let e = upload("-s pth=a/").unwrap_err();
    let said = e.contains("no parameter \"pth\"") && e.contains("path, replace, link");
    assert!(said, "{e}");
    let e = upload("-s path=a/ -s replace=maybe").unwrap_err();
    assert!(e.contains("true or false"), "{e}");
    upload("-s path=a/").unwrap();
    // The same over PUT.
    let pw = admin_password(&s);
    let admin = ("admin", pw.as_str());
    let put = |path: &str| put_with(&s.url(&format!("/t/{path}")), admin, "y");
    let (st, body) = put("b/f.txt?rplace=true");
    assert_eq!(st, 400);
    assert!(body.contains("rplace"), "{body}");
    assert_eq!(put("b/f.txt?replace=true").0, 201);
    // mtime is an upload parameter too, from the CLI and over PUT.
    upload("-s path=m/ -s mtime=1700000000").unwrap();
    assert_eq!(put("p/f.txt?mtime=1600000000").0, 201);
    let modified = |path: &str| {
        let r = reqwest::blocking::Client::new().get(s.url(path));
        let r = r.basic_auth(admin.0, Some(admin.1)).send().unwrap();
        r.headers()["last-modified"].to_str().unwrap().to_string()
    };
    assert_eq!(modified("/t/m/f.txt"), "Tue, 14 Nov 2023 22:13:20 GMT");
    assert_eq!(modified("/t/p/f.txt"), "Sun, 13 Sep 2020 12:26:40 GMT");
    // But not one after what an HTTP date can say: the file could not
    // be served.
    let e = upload("-s path=y/ -s mtime=253402300800").unwrap_err();
    assert!(e.contains("9999"), "{e}");
    assert_eq!(put("y/f.txt?mtime=9223372036854775807").0, 400);
    upload("-s path=y/ -s mtime=253402300799").unwrap();
    assert_eq!(modified("/t/y/f.txt"), "Fri, 31 Dec 9999 23:59:59 GMT");
    // Nor one that is not whole seconds, which is not taken as now:
    // the file's own time would be lost without a word.
    for m in ["abc", "1e3", "1700000000.5", "99999999999999999999"] {
        let e = upload(&format!("-s path=z/ -s mtime={m}")).unwrap_err();
        assert!(e.contains("z/f.txt: mtime"), "{m}: {e}");
    }
    let (st, body) = put("z/f.txt?mtime=1.5");
    assert_eq!(st, 400);
    assert!(body.contains("z/f.txt: mtime"), "{body}");
    // Empty is now.
    upload("-s path=z/ -s mtime=").unwrap();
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
        // Refused as the setting's, in words that quote nothing of it
        // (which say why where the parser can tell: not for a password
        // holding a '/', which does not parse at all).
        let e = create(&format!(
            "{kind} --format files -k {kind} -s {setting}={address}"
        ));
        let e = e.unwrap_err();
        let said = e.contains(&format!("setting {setting}: ")) && !e.contains("secret");
        assert!(said, "{address}: {e}");
    }
    // A registry named by its host, with a :// further on; a source of
    // any scheme, an rsync daemon's user with a password.
    for (name, format, setting) in [
        ("proxy", "oci", "upstream=u:secret@ghcr.io/x://y"),
        (
            "mirror",
            "deb",
            "source=rsync://u:secret@files.example.org/m/",
        ),
        (
            "mirror",
            "deb",
            "source=rsync://u:a/secret@files.example.org/m/",
        ),
        (
            "mirror",
            "deb",
            "source=ftp://u:secret@files.example.org/x/",
        ),
        ("mirror", "deb", "source=sftp://u:secret@files.example.org/"),
        ("mirror", "deb", "source=u:secret@files.example.org::m"),
        ("mirror", "deb", "source=//u:secret@files.example.org/x/"),
        ("mirror", "rpm", "source=u:secret@files.example.org::m"),
        (
            "mirror",
            "files",
            "source=rsync://u%3Asecret@files.example.org/m/",
        ),
    ] {
        let e = create(&format!("{name} --format {format} -k {name} -s {setting}"));
        let e = e.unwrap_err();
        let which = setting.split('=').next().unwrap();
        let said = e.contains(&format!("setting {which}: ")) && !e.contains("secret");
        assert!(said, "{setting}: {e}");
    }
    // A user name alone is no secret to rsync, which takes the password
    // from elsewhere.
    s.mkrepo("dm --format deb -k mirror -s source=rsync://u@files.example.org/m/");
    s.mkrepo("fm --format files -k mirror -s source=u@files.example.org::m/a@b/");
    // An upstream is not one of our addresses, where '@label' picks a
    // version: its path may have an @ segment (npm scopes, a directory
    // named @latest), and what is under it is fetched.
    s.mkrepo("up --format files -s visibility=public");
    s.cli(&["upload", "up", f, "-s", "path=d/@x/"]).unwrap();
    let fp = s.url("/up/d/@x/");
    s.mkrepo(&format!("fp --format files -k proxy -s upstream={fp}"));
    s.mkrepo("np --format npm -k proxy -s upstream=https://files.example.org/@scope/");
    assert_eq!(get(&s.url("/fp/f.txt"), Some(admin)), (200, "x".into()));
    let e = s
        .cli(&["repo", "set", "fp", "urls=https://files.example.org/@x/"])
        .unwrap_err();
    assert!(e.contains("'@…'"), "{e}");
    let e = s
        .cli(&["gc", "--grace-hours", "3000000000000000"])
        .unwrap_err();
    assert!(e.contains("at most"), "{e}");
}

/// A repository's addresses (a mirror's source, a proxy's upstream,
/// its own urls) are kept in their normal form, which is what `repo
/// show` gives back and what is fetched from or served at; the same
/// address written another way is no change of it (a proxy's upstream
/// stays the same upstream, its cache with it).
#[test]
fn addr_setting_kept_in_normal_form() {
    let s = Server::start();
    let settings = |repo: &str| s.json(&["repo", "show", repo])["settings"].clone();
    let upstream_gen = |repo: &str| -> i64 {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        c.query_row(
            "SELECT upstream_gen FROM repos WHERE name = ?1",
            [repo],
            |r| r.get(0),
        )
        .unwrap()
    };
    s.mkrepo("fm --format files -k mirror -s source=RSYNC://Files.Example.org:873/tools");
    assert_eq!(settings("fm")["source"], "rsync://files.example.org/tools/");
    s.cli(&["repo", "set", "fm", "source=files.example.org::tools/a"])
        .unwrap();
    assert_eq!(
        settings("fm")["source"],
        "rsync://files.example.org/tools/a/"
    );
    s.cli(&["repo", "set", "fm", "urls=HTTP://Pkgs.Test:80/tools"])
        .unwrap();
    assert_eq!(settings("fm")["urls"], json!(["http://pkgs.test/tools/"]));
    // An OCI proxy's default, Docker Hub, by its registry's address.
    s.mkrepo("hub --format oci -k proxy");
    assert_eq!(settings("hub")["upstream"], "https://registry-1.docker.io");
    let was = upstream_gen("hub");
    for same in [
        "docker.io",
        "index.docker.io",
        "HTTPS://registry-1.docker.io/",
    ] {
        let v = s.json(&["repo", "set", "hub", &format!("upstream={same}")]);
        assert!(v.get("evicted").is_none(), "{same}: {v}");
        assert_eq!(upstream_gen("hub"), was, "{same}: the same upstream");
    }
    s.cli(&["repo", "set", "hub", "upstream=ghcr.io/Team"])
        .unwrap_err();
    s.cli(&["repo", "set", "hub", "upstream=ghcr.io/team"])
        .unwrap();
    assert_eq!(settings("hub")["upstream"], "https://ghcr.io/team");
    assert_eq!(upstream_gen("hub"), was + 1, "another upstream");
    // An npm proxy reads its upstream as written, its path a base.
    s.mkrepo("np --format npm -k proxy -s upstream=HTTP://127.0.0.1:9");
    assert_eq!(settings("np")["upstream"], "http://127.0.0.1:9/");
    let e = s
        .cli(&["repo", "set", "np", "upstream=registry.example.org/x"])
        .unwrap_err();
    assert!(e.contains("setting upstream"), "{e}");
    assert_eq!(settings("np")["upstream"], "http://127.0.0.1:9/");
    // A files proxy needs one: an empty one is none.
    let e = s
        .cli(&[
            "repo",
            "create",
            "fp",
            "--format",
            "files",
            "-k",
            "proxy",
            "-s",
            "upstream= ",
        ])
        .unwrap_err();
    assert!(e.contains("needs upstream"), "{e}");
}

/// Whether `repo`'s address is trusted, as the database keeps it.
fn addr_trusted_in_db(s: &Server, repo: &str) -> bool {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    c.query_row(
        "SELECT addr_trusted FROM repos WHERE name = ?1",
        [repo],
        |r| r.get(0),
    )
    .unwrap()
}

/// The address a repository fetches from is trusted as who set it last
/// is (A24, A24b): a server admin's, made or changed, may be on an
/// internal network; a repository admin's may reach public addresses
/// and what `upstream_allow` lists, and one out of that reach, written
/// in any way or a name resolving to one, is refused as it is set,
/// changing nothing. One sent back as it is keeps its trust, whoever
/// sends it. A server admin trusts one as it is with `--trust-address`
/// (`trust_address`), which no one else may send, and the audit says
/// so. A reader is not told.
#[test]
fn addr_trust_follows_who_set_the_address() {
    let s = Server::start_without_allow();
    s.add_repo("px files proxy upstream=http://127.0.0.1:9/");
    s.add_repo("fm files mirror source=rsync://127.0.0.1/files/");
    s.add_repo("plain files");
    s.add_user("dev", &[("px", "admin"), ("fm", "admin")]);
    s.add_user("ro", &[("px", "read")]);
    let trusted = |repo: &str| {
        let v = s.json(&["repo", "show", repo]);
        let t = v["address_trusted"].as_bool().expect("address_trusted");
        assert_eq!(t, addr_trusted_in_db(&s, repo), "{repo}: as kept");
        t
    };
    let upstream = || s.json(&["repo", "show", "px"])["settings"]["upstream"].clone();
    let dev = As::User("dev", "dev-password");
    let patch = |repo: &str, body: Value| {
        let (st, v, _) = call(
            &s,
            Method::PATCH,
            &format!("/api/v1/repos/{repo}"),
            dev,
            body,
        );
        (st, v)
    };
    // Made by a server admin.
    assert!(trusted("px") && trusted("fm"));
    assert!(
        s.json(&["repo", "show", "plain"])
            .get("address_trusted")
            .is_none()
    );

    // Sent back by its admin as it is, written another way, with
    // another setting: kept.
    let same = json!({"settings": {"upstream": "HTTP://127.0.0.1:9", "description": "x"}});
    let (st, v) = patch("px", same);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["address_trusted"], true, "{v}");
    // Changed to what it may not reach: refused, nothing changed.
    for to in [
        "http://127.0.0.1:10/",
        "http://2130706433:10/",
        "http://[::ffff:127.0.0.1]:10/",
        "http://localhost:9/",
        "http://10.0.0.5/",
        "http://169.254.169.254/",
    ] {
        let (st, v) = patch("px", json!({"settings": {"upstream": to}}));
        assert_eq!(st, 403, "{to}: {v}");
        let e = v["error"].as_str().unwrap();
        assert!(
            e.starts_with("setting upstream: ") && e.contains("server admins"),
            "{e}"
        );
    }
    assert_eq!(upstream(), "http://127.0.0.1:9/");
    assert!(trusted("px"));
    let (st, v) = patch("fm", json!({"settings": {"source": "127.0.0.1::other"}}));
    assert_eq!(st, 403, "{v}");
    // Nor may it trust one.
    let (st, v) = patch("px", json!({"trust_address": true}));
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("server admins"),
        "{v}"
    );

    // What upstream_allow lists it may set; then its address is not
    // trusted, a server admin saving the repository or the same
    // address after (A24b).
    s.pkgpod("settings set --upstream-allow 127.0.0.2");
    let (st, v) = patch(
        "px",
        json!({"settings": {"upstream": "http://127.0.0.2:9/"}}),
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["address_trusted"], false, "{v}");
    s.pkgpod("repo set px description=y upstream=http://127.0.0.2:9");
    assert!(!trusted("px"));
    // Back to the address a server admin had set: refused.
    let (st, v) = patch(
        "px",
        json!({"settings": {"upstream": "http://127.0.0.1:9/"}}),
    );
    assert_eq!(st, 403, "{v}");
    let (st, v) = patch("fm", json!({"settings": {"source": "127.0.0.2::files"}}));
    assert_eq!(st, 200, "{v}");
    assert!(!trusted("fm"));

    // A server admin trusts it as it is; its admin's other changes keep
    // that; a server admin's change of it is trusted, its admin's not.
    let out = s.pkgpod("repo set px --trust-address");
    assert!(out.contains("trusted"), "{out}");
    assert_eq!(upstream(), "http://127.0.0.2:9/");
    assert!(trusted("px"));
    let rows = audited_rows(&s, "px", "repo settings");
    assert!(
        rows.iter().any(|d| d.ends_with("; address trusted")),
        "{rows:?}"
    );
    let (st, v) = patch("px", json!({"settings": {"description": "z"}}));
    assert_eq!((st, &v["address_trusted"]), (200, &json!(true)), "{v}");
    s.pkgpod("repo set px upstream=http://127.0.0.1:9/");
    assert!(trusted("px"));
    let (st, v) = patch(
        "px",
        json!({"settings": {"upstream": "http://127.0.0.2:9/"}}),
    );
    assert_eq!((st, &v["address_trusted"]), (200, &json!(false)), "{v}");
    let rows = audited_rows(&s, "px", "repo settings");
    assert!(
        rows.iter()
            .any(|d| d.ends_with("; address no longer trusted")),
        "{rows:?}"
    );

    // Only where there is an address to trust.
    let e = s.try_pkgpod("repo set plain --trust-address").unwrap_err();
    assert!(e.contains("fetches from no address"), "{e}");
    // A reader is told neither the address nor whether it is trusted.
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/px",
        As::User("ro", "ro-password"),
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    assert!(
        v.get("address_trusted").is_none() && v["settings"].get("upstream").is_none(),
        "{v}"
    );
}

/// A source on the server's own disk is a server admin's (A24c): a deb
/// mirror's, which its admin may send back as it is (the console sends
/// every field) but not change to another; an rpm mirror takes none.
#[test]
fn addr_trust_local_source_by_server_admins_only() {
    let s = Server::start_without_allow();
    let dir = s.dir.path().join("tree");
    std::fs::create_dir_all(&dir).unwrap();
    let src = format!("source=file://{}", dir.display());
    s.add_repo(&format!("dm deb mirror {src} dists=focal"));
    s.add_user("dev", &[("dm", "admin")]);
    let shown = s.json(&["repo", "show", "dm"]);
    assert_eq!(shown["address_trusted"], true, "{shown}");
    let kept = shown["settings"]["source"].clone();
    let dev = As::User("dev", "dev-password");
    let patch = |settings: Value| {
        let body = json!({ "settings": settings });
        call(&s, Method::PATCH, "/api/v1/repos/dm", dev, body)
    };
    let (st, v, _) = patch(json!({"source": kept, "dists": "focal,jammy"}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["address_trusted"], true, "{v}");
    let (st, v, _) = patch(json!({"source": "/etc/"}));
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("server admins"),
        "{v}"
    );
    assert_eq!(s.json(&["repo", "show", "dm"])["settings"]["source"], kept);
    let e = s
        .try_pkgpod(&format!("repo create rm --format rpm -k mirror -s {src}"))
        .unwrap_err();
    assert!(e.contains("setting source"), "{e}");
}

/// An API error is one envelope: its words, a code and a class, an id
/// of the answer's own, and the field at fault where there is one;
/// the server logs a line with that id (a 4xx at info). A refusal made
/// before a handler runs (a field it does not know or lacks, a body
/// that is not JSON, a method the path does not take, a path of none)
/// is one too, and no error is kept by a cache without asking.
#[test]
fn errors_api_answers_in_the_envelope_with_its_id_logged() {
    let s = Server::start_with_env(&[("PKGPOD_LOG", "info")]);
    let pw = admin_password(&s);
    let url = |p: &str| format!("{}{p}", s.api);
    let hex = |id: &Value| {
        id.as_str()
            .is_some_and(|i| i.len() == 12 && i.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let (st, v, h) = call(
        &s,
        Method::GET,
        "/api/v1/repos/nosuch",
        As::User("admin", &pw),
        Value::Null,
    );
    assert_eq!(st, 404, "{v}");
    assert_eq!(h["cache-control"], "no-cache");
    let id = v["id"].clone();
    assert!(hex(&id), "{v}");
    assert_eq!(
        v,
        json!({"error": "no repository nosuch", "code": "not_found", "class": "permanent", "id": id})
    );
    let (st, logs, _) = call(
        &s,
        Method::GET,
        &format!("/api/v1/logs?level=info&q={}", id.as_str().unwrap()),
        As::User("admin", &pw),
        Value::Null,
    );
    assert_eq!(st, 200, "{logs}");
    let lines: Vec<(&str, &str)> = logs["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["level"].as_str().unwrap(), e["message"].as_str().unwrap()))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, "info");
    assert!(lines[0].1.contains("404 not_found"), "{lines:?}");
    assert!(lines[0].1.contains("no repository nosuch"), "{lines:?}");

    // Anonymous: asked to log in, as before.
    let r = send_as(Method::GET, &url("/api/v1/users"), Who::Anon, "");
    assert_eq!(r.status, 401, "{}", r.body);
    assert!(r.h("www-authenticate").is_some());
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        (&v["code"], &v["class"]),
        (&json!("unauthorized"), &json!("auth"))
    );
    assert!(hex(&v["id"]), "{v}");

    // A handler's refusal of a field names it.
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/settings",
        As::User("admin", &pw),
        json!({"jobs_days": 5000}),
    );
    assert_eq!(st, 400, "{v}");
    assert_eq!(
        (&v["code"], &v["class"], &v["field"]),
        (&json!("invalid"), &json!("validation"), &json!("jobs_days"))
    );

    // Refused before a handler runs.
    let c = reqwest::blocking::Client::new();
    let send = |m: Method, p: &str, ct: Option<&str>, body: &str| {
        let mut r = c.request(m, url(p)).basic_auth("admin", Some(&pw));
        if let Some(ct) = ct {
            r = r.header("content-type", ct);
        }
        let r = r.body(body.to_string()).send().unwrap();
        let st = r.status().as_u16();
        let allow = r
            .headers()
            .get("allow")
            .map(|v| v.to_str().unwrap().to_string());
        let cc = r
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap().to_string());
        let v: Value = serde_json::from_str(&r.text().unwrap()).unwrap();
        assert!(hex(&v["id"]), "{v}");
        assert_eq!(cc.as_deref(), Some("no-cache"), "{v}");
        (st, v["code"].clone(), v["field"].clone(), allow)
    };
    let j = Some("application/json");
    assert_eq!(
        send(Method::PATCH, "/api/v1/settings", j, r#"{"jobs_dayz": 1}"#),
        (422, json!("unknown_field"), json!("jobs_dayz"), None)
    );
    assert_eq!(
        send(Method::POST, "/api/v1/teams", j, "{}"),
        (422, json!("missing_field"), json!("name"), None)
    );
    assert_eq!(
        send(Method::POST, "/api/v1/teams", j, r#"{"name": 1}"#),
        (422, json!("invalid_value"), json!("name"), None)
    );
    assert_eq!(
        send(Method::POST, "/api/v1/teams", j, r#"{"name": "#),
        (400, json!("invalid_json"), Value::Null, None)
    );
    assert_eq!(
        send(Method::POST, "/api/v1/teams", None, r#"{"name": "acme"}"#),
        (415, json!("unsupported_media_type"), Value::Null, None)
    );
    let (st, code, _, allow) = send(Method::DELETE, "/api/v1/status", None, "");
    assert_eq!((st, code), (405, json!("method_not_allowed")));
    assert!(allow.is_some_and(|a| a.contains("GET")));
    assert_eq!(
        send(Method::GET, "/api/v1/nosuch", None, ""),
        (404, json!("not_found"), Value::Null, None)
    );
}

/// A body the API takes refuses a top-level field it does not know,
/// named in the envelope, and does nothing: a misspelt or a guessed
/// field is never ignored (a repository made private for a "visibility"
/// at the top).
#[test]
fn errors_unknown_fields_in_a_body_are_refused() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = || As::User("admin", &pw);
    let refused = |m: Method, path: &str, body: Value, field: &str| {
        let (st, v, _) = call(&s, m, path, admin(), body);
        assert_eq!(
            (st, &v["code"], &v["field"], &v["class"]),
            (
                422,
                &json!("unknown_field"),
                &json!(field),
                &json!("validation")
            ),
            "{path}: {v}"
        );
    };
    refused(
        Method::POST,
        "/api/v1/repos",
        json!({"name": "acme", "format": "files", "visibility": "public"}),
        "visibility",
    );
    let (st, v, _) = call(&s, Method::GET, "/api/v1/repos/acme", admin(), Value::Null);
    assert_eq!(st, 404, "{v}");
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/repos",
        admin(),
        json!({"name": "acme", "format": "files", "settings": {"visibility": "public"}}),
    );
    assert_eq!(st, 201, "{v}");
    refused(
        Method::PATCH,
        "/api/v1/repos/acme",
        json!({"settings": {"description": "hello"}, "trust": true}),
        "trust",
    );
    let (_, v, _) = call(&s, Method::GET, "/api/v1/repos/acme", admin(), Value::Null);
    assert_eq!(v["settings"]["description"], "", "{v}");
    refused(
        Method::POST,
        "/api/v1/tokens",
        json!({"name": "ci", "scope": "write"}),
        "scope",
    );
    refused(
        Method::POST,
        "/api/v1/users",
        json!({"name": "ann", "password": "ann-password", "role": "admin"}),
        "role",
    );
    let (_, v, _) = call(&s, Method::GET, "/api/v1/users", admin(), Value::Null);
    assert!(!v.to_string().contains("\"ann\""), "{v}");
    refused(
        Method::POST,
        "/api/v1/webhooks",
        json!({"name": "hook", "url": "http://127.0.0.1:9/", "events": ["version"],
               "secrets": "hello"}),
        "secrets",
    );
    refused(
        Method::POST,
        "/api/v1/repos/acme/labels",
        json!({"name": "stable", "versoin": "1"}),
        "versoin",
    );
}

/// An anonymous write to a repository it may read is asked to log in
/// (401, with WWW-Authenticate), as the serving listeners ask it; a
/// user who may only read is refused (403).
#[test]
fn errors_an_anonymous_api_write_is_asked_to_log_in() {
    let s = Server::start();
    cli_ok(&s, "repo create acme --format files -s visibility=public");
    add_users(&s, &["ann"]);
    let url = |p: &str| format!("{}{p}", s.api);
    let label = r#"{"name": "stable"}"#;
    let r = send_as(Method::GET, &url("/api/v1/repos/acme"), Who::Anon, "");
    assert_eq!(r.status, 200, "{}", r.body);
    for (m, p, body) in [
        (Method::POST, "/api/v1/repos/acme/labels", label),
        (
            Method::POST,
            "/api/v1/repos/acme/remove",
            r#"{"paths": ["a"]}"#,
        ),
        (Method::DELETE, "/api/v1/repos/acme/labels/stable", ""),
    ] {
        let send = |who: Who| {
            let c = reqwest::blocking::Client::new();
            let r = c
                .request(m.clone(), url(p))
                .header("content-type", "application/json")
                .body(body.to_string());
            let r = match who {
                Who::User(u) => r.basic_auth(u, Some(format!("{u}-password"))),
                _ => r,
            };
            let r = r.send().unwrap();
            let st = r.status().as_u16();
            let asks = r.headers().contains_key("www-authenticate");
            let v: Value = r.json().unwrap();
            (st, asks, v["code"].clone())
        };
        assert_eq!(
            send(Who::Anon),
            (401, true, json!("unauthorized")),
            "{m} {p}"
        );
        assert_eq!(
            send(Who::User("ann")),
            (403, false, json!("forbidden")),
            "{m} {p}"
        );
    }
}
