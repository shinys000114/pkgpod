// SPDX-License-Identifier: AGPL-3.0-only

//! Groups: members, consent, leaving, member names, listings and
//! refusals.

use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;

/// A group of files repositories: the first member with a path answers;
/// listings show all; who may set members and read through it.
#[test]
fn group_of_files_repositories() {
    let s = Server::start();
    for r in ["a", "b"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    s.cli(&["repo", "set", "b", "visibility=public"]).unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "a,b", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    for (r, p, body) in [
        ("a", "shared.txt", "from a"),
        ("a", "only-a/x.txt", "x"),
        ("b", "shared.txt", "from b"),
        ("b", "only-b/y.txt", "y"),
    ] {
        let st = c
            .put(s.url(&format!("/{r}/{p}")))
            .basic_auth("token", Some(&w))
            .body(body)
            .send()
            .unwrap()
            .status();
        assert_eq!(st, 201);
    }
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=a,b",
    ])
    .unwrap();
    // A token for the group alone reads through it, not the members.
    let gt = s
        .cli(&["token", "create", "r", "--repos", "g"])
        .unwrap()
        .trim()
        .to_string();
    let get = |p: &str, t: Option<&str>| {
        let mut b = c.get(s.url(p));
        if let Some(t) = t {
            b = b.basic_auth("token", Some(t));
        }
        let r = b.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    assert_eq!(get("/g/shared.txt", Some(&gt)), (200, "from a".into()));
    assert_eq!(get("/g/only-b/y.txt", Some(&gt)), (200, "y".into()));
    let (st, list) = get("/g/", Some(&gt));
    assert_eq!(st, 200);
    for n in ["shared.txt", "only-a/", "only-b/"] {
        assert!(list.contains(&format!("href=\"{n}\"")), "{n}: {list}");
    }
    assert_ne!(get("/a/shared.txt", Some(&gt)).0, 200);
    assert_eq!(get("/g/nothing.txt", Some(&gt)).0, 404);
    assert_eq!(get("/g/@first/shared.txt", Some(&gt)).0, 404);
    assert_eq!(get("/g/shared.txt", None).0, 401);
    // Read through, downloads count on the member.
    assert_eq!(s.json(&["downloads", "a"])["total"], 1);
    assert_eq!(s.json(&["downloads", "g"])["total"], 0);
    // Publishing goes to a member: the group is read only.
    let r = c
        .put(s.url("/g/new.txt"))
        .basic_auth("token", Some(&gt))
        .body("x")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 405);
    assert_eq!(r.text().unwrap(), "g is a group: it is read only\n");
    // A public group with a member made private is not public:
    // anonymous callers are asked to log in, its readers read every
    // member.
    s.cli(&["repo", "set", "a", "visibility=public"]).unwrap();
    s.cli(&["repo", "set", "g", "visibility=public"]).unwrap();
    s.cli(&["repo", "set", "a", "visibility=private"]).unwrap();
    assert_eq!(get("/g/shared.txt", None).0, 401);
    assert_eq!(get("/g/only-a/x.txt", None).0, 401);
    assert_eq!(get("/g/shared.txt", Some(&gt)), (200, "from a".into()));
    assert_eq!(get("/g/only-a/x.txt", Some(&gt)), (200, "x".into()));
    // Its status and badges say what it is, a group of two, not an
    // empty repository; it is not public.
    let st = s.json(&["status", "g"]);
    assert_eq!((&st["kind"], &st["members"]), (&json!("group"), &json!(2)));
    assert!(st["packages"].is_null() && st["version"].is_null(), "{st}");
    assert_eq!(st["visibility"], json!("private"), "{st}");
    let out = s.cli(&["status", "g"]).unwrap();
    assert!(
        out.contains("group of 2\n") && !out.contains("packages"),
        "{out}"
    );
    for b in [
        "status.svg",
        "packages.svg",
        "version.svg",
        "version.svg?package=shared.txt",
    ] {
        let (st, svg) = get(&format!("/.well-known/pkgpod/badges/g/{b}"), Some(&gt));
        assert!(st == 200 && svg.contains(">group of 2<"), "{b}: {st} {svg}");
        let (st, _) = get(&format!("/.well-known/pkgpod/badges/g/{b}"), None);
        assert_eq!(st, 404, "{b}");
    }
    let r = c
        .head(s.url("/.well-known/pkgpod/badges/g/status.svg"))
        .basic_auth("token", Some(&gt))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // Members: existing, of the format, not groups, readable by who sets
    // them.
    let e = s
        .cli(&[
            "repo",
            "create",
            "g2",
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            "members=nosuch",
        ])
        .unwrap_err();
    assert!(e.contains("no repository nosuch"), "{e}");
    s.cli(&["repo", "create", "n", "-f", "npm"]).unwrap();
    let e = s.cli(&["repo", "set", "g", "members=a,n"]).unwrap_err();
    assert!(e.contains("n is of format npm, not files"), "{e}");
    let e = s.cli(&["repo", "set", "g", "members=g"]).unwrap_err();
    assert!(e.contains("own member"), "{e}");
    let e = s
        .cli(&["repo", "create", "dg", "-f", "deb", "-k", "group"])
        .unwrap_err();
    assert!(e.contains("deb repositories have no groups (yet)"), "{e}");
    s.cli(&["repo", "create", "p", "-f", "files"]).unwrap();
    s.cli_in(&["user", "add", "u", "--password-stdin"], "u-password")
        .unwrap();
    s.cli(&["grant", "set", "g", "user:u", "admin"]).unwrap();
    let r = c
        .patch(format!("{}/api/v1/repos/g", s.api))
        .basic_auth("u", Some("u-password"))
        .json(&serde_json::json!({"settings": {"members": ["a", "b", "p"]}}))
        .send()
        .unwrap();
    // One u may not read, as one there is not.
    assert_eq!(r.status().as_u16(), 404);
    assert!(r.text().unwrap().contains("no repository p"));
    // The console's pages of a group.
    let (cc, sid, _) = console_session(&s, "gc", "gc-password");
    let page = |p: &str| {
        let r = cc
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = page("/r/g");
    assert!(
        st == 200 && body.contains("Members") && body.contains("a, b"),
        "{body}"
    );
    let (st, body) = page("/r/g/members");
    assert!(st == 200 && body.contains("href=\"/r/a\""), "{body}");
    for p in ["/r/g/use", "/r/g/settings"] {
        assert_eq!(page(p).0, 200, "{p}");
    }
    let f = s.json(&["repo", "formats"]);
    let files = f
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "files")
        .unwrap();
    assert!(
        files["kinds"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("group")),
        "{files}"
    );
    assert!(
        files["settings"]["group"].to_string().contains("members"),
        "{files}"
    );
    // A deleted member leaves its groups.
    s.cli(&["repo", "delete", "a", "-y"]).unwrap();
    let g = s.json(&["repo", "show", "g"]);
    assert_eq!(g["settings"]["members"], serde_json::json!(["b"]), "{g}");
    assert_eq!(get("/g/shared.txt", Some(&gt)), (200, "from b".into()));
    let (_, svg) = get("/.well-known/pkgpod/badges/g/status.svg", None);
    assert!(svg.contains(">group of 1<"), "{svg}");
}

/// A group's members are checked where a change adds them: its admin,
/// who may read one member and not the other, still saves the group's
/// settings with both listed (as the console sends them) and may take
/// the other out, but adds none it may not read.
#[test]
fn group_members_are_checked_where_added() {
    let s = Server::start();
    for r in ["a", "b", "c"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=a,b",
    ])
    .unwrap();
    s.cli_in(&["user", "add", "u", "--password-stdin"], "u-password")
        .unwrap();
    s.cli(&["grant", "set", "g", "user:u", "admin"]).unwrap();
    s.cli(&["grant", "set", "a", "user:u", "read"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let patch = |settings: Value| {
        let r = c
            .patch(format!("{}/api/v1/repos/g", s.api))
            .basic_auth("u", Some("u-password"))
            .json(&json!({ "settings": settings }))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let stored = |k: &str| s.json(&["repo", "show", "g"])["settings"][k].clone();
    // Another setting, the members as they are: b is kept, not checked.
    let (st, body) = patch(json!({"description": "api", "members": ["a", "b"]}));
    assert_eq!(st, 200, "{body}");
    assert_eq!(stored("description"), json!("api"));
    assert_eq!(stored("members"), json!(["a", "b"]));
    // An added member u may not read is refused, as one there is not.
    let (st, body) = patch(json!({"members": ["a", "b", "c"]}));
    assert_eq!(st, 404, "{body}");
    assert!(body.contains("no repository c"), "{body}");
    assert_eq!(stored("members"), json!(["a", "b"]));
    // The console's save sends every field, the members too.
    let (cc, sid, csrf) = console_login(&s, "u", "u-password");
    let save = |form: &[(&str, &str)]| {
        cc.post(format!("{}/c/r/g/settings", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let saved = save(&[("description", "console"), ("members", "a, b")]);
    assert!(saved.contains("Saved."), "{saved}");
    assert_eq!(stored("description"), json!("console"));
    let saved = save(&[("description", "console"), ("members", "a, b, c")]);
    assert!(saved.contains("no repository c"), "{saved}");
    assert_eq!(stored("members"), json!(["a", "b"]));
    // b taken out: a member removed is not checked either.
    let (st, body) = patch(json!({"members": ["a"]}));
    assert_eq!(st, 200, "{body}");
    assert_eq!(stored("members"), json!(["a"]));
    // Out of the list, b is added again if put back.
    let (st, body) = patch(json!({"members": ["a", "b"]}));
    assert_eq!(st, 404, "{body}");
    assert!(body.contains("no repository b"), "{body}");
    assert_eq!(stored("members"), json!(["a"]));
}

/// A group's members given as text are the names the engine stores: a
/// list split at commas, spaces and line ends (the CLI's `a b`, a
/// console's one per line), each checked as the name it is.
#[test]
fn group_members_given_as_text_are_checked_as_stored() {
    let s = Server::start();
    for r in ["a", "b"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    let members = |g: &str| s.json(&["repo", "show", g])["settings"]["members"].clone();
    // One per line, at create.
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=a\nb",
    ])
    .unwrap();
    assert_eq!(members("g"), json!(["a", "b"]));
    // Between spaces, at a change that adds one.
    s.cli(&["repo", "set", "g", "members=b"]).unwrap();
    s.cli(&["repo", "set", "g", "members=b a"]).unwrap();
    assert_eq!(members("g"), json!(["b", "a"]));
    // The console's form, one per line as a browser sends a text box.
    s.cli(&["repo", "set", "g", "members=a"]).unwrap();
    let (cc, sid, csrf) = console_session(&s, "gc", "gc-password");
    let saved = cc
        .post(format!("{}/c/r/g/settings", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("members", "a\r\nb\r\n")])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(saved.contains("Saved."), "{saved}");
    assert_eq!(members("g"), json!(["a", "b"]));
    // A name there is not, among them, is refused as itself.
    let e = s
        .cli(&["repo", "set", "g", "members=a b nosuch"])
        .unwrap_err();
    assert!(e.contains("no repository nosuch"), "{e}");
    assert_eq!(members("g"), json!(["a", "b"]));
}

/// A member a group's admin adds and may not read is refused as one
/// there is not, with the same status and text, which name only what was
/// given: not whether it is there, its format or that it is a group. A
/// member the admin may read is told apart: of another format, a group.
#[test]
fn group_members_not_readable_are_refused_as_not_there() {
    let s = Server::start();
    for (r, f) in [("a", "files"), ("p", "files"), ("n", "npm"), ("rn", "npm")] {
        s.cli(&["repo", "create", r, "-f", f]).unwrap();
    }
    for g in ["g", "hg", "rg"] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            "members=a",
        ])
        .unwrap();
    }
    s.cli_in(&["user", "add", "u", "--password-stdin"], "u-password")
        .unwrap();
    s.cli(&["grant", "set", "g", "user:u", "admin"]).unwrap();
    for r in ["a", "rn", "rg"] {
        s.cli(&["grant", "set", r, "user:u", "read"]).unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let patch = |members: Value| {
        let r = c
            .patch(format!("{}/api/v1/repos/g", s.api))
            .basic_auth("u", Some("u-password"))
            .json(&json!({"settings": {"members": members}}))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    // Not there; there and not readable by u: of the group's format, of
    // another, a group. One answer, but for the name.
    let (st, nosuch) = patch(json!(["a", "nosuch"]));
    for m in ["p", "n", "hg"] {
        assert_eq!(
            patch(json!(["a", m])),
            (st, nosuch.replace("nosuch", m)),
            "{m}"
        );
    }
    assert_eq!(st, 404, "{nosuch}");
    assert!(nosuch.contains("no repository nosuch"), "{nosuch}");
    // What u may read is said what it is.
    let (st, body) = patch(json!(["a", "rn"]));
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("rn is of format npm, not files"), "{body}");
    let (st, body) = patch(json!(["a", "rg"]));
    assert_eq!(st, 400, "{body}");
    assert!(
        body.contains("rg is a group: groups are not members"),
        "{body}"
    );
    assert_eq!(
        s.json(&["repo", "show", "g"])["settings"]["members"],
        json!(["a"])
    );
    // The console's save answers alike.
    let (cc, sid, csrf) = console_login(&s, "u", "u-password");
    let save = |members: &str| {
        cc.post(format!("{}/c/r/g/settings", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(&[("members", members)])
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let nosuch = save("a, nosuch");
    assert!(nosuch.contains("no repository nosuch"), "{nosuch}");
    assert_eq!(save("a, p"), nosuch.replace("nosuch", "p"));
}

/// A group's admin adds a member that is not public only with admin on
/// it, as its readers then read it through the group: one who may read
/// or write it is refused 403, naming it, by the API, the CLI and the
/// console alike, and the group keeps its members. A public member
/// needs read alone, which anyone has; one the admin may not read is
/// still refused as one there is not.
#[test]
fn group_consent_a_private_member_is_added_by_its_admin_alone() {
    let s = Server::start();
    for r in ["hello", "tools"] {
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
    }
    for r in ["acme", "secret"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello",
    ])
    .unwrap();
    s.cli_in(&["user", "add", "u", "--password-stdin"], "u-password")
        .unwrap();
    s.cli(&["grant", "set", "g", "user:u", "admin"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let patch = |members: Value| {
        let r = c
            .patch(format!("{}/api/v1/repos/g", s.api))
            .basic_auth("u", Some("u-password"))
            .json(&json!({"settings": {"members": members}}))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let members = || s.json(&["repo", "show", "g"])["settings"]["members"].clone();
    let refused = "adding acme needs admin on it: it is not public";
    // Read or write on acme is not enough.
    for role in ["read", "write"] {
        s.cli(&["grant", "set", "acme", "user:u", role]).unwrap();
        let (st, body) = patch(json!(["hello", "acme"]));
        assert_eq!(st, 403, "{role}: {body}");
        assert!(body.contains(refused), "{role}: {body}");
        assert_eq!(members(), json!(["hello"]), "{role}");
    }
    // The CLI, with u's token, and the console's save are told alike.
    let tok = token_of(&s, "u", "u-password");
    let out = s
        .cmd()
        .env("PKGPOD_TOKEN", &tok)
        .args(["repo", "set", "g", "members=hello acme"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains(refused), "{err}");
    let (cc, sid, csrf) = console_login(&s, "u", "u-password");
    let saved = cc
        .post(format!("{}/c/r/g/settings", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("members", "hello\r\nacme\r\n")])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(saved.contains(refused), "{saved}");
    assert_eq!(members(), json!(["hello"]));
    // One u may not read is one there is not, whatever it is.
    let (st, body) = patch(json!(["hello", "secret"]));
    assert_eq!(st, 404, "{body}");
    assert!(body.contains("no repository secret"), "{body}");
    assert!(!body.contains("public"), "{body}");
    // A public member needs read alone: tools, where u has no role.
    let (st, body) = patch(json!(["hello", "tools"]));
    assert_eq!(st, 200, "{body}");
    assert_eq!(members(), json!(["hello", "tools"]));
    // acme's admin adds it.
    s.cli(&["grant", "set", "acme", "user:u", "admin"]).unwrap();
    let (st, body) = patch(json!(["hello", "tools", "acme"]));
    assert_eq!(st, 200, "{body}");
    assert_eq!(members(), json!(["hello", "tools", "acme"]));
}

/// A member a group lists was let in when it was added: the group's
/// admin keeps and moves it with no role on it, through the API and the
/// console's save (which sends the list each time); taken out, it is
/// added again only by one with admin on it.
#[test]
fn group_consent_is_asked_of_added_members_only() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "hello",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "create", "acme", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello,acme",
    ])
    .unwrap();
    s.cli_in(&["user", "add", "u", "--password-stdin"], "u-password")
        .unwrap();
    s.cli(&["grant", "set", "g", "user:u", "admin"]).unwrap();
    s.cli(&["grant", "set", "acme", "user:u", "read"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let patch = |settings: Value| {
        let r = c
            .patch(format!("{}/api/v1/repos/g", s.api))
            .basic_auth("u", Some("u-password"))
            .json(&json!({ "settings": settings }))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let stored = |k: &str| s.json(&["repo", "show", "g"])["settings"][k].clone();
    // Moved, by one who reads acme.
    let (st, body) = patch(json!({"members": ["acme", "hello"]}));
    assert_eq!(st, 200, "{body}");
    assert_eq!(stored("members"), json!(["acme", "hello"]));
    // Kept and moved back by one with no role on it at all: through the
    // API with another setting, and the console's save.
    s.cli(&["grant", "revoke", "acme", "user:u"]).unwrap();
    let (st, body) = patch(json!({"description": "api", "members": ["acme", "hello"]}));
    assert_eq!(st, 200, "{body}");
    assert_eq!(stored("description"), json!("api"));
    let (cc, sid, csrf) = console_login(&s, "u", "u-password");
    let saved = cc
        .post(format!("{}/c/r/g/settings", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("description", "console"), ("members", "hello\r\nacme\r\n")])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(saved.contains("Saved."), "{saved}");
    assert_eq!(stored("description"), json!("console"));
    assert_eq!(stored("members"), json!(["hello", "acme"]));
    // Taken out, then put back: added again, so asked again.
    let (st, body) = patch(json!({"members": ["hello"]}));
    assert_eq!(st, 200, "{body}");
    s.cli(&["grant", "set", "acme", "user:u", "write"]).unwrap();
    let (st, body) = patch(json!({"members": ["hello", "acme"]}));
    assert_eq!(st, 403, "{body}");
    assert!(
        body.contains("adding acme needs admin on it: it is not public"),
        "{body}"
    );
    assert_eq!(stored("members"), json!(["hello"]));
    s.cli(&["grant", "set", "acme", "user:u", "admin"]).unwrap();
    let (st, body) = patch(json!({"members": ["hello", "acme"]}));
    assert_eq!(st, 200, "{body}");
    assert_eq!(stored("members"), json!(["hello", "acme"]));
}

/// Files repositories hello (public), secret, acme, tools and more (not
/// public), the first four each with a file `<name>.txt` that reads
/// `from <name>`; `g`, a group of hello, secret, acme and tools, not
/// public. `users` are added with no role, each with the password
/// `<name>-password`. Returns the server and the admin's password.
fn group_leave_server(users: &[&str]) -> (Server, String) {
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password"))
        .unwrap()
        .trim()
        .to_string();
    s.cli(&[
        "repo",
        "create",
        "hello",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for r in ["secret", "acme", "tools", "more"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    let c = reqwest::blocking::Client::new();
    for r in ["hello", "secret", "acme", "tools"] {
        let st = c
            .put(s.url(&format!("/{r}/{r}.txt")))
            .basic_auth("admin", Some(&pw))
            .body(format!("from {r}"))
            .send()
            .unwrap()
            .status();
        assert_eq!(st, 201, "{r}");
    }
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello,secret,acme,tools",
    ])
    .unwrap();
    for u in users {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    (s, pw)
}

/// A member's admin takes it out of a group it does not administer
/// ("Leave"): a change of the group's settings that only takes out
/// members the caller administers, the list sent as the caller is
/// shown it (members it does not see stay where they are), through the
/// API or `repo set`. The group no longer serves it. One who may not
/// read the group is answered its name, format and kind alone; one who
/// may, the group as it sees it. The group's Activity tab shows each
/// change under the caller's name, its members named as to any viewer.
#[test]
fn group_leave_a_members_admin_takes_it_out() {
    use reqwest::Method;
    let (s, pw) = group_leave_server(&["lea", "ler", "gw"]);
    s.cli(&["grant", "set", "acme", "user:lea", "admin"])
        .unwrap();
    s.cli(&["grant", "set", "tools", "user:ler", "admin"])
        .unwrap();
    s.cli(&["grant", "set", "g", "user:ler", "read"]).unwrap();
    s.cli(&["grant", "set", "g", "user:gw", "write"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let through = |f: &str| {
        let r = c
            .get(s.url(&format!("/g/{f}")))
            .basic_auth("admin", Some(&pw))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let stored = || s.json(&["repo", "show", "g"])["settings"]["members"].clone();
    // Each answer is one the API's document describes.
    let doc: Value = c
        .get(format!("{}/api/v1/openapi.json", s.api))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let described = |v: &Value| {
        let at =
            "/paths/~1api~1v1~1repos~1{repo}/patch/responses/200/content/application~1json/schema";
        validate(&doc, doc.pointer(at).expect(at), v, "")
    };
    assert_eq!(through("acme.txt"), (200, "from acme".into()));
    assert_eq!(through("tools.txt"), (200, "from tools".into()));
    // lea may not read g; of its members, it is shown hello and acme.
    let lea = As::User("lea", "lea-password");
    let (st, v, _) = call(&s, Method::GET, "/api/v1/repos/g", lea, Value::Null);
    assert_eq!(st, 404, "{v}");
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/g",
        lea,
        json!({"settings": {"members": ["hello"]}}),
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, json!({"name": "g", "format": "files", "kind": "group"}));
    assert_eq!(described(&v), Ok(()));
    assert_eq!(stored(), json!(["hello", "secret", "tools"]));
    assert_eq!(through("acme.txt").0, 404);
    assert_eq!(through("tools.txt"), (200, "from tools".into()));
    // ler reads g and is shown hello and tools of it: it leaves with the
    // CLI and its token, and is answered g as it sees it.
    let tok = token_of(&s, "ler", "ler-password");
    let out = s
        .cmd()
        .env("PKGPOD_TOKEN", &tok)
        .args(["--json", "repo", "set", "g", "members=hello"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["settings"]["members"], json!(["hello"]), "{v}");
    assert_eq!(v["hidden"], json!({"members": 1}), "{v}");
    assert_eq!(described(&v), Ok(()));
    assert_eq!(stored(), json!(["hello", "secret"]));
    assert_eq!(through("tools.txt").0, 404);
    assert_eq!(through("hello.txt"), (200, "from hello".into()));
    assert_eq!(through("secret.txt"), (200, "from secret".into()));
    // Two changes of g's settings, each under its caller's name: gw, who
    // may write g and read hello alone, is told how many others each
    // named; the admin sees them.
    let activity = |who: &str, password: &str| {
        let (c, sid, _) = console_login(&s, who, password);
        let r = c
            .get(format!("{}/r/g/activity", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{who}");
        r.text().unwrap()
    };
    let page = activity("gw", "gw-password");
    assert_eq!(page.matches("repo settings").count(), 2, "{page}");
    for who in ["lea", "ler"] {
        assert!(page.contains(&format!("<td>{who}</td>")), "{who}: {page}");
    }
    assert!(page.contains("hello"), "{page}");
    assert!(page.contains("; 2 other members not shown"), "{page}");
    assert!(page.contains("; 1 other member not shown"), "{page}");
    for m in ["secret", "acme", "tools"] {
        assert!(!page.contains(m), "gw sees {m}: {page}");
    }
    let page = activity("admin", &pw);
    assert_eq!(page.matches("repo settings").count(), 2, "{page}");
    assert!(page.contains("secret") && page.contains("tools"), "{page}");
    assert!(!page.contains("not shown"), "{page}");
}

/// Only taking out members the caller administers is a leave: one who
/// is not the group's admin is refused anything else as before, 404
/// `no repository g` when it may not read the group and 403 when it
/// may, and the group is kept as it was. Refused: taking out another
/// member (with or without its own), naming a member it is not shown,
/// moving one, adding one (even one it administers), changing nothing,
/// and changing or naming another setting.
#[test]
fn group_leave_refuses_any_other_change() {
    use reqwest::Method;
    let (s, _) = group_leave_server(&["lea", "ler"]);
    for u in ["lea", "ler"] {
        for r in ["acme", "tools", "more"] {
            s.cli(&["grant", "set", r, &format!("user:{u}"), "admin"])
                .unwrap();
        }
    }
    s.cli(&["grant", "set", "g", "user:ler", "read"]).unwrap();
    let show = || {
        let v = s.json(&["repo", "show", "g"]);
        (
            v["settings"]["members"].clone(),
            v["settings"]["description"].clone(),
        )
    };
    let before = show();
    assert_eq!(before.0, json!(["hello", "secret", "acme", "tools"]));
    // Each is shown hello, acme and tools of g.
    for (u, status, refused) in [
        ("lea", 404, "no repository g"),
        ("ler", 403, "ler may not do that on g (admin needed)"),
    ] {
        let password = format!("{u}-password");
        let who = As::User(u, &password);
        for settings in [
            json!({"members": ["acme", "tools"]}),
            json!({"members": ["tools"]}),
            json!({"members": ["hello", "secret", "tools"]}),
            json!({"members": ["tools", "hello"]}),
            json!({"members": ["hello", "tools", "acme"]}),
            json!({"members": ["hello", "tools", "more"]}),
            json!({"members": ["hello", "acme", "tools"]}),
            json!({"members": ["hello", "tools"], "description": "x"}),
            json!({"members": ["hello", "tools"], "visibility": "private"}),
            json!({"description": "x"}),
        ] {
            let (st, v, _) = call(
                &s,
                Method::PATCH,
                "/api/v1/repos/g",
                who,
                json!({ "settings": settings }),
            );
            assert_eq!(
                (st, v["error"].as_str()),
                (status, Some(refused)),
                "{u}: {settings}"
            );
            assert_eq!(show(), before, "{u}: {settings}");
        }
    }
    // Their leaves are not: as a list, and as text as the CLI sends it.
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/g",
        As::User("lea", "lea-password"),
        json!({"settings": {"members": ["hello", "tools"]}}),
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(show().0, json!(["hello", "secret", "tools"]));
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/g",
        As::User("ler", "ler-password"),
        json!({"settings": {"members": "hello"}}),
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(show(), (json!(["hello", "secret"]), before.1));
}

/// A member's writer is not its admin: its taking the member out of a
/// group is refused as any change of the group by one who is not the
/// group's admin, 404 when it may not read the group and 403 when it
/// may, and 401 to an anonymous caller; the group still serves it.
#[test]
fn group_leave_is_not_for_a_members_writer() {
    use reqwest::Method;
    let (s, pw) = group_leave_server(&["mw"]);
    s.cli(&["grant", "set", "acme", "user:mw", "write"])
        .unwrap();
    let mw = As::User("mw", "mw-password");
    // mw is shown hello and acme of g.
    let leave = json!({"settings": {"members": ["hello"]}});
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/g", mw, leave.clone());
    assert_eq!((st, v["error"].as_str()), (404, Some("no repository g")));
    s.cli(&["grant", "set", "g", "user:mw", "read"]).unwrap();
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/g", mw, leave.clone());
    assert_eq!(
        (st, v["error"].as_str()),
        (403, Some("mw may not do that on g (admin needed)"))
    );
    let r = reqwest::blocking::Client::new()
        .patch(format!("{}/api/v1/repos/g", s.api))
        .json(&leave)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert_eq!(
        s.json(&["repo", "show", "g"])["settings"]["members"],
        json!(["hello", "secret", "acme", "tools"])
    );
    let r = reqwest::blocking::Client::new()
        .get(s.url("/g/acme.txt"))
        .basic_auth("admin", Some(&pw))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "from acme");
}

/// A token limited to some repositories leaves only a group it names:
/// one limited to the member its user administers, or to that member
/// and another, is refused the leave as any change of a repository out
/// of its reach (404 `no repository g`), and g keeps its members. One
/// that names g too leaves, as one limited to nothing does.
#[test]
fn group_leave_scope_a_limited_token_leaves_only_a_group_it_names() {
    use reqwest::Method;
    let (s, _) = group_leave_server(&["lea", "ler"]);
    s.cli(&["grant", "set", "acme", "user:lea", "admin"])
        .unwrap();
    for r in ["tools", "more"] {
        s.cli(&["grant", "set", r, "user:ler", "admin"]).unwrap();
    }
    s.cli(&["grant", "set", "g", "user:ler", "read"]).unwrap();
    let token = |user: &str, repos: &[&str]| -> String {
        let v: Value = reqwest::blocking::Client::new()
            .post(format!("{}/api/v1/tokens", s.api))
            .basic_auth(user, Some(format!("{user}-password")))
            .json(&json!({"name": "t", "repos": repos, "write": true}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        v["token"].as_str().expect("a token").to_string()
    };
    let stored = || s.json(&["repo", "show", "g"])["settings"]["members"].clone();
    let leave = |tok: &str, members: &[&str]| {
        let (st, v, _) = call(
            &s,
            Method::PATCH,
            "/api/v1/repos/g",
            As::Token(tok),
            json!({"settings": {"members": members}}),
        );
        (st, v)
    };
    let all = json!(["hello", "secret", "acme", "tools"]);
    // Each is shown hello and the member it administers.
    for (user, repos) in [
        ("lea", vec!["acme"]),
        ("ler", vec!["tools"]),
        ("ler", vec!["tools", "more"]),
    ] {
        let (st, v) = leave(&token(user, &repos), &["hello"]);
        assert_eq!(
            (st, v["error"].as_str()),
            (404, Some("no repository g")),
            "{user} {repos:?}"
        );
        assert_eq!(stored(), all, "{user} {repos:?}");
    }
    let (st, v) = leave(&token("ler", &["tools", "g"]), &["hello"]);
    assert_eq!(st, 200, "{v}");
    assert_eq!(stored(), json!(["hello", "secret", "acme"]));
    let (st, v) = leave(&token("lea", &[]), &["hello"]);
    assert_eq!(st, 200, "{v}");
    assert_eq!(stored(), json!(["hello", "secret"]));
}

/// Two public groups of files repositories: `pkgs` of hello (public)
/// and acme (made private after), `lone` of acme alone; neither is
/// public to anyone, a member not being. Users: gr reads the groups
/// only, mr the groups and acme, ga is the groups' admin (and reads
/// nothing else), each with the password `<name>-password`.
fn member_names_server() -> Server {
    let s = Server::start();
    for r in ["hello", "acme"] {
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
    }
    for (g, members) in [("pkgs", "members=hello,acme"), ("lone", "members=acme")] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            members,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for u in ["gr", "mr", "ga"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    for g in ["pkgs", "lone"] {
        s.cli(&["grant", "set", g, "user:gr", "read"]).unwrap();
        s.cli(&["grant", "set", g, "user:mr", "read"]).unwrap();
        s.cli(&["grant", "set", g, "user:ga", "admin"]).unwrap();
    }
    s.cli(&["grant", "set", "acme", "user:mr", "read"]).unwrap();
    s.cli(&["repo", "set", "acme", "visibility=private"])
        .unwrap();
    s
}

/// A group's member is named only to the group's admins and to those
/// who may read the member by itself; anyone else is told how many
/// others there are. On the host's index a group's row says "group of"
/// the members the caller sees, then how many more, or how many there
/// are when it sees none; the API's repository lists the members the
/// caller sees in its settings, in order, and how many it leaves out in
/// `hidden`. The group's admin, who changes the list, sees it whole. An
/// anonymous caller is shown neither group, a member not being public.
#[test]
fn group_member_names_on_the_host_index_and_in_the_api() {
    let s = member_names_server();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let c = reqwest::blocking::Client::new();
    let who: [(&str, Option<(&str, String)>); 5] = [
        ("anonymous", None),
        ("gr", Some(("gr", "gr-password".into()))),
        ("mr", Some(("mr", "mr-password".into()))),
        ("ga", Some(("ga", "ga-password".into()))),
        ("admin", Some(("admin", pw.trim().to_string()))),
    ];
    let ask = |url: String, auth: &Option<(&str, String)>| {
        let mut r = c.get(url);
        if let Some((u, p)) = auth {
            r = r.basic_auth(u, Some(p));
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (name, auth) in &who {
        let sees = matches!(*name, "mr" | "ga" | "admin");
        let (st, index) = ask(s.url("/"), auth);
        assert_eq!(st, 200, "{name}: {index}");
        if auth.is_none() {
            let (_, all) = ask(format!("{}/api/v1/repos", s.api), auth);
            for g in ["pkgs", "lone", "acme"] {
                assert!(!index.contains(&format!(">{g}<")), "{name}: {index}");
                assert!(!all.contains(&format!("\"{g}\"")), "{name}: {all}");
            }
            for g in ["pkgs", "lone"] {
                let (st, v) = ask(format!("{}/api/v1/repos/{g}", s.api), auth);
                assert_eq!(st, 401, "{name}: {v}");
            }
            continue;
        }
        let (st, pkgs) = ask(format!("{}/api/v1/repos/pkgs", s.api), auth);
        assert_eq!(st, 200, "{name}: {pkgs}");
        let (st, lone) = ask(format!("{}/api/v1/repos/lone", s.api), auth);
        assert_eq!(st, 200, "{name}: {lone}");
        let (st, all) = ask(format!("{}/api/v1/repos", s.api), auth);
        assert_eq!(st, 200, "{name}: {all}");
        let (pkgs, lone): (Value, Value) = (
            serde_json::from_str(&pkgs).unwrap(),
            serde_json::from_str(&lone).unwrap(),
        );
        if sees {
            assert!(
                index.contains("group of hello, acme") && index.contains("group of acme"),
                "{name}: {index}"
            );
            assert_eq!(
                pkgs["settings"]["members"],
                json!(["hello", "acme"]),
                "{name}"
            );
            assert_eq!(pkgs["hidden"], json!({"members": 0}), "{name}: {pkgs}");
            assert_eq!(lone["settings"]["members"], json!(["acme"]), "{name}");
            assert_eq!(lone["hidden"], json!({"members": 0}), "{name}: {lone}");
        } else {
            assert!(
                index.contains("group of hello and 1 other member")
                    && index.contains("group of 1 member")
                    && !index.contains("acme"),
                "{name}: {index}"
            );
            assert_eq!(pkgs["settings"]["members"], json!(["hello"]), "{name}");
            assert_eq!(pkgs["hidden"], json!({"members": 1}), "{name}: {pkgs}");
            assert_eq!(lone["settings"]["members"], json!([]), "{name}");
            assert_eq!(lone["hidden"], json!({"members": 1}), "{name}: {lone}");
            assert!(!all.contains("acme"), "{name}: {all}");
        }
    }
    // A server admin's CLI shows the list whole.
    let out = s.cli(&["repo", "show", "pkgs"]).unwrap();
    assert!(out.contains("members = [\"hello\",\"acme\"]"), "{out}");
}

/// The console names a group's members as the host index and the API
/// do: its header, its Members tab, How to use and its settings (read
/// only to a reader) name only the members the viewer sees and count
/// the rest; the repository list counts them all.
#[test]
fn group_member_names_in_the_console() {
    let s = member_names_server();
    for (name, sees) in [("gr", false), ("mr", true), ("ga", true)] {
        let (c, sid, _) = console_login(&s, name, &format!("{name}-password"));
        let text = |p: &str| {
            let r = c
                .get(format!("{}{p}", s.api))
                .header("cookie", format!("pkgpod_session={sid}"))
                .send()
                .unwrap();
            assert_eq!(r.status().as_u16(), 200, "{name} {p}");
            r.text().unwrap()
        };
        let home = text("/");
        assert!(
            home.contains("2 members") && home.contains("1 member"),
            "{name}: {home}"
        );
        for p in [
            "/r/pkgs",
            "/r/pkgs/members",
            "/r/pkgs/use",
            "/r/pkgs/settings",
            "/r/lone",
            "/r/lone/members",
            "/r/lone/use",
            "/r/lone/settings",
        ] {
            let page = text(p);
            assert_eq!(page.contains("acme"), sees, "{name} {p}: {page}");
        }
        if sees {
            assert!(text("/r/pkgs").contains("hello, acme"), "{name}");
            assert!(
                text("/r/pkgs/use").contains("A group of hello, acme:"),
                "{name}"
            );
        } else {
            let page = text("/r/pkgs");
            assert!(page.contains("hello and 1 other member"), "{name}: {page}");
            let page = text("/r/lone");
            assert!(page.contains("1 member"), "{name}: {page}");
            let members = text("/r/pkgs/members");
            assert!(
                members.contains("href=\"/r/hello\"") && members.contains("1 other member"),
                "{name}: {members}"
            );
            let members = text("/r/lone/members");
            assert!(
                members.contains("1 member") && !members.contains("No members yet"),
                "{name}: {members}"
            );
            let usage = text("/r/pkgs/use");
            assert!(
                usage.contains("A group of hello and 1 other member:"),
                "{name}: {usage}"
            );
        }
    }
}

/// A group's Activity tab, open to those who may write it, names its
/// members as the rest of the console does: a change of its settings
/// (sent by the API as a list, by the CLI and the console as text) and
/// a member taken out as it was deleted name only the members the
/// viewer sees, and count the others. The group's admin sees them all.
/// No row of a group says where a member fetches from, and the server's
/// audit log is its admins' alone.
#[test]
fn group_member_names_in_the_activity_tab() {
    use reqwest::Method;
    let s = member_names_server();
    let up = format!("http://127.0.0.1:{}/files/", dead_port());
    // Public while they are added to the public group, private after.
    s.cli(&[
        "repo",
        "create",
        "gone",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "fp",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={up}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for u in ["gw", "gm"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
        s.cli(&["grant", "set", "pkgs", &format!("user:{u}"), "write"])
            .unwrap();
    }
    s.cli(&["grant", "set", "acme", "user:gm", "read"]).unwrap();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/pkgs",
        As::User("admin", pw.trim()),
        json!({"settings": {"members": ["hello", "acme", "gone", "fp"]}}),
    );
    assert_eq!(st, 200, "{v}");
    s.cli(&["repo", "set", "pkgs", "members=fp,gone,acme,hello"])
        .unwrap();
    let (c, sid, csrf) = console_login(&s, "ga", "ga-password");
    let saved = c
        .post(format!("{}/c/r/pkgs/settings", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[
            ("members", "hello\nacme\ngone\nfp"),
            ("visibility", "public"),
            ("description", "all of them"),
        ])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(saved.contains("Saved."), "{saved}");
    for r in ["gone", "fp"] {
        s.cli(&["repo", "set", r, "visibility=private"]).unwrap();
    }
    s.cli(&["repo", "delete", "gone", "-y"]).unwrap();
    let activity = |who: &str| {
        let (c, sid, _) = console_login(&s, who, &format!("{who}-password"));
        let r = c
            .get(format!("{}/r/pkgs/activity", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{who}");
        r.text().unwrap()
    };
    // Four changes of its settings: three sent, one a member deleted.
    for (who, seen, unseen) in [
        ("gw", &["hello"][..], &["acme", "gone", "fp"][..]),
        ("gm", &["hello", "acme"][..], &["gone", "fp"][..]),
        ("ga", &["hello", "acme", "gone", "fp"][..], &[][..]),
    ] {
        let page = activity(who);
        assert_eq!(page.matches("repo settings").count(), 4, "{who}: {page}");
        assert!(page.contains("all of them"), "{who}: {page}");
        for m in seen {
            assert!(page.contains(m), "{who} sees {m}: {page}");
        }
        for m in unseen {
            assert!(!page.contains(m), "{who} does not see {m}: {page}");
        }
        assert!(!page.contains("127.0.0.1"), "{who}: {page}");
        if unseen.contains(&"gone") {
            assert!(page.contains("a member deleted"), "{who}: {page}");
        } else {
            assert!(page.contains("member gone deleted"), "{who}: {page}");
        }
    }
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/audit",
        As::User("gw", "gw-password"),
        Value::Null,
    );
    assert_eq!(st, 403, "{v}");
}

/// A group of a format that has no groups is refused with one text,
/// members given or not, when it is made and when its settings change;
/// the text names the formats that have groups, in the registry's order.
/// A group of a format that has them is made and changed without
/// members.
#[test]
fn group_of_a_format_without_groups_is_refused_alike() {
    use reqwest::Method;
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    s.cli(&["repo", "create", "d", "-f", "deb"]).unwrap();
    let answer = |(st, v, _): (u16, Value, reqwest::header::HeaderMap)| {
        (st, v["error"].as_str().unwrap_or_default().to_string())
    };
    let create = |settings: Value| {
        answer(call(
            &s,
            Method::POST,
            "/api/v1/repos",
            admin,
            json!({"name": "dg", "format": "deb", "kind": "group", "settings": settings}),
        ))
    };
    let patch = |settings: Value| {
        answer(call(
            &s,
            Method::PATCH,
            "/api/v1/repos/dg",
            admin,
            json!({ "settings": settings }),
        ))
    };
    let mut got = vec![create(json!({"members": ["d"]})), create(json!({}))];
    // No request makes one: a group stored as one from a build whose
    // deb had groups would be.
    sql(
        &s,
        "INSERT INTO repos (name, format, kind, storage, settings, created)
         VALUES ('dg', 'deb', 'group', 'main', '{\"members\": [\"d\"]}', 0)",
    );
    let before = s.json(&["repo", "show", "dg"])["settings"].clone();
    got.push(patch(json!({"members": ["d"]})));
    got.push(patch(json!({"description": "changed"})));
    let refused = "deb repositories have no groups (yet): files, oci, pypi, npm, cargo, go, maven";
    assert_eq!(got, vec![(400, refused.to_string()); 4]);
    assert_eq!(s.json(&["repo", "show", "dg"])["settings"], before);
    // A files group: made and changed without members.
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/repos",
        admin,
        json!({"name": "fg", "format": "files", "kind": "group"}),
    );
    assert_eq!(st, 201, "{v}");
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/fg",
        admin,
        json!({"settings": {"description": "changed"}}),
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["settings"]["description"], json!("changed"), "{v}");
}

/// A pypi and a cargo group whose last member is a proxy: a package of
/// the proxy's upstream through the group, then from the proxy itself.
#[test]
fn group_with_a_proxy_member() {
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![
            (
                "/simple/remote-pkg/".into(),
                pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
            ),
            (
                "/re/mo/remote_crate".into(),
                format!(
                    "{}\n",
                    json!({"name": "remote_crate", "vers": "1.0.0", "deps": [],
                           "cksum": "0".repeat(64), "features": {}, "yanked": false})
                )
                .into_bytes(),
            ),
        ],
    );
    for (f, hosted, proxy, group, upstream) in [
        (
            "pypi",
            "ph",
            "pp",
            "pg",
            format!("http://127.0.0.1:{port}/simple/"),
        ),
        (
            "cargo",
            "ch",
            "cp",
            "cg",
            format!("http://127.0.0.1:{port}/"),
        ),
    ] {
        s.cli(&["repo", "create", hosted, "-f", f, "-s", "visibility=public"])
            .unwrap();
        s.cli(&[
            "repo",
            "create",
            proxy,
            "-f",
            f,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={upstream}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
        s.cli(&[
            "repo",
            "create",
            group,
            "-f",
            f,
            "-k",
            "group",
            "-s",
            &format!("members={hosted},{proxy}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let get = |p: &str| {
        let r = reqwest::blocking::get(s.url(p)).unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for repo in ["pg", "pp"] {
        let (st, body) = get(&format!("/{repo}/simple/remote-pkg/"));
        assert_eq!(st, 200, "{repo}: {body}");
        assert!(body.contains("remote_pkg-1.0.tar.gz"), "{repo}: {body}");
    }
    for repo in ["cg", "cp"] {
        let (st, body) = get(&format!("/{repo}/index/re/mo/remote_crate"));
        assert_eq!(st, 200, "{repo}: {body}");
        assert!(body.contains("\"remote_crate\""), "{repo}: {body}");
    }
}

/// A proxy member whose upstream fails stops a group's search for that
/// name: a later member's package of the same name is not served in
/// its place, and the group's 502 names neither the member nor its
/// upstream.
#[test]
fn group_stops_at_a_failing_proxy_member() {
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![(
            "/simple/shared-pkg/".into(),
            pypi_doc("shared-pkg", "shared_pkg-9.9.tar.gz"),
        )],
    );
    for (r, port) in [("pdown", dead_port()), ("pup", port)] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "pypi",
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://127.0.0.1:{port}/simple/"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for (g, members) in [("pg", "pdown,pup"), ("pg1", "pdown")] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "pypi",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let get = |p: &str| {
        let r = reqwest::blocking::get(s.url(p)).unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    assert_eq!(get("/pup/simple/shared-pkg/").0, 200);
    for g in ["pg", "pg1"] {
        let (st, body) = get(&format!("/{g}/simple/shared-pkg/"));
        assert_eq!(
            (st, body.as_str()),
            (502, format!("{g}: a member could not be asked\n").as_str())
        );
    }
}

/// A group's listing says when a member could not be read: a files
/// proxy whose upstream is down leaves the other members' entries, and
/// the answer says how many of its members could not be read, in a
/// header and in a line of the page, naming none. A directory that no
/// member read has is still not found, and says so too. A proxy whose
/// upstream answers, with the directory or without, was read; a group
/// none of whose members could be read answers as it did.
#[test]
fn group_listing_says_a_member_could_not_be_read() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "h",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let f = s.dir.path().join("own.txt");
    std::fs::write(&f, "own").unwrap();
    s.cli(&["upload", "h", f.to_str().unwrap(), "-s", "path=a/own.txt"])
        .unwrap();
    let live = stub_upstream_on(
        0,
        vec![(
            "/".into(),
            b"<html><body><a href=\"up.txt\">up.txt</a></body></html>\n".to_vec(),
        )],
    );
    for (r, port) in [("fdown", dead_port()), ("flive", live)] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "files",
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://127.0.0.1:{port}/"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for (g, members) in [("g", "fdown,h"), ("gok", "flive,h"), ("g0", "fdown")] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let ask = |m: reqwest::Method, p: &str| {
        let r = c.request(m, s.url(p)).send().unwrap();
        let said = r
            .headers()
            .get("pkgpod-incomplete")
            .map(|v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), said, r.text().unwrap())
    };
    let words = "1 of 2 members could not be read";
    for (p, entry) in [("/g/", "href=\"a/\""), ("/g/a/", "href=\"own.txt\"")] {
        let (st, said, body) = ask(reqwest::Method::GET, p);
        assert_eq!((st, said.as_deref()), (200, Some(words)), "{p}: {body}");
        assert!(
            body.contains(entry) && body.contains(&format!("Incomplete: {words}.")),
            "{p}: {body}"
        );
        assert!(!body.contains("fdown"), "{p}: {body}");
    }
    let (st, said, _) = ask(reqwest::Method::HEAD, "/g/");
    assert_eq!((st, said.as_deref()), (200, Some(words)), "HEAD /g/");
    let (st, said, body) = ask(reqwest::Method::GET, "/g/nothere/");
    assert_eq!(
        (st, said.as_deref()),
        (404, Some(words)),
        "/g/nothere/: {body}"
    );
    for (p, entry) in [
        ("/gok/", "href=\"up.txt\""),
        ("/gok/a/", "href=\"own.txt\""),
    ] {
        let (st, said, body) = ask(reqwest::Method::GET, p);
        assert_eq!((st, said.as_deref()), (200, None), "{p}: {body}");
        assert!(
            body.contains(entry) && !body.contains("could not be read"),
            "{p}: {body}"
        );
    }
    let (st, said, body) = ask(reqwest::Method::GET, "/g0/");
    assert_eq!((st, said.as_deref()), (404, None), "/g0/: {body}");
}

/// A group's listing has an ETag of the page a GET sends, a HEAD's too,
/// and answers 304 to an If-None-Match that names it (weakly too) or is
/// `*`, by GET and by HEAD, with the tag and no-cache: a client or a
/// cache in front revalidates the merged page as it does a member's
/// file. Another tag gets the page; the page sorted another way, or
/// once a member has another file, has another tag. A page that says
/// it is incomplete is tagged too, and its 304 says so as well; a
/// directory no member has is not found, untagged. A Maven group's
/// listing alike.
#[test]
fn group_listing_has_an_etag_of_its_page() {
    use sha2::Digest as _;
    let s = Server::start();
    for (r, f) in [("h", "files"), ("mh", "maven")] {
        s.cli(&["repo", "create", r, "-f", f, "-s", "visibility=public"])
            .unwrap();
    }
    let upload = |name: &str| {
        let f = s.dir.path().join(name);
        std::fs::write(&f, format!("{name}\n")).unwrap();
        s.cli(&[
            "upload",
            "h",
            f.to_str().unwrap(),
            "-s",
            &format!("path=a/{name}"),
        ])
        .unwrap();
    };
    upload("own.txt");
    s.cli(&[
        "repo",
        "create",
        "fdown",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{}/", dead_port()),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for (g, f, members) in [
        ("g", "files", "h"),
        ("gdown", "files", "fdown,h"),
        ("mg", "maven", "mh"),
    ] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            f,
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let dir = "org/acme/hello/1.0.0";
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
               <artifactId>hello</artifactId><version>1.0.0</version></project>";
    for (file, body) in [("hello-1.0.0.pom", pom), ("hello-1.0.0.jar", "hello jar")] {
        let r = c
            .put(s.url(&format!("/mh/{dir}/{file}")))
            .basic_auth("admin", Some(pw.trim()))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{file}");
    }
    // Status, ETag, Cache-Control, Pkgpod-Incomplete and body.
    let ask = |head: bool, p: &str, inm: Option<&str>| {
        let mut r = if head {
            c.head(s.url(p))
        } else {
            c.get(s.url(p))
        };
        if let Some(t) = inm {
            r = r.header("if-none-match", t);
        }
        let r = r.send().unwrap();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .map_or(String::new(), |v| v.to_str().unwrap().to_string())
        };
        let (etag, cache, said) = (h("etag"), h("cache-control"), h("pkgpod-incomplete"));
        let st = r.status().as_u16();
        (st, etag, cache, said, r.bytes().unwrap().to_vec())
    };
    let tag = |b: &[u8]| {
        let hex: String = sha2::Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        format!("\"{hex}\"")
    };
    for p in ["/g/", "/g/a/", "/gdown/", "/mg/org/acme/"] {
        let said = if p == "/gdown/" {
            "1 of 2 members could not be read"
        } else {
            ""
        };
        let (st, etag, cache, inc, body) = ask(false, p, None);
        assert_eq!(
            (st, etag.clone(), cache.as_str(), inc.as_str()),
            (200, tag(&body), "no-cache", said),
            "GET {p}"
        );
        let (st, e, _, inc, b) = ask(true, p, None);
        assert_eq!(
            (st, e.as_str(), inc.as_str(), b.len()),
            (200, etag.as_str(), said, 0),
            "HEAD {p}"
        );
        let weak = format!("W/{etag}");
        let listed = format!("\"other\", {etag}");
        for inm in [etag.as_str(), "*", weak.as_str(), listed.as_str()] {
            for head in [false, true] {
                let (st, e, cache, inc, b) = ask(head, p, Some(inm));
                assert_eq!(
                    (st, e.as_str(), cache.as_str(), inc.as_str(), b.len()),
                    (304, etag.as_str(), "no-cache", said, 0),
                    "If-None-Match {inm} {p} (HEAD {head})"
                );
            }
        }
        let (st, e, _, _, b) = ask(false, p, Some("\"other\""));
        assert_eq!(
            (st, e.as_str(), b == body),
            (200, etag.as_str(), true),
            "{p}"
        );
    }
    let (_, by_name, ..) = ask(false, "/g/a/", None);
    let (st, by_size, _, _, b) = ask(false, "/g/a/?sort=size&order=desc", None);
    assert_eq!((st, by_size.clone()), (200, tag(&b)));
    assert_ne!(by_size, by_name, "sorted by size");
    upload("two.txt");
    let (st, now, _, _, b) = ask(false, "/g/a/", Some(&by_name));
    assert_eq!((st, now.clone()), (200, tag(&b)), "after an upload");
    assert_ne!(now, by_name, "after an upload");
    assert!(String::from_utf8_lossy(&b).contains("two.txt"));
    for inm in [None, Some("*")] {
        let (st, e, ..) = ask(false, "/g/nothere/", inm);
        assert_eq!((st, e.as_str()), (404, ""), "/g/nothere/ {inm:?}");
    }
}

/// A group's write refusal names no member: every caller who logged in
/// and may read the group (at a public group whose first member is
/// private) is told it is read only, with the methods it takes, in the
/// JSON npm reads a registry's reason from; an anonymous one is asked to
/// log in first. npm's own endpoints answer as a hosted registry's do:
/// `npm audit`'s 404 to every caller who may read the group; this one
/// is not public, a member not being, so an anonymous caller is asked
/// to log in there too.
#[test]
fn group_refusals_name_no_member() {
    let s = Server::start();
    // Made private once the public group lists it.
    s.cli(&[
        "repo",
        "create",
        "sec",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pub",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "npm",
        "-k",
        "group",
        "-s",
        "members=sec,pub",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "set", "sec", "visibility=private"])
        .unwrap();
    let w = s
        .cli(&["token", "create", "gw", "--repos", "g", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let doc = json!({"name": "hello", "versions": {}}).to_string();
    for (m, p) in [
        (reqwest::Method::PUT, "/g/hello"),
        (reqwest::Method::PUT, "/g/@team%2fhello"),
        (reqwest::Method::DELETE, "/g/hello/-rev/1-x"),
        (reqwest::Method::POST, "/g/hello"),
    ] {
        for t in [None, Some(w.as_str())] {
            let mut b = c.request(m.clone(), s.url(p)).body(doc.clone());
            if let Some(t) = t {
                b = b.bearer_auth(t);
            }
            let r = b.send().unwrap();
            let st = r.status().as_u16();
            let allow = r
                .headers()
                .get("allow")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let body = r.text().unwrap();
            let want = match t {
                Some(_) => (
                    405,
                    r#"{"error":"g is a group: it is read only"}"#,
                    Some("GET, HEAD"),
                ),
                None => (401, r#"{"error":"authentication required"}"#, None),
            };
            assert_eq!((st, body.as_str(), allow.as_deref()), want, "{m} {p} {t:?}");
        }
    }
    for (t, st) in [(None, 401), (Some(w.as_str()), 404)] {
        let mut b = c
            .post(s.url("/g/-/npm/v1/security/audits/quick"))
            .body("{}");
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        assert_eq!(b.send().unwrap().status().as_u16(), st, "{t:?}");
    }
}

/// An npm, cargo or go group's address answers the group's own note:
/// how many members it lists and how a client reads through it, the
/// same to every caller who may read it, with no member's name, no
/// publish line and no proxy's upstream. Callers who may not read the
/// group are refused as before, at a public group with a private member
/// as at a private group.
#[test]
fn group_answers_its_own_note() {
    let s = Server::start();
    // The proxy members' upstream: nothing listens there.
    let dead = format!("127.0.0.1:{}/", dead_port());
    let c = reqwest::blocking::Client::new();
    for (f, p) in [("npm", "n"), ("cargo", "c"), ("go", "g")] {
        let (sec, publ, up) = (format!("{p}sec"), format!("{p}pub"), format!("{p}up"));
        // Made private once the public group lists it.
        s.cli(&["repo", "create", &sec, "-f", f, "-s", "visibility=public"])
            .unwrap();
        s.cli(&["repo", "create", &publ, "-f", f, "-s", "visibility=public"])
            .unwrap();
        s.cli(&[
            "repo",
            "create",
            &up,
            "-f",
            f,
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://{dead}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
        // A public group whose first member is private, and a private
        // group of one member.
        let (g, one) = (format!("{p}g"), format!("{p}one"));
        for (name, members, public) in [
            (&g, format!("{sec},{publ},{up}"), "true"),
            (&one, publ.clone(), "false"),
        ] {
            s.cli(&[
                "repo",
                "create",
                name,
                "-f",
                f,
                "-k",
                "group",
                "-s",
                &format!("members={members}"),
                "-s",
                &visibility_of(public),
            ])
            .unwrap();
        }
        s.cli(&["repo", "set", &sec, "visibility=private"]).unwrap();
        let token = |repos: &str| {
            s.cli(&["token", "create", repos, "--repos", repos])
                .unwrap()
                .trim()
                .to_string()
        };
        let (gt, onet, other) = (token(&g), token(&one), token(&publ));
        for (g, n, ts) in [
            (&g, "3 repositories", vec![Some(&gt)]),
            (&one, "1 repository", vec![Some(&onet)]),
        ] {
            let base = s.url(&format!("/{g}/"));
            let lines = match f {
                "npm" => format!("  npm install --registry {base} <package>\n"),
                "cargo" => format!(
                    "  # .cargo/config.toml\n  [registries.{g}]\n  index = \"sparse+{base}index/\"\n"
                ),
                _ => format!("  GOPROXY={base}\n  GONOSUMDB=<your module prefix>\n"),
            };
            let (n, what) = n.split_once(' ').unwrap();
            let note = format!(
                "{g}: a group of {n} {f} {what}, read through: for each package the first of them that has it answers.\n\n{lines}\nPublish to a hosted repository.\n"
            );
            for path in [format!("/{g}"), format!("/{g}/")] {
                for t in &ts {
                    let auth = |b: reqwest::blocking::RequestBuilder| match t {
                        Some(t) => b.bearer_auth(t),
                        None => b,
                    };
                    let r = auth(c.get(s.url(&path))).send().unwrap();
                    let st = r.status().as_u16();
                    let body = r.text().unwrap();
                    assert_eq!((st, body.as_str()), (200, note.as_str()), "{path} {t:?}");
                    for m in [&sec, &publ, &up, &dead] {
                        assert!(!body.contains(m.as_str()), "{path}: names {m}: {body}");
                    }
                    let r = auth(c.head(s.url(&path))).send().unwrap();
                    let len = r
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    assert_eq!(
                        (r.status().as_u16(), len),
                        (200, Some(note.len().to_string())),
                        "HEAD {path} {t:?}"
                    );
                }
            }
        }
        // Refused as before: anonymously (401), and by a token for
        // another repository (404).
        for path in [
            format!("/{one}"),
            format!("/{one}/"),
            format!("/{g}"),
            format!("/{g}/"),
        ] {
            let r = c.get(s.url(&path)).send().unwrap();
            assert_eq!(r.status().as_u16(), 401, "{path}");
            let r = c.get(s.url(&path)).bearer_auth(&other).send().unwrap();
            assert_eq!(r.status().as_u16(), 404, "{path}");
        }
    }
}

/// A pypi or maven group whose first member is a proxy answers its
/// address with its own words, not with the proxy's note (the proxy's
/// name and upstream): pypi with the group's note, the same to every
/// caller who may read it, and maven, without the slash, with the
/// redirect to its listing. With a hosted member first, pypi answers
/// its note too, not the member's redirect and project list; maven
/// the redirect, then the listing.
#[test]
fn group_address_shows_no_proxy_note() {
    let s = Server::start();
    // The proxy members' upstream: nothing listens there.
    let dead = format!("127.0.0.1:{}/", dead_port());
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    for (f, p) in [("pypi", "p"), ("maven", "m")] {
        // The pypi member's wheel is made with python3.
        if f == "pypi" && !have("python3") {
            continue;
        }
        let (up, publ) = (format!("{p}up"), format!("{p}pub"));
        s.cli(&["repo", "create", &publ, "-f", f, "-s", "visibility=public"])
            .unwrap();
        s.cli(&[
            "repo",
            "create",
            &up,
            "-f",
            f,
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://{dead}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
        if f == "pypi" {
            let w = make_dist(&d, "hello", "1.0", "wheel", "", 0);
            s.cli(&["upload", &publ, w.to_str().unwrap()]).unwrap();
        } else {
            let dir = "org/acme/hello/1.0.0";
            let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
                       <artifactId>hello</artifactId><version>1.0.0</version></project>";
            for (file, body) in [("hello-1.0.0.pom", pom), ("hello-1.0.0.jar", "hello")] {
                let r = c
                    .put(s.url(&format!("/{publ}/{dir}/{file}")))
                    .basic_auth("admin", Some(pw.trim()))
                    .body(body)
                    .send()
                    .unwrap();
                assert_eq!(r.status().as_u16(), 201, "{file}");
            }
        }
        // The proxy first, and the hosted member first.
        let (g, mix) = (format!("{p}g"), format!("{p}mix"));
        for (name, members) in [(&g, format!("{up},{publ}")), (&mix, format!("{publ},{up}"))] {
            s.cli(&[
                "repo",
                "create",
                name,
                "-f",
                f,
                "-k",
                "group",
                "-s",
                &format!("members={members}"),
                "-s",
                "visibility=public",
            ])
            .unwrap();
        }
        let token = s
            .cli(&["token", "create", &g, "--repos", &format!("{g},{mix}")])
            .unwrap()
            .trim()
            .to_string();
        for t in [None, Some(&token)] {
            // Status, Location, Content-Type, Content-Length, body.
            let ask = |head: bool, path: &str| {
                let b = if head {
                    c.head(s.url(path))
                } else {
                    c.get(s.url(path))
                };
                let b = match t {
                    Some(t) => b.bearer_auth(t),
                    None => b,
                };
                let r = b.send().unwrap();
                let h = |n: &str| {
                    r.headers()
                        .get(n)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string()
                };
                let (loc, ty, len) = (h("location"), h("content-type"), h("content-length"));
                (r.status().as_u16(), loc, ty, len, r.text().unwrap())
            };
            if f == "pypi" {
                for g in [&g, &mix] {
                    let base = s.url(&format!("/{g}/"));
                    let note = format!(
                        "{g}: a group of 2 pypi repositories, read through: for each package the first of them that has it answers.\n\n  pip install --index-url {base}simple/ <project>\n\nPublish to a hosted repository.\n"
                    );
                    for path in [format!("/{g}"), format!("/{g}/")] {
                        let (st, _, _, _, body) = ask(false, &path);
                        assert_eq!((st, body.as_str()), (200, note.as_str()), "{path} {t:?}");
                        for m in [&up, &publ, &dead] {
                            assert!(!body.contains(m.as_str()), "{path}: names {m}: {body}");
                        }
                        let (st, _, _, len, _) = ask(true, &path);
                        assert_eq!(
                            (st, len),
                            (200, note.len().to_string()),
                            "HEAD {path} {t:?}"
                        );
                    }
                }
                continue;
            }
            for head in [false, true] {
                let (st, loc, _, _, body) = ask(head, &format!("/{g}"));
                assert_eq!(
                    (st, loc.as_str(), body.as_str()),
                    (308, format!("/{g}/").as_str(), ""),
                    "/{g} head {head} {t:?}"
                );
            }
            let (st, _, ty, _, _) = ask(false, &format!("/{g}/"));
            assert_eq!(
                (st, ty.as_str()),
                (200, "text/html; charset=utf-8"),
                "/{g}/"
            );
            let (st, loc, _, _, _) = ask(false, &format!("/{mix}"));
            assert_eq!((st, loc), (308, format!("/{mix}/")), "/{mix} {t:?}");
            let (st, _, ty, _, _) = ask(false, &format!("/{mix}/"));
            assert_eq!(
                (st, ty.as_str()),
                (200, "text/html; charset=utf-8"),
                "/{mix}/"
            );
        }
    }
}

/// A group's npm and cargo search is paged after the merge: each member
/// is asked for its hits from the first, a name keeps the first
/// member's entry, and the caller's page is cut from the merged hits,
/// whose count is the total. The answer is revalidated, as a hosted
/// search's is, and npm's says when in whole seconds.
#[test]
fn group_search_pages_after_the_merge() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let c = reqwest::blocking::Client::new();
    for (f, members, g) in [("npm", ["sa", "sb"], "sg"), ("cargo", ["ca", "cb"], "cg")] {
        for r in members {
            s.cli(&["repo", "create", r, "-f", f, "-s", "visibility=public"])
                .unwrap();
        }
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            f,
            "-k",
            "group",
            "-s",
            &format!("members={}", members.join(",")),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let w = s
        .cli(&["token", "create", "w", "--repos", "sa,sb,ca,cb", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // Both members have both-pkg: the group's is the first's.
    for (r, n, v) in [
        ("sa", "alpha-pkg", "1.0.0"),
        ("sa", "both-pkg", "1.0.0"),
        ("sb", "both-pkg", "2.0.0"),
        ("sb", "beta-pkg", "1.0.0"),
        ("sb", "gamma-pkg", "1.0.0"),
    ] {
        let tgz = format!("{n} {v}").into_bytes();
        let doc = json!({
            "name": n,
            "versions": {v: {"name": n, "version": v}},
            "dist-tags": {"latest": v},
            "_attachments": {format!("{n}-{v}.tgz"): {"data": b64(&tgz), "length": tgz.len()}},
        });
        let r = c
            .put(s.url(&format!("/{r}/{n}")))
            .bearer_auth(&w)
            .json(&doc)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{n} {v}: {}", r.text().unwrap());
    }
    let cache = |r: &reqwest::blocking::Response| {
        r.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let npm = |q: &str| {
        let r = c
            .get(s.url(&format!("/sg/-/v1/search?{q}")))
            .send()
            .unwrap();
        let (st, cc) = (r.status().as_u16(), cache(&r));
        let body = r.text().unwrap();
        let v: Value = serde_json::from_str(&body).unwrap();
        let names: Vec<String> = v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                let p = &o["package"];
                format!(
                    "{}@{}",
                    p["name"].as_str().unwrap(),
                    p["version"].as_str().unwrap()
                )
            })
            .collect();
        (st, cc, names, v["total"].clone(), v, body)
    };
    let all = [
        "alpha-pkg@1.0.0",
        "both-pkg@1.0.0",
        "beta-pkg@1.0.0",
        "gamma-pkg@1.0.0",
    ];
    for (q, want) in [
        ("text=pkg", &all[..]),
        ("text=pkg&size=2&from=1", &all[1..3]),
        ("text=pkg&from=3", &all[3..]),
        ("text=pkg&size=0", &all[..1]),
        ("text=pkg&from=9", &all[..0]),
    ] {
        let (st, cc, names, total, _, body) = npm(q);
        assert_eq!(
            (st, cc.as_str(), names, total),
            (
                200,
                "no-cache",
                want.iter().map(|w| w.to_string()).collect::<Vec<_>>(),
                json!(4)
            ),
            "npm {q}: {body}"
        );
    }
    let (_, _, _, _, v, body) = npm("text=pkg");
    let t = v["time"].as_str().unwrap_or("");
    let whole = t.len() == 24
        && t.ends_with(".000Z")
        && t.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            19..=23 => true,
            _ => b.is_ascii_digit(),
        });
    assert!(whole, "the time in whole seconds: {t}");
    let r = c.head(s.url("/sg/-/v1/search?text=pkg")).send().unwrap();
    let len = r
        .headers()
        .get("content-length")
        .map(|v| v.to_str().unwrap().to_string());
    assert_eq!(
        (r.status().as_u16(), cache(&r), len),
        (200, "no-cache".into(), Some(body.len().to_string())),
        "HEAD of the search"
    );
    // cargo: a publish as cargo sends it, of a .crate made with tar.
    let dir = s.dir.path().join("crates");
    for (r, n, v) in [
        ("ca", "alpha_crate", "1.0.0"),
        ("ca", "both_crate", "1.0.0"),
        ("cb", "both_crate", "2.0.0"),
        ("cb", "beta_crate", "1.0.0"),
        ("cb", "gamma_crate", "1.0.0"),
    ] {
        let top = format!("{n}-{v}");
        std::fs::create_dir_all(dir.join(r).join(&top)).unwrap();
        std::fs::write(
            dir.join(r).join(&top).join("Cargo.toml"),
            format!("[package]\nname = \"{n}\"\nversion = \"{v}\"\n"),
        )
        .unwrap();
        let file = dir.join(r).join(format!("{top}.crate"));
        let ok = Command::new("tar")
            .arg("-czf")
            .arg(&file)
            .arg("-C")
            .arg(dir.join(r))
            .arg(&top)
            .status()
            .unwrap()
            .success();
        assert!(ok, "tar {top}");
        let krate = std::fs::read(&file).unwrap();
        let meta = json!({"name": n, "vers": v, "deps": []}).to_string();
        let mut body = (meta.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(meta.as_bytes());
        body.extend_from_slice(&(krate.len() as u32).to_le_bytes());
        body.extend_from_slice(&krate);
        let r = c
            .put(s.url(&format!("/{r}/api/v1/crates/new")))
            .header("authorization", &w)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{top}: {}", r.text().unwrap());
    }
    let all = [
        "alpha_crate@1.0.0",
        "both_crate@1.0.0",
        "beta_crate@1.0.0",
        "gamma_crate@1.0.0",
    ];
    // With no query (none, an empty one, the address with its slash),
    // the hosted search lists every crate: so does the merge.
    for (q, want) in [
        ("?q=crate", &all[..]),
        ("?q=crate&per_page=2&page=2", &all[2..]),
        ("?q=crate&per_page=3", &all[..3]),
        ("?q=crate&per_page=0", &all[..1]),
        ("?q=crate&per_page=2&page=3", &all[..0]),
        ("?q=crate&page=0", &all[..]),
        ("", &all[..]),
        ("?", &all[..]),
        ("/", &all[..]),
        ("?per_page=2&page=2", &all[2..]),
    ] {
        for head in [false, true] {
            let u = s.url(&format!("/cg/api/v1/crates{q}"));
            let r = if head { c.head(u) } else { c.get(u) }.send().unwrap();
            let (st, cc) = (r.status().as_u16(), cache(&r));
            if head {
                assert_eq!((st, cc.as_str()), (200, "no-cache"), "cargo HEAD {q}");
                continue;
            }
            let body = r.text().unwrap();
            let v: Value = serde_json::from_str(&body).unwrap();
            let names: Vec<String> = v["crates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    format!(
                        "{}@{}",
                        c["name"].as_str().unwrap(),
                        c["max_version"].as_str().unwrap()
                    )
                })
                .collect();
            assert_eq!(
                (st, cc.as_str(), names, &v["meta"]["total"]),
                (
                    200,
                    "no-cache",
                    want.iter().map(|w| w.to_string()).collect::<Vec<_>>(),
                    &json!(4)
                ),
                "cargo {q}: {body}"
            );
        }
    }
}
