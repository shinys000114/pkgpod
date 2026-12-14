// SPDX-License-Identifier: AGPL-3.0-only

//! Groups: members, consent, leaving, member names and listings, and
//! writes through a group to its deploy member (`deploy_`). A group's
//! write refusals without one are
//! rights::write_to_a_proxy_or_group_asks_to_log_in_then_says_it_is_read_only.

use pkgpod_deb::testutil::have;
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// User u, the admin of group g in the tests of members.
const U: As = As::User("u", "u-password");

/// g's settings changed by the API, as `who`: the status and answer.
fn patch_g(s: &Server, who: As, settings: Value) -> (u16, Value) {
    let body = json!({ "settings": settings });
    let (st, v, _) = call(s, Method::PATCH, "/api/v1/repos/g", who, body);
    (st, v)
}

/// Group g's setting `k`, as stored.
fn g_setting(s: &Server, k: &str) -> Value {
    s.json(&["repo", "show", "g"])["settings"][k].clone()
}

/// Makes group g of files repositories `members` (there already), and
/// user u its admin.
fn g_with_admin_u(s: &Server, members: &str) {
    cli_ok(
        s,
        &format!("repo create g --format files -k group -s members={members}"),
    );
    add_users(s, &["u"]);
    cli_ok(s, "grant set g user:u admin");
}

/// A group of files repositories: the first member with a path answers;
/// listings show all; who may set members and read through it.
#[test]
fn group_of_files_repositories() {
    let s = Server::start();
    cli_ok(&s, "repo create a --format files");
    cli_ok(&s, "repo create b --format files -s visibility=public");
    let w = cli_token(&s, "w --repos a,b --write");
    for (p, body) in [
        ("/a/shared.txt", "from a"),
        ("/a/only-a/x.txt", "x"),
        ("/b/shared.txt", "from b"),
        ("/b/only-b/y.txt", "y"),
    ] {
        let r = send_as(Method::PUT, &s.url(p), Who::Basic(&w), body);
        assert_eq!(r.status, 201, "{p}");
    }
    cli_ok(&s, "repo create g --format files -k group -s members=a,b");
    // A token for the group alone reads through it, not the members.
    let gt = cli_token(&s, "r --repos g");
    let gr = Who::Basic(&gt);
    let get = |p: &str, who: Who| {
        let r = send_as(Method::GET, &s.url(p), who, "");
        (r.status, r.body)
    };
    assert_eq!(get("/g/shared.txt", gr), (200, "from a".into()));
    assert_eq!(get("/g/only-b/y.txt", gr), (200, "y".into()));
    let (st, list) = get("/g/", gr);
    assert_eq!(st, 200);
    for n in ["shared.txt", "only-a/", "only-b/"] {
        assert!(list.contains(&format!("href=\"{n}\"")), "{n}: {list}");
    }
    assert_ne!(get("/a/shared.txt", gr).0, 200);
    assert_eq!(get("/g/nothing.txt", gr).0, 404);
    assert_eq!(get("/g/@first/shared.txt", gr).0, 404);
    assert_eq!(get("/g/shared.txt", Who::Anon).0, 401);
    // Read through, downloads count on the member.
    assert_eq!(s.json(&["downloads", "a"])["total"], 1);
    assert_eq!(s.json(&["downloads", "g"])["total"], 0);
    // Publishing goes to a member: the group is read only.
    let r = send_as(Method::PUT, &s.url("/g/new.txt"), gr, "x");
    let refused = "g is a group: it is read only\n";
    assert_eq!((r.status, r.body.as_str()), (405, refused));
    // A public group with a member made private is not public:
    // anonymous callers are asked to log in, its readers read every
    // member.
    cli_each(
        &s,
        "repo set a visibility=public
         repo set g visibility=public
         repo set a visibility=private",
    );
    assert_eq!(get("/g/shared.txt", Who::Anon).0, 401);
    assert_eq!(get("/g/only-a/x.txt", Who::Anon).0, 401);
    assert_eq!(get("/g/shared.txt", gr), (200, "from a".into()));
    assert_eq!(get("/g/only-a/x.txt", gr), (200, "x".into()));
    // Its status and badges say what it is, a group of two, not an
    // empty repository; it is not public.
    let st = s.json(&["status", "g"]);
    assert_eq!((&st["kind"], &st["members"]), (&json!("group"), &json!(2)));
    assert!(st["packages"].is_null() && st["version"].is_null(), "{st}");
    assert_eq!(st["visibility"], json!("private"), "{st}");
    let out = cli_ok(&s, "status g");
    let says = out.contains("group of 2\n") && !out.contains("packages");
    assert!(says, "{out}");
    for b in [
        "status.svg",
        "packages.svg",
        "version.svg",
        "version.svg?package=shared.txt",
    ] {
        let p = format!("/.well-known/pkgpod/badges/g/{b}");
        let (st, svg) = get(&p, gr);
        assert!(st == 200 && svg.contains(">group of 2<"), "{b}: {st} {svg}");
        assert_eq!(get(&p, Who::Anon).0, 404, "{b}");
    }
    let badge = s.url("/.well-known/pkgpod/badges/g/status.svg");
    assert_eq!(send_as(Method::HEAD, &badge, gr, "").status, 200);
    // Members: existing, of the format, not groups (who may read them is
    // group_members_added_are_refused_as_the_admin_may_see_them's).
    let e = cli_fails(
        &s,
        "repo create g2 --format files -k group -s members=nosuch",
    );
    assert!(e.contains("no repository nosuch"), "{e}");
    cli_ok(&s, "repo create n --format npm");
    let e = cli_fails(&s, "repo set g members=a,n");
    assert!(e.contains("n is of format npm, not files"), "{e}");
    let e = cli_fails(&s, "repo set g members=g");
    assert!(e.contains("own member"), "{e}");
    let e = cli_fails(&s, "repo create dg --format deb -k group");
    assert!(e.contains("deb repositories have no groups (yet)"), "{e}");
    // The console's pages of a group.
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
    let body = con.page("/r/g");
    assert!(
        body.contains("Members") && body.contains("One address for a and b."),
        "{body}"
    );
    let body = con.page("/r/g/members");
    assert!(body.contains("href=\"/r/a\""), "{body}");
    con.page("/r/g/use");
    con.page("/r/g/settings");
    let f = s.json(&["repo", "formats"]);
    let files = f.as_array().unwrap().iter().find(|x| x["id"] == "files");
    let files = files.unwrap();
    let kinds = files["kinds"].as_array().unwrap();
    assert!(kinds.contains(&json!("group")), "{files}");
    let group = files["settings"]["group"].to_string();
    assert!(group.contains("members"), "{files}");
    // A deleted member leaves its groups.
    cli_ok(&s, "repo delete a -y");
    assert_eq!(g_setting(&s, "members"), json!(["b"]));
    assert_eq!(get("/g/shared.txt", gr), (200, "from b".into()));
    let (_, svg) = get("/.well-known/pkgpod/badges/g/status.svg", Who::Anon);
    assert!(svg.contains(">group of 1<"), "{svg}");
}

/// A group's members are checked where a change adds them, not where it
/// keeps, moves or takes them out: its admin u, who may read one member
/// (acme) and not another (b), saves the group's settings with both
/// listed (as the console sends them), moves them, and still does once
/// it has no role on acme; takes them out; but adds none it may not
/// read, and acme, put back, only with admin on it.
#[test]
fn group_members_are_checked_where_added_not_where_kept() {
    let s = Server::start();
    cli_ok(&s, "repo create hello --format files -s visibility=public");
    for r in ["acme", "b", "c"] {
        cli_ok(&s, &format!("repo create {r} --format files"));
    }
    g_with_admin_u(&s, "hello,acme,b");
    cli_ok(&s, "grant set acme user:u read");
    let all = json!(["hello", "acme", "b"]);
    // Another setting, the members as they are: kept, not checked.
    let (st, v) = patch_g(&s, U, json!({"description": "api", "members": all}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "description"), json!("api"));
    assert_eq!(g_setting(&s, "members"), all);
    // An added member u may not read is refused, as one there is not.
    let (st, v) = patch_g(&s, U, json!({"members": ["hello", "acme", "b", "c"]}));
    assert_eq!(st, 404, "{v}");
    assert!(v.to_string().contains("no repository c"), "{v}");
    assert_eq!(g_setting(&s, "members"), all);
    // The console's save sends every field, the members too.
    let con = ConsoleUser::login(&s, "u", "u-password");
    let save = |members: &str| {
        let form = [("description", "console"), ("members", members)];
        con.post("/c/r/g/settings", &form).body
    };
    let saved = save("hello, acme, b");
    assert!(saved.contains("Saved."), "{saved}");
    assert_eq!(g_setting(&s, "description"), json!("console"));
    let saved = save("hello, acme, b, c");
    assert!(saved.contains("no repository c"), "{saved}");
    assert_eq!(g_setting(&s, "members"), all);
    // Moved, by one who reads acme.
    let moved = json!(["acme", "hello", "b"]);
    let (st, v) = patch_g(&s, U, json!({ "members": moved }));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "members"), moved);
    // Kept and moved back by one with no role on acme at all: through
    // the API with another setting, and the console's save.
    cli_ok(&s, "grant delete acme user:u -y");
    let (st, v) = patch_g(&s, U, json!({"description": "api", "members": moved}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "description"), json!("api"));
    let saved = save("hello\r\nacme\r\nb\r\n");
    assert!(saved.contains("Saved."), "{saved}");
    assert_eq!(g_setting(&s, "description"), json!("console"));
    assert_eq!(g_setting(&s, "members"), all);
    // Taken out: a member removed is not checked either.
    let (st, v) = patch_g(&s, U, json!({"members": ["hello"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["hello"]));
    // Out of the list, each is added again if put back, so asked again.
    let (st, v) = patch_g(&s, U, json!({"members": ["hello", "b"]}));
    assert_eq!(st, 404, "{v}");
    assert!(v.to_string().contains("no repository b"), "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["hello"]));
    cli_ok(&s, "grant set acme user:u write");
    let (st, v) = patch_g(&s, U, json!({"members": ["hello", "acme"]}));
    assert_eq!(st, 403, "{v}");
    let refused = "adding acme needs admin on it: it is not public";
    assert!(v.to_string().contains(refused), "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["hello"]));
    cli_ok(&s, "grant set acme user:u admin");
    let (st, v) = patch_g(&s, U, json!({"members": ["hello", "acme"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["hello", "acme"]));
}

/// A group's members given as text are the names the engine stores: a
/// list split at commas, spaces and line ends (the CLI's `a b`, a
/// console's one per line), each checked as the name it is.
#[test]
fn group_members_given_as_text_are_checked_as_stored() {
    let s = Server::start();
    cli_ok(&s, "repo create a --format files");
    cli_ok(&s, "repo create b --format files");
    // One per line, at create.
    s.cli(&[
        "repo",
        "create",
        "g",
        "--format",
        "files",
        "-k",
        "group",
        "-s",
        "members=a\nb",
    ])
    .unwrap();
    assert_eq!(g_setting(&s, "members"), json!(["a", "b"]));
    // Between spaces, at a change that adds one.
    cli_ok(&s, "repo set g members=b");
    s.cli(&["repo", "set", "g", "members=b a"]).unwrap();
    assert_eq!(g_setting(&s, "members"), json!(["b", "a"]));
    // The console's form, one per line as a browser sends a text box.
    cli_ok(&s, "repo set g members=a");
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
    let saved = con.post("/c/r/g/settings", &[("members", "a\r\nb\r\n")]);
    assert!(saved.body.contains("Saved."), "{}", saved.body);
    assert_eq!(g_setting(&s, "members"), json!(["a", "b"]));
    // A name there is not, among them, is refused as itself.
    let e = s
        .cli(&["repo", "set", "g", "members=a b nosuch"])
        .unwrap_err();
    assert!(e.contains("no repository nosuch"), "{e}");
    assert_eq!(g_setting(&s, "members"), json!(["a", "b"]));
}

/// A member a group's admin adds is refused as it may see it. One it may
/// not read is refused as one there is not, with the same status and
/// text, which name only what was given: not whether it is there, its
/// format, that it is a group or that it is not public. One it may read
/// is told apart: of another format, a group; and, not being public, it
/// is added only by its admin (read or write on it are not enough), as
/// its readers then read it through the group: 403 naming it by the
/// API, the CLI and the console alike, the group keeping its members. A
/// public member needs read alone, which anyone has.
#[test]
fn group_members_added_are_refused_as_the_admin_may_see_them() {
    let s = Server::start();
    cli_ok(&s, "repo create tools --format files -s visibility=public");
    for r in ["a", "p", "acme"] {
        cli_ok(&s, &format!("repo create {r} --format files"));
    }
    cli_each(
        &s,
        "repo create n --format npm
         repo create rn --format npm
         repo create hg --format files -k group -s members=a
         repo create rg --format files -k group -s members=a",
    );
    g_with_admin_u(&s, "a");
    for r in ["a", "rn", "rg", "acme"] {
        cli_ok(&s, &format!("grant set {r} user:u read"));
    }
    let members = || g_setting(&s, "members");
    // Not there; there and not readable by u: of the group's format, of
    // another, a group. One answer, status and text, but for the name.
    let added = |m: &str| {
        let r = reqwest::blocking::Client::new()
            .patch(format!("{}/api/v1/repos/g", s.api))
            .basic_auth("u", Some("u-password"))
            .json(&json!({"settings": {"members": ["a", m]}}))
            .send()
            .unwrap();
        (r.status().as_u16(), without_id(&r.text().unwrap()))
    };
    let (st, nosuch) = added("nosuch");
    assert_eq!(st, 404, "{nosuch}");
    assert!(nosuch.contains("no repository nosuch"), "{nosuch}");
    assert!(!nosuch.contains("public"), "{nosuch}");
    for m in ["p", "n", "hg"] {
        assert_eq!(added(m), (404, nosuch.replace("nosuch", m)), "{m}");
    }
    // What u may read is said what it is.
    let refused = "adding acme needs admin on it: it is not public";
    for (m, want) in [
        ("rn", "rn is of format npm, not files"),
        ("rg", "rg is a group: groups are not members"),
        ("acme", refused),
    ] {
        let (st, v) = patch_g(&s, U, json!({"members": ["a", m]}));
        let st_want = if m == "acme" { 403 } else { 400 };
        assert_eq!(st, st_want, "{m}: {v}");
        assert!(v.to_string().contains(want), "{m}: {v}");
    }
    assert_eq!(members(), json!(["a"]));
    // Nor write on acme; the CLI with u's token of role admin and the
    // console's save are told alike.
    cli_ok(&s, "grant set acme user:u write");
    let (st, v) = patch_g(&s, U, json!({"members": ["a", "acme"]}));
    assert_eq!(st, 403, "{v}");
    assert!(v.to_string().contains(refused), "{v}");
    let tok = admin_token_of(&s, "u", "u-password");
    let out = s
        .cmd()
        .env("PKGPOD_TOKEN", &tok)
        .args(["repo", "set", "g", "members=a acme"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains(refused), "{err}");
    let con = ConsoleUser::login(&s, "u", "u-password");
    let save = |m: &str| con.post("/c/r/g/settings", &[("members", m)]).body;
    let saved = save("a\r\nacme\r\n");
    assert!(saved.contains(refused), "{saved}");
    let nosuch = save("a, nosuch");
    assert!(nosuch.contains("no repository nosuch"), "{nosuch}");
    assert_eq!(save("a, p"), nosuch.replace("nosuch", "p"));
    assert_eq!(members(), json!(["a"]));
    // A public member needs read alone: tools, where u has no role.
    let (st, v) = patch_g(&s, U, json!({"members": ["a", "tools"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(members(), json!(["a", "tools"]));
    // acme's admin adds it.
    cli_ok(&s, "grant set acme user:u admin");
    let (st, v) = patch_g(&s, U, json!({"members": ["a", "tools", "acme"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(members(), json!(["a", "tools", "acme"]));
}

/// Files repositories hello (public), secret, acme, tools and more (not
/// public), the first four each with a file `<name>.txt` that reads
/// `from <name>`; `g`, a group of hello, secret, acme and tools, not
/// public. `users` are added with no role, each with the password
/// `<name>-password`. Returns the server and the admin's password.
fn group_leave_server(users: &[&str]) -> (Server, String) {
    let s = Server::start();
    let pw = admin_password(&s);
    cli_ok(&s, "repo create hello --format files -s visibility=public");
    for r in ["secret", "acme", "tools", "more"] {
        cli_ok(&s, &format!("repo create {r} --format files"));
    }
    for r in ["hello", "secret", "acme", "tools"] {
        let url = s.url(&format!("/{r}/{r}.txt"));
        let put = send_as(
            Method::PUT,
            &url,
            Who::Pw("admin", &pw),
            format!("from {r}"),
        );
        assert_eq!(put.status, 201, "{r}");
    }
    cli_ok(
        &s,
        "repo create g --format files -k group -s members=hello,secret,acme,tools",
    );
    add_users(&s, users);
    (s, pw)
}

/// A member's admin takes it out of a group it does not administer
/// ("Leave"): a change of the group's settings that only takes out
/// members the caller administers, the list sent as the caller is
/// shown it (members it does not see stay where they are), through the
/// API or `repo set` with a token of role admin. The group no longer
/// serves it. One who may not read the group is answered its name,
/// format and kind alone; one who may, the group as it sees it. The
/// group's Activity tab shows each change under the caller's name, its
/// members named as to any viewer.
#[test]
fn group_leave_a_members_admin_takes_it_out() {
    let (s, pw) = group_leave_server(&["lea", "ler", "gw"]);
    cli_each(
        &s,
        "grant set acme user:lea admin
         grant set tools user:ler admin
         grant set g user:ler read
         grant set g user:gw write",
    );
    let through = |f: &str| {
        let url = s.url(&format!("/g/{f}"));
        let r = send_as(Method::GET, &url, Who::Pw("admin", &pw), "");
        (r.status, r.body)
    };
    let stored = || g_setting(&s, "members");
    // Each answer is one the API's document describes.
    let doc = get(&format!("{}/api/v1/openapi.json", s.api), None).1;
    let doc: Value = serde_json::from_str(&doc).unwrap();
    let at = "/paths/~1api~1v1~1repos~1{repo}/patch/responses/200/content/application~1json/schema";
    let described = |v: &Value| validate(&doc, doc.pointer(at).expect(at), v, "");
    assert_eq!(through("acme.txt"), (200, "from acme".into()));
    assert_eq!(through("tools.txt"), (200, "from tools".into()));
    // lea may not read g; of its members, it is shown hello and acme.
    let lea = As::User("lea", "lea-password");
    let (st, v, _) = call(&s, Method::GET, "/api/v1/repos/g", lea, Value::Null);
    assert_eq!(st, 404, "{v}");
    let (st, v) = patch_g(&s, lea, json!({"members": ["hello"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, json!({"name": "g", "format": "files", "kind": "group"}));
    assert_eq!(described(&v), Ok(()));
    assert_eq!(stored(), json!(["hello", "secret", "tools"]));
    assert_eq!(through("acme.txt").0, 404);
    assert_eq!(through("tools.txt"), (200, "from tools".into()));
    // ler reads g and is shown hello and tools of it: it leaves with the
    // CLI and its token of role admin, and is answered g as it sees it.
    let tok = admin_token_of(&s, "ler", "ler-password");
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
    let hidden = json!({"members": 1, "reserve": 0, "block": 0, "release": 0});
    assert_eq!(v["hidden"], hidden, "{v}");
    assert_eq!(described(&v), Ok(()));
    assert_eq!(stored(), json!(["hello", "secret"]));
    assert_eq!(through("tools.txt").0, 404);
    assert_eq!(through("hello.txt"), (200, "from hello".into()));
    assert_eq!(through("secret.txt"), (200, "from secret".into()));
    // Two changes of g's settings, each under its caller's name: gw, who
    // may write g and read hello alone, is told how many others each
    // named; the admin sees them.
    let page = ConsoleUser::login(&s, "gw", "gw-password").page("/r/g/activity");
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
    let page = ConsoleUser::login(&s, "admin", &pw).page("/r/g/activity");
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
    let (s, _) = group_leave_server(&["lea", "ler"]);
    for u in ["lea", "ler"] {
        for r in ["acme", "tools", "more"] {
            cli_ok(&s, &format!("grant set {r} user:{u} admin"));
        }
    }
    cli_ok(&s, "grant set g user:ler read");
    let show = || (g_setting(&s, "members"), g_setting(&s, "description"));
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
            let (st, v) = patch_g(&s, who, settings.clone());
            let got = (st, v["error"].as_str());
            assert_eq!(got, (status, Some(refused)), "{u}: {settings}");
            assert_eq!(show(), before, "{u}: {settings}");
        }
    }
    // Their leaves are not: as a list, and as text as the CLI sends it.
    let lea = As::User("lea", "lea-password");
    let (st, v) = patch_g(&s, lea, json!({"members": ["hello", "tools"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(show().0, json!(["hello", "secret", "tools"]));
    let ler = As::User("ler", "ler-password");
    let (st, v) = patch_g(&s, ler, json!({"members": "hello"}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(show(), (json!(["hello", "secret"]), before.1));
}

/// A member's writer is not its admin: its taking the member out of a
/// group is refused as any change of the group by one who is not the
/// group's admin, 404 when it may not read the group and 403 when it
/// may, and 401 to an anonymous caller; the group still serves it.
#[test]
fn group_leave_is_not_for_a_members_writer() {
    let (s, pw) = group_leave_server(&["mw"]);
    cli_ok(&s, "grant set acme user:mw write");
    let mw = As::User("mw", "mw-password");
    // mw is shown hello and acme of g.
    let leave = json!({"members": ["hello"]});
    let (st, v) = patch_g(&s, mw, leave.clone());
    assert_eq!((st, v["error"].as_str()), (404, Some("no repository g")));
    cli_ok(&s, "grant set g user:mw read");
    let (st, v) = patch_g(&s, mw, leave.clone());
    let refused = "mw may not do that on g (admin needed)";
    assert_eq!((st, v["error"].as_str()), (403, Some(refused)));
    let r = reqwest::blocking::Client::new()
        .patch(format!("{}/api/v1/repos/g", s.api))
        .json(&json!({ "settings": leave }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let all = json!(["hello", "secret", "acme", "tools"]);
    assert_eq!(g_setting(&s, "members"), all);
    let r = send_as(
        Method::GET,
        &s.url("/g/acme.txt"),
        Who::Pw("admin", &pw),
        "",
    );
    assert_eq!((r.status, r.body.as_str()), (200, "from acme"));
}

/// A token of role admin limited to some repositories leaves only a
/// group it names: one limited to the member its user administers, or
/// to that member and another, is refused the leave as any change of a
/// repository out of its reach (404 `no repository g`), and g keeps its
/// members. One that names g too leaves, as one limited to nothing does.
#[test]
fn group_leave_scope_a_limited_token_leaves_only_a_group_it_names() {
    let (s, _) = group_leave_server(&["lea", "ler"]);
    cli_each(
        &s,
        "grant set acme user:lea admin
         grant set tools user:ler admin
         grant set more user:ler admin
         grant set g user:ler read",
    );
    let leave = |user: &str, repos: &[&str]| {
        let pw = format!("{user}-password");
        let body = json!({"name": "t", "repos": repos, "role": "admin"});
        let (_, v, _) = call(
            &s,
            Method::POST,
            "/api/v1/tokens",
            As::User(user, &pw),
            body,
        );
        let tok = v["token"].as_str().expect("a token");
        patch_g(&s, As::Token(tok), json!({"members": ["hello"]}))
    };
    let all = json!(["hello", "secret", "acme", "tools"]);
    // Each is shown hello and the member it administers.
    for (user, repos) in [
        ("lea", vec!["acme"]),
        ("ler", vec!["tools"]),
        ("ler", vec!["tools", "more"]),
    ] {
        let (st, v) = leave(user, &repos);
        let got = (st, v["error"].as_str());
        assert_eq!(got, (404, Some("no repository g")), "{user} {repos:?}");
        assert_eq!(g_setting(&s, "members"), all, "{user} {repos:?}");
    }
    let (st, v) = leave("ler", &["tools", "g"]);
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["hello", "secret", "acme"]));
    let (st, v) = leave("lea", &[]);
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["hello", "secret"]));
}

/// Two public groups of files repositories: `pkgs` of hello (public)
/// and acme (made private after), `lone` of acme alone; neither is
/// public to anyone, a member not being. Users: gr reads the groups
/// only, mr the groups and acme, ga is the groups' admin (and reads
/// nothing else), each with the password `<name>-password`.
fn member_names_server() -> Server {
    let s = Server::start();
    cli_each(
        &s,
        "repo create hello --format files -s visibility=public
         repo create acme --format files -s visibility=public
         repo create pkgs --format files -k group -s members=hello,acme -s visibility=public
         repo create lone --format files -k group -s members=acme -s visibility=public",
    );
    add_users(&s, &["gr", "mr", "ga"]);
    for g in ["pkgs", "lone"] {
        cli_ok(&s, &format!("grant set {g} user:gr read"));
        cli_ok(&s, &format!("grant set {g} user:mr read"));
        cli_ok(&s, &format!("grant set {g} user:ga admin"));
    }
    cli_ok(&s, "grant set acme user:mr read");
    cli_ok(&s, "repo set acme visibility=private");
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
    let pw = admin_password(&s);
    let ask = |url: String, who: Who| {
        let r = send_as(Method::GET, &url, who, "");
        (r.status, r.body)
    };
    let api = |p: &str| format!("{}/api/v1/repos{p}", s.api);
    let (st, index) = ask(s.url("/"), Who::Anon);
    assert_eq!(st, 200, "anonymous: {index}");
    let (_, all) = ask(api(""), Who::Anon);
    for g in ["pkgs", "lone", "acme"] {
        assert!(!index.contains(&format!(">{g}<")), "anonymous: {index}");
        assert!(!all.contains(&format!("\"{g}\"")), "anonymous: {all}");
    }
    for g in ["pkgs", "lone"] {
        let (st, v) = ask(api(&format!("/{g}")), Who::Anon);
        assert_eq!(st, 401, "anonymous: {v}");
    }
    for (name, who) in [
        ("gr", Who::User("gr")),
        ("mr", Who::User("mr")),
        ("ga", Who::User("ga")),
        ("admin", Who::Pw("admin", &pw)),
    ] {
        let sees = name != "gr";
        let (st, index) = ask(s.url("/"), who);
        assert_eq!(st, 200, "{name}: {index}");
        let (st, all) = ask(api(""), who);
        assert_eq!(st, 200, "{name}: {all}");
        let mut got = Vec::new();
        for g in ["/pkgs", "/lone"] {
            let (st, v) = ask(api(g), who);
            assert_eq!(st, 200, "{name}: {v}");
            let v: Value = serde_json::from_str(&v).unwrap();
            got.push((v["settings"]["members"].clone(), v["hidden"].clone()));
        }
        let (shown, groups) = if sees {
            (
                index.contains("group of hello, acme") && index.contains("group of acme"),
                [(json!(["hello", "acme"]), 0), (json!(["acme"]), 0)],
            )
        } else {
            (
                index.contains("group of hello and 1 other member")
                    && index.contains("group of 1 member")
                    && !index.contains("acme")
                    && !all.contains("acme"),
                [(json!(["hello"]), 1), (json!([]), 1)],
            )
        };
        assert!(shown, "{name}: {index} {all}");
        let groups = groups.map(|(m, n)| {
            let hidden = json!({ "members": n, "reserve": 0, "block": 0, "release": 0 });
            (m, hidden)
        });
        assert_eq!(got, groups, "{name}");
    }
    // A server admin's CLI shows the list whole.
    let out = cli_ok(&s, "repo show pkgs");
    assert!(out.contains("members = [\"hello\",\"acme\"]"), "{out}");
}

/// The console names a group's members as the host index and the API
/// do: its header, its Members tab, How to install and its settings (read
/// only to a reader) name only the members the viewer sees and count
/// the rest; the repository list counts them all.
#[test]
fn group_member_names_in_the_console() {
    let s = member_names_server();
    for (name, sees) in [("gr", false), ("mr", true), ("ga", true)] {
        let con = ConsoleUser::login(&s, name, &format!("{name}-password"));
        let text = |p: &str| con.page(p);
        let home = text("/repos");
        let counts = home.contains("2 members") && home.contains("1 member");
        assert!(counts, "{name}: {home}");
        for g in ["pkgs", "lone"] {
            for tab in ["", "/members", "/use", "/settings"] {
                let page = text(&format!("/r/{g}{tab}"));
                assert_eq!(page.contains("acme"), sees, "{name} {g}{tab}: {page}");
            }
        }
        // The page and what it says there.
        let says: &[(&str, &[&str])] = if sees {
            &[
                ("/r/pkgs", &["One address for hello and acme."]),
                ("/r/pkgs/use", &["A group of hello, acme:"]),
            ]
        } else {
            &[
                ("/r/pkgs", &["hello and 1 other member"]),
                ("/r/lone", &["1 member"]),
                ("/r/pkgs/members", &["href=\"/r/hello\"", "1 other member"]),
                ("/r/lone/members", &["1 member"]),
                ("/r/pkgs/use", &["A group of hello and 1 other member:"]),
            ]
        };
        for (p, words) in says {
            let page = text(p);
            for w in *words {
                assert!(page.contains(w), "{name} {p} {w}: {page}");
            }
            assert!(!page.contains("No members yet"), "{name} {p}: {page}");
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
    let s = member_names_server();
    let up = format!("http://127.0.0.1:{}/files/", dead_port());
    // Public while they are added to the public group, private after.
    cli_ok(&s, "repo create gone --format files -s visibility=public");
    cli_ok(
        &s,
        &format!("repo create fp --format files -k proxy -s upstream={up} -s visibility=public"),
    );
    add_users(&s, &["gw", "gm"]);
    cli_each(
        &s,
        "grant set pkgs user:gw write
         grant set pkgs user:gm write
         grant set acme user:gm read",
    );
    let pw = admin_password(&s);
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/pkgs",
        As::User("admin", &pw),
        json!({"settings": {"members": ["hello", "acme", "gone", "fp"]}}),
    );
    assert_eq!(st, 200, "{v}");
    cli_ok(&s, "repo set pkgs members=gone,acme,hello,fp");
    let saved = ConsoleUser::login(&s, "ga", "ga-password").post(
        "/c/r/pkgs/settings",
        &[
            ("members", "hello\nacme\ngone\nfp"),
            ("visibility", "public"),
            ("description", "all of them"),
        ],
    );
    assert!(saved.body.contains("Saved."), "{}", saved.body);
    cli_each(
        &s,
        "repo set gone visibility=private
         repo set fp visibility=private
         repo delete gone -y",
    );
    // Four changes of its settings: three sent, one a member deleted.
    for (who, seen, unseen) in [
        ("gw", &["hello"][..], &["acme", "gone", "fp"][..]),
        ("gm", &["hello", "acme"][..], &["gone", "fp"][..]),
        ("ga", &["hello", "acme", "gone", "fp"][..], &[][..]),
    ] {
        let con = ConsoleUser::login(&s, who, &format!("{who}-password"));
        let page = con.page("/r/pkgs/activity");
        assert_eq!(page.matches("repo settings").count(), 4, "{who}: {page}");
        assert!(page.contains("all of them"), "{who}: {page}");
        for m in seen {
            assert!(page.contains(m), "{who} sees {m}: {page}");
        }
        for m in unseen {
            assert!(!page.contains(m), "{who} does not see {m}: {page}");
        }
        assert!(!page.contains("127.0.0.1"), "{who}: {page}");
        let deleted = if unseen.contains(&"gone") {
            "a member deleted"
        } else {
            "member gone deleted"
        };
        assert!(page.contains(deleted), "{who}: {page}");
    }
    let gw = As::User("gw", "gw-password");
    let (st, v, _) = call(&s, Method::GET, "/api/v1/audit", gw, Value::Null);
    assert_eq!(st, 403, "{v}");
}

/// What a group reserves, blocks and releases is shown to its admins
/// alone, as its members' names are: the API's repository leaves them
/// out of a reader's settings and says in `hidden` how many patterns or
/// names each holds; the console's settings say how many, and its
/// Activity tab a change of them, without their values.
#[test]
fn group_name_rules_shown_to_the_group_admins_only() {
    let s = member_names_server();
    add_users(&s, &["gw"]);
    cli_each(
        &s,
        "grant set pkgs user:gw write
         repo set pkgs reserve=own/*,acme/* block=secret/* release=own/open.txt",
    );
    let pw = admin_password(&s);
    let doc = get(&format!("{}/api/v1/openapi.json", s.api), None).1;
    let doc: Value = serde_json::from_str(&doc).unwrap();
    let schema = json!({"$ref": "#/components/schemas/Repo"});
    for key in ["reserve", "block", "release"] {
        let at = format!("/components/schemas/Repo/properties/hidden/properties/{key}");
        assert!(doc.pointer(&at).is_some(), "{at}");
    }
    let values = ["own/*", "secret/*", "own/open.txt"];
    for (who, sees) in [
        (As::User("admin", &pw), true),
        (As::User("ga", "ga-password"), true),
        (As::User("gw", "gw-password"), false),
        (As::User("gr", "gr-password"), false),
    ] {
        let (st, v, _) = call(&s, Method::GET, "/api/v1/repos/pkgs", who, Value::Null);
        assert_eq!(st, 200, "{v}");
        assert_eq!(validate(&doc, &schema, &v, ""), Ok(()), "{v}");
        let (reserve, block, release) = if sees { (0, 0, 0) } else { (2, 1, 1) };
        assert_eq!(v["hidden"]["reserve"], reserve, "{v}");
        assert_eq!(v["hidden"]["block"], block, "{v}");
        assert_eq!(v["hidden"]["release"], release, "{v}");
        for key in ["reserve", "block", "release"] {
            assert_eq!(v["settings"].get(key).is_some(), sees, "{key}: {v}");
        }
        for x in values {
            assert_eq!(v.to_string().contains(x), sees, "{x}: {v}");
        }
    }
    for (who, sees) in [("ga", true), ("gw", false), ("gr", false)] {
        let con = ConsoleUser::login(&s, who, &format!("{who}-password"));
        let page = con.page("/r/pkgs/settings");
        for x in values {
            assert_eq!(page.contains(x), sees, "{who} {x}: {page}");
        }
        if !sees {
            for said in [
                "2 patterns, shown to the admins of the group only",
                "1 pattern, shown to the admins of the group only",
                "1 name, shown to the admins of the group only",
            ] {
                assert!(page.contains(said), "{who} {said}: {page}");
            }
        }
    }
    // The change that set them, in the Activity tab of one who may
    // write the group and of its admin.
    for (who, sees) in [("ga", true), ("gw", false)] {
        let con = ConsoleUser::login(&s, who, &format!("{who}-password"));
        let page = con.page("/r/pkgs/activity");
        assert!(page.contains("repo settings"), "{who}: {page}");
        for x in values {
            assert_eq!(page.contains(x), sees, "{who} {x}: {page}");
        }
        let said = "; reserve, block, release not shown";
        assert_eq!(page.contains(said), !sees, "{who}: {page}");
    }
}

/// A group of a format that has no groups is refused with one text,
/// members given or not, when it is made and when its settings change;
/// the text names the formats that have groups, in the registry's order.
/// A group of a format that has them is made and changed without
/// members.
#[test]
fn group_of_a_format_without_groups_is_refused_alike() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    cli_ok(&s, "repo create d --format deb");
    let api = |m: Method, path: &str, body: Value| {
        let (st, v, _) = call(&s, m, path, admin, body);
        (st, v)
    };
    let refused = |(st, v): (u16, Value)| (st, v["error"].as_str().unwrap_or_default().to_string());
    let create = |settings: Value| {
        let body = json!({"name": "dg", "format": "deb", "kind": "group", "settings": settings});
        refused(api(Method::POST, "/api/v1/repos", body))
    };
    let patch = |settings: Value| {
        let body = json!({ "settings": settings });
        refused(api(Method::PATCH, "/api/v1/repos/dg", body))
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
    let body = json!({"name": "fg", "format": "files", "kind": "group"});
    let (st, v) = api(Method::POST, "/api/v1/repos", body);
    assert_eq!(st, 201, "{v}");
    let body = json!({"settings": {"description": "changed"}});
    let (st, v) = api(Method::PATCH, "/api/v1/repos/fg", body);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["settings"]["description"], json!("changed"), "{v}");
}

/// No proxy comes before a hosted or mirror member: a list that puts
/// one there is refused with 400, naming both, by the API, the CLI and
/// the console alike, at create and at a change, and is not reordered;
/// the group keeps its members. Proxies after them, in any order of
/// their own, are taken, and members are moved within their class.
#[test]
fn group_check_a_proxy_before_a_hosted_member_is_refused() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    cli_ok(&s, "repo create h --format files");
    cli_ok(&s, "repo create h2 --format files");
    for p in ["p1", "p2"] {
        cli_ok(
            &s,
            &format!("repo create {p} --format files -k proxy -s upstream={dead}"),
        );
    }
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let why = "list proxies after hosted and mirror members";
    let want = format!("p1 is a proxy, listed before hosted repository h: {why}");
    // At create.
    let e = cli_fails(&s, "repo create g --format files -k group -s members=p1,h");
    assert!(e.contains(&want), "{e}");
    let settings = json!({"members": ["p1", "h"]});
    let body = json!({"name": "g", "format": "files", "kind": "group", "settings": settings});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/repos", admin, body);
    assert_eq!((st, v["error"].as_str()), (400, Some(want.as_str())), "{v}");
    assert!(s.cli(&["repo", "show", "g"]).is_err());
    cli_ok(
        &s,
        "repo create g --format files -k group -s members=h,p2,p1",
    );
    // At a change.
    let (st, v) = patch_g(&s, admin, json!({"members": ["h", "p2", "p1", "h2"]}));
    let want2 = format!("p2 is a proxy, listed before hosted repository h2: {why}");
    assert_eq!(
        (st, v["error"].as_str()),
        (400, Some(want2.as_str())),
        "{v}"
    );
    let e = cli_fails(&s, "repo set g members=p1,h,p2");
    assert!(e.contains(&want), "{e}");
    let con = ConsoleUser::login(&s, "admin", &pw);
    let saved = con.post("/c/r/g/settings", &[("members", "p1\r\nh\r\np2\r\n")]);
    assert!(saved.body.contains(&want), "{}", saved.body);
    assert_eq!(g_setting(&s, "members"), json!(["h", "p2", "p1"]));
    cli_ok(&s, "repo set g members=h2,h,p1,p2");
    assert_eq!(g_setting(&s, "members"), json!(["h2", "h", "p1", "p2"]));
}

/// A pypi and a cargo group whose last member is a proxy: a package of
/// the proxy's upstream through the group, then from the proxy itself.
/// A proxy member whose upstream fails stops a group's search for that
/// name: a later member's package of the same name is not served in
/// its place, and the group's 502 names neither the member nor its
/// upstream.
#[test]
fn group_with_a_proxy_member_reads_through_it_and_stops_where_it_fails() {
    let s = Server::start();
    let krate = json!({"name": "remote_crate", "vers": "1.0.0", "deps": [],
                       "cksum": "0".repeat(64), "features": {}, "yanked": false});
    let port = stub_upstream_on(vec![
        (
            "/simple/remote-pkg/".into(),
            pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
        ),
        (
            "/simple/shared-pkg/".into(),
            pypi_doc("shared-pkg", "shared_pkg-9.9.tar.gz"),
        ),
        (
            "/re/mo/remote_crate".into(),
            format!("{krate}\n").into_bytes(),
        ),
    ]);
    let (up, dead) = (
        format!("127.0.0.1:{port}"),
        format!("127.0.0.1:{}", dead_port()),
    );
    cli_each(
        &s,
        &format!(
            "repo create ph --format pypi -s visibility=public
             repo create pp --format pypi -k proxy -s upstream=http://{up}/simple/ -s visibility=public
             repo create pg --format pypi -k group -s members=ph,pp -s visibility=public
             repo create ch --format cargo -s visibility=public
             repo create cp --format cargo -k proxy -s upstream=http://{up}/ -s visibility=public
             repo create cg --format cargo -k group -s members=ch,cp -s visibility=public
             repo create pdown --format pypi -k proxy -s upstream=http://{dead}/simple/ -s visibility=public
             repo create pgd --format pypi -k group -s members=pdown,pp -s visibility=public
             repo create pgd1 --format pypi -k group -s members=pdown -s visibility=public"
        ),
    );
    let get = |p: &str| {
        let r = send_as(Method::GET, &s.url(p), Who::Anon, "");
        (r.status, r.body)
    };
    for (repo, path, has) in [
        ("pg", "simple/remote-pkg/", "remote_pkg-1.0.tar.gz"),
        ("pp", "simple/remote-pkg/", "remote_pkg-1.0.tar.gz"),
        ("cg", "index/re/mo/remote_crate", "\"remote_crate\""),
        ("cp", "index/re/mo/remote_crate", "\"remote_crate\""),
        ("pp", "simple/shared-pkg/", "shared_pkg-9.9.tar.gz"),
    ] {
        let (st, body) = get(&format!("/{repo}/{path}"));
        assert!(st == 200 && body.contains(has), "{repo}: {st} {body}");
    }
    for g in ["pgd", "pgd1"] {
        let (st, body) = get(&format!("/{g}/simple/shared-pkg/"));
        let want = format!("{g}: a member could not be asked\n");
        assert_eq!((st, body), (502, want));
    }
}

/// Files repository h (public) with a/own.txt, and fdown, a files
/// proxy whose upstream is not there (public).
fn listing_server() -> Server {
    let s = Server::start();
    cli_ok(&s, "repo create h --format files -s visibility=public");
    upload_text(&s, "h", "a/own.txt", "own");
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    let proxy = format!("repo create fdown --format files -k proxy -s upstream={dead}");
    cli_ok(&s, &format!("{proxy} -s visibility=public"));
    s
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
    let live = stub_upstream_on(vec![(
        "/".into(),
        b"<html><body><a href=\"up.txt\">up.txt</a></body></html>\n".to_vec(),
    )]);
    let s = listing_server();
    let proxy =
        format!("repo create flive --format files -k proxy -s upstream=http://127.0.0.1:{live}/");
    cli_ok(&s, &format!("{proxy} -s visibility=public"));
    cli_each(
        &s,
        "repo create g --format files -k group -s members=h,fdown -s visibility=public
         repo create gok --format files -k group -s members=h,flive -s visibility=public
         repo create g0 --format files -k group -s members=fdown -s visibility=public",
    );
    let ask = |m: Method, p: &str| {
        let r = send_as(m, &s.url(p), Who::Anon, "");
        (r.status, r.h("pkgpod-incomplete"), r.body)
    };
    let words = "1 of 2 members could not be read";
    for (p, entry) in [("/g/", "href=\"a/\""), ("/g/a/", "href=\"own.txt\"")] {
        let (st, said, body) = ask(Method::GET, p);
        assert_eq!((st, said.as_deref()), (200, Some(words)), "{p}: {body}");
        let line = format!("Incomplete: {words}.");
        let says = body.contains(entry) && body.contains(&line) && !body.contains("fdown");
        assert!(says, "{p}: {body}");
    }
    let (st, said, _) = ask(Method::HEAD, "/g/");
    assert_eq!((st, said.as_deref()), (200, Some(words)), "HEAD /g/");
    let (st, said, body) = ask(Method::GET, "/g/nothere/");
    let got = (st, said.as_deref());
    assert_eq!(got, (404, Some(words)), "/g/nothere/: {body}");
    for (p, entry) in [
        ("/gok/", "href=\"up.txt\""),
        ("/gok/a/", "href=\"own.txt\""),
    ] {
        let (st, said, body) = ask(Method::GET, p);
        assert_eq!((st, said.as_deref()), (200, None), "{p}: {body}");
        let says = body.contains(entry) && !body.contains("could not be read");
        assert!(says, "{p}: {body}");
    }
    let (st, said, body) = ask(Method::GET, "/g0/");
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
    let s = listing_server();
    cli_ok(&s, "repo create mh --format maven -s visibility=public");
    cli_each(
        &s,
        "repo create g --format files -k group -s members=h -s visibility=public
         repo create gdown --format files -k group -s members=h,fdown -s visibility=public
         repo create mg --format maven -k group -s members=mh -s visibility=public",
    );
    let pw = admin_password(&s);
    let dir = "org/acme/hello/1.0.0";
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
               <artifactId>hello</artifactId><version>1.0.0</version></project>";
    for (file, body) in [("hello-1.0.0.pom", pom), ("hello-1.0.0.jar", "hello jar")] {
        let url = s.url(&format!("/mh/{dir}/{file}"));
        let r = send_as(Method::PUT, &url, Who::Pw("admin", &pw), body);
        assert_eq!(r.status, 201, "{file}");
    }
    // Status, ETag, Cache-Control, Pkgpod-Incomplete and body.
    let ask = |head: bool, p: &str, inm: Option<&str>| {
        let c = reqwest::blocking::Client::new();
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
        let got = (st, etag.clone(), cache.as_str(), inc.as_str());
        assert_eq!(got, (200, tag(&body), "no-cache", said), "GET {p}");
        let (st, e, _, inc, b) = ask(true, p, None);
        let got = (st, e.as_str(), inc.as_str(), b.len());
        assert_eq!(got, (200, etag.as_str(), said, 0), "HEAD {p}");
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
        let got = (st, e.as_str(), b == body);
        assert_eq!(got, (200, etag.as_str(), true), "{p}");
    }
    let (_, by_name, ..) = ask(false, "/g/a/", None);
    let (st, by_size, _, _, b) = ask(false, "/g/a/?sort=size&order=desc", None);
    assert_eq!((st, by_size.clone()), (200, tag(&b)));
    assert_ne!(by_size, by_name, "sorted by size");
    upload_text(&s, "h", "a/two.txt", "two.txt\n");
    let (st, now, _, _, b) = ask(false, "/g/a/", Some(&by_name));
    assert_eq!((st, now.clone()), (200, tag(&b)), "after an upload");
    assert_ne!(now, by_name, "after an upload");
    assert!(String::from_utf8_lossy(&b).contains("two.txt"));
    for inm in [None, Some("*")] {
        let (st, e, ..) = ask(false, "/g/nothere/", inm);
        assert_eq!((st, e.as_str()), (404, ""), "/g/nothere/ {inm:?}");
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
    for (f, p) in [("npm", "n"), ("cargo", "c"), ("go", "g")] {
        let (sec, publ, up) = (format!("{p}sec"), format!("{p}pub"), format!("{p}up"));
        // A public group whose first member is private (made private
        // once the group lists it), and a private group of one member.
        let (g, one) = (format!("{p}g"), format!("{p}one"));
        cli_each(
            &s,
            &format!(
                "repo create {sec} --format {f} -s visibility=public
                 repo create {publ} --format {f} -s visibility=public
                 repo create {up} --format {f} -k proxy -s upstream=http://{dead} -s visibility=public
                 repo create {g} --format {f} -k group -s members={sec},{publ},{up} -s visibility=public
                 repo create {one} --format {f} -k group -s members={publ} -s visibility=private
                 repo set {sec} visibility=private"
            ),
        );
        let token = |repos: &str| cli_token(&s, &format!("{repos} --repos {repos}"));
        let (gt, onet, other) = (token(&g), token(&one), token(&publ));
        for (g, n, t) in [(&g, "3 repositories", &gt), (&one, "1 repository", &onet)] {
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
                let r = send_as(Method::GET, &s.url(&path), Who::Bearer(t), "");
                assert_eq!((r.status, r.body.as_str()), (200, note.as_str()), "{path}");
                for m in [&sec, &publ, &up, &dead] {
                    assert!(
                        !r.body.contains(m.as_str()),
                        "{path}: names {m}: {}",
                        r.body
                    );
                }
                let r = send_as(Method::HEAD, &s.url(&path), Who::Bearer(t), "");
                let got = (r.status, r.h("content-length"));
                assert_eq!(got, (200, Some(note.len().to_string())), "HEAD {path}");
            }
        }
        // Refused as before: anonymously (401), and by a token for
        // another repository (404).
        for path in [&one, &format!("{one}/"), &g, &format!("{g}/")] {
            let url = s.url(&format!("/{path}"));
            assert_eq!(
                send_as(Method::GET, &url, Who::Anon, "").status,
                401,
                "{path}"
            );
            let r = send_as(Method::GET, &url, Who::Bearer(&other), "");
            assert_eq!(r.status, 404, "{path}");
        }
    }
}

/// A pypi or maven group whose first member is a proxy (its only one)
/// answers its address with its own words, not with the proxy's note
/// (the proxy's name and upstream): pypi with the group's note, the
/// same to every caller who may read it, and maven, without the slash,
/// with the redirect to its listing (which has no entries to show: a
/// maven proxy's upstream is not listed). With a hosted member first
/// and a proxy after it, pypi answers its note too, not the member's
/// redirect and project list; maven the redirect, then the listing.
#[test]
fn group_address_shows_no_proxy_note() {
    let s = Server::start();
    // The proxy members' upstream: nothing listens there.
    let dead = format!("127.0.0.1:{}/", dead_port());
    let pw = admin_password(&s);
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    for (f, p) in [("pypi", "p"), ("maven", "m")] {
        // The pypi member's wheel is made with python3.
        if f == "pypi" && !have("python3") {
            continue;
        }
        // The proxy alone, and the hosted member first.
        let (up, publ) = (format!("{p}up"), format!("{p}pub"));
        let (g, mix) = (format!("{p}g"), format!("{p}mix"));
        cli_each(
            &s,
            &format!(
                "repo create {publ} --format {f} -s visibility=public
                 repo create {up} --format {f} -k proxy -s upstream=http://{dead} -s visibility=public"
            ),
        );
        if f == "pypi" {
            let w = make_dist(&d, "hello", "1.0", "wheel", "", 0);
            s.cli(&["upload", &publ, w.to_str().unwrap()]).unwrap();
        } else {
            let dir = "org/acme/hello/1.0.0";
            let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
                       <artifactId>hello</artifactId><version>1.0.0</version></project>";
            for (file, body) in [("hello-1.0.0.pom", pom), ("hello-1.0.0.jar", "hello")] {
                let url = s.url(&format!("/{publ}/{dir}/{file}"));
                let r = send_as(Method::PUT, &url, Who::Pw("admin", &pw), body);
                assert_eq!(r.status, 201, "{file}");
            }
        }
        cli_each(
            &s,
            &format!(
                "repo create {g} --format {f} -k group -s members={up} -s visibility=public
                 repo create {mix} --format {f} -k group -s members={publ},{up} -s visibility=public"
            ),
        );
        let token = cli_token(&s, &format!("{g} --repos {g},{mix}"));
        for who in [Who::Anon, Who::Bearer(&token)] {
            let ask = |m: Method, path: &str| send_as(m, &s.url(path), who, "");
            if f == "pypi" {
                for (g, n) in [(&g, "1 pypi repository"), (&mix, "2 pypi repositories")] {
                    let base = s.url(&format!("/{g}/"));
                    let note = format!(
                        "{g}: a group of {n}, read through: for each package the first of them that has it answers.\n\n  pip install --index-url {base}simple/ <project>\n\nPublish to a hosted repository.\n"
                    );
                    for path in [format!("/{g}"), format!("/{g}/")] {
                        let r = ask(Method::GET, &path);
                        let got = (r.status, r.body.as_str());
                        assert_eq!(got, (200, note.as_str()), "{path} {who:?}");
                        for m in [&up, &publ, &dead] {
                            assert!(
                                !r.body.contains(m.as_str()),
                                "{path}: names {m}: {}",
                                r.body
                            );
                        }
                        let r = ask(Method::HEAD, &path);
                        let got = (r.status, r.h("content-length"));
                        let want = (200, Some(note.len().to_string()));
                        assert_eq!(got, want, "HEAD {path} {who:?}");
                    }
                }
                continue;
            }
            for (m, path) in [(Method::GET, &g), (Method::HEAD, &g), (Method::GET, &mix)] {
                let r = ask(m.clone(), &format!("/{path}"));
                let got = (r.status, r.h("location"), r.body.as_str());
                let want = (308, Some(format!("/{path}/")), "");
                assert_eq!(got, want, "{m} /{path} {who:?}");
            }
            let r = ask(Method::GET, &format!("/{mix}/"));
            let got = (r.status, r.h("content-type"));
            let want = (200, Some("text/html; charset=utf-8".to_string()));
            assert_eq!(got, want, "/{mix}/ {who:?}");
            // A maven proxy's upstream is not listed through a group.
            let r = ask(Method::GET, &format!("/{g}/"));
            assert_eq!(r.status, 404, "/{g}/ {who:?}: {}", r.body);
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
    cli_each(
        &s,
        "repo create sa --format npm -s visibility=public
         repo create sb --format npm -s visibility=public
         repo create sg --format npm -k group -s members=sa,sb -s visibility=public
         repo create ca --format cargo -s visibility=public
         repo create cb --format cargo -s visibility=public
         repo create cg --format cargo -k group -s members=ca,cb -s visibility=public",
    );
    let w = cli_token(&s, "w --repos sa,sb,ca,cb --write");
    let c = reqwest::blocking::Client::new();
    // Both members have both-pkg (both_crate): the group's is the
    // first's.
    let published = [
        ("a", "alpha", "1.0.0"),
        ("a", "both", "1.0.0"),
        ("b", "both", "2.0.0"),
        ("b", "beta", "1.0.0"),
        ("b", "gamma", "1.0.0"),
    ];
    for (r, n, v) in published {
        let n = format!("{n}-pkg");
        let tgz = format!("{n} {v}").into_bytes();
        let doc = json!({
            "name": n,
            "versions": {v: {"name": n, "version": v}},
            "dist-tags": {"latest": v},
            "_attachments": {format!("{n}-{v}.tgz"): {"data": b64(&tgz), "length": tgz.len()}},
        });
        let url = s.url(&format!("/s{r}/{n}"));
        let r = c.put(url).bearer_auth(&w).json(&doc).send().unwrap();
        assert_eq!(r.status().as_u16(), 201, "{n} {v}: {}", r.text().unwrap());
    }
    // The page's names (`name@version`, at `list` and `version`), its
    // total at `total`, and its Cache-Control.
    let page = |url: &str, list: &str, version: &str, total: &str| {
        let r = send_as(Method::GET, url, Who::Anon, "");
        let v: Value = serde_json::from_str(&r.body).unwrap();
        let names: Vec<String> = v[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                let p = if list == "objects" { &o["package"] } else { o };
                format!(
                    "{}@{}",
                    p["name"].as_str().unwrap(),
                    p[version].as_str().unwrap()
                )
            })
            .collect();
        let total = v.pointer(total).cloned();
        (r.status, r.h("cache-control"), names, total, v, r.body)
    };
    let all =
        |suffix: &str| ["alpha", "both", "beta", "gamma"].map(|n| format!("{n}{suffix}@1.0.0"));
    let (npm, want_total) = (all("-pkg"), Some(json!(4)));
    for (q, want) in [
        ("text=pkg", &npm[..]),
        ("text=pkg&size=2&from=1", &npm[1..3]),
        ("text=pkg&from=3", &npm[3..]),
        ("text=pkg&size=0", &npm[..1]),
        ("text=pkg&from=9", &npm[..0]),
    ] {
        let url = s.url(&format!("/sg/-/v1/search?{q}"));
        let (st, cc, names, total, _, body) = page(&url, "objects", "version", "/total");
        assert_eq!(
            (st, cc.as_deref(), &names[..], &total),
            (200, Some("no-cache"), want, &want_total),
            "npm {q}: {body}"
        );
    }
    let url = s.url("/sg/-/v1/search?text=pkg");
    let (_, _, _, _, v, body) = page(&url, "objects", "version", "/total");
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
    let r = send_as(Method::HEAD, &url, Who::Anon, "");
    let got = (r.status, r.h("cache-control"), r.h("content-length"));
    let want = (200, Some("no-cache".into()), Some(body.len().to_string()));
    assert_eq!(got, want, "HEAD of the search");
    // cargo: a publish as cargo sends it.
    let dir = s.dir.path().join("crates");
    for (r, n, v) in published {
        let body = crate_publish_body(&dir.join(r), &format!("{n}_crate"), v);
        let url = s.url(&format!("/c{r}/api/v1/crates/new"));
        let r = c
            .put(url)
            .header("authorization", &w)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{n}: {}", r.text().unwrap());
    }
    let cargo = all("_crate");
    // With no query (none, an empty one, the address with its slash),
    // the hosted search lists every crate: so does the merge.
    for (q, want) in [
        ("?q=crate", &cargo[..]),
        ("?q=crate&per_page=2&page=2", &cargo[2..]),
        ("?q=crate&per_page=3", &cargo[..3]),
        ("?q=crate&per_page=0", &cargo[..1]),
        ("?q=crate&per_page=2&page=3", &cargo[..0]),
        ("?q=crate&page=0", &cargo[..]),
        ("", &cargo[..]),
        ("?", &cargo[..]),
        ("/", &cargo[..]),
        ("?per_page=2&page=2", &cargo[2..]),
    ] {
        let url = s.url(&format!("/cg/api/v1/crates{q}"));
        let (st, cc, names, total, _, body) = page(&url, "crates", "max_version", "/meta/total");
        assert_eq!(
            (st, cc.as_deref(), &names[..], &total),
            (200, Some("no-cache"), want, &want_total),
            "cargo {q}: {body}"
        );
        let r = send_as(Method::HEAD, &url, Who::Anon, "");
        let got = (r.status, r.h("cache-control"));
        assert_eq!(got, (200, Some("no-cache".into())), "cargo HEAD {q}");
    }
}

/// The names repository `repo` holds, as the server keeps them: (name,
/// origin), by name.
fn names_of(s: &Server, repo: &str) -> Vec<(String, String)> {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    let mut st = c
        .prepare(
            "SELECT n.name, n.origin FROM names n JOIN repos r ON r.id = n.repo
             WHERE r.name = ?1 ORDER BY n.name",
        )
        .unwrap();
    st.query_map([repo], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// `names` as [`names_of`] gives them, each of `origin`.
fn names_from(names: &[&str], origin: &str) -> Vec<(String, String)> {
    names
        .iter()
        .map(|n| (n.to_string(), origin.to_string()))
        .collect()
}

/// Publishes npm package `name` 1.0.0 to `repo` with write token `w`.
fn npm_publish(s: &Server, w: &str, repo: &str, name: &str) {
    let tgz = format!("{name} 1.0.0").into_bytes();
    let file = format!("{}-1.0.0.tgz", name.rsplit('/').next().unwrap());
    let doc = json!({
        "name": name,
        "versions": {"1.0.0": {"name": name, "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
    });
    let url = s.url(&format!("/{repo}/{}", name.replace('/', "%2f")));
    let r = reqwest::blocking::Client::new()
        .put(url)
        .bearer_auth(w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
}

/// A hosted repository keeps every name it has held, by its format's
/// key of it (a scope with an npm package's name, a crate's name lower
/// case with `-` as `_`): a package removed, and a rollback to before
/// it was published, leave it held.
#[test]
fn names_a_hosted_repository_keeps_every_name_it_held() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create js --format npm
         repo create crates --format cargo",
    );
    let w = cli_token(&s, "w --repos js,crates --write");
    npm_publish(&s, &w, "js", "hello");
    npm_publish(&s, &w, "js", "@acme/hello");
    let held = names_from(&["@acme/hello", "hello"], "");
    assert_eq!(names_of(&s, "js"), held);
    cli_ok(&s, "rm js hello -y");
    assert_eq!(names_of(&s, "js"), held, "removed");
    cli_ok(&s, "rollback js 1 -y");
    assert!(
        s.json(&["repo", "packages", "js"])
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(names_of(&s, "js"), held, "rolled back");
    if !have("tar") {
        return;
    }
    let body = crate_publish_body(&s.dir.path().join("crates"), "Hello-World", "1.0.0");
    let r = reqwest::blocking::Client::new()
        .put(s.url("/crates/api/v1/crates/new"))
        .header("authorization", &w)
        .body(body)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    assert_eq!(names_of(&s, "crates"), names_from(&["hello_world"], ""));
}

/// A member a group leaves, taken out by a change of the group's
/// settings or deleted, leaves the names it held with the group, under
/// the group's name with its own as their origin; `--release` (the
/// API's `release`) leaves none. A delete takes the member out of every
/// group that lists it, each group's Activity saying so. `--release` is
/// a change of a group's members only.
#[test]
fn names_a_member_leaving_a_group_leaves_its_names_with_it() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create js1 --format npm
         repo create js2 --format npm
         repo create js3 --format npm
         repo create g --format npm -k group -s members=js1,js2,js3
         repo create g2 --format npm -k group -s members=js2",
    );
    let w = cli_token(&s, "w --repos js1,js2,js3 --write");
    npm_publish(&s, &w, "js1", "hello");
    npm_publish(&s, &w, "js2", "@acme/tools");
    npm_publish(&s, &w, "js3", "acme");
    let members = |g: &str| s.json(&["repo", "show", g])["settings"]["members"].clone();
    cli_ok(&s, "repo set g members=js2,js3");
    assert_eq!(names_of(&s, "g"), names_from(&["hello"], "js1"));
    assert_eq!(names_of(&s, "js1"), names_from(&["hello"], ""));
    cli_ok(&s, "repo set g members=js2 --release");
    assert_eq!(members("g"), json!(["js2"]));
    assert_eq!(names_of(&s, "g"), names_from(&["hello"], "js1"));
    let audited = audited_rows(&s, "g", "repo settings");
    let released = "; the names of members taken out released";
    assert!(audited.iter().any(|d| d.ends_with(released)), "{audited:?}");
    // Deleted, js2 leaves both groups, each holding its name.
    cli_ok(&s, "repo delete js2 -y");
    assert_eq!((members("g"), members("g2")), (json!([]), json!([])));
    let mut kept = names_from(&["@acme/tools"], "js2");
    kept.extend(names_from(&["hello"], "js1"));
    assert_eq!(names_of(&s, "g"), kept);
    assert_eq!(names_of(&s, "g2"), names_from(&["@acme/tools"], "js2"));
    // Deleted with --release, js3 leaves its group none.
    cli_ok(&s, "repo set g members=js3");
    cli_ok(&s, "repo delete js3 --release -y");
    assert_eq!(members("g"), json!([]));
    assert_eq!(names_of(&s, "g"), kept);
    let audited = audited_rows(&s, "g", "repo settings");
    for d in [
        "member js2 deleted",
        "member js3 deleted; its names released",
    ] {
        assert!(audited.iter().any(|a| a == d), "{d}: {audited:?}");
    }
    // The group's Activity names the member deleted, released or not.
    let pw = admin_password(&s);
    let page = ConsoleUser::login(&s, "admin", &pw).page("/r/g/activity");
    assert!(
        page.contains("member js3 deleted; its names released"),
        "{page}"
    );
    // Of a repository that is not a group, refused.
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/js1",
        As::User("admin", &pw),
        json!({"settings": {}, "release": true}),
    );
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["field"], "release", "{v}");
    let err = cli_fails(&s, "repo set js1 description=x --release");
    assert!(err.contains("only a group's members leave it"), "{err}");
}

/// What a group holds of a member that leaves it is the group's: a
/// member's admin who takes it out of a group whose admin they are not
/// may not release its names, and the group is kept as it was.
#[test]
fn names_a_members_admin_may_not_release_them() {
    let (s, _) = group_leave_server(&["lea"]);
    cli_ok(&s, "grant set acme user:lea admin");
    let lea = As::User("lea", "lea-password");
    let body = json!({"settings": {"members": ["hello"]}, "release": true});
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/g", lea, body);
    assert_eq!(st, 403, "{v}");
    assert_eq!(
        v["error"],
        "releasing the names a member held is for g's admins"
    );
    assert_eq!(
        g_setting(&s, "members"),
        json!(["hello", "secret", "acme", "tools"])
    );
    let (st, v) = patch_g(&s, lea, json!({"members": ["hello"]}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        g_setting(&s, "members"),
        json!(["hello", "secret", "tools"])
    );
}

/// A packument of npm package `name` 9.9.9, as a public registry has it.
fn upstream_packument(name: &str) -> Vec<u8> {
    let tarball = format!("http://upstream.invalid/{name}/-/x-9.9.9.tgz");
    json!({
        "name": name,
        "versions": {"9.9.9": {"name": name, "version": "9.9.9", "dist": {"tarball": tarball}}},
        "dist-tags": {"latest": "9.9.9"},
    })
    .to_string()
    .into_bytes()
}

/// An anonymous GET of `p`: its status and body.
fn anon_get(s: &Server, p: &str) -> (u16, String) {
    let r = send_as(Method::GET, &s.url(p), Who::Anon, "");
    (r.status, r.body)
}

/// npm's JSON error of group `g` for `name`, `why`.
fn npm_refusal(g: &str, name: &str, why: &str) -> String {
    json!({ "error": format!("{g}: {name}: {why}") }).to_string()
}

const KEPT: &str = "kept for this group's own members; not looked up upstream";

/// A name a hosted member of a group has held never comes from the
/// group's proxy: removed from the member, or the member deleted, it
/// answers 404 in the group's words, and the proxy's upstream is not
/// asked. Released (the group's `release`), that name alone comes from
/// the proxy again.
#[test]
fn choose_a_held_name_comes_from_no_proxy_until_released() {
    let s = Server::start();
    let (port, log) = stub_upstream_log(vec![
        ("/hello".into(), upstream_packument("hello")),
        ("/acme".into(), upstream_packument("acme")),
    ]);
    cli_each(
        &s,
        &format!(
            "repo create js --format npm -s visibility=public -s protect_names=false
             repo create js2 --format npm -s visibility=public -s protect_names=false
             repo create up --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public
             repo create g --format npm -k group -s members=js,js2,up -s visibility=public"
        ),
    );
    let w = cli_token(&s, "w --repos js,js2 --write");
    npm_publish(&s, &w, "js", "hello");
    npm_publish(&s, &w, "js2", "acme");
    let (st, body) = anon_get(&s, "/g/hello");
    assert!(st == 200 && body.contains("1.0.0"), "{st} {body}");
    cli_ok(&s, "rm js hello -y");
    assert_eq!(
        anon_get(&s, "/g/hello"),
        (404, npm_refusal("g", "hello", KEPT))
    );
    cli_ok(&s, "repo delete js2 -y");
    assert_eq!(
        anon_get(&s, "/g/acme"),
        (404, npm_refusal("g", "acme", KEPT))
    );
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
    cli_ok(&s, "repo set g release=hello");
    let (st, body) = anon_get(&s, "/g/hello");
    assert!(st == 200 && body.contains("9.9.9"), "{st} {body}");
    assert_eq!(*log.lock().unwrap(), ["/hello"]);
    assert_eq!(
        anon_get(&s, "/g/acme"),
        (404, npm_refusal("g", "acme", KEPT))
    );
    assert_eq!(*log.lock().unwrap(), ["/hello"]);
}

/// A group's reserved names (`reserve`) come from no proxy, published
/// yet or not; its blocked names (`block`) from no member, and its
/// search leaves them out; a proxy is asked for no name its `exclude`
/// lists, and with an `include` list only for those it lists, as a
/// member and by itself. None of these asks the upstream. A pattern
/// with a `*` anywhere but at its end, and a release with one, are
/// refused.
#[test]
fn choose_reserved_blocked_and_excluded_names_ask_no_upstream() {
    let s = Server::start();
    let (port, log) = stub_upstream_log(vec![
        ("/hello".into(), upstream_packument("hello")),
        ("/@vendor%2Fkit".into(), upstream_packument("@vendor/kit")),
    ]);
    let up = format!("http://127.0.0.1:{port}/");
    cli_each(
        &s,
        &format!(
            "repo create js --format npm -s visibility=public
             repo create up --format npm -k proxy -s upstream={up} -s visibility=public -s exclude=internal-*
             repo create vend --format npm -k proxy -s upstream={up} -s visibility=public -s include=@vendor/*
             repo create g --format npm -k group -s members=js,up -s visibility=public -s reserve=@acme/* -s block=evil*
             repo create gv --format npm -k group -s members=js,vend -s visibility=public"
        ),
    );
    let w = cli_token(&s, "w --repos js --write");
    npm_publish(&s, &w, "js", "evil-pkg");
    npm_publish(&s, &w, "js", "@acme/hello");
    npm_publish(&s, &w, "js", "kind-pkg");
    let blocked = "blocked in this group";
    let (st, body) = anon_get(&s, "/g/@acme%2fhello");
    assert!(st == 200 && body.contains("1.0.0"), "{st} {body}");
    for (p, name, why) in [
        ("/g/@acme%2fnew", "@acme/new", KEPT),
        ("/g/evil-pkg", "evil-pkg", blocked),
        ("/g/evil-other", "evil-other", blocked),
    ] {
        assert_eq!(anon_get(&s, p), (404, npm_refusal("g", name, why)), "{p}");
    }
    let (st, body) = anon_get(&s, "/g/-/v1/search?text=pkg");
    let v: Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = v["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["package"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        (st, &names[..], &v["total"]),
        (200, &["kind-pkg"][..], &json!(1))
    );
    for p in [
        "/g/internal-tool",
        "/up/internal-tool",
        "/gv/hello",
        "/vend/hello",
    ] {
        assert_eq!(anon_get(&s, p).0, 404, "{p}");
    }
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
    let (st, body) = anon_get(&s, "/gv/@vendor%2fkit");
    assert!(st == 200 && body.contains("9.9.9"), "{st} {body}");
    let (st, body) = anon_get(&s, "/g/hello");
    assert!(st == 200 && body.contains("9.9.9"), "{st} {body}");
    assert_eq!(*log.lock().unwrap(), ["/@vendor%2Fkit", "/hello"]);
    for (line, said) in [
        (
            "repo set g block=a*b",
            r#"setting block: "a*b": a * only at the end, after a prefix"#,
        ),
        (
            "repo set g release=@acme/*",
            r#"setting release: "@acme/*": exact names only, no *"#,
        ),
        (
            "repo set vend include=*kit",
            r#"setting include: "*kit": a * only at the end, after a prefix"#,
        ),
    ] {
        let e = cli_fails(&s, line);
        assert!(e.contains(said), "{line}: {e}");
    }
}

/// A files group's patterns are paths: a blocked file and directory
/// answer 404, and its listing leaves them out; a reserved path comes
/// from no proxy, nor is it asked of its upstream, until released.
#[test]
fn choose_a_files_group_blocks_and_reserves_paths() {
    let (port, log) = stub_upstream_log(vec![
        (
            "/".into(),
            b"<html><body><a href=\"up.txt\">up.txt</a></body></html>\n".to_vec(),
        ),
        ("/up.txt".into(), b"up\n".to_vec()),
        ("/own/x.txt".into(), b"theirs\n".to_vec()),
    ]);
    let s = Server::start();
    cli_ok(&s, "repo create h --format files -s visibility=public");
    upload_text(&s, "h", "secret/a.txt", "secret");
    upload_text(&s, "h", "pub/b.txt", "b");
    cli_each(
        &s,
        &format!(
            "repo create fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public
             repo create g --format files -k group -s members=h,fp -s visibility=public -s block=secret/* -s reserve=own/*"
        ),
    );
    let refused = |p: &str, why: &str| (404, format!("g: {p}: {why}\n"));
    assert_eq!(
        anon_get(&s, "/g/secret/a.txt"),
        refused("secret/a.txt", "blocked in this group")
    );
    assert_eq!(
        anon_get(&s, "/g/secret/"),
        refused("secret/", "blocked in this group")
    );
    assert_eq!(anon_get(&s, "/g/own/x.txt"), refused("own/x.txt", KEPT));
    let (st, body) = anon_get(&s, "/g/");
    let listed = body.contains("href=\"pub/\"") && body.contains("href=\"up.txt\"");
    assert!(st == 200 && listed && !body.contains("secret"), "{body}");
    assert_eq!(anon_get(&s, "/g/pub/b.txt"), (200, "b".into()));
    assert_eq!(anon_get(&s, "/g/up.txt"), (200, "up\n".into()));
    let asked = log.lock().unwrap().clone();
    assert!(!asked.iter().any(|p| p.starts_with("/own")), "{asked:?}");
    cli_ok(&s, "repo set g release=own/x.txt");
    assert_eq!(anon_get(&s, "/g/own/x.txt"), (200, "theirs\n".into()));
}

// ---- deploy members: writes through a group (decisions 7 to 10)

/// A group's deploy member (its `deploy`) is its first member, hosted;
/// groups of a format whose writes it cannot guard (OCI) have none.
/// Whoever sets it needs write on it, not only admin on the group: a
/// member they may not read is not there. A member taken out of the
/// group, by a change of its list or deleted, takes its writes no more.
#[test]
fn deploy_member_is_the_first_hosted_one_and_its_setter_may_write_it() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create d --format files
         repo create h --format files
         repo create hidden --format files
         repo create img --format oci
         repo create og --format oci -k group -s members=img",
    );
    g_with_admin_u(&s, "d,h");
    let e = cli_fails(&s, "repo set g deploy=h");
    let first = "deploy: h is not the group's first member: list it first";
    assert!(e.contains(first), "{e}");
    let e = cli_fails(&s, "repo set og deploy=img");
    let oci = "deploy: oci groups have no deploy member, and take no writes (those of ";
    assert!(e.contains(oci), "{e}");
    // u administers g: reading d is not enough, nor is a member u may
    // not read there.
    cli_ok(&s, "grant set d user:u read");
    let (st, v) = patch_g(&s, U, json!({"deploy": "d"}));
    let why = "setting deploy to d needs write on it: what is published through g goes there";
    assert_eq!((st, v["error"].as_str()), (403, Some(why)), "{v}");
    let (st, v) = patch_g(&s, U, json!({"deploy": "hidden"}));
    assert_eq!(
        (st, v["error"].as_str()),
        (404, Some("no repository hidden"))
    );
    cli_ok(&s, "grant set d user:u write");
    let (st, v) = patch_g(&s, U, json!({"deploy": "d", "description": "kept"}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "deploy"), "d");
    // Kept as it is, it is not checked again.
    let (st, v) = patch_g(&s, U, json!({"deploy": "d", "description": "again"}));
    assert_eq!(st, 200, "{v}");
    // Moved down, refused; taken out, it goes with it.
    let e = cli_fails(&s, "repo set g members=h,d");
    assert!(
        e.contains("deploy: d is not the group's first member"),
        "{e}"
    );
    cli_ok(&s, "repo set g members=h");
    assert_eq!(g_setting(&s, "deploy"), "");
    cli_ok(&s, "repo set g members=d,h deploy=d");
    cli_ok(&s, "repo delete d -y");
    assert_eq!(
        (g_setting(&s, "members"), g_setting(&s, "deploy")),
        (json!(["h"]), json!(""))
    );
}

/// A dump's deploy member kept as none while it is not first takes the
/// group's writes once a change lists it first: whoever makes that
/// change needs write on it, as one who sets it does (a member they may
/// not read is not there); other changes go on. A leave that would list
/// it first empties it instead: a leave makes no deploy member.
#[test]
fn tokens_deploy_kept_as_none_needs_write_to_be_listed_first() {
    let mut s = Server::start();
    cli_each(
        &s,
        "repo create d --format files
         repo create h --format files
         repo create k --format files -k group -s members=d,h -s deploy=d",
    );
    g_with_admin_u(&s, "d,h");
    cli_ok(&s, "repo set g deploy=d");
    // As a dump of another server may list them: d not first.
    sql(
        &s,
        r#"UPDATE repos SET settings = json_set(settings, '$.members', json('["h","d"]'))
           WHERE name IN ('g', 'k')"#,
    );
    s.restart();
    s.add_user("w", &[("g", "read"), ("d", "write")]);
    s.add_user("m", &[("h", "admin")]);
    let put = |p: &str| {
        let r = send_as(Method::PUT, &s.url(p), Who::User("w"), "hello");
        (r.status, r.body)
    };
    let ro = (405, "g is a group: it is read only\n".to_string());
    assert_eq!(put("/g/a.txt"), ro);
    assert_eq!(g_setting(&s, "deploy"), "d");
    let first = json!({"members": ["d", "h"]});
    let (st, v) = patch_g(&s, U, first.clone());
    assert_eq!((st, v["error"].as_str()), (404, Some("no repository d")));
    cli_ok(&s, "grant set d user:u read");
    let (st, v) = patch_g(&s, U, first.clone());
    let why = "listing d first makes it the deploy member, which needs write on it: \
               what is published through g goes there";
    assert_eq!((st, v["error"].as_str()), (403, Some(why)), "{v}");
    let (st, v) = patch_g(&s, U, json!({"description": "kept as none"}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(g_setting(&s, "members"), json!(["h", "d"]));
    assert_eq!(put("/g/a.txt"), ro);
    cli_ok(&s, "grant set d user:u write");
    let (st, v) = patch_g(&s, U, first);
    assert_eq!(st, 200, "{v}");
    assert_eq!(put("/g/a.txt").0, 201);
    // m, h's admin, takes h out of k: d is not made k's deploy member.
    let m = As::User("m", "m-password");
    let body = json!({"settings": {"members": []}});
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/k", m, body);
    assert_eq!(st, 200, "{v}");
    let k = s.json(&["repo", "show", "k"]);
    assert_eq!(k["settings"]["members"], json!(["d"]), "{k}");
    assert_eq!(k["settings"]["deploy"], "", "{k}");
}

/// A write to a group with a deploy member d goes to d, relayed as it
/// came, with the caller's own rights on d: anonymous callers are asked
/// to log in; a reader of the group who may not write d is refused 403
/// with the token line that writes through it, a token for the group
/// alone too (its scope on the group is none on d); a token for d
/// alone may not read the group. A label's path is not found. What is
/// written is d's, its row says through which group, and the group
/// answers it. Without a deploy member, the group is read only again.
#[test]
fn deploy_writes_through_the_group_go_to_its_member_as_the_caller() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create d --format files
         repo create h --format files
         repo create g --format files -k group -s members=d,h -s deploy=d",
    );
    s.add_user("w", &[("g", "read"), ("d", "write")]);
    s.add_user("r", &[("g", "read"), ("d", "read")]);
    let both = s.add_token("both --repos g,d --write");
    let w_scoped = |spec: &str| {
        let (st, v, _) = call(
            &s,
            Method::POST,
            "/api/v1/tokens",
            As::User("w", "w-password"),
            json!({"name": spec, "repos": spec.split('+').collect::<Vec<_>>(), "role": "write"}),
        );
        assert_eq!(st, 201, "{v}");
        v["token"].as_str().unwrap().to_string()
    };
    let g_only = w_scoped("g");
    let d_only = w_scoped("d");
    let put = |p: &str, who: Who, body: &str| {
        let r = send_as(Method::PUT, &s.url(p), who, body);
        (r.status, r.body)
    };
    let line = "pkgpod token create g-deploy --repos g,d --write";
    let refused = format!(
        "g publishes to d, which you may not write: writing through g needs write on d, with a token that names both: {line}\n"
    );
    assert_eq!(put("/g/a.txt", Who::Anon, "x").0, 401);
    assert_eq!(put("/g/a.txt", Who::User("r"), "x"), (403, refused.clone()));
    assert_eq!(put("/g/a.txt", Who::Basic(&g_only), "x"), (403, refused));
    assert_eq!(put("/g/a.txt", Who::Basic(&d_only), "x").0, 404);
    assert_eq!(put("/g/@first/a.txt", Who::User("w"), "x").0, 404);
    let (st, body) = put("/g/hello/hello.txt", Who::User("w"), "hello 1.0.0");
    assert_eq!(st, 201, "{body}");
    let (st, body) = put("/g/acme/acme.txt", Who::Basic(&both), "acme");
    assert_eq!(st, 201, "{body}");
    let rows = audited_rows(&s, "d", "upload");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|r| r.ends_with(" (via g)")), "{rows:?}");
    for p in ["/d/hello/hello.txt", "/g/hello/hello.txt"] {
        let r = send_as(Method::GET, &s.url(p), Who::User("w"), "");
        assert_eq!((r.status, r.body.as_str()), (200, "hello 1.0.0"), "{p}");
    }
    assert!(audited_rows(&s, "h", "upload").is_empty());
    // No deploy member: read only again.
    cli_ok(&s, "repo set g deploy=");
    assert_eq!(put("/g/b.txt", Who::Anon, "x").0, 401);
    let ro = (405, "g is a group: it is read only\n".to_string());
    assert_eq!(put("/g/b.txt", Who::User("w"), "x"), ro);
}

/// A write through a group fires the deploy member's webhooks, as one
/// made to it does, its summary saying through which group.
#[test]
fn deploy_webhooks_fire_on_the_member_and_say_via_the_group() {
    use std::time::{Duration, Instant};
    let s = Server::start();
    cli_each(
        &s,
        "repo create d --format files
         repo create g --format files -k group -s members=d -s deploy=d",
    );
    // The hook is made a second after d's first version at least.
    let made = pkgpod_base_now();
    while pkgpod_base_now() == made {
        std::thread::sleep(Duration::from_millis(50));
    }
    let (url, got) = receiver(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200)));
    let to = format!("{url}/hook");
    s.cli(&[
        "webhook", "create", "hook", &to, "--events", "version", "--repos", "d",
    ])
    .unwrap();
    let w = s.add_token("w --repos g,d --write");
    let r = send_as(Method::PUT, &s.url("/g/hello.txt"), Who::Basic(&w), "hello");
    assert_eq!(r.status, 201, "{}", r.body);
    let t0 = Instant::now();
    loop {
        let sent: Vec<Value> = got
            .lock()
            .unwrap()
            .iter()
            .filter_map(|g| serde_json::from_str(&g.2).ok())
            .collect();
        if let Some(v) = sent.first() {
            assert_eq!(v["repo"], "d", "{v}");
            let summary = v["summary"].as_str().unwrap_or("");
            assert!(summary.ends_with(" (via g)"), "{v}");
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "none sent");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A publish of `name` `version` to `repo` as its format's client sends
/// it, as token `t`: its status and body.
fn deploy_publish(s: &Server, format: &str, repo: &str, name: &str, t: &str) -> (u16, String) {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = s.dir.path().join(format!("publish-{n}"));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::new();
    let v = "1.0.0";
    let r = match format {
        "npm" => {
            let tgz = format!("{name} {v}").into_bytes();
            let doc = json!({
                "name": name,
                "versions": {v: {"name": name, "version": v}},
                "dist-tags": {"latest": v},
                "_attachments": {format!("{name}-{v}.tgz"): {"data": b64(&tgz), "length": tgz.len()}},
            });
            c.put(s.url(&format!("/{repo}/{name}")))
                .bearer_auth(t)
                .json(&doc)
        }
        "cargo" => c
            .put(s.url(&format!("/{repo}/api/v1/crates/new")))
            .header("authorization", t)
            .body(crate_publish_body(&dir, name, v)),
        "pypi" => {
            let f = make_dist(&dir, name, v, "wheel", "", 0);
            return twine_upload(&s.url(&format!("/{repo}/")), Some(("__token__", t)), &f);
        }
        "maven" => {
            let pom = format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
                 <artifactId>{name}</artifactId><version>{v}</version></project>"
            );
            c.put(s.url(&format!("/{repo}/org/acme/{name}/{v}/{name}-{v}.pom")))
                .basic_auth("token", Some(t))
                .body(pom)
        }
        "go" => {
            let m = format!("example.com/acme/{name}");
            let zip = crate::go::go_module_zip(&dir, &m, &format!("v{v}"), name);
            c.put(s.url(&format!("/{repo}/upload")))
                .basic_auth("token", Some(t))
                .body(zip)
        }
        _ => unreachable!("{format}"),
    };
    let r = r.send().unwrap();
    (r.status().as_u16(), r.text().unwrap_or_default())
}

/// A publish through a group to its deploy member takes no name new to
/// it that another hosted member of the group has held, in each format
/// that keeps names, refused in its words with its status for a name
/// taken (npm 403, cargo 409, PyPI 400, Maven and Go 409), naming the
/// group's rule and no member. A name no member has goes through, and
/// so does a held one the group releases. Published to the member
/// itself, it is not guarded.
#[test]
fn deploy_guard_refuses_a_name_another_member_holds_in_each_format() {
    if !have("python3") || !have("git") || !have("tar") {
        return;
    }
    let s = Server::start();
    let formats = [
        ("npm", 403, 201, "hello"),
        ("cargo", 409, 200, "hello"),
        ("pypi", 400, 200, "hello"),
        ("maven", 409, 201, "org.acme:hello"),
        ("go", 409, 201, "example.com/acme/hello"),
    ];
    let mut all = Vec::new();
    for (f, ..) in formats {
        cli_each(
            &s,
            &format!(
                "repo create {f}d --format {f}
                 repo create {f}h --format {f}
                 repo create {f}g --format {f} -k group -s members={f}d,{f}h -s deploy={f}d"
            ),
        );
        all.extend([format!("{f}d"), format!("{f}h"), format!("{f}g")]);
    }
    let w = s.add_token(&format!("w --repos {} --write", all.join(",")));
    for (f, taken, made, key) in formats {
        let (d, h, g) = (format!("{f}d"), format!("{f}h"), format!("{f}g"));
        let (st, body) = deploy_publish(&s, f, &h, "hello", &w);
        assert_eq!(st, made, "{f}: {body}");
        let (st, body) = deploy_publish(&s, f, &g, "hello", &w);
        let why = format!("group {g} has this name from another of its members");
        assert_eq!(st, taken, "{f}: {body}");
        assert!(body.contains(&why) && !body.contains(&h), "{f}: {body}");
        assert_eq!(s.json(&["repo", "packages", &d]), json!([]), "{f}");
        let (st, body) = deploy_publish(&s, f, &g, "acme", &w);
        assert_eq!(st, made, "{f}: {body}");
        cli_ok(&s, &format!("repo set {g} release={key}"));
        let (st, body) = deploy_publish(&s, f, &g, "hello", &w);
        assert_eq!(st, made, "{f} released: {body}");
        let names: Vec<Value> = s
            .json(&["repo", "packages", &d])
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(names.len(), 2, "{f}: {names:?}");
    }
    // Straight to the member: not guarded.
    cli_each(
        &s,
        "repo create xd --format npm
         repo create xh --format npm
         repo create xg --format npm -k group -s members=xd,xh -s deploy=xd",
    );
    let x = s.add_token("x --repos xd,xh,xg --write");
    assert_eq!(deploy_publish(&s, "npm", "xh", "hello", &x).0, 201);
    assert_eq!(deploy_publish(&s, "npm", "xd", "hello", &x).0, 201);
}

/// Maven sends an artifact's jar before its pom, whose catalog row
/// names the artifact: a jar through a group is guarded as its pom is,
/// so a refused deploy leaves nothing of the artifact in the deploy
/// member, and the group still answers it from the member that has it.
#[test]
fn deploy_guard_takes_no_maven_file_before_its_pom() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create md --format maven
         repo create mh --format maven
         repo create mg --format maven -k group -s members=md,mh -s deploy=md",
    );
    let w = s.add_token("w --repos md,mh,mg --write");
    assert_eq!(deploy_publish(&s, "maven", "mh", "hello", &w).0, 201);
    let dir = "org/acme/hello/1.0.0";
    for (file, body) in [("hello-1.0.0.jar", "a jar"), ("hello-1.0.0.pom", "a pom")] {
        let url = s.url(&format!("/mg/{dir}/{file}"));
        let r = send_as(Method::PUT, &url, Who::Basic(&w), body);
        let why = "org.acme:hello: group mg has this name from another of its members";
        assert!(r.status == 409 && r.body.contains(why), "{file}: {r:?}");
    }
    let get = |p: &str| send_as(Method::GET, &s.url(p), Who::Basic(&w), "");
    assert_eq!(get(&format!("/md/{dir}/hello-1.0.0.jar")).status, 404);
    let meta = get("/mg/org/acme/hello/maven-metadata.xml");
    assert!(
        meta.status == 200 && meta.body.contains("1.0.0"),
        "{meta:?}"
    );
    assert_eq!(s.json(&["versions", "md"]).as_array().unwrap().len(), 1);
}

/// A label's path through a group is not found, before the deploy
/// member's rights are asked: a cargo publish under one, and npm's
/// labelled registry (`-/label/`), as at a group without one.
#[test]
fn deploy_label_paths_through_a_group_are_not_found() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create cd --format cargo
         repo create cg --format cargo -k group -s members=cd -s deploy=cd
         repo create nd --format npm
         repo create ng --format npm -k group -s members=nd -s deploy=nd",
    );
    s.add_user("r", &[("cg", "read"), ("ng", "read")]);
    let w = s.add_token("w --repos cd,cg,nd,ng --write");
    for who in [Who::Basic(&w), Who::User("r")] {
        for p in ["/cg/@first/api/v1/crates/new", "/ng/-/label/first/hello"] {
            let r = send_as(Method::PUT, &s.url(p), who, "{}");
            assert_eq!(r.status, 404, "{p} {who:?}: {}", r.body);
        }
    }
}

/// A publish through a group takes no name new to its deploy member
/// that a proxy member of the group keeps, but one the proxy found
/// missing upstream, or one the group reserves; the proxy's upstream is
/// asked nothing for it.
#[test]
fn deploy_guard_refuses_a_name_a_proxy_member_keeps() {
    let s = Server::start();
    let (port, log) = stub_upstream_log(vec![("/lodash".into(), upstream_packument("lodash"))]);
    cli_each(
        &s,
        &format!(
            "repo create nd --format npm -s visibility=public
             repo create up --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public
             repo create ng --format npm -k group -s members=nd,up -s deploy=nd -s visibility=public"
        ),
    );
    let w = s.add_token("w --repos nd,ng --write");
    for p in ["/up/lodash", "/up/nothere"] {
        send_as(Method::GET, &s.url(p), Who::Anon, "");
    }
    let asked = log.lock().unwrap().len();
    let (st, body) = deploy_publish(&s, "npm", "ng", "lodash", &w);
    let why = "lodash: group ng has this name from another of its members, so a publish through ng does not take it; ng lets one through where it reserves or releases the name (its reserve and release settings)";
    assert_eq!((st, body), (403, json!({ "error": why }).to_string()));
    assert_eq!(deploy_publish(&s, "npm", "ng", "nothere", &w).0, 201);
    assert_eq!(log.lock().unwrap().len(), asked);
    cli_ok(&s, "repo set ng reserve=lodash*");
    // The proxy fetched it first: nd takes it once it is claimed
    // (protect_names).
    let (st, body) = deploy_publish(&s, "npm", "ng", "lodash", &w);
    assert!(
        st == 403 && body.contains("pkgpod name claim nd lodash"),
        "{st} {body}"
    );
    cli_ok(&s, "name claim nd lodash");
    assert_eq!(deploy_publish(&s, "npm", "ng", "lodash", &w).0, 201);
}

/// A group with a deploy member says so to every reader, member names
/// aside: its note gives the line that publishes through it, to that
/// member, and the token line; its How to install the same, with the
/// format's publish lines at the group's address (`pkgpod upload`,
/// which writes through the API, left out). Without one, publishing
/// goes to a member.
#[test]
fn deploy_lines_are_in_the_group_s_note_and_how_to_use() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create nd --format npm -s visibility=public
         repo create ng --format npm -k group -s members=nd -s deploy=nd -s visibility=public
         repo create pd --format pypi
         repo create pg --format pypi -k group -s members=pd -s deploy=pd",
    );
    let (st, note) = anon_get(&s, "/ng/");
    let base = s.url("/ng/");
    let line = "pkgpod token create ng-deploy --repos ng,nd --write";
    let want = format!(
        "\nPublishing here goes to nd, its first member, with a token that may write nd and names both:\n\n  npm publish --registry {base}\n  {line}\n"
    );
    assert!(st == 200 && note.ends_with(&want), "{st} {note}");
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
    let usage = con.page("/r/ng/use");
    for want in [
        line,
        "npm publish",
        "_authToken=",
        "Publishing here goes to nd, its first member.",
    ] {
        assert!(usage.contains(want), "{want}: {usage}");
    }
    let usage = con.page("/r/pg/use");
    let twine = format!("twine upload --repository-url {}", s.url("/pg/"));
    for want in [twine.as_str(), "--repos pg,pd --write"] {
        assert!(usage.contains(want), "{want}: {usage}");
    }
    assert!(!usage.contains("pkgpod upload"), "{usage}");
    cli_ok(&s, "repo set ng deploy=");
    let (_, note) = anon_get(&s, "/ng/");
    assert!(
        note.ends_with("\nPublish to a hosted repository.\n"),
        "{note}"
    );
    let usage = con.page("/r/ng/use");
    assert!(
        !usage.contains("npm publish") && !usage.contains("ng-deploy"),
        "{usage}"
    );
}

/// A files group answers a file a member has before what a hosted
/// member makes where it has none (a sum, a SHA256SUMS, a download
/// name's address): a later member's file of that name, a proxy's
/// upstream's too, is not shadowed by it. Where no member has a file
/// there, the made answer comes still, before a failing proxy's 502.
#[test]
fn history_group_serves_a_member_s_file_before_another_s_made_answer() {
    let s = Server::start();
    let port = stub_upstream_on(vec![(
        "/d/tool.bin.sha256".into(),
        b"upstream sum\n".to_vec(),
    )]);
    let dead = dead_port();
    cli_each(
        &s,
        &format!(
            "repo create h1 --format files -s visibility=public
             repo create h2 --format files -s visibility=public
             repo create p --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public
             repo create pdead --format files -k proxy -s upstream=http://127.0.0.1:{dead}/ -s visibility=public
             repo create g --format files -k group -s members=h1,h2,p -s visibility=public
             repo create g2 --format files -k group -s members=h1,pdead -s visibility=public"
        ),
    );
    let tok = s.mktoken("ci --repos h1 --write");
    let (st, body) = put_with(
        &s.url("/h1/d/hello.img?name=hello-20261201.img"),
        ("token", &tok),
        "one",
    );
    assert_eq!(st, 201, "{body}");
    upload_text(&s, "h1", "d/two.txt", "two");
    upload_text(&s, "h1", "d/tool.bin", "tool");
    upload_text(&s, "h2", "d/SHA256SUMS", "real sums\n");
    upload_text(&s, "h2", "d/hello.img.sha256", "real sum\n");
    upload_text(&s, "h2", "d/hello-20261201.img", "real dated");
    let get = |p: &str| {
        let r = send_as(Method::GET, &s.url(p), Who::Anon, "");
        (r.status, r.body)
    };
    // What h1 alone would make: its own answers.
    let two = format!("{}  two.txt\n", pkgpod_base::Digest::of(b"two").hex());
    assert_eq!(get("/h1/d/hello-20261201.img"), (200, "one".into()));
    assert_eq!(get("/h1/d/two.txt.sha256"), (200, two.clone()));
    for (path, want) in [
        ("/g/d/SHA256SUMS", "real sums\n"),
        ("/g/d/hello.img.sha256", "real sum\n"),
        ("/g/d/hello-20261201.img", "real dated"),
        ("/g/d/tool.bin.sha256", "upstream sum\n"),
        ("/g/d/hello.img", "one"),
        ("/g/d/two.txt.sha256", &two),
        ("/g2/d/two.txt.sha256", &two),
    ] {
        assert_eq!(get(path), (200, want.to_string()), "{path}");
    }
    assert_eq!(
        get("/g2/d/nothing.txt"),
        (502, "g2: a member could not be asked\n".into())
    );
    assert_eq!(get("/g/d/nothing.txt").0, 404);
}

/// A files member pinned at its label (`h@stable`) is read as of the
/// label's version while it moves on: a file changed since has the old
/// body, one removed since is still there, one added since is not (a
/// later member's of that name answers), and listings are of that
/// version. Moving the label moves the group. The label is not removed
/// while the group pins it (409, naming the group); unpinned, it is.
/// A public group of public members, pinned or not, is public; the
/// list shows the pin; a member deleted leaves the group pinned too.
#[test]
fn group_pinned_member_serves_its_label_s_version() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create h --format files -s visibility=public
         repo create h2 --format files -s visibility=public",
    );
    upload_text(&s, "h", "a.txt", "one");
    upload_text(&s, "h", "gone.txt", "lost");
    cli_ok(&s, "label set h stable");
    s.upload_text_replacing("h", "a.txt", "two");
    upload_text(&s, "h", "new.txt", "new");
    cli_ok(&s, "rm h gone.txt -y");
    upload_text(&s, "h2", "new.txt", "from h2");
    cli_ok(
        &s,
        "repo create g --format files -k group -s members=h@stable,h2 -s visibility=public",
    );
    assert_eq!(g_setting(&s, "members"), json!(["h@stable", "h2"]));
    let pinned = [
        ("/g/a.txt", 200, "one"),
        ("/g/gone.txt", 200, "lost"),
        ("/g/new.txt", 200, "from h2"),
        ("/h/a.txt", 200, "two"),
    ];
    for (p, st, body) in pinned {
        assert_eq!(anon_get(&s, p), (st, body.to_string()), "{p}");
    }
    let (st, list) = anon_get(&s, "/g/");
    assert_eq!(st, 200);
    for n in ["a.txt", "gone.txt", "new.txt"] {
        assert!(list.contains(&format!("href=\"{n}\"")), "{n}: {list}");
    }
    // The label moved: the group follows.
    cli_ok(&s, "label set h stable --force");
    let moved = [("/g/a.txt", 200, "two"), ("/g/new.txt", 200, "new")];
    for (p, st, body) in moved {
        assert_eq!(anon_get(&s, p), (st, body.to_string()), "{p}");
    }
    assert_eq!(anon_get(&s, "/g/gone.txt").0, 404);
    let (_, list) = anon_get(&s, "/g/");
    assert!(!list.contains("href=\"gone.txt\""), "{list}");
    // Not removed while pinned: 409, naming the group.
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let del = "/api/v1/repos/h/labels/stable";
    let (st, v, _) = call(&s, Method::DELETE, del, admin, Value::Null);
    let said = "label stable of h is pinned by group g: take h@stable out of its members first";
    assert_eq!((st, &v["error"]), (409, &json!(said)), "{v}");
    let e = cli_fails(&s, "label delete h stable -y");
    assert!(e.contains(said), "{e}");
    // A label it has not, a member not hosted: refused.
    let e = cli_fails(&s, "repo set g members=h@nosuch,h2");
    assert!(e.contains("h has no label nosuch"), "{e}");
    cli_ok(
        &s,
        "repo create px --format files -k proxy -s upstream=http://127.0.0.1:9/",
    );
    cli_ok(&s, "label set h2 stable");
    let e = cli_fails(&s, "repo set g members=h@stable,h2,px@stable");
    assert!(
        e.contains(
            "px is a proxy repository: only a hosted member, or a mirror with versions=true, is pinned at a label"
        ),
        "{e}"
    );
    // Unpinned, it reads the current version, and the label goes.
    cli_ok(&s, "repo set g members=h,h2");
    assert_eq!(anon_get(&s, "/g/a.txt"), (200, "two".into()));
    cli_ok(&s, "label delete h stable -y");
    // Pinned again, then deleted: it leaves the group.
    cli_ok(&s, "repo set g members=h2@stable,h");
    assert_eq!(anon_get(&s, "/g/new.txt"), (200, "from h2".into()));
    cli_ok(&s, "repo delete h2 -y");
    assert_eq!(g_setting(&s, "members"), json!(["h"]));
    assert_eq!(anon_get(&s, "/g/new.txt"), (200, "new".into()));
}

/// Publishes npm package `name` `version` to `repo` with write token `w`.
fn npm_publish_version(s: &Server, w: &str, repo: &str, name: &str, version: &str) {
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
    assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
}

/// An npm member pinned at its label is read as of that version by its
/// protocol too: the packument and tarballs of a version published
/// after the label are not there until the label moves. An OCI group,
/// whose registry reads members' current versions, pins none.
#[test]
fn group_pinned_npm_member_and_oci_groups() {
    let s = Server::start();
    cli_ok(&s, "repo create js --format npm -s visibility=public");
    let w = cli_token(&s, "w --repos js --write");
    npm_publish_version(&s, &w, "js", "hello", "1.0.0");
    cli_ok(&s, "label set js stable");
    npm_publish_version(&s, &w, "js", "hello", "2.0.0");
    cli_ok(
        &s,
        "repo create gj --format npm -k group -s members=js@stable -s visibility=public",
    );
    let versions = |p: &str| {
        let (st, body) = anon_get(&s, p);
        assert_eq!(st, 200, "{p}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let mut vs: Vec<String> = v["versions"].as_object().unwrap().keys().cloned().collect();
        vs.sort();
        (vs, v["dist-tags"]["latest"].clone())
    };
    assert_eq!(
        versions("/js/hello"),
        (vec!["1.0.0".into(), "2.0.0".into()], json!("2.0.0"))
    );
    assert_eq!(
        versions("/gj/hello"),
        (vec!["1.0.0".into()], json!("1.0.0"))
    );
    assert_eq!(
        anon_get(&s, "/gj/hello/-/hello-1.0.0.tgz"),
        (200, "hello 1.0.0".into())
    );
    assert_eq!(anon_get(&s, "/gj/hello/-/hello-2.0.0.tgz").0, 404);
    cli_ok(&s, "label set js stable --force");
    assert_eq!(
        versions("/gj/hello"),
        (vec!["1.0.0".into(), "2.0.0".into()], json!("2.0.0"))
    );
    assert_eq!(
        anon_get(&s, "/gj/hello/-/hello-2.0.0.tgz"),
        (200, "hello 2.0.0".into())
    );
    // OCI: refused.
    cli_ok(&s, "repo create img --format oci");
    let e = cli_fails(
        &s,
        "repo create go --format oci -k group -s members=img@stable",
    );
    assert!(
        e.contains("img@stable: oci groups pin no member at a label (yet): list img"),
        "{e}"
    );
}

/// A label groups pin, removed by a writer of the member: refused (409)
/// whoever asks, naming only the pinning groups the writer may read and
/// counting the others, whose names are not its to learn; the label
/// stays. A server admin is told every group.
#[test]
fn group_pin_unlabel_names_only_groups_the_writer_reads() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create h --format files
         repo create h2 --format files",
    );
    upload_text(&s, "h", "a.txt", "one");
    cli_ok(&s, "label set h stable");
    cli_each(
        &s,
        "repo create hidden-g --format files -k group -s members=h@stable
         repo create seen-g --format files -k group -s members=h@stable,h2",
    );
    add_users(&s, &["w"]);
    cli_each(
        &s,
        "grant set h user:w write
         grant set seen-g user:w read",
    );
    let del = "/api/v1/repos/h/labels/stable";
    let refused = |who: As| {
        let (st, v, _) = call(&s, Method::DELETE, del, who, Value::Null);
        assert_eq!(st, 409, "{v}");
        v["error"].as_str().unwrap().to_string()
    };
    let w = As::User("w", "w-password");
    let said = "label stable of h is pinned by group seen-g and 1 other group: \
                take h@stable out of their members first";
    assert_eq!(refused(w), said);
    cli_ok(&s, "grant delete seen-g user:w -y");
    let said = "label stable of h is pinned by 2 groups: take h@stable out of their members first";
    assert_eq!(refused(w), said);
    let pw = admin_password(&s);
    let said = "label stable of h is pinned by groups hidden-g, seen-g: \
                take h@stable out of their members first";
    assert_eq!(refused(As::User("admin", &pw)), said);
    let labels = s.json(&["label", "list", "h"]);
    assert!(labels.to_string().contains("stable"), "{labels}");
}
