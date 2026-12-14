// SPDX-License-Identifier: AGPL-3.0-only

//! Labels: protected ones, and the audit rows of labels' changes.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// `m` of acme's label path `p` (after `labels`) with `body` by `who`
/// (user and password; None: no one): the status and the reply.
fn labels(s: &Server, m: Method, p: &str, who: Option<(&str, &str)>, body: Value) -> (u16, Value) {
    let r = reqwest::blocking::Client::new()
        .request(m, format!("{}/api/v1/repos/acme/labels{p}", s.api))
        .json(&body);
    let r = match who {
        Some((u, pw)) => r.basic_auth(u, Some(pw)),
        None => r,
    };
    let r = r.send().unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

/// A repository admin protects a label: until it is unprotected, no
/// one moves it, forced or not, or removes it (409); who may only
/// write may not protect it (403), no one at all is asked to log in.
/// Its protection and unprotection are audited, once each.
#[test]
fn labels_protect_refuses_moves_and_removal() {
    let s = Server::start();
    s.add_repo("acme files visibility=public");
    s.add_user("dev", &[("acme", "write")]);
    s.add_user("boss", &[("acme", "admin")]);
    let (dev, boss) = (
        Some(("dev", "dev-password")),
        Some(("boss", "boss-password")),
    );
    s.cli_upload_text("hello.txt", "hello", "acme");
    s.pkgpod("label set acme stable");
    let protect =
        |who, on: bool| labels(&s, Method::PATCH, "/stable", who, json!({"protected": on}));
    assert_eq!(protect(None, true).0, 401);
    let (st, v) = protect(dev, true);
    assert_eq!((st, &v["code"]), (403, &json!("forbidden")), "{v}");
    let (st, v) = protect(boss, true);
    assert_eq!(
        (st, &v["protected"], &v["version"]),
        (200, &json!(true), &json!(2))
    );
    assert_eq!(protect(boss, true).0, 200);

    s.cli_upload_text("hello-2.txt", "hello again", "acme");
    let is_protected = |st: u16, v: &Value| {
        assert_eq!(
            (st, &v["error"]),
            (409, &json!("label stable is protected")),
            "{v}"
        );
    };
    for (who, force) in [(dev, false), (dev, true), (boss, true)] {
        let move_it = json!({"name": "stable", "force": force});
        let (st, v) = labels(&s, Method::POST, "", who, move_it);
        is_protected(st, &v);
    }
    let (st, v) = labels(&s, Method::DELETE, "/stable", boss, Value::Null);
    is_protected(st, &v);
    // Server admins too.
    let e = s.try_pkgpod("label set acme stable --force").unwrap_err();
    assert!(e.contains("label stable is protected"), "{e}");
    let (st, list) = labels(&s, Method::GET, "", None, Value::Null);
    assert_eq!(st, 200);
    let want = json!({"name": "stable", "version": 2, "note": "", "protected": true});
    for (k, v) in want.as_object().unwrap() {
        assert_eq!(&list[0][k], v, "{list}");
    }
    assert_eq!(get(&s.url("/acme/@stable/hello.txt"), None).1, "hello");
    assert_eq!(get(&s.url("/acme/@stable/hello-2.txt"), None).0, 404);
    assert_eq!(audited_rows(&s, "acme", "label protect"), ["stable"]);

    // Unprotected, it moves again, and stays unprotected.
    let (st, v) = protect(boss, false);
    assert_eq!((st, &v["protected"]), (200, &json!(false)), "{v}");
    assert_eq!(audited_rows(&s, "acme", "label unprotect"), ["stable"]);
    let move_it = json!({"name": "stable", "force": true});
    let (st, v) = labels(&s, Method::POST, "", dev, move_it);
    assert_eq!((st, &v["seq"]), (200, &json!(3)), "{v}");
    let (_, list) = labels(&s, Method::GET, "", None, Value::Null);
    assert_eq!(
        (&list[0]["version"], &list[0]["protected"]),
        (&json!(3), &json!(false))
    );
    let (st, _) = labels(&s, Method::DELETE, "/stable", dev, Value::Null);
    assert_eq!(st, 204);
    assert_eq!(protect(boss, true).0, 404);
}

/// A forced move onto the version a label names already changes
/// nothing, so it is not audited; a move to another version is.
#[test]
fn labels_protect_same_version_move_writes_no_audit_row() {
    let s = Server::start();
    s.add_repo("acme files");
    s.cli_upload_text("hello.txt", "hello", "acme");
    s.cli(&["label", "set", "acme", "rel", "--note", "the first"])
        .unwrap();
    s.pkgpod("label set acme rel --force");
    assert_eq!(audited_rows(&s, "acme", "label"), ["rel -> 2"]);
    assert_eq!(s.json(&["label", "list", "acme"])[0]["note"], "the first");
    s.cli_upload_text("hello-2.txt", "hello again", "acme");
    s.pkgpod("label set acme rel --force");
    assert_eq!(audited_rows(&s, "acme", "label"), ["rel -> 3", "rel -> 2"]);
}

/// Cleanup takes builds out of the current version and retention drops
/// old versions; a protected label's version keeps what it held.
#[test]
fn labels_protect_keeps_its_version_through_cleanup_and_retention() {
    let s = Server::start();
    s.add_repo("acme files visibility=public keep_versions=0 keep_days=0 cleanup_dirs=builds cleanup_keep_last=1");
    let pw = admin_password(&s);
    let admin = Some(("admin", pw.as_str()));
    s.cli_upload_text("tool.txt", "one", "acme -s path=builds/1/");
    s.pkgpod("label set acme rel");
    let on = json!({"protected": true});
    assert_eq!(labels(&s, Method::PATCH, "/rel", admin, on).0, 200);
    s.cli_upload_text("tool.txt", "two", "acme -s path=builds/2/");
    s.cli_upload_text("tool.txt", "three", "acme -s path=builds/3/");
    s.pkgpod("cleanup acme -y");
    s.pkgpod("gc --grace-hours 0");
    assert_eq!(get(&s.url("/acme/builds/1/tool.txt"), None).0, 404);
    assert_eq!(get(&s.url("/acme/builds/3/tool.txt"), None).1, "three");
    assert_eq!(get(&s.url("/acme/@rel/builds/1/tool.txt"), None).1, "one");
    // The current version and the label's: retention took the others.
    let seqs: Vec<i64> = s
        .json(&["versions", "acme"])
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, [5, 2]);
}

/// The console's Labels card: a protected label is marked; a repository
/// admin protects and unprotects it there; a protected label has no
/// remove button, and a user who may only write has no protect one.
#[test]
fn labels_protect_in_the_console() {
    let s = Server::start();
    let adm = Console::admin(&s, "adm");
    s.add_repo("acme files");
    s.add_user("dev", &[("acme", "write")]);
    s.cli_upload_text("hello.txt", "hello", "acme");
    s.pkgpod("label set acme first");
    let v = adm.text("/r/acme/versions");
    assert!(
        v.contains("/c/r/acme/labels/first/protect")
            && v.contains("/c/r/acme/labels/first/delete")
            && !v.contains(">protected</span>"),
        "{v}"
    );
    let v = adm.send("/c/r/acme/labels/first/protect", &[]);
    assert!(
        v.contains(">protected</span>")
            && v.contains("/c/r/acme/labels/first/unprotect")
            && !v.contains("/c/r/acme/labels/first/delete"),
        "{v}"
    );
    let list = s.json(&["versions", "acme"]);
    assert_eq!(list[0]["labels"], json!(["first"]), "{list}");
    let dev = Console::login(&s, "dev", "dev-password");
    let v = dev.text("/r/acme/versions");
    assert!(
        v.contains(">protected</span>")
            && !v.contains("/protect\"")
            && !v.contains("/c/r/acme/labels/first/delete"),
        "{v}"
    );
    let e = dev.send("/c/r/acme/labels/first/unprotect", &[]);
    assert!(e.contains("admin needed"), "{e}");
    let e = dev.send("/c/r/acme/labels/first/delete", &[]);
    assert!(e.contains("label first is protected"), "{e}");
    let v = adm.send("/c/r/acme/labels/first/unprotect", &[]);
    assert!(
        !v.contains(">protected</span>") && v.contains("/c/r/acme/labels/first/delete"),
        "{v}"
    );
}

/// `pkgpod label protect` and `unprotect`, and `pkgpod label list`.
#[test]
fn labels_protect_with_the_cli() {
    let s = Server::start();
    s.add_repo("acme files");
    s.cli_upload_text("hello.txt", "hello", "acme");
    s.cli(&["label", "set", "acme", "stable", "--note", "the first"])
        .unwrap();
    let out = s.pkgpod("label protect acme stable");
    assert_eq!(out.trim(), "stable -> version 2, protected");
    let out = s.pkgpod("label list acme");
    let row = out.lines().find(|l| l.starts_with("stable")).unwrap();
    assert!(row.contains(" yes ") && row.ends_with("the first"), "{out}");
    let v = s.json(&["label", "list", "acme"]);
    assert_eq!(
        (&v[0]["name"], &v[0]["protected"]),
        (&json!("stable"), &json!(true))
    );
    s.cli_upload_text("hello-2.txt", "hello again", "acme");
    for line in [
        "label set acme stable --force",
        "label delete acme stable -y",
    ] {
        let e = s.try_pkgpod(line).unwrap_err();
        assert!(e.contains("label stable is protected"), "{line}: {e}");
    }
    // Protecting moves nothing: it takes no --force.
    let (_, e) = s.unparsed("label protect acme stable --force");
    assert!(e.contains("'--force'"), "{e}");
    let e = s.try_pkgpod("label protect acme other").unwrap_err();
    assert!(e.contains("acme has no label other"), "{e}");
    let out = s.pkgpod("label unprotect acme stable");
    assert_eq!(out.trim(), "stable -> version 2, not protected");
    assert_eq!(
        s.pkgpod("label set acme stable --force").trim(),
        "stable -> version 3"
    );
    s.pkgpod("label delete acme stable -y");
    assert_eq!(s.json(&["label", "list", "acme"]), json!([]));
}

/// A rolling label (`pkgpod label set --rolling`) follows the current
/// version at each upload and is served there; moved by hand without
/// --rolling it is pinned and stays. A rolling label names the current
/// version only; its setting is audited.
#[test]
fn labels_rolling_follow_uploads_and_pin_when_moved() {
    let s = Server::start();
    s.add_repo("acme files visibility=public");
    s.upload_text("acme", "hello.txt", "hello");
    let out = s.pkgpod("label set acme edge --rolling");
    assert_eq!(out.trim(), "edge -> version 2, rolling");
    s.upload_text("acme", "hello-2.txt", "hello again");
    let edge = |s: &Server| {
        let v = s.json(&["label", "list", "acme"]);
        (v[0]["version"].clone(), v[0]["kind"].clone())
    };
    assert_eq!(edge(&s), (json!(3), json!("rolling")));
    assert_eq!(
        get(&s.url("/acme/@edge/hello-2.txt"), None).1,
        "hello again"
    );
    let row = s.pkgpod("label list acme");
    assert!(
        row.lines()
            .any(|l| l.starts_with("edge") && l.contains(" rolling ")),
        "{row}"
    );
    let e = s
        .try_pkgpod("label set acme edge --rolling --force -v 2")
        .unwrap_err();
    assert!(
        e.contains("a rolling label names the current version"),
        "{e}"
    );
    assert_eq!(
        s.pkgpod("label set acme edge --force -v 2").trim(),
        "edge -> version 2"
    );
    s.upload_text("acme", "hello-3.txt", "and again");
    assert_eq!(edge(&s), (json!(2), json!("pinned")));
    assert_eq!(get(&s.url("/acme/@edge/hello-2.txt"), None).0, 404);
    assert_eq!(
        audited_rows(&s, "acme", "label"),
        ["edge -> 2", "edge -> 2 (rolling)"]
    );
}

/// A repository's label_path: a label after the first names only the
/// version of the one before it (409 otherwise, naming why), and only
/// the first may be rolling; label_note_required asks a note of each
/// label set. Labels shaped like a time address are refused, as names
/// and in the path.
#[test]
fn labels_path_refuses_a_skip_and_a_note_is_required() {
    let s = Server::start();
    s.add_repo("acme files label_path=dev,staging,prod label_note_required=true");
    s.upload_text("acme", "hello.txt", "hello");
    let e = s.try_pkgpod("label set acme dev").unwrap_err();
    assert!(e.contains("acme needs a note with each label set"), "{e}");
    s.cli(&["label", "set", "acme", "dev", "--note", "first build"])
        .unwrap();
    let skip = json!({"name": "prod", "note": "go"});
    let pw = admin_password(&s);
    let (st, v) = labels(&s, Method::POST, "", Some(("admin", &pw)), skip);
    assert_eq!(st, 409, "{v}");
    assert_eq!(
        v["error"],
        "label prod follows staging on acme's label_path (dev,staging,prod): acme has no label staging"
    );
    s.cli(&["label", "set", "acme", "staging", "--note", "tested"])
        .unwrap();
    s.upload_text("acme", "hello-2.txt", "hello again");
    s.cli(&["label", "set", "acme", "dev", "--force", "--note", "next"])
        .unwrap();
    let e = s
        .cli(&["label", "set", "acme", "prod", "--note", "go"])
        .unwrap_err();
    assert!(e.contains("staging names version 2"), "{e}");
    let e = s
        .cli(&[
            "label",
            "set",
            "acme",
            "staging",
            "--force",
            "--rolling",
            "--note",
            "x",
        ])
        .unwrap_err();
    assert!(e.contains("only dev may be rolling"), "{e}");
    s.cli(&["label", "set", "acme", "prod", "-v", "2", "--note", "go"])
        .unwrap();
    let at: Vec<(String, i64)> = s
        .json(&["label", "list", "acme"])
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                l["name"].as_str().unwrap().into(),
                l["version"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        at,
        [("dev".into(), 3), ("prod".into(), 2), ("staging".into(), 2)]
    );
    for name in ["20261101", "20261101T000000Z"] {
        let e = s
            .cli(&["label", "set", "acme", name, "--note", "x"])
            .unwrap_err();
        assert!(e.contains("looks like a time"), "{name}: {e}");
    }
    let e = s
        .try_pkgpod("repo set acme label_path=dev,20261101T000000Z")
        .unwrap_err();
    assert!(e.contains("looks like a time"), "{e}");
}

/// Each version says where it came from, in the versions API and
/// `pkgpod versions`: the repository's making, an upload, a promotion
/// (from which repository and version, only to who may read it), a
/// rollback (to which version).
#[test]
fn labels_origin_is_recorded_for_upload_promote_and_rollback() {
    let s = Server::start();
    s.add_repo("acme files");
    s.add_repo("stable files visibility=public");
    s.upload_text("acme", "hello.txt", "hello");
    s.pkgpod("promote acme stable hello.txt -y");
    s.upload_text_replacing("acme", "hello.txt", "hello 2");
    s.pkgpod("rollback acme 2 -y");
    let origins = |repo: &str| -> Vec<Value> {
        s.json(&["versions", repo])
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["origin"].clone())
            .collect()
    };
    assert_eq!(
        origins("acme"),
        [
            json!({"kind": "rollback", "version": 2}),
            json!({"kind": "upload"}),
            json!({"kind": "upload"}),
            json!({"kind": "create"}),
        ]
    );
    assert_eq!(
        origins("stable")[0],
        json!({"kind": "promote", "repo": "acme", "version": 2})
    );
    let out = s.pkgpod("versions acme");
    assert!(out.lines().next().unwrap().contains("ORIGIN"), "{out}");
    assert!(
        out.contains("rollback to 2") && out.contains("upload"),
        "{out}"
    );
    let out = s.pkgpod("versions stable");
    assert!(out.contains("promote from acme@2"), "{out}");
    // Who may not read acme is not told it.
    let r = send_as(
        Method::GET,
        &format!("{}/api/v1/repos/stable/versions", s.api),
        Who::Anon,
        "",
    );
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v[0]["origin"], json!({"kind": "promote"}), "{v}");
}

/// `GET /api/v1/blobs/<sha256>` and `pkgpod blob`: each path of the
/// repositories the caller may read that held a file, from which
/// version and when, whether the current version holds it, the
/// versions kept that do and their labels; 404 where none the caller
/// reads has, 400 for what is no sha256.
#[test]
fn labels_blob_api_says_where_and_when_a_file_appeared() {
    use sha2::Digest as _;
    let s = Server::start();
    s.add_repo("acme files");
    s.add_repo("pub files visibility=public");
    let sha: String = sha2::Sha256::digest(b"hello")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    s.upload_text("acme", "hello.txt", "hello");
    s.pkgpod("label set acme rel");
    s.upload_text_replacing("acme", "hello.txt", "hello 2");
    s.upload_text("pub", "dir/hello.txt", "hello");
    let v = s.json(&["blob", &sha]);
    assert_eq!(v["sha256"], sha.as_str());
    let seen = v["seen"].as_array().unwrap();
    assert_eq!(seen.len(), 2, "{v}");
    let acme = seen.iter().find(|x| x["repo"] == "acme").unwrap();
    for (k, want) in [
        ("path", json!("hello.txt")),
        ("format", json!("files")),
        ("version", json!(2)),
        ("current", json!(false)),
        ("versions", json!([2])),
        ("labels", json!(["rel"])),
    ] {
        assert_eq!(acme[k], want, "{k}: {acme}");
    }
    assert!(acme["added"].as_i64().unwrap() > 0);
    let public = seen.iter().find(|x| x["repo"] == "pub").unwrap();
    assert_eq!(
        (&public["path"], &public["current"], &public["versions"]),
        (&json!("dir/hello.txt"), &json!(true), &json!([2]))
    );
    let out = s.pkgpod(&format!("blob sha256:{sha}"));
    assert!(
        out.lines()
            .any(|l| l.starts_with("acme") && l.contains("hello.txt") && l.ends_with("rel")),
        "{out}"
    );
    // Anonymous: the public repository's only.
    let blob = |who: Who, sha: &str| {
        let r = send_as(
            Method::GET,
            &format!("{}/api/v1/blobs/{sha}", s.api),
            who,
            "",
        );
        (
            r.status,
            serde_json::from_str::<Value>(&r.body).unwrap_or(Value::Null),
        )
    };
    let (st, v) = blob(Who::Anon, &sha);
    assert_eq!(st, 200);
    let repos: Vec<&Value> = v["seen"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| &x["repo"])
        .collect();
    assert_eq!(repos, [&json!("pub")]);
    // Held only where the caller may not read, or nowhere: not there.
    let only_acme: String = sha2::Sha256::digest(b"hello 2")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (st, v) = blob(Who::Anon, &only_acme);
    assert_eq!(st, 404, "{v}");
    let (st, _) = blob(Who::Anon, &"0".repeat(64));
    assert_eq!(st, 404);
    let (st, v) = blob(Who::Anon, "hello");
    assert_eq!(st, 400, "{v}");
}

/// A time's address, `@YYYYMMDDTHHMMSSZ/` or `@YYYYMMDD/` (the end of
/// that UTC day), sends a read (302, asked again each time) to the same
/// path, its query kept, at the number of the version current then; its
/// base path to that version's listing. A time to come is now; one
/// before the first version, a date that is none, or a time whose
/// version retention took, is not found. A write there is refused as at
/// a label, and a caller who may not read is told no more than anywhere.
#[test]
fn labels_snapshot_time_addresses_send_to_the_version_then() {
    let s = Server::start();
    s.add_repo("acme files");
    s.add_user("dev", &[("acme", "write")]);
    for c in ["one", "two"] {
        s.cli_upload_text("hello.txt", c, "acme -s replace=true");
    }
    // Versions 1, 2 and 3 made an hour apart, from a month ago on.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let start = (now - 30 * 86400) / 86400 * 86400;
    sql(
        &s,
        &format!(
            "UPDATE versions SET created = {start} + seq * 3600,
                 replaced = CASE WHEN replaced IS NULL THEN NULL
                                 ELSE {start} + (seq + 1) * 3600 END"
        ),
    );
    let at = |t: i64| {
        let ts = jiff::Timestamp::from_second(t).unwrap();
        ts.strftime("%Y%m%dT%H%M%SZ").to_string()
    };
    let day = at(start)[..8].to_string();
    let ask =
        |who: Who, path: &str| send_as(Method::GET, &s.url(&format!("/acme/{path}")), who, "");
    let dev = || Who::User("dev");
    let sent = |path: &str, to: &str| {
        let r = ask(dev(), path);
        let want = (302, Some(to.to_string()), Some("private, no-cache".into()));
        assert_eq!(
            (r.status, r.h("location"), r.h("cache-control")),
            want,
            "{path}"
        );
    };
    sent(
        &format!("@{}/hello.txt", at(start + 2 * 3600)),
        "/acme/@2/hello.txt",
    );
    sent(
        &format!("@{}/hello.txt?x=1", at(start + 3 * 3600 - 1)),
        "/acme/@2/hello.txt?x=1",
    );
    sent(
        &format!("@{}/hello.txt", at(start + 3 * 3600)),
        "/acme/@3/hello.txt",
    );
    sent(&format!("@{day}/hello.txt"), "/acme/@3/hello.txt");
    sent("@99991231/hello.txt", "/acme/@3/hello.txt");
    sent(&format!("@{}/", at(start + 2 * 3600)), "/acme/@2/");
    sent(&format!("@{}", at(start + 2 * 3600)), "/acme/@2/");
    // Followed: the file, the listing of the base path.
    let read = |path: &str| {
        get(
            &s.url(&format!("/acme/{path}")),
            Some(("dev", "dev-password")),
        )
    };
    assert_eq!(
        read(&format!("@{}/hello.txt", at(start + 2 * 3600))),
        (200, "one".into())
    );
    assert_eq!(read(&format!("@{day}/hello.txt")), (200, "two".into()));
    let (st, listing) = read(&format!("@{}/", at(start + 2 * 3600)));
    assert!(
        st == 200 && listing.contains("hello.txt"),
        "{st}: {listing}"
    );
    // Not found: before the first version, no such date.
    for path in [
        format!("@{}/hello.txt", at(start + 3599)),
        "@20261341/hello.txt".into(),
    ] {
        assert_eq!(ask(dev(), &path).status, 404, "{path}");
    }
    // Read only; the anonymous asked to log in first.
    let t = at(start + 2 * 3600);
    let put = send_as(
        Method::PUT,
        &s.url(&format!("/acme/@{t}/new.txt")),
        dev(),
        "x",
    );
    assert_eq!(put.status, 405, "{}", put.body);
    assert_eq!(ask(Who::Anon, &format!("@{t}/hello.txt")).status, 401);
    // Retention took version 2: what was current then is not known.
    sql(&s, "DELETE FROM versions WHERE seq = 2");
    assert_eq!(ask(dev(), &format!("@{t}/hello.txt")).status, 404);
    sent(
        &format!("@{}/hello.txt", at(start + 3 * 3600)),
        "/acme/@3/hello.txt",
    );
}

/// A hotfix on a label is a version beside the current one: made on
/// the label's version, labelled anew, never current (the current
/// version and the rolling labels stay; the next number is beyond it);
/// with --with-deps it pulls the packages its dists need; from another
/// repository's paths too; its plan says what it leaves unmet.
#[test]
fn plan_hotfix_on_a_label_is_detached_and_pulls_deps() {
    if !pkgpod_deb::testutil::have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.mkrepo("acme --format deb -s sign=false");
    let dist = ["op", "acme", "dist-set", "name=stable", "components=main"];
    s.cli(&[&dist[..], &["architectures=amd64", "-y"]].concat())
        .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let deb = |name: &str, version: &str, extra: &str| {
        let p = pkgpod_deb::testutil::build_deb(&debs, name, version, "amd64", "xz", extra);
        p.to_str().unwrap().to_string()
    };
    let up = |file: String| s.cli(&["upload", "acme", &file]).unwrap();
    up(deb("hello", "1.0.0", ""));
    s.cli(&["label", "set", "acme", "prod"]).unwrap();
    up(deb("libfoo", "2.0", ""));
    s.cli(&["label", "set", "acme", "edge", "--rolling"])
        .unwrap();
    up(deb("hello", "1.1.0", "Depends: libfoo (>= 2)\n"));
    let current = |s: &Server| s.json(&["status", "acme"])["version"]["seq"].as_i64();
    assert_eq!(current(&s), Some(5));

    // On prod's version 3, with what it needs from the current one.
    let fix = deb("hello", "1.0.1", "Depends: libfoo (>= 2)\n");
    let out = s
        .cli_said(&[
            "hotfix",
            "acme",
            "--on",
            "prod",
            "--as",
            "prod-fix1",
            &fix,
            "--with-deps",
            "--note",
            "the fix",
            "-y",
        ])
        .unwrap();
    assert!(
        out.contains("hotfix prod-fix1 on prod (version 3): added hello 1.0.1 (amd64) to stable/main with 1 dependency pulled: libfoo 2.0: version 6"),
        "{out}"
    );
    assert!(!out.contains("warning"), "{out}");
    assert_eq!(current(&s), Some(5));
    let v = s.json(&["versions", "acme"]);
    let six = &v[0];
    assert_eq!(
        (
            &six["seq"],
            &six["parent"],
            &six["detached"],
            &six["labels"]
        ),
        (&json!(6), &json!(3), &json!(true), &json!(["prod-fix1"])),
        "{v}"
    );
    assert_eq!(
        six["origin"],
        json!({"kind": "hotfix", "label": "prod", "version": 3}),
        "{v}"
    );
    let labels = s.json(&["label", "list", "acme"]);
    let at: Vec<(String, i64, String)> = labels
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                l["name"].as_str().unwrap().to_string(),
                l["version"].as_i64().unwrap(),
                l["kind"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want = [
        ("edge", 5, "rolling"),
        ("prod", 3, "pinned"),
        ("prod-fix1", 6, "pinned"),
    ];
    let want: Vec<(String, i64, String)> = want
        .iter()
        .map(|(n, v, k)| (n.to_string(), *v, k.to_string()))
        .collect();
    assert_eq!(at, want);
    assert_eq!(labels[2]["note"], "the fix");
    let listed = s
        .cli(&["ls", "acme", "dists/stable/main", "-v", "prod-fix1"])
        .unwrap();
    assert!(
        listed.contains("hello_1.0.0_amd64.deb")
            && listed.contains("hello_1.0.1_amd64.deb")
            && listed.contains("libfoo_2.0_amd64.deb")
            && !listed.contains("hello_1.1.0"),
        "{listed}"
    );
    let table = s.cli(&["versions", "acme"]).unwrap();
    assert!(
        table.contains("6 (detached)") && table.contains("hotfix on prod (3)"),
        "{table}"
    );
    // The next version is beyond it, on the current line.
    up(deb("tool", "1.0", ""));
    assert_eq!(current(&s), Some(7));
    let v = s.json(&["versions", "acme"]);
    assert_eq!((&v[0]["seq"], &v[0]["parent"]), (&json!(7), &json!(5)));
    assert_eq!(s.json(&["label", "list", "acme"])[0]["version"], 7);

    // From another repository's paths: its plan first, then applied.
    s.mkrepo("dev --format deb -s sign=false");
    s.cli(&[
        "op",
        "dev",
        "dist-set",
        "name=stable",
        "components=main",
        "architectures=amd64",
        "-y",
    ])
    .unwrap();
    s.cli(&[
        "upload",
        "dev",
        &deb("hello", "1.0.2", "Depends: libnone\n"),
    ])
    .unwrap();
    let path = "dists/stable/main/hello_1.0.2_amd64.deb";
    let args = [
        "hotfix",
        "acme",
        "--on",
        "prod",
        "--as",
        "prod-fix2",
        "--from",
        "dev",
        path,
    ];
    let out = s.cli_said(&[&args[..], &["--plan"]].concat()).unwrap();
    assert!(
        out.contains(
            "promoted 1 path(s) as hotfix prod-fix2 on prod (version 3) from dev version 3"
        ),
        "{out}"
    );
    assert!(
        out.contains("warning: hello 1.0.2 (amd64) in stable needs libnone"),
        "{out}"
    );
    assert!(out.contains("pkgpod apply "), "{out}");
    let out = s.cli(&[&args[..], &["-y"]].concat()).unwrap();
    assert!(out.contains("version 8"), "{out}");
    let v = s.json(&["versions", "acme"]);
    assert_eq!(
        v[0]["origin"],
        json!({"kind": "hotfix", "label": "prod", "version": 3, "repo": "dev", "from": 3}),
        "{v}"
    );
    assert_eq!(current(&s), Some(7));

    // Refused: a label it has, one it lacks.
    let err = s.cli(&[&args[..], &["-y"]].concat()).unwrap_err();
    assert!(err.contains("acme already has a label prod-fix2"), "{err}");
    let err = s
        .cli(&["hotfix", "acme", "--on", "nothing", "--as", "x-1", &fix])
        .unwrap_err();
    assert!(err.contains("acme has no label nothing"), "{err}");
}

/// A diff by package says, for each package and place, the versions one
/// version has and the other has not; the graph of a repository's
/// versions shows a hotfix beside the current line and where each
/// version came from, step by step across repositories, as far as the
/// caller may read.
#[test]
fn plan_package_diff_and_versions_graph() {
    if !pkgpod_deb::testutil::have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    for r in ["dev", "prod"] {
        s.mkrepo(&format!("{r} --format deb -s sign=false"));
        s.cli(&[
            "op",
            r,
            "dist-set",
            "name=stable",
            "components=main",
            "architectures=amd64",
            "-y",
        ])
        .unwrap();
    }
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let up = |repo: &str, name: &str, version: &str| {
        let p = pkgpod_deb::testutil::build_deb(&debs, name, version, "amd64", "xz", "");
        s.cli(&["upload", repo, p.to_str().unwrap()]).unwrap();
    };
    up("dev", "hello", "1.0.0");
    up("dev", "libfoo", "1.0");
    up("dev", "hello", "1.1.0");
    s.cli(&["op", "dev", "remove", "packages=hello_1.0.0", "-y"])
        .unwrap();

    // By package: hello changed, libfoo added; the other way, removed.
    let rows = |from: &str, to: &str| {
        let v = s.json(&["diff", "dev", from, to, "--packages"]);
        v["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                format!(
                    "{} {} {} {} {:?} {:?}",
                    p["change"].as_str().unwrap(),
                    p["place"].as_str().unwrap(),
                    p["arch"].as_str().unwrap(),
                    p["package"].as_str().unwrap(),
                    p["old"].as_array().unwrap(),
                    p["new"].as_array().unwrap()
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rows("3", "6"),
        [
            r#"changed stable/main amd64 amd64 hello [String("1.0.0")] [String("1.1.0")]"#,
            r#"added stable/main amd64 amd64 libfoo [] [String("1.0")]"#,
        ]
    );
    assert_eq!(
        rows("4", "3"),
        [r#"removed stable/main amd64 amd64 libfoo [String("1.0")] []"#]
    );
    let table = s.cli(&["diff", "dev", "3", "6", "--packages"]).unwrap();
    let line = table
        .lines()
        .find(|l| l.contains("hello"))
        .unwrap_or_default();
    let words: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(
        words,
        [
            "changed",
            "amd64",
            "hello",
            "1.0.0",
            "1.1.0",
            "stable/main",
            "amd64"
        ],
        "{table}"
    );

    // prod: promoted from dev's version 5, labelled, rolled back, and a
    // hotfix on its label.
    let path = "dists/stable/main/hello_1.1.0_amd64.deb";
    s.cli(&["promote", "dev", "prod", path, "-v", "5", "-y"])
        .unwrap();
    s.cli(&["label", "set", "prod", "prod"]).unwrap();
    s.cli(&["rollback", "prod", "2", "-y"]).unwrap();
    let fix = pkgpod_deb::testutil::build_deb(&debs, "hello", "1.1.1", "amd64", "xz", "");
    s.cli(&[
        "hotfix",
        "prod",
        "--on",
        "prod",
        "--as",
        "prod-fix",
        fix.to_str().unwrap(),
        "-y",
    ])
    .unwrap();
    let graph = s.cli(&["versions", "prod", "--graph"]).unwrap();
    let lines: Vec<&str> = graph.lines().collect();
    let starts = [
        "* 5 [prod-fix] (detached) hotfix on prod (3) <- prod@3 promote from dev@5 <- dev@5 upload: hotfix prod-fix on prod (version 3): added hello 1.1.1",
        "| * 4 (current) rollback to 2 <- prod@2 change: rollback to version 2",
        "|/",
        "* 3 [prod] promote from dev@5 <- dev@5 upload: promoted 1 path(s) from dev version 5",
        "* 2 change: ",
        "* 1 create: repository created",
    ];
    assert_eq!(lines.len(), starts.len(), "{graph}");
    for (l, want) in lines.iter().zip(starts) {
        assert!(l.starts_with(want), "{l:?} is not {want:?}:\n{graph}");
    }
    // The same as JSON: the lineage.
    let v = s.json(&["versions", "prod", "--graph"]);
    assert_eq!(v["current"], 4, "{v}");
    let chain = &v["versions"][0]["chain"];
    let steps: Vec<(String, i64)> = chain
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["repo"].as_str().unwrap().into(),
                x["version"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(steps, [("prod".to_string(), 3), ("dev".to_string(), 5)]);

    // To one who reads prod and not dev, the chain ends before dev.
    s.add_user("reader", &[("prod", "read")]);
    let r = reqwest::blocking::Client::new()
        .get(format!(
            "{}/api/v1/repos/prod/lineage?version=prod-fix",
            s.api
        ))
        .basic_auth("reader", Some("reader-password"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().unwrap();
    let chain = &v["versions"][0]["chain"];
    assert_eq!(chain.as_array().unwrap().len(), 1, "{v}");
    assert_eq!(chain[0]["origin"], json!({"kind": "promote"}), "{v}");
    let text = v.to_string();
    assert!(
        !text.contains("\"dev\"") && !text.contains("from dev"),
        "{v}"
    );
}

/// A repository's signed state: what its labels name and its current
/// version, checked with `pkgpod verify-state` against its key; its
/// serial grows as a version comes and a label moves, and the earlier
/// state is refused once a later serial was seen. The serving
/// listener's `/.well-known/pkgpod/state/<repo>` is the same document,
/// a private repository's to its readers alone.
#[test]
fn a_signed_state_verifies_and_its_serial_grows() {
    let s = Server::start();
    crate::formats::main_key(&s);
    s.mkrepo("acme --format files");
    s.upload_text("acme", "docs/readme.txt", "hello\n");
    s.cli(&["label", "set", "acme", "stable"]).unwrap();
    let key = s.dir.path().join("acme.asc");
    std::fs::write(&key, s.cli(&["key", "public", "main"]).unwrap()).unwrap();
    let key = key.to_str().unwrap();
    let v = s.json(&["verify-state", "acme", "--key", key]);
    let one = v["serial"].as_i64().unwrap();
    let current = v["current"]["version"].clone();
    assert_eq!(v["labels"]["stable"]["version"], current, "{v}");
    let out = s.cli(&["verify-state", "acme", "--key", key]).unwrap();
    assert!(out.contains("stable"), "{out}");

    // At the serving listener: not there to an anonymous caller, the
    // same state to a reader.
    let at = s.url("/.well-known/pkgpod/state/acme");
    assert_eq!(get(&at, None).0, 404);
    let tok = s.mktoken("reader --repos acme");
    let (st, doc) = get(&at, Some(("token", &tok)));
    assert_eq!(st, 200, "{doc}");
    let file = s.dir.path().join("state-one.txt");
    std::fs::write(&file, &doc).unwrap();
    let file = file.to_str().unwrap();
    let v = s.json(&["verify-state", "acme", "--key", key, "--file", file]);
    assert_eq!(v["serial"], one, "{v}");

    // A new version, the label moved to it: a higher serial, and the
    // state before refused to whoever saw it.
    s.upload_text("acme", "docs/news.txt", "acme 1.0.0\n");
    s.cli(&["label", "set", "acme", "stable", "--force"])
        .unwrap();
    let floor = one.to_string();
    let v = s.json(&["verify-state", "acme", "--key", key, "--serial", &floor]);
    let two = v["serial"].as_i64().unwrap();
    assert!(two > one, "{one} {two}");
    assert_ne!(v["current"]["version"], current, "{v}");
    assert_eq!(v["labels"]["stable"]["version"], v["current"]["version"]);
    let floor = two.to_string();
    let old = ["verify-state", "acme", "--key", key, "--file", file];
    let e = s
        .cli(&[&old[..], &["--serial", &floor]].concat())
        .unwrap_err();
    assert!(e.contains("older state"), "{e}");
    // Not another repository's; not with another key.
    let e = s
        .cli(&["verify-state", "other", "--key", key, "--file", file])
        .unwrap_err();
    assert!(e.contains("not of other"), "{e}");
    let who = "pkgpod e2e <other@example.invalid>";
    s.cli(&["key", "generate", "other", who]).unwrap();
    let theirs = s.dir.path().join("other.asc");
    std::fs::write(&theirs, s.cli(&["key", "public", "other"]).unwrap()).unwrap();
    let e = s
        .cli(&["verify-state", "acme", "--key", theirs.to_str().unwrap()])
        .unwrap_err();
    assert!(e.contains("signature"), "{e}");

    // A public repository's state is everyone's.
    s.cli(&["repo", "set", "acme", "visibility=public"])
        .unwrap();
    let (st, doc) = get(&at, None);
    assert_eq!(st, 200, "{doc}");
    assert!(doc.contains("BEGIN PGP SIGNED MESSAGE"), "{doc}");
}
