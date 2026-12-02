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
    s.pkgpod("label acme stable");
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
    let e = s.try_pkgpod("label acme stable --force").unwrap_err();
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
    s.cli(&["label", "acme", "rel", "--note", "the first"])
        .unwrap();
    s.pkgpod("label acme rel --force");
    assert_eq!(audited_rows(&s, "acme", "label"), ["rel -> 2"]);
    assert_eq!(s.json(&["labels", "acme"])[0]["note"], "the first");
    s.cli_upload_text("hello-2.txt", "hello again", "acme");
    s.pkgpod("label acme rel --force");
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
    s.pkgpod("label acme rel");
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
    s.pkgpod("label acme first");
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

/// `pkgpod label --protect` and `--unprotect`, and `pkgpod labels`.
#[test]
fn labels_protect_with_the_cli() {
    let s = Server::start();
    s.add_repo("acme files");
    s.cli_upload_text("hello.txt", "hello", "acme");
    s.cli(&["label", "acme", "stable", "--note", "the first"])
        .unwrap();
    let out = s.pkgpod("label acme stable --protect");
    assert_eq!(out.trim(), "stable -> version 2, protected");
    let out = s.pkgpod("labels acme");
    let row = out.lines().find(|l| l.starts_with("stable")).unwrap();
    assert!(row.contains(" yes ") && row.ends_with("the first"), "{out}");
    let v = s.json(&["labels", "acme"]);
    assert_eq!(
        (&v[0]["name"], &v[0]["protected"]),
        (&json!("stable"), &json!(true))
    );
    s.cli_upload_text("hello-2.txt", "hello again", "acme");
    for line in ["label acme stable --force", "unlabel acme stable"] {
        let e = s.try_pkgpod(line).unwrap_err();
        assert!(e.contains("label stable is protected"), "{line}: {e}");
    }
    let e = s
        .try_pkgpod("label acme stable --protect --force")
        .unwrap_err();
    assert!(e.contains("cannot be used with"), "{e}");
    let e = s.try_pkgpod("label acme other --protect").unwrap_err();
    assert!(e.contains("acme has no label other"), "{e}");
    let out = s.pkgpod("label acme stable --unprotect");
    assert_eq!(out.trim(), "stable -> version 2, not protected");
    assert_eq!(
        s.pkgpod("label acme stable --force").trim(),
        "stable -> version 3"
    );
    s.pkgpod("unlabel acme stable");
    assert_eq!(s.json(&["labels", "acme"]), json!([]));
}
