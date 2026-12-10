// SPDX-License-Identifier: AGPL-3.0-only

//! The console's screens of checks before publishing (lane c of P9c):
//! uploads held for review (a repository's tab, one held upload's
//! page, Release… and Reject…, a line on the home page), versions'
//! states and redacted files on a package's page, a proxy's package
//! page, the repository settings' groups, Server → Hooks and a scan for
//! secrets.

use reqwest::Method;
use serde_json::Value;

use crate::common::*;

/// The ids of the changes held in `repo`, oldest first (the API's).
fn held_ids(s: &Server, repo: &str) -> Vec<i64> {
    let pw = admin_password(s);
    let path = format!("/api/v1/repos/{repo}/held");
    let (st, v, _) = call(s, Method::GET, &path, As::User("admin", &pw), Value::Null);
    assert_eq!(st, 200, "{v}");
    let mut ids: Vec<i64> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_i64().unwrap())
        .collect();
    ids.sort();
    ids
}

/// Uploads held for review are their repository admins': a tab while
/// something is held, a line on the home page (counted by the bell),
/// each one's page with why, each check and its files to download;
/// Release… publishes one, Reject… lets one go. A reader sees none of
/// it.
#[test]
fn console_held_uploads_are_reviewed_by_admins() {
    let s = Server::start();
    s.add_repo_with("acme files", &["visibility=public"]);
    s.cli_upload_text("first.txt", "first", "acme -s path=first/");
    crate::held::hold_uploads(&s, "acme");
    s.upload_text("acme", "hello/1.0.0/hello.txt", "hello one");
    s.upload_text("acme", "hello/2.0.0/hello.txt", "hello two");
    let ids = held_ids(&s, "acme");
    assert_eq!(ids.len(), 2);
    s.add_user("reader", &[("acme", "read")]);
    s.add_user("lead", &[("acme", "admin")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let reader = Console::login(&s, "reader", "reader-password");

    // The home page and the bell, the repository's tab.
    let home = lead.text("/");
    assert!(
        home.contains("has 2 uploads held for review, the older one since"),
        "{home}"
    );
    assert!(
        home.contains("href=\"/r/acme?tab=held\">Review them</a>"),
        "{home}"
    );
    assert!(home.contains("class=\"bell\""), "{home}");
    let page = lead.text("/r/acme");
    assert!(page.contains("Held for review <small>2</small>"), "{page}");
    let list = lead.text("/r/acme/held");
    for id in &ids {
        assert!(
            list.contains(&format!("href=\"/r/acme/held/{id}\"")),
            "{list}"
        );
    }
    assert!(list.contains("q: “q looked”"), "{list}");
    assert!(list.contains("hello.txt 1.0.0"), "{list}");

    // One held upload.
    let one = lead.text(&format!("/r/acme/held/{}", ids[0]));
    for want in [
        "<h1>Held upload: hello.txt 1.0.0</h1>",
        "admin uploaded it today at ",
        "It is not published: nobody can install it until an admin of acme releases it. If nobody does, it goes in 14 days, on ",
        "q said to hold it for review: “q looked”",
        "<span class=\"state warn\">Hold for review</span>",
        "hello/1.0.0/hello.txt",
        "The package hello.txt 1.0.0",
        "This makes v3.",
        "name=\"reason\"",
    ] {
        assert!(one.contains(want), "{want}: {one}");
    }
    let dl = format!(
        "/api/v1/repos/acme/held/{}/files/hello%2F1.0.0%2Fhello.txt",
        ids[0]
    );
    assert!(one.contains(&format!("href=\"{dl}\"")), "{one}");
    let r = lead.get(&dl).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "hello one");

    // A reader: no tab, no line, no page.
    assert!(!reader.text("/r/acme").contains("Held for review"));
    assert!(!reader.text("/").contains("held for review"));
    let r = reader
        .get(&format!("/r/acme/held/{}", ids[0]))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let said = reader.send(&format!("/c/r/acme/held/{}/release", ids[0]), &[]);
    assert!(said.contains("class=\"error\""), "{said}");

    // Release…: published, then the version it made.
    let r = lead
        .post(&format!("/c/r/acme/held/{}/release", ids[0]))
        .send()
        .unwrap();
    let to = r.headers()["hx-redirect"].to_str().unwrap().to_string();
    let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert_eq!(to, "/r/acme?tab=versions&v=3");
    assert!(
        toast.contains("Released hello.txt 1.0.0, making v3."),
        "{toast}"
    );
    assert_eq!(get(&s.url("/acme/hello/1.0.0/hello.txt"), None).0, 200);

    // Reject…, with why.
    let r = lead
        .post(&format!("/c/r/acme/held/{}/reject", ids[1]))
        .form(&[("reason", "not ours")])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-redirect"], "/r/acme?tab=held");
    let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(toast.contains("Rejected hello.txt 2.0.0."), "{toast}");
    assert!(held_ids(&s, "acme").is_empty());
    assert_eq!(get(&s.url("/acme/hello/2.0.0/hello.txt"), None).0, 404);
    let gone = lead
        .get(&format!("/r/acme/held/{}", ids[1]))
        .send()
        .unwrap();
    assert_eq!(gone.status().as_u16(), 404);

    // Nothing held: no tab in the bar (still reached), no line.
    assert!(!lead.text("/r/acme").contains("Held for review <small>"));
    assert!(
        lead.text("/r/acme?tab=held")
            .contains("hx-get=\"/r/acme/held\"")
    );
    assert!(
        lead.text("/r/acme/held")
            .contains("No upload is held for review in acme.")
    );
    assert!(!lead.text("/").contains("held for review, "));
    let act = lead.text("/activity");
    assert!(act.contains("released a held upload in"), "{act}");
    assert!(act.contains("rejected a held upload in"), "{act}");
}
