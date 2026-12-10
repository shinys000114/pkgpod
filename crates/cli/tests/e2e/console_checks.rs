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

/// The hex sha256 of `text`.
fn sha_of(text: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What `who` is told of `form` posted to `path`: the HX-Refresh and
/// toast of a change done, or the part in its place.
fn changed(who: &Console, path: &str, form: &[(&str, &str)]) -> (bool, String) {
    let r = who.post(path).form(form).send().unwrap();
    let again = r.headers().get("hx-refresh").is_some();
    let toast = r
        .headers()
        .get("hx-trigger")
        .map(|t| t.to_str().unwrap().to_string());
    let body = r.text().unwrap();
    (again, toast.unwrap_or(body))
}

/// A package page shows each version's state and why to whoever reads
/// the repository; its admins also see who said so and when, and the
/// menus that hide, quarantine or make a version available, redact a
/// file or serve it again. A quarantined or redacted file has no
/// Download; its admins download a redacted one for a look.
#[test]
fn console_package_page_says_states_and_redactions() {
    let s = Server::start();
    s.add_repo_with("acme files", &["visibility=public"]);
    s.upload_text("acme", "hello/1.0.0/hello.txt", "hello one");
    s.upload_text("acme", "hello/2.0.0/hello.txt", "hello two");
    s.add_user("reader", &[("acme", "read")]);
    s.add_user("lead", &[("acme", "admin")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let reader = Console::login(&s, "reader", "reader-password");
    let page = "/r/acme/p/hello.txt";

    let p = lead.text(page);
    for want in [
        "<span class=\"state ok\">Available</span>",
        "Hide…",
        "Quarantine…",
        "id=\"m-state\"",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!reader.text(page).contains("id=\"m-state\""));

    // Hide…, as a reader (refused) and as an admin.
    let hide = [
        ("name", "hello.txt"),
        ("version", "1.0.0"),
        ("state", "hidden"),
        ("reason", "old"),
    ];
    let (again, said) = changed(&reader, "/c/r/acme/states", &hide);
    assert!(!again && said.contains("class=\"error\""), "{said}");
    let (again, said) = changed(&lead, "/c/r/acme/states", &hide);
    assert!(again, "{said}");
    assert!(said.contains("Hid hello.txt 1.0.0."), "{said}");
    let p = lead.text(page);
    for want in [
        "<span class=\"state warn\">Hidden</span>",
        "“old”",
        "lead, just now",
        "Make available…",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    let p = reader.text(page);
    assert!(
        p.contains("<span class=\"state warn\">Hidden</span>"),
        "{p}"
    );
    assert!(p.contains("“old”") && !p.contains("lead, just now"), "{p}");
    assert!(!p.contains("Make available…"), "{p}");
    // Again: nothing changes.
    let (again, said) = changed(&lead, "/c/r/acme/states", &hide);
    assert!(
        !again && said.contains("Nothing changed: hello.txt 1.0.0 is hidden already."),
        "{said}"
    );

    // Quarantine…: its file is refused, not offered for download.
    let q = [
        ("name", "hello.txt"),
        ("version", "2.0.0"),
        ("state", "quarantined"),
        ("reason", "looking"),
    ];
    let (again, said) = changed(&lead, "/c/r/acme/states", &q);
    assert!(
        again && said.contains("Quarantined hello.txt 2.0.0"),
        "{said}"
    );
    let p = reader.text(&format!("{page}?v=2.0.0"));
    assert!(
        p.contains("<span class=\"state bad\">Quarantined</span>"),
        "{p}"
    );
    assert!(!p.contains("/r/acme/file?path=hello%2F2.0.0"), "{p}");
    assert_eq!(get(&s.url("/acme/hello/2.0.0/hello.txt"), None).0, 403);
    // Both are listed still.
    assert!(
        p.contains("<code>1.0.0</code>") && p.contains("<code>2.0.0</code>"),
        "{p}"
    );

    // Redact…: 410 everywhere, a look for its admins alone.
    let sha = sha_of("hello one");
    let red = [
        ("sha256", sha.as_str()),
        ("what", "the file of hello.txt 1.0.0"),
        ("reason", "leaked"),
    ];
    let (_, said) = changed(&reader, "/c/r/acme/redact", &red);
    assert!(said.contains("class=\"error\""), "{said}");
    let (again, said) = changed(&lead, "/c/r/acme/redact", &red);
    assert!(
        again && said.contains("Redacted the file of hello.txt 1.0.0."),
        "{said}"
    );
    assert_eq!(get(&s.url("/acme/hello/1.0.0/hello.txt"), None).0, 410);
    let look = format!("/api/v1/repos/acme/redactions/{sha}/file");
    let p = lead.text(&format!("{page}?v=1.0.0"));
    assert!(
        p.contains("<span class=\"state bad\">File redacted</span>"),
        "{p}"
    );
    assert!(p.contains(&format!("href=\"{look}\"")), "{p}");
    assert!(p.contains("Serve again…"), "{p}");
    let r = lead.get(&look).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "hello one");
    let p = reader.text(&format!("{page}?v=1.0.0"));
    assert!(p.contains("File redacted") && p.contains("“leaked”"), "{p}");
    assert!(
        !p.contains(&look) && !p.contains("/r/acme/file?path=hello%2F1.0.0"),
        "{p}"
    );

    // Serve again….
    let un = [
        ("sha256", sha.as_str()),
        ("what", "the file of hello.txt 1.0.0"),
    ];
    let (again, said) = changed(&lead, "/c/r/acme/unredact", &un);
    assert!(
        again && said.contains("Serving the file of hello.txt 1.0.0 again."),
        "{said}"
    );
    assert_eq!(get(&s.url("/acme/hello/1.0.0/hello.txt"), None).0, 200);
    let act = lead.text("/activity");
    for want in [
        "changed a version&#39;s state in",
        "redacted a file in",
        "served a redacted file again in",
    ] {
        assert!(act.contains(want), "{want}: {act}");
    }
}

/// Time `t` as `fmt` writes it, in UTC.
fn utc(t: i64, fmt: &str) -> String {
    jiff::Timestamp::from_second(t)
        .unwrap()
        .strftime(fmt)
        .to_string()
}

/// A proxy's package page: each version its upstream lists, as first
/// seen, its state, and when the cooldown lets a new one through; the
/// files kept. Its Packages tab links to it; its admins change a
/// version's state there and redact a file kept; readers and guests see
/// the states, not who set them.
#[test]
fn console_proxy_package_page() {
    let fresh = pkgpod_base_now() - 86_400;
    let (port, _) = stub_upstream_at(|port| {
        let mut versions = serde_json::Map::new();
        let mut files = Vec::new();
        for v in ["1.0.0", "2.0.0"] {
            let tgz = format!("http://127.0.0.1:{port}/hello/-/hello-{v}.tgz");
            versions.insert(
                v.into(),
                serde_json::json!({"name": "hello", "version": v, "dist": {"tarball": tgz}}),
            );
            files.push((
                format!("/hello/-/hello-{v}.tgz"),
                format!("hello {v}").into_bytes(),
            ));
        }
        let doc = serde_json::json!({
            "name": "hello",
            "versions": versions,
            "time": {
                "1.0.0": "2020-01-01T00:00:00.000Z",
                "2.0.0": utc(fresh, "%Y-%m-%dT%H:%M:%S.000Z"),
            },
            "dist-tags": {"latest": "2.0.0"},
        });
        files.push(("/hello".to_string(), doc.to_string().into_bytes()));
        files
    });
    let s = Server::start();
    s.mkrepo(&format!(
        "np -f npm -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public -s cooldown_days=7"
    ));
    assert_eq!(get(&s.url("/np/hello"), None).0, 200);
    assert_eq!(get(&s.url("/np/hello/-/hello-1.0.0.tgz"), None).0, 200);
    s.add_user("reader", &[("np", "read")]);
    s.add_user("lead", &[("np", "admin")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let reader = Console::login(&s, "reader", "reader-password");

    assert!(lead.text("/r/np/cache").contains("href=\"/r/np/p/hello\""));
    let p = lead.text("/r/np/p/hello");
    for want in [
        "<h1>hello <span class=\"fmt fmt-npm\">",
        "2 versions seen upstream; 1 file kept",
        "<th>Opens</th>",
        "<span class=\"state warn\">Cooldown</span>",
        "in 6 days",
        "Make available…",
        "hello/-/hello-1.0.0.tgz",
        "Redact…",
        "id=\"m-state\"",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }

    let hide = [
        ("name", "hello"),
        ("version", "1.0.0"),
        ("state", "hidden"),
        ("reason", "old"),
    ];
    let (again, said) = changed(&lead, "/c/r/np/states", &hide);
    assert!(again && said.contains("Hid hello 1.0.0."), "{said}");
    let p = reader.text("/r/np/p/hello");
    assert!(
        p.contains("<span class=\"state warn\">Hidden</span>") && p.contains("“old”"),
        "{p}"
    );
    assert!(
        !p.contains("lead, just now") && !p.contains("Redact…"),
        "{p}"
    );
    let (st, guest) = get(&format!("{}/r/np/p/hello", s.api), None);
    assert_eq!(st, 200);
    assert!(
        guest.contains("Hidden") && !guest.contains("lead,"),
        "{guest}"
    );

    let sha = sha_of("hello 1.0.0");
    let red = [
        ("sha256", sha.as_str()),
        ("what", "hello/-/hello-1.0.0.tgz"),
        ("reason", ""),
    ];
    let (again, said) = changed(&lead, "/c/r/np/redact", &red);
    assert!(
        again && said.contains("Redacted hello/-/hello-1.0.0.tgz."),
        "{said}"
    );
    assert_eq!(get(&s.url("/np/hello/-/hello-1.0.0.tgz"), None).0, 410);
    let p = lead.text("/r/np/p/hello");
    assert!(
        p.contains("File redacted") && p.contains("Serve again…"),
        "{p}"
    );
    let r = lead.get("/r/np/p/nothing-here").send().unwrap();
    assert_eq!(r.status().as_u16(), 404);
}
