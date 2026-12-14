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
    let reject = |form: &[(&str, &str)]| {
        lead.post(&format!("/c/r/acme/held/{}/reject", ids[1]))
            .form(form)
            .send()
            .unwrap()
    };
    // Lane d (P10b): what goes, asked first in the dialog; the same form
    // with its confirm id rejects it.
    let asked = reject(&[("reason", "not ours")]).text().unwrap();
    assert!(asked.contains("hello.txt 2.0.0"), "{asked}");
    let id = console_confirm_id(&asked).unwrap_or_else(|| panic!("{asked}"));
    let r = reject(&[("reason", "not ours"), ("confirm_id", &id)]);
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
    // Why, as the explain API says it: what a client is told to all,
    // why and who to its admins.
    let why = "<h2 class=\"sec\" id=\"why-h\">Why is 2.0.0 not served?</h2>";
    for want in [why, "hello.txt 2.0.0 is quarantined: looking"] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!p.contains("lead, just now."), "{p}");
    let p = lead.text(&format!("{page}?v=2.0.0"));
    assert!(
        p.contains(why) && p.contains("“looking”, by lead, just now."),
        "{p}"
    );
    let p = lead.text(&format!("{page}?v=1.0.0"));
    assert!(
        p.contains("<span class=\"state warn\">Hidden</span>"),
        "{p}"
    );
    assert!(p.contains("Why is 1.0.0 not served?"), "{p}");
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
    assert!(p.contains("hello/1.0.0/hello.txt: redacted: leaked"), "{p}");
    assert!(
        !p.contains(&look) && !p.contains("/r/acme/file?path=hello%2F1.0.0"),
        "{p}"
    );

    // Browse says the state in place of Download: a look at a redacted
    // file for its admins alone.
    let tree = lead.text("/r/acme/tree?path=hello/1.0.0");
    for want in [
        "<span class=\"state bad\">Redacted</span>",
        "Answers 410: redacted: leaked",
        &format!("href=\"{look}\""),
    ] {
        assert!(tree.contains(want), "{want}: {tree}");
    }
    assert!(!tree.contains("/r/acme/file?path="), "{tree}");
    let tree = reader.text("/r/acme/tree?path=hello/1.0.0");
    assert!(tree.contains("Redacted") && !tree.contains(&look), "{tree}");
    let tree = reader.text("/r/acme/tree?path=hello/2.0.0");
    for want in [
        "<span class=\"state bad\">Quarantined</span>",
        "Refused (403): hello.txt 2.0.0 is quarantined: looking",
    ] {
        assert!(tree.contains(want), "{want}: {tree}");
    }
    assert!(!tree.contains("/r/acme/file?path="), "{tree}");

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
        "np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public -s cooldown_days=7"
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
        // Why, as explain says it; Make available… on the version the
        // cooldown holds back opens it early, and only there.
        "<h2 class=\"sec\" id=\"why-h\">Why is 2.0.0 not served?</h2>",
        "2.0.0 is left out of the version list, and its file is refused (403)",
        "It opens in 6 days, on ",
        "data-for=\"early\"",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert_eq!(p.matches("&#34;for&#34;:&#34;early&#34;").count(), 1, "{p}");
    assert_eq!(p.matches("Make available…").count(), 1, "{p}");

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
    let p = reader.text("/r/np/p/hello");
    for want in [
        "Why is hello not served in full?",
        "hello 1.0.0 is hidden",
        "hello/-/hello-1.0.0.tgz: redacted",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    // Lane p (P12a): a name nobody asked for yet is said so, not 404.
    let r = lead.get("/r/np/p/nothing-here").send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("Not in the cache yet"));

    // Made available before its cooldown ends: opened early, said so.
    assert_eq!(get(&s.url("/np/hello/-/hello-2.0.0.tgz"), None).0, 403);
    let early = [
        ("name", "hello"),
        ("version", "2.0.0"),
        ("state", "available"),
        ("reason", "needed now"),
    ];
    let (again, said) = changed(&lead, "/c/r/np/states", &early);
    assert!(
        again && said.contains("Opened hello 2.0.0 early."),
        "{said}"
    );
    assert_eq!(get(&s.url("/np/hello/-/hello-2.0.0.tgz"), None).0, 200);
    let p = lead.text("/r/np/p/hello");
    assert!(
        !p.contains("Cooldown") && !p.contains("Why is 2.0.0"),
        "{p}"
    );
    assert!(!p.contains("&#34;for&#34;:&#34;early&#34;"), "{p}");
}

/// A repository's settings group the checks before publishing, the
/// hooks told after, its names and a proxy's cooldown, for its admins
/// alone; a setting that does nothing in its format is not shown. Two
/// hooks ticked are both saved; new names only admins may publish are
/// typed as patterns; Claim a name… claims one.
#[test]
fn console_settings_group_checks_names_and_cooldown() {
    let s = Server::start();
    s.add_repo("acme npm");
    s.add_repo("fl files");
    s.add_repo("np npm proxy upstream=http://127.0.0.1:9/");
    s.add_repo("fp files proxy upstream=http://127.0.0.1:9/");
    s.cli(&["hook", "create", "lc", "--command", "/bin/true"])
        .unwrap();
    // Where an HTTP hook downloads what it checks.
    s.cli(&["settings", "set", "--console-url", &s.api])
        .unwrap();
    s.cli(&[
        "hook",
        "create",
        "ms",
        "--timeout",
        "300",
        "--http",
        "http://127.0.0.1:9/check",
    ])
    .unwrap();
    s.add_user("reader", &[("*", "read")]);
    let boss = Console::admin(&s, "boss");
    let reader = Console::login(&s, "reader", "reader-password");

    let p = boss.text("/r/acme/settings");
    for want in [
        "href=\"#s-before\">Checks before publishing</a>",
        "href=\"#s-after\">After publishing</a>",
        "href=\"#s-names\">Names and replacing</a>",
        "<b>Look for secrets in uploads</b>",
        "<option value=\"quarantine\" selected>hold the upload for review</option>",
        "<b>lc</b><span>Runs on this server; up to 60 s.</span>",
        "<b>ms</b><span>Calls an address outside; up to 300 s.</span>",
        "<option value=\"reject\" selected>refuse the upload</option>",
        "name=\"held_days\" form=\"set-form\" value=\"14\"",
        "No uploads are held now.",
        "hx-post=\"/c/r/acme/scan\"",
        "<b>Keep proxies from fetching names published here</b>",
        "data-modal=\"m-claim\">Claim a name…</button>",
        "New names only admins may publish",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!p.contains("href=\"#s-cool\""), "{p}");
    // Readers see none of it.
    let r = reader.text("/r/acme/settings");
    for gone in [
        "Checks before publishing",
        "After publishing",
        "Names and replacing",
        "scan_verdict",
        "hooks_before",
        "hooks_after",
    ] {
        assert!(!r.contains(gone), "{gone}: {r}");
    }
    // No name keys in files: no names to protect.
    let f = boss.text("/r/fl/settings");
    assert!(f.contains("Names and replacing"), "{f}");
    assert!(
        !f.contains("name=\"protect_names\"") && !f.contains("name=\"publish_rules\""),
        "{f}"
    );
    assert!(f.contains("<b>Nobody</b><span>A published file never changes.</span>"));
    // A cooldown where the format's proxies hold versions back.
    let np = boss.text("/r/np/settings");
    assert!(np.contains("href=\"#s-cool\">Cooldown</a>"), "{np}");
    assert!(np.contains("Hold back new versions for"), "{np}");
    assert!(!np.contains("Checks before publishing"), "{np}");
    assert!(!boss.text("/r/fp/settings").contains("Cooldown"));
    assert!(!reader.text("/r/np/settings").contains("Cooldown"));

    // Both hooks ticked; new names as patterns; then none.
    let show = || s.json(&["repo", "show", "acme"])["settings"].clone();
    let said = boss.send(
        "/c/r/acme/settings",
        &[
            ("_sparse", "1"),
            ("hooks_before", ""),
            ("hooks_before", "lc"),
            ("hooks_before", "ms"),
            ("publish_rules", "acme-*, @acme/*"),
            ("scan_verdict", "reject"),
        ],
    );
    assert!(said.contains("Saved."), "{said}");
    let now = show();
    assert_eq!(
        now["hooks_before"],
        serde_json::json!(["lc", "ms"]),
        "{now}"
    );
    assert_eq!(
        now["publish_rules"],
        serde_json::json!([
            {"pattern": "acme-*", "role": "admin"},
            {"pattern": "@acme/*", "role": "admin"}
        ]),
        "{now}"
    );
    assert_eq!(now["scan_verdict"], "reject");
    let p = boss.text("/r/acme/settings");
    assert!(p.contains("value=\"acme-*, @acme/*\""), "{p}");
    assert!(p.contains("value=\"lc\" form=\"set-form\" checked"), "{p}");
    let said = boss.send(
        "/c/r/acme/settings",
        &[
            ("_sparse", "1"),
            ("hooks_before", ""),
            ("publish_rules", ""),
        ],
    );
    assert!(said.contains("Saved."), "{said}");
    assert_eq!(show()["hooks_before"], serde_json::json!([]));
    assert_eq!(show()["publish_rules"], serde_json::json!([]));

    // Claim a name…
    let said = boss.send("/c/r/acme/names/claim", &[("name", "hello")]);
    assert!(said.contains("Claimed hello for acme."), "{said}");
    let said = boss.send("/c/r/acme/names/claim", &[("name", "hello")]);
    assert!(
        said.contains("hello is claimed for acme already."),
        "{said}"
    );
    let said = reader.send("/c/r/acme/names/claim", &[("name", "other")]);
    assert!(said.contains("class=\"error\""), "{said}");
}

/// Server → Hooks: each hook, what it runs, its time and who runs it;
/// Add hook and Change… (a command one argument a line, an address and
/// a secret never shown), Test, and Remove… of one nobody runs. Server
/// admins alone.
#[test]
fn console_server_hooks_page() {
    let s = Server::start();
    s.add_repo("acme files");
    s.add_user("lead", &[("acme", "admin")]);
    let boss = Console::admin(&s, "boss");
    let lead = Console::login(&s, "lead", "lead-password");
    let pw = admin_password(&s);
    let hooks = || {
        call(
            &s,
            Method::GET,
            "/api/v1/hooks",
            As::User("admin", &pw),
            Value::Null,
        )
        .1
    };

    let p = boss.text("/admin/server/hooks");
    assert!(p.contains("aria-current=\"page\">Hooks</a>"), "{p}");
    assert!(p.contains("No hooks yet."), "{p}");
    let pass = "echo '{\"result\":\"pass\",\"message\":\"Looks fine.\"}'";
    let argv = format!("/bin/sh\n-c\n{pass}\n");
    let (again, said) = changed(
        &boss,
        "/c/hooks",
        &[
            ("mode", "add"),
            ("name", "lc"),
            ("kind", "command"),
            ("argv", &argv),
            ("timeout_secs", "60"),
        ],
    );
    assert!(again && said.contains("Added hook lc."), "{said}");
    let ms = [
        ("mode", "add"),
        ("name", "ms"),
        ("kind", "http"),
        ("url", "http://127.0.0.1:9/check"),
        ("secret", "made-up-secret"),
        ("timeout_secs", "120"),
    ];
    // An HTTP hook downloads what it checks from the console_url: not
    // added without one.
    let (again, said) = changed(&boss, "/c/hooks", &ms);
    assert!(
        !again && said.contains("console_url, which is not set"),
        "{said}"
    );
    s.cli(&["settings", "set", "--console-url", &s.api])
        .unwrap();
    let (again, said) = changed(&boss, "/c/hooks", &ms);
    assert!(again && said.contains("Added hook ms."), "{said}");
    let h = hooks();
    let lc = h
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "lc")
        .unwrap();
    assert_eq!(
        lc["argv"],
        serde_json::json!(["/bin/sh", "-c", pass]),
        "{h}"
    );
    let ms = h
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "ms")
        .unwrap();
    assert_eq!(ms["has_secret"], true, "{h}");
    s.cli(&["repo", "set", "acme", "hooks_before=lc"]).unwrap();

    let p = boss.text("/admin/server/hooks");
    for want in [
        "<td class=\"name nowrap\">lc</td><td>A command on this server",
        "/bin/sh -c echo",
        "<td class=\"hide-s nowrap\">60 s</td><td class=\"used\"><a href=\"/r/acme?tab=settings\">acme</a></td>",
        "<button class=\"item\" type=\"button\" disabled>Remove…</button><div class=\"hint\">acme runs it: take it out of acme&#39;s settings first.</div>",
        "<td class=\"name nowrap\">ms</td><td>An HTTP address, signed",
        "<span class=\"kind\">Nobody</span>",
        "data-modal=\"m-hook-rm\"",
        "hx-post=\"/c/hooks/lc/test\"",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!p.contains("made-up-secret"), "{p}");

    // Change…: what is sent changes; an empty secret keeps the one set.
    let (again, said) = changed(
        &boss,
        "/c/hooks",
        &[
            ("mode", "change"),
            ("name", "ms"),
            ("url", "http://127.0.0.1:9/other"),
            ("secret", ""),
            ("timeout_secs", "30"),
        ],
    );
    assert!(again && said.contains("Changed hook ms."), "{said}");
    let h = hooks();
    let ms = h
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "ms")
        .unwrap();
    assert_eq!(ms["url"], "http://127.0.0.1:9/other", "{h}");
    assert_eq!(ms["timeout_secs"], 30, "{h}");
    assert_eq!(ms["has_secret"], true, "{h}");

    // Test.
    let said = boss.send("/c/hooks/lc/test", &[]);
    assert!(
        said.contains(
            "<b>lc said pass</b> for a sample upload (one file, hello-1.0.0.txt): “Looks fine.”"
        ),
        "{said}"
    );

    // Remove…: refused while a repository runs it.
    let said = boss.send("/c/hooks/remove", &[("name", "lc")]);
    assert!(
        said.contains("class=\"error\"") && said.contains("acme"),
        "{said}"
    );
    let (again, said) = changed(&boss, "/c/hooks/remove", &[("name", "ms")]);
    assert!(again && said.contains("Removed hook ms."), "{said}");
    assert_eq!(hooks().as_array().unwrap().len(), 1);

    // A repository's admin is not a server admin.
    let r = lead.get("/admin/server/hooks").send().unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let said = lead.send("/c/hooks/remove", &[("name", "lc")]);
    assert!(said.contains("class=\"error\""), "{said}");
}

/// Scan for secrets: started from a repository's menu, its job's page
/// says each file a secret is in, what and where, with Redact… and
/// Redact all…; redacted, it says so.
#[test]
fn console_scan_finds_secrets_and_redacts() {
    let s = Server::start();
    s.add_repo("acme files scan_secrets=false visibility=public");
    let token = format!("{}{}", ["gl", "pat", "-"].concat(), "x1-_".repeat(5));
    let one = format!("settings\ntoken: {token}\n");
    let two = format!("more\n\nkey: {token}\n");
    s.upload_text("acme", "hello/1.0.0/hello.txt", &one);
    s.upload_text("acme", "hello/2.0.0/hello.txt", &two);
    s.upload_text("acme", "plain/1.0.0/plain.txt", "nothing here");
    s.add_user("reader", &[("acme", "read")]);
    let boss = Console::admin(&s, "boss");
    let reader = Console::login(&s, "reader", "reader-password");

    let home = boss.text("/r/acme");
    assert!(
        home.contains("hx-post=\"/c/r/acme/scan\" hx-swap=\"none\">Scan for secrets</button>"),
        "{home}"
    );
    assert!(!reader.text("/r/acme").contains("Scan for secrets"));
    s.pkgpod("repo scan acme --wait");
    let job = s.json(&["job", "list", "acme"])[0]["id"].as_i64().unwrap();
    let p = boss.text(&format!("/jobs/{job}"));
    for want in [
        "<h2>Secrets in acme</h2>",
        "Read 4 versions, v1 to v4: 3 files, and 3 files inside them. The scan changes nothing.",
        "<b>Found 2 secrets in 2 files.</b> They are still served.",
        "data-modal=\"m-redact-all\">Redact both files…</button>",
        "<code class=\"wrap\">hello/1.0.0/hello.txt</code>",
        "GitLab token <code>glpa",
        ", line 2",
        ", line 3",
        "data-modal=\"m-redact\"",
        "secret found by repo scan: gitlab-token",
        "Redact them from a terminal instead",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!p.contains(&token), "{p}");
    let r = reader.get(&format!("/jobs/{job}")).send().unwrap();
    let rp = r.text().unwrap();
    assert!(!rp.contains("Secrets in acme"), "{rp}");

    // Redact all…: both, then said so.
    let (s1, s2) = (sha_of(&one), sha_of(&two));
    let (again, said) = changed(
        &boss,
        "/c/r/acme/redact",
        &[
            ("sha256", &s1),
            ("sha256", &s2),
            ("reason", "secret found by repo scan"),
        ],
    );
    assert!(again && said.contains("Redacted 2 files."), "{said}");
    let p = boss.text(&format!("/jobs/{job}"));
    assert!(p.contains("They are all redacted now."), "{p}");
    assert!(!p.contains("Redact both files…"), "{p}");
    assert_eq!(get(&s.url("/acme/hello/1.0.0/hello.txt"), None).0, 410);

    // Started from the menu: its job's page next.
    let r = boss.post("/c/r/acme/scan").send().unwrap();
    let to = r.headers()["hx-redirect"].to_str().unwrap().to_string();
    assert!(
        to.starts_with("/jobs/") && to != format!("/jobs/{job}"),
        "{to}"
    );
    let r = reader.post("/c/r/acme/scan").send().unwrap();
    let t = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(t.contains("Not started"), "{t}");
}

/// The text of the first `.copy-src` in `html`: what a part shows once
/// to copy.
fn copied(html: &str) -> String {
    let at = html.split("<span class=\"copy-src\">").nth(1).unwrap_or("");
    at.split('<').next().unwrap_or("").to_string()
}

/// A repository's admins make, list and revoke its tokens under Who
/// can use it, each shown once; server admins see them in People,
/// marked. Its writers share a file from Browse or a package's Files
/// (the link shown once), and its admins list and revoke the links.
/// Readers get neither.
#[test]
fn console_repository_tokens_and_share_links() {
    let s = Server::start();
    s.add_repo_with("acme files", &["visibility=private"]);
    s.upload_text("acme", "hello/1.0.0/hello.txt", "hello one");
    s.add_user("reader", &[("acme", "read")]);
    s.add_user("writer", &[("acme", "write")]);
    s.add_user("lead", &[("acme", "admin")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let writer = Console::login(&s, "writer", "writer-password");
    let reader = Console::login(&s, "reader", "reader-password");
    let file = s.url("/acme/hello/1.0.0/hello.txt");

    // A token, made once and shown once; it reads acme.
    let p = lead.text("/r/acme/access");
    assert!(
        p.contains("Repository tokens") && p.contains("None reads acme."),
        "{p}"
    );
    let made = lead.send(
        "/c/r/acme/tokens",
        &[("name", "build-farm"), ("expires_days", "30")],
    );
    assert!(made.contains("Token build-farm made."), "{made}");
    let token = copied(&made);
    assert!(token.len() > 20, "{made}");
    let r = send_as(Method::GET, &file, Who::Bearer(&token), "");
    assert_eq!((r.status, r.body.as_str()), (200, "hello one"));
    let p = lead.text("/r/acme/access");
    assert!(
        p.contains("build-farm") && p.contains("expires in 30 days"),
        "{p}"
    );
    assert!(!p.contains(&token), "shown once: {p}");
    let refused = writer.send("/c/r/acme/tokens", &[("name", "mine")]);
    assert!(refused.contains("class=\"error\""), "{refused}");
    let people = Console::admin(&s, "boss").text("/people");
    for want in ["build-farm", "of acme", "Repository token", "Read acme"] {
        assert!(people.contains(want), "{want}: {people}");
    }
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/acme/tokens",
        As::User("lead", "lead-password"),
        Value::Null,
    );
    let id = v[0]["id"].as_i64().unwrap();
    let r = lead
        .post(&format!("/c/r/acme/tokens/{id}/revoke"))
        .send()
        .unwrap();
    let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(toast.contains("Revoked the token build-farm."), "{toast}");
    assert!(r.text().unwrap().contains("None reads acme."));
    assert_eq!(
        send_as(Method::GET, &file, Who::Bearer(&token), "").status,
        401
    );

    // Share…: on its writers' Browse rows and package Files, not a
    // reader's.
    let tree = writer.text("/r/acme/tree?path=hello/1.0.0");
    let fill = "&#34;path&#34;:&#34;hello/1.0.0/hello.txt&#34;";
    assert!(tree.contains("Share…") && tree.contains(fill), "{tree}");
    assert!(tree.contains("id=\"m-share\""), "{tree}");
    // Of a version by its number (the upload made v2): its own path;
    // of a label's, none.
    let tree = writer.text("/r/acme/tree?path=hello/1.0.0&version=2");
    assert!(
        tree.contains("&#34;path&#34;:&#34;@2/hello/1.0.0/hello.txt&#34;"),
        "{tree}"
    );
    let tree = writer.text("/r/acme/tree?path=hello/1.0.0&version=latest");
    assert!(!tree.contains("Share…"), "{tree}");
    let pkg = writer.text("/r/acme/p/hello.txt");
    assert!(pkg.contains("Share…") && pkg.contains(fill), "{pkg}");
    for p in [
        reader.text("/r/acme/tree?path=hello/1.0.0"),
        reader.text("/r/acme/p/hello.txt"),
    ] {
        assert!(!p.contains("Share…") && !p.contains("m-share"), "{p}");
    }
    let refused = reader.send("/c/r/acme/share", &[("path", "hello/1.0.0/hello.txt")]);
    assert!(refused.contains("class=\"error\""), "{refused}");

    // The link, shown once: it downloads the file without logging in,
    // as many times as it says.
    let made = writer.send(
        "/c/r/acme/share",
        &[
            ("path", "hello/1.0.0/hello.txt"),
            ("what", "hello.txt"),
            ("expires_in", "86400"),
            ("max_uses", "1"),
            ("note", "for the auditors"),
        ],
    );
    assert!(
        made.contains("Shared hello.txt.") && made.contains("for 1 download"),
        "{made}"
    );
    let url = copied(&made);
    assert!(url.contains("/share/"), "{made}");
    let r = send_as(Method::GET, &url, Who::Anon, "");
    assert_eq!((r.status, r.body.as_str()), (200, "hello one"));
    assert_eq!(send_as(Method::GET, &url, Who::Anon, "").status, 404);
    let bad = writer.send("/c/r/acme/share", &[("path", "hello/9.9.9/none.txt")]);
    assert!(bad.contains("class=\"error\""), "{bad}");

    // Its admins list the links, and revoke one.
    writer.send("/c/r/acme/share", &[("path", "hello/1.0.0/hello.txt")]);
    let p = lead.text("/r/acme/access");
    for want in [
        "Share links",
        "for the auditors",
        "used up",
        "1 of 1 downloads",
        "writer, just now",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!p.contains(&url), "{p}");
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/acme/share",
        As::User("lead", "lead-password"),
        Value::Null,
    );
    let id = v[1]["id"].as_i64().unwrap();
    let r = lead
        .post(&format!("/c/r/acme/share/{id}/revoke"))
        .form(&[("what", "hello/1.0.0/hello.txt")])
        .send()
        .unwrap();
    let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(
        toast.contains("Revoked the link to hello/1.0.0/hello.txt."),
        "{toast}"
    );
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/acme/share",
        As::User("lead", "lead-password"),
        Value::Null,
    );
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
}

/// Under each version on the Versions tab, its repository's admins see
/// what the checks before publishing warned of; readers do not. An
/// upload from the Upload drawer that is held for review says so, with
/// its page to the repository's admins and a sentence to its writers.
#[test]
fn console_versions_checks_and_held_uploads() {
    use reqwest::blocking::multipart::{Form, Part};
    let s = Server::start();
    s.add_repo("acme files");
    let warn = "echo '{\"result\":\"warn\",\"message\":\"look again\"}'";
    s.cli(&["hook", "create", "w", "--command", "/bin/sh", "-c", warn])
        .unwrap();
    s.cli(&["repo", "set", "acme", "hooks_before=w"]).unwrap();
    s.upload_text("acme", "hello/1.0.0/hello.txt", "hello one");
    s.add_user("reader", &[("acme", "read")]);
    s.add_user("writer", &[("acme", "write")]);
    s.add_user("lead", &[("acme", "admin")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let writer = Console::login(&s, "writer", "writer-password");
    let reader = Console::login(&s, "reader", "reader-password");
    let said = "Checks: w warned “look again”.";
    let v = lead.text("/r/acme/versions");
    assert!(v.contains(said), "{v}");
    let v = reader.text("/r/acme/versions");
    assert!(!v.contains("Checks:") && !v.contains("look again"), "{v}");

    // Held for review, from the drawer.
    crate::held::hold_uploads(&s, "acme");
    let up = |who: &Console, name: &'static str| {
        let form = Form::new()
            .text("path", "held/")
            .part("file", Part::text(name).file_name(name));
        let r = who.post("/c/r/acme/upload").multipart(form).send().unwrap();
        r.text().unwrap()
    };
    let p = up(&lead, "a.txt");
    for want in [
        "data-held=",
        "<b>Held for review: a.txt",
        "q: “q looked”.",
        "It is not published until an admin of acme releases it.",
        "href=\"/r/acme/held/",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    assert!(!p.contains("nothing changed"), "{p}");
    let p = up(&writer, "b.txt");
    assert!(
        p.contains("data-held=") && p.contains("an admin of acme"),
        "{p}"
    );
    assert!(!p.contains("/r/acme/held/"), "{p}");
}
