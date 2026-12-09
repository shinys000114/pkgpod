// SPDX-License-Identifier: AGPL-3.0-only

//! The console's repository pages: hosted, mirror and package (lane r).

use crate::common::*;

/// The console's own places `html` points at: its links, the parts it
/// loads (`hx-get`) and the parts its drawers load (`data-src`).
fn places(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in [" href=\"", " hx-get=\"", " data-src=\""] {
        for piece in html.split(attr).skip(1) {
            let v = piece.split('"').next().unwrap_or("");
            let v = v.replace("&#38;", "&").replace("&amp;", "&");
            let v = v.split('#').next().unwrap_or("").to_string();
            if v.starts_with('/') && !v.starts_with("//") && !v.contains("/stream") {
                out.push(v);
            }
        }
    }
    out
}

/// Every place page `path` points at, and those its parts point at in
/// turn (within `/r/<repo>`), answers 200 to `c`.
fn all_answer(c: &Console, who: &str, path: &str, repo: &str) {
    let mut seen = std::collections::HashSet::new();
    let mut todo = vec![path.to_string()];
    let mut bad = Vec::new();
    while let Some(p) = todo.pop() {
        if p == "/logout" || !seen.insert(p.clone()) {
            continue;
        }
        let r = c.get(&p).header("hx-request", "true").send().unwrap();
        let st = r.status().as_u16();
        let body = r.text().unwrap_or_default();
        if st != 200 {
            bad.push(format!("{p}: {st}"));
            continue;
        }
        if p.starts_with(&format!("/r/{repo}")) {
            todo.extend(places(&body));
        }
    }
    assert!(bad.is_empty(), "{who}: {bad:?}");
}

/// A hosted repository's page by role: its head says what it holds and
/// who may install from it; How to install for everyone; Upload, More
/// changes, the boxes to pick rows by and Activity to its writers;
/// Settings, Access and Badges to its admins; and every place each of
/// them is shown answers them.
#[test]
fn console_hosted_page_by_role() {
    let s = Server::start();
    s.add_repo_with(
        "acme files",
        &["description=Builds of hello", "visibility=public"],
    );
    s.cli_upload_text("hello.txt", "hello", "acme -s path=hello/1.0.0/");
    s.cli_upload_text("tool.txt", "tool", "acme -s path=tool/2.0.0/");
    s.add_user("rd", &[("acme", "read")]);
    s.add_user("wr", &[("acme", "write")]);
    s.add_user("ra", &[("acme", "admin")]);
    let boss = Console::admin(&s, "boss");
    let rd = Console::login(&s, "rd", "rd-password");
    let wr = Console::login(&s, "wr", "wr-password");
    let ra = Console::login(&s, "ra", "ra-password");
    for (who, c, writes, admins) in [
        ("rd", &rd, false, false),
        ("wr", &wr, true, false),
        ("ra", &ra, true, true),
        ("boss", &boss, true, true),
    ] {
        let page = c.text("/r/acme");
        for want in [
            "<h1>acme ",
            "<p class=\"what\">Builds of hello. Public: anyone can install them without logging in.</p>",
            "2 files, 3 versions, 0 downloads in 30 days",
            "data-drawer=\"d-install\">How to install</button>",
            "data-src=\"/r/acme/use\"",
            "Copy address</button>",
        ] {
            assert!(page.contains(want), "{who}: {want}: {page}");
        }
        for (want, shown) in [
            ("data-drawer=\"d-upload\">Upload</button>", writes),
            ("data-src=\"/r/acme/actions?part=upload\"", writes),
            ("data-drawer=\"d-more\">More changes…</button>", writes),
            ("id=\"m-remove\"", writes),
            (">Activity for acme →</a>", writes),
            (">Settings</a>", admins),
            ("hx-get=\"/r/acme/access\"", admins),
            ("hx-get=\"/r/acme/badges\"", admins),
            ("id=\"m-plan\"", admins),
        ] {
            assert_eq!(page.contains(want), shown, "{who}: {want}: {page}");
        }
        // The list: boxes to pick rows by, and the bar, to writers.
        let list = c.text("/r/acme/packages");
        assert!(
            list.contains("<a class=\"name\" href=\"/r/acme/p/hello.txt\">hello.txt</a>"),
            "{who}: {list}"
        );
        assert_eq!(list.contains("name=\"path\""), writes, "{who}: {list}");
        assert_eq!(
            list.contains("data-modal=\"m-remove\">Remove…</button>"),
            writes,
            "{who}: {list}"
        );
        // The drawers' parts.
        let up = c.text("/r/acme/actions?part=upload");
        assert_eq!(
            up.contains("class=\"dropzone r-drop\""),
            writes,
            "{who}: {up}"
        );
        if writes {
            assert!(
                up.contains("Choose files first.")
                    && up.contains(" disabled>Upload</button>")
                    && !up.contains("<h2>Change</h2>"),
                "{who}: {up}"
            );
            let more = c.text("/r/acme/actions?part=more");
            assert!(
                more.contains("Import") && !more.contains("dropzone"),
                "{who}: {more}"
            );
        }
        // Old tab addresses still open their parts.
        for (tab, part) in [
            ("use", "/r/acme/use"),
            ("versions&v=2", "/r/acme/versions?v=2"),
            ("packages", "/r/acme/packages"),
        ] {
            let p = c.text(&format!("/r/acme?tab={tab}"));
            assert!(
                p.contains(&format!("id=\"tab\" hx-get=\"{part}\"")),
                "{who}: {tab}: {p}"
            );
        }
        all_answer(c, who, "/r/acme", "acme");
    }
}

/// Remove… in the list asks first, then removes at once: the answer
/// says what it made to the toast, with Undo, which goes back to the
/// version before and says so; without `apply` it is a plan, as before.
#[test]
fn console_remove_answers_with_undo() {
    let s = Server::start();
    s.add_repo("acme files");
    s.cli_upload_text("a.txt", "a", "acme");
    s.cli_upload_text("b.txt", "b", "acme");
    s.add_user("wr", &[("acme", "write")]);
    let wr = Console::login(&s, "wr", "wr-password");
    let plan = wr.send("/c/r/acme/remove", &[("path", "a.txt")]);
    assert!(
        plan.contains("Preview") && plan.contains("- a.txt"),
        "{plan}"
    );
    let r = wr
        .post("/c/r/acme/remove")
        .form(&[("path", "a.txt"), ("apply", "1")])
        .send()
        .unwrap();
    let trigger = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    let t: serde_json::Value = serde_json::from_str(&trigger).unwrap();
    assert_eq!(
        t["pkgpod-toast"]["text"], "Removed 1 file, making v4.",
        "{t}"
    );
    assert_eq!(t["pkgpod-toast"]["label"], "Undo", "{t}");
    assert_eq!(t["pkgpod-toast"]["post"], "/c/r/acme/rollback", "{t}");
    assert_eq!(
        t["pkgpod-toast"]["values"],
        serde_json::json!({"version": "3", "apply": "1"}),
        "{t}"
    );
    assert_eq!(t["pkgpod-reload"], true, "{t}");
    let wauth = Some(("wr", "wr-password"));
    assert_eq!(get(&s.url("/acme/a.txt"), wauth).0, 404);
    // Undo, as the toast posts it.
    let r = wr
        .post("/c/r/acme/rollback")
        .form(&[("version", "3"), ("apply", "1")])
        .send()
        .unwrap();
    let trigger = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    let t: serde_json::Value = serde_json::from_str(&trigger).unwrap();
    assert_eq!(t["pkgpod-toast"], "Back to v3.", "{t}");
    let v = s.json(&["versions", "acme"]);
    assert_eq!(v[0]["seq"], 5, "{v}");
    assert_eq!(get(&s.url("/acme/a.txt"), wauth), (200, "a".to_string()));
    // A reader may not.
    s.add_user("rd", &[("acme", "read")]);
    let rd = Console::login(&s, "rd", "rd-password");
    let no = rd.send("/c/r/acme/remove", &[("path", "b.txt"), ("apply", "1")]);
    assert!(no.contains("write"), "{no}");
    assert_eq!(s.json(&["versions", "acme"])[0]["seq"], 5);
}

/// A package's page: the line that installs it and Set up in the head;
/// its tabs: Files (its files with their digests, what it says of
/// itself), Versions, and Also in, which names the same package in the
/// other repositories the viewer reads, and how it got there.
#[test]
fn console_package_page_tabs() {
    let s = Server::start();
    s.add_repo("acme files");
    s.add_repo("beta files");
    s.cli_upload_text("hello.txt", "hello", "acme -s path=hello/1.0.0/");
    s.cli_upload_text("hello.txt", "hello 2", "acme -s path=hello/2.0.0/");
    s.cli_upload_text("hello.txt", "hello", "beta -s path=hello/1.0.0/");
    s.add_user("rd", &[("acme", "read")]);
    s.add_user("wr", &[("acme", "write"), ("beta", "read")]);
    let rd = Console::login(&s, "rd", "rd-password");
    let wr = Console::login(&s, "wr", "wr-password");
    for (who, c, writes) in [("rd", &rd, false), ("wr", &wr, true)] {
        let p = c.text("/r/acme/p/hello.txt");
        for want in [
            "<h1>hello.txt ",
            "data-pop=\"pop-ver\" aria-haspopup=\"true\" aria-expanded=\"false\">hello.txt 2.0.0 ▾</button>",
            "href=\"/r/acme/p/hello.txt?v=1.0.0\">1.0.0</a>",
            "data-drawer=\"d-install\">Install</button>",
            "data-drawer=\"d-install\">Set up acme →</a>",
            "aria-controls=\"pp-files\">Files</button>",
            "aria-controls=\"pp-versions\">Versions <small>2</small></button>",
            "<code>hello/2.0.0/hello.txt</code>",
            "data-copy=\"",
            "<dt>Downloads</dt><dd>0 in 30 days</dd>",
        ] {
            assert!(p.contains(want), "{who}: {want}: {p}");
        }
        let also = if writes { 1 } else { 0 };
        let tab = format!("aria-controls=\"pp-also\">Also in <small>{also}</small></button>");
        assert!(p.contains(&tab), "{who}: {p}");
        assert_eq!(
            p.contains("<a class=\"name\" href=\"/r/beta\">beta</a>"),
            writes,
            "{who}: {p}"
        );
        assert_eq!(p.contains("an upload by "), writes, "{who}: {p}");
        assert_eq!(
            p.contains("data-modal=\"m-remove\">Remove…</button>"),
            writes,
            "{who}: {p}"
        );
        assert_eq!(
            p.contains("data-modal=\"m-copy\">Copy to another repository…</button>"),
            writes,
            "{who}: {p}"
        );
        all_answer(c, who, "/r/acme/p/hello.txt", "acme");
    }
}
