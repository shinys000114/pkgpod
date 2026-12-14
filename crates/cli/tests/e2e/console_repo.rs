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
/// Settings (who can use it and badges in it) to its admins; and every
/// place each of them is shown answers them.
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
            ("hx-get=\"/r/acme/settings\"", admins),
            ("id=\"m-plan\"", admins),
        ] {
            assert_eq!(page.contains(want), shown, "{who}: {want}: {page}");
        }
        // The list: boxes to pick rows by, and the bar, to writers.
        let list = c.text("/r/acme/packages");
        assert!(
            list.contains("<a class=\"name\" href=\"/r/acme/p/hello.txt\">hello<wbr>.txt</a>"),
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
/// version before and says so, unless a change came after it; without
/// `apply` it is a plan, as before.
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
        serde_json::json!({"version": "3", "apply": "1", "if_current": "4"}),
        "{t}"
    );
    assert_eq!(t["pkgpod-reload"], true, "{t}");
    let wauth = Some(("wr", "wr-password"));
    assert_eq!(get(&s.url("/acme/a.txt"), wauth).0, 404);
    // Undo, as the toast posts it.
    let r = wr
        .post("/c/r/acme/rollback")
        .form(&[("version", "3"), ("apply", "1"), ("if_current", "4")])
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
    // Another change after the removal (within the toast's seconds): its
    // Undo is refused, and changes nothing.
    let r = wr
        .post("/c/r/acme/remove")
        .form(&[("path", "b.txt"), ("apply", "1")])
        .send()
        .unwrap();
    let trigger = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    let t: serde_json::Value = serde_json::from_str(&trigger).unwrap();
    let undo = &t["pkgpod-toast"]["values"];
    assert_eq!(undo["if_current"], "6", "{t}");
    s.cli_upload_text("c.txt", "c", "acme");
    let form: Vec<(&str, &str)> = ["version", "apply", "if_current"]
        .iter()
        .map(|k| (*k, undo[*k].as_str().unwrap()))
        .collect();
    let r = wr.post("/c/r/acme/rollback").form(&form).send().unwrap();
    let trigger = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    let t: serde_json::Value = serde_json::from_str(&trigger).unwrap();
    assert_eq!(
        t["pkgpod-toast"], "Not undone: a change came after v6.",
        "{t}"
    );
    assert_eq!(s.json(&["versions", "acme"])[0]["seq"], 7);
    assert_eq!(get(&s.url("/acme/c.txt"), wauth), (200, "c".to_string()));
    assert_eq!(get(&s.url("/acme/b.txt"), wauth).0, 404);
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

/// A mirror whose upstream refuses the connection: its page says so in
/// plain words (the cause and the address to who may see the upstream),
/// when the next sync starts and that clients have no copy yet, opens
/// on its Syncs, and offers Sync now to who may sync it; the home page
/// says the cause too. A reader is told it failed, not why.
#[test]
fn console_mirror_failed_says_why_in_plain_words() {
    let s = Server::start();
    let up = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo_with(
        "mir deb mirror",
        &[
            &format!("source={up}"),
            "dists=stable",
            "schedule=0 */6 * * *",
        ],
    );
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let job = s.json(&["job", "list", "mir"])[0]["id"].as_i64().unwrap();
    s.add_user("rd", &[("mir", "read")]);
    let boss = Console::admin(&s, "boss");
    let rd = Console::login(&s, "rd", "rd-password");
    let page = boss.text("/r/mir");
    for want in [
        format!("<p class=\"what\">A copy of {up}. "),
        "<b>The last sync failed</b> just now: the upstream refused the connection. \
         Clients get nothing from it until a sync succeeds. The next sync starts at "
            .to_string(),
        ", or sync now.</p>".to_string(),
        format!("<a class=\"btn small r-log\" href=\"/jobs/{job}\">See the log</a>"),
        "hx-post=\"/c/r/mir/sync\" hx-target=\"#m-sync-result\">Sync now</button>".to_string(),
        "<option value=\"0 */6 * * *\" selected>every 6 hours: 00, 06, 12, 18</option>".to_string(),
        "id=\"tab\" hx-get=\"/r/mir/jobs\"".to_string(),
    ] {
        assert!(page.contains(&want), "{want}: {page}");
    }
    let page = rd.text("/r/mir");
    for (want, shown) in [
        (
            "<b>The last sync failed</b> just now. Clients get nothing",
            true,
        ),
        ("refused", false),
        (up.as_str(), false),
        (">Sync now</button>", false),
        (
            "Refreshed every 6 hours: 00, 06, 12, 18; next sync at ",
            true,
        ),
        ("title=\"0 */6 * * *\">Refreshed every 6 hours", true),
        ("<select", false),
    ] {
        assert_eq!(page.contains(want), shown, "{want}: {page}");
    }
    // Its Syncs: the result in words; the summary under it only to who
    // sees the upstream.
    let syncs = boss.text("/r/mir/jobs");
    let said = "<span class=\"state bad\">Failed</span><span class=\"sub\" title=\"";
    assert!(syncs.contains(said) && syncs.contains(&up), "{syncs}");
    assert!(
        syncs.contains(">The upstream refused the connection</span>"),
        "{syncs}"
    );
    let syncs = rd.text("/r/mir/jobs");
    assert!(
        syncs.contains("<span class=\"state bad\">Failed</span>") && !syncs.contains(&up),
        "{syncs}"
    );
    // The log's drawer.
    let log = boss.text(&format!("/jobs/{job}/log?drawer=1"));
    for want in [
        "<b>Failed after ",
        "The upstream refused the connection.",
        &format!("<dt>Upstream</dt><dd>{up}</dd>"),
        "<dt>Next sync</dt>",
        ", or Sync now</dd>",
        "<pre class=\"log\">",
    ] {
        assert!(log.contains(want), "{want}: {log}");
    }
    let log = rd.text(&format!("/jobs/{job}/log?drawer=1"));
    assert!(
        log.contains("<b>Failed after ") && !log.contains(&up) && !log.contains("refused"),
        "{log}"
    );
    // The home page: its cause, to who sees the upstream.
    let home = boss.text("/");
    let strip = &home[home.find("id=\"attention\"").expect("no list")..];
    assert!(
        strip.contains("<b>mir</b> sync failed ")
            && strip.contains(": the upstream refused the connection</span> <a"),
        "{strip}"
    );
    let home = rd.text("/");
    assert!(!home.contains("refused the connection"), "{home}");
}

/// While a sync runs, the page says since when, and Sync now is off
/// with why and Stop beside it; its notice is asked for again every 5 s
/// until the sync has ended, when the page is shown again.
#[test]
fn console_mirror_running_turns_sync_now_off() {
    let s = Server::start();
    let up = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo_with("mir deb mirror", &[&format!("source={up}"), "dists=stable"]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    sql(
        &s,
        &format!(
            "INSERT INTO jobs (repo, kind, state, actor, created, started, finished, summary, report)
             VALUES ((SELECT id FROM repos WHERE name = 'mir'), 'sync', 'running', 'admin', {now}, {now}, NULL, '', NULL);"
        ),
    );
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/mir");
    for want in [
        "<button class=\"btn primary\" type=\"button\" disabled>Sync now</button><span class=\"why-off\">Syncing since ",
        "hx-post=\"/c/jobs/1/cancel\" hx-target=\"#m-sync-result\">Stop</button>",
        "<b>Syncing</b> since ",
        "Clients get nothing from it until this one is checked and complete.",
        ">Watch the log</a>",
        "<option value=\"\" selected>only when asked</option>",
        "<span hidden hx-get=\"/r/mir/now?job=1\" hx-trigger=\"every 5s\" hx-swap=\"none\">",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("hx-post=\"/c/r/mir/sync\""), "{page}");
    let now = |q: &str| {
        let r = boss.get(&format!("/r/mir/now{q}")).send().unwrap();
        let refresh = r.headers().get("hx-refresh").is_some();
        (r.status().as_u16(), refresh, r.text().unwrap())
    };
    let (st, refresh, part) = now("?job=1");
    assert!(st == 200 && !refresh, "{st} {part}");
    assert!(
        part.contains("<div id=\"m-notice\" hx-swap-oob=\"true\">"),
        "{part}"
    );
    assert!(
        part.contains("<b>Syncing</b> since ") && part.contains("now?job=1"),
        "{part}"
    );
    assert_eq!(now(""), (200, false, String::new()));
    sql(
        &s,
        "UPDATE jobs SET state = 'failed', finished = started WHERE id = 1;",
    );
    let (st, refresh, _) = now("?job=1");
    assert!(st == 200 && refresh, "{st}");
}

/// A mirror's state is what it serves, not its jobs (cleanup prunes
/// them past jobs_days, a dump has none): with its syncs gone, home,
/// a group reading it, the Schedules page, the host's page, its badge,
/// mirrors.json and its status say it synced, and while a sync runs its
/// page says clients get that copy; without its last good sync kept
/// (an older dump), by its tree's time. One that serves no tree (a deb
/// mirror with packages and no lists yet, or one whose tree is gone)
/// has never synced.
#[test]
fn console_mirror_state_outlives_its_jobs() {
    let s = Server::start();
    s.add_repo("tools files visibility=public");
    s.cli_upload_text("a.txt", "hello", "tools -s path=a/");
    let up = s.url("/tools/");
    s.add_repo(&format!("near files mirror source={up} visibility=public"));
    s.pkgpod("sync near --wait");
    s.add_repo("all files group members=tools,near visibility=public");
    s.add_repo("dm deb mirror source=http://127.0.0.1:9/ dists=stable visibility=public");
    let trees = s.dir.path().join("data/storages/main/trees");
    std::fs::create_dir_all(trees.join("dm/pool/main/h")).unwrap();
    std::fs::write(trees.join("dm/pool/main/h/hello_1.0.0_amd64.deb"), "deb").unwrap();
    std::fs::create_dir_all(trees.join("dm/dists/.pkgpod-tmp-stable")).unwrap();
    sql(&s, "DELETE FROM jobs;");
    let boss = Console::admin(&s, "boss");
    // From its name to the end of its row.
    let row = |page: &str, at: &str| -> String {
        let from = page.find(at).unwrap_or_else(|| panic!("no {at}: {page}"));
        let rest = &page[from..];
        rest[..rest.find("</tr>").unwrap()].to_string()
    };
    let synced = |yes: bool| {
        let said = row(&boss.text("/"), "href=\"/r/near\"");
        assert_eq!(
            said.contains("<span class=\"state ok\">Synced just now"),
            yes,
            "{said}"
        );
        assert_eq!(said.contains("Not synced yet"), !yes, "{said}");
        let members = boss.text("/r/all/members");
        assert_eq!(members.contains(">Synced just now<"), yes, "{members}");
        let sched = row(&boss.text("/schedules"), "href=\"/r/near\"");
        assert_eq!(sched.contains("never synced"), !yes, "{sched}");
        let (_, page) = get(&s.url("/"), None);
        let said = row(&page, ">near</a>");
        assert_eq!(said.contains("never synced"), !yes, "{said}");
        let (_, badge) = get(&s.url("/.well-known/pkgpod/badges/near/status.svg"), None);
        assert_eq!(badge.contains(">synced<"), yes, "{badge}");
        let (_, list) = get(&s.url("/.well-known/pkgpod/mirrors.json"), None);
        let list: serde_json::Value = serde_json::from_str(&list).unwrap();
        let near = list
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == "near");
        let near = near.unwrap();
        let want = if yes { "success" } else { "none" };
        assert_eq!(near["status"], want, "{near}");
        assert_eq!(near["last_update_ts"].is_i64(), yes, "{near}");
        // The status says that one (pkgpod status, the metrics, the
        // schedules too).
        let st = s.json(&["status", "near"]);
        assert_eq!(st["sync"]["last_ok"].is_i64(), yes, "{st}");
        assert_eq!(st["ok"], yes, "{st}");
        let state = st["sync"]["state"].as_str();
        assert_eq!(state, yes.then_some("ok"), "{st}");
        assert_eq!(st["sync"]["finished"], st["sync"]["last_ok"], "{st}");
        let out = s.cli(&["status", "near"]).unwrap();
        let said = if yes { "last sync ok" } else { "never synced" };
        assert!(out.contains(said), "{out}");
        let out = s.cli(&["schedule", "list"]).unwrap();
        let line = out
            .lines()
            .find(|l| l.starts_with("near "))
            .unwrap_or_default();
        assert_eq!(line.trim_end().ends_with(" never"), !yes, "{out}");
        assert_eq!(line.contains(" ok "), yes, "{out}");
        let pw = admin_password(&s);
        let (_, m) = get(&format!("{}/metrics", s.api), Some(("admin", pw.as_str())));
        let ok = format!("pkgpod_mirror_sync_ok{{repo=\"near\"}} {}", u8::from(yes));
        assert!(m.lines().any(|l| l == ok), "{ok}: {m}");
        let last = "pkgpod_mirror_last_success_timestamp_seconds{repo=\"near\"} ";
        assert_eq!(m.lines().any(|l| l.starts_with(last)), yes, "{m}");
    };
    synced(true);
    let dm = row(&boss.text("/"), "href=\"/r/dm\"");
    assert!(dm.contains(">Not synced yet</span>"), "{dm}");
    // A sync running: clients get the copy it serves, or nothing.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let running = |name: &str| {
        format!(
            "INSERT INTO jobs (repo, kind, state, actor, created, started)
             VALUES ((SELECT id FROM repos WHERE name = '{name}'), 'sync', 'running', \
             'admin', {now}, {now});"
        )
    };
    sql(&s, &(running("near") + &running("dm")));
    let page = boss.text("/r/near");
    assert!(
        page.contains("Clients get the copy from ")
            && page.contains(" until this one is checked and complete."),
        "{page}"
    );
    let page = boss.text("/r/dm");
    assert!(
        page.contains("Clients get nothing from it until this one is checked and complete."),
        "{page}"
    );
    sql(&s, "DELETE FROM jobs;");
    // Its last good sync not kept: its tree's time.
    let kept: Option<String> = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db"))
        .unwrap()
        .query_row("SELECT synced FROM repos WHERE name = 'near'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let kept = kept.expect("near's last good sync is kept");
    sql(&s, "UPDATE repos SET synced = NULL WHERE name = 'near';");
    synced(true);
    // Kept, its tree gone (taken in on another storage): never synced.
    let kept = kept.replace('\'', "''");
    sql(
        &s,
        &format!("UPDATE repos SET synced = '{kept}' WHERE name = 'near';"),
    );
    std::fs::remove_dir_all(trees.join("near")).unwrap();
    std::fs::create_dir_all(trees.join("near")).unwrap();
    synced(false);
}

/// A deb mirror's Packages tab once its listing is read (in the
/// background, at its first view; a sync reads it as it ends).
pub(crate) fn listed(c: &Console, path: &str) -> String {
    for _ in 0..300 {
        let page = c.text(path);
        if !page.contains("Listing is being prepared") {
            return page;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("{path}: no listing in 30 s");
}

/// A deb mirror's Packages offer the dists, components and
/// architectures it keeps an index of, not every one its upstream's
/// Release lists, from a listing read once (not in the request: until
/// it is read the tab says so and asks again); whatever is asked, the
/// answer names no server path, to who has not logged in too, and an
/// index that cannot be read is a fixed note.
#[test]
fn console_mirror_packages_offer_what_it_keeps() {
    let s = Server::start();
    s.add_repo("dm deb mirror source=http://127.0.0.1:9/ dists=stable visibility=public");
    let tree = s
        .dir
        .path()
        .join("data/storages/main/trees/dm/dists/stable");
    let release = "Suite: stable\nComponents: main contrib\nArchitectures: amd64 arm64 i386\n";
    std::fs::create_dir_all(tree.join("main/binary-amd64")).unwrap();
    std::fs::create_dir_all(tree.join("main/binary-i386")).unwrap();
    std::fs::write(tree.join("Release"), release).unwrap();
    std::fs::write(
        tree.join("main/binary-amd64/Packages"),
        "Package: hello\nVersion: 1.0.0\nArchitecture: amd64\nFilename: pool/main/h/hello_1.0.0_amd64.deb\nSize: 4\n\n",
    )
    .unwrap();
    std::fs::write(tree.join("main/binary-i386/Packages.xz"), "not xz").unwrap();
    let ui = Console::admin(&s, "ui");
    let first = ui.text("/r/dm/packages?arch=amd64");
    let again = "hx-get=\"/r/dm/packages?q=&amp;dist=&amp;component=&amp;arch=amd64\" hx-trigger=\"load delay:3s\"";
    assert!(
        first.contains("Listing is being prepared")
            && first.contains(again)
            && !first.contains("hello"),
        "{first}"
    );
    let page = listed(&ui, "/r/dm/packages");
    assert!(
        page.contains("<option selected>amd64</option>")
            && page.contains("<option>i386</option>")
            && !page.contains("arm64")
            && !page.contains("contrib")
            && page.contains("hello"),
        "{page}"
    );
    let data = s.dir.path().to_string_lossy().to_string();
    let anon = |path: &str| get(&format!("{}{path}", s.api), None);
    for ask in [
        "/r/dm/packages?arch=arm64",
        "/r/dm/packages?dist=stable&component=contrib&arch=arm64",
        "/r/dm/packages?dist=nowhere&component=..&arch=..",
    ] {
        for (who, page) in [("admin", ui.text(ask)), ("anonymous", anon(ask).1)] {
            assert!(
                !page.contains(&data) && !page.contains("binary-") && page.contains("hello"),
                "{who} {ask}: {page}"
            );
        }
    }
    let (st, bad) = anon("/r/dm/packages?arch=i386");
    assert_eq!(st, 200, "{bad}");
    assert!(
        bad.contains("This mirror&#39;s index of stable main i386 could not be read.")
            && !bad.contains(&data)
            && !bad.contains("binary-"),
        "{bad}"
    );
}
