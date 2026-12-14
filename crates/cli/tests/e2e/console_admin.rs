// SPDX-License-Identifier: AGPL-3.0-only

//! The console's People, Activity and Server pages (lane a).

use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::Value;

use crate::common::*;

/// Job `id` once it has ended, as a server admin is shown it.
fn ended(s: &Server, admin: As, id: i64) -> Value {
    let t = Instant::now();
    loop {
        let at = format!("/api/v1/jobs/{id}");
        let (st, v, _) = call(s, Method::GET, &at, admin, Value::Null);
        assert_eq!(st, 200, "{v}");
        if v["state"] != "running" && v["state"] != "queued" {
            return v;
        }
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "job {id} runs on: {v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A full check and a backup are jobs of the server's own, a server
/// admin's: started by the API, listed with the jobs, of no repository,
/// and ended ok; the backup into a new directory of backup_dir, refused
/// while none is set. Nobody else starts them, or sees their jobs.
#[test]
fn server_jobs_check_and_backup_through_the_api() {
    let s = Server::start();
    s.add_repo("hello files");
    s.cli_upload_text("a.txt", "a", "hello");
    s.add_user("dev", &[("*", "admin")]);
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let dev = As::User("dev", "dev-password");
    for p in ["/api/v1/check", "/api/v1/backup"] {
        let (st, v, _) = call(&s, Method::POST, p, dev, Value::Null);
        assert_eq!(st, 403, "{p}: {v}");
    }
    let (st, v, _) = call(&s, Method::POST, "/api/v1/check", admin, Value::Null);
    assert_eq!(st, 202, "{v}");
    let check = v["job"].as_i64().unwrap();
    let j = ended(&s, admin, check);
    let shown = (j["state"].as_str(), j["repo"].as_str(), j["kind"].as_str());
    assert_eq!(shown, (Some("ok"), Some(""), Some("check")), "{j}");
    assert!(j["log"].as_str().unwrap().contains("blobs checked"), "{j}");
    let (st, v, _) = call(&s, Method::POST, "/api/v1/backup", admin, Value::Null);
    assert!(
        st == 400 && v.to_string().contains("backup_dir"),
        "{st} {v}"
    );
    let root = s.dir.path().join("backups");
    s.pkgpod(&format!("settings set --backup-dir {}", root.display()));
    let (st, v, _) = call(&s, Method::POST, "/api/v1/backup", admin, Value::Null);
    assert_eq!(st, 202, "{v}");
    let backup = v["job"].as_i64().unwrap();
    let j = ended(&s, admin, backup);
    assert_eq!(j["state"], "ok", "{j}");
    let made: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(made[0].path().join("pkgpod.db").is_file());
    let into = root.display().to_string();
    assert!(j["summary"].as_str().unwrap().contains(&into), "{j}");
    let v = s.json(&["job", "list", "--kind", "backup"]);
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    for id in [check, backup] {
        let at = format!("/api/v1/jobs/{id}");
        let (st, v, _) = call(&s, Method::GET, &at, dev, Value::Null);
        assert_eq!(st, 404, "{v}");
        let at = format!("/api/v1/jobs/{id}/cancel");
        let (st, _, _) = call(&s, Method::POST, &at, admin, Value::Null);
        assert_eq!(st, 409);
    }
}

/// Activity: a server admin sees what happened everywhere, the sign-ins
/// when asked, and the daily run to come; a reader of one repository
/// its jobs alone, without what the sync fetched from, and nothing of
/// another repository's, of sign-ins or of the server's.
#[test]
fn activity_as_an_admin_and_as_a_reader() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("acme files");
    s.cli_upload_text("a.txt", "a", "hello");
    s.cli_upload_text("b.txt", "b", "acme");
    let nothing = s.url("/nothing/");
    s.add_repo(&format!("mir deb mirror source={nothing} dists=noble"));
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    s.add_user("rd", &[("mir", "read")]);
    let boss = Console::admin(&s, "boss");
    let rd = Console::login(&s, "rd", "rd-password");
    let all = boss.text("/activity");
    for want in [
        "uploaded to <a href=\"/r/hello\">hello</a>",
        "uploaded to <a href=\"/r/acme\">acme</a>",
        "<a href=\"/r/mir\">mir</a> sync failed",
        "Daily cleanup and check",
        "href=\"/api/v1/audit?limit=500\"",
        "value=\"signins\"",
        "<h3>Today</h3>",
    ] {
        assert!(all.contains(want), "{want}: {all}");
    }
    assert!(!all.contains("signed in"), "{all}");
    let signins = boss.text("/activity?what=signins");
    for want in ["<b>boss</b> signed in", "<b>rd</b> signed in"] {
        assert!(signins.contains(want), "{want}: {signins}");
    }
    assert!(!signins.contains("uploaded to"), "{signins}");
    let one = boss.text("/activity?repo=acme");
    assert!(one.contains("href=\"/r/acme\""), "{one}");
    assert!(!one.contains("href=\"/r/hello\""), "{one}");
    for ask in ["/activity", "/activity?what=signins&what=syncs"] {
        let theirs = rd.text(ask);
        assert!(
            theirs.contains("<a href=\"/r/mir\">mir</a> sync failed"),
            "{theirs}"
        );
        for not in [
            "/r/hello",
            "/r/acme",
            "signed in",
            "value=\"signins\"",
            "Daily cleanup",
            "/api/v1/audit",
            nothing.as_str(),
        ] {
            assert!(!theirs.contains(not), "{ask}: {not}: {theirs}");
        }
    }
}

/// People: what someone can do in each repository and why, in its
/// drawer; a token made, shown once; an admin of a team sees the team
/// and its people, and what they can do where the admin may read, and
/// no one else.
#[test]
fn people_rights_a_token_once_and_a_team_admin() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("acme files");
    s.add_user("dev", &[("hello", "write")]);
    s.add_user("lead", &[]);
    s.add_user("other", &[("acme", "read")]);
    s.pkgpod("team create web --admin lead");
    s.pkgpod("team add web dev");
    s.pkgpod("grant set acme team:web read");
    let boss = Console::admin(&s, "boss");
    let people = boss.text("/people");
    for want in [
        "data-kind=\"person\" data-name=\"dev\"",
        "data-kind=\"team\" data-name=\"web\"",
        "hx-get=\"/people/rights?subject=user%3Adev\"",
        "<td>Person, in web</td><td>Password</td><td>Upload to hello; read 1 more</td>",
        "data-modal=\"invite\"",
    ] {
        assert!(people.contains(want), "{want}: {people}");
    }
    let dev = boss.text("/people/rights?subject=user:dev");
    for want in [
        "<h2 id=\"who-h\">What dev can do</h2>",
        "<td><a href=\"/r/hello\">hello</a></td><td>Upload</td><td class=\"kind\">given here</td>",
        "<td><a href=\"/r/acme\">acme</a></td><td>Read</td><td class=\"kind\">given to team web here</td>",
        "Reset password…",
        "Lock out…",
        "hx-post=\"/c/teams/web/members\"",
    ] {
        assert!(dev.contains(want), "{want}: {dev}");
    }

    // A token: shown once, with a button to copy it; it works.
    let form = [("name", "ci"), ("role", "write"), ("repos", "hello")];
    let made = boss.send("/c/tokens", &form);
    for want in [
        "Token made.",
        "It is not shown again.",
        "class=\"copy\">Copy</button>",
    ] {
        assert!(made.contains(want), "{want}: {made}");
    }
    let tok = made
        .split("<span class=\"copy-src\">")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap()
        .to_string();
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/hello",
        As::Token(&tok),
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    let people = boss.text("/people");
    assert!(!people.contains(&tok), "shown again: {people}");
    assert!(
        people.contains("data-kind=\"token\" data-name=\"ci\""),
        "{people}"
    );
    let id = people
        .split("data-kind=\"token\" data-name=\"ci\"")
        .nth(1)
        .and_then(|t| t.split("subject=token%3A").nth(1))
        .and_then(|t| t.split('"').next())
        .unwrap()
        .to_string();
    let drawer = boss.text(&format!("/people/rights?subject=token:{id}"));
    assert!(!drawer.contains(&tok), "{drawer}");
    assert!(drawer.contains("it can upload at most"), "{drawer}");
    let row = "<td><a href=\"/r/acme\">acme</a></td><td><span class=\"kind\">Nothing</span></td><td class=\"kind\">this token is for hello only</td>";
    assert!(drawer.contains(row), "{drawer}");

    // Server admin taken away by a quiet Remove…, as People's are.
    s.cli_in(
        &["user", "create", "ops", "--admin", "--password-stdin"],
        "ops-password",
    )
    .unwrap();
    let ops = boss.text("/people/rights?subject=user:ops");
    let remove = "<button class=\"link quiet\" type=\"button\" hx-post=\"/c/users/ops\" \
                  hx-vals='{\"admin\": \"false\"}' hx-target=\"#who-result\" \
                  hx-confirm=\"Remove server admin from ops? They keep what they are \
                  given on each repository.\">Remove…</button>";
    assert!(ops.contains(remove), "{ops}");
    // Another's token deleted: audited as theirs, not the admin's.
    let devs = token_of(&s, "dev", "dev-password");
    let at = "/api/v1/tokens";
    let (_, mine, _) = call(&s, Method::GET, at, As::Token(&devs), Value::Null);
    let theirs = mine[0]["id"].as_i64().unwrap();
    let gone = boss.send(&format!("/c/tokens/{theirs}/delete"), &[]);
    assert_eq!(gone, "", "token delete");
    let rows = audited_rows(&s, "dev", "token delete");
    assert_eq!(rows, [theirs.to_string()], "{rows:?}");
    assert!(audited_rows(&s, "boss", "token delete").is_empty());

    // The team's admin: its people, not the others; what they can do
    // where the admin reads.
    let lead = Console::login(&s, "lead", "lead-password");
    let page = lead.text("/people");
    for want in [
        "data-name=\"dev\"",
        "data-name=\"lead\"",
        "data-name=\"web\"",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    for not in [
        "data-name=\"other\"",
        "data-name=\"boss\"",
        "data-kind=\"token\"",
        "data-modal=\"invite\"",
        "Last seen",
    ] {
        assert!(!page.contains(not), "{not}: {page}");
    }
    let dev = lead.text("/people/rights?subject=user:dev");
    assert!(dev.contains("<a href=\"/r/acme\">acme</a>"), "{dev}");
    assert!(dev.contains("Only the repositories you can read are listed."));
    assert!(dev.contains(">Take out</button>"), "{dev}");
    for not in ["/r/hello", "Reset password", "Lock out"] {
        assert!(!dev.contains(not), "{not}: {dev}");
    }
    for who in ["user:other", "user:boss", &format!("token:{id}")] {
        let theirs = lead.text(&format!("/people/rights?subject={who}"));
        let refused = theirs.contains(NOT_SHOWN) && !theirs.contains("<table");
        assert!(refused, "{who}: {theirs}");
    }
}

/// What People's drawer answers who is not a server admin of whom they
/// are not shown, and of whom is not there.
const NOT_SHOWN: &str = "no such person, team or token";

/// People's drawer tells a user nothing of whom they are not shown: of
/// another's token (whose name may name a repository), a token not
/// there, a user and a team they are not shown, and a user not there,
/// the answer is one and the same, and names none of them. Their own
/// user and token are told.
#[test]
fn people_rights_answer_alike_for_whom_the_viewer_is_not_shown() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("quietbox files");
    s.add_user("ann", &[("hello", "read")]);
    s.add_user("bob", &[("quietbox", "write")]);
    s.pkgpod("team create blue --admin bob");
    let token_of = |c: &Console, name: &str, repo: &str| -> String {
        let form = [("name", name), ("role", "read"), ("repos", repo)];
        let made = c.send("/c/tokens", &form);
        assert!(made.contains("Token made."), "{made}");
        let acct = c.text("/account");
        acct.split("/c/tokens/")
            .nth(1)
            .and_then(|t| t.split('/').next())
            .unwrap()
            .to_string()
    };
    let bob = Console::login(&s, "bob", "bob-password");
    let theirs = token_of(&bob, "quietbox upload", "quietbox");
    let ann = Console::login(&s, "ann", "ann-password");
    let asks = [
        format!("token:{theirs}"),
        "token:999999".to_string(),
        "user:bob".to_string(),
        "team:blue".to_string(),
        "user:nobody".to_string(),
    ];
    let first = ann.text(&format!("/people/rights?subject={}", asks[0]));
    assert!(
        first.contains("class=\"error\"") && first.contains(NOT_SHOWN),
        "{first}"
    );
    for ask in &asks {
        let said = ann.text(&format!("/people/rights?subject={ask}"));
        assert_eq!(said, first, "{ask}");
        for name in ["bob", "blue", "quietbox", "nobody", "999999"] {
            assert!(!said.contains(name), "{ask}: names {name}: {said}");
        }
    }
    // A teammate's row the viewer may not open says nothing of what
    // they can do; the viewer's own does.
    s.add_user("carol", &[("hello", "write")]);
    s.pkgpod("team create green --admin carol");
    s.pkgpod("team add green ann");
    let page = ann.text("/people");
    for want in [
        "<td>Person, in green</td><td></td><td></td>",
        "<td>Person, in green</td><td>Password</td><td>Read hello</td>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("Upload to hello"), "{page}");
    // Their own, and to a server admin anyone's.
    let me = ann.text("/people/rights?subject=user:ann");
    assert!(me.contains("<h2 id=\"who-h\">What ann can do</h2>"), "{me}");
    let mine = token_of(&ann, "mine", "hello");
    let drawer = ann.text(&format!("/people/rights?subject=token:{mine}"));
    assert!(
        drawer.contains("<h2 id=\"who-h\">What mine can do</h2>"),
        "{drawer}"
    );
    let boss = Console::admin(&s, "boss");
    let drawer = boss.text(&format!("/people/rights?subject=token:{theirs}"));
    assert!(
        drawer.contains("<h2 id=\"who-h\">What quietbox upload can do</h2>"),
        "{drawer}"
    );
}

/// Storage's disk use when its count fails (here a tree object it
/// reads spoiled): why, in a sentence, and Count again, asking nothing
/// more; the page asking again shows the failure and never counts again
/// (it would fail again each time); Count again counts.
#[test]
fn server_disk_use_count_failed() {
    let s = Server::start();
    s.add_repo("hello files");
    s.cli_upload_text("a.txt", "a", "hello");
    let boss = Console::admin(&s, "boss");
    let db = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let root: Vec<u8> = db
        .query_row(
            "SELECT v.root FROM versions v JOIN repos r ON r.id = v.repo
             WHERE r.name = 'hello' ORDER BY v.seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let data: Vec<u8> = db
        .query_row("SELECT data FROM objects WHERE id = ?1", [&root], |r| {
            r.get(0)
        })
        .unwrap();
    let set = |d: &[u8]| {
        let q = "UPDATE objects SET data = ?2 WHERE id = ?1";
        assert_eq!(db.execute(q, rusqlite::params![root, d]).unwrap(), 1);
    };
    set(b"{");
    let failed = crate::console::usage_counted(&boss, "/admin/usage");
    let said = "<p class=\"error\">The count failed: internal error. <button class=\"link\" \
                type=\"button\" hx-get=\"/admin/usage?again=1\"";
    assert!(failed.contains(said), "{failed}");
    assert!(failed.contains(">Count again</button>"), "{failed}");
    assert!(!failed.contains("hx-trigger"), "asks again: {failed}");
    // Mended: asked again, it is the failure still; counted again, it
    // counts.
    set(&data);
    for _ in 0..3 {
        let polled = boss.text("/admin/usage?poll=1");
        assert!(polled.contains(said), "{polled}");
    }
    let usage = crate::console::usage_counted(&boss, "/admin/usage?again=1");
    let counted = usage.contains("Counted at ") && usage.contains("<a href=\"/r/hello\">hello</a>");
    assert!(counted, "{usage}");
}

/// The Server's sections down the side, each at its own address; in
/// Storage what each repository takes when counted, and the upkeep: a
/// full check and a backup started from the console run as jobs and
/// end ok, the backup into a new directory of the backup directory set
/// there, and offered only once one is set. Addresses link each host's
/// mirrors.json.
#[test]
fn server_sections_disk_use_and_upkeep() {
    let s = Server::start();
    s.add_repo("hello files");
    s.cli_upload_text("a.txt", "a", "hello");
    s.add_repo("mir deb mirror source=http://127.0.0.1:9/ dists=noble");
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let boss = Console::admin(&s, "boss");
    for (p, name, has) in [
        ("/admin/server", "Health", "Run every check"),
        ("/admin/server/serving", "Addresses", "Serving listeners"),
        (
            "/admin/server/keys",
            "Signing keys",
            "signed with the default key",
        ),
        ("/admin/server/storage", "Storage", "Disk use by repository"),
        (
            "/admin/server/publishing",
            "Webhooks and publishing",
            "Trusted publishing",
        ),
        ("/admin/server/jobs", "Jobs", "Keep ended jobs"),
        ("/admin/server/logs", "Logs", "journalctl"),
        (
            "/admin/server/audit",
            "Audit log",
            "Export these rows (CSV)",
        ),
    ] {
        let page = boss.text(p);
        let here = format!("<a href=\"{p}\" aria-current=\"page\">{name}</a>");
        let ok = page.contains(&here) && page.contains(has);
        assert!(ok, "{p}: {page}");
        assert_eq!(page.matches("aria-current=\"page\"").count(), 2, "{p}");
    }
    let serving = boss.text("/admin/server/serving");
    assert!(serving.contains("mirrors.json of "), "{serving}");
    let usage = crate::console::usage_counted(&boss, "/admin/usage");
    let row = "<a href=\"/r/hello\">hello</a>";
    let counted = usage.contains("Counted at ") && usage.contains(row);
    assert!(counted && usage.contains("Count again"), "{usage}");

    // No backup directory: the backup is not offered, and says why.
    let storage = boss.text("/admin/server/storage");
    for want in [
        "disabled>Make a backup…</button><span class=\"why-off\">Set a backup directory in Storage first</span>",
        "pkgpod admin backup DIR",
        "None made yet.",
        "hx-post=\"/c/check\"",
    ] {
        assert!(storage.contains(want), "{want}: {storage}");
    }
    assert!(!storage.contains("hx-post=\"/c/backup\""), "{storage}");

    let job_of = |said: &str, what: &str| -> i64 {
        let at = said.find(what).unwrap_or_else(|| panic!("{what}: {said}"));
        let n = said[at + what.len()..].split('.').next().unwrap();
        n.trim().parse().unwrap_or_else(|_| panic!("{said}"))
    };
    let said = boss.send("/c/check", &[]);
    let check = job_of(&said, "Full check started: job ");
    assert_eq!(ended(&s, admin, check)["state"], "ok");
    let storage = boss.text("/admin/server/storage");
    let done = format!("<a href=\"/jobs/{check}\">Its job</a>");
    let ok =
        storage.contains("<span class=\"state ok\">Full check</span>") && storage.contains(&done);
    assert!(ok, "{storage}");

    let root = s.dir.path().join("backups");
    let dir = root.display().to_string();
    boss.send("/c/settings", &[("backup_dir", &dir)]);
    let storage = boss.text("/admin/server/storage");
    let set =
        storage.contains(&format!("value=\"{dir}\"")) && storage.contains("hx-post=\"/c/backup\"");
    assert!(set, "{storage}");
    let said = boss.send("/c/backup", &[]);
    let backup = job_of(&said, "Backup started: job ");
    assert_eq!(ended(&s, admin, backup)["state"], "ok");
    let made: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
    assert_eq!(made.len(), 1, "{made:?}");
    let storage = boss.text("/admin/server/storage");
    let done = format!("<a href=\"/jobs/{backup}\">Its job</a>");
    let ok = storage.contains("<span class=\"state ok\">Backup</span>") && storage.contains(&done);
    assert!(ok, "{storage}");
    // Both in Activity, as the server's.
    let act = boss.text("/activity");
    for want in ["Full check", "Backup"] {
        assert!(act.contains(want), "{want}: {act}");
    }
}

/// The webhook form on the Server page changes a webhook without
/// taking away the events it has no box for, set with the CLI or the
/// API (mirror-lag, held, state): they stay, and the form says so; an
/// event it has a box for and leaves unticked goes.
#[test]
fn webhook_form_keeps_the_events_it_does_not_show() {
    let s = Server::start();
    let to = "http://127.0.0.1:9/hook";
    let events = "version,label,mirror-lag,held,state";
    s.cli(&["webhook", "create", "h", to, "--events", events])
        .unwrap();
    let console = Browser::admin(&s, "ops", "ops-password");
    let page = console.page("/admin/server/publishing");
    assert!(
        page.contains("mirror-lag, held, state and more), are kept"),
        "{page}"
    );
    let form = [
        ("name", "h"),
        ("url", to),
        ("events", "version"),
        ("events", "job"),
        ("repos", "*"),
    ];
    let (ok, t) = console.post("/c/webhooks", &form);
    assert!(ok, "{t}");
    let hooks = s.json(&["webhook", "list"]);
    let mut got: Vec<&str> = hooks[0]["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    got.sort();
    assert_eq!(
        got,
        ["held", "job", "mirror-lag", "state", "version"],
        "{hooks}"
    );
}
