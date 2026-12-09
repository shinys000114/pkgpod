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
    s.pkgpod(&format!("settings --backup-dir {}", root.display()));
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
    let v = s.json(&["jobs", "--kind", "backup"]);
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
        "href=\"/api/v1/audit\"",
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
    s.pkgpod("team add web --admin lead");
    s.pkgpod("team join web dev");
    s.pkgpod("grant set acme team:web read");
    let boss = Console::admin(&s, "boss");
    let people = boss.text("/people");
    for want in [
        "data-kind=\"person\" data-name=\"dev\"",
        "data-kind=\"team\" data-name=\"web\"",
        "hx-get=\"/people/rights?subject=user%3Adev\"",
        "<td>Person, in web</td><td>Upload to hello; read 1 more</td>",
        "data-modal=\"invite\"",
    ] {
        assert!(people.contains(want), "{want}: {people}");
    }
    let dev = boss.text("/people/rights?subject=user:dev");
    for want in [
        "<h2>What dev can do</h2>",
        "<td><a href=\"/r/hello\">hello</a></td><td>Upload</td><td class=\"kind\">Upload given here</td>",
        "<td><a href=\"/r/acme\">acme</a></td><td>Read</td><td class=\"kind\">Read given here, team web</td>",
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
    let row = "<td><a href=\"/r/acme\">acme</a></td><td><span class=\"kind\">Nothing</span></td><td class=\"kind\">the token is not for it</td>";
    assert!(drawer.contains(row), "{drawer}");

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
        let refused = theirs.contains("you may not see") && !theirs.contains("<table");
        assert!(refused, "{who}: {theirs}");
    }
}
