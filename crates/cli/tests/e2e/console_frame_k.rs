// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): the console's frame: the command palette's rows for
//! each viewer and the list of shortcuts.

use serde_json::Value;

use crate::common::*;

/// The words of the rows of `group` ("go", "repos", "acts") in the
/// palette's answer `v`.
fn words(v: &Value, group: &str) -> Vec<String> {
    v[group]
        .as_array()
        .unwrap_or_else(|| panic!("{group}: {v}"))
        .iter()
        .map(|r| r["t"].as_str().unwrap().to_string())
        .collect()
}

/// The palette offers each viewer the pages, repositories and actions
/// its role lets it use, and nothing else: a server admin the Server
/// pages, New repository, Sync for a mirror and Upload for a hosted
/// repository; a reader neither; one who reads one repository that one
/// alone; who has not logged in the public ones. Every page has the
/// palette and the list of shortcuts, and the name menu opens both.
#[test]
fn console_palette_offers_what_the_viewer_may_use() {
    let s = Server::start();
    s.add_repo("web files");
    s.add_repo("pub files visibility=public");
    let nothing = s.url("/nothing/");
    s.add_repo(&format!("mir deb mirror source={nothing} dists=noble"));
    s.add_user("reader", &[("*", "read")]);
    s.add_user("writer", &[("*", "write")]);
    s.add_user("one", &[("web", "read")]);
    let boss = Console::admin(&s, "boss");
    let palette = |c: &Console| -> Value {
        let r = c.get("/palette").send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.headers()["cache-control"], "no-store");
        serde_json::from_str(&r.text().unwrap()).unwrap()
    };
    let v = palette(&boss);
    let go = words(&v, "go");
    for want in ["Repositories", "Activity", "People", "Server", "My account"] {
        assert!(go.iter().any(|g| g == want), "{want}: {go:?}");
    }
    assert_eq!(v["go"][0]["k"], "g r");
    assert_eq!(words(&v, "repos"), ["mir", "pub", "web"]);
    assert_eq!(v["repos"][0]["s"], "Mirror");
    assert_eq!(v["repos"][0]["f"], "deb");
    assert_eq!(v["repos"][2]["href"], "/r/web");
    let acts = words(&v, "acts");
    for want in [
        "New repository",
        "Sync mir now",
        "Upload to web…",
        "Upload to pub…",
    ] {
        assert!(acts.iter().any(|a| a == want), "{want}: {acts:?}");
    }
    let sync = v["acts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["t"] == "Sync mir now");
    assert_eq!(sync.unwrap()["post"], "/c/r/mir/sync");

    let reader = Console::login(&s, "reader", "reader-password");
    let v = palette(&reader);
    let go = words(&v, "go");
    assert!(
        !go.iter().any(|g| g.starts_with("Server") || g == "People"),
        "{go:?}"
    );
    assert_eq!(words(&v, "repos"), ["mir", "pub", "web"]);
    assert_eq!(words(&v, "acts"), ["Make a token"]);

    let writer = Console::login(&s, "writer", "writer-password");
    let acts = words(&palette(&writer), "acts");
    assert!(acts.contains(&"Sync mir now".to_string()), "{acts:?}");
    assert!(!acts.contains(&"New repository".to_string()), "{acts:?}");

    let one = Console::login(&s, "one", "one-password");
    let v = palette(&one);
    assert_eq!(words(&v, "repos"), ["pub", "web"]);

    let anon = reqwest::blocking::Client::new();
    let r = anon.get(format!("{}/palette", s.api)).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = serde_json::from_str(&r.text().unwrap()).unwrap();
    assert_eq!(words(&v, "go"), ["Repositories"]);
    assert_eq!(words(&v, "repos"), ["pub"]);
    assert!(words(&v, "acts").is_empty(), "{v}");

    let page = boss.text("/");
    for want in [
        "id=\"palette\"",
        "data-from=\"/palette\"",
        "id=\"keys-help\"",
        "<button type=\"button\" class=\"item\" data-palette>Commands",
        "<button type=\"button\" class=\"item\" data-keys>Keyboard shortcuts",
        "<kbd>g</kbd> then <kbd>a</kbd>",
    ] {
        assert!(page.contains(want), "{want}");
    }
    let guest = anon.get(format!("{}/r/pub", s.api)).send().unwrap();
    let guest = guest.text().unwrap();
    assert!(guest.contains("id=\"palette\"") && guest.contains("id=\"keys-help\""));
    assert!(
        !guest.contains("<kbd>g</kbd> then <kbd>a</kbd>"),
        "no Activity to a guest"
    );
}
