// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): the console's frame: the command palette's rows for
//! each viewer and the list of shortcuts.

use serde_json::{Value, json};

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

/// Server › Branding: the name, the accent and the logo a server admin
/// sets are the console's (top bar, titles, a class on the root
/// element), a public repository's page's and a host page's; the logo
/// is served to anyone, on the console and on every serving host, as an
/// image whose scripts never run; only server admins set them, and Back
/// to pkgpod's own clears all three. A pasted link to a page anyone may
/// see says what it is (Open Graph), and of a host page names no
/// repository.
#[test]
fn console_branding_and_link_previews() {
    let s = Server::start();
    s.add_repo_with("pub files visibility=public", &["description=Shared files"]);
    s.add_repo("quiet files");
    upload_text(&s, "pub", "hello.txt", "hello");
    s.add_user("reader", &[("*", "read")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/admin/server/branding");
    for want in [
        "<a href=\"/admin/server/branding\" aria-current=\"page\">Branding</a>",
        "name=\"brand_name\"",
        "value=\"graphite\"",
        "<input type=\"radio\" name=\"brand_accent\" value=\"blue\" checked>",
        "hx-post=\"/c/settings/logo\"",
    ] {
        assert!(page.contains(want), "{want}");
    }
    let said = boss.send(
        "/c/settings/branding",
        &[("brand_name", "Build farm"), ("brand_accent", "green")],
    );
    assert!(said.contains("Saved"), "{said}");
    let home = boss.text("/");
    for want in [
        "<html lang=\"en\" class=\"acc-green\">",
        "<title>Repositories · Build farm</title>",
        "<i aria-hidden=\"true\"></i>Build farm</a>",
    ] {
        assert!(home.contains(want), "{want}: {home}");
    }
    assert!(
        !home.contains("og:title"),
        "no link preview of a page of one's own"
    );
    let reader = Console::login(&s, "reader", "reader-password");
    let said = reader.send("/c/settings/branding", &[("brand_name", "Mine")]);
    assert!(said.contains("class=\"error\""), "{said}");
    let refused = boss.send("/c/settings/branding", &[("brand_accent", "red")]);
    assert!(refused.contains("brand_accent"), "{refused}");

    // The logo: set by a server admin through the API, refused to
    // others and when it is no SVG or PNG, or too big.
    let pw = admin_password(&s);
    let put = |who: (&str, &str), body: Vec<u8>| {
        let r = reqwest::blocking::Client::new()
            .put(format!("{}/api/v1/settings/logo", s.api))
            .basic_auth(who.0, Some(who.1))
            .body(body)
            .send()
            .unwrap();
        let st = r.status().as_u16();
        (st, r.json::<Value>().unwrap_or(Value::Null))
    };
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 8 8\"><script>alert(1)</script><rect width=\"8\" height=\"8\"/></svg>".to_vec();
    assert_eq!(put(("reader", "reader-password"), svg.clone()).0, 403);
    assert_eq!(put(("admin", &pw), b"GIF89a".to_vec()).0, 400);
    let (st, v) = put(("admin", &pw), vec![b' '; 64 * 1024 + 1]);
    assert_eq!(st, 400, "{v}");
    assert_eq!(put(("admin", &pw), vec![b' '; 200 * 1024]).0, 413);
    let (st, v) = put(("admin", &pw), svg.clone());
    assert_eq!(st, 200, "{v}");
    let ver = v["logo"]["version"].as_str().unwrap().to_string();
    assert_eq!((ver.len(), &v["logo"]["kind"]), (12, &json!("svg")));
    let home = boss.text("/");
    assert!(
        home.contains(&format!(
            "<img src=\"/ui/logo?v={ver}\" alt=\"\">Build farm</a>"
        )),
        "{home}"
    );
    let audit = audited_rows(&s, "", "settings");
    assert!(
        audit
            .iter()
            .any(|r| r.contains(&format!("brand_logo={ver} (svg,"))),
        "{audit:?}"
    );
    assert!(!audit.iter().any(|r| r.contains("<svg")), "{audit:?}");
    let anon = reqwest::blocking::Client::new();
    for url in [
        format!("{}/ui/logo?v={ver}", s.api),
        s.url(&format!("/.well-known/pkgpod/logo?v={ver}")),
    ] {
        let r = anon.get(&url).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{url}");
        let h = |k: &str| r.headers()[k].to_str().unwrap().to_string();
        assert_eq!(h("content-type"), "image/svg+xml", "{url}");
        assert!(h("content-security-policy").contains("sandbox"), "{url}");
        assert!(h("content-security-policy").contains("default-src 'none'"));
        assert_eq!(h("x-content-type-options"), "nosniff");
        assert!(h("cache-control").contains("immutable"), "{url}");
        assert_eq!(r.bytes().unwrap().as_ref(), svg.as_slice(), "{url}");
    }

    // A public repository's page here and the host's page: the accent,
    // the logo at the host's own path, a link preview.
    let (st, root) = get(&s.url("/pub/"), None);
    assert_eq!(st, 200, "{root}");
    for want in [
        "<html lang=\"en\" class=\"acc-green\">",
        &format!("<img class=\"logo\" src=\"/.well-known/pkgpod/logo?v={ver}\" alt=\"\">"),
        "<span class=\"site\">Build farm</span>",
        "<meta property=\"og:title\" content=\"pub\">",
        "<meta property=\"og:description\" content=\"Shared files\">",
        "<meta property=\"og:url\" content=\"http://",
    ] {
        assert!(root.contains(want), "{want}: {root}");
    }
    let (_, quiet) = get(&s.url("/quiet/"), Some(("admin", &pw)));
    assert!(
        !quiet.contains("og:title"),
        "a private repository's: {quiet}"
    );
    let (st, host) = get(&s.url("/"), None);
    assert_eq!(st, 200, "{host}");
    assert!(
        host.contains("<html lang=\"en\" class=\"acc-green\">"),
        "{host}"
    );
    let og = host
        .lines()
        .filter(|l| l.contains("og:"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        og.contains("og:description\" content=\"Package repositories on"),
        "{og}"
    );
    assert!(!og.contains("pub"), "no repository named: {og}");

    // The console's pages anyone may see, to who has not logged in.
    let guest = anon.get(format!("{}/r/pub", s.api)).send().unwrap();
    let guest = guest.text().unwrap();
    for want in [
        "<meta property=\"og:title\" content=\"pub\">",
        "<meta property=\"og:site_name\" content=\"Build farm\">",
        "/r/pub\">",
        "<title>pub · Build farm</title>",
    ] {
        assert!(guest.contains(want), "{want}: {guest}");
    }
    let pkg = anon
        .get(format!("{}/r/pub/p/hello.txt", s.api))
        .send()
        .unwrap();
    let pkg = pkg.text().unwrap();
    assert!(
        pkg.contains("<meta property=\"og:title\" content=\"hello.txt · pub\">"),
        "{pkg}"
    );

    // Back to pkgpod's own: no name, accent or logo.
    let said = boss.send("/c/settings/branding", &[("reset", "1")]);
    assert!(said.contains("Back to pkgpod"), "{said}");
    let home = boss.text("/");
    assert!(home.contains("<html lang=\"en\">"), "{home}");
    assert!(
        home.contains("<i aria-hidden=\"true\"></i>pkgpod</a>"),
        "{home}"
    );
    let r = anon.get(format!("{}/ui/logo", s.api)).send().unwrap();
    assert_eq!(r.headers()["cache-control"], "no-cache");
    assert!(!r.text().unwrap().contains("script"), "pkgpod's own square");
    let (_, v, _) = call(
        &s,
        reqwest::Method::GET,
        "/api/v1/settings",
        As::User("admin", &pw),
        Value::Null,
    );
    assert_eq!(
        (&v["brand_name"], &v["brand_accent"]),
        (&Value::Null, &Value::Null)
    );
}
