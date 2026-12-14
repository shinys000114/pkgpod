// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): the console's frame: the command palette's rows for
//! each viewer and the list of shortcuts.

use reqwest::Method;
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
    // Lane r (P12b): none for a package that is not there, nor for a
    // public proxy's package nobody has asked for yet.
    let r = anon
        .get(format!("{}/r/pub/p/anything-at-all", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let missing = r.text().unwrap();
    assert!(missing.contains("Nothing here"), "{missing}");
    assert!(!missing.contains("og:"), "{missing}");
    s.add_repo(&format!(
        "px files proxy upstream=http://127.0.0.1:{}/ visibility=public",
        dead_port()
    ));
    let r = anon
        .get(format!("{}/r/px/p/anything-at-all", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let miss = r.text().unwrap();
    assert!(miss.contains("Not in the cache yet"), "{miss}");
    assert!(!miss.contains("og:"), "{miss}");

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

/// Lane s (P12b): a sign-in's own pages (one that stopped, one that
/// moves on) name the server, with its accent, as the login page does.
#[test]
fn console_sign_in_pages_name_the_brand() {
    let s = Server::start();
    let boss = Console::admin(&s, "boss");
    let said = boss.send(
        "/c/settings/branding",
        &[("brand_name", "Build farm"), ("brand_accent", "green")],
    );
    assert!(said.contains("Saved"), "{said}");
    let r = plain_browser()
        .get(format!("{}/login/sso/nothing", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let page = r.text().unwrap();
    for want in [
        "<html lang=\"en\" class=\"acc-green\">",
        "<title>Not signed in · Build farm</title>",
        "<span class=\"logo\">p</span>Build farm</span>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("pkgpod"), "{page}");
}

/// `t` with the HTML escapes askama writes undone.
fn unhtml(t: &str) -> String {
    t.replace("&#39;", "'")
        .replace("&#34;", "\"")
        .replace("&quot;", "\"")
        .replace("&#60;", "<")
        .replace("&lt;", "<")
        .replace("&#62;", ">")
        .replace("&gt;", ">")
        .replace("&#38;", "&")
        .replace("&amp;", "&")
}

/// The text of the `n`th (from 1) `<pre class="log">` of `page`.
fn pre(page: &str, n: usize) -> String {
    let at = page.split("<pre class=\"log\">").nth(n);
    let at = at.unwrap_or_else(|| panic!("no pre {n}: {page}"));
    unhtml(at.split("</pre>").next().unwrap())
}

/// Each setting on a repository's settings screen, and each server
/// setting on a Server page, has its tip, to readers too. What the
/// screen's changed fields say as a command line, run, and as an API
/// call, sent, leave the same settings Save leaves: a description with
/// an apostrophe and spaces, patterns, a choice of several with none
/// ticked, a list emptied, a switch turned off, a group's members one a
/// line. Only the repository's admins are told it.
#[test]
fn console_settings_tips_and_the_same_change_elsewhere() {
    use std::process::{Command, Stdio};
    let s = Server::start();
    for r in ["a", "b", "c"] {
        s.add_repo(&format!("{r} npm scan_secrets=true label_path=dev,prod"));
    }
    for r in ["f1", "f2"] {
        s.add_repo(&format!("{r} files"));
    }
    for g in ["g", "h"] {
        s.add_repo(&format!("{g} files group members=f1"));
    }
    s.add_user("reader", &[("a", "read")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/a/settings");
    for want in [
        "<div id=\"set-tips\" data-tips hidden>",
        "id=\"tip-description\" role=\"note\" data-k=\"description\"",
        "id=\"tip-keep_versions\"",
        "<span><b>Costs:</b> Uses disk on ",
        "<span class=\"free\"><b>Free:</b>",
        "<h2 id=\"set-cli-h\">Same change from the command line</h2>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let reader = Console::login(&s, "reader", "reader-password");
    let page = reader.text("/r/a/settings");
    assert!(page.contains("id=\"tip-visibility\""), "{page}");
    assert!(!page.contains("set-cli"), "{page}");
    let (st, said) = reader_post(&reader, "/c/r/a/settings/cli");
    assert!(st == 200 && said.contains("class=\"error\""), "{st} {said}");
    assert!(!said.contains("pkgpod repo set"), "{said}");
    let srv = boss.text("/admin/server/branding");
    assert!(
        srv.contains("<div id=\"srv-tips\" data-tips hidden>"),
        "{srv}"
    );
    assert!(srv.contains("id=\"tip-brand_name\""), "{srv}");

    // Nothing changed: nothing to say.
    let said = boss.send("/c/r/a/settings/cli", &[("_sparse", "1")]);
    assert!(said.contains("Change a setting above"), "{said}");
    let form = [
        ("_sparse", "1"),
        ("description", "Builds' files, nightly"),
        ("publish_rules", "acme-*, tool-*"),
        ("hooks_before", ""),
        ("label_path", ""),
        ("scan_secrets", "false"),
        ("held_days", "9"),
    ];
    let same = |r: &str, other: &str, form: &[(&str, &str)]| {
        let said = boss.send(&format!("/c/r/{r}/settings/cli"), form);
        let (sh, api) = (pre(&said, 1), pre(&said, 2));
        assert!(sh.starts_with(&format!("pkgpod repo set {r} ")), "{sh}");
        assert!(api.contains("-H 'Authorization: Bearer <token>'"), "{api}");
        // The command line as sh runs it, the CLI logged in as admin.
        let bin = env!("CARGO_BIN_EXE_pkgpod");
        let line = sh.replacen("pkgpod", &format!("'{bin}'"), 1);
        let mut c = Command::new("sh");
        for (k, v) in s.cmd().get_envs() {
            match v {
                Some(v) => c.env(k, v),
                None => c.env_remove(k),
            };
        }
        let out = c
            .arg("-c")
            .arg(&line)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{line}: {err}");
        // Save, with the same form.
        let saved = boss.send(&format!("/c/r/{other}/settings"), form);
        assert!(saved.contains("Saved"), "{saved}");
        (sh, api)
    };
    let (_, api) = same("a", "b", &form);
    // The API call's body, sent as it is.
    let body = api.split("-d '").nth(1).unwrap().trim_end_matches('\'');
    let body: Value = serde_json::from_str(&body.replace(r"'\''", "'")).unwrap();
    let boss_api = As::User("boss", "boss-password");
    let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/c", boss_api, body);
    assert_eq!(st, 200, "{v}");
    let settings = |r: &str| s.json(&["repo", "show", r])["settings"].clone();
    let b = settings("b");
    assert_eq!(settings("a"), b);
    assert_eq!(settings("c"), b);
    assert_eq!(
        (&b["description"], &b["scan_secrets"], &b["label_path"]),
        (&json!("Builds' files, nightly"), &json!(false), &json!([])),
        "{b}"
    );
    assert_eq!(b["publish_rules"][1]["pattern"], "tool-*", "{b}");
    // A group's members, one a line.
    let members = [("_sparse", "1"), ("members", "f1\nf2")];
    same("g", "h", &members);
    let g = settings("g");
    assert_eq!(g["members"], json!(["f1", "f2"]), "{g}");
    assert_eq!(g, settings("h"));
}

/// A post of nothing by `c` to `path`: its status and answer.
fn reader_post(c: &Console, path: &str) -> (u16, String) {
    let r = c.post(path).form(&[("_sparse", "1")]).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// How to install's One line comes first where the repository has a
/// setup.sh, the script folded below it the one its address serves, a
/// private one's line with the token made there (the script left as it
/// is); the other lines step by step; none for a format without one.
/// Settings › Basics checks each saved address from the server, and
/// says how to point a name here; to the repository's admins.
#[test]
fn console_one_line_install_and_addresses_checked() {
    let s = Server::start();
    s.add_repo("pkgs deb sign=false visibility=public");
    s.pkgpod("op pkgs dist-set name=noble -y");
    s.add_repo("priv rpm sign=false");
    s.add_repo("docs files");
    s.add_user("reader", &[("pkgs", "read")]);
    s.add_user("keeper", &[("pkgs", "admin")]);
    let boss = Console::admin(&s, "boss");
    let base = s.url("/pkgs/");
    let used = boss.text("/r/pkgs/use");
    for want in [
        "id=\"use-way-oneline\" checked><label for=\"use-way-oneline\">One line</label>",
        "<label for=\"use-way-steps\">Step by step</label>",
        &format!("curl -fsSL {base}setup.sh | sudo sh</pre>"),
    ] {
        assert!(used.contains(want), "{want}: {used}");
    }
    let fold = used
        .split("<summary>What it runs: setup.sh, ")
        .nth(1)
        .unwrap();
    let (st, served) = get(&format!("{base}setup.sh"), None);
    assert_eq!(st, 200, "{served}");
    assert_eq!(pre(fold, 1), served);
    let n = served.lines().count();
    assert!(fold.starts_with(&format!("{n} lines</summary>")), "{fold}");

    // Private: its token goes in the line, and the script is as served.
    let used = unhtml(&boss.text("/r/priv/use"));
    let at = s.url("/priv/");
    let line = format!(
        "curl -fsSL -u \"token:<token>\" {at}setup.sh | sudo PKGPOD_TOKEN=\"<token>\" sh</pre>"
    );
    assert!(used.contains(&line), "{used}");
    assert!(
        used.contains("<label for=\"use-way-use\">Step by step</label>"),
        "{used}"
    );
    let made = unhtml(&boss.send("/c/r/priv/use-token", &[("place", ""), ("days", "30")]));
    let one = made.split("curl -fsSL -u \"token:").nth(1).unwrap();
    let one = one.split("</pre>").next().unwrap();
    assert!(
        !one.contains("<token>") && one.contains("PKGPOD_TOKEN=\""),
        "{one}"
    );
    assert!(made.contains("sudo PKGPOD_TOKEN=<token> sh)"), "{made}");
    let used = boss.text("/r/docs/use");
    assert!(!used.contains("use-way-oneline"), "{used}");

    // Its addresses, saved, checked from the server.
    let here = s.url("/pk/");
    let nothing = format!("http://127.0.0.1:{}/x/", free_port());
    s.cli(&["repo", "set", "pkgs", &format!("urls={here},{nothing}")])
        .unwrap();
    let page = unhtml(&boss.text("/r/pkgs/settings"));
    for want in [
        &format!("<code>{here}</code>"),
        &format!("<code>{nothing}</code>"),
        "hx-post=\"/c/r/pkgs/addresses/check\"",
        "<summary>How to point a name here</summary>",
        "packages.example.org {\n\treverse_proxy ",
        "IN  A     <this server's public IPv4 address>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let page = Console::login(&s, "reader", "reader-password").text("/r/pkgs/settings");
    assert!(!page.contains("addresses/check"), "{page}");
    // The repository's admin checks them, without the serving
    // listener's address, which server admins see.
    let page = Console::login(&s, "keeper", "keeper-password").text("/r/pkgs/settings");
    assert!(page.contains("addresses/check"), "{page}");
    assert!(!page.contains("How to point a name here"), "{page}");
    assert!(!page.contains("reverse_proxy"), "{page}");
    let check = |u: &str| boss.send("/c/r/pkgs/addresses/check", &[("address", u)]);
    let said = check(&here);
    for want in [
        "<span class=\"y\" aria-hidden=\"true\">✓</span><b><span class=\"offscreen\">Done: </span>Name resolves</b><span>127.0.0.1 → 127.0.0.1</span>",
        "plain http: no certificate",
        "Reaches this server</b><span>it reaches this repository here</span>",
        "from this server itself",
    ] {
        assert!(said.contains(want), "{want}: {said}");
    }
    let said = check(&nothing);
    assert!(
        said.contains("<span class=\"n\" aria-hidden=\"true\">✗</span>"),
        "{said}"
    );
    assert!(said.contains("connection refused"), "{said}");
    let said = check("http://pkg.example.invalid/pkgs/");
    assert!(
        said.contains("is not one of pkgs&#39;s saved addresses"),
        "{said}"
    );
}
