// SPDX-License-Identifier: AGPL-3.0-only

//! The console to who has not logged in: a public repository's pages,
//! read only, and nothing else; where a public repository's address
//! sends a browser.

use std::collections::HashSet;
use std::path::Path;

use reqwest::Method;
use reqwest::blocking::{Client, Response};

use crate::common::*;
use crate::console::page_links;

/// What the console answers who has not logged in, by route.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Anon {
    /// Read without logging in: of a route naming a repository, a
    /// public one's; another, while a repository is public.
    Open,
    /// Log in first (to `/login`, whatever it names).
    Login,
    /// Anyone's: the login page and the console's scripts.
    Free,
    /// An old address: to its new one, decided there.
    Moved(&'static str),
    /// Lane b (P10b): a sign-in through a sign-in integration, of none
    /// here (or none begun): a page that says so, 4xx, and no cookie.
    NoSignin,
    // P10b lane c.
    /// A page of what is off unless a server admin turns it on (device
    /// logins): 403, saying so, to anyone; on, as [`Anon::Login`], back
    /// to it after (e2e logins.rs).
    Off,
}

use Anon::*;

/// Every GET route of the console, with what who has not logged in is
/// answered (a route added without a decision here fails the test).
const ROUTES: &[(&str, Anon)] = &[
    ("/", Open),
    ("/repos", Open),
    ("/mirrors", Login),
    ("/new", Login),
    ("/login", Free),
    ("/r/{repo}", Open),
    ("/r/{repo}/tree", Open),
    ("/r/{repo}/packages", Open),
    ("/r/{repo}/versions", Open),
    ("/r/{repo}/diff", Login),
    ("/r/{repo}/settings", Login),
    ("/r/{repo}/access", Login),
    ("/r/{repo}/badges", Login),
    ("/r/{repo}/settings/keep", Login),
    ("/r/{repo}/now", Login),
    ("/r/{repo}/members", Open),
    ("/r/{repo}/cache", Open),
    ("/r/{repo}/requests", Login),
    ("/r/{repo}/which", Login),
    ("/r/{repo}/use", Open),
    ("/admin/usage", Login),
    ("/r/{repo}/activity", Login),
    ("/r/{repo}/file", Open),
    ("/r/{repo}/p/{*name}", Open),
    ("/r/{repo}/actions", Login),
    ("/c/repos/syncs", Login),
    ("/r/{repo}/jobs", Login),
    ("/jobs/{id}", Login),
    ("/jobs/{id}/log", Login),
    ("/jobs/{id}/stream", Login),
    ("/search", Open),
    ("/search/rows", Open),
    ("/search/contents", Login),
    ("/search/contents/rows", Login),
    ("/account", Login),
    ("/admin/people", Moved("/people")),
    ("/teams", Moved("/people")),
    ("/schedules", Login),
    ("/c/schedules/preview", Login),
    ("/admin/server", Login),
    ("/admin/server/jobs", Login),
    ("/admin/server/logs", Login),
    ("/admin/server/status", Login),
    ("/admin/server/doctor", Login),
    ("/admin/server/{tab}", Login),
    ("/ui/htmx-2.0.11.min.js", Free),
    ("/activity", Login),
    ("/people", Login),
    ("/people/rights", Login),
    // P9c lane c: uploads held for review, their repository admins'.
    ("/r/{repo}/held", Login),
    ("/r/{repo}/held/{id}", Login),
    // Lane a (P10b): the second step of signing in, a session's.
    ("/login/second", Login),
    // Lane b (P10b): signing in through a sign-in integration, My
    // account's linked accounts.
    ("/login/sso/{name}", NoSignin),
    ("/login/sso/{name}/callback", NoSignin),
    ("/account/linked", Login),
    // P10b lane c: a device's login, approved by who signed in.
    ("/device", Off),
    // Lane a (P10c): My account's drawer that sets up an authenticator
    // app.
    ("/account/app", Login),
    // Lane b (P10c): the access review and its CSV.
    ("/people/review", Login),
    ("/people/review.csv", Login),
    // Lane b (P10c): locking a person out.
    ("/people/{user}/offboard", Login),
    // Lane c (P10c): a repository's usage, to who may upload to it.
    ("/r/{repo}/usage", Login),
    ("/admin/server/signin", Login),
    ("/admin/server/signin/two-factor", Login),
    ("/admin/server/signin/idle", Login),
    ("/admin/server/signin/rules", Login),
    // Lane c (P10e): the versions of a file, read as its tree is.
    ("/r/{repo}/history", Open),
    // Lane k (P12a): the command palette's rows (the public
    // repositories, to who has not logged in).
    ("/palette", Open),
    // Lane k (P12a): the server's logo (pkgpod's square where none is
    // set), to anyone.
    ("/ui/logo", Free),
    // Lane l (P12a): the audit log, the server's and one's own
    // repositories', and their CSV.
    ("/admin/server/audit", Login),
    ("/admin/server/audit.csv", Login),
    ("/activity/audit", Login),
    ("/activity/audit.csv", Login),
    // Lane l (P12a): charts of downloads, read as the page is.
    ("/r/{repo}/chart/downloads", Open),
    ("/r/{repo}/chart/package", Open),
    // Lane p (P12a): a package's scripts and two versions compared; the
    // repositories a group's admin may add; the part above a
    // repository's tabs.
    ("/r/{repo}/scripts", Open),
    ("/r/{repo}/compare", Open),
    ("/r/{repo}/members/pick", Login),
    ("/r/{repo}/intro", Open),
    ("/r/{repo}/empty", Open),
    ("/admin/checklist", Login),
];

/// The console's GET routes as its router names them, and how many
/// routes it has whose address is no literal (the style's and the
/// script's, named by their content).
fn get_routes() -> (Vec<String>, usize) {
    let src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../server/src/console/mod.rs"),
    )
    .unwrap();
    let router = src.split("pub fn router()").nth(1).unwrap();
    let router = router.split("\n}\n").next().unwrap();
    let gets: Vec<&str> = router
        .split(".route(")
        .skip(1)
        .filter(|r| r.split(".route(").next().unwrap().contains("get("))
        .collect();
    let named: Vec<String> = gets
        .iter()
        .filter_map(|r| r.trim_start().strip_prefix('"')?.split('"').next())
        .map(String::from)
        .collect();
    let unnamed = gets.len() - named.len();
    (named, unnamed)
}

/// A client that follows no redirect and keeps no cookie.
fn anon() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn header(r: &Response, k: &str) -> String {
    r.headers()
        .get(k)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// The value of hidden field `name` in a page's form, unescaped.
fn hidden(page: &str, name: &str) -> String {
    let v = page
        .split(&format!("name=\"{name}\" value=\""))
        .nth(1)
        .and_then(|v| v.split('"').next())
        .unwrap_or_default();
    v.replace("&#38;", "&")
        .replace("&amp;", "&")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
}

/// `path` as the login page's `next` carries it.
fn next_of(path: &str) -> String {
    let enc: String = path
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("/login?next={enc}")
}

/// Every GET route of the console answers who has not logged in as
/// the table says: a public repository's pages and parts, the list of
/// them and search are read; a private repository's and one that is
/// not there are asked to log in alike (and come back after); every
/// other route asks to log in. None makes a session or a cookie.
#[test]
fn console_anon_every_get_route_is_decided() {
    let s = Server::start();
    s.add_repo("pub files visibility=public");
    s.add_repo("quietbox files");
    upload_text(&s, "pub", "hello.txt", "hello");
    upload_text(&s, "quietbox", "hello.txt", "hello");
    let (named, unnamed) = get_routes();
    assert_eq!(unnamed, 2, "the style's and the script's routes");
    let mut routes = named.clone();
    routes.sort();
    routes.dedup();
    let mut table: Vec<String> = ROUTES.iter().map(|r| r.0.to_string()).collect();
    table.sort();
    assert_eq!(routes, table, "every GET route of the console, decided");

    let c = anon();
    let path_of = |route: &str, repo: &str| {
        let p = route
            .replace("{repo}", repo)
            .replace("{*name}", "hello.txt")
            .replace("{id}", "1")
            .replace("{tab}", "storage");
        match route {
            "/r/{repo}/file" => format!("{p}?path=hello.txt"),
            _ => p,
        }
    };
    for (route, anon) in ROUTES {
        let repos: &[&str] = if route.contains("{repo}") {
            &["pub", "quietbox", "nosuchrepo"]
        } else {
            &["pub"]
        };
        let mut refused = Vec::new();
        for repo in repos {
            let path = path_of(route, repo);
            let r = c.get(format!("{}{path}", s.api)).send().unwrap();
            let (st, to, hx) = (
                r.status().as_u16(),
                header(&r, "location"),
                header(&r, "hx-redirect"),
            );
            if !matches!(anon, Free) {
                assert!(
                    r.headers().get("set-cookie").is_none(),
                    "{path}: a cookie for who has not logged in"
                );
            }
            match (anon, *repo) {
                (Free, _) | (Open, "pub") => assert_eq!(st, 200, "{path}: {to}"),
                (Moved(new), _) => {
                    assert_eq!((st, to.as_str()), (303, *new), "{path}");
                    assert!(ROUTES.contains(&(*new, Login)), "{new}");
                }
                (Login, _) => {
                    assert_eq!((st, to.as_str()), (303, "/login"), "{path}");
                }
                // Lane b (P10b).
                (NoSignin, _) => assert!((400..500).contains(&st), "{path}: {st}"),
                // P10b lane c.
                (Off, _) => assert_eq!(st, 403, "{path}: {to}"),
                (Open, _) => {
                    assert_eq!(st, 303, "{path}");
                    assert_eq!(to, next_of(&path), "{path}");
                    assert_eq!(hx, to, "{path}");
                    refused.push(to.replace(repo, "R"));
                }
            }
        }
        // A private repository and one that is not there: alike.
        if refused.len() == 2 {
            assert_eq!(refused[0], refused[1], "{route}");
        }
    }
    // A session that ended is no session: a public page is read, a
    // private one's asks to log in.
    let ended = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", "pkgpod_session=0123456789abcdef")
            .send()
            .unwrap()
    };
    assert_eq!(ended("/r/pub").status().as_u16(), 200);
    assert_eq!(
        header(&ended("/r/quietbox"), "location"),
        next_of("/r/quietbox")
    );
    // A part asks for its page back, as htmx says it, not for itself.
    let r = c
        .get(format!("{}/r/quietbox/tree?path=", s.api))
        .header("hx-request", "true")
        .header("hx-current-url", format!("{}/r/quietbox?tab=browse", s.api))
        .send()
        .unwrap();
    assert_eq!(header(&r, "hx-redirect"), next_of("/r/quietbox?tab=browse"));
    // Only a public repository's: a change is asked to log in.
    let r = c.post(format!("{}/c/r/pub/remove", s.api)).send().unwrap();
    assert_eq!(
        (r.status().as_u16(), header(&r, "location")),
        (303, "/login".into())
    );
}

/// Logging in from a page comes back to it; a `next` that leads
/// elsewhere is not followed.
#[test]
fn console_anon_log_in_comes_back() {
    let s = Server::start();
    s.add_repo("pub files visibility=public");
    s.add_user("ann", &[]);
    let c = anon();
    let page = c.get(format!("{}/r/pub", s.api)).send().unwrap();
    let page = page.text().unwrap();
    let href = "<a class=\"btn small guest-login\" href=\"/login?next=%2Fr%2Fpub\">Log in</a>";
    assert!(page.contains(href), "{page}");
    let login = |next: &str| {
        let r = c
            .get(format!("{}/login?next={next}", s.api))
            .send()
            .unwrap();
        let lc = header(&r, "set-cookie");
        let lc = lc
            .strip_prefix("pkgpod_login=")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let form = r.text().unwrap();
        let r = c
            .post(format!("{}/login", s.api))
            .header("cookie", format!("pkgpod_login={lc}"))
            .form(&[
                ("user", "ann"),
                ("password", "ann-password"),
                ("csrf", lc.as_str()),
                ("next", &hidden(&form, "next")),
            ])
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 303);
        header(&r, "location")
    };
    assert_eq!(login("%2Fr%2Fpub%3Ftab%3Dversions"), "/r/pub?tab=versions");
    for elsewhere in [
        "%2F%2Fexample.org%2F",
        "https%3A%2F%2Fexample.org%2F",
        "%2F%5Cexample.org",
    ] {
        assert_eq!(login(elsewhere), "/", "{elsewhere}");
    }
}

/// Without a public repository, the console asks who has not logged
/// in to log in, from its first page on.
#[test]
fn console_anon_without_a_public_repository_logs_in() {
    let s = Server::start();
    s.add_repo("quietbox files");
    s.add_repo("inner files visibility=internal");
    let c = anon();
    for p in [
        "/",
        "/repos",
        "/search",
        "/search?q=hello",
        "/search/rows?q=hello",
    ] {
        let r = c.get(format!("{}{p}", s.api)).send().unwrap();
        assert_eq!(
            (r.status().as_u16(), header(&r, "location")),
            (303, "/login".into()),
            "{p}"
        );
    }
    let r = c.get(format!("{}/r/inner", s.api)).send().unwrap();
    assert_eq!(header(&r, "location"), next_of("/r/inner"));
}

/// Who has not logged in reads public repositories in the console: the
/// list, a repository's page and its tabs, a package's page, how to
/// install and search, every link answering. No page names who made a
/// version, what a proxy or a mirror fetches from (though they show
/// it to readers), a private repository, or a group that reads one,
/// nor says a sync failed or a group's member fails, nor points to
/// Settings; none has a control that changes anything, and the only
/// way to a page that asks to log in is Log in. A server admin is
/// shown each of those (what the test looks for is there).
#[test]
fn console_anon_reads_public_repositories_and_nothing_more() {
    let s = Server::start();
    let dead = dead_port();
    s.add_repo("pub files visibility=public description=Shared-tools");
    s.add_repo("quietbox files");
    s.add_user("carol", &[("pub", "write"), ("quietbox", "write")]);
    for repo in ["pub", "quietbox"] {
        let put = send_as(
            Method::PUT,
            &s.url(&format!("/{repo}/tool/hello.txt")),
            Who::User("carol"),
            "hello",
        );
        assert!(put.status < 300, "{repo}: {put:?}");
    }
    s.pkgpod("label set pub stable");
    s.add_repo("opengrp files group members=pub visibility=public");
    // A group of a private repository is no more open than it.
    s.add_repo("mixgrp files group members=pub,quietbox");
    s.add_repo(&format!(
        "pxy files proxy upstream=http://127.0.0.1:{dead}/ visibility=public show_upstream=true"
    ));
    s.add_repo(&format!(
        "mir deb mirror source={} dists=noble visibility=public show_upstream=true",
        s.url("/nothing-upstream-here/")
    ));
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    // A group of a mirror whose sync failed and of the proxy.
    s.add_repo(&format!(
        "fmir files mirror source=http://127.0.0.1:{dead}/files/ visibility=public \
         show_upstream=true"
    ));
    assert!(s.cli(&["sync", "fmir", "--wait"]).is_err());
    s.add_repo("allgrp files group members=pub,fmir,pxy visibility=public");
    // The proxy's upstream fails once asked.
    let (st, _) = get(&s.url("/pxy/x.bin"), None);
    assert!(st >= 500, "{st}");
    let host = format!("127.0.0.1:{dead}");
    let secret = [
        "carol",
        "quietbox",
        "mixgrp",
        host.as_str(),
        "nothing-upstream-here",
    ];

    // What a server admin is shown: each of them.
    let boss = Console::admin(&s, "boss");
    let seen = [
        boss.text("/"),
        boss.text("/r/pxy"),
        boss.text("/r/mir"),
        boss.text("/r/allgrp/members"),
        boss.text("/search?q=hello"),
    ]
    .join("\n");
    let told = [
        "not answering",
        "Sync failed",
        "1 member failing",
        "Its last sync failed",
        "id=\"d-log\"",
        "Settings gives",
    ];
    for x in secret.iter().chain(&told) {
        assert!(seen.contains(x), "{x}: not shown to a server admin either");
    }

    // The crawl, from the start, the search and a package's page on.
    let c = anon();
    let mut seen = HashSet::new();
    let mut todo: Vec<(String, bool, String)> =
        ["/", "/search?q=hello", "/search?q=hello&in=files"]
            .iter()
            .map(|p| (p.to_string(), false, "the start".to_string()))
            .collect();
    let (mut bad, mut logins) = (Vec::new(), HashSet::new());
    while let Some((path, part, from)) = todo.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        assert!(seen.len() < 1000, "no end of pages");
        // Log in is the way out: its page is the login form.
        if path.starts_with("/login") {
            logins.insert(path);
            continue;
        }
        let mut r = c.get(format!("{}{path}", s.api));
        if part {
            r = r.header("hx-request", "true");
        }
        let r = r.send().unwrap();
        let st = r.status().as_u16();
        if r.headers().get("set-cookie").is_some() {
            bad.push(format!("{path}: sets a cookie"));
        }
        let to = header(&r, "location");
        let html = header(&r, "content-type").starts_with("text/html");
        let csp = header(&r, "content-security-policy");
        let body = r.text().unwrap_or_default();
        if !to.is_empty() {
            bad.push(format!("{path}: to {to}, linked from {from}"));
            continue;
        }
        if st != 200 {
            bad.push(format!("{path}: {st}, linked from {from}"));
            continue;
        }
        if !html {
            continue;
        }
        // As every page of the console: what its policy lets run.
        if !csp.contains("script-src 'self'")
            || body.contains(" style=")
            || body.contains("<script>")
        {
            bad.push(format!("{path}: outside its content policy"));
        }
        for x in secret {
            if body.contains(x) {
                bad.push(format!("{path}: names {x}"));
            }
        }
        for x in [
            "hx-post=",
            "\"/c/",
            "X-CSRF-Token",
            "type=\"checkbox\"",
            "data-drawer=\"d-upload\"",
            "Make a token",
            "Sync now",
            "aria-label=\"More actions\"",
            "class=\"bell\"",
            "me-menu",
            "class=\"band",
            "not answering",
            "Sync failed",
            "sync failed",
            "failing",
            "id=\"d-log\"",
            "r-log-open",
            "Settings gives",
            "in Settings",
        ] {
            if body.contains(x) {
                bad.push(format!("{path}: has {x}"));
            }
        }
        for (l, p) in page_links(&body) {
            todo.push((l, p, path.clone()));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(seen.len() > 25, "only {seen:?}");
    for p in [
        "/r/pub",
        "/r/pub/p/hello.txt",
        "/r/opengrp",
        "/r/pxy",
        "/r/mir",
        "/r/fmir",
        "/r/allgrp",
        "/r/allgrp/members",
        "/r/pub/use",
        "/r/pub/versions",
    ] {
        assert!(seen.contains(p), "{p}: not reached; {seen:?}");
    }
    assert!(
        logins.iter().all(|l| l.starts_with("/login?next=%2F")),
        "{logins:?}"
    );
    assert!(!seen.contains("/r/quietbox") && !seen.contains("/r/mixgrp"));

    // The pages say what a reader needs: the list of public ones, the
    // package, how to install without a token, search's rows.
    let text = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let home = text("/");
    for want in [
        "href=\"/r/pub\"",
        "href=\"/r/opengrp\"",
        "href=\"/r/pxy\"",
        "href=\"/r/mir\"",
    ] {
        assert!(home.contains(want), "{want}: {home}");
    }
    assert!(!home.contains("href=\"/mirrors\""), "{home}");
    let pkg = text("/r/pub/p/hello.txt");
    assert!(pkg.contains("<h1>hello.txt "), "{pkg}");
    let used = text("/r/pub/use");
    assert!(
        used.contains("no token needed") && !used.contains("token-fill"),
        "{used}"
    );
    let found = text("/search?q=hello");
    assert!(found.contains("href=\"/r/pub/p/hello.txt\""), "{found}");
    // Files inside packages are searched by who has logged in.
    let files = text("/search?q=hello&in=files");
    assert!(!files.contains("/search/contents"), "{files}");
}

/// Who has not logged in is told neither where an import came from nor,
/// whatever `show_upstream` says, where a proxy or a mirror fetches
/// from: not in the API's versions, lineage, status and repository, nor
/// on a host's page and in its `mirrors.json` (a mirror's host name
/// alone there, as to any reader); a reader who has logged in is told.
#[test]
fn console_anon_api_names_no_import_source_or_upstream() {
    let s = Server::start();
    let src = s.dir.path().join("import-src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("hello.txt"), "hello").unwrap();
    s.add_repo("pub files visibility=public");
    s.pkgpod(&format!("import pub {} --wait", src.display()));
    let (up, dead) = (dead_port(), dead_port());
    s.add_repo(&format!(
        "pxy files proxy upstream=http://127.0.0.1:{up}/ visibility=public show_upstream=true"
    ));
    s.add_repo(&format!(
        "fmir files mirror source=http://127.0.0.1:{dead}/files/ visibility=public \
         show_upstream=true"
    ));
    assert!(s.cli(&["sync", "fmir", "--wait"]).is_err());
    s.add_user("ann", &[]);
    let (up, dead) = (format!("127.0.0.1:{up}"), format!("127.0.0.1:{dead}"));
    let api = |p: &str| format!("{}/api/v1/repos/{p}", s.api);
    for (who, told) in [(Who::Anon, false), (Who::User("ann"), true)] {
        let ask = |url: &str| {
            let r = send_as(Method::GET, url, who, "");
            assert_eq!(r.status, 200, "{url}: {}", r.body);
            r.body
        };
        for url in [
            api("pub/versions"),
            api("pub/versions/2"),
            api("pub/lineage?version=2"),
            api("pub/status"),
        ] {
            let body = ask(&url);
            assert!(body.contains("imported 1 file(s)"), "{url}: {body}");
            assert_eq!(body.contains("import-src"), told, "{told}: {url}: {body}");
        }
        for (url, at) in [
            (api("pxy"), &up),
            (api("fmir"), &dead),
            (api("fmir/status"), &dead),
            (s.url("/"), &dead),
            (s.url("/"), &up),
            (s.url("/.well-known/pkgpod/mirrors.json"), &dead),
        ] {
            let body = ask(&url);
            assert_eq!(body.contains(at.as_str()), told, "{told}: {url}: {body}");
        }
        let json = ask(&s.url("/.well-known/pkgpod/mirrors.json"));
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let shown = match told {
            true => format!("http://{dead}/files/"),
            false => "127.0.0.1".to_string(),
        };
        assert_eq!(json[0]["upstream"], shown.as_str(), "{json}");
    }
}

/// A public repository's address sends a browser to the console's page
/// for it where the server says so (and its console address is set):
/// only a GET of its root asking for HTML, at its current version; its
/// files, its listings, a label's address, another tool's request and
/// a repository that is not public are answered as before. Its own
/// page otherwise, the default.
#[test]
fn console_anon_public_pages_go_where_the_server_says() {
    let s = Server::start();
    s.add_repo("pub files visibility=public");
    s.add_repo("inner files visibility=internal");
    s.add_user("ann", &[]);
    upload_text(&s, "pub", "tool/hello.txt", "hello");
    upload_text(&s, "inner", "tool/hello.txt", "hello");
    s.pkgpod("label set pub stable");
    let browser = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    let c = anon();
    let ask = |m: Method, path: &str, accept: &str| {
        let mut r = c.request(m, s.url(path)).header("accept", accept);
        if path.starts_with("/inner") {
            r = r.basic_auth("ann", Some("ann-password"));
        }
        r.send().unwrap()
    };
    let own = |why: &str| {
        let r = ask(Method::GET, "/pub/", browser);
        assert_eq!(r.status().as_u16(), 200, "{why}");
        let page = r.text().unwrap();
        assert!(
            page.contains("<html") && !page.contains("<script"),
            "{why}: {page}"
        );
    };
    own("by default");
    let shown = s.json(&["settings", "show"]);
    assert!(shown["public_pages"].is_null(), "{shown}");
    s.pkgpod("settings set --public-pages console");
    own("without console_url");
    // Set in the console, as the Addresses card sends it.
    let boss = Console::admin(&s, "boss");
    let r = boss
        .post("/c/settings/ci")
        .form(&[("console_url", s.api.as_str())])
        .send()
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let to = format!("{}/r/pub", s.api);
    let r = ask(Method::GET, "/pub/", browser);
    assert_eq!(r.status().as_u16(), 302);
    assert_eq!(header(&r, "location"), to);
    assert_eq!(header(&r, "vary"), "Accept");
    // Followed: the console's page, read without logging in.
    let page = c.get(&to).send().unwrap();
    assert_eq!(page.status().as_u16(), 200);
    assert!(page.text().unwrap().contains("guest-login"));
    // Anything else, as before.
    for (m, path, accept) in [
        (Method::GET, "/pub/", "*/*"),
        (Method::GET, "/pub/", "application/json"),
        (Method::GET, "/pub/", "application/json, text/html; q=0.01"),
        (Method::HEAD, "/pub/", browser),
        (Method::GET, "/pub/?sort=size", browser),
        (Method::GET, "/pub/tool/", browser),
        (Method::GET, "/pub/tool/hello.txt", browser),
        (Method::GET, "/pub/@stable/", browser),
        (Method::GET, "/inner/", browser),
    ] {
        let r = ask(m.clone(), path, accept);
        assert_eq!(r.status().as_u16(), 200, "{m} {path} {accept}");
    }
    assert!(header(&ask(Method::GET, "/pub/", "*/*"), "vary").contains("Accept"));
    // Back to its own page, from the console's form.
    let r = boss
        .post("/c/settings/ci")
        .form(&[("public_pages", "own")])
        .send()
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let shown = s.json(&["settings", "show"]);
    assert_eq!(shown["public_pages"], "own", "{shown}");
    assert_eq!(shown["console_url"], s.api.as_str(), "the other form's");
    own("set back");
    let card = boss.text("/admin/server/serving");
    assert!(
        card.contains("<option value=\"own\" selected>its own page here</option>"),
        "{card}"
    );
}
