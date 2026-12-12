// SPDX-License-Identifier: AGPL-3.0-only

//! The console's frame and home page: the top bar by role, the name
//! menu, the repository list with a sentence of each one's state, what
//! needs the viewer above it, and where to start on an empty server.

use crate::common::*;

/// The row of repository `name` on the home page: from its link to the
/// end of the row.
fn row<'a>(home: &'a str, name: &str) -> &'a str {
    let at = home
        .find(&format!("<a class=\"name\" href=\"/r/{name}\">"))
        .unwrap_or_else(|| panic!("no row {name}: {home}"));
    let rest = &home[at..];
    &rest[..rest.find("</tr>").unwrap()]
}

/// Each kind's row says its state in a sentence and counts what it
/// holds; a failed sync is also above the list, and the bell counts
/// it; a mirror without a description says what it copies and how
/// often, the host only to who may see its upstream.
#[test]
fn console_home_says_each_kind_in_a_sentence() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo_with(
        "web files",
        &["description=Builds of hello", "visibility=public"],
    );
    s.cli_upload_text("hello.txt", "hello", "web");
    s.add_repo_with(
        "mir deb mirror",
        &[
            "source=http://127.0.0.1:9/",
            "dists=stable",
            "schedule=0 */6 * * *",
        ],
    );
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    s.add_repo(&format!("px files proxy upstream={dead}"));
    s.add_repo("all files group members=web,px");
    s.add_user("ann", &[("*", "read")]);
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");

    let web = row(&home, "web");
    for want in [
        "<span class=\"sub\">Builds of hello</span>",
        "<span class=\"fmt fmt-files\">",
        "<span class=\"kind\">Hosted</span>",
        "<span class=\"state ok\">Updated ",
        " by ",
        "data-contents>1 file</td>",
    ] {
        assert!(web.contains(want), "{want}: {web}");
    }
    let mir = row(&home, "mir");
    for want in [
        "<span class=\"sub\" title=\"0 */6 * * *\">Copy of 127.0.0.1, every 6 hours: 00, 06, 12, 18</span>",
        "<span class=\"kind\">Mirror</span>",
        "data-sync=\"mir\"><span class=\"state bad\">Sync failed ",
        "</span> <a href=\"/jobs/",
        "\">See why</a>",
    ] {
        assert!(mir.contains(want), "{want}: {mir}");
    }
    let px = row(&home, "px");
    for want in [
        "<span class=\"kind\">Proxy</span>",
        "<span class=\"state\">Not used yet</span>",
        "data-contents>nothing kept</td>",
    ] {
        assert!(px.contains(want), "{want}: {px}");
    }
    let all = row(&home, "all");
    for want in [
        "<span class=\"kind\">Group</span>",
        "<span class=\"state\">Reads web, then px</span>",
        "data-contents>2 members</td>",
    ] {
        assert!(all.contains(want), "{want}: {all}");
    }
    // What needs the viewer: above the list, and counted by the bell.
    let strip = &home[home.find("id=\"attention\"").expect("no list")..];
    let strip = &strip[..strip.find("</section>").unwrap()];
    assert!(strip.contains("<b>mir</b> sync failed"), "{strip}");
    assert!(strip.contains(">See why</a>"), "{strip}");
    assert!(
        home.contains("<a class=\"bell\" href=\"/#attention\""),
        "{home}"
    );
    // The sentences the page follows say the same.
    let syncs = boss.text("/c/repos/syncs");
    assert!(syncs.contains("\"text\":\"Sync failed "), "{syncs}");
    // Who made a version is told to who logged in, not to anyone.
    let anon = get(&format!("{}/api/v1/repos/web", s.api), None);
    assert_eq!(anon.0, 200, "{}", anon.1);
    assert!(anon.1.contains("\"updated_by\":\"\""), "{}", anon.1);

    // A reader: the same states; not where the mirror copies from.
    let ann = Console::login(&s, "ann", "ann-password");
    let home = ann.text("/");
    let mir = row(&home, "mir");
    assert!(
        mir.contains(
            "<span class=\"sub\" title=\"0 */6 * * *\">Mirror, every 6 hours: 00, 06, 12, 18</span>"
        ),
        "{mir}"
    );
    assert!(
        !home.contains("127.0.0.1:9/") && !home.contains("Copy of"),
        "{home}"
    );
}

/// Home counts what the repository's own page counts: packages by name
/// (two versions of one are 1 package), a files repository's files.
#[test]
fn console_home_counts_packages_by_name() {
    if !pkgpod_deb::testutil::have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.add_repo("alp deb sign=false");
    s.pkgpod("op alp dist-set name=noble -y");
    for v in ["1.0", "1.1"] {
        let deb = pkgpod_deb::testutil::build_deb(s.dir.path(), "hello", v, "all", "gzip", "");
        s.pkgpod(&format!("upload alp {} -s dists=noble", deb.display()));
    }
    s.add_repo("web files");
    s.cli_upload_text("a.txt", "hello", "web");
    s.cli_upload_text("b.txt", "hello", "web");
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    let alp = row(&home, "alp");
    assert!(alp.contains("data-contents>1 package</td>"), "{alp}");
    let web = row(&home, "web");
    assert!(web.contains("data-contents>2 files</td>"), "{web}");
    let page = boss.text("/r/alp");
    assert!(page.contains("\">1 package, "), "{page}");
}

/// An empty server: a server admin is offered four ways to start; a
/// user is told nothing is shared yet. The top bar by role (People and
/// Server to server admins only), the name menu with the source.
#[test]
fn console_home_first_run_and_the_frame_by_role() {
    let s = Server::start();
    s.add_user("ann", &[]);
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    for p in ["hosted", "mirror", "proxy", "team"] {
        let href = format!("<a class=\"card\" href=\"/new?preset={p}\">");
        assert!(home.contains(&href), "{href}: {home}");
        let r = boss.get(&format!("/new?preset={p}")).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
    }
    for want in [
        "<a href=\"/people\">People</a>",
        "<a href=\"/admin/server\">Server</a>",
        "<a href=\"/activity\">Activity</a>",
    ] {
        assert!(home.contains(want), "{want}: {home}");
    }
    // Lane b (P10c): of what needs a server admin, only the server
    // admins with a password alone.
    let strip = &home[home.find("id=\"attention\"").expect("no list")..];
    let strip = &strip[..strip.find("</section>").unwrap()];
    assert_eq!(strip.matches("<li>").count(), 1, "{strip}");
    assert!(
        strip.contains("<b>admin and boss</b> are server admins who sign in with a password alone"),
        "{strip}"
    );
    assert!(home.contains("<span>1</span></a>"), "{home}");

    let ann = Console::login(&s, "ann", "ann-password");
    let home = ann.text("/");
    assert!(home.contains("Nothing is shared with you yet."), "{home}");
    for not in ["class=\"cards\"", "/new", "/admin/"] {
        assert!(!home.contains(not), "{not}: {home}");
    }
    for want in [
        "<a href=\"/\" aria-current=\"page\">Repositories</a>",
        "<a href=\"/activity\">Activity</a>",
        "<a href=\"/people\">My teams</a>",
    ] {
        assert!(home.contains(want), "{want}: {home}");
    }
    // The name menu: the account, the tokens, the theme, logging out,
    // the version and the source.
    let menu = &home[home
        .find("<div class=\"pop\" id=\"me-menu\" hidden>")
        .expect("no menu")..];
    let menu = &menu[..menu.find("</header>").unwrap()];
    let source = format!("<a href=\"{}\">source</a>", env!("CARGO_PKG_REPOSITORY"));
    for want in [
        "<a href=\"/account\">My account</a>",
        "<a href=\"/account#tokens\">My tokens</a>",
        "class=\"item theme-switch\"",
        "hx-post=\"/logout\"",
        &source,
    ] {
        assert!(menu.contains(want), "{want}: {menu}");
    }
}
