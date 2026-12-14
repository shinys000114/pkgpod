// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): a package's scripts and two versions compared.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::have;

use crate::common::*;

/// A `.deb` of `name` `version` holding `files` (paths under /usr)
/// with maintainer scripts `scripts` (name, text), built by dpkg-deb.
fn deb_with_scripts(
    dir: &Path,
    name: &str,
    version: &str,
    files: &[&str],
    scripts: &[(&str, &str)],
) -> PathBuf {
    let root = dir.join(format!("root-{name}-{version}"));
    std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
    std::fs::write(
        root.join("DEBIAN/control"),
        format!(
            "Package: {name}\nVersion: {version}\nArchitecture: all\n\
             Maintainer: Test <test@example.invalid>\nDescription: test package {name}\n"
        ),
    )
    .unwrap();
    for (s, text) in scripts {
        let p = root.join("DEBIAN").join(s);
        std::fs::write(&p, text).unwrap();
        let mode = if *s == "triggers" { 0o644 } else { 0o755 };
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, mode);
        std::fs::set_permissions(&p, perm).unwrap();
    }
    for f in files {
        let p = root.join("usr").join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, format!("{name} {version}\n")).unwrap();
    }
    let out = dir.join(format!("{name}_{version}_all.deb"));
    let st = Command::new("dpkg-deb")
        .args(["--root-owner-group", "-Zgzip", "--build"])
        .arg(&root)
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    out
}

/// A deb package's Scripts tab reads its maintainer scripts from the
/// stored package, and Compare sets two versions side by side: files
/// added and removed, the size, each changed script as a unified diff
/// with its signs as text. A quarantined version's scripts are not
/// shown; a guest of a repository that is not public logs in first.
#[test]
fn console_package_scripts_and_compare() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.add_repo("web deb sign=false");
    s.pkgpod("op web dist-set name=noble -y");
    let one = deb_with_scripts(
        s.dir.path(),
        "hello",
        "1.0",
        &["share/hello/old", "share/hello/both"],
        &[
            ("preinst", "#!/bin/sh\nset -e\nexit 0\n"),
            ("postinst", "#!/bin/sh\nset -e\necho hello 1.0\nexit 0\n"),
        ],
    );
    let two = deb_with_scripts(
        s.dir.path(),
        "hello",
        "1.1",
        &["share/hello/new", "share/hello/both"],
        &[
            ("preinst", "#!/bin/sh\nset -e\nexit 0\n"),
            ("postinst", "#!/bin/sh\nset -e\necho hello 1.1\nexit 0\n"),
        ],
    );
    for d in [&one, &two] {
        s.pkgpod(&format!("upload web {} -s dists=noble", d.display()));
    }
    let c = Console::admin(&s, "boss");
    let page = c.text("/r/web/p/hello");
    assert!(
        page.contains("hx-get=\"/r/web/scripts?name=hello&amp;v=1.1\""),
        "{page}"
    );
    assert!(page.contains("aria-controls=\"pp-compare\""), "{page}");
    let tab = c.text("/r/web/scripts?name=hello&v=1.1");
    assert!(tab.contains("<b>postinst</b>"), "{tab}");
    assert!(tab.contains("after unpacking · 4 lines"), "{tab}");
    assert!(tab.contains("echo hello 1.1"), "{tab}");
    assert!(
        tab.contains("No prerm, postrm, config or triggers"),
        "{tab}"
    );
    let cmp = c.text("/r/web/compare?name=hello&v=1.1&with=1.0");
    assert!(cmp.contains("+ 1 file added"), "{cmp}");
    assert!(cmp.contains("<code>/usr/share/hello/new</code>"), "{cmp}");
    assert!(cmp.contains("<code>/usr/share/hello/old</code>"), "{cmp}");
    assert!(!cmp.contains("hello/both</code>"), "{cmp}");
    assert!(
        cmp.contains("<span class=\"h\">@@ -1,4 +1,4 @@</span>"),
        "{cmp}"
    );
    assert!(
        cmp.contains("<span class=\"d\"><span class=\"sg\">-</span>echo hello 1.0</span>"),
        "{cmp}"
    );
    assert!(
        cmp.contains("<span class=\"a\"><span class=\"sg\">+</span>echo hello 1.1</span>"),
        "{cmp}"
    );
    assert!(cmp.contains("preinst is the same in both."), "{cmp}");
    let none = c.text("/r/web/compare?name=hello&v=1.1");
    assert!(none.contains("Pick another version"), "{none}");
    // Quarantined: not read for anyone.
    s.pkgpod("state set web hello@1.0 quarantined --reason bad");
    let tab = c.text("/r/web/scripts?name=hello&v=1.0");
    assert!(tab.contains("Not shown:"), "{tab}");
    assert!(!tab.contains("echo hello"), "{tab}");
    let cmp = c.text("/r/web/compare?name=hello&v=1.1&with=1.0");
    assert!(cmp.contains("Scripts not compared:"), "{cmp}");
    assert!(!cmp.contains("echo hello"), "{cmp}");
    // A guest of a repository that is not public: log in first.
    let r = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{}/r/web/scripts?name=hello&v=1.1", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303, "{:?}", r.headers());
}

/// A group's Members tab adds, takes out and offers members in place:
/// a repository of another format offered dimmed with why, a proxy
/// refused before a hosted member with the way to add it last.
#[test]
fn console_group_members_added_and_taken_out() {
    let s = Server::start();
    let dead = dead_port();
    s.add_repo("team pypi");
    s.add_repo(&format!(
        "px pypi proxy upstream=http://127.0.0.1:{dead}/simple/"
    ));
    s.add_repo("other files");
    s.add_repo("all pypi group members=team");
    let boss = Console::admin(&s, "boss");
    let m = boss.text("/r/all/members");
    assert!(
        m.contains("<button class=\"item\" type=\"submit\" name=\"name\" value=\"px\""),
        "{m}"
    );
    assert!(m.contains("a group reads one format, and all reads"), "{m}");
    assert!(m.contains("disabled role=\"listitem\">other"), "{m}");
    let found = boss.text("/r/all/members/pick?q=ot");
    assert!(found.contains(">other <small>"), "{found}");
    assert!(!found.contains("value=\"px\""), "{found}");
    let add = |at: &str, expect: &str| {
        boss.send(
            "/c/r/all/members",
            &[
                ("op", "add"),
                ("name", "px"),
                ("at", at),
                ("expect", expect),
            ],
        )
    };
    let said = add("first", "team");
    assert!(
        said.contains("Not added. Your own packages come first"),
        "{said}"
    );
    assert!(said.contains("Add it last instead"), "{said}");
    let members = |s: &Server| s.json(&["repo", "show", "all"])["settings"]["members"].clone();
    assert_eq!(members(&s), serde_json::json!(["team"]));
    let said = add("last", "team");
    assert!(
        said.contains("<a class=\"name\" href=\"/r/px\">px</a>"),
        "{said}"
    );
    assert_eq!(members(&s), serde_json::json!(["team", "px"]));
    let said = boss.send(
        "/c/r/all/members",
        &[("op", "remove"), ("name", "px"), ("expect", "team,px")],
    );
    assert!(said.contains("<div id=\"members\">"), "{said}");
    assert_eq!(members(&s), serde_json::json!(["team"]));
}

/// A member repository's page names the groups that read it; its admin
/// who does not administer a group may leave it (a writer of it may
/// not); a group's admin is sent to its Members tab.
#[test]
fn console_member_leaves_a_group() {
    let s = Server::start();
    s.add_repo("team files");
    s.add_repo("theirs files");
    s.add_repo("all files group members=team,theirs");
    s.add_user("mine", &[("team", "admin"), ("all", "read")]);
    s.add_user("wr", &[("team", "write"), ("all", "read")]);
    let members = || s.json(&["repo", "show", "all"])["settings"]["members"].clone();
    let wr = Console::login(&s, "wr", "wr-password");
    let intro = wr.text("/r/team/intro");
    assert!(intro.contains("In groups:"), "{intro}");
    assert!(!intro.contains("Leave all"), "{intro}");
    let said = wr.send("/c/r/team/leave", &[("group", "all"), ("expect", "team")]);
    assert!(said.contains("class=\"error\""), "{said}");
    assert_eq!(members(), serde_json::json!(["team", "theirs"]));
    let mine = Console::login(&s, "mine", "mine-password");
    let intro = mine.text("/r/team/intro");
    assert!(intro.contains("(read first)"), "{intro}");
    assert!(intro.contains("Leave all…"), "{intro}");
    assert!(intro.contains("\"expect\": \"team\""), "{intro}");
    let said = mine.send("/c/r/team/leave", &[("group", "all"), ("expect", "team")]);
    assert!(said.contains("Left all"), "{said}");
    assert_eq!(members(), serde_json::json!(["theirs"]));
    let boss = Console::admin(&s, "boss");
    let intro = boss.text("/r/theirs/intro");
    assert!(intro.contains("You manage all"), "{intro}");
}

/// A proxy's Upstream settings say whether its address is trusted; a
/// server admin trusts it or takes the trust back at once, a
/// repository's admin only sees it, and is refused.
#[test]
fn console_upstream_trust_switch() {
    let s = Server::start_without_allow();
    let dead = dead_port();
    s.add_repo(&format!("px files proxy upstream=http://127.0.0.1:{dead}/"));
    s.add_user("pa", &[("px", "admin")]);
    let trusted = || s.json(&["repo", "show", "px"])["address_trusted"].clone();
    let boss = Console::admin(&s, "boss");
    let set = boss.text("/r/px/settings");
    assert!(set.contains("Address trusted by a server admin"), "{set}");
    assert!(set.contains("hx-post=\"/c/r/px/trust\""), "{set}");
    let said = boss.send("/c/r/px/trust", &[]);
    assert!(
        said.contains("Not trusted: a private or local address"),
        "{said}"
    );
    assert_eq!(trusted(), false);
    let pa = Console::login(&s, "pa", "pa-password");
    let set = pa.text("/r/px/settings");
    assert!(
        set.contains("Only server admins trust an address: ask one."),
        "{set}"
    );
    assert!(!set.contains("hx-post=\"/c/r/px/trust\""), "{set}");
    let said = pa.send("/c/r/px/trust", &[("trust", "on")]);
    assert!(said.contains("for server admins"), "{said}");
    assert_eq!(trusted(), false);
    let said = boss.send("/c/r/px/trust", &[("trust", "on")]);
    assert!(said.contains("Address trusted by a server admin"), "{said}");
    assert_eq!(trusted(), true);
    // A repository admin's save keeps it.
    let said = pa.send(
        "/c/r/px/settings",
        &[("_sparse", "1"), ("description", "x")],
    );
    assert!(said.contains("Saved."), "{said}");
    assert_eq!(trusted(), true);
}
