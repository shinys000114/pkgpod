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

/// Lane s (P12b): Leave from a page shown before the group's members
/// changed (one added that the leaver reads but does not administer;
/// the repository taken out already) says to reload the page, as a
/// change of the members does, not that it is not allowed; nothing is
/// changed. One who may not read the group is refused as before.
#[test]
fn console_member_leave_from_a_stale_page_says_reload() {
    let s = Server::start();
    s.add_repo("team files");
    s.add_repo("theirs files");
    s.add_repo("all files group members=team");
    s.add_user(
        "mine",
        &[("team", "admin"), ("theirs", "read"), ("all", "read")],
    );
    s.add_user("blind", &[("team", "admin")]);
    let members = || s.json(&["repo", "show", "all"])["settings"]["members"].clone();
    let mine = Console::login(&s, "mine", "mine-password");
    let intro = mine.text("/r/team/intro");
    assert!(intro.contains("\"expect\": \"team\""), "{intro}");
    s.pkgpod("repo set all members=team,theirs");
    let reload = "members changed since this page was shown: reload it, then leave.";
    let said = mine.send("/c/r/team/leave", &[("group", "all"), ("expect", "team")]);
    assert!(said.contains(reload), "{said}");
    assert_eq!(members(), serde_json::json!(["team", "theirs"]));
    let intro = mine.text("/r/team/intro");
    assert!(intro.contains("\"expect\": \"team,theirs\""), "{intro}");
    let said = mine.send(
        "/c/r/team/leave",
        &[("group", "all"), ("expect", "team,theirs")],
    );
    assert!(said.contains("Left all"), "{said}");
    assert_eq!(members(), serde_json::json!(["theirs"]));
    let said = mine.send(
        "/c/r/team/leave",
        &[("group", "all"), ("expect", "team,theirs")],
    );
    assert!(said.contains(reload), "{said}");
    // One who may not read the group is told nothing of it.
    let blind = Console::login(&s, "blind", "blind-password");
    let said = blind.send("/c/r/team/leave", &[("group", "all"), ("expect", "team")]);
    assert!(said.contains("no repository all"), "{said}");
    assert_eq!(members(), serde_json::json!(["theirs"]));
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

/// The server settings the Server tabs add are saved in place by server
/// admins: an item of upstream_allow said in words, one the server's
/// check refuses refused in its words; the disk settings; a storage's
/// read cache; the requests at once.
#[test]
fn console_server_settings_added() {
    let s = Server::start_without_allow();
    let boss = Console::admin(&s, "boss");
    let set = || s.json(&["settings", "show"]);
    let page = boss.text("/admin/server/outbound");
    assert!(
        page.contains("aria-current=\"page\">Outbound</a>"),
        "{page}"
    );
    assert!(
        page.contains("Nothing listed: only public addresses"),
        "{page}"
    );
    let said = boss.send(
        "/c/server/allow",
        &[("op", "add"), ("item", "10.20.0.0/16")],
    );
    assert!(
        said.contains(
            "<code>10.20.0.0/16</code><span class=\"kind\">a network, 65,536 addresses</span>"
        ),
        "{said}"
    );
    let said = boss.send(
        "/c/server/allow",
        &[("op", "add"), ("item", "*.acme.example")],
    );
    assert!(said.contains("every name under acme.example"), "{said}");
    let said = boss.send(
        "/c/server/allow",
        &[("op", "add"), ("item", "10.20.0.1/16")],
    );
    assert!(
        said.contains("in upstream_allow: the address has bits set past the prefix"),
        "{said}"
    );
    assert_eq!(
        set()["upstream_allow"],
        serde_json::json!(["*.acme.example", "10.20.0.0/16"])
    );
    let said = boss.send(
        "/c/server/allow",
        &[("op", "remove"), ("item", "10.20.0.0/16")],
    );
    assert!(!said.contains("<code>10.20.0.0/16</code>"), "{said}");
    let said = boss.send(
        "/c/server/proxy",
        &[("egress_proxy", "ftp://proxy.example.invalid/")],
    );
    assert!(said.contains("egress_proxy:"), "{said}");
    assert_eq!(set()["egress_proxy"], serde_json::Value::Null);

    let page = boss.text("/admin/server/storage");
    assert!(page.contains("name=\"disk_warn_percent\""), "{page}");
    assert!(
        page.contains("No storage is read through a cache."),
        "{page}"
    );
    let disk = [
        ("disk_warn_percent", "80"),
        ("disk_refuse_percent", "90"),
        ("scrub_days", "60"),
        ("quota_default_mib", "512"),
    ];
    let said = boss.send("/c/server/disk", &disk);
    assert!(said.contains("value=\"512\""), "{said}");
    let v = set();
    for (k, n) in disk {
        assert_eq!(v[k].as_i64(), n.parse().ok(), "{k}: {v}");
    }
    let said = boss.send(
        "/c/server/disk",
        &[
            ("disk_warn_percent", "101"),
            ("disk_refuse_percent", "90"),
            ("scrub_days", "60"),
            ("quota_default_mib", "0"),
        ],
    );
    assert!(said.contains("disk_warn_percent: 0 (off) to 100"), "{said}");
    let dir = s.dir.path().join("rcache");
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.display().to_string();
    let said = boss.send(
        "/c/server/cache",
        &[
            ("op", "add"),
            ("storage", "main"),
            ("dir", &d),
            ("gib", "2"),
        ],
    );
    assert!(said.contains(&format!("<code>main → {d}</code>")), "{said}");
    assert_eq!(
        set()["storage_cache"],
        serde_json::json!([format!("main={d}:2")])
    );
    let item = format!("main={d}:2");
    let said = boss.send("/c/server/cache", &[("op", "remove"), ("item", &item)]);
    assert!(
        said.contains("No storage is read through a cache."),
        "{said}"
    );
    let said = boss.send("/c/server/requests", &[("max_requests", "64")]);
    assert!(said.contains("value=\"64\""), "{said}");
    assert_eq!(set()["max_requests"], 64);
    // Not a server admin's: refused, nothing shown.
    s.add_user("lead", &[("*", "admin")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let said = lead.send("/c/server/requests", &[("max_requests", "1")]);
    assert!(
        said.contains("class=\"error\"") && !said.contains("value=\"64\""),
        "{said}"
    );
}

/// A key's rotation is started, listed and ended now from Signing
/// keys, as `pkgpod key rotate` and its --end do: the next key takes
/// its place.
#[test]
fn console_key_rotation_ended_now() {
    let s = Server::start();
    for k in ["k1", "k2", "k3"] {
        s.cli(&["key", "generate", k, &format!("{k} <{k}@example.invalid>")])
            .unwrap();
    }
    s.pkgpod("key default k1");
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/admin/server/keys");
    assert!(page.contains("No key is being rotated."), "{page}");
    assert!(page.contains("hx-post=\"/c/keys/rotate\""), "{page}");
    let said = boss.send(
        "/c/keys/rotate",
        &[("name", "k1"), ("to", "k2"), ("days", "30")],
    );
    assert!(said.is_empty(), "{said}");
    let page = boss.text("/admin/server/keys");
    assert!(
        page.contains("<td><b>k1</b></td><td><b>k2</b></td>"),
        "{page}"
    );
    assert!(
        page.contains("in 29 days") || page.contains("in 30 days"),
        "{page}"
    );
    let said = boss.send("/c/keys/k1/rotate/end", &[]);
    assert!(said.is_empty(), "{said}");
    let keys = s.json(&["key", "list"]);
    let default = keys
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["default"] == true)
        .unwrap();
    assert_eq!(default["name"], "k2", "{keys}");
    assert!(
        boss.text("/admin/server/keys")
            .contains("No key is being rotated.")
    );
    // The API and the CLI: none to end, then one ended.
    let said = boss.send("/c/keys/k2/rotate/end", &[]);
    assert!(said.contains("key k2 is not being rotated"), "{said}");
    s.pkgpod("key rotate k2 --to k3");
    let out = s.cli(&["key", "rotate", "k2", "--end"]).unwrap();
    assert!(
        out.contains("key k3 signs alone in the place of k2"),
        "{out}"
    );
}

/// Server admins' home lists what setting the server up leaves, until
/// it is hidden; Health still does. The first admin's password file is
/// deleted from it: only the server's own.
#[test]
fn console_setup_checklist() {
    let s = Server::start();
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    assert!(home.contains("hx-get=\"/admin/checklist\""), "{home}");
    let list = boss.text("/admin/checklist");
    for want in [
        "Finish setting up this server",
        "Public address",
        "Not yet: no backup directory is set",
        "Two-step sign-in for server admins",
        "admin-password",
        "Delete it",
    ] {
        assert!(list.contains(want), "{want}: {list}");
    }
    s.add_user("rd", &[("*", "read")]);
    let rd = Console::login(&s, "rd", "rd-password");
    assert!(!rd.text("/").contains("/admin/checklist"));
    assert_eq!(rd.text("/admin/checklist"), "");
    assert_eq!(boss.send("/c/checklist/hide", &[]), "");
    assert_eq!(boss.text("/admin/checklist"), "");
    let health = boss.text("/admin/server");
    assert!(health.contains("Finish setting up this server"), "{health}");
    assert!(!health.contains("/c/checklist/hide"), "{health}");
    // Something done changes what is left: shown again.
    boss.send(
        "/c/settings/ci",
        &[("console_url", "http://pkg.example.org/")],
    );
    assert!(
        boss.text("/admin/checklist")
            .contains("Done: http://pkg.example.org")
    );
    let file = s.dir.path().join("data/admin-password");
    assert!(file.exists());
    let delete = || {
        let r = boss
            .post("/c/checklist/admin-file/delete")
            .form(&[("at", "health")])
            .send()
            .unwrap();
        let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
        (toast, r.text().unwrap())
    };
    let (toast, said) = delete();
    assert!(said.contains("password file is gone."), "{said}");
    assert!(
        toast.contains("Deleted ") && toast.contains("admin-password"),
        "{toast}"
    );
    assert!(!file.exists());
    // Lane s (P12b): from a page shown before (another admin's first):
    // already gone, said so, and no second deletion audited.
    let (toast, said) = delete();
    assert!(said.contains("password file is gone."), "{said}");
    assert!(toast.contains("It was already gone."), "{toast}");
    let v = s.json(&["audit", "--all"]);
    let rows = v["rows"].as_array().unwrap();
    let deleted = rows
        .iter()
        .filter(|r| r["action"] == "admin password file delete")
        .count();
    assert_eq!(deleted, 1, "{v}");
}

/// An empty hosted repository's page shows who may upload to it three
/// steps, a token that may only upload there made in place; gone once
/// it holds a package. An empty proxy's Cache tab says how to fill it.
#[test]
fn console_empty_repository_steps() {
    let s = Server::start();
    let dead = dead_port();
    s.add_repo("fresh files");
    s.add_repo(&format!(
        "pp pypi proxy upstream=http://127.0.0.1:{dead}/simple/ visibility=public"
    ));
    s.add_user("wr", &[("fresh", "write")]);
    s.add_user("rd", &[("fresh", "read")]);
    let wr = Console::login(&s, "wr", "wr-password");
    let intro = wr.text("/r/fresh/intro");
    for want in [
        "Get fresh going",
        "Connect a machine",
        "hx-post=\"/c/r/fresh/start-token\"",
        "hx-post=\"/c/r/fresh/upload\"",
        "class=\"dropzone\"",
    ] {
        assert!(intro.contains(want), "{want}: {intro}");
    }
    let rd = Console::login(&s, "rd", "rd-password");
    assert!(!rd.text("/r/fresh/intro").contains("Get fresh going"));
    let said = rd.send("/c/r/fresh/start-token", &[]);
    assert!(said.contains("class=\"error\""), "{said}");
    let said = wr.send("/c/r/fresh/start-token", &[]);
    assert!(
        said.contains("Shown once.") && said.contains("pkgpod_"),
        "{said}"
    );
    let tokens = s.json(&["token", "list", "--all"]);
    let t = tokens
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["user"] == "wr")
        .unwrap_or_else(|| panic!("{tokens}"));
    assert_eq!(t["repos"], serde_json::json!(["fresh"]), "{t}");
    assert_eq!(t["role"], "write", "{t}");
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hello.txt"), "hello").unwrap();
    s.cli(&["upload", "fresh", dir.join("hello.txt").to_str().unwrap()])
        .unwrap();
    assert!(!wr.text("/r/fresh/intro").contains("Get fresh going"));
    let empty = rd.text("/r/pp/empty");
    assert!(
        empty.contains("Nothing cached yet: ask for a package through it once."),
        "{empty}"
    );
    assert!(empty.contains("pip install --index-url"), "{empty}");
    let cache = rd.text("/r/pp/cache");
    assert!(cache.contains("hx-get=\"/r/pp/empty\""), "{cache}");
}

/// A proxy's package nobody asked for yet: its writers fetch it from
/// the upstream now, told when it is not there either; its readers are
/// given the command that asks for it once.
#[test]
fn console_proxy_package_not_fetched_yet() {
    let s = Server::start();
    let file = b"hello sdist".to_vec();
    let sha = pkgpod_deb::hash::hash_bytes(&file).sha256;
    let page = serde_json::json!({
        "meta": {"api-version": "1.0"}, "name": "hello",
        "files": [{"filename": "hello-1.0.0.tar.gz",
                   "url": "../../files/hello-1.0.0.tar.gz",
                   "hashes": {"sha256": sha}}],
    })
    .to_string()
    .into_bytes();
    let port = stub_upstream_on(vec![
        ("/simple/hello/".into(), page),
        ("/files/hello-1.0.0.tar.gz".into(), file),
    ]);
    s.add_repo_with(
        &format!("pp pypi proxy upstream=http://127.0.0.1:{port}/simple/"),
        &["metadata_minutes=0"],
    );
    s.add_user("wr", &[("pp", "write")]);
    s.add_user("rd", &[("pp", "read")]);
    let rd = Console::login(&s, "rd", "rd-password");
    let miss = rd.text("/r/pp/p/hello");
    assert!(miss.contains("Not in the cache yet"), "{miss}");
    assert!(
        miss.contains("Ask for it through your client once:"),
        "{miss}"
    );
    assert!(miss.contains("pip install --index-url"), "{miss}");
    assert!(miss.contains(" hello</span>"), "{miss}");
    assert!(!miss.contains("Fetch from upstream now"), "{miss}");
    assert!(miss.contains("In pp, a proxy</p>"), "{miss}");
    let said = rd.send("/c/r/pp/fetch", &[("name", "hello")]);
    assert!(said.contains("class=\"error\""), "{said}");
    let wr = Console::login(&s, "wr", "wr-password");
    let miss = wr.text("/r/pp/p/hello");
    assert!(miss.contains("Fetch from upstream now"), "{miss}");
    assert!(miss.contains("In pp, a proxy of 127.0.0.1</p>"), "{miss}");
    let r = wr
        .post("/c/r/pp/fetch")
        .form(&[("name", "nothere")])
        .send()
        .unwrap();
    let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(
        toast.contains("The upstream has no nothere either"),
        "{toast}"
    );
    let r = wr
        .post("/c/r/pp/fetch")
        .form(&[("name", "hello")])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-refresh"], "true");
    let page = wr.text("/r/pp/p/hello");
    assert!(!page.contains("Not in the cache yet"), "{page}");
    assert!(page.contains("1.0.0"), "{page}");
}
