// SPDX-License-Identifier: AGPL-3.0-only

//! The console's new-repository flow (lane n): the four questions,
//! their presets, each kind made from them, a format's team set of
//! three (all or none).

use serde_json::{Value, json};

use crate::common::*;

/// Whether the input `name`=`value` of `page` is checked.
fn checked(page: &str, name: &str, value: &str) -> bool {
    let at = page
        .find(&format!("name=\"{name}\" value=\"{value}\""))
        .unwrap_or_else(|| panic!("no {name}={value}: {page}"));
    let rest = &page[at..];
    rest[..rest.find('>').unwrap()].contains(" checked")
}

/// What making a repository from `form` (as htmx posts it) answered:
/// where it goes, what the next page is to say, the body.
fn make(c: &Console, form: &[(&str, &str)]) -> (Option<String>, String, String) {
    let r = c.post("/c/repos").form(form).send().unwrap();
    let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
    let (to, said) = (h("hx-redirect"), h("hx-trigger").unwrap_or_default());
    (to, said, r.text().unwrap())
}

/// Repository `name`'s settings.
fn settings(s: &Server, name: &str) -> Value {
    let r = s.json(&["repo", "show", name]);
    r.get("settings").cloned().unwrap_or(r)
}

/// The new-repository page is an admin's; each preset of the home
/// page's first-run cards answers its questions.
#[test]
fn console_new_page_is_an_admins_and_presets_answer_it() {
    let s = Server::start();
    s.add_repo("web files");
    s.add_user("rd", &[("*", "read")]);
    let boss = Console::admin(&s, "boss");
    let rd = Console::login(&s, "rd", "rd-password");
    let r = boss.get("/new").send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let page = r.text().unwrap();
    for want in [
        "What will it hold?",
        "Where do the packages come from?",
        "Which upstream?",
        "Name and who may read it",
        "Set now; cannot change later.",
        "More formats…",
        "<span class=\"kind\" id=\"new-why\" hidden>Answer the questions above first.</span>",
        "Everything else (signing, cleanup, access) has a sensible default and lives in Settings.",
        "<input type=\"hidden\" name=\"csrf\" value=\"",
        "method=\"post\" action=\"/c/repos\"",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    // No preset: nothing answered but who reads it.
    assert!(
        !page.contains("name=\"kind\" value=\"hosted\" checked"),
        "{page}"
    );
    assert!(checked(&page, "visibility", "internal"), "{page}");
    let r = rd.get("/new").send().unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(!r.text().unwrap().contains("What will it hold?"));
    let made = rd.send(
        "/c/repos",
        &[("format", "files"), ("kind", "hosted"), ("name", "mine")],
    );
    assert!(!made.contains("created"), "{made}");
    assert!(s.cli(&["repo", "show", "mine"]).is_err());

    for (preset, format, kind) in [
        ("hosted", "", "hosted"),
        ("mirror", "deb", "mirror"),
        ("proxy", "pypi", "proxy"),
        ("team", "npm", "group"),
    ] {
        let page = boss.text(&format!("/new?preset={preset}"));
        assert!(checked(&page, "kind", kind), "{preset}: {page}");
        for f in ["deb", "pypi", "npm", "oci", "files"] {
            assert_eq!(checked(&page, "format", f), f == format, "{preset} {f}");
        }
        let team = page.contains("id=\"new-team\" checked");
        assert_eq!(team, preset == "team", "{preset}");
    }
    // A mirror's upstreams: the Debian archives, and another address.
    let page = boss.text("/new?preset=mirror");
    for up in ["Debian", "Ubuntu", "Ubuntu ports", "Another address…"] {
        let tile = format!(
            "<label class=\"tile\" data-format=\"deb\" data-kind=\"mirror\"><input type=\"radio\" name=\"up\" value=\"{up}\""
        );
        assert!(page.contains(&tile), "{up}: {page}");
    }
    // A proxy's: its public registry, shown; others' hidden.
    let page = boss.text("/new?preset=proxy");
    let pypi = "<label class=\"tile\" data-format=\"pypi\" data-kind=\"proxy\"><input type=\"radio\" name=\"up\" value=\"pypi.org\"";
    assert!(page.contains(pypi), "{page}");
    assert!(
        page.contains("<label class=\"tile\" data-format=\"npm\" data-kind=\"proxy\" hidden>"),
        "{page}"
    );
    // A group's: the repositories of its format to read.
    let page = boss.text("/new?preset=team");
    assert!(
        page.contains("Which repositories does it read, in order?")
            && page.contains("name=\"members\" value=\"web\"")
            && page.contains("Also make the two it reads, now"),
        "{page}"
    );
}

/// Each kind made from the page's answers, with only what they set:
/// a hosted one also as a form posted without the console's script; a
/// mirror from a preset, its first sync started; a proxy; a group of
/// repositories ticked, proxies last.
#[test]
fn console_new_makes_each_kind_from_its_answers() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}", dead_port());
    let boss = Console::admin(&s, "boss");
    // Without the script: the token in the body, a 303 to the new one.
    let plain = |form: &[(&str, &str)]| {
        boss.c
            .post(format!("{}/c/repos", s.api))
            .header("cookie", format!("pkgpod_session={}", boss.sid))
            .form(form)
            .send()
            .unwrap()
    };
    let mut form = vec![
        ("csrf", boss.csrf.as_str()),
        ("format", "files"),
        ("kind", "hosted"),
        ("name", "plain"),
        ("visibility", "internal"),
        ("source", ""),
        ("members", "nothing"),
    ];
    let r = plain(&form);
    assert_eq!(r.status().as_u16(), 303);
    let to = r.headers().get("location").unwrap().to_str().unwrap();
    assert_eq!(to, "/r/plain");
    assert_eq!(settings(&s, "plain")["visibility"], "internal");
    form[0].1 = "wrong";
    form[3].1 = "plain2";
    assert_eq!(plain(&form).status().as_u16(), 403);
    assert!(s.cli(&["repo", "show", "plain2"]).is_err());
    // An error is a page of its own.
    form[0].1 = boss.csrf.as_str();
    form[3].1 = "Not A Name";
    let r = plain(&form);
    assert_ne!(r.status().as_u16(), 303);
    assert!(r.text().unwrap().contains("<html"));

    // Hosted: its page, the way to install from it opened there.
    let (to, said, body) = make(
        &boss,
        &[
            ("format", "pypi"),
            ("kind", "hosted"),
            ("name", "team-pypi"),
            ("visibility", "public"),
        ],
    );
    assert_eq!(to.as_deref(), Some("/r/team-pypi"), "{body}");
    assert!(
        said.contains("pkgpod-made")
            && said.contains("Made team-pypi. Add packages")
            && said.contains("\"open\":\"install\""),
        "{said}"
    );
    let set = settings(&s, "team-pypi");
    assert_eq!(set["visibility"], "public", "{set}");

    // Signed dists without a key: nothing made.
    let (to, _, body) = make(
        &boss,
        &[
            ("format", "deb"),
            ("kind", "hosted"),
            ("dists", "noble: main"),
            ("name", "ppa"),
        ],
    );
    assert!(
        to.is_none() && body.contains("no signing key yet"),
        "{body}"
    );
    assert!(s.cli(&["repo", "show", "ppa"]).is_err());

    // A mirror from a preset (its address here), its first sync begun.
    let source = format!("{dead}/debian/");
    let (to, said, body) = make(
        &boss,
        &[
            ("format", "deb"),
            ("kind", "mirror"),
            ("up", "Debian"),
            ("source", &source),
            ("dists", "trixie, trixie-updates"),
            ("components", "main"),
            ("architectures", "amd64"),
            ("name", "debian"),
            ("visibility", "internal"),
        ],
    );
    assert_eq!(to.as_deref(), Some("/r/debian"), "{body}");
    assert!(
        said.contains("Made debian. The first sync has started."),
        "{said}"
    );
    let set = settings(&s, "debian");
    assert_eq!(set["source"], json!(source), "{set}");
    assert_eq!(set["dists"], json!(["trixie", "trixie-updates"]), "{set}");
    assert_eq!(set["architectures"], json!(["amd64"]), "{set}");

    // A proxy, fetching nothing yet.
    let upstream = format!("{dead}/simple/");
    let (to, said, body) = make(
        &boss,
        &[
            ("format", "pypi"),
            ("kind", "proxy"),
            ("up", "pypi.org"),
            ("upstream", &upstream),
            ("name", "pypi"),
            ("visibility", "internal"),
        ],
    );
    assert_eq!(to.as_deref(), Some("/r/pypi"), "{body}");
    assert!(said.contains("Made pypi."), "{said}");
    assert_eq!(settings(&s, "pypi")["upstream"], json!(upstream));

    // A group: the ticked of its format, hosted before proxies.
    let (to, _, body) = make(
        &boss,
        &[
            ("format", "pypi"),
            ("kind", "group"),
            ("members", "pypi"),
            ("members", "team-pypi"),
            ("members", "plain"),
            ("name", "pypi-all"),
            ("visibility", "internal"),
        ],
    );
    assert_eq!(to.as_deref(), Some("/r/pypi-all"), "{body}");
    let set = settings(&s, "pypi-all");
    assert_eq!(set["members"], json!(["team-pypi", "pypi"]), "{set}");
    for p in ["/r/team-pypi", "/r/debian", "/r/pypi", "/r/pypi-all"] {
        assert_eq!(boss.get(p).send().unwrap().status().as_u16(), 200, "{p}");
    }
}

/// A team set: one answer makes a hosted repository, a cache of the
/// format's registry and the group reading them (yours first), or none
/// of the three when a name is taken or one of them fails.
#[test]
fn console_new_team_set_makes_three_or_none() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo("web-npm npm visibility=public");
    let boss = Console::admin(&s, "boss");
    let (to, said, body) = make(
        &boss,
        &[
            ("format", "npm"),
            ("kind", "group"),
            ("team", "1"),
            ("members", "web-npm"),
            ("upstream", &dead),
            ("name", "npm-all"),
            ("visibility", "public"),
        ],
    );
    assert_eq!(to.as_deref(), Some("/r/npm-all"), "{body}");
    assert!(
        said.contains("Made 3 repositories: team-npm, npmjs and npm-all. Install from npm-all."),
        "{said}"
    );
    let group = settings(&s, "npm-all");
    assert_eq!(
        group["members"],
        json!(["team-npm", "web-npm", "npmjs"]),
        "{group}"
    );
    let cache = settings(&s, "npmjs");
    assert_eq!(cache["upstream"], json!(dead), "{cache}");
    for n in ["team-npm", "npmjs", "npm-all"] {
        assert_eq!(settings(&s, n)["visibility"], "public", "{n}");
    }
    let shown = s.json(&["repo", "show", "npmjs"]).to_string();
    assert!(shown.contains("proxy"), "{shown}");

    // A name taken: none made.
    s.add_repo("crates-io cargo");
    let (to, _, body) = make(
        &boss,
        &[
            ("format", "cargo"),
            ("kind", "group"),
            ("team", "1"),
            ("upstream", &dead),
            ("name", "cargo-all"),
        ],
    );
    assert_eq!(to, None);
    assert!(
        body.contains("made none of the three: crates-io is there already"),
        "{body}"
    );
    for n in ["team-cargo", "cargo-all"] {
        assert!(s.cli(&["repo", "show", n]).is_err(), "{n}");
    }
    // The group fails once the two are made: they are deleted again.
    let (to, _, body) = make(
        &boss,
        &[
            ("format", "pypi"),
            ("kind", "group"),
            ("team", "1"),
            ("upstream", &dead),
            ("name", "Not A Name"),
        ],
    );
    assert_eq!(to, None);
    assert!(
        body.contains("made none of the three: Not A Name failed:"),
        "{body}"
    );
    for n in ["team-pypi", "pypi"] {
        assert!(s.cli(&["repo", "show", n]).is_err(), "{n}");
    }
}
