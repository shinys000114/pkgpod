// SPDX-License-Identifier: AGPL-3.0-only

//! The console's new-repository flow and search (lane n): the four
//! questions, their presets, each kind made from them, a format's team
//! set of three (all or none); search by name a row a package, its
//! filters, a sha256 gone to, and files inside packages.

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
    // Who reads each, and what that makes of who may read the group.
    let web = "<div><b>web</b><span>Hosted, read by people given access</span></div>";
    let rule = "A group is no more open than any of its members: who can read it, below, \
                is at most who can read each one it reads.";
    assert!(page.contains(web) && page.contains(rule), "{page}");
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

/// A package published to npm repository `repo` as `name` `version`.
fn npm_publish(s: &Server, w: &str, repo: &str, name: &str, version: &str) {
    let tgz = format!("{name} {version}").into_bytes();
    let file = format!("{name}-{version}.tgz");
    let doc = json!({
        "name": name,
        "versions": {version: {"name": name, "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/{repo}/{name}")))
        .bearer_auth(w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
}

/// The table of a search's rows: from its first row to its end.
fn hits(page: &str) -> &str {
    match page.find("<table class=\"table\" id=\"search-hits\">") {
        Some(at) => &page[at..at + page[at..].find("</table>").unwrap()],
        None => "",
    }
}

/// How many packages a search's rows list.
fn count(page: &str) -> usize {
    hits(page).matches("<tr>").count().saturating_sub(1)
}

/// The row of package `name` in a search's rows.
fn hit<'a>(page: &'a str, name: &str) -> &'a str {
    let t = hits(page);
    let at = t
        .find(&format!("\">{name}</a>"))
        .or_else(|| t.find(&format!("\">{name}</span>")))
        .unwrap_or_else(|| panic!("no {name}: {page}"));
    let at = t[..at].rfind("<tr>").unwrap();
    &t[at..at + t[at..].find("</tr>").unwrap()]
}

/// Search: a row a package name, where it is found (a proxy by what it
/// fetched, a group the viewer reads where a member has it), narrowed
/// by filters in the address; a hint where nothing is found.
#[test]
fn console_new_search_rows_by_name_with_filters() {
    let s = Server::start();
    // A registry with hello 1.0.0 and 2.0.0, and hello-tool 0.1.0.
    let (port, _) = stub_upstream_at(|port| {
        let up = format!("http://127.0.0.1:{port}");
        let mut files = Vec::new();
        for (name, versions) in [
            ("hello", &["1.0.0", "2.0.0"][..]),
            ("hello-tool", &["0.1.0"]),
        ] {
            let mut doc = json!({"name": name, "versions": {}});
            for v in versions {
                let path = format!("/{name}/-/{name}-{v}.tgz");
                let tarball = format!("{up}{path}");
                doc["versions"][v] =
                    json!({"name": name, "version": v, "dist": {"tarball": tarball}});
                files.push((path, format!("{name} {v}").into_bytes()));
            }
            files.push((format!("/{name}"), doc.to_string().into_bytes()));
        }
        files
    });
    let up = format!("http://127.0.0.1:{port}");
    // It leaves its names to proxies (protect_names off): npmjs fetches
    // hello too.
    s.add_repo("team-npm npm visibility=public protect_names=false");
    s.add_repo(&format!("npmjs npm proxy upstream={up}/ visibility=public"));
    s.add_repo("npm-all npm group members=team-npm,npmjs");
    s.add_repo("web files");
    s.upload_text("web", "hello.txt", "hello");
    let w = s.add_token("w --repos team-npm --write");
    npm_publish(&s, &w, "team-npm", "hello", "1.0.0");
    npm_publish(&s, &w, "team-npm", "hello", "1.5.0");
    for p in [
        "/npmjs/hello/-/hello-1.0.0.tgz",
        "/npmjs/hello/-/hello-2.0.0.tgz",
        "/npmjs/hello-tool/-/hello-tool-0.1.0.tgz",
    ] {
        let r = reqwest::blocking::get(s.url(p)).unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
    }
    s.add_user("rd", &[("team-npm", "read"), ("npmjs", "read")]);
    let boss = Console::admin(&s, "boss");
    let rd = Console::login(&s, "rd", "rd-password");

    let page = boss.text("/search?q=hello");
    assert!(page.contains("Results for “hello”"), "{page}");
    let row = hit(&page, "hello");
    for want in [
        "<a class=\"name\" href=\"/r/team-npm/p/hello\">hello</a>",
        "<code>2.0.0</code>",
        "<a href=\"/r/team-npm/p/hello\">team-npm</a> <span class=\"kind\">Hosted, 2 versions</span>",
        "<a href=\"/r/npmjs\">npmjs</a> <span class=\"kind\">Proxy, 2 versions</span>",
        "<a href=\"/r/npm-all\">npm-all</a> <span class=\"kind\">Group</span>",
        "<span class=\"fmt fmt-npm\">",
    ] {
        assert!(row.contains(want), "{want}: {row}");
    }
    let tool = hit(&page, "hello-tool");
    assert!(
        tool.contains("<span class=\"kind\">Proxy</span>") && tool.contains("npm-all"),
        "{tool}"
    );
    assert!(hits(&page).contains("hello.txt"), "{page}");
    assert_eq!(count(&page), 3, "{page}");
    // The filters: menus of what there is, a chip of each set.
    for want in [
        "data-pop=\"sf-format\"",
        "<a href=\"/search?q=hello&#38;format=npm\">npm</a>",
        "<a href=\"/search?q=hello&#38;kind=proxy\">Proxy</a>",
        "<a href=\"/search?q=hello&#38;repo=web\">web</a>",
        "<a class=\"btn small\" href=\"/search?q=hello&#38;in=files\" aria-pressed=\"false\">Files inside packages</a>",
        "Paste a sha256 to go straight to the file.",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains(">Clear</a>"), "{page}");
    let npm = boss.text("/search?q=hello&format=npm");
    assert!(
        !hits(&npm).contains("hello.txt") && npm.contains("Format: npm ✕</a>"),
        "{npm}"
    );
    assert!(
        npm.contains("<a class=\"btn small on\" href=\"/search?q=hello\" title=\"Remove this filter\">Format: npm ✕</a>")
            && npm.contains("<a href=\"/search?q=hello\">Clear</a>"),
        "{npm}"
    );
    let proxied = boss.text("/search?q=hello&kind=proxy");
    let row = hit(&proxied, "hello");
    assert!(
        row.contains("npmjs") && !row.contains(">team-npm</a>") && !row.contains("npm-all"),
        "{row}"
    );
    assert!(!hits(&proxied).contains("hello.txt"), "{proxied}");
    let grouped = boss.text("/search?q=hello&kind=group");
    assert_eq!(count(&grouped), 2, "{grouped}");
    assert!(
        !hit(&grouped, "hello").contains(">team-npm</a>"),
        "{grouped}"
    );
    let one = boss.text("/search?q=hello&repo=team-npm");
    assert_eq!(count(&one), 1, "{one}");
    assert!(!hit(&one, "hello").contains("npmjs"), "{one}");
    let in_group = boss.text("/search?q=hello&repo=npm-all");
    assert_eq!(count(&in_group), 2, "{in_group}");
    // The rows alone, filtered the same.
    let rows = boss.text("/search/rows?q=hello&format=files");
    assert!(
        hits(&rows).contains("hello.txt") && count(&rows) == 1,
        "{rows}"
    );
    // A group only to who reads it; a repository not read, not at all.
    let page = rd.text("/search?q=hello");
    assert!(
        !page.contains("npm-all") && !page.contains("hello.txt"),
        "{page}"
    );
    assert!(hit(&page, "hello").contains("npmjs"), "{page}");
    let theirs = rd.get("/search?q=hello&repo=web").send().unwrap();
    assert_ne!(theirs.status().as_u16(), 200);
    // Nothing found: where a name not fetched yet would be, of the
    // format searched (or of the rows found); never a files proxy, and
    // none where no format is known.
    s.add_repo(&format!(
        "images files proxy upstream={up}/ visibility=public"
    ));
    let none = boss.text("/search?q=zzzz&format=npm");
    assert!(
        none.contains("Nothing matches. Proxies list only what has been fetched: if a name is missing, try installing it through npm-all."),
        "{none}"
    );
    let none = rd.text("/search/rows?q=zzzz&format=npm");
    assert!(none.contains("try installing it through npmjs."), "{none}");
    for ask in ["/search?q=zzzz", "/search?q=zzzz&format=files"] {
        let none = boss.text(ask);
        assert!(
            none.contains("Nothing matches.") && !none.contains("try installing"),
            "{ask}: {none}"
        );
    }
    let npm = boss.text("/search?q=hello-tool");
    assert!(npm.contains("try installing it through npm-all."), "{npm}");
    // Who reads a group reads its members through it: what a member
    // they may not read has is found, in the group alone, the member
    // named nowhere; not by who does not read the group.
    s.add_repo("vault npm");
    s.add_repo("inner-all npm group members=vault");
    let wi = s.add_token("wi --repos vault --write");
    npm_publish(&s, &wi, "vault", "zeta", "1.0.0");
    s.add_user("gr", &[("inner-all", "read")]);
    let gr = Console::login(&s, "gr", "gr-password");
    let page = gr.text("/search?q=zeta");
    let row = hit(&page, "zeta");
    let group = "<a href=\"/r/inner-all\">inner-all</a> <span class=\"kind\">Group</span>";
    assert!(row.contains(group) && count(&page) == 1, "{page}");
    assert!(row.contains("<span class=\"name\">zeta</span>"), "{row}");
    assert!(!page.contains("vault"), "{page}");
    let none = rd.text("/search/rows?q=zeta");
    assert!(none.contains("Nothing matches."), "{none}");
    // What the group shows counts alone: under another kind, nothing
    // of its members is looked through.
    let none = gr.text("/search/rows?q=zeta&kind=hosted");
    assert!(none.contains("Nothing matches."), "{none}");
    // A member read at a label: what it has there, in the group alone,
    // not what it has now; to who reads the member too, the group only
    // where the label has the name.
    s.pkgpod("label set vault stable");
    npm_publish(&s, &wi, "vault", "zeta-later", "1.0.0");
    s.add_repo("pinned-all npm group members=vault@stable");
    s.add_user("pr", &[("pinned-all", "read")]);
    let pr = Console::login(&s, "pr", "pr-password");
    let page = pr.text("/search/rows?q=zeta");
    let row = hit(&page, "zeta");
    let group = "<a href=\"/r/pinned-all\">pinned-all</a> <span class=\"kind\">Group</span>";
    assert!(row.contains(group) && count(&page) == 1, "{page}");
    assert!(
        !page.contains("vault") && !page.contains("stable"),
        "{page}"
    );
    let only = pr.text("/search/rows?q=zeta&repo=pinned-all");
    assert!(
        hit(&only, "zeta").contains(group) && count(&only) == 1,
        "{only}"
    );
    s.add_user("both", &[("vault", "read"), ("pinned-all", "read")]);
    let both = Console::login(&s, "both", "both-password");
    let page = both.text("/search/rows?q=zeta");
    let later = hit(&page, "zeta-later");
    assert!(
        later.contains("<a href=\"/r/vault/p/zeta-later\">vault</a>")
            && !later.contains("pinned-all"),
        "{later}"
    );
    let row = hit(&page, "zeta");
    assert!(row.contains(">vault</a>") && row.contains(group), "{row}");
    assert!(
        !page.contains("vault@") && !page.contains("stable"),
        "{page}"
    );
}

/// A sha256 one current file has goes to it; one several paths had
/// lists them; files inside packages is a chip of the same page, at its
/// address of before too.
#[test]
fn console_new_search_goes_to_a_sha256_and_finds_files_inside() {
    use sha2::Digest as _;
    let sha = |b: &[u8]| -> String {
        sha2::Sha256::digest(b)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let s = Server::start();
    s.add_repo("web files");
    s.upload_text("web", "tool.txt", "tool 1");
    s.upload_text("web", "a.txt", "same");
    s.upload_text("web", "b.txt", "same");
    let boss = Console::admin(&s, "boss");
    let r = boss
        .get(&format!("/search?q={}", sha(b"tool 1")))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let to = r.headers().get("location").unwrap().to_str().unwrap();
    assert!(to.starts_with("/r/web/"), "{to}");
    assert_eq!(boss.get(to).send().unwrap().status().as_u16(), 200, "{to}");
    // Where one the catalog does not list goes: the file itself.
    let r = boss.get("/r/web/file?path=tool.txt").send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "tool 1");
    let both = boss.text(&format!("/search?q=sha256:{}", sha(b"same")));
    assert!(
        both.contains("a.txt")
            && both.contains("b.txt")
            && both.contains("<a href=\"/r/web\">web</a>"),
        "{both}"
    );
    let none = boss.text(&format!("/search?q={}", sha(b"nowhere")));
    assert!(
        none.contains("No repository you may read has held a file of sha256:"),
        "{none}"
    );
    // Files inside packages.
    let page = boss.text("/search?q=%2Fusr%2Fbin%2Fhello&in=files");
    for want in [
        "<a class=\"btn small on\" href=\"/search?q=%2Fusr%2Fbin%2Fhello\" aria-pressed=\"true\">Files inside packages ✕</a>",
        "hx-get=\"/search/contents/rows?path=%2Fusr%2Fbin%2Fhello\"",
        "Results for “/usr/bin/hello”",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let old = boss.text("/search/contents?path=hello");
    assert!(
        old.contains("hx-get=\"/search/contents/rows?path=hello\"")
            && old.contains("aria-pressed=\"true\">Files inside packages ✕</a>"),
        "{old}"
    );
    let empty = boss.text("/search?in=files");
    assert!(
        empty.contains("<input type=\"hidden\" name=\"in\" value=\"files\">")
            && !empty.contains("hx-get=\"/search/contents/rows"),
        "{empty}"
    );
}
