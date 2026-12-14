// SPDX-License-Identifier: AGPL-3.0-only

//! The console's proxy and group pages: whether a proxy's upstream
//! answers and what it was asked lately (to who may see its upstream),
//! a proxy taken offline and its lists forgotten, a group's members
//! moved as the engine lets them, and where a name would come from.

use serde_json::{Value, json};

use crate::common::*;

/// The row of repository `name` on the home page: from its link to the
/// end of the row.
fn row(home: &str, name: &str) -> String {
    let at = home
        .find(&format!("<a class=\"name\" href=\"/r/{name}\">"))
        .unwrap_or_else(|| panic!("no row {name}: {home}"));
    let rest = &home[at..];
    rest[..rest.find("</tr>").unwrap()].to_string()
}

/// The value of series `series` in `metrics`.
fn value(metrics: &str, series: &str) -> Option<f64> {
    metrics
        .lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '))
        .map(|v| v.parse().unwrap())
}

/// A proxy whose upstream refuses the connection says so on its page,
/// its Requests tab, the home page's row and /metrics; to a reader only
/// that "the upstream" fails, without its address or its requests,
/// until its admins show readers the upstream.
#[test]
fn console_proxy_says_its_upstream_fails() {
    let s = Server::start();
    let host = format!("127.0.0.1:{}", dead_port());
    s.add_repo(&format!(
        "px pypi proxy upstream=http://{host}/simple/ visibility=public"
    ));
    s.add_user("rd", &[("px", "read")]);
    let pw = admin_password(&s);
    let metrics = || {
        let (st, m) = get(&format!("{}/metrics", s.api), Some(("admin", &pw)));
        assert_eq!(st, 200, "{m}");
        m
    };
    let failures = "pkgpod_proxy_upstream_failures_total{repo=\"px\"}";
    let since = "pkgpod_proxy_upstream_failing_since_timestamp_seconds{repo=\"px\"}";
    let m = metrics();
    assert_eq!(value(&m, failures), Some(0.0), "{m}");
    assert_eq!(value(&m, since), None, "{m}");
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/px");
    assert!(!page.contains("notice bad"), "{page}");
    let px = row(&boss.text("/"), "px");
    assert!(
        px.contains("<span class=\"state\">Not used yet</span>"),
        "{px}"
    );
    let rq = boss.text("/r/px/requests");
    assert!(rq.contains("No requests since the server started."), "{rq}");

    // A name asked for: the upstream refuses, the client gets 502.
    let (st, _) = get(&s.url("/px/simple/hello/"), None);
    assert_eq!(st, 502);
    let page = boss.text("/r/px");
    for want in [
        "<div class=\"notice bad\" role=\"status\">",
        &format!("<b>{host} has not answered since "),
        "(connection refused, 1 request)",
        "packages never fetched before fail until it answers.",
        "data-tab-go=\"requests\">See requests</a>",
        &format!("<p class=\"what\">A cache of {host}. "),
        "data-tab=\"requests\"",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let rq = boss.text("/r/px/requests");
    for want in [
        &format!("Asked {host} for"),
        "<code>simple/hello/</code>",
        "<span class=\"state bad\">Connection refused</span>",
        "Client got 502; nothing kept for this name",
    ] {
        assert!(rq.contains(want), "{want}: {rq}");
    }
    let px = row(&boss.text("/"), "px");
    for want in [
        &format!("<span class=\"state bad\">{host} not answering since "),
        "href=\"/r/px?tab=requests\">See why</a>",
    ] {
        assert!(px.contains(want), "{want}: {px}");
    }
    let m = metrics();
    assert_eq!(value(&m, failures), Some(1.0), "{m}");
    assert!(value(&m, since).is_some_and(|t| t > 0.0), "{m}");

    // A reader is told the upstream fails, not where it is.
    let rd = Console::login(&s, "rd", "rd-password");
    let page = rd.text("/r/px");
    assert!(!page.contains(&host), "{page}");
    for want in [
        "<b>The upstream has not answered since ",
        "<p class=\"what\">A cache of a public registry. ",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    for gone in ["data-tab=\"requests\"", "See requests"] {
        assert!(!page.contains(gone), "{gone}: {page}");
    }
    let rq = rd.text("/r/px/requests");
    let refused = rq.contains("class=\"error\"") && !rq.contains(&host);
    assert!(refused, "{rq}");
    let px = row(&rd.text("/"), "px");
    let said = px.contains("<span class=\"state bad\">The upstream is not answering since ");
    assert!(said && !px.contains(&host), "{px}");

    // Shown to readers: the address, the requests.
    s.pkgpod("repo set px show_upstream=true");
    let page = rd.text("/r/px");
    let named = page.contains(&format!("<b>{host} has not answered since "));
    assert!(named && page.contains("data-tab=\"requests\""), "{page}");
    let rq = rd.text("/r/px/requests");
    assert!(rq.contains("<code>simple/hello/</code>"), "{rq}");
}

/// A proxy taken offline asks its upstream nothing: what it keeps is
/// served, a name it does not keep fails in words of its own; its other
/// settings stay as they were. Brought online, its cached lists are
/// forgotten by its admins alone, and the files it keeps stay.
#[test]
fn console_proxy_offline_and_forget_lists() {
    let s = Server::start();
    let file = b"hello sdist".to_vec();
    let sha = pkgpod_deb::hash::hash_bytes(&file).sha256;
    let page = json!({
        "meta": {"api-version": "1.0"}, "name": "hello",
        "files": [{"filename": "hello-1.0.0.tar.gz",
                   "url": "../../files/hello-1.0.0.tar.gz",
                   "hashes": {"sha256": sha}}],
    })
    .to_string()
    .into_bytes();
    let (port, log) = stub_upstream_log(vec![
        ("/simple/hello/".into(), page),
        ("/files/hello-1.0.0.tar.gz".into(), file.clone()),
    ]);
    let host = format!("127.0.0.1:{port}");
    s.add_repo_with(
        &format!("pp pypi proxy upstream=http://{host}/simple/ visibility=public"),
        &[
            "metadata_minutes=0",
            "show_upstream=true",
            "description=Ours",
        ],
    );
    s.add_user("wr", &[("pp", "write")]);
    let file_url = s.url("/pp/files/hello/hello-1.0.0.tar.gz");
    let (st, _) = get(&s.url("/pp/simple/hello/"), None);
    assert_eq!(st, 200);
    let got = get(&file_url, None);
    assert_eq!((got.0, got.1.as_bytes()), (200, &file[..]));
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/pp");
    for want in ["Take offline", "Forget cached lists", "1 file kept, "] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let packages = boss.text("/r/pp/cache");
    for want in [
        "Only packages someone has installed through here are listed",
        "<td class=\"name\"><a class=\"name\" href=\"/r/pp/p/hello\">hello</a></td>",
        "<td>1.0.0</td>",
    ] {
        assert!(packages.contains(want), "{want}: {packages}");
    }

    // Offline: sent alone, the switch changes nothing else.
    let save = |offline: &str| {
        let said = boss.send(
            "/c/r/pp/settings",
            &[("_sparse", "1"), ("offline", offline)],
        );
        assert!(said.contains("Saved."), "{said}");
        let v = s.json(&["repo", "show", "pp"]);
        let set = &v["settings"];
        assert_eq!(set["offline"], offline == "true", "{v}");
        assert_eq!(set["show_upstream"], true, "{v}");
        assert_eq!(set["metadata_minutes"], 0, "{v}");
        assert_eq!(set["description"], "Ours", "{v}");
    };
    save("true");
    let asked = log.lock().unwrap().len();
    let (st, body) = get(&s.url("/pp/simple/hello/"), None);
    assert!(
        st == 200 && body.contains("hello-1.0.0.tar.gz"),
        "{st} {body}"
    );
    assert_eq!(get(&file_url, None).0, 200);
    let (st, body) = get(&s.url("/pp/simple/other/"), None);
    assert_eq!(st, 502, "{body}");
    assert!(
        body.contains("offline: its upstream is not asked"),
        "{body}"
    );
    assert_eq!(log.lock().unwrap().len(), asked, "the upstream was asked");
    let page = boss.text("/r/pp");
    for want in [
        "<div class=\"notice info\" role=\"status\">",
        &format!("<b>Offline</b>: {host} is not asked; only kept packages are served."),
        "Bring online",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("notice bad"), "{page}");
    let pp = row(&boss.text("/"), "pp");
    assert!(
        pp.contains("<span class=\"state warn\">Offline, used "),
        "{pp}"
    );
    let rq = boss.text("/r/pp/requests");
    let said = rq.contains("<code>simple/other/</code>") && rq.contains("Not asked: offline");
    assert!(said, "{rq}");
    save("false");

    // Its lists forgotten: by its admins, not its writers; files stay.
    let kinds = || {
        let v = s.json(&["cache", "list", "pp"]);
        let mut k: Vec<String> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| format!("{} {}", s_of(&r["kind"]), s_of(&r["path"])))
            .collect();
        k.sort();
        k
    };
    let before = kinds();
    assert!(before.iter().any(|k| k.starts_with("meta ")), "{before:?}");
    let wr = Console::login(&s, "wr", "wr-password");
    let said = wr.send("/c/r/pp/cache/forget-lists", &[]);
    assert!(said.contains("class=\"error\""), "{said}");
    assert_eq!(kinds(), before);
    let none: &[(&str, &str)] = &[];
    let r = boss.post("/c/r/pp/cache/forget-lists").form(none).send();
    let r = r.unwrap();
    let toast = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(toast.contains("kept files stay"), "{toast}");
    let after = kinds();
    let files: Vec<&String> = before.iter().filter(|k| k.starts_with("file ")).collect();
    assert_eq!(after.iter().collect::<Vec<_>>(), files, "{before:?}");
    assert_eq!(after.len(), 1, "{before:?}");
    assert_eq!(get(&file_url, None).0, 200);
}

/// A JSON string's text.
fn s_of(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// A group's Members tab moves a member up or down as the engine lets
/// it, saving the order alone from the list as shown (lane p, P12a:
/// in place, a list changed meanwhile refused); a move it refuses is
/// off, with its reason. Where a name would come from is told without
/// asking any upstream.
#[test]
fn console_group_members_move_and_lookup() {
    let s = Server::start();
    let dead = dead_port();
    s.add_repo("team pypi visibility=public");
    s.add_repo("team2 pypi visibility=public");
    for p in ["px", "px2"] {
        s.add_repo(&format!(
            "{p} pypi proxy upstream=http://127.0.0.1:{dead}/simple/ visibility=public"
        ));
    }
    s.add_repo_with(
        "all pypi group members=team,team2,px,px2 deploy=team visibility=public",
        &["description=One for all", "reserve=acme-*"],
    );
    let dir = s.dir.path().join("dists");
    std::fs::create_dir_all(&dir).unwrap();
    let f = make_dist(&dir, "hello", "1.0.0", "wheel", "", 0);
    s.cli(&["upload", "team", f.to_str().unwrap()]).unwrap();
    s.add_user("rd", &[("all", "read")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/all");
    for want in [
        "One address for team, team2, px and px2. Looks in this order.",
        "Members <small>4</small>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let m = boss.text("/r/all/members");
    for want in [
        "<ul class=\"members\">",
        "<span class=\"ord\">1</span>",
        "<a class=\"name\" href=\"/r/team\">team</a> <span class=\"kind\">Hosted</span>",
        "<a class=\"name\" href=\"/r/px\">px</a> <span class=\"kind\">Proxy</span>",
        "Your own packages come first: a proxy cannot be read before them.",
        "Uploads through this address go to team, so it stays first.",
        "Uploads through this address go to</span>",
        "Nowhere (refuse uploads)",
        "hx-get=\"/r/all/which\"",
        "<form class=\"addmember\" hx-post=\"/c/r/all/members\"",
    ] {
        assert!(m.contains(want), "{want}: {m}");
    }
    // The one move the engine takes, px after px2, from either of them.
    let moves: Vec<&str> = m
        .split("hx-vals='")
        .skip(1)
        .filter_map(|v| v.split('\'').next())
        .filter(|v| v.contains("&#34;move&#34;"))
        .collect();
    assert_eq!(moves.len(), 2, "{m}");
    let shown = "&#34;expect&#34;:&#34;team,team2,px,px2&#34;";
    assert!(moves.iter().all(|v| v.contains(shown)), "{moves:?}");
    assert!(
        moves[0].contains("&#34;name&#34;:&#34;px&#34;"),
        "{moves:?}"
    );
    assert!(
        moves[0].contains("&#34;dir&#34;:&#34;down&#34;"),
        "{moves:?}"
    );
    assert_eq!(m.matches(" disabled aria-label=\"Move ").count(), 6, "{m}");
    let expect = ("expect", "team,team2,px,px2");
    let said = boss.send(
        "/c/r/all/members",
        &[("op", "move"), ("name", "px"), ("dir", "down"), expect],
    );
    assert!(said.contains("<div id=\"members\">"), "{said}");
    // Made from the list as it was: refused, and said to reload.
    let said = boss.send(
        "/c/r/all/members",
        &[("op", "move"), ("name", "px"), ("dir", "down"), expect],
    );
    assert!(said.contains("Someone changed the members"), "{said}");
    assert!(said.contains("hx-get=\"/r/all/members\""), "{said}");
    let v = s.json(&["repo", "show", "all"]);
    let set = &v["settings"];
    let order = json!(["team", "team2", "px2", "px"]);
    assert_eq!(set["members"], order, "{v}");
    assert_eq!(set["deploy"], "team", "{v}");
    assert_eq!(set["description"], "One for all", "{v}");
    assert_eq!(set["reserve"], json!(["acme-*"]), "{v}");
    // A move the engine refuses is refused if sent all the same.
    let said = boss.send(
        "/c/r/all/settings",
        &[("_sparse", "1"), ("members", "px,team,team2,px2")],
    );
    assert!(said.contains("class=\"error\""), "{said}");
    // Uploads through it: nowhere, the rest kept.
    let said = boss.send("/c/r/all/settings", &[("_sparse", "1"), ("deploy", "")]);
    assert!(said.contains("Saved."), "{said}");
    let v = s.json(&["repo", "show", "all"]);
    assert_eq!(v["settings"]["deploy"], "", "{v}");
    assert_eq!(v["settings"]["members"], order, "{v}");

    // Where a name would come from: no upstream asked.
    let which = |c: &Console, name: &str| c.text(&format!("/r/all/which?name={name}"));
    assert_eq!(which(&boss, "").trim(), "");
    let w = which(&boss, "hello");
    assert_eq!(w.trim(), "team.");
    let w = which(&boss, "acme-tool");
    assert!(w.contains("Nowhere: the group keeps “acme-tool”"), "{w}");
    let w = which(&boss, "other");
    let said =
        "px2 (asked from the upstream when someone installs it): team and team2 have no “other”.";
    assert_eq!(w.trim(), said);
    // A reader moves nothing, and is told where uploads go.
    let rd = Console::login(&s, "rd", "rd-password");
    let m = rd.text("/r/all/members");
    assert!(
        !m.contains("class=\"mv\"") && !m.contains("addmember"),
        "{m}"
    );
    assert!(m.contains("This address takes no uploads."), "{m}");
    assert_eq!(which(&rd, "hello").trim(), "team.");
}

/// A group with a proxy member whose upstream fails says so on its page
/// and its home row, naming the upstream only to who may see it; a
/// mirror's readers are shown its source once its admins say so.
#[test]
fn console_group_says_a_member_fails() {
    let s = Server::start();
    let host = format!("127.0.0.1:{}", dead_port());
    s.add_repo("team pypi visibility=public");
    s.add_repo(&format!(
        "px pypi proxy upstream=http://{host}/simple/ visibility=public"
    ));
    s.add_repo("all pypi group members=team,px visibility=public");
    s.add_user("rd", &[("all", "read")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/all");
    assert!(!page.contains("notice warn"), "{page}");
    let all = row(&boss.text("/"), "all");
    assert!(all.contains("Reads team, then px"), "{all}");
    let (st, _) = get(&s.url("/px/simple/hello/"), None);
    assert_eq!(st, 502);
    let page = boss.text("/r/all");
    for want in [
        "<div class=\"notice warn\" role=\"status\">",
        &format!(
            "<b>1 member is failing</b>: px cannot reach {host}. Names found in team or kept in px still install."
        ),
        "<a class=\"btn small\" href=\"/r/px\">Open px</a>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let all = row(&boss.text("/"), "all");
    for want in [
        "<span class=\"state warn\">1 member failing</span>",
        "href=\"/r/all\">See which</a>",
    ] {
        assert!(all.contains(want), "{want}: {all}");
    }
    let rd = Console::login(&s, "rd", "rd-password");
    let page = rd.text("/r/all");
    let said = "<b>1 member is failing</b>: px cannot reach its upstream.";
    assert!(page.contains(said) && !page.contains(&host), "{page}");
    let all = row(&rd.text("/"), "all");
    assert!(all.contains("1 member failing"), "{all}");
    // A failing member they may not see is neither counted nor told of,
    // as on the home page; its admins are told of both.
    s.add_repo(&format!(
        "quietpx pypi proxy upstream=http://{host}/simple/"
    ));
    s.add_repo("inner pypi group members=team,px,quietpx");
    s.pkgpod("grant set inner user:rd read");
    let pw = admin_password(&s);
    let (st, _) = get(&s.url("/quietpx/simple/hello/"), Some(("admin", &pw)));
    assert_eq!(st, 502);
    let page = rd.text("/r/inner");
    assert!(
        page.contains(said) && !page.contains("quietpx") && !page.contains("may not see"),
        "{page}"
    );
    let inner = row(&rd.text("/"), "inner");
    assert!(inner.contains("1 member failing"), "{inner}");
    let page = boss.text("/r/inner");
    assert!(page.contains("<b>2 members are failing</b>"), "{page}");
    // Where Settings gives it an address of its own: to who has
    // Settings alone.
    let hint = "give it its own address in Settings";
    assert!(
        page.contains(hint) && !rd.text("/r/all").contains(hint),
        "{page}"
    );

    // A mirror's source, to its readers where its admins show it.
    let src = format!("http://{host}/files/");
    s.pkgpod(&format!(
        "repo create fm --format files -k mirror -s source={src} -s visibility=public"
    ));
    s.pkgpod("grant set fm user:rd read");
    let source = || {
        let (st, body) = get(
            &format!("{}/api/v1/repos/fm", s.api),
            Some(("rd", "rd-password")),
        );
        assert_eq!(st, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        (v["settings"]["source"].clone(), v["hidden"].clone())
    };
    assert_eq!(source(), (Value::Null, json!({"source": true})));
    s.pkgpod("repo set fm show_upstream=true");
    assert_eq!(source(), (json!(src), json!({"source": false})));
}
