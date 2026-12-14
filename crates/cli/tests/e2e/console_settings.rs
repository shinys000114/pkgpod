// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's settings screen (lane C3): its sections by kind, a
//! save that sends only what changed, a refusal said under its field,
//! the upstream's password (never shown), who can use it, the schedule,
//! the address warning, and Delete with its name typed; readers and
//! writers see it off and change nothing.

use crate::common::*;

/// A console change and its answer's headers: (HX-Trigger, the other
/// HX- headers, the answer).
fn sent(c: &Console, path: &str, form: &[(&str, &str)]) -> (String, String, String) {
    let r = c.post(path).form(form).send().unwrap();
    let h = |k: &str| {
        r.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let others = ["HX-Retarget", "HX-Reswap", "HX-Refresh", "HX-Redirect"]
        .iter()
        .map(|k| format!("{k}={}", h(k)))
        .collect::<Vec<_>>()
        .join(" ");
    let trigger = h("HX-Trigger");
    (trigger, others, r.text().unwrap())
}

/// The ids of the sections a settings screen has, in order.
fn sections(html: &str) -> Vec<String> {
    html.split("<section class=\"group")
        .skip(1)
        .filter_map(|s| s.split("id=\"").nth(1)?.split('"').next())
        .map(String::from)
        .collect()
}

/// Each kind's settings show the sections it has, in order, listed in
/// the contents beside them: a hosted repository's versions kept and
/// signing, a mirror's upstream, what it copies and when, a proxy's
/// freshness and its switch to go offline, a group's members; who can
/// use it and Copy or delete for all.
#[test]
fn console_settings_sections_by_kind() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo("web deb sign=false");
    s.add_repo(&format!("mir deb mirror source={dead} dists=noble"));
    s.add_repo(&format!("px files proxy upstream={dead}"));
    s.add_repo("fl files");
    s.add_repo("grp files group members=fl");
    let boss = Console::admin(&s, "boss");
    let want: [(&str, &[&str]); 5] = [
        (
            "web",
            &[
                "s-basics", "s-access", "s-keep", "s-quota", "s-sign", "s-adv", "s-end",
            ],
        ),
        (
            "mir",
            &[
                "s-basics",
                "s-access",
                "s-upstream",
                "s-copy",
                "s-sched",
                "s-adv",
                "s-end",
            ],
        ),
        (
            "px",
            &[
                "s-basics",
                "s-access",
                "s-upstream",
                "s-fresh",
                "s-offline",
                "s-adv",
                "s-end",
            ],
        ),
        (
            "fl",
            &[
                "s-basics", "s-access", "s-keep", "s-quota", "s-adv", "s-end",
            ],
        ),
        (
            "grp",
            &["s-basics", "s-access", "s-members", "s-adv", "s-end"],
        ),
    ];
    for (repo, ids) in want {
        let page = boss.text(&format!("/r/{repo}/settings"));
        let got = sections(&page);
        let got: Vec<&str> = got
            .iter()
            .map(String::as_str)
            .filter(|i| ids.contains(i))
            .collect();
        assert_eq!(got, ids, "{repo}: {page}");
        for id in [
            "s-upstream",
            "s-copy",
            "s-sched",
            "s-fresh",
            "s-offline",
            "s-members",
            "s-sign",
        ] {
            let has = page.contains(&format!("id=\"{id}\""));
            assert_eq!(has, ids.contains(&id), "{repo} {id}: {page}");
        }
        for id in ids {
            assert!(
                page.contains(&format!("<a href=\"#{id}\">")),
                "{repo} {id}: {page}"
            );
        }
        assert!(page.contains("id=\"set-form\""), "{repo}: {page}");
        assert!(
            page.contains("class=\"savebar\" id=\"set-bar\""),
            "{repo}: {page}"
        );
        // Every field of its format is there once, as a control of the
        // form (its name, the form named).
        assert!(
            page.contains("name=\"description\" form=\"set-form\""),
            "{repo}: {page}"
        );
    }
    let px = boss.text("/r/px/settings");
    let host = dead.trim_start_matches("http://").trim_end_matches('/');
    let ask = format!("Ask {host} for new versions at most every");
    assert!(px.contains(&ask), "{px}");
    assert!(px.contains("Password for the upstream"), "{px}");
    let mir = boss.text("/r/mir/settings");
    assert!(mir.contains("hx-post=\"/c/schedules/mir\""), "{mir}");
    // Trusted publishing only where uploads reach: not a proxy, not a
    // mirror.
    for (repo, page) in [("px", &px), ("mir", &mir)] {
        assert!(!page.contains("id=\"repo-trust\""), "{repo}: {page}");
    }
    let grp = boss.text("/r/grp/settings");
    assert!(grp.contains("id=\"repo-trust\""), "{grp}");
    assert!(
        grp.contains("<li>fl <span class=\"kind\">Hosted</span></li>"),
        "{grp}"
    );
    assert!(
        grp.contains("Reading through this address needs read access here"),
        "{grp}"
    );
    let web = boss.text("/r/web/settings");
    assert!(
        web.contains("Admins of the server can always do everything."),
        "{web}"
    );
    assert!(web.contains("Keep the last <input"), "{web}");

    // The schedule's sentence, saved at once and said with its runs.
    let (t, _, said) = sent(
        &boss,
        "/c/schedules/mir",
        &[("every", "day"), ("at", "04:30")],
    );
    assert!(t.contains("Saved the schedule."), "{t}");
    assert!(said.contains("Synced daily at 04:30. Next: "), "{said}");
    assert_eq!(
        s.json(&["repo", "show", "mir"])["settings"]["schedule"],
        "30 4 * * *"
    );
    sent(
        &boss,
        "/c/schedules/mir",
        &[("every", "6h"), ("at", "16:00")],
    );
    assert_eq!(
        s.json(&["repo", "show", "mir"])["settings"]["schedule"],
        "0 4/6 * * *"
    );
    let mir = boss.text("/r/mir/settings");
    assert!(mir.contains("<option value=\"6h\" selected>"), "{mir}");
    let (_, _, said) = sent(
        &boss,
        "/c/schedules/mir",
        &[("every", "custom"), ("schedule", "")],
    );
    assert!(said.contains("Type a schedule"), "{said}");
    assert_eq!(
        s.json(&["repo", "show", "mir"])["settings"]["schedule"],
        "0 4/6 * * *"
    );
}

/// A save from the settings sends only what changed (`_sparse`): a
/// switch not sent keeps its value; a value the engine refuses comes
/// back naming its field, and nothing is saved; the preview of what
/// the rules would remove takes the numbers typed and saves nothing.
#[test]
fn console_settings_save_only_what_changed() {
    let s = Server::start();
    s.add_repo("fl files label_note_required=true");
    for n in 1..=3 {
        s.upload_text("fl", &format!("hello/{n}.0.0/hello.txt"), "hello");
    }
    let boss = Console::admin(&s, "boss");
    let show = || s.json(&["repo", "show", "fl"])["settings"].clone();
    let said = boss.send(
        "/c/r/fl/settings",
        &[("_sparse", "1"), ("description", "Hello")],
    );
    assert!(said.contains("Saved."), "{said}");
    let now = show();
    assert_eq!(now["description"], "Hello");
    assert_eq!(now["label_note_required"], true, "{now}");
    // A switch sent off is off.
    let said = boss.send(
        "/c/r/fl/settings",
        &[("_sparse", "1"), ("label_note_required", "false")],
    );
    assert!(said.contains("Saved."), "{said}");
    assert_eq!(show()["label_note_required"], false);
    assert_eq!(show()["description"], "Hello");
    // Refused: said with its field, nothing changed.
    let said = boss.send(
        "/c/r/fl/settings",
        &[
            ("_sparse", "1"),
            ("keep_days", "abc"),
            ("description", "Other"),
        ],
    );
    assert!(
        said.contains("class=\"error\" data-field=\"keep_days\""),
        "{said}"
    );
    assert_eq!(show()["description"], "Hello");
    // What the rules would remove: the saved ones, or those typed.
    let p = boss.text("/r/fl/settings");
    assert!(p.contains("With these rules, nothing would go now."), "{p}");
    assert!(p.contains("hx-get=\"/r/fl/settings/keep\""), "{p}");
    let typed = boss.text("/r/fl/settings/keep?keep_versions=0&keep_days=0");
    assert!(
        typed.contains("would go now.") && !typed.contains("nothing"),
        "{typed}"
    );
    assert_eq!(show()["keep_versions"], 50);
    let bad = boss.text("/r/fl/settings/keep?keep_versions=x");
    assert!(bad.contains("Enter whole numbers"), "{bad}");
}

/// The upstream's password from a proxy's settings: set, replaced and
/// removed at once by its admins, each said; its value is never in a
/// page or an answer.
#[test]
fn console_settings_upstream_password() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo(&format!("px files proxy upstream={dead}"));
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/px/settings");
    assert!(
        page.contains(
            "None <button class=\"btn small\" type=\"button\" data-modal=\"m-secret\">Set…</button>"
        ),
        "{page}"
    );
    assert!(page.contains("type=\"password\" name=\"secret\""), "{page}");
    let mut answers = String::new();
    let (t, h, said) = sent(
        &boss,
        "/c/r/px/secret",
        &[
            ("kind", "basic"),
            ("user", "hello"),
            ("secret", "made-up-one"),
        ],
    );
    assert!(t.contains("Set the password."), "{t}");
    assert!(h.contains("HX-Retarget=#set-secret"), "{h}");
    assert!(
        said.contains("Saved: a user and password, set by boss"),
        "{said}"
    );
    answers.push_str(&said);
    let (t, _, said) = sent(
        &boss,
        "/c/r/px/secret",
        &[("kind", "bearer"), ("secret", "made-up-two")],
    );
    assert!(t.contains("Replaced the password."), "{t}");
    assert!(said.contains("Saved: a token, set by boss"), "{said}");
    answers.push_str(&said);
    for p in [
        "/r/px/settings",
        "/r/px",
        "/r/px?tab=settings",
        "/r/px/access",
    ] {
        answers.push_str(&boss.text(p));
    }
    assert!(!answers.contains("made-up"), "{answers}");
    let (t, _, said) = sent(&boss, "/c/r/px/secret/delete", &[]);
    assert!(t.contains("Removed the password."), "{t}");
    assert!(said.contains("Set…"), "{said}");
    let (_, _, said) = sent(&boss, "/c/r/px/secret/delete", &[]);
    assert!(said.contains("class=\"error\""), "{said}");
}

/// Who can use it, from the settings: a role changed at once and said,
/// a grant removed with Undo; the section drawn again in place.
#[test]
fn console_settings_grants() {
    let s = Server::start();
    s.add_repo("web files");
    s.add_user("dev", &[]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/web/settings");
    assert!(
        page.contains("data-modal=\"m-give\">Give access…</button>"),
        "{page}"
    );
    assert!(
        page.contains("<option value=\"user:dev\">dev (person)</option>"),
        "{page}"
    );
    let (t, h, said) = sent(
        &boss,
        "/c/r/web/grants",
        &[("subject", "user:dev"), ("role", "read")],
    );
    assert!(t.contains("dev can read it now."), "{t}");
    assert!(
        h.contains("HX-Retarget=#s-access HX-Reswap=outerHTML"),
        "{h}"
    );
    assert!(
        said.contains("<b>dev</b> <span class=\"kind\">person</span>"),
        "{said}"
    );
    let (t, _, said) = sent(
        &boss,
        "/c/r/web/grants",
        &[("subject", "user:dev"), ("role", "write")],
    );
    assert!(t.contains("dev can upload now."), "{t}");
    assert!(
        said.contains("<option value=\"write\" selected>Can upload</option>"),
        "{said}"
    );
    let (t, _, said) = sent(&boss, "/c/r/web/grants/user%3Adev/delete", &[]);
    assert!(t.contains("Removed dev.") && t.contains("Undo"), "{t}");
    assert!(t.contains("\"role\":\"write\""), "{t}");
    assert!(!said.contains("What dev can do"), "{said}");
    let shown = s.pkgpod("grant list web");
    assert!(!shown.contains("user:dev"), "{shown}");
}

/// The address warning's hooks, and who may change addresses: a server
/// admin is told which address clients would lose; a repository's admin
/// sees it off. Delete asks the name typed; Copy and Delete are server
/// admins'.
#[test]
fn console_settings_address_and_delete() {
    let s = Server::start();
    s.add_repo("web files");
    s.add_repo("gone files");
    s.pkgpod("repo set web urls=http://pkg.example.org/web/");
    s.add_user("lead", &[("web", "admin")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/web/settings");
    let urls = "name=\"urls\" form=\"set-form\" value=\"http://pkg.example.org/web/\" data-old=\"http://pkg.example.org/web/\"";
    assert!(page.contains(urls), "{page}");
    assert!(page.contains("id=\"set-urls-warn\" hidden"), "{page}");
    // Lane c (P10c): Delete asks at once what goes (a mirror's tick
    // first); off, saying why, to who may not.
    let del = "hx-post=\"/c/r/web/delete\" hx-target=\"#set-end-said\">Delete repository…</button>";
    assert!(page.contains(del), "{page}");
    let lead = Console::login(&s, "lead", "lead-password");
    let mine = lead.text("/r/web/settings");
    assert!(mine.contains("Server admins change it."), "{mine}");
    assert!(
        !mine.contains("m-delete") && !mine.contains("m-copyrepo"),
        "{mine}"
    );
    let off = "<button class=\"btn small danger\" type=\"button\" disabled>Delete repository…</button><span class=\"why-off\">Only server admins delete a repository.</span>";
    assert!(mine.contains(off), "{mine}");
    let said = boss.send("/c/r/gone/delete", &[("confirm", "gon")]);
    assert!(said.contains("Type the repository"), "{said}");
    assert!(s.cli(&["repo", "show", "gone"]).is_ok());
    // Lane d (P10b): what it loses, then its button (the form again
    // with the confirm id).
    let asked = boss.send("/c/r/gone/delete", &[("confirm", "gone")]);
    assert!(console_confirm_id(&asked).is_some(), "{asked}");
    assert!(s.cli(&["repo", "show", "gone"]).is_ok());
    // Lane c (P10c): asked with no name, the name is typed in the
    // modal that lists what goes; its id with another name deletes
    // nothing.
    let asked = boss.send("/c/r/gone/delete", &[]);
    assert!(asked.contains("data-typed=\"gone\""), "{asked}");
    assert!(
        asked.contains("Installs from gone fail after this."),
        "{asked}"
    );
    let id = console_confirm_id(&asked).unwrap_or_else(|| panic!("{asked}"));
    let wrong = [("confirm", "gon"), ("confirm_id", id.as_str())];
    let said = boss.send("/c/r/gone/delete", &wrong);
    assert!(said.contains("Type the repository"), "{said}");
    let none = [("confirm_id", id.as_str())];
    let said = boss.send("/c/r/gone/delete", &none);
    assert!(said.contains("Type the repository"), "{said}");
    assert!(s.cli(&["repo", "show", "gone"]).is_ok());
    let again = [("confirm", "gone"), ("confirm_id", id.as_str())];
    let (_, h, said) = sent(&boss, "/c/r/gone/delete", &again);
    assert!(
        said.contains("deleted") && h.contains("HX-Redirect=/repos"),
        "{h} {said}"
    );
    assert!(s.cli(&["repo", "show", "gone"]).is_err());
}

/// Where a repository without an address is reached, as the serving
/// listener is bound (here the loopback: said to be this machine alone,
/// to server admins with what to do of it; its address alike to every
/// reader, as How to install gives it), or the host page's address
/// where one lists such repositories at its root; not the console's
/// host name with the listener's port.
#[test]
fn console_settings_address_as_the_listener_is() {
    let s = Server::start();
    s.add_repo("web files");
    s.add_repo("tools files");
    s.add_user("rd", &[("web", "read")]);
    s.add_user("ra", &[("web", "admin")]);
    let boss = Console::admin(&s, "boss");
    let here = |name: &str| {
        format!(
            "Without one it is at http://127.0.0.1:{}/{name}/, on this machine alone: \
             behind your proxy, give it its own address.",
            s.serve_port
        )
    };
    let page = boss.text("/r/web/settings");
    assert!(page.contains(&here("web")), "{page}");
    let new = boss.text("/new");
    let want = format!(
        "Part of its address: http://127.0.0.1:{}/<b id=\"new-prev\">name</b>/, on this \
         machine alone: behind your proxy, give it its own address</div>",
        s.serve_port
    );
    assert!(new.contains(&want), "{new}");
    let rd = Console::login(&s, "rd", "rd-password");
    let set = rd.text("/r/web/settings");
    let alike = format!(
        "Without one it is at http://127.0.0.1:{}/web/, on this machine alone.",
        s.serve_port
    );
    assert!(set.contains(&alike), "{set}");
    assert!(!set.contains("behind your proxy"), "{set}");
    // Its admin, who cannot give it an address, is told the same.
    let ra = Console::login(&s, "ra", "ra-password");
    let theirs = ra.text("/r/web/settings");
    assert!(theirs.contains(&alike), "{theirs}");
    assert!(!theirs.contains("behind your proxy"), "{theirs}");
    let usage = rd.text("/r/web/use");
    let used = format!("http://127.0.0.1:{}/web/", s.serve_port);
    assert!(usage.contains(&used), "{usage}");

    // A host page lists them at its root: its address.
    s.pkgpod("host set pkg.example.org --title Packages");
    let page = boss.text("/r/web/settings");
    assert!(
        page.contains("Without one it is at http://pkg.example.org/web/."),
        "{page}"
    );
    let set = rd.text("/r/web/settings");
    assert!(
        set.contains("Without one it is at http://pkg.example.org/web/."),
        "{set}"
    );
    let new = boss.text("/new");
    assert!(
        new.contains(
            "Part of its address: http://pkg.example.org/<b id=\"new-prev\">name</b>/</div>"
        ),
        "{new}"
    );
    // Behind the proxy the console is behind: over the console's scheme.
    s.cli(&[
        "settings",
        "set",
        "--console-url",
        "https://pod.example.org",
    ])
    .unwrap();
    let set = rd.text("/r/web/settings");
    let https = "Without one it is at https://pkg.example.org/web/.";
    assert!(set.contains(https), "{set}");
    s.cli(&["settings", "set", "--console-url", ""]).unwrap();
    // Not where a repository has the host's root.
    s.pkgpod("repo set web urls=http://pkg.example.org/");
    let page = boss.text("/r/tools/settings");
    assert!(page.contains(&here("tools")), "{page}");
}

/// Readers and writers have no Settings tab; what they could read of a
/// repository's settings is there, off, saying who may change it, with
/// no form, no grants and no upstream; their changes are refused.
#[test]
fn console_settings_off_for_readers_and_writers() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    s.add_repo("web files");
    s.add_repo(&format!("px files proxy upstream={dead}"));
    s.add_repo("grp files group members=web");
    s.add_user("rd", &[("web", "read"), ("px", "read"), ("grp", "read")]);
    s.add_user("wr", &[("web", "write"), ("px", "write"), ("grp", "write")]);
    let boss = Console::admin(&s, "boss");
    for repo in ["web", "px", "grp"] {
        assert!(
            boss.text(&format!("/r/{repo}")).contains(">Settings</a>"),
            "{repo}"
        );
    }
    let host = dead.trim_start_matches("http://").trim_end_matches('/');
    for user in ["rd", "wr"] {
        let c = Console::login(&s, user, &format!("{user}-password"));
        for repo in ["web", "px", "grp"] {
            let page = c.text(&format!("/r/{repo}"));
            assert!(!page.contains(">Settings</a>"), "{user} {repo}: {page}");
            let set = c.text(&format!("/r/{repo}/settings"));
            for want in [
                "<fieldset class=\"set-ro\" disabled>",
                "Changing them needs the admin role.",
            ] {
                assert!(set.contains(want), "{user} {repo} {want}: {set}");
            }
            for not in [
                "id=\"set-form\"",
                "/grants",
                "/secret",
                "m-delete",
                "id=\"s-access\"",
            ] {
                assert!(!set.contains(not), "{user} {repo} {not}: {set}");
            }
            let said = c.send(
                &format!("/c/r/{repo}/settings"),
                &[("_sparse", "1"), ("description", "Theirs")],
            );
            assert!(said.contains("class=\"error\""), "{user} {repo}: {said}");
        }
        // A proxy's upstream: to who may write it, not to its readers.
        let px = c.text("/r/px/settings");
        assert_eq!(px.contains(host), user == "wr", "{user}: {px}");
        let said = c.send(
            "/c/r/px/secret",
            &[("kind", "bearer"), ("secret", "made-up")],
        );
        assert!(said.contains("class=\"error\""), "{user}: {said}");
    }
    let rd = Console::login(&s, "rd", "rd-password");
    let px = rd.text("/r/px/settings");
    assert!(px.contains("Ask the upstream for new versions"), "{px}");
    assert_eq!(
        s.json(&["repo", "show", "web"])["settings"]["description"],
        ""
    );
}

/// A group's admin with no role on one of its members still sees it
/// (its name, in the list and the textarea) and keeps it: a move of
/// another member, and the members' textarea saved as it is shown,
/// leave it in the group, where it was.
#[test]
fn console_group_admin_keeps_a_member_it_cannot_read() {
    let s = Server::start();
    s.add_repo("theirs files");
    s.add_repo("ours files");
    s.add_repo("both files group members=theirs,ours");
    s.add_user("lead", &[("both", "admin"), ("ours", "read")]);
    let lead = Console::login(&s, "lead", "lead-password");
    let page = lead.text("/r/both/settings");
    assert!(page.contains("theirs\nours</textarea>"), "{page}");
    let said = lead.send(
        "/c/r/both/settings",
        &[("_sparse", "1"), ("members", "ours,theirs")],
    );
    assert!(said.contains("Saved."), "{said}");
    let v = s.json(&["repo", "show", "both"]);
    assert_eq!(
        v["settings"]["members"],
        serde_json::json!(["ours", "theirs"]),
        "{v}"
    );
    let page = lead.text("/r/both/settings");
    let text = page
        .split("id=\"set-members\"")
        .nth(1)
        .and_then(|t| t.split('>').nth(1))
        .and_then(|t| t.split("</textarea").next())
        .unwrap_or_default()
        .to_string();
    let said = lead.send(
        "/c/r/both/settings",
        &[("_sparse", "1"), ("members", text.as_str())],
    );
    assert!(said.contains("Saved."), "{said}");
    let v = s.json(&["repo", "show", "both"]);
    assert_eq!(
        v["settings"]["members"],
        serde_json::json!(["ours", "theirs"]),
        "{v}"
    );
}

/// A save says so to the page (pkgpod-saved), which then draws its
/// head again from the repository's page, where the new description and
/// who can read it are; a refused save says nothing of the kind.
#[test]
fn console_settings_save_has_the_head_drawn_again() {
    let s = Server::start();
    s.add_repo("fl files");
    let boss = Console::admin(&s, "boss");
    let (t, _, said) = sent(
        &boss,
        "/c/r/fl/settings",
        &[
            ("_sparse", "1"),
            ("description", "Hello packages"),
            ("visibility", "public"),
        ],
    );
    assert!(said.contains("Saved."), "{said}");
    let t: serde_json::Value = serde_json::from_str(&t).unwrap();
    assert_eq!(t["pkgpod-saved"], true, "{t}");
    let page = boss.text("/r/fl?tab=settings");
    let head = page
        .split("<div class=\"head\">")
        .nth(1)
        .and_then(|h| h.split("<div class=\"acts\">").next())
        .unwrap_or_default();
    assert!(
        head.contains("Hello packages.") && head.contains("Public: anyone can install them"),
        "{head}"
    );
    let (t, _, said) = sent(
        &boss,
        "/c/r/fl/settings",
        &[("_sparse", "1"), ("keep_days", "abc")],
    );
    assert!(said.contains("data-field=\"keep_days\""), "{said}");
    assert!(!t.contains("pkgpod-saved"), "{t}");
}

// Lane c (P10c).
/// Give access's fourth role: given as an admin grant that may not
/// delete for good; off, saying why, to who may not delete for good.
#[test]
fn console_grant_manage_not_delete_for_good() {
    let s = Server::start();
    s.add_repo("web files");
    s.add_user("dev", &[]);
    s.add_user("keep", &[]);
    s.add_user("lead", &[]);
    s.add_user("ann", &[]);
    s.pkgpod("grant set web user:lead admin --no-destroy");
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/web/access");
    assert!(page.contains("value=\"admin-keep\""), "{page}");
    assert!(page.contains("value=\"admin-destroy\""), "{page}");
    assert!(page.contains("Can manage, not delete for good"), "{page}");
    let (t, _, said) = sent(
        &boss,
        "/c/r/web/grants",
        &[("subject", "user:dev"), ("role", "admin-keep")],
    );
    assert!(
        t.contains("dev can manage it, not delete for good, now."),
        "{t}"
    );
    assert!(
        said.contains(
            "<option value=\"admin-keep\" selected>Can manage, not delete for good</option>"
        ),
        "{said}"
    );
    let list = s.json(&["grant", "list", "web"]);
    let dev = list
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["subject"] == "user:dev")
        .unwrap_or_else(|| panic!("{list}"))
        .clone();
    assert_eq!(
        (dev["role"].as_str(), dev["destroy"].as_bool()),
        (Some("admin"), Some(false)),
        "{list}"
    );
    let page = boss.text("/r/web/access");
    assert!(
        page.contains("<td>dev</td><td><span class=\"tag\">admin, not delete for good</span>"),
        "{page}"
    );
    // Removed, its Undo gives it back as it was.
    let (t, _, _) = sent(&boss, "/c/r/web/grants/user%3Adev/delete", &[]);
    assert!(
        t.contains("\"role\":\"admin\"") && t.contains("\"destroy\":\"false\""),
        "{t}"
    );
    let (t, _, _) = sent(
        &boss,
        "/c/r/web/grants",
        &[
            ("subject", "user:dev"),
            ("role", "admin"),
            ("destroy", "false"),
        ],
    );
    assert!(
        t.contains("dev can manage it, not delete for good, now."),
        "{t}"
    );

    // One who may not delete for good gives the fourth, not "Can manage".
    let lead = Console::login(&s, "lead", "lead-password");
    let mine = lead.text("/r/web/access");
    assert!(
        mine.contains(
            "Only a server admin, or someone who may delete for good here, can give this."
        ),
        "{mine}"
    );
    let (t, _, _) = sent(
        &lead,
        "/c/r/web/grants",
        &[("subject", "user:keep"), ("role", "admin-keep")],
    );
    assert!(
        t.contains("keep can manage it, not delete for good, now."),
        "{t}"
    );
    // "Can manage" is refused them (403), said in place.
    let (_, _, said) = sent(
        &lead,
        "/c/r/web/grants",
        &[("subject", "user:keep"), ("role", "admin-destroy")],
    );
    assert!(said.contains("class=\"error\""), "{said}");
    let (_, _, said) = sent(
        &lead,
        "/c/r/web/grants",
        &[
            ("subject", "user:keep"),
            ("role", "admin"),
            ("destroy", "true"),
        ],
    );
    assert!(said.contains("class=\"error\""), "{said}");
    // Lane c (P10e): an admin grant whose form does not say it deletes
    // for good does not, and is theirs to give.
    let (t, _, _) = sent(
        &lead,
        "/c/r/web/grants",
        &[("subject", "user:ann"), ("role", "admin")],
    );
    assert!(
        t.contains("ann can manage it, not delete for good, now."),
        "{t}"
    );
    let list = s.json(&["grant", "list", "web"]);
    let ann = list
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["subject"] == "user:ann");
    assert_eq!(
        ann.map(|g| (g["role"].clone(), g["destroy"].clone())),
        Some((serde_json::json!("admin"), serde_json::json!(false))),
        "{list}"
    );
    // Keeping fewer versions deletes for good: not saved, saying why.
    s.pkgpod("repo set web keep_versions=10 keep_days=0");
    for n in ["a", "b", "c"] {
        s.upload_text("web", &format!("{n}.txt"), n);
    }
    let said = lead.send(
        "/c/r/web/settings",
        &[("_sparse", "1"), ("keep_versions", "1")],
    );
    assert!(
        said.contains("Not saved") && said.contains("does not let you delete for good"),
        "{said}"
    );
    assert!(!said.contains("data-confirm"), "{said}");
}
