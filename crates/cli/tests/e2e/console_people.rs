// SPDX-License-Identifier: AGPL-3.0-only

//! Lane b (P10c): the console's People (how each signs in, their tokens,
//! locking out by the offboard plan), the access review, the Make a
//! token drawer and the home page's lines of them.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// A host's token from master token `master`, by the API.
fn host_token(s: &Server, master: &str, host: &str) {
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/tokens/host", s.api))
        .bearer_auth(master)
        .json(&json!({ "host": host }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{host}");
}

/// The ids of `user`'s tokens named `name`, as a server admin lists
/// them.
fn token_ids(s: &Server, name: &str) -> Vec<i64> {
    let pw = admin_password(s);
    let (_, v, _) = call(
        s,
        Method::GET,
        "/api/v1/tokens?all=true",
        As::User("admin", &pw),
        Value::Null,
    );
    v.as_array()
        .unwrap()
        .iter()
        .filter(|t| t["name"] == name)
        .map(|t| t["id"].as_i64().unwrap())
        .collect()
}

/// The access review at the console: the flagged rows first, all of
/// them asked; a master token with its host tokens under it, deleted
/// with them; a grant removed in place; a repository's admin sees its
/// own and may not remove what is given on every repository; one who
/// administers nothing has no review; the CSV of the same rows. Home
/// tells server admins of the server admins with a password alone, and
/// a master's owner that its host tokens end with it.
#[test]
fn people_access_review_and_home_lines() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("acme files");
    s.add_user("lead", &[("hello", "admin")]);
    s.add_user("dev", &[("hello", "write"), ("acme", "write")]);
    s.add_user("reader", &[("acme", "read")]);
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let ask = json!({"name": "apt-hosts", "kind": "master", "repos": ["hello"], "expires_days": 3});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", admin, ask);
    assert_eq!(st, 201, "{v}");
    let master = v["token"].as_str().unwrap().to_string();
    for h in ["build-01", "build-02"] {
        host_token(&s, &master, h);
    }
    let ask = json!({"name": "stale", "repos": ["hello"]});
    let dev = As::User("dev", "dev-password");
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", dev, ask);
    assert_eq!(st, 201, "{v}");

    // Home: the server admins with a password alone, to server admins.
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    let line = "<b>admin and boss</b> are server admins who sign in with a password alone</span> \
                <a href=\"/people/review\">Review access</a>";
    assert!(home.contains(line), "{home}");
    let lead = Console::login(&s, "lead", "lead-password");
    assert!(!lead.text("/").contains("password alone"));
    // A master that ends soon: its host tokens end with it.
    let me = Console::login(&s, "admin", &pw);
    let home = me.text("/");
    assert!(
        home.contains("<b>apt-hosts</b> your token ends in 3 days (")
            && home.contains("), and its 2 host tokens with it</span>"),
        "{home}"
    );

    // The review: flagged rows, a master with its hosts under it.
    let people = boss.text("/people");
    assert!(
        people.contains("<a class=\"btn\" href=\"/people/review\">Review access</a>"),
        "{people}"
    );
    let page = boss.text("/people/review");
    for want in [
        "<h1>Access review</h1>",
        "<span class=\"name\">admin</span><span class=\"sub\">Server admin</span>",
        "<span class=\"pill bad\">No second step</span>",
        "<span class=\"name\">dev/stale</span><span class=\"sub\">Token</span>",
        "<span class=\"pill warn\">Never used</span>",
        "<span class=\"pill warn\">Never expires</span>",
        "<tr class=\"host\" data-kind=\"host\">",
        "<span class=\"name\">admin/build-01</span><span class=\"sub\">Host token of apt-hosts</span>",
        "aria-pressed=\"true\">Flagged",
        "href=\"/people/review.csv\"",
        "<option>hello</option>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    // Not flagged (dev has signed in): shown when all are asked for.
    let _dev = Console::login(&s, "dev", "dev-password");
    let page = boss.text("/people/review");
    assert!(
        !page.contains("<span class=\"name\">user:dev</span>"),
        "{page}"
    );
    let all = boss.text("/people/review?show=all");
    assert!(all.contains("aria-pressed=\"true\">All"), "{all}");
    assert!(
        all.contains("<span class=\"name\">user:dev</span><span class=\"sub\">Grant</span>"),
        "{all}"
    );
    let csv = boss.get("/people/review.csv").send().unwrap();
    assert_eq!(csv.status().as_u16(), 200);
    let ty = csv.headers()["content-type"].to_str().unwrap().to_string();
    assert!(ty.starts_with("text/csv"), "{ty}");
    let csv = csv.text().unwrap();
    assert!(
        csv.starts_with("kind,subject,repository,role,detail,last_used,flags\n"),
        "{csv}"
    );
    // Lane p (P10e): where each reaches in the page's words, not `*`.
    assert!(
        csv.contains("\nhost,admin/build-01,hello,read,host token of apt-hosts,,never_used\n"),
        "{csv}"
    );
    assert!(
        csv.contains("\nadmin,user:boss,every repository,admin,a server admin,"),
        "{csv}"
    );
    assert!(!csv.contains(",*,"), "{csv}");

    // The master deleted from it: its host tokens with it, in one tbody;
    // lane p (P10e): asked first in the confirm panel.
    let m = token_ids(&s, "apt-hosts")[0];
    assert!(page.contains(&format!("<tbody id=\"tok-{m}\">")), "{page}");
    let del = format!("hx-post=\"/c/tokens/{m}/delete\" hx-target=\"#tokens-result\">Delete…");
    assert!(page.contains(&del), "{page}");
    master_deleted(&boss, m, "apt-hosts", &["build-01", "build-02"]);
    assert!(token_ids(&s, "apt-hosts").is_empty());
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/tokens?all=true",
        admin,
        Value::Null,
    );
    assert!(!v.to_string().contains("build-01"), "{v}");

    // A grant removed in place, by a repository's admin, who sees its
    // repository's alone.
    let theirs = lead.text("/people/review?show=all");
    assert!(
        theirs.contains("<span class=\"name\">dev/stale</span>"),
        "{theirs}"
    );
    assert!(!theirs.contains("acme"), "{theirs}");
    assert!(
        !theirs.contains("data-review-repo"),
        "one repository: {theirs}"
    );
    let form = [("repo", "hello"), ("subject", "user:dev")];
    assert_eq!(lead.send("/c/people/review/revoke", &form), "");
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/hello/grants",
        admin,
        Value::Null,
    );
    assert!(!v.to_string().contains("user:dev"), "{v}");
    let r = lead
        .post("/c/people/review/revoke")
        .form(&[("repo", "*"), ("subject", "user:reader")])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#review-result");
    assert!(r.text().unwrap().contains("class=\"error\""));
    // Who administers nothing has no review.
    let rd = Console::login(&s, "reader", "reader-password");
    assert!(!rd.text("/people").contains("/people/review"));
    let r = rd.get("/people/review").send().unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(
        r.text()
            .unwrap()
            .contains("the repositories you administer: none")
    );
}

/// Lane p (P10e): master token `m` (`name`, with host tokens `hosts`)
/// deleted from the console by `who`: asked first in the confirm panel,
/// which names each host, and kept until the panel's button sends its
/// id; then its rows go together and a toast says so.
fn master_deleted(who: &Console, m: i64, name: &str, hosts: &[&str]) {
    let path = format!("/c/tokens/{m}/delete");
    let r = who
        .post(&path)
        .form::<[(&str, &str); 0]>(&[])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#tokens-result");
    let asked = r.text().unwrap();
    let n = hosts.len();
    let title = format!("<h2>Delete {name} and its {n} host token");
    assert!(asked.contains(&title), "{asked}");
    for h in hosts {
        assert!(
            asked.contains(&format!("<li>host token {h}</li>")),
            "{asked}"
        );
    }
    assert!(asked.contains("This cannot be undone"), "{asked}");
    assert!(
        asked.contains(&format!(">Delete all {}</button>", n + 1)),
        "{asked}"
    );
    let id = console_confirm_id(&asked).expect("a confirm id");
    let r = who
        .post(&path)
        .form(&[("confirm_id", id.as_str())])
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let said = toast(&r);
    assert!(
        said.contains(&format!("Deleted {name} and its {n} host token")),
        "{said}"
    );
    let body = r.text().unwrap();
    assert!(
        body.contains(&format!("hx-swap-oob=\"delete:#tok-{m}\"")),
        "{body}"
    );
}

/// The toast an answer of the console carries, if one.
fn toast(r: &reqwest::blocking::Response) -> String {
    r.headers()
        .get("hx-trigger")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

/// People to a server admin: how each signs in (a password, a
/// directory's, an integration alone) and where they were last seen;
/// the person's drawer: their second step turned off, an account
/// unlinked (said first when it is the only way in, not refused), their
/// browsers logged out, their tokens with a master's host tokens under
/// it and what may delete for good, what they manage but may not delete
/// for good, the teams a group rule put them in; Lock out by the
/// offboard plan, applied once and refused for the last server admin;
/// Let back in gives back signing in alone. A team's admin is told why
/// they may not delete the team.
#[test]
fn people_sign_in_drawer_and_lock_out() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("acme files");
    s.add_user("bob", &[("hello", "write")]);
    s.add_user("lead", &[("hello", "admin"), ("acme", "admin")]);
    s.add_user("carol", &[("acme", "write")]);
    s.add_user("erin", &[("acme", "read")]);
    s.pkgpod("team create devs --admin lead");
    s.pkgpod("team add devs erin");
    // bob signed in before he had a second step.
    let _bob = Console::login(&s, "bob", "bob-password");
    // carol signs in with a directory's password, erin with an
    // integration alone (neither has one here); bob has an
    // authenticator app; a group rule put erin in devs.
    sql(
        &s,
        "INSERT INTO idps (name, kind, config, created) VALUES ('corp', 'ldap', '{}', 0);
         INSERT INTO idps (name, kind, config, created) VALUES ('hub', 'github', '{}', 0);
         UPDATE users SET password = NULL WHERE name IN ('carol', 'erin');
         INSERT INTO identities (user, idp, subject, username, created)
           SELECT u.id, i.id, 'c1', 'carol', 0 FROM users u, idps i
           WHERE u.name = 'carol' AND i.name = 'corp';
         INSERT INTO identities (user, idp, subject, username, created)
           SELECT u.id, i.id, 'e1', 'erin-gh', 0 FROM users u, idps i
           WHERE u.name = 'erin' AND i.name = 'hub';
         INSERT INTO user_totp (user, seed, confirmed, created)
           SELECT id, x'00', 1, 0 FROM users WHERE name = 'bob';
         UPDATE team_members SET source = (SELECT id FROM idps WHERE name = 'hub')
           WHERE user = (SELECT id FROM users WHERE name = 'erin');",
    );
    // lead's tokens: one that may delete for good, a master with a host.
    let lead_as = As::User("lead", "lead-password");
    let ask = json!({"name": "prune", "role": "admin", "repos": ["hello"], "destroy": true, "expires_days": 5});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", lead_as, ask);
    assert_eq!(st, 201, "{v}");
    let ask = json!({"name": "lab-hosts", "kind": "master", "repos": ["acme"]});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", lead_as, ask);
    assert_eq!(st, 201, "{v}");
    host_token(&s, v["token"].as_str().unwrap(), "lab-01");
    // lead manages acme but may not delete there for good.
    sql(
        &s,
        "UPDATE grants SET destroy = 0 WHERE user = (SELECT id FROM users WHERE name = 'lead')
           AND repo = (SELECT id FROM repos WHERE name = 'acme');",
    );

    // Where bob's browser was last seen from.
    sql(
        &s,
        "UPDATE sessions SET addr = '192.0.2.7'
           WHERE user = (SELECT id FROM users WHERE name = 'bob');",
    );
    let boss = Console::admin(&s, "boss");
    let people = boss.text("/people");
    for want in [
        "<th>Signs in with</th>",
        "<td>Person</td><td>Password, then app</td>",
        "<td>Person</td><td>corp password</td>",
        "<td>Person, in devs</td><td>hub <span class=\"kind\">(no password)</span></td>",
        "<td>Master token, of 1 host</td><td></td>",
        "<span class=\"pill warn\">Never used</span>",
    ] {
        assert!(people.contains(want), "{want}: {people}");
    }
    assert!(
        people.contains("just now<span class=\"sub\">192.0.2.7</span>"),
        "{people}"
    );

    // carol's drawer: the directory's password, a local one folded;
    // her one link is her only way in.
    let carol = boss.text("/people/rights?subject=user:carol");
    for want in [
        "corp's: they change it in the directory.",
        "<summary>Give them a password here instead…</summary>",
        "leaving corp no longer locks them out.",
        "corp carol: their only way in, not used yet.",
        "This person can no longer sign in: it is their only way in.",
        "Off. This server does not ask it.",
        "Signed in nowhere.",
        "href=\"/people/carol/offboard\">Lock out…</a>",
        "lock them out instead</a>",
    ] {
        assert!(carol.contains(want), "{want}: {carol}");
    }
    let erin = boss.text("/people/rights?subject=user:erin");
    for want in [
        "Off. Not asked: hub asks its own.",
        "Put there by hub's group rules",
        "<summary>Give one…</summary>",
    ] {
        assert!(erin.contains(want), "{want}: {erin}");
    }
    // Unlinked though it was carol's only way in.
    let id = carol
        .split("/c/users/carol/identities/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let r = boss
        .post(&format!("/c/users/carol/identities/{id}/delete"))
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#who-body");
    // Lane p (P10e): and told she has no way in now, with the fix.
    assert!(
        toast(&r).contains(
            "Unlinked an account of carol: they have no way to sign in now. Give them a \
             password, then they link their accounts again."
        ),
        "{}",
        toast(&r)
    );
    let after = r.text().unwrap();
    assert!(!after.contains("corp carol"), "{after}");
    assert!(after.contains("None."), "{after}");

    // bob's second step turned off, his browsers logged out.
    let bob = boss.text("/people/rights?subject=user:bob");
    for want in [
        "On: authenticator app, 0 recovery codes left.",
        "Turn off…</button>",
        "Signed in on 1.",
        "Log out everywhere</button>",
    ] {
        assert!(bob.contains(want), "{want}: {bob}");
    }
    let r = boss.post("/c/users/bob/two-step/delete").send().unwrap();
    let said = toast(&r);
    assert!(
        said.contains("Turned off two-step sign-in for bob: the authenticator app."),
        "{said}"
    );
    assert!(
        r.text()
            .unwrap()
            .contains("Off. This server does not ask it.")
    );
    let r = boss.post("/c/users/bob/sessions/delete").send().unwrap();
    assert!(toast(&r).contains("Logged bob out of 1 browser."));
    assert!(r.text().unwrap().contains("Signed in nowhere."));
    assert_eq!(_bob.get("/").send().unwrap().status().as_u16(), 303);

    // lead's tokens, a master's host under it; what lead manages but
    // may not delete for good.
    let lead = boss.text("/people/rights?subject=user:lead");
    for want in [
        "Manage hello <span class=\"pill bad\">Deletes for good</span><span class=\"sub\">expires in 5 days</span>",
        "lab-hosts <span class=\"pill\">Master</span>",
        "Hands out tokens that read acme",
        "<tr class=\"host\">",
        "<td class=\"name\">lab-01</td>",
        "<td>Manage, not delete for good</td>",
    ] {
        assert!(lead.contains(want), "{want}: {lead}");
    }
    // Lane p (P10e): the master and its host go together, asked first.
    let lab = token_ids(&s, "lab-hosts")[0];
    let del = format!("hx-post=\"/c/tokens/{lab}/delete\" hx-target=\"#tokens-result\">");
    assert!(
        lead.contains(&format!("<tbody id=\"tok-{lab}\">")),
        "{lead}"
    );
    assert!(lead.contains(&del), "{lead}");
    assert!(!lead.contains("hx-target=\"closest tbody\""), "{lead}");

    // A team's admin is told why the team's Delete is off.
    let lc = Console::login(&s, "lead", "lead-password");
    let team = lc.text("/people/rights?subject=team:devs");
    assert!(
        team.contains("disabled>Delete the team…</button><span class=\"why-off\">Only server admins delete a team. You can take everyone out.</span>"),
        "{team}"
    );
    // Lock out is a server admin's.
    assert_eq!(
        lc.get("/people/bob/offboard")
            .send()
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // Lock out: the plan, applied once.
    let plan = boss.text("/people/lead/offboard");
    for want in [
        "<h1>Lock lead out</h1>",
        "<b>Locks lead out</b>",
        "<b>Deletes 3 tokens</b>",
        "lab-hosts (a master token, and its host token lab-01)",
        "prune (may delete for good)",
        "<b>Tokens go for good.</b>",
        "hx-post=\"/c/users/lead/offboard\"",
        "pkgpod user offboard lead",
    ] {
        assert!(plan.contains(want), "{want}: {plan}");
    }
    // Lane y (P10d): a linked account is kept until they are let back in.
    let plan = boss.text("/people/erin/offboard");
    for want in [
        "<b>Keeps 1 linked account until they are let back in</b>",
        "hub erin-gh. While erin is locked out",
        "Letting erin back in unlinks it.",
        "<b>Links do not come back.</b>",
    ] {
        assert!(plan.contains(want), "{want}: {plan}");
    }
    let done = boss.send("/c/users/lead/offboard", &[]);
    assert!(
        done.contains("Locked lead out: logged out 1 browser and deleted 3 tokens."),
        "{done}"
    );
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/users",
        As::User("admin", &admin_password(&s)),
        Value::Null,
    );
    let lead = v
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "lead")
        .unwrap();
    assert_eq!(lead["disabled"], true, "{v}");
    assert!(token_ids(&s, "prune").is_empty() && token_ids(&s, "lab-hosts").is_empty());
    let lead = boss.text("/people/rights?subject=user:lead");
    assert!(
        lead.contains(
            "tokens deleted when they were locked out do not come back, and their linked \
             accounts are unlinked."
        ),
        "{lead}"
    );
    assert!(lead.contains(">Let back in</button>"), "{lead}");

    // The last server admin who can sign in is not locked out.
    sql(&s, "UPDATE users SET disabled = 1 WHERE name = 'admin';");
    let me = boss.text("/people/boss/offboard");
    assert!(
        me.contains(
            "<b>Not possible now</b>: boss is the last admin; make another user admin first."
        ),
        "{me}"
    );
    assert!(
        me.contains("type=\"button\" disabled>Lock boss out</button>"),
        "{me}"
    );
    let r = boss.post("/c/users/boss/offboard").send().unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#offboard-result");
    assert!(r.text().unwrap().contains("class=\"error\""));
}

/// Lane p (P10e): Let back in of one who has no password leaves them no
/// way to sign in (their linked accounts go): warned of, not refused,
/// in the drawer before (with the browser's confirm) and after, in the
/// API's answer (`no_way_in`) and by `pkgpod user set`; one with a
/// password is not warned.
#[test]
fn people_let_back_in_with_no_way_in() {
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    crate::twostep::gitea_integration(&s, "corp-sso");
    s.add_user("gus", &[]);
    s.add_user("hal", &[]);
    crate::twostep::passwordless(&s, "gus", "corp-sso");
    crate::twostep::passwordless(&s, "hal", "corp-sso");
    sql(&s, "UPDATE users SET password = 'x' WHERE name = 'hal';");
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let set = |who: &str, off: bool| {
        let path = format!("/api/v1/users/{who}");
        let (st, v, _) = call(&s, Method::PATCH, &path, admin, json!({"disabled": off}));
        assert_eq!(st, 200, "{v}");
        v
    };
    for who in ["gus", "hal"] {
        assert_eq!(set(who, true)["no_way_in"], false);
    }
    let v = set("gus", false);
    assert_eq!(
        (&v["identities_unlinked"], &v["no_way_in"]),
        (&json!(1), &json!(true)),
        "{v}"
    );
    let v = set("hal", false);
    assert_eq!(
        (&v["identities_unlinked"], &v["no_way_in"]),
        (&json!(1), &json!(false)),
        "{v}"
    );

    // The CLI prints it, with the fix.
    s.cli(&["user", "set", "gus", "--disabled", "true"])
        .unwrap();
    let out = s
        .cli_said(&["user", "set", "gus", "--disabled", "false"])
        .unwrap();
    assert!(
        out.contains(
            "warning: gus has no way to sign in: no password, and no linked account; give it a \
             password (pkgpod user set gus --password), then it links its accounts again"
        ),
        "{out}"
    );
    let out = s
        .cli(&["user", "set", "hal", "--disabled", "true"])
        .unwrap();
    assert!(!out.contains("no way to sign in"), "{out}");

    // The drawer: said before, asked by the browser, said after.
    s.cli(&["user", "set", "gus", "--disabled", "true"])
        .unwrap();
    let boss = Console::admin(&s, "boss");
    let gus = boss.text("/people/rights?subject=user:gus");
    for want in [
        "<b>They have no password here, so they would have no way to sign in:</b> give them one \
         first (Password, above), then they link their accounts again.",
        "hx-confirm=\"Let gus back in with no way to sign in? They have no password here, and \
         their linked accounts are unlinked. Give them a password first, or they cannot sign in \
         to link them again.\">Let back in</button>",
    ] {
        assert!(gus.contains(want), "{want}: {gus}");
    }
    let hal = boss.text("/people/rights?subject=user:hal");
    assert!(hal.contains(">Let back in</button>"), "{hal}");
    assert!(!hal.contains("no way to sign in"), "{hal}");
    let r = boss
        .post("/c/users/gus")
        .form(&[("disabled", "false")])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#who-body");
    assert!(
        toast(&r).contains(
            "gus has no way to sign in: give them a password, then they link their accounts again."
        ),
        "{}",
        toast(&r)
    );
    assert!(r.text().unwrap().contains("Can sign in."));
    let r = boss
        .post("/c/users/hal")
        .form(&[("disabled", "false")])
        .send()
        .unwrap();
    assert!(toast(&r).is_empty(), "{}", toast(&r));
    assert_eq!(r.headers()["hx-refresh"], "true");
}

/// Make a token: a master token for many hosts reads alone whatever the
/// form says, and its result is the command each host runs, with the
/// server's address (apt's file for one Debian repository); a token
/// limited to a repository may manage it and delete there for good,
/// where its maker may; who may delete nothing for good is not offered
/// the tick.
#[test]
fn people_make_a_token() {
    let s = Server::start();
    s.add_repo("debs deb sign=false");
    s.add_repo("hello files");
    s.add_user("lead", &[("hello", "admin")]);
    s.add_user("reader", &[("hello", "read")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/people");
    for want in [
        "hx-post=\"/c/tokens/make\"",
        "<input type=\"radio\" name=\"kind\" value=\"master\">",
        "<input type=\"checkbox\" name=\"destroy\" value=\"true\" data-may> It may also delete for good",
        "<option value=\"90\" selected>in 90 days</option>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let rd = Console::login(&s, "reader", "reader-password");
    let page = rd.text("/people");
    assert!(
        page.contains("<input type=\"checkbox\" name=\"destroy\" value=\"true\" disabled> It may also delete for good"),
        "{page}"
    );
    assert!(page.contains("You may delete nothing for good"), "{page}");

    // A master: read alone, though the form asked for more.
    let form = [
        ("name", "apt-hosts"),
        ("kind", "master"),
        ("role", "admin"),
        ("destroy", "true"),
        ("repos", "debs"),
        ("expires_days", "30"),
    ];
    let made = boss.send("/c/tokens/make", &form);
    let cmd = format!(
        "PKGPOD_URL={} PKGPOD_TOKEN=<span class=\"ph\">pkgpod_xxxx…</span> pkgpod token host \"$(hostname)\" --apt-auth ",
        s.api
    );
    assert!(made.contains("Token made."), "{made}");
    assert!(made.contains(&cmd), "{cmd}: {made}");
    assert!(
        made.contains(
            "/debs/ | sudo install -m 600 /dev/stdin /etc/apt/auth.conf.d/pkgpod-debs.conf"
        ),
        "{made}"
    );
    let pw = admin_password(&s);
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/tokens?all=true",
        As::User("admin", &pw),
        Value::Null,
    );
    let m = v
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "apt-hosts")
        .unwrap();
    assert_eq!(
        (&m["kind"], &m["role"], &m["destroy"]),
        (&json!("master"), &json!("read"), &json!(false)),
        "{m}"
    );
    // Of a files repository: the host's token printed.
    let form = [
        ("name", "file-hosts"),
        ("kind", "master"),
        ("repos", "hello"),
    ];
    let made = boss.send("/c/tokens/make", &form);
    assert!(
        made.contains("pkgpod token host \"$(hostname)\"</span>"),
        "{made}"
    );

    // lead's token that manages hello alone and may delete there.
    let lc = Console::login(&s, "lead", "lead-password");
    // Lane p (P10e): the tick with another role (sent without the
    // drawer's script) is refused, not dropped.
    let form = [
        ("name", "nope"),
        ("role", "write"),
        ("destroy", "true"),
        ("repos", "hello"),
    ];
    let said = lc.send("/c/tokens/make", &form);
    assert!(said.contains("destroy needs an admin token"), "{said}");
    assert!(token_ids(&s, "nope").is_empty());
    assert!(lc.text("/people").contains("value=\"true\" data-may>"));
    let form = [
        ("name", "prune"),
        ("kind", "user"),
        ("role", "admin"),
        ("destroy", "true"),
        ("repos", "hello"),
        ("expires_days", "7"),
    ];
    let made = lc.send("/c/tokens/make", &form);
    assert!(
        made.contains("run <code>pkgpod login</code> and paste it"),
        "{made}"
    );
    let token = made
        .split("<span class=\"copy-src\">")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
        .to_string();
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/tokens?all=true",
        As::User("admin", &pw),
        Value::Null,
    );
    let t = v
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "prune")
        .unwrap();
    assert_eq!(
        (&t["role"], &t["destroy"]),
        (&json!("admin"), &json!(true)),
        "{t}"
    );
    assert_eq!(t["repos"], json!(["hello"]), "{t}");
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/hello/grants",
        As::Token(&token),
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/debs/grants",
        As::Token(&token),
        Value::Null,
    );
    assert!(st == 403 || st == 404, "{st}");
}

/// Lane p (P10e): My account lists one's tokens as People does, a
/// master's host tokens under it, and makes them in the same Make a
/// token drawer (its tick offered where one may delete for good); a
/// master with host tokens is deleted with them there too, asked first.
#[test]
fn account_tokens_as_on_people() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("lead", &[("hello", "admin")]);
    s.add_user("reader", &[("hello", "read")]);
    let lead_as = As::User("lead", "lead-password");
    let ask = json!({"name": "lab-hosts", "kind": "master", "repos": ["hello"]});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", lead_as, ask);
    assert_eq!(st, 201, "{v}");
    host_token(&s, v["token"].as_str().unwrap(), "lab-01");
    let ask = json!({"name": "ci", "role": "write", "repos": ["hello"]});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", lead_as, ask);
    assert_eq!(st, 201, "{v}");
    let m = token_ids(&s, "lab-hosts")[0];
    let ci = token_ids(&s, "ci")[0];

    let lc = Console::login(&s, "lead", "lead-password");
    let page = lc.text("/account");
    for want in [
        "id=\"tokens\"",
        "<table class=\"table who-tokens\">",
        &format!("<tbody id=\"tok-{m}\">"),
        "<td class=\"name\">lab-hosts <span class=\"pill\">Master</span></td>",
        "Hands out tokens that read hello",
        "<tr class=\"host\">",
        "<td class=\"name\">lab-01</td>",
        "Upload to hello",
        &format!("hx-post=\"/c/tokens/{ci}/delete\" hx-target=\"closest tr\""),
        "Delete the token ci? Programs that use it are refused from now on.",
        "data-drawer=\"token-new\">Make a token</button>",
        "<aside class=\"drawer\" id=\"token-new\"",
        "hx-post=\"/c/tokens/make\"",
        "<input type=\"radio\" name=\"kind\" value=\"master\">",
        "value=\"true\" data-may> It may also delete for good",
        "<label><input type=\"checkbox\" name=\"repos\" value=\"hello\"> hello</label>",
        "It is listed under Tokens once this page is loaded again.",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    // 10b's form is gone; the list comes before the drawer.
    assert!(!page.contains("hx-post=\"/c/tokens\""), "{page}");
    assert!(
        page.find("/c/tokens/").unwrap() < page.find("/c/tokens/make").unwrap(),
        "{page}"
    );
    // Made from the drawer: shown once.
    let made = lc.send("/c/tokens/make", &[("name", "laptop"), ("repos", "hello")]);
    assert!(made.contains("Token made."), "{made}");
    assert!(
        lc.text("/account")
            .contains("<td class=\"name\">laptop</td>")
    );
    // Who may delete nothing for good is not offered the tick.
    let rd = Console::login(&s, "reader", "reader-password");
    let page = rd.text("/account");
    assert!(
        page.contains("value=\"true\" disabled> It may also delete for good"),
        "{page}"
    );
    assert!(
        page.contains("<p class=\"empty-hint\">No tokens.</p>"),
        "{page}"
    );

    master_deleted(&lc, m, "lab-hosts", &["lab-01"]);
    assert!(token_ids(&s, "lab-hosts").is_empty());
    assert!(!lc.text("/account").contains("lab-01"));
}
