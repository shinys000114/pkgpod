// SPDX-License-Identifier: AGPL-3.0-only

//! Teams and their admins: who changes a team's members, the last
//! admin, what a team admin reads, the audit log and the console.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// `pkgpod <line>` with token `tok`: its output, or why it failed.
fn cli_as(s: &Server, tok: &str, line: &str) -> Result<String, String> {
    let out = s
        .cmd()
        .env("PKGPOD_TOKEN", tok)
        .args(line.split_whitespace())
        .output()
        .unwrap();
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}

/// The admins and the members of team `team`, as a server admin reads
/// them.
fn roles(s: &Server, team: &str) -> (Vec<String>, Vec<String>) {
    let v = s.json(&["team", "show", team]);
    let names = |k: &str| {
        v[k].as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap().to_string())
            .collect()
    };
    (names("admins"), names("members"))
}

/// A server admin makes team acme with hello as its first admin. hello
/// adds users there are, takes them out and makes them admins of acme
/// and members again, with the CLI and its token of role admin; it
/// makes no team, user or grant, changes no other team (told there is
/// none), and its token that writes changes nothing. A plain member
/// changes nothing. Each change is in the audit log, once.
#[test]
fn teams_a_team_admin_changes_its_members_and_nothing_else() {
    let s = Server::start();
    add_users(&s, &["hello", "dev", "ops"]);
    s.add_repo("web files");
    cli_ok(&s, "grant set web user:hello read");
    cli_ok(&s, "team create acme --admin hello");
    cli_ok(&s, "team create other");
    assert_eq!(
        roles(&s, "acme"),
        (vec!["hello".into()], vec!["hello".into()])
    );
    let hello = admin_token_of(&s, "hello", "hello-password");
    let ok = |line: &str| cli_as(&s, &hello, line).unwrap_or_else(|e| panic!("{line}: {e}"));
    ok("team add acme dev ops");
    ok("team add acme dev --admin");
    let both = vec!["dev".to_string(), "hello".to_string()];
    assert_eq!(
        roles(&s, "acme"),
        (
            both.clone(),
            vec!["dev".into(), "hello".into(), "ops".into()]
        )
    );
    // Joining keeps an admin an admin; joining twice changes nothing.
    ok("team add acme dev");
    assert_eq!(roles(&s, "acme").0, both);
    ok("team remove acme dev --admin");
    ok("team remove acme ops");
    assert_eq!(
        roles(&s, "acme"),
        (vec!["hello".into()], vec!["dev".into(), "hello".into()])
    );
    let list = ok("team list");
    assert_eq!(
        list.lines().collect::<Vec<_>>(),
        ["NAME  ADMINS  MEMBERS", "acme  hello   dev"],
        "{list}"
    );
    // What it may not do.
    for (line, said) in [
        ("team create mine", "server admins only"),
        ("team delete acme", "server admins only"),
        ("team add other dev", "no team other"),
        ("team add other hello --admin", "no team other"),
        ("team add nosuch dev", "no team nosuch"),
        ("team add acme nobody", "no user nobody"),
        (
            "grant set web team:acme write",
            "hello may not do that on web",
        ),
        ("user list", "server admins only"),
    ] {
        let e = cli_as(&s, &hello, line).expect_err(line);
        assert!(e.contains(said), "{line}: {e}");
    }
    let user = json!({"name": "acme-user", "password": "acme-password-1"});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/users", As::Token(&hello), user);
    assert_eq!(st, 403, "{v}");
    // A token that writes, a plain member's: nothing.
    let writes = token_of(&s, "hello", "hello-password");
    let e = cli_as(&s, &writes, "team add acme ops").unwrap_err();
    assert!(e.contains("token of role admin"), "{e}");
    let dev = admin_token_of(&s, "dev", "dev-password");
    let e = cli_as(&s, &dev, "team add acme ops").unwrap_err();
    assert!(e.contains("only team acme's admins"), "{e}");
    let e = cli_as(&s, &dev, "team show acme").unwrap_err();
    assert!(e.contains("only team acme's admins"), "{e}");
    let mine = cli_as(&s, &dev, "team list").unwrap();
    assert!(mine.contains("acme") && !mine.contains("other"), "{mine}");
    assert_eq!(roles(&s, "acme").1, ["dev", "hello"]);
    // Every change, once: what did nothing is not there.
    assert_eq!(
        audited_rows(&s, "acme", "team member"),
        [
            "-ops",
            "dev member",
            "dev admin",
            "+ops",
            "+dev",
            "+hello admin"
        ]
    );
}

/// The last admin of a team stays one unless a server admin takes it
/// away: it neither leaves nor is made a member by a team admin, itself
/// included; another admin lets it go.
#[test]
fn teams_the_last_admin_is_taken_away_by_a_server_admin_only() {
    let s = Server::start();
    add_users(&s, &["hello", "dev"]);
    cli_ok(&s, "team create acme --admin hello");
    let hello = admin_token_of(&s, "hello", "hello-password");
    for line in ["team remove acme hello --admin", "team remove acme hello"] {
        let e = cli_as(&s, &hello, line).expect_err(line);
        assert!(
            e.contains("hello is the last admin of team acme"),
            "{line}: {e}"
        );
    }
    let e = cli_as(&s, &hello, "team remove acme dev --admin").unwrap_err();
    assert!(e.contains("dev is not in team acme"), "{e}");
    // With a second admin, the first may go.
    cli_as(&s, &hello, "team add acme dev --admin").unwrap();
    cli_as(&s, &hello, "team remove acme hello --admin").unwrap();
    assert_eq!(roles(&s, "acme").0, ["dev"]);
    // hello is a member now: it changes nothing more.
    let e = cli_as(&s, &hello, "team add acme hello --admin").unwrap_err();
    assert!(e.contains("only team acme's admins"), "{e}");
    // A server admin takes the last one away.
    cli_ok(&s, "team remove acme dev --admin");
    assert_eq!(
        roles(&s, "acme"),
        (vec![], vec!["dev".into(), "hello".into()])
    );
    cli_ok(&s, "team add acme dev --admin");
    cli_ok(&s, "team remove acme dev");
    assert_eq!(roles(&s, "acme"), (vec![], vec!["hello".into()]));
}

/// A team admin reads what the team reaches: the grants repositories'
/// admins gave it, and those on every repository; with a token limited
/// to some repositories, the grants on those alone.
#[test]
fn teams_a_team_admin_reads_what_the_team_reaches() {
    let s = Server::start();
    add_users(&s, &["hello"]);
    s.add_repo("web files");
    s.add_repo("tools files");
    cli_ok(&s, "team create acme --admin hello");
    cli_ok(&s, "grant set web team:acme write");
    cli_ok(&s, "grant set tools team:acme admin");
    cli_ok(&s, "grant set * team:acme read");
    let hello = admin_token_of(&s, "hello", "hello-password");
    let shown = cli_as(&s, &hello, "team show acme").unwrap();
    assert_eq!(
        shown.lines().collect::<Vec<_>>(),
        [
            "MEMBER  ROLE",
            "hello   admin",
            "",
            "REPOSITORY  ROLE",
            "*           read",
            "tools       admin",
            "web         write",
        ],
        "{shown}"
    );
    // A token of hello's that reads reads it too; one limited to web
    // reads the grant on web alone.
    let reach = |t: Value| {
        let me = As::User("hello", "hello-password");
        let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", me, t);
        assert_eq!(st, 201, "{v}");
        let tok = v["token"].as_str().unwrap();
        let out = cli_as(&s, tok, "--json team show acme").unwrap();
        serde_json::from_str::<Value>(&out).unwrap()["grants"].clone()
    };
    let all = reach(json!({"name": "r", "role": "read"}));
    assert_eq!(all.as_array().unwrap().len(), 3, "{all}");
    let web = reach(json!({"name": "w", "role": "read", "repos": ["web"]}));
    assert_eq!(web, json!([{"repo": "web", "role": "write"}]));
}

/// People shows a team admin its teams with their roles, what each
/// reaches and the buttons it may use, and its forms change the
/// members; a plain member sees the roles and no button. Teams and
/// Users & teams are People now, where a server admin names a new
/// team's first admin.
#[test]
fn teams_the_console_shows_roles_and_a_team_admins_buttons() {
    let s = Server::start();
    add_users(&s, &["hello", "dev", "ops"]);
    s.add_repo("web files");
    let boss = Console::admin(&s, "boss");
    let made = boss.send("/c/teams", &[("name", "acme"), ("admin", "hello")]);
    assert!(!made.contains("class=\"error\""), "{made}");
    cli_ok(&s, "team add acme dev");
    cli_ok(&s, "grant set web team:acme read");
    let people = boss.text("/people");
    assert!(people.contains("<option>ops</option>"), "{people}");
    for old in ["/teams", "/admin/people"] {
        let r = boss.get(old).send().unwrap();
        let to = r
            .headers()
            .get("location")
            .map(|l| l.to_str().unwrap().to_string());
        assert_eq!(to.as_deref(), Some("/people"), "{old}");
    }

    let hello = ConsoleUser::login(&s, "hello", "hello-password");
    let page = hello.page("/people");
    for want in [
        "href=\"/people\" aria-current=\"page\">People</a>",
        "hx-get=\"/people/rights?subject=team%3Aacme\"",
        "<td>Team of 2, yours</td><td></td><td>Read web</td>",
        "<span class=\"sub\">run by hello</span>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    // Of the people, those in its teams alone.
    assert!(!page.contains("data-name=\"ops\""), "{page}");
    let team = hello.page("/people/rights?subject=team:acme");
    for want in [
        "<span>hello</span><span class=\"d\">An admin: adds and takes out members.</span>",
        "Make a member",
        "Make an admin",
        "name=\"user\" placeholder=\"user name\"",
        "<td><a href=\"/r/web\">web</a></td><td>Read</td><td class=\"kind\">given here</td>",
    ] {
        assert!(team.contains(want), "{want}: {team}");
    }
    assert!(!team.contains("/c/teams/acme/delete"), "{team}");
    assert!(
        !team.contains("<option>ops</option>"),
        "no list of users: {team}"
    );
    // Its forms: add, make an admin, take out.
    for form in [
        &[("user", "ops")][..],
        &[("user", "ops"), ("role", "admin")],
        &[("user", "dev"), ("remove", "1")],
    ] {
        let r = hello.post("/c/teams/acme/members", form);
        assert!(!r.body.contains("class=\"error\""), "{form:?}: {}", r.body);
    }
    assert_eq!(
        roles(&s, "acme"),
        (
            vec!["hello".into(), "ops".into()],
            vec!["hello".into(), "ops".into()]
        )
    );
    let r = hello.post("/c/teams/acme/members", &[("user", "x"), ("role", "admin")]);
    assert!(r.body.contains("no user x"), "{}", r.body);

    // A plain member: the roles, no button, nothing it reaches.
    cli_ok(&s, "team add acme dev");
    let dev = ConsoleUser::login(&s, "dev", "dev-password");
    let page = dev.page("/people");
    assert!(
        page.contains("<span class=\"sub\">run by hello, ops</span>"),
        "{page}"
    );
    assert!(page.contains("<a href=\"/people\" aria-current=\"page\">My teams</a>"));
    assert!(
        !page.contains("team%3Aacme") && !page.contains("/r/web") && !page.contains(">People</a>"),
        "{page}"
    );
    let team = dev.page("/people/rights?subject=team:acme");
    assert!(team.contains("no such person, team or token"), "{team}");
    assert!(!team.contains("Make an admin"), "{team}");
    let r = dev.post(
        "/c/teams/acme/members",
        &[("user", "dev"), ("role", "admin")],
    );
    assert!(r.body.contains("only team acme&#39;s admins"), "{}", r.body);
    assert_eq!(roles(&s, "acme").0, ["hello", "ops"]);
}
