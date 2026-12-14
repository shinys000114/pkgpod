// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P10c): Server → Sign-in: who two-step sign-in would ask, a
//! service added, changed (its secret kept when none is typed), turned
//! off, its group rules, removed (asked first where it unlinks anyone,
//! with Turn off instead); devices, unused tokens with what would go,
//! and the trusted proxies with where the page came from.

use crate::common::*;
use serde_json::json;

#[test]
fn console_signin_tab() {
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    s.pkgpod("team create qa");
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/admin/server/signin");
    assert!(
        page.contains("<a href=\"/admin/server/signin\" aria-current=\"page\">Sign-in</a>"),
        "{page}"
    );
    assert!(
        page.contains("None yet: people sign in with a password here."),
        "{page}"
    );
    assert!(
        page.contains("This page came straight from 127.0.0.1"),
        "{page}"
    );
    assert!(
        page.contains(&format!("{}/login/sso/NAME/callback", s.api)),
        "{page}"
    );
    assert!(!page.contains("style="), "{page}");
    // Who two-step sign-in would ask, before it is saved.
    let p = boss.text("/admin/server/signin/two-factor?two_factor=admins");
    assert!(
        p.contains("have not set one up") && p.contains("boss"),
        "{p}"
    );
    let p = boss.text("/admin/server/signin/two-factor?two_factor=off");
    assert!(p.contains("Nobody is asked."), "{p}");
    let said = boss.send("/c/signin/settings", &[("two_factor", "off")]);
    assert!(
        said.contains("Saved: two-step sign-in is asked of nobody."),
        "{said}"
    );

    // A service added, changed, turned off; its rules.
    let add = [
        ("kind", "oidc"),
        ("name", "corp"),
        ("issuer", "https://sso.example.invalid"),
        ("client_id", "c1"),
        ("secret", "made-up-secret"),
        ("groups_claim", "groups"),
        ("auto_signup", "on"),
    ];
    let said = boss.send("/c/signin", &add);
    assert!(
        said.contains("Added corp. The login page offers it now."),
        "{said}"
    );
    let page = boss.text("/admin/server/signin");
    assert!(page.contains("<td class=\"name\">corp</td><td>OpenID Connect<span class=\"sub\">https://sso.example.invalid</span>"), "{page}");
    assert!(
        page.contains("Get an account at their first sign-in"),
        "{page}"
    );
    let change = [
        ("mode", "change"),
        ("issuer", "https://sso.example.invalid"),
        ("client_id", "c2"),
        ("secret", ""),
        ("groups_claim", "groups"),
    ];
    let said = boss.send("/c/signin/corp", &change);
    assert!(said.contains("Changed corp."), "{said}");
    // Lane y (P10d): a new issuer takes the secret again, as the drawer
    // says.
    let page = boss.text("/admin/server/signin");
    assert!(
        page.contains("Changing it keeps the linked accounts: change it only when this same service moved, and give its secret again."),
        "{page}"
    );
    let moved = [
        ("mode", "change"),
        ("issuer", "https://sso2.example.invalid"),
        ("client_id", "c2"),
        ("secret", ""),
        ("groups_claim", "groups"),
    ];
    let said = boss.send("/c/signin/corp", &moved);
    assert!(said.contains("give its secret again"), "{said}");
    let v = s.json(&["signin", "show", "corp"]);
    assert_eq!(v["config"]["issuer"], "https://sso.example.invalid", "{v}");
    assert_eq!(v["config"]["client_id"], "c2", "{v}");
    assert_eq!(v["secret_set"], true, "{v}");
    assert_eq!(v["auto_signup"], false, "{v}");
    let said = boss.send("/c/signin/corp", &[("enabled", "false")]);
    assert!(
        said.contains("Turned corp off. Links and team places stay."),
        "{said}"
    );
    assert!(
        boss.text("/admin/server/signin")
            .contains(">Turn on</button>")
    );
    let rules = boss.send(
        "/c/signin/corp/rules",
        &[("pattern", "eng/*"), ("team", "qa")],
    );
    assert!(
        rules.contains("<code>eng/*</code></td><td>qa</td><td>Member</td>"),
        "{rules}"
    );
    let rules = boss.send("/c/signin/corp/rules", &[("remove", "1")]);
    assert!(
        rules.contains("No rules: corp puts nobody in a team."),
        "{rules}"
    );

    // Removed: asked first where it unlinks anyone, with Turn off
    // instead; the loss names no team places when it took none.
    s.add_user("carol", &[]);
    sql(
        &s,
        "INSERT INTO identities (user, idp, subject, created)
         SELECT u.id, i.id, 'c-1', 0 FROM users u, idps i
         WHERE u.name = 'carol' AND i.name = 'corp'",
    );
    // A new issuer given with its secret: the link stays, and it says so.
    let moved = [
        ("mode", "change"),
        ("issuer", "https://sso2.example.invalid"),
        ("client_id", "c2"),
        ("secret", "made-up-secret-2"),
        ("groups_claim", "groups"),
    ];
    let said = boss.send("/c/signin/corp", &moved);
    assert!(
        said.contains("Changed corp. 1 linked account of corp stays linked."),
        "{said}"
    );
    let asked = boss.send("/c/signin/corp/delete", &[]);
    let id = console_confirm_id(&asked).unwrap_or_else(|| panic!("{asked}"));
    assert!(asked.contains("Remove corp?"), "{asked}");
    let line = "<p class=\"lossline\">Removing sign-in integration corp unlinks 1 account.</p>";
    assert!(asked.contains(line), "{asked}");
    assert!(asked.contains(">Turn off instead</button>"), "{asked}");
    assert!(!asked.contains("data-typed"), "{asked}");
    let said = boss.send("/c/signin/corp/delete", &[("confirm_id", &id)]);
    assert!(said.contains("Removed corp."), "{said}");
    // A person's delete offers the Lock out plan instead.
    let asked = boss.send("/c/users/carol/delete", &[]);
    assert!(console_confirm_id(&asked).is_some(), "{asked}");
    let lock = "<a class=\"btn\" href=\"/people/carol/offboard\">Lock out instead</a>";
    assert!(asked.contains(lock), "{asked}");

    // An LDAP directory: by a name pattern, then by a service account's
    // search (its password the secret).
    let dir = [
        ("kind", "ldap"),
        ("name", "dir"),
        ("ldap_url", "ldaps://ldap.example.invalid"),
        ("ldap_find", "dn"),
        ("ldap_user_dn", "uid={user},ou=people,dc=example,dc=org"),
        ("ldap_group_attr", "memberOf"),
    ];
    let said = boss.send("/c/signin", &dir);
    assert!(
        said.contains("Added dir. Its people sign in with its passwords"),
        "{said}"
    );
    let v = s.json(&["signin", "show", "dir"]);
    let l = &v["config"]["ldap"];
    assert_eq!(
        l["user_dn"], "uid={user},ou=people,dc=example,dc=org",
        "{v}"
    );
    assert_eq!(
        (&l["group_attr"], &v["secret_set"]),
        (&json!("memberOf"), &json!(false)),
        "{v}"
    );
    let search = [
        ("mode", "change"),
        ("ldap_url", "ldaps://ldap.example.invalid"),
        ("ldap_find", "search"),
        ("ldap_bind_dn", "cn=pkgpod,dc=example,dc=org"),
        ("secret", "made-up-bind-password"),
        ("ldap_base", "ou=people,dc=example,dc=org"),
    ];
    let said = boss.send("/c/signin/dir", &search);
    assert!(said.contains("Changed dir."), "{said}");
    let v = s.json(&["signin", "show", "dir"]);
    let l = &v["config"]["ldap"];
    assert_eq!(
        (&l["bind_dn"], &l["user_dn"]),
        (&json!("cn=pkgpod,dc=example,dc=org"), &json!("")),
        "{v}"
    );
    assert_eq!(v["secret_set"], true, "{v}");

    // Devices, unused tokens, trusted proxies.
    let said = boss.send(
        "/c/signin/settings",
        &[("_device", "1"), ("device_login", "true")],
    );
    assert!(said.contains("devices may log in with a code"), "{said}");
    let said = boss.send("/c/tokens", &[("name", "old-ci")]);
    assert!(said.contains("Token made"), "{said}");
    sql(
        &s,
        "UPDATE tokens SET created = created - 864000 WHERE name = 'old-ci'",
    );
    let p = boss.text("/admin/server/signin/idle?token_idle_days=5");
    assert!(
        p.contains("With 5 days, 1 token would go tonight: old-ci (boss, never used)."),
        "{p}"
    );
    let p = boss.text("/admin/server/signin/idle");
    assert!(p.contains("Off: tokens are kept"), "{p}");
    let said = boss.send("/c/signin/settings", &[("trusted_proxies", "127.0.0.1")]);
    assert!(said.contains("Saved: the trusted proxies."), "{said}");
    let page = boss
        .get("/admin/server/signin")
        .header("x-forwarded-for", "198.51.100.7")
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        page.contains(
            "This page came through 127.0.0.1, which is trusted: you are at 198.51.100.7."
        ),
        "{page}"
    );
}
