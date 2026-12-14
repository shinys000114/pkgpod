// SPDX-License-Identifier: AGPL-3.0-only

//! Package names (lane u of P9d): a package named "claim" let go as any
//! other, and publish_rules a repository of a format without names
//! keeps from before.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// A name "claim" is claimed and released, its DELETE at the path of a
/// claim's POST; another name's DELETE releases it as before.
#[test]
fn a_package_named_claim_is_released() {
    let s = Server::start();
    cli_ok(&s, "repo create js --format npm");
    for name in ["claim", "acme-tool"] {
        let out = cli_ok(&s, &format!("name claim js {name}"));
        assert!(out.contains(name), "{out}");
    }
    let pw = admin_password(&s);
    let url = format!("{}/api/v1/repos/js/names/claim", s.api);
    let r = send_as(Method::DELETE, &url, Who::Pw("admin", &pw), "");
    assert_eq!(r.status, 200, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v, json!({"name": "claim", "released": true}));
    cli_ok(&s, "name release js acme-tool");
    let held: i64 = {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.query_row("SELECT count(*) FROM names", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(held, 0);
    // A reader may not.
    add_users(&s, &["dev"]);
    cli_ok(&s, "grant set js user:dev read");
    cli_ok(&s, "name claim js claim");
    let r = send_as(Method::DELETE, &url, Who::User("dev"), "");
    assert_eq!(r.status, 403, "{}", r.body);
}

/// publish_rules a files repository has from before (an import) are let
/// be with a warning: another setting saves; setting them is refused;
/// clearing them saves, and the warning goes.
#[test]
fn publish_rules_kept_where_a_format_has_no_names() {
    let s = Server::start();
    cli_ok(&s, "repo create docs --format files");
    sql(
        &s,
        r#"UPDATE repos SET settings = json_set(settings, '$.publish_rules',
             json('[{"pattern": "acme-*", "role": "admin"}]')) WHERE name = 'docs'"#,
    );
    let out = said_ok(&s, "repo set docs visibility=internal");
    let warned = "warning: publish_rules: files repositories have no package names";
    assert!(out.contains(warned), "{out}");
    let v = s.json(&["repo", "show", "docs"]);
    assert_eq!(v["settings"]["visibility"], "internal", "{v}");
    assert!(
        v["warnings"][0].as_str().unwrap().contains("do nothing"),
        "{v}"
    );
    let pw = admin_password(&s);
    let set = |rules: Value| {
        let r = reqwest::blocking::Client::new()
            .patch(format!("{}/api/v1/repos/docs", s.api))
            .basic_auth("admin", Some(&pw))
            .json(&json!({"settings": {"publish_rules": rules}}))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = set(json!([{"pattern": "other", "role": "admin"}]));
    assert_eq!(st, 400, "{body}");
    assert!(
        body.contains("no package names for a rule to match"),
        "{body}"
    );
    let (st, body) = set(json!([]));
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v.get("warnings").is_none(), "{v}");
    assert!(s.json(&["repo", "show", "docs"]).get("warnings").is_none());
    // As the warning says, with the CLI: its [] is a list, not text.
    sql(
        &s,
        r#"UPDATE repos SET settings = json_set(settings, '$.publish_rules',
             json('[{"pattern": "acme-*", "role": "admin"}]')) WHERE name = 'docs'"#,
    );
    assert!(said_ok(&s, "repo set docs visibility=private").contains("publish_rules=[]"));
    let out = said_ok(&s, "repo set docs publish_rules=[]");
    assert!(!out.contains("warning"), "{out}");
    let v = s.json(&["repo", "show", "docs"]);
    assert_eq!(v["settings"]["publish_rules"], json!([]), "{v}");
    assert!(v.get("warnings").is_none(), "{v}");
}
