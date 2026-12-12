// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P10c): a hosted repository's usage in the console: the bar
//! for those who may upload to it (no quota, 60%, 90%, past a quota
//! that warns, full), Measure now for its admins, a line on the home
//! page from 90% for its admins and server admins, an upload refused
//! for it said in plain words, and its quota set by server admins alone
//! (refusing where it holds more asked first, losing nothing).

use crate::common::*;
use reqwest::blocking::multipart::{Form, Part};

/// Sets what `repo` holds to `bytes` and its level kept to `level`, as
/// a measure would have.
fn holds(s: &Server, repo: &str, bytes: u64, level: &str) {
    sql(
        s,
        &format!(
            "UPDATE repo_usage SET bytes = {bytes}
             WHERE repo = (SELECT id FROM repos WHERE name = '{repo}');
             INSERT OR REPLACE INTO state (name, value)
             SELECT 'quota.' || id, '{level}' FROM repos WHERE name = '{repo}';"
        ),
    );
}

#[test]
fn console_usage_bar_home_line_and_refused_upload() {
    let s = Server::start();
    s.add_repo("acme files");
    s.upload_text("acme", "a.txt", "a");
    s.add_user("up", &[("acme", "write")]);
    s.add_user("rd", &[("acme", "read")]);
    s.add_user("lead", &[("acme", "admin")]);
    let up = Console::login(&s, "up", "up-password");
    let rd = Console::login(&s, "rd", "rd-password");
    let lead = Console::login(&s, "lead", "lead-password");

    // Not measured, then measured by its admin; no quota.
    let page = up.text("/r/acme");
    assert!(page.contains("hx-get=\"/r/acme/usage\""), "{page}");
    assert!(!rd.text("/r/acme").contains("/r/acme/usage"));
    assert_eq!(rd.text("/r/acme/usage").trim(), "");
    let bar = lead.text("/r/acme/usage");
    assert!(bar.contains("Measure now"), "{bar}");
    let bar = lead.send("/c/r/acme/usage/measure", &[]);
    assert!(bar.contains("It has no quota."), "{bar}");
    assert!(bar.contains("What counts"), "{bar}");
    let bar = up.text("/r/acme/usage");
    assert!(
        bar.contains("It has no quota.") && !bar.contains("Measure now"),
        "{bar}"
    );
    assert!(!bar.contains("style="), "{bar}");

    // 60%: the bar alone.
    s.pkgpod("repo set acme quota_mib=1");
    holds(&s, "acme", 629_146, "under");
    let bar = up.text("/r/acme/usage");
    assert!(bar.contains("of its 1 MiB quota (60%)."), "{bar}");
    assert!(
        bar.contains("value=\"60\"") && !bar.contains("notice"),
        "{bar}"
    );
    // 90%: nearly full, said on the home page to its admins.
    holds(&s, "acme", 960_000, "warn");
    let bar = up.text("/r/acme/usage");
    assert!(bar.contains("acme is nearly full."), "{bar}");
    assert!(bar.contains("this quota only warns"), "{bar}");
    let home = lead.text("/");
    assert!(home.contains("See what it holds"), "{home}");
    assert!(home.contains("90% or more"), "{home}");
    assert!(!up.text("/").contains("See what it holds"));
    // Past a quota that warns, then one that refuses.
    holds(&s, "acme", 2_097_152, "over");
    let bar = up.text("/r/acme/usage");
    assert!(bar.contains("acme is past its quota."), "{bar}");
    assert!(bar.contains("value=\"100\""), "{bar}");
    s.pkgpod("repo set acme quota_refuse=true -y");
    holds(&s, "acme", 2_097_152, "over");
    let bar = up.text("/r/acme/usage");
    assert!(bar.contains("acme is full."), "{bar}");
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    assert!(home.contains("uploads to it are refused"), "{home}");

    // An upload of the console, refused.
    let form = Form::new()
        .text("path", "")
        .part("file", Part::text("bbbbbbbb").file_name("b.txt"));
    let said = up
        .post("/c/r/acme/upload")
        .multipart(form)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(said.contains("Not uploaded: acme is full."), "{said}");
    assert!(said.contains("What package tools are told"), "{said}");
    assert!(said.contains("quota_exceeded"), "{said}");
}

#[test]
fn console_quota_set_by_server_admins_refusing_asked_first() {
    let s = Server::start();
    s.add_repo("acme files");
    s.upload_text("acme", "a.txt", "a");
    s.pkgpod("repo set acme quota_mib=1");
    s.pkgpod("repo usage acme --measure");
    s.add_user("lead", &[("acme", "admin")]);
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/r/acme/settings");
    assert!(page.contains("id=\"s-quota\""), "{page}");
    assert!(
        page.contains("name=\"quota_mib\" form=\"set-form\" value=\"1\""),
        "{page}"
    );
    assert!(page.contains("Refuse uploads past it"), "{page}");
    let lead = Console::login(&s, "lead", "lead-password");
    let mine = lead.text("/r/acme/settings");
    assert!(
        mine.contains("At most 1 MiB; uploads past it are let through with a warning."),
        "{mine}"
    );
    assert!(!mine.contains("name=\"quota_mib\""), "{mine}");

    // Refusing where it holds more: asked first, nothing deleted.
    holds(&s, "acme", 2_097_152, "over");
    let asked = boss.send(
        "/c/r/acme/settings",
        &[("_sparse", "1"), ("quota_refuse", "on")],
    );
    let id = console_confirm_id(&asked).unwrap_or_else(|| panic!("{asked}"));
    assert!(asked.contains("Start refusing uploads?"), "{asked}");
    assert!(asked.contains("Nothing is deleted."), "{asked}");
    assert!(asked.contains("Save and refuse"), "{asked}");
    let done = boss.send(
        "/c/r/acme/settings",
        &[
            ("_sparse", "1"),
            ("quota_refuse", "on"),
            ("confirm_id", &id),
        ],
    );
    assert!(done.contains("Saved"), "{done}");
    let shown = s.json(&["repo", "show", "acme"]);
    assert_eq!(shown["settings"]["quota_refuse"], true, "{shown}");
}
