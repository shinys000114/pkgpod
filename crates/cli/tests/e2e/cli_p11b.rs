// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): the CLI's new commands: whoami and logout, shell
//! completion, the audit log, warnings on stderr.

use std::process::Stdio;

use serde_json::{Value, json};

use crate::common::*;

/// `pkgpod <args>` with `env` set besides the harness's, standard input
/// not a terminal: its exit code, output and errors.
fn run(s: &Server, env: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let o = s
        .cmd()
        .envs(env.iter().copied())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

/// The saved login's file of server `s`.
fn client_json(s: &Server) -> Value {
    let p = s.dir.path().join("cfg/pkgpod/client.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// whoami tells what the credential stands for and where it came from;
/// logout deletes it on the server and forgets the saved one, a token
/// the server knows no more is forgotten too, PKGPOD_TOKEN's is deleted
/// on the server with the variable said to be still set.
#[test]
fn cli_whoami_and_logout() {
    let s = Server::start();
    let saved = s.dir.path().join("cfg/pkgpod/client.json");
    let out = cli_ok(&s, "whoami");
    assert!(
        out.contains(&format!("admin (server admin) at {}", s.api)),
        "{out}"
    );
    assert!(out.contains("kind login, role admin"), "{out}");
    assert!(out.contains(&format!("from {}", saved.display())), "{out}");
    let me = s.json(&["whoami"]);
    assert_eq!(
        (&me["user"]["name"], &me["kind"], &me["from"], &me["server"]),
        (
            &json!("admin"),
            &json!("login"),
            &json!("client.json"),
            &json!(s.api)
        ),
        "{me}"
    );
    let login_id = me["id"].as_i64().unwrap();
    assert_eq!(cli_ok(&s, "-q whoami"), "");

    // A token in PKGPOD_TOKEN: told so; logged out on the server alone.
    let tok = cli_ok(&s, "-q token create from-env").trim().to_string();
    let env = [("PKGPOD_TOKEN", tok.as_str())];
    let (code, out, _) = run(&s, &env, &["whoami"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("kind user, role read") && out.contains("from PKGPOD_TOKEN"),
        "{out}"
    );
    let (code, out, err) = run(&s, &env, &["logout"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("deleted on the server") && !out.contains("removed from"),
        "{out}"
    );
    assert!(err.contains("PKGPOD_TOKEN is still set"), "{err}");
    let (code, _, err) = run(&s, &env, &["whoami"]);
    assert_eq!(code, 7, "{err}");
    assert!(err.contains("from PKGPOD_TOKEN is not taken"), "{err}");
    // Its saved login is as it was.
    assert_eq!(s.json(&["whoami"])["id"], login_id);

    // A repository's token, given with --token.
    cli_ok(&s, "repo create acme --format files");
    let rt = cli_ok(&s, "-q repo token create acme ci")
        .trim()
        .to_string();
    let (code, out, _) = run(&s, &[], &["--token", &rt, "whoami"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("a token of repository acme at") && out.contains("kind repo"),
        "{out}"
    );
    assert!(out.contains("from --token"), "{out}");

    // The saved login: deleted there, forgotten here, the address kept.
    let (code, out, err) = run(&s, &[], &["logout"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(&format!("token {login_id} deleted on the server"))
            && out.contains(&format!("removed from {}", saved.display())),
        "{out}"
    );
    assert_eq!(client_json(&s)["token"], "");
    assert_eq!(client_json(&s)["url"], json!(s.api));
    let (code, _, err) = run(&s, &[], &["whoami"]);
    assert_eq!(code, 7, "{err}");
    assert!(err.contains("not logged in at"), "{err}");
    let (code, out, _) = run(&s, &[], &["logout"]);
    assert_eq!(
        (code, out.trim()),
        (0, format!("not logged in at {}", s.api).as_str())
    );

    // A token the server knows no more: forgotten all the same, exit 0.
    let pw = admin_password(&s);
    s.cli_in(
        &["login", "-u", "admin", "--admin", "--password-stdin"],
        &pw,
    )
    .unwrap();
    let gone = s.json(&["whoami"])["id"].as_i64().unwrap();
    assert_ne!(gone, login_id);
    sql(&s, &format!("DELETE FROM tokens WHERE id = {gone}"));
    let (code, out, err) = run(&s, &[], &["--json", "logout"]);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&v["deleted"], &v["forgotten"]),
        (&json!(false), &json!(true)),
        "{v}"
    );
    assert_eq!(client_json(&s)["token"], "");
    // The tokens deleted on the server are gone from its list: the
    // new login's alone is there (an id may be given again).
    s.cli_in(
        &["login", "-u", "admin", "--admin", "--password-stdin"],
        &pw,
    )
    .unwrap();
    let now = s.json(&["whoami"])["id"].as_i64().unwrap();
    let ids: Vec<i64> = s
        .json(&["token", "list", "--all"])
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_i64())
        .collect();
    assert_eq!(ids, [now]);
}

/// The completion script of each shell names the commands; no server
/// is asked for it; another shell is refused by the parser.
#[test]
fn cli_completion_scripts() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}", dead_port());
    for (shell, mark) in [
        ("bash", "complete -F _pkgpod"),
        ("zsh", "#compdef pkgpod"),
        ("fish", "complete -c pkgpod"),
    ] {
        let (code, out, err) = run(&s, &[("PKGPOD_URL", &dead)], &["completion", shell]);
        assert_eq!(code, 0, "{shell}: {err}");
        assert!(out.contains(mark), "{shell}");
        for cmd in ["whoami", "logout", "audit", "upload"] {
            assert!(out.contains(cmd), "{shell}: {cmd}");
        }
    }
    let have_bash = std::process::Command::new("bash")
        .arg("--version")
        .output()
        .is_ok();
    if have_bash {
        let (_, script, _) = run(&s, &[], &["completion", "bash"]);
        let f = s.dir.path().join("pkgpod.bash");
        std::fs::write(&f, script).unwrap();
        let o = std::process::Command::new("bash")
            .arg("-n")
            .arg(&f)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (code, err) = s.unparsed("completion tcsh");
    assert_eq!(code, 2, "{err}");
}

/// The audit log: a page at a time, the next one by --older, every one
/// by --all; filters; the client address column to server admins
/// alone; a repository's admin reads its rows with --repo.
#[test]
fn cli_audit_pages_and_filters() {
    let s = Server::start();
    for r in ["acme", "beta", "gamma"] {
        cli_ok(&s, &format!("repo create {r} --format files"));
    }
    add_users(&s, &["dev"]);
    cli_ok(&s, "grant set acme user:dev admin");

    let out = cli_ok(&s, "audit --kind repo --limit 2");
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines[0].starts_with("TIME") && lines[0].contains("ADDRESS"),
        "{out}"
    );
    assert_eq!(lines.len(), 4, "a head, two rows, the next page: {out}");
    let older = lines[3].strip_prefix("older rows: --older ").expect(&out);
    let v = s.json(&["audit", "--kind", "repo", "--limit", "2", "--older", older]);
    let rows = v["rows"].as_array().unwrap();
    assert!(
        rows.iter()
            .all(|r| r["id"].as_i64().unwrap() < older.parse().unwrap()),
        "{v}"
    );
    assert!(
        rows.iter()
            .all(|r| r["kind"] == "repo" && r.get("addr").is_some()),
        "{v}"
    );

    // Every page; -q the ids; filters.
    let all = s.json(&["audit", "--all", "--kind", "repo"]);
    let n = all["rows"].as_array().unwrap().len();
    assert!(n >= 4 && all["next"].is_null(), "{all}");
    let ids = cli_ok(&s, "-q audit --kind repo --limit 3");
    assert_eq!(ids.lines().count(), 3, "{ids}");
    assert!(ids.lines().all(|l| l.parse::<i64>().is_ok()), "{ids}");
    let v = s.json(&["audit", "--who", "admin", "--target", "gamma"]);
    let rows = v["rows"].as_array().unwrap();
    assert!(!rows.is_empty(), "{v}");
    assert!(
        rows.iter()
            .all(|r| r["actor"] == "admin" && r["target"].as_str().unwrap().contains("gamma")),
        "{v}"
    );
    let e = cli_fails(&s, "audit --kind repos");
    assert!(
        e.contains("exit status: 2") && e.contains("kind \"repos\""),
        "{e}"
    );

    // A repository's admin: its rows, no addresses; the server's not.
    let tok = admin_token_of(&s, "dev", "dev-password");
    let env = [("PKGPOD_TOKEN", tok.as_str())];
    let (code, out, err) = run(&s, &env, &["audit", "--repo", "acme"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("TIME") && !out.contains("ADDRESS"), "{out}");
    assert!(out.contains("acme") && !out.contains("beta"), "{out}");
    let (code, _, err) = run(&s, &env, &["audit"]);
    assert_eq!(code, 7, "{err}");
    let (code, _, err) = run(&s, &env, &["audit", "--repo", "beta"]);
    assert_ne!(code, 0, "{err}");
}

/// Warnings go to stderr in every mode: -q hides only the normal
/// output, --json leaves standard output JSON; with -q a change held
/// for review says so there too.
#[test]
fn cli_warnings_on_stderr_in_every_mode() {
    let s = Server::start();
    s.mkrepo("b --format files -s visibility=public");
    upload_text(&s, "b", "rel/1.0/app.bin", "app 1.0");
    cli_ok(&s, "op b link path=stable to=rel/1.0 -y");
    let warning = "warning: link stable points at rel/1.0, which is not there";
    let rm = ["rm", "b", "rel/1.0/app.bin", "--plan"];

    let (code, out, err) = run(&s, &[], &rm);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("pkgpod apply ") && !out.contains("warning"),
        "{out}"
    );
    assert!(err.contains(warning), "{err}");
    let (code, out, err) = run(&s, &[], &[&["-q"], &rm[..]].concat());
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 1, "the plan's id alone: {out}");
    assert!(err.contains(warning), "{err}");
    let (code, out, err) = run(&s, &[], &[&["--json"], &rm[..]].concat());
    assert_eq!(code, 0, "{err}");
    let p: Value = serde_json::from_str(&out).unwrap();
    assert!(
        p["warnings"][0].as_str().unwrap().contains("link stable"),
        "{p}"
    );
    assert!(err.contains(warning), "{err}");

    // Held for review: on stdout for a person, on stderr with -q.
    let secret = format!(
        "settings\ntoken: {}{}\n",
        ["gl", "pat", "-"].concat(),
        "x1-_".repeat(5)
    );
    let f = s.dir.path().join("conf.txt");
    std::fs::write(&f, &secret).unwrap();
    let f = f.to_str().unwrap();
    let (code, out, err) = run(&s, &[], &["-q", "upload", "b", f, "-s", "path=conf/a.txt"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "");
    assert!(err.contains("held for review: secrets"), "{err}");
    let (code, out, _) = run(&s, &[], &["upload", "b", f, "-s", "path=conf/b.txt"]);
    assert_eq!(code, 0);
    assert!(out.contains("held for review: secrets"), "{out}");
}
