// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): the CLI's new commands: whoami and logout, shell
//! completion, the audit log, warnings on stderr; a group's members
//! one at a time, presets, an upload's dry run, a repository's
//! addresses checked and its setup line.

use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};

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

/// A proxy to the API at `api` that runs `meanwhile` before it passes
/// a PATCH on: another's change made between the read and the write.
fn meddling(api: String, meanwhile: impl Fn() + Send + 'static) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let http = reqwest::blocking::Client::new();
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let Some((head, body)) = answer_on(&mut c) else {
                continue;
            };
            let mut lines = head.lines();
            let mut first = lines.next().unwrap().split(' ');
            let (m, path) = (first.next().unwrap(), first.next().unwrap());
            if m == "PATCH" {
                meanwhile();
            }
            let mut r = http.request(m.parse().unwrap(), format!("{api}{path}"));
            for (k, v) in lines.filter_map(|l| l.split_once(':')) {
                let k = k.trim().to_ascii_lowercase();
                if !["host", "content-length", "connection"].contains(&k.as_str()) {
                    r = r.header(k, v.trim());
                }
            }
            let a = r.body(body).send().unwrap();
            let st = a.status().as_u16();
            let b = a.bytes().unwrap();
            let _ = write!(
                c,
                "HTTP/1.1 {st} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                b.len()
            );
            let _ = c.write_all(&b);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// A group's members, one at a time: listed in order, added (last or
/// at a place), moved, taken out; each sent with the list it was made
/// from, so another's change meanwhile is refused (exit 3) and nothing
/// is changed. Release names taken out are asked about first.
#[test]
fn cli_group_members_one_at_a_time() {
    let s = Server::start();
    for r in ["a", "b", "c", "d"] {
        s.mkrepo(&format!("{r} --format files"));
    }
    s.mkrepo("g --format files -k group -s members=a,b");
    let members = |s: &Server| s.json(&["repo", "member", "list", "g"])["members"].clone();
    let out = cli_ok(&s, "repo member list g");
    assert!(
        out.contains("  1  a\n") && out.contains("  2  b\n"),
        "{out}"
    );
    assert_eq!(cli_ok(&s, "-q repo member list g"), "a\nb\n");

    let out = cli_ok(&s, "repo member add g c");
    assert_eq!(out.trim(), "added c to g (place 3 of 3)");
    cli_ok(&s, "repo member add g d --at 1");
    assert_eq!(members(&s), json!(["d", "a", "b", "c"]));
    let out = cli_ok(&s, "repo member move g c 2");
    assert_eq!(out.trim(), "moved c to place 2 of g");
    assert_eq!(members(&s), json!(["d", "c", "a", "b"]));
    let out = cli_ok(&s, "repo member remove g d");
    assert_eq!(out.trim(), "removed d from g");
    assert_eq!(cli_ok(&s, "-q repo member remove g c"), "");
    assert_eq!(members(&s), json!(["a", "b"]));
    for (line, said) in [
        ("repo member add g a", "a member of g already"),
        ("repo member add g c --at 4", "--at 4: from 1 to 3"),
        ("repo member remove g c", "c is not a member of g"),
        ("repo member list a", "not a group"),
    ] {
        let e = cli_fails(&s, line);
        assert!(
            e.contains("exit status: 2") && e.contains(said),
            "{line}: {e}"
        );
    }

    // Changed by another between the read and the write: refused.
    let tok = cli_ok(&s, "-q token create meddle --admin")
        .trim()
        .to_string();
    let pw = admin_password(&s);
    let api = s.api.clone();
    let proxy = meddling(s.api.clone(), move || {
        let r = reqwest::blocking::Client::new()
            .patch(format!("{api}/api/v1/repos/g"))
            .basic_auth("admin", Some(&pw))
            .json(&json!({"settings": {"members": ["b", "a"]}}))
            .send()
            .unwrap();
        assert!(r.status().is_success());
    });
    let env = [
        ("PKGPOD_URL", proxy.as_str()),
        ("PKGPOD_TOKEN", tok.as_str()),
    ];
    let (code, out, err) = run(&s, &env, &["repo", "member", "add", "g", "c"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("the members of g changed meanwhile: run it again"),
        "{err}"
    );
    assert_eq!(members(&s), json!(["b", "a"]));

    // Names a group releases, taken out: named and asked first.
    cli_ok(&s, "repo set g release=hello,acme");
    let (code, _, err) = run(&s, &[], &["repo", "set", "g", "release=hello"]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("  acme\n") && !err.contains("  hello\n"),
        "{err}"
    );
    let show = |s: &Server| s.json(&["repo", "show", "g"])["settings"]["release"].clone();
    assert_eq!(show(&s), json!(["hello", "acme"]));
    cli_ok(&s, "repo set g release=hello -y");
    assert_eq!(show(&s), json!(["hello"]));
    cli_ok(&s, "repo set g release=hello,more");
    assert_eq!(show(&s), json!(["hello", "more"]));
}

/// The presets are listed; a repository made of one takes its format,
/// kind and settings, -s settings winning; one of another format is
/// refused.
#[test]
fn cli_presets_listed_and_used() {
    let s = Server::start();
    let out = cli_ok(&s, "repo preset list");
    let head = out.lines().next().unwrap();
    assert!(head.starts_with("NAME") && head.contains("FROM"), "{out}");
    let pypi = out.lines().find(|l| l.starts_with("pypi ")).expect(&out);
    assert!(
        pypi.contains(" pypi ") && pypi.contains(" proxy "),
        "{pypi}"
    );
    let names = cli_ok(&s, "-q repo preset list");
    assert!(names.lines().any(|l| l == "npmjs"), "{names}");
    let v = s.json(&["repo", "preset", "list"]);
    let p = v
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "pypi")
        .unwrap()
        .clone();

    let up = format!("http://127.0.0.1:{}/", dead_port());
    let out = cli_ok(
        &s,
        &format!("repo create cache --preset pypi -s upstream={up}"),
    );
    assert_eq!(out.trim(), "created cache (pypi proxy)");
    let r = s.json(&["repo", "show", "cache"]);
    assert_eq!(r["settings"]["upstream"], json!(up), "{r}");
    for (k, want) in p["settings"].as_object().unwrap() {
        if k != "upstream" {
            assert_eq!(&r["settings"][k], want, "{k}: {r}");
        }
    }
    let e = cli_fails(
        &s,
        &format!("repo create other --preset pypi --format npm -s upstream={up}"),
    );
    assert!(e.contains("exit status: 2"), "{e}");
    let e = cli_fails(&s, "repo create other --preset nosuch");
    assert!(!e.contains("exit status: 0"), "{e}");
    // Without one, as before: deb, hosted.
    let out = cli_ok(&s, "repo create ppa");
    assert_eq!(out.trim(), "created ppa (deb hosted)");
}

/// An upload's dry run: what each file is read as and that it would go
/// in, nothing uploaded; a refusal with the real one's exit code; a
/// held one said so; --json the answers, -q nothing.
#[test]
fn cli_upload_dry_run() {
    let s = Server::start();
    s.mkrepo("acme --format files -s replace=never -s visibility=public");
    let f = s.dir.path().join("hello.txt");
    std::fs::write(&f, "hello").unwrap();
    let f = f.to_str().unwrap();
    let up = |extra: &[&str]| {
        let a = [
            &["upload", "acme", f, "-s", "path=hello/1.0.0/hello.txt"][..],
            extra,
        ]
        .concat();
        run(&s, &[], &a)
    };
    let (code, out, err) = up(&["--dry-run"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(&format!("{f}: would go in")), "{out}");
    assert!(
        out.contains("  hello/1.0.0/hello.txt (hello.txt 1.0.0, 5 bytes)"),
        "{out}"
    );
    assert!(out.ends_with("a dry run: nothing was uploaded\n"), "{out}");
    assert_eq!(get(&s.url("/acme/hello/1.0.0/hello.txt"), None).0, 404);
    let (code, out, _) = up(&["--dry-run", "-q"]);
    assert_eq!((code, out.as_str()), (0, ""));
    let (_, out, _) = up(&["--dry-run", "--json"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&v[0]["would"], &v[0]["committed"]),
        (&json!("publish"), &json!(false)),
        "{v}"
    );

    // There already with other content: refused as the upload would be.
    assert_eq!(up(&[]).0, 0);
    std::fs::write(f, "other").unwrap();
    let (code, out, err) = up(&["--dry-run"]);
    let (real, _, real_err) = up(&[]);
    assert_ne!(real, 0, "{real_err}");
    assert_eq!(code, real, "{out}{err}");
    assert!(out.contains(&format!("{f}: would be refused: ")), "{out}");
    assert!(err.contains("(a dry run: nothing was uploaded)"), "{err}");
    assert_eq!(get(&s.url("/acme/hello/1.0.0/hello.txt"), None).1, "hello");

    // A secret: it would be held, which is no refusal.
    let secret = format!(
        "token: {}{}\n",
        ["gl", "pat", "-"].concat(),
        "x1-_".repeat(5)
    );
    std::fs::write(f, secret).unwrap();
    let a = [
        "upload",
        "acme",
        f,
        "-s",
        "path=conf/1.0/a.yml",
        "--dry-run",
    ];
    let (code, out, err) = run(&s, &[], &a);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("would be held for review"), "{out}");
    // Rights wanted are refused as the upload is.
    add_users(&s, &["eve"]);
    let tok = token_of(&s, "eve", "eve-password");
    let (code, _, err) = run(&s, &[("PKGPOD_TOKEN", tok.as_str())], &a);
    assert_ne!(code, 0, "{err}");
}

/// A repository's addresses checked, a line each with why; exit 1
/// where one does not reach it.
#[test]
fn cli_address_check() {
    let s = Server::start();
    s.mkrepo("acme --format files -s visibility=public");
    let out = cli_ok(&s, "repo address check acme");
    assert!(out.contains("no addresses of its own"), "{out}");
    let here = s.url("/acme/");
    cli_ok(&s, &format!("repo set acme urls={here}"));
    let out = cli_ok(&s, "repo address check acme");
    assert_eq!(
        out.trim(),
        format!("ok {here}: it reaches this repository here (127.0.0.1)")
    );
    let dead = format!("http://127.0.0.1:{}/x/", dead_port());
    cli_ok(&s, &format!("repo set acme urls={here},{dead}"));
    let (code, out, err) = run(&s, &[], &["repo", "address", "check", "acme"]);
    assert_eq!(code, 1, "{out}{err}");
    let failed = out.lines().find(|l| l.starts_with("FAIL ")).expect(&out);
    assert!(
        failed.contains(&dead) && failed.contains("connection refused"),
        "{failed}"
    );
    assert!(
        err.contains("1 of 2 address(es) of acme do not reach it here"),
        "{err}"
    );
    let (code, out, _) = run(&s, &[], &["-q", "repo", "address", "check", "acme"]);
    assert_eq!((code, out.as_str()), (1, ""));
    let (code, out, _) = run(&s, &[], &["--json", "repo", "address", "check", "acme"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, &v["ok"]), (1, &json!(false)), "{v}");
}

/// The setup line of a repository, a placeholder for the token where
/// it is private; --script the script, fetched with the credential.
#[test]
fn cli_repo_setup() {
    let s = Server::start();
    for (r, vis) in [("ppa", "public"), ("priv", "private")] {
        s.mkrepo(&format!("{r} -s sign=false -s visibility={vis}"));
        cli_ok(
            &s,
            &format!("op {r} dist-set name=stable components=main architectures=amd64 -y"),
        );
    }
    let (code, out, err) = run(&s, &[], &["repo", "setup", "ppa"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "curl -fsSL <serving address>/ppa/setup.sh | sudo sh\n");
    assert!(err.contains("ppa has no urls"), "{err}");
    let here = s.url("/ppa/");
    cli_ok(&s, &format!("repo set ppa urls={here}"));
    let (code, out, err) = run(&s, &[], &["-q", "repo", "setup", "ppa"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("curl -fsSL {here}setup.sh | sudo sh\n"));
    let script = cli_ok(&s, "repo setup ppa --script");
    assert!(script.starts_with("#!/bin/sh\n"), "{script}");
    assert!(script.contains(&format!("base='{here}'\n")), "{script}");

    // A private one's: the token from PKGPOD_TOKEN; its script fetched
    // with the login (the server's host).
    let at = s.url("/priv/");
    let (code, out, err) = run(&s, &[], &["repo", "setup", "priv", "--address", &at]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        format!(
            "curl -fsSL -u \"token:$PKGPOD_TOKEN\" {at}setup.sh | sudo PKGPOD_TOKEN=\"$PKGPOD_TOKEN\" sh\n"
        )
    );
    assert!(err.contains("priv is private: set PKGPOD_TOKEN"), "{err}");
    let script = cli_ok(&s, &format!("repo setup priv --script --address {at}"));
    assert!(script.contains("PKGPOD_TOKEN"), "{script}");
    let v = s.json(&["repo", "setup", "priv", "--address", &at]);
    assert_eq!(
        (&v["private"], &v["address"]),
        (&json!(true), &json!(at)),
        "{v}"
    );

    // None for another format; no address to fetch from.
    s.mkrepo("docs --format files");
    let e = cli_fails(&s, "repo setup docs");
    assert!(
        e.contains("exit status: 4") && e.contains("files hosted"),
        "{e}"
    );
    let e = cli_fails(&s, "repo setup priv --script");
    assert!(
        e.contains("exit status: 2") && e.contains("--address"),
        "{e}"
    );
}

/// The id of a new token of the admin's named spare.
fn spare(s: &Server) -> i64 {
    cli_ok(s, "-q token create spare");
    let v = s.json(&["token", "list"]);
    let mine = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["name"] == "spare");
    mine.filter_map(|t| t["id"].as_i64()).max().unwrap()
}

/// A change that answered nothing says what it did, as its neighbours
/// do; -q hides it, --json is the answer as before.
#[test]
fn cli_changes_say_what_they_did() {
    let s = Server::start();
    add_users(&s, &["alice", "bob"]);
    s.mkrepo("acme --format files");
    for (line, said) in [
        ("team create ops", "team ops created"),
        ("team add ops alice bob", "alice, bob added to ops"),
        (
            "team add ops alice --admin",
            "alice added to the admins of ops",
        ),
        ("team remove ops bob", "bob removed from ops"),
        (
            "grant set acme team:ops write",
            "team:ops has role write on acme",
        ),
        (
            "grant delete acme team:ops -y",
            "the role of team:ops on acme deleted",
        ),
        ("team delete ops -y", "team ops deleted"),
        ("user delete bob -y", "user bob deleted"),
    ] {
        assert_eq!(cli_ok(&s, line).trim(), said, "{line}");
    }
    let id = spare(&s);
    assert_eq!(cli_ok(&s, &format!("-q token delete {id} -y")), "");
    let id = spare(&s);
    let out = cli_ok(&s, &format!("token delete {id} -y"));
    assert_eq!(out.trim(), format!("token {id} deleted"));
    cli_ok(&s, "team create dev");
    let v = s.json(&["team", "delete", "dev", "-y"]);
    assert_eq!(v, json!({"deleted": "dev"}));
}

/// `pkgpod <args>` in a CI job of `issuer`'s (GitHub Actions' way,
/// `secret` its request token), its config in `cfg`: its exit code,
/// output and errors.
fn in_ci(
    s: &Server,
    cfg: &Path,
    issuer: &str,
    secret: &str,
    args: &[&str],
) -> (i32, String, String) {
    let gha = format!("{issuer}/gha?api-version=2.0");
    let cfg = cfg.to_str().unwrap();
    let env = [
        ("XDG_CONFIG_HOME", cfg),
        ("ACTIONS_ID_TOKEN_REQUEST_URL", gha.as_str()),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", secret),
    ];
    run(s, &env, args)
}

/// In a CI job with an identity and no token given, the job's OIDC
/// token is exchanged at the first call (the server picks the trust
/// rule), used, saved and said on stderr; the next run takes the saved
/// one, an ended one is exchanged again; one the CI does not give goes
/// on without a token, said why.
#[test]
fn cli_ci_oidc_token_without_a_flag() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files");
    add_users(&s, &["ci"]);
    cli_ok(&s, "grant set out user:ci write");
    let (issuer, _iss) = fake_issuer(json!({"repository": "org/app"}));
    cli_ok(&s, &format!("settings set --console-url {}/", s.api));
    cli_ok(
        &s,
        &format!(
            "trust create rel --issuer {issuer} --claim repository=org/app --repos out --user ci"
        ),
    );
    let cfg = s.dir.path().join("ci-cfg");
    let saved = cfg.join("pkgpod/client.json");
    let f = s.dir.path().join("app.tar.gz");
    std::fs::write(&f, "app 1.0.0").unwrap();
    let up = ["upload", "out", f.to_str().unwrap(), "-s", "path=ci/run-1/"];
    let (code, out, err) = in_ci(&s, &cfg, &issuer, "ci-secret", &up);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        err.contains("logged in with the CI's OIDC token as ci by trust rule rel")
            && err.contains(&format!("token saved in {}", saved.display())),
        "{err}"
    );
    let kept: Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    assert!(
        kept["token"].as_str().is_some_and(|t| !t.is_empty()),
        "{kept}"
    );
    assert!(kept["expires"].as_i64().is_some(), "{kept}");
    assert!(cli_ok(&s, "ls out ci/run-1").contains("app.tar.gz"));

    // The next run: the saved token, nothing exchanged.
    let (code, out, err) = in_ci(&s, &cfg, &issuer, "ci-secret", &["whoami"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("ci at ") && out.contains(&format!("from {}", saved.display())),
        "{out}"
    );
    assert!(!err.contains("OIDC"), "{err}");
    // Ended: exchanged again.
    let mut ended = kept.clone();
    ended["expires"] = json!(1);
    std::fs::write(&saved, ended.to_string()).unwrap();
    let (code, out, err) = in_ci(&s, &cfg, &issuer, "ci-secret", &["whoami"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("from the CI's OIDC token, exchanged for this run"),
        "{out}"
    );
    assert!(err.contains("logged in with the CI's OIDC token"), "{err}");
    let again: Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    assert_ne!(again["token"], kept["token"]);

    // A token given wins; a job whose token is not given goes on
    // without one, said why.
    let tok = cli_ok(&s, "-q token create mine").trim().to_string();
    let (code, out, err) = in_ci(&s, &cfg, &issuer, "ci-secret", &["--token", &tok, "whoami"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("admin (server admin) at") && !err.contains("OIDC"),
        "{out}{err}"
    );
    let fresh = s.dir.path().join("ci-cfg2");
    let (code, _, err) = in_ci(&s, &fresh, &issuer, "wrong", &["ls", "out"]);
    assert_ne!(code, 0, "{err}");
    assert!(
        err.contains("no token given, and no OIDC token from the CI"),
        "{err}"
    );
    assert!(!fresh.join("pkgpod/client.json").exists());
}

/// `pkgpod` with home `home` (docker's and cargo's files there, its
/// ~/.local/bin first on PATH), the server's saved login, `stdin`
/// written to it: its exit code, output and errors.
fn in_home(s: &Server, home: &Path, args: &[&str], stdin: &str) -> (i32, String, String) {
    in_home_as(s, &mut s.cmd(), home, args, stdin)
}

/// [`in_home`] of command `c` (a link to pkgpod, set up as
/// [`Server::cmd`]).
fn in_home_as(
    _: &Server,
    c: &mut Command,
    home: &Path,
    args: &[&str],
    stdin: &str,
) -> (i32, String, String) {
    let path = format!(
        "{}:{}",
        home.join(".local/bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    c.env("HOME", home)
        .env("CARGO_HOME", home.join("cargo"))
        .env_remove("DOCKER_CONFIG")
        .env("PATH", path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut ch = c.spawn().unwrap();
    ch.stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let o = ch.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

/// Docker's helper: installed into a home's config.json (what is there
/// kept) with docker-credential-pkgpod on PATH; as docker runs it, the
/// server's token for its addresses alone, docker login's token or
/// password kept, erase forgetting it, list; uninstalled, what is not
/// pkgpod's stays.
#[test]
fn cli_docker_credential_helper() {
    let s = Server::start();
    add_users(&s, &["alice"]);
    let reg = format!("http://127.0.0.1:{}/", s.serve_port);
    s.mkrepo(&format!("img --format oci -s urls={reg}"));
    let home = s.dir.path().join("home");
    std::fs::create_dir_all(home.join(".docker")).unwrap();
    let before = json!({"auths": {"example.org": {"auth": "aGVsbG8="}}, "credHelpers": {"gcr.io": "gcloud"}});
    std::fs::write(home.join(".docker/config.json"), before.to_string()).unwrap();
    let (code, out, err) = in_home(&s, &home, &["credential", "install", "docker"], "");
    assert_eq!(code, 0, "{err}");
    let api_key = s.api.trim_start_matches("http://").to_string();
    let reg_key = format!("127.0.0.1:{}", s.serve_port);
    assert!(
        out.contains(&format!("docker asks pkgpod for {api_key}, {reg_key}")),
        "{out}"
    );
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(home.join(".docker/config.json")).unwrap()).unwrap();
    assert_eq!(cfg["auths"], before["auths"], "{cfg}");
    assert_eq!(
        cfg["credHelpers"],
        json!({"gcr.io": "gcloud", api_key.clone(): "pkgpod", reg_key.clone(): "pkgpod"}),
        "{cfg}"
    );
    let link = home.join(".local/bin/docker-credential-pkgpod");
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new(env!("CARGO_BIN_EXE_pkgpod"))
    );

    // As docker runs it.
    let helper = |args: &[&str], stdin: &str| {
        let c = s.cmd();
        let mut l = Command::new(&link);
        for (k, v) in c.get_envs() {
            match v {
                Some(v) => l.env(k, v),
                None => l.env_remove(k),
            };
        }
        in_home_as(&s, &mut l, &home, args, stdin)
    };
    let saved = |s: &Server| {
        let p = s.dir.path().join("cfg/pkgpod/client.json");
        serde_json::from_slice::<Value>(&std::fs::read(p).unwrap()).unwrap()["token"].clone()
    };
    let (code, out, err) = helper(&["get"], &reg_key);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v,
        json!({"ServerURL": reg_key, "Username": "token", "Secret": saved(&s)})
    );
    let (code, out, _) = helper(&["get"], "registry.example.org");
    assert_eq!(
        (code, out.trim()),
        (1, "credentials not found in native keychain")
    );
    let (code, out, _) = helper(&["list"], "");
    assert_eq!(code, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap(),
        json!({api_key.clone(): "token"})
    );

    // docker login: a token kept as it is, a password for a login token.
    let tok = cli_ok(&s, "-q token create pushes --write")
        .trim()
        .to_string();
    let creds = json!({"ServerURL": reg_key, "Username": "token", "Secret": tok});
    let (code, _, err) = helper(&["store"], &creds.to_string());
    assert_eq!(code, 0, "{err}");
    assert_eq!(saved(&s), json!(tok));
    let creds = json!({"ServerURL": reg_key, "Username": "alice", "Secret": "alice-password"});
    let (code, _, err) = helper(&["store"], &creds.to_string());
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.json(&["whoami"])["user"]["name"], "alice");
    let elsewhere =
        json!({"ServerURL": "registry.example.org", "Username": "token", "Secret": tok});
    assert_eq!(helper(&["store"], &elsewhere.to_string()).0, 1);
    let (code, _, err) = helper(&["erase"], &reg_key);
    assert_eq!(code, 0, "{err}");
    assert_eq!(saved(&s), json!(""));
    assert_eq!(helper(&["get"], &reg_key).0, 1);

    // Uninstalled: gcr.io's helper and the auths stay; the link goes.
    let (code, out, err) = in_home(&s, &home, &["credential", "uninstall", "docker"], "");
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("docker asks pkgpod no more for"), "{out}");
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(home.join(".docker/config.json")).unwrap()).unwrap();
    assert_eq!(cfg, before);
    assert!(std::fs::symlink_metadata(&link).is_err());
}

/// Cargo's provider: installed into a home's config.toml (what is there
/// kept); protocol 1 as cargo speaks it: the server's token for its
/// registries alone, login and logout keeping and forgetting it; with
/// cargo itself, a publish that takes its token from it; uninstalled,
/// the rest stays.
#[test]
fn cli_cargo_credential_provider() {
    let s = Server::start();
    let at = s.url("/crates/");
    s.mkrepo(&format!("crates --format cargo -s urls={at}"));
    let home = s.dir.path().join("home");
    std::fs::create_dir_all(home.join("cargo")).unwrap();
    let before =
        "[net]\nretry = 2\n\n[registries.other]\nindex = \"sparse+https://example.org/index/\"\n";
    let toml = home.join("cargo/config.toml");
    std::fs::write(&toml, before).unwrap();
    let (code, out, err) = in_home(&s, &home, &["credential", "install", "cargo"], "");
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("cargo asks pkgpod for crates"), "{out}");
    let exe = env!("CARGO_BIN_EXE_pkgpod");
    let provider = format!("credential-provider = [\"{exe}\", \"credential\", \"cargo\"]");
    assert_eq!(
        std::fs::read_to_string(&toml).unwrap(),
        format!("{before}\n[registries.crates]\nindex = \"sparse+{at}index/\"\n{provider}\n")
    );
    // Again: the same.
    in_home(
        &s,
        &home,
        &["credential", "install", "cargo", "--repo", "crates"],
        "",
    );
    assert!(
        std::fs::read_to_string(&toml)
            .unwrap()
            .matches("credential-provider")
            .count()
            == 1
    );

    // Protocol 1, as cargo speaks it (run with its flag alone).
    let req = |index: &str, kind: &str, more: Value| {
        let mut r = json!({
            "v": 1, "registry": {"index-url": index, "name": "crates"}, "kind": kind,
            "args": ["credential", "cargo"],
        });
        for (k, v) in more.as_object().unwrap() {
            r[k] = v.clone();
        }
        r.to_string()
    };
    let ours = format!("sparse+{at}index/");
    let token = cli_ok(&s, "-q token create pub --write").trim().to_string();
    let lines = [
        req(&ours, "get", json!({"operation": "read"})),
        req(
            "sparse+https://example.org/index/",
            "get",
            json!({"operation": "read"}),
        ),
        req(&ours, "login", json!({"token": token})),
        req(
            &ours,
            "get",
            json!({"operation": "publish", "name": "hello", "vers": "1.0.0", "cksum": "00"}),
        ),
        req(&ours, "logout", json!({})),
        req(&ours, "get", json!({"operation": "read"})),
        json!({"v": 2}).to_string(),
    ];
    // The admin's login, in a config of its own: login and logout
    // change it.
    let xdg = home.join(".config");
    std::fs::create_dir_all(xdg.join("pkgpod")).unwrap();
    let login = s.dir.path().join("cfg/pkgpod/client.json");
    std::fs::copy(login, xdg.join("pkgpod/client.json")).unwrap();
    let mut c = s.cmd();
    c.env("XDG_CONFIG_HOME", &xdg);
    let (code, out, err) = in_home_as(
        &s,
        &mut c,
        &home,
        &["--cargo-plugin"],
        &(lines.join("\n") + "\n"),
    );
    assert_eq!(code, 0, "{err}");
    let got: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(got[0], json!({"v": [1]}));
    assert_eq!(got[1]["Ok"]["kind"], "get", "{}", got[1]);
    assert!(
        got[1]["Ok"]["token"]
            .as_str()
            .is_some_and(|t| !t.is_empty() && t != token)
    );
    assert_eq!(got[2], json!({"Err": {"kind": "url-not-supported"}}));
    assert_eq!(got[3], json!({"Ok": {"kind": "login"}}));
    assert_eq!(
        got[4]["Ok"]["token"],
        json!(token),
        "the login's, kept: {}",
        got[4]
    );
    assert_eq!(got[5], json!({"Ok": {"kind": "logout"}}));
    assert_eq!(got[6]["Err"]["kind"], "not-found", "{}", got[6]);
    assert_eq!(got[7]["Err"]["kind"], "other", "{}", got[7]);

    // Cargo itself: a publish with the token pkgpod has.
    if pkgpod_deb::testutil::have("cargo") {
        let home2 = s.dir.path().join("home2");
        let kept = json!({"url": s.api, "token": token});
        let cfg = home2.join(".config/pkgpod");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("client.json"), kept.to_string()).unwrap();
        let mut c = s.cmd();
        c.env("XDG_CONFIG_HOME", home2.join(".config"));
        let (code, _, err) =
            in_home_as(&s, &mut c, &home2, &["credential", "install", "cargo"], "");
        assert_eq!(code, 0, "{err}");
        let src = "pub fn hello() -> &'static str { \"hello\" }\n";
        let d = cargo_crate(&home2, "hello_pod", "1.0.0", "", ("lib.rs", src));
        let publish = ["publish", "--registry", "crates", "--no-verify"];
        let (ok, out) = cargo_with(&home2, &d, &publish, None, None);
        assert!(ok, "{out}");
        let v = s.json(&["versions", "crates"]);
        assert_eq!(v[0]["summary"], "publish hello_pod 1.0.0", "{v}");
    }

    // Uninstalled: the rest stays.
    let (code, _, err) = in_home(&s, &home, &["credential", "uninstall", "cargo"], "");
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        std::fs::read_to_string(&toml).unwrap(),
        format!("{before}\n[registries.crates]\nindex = \"sparse+{at}index/\"\n")
    );
}
