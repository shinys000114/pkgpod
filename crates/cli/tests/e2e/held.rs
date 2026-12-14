// SPDX-License-Identifier: AGPL-3.0-only

//! Checks before publishing (lane g): the secret scanner and server
//! hooks a hosted repository runs on a client's upload, the uploads
//! they hold for review (202), released or rejected by the
//! repository's admins.

use reqwest::Method as M;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{repo, user};

/// A hook "q" that holds every upload for review, run by `repo`.
pub(crate) fn hold_uploads(s: &Server, repo: &str) {
    let say = "echo '{\"result\":\"quarantine\",\"message\":\"q looked\"}'";
    s.cli(&["hook", "create", "q", "--command", "/bin/sh", "-c", say])
        .unwrap();
    s.cli(&["repo", "set", repo, "hooks_before=q"]).unwrap();
}

/// The id of the only change held in `repo`.
pub(crate) fn held_id(s: &Server, repo: &str) -> String {
    let v = s.json(&["held", "list", repo]);
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
    v[0]["id"].to_string()
}

/// Releases every change held in `repo`: how many there were.
pub(crate) fn release_all(s: &Server, repo: &str) -> usize {
    let v = s.json(&["held", "list", repo]);
    let all = v.as_array().unwrap();
    for h in all {
        s.cli(&["held", "release", repo, &h["id"].to_string()])
            .unwrap();
    }
    all.len()
}

/// A GitLab token's shape, made of parts here (the scanner finds it).
fn secret_text() -> String {
    format!(
        "settings\ntoken: {}{}\n",
        ["gl", "pat", "-"].concat(),
        "x1-_".repeat(5)
    )
}

/// `POST /api/v1/repos/{repo}/upload?path=…` of `body` as admin.
fn api_upload(s: &Server, repo: &str, path: &str, body: &str) -> Reply {
    let pw = admin_password(s);
    send_as(
        M::POST,
        &format!(
            "{}/api/v1/repos/{repo}/upload?path={path}&filename=f",
            s.api
        ),
        Who::Pw("admin", &pw),
        body,
    )
}

/// `m path` of the API as admin, with a JSON body if given.
fn api(s: &Server, m: M, path: &str, body: Option<Value>) -> (u16, Value) {
    let pw = admin_password(s);
    let mut r = reqwest::blocking::Client::new()
        .request(m, format!("{}{path}", s.api))
        .basic_auth("admin", Some(pw));
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().unwrap();
    let st = r.status().as_u16();
    let t = r.text().unwrap();
    (st, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// What the serving listener answers at `path`, anonymous.
fn served(s: &Server, path: &str) -> (u16, String) {
    get(&s.url(path), None)
}

/// A secret in an upload holds it back: 202, why and its id, nothing
/// published; the repository's admin sees what was found, downloads
/// the file, releases it (published as uploaded) or rejects it (gone).
/// The API, the CLI and a tree PUT alike; each step is in the audit
/// log. Uploaded again while it waits, it is the same held change.
#[test]
fn a_secret_holds_an_upload_for_review() {
    let s = Server::start();
    repo(&s, "acme --format files -s visibility=public");

    // The API: 202, the id in the header and the body.
    let r = api_upload(&s, "acme", "conf/hello.txt", &secret_text());
    assert_eq!(r.status, 202, "{}", r.body);
    let id: i64 = r.h("x-pkgpod-held").expect("held header").parse().unwrap();
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v[0]["held"], id, "{v}");
    assert_eq!(v[0]["version"], Value::Null, "{v}");
    let msg = v[0]["message"].as_str().unwrap();
    assert!(msg.starts_with("held for review: secrets"), "{msg}");
    assert!(
        msg.ends_with(&format!("; id {id}; /r/acme/held/{id}")),
        "{msg}"
    );
    assert_eq!(served(&s, "/acme/conf/hello.txt").0, 404);
    // Uploaded again while it waits: the same held change, told once.
    let r = api_upload(&s, "acme", "conf/hello.txt", &secret_text());
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-held"), Some(id.to_string()));
    assert_eq!(audited_rows(&s, "acme", "upload held").len(), 1);

    // What was found, by whom, the file.
    let (st, h) = api(&s, M::GET, &format!("/api/v1/repos/acme/held/{id}"), None);
    assert_eq!(st, 200, "{h}");
    assert_eq!(h["actor"], "admin", "{h}");
    assert_eq!(h["verdict"], "quarantine", "{h}");
    assert_eq!(h["findings"][0]["rule"], "gitlab-token", "{h}");
    assert_eq!(h["findings"][0]["hook"], "secrets", "{h}");
    assert_eq!(h["files"][0]["path"], "conf/hello.txt", "{h}");
    assert!(h["expires"].as_i64().unwrap() > pkgpod_base_now() + 13 * 86400);
    let (st, f) = api(
        &s,
        M::GET,
        &format!("/api/v1/repos/acme/held/{id}/files/conf%2Fhello.txt"),
        None,
    );
    assert_eq!((st, f), (200, Value::String(secret_text())));
    let out = cli_ok(&s, "held list acme");
    assert!(
        out.contains("conf/hello.txt") && out.contains("secrets"),
        "{out}"
    );
    let out = cli_ok(&s, &format!("held show acme {id}"));
    assert!(
        out.contains("found gitlab-token in conf/hello.txt"),
        "{out}"
    );
    // Another repository's id is not found there.
    repo(&s, "other --format files");
    let (st, _) = api(&s, M::GET, &format!("/api/v1/repos/other/held/{id}"), None);
    assert_eq!(st, 404);

    // Released: published as uploaded, the checks not run again.
    let out = cli_ok(&s, &format!("held release acme {id}"));
    assert!(out.contains("version"), "{out}");
    assert_eq!(served(&s, "/acme/conf/hello.txt"), (200, secret_text()));
    let (_, l) = api(&s, M::GET, "/api/v1/repos/acme/held", None);
    assert_eq!(l, json!([]));
    let v = s.json(&["versions", "acme"]);
    assert_eq!(v[0]["actor"], "admin", "{v}");

    // The CLI's upload: it succeeds, saying why it was held.
    let f = s.dir.path().join("two.txt");
    std::fs::write(&f, secret_text()).unwrap();
    let out = s
        .cli(&[
            "upload",
            "acme",
            f.to_str().unwrap(),
            "-s",
            "path=conf/two.txt",
        ])
        .unwrap();
    assert!(out.contains("held for review: secrets"), "{out}");
    let id2: i64 = out
        .split("; id ")
        .nth(1)
        .and_then(|t| t.split(';').next())
        .unwrap()
        .parse()
        .unwrap();
    // Rejected: gone, never published; why kept in the audit log.
    let out = cli_ok(
        &s,
        &format!("held reject acme {id2} --reason looked-bad -y"),
    );
    assert!(out.contains("rejected"), "{out}");
    let rows = audited_rows(&s, "acme", "held reject");
    assert!(rows[0].contains("because: looked-bad"), "{rows:?}");
    assert_eq!(served(&s, "/acme/conf/two.txt").0, 404);
    let (st, _) = api(&s, M::GET, &format!("/api/v1/repos/acme/held/{id2}"), None);
    assert_eq!(st, 404);

    // A tree PUT: 202, the reason in plain text.
    let pw = admin_password(&s);
    let r = send_as(
        M::PUT,
        &s.url("/acme/conf/three.txt"),
        Who::Pw("admin", &pw),
        secret_text(),
    );
    assert_eq!(r.status, 202, "{}", r.body);
    assert!(r.body.starts_with("held for review: secrets"), "{}", r.body);
    assert!(r.h("x-pkgpod-held").is_some());

    // A file with no secret is published at once.
    let r = api_upload(&s, "acme", "conf/plain.txt", "hello\n");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(served(&s, "/acme/conf/plain.txt").1, "hello\n");

    // Off: published at once, secret or not.
    cli_ok(&s, "repo set acme scan_secrets=false");
    let r = api_upload(&s, "acme", "conf/four.txt", &secret_text());
    assert_eq!(r.status, 200, "{}", r.body);

    for (action, n) in [("upload held", 3), ("held release", 1), ("held reject", 1)] {
        assert_eq!(audited_rows(&s, "acme", action).len(), n, "{action}");
    }
}

/// A zip of one stored member, `name` holding `data`, as `zip -0`
/// writes it; `method` in its headers.
fn stored_zip(name: &str, data: &[u8], method: u16) -> Vec<u8> {
    let crc = !data.iter().fold(!0u32, |mut c, b| {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
        }
        c
    });
    let n = |x: usize| u32::try_from(x).unwrap();
    let common = |z: &mut Vec<u8>| {
        for h in [20u16, 0, method, 0, 0] {
            z.extend(h.to_le_bytes());
        }
        for w in [crc, n(data.len()), n(data.len())] {
            z.extend(w.to_le_bytes());
        }
        z.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
    };
    let mut z = b"PK\x03\x04".to_vec();
    common(&mut z);
    z.extend([0, 0]);
    z.extend(name.as_bytes());
    z.extend(data);
    let at = z.len();
    z.extend(b"PK\x01\x02\x14\x00");
    common(&mut z);
    // No extra field or comment, disk 0, no attributes, at 0.
    z.extend([0; 16]);
    z.extend(name.as_bytes());
    let size = n(z.len() - at);
    z.extend(b"PK\x05\x06\0\0\0\0\x01\x00\x01\x00");
    z.extend(size.to_le_bytes());
    z.extend(n(at).to_le_bytes());
    z.extend([0, 0]);
    z
}

/// A jar with a launch script in front is read as a zip: a secret in it
/// holds the upload, and so does a member the scanner cannot read,
/// named in why.
#[test]
fn the_scanner_reads_a_jar_behind_a_launch_script() {
    let s = Server::start();
    repo(&s, "acme --format files");
    let upload = |path: &str, member: &[u8], method: u16| {
        let mut f = b"#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n".to_vec();
        f.extend(stored_zip("config.properties", member, method));
        let p = s.dir.path().join("acme");
        std::fs::write(&p, &f).unwrap();
        let path = format!("path={path}");
        s.cli(&["upload", "acme", p.to_str().unwrap(), "-s", &path])
            .unwrap()
    };
    let out = upload("bin/one", secret_text().as_bytes(), 0);
    assert!(out.contains("held for review: secrets"), "{out}");
    assert!(out.contains("one!config.properties"), "{out}");
    let out = upload("bin/two", b"hello", 0);
    assert!(!out.contains("held"), "{out}");
    let out = upload("bin/three", b"hello", 14);
    assert!(out.contains("held for review: secrets"), "{out}");
    assert!(out.contains("Could not read what is in"), "{out}");
    assert!(out.contains("three!config.properties"), "{out}");
}

/// Server hooks: added by server admins, picked by name; an unknown
/// name is refused, one in use is not removed. A repository's readers
/// do not see its checks' settings. A reject refuses the upload with
/// the hook's words, a warning publishes it and is kept in its checks,
/// a hook that fails counts as hooks_on_failure says. An HTTP hook is
/// given a signed address of each file, good only for it.
#[test]
fn hooks_decide_what_is_published() {
    let s = Server::start();
    repo(&s, "acme --format files -s visibility=public");
    let say = |name: &str, result: &str| {
        let json = format!("echo '{{\"result\":\"{result}\",\"message\":\"{name} said so\"}}'");
        let out = s
            .cli(&[
                "hook",
                "create",
                name,
                "--timeout",
                "20",
                "--command",
                "/bin/sh",
                "-c",
                &json,
            ])
            .unwrap();
        assert!(out.contains(&format!("hook {name}: command, 20s")), "{out}");
    };
    say("q", "quarantine");
    say("r", "reject");
    say("w", "warn");
    s.cli(&[
        "hook",
        "create",
        "boom",
        "--command",
        "/bin/sh",
        "-c",
        "echo 'no table /srv/boom.db' >&2; exit 3",
    ])
    .unwrap();
    let (st, _) = api(
        &s,
        M::POST,
        "/api/v1/hooks",
        Some(json!({"name": "q", "argv": ["/bin/true"]})),
    );
    assert_eq!(st, 409);
    let out = s.cli(&["hook", "test", "q"]).unwrap();
    assert!(
        out.contains("q: quarantine") && out.contains("q said so"),
        "{out}"
    );

    // Unknown names are refused; readers do not see these settings.
    let e = cli_fails(&s, "repo set acme hooks_before=nope");
    assert!(e.contains("no hook \"nope\""), "{e}");
    cli_ok(&s, "repo set acme hooks_before=r");
    user(&s, "reader");
    cli_ok(&s, "grant set acme user:reader read");
    let r = send_as(
        M::GET,
        &format!("{}/api/v1/repos/acme", s.api),
        Who::User("reader"),
        "",
    );
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["settings"]["visibility"], "public", "{v}");
    for k in [
        "scan_secrets",
        "scan_verdict",
        "hooks_before",
        "hooks_on_failure",
        "held_days",
    ] {
        assert!(v["settings"].get(k).is_none(), "{k}: {v}");
    }
    let e = cli_fails(&s, "hook delete r -y");
    assert!(e.contains("acme"), "{e}");
    // Named after publishing only: kept too, the repository named.
    repo(&s, "later --format files -s hooks_after=w");
    let e = cli_fails(&s, "hook delete w -y");
    assert!(e.contains("hooks_after of later"), "{e}");

    // A reject: refused, the hook's words.
    let r = api_upload(&s, "acme", "a.txt", "hello\n");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("r said so"), "{}", r.body);
    assert_eq!(served(&s, "/acme/a.txt").0, 404);

    // A warning: published, kept in the version's checks.
    cli_ok(&s, "repo set acme hooks_before=w");
    let r = api_upload(&s, "acme", "a.txt", "hello\n");
    assert_eq!(r.status, 200, "{}", r.body);
    let v = s.json(&["versions", "acme"]);
    assert_eq!(v[0]["checks"]["gate"]["verdict"], "warn", "{v}");
    let warned = v[0]["checks"]["gate"]["warnings"][0].as_str().unwrap();
    assert!(warned.contains("w said so"), "{v}");
    // Its readers are not shown what the checks said.
    let seq = v[0]["seq"].as_i64().unwrap();
    for at in [
        "versions".to_string(),
        format!("versions/{seq}"),
        "lineage".into(),
    ] {
        let r = send_as(
            M::GET,
            &format!("{}/api/v1/repos/acme/{at}", s.api),
            Who::User("reader"),
            "",
        );
        assert_eq!(r.status, 200, "{at}: {}", r.body);
        assert!(!r.body.contains("w said so"), "{at}: {}", r.body);
    }

    // A hook that fails: rejected, or passed, as the repository says.
    // The client is told it failed; why, with what it wrote, is for
    // admins.
    cli_ok(&s, "repo set acme hooks_before=boom");
    let r = api_upload(&s, "acme", "b.txt", "hello\n");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("boom failed"), "{}", r.body);
    assert!(!r.body.contains("/srv/boom.db"), "{}", r.body);
    let refused = audited_rows(&s, "acme", "upload rejected");
    assert!(
        refused[0].contains("boom failed: exited with 3: no table /srv/boom.db"),
        "{refused:?}"
    );
    // A writer's Activity says what was refused or warned, not what the
    // checks said, nor which hooks the settings name.
    user(&s, "dev");
    cli_ok(&s, "grant set acme user:dev write");
    let dev = Console::login(&s, "dev", "dev-password");
    let act = dev.text("/r/acme/activity");
    assert!(
        act.contains("What the checks said is shown to the repository"),
        "{act}"
    );
    assert!(
        act.contains("the checks before or after publishing not shown"),
        "{act}"
    );
    for not in ["boom", "r said so", "w said so", "hooks_before"] {
        assert!(!act.contains(not), "{not}: {act}");
    }
    cli_ok(&s, "repo set acme hooks_on_failure=pass");
    let r = api_upload(&s, "acme", "b.txt", "hello\n");
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.body.contains("boom.db"), "{}", r.body);

    // An HTTP hook: posted the upload with a signed address of each
    // file, which answers while the change is held, and nothing else.
    // That address is the server's console_url: without one it is not
    // added.
    let code = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200));
    let (url, got) = receiver(code);
    let e = s
        .cli(&["hook", "create", "web", "--http", &url])
        .unwrap_err();
    assert!(e.contains("console_url, which is not set"), "{e}");
    cli_ok(&s, &format!("settings set --console-url {}", s.api));
    s.cli(&["hook", "create", "web", "--http", &url]).unwrap();
    cli_ok(&s, "repo set acme hooks_before=q,web");
    let r = api_upload(&s, "acme", "c.txt", "hello held\n");
    assert_eq!(r.status, 202, "{}", r.body);
    let id: i64 = r.h("x-pkgpod-held").unwrap().parse().unwrap();
    let posted = got.lock().unwrap().clone();
    assert_eq!(posted.len(), 1);
    let input: Value = serde_json::from_str(&posted[0].2).unwrap();
    assert_eq!(input["repo"], "acme", "{input}");
    let at = input["files"][0]["url"].as_str().unwrap().to_string();
    assert!(at.contains("/api/v1/hook-files/"), "{at}");
    assert_eq!(get(&at, None), (200, "hello held\n".to_string()));
    let forged = format!("{}0", &at[..at.len() - 1]);
    let forged = if forged == at {
        format!("{}1", &at[..at.len() - 1])
    } else {
        forged
    };
    assert_eq!(get(&forged, None).0, 404);
    let (st, h) = api(&s, M::GET, &format!("/api/v1/repos/acme/held/{id}"), None);
    assert_eq!(st, 200);
    let hooks: Vec<&str> = h["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["hook"].as_str().unwrap())
        .collect();
    assert!(hooks.contains(&"q") && hooks.contains(&"web"), "{h}");
    cli_ok(&s, &format!("held reject acme {id} -y"));
    assert_eq!(get(&at, None).0, 404);
    // Without a console_url an HTTP hook fails, and says why; it is not
    // tested either.
    let (st, _) = api(
        &s,
        M::PATCH,
        "/api/v1/settings",
        Some(json!({"console_url": ""})),
    );
    assert_eq!(st, 200);
    let r = api_upload(&s, "acme", "d.txt", "hello held\n");
    assert_eq!(r.status, 202, "{}", r.body);
    let id: i64 = r.h("x-pkgpod-held").unwrap().parse().unwrap();
    let (_, h) = api(&s, M::GET, &format!("/api/v1/repos/acme/held/{id}"), None);
    let web = h["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["hook"] == "web")
        .unwrap()
        .clone();
    assert!(
        web["failed"].as_str().unwrap().contains("console_url"),
        "{h}"
    );
    assert_eq!(got.lock().unwrap().len(), 1, "not posted");
    let e = cli_fails(&s, "hook test web");
    assert!(e.contains("console_url"), "{e}");
    cli_ok(&s, &format!("held reject acme {id} -y"));

    let out = cli_ok(&s, "hook list");
    assert!(out.contains("web") && out.contains("acme"), "{out}");
    cli_ok(&s, "repo set acme hooks_before=");
    cli_ok(&s, "hook delete r -y");
    assert_eq!(audited_rows(&s, "acme", "upload rejected").len(), 2);
    // A hook that echoes what it was given and exits with 1 rejects,
    // whatever JSON it echoed; its reason, from all of its JSON, is
    // what the client is told.
    let echo = "echo '{\"result\":\"pass\"}'; exit 1";
    s.cli(&["hook", "create", "echo", "--command", "/bin/sh", "-c", echo])
        .unwrap();
    let why = "echo '{\"result\":\"pass\",\"message\":\"a licence not allowed\"}'; exit 1";
    s.cli(&["hook", "create", "lic", "--command", "/bin/sh", "-c", why])
        .unwrap();
    cli_ok(&s, "repo set acme hooks_before=echo");
    let r = api_upload(&s, "acme", "e.txt", "hello\n");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("echo refused it"), "{}", r.body);
    assert!(!r.body.contains("result"), "{}", r.body);
    cli_ok(&s, "repo set acme hooks_before=lic");
    let r = api_upload(&s, "acme", "e.txt", "hello\n");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(
        r.body.contains("lic refused it: a licence not allowed"),
        "{}",
        r.body
    );
    assert_eq!(served(&s, "/acme/e.txt").0, 404);
    assert_eq!(audited_rows(&s, "acme", "upload warned").len(), 1);
    assert_eq!(audited_rows(&s, "q", "hook").len(), 1);
}

/// An upload held while another changes the repository is published
/// on release with that other change kept; one whose file changed
/// since is refused (409), naming the path, and stays held.
#[test]
fn a_release_keeps_what_changed_since() {
    let s = Server::start();
    repo(&s, "acme --format files -s visibility=public");
    let r = api_upload(&s, "acme", "x/one.txt", &secret_text());
    assert_eq!(r.status, 202);
    let one: i64 = r.h("x-pkgpod-held").unwrap().parse().unwrap();
    let r = api_upload(&s, "acme", "x/two.txt", &secret_text());
    let two: i64 = r.h("x-pkgpod-held").unwrap().parse().unwrap();
    // Meanwhile: another file, and two.txt put another way.
    assert_eq!(api_upload(&s, "acme", "x/other.txt", "hello\n").status, 200);
    cli_ok(&s, "repo set acme scan_secrets=false");
    assert_eq!(api_upload(&s, "acme", "x/two.txt", "plain\n").status, 200);
    let (st, v) = api(
        &s,
        M::POST,
        &format!("/api/v1/repos/acme/held/{one}/release"),
        None,
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(served(&s, "/acme/x/other.txt").1, "hello\n");
    assert_eq!(served(&s, "/acme/x/one.txt").1, secret_text());
    let (st, v) = api(
        &s,
        M::POST,
        &format!("/api/v1/repos/acme/held/{two}/release"),
        None,
    );
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("x/two.txt"), "{v}");
    let (st, _) = api(&s, M::GET, &format!("/api/v1/repos/acme/held/{two}"), None);
    assert_eq!(st, 200);
}

/// twine's upload (as twine sends it) and a chart's upload to a chart
/// repository, held: 202, why in plain text; released, served.
#[test]
fn twine_and_chart_uploads_are_held() {
    if !pkgpod_deb::testutil::have("python3") {
        return;
    }
    let s = Server::start();
    let w = crate::formats::repo_token(&s, "py --format pypi");
    repo(&s, "charts --format helm");
    let c = crate::formats::token(&s, "charts-w", "charts", true);
    hold_uploads(&s, "py");
    cli_ok(&s, "repo set charts hooks_before=q");

    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    let f = make_dist(&d, "hello", "1.0.0", "wheel", "", 0);
    let (st, said) = twine_upload(&s.url("/py/"), Some(("__token__", &w)), &f);
    assert_eq!(st, 202, "{said}");
    assert!(
        said.starts_with("held for review: q: q looked; id "),
        "{said}"
    );
    let page = |s: &Server| get(&s.url("/py/simple/hello/"), Some(("__token__", &w)));
    assert!(!page(&s).1.contains("hello-1.0.0"));
    assert_eq!(release_all(&s, "py"), 1);
    let (st, text) = page(&s);
    assert!(st == 200 && text.contains("hello-1.0.0"), "{st} {text}");

    let work = s.dir.path().join("chart");
    std::fs::create_dir_all(&work).unwrap();
    let tgz = crate::helm::chart(&work, "0.1.0", "x");
    let (st, said) = crate::formats::put_as(&s, "/charts/upload", &c, tgz);
    assert_eq!(st, 202, "{said}");
    assert!(
        said.starts_with("held for review: q: q looked; id "),
        "{said}"
    );
    assert_eq!(release_all(&s, "charts"), 1);
    let (st, index) = get(&s.url("/charts/index.yaml"), Some(("token", &c)));
    assert!(
        st == 200 && index.contains("version: 0.1.0"),
        "{st} {index}"
    );
}

/// A change held for review that came through a group is guarded by
/// the group again as it is released: a name another member took
/// meanwhile is refused, as the write would be now; one no other member
/// has is released.
#[test]
fn held_release_through_a_group_is_guarded_again() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create xd --format npm
         repo create xh --format npm
         repo create xg --format npm -k group -s members=xd,xh -s deploy=xd",
    );
    hold_uploads(&s, "xd");
    let w = s.add_token("w --repos xd,xh,xg --write");
    let publish = |repo: &str, name: &str| {
        let tgz = format!("{name} 1.0.0").into_bytes();
        let doc = json!({
            "name": name,
            "versions": {"1.0.0": {"name": name, "version": "1.0.0"}},
            "dist-tags": {"latest": "1.0.0"},
            "_attachments": {format!("{name}-1.0.0.tgz"): {"data": b64(&tgz), "length": tgz.len()}},
        });
        let r = reqwest::blocking::Client::new()
            .put(s.url(&format!("/{repo}/{name}")))
            .bearer_auth(&w)
            .json(&doc)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = publish("xg", "hello");
    assert_eq!(st, 202, "{body}");
    let id = held_id(&s, "xd");
    let (_, h) = api(&s, M::GET, &format!("/api/v1/repos/xd/held/{id}"), None);
    assert_eq!(h["via"], "xg", "{h}");
    let (st, body) = publish("xh", "hello");
    assert_eq!(st, 201, "{body}");
    let (st, v) = api(
        &s,
        M::POST,
        &format!("/api/v1/repos/xd/held/{id}/release"),
        None,
    );
    assert_eq!(st, 409, "{v}");
    let why = "group xg has this name from another of its members";
    assert!(v.to_string().contains(why), "{v}");
    assert_eq!(held_id(&s, "xd"), id);
    cli_ok(&s, &format!("held reject xd {id} -y"));
    // A name no other member has: released through the group's guard.
    let (st, body) = publish("xg", "acme");
    assert_eq!(st, 202, "{body}");
    let id = held_id(&s, "xd");
    let at = format!("/api/v1/repos/xd/held/{id}/release");
    let (st, v) = api(&s, M::POST, &at, None);
    assert_eq!(st, 200, "{v}");
    let names = s.json(&["repo", "packages", "xd"]);
    assert_eq!(names.as_array().map(Vec::len), Some(1), "{names}");
}

/// A held upload to a path file_history keeps is released as the upload
/// would be published: the file it replaces stays a version of it.
#[test]
fn held_release_keeps_file_history() {
    let s = Server::start();
    s.add_repo("storage files visibility=public file_history=monthly/=3");
    hold_uploads(&s, "storage");
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    for m in ["20261001", "20261101"] {
        let f = dir.join(format!("hello-{m}.img.xz"));
        std::fs::write(&f, format!("image {m}")).unwrap();
        let at = "path=monthly/acme/hello.img.xz";
        s.cli(&["upload", "storage", f.to_str().unwrap(), "-s", at])
            .unwrap();
        assert_eq!(release_all(&s, "storage"), 1);
    }
    let at = |p: &str| get(&s.url(&format!("/storage/monthly/acme/{p}")), None);
    assert_eq!(at("hello.img.xz"), (200, "image 20261101".to_string()));
    let first = (200, "image 20261001".to_string());
    assert_eq!(at("hello.img.xz?version=1"), first);
    assert_eq!(at("hello-20261001.img.xz"), first);
}

/// npm's publish of `name` `version` to `repo` with token `t`: the
/// status and body of its answer.
fn npm_put(s: &Server, t: &str, repo: &str, name: &str, version: &str) -> (u16, String) {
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
        .bearer_auth(t)
        .json(&doc)
        .send()
        .unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// What a repository's settings refuse is refused at upload, never
/// held: a writer's new name that publish_rules give to the admins (as
/// npm answers a refusal, 403), with nothing held. A held upload is
/// released as its uploader's: a writer's, whose name publish_rules
/// gave to the admins since, is refused (409) and stays held; an
/// admin's is published, its audit row written with its end.
#[test]
fn held_uploads_are_checked_as_their_uploaders() {
    let s = Server::start();
    cli_ok(&s, "repo create js --format npm");
    let w = cli_token(&s, "w --repos js --write");
    let a = cli_token(&s, "a --repos js --admin");
    hold_uploads(&s, "js");
    let rules = |p: &str| json!({"settings": {"publish_rules": [{"pattern": p, "role": "admin"}]}});
    let (st, v) = api(&s, M::PATCH, "/api/v1/repos/js", Some(rules("corp-*")));
    assert_eq!(st, 200, "{v}");
    let (st, body) = npm_put(&s, &w, "js", "corp-tool", "1.0.0");
    assert_eq!(st, 403, "{body}");
    assert!(
        body.contains("corp-tool is a new name in js, whose publish_rules give it to its admins"),
        "{body}"
    );
    assert_eq!(s.json(&["held", "list", "js"]), json!([]));

    // A writer's upload held, then its name given to the admins.
    assert_eq!(npm_put(&s, &w, "js", "hello", "1.0.0").0, 202);
    let id = held_id(&s, "js");
    let (st, v) = api(&s, M::PATCH, "/api/v1/repos/js", Some(rules("hello*")));
    assert_eq!(st, 200, "{v}");
    let release = format!("/api/v1/repos/js/held/{id}/release");
    let (st, v) = api(&s, M::POST, &release, None);
    assert_eq!(st, 409, "{v}");
    assert!(
        v.to_string()
            .contains("hello is a new name in js, whose publish_rules give it to its admins"),
        "{v}"
    );
    assert_eq!(held_id(&s, "js"), id);
    assert!(audited_rows(&s, "js", "held release").is_empty());
    let at = format!("/api/v1/repos/js/held/{id}/reject");
    let (st, v) = api(&s, M::POST, &at, None);
    // Lane d (P10b): asked first; the same call with its id does it.
    let asked = confirm_id(st, &v).unwrap_or_else(|| panic!("{st} {v}"));
    let (st, v) = api(&s, M::POST, &with_confirm(&at, &asked), None);
    assert_eq!(st, 200, "{v}");
    let rejected = audited_rows(&s, "js", "held reject");
    let said = format!("held change {id} of admin: publish hello@1.0.0 (latest)");
    assert_eq!(rejected, [said]);

    // An admin's: held, released by the admin, published.
    assert_eq!(npm_put(&s, &a, "js", "corp-tool", "1.0.0").0, 202);
    let id = held_id(&s, "js");
    let (st, v) = api(
        &s,
        M::POST,
        &format!("/api/v1/repos/js/held/{id}/release"),
        None,
    );
    assert_eq!(st, 200, "{v}");
    assert!(v["version"].is_i64(), "{v}");
    assert_eq!(audited_rows(&s, "js", "held release").len(), 1);
    assert_eq!(s.json(&["held", "list", "js"]), json!([]));
}

/// An OCI push over an immutable tag is refused (409) though a key in
/// its config would have held it for review: never answered 201 and
/// held. Pushed to another tag, it is held.
#[test]
fn an_oci_push_over_an_immutable_tag_is_refused_not_held() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public -s immutable_tags=v*");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    reg.push_image("img/app", "v1", b"hello layer");
    let cfg = reg.blob("img/app", secret_text().as_bytes());
    let l2 = reg.blob("img/app", b"acme layer");
    let m2 = image_manifest(&cfg, &[(&l2, 10)], None);
    let (st, body) = reg.manifest("img/app", "v1", OCI_M, &m2);
    assert_eq!(st, 409, "{body}");
    assert!(
        body.contains("app:v1 is an immutable tag of img (immutable_tags)"),
        "{body}"
    );
    assert_eq!(s.json(&["held", "list", "img"]), json!([]));
    let (st, body) = reg.manifest("img/app", "next", OCI_M, &m2);
    assert_eq!(st, 201, "{body}");
    assert_eq!(
        s.json(&["held", "list", "img"]).as_array().map(Vec::len),
        Some(1)
    );
}

/// The scanner reads an OCI image's layers, each within limits of its
/// own. A push by tag of an image whose layer (a tar.gz) holds a secret
/// is refused, as the repository says (`scan_verdict=reject`), the
/// finding named by the manifest's path, the layer's digest and the
/// file in it. An image whose layer holds a file larger than the
/// scanner reads (32 MiB) is taken with a warning, as an over-limit
/// file is; so is one with a foreign layer, which is not here to read.
#[test]
fn oci_layers_are_scanned() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public -s scan_verdict=reject");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let sha = |b: &[u8]| format!("sha256:{}", pkgpod_deb::hash::hash_bytes(b).sha256);
    let gz_layers = |m: String| m.replace("layer.v1.tar\"", "layer.v1.tar+gzip\"");
    let cfg = reg.blob("img/app", b"{}");

    let dir = s.dir.path().join("leaky");
    std::fs::create_dir_all(dir.join("etc/acme")).unwrap();
    std::fs::write(dir.join("etc/acme/settings.yml"), secret_text()).unwrap();
    let leaky = crate::formats::tar_gz(&dir, &["etc"]);
    let base = reg.blob("img/app", b"hello base layer");
    let l = reg.blob("img/app", &leaky);
    let m = gz_layers(image_manifest(
        &cfg,
        &[(&base, 16), (&l, leaky.len())],
        None,
    ));
    let (st, body) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 409, "{body}");
    let at = format!(
        "app/_manifests/{}!{l}!etc/acme/settings.yml, line 2",
        sha(m.as_bytes())
    );
    assert!(
        body.contains("rejected by the checks: secrets refused it: Found a gitlab-token in ")
            && body.contains(&at),
        "{body}"
    );
    assert_eq!(reg.status(M::GET, "/v2/img/app/manifests/1.0"), 404);

    let dir = s.dir.path().join("big");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("zeros.bin"), vec![0u8; 33 << 20]).unwrap();
    let big = crate::formats::tar_gz(&dir, &["zeros.bin"]);
    let l = reg.blob("img/app", &big);
    let m = gz_layers(image_manifest(&cfg, &[(&l, big.len())], None));
    let (st, body) = reg.manifest("img/app", "2.0", OCI_M, &m);
    assert_eq!(st, 201, "{body}");
    let warned = audited_rows(&s, "img", "upload warned");
    let why = format!(
        "app/_manifests/{}!{l}!zeros.bin: larger than 32 MiB: only its start read",
        sha(m.as_bytes())
    );
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains(&why), "{warned:?}");
    assert_eq!(reg.status(M::GET, "/v2/img/app/manifests/2.0"), 200);

    let elsewhere = sha(b"a layer kept elsewhere");
    let m = image_manifest(&cfg, &[(&elsewhere, 22)], None).replace(
        &format!(r#""digest":"{elsewhere}","size":22"#),
        &format!(r#""digest":"{elsewhere}","size":22,"urls":["https://example.org/l"]"#),
    );
    let (st, body) = reg.manifest("img/app", "3.0", OCI_M, &m);
    assert_eq!(st, 201, "{body}");
    let warned = audited_rows(&s, "img", "upload warned");
    let why = format!(
        "app/_manifests/{}!{elsewhere}: a foreign layer, kept elsewhere: not read",
        sha(m.as_bytes())
    );
    assert!(warned.iter().any(|w| w.contains(&why)), "{warned:?}");
}

/// A manifest pushed by its digest alone is checked as one pushed by a
/// tag, with its config and layers: one whose layer holds a secret is
/// refused, as the repository says (`scan_verdict=reject`), the finding
/// named as a tag push's is; a reader pulls neither it nor that layer
/// by its digest (a layer no manifest names is a writer's alone, as
/// docker asks whether it is there). An index's children pushed by
/// their digest, then the index by its tag, are taken and pulled. A
/// signature pushed by its digest is taken and listed as a referrer;
/// one whose layer leaks is refused and not listed.
#[test]
fn oci_a_push_by_digest_alone_is_checked() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public -s scan_verdict=reject");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let anon = Reg::of(&s, None);
    let sha = |b: &[u8]| format!("sha256:{}", pkgpod_deb::hash::hash_bytes(b).sha256);
    let gz_layers = |m: String| m.replace("layer.v1.tar\"", "layer.v1.tar+gzip\"");
    let cfg = reg.blob("img/app", b"{}");

    let dir = s.dir.path().join("leaky");
    std::fs::create_dir_all(dir.join("etc/acme")).unwrap();
    std::fs::write(dir.join("etc/acme/settings.yml"), secret_text()).unwrap();
    let leaky = crate::formats::tar_gz(&dir, &["etc"]);
    let l = reg.blob("img/app", &leaky);
    let m = gz_layers(image_manifest(&cfg, &[(&l, leaky.len())], None));
    let dm = sha(m.as_bytes());
    let (st, body) = reg.manifest("img/app", &dm, OCI_M, &m);
    assert_eq!(st, 409, "{body}");
    let at = format!("app/_manifests/{dm}!{l}!etc/acme/settings.yml, line 2");
    assert!(
        body.contains("rejected by the checks: secrets refused it: Found a gitlab-token in ")
            && body.contains(&at),
        "{body}"
    );
    let manifest = format!("/v2/img/app/manifests/{dm}");
    let layer = format!("/v2/img/app/blobs/{l}");
    for r in [&anon, &reg] {
        assert_eq!(r.status(M::GET, &manifest), 404);
        assert_eq!(r.status(M::HEAD, &manifest), 404);
    }
    assert_eq!(anon.status(M::GET, &layer), 404);
    assert_eq!(anon.status(M::HEAD, &layer), 404);
    assert_eq!(reg.status(M::HEAD, &layer), 200);

    // As docker pushes an index: its children by their digest first.
    let mut children = Vec::new();
    for data in [&b"hello amd64"[..], b"hello arm64"] {
        let l = reg.blob("img/app", data);
        let m = image_manifest(&cfg, &[(&l, data.len())], None);
        let d = sha(m.as_bytes());
        assert_eq!(reg.manifest("img/app", &d, OCI_M, &m).0, 201);
        children.push((d, m.len(), l));
    }
    let listed: Vec<String> = children
        .iter()
        .map(|(d, n, _)| format!(r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{n}}}"#))
        .collect();
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}}"#,
        listed.join(",")
    );
    let oci_index = "application/vnd.oci.image.index.v1+json";
    assert_eq!(reg.manifest("img/app", "multi", oci_index, &index).0, 201);
    assert_eq!(anon.status(M::GET, "/v2/img/app/manifests/multi"), 200);
    for (d, _, l) in &children {
        let child = format!("/v2/img/app/manifests/{d}");
        assert_eq!(anon.status(M::GET, &child), 200, "{d}");
        assert_eq!(anon.status(M::GET, &format!("/v2/img/app/blobs/{l}")), 200);
    }

    // A signature of the index by its digest; another whose layer leaks.
    let subject = sha(index.as_bytes());
    let note = reg.blob("img/app", b"signed by acme");
    let sig = image_manifest(&cfg, &[(&note, 14)], Some(&subject));
    assert_eq!(
        reg.manifest("img/app", &sha(sig.as_bytes()), OCI_M, &sig).0,
        201
    );
    let bad = gz_layers(image_manifest(&cfg, &[(&l, leaky.len())], Some(&subject)));
    let (st, body) = reg.manifest("img/app", &sha(bad.as_bytes()), OCI_M, &bad);
    assert_eq!(st, 409, "{body}");
    let got = anon
        .req(M::GET, &format!("/v2/img/app/referrers/{subject}"))
        .send()
        .unwrap();
    assert_eq!(got.status().as_u16(), 200);
    let v: Value = got.json().unwrap();
    let digests: Vec<&str> = v["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["digest"].as_str().unwrap())
        .collect();
    assert_eq!(digests, [sha(sig.as_bytes())]);
}

/// An index's children a gate judged already, as they were pushed by
/// their digest, are not read again under the index's push: a child
/// with a foreign layer is warned of once, at its own push; one pushed
/// while the repository checked nothing is read with the index. A child
/// whose push by its digest was refused is taken by no index. An index
/// that lists a child held for review is held with it, for what was
/// found in it.
#[test]
fn oci_index_children_are_checked_once() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public -s scan_verdict=reject");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let sha = |b: &[u8]| format!("sha256:{}", pkgpod_deb::hash::hash_bytes(b).sha256);
    let oci_index = "application/vnd.oci.image.index.v1+json";
    let cfg = reg.blob("img/app", b"{}");
    // An image of a layer kept elsewhere, which is warned of.
    let foreign = |what: &str| {
        let (d, n) = (sha(what.as_bytes()), what.len());
        image_manifest(&cfg, &[(&d, n)], None).replace(
            &format!(r#""digest":"{d}","size":{n}"#),
            &format!(r#""digest":"{d}","size":{n},"urls":["https://example.org/l"]"#),
        )
    };
    let index_of = |ms: &[&String]| {
        let listed: Vec<String> = ms
            .iter()
            .map(|m| {
                let (d, n) = (sha(m.as_bytes()), m.len());
                format!(r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{n}}}"#)
            })
            .collect();
        format!(
            r#"{{"schemaVersion":2,"mediaType":"{oci_index}","manifests":[{}]}}"#,
            listed.join(",")
        )
    };
    let warned = || audited_rows(&s, "img", "upload warned");
    let a = foreign("a layer kept elsewhere");
    let da = sha(a.as_bytes());
    assert_eq!(reg.manifest("img/app", &da, OCI_M, &a).0, 201);
    assert_eq!(warned().len(), 1);
    cli_ok(&s, "repo set img scan_secrets=false");
    let c = foreign("another layer kept elsewhere");
    let dc = sha(c.as_bytes());
    assert_eq!(reg.manifest("img/app", &dc, OCI_M, &c).0, 201);
    cli_ok(&s, "repo set img scan_secrets=true");
    assert_eq!(warned().len(), 1);

    let dir = s.dir.path().join("leaky");
    std::fs::create_dir_all(dir.join("etc/acme")).unwrap();
    std::fs::write(dir.join("etc/acme/settings.yml"), secret_text()).unwrap();
    let leaky = crate::formats::tar_gz(&dir, &["etc"]);
    let l = reg.blob("img/app", &leaky);
    let bad = image_manifest(&cfg, &[(&l, leaky.len())], None)
        .replace("layer.v1.tar\"", "layer.v1.tar+gzip\"");
    let db = sha(bad.as_bytes());
    assert_eq!(reg.manifest("img/app", &db, OCI_M, &bad).0, 409);
    let (st, body) = reg.manifest("img/app", "bad", oci_index, &index_of(&[&a, &bad]));
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("MANIFEST_UNKNOWN"), "{body}");

    // The index of the two: the child no gate saw is read with it.
    let multi = index_of(&[&a, &c]);
    assert_eq!(reg.manifest("img/app", "multi", oci_index, &multi).0, 201);
    let all = warned();
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all.iter().filter(|w| w.contains(&da)).count(), 1, "{all:?}");
    assert!(all.iter().any(|w| w.contains(&dc)), "{all:?}");
    assert_eq!(reg.status(M::GET, "/v2/img/app/manifests/multi"), 200);

    // Held by its digest, then listed by an index: held with it.
    cli_ok(&s, "repo set img scan_verdict=quarantine");
    assert_eq!(reg.manifest("img/app", &db, OCI_M, &bad).0, 201);
    let held = index_of(&[&bad]);
    assert_eq!(reg.manifest("img/app", "held", oci_index, &held).0, 201);
    let at = format!("app/_manifests/{db}!{l}!etc/acme/settings.yml");
    let list = s.json(&["held", "list", "img"]);
    let all = list.as_array().unwrap();
    assert_eq!(all.len(), 2, "{list}");
    let index = all
        .iter()
        .find(|h| h["summary"].as_str().unwrap().contains("app:held"))
        .unwrap_or_else(|| panic!("{list}"));
    assert!(index["message"].as_str().unwrap().contains(&at), "{index}");
    assert_eq!(reg.status(M::GET, "/v2/img/app/manifests/held"), 404);
}
