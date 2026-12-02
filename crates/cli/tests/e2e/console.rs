// SPDX-License-Identifier: AGPL-3.0-only

//! The web console: logins, pages, forms and the changes they make.

use std::path::Path;
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{build_deb, have};
use serde_json::{Value, json};

use crate::common::*;

/// Who may make a change in the console, in the table of them.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
enum Need {
    /// Anyone logged in, for themselves.
    Anyone,
    /// Write on the repository.
    Write,
    /// The repository's admin.
    RepoAdmin,
    /// A server admin.
    ServerAdmin,
}

/// A change the console takes, as its form sends it.
struct Change {
    /// The route, as the console's router names it.
    route: &'static str,
    /// The address; `{me}` is the caller's own name.
    path: String,
    form: Vec<(&'static str, String)>,
    /// A file sent with the form, which then goes as multipart.
    file: Option<(&'static str, &'static str)>,
    need: Need,
    /// What a server admin's answer says ("": anything but a refusal).
    ok: &'static str,
}

impl Change {
    fn new(route: &'static str, path: impl Into<String>, need: Need, ok: &'static str) -> Change {
        Change {
            route,
            path: path.into(),
            form: Vec::new(),
            file: None,
            need,
            ok,
        }
    }

    fn with(mut self, k: &'static str, v: impl Into<String>) -> Change {
        self.form.push((k, v.into()));
        self
    }
}

/// A console change sent in a session, with its CSRF token or without
/// one: the status and the answer.
///
/// The server refuses an upload before it reads the body and closes the
/// connection, so on a busy machine the client may lose the answer
/// while it still sends (a send error, not a status). Such a send is
/// tried again, and if every try loses its answer, the status is 0: the
/// upload was refused unread, and the caller still checks that nothing
/// changed.
fn console_send(
    s: &Server,
    c: &reqwest::blocking::Client,
    sid: &str,
    csrf: Option<&str>,
    ch: &Change,
    me: &str,
) -> (u16, String) {
    for _ in 0..3 {
        let mut r = c
            .post(format!("{}{}", s.api, ch.path.replace("{me}", me)))
            .header("cookie", format!("pkgpod_session={sid}"));
        if let Some(t) = csrf {
            r = r.header("x-csrf-token", t);
        }
        r = match ch.file {
            Some((name, body)) => {
                use reqwest::blocking::multipart::{Form, Part};
                let form = ch
                    .form
                    .iter()
                    .fold(Form::new(), |f, (k, v)| f.text(*k, v.clone()));
                r.multipart(form.part("file", Part::text(body).file_name(name)))
            }
            None => r.form(&ch.form),
        };
        match r.send() {
            Ok(r) => return (r.status().as_u16(), r.text().unwrap()),
            Err(e) if ch.file.is_some() && (e.is_body() || e.is_request()) => continue,
            Err(e) => panic!("{}: {e}", ch.path),
        }
    }
    (0, "closed before the upload was read".into())
}

/// What the server keeps, a line each, to see that a refused request
/// changed nothing: every table of its database but the audit log and
/// the sessions (logging in is no change), without when tokens and rules
/// were last used; and the files in its storages.
fn state_of(s: &Server) -> Vec<String> {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let tables: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for t in tables.iter().filter(|t| *t != "audit" && *t != "sessions") {
        let mut st = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let cols: Vec<String> = st.column_names().map(String::from).collect();
        let rows = st
            .query_map([], |r| {
                let mut line = format!("{t}:");
                for (i, n) in cols.iter().enumerate().filter(|(_, n)| *n != "used") {
                    let v: rusqlite::types::Value = r.get(i)?;
                    line.push_str(&format!(" {n}={v:?}"));
                }
                Ok(line)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        out.extend(rows);
    }
    for (p, n, _) in tree_files(&s.dir.path().join("data/storages")) {
        out.push(format!("file: {} {n}", p.display()));
    }
    out.sort();
    out
}

/// The lines one state has and the other has not.
fn state_diff(a: &[String], b: &[String]) -> String {
    let gone = a
        .iter()
        .filter(|l| !b.contains(l))
        .map(|l| format!("- {l}"));
    let new = b
        .iter()
        .filter(|l| !a.contains(l))
        .map(|l| format!("+ {l}"));
    gone.chain(new).collect::<Vec<_>>().join("\n")
}

/// Waits until no job runs (a sync or an import a change started).
fn jobs_done(s: &Server, admin: As) {
    let t = Instant::now();
    loop {
        let (_, v, _) = call(s, reqwest::Method::GET, "/api/v1/jobs", admin, Value::Null);
        let busy = v
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["state"] == "running" || j["state"] == "queued");
        if !busy {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "jobs still run: {v}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every change the console takes, sent by those who may not make it (a
/// reader, a writer, a repository's admin, from their own sessions), is
/// refused and changes nothing; without the session's CSRF token it is
/// refused for anyone; a server admin's minimal form does what it says.
#[test]
fn console_changes_need_their_rights() {
    use reqwest::Method;
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    // An upstream that is not there, said at once (a closed port is
    // tried again for seconds).
    let nothing = s.url("/nothing/");
    // What the forms change: Debian repositories with a dist (one with a
    // label and a plan), files and some to promote them to, one to
    // delete, a mirror whose sync found files gone upstream, a proxy;
    // people, a team, the server's key, storage, listener, host page,
    // trust rule, token and webhook.
    for r in ["web", "dst"] {
        s.cli(&["repo", "create", r, "-s", "sign=false"]).unwrap();
        s.cli(&["op", r, "dist-set", "name=noble", "-y"]).unwrap();
    }
    s.cli(&["label", "web", "keep"]).unwrap();
    // A plan is applied by whoever made it: the server admin's session.
    let (cb, mut sid, mut csrf) = console_session(&s, "boss", "boss-password-1");
    let focal = Change::new("", "/c/r/web/ops/dist-set", Need::Write, "").with("name", "focal");
    let (_, preview) = console_send(&s, &cb, &sid, Some(&csrf), &focal, "boss");
    let plan = preview
        .split("/c/plans/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    for r in ["fl", "fl2"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    let a = s.dir.path().join("a.txt");
    std::fs::write(&a, "a").unwrap();
    s.cli(&["upload", "fl", a.to_str().unwrap(), "-s", "path=a/"])
        .unwrap();
    s.cli(&["repo", "create", "gone", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        &format!("source={nothing}"),
        "-s",
        "dists=noble",
    ])
    .unwrap();
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/mir/jobs",
        admin,
        Value::Null,
    );
    let job = v[0]["id"].as_i64().unwrap();
    sql(
        &s,
        &format!(
            "UPDATE jobs SET report = json_set(coalesce(report, '{{}}'), '$.missing_upstream', \
             json('[\"pool/x.deb\"]')) WHERE id = {job}"
        ),
    );
    s.cli(&[
        "repo",
        "create",
        "px",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={dead}"),
    ])
    .unwrap();
    for (u, role) in [("reader", "read"), ("writer", "write"), ("lead", "admin")] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
        s.cli(&["grant", "set", "*", &format!("user:{u}"), role])
            .unwrap();
    }
    s.cli_in(
        &["user", "add", "other", "--password-stdin"],
        "other-password",
    )
    .unwrap();
    s.cli(&["grant", "set", "web", "user:other", "read"])
        .unwrap();
    s.cli(&["team", "add", "devs"]).unwrap();
    s.cli(&["key", "generate", "k1", "K1 <k1@example.invalid>"])
        .unwrap();
    let keys = s.dir.path().join("data/keys");
    let k1 = std::fs::read_to_string(keys.join("k1.asc")).unwrap();
    let k1_pass = std::fs::read_to_string(keys.join("k1.pass")).unwrap_or_default();
    let extra = s.dir.path().join("extra");
    s.cli(&["storage", "set", "extra", extra.to_str().unwrap()])
        .unwrap();
    s.cli(&[
        "listener",
        "set",
        "extra",
        &format!("127.0.0.1:{}", free_port()),
    ])
    .unwrap();
    s.cli(&["host", "set", "pkg.example.org", "--title", "Packages"])
        .unwrap();
    s.cli(&[
        "trust", "add", "t-srv", "--github", "org/app", "--user", "other", "--repos", "web",
    ])
    .unwrap();
    s.cli(&["token", "create", "spare"]).unwrap();
    let (_, v, _) = call(&s, Method::GET, "/api/v1/tokens", admin, Value::Null);
    let spare = v
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "spare")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let (hook, _) = receiver(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200)));
    s.cli(&["webhook", "add", "w", &hook, "--events", "version"])
        .unwrap();
    let (_, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/webhooks/w/ping",
        admin,
        Value::Null,
    );
    let delivery = v["delivery"].as_i64().unwrap();
    // Delivered before anything is compared: nothing then changes by
    // itself.
    let t = Instant::now();
    loop {
        let (_, v, _) = call(
            &s,
            Method::GET,
            "/api/v1/webhooks/w/deliveries",
            admin,
            Value::Null,
        );
        if v.as_array()
            .is_some_and(|d| !d.is_empty() && d.iter().all(|d| d["state"] != "pending"))
        {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "{v}");
        std::thread::sleep(Duration::from_millis(50));
    }
    jobs_done(&s, admin);

    // In the order a server admin sends them: what a change needs made
    // first, then the change.
    use Need::*;
    let new_listener = format!("127.0.0.1:{}", free_port());
    let extra2 = s.dir.path().join("extra2");
    let rows = vec![
        Change::new(
            "/c/r/{repo}/ops/{op}",
            "/c/r/web/ops/dist-set",
            Write,
            "Preview",
        )
        .with("name", "jammy"),
        Change::new(
            "/c/plans/{id}/apply",
            format!("/c/plans/{plan}/apply"),
            Write,
            "Applied",
        ),
        Change::new("/c/r/{repo}/cleanup", "/c/r/web/cleanup", Write, ""),
        Change::new(
            "/c/r/{repo}/rollback",
            "/c/r/web/rollback",
            Write,
            "Preview",
        )
        .with("version", "1"),
        Change::new("/c/r/{repo}/promote", "/c/r/fl/promote", Write, "Preview")
            .with("to", "fl2")
            .with("path", "a/a.txt"),
        Change::new(
            "/c/r/{repo}/republish",
            "/c/r/web/republish",
            Write,
            "republished",
        ),
        Change::new("/c/r/{repo}/labels", "/c/r/web/labels", Write, "l1").with("name", "l1"),
        Change::new(
            "/c/r/{repo}/labels/{label}/delete",
            "/c/r/web/labels/keep/delete",
            Write,
            "",
        ),
        Change {
            file: Some(("b.txt", "b")),
            ..Change::new("/c/r/{repo}/upload", "/c/r/fl/upload", Write, "version")
                .with("path", "up/")
        },
        Change::new("/c/r/{repo}/remove", "/c/r/fl/remove", Write, "Preview")
            .with("path", "a/a.txt"),
        Change::new(
            "/c/r/{repo}/use-token",
            "/c/r/fl/use-token",
            Write,
            "may upload",
        )
        .with("write", "on"),
        Change::new(
            "/c/r/{repo}/cache/{action}",
            "/c/r/px/cache/evict",
            Write,
            "",
        )
        .with("path", "x"),
        Change::new(
            "/c/r/{repo}/settings",
            "/c/r/web/settings",
            RepoAdmin,
            "Saved.",
        )
        .with("description", "Ours"),
        Change::new(
            "/c/r/{repo}/badge-token",
            "/c/r/web/badge-token",
            RepoAdmin,
            "",
        ),
        Change::new(
            "/c/r/{repo}/badge-token/delete",
            "/c/r/web/badge-token/delete",
            RepoAdmin,
            "",
        ),
        Change::new(
            "/c/r/{repo}/grants",
            "/c/r/web/grants",
            RepoAdmin,
            "user:other",
        )
        .with("subject", "user:other")
        .with("role", "write"),
        Change::new(
            "/c/r/{repo}/grants/{subject}/delete",
            "/c/r/web/grants/user:other/delete",
            RepoAdmin,
            "",
        ),
        Change::new("/c/schedules/{repo}", "/c/schedules/mir", RepoAdmin, "")
            .with("schedule", "0 3 * * *"),
        Change::new(
            "/c/jobs/{id}/allow-missing",
            format!("/c/jobs/{job}/allow-missing"),
            RepoAdmin,
            "",
        ),
        Change::new("/c/r/{repo}/sync", "/c/r/mir/sync", Write, "Sync started"),
        // The job is over: a minimal form, not one that stops a job.
        Change::new(
            "/c/jobs/{id}/cancel",
            format!("/c/jobs/{job}/cancel"),
            Write,
            "is not running",
        ),
        Change::new(
            "/c/r/{repo}/import",
            "/c/r/dst/import",
            Write,
            "Import started",
        )
        .with("source", nothing.clone())
        .with("dists", "noble"),
        Change::new("/c/trust", "/c/trust", RepoAdmin, "")
            .with("new", "1")
            .with("name", "t2")
            .with("github", "org/app")
            .with("repos", "web"),
        Change::new(
            "/c/trust/{name}/delete",
            "/c/trust/t-srv/delete",
            ServerAdmin,
            "",
        ),
        Change::new(
            "/c/r/{repo}/copy",
            "/c/r/web/copy",
            ServerAdmin,
            "created webcopy like web",
        )
        .with("name", "webcopy"),
        Change::new("/c/repos", "/c/repos", ServerAdmin, "created made")
            .with("format", "files")
            .with("kind", "hosted")
            .with("name", "made"),
        Change::new(
            "/c/r/{repo}/delete",
            "/c/r/gone/delete",
            ServerAdmin,
            "deleted",
        )
        .with("confirm", "gone"),
        Change::new("/c/users", "/c/users", ServerAdmin, "")
            .with("name", "newbie")
            .with("password", "newbie-password"),
        Change::new("/c/users/{user}", "/c/users/{me}", ServerAdmin, "").with("admin", "true"),
        Change::new("/c/users/{user}", "/c/users/other", ServerAdmin, "").with("disabled", "true"),
        Change::new(
            "/c/users/{user}/delete",
            "/c/users/other/delete",
            ServerAdmin,
            "",
        ),
        Change::new("/c/teams", "/c/teams", ServerAdmin, "").with("name", "ops"),
        Change::new(
            "/c/teams/{team}/members",
            "/c/teams/devs/members",
            ServerAdmin,
            "",
        )
        .with("user", "reader"),
        Change::new(
            "/c/teams/{team}/delete",
            "/c/teams/devs/delete",
            ServerAdmin,
            "",
        ),
        Change::new("/c/schedules/pause", "/c/schedules/pause", ServerAdmin, "")
            .with("paused", "true"),
        Change::new(
            "/c/hosts/{host}",
            "/c/hosts/pkg.example.org",
            ServerAdmin,
            "",
        )
        .with("title", "Ours"),
        Change::new(
            "/c/hosts/{host}/clear",
            "/c/hosts/pkg.example.org/clear",
            ServerAdmin,
            "",
        ),
        Change::new("/c/webhooks", "/c/webhooks", ServerAdmin, "")
            .with("name", "w2")
            .with("url", hook.clone())
            .with("events", "version")
            .with("repos", "*"),
        Change::new(
            "/c/webhooks/{name}/ping",
            "/c/webhooks/w/ping",
            ServerAdmin,
            "",
        ),
        Change::new(
            "/c/webhooks/{name}/retry/{id}",
            format!("/c/webhooks/w/retry/{delivery}"),
            ServerAdmin,
            "",
        ),
        Change::new(
            "/c/webhooks/{name}/delete",
            "/c/webhooks/w2/delete",
            ServerAdmin,
            "",
        ),
        Change::new("/c/listeners", "/c/listeners", ServerAdmin, "")
            .with("name", "extra2")
            .with("addr", new_listener),
        Change::new(
            "/c/listeners/{name}/delete",
            "/c/listeners/extra/delete",
            ServerAdmin,
            "",
        ),
        Change::new("/c/keys/generate", "/c/keys/generate", ServerAdmin, "")
            .with("name", "k2")
            .with("uid", "K2 <k2@example.invalid>"),
        Change::new("/c/keys", "/c/keys", ServerAdmin, "")
            .with("name", "k3")
            .with("secret_key", k1)
            .with("passphrase", k1_pass),
        Change::new(
            "/c/keys/{name}/default",
            "/c/keys/k2/default",
            ServerAdmin,
            "",
        ),
        Change::new(
            "/c/keys/{name}/delete",
            "/c/keys/k3/delete",
            ServerAdmin,
            "",
        ),
        Change::new("/c/storages", "/c/storages", ServerAdmin, "")
            .with("name", "extra2")
            .with("path", extra2.to_str().unwrap()),
        Change::new(
            "/c/storages/{name}/delete",
            "/c/storages/extra/delete",
            ServerAdmin,
            "",
        ),
        Change::new("/c/gc", "/c/gc", ServerAdmin, "Would remove").with("dry_run", "1"),
        Change::new("/c/settings", "/c/settings", ServerAdmin, "kept 30 days")
            .with("downloads_days", "30"),
        Change::new("/c/settings/ci", "/c/settings/ci", ServerAdmin, "")
            .with("console_url", "http://pkg.example.org/"),
        Change::new(
            "/c/tokens/{id}/delete",
            format!("/c/tokens/{spare}/delete"),
            ServerAdmin,
            "",
        ),
        Change::new("/c/tokens", "/c/tokens", Anyone, "Token made").with("name", "mine"),
        Change::new("/c/password", "/c/password", Anyone, "Password changed")
            .with("old", "boss-password-1")
            .with("new", "boss-password-2")
            .with("again", "boss-password-2"),
        Change::new("/logout", "/logout", Anyone, ""),
    ];
    // The table has every change the router takes (the login form has a
    // CSRF cookie of its own and no session: console_login_pages_and_csrf
    // sends it), each at an address of its route.
    let src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../server/src/console/mod.rs"),
    )
    .unwrap();
    let router = src
        .split("pub fn router()")
        .nth(1)
        .unwrap()
        .split("\n}\n")
        .next()
        .unwrap();
    let mut posts: Vec<&str> = router
        .split(".route(")
        .skip(1)
        .filter(|r| r.contains("post("))
        .filter_map(|r| r.trim_start().strip_prefix('"')?.split('"').next())
        .filter(|p| *p != "/login")
        .collect();
    posts.sort();
    posts.dedup();
    let mut table: Vec<&str> = rows.iter().map(|ch| ch.route).collect();
    table.sort();
    table.dedup();
    assert_eq!(posts, table, "the console's changes and the table's");
    for ch in &rows {
        let (p, r): (Vec<&str>, Vec<&str>) =
            (ch.path.split('/').collect(), ch.route.split('/').collect());
        assert!(
            p.len() == r.len() && p.iter().zip(&r).all(|(a, b)| a == b || b.starts_with('{')),
            "{} is not at {}",
            ch.path,
            ch.route
        );
    }

    // Refused: an error in place of the form's result (htmx swaps it in,
    // so it comes with 200), or the cache card saying why; not by the
    // CSRF check, which would refuse whoever sent it.
    let refused = |st: u16, body: &str| {
        !body.contains("X-CSRF-Token")
            && (matches!(st, 0 | 401 | 403 | 404)
                || body.contains("class=\"error\"")
                || body.contains("may not do that"))
    };
    for (user, may) in [("reader", Anyone), ("writer", Write), ("lead", RepoAdmin)] {
        let (c, sid, csrf) = console_login(&s, user, &format!("{user}-password"));
        for ch in rows.iter().filter(|ch| ch.need > may) {
            let before = state_of(&s);
            let (st, body) = console_send(&s, &c, &sid, Some(&csrf), ch, user);
            assert!(refused(st, &body), "{user} {}: {st} {body}", ch.path);
            let after = state_of(&s);
            assert!(
                before == after,
                "{user} {} changed:\n{}",
                ch.path,
                state_diff(&before, &after)
            );
        }
    }
    for ch in &rows {
        let before = state_of(&s);
        let (st, body) = console_send(&s, &cb, &sid, None, ch, "boss");
        assert!(
            st == 0 || body.contains("missing or wrong X-CSRF-Token"),
            "{}: {body}",
            ch.path
        );
        let after = state_of(&s);
        assert!(
            before == after,
            "{} without the CSRF token changed:\n{}",
            ch.path,
            state_diff(&before, &after)
        );
    }
    for ch in &rows {
        let (st, body) = console_send(&s, &cb, &sid, Some(&csrf), ch, "boss");
        let done = st < 400
            && !body.contains("X-CSRF-Token")
            && body.contains(ch.ok)
            && (!ch.ok.is_empty() || !refused(st, &body));
        assert!(done, "boss {}: {st} {body}", ch.path);
        jobs_done(&s, admin);
        if ch.route == "/c/password" {
            // A new password ends the session.
            (_, sid, csrf) = console_login(&s, "boss", "boss-password-2");
        }
    }
    let r = cb
        .get(format!("{}/", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303, "logged out");
}

/// The console addresses a page names (links, the parts it loads, its
/// scripts and styles), unescaped, without fragments; whether each is a
/// part (htmx asks for it).
fn page_links(html: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for (attr, part) in [
        (" href=\"", false),
        (" hx-get=\"", true),
        (" src=\"", false),
    ] {
        for piece in html.split(attr).skip(1) {
            let v = piece.split('"').next().unwrap_or("");
            let v = v
                .replace("&#38;", "&")
                .replace("&amp;", "&")
                .replace("&#34;", "\"")
                .replace("&#39;", "'");
            let v = v.split('#').next().unwrap_or("");
            if v.starts_with('/') && !v.starts_with("//") {
                out.push((v.to_string(), part));
            }
        }
    }
    out
}

/// What the console links to is there, from the home page on, for a
/// server admin and for a reader of every repository: no page or part
/// fails, is missing or refused, and no part a page loads is only an
/// error. A value a format keeps in its tree is no file to download.
#[test]
fn console_links_lead_to_pages_there() {
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    // Things for the pages to list: versions, files, a link and a label,
    // a package, a failed sync, a proxy.
    s.cli(&["repo", "create", "web", "-s", "sign=false"])
        .unwrap();
    s.cli(&["op", "web", "dist-set", "name=noble", "-y"])
        .unwrap();
    if have("dpkg-deb") {
        let deb = build_deb(s.dir.path(), "hello", "1.0", "all", "gzip", "");
        s.cli(&["upload", "web", deb.to_str().unwrap(), "-s", "dists=noble"])
            .unwrap();
    }
    s.cli(&["repo", "create", "fl", "-f", "files"]).unwrap();
    let f = s.dir.path().join("tool.tar.gz");
    std::fs::write(&f, "tool").unwrap();
    s.cli(&[
        "upload",
        "fl",
        f.to_str().unwrap(),
        "-s",
        "path=tool/1.0/",
        "-s",
        "link=tool/latest",
    ])
    .unwrap();
    s.cli(&["label", "fl", "stable"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/nothing/")),
        "-s",
        "dists=noble",
    ])
    .unwrap();
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    s.cli(&[
        "repo",
        "create",
        "px",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={dead}"),
    ])
    .unwrap();
    s.cli(&["repo", "create", "py", "-f", "pypi"]).unwrap();
    s.cli_in(
        &["user", "add", "reader", "--password-stdin"],
        "reader-password",
    )
    .unwrap();
    s.cli(&["grant", "set", "*", "user:reader", "read"])
        .unwrap();
    let boss = console_session(&s, "boss", "boss-password");
    let reader = console_login(&s, "reader", "reader-password");
    for (who, (c, sid, _)) in [("boss", boss), ("reader", reader)] {
        let mut seen = std::collections::HashSet::new();
        let mut todo = vec![("/".to_string(), false, "the start".to_string())];
        let mut bad = Vec::new();
        while let Some((path, part, from)) = todo.pop() {
            // A job's live log never ends; logging out ends the crawl.
            if path.contains("/stream") || path == "/logout" || !seen.insert(path.clone()) {
                continue;
            }
            assert!(seen.len() < 2000, "{who}: no end of pages");
            let mut r = c
                .get(format!("{}{path}", s.api))
                .header("cookie", format!("pkgpod_session={sid}"));
            if part {
                r = r.header("hx-request", "true");
            }
            let r = r.send().unwrap();
            let st = r.status().as_u16();
            let to = r
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let html = r
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|t| t.starts_with("text/html"));
            let body = r.text().unwrap_or_default();
            if let Some(to) = to {
                if to == "/login" {
                    bad.push(format!("{path}: to the login page, linked from {from}"));
                }
                todo.push((to, false, path.clone()));
                continue;
            }
            // Not even a refusal: what a page offers, its viewer may open.
            if st != 200 {
                bad.push(format!("{path}: {st}, linked from {from}"));
                continue;
            }
            let t = body.trim_start();
            if part && t.starts_with("<div class=\"plan\">") && t.contains("class=\"error\"") {
                bad.push(format!("{path}: only an error, loaded by {from}: {t}"));
            }
            if html {
                for (l, p) in page_links(&body) {
                    todo.push((l, p, path.clone()));
                }
            }
        }
        assert!(bad.is_empty(), "{who}:\n{}", bad.join("\n"));
        assert!(seen.len() > 40, "{who}: only {seen:?}");
    }
}

#[test]
fn console_operations_change_only_what_is_sent() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "b",
        "-s",
        "sign=false",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "op",
        "b",
        "dist-set",
        "name=focal jammy",
        "components=rockchip,amlogic",
        "-y",
    ])
    .unwrap();
    let (c, sid, csrf) = console_session(&s, "ops", "ops-password");
    let post = |path: &str, form: &[(&str, &str)]| {
        c.post(format!("{}{path}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    // Two dists, only Origin sent (what the console sends when only it
    // was changed): their components stay.
    let plan = post(
        "/c/r/b/ops/dist-set",
        &[("name", "focal jammy"), ("origin", "Boards")],
    );
    assert!(
        plan.contains("dist focal: origin - -&#62; Boards; dist jammy: origin - -&#62; Boards"),
        "{plan}"
    );
    let id = plan
        .split("/c/plans/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    post(&format!("/c/plans/{id}/apply"), &[]);
    let rel = get(&s.url("/b/dists/jammy/Release"), None).1;
    assert!(
        rel.contains("Components: rockchip amlogic\n") && rel.contains("Origin: Boards\n"),
        "{rel}"
    );
    // A box sent unticked is false; one not sent stays.
    let plan = post(
        "/c/r/b/ops/dist-set",
        &[("name", "focal"), ("not_automatic", "true")],
    );
    let id = plan
        .split("/c/plans/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    post(&format!("/c/plans/{id}/apply"), &[]);
    let plan = post("/c/r/b/ops/dist-set", &[("name", "focal"), ("label", "L")]);
    assert!(!plan.contains("not_automatic"), "{plan}");
    let plan = post(
        "/c/r/b/ops/dist-set",
        &[("name", "focal"), ("not_automatic", "false")],
    );
    assert!(plan.contains("not_automatic true -&#62; false"), "{plan}");
}

/// The Server page in sections; every repository's jobs, filtered; the
/// server's recent log, for server admins only.
#[test]
fn server_sections_jobs_and_logs() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=<b>x</b>",
    ])
    .unwrap();
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let (c, sid, _) = console_session(&s, "ops", "ops-password");
    let page = |p: &str| {
        let r = c
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (p, has) in [
        ("/admin/server", "Recent changes"),
        ("/admin/server/serving", "Serving listeners"),
        ("/admin/server/storage", "Garbage collection"),
        ("/admin/server/keys", "Signing keys"),
        ("/admin/server/publishing", "Trusted publishing"),
        ("/admin/server/jobs", "Keep ended jobs"),
        ("/admin/server/logs", "journalctl"),
    ] {
        let (st, body) = page(p);
        assert_eq!(st, 200, "{p}: {body}");
        assert!(body.contains(has), "{p}: {body}");
    }
    let (_, overview) = page("/admin/server");
    assert!(
        overview.contains(r#"<a class="stat" href="/admin/server/jobs?state=failed">"#),
        "{overview}"
    );
    let (_, storage) = page("/admin/server/storage");
    assert!(
        !storage.contains("Trusted publishing"),
        "one section: {storage}"
    );
    assert_eq!(page("/admin/server/nothing").0, 404);
    // Jobs: filtered in the query.
    let (_, failed) = page("/admin/server/jobs?state=failed");
    assert!(
        failed.contains(r#"<a href="/jobs/1">1</a>"#) && failed.contains(r#"href="/r/mir""#),
        "{failed}"
    );
    let (_, ok) = page("/admin/server/jobs?state=ok&repo=mir");
    assert!(ok.contains("No job like that"), "{ok}");
    let v = s.json(&["jobs", "--state", "failed"]);
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    let v = s.json(&["jobs", "--kind", "import"]);
    assert!(v.as_array().unwrap().is_empty(), "{v}");
    // The log: the failed sync, its outside text shown as text.
    let (_, logs) = page("/admin/server/logs?level=warn");
    assert!(logs.contains("sync of mir failed"), "{logs}");
    assert!(
        logs.contains("&#60;b&#62;x&#60;/b&#62;") && !logs.contains("<b>x</b>"),
        "{logs}"
    );
    let (_, errors) = page("/admin/server/logs?level=error");
    assert!(!errors.contains("sync of mir failed"), "{errors}");
    let l = s
        .cli(&["logs", "--level", "warn", "--grep", "mir"])
        .unwrap();
    assert!(
        l.contains("WARN") && l.contains("sync of mir failed"),
        "{l}"
    );
    let v = s.json(&["logs", "-n", "1"]);
    assert_eq!(v["entries"].as_array().unwrap().len(), 1, "{v}");
    // Not for others.
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let api = reqwest::blocking::Client::new();
    for p in ["/api/v1/logs", "/api/v1/jobs"] {
        let r = api.get(format!("{}{p}", s.api)).send().unwrap();
        assert_eq!(r.status().as_u16(), 401, "{p}");
        let r = api
            .get(format!("{}{p}", s.api))
            .basic_auth("dev", Some("dev-password"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 403, "{p}");
    }
    let (c2, sid2, _) = console_login(&s, "dev", "dev-password");
    for p in [
        "/admin/server/logs",
        "/admin/server/jobs",
        "/admin/server/storage",
    ] {
        let r = c2
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid2}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 403, "{p}");
    }
}

#[test]
fn console_login_pages_and_csrf() {
    let s = Server::start();
    s.cli(&["repo", "create", "web", "-s", "sign=false"])
        .unwrap();
    s.cli_in(
        &["user", "add", "ann", "--admin", "--password-stdin"],
        "ann-password",
    )
    .unwrap();
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let cookie_of = |r: &reqwest::blocking::Response, name: &str| {
        r.headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.strip_prefix(&format!("{name}="))
                    .map(|x| x.split(';').next().unwrap().to_string())
            })
    };
    // Not logged in: to the login page.
    let r = c.get(format!("{}/", s.api)).send().unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = cookie_of(&r, "pkgpod_login").unwrap();
    // Where the first admin's password is: said until the first login.
    let form = r.text().unwrap();
    assert!(form.contains("first-login"), "{form}");
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[
            ("user", "ann"),
            ("password", "ann-password"),
            ("csrf", lc.as_str()),
        ])
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let sid = cookie_of(&r, "pkgpod_session").expect("session cookie");
    let form = c
        .get(format!("{}/login", s.api))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        !form.contains("first-login") && s.dir.path().join("data/admin-password").exists(),
        "{form}"
    );
    let page = |p: &str| {
        let r = c
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, home) = page("/");
    assert_eq!(st, 200);
    assert!(home.contains("href=\"/r/web\""), "{home}");
    let csrf = home
        .split("\"X-CSRF-Token\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    for p in [
        "/r/web",
        "/r/web/tree?path=",
        "/r/web/versions",
        "/r/web/settings",
        "/r/web/access",
        "/r/web/packages",
        "/r/web/use",
        "/r/web/actions",
        "/r/web?tab=versions",
        "/search",
        "/account",
        "/admin/people",
        "/admin/server",
        "/new",
    ] {
        let (st, body) = page(p);
        assert_eq!(st, 200, "{p}: {body}");
    }
    // A change needs the CSRF token.
    let post = |token: Option<&str>| {
        let mut r = c
            .post(format!("{}/c/r/web/ops/dist-set", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .form(&[("name", "noble"), ("components", "main")]);
        if let Some(t) = token {
            r = r.header("x-csrf-token", t);
        }
        let r = r.send().unwrap();
        r.text().unwrap()
    };
    assert!(post(None).contains("X-CSRF-Token"));
    let preview = post(Some(&csrf));
    assert!(
        preview.contains("Preview") && preview.contains("dists/noble/_dist"),
        "{preview}"
    );
    let id = preview
        .split("/c/plans/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let r = c
        .post(format!("{}/c/plans/{id}/apply", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(r.contains("Applied") && r.contains("version 2"), "{r}");
    // How to use names the dist just made.
    let (_, usage) = page("/r/web/use");
    assert!(usage.contains(" noble main"), "{usage}");
    // The forms offer the dists there are, and picking one to change
    // fills in its settings.
    let (_, actions) = page("/r/web/actions");
    assert!(
        actions.contains("<datalist id=\"dl-dist-remove-name\"><option value=\"noble\">")
            && actions.contains("data-prefill=\"{&#34;noble&#34;:"),
        "{actions}"
    );
    assert!(actions.contains("Add a dist or change one"), "{actions}");
    // Pages that are not there; yourself not offered for deletion.
    let (st, body) = page("/no/such/page");
    assert!(st == 404 && body.contains("Nothing here"), "{st} {body}");
    let r = c.get(format!("{}/api/v1/no/such", s.api)).send().unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(r.text().unwrap(), r#"{"error":"not found"}"#);
    let (_, people) = page("/admin/people");
    assert!(
        people.contains("your password") && !people.contains("/c/users/ann/delete"),
        "{people}"
    );
    let (_, shell) = page("/r/web?tab=use");
    assert!(
        shell.contains("id=\"tab\" hx-get=\"/r/web/use\""),
        "{shell}"
    );
    // Every choice of the new-repository form makes a repository whose
    // page, usage and actions open.
    let src = s.url("/web/");
    type Fields<'a> = &'a [(&'a str, &'a str)];
    let choices: [(&str, &str, &str, Fields); 25] = [
        (
            "deb",
            "hosted",
            "c-deb",
            &[(
                "dists",
                "noble\nfocal jammy: rockchip, amlogic\nresolute: internal-realtek",
            )],
        ),
        (
            "deb",
            "mirror",
            "c-debm",
            &[("source", &src), ("dists", "noble")],
        ),
        ("files", "hosted", "c-files", &[]),
        ("files", "mirror", "c-filesm", &[("source", &src)]),
        ("oci", "hosted", "c-oci", &[]),
        ("pypi", "hosted", "c-pypi", &[]),
        ("npm", "hosted", "c-npm", &[]),
        ("cargo", "hosted", "c-cargo", &[]),
        ("go", "hosted", "c-go", &[]),
        ("apk", "hosted", "c-apk", &[]),
        ("rpm", "hosted", "c-rpm", &[]),
        ("helm", "hosted", "c-helm", &[]),
        ("maven", "hosted", "c-maven", &[]),
        ("gems", "hosted", "c-gems", &[]),
        ("arch", "hosted", "c-arch", &[]),
        ("nuget", "hosted", "c-nuget", &[]),
        ("composer", "hosted", "c-composer", &[]),
        ("conda", "hosted", "c-conda", &[]),
        ("cran", "hosted", "c-cran", &[]),
        ("pub", "hosted", "c-pub", &[]),
        ("ipk", "hosted", "c-ipk", &[]),
        ("terraform", "hosted", "c-terraform", &[]),
        ("galaxy", "hosted", "c-galaxy", &[]),
        ("conan", "hosted", "c-conan", &[]),
        ("swift", "hosted", "c-swift", &[]),
    ];
    for (format, kind, name, extra) in choices {
        let mut form = vec![("format", format), ("kind", kind), ("name", name)];
        form.extend_from_slice(extra);
        let r = c
            .post(format!("{}/c/repos", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(&form)
            .send()
            .unwrap();
        let to = r
            .headers()
            .get("hx-redirect")
            .map(|h| h.to_str().unwrap().to_string());
        let body = r.text().unwrap();
        assert_eq!(
            to.as_deref(),
            Some(format!("/r/{name}").as_str()),
            "{format} {kind}: {body}"
        );
        for p in ["", "/use", "/actions"] {
            let (st, body) = page(&format!("/r/{name}{p}"));
            assert_eq!(st, 200, "/r/{name}{p}: {body}");
        }
    }
    let (_, usage) = page("/r/c-deb/use?dist=noble");
    assert!(usage.contains(" noble main"), "{usage}");
    // The dists made with it, in one version.
    let v = s.json(&["versions", "c-deb"]);
    assert_eq!(
        v[0]["summary"],
        "dist noble added (main); dist focal added (rockchip, amlogic); dist jammy added (rockchip, amlogic); dist resolute added (internal-realtek)",
        "{v}"
    );
    let (_, usage) = page("/r/c-deb/use?dist=resolute");
    assert!(usage.contains(" resolute internal-realtek"), "{usage}");
    // Bad dists make no repository.
    let r = c
        .post(format!("{}/c/repos", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[
            ("format", "deb"),
            ("kind", "hosted"),
            ("name", "baddists"),
            ("dists", "noble\nnoble: main"),
        ])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(r.contains("named twice"), "{r}");
    assert!(s.cli(&["repo", "show", "baddists"]).is_err());
    // An http mirror without dists is refused when made.
    let r = c
        .post(format!("{}/c/repos", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[
            ("format", "deb"),
            ("kind", "mirror"),
            ("name", "nodists"),
            ("source", src.as_str()),
        ])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(r.contains("needs the dists to mirror"), "{r}");
    // Without a signing key, signed formats say so when made, as their
    // first upload would fail.
    let (_, home) = page("/new");
    for says in ["apt checks", "dnf checks", "pacman checks"] {
        assert!(home.contains(says), "{says}");
    }
    // The list is the list; making one is a page of its own.
    let (_, list) = page("/");
    assert!(
        list.contains(r#"href="/new""#) && !list.contains("apt checks"),
        "{list}"
    );
    let rpm = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../formats/rpm/tests/fixtures/hello-rpm-1.0-1.noarch.rpm"),
    )
    .unwrap();
    // (sign is on unless said otherwise; the form above sent no box.)
    s.cli(&["repo", "create", "k-rpm", "-f", "rpm"]).unwrap();
    let r = c
        .put(s.url("/k-rpm/upload"))
        .basic_auth("ann", Some("ann-password"))
        .body(rpm)
        .send()
        .unwrap();
    let st = r.status().as_u16();
    let body = r.text().unwrap();
    assert!(st >= 400 && body.contains("signing key"), "{st} {body}");
    // Tokens are not for the console.
    let tok = s.cli(&["token", "create", "x", "--write"]).unwrap();
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[
            ("user", "admin"),
            ("password", tok.trim()),
            ("csrf", lc.as_str()),
        ])
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "a token does not log in");
}

/// Lists that fit what they show: a files repository's files a row each
/// (no empty Version column, unrelated files of one name not folded,
/// one body to sort), filter boxes the refresh gives back their focus
/// (by their ids), and addresses to copy that reach names with #, % and
/// spaces.
#[test]
fn console_lists_fit_and_addresses_reach() {
    let s = Server::start();
    let (c, sid, _) = console_session(&s, "ui", "ui-password");
    let text = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    s.cli(&["repo", "create", "fl", "-f", "files"]).unwrap();
    let tok = s
        .cli(&["token", "create", "w", "--repos", "fl", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let http = reqwest::blocking::Client::new();
    for (path, body) in [
        ("docs/README.md", "docs"),
        ("notes/README.md", "notes"),
        ("a%23b.txt", "hash"),
        ("50%25.txt", "percent"),
        ("with%20space.txt", "space"),
    ] {
        let r = http
            .put(s.url(&format!("/fl/{path}")))
            .basic_auth("token", Some(&tok))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{path}");
    }
    let all = text("/r/fl/packages");
    assert!(
        !all.contains("<th>Version</th>")
            && !all.contains("pkg-sum")
            && all.matches("<tbody").count() == 1
            && all.contains("<table class=\"sortable\">"),
        "{all}"
    );
    assert!(all.contains("id=\"pkg-q\""), "{all}");
    // Search results sort too.
    let found = text("/search/rows?q=README");
    assert!(
        found.matches("<tbody").count() == 1 && found.matches("README.md").count() >= 2,
        "{found}"
    );
    // Copy address: each name encoded, and the address reaches the file.
    let tree = text("/r/fl/tree?path=");
    for (name, body) in [
        ("a%23b.txt", "hash"),
        ("50%25.txt", "percent"),
        ("with%20space.txt", "space"),
    ] {
        let url = s.url(&format!("/fl/{name}"));
        assert!(
            tree.contains(&format!("<span class=\"copy-src\" hidden>{url}</span>")),
            "{name}: {tree}"
        );
        let r = http
            .get(&url)
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{url}");
        assert_eq!(r.text().unwrap(), body);
    }
    // The other filter boxes: a proxy's cache, a mirror's packages.
    s.cli(&[
        "repo",
        "create",
        "fp",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={}", s.url("/fl/")),
    ])
    .unwrap();
    assert!(text("/r/fp/cache").contains("id=\"cache-q\""));
    s.cli(&[
        "repo",
        "create",
        "dm",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=stable",
    ])
    .unwrap();
    let tree = s
        .dir
        .path()
        .join("data/storages/main/trees/dm/dists/stable");
    std::fs::create_dir_all(tree.join("main/binary-amd64")).unwrap();
    std::fs::write(
        tree.join("Release"),
        "Suite: stable\nComponents: main\nArchitectures: amd64\n",
    )
    .unwrap();
    std::fs::write(
        tree.join("main/binary-amd64/Packages"),
        "Package: hello\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/h/hello_1.0_amd64.deb\nSize: 4\n\n",
    )
    .unwrap();
    let mp = text("/r/dm/packages");
    assert!(mp.contains("id=\"mpk-q\"") && mp.contains("hello"), "{mp}");
}

/// The console offers what works for a repository's kind and format:
/// Republish where there are versions, the received files' box on
/// mirrors, install-only npm steps on proxies and groups, a kind tag on
/// every kind but hosted; storage use with proxies' caches; job pages
/// that name the job's kind, draw a queued job as waiting, and offer to
/// allow missing files only where the format has that setting.
#[test]
fn console_offers_what_the_kind_has() {
    let s = Server::start();
    let (c, sid, _) = console_session(&s, "ki", "ki-password");
    let text = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    s.cli(&[
        "repo",
        "create",
        "h",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "w", "--repos", "h", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let r = reqwest::blocking::Client::new()
        .put(s.url("/h/x.bin"))
        .basic_auth("token", Some(&tok))
        .body(vec![7u8; 3000])
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let up = format!("upstream={}", s.url("/h/"));
    for args in [
        &[
            "p",
            "-f",
            "files",
            "-k",
            "proxy",
            "-s",
            &up,
            "-s",
            "visibility=public",
        ][..],
        &["g", "-f", "files", "-k", "group", "-s", "members=h"],
        &[
            "m",
            "-k",
            "mirror",
            "-s",
            "source=http://127.0.0.1:9/",
            "-s",
            "dists=stable",
        ],
        &[
            "rm",
            "-f",
            "rpm",
            "-k",
            "mirror",
            "-s",
            "source=http://127.0.0.1:9/",
        ],
        &["nh", "-f", "npm"],
        &[
            "np",
            "-f",
            "npm",
            "-k",
            "proxy",
            "-s",
            "upstream=http://127.0.0.1:9/",
        ],
        &["ng", "-f", "npm", "-k", "group", "-s", "members=nh,np"],
    ] {
        let mut a = vec!["repo", "create"];
        a.extend_from_slice(args);
        s.cli(&a).unwrap();
    }
    // Republish only where there are versions; the received files' box
    // only on mirrors.
    for (repo, republish, tree) in [
        ("h", true, false),
        ("p", false, false),
        ("g", false, false),
        ("m", false, true),
    ] {
        let st = text(&format!("/r/{repo}/settings"));
        assert_eq!(st.contains("Republish"), republish, "{repo}: {st}");
        assert_eq!(st.contains("name=\"remove_tree\""), tree, "{repo}: {st}");
    }
    // A kind tag on every kind but hosted; the upstream named alike.
    for (repo, tag) in [("p", "proxy"), ("g", "group"), ("m", "mirror")] {
        let page = text(&format!("/r/{repo}"));
        assert!(
            page.contains(&format!("<span class=\"tag\">{tag}</span>")),
            "{repo}: {page}"
        );
    }
    let page = text("/r/h");
    assert!(
        !page.contains("<span class=\"tag\">hosted</span>"),
        "{page}"
    );
    for repo in ["p", "m"] {
        let page = text(&format!("/r/{repo}"));
        assert!(page.contains("<span class=\"k\">Upstream</span>"), "{page}");
    }
    // A mirror has one tree: no served and stored views.
    let mt = s.dir.path().join("data/storages/main/trees/m/pool");
    std::fs::create_dir_all(&mt).unwrap();
    std::fs::write(mt.join("hello_1.0_amd64.deb"), "deb").unwrap();
    let t = text("/r/m/tree?path=pool");
    assert!(
        t.contains("hello_1.0_amd64.deb") && !t.contains("name=\"served\""),
        "{t}"
    );
    // npm: publishing only where it is published.
    let u = text("/r/nh/use");
    assert!(u.contains("npm publish"), "{u}");
    for repo in ["np", "ng"] {
        let u = text(&format!("/r/{repo}/use"));
        assert!(
            !u.contains("npm publish")
                && u.contains("npm install")
                && !u.contains("only what is published here"),
            "{repo}: {u}"
        );
    }
    let u = text("/r/p/use");
    assert!(u.contains("this proxy&#39;s Cache tab"), "{u}");
    // A files proxy's prefetch example is a file's path.
    let cache = text("/r/p/cache");
    assert!(
        !cache.contains("@v/") && cache.contains("/cache/prefetch"),
        "{cache}"
    );
    // An image proxy cannot prefetch: no box for it.
    s.cli(&[
        "repo",
        "create",
        "op",
        "-f",
        "oci",
        "-k",
        "proxy",
        "-s",
        "upstream=http://127.0.0.1:9/",
    ])
    .unwrap();
    let cache = text("/r/op/cache");
    assert!(
        cache.contains("id=\"cache-q\"") && !cache.contains("/cache/prefetch"),
        "{cache}"
    );
    // Storage use: a proxy's cache counted, a group holds nothing.
    let r = reqwest::blocking::Client::new()
        .get(s.url("/p/x.bin"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().len(), 3000);
    let usage = text("/admin/usage");
    let row = |name: &str| {
        usage
            .split("<tr>")
            .find(|r| r.contains(&format!("<a href=\"/r/{name}\">")))
            .unwrap_or_else(|| panic!("{name}: {usage}"))
            .to_string()
    };
    let p = row("p");
    assert!(
        p.contains("2.9 KiB") && p.contains("proxy cache") && p.contains(">Files</span>"),
        "{p}"
    );
    let g = row("g");
    assert!(g.contains("group") && !g.contains("0 B"), "{g}");
    assert!(usage.contains("proxies' caches"), "{usage}");
    assert!(!usage.contains("too large to count whole"), "{usage}");
    // A cache of more files than are counted: said to be at least that.
    sql(
        &s,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i <= 100000)
         INSERT INTO cache (repo, path, kind, sha256, size, content_type, etag,
             last_modified, fetched, used, pinned, name, version)
         SELECT (SELECT id FROM repos WHERE name = 'p'), 'many/' || i, 'file',
             randomblob(32), 1, '', '', '', 0, 0, 0, '', '' FROM n;",
    );
    let usage = text("/admin/usage");
    assert!(
        usage.contains("Some mirror trees or proxy caches were too large to count whole"),
        "{usage}"
    );
    // Job pages, of jobs as syncs and imports leave them (a sync that
    // found files gone upstream, one waiting for a slot): written here,
    // as a test cannot wait for them.
    sql(
        &s,
        r#"INSERT INTO jobs (repo, kind, state, actor, created, started, finished, summary, report) VALUES
           ('m', 'sync', 'failed', 'ki', 1, 1, 2, '1 file(s) gone upstream', '{"missing_upstream":["pool/main/h/hello_1.0_amd64.deb"]}'),
           ('rm', 'sync', 'failed', 'ki', 1, 1, 2, '1 file(s) gone upstream', '{"missing_upstream":["Packages/h/hello-1.0-1.noarch.rpm"]}'),
           ('h', 'import', 'ok', 'ki', 1, 1, 2, 'imported', NULL),
           ('m', 'sync', 'queued', 'ki', 3, NULL, NULL, '', NULL);"#,
    );
    let deb = text("/jobs/1");
    assert!(
        deb.contains("gone upstream") && deb.contains("Allow these and sync again"),
        "{deb}"
    );
    let rpm = text("/jobs/2");
    assert!(
        rpm.contains("gone upstream") && !rpm.contains("Allow these"),
        "{rpm}"
    );
    let import = text("/jobs/3");
    assert!(
        import.contains("import of <a href=\"/r/h\">") && !import.contains("sync of"),
        "{import}"
    );
    let queued = text("/jobs/4");
    assert!(
        queued.contains("job-state run\">queued") && queued.contains("job-stop"),
        "{queued}"
    );
    let jobs = text("/r/m/jobs");
    assert!(jobs.contains("<span class=\"badge run\">queued"), "{jobs}");
    assert!(text("/r/nh/jobs").contains("No jobs yet."));
}

/// Errors where people look: a page that cannot be shown is a page in
/// the console's frame with its status (JSON is the API's), and a form
/// that fails says so beside it, leaving the tab as it was; readers see
/// what is theirs to see, and messages say what happened.
#[test]
fn console_errors_stay_in_place() {
    let s = Server::start();
    let (c, sid, csrf) = console_session(&s, "er", "er-password");
    let page = |sid: &str, p: &str| {
        let r = c
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        let ty = r.headers()["content-type"].to_str().unwrap().to_string();
        (r.status().as_u16(), ty, r.text().unwrap())
    };
    let text = |p: &str| page(&sid, p).2;
    let post = |p: &str, form: &[(&str, &str)]| {
        let r = c
            .post(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap();
        let to = r
            .headers()
            .get("hx-retarget")
            .map(|h| h.to_str().unwrap().to_string());
        (to, r.text().unwrap())
    };
    for (p, says) in [
        ("/r/nope", "no repository nope"),
        ("/jobs/999", "999"),
        ("/admin/server/bogus", "no server page bogus"),
    ] {
        let (st, ty, body) = page(&sid, p);
        assert!(
            st == 404
                && ty.starts_with("text/html")
                && body.contains(says)
                && body.contains("<aside class=\"side\">"),
            "{p}: {st} {ty} {body}"
        );
    }
    // A path nothing has gets the console's headers too.
    for (p, ty) in [
        ("/no/such/page", "text/html"),
        ("/api/v9/x", "application/json"),
    ] {
        let r = c.get(format!("{}{p}", s.api)).send().unwrap();
        let h = r.headers();
        let csp = h
            .get("content-security-policy")
            .map(|v| v.to_str().unwrap());
        assert!(
            r.status().as_u16() == 404
                && h["content-type"].to_str().unwrap().starts_with(ty)
                && h.get("x-content-type-options")
                    .is_some_and(|v| v == "nosniff")
                && (ty != "text/html" || csp.is_some_and(|v| v.contains("frame-ancestors 'none'"))),
            "{p}: {h:?}"
        );
    }
    s.cli_in(&["user", "add", "rd", "--password-stdin"], "rd-password")
        .unwrap();
    let (_, rsid, rcsrf) = console_login(&s, "rd", "rd-password");
    for p in [
        "/admin/server",
        "/admin/server/jobs",
        "/admin/people",
        "/new",
    ] {
        let (st, ty, body) = page(&rsid, p);
        assert!(
            st == 403 && ty.starts_with("text/html") && body.contains("<aside class=\"side\">"),
            "{p}: {st} {ty} {body}"
        );
    }
    // A label named twice: the second says so beside the form; the
    // first's Versions tab goes in place of the tab.
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "a").unwrap();
    s.cli(&["upload", "f", dir.join("a.txt").to_str().unwrap()])
        .unwrap();
    let v = text("/r/f/versions");
    assert!(
        v.contains("hx-post=\"/c/r/f/labels\" hx-target=\"#ver-result\""),
        "{v}"
    );
    let (to, body) = post("/c/r/f/labels", &[("name", "rel")]);
    assert!(
        to.as_deref() == Some("#tab") && body.contains("Versions"),
        "{to:?} {body}"
    );
    let (to, body) = post("/c/r/f/labels", &[("name", "rel")]);
    assert!(
        to.is_none() && body.contains("already has a label rel") && !body.contains("<table"),
        "{to:?} {body}"
    );
    let (to, _) = post("/c/r/f/labels/rel/delete", &[]);
    assert_eq!(to.as_deref(), Some("#tab"));
    // Browse: a version that is not there, said in the card, whose form
    // stays to change it.
    let t = text("/r/f/tree?path=&version=99");
    assert!(
        t.contains("no version 99") && t.contains("name=\"version\" value=\"99\""),
        "{t}"
    );
    // Grants.
    let a = text("/r/f/access");
    assert!(a.contains("hx-target=\"#access-result\""), "{a}");
    let (to, body) = post(
        "/c/r/f/grants",
        &[("subject", "user:ghost"), ("role", "read")],
    );
    assert!(to.is_none() && body.contains("ghost"), "{to:?} {body}");
    let (to, _) = post("/c/r/f/grants", &[("subject", "user:rd"), ("role", "read")]);
    assert_eq!(to.as_deref(), Some("#tab"));
    let (to, _) = post("/c/r/f/grants/user%3Ard/delete", &[]);
    assert_eq!(to.as_deref(), Some("#tab"));
    // How to use: a token made goes in place of the tab.
    let u = text("/r/f/use");
    assert!(u.contains("hx-target=\"#use-result\""), "{u}");
    let (to, body) = post("/c/r/f/use-token", &[("days", "30")]);
    assert!(
        to.as_deref() == Some("#tab") && body.contains("pkgpod_"),
        "{to:?} {body}"
    );
    // A private repository's badge token is its admins'.
    s.cli(&["repo", "create", "priv", "-f", "files"]).unwrap();
    s.cli(&["upload", "priv", dir.join("a.txt").to_str().unwrap()])
        .unwrap();
    let (_, b) = post("/c/r/priv/badge-token", &[]);
    let bt = b
        .split("token=")
        .nth(1)
        .unwrap()
        .split(['"', '<', ')', '&'])
        .next()
        .unwrap()
        .to_string();
    assert!(bt.len() > 8, "{b}");
    s.cli(&["grant", "set", "priv", "user:rd", "read"]).unwrap();
    let rb = page(&rsid, "/r/priv/badges").2;
    assert!(!rb.contains(&bt) && !rb.contains("token="), "{rb}");
    // A token change that fails is said in the badges card, which stays.
    let b = c
        .post(format!("{}/c/r/priv/badge-token", s.api))
        .header("cookie", format!("pkgpod_session={rsid}"))
        .header("x-csrf-token", &rcsrf)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        b.contains("<div class=\"card\" id=\"badges\">")
            && b.contains("class=\"card-body error\"")
            && !b.contains(&bt),
        "{b}"
    );
    // A cache change that fails is said in the cache card, which stays.
    s.cli(&[
        "repo",
        "create",
        "fp",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={}", s.url("/f/")),
    ])
    .unwrap();
    let (_, body) = post("/c/r/fp/cache/bogus", &[("path", "a.txt")]);
    assert!(
        body.contains("<div class=\"card\" id=\"cache\">")
            && body.contains("no cache action bogus"),
        "{body}"
    );
    // Read only: the settings are shown, not offered.
    let rs = page(&rsid, "/r/priv/settings").2;
    assert!(
        rs.contains("<fieldset class=\"settings-group\" disabled>"),
        "{rs}"
    );
    let rs = text("/r/priv/settings");
    assert!(!rs.contains("settings-group\" disabled"), "{rs}");
    // Saved: a new version named only when one was made.
    let (_, saved) = post("/c/r/f/settings", &[("description", "Tools")]);
    assert!(
        saved.contains("Saved.") && !saved.contains("version"),
        "{saved}"
    );
    s.cli(&["repo", "create", "d", "-s", "sign=false"]).unwrap();
    s.cli(&["op", "d", "dist-set", "name=noble", "-y"]).unwrap();
    let (_, saved) = post("/c/r/d/settings", &[("valid_days", "7")]);
    assert!(
        saved.contains("Saved.") && saved.contains("version 3"),
        "{saved}"
    );
    // Search: nothing found is not nothing there.
    let none = text("/search/rows?q=zzzz");
    assert!(none.contains("Nothing matches."), "{none}");
    // The new repository's storage is the API's default.
    let other = s.dir.path().join("aaa");
    std::fs::create_dir_all(&other).unwrap();
    s.cli(&["storage", "set", "aaa", other.to_str().unwrap()])
        .unwrap();
    let new = text("/new");
    assert!(new.contains("<option selected>main</option>"), "{new}");
    // Rights are on a repository's Access tab; a password is needed to
    // set one.
    let people = text("/admin/people");
    assert!(
        people.contains("on its Access tab")
            && people.contains("name=\"password\" placeholder=\"new password\" required"),
        "{people}"
    );
    // A token deleted: its row goes, nothing in its place.
    post("/c/tokens", &[("name", "gone")]);
    let acct = text("/account");
    let id = acct
        .split("/c/tokens/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let (_, body) = post(&format!("/c/tokens/{id}/delete"), &[]);
    assert_eq!(body, "", "token delete");
}

/// The console replaces a signing key, or deletes one that repositories
/// sign with, only when its box is ticked; a refusal names the box.
#[test]
fn console_keys_replaced_or_deleted_when_asked() {
    let s = Server::start();
    let (c, sid, csrf) = console_session(&s, "kk", "kk-password");
    let post = |p: &str, form: &[(&str, &str)]| {
        let r = c
            .post(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap();
        let refreshed = r.headers().contains_key("hx-refresh");
        (refreshed, r.text().unwrap())
    };
    let fpr = |name: &str| {
        s.json(&["key", "list"])
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["name"] == name)
            .map(|k| k["fingerprint"].as_str().unwrap().to_string())
    };
    let (ok, _) = post(
        "/c/keys/generate",
        &[("name", "main"), ("uid", "A <a@example.invalid>")],
    );
    assert!(ok);
    let first = fpr("main").unwrap();
    let keys = c
        .get(format!("{}/admin/server/keys", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    // The boxes come back unticked when the page reloads after a change.
    assert!(
        keys.matches("name=\"replace\" autocomplete=\"off\"")
            .count()
            == 2
            && keys.contains("Replace the existing key")
            && keys.contains("id=\"key-force\" name=\"force\" autocomplete=\"off\"")
            && keys.contains("Delete although repositories sign with it")
            && keys.contains("hx-include=\"#key-force\""),
        "{keys}"
    );
    // Generate over it: refused, then replaced when asked.
    let gen_b = [("name", "main"), ("uid", "B <b@example.invalid>")];
    let (ok, body) = post("/c/keys/generate", &gen_b);
    assert!(
        !ok && body.contains("exists")
            && body.contains("tick Replace the existing key")
            && !body.contains("--replace"),
        "{body}"
    );
    assert_eq!(fpr("main").as_deref(), Some(first.as_str()));
    let (ok, body) = post("/c/keys/generate", &[gen_b[0], gen_b[1], ("replace", "on")]);
    assert!(ok, "{body}");
    let second = fpr("main").unwrap();
    assert_ne!(second, first);
    // Import over it: the same.
    let other = pkgpod_deb::testutil::TestKey::new().unwrap();
    let armored = other.key.armored_secret().unwrap();
    let import = [("name", "main"), ("secret_key", armored.as_str())];
    let (ok, body) = post("/c/keys", &import);
    assert!(!ok && body.contains("exists"), "{body}");
    assert_eq!(fpr("main").as_deref(), Some(second.as_str()));
    let (ok, body) = post("/c/keys", &[import[0], import[1], ("replace", "on")]);
    assert!(ok, "{body}");
    assert_eq!(fpr("main").as_deref(), Some(other.fpr.as_str()));
    // Delete one a repository names: refused, then deleted when asked.
    post(
        "/c/keys/generate",
        &[("name", "second"), ("uid", "S <s@example.invalid>")],
    );
    s.cli(&["repo", "create", "named", "-s", "key=second"])
        .unwrap();
    let (ok, body) = post("/c/keys/second/delete", &[]);
    assert!(
        !ok && body.contains("named")
            && body.contains("tick Delete although repositories sign with it")
            && !body.contains("--force"),
        "{body}"
    );
    assert!(fpr("second").is_some());
    let (ok, body) = post("/c/keys/second/delete", &[("force", "on")]);
    assert!(ok, "{body}");
    assert!(fpr("second").is_none());
}

/// The console's settings save answers what the API answers, the
/// caller's right checked first: a repository there is not and one the
/// caller may not see alike, but for the name; one it may only read (a
/// repository) or write (a group) as needing admin; its admin's save is
/// kept. A refused save changes nothing.
#[test]
fn console_settings_save_of_a_repo_or_group_answers_as_the_api() {
    let s = Server::start();
    for r in ["hidden", "seen", "mine"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=mine",
    ])
    .unwrap();
    s.cli_in(&["user", "add", "u", "--password-stdin"], "u-password")
        .unwrap();
    s.cli(&["grant", "set", "seen", "user:u", "read"]).unwrap();
    s.cli(&["grant", "set", "g", "user:u", "write"]).unwrap();
    s.cli(&["grant", "set", "mine", "user:u", "admin"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let patch = |repo: &str| {
        let r = c
            .patch(format!("{}/api/v1/repos/{repo}", s.api))
            .basic_auth("u", Some("u-password"))
            .json(&json!({"settings": {"description": "changed"}}))
            .send()
            .unwrap();
        let st = r.status().as_u16();
        let v: Value = r.json().unwrap();
        (st, v["error"].as_str().unwrap_or_default().to_string())
    };
    let (cc, sid, csrf) = console_login(&s, "u", "u-password");
    let save = |repo: &str| {
        cc.post(format!("{}/c/r/{repo}/settings", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(&[("description", "changed")])
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let described = |r: &str| s.json(&["repo", "show", r])["settings"]["description"].clone();
    let before = ["hidden", "seen", "g"].map(described);
    // Not there, and there but not for u: the API's one answer.
    let (st, e) = patch("nosuch");
    assert_eq!((st, e.as_str()), (404, "no repository nosuch"));
    assert_eq!(patch("hidden"), (st, e.replace("nosuch", "hidden")));
    let nosuch = save("nosuch");
    assert!(nosuch.contains(&e), "{nosuch}");
    assert_eq!(save("hidden"), nosuch.replace("nosuch", "hidden"));
    // Read or write: refused as needing admin, the API's text.
    for (r, who) in [("seen", "read"), ("g", "write")] {
        let (st, e) = patch(r);
        assert_eq!(st, 403, "{who}: {e}");
        assert_eq!(e, format!("u may not do that on {r} (admin needed)"));
        let saved = save(r);
        assert!(saved.contains(&e), "{who}: {saved}");
        assert!(!saved.contains("Saved."), "{who}: {saved}");
    }
    assert_eq!(["hidden", "seen", "g"].map(described), before);
    assert_ne!(before[0], json!("changed"));
    // Its admin: saved, by the console as by the API.
    let saved = save("mine");
    assert!(saved.contains("Saved."), "{saved}");
    assert_eq!(described("mine"), json!("changed"));
    assert_eq!(patch("mine").0, 200);
}

/// The console's download is revalidated as the serving listeners' is
/// (a replace, a removal and a new upload, or a rollback put other
/// content at its address), whatever version it names: a label moves,
/// and may be all digits. Only the browser keeps it.
#[test]
fn console_downloads_are_revalidated() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "fr",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let up = s.dir.path().join("up");
    std::fs::create_dir_all(&up).unwrap();
    std::fs::write(up.join("a.txt"), "one").unwrap();
    // A files repository's by-hash is a path like another.
    for path in ["d/", "by-hash/SHA256/"] {
        s.cli(&[
            "upload",
            "fr",
            up.join("a.txt").to_str().unwrap(),
            "-s",
            &format!("path={path}"),
        ])
        .unwrap();
    }
    let seq = s
        .json(&["versions", "fr"])
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["seq"].as_i64())
        .max()
        .unwrap();
    let (cc, sid, _) = console_session(&s, "pk", "pk-password");
    let get = |q: &str, inm: Option<&str>| {
        let mut r = cc
            .get(format!("{}/r/fr/file?{q}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    for q in [
        "path=d%2Fa.txt".to_string(),
        "path=d%2Fa.txt&served=0&version=".to_string(),
        format!("path=d%2Fa.txt&version={seq}"),
        "path=by-hash%2FSHA256%2Fa.txt".to_string(),
    ] {
        let r = get(&q, None);
        assert_eq!(
            (r.status, r.body.as_str(), r.cache.as_str()),
            (200, "one", "private, no-cache"),
            "{q}"
        );
        let n = get(&q, Some(&r.etag));
        assert_eq!(
            (n.status, n.cache.as_str()),
            (304, "private, no-cache"),
            "{q}"
        );
    }
}

#[test]
fn console_how_to_use_places_names_and_a_token() {
    let s = Server::start();
    let (c, sid, csrf) = console_session(&s, "use", "use-password");
    let page = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    // An rpm repository's groups to choose, the packages named.
    s.cli(&["repo", "create", "r", "-f", "rpm", "-s", "sign=false"])
        .unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    for (f, g) in [
        ("hello-rpm-1.0-1.noarch.rpm", "el9"),
        ("tool-rpm-0.1-1.x86_64.rpm", "fc43"),
    ] {
        s.cli(&[
            "upload",
            "r",
            fixtures.join(f).to_str().unwrap(),
            "-s",
            &format!("group={g}"),
        ])
        .unwrap();
    }
    let use_page = page("/r/r/use?dist=fc43");
    assert!(
        use_page.contains("For the group")
            && use_page.contains("/r/fc43/\nenabled=1")
            && use_page.contains("dnf install hello-rpm"),
        "{use_page}"
    );
    assert!(page("/r/r/use").contains("/r/el9/\nenabled=1"));
    // A token made for the commands: in them, for this repository only.
    s.cli(&["repo", "create", "d", "-s", "sign=false"]).unwrap();
    s.cli(&["op", "d", "dist-set", "name=jammy noble", "-y"])
        .unwrap();
    let r = c
        .post(format!("{}/c/r/d/use-token", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("place", "noble"), ("days", "30")])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        r.contains("shown only now") && r.contains(" noble main") && !r.contains("&lt;token&gt;"),
        "{r}"
    );
    let token = r
        .split("-u token:")
        .nth(1)
        .unwrap()
        .split([' ', '&', '\''])
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        get(&s.url("/d/dists/noble/Release"), Some(("token", &token))).0,
        200
    );
    assert_eq!(
        get(
            &s.url("/r/el9/repodata/repomd.xml"),
            Some(("token", &token))
        )
        .0,
        404
    );
    let tokens = s.cli(&["token", "list", "--all"]).unwrap();
    assert!(tokens.contains("d read ("), "{tokens}");
}

#[test]
fn console_packages_filter_download_details_bulk() {
    let s = Server::start();
    let (c, sid, csrf) = console_session(&s, "pk", "pk-password");
    let page = |p: &str| {
        let r = c
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        let cd = r
            .headers()
            .get("content-disposition")
            .map(|v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), cd, r.bytes().unwrap().to_vec())
    };
    let text = |p: &str| String::from_utf8(page(p).2).unwrap();
    s.cli(&["repo", "create", "r", "-f", "rpm", "-s", "sign=false"])
        .unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    for (f, g) in [
        ("hello-rpm-1.0-1.noarch.rpm", "el9"),
        ("hello-rpm-1.1-1.noarch.rpm", "el9"),
        ("tool-rpm-0.1-1.x86_64.rpm", "fc43"),
    ] {
        s.cli(&[
            "upload",
            "r",
            fixtures.join(f).to_str().unwrap(),
            "-s",
            &format!("group={g}"),
        ])
        .unwrap();
    }
    // Filtered by where it is, before the rows are cut.
    let fc = text("/r/r/packages?at=fc43%20(x86_64)");
    assert!(
        fc.contains("tool-rpm") && !fc.contains(">hello-rpm<"),
        "{fc}"
    );
    assert!(text("/r/r/packages").contains("<option>fc43 (x86_64)</option>"));
    // A name with several files is folded under one row, which chooses
    // them all; one with a single file is a row of its own.
    let all = text("/r/r/packages");
    assert!(
        all.contains(r#"<tr class="pkg-sum">"#)
            && all.contains(r#"aria-label="choose every file of hello-rpm""#)
            && all.contains("2 versions")
            && !all.contains("choose every file of tool-rpm"),
        "{all}"
    );
    // Downloaded through the console, as an attachment.
    let (st, cd, body) = page("/r/r/file?path=el9%2Fhello-rpm-1.0-1.noarch.rpm");
    assert_eq!(st, 200);
    assert!(cd.unwrap().starts_with("attachment;"));
    assert_eq!(
        body,
        std::fs::read(fixtures.join("hello-rpm-1.0-1.noarch.rpm")).unwrap()
    );
    assert_eq!(page("/r/r/file?path=el9%2Fnothing.rpm").0, 404);
    // The console's own downloads are not counted; the package list and
    // the overview show what clients fetched.
    let pk = text("/r/r/packages");
    assert!(pk.contains(">Downloads</th>"), "{pk}");
    let r = reqwest::blocking::Client::new()
        .get(s.url("/r/el9/Packages/hello-rpm-1.0-1.noarch.rpm"))
        .basic_auth("pk", Some("pk-password"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(s.json(&["downloads", "r"])["total"], 1);
    assert!(text("/r/r").contains("Downloads, 30 days"));
    // Badges: a private repository's after a token is made.
    let b = text("/r/r/badges");
    assert!(
        b.contains("Make a badge token") && !b.contains(".svg"),
        "{b}"
    );
    let b = c
        .post(format!("{}/c/r/r/badge-token", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        b.contains("/.well-known/pkgpod/badges/r/version.svg?package=hello-rpm&#38;token=")
            && b.contains("New token"),
        "{b}"
    );
    // A note, shown by the page when the images do not load, names the
    // address they come from.
    assert!(
        b.contains("badge-broken\" hidden") && b.contains("did not load from <code>http://"),
        "{b}"
    );
    // The images come from the repository's address, another origin than
    // the console's: its pages let them load.
    let r = c
        .get(format!("{}/r/r", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap();
    let csp = r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("img-src 'self' data: https: http:"), "{csp}");
    assert!(csp.contains("script-src 'self';"), "{csp}");
    // Details: when it came, its digest.
    let d = text("/r/r/pkg?path=el9%2Fhello-rpm-1.0-1.noarch.rpm");
    assert!(
        d.contains("Came in") && d.contains("version 2 ·") && d.contains("SHA-256"),
        "{d}"
    );
    // Browse as served: each file's address to copy.
    let b = text("/r/r/tree?path=el9/Packages");
    assert!(
        b.contains("copy address") && b.contains("/r/el9/Packages/hello-rpm-1.1-1.noarch.rpm"),
        "{b}"
    );
    // The list can be searched; uploads take dropped files.
    let home = text("/");
    assert!(
        home.contains("id=\"repo-q\"") && home.contains("data-format=\"rpm\""),
        "{home}"
    );
    assert!(text("/r/r/actions").contains("class=\"field wide dropzone\""));
    // Several rows removed in one plan.
    let plan = c
        .post(format!("{}/c/r/r/remove", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[
            ("path", "el9/hello-rpm-1.0-1.noarch.rpm"),
            ("path", "fc43/tool-rpm-0.1-1.x86_64.rpm"),
        ])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        plan.contains("- el9/hello-rpm-1.0-1.noarch.rpm")
            && plan.contains("- fc43/tool-rpm-0.1-1.x86_64.rpm"),
        "{plan}"
    );
}

#[test]
fn console_versions_labels_and_activity() {
    let s = Server::start();
    let (c, sid, _csrf) = console_session(&s, "ver", "ver-password");
    let text = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    let dir = s.dir.path().join("vf");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "a").unwrap();
    s.cli(&["upload", "f", dir.join("a.txt").to_str().unwrap()])
        .unwrap();
    s.cli(&["label", "f", "first"]).unwrap();
    // Versions to tick and compare; labels with their addresses.
    let v = text("/r/f/versions");
    assert!(
        v.contains("class=\"ver-pick\" value=\"2\"")
            && v.contains("data-for=\"label-version\" data-value=\"2\"")
            && v.contains("/f/@first/</span>"),
        "{v}"
    );
    let d = text("/r/f/diff?from=1&to=2");
    assert!(d.contains("a.txt"), "{d}");
    // What was done to it, for those who may change it.
    let a = text("/r/f/activity");
    assert!(a.contains("upload") && a.contains("label"), "{a}");
    let shell = text("/r/f");
    assert!(shell.contains("/r/f/activity"), "{shell}");
}

#[test]
fn console_copy_access_usage_and_glance() {
    let s = Server::start();
    let (c, sid, csrf) = console_session(&s, "adm", "adm-password");
    let text = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    s.cli(&[
        "repo",
        "create",
        "bsp",
        "-s",
        "sign=false",
        "-s",
        "origin=Boards",
        "-s",
        "urls=http://bsp.example.invalid/",
    ])
    .unwrap();
    s.cli(&[
        "op",
        "bsp",
        "dist-set",
        "name=focal jammy",
        "components=rockchip,amlogic",
        "-y",
    ])
    .unwrap();
    // Like it: settings and dists, not its address.
    let r = c
        .post(format!("{}/c/r/bsp/copy", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("name", "bsp2")])
        .send()
        .unwrap();
    assert_eq!(
        r.headers()
            .get("hx-redirect")
            .map(|h| h.to_str().unwrap().to_string()),
        Some("/r/bsp2".into()),
        "{}",
        r.text().unwrap()
    );
    let info = s.json(&["repo", "show", "bsp2"]);
    assert_eq!(info["settings"]["origin"], "Boards", "{info}");
    assert_eq!(info["settings"]["urls"], serde_json::json!([]), "{info}");
    let v = s.json(&["versions", "bsp2"]);
    assert!(
        v[0]["summary"]
            .as_str()
            .unwrap()
            .contains("dist jammy added (rockchip, amlogic)"),
        "{v}"
    );
    // Who has access, as enforced: a team's grant.
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["team", "add", "boards"]).unwrap();
    s.cli(&["team", "join", "boards", "dev"]).unwrap();
    s.cli(&["grant", "set", "bsp", "team:boards", "write"])
        .unwrap();
    let st = text("/r/bsp/access");
    assert!(
        st.contains("<td>dev</td><td><span class=\"tag\">write</span></td><td class=\"muted wrap\">write here, team boards</td>"),
        "{st}"
    );
    let people = text("/admin/people");
    assert!(
        people.contains("<a href=\"/r/bsp\">bsp</a> <span class=\"tag\">write</span>"),
        "{people}"
    );
    // The server at a glance; storage counted when asked.
    let server = text("/admin/server");
    assert!(
        server.contains("Listeners")
            && server.contains("Free in storage main")
            && server.contains("Last garbage collection"),
        "{server}"
    );
    let usage = text("/admin/usage");
    assert!(
        usage.contains("<a href=\"/r/bsp2\">bsp2</a>")
            && usage.contains("saved by keeping each file once"),
        "{usage}"
    );
}
