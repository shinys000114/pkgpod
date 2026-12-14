// SPDX-License-Identifier: AGPL-3.0-only

//! The web console: logins, pages, forms and the changes they make.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{build_deb, have};
use reqwest::Method;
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
    route: String,
    /// The address; `{me}` is the caller's own name.
    path: String,
    form: Vec<(String, String)>,
    /// A file sent with the form, which then goes as multipart.
    file: Option<(&'static str, &'static str)>,
    need: Need,
    /// What a server admin's answer says ("": anything but a refusal).
    ok: &'static str,
}

/// A change that needs `need` at `at`: its route's address, each of the
/// route's parameters written `:name=value`. A server admin's answer
/// says `ok`.
fn ch(need: Need, at: &str, ok: &'static str) -> Change {
    let (mut route, mut path) = (String::new(), String::new());
    for seg in at.split('/').skip(1) {
        let (r, p) = match seg.strip_prefix(':') {
            Some(param) => {
                let (name, value) = param.split_once('=').unwrap();
                (format!("{{{name}}}"), value)
            }
            None => (seg.to_string(), seg),
        };
        route.push_str(&format!("/{r}"));
        path.push_str(&format!("/{p}"));
    }
    let form = Vec::new();
    Change {
        route,
        path,
        form,
        file: None,
        need,
        ok,
    }
}

impl Change {
    /// The form's fields: KEY=VALUE, split at spaces.
    fn form(mut self, fields: &str) -> Change {
        for f in fields.split(' ') {
            let (k, v) = f.split_once('=').unwrap();
            self.form.push((k.to_string(), v.to_string()));
        }
        self
    }

    /// A field whose value may hold spaces.
    fn with(mut self, k: &str, v: impl Into<String>) -> Change {
        self.form.push((k.to_string(), v.into()));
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
fn console_send(who: &Console, csrf: bool, ch: &Change, me: &str) -> (u16, String) {
    let path = ch.path.replace("{me}", me);
    for _ in 0..3 {
        let r = if csrf {
            who.post(&path)
        } else {
            let r = who.c.post(format!("{}{path}", who.s.api));
            r.header("cookie", format!("pkgpod_session={}", who.sid))
        };
        let r = match ch.file {
            Some((name, body)) => {
                use reqwest::blocking::multipart::{Form, Part};
                let form = ch.form.iter();
                let form = form.fold(Form::new(), |f, (k, v)| f.text(k.clone(), v.clone()));
                r.multipart(form.part("file", Part::text(body).file_name(name)))
            }
            None => r.form(&ch.form),
        };
        match r.send() {
            // Lane d (P10b): a change that cannot be undone is asked
            // first; the same form again with its confirm id does it.
            Ok(r) if csrf && ch.file.is_none() => {
                let (st, body) = (r.status().as_u16(), r.text().unwrap());
                let Some(id) = console_confirm_id(&body) else {
                    return (st, body);
                };
                let mut form = ch.form.clone();
                form.push(("confirm_id".into(), id));
                let r = who.post(&path).form(&form).send().unwrap();
                return (r.status().as_u16(), r.text().unwrap());
            }
            Ok(r) => return (r.status().as_u16(), r.text().unwrap()),
            Err(e) if ch.file.is_some() && (e.is_body() || e.is_request()) => continue,
            Err(e) => panic!("{path}: {e}"),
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

/// That the server's state is `before` still, line for line; else what
/// `what` changed: the lines one state has and the other has not.
#[track_caller]
fn assert_unchanged(s: &Server, before: &[String], what: &str) {
    let after = state_of(s);
    if before == after {
        return;
    }
    let gone = before
        .iter()
        .filter(|l| !after.contains(l))
        .map(|l| format!("- {l}"));
    let new = after
        .iter()
        .filter(|l| !before.contains(l))
        .map(|l| format!("+ {l}"));
    let diff = gone.chain(new).collect::<Vec<_>>().join("\n");
    panic!("{what} changed:\n{diff}");
}

/// Waits until no job runs (a sync or an import a change started).
fn jobs_done(s: &Server, admin: As) {
    let t = Instant::now();
    loop {
        let (_, v, _) = call(s, Method::GET, "/api/v1/jobs", admin, Value::Null);
        let jobs = v.as_array().unwrap();
        if !jobs
            .iter()
            .any(|j| j["state"] == "running" || j["state"] == "queued")
        {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "jobs still run: {v}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The id of the plan a preview offers to apply.
fn plan_of(preview: &str) -> String {
    let at = preview.split("/c/plans/").nth(1).unwrap();
    at.split('/').next().unwrap().to_string()
}

/// Every change the console takes, sent by those who may not make it (a
/// reader, a writer, a repository's admin, from their own sessions), is
/// refused and changes nothing; without the session's CSRF token it is
/// refused for anyone; a server admin's minimal form does what it says.
#[test]
fn console_changes_need_their_rights() {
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
        s.add_repo(&format!("{r} deb sign=false"));
        s.pkgpod(&format!("op {r} dist-set name=noble -y"));
    }
    s.pkgpod("label set web keep");
    // A plan is applied by whoever made it: the server admin's session.
    let (c, sid, csrf) = console_session(&s, "boss", "boss-password-1");
    let mut boss = Console {
        s: &s,
        c,
        sid,
        csrf,
    };
    let focal = ch(Need::Write, "/c/r/:repo=web/ops/:op=dist-set", "").form("name=focal");
    let plan = plan_of(&console_send(&boss, true, &focal, "boss").1);
    s.add_repo("fl files");
    s.add_repo("fl2 files");
    s.cli_upload_text("a.txt", "a", "fl -s path=a/");
    s.add_repo("gone files");
    s.add_repo(&format!("mir deb mirror source={nothing} dists=noble"));
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/mir/jobs",
        admin,
        Value::Null,
    );
    let job = v[0]["id"].as_i64().unwrap();
    let gone = "json_set(coalesce(report, '{}'), '$.missing_upstream', json('[\"pool/x.deb\"]'))";
    sql(
        &s,
        &format!("UPDATE jobs SET report = {gone} WHERE id = {job}"),
    );
    s.add_repo(&format!("px files proxy upstream={dead}"));
    // P9c lane c: two uploads held for review (one to release, one to
    // reject), in a repository of their own.
    s.add_repo("hd files");
    crate::held::hold_uploads(&s, "hd");
    s.upload_text("hd", "h/1/h.txt", "h one");
    s.upload_text("hd", "h/2/h.txt", "h two");
    let (_, v, _) = call(&s, Method::GET, "/api/v1/repos/hd/held", admin, Value::Null);
    let held: Vec<i64> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_i64().unwrap())
        .collect();
    // A version to hide and a file to redact.
    s.add_repo("sr files");
    s.upload_text("sr", "p/1.0/p.txt", "p one");
    let p_sha: String = {
        use sha2::Digest as _;
        let d = sha2::Sha256::digest(b"p one");
        d.iter().map(|b| format!("{b:02x}")).collect()
    };
    // Lane c (P10e): a version of a file to delete (before the webhook
    // that would be told of it).
    s.add_repo("fh files file_history=m/=0");
    for body in ["one", "two"] {
        s.upload_text("fh", "m/a.txt", body);
    }
    // A name to claim (npm's names are keys), a hook nobody runs.
    s.add_repo("np npm");
    // Lane p (P12a): a group whose member leaves it.
    s.add_repo("lm files");
    s.add_repo("lg files group members=lm");
    // P9d lane c: a repository token and a share link to revoke.
    let path = "/api/v1/repos/web/tokens";
    let (_, v, _) = call(&s, Method::POST, path, admin, json!({"name": "rt-old"}));
    let rt = v["info"]["id"].as_i64().unwrap();
    let path = "/api/v1/repos/fl/share";
    let (_, v, _) = call(&s, Method::POST, path, admin, json!({"path": "a/a.txt"}));
    let link = v["id"].as_i64().unwrap();
    s.cli(&["hook", "create", "t-rm", "--command", "/bin/true"])
        .unwrap();
    for (u, role) in [("reader", "read"), ("writer", "write"), ("lead", "admin")] {
        s.add_user(u, &[("*", role)]);
    }
    s.add_user("other", &[("web", "read")]);
    s.pkgpod("team create devs");
    s.cli(&["key", "generate", "k1", "K1 <k1@example.invalid>"])
        .unwrap();
    // A rotation to take back, of keys nothing else names.
    for k in ["r1", "r2"] {
        let uid = format!("{k} <{k}@example.invalid>");
        s.cli(&["key", "generate", k, &uid]).unwrap();
    }
    s.pkgpod("key rotate r1 --to r2");
    let keys = s.dir.path().join("data/keys");
    let k1 = std::fs::read_to_string(keys.join("k1.asc")).unwrap();
    let k1_pass = std::fs::read_to_string(keys.join("k1.pass")).unwrap_or_default();
    s.pkgpod(&format!(
        "storage set extra {}",
        s.dir.path().join("extra").display()
    ));
    s.pkgpod(&format!("listener set extra 127.0.0.1:{}", free_port()));
    s.pkgpod("host set pkg.example.org --title Packages");
    s.pkgpod("trust create t-srv --github org/app --user other --repos web --audience pkgpod");
    s.pkgpod("token create spare");
    let (_, v, _) = call(&s, Method::GET, "/api/v1/tokens", admin, Value::Null);
    let spare = v.as_array().unwrap().iter().find(|t| t["name"] == "spare");
    let spare = spare.unwrap()["id"].as_i64().unwrap();
    let (hook, _) = receiver(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200)));
    s.pkgpod(&format!("webhook create w {hook} --events version"));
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
        let path = "/api/v1/webhooks/w/deliveries";
        let (_, v, _) = call(&s, Method::GET, path, admin, Value::Null);
        let d = v.as_array();
        if d.is_some_and(|d| !d.is_empty() && d.iter().all(|d| d["state"] != "pending")) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "{v}");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Lane h (P9h): a hook told of a repository's versions after
    // publishing, its deliveries settled too.
    s.cli(&["hook", "create", "told", "--command", "/bin/true"])
        .unwrap();
    s.add_repo("ht files hooks_after=told");
    s.upload_text("ht", "t.txt", "t");
    let t = Instant::now();
    let told = loop {
        let path = "/api/v1/hooks/told/deliveries";
        let (_, v, _) = call(&s, Method::GET, path, admin, Value::Null);
        let d = v.as_array().unwrap();
        if d.len() == 2 && d.iter().all(|d| d["state"] == "ok") {
            break d[0]["id"].as_i64().unwrap();
        }
        assert!(t.elapsed() < Duration::from_secs(20), "{v}");
        std::thread::sleep(Duration::from_millis(50));
    };
    jobs_done(&s, admin);
    // P10b lane c: a device waiting for its login to be approved.
    s.pkgpod(&format!(
        "settings set --device-login true --console-url {}",
        s.api
    ));
    let ask = json!({"name": "box"});
    let (_, v, _) = call(&s, Method::POST, "/api/v1/device", admin, ask);
    let device = format!("code={} decision=approve", v["user_code"].as_str().unwrap());
    // Lane b (P10c): a grant the access review removes; an account of
    // writer's that a server admin unlinks (the first linked).
    s.pkgpod("grant set dst user:writer read");
    sql(
        &s,
        "INSERT INTO idps (name, kind, config, created) VALUES ('hub', 'github', '{}', 0);
         INSERT INTO identities (user, idp, subject, username, created)
           SELECT u.id, i.id, 'w1', 'writer-gh', 0 FROM users u, idps i
           WHERE u.name = 'writer' AND i.name = 'hub';",
    );
    // Lane c (P10c): a service people sign in with, its rules changed,
    // turned off, by server admins.
    let gh =
        json!({"name": "gh", "kind": "github", "config": {"client_id": "c1"}, "secret": "made-up"});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/signin", admin, gh);
    assert_eq!(st, 201, "{v}");

    // In the order a server admin sends them: what a change needs made
    // first, then the change.
    use Need::*;
    let listener = format!("name=extra2 addr=127.0.0.1:{}", free_port());
    let storage = format!("name=extra2 path={}", s.dir.path().join("extra2").display());
    let new_pw = "old=boss-password-1 new=boss-password-2 again=boss-password-2";
    let rows = vec![
        ch(Write, "/c/r/:repo=web/ops/:op=dist-set", "Preview").form("name=jammy"),
        ch(Write, &format!("/c/plans/:id={plan}/apply"), "Applied"),
        ch(Write, "/c/r/:repo=web/cleanup", ""),
        ch(Write, "/c/r/:repo=web/rollback", "Preview").form("version=1"),
        ch(Write, "/c/r/:repo=fl/promote", "Preview").form("to=fl2 path=a/a.txt"),
        ch(Write, "/c/r/:repo=web/republish", "republished"),
        ch(Write, "/c/r/:repo=web/labels", "l1").form("name=l1"),
        ch(
            RepoAdmin,
            "/c/r/:repo=web/labels/:label=l1/protect",
            "labels/l1/unprotect",
        ),
        ch(
            RepoAdmin,
            "/c/r/:repo=web/labels/:label=l1/unprotect",
            "labels/l1/protect",
        ),
        ch(Write, "/c/r/:repo=web/labels/:label=keep/delete", ""),
        Change {
            file: Some(("b.txt", "b")),
            ..ch(Write, "/c/r/:repo=fl/upload", "version").form("path=up/")
        },
        ch(Write, "/c/r/:repo=fl/remove", "Preview").form("path=a/a.txt"),
        ch(Write, "/c/r/:repo=fl/use-token", "may upload").form("write=on"),
        ch(Write, "/c/r/:repo=px/cache/:action=evict", "").form("path=x"),
        ch(RepoAdmin, "/c/r/:repo=web/settings", "Saved.").form("description=Ours"),
        // Lane k (P12a): the same change said as a command; an address
        // checked from the server.
        ch(
            RepoAdmin,
            "/c/r/:repo=web/settings/cli",
            "pkgpod repo set web description=Ours",
        )
        .form("_sparse=1 description=Ours"),
        ch(
            RepoAdmin,
            "/c/r/:repo=web/addresses/check",
            "has no addresses of its own",
        )
        .form("address=http://pkg.example.invalid/web/"),
        ch(RepoAdmin, "/c/r/:repo=web/badge-token", ""),
        ch(RepoAdmin, "/c/r/:repo=web/badge-token/delete", ""),
        ch(RepoAdmin, "/c/r/:repo=web/grants", "user:other").form("subject=user:other role=write"),
        ch(
            RepoAdmin,
            "/c/r/:repo=web/grants/:subject=user:other/delete",
            "",
        ),
        ch(RepoAdmin, "/c/schedules/:repo=mir", "").with("schedule", "0 3 * * *"),
        ch(RepoAdmin, &format!("/c/jobs/:id={job}/allow-missing"), ""),
        ch(Write, "/c/r/:repo=mir/sync", "Sync started"),
        // The job is over: a minimal form, not one that stops a job.
        ch(
            Write,
            &format!("/c/jobs/:id={job}/cancel"),
            "is not running",
        ),
        ch(Write, "/c/r/:repo=dst/import", "Import started")
            .form(&format!("source={nothing} dists=noble")),
        ch(RepoAdmin, "/c/trust", "")
            .form("new=1 name=t2 github=org/app repos=web audience=pkgpod"),
        ch(ServerAdmin, "/c/trust/:name=t-srv/delete", ""),
        ch(
            ServerAdmin,
            "/c/r/:repo=web/copy",
            "created webcopy like web",
        )
        .form("name=webcopy"),
        ch(ServerAdmin, "/c/repos", "created made").form("format=files kind=hosted name=made"),
        ch(ServerAdmin, "/c/r/:repo=gone/delete", "deleted").form("confirm=gone"),
        ch(ServerAdmin, "/c/users", "").form("name=newbie password=newbie-password"),
        ch(ServerAdmin, "/c/users/:user={me}", "").form("admin=true"),
        ch(ServerAdmin, "/c/users/:user=other", "").form("disabled=true"),
        ch(ServerAdmin, "/c/users/:user=other/delete", ""),
        ch(ServerAdmin, "/c/teams", "").form("name=ops"),
        ch(ServerAdmin, "/c/teams/:team=devs/members", "").form("user=reader"),
        ch(ServerAdmin, "/c/teams/:team=devs/delete", ""),
        ch(ServerAdmin, "/c/schedules/pause", "").form("paused=true"),
        ch(ServerAdmin, "/c/hosts/:host=pkg.example.org", "").form("title=Ours"),
        ch(ServerAdmin, "/c/hosts/:host=pkg.example.org/clear", ""),
        ch(ServerAdmin, "/c/webhooks", "")
            .form(&format!("name=w2 url={hook} events=version repos=*")),
        ch(ServerAdmin, "/c/webhooks/:name=w/ping", ""),
        ch(
            ServerAdmin,
            &format!("/c/webhooks/:name=w/retry/:id={delivery}"),
            "",
        ),
        ch(ServerAdmin, "/c/webhooks/:name=w2/delete", ""),
        ch(ServerAdmin, "/c/listeners", "").form(&listener),
        ch(ServerAdmin, "/c/listeners/:name=extra/delete", ""),
        ch(ServerAdmin, "/c/keys/generate", "")
            .form("name=k2")
            .with("uid", "K2 <k2@example.invalid>"),
        ch(ServerAdmin, "/c/keys", "")
            .form("name=k3")
            .with("secret_key", k1)
            .with("passphrase", k1_pass),
        ch(ServerAdmin, "/c/keys/:name=k2/default", ""),
        ch(ServerAdmin, "/c/keys/:name=k3/delete", ""),
        ch(ServerAdmin, "/c/keys/:name=r1/rotate/cancel", ""),
        ch(ServerAdmin, "/c/storages", "").form(&storage),
        ch(ServerAdmin, "/c/storages/:name=extra/delete", ""),
        ch(ServerAdmin, "/c/gc", "Would remove").form("dry_run=1"),
        ch(ServerAdmin, "/c/settings", "kept 30 days").form("downloads_days=30"),
        ch(ServerAdmin, "/c/settings/ci", "").form("console_url=http://pkg.example.org/"),
        ch(ServerAdmin, &format!("/c/tokens/:id={spare}/delete"), ""),
        // lane x (proxy, group): a proxy's lists are forgotten by its
        // admins alone, though its other cache changes need write.
        ch(
            RepoAdmin,
            "/c/r/:repo=px/cache/:action=forget-lists",
            "kept files stay",
        ),
        // lane a: the server's upkeep jobs (no backup directory set:
        // refused once the rights are checked).
        ch(ServerAdmin, "/c/check", "Full check started"),
        ch(ServerAdmin, "/c/backup", "no backup directory"),
        // C3 (settings): a proxy's upstream password, set and removed by
        // its admins (a made-up one).
        ch(
            RepoAdmin,
            "/c/r/:repo=px/secret",
            "Saved: a user and password",
        )
        .form("kind=basic user=hello secret=made-up-password"),
        ch(RepoAdmin, "/c/r/:repo=px/secret/delete", "Set…"),
        // P9c lane c: uploads held for review, released or rejected by
        // their repository's admins.
        ch(
            RepoAdmin,
            &format!("/c/r/:repo=hd/held/:id={}/release", held[0]),
            "Released",
        ),
        ch(
            RepoAdmin,
            &format!("/c/r/:repo=hd/held/:id={}/reject", held[1]),
            "Rejected",
        )
        .form("reason=not-ours"),
        // Versions' states and redactions, by the repository's admins.
        ch(RepoAdmin, "/c/r/:repo=sr/states", "Hid p.txt 1.0")
            .form("name=p.txt version=1.0 state=hidden reason=old"),
        ch(RepoAdmin, "/c/r/:repo=sr/redact", "Redacted p")
            .form(&format!("sha256={p_sha} what=p reason=leaked")),
        ch(RepoAdmin, "/c/r/:repo=sr/unredact", "Serving p again")
            .form(&format!("sha256={p_sha} what=p")),
        // A name claimed, a scan for secrets started, by the
        // repository's admins; the server's hooks, by server admins.
        ch(
            RepoAdmin,
            "/c/r/:repo=np/names/claim",
            "Claimed hello for np",
        )
        .form("name=hello"),
        ch(RepoAdmin, "/c/r/:repo=sr/scan", "Scan started"),
        ch(ServerAdmin, "/c/hooks", "Added hook t-add")
            .form("mode=add name=t-add kind=command argv=/bin/true"),
        ch(ServerAdmin, "/c/hooks/remove", "Removed hook t-rm").form("name=t-rm"),
        ch(
            ServerAdmin,
            "/c/hooks/:name=q/test",
            "q said hold for review",
        ),
        // P9d lane c: a repository's tokens, by its admins; share
        // links, made and revoked by its writers (as the API lets).
        ch(RepoAdmin, "/c/r/:repo=web/tokens", "Token t-new made").form("name=t-new"),
        ch(
            RepoAdmin,
            &format!("/c/r/:repo=web/tokens/:id={rt}/revoke"),
            "",
        ),
        ch(Write, "/c/r/:repo=fl/share", "/share/").form("path=a/a.txt"),
        ch(Write, &format!("/c/r/:repo=fl/share/:id={link}/revoke"), ""),
        // P9h lane h: a hook's delivery after publishing sent again, by
        // server admins.
        ch(
            ServerAdmin,
            &format!("/c/hooks/:name=told/retry/:id={told}"),
            "Sending the delivery to told again",
        ),
        // P10b lane c: a device's login approved, by anyone signed in.
        ch(Anyone, "/device", "Approved").form(&device),
        // Lane b (P10c): a grant removed from the access review, by the
        // repository's admins.
        ch(RepoAdmin, "/c/people/review/revoke", "").form("repo=dst subject=user:writer"),
        // Lane b (P10c): of a person, by a server admin; writer locked
        // out last.
        ch(
            ServerAdmin,
            "/c/users/:user=writer/two-step/delete",
            "What writer can do",
        ),
        ch(
            ServerAdmin,
            "/c/users/:user=writer/sessions/delete",
            "What writer can do",
        ),
        ch(
            ServerAdmin,
            "/c/users/:user=writer/identities/:id=1/delete",
            "What writer can do",
        ),
        ch(
            ServerAdmin,
            "/c/users/:user=writer/offboard",
            "Locked writer out",
        ),
        // Lane b (P10c): a token made from People's drawer.
        ch(Anyone, "/c/tokens/make", "Token made").form("name=mine2"),
        // Lane c (P10c): Server → Sign-in, by server admins; a
        // repository measured, by its admins.
        ch(ServerAdmin, "/c/signin/settings", "Saved: tokens").form("token_idle_days=0"),
        ch(ServerAdmin, "/c/signin", "Added gh2")
            .form("kind=github name=gh2 client_id=c2 secret=made-up"),
        ch(ServerAdmin, "/c/signin/:name=gh/rules", "acme").form("pattern=acme team=ops"),
        ch(ServerAdmin, "/c/signin/:name=gh", "Turned gh off").form("enabled=false"),
        ch(ServerAdmin, "/c/signin/:name=gh2/delete", "Removed gh2"),
        ch(RepoAdmin, "/c/r/:repo=sr/usage/measure", "Holds"),
        ch(Anyone, "/c/tokens", "Token made").form("name=mine"),
        ch(Anyone, "/c/password", "Password changed").form(new_pw),
        // Lane a (P10c): one's own second steps, linked accounts and
        // sessions, by anyone signed in (boss has none of the first
        // two: the answer says so; e2e twostep.rs makes them).
        ch(
            Anyone,
            "/c/me/totp/confirm",
            "no authenticator app is being set up",
        )
        .form("code=123456"),
        ch(Anyone, "/c/me/totp/delete", "no authenticator app is on").form("code=123456"),
        ch(
            Anyone,
            "/c/me/recovery-codes",
            "turn two-step sign-in on first",
        )
        .form("code=123456"),
        ch(
            Anyone,
            "/c/me/keys/:id=1/rename",
            "you have no security key 1",
        )
        .form("name=Blue"),
        ch(
            Anyone,
            "/c/me/keys/:id=1/delete",
            "you have no security key 1",
        )
        .form("code=123456"),
        ch(
            Anyone,
            "/c/me/identities/:id=1/delete",
            "has no linked account 1",
        ),
        ch(
            Anyone,
            "/c/me/sessions/:id=0123abcd/delete",
            "signed in no more",
        ),
        ch(Anyone, "/c/me/sessions/delete", ""),
        // Lane x (P10d): an app set up by one who has a second step,
        // one of them given first (boss has none: none is asked).
        ch(Anyone, "/c/me/totp/begin", "Code the app shows now").form("code="),
        // Lane a (P10e): one's entry at a directory linked, by anyone
        // signed in (there is no directory here: the answer says so;
        // e2e signin_more.rs links one).
        ch(Anyone, "/c/me/directory/:name=nodir", "no directory nodir")
            .form("user=boss password=made-up"),
        // Lane c (P10e): a version of a file deleted, by the
        // repository's admins who may delete for good.
        ch(
            RepoAdmin,
            "/c/r/:repo=fh/history/delete",
            "Deleted version 1 of m/a.txt.",
        )
        .form("path=m/a.txt version=1"),
        // Lane k (P12a): Server › Branding: the name and accent saved,
        // a logo set and removed, by server admins.
        ch(
            ServerAdmin,
            "/c/settings/branding",
            "Saved: the server name and accent colour.",
        )
        .form("brand_name=Packages brand_accent=teal"),
        Change {
            file: Some(("logo.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"/>")),
            ..ch(ServerAdmin, "/c/settings/logo", "Saved: the logo.")
        },
        ch(ServerAdmin, "/c/settings/logo/delete", "Removed: the logo"),
        // Lane l (P12a): how long the audit log keeps rows, on its own
        // tab (0: all kept, as it is: nothing is asked first).
        ch(ServerAdmin, "/c/settings/audit", "kept for good").form("audit_days=0"),
        // Lane p (P12a): a group's members changed in place, by its
        // admins; a member leaving it, by the member's; an upstream
        // trusted, by server admins.
        ch(RepoAdmin, "/c/r/:repo=lg/members", "href=\"/r/fl2\"")
            .form("op=add name=fl2 at=last expect=lm"),
        ch(RepoAdmin, "/c/r/:repo=lm/leave", "Left lg").form("group=lg expect=lm,fl2"),
        ch(ServerAdmin, "/c/r/:repo=px/trust", "trust-part").form("trust=on"),
        // The server settings the Server tabs add, a rotation started
        // and ended now, by server admins; the setup list hidden, the
        // first admin's password file deleted, by them; a token made
        // from an empty repository's steps and a proxy's package
        // fetched now, by writers.
        ch(ServerAdmin, "/c/server/allow", "<code>mirror.lan</code>")
            .form("op=add item=mirror.lan"),
        ch(ServerAdmin, "/c/server/proxy", "Through a proxy").form("egress_proxy="),
        ch(ServerAdmin, "/c/server/disk", "Checking files")
            .form("disk_warn_percent=0 disk_refuse_percent=0 scrub_days=30 quota_default_mib=0"),
        ch(ServerAdmin, "/c/server/cache", "Read cache").form("op=remove item=none"),
        ch(ServerAdmin, "/c/server/requests", "value=\"300\"").form("max_requests=300"),
        ch(ServerAdmin, "/c/keys/rotate", "").form("name=k1 to=r1 days=30"),
        ch(ServerAdmin, "/c/keys/:name=k1/rotate/end", ""),
        ch(ServerAdmin, "/c/checklist/hide", ""),
        ch(
            ServerAdmin,
            "/c/checklist/admin-file/delete",
            "Finish setting up",
        )
        .form("at=health"),
        ch(Write, "/c/r/:repo=fl/start-token", "Shown once."),
        ch(Write, "/c/r/:repo=px/fetch", "Not fetched").form("name=hello"),
        ch(Anyone, "/logout", ""),
    ];
    // The table has every change the router takes (the login form has a
    // CSRF cookie of its own and no session: console_login_pages_and_csrf
    // sends it; lane a (P10b): the second step's forms take a session
    // not signed in yet, its CSRF token in a field: twostep.rs sends
    // them).
    let src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../server/src/console/mod.rs"),
    )
    .unwrap();
    let router = src.split("pub fn router()").nth(1).unwrap();
    let router = router.split("\n}\n").next().unwrap();
    let mut posts: Vec<&str> = router
        .split(".route(")
        .skip(1)
        .filter(|r| r.contains("post("))
        .filter_map(|r| r.trim_start().strip_prefix('"')?.split('"').next())
        .filter(|p| *p != "/login" && !p.starts_with("/login/"))
        .collect();
    posts.sort();
    posts.dedup();
    let mut table: Vec<&str> = rows.iter().map(|ch| ch.route.as_str()).collect();
    table.sort();
    table.dedup();
    assert_eq!(posts, table, "the console's changes and the table's");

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
        let who = Console::login(&s, user, &format!("{user}-password"));
        for ch in rows.iter().filter(|ch| ch.need > may) {
            let before = state_of(&s);
            let (st, body) = console_send(&who, true, ch, user);
            assert!(refused(st, &body), "{user} {}: {st} {body}", ch.path);
            assert_unchanged(&s, &before, &format!("{user} {}", ch.path));
        }
    }
    for ch in &rows {
        let before = state_of(&s);
        let (st, body) = console_send(&boss, false, ch, "boss");
        let csrf = st == 0 || body.contains("missing or wrong X-CSRF-Token");
        assert!(csrf, "{}: {body}", ch.path);
        assert_unchanged(&s, &before, &format!("{} without the CSRF token", ch.path));
    }
    for ch in &rows {
        let (st, body) = console_send(&boss, true, ch, "boss");
        let done = st < 400
            && !body.contains("X-CSRF-Token")
            && body.contains(ch.ok)
            && (!ch.ok.is_empty() || !refused(st, &body));
        assert!(done, "boss {}: {st} {body}", ch.path);
        jobs_done(&s, admin);
        if ch.route == "/c/password" {
            // A new password ends the session.
            boss = Console::login(&s, "boss", "boss-password-2");
        }
    }
    let r = boss.get("/").send().unwrap();
    assert_eq!(r.status().as_u16(), 303, "logged out");
}

/// The console addresses a page names (links, the parts it loads, its
/// scripts and styles), unescaped, without fragments; whether each is a
/// part (htmx asks for it).
pub(crate) fn page_links(html: &str) -> Vec<(String, bool)> {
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
    s.add_repo("web deb sign=false");
    s.pkgpod("op web dist-set name=noble -y");
    if have("dpkg-deb") {
        let deb = build_deb(s.dir.path(), "hello", "1.0", "all", "gzip", "");
        s.pkgpod(&format!("upload web {} -s dists=noble", deb.display()));
    }
    s.add_repo("fl files");
    s.cli_upload_text(
        "tool.tar.gz",
        "tool",
        "fl -s path=tool/1.0/ -s link=tool/latest",
    );
    s.pkgpod("label set fl stable");
    let nothing = s.url("/nothing/");
    s.add_repo(&format!("mir deb mirror source={nothing} dists=noble"));
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    s.add_repo(&format!("px files proxy upstream={dead}"));
    s.add_repo("py pypi");
    // P9c lane c: a version hidden, an upload held for review (its
    // hook on Server → Hooks), a scan for secrets.
    s.pkgpod("state set fl tool.tar.gz@1.0 hidden --reason old");
    s.add_repo("hd files");
    crate::held::hold_uploads(&s, "hd");
    s.upload_text("hd", "h/1/h.txt", "h one");
    s.pkgpod("repo scan fl --wait");
    // Lane c (P10e): a file with versions, their list linked from Browse.
    s.add_repo("fv files file_history=m/=0");
    for body in ["one", "two"] {
        s.upload_text("fv", "m/a.txt", body);
    }
    s.add_user("reader", &[("*", "read")]);
    let boss = Console::admin(&s, "boss");
    let reader = Console::login(&s, "reader", "reader-password");
    for (who, c) in [("boss", boss), ("reader", reader)] {
        let mut seen = std::collections::HashSet::new();
        let mut todo = vec![("/".to_string(), false, "the start".to_string())];
        let mut bad = Vec::new();
        while let Some((path, part, from)) = todo.pop() {
            // A job's live log never ends; logging out ends the crawl.
            if path.contains("/stream") || path == "/logout" || !seen.insert(path.clone()) {
                continue;
            }
            assert!(seen.len() < 2000, "{who}: no end of pages");
            let mut r = c.get(&path);
            if part {
                r = r.header("hx-request", "true");
            }
            let r = r.send().unwrap();
            let st = r.status().as_u16();
            let h = |k: &str| {
                r.headers()
                    .get(k)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from)
            };
            let (to, ty) = (h("location"), h("content-type"));
            let html = ty.is_some_and(|t| t.starts_with("text/html"));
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
    s.add_repo("b deb sign=false visibility=public");
    let dists = [
        "op",
        "b",
        "dist-set",
        "name=focal jammy",
        "components=rockchip,amlogic",
        "-y",
    ];
    s.cli(&dists).unwrap();
    let ops = Console::admin(&s, "ops");
    let set = "/c/r/b/ops/dist-set";
    // Two dists, only Origin sent (what the console sends when only it
    // was changed): their components stay.
    let plan = ops.send(set, &[("name", "focal jammy"), ("origin", "Boards")]);
    let both = "dist focal: origin - -&#62; Boards; dist jammy: origin - -&#62; Boards";
    assert!(plan.contains(both), "{plan}");
    ops.send(&format!("/c/plans/{}/apply", plan_of(&plan)), &[]);
    let rel = get(&s.url("/b/dists/jammy/Release"), None).1;
    let kept = rel.contains("Components: rockchip amlogic\n") && rel.contains("Origin: Boards\n");
    assert!(kept, "{rel}");
    // A box sent unticked is false; one not sent stays.
    let plan = ops.send(set, &[("name", "focal"), ("not_automatic", "true")]);
    ops.send(&format!("/c/plans/{}/apply", plan_of(&plan)), &[]);
    let plan = ops.send(set, &[("name", "focal"), ("label", "L")]);
    assert!(!plan.contains("not_automatic"), "{plan}");
    let plan = ops.send(set, &[("name", "focal"), ("not_automatic", "false")]);
    assert!(plan.contains("not_automatic true -&#62; false"), "{plan}");
}

/// The Server page in sections; every repository's jobs, filtered; the
/// server's recent log, for server admins only.
#[test]
fn server_sections_jobs_and_logs() {
    let s = Server::start();
    s.add_repo("mir deb mirror source=http://127.0.0.1:9/ dists=<b>x</b>");
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let ops = Console::admin(&s, "ops");
    let page = |p: &str| {
        let r = ops.get(p).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (p, has) in [
        ("/admin/server", "Every check"),
        ("/admin/server/status", "hx-trigger=\"every 15s\""),
        ("/admin/server/audit", "Audit log"),
        ("/admin/server/serving", "Serving listeners"),
        ("/admin/server/storage", "<h2 class=\"sec\">Upkeep</h2>"),
        ("/admin/server/keys", "Signing keys"),
        ("/admin/server/publishing", "Trusted publishing"),
        ("/admin/server/jobs", "Keep ended jobs"),
        ("/admin/server/logs", "journalctl"),
    ] {
        let (st, body) = page(p);
        assert!(st == 200 && body.contains(has), "{p}: {st} {body}");
    }
    let overview = ops.text("/admin/server");
    let failed = r#"<span class="d">0 running, 1 failed in the last day</span><a class="btn small" href="/admin/server/jobs?state=failed">Jobs</a>"#;
    let bad = r#"<li><span class="state bad">Syncs and imports</span>"#;
    assert!(
        overview.contains(failed) && overview.contains(bad),
        "{overview}"
    );
    let storage = ops.text("/admin/server/storage");
    let ok = !storage.contains("Trusted publishing");
    assert!(ok, "one section: {storage}");
    assert_eq!(page("/admin/server/nothing").0, 404);
    // Jobs: filtered in the query.
    let failed = ops.text("/admin/server/jobs?state=failed");
    let listed =
        failed.contains(r#"<a href="/jobs/1">1</a>"#) && failed.contains(r#"href="/r/mir""#);
    assert!(listed, "{failed}");
    let ok = ops.text("/admin/server/jobs?state=ok&repo=mir");
    assert!(ok.contains("No job like that"), "{ok}");
    let v = s.json(&["job", "list", "--state", "failed"]);
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    let v = s.json(&["job", "list", "--kind", "import"]);
    assert!(v.as_array().unwrap().is_empty(), "{v}");
    // The log: the failed sync, its outside text shown as text.
    let logs = ops.text("/admin/server/logs?level=warn");
    assert!(logs.contains("sync of mir failed"), "{logs}");
    let escaped = logs.contains("&#60;b&#62;x&#60;/b&#62;") && !logs.contains("<b>x</b>");
    assert!(escaped, "{logs}");
    let errors = ops.text("/admin/server/logs?level=error");
    assert!(!errors.contains("sync of mir failed"), "{errors}");
    let l = s.pkgpod("job log --level warn --grep mir");
    let ok = l.contains("WARN") && l.contains("sync of mir failed");
    assert!(ok, "{l}");
    let v = s.json(&["job", "log", "-n", "1"]);
    assert_eq!(v["entries"].as_array().unwrap().len(), 1, "{v}");
    // Not for others.
    s.add_user("dev", &[]);
    for p in ["/api/v1/logs", "/api/v1/jobs"] {
        let url = format!("{}{p}", s.api);
        assert_eq!(get(&url, None).0, 401, "{p}");
        assert_eq!(get(&url, Some(("dev", "dev-password"))).0, 403, "{p}");
    }
    let dev = Console::login(&s, "dev", "dev-password");
    for p in "/admin/server/logs /admin/server/jobs /admin/server/storage".split(' ') {
        assert_eq!(dev.get(p).send().unwrap().status().as_u16(), 403, "{p}");
    }
}

#[test]
fn console_login_pages_and_csrf() {
    let s = Server::start();
    s.add_repo("web deb sign=false");
    s.cli_in(
        &["user", "create", "ann", "--admin", "--password-stdin"],
        "ann-password",
    )
    .unwrap();
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let cookie_of = |r: &reqwest::blocking::Response, name: &str| {
        let mut set = r.headers().get_all("set-cookie").iter();
        set.find_map(|v| {
            let v = v.to_str().ok()?.strip_prefix(&format!("{name}="))?;
            Some(v.split(';').next().unwrap().to_string())
        })
    };
    let login = |lc: &str, user: &str, password: &str| {
        let r = c.post(format!("{}/login", s.api));
        let r = r.header("cookie", format!("pkgpod_login={lc}"));
        let form = [("user", user), ("password", password), ("csrf", lc)];
        r.form(&form).send().unwrap()
    };
    // Not logged in: to the login page.
    let r = c.get(format!("{}/", s.api)).send().unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = cookie_of(&r, "pkgpod_login").unwrap();
    // Where the first admin's password is: said until the first login.
    let form = r.text().unwrap();
    assert!(form.contains("first-login"), "{form}");
    let r = login(&lc, "ann", "ann-password");
    assert_eq!(r.status().as_u16(), 303);
    cookie_of(&r, "pkgpod_session").expect("session cookie");
    let form = c.get(format!("{}/login", s.api)).send().unwrap();
    let form = form.text().unwrap();
    let told = form.contains("first-login");
    let kept = s.dir.path().join("data/admin-password").exists();
    assert!(!told && kept, "{form}");
    let ann = Console::login(&s, "ann", "ann-password");
    let page = |p: &str| {
        let r = ann.get(p).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, home) = page("/repos");
    assert_eq!(st, 200);
    assert!(home.contains("href=\"/r/web\""), "{home}");
    let pages = "/ /r/web /r/web/tree?path= /r/web/versions /r/web/settings /r/web/access \
                 /r/web/packages /r/web/use /r/web/actions /r/web?tab=versions /search \
                 /account /people /activity /admin/server /new";
    for p in pages.split_whitespace() {
        let (st, body) = page(p);
        assert_eq!(st, 200, "{p}: {body}");
    }
    // A change needs the CSRF token.
    let set = "/c/r/web/ops/dist-set";
    let dist = [("name", "noble"), ("components", "main")];
    let r = c.post(format!("{}{set}", s.api));
    let r = r.header("cookie", format!("pkgpod_session={}", ann.sid));
    let refused = r.form(&dist).send().unwrap().text().unwrap();
    assert!(refused.contains("X-CSRF-Token"), "{refused}");
    let preview = ann.send(set, &dist);
    let made = preview.contains("Preview") && preview.contains("dists/noble/_dist");
    assert!(made, "{preview}");
    let r = ann.send(&format!("/c/plans/{}/apply", plan_of(&preview)), &[]);
    assert!(r.contains("Applied") && r.contains("version 2"), "{r}");
    // How to install names the dist just made.
    let usage = ann.text("/r/web/use");
    assert!(usage.contains(" noble main"), "{usage}");
    // The forms offer the dists there are, and picking one to change
    // fills in its settings.
    let actions = ann.text("/r/web/actions");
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
    let v: serde_json::Value = r.json().unwrap();
    assert_eq!(
        (&v["error"], &v["code"]),
        (&json!("not found"), &json!("not_found"))
    );
    let me = ann.text("/people/rights?subject=user:ann");
    let offered = me.contains("/c/users/ann/delete");
    assert!(me.contains("href=\"/account\"") && !offered, "{me}");
    let shell = ann.text("/r/web?tab=use");
    let ok = shell.contains("id=\"tab\" hx-get=\"/r/web/use\"");
    assert!(ok, "{shell}");
    // Every choice of the new-repository form makes a repository whose
    // page, usage and actions open.
    let src = s.url("/web/");
    let dists = "noble\nfocal jammy: rockchip, amlogic\nresolute: internal-realtek";
    let mut choices = vec![
        ("deb", "hosted", vec![("dists", dists), ("sign", "false")]),
        (
            "deb",
            "mirror",
            vec![("source", src.as_str()), ("dists", "noble")],
        ),
        ("files", "mirror", vec![("source", src.as_str())]),
    ];
    let hosted = "files oci pypi npm cargo go apk rpm helm maven gems arch nuget composer conda \
                  cran pub ipk terraform galaxy conan swift";
    choices.extend(hosted.split_whitespace().map(|f| (f, "hosted", vec![])));
    for (format, kind, extra) in choices {
        let short = if kind == "mirror" { "m" } else { "" };
        let name = format!("c-{format}{short}");
        let mut form = vec![("format", format), ("kind", kind), ("name", &name)];
        form.extend_from_slice(&extra);
        let r = ann.post("/c/repos").form(&form).send().unwrap();
        let to = r
            .headers()
            .get("hx-redirect")
            .map(|h| h.to_str().unwrap().to_string());
        let body = r.text().unwrap();
        assert_eq!(to, Some(format!("/r/{name}")), "{format} {kind}: {body}");
        for p in ["", "/use", "/actions"] {
            let (st, body) = page(&format!("/r/{name}{p}"));
            assert_eq!(st, 200, "/r/{name}{p}: {body}");
        }
    }
    let usage = ann.text("/r/c-deb/use?dist=noble");
    assert!(usage.contains(" noble main"), "{usage}");
    // The dists made with it, in one version.
    let v = s.json(&["versions", "c-deb"]);
    assert_eq!(
        v[0]["summary"],
        "dist noble added (main); dist focal added (rockchip, amlogic); dist jammy added (rockchip, amlogic); dist resolute added (internal-realtek)",
        "{v}"
    );
    let usage = ann.text("/r/c-deb/use?dist=resolute");
    assert!(usage.contains(" resolute internal-realtek"), "{usage}");
    // Bad dists make no repository; an http mirror without dists is
    // refused when made.
    for (kind, name, more, says) in [
        (
            "hosted",
            "baddists",
            ("dists", "noble\nnoble: main"),
            "named twice",
        ),
        (
            "mirror",
            "nodists",
            ("source", src.as_str()),
            "needs the dists to mirror",
        ),
    ] {
        let form = [("format", "deb"), ("kind", kind), ("name", name), more];
        let r = ann.send("/c/repos", &form);
        assert!(r.contains(says), "{name}: {r}");
        assert!(s.cli(&["repo", "show", name]).is_err(), "{name}");
    }
    // Without a signing key, signed formats say so when made, as their
    // first upload would fail.
    let new = ann.text("/new");
    for says in ["apt checks", "dnf checks", "pacman checks"] {
        assert!(new.contains(says), "{says}");
    }
    // The list is the list; making one is a page of its own.
    let list = ann.text("/repos");
    let ok = list.contains(r#"href="/new""#) && !list.contains("apt checks");
    assert!(ok, "{list}");
    let rpm = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../formats/rpm/tests/fixtures/hello-rpm-1.0-1.noarch.rpm"),
    )
    .unwrap();
    // (sign is on unless said otherwise; the form above sent no box.)
    s.add_repo("k-rpm rpm");
    let r = c
        .put(s.url("/k-rpm/upload"))
        .basic_auth("ann", Some("ann-password"));
    let r = r.body(rpm).send().unwrap();
    let st = r.status().as_u16();
    let body = r.text().unwrap();
    assert!(st >= 400 && body.contains("signing key"), "{st} {body}");
    // Tokens are not for the console.
    let tok = s.add_token("x --write");
    let r = login(&lc, "admin", &tok);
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
    let ui = Console::admin(&s, "ui");
    s.add_repo("fl files");
    let tok = s.add_token("w --repos fl --write");
    let files = [
        ("docs/README.md", "docs"),
        ("notes/README.md", "notes"),
        ("a%23b.txt", "hash"),
        ("50%25.txt", "percent"),
        ("with%20space.txt", "space"),
    ];
    for (path, body) in files {
        let st = put_as(&s.url(&format!("/fl/{path}")), Some(("token", &tok)), body).0;
        assert_eq!(st, 201, "{path}");
    }
    let all = ui.text("/r/fl/packages");
    assert!(
        !all.contains("<th>Version</th>")
            && !all.contains("pkg-sum")
            && all.matches("<tbody").count() == 1
            && all.contains("<table class=\"table r-list sortable\">"),
        "{all}"
    );
    assert!(all.contains("id=\"pkg-q\""), "{all}");
    // Search results sort too.
    let found = ui.text("/search/rows?q=README");
    let sorted = found.matches("<tbody").count() == 1 && found.matches("README.md").count() >= 2;
    assert!(sorted, "{found}");
    // Copy address: each name encoded, and the address reaches the file.
    let tree = ui.text("/r/fl/tree?path=");
    for (name, body) in &files[2..] {
        let url = s.url(&format!("/fl/{name}"));
        let copy = format!("<span class=\"copy-src\" hidden>{url}</span>");
        assert!(tree.contains(&copy), "{name}: {tree}");
        assert_eq!(
            get(&url, Some(("token", &tok))),
            (200, body.to_string()),
            "{url}"
        );
    }
    // The other filter boxes: a proxy's cache, a mirror's packages.
    s.add_repo(&format!("fp files proxy upstream={}", s.url("/fl/")));
    assert!(ui.text("/r/fp/cache").contains("id=\"cache-q\""));
    s.add_repo("dm deb mirror source=http://127.0.0.1:9/ dists=stable");
    let tree = s
        .dir
        .path()
        .join("data/storages/main/trees/dm/dists/stable");
    std::fs::create_dir_all(tree.join("main/binary-amd64")).unwrap();
    let release = "Suite: stable\nComponents: main\nArchitectures: amd64\n";
    std::fs::write(tree.join("Release"), release).unwrap();
    std::fs::write(
        tree.join("main/binary-amd64/Packages"),
        "Package: hello\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/h/hello_1.0_amd64.deb\nSize: 4\n\n",
    )
    .unwrap();
    let mp = crate::console_repo::listed(&ui, "/r/dm/packages");
    assert!(mp.contains("id=\"mpk-q\"") && mp.contains("hello"), "{mp}");
    // Its page asked for a name (a search's link) opens the tab so
    // filtered.
    let page = ui.text("/r/dm?tab=packages&q=hel%2B&dist=stable");
    let tab = "id=\"tab\" hx-get=\"/r/dm/packages?q=hel%2B&#38;dist=stable\"";
    assert!(page.contains(tab), "{page}");
    let mp = ui.text("/r/dm/packages?q=hel&dist=stable");
    assert!(
        mp.contains("value=\"hel\"") && mp.contains(">hello<"),
        "{mp}"
    );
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
    let ki = Console::admin(&s, "ki");
    s.add_repo("h files visibility=public");
    let tok = s.add_token("w --repos h --write");
    let (st, _) = put_as(&s.url("/h/x.bin"), Some(("token", &tok)), vec![7u8; 3000]);
    assert_eq!(st, 201);
    let up = s.url("/h/");
    s.add_repo(&format!("p files proxy upstream={up} visibility=public"));
    s.add_repo("g files group members=h");
    s.add_repo("m deb mirror source=http://127.0.0.1:9/ dists=stable");
    s.add_repo("rm rpm mirror source=http://127.0.0.1:9/");
    s.add_repo("nh npm");
    s.add_repo("np npm proxy upstream=http://127.0.0.1:9/");
    s.add_repo("ng npm group members=nh,np");
    // Republish only where there are versions; the received files' box
    // only on mirrors.
    for (repo, republish, tree) in [
        ("h", true, false),
        ("p", false, false),
        ("g", false, false),
        ("m", false, true),
    ] {
        let st = ki.text(&format!("/r/{repo}/settings"));
        assert_eq!(st.contains("Republish"), republish, "{repo}: {st}");
        assert_eq!(st.contains("name=\"remove_tree\""), tree, "{repo}: {st}");
    }
    // A kind tag on every kind but hosted; the upstream named alike. A
    // proxy and a group say what they are in a sentence.
    let page = ki.text("/r/p");
    let host = up.trim_start_matches("http://").trim_end_matches("/h/");
    let said = page.contains(&format!("<p class=\"what\">A cache of {host}. "));
    assert!(said, "{page}");
    let page = ki.text("/r/g");
    assert!(
        page.contains("<p class=\"what\">One address for "),
        "{page}"
    );
    let page = ki.text("/r/h");
    let ok = !page.contains("<span class=\"tag\">hosted</span>");
    assert!(ok, "{page}");
    // A mirror's kind beside its format, its upstream in its sentence.
    let page = ki.text("/r/m");
    let ok = page.contains("</span><span class=\"kind\">Mirror</span></h1>")
        && page.contains("A copy of http://127.0.0.1:9/.");
    assert!(ok, "{page}");
    // A mirror has one tree: no served and stored views.
    let mt = s.dir.path().join("data/storages/main/trees/m/pool");
    std::fs::create_dir_all(&mt).unwrap();
    std::fs::write(mt.join("hello_1.0_amd64.deb"), "deb").unwrap();
    let t = ki.text("/r/m/tree?path=pool");
    let one = t.contains("hello_1.0_amd64.deb") && !t.contains("name=\"served\"");
    assert!(one, "{t}");
    // A folder of its tree has no size: not "0 B".
    let t = ki.text("/r/m/tree?path=");
    let folder = t.contains(" pool/</a>") && !t.contains("0 B");
    assert!(folder, "{t}");
    // npm: publishing only where it is published.
    let u = ki.text("/r/nh/use");
    assert!(u.contains("npm publish"), "{u}");
    for repo in ["np", "ng"] {
        let u = ki.text(&format!("/r/{repo}/use"));
        assert!(
            !u.contains("npm publish")
                && u.contains("npm install")
                && !u.contains("only what is published here"),
            "{repo}: {u}"
        );
    }
    // Each proxy's tab of what it keeps, as its page names it.
    let u = ki.text("/r/p/use");
    assert!(u.contains("this proxy&#39;s Files tab"), "{u}");
    let u = ki.text("/r/np/use");
    assert!(u.contains("this proxy&#39;s Packages tab"), "{u}");
    // A files proxy's prefetch example is a file's path.
    let cache = ki.text("/r/p/cache");
    let prefetch = !cache.contains("@v/") && cache.contains("/cache/prefetch");
    assert!(prefetch, "{cache}");
    // It keeps files, not packages: said so on its page and its tab.
    let page = ki.text("/r/p");
    let files = page.contains(">Files</a>") && page.contains("Files are fetched the first time");
    assert!(files && !page.contains("Packages are fetched"), "{page}");
    let words = cache.contains("Only files someone has fetched")
        && cache.contains("placeholder=\"Filter files\"");
    assert!(words && !cache.contains("ackage"), "{cache}");
    // An image proxy cannot prefetch: no box for it.
    s.add_repo("op oci proxy upstream=http://127.0.0.1:9/");
    let cache = ki.text("/r/op/cache");
    let none = cache.contains("id=\"cache-q\"") && !cache.contains("/cache/prefetch");
    assert!(none, "{cache}");
    // Storage use: a proxy's cache counted, a group holds nothing.
    let r = reqwest::blocking::Client::new()
        .get(s.url("/p/x.bin"))
        .send();
    let r = r.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().len(), 3000);
    let usage = usage_counted(&ki, "/admin/usage");
    let row = |name: &str| {
        let mut rows = usage.split("<tr>");
        let row = rows.find(|r| r.contains(&format!("<a href=\"/r/{name}\">")));
        row.unwrap_or_else(|| panic!("{name}: {usage}")).to_string()
    };
    let p = row("p");
    let counted = p.contains("2.9 KiB")
        && p.contains(", proxy cache")
        && p.contains("<td class=\"num hide-s\">1</td><td class=\"hide-s\">main</td>");
    assert!(counted, "{p}");
    let g = row("g");
    assert!(g.contains("group") && !g.contains("0 B"), "{g}");
    assert!(usage.contains("proxies' caches"), "{usage}");
    assert!(!usage.contains("too large to count whole"), "{usage}");
    // A cache of more files than are counted: said to be at least that.
    sql(
        &s,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i <= 100000)
         INSERT INTO cache (repo, path, kind, sha256, size, content_type, etag,
             last_modified, fetched, used, pinned, name, version, seq, gen)
         SELECT (SELECT id FROM repos WHERE name = 'p'), 'many/' || i, 'file',
             randomblob(32), 1, '', '', '', 0, 0, 0, '', '', i, 0 FROM n;",
    );
    // The count kept is shown until counted again.
    let large = "Some mirror trees or proxy caches were too large to count whole";
    let kept = ki.text("/admin/usage");
    assert!(
        kept.contains("Counted at ") && !kept.contains(large),
        "{kept}"
    );
    let usage = usage_counted(&ki, "/admin/usage?again=1");
    assert!(usage.contains(large), "{usage}");
    // Job pages, of jobs as syncs and imports leave them (a sync that
    // found files gone upstream, one waiting for a slot): written here,
    // as a test cannot wait for them.
    sql(
        &s,
        r#"INSERT INTO jobs (repo, kind, state, actor, created, started, finished, summary, report) VALUES
           ((SELECT id FROM repos WHERE name = 'm'), 'sync', 'failed', 'ki', 1, 1, 2, '1 file(s) gone upstream', '{"missing_upstream":["pool/main/h/hello_1.0_amd64.deb"]}'),
           ((SELECT id FROM repos WHERE name = 'rm'), 'sync', 'failed', 'ki', 1, 1, 2, '1 file(s) gone upstream', '{"missing_upstream":["Packages/h/hello-1.0-1.noarch.rpm"]}'),
           ((SELECT id FROM repos WHERE name = 'h'), 'import', 'ok', 'ki', 1, 1, 2, 'imported', NULL),
           ((SELECT id FROM repos WHERE name = 'm'), 'sync', 'queued', 'ki', 3, NULL, NULL, '', NULL);"#,
    );
    for (job, has, hasnt) in [
        (
            "/jobs/1",
            &["gone upstream", "Allow these and sync again"][..],
            "",
        ),
        ("/jobs/2", &["gone upstream"], "Allow these"),
        ("/jobs/3", &["import of <a href=\"/r/h\">"], "sync of"),
        ("/jobs/4", &["job-state run\">queued", "job-stop"], ""),
    ] {
        let page = ki.text(job);
        let shown =
            has.iter().all(|x| page.contains(x)) && (hasnt.is_empty() || !page.contains(hasnt));
        assert!(shown, "{job}: {page}");
    }
    let jobs = ki.text("/r/m/jobs");
    assert!(
        jobs.contains("<span class=\"state run\">Waiting</span>"),
        "{jobs}"
    );
    assert!(ki.text("/r/nh/jobs").contains("No jobs yet."));
}

/// Errors where people look: a page that cannot be shown is a page in
/// the console's frame with its status (JSON is the API's), and a form
/// that fails says so beside it, leaving the tab as it was; readers see
/// what is theirs to see, and messages say what happened.
#[test]
fn console_errors_stay_in_place() {
    let s = Server::start();
    let er = Console::admin(&s, "er");
    let page = |who: &Console, p: &str| {
        let r = who.get(p).send().unwrap();
        let ty = r.headers()["content-type"].to_str().unwrap().to_string();
        (r.status().as_u16(), ty, r.text().unwrap())
    };
    let post = |p: &str, form: &[(&str, &str)]| {
        let r = er.post(p).form(form).send().unwrap();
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
        let (st, ty, body) = page(&er, p);
        assert!(
            st == 404
                && ty.starts_with("text/html")
                && body.contains(says)
                && body.contains("<header class=\"top\">"),
            "{p}: {st} {ty} {body}"
        );
    }
    // A path nothing has gets the console's headers too.
    for (p, ty) in [
        ("/no/such/page", "text/html"),
        ("/api/v9/x", "application/json"),
    ] {
        let r = er.c.get(format!("{}{p}", s.api)).send().unwrap();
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
    s.add_user("rd", &[]);
    let rd = Console::login(&s, "rd", "rd-password");
    for p in ["/admin/server", "/admin/server/jobs", "/new"] {
        let (st, ty, body) = page(&rd, p);
        let framed = ty.starts_with("text/html") && body.contains("<header class=\"top\">");
        assert!(st == 403 && framed, "{p}: {st} {ty} {body}");
    }
    // A label named twice: the second says so beside the form; the
    // first's Versions tab goes in place of the tab.
    s.add_repo("f files");
    s.cli_upload_text("up/a.txt", "a", "f");
    let v = er.text("/r/f/versions");
    let target = "hx-post=\"/c/r/f/labels\" hx-target=\"#ver-result\"";
    assert!(v.contains(target), "{v}");
    let (to, body) = post("/c/r/f/labels", &[("name", "rel")]);
    let ok = to.as_deref() == Some("#tab") && body.contains("<div class=\"vers\">");
    assert!(ok, "{to:?} {body}");
    let (to, body) = post("/c/r/f/labels", &[("name", "rel")]);
    let beside = body.contains("already has a label rel") && !body.contains("<table");
    assert!(to.is_none() && beside, "{to:?} {body}");
    let (to, _) = post("/c/r/f/labels/rel/delete", &[]);
    assert_eq!(to.as_deref(), Some("#tab"));
    // Browse: a version that is not there, said in the card, whose form
    // stays to change it.
    let t = er.text("/r/f/tree?path=&version=99");
    let said = t.contains("no version 99") && t.contains("name=\"version\" value=\"99\"");
    assert!(said, "{t}");
    // Grants: a change draws who can use it again in its place.
    let a = er.text("/r/f/access");
    assert!(a.contains("hx-target=\"#m-give-said\""), "{a}");
    let (to, body) = post(
        "/c/r/f/grants",
        &[("subject", "user:ghost"), ("role", "read")],
    );
    assert!(to.is_none() && body.contains("ghost"), "{to:?} {body}");
    let (to, _) = post("/c/r/f/grants", &[("subject", "user:rd"), ("role", "read")]);
    assert_eq!(to.as_deref(), Some("#s-access"));
    let (to, _) = post("/c/r/f/grants/user%3Ard/delete", &[]);
    assert_eq!(to.as_deref(), Some("#s-access"));
    // How to install: a token made goes in place of the tab.
    let u = er.text("/r/f/use");
    assert!(u.contains("hx-target=\"#use-result\""), "{u}");
    let (to, body) = post("/c/r/f/use-token", &[("days", "30")]);
    let ok = to.as_deref() == Some("#tab") && body.contains("pkgpod_");
    assert!(ok, "{to:?} {body}");
    // A private repository's badge token is its admins'.
    s.add_repo("priv files");
    s.cli_upload_text("up/a.txt", "a", "priv");
    let (_, b) = post("/c/r/priv/badge-token", &[]);
    let bt = b.split("token=").nth(1).unwrap();
    let bt = bt.split(['"', '<', ')', '&']).next().unwrap().to_string();
    assert!(bt.len() > 8, "{b}");
    s.pkgpod("grant set priv user:rd read");
    let rb = rd.text("/r/priv/badges");
    assert!(!rb.contains(&bt) && !rb.contains("token="), "{rb}");
    // A token change that fails is said in the badges card, which stays.
    let b = rd
        .post("/c/r/priv/badge-token")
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
    // A cache change that fails is said in the cache part, which stays.
    s.add_repo(&format!("fp files proxy upstream={}", s.url("/f/")));
    let (_, body) = post("/c/r/fp/cache/bogus", &[("path", "a.txt")]);
    let card = body.contains("<div id=\"cache\">");
    assert!(card && body.contains("no cache action bogus"), "{body}");
    // Read only: the settings are shown, not offered.
    let rs = rd.text("/r/priv/settings");
    let shown = rs.contains("<fieldset class=\"set-ro\" disabled>");
    assert!(shown, "{rs}");
    let rs = er.text("/r/priv/settings");
    assert!(!rs.contains("set-ro\" disabled"), "{rs}");
    // Saved: a new version named only when one was made.
    let (_, saved) = post("/c/r/f/settings", &[("description", "Tools")]);
    let ok = saved.contains("Saved.") && !saved.contains("version");
    assert!(ok, "{saved}");
    s.add_repo("d deb sign=false");
    s.pkgpod("op d dist-set name=noble -y");
    let (_, saved) = post("/c/r/d/settings", &[("valid_days", "7")]);
    let ok = saved.contains("Saved.") && saved.contains("version 3");
    assert!(ok, "{saved}");
    // Search: nothing found is not nothing there.
    let none = er.text("/search/rows?q=zzzz");
    assert!(none.contains("Nothing matches."), "{none}");
    // The new repository's storage is the API's default.
    let other = s.dir.path().join("aaa");
    std::fs::create_dir_all(&other).unwrap();
    s.pkgpod(&format!("storage set aaa {}", other.display()));
    let new = er.text("/new");
    assert!(new.contains("<option selected>main</option>"), "{new}");
    // A password is needed to reset one; what another can do is not
    // a reader's to see, and says so in place.
    let drawer = er.text("/people/rights?subject=user:rd");
    let reset = "name=\"password\" required minlength=\"8\" placeholder=\"new password\"";
    assert!(drawer.contains(reset), "{drawer}");
    let theirs = rd.text("/people/rights?subject=user:er");
    let refused =
        theirs.contains("class=\"error\"") && theirs.contains("no such person, team or token");
    assert!(refused && !theirs.contains("<table"), "{theirs}");
    // A token deleted: its row goes, nothing in its place.
    post("/c/tokens", &[("name", "gone")]);
    let acct = er.text("/account");
    let id = acct.split("/c/tokens/").nth(1).unwrap().split('/').next();
    let (_, body) = post(&format!("/c/tokens/{}/delete", id.unwrap()), &[]);
    assert_eq!(body, "", "token delete");
}

/// The console replaces a signing key, or deletes one that repositories
/// sign with, only when its box is ticked; a refusal names the box.
#[test]
fn console_keys_replaced_or_deleted_when_asked() {
    let s = Server::start();
    let kk = Console::admin(&s, "kk");
    let post = |p: &str, form: &[(&str, &str)]| {
        let r = kk.post(p).form(form).send().unwrap();
        let (refresh, body) = (r.headers().contains_key("hx-refresh"), r.text().unwrap());
        // Lane d (P10b): a key replaced or deleted is asked first, what
        // signs with it named; the same form with its confirm id does it.
        let Some(id) = console_confirm_id(&body) else {
            return (refresh, body);
        };
        assert!(body.contains("loses its secret key for good"), "{body}");
        let mut again = form.to_vec();
        again.push(("confirm_id", &id));
        let r = kk.post(p).form(&again).send().unwrap();
        (r.headers().contains_key("hx-refresh"), r.text().unwrap())
    };
    let fpr = |name: &str| {
        let keys = s.json(&["key", "list"]);
        let key = keys.as_array().unwrap().iter().find(|k| k["name"] == name);
        key.map(|k| k["fingerprint"].as_str().unwrap().to_string())
    };
    let (ok, _) = post(
        "/c/keys/generate",
        &[("name", "main"), ("uid", "A <a@example.invalid>")],
    );
    assert!(ok);
    let first = fpr("main").unwrap();
    let keys = kk.text("/admin/server/keys");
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
    s.add_repo("named deb key=second");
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
        s.add_repo(&format!("{r} files"));
    }
    s.add_repo("g files group members=mine");
    s.add_user("u", &[("seen", "read"), ("g", "write"), ("mine", "admin")]);
    let c = reqwest::blocking::Client::new();
    let patch = |repo: &str| {
        let r = c.patch(format!("{}/api/v1/repos/{repo}", s.api));
        let r = r.basic_auth("u", Some("u-password"));
        let r = r
            .json(&json!({"settings": {"description": "changed"}}))
            .send()
            .unwrap();
        let st = r.status().as_u16();
        let v: Value = r.json().unwrap();
        (st, v["error"].as_str().unwrap_or_default().to_string())
    };
    let u = Console::login(&s, "u", "u-password");
    let save = |repo: &str| {
        u.send(
            &format!("/c/r/{repo}/settings"),
            &[("description", "changed")],
        )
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
    s.add_repo("fr files visibility=public");
    // A files repository's by-hash is a path like another.
    for path in ["d/", "by-hash/SHA256/"] {
        s.cli_upload_text("a.txt", "one", &format!("fr -s path={path}"));
    }
    let versions = s.json(&["versions", "fr"]);
    let seq = versions
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["seq"].as_i64())
        .max();
    let seq = seq.unwrap();
    let pk = Console::admin(&s, "pk");
    let get = |q: &str, inm: Option<&str>| {
        let mut r = pk.get(&format!("/r/fr/file?{q}"));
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
        let got = (r.status, r.body.as_str(), r.cache.as_str());
        assert_eq!(got, (200, "one", "private, no-cache"), "{q}");
        let n = get(&q, Some(&r.etag));
        assert_eq!(
            (n.status, n.cache.as_str()),
            (304, "private, no-cache"),
            "{q}"
        );
    }
}

/// An unsigned rpm repository `r` with each (fixture, group) of `files`
/// uploaded; the fixtures' directory.
fn rpm_repo(s: &Server, files: &[(&str, &str)]) -> PathBuf {
    s.add_repo("r rpm sign=false");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    for (f, g) in files {
        s.pkgpod(&format!(
            "upload r {} -s group={g}",
            fixtures.join(f).display()
        ));
    }
    fixtures
}

#[test]
fn console_how_to_use_places_names_and_a_token() {
    let s = Server::start();
    let us = Console::admin(&s, "use");
    // An rpm repository's groups to choose, the packages named.
    rpm_repo(
        &s,
        &[
            ("hello-rpm-1.0-1.noarch.rpm", "el9"),
            ("tool-rpm-0.1-1.x86_64.rpm", "fc43"),
        ],
    );
    let use_page = us.text("/r/r/use?dist=fc43");
    assert!(
        use_page.contains("For the group")
            && use_page.contains("/r/fc43/\nenabled=1")
            && use_page.contains("dnf install hello-rpm"),
        "{use_page}"
    );
    assert!(us.text("/r/r/use").contains("/r/el9/\nenabled=1"));
    // A token made for the commands: in them, for this repository only.
    s.add_repo("d deb sign=false");
    s.cli(&["op", "d", "dist-set", "name=jammy noble", "-y"])
        .unwrap();
    let r = us.send("/c/r/d/use-token", &[("place", "noble"), ("days", "30")]);
    let made = r.contains("shown only now") && r.contains(" noble main");
    assert!(made && !r.contains("&lt;token&gt;"), "{r}");
    let token = r.split("-u token:").nth(1).unwrap();
    let token = token.split([' ', '&', '\'']).next().unwrap();
    let auth = Some(("token", token));
    assert_eq!(get(&s.url("/d/dists/noble/Release"), auth).0, 200);
    assert_eq!(get(&s.url("/r/el9/repodata/repomd.xml"), auth).0, 404);
    let tokens = s.pkgpod("token list --all");
    assert!(tokens.contains("d read ("), "{tokens}");
}

#[test]
fn console_packages_filter_download_details_bulk() {
    let s = Server::start();
    let pk = Console::admin(&s, "pk");
    let fixtures = rpm_repo(
        &s,
        &[
            ("hello-rpm-1.0-1.noarch.rpm", "el9"),
            ("hello-rpm-1.1-1.noarch.rpm", "el9"),
            ("tool-rpm-0.1-1.x86_64.rpm", "fc43"),
        ],
    );
    // Filtered by its release, before the rows are cut.
    let fc = pk.text("/r/r/packages?dist=fc43");
    let ok = fc.contains("tool-rpm") && !fc.contains(">hello-rpm<");
    assert!(ok, "{fc}");
    // Each file a row of its own, to pick, with its release and arch.
    let all = pk.text("/r/r/packages");
    assert!(
        all.contains("<option>fc43</option>") && all.contains("<option>el9</option>"),
        "{all}"
    );
    assert!(
        all.contains(r#"aria-label="Select hello-rpm 1.0-1""#)
            && all.contains(r#"aria-label="Select hello-rpm 1.1-1""#)
            && all.contains(r#"aria-label="Select tool-rpm 0.1-1""#)
            && all
                .contains("<td class=\"nowrap\">fc43</td><td class=\"hide-s nowrap\">x86_64</td>"),
        "{all}"
    );
    // Downloaded through the console, as an attachment.
    let r = pk
        .get("/r/r/file?path=el9%2Fhello-rpm-1.0-1.noarch.rpm")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let cd = r.headers()["content-disposition"].to_str().unwrap();
    assert!(cd.starts_with("attachment;"), "{cd}");
    let rpm = std::fs::read(fixtures.join("hello-rpm-1.0-1.noarch.rpm")).unwrap();
    assert_eq!(r.bytes().unwrap(), rpm);
    let r = pk.get("/r/r/file?path=el9%2Fnothing.rpm").send().unwrap();
    assert_eq!(r.status().as_u16(), 404);
    // The console's own downloads are not counted; the package list and
    // the overview show what clients fetched.
    assert!(all.contains(">Downloads, 30 days</th>"), "{all}");
    let auth = Some(("pk", "pk-password"));
    assert_eq!(
        get(&s.url("/r/el9/Packages/hello-rpm-1.0-1.noarch.rpm"), auth).0,
        200
    );
    assert_eq!(s.json(&["downloads", "r"])["total"], 1);
    let head = pk.text("/r/r");
    assert!(head.contains(", 1 download in 30 days"), "{head}");
    // Badges: a private repository's after a token is made.
    let b = pk.text("/r/r/badges");
    let ok = b.contains("Make a badge token") && !b.contains(".svg");
    assert!(ok, "{b}");
    let b = pk.send("/c/r/r/badge-token", &[]);
    let svg = "/.well-known/pkgpod/badges/r/version.svg?package=hello-rpm&#38;token=";
    assert!(b.contains(svg) && b.contains("New token"), "{b}");
    // A note, shown by the page when the images do not load, names the
    // address they come from.
    let note = b.contains("badge-broken\" hidden") && b.contains("did not load from <code>http://");
    assert!(note, "{b}");
    // The images come from the repository's address, another origin than
    // the console's: its pages let them load.
    let r = pk.get("/r/r").send().unwrap();
    let csp = r.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("img-src 'self' data: https: http:"), "{csp}");
    assert!(csp.contains("script-src 'self';"), "{csp}");
    // Its page: when each file came, its digest; the list links it.
    assert!(all.contains("href=\"/r/r/p/hello-rpm\""), "{all}");
    let d = pk.text("/r/r/p/hello-rpm?v=1.0-1");
    let details = d.contains(">hello-rpm 1.0-1 ▾</button>")
        && d.contains("<th>Added</th>")
        && d.contains(">v2</a>, ")
        && d.contains("<dt>SHA-256</dt>");
    assert!(details, "{d}");
    // Browse as served: each file's address to copy.
    let b = pk.text("/r/r/tree?path=el9/Packages");
    let copy = b.contains("/r/el9/Packages/hello-rpm-1.1-1.noarch.rpm");
    assert!(b.contains(">Copy address</button>") && copy, "{b}");
    // The list can be searched; uploads take dropped files.
    let home = pk.text("/repos");
    let search = home.contains("id=\"repo-q\"") && home.contains("data-format=\"rpm\"");
    assert!(search, "{home}");
    assert!(
        pk.text("/r/r/actions")
            .contains("class=\"field wide dropzone\"")
    );
    // Several rows removed in one plan.
    let plan = pk.send(
        "/c/r/r/remove",
        &[
            ("path", "el9/hello-rpm-1.0-1.noarch.rpm"),
            ("path", "fc43/tool-rpm-0.1-1.x86_64.rpm"),
        ],
    );
    assert!(
        plan.contains("- el9/hello-rpm-1.0-1.noarch.rpm")
            && plan.contains("- fc43/tool-rpm-0.1-1.x86_64.rpm"),
        "{plan}"
    );
}

#[test]
fn console_versions_labels_and_activity() {
    let s = Server::start();
    let ver = Console::admin(&s, "ver");
    s.add_repo("f files");
    s.cli_upload_text("a.txt", "a", "f");
    s.pkgpod("label set f first");
    // Versions to tick and compare; the current one in detail, to label
    // and with its labels' addresses.
    let v = ver.text("/r/f/versions");
    assert!(
        v.contains("class=\"ver-pick\" value=\"2\"")
            && v.contains("id=\"label-version\" name=\"version\" size=\"6\" value=\"2\"")
            && v.contains("/f/@first/</span>"),
        "{v}"
    );
    let d = ver.text("/r/f/diff?from=1&to=2");
    assert!(d.contains("a.txt"), "{d}");
    // A files repository's changes are its paths, under folders named
    // like versions too: not a package app.bin of versions 2d11768 and
    // 03f42ef.
    upload_text(&s, "f", "builds/2d11768/app.bin", "one");
    upload_text(&s, "f", "builds/03f42ef/app.bin", "two");
    let d = ver.text("/r/f/diff?from=2&to=4");
    let paths = d.contains("+ builds/2d11768/app.bin") && d.contains("+ builds/03f42ef/app.bin");
    assert!(paths && !d.contains("<b>app.bin</b>"), "{d}");
    // What was done to it, for those who may change it.
    let a = ver.text("/r/f/activity");
    assert!(a.contains("upload") && a.contains("label"), "{a}");
    let shell = ver.text("/r/f");
    assert!(
        shell.contains("href=\"/r/f?tab=activity\">Activity for f →</a>"),
        "{shell}"
    );
    let page = ver.text("/r/f?tab=activity");
    assert!(
        page.contains("id=\"tab\" hx-get=\"/r/f/activity\""),
        "{page}"
    );
}

#[test]
fn console_copy_access_usage_and_glance() {
    let s = Server::start();
    let adm = Console::admin(&s, "adm");
    s.add_repo("bsp deb sign=false origin=Boards urls=http://bsp.example.invalid/");
    let dists = [
        "op",
        "bsp",
        "dist-set",
        "name=focal jammy",
        "components=rockchip,amlogic",
        "-y",
    ];
    s.cli(&dists).unwrap();
    // Like it: settings and dists, not its address.
    let r = adm
        .post("/c/r/bsp/copy")
        .form(&[("name", "bsp2")])
        .send()
        .unwrap();
    let to = r
        .headers()
        .get("hx-redirect")
        .map(|h| h.to_str().unwrap().to_string());
    assert_eq!(to.as_deref(), Some("/r/bsp2"), "{}", r.text().unwrap());
    let info = s.json(&["repo", "show", "bsp2"]);
    assert_eq!(info["settings"]["origin"], "Boards", "{info}");
    assert_eq!(info["settings"]["urls"], json!([]), "{info}");
    let v = s.json(&["versions", "bsp2"]);
    let summary = v[0]["summary"].as_str().unwrap();
    let ok = summary.contains("dist jammy added (rockchip, amlogic)");
    assert!(ok, "{v}");
    // Who has access, as enforced: a team's grant.
    s.add_user("dev", &[]);
    s.pkgpod("team create boards");
    s.pkgpod("team add boards dev");
    s.pkgpod("grant set bsp team:boards write");
    let st = adm.text("/r/bsp/access");
    assert!(
        st.contains("<td>dev</td><td><span class=\"tag\">write</span></td><td class=\"muted wrap\">write here, team boards</td>"),
        "{st}"
    );
    let people = adm.text("/people");
    let row = "<td>Person, in boards</td><td>Password</td><td>Upload to bsp</td>";
    assert!(people.contains(row), "{people}");
    let drawer = adm.text("/people/rights?subject=user:dev");
    let row = "<td><a href=\"/r/bsp\">bsp</a></td><td>Upload</td><td class=\"kind\">given to team boards here</td>";
    assert!(drawer.contains(row), "{drawer}");
    // The server at a glance; storage counted when asked.
    let server = adm.text("/admin/server");
    assert!(
        server.contains("Listeners")
            && server.contains("Free in storage main")
            && server.contains("Last garbage collection"),
        "{server}"
    );
    let usage = usage_counted(&adm, "/admin/usage");
    assert!(
        usage.contains("<a href=\"/r/bsp2\">bsp2</a>")
            && usage.contains("saved by keeping each file once"),
        "{usage}"
    );
}

/// The home page at `/` (and `/repos`), for a server admin and for a
/// user who reads only some repositories: each sees what is theirs to
/// see, its kinds and formats to filter by, a sentence of each one's
/// state, and above them what needs them (a mirror's failed sync, a
/// token about to end); every page's bell counts it.
#[test]
fn console_home_for_an_admin_and_a_user() {
    let s = Server::start();
    s.add_repo("web files");
    s.cli_upload_text("hello.txt", "hello", "web");
    for m in ["mir", "hid"] {
        s.add_repo(&format!(
            "{m} deb mirror source=http://127.0.0.1:9/ dists=stable"
        ));
        assert!(s.cli(&["sync", m, "--wait"]).is_err(), "{m}");
    }
    s.add_user("ann", &[("web", "read"), ("mir", "read")]);
    let boss = Console::admin(&s, "boss");
    let ann = Console::login(&s, "ann", "ann-password");
    let made = ann.send("/c/tokens", &[("name", "laptop"), ("expires_days", "3")]);
    assert!(made.contains("Token made"), "{made}");
    let page = |c: &Console, p: &str| {
        let r = c.get(p).send().unwrap();
        let st = r.status().as_u16();
        let body = r.text().unwrap();
        assert_eq!(st, 200, "{p}: {body}");
        body
    };
    // A server admin: every repository, both failed syncs.
    let home = page(&boss, "/");
    for want in [
        "<a href=\"/\" aria-current=\"page\">Repositories</a>",
        "<h1>Repositories</h1>",
        "id=\"attention\"",
        "<b>mir</b> sync failed",
        "<b>hid</b> sync failed",
        // Lane b (P10c): the server admins with a password alone.
        "<b>admin and boss</b> are server admins who sign in with a password alone",
        "<a class=\"bell\" href=\"/#attention\"",
        "<span>3</span></a>",
        "<a class=\"btn primary\" href=\"/new\">New repository</a>",
        "action=\"/search\"",
        "data-kind=\"\" aria-pressed=\"true\">All<small>3</small>",
        "data-kind=\"hosted\" aria-pressed=\"false\">Hosted<small>1</small>",
        "data-kind=\"mirror\" aria-pressed=\"false\">Mirrors<small>2</small>",
        "id=\"repo-format\"",
        "<option value=\"deb\">",
        "data-sync=\"hid\"",
        "<span class=\"state bad\">Sync failed ",
        ">See why</a>",
        "<span class=\"state ok\">Updated ",
        "<td class=\"num hide-s\" data-contents>1 file</td>",
        "class=\"copyx\" data-copy=\"",
        "<a href=\"/mirrors\">Mirror status</a>",
    ] {
        assert!(home.contains(want), "{want}: {home}");
    }
    // The same list at /repos.
    let list = page(&boss, "/repos");
    assert!(list.contains("data-sync=\"hid\""), "{list}");
    // Any page's bell counts what needs the viewer; the list is home's.
    let search = page(&boss, "/search");
    let told = search.contains("<a class=\"bell\" href=\"/#attention\"")
        && search.contains("<span>3</span></a>")
        && !search.contains("id=\"attention\"");
    assert!(told, "{search}");
    // A plain user: the repositories it reads, its own token; nothing of
    // the server's, nor of a mirror it does not read.
    let home = page(&ann, "/");
    for want in [
        "<b>mir</b> sync failed",
        "<b>laptop</b> your token ends in 3 days",
        "href=\"/r/web\"",
        "href=\"/r/mir\"",
        "data-kind=\"mirror\" aria-pressed=\"false\">Mirrors<small>1</small>",
        "<a href=\"/activity\">Activity</a>",
        "<a href=\"/people\">My teams</a>",
        // Its upstream is not the reader's to see.
        "<span class=\"sub\">Mirror, synced when asked</span>",
    ] {
        assert!(home.contains(want), "{want}: {home}");
    }
    let list = page(&ann, "/repos");
    let account = page(&ann, "/account");
    assert!(account.contains("<span>2</span></a>"), "{account}");
    assert!(account.contains("id=\"tokens\""), "{account}");
    for (p, body) in [("/", &home), ("/repos", &list), ("/account", &account)] {
        for not in [
            "<b>hid</b>",
            "/r/hid",
            "data-sync=\"hid\"",
            "/admin/",
            "href=\"/new",
            "127.0.0.1:9/",
        ] {
            assert!(!body.contains(not), "{p}: {not}: {body}");
        }
    }
}

/// The console's frame and stylesheet: a dark theme (the system's, or
/// as chosen), the top bar's menu a row that scrolls below 820px, and
/// pages that fit a phone; no page loads a script or a style from
/// another origin, nor has one inline (the CSP would refuse it).
#[test]
fn console_frame_dark_phone_and_one_origin() {
    let s = Server::start();
    s.add_repo("web files");
    s.cli_upload_text("hello.txt", "hello", "web");
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    let linked = |attr: &str| {
        let at = home
            .split(attr)
            .nth(1)
            .unwrap_or_else(|| panic!("{attr}: {home}"));
        at.split('"').next().unwrap().to_string()
    };
    let (css, js) = (
        linked("<link rel=\"stylesheet\" href=\""),
        linked("</script>\n<script src=\""),
    );
    let fetch = |p: &str| {
        let r = boss.get(p).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
        r.text().unwrap()
    };
    let style = fetch(&css);
    for want in [
        "@media (prefers-color-scheme: dark)",
        ":root:not([data-theme=\"light\"])",
        ":root[data-theme=\"dark\"]",
        "@media (max-width: 820px)",
        ".top .nav { order: 3; width: 100%; overflow-x: auto; }",
        "@media (max-width: 600px)",
        "@media (max-width: 640px)",
        "/* == legacy: pages not yet migrated ==",
        "/* == lane r: hosted, mirror, package == */",
        "/* == C3: settings == */",
    ] {
        assert!(style.contains(want), "{want} not in the stylesheet");
    }
    for not in [".app.nav-open", ".menu-btn", ".side "] {
        assert!(!style.contains(not), "{not} in the stylesheet");
    }
    for not in ["@import", "url(", "//"] {
        let found = style
            .lines()
            .find(|l| l.contains(not) && !l.trim_start().starts_with("/*"));
        assert!(found.is_none(), "{not}: {found:?}");
    }
    let script = fetch(&js);
    for want in [
        "data-drawer",
        "data-modal",
        "data-pop",
        "pkgpod-toast",
        "button.copyx",
        "// == lane a",
    ] {
        assert!(script.contains(want), "{want} not in the script");
    }
    assert!(!script.contains("nav-open") && !script.contains("://"));
    let anon = reqwest::blocking::Client::new();
    let login = anon.get(format!("{}/login", s.api)).send().unwrap();
    let login = (login.headers().clone(), login.text().unwrap());
    let mut pages = vec![("/login".to_string(), login)];
    for p in [
        "/",
        "/repos",
        "/search",
        "/schedules",
        "/account",
        "/new",
        "/r/web",
        "/r/web/p/hello.txt",
        "/admin/server",
        "/admin/server/audit",
        "/admin/server/jobs",
    ] {
        let r = boss.get(p).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
        pages.push((p.to_string(), (r.headers().clone(), r.text().unwrap())));
    }
    for (p, (h, html)) in &pages {
        let csp = h["content-security-policy"].to_str().unwrap();
        let own = [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
        ];
        assert!(own.iter().all(|x| csp.contains(x)), "{p}: {csp}");
        let phone = "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
        assert!(html.contains(phone), "{p}: {html}");
        for piece in html.split("<script").skip(1) {
            assert!(
                piece.starts_with(" src=\"/") && !piece.starts_with(" src=\"//"),
                "{p}: {piece}"
            );
        }
        for piece in html.split("<link").skip(1) {
            let tag = piece.split('>').next().unwrap();
            assert!(
                tag.contains("href=\"/") && !tag.contains("href=\"//"),
                "{p}: {tag}"
            );
        }
        for not in [" style=", "src=\"http", "src=\"//", "@import"] {
            assert!(!html.contains(not), "{p}: {not}: {html}");
        }
        if p != "/login" {
            assert!(
                html.contains("<header class=\"top\">") && !html.contains("menu-btn"),
                "{p}"
            );
        }
    }
}

/// A page's status and body, as a console session gets it.
fn console_page(c: &Console, p: &str) -> (u16, String) {
    let r = c.get(p).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// A repository's How to install in ways to pick, with what signs it and
/// its public page; a package's page from the catalog: how to install
/// it, its versions, what it depends on and what depends on it among
/// what the viewer reads, its details and where it came from. Each to
/// who may read the repository, and nothing of another one it may not.
#[test]
fn console_repo_use_and_package_pages_for_their_viewers() {
    let s = Server::start();
    s.cli(&["key", "generate", "main", "acme <acme@example.invalid>"])
        .unwrap();
    s.add_repo("web deb visibility=public");
    s.pkgpod("op web dist-set name=noble -y");
    s.add_repo("hid deb sign=false");
    s.pkgpod("op hid dist-set name=noble -y");
    let built = |name: &str, version: &str, extra: &str| {
        build_deb(s.dir.path(), name, version, "all", "gzip", extra)
    };
    if have("dpkg-deb") {
        for (repo, deb) in [
            (
                "web",
                built("hello", "1.0", "Depends: hello-data (>= 1.0), libc6\n"),
            ),
            (
                "web",
                built("hello", "1.1", "Depends: hello-data (>= 1.0), libc6\n"),
            ),
            ("web", built("hello-data", "1.0", "")),
            ("hid", built("acme-tool", "0.1", "Depends: hello\n")),
        ] {
            s.pkgpod(&format!("upload {repo} {} -s dists=noble", deb.display()));
        }
    }
    s.pkgpod("label set web stable");
    s.add_user("ann", &[("web", "read")]);
    let boss = Console::admin(&s, "boss");
    let ann = Console::login(&s, "ann", "ann-password");
    // The repository's head: signed, its public page, Upload to writers;
    // its labels on the Versions tab.
    let head = boss.text("/r/web");
    for want in [
        "; signed with the key main</p>",
        ">Public page</a>",
        "data-drawer=\"d-upload\">Upload</button>",
    ] {
        assert!(head.contains(want), "{want}: {head}");
    }
    let versions = boss.text("/r/web/versions");
    assert!(versions.contains(">stable</button>"), "{versions}");
    let head = ann.text("/r/web");
    assert!(!head.contains("data-drawer=\"d-upload\""), "{head}");
    // How to install: the ways, each in the page; the key that signs.
    let fpr = s.json(&["key", "list"])[0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let used = boss.text("/r/web/use");
    for want in [
        // Lane k (P12a): One line first, its script folded below.
        "id=\"use-way-oneline\" checked><label for=\"use-way-oneline\">One line</label>",
        "/web/setup.sh | sudo sh</pre>",
        "<summary>What it runs: setup.sh, ",
        "<label for=\"use-way-steps\">Step by step</label>",
        "<label for=\"use-way-deb822\">deb822</label>",
        "<label for=\"use-way-pin\">Pin a snapshot</label>",
        "<label for=\"use-way-publish\">Publish</label>",
        "@stable/ noble main",
        "Signing key</span> <b>main</b>",
        &fpr[..4],
        "/web/key.asc\">key.asc</a>",
        "Its page for people without an account",
    ] {
        assert!(used.contains(want), "{want}: {used}");
    }
    let used = ann.text("/r/web/use");
    assert!(!used.contains("use-way-publish"), "{used}");
    if !have("dpkg-deb") {
        return;
    }
    // The package's page: the latest, how to install it and this
    // version, its .deb where it is served.
    for (who, c) in [("boss", &boss), ("ann", &ann)] {
        let (st, p) = console_page(c, "/r/web/p/hello");
        assert_eq!(st, 200, "{who}: {p}");
        for want in [
            "<h1>hello ",
            ">hello 1.1 ▾</button>",
            "; the newest in noble",
            "<p class=\"what\">test package hello</p>",
            "<span class=\"copy-src\">sudo apt install hello=1.1</span>",
            "<code>pool/main/h/hello/hello_1.1_all.deb</code>",
            "href=\"/r/web/p/hello?v=1.0\">1.0 (noble)</a>",
            "<dt>Maintainer</dt>",
            "<dt>SHA-256</dt>",
            "<span class=\"lbl\">stable</span>",
            "<td class=\"mono\">hello-data (&#62;= 1.0)</td><td><a href=\"/r/web/p/hello-data\">hello-data 1.0 here</a></td>",
            "not in a repository you read",
            "an upload",
            "<summary>Every field it was stored with</summary><pre class=\"log\">Package: hello\nVersion: 1.1\n",
        ] {
            assert!(p.contains(want), "{who}: {want}: {p}");
        }
        // What depends on it: only where the viewer reads.
        let (_, data) = console_page(c, "/r/web/p/hello-data");
        let ok = data.contains("<a href=\"/r/web/p/hello\"><b>hello</b></a>")
            && data.contains("Depends: hello-data (&#62;= 1.0)");
        assert!(ok, "{who}: {data}");
        // hid's package names hello: shown to who reads hid.
        assert_eq!(p.contains("acme-tool"), who == "boss", "{who}: {p}");
    }
    let (_, p) = console_page(&boss, "/r/web/p/hello?v=1.0");
    let ok = p.contains(">hello 1.0 ▾</button>")
        && p.contains("; not the newest here")
        && p.contains("<span class=\"copy-src\">sudo apt install hello=1.0</span>");
    assert!(ok, "{p}");
    // Used by names a package of another repository to who reads it.
    let (_, hello) = console_page(&boss, "/r/hid/p/acme-tool");
    assert!(
        hello.contains("<a href=\"/r/web/p/hello\">hello 1.1 in web</a>"),
        "{hello}"
    );
    // Not to who may not read the repository (as if it were not
    // there), nor a name not there.
    let (st, hid) = console_page(&ann, "/r/hid/p/acme-tool");
    assert!(st == 404 && !hid.contains("test package"), "{st} {hid}");
    assert_eq!(console_page(&ann, "/r/web/p/nothing").0, 404);
    // Who has not logged in: a public repository's package, without
    // a private one's; a private repository's asks to log in.
    let anon = reqwest::blocking::Client::new();
    let r = anon.get(format!("{}/r/web/p/hello", s.api)).send().unwrap();
    assert_eq!(r.url().path(), "/r/web/p/hello");
    let p = r.text().unwrap();
    assert!(p.contains("<h1>hello ") && !p.contains("acme-tool"), "{p}");
    let r = anon
        .get(format!("{}/r/hid/p/acme-tool", s.api))
        .send()
        .unwrap();
    assert!(r.url().path().ends_with("/login"), "{}", r.url());
}

/// The server's Health to server admins: every check it can tell
/// without asking anything outside (each with what fixes it), those
/// that need someone first, drawn again every 15 seconds; every check
/// of doctor when asked; the audit log in a section of its own. None of
/// it to anyone else.
#[test]
fn console_server_status_checks_jobs_and_audit() {
    let s = Server::start();
    s.add_repo("mir deb mirror source=http://127.0.0.1:9/ dists=stable");
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    s.add_user("dev", &[("*", "admin")]);
    let ops = Console::admin(&s, "ops");
    let status = ops.text("/admin/server");
    for want in [
        "<a href=\"/admin/server\" aria-current=\"page\">Health</a>",
        "hx-get=\"/admin/server/status\" hx-trigger=\"every 15s\"",
        " you</h2>",
        "<span class=\"state bad\">Syncs and imports</span>",
        "\">Listeners</span>",
        "\">Free in storage main",
        "\">Read cache",
        "What runs and ran is in <a href=\"/activity\">Activity</a>",
        "hx-get=\"/admin/server/doctor\"",
    ] {
        assert!(status.contains(want), "{want}: {status}");
    }
    let part = ops.text("/admin/server/status");
    let alone = part.trim_start().starts_with("<div id=\"status\"") && !part.contains("<aside");
    assert!(alone, "{part}");
    let doctor = ops.text("/admin/server/doctor");
    let all = doctor.contains("\">integrity</span>") && doctor.contains("\">schema</span>");
    assert!(all, "{doctor}");
    let audit = ops.text("/admin/server/audit");
    // Lane l (P12a): a row's action in words ("repo create": made).
    let ok = audit.contains("<table class=\"table audit\">") && audit.contains("<td>made</td>");
    assert!(ok, "{audit}");
    let dev = Console::login(&s, "dev", "dev-password");
    for p in [
        "/admin/server",
        "/admin/server/audit",
        "/admin/server/status",
        "/admin/server/doctor",
    ] {
        let (st, body) = console_page(&dev, p);
        let refused = st == 403 || body.contains("server admin");
        assert!(
            refused && !body.contains("class=\"checks\""),
            "{p}: {st} {body}"
        );
    }
}

/// The Versions tab: a hotfix (a version made beside the current ones)
/// shows as not current, and the current version is the repository's,
/// not the newest by number; the lineage is drawn beside the list. A
/// version's detail says how it was made and where from: its source
/// repository named to who may read it, and to a reader who may not,
/// neither in the list, the detail nor the lineage.
#[test]
fn console_versions_hotfix_is_not_current_and_hides_unread_sources() {
    let s = Server::start();
    s.add_repo("acme files");
    s.add_repo("quietsrc files");
    s.upload_text("acme", "a.txt", "a");
    s.pkgpod("label set acme prod");
    s.upload_text("acme", "b.txt", "b");
    s.upload_text("quietsrc", "fix.txt", "fix");
    s.pkgpod("hotfix acme --on prod --as prod-fix --from quietsrc fix.txt -y");
    let v = s.json(&["versions", "acme"]);
    assert_eq!(
        (&v[0]["seq"], &v[0]["detached"]),
        (&json!(4), &json!(true)),
        "{v}"
    );
    s.add_user("rd", &[("acme", "read")]);
    let adm = Console::admin(&s, "adm");
    let rd = Console::login(&s, "rd", "rd-password");
    let row = |page: &str, n: i64| -> String {
        let pick = format!("class=\"ver-pick\" value=\"{n}\"");
        page.split("<div class=\"ver vrow")
            .find(|r| r.contains(&pick))
            .unwrap_or_else(|| panic!("no version {n}: {page}"))
            .to_string()
    };
    for c in [&adm, &rd] {
        let v = c.text("/r/acme/versions");
        let (four, three) = (row(&v, 4), row(&v, 3));
        assert!(
            four.contains("<span class=\"lbl off\">not current</span>")
                && !four.contains(">current<")
                && four.contains(">prod-fix</button>"),
            "{four}"
        );
        assert!(
            three.contains("<span class=\"lbl now\">current</span>"),
            "{three}"
        );
        assert!(
            v.contains("<span class=\"lanes\" aria-hidden=\"true\">"),
            "{v}"
        );
        assert!(
            v.contains("<h2>Version v3 "),
            "the current one in detail: {v}"
        );
    }
    let d = adm.text("/r/acme/versions?v=4");
    for want in [
        "<h2>Version v4 ",
        "detached · not current</span>",
        "a hotfix on prod (@2) from quietsrc",
        "href=\"/r/quietsrc?tab=versions&#38;v=2\">quietsrc @2: an upload</a>",
        "By time</dt><dd><span class=\"muted\">none: it was never current",
        "<b>Changes from @2</b>",
    ] {
        assert!(d.contains(want), "{want}: {d}");
    }
    for p in [
        "/r/acme/versions",
        "/r/acme/versions?v=4",
        "/r/acme/versions?v=2",
    ] {
        let page = rd.text(p);
        assert!(!page.contains("quietsrc"), "{p}: {page}");
    }
    let d = rd.text("/r/acme/versions?v=4");
    assert!(
        d.contains("a hotfix on prod (@2)") && d.contains("from a repository not shown"),
        "{d}"
    );
    // Its own address keeps the version shown.
    let page = rd.text("/r/acme?tab=versions&v=4");
    assert!(page.contains("hx-get=\"/r/acme/versions?v=4\""), "{page}");
}

/// How to install's Pin a snapshot (hosted deb): the current version's time
/// at first, with `apt --snapshot` and a deb822 `Snapshot:` where the
/// Release names the snapshots; a time or a label chosen there; what is
/// neither said so; without an address of its own, the time's address.
#[test]
fn console_use_pin_a_snapshot_by_time_or_label() {
    let s = Server::start();
    s.add_repo("web deb sign=false origin=Acme urls=http://pkg.example.invalid/web/");
    s.pkgpod("op web dist-set name=noble -y");
    s.pkgpod("label set web prod");
    s.add_repo("bsp deb sign=false");
    s.pkgpod("op bsp dist-set name=noble -y");
    let adm = Console::admin(&s, "adm");
    let used = adm.text("/r/web/use");
    for want in [
        "id=\"use-way-oneline\" checked>",
        "<label for=\"use-way-pin\">Pin a snapshot</label>",
        "<input id=\"pin-at\" name=\"at\" value=\"20",
        "<option value=\"prod\">",
        "sudo apt update --snapshot 20",
        "Snapshot: 20",
        "http://pkg.example.invalid/web/@prod/ noble main",
    ] {
        assert!(used.contains(want), "{want}: {used}");
    }
    let t = "20261101T000000Z";
    let used = adm.text(&format!("/r/web/use?at={t}&dist=noble"));
    for want in [
        "id=\"use-way-pin\" checked>",
        "sudo apt update --snapshot 20261101T000000Z",
        "sudo apt install --snapshot 20261101T000000Z &#60;package&#62;",
        "Suites: noble\nComponents: main\nSnapshot: 20261101T000000Z\n",
    ] {
        assert!(used.contains(want), "{want}: {used}");
    }
    let used = adm.text("/r/web/use?at=prod");
    assert!(
        used.contains("URIs: http://pkg.example.invalid/web/@prod/\n")
            && !used.contains("--snapshot"),
        "{used}"
    );
    let used = adm.text("/r/web/use?at=nothing");
    assert!(
        used.contains(
            "nothing is neither a time (YYYYMMDDTHHMMSSZ or YYYYMMDD, UTC) nor a label of web"
        ),
        "{used}"
    );
    let used = adm.text(&format!("/r/bsp/use?at={t}"));
    assert!(
        used.contains("/bsp/@20261101T000000Z/ noble main") && !used.contains("--snapshot"),
        "{used}"
    );
}

/// Search finds a file by its sha256 (`sha256:` before it or not):
/// each path that held it, from the version that first did, whether
/// the current version holds it and the labels of those that do, in the
/// repositories the viewer may read. One held only where the viewer may
/// not read is not found.
#[test]
fn console_search_by_sha256() {
    use sha2::Digest as _;
    let s = Server::start();
    s.add_repo("acme files");
    s.add_repo("hush files");
    s.upload_text("acme", "hello.txt", "hello");
    s.pkgpod("label set acme rel");
    s.upload_text_replacing("acme", "hello.txt", "hello 2");
    s.upload_text("hush", "secret.txt", "hello");
    s.upload_text("hush", "only.txt", "only here");
    s.add_user("rd", &[("acme", "read")]);
    let rd = Console::login(&s, "rd", "rd-password");
    let sha = |b: &[u8]| -> String {
        sha2::Sha256::digest(b)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let hello = sha(b"hello");
    let found = rd.text(&format!("/search/rows?q=sha256:{hello}"));
    for want in [
        &format!("sha256:{hello}"),
        "<a href=\"/r/acme\">acme</a>",
        "<td class=\"mono-wrap\">hello.txt</td>",
        "<a href=\"/r/acme?tab=versions&amp;v=2\">@2</a>",
        "<span class=\"muted\">not current</span>",
        "<span class=\"tag\">rel</span>",
    ] {
        assert!(found.contains(want), "{want}: {found}");
    }
    assert!(
        !found.contains("hush") && !found.contains("secret.txt"),
        "{found}"
    );
    let adm = Console::admin(&s, "adm");
    let all = adm.text(&format!("/search/rows?q={}", hello.to_uppercase()));
    assert!(
        all.contains("<a href=\"/r/hush\">hush</a>") && all.contains("secret.txt"),
        "{all}"
    );
    let none = rd.text(&format!("/search/rows?q={}", sha(b"only here")));
    assert!(
        none.contains("No repository you may read has held a file of sha256:"),
        "{none}"
    );
    // The page lists them too (a file held now, by one path alone, is
    // gone to instead: console_new).
    let page = rd.text(&format!("/search?q={hello}"));
    assert!(
        page.contains(&format!("sha256:{hello}")) && page.contains("<a href=\"/r/acme\">acme</a>"),
        "{page}"
    );
    // Held by the current version and by a hotfix made after it: in the
    // current version still.
    s.add_repo("fixed files");
    s.upload_text("fixed", "tool.txt", "tool 1");
    s.pkgpod("label set fixed prod");
    let fix = s.dir.path().join("fix.txt");
    std::fs::write(&fix, "the fix").unwrap();
    s.pkgpod(&format!(
        "hotfix fixed --on prod --as prod-fix {} -y",
        fix.display()
    ));
    let v = s.json(&["blob", &sha(b"tool 1")]);
    assert_eq!(v["seen"][0]["current"], json!(true), "{v}");
    let found = adm.text(&format!("/search/rows?q={}", sha(b"tool 1")));
    assert!(
        found.contains("<span class=\"tag accent\">current</span>"),
        "{found}"
    );
    // A name is searched as before.
    let names = rd.text("/search/rows?q=hello");
    assert!(!names.contains("sha256:"), "{names}");
}

/// The console's Label form makes a rolling label of the current
/// version (its checkbox sends `rolling`), which then follows each new
/// version; the form of another version has no such checkbox (a rolling
/// label names the current version only).
#[test]
fn console_label_form_makes_a_rolling_label() {
    let s = Server::start();
    s.add_repo("acme files");
    s.upload_text("acme", "a.txt", "a");
    let adm = Console::admin(&s, "adm");
    let box_ = "<input type=\"checkbox\" name=\"rolling\">";
    let cur = adm.text("/r/acme/versions");
    assert!(cur.contains(box_), "{cur}");
    let old = adm.text("/r/acme/versions?v=1");
    assert!(!old.contains(box_), "{old}");
    let form = [
        ("version", "2"),
        ("name", "edge"),
        ("note", ""),
        ("rolling", "on"),
    ];
    let made = adm.send("/c/r/acme/labels", &form);
    assert!(
        made.contains("follows the current version, now v2"),
        "{made}"
    );
    let edge = |s: &Server| {
        let v = s.json(&["label", "list", "acme"]);
        (
            v[0]["name"].clone(),
            v[0]["version"].clone(),
            v[0]["kind"].clone(),
        )
    };
    assert_eq!(edge(&s), (json!("edge"), json!(2), json!("rolling")));
    s.upload_text("acme", "b.txt", "b");
    assert_eq!(edge(&s), (json!("edge"), json!(3), json!("rolling")));
    // Without the checkbox, pinned.
    let form = [("version", "3"), ("name", "keep"), ("note", "")];
    adm.send("/c/r/acme/labels", &form);
    s.upload_text("acme", "c.txt", "c");
    let v = s.json(&["label", "list", "acme"]);
    let keep = v.as_array().unwrap().iter().find(|l| l["name"] == "keep");
    let keep = keep.unwrap();
    assert_eq!(
        (&keep["version"], &keep["kind"]),
        (&json!(3), &json!("pinned"))
    );
}

/// MirrorStatus: a host's page has its mirrors in a table of how each
/// stands (its last sync, its last good one, how far behind, its next
/// run, its size, its upstream) with the status JSON beside it, and the
/// other repositories below; the console's Mirrors page the same for
/// every mirror its viewer reads. The upstream is its host name alone to
/// an anonymous viewer and a reader, never its port or path; whole to
/// who may write the mirror. A private mirror is not listed to who may
/// not read it.
#[test]
fn console_mirror_status_hides_the_upstream_path_from_anonymous_viewers() {
    let s = Server::start();
    // Never synced: nothing asks it (no schedule).
    let port = dead_port();
    let far = format!("http://127.0.0.1:{port}/hidden-upstream-path/");
    s.add_repo(&format!("far files mirror source={far} visibility=public"));
    s.add_repo("tools files visibility=public");
    s.cli_upload_text("a.txt", "hello", "tools -s path=a/");
    let up = s.url("/tools/");
    s.add_repo(&format!("near files mirror source={up} visibility=public"));
    s.pkgpod("sync near --wait");
    let acme = "http://acme.example.invalid/secret-path/";
    s.add_repo(&format!("acme files mirror source={acme}"));

    // The host's page, anonymous: the host name alone.
    let (st, page) = get(&s.url("/"), None);
    assert_eq!(st, 200, "{page}");
    let row = |page: &str, name: &str| -> String {
        let at = page
            .find(&format!(">{name}</a>"))
            .unwrap_or_else(|| panic!("{name}: {page}"));
        let from = page[..at].rfind("<tr>").unwrap();
        let to = at + page[at..].find("</tr>").unwrap();
        page[from..to].to_string()
    };
    for want in [
        "<h2>Mirrors</h2>",
        "<a class=\"meta\" href=\"/.well-known/pkgpod/mirrors.json\">mirrors.json</a>",
        "<h2>Also on this server</h2>",
        "<a class=\"name\" href=\"tools/\">tools</a>",
        "3 repositories",
        "Times are UTC.",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let r = row(&page, "far");
    for want in [
        "<span class=\"state\">never synced</span>",
        "<span class=\"meta\">not known</span>",
        "<td class=\"mono up\">127.0.0.1</td>",
    ] {
        assert!(r.contains(want), "{want}: {r}");
    }
    let r = row(&page, "near");
    assert!(r.contains("<span class=\"state ok\">ok</span>"), "{r}");
    for hidden in ["hidden-upstream-path", &format!(":{port}"), "acme"] {
        assert!(!page.contains(hidden), "{hidden}: {page}");
    }
    // A server admin: whole, and the private one.
    let pw = admin_password(&s);
    let (_, page) = get(&s.url("/"), Some(("admin", &pw)));
    for want in [
        format!("<td class=\"mono up\">{far}</td>"),
        format!("<td class=\"mono up\">{acme}</td>"),
        "4 repositories".to_string(),
    ] {
        assert!(page.contains(&want), "{want}: {page}");
    }

    // The console's Mirrors page: a reader is shown the host, who may
    // write the mirror the whole address; the private one to its readers.
    s.add_user("reader", &[("far", "read"), ("near", "read")]);
    s.add_user("writer", &[("far", "write"), ("near", "read")]);
    let reader = Console::login(&s, "reader", "reader-password");
    let (st, list) = console_page(&reader, "/mirrors");
    assert_eq!(st, 200, "{list}");
    for want in [
        "<h1>Mirrors</h1>",
        "<a class=\"repo-name\" href=\"/r/far\">far</a>",
        "<td class=\"mono small addr\">127.0.0.1</td>",
        ">never synced<",
        "<span class=\"muted\">not known</span>",
    ] {
        assert!(list.contains(want), "{want}: {list}");
    }
    let near = list.split("href=\"/r/near\"").nth(1).unwrap();
    let near = &near[..near.find("</tr>").unwrap()];
    assert!(
        near.contains("st-ok") && near.contains("href=\"/jobs/") && near.contains(">ok</a>"),
        "{near}"
    );
    for hidden in ["hidden-upstream-path", &format!(":{port}"), "acme"] {
        assert!(!list.contains(hidden), "{hidden}: {list}");
    }
    let writer = Console::login(&s, "writer", "writer-password");
    let list = writer.text("/mirrors");
    assert!(list.contains(&format!(">{far}</td>")), "{list}");
    assert!(!list.contains("acme"), "{list}");
    let boss = Console::admin(&s, "boss");
    let list = boss.text("/mirrors");
    assert!(list.contains(&format!(">{acme}</td>")), "{list}");
    // The home page leads there.
    let home = reader.text("/");
    assert!(
        home.contains("<a href=\"/mirrors\">Mirror status</a>"),
        "{home}"
    );
}

/// A mirror that keeps its syncs as versions has the Versions tab: its
/// syncs as versions, made by a sync; a label form to who may write it,
/// no rollback (what it holds is the upstream's). Export downloads the
/// version shown as one tar, for every reader of the repository, a
/// hosted one's too; one who may not read it gets neither the tab nor
/// the tar. A mirror that keeps none has no such tab.
#[test]
fn console_versions_of_a_mirror_and_export_for_readers() {
    let s = Server::start();
    s.add_repo("src files visibility=public");
    s.cli_upload_text("a.txt", "one", "src -s path=iso/");
    let up = s.url("/src/");
    s.add_repo(&format!("m files mirror source={up} versions=true"));
    s.add_repo(&format!("plain files mirror source={up}"));
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 1"), "{out}");
    s.cli_upload_text("b.txt", "two", "src -s path=iso/");
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 2"), "{out}");
    s.add_user("rd", &[("m", "read"), ("plain", "read"), ("src", "read")]);
    s.add_user("wr", &[("m", "write")]);
    s.add_user("nobody", &[]);
    let rd = Console::login(&s, "rd", "rd-password");
    let page = rd.text("/r/m");
    assert!(page.contains("hx-get=\"/r/m/versions\""), "{page}");
    let plain = rd.text("/r/plain");
    assert!(!plain.contains("/versions\""), "{plain}");
    let export = "href=\"/api/v1/repos/m/export?version=2\"";
    let part = rd.text("/r/m/versions");
    for want in [
        "Version v2",
        "a mirror&#39;s sync",
        export,
        "Export @2 as a tar",
        "those of the last 30 days; the current one and labelled ones always",
        "/m/@20",
    ] {
        assert!(part.contains(want), "{want}: {part}");
    }
    for not in ["Go back to this", "Label…"] {
        assert!(!part.contains(not), "{not}: {part}");
    }
    // The tar, with the session that reads.
    let tar = |c: &Console, path: &str| {
        let r = c.get(path).send().unwrap();
        let st = r.status().as_u16();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        let (ty, seq) = (h("content-type"), h("x-pkgpod-version"));
        (st, ty, seq, r.bytes().unwrap().to_vec())
    };
    let (st, ty, seq, body) = tar(&rd, "/api/v1/repos/m/export?version=2");
    assert_eq!(
        (st, ty.as_str(), seq.as_str()),
        (200, "application/x-tar", "2")
    );
    assert_eq!(&body[..8], b"toc.json", "the table of contents first");
    // An older version's, and a hosted one's, alike.
    let part = rd.text("/r/m/versions?v=1");
    assert!(
        part.contains("href=\"/api/v1/repos/m/export?version=1\""),
        "{part}"
    );
    let part = rd.text("/r/src/versions");
    assert!(
        part.contains("href=\"/api/v1/repos/src/export?version="),
        "{part}"
    );
    // Who may write it labels, still without a rollback.
    let wr = Console::login(&s, "wr", "wr-password");
    let part = wr.text("/r/m/versions");
    assert!(part.contains("Label…") && part.contains(export), "{part}");
    assert!(!part.contains("Go back to this"), "{part}");
    let made = wr.send("/c/r/m/labels", &[("version", "1"), ("name", "first")]);
    assert!(
        made.contains(">first</button>") && made.contains("<b>first</b> is v1, set by wr "),
        "{made}"
    );
    // Who may not read it: neither.
    let nobody = Console::login(&s, "nobody", "nobody-password");
    let part = nobody.text("/r/m/versions");
    assert!(
        part.contains("class=\"error\"") && !part.contains("export"),
        "{part}"
    );
    let (st, _, _, _) = tar(&nobody, "/api/v1/repos/m/export?version=2");
    assert_eq!(st, 404);
}

/// How to install of a deb mirror that keeps its syncs as versions, signed
/// by its upstream alone, whose Release (the upstream's) names the
/// upstream's own snapshots: Pin a snapshot gives apt's setting that
/// asks this mirror for them instead (by the Release's Label), with
/// `apt --snapshot` told not to check the upstream's Valid-Until; apt,
/// with that setting alone, takes the sync current at the time, which
/// the upstream (no version then) could not give. A label's address is
/// the other pin.
#[test]
fn console_use_pins_a_versioned_mirror_with_apt() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") {
        return;
    }
    use crate::formats::{main_key, outcome};
    let s = Server::start();
    main_key(&s);
    let up = s.url("/up/");
    s.add_repo(&format!(
        "up deb visibility=public origin=Acme label=AcmeArchive urls={up} valid_days=7"
    ));
    s.pkgpod("op up dist-set name=stable components=main -y");
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let upload = |v: &str| {
        let deb = build_deb(&debs, "hello", v, "all", "xz", "");
        s.pkgpod(&format!("upload up {} -s dists=stable", deb.display()));
    };
    upload("1.0");
    let (_, up_key) = get(&format!("{up}key.asc"), None);
    s.add_repo_with(
        &format!(
            "mir deb mirror source={up} dists=stable components=main visibility=public versions=true"
        ),
        &[&format!("keyring={up_key}")],
    );
    s.pkgpod("sync mir --wait");
    // Its Packages tab as each sync ended: listed then, not asked to
    // wait while it is read.
    let adm = Console::admin(&s, "adm");
    let listed = |v: &str| {
        let page = adm.text("/r/mir/packages");
        let row = format!("<td class=\"name\">hello</td><td><code>{v}</code></td>");
        assert!(page.contains(&row), "{v}: {page}");
    };
    listed("1.0");
    upload("1.1");
    s.pkgpod("sync mir --wait");
    listed("1.1");
    // The syncs an hour apart, a month ago.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let start = (now - 30 * 86400) / 3600 * 3600;
    sql(
        &s,
        &format!(
            "UPDATE versions SET created = {start} + seq * 3600,
                 replaced = CASE WHEN replaced IS NULL THEN NULL
                                 ELSE {start} + (seq + 1) * 3600 END
             WHERE repo = (SELECT id FROM repos WHERE name = 'mir')"
        ),
    );
    let t1 = jiff::Timestamp::from_second(start + 3600 + 1800)
        .unwrap()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let mir = s.url("/mir/");
    let (_, rel) = get(&format!("{mir}dists/stable/Release"), None);
    assert!(
        rel.contains(&format!("Snapshots: {up}@@SNAPSHOTID@/")),
        "{rel}"
    );

    let used = adm.text(&format!("/r/mir/use?at={t1}"));
    let conf = format!(
        "Acquire::Snapshots::URI::Override::Label::AcmeArchive &#34;{mir}@@SNAPSHOTID@/&#34;;"
    );
    for want in [
        "id=\"use-way-pin\" checked>",
        &format!("echo &#39;{conf}&#39; | sudo tee /etc/apt/apt.conf.d/50mir-snapshots"),
        &format!("sudo apt -o Acquire::Check-Valid-Until=false update --snapshot {t1}"),
        &format!(
            "Snapshot: {t1}\nSigned-By: &#60;the upstream&#39;s key&#62;\nCheck-Valid-Until: no\n"
        ),
    ] {
        assert!(used.contains(want), "{want}: {used}");
    }
    // apt, with the setting as given: the first sync, from this mirror.
    let a = s.dir.path().join("apt");
    for d in [
        "etc/keyrings",
        "state/lists/partial",
        "cache/archives/partial",
    ] {
        std::fs::create_dir_all(a.join(d)).unwrap();
    }
    std::fs::write(a.join("status"), "").unwrap();
    let kr = a.join("etc/keyrings/up.asc");
    std::fs::write(&kr, &up_key).unwrap();
    let line = format!("deb [signed-by={}] {mir} stable main\n", kr.display());
    std::fs::write(a.join("etc/sources.list"), line).unwrap();
    let file = a.join("snapshots.conf");
    std::fs::write(&file, conf.replace("&#34;", "\"") + "\n").unwrap();
    let file = file.display().to_string();
    let snap = ["-c", &file, "-o", "Acquire::Check-Valid-Until=false"];
    let run = |args: &[&str]| {
        let all: Vec<&str> = snap.iter().chain(args).copied().collect();
        outcome(apt(&a, &all))
    };
    let (ok, said) = run(&["update"]);
    assert!(ok, "{said}");
    let (ok, said) = run(&["update", "--snapshot", &t1]);
    assert!(ok && !said.contains("W: "), "{said}");
    assert!(said.contains(&format!("/mir/@{t1} stable")), "{said}");
    let (ok, said) = run(&["download", "--snapshot", &t1, "hello"]);
    assert!(ok, "{said}");
    assert!(a.join("hello_1.0_all.deb").is_file(), "{said}");
    // Without it, apt asks the upstream's snapshots, which have none then.
    let (ok, said) = outcome(apt(&a, &["update", "--snapshot", &t1]));
    assert!(!ok && said.contains(&format!("/up/@{t1}")), "{said}");

    // A label: its address; the Versions tab says how apt takes a time.
    s.pkgpod("label set mir first --version 1");
    let used = adm.text("/r/mir/use?at=first");
    assert!(
        used.contains(&format!(
            "deb [signed-by=&#60;the upstream&#39;s key&#62; check-valid-until=no] {mir}@first/ stable main"
        )),
        "{used}"
    );
    let part = adm.text("/r/mir/versions?v=1");
    assert!(
        part.contains("with How to install&#39;s Pin a snapshot setting"),
        "{part}"
    );
}

/// The Signing keys tab shows a running rotation: on the old key the
/// next one and the end, what each signs meanwhile, and Cancel; on the
/// next key whose place it takes and when. A server admin's Cancel takes
/// it back (the old key signs alone again), and the tab shows none; a
/// second Cancel is told there is none. Who is no server admin sees no
/// such tab.
#[test]
fn console_keys_rotation_shown_and_cancelled() {
    let s = Server::start();
    for k in ["main", "next"] {
        let uid = format!("{k} <{k}@example.invalid>");
        s.cli(&["key", "generate", k, &uid]).unwrap();
    }
    s.pkgpod("key rotate main --to next --days 30");
    let kk = Console::admin(&s, "kk");
    let keys = kk.text("/admin/server/keys");
    let row = |page: &str, name: &str| -> String {
        let at = page
            .find(&format!("<tr><td><b>{name}</b>"))
            .unwrap_or_else(|| panic!("{name}: {page}"));
        page[at..at + page[at..].find("</tr>").unwrap()].to_string()
    };
    let main = row(&keys, "main");
    for want in [
        "<span class=\"tag warn\">rotating</span> to <b>next</b> until 20",
        "both sign its deb and terraform repositories, its rpm and arch ones stay signed by main",
        "hx-post=\"/c/keys/main/rotate/cancel\"",
        ">cancel rotation</button>",
    ] {
        assert!(main.contains(want), "{want}: {main}");
    }
    let next = row(&keys, "next");
    assert!(
        next.contains("<span class=\"tag accent\">next key</span> of main, in its place from 20")
            && !next.contains("rotate/cancel"),
        "{next}"
    );
    s.add_user("rd", &[("*", "read")]);
    let rd = Console::login(&s, "rd", "rd-password");
    let (st, _) = console_page(&rd, "/admin/server/keys");
    assert_eq!(st, 403);
    // Taken back.
    let r = kk.post("/c/keys/main/rotate/cancel").send().unwrap();
    assert!(r.headers().contains_key("hx-refresh"), "{:?}", r.headers());
    let listed = s.json(&["key", "list"]);
    let main = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == "main");
    assert!(main.unwrap()["rotation"].is_null(), "{listed}");
    let keys = kk.text("/admin/server/keys");
    let (main, next) = (row(&keys, "main"), row(&keys, "next"));
    assert!(
        !main.contains("rotating") && !main.contains("rotate/cancel"),
        "{main}"
    );
    assert!(!next.contains("next key"), "{next}");
    let again = kk.send("/c/keys/main/rotate/cancel", &[]);
    assert!(
        again.contains("class=\"error\"") && again.contains("is not being rotated"),
        "{again}"
    );
}

/// The sha256 of `b`, in hex.
fn console_sha256(b: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(b)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A deb package's page has a Files tab: the files its upload listed
/// (directories left out), with how many; where it has none, why:
/// uploaded before lists were kept, the reason its upload gave, or
/// fixed words for a list that cannot be read now (never the store's
/// paths). Another format's package has no such tab.
#[test]
fn console_package_files_tab_lists_files_and_says_why_none() {
    let s = Server::start();
    s.add_repo("web deb sign=false");
    s.pkgpod("op web dist-set name=noble -y");
    if !have("dpkg-deb") {
        return;
    }
    let mut blobs = Vec::new();
    for name in ["hello", "acme", "tool", "broken"] {
        let deb = build_deb(s.dir.path(), name, "1.0.0", "all", "xz", "");
        s.pkgpod(&format!("upload web {} -s dists=noble", deb.display()));
        blobs.push(console_sha256(&std::fs::read(&deb).unwrap()));
    }
    let boss = Console::admin(&s, "boss");
    let (st, p) = console_page(&boss, "/r/web/p/hello");
    assert_eq!(st, 200, "{p}");
    for want in [
        "<h2 class=\"sec\">What it holds</h2>",
        "Its 1 file, in noble/main all, as its upload listed them",
        "<pre class=\"log pkg-files\">/usr/share/hello/marker\n</pre>",
        "<a href=\"/search/contents\">Which package holds a file</a>",
    ] {
        assert!(p.contains(want), "{want}: {p}");
    }
    // Lists gone (as before pkgpod kept them), kept as a reason, and
    // damaged.
    let side = |sha: &str| {
        s.dir
            .path()
            .join("data/storages/main/store")
            .join(&sha[..2])
            .join(format!("{sha}.files"))
    };
    for sha in &blobs {
        assert!(side(sha).is_file(), "{}", side(sha).display());
    }
    std::fs::remove_file(side(&blobs[1])).unwrap();
    std::fs::write(side(&blobs[2]), "no list: data.tar.bz2 is not read\n").unwrap();
    std::fs::write(side(&blobs[3]), [0x1f, 0x8b, 0, 0]).unwrap();
    for (name, want) in [
        (
            "acme",
            "<p class=\"empty-hint\">No list: uploaded before lists were kept. Publishing its dist again (Republish, in Settings) reads it.</p>",
        ),
        (
            "tool",
            "<p class=\"empty-hint\">No list: data.tar.bz2 is not read.</p>",
        ),
        (
            "broken",
            "<p class=\"empty-hint\">No list: it could not be read now (the server&#39;s log says why).</p>",
        ),
    ] {
        let (st, p) = console_page(&boss, &format!("/r/web/p/{name}"));
        assert_eq!(st, 200, "{name}: {p}");
        assert!(p.contains(want), "{name}: {want}: {p}");
        assert!(
            p.contains("<h2 class=\"sec\">What it holds</h2>"),
            "{name}: {p}"
        );
        let dir = s.dir.path().display().to_string();
        assert!(
            !p.contains("pkg-files") && !p.contains(&dir) && !p.contains("store/"),
            "{name}: {p}"
        );
    }
    s.add_repo("docs files");
    s.cli_upload_text("hello.txt", "hello", "docs");
    let (st, p) = console_page(&boss, "/r/docs/p/hello.txt");
    assert!(st == 200 && !p.contains("What it holds"), "{st} {p}");
}

/// Search's Files in packages: which packages hold a file of a path or
/// a glob, across the deb repositories the viewer may read (a hosted
/// one's package linked to its page at that version, a mirror's to the
/// mirror), saying when there are more than the 200 shown; a repository
/// the viewer may not read is neither searched nor named.
#[test]
fn console_contents_search_hides_repositories_the_viewer_may_not_read() {
    let s = Server::start();
    s.add_repo("ppa deb sign=false visibility=public");
    s.add_repo("corp deb sign=false");
    // A mirror whose Contents hold more files than a search shows.
    s.add_repo("debian deb mirror source=http://127.0.0.1:9/ dists=stable");
    let contents: String = (0..201)
        .map(|i| {
            format!(
                "usr/share/acme/f{i:03}                                       utils/acme-tool\n"
            )
        })
        .collect();
    let dist = s
        .dir
        .path()
        .join("data/storages/main/trees/debian/dists/stable");
    std::fs::create_dir_all(dist.join("main")).unwrap();
    std::fs::write(dist.join("main/Contents-amd64"), &contents).unwrap();
    let release = format!(
        "Suite: stable\nComponents: main\nArchitectures: amd64\nSHA256:\n {} {} main/Contents-amd64\n",
        console_sha256(contents.as_bytes()),
        contents.len()
    );
    std::fs::write(dist.join("Release"), release).unwrap();
    s.add_user("ann", &[("ppa", "read")]);
    let ann = Console::login(&s, "ann", "ann-password");
    let boss = Console::admin(&s, "boss");
    // The search of files inside packages, at its address of before.
    let page = ann.text("/search/contents?path=marker");
    for want in [
        "<a class=\"btn small on\" href=\"/search?q=marker\" aria-pressed=\"true\">Files inside packages ✕</a>",
        "Results for “marker”",
        "hx-get=\"/search/contents/rows?path=marker\"",
        "at most 200 files and 20 seconds",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let search = ann.text("/search");
    assert!(
        search.contains("<a class=\"btn small\" href=\"/search?in=files\" aria-pressed=\"false\">Files inside packages</a>"),
        "{search}"
    );
    let hint = ann.text("/search/contents/rows?path=+");
    assert!(hint.contains("Type a file&#39;s path"), "{hint}");
    let none = ann.text("/search/contents/rows?path=usr/share/acme/*");
    assert!(
        none.contains("No package of a repository you may read holds a file of"),
        "{none}"
    );
    if !have("dpkg-deb") {
        return;
    }
    for (r, name) in [("ppa", "hello"), ("corp", "libsecret")] {
        s.pkgpod(&format!("op {r} dist-set name=stable -y"));
        let deb = build_deb(s.dir.path(), name, "1.0.0", "amd64", "gzip", "");
        s.pkgpod(&format!("upload {r} {}", deb.display()));
    }
    let found = ann.text("/search/contents/rows?path=marker");
    for want in [
        "1 file of <span class=\"mono\">marker</span>.",
        "<td class=\"mono-wrap\">/usr/share/hello/marker</td>",
        "<a href=\"/r/ppa/p/hello?v=1.0.0\"><b>hello</b></a>",
        "<td class=\"mono\">1.0.0</td>",
        "<a href=\"/r/ppa\">ppa</a>",
        "<td class=\"muted nowrap\">stable/main</td>",
    ] {
        assert!(found.contains(want), "{want}: {found}");
    }
    for hidden in ["corp", "libsecret", "debian", "acme", "Not looked through"] {
        assert!(!found.contains(hidden), "{hidden}: {found}");
    }
    let found = ann.text("/search/contents/rows?path=usr%2Fshare%2Flibsecret%2Fmarker");
    assert!(
        found.contains("No package of a repository you may read holds") && !found.contains("corp"),
        "{found}"
    );
    // Who may read them all finds them all; past 200, says so.
    let all = boss.text("/search/contents/rows?path=%2Fusr%2Fshare%2F*%2Fmarker");
    for want in [
        "2 files of",
        "<a href=\"/r/corp/p/libsecret?v=1.0.0\"><b>libsecret</b></a>",
        "<a href=\"/r/ppa/p/hello?v=1.0.0\"><b>hello</b></a>",
    ] {
        assert!(all.contains(want), "{want}: {all}");
    }
    let many = boss.text("/search/contents/rows?path=usr/share/acme/*");
    for want in [
        "The first 200 files found of <span class=\"mono\">usr/share/acme/*</span>: there are more.",
        "<td class=\"mono-wrap\">/usr/share/acme/f000</td>",
        "<td><b>acme-tool</b></td>",
        "<span class=\"muted\">not listed</span>",
        "<a href=\"/r/debian\">debian</a>",
    ] {
        assert!(many.contains(want), "{want}: {many}");
    }
    assert_eq!(many.matches("<td class=\"mono-wrap\">").count(), 200);
    assert!(!many.contains("/r/debian/p/"), "{many}");
}

/// The console's Mirrors page links the mirrors.json of each host that
/// lists a mirror its viewer reads: the host of a mirror's address, and
/// the serving listener for those without one. A host only of mirrors
/// the viewer may not read is not named. Each lists its mirrors there.
#[test]
fn console_mirrors_page_links_each_host_s_mirrors_json() {
    let s = Server::start();
    s.add_repo("near files mirror source=http://127.0.0.1:9/ visibility=public");
    s.add_repo(
        "far files mirror source=http://127.0.0.1:9/ urls=http://mirror.example.invalid/far/",
    );
    s.add_repo(
        "hush files mirror source=http://127.0.0.1:9/ urls=http://hush.example.invalid/hush/",
    );
    s.add_user("ann", &[("far", "read")]);
    let ann = Console::login(&s, "ann", "ann-password");
    let list = ann.text("/mirrors");
    let listener = s.url("/.well-known/pkgpod/mirrors.json");
    let at = listener
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    for want in [
        format!("<a class=\"mono\" href=\"{listener}\">mirrors.json of {at}</a>"),
        "<a class=\"mono\" href=\"http://mirror.example.invalid/.well-known/pkgpod/mirrors.json\">mirrors.json of mirror.example.invalid</a>".to_string(),
    ] {
        assert!(list.contains(&want), "{want}: {list}");
    }
    assert!(!list.contains("hush"), "{list}");
    let boss = Console::admin(&s, "boss");
    let all = boss.text("/mirrors");
    assert!(
        all.contains("href=\"http://hush.example.invalid/.well-known/pkgpod/mirrors.json\""),
        "{all}"
    );
    // Where it links, each is listed.
    let (st, body) = get(&listener, None);
    assert!(
        st == 200 && body.contains("\"name\": \"near\""),
        "{st} {body}"
    );
    let r = reqwest::blocking::Client::new()
        .get(&listener)
        .header("host", "mirror.example.invalid")
        .basic_auth("ann", Some("ann-password"))
        .send()
        .unwrap();
    let body = r.text().unwrap();
    assert!(
        body.contains("\"name\": \"far\"") && !body.contains("hush"),
        "{body}"
    );
}

/// Storage's disk use asked for at `path` (`/admin/usage`, with
/// `?again=1` to count again), as the part asks again while the count
/// runs in the background: the count's result.
pub(crate) fn usage_counted(c: &Console, path: &str) -> String {
    let t = Instant::now();
    let mut usage = c.text(path);
    while usage.contains("Counting since") {
        assert!(t.elapsed() < Duration::from_secs(60), "{usage}");
        std::thread::sleep(Duration::from_millis(100));
        usage = c.text("/admin/usage?poll=1");
    }
    usage
}

// Lane c (P10e).
/// The menu has Log in a device where `/device` answers: device login
/// on and the console's address set.
#[test]
fn console_menu_logs_in_a_device_where_device_login_is_on() {
    let s = Server::start();
    s.add_user("reader", &[("*", "read")]);
    let boss = Console::admin(&s, "boss");
    let reader = Console::login(&s, "reader", "reader-password");
    let link = "<a href=\"/device\">Log in a device</a>";
    let device = |c: &Console| c.get("/device").send().unwrap().status().as_u16();
    assert!(!boss.text("/account").contains(link));
    assert_eq!(device(&boss), 403);
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    assert!(!boss.text("/account").contains(link));
    s.pkgpod("settings set --device-login true");
    for c in [&boss, &reader] {
        let page = c.text("/");
        assert!(page.contains(link), "{page}");
        assert_eq!(device(c), 200);
    }
}
