// SPDX-License-Identifier: AGPL-3.0-only

//! Running a hook: a command on this host, a request to an HTTP
//! endpoint, or the built-in scanner. Each gives a [`HookResult`] and
//! never an error: what went wrong is its `failed`.
//!
//! A command is run with no shell, from a new empty directory, with an
//! environment of `PATH=/usr/bin:/bin` and `LANG=C.UTF-8` only, in a
//! process group of its own: past its time, or once it has ended, the
//! group is killed, so nothing it started outlives it. Its stdout is
//! read up to [`MAX_ANSWER`]; more is a failure.
//!
//! An HTTP hook is posted the same JSON through the server's Egress, at
//! a server admin's reach (hooks are theirs to define), with
//! `X-Pkgpod-Event`, `X-Pkgpod-Timestamp` and, with a secret,
//! `X-Pkgpod-Signature-256`: `sha256=` and the HMAC-SHA256 of
//! `<timestamp>.<body>`, as webhooks are signed. An answer that is not
//! a 2xx, or later than its time, is a failure.

use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use pkgpod_base::addr::{Address, Use};
use pkgpod_net::{Egress, Options, Scope};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};
use serde_json::Value;

use super::{Hook, HookInput, HookKind, HookResult, Verdict};
use crate::checks::{self, Finding, Limits};
use crate::ops::webhooks::signature;

/// The most of a hook's answer read: a command's stdout, an HTTP body.
pub const MAX_ANSWER: usize = 1 << 20;
/// The end of a command's stderr kept, to say why it failed.
const STDERR_TAIL: usize = 2 << 10;
/// What is kept of a hook's message, of each of a finding's fields and
/// of each note, in characters.
const MAX_TEXT: usize = 2000;
const MAX_FINDINGS: usize = 1000;
const MAX_NOTES: usize = 100;
/// How long the readers of a command's output are waited for after it
/// ended and its group was killed: a process that left the group may
/// hold them open.
const GRACE: Duration = Duration::from_secs(5);

/// Runs `hook` on `input`; a command or the scanner on a thread that
/// may block.
pub async fn run(hook: &Hook, input: &HookInput, egress: &Egress) -> HookResult {
    if let HookKind::Http { url, secret } = &hook.kind {
        return http(&hook.name, url, secret, hook.timeout, input, egress).await;
    }
    let (h, i) = (hook.clone(), input.clone());
    tokio::task::spawn_blocking(move || run_here(&h, &i))
        .await
        .unwrap_or_else(|e| HookResult::failure(&hook.name, format!("it stopped: {e}")))
}

/// Runs a command or the scanner here, blocking.
fn run_here(hook: &Hook, input: &HookInput) -> HookResult {
    match &hook.kind {
        HookKind::Command { argv } => command(&hook.name, argv, hook.timeout, input),
        HookKind::Scanner { verdict, limits } => scanner(&hook.name, input, *verdict, limits),
        HookKind::Http { .. } => HookResult::failure(&hook.name, "an HTTP hook is not run here"),
    }
}

/// `d` as told: seconds where it is whole ones, else milliseconds.
fn secs(d: Duration) -> String {
    if d.subsec_millis() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{} ms", d.as_millis())
    }
}

/// The first `max` characters of `s`.
fn cut(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The last `max` characters of `s`, trimmed.
fn last(s: &str, max: usize) -> String {
    let s = s.trim();
    let n = s.chars().count();
    s.chars().skip(n.saturating_sub(max)).collect()
}

/// Runs the command `argv` on `input`, for at most `timeout`.
pub fn command(name: &str, argv: &[String], timeout: Duration, input: &HookInput) -> HookResult {
    let fail = |why: String| HookResult::failure(name, why);
    let Some((program, args)) = argv.split_first() else {
        return fail("no command to run".into());
    };
    let mut body = match serde_json::to_vec(input) {
        Ok(b) => b,
        Err(e) => return fail(format!("its input: {e}")),
    };
    body.push(b'\n');
    let dir = match tempfile::Builder::new().prefix("pkgpod-hook-").tempdir() {
        Ok(d) => d,
        Err(e) => return fail(format!("a directory to run in: {e}")),
    };
    let spawned = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => return fail(format!("{program} could not be run: {e}")),
    };
    let pid = Pid::from_child(&child);
    if let Some(mut stdin) = child.stdin.take() {
        // A hook that does not read all of it has not failed for that.
        thread::spawn(move || {
            let _ = stdin.write_all(&body);
        });
    }
    let out = keep(child.stdout.take(), MAX_ANSWER, false);
    let err = keep(child.stderr.take(), STDERR_TAIL, true);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        // Waited for, not reaped: until it is, its group is its own.
        let ended = loop {
            let opts = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
            match rustix::process::waitid(WaitId::Pid(pid), opts) {
                Err(rustix::io::Errno::INTR) => continue,
                r => break r.is_ok(),
            }
        };
        let _ = tx.send(ended);
    });
    let timed_out = matches!(
        rx.recv_timeout(timeout),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    // What it started and left running goes with it; and it, if it
    // left its group.
    let _ = rustix::process::kill_process_group(pid, Signal::KILL);
    let _ = child.kill();
    let status = child.wait();
    // Its answer must be whole: a process that left its group and
    // keeps the output open would otherwise turn exit 0 into a pass.
    let stdout = out.recv_timeout(GRACE).ok();
    let (stderr, _) = err.recv_timeout(GRACE).unwrap_or_default();
    drop(dir);
    if timed_out {
        return fail(format!("timed out after {}", secs(timeout)));
    }
    let Some((stdout, over)) = stdout else {
        return fail("its output did not end".to_string());
    };
    let status = match status {
        Ok(s) => s,
        Err(e) => return fail(format!("could not be waited for: {e}")),
    };
    if over {
        return fail(format!("it wrote more than {} MiB", MAX_ANSWER >> 20));
    }
    if let Some(r) = answer(name, &stdout) {
        return r;
    }
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    let said = if stdout.trim().is_empty() {
        &stderr
    } else {
        &stdout
    };
    let verdict = match status.code() {
        Some(0) => Verdict::Pass,
        Some(1) => Verdict::Reject,
        Some(n) if stderr.trim().is_empty() => return fail(format!("exited with {n}")),
        Some(n) => return fail(format!("exited with {n}: {}", last(&stderr, 300))),
        None => {
            let sig = status.signal().unwrap_or(0);
            return fail(format!("killed by signal {sig}"));
        }
    };
    HookResult {
        hook: name.to_string(),
        verdict,
        message: last(said, MAX_TEXT),
        findings: Vec::new(),
        notes: Vec::new(),
        failed: None,
    }
}

/// Reads all `r` gives on a thread of its own, keeping the first `max`
/// bytes (or the last, `tail`); and whether there were more.
fn keep<R: Read + Send + 'static>(
    r: Option<R>,
    max: usize,
    tail: bool,
) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut kept, mut over) = (Vec::new(), false);
        if let Some(mut r) = r {
            let mut buf = [0u8; 8192];
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        kept.extend_from_slice(&buf[..n]);
                        if kept.len() > max {
                            over = true;
                            if tail {
                                kept.drain(..kept.len() - max);
                            } else {
                                kept.truncate(max);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send((kept, over));
    });
    rx
}

/// A hook's answer, when it wrote JSON with a `result` (all it wrote,
/// or what follows its log from the last line that starts with `{`):
/// None when it did not.
fn answer(name: &str, out: &[u8]) -> Option<HookResult> {
    let out = String::from_utf8_lossy(out);
    let out = out.trim();
    let v: Value = serde_json::from_str(out).ok().or_else(|| {
        let at = out.rfind("\n{")? + 1;
        serde_json::from_str(&out[at..]).ok()
    })?;
    let o = v.as_object()?;
    let result = o.get("result")?;
    let Some(verdict) = result.as_str().and_then(Verdict::parse) else {
        return Some(HookResult::failure(
            name,
            format!(
                "its result {} is none of pass, warn, quarantine, reject",
                cut(&result.to_string(), 100)
            ),
        ));
    };
    let findings = match o.get("findings") {
        Some(Value::Array(a)) => a.iter().filter_map(finding).take(MAX_FINDINGS).collect(),
        _ => Vec::new(),
    };
    let notes = match o.get("notes") {
        Some(Value::Array(a)) => a.iter().take(MAX_NOTES).map(text).collect(),
        Some(Value::Null) | None => Vec::new(),
        Some(v) => vec![text(v)],
    };
    Some(HookResult {
        hook: name.to_string(),
        verdict,
        message: o.get("message").map(text).unwrap_or_default(),
        findings,
        notes,
        failed: None,
    })
}

/// A value of a hook's answer as text: a string as it is, other JSON
/// as JSON, null as nothing.
fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => cut(s, MAX_TEXT),
        v => cut(&v.to_string(), MAX_TEXT),
    }
}

/// A finding of a hook's answer: an object of [`Finding`]'s fields
/// (`message` for `preview`), or a string.
fn finding(v: &Value) -> Option<Finding> {
    match v {
        Value::String(s) => Some(Finding {
            path: String::new(),
            line: None,
            rule: String::new(),
            preview: cut(s, MAX_TEXT),
        }),
        Value::Object(o) => {
            let s = |k: &str| o.get(k).map(text).unwrap_or_default();
            let preview = match o.get("preview") {
                Some(p) => text(p),
                None => s("message"),
            };
            Some(Finding {
                path: s("path"),
                line: o.get("line").and_then(Value::as_u64),
                rule: s("rule"),
                preview,
            })
        }
        _ => None,
    }
}

/// Posts `input` to `url`, signed with `secret` ("" for none), and
/// reads its answer within `timeout`.
pub async fn http(
    name: &str,
    url: &str,
    secret: &str,
    timeout: Duration,
    input: &HookInput,
    egress: &Egress,
) -> HookResult {
    let fail = |why: String| HookResult::failure(name, why);
    let addr = match Address::parse(url.trim(), Use::Webhook) {
        Ok(Address::Http(a)) => a,
        Ok(_) => return fail("a URL is http(s)://host/path".into()),
        Err(e) => return fail(e.to_string()),
    };
    let opts = Options::new(format!("pkgpod-hook/{}", pkgpod_base::version())).timeout(timeout);
    let client = match egress.client(Scope::Admin, &opts) {
        Ok(c) => c,
        Err(e) => return fail(format!("an HTTP client: {e}")),
    };
    let body = match serde_json::to_string(input) {
        Ok(b) => b,
        Err(e) => return fail(format!("its input: {e}")),
    };
    let time = pkgpod_base::now();
    let mut req = match client.post(&addr) {
        Ok(r) => r,
        Err(e) => return fail(e.to_string()),
    };
    req = req
        .header("content-type", "application/json")
        .header("x-pkgpod-event", input.event.as_str())
        .header("x-pkgpod-timestamp", time.to_string());
    if !secret.is_empty() {
        req = req.header("x-pkgpod-signature-256", signature(secret, time, &body));
    }
    let mut resp = match req.body(body).send().await {
        Ok(r) => r,
        Err(e) => return fail(unanswered(e, timeout)),
    };
    let status = resp.status();
    let mut got = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(c)) if got.len() + c.len() > MAX_ANSWER => {
                return fail(format!("it answered more than {} MiB", MAX_ANSWER >> 20));
            }
            Ok(Some(c)) => got.extend_from_slice(&c),
            Ok(None) => break,
            Err(e) => return fail(unanswered(e, timeout)),
        }
    }
    if !status.is_success() {
        let said = last(&String::from_utf8_lossy(&got), 300);
        let sep = if said.is_empty() { "" } else { ": " };
        return fail(format!("answered {}{sep}{said}", status.as_u16()));
    }
    answer(name, &got).unwrap_or_else(|| fail("its answer has no result".into()))
}

/// Why a request got no answer: its time ran out, the Egress refused
/// it (in its words), or the error and its causes, without the URL.
fn unanswered(e: reqwest::Error, timeout: Duration) -> String {
    if e.is_timeout() {
        return format!("timed out after {}", secs(timeout));
    }
    if let Some(r) = pkgpod_net::refused(&e) {
        return r.to_string();
    }
    let e = e.without_url();
    let mut why = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        why = format!("{why}: {c}");
        cause = c.source();
    }
    why
}

/// The built-in secret scanner as a hook: each file of `input` scanned
/// within `limits`. Findings count as `verdict`; a file not read whole
/// is a warning, each reason a note.
pub fn scanner(name: &str, input: &HookInput, verdict: Verdict, limits: &Limits) -> HookResult {
    let (mut findings, mut unread, mut files) = (Vec::new(), Vec::new(), 0);
    for f in &input.files {
        let label = if f.path.is_empty() { &f.name } else { &f.path };
        let s = checks::scan_file(&f.read_path, label, limits);
        files += s.files;
        findings.extend(s.findings);
        unread.extend(s.incomplete);
    }
    let message = match (findings.first(), &unread[..]) {
        (Some(f), _) => {
            let line = f.line.map(|l| format!(", line {l}")).unwrap_or_default();
            let at = format!("a {} in {}{line}", f.rule, f.path);
            match findings.len() {
                1 => format!("Found {at}"),
                n => format!("Found {n} secrets, the first {at}"),
            }
        }
        (None, []) if files == 1 => "No secrets found in 1 file".to_string(),
        (None, []) => format!("No secrets found in {files} files"),
        (None, [why, ..]) => format!("Not every file could be scanned: {why}"),
    };
    let verdict = Verdict::heaviest([
        if findings.is_empty() {
            Verdict::Pass
        } else {
            verdict
        },
        if unread.is_empty() {
            Verdict::Pass
        } else {
            Verdict::Warn
        },
    ]);
    HookResult {
        hook: name.to_string(),
        verdict,
        message,
        findings,
        notes: unread.iter().map(|w| format!("incomplete: {w}")).collect(),
        failed: None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use super::*;
    use crate::auth::TOKEN_PREFIX;
    use crate::hooks::HookFile;

    fn file(path: &str, read: &Path) -> HookFile {
        HookFile {
            path: path.into(),
            name: "hello".into(),
            version: "1.0.0".into(),
            sha256: "ab".repeat(32),
            size: 5,
            read_path: read.into(),
            url: None,
        }
    }

    fn input() -> HookInput {
        HookInput {
            event: "upload".into(),
            repo: "acme".into(),
            format: "files".into(),
            actor: "alice".into(),
            files: vec![file("hello-1.0.0.txt", Path::new("/nonexistent"))],
        }
    }

    fn sh(script: &str) -> HookResult {
        let argv = ["/bin/sh", "-c", script].map(String::from);
        command("check", &argv, Duration::from_secs(30), &input())
    }

    /// A command that leaves a process holding its output open has no
    /// whole answer: a failure, never the pass its exit 0 would say.
    #[test]
    fn command_whose_output_stays_open_fails() {
        let r = sh("setsid sleep 30 & sleep 1; exit 0");
        assert_eq!(r.failed.as_deref(), Some("its output did not end"));
    }

    #[test]
    fn commands_answer_by_their_exit_code() {
        let r = sh("cat >/dev/null; echo looks fine");
        assert_eq!(r.failed, None);
        assert_eq!(
            (r.verdict, r.message.as_str()),
            (Verdict::Pass, "looks fine")
        );
        let r = sh("cat >/dev/null; echo 'a licence not allowed' >&2; exit 1");
        assert_eq!(r.failed, None);
        assert_eq!(
            (r.verdict, r.message.as_str()),
            (Verdict::Reject, "a licence not allowed")
        );
        // Anything else is a failure, said with the end of stderr.
        let r = sh("echo 'no database' >&2; exit 3");
        assert_eq!(r.failed.as_deref(), Some("exited with 3: no database"));
        let r = sh("kill -9 $$");
        assert_eq!(r.failed.as_deref(), Some("killed by signal 9"));
        let r = command(
            "check",
            &["/nonexistent/hook".into()],
            Duration::from_secs(5),
            &input(),
        );
        let why = r.failed.unwrap();
        assert!(
            why.starts_with("/nonexistent/hook could not be run"),
            "{why}"
        );
        let r = command("check", &[], Duration::from_secs(5), &input());
        assert_eq!(r.failed.as_deref(), Some("no command to run"));
    }

    #[test]
    fn commands_answer_in_json() {
        let r = sh(
            r#"cat >/dev/null; echo checking; echo '{"result": "warn", "message": "an old dependency",
            "findings": [{"path": "a.txt", "line": 3, "rule": "cve", "message": "CVE-1"}, "plain", 7],
            "notes": "see the report"}'"#,
        );
        assert_eq!(r.failed, None);
        assert_eq!(
            (r.verdict, r.message.as_str()),
            (Verdict::Warn, "an old dependency")
        );
        assert_eq!(r.notes, ["see the report"]);
        assert_eq!(r.findings.len(), 2);
        assert_eq!(
            r.findings[0],
            Finding {
                path: "a.txt".into(),
                line: Some(3),
                rule: "cve".into(),
                preview: "CVE-1".into()
            }
        );
        assert_eq!(r.findings[1].preview, "plain");
        // Its JSON is its answer, whatever its exit code.
        let r = sh(r#"echo '{"result": "quarantine"}'; exit 1"#);
        assert_eq!((r.verdict, r.failed), (Verdict::Quarantine, None));
        let r = sh(r#"echo '{"result": "maybe"}'"#);
        assert_eq!(
            r.failed.as_deref(),
            Some(r#"its result "maybe" is none of pass, warn, quarantine, reject"#)
        );
        // More than it may write is a failure, not a pass.
        let r = sh("head -c 2000000 /dev/zero; exit 0");
        assert_eq!(r.failed.as_deref(), Some("it wrote more than 1 MiB"));
    }

    /// A command is given the upload on stdin, in an empty directory,
    /// and none of the server's environment.
    #[test]
    fn commands_get_the_input_and_nothing_else() {
        let r = sh(r#"read -r line
            case "$line" in *'"repo":"acme"'*'"read_path":"/nonexistent"'*) ;; *) exit 2;; esac
            [ "$PATH" = /usr/bin:/bin ] || exit 3
            [ "$LANG" = C.UTF-8 ] || exit 4
            [ -z "$HOME" ] || exit 5
            [ -z "$(ls -A)" ] || exit 6
            exit 0"#);
        assert_eq!((r.verdict, r.failed), (Verdict::Pass, None));
    }

    /// Past its time a command is killed, and what it started with it:
    /// a sleep left running would hold stdout open past the grace.
    #[test]
    fn a_command_past_its_time_is_killed_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = r#"sleep 30 & echo $! > "$1"; wait"#;
        let argv = [
            "/bin/sh",
            "-c",
            script,
            "sh",
            &pidfile.display().to_string(),
        ]
        .map(String::from);
        let t = Instant::now();
        let r = command("slow", &argv, Duration::from_millis(500), &input());
        assert_eq!(r.failed.as_deref(), Some("timed out after 500 ms"));
        assert!(t.elapsed() < GRACE, "{:?}", t.elapsed());
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        // Gone, or dead and not yet reaped by whoever took it in.
        let gone = || {
            std::fs::read_to_string(&stat).map_or(true, |s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z'))
            })
        };
        let t = Instant::now();
        while !gone() && t.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(gone(), "{stat} still runs");
    }

    /// A receiver on 127.0.0.1 that checks the signature: `quarantine`
    /// when it is good, `reject` when not.
    async fn receiver() -> String {
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        let check = |h: HeaderMap, body: String| async move {
            let time: i64 = h["x-pkgpod-timestamp"].to_str().unwrap().parse().unwrap();
            let sig = h
                .get("x-pkgpod-signature-256")
                .map(|v| v.to_str().unwrap().to_string());
            let input: HookInput = serde_json::from_str(&body).unwrap();
            let good = sig == Some(signature("s3cret", time, &body))
                && h["x-pkgpod-event"] == "upload"
                && h["content-type"] == "application/json"
                && input == self::input();
            let result = if good { "quarantine" } else { "reject" };
            axum::Json(
                serde_json::json!({"result": result, "message": "held", "notes": ["a note"]}),
            )
        };
        let app = axum::Router::new()
            .route("/check", post(check))
            .route(
                "/broken",
                post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "database down") }),
            )
            .route(
                "/slow",
                post(|| async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    "late"
                }),
            )
            .route("/text", post(|| async { "fine" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        at
    }

    #[tokio::test]
    async fn http_hooks_post_signed_json() {
        let at = receiver().await;
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let t = Duration::from_secs(30);
        let i = input();
        let r = http("scan", &format!("{at}/check"), "s3cret", t, &i, &egress).await;
        assert_eq!(r.failed, None);
        assert_eq!(
            (r.verdict, r.message.as_str()),
            (Verdict::Quarantine, "held")
        );
        assert_eq!(r.notes, ["a note"]);
        // Signed with another secret, or not at all: refused.
        let r = http("scan", &format!("{at}/check"), "other", t, &i, &egress).await;
        assert_eq!(r.verdict, Verdict::Reject);
        let r = http("scan", &format!("{at}/check"), "", t, &i, &egress).await;
        assert_eq!(r.verdict, Verdict::Reject);
        // Failures.
        let r = http("scan", &format!("{at}/broken"), "", t, &i, &egress).await;
        assert_eq!(r.failed.as_deref(), Some("answered 500: database down"));
        let r = http("scan", &format!("{at}/text"), "", t, &i, &egress).await;
        assert_eq!(r.failed.as_deref(), Some("its answer has no result"));
        let short = Duration::from_millis(500);
        let r = http("scan", &format!("{at}/slow"), "", short, &i, &egress).await;
        assert_eq!(r.failed.as_deref(), Some("timed out after 500 ms"));
        let r = http("scan", "ftp://127.0.0.1/", "", t, &i, &egress).await;
        assert!(r.failed.is_some());
        // A cloud metadata service is out of reach, as for webhooks.
        let r = http("scan", "http://169.254.169.254/", "", t, &i, &egress).await;
        let why = r.failed.unwrap();
        assert!(why.contains("an internal address"), "{why}");
    }

    /// A file holding a GitHub token, made now: no file holds one.
    fn leaky(dir: &Path) -> std::path::PathBuf {
        let part = &crate::auth::new_token()[TOKEN_PREFIX.len()..];
        let p = dir.join("leaky");
        std::fs::write(&p, format!("token = ghp_{part}\n")).unwrap();
        p
    }

    #[test]
    fn the_scanner_finds_and_holds() {
        let dir = tempfile::tempdir().unwrap();
        let clean = dir.path().join("clean");
        std::fs::write(&clean, "hello").unwrap();
        let mut i = input();
        i.files = vec![file("hello-1.0.0.txt", &clean)];
        let lim = Limits::default();
        let r = scanner("secrets", &i, Verdict::Quarantine, &lim);
        assert_eq!(
            (r.verdict, r.message.as_str()),
            (Verdict::Pass, "No secrets found in 1 file")
        );

        i.files.push(file("acme/.env", &leaky(dir.path())));
        let r = scanner("secrets", &i, Verdict::Quarantine, &lim);
        assert_eq!(r.verdict, Verdict::Quarantine);
        assert_eq!(r.message, "Found a github-token in acme/.env, line 1");
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].path, "acme/.env");
        // What findings count as is the repository's to say.
        let r = scanner("secrets", &i, Verdict::Warn, &lim);
        assert_eq!(r.verdict, Verdict::Warn);

        // A file not read whole is a warning.
        let small = Limits {
            file: 3,
            ..Limits::default()
        };
        i.files.truncate(1);
        let r = scanner("secrets", &i, Verdict::Quarantine, &small);
        assert_eq!(r.verdict, Verdict::Warn);
        let why = "hello-1.0.0.txt: larger than 3 bytes: only its start read";
        assert_eq!(r.message, format!("Not every file could be scanned: {why}"));
        assert_eq!(r.notes, [format!("incomplete: {why}")]);
    }

    /// `run` takes each kind where it runs.
    #[tokio::test]
    async fn run_runs_each_kind() {
        let egress = Egress::new(pkgpod_net::Allow::default(), None);
        let dir = tempfile::tempdir().unwrap();
        let mut i = input();
        i.files = vec![file("acme/.env", &leaky(dir.path()))];
        let hook = |kind| Hook {
            name: "h".into(),
            kind,
            timeout: Duration::from_secs(30),
        };
        let scan = hook(HookKind::Scanner {
            verdict: Verdict::Quarantine,
            limits: Limits::default(),
        });
        assert_eq!(run(&scan, &i, &egress).await.verdict, Verdict::Quarantine);
        let reject = hook(HookKind::Command {
            argv: ["/bin/sh", "-c", "exit 1"].map(String::from).to_vec(),
        });
        let r = run(&reject, &i, &egress).await;
        assert_eq!(
            (r.hook.as_str(), r.verdict, r.failed),
            ("h", Verdict::Reject, None)
        );
        let http = hook(HookKind::Http {
            url: "http://127.0.0.1:9/".into(),
            secret: String::new(),
        });
        assert!(run(&http, &i, &egress).await.failed.is_some());
    }
}
