// SPDX-License-Identifier: AGPL-3.0-only

//! The server's publish gate ([`pkgpod_engine::gate`]): a client's
//! upload to a hosted repository goes through the hooks it picks
//! (`hooks_before`) and, with `scan_secrets` on, the built-in secret
//! scanner (its findings counting as `scan_verdict`), all at once, each
//! within its time. The heaviest verdict holds; a hook that failed
//! counts as the repository's `hooks_on_failure` (reject unless it says
//! pass). An upload held, rejected or warned of is in the repository's
//! audit log; one held is told to webhooks too (`held`).
//!
//! A hook reads each file at its path in the store. An HTTP hook, which
//! may run elsewhere, is given a signed address for each too
//! (`GET /api/v1/hook-files/{sha256}?repo=&exp=&sig=`, [`file_url`]),
//! good for the hook's time and a minute more, which answers only a
//! file of a change being checked now ([`Checking`]) or of a held one.
//! That address is the server's `console_url`: without it an HTTP hook
//! is not added or tested, and one run fails ([`NO_CONSOLE_URL`]).
//!
//! The scanner reads the files of an upload as one, within one budget,
//! by its time (the most a hook may take). A file the OCI format says
//! is read alone (an image's layer, [`pkgpod_oci::GATE_ALONE`]) is read
//! within a budget of its own, by the same time; one it says is not
//! read ([`pkgpod_oci::GATE_UNREAD`]: a foreign layer) is given to no
//! hook, and the scanner warns of it ([`run::Apart`]). Every hook is
//! given an image's configs and layers as files, named
//! `<manifest path>!sha256:<hex>`. Of an index's push, a child a gate
//! judged already (passed, or warned of, as it was pushed by its digest
//! within a day) is left out with its config and layers, and so is one
//! held for review, the push held with it as that held change's checks
//! said (`oci_apart()`).
//!
//! A client is told of a refusal which hook refused it, or failed, and
//! the reason a hook gave ([`HookResult::told`]); the audit log has what
//! admins are told ([`HookResult::detail`]): why a hook failed, what a
//! command wrote.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use pkgpod_base::Digest;
use pkgpod_engine::gate::{Gate, Judged, Verdict as Said};
use pkgpod_engine::tree::{Change, Entry};
use pkgpod_engine::{Actor, Held, RepoInfo};
use pkgpod_proto::host::Host as _;
use serde_json::Value;

use super::run;
use super::{Hook, HookFile, HookInput, HookKind, HookResult, Verdict, defs, verdict_of};
use crate::App;
use crate::checks::Limits;

/// The scanner's name among a check's results.
pub const SCANNER: &str = "secrets";

/// How long a signed address of a file stays good past its hook's time.
const GRACE: i64 = 60;

/// Why an HTTP hook is not added, tested or run: it could not download
/// the files it checks.
pub const NO_CONSOLE_URL: &str = "an HTTP hook downloads the files it checks from the server's console_url, which is not set: set it first (pkgpod settings set --console-url)";

/// The files of the changes being checked now, which a hook may
/// download by a signed address: by repository and sha256, the file in
/// its store and how many checks name it.
#[derive(Default)]
pub struct Checking(Mutex<HashMap<(i64, Digest), (PathBuf, usize)>>);

/// Files named by a check while it runs ([`Checking::add`]).
struct Named<'a> {
    checking: &'a Checking,
    keys: Vec<(i64, Digest)>,
}

impl Drop for Named<'_> {
    fn drop(&mut self) {
        let mut m = self.checking.0.lock().unwrap_or_else(|e| e.into_inner());
        for k in &self.keys {
            if let Some(x) = m.get_mut(k) {
                x.1 -= 1;
                if x.1 == 0 {
                    m.remove(k);
                }
            }
        }
    }
}

impl Checking {
    /// Names `files` (sha256, path in the store) of repository `repo`
    /// while what is returned lives.
    fn add(&self, repo: i64, files: &[(Digest, PathBuf)]) -> Named<'_> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut keys = Vec::new();
        for (d, p) in files {
            let e = m.entry((repo, *d)).or_insert_with(|| (p.clone(), 0));
            e.1 += 1;
            keys.push((repo, *d));
        }
        Named {
            checking: self,
            keys,
        }
    }

    /// The file `sha256` of repository `repo` a check names now.
    pub fn path(&self, repo: i64, sha256: &Digest) -> Option<PathBuf> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&(repo, *sha256)).map(|x| x.0.clone())
    }
}

/// The gate the engine asks ([`pkgpod_engine::Engine::set_gate`]).
pub struct HookGate {
    pub app: Weak<App>,
}

impl Gate for HookGate {
    fn check(
        &self,
        repo: &RepoInfo,
        _items: &[(String, String)],
        changes: &[Change],
        actor: Actor<'_>,
    ) -> pkgpod_engine::Result<Judged> {
        let Some(app) = self.app.upgrade() else {
            return Err(pkgpod_engine::Error::Invalid(
                "the server is stopping".into(),
            ));
        };
        let oci = repo.format == "oci";
        let (read, held) = match oci {
            true => oci_apart(&app, repo, changes),
            false => (Cow::Borrowed(changes), Vec::new()),
        };
        let j = judge(&app, repo, &read, actor.name, held)?;
        if oci {
            oci_judged(&app, repo, &read, j.verdict);
        }
        let action = match j.verdict {
            Said::Reject => Some("upload rejected"),
            Said::Warn => Some("upload warned"),
            _ => None,
        };
        if let Some(action) = action {
            // What admins are told: a hook's own words too.
            let (message, warnings) = details(&j, on_failure(repo));
            let detail = match j.verdict {
                Said::Warn => warnings.join("; "),
                _ => message,
            };
            app.auth
                .audit_repo(actor.name, action, repo.id, &repo.name, &detail);
        }
        Ok(j)
    }

    /// Lane s (P11a): the built-in scanner alone, as a dry run's
    /// checks: no hook is called, nothing is recorded.
    fn dry_check(
        &self,
        repo: &RepoInfo,
        _items: &[(String, String)],
        changes: &[Change],
        actor: Actor<'_>,
    ) -> pkgpod_engine::Result<Judged> {
        let Some(app) = self.app.upgrade() else {
            return Err(pkgpod_engine::Error::Invalid(
                "the server is stopping".into(),
            ));
        };
        judge_with(&app, repo, changes, actor.name, Vec::new(), false)
    }

    fn held(&self, repo: &RepoInfo, id: i64, actor: &str, judged: &Judged) {
        if let Some(app) = self.app.upgrade() {
            let (message, _) = details(judged, on_failure(repo));
            let detail = format!("held change {id}: {message}");
            app.auth
                .audit_repo(actor, "upload held", repo.id, &repo.name, &detail);
            let summary = app
                .engine
                .held_one(id)
                .map(|h| h.summary)
                .unwrap_or_default();
            let told = serde_json::json!({
                "id": id, "summary": summary, "reason": judged.message, "actor": actor,
            });
            crate::ops::webhooks::emit_or_log(&app, "held", &repo.name, told);
        }
    }
}

/// The scanner's verdict on what it finds, as repository `r` says.
fn scan_verdict(r: &RepoInfo) -> Verdict {
    match r.setting_str("scan_verdict") {
        "warn" => Verdict::Warn,
        "reject" => Verdict::Reject,
        _ => Verdict::Quarantine,
    }
}

/// What a failed hook counts as in repository `r`.
fn on_failure(r: &RepoInfo) -> Verdict {
    match r.setting_str("hooks_on_failure") {
        "pass" => Verdict::Pass,
        _ => Verdict::Reject,
    }
}

/// The hooks repository `r` runs on an upload, and the results of
/// those it names that are not there (failures); without `hooks`, the
/// built-in scanner alone (lane s, P11a: a dry run's).
fn hooks_of(
    app: &App,
    r: &RepoInfo,
    hooks_too: bool,
) -> crate::Result<(Vec<Hook>, Vec<HookResult>)> {
    let (mut hooks, mut missing) = (Vec::new(), Vec::new());
    let named = match hooks_too {
        true => r.setting_list("hooks_before"),
        false => Vec::new(),
    };
    for name in named {
        match defs::load(app, &name)? {
            Some(h) => hooks.push(h),
            None => missing.push(HookResult::failure(&name, "there is no such hook")),
        }
    }
    let scan = r
        .settings
        .get("scan_secrets")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    if scan {
        hooks.push(Hook {
            name: SCANNER.into(),
            kind: HookKind::Scanner {
                verdict: scan_verdict(r),
                limits: Limits::default(),
            },
            // Its deadline: the most a hook may take.
            timeout: Duration::from_secs(defs::MAX_TIMEOUT as u64),
        });
    }
    Ok((hooks, missing))
}

/// Of an OCI push's gate input `files`, what the checks read
/// ([`pkgpod_oci::gate_apart`]), and the results they take instead of
/// reading the children left out as held. A child the push takes from
/// a held change is not read again: the push is held with it, as the
/// checks that held the oldest held change that puts it (its own push's)
/// said: those that held it, or one saying so where none can be read. A child the tree has is left out where a
/// gate let it be published within a day ([`judged_key`]) and no held
/// change's end refused it since ([`rejected_key`]). What is not found
/// so is read.
///
/// [`judged_key`]: pkgpod_oci::protocol::judged_key
/// [`rejected_key`]: pkgpod_oci::protocol::rejected_key
fn oci_apart<'a>(
    app: &App,
    r: &RepoInfo,
    files: &'a [Change],
) -> (Cow<'a, [Change]>, Vec<HookResult>) {
    use pkgpod_oci::protocol::{judged_key, rejected_key};
    let kv = app.kv(r);
    let mut held: Option<Vec<Held>> = None;
    let mut taken = HashSet::new();
    let mut results = Vec::new();
    let read = pkgpod_oci::gate_apart(files, |path, d, from_held| {
        if !from_held {
            return kv.has(&judged_key(d)) && !kv.has(&rejected_key(d));
        }
        // Read once, where a child is held; where they cannot be read,
        // none is found.
        let all = held.get_or_insert_with(|| app.engine.held_changes(r.id).unwrap_or_default());
        let puts = |h: &&Held| {
            h.changes
                .iter()
                .any(|c| c.path == path && matches!(c.new, Some(Entry::Blob { .. })))
        };
        let Some(h) = all.iter().find(puts) else {
            return false;
        };
        if taken.insert(h.id) {
            results.extend(held_by(h, path));
        }
        true
    });
    (Cow::Owned(read), results)
}

/// The results of the checks that held change `h`, which puts `path`,
/// was held by: those that said to hold it, else one of its own that
/// says it is held.
fn held_by(h: &Held, path: &str) -> Vec<HookResult> {
    let all: Vec<HookResult> =
        serde_json::from_value(h.verdicts["results"].clone()).unwrap_or_default();
    let mut out: Vec<HookResult> = all
        .into_iter()
        .filter(|x| x.failed.is_none() && x.verdict == Verdict::Quarantine)
        .collect();
    if out.is_empty() {
        out.push(HookResult {
            hook: format!("held change {}", h.id),
            verdict: Verdict::Quarantine,
            message: format!("{path} is held for review"),
            output: String::new(),
            findings: Vec::new(),
            notes: Vec::new(),
            failed: None,
        });
    }
    out
}

/// Records in OCI repository `r`'s state the manifests of `read` (what
/// its checks read of a push) as judged `v`: let be published (passed,
/// or warned of) for a day ([`JUDGED_KEPT`]), so the push of an index
/// that lists them leaves them out ([`oci_apart`]); else not. Where it
/// cannot be written (the server logs why), a child is read again.
///
/// [`JUDGED_KEPT`]: pkgpod_oci::protocol::JUDGED_KEPT
fn oci_judged(app: &App, r: &RepoInfo, read: &[Change], v: Said) {
    use pkgpod_oci::protocol::{JUDGED_KEPT, judged_key};
    let kv = app.kv(r);
    let until = pkgpod_base::now() + JUDGED_KEPT;
    for c in read {
        let Some((_, pkgpod_oci::MANIFESTS, name)) = pkgpod_oci::split_path(&c.path) else {
            continue;
        };
        // A config's or a layer's label names no digest alone.
        let Ok(d) = pkgpod_oci::parse_digest(name) else {
            continue;
        };
        let _ = match v {
            Said::Pass | Said::Warn => kv.put(&judged_key(&d), b"", Some(until)),
            Said::Quarantine | Said::Reject => kv.delete(&judged_key(&d)),
        };
    }
}

/// What the checks of repository `r` say of `changes` by `actor`: its
/// hooks and scanner run on the files they put, with `held`, results
/// taken as they are (an OCI index's held child's: `oci_apart()`).
pub fn judge(
    app: &Arc<App>,
    r: &RepoInfo,
    changes: &[Change],
    actor: &str,
    held: Vec<HookResult>,
) -> pkgpod_engine::Result<Judged> {
    judge_with(app, r, changes, actor, held, true)
}

/// [`judge`], with its hooks where `hooks_too`, else with the built-in
/// scanner alone.
fn judge_with(
    app: &Arc<App>,
    r: &RepoInfo,
    changes: &[Change],
    actor: &str,
    held: Vec<HookResult>,
    hooks_too: bool,
) -> pkgpod_engine::Result<Judged> {
    let f = app.engine.format(&r.format)?.clone();
    let store = r.store();
    let mut files = Vec::new();
    let mut named = Vec::new();
    let mut apart = run::Apart::default();
    // What the OCI format says of the files it gives (it builds their
    // meta itself): another format's entry may hold a package's own
    // words, never read as these.
    let oci = r.format == "oci";
    for c in changes {
        let Some(e @ Entry::Blob { sha256, size, meta }) = &c.new else {
            continue;
        };
        let said = |k: &str| meta.get(k).filter(|_| oci);
        if let Some(why) = said(pkgpod_oci::GATE_UNREAD).and_then(Value::as_str) {
            apart.unread.push(format!("{}: {why}", c.path));
            continue;
        }
        if said(pkgpod_oci::GATE_ALONE).and_then(Value::as_bool) == Some(true) {
            apart.alone.push(files.len());
        }
        let (name, version) = f
            .catalog(&c.path, e)
            .map(|it| (it.name, it.version))
            .or_else(|| f.package_of(&c.path, e).map(|n| (n, String::new())))
            .unwrap_or_default();
        let read = store.path(sha256);
        named.push((*sha256, read.clone()));
        files.push(HookFile {
            path: c.path.clone(),
            name,
            version,
            sha256: sha256.hex(),
            size: *size,
            read_path: read,
            url: None,
        });
    }
    if files.is_empty() {
        return Ok(match held.is_empty() {
            true => Judged::pass(),
            false => combine(held, on_failure(r)),
        });
    }
    let (hooks, mut results) =
        hooks_of(app, r, hooks_too).map_err(|e| pkgpod_engine::Error::Invalid(e.to_string()))?;
    let input = HookInput {
        event: "upload".into(),
        repo: r.name.clone(),
        format: r.format.clone(),
        actor: actor.to_string(),
        files,
    };
    let _named = app.hook_files.add(r.id, &named);
    results.extend(run_all(app, r.id, &hooks, &input, &apart));
    for x in held {
        if !results.contains(&x) {
            results.push(x);
        }
    }
    Ok(combine(results, on_failure(r)))
}

/// Runs `hooks` on `input`, all at once, each within its time: an HTTP
/// one through the server's runtime (failed where there is none), the
/// others on threads of their own; the scanner reading `apart` what it
/// says.
fn run_all(
    app: &Arc<App>,
    repo: i64,
    hooks: &[Hook],
    input: &HookInput,
    apart: &run::Apart,
) -> Vec<HookResult> {
    let rt = tokio::runtime::Handle::try_current().ok();
    let egress = app.egress();
    std::thread::scope(|s| {
        let running: Vec<_> = hooks
            .iter()
            .map(|h| {
                let (rt, egress) = (rt.clone(), egress.clone());
                let input = match h.kind {
                    HookKind::Http { .. } => with_urls(app, repo, input, h.timeout),
                    _ => Ok(input.clone()),
                };
                s.spawn(move || match (&h.kind, input) {
                    (_, Err(why)) => HookResult::failure(&h.name, why),
                    (HookKind::Http { url, secret }, Ok(input)) => match rt {
                        Some(rt) => {
                            rt.block_on(run::http(&h.name, url, secret, h.timeout, &input, &egress))
                        }
                        None => HookResult::failure(&h.name, "HTTP hooks run in the server alone"),
                    },
                    (HookKind::Command { argv }, Ok(input)) => {
                        run::command(&h.name, argv, h.timeout, &input)
                    }
                    (HookKind::Scanner { verdict, limits }, Ok(input)) => {
                        run::scan_upload(&h.name, &input, apart, *verdict, limits, h.timeout)
                    }
                })
            })
            .collect();
        running
            .into_iter()
            .zip(hooks)
            .map(|(j, h)| {
                j.join()
                    .unwrap_or_else(|_| HookResult::failure(&h.name, "it stopped"))
            })
            .collect()
    })
}

/// `input` with a signed address of each file, good for `timeout` and
/// [`GRACE`] more: none without a `console_url` ([`NO_CONSOLE_URL`]).
fn with_urls(
    app: &App,
    repo: i64,
    input: &HookInput,
    timeout: Duration,
) -> std::result::Result<HookInput, String> {
    let base = api_base(app).ok_or(NO_CONSOLE_URL)?;
    let mut i = input.clone();
    let exp = pkgpod_base::now() + timeout.as_secs() as i64 + GRACE;
    for f in &mut i.files {
        if let Ok(d) = f.sha256.parse::<Digest>() {
            f.url = file_url(app, &base, repo, &d, exp);
        }
    }
    Ok(i)
}

/// What admins are told of `j`, judged with failures counted as
/// `on_failure`: its message and its warnings, each in a hook's own
/// words ([`HookResult::detail`]), read again from its results.
fn details(j: &Judged, on_failure: Verdict) -> (String, Vec<String>) {
    let results: Vec<HookResult> = serde_json::from_value(j.results.clone()).unwrap_or_default();
    let (message, warnings) = lines(&results, on_failure, HookResult::detail);
    match message.is_empty() && warnings.is_empty() {
        true => (j.message.clone(), j.warnings.clone()),
        false => (message, warnings),
    }
}

/// Of `results`, failures counted as `on_failure`, the line `line` says
/// of the first that gave the heaviest verdict (none for a pass), and
/// of each that warned.
fn lines(
    results: &[HookResult],
    on_failure: Verdict,
    line: impl Fn(&HookResult) -> String,
) -> (String, Vec<String>) {
    let v = verdict_of(results, on_failure);
    let message = results
        .iter()
        .find(|r| v != Verdict::Pass && r.verdict_or(on_failure) == v)
        .map(&line)
        .unwrap_or_default();
    let warnings = results
        .iter()
        .filter(|r| r.verdict_or(on_failure) == Verdict::Warn)
        .map(&line)
        .collect();
    (message, warnings)
}

/// The verdict of `results`, a failed one counted as `on_failure`: the
/// heaviest; its message the first of those that gave it, each warning
/// a line, as the client is told them ([`HookResult::told`]).
pub fn combine(results: Vec<HookResult>, on_failure: Verdict) -> Judged {
    let v = verdict_of(&results, on_failure);
    let (message, warnings) = lines(&results, on_failure, |r| r.told(on_failure));
    Judged {
        verdict: match v {
            Verdict::Pass => Said::Pass,
            Verdict::Warn => Said::Warn,
            Verdict::Quarantine => Said::Quarantine,
            Verdict::Reject => Said::Reject,
        },
        message,
        results: serde_json::to_value(&results).unwrap_or_default(),
        warnings,
    }
}

/// The signature of a file's address: `sha256` of repository `repo`
/// until `exp`.
fn mac(app: &App, repo: i64, sha256: &Digest, exp: i64) -> Option<String> {
    let secret = app.keys.url_secret().ok()?;
    let msg = format!("hook-file\n{repo}\n{}\n{exp}", sha256.hex());
    let m = crate::mfa::hmac::sha256(&secret, msg.as_bytes());
    Some(m.iter().map(|b| format!("{b:02x}")).collect())
}

/// Where the API answers a hook that may run elsewhere: the console's
/// address, where it is set. The address the management listener is
/// bound to is none a hook elsewhere could reach.
fn api_base(app: &App) -> Option<String> {
    crate::ops::cli_dl::console_url(app).map(|u| u.trim_end_matches('/').to_string())
}

/// Refuses to add or test an HTTP hook while the server has no
/// `console_url` ([`NO_CONSOLE_URL`]).
pub fn http_hooks_reach(app: &App) -> crate::Result<()> {
    match api_base(app) {
        Some(_) => Ok(()),
        None => Err(crate::Error::Invalid(NO_CONSOLE_URL.into())),
    }
}

/// A signed address of file `sha256` of repository `repo` at `base`
/// (the API's), good until `exp`.
pub fn file_url(app: &App, base: &str, repo: i64, sha256: &Digest, exp: i64) -> Option<String> {
    let sig = mac(app, repo, sha256, exp)?;
    Some(format!(
        "{base}/api/v1/hook-files/{}?repo={repo}&exp={exp}&sig={sig}",
        sha256.hex()
    ))
}

/// Whether `sig` signs file `sha256` of repository `repo` until `exp`,
/// and that is not past.
pub fn file_signed(app: &App, repo: i64, sha256: &Digest, exp: i64, sig: &str) -> bool {
    exp >= pkgpod_base::now()
        && mac(app, repo, sha256, exp).is_some_and(|want| {
            want.len() == sig.len()
                && want
                    .bytes()
                    .zip(sig.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        })
}

/// The file `sha256` of repository `repo` a hook may read: one a check
/// names now, or one a held change of the repository puts.
pub fn hook_file(app: &App, repo: i64, sha256: &Digest) -> crate::Result<Option<PathBuf>> {
    if let Some(p) = app.hook_files.path(repo, sha256) {
        return Ok(Some(p));
    }
    let puts = app.engine.held_changes(repo)?.iter().any(|h| {
        h.changes
            .iter()
            .any(|c| matches!(&c.new, Some(Entry::Blob { sha256: d, .. }) if d == sha256))
    });
    if !puts {
        return Ok(None);
    }
    Ok(app
        .engine
        .repos()?
        .into_iter()
        .find(|r| r.id == repo)
        .map(|r| r.store().path(sha256)))
}
