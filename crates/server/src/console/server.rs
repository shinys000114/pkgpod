// SPDX-License-Identifier: AGPL-3.0-only

//! The Server pages' overview, sections and settings.

use super::*;

pub struct UsageRow {
    pub name: String,
    pub title: String,
    /// hosted, mirror, proxy, group, ...
    pub kind: &'static str,
    /// What all its versions take (each file once), a mirror's tree on
    /// disk, a proxy's cache; and what its current version takes, of a
    /// versioned repository.
    pub size: String,
    pub now: String,
    /// Its files, and the storage they are on (empty for a group).
    pub files: String,
    pub disk: String,
    /// The size in bytes, to sort by.
    pub bytes: u64,
}

/// One figure at a glance, linking to where it is seen whole.
pub struct Glance {
    pub label: String,
    pub value: String,
    /// ok, warn, bad, run, or nothing.
    pub state: &'static str,
    pub href: &'static str,
    /// What fixes it (doctor's), shown on hovering it.
    pub remedy: String,
}

/// The server at a glance: listeners, keys, doctor's quick checks
/// ([`crate::ops::doctor::quick`]: free space, one figure per filesystem
/// as last read; storages offline; the last garbage collection, scrub
/// and audit check, bad where one failed or found problems; the clock),
/// jobs and what was logged.
pub(crate) fn server_glance(app: &App, listeners: &[ListenerRow], keys: &[KeyRow]) -> Vec<Glance> {
    let mut g = Vec::new();
    let mut add = |label: String, value: String, state: &'static str, href: &'static str| {
        g.push(Glance {
            label,
            value,
            state,
            href,
            remedy: String::new(),
        })
    };
    let up = listeners.iter().filter(|l| l.ok).count();
    let failed: Vec<&str> = listeners
        .iter()
        .filter(|l| l.state.starts_with("failed"))
        .map(|l| l.name.as_str())
        .collect();
    add(
        "Listeners".to_string(),
        if failed.is_empty() {
            format!("{up} of {} running", listeners.len())
        } else {
            format!("{} failed", failed.join(", "))
        },
        if failed.is_empty() { "ok" } else { "bad" },
        "/admin/server/serving",
    );
    let missing = keys.iter().filter(|k| k.missing).count();
    add(
        "Signing keys".to_string(),
        match (keys.len(), missing) {
            (0, _) => "none".to_string(),
            (n, 0) => format!(
                "{n}, default {}",
                keys.iter()
                    .find(|k| k.default)
                    .map_or("-", |k| k.name.as_str())
            ),
            (n, m) => format!("{n}, {m} without its secret key"),
        },
        if keys.is_empty() || missing > 0 {
            "bad"
        } else {
            "ok"
        },
        "/admin/server/keys",
    );
    let day_ago = pkgpod_base::now() - 86400;
    let find = |state: &str| {
        let f = crate::jobs::Filter {
            state: Some(state.to_string()),
            ..Default::default()
        };
        crate::jobs::find(&app.db, &f, 1000).unwrap_or_default()
    };
    let active = find("active");
    let running = active.iter().filter(|j| j.state == "running").count();
    let queued = active.len() - running;
    let failed = find("failed")
        .iter()
        .filter(|j| j.finished.unwrap_or(0) > day_ago)
        .count();
    add(
        "Syncs and imports".to_string(),
        format!(
            "{running} running{}, {failed} failed in the last day",
            if queued > 0 {
                format!(", {queued} queued")
            } else {
                String::new()
            }
        ),
        if failed > 0 {
            "bad"
        } else if running > 0 {
            "run"
        } else {
            "ok"
        },
        if failed > 0 {
            "/admin/server/jobs?state=failed"
        } else {
            "/admin/server/jobs"
        },
    );
    // Doctor's quick checks, after the listeners and keys: each
    // filesystem (storages on one, and the data directory, share it),
    // the storages offline, the last runs, the clock; what fixes one,
    // on hovering it.
    let mut checks = Vec::new();
    for i in crate::ops::doctor::quick(app) {
        let (label, href) = match i.id.as_str() {
            "disk" => (format!("Free in {}", i.of), "/admin/server/storage"),
            "storage" if i.of.is_empty() => ("Storages".to_string(), "/admin/server/storage"),
            "storage" => (format!("Storage {}", i.of), "/admin/server/storage"),
            "gc" => (
                "Last garbage collection".to_string(),
                "/admin/server/storage",
            ),
            "scrub" => ("Last scrub".to_string(), "/admin/server/storage"),
            "audit" => ("Last audit check".to_string(), "/admin/server"),
            _ => ("Clock".to_string(), "/admin/server"),
        };
        checks.push(Glance {
            label,
            value: i.said,
            state: match i.level {
                crate::ops::doctor::Level::Ok => "ok",
                crate::ops::doctor::Level::Warn => "warn",
                crate::ops::doctor::Level::Fail => "bad",
            },
            href,
            remedy: i.remedy.unwrap_or_default(),
        });
    }
    g.splice(2..2, checks);
    // What was logged, a problem while it may still be one.
    let logged = crate::ops::logs::read(0, "warn", "", usize::MAX).entries;
    let errors: Vec<i64> = logged
        .iter()
        .filter(|e| e.level == "error")
        .map(|e| e.time / 1000)
        .collect();
    let bad_now = g.iter().any(|x| x.state == "bad");
    let warnings = logged.len() - errors.len();
    g.push(logged_glance(
        &errors,
        warnings,
        bad_now,
        pkgpod_base::now(),
    ));
    g
}

/// What was logged since the start, at a glance ([`logged_words`]).
fn logged_glance(errors: &[i64], warnings: usize, bad_now: bool, now: i64) -> Glance {
    let (value, state) = logged_words(errors, warnings, bad_now, now);
    Glance {
        label: "Logged since the start".to_string(),
        value,
        state,
        href: "/admin/server/logs?level=warn",
        remedy: String::new(),
    }
}

/// How long an error logged stays a problem of its own: after that, it
/// is past unless another check is bad.
const ERROR_CURRENT_SECS: i64 = 600;

/// What was logged since the start in words, and how it stands: the
/// errors' times (seconds, oldest first) and the warnings; whether
/// another check is bad now (`bad_now`). An error is a problem (bad)
/// while another check is bad, or for [`ERROR_CURRENT_SECS`] after the
/// last one; else it is said as past, when it was and cleared (an
/// offline storage adopted again, say), and needs no one.
fn logged_words(
    errors: &[i64],
    warnings: usize,
    bad_now: bool,
    now: i64,
) -> (String, &'static str) {
    let warned = plural(warnings, "warning");
    let Some(last) = errors.last() else {
        let state = if warnings == 0 { "ok" } else { "" };
        return (format!("0 errors, {warned}"), state);
    };
    if bad_now || now - last < ERROR_CURRENT_SECS {
        return (
            format!("{}, {warned}", plural(errors.len(), "error")),
            "bad",
        );
    }
    let at = clock_words(*last, now);
    let past = match errors.len() {
        1 => format!("1 error at {at}, cleared"),
        n => format!("{n} errors, the last at {at}, cleared"),
    };
    match warnings {
        0 => (past, ""),
        _ => (format!("{past}; {warned}"), ""),
    }
}

/// A count in words: `1 error`, `2 errors`.
pub(crate) fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

#[derive(Template, Default)]
#[template(path = "usage.html")]
pub(crate) struct UsagePart {
    /// The largest first.
    pub(crate) rows: Vec<UsageRow>,
    /// When it was counted, the time of day.
    pub(crate) counted: String,
    pub(crate) total: String,
    pub(crate) unique: String,
    pub(crate) saved: String,
    pub(crate) capped: bool,
    /// Since when a count runs (the time of day): the part says so and
    /// asks again until it ends; empty: a count's result.
    pub(crate) counting: String,
    /// Why the count failed (then nothing else is set).
    pub(crate) failed: String,
}

/// At most this many of a proxy's cached files are counted in Storage
/// use: each is read as a whole row, and all are held until counted.
const USAGE_CACHE_ROWS: usize = 100_000;

/// Disk use counts, a server's (by its data directory) one at a time:
/// since when one runs, and the last one's part, or why it failed.
#[derive(Default)]
struct Counts {
    running: Option<i64>,
    last: Option<std::result::Result<String, String>>,
}

fn counts() -> std::sync::MutexGuard<'static, HashMap<std::path::PathBuf, Counts>> {
    static C: std::sync::OnceLock<std::sync::Mutex<HashMap<std::path::PathBuf, Counts>>> =
        std::sync::OnceLock::new();
    C.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[derive(Deserialize, Default)]
pub(crate) struct UsageQ {
    /// Count again, though a count is kept.
    #[serde(default)]
    pub(crate) again: String,
    /// The page asking again while a count runs: it starts none, and
    /// a count that failed is shown, not tried again.
    #[serde(default)]
    pub(crate) poll: String,
}

/// How long a request waits for the count it starts: a small server's
/// is shown at once, a large one's when it ends (the part asks again).
const USAGE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Storage's disk use: the last count, or one started in the background
/// (none kept, or asked `again`) and shown if it ends within
/// [`USAGE_WAIT`]; while one runs, a part that says so and asks again
/// until it ends. A count of large mirrors' trees takes minutes, never
/// a request's.
pub(crate) async fn usage_part(State(app): St, v: Viewer, Query(q): Query<UsageQ>) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let key = app.cfg.data_dir.clone();
    let again = !q.again.is_empty() && q.again != "0";
    let poll = !q.poll.is_empty();
    let start = {
        let mut all = counts();
        let c = all.entry(key.clone()).or_default();
        let start = c.running.is_none()
            && match &c.last {
                None => true,
                Some(Ok(_)) => again,
                Some(Err(_)) => again || !poll,
            };
        if start {
            c.running = Some(pkgpod_base::now());
        }
        start
    };
    if start {
        let (app2, key2) = (app.clone(), key.clone());
        let task = pkgpod_proto::client::spawn_blocking(move || {
            // It runs no more however it ends, a panic too.
            struct Ended(std::path::PathBuf);
            impl Drop for Ended {
                fn drop(&mut self) {
                    counts().entry(self.0.clone()).or_default().running = None;
                }
            }
            let _ended = Ended(key2.clone());
            let last = match count_usage(&app2) {
                Ok(u) => u.render().map_err(|e| format!("template: {e}")),
                Err(e) => Err(told(e)),
            };
            counts().entry(key2).or_default().last = Some(last);
        });
        let _ = tokio::time::timeout(USAGE_WAIT, task).await;
    }
    let all = counts();
    let c = all.get(&key);
    match (c.and_then(|c| c.running), c.and_then(|c| c.last.clone())) {
        (Some(t), _) => render(&UsagePart {
            counting: when(Some(t)),
            ..UsagePart::default()
        }),
        (None, Some(Ok(html))) => Html(html).into_response(),
        (None, Some(Err(e))) => render(&UsagePart {
            failed: e,
            ..UsagePart::default()
        }),
        (None, None) => msg(false, panicked()),
    }
}

/// What each repository's content takes: its current version's blobs, all
/// its versions' (each blob counted once), a mirror's tree, a proxy's
/// cache; across hosted repositories and caches, what the shared store
/// saves ([`usage_part`]). Blocking.
fn count_usage(app: &App) -> Result<UsagePart> {
    let objects = app.engine.objects();
    let mut rows = Vec::new();
    let mut everyone: HashMap<pkgpod_base::Digest, u64> = HashMap::new();
    let (mut mirrors, mut hosted, mut capped) = (0u64, 0u64, false);
    for r in app.engine.repos()? {
        let row = |bytes: u64, now: String, files: usize| UsageRow {
            name: r.name.clone(),
            title: app
                .engine
                .format(&r.format)
                .map_or_else(|_| r.format.clone(), |f| f.title().to_string()),
            kind: r.kind.as_str(),
            size: crate::serving::human(bytes),
            now,
            files: files.to_string(),
            disk: r.storage.clone(),
            bytes,
        };
        if r.kind == Kind::Group {
            // It holds nothing: its members' are theirs.
            rows.push(UsageRow {
                size: String::new(),
                files: String::new(),
                disk: String::new(),
                ..row(0, String::new(), 0)
            });
            continue;
        }
        if r.kind == Kind::Proxy {
            // What it keeps is in the shared store, as hosted files.
            let mut blobs = HashMap::new();
            let cached = app.engine.cache_list(&r.name, "", USAGE_CACHE_ROWS + 1)?;
            capped |= cached.len() > USAGE_CACHE_ROWS;
            for c in cached.into_iter().take(USAGE_CACHE_ROWS) {
                if let Some(sha) = c.sha256 {
                    blobs.insert(sha, c.size);
                }
            }
            let bytes: u64 = blobs.values().sum();
            let files = blobs.len();
            hosted += bytes;
            everyone.extend(blobs);
            rows.push(row(bytes, String::new(), files));
            continue;
        }
        if r.kind == Kind::Mirror {
            let (mut n, mut bytes, mut files) = (0u64, 0u64, 0usize);
            let mut stack = vec![r.tree_dir()];
            while let Some(d) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&d) else {
                    continue;
                };
                for e in rd.flatten() {
                    n += 1;
                    if n > 500_000 {
                        capped = true;
                        break;
                    }
                    match e.file_type() {
                        Ok(t) if t.is_dir() => stack.push(e.path()),
                        Ok(t) if t.is_file() => {
                            files += 1;
                            bytes += e.metadata().map(|m| m.len()).unwrap_or(0)
                        }
                        _ => {}
                    }
                }
            }
            mirrors += bytes;
            rows.push(row(bytes, String::new(), files));
            continue;
        }
        let sum = |roots: &[pkgpod_base::Digest]| -> Result<HashMap<pkgpod_base::Digest, u64>> {
            let mut seen = HashSet::new();
            let mut blobs = HashMap::new();
            for root in roots {
                objects.reach(root, &mut seen, &mut |e| {
                    if let Entry::Blob { sha256, size, .. } = e {
                        blobs.insert(*sha256, *size);
                    }
                })?;
            }
            Ok(blobs)
        };
        let cur: Vec<_> = app
            .engine
            .current(&r)?
            .map(|v| vec![v.root, v.served()])
            .unwrap_or_default();
        let all: Vec<_> = app
            .engine
            .versions(&r.name)?
            .into_iter()
            .flat_map(|v| [v.root, v.served()])
            .collect();
        let now = sum(&cur)?;
        let every = sum(&all)?;
        let bytes: u64 = every.values().sum();
        let files = every.len();
        hosted += bytes;
        everyone.extend(every);
        rows.push(row(bytes, crate::serving::human(now.values().sum()), files));
    }
    rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    // A blob two repositories have is stored once.
    let unique: u64 = everyone.values().sum();
    Ok(UsagePart {
        rows,
        counted: when(Some(pkgpod_base::now())),
        total: crate::serving::human(unique + mirrors),
        unique: crate::serving::human(unique),
        saved: crate::serving::human(hosted.saturating_sub(unique)),
        capped,
        ..UsagePart::default()
    })
}

// ---- server ----

pub struct ListenerRow {
    pub name: String,
    pub addr: String,
    /// http or https.
    pub serves: String,
    pub state: String,
    pub ok: bool,
}

/// A host as the Server page lists it, with its page.
pub struct HostRow {
    pub host: String,
    pub url: String,
    pub repos: usize,
    pub root_repo: String,
    pub title: String,
    pub header: String,
    pub footer: String,
    pub updated: String,
}

/// A webhook as the Server page lists it, with its last deliveries.
pub struct HookRow {
    pub name: String,
    pub kind: String,
    pub url: String,
    pub events: String,
    pub repos: String,
    pub all_repos: bool,
    pub active: bool,
    pub has_secret: bool,
    /// (id, event, state, status or error, when)
    pub deliveries: Vec<(i64, String, String, String, String)>,
}

/// A trust rule as the Server page lists it.
pub struct TrustRow {
    pub name: String,
    /// No user: its tokens write to its repositories only.
    pub publisher: bool,
    /// The viewer may change or remove it (set where it is shown).
    pub can_change: bool,
    /// The claims a line each (and the issuer, when not GitHub's).
    pub trusts: Vec<String>,
    pub user: String,
    /// The repositories the viewer may read, the others counted.
    pub repos: String,
    pub token: String,
    pub used: String,
}

pub struct KeyRow {
    pub name: String,
    pub fingerprint: String,
    pub uid: String,
    pub default: bool,
    pub missing: bool,
    /// Its rotation, while one runs: the key that takes its place, and
    /// when ([`crate::auth::keys::Rotation`]); empty for none.
    pub rotates_to: String,
    /// The key it takes the place of, at the end of that one's rotation;
    /// empty for none.
    pub rotates_from: String,
    /// When the rotation it is in ends, and whether that is past (the
    /// republish check, hourly, then puts the next key in its place).
    pub rotation_ends: String,
    pub rotation_over: bool,
}

pub struct AuditRow {
    pub when: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

pub(crate) fn audit_row(a: &Value) -> AuditRow {
    AuditRow {
        when: when(a["time"].as_i64()),
        actor: s(&a["actor"]),
        action: s(&a["action"]),
        target: s(&a["target"]),
        detail: s(&a["detail"]),
    }
}

/// A GitHub Actions workflow that publishes to `r` with trusted
/// publishing, as this server is reached (`base`) and as the format
/// uploads: the action, or the commands by hand.
pub(crate) fn ci_example(app: &App, base: &str, r: Option<&pkgpod_engine::RepoInfo>) -> String {
    let name = r.map_or("<repository>".to_string(), |r| r.name.clone());
    let format = r.map_or("", |r| r.format.as_str());
    let first = |r: &pkgpod_engine::RepoInfo| usage_places(app, r).into_iter().next();
    let (files, with, by_hand): (&str, Vec<String>, Vec<String>) = match (format, r) {
        ("deb", Some(r)) => {
            let dists = usage_places(app, r);
            let d = Some(deb_default_dist(app, r, &dists))
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| "<dist>".into());
            (
                "dist/*.deb",
                vec![format!("params: dists={d}")],
                vec![format!("-s dists={d}")],
            )
        }
        ("rpm", Some(r)) => {
            let g = first(r).unwrap_or_else(|| "<group>".into());
            (
                "dist/*.rpm",
                vec![format!("params: group={g}")],
                vec![format!("-s group={g}")],
            )
        }
        ("files", _) => (
            "dist/*",
            vec![
                "path: builds/${{ github.sha }}/".into(),
                "link: builds/latest".into(),
            ],
            vec![
                "-s path=builds/${{ github.sha }}/".into(),
                "-s link=builds/latest".into(),
            ],
        ),
        _ => ("dist/*", Vec::new(), Vec::new()),
    };
    let action = crate::ops::cli_dl::ci_action(app).unwrap_or_else(|| {
        "<owner>/pkgpod@master   # the pkgpod action: set its place below".into()
    });
    let mut s = format!(
        "permissions:\n  id-token: write   # the job may ask GitHub for its OIDC token\n  contents: read\n\
         steps:\n  - uses: actions/checkout@v4\n  - uses: {action}\n    with:\n      \
         url: {base}\n      repository: {name}\n      files: {files}\n"
    );
    for w in &with {
        s.push_str(&format!("      {w}\n"));
    }
    s.push_str(&format!(
        "# or by hand:\n  - run: |\n      curl -fsSL {base}/cli/install.sh | sh\n      \
         pkgpod --url {base} login --oidc\n      pkgpod upload {name} {files}{}\n",
        by_hand.iter().map(|x| format!(" {x}")).collect::<String>()
    ));
    s
}

/// Trust rules as the console lists them to `c`: all, or those for
/// `repo`, each naming the repositories `c` may read, the others
/// counted ([`api::rule_repos`]).
pub(crate) fn trust_rows(app: &App, c: &Caller, repo: Option<&str>) -> Result<Vec<TrustRow>> {
    Ok(crate::auth::oidc::rules(app)?
        .into_iter()
        .filter(|r| repo.is_none_or(|x| r.repos.iter().any(|y| y == x)))
        .map(|r| TrustRow {
            repos: {
                let (shown, hidden) = api::rule_repos(app, c, &r);
                let s = if hidden == 1 { "y" } else { "ies" };
                match (shown.is_empty(), hidden) {
                    (_, 0) => shown.join(", "),
                    (true, n) => format!("{n} repositor{s}"),
                    (false, n) => format!("{} and {n} other repositor{s}", shown.join(", ")),
                }
            },
            publisher: r.user.is_empty(),
            can_change: true,
            trusts: (r.issuer != crate::auth::oidc::GITHUB)
                .then(|| format!("issuer {}", r.issuer))
                .into_iter()
                .chain(r.claims.iter().map(|(k, v)| format!("{k}={v}")))
                .collect(),
            user: r.user,
            token: format!(
                "{} min{}",
                r.minutes,
                if r.write { ", writes" } else { ", reads" }
            ),
            used: when(r.used),
            name: r.name,
        })
        .collect())
}

/// What fills the trust rule form when a rule's name is picked: its
/// claims back in the form's fields.
pub(crate) fn trust_prefill(app: &App) -> Result<String> {
    let mut m = serde_json::Map::new();
    for r in crate::auth::oidc::rules(app)? {
        let mut claims = r.claims.clone();
        let github = claims.remove("repository").unwrap_or_default();
        let workflow = match claims.remove("workflow_ref") {
            Some(w) => {
                let short = w
                    .strip_prefix(&format!("{github}/.github/workflows/"))
                    .and_then(|w| w.strip_suffix("@*"));
                match short {
                    Some(s) => s.to_string(),
                    None => {
                        claims.insert("workflow_ref".into(), w);
                        String::new()
                    }
                }
            }
            None => String::new(),
        };
        let take = |c: &mut std::collections::BTreeMap<String, String>, k: &str| {
            c.remove(k).unwrap_or_default()
        };
        let reff = take(&mut claims, "ref");
        let environment = take(&mut claims, "environment");
        let other: Vec<String> = claims.iter().map(|(k, v)| format!("{k}={v}")).collect();
        m.insert(
            r.name.clone(),
            json!({
                "github": github, "workflow": workflow, "ref": reff,
                "environment": environment, "user": r.user, "repos": r.repos,
                "minutes": r.minutes, "read_only": !r.write,
                "issuer": if r.issuer == crate::auth::oidc::GITHUB { String::new() } else { r.issuer.clone() },
                "audience": r.audience,
                "claims": other.join("\n"),
            }),
        );
    }
    Ok(Value::Object(m).to_string())
}

/// Webhooks as the console lists them: all, or those that send what
/// happens to `repo` (its own and every repository's).
pub(crate) fn hook_rows(app: &App, repo: Option<&str>) -> Result<Vec<HookRow>> {
    Ok(crate::ops::webhooks::hooks(app)?
        .into_iter()
        .filter(|h| repo.is_none_or(|x| h.repos.is_empty() || h.repos.iter().any(|y| y == x)))
        .map(|h| HookRow {
            deliveries: crate::ops::webhooks::deliveries(app, &h.name, 8)
                .unwrap_or_default()
                .iter()
                .map(|d| {
                    (
                        d["id"].as_i64().unwrap_or(0),
                        s(&d["event"]),
                        s(&d["state"]),
                        match (d["status"].as_i64(), d["error"].as_str()) {
                            (_, Some(e)) if !e.is_empty() => e.to_string(),
                            (Some(st), _) => st.to_string(),
                            _ => String::new(),
                        },
                        when(d["done"].as_i64().or(d["created"].as_i64())),
                    )
                })
                .collect(),
            events: h.events.join(", "),
            all_repos: h.repos.is_empty(),
            repos: if h.repos.is_empty() {
                "every repository".into()
            } else {
                h.repos.join(", ")
            },
            name: h.name,
            kind: h.kind,
            url: h.url,
            active: h.active,
            has_secret: h.has_secret,
        })
        .collect())
}

/// What fills the webhook form when a webhook's name is picked.
pub(crate) fn hook_prefill(app: &App) -> Result<String> {
    let mut m = serde_json::Map::new();
    for h in crate::ops::webhooks::hooks(app)? {
        m.insert(
            h.name.clone(),
            json!({
                "url": h.url, "kind": h.kind, "events": h.events,
                "template": h.template, "content_type": h.content_type,
                "repos": if h.repos.is_empty() { vec!["*".to_string()] } else { h.repos.clone() },
                "disabled": !h.active, "secret": "",
            }),
        );
    }
    Ok(Value::Object(m).to_string())
}

/// The repositories ticked in a form (`repos`, repeated); a webhook's
/// "*" is every repository (an empty list), nothing ticked is refused.
pub(crate) fn picked_repos(form: &[(String, String)], every: bool) -> Result<Vec<String>> {
    let mut v: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "repos")
        .flat_map(|(_, v)| v.split([',', ' ']))
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(String::from)
        .collect();
    v.dedup();
    if every && v.iter().any(|r| r == "*") {
        return Ok(Vec::new());
    }
    if v.is_empty() {
        return Err(Error::Invalid(if every {
            "tick the repositories, or every repository".into()
        } else {
            "tick the repositories its tokens are for".into()
        }));
    }
    Ok(v)
}

#[derive(Template)]
#[template(path = "server.html")]
pub(crate) struct ServerPage {
    pub(crate) s: Shell,
    /// The section shown: status, serving, storage, keys, publishing,
    /// hooks, audit.
    pub(crate) tab: &'static str,
    /// Health's part ([`StatusPart`]), drawn.
    pub(crate) status: String,
    pub(crate) listener_prefill: String,
    pub(crate) listeners: Vec<ListenerRow>,
    pub(crate) keys: Vec<KeyRow>,
    pub(crate) storages: Vec<(String, String)>,
    pub(crate) audit: Vec<AuditRow>,
    pub(crate) data_dir: String,
    pub(crate) management: String,
    pub(crate) downloads_days: i64,
    pub(crate) syncs_per_storage: i64,
    pub(crate) trust: Vec<TrustRow>,
    pub(crate) trust_users: Vec<String>,
    pub(crate) repo_names: Vec<String>,
    /// The forms' repositories: picked (empty), or this one.
    pub(crate) fixed_repo: String,
    /// The trust rule form offers a user and other issuers (server admins).
    pub(crate) as_user: bool,
    /// A workflow that publishes here, with this server's address.
    pub(crate) ci_example: String,
    /// The settings it is made with ("": not set).
    pub(crate) console_url: String,
    pub(crate) ci_action: String,
    /// Where a public repository's address sends a browser: its own
    /// page ("own") or the console's ("console").
    pub(crate) public_pages: String,
    pub(crate) trust_prefill: String,
    pub(crate) hook_prefill: String,
    pub(crate) hooks: Vec<HookRow>,
    pub(crate) hosts: Vec<HostRow>,
    /// (address, host) of each host's `mirrors.json`.
    pub(crate) mirror_json: Vec<(String, String)>,
    /// Storage's upkeep: the last cleanup, full check and backup.
    pub(crate) gc: Upkeep,
    pub(crate) scrub: Upkeep,
    pub(crate) backup: Upkeep,
    /// Where backups go ("": not set).
    pub(crate) backup_dir: String,
    /// Hooks' part ([`super::server_hooks::HooksPart`]), drawn.
    pub(crate) server_hooks: String,
}

/// The Server pages' sections other than Health (jobs and logs have
/// their own pages).
pub(crate) const SERVER_TABS: [&str; 7] = [
    "serving",
    "storage",
    "keys",
    "publishing",
    "hooks",
    "audit",
    // Lane k (P12a).
    "branding",
];

/// A line of Storage's upkeep: how its last run went, in words, and
/// the job that runs it now or ran it last.
#[derive(Default)]
pub struct Upkeep {
    /// ok, bad, run, or nothing.
    pub state: &'static str,
    pub words: String,
    pub job: Option<i64>,
}

/// The last run of `task` (the daily run's, or one asked for) in
/// words, and the newest job of `kind` (none for a cleanup, which runs
/// in the request): running, or how it ended. Blocking.
fn upkeep_of(app: &App, task: crate::ops::runs::Task, kind: Option<&str>) -> Upkeep {
    use crate::ops::runs::Outcome;
    let job = kind.and_then(|k| {
        let f = crate::jobs::Filter {
            kind: Some(k.to_string()),
            ..Default::default()
        };
        crate::jobs::find(&app.db, &f, 1).ok()?.into_iter().next()
    });
    if let Some(j) = job
        .as_ref()
        .filter(|j| j.state == "running" || j.state == "queued")
    {
        return Upkeep {
            state: "run",
            words: format!(
                "Running now, since {}.",
                when(j.started.or(Some(j.created)))
            ),
            job: Some(j.id),
        };
    }
    let run = crate::ops::runs::last(&app.db, task).ok().flatten();
    let (state, words) = match run {
        None => (
            "",
            "None yet: the daily run does one, from an hour after the start.".to_string(),
        ),
        Some(r) => {
            let at = when(Some(r.time));
            match r.outcome {
                Outcome::Ok if r.detail.is_empty() => ("ok", format!("Last at {at}: ok.")),
                Outcome::Ok => ("ok", format!("Last at {at}: {}.", r.detail)),
                Outcome::Problems => (
                    "bad",
                    format!("Last at {at}, found problems: {}.", r.detail),
                ),
                Outcome::Failed => ("bad", format!("Last at {at}, failed: {}.", r.detail)),
            }
        }
    };
    Upkeep {
        state,
        words,
        job: job.map(|j| j.id),
    }
}

/// The last backup's job in words: none, running, or how it ended.
/// Blocking.
fn backup_upkeep(app: &App) -> Upkeep {
    let f = crate::jobs::Filter {
        kind: Some(crate::jobs::BACKUP.to_string()),
        ..Default::default()
    };
    let Some(j) = crate::jobs::find(&app.db, &f, 1)
        .ok()
        .and_then(|l| l.into_iter().next())
    else {
        return Upkeep {
            state: "",
            words: "None made yet.".into(),
            job: None,
        };
    };
    let summary = j.summary.lines().next().unwrap_or("").trim().to_string();
    let (state, words) = match j.state.as_str() {
        "running" | "queued" => (
            "run",
            format!(
                "Running now, since {}.",
                when(j.started.or(Some(j.created)))
            ),
        ),
        "ok" => (
            "ok",
            format!(
                "Last at {}: {}.",
                when(j.finished),
                if summary.is_empty() { "ok" } else { &summary }
            ),
        ),
        st => (
            "bad",
            format!(
                "Last at {}, {st}{}.",
                when(j.finished.or(j.started)),
                if summary.is_empty() {
                    String::new()
                } else {
                    format!(": {summary}")
                }
            ),
        ),
    };
    Upkeep {
        state,
        words,
        job: Some(j.id),
    }
}

/// Starts a full check of every stored file, a job of the server's.
pub(crate) async fn server_check(State(app): St, v: Viewer) -> Response {
    match api::check_all(State(app), v.who()).await {
        Ok((_, Json(j))) => msg(
            true,
            format!(
                "Full check started: job {}. Activity shows how it goes.",
                s(&j["job"])
            ),
        ),
        Err(e) => err_part(e),
    }
}

/// Starts a backup into a new directory of `backup_dir`, a job of the
/// server's.
pub(crate) async fn server_backup(State(app): St, v: Viewer) -> Response {
    match api::backup_start(State(app), v.who()).await {
        Ok((_, Json(j))) => msg(
            true,
            format!(
                "Backup started: job {}. Activity shows how it goes.",
                s(&j["job"])
            ),
        ),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn server_page(State(app): St, v: Viewer, headers: HeaderMap) -> Response {
    let s = v.shell("server").await;
    page(s, server_tab_page(app, v, headers, "status").await)
}

/// One check of Health: how it stands, in words, what fixes it and
/// where that is done.
pub struct Check {
    pub name: String,
    /// ok, warn, bad, run, or info.
    pub state: &'static str,
    pub text: String,
    pub remedy: String,
    pub href: String,
    pub action: &'static str,
}

/// Health's part, drawn again every 15 seconds: the checks that read
/// nothing from outside (doctor's quick ones, the listeners, keys, read
/// caches, jobs and log), those that need someone first. The jobs
/// running and ended are in Activity.
#[derive(Template)]
#[template(path = "server_status.html")]
pub(crate) struct StatusPart {
    pub(crate) checks: Vec<Check>,
    /// How many need someone: not ok, nor a note.
    pub(crate) needing: usize,
    pub(crate) version: &'static str,
    pub(crate) up: String,
}

/// Where a check's page is, in words: the section's name.
fn action_of(href: &str) -> &'static str {
    match href.split('?').next().unwrap_or("") {
        "/admin/server/serving" => "Addresses",
        "/admin/server/keys" => "Signing keys",
        "/admin/server/storage" => "Storage",
        "/admin/server/jobs" => "Jobs",
        "/admin/server/logs" => "Logs",
        "/admin/server/publishing" => "Webhooks and publishing",
        _ => "",
    }
}

/// How many of `checks` need someone: those neither ok nor a note.
fn needing(checks: &[Check]) -> usize {
    checks
        .iter()
        .filter(|c| c.state == "bad" || c.state == "warn")
        .count()
}

/// The worst first, in the order they came.
fn worst_first(checks: &mut [Check]) {
    checks.sort_by_key(|c| match c.state {
        "bad" => 0,
        "warn" => 1,
        _ => 2,
    });
}

/// The checks of `items` (doctor's findings) as Health lists them, each
/// linked where it is seen whole. An upstream's key apt warns of is a
/// note: its maintainers renew it, not this server's admins.
fn checks_of(items: Vec<crate::ops::doctor::Item>) -> Vec<Check> {
    use crate::ops::doctor::Level;
    items
        .into_iter()
        .map(|i| {
            let href = match i.id.as_str() {
                "disk" | "storage" | "gc" | "scrub" | "cache" => "/admin/server/storage",
                "listener" | "tls" | "address" => "/admin/server/serving",
                "key" => "/admin/server/keys",
                "hooks" | "webhook" => "/admin/server/publishing",
                "jobs" | "job" => "/admin/server/jobs",
                _ => "",
            };
            Check {
                name: match (i.id.as_str(), i.of.as_str()) {
                    ("keyring", "") => "upstream keys".to_string(),
                    ("keyring", of) => format!("upstream key of {of}"),
                    (_, "") => i.id.clone(),
                    (id, of) => format!("{id} {of}"),
                },
                state: match i.level {
                    Level::Ok => "ok",
                    Level::Warn if i.id == "keyring" => "info",
                    Level::Warn => "warn",
                    Level::Fail => "bad",
                },
                text: i.said,
                remedy: i.remedy.unwrap_or_default(),
                action: action_of(href),
                href: href.to_string(),
            }
        })
        .collect()
}

/// Health's part. Blocking.
pub(crate) fn status_part_of(app: &App) -> StatusPart {
    let mut checks: Vec<Check> = server_glance(app, &listener_rows(app), &key_rows(app))
        .into_iter()
        .map(check_of)
        .collect();
    let mut cache = checks_of(crate::ops::cache::doctor(app));
    for c in &mut cache {
        c.name = c.name.replacen("cache", "Read cache", 1);
    }
    checks.extend(cache);
    worst_first(&mut checks);
    StatusPart {
        needing: needing(&checks),
        checks,
        version: pkgpod_base::version(),
        up: took(pkgpod_base::now() - app.started),
    }
}

/// A figure at a glance as Health lists it: one that is neither ok nor
/// a problem (a past error, warnings) a note.
fn check_of(g: Glance) -> Check {
    Check {
        name: g.label,
        state: if g.state.is_empty() { "info" } else { g.state },
        text: g.value,
        remedy: g.remedy,
        action: action_of(g.href),
        href: g.href.to_string(),
    }
}

/// Health's part alone (what Health asks for again every 15 seconds),
/// to server admins.
pub(crate) async fn server_status(State(app): St, v: Viewer) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    match pkgpod_proto::client::spawn_blocking(move || status_part_of(&app)).await {
        Ok(p) => render(&p),
        Err(_) => msg(false, panicked()),
    }
}

#[derive(Template)]
#[template(path = "server_doctor.html")]
pub(crate) struct DoctorPart {
    pub(crate) checks: Vec<Check>,
    pub(crate) needing: usize,
}

/// Every check of the running server, as `GET /api/v1/doctor` makes
/// them (its database read whole, every upstream asked): when asked.
pub(crate) async fn server_doctor(State(app): St, v: Viewer) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let mut checks = checks_of(crate::ops::doctor::running(&app).await);
    worst_first(&mut checks);
    render(&DoctorPart {
        needing: needing(&checks),
        checks,
    })
}

/// The serving listeners as the Server page lists them, each with how
/// it stands.
pub(crate) fn listener_rows(app: &App) -> Vec<ListenerRow> {
    crate::ops::listeners::list(&app.db)
        .unwrap_or_default()
        .into_iter()
        .map(|l| {
            let running = app.listeners.is_running(&l.name);
            let state = if running {
                "running".to_string()
            } else if app.listeners.is_starting(&l.name) {
                "starting".into()
            } else if let Some(e) = app.listeners.error(&l.name) {
                format!("failed: {e}")
            } else if !l.enabled {
                "disabled".into()
            } else {
                "stopped".into()
            };
            ListenerRow {
                serves: if l.cert.is_empty() { "http" } else { "https" }.into(),
                name: l.name,
                addr: l.addr,
                state,
                ok: running,
            }
        })
        .collect()
}

/// The signing keys as the Server page lists them, each with the
/// rotation it is in (as the old key or the next one).
pub(crate) fn key_rows(app: &App) -> Vec<KeyRow> {
    let keys = app.keys.list().unwrap_or_default();
    let now = pkgpod_base::now();
    let from: Vec<(String, String, i64)> = keys
        .iter()
        .filter_map(|k| Some((k.name.clone(), k.rotation.as_ref()?)))
        .map(|(n, r)| (n, r.to.clone(), r.ends))
        .collect();
    keys.into_iter()
        .map(|k| {
            let next = from.iter().find(|(_, to, _)| *to == k.name);
            let ends = k.rotation.as_ref().map(|r| r.ends).or(next.map(|n| n.2));
            KeyRow {
                rotates_to: k
                    .rotation
                    .as_ref()
                    .map(|r| r.to.clone())
                    .unwrap_or_default(),
                rotates_from: next.map(|n| n.0.clone()).unwrap_or_default(),
                rotation_ends: when(ends),
                rotation_over: ends.is_some_and(|e| crate::auth::keys::ended(e, now)),
                name: k.name,
                fingerprint: k.fingerprint,
                uid: k.uid,
                default: k.default,
                missing: k.missing,
            }
        })
        .collect()
}

pub(crate) async fn server_tab(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(tab): Path<String>,
) -> Response {
    let s = v.shell("server").await;
    let Some(tab) = SERVER_TABS.iter().find(|t| **t == tab) else {
        return page_err(s, Error::NotFound(format!("no server page {tab}")));
    };
    // Lane k (P12a): Server › Branding, a page of its own.
    if *tab == "branding" {
        return super::brand::branding(app, v, s).await;
    }
    page(s, server_tab_page(app, v, headers, tab).await)
}

pub(crate) async fn server_tab_page(
    app: Arc<App>,
    v: Viewer,
    headers: HeaderMap,
    tab: &'static str,
) -> Result<Response> {
    app.require_admin(&v.caller)?;
    let all = crate::ops::listeners::list(&app.db)?;
    // Picking a listener's name in the form fills in its settings.
    let listener_prefill = serde_json::to_string(
        &all.iter()
            .map(|l| {
                (
                    l.name.clone(),
                    json!({"addr": l.addr, "cert": l.cert, "key": l.key, "disabled": !l.enabled}),
                )
            })
            .collect::<serde_json::Map<String, Value>>(),
    )
    .expect("json");
    let listeners = listener_rows(&app);
    let keys = key_rows(&app);
    let storages: Vec<(String, String)> = app
        .engine
        .storages()?
        .into_iter()
        .map(|(n, p)| (n, p.display().to_string()))
        .collect();
    let audit: Vec<AuditRow> = if tab == "audit" {
        // As the API's reader finds them (no client address yet).
        let f = crate::auth::AuditFind {
            limit: 200,
            ..Default::default()
        };
        app.auth.audit_find(&f)?.0.iter().map(audit_row).collect()
    } else {
        Vec::new()
    };
    let status = if tab == "status" {
        let app2 = app.clone();
        let part = pkgpod_proto::client::spawn_blocking(move || status_part_of(&app2))
            .await
            .map_err(|_| Error::Invalid(panicked()))?;
        part.render()
            .map_err(|e| Error::Invalid(format!("template: {e}")))?
    } else {
        String::new()
    };
    let publishing = tab == "publishing";
    let trust = if publishing {
        trust_rows(&app, &v.caller, None)?
    } else {
        Vec::new()
    };
    let trust_users = app.auth.users()?.into_iter().map(|u| u.name).collect();
    let hosts = if tab == "serving" {
        crate::serving::hosts::list(&app)?
    } else {
        Vec::new()
    }
    .iter()
    .map(|h| HostRow {
        host: s(&h["host"]),
        url: s(&h["url"]),
        repos: h["repos"].as_array().map_or(0, Vec::len),
        root_repo: h["root_repo"].as_str().unwrap_or("").to_string(),
        title: h["page"]["title"].as_str().unwrap_or("").to_string(),
        header: h["page"]["header"].as_str().unwrap_or("").to_string(),
        footer: h["page"]["footer"].as_str().unwrap_or("").to_string(),
        updated: h["page"]["updated"]
            .as_i64()
            .map(|t| when(Some(t)))
            .unwrap_or_default(),
    })
    .collect();
    let hooks = if publishing {
        hook_rows(&app, None)?
    } else {
        Vec::new()
    };
    let repos = app.engine.repos()?;
    let mirror_json = if tab == "serving" {
        let names: Vec<String> = repos
            .iter()
            .filter(|r| r.kind == Kind::Mirror)
            .map(|r| r.name.clone())
            .collect();
        let (app2, c, host) = (app.clone(), v.caller.clone(), host_of(&headers));
        pkgpod_proto::client::spawn_blocking(move || {
            super::mirrors::status_json(&app2, &c, &host, &names)
        })
        .await
        .map_err(|_| Error::Invalid(panicked()))?
    } else {
        Vec::new()
    };
    let (gc, scrub, backup) = if tab == "storage" {
        let app2 = app.clone();
        pkgpod_proto::client::spawn_blocking(move || {
            use crate::ops::runs::Task;
            (
                upkeep_of(&app2, Task::Gc, None),
                upkeep_of(&app2, Task::Scrub, Some(crate::jobs::CHECK)),
                backup_upkeep(&app2),
            )
        })
        .await
        .map_err(|_| Error::Invalid(panicked()))?
    } else {
        Default::default()
    };
    let server_hooks = if tab == "hooks" {
        api::blocking(&app, super::server_hooks::hooks_part).await?
    } else {
        String::new()
    };
    let repo_names = repos.into_iter().map(|r| r.name).collect();
    Ok(render(&ServerPage {
        s: v.shell("server").await,
        tab,
        status,
        listener_prefill,
        listeners,
        keys,
        storages,
        audit,
        data_dir: app.cfg.data_dir.display().to_string(),
        management: app.cfg.listen.clone(),
        downloads_days: crate::serving::stats::days_kept(&app),
        syncs_per_storage: crate::jobs::syncs_per_storage(&app),
        trust,
        trust_users,
        repo_names,
        fixed_repo: String::new(),
        as_user: true,
        console_url: crate::ops::cli_dl::console_url(&app).unwrap_or_default(),
        ci_action: crate::ops::cli_dl::ci_action(&app).unwrap_or_default(),
        public_pages: crate::ops::settings::PUBLIC_PAGES
            .text(&app.db)
            .unwrap_or_else(|| "own".into()),
        ci_example: if publishing {
            // For the first rule's repository, or a hosted one.
            let rules = crate::auth::oidc::rules(&app).unwrap_or_default();
            let all = app.engine.repos().unwrap_or_default();
            let pick = rules
                .iter()
                .flat_map(|r| r.repos.iter())
                .find_map(|n| all.iter().find(|r| &r.name == n))
                .or_else(|| all.iter().find(|r| r.kind.versioned()));
            ci_example(
                &app,
                &crate::ops::cli_dl::console_base(&app, &headers),
                pick,
            )
        } else {
            String::new()
        },
        trust_prefill: if publishing {
            trust_prefill(&app)?
        } else {
            String::new()
        },
        hook_prefill: if publishing {
            hook_prefill(&app)?
        } else {
            String::new()
        },
        hooks,
        hosts,
        mirror_json,
        gc,
        scrub,
        backup,
        backup_dir: crate::ops::settings::BACKUP_DIR
            .text(&app.db)
            .unwrap_or_default(),
        server_hooks,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An error logged is a problem while another check is bad or for a
    /// while after it, then said as past, needing no one.
    #[test]
    fn logged_errors_are_past_once_cleared() {
        let now = 1_800_000_000;
        let w = |errors: &[i64], warnings, bad_now| logged_words(errors, warnings, bad_now, now);
        assert_eq!(w(&[], 0, false), ("0 errors, 0 warnings".into(), "ok"));
        assert_eq!(w(&[], 2, false), ("0 errors, 2 warnings".into(), ""));
        assert_eq!(
            w(&[now - 60], 0, false),
            ("1 error, 0 warnings".into(), "bad")
        );
        let at = clock_words(now - 3600, now);
        assert_eq!(
            w(&[now - 3600], 1, false),
            (format!("1 error at {at}, cleared; 1 warning"), "")
        );
        assert_eq!(
            w(&[now - 7200, now - 3600], 0, false),
            (format!("2 errors, the last at {at}, cleared"), "")
        );
        assert_eq!(w(&[now - 3600], 0, true).1, "bad");
    }

    /// Health as it draws them: an error past and cleared a note, with
    /// when it was and where the log is, every check passing; one that
    /// is not past a problem that needs someone.
    #[test]
    fn health_draws_a_past_error_as_a_note() {
        let now = 1_800_000_000;
        let part = |errors: &[i64], bad_now: bool| {
            let ok = Glance {
                label: "Addresses".into(),
                value: "1 listening".into(),
                state: "ok",
                href: "/admin/server/serving",
                remedy: String::new(),
            };
            let mut checks: Vec<Check> = [ok, logged_glance(errors, 0, bad_now, now)]
                .into_iter()
                .map(check_of)
                .collect();
            worst_first(&mut checks);
            StatusPart {
                needing: needing(&checks),
                checks,
                version: "0.1.0",
                up: "1 hour".into(),
            }
            .render()
            .unwrap()
        };
        let at = clock_words(now - 3600, now);
        let past = part(&[now - 3600], false);
        let note = format!(
            "<li><span class=\"state info\">Logged since the start</span>\
             <span class=\"d\">1 error at {at}, cleared</span>\
             <a class=\"btn small\" href=\"/admin/server/logs?level=warn\">Logs</a></li>"
        );
        assert!(past.contains(&note), "{past}");
        assert!(past.contains(">Every check passes</h2>"), "{past}");
        let now_bad = part(&[now - 60], false);
        let bad = "<li><span class=\"state bad\">Logged since the start</span>\
                   <span class=\"d\">1 error, 0 warnings</span>";
        assert!(now_bad.contains(bad), "{now_bad}");
        assert!(
            now_bad.contains(">1 of 2 checks needs you</h2>"),
            "{now_bad}"
        );
        let first = now_bad.find("Logged since").unwrap() < now_bad.find("Addresses").unwrap();
        assert!(first, "the worst first: {now_bad}");
        assert!(part(&[now - 3600], true).contains("state bad"));
    }
}
