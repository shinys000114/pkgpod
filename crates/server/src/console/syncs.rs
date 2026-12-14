// SPDX-License-Identifier: AGPL-3.0-only

//! Mirror syncs and job pages.

use super::*;

// ---- mirror syncs ----

/// Sync now: the page is drawn again, saying it syncs.
pub(crate) async fn sync(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    match api::sync(State(app), v.who(), Path(repo)).await {
        Ok((_, Json(j))) => {
            let mut r = msg(true, format!("Sync started: job {}.", s(&j["job"])));
            r.headers_mut()
                .insert("HX-Refresh", HeaderValue::from_static("true"));
            r
        }
        Err(e) => err_part(e),
    }
}

pub struct JobRow {
    pub id: i64,
    /// sync, import
    pub kind: String,
    pub actor: String,
    pub started: String,
    /// When it started (or was asked for), in a cell: `Today 10:00`.
    pub at: String,
    /// Its result in words (`Done`, `Failed`) and its colour.
    pub result: &'static str,
    pub class: &'static str,
    /// What it did or why it failed, in a line; the summary as written
    /// under it (a sync's, to who is shown it whole).
    pub said: String,
    pub raw: String,
    /// How long it took (`52 min`, `12 min so far`), what it fetched.
    pub took: String,
    pub fetched: String,
}

pub(crate) fn job_row(j: &crate::jobs::Job) -> JobRow {
    let now = pkgpod_base::now();
    let start = j.started.unwrap_or(j.created);
    let warn = j.kind == "sync" && j.state == "ok" && !warned(&j.report).is_empty();
    let (result, class) = match j.state.as_str() {
        "ok" if warn => ("Done with a warning", "warn"),
        "ok" => ("Done", "ok"),
        "running" => ("Running", "run"),
        "queued" => ("Waiting", "run"),
        "cancelled" => ("Stopped", "bad"),
        "stopped" => ("Stopped with the server", "bad"),
        _ => ("Failed", "bad"),
    };
    // A sync's summary is hidden from who may not see its upstream: then
    // nothing is said of it.
    let shown = j.summary != crate::jobs::hidden(&j.kind) && !j.summary.is_empty();
    let said = match (j.kind.as_str(), j.state.as_str()) {
        _ if !shown => String::new(),
        ("sync", "failed") => match plain_cause(&j.summary) {
            "see the log" => "See the log".to_string(),
            c => upper_first(c),
        },
        ("sync", "ok") if warn => upper_first(&warned(&j.report)),
        ("sync", _) => String::new(),
        _ => j.summary.clone(),
    };
    let took = match (j.started, j.finished) {
        (Some(s), Some(f)) => took(f - s),
        (Some(s), None) if j.state == "running" => format!("{} so far", took(now - s)),
        _ => String::new(),
    };
    JobRow {
        id: j.id,
        kind: j.kind.clone(),
        actor: j.actor.clone(),
        started: when(j.started),
        at: day_clock(start, now),
        result,
        class,
        raw: if j.kind == "sync" && shown {
            j.summary.clone()
        } else {
            String::new()
        },
        said,
        took,
        fetched: fetched(&j.report),
    }
}

/// `s` with its first letter in capitals.
fn upper_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[derive(Template)]
#[template(path = "jobs.html")]
pub(crate) struct JobsPart {
    pub(crate) rows: Vec<JobRow>,
    /// The job running, its last log lines and how far it got.
    pub(crate) live: Option<LiveJob>,
    /// Lane l (P12a): a mirror's Syncs tab's chart of its last syncs,
    /// drawn ([`super::charts::syncs`]); empty: none.
    pub(crate) chart: String,
}

pub struct LiveJob {
    pub id: i64,
    pub tail: String,
    /// Percent, when its log says (a mirror's pool: n/total).
    pub pct: Option<u32>,
    pub at: String,
}

/// How far a log says a job got: a mirror's last `pool: n/total`.
pub(crate) fn log_progress(log: &str) -> (Option<u32>, String) {
    for l in log.lines().rev() {
        if let Some(p) = l.split("pool: ").nth(1)
            && let Some((n, total)) = p.trim().split_once('/')
            && let (Ok(n), Ok(total)) = (n.parse::<u64>(), total.parse::<u64>())
            && total > 0
        {
            return (
                Some((n * 100 / total) as u32),
                format!("{n} of {total} pool files"),
            );
        }
    }
    (None, String::new())
}

/// How far a running job's log says it got (its end only: the page
/// asks every few seconds, and a log can be gigabytes), with its last
/// lines when `whole` ([`crate::jobs::whole_to`]).
pub(crate) fn live_job(app: &App, j: &crate::jobs::Job, whole: bool) -> LiveJob {
    let log = crate::jobs::log_tail(app, j.id, 64 << 10).text;
    let lines: Vec<&str> = log.lines().collect();
    let tail = if whole {
        lines[lines.len().saturating_sub(12)..].join("\n")
    } else {
        String::new()
    };
    let (pct, at) = log_progress(&log);
    LiveJob {
        id: j.id,
        tail,
        pct,
        at,
    }
}

/// A repository's jobs, and how far the running one got: its
/// repository and log read on a blocking thread.
pub(crate) async fn jobs_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    // Lane l (P12a): the Syncs tab itself (not a list polled elsewhere).
    let tab = headers.get("hx-target").is_some_and(|t| t == "tab");
    let list = match api::repo_jobs(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(Default::default()),
    )
    .await
    {
        Ok(Json(list)) => list,
        Err(e) => return err_part(e),
    };
    let c = v.caller.clone();
    let part = api::blocking(&app, move |app| {
        let jobs: Vec<crate::jobs::Job> = serde_json::from_value(list).unwrap_or_default();
        let live = jobs.iter().find(|j| j.state == "running").map(|j| {
            let whole = app
                .engine
                .repo(&repo)
                .is_ok_and(|r| whole_to(app, &c, &r, &j.kind));
            live_job(app, j, whole)
        });
        let mirror = tab
            && app
                .engine
                .repo(&repo)
                .is_ok_and(|r| r.kind == pkgpod_engine::Kind::Mirror);
        let chart = match mirror {
            true => super::charts::syncs(&repo, &jobs)
                .and_then(|c| c.render().ok())
                .unwrap_or_default(),
            false => String::new(),
        };
        Ok(JobsPart {
            rows: jobs.iter().map(job_row).collect(),
            live,
            chart,
        })
    })
    .await;
    match part {
        Ok(p) => render(&p),
        Err(e) => err_part(e),
    }
}

#[derive(Template)]
#[template(path = "job.html")]
pub(crate) struct JobPage {
    pub(crate) s: Shell,
    pub(crate) job: JobRow,
    pub(crate) repo: String,
    pub(crate) log: String,
    pub(crate) from: u64,
    /// Earlier lines are left out.
    pub(crate) cut: bool,
    pub(crate) running: bool,
    pub(crate) id: i64,
    pub(crate) state: String,
    /// The viewer is not shown the log ([`crate::jobs::whole_to`]).
    pub(crate) hidden: bool,
    /// Files upstream no longer has that the repository does not allow
    /// to be missing yet.
    pub(crate) missing: Vec<String>,
    /// The format can allow files to be missing (a Debian mirror's
    /// Missing files allowed).
    pub(crate) allows: bool,
    /// The viewer may allow them (an admin of the repository).
    pub(crate) can_allow: bool,
    /// What a scan for secrets found ([`super::scan::scan_view`]).
    pub(crate) scan: Option<super::scan::ScanView>,
}

/// The files a mirror sync found gone upstream and not yet allowed.
pub(crate) fn still_missing(app: &App, job: &crate::jobs::Job) -> Vec<String> {
    let allowed: HashSet<String> = app
        .engine
        .repo(&job.repo)
        .map(|r| r.setting_list("ignore_missing").into_iter().collect())
        .unwrap_or_default();
    job.report["missing_upstream"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|p| !allowed.contains(*p))
        .map(String::from)
        .collect()
}

/// How much of a job's log its page shows: the end; the whole log is a
/// download.
const PAGE_LOG: u64 = 1 << 20;

/// A job the viewer may read, as they are shown it, with the end of its
/// log, and whether they are shown it whole ([`crate::jobs::whole_to`]):
/// otherwise none of its log.
async fn job_with_log(
    app: &Arc<App>,
    v: &Viewer,
    id: i64,
) -> Result<(crate::jobs::Job, crate::jobs::LogPart, bool)> {
    let c = v.caller.clone();
    api::blocking(app, move |app| {
        let (j, r) = api::job_for(app, &c, id, Role::Read)?;
        let whole = crate::jobs::whole_of(app, &c, r.as_ref(), &j.kind);
        let log = if whole {
            crate::jobs::log_tail(app, id, PAGE_LOG)
        } else {
            Default::default()
        };
        Ok((j.shown_as(app, &c, r.as_ref()), log, whole))
    })
    .await
}

pub(crate) async fn job_page(st: St, v: Viewer, id: Path<i64>) -> Response {
    let s = v.shell("repos").await;
    page(s, job_page_of(st, v, id).await)
}

async fn job_page_of(State(app): St, v: Viewer, Path(id): Path<i64>) -> Result<Response> {
    let (job, log, whole) = job_with_log(&app, &v, id).await?;
    let missing = still_missing(&app, &job);
    let (app2, c, j) = (app.clone(), v.caller.clone(), job.clone());
    let scan = api::blocking(&app, move |_| {
        Ok(super::scan::scan_view(&app2, &c, &j, whole))
    })
    .await?;
    let repo = app.engine.repo(&job.repo).ok();
    let allows = repo.as_ref().is_some_and(|r| {
        app.engine
            .fields(&r.format, r.kind)
            .is_ok_and(|f| f.iter().any(|x| x.name == "ignore_missing"))
    });
    let can_allow = allows
        && !missing.is_empty()
        && repo.is_some_and(|r| crate::serving::role(&app, &v.caller, &r) == Some(Role::Admin));
    Ok(render(&JobPage {
        missing,
        allows,
        can_allow,
        scan,
        s: v.shell("repos").await,
        id: job.id,
        state: job.state.clone(),
        // A queued job is on its way: followed, and can be stopped.
        running: matches!(job.state.as_str(), "running" | "queued"),
        hidden: !whole,
        repo: job.repo.clone(),
        job: job_row(&job),
        from: log.next,
        cut: log.from > 0,
        log: log.text,
    }))
}

/// Adds the files a sync found gone upstream to the repository's
/// Missing files allowed, and syncs again.
pub(crate) async fn job_allow_missing(State(app): St, v: Viewer, Path(id): Path<i64>) -> Response {
    let c = v.caller.clone();
    let job = match api::blocking(&app, move |app| api::job_for(app, &c, id, Role::Read)).await {
        Ok((j, _)) => j,
        Err(e) => return err_part(e),
    };
    let (c, repo) = (v.caller.clone(), job.repo.clone());
    let added = match api::blocking(&app, move |app| allow_missing(app, &c, &job)).await {
        Ok(0) => return msg(true, "They are all allowed already."),
        Ok(n) => n,
        Err(e) => return err_part(e),
    };
    match api::sync(State(app), v.who(), Path(repo)).await {
        Ok((_, Json(j))) => msg(
            true,
            format!(
                "Allowed {added} file(s) to be missing. Sync started: job {}.",
                s(&j["job"])
            ),
        ),
        Err(e) => {
            let e = told(e);
            msg(
                false,
                format!("Allowed {added} file(s) to be missing, but the sync did not start: {e}"),
            )
        }
    }
}

/// Adds the files `job`'s sync found gone upstream, those not allowed
/// yet, to its repository's Missing files allowed, as `c` changes its
/// settings: how many. The list is read and written with the settings
/// held ([`App::hold_settings`]) throughout, so that a change of them
/// made meanwhile is not written over.
pub(crate) fn allow_missing(app: &App, c: &Caller, job: &crate::jobs::Job) -> Result<usize> {
    let _held = app.hold_names();
    let _settings = app.hold_settings(&job.repo);
    let missing = still_missing(app, job);
    if missing.is_empty() {
        return Ok(0);
    }
    let mut list = app.engine.repo(&job.repo)?.setting_list("ignore_missing");
    list.extend(missing.iter().cloned());
    let req = api::PatchReq {
        settings: json!({ "ignore_missing": list }),
        trust_address: false,
        release: false,
        ..Default::default()
    };
    // No address changed: none was checked.
    let _ = api::patch_held(app, c, &job.repo, req, &[], None)?;
    Ok(missing.len())
}

#[derive(Template)]
#[template(path = "job_log.html")]
pub(crate) struct JobLog {
    pub(crate) id: i64,
    pub(crate) log: String,
    /// Where the stream goes on from (in the log, in bytes).
    pub(crate) from: u64,
    /// Earlier lines are left out.
    pub(crate) cut: bool,
    pub(crate) running: bool,
    pub(crate) state: String,
    /// The viewer is not shown the log ([`crate::jobs::whole_to`]).
    pub(crate) hidden: bool,
}

/// A job's log, with `?drawer=1` as a mirror page's drawer shows it
/// ([`SyncLog`]).
#[derive(Deserialize, Default)]
pub(crate) struct LogQ {
    #[serde(default)]
    pub(crate) drawer: String,
}

/// A job in a mirror page's drawer: how it ended in words, its facts,
/// the files it found gone upstream (with Allow, to the mirror's
/// admins) and its whole log ([`JobLog`]'s fields).
#[derive(Template)]
#[template(path = "sync_log.html")]
pub(crate) struct SyncLog {
    pub(crate) head: String,
    pub(crate) level: &'static str,
    pub(crate) lead: String,
    pub(crate) text: String,
    pub(crate) facts: Vec<(&'static str, String)>,
    pub(crate) missing: Vec<String>,
    pub(crate) allows: bool,
    pub(crate) can_allow: bool,
    pub(crate) id: i64,
    pub(crate) log: String,
    pub(crate) from: u64,
    pub(crate) cut: bool,
    pub(crate) running: bool,
    pub(crate) state: String,
    pub(crate) hidden: bool,
}

/// Job `j` of mirror (or repository) `r` in a drawer, as caller `c` is
/// shown it (`whole`: its summary, report and log). Blocking.
fn sync_log(
    app: &App,
    c: &Caller,
    r: &pkgpod_engine::RepoInfo,
    j: &crate::jobs::Job,
    log: crate::jobs::LogPart,
    whole: bool,
) -> SyncLog {
    let now = pkgpod_base::now();
    let row = job_row(j);
    let start = j.started.unwrap_or(j.created);
    let sync = j.kind == "sync";
    let good = if sync && j.state != "ok" {
        crate::serving::mirrors::served(app, r).map(|g| at_clock(g.at, now))
    } else {
        None
    };
    let clients = match &good {
        Some(t) => format!(" Clients get the copy from {t}."),
        None => String::new(),
    };
    let summary = |s: &str| -> String {
        let s = s.trim().trim_end_matches('.');
        if !whole || s.is_empty() {
            String::new()
        } else {
            format!("{}.", upper_first(s))
        }
    };
    let (level, lead, text) = match j.state.as_str() {
        "ok" => {
            let w = if whole {
                warned(&j.report)
            } else {
                String::new()
            };
            let text = match w.is_empty() {
                true => summary(&j.summary),
                false => format!("{} {}", summary(&j.summary), summary(&w)),
            };
            let level = if w.is_empty() { "ok" } else { "warn" };
            (level, format!("Done in {}.", row.took), text)
        }
        "running" => {
            let at = if whole {
                live_job(app, j, false).at
            } else {
                String::new()
            };
            let text = match at.is_empty() {
                true => String::new(),
                false => format!("{at} copied so far."),
            };
            (
                "info",
                format!("Running since {}.", at_clock(start, now)),
                text,
            )
        }
        "queued" => (
            "info",
            format!("Waiting since {}.", at_clock(start, now)),
            "It starts when a slot is free.".to_string(),
        ),
        "cancelled" => (
            "bad",
            format!("Stopped after {}.", row.took),
            clients.trim().to_string(),
        ),
        "stopped" => (
            "bad",
            format!("Stopped with the server after {}.", row.took),
            clients.trim().to_string(),
        ),
        _ => {
            let cause = match (whole, sync, plain_cause(&j.summary)) {
                (false, _, _) => String::new(),
                (true, true, "see the log") => "Its log below says why.".to_string(),
                (true, true, c) => format!("{}.", upper_first(c)),
                (true, false, _) => summary(&j.summary),
            };
            (
                "bad",
                format!("Failed after {}.", row.took),
                format!("{cause}{clients}").trim().to_string(),
            )
        }
    };
    let mut facts: Vec<(&'static str, String)> = Vec::new();
    if sync && sees_upstream(app, c, r) {
        let source = r.setting_str("source").trim().to_string();
        if !source.is_empty() {
            facts.push(("Upstream", source));
        }
    }
    let by = if j.actor.is_empty() {
        String::new()
    } else {
        format!(", by {}", j.actor)
    };
    facts.push(("Started", format!("{}{by}", row.at)));
    if !row.took.is_empty() {
        facts.push(("Took", row.took.clone()));
    }
    if !row.fetched.is_empty() {
        facts.push(("Fetched", row.fetched.clone()));
    }
    if sync && r.kind == Kind::Mirror && !matches!(j.state.as_str(), "running" | "queued") {
        let next = crate::jobs::next_run_at(app, r)
            .map(|t| next_words(&t, now))
            .unwrap_or_else(|| "when asked".into());
        let now_too = if crate::serving::role(app, c, r) >= Some(Role::Write) {
            ", or Sync now"
        } else {
            ""
        };
        facts.push(("Next sync", format!("{next}{now_too}")));
    }
    let missing = still_missing(app, j);
    let allows = app
        .engine
        .fields(&r.format, r.kind)
        .is_ok_and(|f| f.iter().any(|x| x.name == "ignore_missing"));
    let can_allow =
        allows && !missing.is_empty() && crate::serving::role(app, c, r) == Some(Role::Admin);
    let what = if sync { "sync" } else { j.kind.as_str() };
    SyncLog {
        head: format!("{} {what}, {}", r.name, at_clock(start, now)),
        level,
        lead,
        text,
        facts,
        missing,
        allows,
        can_allow,
        id: j.id,
        from: log.next,
        cut: log.from > 0,
        log: log.text,
        running: matches!(j.state.as_str(), "running" | "queued"),
        state: j.state.clone(),
        hidden: !whole,
    }
}

pub(crate) async fn job_log(
    State(app): St,
    v: Viewer,
    Path(id): Path<i64>,
    Query(q): Query<LogQ>,
) -> Response {
    if !q.drawer.is_empty() {
        let c = v.caller.clone();
        let part = api::blocking(&app, move |app| {
            let (j, r) = api::job_for(app, &c, id, Role::Read)?;
            // A server's own job has no mirror: its log as any job's.
            let Some(r) = r else { return Ok(None) };
            let whole = whole_to(app, &c, &r, &j.kind);
            let log = if whole {
                crate::jobs::log_tail(app, id, PAGE_LOG)
            } else {
                Default::default()
            };
            let j = j.shown_to(app, &c, &r);
            Ok(Some(sync_log(app, &c, &r, &j, log, whole)))
        })
        .await;
        match part {
            Ok(Some(p)) => return render(&p),
            Ok(None) => {}
            Err(e) => return err_part(e),
        }
    }
    match job_with_log(&app, &v, id).await {
        Ok((j, log, whole)) => render(&JobLog {
            id,
            from: log.next,
            cut: log.from > 0,
            log: log.text,
            // A queued job is on its way: followed too.
            running: matches!(j.state.as_str(), "running" | "queued"),
            state: j.state,
            hidden: !whole,
        }),
        Err(e) => err_part(e),
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct StreamQ {
    #[serde(default)]
    pub(crate) from: u64,
}

/// A running job's log as it grows, as Server-Sent Events: `log` events
/// carry the log as written after byte `from`, line ends and all (whole
/// lines, or a piece of a line longer than a read, which the next goes
/// on), `state` events the job's state, first and whenever it changes (a
/// queued job starts), and an `end` event its final state, after which
/// the stream ends. A viewer not shown the job whole
/// ([`crate::jobs::whole_to`]) is sent no `log` events.
pub(crate) async fn job_stream(
    State(app): St,
    v: Viewer,
    Path(id): Path<i64>,
    Query(q): Query<StreamQ>,
    headers: HeaderMap,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures_util::stream::unfold;
    // A browser coming back says where it was.
    let from = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(q.from);
    // Who may read the job's repository may follow it; its log, who is
    // shown it whole.
    let c = v.caller.clone();
    let whole = match api::blocking(&app, move |app| {
        let (j, r) = api::job_for(app, &c, id, Role::Read)?;
        Ok(crate::jobs::whole_of(app, &c, r.as_ref(), &j.kind))
    })
    .await
    {
        Ok(w) => w,
        Err(e) => return err_part(e),
    };
    // The state last sent: none yet, as the page may have been drawn
    // before the job started.
    let start = (app, from, String::new(), false);
    let stream = unfold(start, move |(app, from, sent, done)| async move {
        if done {
            return None;
        }
        loop {
            let app2 = app.clone();
            let (part, state) = pkgpod_proto::client::spawn_blocking(move || {
                // Whole lines; a line longer than the read in pieces that
                // end at a character's end, else it would stop the stream.
                let part = if whole {
                    crate::jobs::log_from(&app2, id, from, 1 << 20)
                } else {
                    crate::jobs::LogPart {
                        from,
                        next: from,
                        ..Default::default()
                    }
                };
                let state = crate::jobs::get(&app2.db, id)
                    .map(|j| j.state)
                    .unwrap_or_default();
                (part, state)
            })
            .await
            .unwrap_or_default();
            let on = state == "running" || state == "queued";
            if on && state != sent {
                // No id: a browser coming back says where it was in the log.
                let ev = Event::default().event("state").data(&state);
                return Some((
                    Ok::<_, std::convert::Infallible>(ev),
                    (app, from, state, false),
                ));
            }
            // From where the read ended, not the text's length: bytes not
            // UTF-8 are shown as U+FFFD, of another length.
            if part.next > from {
                // The text as it is: a piece of a line ends without a
                // newline, so the browser adds none.
                let ev = Event::default()
                    .event("log")
                    .id(part.next.to_string())
                    .data(part.text);
                return Some((Ok(ev), (app, part.next, sent, false)));
            }
            if !on {
                let ev = Event::default().event("end").data(state);
                return Some((Ok(ev), (app, from, sent, true)));
            }
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub(crate) async fn job_cancel(State(app): St, v: Viewer, Path(id): Path<i64>) -> Response {
    match api::job_cancel(State(app), v.who(), Path(id)).await {
        Ok(_) => msg(true, "Asked the job to stop."),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn import(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let list = |k: &str| -> Vec<String> {
        form_get(&form, k)
            .split([',', ' '])
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    };
    let req = crate::jobs::import::ImportReq {
        source: form_get(&form, "source").trim().to_string(),
        dists: list("dists"),
        components: list("components"),
        architectures: list("architectures"),
        keyring: form_get(&form, "keyring").to_string(),
        replace: form_get(&form, "replace") == "on",
        sources: form_get(&form, "no_sources") != "on",
        path: form_get(&form, "path").trim().to_string(),
        excludes: list("excludes"),
        images: list("images"),
        platforms: list("platforms"),
        username: form_get(&form, "username").trim().to_string(),
        password: form_get(&form, "password").to_string(),
    };
    match api::import(State(app), v.who(), Path(repo), Json(req)).await {
        Ok((_, Json(j))) => msg(
            true,
            format!(
                "Import started: job {}. Its progress is in the job list below.",
                s(&j["job"])
            ),
        ),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Allow missing files on a sync's page while another change of the
    /// mirror's list is under way: the allow waits for that change, having
    /// read nothing, then adds to the list it wrote, so both stay (it read
    /// the list before it waited, and wrote the change over).
    #[tokio::test(flavor = "multi_thread")]
    async fn settings_race_allow_missing_keeps_a_change_made_meanwhile() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let m = pkgpod_engine::NewRepo {
            name: "m".into(),
            format: "deb".into(),
            kind: pkgpod_engine::Kind::Mirror,
            storage: None,
            settings: json!({}),
        };
        app.engine.create_repo(m, "test").unwrap();
        let u = app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth.grant("m", "user:dev", Role::Admin).unwrap();
        let dev = Caller {
            user: Some(u),
            scope: None,
        };
        let job = crate::jobs::Job {
            id: 1,
            repo: "m".into(),
            kind: "sync".into(),
            state: "failed".into(),
            actor: "dev".into(),
            created: 0,
            started: None,
            finished: None,
            summary: String::new(),
            report: json!({"missing_upstream": ["pool/b.deb"]}),
            retry_of: None,
        };
        let change = api::repo_patch(
            State(app.clone()),
            crate::api::Who(dev.clone()),
            Path("m".into()),
            Query(Default::default()),
            Json(api::PatchReq {
                settings: json!({"ignore_missing": ["pool/a.deb"]}),
                trust_address: false,
                release: false,
                ..Default::default()
            }),
        );
        let a = app.clone();
        let allow = async move {
            api::blocking(&a, move |app| allow_missing(app, &dev, &job))
                .await
                .map(|n| Json(json!(n)))
        };
        let (changed, allowed) = crate::tests::settings_race(&app, "m", change, allow).await;
        changed.unwrap();
        assert_eq!(allowed.unwrap(), json!(1));
        assert_eq!(
            app.engine.repo("m").unwrap().setting_list("ignore_missing"),
            ["pool/a.deb", "pool/b.deb"]
        );
    }
}
