// SPDX-License-Identifier: AGPL-3.0-only

//! Activity: what runs now, what comes in the next day, and what
//! happened, of what the viewer may see.
//!
//! A server admin sees everything: every job, the whole audit log, sign
//! ins too. Anyone else sees the repositories they may read: their jobs
//! (the newest of theirs) as a repository's jobs are shown
//! ([`crate::jobs::Job::shown_to`]),
//! and what was done to those they may change as their own Activity
//! shows it ([`api::repo_audit`]); nothing of the server, its people or
//! its sign-ins.

use std::collections::BTreeSet;

use super::*;
use crate::jobs::{self, Job, Placed};

/// Audit rows a page reads, the newest: of the server for its admins,
/// of the repositories they change for others.
const AUDIT_ROWS: usize = 400;
/// Jobs read, the newest.
const JOB_ROWS: usize = 500;
/// Lines the page shows at most.
const SHOWN: usize = 200;
/// Reads a page makes at most to fill itself through filters.
const ROUNDS: usize = 5;

/// The kinds of what happened, the page's What: each line is of one.
pub(crate) const UPLOADS: &str = "uploads";
pub(crate) const SYNCS: &str = "syncs";
pub(crate) const SETTINGS: &str = "settings";
pub(crate) const SIGNINS: &str = "signins";

/// What, as the page offers it: the key, its words.
const WHATS: [(&str, &str); 4] = [
    (UPLOADS, "Uploads and removals"),
    (SYNCS, "Syncs and jobs"),
    (SETTINGS, "Settings and rights"),
    (SIGNINS, "Sign-ins"),
];

/// What the viewer may see of what happened, rights applied: audit rows
/// (as the API gives them) and jobs, each job with whether the viewer
/// may stop it.
pub(crate) struct Seen {
    pub(crate) audit: Vec<Value>,
    pub(crate) jobs: Vec<(Job, bool)>,
    /// Lane l (P12a): the viewer administers a repository (has an
    /// Activity › Audit log).
    pub(crate) manages: bool,
    /// Where what was read may have gaps: a source read to its limit
    /// holds rows not read past it, so only lines on this side of this
    /// time are whole: after it, of a read before a time (Older), before
    /// it, of one from a time (Newer). None: everything was read.
    pub(crate) horizon: Option<i64>,
}

/// The horizon of a read `span` of `audit` rows (`more`: rows past them
/// were not read) and of jobs placed at `placed` ([`Job::placed`]),
/// read up to [`JOB_ROWS`]: the nearest time past which a source may
/// have rows not read. The audit is read by id, newest first: its edge
/// is the time of the row at the far end of the read (a failed login's
/// row may be written after newer ones, with the time of its first).
fn horizon_of(span: Placed, audit: &[Value], more: bool, placed: &[i64]) -> Option<i64> {
    let time = |r: Option<&Value>| r.and_then(|r| r["time"].as_i64());
    let audit = more
        .then(|| match span {
            Placed::Before(_) => time(audit.last()),
            Placed::From(_) => time(audit.first()),
        })
        .flatten();
    let jobs = (placed.len() >= JOB_ROWS).then_some(placed);
    match span {
        Placed::Before(_) => audit.max(jobs.and_then(|p| p.iter().copied().min())),
        Placed::From(_) => [audit, jobs.and_then(|p| p.iter().copied().max())]
            .into_iter()
            .flatten()
            .min(),
    }
}

/// [`Seen`] of caller `c` in `span` (Unix seconds): before a time (none:
/// up to now), the newest of what came before it, Activity's Older
/// (lane l, P12a); or from a time on, the oldest of what came since,
/// its Newer (lane a, P12b). Jobs are read by where their lines go
/// ([`Job::placed`]). Blocking.
pub(crate) fn seen_of(app: &App, c: &Caller, span: Placed) -> Result<Seen> {
    let rows = match span {
        Placed::Before(until) => crate::auth::AuditFind {
            until,
            limit: AUDIT_ROWS,
            ..Default::default()
        },
        // From a time, the oldest first (`after` reads by id upward).
        Placed::From(since) => crate::auth::AuditFind {
            since: Some(since),
            after: Some(0),
            limit: AUDIT_ROWS,
            ..Default::default()
        },
    };
    if c.is_admin() {
        let f = jobs::Filter {
            placed: Some(span),
            ..Default::default()
        };
        let found = jobs::find(&app.db, &f, JOB_ROWS)?;
        let placed: Vec<i64> = found.iter().map(Job::placed).collect();
        let jobs = found
            .into_iter()
            .map(|j| {
                let stop = !j.repo.is_empty();
                (j, stop)
            })
            .collect();
        let (audit, more) = app.auth.audit_find(&rows)?;
        return Ok(Seen {
            horizon: horizon_of(span, &audit, more.is_some(), &placed),
            audit,
            jobs,
            manages: true,
        });
    }
    let mut mine = HashMap::new();
    for r in app.engine.repos()? {
        let Some(role) = crate::serving::role(app, c, &r) else {
            continue;
        };
        mine.insert(r.name.clone(), (r, role));
    }
    // What was done to those they change, in one read.
    let changed: Vec<&pkgpod_engine::RepoInfo> = mine
        .values()
        .filter(|(_, role)| *role >= Role::Write)
        .map(|(r, _)| r)
        .collect();
    let (audit, more) = match changed.is_empty() {
        true => (Vec::new(), None),
        false => api::audit::repos_find(app, c, &changed, &rows)?,
    };
    let manages = mine.values().any(|(_, role)| *role >= Role::Admin);
    // The newest of theirs, not theirs of the server's newest.
    let f = jobs::Filter {
        repo_ids: Some(mine.values().map(|(r, _)| r.id).collect()),
        placed: Some(span),
        ..Default::default()
    };
    let found = jobs::find(&app.db, &f, JOB_ROWS)?;
    let placed: Vec<i64> = found.iter().map(Job::placed).collect();
    let jobs = found
        .into_iter()
        .filter_map(|j| {
            let (r, role) = mine.get(&j.repo)?;
            Some((j.shown_to(app, c, r), *role >= Role::Write))
        })
        .collect();
    Ok(Seen {
        horizon: horizon_of(span, &audit, more.is_some(), &placed),
        audit,
        jobs,
        manages,
    })
}

/// A line of what happened: `actor`, then `before`, the repository
/// (a link, when there is one), then `after`; `more` when opened.
#[derive(Debug, Clone)]
pub struct Event {
    pub time: i64,
    pub t: String,
    /// Who did it, at the line's start (none for a job's line).
    pub actor: String,
    /// Who did it or started the job: the page's Who.
    pub by: String,
    pub before: String,
    pub repo: String,
    pub after: String,
    /// Its What ([`WHATS`]).
    pub what: &'static str,
    /// The word on its right: upload, removal, sync, settings, ...
    pub tag: String,
    pub more: String,
    pub job: Option<i64>,
    /// A job that failed.
    pub bad: bool,
}

/// The What of an audit row of `action` done to a `kind` of thing
/// (`audit_kind`), detail `detail`; none for a row the page leaves out:
/// a job's start and end, which the job's own line says.
pub(crate) fn what_of(action: &str, kind: &str, detail: &str) -> Option<&'static str> {
    let job_end = matches!(detail, "ok" | "failed" | "cancelled" | "stopped");
    match action {
        "sync start" | "import start" | "scan start" => None,
        "sync" | "import" | "republish" | jobs::scan::KIND | jobs::CHECK | jobs::BACKUP
            if job_end =>
        {
            None
        }
        "login" | "login failed" | "logout" | "login lock" | "login unlock" => Some(SIGNINS),
        "sync cancel" | "scrub" | "gc" | "jobs pruned" | "audit pruned" | "admin import" => {
            Some(SYNCS)
        }
        "repo create" | "repo settings" | "repo delete" | "grant" | "revoke" | "label"
        | "unlabel" | "badge token" | "upstream secret" | "name claim" | "name release"
        | "repo token create" | "repo token revoke" => Some(SETTINGS),
        // Who may download what: the repository's rights.
        "share" | "share revoke" => Some(SETTINGS),
        _ if kind == "repo" => Some(UPLOADS),
        _ => Some(SETTINGS),
    }
}

/// What an audit row's actor did, in words before its target; whether
/// the target follows (a repository's name is a link instead).
pub(crate) fn verb(action: &str) -> (&str, bool) {
    let v = match action {
        "upload" => "uploaded to",
        "push" => "pushed to",
        "publish" => "published to",
        "delete" => "deleted from",
        "file version delete" => "deleted a file's version in",
        "remove" | "removed" => "removed from",
        "yank" => "yanked in",
        "unlist" => "unlisted in",
        "change" => "changed the contents of",
        "cleanup" => "cleaned up",
        "cleanup failed" => "could not clean up",
        "cleanup held" => "held back a cleanup of",
        "scrub" => "checked",
        "sync cancel" => "stopped a sync of",
        "repo create" => "made",
        "repo settings" => "changed the settings of",
        "upstream secret" => "changed the upstream password of",
        "repo delete" => "deleted",
        "grant" => "gave rights on",
        "revoke" => "took rights away on",
        "label" => "labelled a version of",
        "unlabel" => "took a label off",
        "badge token" => "changed the badge token of",
        "login" => return ("signed in", false),
        "logout" => return ("signed out", false),
        "login failed" => "could not sign in as",
        "login lock" => "locked out",
        "login unlock" => "let back in",
        "user create" => "added the user",
        "user change" => "changed the user",
        "user delete" => "deleted the user",
        "password" => "set the password of",
        "token create" => "made a token for",
        "token delete" => "deleted a token of",
        "team create" => "made the team",
        "team delete" => "deleted the team",
        "team member" => "changed the members of",
        "settings" => return ("changed the server's settings", false),
        "gc" => return ("collected unused files", false),
        "jobs pruned" => return ("let old jobs go", false),
        "audit pruned" => return ("let old audit rows go", false),
        "admin import" => return ("imported a dump", false),
        "admin password file delete" => return ("deleted the first admin's password file", false),
        "key import" => "imported the signing key",
        "key generate" => "made the signing key",
        "key default" => "made the default signing key",
        "key delete" => "deleted the signing key",
        "key rotate" => "began to rotate the signing key",
        "key rotate cancel" => "stopped the rotation of",
        "key rotation end" => "ended the rotation of",
        "storage" => "set the storage",
        "storage delete" => "deleted the storage",
        "storage adopt" => "took in the storage",
        "listener" => "set the listener",
        "listener delete" => "deleted the listener",
        "webhook" => "set the webhook",
        "webhook remove" => "removed the webhook",
        "trust rule" => "set the trust rule",
        "trust rule remove" => "removed the trust rule",
        "trust token" => "was given a token by",
        // Lane s (P11a).
        "trust token delete" => "deleted its token of",
        "trust pin" => "pinned the trust rule",
        "host page" => "set the page of",
        "host page remove" => "removed the page of",
        "upload held" => "had an upload held for review in",
        "upload rejected" => "had an upload refused by the checks of",
        "upload warned" => "uploaded, with a warning, to",
        "held release" => "released a held upload in",
        "held reject" => "rejected a held upload in",
        "held expire" => "let a held upload go in",
        "state" => "changed a version's state in",
        "redact" => "redacted a file in",
        "unredact" => "served a redacted file again in",
        "redacted file read" => "downloaded a redacted file of",
        "name claim" => "claimed a name for",
        "name release" => "released a claimed name of",
        "repo token create" => "made a token that reads",
        "repo token revoke" => "revoked a token of",
        "share" => "made a share link to a file of",
        "share revoke" => "revoked a share link of",
        "hook" => "set the hook",
        "hook remove" => "removed the hook",
        a => a,
    };
    (v, true)
}

/// The word on an audit row's right.
fn tag_of(action: &str, what: &str) -> String {
    match (what, action) {
        (UPLOADS, "delete" | "remove" | "removed" | "yank" | "unlist" | "file version delete")
        | (UPLOADS, "cleanup" | "cleanup failed" | "cleanup held") => "removal".into(),
        (
            UPLOADS,
            "upload held" | "upload rejected" | "upload warned" | "held release" | "held reject"
            | "held expire" | "state" | "redact" | "unredact" | "redacted file read",
        ) => "review".into(),
        (UPLOADS, _) => "upload".into(),
        (SIGNINS, _) => "sign-in".into(),
        (SYNCS, "scrub") => "check".into(),
        (SYNCS, "gc" | "jobs pruned" | "audit pruned") => "upkeep".into(),
        (SYNCS, "admin import") => "import".into(),
        (SYNCS, _) => "sync".into(),
        (_, "share" | "share revoke") => "share".into(),
        _ => "settings".into(),
    }
}

/// What an `admin import` row's actor did, its detail the counts of
/// what it took in ([`crate::jobs::dump::ImportReport::counts`]):
/// a dump imported, of how many repositories where they are said.
fn imported(detail: &str) -> String {
    let n = detail
        .split_once(" repositories taken in")
        .and_then(|(n, _)| n.parse::<u64>().ok());
    match n {
        Some(1) => "imported a dump of 1 repository".into(),
        Some(n) => format!("imported a dump of {n} repositories"),
        None => "imported a dump".into(),
    }
}

/// A job's kind in words, its first letter as it starts a line.
fn job_words(kind: &str) -> &str {
    match kind {
        jobs::CHECK => "Full check",
        jobs::BACKUP => "Backup",
        jobs::scan::KIND => "Scan for secrets",
        k => k,
    }
}

/// How a job that ended went, in words.
fn ended_words(state: &str) -> &str {
    match state {
        "ok" => "done",
        "failed" => "failed",
        "cancelled" => "stopped",
        "stopped" => "stopped as the server stopped",
        s => s,
    }
}

/// The lines of what happened, of `seen`, the newest first: audit rows
/// and jobs that ended (a running or queued job is Running now's).
/// `clock` gives a time's day and time of day.
pub(crate) fn events(seen: &Seen, clock: &dyn Fn(i64) -> (String, String)) -> Vec<Event> {
    let mut out = Vec::new();
    for a in &seen.audit {
        let (action, kind) = (s(&a["action"]), s(&a["kind"]));
        let detail = s(&a["detail"]);
        let Some(what) = what_of(&action, &kind, &detail) else {
            continue;
        };
        let time = a["time"].as_i64().unwrap_or_default();
        let (before, target) = match action.as_str() {
            "admin import" => (imported(&detail), false),
            a => {
                let (v, t) = verb(a);
                (v.to_string(), t)
            }
        };
        // A share link's row names its repository too.
        let (repo, after) = match (kind.as_str(), a["repo"].as_str()) {
            ("repo" | "share", Some(r)) => (r.to_string(), String::new()),
            _ if target && !s(&a["target"]).is_empty() => {
                (String::new(), format!(" {}", s(&a["target"])))
            }
            _ => (String::new(), String::new()),
        };
        out.push(Event {
            time,
            t: clock(time).1,
            actor: s(&a["actor"]),
            by: s(&a["actor"]),
            before,
            repo,
            after,
            what,
            tag: tag_of(&action, what),
            more: detail,
            job: None,
            bad: action.contains("failed"),
        });
    }
    for (j, _) in &seen.jobs {
        if matches!(j.state.as_str(), "queued" | "running") {
            continue;
        }
        let time = j.placed();
        let took = match (j.started, j.finished) {
            (Some(a), Some(b)) if b >= a => {
                let by = if j.state == "ok" { "in" } else { "after" };
                format!(" {by} {}", super::took(b - a))
            }
            _ => String::new(),
        };
        let (before, after) = if j.repo.is_empty() {
            let w = job_words(&j.kind);
            (
                format!("{w} {}{took}", ended_words(&j.state)),
                String::new(),
            )
        } else {
            let w = format!(" {} {}{took}", j.kind, ended_words(&j.state));
            (String::new(), w)
        };
        let mut more = j.summary.clone();
        if !j.actor.is_empty() {
            more = format!("Started by {}. {more}", j.actor);
        }
        out.push(Event {
            time,
            t: clock(time).1,
            actor: String::new(),
            by: j.actor.clone(),
            before,
            repo: j.repo.clone(),
            after,
            what: SYNCS,
            tag: j.kind.clone(),
            more: more.trim().to_string(),
            job: Some(j.id),
            bad: j.state == "failed",
        });
    }
    out.sort_by_key(|e| std::cmp::Reverse(e.time));
    out
}

/// What the page is asked to show: a repository ("" all), who did it
/// ("" anyone), and the kinds of what happened.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Facets {
    pub(crate) repo: String,
    pub(crate) who: String,
    pub(crate) what: Vec<&'static str>,
}

impl Facets {
    /// The query's facets, for a server admin or not: none of What
    /// asked is all but sign-ins, which only a server admin is shown.
    pub(crate) fn of(q: &[(String, String)], admin: bool) -> Facets {
        let get = |k: &str| {
            q.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default()
        };
        let mut what: Vec<&'static str> = WHATS
            .iter()
            .map(|(k, _)| *k)
            .filter(|k| q.iter().any(|(n, v)| n == "what" && v == k))
            .filter(|k| admin || *k != SIGNINS)
            .collect();
        if what.is_empty() {
            what = vec![UPLOADS, SYNCS, SETTINGS];
        }
        Facets {
            repo: get("repo"),
            who: get("who"),
            what,
        }
    }

    fn takes(&self, e: &Event) -> bool {
        self.what.contains(&e.what)
            && (self.repo.is_empty() || e.repo == self.repo)
            && (self.who.is_empty() || e.by == self.who)
    }
}

pub struct Day {
    pub title: String,
    pub events: Vec<Event>,
}

pub struct RunningRow {
    pub id: i64,
    pub t: String,
    pub repo: String,
    pub kind: String,
    pub queued: bool,
    pub so_far: String,
    pub at: String,
    pub can_stop: bool,
}

pub struct ComingRow {
    pub t: String,
    pub text: String,
}

pub struct WhatBox {
    pub key: &'static str,
    pub label: &'static str,
    pub on: bool,
}

#[derive(Template)]
#[template(path = "activity_page.html")]
pub(crate) struct ActivityPage {
    pub(crate) s: Shell,
    pub(crate) running: Vec<RunningRow>,
    pub(crate) coming: Vec<ComingRow>,
    pub(crate) paused: bool,
    pub(crate) days: Vec<Day>,
    pub(crate) repos: Vec<String>,
    pub(crate) whos: Vec<String>,
    pub(crate) whats: Vec<WhatBox>,
    pub(crate) repo: String,
    pub(crate) who: String,
    /// Lane l (P12a): the page is the newest (not one of what came
    /// before a time, or after one); the newest page's address, the
    /// older one's and (lane a, P12b) the newer one's, if any.
    pub(crate) top: bool,
    pub(crate) newest: String,
    pub(crate) older: String,
    pub(crate) newer: String,
    /// The viewer has an Activity › Audit log.
    pub(crate) manages: bool,
}

/// Lane l (P12a): the lines of a page of Activity, of those `shown`
/// (newest first, all before the page's time): at most [`SHOWN`], and
/// the time the next older page is before, if there are more. A page
/// ends between two seconds, so that the next one has the rest of the
/// last second shown (unless the whole page is of one second).
fn page_cut(mut shown: Vec<Event>) -> (Vec<Event>, Option<i64>) {
    if shown.len() <= SHOWN {
        return (shown, None);
    }
    let t = shown[SHOWN - 1].time;
    let rest = shown[SHOWN].time;
    shown.truncate(SHOWN);
    if rest < t {
        return (shown, Some(t));
    }
    let whole = shown.iter().filter(|e| e.time > t).count();
    match whole {
        0 => (shown, Some(t)),
        n => {
            shown.truncate(n);
            (shown, Some(t + 1))
        }
    }
}

/// Lane a (P12b): [`page_cut`] of Newer's lines, `shown` oldest first,
/// all from the page's time on: the oldest [`SHOWN`] at most, and the
/// time the next newer page is from, if there are more, a page ending
/// between two seconds as Older's do.
fn page_cut_up(mut shown: Vec<Event>) -> (Vec<Event>, Option<i64>) {
    if shown.len() <= SHOWN {
        return (shown, None);
    }
    let t = shown[SHOWN - 1].time;
    let rest = shown[SHOWN].time;
    shown.truncate(SHOWN);
    if rest > t {
        return (shown, Some(t + 1));
    }
    let whole = shown.iter().filter(|e| e.time < t).count();
    match whole {
        0 => (shown, Some(t + 1)),
        n => {
            shown.truncate(n);
            (shown, Some(t))
        }
    }
}

/// Lane l (P12a): a page of Activity's lines (newest first), the time
/// the next page goes on from in its direction (if any: Older's
/// `before`, Newer's `after`), and the repositories and people of every
/// line read.
type Lines = (Vec<Event>, Option<i64>, BTreeSet<String>, BTreeSet<String>);

/// Whether time `t` is in `span`.
fn holds(span: Placed, t: i64) -> bool {
    match span {
        Placed::Before(until) => until.is_none_or(|u| t < u),
        Placed::From(since) => t >= since,
    }
}

/// [`Lines`] of caller `c` in `span` that `f` takes, `first` being the
/// read of `span` already made. Reads again from a source's horizon
/// ([`Seen::horizon`]) on, lines at or past it held back as rows may be
/// missing there, until a page is full or all was read, so filters that
/// leave few lines still find the further ones. Blocking.
fn lines_of(
    app: &App,
    c: &Caller,
    first: &Seen,
    span: Placed,
    f: &Facets,
    clock: &dyn Fn(i64) -> (String, String),
) -> Result<Lines> {
    let mut repos = BTreeSet::new();
    let mut whos = BTreeSet::new();
    let mut shown: Vec<Event> = Vec::new();
    let mut more: Option<Placed> = None;
    let mut at = span;
    for round in 0..ROUNDS {
        let read;
        let r = match round {
            0 => first,
            _ => {
                read = seen_of(app, c, at)?;
                &read
            }
        };
        let mut all = events(r, clock);
        all.retain(|e| holds(at, e.time));
        // Lines past the horizon wait for the read from it. A read all
        // of the horizon's second (a source has more of it than a read
        // takes) keeps that second's lines alone and goes on past it.
        more = r.horizon.map(|h| match at {
            Placed::Before(u) if u == Some(h + 1) => {
                all.retain(|e| e.time == h);
                Placed::Before(Some(h))
            }
            Placed::Before(_) => {
                all.retain(|e| e.time > h);
                Placed::Before(Some(h + 1))
            }
            Placed::From(since) if since == h => {
                all.retain(|e| e.time == h);
                Placed::From(h + 1)
            }
            Placed::From(_) => {
                all.retain(|e| e.time < h);
                Placed::From(h)
            }
        });
        for e in &all {
            if !e.repo.is_empty() {
                repos.insert(e.repo.clone());
            }
            if !e.by.is_empty() {
                whos.insert(e.by.clone());
            }
        }
        shown.extend(all.into_iter().filter(|e| f.takes(e)));
        match more {
            Some(m) if shown.len() <= SHOWN => at = m,
            _ => break,
        }
    }
    let (shown, next) = match (span, more) {
        (Placed::Before(_), more) => {
            let (shown, older) = page_cut(shown);
            let more = more.and_then(|m| match m {
                Placed::Before(t) => t,
                Placed::From(_) => None,
            });
            (shown, older.or(more))
        }
        (Placed::From(_), more) => {
            shown.sort_by_key(|e| e.time);
            let (mut shown, newer) = page_cut_up(shown);
            shown.reverse();
            let more = more.and_then(|m| match m {
                Placed::From(t) => Some(t),
                Placed::Before(_) => None,
            });
            (shown, newer.or(more))
        }
    };
    Ok((shown, next, repos, whos))
}

/// The Activity page.
pub(crate) async fn activity_page(
    st: St,
    v: Viewer,
    Query(q): Query<Vec<(String, String)>>,
) -> Response {
    let s = v.shell("activity").await;
    page(s.clone(), activity_page_of(st, v, s, q).await)
}

async fn activity_page_of(
    State(app): St,
    v: Viewer,
    s: Shell,
    q: Vec<(String, String)>,
) -> Result<Response> {
    let admin = v.caller.is_admin();
    let f = Facets::of(&q, admin);
    let time = |name: &str| {
        q.iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.trim().parse::<i64>().ok())
    };
    // Older's `before` a time, Newer's `after` one (lane a, P12b): the
    // lines from it on.
    let span = match time("after") {
        Some(t) => Placed::From(t),
        None => Placed::Before(time("before")),
    };
    let top = span == Placed::Before(None);
    let c = v.caller.clone();
    let f2 = f.clone();
    let page = api::blocking(&app, move |app| {
        let tz = jiff::tz::TimeZone::system();
        let local = |t: i64| {
            let z = jiff::Timestamp::from_second(t)
                .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
                .to_zoned_datetime(tz.clone());
            (
                z.strftime("%Y-%m-%d").to_string(),
                z.strftime("%H:%M").to_string(),
            )
        };
        let now = pkgpod_base::now();
        let (today, _) = local(now);
        let (yesterday, _) = local(now - 86400);
        let seen = seen_of(app, &c, span)?;
        let manages = seen.manages;
        let (shown, next, mut repos, whos) = lines_of(app, &c, &seen, span, &f2, &local)?;
        // Less than a page lies past Newer's time: the newest page.
        if matches!(span, Placed::From(_)) && next.is_none() {
            return Ok(None);
        }
        let mut running = Vec::new();
        for (j, stop) in &seen.jobs {
            if !top || !matches!(j.state.as_str(), "queued" | "running") {
                continue;
            }
            if !f2.repo.is_empty() && j.repo != f2.repo {
                continue;
            }
            if !j.repo.is_empty() {
                repos.insert(j.repo.clone());
            }
            let from = j.started.unwrap_or(j.created);
            let live = super::live_job(app, j, false);
            running.push(RunningRow {
                id: j.id,
                t: local(from).1,
                repo: j.repo.clone(),
                kind: job_words(&j.kind).to_string(),
                queued: j.state == "queued",
                so_far: super::took((now - from).max(0)),
                at: live.at,
                can_stop: *stop,
            });
        }
        running.reverse();
        let o = jobs::schedules::overview(app, &c)?;
        let mut coming: Vec<(i64, Vec<String>)> = Vec::new();
        let soon = |at: i64| top && at <= now + 86400;
        for p in o.planned.iter().filter(|p| soon(p.at)) {
            if !f2.repo.is_empty() && p.repo != f2.repo {
                continue;
            }
            match coming.iter_mut().find(|(at, _)| *at == p.at) {
                Some((_, names)) => names.push(p.repo.clone()),
                None => coming.push((p.at, vec![p.repo.clone()])),
            }
        }
        let mut coming: Vec<(i64, String)> = coming
            .into_iter()
            .map(|(at, names)| {
                let syncs = if names.len() == 1 { "sync" } else { "syncs" };
                (at, format!("{} {syncs}", names.join(", ")))
            })
            .collect();
        if admin && f2.repo.is_empty() {
            let at = crate::ops::daily::next_run(app.started, now);
            if soon(at) {
                coming.push((at, "Daily cleanup and check, about then".into()));
            }
        }
        coming.sort_by_key(|(at, _)| *at);
        let coming = coming
            .into_iter()
            .map(|(at, text)| {
                let (day, t) = local(at);
                let text = if day == today {
                    text
                } else {
                    format!("{text}, tomorrow")
                };
                ComingRow { t, text }
            })
            .collect();
        let mut days: Vec<Day> = Vec::new();
        for e in shown {
            let (day, _) = local(e.time);
            let title = if day == today {
                "Today".to_string()
            } else if day == yesterday {
                "Yesterday".to_string()
            } else {
                day
            };
            match days.last_mut() {
                Some(d) if d.title == title => d.events.push(e),
                _ => days.push(Day {
                    title,
                    events: vec![e],
                }),
            }
        }
        Ok(Some((
            running,
            coming,
            o.paused,
            days,
            (next, manages),
            repos,
            whos,
        )))
    })
    .await?;
    let mut keep: Vec<(&str, &str)> = vec![("repo", &f.repo), ("who", &f.who)];
    if q.iter().any(|(k, _)| k == "what") {
        keep.extend(f.what.iter().map(|w| ("what", *w)));
    }
    let newest = match super::server_jobs::query_of(&keep) {
        q if q.is_empty() => "/activity".to_string(),
        q => format!("/activity?{q}"),
    };
    let Some(page) = page else {
        return Ok(Redirect::to(&newest).into_response());
    };
    let (running, coming, paused, days, (next, manages), repos, whos) = page;
    let at = |name: &str, t: Option<i64>| match t {
        Some(t) => {
            let t = t.to_string();
            let mut keep = keep.clone();
            keep.push((name, t.as_str()));
            format!("/activity?{}", super::server_jobs::query_of(&keep))
        }
        None => String::new(),
    };
    // Older goes on before the oldest line shown, Newer after the
    // newest: a page of Older's is newer than its time, one of Newer's
    // older.
    let (older, newer) = match span {
        Placed::Before(t) => (at("before", next), at("after", t)),
        Placed::From(t) => (at("before", Some(t)), at("after", next)),
    };
    let whats = WHATS
        .iter()
        .filter(|(k, _)| admin || *k != SIGNINS)
        .map(|(key, label)| WhatBox {
            key,
            label,
            on: f.what.contains(key),
        })
        .collect();
    Ok(render(&ActivityPage {
        s,
        running,
        coming,
        paused,
        days,
        repos: repos.into_iter().collect(),
        whos: whos.into_iter().collect(),
        whats,
        repo: f.repo,
        who: f.who,
        top,
        newest,
        older,
        newer,
        manages,
    }))
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::Kind;
    use rusqlite::params;

    use super::*;
    use crate::serving::proxy::tests::app;
    use crate::serving::status::tests::repo;

    fn caller(u: crate::auth::User) -> Caller {
        Caller {
            user: Some(u),
            scope: None,
        }
    }

    /// A line's words, as the page puts them together.
    fn line(e: &Event) -> String {
        let mut l = format!("{} {}", e.actor, e.before);
        if !e.repo.is_empty() {
            l = format!("{l} {}", e.repo);
        }
        format!("{l}{}", e.after).trim().to_string()
    }

    /// A server admin sees what happened everywhere, the server's and
    /// its sign-ins too; another viewer the jobs of the repositories they
    /// may read and what was done to those they may change, nothing of
    /// the server, of its sign-ins or of a job of its own. A job's start
    /// and end are its line; one that runs is not one yet. The newest
    /// come first.
    #[test]
    fn activity_is_what_the_viewer_may_see_newest_first() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let hello = repo(&app, "hello", Kind::Hosted, json!({"visibility": "public"}));
        let admin = app.auth.users().unwrap().into_iter().find(|u| u.admin);
        let admin = caller(admin.unwrap());
        let dev = caller(app.auth.create_user("dev", "dev-password", false).unwrap());
        app.auth.grant("acme", "user:dev", Role::Write).unwrap();
        app.auth.audit("ann", "sync start", "hello", "1");
        app.auth.audit("ann", "upload", "acme", "a.txt");
        app.auth.audit("ann", "upload", "hello", "b.txt");
        app.auth.audit("ann", "login", "ann", "console");
        app.auth.audit("ann", "settings", "", "x=1");
        app.auth.audit("ann", "sync", "hello", "ok");
        app.db
            .write(|tx| {
                for (id, repo, kind, state, at) in [
                    (1, Some(hello.id), "sync", "ok", 100),
                    (2, Some(acme.id), "import", "failed", 200),
                    (3, None, jobs::CHECK, "ok", 300),
                    (4, Some(hello.id), "sync", "running", 400),
                ] {
                    tx.execute(
                        "INSERT INTO jobs (id, repo, kind, state, actor, created, started, finished)
                         VALUES (?1, ?2, ?3, ?4, 'ann', ?5, ?5, ?6)",
                        params![id, repo, kind, state, at, (state != "running").then_some(at + 180)],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let clock = |t: i64| (String::new(), t.to_string());
        let lines = |c: &Caller| -> Vec<(String, &'static str, String)> {
            events(&seen_of(&app, c, Placed::Before(None)).unwrap(), &clock)
                .iter()
                .map(|e| (line(e), e.what, e.tag.clone()))
                .collect()
        };
        let all = lines(&admin);
        let want = [
            ("ann changed the server's settings", SETTINGS, "settings"),
            ("ann signed in", SIGNINS, "sign-in"),
            ("ann uploaded to hello", UPLOADS, "upload"),
            ("ann uploaded to acme", UPLOADS, "upload"),
            ("Full check done in 3 min", SYNCS, "check"),
            ("acme import failed after 3 min", SYNCS, "import"),
            ("hello sync done in 3 min", SYNCS, "sync"),
        ];
        let want: Vec<_> = want
            .iter()
            .map(|(l, w, t)| (l.to_string(), *w, t.to_string()))
            .collect();
        assert_eq!(all, want);
        let theirs = lines(&dev);
        let want = [
            ("ann uploaded to acme", UPLOADS, "upload"),
            ("acme import failed after 3 min", SYNCS, "import"),
            ("hello sync done in 3 min", SYNCS, "sync"),
        ];
        let want: Vec<_> = want
            .iter()
            .map(|(l, w, t)| (l.to_string(), *w, t.to_string()))
            .collect();
        assert_eq!(theirs, want);
        // Who may stop what runs: a writer of its repository.
        let s = seen_of(&app, &dev, Placed::Before(None)).unwrap();
        let running: Vec<_> = s
            .jobs
            .iter()
            .filter(|(j, _)| j.state == "running")
            .collect();
        assert_eq!(running.len(), 1);
        assert!(!running[0].1, "dev only reads hello");
        let s = seen_of(&app, &admin, Placed::Before(None)).unwrap();
        assert!(s.jobs.iter().any(|(j, stop)| j.id == 4 && *stop));
        assert!(s.jobs.iter().any(|(j, stop)| j.id == 3 && !*stop));
        // Of two repositories they change, both, newest first.
        app.auth.grant("hello", "user:dev", Role::Write).unwrap();
        let both: Vec<String> = lines(&dev).into_iter().map(|l| l.0).collect();
        let uploads: Vec<&str> = both
            .iter()
            .map(|l| l.as_str())
            .filter(|l| l.contains("uploaded"))
            .collect();
        assert_eq!(uploads, ["ann uploaded to hello", "ann uploaded to acme"]);
    }

    /// A reader's jobs are looked for among those of the repositories
    /// it may read, not among the server's newest: many newer jobs of
    /// another repository hide none of them.
    #[test]
    fn activity_finds_a_readers_jobs_past_the_servers_newest() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let other = repo(&app, "other", Kind::Hosted, json!({}));
        let dev = caller(app.auth.create_user("dev", "dev-password", false).unwrap());
        app.auth.grant("acme", "user:dev", Role::Read).unwrap();
        app.db
            .write(|tx| {
                let mut st = tx.prepare(
                    "INSERT INTO jobs (id, repo, kind, state, actor, created, started, finished)
                     VALUES (?1, ?2, 'sync', 'ok', 'ann', ?1, ?1, ?1)",
                )?;
                st.execute(params![1, acme.id])?;
                for id in 2..=(JOB_ROWS as i64 + 100) {
                    st.execute(params![id, other.id])?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let ids: Vec<i64> = seen_of(&app, &dev, Placed::Before(None))
            .unwrap()
            .jobs
            .iter()
            .map(|(j, _)| j.id)
            .collect();
        assert_eq!(ids, [1]);
    }

    /// A page's lines through filters that leave few of a read: found
    /// past a source's read limit, and pages of a filter, Older after
    /// Older, hold every line once.
    #[test]
    fn activity_filters_find_lines_past_a_read_limit() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let admin = app.auth.users().unwrap().into_iter().find(|u| u.admin);
        let admin = caller(admin.unwrap());
        // Three uploads, then more sign-ins than one read takes.
        let n = AUDIT_ROWS as i64 + 50;
        app.db
            .write(|tx| {
                use crate::auth::{audit::append, audit_kind};
                for t in 1..=3 {
                    let f = format!("{t}.txt");
                    append(
                        tx,
                        1000 + t,
                        "ann",
                        "upload",
                        "repo",
                        "acme",
                        Some(acme.id),
                        &f,
                    )?;
                }
                for t in 0..n {
                    let k = audit_kind("login");
                    append(tx, 2000 + t, "bob", "login", k, "bob", None, "console")?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let clock = |t: i64| (String::new(), t.to_string());
        let page = |what: &[(&str, &str)], before: Option<i64>| {
            let q: Vec<(String, String)> = what
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let f = Facets::of(&q, true);
            let first = seen_of(&app, &admin, Placed::Before(before)).unwrap();
            lines_of(&app, &admin, &first, Placed::Before(before), &f, &clock).unwrap()
        };
        // Uploads alone: found past the sign-ins, and nothing older.
        let (shown, older, _, whos) = page(&[("what", UPLOADS)], None);
        let times: Vec<i64> = shown.iter().map(|e| e.time).collect();
        assert_eq!(times, [1003, 1002, 1001]);
        assert_eq!(older, None);
        assert!(whos.contains("ann"), "{whos:?}");
        // Sign-ins: a full page, then the rest down to the oldest, none
        // skipped or twice.
        let mut seen = Vec::new();
        let mut before = None;
        loop {
            let (shown, older, _, _) = page(&[("what", SIGNINS)], before);
            assert!(shown.len() <= SHOWN);
            seen.extend(shown.iter().map(|e| e.time));
            match older {
                Some(t) => before = Some(t),
                None => break,
            }
        }
        let want: Vec<i64> = (0..n).rev().map(|t| 2000 + t).collect();
        assert_eq!(seen, want);
    }

    /// Lane a (P12b): jobs are read by where their lines go, so one made
    /// before many newer jobs and ended among them is on its page; and
    /// pages, Older after Older from the newest, then Newer after Newer
    /// back from the oldest, hold every line once, newest first: a
    /// server admin's, a reader's, and through a filter that leaves few
    /// lines of a read.
    #[test]
    fn activity_pages_hold_every_line_once_both_ways() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let admin = app.auth.users().unwrap().into_iter().find(|u| u.admin);
        let admin = caller(admin.unwrap());
        let dev = caller(app.auth.create_user("dev", "dev-password", false).unwrap());
        app.auth.grant("acme", "user:dev", Role::Read).unwrap();
        let n = 2 * JOB_ROWS as i64 + 100;
        let logins = AUDIT_ROWS as i64 + 50;
        let long = app
            .db
            .write(|tx| {
                // A sync made first and ended among the newest.
                tx.execute(
                    "INSERT INTO jobs (repo, kind, state, actor, created, started, finished)
                     VALUES (?1, 'sync', 'ok', 'ann', 5000, 5000, ?2)",
                    params![acme.id, 10_000 + 10 * (n - 300) + 5],
                )?;
                let long = tx.last_insert_rowid();
                let mut st = tx.prepare(
                    "INSERT INTO jobs (repo, kind, state, actor, created, started, finished)
                     VALUES (?1, 'sync', 'ok', 'ann', ?2, ?2, ?2)",
                )?;
                for i in 0..n {
                    st.execute(params![acme.id, 10_000 + 10 * i])?;
                }
                // More sign-ins, between them, than a read takes.
                for i in 0..logins {
                    let k = crate::auth::audit_kind("login");
                    let t = 10_000 + 10 * i + 3;
                    crate::auth::audit::append(tx, t, "bob", "login", k, "bob", None, "console")?;
                }
                Ok::<_, rusqlite::Error>(long)
            })
            .unwrap();
        let clock = |t: i64| (String::new(), t.to_string());
        // The pages from `span` on of `c`'s Activity through `what`, each
        // of its lines' times and names, newest first.
        let walk = |c: &Caller, what: &[(&str, &str)], mut span: Placed| {
            let q: Vec<(String, String)> = what
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let f = Facets::of(&q, c.is_admin());
            let mut pages: Vec<(Placed, Vec<(i64, String)>)> = Vec::new();
            loop {
                let first = seen_of(&app, c, span).unwrap();
                let (shown, next, _, _) = lines_of(&app, c, &first, span, &f, &clock).unwrap();
                assert!(shown.len() <= SHOWN);
                let lines = shown
                    .iter()
                    .map(|e| {
                        (
                            e.time,
                            e.job.map(|j| format!("job {j}")).unwrap_or_default(),
                        )
                    })
                    .collect();
                pages.push((span, lines));
                span = match (span, next) {
                    (Placed::Before(_), Some(t)) => Placed::Before(Some(t)),
                    (Placed::From(_), Some(t)) => Placed::From(t),
                    (_, None) => return pages,
                };
            }
        };
        for (c, what, want) in [
            (&admin, vec![], n as usize + 1),
            (&admin, vec![("what", SIGNINS)], logins as usize),
            (&dev, vec![], n as usize + 1),
        ] {
            let older = walk(c, &what, Placed::Before(None));
            let lines: Vec<(i64, String)> = older.iter().flat_map(|(_, l)| l.clone()).collect();
            assert!(older.len() > 2, "{what:?}");
            assert_eq!(lines.len(), want, "{what:?}");
            assert!(
                lines.windows(2).all(|w| w[0].0 > w[1].0),
                "{what:?}: each line once, newest first"
            );
            if what.is_empty() {
                assert!(lines.iter().any(|(_, j)| *j == format!("job {long}")));
            }
            // Newer, from the oldest page's time back up to the newest.
            let Some((Placed::Before(Some(t)), oldest)) = older.last().cloned() else {
                panic!("{what:?}: no older page");
            };
            let newer = walk(c, &what, Placed::From(t));
            assert!(newer.len() > 1, "{what:?}");
            let back: Vec<(i64, String)> = newer
                .iter()
                .rev()
                .flat_map(|(_, l)| l.clone())
                .chain(oldest)
                .collect();
            assert_eq!(back, lines, "{what:?}");
        }
    }

    /// Lane a (P12b): a second with more rows than a read takes is read
    /// alone, and the lines of the other source just past it once (they
    /// were read again, and shown twice).
    #[test]
    fn activity_reads_a_full_second_alone() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let admin = app.auth.users().unwrap().into_iter().find(|u| u.admin);
        let admin = caller(admin.unwrap());
        app.db
            .write(|tx| {
                for t in 49_990..50_000 {
                    tx.execute(
                        "INSERT INTO jobs (repo, kind, state, actor, created, started, finished)
                         VALUES (?1, 'sync', 'ok', 'ann', ?2, ?2, ?2)",
                        params![acme.id, t],
                    )?;
                }
                let k = crate::auth::audit_kind("login");
                for _ in 0..AUDIT_ROWS + 50 {
                    crate::auth::audit::append(tx, 50_000, "bob", "login", k, "bob", None, "")?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let clock = |t: i64| (String::new(), t.to_string());
        let q = vec![("what".to_string(), SYNCS.to_string())];
        let f = Facets::of(&q, true);
        for span in [Placed::Before(None), Placed::From(0)] {
            let first = seen_of(&app, &admin, span).unwrap();
            let (shown, next, _, _) = lines_of(&app, &admin, &first, span, &f, &clock).unwrap();
            let times: Vec<i64> = shown.iter().map(|e| e.time).collect();
            let want: Vec<i64> = (49_990..50_000).rev().collect();
            assert_eq!((times, next), (want, None), "{span:?}");
        }
    }

    /// A row written after newer ones with an older time (a failed
    /// login's, its first write refused) does not move the audit's
    /// horizon below rows not read: Older through a filter that leaves
    /// few lines finds every one.
    #[test]
    fn activity_reads_past_a_row_written_late() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let admin = app.auth.users().unwrap().into_iter().find(|u| u.admin);
        let admin = caller(admin.unwrap());
        app.db
            .write(|tx| {
                use crate::auth::audit::append;
                for i in 0..1000 {
                    let who = if i % 50 == 0 { "carol" } else { "ann" };
                    let f = format!("{i}.txt");
                    append(
                        tx,
                        10_000 + i,
                        who,
                        "upload",
                        "repo",
                        "acme",
                        Some(acme.id),
                        &f,
                    )?;
                }
                let k = crate::auth::audit_kind("login failed");
                append(tx, 10_500, "anonymous", "login failed", k, "bob", None, "")?;
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let clock = |t: i64| (String::new(), t.to_string());
        let q = vec![("who".to_string(), "carol".to_string())];
        let f = Facets::of(&q, true);
        let span = Placed::Before(None);
        let first = seen_of(&app, &admin, span).unwrap();
        let (shown, next, _, _) = lines_of(&app, &admin, &first, span, &f, &clock).unwrap();
        let times: Vec<i64> = shown.iter().map(|e| e.time).collect();
        let want: Vec<i64> = (0..20).rev().map(|i| 10_000 + 50 * i).collect();
        assert_eq!((times, next), (want, None));
    }

    /// The page's facets: none of What is all but sign-ins, which only
    /// a server admin is shown; a line is shown when it is of all asked.
    #[test]
    fn activity_facets_filter_its_lines() {
        let q = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let f = Facets::of(&q(&[]), true);
        assert_eq!(f.what, [UPLOADS, SYNCS, SETTINGS]);
        let f = Facets::of(&q(&[("what", SIGNINS)]), false);
        assert_eq!(f.what, [UPLOADS, SYNCS, SETTINGS]);
        let f = Facets::of(&q(&[("what", SIGNINS), ("what", "nothing")]), true);
        assert_eq!(f.what, [SIGNINS]);
        let f = Facets::of(
            &q(&[("what", SYNCS), ("repo", "acme"), ("who", "ann")]),
            true,
        );
        let e = |repo: &str, by: &str, what: &'static str| Event {
            time: 0,
            t: String::new(),
            actor: String::new(),
            by: by.into(),
            before: String::new(),
            repo: repo.into(),
            after: String::new(),
            what,
            tag: String::new(),
            more: String::new(),
            job: None,
            bad: false,
        };
        assert!(f.takes(&e("acme", "ann", SYNCS)));
        assert!(!f.takes(&e("hello", "ann", SYNCS)));
        assert!(!f.takes(&e("acme", "bob", SYNCS)));
        assert!(!f.takes(&e("acme", "ann", UPLOADS)));
        assert_eq!(what_of("import start", "repo", "3"), None);
        assert_eq!(what_of("scan start", "repo", "3"), None);
        assert_eq!(what_of("scan", "repo", "ok"), None);
        assert_eq!(what_of("republish", "repo", "failed"), None);
        assert_eq!(what_of("yank", "repo", ""), Some(UPLOADS));
        assert_eq!(what_of("grant", "repo", "user:bob write"), Some(SETTINGS));
        assert_eq!(what_of("key delete", "key", ""), Some(SETTINGS));
    }

    /// A repository made, an upstream password set: words and a tag of
    /// their own, not the audit's raw action under "upload".
    #[test]
    fn every_kind_of_change_is_said_in_words() {
        for (action, words, what, tag) in [
            ("repo create", "made", SETTINGS, "settings"),
            (
                "upstream secret",
                "changed the upstream password of",
                SETTINGS,
                "settings",
            ),
            (
                "file version delete",
                "deleted a file's version in",
                UPLOADS,
                "removal",
            ),
            (
                "upload held",
                "had an upload held for review in",
                UPLOADS,
                "review",
            ),
            (
                "held release",
                "released a held upload in",
                UPLOADS,
                "review",
            ),
            (
                "held reject",
                "rejected a held upload in",
                UPLOADS,
                "review",
            ),
            ("held expire", "let a held upload go in", UPLOADS, "review"),
            ("state", "changed a version's state in", UPLOADS, "review"),
            ("redact", "redacted a file in", UPLOADS, "review"),
            (
                "unredact",
                "served a redacted file again in",
                UPLOADS,
                "review",
            ),
            ("name claim", "claimed a name for", SETTINGS, "settings"),
            (
                "name release",
                "released a claimed name of",
                SETTINGS,
                "settings",
            ),
            (
                "repo token create",
                "made a token that reads",
                SETTINGS,
                "settings",
            ),
            (
                "repo token revoke",
                "revoked a token of",
                SETTINGS,
                "settings",
            ),
        ] {
            let w = what_of(action, "repo", "").unwrap();
            assert_eq!((verb(action).0, w), (words, what), "{action}");
            assert_eq!(tag_of(action, w), tag, "{action}");
        }
        // A server hook's rows are of their own kind: the server's
        // settings.
        for (action, words) in [
            ("hook", "set the hook"),
            ("hook remove", "removed the hook"),
        ] {
            let w = what_of(action, "hook", "").unwrap();
            assert_eq!((verb(action).0, w), (words, SETTINGS), "{action}");
        }
        assert_eq!(job_words(jobs::scan::KIND), "Scan for secrets");
        // The first admin's password file deleted: the server's row.
        let a = "admin password file delete";
        assert_eq!(crate::auth::audit_kind(a), "server");
        assert_eq!(verb(a), ("deleted the first admin's password file", false));
        // A share link's rows: its repository named, its action in words.
        for (action, words) in [
            ("share", "made a share link to a file of"),
            ("share revoke", "revoked a share link of"),
        ] {
            let w = what_of(action, "share", "").unwrap();
            assert_eq!((verb(action).0, w), (words, SETTINGS), "{action}");
            assert_eq!(tag_of(action, w), "share", "{action}");
        }
    }

    /// An `admin import`'s row says that the host imported a dump, of
    /// how many repositories, with the counts of all it took in when
    /// opened, among syncs and jobs.
    #[test]
    fn activity_says_an_admin_import_with_its_counts() {
        let (_d, app) = app();
        let admin = app.auth.users().unwrap().into_iter().find(|u| u.admin);
        let admin = caller(admin.unwrap());
        let rep = |n: usize| crate::jobs::dump::ImportReport {
            repos: (0..n)
                .map(|_| crate::jobs::dump::RepoReport::default())
                .collect(),
            users: 2,
            ..Default::default()
        };
        let clock = |t: i64| (String::new(), t.to_string());
        for (n, said) in [
            (3, "host imported a dump of 3 repositories"),
            (1, "host imported a dump of 1 repository"),
        ] {
            app.auth.audit("host", "admin import", "", &rep(n).counts());
            let all = events(
                &seen_of(&app, &admin, Placed::Before(None)).unwrap(),
                &clock,
            );
            let e = all.iter().find(|e| e.more == rep(n).counts()).unwrap();
            assert_eq!(
                (line(e).as_str(), e.what, e.tag.as_str()),
                (said, SYNCS, "import")
            );
            assert!(e.more.contains("; 2 users, "), "{}", e.more);
        }
        assert_eq!(imported("what"), "imported a dump");
    }

    /// A share link's rows name its repository, whose page they link
    /// to, as a repository's rows do; a writer who is not its admin is
    /// told that the checks held or refused an upload, not what they
    /// said, nor what its settings of them became.
    #[test]
    fn share_rows_name_their_repository_and_checks_are_for_admins() {
        let (_d, app) = app();
        let acme = repo(&app, "acme", Kind::Hosted, json!({}));
        let dev = caller(app.auth.create_user("dev", "dev-password", false).unwrap());
        let lead = caller(
            app.auth
                .create_user("lead", "lead-password", false)
                .unwrap(),
        );
        app.auth.grant("acme", "user:dev", Role::Write).unwrap();
        app.auth.grant("acme", "user:lead", Role::Admin).unwrap();
        app.db
            .write(|tx| {
                crate::auth::audit::append(
                    tx,
                    1,
                    "dev",
                    "share",
                    "share",
                    "acme/share/1",
                    Some(acme.id),
                    "a.txt until 2026-12-17 00:00 UTC, uses not counted",
                )
            })
            .unwrap();
        let held = "held change 1: lic refused it: Traceback /srv/lic.py";
        app.auth
            .audit_repo("dev", "upload held", acme.id, "acme", held);
        app.auth.audit(
            "lead",
            "repo settings",
            "acme",
            r#"{"hooks_before":["lic"],"keep_versions":"5"}"#,
        );
        let clock = |t: i64| (String::new(), t.to_string());
        let shown = |c: &Caller| -> Vec<(String, String)> {
            events(&seen_of(&app, c, Placed::Before(None)).unwrap(), &clock)
                .iter()
                .map(|e| (line(e), e.more.clone()))
                .collect()
        };
        let theirs = shown(&dev);
        let want = [
            (
                "lead changed the settings of acme",
                r#"{"keep_versions":"5"}; the checks before or after publishing not shown"#,
            ),
            (
                "dev had an upload held for review in acme",
                api::GATE_ROW_HIDDEN,
            ),
            (
                "dev made a share link to a file of acme",
                "a.txt until 2026-12-17 00:00 UTC, uses not counted",
            ),
        ];
        let want: Vec<_> = want
            .iter()
            .map(|(l, m)| (l.to_string(), m.to_string()))
            .collect();
        assert_eq!(theirs, want);
        let admins = shown(&lead);
        assert_eq!(
            admins[0].1,
            r#"{"hooks_before":["lic"],"keep_versions":"5"}"#
        );
        assert_eq!(admins[1].1, held);
    }
}
