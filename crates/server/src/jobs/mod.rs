// SPDX-License-Identifier: AGPL-3.0-only

//! Jobs: mirror syncs, imports and republishes, run in the background
//! with a log, one at a time per repository; syncs are started by hand
//! or by a mirror's schedule, imports by hand, republishes by the
//! server ([`republish`]), scans for secrets by hand ([`scan`]). The
//! server's own jobs, a full check and a backup, are of no repository
//! ([`start_server`]).

pub mod backup;
pub mod cleanup;
pub(crate) mod cron;
pub mod dump;
pub mod import;
pub(crate) mod mirror_index;
pub(crate) mod mirror_pkgs;
pub(crate) mod mirror_version;
pub mod promote;
pub mod republish;
pub mod resign;
pub mod scan;
pub mod schedules;

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkgpod_base::addr::{Address, Host, HttpAddr, RsyncAddr, Use};
use pkgpod_base::db::Db;
use pkgpod_base::now;
use pkgpod_engine::{Kind, RepoInfo};
use pkgpod_mirror::fetch::Http;
use pkgpod_mirror::rsync::{Mode, RsyncMirror};
use pkgpod_net::{Client, Egress, Options, Reach, Scope};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::auth::Caller;
use crate::{App, Error, Names, Result};

#[derive(Default)]
pub struct Jobs {
    /// The jobs running here, by their repositories' names.
    running: Mutex<HashMap<String, Running>>,
    /// Syncs running per storage, and those waiting.
    slots: Arc<Slots>,
    /// Republishes running per storage: [`REPUBLISHES_PER_STORAGE`].
    republishes: Arc<Slots>,
    /// The server is stopping: no job starts, and those running are
    /// cancelled and recorded as stopped by the server (and what runs
    /// past a job's end, as a walk of its tree, stops).
    pub(crate) stopping: AtomicBool,
    /// The schedules the scheduler could not read, by mirror id: each
    /// warned of once (until it changes), not every minute.
    unread: Mutex<HashMap<i64, String>>,
    /// Tests: called with a repository's name once its job's running
    /// entry is removed.
    #[cfg(test)]
    ended: Mutex<Option<crate::Checked>>,
    /// Tests: called with a repository's name once its job is asked to
    /// stop, before the cancel's row is written.
    #[cfg(test)]
    cancelled: Mutex<Option<crate::Checked>>,
    /// Tests: the next job started gets no thread, as when the system
    /// gives none.
    #[cfg(test)]
    no_thread: AtomicBool,
}

/// A job running here: its id, its cancel, whether a caller cancelled
/// it (not the server's stop alone), and its repository as the job's
/// start found it (that one, not another made again under its name;
/// none for a job of the server's own, [`start_server`]).
struct Running {
    id: i64,
    cancel: Arc<AtomicBool>,
    asked: Arc<AtomicBool>,
    repo: Option<RepoInfo>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Job {
    pub id: i64,
    pub repo: String,
    pub kind: String,
    /// queued, running, ok, failed, cancelled, stopped (the server
    /// stopped under it)
    pub state: String,
    pub actor: String,
    /// The stopped job this one runs again ([`requeue`]).
    #[serde(default)]
    pub retry_of: Option<i64>,
    pub created: i64,
    pub started: Option<i64>,
    pub finished: Option<i64>,
    pub summary: String,
    pub report: Value,
}

/// A sync's summary to a caller who is not shown it whole (`whole_to`).
pub const HIDDEN: &str = "its summary and log are shown to those who may sync the mirror";

/// Another job's summary (an import's, a republish's) to an anonymous
/// caller (`whole_to`).
pub const HIDDEN_ANONYMOUS: &str = "its summary and log are shown to logged-in readers";

/// A scan's summary to a caller who is not a repository admin
/// (`whole_to`).
pub const HIDDEN_ADMINS: &str = "its summary and log are shown to the repository's admins";

/// What a job of `kind`'s summary says to a caller not shown it whole.
pub fn hidden(kind: &str) -> &'static str {
    match kind {
        "sync" => HIDDEN,
        scan::KIND => HIDDEN_ADMINS,
        _ => HIDDEN_ANONYMOUS,
    }
}

/// Whether caller `c` is shown a job of `kind` of repository `r` whole:
/// its summary, report and log. A sync names the mirror's source, in its
/// log as it fetches and, failed, in its summary and report (the error,
/// with the address it could not reach): it is shown whole only to who
/// sees the source ([`crate::serving::sees_upstream`], never a caller
/// who has not logged in). Another job's (an import's source, a
/// republish's packages) to logged-in readers: not to an anonymous
/// reader of a public repository. A scan's (the first characters of
/// the secrets it found) to the repository's admins.
pub(crate) fn whole_to(app: &App, c: &Caller, r: &RepoInfo, kind: &str) -> bool {
    match kind {
        "sync" => crate::serving::sees_upstream(app, c, r),
        scan::KIND => crate::serving::role(app, c, r) >= Some(crate::auth::Role::Admin),
        _ => !c.is_anonymous(),
    }
}

/// [`whole_to`] of a job of repository `r`, or of the server's own
/// (None, [`start_server`]): those are shown to server admins alone,
/// whole ([`crate::api::job_for`]).
pub(crate) fn whole_of(app: &App, c: &Caller, r: Option<&RepoInfo>, kind: &str) -> bool {
    r.is_none_or(|r| whole_to(app, c, r, kind))
}

impl Job {
    /// Lane a (P12b): where Activity places this job's line: when it
    /// ended, else when it began, else when it was made ([`PLACED`]).
    pub(crate) fn placed(&self) -> i64 {
        self.finished.or(self.started).unwrap_or(self.created)
    }

    /// [`Job::shown_to`] of a job of repository `r`, or of the server's
    /// own (None): that one as it is, to the server admins who alone
    /// are shown it.
    pub(crate) fn shown_as(self, app: &App, c: &Caller, r: Option<&RepoInfo>) -> Job {
        match r {
            Some(r) => self.shown_to(app, c, r),
            None => self,
        }
    }

    /// This job of repository `r` as caller `c` is shown it: whole, or
    /// ([`whole_to`]) with [`hidden`]'s words for its summary and no
    /// report. Its state and times are shown to all who may read `r`, who
    /// started it to logged-in readers (an anonymous one is given "").
    pub(crate) fn shown_to(mut self, app: &App, c: &Caller, r: &RepoInfo) -> Job {
        if !whole_to(app, c, r, &self.kind) {
            self.summary = hidden(&self.kind).to_string();
            self.report = Value::Null;
        }
        if c.is_anonymous() {
            self.actor = String::new();
        }
        self
    }
}

/// A job's columns, its repository by name ("" for a job of the
/// server's own, [`start_server`]): of `jobs j LEFT JOIN repos r`
/// ([`FROM`]).
const COLS: &str = "j.id, ifnull(r.name, ''), j.kind, j.state, j.actor, j.created, j.started, \
                    j.finished, j.summary, j.report, j.retry_of";
/// Jobs with their repositories, which they go with (a repository's
/// delete takes its jobs); the server's own have none.
const FROM: &str = "jobs j LEFT JOIN repos r ON r.id = j.repo";
/// [`Job::placed`] in SQL.
const PLACED: &str = "COALESCE(j.finished, j.started, j.created)";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Job> {
    let report: Option<String> = r.get(9)?;
    Ok(Job {
        id: r.get(0)?,
        repo: r.get(1)?,
        kind: r.get(2)?,
        state: r.get(3)?,
        actor: r.get(4)?,
        created: r.get(5)?,
        started: r.get(6)?,
        finished: r.get(7)?,
        summary: r.get(8)?,
        report: report
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null),
        retry_of: r.get(10)?,
    })
}

/// The newest jobs, at most `limit`, of the repository of id `repo`
/// (or of all).
pub fn list(db: &Db, repo: Option<i64>, limit: usize) -> Result<Vec<Job>> {
    // A statement each, which SQLite plans with its index.
    let (q, p) = match repo {
        Some(r) => (
            format!("SELECT {COLS} FROM {FROM} WHERE j.repo = ?1 ORDER BY j.id DESC LIMIT ?2"),
            vec![r, limit as i64],
        ),
        None => (
            format!("SELECT {COLS} FROM {FROM} ORDER BY j.id DESC LIMIT ?1"),
            vec![limit as i64],
        ),
    };
    Ok(db.read(|c| {
        let mut st = c.prepare_cached(&q)?;
        let v = st
            .query_map(rusqlite::params_from_iter(p), row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, rusqlite::Error>(v)
    })?)
}

/// Which jobs [`find`] lists; empty fields match all.
#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct Filter {
    /// The repository's name, as a caller gives it.
    #[serde(default)]
    pub repo: Option<String>,
    /// The repository of this id: that one, not another made again
    /// under its name after its rights were checked.
    #[serde(skip)]
    pub repo_id: Option<i64>,
    /// Only jobs of the repositories of these ids (those a caller may
    /// read), so that a limit counts no other's.
    #[serde(skip)]
    pub repo_ids: Option<Vec<i64>>,
    /// sync, import
    #[serde(default)]
    pub kind: Option<String>,
    /// queued, running, ok, failed, cancelled, stopped; "active":
    /// queued or running
    #[serde(default)]
    pub state: Option<String>,
    /// Only jobs older than this one (the next page).
    #[serde(default)]
    pub before: Option<i64>,
    /// Lane a (P12b): Activity's read, by where it places each job
    /// ([`Job::placed`]), not by id: so a job made long before it ended
    /// is read with those that ended about then.
    #[serde(skip)]
    pub placed: Option<Placed>,
}

/// Lane a (P12b): which jobs Activity reads, by where it places them
/// ([`Job::placed`], Unix seconds).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Placed {
    /// Before this time (none: up to now), the newest first: Older.
    Before(Option<i64>),
    /// From this time on, the oldest first: Newer.
    From(i64),
}

/// Jobs as the filter says, newest first (by id; of Activity's read, by
/// where it places them, and from a time on the oldest first).
pub fn find(db: &Db, f: &Filter, limit: usize) -> Result<Vec<Job>> {
    let (q, p) = find_query(f, limit);
    Ok(db.read(|c| {
        let mut st = c.prepare_cached(&q)?;
        let v = st
            .query_map(rusqlite::params_from_iter(p), row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, rusqlite::Error>(v)
    })?)
}

/// [`find`]'s statement and its values: only the conditions the filter
/// gives, each a fixed fragment with its value bound, so that each set
/// of them is a statement of its own, which SQLite plans with its
/// indexes (`jobs_active` for the active ones, say).
fn find_query(f: &Filter, limit: usize) -> (String, Vec<rusqlite::types::Value>) {
    fn some(s: &Option<String>) -> Option<&str> {
        s.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }
    let mut conds: Vec<&str> = Vec::new();
    let mut p: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(r) = some(&f.repo) {
        conds.push("r.name = ?");
        p.push(r.to_string().into());
    }
    if let Some(id) = f.repo_id {
        conds.push("j.repo = ?");
        p.push(id.into());
    }
    if let Some(ids) = &f.repo_ids {
        conds.push("j.repo IN (SELECT value FROM json_each(?))");
        p.push(serde_json::json!(ids).to_string().into());
    }
    if let Some(k) = some(&f.kind) {
        conds.push("j.kind = ?");
        p.push(k.to_string().into());
    }
    match some(&f.state) {
        Some("active") => conds.push("j.state IN ('queued', 'running')"),
        Some(s) => {
            conds.push("j.state = ?");
            p.push(s.to_string().into());
        }
        None => {}
    }
    if let Some(b) = f.before {
        conds.push("j.id < ?");
        p.push(b.into());
    }
    let order = match f.placed {
        Some(Placed::Before(t)) => {
            if let Some(t) = t {
                conds.push("COALESCE(j.finished, j.started, j.created) < ?");
                p.push(t.into());
            }
            "DESC"
        }
        Some(Placed::From(t)) => {
            conds.push("COALESCE(j.finished, j.started, j.created) >= ?");
            p.push(t.into());
            "ASC"
        }
        None => "DESC",
    };
    p.push((limit as i64).into());
    let wher = match conds.is_empty() {
        true => String::new(),
        false => format!(" WHERE {}", conds.join(" AND ")),
    };
    let q = match f.placed {
        None => format!("SELECT {COLS} FROM {FROM}{wher} ORDER BY j.id DESC LIMIT ?"),
        // No index has that order: the ids first, read from the columns
        // before the report, then those rows whole.
        Some(_) => format!(
            "SELECT {COLS} FROM {FROM} WHERE j.id IN \
             (SELECT j.id FROM {FROM}{wher} ORDER BY {PLACED} {order}, j.id {order} LIMIT ?) \
             ORDER BY {PLACED} {order}, j.id {order}"
        ),
    };
    (q, p)
}

pub fn get(db: &Db, id: i64) -> Result<Job> {
    db.read(|c| {
        c.query_row(
            &format!("SELECT {COLS} FROM {FROM} WHERE j.id = ?1"),
            [id],
            row,
        )
        .optional()
    })?
    .ok_or_else(|| Error::NotFound(format!("no job {id}")))
}

pub fn log_path(app: &App, id: i64) -> PathBuf {
    app.cfg.data_dir.join("jobs").join(format!("{id}.log"))
}

/// Each repository's newest jobs are kept whatever their age.
const KEEP_EACH: i64 = 10;

/// Days ended jobs (and their logs) are kept: the server setting
/// `jobs_days`.
pub fn jobs_days(app: &App) -> i64 {
    crate::ops::settings::JOBS_DAYS.count(&app.db)
}

/// Removes ended jobs older than `jobs_days` (0: none), with their logs,
/// keeping each repository's newest ten (and the server's own newest
/// ten); and logs no job names any more. Returns (jobs removed, log
/// bytes freed).
pub fn prune(app: &App) -> Result<(usize, u64)> {
    let days = jobs_days(app);
    let dir = app.cfg.data_dir.join("jobs");
    let mut gone: Vec<i64> = Vec::new();
    if days > 0 {
        let before = now() - days * 86400;
        gone = app.db.read(|c| {
            let mut st = c.prepare(
                "SELECT id FROM jobs j WHERE finished IS NOT NULL AND finished < ?1
                   AND id NOT IN (SELECT id FROM jobs k WHERE k.repo IS j.repo ORDER BY id DESC LIMIT ?2)",
            )?;
            st.query_map(params![before, KEEP_EACH], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<i64>>>()
        })?;
        for chunk in gone.chunks(500) {
            app.db.write(|tx| {
                for id in chunk {
                    tx.execute("DELETE FROM jobs WHERE id = ?1", [id])?;
                }
                Ok::<_, rusqlite::Error>(())
            })?;
        }
    }
    // Logs of jobs that are gone (removed now, or before this ran).
    let known: std::collections::HashSet<i64> = app.db.read(|c| {
        let mut st = c.prepare("SELECT id FROM jobs")?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<std::collections::HashSet<i64>>>()
    })?;
    let mut bytes = 0;
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name
                .strip_suffix(".log")
                .and_then(|n| n.parse::<i64>().ok())
            else {
                continue;
            };
            if !known.contains(&id) {
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok((gone.len(), bytes))
}

/// The ids of the jobs of the repository of id `repo`: those whose
/// logs [`remove_logs`] removes once it is deleted.
pub(crate) fn ids_of(app: &App, repo: i64) -> Result<Vec<i64>> {
    Ok(app.db.read(|c| {
        c.prepare("SELECT id FROM jobs WHERE repo = ?1")?
            .query_map([repo], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()
    })?)
}

/// Removes the logs of jobs `ids` of repository `repo`, deleted: its
/// jobs went with it (a deleted repository's syncs and imports, a sync
/// naming its source, are no one's), and the audit log keeps that they
/// ran. A log not removed now goes with the daily [`prune`].
pub(crate) fn remove_logs(app: &App, repo: &str, ids: &[i64]) {
    for id in ids {
        let log = log_path(app, *id);
        if let Err(e) = std::fs::remove_file(&log)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("{repo}: removing {}: {e}", log.display());
        }
    }
}

/// Most of a job's log one request reads: a log can be gigabytes (rsync
/// names every file), so it is read in parts.
pub const LOG_PART: u64 = 256 << 10;

/// Bytes `from..next` of a job's log, whole lines, and the log's size.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct LogPart {
    pub text: String,
    pub from: u64,
    pub next: u64,
    pub size: u64,
}

/// At most `max` bytes of the job's log from byte `from`, up to the last
/// whole line (the rest comes with the next read; a line longer than
/// `max` comes in pieces).
pub fn log_from(app: &App, id: i64, from: u64, max: u64) -> LogPart {
    read_log(&log_path(app, id), Some(from), max)
}

/// The end of the job's log: at most `max` bytes, from a line's start.
pub fn log_tail(app: &App, id: i64, max: u64) -> LogPart {
    read_log(&log_path(app, id), None, max)
}

fn read_log(path: &std::path::Path, from: Option<u64>, max: u64) -> LogPart {
    use std::io::{Read, Seek, SeekFrom};
    let max = max.max(1);
    let Ok(mut f) = std::fs::File::open(path) else {
        let at = from.unwrap_or(0);
        return LogPart {
            from: at,
            next: at,
            ..Default::default()
        };
    };
    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
    // A tail is read from the byte before it, to see whether it starts
    // a line.
    let behind = from.is_none() && size > max;
    let mut start = match from {
        Some(n) => n.min(size),
        None => size.saturating_sub(max + 1),
    };
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(start)).is_ok() {
        let _ = f.take(max + behind as u64).read_to_end(&mut buf);
    }
    if behind {
        // From the first line that starts in it (a line longer than the
        // whole tail: its end, from a character's start).
        let cut = match buf.iter().position(|b| *b == b'\n') {
            Some(i) if i + 1 < buf.len() => i + 1,
            _ => {
                let rest = buf.iter().skip(1).take(3);
                1 + rest.take_while(|b| **b & 0xc0 == 0x80).count()
            }
        }
        .min(buf.len());
        buf.drain(..cut);
        start += cut as u64;
    }
    match buf.iter().rposition(|b| *b == b'\n') {
        Some(i) => buf.truncate(i + 1),
        // A line still being written.
        None if from.is_some() && (buf.len() as u64) < max => buf.clear(),
        // A piece of a longer line ends at a character's end, where the
        // next starts: cut in one, both would show U+FFFD. (A character
        // longer than the whole piece is cut, to move on.)
        None => {
            let end = char_end(&buf);
            if end > 0 {
                buf.truncate(end);
            }
        }
    }
    let next = start + buf.len() as u64;
    LogPart {
        text: String::from_utf8_lossy(&buf).into_owned(),
        from: start,
        next,
        size: size.max(next),
    }
}

/// How much of `b` ends at a character's end: all of it, or up to a
/// character cut off at its end.
fn char_end(b: &[u8]) -> usize {
    let Some(i) = (b.len().saturating_sub(4)..b.len())
        .rev()
        .find(|&i| b[i] & 0xc0 != 0x80)
    else {
        return b.len();
    };
    let len = match b[i] {
        0xf0.. => 4,
        0xe0.. => 3,
        0xc0.. => 2,
        _ => 1,
    };
    if b.len() - i < len { i } else { b.len() }
}

/// Jobs that were running when the server stopped (it was killed, or
/// it crashed) did not finish: they are stopped, as those a stopping
/// server cuts, and [`requeue`] starts them again.
pub fn recover(db: &Db) -> Result<()> {
    db.write(|tx| {
        tx.execute(
            "UPDATE jobs SET state = 'stopped', finished = ?1, summary = ?2
             WHERE state IN ('queued', 'running')",
            params![now(), STOPPED_DURING],
        )
    })?;
    Ok(())
}

/// The summary of a job the server stopped under without a stop of its
/// own: it was killed, or it crashed.
const STOPPED_DURING: &str = "the server stopped during the job";

/// How often a job that the server stopped under, and the jobs that ran
/// it again, may have started before it is not run again: a job that
/// kills the server would otherwise start with every start.
pub const STARTS: i64 = 3;

/// The kinds of job [`requeue`] starts again: those its repository
/// alone says how to run. An import is not: what it imports (and a
/// registry's password) is not kept.
const AGAIN: &[&str] = &["sync", republish::KIND];

/// At start, after [`recover`]: starts again every stopped job of a kind
/// in `AGAIN` that is its repository's newest of its kind and that no
/// job runs again yet, as a new job (`retry_of` it, by `server`). One
/// whose chain of runs has started [`STARTS`] times fails instead.
pub fn requeue(app: &Arc<App>) {
    let found: Result<Vec<(i64, i64, String)>> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT j.id, j.repo, j.kind FROM jobs j
             WHERE j.state = 'stopped' AND j.repo IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM jobs k WHERE k.retry_of = j.id)
               AND NOT EXISTS (SELECT 1 FROM jobs k
                               WHERE k.repo = j.repo AND k.kind = j.kind AND k.id > j.id)
             ORDER BY j.id",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    });
    let found = match found {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("jobs the server stopped under: {e}");
            return;
        }
    };
    for (id, repo, kind) in found {
        if !AGAIN.contains(&kind.as_str()) {
            continue;
        }
        if let Err(e) = again(app, id, repo, &kind) {
            tracing::warn!("job {id}: {kind} stopped with the server, not started again: {e}");
        }
    }
}

/// By repository id, how many of its jobs kept the server stopped
/// under, and how many ran a stopped one again.
pub fn stops(db: &Db) -> Result<HashMap<i64, (i64, i64)>> {
    Ok(db.read(|c| {
        let mut st = c.prepare(
            "SELECT repo, sum(state = 'stopped'), sum(retry_of IS NOT NULL) FROM jobs
             WHERE repo IS NOT NULL AND (state = 'stopped' OR retry_of IS NOT NULL)
             GROUP BY repo",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
            .collect::<rusqlite::Result<HashMap<_, _>>>()
    })?)
}

/// How many of the jobs in the chain of job `id` (it, the job it ran
/// again, and so on) started.
fn starts(db: &Db, id: i64) -> Result<i64> {
    Ok(db.read(|c| {
        c.query_row(
            "WITH RECURSIVE chain(id, retry_of, started) AS (
                 SELECT id, retry_of, started FROM jobs WHERE id = ?1
                 UNION ALL
                 SELECT k.id, k.retry_of, k.started FROM jobs k JOIN chain c ON k.id = c.retry_of
             )
             SELECT count(*) FROM chain WHERE started IS NOT NULL",
            [id],
            |r| r.get(0),
        )
    })?)
}

/// [`requeue`] of stopped job `id`, a `kind` of the repository of id
/// `repo` (and a republish check's, [`republish`]). A republish failed
/// so holds the repository's republishes.
pub(crate) fn again(app: &Arc<App>, id: i64, repo: i64, kind: &str) -> Result<()> {
    let n = starts(&app.db, id)?;
    if n >= STARTS {
        let why = format!("the server stopped during it {n} times: not started again");
        app.db.write(|tx| {
            tx.execute(
                "UPDATE jobs SET state = 'failed', summary = ?1 WHERE id = ?2 AND state = 'stopped'",
                params![why, id],
            )
        })?;
        tracing::warn!("job {id}: {kind}: {why}");
        if kind == republish::KIND {
            republish::hold(app, repo, id)?;
        }
        return Ok(());
    }
    let names = app.hold_names();
    let Some(r) = app.engine.repos()?.into_iter().find(|r| r.id == repo) else {
        return Ok(());
    };
    let new = match kind {
        "sync" => sync_job(app, &names, &r, "server", Some(id))?,
        republish::KIND => republish::start(
            app,
            &names,
            &r,
            "server",
            Some(id),
            "the server stopped during the one before",
        )?,
        _ => return Ok(()),
    };
    tracing::info!(
        "job {new}: {kind} of {} started again (job {id} stopped with the server)",
        r.name
    );
    Ok(())
}

/// Removes what a server that stopped during a job, or crashed, left:
/// imports' staging trees, and the uploads being written then in every
/// storage's store/tmp (but one found offline). Run at start, before
/// anything can make more.
pub fn remove_leftovers(app: &App) {
    for r in app.engine.repos().unwrap_or_default() {
        if app.engine.offline(&r.storage).is_none() {
            import::remove_staging(&r);
        }
    }
    for (name, path) in app.engine.storages().unwrap_or_default() {
        // Not its own: nothing there is touched.
        if app.engine.offline(&name).is_some() {
            continue;
        }
        let tmp = path.join("store").join("tmp");
        let Ok(rd) = std::fs::read_dir(&tmp) else {
            continue;
        };
        let (mut n, mut bytes) = (0, 0);
        for e in rd.flatten() {
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            if e.file_type().is_ok_and(|t| t.is_file()) && std::fs::remove_file(e.path()).is_ok() {
                n += 1;
                bytes += size;
            }
        }
        if n > 0 {
            tracing::info!(
                "storage {name}: removed {n} unfinished upload(s) ({})",
                crate::serving::human(bytes)
            );
        }
    }
}

impl Jobs {
    pub fn running(&self, repo: &str) -> Option<i64> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(repo)
            .map(|j| j.id)
    }

    /// Asks job `id`, running in repository `repo` as its caller found
    /// it, to stop: not a job of another repository, made again under
    /// its name. Returns the job's repository. It ends `cancelled`, the
    /// server stopping meanwhile or not: it is not run again.
    pub fn cancel(&self, id: i64, repo: &RepoInfo) -> Result<RepoInfo> {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let Some((j, r)) = running.values().find_map(|j| {
            let r = j.repo.as_ref().filter(|r| j.id == id && r.id == repo.id)?;
            Some((j, r.clone()))
        }) else {
            return Err(Error::Conflict(format!("job {id} is not running")));
        };
        j.asked.store(true, Ordering::Relaxed);
        j.cancel.store(true, Ordering::Relaxed);
        drop(running);
        #[cfg(test)]
        {
            let f = self
                .cancelled
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(f) = f {
                f(&r.name)
            }
        }
        Ok(r)
    }

    /// The server stops: no job starts from now on, and the running ones
    /// are asked to stop.
    pub fn cancel_all(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        for j in self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            j.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Whether no job runs.
    pub fn idle(&self) -> bool {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// The job of `repo` no longer runs here, the last of what it does:
    /// a delete of its repository, refused until then, may come next
    /// (and in tests the hook of its end runs, as such a delete would).
    fn end(&self, repo: &str) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(repo);
        #[cfg(test)]
        {
            let f = self.ended.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(f) = f {
                f(repo)
            }
        }
    }
}

/// What a stopping server writes for the jobs that did not end in time
/// (their threads end with the process): stopped, but one a caller
/// cancelled, which is not run again.
pub fn stopped(app: &App) {
    let ids: Vec<(i64, bool)> = app
        .jobs
        .running
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .map(|j| (j.id, j.asked.load(Ordering::Relaxed)))
        .collect();
    for (id, asked) in ids {
        tracing::warn!("job {id} did not stop in time: cut");
        let (state, summary) = match asked {
            true => ("cancelled", CANCELLED_CUT),
            false => ("stopped", STOPPED),
        };
        let _ = app.db.write(|tx| {
            tx.execute(
                "UPDATE jobs SET state = ?1, finished = ?2, summary = ?3
                 WHERE id = ?4 AND state IN ('queued', 'running')",
                params![state, now(), summary, id],
            )
        });
    }
}

/// The summary of a job the server stopped as it stopped.
const STOPPED: &str = "the server stopped";

/// The summary of a cancelled job that had not ended when the server
/// stopped.
const CANCELLED_CUT: &str = "cancelled; the server stopped before it ended";

/// What a job runs: (all fine, summary, report) or why it failed.
type Work = Box<
    dyn FnOnce(
            &App,
            &RepoInfo,
            &AtomicBool,
            &(dyn Fn(&str) + Sync),
        ) -> Result<(bool, String, Value), String>
        + Send,
>;

/// Starts a sync of mirror `r`, as its caller found it; returns the job
/// id. Refused if `r` was deleted since (whether or not another was made
/// under its name), and while its disk, or the data directory's, takes
/// no new bytes ([`crate::ops::disk::Disks::takes`]; one running goes
/// on).
pub fn start_sync(app: &Arc<App>, names: &Names, r: &RepoInfo, actor: &str) -> Result<i64> {
    sync_job(app, names, r, actor, None)
}

/// [`start_sync`], the sync running stopped job `retry_of` again if
/// given.
fn sync_job(
    app: &Arc<App>,
    names: &Names,
    r: &RepoInfo,
    actor: &str,
    retry_of: Option<i64>,
) -> Result<i64> {
    // As it is now (its settings), if it is still the one found.
    let r = match app.engine.repo(&r.name) {
        Ok(now) if now.id == r.id => now,
        Ok(_) | Err(pkgpod_engine::Error::NotFound(_)) => {
            return Err(Error::NotFound(format!("{} was deleted", r.name)));
        }
        Err(e) => return Err(e.into()),
    };
    if r.kind != Kind::Mirror {
        return Err(Error::Invalid(format!("{} is not a mirror", r.name)));
    }
    app.disk.takes(&r.storage)?;
    // A versioned mirror's sync that went well ends in a version.
    let by = actor.to_string();
    start_again(
        app,
        names,
        r,
        "sync",
        actor,
        retry_of,
        Box::new(move |app, r, cancel, log| {
            let synced = sync(app, r, cancel, log);
            // What the console lists of it, read once, however it went.
            mirror_index::refresh(r, cancel, log);
            mirror_version::after_sync(app, r, synced?, &by, cancel, log)
        }),
    )
}

/// Syncs that may run at once on one storage (the server setting
/// `syncs_per_storage`; 0: no limit). Mirrors on the same disks slow
/// one another: more at once is not more done.
pub fn syncs_per_storage(app: &App) -> i64 {
    crate::ops::settings::SYNCS_PER_STORAGE.count(&app.db)
}

/// Republishes that run at once on one storage: each reads every
/// package's metadata of its repository and signs, and the server's
/// check finds every repository due at once after a key changes.
pub const REPUBLISHES_PER_STORAGE: i64 = 1;

/// Jobs of a kind running per storage, those waiting for a slot there
/// in the order they asked (`Slots::line_up`), and a wake-up for
/// them.
#[derive(Default)]
pub struct Slots {
    line: Mutex<Line>,
    freed: std::sync::Condvar,
}

/// Slots taken and tickets waiting, by storage.
#[derive(Default)]
struct Line {
    taken: HashMap<String, i64>,
    /// The tickets waiting, oldest first.
    waiting: HashMap<String, VecDeque<u64>>,
    /// The last ticket given.
    last: u64,
}

impl Line {
    /// Ticket `n` waits for a slot on `storage` no more.
    fn leave(&mut self, storage: &str, n: u64) {
        if let Some(l) = self.waiting.get_mut(storage) {
            l.retain(|t| *t != n);
            if l.is_empty() {
                self.waiting.remove(storage);
            }
        }
    }
}

impl Slots {
    fn lock(&self) -> std::sync::MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A ticket for a slot on `storage`, after every one given before:
    /// a freed slot goes to the oldest ticket waiting ([`Ticket::take`]).
    fn line_up(self: &Arc<Self>, storage: &str) -> Ticket {
        let mut l = self.lock();
        l.last += 1;
        let n = l.last;
        l.waiting
            .entry(storage.to_string())
            .or_default()
            .push_back(n);
        Ticket {
            slots: self.clone(),
            storage: storage.to_string(),
            n,
            held: false,
        }
    }
}

/// A job's place in the line for a slot on its storage, then the slot
/// it took. Dropped (a job that panics or is cancelled too), it gives
/// up its place, or the slot back, and wakes those waiting.
pub(crate) struct Ticket {
    slots: Arc<Slots>,
    storage: String,
    n: u64,
    held: bool,
}

impl Ticket {
    /// Waits for a slot: the oldest tickets waiting take those free,
    /// `limit` of them on the storage (read each time: a change applies
    /// to those waiting; 0: no limit). `waiting` is called once if it
    /// has to wait. False if cancelled while it waited: its place is
    /// given up, and a slot freed meanwhile is not taken.
    fn take(
        &mut self,
        limit: &dyn Fn() -> i64,
        cancel: &AtomicBool,
        waiting: impl FnOnce(),
    ) -> bool {
        let mut waiting = Some(waiting);
        let slots = self.slots.clone();
        let mut l = slots.lock();
        loop {
            if cancel.load(Ordering::Relaxed) {
                l.leave(&self.storage, self.n);
                drop(l);
                // Those after it may take a slot now.
                slots.freed.notify_all();
                return false;
            }
            let limit = limit();
            let taken = l.taken.get(&self.storage).copied().unwrap_or(0);
            // How many wait before it.
            let before = l
                .waiting
                .get(&self.storage)
                .and_then(|w| w.iter().position(|t| *t == self.n))
                .unwrap_or(0) as i64;
            if limit == 0 || before < limit - taken {
                l.leave(&self.storage, self.n);
                *l.taken.entry(self.storage.clone()).or_insert(0) += 1;
                self.held = true;
                drop(l);
                // The next may take one too (the limit was raised).
                slots.freed.notify_all();
                return true;
            }
            if let Some(w) = waiting.take() {
                drop(l);
                w();
                l = slots.lock();
                continue;
            }
            l = slots
                .freed
                .wait_timeout(l, std::time::Duration::from_secs(1))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut l = self.slots.lock();
        if self.held {
            if let Some(n) = l.taken.get_mut(&self.storage) {
                *n = (*n - 1).max(0);
            }
        } else {
            l.leave(&self.storage, self.n);
        }
        drop(l);
        self.slots.freed.notify_all();
    }
}

/// Starts a job of `kind` on repository `r`, one at a time per
/// repository. With the names held from the finding of `r` through the
/// job's start, the job is of `r`: refused if `r` was deleted, and a
/// delete of `r` after waits for the start, then is refused while the
/// job runs. So a job of a deleted repository never runs or is listed
/// as one made again under its name.
pub fn start(
    app: &Arc<App>,
    names: &Names,
    r: RepoInfo,
    kind: &str,
    actor: &str,
    work: Work,
) -> Result<i64> {
    start_again(app, names, r, kind, actor, None, work)
}

/// [`start`], the job running stopped job `retry_of` again if given.
/// Its `started` is when its work starts: a sync or a republish that
/// waits for a slot has none until then, so a stop while it waits is no
/// start of its chain's ([`STARTS`]).
pub(crate) fn start_again(
    app: &Arc<App>,
    _names: &Names,
    r: RepoInfo,
    kind: &str,
    actor: &str,
    retry_of: Option<i64>,
    work: Work,
) -> Result<i64> {
    let repo = r.name.clone();
    // Nothing runs on a storage found offline.
    app.engine.writable(&r)?;
    let cancel = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicBool::new(false));
    // Syncs wait for a slot on their storage, and republishes for one
    // of theirs.
    let line = match kind {
        "sync" => Some(&app.jobs.slots),
        republish::KIND => Some(&app.jobs.republishes),
        _ => None,
    };
    let (id, ticket) = {
        let mut running = app.jobs.running.lock().unwrap_or_else(|e| e.into_inner());
        if app.jobs.stopping.load(Ordering::Relaxed) {
            return Err(Error::Conflict("the server is stopping".into()));
        }
        if let Some(j) = running.get(&repo) {
            return Err(Error::Conflict(format!(
                "{repo} has a job running (job {})",
                j.id
            )));
        }
        // In one statement, only while `r` is there.
        let id = app.db.write(|tx| {
            let n = tx.execute(
                "INSERT INTO jobs (repo, kind, state, actor, created, started, retry_of)
                 SELECT ?1, ?2, 'running', ?3, ?4, ?4, ?5
                 WHERE EXISTS (SELECT 1 FROM repos WHERE id = ?1)",
                params![r.id, kind, actor, now(), retry_of],
            )?;
            Ok::<_, rusqlite::Error>((n == 1).then(|| tx.last_insert_rowid()))
        })?;
        let Some(id) = id else {
            return Err(Error::NotFound(format!("{repo} was deleted")));
        };
        running.insert(
            repo.clone(),
            Running {
                id,
                cancel: cancel.clone(),
                asked: asked.clone(),
                repo: Some(r.clone()),
            },
        );
        // Its place in the line, as its id is given: the jobs waiting
        // start in the order asked, not as their threads come to wait.
        (id, line.map(|l| l.line_up(&r.storage)))
    };
    let app2 = app.clone();
    let actor2 = actor.to_string();
    let kind2 = kind.to_string();
    let job = move || {
        let file = log_file(&app2, id);
        let log = |line: &str| log_line(&file, line);
        log(&format!("{kind2} of {} started by {actor2}", r.name));
        tracing::info!("job {id}: {kind2} of {} started by {actor2}", r.name);
        // A job that panics ends failed, not running until the server
        // restarts.
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Its slot, held while it works (given up as it ends,
            // however).
            let mut ticket = ticket;
            if let Some(t) = ticket.as_mut() {
                let storage = r.storage.clone();
                let limit: &dyn Fn() -> i64 = match kind2.as_str() {
                    "sync" => &|| syncs_per_storage(&app2),
                    _ => &|| REPUBLISHES_PER_STORAGE,
                };
                let took = t.take(limit, &cancel, || {
                        log(&match kind2.as_str() {
                            "sync" => format!(
                                "waiting: {} syncs run on storage {storage} at once (syncs_per_storage)",
                                syncs_per_storage(&app2)
                            ),
                            _ => format!("waiting: one {kind2} runs on storage {storage} at a time"),
                        });
                        let _ = app2.db.write(|tx| {
                            tx.execute(
                                "UPDATE jobs SET state = 'queued', started = NULL WHERE id = ?1",
                                [id],
                            )
                        });
                    });
                // Cancelled while it waited: it never started.
                if !took {
                    return (
                        "cancelled",
                        "interrupted while waiting".to_string(),
                        Value::Null,
                        false,
                    );
                }
                let _ = app2.db.write(|tx| {
                        tx.execute(
                            "UPDATE jobs SET state = 'running', started = ?1 WHERE id = ?2 AND state = 'queued'",
                            params![now(), id],
                        )
                    });
            }
            let mut res =
                crate::ops::metrics::measured(&kind2, &log, || work(&app2, &r, &cancel, &log));
            drop(ticket);
            // Its tree as last walked; walked again, when due, after
            // the job ends.
            let mut walk = false;
            if let Ok((true, _, rep)) = &mut res
                && kind2 == "sync"
                && r.kind == pkgpod_engine::Kind::Mirror
            {
                walk = crate::ops::metrics::tree_measured(&app2, &r, &log, rep);
            }
            let (state, summary, report) = match res {
                Ok((true, s, rep)) => ("ok", s, rep),
                Ok((false, s, rep)) => ("failed", s, rep),
                Err(e) if cancel.load(Ordering::Relaxed) => ("cancelled", e, Value::Null),
                Err(e) => ("failed", e, Value::Null),
            };
            (state, summary, report, walk)
        }));
        let (mut state, mut summary, report, walk) = ended.unwrap_or_else(|p| {
            let why = p
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| p.downcast_ref::<&str>().copied())
                .unwrap_or("");
            tracing::error!("job {id}: {kind2} of {} panicked: {why}", r.name);
            ("failed", "internal error".to_string(), Value::Null, false)
        });
        // Stopped by the server's stop alone: run again at start. A
        // caller's cancel stays one.
        if state == "cancelled"
            && !asked.load(Ordering::Relaxed)
            && app2.jobs.stopping.load(Ordering::Relaxed)
        {
            state = "stopped";
            summary = STOPPED.to_string();
        }
        log(&format!("{state}: {summary}"));
        if state == "failed" {
            tracing::warn!("job {id}: {kind2} of {} failed: {summary}", r.name);
        } else {
            tracing::info!("job {id}: {kind2} of {}: {state}: {summary}", r.name);
        }
        // A mirror's last good sync, kept with it: its jobs are pruned.
        let synced = now();
        if state == "ok" && kind2 == "sync" {
            crate::serving::mirrors::keep_synced(&app2, &r, synced, &summary, &report);
        }
        // Until its end is written (a full disk, say), the job stays
        // running here as it does in the database: nothing else
        // starts on the repository, and a cancel is harmless.
        write_end(&app2, id, state, &summary, &report);
        // Its row too, while it runs here: its repository's delete,
        // refused until it ends, comes after it.
        app2.auth.audit_repo(&actor2, &kind2, r.id, &r.name, state);
        app2.jobs.end(&r.name);
        // Past its end: a walk of a large tree holds nothing.
        if walk && state == "ok" {
            crate::ops::metrics::walk_tree(&app2, &r, id, synced, &log);
        }
    };
    // No thread given (too many, no memory): the job, its slot's ticket
    // with it, is dropped unrun. It ends failed here, else its row and
    // running entry stay and the repository refuses every job until a
    // restart; the server's failure, not the caller's.
    if let Err(e) = app.jobs.spawn(format!("{kind}-{repo}"), job) {
        let why = format!("no thread for the job: {e}");
        tracing::error!("job {id}: {kind} of {repo}: {why}");
        let ended = app.db.write(|tx| {
            tx.execute(
                "UPDATE jobs SET state = 'failed', finished = ?1, summary = ?2 WHERE id = ?3",
                params![now(), why, id],
            )
        });
        if let Err(e) = ended {
            tracing::error!("job {id}: writing its end (failed): {e}");
        }
        app.jobs.end(&repo);
        return Err(Error::Base(e.into()));
    }
    Ok(id)
}

/// Job `id`'s log, made (emptied: what a database restored from a
/// backup gave this id to may have left one); None where it cannot be
/// written, and the job runs on without it.
fn log_file(app: &App, id: i64) -> Mutex<Option<std::fs::File>> {
    let path = log_path(app, id);
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    Mutex::new(std::fs::File::create(&path).ok())
}

/// A line of a job's log, after the time.
fn log_line(file: &Mutex<Option<std::fs::File>>, line: &str) {
    let t = crate::console::when(Some(now()));
    if let Some(f) = file.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        let _ = writeln!(f, "{t} {line}");
    }
}

/// Writes how job `id` ended, trying again (a full disk, say) until it
/// is written.
fn write_end(app: &App, id: i64, state: &str, summary: &str, report: &Value) {
    let mut pause = Duration::from_secs(1);
    while let Err(e) = app.db.write(|tx| {
        tx.execute(
            "UPDATE jobs SET state = ?1, finished = ?2, summary = ?3, report = ?4 WHERE id = ?5",
            params![state, now(), summary, report.to_string(), id],
        )
    }) {
        tracing::error!(
            "job {id}: writing its end ({state}): {e}; trying again in {}s",
            pause.as_secs()
        );
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_secs(60));
    }
}

/// What a job of the server's own runs ([`start_server`]): (all fine,
/// summary, report) or why it failed. It logs with the function given.
pub type ServerWork = Box<
    dyn FnOnce(&App, &(dyn Fn(&str) + Sync)) -> std::result::Result<(bool, String, Value), String>
        + Send,
>;

/// A full check of every blob's sha256 ([`crate::ops::daily::scrub_all`]).
pub const CHECK: &str = "check";
/// A backup into the server's backup directory ([`backup::into_dir`]).
pub const BACKUP: &str = "backup";

/// Starts a job of the server's own, of `kind` ([`CHECK`], [`BACKUP`]):
/// one of each kind at a time; returns its id. It is listed with the
/// repositories' jobs, of no repository (its `repo` is ""), and shown
/// to server admins alone (`job_for()`); it runs to its end
/// (nothing it runs can be stopped midway), and the server's stop cuts
/// it (stopped, not run again). Its end is audited, as the server's.
pub fn start_server(
    app: &Arc<App>,
    kind: &'static str,
    actor: &str,
    work: ServerWork,
) -> Result<i64> {
    let key = format!(":{kind}");
    let id = {
        let mut running = app.jobs.running.lock().unwrap_or_else(|e| e.into_inner());
        if app.jobs.stopping.load(Ordering::Relaxed) {
            return Err(Error::Conflict("the server is stopping".into()));
        }
        if let Some(j) = running.get(&key) {
            return Err(Error::Conflict(format!(
                "a {kind} is running (job {})",
                j.id
            )));
        }
        let id = app.db.write(|tx| {
            tx.execute(
                "INSERT INTO jobs (repo, kind, state, actor, created, started)
                 VALUES (NULL, ?1, 'running', ?2, ?3, ?3)",
                params![kind, actor, now()],
            )?;
            Ok::<_, rusqlite::Error>(tx.last_insert_rowid())
        })?;
        running.insert(
            key.clone(),
            Running {
                id,
                cancel: Arc::new(AtomicBool::new(false)),
                asked: Arc::new(AtomicBool::new(false)),
                repo: None,
            },
        );
        id
    };
    let (app2, actor2, key2) = (app.clone(), actor.to_string(), key.clone());
    let job = move || {
        let file = log_file(&app2, id);
        let log = |line: &str| log_line(&file, line);
        log(&format!("{kind} started by {actor2}"));
        tracing::info!("job {id}: {kind} started by {actor2}");
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&app2, &log)));
        let (state, summary, report) = match ended {
            Ok(Ok((true, s, rep))) => ("ok", s, rep),
            Ok(Ok((false, s, rep))) => ("failed", s, rep),
            Ok(Err(e)) => ("failed", e, Value::Null),
            Err(_) => {
                tracing::error!("job {id}: {kind} panicked");
                ("failed", "internal error".to_string(), Value::Null)
            }
        };
        log(&format!("{state}: {summary}"));
        if state == "failed" {
            tracing::warn!("job {id}: {kind} failed: {summary}");
        } else {
            tracing::info!("job {id}: {kind}: {state}: {summary}");
        }
        write_end(&app2, id, state, &summary, &report);
        app2.auth.audit(&actor2, kind, "", state);
        app2.jobs.end(&key2);
    };
    if let Err(e) = app.jobs.spawn(format!("{kind}-server"), job) {
        let why = format!("no thread for the job: {e}");
        tracing::error!("job {id}: {kind}: {why}");
        let ended = app.db.write(|tx| {
            tx.execute(
                "UPDATE jobs SET state = 'failed', finished = ?1, summary = ?2 WHERE id = ?3",
                params![now(), why, id],
            )
        });
        if let Err(e) = ended {
            tracing::error!("job {id}: writing its end (failed): {e}");
        }
        app.jobs.end(&key);
        return Err(Error::Base(e.into()));
    }
    Ok(id)
}

impl Jobs {
    /// Runs `f` on a new thread named `name`, if the system gives one
    /// (in tests, not when [`Jobs::no_thread`] says so).
    fn spawn(&self, name: String, f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
        #[cfg(test)]
        if self.no_thread.swap(false, Ordering::Relaxed) {
            return Err(std::io::Error::other("no thread (a test's)"));
        }
        std::thread::Builder::new().name(name).spawn(f).map(drop)
    }
}

fn list_of(r: &RepoInfo, k: &str) -> Vec<String> {
    r.setting_list(k)
}

/// The host a Debian-style mirror names in `project/trace/<host>` after
/// a sync, as mirror checkers expect: that of the repository's first
/// address.
fn trace_host(r: &RepoInfo) -> Option<String> {
    list_of(r, "urls").iter().find_map(|u| {
        reqwest::Url::parse(u)
            .ok()?
            .host_str()
            .map(str::to_ascii_lowercase)
    })
}

/// What a Debian-style mirror's trace names: its host (as
/// [`trace_host`] has it) and the upstream's host name alone (the trace
/// is public: no path, port or user). None without an address.
fn trace_of(r: &RepoInfo, source: &Address) -> Option<pkgpod_mirror::trace::Trace> {
    let upstream = match source {
        Address::Http(a) => a.host().to_string(),
        Address::Rsync(a) => a.host().to_string(),
        Address::Local(_) | Address::Registry(_) => "unknown".into(),
    };
    Some(pkgpod_mirror::trace::Trace {
        host: trace_host(r)?,
        upstream,
    })
}

/// A deb mirror's upstream keys, as its `keyring` setting holds them
/// (None, logged, when it is empty).
fn keyring_of(
    r: &RepoInfo,
    log: &(dyn Fn(&str) + Sync),
) -> std::result::Result<Option<pkgpod_deb::verify::Keyring>, String> {
    let keyring = r.setting_str("keyring").trim();
    if keyring.is_empty() {
        log("no keyring: the upstream's signature is not checked");
        return Ok(None);
    }
    pkgpod_deb::verify::Keyring::from_bytes(keyring.as_bytes())
        .map(Some)
        .map_err(|e| format!("keyring: {e}"))
}

fn int_of(r: &RepoInfo, k: &str, d: i64) -> i64 {
    r.settings.get(k).and_then(Value::as_i64).unwrap_or(d)
}

/// How a job fetches from its source: through the server's Egress, at
/// the reach of who set the address (its host's; every other host,
/// one its documents or redirects name, at public reach).
pub(crate) struct Fetching {
    egress: Arc<Egress>,
    reach: Reach,
    /// Whether the job's log may name the address the source's host
    /// resolved to: a sync's, shown only to who sees its source, does;
    /// an import's, shown to every logged-in reader ([`whole_to`]), does
    /// not.
    shows_address: bool,
    /// A mirror's upstream secret for its source's origin: the origin
    /// and the `Authorization` sent there alone.
    auth: Option<(pkgpod_base::addr::Origin, String)>,
}

impl Fetching {
    /// An import's, at the reach of who started it.
    pub(crate) fn new(egress: Arc<Egress>, reach: Reach) -> Fetching {
        Fetching {
            egress,
            reach,
            shows_address: false,
            auth: None,
        }
    }

    /// A mirror's: internal addresses only from the host of a source a
    /// server admin set last (`addr_trusted`), or that upstream_allow
    /// lists. The flag is read with the source it is about: a sync
    /// whose source was changed after it was started (as it waited for
    /// a slot, say) fails.
    pub(crate) fn of_mirror(app: &App, r: &RepoInfo) -> std::result::Result<Fetching, String> {
        let now: Option<(String, bool)> = app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT settings, addr_trusted FROM repos WHERE id = ?1",
                    [r.id],
                    |x| Ok((x.get(0)?, x.get(1)?)),
                )
                .optional()
            })
            .map_err(|e: rusqlite::Error| e.to_string())?;
        let Some((settings, trusted)) = now else {
            return Err(format!("{} was deleted", r.name));
        };
        let settings: Value = serde_json::from_str(&settings).unwrap_or_default();
        let source = settings["source"].as_str().unwrap_or("").trim();
        if source != r.setting_str("source").trim() {
            return Err("the source was changed after the sync started: start it again".into());
        }
        let reach = if trusted {
            Reach::Internal
        } else {
            Reach::Public
        };
        // Its secret for its source's origin (an http(s) source's), as
        // a proxy's for its upstream's.
        let origin = source_of(r).ok().and_then(|a| a.origin());
        let auth = match origin {
            Some(o) => app
                .upstream_secret(r.id, &o)
                .map_err(|e| format!("its upstream secret: {e}"))?
                .map(|s| (o, s.authorization())),
            None => None,
        };
        Ok(Fetching {
            egress: app.egress(),
            reach,
            shows_address: true,
            auth,
        })
    }

    /// The check before anything is fetched from `host`: refused when it
    /// is, or resolves only to, addresses outside the reach (a name that
    /// does not resolve here is left to the fetches).
    pub(crate) fn check(&self, host: &Host) -> std::result::Result<(), String> {
        block_on(self.egress.check(host, self.reach))?
            .map(|_| ())
            .map_err(|e| format!("the source: {e}"))
    }

    /// The HTTP client of a source at `src` (None: a directory on the
    /// server, which no request goes to).
    pub(crate) fn client(&self, src: Option<&HttpAddr>) -> std::result::Result<Client, String> {
        let scope = src.map_or(Scope::Public, |a| Scope::of(a.host(), self.reach));
        let opts = Options::new(format!("pkgpod/{}", pkgpod_base::version()))
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(60));
        self.egress
            .client(scope, &opts)
            .map_err(|e| format!("an HTTP client: {e}"))
    }

    /// The HTTP fetcher of a source at `src` (as [`Fetching::client`]),
    /// with a mirror's upstream secret for its origin.
    pub(crate) fn http(&self, src: Option<&HttpAddr>) -> std::result::Result<Http, String> {
        let http = Http::with_client(self.client(src)?).map_err(|e| e.to_string())?;
        match &self.auth {
            Some((origin, value)) => http
                .with_auth(origin.clone(), value)
                .map_err(|e| e.to_string()),
            None => Ok(http),
        }
    }

    /// The rsync run of `src` in `mode`: its host resolved and checked
    /// here, rsync run against the address. A sync's log names that
    /// address; an import's names the source alone, and the address
    /// goes to the server's log.
    pub(crate) fn rsync(
        &self,
        src: &RsyncAddr,
        mode: Mode,
        log: &(dyn Fn(&str) + Sync),
    ) -> std::result::Result<RsyncMirror, String> {
        let t = block_on(self.egress.rsync_target(src, self.reach))?
            .map_err(|e| format!("the source: {e}"))?;
        let mut m = RsyncMirror::to(&t, mode);
        if self.shows_address {
            log(&format!("rsync from {src} at {}", t.url()));
        } else {
            log(&format!("rsync from {src}"));
            tracing::info!("an import's rsync from {src} at {}", t.url());
            m.shown = Some(src.clone());
        }
        Ok(m)
    }
}

/// Waits for `f` on a job's thread, or another outside tokio.
pub(crate) fn block_on<F: std::future::Future>(f: F) -> std::result::Result<F::Output, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("a runtime: {e}"))?;
    Ok(rt.block_on(f))
}

/// A mirror's source, as its format reads it.
pub(crate) fn source_of(r: &RepoInfo) -> std::result::Result<Address, String> {
    let text = r.setting_str("source").trim().to_string();
    if text.is_empty() {
        return Err("the mirror has no source".into());
    }
    Address::parse(&text, Use::MirrorSource { format: &r.format })
        .map_err(|e| format!("the source: {e}"))
}

/// What an rsync run did, in a line.
fn rsync_summary(rep: &pkgpod_mirror::rsync::RsyncReport) -> String {
    format!(
        "{} file(s) transferred ({}), {} deleted{}{}",
        rep.passes.iter().map(|p| p.files_transferred).sum::<u64>(),
        crate::serving::human(rep.passes.iter().map(|p| p.bytes_transferred).sum()),
        rep.passes.iter().map(|p| p.files_deleted).sum::<u64>(),
        match rep.reruns {
            0 => String::new(),
            n => format!(", the index pass ran again {n} time(s)"),
        },
        rep.error
            .as_deref()
            .map(|e| format!("; {e}"))
            .unwrap_or_default()
    )
}

/// How a plain tree is fetched.
pub(crate) struct TreeOpts {
    pub excludes: Vec<String>,
    pub delete: bool,
    pub max_delete: usize,
    pub bwlimit: Option<u32>,
    pub parallel: usize,
}

/// Brings `dest` to the tree at `source` (rsync or http(s) listings),
/// fetched as `out` says; `state` keeps what the engine needs between
/// runs. Returns (ok, summary, report).
pub(crate) fn fetch_tree(
    source: &Address,
    out: &Fetching,
    o: &TreeOpts,
    dest: &std::path::Path,
    state: &std::path::Path,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let interrupted = |e: pkgpod_mirror::Error| match e {
        pkgpod_mirror::Error::Interrupted => "interrupted".to_string(),
        e => e.to_string(),
    };
    std::fs::create_dir_all(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    std::fs::create_dir_all(state).map_err(|e| format!("{}: {e}", state.display()))?;
    let src = match source {
        Address::Http(a) => a,
        Address::Rsync(a) => {
            let mut m = out.rsync(a, Mode::Tree, log)?;
            m.delete = o.delete;
            m.max_delete = o.max_delete;
            m.bwlimit = o.bwlimit;
            m.excludes = o.excludes.clone();
            // Its state keeps whether the tree may hold what an
            // interrupted transfer left (looked for only then).
            let ctx = pkgpod_mirror::rsync::Ctx {
                dest,
                state: Some(state),
                cancel,
                log,
            };
            let rep = pkgpod_mirror::rsync::sync(&m, &ctx).map_err(interrupted)?;
            return Ok((rep.ok, rsync_summary(&rep), json!(rep)));
        }
        Address::Local(_) | Address::Registry(_) => {
            return Err("a tree is fetched over rsync or http(s)".into());
        }
    };
    out.check(src.host())?;
    let mut m = pkgpod_mirror::files::FilesMirror::at(src);
    m.delete = o.delete;
    m.max_delete = o.max_delete;
    m.excludes = o.excludes.clone();
    m.parallel = o.parallel;
    let http = out.http(Some(src))?.with_limit(o.bwlimit);
    let ctx = pkgpod_mirror::files::FilesCtx {
        http: &http,
        dest,
        state: Some(state),
        cancel,
        log,
    };
    let rep = pkgpod_mirror::files::sync(&m, &ctx).map_err(interrupted)?;
    let mut summary = format!(
        "{} file(s) transferred ({}), {} unchanged, {} deleted",
        rep.transferred,
        crate::serving::human(rep.bytes),
        rep.unchanged,
        rep.deleted
    );
    if rep.failed > 0 {
        summary.push_str(&format!(", {} failed", rep.failed));
    }
    if rep.brake {
        summary.push_str("; nothing deleted: more than max_delete would have gone");
    }
    if let Some(e) = &rep.error {
        summary.push_str(&format!("; {e}"));
    }
    Ok((rep.ok, summary, json!(rep)))
}

/// Runs a mirror's engine into its tree, fetching at the reach of who
/// set its source: (all fine, summary, report).
fn sync(
    app: &App,
    r: &RepoInfo,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let source = source_of(r)?;
    let out = Fetching::of_mirror(app, r)?;
    let dest = r.tree_dir();
    let state = r.storage_path.join("state").join(&r.name);
    std::fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    std::fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let bwlimit = Some(int_of(r, "bwlimit", 0))
        .filter(|b| *b > 0)
        .map(|b| b as u32);
    let interrupted = |e: pkgpod_mirror::Error| match e {
        pkgpod_mirror::Error::Interrupted => "interrupted".to_string(),
        e => e.to_string(),
    };
    if r.format == "files" {
        let rep = fetch_tree(
            &source,
            &out,
            &TreeOpts {
                excludes: list_of(r, "excludes"),
                delete: r.setting_bool("prune"),
                max_delete: int_of(r, "max_delete", 10_000).max(0) as usize,
                bwlimit,
                parallel: int_of(r, "parallel", 4).clamp(1, 64) as usize,
            },
            &dest,
            &state,
            cancel,
            log,
        )?;
        return Ok(rep);
    }
    // An http(s) base, or a deb mirror's directory on the server.
    let web = match &source {
        Address::Http(a) => {
            out.check(a.host())?;
            Some(a)
        }
        Address::Local(_) => None,
        Address::Registry(_) => return Err("the source: not a mirror's".into()),
        Address::Rsync(a) => {
            // Packages first, then the indexes that name them.
            let mode = match r.format.as_str() {
                "rpm" => Mode::Rpm,
                "arch" => Mode::Arch,
                "apk" => Mode::Apk,
                _ => Mode::Apt,
            };
            let mut m = out.rsync(a, mode, log)?;
            m.delete = r.setting_bool("prune");
            m.max_delete = int_of(r, "max_delete", 10_000).max(0) as usize;
            m.bwlimit = bwlimit;
            if r.format == "deb" {
                m.trace = trace_of(r, &source);
                m.keyring = keyring_of(r, log)?;
            }
            let ctx = pkgpod_mirror::rsync::Ctx {
                dest: &dest,
                state: Some(&state),
                cancel,
                log,
            };
            let rep = pkgpod_mirror::rsync::sync(&m, &ctx).map_err(interrupted)?;
            return Ok((rep.ok, rsync_summary(&rep), json!(rep)));
        }
    };
    let base = || web.ok_or_else(|| format!("a {} mirror reads over http(s)", r.format));
    let http = out.http(web)?.with_limit(bwlimit);
    let ctx = pkgpod_mirror::http::Ctx {
        http: &http,
        dest: &dest,
        state_dir: &state,
        cancel,
        log,
    };
    if r.format == "rpm" {
        let mut m = pkgpod_mirror::rpm::RpmMirror::at(base()?, &list_of(r, "repos"));
        m.prune = r.setting_bool("prune");
        m.allow_older = r.setting_bool("allow_older");
        m.max_delete = int_of(r, "max_delete", 10_000).max(0) as usize;
        m.parallel = int_of(r, "parallel", 8).clamp(1, 64) as usize;
        let keyring = r.setting_str("keyring").trim();
        if keyring.is_empty() {
            log("no keyring: the upstream's signatures are not checked");
        } else {
            m.keyring = Some(
                pkgpod_deb::verify::Keyring::from_bytes(keyring.as_bytes())
                    .map_err(|e| format!("keyring: {e}"))?,
            );
        }
        let rep = pkgpod_mirror::rpm::sync(&m, &ctx).map_err(interrupted)?;
        let mut s = format!(
            "{} file(s) downloaded ({}), {} deleted",
            rep.downloaded,
            crate::serving::human(rep.downloaded_bytes),
            rep.deleted
        );
        if rep.would_delete > 0 {
            s.push_str(&format!(", {} unreferenced left", rep.would_delete));
        }
        for x in rep.repos.iter().filter(|x| !x.ok) {
            s.push_str(&format!(
                "; {}: {}",
                if x.repo.is_empty() { "/" } else { &x.repo },
                x.error.as_deref().unwrap_or("failed")
            ));
        }
        return Ok((rep.ok(), s, json!(rep)));
    }
    if r.format == "apk" {
        let mut m = pkgpod_mirror::apk::ApkMirror::at(
            base()?,
            &list_of(r, "branches"),
            &list_of(r, "repos"),
            &list_of(r, "architectures"),
        );
        m.prune = r.setting_bool("prune");
        m.max_delete = int_of(r, "max_delete", 10_000).max(0) as usize;
        m.parallel = int_of(r, "parallel", 8).clamp(1, 64) as usize;
        let rep = pkgpod_mirror::apk::sync(&m, &ctx).map_err(interrupted)?;
        let mut s = format!(
            "{} file(s) downloaded ({}), {} deleted",
            rep.downloaded,
            crate::serving::human(rep.downloaded_bytes),
            rep.deleted
        );
        if rep.would_delete > 0 {
            s.push_str(&format!(", {} unreferenced left", rep.would_delete));
        }
        for x in rep.repos.iter().filter(|x| !x.ok) {
            s.push_str(&format!(
                "; {}: {}",
                x.repo,
                x.error.as_deref().unwrap_or("failed")
            ));
        }
        return Ok((rep.ok(), s, json!(rep)));
    }
    if r.format == "arch" {
        let mut m = pkgpod_mirror::arch::ArchMirror::at(
            base()?,
            &list_of(r, "repos"),
            &list_of(r, "architectures"),
        );
        let layout = r.setting_str("layout").trim();
        if !layout.is_empty() {
            m.layout = layout.to_string();
        }
        m.prune = r.setting_bool("prune");
        m.max_delete = int_of(r, "max_delete", 10_000).max(0) as usize;
        m.parallel = int_of(r, "parallel", 8).clamp(1, 64) as usize;
        let rep = pkgpod_mirror::arch::sync(&m, &ctx).map_err(interrupted)?;
        let mut s = format!(
            "{} file(s) downloaded ({}), {} deleted",
            rep.downloaded,
            crate::serving::human(rep.downloaded_bytes),
            rep.deleted
        );
        if rep.would_delete > 0 {
            s.push_str(&format!(", {} unreferenced left", rep.would_delete));
        }
        for x in rep.repos.iter().filter(|x| !x.ok) {
            s.push_str(&format!(
                "; {} ({}): {}",
                x.repo,
                x.arch,
                x.error.as_deref().unwrap_or("failed")
            ));
        }
        return Ok((rep.ok(), s, json!(rep)));
    }
    let dists = list_of(r, "dists");
    if dists.is_empty() {
        return Err("an http mirror needs dists to follow".into());
    }
    let mut m = pkgpod_mirror::http::HttpMirror::at(
        &source,
        &dists.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .map_err(|e| e.to_string())?;
    m.components = list_of(r, "components");
    m.architectures = list_of(r, "architectures");
    m.sources = r.setting_bool("sources");
    m.udebs = r.setting_bool("udebs");
    m.indexes =
        pkgpod_mirror::http::Indexes::parse(r.setting_str("indexes")).map_err(|e| e.to_string())?;
    m.extras = list_of(r, "extras");
    m.prune = r.setting_bool("prune");
    m.max_delete = int_of(r, "max_delete", 10_000).max(0) as usize;
    m.parallel = int_of(r, "parallel", 8).clamp(1, 64) as usize;
    m.ignore_missing = list_of(r, "ignore_missing").into_iter().collect();
    m.allow_older = r.setting_bool("allow_older");
    m.keyring = keyring_of(r, log)?;
    m.trace = trace_of(r, &source);
    let rep = pkgpod_mirror::http::sync(&m, &ctx).map_err(interrupted)?;
    let mut s = format!(
        "{} file(s) downloaded ({}), {} deleted",
        rep.downloaded,
        crate::serving::human(rep.downloaded_bytes),
        rep.deleted
    );
    if rep.would_delete > 0 {
        s.push_str(&format!(", {} unreferenced left", rep.would_delete));
    }
    for d in rep.dists.iter().filter(|d| !d.ok) {
        s.push_str(&format!(
            "; {}: {}",
            d.dist,
            d.error.as_deref().unwrap_or("failed")
        ));
    }
    if rep.reruns > 0 {
        s.push_str(&format!(
            "; ran again {} time(s): the upstream changed meanwhile",
            rep.reruns
        ));
    }
    if !rep.missing_upstream.is_empty() {
        s.push_str(&format!(
            "; {} file(s) gone upstream: the job's page can allow them",
            rep.missing_upstream.len()
        ));
    }
    Ok((rep.ok(), s, json!(rep)))
}

/// Starts scheduled syncs: each minute, those of the mirrors whose
/// schedules run in the minutes since the last it looked at, in the
/// server's time zone (`cron::window`: a minute it came late for is
/// not lost, and where the clock goes back what ran does not run
/// again). It reads the database and starts the syncs off the
/// runtime's threads (`start_due`).
pub fn scheduler(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = None;
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            let Some((from, to)) = cron::window(last, jiff::Timestamp::now()) else {
                continue;
            };
            last = Some(to);
            let app = app.clone();
            let tz = jiff::tz::TimeZone::system();
            let _ = tokio::task::spawn_blocking(move || start_due(&app, &tz, from, to)).await;
        }
    })
}

/// Starts the sync of each mirror whose schedule runs in a minute after
/// `from` up to `to` (whole minutes; the wall clock of `tz`), once
/// however many it runs in, unless the schedules are paused. Reads the
/// settings and the repositories, and starts with the names held, which
/// a create or delete holds a while: on a thread that may wait.
fn start_due(app: &Arc<App>, tz: &jiff::tz::TimeZone, from: jiff::Timestamp, to: jiff::Timestamp) {
    if schedules_paused(app) {
        return;
    }
    let Ok(repos) = app.engine.repos() else {
        return;
    };
    let mut unread = HashMap::new();
    for r in repos.into_iter().filter(|r| r.kind == Kind::Mirror) {
        let expr = r.setting_str("schedule").trim().to_string();
        if expr.is_empty() {
            continue;
        }
        match cron::Cron::parse(&expr) {
            Ok(c) if c.first_run(tz, from, to).is_some() => scheduled_sync(app, &r),
            Ok(_) => {}
            Err(e) => {
                unread.insert(r.id, (r.name.clone(), expr, e));
            }
        }
    }
    // Said once (pkgpod admin doctor lists them).
    for (name, expr, e) in app.jobs.newly_unread(unread) {
        tracing::warn!("{name}: schedule {expr:?}: {e}; it does not sync by it");
    }
}

/// A mirror's schedule not read: its name, the schedule, why.
type Unread = (String, String, String);

impl Jobs {
    /// Of the schedules not read now (`now`, by mirror id), those not
    /// warned of yet, or changed since; the others are forgotten.
    fn newly_unread(&self, now: HashMap<i64, Unread>) -> Vec<Unread> {
        let mut warned = self.unread.lock().unwrap_or_else(|e| e.into_inner());
        warned.retain(|id, _| now.contains_key(id));
        let mut new = Vec::new();
        for (id, (name, expr, e)) in now {
            if warned.get(&id) != Some(&expr) {
                warned.insert(id, expr.clone());
                new.push((name, expr, e));
            }
        }
        new
    }
}

/// Starts the sync of mirror `r`, as the scheduler read it, whose
/// schedule runs: if it is still that mirror (not one made again under
/// its name since). One its disk refuses is skipped, said in a line of
/// the log; its next run tries again.
fn scheduled_sync(app: &Arc<App>, r: &RepoInfo) {
    if app.jobs.running(&r.name).is_none() {
        let names = app.hold_names();
        match start_sync(app, &names, r, "schedule") {
            Ok(id) => tracing::info!("{}: scheduled sync, job {id}", r.name),
            Err(e @ Error::Full { .. }) => {
                tracing::warn!("{}: scheduled sync skipped: {e}", r.name)
            }
            Err(e) => tracing::warn!("{}: scheduled sync: {e}", r.name),
        }
    }
}

/// Whether no scheduled sync starts (the server setting
/// `schedules_paused`; the mirrors keep their schedules, syncs asked
/// for still run).
pub fn schedules_paused(app: &App) -> bool {
    crate::ops::settings::SCHEDULES_PAUSED.flag(&app.db)
}

/// When a mirror's schedule runs next (none while schedules are paused).
pub fn next_run(app: &App, r: &RepoInfo) -> Option<String> {
    next_run_at(app, r).map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
}

/// [`next_run`], as a time with its zone.
pub fn next_run_at(app: &App, r: &RepoInfo) -> Option<jiff::ZonedDateTime> {
    let expr = r.setting_str("schedule").trim();
    if expr.is_empty() || schedules_paused(app) {
        return None;
    }
    let c = cron::Cron::parse(expr).ok()?;
    let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::system());
    c.next_after(&now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(urls: Value) -> RepoInfo {
        RepoInfo {
            id: 1,
            name: "debian".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: "main".into(),
            storage_path: Default::default(),
            settings: json!({ "urls": urls }),
            current: None,
            created: 0,
        }
    }

    fn app() -> (tempfile::TempDir, Arc<App>) {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        (d, app)
    }

    fn ended(app: &App, id: i64) -> Job {
        let t = std::time::Instant::now();
        while app.jobs.running("debian").is_some() {
            assert!(t.elapsed() < Duration::from_secs(20), "job {id} runs on");
            std::thread::sleep(Duration::from_millis(20));
        }
        get(&app.db, id).unwrap()
    }

    /// Repository `name` of format files, made.
    fn made(app: &App, name: &str, kind: Kind, settings: Value) -> RepoInfo {
        app.create_repo(
            pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind,
                storage: None,
                settings,
            },
            "test",
        )
        .unwrap()
    }

    /// No sync or import starts while its repository's disk, or the data
    /// directory's, takes no new bytes: asked for, it is refused (507),
    /// and a schedule skips it with a line in the log; other jobs start.
    /// Once the disk is below the threshold again, they start.
    #[test]
    fn disk_guard_refuses_syncs_and_imports_to_start() {
        use tracing_subscriber::layer::SubscriberExt;
        let (_d, app) = app();
        let avail = crate::ops::disk::tests::fake(&app);
        let m = made(
            &app,
            "m",
            Kind::Mirror,
            json!({"source": "rsync://127.0.0.1:9/m/"}),
        );
        let h = made(&app, "hello", Kind::Hosted, json!({}));
        *avail.lock().unwrap() = (40, 500);
        app.disk.sample(&app);
        let full = "the disk of storage main is 96% full: the server takes no new bytes from 95%";
        let names = app.hold_names();
        let e = start_sync(&app, &names, &m, "ann").unwrap_err();
        assert!(matches!(e, Error::Full { .. }), "{e:?}");
        assert_eq!((e.to_string().as_str(), e.status().as_u16()), (full, 507));
        let req: import::ImportReq =
            serde_json::from_value(json!({"source": "http://127.0.0.1:9/files/"})).unwrap();
        let anon = crate::auth::Caller::anonymous();
        let e = import::start(&app, &names, "hello", req, Reach::Internal, &anon, "ann");
        let e = e.unwrap_err();
        assert_eq!(e.to_string(), full);
        drop(names);
        let w = crate::serving::proxy::tests::Warned::default();
        let log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        scheduled_sync(&app, &m);
        drop(log);
        let said = std::mem::take(&mut *w.0.lock().unwrap());
        assert_eq!(said, [format!("m: scheduled sync skipped: {full}")]);
        assert!(list(&app.db, None, 10).unwrap().is_empty());
        // Another kind of job starts.
        let id = start(
            &app,
            &app.hold_names(),
            h.clone(),
            "test",
            "ann",
            Box::new(|_, _, _, _| Ok((true, "done".into(), Value::Null))),
        )
        .unwrap();
        let t = std::time::Instant::now();
        while app.jobs.running("hello").is_some() {
            assert!(t.elapsed() < Duration::from_secs(20), "job {id} runs on");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(get(&app.db, id).unwrap().state, "ok");
        // Below the threshold again: started (the sync then fails, its
        // source not there).
        *avail.lock().unwrap() = (500, 500);
        app.disk.sample(&app);
        let id = start_sync(&app, &app.hold_names(), &m, "ann").unwrap();
        let t = std::time::Instant::now();
        while app.jobs.running("m").is_some() {
            assert!(t.elapsed() < Duration::from_secs(20), "job {id} runs on");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// How SQLite runs statement `q` (EXPLAIN QUERY PLAN's details).
    fn plan(db: &Db, q: &str, p: Vec<rusqlite::types::Value>) -> String {
        db.read(|c| {
            let mut st = c.prepare(&format!("EXPLAIN QUERY PLAN {q}"))?;
            let v: Vec<String> = st
                .query_map(rusqlite::params_from_iter(p), |r| r.get(3))?
                .collect::<rusqlite::Result<_>>()?;
            Ok::<_, rusqlite::Error>(v.join("; "))
        })
        .unwrap()
    }

    /// The jobs list takes each filter alone or with others, and each
    /// set is a statement of its own that the indexes serve (no `?n IS
    /// NULL OR` SQLite cannot plan with one).
    #[test]
    fn find_takes_each_filter_by_an_index() {
        let (_d, app) = app();
        let a = made(&app, "acme", Kind::Hosted, json!({}));
        let h = made(&app, "hello", Kind::Hosted, json!({}));
        app.db
            .write(|tx| {
                for (id, repo, kind, state) in [
                    (1, a.id, "import", "ok"),
                    (2, h.id, "sync", "failed"),
                    (3, a.id, "sync", "queued"),
                    (4, h.id, "import", "running"),
                    (5, a.id, "import", "failed"),
                ] {
                    tx.execute(
                        "INSERT INTO jobs (id, repo, kind, state, actor, created)
                         VALUES (?1, ?2, ?3, ?4, 'test', ?1)",
                        params![id, repo, kind, state],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let ids = |f: Filter| -> Vec<i64> {
            find(&app.db, &f, 50)
                .unwrap()
                .iter()
                .map(|j| j.id)
                .collect()
        };
        let s = |v: &str| Some(v.to_string());
        assert_eq!(ids(Filter::default()), [5, 4, 3, 2, 1]);
        let acme = Filter {
            repo: s("acme"),
            ..Filter::default()
        };
        assert_eq!(ids(acme.clone()), [5, 3, 1]);
        let imports = Filter {
            kind: s("import"),
            ..acme.clone()
        };
        assert_eq!(ids(imports), [5, 1]);
        let active = Filter {
            state: s("active"),
            ..Filter::default()
        };
        assert_eq!(ids(active.clone()), [4, 3]);
        let failed = Filter {
            state: s(" failed "),
            before: Some(5),
            ..Filter::default()
        };
        assert_eq!(ids(failed), [2]);
        let blank = Filter {
            repo: s(" "),
            kind: s(""),
            ..Filter::default()
        };
        assert_eq!(ids(blank), [5, 4, 3, 2, 1]);
        // By id: that repository's, not another's of its name.
        let by_id = Filter {
            repo_id: Some(a.id),
            before: Some(5),
            ..Filter::default()
        };
        assert_eq!(ids(by_id.clone()), [3, 1]);
        let other = Filter {
            repo: s("acme"),
            repo_id: Some(h.id),
            ..Filter::default()
        };
        assert!(ids(other).is_empty());
        // Of a few repositories (a reader's), and of none.
        let some = |v: Vec<i64>| Filter {
            repo_ids: Some(v),
            ..Filter::default()
        };
        assert_eq!(ids(some(vec![h.id])), [4, 2]);
        assert_eq!(ids(some(vec![a.id, h.id])), [5, 4, 3, 2, 1]);
        assert!(ids(some(Vec::new())).is_empty());
        assert_eq!(list(&app.db, Some(h.id), 50).unwrap().len(), 2);
        assert_eq!(list(&app.db, None, 2).unwrap().len(), 2);
        // The active ones by their partial index, a repository's by its.
        let (q, p) = find_query(&active, 50);
        let how = plan(&app.db, &q, p);
        assert!(how.contains("jobs_active"), "{how}");
        for f in [&acme, &by_id] {
            let (q, p) = find_query(f, 50);
            let how = plan(&app.db, &q, p);
            assert!(how.contains("jobs_repo"), "{how}");
        }
    }

    /// Waits for every job to end.
    fn all_ended(app: &App) {
        let t = std::time::Instant::now();
        while !app.jobs.idle() {
            assert!(t.elapsed() < Duration::from_secs(20), "a job runs on");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The scheduler read mirror m, whose schedule matches; m is deleted
    /// with its tree, and a repository made again under its name. The
    /// sync the scheduler starts then would be the deleted m's: none
    /// starts, none runs as the new m's job, and m's tree, which a mirror
    /// made again under the name would take for its own, is not made
    /// again.
    #[test]
    fn a_deleted_repositorys_scheduled_sync_is_not_a_new_ones() {
        let (_d, app) = app();
        let m = made(
            &app,
            "m",
            Kind::Mirror,
            json!({"source": "http://127.0.0.1:1/"}),
        );
        let tree = m.tree_dir();
        // Syncs on m's storage wait for a slot: one started is still
        // there below.
        let held: Vec<Ticket> = (0..syncs_per_storage(&app))
            .map(|_| {
                let mut t = app.jobs.slots.line_up(&m.storage);
                let limit = || syncs_per_storage(&app);
                assert!(t.take(&limit, &AtomicBool::new(false), || {}));
                t
            })
            .collect();
        // m's delete, by hand: with the names held alone, no job of m
        // runs, and the scheduler starts m's sync meanwhile.
        let delete = app.names();
        assert!(app.jobs.running("m").is_none());
        let (tx, rx) = std::sync::mpsc::channel();
        let (a, old) = (app.clone(), m.clone());
        let t = std::thread::spawn(move || {
            scheduled_sync(&a, &old);
            tx.send(()).unwrap();
        });
        let during = rx.recv_timeout(Duration::from_millis(300)).is_ok();
        app.engine.delete_repo("m").unwrap();
        app.forget_name("m", "test").unwrap();
        std::fs::remove_dir_all(&tree).unwrap();
        drop(delete);
        let again = made(&app, "m", Kind::Hosted, json!({}));
        t.join().unwrap();
        let running = app.jobs.running("m");
        drop(held);
        all_ended(&app);
        assert_eq!(
            running, None,
            "the deleted m's sync runs as the new m's job"
        );
        assert!(!tree.exists(), "the deleted m's sync made its tree again");
        assert!(list(&app.db, Some(again.id), 10).unwrap().is_empty());
        assert!(!during, "m's sync started during its delete");
    }

    /// A job's end row is written while the job runs here: a delete of
    /// its repository, refused until then, comes after it, and the row is
    /// not in the Activity of one made again under the name.
    #[test]
    fn a_deleted_repositorys_job_end_is_not_in_a_new_ones_activity() {
        let (_d, app) = app();
        let m = made(&app, "m", Kind::Hosted, json!({}));
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Mutex::new(tx);
        let a = app.clone();
        *app.jobs.ended.lock().unwrap() = Some(Arc::new(move |repo: &str| {
            a.delete_repo(repo, "test", false).unwrap();
            let again = made(&a, repo, Kind::Hosted, json!({}));
            tx.lock().unwrap().send(again).unwrap();
        }));
        start(
            &app,
            &app.hold_names(),
            m,
            "test",
            "ann",
            Box::new(|_, _, _, _| Ok((true, "done".into(), Value::Null))),
        )
        .unwrap();
        let again = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("m deleted and made again");
        *app.jobs.ended.lock().unwrap() = None;
        let t = std::time::Instant::now();
        let rows = loop {
            let rows = app.auth.audit_log(50).unwrap();
            if rows.iter().any(|r| r["action"] == "test") {
                break rows;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "no end row");
            std::thread::sleep(Duration::from_millis(20));
        };
        // Newest first.
        let at = |action: &str| rows.iter().position(|r| r["action"] == action);
        assert!(
            at("test") > at("repo delete"),
            "the deleted m's job ended after its delete: {rows:?}"
        );
        let shown = app.auth.audit_for(again.id, 50).unwrap();
        assert!(
            shown.iter().all(|r| r["action"] != "test"),
            "the deleted m's job end is in the new m's Activity: {shown:?}"
        );
    }

    /// A job started with names held, with a repository as it was found
    /// before it was deleted and one made again under its name: refused,
    /// and no job is the new one's.
    #[test]
    fn a_deleted_repositorys_job_is_not_started_as_a_new_ones() {
        let (_d, app) = app();
        let old = made(&app, "m", Kind::Hosted, json!({}));
        app.delete_repo("m", "test", false).unwrap();
        let again = made(&app, "m", Kind::Hosted, json!({}));
        let started = start(
            &app,
            &app.hold_names(),
            old,
            "test",
            "ann",
            Box::new(|_, _, _, _| Ok((true, "done".into(), Value::Null))),
        );
        all_ended(&app);
        assert!(matches!(started, Err(Error::NotFound(_))), "{started:?}");
        assert!(
            list(&app.db, Some(again.id), 10).unwrap().is_empty(),
            "the deleted m's job is the new m's"
        );
    }

    /// A job of `r` that runs until it is cancelled or `done` is set.
    fn waiting(app: &Arc<App>, r: RepoInfo, done: Arc<AtomicBool>) -> i64 {
        start(
            app,
            &app.hold_names(),
            r,
            "sync",
            "ann",
            Box::new(move |_, _, cancel, _| {
                while !cancel.load(Ordering::Relaxed) {
                    if done.load(Ordering::Relaxed) {
                        return Ok((true, "done".into(), Value::Null));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err("interrupted".into())
            }),
        )
        .unwrap()
    }

    /// Waits for the job of repository `repo` to end here.
    fn not_running(app: &App, repo: &str) {
        let t = std::time::Instant::now();
        while app.jobs.running(repo).is_some() {
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "{repo}'s job runs on"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// dev, a writer of `repo`.
    fn writer(app: &App, repo: &str) -> Caller {
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth
            .grant(repo, "user:dev", crate::auth::Role::Write)
            .unwrap();
        Caller {
            user: Some(dev),
            scope: None,
        }
    }

    /// A cancel of m's job whose row is written once the job ended and m
    /// was deleted and made again: the row is not the new m's.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_repositorys_job_cancel_is_not_in_a_new_ones_activity() {
        let (_d, app) = app();
        let m = made(&app, "m", Kind::Hosted, json!({}));
        let dev = writer(&app, "m");
        let id = waiting(&app, m, Arc::default());
        let again = Arc::new(Mutex::new(None));
        let (a, g) = (app.clone(), again.clone());
        *app.jobs.cancelled.lock().unwrap() = Some(Arc::new(move |repo: &str| {
            not_running(&a, repo);
            a.delete_repo(repo, "test", false).unwrap();
            *g.lock().unwrap() = Some(made(&a, repo, Kind::Hosted, json!({})));
        }));
        let res = crate::api::job_cancel(
            axum::extract::State(app.clone()),
            crate::api::Who(dev),
            axum::extract::Path(id),
        )
        .await;
        *app.jobs.cancelled.lock().unwrap() = None;
        assert!(res.is_ok(), "{res:?}");
        let again = again.lock().unwrap().clone().expect("m made again");
        let shown = app.auth.audit_for(again.id, 50).unwrap();
        assert!(
            shown.iter().all(|r| r["action"] != "sync cancel"),
            "the deleted m's job cancel is in the new m's Activity: {shown:?}"
        );
    }

    /// A writer of m checked, whose cancel of m's job comes once the job
    /// ended, m was deleted and made again, and the new m's job started
    /// (with an id of its own): the new m's job is not cancelled.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_repositorys_writer_cancels_no_job_of_a_new_one() {
        let (_d, app) = app();
        let m = made(&app, "m", Kind::Hosted, json!({}));
        let dev = writer(&app, "m");
        let done = Arc::new(AtomicBool::new(false));
        let id = waiting(&app, m, done.clone());
        let again = Arc::new(AtomicBool::new(false));
        let other = Arc::new(Mutex::new(None));
        let once = Mutex::new(Some(()));
        let (a, g, o) = (app.clone(), again.clone(), other.clone());
        *app.checked.lock().unwrap() = Some(Arc::new(move |repo: &str| {
            if once.lock().unwrap().take().is_none() {
                return;
            }
            done.store(true, Ordering::Relaxed);
            not_running(&a, repo);
            a.delete_repo(repo, "test", false).unwrap();
            let r = made(&a, repo, Kind::Hosted, json!({}));
            *o.lock().unwrap() = Some(waiting(&a, r, g.clone()));
        }));
        let res = crate::api::job_cancel(
            axum::extract::State(app.clone()),
            crate::api::Who(dev),
            axum::extract::Path(id),
        )
        .await;
        *app.checked.lock().unwrap() = None;
        let other = other.lock().unwrap().expect("the new m's job started");
        assert_ne!(other, id, "the new m's job has the deleted m's job's id");
        again.store(true, Ordering::Relaxed);
        all_ended(&app);
        let j = get(&app.db, other).unwrap();
        assert_eq!(
            j.state, "ok",
            "the deleted m's writer cancelled the new m's job ({res:?})"
        );
    }

    /// A job's id is never given again: not that of a deleted
    /// repository's job (gone with it, its log removed), nor that of the
    /// last job, removed (as the daily prune removes old ones).
    #[test]
    fn rekey_job_ids_are_not_given_again() {
        let (_d, app) = app();
        let old = made(&app, "old", Kind::Hosted, json!({}));
        let run = |r: RepoInfo| {
            let id = start(
                &app,
                &app.hold_names(),
                r,
                "test",
                "ann",
                Box::new(|_, _, _, log| {
                    log("hello");
                    Ok((true, "done".into(), Value::Null))
                }),
            )
            .unwrap();
            all_ended(&app);
            id
        };
        let first = run(old);
        assert!(log_path(&app, first).exists());
        app.delete_repo("old", "test", false).unwrap();
        assert!(get(&app.db, first).is_err(), "gone with old");
        assert!(!log_path(&app, first).exists(), "its log too");
        let m = made(&app, "old", Kind::Hosted, json!({}));
        let second = run(m.clone());
        assert!(second > first, "{second}: the deleted old's job's id");
        assert_eq!(list(&app.db, Some(m.id), 10).unwrap().len(), 1);
        app.db
            .write(|tx| tx.execute("DELETE FROM jobs WHERE id = ?1", [second]))
            .unwrap();
        let third = run(m);
        assert!(third > second, "{third}: the last job's id again");
        let text = log_tail(&app, third, LOG_PART).text;
        assert!(text.contains("hello"), "{text}");
    }

    #[test]
    fn a_cancelled_waiter_takes_no_slot() {
        let slots = Arc::new(Slots::default());
        let limit = || 2;
        let mut t = slots.line_up("main");
        assert!(!t.take(&limit, &AtomicBool::new(true), || {}));
        assert_eq!(slots.lock().taken.get("main"), None);
        assert!(slots.lock().waiting.is_empty(), "its place given up");
        let mut t = slots.line_up("main");
        assert!(t.take(&limit, &AtomicBool::new(false), || {}));
        drop(t);
        assert_eq!(slots.lock().taken.get("main"), Some(&0));
    }

    /// What `slots` let waiters do: each of `names`, lined up on
    /// storage main in turn, then waiting (it says so before the next
    /// lines up), takes a slot as `limit` lets it, notes its name and
    /// holds the slot until `go` says to give it back.
    fn waiters(
        slots: &Arc<Slots>,
        names: &[&'static str],
        limit: Arc<std::sync::atomic::AtomicI64>,
        cancel: impl Fn(&str) -> Arc<AtomicBool>,
    ) -> (
        Arc<Mutex<Vec<&'static str>>>,
        Vec<std::sync::mpsc::Sender<()>>,
    ) {
        let took = Arc::new(Mutex::new(Vec::new()));
        let mut go = Vec::new();
        for name in names.iter().copied() {
            let (slots, took, limit, cancel) =
                (slots.clone(), took.clone(), limit.clone(), cancel(name));
            let (waits, waiting) = std::sync::mpsc::channel();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            go.push(tx);
            std::thread::spawn(move || {
                let mut t = slots.line_up("main");
                let limit = || limit.load(Ordering::Relaxed);
                let waits2 = waits.clone();
                let ok = t.take(&limit, &cancel, move || waits2.send(()).unwrap());
                if ok {
                    took.lock().unwrap().push(name);
                    let _ = waits.send(());
                    let _ = rx.recv();
                }
            });
            waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        (took, go)
    }

    /// Waits until `took` has `n` names.
    fn took_n(took: &Mutex<Vec<&'static str>>, n: usize) -> Vec<&'static str> {
        let t = std::time::Instant::now();
        loop {
            let now = took.lock().unwrap().clone();
            if now.len() >= n {
                return now;
            }
            assert!(t.elapsed() < Duration::from_secs(10), "{now:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A slot freed goes to the oldest ticket waiting on its storage,
    /// not to whichever waiter wakes first; a ticket given up leaves
    /// its place to the next, and a limit raised lets those next in
    /// line take the slots it adds.
    #[test]
    fn sync_order_a_freed_slot_goes_to_the_oldest_waiter() {
        let slots = Arc::new(Slots::default());
        let limit = Arc::new(std::sync::atomic::AtomicI64::new(1));
        let gone = Arc::new(AtomicBool::new(false));
        let gone2 = gone.clone();
        let cancel = move |n: &str| match n {
            "c" => gone2.clone(),
            _ => Arc::new(AtomicBool::new(false)),
        };
        let names = ["a", "b", "c", "d", "e", "f"];
        let (took, go) = waiters(&slots, &names, limit.clone(), cancel);
        assert_eq!(took_n(&took, 1), ["a"]);
        // b waits for a; c, cancelled, gives up its place.
        gone.store(true, Ordering::Relaxed);
        go[0].send(()).unwrap();
        assert_eq!(took_n(&took, 2), ["a", "b"]);
        go[1].send(()).unwrap();
        assert_eq!(took_n(&took, 3), ["a", "b", "d"]);
        // Two at once: e takes the slot added, and f still waits.
        limit.store(2, Ordering::Relaxed);
        assert_eq!(took_n(&took, 4), ["a", "b", "d", "e"]);
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(took.lock().unwrap().len(), 4);
        limit.store(3, Ordering::Relaxed);
        assert_eq!(took_n(&took, 5), ["a", "b", "d", "e", "f"]);
        drop(go);
        let t = std::time::Instant::now();
        while slots.lock().taken.get("main") != Some(&0) {
            assert!(t.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(slots.lock().waiting.is_empty());
    }

    /// A ticket lined up after others waits for them though a slot is
    /// free as it asks: it does not pass those woken and on their way.
    #[test]
    fn sync_order_a_later_ticket_does_not_pass_one_waiting() {
        let slots = Arc::new(Slots::default());
        let limit = || 1;
        let mut first = slots.line_up("main");
        let mut second = slots.line_up("main");
        let no = AtomicBool::new(false);
        // The second cannot take the one free slot: the first is older.
        let cancel = AtomicBool::new(false);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                let ok = second.take(&limit, &cancel, || tx.send(()).unwrap());
                (ok, second)
            });
            rx.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(first.take(&limit, &no, || panic!("the first waits")));
            drop(first);
            let (ok, second) = h.join().unwrap();
            assert!(ok);
            drop(second);
        });
        // Storages apart: one's line does not hold up another's.
        let mut a = slots.line_up("main");
        let mut b = slots.line_up("other");
        assert!(b.take(&limit, &no, || panic!("other is free")));
        assert!(a.take(&limit, &no, || panic!("main is free")));
    }

    /// Republishes run one at a time on a storage, as the server's check
    /// starts every one due at once: the first asked runs, the next
    /// waits, queued and not yet started, and runs once the one before
    /// ends. Other jobs do not wait for them.
    #[test]
    fn jobs_republishes_run_one_at_a_time_on_a_storage() {
        let (_d, app) = app();
        let release = Arc::new(AtomicBool::new(false));
        let run = |name: &str, kind: &str| {
            let r = made(&app, name, Kind::Hosted, json!({}));
            let release = release.clone();
            start(
                &app,
                &app.hold_names(),
                r,
                kind,
                "server",
                Box::new(move |_, _, _, _| {
                    while !release.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Ok((true, "done".into(), Value::Null))
                }),
            )
            .unwrap()
        };
        let state = |id| {
            let t = std::time::Instant::now();
            loop {
                let j = get(&app.db, id).unwrap();
                if j.state != "running" || j.started.is_some() {
                    break (j.state, j.started.is_some());
                }
                assert!(t.elapsed() < Duration::from_secs(20), "{j:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let first = run("acme", republish::KIND);
        let second = run("hello", republish::KIND);
        let other = run("other", "test");
        // The first asked runs; the other waits, though its thread may
        // come to wait first.
        let (ran, waits) = (first, second);
        let t = std::time::Instant::now();
        while get(&app.db, waits).unwrap().state != "queued" {
            assert!(t.elapsed() < Duration::from_secs(20), "the second runs");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(state(ran), ("running".into(), true));
        assert_eq!(state(waits), ("queued".into(), false));
        assert_eq!(state(other), ("running".into(), true));
        let log = log_tail(&app, waits, LOG_PART).text;
        assert!(
            log.contains("waiting: one republish runs on storage main at a time"),
            "{log}"
        );
        release.store(true, Ordering::Relaxed);
        all_ended(&app);
        for id in [first, second, other] {
            let j = get(&app.db, id).unwrap();
            assert_eq!(j.state, "ok", "{j:?}");
            assert!(j.started.is_some(), "{j:?}");
        }
    }

    #[test]
    fn a_job_that_panics_ends_failed() {
        let (_d, app) = app();
        let debian = made(&app, "debian", Kind::Hosted, json!({}));
        let id = start(
            &app,
            &app.hold_names(),
            debian,
            "test",
            "ann",
            Box::new(|_, _, _, _| panic!("a bug")),
        )
        .unwrap();
        let j = ended(&app, id);
        assert_eq!(
            (j.state.as_str(), j.summary.as_str()),
            ("failed", "internal error")
        );
        assert!(
            log_tail(&app, id, LOG_PART)
                .text
                .contains("failed: internal error")
        );
    }

    /// A job of the server's own (a full check, a backup) is listed
    /// with the repositories' jobs, of no repository; one of a kind runs
    /// at a time; its end is the server's in the audit log; a stopped
    /// one is not run again, and the counts of stops leave it out. Its
    /// page is a server admin's alone.
    #[test]
    fn a_server_job_runs_once_at_a_time_and_is_listed_alone() {
        let (_d, app) = app();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Mutex::new(rx);
        let id = start_server(
            &app,
            CHECK,
            "ann",
            Box::new(move |_, log| {
                log("hello");
                let _ = rx.lock().unwrap().recv();
                Ok((true, "all match".into(), json!({"blobs": 1})))
            }),
        )
        .unwrap();
        let again = start_server(
            &app,
            CHECK,
            "ann",
            Box::new(|_, _| Ok((true, "".into(), Value::Null))),
        );
        assert_eq!(again.unwrap_err().status().as_u16(), 409);
        // Another kind is not held back.
        let b = start_server(
            &app,
            BACKUP,
            "ann",
            Box::new(|_, _| Ok((true, "done".into(), Value::Null))),
        )
        .unwrap();
        tx.send(()).unwrap();
        let t = std::time::Instant::now();
        while !app.jobs.idle() {
            assert!(t.elapsed() < Duration::from_secs(20), "jobs run on");
            std::thread::sleep(Duration::from_millis(20));
        }
        let j = get(&app.db, id).unwrap();
        let shown = (
            j.repo.as_str(),
            j.kind.as_str(),
            j.state.as_str(),
            j.summary.as_str(),
        );
        assert_eq!(shown, ("", CHECK, "ok", "all match"));
        assert!(log_tail(&app, id, LOG_PART).text.contains("hello"));
        let all: Vec<i64> = find(&app.db, &Filter::default(), 10)
            .unwrap()
            .iter()
            .map(|j| j.id)
            .collect();
        assert_eq!(all, [b, id]);
        let checks = Filter {
            kind: Some(CHECK.into()),
            ..Default::default()
        };
        assert_eq!(find(&app.db, &checks, 10).unwrap().len(), 1);
        let audit = app.auth.audit_log(5).unwrap();
        let ends: Vec<(&str, &str)> = audit
            .iter()
            .map(|a| (a["action"].as_str().unwrap(), a["kind"].as_str().unwrap()))
            .collect();
        assert!(
            ends.contains(&(CHECK, "server")) && ends.contains(&(BACKUP, "server")),
            "{audit:?}"
        );
        // Stopped with the server: not run again, not counted.
        app.db
            .write(|tx| tx.execute("UPDATE jobs SET state = 'stopped' WHERE id = ?1", [id]))
            .unwrap();
        requeue(&app);
        assert!(app.jobs.idle());
        assert!(stops(&app.db).unwrap().is_empty());
        // Only a server admin is shown it.
        let user = |admin: bool| Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: "ann".into(),
                admin,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let (_, r) = crate::api::job_for(&app, &user(true), id, crate::auth::Role::Read).unwrap();
        assert!(r.is_none());
        let e = crate::api::job_for(&app, &user(false), id, crate::auth::Role::Read).unwrap_err();
        assert_eq!(e.status().as_u16(), 404, "{e}");
        let e = crate::api::job_for(&app, &Caller::anonymous(), id, crate::auth::Role::Read)
            .unwrap_err();
        assert_eq!(e.status().as_u16(), 401, "{e}");
    }

    /// A job the system gives no thread ends failed, saying why, and
    /// leaves its repository free: its running entry and its place in
    /// the line for a slot go, and the next job starts and runs.
    #[test]
    fn a_job_without_a_thread_ends_failed() {
        let (_d, app) = app();
        let debian = made(&app, "debian", Kind::Hosted, json!({}));
        let work = || -> Work { Box::new(|_, _, _, _| Ok((true, "done".into(), Value::Null))) };
        app.jobs.no_thread.store(true, Ordering::Relaxed);
        let names = app.hold_names();
        let e = start(&app, &names, debian.clone(), republish::KIND, "ann", work()).unwrap_err();
        drop(names);
        assert_eq!(e.status().as_u16(), 500, "{e}");
        let j = list(&app.db, Some(debian.id), 1).unwrap().remove(0);
        assert_eq!(j.state, "failed", "{j:?}");
        assert!(j.summary.starts_with("no thread for the job: "), "{j:?}");
        assert!(j.finished.is_some(), "{j:?}");
        assert!(app.jobs.running.lock().unwrap().is_empty());
        assert!(
            app.jobs.republishes.lock().waiting.is_empty(),
            "its place given up"
        );
        let id = start(
            &app,
            &app.hold_names(),
            debian,
            republish::KIND,
            "ann",
            work(),
        )
        .unwrap();
        assert_eq!(ended(&app, id).state, "ok");
    }

    #[test]
    fn a_stopping_server_cancels_its_jobs_and_starts_none() {
        let (_d, app) = app();
        let debian = made(&app, "debian", Kind::Hosted, json!({}));
        let id = start(
            &app,
            &app.hold_names(),
            debian.clone(),
            "test",
            "ann",
            Box::new(|_, _, cancel, _| {
                while !cancel.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err("interrupted".into())
            }),
        )
        .unwrap();
        assert!(!app.jobs.idle());
        app.jobs.cancel_all();
        let j = ended(&app, id);
        assert!(app.jobs.idle());
        assert_eq!((j.state.as_str(), j.summary.as_str()), ("stopped", STOPPED));
        let e = start(
            &app,
            &app.hold_names(),
            debian,
            "test",
            "ann",
            Box::new(|_, _, _, _| unreachable!()),
        );
        assert!(matches!(e, Err(Error::Conflict(_))), "{e:?}");
    }

    /// A job a caller cancelled ends cancelled though the server stops
    /// before it ends, and is not run again at start; one the stop
    /// alone cancelled is stopped. One that does not end in time is
    /// recorded so too.
    #[test]
    fn jobs_d4_a_callers_cancel_during_a_stop_stays_cancelled() {
        let (_d, app) = app();
        let a = made(&app, "acme", Kind::Hosted, json!({}));
        let h = made(&app, "hello", Kind::Hosted, json!({}));
        let release = Arc::new(AtomicBool::new(false));
        // Ends once cancelled and the server stops (or released).
        let run = |r: &RepoInfo| {
            let release = release.clone();
            start(
                &app,
                &app.hold_names(),
                r.clone(),
                "test",
                "ann",
                Box::new(move |app, _, cancel, _| {
                    while !(cancel.load(Ordering::Relaxed)
                        && app.jobs.stopping.load(Ordering::Relaxed))
                        && !release.load(Ordering::Relaxed)
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err("interrupted".into())
                }),
            )
            .unwrap()
        };
        let (ja, jh) = (run(&a), run(&h));
        app.jobs.cancel(ja, &a).unwrap();
        app.jobs.cancel_all();
        all_ended(&app);
        let state = |id| {
            let j = get(&app.db, id).unwrap();
            (j.state, j.summary)
        };
        assert_eq!(state(ja), ("cancelled".into(), "interrupted".into()));
        assert_eq!(state(jh), ("stopped".into(), STOPPED.into()));

        // Cut as the server stopped, before they ended.
        let (_d, app) = self::app();
        let a = made(&app, "acme", Kind::Hosted, json!({}));
        let h = made(&app, "hello", Kind::Hosted, json!({}));
        let hold = |r: &RepoInfo| {
            let release = release.clone();
            start(
                &app,
                &app.hold_names(),
                r.clone(),
                "test",
                "ann",
                Box::new(move |_, _, _, _| {
                    while !release.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err("interrupted".into())
                }),
            )
            .unwrap()
        };
        let (ja, jh) = (hold(&a), hold(&h));
        app.jobs.cancel(ja, &a).unwrap();
        app.jobs.cancel_all();
        stopped(&app);
        let state = |id| {
            let j = get(&app.db, id).unwrap();
            (j.state, j.summary)
        };
        assert_eq!(state(ja), ("cancelled".into(), CANCELLED_CUT.into()));
        assert_eq!(state(jh), ("stopped".into(), STOPPED.into()));
        release.store(true, Ordering::Relaxed);
        all_ended(&app);
    }

    #[test]
    fn a_log_is_read_in_whole_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("1.log");
        let part = |from, max| read_log(&p, from, max);
        assert_eq!(part(None, 10), LogPart::default());
        std::fs::write(&p, "one\ntwo\nthree\nfou").unwrap();
        let all = part(Some(0), 100);
        assert_eq!(
            (all.text.as_str(), all.next, all.size),
            ("one\ntwo\nthree\n", 14, 17)
        );
        // Paged: up to the last whole line of each part.
        let a = part(Some(0), 9);
        assert_eq!((a.text.as_str(), a.from, a.next), ("one\ntwo\n", 0, 8));
        let b = part(Some(a.next), 9);
        assert_eq!((b.text.as_str(), b.next), ("three\n", 14));
        // The line being written comes once it ends; one longer than a
        // part comes in pieces.
        assert_eq!(part(Some(b.next), 9).text, "");
        assert_eq!(part(Some(1), 2).text, "ne");
        assert_eq!(part(Some(99), 9).from, 17);
        // A tail starts at a line's start.
        let t = part(None, 11);
        assert_eq!(
            (t.text.as_str(), t.from, t.next, t.size),
            ("three\n", 8, 14, 17)
        );
        let t = part(None, 14);
        assert_eq!((t.text.as_str(), t.from), ("two\nthree\n", 4));
        assert_eq!(part(None, 100).text, "one\ntwo\nthree\n");
        // A last line longer than the tail: its end, from a character's
        // start; pieces of it end at a character's end.
        let line = format!("2026 {}\n", "é".repeat(20));
        std::fs::write(&p, format!("one\n{line}")).unwrap();
        let size = 4 + line.len() as u64;
        for max in [10, 11, 30] {
            let t = part(None, max);
            assert!(!t.text.is_empty() && t.text.ends_with("éé\n"), "{t:?}");
            assert!(!t.text.contains('\u{fffd}'), "{t:?}");
            assert_eq!((t.from + t.text.len() as u64, t.next), (size, size));
        }
        let mut at = 4;
        let mut whole = String::new();
        while at < size {
            let piece = part(Some(at), 6);
            assert!(
                piece.next > at && !piece.text.contains('\u{fffd}'),
                "{piece:?}"
            );
            whole.push_str(&piece.text);
            at = piece.next;
        }
        assert_eq!(whole, line);
        // A character longer than a part still moves on.
        assert_eq!(part(Some(9), 1).next, 10);
    }

    /// A mirror's source is read for its format: an IPv6 literal's "::"
    /// is not rsync's; a remote shell's path ending in "::" is no source.
    #[test]
    fn a_source_is_fetched_as_what_it_names() {
        let of = |format: &str, source: &str| {
            let mut r = repo(json!([]));
            r.format = format.into();
            r.settings = json!({ "source": source });
            source_of(&r)
        };
        assert!(matches!(
            of("files", "http://[::1]:9/"),
            Ok(Address::Http(_))
        ));
        let e = of("files", "localhost:/var/lib/::").unwrap_err();
        assert!(e.starts_with("the source: an rsync address is"), "{e}");
        assert!(matches!(of("deb", "/srv/debian"), Ok(Address::Local(_))));
        assert!(of("rpm", "/srv/fedora").is_err());
        assert_eq!(of("deb", " ").unwrap_err(), "the mirror has no source");
    }

    /// An upstream on the loopback, counting its connections: a listing
    /// of one file, `hello.txt`.
    fn listing_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                seen2.fetch_add(1, Ordering::SeqCst);
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let body = if line.starts_with("GET / ") {
                    "<a href=\"hello.txt\">hello.txt</a>"
                } else {
                    "hello"
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (url, seen)
    }

    /// A mirror syncs at the reach of who set its source: on the
    /// loopback, refused before anything is asked (rsync not run) while
    /// its address is not trusted, unless upstream_allow lists it;
    /// fetched once a server admin's.
    #[test]
    fn egress_a_mirror_syncs_at_the_reach_of_its_source() {
        let (_d, app) = app();
        let (url, seen) = listing_upstream();
        let m = made(&app, "m", Kind::Mirror, json!({ "source": url }));
        let r = made(
            &app,
            "r",
            Kind::Mirror,
            json!({"source": "rsync://localhost:9/m/"}),
        );
        for name in ["m", "r"] {
            app.engine.set_addr_trusted(name, false).unwrap();
        }
        let lines = Mutex::new(Vec::<String>::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let run = |r: &RepoInfo| sync(&app, r, &AtomicBool::new(false), &log);
        let refused = ": an internal address is for server admins (or upstream_allow)";
        let e = run(&m).unwrap_err();
        assert_eq!(e, format!("the source: 127.0.0.1{refused}"));
        let e = run(&r).unwrap_err();
        assert_eq!(e, format!("the source: localhost{refused}"));
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        assert!(lines.lock().unwrap().is_empty(), "{lines:?}");

        // Listed in upstream_allow: fetched, whoever set it.
        let allow = crate::ops::settings::UPSTREAM_ALLOW.name;
        crate::auth::keys::set_setting(&app.db, allow, Some("127.0.0.1")).unwrap();
        app.egress_changed().unwrap();
        let (ok, summary, _) = run(&m).unwrap();
        assert!(
            ok && summary.starts_with("1 file(s) transferred"),
            "{summary}"
        );
        let tree = m.tree_dir().join("hello.txt");
        assert_eq!(std::fs::read_to_string(&tree).unwrap(), "hello");
        crate::auth::keys::set_setting(&app.db, allow, None).unwrap();
        app.egress_changed().unwrap();
        assert!(run(&m).is_err());

        // A server admin's address: its host is reached; not another
        // source set after the sync started, which may not be theirs.
        app.engine.set_addr_trusted("m", true).unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = json_set(settings, '$.source', ?1) WHERE id = ?2",
                    params!["http://127.0.0.1:1/", m.id],
                )
            })
            .unwrap();
        let e = run(&m).unwrap_err();
        assert_eq!(
            e,
            "the source was changed after the sync started: start it again"
        );
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = json_set(settings, '$.source', ?1) WHERE id = ?2",
                    params![url, m.id],
                )
            })
            .unwrap();
        let asked = seen.load(Ordering::SeqCst);
        let (ok, summary, _) = run(&m).unwrap();
        assert!(ok, "{summary}");
        assert!(seen.load(Ordering::SeqCst) > asked);
    }

    /// Rows of jobs of the repository of id `repo`: (kind, state,
    /// started, retry_of), ids from 1 on; returns them.
    fn rows(app: &App, repo: i64, rows: &[(&str, &str, Option<i64>, Option<i64>)]) -> Vec<i64> {
        app.db
            .write(|tx| {
                let mut ids = Vec::new();
                for (kind, state, started, retry_of) in rows {
                    tx.execute(
                        "INSERT INTO jobs (repo, kind, state, actor, created, started, retry_of)
                         VALUES (?1, ?2, ?3, 'ann', 1, ?4, ?5)",
                        params![repo, kind, state, started, retry_of],
                    )?;
                    ids.push(tx.last_insert_rowid());
                }
                Ok::<_, rusqlite::Error>(ids)
            })
            .unwrap()
    }

    /// A mirror whose syncs fail at once: its source is on the loopback,
    /// which only `upstream_allow` lets a sync reach.
    fn failing_mirror(app: &App) -> RepoInfo {
        made(
            app,
            "debian",
            Kind::Mirror,
            json!({"source": "http://127.0.0.1:1/files/"}),
        )
    }

    /// A sync the server stopped under (killed: left running) is stopped
    /// at start and run again by the server as a new job naming it; a
    /// second start does not run it a third time, and an import stopped
    /// so is not run again (what it imports is not kept).
    #[test]
    fn jobs_d4_a_stopped_sync_runs_again_once() {
        let (_d, app) = app();
        let m = failing_mirror(&app);
        let h = made(&app, "hello", Kind::Hosted, json!({}));
        let sync = rows(&app, m.id, &[("sync", "running", Some(1), None)])[0];
        let import = rows(&app, h.id, &[("import", "running", Some(1), None)])[0];
        recover(&app.db).unwrap();
        for id in [sync, import] {
            let j = get(&app.db, id).unwrap();
            assert_eq!(
                (j.state.as_str(), j.summary.as_str()),
                ("stopped", STOPPED_DURING)
            );
        }
        requeue(&app);
        all_ended(&app);
        let ran = list(&app.db, Some(m.id), 10).unwrap();
        assert_eq!(ran.len(), 2, "{ran:?}");
        assert_eq!(
            (ran[0].kind.as_str(), ran[0].actor.as_str(), ran[0].retry_of),
            ("sync", "server", Some(sync))
        );
        assert_eq!(ran[1].state, "stopped");
        assert_eq!(list(&app.db, Some(h.id), 10).unwrap().len(), 1);
        requeue(&app);
        all_ended(&app);
        assert_eq!(list(&app.db, Some(m.id), 10).unwrap().len(), 2);
    }

    /// A chain of runs that has started three times (the server stopped
    /// under each) fails instead of starting a fourth; a run stopped as
    /// it waited for a slot, never started, is no start of it.
    #[test]
    fn jobs_d4_a_chain_started_three_times_fails() {
        let (_d, app) = app();
        let m = failing_mirror(&app);
        let a = rows(&app, m.id, &[("sync", "stopped", Some(1), None)])[0];
        let b = rows(&app, m.id, &[("sync", "stopped", Some(2), Some(a))])[0];
        let waited = rows(&app, m.id, &[("sync", "stopped", None, Some(b))])[0];
        assert_eq!(starts(&app.db, waited).unwrap(), 2);
        requeue(&app);
        all_ended(&app);
        let ran = list(&app.db, Some(m.id), 10).unwrap();
        assert_eq!(ran[0].retry_of, Some(waited), "{ran:?}");
        assert_eq!(starts(&app.db, ran[0].id).unwrap(), 3);
        // That run stopped too: the chain has started three times.
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE jobs SET state = 'stopped' WHERE id = ?1",
                    [ran[0].id],
                )
            })
            .unwrap();
        requeue(&app);
        all_ended(&app);
        let now = list(&app.db, Some(m.id), 10).unwrap();
        assert_eq!(now.len(), ran.len(), "{now:?}");
        assert_eq!(now[0].state, "failed");
        assert_eq!(
            now[0].summary,
            "the server stopped during it 3 times: not started again"
        );
    }

    /// A stopped sync after which another sync ran is not run again: the
    /// mirror has synced since.
    #[test]
    fn jobs_d4_only_a_repositorys_newest_stopped_job_runs_again() {
        let (_d, app) = app();
        let m = failing_mirror(&app);
        rows(
            &app,
            m.id,
            &[
                ("sync", "stopped", Some(1), None),
                ("sync", "ok", Some(2), None),
            ],
        );
        requeue(&app);
        all_ended(&app);
        assert_eq!(list(&app.db, Some(m.id), 10).unwrap().len(), 2);
    }

    #[test]
    fn the_trace_names_the_first_address_host() {
        let r = repo(json!([
            "https://Mirror.Example.org/debian/",
            "http://deb.debian.org/debian/"
        ]));
        assert_eq!(trace_host(&r).as_deref(), Some("mirror.example.org"));
        assert_eq!(trace_host(&repo(json!([]))), None);
        assert_eq!(
            trace_host(&repo(json!(["not a url", "http://b.example/"]))).as_deref(),
            Some("b.example")
        );
        // The upstream by its host name alone: no user, port or path.
        let src = |t: &str| Address::parse(t, Use::MirrorSource { format: "deb" }).unwrap();
        for (source, upstream) in [
            (
                "rsync://acme@Deb.Example.org:8873/debian/",
                "deb.example.org",
            ),
            ("https://deb.example.org:8443/debian/", "deb.example.org"),
            ("/srv/apt", "unknown"),
        ] {
            let t = trace_of(&r, &src(source)).unwrap();
            assert_eq!(
                (t.host.as_str(), t.upstream.as_str()),
                ("mirror.example.org", upstream)
            );
        }
        assert_eq!(trace_of(&repo(json!([])), &src("/srv/apt")), None);
    }

    /// The scheduler starts each mirror whose schedule runs in the
    /// minutes it looks at, once however many it runs in (one it came
    /// late for too), the others not; none while the schedules are
    /// paused.
    #[test]
    fn scheduler_starts_each_mirror_due_once() {
        let (_d, app) = app();
        let at = |s: &str| {
            format!("2026-12-04T{s}Z")
                .parse::<jiff::Timestamp>()
                .unwrap()
        };
        let utc = jiff::tz::TimeZone::UTC;
        let mirror = |name: &str, schedule: &str| {
            let settings = json!({"source": "http://127.0.0.1:1/", "schedule": schedule});
            made(&app, name, Kind::Mirror, settings)
        };
        let due = mirror("due", "2-4/2 12 * * *");
        let later = mirror("later", "30 12 * * *");
        let syncs = |r: &RepoInfo| list(&app.db, Some(r.id), 10).unwrap().len();
        let paused = |on: Option<&str>| {
            crate::auth::keys::set_setting(&app.db, "schedules_paused", on).unwrap()
        };
        paused(Some("1"));
        start_due(&app, &utc, at("12:00:00"), at("12:05:00"));
        assert_eq!((syncs(&due), syncs(&later)), (0, 0));
        paused(None);
        // 12:02 and 12:04: one sync.
        start_due(&app, &utc, at("12:00:00"), at("12:05:00"));
        all_ended(&app);
        assert_eq!((syncs(&due), syncs(&later)), (1, 0));
        start_due(&app, &utc, at("12:29:00"), at("12:30:00"));
        all_ended(&app);
        assert_eq!((syncs(&due), syncs(&later)), (1, 1));
    }

    /// A schedule the scheduler does not read (kept from before) is
    /// warned of once, not each minute; again once it changes, and
    /// after it was mended and broken again.
    #[test]
    fn scheduler_warns_once_of_a_schedule_it_does_not_read() {
        let (_d, app) = app();
        let one = |expr: &str| {
            HashMap::from([(7, ("m".to_string(), expr.to_string(), "why".to_string()))])
        };
        let warned = |now| app.jobs.newly_unread(now).len();
        assert_eq!(warned(one("61 * * * *")), 1);
        assert_eq!(warned(one("61 * * * *")), 0, "once");
        assert_eq!(warned(one("62 * * * *")), 1, "changed");
        assert_eq!(warned(HashMap::new()), 0, "mended");
        assert_eq!(warned(one("62 * * * *")), 1, "broken again");
    }
}
