// SPDX-License-Identifier: AGPL-3.0-only

//! The last run of each of the server's own collections and checks:
//! the garbage collection (daily, or asked for), the scrub, and the
//! audit log's check (daily, or `pkgpod cleanup`). Each task's is a
//! state row, `runs.<task>`, of when the run ended and how long it
//! took, how it went ([`Outcome`]), what it counted, in words what it
//! did or why it failed, who ran it, and when one last went well and
//! last failed: a failure does not hide when the task last went well.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use pkgpod_base::db::Db;
use pkgpod_engine::GcReport;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::ops::webhooks;
use crate::{App, Error, Result};

/// What runs are recorded of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task {
    /// A garbage collection ([`gc`]).
    Gc,
    /// A pass over the stores' blobs.
    Scrub,
    /// The audit log's hash chain checked ([`crate::auth::audit::daily`]).
    Audit,
}

impl Task {
    pub const ALL: [Task; 3] = [Task::Gc, Task::Scrub, Task::Audit];

    /// Its name: `gc`, `scrub`, `audit`.
    pub fn name(self) -> &'static str {
        match self {
            Task::Gc => "gc",
            Task::Scrub => "scrub",
            Task::Audit => "audit",
        }
    }

    /// The state row its last run is kept in.
    fn row(self) -> String {
        format!("runs.{}", self.name())
    }
}

/// How a run went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// To its end, finding nothing wrong.
    Ok,
    /// To its end, finding something wrong (a blob damaged or missing,
    /// the audit chain broken): what, its counts and detail say.
    Problems,
    /// Not to its end: why, its detail says.
    Failed,
}

/// A run of a [`Task`], as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    /// When it ended (Unix seconds), and how long it took (seconds).
    pub time: i64,
    pub seconds: u64,
    pub outcome: Outcome,
    /// What it counted, by name: a garbage collection's `versions`,
    /// `objects`, `blobs` and `bytes` removed; the audit check's `rows`
    /// and `broken` (the first broken row's id, 0: none), and the rows
    /// `pruned` after.
    #[serde(default)]
    pub counts: BTreeMap<String, u64>,
    /// What it did, or why it failed, in words.
    #[serde(default)]
    pub detail: String,
    /// Who ran it: `pkgpod` for the daily run's collection, `cleanup`
    /// for the audit check, else the server admin who asked.
    #[serde(default)]
    pub actor: String,
    /// When a run of the task last went well ([`Outcome::Ok`]), and
    /// last failed, this one included: kept from the runs before.
    #[serde(default)]
    pub ok_time: Option<i64>,
    #[serde(default)]
    pub failed_time: Option<i64>,
}

impl Run {
    /// A run of `actor`'s that ended at `time`, `took` long, as
    /// `outcome`, in words `detail`; nothing counted yet.
    pub fn new(
        time: i64,
        took: Duration,
        actor: &str,
        outcome: Outcome,
        detail: impl Into<String>,
    ) -> Run {
        Run {
            time,
            seconds: took.as_secs(),
            outcome,
            counts: BTreeMap::new(),
            detail: detail.into(),
            actor: actor.to_string(),
            ok_time: None,
            failed_time: None,
        }
    }

    /// The run, with `n` counted as `name`.
    pub fn count(mut self, name: &str, n: u64) -> Run {
        self.counts.insert(name.to_string(), n);
        self
    }
}

/// Keeps `run` as `task`'s last, with when one last went well and
/// failed taken from the run it replaces, in one write; the run as
/// kept.
pub fn record(db: &Db, task: Task, mut run: Run) -> Result<Run> {
    db.write(|tx| {
        let before: Option<Run> = tx
            .query_row(
                "SELECT value FROM state WHERE name = ?1",
                [task.row()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| serde_json::from_str(&s).ok());
        let (ok, failed) = before.map_or((None, None), |b| (b.ok_time, b.failed_time));
        run.ok_time = if run.outcome == Outcome::Ok {
            Some(run.time)
        } else {
            ok
        };
        run.failed_time = if run.outcome == Outcome::Failed {
            Some(run.time)
        } else {
            failed
        };
        let kept = serde_json::to_string(&run).expect("json");
        crate::auth::keys::set_state_in(tx, &task.row(), Some(&kept))?;
        Ok::<_, Error>(run)
    })
}

/// `task`'s last run, if one is kept.
pub fn last(db: &Db, task: Task) -> Result<Option<Run>> {
    let kept = crate::auth::keys::get_state(db, &task.row())?;
    Ok(kept.and_then(|s| serde_json::from_str(&s).ok()))
}

/// [`record`], a failure to keep it logged.
fn keep(app: &App, task: Task, run: Run) {
    if let Err(e) = record(&app.db, task, run) {
        tracing::warn!("{}: its run not kept: {e}", task.name());
    }
}

/// A garbage collection by `actor` (`pkgpod` for the daily run's) with
/// grace period `grace`; with `dry_run` only counted. Unless a dry run,
/// its run is kept ([`Task::Gc`]), however it went: one that went well
/// with what it removed, logged and audited; one that failed (a broken
/// version stops it before anything but versions retention let go is
/// removed; an error after, mid-way) with why, logged as an error and
/// told to webhooks
/// (`server`); one that panicked so too, the panic then going on. A
/// grace period too long is refused before it starts. Another
/// collection running, it waits for that one to end
/// ([`pkgpod_engine::Engine::gc`]).
pub fn gc(app: &App, actor: &str, grace: Duration, dry_run: bool) -> Result<GcReport> {
    if grace > pkgpod_engine::MAX_GRACE {
        return Err(Error::Invalid(format!(
            "a grace period is at most {} hours",
            pkgpod_engine::MAX_GRACE.as_secs() / 3600
        )));
    }
    let start = Instant::now();
    let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        app.engine.gc(grace, dry_run)
    }));
    if dry_run {
        return match got {
            Ok(r) => Ok(r?),
            Err(p) => std::panic::resume_unwind(p),
        };
    }
    let ended = |outcome, detail: String| {
        Run::new(pkgpod_base::now(), start.elapsed(), actor, outcome, detail)
    };
    match got {
        Ok(Ok(r)) => {
            let said = format!(
                "{} versions, {} tree objects, {} blobs ({}) removed",
                r.versions,
                r.objects,
                r.blobs,
                crate::serving::human(r.bytes)
            );
            tracing::info!("gc: {said}");
            app.auth.audit(
                actor,
                "gc",
                "",
                &format!("{} blobs, {} bytes", r.blobs, r.bytes),
            );
            let run = ended(Outcome::Ok, said)
                .count("versions", r.versions as u64)
                .count("objects", r.objects as u64)
                .count("blobs", r.blobs as u64)
                .count("bytes", r.bytes);
            keep(app, Task::Gc, run);
            Ok(r)
        }
        Ok(Err(e)) => {
            tracing::error!("gc: failed: {e}");
            keep(app, Task::Gc, ended(Outcome::Failed, e.to_string()));
            tell_failed(app, &e.to_string());
            Err(e.into())
        }
        Err(p) => {
            let why = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            tracing::error!("gc: panicked: {why}");
            keep(
                app,
                Task::Gc,
                ended(Outcome::Failed, format!("panicked: {why}")),
            );
            tell_failed(app, &format!("panicked: {why}"));
            std::panic::resume_unwind(p)
        }
    }
}

/// A failed collection told to the webhooks that take `server`, once a
/// day ([`webhooks::server_event`]).
fn tell_failed(app: &App, why: &str) {
    let said = format!("garbage collection failed: {why}");
    if let Err(e) = webhooks::server_event(app, webhooks::Alert::Gc, &said) {
        tracing::warn!("gc: its failure not told to webhooks: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A run kept carries when the task last went well and last failed
    /// from those before it; each task has its own row.
    #[test]
    fn runs_keep_when_one_last_went_well_and_failed() {
        let (_d, app) = crate::serving::proxy::tests::app();
        assert_eq!(last(&app.db, Task::Gc).unwrap(), None);
        let at = |t: i64, o: Outcome| Run::new(t, Duration::from_secs(2), "admin", o, "");
        let ok = record(&app.db, Task::Gc, at(100, Outcome::Ok).count("blobs", 3)).unwrap();
        assert_eq!((ok.ok_time, ok.failed_time), (Some(100), None));
        assert_eq!(last(&app.db, Task::Gc).unwrap().as_ref(), Some(&ok));
        let failed = record(&app.db, Task::Gc, at(200, Outcome::Failed)).unwrap();
        assert_eq!((failed.ok_time, failed.failed_time), (Some(100), Some(200)));
        assert!(failed.counts.is_empty(), "{failed:?}");
        let found = record(&app.db, Task::Gc, at(300, Outcome::Problems)).unwrap();
        assert_eq!((found.ok_time, found.failed_time), (Some(100), Some(200)));
        let again = record(&app.db, Task::Gc, at(400, Outcome::Ok)).unwrap();
        assert_eq!((again.ok_time, again.failed_time), (Some(400), Some(200)));
        assert_eq!(last(&app.db, Task::Scrub).unwrap(), None);
        let kept = crate::auth::keys::get_state(&app.db, "runs.gc").unwrap();
        let v: serde_json::Value = serde_json::from_str(&kept.unwrap()).unwrap();
        assert_eq!(v["outcome"], "ok", "{v}");
        assert_eq!(v["seconds"], 2, "{v}");
    }
}
