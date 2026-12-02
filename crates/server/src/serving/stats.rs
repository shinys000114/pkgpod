// SPDX-License-Identifier: AGPL-3.0-only

//! Download statistics. A file served whole to a GET (not a HEAD, a 304,
//! or a range that does not start at the beginning) is counted as it
//! goes out, named (package and version) then; the counts wait in memory
//! a few seconds, by repository id, and are then added to the database,
//! by repository, day, package and version. They are written with the
//! repositories' names held, for those still there: a deleted one's are
//! dropped, never added to one made again under its name.
//!
//! A hosted repository's file is named by its catalog row (by path, or
//! by hash for a file served under another path, as deb's pool is), so
//! indexes are not counted, and a file removed right after it was served
//! is still counted. Mirrors have no catalog: a files mirror counts every
//! file (named as a hosted one's catalog names it), a deb mirror the
//! packages in its pool.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use pkgpod_base::Digest;
use pkgpod_engine::RepoInfo;
use rusqlite::params;
use serde_json::{Value, json};

use crate::{App, Error, Result};

/// How often the counts are written.
pub const FLUSH: Duration = Duration::from_secs(5);

/// Days the counts are kept unless the server setting says otherwise.
pub const DEFAULT_DAYS: i64 = 365;

/// The server setting that holds the days kept (0: nothing counted).
pub const SETTING: &str = "downloads_days";

/// The marker (in `state`) that holds the day counting began: since
/// when the counts are whole.
pub const SINCE: &str = "downloads_since";

const SECS_A_DAY: i64 = 86400;

/// A download as counted: (repository id, day, package, version). An
/// id names one repository while the server runs (the engine gives no
/// deleted one's again), so what is counted of one is never another's.
type Key = (i64, i64, String, String);

#[cfg(test)]
type Hook = std::sync::Arc<dyn Fn(&App) + Send + Sync>;

#[derive(Default)]
pub struct Stats {
    /// Downloads counted, not written yet.
    pending: Mutex<HashMap<Key, u64>>,
    /// Since this process started, by repository id: files served
    /// whole, downloads counted.
    totals: Mutex<HashMap<i64, (u64, u64)>>,
    /// When counts were last trimmed to the days kept.
    trimmed: Mutex<i64>,
    /// The day counting began is in the settings.
    since_set: Mutex<bool>,
    /// Tests: called by a flush, with the names held, once it has found
    /// which repositories are there, before it writes.
    #[cfg(test)]
    writing: Mutex<Option<Hook>>,
}

/// How a request counts when it is answered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Counts {
    /// Not a GET.
    No,
    /// A GET, without a range or with one from the start.
    Whole,
    /// A GET of a range further on (a resumed download).
    Rest,
}

pub fn counts(method: &Method, h: &HeaderMap) -> Counts {
    if *method != Method::GET {
        return Counts::No;
    }
    match h.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(r) if !r.trim().starts_with("bytes=0-") => Counts::Rest,
        _ => Counts::Whole,
    }
}

/// Answered with the file from its start: 200 (also to a range whose
/// If-Range no longer holds), or 206 from the start.
fn served(counts: Counts, resp: &Response) -> bool {
    served_status(counts, resp.status())
}

fn served_status(counts: Counts, status: StatusCode) -> bool {
    match status {
        StatusCode::OK => counts != Counts::No,
        StatusCode::PARTIAL_CONTENT => counts == Counts::Whole,
        _ => false,
    }
}

pub fn today() -> i64 {
    pkgpod_base::now().div_euclid(SECS_A_DAY)
}

/// `YYYY-MM-DD` of a day number.
pub fn day_str(day: i64) -> String {
    jiff::Timestamp::from_second(day * SECS_A_DAY)
        .map(|t| t.strftime("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// A deb mirror's pool package: `pool/.../<name>_<version>_<arch>.deb`.
fn deb_pool_name(rel: &str) -> Option<(String, String)> {
    if !rel.starts_with("pool/") {
        return None;
    }
    let file = rel.rsplit('/').next()?;
    let stem = file
        .strip_suffix(".deb")
        .or_else(|| file.strip_suffix(".udeb"))?;
    let mut p = stem.split('_');
    let (name, version) = (p.next()?, p.next()?);
    Some((name.to_string(), decode(version)))
}

/// `%3a` in a pool file name is the epoch's colon.
fn decode(v: &str) -> String {
    v.replace("%3a", ":").replace("%3A", ":")
}

impl Stats {
    /// A download of `name` `version` from `repo`, served whole.
    fn add(&self, repo: &RepoInfo, name: String, version: String) {
        let k = (repo.id, today(), name, version);
        *self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(k)
            .or_default() += 1;
        self.add_served(repo);
    }

    /// Served whole, a download or not (an index).
    fn add_served(&self, repo: &RepoInfo) {
        self.totals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(repo.id)
            .or_default()
            .0 += 1;
    }

    /// A hosted repository's file was answered with `resp`: a download
    /// of the package its catalog row names (at `path`, or by `sha`),
    /// named now, so a file removed before the counts are written is
    /// still counted. A file with no row (an index) is not a download.
    pub fn file(
        &self,
        app: &App,
        counts: Counts,
        resp: &Response,
        repo: &RepoInfo,
        path: &str,
        sha: Option<&Digest>,
    ) {
        if !served(counts, resp) {
            return;
        }
        match app.engine.catalog_item(repo.id, path, sha) {
            Ok(Some((name, version))) => self.add(repo, name, version),
            _ => self.add_served(repo),
        }
    }

    /// A package named already (an image pulled by its tag) was answered
    /// with `resp`.
    pub fn named(
        &self,
        counts: Counts,
        resp: &Response,
        repo: &RepoInfo,
        name: &str,
        version: &str,
    ) {
        self.named_status(counts, resp.status(), repo, name, version);
    }

    /// [`Stats::named`], by the answer's status alone (all it looks at).
    pub fn named_status(
        &self,
        counts: Counts,
        status: StatusCode,
        repo: &RepoInfo,
        name: &str,
        version: &str,
    ) {
        if served_status(counts, status) {
            self.add(repo, name.to_string(), version.to_string());
        }
    }

    /// A mirror's file at `rel` was answered with `resp`.
    pub fn mirrored(&self, counts: Counts, resp: &Response, repo: &RepoInfo, rel: &str) {
        if !served(counts, resp) {
            return;
        }
        match repo.format.as_str() {
            "files" => {
                let (n, v) = pkgpod_files::name_version(rel);
                self.add(repo, n, v)
            }
            "deb" => match deb_pool_name(rel) {
                Some((n, v)) => self.add(repo, n, v),
                None => self.add_served(repo),
            },
            _ => self.add_served(repo),
        }
    }

    /// Files served whole and downloads counted since this process
    /// started, by repository id.
    pub fn totals(&self) -> HashMap<i64, (u64, u64)> {
        self.totals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Drops the counts written under repository name `repo` (a deleted
    /// one's, or what a delete of one left). What waits in memory is by
    /// id: a deleted repository's goes at the next flush, as its id is
    /// no longer there.
    pub fn forget(&self, app: &App, repo: &str) -> Result<()> {
        app.db
            .write(|tx| tx.execute("DELETE FROM downloads WHERE repo = ?1", [repo]))?;
        Ok(())
    }

    /// Writes the counts waiting; trims to the days kept once an hour.
    /// Written with the repositories' names held ([`App::hold_names`]),
    /// so none is made or deleted meanwhile, and only for those there,
    /// under their names: a deleted one's counts (one served as it was
    /// deleted is counted after) are dropped, not written under its
    /// name for one made again. Not called with the names held.
    pub fn flush(&self, app: &App) -> Result<()> {
        let keep = days_kept(app);
        if keep > 0 {
            let mut set = self.since_set.lock().unwrap_or_else(|e| e.into_inner());
            if !*set {
                if crate::auth::keys::get_state(&app.db, SINCE)?.is_none() {
                    crate::auth::keys::set_state(&app.db, SINCE, Some(&today().to_string()))?;
                }
                *set = true;
            }
        }
        {
            let _names = app.hold_names();
            let there: HashMap<i64, String> = app
                .engine
                .repos()?
                .into_iter()
                .map(|r| (r.id, r.name))
                .collect();
            let pending =
                std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
            let rows: Vec<(i64, &str, i64, String, String, u64)> = pending
                .into_iter()
                .filter_map(|((id, day, name, version), n)| {
                    let repo = there.get(&id)?;
                    Some((id, repo.as_str(), day, name, version, n))
                })
                .collect();
            {
                let mut t = self.totals.lock().unwrap_or_else(|e| e.into_inner());
                t.retain(|id, _| there.contains_key(id));
                if keep > 0 {
                    for (id, .., n) in &rows {
                        t.entry(*id).or_default().1 += n;
                    }
                }
            }
            #[cfg(test)]
            {
                let f = self
                    .writing
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(f) = f {
                    f(app)
                }
            }
            if keep > 0 && !rows.is_empty() {
                app.db.write(|tx| {
                    let mut st = tx.prepare_cached(
                        "INSERT INTO downloads (repo, day, name, version, n)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(repo, day, name, version) DO UPDATE SET n = n + excluded.n",
                    )?;
                    for (_, repo, day, name, version, n) in &rows {
                        st.execute(params![repo, day, name, version, *n as i64])?;
                    }
                    Ok::<_, rusqlite::Error>(())
                })?;
            }
        }
        let now = pkgpod_base::now();
        let due = {
            let mut trimmed = self.trimmed.lock().unwrap_or_else(|e| e.into_inner());
            let due = now - *trimmed >= 3600;
            if due {
                *trimmed = now;
            }
            due
        };
        if due {
            trim(app, keep)?;
        }
        Ok(())
    }
}

/// The setting's value changes from `old` to `new` days: the counts
/// are whole since when they began, or since what the old value kept.
pub fn days_changed(app: &App, old: i64, new: i64) -> Result<()> {
    if new == 0 || old == 0 {
        // Counting starts again when there is something to count.
        crate::auth::keys::set_state(&app.db, SINCE, None)?;
        *app.stats
            .since_set
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = false;
    } else if new > old
        && let Some(s) =
            crate::auth::keys::get_state(&app.db, SINCE)?.and_then(|s| s.parse::<i64>().ok())
    {
        // What the old value kept is all there is.
        let s = s.max(today() - old + 1);
        crate::auth::keys::set_state(&app.db, SINCE, Some(&s.to_string()))?;
    }
    trim(app, new)
}

/// The first day whose downloads are all counted and kept.
pub fn counted_since(app: &App) -> Option<i64> {
    let keep = days_kept(app);
    if keep <= 0 {
        return None;
    }
    let since: i64 = crate::auth::keys::get_state(&app.db, SINCE)
        .ok()
        .flatten()?
        .parse()
        .ok()?;
    Some(since.max(today() - keep + 1))
}

/// The last day each package version was downloaded.
pub fn last_downloads(app: &App, repo: &str) -> Result<HashMap<(String, String), i64>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT name, version, MAX(day) FROM downloads WHERE repo = ?1 GROUP BY name, version",
        )?;
        st.query_map([repo], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()
    })?)
}

/// Removes the counts older than the days kept (all of them for 0).
pub fn trim(app: &App, keep: i64) -> Result<()> {
    let before = if keep <= 0 {
        i64::MAX
    } else {
        today() - keep + 1
    };
    app.db
        .write(|tx| tx.execute("DELETE FROM downloads WHERE day < ?1", [before]))?;
    Ok(())
}

/// Days the counts are kept (the server setting, else a year).
pub fn days_kept(app: &App) -> i64 {
    crate::auth::keys::get_setting(&app.db, SETTING)
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_DAYS)
}

/// Checks a value for the setting.
pub fn check_days(v: i64) -> Result<()> {
    if (0..=3650).contains(&v) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{v}: downloads are kept 0 (not counted) to 3650 days"
        )))
    }
}

/// Writes the counts every few seconds, until the server stops.
pub fn writer(app: std::sync::Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(FLUSH);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            let app = app.clone();
            let r = tokio::task::spawn_blocking(move || app.stats.flush(&app)).await;
            if let Ok(Err(e)) = r {
                tracing::warn!("download counts: {e}");
            }
        }
    })
}

/// A repository's downloads over the last `days` days (today included):
/// by day, and by package and version (the most downloaded first, at most
/// `limit`); `name` narrows both to one package.
pub fn report(app: &App, repo: &str, days: i64, name: Option<&str>, limit: usize) -> Result<Value> {
    let since = today() - days.max(1) + 1;
    // A statement each, all packages' or one's, which SQLite plans with
    // its index; the name, when there is one, is the last parameter.
    let one = if name.is_some() { " AND name = ?3" } else { "" };
    let named = |mut p: Vec<rusqlite::types::Value>| {
        if let Some(n) = name {
            p.insert(2, n.to_string().into());
        }
        p
    };
    app.db
        .read(|c| {
            let mut st = c.prepare_cached(&format!(
                "SELECT day, SUM(n) FROM downloads WHERE repo = ?1 AND day >= ?2{one}
                 GROUP BY day ORDER BY day"
            ))?;
            let p = named(vec![repo.to_string().into(), since.into()]);
            let by_day: HashMap<i64, i64> = st
                .query_map(rusqlite::params_from_iter(p), |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let daily: Vec<Value> = (since..=today())
                .map(|d| json!({"day": day_str(d), "n": by_day.get(&d).copied().unwrap_or(0)}))
                .collect();
            let total: i64 = by_day.values().sum();
            let lim = if name.is_some() { "?4" } else { "?3" };
            let mut st = c.prepare_cached(&format!(
                "SELECT name, version, SUM(n) AS t, MAX(day) FROM downloads
                 WHERE repo = ?1 AND day >= ?2{one}
                 GROUP BY name, version ORDER BY t DESC, name, version LIMIT {lim}"
            ))?;
            let p = named(vec![
                repo.to_string().into(),
                since.into(),
                (limit as i64).into(),
            ]);
            let packages: Vec<Value> = st
                .query_map(rusqlite::params_from_iter(p), |r| {
                    Ok(json!({
                        "name": r.get::<_, String>(0)?,
                        "version": r.get::<_, String>(1)?,
                        "n": r.get::<_, i64>(2)?,
                        "last": day_str(r.get(3)?),
                    }))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok::<_, rusqlite::Error>(json!({
                "repo": repo, "days": days.max(1), "total": total,
                "daily": daily, "packages": packages,
            }))
        })
        .map_err(Error::from)
}

/// Downloads of a repository over the last `days` days, all of them or
/// one package's.
pub fn total(app: &App, repo: &str, days: i64, name: Option<&str>) -> Result<i64> {
    let since = today() - days.max(1) + 1;
    const SUM: &str = "SELECT COALESCE(SUM(n), 0) FROM downloads WHERE repo = ?1 AND day >= ?2";
    // A statement each, which SQLite plans with its index.
    Ok(app.db.read(|c| match name {
        Some(n) => c
            .prepare_cached(&format!("{SUM} AND name = ?3"))?
            .query_row(params![repo, since, n], |r| r.get(0)),
        None => c
            .prepare_cached(SUM)?
            .query_row(params![repo, since], |r| r.get(0)),
    })?)
}

/// Downloads by package and version over the last `days` days.
pub fn by_package(app: &App, repo: &str, days: i64) -> Result<HashMap<(String, String), i64>> {
    let since = today() - days.max(1) + 1;
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT name, version, SUM(n) FROM downloads WHERE repo = ?1 AND day >= ?2
             GROUP BY name, version",
        )?;
        st.query_map(params![repo, since], |r| {
            Ok(((r.get(0)?, r.get(1)?), r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()
    })?)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};

    use serde_json::json;

    use super::*;

    fn hello(app: &App) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: "hello".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.create_repo(n, "test").unwrap()
    }

    /// A pull of hello `version` from `r`, counted.
    fn pulled(app: &App, r: &RepoInfo, version: &str) {
        app.stats
            .named_status(Counts::Whole, StatusCode::OK, r, "hello", version);
    }

    /// The downloads written under the name hello: (name, version, n).
    fn written(app: &App) -> Vec<(String, String, i64)> {
        app.db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT name, version, n FROM downloads WHERE repo = 'hello'
                     ORDER BY name, version",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    }

    /// A repository's report and total, of every package or of one: a
    /// statement each (no `?n IS NULL OR`), the same numbers.
    #[test]
    fn report_and_total_of_all_or_one_package() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let d = today();
        app.db
            .write(|tx| {
                for (day, name, version, n) in [
                    (d, "hello", "1.0.0", 3),
                    (d - 1, "hello", "1.0.1", 2),
                    (d, "acme", "1.0.0", 5),
                    (d - 40, "acme", "0.9.0", 7),
                ] {
                    tx.execute(
                        "INSERT INTO downloads (repo, day, name, version, n)
                         VALUES ('hello', ?1, ?2, ?3, ?4)",
                        params![day, name, version, n],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        assert_eq!(total(&app, "hello", 30, None).unwrap(), 10);
        assert_eq!(total(&app, "hello", 30, Some("hello")).unwrap(), 5);
        assert_eq!(total(&app, "hello", 60, Some("acme")).unwrap(), 12);
        let all = report(&app, "hello", 30, None, 10).unwrap();
        assert_eq!(all["total"], 10, "{all}");
        let names: Vec<&str> = all["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["acme", "hello", "hello"]);
        let one = report(&app, "hello", 30, Some("hello"), 1).unwrap();
        assert_eq!(one["total"], 5, "{one}");
        let p = &one["packages"];
        assert_eq!(p.as_array().unwrap().len(), 1, "{one}");
        assert_eq!((&p[0]["version"], &p[0]["n"]), (&json!("1.0.0"), &json!(3)));
        let daily = one["daily"].as_array().unwrap();
        assert_eq!(daily.len(), 30);
        assert_eq!(daily[29]["n"], 3);
        assert_eq!(daily[28]["n"], 2);
    }

    /// Counts wait by repository id: a deleted repository's, and one of
    /// its files served as it was deleted (counted after), are dropped
    /// at the flush, not written for the one made again under its name.
    #[test]
    fn counts_of_a_deleted_repository_are_not_another_s() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let old = hello(&app);
        pulled(&app, &old, "1.0.0");
        app.delete_repo("hello", "test", false).unwrap();
        let made = hello(&app);
        assert_ne!(made.id, old.id);
        pulled(&app, &old, "1.0.0");
        pulled(&app, &made, "2.0.0");
        app.stats.flush(&app).unwrap();
        assert_eq!(written(&app), [("hello".into(), "2.0.0".into(), 1)]);
        assert_eq!(app.stats.totals(), HashMap::from([(made.id, (1, 1))]));
    }

    /// A flush writes with the names held: hello, found there, is not
    /// deleted before its counts are written under its name, and its
    /// delete, waiting meanwhile, drops them after, so hello made again
    /// has none of them.
    #[test]
    fn counts_are_written_with_the_names_held() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let old = hello(&app);
        pulled(&app, &old, "1.0.0");
        let (tx, made) = mpsc::channel();
        let deleting = Arc::new(Mutex::new(None));
        let (weak, d) = (Arc::downgrade(&app), deleting.clone());
        *app.stats.writing.lock().unwrap() = Some(Arc::new(move |app: &App| {
            assert!(app.names.try_write().is_err(), "the names held");
            let (a, tx) = (weak.upgrade().unwrap(), tx.clone());
            *d.lock().unwrap() = Some(std::thread::spawn(move || {
                a.delete_repo("hello", "test", false).unwrap();
                tx.send(hello(&a)).unwrap();
            }));
        }));
        app.stats.flush(&app).unwrap();
        *app.stats.writing.lock().unwrap() = None;
        let t = deleting.lock().unwrap().take().expect("the hook ran");
        t.join().unwrap();
        let made = made.recv().unwrap();
        assert_ne!(made.id, old.id);
        assert_eq!(written(&app), []);
        pulled(&app, &made, "2.0.0");
        app.stats.flush(&app).unwrap();
        assert_eq!(written(&app), [("hello".into(), "2.0.0".into(), 1)]);
    }

    /// A hosted file is named by its catalog row as it is counted: one
    /// removed before the counts are written is still counted, as the
    /// package it was. A file with no row (an index) is served, not a
    /// download.
    #[test]
    fn counts_name_a_file_as_it_is_served() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = hello(&app);
        let path = "hello/1.0.0/hello.tar.gz";
        let (sha256, size) = r.store().put_bytes(b"hello").unwrap();
        let up = pkgpod_engine::Upload {
            sha256,
            size,
            filename: None,
        };
        app.engine
            .upload(&r, &up, &json!({"path": path}), "test")
            .unwrap();
        let ok = Response::new(axum::body::Body::empty());
        app.stats
            .file(&app, Counts::Whole, &ok, &r, path, Some(&sha256));
        app.stats
            .file(&app, Counts::Whole, &ok, &r, "index.html", None);
        let plan = app
            .engine
            .plan_remove("hello", &[path.to_string()], "test")
            .unwrap();
        app.engine.apply(&plan, "test").unwrap();
        let row = app.engine.catalog_item(r.id, path, Some(&sha256));
        assert_eq!(row.unwrap(), None, "removed");
        app.stats.flush(&app).unwrap();
        let want = [("hello.tar.gz".into(), "1.0.0".into(), 1)];
        assert_eq!(written(&app), want);
        assert_eq!(app.stats.totals()[&r.id], (2, 1));
    }

    #[test]
    fn what_counts() {
        let mut h = HeaderMap::new();
        assert_eq!(counts(&Method::GET, &h), Counts::Whole);
        assert_eq!(counts(&Method::HEAD, &h), Counts::No);
        h.insert(header::RANGE, "bytes=0-99".parse().unwrap());
        assert_eq!(counts(&Method::GET, &h), Counts::Whole);
        h.insert(header::RANGE, "bytes=100-".parse().unwrap());
        assert_eq!(counts(&Method::GET, &h), Counts::Rest);
        assert_eq!(
            deb_pool_name("pool/main/h/hello/hello_1%3a2.0-1_amd64.deb"),
            Some(("hello".into(), "1:2.0-1".into()))
        );
        assert_eq!(deb_pool_name("dists/x/Release"), None);
        assert_eq!(deb_pool_name("pool/main/h/hello/hello_2.0.dsc"), None);
        assert_eq!(day_str(0), "1970-01-01");
    }
}
