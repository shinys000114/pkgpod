// SPDX-License-Identifier: AGPL-3.0-only

//! The audit log's hash chain and how long its rows are kept.
//!
//! Each row's `hash` is the sha256 of the row before's hash and the
//! row's own fields, written in the transaction that inserts it: a row
//! changed afterwards, or one removed from between others, no longer
//! follows from the one before it, which `pkgpod admin check` and the
//! daily run find. Rows removed from the end leave a whole chain: the
//! daily run keeps the newest row it found whole (`SEEN`), and a
//! check finds that row gone, or another in its place, unless it was
//! pruned. The first row follows the chain's start: 32 zero bytes, or
//! the hash of the last row pruned (`START`). A failed-login row's
//! detail is its count, which grows as failures come
//! ([`Auth::audit`](super::Auth::audit)'s rows never change): its hash
//! leaves the detail out, and covers the rest.
//!
//! A row written for a request keeps its client address (`addr`), as
//! failed logins are counted by it ([`lockout::client_addr`]: none
//! without `trusted_proxies`), carried from the request's task into its
//! blocking calls ([`pkgpod_proto::client`]); the chain covers it. A
//! job's or a scheduled run's row has none, and so has a failed-login
//! row, which counts the failures of every client of its user. Only
//! server admins are shown it ([`crate::api::audit`]).
//!
//! [`lockout::client_addr`]: super::lockout::client_addr
//!
//! The chain is no signature: who may write the database may write a
//! whole new chain. It finds rows changed by hand.

use pkgpod_base::db::Db;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::ops::runs::{self, Outcome, Run, Task};
use crate::{App, Result};

/// Answers each request with its client address, as failed logins are
/// counted by it ([`super::lockout::client_addr`]): the address the
/// audit rows it writes keep ([`append`]).
pub async fn addressed(
    axum::extract::State(app): axum::extract::State<std::sync::Arc<App>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let peer = super::lockout::peer_of(req.extensions());
    let a = super::lockout::client_addr(&app.auth.trusted_proxies(), peer, req.headers());
    let addr = (!a.is_empty()).then(|| std::sync::Arc::<str>::from(a));
    pkgpod_proto::client::scope(addr, next.run(req)).await
}

/// The server's marker of where the chain starts once rows were pruned:
/// "<id> <hash in hex>" of the last row pruned.
const START: &str = "audit_start";

/// The server's marker of the newest row a daily check found whole:
/// "<id> <hash in hex>". A later check finds it there, as it was, unless
/// pruned since: rows removed from the end are found so.
const SEEN: &str = "audit_seen";

/// The action of a failed-login row, whose detail changes.
const COUNTED: &str = "login failed";

/// An audit row as the chain covers it.
pub(crate) struct Row<'a> {
    pub(crate) id: i64,
    pub(crate) time: i64,
    pub(crate) actor: &'a str,
    pub(crate) action: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) target: &'a str,
    pub(crate) repo: Option<i64>,
    pub(crate) detail: &'a str,
    /// The client address of the request that wrote it, if one did.
    pub(crate) addr: Option<&'a str>,
}

/// The hash of `row` after a row of hash `prev`: each field
/// length-prefixed (a repository id and a client address marked there
/// or not), so that no two rows read alike; a failed-login row's detail
/// left out.
fn hash(prev: &[u8], row: &Row) -> [u8; 32] {
    fn field(h: &mut Sha256, b: &[u8]) {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    }
    let mut h = Sha256::new();
    field(&mut h, prev);
    h.update(row.id.to_be_bytes());
    h.update(row.time.to_be_bytes());
    for f in [row.actor, row.action, row.kind, row.target] {
        field(&mut h, f.as_bytes());
    }
    match row.repo {
        Some(r) => {
            h.update([1]);
            h.update(r.to_be_bytes());
        }
        None => h.update([0]),
    }
    let detail = if row.action == COUNTED {
        ""
    } else {
        row.detail
    };
    field(&mut h, detail.as_bytes());
    match row.addr {
        Some(a) => {
            h.update([1]);
            field(&mut h, a.as_bytes());
        }
        None => h.update([0]),
    }
    h.finalize().into()
}

/// Where the chain starts: the last pruned row's id and hash, or 0 and
/// 32 zero bytes.
fn start(c: &Connection) -> rusqlite::Result<(i64, Vec<u8>)> {
    Ok(marked(c, START)?.unwrap_or((0, vec![0; 32])))
}

/// A row's id and hash a marker of the server's (`name`) keeps.
fn marked(c: &Connection, name: &str) -> rusqlite::Result<Option<(i64, Vec<u8>)>> {
    let v: Option<String> = c
        .query_row("SELECT value FROM state WHERE name = ?1", [name], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(v.as_deref().and_then(|v| {
        let (id, h) = v.split_once(' ')?;
        Some((id.parse().ok()?, unhex(h)?))
    }))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Appends an audit row in `tx`, chained to the newest row (or the
/// chain's start): its id, the one after the newest row's, so that ids
/// go on past rows pruned. It keeps the client address of the request
/// it is written for, if any ([`pkgpod_proto::client::current`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn append(
    tx: &Transaction,
    time: i64,
    actor: &str,
    action: &str,
    kind: &str,
    target: &str,
    repo: Option<i64>,
    detail: &str,
) -> rusqlite::Result<i64> {
    let addr = pkgpod_proto::client::current();
    let row = (actor, action, kind, target, repo, detail);
    append_at(tx, time, row, addr.as_deref())
}

/// [`append`] of a row (actor, action, kind, target, repository,
/// detail) with client address `addr`, whoever writes it.
pub(crate) fn append_at(
    tx: &Transaction,
    time: i64,
    (actor, action, kind, target, repo, detail): (&str, &str, &str, &str, Option<i64>, &str),
    addr: Option<&str>,
) -> rusqlite::Result<i64> {
    let newest: Option<(i64, Option<Vec<u8>>)> = tx
        .query_row(
            "SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (last, prev) = match newest {
        Some((id, h)) => (id, h.unwrap_or_default()),
        None => start(tx)?,
    };
    let row = Row {
        id: last + 1,
        time,
        actor,
        action,
        kind,
        target,
        repo,
        detail,
        addr,
    };
    let h = hash(&prev, &row);
    tx.execute(
        "INSERT INTO audit (id, time, actor, action, kind, target, repo, detail, hash, addr)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            row.id,
            time,
            actor,
            action,
            kind,
            target,
            repo,
            detail,
            &h[..],
            addr
        ],
    )?;
    Ok(row.id)
}

/// What a check of the chain found.
#[derive(Debug, Default)]
pub struct Check {
    /// Rows checked.
    pub rows: u64,
    /// The first row that does not follow from the one before it (or
    /// from the chain's start), and why; or the first row gone from the
    /// end that an earlier check found (`SEEN`).
    pub broken: Option<(i64, String)>,
    /// The newest row: its id and hash as stored.
    newest: Option<(i64, Vec<u8>)>,
}

impl Check {
    /// What it found, in a line.
    pub fn said(&self) -> String {
        match &self.broken {
            Some((id, why)) => format!("audit row {id}: {why}"),
            None => format!("{} audit rows, their hash chain whole", self.rows),
        }
    }
}

/// Checks the chain from its start through the newest row, in one
/// snapshot of the database: the first row it does not hold at. Then
/// the newest row an earlier daily check found (`SEEN`) must be there
/// as it was, unless pruned since: rows removed from the end, which
/// leave the chain whole, are found so.
pub fn verify(db: &Db) -> Result<Check> {
    Ok(db.read(|c| {
        let tx = c.unchecked_transaction()?;
        let (first, mut prev) = start(&tx)?;
        let seen = marked(&tx, SEEN)?;
        // The hash of the row seen, as found now: the start's when the
        // start is that row.
        let mut found = seen
            .as_ref()
            .filter(|(id, _)| *id == first)
            .map(|_| prev.clone());
        let mut st = tx.prepare(
            "SELECT id, time, actor, action, kind, target, repo, detail, hash, addr
             FROM audit ORDER BY id",
        )?;
        let mut q = st.query([])?;
        let mut out = Check::default();
        while let Some(r) = q.next()? {
            out.rows += 1;
            let (actor, action, kind, target, detail): (String, String, String, String, String) =
                (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(7)?);
            let addr: Option<String> = r.get(9)?;
            let row = Row {
                id: r.get(0)?,
                time: r.get(1)?,
                actor: &actor,
                action: &action,
                kind: &kind,
                target: &target,
                repo: r.get(6)?,
                detail: &detail,
                addr: addr.as_deref(),
            };
            let stored: Option<Vec<u8>> = r.get(8)?;
            let want = hash(&prev, &row);
            if out.broken.is_none() {
                let why = if row.id <= first {
                    Some("it is older than the chain's start (rows pruned before it)")
                } else if stored.is_none() {
                    Some("it has no hash")
                } else if stored.as_deref() != Some(&want[..]) {
                    Some("its hash does not follow from it and the row before (changed, or a row before it removed)")
                } else {
                    None
                };
                out.broken = why.map(|w| (row.id, w.to_string()));
            }
            // The rows after go on from what was written.
            prev = stored.unwrap_or_else(|| want.to_vec());
            if seen.as_ref().is_some_and(|(id, _)| *id == row.id) {
                found = Some(prev.clone());
            }
            out.newest = Some((row.id, prev.clone()));
        }
        // The row seen, unless pruned since (older than the start).
        if out.broken.is_none()
            && let Some((id, hash)) = seen.filter(|(id, _)| *id >= first)
        {
            out.broken = match found {
                None => {
                    let gone = out.newest.as_ref().map_or(first, |n| n.0) + 1;
                    let why = if gone == id {
                        "it is gone: an earlier check found it (removed from the end)".to_string()
                    } else {
                        format!(
                            "it is gone, and so are the rows after it through row {id}, which an earlier check found (removed from the end)"
                        )
                    };
                    Some((gone, why))
                }
                Some(h) if h != hash => Some((
                    id,
                    "it is not the row an earlier check found (rows removed from the end, and others written in their place)".to_string(),
                )),
                Some(_) => None,
            };
        }
        Ok::<_, rusqlite::Error>(out)
    })?)
}

/// Keeps the newest row of a check that found the chain whole as the
/// row later checks must find ([`SEEN`]).
fn keep_seen(db: &Db, check: &Check) -> Result<()> {
    if check.broken.is_some() {
        return Ok(());
    }
    let Some((id, hash)) = &check.newest else {
        return Ok(());
    };
    crate::auth::keys::set_state(db, SEEN, Some(&format!("{id} {}", hex(hash))))
}

/// Removes the audit rows older than `days` days at `now`: those before
/// the first row that is not (rows are chained by id, and a failed
/// login's row has the time of its first), and never the newest. The
/// last removed row's id and hash become the chain's start, in the
/// same transaction. How many went.
pub fn prune(db: &Db, days: i64, now: i64) -> Result<usize> {
    if days <= 0 {
        return Ok(0);
    }
    let before = now - days * 86400;
    Ok(db.write(|tx| {
        let young: Option<i64> = tx.query_row(
            "SELECT MIN(id) FROM audit WHERE time >= ?1",
            [before],
            |r| r.get(0),
        )?;
        let newest: Option<i64> = tx.query_row("SELECT MAX(id) FROM audit", [], |r| r.get(0))?;
        let Some(newest) = newest else {
            return Ok(0);
        };
        let upto = young.unwrap_or(newest).min(newest) - 1;
        let last: Option<(i64, Option<Vec<u8>>)> = tx
            .query_row(
                "SELECT id, hash FROM audit WHERE id <= ?1 ORDER BY id DESC LIMIT 1",
                [upto],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((id, h)) = last else {
            return Ok(0);
        };
        let n = tx.execute("DELETE FROM audit WHERE id <= ?1", [id])?;
        let at = format!("{id} {}", hex(&h.unwrap_or_default()));
        crate::auth::keys::set_state_in(tx, START, Some(&at))?;
        Ok::<_, rusqlite::Error>(n)
    })?)
}

/// Days audit rows are kept (the server setting `audit_days`; 0: all).
pub fn days(app: &App) -> i64 {
    crate::ops::settings::AUDIT_DAYS.count(&app.db)
}

/// The daily run's part, at `now`: the chain checked, a break in the
/// server's log; then, with the chain whole, the rows past [`days`]
/// pruned (a broken chain's rows are kept: they show what was
/// changed). Its run is kept ([`Task::Audit`], read by [`last_check`]):
/// failed where the chain could not be read or the rows not pruned, of
/// problems where it is broken. What happened, as the daily run reports
/// it.
pub fn daily(app: &App, now: i64) -> Value {
    let start = std::time::Instant::now();
    let report = |state: &str, detail: String| json!({"repo": "(audit log)", "state": state, "detail": detail});
    let keep = |outcome: Outcome, detail: &str, check: Option<&Check>, pruned: usize| {
        let mut run = Run::new(now, start.elapsed(), "cleanup", outcome, detail);
        if let Some(c) = check {
            let broken = c.broken.as_ref().map_or(0, |b| b.0);
            run = run
                .count("rows", c.rows)
                .count("broken", u64::try_from(broken).unwrap_or(0))
                .count("pruned", pruned as u64);
        }
        if let Err(e) = runs::record(&app.db, Task::Audit, run) {
            tracing::warn!("audit log: its check not kept: {e}");
        }
    };
    let check = match verify(&app.db) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("audit log: not checked: {e}");
            let said = format!("not checked: {e}");
            keep(Outcome::Failed, &said, None, 0);
            return report("failed", said);
        }
    };
    // A whole chain's newest row, which the next check must find; a
    // broken one's is not taken: the break stays found.
    if let Err(e) = keep_seen(&app.db, &check) {
        tracing::warn!("audit log: its newest row checked not kept: {e}");
    }
    if check.broken.is_some() {
        tracing::error!("audit log: {}; no row pruned", check.said());
        let said = format!("{}; no row pruned", check.said());
        keep(Outcome::Problems, &said, Some(&check), 0);
        return report("failed", said);
    }
    let days = days(app);
    match prune(&app.db, days, now) {
        Ok(0) => {
            keep(Outcome::Ok, &check.said(), Some(&check), 0);
            report("nothing", check.said())
        }
        Ok(n) => {
            let said = format!("{n} rows older than {days} days");
            app.auth.audit("cleanup", "audit pruned", "", &said);
            tracing::info!("audit log: {said} pruned");
            let said = format!("{}; {said} pruned", check.said());
            keep(Outcome::Ok, &said, Some(&check), n);
            report("applied", said)
        }
        Err(e) => {
            tracing::error!("audit log: not pruned: {e}");
            let said = format!("{}; not pruned: {e}", check.said());
            keep(Outcome::Failed, &said, Some(&check), 0);
            report("failed", said)
        }
    }
}

/// The last check of the chain the daily run made ([`daily`]): when,
/// and the first broken row's id (0: none). None before the first, and
/// after one that could not read the chain.
pub fn last_check(db: &Db) -> Option<(i64, i64)> {
    let run = runs::last(db, Task::Audit).ok().flatten()?;
    let broken = *run.counts.get("broken")?;
    Some((run.time, i64::try_from(broken).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn db() -> (tempfile::TempDir, Arc<Db>) {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        (d, db)
    }

    fn add(db: &Db, time: i64, action: &str, detail: &str) -> i64 {
        db.write(|tx| append(tx, time, "admin", action, "server", "", None, detail))
            .unwrap()
    }

    fn sql(db: &Db, q: &str) {
        db.write(|tx| tx.execute_batch(q)).unwrap();
    }

    fn broken(db: &Db) -> Option<i64> {
        verify(db).unwrap().broken.map(|b| b.0)
    }

    /// Rows chain by id; one changed, or removed, is found as the first
    /// row that no longer follows; put back, the chain holds again.
    #[test]
    fn audit_chain_finds_the_first_row_changed_or_removed() {
        let (_d, db) = db();
        assert_eq!(verify(&db).unwrap().rows, 0);
        for i in 1..=5 {
            assert_eq!(add(&db, 100 + i, "settings", &format!("n={i}")), i);
        }
        let c = verify(&db).unwrap();
        assert_eq!((c.rows, c.broken.is_none()), (5, true), "{}", c.said());
        sql(&db, "UPDATE audit SET detail = 'n=9' WHERE id = 3");
        assert_eq!(broken(&db), Some(3));
        sql(&db, "UPDATE audit SET detail = 'n=3' WHERE id = 3");
        assert_eq!(broken(&db), None);
        sql(&db, "UPDATE audit SET actor = 'acme' WHERE id = 1");
        assert_eq!(broken(&db), Some(1));
        sql(&db, "UPDATE audit SET actor = 'admin' WHERE id = 1");
        sql(&db, "DELETE FROM audit WHERE id = 2");
        assert_eq!(broken(&db), Some(3), "the row after the one removed");
        sql(&db, "UPDATE audit SET hash = NULL WHERE id = 5");
        assert_eq!(broken(&db), Some(3), "the first is named");
        let said = verify(&db).unwrap().said();
        assert!(
            said.starts_with("audit row 3: its hash does not follow"),
            "{said}"
        );
    }

    /// Lane s (P11a): a row written for a request keeps its client
    /// address, which the chain covers: changed, taken out or put on a
    /// row that had none, the row no longer follows. A row of no
    /// request's has none.
    #[tokio::test]
    async fn audit_chain_covers_the_client_address() {
        let (_d, db) = db();
        let a: Arc<str> = Arc::from("192.0.2.7");
        let db2 = db.clone();
        pkgpod_proto::client::scope(Some(a), async move {
            pkgpod_proto::client::spawn_blocking(move || add(&db2, 101, "settings", "n=1"))
                .await
                .unwrap()
        })
        .await;
        add(&db, 102, "settings", "n=2");
        let addr = |id: i64| -> Option<String> {
            db.read(|c| c.query_row("SELECT addr FROM audit WHERE id = ?1", [id], |r| r.get(0)))
                .unwrap()
        };
        assert_eq!(addr(1).as_deref(), Some("192.0.2.7"));
        assert_eq!(addr(2), None);
        assert_eq!(broken(&db), None);
        sql(&db, "UPDATE audit SET addr = '198.51.100.1' WHERE id = 1");
        assert_eq!(broken(&db), Some(1));
        sql(&db, "UPDATE audit SET addr = NULL WHERE id = 1");
        assert_eq!(broken(&db), Some(1));
        sql(&db, "UPDATE audit SET addr = '192.0.2.7' WHERE id = 1");
        assert_eq!(broken(&db), None);
        sql(&db, "UPDATE audit SET addr = '192.0.2.7' WHERE id = 2");
        assert_eq!(broken(&db), Some(2));
    }

    /// Rows removed from the end leave the chain whole, but not the
    /// newest row a check found: it is found gone, each check after;
    /// rows written in their place are not it.
    #[test]
    fn audit_chain_finds_rows_removed_from_the_end() {
        let (_d, db) = db();
        for i in 1..=5 {
            add(&db, 100 + i, "settings", &format!("n={i}"));
        }
        keep_seen(&db, &verify(&db).unwrap()).unwrap();
        assert_eq!(broken(&db), None);
        sql(&db, "DELETE FROM audit WHERE id >= 4");
        for _ in 0..2 {
            let c = verify(&db).unwrap();
            keep_seen(&db, &c).unwrap();
            assert_eq!(c.broken.as_ref().map(|b| b.0), Some(4), "{}", c.said());
            let said = c.said();
            let want = "audit row 4: it is gone, and so are the rows after it through row 5";
            assert!(said.starts_with(want), "{said}");
        }
        sql(&db, "DELETE FROM audit WHERE id = 3");
        keep_seen(&db, &verify(&db).unwrap()).unwrap();
        assert_eq!(broken(&db), Some(3));
        // Written again in their place: ids given again, the chain whole.
        for i in 3..=6 {
            add(&db, 200 + i, "settings", &format!("again={i}"));
        }
        let c = verify(&db).unwrap();
        assert_eq!(c.broken.as_ref().map(|b| b.0), Some(5), "{}", c.said());
        assert!(c.said().contains("is not the row an earlier check found"));
        // The last row alone, and every row.
        let (_d2, db) = self::db();
        add(&db, 100, "settings", "a");
        add(&db, 101, "settings", "b");
        keep_seen(&db, &verify(&db).unwrap()).unwrap();
        sql(&db, "DELETE FROM audit WHERE id = 2");
        let said = verify(&db).unwrap().said();
        assert!(
            said.starts_with("audit row 2: it is gone: an earlier check"),
            "{said}"
        );
        sql(&db, "DELETE FROM audit");
        assert_eq!(broken(&db), Some(1));
    }

    /// The newest row a check found, pruned since, is not looked for:
    /// the chain's start says where it begins.
    #[test]
    fn audit_chain_seen_row_pruned_is_not_missed() {
        let (_d, db) = db();
        let day = 86400;
        add(&db, 0, "settings", "a");
        add(&db, day, "settings", "b");
        keep_seen(&db, &verify(&db).unwrap()).unwrap();
        add(&db, 2 * day, "settings", "c");
        // b, the row seen, is the start.
        assert_eq!(prune(&db, 1, 10 * day).unwrap(), 2);
        assert_eq!(broken(&db), None);
        add(&db, 10 * day, "settings", "d");
        add(&db, 11 * day, "settings", "e");
        // Past it.
        assert_eq!(prune(&db, 1, 20 * day).unwrap(), 2);
        assert_eq!(broken(&db), None);
        keep_seen(&db, &verify(&db).unwrap()).unwrap();
        assert_eq!(broken(&db), None);
        // Every row removed and one written after the start: not the
        // row seen.
        sql(&db, "DELETE FROM audit");
        add(&db, 30 * day, "settings", "f");
        assert_eq!(broken(&db), Some(5));
    }

    /// A failed-login row's count changes as failures come: the chain
    /// holds through it; its other fields are covered.
    #[test]
    fn audit_chain_holds_through_a_failed_login_count() {
        let (_d, db) = db();
        add(&db, 100, "settings", "n=1");
        let id = db
            .write(|tx| {
                append(
                    tx,
                    101,
                    "anonymous",
                    COUNTED,
                    "user",
                    "hello",
                    None,
                    "api, 1 time",
                )
            })
            .unwrap();
        add(&db, 102, "settings", "n=2");
        sql(&db, "UPDATE audit SET detail = 'api, 7 times' WHERE id = 2");
        assert_eq!((id, broken(&db)), (2, None));
        sql(&db, "UPDATE audit SET target = 'acme' WHERE id = 2");
        assert_eq!(broken(&db), Some(2));
    }

    /// Pruning takes the rows older than the days kept, by id up to the
    /// first that is not, never the newest; the chain starts at the last
    /// one taken, and goes on with ids after it.
    #[test]
    fn audit_chain_prune_starts_it_at_the_last_row_pruned() {
        let (_d, db) = db();
        let day = 86400;
        add(&db, 0, "settings", "a");
        add(&db, day, "settings", "b");
        // Older than the one before it (a failed login's first time).
        add(&db, 5 * day, "settings", "c");
        add(&db, 2 * day, "settings", "d");
        add(&db, 6 * day, "settings", "e");
        assert_eq!(prune(&db, 0, 10 * day).unwrap(), 0, "0: all kept");
        // Kept: from c (5 days, the first young enough) on.
        assert_eq!(prune(&db, 6, 10 * day).unwrap(), 2);
        let ids = |db: &Db| -> Vec<i64> {
            db.read(|c| {
                let mut st = c.prepare("SELECT id FROM audit ORDER BY id")?;
                st.query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<i64>>>()
            })
            .unwrap()
        };
        assert_eq!(ids(&db), [3, 4, 5]);
        assert_eq!(broken(&db), None);
        // All old: the newest stays, so that ids go on.
        assert_eq!(prune(&db, 1, 100 * day).unwrap(), 2);
        assert_eq!(ids(&db), [5]);
        assert_eq!(add(&db, 100 * day, "settings", "f"), 6);
        assert_eq!(broken(&db), None);
        // The first row kept, changed, is found against the start.
        sql(&db, "UPDATE audit SET detail = 'x' WHERE id = 5");
        assert_eq!(broken(&db), Some(5));
        sql(&db, "UPDATE audit SET detail = 'e' WHERE id = 5");
        // Rows removed from the start are found too.
        sql(&db, "DELETE FROM audit WHERE id = 5");
        assert_eq!(broken(&db), Some(6));
    }

    /// The daily run checks the chain and keeps what it found; a broken
    /// chain is not pruned. Rows past audit_days go once it holds.
    #[test]
    fn audit_chain_daily_check_and_prune() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let now = pkgpod_base::now();
        app.auth.audit("admin", "settings", "", "a=1");
        app.auth.audit("admin", "settings", "", "a=2");
        app.auth.audit("admin", "settings", "", "a=3");
        let days = crate::ops::settings::AUDIT_DAYS.name;
        crate::auth::keys::set_setting(&app.db, days, Some("1")).unwrap();
        let rows = |app: &App| -> i64 {
            app.db
                .read(|c| c.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0)))
                .unwrap()
        };
        let n = rows(&app);
        sql(
            &app.db,
            "UPDATE audit SET detail = 'a=9' WHERE detail = 'a=2'",
        );
        let r = daily(&app, now + 3 * 86400);
        assert_eq!(r["state"], "failed", "{r}");
        let bad = last_check(&app.db).unwrap();
        assert!(bad.0 == now + 3 * 86400 && bad.1 > 0, "{bad:?}");
        // Kept as its run: the chain read to its end, a break found.
        let run = runs::last(&app.db, Task::Audit).unwrap().unwrap();
        let said = (run.outcome, run.actor.as_str());
        assert_eq!(said, (Outcome::Problems, "cleanup"), "{run:?}");
        assert_eq!(run.counts["rows"], n as u64, "{run:?}");
        assert_eq!(rows(&app), n, "nothing pruned");
        sql(
            &app.db,
            "UPDATE audit SET detail = 'a=2' WHERE detail = 'a=9'",
        );
        let r = daily(&app, now + 3 * 86400);
        assert_eq!(r["state"], "applied", "{r}");
        assert_eq!(last_check(&app.db).unwrap().1, 0);
        let run = runs::last(&app.db, Task::Audit).unwrap().unwrap();
        assert_eq!(run.outcome, Outcome::Ok, "{run:?}");
        assert_eq!(run.counts["pruned"], n as u64 - 1, "{run:?}");
        // The newest kept, and the prune's own row.
        assert_eq!(rows(&app), 2);
        assert_eq!(broken(&app.db), None);
        let log = app.auth.audit_log(1).unwrap();
        assert_eq!(log[0]["action"], "audit pruned", "{log:?}");
    }

    /// The daily run keeps the newest row of a whole chain: rows then
    /// removed from the end are found by each daily run after.
    #[test]
    fn audit_chain_daily_finds_rows_removed_from_the_end() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let now = pkgpod_base::now();
        for i in 1..=3 {
            app.auth.audit("admin", "settings", "", &format!("a={i}"));
        }
        let r = daily(&app, now);
        assert_eq!(r["state"], "nothing", "{r}");
        sql(
            &app.db,
            "DELETE FROM audit WHERE id = (SELECT MAX(id) FROM audit)",
        );
        for _ in 0..2 {
            let r = daily(&app, now + 1);
            assert_eq!(r["state"], "failed", "{r}");
            assert!(r["detail"].as_str().unwrap().contains("is gone"), "{r}");
            assert!(last_check(&app.db).unwrap().1 > 0);
        }
    }
}
