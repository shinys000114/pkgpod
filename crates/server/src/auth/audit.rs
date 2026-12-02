// SPDX-License-Identifier: AGPL-3.0-only

//! The audit log's hash chain and how long its rows are kept.
//!
//! Each row's `hash` is the sha256 of the row before's hash and the
//! row's own fields, written in the transaction that inserts it: a row
//! changed or removed afterwards no longer follows from the one before
//! it, which `pkgpod admin check` and the daily run find. The first row
//! follows the chain's start: 32 zero bytes, or the hash of the last row
//! pruned ([`START`]). A failed-login row's detail is its count, which
//! grows as failures come ([`Auth::audit`](super::Auth::audit)'s rows
//! never change): its hash leaves the detail out, and covers the rest.
//!
//! The chain is no signature: who may write the database may write a
//! whole new chain. It finds rows changed by hand.

use pkgpod_base::db::Db;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{App, Result};

/// The server setting: days audit rows are kept (0, the default: all).
pub const DAYS_SETTING: &str = "audit_days";

/// The server's marker of where the chain starts once rows were pruned:
/// "<id> <hash in hex>" of the last row pruned.
const START: &str = "audit_start";

/// The server's marker of the last daily check: "<time> <first broken
/// row's id, 0 when the chain holds>".
const CHECKED: &str = "audit_checked";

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
}

/// The hash of `row` after a row of hash `prev`: each field
/// length-prefixed (a repository id marked there or not), so that no
/// two rows read alike; a failed-login row's detail left out.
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
    h.finalize().into()
}

/// Where the chain starts: the last pruned row's id and hash, or 0 and
/// 32 zero bytes.
fn start(c: &Connection) -> rusqlite::Result<(i64, Vec<u8>)> {
    let v: Option<String> = c
        .query_row("SELECT value FROM state WHERE name = ?1", [START], |r| {
            r.get(0)
        })
        .optional()?;
    let parsed = v.as_deref().and_then(|v| {
        let (id, h) = v.split_once(' ')?;
        Some((id.parse().ok()?, unhex(h)?))
    });
    Ok(parsed.unwrap_or((0, vec![0; 32])))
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
/// go on past rows pruned.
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
    };
    let h = hash(&prev, &row);
    tx.execute(
        "INSERT INTO audit (id, time, actor, action, kind, target, repo, detail, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            row.id,
            time,
            actor,
            action,
            kind,
            target,
            repo,
            detail,
            &h[..]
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
    /// from the chain's start), and why.
    pub broken: Option<(i64, String)>,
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
/// snapshot of the database: the first row it does not hold at.
pub fn verify(db: &Db) -> Result<Check> {
    Ok(db.read(|c| {
        let tx = c.unchecked_transaction()?;
        let (first, mut prev) = start(&tx)?;
        let mut st = tx.prepare(
            "SELECT id, time, actor, action, kind, target, repo, detail, hash
             FROM audit ORDER BY id",
        )?;
        let mut q = st.query([])?;
        let mut out = Check::default();
        while let Some(r) = q.next()? {
            out.rows += 1;
            let (actor, action, kind, target, detail): (String, String, String, String, String) =
                (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(7)?);
            let row = Row {
                id: r.get(0)?,
                time: r.get(1)?,
                actor: &actor,
                action: &action,
                kind: &kind,
                target: &target,
                repo: r.get(6)?,
                detail: &detail,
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
        }
        Ok::<_, rusqlite::Error>(out)
    })?)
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

/// Days audit rows are kept ([`DAYS_SETTING`]; 0: all).
pub fn days(app: &App) -> i64 {
    crate::auth::keys::get_setting(&app.db, DAYS_SETTING)
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .max(0)
}

/// The daily run's part, at `now`: the chain checked, its outcome kept
/// for `/metrics` ([`last_check`]), a break in the server's log; then,
/// with the chain whole, the rows past [`days`] pruned (a broken chain's
/// rows are kept: they show what was changed). What happened, as the
/// daily run reports it.
pub fn daily(app: &App, now: i64) -> Value {
    let report = |state: &str, detail: String| json!({"repo": "(audit log)", "state": state, "detail": detail});
    let check = match verify(&app.db) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("audit log: not checked: {e}");
            return report("failed", format!("not checked: {e}"));
        }
    };
    let broken = check.broken.as_ref().map_or(0, |b| b.0);
    let at = format!("{now} {broken}");
    if let Err(e) = crate::auth::keys::set_state(&app.db, CHECKED, Some(&at)) {
        tracing::warn!("audit log: its check not kept: {e}");
    }
    if check.broken.is_some() {
        tracing::error!("audit log: {}; no row pruned", check.said());
        return report("failed", format!("{}; no row pruned", check.said()));
    }
    let days = days(app);
    match prune(&app.db, days, now) {
        Ok(0) => report("nothing", check.said()),
        Ok(n) => {
            let said = format!("{n} rows older than {days} days");
            app.auth.audit("cleanup", "audit pruned", "", &said);
            tracing::info!("audit log: {said} pruned");
            report("applied", format!("{}; {said} pruned", check.said()))
        }
        Err(e) => {
            tracing::error!("audit log: not pruned: {e}");
            report("failed", format!("{}; not pruned: {e}", check.said()))
        }
    }
}

/// The last daily check: when, and the first broken row's id (0: none).
pub fn last_check(db: &Db) -> Option<(i64, i64)> {
    let v = crate::auth::keys::get_state(db, CHECKED).ok().flatten()?;
    let (at, broken) = v.split_once(' ')?;
    Some((at.parse().ok()?, broken.parse().ok()?))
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
        crate::auth::keys::set_setting(&app.db, DAYS_SETTING, Some("1")).unwrap();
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
        assert_eq!(rows(&app), n, "nothing pruned");
        sql(
            &app.db,
            "UPDATE audit SET detail = 'a=2' WHERE detail = 'a=9'",
        );
        let r = daily(&app, now + 3 * 86400);
        assert_eq!(r["state"], "applied", "{r}");
        assert_eq!(last_check(&app.db).unwrap().1, 0);
        // The newest kept, and the prune's own row.
        assert_eq!(rows(&app), 2);
        assert_eq!(broken(&app.db), None);
        let log = app.auth.audit_log(1).unwrap();
        assert_eq!(log[0]["action"], "audit pruned", "{log:?}");
    }
}
