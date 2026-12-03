// SPDX-License-Identifier: AGPL-3.0-only

//! The server's daily run, the first an hour after it starts: the
//! cleanup ([`cleanup::daily`]: ended jobs past `jobs_days`, the audit
//! log checked and pruned, the repositories' cleanup rules), formats'
//! state past its expiry ([`kv::sweep`]), then a garbage collection
//! with a grace of a day ([`runs::gc`]). The audit check's run and the
//! collection's are kept, a failed one too ([`runs`]).

use std::sync::Arc;
use std::time::Duration;

use crate::App;
use crate::jobs::cleanup;
use crate::ops::runs;
use crate::protocols::kv;

/// How long after the server starts the first run is.
const FIRST: Duration = Duration::from_secs(3600);

/// How long between two runs.
const EVERY: Duration = Duration::from_secs(86400);

/// Runs [`once`] every day, the first time an hour after start, until
/// aborted.
pub fn spawn(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut every = tokio::time::interval_at(tokio::time::Instant::now() + FIRST, EVERY);
        loop {
            every.tick().await;
            let app = app.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || once(&app)).await {
                tracing::error!("daily run: {e}");
            }
        }
    })
}

/// One daily run, now. Blocking.
pub fn once(app: &App) {
    // Cleanup rules first: what they remove goes with the versions
    // retention lets go.
    cleanup::daily(app);
    kv::sweep(app);
    // Logged and kept, however it went.
    let _ = runs::gc(app, "pkgpod", pkgpod_engine::GRACE, false);
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::Entry;
    use serde_json::json;

    use super::*;
    use crate::ops::runs::{Outcome, Task};

    /// A hosted files repository `hello` with `hello.txt` in its version
    /// 2.
    fn hello(app: &App) {
        let n = pkgpod_engine::NewRepo {
            name: "hello".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.engine
            .change(&r, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"hello 1.0.0")?;
                e.put("hello.txt", Entry::blob(sha, size, json!({})))?;
                Ok("hello.txt".into())
            })
            .unwrap();
    }

    /// The daily run keeps the audit check's run and the collection's;
    /// a collection a broken version stops is kept failed, with why,
    /// and when one last went well is kept with it.
    #[test]
    fn runs_daily_keeps_the_check_and_the_collection_failed_or_not() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello(&app);
        app.auth.audit("admin", "settings", "", "hello=1");
        once(&app);
        let audit = runs::last(&app.db, Task::Audit).unwrap().unwrap();
        assert_eq!(audit.outcome, Outcome::Ok, "{audit:?}");
        assert!(audit.counts["rows"] > 0, "{audit:?}");
        let gc = runs::last(&app.db, Task::Gc).unwrap().unwrap();
        assert_eq!((gc.outcome, gc.actor.as_str()), (Outcome::Ok, "pkgpod"));
        for k in ["versions", "objects", "blobs", "bytes"] {
            assert!(gc.counts.contains_key(k), "{gc:?}");
        }
        assert_eq!(gc.ok_time, Some(gc.time));
        // Its tree objects gone, from the database and from memory.
        let ids: Vec<pkgpod_base::Digest> = app
            .db
            .read(|c| {
                let mut st = c.prepare("SELECT id FROM objects")?;
                st.query_map([], |r| r.get(0))?.collect()
            })
            .unwrap();
        app.db
            .write(|tx| tx.execute("DELETE FROM objects", []))
            .unwrap();
        app.engine.objects().forget(&ids);
        once(&app);
        let failed = runs::last(&app.db, Task::Gc).unwrap().unwrap();
        assert_eq!(failed.outcome, Outcome::Failed, "{failed:?}");
        assert!(!failed.detail.is_empty() && failed.counts.is_empty());
        assert_eq!(failed.ok_time, gc.ok_time);
        assert_eq!(failed.failed_time, Some(failed.time));
    }
}
