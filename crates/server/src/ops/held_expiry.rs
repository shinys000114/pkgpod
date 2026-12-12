// SPDX-License-Identifier: AGPL-3.0-only

//! Held changes past their time: each hour (the first round as the
//! server starts) those whose `expires` has come are rejected as a
//! repository admin's rejection would ([`pkgpod_engine::Engine::expire_held`]),
//! each with an audit row on its repository by `pkgpod`
//! (`held expire`: "held change N expired after D days") and a
//! `rejected` event to webhooks, its reason the same.

use std::sync::Arc;
use std::time::Duration;

use pkgpod_engine::Held;
use rusqlite::OptionalExtension;
use serde_json::json;

use crate::App;
use crate::ops::webhooks;

/// How long between two rounds.
const EVERY: Duration = Duration::from_secs(3600);

/// Who an expiry is by.
const ACTOR: &str = "pkgpod";

/// Runs [`expire`] every hour, the first time at once, until aborted.
pub fn spawn(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            let app = app.clone();
            let ran = tokio::task::spawn_blocking(move || expire(&app, pkgpod_base::now())).await;
            match ran {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!("held changes past their time: {e}"),
                Err(e) => tracing::warn!("held changes past their time: {e}"),
            }
        }
    })
}

/// Why held change `h` went: how many days it was held for (its time,
/// to the nearest day; at least one).
pub fn reason(h: &Held) -> String {
    let held = h.expires.unwrap_or(h.created) - h.created;
    let days = ((held + 43_200) / 86_400).max(1);
    let s = if days == 1 { "" } else { "s" };
    format!("expired after {days} day{s}")
}

/// Rejects the held changes whose time has come at `now`, each told in
/// the audit log (in the transaction that ends it) and to webhooks:
/// those it rejected.
pub fn expire(app: &App, now: i64) -> crate::Result<Vec<Held>> {
    let end = |tx: &rusqlite::Transaction, h: &Held| {
        let name: Option<String> = tx
            .query_row("SELECT name FROM repos WHERE id = ?1", [h.repo], |r| {
                r.get(0)
            })
            .optional()?;
        let detail = format!("held change {} {}", h.id, reason(h));
        let name = name.unwrap_or_default();
        let by = (ACTOR, "held expire");
        crate::api::held::end_record(app, tx, by, (h.repo, &name), h, &detail)
    };
    let gone = app.engine.expire_held(now, &end)?;
    for h in &gone {
        let why = reason(h);
        let name: Option<String> = app
            .db
            .read(|c| {
                c.query_row("SELECT name FROM repos WHERE id = ?1", [h.repo], |r| {
                    r.get(0)
                })
                .optional()
            })
            .unwrap_or_default();
        let name = name.unwrap_or_default();
        let detail = format!("held change {} {why}", h.id);
        if !name.is_empty() {
            let told = json!({"id": h.id, "summary": h.summary, "reason": why, "actor": ACTOR});
            webhooks::emit_or_log(app, "rejected", &name, told);
        }
        tracing::info!("{name}: {detail}");
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::{Entry, Origin};
    use rusqlite::params;
    use serde_json::{Value, json};

    use super::*;

    /// A held change of hosted repository `repo` made `days` days ago
    /// (to the second) that expires `left` seconds from now (none: it
    /// does not).
    fn held(app: &App, repo: &str, days: i64, left: Option<i64>) -> i64 {
        let r = app.engine.repo(repo).unwrap();
        let (sha, size) = r.store().put_bytes(b"hello 1.0.0").unwrap();
        let change = pkgpod_engine::Change {
            path: "hello.txt".into(),
            old: None,
            new: Some(Entry::blob(sha, size, Value::Null)),
        };
        let now = pkgpod_base::now();
        let expires = left.map(|l| now + l);
        let id = app
            .engine
            .hold(
                r.id,
                None,
                &[change],
                &[],
                "dev",
                &Origin::Upload,
                None,
                &Value::Null,
                "upload hello.txt",
                expires,
            )
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE held SET created = ?1 WHERE id = ?2",
                    params![now - days * 86_400, id],
                )
            })
            .unwrap();
        id
    }

    /// Someone, by name, an admin of every repository or of none.
    struct Asker(&'static str, bool);

    impl pkgpod_proto::host::Who for Asker {
        fn anonymous(&self) -> bool {
            false
        }
        fn name(&self) -> &str {
            self.0
        }
        fn role(&self, _: &str, _: pkgpod_proto::Visibility) -> Option<pkgpod_proto::Role> {
            self.1.then_some(pkgpod_proto::Role::Admin)
        }
    }

    /// How a held change ended, as a format's protocol is told it
    /// ([`pkgpod_proto::host::Host::held_end`]): rejected, by whom and
    /// why to the repository's admins and its uploader, that alone to
    /// others; past its time; of one held still or released, nothing.
    #[tokio::test]
    async fn how_held_changes_ended_as_protocols_are_told() {
        use axum::body::Bytes;
        use axum::extract::{Path, State};
        use pkgpod_proto::host::Host;

        use crate::api::Who;
        use crate::api::held::tests::admin;
        use crate::api::held::{held_reject_confirmed, held_release};

        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app
            .engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let [why, bare, late, out, kept] = [0, 0, 1, 0, 0].map(|d| held(&app, "acme", d, None));
        let st = || State(app.clone());
        let at = |id: i64| Path(("acme".to_string(), id));
        let reason = Bytes::from_static(br#"{"reason": "holds a key"}"#);
        let said = held_reject_confirmed(st(), Who(admin()), at(why), reason).await;
        assert_eq!(said.unwrap().0["reason"], "holds a key");
        let said = held_reject_confirmed(st(), Who(admin()), at(bare), Bytes::new()).await;
        assert_eq!(said.unwrap().0["reason"], "");
        let out_v = held_release(st(), Who(admin()), at(out)).await.unwrap();
        assert!(out_v.0["version"].is_i64(), "{}", out_v.0);
        app.db
            .write(|tx| tx.execute("UPDATE held SET expires = 1 WHERE id = ?1", [late]))
            .unwrap();
        expire(&app, pkgpod_base::now()).unwrap();
        let end = |id: i64, who: Asker| Host::held_end(&*app, &r, id, &who);
        let rejected = format!("held change {why} was rejected");
        assert_eq!(
            end(why, Asker("dev", false)),
            Some(format!("{rejected} by admin: holds a key"))
        );
        assert_eq!(
            end(why, Asker("ann", true)),
            Some(format!("{rejected} by admin: holds a key"))
        );
        assert_eq!(end(why, Asker("guest", false)), Some(rejected));
        assert_eq!(
            end(bare, Asker("dev", false)),
            Some(format!("held change {bare} was rejected by admin"))
        );
        assert_eq!(
            end(late, Asker("guest", false)),
            Some(format!(
                "held change {late} was rejected: expired after 1 day"
            ))
        );
        assert_eq!(end(out, Asker("dev", false)), None);
        assert_eq!(end(kept, Asker("dev", false)), None);
    }

    /// A round rejects the held changes whose time has come, and no
    /// other: each in the audit log of its repository by pkgpod, with
    /// how many days it was held, and told to webhooks as `rejected`.
    #[test]
    fn held_changes_past_their_time_are_rejected_and_told() {
        let (_d, app) = crate::serving::proxy::tests::app();
        for name in ["acme", "hello"] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: pkgpod_engine::Kind::Hosted,
                storage: None,
                settings: json!({}),
            };
            app.engine
                .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
                .unwrap();
        }
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO webhooks (name, url, kind, secret, events, repos, active, created)
                     VALUES ('w', 'http://127.0.0.1:9/hook', 'json', '', '[\"rejected\"]', '[]', 1, 0)",
                    [],
                )
            })
            .unwrap();
        let a = held(&app, "acme", 7, Some(-5));
        let kept = held(&app, "acme", 1, Some(3600));
        let never = held(&app, "hello", 30, None);
        let b = held(&app, "hello", 1, Some(0));
        let now = pkgpod_base::now();
        let gone: Vec<i64> = expire(&app, now).unwrap().iter().map(|h| h.id).collect();
        assert_eq!(gone, [a, b]);
        assert!(expire(&app, now).unwrap().is_empty());
        let left: Vec<i64> = ["acme", "hello"]
            .iter()
            .flat_map(|n| {
                let id = app.engine.repo(n).unwrap().id;
                app.engine.held_changes(id).unwrap()
            })
            .map(|h| h.id)
            .collect();
        assert_eq!(left, [kept, never]);
        let audit: Vec<(String, String, String, String)> = app
            .db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT actor, action, target, detail FROM audit WHERE action = 'held expire'
                     ORDER BY id",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        let row = |repo: &str, d: String| ("pkgpod".into(), "held expire".into(), repo.into(), d);
        assert_eq!(
            audit,
            [
                row("acme", format!("held change {a} expired after 7 days")),
                row("hello", format!("held change {b} expired after 1 day")),
            ]
        );
        let told: Vec<Value> = app
            .db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT payload FROM webhook_deliveries WHERE event = 'rejected' ORDER BY id",
                )?;
                st.query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .iter()
            .map(|p| serde_json::from_str(p).unwrap())
            .collect();
        assert_eq!(told.len(), 2, "{told:?}");
        assert_eq!(told[0]["repo"], "acme");
        assert_eq!(told[0]["id"], a);
        assert_eq!(told[0]["reason"], "expired after 7 days");
        assert_eq!(told[0]["actor"], "pkgpod");
        assert_eq!(told[1]["repo"], "hello");
        assert_eq!(told[1]["summary"], "upload hello.txt");
    }
}
