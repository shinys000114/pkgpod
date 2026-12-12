// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's uploads held for review (`/api/v1/repos/{repo}/held`),
//! its admins': what each brings, who uploaded it, what its checks said
//! and found, its files; released (published as uploaded, its checks
//! not run again; who may replace or publish what read as its
//! uploader's; one written through a group guarded by it again) or
//! rejected, with a reason or none. A held change not released goes
//! when it expires (`held_days`). Each is audited in the transaction
//! that ends it ([`end_record`]), and told to webhooks (`released`,
//! `rejected`).

use axum::Json;
use axum::extract::{Path, Request, State};
use pkgpod_engine::held::Held;
use pkgpod_engine::tree::Entry;
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking, outcome_json};
use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

/// Held change `id` of repository `repo`, which `c` administers: not
/// found where it is another repository's.
fn held_of(app: &App, c: &Caller, repo: &str, id: i64) -> Result<(pkgpod_engine::RepoInfo, Held)> {
    let r = app.repo_for(c, repo, Role::Admin)?;
    let h = match app.engine.held_one(id) {
        Ok(h) if h.repo == r.id => h,
        Ok(_) | Err(pkgpod_engine::Error::NotFound(_)) => {
            return Err(Error::NotFound(format!("no held change {id} in {repo}")));
        }
        Err(e) => return Err(e.into()),
    };
    Ok((r, h))
}

/// Writes the audit row of how held change `h` of repository `repo`
/// (its id and name) ended, `action` by `actor`, in `tx`: the
/// transaction that deletes the change's row
/// ([`pkgpod_engine::held::End`]), so none ends unrecorded and none is
/// recorded that did not end. What formats keep of it goes with it
/// ([`crate::protocols::kv::held_ended`]); not released, what it alone
/// brought to an OCI registry is served no more
/// ([`crate::protocols::oci::held_ended`]).
pub(crate) fn end_record(
    app: &App,
    tx: &Transaction,
    (actor, action): (&str, &str),
    (repo, name): (i64, &str),
    h: &Held,
    detail: &str,
) -> pkgpod_engine::Result<()> {
    let now = pkgpod_base::now();
    let released = action == "held release";
    crate::auth::audit::append(tx, now, actor, action, "repo", name, Some(repo), detail)?;
    crate::protocols::kv::held_ended(tx, repo, h, released, now)?;
    if !released {
        crate::protocols::oci::held_ended(app, tx, repo, h)?;
    }
    Ok(())
}

/// What a held change's checks found, each with the hook that did.
fn findings(verdicts: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for r in verdicts["results"].as_array().into_iter().flatten() {
        for f in r["findings"].as_array().into_iter().flatten() {
            let mut f = f.clone();
            if let Some(o) = f.as_object_mut() {
                o.insert("hook".into(), r["hook"].clone());
            }
            out.push(f);
        }
    }
    out
}

/// A held change as the API shows it.
pub(crate) fn held_json(h: &Held) -> Value {
    let files: Vec<Value> = h
        .changes
        .iter()
        .map(|c| match &c.new {
            Some(Entry::Blob { sha256, size, .. }) => {
                json!({"path": c.path, "sha256": sha256.hex(), "size": size})
            }
            Some(Entry::Ref { target, .. }) => json!({"path": c.path, "link": target}),
            Some(_) => json!({"path": c.path}),
            None => json!({"path": c.path, "removed": true}),
        })
        .collect();
    json!({
        "id": h.id,
        "summary": h.summary,
        "items": h.items.iter().map(|(n, v)| json!({"name": n, "version": v})).collect::<Vec<_>>(),
        "actor": h.actor,
        "origin": h.origin,
        "via": h.via(),
        "base": h.base,
        "verdict": h.verdicts["verdict"],
        "message": h.verdicts["message"],
        "verdicts": h.verdicts["results"],
        "findings": findings(&h.verdicts),
        "files": files,
        "created": h.created,
        "expires": h.expires,
    })
}

/// The repository's held changes, oldest first (repository admin).
pub(crate) async fn held_list(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let all = app.engine.held_changes(r.id)?;
        Ok(Json(json!(all.iter().map(held_json).collect::<Vec<_>>())))
    })
    .await
}

/// One held change (repository admin).
pub(crate) async fn held_get(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let (_, h) = held_of(app, &c, &repo, id)?;
        Ok(Json(held_json(&h)))
    })
    .await
}

/// A file a held change puts, at its path (slashes as %2F), as a
/// download (repository admin).
pub(crate) async fn held_file(
    State(app): St,
    Who(c): Who,
    Path((repo, id, path)): Path<(String, i64, String)>,
    req: Request,
) -> Result<axum::response::Response> {
    let p = path.clone();
    let (sha, file) = blocking(&app, move |app| {
        let (r, h) = held_of(app, &c, &repo, id)?;
        let p = p.trim_start_matches('/');
        let found = h.changes.iter().find_map(|c| match &c.new {
            Some(Entry::Blob { sha256, .. }) if c.path == p => Some(*sha256),
            _ => None,
        });
        let sha = found
            .ok_or_else(|| Error::NotFound(format!("held change {id} puts no file at {p}")))?;
        Ok((sha, r.store().path(&sha)))
    })
    .await?;
    let name = path.rsplit('/').next().unwrap_or("file").to_string();
    let resp = crate::serving::serve_stored(
        &file,
        &sha,
        &path,
        pkgpod_proto::cache::Class::Personal,
        req,
    )
    .await;
    Ok(super::hooks::download(resp, &name))
}

/// Publishes a held change as it was uploaded, its checks not run
/// again (repository admin): 409, naming the paths, where they changed
/// since, or where the repository's settings refuse it as its
/// uploader's ([`Held::admin`]: whether they administered it as they
/// uploaded). One written through a group is refused where the
/// group's guard refuses it now, as it would the write
/// ([`Held::via`]).
pub(crate) async fn held_release(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let (r, h) = held_of(app, &c, &repo, id)?;
        let f = app.engine.format(&r.format)?.clone();
        let reads = super::deps_reads(app, &c, &r.name);
        let by = pkgpod_engine::Actor::reading(c.name(), &reads);
        let pointer = pkgpod_engine::held::pointers(&*f, &h.changes);
        let group = match h.via() {
            Some(g) => match app.engine.repo(g) {
                Ok(g) => Some(g),
                Err(pkgpod_engine::Error::NotFound(_)) => {
                    return Err(Error::Conflict(format!(
                        "held change {id} came through group {g}, which is gone: reject it, and publish it again"
                    )));
                }
                Err(e) => return Err(e.into()),
            },
            None => None,
        };
        let lets = |g: &pkgpod_engine::RepoInfo, key: &str| {
            crate::protocols::write::lets(app, g, key)
        };
        let via = group.as_ref().map(|g| pkgpod_engine::Via {
            group: g,
            lets: &lets,
        });
        let end = |tx: &Transaction, h: &Held| {
            let detail = format!("held change {id} of {}: {}", h.actor, h.summary);
            let by = (c.name(), "held release");
            end_record(app, tx, by, (r.id, &r.name), h, &detail)
        };
        let out = app.engine.release(id, by, pointer, via.as_ref(), &end)?;
        let version = out.version.as_ref().map(|v| v.seq);
        let told = json!({"id": id, "version": version, "actor": c.name()});
        crate::ops::webhooks::emit_or_log(app, "released", &r.name, told);
        Ok(Json(outcome_json(&out)))
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct RejectReq {
    /// Why, kept in the audit log and told to webhooks.
    #[serde(default)]
    pub(crate) reason: String,
}

/// Rejects a held change, with a reason or none (an empty body, of any
/// type): it goes, never published (repository admin). Lane d (P10b):
/// asked first, what it brings named ([`crate::destroy`]).
pub(crate) async fn held_reject(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
    axum::extract::Query(q): axum::extract::Query<crate::destroy::ConfirmQ>,
    body: axum::body::Bytes,
) -> Result<Json<Value>> {
    if !body.trim_ascii().is_empty() {
        serde_json::from_slice::<RejectReq>(&body)
            .map_err(|e| Error::Invalid(format!("not a rejection {{\"reason\": ...}}: {e}")))?;
    }
    let (c2, repo2, body2) = (c.clone(), repo.clone(), body.clone());
    blocking(&app, move |app| {
        let (_, h) = held_of(app, &c2, &repo2, id)?;
        let at = format!("/api/v1/repos/{repo2}/held/{id}/reject");
        let call = crate::destroy::call("POST", &at, &json!(String::from_utf8_lossy(&body2)));
        let right = || crate::destroy::may_repo(app, &c2, &repo2);
        crate::destroy::confirmed_if(app, &c2, &call, q.id(), || {
            let mut names: Vec<String> = h.items.iter().map(|(n, v)| format!("{n} {v}")).collect();
            if names.is_empty() {
                names = h.changes.iter().map(|x| x.path.clone()).collect();
            }
            let said = format!(
                "Rejecting held change {id} of {} ({}) deletes what it brings: it is never published.",
                h.actor, h.summary
            );
            Ok(Some((said, json!({"held": 1, "names": names}))))
        }, right)
    })
    .await?;
    held_reject_confirmed(State(app), Who(c), Path((repo, id)), body).await
}

/// [`held_reject`], confirmed (or by the server itself).
pub(crate) async fn held_reject_confirmed(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
    body: axum::body::Bytes,
) -> Result<Json<Value>> {
    let reason = if body.trim_ascii().is_empty() {
        String::new()
    } else {
        let req: RejectReq = serde_json::from_slice(&body)
            .map_err(|e| Error::Invalid(format!("not a rejection {{\"reason\": ...}}: {e}")))?;
        req.reason
    };
    blocking(&app, move |app| {
        let (r, _) = held_of(app, &c, &repo, id)?;
        let reason = reason.trim();
        let end = |tx: &Transaction, h: &Held| {
            let mut detail = format!("held change {id} of {}: {}", h.actor, h.summary);
            if !reason.is_empty() {
                detail.push_str(&format!(" (because: {reason})"));
            }
            let by = (c.name(), "held reject");
            end_record(app, tx, by, (r.id, &r.name), h, &detail)
        };
        let h = app.engine.reject(id, c.name(), &end)?;
        let told = json!({"id": id, "summary": h.summary, "reason": reason, "actor": c.name()});
        crate::ops::webhooks::emit_or_log(app, "rejected", &r.name, told);
        Ok(Json(
            json!({"rejected": id, "summary": h.summary, "reason": reason}),
        ))
    })
    .await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::{Caller, User};
    use crate::serving::proxy::tests::app;

    /// A server admin.
    pub(crate) fn admin() -> Caller {
        Caller {
            user: Some(User {
                id: 1,
                name: "admin".into(),
                admin: true,
                disabled: false,
                created: 0,
            }),
            scope: None,
        }
    }

    /// A webhook of every repository that takes `events`.
    pub(crate) fn told_of(app: &App, events: &[&str]) {
        let h = json!({"name": "all", "url": "http://127.0.0.1:9/hook", "events": events});
        crate::ops::webhooks::put_hook(app, serde_json::from_value(h).unwrap()).unwrap();
    }

    /// What was queued for webhooks, oldest first.
    pub(crate) fn queued(app: &App) -> Vec<Value> {
        app.db
            .read(|c| {
                let mut st = c.prepare("SELECT payload FROM webhook_deliveries ORDER BY id")?;
                st.query_map([], |r| {
                    let p: String = r.get(0)?;
                    Ok(serde_json::from_str(&p).unwrap())
                })?
                .collect::<rusqlite::Result<Vec<Value>>>()
            })
            .unwrap()
    }

    /// Repository acme of files, whose uploads hook q holds for review.
    fn holding(app: &App) -> pkgpod_engine::RepoInfo {
        let say = r#"echo '{"result":"quarantine","message":"q looked"}'"#;
        let argv = json!(["/bin/sh", "-c", say]).to_string();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO hooks (name, kind, argv, timeout_secs, created)
                     VALUES ('q', 'command', ?1, 30, 0)",
                    [argv],
                )
            })
            .unwrap();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: json!({"hooks_before": ["q"]}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap()
    }

    /// Uploads `path` to `r` (as [`holding`] made it): the id of the
    /// change held.
    fn held_upload(app: &App, r: &pkgpod_engine::RepoInfo, path: &str) -> i64 {
        let (sha256, size) = r.store().put_bytes(path.as_bytes()).unwrap();
        let up = pkgpod_engine::Upload {
            sha256,
            size,
            filename: None,
        };
        let out = app.engine.upload(r, &up, &json!({ "path": path }), "dev");
        out.unwrap().held.expect("held")
    }

    /// A change held for review is told to webhooks (`held`, why), and
    /// so is its release (`released`, the version it made) or its
    /// rejection (`rejected`, the reason given, none with no body).
    #[tokio::test]
    async fn held_changes_are_told_to_webhooks() {
        let (_d, app) = app();
        let r = holding(&app);
        told_of(&app, &["held", "released", "rejected"]);
        let up = |path: &str| held_upload(&app, &r, path);
        let ids = [up("a.txt"), up("b.txt"), up("c.txt")];
        let at = |id: i64| Path(("acme".to_string(), id));
        let out = held_release(State(app.clone()), Who(admin()), at(ids[0]))
            .await
            .unwrap();
        assert!(out.0["version"].is_i64(), "{}", out.0);
        let why = axum::body::Bytes::from_static(br#"{"reason": " looked bad "}"#);
        let said = held_reject_confirmed(State(app.clone()), Who(admin()), at(ids[1]), why)
            .await
            .unwrap();
        assert_eq!(said.0["reason"], "looked bad");
        let bad = axum::body::Bytes::from_static(b"looked bad");
        let e = held_reject_confirmed(State(app.clone()), Who(admin()), at(ids[2]), bad).await;
        assert!(matches!(e, Err(Error::Invalid(_))));
        let none = axum::body::Bytes::from_static(b" ");
        let said = held_reject_confirmed(State(app.clone()), Who(admin()), at(ids[2]), none)
            .await
            .unwrap();
        assert_eq!(said.0["reason"], "");
        let q = queued(&app);
        let events: Vec<&str> = q.iter().map(|p| p["event"].as_str().unwrap()).collect();
        assert_eq!(
            events,
            ["held", "held", "held", "released", "rejected", "rejected"]
        );
        assert_eq!(
            (&q[0]["id"], &q[0]["actor"]),
            (&json!(ids[0]), &json!("dev"))
        );
        assert!(
            q[0]["reason"].as_str().unwrap().contains("q looked"),
            "{}",
            q[0]
        );
        assert!(!q[0]["summary"].as_str().unwrap().is_empty(), "{}", q[0]);
        let r = app.engine.repo("acme").unwrap();
        let made = app.engine.current(&r).unwrap().unwrap().seq;
        assert_eq!(
            (&q[3]["id"], &q[3]["version"]),
            (&json!(ids[0]), &json!(made))
        );
        assert_eq!(q[3]["actor"], "admin");
        assert_eq!(out.0["version"], made);
        assert_eq!(
            (&q[4]["id"], &q[4]["reason"]),
            (&json!(ids[1]), &json!("looked bad"))
        );
        assert_eq!((&q[5]["id"], &q[5]["reason"]), (&json!(ids[2]), &json!("")));
    }

    /// Lane d (P10b): a rejection is asked first, what goes named; the id
    /// it answers does it once, for that caller and that call alone.
    #[tokio::test]
    async fn a_rejection_is_asked_first_and_its_id_serves_once() {
        let (_d, app) = app();
        let r = holding(&app);
        let ids = [
            held_upload(&app, &r, "a.txt"),
            held_upload(&app, &r, "b.txt"),
        ];
        let at = |id: i64| Path(("acme".to_string(), id));
        let q = |id: Option<&str>| {
            axum::extract::Query(crate::destroy::ConfirmQ {
                confirm: id.map(String::from),
            })
        };
        let why = || axum::body::Bytes::from_static(br#"{"reason": "no"}"#);
        let reject = |id: i64, c: Option<String>, body: axum::body::Bytes| {
            held_reject(
                State(app.clone()),
                Who(admin()),
                at(id),
                q(c.as_deref()),
                body,
            )
        };
        let asked = |e: Result<Json<Value>>| match e {
            Err(Error::ConfirmRequired { loss, confirm, .. }) => (*loss, confirm),
            other => panic!("{:?}", other.map(|j| j.0)),
        };
        let (loss, id) = asked(reject(ids[0], None, why()).await);
        assert_eq!(loss["held"], 1, "{loss}");
        assert!(loss["names"].to_string().contains("a.txt"), "{loss}");
        // Another call (another reason, another change) is not this id's.
        asked(reject(ids[0], Some(id.clone()), axum::body::Bytes::new()).await);
        let (_, id) = asked(reject(ids[0], None, why()).await);
        asked(reject(ids[1], Some(id.clone()), why()).await);
        let (_, id) = asked(reject(ids[0], None, why()).await);
        // Nor another caller's.
        let mut other = admin();
        other.user.as_mut().unwrap().name = "other".into();
        let e = held_reject(
            State(app.clone()),
            Who(other),
            at(ids[0]),
            q(Some(&id)),
            why(),
        )
        .await;
        asked(e);
        let done = reject(ids[0], Some(id.clone()), why()).await.unwrap();
        assert_eq!(done.0["reason"], "no");
        assert!(app.engine.held_one(ids[0]).is_err(), "rejected");
        // Used: not again.
        let e = reject(ids[1], Some(id), why()).await;
        assert!(matches!(e, Err(Error::ConfirmRequired { .. })));
        assert!(app.engine.held_one(ids[1]).is_ok(), "kept");
    }

    /// What a format keeps of a held change ([`pkgpod_proto::host::held_key`])
    /// goes with its end: at once where it is released; rejected or past
    /// its time, after audit_days, or, where audit rows are kept for
    /// good, after as many days as it was held for.
    #[tokio::test]
    async fn what_formats_keep_of_held_changes_goes_with_their_end() {
        use pkgpod_proto::host::{Host, held_key};
        use rusqlite::OptionalExtension;
        let (_d, app) = app();
        let r = holding(&app);
        let ids = ["a.txt", "b.txt", "c.txt", "d.txt"].map(|p| held_upload(&app, &r, p));
        for id in ids {
            app.kv(&r).put(&held_key(id), b"task", None).unwrap();
        }
        app.kv(&r).put("other", b"kept", None).unwrap();
        // When the row of held change `id` expires, if it is there.
        let expires = |id: i64| -> Option<Option<i64>> {
            app.db
                .read(|c| {
                    c.query_row(
                        "SELECT expires FROM format_state WHERE repo = ?1 AND key = ?2",
                        rusqlite::params![r.id, held_key(id)],
                        |x| x.get(0),
                    )
                    .optional()
                })
                .unwrap()
        };
        let at = |id: i64| Path(("acme".to_string(), id));
        let none = || axum::body::Bytes::from_static(b"");
        // Within a few seconds of `secs` from now.
        let about = |t: Option<Option<i64>>, secs: i64| {
            let t = t.flatten().expect("an expiry");
            let want = pkgpod_base::now() + secs;
            assert!((want - 5..=want).contains(&t), "{t}, not about {want}");
        };

        let out = held_release(State(app.clone()), Who(admin()), at(ids[0])).await;
        assert!(out.unwrap().0["version"].is_i64());
        assert_eq!(expires(ids[0]), None);
        let said =
            held_reject_confirmed(State(app.clone()), Who(admin()), at(ids[1]), none()).await;
        assert_eq!(said.unwrap().0["rejected"], ids[1]);
        about(expires(ids[1]), 14 * 86_400);
        crate::auth::keys::set_setting(&app.db, "audit_days", Some("3")).unwrap();
        let said =
            held_reject_confirmed(State(app.clone()), Who(admin()), at(ids[2]), none()).await;
        assert_eq!(said.unwrap().0["rejected"], ids[2]);
        about(expires(ids[2]), 3 * 86_400);
        let gone = crate::ops::held_expiry::expire(&app, pkgpod_base::now() + 15 * 86_400);
        assert_eq!(gone.unwrap().len(), 1);
        about(expires(ids[3]), 3 * 86_400);
        // The rest is the format's.
        assert_eq!(app.kv(&r).get("other"), Some(b"kept".to_vec()));
        assert_eq!(app.kv(&r).get(&held_key(ids[1])), Some(b"task".to_vec()));
    }
}
