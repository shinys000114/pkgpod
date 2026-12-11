// SPDX-License-Identifier: AGPL-3.0-only

//! Hooks after publish: the hooks a hosted repository names in its
//! `hooks_after` setting (the server's, of table hooks) are told of each
//! new version of it, as webhooks are ([`crate::ops::webhooks`]): the
//! watch finds the version, queues a delivery for each hook made by
//! then (`server_hook`, beside the webhooks' in `webhook_deliveries`),
//! and a failed one is tried again as a webhook's is, listed as its are
//! ([`deliveries`]) and sent again at once by a server admin as one is
//! ([`retry`]). A command hook is given the `version` event's
//! JSON on its standard input, an HTTP hook is posted it, signed
//! ([`run::after_command`], [`run::after_http`]). What was queued for
//! an HTTP hook whose URL changed since fails, not sent where it goes
//! now ([`super::defs::NOT_SENT`]), as a webhook's does.
//!
//! What a hook notes is kept with the version's checks, under `hooks`
//! by its name ([`pkgpod_engine::Engine::set_hook_notes`]): shown where
//! checks are (the API's versions). A version retention took meanwhile
//! keeps nothing, and its delivery counts as sent.
//!
//! Hooks run beside the watch's round, not in it (a command may take
//! minutes): [`AT_ONCE`] at most, a delivery running never taken again
//! meanwhile.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkgpod_engine::RepoInfo;
use rusqlite::{OptionalExtension, params};
use serde_json::Value;

use super::run;
use crate::{App, Error, Result};

/// The setting that names them.
pub const SETTING: &str = "hooks_after";

/// How many deliveries to hooks run at once.
pub const AT_ONCE: usize = 4;

/// The deliveries to hooks running now, by id.
pub type Running = Arc<Mutex<HashSet<i64>>>;

/// The hooks repository `r` tells of its versions, by name.
pub fn named(r: &RepoInfo) -> Vec<String> {
    r.setting_list(SETTING)
}

/// The server's hooks by name: each one's id and when it was made.
fn hook_ids(app: &App) -> Result<HashMap<String, (i64, i64)>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached("SELECT name, id, created FROM hooks")?;
        st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
            .collect::<rusqlite::Result<HashMap<_, _>>>()
    })?)
}

/// Refuses a change of settings `settings` whose `hooks_after` names a
/// hook the server does not have.
pub fn check_names(app: &App, settings: &Value) -> Result<()> {
    let names: Vec<String> = match settings.get(SETTING) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        Some(Value::String(s)) => pkgpod_engine::settings::list_items(s)
            .into_iter()
            .map(String::from)
            .collect(),
        _ => return Ok(()),
    };
    if names.is_empty() {
        return Ok(());
    }
    let have = hook_ids(app)?;
    match names.iter().find(|n| !have.contains_key(*n)) {
        Some(n) => Err(Error::field(
            SETTING,
            format!("no hook {n:?}: pkgpod hooks list names those there are"),
        )),
        None => Ok(()),
    }
}

/// A new version as the watch found it: of repository `repo` (its id),
/// version `id`, at `time`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NewVersion {
    pub repo: i64,
    pub id: i64,
    pub time: i64,
}

/// The hooks each of `versions` goes to (by id), in their order: those
/// its repository names in `hooks_after` now, made by the time the
/// version was. A repository gone, or made again under its name since,
/// tells none.
pub(crate) fn targets(app: &App, versions: &[(&str, NewVersion)]) -> Result<Vec<Vec<i64>>> {
    if versions.is_empty() {
        return Ok(Vec::new());
    }
    let mut named_by: HashMap<&str, Option<(i64, Vec<String>)>> = HashMap::new();
    let mut hooks: Option<HashMap<String, (i64, i64)>> = None;
    let mut out = Vec::with_capacity(versions.len());
    for (repo, v) in versions {
        let names = match named_by.get(repo) {
            Some(n) => n.clone(),
            None => {
                let n = match app.engine.repo(repo) {
                    Ok(r) => Some((r.id, named(&r))),
                    Err(pkgpod_engine::Error::NotFound(_)) => None,
                    Err(e) => return Err(e.into()),
                };
                named_by.insert(repo, n.clone());
                n
            }
        };
        let names = match names {
            Some((id, names)) if id == v.repo && !names.is_empty() => names,
            _ => {
                out.push(Vec::new());
                continue;
            }
        };
        if hooks.is_none() {
            hooks = Some(hook_ids(app)?);
        }
        let have = hooks.as_ref().expect("read");
        let mut once = HashSet::new();
        let to: Vec<i64> = names
            .iter()
            .filter_map(|n| have.get(n))
            .filter(|(_, created)| *created <= v.time)
            .map(|(id, _)| *id)
            .filter(|id| once.insert(*id))
            .collect();
        out.push(to);
    }
    Ok(out)
}

/// Queues a delivery of `event` (payload `payload`) to hook `hook`, of
/// version `version`, in a write.
pub(crate) fn queue_in(
    tx: &rusqlite::Transaction,
    hook: i64,
    version: i64,
    event: &str,
    payload: &Value,
) -> rusqlite::Result<i64> {
    tx.execute(
        "INSERT INTO webhook_deliveries (server_hook, version, event, payload, state, attempts,
                                         created, next_try)
         VALUES (?1, ?2, ?3, ?4, 'pending', 0, ?5, ?5)",
        params![
            hook,
            version,
            event,
            payload.to_string(),
            pkgpod_base::now()
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// Hook `name`'s recent deliveries after publishing, newest first, at
/// most `limit`: as a webhook's are listed
/// ([`crate::ops::webhooks::deliveries`]), what each was sent, its
/// state, tries, the last one's status and error (which names no URL)
/// and times. None of a hook no repository told of a version.
pub fn deliveries(app: &App, name: &str, limit: usize) -> Result<Vec<Value>> {
    let id = hook_id(app, name)?;
    crate::ops::webhooks::delivery_rows(app, crate::ops::webhooks::To::ServerHook(id), limit)
}

/// Delivery `delivery` of hook `name` again, at once, whatever its
/// state, as a webhook's is ([`crate::ops::webhooks::retry`]): a
/// command run again, an HTTP hook posted where its URL is now. One of
/// another hook's, a webhook's or none is not found.
pub fn retry(app: &App, name: &str, delivery: i64) -> Result<()> {
    let id = hook_id(app, name)?;
    crate::ops::webhooks::retry_of(
        app,
        crate::ops::webhooks::To::ServerHook(id),
        name,
        delivery,
    )
}

/// Hook `name`'s id.
fn hook_id(app: &App, name: &str) -> Result<i64> {
    let id: Option<i64> = app.db.read(|c| {
        c.query_row("SELECT id FROM hooks WHERE name = ?1", [name], |r| r.get(0))
            .optional()
    })?;
    id.ok_or_else(|| Error::NotFound(format!("no hook {name}")))
}

/// How a hook is run, as its row says.
#[derive(Clone)]
enum How {
    Command(Vec<String>),
    Http { url: String, secret: String },
}

/// A delivery due to a hook.
struct Due {
    id: i64,
    version: Option<i64>,
    event: String,
    payload: String,
    attempts: i64,
    hook: String,
    how: How,
    timeout: Duration,
}

/// The deliveries to hooks due now, the oldest first, at most `limit`,
/// none of those running.
fn due(app: &App, running: &HashSet<i64>, limit: usize) -> Result<Vec<Due>> {
    let rows: Vec<Due> = app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT d.id, d.version, d.event, d.payload, d.attempts, k.name, k.kind, k.argv,
                    k.url, k.secret, k.timeout_secs
             FROM webhook_deliveries d JOIN hooks k ON k.id = d.server_hook
             WHERE d.state = 'pending' AND d.next_try <= ?1 ORDER BY d.id LIMIT ?2",
        )?;
        st.query_map(
            params![pkgpod_base::now(), (limit + running.len()) as i64],
            |r| {
                let kind: String = r.get(6)?;
                let argv: Option<String> = r.get(7)?;
                let how = match kind.as_str() {
                    "command" => How::Command(
                        argv.and_then(|a| serde_json::from_str(&a).ok())
                            .unwrap_or_default(),
                    ),
                    _ => How::Http {
                        url: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                        secret: r.get(9)?,
                    },
                };
                Ok(Due {
                    id: r.get(0)?,
                    version: r.get(1)?,
                    event: r.get(2)?,
                    payload: r.get(3)?,
                    attempts: r.get(4)?,
                    hook: r.get(5)?,
                    how,
                    timeout: Duration::from_secs(r.get::<_, i64>(10)?.max(1) as u64),
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    Ok(rows
        .into_iter()
        .filter(|d| !running.contains(&d.id))
        .take(limit)
        .collect())
}

/// Tells hook `d` of its event: its status (an HTTP hook's) and what it
/// said.
async fn tell(app: &Arc<App>, d: &Due) -> (Option<u16>, run::Told) {
    match &d.how {
        How::Command(argv) => {
            let (argv, timeout) = (argv.clone(), d.timeout);
            let payload: Value = serde_json::from_str(&d.payload).unwrap_or(Value::Null);
            let ran =
                tokio::task::spawn_blocking(move || run::after_command(&argv, timeout, &payload))
                    .await;
            match ran {
                Ok(told) => (None, told),
                Err(e) => (None, Err(format!("it stopped: {e}"))),
            }
        }
        How::Http { url, secret } => {
            let egress = app.egress();
            let body = d.payload.clone();
            run::after_http(url, secret, d.timeout, (&d.event, d.id), body, &egress).await
        }
    }
}

/// Writes what delivery `d` came to: sent (its notes kept with its
/// version first), or tried again later, or failed for good.
fn record(app: &App, d: &Due, status: Option<u16>, told: &run::Told) -> Result<()> {
    let now = pkgpod_base::now();
    let tries = d.attempts + 1;
    let status = status.map(i64::from);
    // Its notes kept, or it is no answer yet.
    let kept = match (told, d.version) {
        (Ok(notes), Some(v)) => match app.engine.set_hook_notes(v, &d.hook, notes) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("its notes were not kept: {e}")),
        },
        (Ok(_), None) => Ok(()),
        (Err(why), _) => Err(why.clone()),
    };
    let (state, error, next) = match kept {
        Ok(()) => ("ok", String::new(), None),
        Err(why) => match crate::ops::webhooks::RETRY.get(d.attempts as usize) {
            Some(after) => ("pending", why, Some(now + after)),
            None => ("failed", why, None),
        },
    };
    // One that failed meanwhile (its hook's URL changed) is not tried
    // again: what it came to is written, but not as one to try again.
    app.db.write(|tx| {
        tx.execute(
            "UPDATE webhook_deliveries SET state = ?1, attempts = ?2, status = ?3, error = ?4,
               next_try = ?5, done = CASE WHEN ?1 = 'pending' THEN NULL ELSE ?6 END
             WHERE id = ?7 AND (state = 'pending' OR ?1 != 'pending')",
            params![state, tries, status, error, next, now, d.id],
        )
    })?;
    Ok(())
}

/// Starts the deliveries to hooks that are due, as many as may run
/// beside those running ([`AT_ONCE`]): each runs on its own, and is
/// written as it ends. How many it started.
pub async fn deliver(app: &Arc<App>, running: &Running) -> Result<usize> {
    let busy = running.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let free = AT_ONCE.saturating_sub(busy.len());
    if free == 0 {
        return Ok(0);
    }
    let due = crate::api::blocking(app, move |app| due(app, &busy, free)).await?;
    let n = due.len();
    for d in due {
        running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(d.id);
        let (app, running) = (app.clone(), running.clone());
        tokio::spawn(async move {
            let (status, told) = tell(&app, &d).await;
            let id = d.id;
            let app2 = app.clone();
            let wrote = tokio::task::spawn_blocking(move || record(&app2, &d, status, &told)).await;
            match wrote {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!("hook delivery {id}: {e}"),
                Err(e) => tracing::warn!("hook delivery {id}: {e}"),
            }
            running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        });
    }
    Ok(n)
}
