// SPDX-License-Identifier: AGPL-3.0-only

//! Hosted repositories' quotas as the server keeps them
//! ([`pkgpod_engine::quota`] counts and refuses): measured in the
//! background after a commit to one with a quota, at most once per
//! repository per [`EVERY`]; a write refused before its body as the
//! last measure and the bytes it says it sends would go past a quota
//! that refuses ([`room`]); a refusal answered 507, code
//! `quota_exceeded`, class permanent, and no disk read again for it
//! ([`Refused`]); each crossing of [`WARN_PERCENT`] and of the quota,
//! up and back under, told once to webhooks (event `quota`), the audit
//! log and the server's log, the level kept in `state`
//! (`quota.<repository id>`).
//!
//! A format's own answer to a refusal at commit (its 507 in fixed words)
//! is made the server's ([`rewrite`]): the request's writer tells what
//! it refused ([`told`]). Lane c (P10e): where a format's client would
//! not show the server's 507 or would ask again for it, it is answered
//! in the format's shape instead ([`answer_at`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::quota::{Level, QuotaWatch, WARN_PERCENT, human, quota_of, refuses};
use pkgpod_engine::usage::Usage;
use pkgpod_engine::{Kind, RepoInfo};
use pkgpod_proto::cache::{self, Class};
use serde_json::{Value, json};

use crate::auth::keys::{get_state, set_state};
use crate::{App, Error, Result};

/// The least time between two measures of a repository in the
/// background, in seconds.
pub const EVERY: i64 = 600;

/// How long a refusal a writer told waits for its answer, in seconds.
const TOLD_FOR: i64 = 60;

/// What the server keeps of quotas.
#[derive(Default)]
pub struct Quotas {
    /// By repository id: its name and when it is to be measured.
    due: Mutex<HashMap<i64, (String, i64)>>,
    /// By repository id: when it was last measured.
    last: Mutex<HashMap<i64, i64>>,
    /// By (repository id, caller): the words of the quota refusal a
    /// format's write met, and when ([`told`]).
    told: Mutex<HashMap<(i64, String), (String, i64)>>,
    /// Refusals answered, by repository name, since the start.
    refusals: Mutex<HashMap<String, u64>>,
}

/// What marks an answer that refused for a quota: no disk is read again
/// for its 507 ([`crate::ops::disk::answered`]).
#[derive(Clone, Copy)]
pub struct Refused;

/// What the engine tells of quotas, to the server.
pub struct Watch(pub Weak<App>);

impl QuotaWatch for Watch {
    fn committed(&self, r: &RepoInfo, used: Option<u64>) {
        let Some(app) = self.0.upgrade() else {
            return;
        };
        if let Some(used) = used {
            if let (Some(quota), false) = (quota_of(r), refuses(r))
                && let Some(w) = pkgpod_engine::quota::warning(r, used, quota)
            {
                tracing::warn!("{w}");
            }
            observe(&app, r, used, true);
        }
        schedule(&app, r);
    }

    fn measured(&self, r: &RepoInfo, u: &Usage) {
        let Some(app) = self.0.upgrade() else {
            return;
        };
        app.quota
            .last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(r.id, pkgpod_base::now());
        observe(&app, r, u.bytes, false);
    }
}

/// The `state` row of repository `id`'s level.
fn state_name(id: i64) -> String {
    format!("quota.{id}")
}

/// Tells a crossing of `r`'s quota by `used` bytes, once: webhooks
/// (event `quota`), the audit log and the server's log, the level kept.
/// What a commit counted (`raised`) only raises the level: a removal is
/// seen by the next measure.
pub fn observe(app: &App, r: &RepoInfo, used: u64, raised: bool) {
    let name = state_name(r.id);
    let Some(quota) = quota_of(r) else {
        if !raised {
            let _ = set_state(&app.db, &name, None);
        }
        return;
    };
    let level = Level::of(used, quota);
    let was = get_state(&app.db, &name)
        .ok()
        .flatten()
        .and_then(|s| Level::parse(&s));
    let rank = |l: Level| l as u8;
    let changed = match was {
        None => level != Level::Under,
        Some(w) if raised => rank(level) > rank(w),
        Some(w) => level != w,
    };
    if !changed {
        return;
    }
    if set_state(&app.db, &name, Some(level.as_str())).is_err() {
        return;
    }
    let said = format!(
        "{} holds {} of its {} quota: {}",
        r.name,
        human(used),
        human(quota),
        match level {
            Level::Under => format!("back under {WARN_PERCENT}%"),
            Level::Warn => format!("{WARN_PERCENT}% or more"),
            Level::Over if refuses(r) => "past it, uploads are refused".to_string(),
            Level::Over => "past it".to_string(),
        }
    );
    tracing::warn!("{said}");
    app.auth.audit("pkgpod", "quota", &r.name, &said);
    crate::ops::webhooks::emit_or_log(
        app,
        "quota",
        &r.name,
        json!({
            "state": level,
            "bytes": used,
            "quota": quota,
            "refuse": refuses(r),
            "summary": said,
        }),
    );
}

/// Has `r` measured in the background: now, unless it was measured in
/// the last [`EVERY`] seconds, then as that time is up.
pub fn schedule(app: &App, r: &RepoInfo) {
    let now = pkgpod_base::now();
    let last = app
        .quota
        .last
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&r.id)
        .copied();
    let at = last.map_or(now, |t| (t + EVERY).max(now));
    let mut due = app.quota.due.lock().unwrap_or_else(|e| e.into_inner());
    due.entry(r.id).or_insert_with(|| (r.name.clone(), at));
}

/// Measures the repositories whose time is up ([`schedule`]), every
/// few seconds, one at a time.
pub fn spawn(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let now = pkgpod_base::now();
            let ready: Vec<(i64, String)> = {
                let mut due = app.quota.due.lock().unwrap_or_else(|e| e.into_inner());
                let ready: Vec<(i64, String)> = due
                    .iter()
                    .filter(|(_, (_, at))| *at <= now)
                    .map(|(id, (name, _))| (*id, name.clone()))
                    .collect();
                for (id, _) in &ready {
                    due.remove(id);
                }
                ready
            };
            for (id, name) in ready {
                let a = app.clone();
                let _ = tokio::task::spawn_blocking(move || measure_bg(&a, id, &name)).await;
            }
        }
    })
}

/// Measures repository `name` (of id `id`) in the background, if it is
/// still that one and has a quota: a failure is logged.
fn measure_bg(app: &App, id: i64, name: &str) {
    let Ok(r) = app.engine.repo(name) else {
        return;
    };
    if r.id != id || quota_of(&r).is_none() {
        return;
    }
    if let Err(e) = app.engine.measure(&r) {
        tracing::warn!("{name}: measuring what it holds failed: {e}");
    }
}

/// The quota settings: server admins set them.
pub const FIELDS: [&str; 2] = ["quota_mib", "quota_refuse"];

/// Refuses settings `sent` for `r` by one who is not a server admin
/// where they change a quota setting ([`FIELDS`]): 403, naming it.
pub fn check_patch(app: &App, r: &RepoInfo, sent: &Value) -> Result<()> {
    if !FIELDS.iter().any(|f| sent.get(*f).is_some()) {
        return Ok(());
    }
    let next = pkgpod_engine::settings::check(
        &app.engine.fields(&r.format, r.kind)?,
        &pkgpod_engine::settings::merge(&r.settings, sent),
    )?;
    let was = pkgpod_engine::settings::check(&app.engine.fields(&r.format, r.kind)?, &r.settings)?;
    for f in FIELDS {
        if sent.get(f).is_some() && next.get(f) != was.get(f) {
            return Err(Error::Forbidden(format!(
                "{f}: a repository's quota is set by server admins"
            )));
        }
    }
    Ok(())
}

/// The warning of a quota of `r` set (from what `r0` had) below what it
/// holds: uploads past it are refused or warned of from now on.
pub fn below_usage(app: &App, r0: &RepoInfo, r: &RepoInfo) -> Option<String> {
    let quota = quota_of(r)?;
    if quota_of(r0) == Some(quota) && refuses(r0) == refuses(r) {
        return None;
    }
    let used = app.engine.quota_used(r).ok().flatten()?;
    (used > quota).then(|| {
        format!(
            "{} holds {}, more than its {} quota: {}",
            r.name,
            human(used),
            human(quota),
            if refuses(r) {
                "new uploads are refused until it holds less"
            } else {
                "new uploads pass with a warning (quota_refuse is off)"
            }
        )
    })
}

/// Lane d (P10b): what changing `r0`'s settings to those of `after`
/// loses (`l`, as the engine reads it) or starts refusing, as
/// [`crate::destroy`] asks it:
/// versions and files' versions kept no more, and a quota that starts
/// refusing (or refuses at less) though the repository holds more.
pub fn patch_loss(
    app: &App,
    r0: &RepoInfo,
    after: &RepoInfo,
    l: pkgpod_engine::loss::Loss,
) -> Result<Option<(String, Value)>> {
    let refused = rollout(app, r0, after);
    if l == pkgpod_engine::loss::Loss::default() && refused.is_none() {
        return Ok(None);
    }
    let mut v = json!(l);
    let mut said = Vec::new();
    if l != pkgpod_engine::loss::Loss::default() {
        said.push(crate::destroy::engine_loss("This change", &l).0);
    }
    if let Some(r) = &refused {
        said.push(format!("{r}."));
        v["quota"] = json!(r);
        if let Some(n) = v["names"].as_array_mut() {
            n.insert(0, json!(r));
        }
    }
    Ok(Some((said.join(" "), v)))
}

/// What a quota of `after` that refuses, where `r0`'s did not or
/// allowed more, refuses at once: every upload that adds bytes, the
/// repository holding more than it.
fn rollout(app: &App, r0: &RepoInfo, after: &RepoInfo) -> Option<String> {
    let quota = quota_of(after).filter(|_| refuses(after))?;
    let before = quota_of(r0).filter(|_| refuses(r0));
    if before.is_some_and(|b| b <= quota) {
        return None;
    }
    let used = app.engine.quota_used(r0).ok().flatten()?;
    (used > quota).then(|| {
        format!(
            "{} holds {}, past a {} quota: every upload that adds bytes is refused until it holds less",
            r0.name,
            human(used),
            human(quota)
        )
    })
}

/// Whether hosted repository `r` has a quota that refuses.
pub fn refuses_any(r: &RepoInfo) -> bool {
    r.kind == Kind::Hosted && refuses(r)
}

/// Refuses a write of `adding` bytes (0: not said) to `r`, before its
/// body is read, where the repository's quota refuses and its last
/// measure (and what was committed since) with them would go past it.
pub fn room(app: &App, r: &RepoInfo, adding: u64) -> Result<()> {
    if !refuses(r) {
        return Ok(());
    }
    app.engine.quota_room(r, adding).map_err(|e| {
        counted(app, &r.name);
        Error::from(e)
    })
}

/// Counts a refusal of repository `repo`.
pub fn counted(app: &App, repo: &str) {
    *app.quota
        .refusals
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(repo.to_string())
        .or_default() += 1;
}

/// The refusals answered since the start, by repository.
pub fn refusals(app: &App) -> HashMap<String, u64> {
    app.quota
        .refusals
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Whether `e` is a quota's refusal.
pub fn is_refusal(e: &Error) -> bool {
    matches!(e, Error::Engine(pkgpod_engine::Error::Quota(_)))
}

/// The answer of a serving listener to a quota refusal `said`: 507 in
/// its words, as the registry's errors are for an image (`oci`), marked
/// [`Refused`].
pub fn answer(said: &str, oci: bool) -> Response {
    let st = StatusCode::INSUFFICIENT_STORAGE;
    let mut r = if oci {
        let body = json!({"errors": [{"code": "DENIED", "message": said, "detail": null}]});
        let mut r = (st, axum::Json(body)).into_response();
        r.headers_mut().insert(
            "Docker-Distribution-API-Version",
            HeaderValue::from_static("registry/2.0"),
        );
        r
    } else {
        (st, format!("{said}\n")).into_response()
    };
    cache::set(r.headers_mut(), Class::Error, st);
    r.extensions_mut().insert(Refused);
    r
}

/// Lane c (P10e): [`answer`] to a write to hosted repository `r` that
/// its client reached at `address` (its URL, ending in `/`), by a route
/// declared in `words`: in the shape the format's client shows and does
/// not ask again for, where the format has one
/// ([`pkgpod_proto::refuse::Refuse::quota`]), else the server's; marked
/// [`Refused`] either way.
pub fn answer_at(
    app: &App,
    r: &RepoInfo,
    words: pkgpod_proto::route::Words,
    said: &str,
    address: &str,
) -> Response {
    let refuse = words.of(app.registry.refusals(&r.format));
    let Some(own) = refuse.quota(r, said, address) else {
        return answer(said, false);
    };
    let mut res = own.map(axum::body::Body::new);
    let st = res.status();
    cache::set(res.headers_mut(), Class::Error, st);
    res.extensions_mut().insert(Refused);
    res
}

/// Tells that `caller`'s write to repository `repo` (by id) met quota
/// refusal `e` at commit: the format's answer to it is made the
/// server's ([`rewrite`]).
pub fn told(app: &App, repo: i64, caller: &str, e: &pkgpod_engine::Error) {
    if let pkgpod_engine::Error::Quota(said) = e {
        app.quota
            .told
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (repo, caller.to_string()),
                (said.clone(), pkgpod_base::now()),
            );
    }
}

/// The answer `r` of a format to `caller`'s write to repository `repo`
/// (by id, of name `name`): where it is a 507 and the write met a quota
/// refusal ([`told`]), that refusal in its words, as `refused` answers
/// them ([`answer`], [`answer_at`]).
pub fn rewrite(
    app: &App,
    repo: (i64, &str),
    caller: &str,
    r: Response,
    refused: impl FnOnce(&str) -> Response,
) -> Response {
    if r.status() != StatusCode::INSUFFICIENT_STORAGE {
        return r;
    }
    let now = pkgpod_base::now();
    let said = {
        let mut told = app.quota.told.lock().unwrap_or_else(|e| e.into_inner());
        told.retain(|_, (_, at)| *at + TOLD_FOR >= now);
        told.remove(&(repo.0, caller.to_string()))
    };
    match said {
        Some((said, _)) => {
            counted(app, repo.1);
            refused(&said)
        }
        None => r,
    }
}

/// What repository `r` holds and its quota, as the usage API answers:
/// a hosted one's last measure (none before its first), with what was
/// committed since (`used`).
pub fn usage_json(app: &App, r: &RepoInfo) -> Result<Value> {
    let mut v = json!({
        "repo": r.name,
        "kind": r.kind,
        "quota": quota_of(r),
        "refuse": refuses(r),
    });
    if r.kind != Kind::Hosted {
        return Ok(v);
    }
    let u = app.engine.usage(r)?;
    let used = app.engine.quota_used(r)?;
    if let Some(u) = u {
        v["bytes"] = json!(u.bytes);
        v["blobs"] = json!(u.blobs);
        v["versions"] = json!(u.versions);
        v["held_bytes"] = json!(u.held_bytes);
        v["history_bytes"] = json!(u.history_bytes);
        v["measured"] = json!(u.measured);
    } else {
        v["measured"] = Value::Null;
    }
    v["used"] = json!(used);
    if let (Some(q), Some(u)) = (quota_of(r), used) {
        v["level"] = json!(Level::of(u, q));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use super::*;

    /// A quota's refusal is a 507 of code quota_exceeded and class
    /// permanent in its own words, marked so that no disk is read again
    /// for it; a format's 507 for a refusal its writer told is made the
    /// server's, once.
    #[test]
    fn a_refusal_is_permanent_and_says_nothing_of_the_disks() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let said = "acme holds 2 MiB of its 1 MiB quota: refused.";
        let e = Error::Engine(pkgpod_engine::Error::Quota(said.into()));
        assert!(is_refusal(&e));
        assert_eq!((e.code(), e.told()), ("quota_exceeded", said.to_string()));
        let r = e.into_response();
        assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert!(r.extensions().get::<Refused>().is_some());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let body = rt
            .block_on(axum::body::to_bytes(r.into_body(), 1 << 16))
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (&v["code"], &v["class"]),
            (&json!("quota_exceeded"), &json!("permanent"))
        );
        assert_eq!(v["error"], said);

        let fixed = || (StatusCode::INSUFFICIENT_STORAGE, "insufficient storage").into_response();
        told(&app, 7, "dev", &pkgpod_engine::Error::Quota(said.into()));
        let r = rewrite(&app, (7, "acme"), "other", fixed(), |s| answer(s, false));
        assert!(
            r.extensions().get::<Refused>().is_none(),
            "another caller's"
        );
        let r = rewrite(&app, (7, "acme"), "dev", fixed(), |s| answer(s, true));
        assert!(r.extensions().get::<Refused>().is_some());
        let body = rt
            .block_on(axum::body::to_bytes(r.into_body(), 1 << 16))
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (&v["errors"][0]["code"], &v["errors"][0]["message"]),
            (&json!("DENIED"), &json!(said))
        );
        let r = rewrite(&app, (7, "acme"), "dev", fixed(), |s| answer(s, false));
        assert!(r.extensions().get::<Refused>().is_none(), "told once");
        assert_eq!(refusals(&app).get("acme"), Some(&1));
    }

    /// Lane c (P10e): bytes a repository took outside a commit (an
    /// image's layer) count at once and have no measure made, which
    /// would forget them before a manifest names them; a commit has one
    /// made.
    #[test]
    fn bytes_taken_outside_a_commit_are_not_measured_away() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "img".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"quota_mib": 1}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.engine.measure(&r).unwrap();
        let due = |app: &App| app.quota.due.lock().unwrap().contains_key(&r.id);
        app.quota.last.lock().unwrap().clear();
        app.engine.quota_added(&r, 700 * 1024);
        assert!(!due(&app));
        assert_eq!(app.engine.quota_used(&r).unwrap(), Some(700 * 1024));
        let (sha256, size) = r.store().put_bytes(b"hello").unwrap();
        let up = pkgpod_engine::Upload {
            sha256,
            size,
            filename: None,
        };
        app.engine
            .upload(&r, &up, &json!({"path": "hello.txt"}), "test")
            .unwrap();
        assert!(due(&app));
        assert_eq!(app.engine.quota_used(&r).unwrap(), Some(700 * 1024 + 5));
    }

    /// Lane c (P10e): a refusal is answered in the shape the format's
    /// client shows and does not ask again for, where it has one
    /// (conan's 400, galaxy's errors, pub's finalizing URL), else as the
    /// server's 507; marked either way.
    #[test]
    fn a_refusal_is_answered_as_its_formats_client_shows_it() {
        use pkgpod_proto::route::Words;
        let (_d, app) = crate::serving::proxy::tests::app();
        let said = "acme holds 2 MiB of its 1 MiB quota: refused.";
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut got = Vec::new();
        for format in ["files", "conan", "galaxy", "pub"] {
            let n = pkgpod_engine::NewRepo {
                name: format.into(),
                format: format.into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            };
            let r = app.engine.create_repo(n, "test").unwrap();
            let a = answer_at(&app, &r, Words::Format, said, "http://127.0.0.1:8080/acme/");
            assert!(a.extensions().get::<Refused>().is_some(), "{format}");
            let st = a.status().as_u16();
            let at = a.headers().get("location").cloned();
            let body = rt
                .block_on(axum::body::to_bytes(a.into_body(), 1 << 16))
                .unwrap();
            got.push((st, at, String::from_utf8(body.to_vec()).unwrap()));
        }
        assert_eq!(
            (got[0].0, got[0].2.as_str()),
            (507, format!("{said}\n").as_str())
        );
        assert_eq!(
            (got[1].0, got[1].2.as_str()),
            (400, format!("{said}\n").as_str())
        );
        let v: Value = serde_json::from_str(&got[2].2).unwrap();
        assert_eq!(got[2].0, 507);
        assert_eq!(
            (&v["errors"][0]["detail"], &v["errors"][0]["code"]),
            (&json!(said), &json!("quota_exceeded"))
        );
        assert_eq!(got[3].0, 204);
        // A route in the server's words: the server's 507.
        let r = app.engine.repo("pub").unwrap();
        let a = answer_at(&app, &r, Words::Server, said, "http://127.0.0.1:8080/acme/");
        assert_eq!(a.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(
            got[3].1.as_ref().and_then(|v| v.to_str().ok()),
            Some(
                "http://127.0.0.1:8080/acme/api/packages/versions/finalize?error=acme%20holds%202%20MiB\
                 %20of%20its%201%20MiB%20quota%3A%20refused."
            )
        );
    }
}
