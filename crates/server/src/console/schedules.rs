// SPDX-License-Identifier: AGPL-3.0-only

//! Mirrors' schedules.

use super::*;
use crate::ops::settings::{self, Change, Val};

// ---- schedules ----

pub struct SchedRow {
    pub repo: String,
    pub format: String,
    pub storage: String,
    pub schedule: String,
    pub error: String,
    /// The next run's day (none when today) and time, or "paused".
    pub next_day: String,
    pub next: String,
    pub content: String,
    pub content_when: String,
    pub state: String,
    pub job: Option<i64>,
    pub running: bool,
    pub took: String,
    pub can_edit: bool,
    pub can_sync: bool,
}

pub struct PlanRow {
    pub day: String,
    pub at: String,
    pub starts: String,
    pub repo: String,
    pub storage: String,
    pub until: String,
    pub meets: String,
}

#[derive(Template)]
#[template(path = "schedules.html")]
pub(crate) struct SchedulesPage {
    pub(crate) s: Shell,
    pub(crate) paused: bool,
    pub(crate) time_zone: String,
    pub(crate) now: String,
    pub(crate) slots: i64,
    pub(crate) rows: Vec<SchedRow>,
    pub(crate) planned: Vec<PlanRow>,
    pub(crate) waits: usize,
    pub(crate) skipped: usize,
    /// Some schedule is set (the plan is empty for want of one, or not).
    pub(crate) any: bool,
}

/// A span of seconds in words: 35 s, 12 min, 2 h 5 min.
pub(crate) fn took(secs: i64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", (s + 30) / 60),
        s => {
            let m = (s + 30) / 60;
            match m % 60 {
                0 => format!("{} h", m / 60),
                r => format!("{} h {r} min", m / 60),
            }
        }
    }
}

/// The time of day, with the day when it is not today.
pub(crate) fn clock(t: i64, today: &str) -> (String, String) {
    let w = when(Some(t));
    match w.split_once(' ') {
        Some((d, h)) if d == today => (String::new(), h.to_string()),
        Some((d, h)) => (d.to_string(), h.to_string()),
        None => (String::new(), w),
    }
}

/// Every mirror's schedule on one page, and the syncs of the next day.
pub(crate) async fn schedules_page(st: St, v: Viewer) -> Response {
    let s = v.shell("schedules").await;
    page(s, schedules_page_of(st, v).await)
}

async fn schedules_page_of(State(app): St, v: Viewer) -> Result<Response> {
    let caller = v.caller.clone();
    let o = api::blocking(&app, move |app| {
        crate::jobs::schedules::overview(app, &caller)
    })
    .await?;
    let now = when(Some(o.now));
    let today = now
        .split_once(' ')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default();
    let rows = o
        .mirrors
        .iter()
        .map(|r| {
            let (content, content_when, state, job) = match &r.last {
                Some(l) => {
                    let (w, at, c) = sync_words(&l.state, l.created, l.started, l.finished);
                    (w, at, c, Some(l.job))
                }
                // None listed (pruned, or an import's): when the tree it
                // serves synced.
                None => match r.synced {
                    Some(t) => {
                        let (w, at, c) = sync_words("ok", t, None, Some(t));
                        (w, at, c, None)
                    }
                    None => ("never synced".into(), String::new(), String::new(), None),
                },
            };
            let (next_day, next) = match r.next {
                Some(t) => clock(t, &today),
                None if o.paused && r.error.is_none() && !r.schedule.is_empty() => {
                    (String::new(), "paused".into())
                }
                None => (String::new(), String::new()),
            };
            SchedRow {
                next_day,
                next,
                repo: r.repo.clone(),
                format: r.format.clone(),
                storage: r.storage.clone(),
                schedule: r.schedule.clone(),
                error: r.error.clone().unwrap_or_default(),
                content,
                content_when,
                state,
                job,
                running: r.running.is_some(),
                took: r.took.map(took).unwrap_or_default(),
                can_edit: r.can_edit,
                can_sync: r.can_sync,
            }
        })
        .collect::<Vec<_>>();
    let planned = o
        .planned
        .iter()
        .map(|p| {
            let (day, at) = clock(p.at, &today);
            PlanRow {
                day,
                at,
                starts: p.starts.map(|t| clock(t, &today).1).unwrap_or_default(),
                repo: p.repo.clone(),
                storage: p.storage.clone(),
                until: p.until.map(|u| clock(u, &today).1).unwrap_or_default(),
                meets: p.meets.unwrap_or_default().to_string(),
            }
        })
        .collect::<Vec<PlanRow>>();
    Ok(render(&SchedulesPage {
        s: v.shell("schedules").await,
        waits: planned.iter().filter(|p| p.meets == "slot").count(),
        skipped: planned.iter().filter(|p| p.meets == "busy").count(),
        any: o.mirrors.iter().any(|r| !r.schedule.is_empty()),
        paused: o.paused,
        time_zone: o.time_zone,
        now,
        slots: o.syncs_per_storage,
        rows,
        planned,
    }))
}

/// The next runs of a schedule as it is typed.
pub(crate) async fn schedule_preview(
    v: Viewer,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // For those who may set a schedule: an expression that never runs
    // is looked for a year ahead.
    if v.caller.is_anonymous() {
        return err_part(Error::Unauthorized);
    }
    let expr = q.get("schedule").map(|s| s.trim()).unwrap_or_default();
    let text = if expr.is_empty() {
        "empty: syncs only when asked".to_string()
    } else {
        match crate::jobs::schedules::preview(expr, 3) {
            Ok(t) => format!(
                "next: {}",
                t.iter()
                    .map(|t| when(Some(*t)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Err(e) => format!("not valid: {e}"),
        }
    };
    let bad = text.starts_with("not valid");
    Html(format!(
        "<span class=\"{}\">{}</span>",
        if bad { "err" } else { "muted" },
        crate::serving::html(&text)
    ))
    .into_response()
}

/// One mirror's schedule from the Schedules page or its own page (the
/// page shown again), or from its settings' sentence (`every`, `at`; a
/// cron `schedule` for another one), saved at once and said with its
/// next runs there.
pub(crate) async fn schedule_set(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let every = form_get(&form, "every");
    let expr = match sched_expr(every, form_get(&form, "at")) {
        Some(e) if !every.is_empty() => e,
        _ => form_get(&form, "schedule").trim().to_string(),
    };
    if every == "custom" && expr.is_empty() {
        return msg(false, "Type a schedule, such as 0 4 * * 1.");
    }
    match api::repo_patch(
        State(app),
        v.who(),
        Path(repo),
        Query(Default::default()),
        Json(api::PatchReq {
            settings: json!({ "schedule": expr }),
            trust_address: false,
            release: false,
            ..Default::default()
        }),
    )
    .await
    {
        Ok(_) if every.is_empty() => refresh(),
        Ok(_) => {
            let s = sched_of(&expr);
            let mut r = Html(format!(
                "<span>{} {}</span>",
                crate::serving::html(&s.words),
                crate::serving::html(&s.next)
            ))
            .into_response();
            triggered(&mut r, json!({ "pkgpod-toast": "Saved the schedule." }));
            r
        }
        Err(e) => err_part(e),
    }
}

/// Pauses or resumes all schedules (server admins).
pub(crate) async fn schedules_pause(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let paused = Val::Flag(form_get(&form, "paused") == "true");
    let req = Change(vec![(&settings::SCHEDULES_PAUSED, paused)]);
    match api::settings_patch(State(app), v.who(), Query(Default::default()), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

/// A host's page from the Server page's form.
pub(crate) async fn host_set(
    State(app): St,
    v: Viewer,
    Path(host): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::HostReq {
        title: Some(form_get(&form, "title").to_string()),
        header: Some(form_get(&form, "header").replace("\r\n", "\n")),
        footer: Some(form_get(&form, "footer").replace("\r\n", "\n")),
    };
    match api::host_put(State(app), v.who(), Path(host), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn host_clear(State(app): St, v: Viewer, Path(host): Path<String>) -> Response {
    match api::host_delete(State(app), v.who(), Path(host)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

/// The events the webhook form has a box for, each with its words
/// (`server` on the Server page only): a webhook's others, set through
/// the API or the CLI, are kept as the form saves it ([`hook_set`]).
pub(crate) const FORM_EVENTS: &[(&str, &str)] = &[
    (
        "version",
        "version: a new version (upload, change, promotion, rollback)",
    ),
    ("label", "label"),
    ("job", "job: a sync or import that ended"),
    ("job-failed", "job-failed: only those that did not end well"),
    (
        "upstream",
        "upstream: a proxy's upstream or fallback failing, or answering again",
    ),
    (
        "server",
        "server: a disk filling, a failed garbage collection, a scrub's problems (every repository only)",
    ),
];

/// A webhook from the Server page's form. The events of the one of
/// its name that the form has no box for ([`FORM_EVENTS`]) are kept.
pub(crate) async fn hook_set(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let f = |k: &str| form_get(&form, k).trim().to_string();
    let events: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "events")
        .map(|(_, v)| v.clone())
        .collect();
    let secret = f("secret");
    let kind = match f("kind") {
        k if k.is_empty() => "json".into(),
        k => k,
    };
    // A template left in the form is not another kind's.
    let template = kind == "template";
    let mut h = crate::ops::webhooks::Hook {
        name: f("name"),
        url: f("url"),
        // Empty in the form: keep the one set, unless none is asked for.
        secret: match form_get(&form, "no_secret") == "on" {
            true => Some(String::new()),
            false => (!secret.is_empty()).then_some(secret),
        },
        has_secret: false,
        events,
        repos: match picked_repos(&form, true) {
            Ok(r) => r,
            Err(e) => return err_part(e),
        },
        active: form_get(&form, "disabled") != "on",
        template: match template {
            true => form_get(&form, "template").replace("\r\n", "\n"),
            false => String::new(),
        },
        content_type: match template {
            true => f("content_type"),
            false => String::new(),
        },
        kind,
        created: 0,
        last: None,
    };
    // Webhooks are server admins': no name is confirmed to others.
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let was = match crate::ops::webhooks::hooks(&app) {
        Ok(all) => all.into_iter().find(|x| x.name == h.name),
        Err(e) => return err_part(e),
    };
    // From a repository's page: a new one only (changing one there
    // would make it that repository's alone).
    if form_get(&form, "new") == "1" && was.is_some() {
        return err_part(Error::Conflict(format!(
            "there is a webhook {:?}: change it on the Server page, or pick another name",
            h.name
        )));
    }
    // What the form cannot show, it does not take away.
    for e in was.map(|w| w.events).unwrap_or_default() {
        if !FORM_EVENTS.iter().any(|(x, _)| *x == e) && !h.events.contains(&e) {
            h.events.push(e);
        }
    }
    match api::webhook_put(State(app), v.who(), Json(h)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn hook_delete(State(app): St, v: Viewer, Path(name): Path<String>) -> Response {
    match api::webhook_delete(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn hook_ping(State(app): St, v: Viewer, Path(name): Path<String>) -> Response {
    match api::webhook_ping(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn hook_retry(
    State(app): St,
    v: Viewer,
    Path((name, id)): Path<(String, i64)>,
) -> Response {
    match api::webhook_retry(State(app), v.who(), Path((name, id))).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

/// A trust rule from the Server page's form: GitHub's fields, or claims
/// of another issuer a line each.
pub(crate) async fn trust_set(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let f = |k: &str| form_get(&form, k).trim().to_string();
    let mut claims = std::collections::BTreeMap::new();
    let github = f("github");
    if !github.is_empty() {
        claims.insert("repository".to_string(), github.clone());
        let w = f("workflow");
        if !w.is_empty() {
            claims.insert(
                "workflow_ref".to_string(),
                format!(
                    "{github}/.github/workflows/{}@*",
                    w.trim_start_matches(".github/workflows/")
                ),
            );
        }
    }
    for (k, val) in [("ref", f("ref")), ("environment", f("environment"))] {
        if !val.is_empty() {
            claims.insert(k.to_string(), val);
        }
    }
    for line in form_get(&form, "claims").lines() {
        if let Some((k, val)) = line.split_once('=') {
            claims.insert(k.trim().to_string(), val.trim().to_string());
        }
    }
    let issuer = match f("issuer") {
        i if i.is_empty() => crate::auth::oidc::GITHUB.to_string(),
        i => i,
    };
    let rule = crate::auth::oidc::Rule {
        name: f("name"),
        issuer,
        // Empty: the rule's own, or the server's console_url.
        audience: f("audience"),
        claims,
        user: f("user"),
        repos: match picked_repos(&form, false) {
            Ok(r) => r,
            Err(e) => return err_part(e),
        },
        write: form_get(&form, "read_only") != "on",
        minutes: f("minutes").parse().unwrap_or(15),
        created: 0,
        used: None,
    };
    let new = form_get(&form, "new") == "1";
    match api::trust_save(app, v.who(), rule, new).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn trust_delete(State(app): St, v: Viewer, Path(name): Path<String>) -> Response {
    match api::trust_delete(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn listener_set(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::ListenerReq {
        addr: form_get(&form, "addr").trim().to_string(),
        cert: form_get(&form, "cert").trim().to_string(),
        key: form_get(&form, "key").trim().to_string(),
        enabled: form_get(&form, "disabled") != "on",
    };
    match api::listener_set(
        State(app),
        v.who(),
        Path(form_get(&form, "name").trim().to_string()),
        Json(req),
    )
    .await
    {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn listener_delete(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
) -> Response {
    match api::listener_delete(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

/// `?replace=1` when the form's box is ticked.
fn replace_q(form: &[(String, String)]) -> api::ReplaceQ {
    api::ReplaceQ {
        replace: (form_get(form, "replace") == "on").then(|| "1".to_string()),
        confirm: super::confirm::id_of(form),
    }
}

/// A key change refused, in the console's words: the API's message
/// names the CLI's flags, which are boxes here.
fn key_refused(e: Error) -> Response {
    let e = match e {
        Error::ConfirmRequired { .. } => return err_part(e),
        e => e,
    };
    let text = e
        .to_string()
        .replace("pass --replace", "tick Replace the existing key")
        .replace(
            "pass --force",
            "tick Delete although repositories sign with it",
        );
    msg(false, text)
}

pub(crate) async fn key_generate(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::GenReq {
        uid: form_get(&form, "uid").to_string(),
    };
    match api::key_generate(
        State(app),
        v.who(),
        Path(form_get(&form, "name").trim().to_string()),
        Query(replace_q(&form)),
        Json(req),
    )
    .await
    {
        Ok(_) => refresh(),
        // Lane d (P10b): what replacing it loses, asked first.
        Err(e @ Error::ConfirmRequired { .. }) => {
            let label = format!("Replace {}", form_get(&form, "name").trim());
            super::confirm::or_err_form(e, "key-gen", &label)
        }
        Err(e) => key_refused(e),
    }
}

pub(crate) async fn key_add(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::KeyReq {
        secret_key: form_get(&form, "secret_key").to_string(),
        passphrase: form_get(&form, "passphrase").to_string(),
    };
    match api::key_set(
        State(app),
        v.who(),
        Path(form_get(&form, "name").trim().to_string()),
        Query(replace_q(&form)),
        Json(req),
    )
    .await
    {
        Ok(_) => refresh(),
        // Lane d (P10b): what replacing it loses, asked first.
        Err(e @ Error::ConfirmRequired { .. }) => {
            // The form's own button: the secret key is not written back
            // into the page.
            let label = format!("Replace {}", form_get(&form, "name").trim());
            super::confirm::or_err_form(e, "key-import", &label)
        }
        Err(e) => key_refused(e),
    }
}

pub(crate) async fn key_default(State(app): St, v: Viewer, Path(name): Path<String>) -> Response {
    match api::key_default(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

/// Takes back the rotation of key `name` ([`api::rotation`]): it signs
/// alone again, and what it signs is published again.
pub(crate) async fn key_rotate_cancel(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
) -> Response {
    match api::rotation::key_rotate_cancel(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn key_delete(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let q = api::ForceQ {
        force: (form_get(&form, "force") == "on").then(|| "1".to_string()),
        confirm: super::confirm::id_of(&form),
    };
    let at = format!("/c/keys/{}/delete", crate::serving::percent_encode(&name));
    let label = format!("Remove {name}");
    match api::key_delete(State(app), v.who(), Path(name), Query(q)).await {
        Ok(_) => refresh(),
        // Lane d (P10b): what removing it loses, asked first.
        Err(e @ Error::ConfirmRequired { .. }) => super::confirm::or_err(e, &at, &form, &label),
        Err(e) => key_refused(e),
    }
}

pub(crate) async fn storage_set(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::StorageReq {
        path: form_get(&form, "path").trim().to_string(),
        empty: false,
    };
    match api::storage_set(
        State(app),
        v.who(),
        Path(form_get(&form, "name").trim().to_string()),
        Json(req),
    )
    .await
    {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn storage_delete(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
) -> Response {
    match api::storage_delete(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn gc(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::GcReq {
        dry_run: form_get(&form, "dry_run") == "1",
        grace_hours: form_get(&form, "grace_hours").parse().ok(),
    };
    match api::gc(State(app), v.who(), Some(Json(req))).await {
        Ok(Json(r)) => msg(
            true,
            format!(
                "{} {} versions, {} tree objects, {} blobs ({})",
                if r["dry_run"] == json!(true) {
                    "Would remove"
                } else {
                    "Removed"
                },
                s(&r["versions"]),
                s(&r["objects"]),
                s(&r["blobs"]),
                crate::serving::human(r["bytes"].as_u64().unwrap_or(0))
            ),
        ),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn settings_save_server(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let num = |k: &str| -> std::result::Result<Option<i64>, ()> {
        let v = form_get(&form, k).trim();
        if v.is_empty() {
            return Ok(None);
        }
        v.parse::<i64>().map(Some).map_err(|_| ())
    };
    let (days, syncs, jobs) = match (
        num("downloads_days"),
        num("syncs_per_storage"),
        num("jobs_days"),
    ) {
        (Ok(d), Ok(n), Ok(j)) => (d, n, j),
        _ => return msg(false, "A whole number, please."),
    };
    // The backup directory only where the form has it (Storage's
    // upkeep): empty unsets it.
    let backup = form
        .iter()
        .any(|(k, _)| k == "backup_dir")
        .then(|| form_get(&form, "backup_dir").trim().to_string());
    let mut req = Change(
        [
            (&settings::DOWNLOADS_DAYS, days),
            (&settings::SYNCS_PER_STORAGE, syncs),
            (&settings::JOBS_DAYS, jobs),
        ]
        .into_iter()
        .filter_map(|(s, v)| Some((s, Val::Count(v?))))
        .collect(),
    );
    if let Some(dir) = backup.clone() {
        req.0.push((&settings::BACKUP_DIR, Val::Text(dir)));
    }
    // Lane d (P10b): fewer days kept, asked first.
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    match api::settings_patch(State(app), v.who(), Query(q), Json(req)).await {
        Ok(_) if backup.is_some() => refresh(),
        Ok(Json(r)) => msg(
            true,
            if jobs.is_some() {
                match r["jobs_days"].as_i64() {
                    Some(0) => "Ended jobs and their logs are all kept.".to_string(),
                    Some(d) => format!("Ended jobs and their logs are kept {d} days."),
                    None => "Saved.".to_string(),
                }
            } else if syncs.is_some() {
                match r["syncs_per_storage"].as_i64() {
                    Some(0) => "Syncs are not limited per storage.".to_string(),
                    Some(n) => format!("At most {n} syncs run at once on a storage."),
                    None => "Saved.".to_string(),
                }
            } else {
                match r["downloads_days"].as_i64() {
                    Some(0) => "Downloads are not counted.".to_string(),
                    Some(d) => format!("Download counts are kept {d} days."),
                    None => "Saved.".to_string(),
                }
            },
        ),
        Err(e) => super::confirm::or_err(e, "/c/settings", &form, "Save"),
    }
}

/// The console's public address (Addresses) or the action's
/// place (beside the CI example).
pub(crate) async fn settings_save_ci(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Only what the form sent: the console's address (and where a
    // public repository's address sends a browser) and the action's
    // place are set in different places.
    let sent = |k: &str| {
        form.iter()
            .any(|(n, _)| n == k)
            .then(|| form_get(&form, k).to_string())
    };
    let req = Change(
        [
            (&settings::CONSOLE_URL, sent("console_url")),
            (&settings::PUBLIC_PAGES, sent("public_pages")),
            (&settings::CI_ACTION, sent("ci_action")),
        ]
        .into_iter()
        .filter_map(|(s, v)| Some((s, Val::Text(v?))))
        .collect(),
    );
    match api::settings_patch(State(app), v.who(), Query(Default::default()), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}
