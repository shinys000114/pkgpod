// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P10c): what a hosted repository holds against its quota
//! ([`crate::ops::quota`]), as the console shows it: a bar on its page
//! for those who may upload to it, Measure now for its admins, a line
//! on the home page from 90% for its admins and server admins, and an
//! upload refused for it said in plain words.

use super::*;
use pkgpod_engine::quota::{Level, WARN_PERCENT, human, quota_of, refuses};

/// A hosted repository's usage, drawn on its page.
#[derive(Template)]
#[template(path = "quota.html")]
pub(crate) struct UsageBar {
    pub(crate) repo: String,
    /// None measured yet.
    pub(crate) measured: bool,
    /// "Holds 452 MiB of its 500 MiB quota (90%)."
    pub(crate) holds: String,
    /// The bar's fill, 0 to 100 (no bar without a quota).
    pub(crate) percent: u64,
    pub(crate) quota: bool,
    /// under, warn, over.
    pub(crate) level: &'static str,
    pub(crate) refuse: bool,
    pub(crate) quota_words: String,
    pub(crate) when: String,
    /// Its admins measure it again.
    pub(crate) can_measure: bool,
    /// What counts: its versions and files, what is held for review,
    /// files' older versions.
    pub(crate) counts: Vec<(&'static str, String)>,
}

/// Repository `repo`'s bar as `c` is shown it: none (an empty part) to
/// one who may not upload to it, nor for a repository not hosted.
/// Blocking.
pub(crate) fn usage_bar(app: &App, c: &Caller, repo: &str) -> Result<Option<UsageBar>> {
    let r = app.repo_for(c, repo, Role::Read)?;
    let role = crate::serving::role(app, c, &r);
    if r.kind != Kind::Hosted || role < Some(Role::Write) {
        return Ok(None);
    }
    let v = crate::ops::quota::usage_json(app, &r)?;
    let used = v["used"].as_u64();
    let quota = quota_of(&r);
    let refuse = refuses(&r);
    let percent = match (used, quota) {
        (Some(u), Some(q)) if q > 0 => (u128::from(u) * 100 / u128::from(q)).min(100) as u64,
        _ => 0,
    };
    let level = match (used, quota) {
        (Some(u), Some(q)) => Level::of(u, q).as_str(),
        _ => "under",
    };
    let holds = match (used, quota) {
        (None, _) => "Not measured yet.".to_string(),
        (Some(u), None) => format!("Holds {}. It has no quota.", human(u)),
        (Some(u), Some(q)) if u > q => {
            format!("Holds {}, past its {} quota.", human(u), human(q))
        }
        (Some(u), Some(q)) => {
            format!("Holds {} of its {} quota ({percent}%).", human(u), human(q))
        }
    };
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    let mut counts = Vec::new();
    if used.is_some() {
        counts.push((
            "Versions kept",
            format!(
                "{}, holding {} ({})",
                n("versions"),
                crate::destroy::count(n("blobs"), "file", "files"),
                human(
                    n("bytes")
                        .saturating_sub(n("held_bytes"))
                        .saturating_sub(n("history_bytes"))
                )
            ),
        ));
        if n("held_bytes") > 0 {
            counts.push(("Held for review", human(n("held_bytes"))));
        }
        if n("history_bytes") > 0 {
            counts.push(("Older versions of files", human(n("history_bytes"))));
        }
        counts.push((
            "Each file",
            "Counted once here, even if another repository holds it too".into(),
        ));
    }
    Ok(Some(UsageBar {
        measured: used.is_some(),
        holds,
        percent,
        quota: quota.is_some(),
        level,
        refuse,
        quota_words: quota.map(human).unwrap_or_default(),
        when: v["measured"]
            .as_i64()
            .map(|t| ago(t, pkgpod_base::now()))
            .unwrap_or_default(),
        can_measure: role == Some(Role::Admin),
        counts,
        repo: r.name,
    }))
}

/// The bar, or nothing.
fn bar_part(b: Result<Option<UsageBar>>) -> Response {
    match b {
        Ok(Some(b)) => render(&b),
        Ok(None) => Html(String::new()).into_response(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn usage_bar_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
) -> Response {
    let c = v.caller.clone();
    bar_part(api::blocking(&app, move |app| usage_bar(app, &c, &repo)).await)
}

/// Measure now (its admins): the bar again, measured.
pub(crate) async fn usage_measure(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let c = v.caller.clone();
    if let Err(e) =
        api::quota::repo_usage_measure(State(app.clone()), v.who(), Path(repo.clone())).await
    {
        return err_part(e);
    }
    bar_part(api::blocking(&app, move |app| usage_bar(app, &c, &repo)).await)
}

/// What the home page says of the hosted repositories `c` administers
/// (every one, to a server admin) that hold 90% of their quota or more:
/// one read of the levels kept, then a read of what each of those
/// holds.
pub(crate) fn quota_notices(app: &App, c: &Caller) -> Vec<Notice> {
    if c.user.is_none() {
        return Vec::new();
    }
    let levels: HashMap<i64, String> = app
        .db
        .read(|x| {
            x.prepare(
                "SELECT name, value FROM state WHERE name LIKE 'quota.%'
                 AND value IN ('warn', 'over')",
            )?
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, v)| Some((k.strip_prefix("quota.")?.parse().ok()?, v)))
        .collect();
    if levels.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for r in app.engine.repos().unwrap_or_default() {
        let Some(level) = levels.get(&r.id) else {
            continue;
        };
        let Some(q) = quota_of(&r) else {
            continue;
        };
        if r.kind != Kind::Hosted || crate::serving::role(app, c, &r) != Some(Role::Admin) {
            continue;
        }
        let used = app.engine.quota_used(&r).ok().flatten().unwrap_or(0);
        let (lv, text) = match level.as_str() {
            "over" if refuses(&r) => (
                "bad",
                format!(
                    "holds {}, past its {} quota: uploads to it are refused",
                    human(used),
                    human(q)
                ),
            ),
            "over" => (
                "warn",
                format!("holds {}, past its {} quota", human(used), human(q)),
            ),
            _ => (
                "warn",
                format!(
                    "holds {} of its {} quota ({WARN_PERCENT}% or more)",
                    human(used),
                    human(q)
                ),
            ),
        };
        out.push(Notice {
            level: lv,
            subject: r.name.clone(),
            text,
            href: format!("/r/{}", r.name),
            action: "See what it holds",
            wide: false,
        });
    }
    out
}

/// An upload to `repo` refused for its quota (`e`): "Not uploaded: acme
/// is full", what package tools are told folded under it.
#[derive(Template)]
#[template(path = "quota_refused.html")]
struct Refused {
    repo: String,
    said: String,
    told: String,
}

/// The answer to an upload of the console refused by `e`: in plain
/// words where it is a quota's refusal, else as any error.
pub(crate) fn upload_refused(repo: &str, e: Error) -> Response {
    if !crate::ops::quota::is_refusal(&e) {
        return err_part(e);
    }
    let told = e.told();
    // "acme holds 512 MiB of its 500 MiB quota, and this adds 14 KiB:
    // refused. Make room by ...": its first sentence, as a sentence.
    let said = told
        .split(": refused")
        .next()
        .unwrap_or(&told)
        .trim_end_matches('.')
        .to_string();
    render(&Refused {
        repo: repo.to_string(),
        said: format!("{said}."),
        told,
    })
}
