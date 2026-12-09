// SPDX-License-Identifier: AGPL-3.0-only

//! How the mirrors stand: the console's Mirrors page, and the lines a
//! host's page shows of its mirrors ([`crate::serving::hosts`]), both
//! from [`crate::serving::mirrors`]'s status data: each mirror's last
//! sync, its last good one, how far its upstream is ahead (as the lag
//! watch last found), its next run, its size and its upstream, whole
//! to who may write it, else its host name alone. The page links each
//! host's `mirrors.json` that lists a mirror its viewer reads.

use pkgpod_engine::RepoInfo;

use crate::serving::mirrors::{LAG_ALERT_HOURS, Mirror};

use super::*;

/// A mirror as the Mirrors page and a host's page show it.
pub struct MirrorStatus {
    pub name: String,
    pub format: String,
    pub format_title: String,
    /// What it holds, in a few words: a deb mirror's dists and
    /// architectures, re-signed, versions kept.
    pub detail: String,
    /// Its last sync in words, its colour (ok, run, bad; empty: none)
    /// and a note under it.
    pub status: String,
    pub state: &'static str,
    pub note: String,
    pub last_good: String,
    /// How long its upstream has been ahead, in words, and its colour
    /// (ok: in step; warn: behind; bad: behind longer than its
    /// `lag_alert_hours`; empty: not known).
    pub behind: String,
    pub lag: &'static str,
    pub next: String,
    pub size: String,
    /// Whole to who may write it, else its host name alone.
    pub upstream: String,
}

/// What mirror `r` holds, in a few words.
pub(crate) fn mirror_detail(r: &RepoInfo) -> String {
    let mut words = Vec::new();
    if r.format == "deb" {
        for k in ["dists", "architectures"] {
            let l = r.setting_list(k);
            if !l.is_empty() {
                words.push(l.join(", "));
            }
        }
        if r.setting_bool("resign") {
            words.push("re-signed".to_string());
        }
    }
    if r.versioned_mirror() {
        words.push("versions kept".to_string());
    }
    words.join(" · ")
}

/// `secs` of lag in words, coarsely (a page asked twice says the same).
pub(crate) fn lag_words(secs: i64) -> String {
    match secs {
        s if s < 3600 => format!("{} min", (s / 60).max(1)),
        s if s < 2 * 86400 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86400),
    }
}

/// How far mirror `r`'s upstream is ahead (`behind`, as the lag watch
/// found; None: not known): words and a colour, bad past its
/// `lag_alert_hours` (0: never told, so never bad).
pub(crate) fn lag_of(r: &RepoInfo, behind: Option<i64>) -> (String, &'static str) {
    let alert = r
        .settings
        .get("lag_alert_hours")
        .and_then(Value::as_i64)
        .unwrap_or(LAG_ALERT_HOURS)
        .max(0)
        * 3600;
    match behind {
        None => ("not known".to_string(), ""),
        Some(0) => ("in step".to_string(), "ok"),
        Some(b) if alert > 0 && b >= alert => (lag_words(b), "bad"),
        Some(b) => (lag_words(b), "warn"),
    }
}

/// Mirror `m` (of repository `r`) as a line, its times written by
/// `time`.
pub(crate) fn mirror_line(
    app: &App,
    m: &Mirror,
    r: &RepoInfo,
    time: impl Fn(Option<i64>) -> String,
) -> MirrorStatus {
    let (status, state, note) = if m.offline {
        (
            "offline",
            "bad",
            "its storage is offline: it answers 503".to_string(),
        )
    } else {
        match m.status {
            "success" => ("ok", "ok", String::new()),
            "syncing" => ("syncing", "run", String::new()),
            "pre-syncing" => ("sync queued", "run", String::new()),
            "failed" => (
                "last sync failed",
                "bad",
                if m.last_update.is_some() {
                    "the last good tree is served".to_string()
                } else {
                    String::new()
                },
            ),
            _ => ("never synced", "", String::new()),
        }
    };
    let (behind, lag) = lag_of(r, m.behind);
    let dash = |s: String| if s.is_empty() { "—".to_string() } else { s };
    MirrorStatus {
        name: m.name.clone(),
        format: m.format.clone(),
        format_title: app
            .engine
            .format(&m.format)
            .map(|f| f.title().to_string())
            .unwrap_or_else(|_| m.format.clone()),
        detail: mirror_detail(r),
        status: status.to_string(),
        state,
        note,
        last_good: dash(time(m.last_update)),
        behind,
        lag,
        next: dash(time(m.next_schedule)),
        size: m
            .size
            .map(crate::serving::human)
            .unwrap_or_else(|| "—".into()),
        upstream: m.upstream.clone(),
    }
}

/// A console line: a mirror's line, and its last sync job.
pub struct MirrorStatusRow {
    pub line: MirrorStatus,
    pub job: Option<i64>,
}

#[derive(Template)]
#[template(path = "mirrors.html")]
pub(crate) struct MirrorsPage {
    pub(crate) s: Shell,
    pub(crate) rows: Vec<MirrorStatusRow>,
    /// (address, host) of each host's `mirrors.json` that lists some of
    /// them, by host.
    pub(crate) json: Vec<(String, String)>,
}

/// The mirrors the viewer may read, how each stands. Blocking.
fn mirror_rows(app: &App, c: &Caller) -> Result<Vec<MirrorStatusRow>> {
    let lags = crate::serving::mirrors::lags(app);
    let now = pkgpod_base::now();
    let mut out = Vec::new();
    for r in app.engine.repos()? {
        if r.kind != Kind::Mirror || crate::serving::role(app, c, &r).is_none() {
            continue;
        }
        let m = crate::serving::mirrors::mirror(app, c, &r, "", &lags, now)?;
        out.push(MirrorStatusRow {
            line: mirror_line(app, &m, &r, when),
            job: last_sync(app, &r, None).map(|j| j.id),
        });
    }
    out.sort_by(|a, b| a.line.name.cmp(&b.line.name));
    Ok(out)
}

/// Where the `mirrors.json` of a host lists mirrors of `names` (those
/// the viewer `c` reads): (its address, the host), by host. The hosts of
/// their addresses, and for those without one where such a repository
/// is reached ([`unaddressed`], the console reached at `host`); each
/// only where its list, as `c` gets it, has one of them.
pub(crate) fn status_json(
    app: &App,
    c: &Caller,
    host: &str,
    names: &[String],
) -> Vec<(String, String)> {
    let Ok(table) = app.routes() else {
        return Vec::new();
    };
    let mut hosts: std::collections::BTreeMap<String, String> = Default::default();
    for r in table.routes.iter().filter(|r| names.contains(&r.repo)) {
        hosts
            .entry(r.host.clone())
            .or_insert_with(|| format!("{}://{}", r.scheme(), r.host));
    }
    if names.iter().any(|n| table.unrouted.contains(n)) {
        let origin = unaddressed(app, host, None, true).origin;
        let h = origin.split_once("://").map_or("", |x| x.1).to_string();
        hosts.entry(h).or_insert(origin);
    }
    let path = crate::serving::mirrors::PATH.join("/");
    hosts
        .into_iter()
        .filter(|(h, _)| {
            crate::serving::mirrors::on_host(app, c, h)
                .is_ok_and(|l| l.iter().any(|m| names.contains(&m.name)))
        })
        .map(|(h, origin)| (format!("{origin}/{path}"), h))
        .collect()
}

pub(crate) async fn mirrors_page(State(app): St, v: Viewer, headers: HeaderMap) -> Response {
    let s = v.shell("mirrors").await;
    let (c, host) = (v.caller.clone(), host_of(&headers));
    let page_of = api::blocking(&app, move |app| {
        let rows = mirror_rows(app, &c)?;
        let names: Vec<String> = rows.iter().map(|r| r.line.name.clone()).collect();
        Ok((rows, status_json(app, &c, &host, &names)))
    })
    .await;
    page(
        s.clone(),
        page_of.map(|(rows, json)| render(&MirrorsPage { s, rows, json })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lag in coarse words, coloured by the mirror's `lag_alert_hours`
    /// (24 where it sets none; 0: never bad).
    #[test]
    fn console_mirror_lag_words_and_colours() {
        assert_eq!(lag_words(30), "1 min");
        assert_eq!(lag_words(45 * 60 + 59), "45 min");
        assert_eq!(lag_words(3 * 3600 + 1800), "3 h");
        assert_eq!(lag_words(47 * 3600), "47 h");
        assert_eq!(lag_words(5 * 86400 + 10), "5 days");
        let mirror = |settings: Value| RepoInfo {
            id: 1,
            name: "debian".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: "main".into(),
            storage_path: Default::default(),
            settings,
            current: None,
            created: 0,
        };
        let plain = mirror(json!({}));
        assert_eq!(lag_of(&plain, None), ("not known".to_string(), ""));
        assert_eq!(lag_of(&plain, Some(0)), ("in step".to_string(), "ok"));
        assert_eq!(lag_of(&plain, Some(3 * 3600)).1, "warn");
        assert_eq!(lag_of(&plain, Some(24 * 3600)).1, "bad");
        let soon = mirror(json!({"lag_alert_hours": 2}));
        assert_eq!(lag_of(&soon, Some(3 * 3600)).1, "bad");
        let never = mirror(json!({"lag_alert_hours": 0}));
        assert_eq!(lag_of(&never, Some(30 * 86400)).1, "warn");
        let deb = mirror(json!({
            "dists": ["bookworm", "trixie"],
            "architectures": ["arm64", "amd64"],
            "resign": true,
            "versions": true,
        }));
        assert_eq!(
            mirror_detail(&deb),
            "bookworm, trixie · arm64, amd64 · re-signed · versions kept"
        );
    }
}
