// SPDX-License-Identifier: AGPL-3.0-only

//! A mirror's page: what it copies and how often, in words (the
//! upstream named to who may see it, [`crate::serving::sees_upstream`]);
//! the state of its last sync in a notice, its cause in plain words
//! ([`plain_cause`]); Sync now; its tabs, Syncs first after a failure.

use pkgpod_engine::RepoInfo;

use super::*;

#[derive(Template)]
#[template(path = "repo_mirror.html")]
pub(crate) struct RepoMirrorPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
    pub(crate) x: MirrorView,
}

/// The state of a mirror's last sync, when it is more than "up to
/// date": failed, running, or done with a warning.
pub struct SyncNotice {
    /// bad, info, warn: its colour.
    pub level: &'static str,
    /// Said in bold, then the rest.
    pub lead: String,
    pub text: String,
    /// Its job, and the button's words to open its log.
    pub job: i64,
    pub button: &'static str,
}

/// What a mirror's page says beside its [`RepoHead`].
#[derive(Default)]
pub struct MirrorView {
    /// What it copies and who may install from it, in sentences.
    pub what: String,
    /// How often it syncs, in a sentence (to who may not change it),
    /// and its schedule as cron (a detail, in its title).
    pub schedule: String,
    pub cron: String,
    /// To its admins: the schedules to pick from (the expression, its
    /// words, chosen), and what follows the choice (`; next sync at
    /// 16:00.`).
    pub presets: Vec<(String, String, bool)>,
    pub custom: String,
    pub next: String,
    /// Its size and downloads, in a line.
    pub meta: String,
    pub url: String,
    pub can_sync: bool,
    pub can_admin: bool,
    /// The sync running (or queued) and since when.
    pub running: Option<(i64, String)>,
    pub notice: Option<SyncNotice>,
    pub bar: Vec<BarTab>,
    /// Its last sync failed (the Syncs tab is opened first).
    pub failed: bool,
}

/// A mirror's tabs: its packages as its indexes list them (a file
/// tree's only as files, the list and the tree beside each other), its
/// syncs, its syncs kept as versions where it keeps them, and Settings
/// to its admins. Those not in the bar are still reached by `?tab=`
/// (an empty label): How to install, Sync & change, Settings to the
/// others, Access to its admins.
pub(crate) fn mirror_tabs(r: &RepoInfo, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let list = format!("/r/{n}/packages");
    let tree = format!("/r/{n}/tree?path=");
    let listed = matches!(r.format.as_str(), "deb" | "rpm" | "arch" | "apk");
    let mut v = if listed {
        // deb's list has its own Files toggle; the others' do not.
        let files = if r.format == "deb" { "" } else { "Files" };
        vec![
            tab("packages", "Packages", list),
            tab("browse", files, tree),
        ]
    } else {
        vec![tab("browse", "Files", tree)]
    };
    v.push(tab("syncs", "Syncs", format!("/r/{n}/jobs")));
    if r.versioned_mirror() {
        v.push(tab("versions", "Versions", format!("/r/{n}/versions")));
    }
    let settings = if can_admin { "Settings" } else { "" };
    v.push(tab("settings", settings, format!("/r/{n}/settings")));
    v.push(tab("use", "", format!("/r/{n}/use")));
    v.push(tab("actions", "", format!("/r/{n}/actions")));
    if can_admin {
        v.push(tab("access", "", format!("/r/{n}/access")));
    }
    v
}

/// A mirror's numbers: none; its page says them in sentences
/// ([`mirror_page`]).
pub(crate) async fn mirror_stats(_app: &Arc<App>, _c: &Caller, _r: &RepoInfo) -> Result<Vec<Stat>> {
    Ok(Vec::new())
}

/// What went wrong in a sync, from its summary or a line of its log, in
/// plain words for its page and the home page: "see the log" when it
/// is none of those known. Never the upstream's address.
pub(crate) fn plain_cause(raw: &str) -> &'static str {
    let t = raw.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| t.contains(w));
    if has(&["is for server admins (or upstream_allow)"]) {
        "its upstream's address is not allowed on this server"
    } else if has(&["connection refused"]) {
        "the upstream refused the connection"
    } else if has(&[
        "timed out",
        "timeout",
        "deadline has elapsed",
        "rsync exited 30 ",
        "rsync exited 35 ",
    ]) {
        "the upstream did not answer in time"
    } else if has(&[
        "connection reset",
        "connection closed",
        "connection unexpectedly closed",
        "unexpected eof",
        "broken pipe",
        "rsync exited 12 ",
        "rsync exited 10 ",
    ]) {
        "the upstream closed the connection"
    } else if has(&[
        "dns error",
        "failed to lookup address",
        "name or service not known",
        "temporary failure in name resolution",
        "no address associated",
    ]) {
        "the upstream's name could not be found"
    } else if has(&["certificate"]) {
        "the upstream's certificate did not check out"
    } else if has(&[
        "no signature made by a trusted key",
        "not a clearsigned message",
        "bad signature",
        "signature: ",
    ]) {
        "the upstream's signature did not check out"
    } else if has(&[
        "no release file",
        "neither inrelease nor release",
        "inrelease: http 404",
        "release: http 404",
        "release: http 410",
    ]) {
        "the upstream has no such release"
    } else if has(&["rsync exited 5 "]) {
        "the upstream would not start a transfer"
    } else if has(&["rsync exited 23 ", "rsync exited 24 "]) {
        "some files could not be copied from the upstream"
    } else if has(&["no space left"]) {
        "the disk is full"
    } else if has(&["http 401", "http 403"]) {
        "the upstream refused access"
    } else if has(&["http 500", "http 502", "http 503", "http 504"]) {
        "the upstream answered with an error of its own"
    } else {
        "see the log"
    }
}

/// When past time `t` was, as short as it can be said from `now`:
/// `13:00` today, `yesterday 22:41`, `Mon 04:00` within the week, else
/// the date.
pub(crate) fn at_clock(t: i64, now: i64) -> String {
    let tz = jiff::tz::TimeZone::system();
    let (Ok(at), Ok(n)) = (
        jiff::Timestamp::from_second(t),
        jiff::Timestamp::from_second(now),
    ) else {
        return String::new();
    };
    let at = at.to_zoned_datetime(tz.clone());
    let days = (n.to_zoned_datetime(tz).date() - at.date()).get_days();
    match days {
        0 => at.strftime("%H:%M").to_string(),
        1 => at.strftime("yesterday %H:%M").to_string(),
        2..=6 => at.strftime("%a %H:%M").to_string(),
        _ => at.strftime("%Y-%m-%d %H:%M").to_string(),
    }
}

/// [`at_clock`] beginning a cell: `Today 13:00`, `Yesterday 22:41`.
pub(crate) fn day_clock(t: i64, now: i64) -> String {
    let w = at_clock(t, now);
    if w.len() == 5 {
        format!("Today {w}")
    } else if let Some(rest) = w.strip_prefix("yesterday") {
        format!("Yesterday{rest}")
    } else {
        w
    }
}

/// The schedules a mirror's admin picks from on its page, for schedule
/// `expr` (its minute and first hour kept): every 6 hours, every 12
/// hours, every day, only when asked, and the one it has when it is
/// none of those, each (expression, words as [`cron_words`] says them,
/// chosen); and another (`custom`). One is chosen where it runs when
/// `expr` does, however written (`0 0,6,12,18 * * *` is every 6 hours).
pub(crate) fn schedule_presets(expr: &str) -> Vec<(String, String, bool)> {
    let expr = expr.trim();
    let runs = day_times(expr);
    // Its minute, its first hour, and its hour where it runs once a day;
    // none: every 6 or 12 hours from midnight, every day at 03:00.
    let (m, first, once) = match &runs {
        Some((mins, hours, _)) if mins.len() == 1 && !hours.is_empty() => {
            (mins[0], hours[0], (hours.len() == 1).then_some(hours[0]))
        }
        _ => (0, 0, None),
    };
    let from = format!("{first:02}:{m:02}");
    let daily = format!("{:02}:{m:02}", once.unwrap_or(3));
    let mut out: Vec<(String, String, bool)> = [
        sched_expr("6h", &from),
        sched_expr("12h", &from),
        sched_expr("day", &daily),
        Some(String::new()),
    ]
    .into_iter()
    .map(|e| {
        let e = e.unwrap_or_default();
        let on = e == expr || (!e.is_empty() && runs.is_some() && day_times(&e) == runs);
        let words = match e.as_str() {
            "" => "only when asked".to_string(),
            e => cron_words(e),
        };
        (e, words, on)
    })
    .collect();
    if !out.iter().any(|x| x.2) {
        out.insert(0, (expr.to_string(), cron_words(expr), true));
    }
    out.push(("custom".into(), "another schedule…".into(), false));
    out
}

/// What a sync's report warns of, in words, to who is shown it whole:
/// its first warning (and how many more), or that the upstream published
/// again while it ran; empty when nothing.
pub(crate) fn warned(report: &Value) -> String {
    let warnings: Vec<&str> = report["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    match warnings.as_slice() {
        [] if report["reruns"].as_u64().unwrap_or(0) > 0 => {
            "the upstream published again while the sync ran".into()
        }
        [] => String::new(),
        [one] => one.trim_end_matches('.').to_string(),
        [one, rest @ ..] => format!("{} (and {} more)", one.trim_end_matches('.'), rest.len()),
    }
}

/// What a sync fetched, from its report as the sync wrote it: bytes,
/// and files where it says. An http mirror's `downloaded_bytes`
/// (`downloaded`), a tree's `bytes` (`transferred`), rsync's passes
/// summed (`bytes_transferred`, `files_transferred`); none when it
/// says nothing of it (an rsync that failed before its first pass).
pub(crate) fn fetched_of(report: &Value) -> Option<(u64, Option<i64>)> {
    if let Some(b) = report["downloaded_bytes"].as_u64() {
        return Some((b, report["downloaded"].as_i64()));
    }
    if let Some(b) = report["bytes"].as_u64() {
        return Some((b, report["transferred"].as_i64()));
    }
    let passes = report["passes"].as_array().filter(|p| !p.is_empty())?;
    let sum = |k: &str| passes.iter().filter_map(|p| p[k].as_u64()).sum::<u64>();
    let files = i64::try_from(sum("files_transferred")).ok();
    Some((sum("bytes_transferred"), files))
}

/// What a sync fetched, from its report ([`fetched_of`]): `1.2 GB,
/// 1,402 files`; empty when its report does not say.
pub(crate) fn fetched(report: &Value) -> String {
    let Some((bytes, n)) = fetched_of(report) else {
        return String::new();
    };
    match n {
        Some(n) => format!(
            "{}, {}",
            crate::serving::human(bytes),
            many(n, "file", "files")
        ),
        None => crate::serving::human(bytes),
    }
}

/// Mirror `r`'s page as caller `c` sees it, its top `h` drawn by the
/// repository page; `tab` the tab asked for (none: Syncs after a failed
/// sync, else the first).
pub(crate) async fn mirror_page(
    app: &Arc<App>,
    c: &Caller,
    s: Shell,
    mut h: RepoHead,
    r: &RepoInfo,
    tab: &str,
) -> Result<Response> {
    let downloads = h
        .stats
        .iter()
        .find(|x| x.label == "Downloads, 30 days")
        .and_then(|x| x.value.parse::<i64>().ok())
        .unwrap_or(0);
    let (c2, r2) = (c.clone(), r.clone());
    let (mut x, size) = api::blocking(app, move |app| Ok(mirror_view(app, &c2, &r2))).await?;
    if tab.is_empty()
        && x.failed
        && let Some(t) = h.tabs.iter().find(|t| t.id == "syncs")
    {
        h.active = t.id.to_string();
        h.active_part = t.part.clone();
    }
    x.meta = [
        size,
        format!("{} in 30 days", many(downloads, "download", "downloads")),
    ]
    .into_iter()
    .filter(|w| !w.is_empty())
    .collect::<Vec<_>>()
    .join(", ");
    if !h.signed.is_empty() {
        x.meta
            .push_str(&format!("; signed with the key {}", h.signed));
    }
    x.what = [
        as_sentence(&h.description),
        std::mem::take(&mut x.what),
        visibility_sentence(h.visibility).to_string(),
    ]
    .into_iter()
    .filter(|w| !w.is_empty())
    .collect::<Vec<_>>()
    .join(" ");
    x.url = h.urls.first().cloned().unwrap_or_default();
    let group = |id: &str| -> &'static str {
        match id {
            "access" | "settings" => "settings",
            "browse" | "packages" => "list",
            "syncs" => "syncs",
            "versions" => "versions",
            _ => "",
        }
    };
    let open = group(&h.active);
    x.bar = h
        .tabs
        .iter()
        .filter(|t| !t.label.is_empty())
        .map(|t| BarTab {
            id: t.id,
            label: t.label.clone(),
            part: t.part.clone(),
            count: String::new(),
            on: !open.is_empty() && group(t.id) == open,
        })
        .collect();
    Ok(render(&RepoMirrorPage { s, h, x }))
}

#[derive(Template)]
#[template(path = "mirror_now.html")]
pub(crate) struct MirrorNowPart {
    pub(crate) name: String,
    pub(crate) x: MirrorView,
}

#[derive(Deserialize, Default)]
pub(crate) struct NowQ {
    #[serde(default)]
    pub(crate) job: Option<i64>,
}

/// A mirror's notice again while its sync `job` runs (an out-of-band
/// swap, asked every 5 s by its page); once that sync has ended, its
/// page shown again (HX-Refresh), with what the sync did. Without a job:
/// nothing.
pub(crate) async fn mirror_now(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<NowQ>,
) -> Response {
    let c = v.caller.clone();
    let seen = api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        Ok(match (r.kind, q.job) {
            (Kind::Mirror, Some(_)) => Some((r.name.clone(), mirror_view(app, &c, &r).0)),
            _ => None,
        })
    })
    .await;
    match seen {
        Ok(Some((name, x))) => match (q.job, x.running.as_ref()) {
            (Some(j), Some((id, _))) if j == *id => render(&MirrorNowPart { name, x }),
            _ => {
                let mut r = Html("").into_response();
                r.headers_mut()
                    .insert("HX-Refresh", HeaderValue::from_static("true"));
                r
            }
        },
        Ok(None) => Html("").into_response(),
        Err(e) => err_part(e),
    }
}

/// What mirror `r`'s page says of it to caller `c`, and the size of its
/// last good copy. Blocking.
fn mirror_view(app: &App, c: &Caller, r: &RepoInfo) -> (MirrorView, String) {
    let now = pkgpod_base::now();
    let role = crate::serving::role(app, c, r);
    let can_sync = role >= Some(Role::Write);
    let can_admin = role >= Some(Role::Admin);
    let sees = sees_upstream(app, c, r);
    let source = r.setting_str("source").trim().to_string();
    // What it copies: the upstream to who may see it.
    let what = match (
        sees,
        source.is_empty(),
        r.setting_str("description").is_empty(),
    ) {
        (true, false, true) => format!("A copy of {source}."),
        (true, false, false) => format!("From {source}."),
        (_, _, true) => "A copy of another archive.".to_string(),
        _ => String::new(),
    };
    let what = what.trim().to_string();
    // How often, and when next.
    let expr = r.setting_str("schedule").trim().to_string();
    let next_at = crate::jobs::next_run_at(app, r).map(|t| next_words(&t, now));
    let next = match (&next_at, expr.is_empty()) {
        (_, true) => ".".to_string(),
        (Some(n), false) => format!("; next sync at {n}."),
        (None, false) if crate::jobs::schedules_paused(app) => {
            "; schedules are paused for now.".to_string()
        }
        (None, false) => ".".to_string(),
    };
    let schedule = if expr.is_empty() {
        "Synced only when asked.".to_string()
    } else {
        format!("Refreshed {}{next}", cron_words(&expr))
    };
    let (presets, custom) = if can_admin {
        (schedule_presets(&expr), expr.clone())
    } else {
        (Vec::new(), String::new())
    };
    // Its last sync, and the tree it serves (not its jobs: pruned, and
    // not in a dump).
    let last = last_sync(app, r, None);
    let good = crate::serving::mirrors::served(app, r);
    let size = good
        .as_ref()
        .and_then(|g| g.bytes)
        .map(crate::serving::human)
        .unwrap_or_default();
    let copy_from = good.as_ref().map(|g| at_clock(g.at, now));
    let behind = crate::serving::mirrors::lags(app)
        .remove(&r.id)
        .and_then(|l| l.behind(now))
        .filter(|s| *s > 0);
    let mut running = None;
    let mut failed = false;
    let notice = last.as_ref().and_then(|j| {
        let whole = whole_to(app, c, r, &j.kind);
        let started = j.started.unwrap_or(j.created);
        match j.state.as_str() {
            "running" | "queued" => {
                let since = at_clock(started, now);
                running = Some((j.id, since.clone()));
                let step = if j.state == "queued" {
                    "; it starts when a slot is free".to_string()
                } else if whole {
                    let at = crate::console::live_job(app, j, false).at;
                    if at.is_empty() {
                        String::new()
                    } else {
                        format!(": {at} copied")
                    }
                } else {
                    String::new()
                };
                let clients = match &copy_from {
                    Some(t) => {
                        format!(
                            " Clients get the copy from {t} until this one is checked and complete."
                        )
                    }
                    None => " Clients get nothing from it until this one is checked and complete."
                        .to_string(),
                };
                Some(SyncNotice {
                    level: "info",
                    lead: if j.state == "queued" {
                        "Waiting to sync".into()
                    } else {
                        "Syncing".into()
                    },
                    text: format!(" since {since}{step}.{clients}"),
                    job: j.id,
                    button: "Watch the log",
                })
            }
            "ok" => {
                let w = if whole {
                    warned(&j.report)
                } else {
                    String::new()
                };
                if w.is_empty() {
                    return None;
                }
                let next = match &next_at {
                    Some(n) => format!("comes at the next sync, at {n}"),
                    None => "comes at the next sync".into(),
                };
                Some(SyncNotice {
                    level: "warn",
                    lead: "Up to date, with a warning".into(),
                    text: format!(
                        ": {w}. Clients get a complete, checked copy. Anything newer {next}."
                    ),
                    job: j.id,
                    button: "See the log",
                })
            }
            state => {
                failed = true;
                let lead = match state {
                    "cancelled" => "The last sync was stopped",
                    "stopped" => "The last sync stopped with the server",
                    _ => "The last sync failed",
                };
                let cause = match plain_cause(&j.summary) {
                    _ if state != "failed" || !whole => String::new(),
                    "see the log" => String::new(),
                    c => format!(": {c}"),
                };
                let ended = since(j.finished.unwrap_or(j.created), now);
                let clients = match (&copy_from, behind) {
                    (Some(t), Some(b)) => format!(
                        "Clients still get the copy from {t}, now {} behind the upstream.",
                        took(b)
                    ),
                    (Some(t), None) => format!("Clients still get the copy from {t}."),
                    (None, _) => "Clients get nothing from it until a sync succeeds.".into(),
                };
                let again = match (&next_at, can_sync) {
                    (Some(n), true) => format!(" The next sync starts at {n}, or sync now."),
                    (Some(n), false) => format!(" The next sync starts at {n}."),
                    (None, true) => " Sync now to try again.".into(),
                    (None, false) => String::new(),
                };
                Some(SyncNotice {
                    level: "bad",
                    lead: lead.into(),
                    text: format!(" {ended}{cause}. {clients}{again}"),
                    job: j.id,
                    button: "See the log",
                })
            }
        }
    });
    // Who has not logged in is told what it is and how to install from
    // it, not how its syncs go: no notice, no sync to follow.
    let (running, notice, failed) = match c.is_anonymous() {
        true => (None, None, false),
        false => (running, notice, failed),
    };
    (
        MirrorView {
            what,
            schedule,
            presets,
            custom,
            next,
            can_sync,
            can_admin,
            running,
            notice,
            failed,
            cron: expr,
            ..MirrorView::default()
        },
        size,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What syncs fail with (their summaries and log lines, as each kind
    /// of mirror writes them), in plain words, never the upstream's
    /// address; what is not known is left to the log.
    #[test]
    fn console_mirror_sync_causes_in_plain_words() {
        for (raw, want) in [
            (
                "stable: ERROR InRelease: error sending request for url \
                 (http://127.0.0.1:9/dists/stable/InRelease): client error (Connect): \
                 tcp connect error: Connection refused (os error 111)",
                "the upstream refused the connection",
            ),
            (
                "rsync exited 12 (error in rsync protocol data stream): \
                 rsync: connection unexpectedly closed (0 bytes received so far) [Receiver]",
                "the upstream closed the connection",
            ),
            (
                "noble: ERROR Packages.xz: connection reset by peer",
                "the upstream closed the connection",
            ),
            (
                "noble: ERROR InRelease: operation timed out",
                "the upstream did not answer in time",
            ),
            (
                "rsync exited 30 (timeout in data send/receive): rsync error",
                "the upstream did not answer in time",
            ),
            (
                "jammy: ERROR neither InRelease nor Release: InRelease: HTTP 404",
                "the upstream has no such release",
            ),
            (
                "noble: ERROR InRelease: no signature made by a trusted key",
                "the upstream's signature did not check out",
            ),
            (
                "rsync exited 5 (error starting client-server protocol): @ERROR: \
                 Unknown module 'debian'",
                "the upstream would not start a transfer",
            ),
            (
                "rsync exited 23 (partial transfer due to error): some files failed",
                "some files could not be copied from the upstream",
            ),
            (
                "error sending request: dns error: failed to lookup address information: \
                 Name or service not known",
                "the upstream's name could not be found",
            ),
            (
                "the source: 127.0.0.1: an internal address is for server admins \
                 (or upstream_allow)",
                "its upstream's address is not allowed on this server",
            ),
            (
                "noble: ERROR Packages.gz: HTTP 503",
                "the upstream answered with an error of its own",
            ),
            ("1 file(s) gone upstream", "see the log"),
            ("", "see the log"),
        ] {
            assert_eq!(plain_cause(raw), want, "{raw}");
        }
    }

    /// The schedules an admin picks from keep the minute and the hour of
    /// the mirror's; one that is none of them is said in words, chosen.
    #[test]
    fn console_mirror_schedule_presets() {
        let p = schedule_presets("15 */6 * * *");
        let on: Vec<&str> = p.iter().filter(|x| x.2).map(|x| x.1.as_str()).collect();
        assert_eq!(on, ["at 00:15, 06:15, 12:15, 18:15"]);
        assert_eq!(
            p[1],
            ("15 */12 * * *".into(), "at 00:15, 12:15".into(), false)
        );
        assert_eq!(p[2], ("15 3 * * *".into(), "daily at 03:15".into(), false));
        let p = schedule_presets("0 */6 * * *");
        assert_eq!(p[0].1, "every 6 hours: 00, 06, 12, 18");
        assert_eq!(p.last().unwrap().0, "custom");
        let p = schedule_presets("30 4 * * *");
        assert!(p[2].2 && p[2].0 == "30 4 * * *", "{p:?}");
        let p = schedule_presets("0 4 * * 1");
        assert_eq!(
            p[0],
            ("0 4 * * 1".into(), "every Monday at 04:00".into(), true)
        );
        let p = schedule_presets("");
        assert!(p.iter().any(|x| x.1 == "only when asked" && x.2), "{p:?}");
        for none in ["", "0 4 1 * *"] {
            let p = schedule_presets(none);
            let at = |i: usize| (p[i].0.as_str(), p[i].1.as_str());
            let i = usize::from(!none.is_empty());
            assert_eq!(at(i), ("0 */6 * * *", "every 6 hours: 00, 06, 12, 18"));
            assert_eq!(at(i + 1), ("0 */12 * * *", "every 12 hours: 00, 12"));
            assert_eq!(at(i + 2), ("0 3 * * *", "daily at 03:00"));
        }
        // Chosen by when it runs, however written.
        let p = schedule_presets("0 0,6,12,18 * * *");
        assert!(p[0].2 && p[0].0 == "0 */6 * * *", "{p:?}");
        let p = schedule_presets("30 1,7,13,19 * * *");
        assert!(p[0].2 && p[0].0 == "30 1/6 * * *", "{p:?}");
        let p = schedule_presets("0 4,16 * * *");
        assert!(p[1].2 && p[1].0 == "0 4/12 * * *", "{p:?}");
        let p = schedule_presets("0 4,5 * * *");
        assert_eq!(p[0], ("0 4,5 * * *".into(), "at 04:00, 05:00".into(), true));
    }

    #[test]
    fn console_mirror_fetched_and_warned_in_words() {
        let r = json!({"downloaded": 1402, "downloaded_bytes": 1_288_490_189u64});
        assert_eq!(fetched(&r), "1.2 GiB, 1,402 files");
        // A tree's (over http) and rsync's, as their syncs write them.
        let tree = pkgpod_mirror::files::FilesReport {
            transferred: 1,
            bytes: 10,
            ..Default::default()
        };
        assert_eq!(
            fetched(&serde_json::to_value(&tree).unwrap()),
            "10 B, 1 file"
        );
        let pass = |files: u64, bytes: u64| pkgpod_mirror::rsync::Pass {
            files_transferred: files,
            bytes_transferred: bytes,
            ..Default::default()
        };
        let rsync = pkgpod_mirror::rsync::RsyncReport {
            passes: vec![pass(2, 1 << 30), pass(1, 0)],
            ..Default::default()
        };
        assert_eq!(
            fetched(&serde_json::to_value(&rsync).unwrap()),
            "1.0 GiB, 3 files"
        );
        // An rsync that failed before its first pass says nothing.
        let none = pkgpod_mirror::rsync::RsyncReport::default();
        assert_eq!(fetched(&serde_json::to_value(&none).unwrap()), "");
        assert_eq!(fetched(&Value::Null), "");
        assert_eq!(warned(&json!({"warnings": [], "reruns": 0})), "");
        assert_eq!(
            warned(&json!({"warnings": [], "reruns": 1})),
            "the upstream published again while the sync ran"
        );
        assert_eq!(
            warned(&json!({"warnings": ["a.", "b", "c"]})),
            "a (and 2 more)"
        );
    }
}
