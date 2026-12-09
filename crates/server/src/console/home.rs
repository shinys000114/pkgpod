// SPDX-License-Identifier: AGPL-3.0-only

//! The home page (`/`, and `/repos`): the repositories the viewer may
//! read, each one's state in a sentence, and above them what needs the
//! viewer of theirs ([`attention()`]); on a server without any, where to
//! start.

use pkgpod_engine::RepoInfo;

use super::*;

/// A repository's state on the home page: a sentence, its colour (ok,
/// warn, run, bad; empty: none), and a link to see more (none when the
/// link's words are empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sentence {
    pub text: String,
    pub state: &'static str,
    pub href: String,
    pub link: &'static str,
}

impl Sentence {
    fn plain(text: impl Into<String>, state: &'static str) -> Sentence {
        Sentence {
            text: text.into(),
            state,
            href: String::new(),
            link: "",
        }
    }

    fn linked(
        text: impl Into<String>,
        state: &'static str,
        href: String,
        link: &'static str,
    ) -> Sentence {
        Sentence {
            text: text.into(),
            state,
            href,
            link,
        }
    }
}

/// A repository on the home page.
pub struct HomeRow {
    pub name: String,
    pub format: String,
    pub format_title: String,
    /// hosted, mirror, proxy, group; and as the Kind column says it.
    pub kind: String,
    pub kind_title: &'static str,
    /// Who may read it, as enforced: public, internal or private.
    pub visibility: String,
    /// Its description; a mirror without one, what it copies and how
    /// often (its schedule as cron in `sub_title`, a detail).
    pub sub: String,
    pub sub_title: String,
    /// Its first address, to copy.
    pub copy: String,
    pub state: Sentence,
    /// Its state follows its syncs on the page (a mirror whose storage
    /// is online).
    pub follow: bool,
    /// How many packages, how many members; a mirror's or a proxy's size.
    pub contents: String,
}

#[derive(Template)]
#[template(path = "home.html")]
pub(crate) struct HomePage {
    pub(crate) s: Shell,
    pub(crate) rows: Vec<HomeRow>,
    /// The kinds in the list (kind, its tab's name, how many), for its
    /// tabs.
    pub(crate) kinds: Vec<(String, String, usize)>,
    /// The formats in the list (id, title, how many), for its filter
    /// when there are two or more.
    pub(crate) formats: Vec<(String, String, usize)>,
    /// Whether one is a mirror: the list links the mirrors' status.
    pub(crate) mirrors: bool,
}

pub(crate) async fn home(st: St, AnonOk(v): AnonOk, headers: HeaderMap) -> Response {
    let s = v.shell("repos").await;
    page(s, home_of(st, v, headers).await)
}

async fn home_of(State(app): St, v: Viewer, headers: HeaderMap) -> Result<Response> {
    let list = json_of(api::repos(State(app.clone()), v.who()).await)?;
    let (c, host) = (v.caller.clone(), host_of(&headers));
    let rows = api::blocking(&app, move |app| home_rows(app, &c, &list, &host)).await?;
    let mut kinds: Vec<(String, String, usize)> = Vec::new();
    let mut formats: Vec<(String, String, usize)> = Vec::new();
    for r in &rows {
        match kinds.iter_mut().find(|k| k.0 == r.kind) {
            Some(k) => k.2 += 1,
            None => kinds.push((r.kind.clone(), kind_tab(&r.kind), 1)),
        }
        match formats.iter_mut().find(|f| f.0 == r.format) {
            Some(f) => f.2 += 1,
            None => formats.push((r.format.clone(), r.format_title.clone(), 1)),
        }
    }
    kinds.sort_by_key(|k| kind_rank(&k.0));
    formats.sort_by_key(|f| f.1.to_lowercase());
    Ok(render(&HomePage {
        s: v.shell("repos").await,
        mirrors: !v.guest() && rows.iter().any(|r| r.kind == "mirror"),
        rows,
        kinds,
        formats,
    }))
}

/// The rows of `list` (the repositories as [`api::repos`] shows them
/// to `c`), reached at `host`. Blocking: its database reads.
fn home_rows(app: &App, c: &Caller, list: &Value, host: &str) -> Result<Vec<HomeRow>> {
    let now = pkgpod_base::now();
    // Each repository's package names and files, as its page counts them.
    let counts: HashMap<String, (i64, i64)> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT r.name, COUNT(DISTINCT c.name), COUNT(c.path) FROM repos r
             LEFT JOIN catalog c ON c.repo = r.id GROUP BY r.id",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
            .collect::<rusqlite::Result<_>>()
    })?;
    let cached = app.engine.cache_counts()?;
    // Storages offline, and why (said to server admins).
    let offline: HashMap<String, String> = app
        .engine
        .storage_list()?
        .into_iter()
        .filter_map(|s| Some((s.name, s.offline?)))
        .collect();
    let titles: HashMap<String, String> = app
        .engine
        .formats()
        .map(|f| (f.id().to_string(), f.title().to_string()))
        .collect();
    // Where those without an address are, as Settings says it.
    let at = Unaddressing::read(app, host);
    // The proxies whose upstream fails ([`crate::serving::health`]).
    let failing: HashSet<i64> = app.upstreams.failing().into_iter().map(|f| f.0).collect();
    let mut rows = Vec::new();
    for r in list.as_array().into_iter().flatten() {
        let Ok(info) = app.engine.repo(&s(&r["name"])) else {
            continue;
        };
        let (name, format) = (info.name.clone(), info.format.clone());
        let mut sub = s(&r["settings"]["description"]);
        let mut sub_title = String::new();
        let (mut state, contents) = match info.kind {
            Kind::Hosted => (
                hosted_sentence(r["updated"].as_i64(), &s(&r["updated_by"]), now),
                {
                    let (names, files) = counts.get(&name).copied().unwrap_or_default();
                    held_words(&format, names, files)
                },
            ),
            Kind::Mirror => {
                if sub.is_empty() {
                    sub = mirror_blurb(app, c, &info);
                    sub_title = info.setting_str("schedule").trim().to_string();
                }
                mirror_row(app, c, &info, now)
            }
            Kind::Proxy => {
                let (n, bytes, used) = cached.get(&name).copied().unwrap_or_default();
                let kept = match n {
                    0 => "nothing kept".to_string(),
                    _ => format!("{} kept", crate::serving::human(bytes)),
                };
                (proxy_state(app, c, &info, used, now), kept)
            }
            Kind::Group => {
                // Those the viewer may see, and how many others.
                let shown = strs(&r["settings"]["members"]);
                let hidden = r["hidden"]["members"].as_u64().unwrap_or(0) as usize;
                let n = shown.len() + hidden;
                let members = match n {
                    0 => "no members".to_string(),
                    1 => "1 member".to_string(),
                    n => format!("{n} members"),
                };
                // Its proxy members whose upstream fails, counted of
                // those the viewer sees (`shown`); none to who has not
                // logged in, whom a proxy's page does not tell either.
                let bad = match failing.is_empty() || c.is_anonymous() {
                    true => 0,
                    false => shown
                        .iter()
                        .filter_map(|m| app.engine.repo(pkgpod_engine::group::member_repo(m)).ok())
                        .filter(|m| failing.contains(&m.id) && !m.setting_bool("offline"))
                        .count(),
                };
                let state = match bad {
                    0 => group_sentence(&shown, hidden),
                    n => Sentence::linked(
                        format!("{n} member{} failing", if n == 1 { "" } else { "s" }),
                        "warn",
                        format!("/r/{name}"),
                        "See which",
                    ),
                };
                (state, members)
            }
        };
        let mut follow = info.kind == Kind::Mirror && !c.is_anonymous();
        if c.is_anonymous() {
            // Its state in words alone: what it links (a sync, the
            // requests to its upstream) asks to log in.
            state.href.clear();
            state.link = "";
        }
        if offline.contains_key(&info.storage) {
            follow = false;
            state = if c.is_admin() {
                Sentence::linked(
                    "Storage offline",
                    "bad",
                    "/admin/server/storage".into(),
                    "See why",
                )
            } else {
                Sentence::plain("Storage offline, back when a server admin brings it", "bad")
            };
        }
        rows.push(HomeRow {
            copy: strs(&r["settings"]["urls"])
                .into_iter()
                .next()
                .unwrap_or_else(|| format!("{}/{name}/", at.of(Some(&name), true).origin)),
            format_title: titles
                .get(&format)
                .cloned()
                .unwrap_or_else(|| format.clone()),
            kind: info.kind.as_str().to_string(),
            kind_title: kind_title(info.kind),
            // As it is read: a group's as its least open member.
            visibility: s(r.get("effective_visibility").unwrap_or(&r["visibility"])),
            sub,
            sub_title,
            state,
            follow,
            contents,
            format,
            name,
        });
    }
    Ok(rows)
}

/// A kind as the Kind column says it.
fn kind_title(k: Kind) -> &'static str {
    match k {
        Kind::Hosted => "Hosted",
        Kind::Mirror => "Mirror",
        Kind::Proxy => "Proxy",
        Kind::Group => "Group",
    }
}

/// What a hosted repository holds, as its page says it: a files
/// repository's files, a registry's images, else its packages by name
/// (one package in 22 files is 1 package), grouped by thousands.
pub(crate) fn held_words(format: &str, names: i64, files: i64) -> String {
    match format {
        "files" if files > 0 => many(files, "file", "files"),
        _ if names == 0 || files == 0 => count_words(format, 0),
        "oci" => many(names, "image", "images"),
        _ => many(names, "package", "packages"),
    }
}

/// A hosted repository's state: when its current version was made and
/// by whom.
pub(crate) fn hosted_sentence(updated: Option<i64>, by: &str, now: i64) -> Sentence {
    match updated {
        None => Sentence::plain("Nothing uploaded yet", ""),
        Some(t) if by.is_empty() => Sentence::plain(format!("Updated {}", since(t, now)), "ok"),
        Some(t) => Sentence::plain(format!("Updated {} by {by}", since(t, now)), "ok"),
    }
}

/// Proxy `r`'s state, as `c` is shown it, at `now`: whether it is
/// offline, whether its upstream answers ([`crate::serving::health`]:
/// its host to who may see it; not to who has not logged in), and when
/// it last served what it keeps (`used`, 0: never).
pub(crate) fn proxy_state(app: &App, c: &Caller, r: &RepoInfo, used: i64, now: i64) -> Sentence {
    if r.setting_bool("offline") {
        let used = match used {
            0 => "not used yet".to_string(),
            t => format!("used {}", since(t, now)),
        };
        return Sentence::plain(format!("Offline, {used}"), "warn");
    }
    // Whether its upstream answers is not said to who has not logged
    // in: when it last served what it keeps is.
    let failing = match c.is_anonymous() {
        true => None,
        false => app.upstreams.state(r.id).failing_since,
    };
    let Some(t) = failing else {
        return proxy_sentence(used, now);
    };
    let at = super::repo_proxy::clock_words(t, now);
    let host = crate::serving::proxy::upstream_host(r);
    if sees_upstream(app, c, r) {
        let who = match host.as_str() {
            "" => "The upstream",
            h => h,
        };
        return Sentence::linked(
            format!("{who} not answering since {at}"),
            "bad",
            format!("/r/{}?tab=requests", r.name),
            "See why",
        );
    }
    Sentence::linked(
        format!("The upstream is not answering since {at}"),
        "bad",
        format!("/r/{}", r.name),
        "See why",
    )
}

/// A proxy's state where its upstream answers: when it last served
/// what it keeps (`used`, 0: never).
pub(crate) fn proxy_sentence(used: i64, now: i64) -> Sentence {
    match used {
        0 => Sentence::plain("Not used yet", ""),
        t => Sentence::plain(format!("Up, used {}", since(t, now)), "ok"),
    }
}

/// A group's state: the members it reads, in order, as far as the
/// viewer may see them (`hidden` more it may not).
pub(crate) fn group_sentence(shown: &[String], hidden: usize) -> Sentence {
    let more = match hidden {
        0 => String::new(),
        n if shown.is_empty() => {
            return Sentence::plain(
                format!(
                    "Reads {n} repositor{} you may not see",
                    if n == 1 { "y" } else { "ies" }
                ),
                "",
            );
        }
        n => format!(", and {n} more"),
    };
    let text = match shown {
        [] => "Reads nothing yet".to_string(),
        [one] => format!("Reads {one}"),
        [rest @ .., last] => format!("Reads {}, then {last}", rest.join(", ")),
    };
    Sentence::plain(format!("{text}{more}"), "")
}

/// A mirror's state in a sentence, from its last sync `last` (with
/// `warnings` as the viewer is shown them), when the tree it serves
/// synced (`good`: [`crate::serving::mirrors::served`]) and when it
/// syncs next (`next`). With no sync listed (pruned, or an import's),
/// what it serves alone ([`synced_sentence`]).
pub(crate) fn mirror_sentence(
    last: Option<&crate::jobs::Job>,
    good: Option<i64>,
    warnings: usize,
    next: Option<&str>,
    now: i64,
) -> Sentence {
    let Some(j) = last else {
        return synced_sentence(good, next, now);
    };
    let job = format!("/jobs/{}", j.id);
    let ended = since(j.finished.unwrap_or(j.created), now);
    match j.state.as_str() {
        "running" => Sentence::linked(
            format!(
                "Syncing, started {}",
                since(j.started.unwrap_or(j.created), now)
            ),
            "run",
            job,
            "Watch",
        ),
        "queued" => Sentence::linked("Sync queued", "run", job, "Watch"),
        "ok" if warnings > 0 => Sentence::linked(
            format!(
                "Up to date, {warnings} warning{}",
                if warnings == 1 { "" } else { "s" }
            ),
            "warn",
            job,
            "See it",
        ),
        "ok" => Sentence::plain(
            match next {
                Some(n) => format!("Up to date, next at {n}"),
                None => "Up to date".into(),
            },
            "ok",
        ),
        "cancelled" => Sentence::linked(format!("Sync cancelled {ended}"), "bad", job, "See why"),
        "stopped" => Sentence::linked(
            format!("Sync stopped with the server {ended}"),
            "bad",
            job,
            "See why",
        ),
        _ => Sentence::linked(format!("Sync failed {ended}"), "bad", job, "See why"),
    }
}

/// What a sync's report warns of: its warnings, and the upstream that
/// published again while it ran.
fn warning_count(report: &Value) -> usize {
    report["warnings"].as_array().map_or(0, Vec::len)
        + usize::from(report["reruns"].as_u64().unwrap_or(0) > 0)
}

/// Mirror `r`'s state ([`mirror_sentence`]) and its size, as of the
/// tree it serves ([`crate::serving::mirrors::served`]), as caller `c`
/// is shown them: the warnings to who is shown the sync whole
/// ([`crate::jobs::whole_to`]); to who has not logged in, its last good
/// sync alone ([`synced_sentence`]). The home page's row and
/// [`repo_syncs`] alike.
pub(crate) fn mirror_row(app: &App, c: &Caller, r: &RepoInfo, now: i64) -> (Sentence, String) {
    let last = last_sync(app, r, None);
    let good = crate::serving::mirrors::served(app, r);
    let size = good
        .as_ref()
        .and_then(|g| g.bytes)
        .map(crate::serving::human)
        .unwrap_or_default();
    let good = good.map(|g| g.at);
    let next = crate::jobs::next_run_at(app, r).map(|t| next_words(&t, now));
    if c.is_anonymous() {
        return (synced_sentence(good, next.as_deref(), now), size);
    }
    let warnings = last
        .as_ref()
        .filter(|j| j.state == "ok" && whole_to(app, c, r, &j.kind))
        .map_or(0, |j| warning_count(&j.report));
    (
        mirror_sentence(last.as_ref(), good, warnings, next.as_deref(), now),
        size,
    )
}

/// A mirror's state to who has not logged in, as its page tells them
/// ([`super::repo_mirror`]): when the tree it serves synced (`good`)
/// and when it syncs next (`next`); nothing of a sync that failed or
/// runs.
pub(crate) fn synced_sentence(good: Option<i64>, next: Option<&str>, now: i64) -> Sentence {
    match (good, next) {
        (Some(t), next) => {
            let next = next.map(|n| format!(", next at {n}")).unwrap_or_default();
            Sentence::plain(format!("Synced {}{next}", since(t, now)), "ok")
        }
        (None, Some(n)) => Sentence::plain(format!("Not synced yet, first at {n}"), ""),
        (None, None) => Sentence::plain("Not synced yet", ""),
    }
}

/// When a schedule runs next, as short as it can be said from `now`:
/// `18:00` today, `Thu 04:00` within the week, else the date.
pub(crate) fn next_words(t: &jiff::ZonedDateTime, now: i64) -> String {
    let today = jiff::Timestamp::from_second(now)
        .map(|n| n.to_zoned_datetime(t.time_zone().clone()).date())
        .ok();
    let days = today.map_or(i64::MAX, |d| (t.date() - d).get_days() as i64);
    match days {
        0 => t.strftime("%H:%M").to_string(),
        1..=6 => t.strftime("%a %H:%M").to_string(),
        _ => t.strftime("%Y-%m-%d %H:%M").to_string(),
    }
}

/// A mirror's line under its name when it has no description: the host
/// it copies (to who may see its upstream, [`crate::serving::sees_upstream`])
/// and how often.
fn mirror_blurb(app: &App, c: &Caller, r: &RepoInfo) -> String {
    let host = if sees_upstream(app, c, r) {
        crate::serving::mirrors::upstream_host(r, r.setting_str("source").trim())
    } else {
        String::new()
    };
    let what = match host.as_str() {
        "" => "Mirror".to_string(),
        h => format!("Copy of {h}"),
    };
    match r.setting_str("schedule").trim() {
        "" => format!("{what}, synced when asked"),
        e => format!("{what}, {}", cron_words(e)),
    }
}

/// When schedule `expr` runs in a day, where it goes by the time of
/// day and the weekday alone: its minutes, its hours and its weekdays
/// (bit 0: Sunday; 0x7f: every day).
pub(crate) fn day_times(expr: &str) -> Option<(Vec<u32>, Vec<u32>, u8)> {
    let (m, h, days) = crate::jobs::cron::Cron::parse(expr.trim()).ok()?.times()?;
    let set = |bits: u64, of: u32| (0..of).filter(|i| bits & (1 << i) != 0).collect();
    Some((set(m, 60), set(u64::from(h), 24), days))
}

/// The step `n` of `v` (in order, in `0..of`) where it is every `n`
/// from its first, round the whole of `of`: `0, 6, 12, 18` of 24 is 6.
pub(crate) fn spaced(v: &[u32], of: u32) -> Option<u32> {
    let k = v.len() as u32;
    if k < 2 || !of.is_multiple_of(k) {
        return None;
    }
    let n = of / k;
    let even = v.iter().zip(0..).all(|(x, i)| *x == v[0] + i * n);
    (v[0] < n && even).then_some(n)
}

/// A schedule in words, the one way every page says it: `every 6
/// hours: 00, 06, 12, 18`, `daily at 02:00`, `at 01:30, 07:30, 13:30,
/// 19:30`, `every Monday at 04:00`, `every hour`, `every 15 minutes`;
/// one it does not say plainly (by the day of the month, say), as
/// written. Pages give the cron itself as a detail.
pub(crate) fn cron_words(expr: &str) -> String {
    let e = expr.trim();
    let Some((mins, hours, days)) = day_times(e) else {
        return e.to_string();
    };
    const DAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    let list = |f: &dyn Fn(&u32) -> String| hours.iter().map(f).collect::<Vec<_>>().join(", ");
    let in_day = match (&mins[..], hours.len()) {
        (m, 24) if m.len() == 60 => "every minute".to_string(),
        ([0], 24) => "every hour".to_string(),
        ([m], 24) => format!("every hour at :{m:02}"),
        (m, 24) => match spaced(m, 60) {
            Some(n) => format!("every {n} minutes"),
            None => return e.to_string(),
        },
        ([m], 1) => format!("at {:02}:{m:02}", hours[0]),
        ([0], k) if k <= 8 && spaced(&hours, 24).is_some() => {
            format!("every {} hours: {}", 24 / k, list(&|h| format!("{h:02}")))
        }
        ([m], k) if k <= 8 => format!("at {}", list(&|h| format!("{h:02}:{m:02}"))),
        ([m], k) => match spaced(&hours, 24) {
            Some(n) => format!("every {n} hours from {:02}:{m:02}", hours[0]),
            None => format!("{k} times a day, from {:02}:{m:02}", hours[0]),
        },
        _ => return e.to_string(),
    };
    let one_time = mins.len() == 1 && hours.len() == 1;
    match days {
        0x7f if one_time => format!("daily {in_day}"),
        0x7f => in_day,
        d if d.count_ones() == 1 => {
            let day = DAYS[d.trailing_zeros() as usize];
            match one_time {
                true => format!("every {day} {in_day}"),
                false => format!("{in_day}, on {day}s"),
            }
        }
        0x3e => format!("{in_day}, on weekdays"),
        _ => e.to_string(),
    }
}

/// The mirrors' states the viewer may read, by name ([`mirror_row`]),
/// for the home page to follow without reloading.
pub(crate) async fn repo_syncs(State(app): St, v: Viewer) -> Result<Response> {
    let c = v.caller.clone();
    let out = api::blocking(&app, move |app| {
        let now = pkgpod_base::now();
        let mut out = serde_json::Map::new();
        for r in app.engine.repos()? {
            if r.kind != Kind::Mirror || crate::serving::role(app, &c, &r).is_none() {
                continue;
            }
            let (st, size) = mirror_row(app, &c, &r, now);
            out.insert(
                r.name.clone(),
                json!({"text": st.text, "state": st.state, "href": st.href, "link": st.link, "contents": size}),
            );
        }
        Ok(Value::Object(out))
    })
    .await?;
    let mut r = axum::Json(out).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Home counts what a repository's page counts: packages by name,
    /// a files repository's files, a registry's images.
    #[test]
    fn console_home_counts_as_the_page_does() {
        assert_eq!(held_words("deb", 1, 22), "1 package");
        assert_eq!(held_words("pypi", 1204, 3000), "1,204 packages");
        assert_eq!(held_words("files", 2310, 2310), "2,310 files");
        assert_eq!(held_words("files", 1, 1), "1 file");
        assert_eq!(held_words("oci", 2, 5), "2 images");
        assert_eq!(held_words("npm", 0, 0), "empty");
        assert_eq!(held_words("files", 0, 0), "empty");
    }

    #[test]
    fn schedules_in_words() {
        // As the owner asked them said, whichever way the cron is written.
        for (cron, words) in [
            ("0 0,6,12,18 * * *", "every 6 hours: 00, 06, 12, 18"),
            ("0 */6 * * *", "every 6 hours: 00, 06, 12, 18"),
            ("0 2 * * *", "daily at 02:00"),
            ("30 1,7,13,19 * * *", "at 01:30, 07:30, 13:30, 19:30"),
            ("30 1/6 * * *", "at 01:30, 07:30, 13:30, 19:30"),
            ("0 1/12 * * *", "every 12 hours: 01, 13"),
            ("15 */1 * * *", "every hour at :15"),
            ("@hourly", "every hour"),
            ("@daily", "daily at 00:00"),
            ("*/15 * * * *", "every 15 minutes"),
            ("* * * * *", "every minute"),
            ("30 18 * * 1", "every Monday at 18:30"),
            ("0 3 * * 7", "every Sunday at 03:00"),
            ("0 */6 * * 1", "every 6 hours: 00, 06, 12, 18, on Mondays"),
            ("0 9 * * 1-5", "at 09:00, on weekdays"),
            ("0 4,16 * * *", "every 12 hours: 04, 16"),
            ("0 4,5 * * *", "at 04:00, 05:00"),
            ("0 7/6 * * *", "at 07:00, 13:00, 19:00"),
            ("0 */5 * * *", "at 00:00, 05:00, 10:00, 15:00, 20:00"),
            ("0 */2 * * *", "every 2 hours from 00:00"),
            ("0 0-9 * * *", "10 times a day, from 00:00"),
            // Not said plainly: as written.
            ("0 4 1 * *", "0 4 1 * *"),
            ("0 4 * 1 *", "0 4 * 1 *"),
            ("0,30 4 * * *", "0,30 4 * * *"),
            ("7,8 * * * *", "7,8 * * * *"),
            ("0 4 * * 1,3", "0 4 * * 1,3"),
            (" not a schedule ", "not a schedule"),
        ] {
            assert_eq!(cron_words(cron), words, "{cron}");
        }
    }

    fn job(state: &str, started: i64, finished: Option<i64>) -> crate::jobs::Job {
        crate::jobs::Job {
            id: 7,
            repo: "hello".into(),
            kind: "sync".into(),
            state: state.into(),
            actor: "scheduler".into(),
            retry_of: None,
            created: started,
            started: Some(started),
            finished,
            summary: String::new(),
            report: Value::Null,
        }
    }

    #[test]
    fn rows_in_a_sentence() {
        let now = 1_000_000;
        let s = |x: Sentence| (x.text, x.state, x.link);
        assert_eq!(
            s(hosted_sentence(Some(now - 7200), "ci-bot", now)),
            ("Updated 2 h ago by ci-bot".into(), "ok", "")
        );
        assert_eq!(hosted_sentence(None, "", now).text, "Nothing uploaded yet");
        assert_eq!(
            s(proxy_sentence(now - 300, now)),
            ("Up, used 5 min ago".into(), "ok", "")
        );
        assert_eq!(proxy_sentence(0, now).text, "Not used yet");
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            group_sentence(&names(&["a", "b"]), 0).text,
            "Reads a, then b"
        );
        assert_eq!(
            group_sentence(&names(&["a", "b", "c"]), 0).text,
            "Reads a, b, then c"
        );
        assert_eq!(
            group_sentence(&names(&["a"]), 2).text,
            "Reads a, and 2 more"
        );
        assert_eq!(
            group_sentence(&[], 1).text,
            "Reads 1 repository you may not see"
        );
        assert_eq!(group_sentence(&[], 0).text, "Reads nothing yet");

        let failed = mirror_sentence(
            Some(&job("failed", now - 11000, Some(now - 10800))),
            None,
            0,
            None,
            now,
        );
        assert_eq!(
            s(failed.clone()),
            ("Sync failed 3 h ago".into(), "bad", "See why")
        );
        assert_eq!(failed.href, "/jobs/7");
        let running = mirror_sentence(Some(&job("running", now - 720, None)), None, 0, None, now);
        assert_eq!(
            s(running),
            ("Syncing, started 12 min ago".into(), "run", "Watch")
        );
        let warned = mirror_sentence(
            Some(&job("ok", now - 900, Some(now - 600))),
            Some(now - 600),
            1,
            Some("18:00"),
            now,
        );
        assert_eq!(
            s(warned),
            ("Up to date, 1 warning".into(), "warn", "See it")
        );
        let next = mirror_sentence(
            Some(&job("ok", now - 900, Some(now - 600))),
            Some(now - 600),
            0,
            Some("18:00"),
            now,
        );
        assert_eq!(s(next), ("Up to date, next at 18:00".into(), "ok", ""));
        let good = Some(now - 600);
        let ok = mirror_sentence(Some(&job("ok", now - 900, good)), good, 0, None, now);
        assert_eq!(ok.text, "Up to date");
        assert_eq!(
            mirror_sentence(None, None, 0, None, now).text,
            "Not synced yet"
        );
        // No sync listed (pruned, or an import's): what it serves.
        assert_eq!(
            s(mirror_sentence(None, good, 0, Some("18:00"), now)),
            ("Synced 10 min ago, next at 18:00".into(), "ok", "")
        );
        // Who has not logged in: the last good sync alone.
        assert_eq!(
            s(synced_sentence(good, Some("18:00"), now)),
            ("Synced 10 min ago, next at 18:00".into(), "ok", "")
        );
        assert_eq!(synced_sentence(None, None, now).text, "Not synced yet");
        assert_eq!(
            warning_count(&json!({"warnings": ["a", "b"], "reruns": 1})),
            3
        );
    }
}
