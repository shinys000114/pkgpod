// SPDX-License-Identifier: AGPL-3.0-only

//! Lane l (P12a): the audit log in the console. Server › Audit log
//! (`/admin/server/audit`, server admins): every row, with its client
//! address, and how long rows are kept (`audit_days`). Activity › Audit
//! log (`/activity/audit`): what was done to the repositories the viewer
//! administers, as their Activity tabs show it, without addresses. Both
//! filter as `GET /api/v1/audit` does, by the same names in the address
//! ([`AuditQ::find`]), From and To being days of the server's time
//! zone, as the rows show times (lane a, P12b; the API's days are
//! UTC's), go back a page at a time (Older, `before=` a row; Newer,
//! `after=` one), and give the rows filtered as CSV, the newest
//! [`CSV_MAX`] at most, a file cut there saying so.

use crate::api::audit::{AuditQ, MAX_PAGE, PAGE};
use crate::auth::{AUDIT_KINDS, AuditFind};
use crate::ops::settings::{self, Change, Val};

use super::*;

/// The server's audit log, and the viewer's own.
pub(crate) const SERVER: &str = "/admin/server/audit";
pub(crate) const MINE: &str = "/activity/audit";

/// The most rows a CSV has.
const CSV_MAX: usize = 50_000;

/// What reads the rows a find asks for, and the next page's `before`:
/// the server's log or the viewer's own repositories'.
type Reader<'a> = dyn Fn(&AuditFind) -> Result<(Vec<Value>, Option<i64>)> + 'a;

/// What a page of the log asks, as its address has it: the API's
/// filters, and where the page is (`before` or `after` a row).
#[derive(Deserialize, Default, Clone)]
pub(crate) struct LogQ {
    #[serde(default)]
    pub(crate) who: String,
    #[serde(default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) repo: String,
    #[serde(default)]
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) since: String,
    #[serde(default)]
    pub(crate) until: String,
    #[serde(default)]
    pub(crate) before: String,
    #[serde(default)]
    pub(crate) after: String,
}

impl LogQ {
    /// The filters given, trimmed, as the address names them.
    fn filters(&self) -> Vec<(&'static str, String)> {
        [
            ("who", &self.who),
            ("kind", &self.kind),
            ("repo", &self.repo),
            ("target", &self.target),
            ("since", &self.since),
            ("until", &self.until),
        ]
        .into_iter()
        .map(|(k, v)| (k, v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect()
    }

    /// The API's query of the filters, a page of [`PAGE`] rows, the
    /// days From and To those of time zone `tz` ([`day_in`]).
    fn query(&self, tz: &jiff::tz::TimeZone) -> AuditQ {
        let opt = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
        AuditQ {
            who: opt(&self.who),
            kind: opt(&self.kind),
            repo: opt(&self.repo),
            target: opt(&self.target),
            since: opt(&self.since).map(|s| day_in(&s, false, tz)),
            until: opt(&self.until).map(|s| day_in(&s, true, tz)),
            before: None,
            limit: Some(PAGE),
        }
    }

    /// `base` with the filters and `extra`.
    fn href(&self, base: &str, extra: &[(&str, String)]) -> String {
        let f = self.filters();
        let pairs: Vec<(&str, &str)> = f
            .iter()
            .chain(extra.iter())
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        match super::server_jobs::query_of(&pairs) {
            q if q.is_empty() => base.to_string(),
            q => format!("{base}?{q}"),
        }
    }
}

/// Lane a (P12b): a day of From or To (`2026-12-14`) as the API's time:
/// where it begins in time zone `tz` (the server's, as the rows are
/// shown), or with `end` where the day after begins, To taking its day
/// whole. The API reads a bare day as UTC's. A time goes as written,
/// and what is neither for the API to refuse in its words.
fn day_in(s: &str, end: bool, tz: &jiff::tz::TimeZone) -> String {
    if s.parse::<jiff::Timestamp>().is_ok() {
        return s.to_string();
    }
    let Ok(day) = s.parse::<jiff::civil::Date>() else {
        return s.to_string();
    };
    let day = match end {
        true => day.tomorrow(),
        false => Ok(day),
    };
    day.and_then(|d| d.to_zoned_datetime(tz.clone()))
        .map(|z| z.timestamp().to_string())
        .unwrap_or_else(|_| s.to_string())
}

/// A row id of the address (`before`, `after`): a positive number, else
/// none.
fn row_id(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok().filter(|n| *n > 0)
}

/// A row as the page shows it.
pub struct LogRow {
    pub id: i64,
    /// Short, in the server's time zone ("10:42", "Yesterday 17:55",
    /// "12 Dec 22:00"), and exact in UTC.
    pub t: String,
    pub utc: String,
    pub who: String,
    pub did: String,
    pub target: String,
    /// The detail's first line, shortened, beside the target.
    pub sub: String,
    pub repo: String,
    pub addr: String,
    pub detail: String,
}

/// A time exact, in UTC.
fn utc(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default()
}

/// A time short, in time zone `tz`, as seen at `now`: the time of day
/// today, "Yesterday" and it, the day and month this year, else the
/// date.
fn short(t: i64, now: i64, tz: &jiff::tz::TimeZone) -> String {
    let at = |t: i64| {
        jiff::Timestamp::from_second(t)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(tz.clone())
    };
    let (z, today) = (at(t), at(now).date());
    if z.date() == today {
        z.strftime("%H:%M").to_string()
    } else if today.yesterday().ok() == Some(z.date()) {
        z.strftime("Yesterday %H:%M").to_string()
    } else if z.year() == today.year() {
        z.strftime("%-d %b %H:%M").to_string()
    } else {
        z.strftime("%-d %b %Y").to_string()
    }
}

fn log_row(a: &Value, now: i64, tz: &jiff::tz::TimeZone) -> LogRow {
    let time = a["time"].as_i64().unwrap_or_default();
    let action = s(&a["action"]);
    let (did, follows) = super::activity_page::verb(&action);
    let detail = s(&a["detail"]);
    let first = detail.lines().next().unwrap_or_default();
    let sub = match first.chars().count() > 80 {
        true => format!("{}…", first.chars().take(79).collect::<String>()),
        false => first.to_string(),
    };
    LogRow {
        id: a["id"].as_i64().unwrap_or_default(),
        t: short(time, now, tz),
        utc: utc(time),
        who: s(&a["actor"]),
        did: did.to_string(),
        target: if follows {
            s(&a["target"])
        } else {
            String::new()
        },
        sub,
        repo: s(&a["repo"]),
        addr: s(&a["addr"]),
        detail,
    }
}

/// The words of what a row is done to, for the What kind menu.
fn kind_words(k: &str) -> &'static str {
    match k {
        "repo" => "Repositories",
        "user" => "People and their tokens",
        "team" => "Teams",
        "host" => "Host pages",
        "webhook" => "Webhooks",
        "hook" => "Hooks",
        "trust" => "Trust rules",
        "listener" => "Listeners",
        "key" => "Signing keys",
        "storage" => "Storage",
        "share" => "Share links",
        "signin" => "Sign-in settings",
        _ => "The server",
    }
}

/// The page's rows and where they lead.
pub struct LogView {
    /// The page's own address (Server's or Activity's) and its CSV's,
    /// and the most rows the CSV has, in words.
    pub base: &'static str,
    pub csv: String,
    pub csv_max: String,
    pub rows: Vec<LogRow>,
    /// The filters' error (a day that is none, say), in their words.
    pub bad: String,
    /// "14 rows, 14 Dec 10:42 back to 12 Dec 10:20".
    pub count: String,
    pub newer: String,
    pub older: String,
    pub q: LogQ,
    /// Who, as offered (server admins: the people); What kind (server
    /// admins), Repository.
    pub people: Vec<String>,
    pub kinds: Vec<(&'static str, &'static str, bool)>,
    pub repos: Vec<(String, bool)>,
    /// The client address column (server admins).
    pub addr: bool,
    /// Something is filtered: Clear shows.
    pub filtered: bool,
}

/// A page of the log as `q` asks, read by `read` (the server's or the
/// viewer's), each row with its address where `addr`, its days and
/// times in time zone `tz`.
fn view(
    base: &'static str,
    q: LogQ,
    addr: bool,
    read: &Reader,
    tz: &jiff::tz::TimeZone,
) -> Result<LogView> {
    let aq = q.query(tz);
    let mut v = LogView {
        base,
        csv: q.href(&format!("{base}.csv"), &[]),
        csv_max: super::repo_hosted::thousands(CSV_MAX as i64),
        rows: Vec::new(),
        bad: String::new(),
        count: String::new(),
        newer: String::new(),
        older: String::new(),
        filtered: !q.filters().is_empty(),
        q: q.clone(),
        people: Vec::new(),
        kinds: Vec::new(),
        repos: Vec::new(),
        addr,
    };
    let f = match aq.find() {
        Ok(f) => f,
        Err(e @ Error::Invalid(_)) | Err(e @ Error::Field { .. }) => {
            v.bad = told(e);
            return Ok(v);
        }
        Err(e) => return Err(e),
    };
    let (before, after) = (row_id(&q.before), row_id(&q.after));
    let f = AuditFind {
        before: before.filter(|_| after.is_none()),
        after,
        ..f
    };
    let (rows, next) = read(&f)?;
    let one = |f: AuditFind| -> Result<bool> {
        let f = AuditFind { limit: 1, ..f };
        Ok(!read(&f)?.0.is_empty())
    };
    let (first, last) = (
        rows.first().and_then(|r| r["id"].as_i64()),
        rows.last().and_then(|r| r["id"].as_i64()),
    );
    let newer = match (after, first) {
        (Some(_), _) => next.is_some(),
        (None, Some(id)) if before.is_some() => one(AuditFind {
            before: None,
            after: Some(id),
            ..f
        })?,
        _ => false,
    };
    let older = match (after, last) {
        (None, _) => next.is_some(),
        (Some(_), Some(id)) => one(AuditFind {
            before: Some(id),
            after: None,
            ..f
        })?,
        _ => false,
    };
    if newer && let Some(id) = first {
        v.newer = q.href(base, &[("after", id.to_string())]);
    }
    if older && let Some(id) = last {
        v.older = q.href(base, &[("before", id.to_string())]);
    }
    let now = pkgpod_base::now();
    v.rows = rows.iter().map(|a| log_row(a, now, tz)).collect();
    if let (Some(a), Some(b)) = (v.rows.first(), v.rows.last()) {
        let n = match v.rows.len() {
            1 => "1 row".to_string(),
            n => format!("{n} rows"),
        };
        v.count = match v.rows.len() {
            1 => format!("{n}, {}", a.t),
            _ => format!("{n}, {} back to {}", a.t, b.t),
        };
    }
    Ok(v)
}

#[derive(Template)]
#[template(path = "server_audit.html")]
pub(crate) struct ServerAuditPage {
    pub(crate) s: Shell,
    pub(crate) tab: &'static str,
    pub(crate) data_dir: String,
    pub(crate) management: String,
    pub(crate) console_url: String,
    pub(crate) v: LogView,
    /// audit_days, and the rows kept: how many, since when.
    pub(crate) audit_days: i64,
    pub(crate) kept: String,
}

#[derive(Template)]
#[template(path = "activity_audit.html")]
pub(crate) struct ActivityAuditPage {
    pub(crate) s: Shell,
    pub(crate) v: LogView,
    /// The repositories the viewer administers, in words ("acme, hello
    /// and 12 more"); none: none.
    pub(crate) mine: String,
}

/// Names in words, the first eight, then how many more.
fn names_words(names: &[String]) -> String {
    match names.len() {
        0..=8 => names.join(", "),
        n => format!("{} and {} more", names[..8].join(", "), n - 8),
    }
}

impl LogView {
    /// The repositories offered, `repos`, and the one asked if it is
    /// not one of them (a deleted one's rows, by the name they name).
    fn offer(&mut self, repos: impl Iterator<Item = String>) {
        let asked = self.q.repo.trim().to_string();
        self.repos = repos
            .map(|r| {
                let on = r == asked;
                (r, on)
            })
            .collect();
        if !asked.is_empty() && !self.repos.iter().any(|(_, on)| *on) {
            self.repos.push((asked, true));
        }
    }
}

/// The audit rows kept, in words: "Now 48,210 rows, since 3 Mar 2026."
fn kept(app: &App) -> Result<String> {
    let (n, since): (i64, Option<i64>) = app.db.read(|c| {
        c.query_row("SELECT COUNT(*), MIN(time) FROM audit", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
    })?;
    let since = since
        .and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map(|t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%-d %b %Y")
                .to_string()
        });
    Ok(match (n, since) {
        (0, _) | (_, None) => "Now no rows.".to_string(),
        (1, Some(d)) => format!("Now 1 row, since {d}."),
        (n, Some(d)) => format!("Now {} rows, since {d}.", super::repo_hosted::thousands(n)),
    })
}

/// Server › Audit log.
pub(crate) async fn server_audit(st: St, v: Viewer, q: Query<LogQ>) -> Response {
    let s = v.shell("server").await;
    page(s, server_audit_of(st, v, q).await)
}

async fn server_audit_of(State(app): St, v: Viewer, Query(q): Query<LogQ>) -> Result<Response> {
    app.require_admin(&v.caller)?;
    let page = api::blocking(&app, move |app| {
        let read = |f: &AuditFind| app.auth.audit_find(&AuditFind { addr: true, ..*f });
        let mut view = view(SERVER, q, true, &read, &jiff::tz::TimeZone::system())?;
        view.people = app.auth.users()?.into_iter().map(|u| u.name).collect();
        view.kinds = AUDIT_KINDS
            .iter()
            .map(|k| (*k, kind_words(k), view.q.kind.trim() == *k))
            .collect();
        view.offer(app.engine.repos()?.into_iter().map(|r| r.name));
        Ok((view, kept(app)?))
    })
    .await?;
    let (view, kept) = page;
    Ok(render(&ServerAuditPage {
        s: v.shell("server").await,
        tab: "audit",
        data_dir: app.cfg.data_dir.display().to_string(),
        management: app.cfg.listen.clone(),
        console_url: crate::ops::cli_dl::console_url(&app).unwrap_or_default(),
        v: view,
        audit_days: crate::auth::audit::days(&app),
        kept,
    }))
}

/// The repositories caller `c` administers.
fn managed(app: &App, c: &Caller) -> Result<Vec<pkgpod_engine::RepoInfo>> {
    Ok(app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| crate::serving::role(app, c, r) >= Some(Role::Admin))
        .collect())
}

/// Activity › Audit log: what was done to the repositories the viewer
/// administers.
pub(crate) async fn activity_audit(st: St, v: Viewer, q: Query<LogQ>) -> Response {
    let s = v.shell("activity").await;
    page(s, activity_audit_of(st, v, q).await)
}

async fn activity_audit_of(State(app): St, v: Viewer, Query(q): Query<LogQ>) -> Result<Response> {
    let c = v.caller.clone();
    let (view, mine) = api::blocking(&app, move |app| {
        let repos = managed(app, &c)?;
        let refs: Vec<&pkgpod_engine::RepoInfo> = repos.iter().collect();
        let tz = jiff::tz::TimeZone::system();
        let mut view = match refs.is_empty() {
            true => view(MINE, q, false, &|_| Ok((Vec::new(), None)), &tz)?,
            false => {
                let read = |f: &AuditFind| api::audit::repos_find(app, &c, &refs, f);
                view(MINE, q, false, &read, &tz)?
            }
        };
        let mine: Vec<String> = repos.into_iter().map(|r| r.name).collect();
        view.offer(mine.iter().cloned());
        Ok((view, names_words(&mine)))
    })
    .await?;
    Ok(render(&ActivityAuditPage {
        s: v.shell("activity").await,
        v: view,
        mine,
    }))
}

/// The rows `q`'s filters find (not its page: every one, the newest
/// `max` at most), read by `read`, as CSV, with each row's client
/// address where `addr`, times in time zone `tz` with its offset; and
/// whether rows were left out past `max`, which a last line then says.
fn csv_of(
    q: &LogQ,
    addr: bool,
    read: &Reader,
    tz: &jiff::tz::TimeZone,
    max: usize,
) -> Result<(String, bool)> {
    let aq = q.query(tz);
    let f = AuditFind {
        limit: MAX_PAGE,
        ..aq.find()?
    };
    let mut out = String::from("id,time,who,action,kind,target,repository");
    if addr {
        out.push_str(",client_address");
    }
    out.push_str(",detail\n");
    let (mut before, mut n) = (None, 0);
    loop {
        let (rows, next) = read(&AuditFind { before, ..f })?;
        for a in &rows {
            if n >= max {
                // A row is left: say where it stops.
                let cut = format!(
                    "Cut here: only the newest {} rows; narrow the filters for the rest.",
                    super::repo_hosted::thousands(max as i64)
                );
                out.push_str(&super::review::csv_cell(&cut));
                out.push('\n');
                return Ok((out, true));
            }
            let time = jiff::Timestamp::from_second(a["time"].as_i64().unwrap_or_default())
                .map(|t| {
                    t.to_zoned_datetime(tz.clone())
                        .strftime("%Y-%m-%dT%H:%M:%S%:z")
                        .to_string()
                })
                .unwrap_or_default();
            let mut line = vec![
                a["id"].as_i64().unwrap_or_default().to_string(),
                time,
                s(&a["actor"]),
                s(&a["action"]),
                s(&a["kind"]),
                s(&a["target"]),
                s(&a["repo"]),
            ];
            if addr {
                line.push(s(&a["addr"]));
            }
            line.push(s(&a["detail"]));
            let cells: Vec<String> = line.iter().map(|c| super::review::csv_cell(c)).collect();
            out.push_str(&cells.join(","));
            out.push('\n');
            n += 1;
        }
        match next {
            Some(id) => before = Some(id),
            None => return Ok((out, false)),
        }
    }
}

/// The CSV as a file to keep: a file cut at [`CSV_MAX`] says so in its
/// name too.
fn csv_answer(r: Result<(String, bool)>) -> Response {
    match r {
        Ok((out, cut)) => {
            let day = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
            let name = match cut {
                true => format!("attachment; filename=\"audit-{day}-cut-at-{CSV_MAX}-rows.csv\""),
                false => format!("attachment; filename=\"audit-{day}.csv\""),
            };
            (
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                    (header::CONTENT_DISPOSITION, name),
                ],
                out,
            )
                .into_response()
        }
        Err(e) => (e.status(), told(e)).into_response(),
    }
}

/// Server › Audit log's rows, filtered, as CSV.
pub(crate) async fn server_csv(State(app): St, v: Viewer, Query(q): Query<LogQ>) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return (e.status(), told(e)).into_response();
    }
    let r = api::blocking(&app, move |app| {
        let read = |f: &AuditFind| app.auth.audit_find(&AuditFind { addr: true, ..*f });
        csv_of(&q, true, &read, &jiff::tz::TimeZone::system(), CSV_MAX)
    })
    .await;
    csv_answer(r)
}

/// Activity › Audit log's rows, filtered, as CSV.
pub(crate) async fn activity_csv(State(app): St, v: Viewer, Query(q): Query<LogQ>) -> Response {
    let c = v.caller.clone();
    let r = api::blocking(&app, move |app| {
        let repos = managed(app, &c)?;
        let refs: Vec<&pkgpod_engine::RepoInfo> = repos.iter().collect();
        let tz = jiff::tz::TimeZone::system();
        match refs.is_empty() {
            true => csv_of(&q, false, &|_| Ok((Vec::new(), None)), &tz, CSV_MAX),
            false => {
                let read = |f: &AuditFind| api::audit::repos_find(app, &c, &refs, f);
                csv_of(&q, false, &read, &tz, CSV_MAX)
            }
        }
    })
    .await;
    csv_answer(r)
}

/// How long audit rows are kept (`audit_days`), saved; fewer days asked
/// first.
pub(crate) async fn audit_days_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let days = match super::forms::form_get(&form, "audit_days")
        .trim()
        .parse::<i64>()
    {
        Ok(d) => d,
        Err(_) => return msg(false, "A whole number of days, please."),
    };
    let req = Change(vec![(&settings::AUDIT_DAYS, Val::Count(days))]);
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    match api::settings_patch(State(app), v.who(), Query(q), Json(req)).await {
        Ok(Json(r)) => msg(
            true,
            match r["audit_days"].as_i64() {
                Some(0) => "Saved: audit rows are kept for good.".to_string(),
                Some(1) => "Saved: audit rows are kept 1 day.".to_string(),
                Some(d) => format!("Saved: audit rows are kept {d} days."),
                None => "Saved.".to_string(),
            },
        ),
        Err(e) => super::confirm::or_err(e, "/c/settings/audit", &form, "Save"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Times short in the page, by how far back they are.
    #[test]
    fn audit_times_short() {
        let tz = jiff::tz::TimeZone::UTC;
        let now = 1_797_244_927; // 2026-12-14 10:42:07 UTC
        assert_eq!(short(now - 60, now, &tz), "10:41");
        assert_eq!(short(now - 86400, now, &tz), "Yesterday 10:42");
        assert_eq!(short(now - 2 * 86400, now, &tz), "12 Dec 10:42");
        assert_eq!(short(now - 400 * 86400, now, &tz), "9 Nov 2025");
        assert_eq!(utc(now), "2026-12-14 10:42:07 UTC");
    }

    /// The address keeps the filters, not the page; a filter of spaces
    /// is none.
    #[test]
    fn audit_addresses() {
        let q = LogQ {
            who: "ann".into(),
            target: "hello 1.0".into(),
            repo: " ".into(),
            before: "40".into(),
            ..LogQ::default()
        };
        assert_eq!(
            q.href(SERVER, &[("after", "7".into())]),
            "/admin/server/audit?who=ann&target=hello%201.0&after=7"
        );
        assert_eq!(row_id("40"), Some(40));
        assert_eq!(row_id("-1"), None);
        assert_eq!(row_id("x"), None);
    }
    /// From and To are days of the server's time zone, as the rows
    /// show times: a KST day is 15:00 UTC the day before to 15:00 UTC
    /// that day. A time goes as written; what is no day is the API's to
    /// refuse.
    #[test]
    fn audit_days_are_the_servers() {
        let kst = jiff::tz::offset(9).to_time_zone();
        let q = LogQ {
            since: "2026-12-14".into(),
            until: "2026-12-14".into(),
            ..LogQ::default()
        };
        let f = q.query(&kst);
        let found = f.find().unwrap();
        let day = |s: &str| s.parse::<jiff::Timestamp>().unwrap().as_second();
        assert_eq!(found.since, Some(day("2026-12-13T15:00:00Z")));
        assert_eq!(found.until, Some(day("2026-12-14T15:00:00Z")));
        let q = LogQ {
            since: "2026-12-14T09:30:00Z".into(),
            until: "yesterday".into(),
            ..LogQ::default()
        };
        let f = q.query(&kst);
        assert_eq!(f.since.as_deref(), Some("2026-12-14T09:30:00Z"));
        assert!(told(f.find().unwrap_err()).contains("RFC 3339"));
        // The address keeps the days as picked.
        let q = LogQ {
            since: "2026-12-14".into(),
            ..LogQ::default()
        };
        assert_eq!(q.href(SERVER, &[]), "/admin/server/audit?since=2026-12-14");
    }

    /// The CSV: times in the server's zone with its offset; cut at its
    /// cap only when rows are left, and then it says so in its last line
    /// and its name.
    #[test]
    fn audit_csv_says_where_it_was_cut() {
        let rows: Vec<Value> = (1..=5)
            .rev()
            .map(|id| json!({"id": id, "time": 1_797_206_400 + id, "actor": "ann", "action": "upload", "kind": "repo", "target": "acme", "repo": "acme", "detail": "hello"}))
            .collect();
        let read = |f: &AuditFind| -> Result<(Vec<Value>, Option<i64>)> {
            let left: Vec<Value> = rows
                .iter()
                .filter(|r| f.before.is_none_or(|b| r["id"].as_i64().unwrap() < b))
                .cloned()
                .collect();
            let n = f.limit.min(2);
            let next = (left.len() > n).then(|| left[n - 1]["id"].as_i64().unwrap());
            Ok((left.into_iter().take(n).collect(), next))
        };
        let kst = jiff::tz::offset(9).to_time_zone();
        let q = LogQ::default();
        let (all, cut) = csv_of(&q, false, &read, &kst, 5).unwrap();
        assert!(!cut);
        assert_eq!(all.lines().count(), 6, "{all}");
        assert!(
            all.contains("\n5,2026-12-14T09:00:05+09:00,ann,upload,"),
            "{all}"
        );
        let (some, cut) = csv_of(&q, false, &read, &kst, 3).unwrap();
        assert!(cut);
        let lines: Vec<&str> = some.lines().collect();
        assert_eq!(lines.len(), 5, "{some}");
        assert!(lines[3].starts_with("3,"), "{some}");
        assert!(lines[4].contains("only the newest 3 rows"), "{some}");
        let named = |cut| {
            csv_answer(Ok((String::new(), cut)))
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        assert!(named(true).contains("-cut-at-50000-rows.csv"));
        assert!(!named(false).contains("cut"));
    }

    async fn got(app: &Arc<App>, sid: &str, uri: &str) -> (u16, String) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .uri(uri)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = crate::web::router(app.clone()).oneshot(req).await.unwrap();
        let st = resp.status().as_u16();
        let b = axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap();
        (st, String::from_utf8_lossy(&b).into_owned())
    }

    /// Server › Audit log: every row with its client address, filtered
    /// as the API filters, a hundred a page (Older, then Newer back),
    /// the rows filtered as CSV. Activity › Audit log: the rows of the
    /// repositories one administers alone, no address; none of one who
    /// administers none.
    #[tokio::test]
    async fn audit_log_pages_rights_and_csv() {
        use crate::serving::status::tests::repo;
        let (_d, app) = crate::serving::proxy::tests::app();
        let acme = repo(&app, "acme", pkgpod_engine::Kind::Hosted, json!({}));
        let hello = repo(&app, "hello", pkgpod_engine::Kind::Hosted, json!({}));
        let ann = app.auth.create_user("ann", "ann-password", true).unwrap();
        let lead = app
            .auth
            .create_user("lead", "lead-password", false)
            .unwrap();
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth.grant("acme", "user:lead", Role::Admin).unwrap();
        app.db
            .write(|tx| {
                let add = |t, row: (&str, &str, &str, &str, Option<i64>, &str)| {
                    crate::auth::audit::append_at(tx, t, row, Some("192.0.2.7"))
                };
                add(100, ("ann", "user create", "user", "dev", None, ""))?;
                for i in 0..120 {
                    let d = format!("hello 1.0.{i}");
                    add(
                        200 + i,
                        ("lead", "upload", "repo", "acme", Some(acme.id), &d),
                    )?;
                }
                add(
                    400,
                    (
                        "ann",
                        "upload",
                        "repo",
                        "hello",
                        Some(hello.id),
                        "hello 2.0.0",
                    ),
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let sid = |u: &crate::auth::User| app.auth.create_session(u).unwrap().0;
        let (ann, lead, dev) = (sid(&ann), sid(&lead), sid(&dev));
        let (st, page) = got(&app, &ann, SERVER).await;
        assert_eq!(st, 200);
        assert!(
            page.contains("<th>Client address</th>")
                && page.contains("192.0.2.7")
                && page.contains("hello 2.0.0")
                && page.contains("100 rows, ")
                && page.contains("Keep audit rows for")
                && page.contains("Now 122 rows, since 1 Jan 1970."),
            "{page}"
        );
        assert!(
            page.contains("<button class=\"btn small\" type=\"button\" disabled>← Newer</button>")
        );
        let older = page
            .split("rel=\"next\" href=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap()
            .replace("&#38;", "&");
        assert!(older.starts_with("/admin/server/audit?before="), "{older}");
        let (_, page) = got(&app, &ann, &older).await;
        assert!(
            page.contains("22 rows, ")
                && page.contains("added the user")
                && !page.contains("hello 2.0.0"),
            "{page}"
        );
        let newer = page
            .split("rel=\"prev\" href=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap()
            .replace("&#38;", "&");
        let (_, page) = got(&app, &ann, &newer).await;
        assert!(
            page.contains("100 rows, ") && page.contains("hello 2.0.0"),
            "{page}"
        );
        // Filtered by kind, target, day; a day that is none said.
        let (_, page) = got(&app, &ann, "/admin/server/audit?kind=user").await;
        assert!(page.contains("1 row, ") && page.contains(">dev<"), "{page}");
        let (_, page) = got(
            &app,
            &ann,
            "/admin/server/audit?target=hel&until=1970-01-01",
        )
        .await;
        assert!(
            page.contains("1 row, ") && page.contains("hello 2.0.0"),
            "{page}"
        );
        let (st, page) = got(&app, &ann, "/admin/server/audit?since=yesterday").await;
        assert!(st == 200 && page.contains("RFC 3339"), "{page}");
        // The CSV: every row filtered, not the page.
        let (_, csv) = got(&app, &ann, "/admin/server/audit.csv?repo=acme").await;
        let mut lines = csv.lines();
        assert_eq!(
            lines.next(),
            Some("id,time,who,action,kind,target,repository,client_address,detail")
        );
        assert_eq!(lines.count(), 120);
        assert!(page.contains("the newest 50,000 at most"), "{page}");
        // Not a server admin: not the server's log.
        let (st, page) = got(&app, &lead, SERVER).await;
        assert!(st != 200 && !page.contains("192.0.2.7"), "{st} {page}");
        let (st, _) = got(&app, &lead, "/admin/server/audit.csv").await;
        assert_eq!(st, 403);
        // Their own: acme's rows alone, no address, no kind.
        let (st, page) = got(&app, &lead, MINE).await;
        assert_eq!(st, 200);
        assert!(
            page.contains("repositories you manage: acme.")
                && page.contains("100 rows, ")
                && !page.contains("Client address")
                && !page.contains("192.0.2.7")
                && !page.contains("hello 2.0.0")
                && !page.contains("What kind"),
            "{page}"
        );
        let (_, csv) = got(&app, &lead, "/activity/audit.csv").await;
        let mut lines = csv.lines();
        assert_eq!(
            lines.next(),
            Some("id,time,who,action,kind,target,repository,detail")
        );
        assert_eq!(lines.count(), 120);
        let (_, page) = got(&app, &lead, "/activity/audit?repo=hello").await;
        assert!(page.contains("No row matches."), "{page}");
        let (st, page) = got(&app, &dev, MINE).await;
        assert!(
            st == 200 && page.contains("You manage no repository"),
            "{page}"
        );
        let (_, page) = got(&app, &lead, "/activity").await;
        assert!(page.contains("href=\"/activity/audit\""), "{page}");
        let (_, page) = got(&app, &dev, "/activity").await;
        assert!(!page.contains("href=\"/activity/audit\""), "{page}");
    }

    /// Activity goes back by time: 200 lines a page, Older before the
    /// last one's second, the newest page linked from the older.
    #[tokio::test]
    async fn activity_pages_back_by_time() {
        use crate::serving::status::tests::repo;
        let (_d, app) = crate::serving::proxy::tests::app();
        let acme = repo(&app, "acme", pkgpod_engine::Kind::Hosted, json!({}));
        let ann = app.auth.create_user("ann", "ann-password", true).unwrap();
        let now = pkgpod_base::now();
        app.db
            .write(|tx| {
                for i in 0..250 {
                    let d = format!("hello 1.0.{i}");
                    let row = ("ann", "upload", "repo", "acme", Some(acme.id), d.as_str());
                    crate::auth::audit::append_at(tx, now - 10_000 + i, row, None)?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let sid = app.auth.create_session(&ann).unwrap().0;
        let (_, page) = got(&app, &sid, "/activity").await;
        let older = page
            .split("rel=\"next\" href=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap()
            .replace("&#38;", "&");
        assert_eq!(older, format!("/activity?before={}", now - 10_000 + 50));
        assert!(
            page.contains("hello 1.0.249") && !page.contains("hello 1.0.49<"),
            "{page}"
        );
        let (_, page) = got(&app, &sid, &older).await;
        assert!(
            page.contains("hello 1.0.49")
                && page.contains("hello 1.0.0")
                && !page.contains("hello 1.0.50")
                && page.contains("href=\"/activity\">← Newest</a>")
                && !page.contains("Older →")
                && !page.contains("Running now"),
            "{page}"
        );
        // Lane a (P12b): Newer goes back a page by time; less than a
        // page past it is the newest page.
        let link = |page: &str, rel: &str| {
            page.split(&format!("rel=\"{rel}\" href=\""))
                .nth(1)
                .and_then(|r| r.split('"').next())
                .map(|l| l.replace("&#38;", "&"))
        };
        let back = now - 10_000 + 50;
        assert_eq!(link(&page, "prev"), Some(format!("/activity?after={back}")));
        let (st, _) = got(&app, &sid, &format!("/activity?after={back}")).await;
        assert_eq!(st, 303);
        let from = now - 10_000 + 10;
        let (st, page) = got(&app, &sid, &format!("/activity?after={from}")).await;
        assert_eq!(st, 200);
        assert!(
            page.contains("hello 1.0.209")
                && page.contains("hello 1.0.10<")
                && !page.contains("hello 1.0.210")
                && !page.contains("hello 1.0.9<")
                && page.contains("href=\"/activity\">← Newest</a>")
                && !page.contains("Running now"),
            "{page}"
        );
        assert_eq!(
            link(&page, "prev"),
            Some(format!("/activity?after={}", from + 200))
        );
        assert_eq!(
            link(&page, "next"),
            Some(format!("/activity?before={from}"))
        );
    }
}
