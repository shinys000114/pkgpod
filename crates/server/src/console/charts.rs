// SPDX-License-Identifier: AGPL-3.0-only

//! Lane l (P12a): charts of what the server already keeps, drawn here
//! as SVG and coloured by CSS classes (no script draws them): a
//! repository's downloads a day over 30 days, or a year by week
//! (`/r/{repo}/chart/downloads`), a package's in a small line over 30
//! days (`/r/{repo}/chart/package?name=`), and a mirror's last 20 syncs,
//! how long each took and what it fetched (its Syncs tab, [`syncs`]).
//! Each bar has its words in a `<title>` and, focused, its number;
//! "Show as table" has them all. Downloads are counted for
//! `downloads_days` from the day counting began: none, no chart.

use super::*;
use crate::jobs::Job;
use crate::serving::stats;

/// Where a chart's bars go in its 720-wide box: their left and right,
/// the top of the tallest and their base; the box's height, and how
/// much of its place a bar fills.
struct Frame {
    x0: f64,
    x1: f64,
    top: f64,
    base: f64,
    height: u32,
    fill: f64,
}

/// The downloads chart's frame.
const DOWNLOADS: Frame = Frame {
    x0: 40.0,
    x1: 710.0,
    top: 18.0,
    base: 184.0,
    height: 210,
    fill: 0.72,
};

/// The syncs chart's: room for a right axis and a ✗ under a bar.
const SYNCS: Frame = Frame {
    x0: 44.0,
    x1: 676.0,
    top: 18.0,
    base: 190.0,
    height: 230,
    fill: 0.56,
};

fn f1(v: f64) -> String {
    format!("{v:.1}")
}

/// A grid line, its value on the left and on the right (or none).
pub struct Grid {
    pub y: String,
    pub ty: String,
    pub left: String,
    pub right: String,
}

/// A bar: what it says (its `<title>`), where it is hit and drawn, and
/// its number shown above it when focused.
pub struct Bar {
    pub said: String,
    pub hx: String,
    pub hw: String,
    pub x: String,
    pub y: String,
    pub w: String,
    pub h: String,
    pub cx: String,
    pub vy: String,
    pub val: String,
    pub fail: bool,
}

/// Words under the bars (days, a ✗).
pub struct Mark {
    pub x: String,
    pub y: String,
    pub text: String,
}

/// A bar chart as its template draws it.
pub struct Bars {
    pub height: u32,
    pub x0: String,
    pub x1: String,
    /// Where the left axis' and the right axis' words end and start.
    pub lx: String,
    pub rx: String,
    pub top: String,
    pub span: String,
    pub aria: String,
    pub grid: Vec<Grid>,
    pub bars: Vec<Bar>,
    /// A line over the bars of a second number (on the right axis), its
    /// points; none: none.
    pub line: String,
    pub points: Vec<(String, String)>,
    pub marks: Vec<Mark>,
}

/// A grid step of round numbers that puts `max` under three steps: 1,
/// 2, 2.5 or 5 of a power of ten, at least `least`.
fn step_of(max: f64, least: f64) -> f64 {
    let raw = max / 3.0;
    if raw <= least {
        return least;
    }
    let mag = 10f64.powf(raw.log10().floor());
    [1.0, 2.0, 2.5, 5.0, 10.0]
        .iter()
        .map(|m| m * mag)
        .find(|s| *s >= raw)
        .unwrap_or(10.0 * mag)
}

/// A number with thousands separated, or with a decimal if it has one.
fn num(v: f64) -> String {
    if v.fract() == 0.0 {
        super::repo_hosted::thousands(v as i64)
    } else {
        format!("{v:.1}")
    }
}

impl Bars {
    /// Bars of `values` (each with its words, its number's words, and
    /// whether it failed) in frame `f`, a grid of `step` labelled by
    /// `label`.
    fn new(
        f: &Frame,
        aria: String,
        values: &[(f64, String, String, bool)],
        step: f64,
        label: &dyn Fn(f64) -> String,
    ) -> Bars {
        let top = step * 3.0;
        let y_of = |v: f64| f.base - (v / top).min(1.0) * (f.base - f.top);
        let grid = (0..=3)
            .map(|i| {
                let y = y_of(step * i as f64);
                Grid {
                    y: f1(y),
                    ty: f1(y + 4.0),
                    left: label(step * i as f64),
                    right: String::new(),
                }
            })
            .collect();
        let slot = (f.x1 - f.x0) / values.len().max(1) as f64;
        let bars = values
            .iter()
            .enumerate()
            .map(|(i, (v, said, val, fail))| {
                let w = slot * f.fill;
                let x = f.x0 + slot * i as f64 + (slot - w) / 2.0;
                let mut h = f.base - y_of(*v);
                if *v > 0.0 {
                    h = h.max(1.5);
                }
                Bar {
                    said: said.clone(),
                    hx: f1(f.x0 + slot * i as f64),
                    hw: f1(slot),
                    x: f1(x),
                    y: f1(f.base - h),
                    w: f1(w),
                    h: f1(h),
                    cx: f1(x + w / 2.0),
                    vy: f1(f.base - h - 6.0),
                    val: val.clone(),
                    fail: *fail,
                }
            })
            .collect();
        Bars {
            height: f.height,
            x0: f1(f.x0),
            x1: f1(f.x1),
            lx: f1(f.x0 - 6.0),
            rx: f1(f.x1 + 6.0),
            top: f1(f.top),
            span: f1(f.base - f.top),
            aria,
            grid,
            bars,
            line: String::new(),
            points: Vec::new(),
            marks: Vec::new(),
        }
    }

    /// The middle of bar `i` of `n` in frame `f`.
    fn mid(f: &Frame, i: usize, n: usize) -> f64 {
        let slot = (f.x1 - f.x0) / n.max(1) as f64;
        f.x0 + slot * (i as f64 + 0.5)
    }
}

/// A day number's date (UTC, as downloads are counted).
fn day_date(day: i64) -> Option<jiff::Timestamp> {
    jiff::Timestamp::from_second(day * 86400).ok()
}

fn day_words(day: i64, fmt: &str) -> String {
    day_date(day)
        .map(|t| t.strftime(fmt).to_string())
        .unwrap_or_default()
}

fn downloads_words(n: i64) -> String {
    match n {
        1 => "1 download".to_string(),
        n => format!("{} downloads", super::repo_hosted::thousands(n)),
    }
}

/// A repository's downloads chart.
#[derive(Template)]
#[template(path = "chart_downloads.html")]
pub(crate) struct DownloadsChart {
    pub(crate) repo: String,
    pub(crate) year: bool,
    pub(crate) said: String,
    /// Nothing was downloaded in the span: no bars.
    pub(crate) none: bool,
    pub(crate) c: Bars,
    /// The table's first column, and its rows, the newest first.
    pub(crate) unit: &'static str,
    pub(crate) table: Vec<(String, String)>,
}

/// Downloads a day of `repo` (one package's, `name`), from day `from`
/// to today: (day, count). None: not counted.
fn daily(app: &App, repo: &str, days: i64, name: Option<&str>) -> Result<Option<Vec<(i64, i64)>>> {
    let Some(since) = stats::counted_since(app) else {
        return Ok(None);
    };
    let today = stats::today();
    let report = stats::report(app, repo, days, name, 0)?;
    let first = today - days.max(1) + 1;
    let all: Vec<(i64, i64)> = report["daily"]
        .as_array()
        .map(|d| {
            d.iter()
                .map(|v| v["n"].as_i64().unwrap_or(0))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(i, n)| (first + i as i64, n))
        .filter(|(d, _)| *d >= since)
        .collect();
    Ok(Some(all))
}

/// The downloads chart of `repo` over 30 days, or (`year`) 52 weeks.
fn downloads_of(app: &App, repo: &str, year: bool) -> Result<Option<DownloadsChart>> {
    let days = if year { 7 * 52 } else { 30 };
    let Some(all) = daily(app, repo, days, None)? else {
        return Ok(None);
    };
    if all.is_empty() {
        return Ok(None);
    }
    let today = stats::today();
    // Weeks end today: the first starts 52 weeks back.
    let groups: Vec<(i64, i64)> = if year {
        let start = today - days + 1;
        let mut weeks: Vec<(i64, i64)> = Vec::new();
        for (d, n) in &all {
            let w = start + (d - start) / 7 * 7;
            match weeks.last_mut() {
                Some((at, t)) if *at == w => *t += n,
                _ => weeks.push((w, *n)),
            }
        }
        weeks
    } else {
        all.clone()
    };
    let total: i64 = groups.iter().map(|(_, n)| n).sum();
    let (unit, said_of): (&str, &dyn Fn(i64) -> String) = if year {
        ("Week", &|d| day_words(d, "Week of %-d %b %Y"))
    } else {
        ("Day", &|d| day_words(d, "%a %-d %b"))
    };
    let max = groups.iter().map(|(_, n)| *n).max().unwrap_or(0);
    let values: Vec<(f64, String, String, bool)> = groups
        .iter()
        .map(|(d, n)| {
            let said = format!("{}: {}", said_of(*d), downloads_words(*n));
            (*n as f64, said, num(*n as f64), false)
        })
        .collect();
    let step = step_of(max as f64, 1.0);
    let mut c = Bars::new(&DOWNLOADS, "Downloads".into(), &values, step, &num);
    let n = groups.len();
    let mut last_month = None;
    for (i, (d, _)) in groups.iter().enumerate() {
        let text = if year {
            let month = day_date(*d).map(|t| t.to_zoned_datetime(jiff::tz::TimeZone::UTC).month());
            let changed = last_month.is_some() && month != last_month;
            last_month = month;
            match (changed, month) {
                (true, Some(1)) => day_words(*d, "%b %Y"),
                (true, _) => day_words(*d, "%b"),
                _ => continue,
            }
        } else if (n - 1 - i).is_multiple_of(7) {
            match i == n - 1 && *d == today {
                true => "Today".to_string(),
                false => day_words(*d, "%-d %b"),
            }
        } else {
            continue;
        };
        c.marks.push(Mark {
            x: f1(Bars::mid(&DOWNLOADS, i, n)),
            y: "202".into(),
            text,
        });
    }
    let counted = if year {
        match n {
            52 => format!(
                "{} in a year, by week",
                super::repo_hosted::thousands(total)
            ),
            n => format!(
                "{} in {n} weeks (counted since {}), by week",
                super::repo_hosted::thousands(total),
                day_words(all[0].0, "%-d %b %Y")
            ),
        }
    } else {
        let most = groups.iter().max_by_key(|(d, n)| (*n, *d)).copied();
        let span = match n {
            30 => "30 days".to_string(),
            1 => "1 day (counted since today)".to_string(),
            n => format!("{n} days (counted since {})", day_words(all[0].0, "%-d %b")),
        };
        match most {
            Some((d, m)) if m > 0 => format!(
                "{} in {span}; the most on {} ({})",
                super::repo_hosted::thousands(total),
                day_words(d, "%a %-d %b"),
                super::repo_hosted::thousands(m)
            ),
            _ => format!("None in {span}"),
        }
    };
    let table = groups
        .iter()
        .rev()
        .map(|(d, n)| (said_of(*d), super::repo_hosted::thousands(*n)))
        .collect();
    Ok(Some(DownloadsChart {
        repo: repo.to_string(),
        year,
        said: counted,
        none: total == 0,
        c,
        unit,
        table,
    }))
}

#[derive(Deserialize, Default)]
pub(crate) struct SpanQ {
    #[serde(default)]
    pub(crate) span: String,
}

/// A repository's downloads chart: 30 days, or `span=year`; nothing
/// where downloads are not counted.
pub(crate) async fn downloads_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<SpanQ>,
) -> Response {
    let c = v.caller.clone();
    let year = q.span == "year";
    let chart = api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        downloads_of(app, &r.name, year)
    })
    .await;
    match chart {
        Ok(Some(c)) => render(&c),
        Ok(None) => Html(String::new()).into_response(),
        Err(e) => v.part_err(e),
    }
}

/// A package's downloads a day over 30 days, in a small line.
#[derive(Template)]
#[template(path = "chart_spark.html")]
pub(crate) struct SparkChart {
    pub(crate) said: String,
    pub(crate) area: String,
    pub(crate) line: String,
    pub(crate) last: (String, String),
    pub(crate) table: Vec<(String, String)>,
}

fn spark_of(days: &[(i64, i64)]) -> Option<SparkChart> {
    let total: i64 = days.iter().map(|(_, n)| n).sum();
    if total == 0 {
        return None;
    }
    let max = days.iter().map(|(_, n)| *n).max().unwrap_or(1).max(1) as f64;
    let n = days.len();
    let at = |i: usize, v: i64| {
        let x = match n {
            1 => 148.0,
            n => 2.0 + 146.0 * i as f64 / (n - 1) as f64,
        };
        (x, 27.0 - 24.0 * v as f64 / max)
    };
    let pts: Vec<(f64, f64)> = days
        .iter()
        .enumerate()
        .map(|(i, (_, v))| at(i, *v))
        .collect();
    let line = pts
        .iter()
        .map(|(x, y)| format!("{},{}", f1(*x), f1(*y)))
        .collect::<Vec<_>>()
        .join(" ");
    let (lx, ly) = *pts.last()?;
    let first_x = pts.first().map_or(2.0, |p| p.0);
    let area = format!("{},27 {line} {},27", f1(first_x), f1(lx));
    let (most_day, most) = days.iter().max_by_key(|(d, n)| (*n, *d)).copied()?;
    let said = format!(
        "Downloads per day, {} to {}: {} in all, most on {} ({})",
        day_words(days[0].0, "%-d %b"),
        day_words(days[n - 1].0, "%-d %b"),
        super::repo_hosted::thousands(total),
        day_words(most_day, "%-d %b"),
        super::repo_hosted::thousands(most)
    );
    let table = days
        .iter()
        .rev()
        .map(|(d, n)| {
            (
                day_words(*d, "%a %-d %b"),
                super::repo_hosted::thousands(*n),
            )
        })
        .collect();
    Some(SparkChart {
        said,
        area,
        line,
        last: (f1(lx), f1(ly)),
        table,
    })
}

#[derive(Deserialize, Default)]
pub(crate) struct NameQ {
    #[serde(default)]
    pub(crate) name: String,
}

/// A package's downloads in a small line (a `<dd>` of its page);
/// nothing where none are counted.
pub(crate) async fn package_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<NameQ>,
) -> Response {
    let c = v.caller.clone();
    let chart = api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let days = daily(app, &r.name, 30, Some(q.name.trim()))?;
        Ok(days.and_then(|d| spark_of(&d)))
    })
    .await;
    match chart {
        Ok(Some(c)) => render(&c),
        Ok(None) => Html(String::new()).into_response(),
        Err(e) => v.part_err(e),
    }
}

/// A mirror's last syncs: each one's time, how long it took, what it
/// fetched (where the viewer is shown it) and how it ended.
#[derive(Template)]
#[template(path = "chart_syncs.html")]
pub struct SyncChart {
    pub n: usize,
    pub said: String,
    pub c: Bars,
    pub fetched: bool,
    pub failed: bool,
    pub table: Vec<SyncRow>,
}

pub struct SyncRow {
    pub started: String,
    pub took: String,
    pub fetched: String,
    pub ended: String,
}

/// Syncs a chart shows at most.
const SYNCS_SHOWN: usize = 20;

/// A number of bytes in the unit of `unit` (a power of 1024), as the
/// right axis says it.
fn bytes_in(v: f64, unit: usize) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    format!("{} {}", num(v), U[unit.min(4)])
}

/// The chart of the newest ended syncs of `jobs` (newest first, as a
/// repository's jobs are listed), the oldest on the left; none when no
/// sync ended.
pub(crate) fn syncs(name: &str, jobs: &[Job]) -> Option<SyncChart> {
    let tz = jiff::tz::TimeZone::system();
    let local = |t: i64, fmt: &str| {
        jiff::Timestamp::from_second(t)
            .map(|t| t.to_zoned_datetime(tz.clone()).strftime(fmt).to_string())
            .unwrap_or_default()
    };
    let mut ended: Vec<(&Job, i64, i64)> = jobs
        .iter()
        .filter(|j| j.kind == "sync" && !matches!(j.state.as_str(), "queued" | "running"))
        .filter_map(|j| Some((j, j.started?, j.finished?)))
        .take(SYNCS_SHOWN)
        .collect();
    if ended.is_empty() {
        return None;
    }
    ended.reverse();
    let secs: Vec<i64> = ended.iter().map(|(_, a, b)| (b - a).max(0)).collect();
    let bytes: Vec<Option<u64>> = ended
        .iter()
        .map(|(j, _, _)| super::repo_mirror::fetched_of(&j.report).map(|(b, _)| b))
        .collect();
    // Minutes, or seconds where every sync took under two minutes.
    let longest = secs.iter().copied().max().unwrap_or(0);
    let (per, unit) = if longest < 120 {
        (1.0, "s")
    } else {
        (60.0, "min")
    };
    let step = step_of(longest as f64 / per, 1.0);
    let label = |v: f64| format!("{} {unit}", num(v));
    let ended_words = |j: &Job| match j.state.as_str() {
        "ok" => "done".to_string(),
        "failed" if j.report.is_null() => "failed".to_string(),
        "failed" => format!("failed: {}", super::repo_mirror::plain_cause(&j.summary)),
        "cancelled" => "stopped".to_string(),
        "stopped" => "stopped as the server stopped".to_string(),
        s => s.to_string(),
    };
    let values: Vec<(f64, String, String, bool)> = ended
        .iter()
        .zip(&secs)
        .zip(&bytes)
        .map(|(((j, a, _), s), b)| {
            let took = super::took(*s);
            let got = b.map(crate::serving::human);
            let mut said = format!("{}: {took}", local(*a, "%a %-d %b %H:%M"));
            let mut val = took.clone();
            if let Some(g) = &got {
                said.push_str(&format!(", {g} fetched"));
                val.push_str(&format!(" · {g}"));
            }
            said.push_str(&format!(", {}", ended_words(j)));
            (*s as f64 / per, said, val, j.state == "failed")
        })
        .collect();
    let aria = format!("Each sync of {name}: how long it took, and how much it fetched");
    let mut c = Bars::new(&SYNCS, aria, &values, step, &label);
    let n = ended.len();
    // What each fetched, on the right axis, a dotted line.
    let most = bytes.iter().flatten().copied().max();
    if let Some(most) = most {
        let mut u = 0;
        let mut scale = 1.0;
        while most as f64 / scale >= 1024.0 && u < 4 {
            scale *= 1024.0;
            u += 1;
        }
        let bstep = step_of(most as f64 / scale, 0.1);
        for (i, g) in c.grid.iter_mut().enumerate() {
            g.right = bytes_in(bstep * i as f64, u);
        }
        let top = bstep * 3.0 * scale;
        let pts: Vec<(f64, f64)> = bytes
            .iter()
            .enumerate()
            .filter_map(|(i, b)| {
                let y = SYNCS.base - ((*b)? as f64 / top).min(1.0) * (SYNCS.base - SYNCS.top);
                Some((Bars::mid(&SYNCS, i, n), y))
            })
            .collect();
        c.line = pts
            .iter()
            .map(|(x, y)| format!("{},{}", f1(*x), f1(*y)))
            .collect::<Vec<_>>()
            .join(" ");
        c.points = pts.iter().map(|(x, y)| (f1(*x), f1(*y))).collect();
    }
    let mut last_day = String::new();
    for (i, (j, a, _)) in ended.iter().enumerate() {
        let x = f1(Bars::mid(&SYNCS, i, n));
        if j.state == "failed" {
            c.marks.push(Mark {
                x: x.clone(),
                y: "204".into(),
                text: "✗".into(),
            });
        }
        let day = local(*a, "%-d %b");
        if day != last_day {
            c.marks.push(Mark {
                x,
                y: "222".into(),
                text: day.clone(),
            });
            last_day = day;
        }
    }
    let failed = ended.iter().filter(|(j, _, _)| j.state == "failed").count();
    let mut said = match n {
        1 => "1 ended sync".to_string(),
        n => format!("{n} ended syncs, the newest on the right"),
    };
    if failed > 0 {
        said.push_str(&format!("; {failed} failed"));
    }
    let table = ended
        .iter()
        .zip(&secs)
        .zip(&bytes)
        .rev()
        .map(|(((j, a, _), s), b)| SyncRow {
            started: local(*a, "%a %-d %b %H:%M"),
            took: super::took(*s),
            fetched: b.map(crate::serving::human).unwrap_or_default(),
            ended: ended_words(j),
        })
        .collect();
    Some(SyncChart {
        n,
        said,
        c,
        fetched: most.is_some(),
        failed: failed > 0,
        table,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Grid steps are round and hold the largest value in three.
    #[test]
    fn chart_steps_are_round() {
        assert_eq!(step_of(0.0, 1.0), 1.0);
        assert_eq!(step_of(2.0, 1.0), 1.0);
        assert_eq!(step_of(142.0, 1.0), 50.0);
        assert_eq!(step_of(431.0, 1.0), 200.0);
        assert_eq!(step_of(45.0, 1.0), 20.0);
        assert_eq!(step_of(7.0, 1.0), 2.5);
        assert_eq!(num(1349.0), "1,349");
        assert_eq!(num(2.5), "2.5");
    }

    /// A package's line: its points from left to right, the most
    /// downloaded day said; none of a package not downloaded.
    #[test]
    fn spark_line() {
        let days: Vec<(i64, i64)> = (0..30).map(|i| (20_000 + i, i % 5)).collect();
        let s = spark_of(&days).unwrap();
        assert!(s.line.starts_with("2.0,27.0 "), "{}", s.line);
        assert!(s.area.starts_with("2.0,27 2.0,27.0 ") && s.area.ends_with(" 148.0,27"));
        assert_eq!(s.last, ("148.0".to_string(), "3.0".to_string()));
        assert!(s.said.contains("60 in all, most on"), "{}", s.said);
        assert_eq!(s.table.len(), 30);
        let none: Vec<(i64, i64)> = (0..30).map(|i| (20_000 + i, 0)).collect();
        assert!(spark_of(&none).is_none());
    }
    async fn got(app: &Arc<App>, sid: &str, uri: &str) -> String {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .uri(uri)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = crate::web::router(app.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 200, "{uri}");
        let b = axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap();
        String::from_utf8_lossy(&b).into_owned()
    }

    /// A repository's downloads: a bar a day over 30 days, a week over a
    /// year, each with its words; a package's line; nothing where
    /// nothing is counted.
    #[tokio::test]
    async fn download_charts() {
        use crate::serving::status::tests::repo;
        let (_d, app) = crate::serving::proxy::tests::app();
        repo(&app, "acme", pkgpod_engine::Kind::Hosted, json!({}));
        let today = stats::today();
        app.db
            .write(|tx| {
                for d in 0..400 {
                    tx.execute(
                        "INSERT INTO downloads (repo, day, name, version, n)
                         VALUES ('acme', ?1, 'hello', '1.0.0', ?2)",
                        rusqlite::params![today - d, d % 7 + 1],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let since = (today - 400).to_string();
        crate::auth::keys::set_state(&app.db, stats::SINCE, Some(&since)).unwrap();
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let sid = app.auth.create_session(&u).unwrap().0;
        let page = got(&app, &sid, "/r/acme/chart/downloads").await;
        assert_eq!(
            page.matches("<g class=\"b\" tabindex=\"0\"").count(),
            30,
            "{page}"
        );
        assert!(
            page.contains("in 30 days; the most on")
                && page.contains("Today</text>")
                && page.contains("<summary>Show as table</summary>")
                && page.contains("aria-pressed=\"true\" hx-get=\"/r/acme/chart/downloads\""),
            "{page}"
        );
        let year = got(&app, &sid, "/r/acme/chart/downloads?span=year").await;
        assert_eq!(year.matches("<g class=\"b\" tabindex=\"0\"").count(), 52);
        assert!(
            year.contains("in a year, by week") && year.contains("<th>Week</th>"),
            "{year}"
        );
        let spark = got(&app, &sid, "/r/acme/chart/package?name=hello").await;
        assert!(
            spark.trim_start().starts_with("<dd><span class=\"spark\">"),
            "{spark}"
        );
        assert!(spark.contains("in all, most on"), "{spark}");
        let none = got(&app, &sid, "/r/acme/chart/package?name=acme-tools").await;
        assert!(none.trim().is_empty(), "{none}");
        // Counting began a week ago: a week of bars.
        let since = (today - 6).to_string();
        crate::auth::keys::set_state(&app.db, stats::SINCE, Some(&since)).unwrap();
        let page = got(&app, &sid, "/r/acme/chart/downloads").await;
        assert_eq!(page.matches("<g class=\"b\" tabindex=\"0\"").count(), 7);
        assert!(page.contains("in 7 days (counted since"), "{page}");
        crate::auth::keys::set_setting(&app.db, "downloads_days", Some("0")).unwrap();
        assert!(
            got(&app, &sid, "/r/acme/chart/downloads")
                .await
                .trim()
                .is_empty()
        );
    }

    /// A mirror's syncs: bars of how long each took, the oldest on the
    /// left, a dotted line of what each fetched where its report says,
    /// a failed one marked; a running one not drawn.
    #[test]
    fn sync_chart() {
        let job = |id: i64, state: &str, took: i64, report: Value| -> Job {
            serde_json::from_value(json!({
                "id": id, "repo": "acme", "kind": "sync", "state": state,
                "actor": "schedule", "created": 1_797_200_000 + id * 3600,
                "started": 1_797_200_000 + id * 3600,
                "finished": if state == "running" { Value::Null } else { json!(1_797_200_000 + id * 3600 + took) },
                "summary": "connection refused", "report": report,
            }))
            .unwrap()
        };
        // The reports as the syncs write them: an http mirror's, and
        // rsync's, its passes summed.
        let http = pkgpod_mirror::http::SyncReport {
            downloaded_bytes: 2 << 30,
            ..Default::default()
        };
        let pass = |stage: &str, bytes: u64| pkgpod_mirror::rsync::Pass {
            stage: stage.into(),
            bytes_transferred: bytes,
            ..Default::default()
        };
        let rsync = pkgpod_mirror::rsync::RsyncReport {
            passes: vec![pass("pool", 768 << 20), pass("indices", 256 << 20)],
            ok: true,
            ..Default::default()
        };
        let jobs = vec![
            job(4, "running", 0, Value::Null),
            job(3, "ok", 600, serde_json::to_value(&http).unwrap()),
            job(2, "failed", 30, json!({})),
            job(1, "ok", 300, serde_json::to_value(&rsync).unwrap()),
        ];
        let c = syncs("acme", &jobs).unwrap();
        assert_eq!((c.n, c.fetched, c.failed), (3, true, true));
        assert_eq!(c.c.bars.len(), 3);
        assert!(
            c.c.bars[0].said.contains(": 5 min, 1.0 GiB fetched, done"),
            "{}",
            c.c.bars[0].said
        );
        assert!(
            c.c.bars[1].fail
                && c.c.bars[1]
                    .said
                    .ends_with("failed: the upstream refused the connection")
        );
        assert_eq!(c.c.points.len(), 2);
        assert!(c.c.marks.iter().any(|m| m.text == "✗"));
        assert_eq!(c.c.grid[3].left, "15 min");
        assert_eq!(c.table[0].took, "10 min");
        let html = c.render().unwrap();
        assert!(
            html.contains("What it fetched (right)") && html.contains("class=\"b fail\""),
            "{html}"
        );
        assert!(syncs("acme", &jobs[..1]).is_none());
    }
    /// A mirror's Syncs tab has the chart; its jobs polled elsewhere
    /// (Sync & change) have not.
    #[tokio::test]
    async fn syncs_tab_has_the_chart() {
        use tower::ServiceExt;
        let (_d, app) = crate::serving::proxy::tests::app();
        let m = crate::jobs::mirror_index::test_mirror(&app, "acme", "public", "");
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO jobs (repo, kind, state, actor, created, started, finished, report)
                     VALUES (?1, 'sync', 'ok', 'schedule', 100, 100, 700, '{\"downloaded_bytes\": 2048}')",
                    [m.id],
                )
            })
            .unwrap();
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let sid = app.auth.create_session(&u).unwrap().0;
        let ask = |target: Option<&str>| {
            let mut b = axum::http::Request::builder()
                .uri("/r/acme/jobs")
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
                .header("hx-request", "true");
            if let Some(t) = target {
                b = b.header("hx-target", t);
            }
            b.body(axum::body::Body::empty()).unwrap()
        };
        let body = |r: Response| async {
            let b = axum::body::to_bytes(r.into_body(), 1 << 22).await.unwrap();
            String::from_utf8_lossy(&b).into_owned()
        };
        let router = crate::web::router(app.clone());
        let tab = body(router.clone().oneshot(ask(Some("tab"))).await.unwrap()).await;
        assert!(tab.contains("The last sync</h2>"), "{tab}");
        assert!(tab.contains("10 min, 2.0 KiB fetched, done"), "{tab}");
        let polled = body(router.oneshot(ask(None)).await.unwrap()).await;
        assert!(!polled.contains("class=\"chart\""), "{polled}");
    }
}
