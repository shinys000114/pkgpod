// SPDX-License-Identifier: AGPL-3.0-only

//! 5-field cron expressions (minute hour day-of-month month day-of-week)
//! with lists, ranges, steps, month/day names and the @hourly/@daily/
//! @weekly/@monthly/@yearly macros, read as Vixie cron reads them. When
//! both day fields are restricted a day matches if either does; a day
//! field that starts with `*` (`*/2` too) is not restricted. A step
//! counts from its range's start in each month, day or hour (`*/2` in
//! the day of month is the 1st, 3rd, ..., 31st, then the 1st again). One
//! that matches no day of any year (`0 0 30 2 *`) is refused.
//!
//! They are read against the server's wall clock, which jumps where
//! summer time begins or ends: [`Cron::fires`] says when a schedule runs
//! then, as Vixie cron runs it, and the scheduler ([`window`]) and the
//! times shown ([`Cron::next_after`]) both go by it.

use jiff::civil::{Date, DateTime};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minute: u64,
    hour: u32,
    dom: u32,
    month: u16,
    dow: u8,
    dom_any: bool,
    dow_any: bool,
    /// Its minute or its hour field starts with `*`: it runs on an
    /// interval, not at fixed times of the day (where the clock jumps,
    /// [`Cron::fires`]).
    wild: bool,
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

const MINUTE: SignedDuration = SignedDuration::from_mins(1);

/// How far the clock may jump, ahead or back, and still be followed
/// minute by minute (summer time, a server that stalled): one that
/// jumps further was set, and only the minute it was set to is run.
pub const JUMP: SignedDuration = SignedDuration::from_hours(3);

/// How far ahead runs are looked for, in days: a whole cycle of the
/// calendar's weekdays and leap days (28 years), in which a schedule
/// that runs at all does.
const AHEAD_DAYS: i64 = 28 * 366;

fn value(s: &str, lo: u32, hi: u32, names: &[&str], base: u32) -> Result<u32, String> {
    let lower = s.to_ascii_lowercase();
    if let Some(i) = names.iter().position(|n| *n == lower) {
        return Ok(i as u32 + base);
    }
    let v: u32 = s.parse().map_err(|_| format!("bad value {s:?}"))?;
    if v < lo || v > hi {
        return Err(format!("{v} is outside {lo}-{hi}"));
    }
    Ok(v)
}

/// Bits lo..=hi set by one field; `true` when the field starts with `*`
/// (`*`, `*/2`), as Vixie cron tells an unrestricted one.
fn field(s: &str, lo: u32, hi: u32, names: &[&str], base: u32) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, st)) => {
                let st: u32 = st.parse().map_err(|_| format!("bad step in {part:?}"))?;
                if st == 0 {
                    return Err(format!("step 0 in {part:?}"));
                }
                if st > hi - lo + 1 {
                    return Err(format!("step {st} in {part:?} is longer than {lo}-{hi}"));
                }
                (r, st)
            }
            None => (part, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                value(a, lo, hi, names, base)?,
                value(b, lo, hi, names, base)?,
            )
        } else {
            let v = value(range, lo, hi, names, base)?;
            (v, if part.contains('/') { hi } else { v })
        };
        if a > b {
            return Err(format!("empty range {range:?}"));
        }
        let mut v = a;
        while v <= b {
            bits |= 1 << v;
            v = v.saturating_add(step);
        }
    }
    Ok((bits, s.starts_with('*')))
}

/// `t` to its whole minute.
fn minute_of(t: Timestamp) -> Timestamp {
    Timestamp::from_second(t.as_second().div_euclid(60) * 60).unwrap_or(t)
}

/// The minutes whose schedules the scheduler runs at `now`, having run
/// those up to `last`: the ones after `last` up to `now` (whole), so a
/// minute it came late for is not lost; none while the clock is back
/// behind `last` (what ran is not run again); `now`'s alone the first
/// time, or once the clock jumped further than [`JUMP`] either way.
pub fn window(last: Option<Timestamp>, now: Timestamp) -> Option<(Timestamp, Timestamp)> {
    let now = minute_of(now);
    match last {
        Some(l) if now > l && now.duration_since(l) <= JUMP => Some((l, now)),
        Some(l) if now <= l && l.duration_since(now) <= JUMP => None,
        _ => Some((now.checked_sub(MINUTE).ok()?, now)),
    }
}

impl Cron {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let e = expr.trim();
        let e = match e {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            e => e,
        };
        let f: Vec<&str> = e.split_whitespace().collect();
        let [mi, h, dom, mon, dow] = f[..] else {
            return Err(format!(
                "{expr:?}: a schedule has 5 fields (minute hour day month weekday) or is @hourly, @daily, ..."
            ));
        };
        let err = |what: &str, e: String| format!("{expr:?}: {what}: {e}");
        let (minute, any_minute) = field(mi, 0, 59, &[], 0).map_err(|e| err("minute", e))?;
        let (hour, any_hour) = field(h, 0, 23, &[], 0).map_err(|e| err("hour", e))?;
        let (d, dom_any) = field(dom, 1, 31, &[], 0).map_err(|e| err("day of month", e))?;
        let (m, _) = field(mon, 1, 12, &MONTHS, 1).map_err(|e| err("month", e))?;
        let (mut w, dow_any) = field(dow, 0, 7, &DAYS, 0).map_err(|e| err("day of week", e))?;
        if w & (1 << 7) != 0 {
            w |= 1; // 7 is Sunday too
        }
        let c = Self {
            minute,
            hour: hour as u32,
            dom: d as u32,
            month: m as u16,
            dow: (w & 0x7f) as u8,
            dom_any,
            dow_any,
            wild: any_minute || any_hour,
        };
        if !c.some_day() {
            return Err(format!(
                "{expr:?}: no day of any year matches it, so it never runs"
            ));
        }
        Ok(c)
    }

    /// Whether some day matches: in 28 years every date falls on every
    /// day of the week, 29 February too (2000 to 2027).
    fn some_day(&self) -> bool {
        let mut d = jiff::civil::date(2000, 1, 1);
        for _ in 0..AHEAD_DAYS {
            if self.day_matches(d) {
                return true;
            }
            match d.tomorrow() {
                Ok(n) => d = n,
                Err(_) => return false,
            }
        }
        false
    }

    fn day_matches(&self, d: Date) -> bool {
        let has = |bits: u64, v: i8| bits & (1 << v as u32) != 0;
        if !has(self.month as u64, d.month()) {
            return false;
        }
        let dom = has(self.dom as u64, d.day());
        let dow = has(self.dow as u64, d.weekday().to_sunday_zero_offset());
        if self.dom_any || self.dow_any {
            dom && dow
        } else {
            dom || dow
        }
    }

    /// When in a day it runs, where it goes by the time of day and the
    /// weekday alone (every day of every month, or some weekdays): its
    /// minutes (bit n: minute n), hours (bit n: hour n) and weekdays (bit
    /// 0: Sunday; all seven: every day). None for one that goes by the
    /// day of the month or the month.
    pub fn times(&self) -> Option<(u64, u32, u8)> {
        const MONTHS: u16 = 0x1ffe;
        const DATES: u32 = 0xffff_fffe;
        if self.month != MONTHS || self.dom != DATES {
            return None;
        }
        let days = match self.dom_any || self.dow_any {
            true => self.dow,
            false => 0x7f,
        };
        Some((self.minute, self.hour, days))
    }

    fn hour_matches(&self, h: i8) -> bool {
        self.hour & (1 << h as u32) != 0
    }

    pub fn matches(&self, t: DateTime) -> bool {
        self.minute & (1 << t.minute() as u32) != 0
            && self.hour_matches(t.hour())
            && self.day_matches(t.date())
    }

    /// Whether it runs at minute `at` (whole) of the wall clock of `tz`.
    /// Where the clock jumps, as Vixie cron runs it: a time the clock
    /// skips (summer time begins) runs once at the first minute after,
    /// if the schedule is at fixed times of the day; one on an interval
    /// (its minute or hour field starts with `*`) runs there only if
    /// that minute matches. A time the clock goes through twice (summer
    /// time ends) runs the first time alone at fixed times, both times
    /// on an interval.
    pub fn fires(&self, tz: &TimeZone, at: Timestamp) -> bool {
        let now = tz.to_datetime(at);
        let Ok(before) = at.checked_sub(MINUTE) else {
            return self.matches(now);
        };
        let prev = tz.to_datetime(before);
        if prev.duration_until(now) > MINUTE && !self.wild {
            // The clock jumped ahead over the minutes between.
            let mut m = prev;
            while m < now {
                m = match m.checked_add(MINUTE) {
                    Ok(m) => m,
                    Err(_) => return false,
                };
                if self.matches(m) {
                    return true;
                }
            }
            return false;
        }
        if !self.matches(now) {
            return false;
        }
        // The second time through: the clock went back over it.
        self.wild
            || tz
                .to_ambiguous_timestamp(now)
                .earlier()
                .is_ok_and(|first| first >= at)
    }

    /// The first minute after `after`, up to `until`, at which it runs
    /// ([`Cron::fires`]).
    pub fn first_run(
        &self,
        tz: &TimeZone,
        after: Timestamp,
        until: Timestamp,
    ) -> Option<Timestamp> {
        let mut at = minute_of(after);
        while at < until {
            at = at.checked_add(MINUTE).ok()?;
            if self.fires(tz, at) {
                return Some(at);
            }
            if let Some(past) = self.past(tz, at) {
                at = past;
            }
        }
        None
    }

    /// Where nothing can run until the wall clock's day of `at` ends
    /// (the day does not match), or else its hour (the hour does not):
    /// the last minute of it, if the clock runs straight there.
    fn past(&self, tz: &TimeZone, at: Timestamp) -> Option<Timestamp> {
        let now = tz.to_datetime(at);
        let ends = [
            (!self.day_matches(now.date())).then(|| now.date().at(23, 59, 0, 0)),
            (!self.hour_matches(now.hour()))
                .then(|| now.with().minute(59).build().ok())
                .flatten(),
        ];
        for end in ends.into_iter().flatten() {
            let n = now.duration_until(end);
            if n <= SignedDuration::ZERO {
                continue;
            }
            let Ok(to) = at.checked_add(n) else { continue };
            if tz.to_datetime(to) == end {
                return Some(to);
            }
        }
        None
    }

    /// When it runs next after `t`, in `t`'s time zone: none if not in
    /// the next 28 years.
    pub fn next_after(&self, t: &ZonedDateTime) -> Option<ZonedDateTime> {
        let tz = t.time_zone();
        let after = t.timestamp();
        let until = after
            .checked_add(SignedDuration::from_hours(24 * AHEAD_DAYS))
            .ok()?;
        self.first_run(tz, after, until)
            .map(|at| at.to_zoned_datetime(tz.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn parse_and_match() {
        let c = Cron::parse("*/15 2-4 * * *").unwrap();
        assert!(c.matches(date(2026, 11, 20).at(3, 45, 0, 0)));
        assert!(!c.matches(date(2026, 11, 20).at(5, 0, 0, 0)));
        assert!(!c.matches(date(2026, 11, 20).at(3, 10, 0, 0)));
        // 2026-11-20 is a Friday.
        let fri = Cron::parse("0 12 * * fri").unwrap();
        assert!(fri.matches(date(2026, 11, 20).at(12, 0, 0, 0)));
        assert!(!fri.matches(date(2026, 11, 21).at(12, 0, 0, 0)));
        // Both day fields restricted: either matches.
        let either = Cron::parse("0 0 1 * mon").unwrap();
        assert!(either.matches(date(2026, 11, 23).at(0, 0, 0, 0))); // a Monday
        assert!(either.matches(date(2026, 12, 1).at(0, 0, 0, 0)));
        assert!(
            Cron::parse("0 0 * * 7")
                .unwrap()
                .matches(date(2026, 11, 22).at(0, 0, 0, 0))
        );
        assert_eq!(
            Cron::parse("@daily").unwrap(),
            Cron::parse("0 0 * * *").unwrap()
        );
        for bad in [
            "",
            "* * * *",
            "60 * * * *",
            "* * * * * *",
            "*/0 * * * *",
            "5-1 * * * *",
            "x * * * *",
            "30/4294967295 * * * *",
            "0 0 */32 * *",
        ] {
            assert!(Cron::parse(bad).is_err(), "{bad:?}");
        }
        // A step past the range's end: only the start.
        let c = Cron::parse("30/45 * * * *").unwrap();
        assert!(c.matches(date(2026, 11, 20).at(20, 30, 0, 0)));
        assert!(!c.matches(date(2026, 11, 20).at(20, 15, 0, 0)));
        assert!(!c.matches(date(2026, 11, 20).at(20, 0, 0, 0)));
    }

    #[test]
    fn next_run_in_a_time_zone() {
        let tz = jiff::tz::TimeZone::get("Asia/Seoul").unwrap();
        let now = date(2026, 11, 20)
            .at(14, 7, 30, 0)
            .to_zoned_datetime(tz)
            .unwrap();
        let c = Cron::parse("0 */6 * * *").unwrap();
        let next = c.next_after(&now).unwrap();
        assert_eq!(next.datetime(), date(2026, 11, 20).at(18, 0, 0, 0));
        let monthly = Cron::parse("@monthly").unwrap().next_after(&now).unwrap();
        assert_eq!(monthly.datetime(), date(2026, 12, 1).at(0, 0, 0, 0));
    }

    /// A day field that starts with `*` is not restricted, `*/2` as `*`
    /// (Vixie cron): the other day field must match too. A step counts
    /// from the 1st in each month. One that matches no day of any year
    /// is refused; 29 February is a day, found years ahead.
    #[test]
    fn cron_day_fields_as_vixie_cron_reads_them() {
        let at = |y, m, d| date(y, m, d).at(0, 0, 0, 0);
        // Odd days that are Mondays: the 23rd; not the 30th (even), nor
        // the 1st (a Sunday).
        let c = Cron::parse("0 0 */2 * mon").unwrap();
        assert!(c.matches(at(2026, 11, 23)));
        assert!(!c.matches(at(2026, 11, 30)));
        assert!(!c.matches(at(2026, 11, 1)));
        // Both restricted: either.
        let c = Cron::parse("0 0 1-31/2 * mon").unwrap();
        assert!(c.matches(at(2026, 11, 30)) && c.matches(at(2026, 11, 1)));
        // The 31st, then the 1st.
        let c = Cron::parse("0 0 */2 * *").unwrap();
        assert!(c.matches(at(2026, 12, 31)) && c.matches(at(2027, 1, 1)));
        for never in [
            "0 0 30 2 *",
            "0 0 31 4,6,9,11 *",
            "0 0 30,31 feb *",
            "0 0 31 2 */2",
        ] {
            let e = Cron::parse(never).unwrap_err();
            let want = format!("{never:?}: no day of any year matches it, so it never runs");
            assert_eq!(e, want);
        }
        // Either day field: Mondays in February.
        Cron::parse("0 0 31 2 mon").unwrap();
        let now = at(2026, 12, 4).to_zoned_datetime(TimeZone::UTC).unwrap();
        let next = |e: &str| Cron::parse(e).unwrap().next_after(&now).unwrap();
        assert_eq!(next("0 0 29 2 *").datetime(), at(2028, 2, 29));
        // 29 February on a Sunday, Wednesday or Saturday: 2032's.
        assert_eq!(next("0 0 29 2 */3").datetime(), at(2032, 2, 29));
    }

    /// Where summer time begins (New York, 2026-03-08, 02:00 to 03:00) a
    /// fixed time the clock skips runs at 03:00, once; an interval runs
    /// where the minutes after match. Where it ends (2026-11-01, 02:00
    /// back to 01:00) a fixed time runs the first time through, an
    /// interval both times.
    #[test]
    fn cron_runs_through_summer_time_as_vixie_cron() {
        let tz = TimeZone::get("America/New_York").unwrap();
        let runs = |expr: &str, from: &str, n: usize| -> Vec<String> {
            let c = Cron::parse(expr).unwrap();
            let from: Timestamp = from.parse().unwrap();
            let mut t = from.to_zoned_datetime(tz.clone());
            (0..n)
                .map(|_| {
                    t = c.next_after(&t).unwrap();
                    t.strftime("%m-%d %H:%M %Z").to_string()
                })
                .collect()
        };
        // From 00:00 EST.
        let spring = "2026-03-08T05:00:00Z";
        let both = ["03-08 03:00 EDT", "03-09 02:30 EDT"];
        assert_eq!(runs("30 2 * * *", spring, 2), both);
        let both = ["03-08 03:00 EDT", "03-09 02:15 EDT"];
        assert_eq!(runs("15,45 2 * * *", spring, 2), both);
        let both = ["03-08 03:00 EDT", "03-09 03:00 EDT"];
        assert_eq!(runs("0 3 * * *", spring, 2), both);
        let hourly = ["03-08 00:30 EST", "03-08 01:30 EST", "03-08 03:30 EDT"];
        assert_eq!(runs("30 * * * *", spring, 3), hourly);
        let every = [
            "03-08 01:00 EST",
            "03-08 01:20 EST",
            "03-08 01:40 EST",
            "03-08 03:00 EDT",
            "03-08 03:20 EDT",
        ];
        assert_eq!(runs("*/20 1-3 * * *", spring, 5), every);
        // From 00:00 EDT.
        let fall = "2026-11-01T04:00:00Z";
        let both = ["11-01 01:30 EDT", "11-02 01:30 EST"];
        assert_eq!(runs("30 1 * * *", fall, 2), both);
        let both = ["11-01 01:00 EDT", "11-02 01:00 EST"];
        assert_eq!(runs("0 1 * * *", fall, 2), both);
        let both = ["11-01 02:00 EST", "11-02 02:00 EST"];
        assert_eq!(runs("0 2 * * *", fall, 2), both);
        let hourly = [
            "11-01 00:30 EDT",
            "11-01 01:30 EDT",
            "11-01 01:30 EST",
            "11-01 02:30 EST",
        ];
        assert_eq!(runs("30 * * * *", fall, 4), hourly);
    }

    /// The scheduler runs the minutes after the last it ran up to now,
    /// one it came late for too; none while the clock is back behind
    /// it; now's alone the first time and after a jump of more than
    /// three hours, either way.
    #[test]
    fn cron_schedule_window_follows_the_clock() {
        let t = |s: &str| format!("2026-12-04T{s}Z").parse::<Timestamp>().unwrap();
        assert_eq!(
            window(None, t("12:00:40")),
            Some((t("11:59:00"), t("12:00:00")))
        );
        let last = Some(t("12:00:00"));
        assert_eq!(window(last, t("12:00:59")), None);
        let late = window(last, t("12:04:10"));
        assert_eq!(late, Some((t("12:00:00"), t("12:04:00"))));
        assert_eq!(window(last, t("11:10:00")), None);
        for (now, from, to) in [
            ("08:00:30", "07:59:00", "08:00:00"),
            ("16:00:00", "15:59:00", "16:00:00"),
        ] {
            assert_eq!(window(last, t(now)), Some((t(from), t(to))), "{now}");
        }
        // A run it came late for runs then, once.
        let c = Cron::parse("2 12 * * *").unwrap();
        let (from, to) = late.unwrap();
        assert_eq!(c.first_run(&TimeZone::UTC, from, to), Some(t("12:02:00")));
        assert_eq!(c.first_run(&TimeZone::UTC, t("12:02:00"), to), None);
    }
}
