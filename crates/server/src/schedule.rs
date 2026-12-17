// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, explicit calendars for persistent source refreshes.
use pkgpod_sqlite::queue::Timer;
use serde::Deserialize;
use std::{collections::HashSet, io::Read, path::Path};
use time::OffsetDateTime;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schedule: Vec<Spec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    name: String,
    repo: String,
    at: Option<i64>,
    every_seconds: Option<i64>,
    cron: Option<String>,
    #[serde(default)]
    offset_minutes: i32,
    start: Option<String>,
    end: Option<String>,
    missed: Option<String>,
}

#[derive(Default)]
pub(crate) struct Calendar(Vec<Rule>);

struct Rule {
    input: Spec,
    window: Option<(i64, i64)>,
    cron: Option<Cron>,
}

struct Cron([u64; 5]);

fn field(value: &str, min: u8, max: u8) -> Option<u64> {
    let mut bits = 0;
    for part in value.split(',') {
        let (bounds, step) = match part.split_once('/') {
            Some((bounds, n)) => (bounds, n.parse::<u8>().ok()?),
            None => (part, 1),
        };
        if step == 0 {
            return None;
        }
        let (lo, hi) = match bounds.split_once('-') {
            Some((a, b)) => (a.parse().ok()?, b.parse().ok()?),
            None if bounds == "*" => (min, max),
            None => {
                let n = bounds.parse().ok()?;
                (n, if part.contains('/') { max } else { n })
            }
        };
        if lo < min || hi > max || lo > hi {
            return None;
        }
        for i in (lo..=hi).step_by(step.into()) {
            bits |= 1u64 << i;
        }
    }
    Some(bits)
}

impl Cron {
    fn parse(text: &str) -> Option<Self> {
        let mut tokens = text.split_whitespace();
        let mut fields = [0; 5];
        for (i, (min, max)) in [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
            .into_iter()
            .enumerate()
        {
            fields[i] = field(tokens.next()?, min, max)?;
        }
        if tokens.next().is_some() {
            return None;
        }
        if fields[4] & 128 != 0 {
            fields[4] |= 1
        }
        fields[4] &= 127;
        Some(Self(fields))
    }

    fn latest(&self, local: i64) -> Option<i64> {
        // At most seven missed days are considered. Check dates before
        // scanning for an hour or minute within a matching day.
        let [minutes, hours, dates, months, weekdays] = self.0;
        let today = local.div_euclid(86400);
        for d in 0..=7 {
            let base = (today - d) * 86400;
            let day = OffsetDateTime::from_unix_timestamp(base).ok()?;
            if months & (1 << day.month() as u8) == 0 {
                continue;
            }
            let date = dates & (1 << day.day()) != 0;
            let weekday = weekdays & (1 << day.weekday().number_days_from_sunday()) != 0;
            let unrestricted = dates == 0xffff_fffe || weekdays == 127;
            if !(if unrestricted {
                date && weekday
            } else {
                date || weekday
            }) {
                continue;
            }
            for h in (0..24).rev() {
                let t = base + h * 3600;
                if t > local || hours & (1 << h) == 0 {
                    continue;
                }
                let max = ((local - t) / 60).min(59);
                let mask = minutes & ((1u64 << (max + 1)) - 1);
                if mask != 0 {
                    let due = t + i64::from(63 - mask.leading_zeros()) * 60;
                    return (local - due <= 7 * 86400).then_some(due);
                }
            }
        }
        None
    }
}

impl Rule {
    fn parse(input: Spec) -> Option<Self> {
        if !pkgpod_model::valid_request_id(&input.name)
            || !pkgpod_model::valid_repo(&input.repo)
            || !(-840..=840).contains(&input.offset_minutes)
            || !matches!(input.missed.as_deref(), None | Some("skip" | "latest"))
        {
            return None;
        }
        let window = match (&input.start, &input.end) {
            (None, None) => None,
            (Some(a), Some(b)) if a != b => {
                Some((crate::traffic::minute(a)?, crate::traffic::minute(b)?))
            }
            _ => return None,
        };
        let cron = match (input.at, input.every_seconds, input.cron.as_deref()) {
            (Some(0..), None | Some(60..), None) => None,
            (None, None, Some(text)) => Some(Cron::parse(text)?),
            _ => return None,
        };
        Some(Self {
            input,
            window,
            cron,
        })
    }

    fn event(&self, now: i64) -> Timer {
        let offset = i64::from(self.input.offset_minutes) * 60;
        let local = now + offset;
        let minute = local.rem_euclid(86400) / 60;
        let open = self.window.is_none_or(|(a, b)| {
            if a < b {
                (a..b).contains(&minute)
            } else {
                minute >= a || minute < b
            }
        });
        let due = if let Some(cron) = &self.cron {
            cron.latest(local).map(|time| time - offset)
        } else {
            self.input.at.filter(|&start| start <= now).map(|start| {
                self.input
                    .every_seconds
                    .map_or(start, |n| now - (now - start) % n)
            })
        };
        Timer {
            name: self.input.name.clone(),
            repo: self.input.repo.clone(),
            open,
            due: due
                .filter(|&time| self.input.missed.as_deref() != Some("skip") || now - time < 60),
        }
    }
}

impl Calendar {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(262145).read_to_string(&mut text))
            .map_err(|e| format!("Cannot read sync schedule {}: {e}", path.display()))?;
        if text.len() > 262144 {
            return Err("Sync schedule exceeds 256 KiB".into());
        }
        Self::parse(&text)
    }

    fn parse(text: &str) -> Result<Self, String> {
        let file: File = toml::from_str(text).map_err(|_| "Invalid sync schedule TOML")?;
        let mut names = HashSet::new();
        if !(1..=128).contains(&file.schedule.len()) {
            return Err("Expected 1 to 128 schedules".into());
        }
        let mut rules = Vec::new();
        for spec in file.schedule {
            let name = spec.name.clone();
            if !names.insert(name.clone()) {
                return Err(format!("Duplicate schedule {name}"));
            }
            rules.push(Rule::parse(spec).ok_or_else(|| format!("Invalid sync schedule {name}"))?);
        }
        Ok(Self(rules))
    }

    pub(crate) fn events(&self, now: i64) -> Vec<Timer> {
        self.0.iter().map(|r| r.event(now)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_weekday_and_offset() {
        let calendar=Calendar::parse("[[schedule]]\nname='work'\nrepo='test'\ncron='*/15 9-18 * * 1-5'\noffset_minutes=540\nstart='09:00'\nend='19:00'").unwrap();
        // 1970-01-01 was Thursday. At 09:16 KST the last slot was 09:15.
        let slot = &calendar.events(16 * 60)[0];
        assert!(slot.open);
        assert_eq!(slot.due, Some(15 * 60));
        let weekend = &calendar.events(2 * 86400 + 11 * 3600)[0];
        assert!(!weekend.open);
        assert_eq!(weekend.due, Some(86400 + 9 * 3600 + 45 * 60));
        assert!(Cron::parse("60 3 * * *").is_none());
        assert!(Cron::parse("*/0 3 * * *").is_none());
    }

    #[test]
    fn intervals_skip_or_coalesce() {
        let text = "[[schedule]]\nname='clock'\nrepo='test'\nat=200\nevery_seconds=300\n";
        let calendar = Calendar::parse(text).unwrap();
        assert_eq!(calendar.events(199)[0].due, None);
        assert_eq!(calendar.events(900)[0].due, Some(800));
        let skip = Calendar::parse(&format!("{text}missed='skip'")).unwrap();
        assert_eq!(skip.events(900)[0].due, None);
        assert_eq!(skip.events(1120)[0].due, Some(1100));
    }
}
