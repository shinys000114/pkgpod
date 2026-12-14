// SPDX-License-Identifier: AGPL-3.0-only

//! The pkgpod engine: repositories of any format, their versions as
//! state trees, labels (snapshots), rollback, promotion, retention and
//! garbage collection.
//!
//! Formats plug in through [`format::Format`]; the engine never looks
//! inside a blob.

pub mod cache;
pub mod check;
pub mod first_seen;
pub mod format;
pub mod gate;
pub mod group;
pub mod held;
pub mod history;
pub mod loss;
pub mod quota;
pub mod schema;
pub mod secrets;
pub mod settings;
pub mod state;
pub mod tree;
pub mod usage;
pub mod version;

mod engine;
mod gc;
mod protect;
mod seen;
mod storage;

pub use engine::{
    Actor, CatalogRow, DryRun, Engine, Ensure, Found, NewRepo, Origin, Outcome, PackageChange,
    Plan, Trust, Version,
};
pub use engine::{Label, LabelKind, LabelSet};
pub use first_seen::FirstSeen;
pub use format::{
    CheckCx, Checked, Cx, FormHints, Format, Indexed, Item, PublishCx, RepoInfo, Signer, Upload,
};
pub use gc::{GRACE, GcReport, MAX_GRACE};
pub use group::{Leave, Left, Listed, Via, read_members};
pub use held::{Held, Reapplied};
pub use history::FileVersion;
pub use protect::moves_immutable;
pub use protect::unused_publish_rules;
pub use seen::{HELD_WALK, Seen};
pub use state::{Redaction, State, StateRow, States};
pub use storage::{Disk, DiskState, MARK, Storage, problem as storage_problem};
pub use tree::{Change, Edit, Entry, Objects};

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Base(#[from] pkgpod_base::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    /// A condition the client set on a write does not hold (a files
    /// upload's `if_absent` or `if_match`): answered 412.
    #[error("{0}")]
    Precondition(String),
    /// The repository a write is for, as its caller found it, is
    /// deleted, though one may have been made again under its name since
    /// (which the write is not for): answered as a repository not there.
    #[error("{0}")]
    Deleted(String),
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// A write to a storage the server found offline: its directory
    /// does not hold its mark ([`Engine::check_storages`]).
    #[error("{0}")]
    Offline(String),
    /// What a write would add past a repository's quota, refused
    /// ([`crate::quota`]): answered 507, as a disk too full is
    /// ([`Error::full`]), in its own words (which name no file).
    #[error("{0}")]
    Quota(String),
}

impl Error {
    /// Whether the client is at fault, not the server: what it asks is
    /// refused, not there (or deleted) or clashes. Such an error says so
    /// in words a client may be told, which name no file of the server;
    /// the others are the server's own failures (its store, its
    /// database, its data), whose words may name one.
    pub fn is_client(&self) -> bool {
        matches!(
            self,
            Error::Invalid(_)
                | Error::NotFound(_)
                | Error::Conflict(_)
                | Error::Precondition(_)
                | Error::Deleted(_)
        )
    }

    /// Whether it failed because a disk (or a quota) is full.
    pub fn full(&self) -> bool {
        match self {
            Error::Base(e) => e.full(),
            Error::Db(e) => pkgpod_base::db_full(e),
            Error::Quota(_) => true,
            _ => false,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Base(e.into())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Kinds of repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Filled by uploads and operations (and imports); versioned.
    Hosted,
    /// Follows an upstream; its received tree is served in place. Its
    /// syncs are kept as versions only where it is told to
    /// ([`RepoInfo::versioned_mirror`]).
    Mirror,
    /// Reads other repositories of its format (its members) in order;
    /// holds nothing itself.
    Group,
    /// Fetches from an upstream registry when asked, and keeps what it
    /// fetched (a cache, managed by hand); no versions.
    Proxy,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Hosted => "hosted",
            Kind::Mirror => "mirror",
            Kind::Group => "group",
            Kind::Proxy => "proxy",
        }
    }

    pub fn parse(s: &str) -> Result<Kind> {
        Ok(match s {
            "hosted" => Kind::Hosted,
            "mirror" => Kind::Mirror,
            "group" => Kind::Group,
            "proxy" => Kind::Proxy,
            _ => {
                return Err(Error::Invalid(format!(
                    "unknown repository kind {s:?}: hosted, mirror, group or proxy"
                )));
            }
        })
    }

    pub fn versioned(&self) -> bool {
        !matches!(self, Kind::Mirror | Kind::Group | Kind::Proxy)
    }
}

/// Repository and storage names: lowercase letters, digits, `.`, `_`,
/// `-`, starting with a letter or digit, at most 64 characters.
pub fn check_name(what: &str, s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{what} name {s:?}: use lowercase letters, digits, '.', '_' and '-', starting with a letter or digit"
        )))
    }
}

/// Label names: letters, digits, `.`, `_`, `-`, `+`, starting with a
/// letter or digit, at most 100 characters; not a version number (`12`,
/// `v12`) nor a time ([`time_shaped`]), which a snapshot address reads
/// as those.
pub fn check_label(s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 100
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    if !ok {
        return Err(Error::Invalid(format!(
            "label {s:?}: use letters, digits, '.', '_', '-' and '+', starting with a letter or digit"
        )));
    }
    if time_shaped(s) {
        return Err(Error::Invalid(format!(
            "label {s:?} looks like a time (YYYYMMDD or YYYYMMDDTHHMMSSZ)"
        )));
    }
    if s.parse::<i64>().is_ok()
        || s.strip_prefix('v')
            .is_some_and(|n| n.parse::<i64>().is_ok())
    {
        return Err(Error::Invalid(format!(
            "label {s:?} looks like a version number"
        )));
    }
    Ok(())
}

/// Whether `s` has the shape of a time address, a real time or not:
/// `YYYYMMDD` or `YYYYMMDDTHHMMSSZ` (UTC, as apt's `--snapshot` gives
/// it).
pub fn time_shaped(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    match b.len() {
        8 => digits(0..8),
        16 => digits(0..8) && b[8] == b'T' && digits(9..15) && b[15] == b'Z',
        _ => false,
    }
}

/// The time (unix seconds) a time address names
/// ([`Engine::resolve_at`]): `YYYYMMDDTHHMMSSZ` that second (UTC),
/// `YYYYMMDD` the last second of that day; none for other text or a
/// date or time that does not exist.
pub fn time_address(s: &str) -> Option<i64> {
    if !time_shaped(s) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(4..6)?, n(6..8)?);
    let (h, min, sec) = if s.len() == 16 {
        (n(9..11)?, n(11..13)?, n(13..15)?)
    } else {
        (23, 59, 59)
    };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=12).contains(&m) || !(1..=days).contains(&d) || h > 23 || min > 59 || sec > 59 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86400 + h * 3600 + min * 60 + sec)
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar
/// (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A promote's summary: what it took, then where from, last
/// (`promoted <what> from <repository> <at>`), where [`promoted_from`]
/// finds the repository. `what` is a count and names that hold no space
/// (a dist's, checked before a version is made), so no " from ".
pub fn promoted(what: &str, from: &str, at: &str) -> String {
    format!("promoted {what} from {from} {at}")
}

/// The repository a [`promoted`] summary took from, and where its clause
/// (` from <repository> <at>`) starts in `summary`; none for any other
/// summary. The server names the source only to who may read it.
pub fn promoted_from(summary: &str) -> Option<(usize, &str)> {
    const FROM: &str = " from ";
    let rest = summary.strip_prefix("promoted ")?;
    let at = summary.len() - rest.len() + rest.find(FROM)?;
    let name = summary[at + FROM.len()..].split(' ').next()?;
    (!name.is_empty()).then_some((at, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_are_those_a_format_can_offer() {
        for k in [Kind::Hosted, Kind::Mirror, Kind::Group, Kind::Proxy] {
            assert_eq!(Kind::parse(k.as_str()).unwrap(), k);
            let v = serde_json::to_value(k).unwrap();
            assert_eq!(serde_json::from_value::<Kind>(v).unwrap(), k);
        }
        // Imports are jobs that fill a hosted repository, not a kind.
        let e = Kind::parse("import").unwrap_err().to_string();
        assert!(!e.contains("import,"), "{e}");
        assert!(serde_json::from_value::<Kind>(serde_json::json!("import")).is_err());
    }

    /// A label is refused where a snapshot address would read it as a
    /// version number or a time; a time address reads as its second
    /// (UTC), a day as its last.
    #[test]
    fn labels_shaped_like_numbers_or_times_are_refused() {
        for ok in [
            "stable",
            "release-1",
            "2026.11",
            "20261101T0000Z",
            "v1.2",
            "1.0.0",
        ] {
            assert!(check_label(ok).is_ok(), "{ok}");
        }
        for (bad, why) in [
            ("12", "version number"),
            ("v12", "version number"),
            ("20261101", "time"),
            ("20261399", "time"),
            ("20261101T000000Z", "time"),
            ("99999999T999999Z", "time"),
        ] {
            let e = check_label(bad).unwrap_err().to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert_eq!(time_address("19700101T000000Z"), Some(0));
        assert_eq!(time_address("19700101"), Some(86399));
        assert_eq!(time_address("20240229T120000Z"), Some(1_709_208_000));
        assert_eq!(time_address("20261101T000000Z"), Some(1_793_491_200));
        assert_eq!(time_address("21000101"), Some(4_102_531_199));
        for bad in [
            "20230229",
            "20261301",
            "20261100",
            "20261101T240000Z",
            "20261101T006000Z",
            "20261101T000060Z",
            "2026110",
            "20261101T000000",
            "stable",
        ] {
            assert_eq!(time_address(bad), None, "{bad}");
        }
    }

    /// Both promotes' summaries, from a versioned repository and from a
    /// deb mirror, name their source where [`promoted_from`] finds it;
    /// other summaries name none.
    #[test]
    fn a_promotes_summary_names_its_source() {
        for (what, at) in [
            ("2 path(s)", "version 3"),
            ("1 package file(s) into stable", "noble"),
        ] {
            let s = promoted(what, "acme", at);
            let (cut, from) = promoted_from(&s).expect(&s);
            assert_eq!(from, "acme", "{s}");
            assert_eq!(&s[..cut], format!("promoted {what}"), "{s}");
        }
        for s in [
            "uploaded hello 1.0.0 from acme",
            "promoted",
            "promoted 1 from ",
        ] {
            assert_eq!(promoted_from(s), None, "{s}");
        }
    }
}
