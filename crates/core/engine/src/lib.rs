// SPDX-License-Identifier: AGPL-3.0-only

//! The pkgpod engine: repositories of any format, their versions as
//! state trees, labels (snapshots), rollback, promotion, retention and
//! garbage collection.
//!
//! Formats plug in through [`format::Format`]; the engine never looks
//! inside a blob.

pub mod cache;
pub mod check;
pub mod format;
pub mod group;
pub mod history;
pub mod schema;
pub mod secrets;
pub mod settings;
pub mod tree;
pub mod version;

mod engine;
mod gc;
mod storage;

pub use engine::Label;
pub use engine::{CatalogRow, Engine, Found, NewRepo, Outcome, Plan, Trust, Version};
pub use format::{Cx, FormHints, Format, Item, PublishCx, RepoInfo, Signer, Upload};
pub use gc::{GRACE, GcReport, MAX_GRACE};
pub use group::{Leave, Left, Listed, Via, read_members};
pub use history::FileVersion;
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
    /// Follows an upstream; its received tree is served in place, with
    /// no versions.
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
/// letter or digit, at most 100 characters.
pub fn check_label(s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 100
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "label {s:?}: use letters, digits, '.', '_', '-' and '+', starting with a letter or digit"
        )))
    }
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
