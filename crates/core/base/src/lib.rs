// SPDX-License-Identifier: AGPL-3.0-only

//! The platform under every pkgpod component: the SQLite database with
//! per-component schema migrations, content stores (blobs by sha256),
//! digests, and what the server and a client built without it share
//! ([`wire`], [`doctor`]).

pub mod addr;
pub mod db;
pub mod digest;
pub mod doctor;
pub mod percent;
pub mod store;
pub mod wire;
pub mod yaml;
pub mod zip;

use std::sync::OnceLock;

pub use digest::Digest;

/// Errors of the platform layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    IoAt {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Invalid(String),
}

impl Error {
    pub fn io(path: &std::path::Path, source: std::io::Error) -> Self {
        Error::IoAt {
            path: path.display().to_string(),
            source,
        }
    }

    /// Whether it failed because a disk (or a quota) is full: a write
    /// to the store, or to the database.
    pub fn full(&self) -> bool {
        match self {
            Error::IoAt { source, .. } | Error::Io(source) => io_full(source),
            Error::Db(e) => db_full(e),
            Error::Invalid(_) => false,
        }
    }
}

/// Whether I/O error `e` is a disk's (or a quota's) being full.
pub fn io_full(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    matches!(e.kind(), StorageFull | QuotaExceeded)
}

/// Whether database error `e` is its disk's being full.
pub fn db_full(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull)
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Version of pkgpod, with the git commit when the build provided one
/// (`PKGPOD_COMMIT` at build time).
pub fn version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        let v = env!("CARGO_PKG_VERSION");
        match option_env!("PKGPOD_COMMIT") {
            Some(c) if !c.is_empty() => format!("{v} ({c})"),
            _ => v.to_string(),
        }
    })
}

/// `n` random bytes as lowercase hex (tokens, session ids, passwords).
pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("system random source");
    digest::hex(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk or a quota full, of the store or of the database, is told
    /// from the other failures (answered 507, not 500).
    #[test]
    fn a_full_disk_is_told_apart() {
        use std::io::ErrorKind;
        let at = |kind: ErrorKind| Error::io(std::path::Path::new("/srv/x"), kind.into());
        let db = |code| {
            Error::Db(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                None,
            ))
        };
        for (e, full) in [
            (at(ErrorKind::StorageFull), true),
            (at(ErrorKind::QuotaExceeded), true),
            (Error::Io(ErrorKind::StorageFull.into()), true),
            (db(rusqlite::ffi::SQLITE_FULL), true),
            (at(ErrorKind::PermissionDenied), false),
            (Error::Io(ErrorKind::Other.into()), false),
            (db(rusqlite::ffi::SQLITE_BUSY), false),
            (Error::Invalid("full".into()), false),
        ] {
            assert_eq!(e.full(), full, "{e}");
        }
    }
}
