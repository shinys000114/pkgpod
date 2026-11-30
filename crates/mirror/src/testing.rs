// SPDX-License-Identifier: AGPL-3.0-only

//! For unit tests: a mirror's places (an upstream tree read by `file://`
//! URLs, the mirror, its state directory), and a seam in
//! [`crate::http::sync_fs`] that counts the flushes of the mirror and
//! fails those a test asks for, as a disk that reports a write error
//! does. Kept per directory: tests run in parallel.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::Error;
use crate::cache::HashCache;
use crate::fetch::Http;
use crate::http::Ctx;

/// Watched directories: (directory, flushes so far, flushes still to
/// fail).
static WATCHED: Mutex<Vec<(PathBuf, usize, usize)>> = Mutex::new(Vec::new());

/// The next `n` flushes of `dir` fail; those after them go well.
pub(crate) fn fail_flushes(dir: &Path, n: usize) {
    let mut w = WATCHED.lock().unwrap();
    match w.iter_mut().find(|e| e.0 == dir) {
        Some(e) => e.2 = n,
        None => w.push((dir.to_path_buf(), 0, n)),
    }
}

/// The flushes of `dir` since a test first watched it.
pub(crate) fn flushes(dir: &Path) -> usize {
    let w = WATCHED.lock().unwrap();
    w.iter().find(|e| e.0 == dir).map_or(0, |e| e.1)
}

/// A flush of `dir`, from [`crate::http::sync_fs`]: counted when `dir`
/// is watched, and failed when a test asked for it.
pub(crate) fn flush(dir: &Path) -> Result<(), Error> {
    let mut w = WATCHED.lock().unwrap();
    if let Some(e) = w.iter_mut().find(|e| e.0 == dir) {
        e.1 += 1;
        if e.2 > 0 {
            e.2 -= 1;
            return Err(Error::Io(std::io::Error::other(format!(
                "syncfs {}: failed by the test",
                dir.display()
            ))));
        }
    }
    Ok(())
}

fn quiet(_: &str) {}

/// An upstream tree and a mirror of it, with its state directory; the
/// mirror's flushes are watched.
pub(crate) struct Places {
    up: tempfile::TempDir,
    _out: tempfile::TempDir,
    pub dest: PathBuf,
    state: PathBuf,
    http: Http,
    cancel: AtomicBool,
}

impl Places {
    pub(crate) fn new() -> Self {
        let out = tempfile::tempdir().unwrap();
        let dest = out.path().join("mirror");
        fail_flushes(&dest, 0);
        Places {
            up: tempfile::tempdir().unwrap(),
            dest,
            state: out.path().join("state"),
            _out: out,
            http: Http::new(Duration::from_secs(5)).unwrap(),
            cancel: AtomicBool::new(false),
        }
    }

    /// The upstream's base URL.
    pub(crate) fn url(&self) -> String {
        format!("file://{}/", self.up.path().display())
    }

    /// Writes `data` upstream at `rel`.
    pub(crate) fn put(&self, rel: &str, data: &[u8]) {
        let p = self.up.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    /// Takes `rel` away upstream (it answers 404 for it).
    pub(crate) fn remove(&self, rel: &str) {
        let _ = std::fs::remove_file(self.up.path().join(rel));
    }

    pub(crate) fn ctx(&self) -> Ctx<'_> {
        Ctx {
            http: &self.http,
            dest: &self.dest,
            state_dir: &self.state,
            cancel: &self.cancel,
            log: &quiet,
        }
    }

    /// The hash the saved cache vouches for the mirror's `rel` with, as
    /// the next sync reads it.
    pub(crate) fn vouched(&self, rel: &str) -> Option<String> {
        HashCache::load(&self.state)
            .get(rel, &self.dest.join(rel))
            .map(String::from)
    }

    /// The flushes of the mirror so far.
    pub(crate) fn flushes(&self) -> usize {
        flushes(&self.dest)
    }

    /// The mirror's next `n` flushes fail.
    pub(crate) fn fail_flushes(&self, n: usize) {
        fail_flushes(&self.dest, n)
    }
}
