// SPDX-License-Identifier: AGPL-3.0-only

//! For unit tests: a mirror's places (an upstream tree read by `file://`
//! URLs, the mirror, its state directory), and a seam in
//! [`crate::http::MirrorFs`] that records the handles the mirror is
//! opened with for flushing and the flushes through them, and fails
//! those a test asks for, as a disk that reports a write error does.
//! Kept per directory: tests run in parallel.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use pkgpod_base::addr::{Address, HttpAddr, Use};

use crate::Error;
use crate::cache::HashCache;
use crate::fetch::Http;
use crate::http::Ctx;

/// What these tests fetch by: a client of an Egress held to what a
/// server admin's address reaches (the upstreams are on the loopback).
pub(crate) fn http(read_timeout: Duration) -> Http {
    let opts = pkgpod_net::Options::new("pkgpod-test")
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(read_timeout);
    let egress = pkgpod_net::Egress::new(pkgpod_net::Allow::default(), None);
    Http::with_client(egress.client(pkgpod_net::Scope::Admin, &opts).unwrap()).unwrap()
}

/// An address an rpm, apk or arch mirror is made at in these tests,
/// before its `url` is set to [`Places::url`]: those mirrors read over
/// http(s) alone, and these tests read the upstream tree by `file://`.
pub(crate) fn placeholder() -> HttpAddr {
    match Address::parse("https://up.example/", Use::MirrorSource { format: "rpm" }) {
        Ok(Address::Http(a)) => a,
        a => panic!("{a:?}"),
    }
}

/// A watched directory.
struct Watch {
    dir: PathBuf,
    /// Flushes so far.
    flushes: usize,
    /// Flushes still to fail.
    failing: usize,
    /// Each handle opened on it: (handle, regular files in it then).
    opens: Vec<(usize, usize)>,
    /// The handle each flush went through.
    through: Vec<usize>,
}

static WATCHED: Mutex<Vec<Watch>> = Mutex::new(Vec::new());
static HANDLES: AtomicUsize = AtomicUsize::new(1);

fn watch<'a>(w: &'a mut Vec<Watch>, dir: &Path) -> &'a mut Watch {
    match w.iter().position(|e| e.dir == dir) {
        Some(i) => &mut w[i],
        None => {
            w.push(Watch {
                dir: dir.to_path_buf(),
                flushes: 0,
                failing: 0,
                opens: Vec::new(),
                through: Vec::new(),
            });
            w.last_mut().unwrap()
        }
    }
}

/// The next `n` flushes of `dir` fail; those after them go well.
pub(crate) fn fail_flushes(dir: &Path, n: usize) {
    watch(&mut WATCHED.lock().unwrap(), dir).failing = n;
}

/// The flushes of `dir` since a test first watched it.
pub(crate) fn flushes(dir: &Path) -> usize {
    let w = WATCHED.lock().unwrap();
    w.iter().find(|e| e.dir == dir).map_or(0, |e| e.flushes)
}

/// The regular files under `dir`.
fn files_in(dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => files_in(&e.path()),
            Ok(t) if t.is_file() => 1,
            _ => 0,
        })
        .sum()
}

/// `dir` opened for flushing: a new handle, recorded with the files in
/// `dir` then when `dir` is watched.
pub(crate) fn opened(dir: &Path) -> usize {
    let id = HANDLES.fetch_add(1, Ordering::Relaxed);
    let mut w = WATCHED.lock().unwrap();
    if let Some(e) = w.iter_mut().find(|e| e.dir == dir) {
        e.opens.push((id, files_in(dir)));
    }
    id
}

/// A flush of `dir` through `handle`, from [`crate::http::MirrorFs`]:
/// counted when `dir` is watched, and failed when a test asked for it.
pub(crate) fn flush(dir: &Path, handle: usize) -> Result<(), Error> {
    let mut w = WATCHED.lock().unwrap();
    if let Some(e) = w.iter_mut().find(|e| e.dir == dir) {
        e.flushes += 1;
        e.through.push(handle);
        if e.failing > 0 {
            e.failing -= 1;
            return Err(Error::Io(std::io::Error::other(format!(
                "syncfs {}: failed by the test",
                dir.display()
            ))));
        }
    }
    Ok(())
}

/// Where a run starts, for [`Places::flushed_through_one_handle`]:
/// (opens, flushes, files in the mirror) then.
pub(crate) struct Mark(usize, usize, usize);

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
            http: http(Duration::from_secs(5)),
            cancel: AtomicBool::new(false),
        }
    }

    /// The upstream's base URL.
    pub(crate) fn url(&self) -> String {
        format!("file://{}/", self.up.path().display())
    }

    /// The upstream as a directory on the server, as a deb mirror's
    /// source names one.
    pub(crate) fn local(&self) -> Address {
        let dir = self.up.path().display().to_string();
        Address::parse(&dir, Use::MirrorSource { format: "deb" }).unwrap()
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

    /// Marks where a run starts.
    pub(crate) fn mark(&self) -> Mark {
        let w = WATCHED.lock().unwrap();
        let e = w.iter().find(|e| e.dir == self.dest).unwrap();
        Mark(e.opens.len(), e.through.len(), files_in(&self.dest))
    }

    /// Asserts that the run since `m` flushed the mirror, `flushes`
    /// times, all through one handle, opened before the run wrote a
    /// file into the mirror: a flush reports the write errors since its
    /// handle was opened, and only one handle can see them all.
    pub(crate) fn flushed_through_one_handle(&self, m: Mark, flushes: usize) {
        // Copied out: a failed assertion must not poison the lock the
        // other tests use.
        let (opens, through) = {
            let w = WATCHED.lock().unwrap();
            let e = w.iter().find(|e| e.dir == self.dest).unwrap();
            (e.opens[m.0..].to_vec(), e.through[m.1..].to_vec())
        };
        assert_eq!(
            through.len(),
            flushes,
            "the run flushed the mirror {} times",
            through.len()
        );
        assert_eq!(
            opens.len(),
            1,
            "the run opened the mirror {} times to flush it, not once",
            opens.len()
        );
        let (handle, files) = opens[0];
        assert_eq!(
            files, m.2,
            "the mirror was opened to flush it after the run wrote into it: \
             {files} files then, {} when the run started",
            m.2
        );
        assert!(
            through.iter().all(|h| *h == handle),
            "the run flushed through handles {through:?}, not only its {handle}"
        );
    }
}
