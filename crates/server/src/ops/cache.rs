// SPDX-License-Identifier: AGPL-3.0-only

//! A read cache of storages on a faster disk: an SSD in front of a pool
//! of HDDs. The server setting `storage_cache` names, for each storage
//! cached, a directory and a size: `<storage>=<dir>:<GiB>`
//! (`hdd=/var/cache/pkgpod:500`). Empty: no cache.
//!
//! What it keeps, each in a file of its own in that directory:
//!
//! - blobs of the storage's content store (`blobs/<ab>/<sha256>`),
//!   named by their content: a copy is good for as long as anything
//!   names it, and is checked against its sha256 as it is copied;
//! - files of mirrors' received trees (`tree/<ab>/<key>`), keyed by the
//!   storage's id, the file's path (its links resolved) and its size
//!   and modification time to the nanosecond: a sync that changes a
//!   file changes its key, so the old copy is never served for the new
//!   file, and goes as the least used.
//!
//! A file is copied in on its second read within [`WINDOW`], at once
//! when smaller than [`SMALL`], never when larger than a tenth of the
//! cache: in the background, after the read that asked for it, which
//! the storage answered; [`FILLERS`] copies at once, one per file, at
//! most [`QUEUED`] waiting. A copy lands in `tmp/`, is checked (a blob
//! by its sha256, a tree file by its size and time before and after),
//! synced and renamed into place. Reads of what it holds are answered
//! from it alike (validators, ranges, conditional requests: a tree
//! file's are the storage file's). A copy that does not open or read is
//! dropped, and the read falls back to the storage when nothing of it
//! was sent. A blob is answered from its copy only while its store file
//! is there (a stat): the copy of one lost from the store is dropped
//! and the read answered as the store does, as is a tree file's, whose
//! key is the storage file's size and time.
//!
//! It stays under its size and leaves [`FREE_PERCENT`] of its
//! filesystem free, dropping the least recently used first. What it
//! holds and their order of use are kept in memory, and read from the
//! directory again as the server starts, by the files' modification
//! times: a hit sets its copy's to now, at most once every [`STAMP`]
//! for each (no other write), so the order of use outlives a restart.
//!
//! The directory must be there, the server's to write, on another
//! filesystem than the storage's. The setting and the storages are read
//! again every [`EVERY`] ([`watch`]): a storage offline or removed has
//! its cache not used, its files left in place; a setting or a storage
//! list that does not read leaves every cache as it was. Each storage's
//! cache is listed process-wide while it is used, so whatever serves a
//! file (a format's protocol, a group, a proxy, a mirror) finds it by
//! the file's path ([`serve_file`], [`tree`]), nothing passed down.
//!
//! [`serve_file`] reads every blob answered (from its copy or not), and
//! logs an answer that ends before its end (`Watched`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use pkgpod_base::Digest;
use pkgpod_base::db::Db;
use pkgpod_engine::{Engine, Storage};
use pkgpod_proto::rules::Failure;
use sha2::Sha256;
use tower::ServiceExt;
use tower_http::services::ServeFile;

use crate::ops::disk::{self, Reader};
use crate::ops::doctor::Item;
use crate::ops::settings;
use crate::serving::proxy::{self, Marks};
use crate::{App, Error, Result};

/// A file read again within this is copied in.
pub const WINDOW: Duration = Duration::from_secs(600);

/// A file smaller than this is copied in on its first read.
pub const SMALL: u64 = 1 << 20;

/// The percent of the cache's filesystem it leaves free.
pub const FREE_PERCENT: u64 = 5;

/// Copies at once, of every cache.
pub const FILLERS: usize = 2;

/// Copies waiting, past which a read asks for none.
pub const QUEUED: usize = 256;

/// Files read once that are remembered (each for [`WINDOW`]).
const SEEN: usize = 1 << 16;

/// How often the setting and the storages are read again.
pub const EVERY: Duration = Duration::from_secs(2);

/// A hit sets its copy's modification time at most this often: the
/// last use the next start orders the copies by.
pub const STAMP: Duration = Duration::from_secs(3600);

/// What a copy reads and writes at once.
const CHUNK: usize = 1 << 20;

const GIB: u64 = 1 << 30;

/// The largest size a cache is given, in GiB (a PiB).
const MAX_GIB: u64 = 1 << 20;

/// One item of `storage_cache`: storage `storage` cached in `dir`, up to
/// `gib` GiB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    pub storage: String,
    pub dir: PathBuf,
    pub gib: u64,
}

impl Want {
    /// `<storage>=<dir>:<GiB>`, the directory absolute, written without
    /// `.` or `..`, not `/`, and without a comma (the items are stored
    /// separated by commas).
    pub fn parse(item: &str) -> Result<Want> {
        let bad = |why: &str| Error::Invalid(format!("storage_cache: {item:?}: {why}"));
        let form = "write <storage>=<directory>:<GiB>, as hdd=/var/cache/pkgpod:500";
        let (storage, rest) = item.split_once('=').ok_or_else(|| bad(form))?;
        let (dir, gib) = rest.rsplit_once(':').ok_or_else(|| bad(form))?;
        pkgpod_engine::check_name("storage", storage).map_err(|e| bad(&e.to_string()))?;
        if dir.contains(',') || dir.chars().any(char::is_control) {
            return Err(bad("a comma or a control character in the directory"));
        }
        let p = Path::new(dir);
        if !p.is_absolute() {
            return Err(bad("the directory is to be an absolute path"));
        }
        let mut norm = PathBuf::from("/");
        for c in p.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(s) => norm.push(s),
                _ => return Err(bad("the directory is to be written without . or ..")),
            }
        }
        if norm == Path::new("/") {
            return Err(bad("not the root directory"));
        }
        let gib = gib
            .parse::<u64>()
            .ok()
            .filter(|g| (1..=MAX_GIB).contains(g))
            .ok_or_else(|| {
                bad(&format!(
                    "the size is a whole number of GiB, 1 to {MAX_GIB}"
                ))
            })?;
        Ok(Want {
            storage: storage.to_string(),
            dir: norm,
            gib,
        })
    }

    /// Its size in bytes.
    pub fn cap(&self) -> u64 {
        self.gib.saturating_mul(GIB)
    }

    /// How it is written.
    fn item(&self) -> String {
        format!("{}={}:{}", self.storage, self.dir.display(), self.gib)
    }
}

/// The check of `storage_cache`: each item read ([`Want::parse`]), a
/// storage named once, no directory another's or inside it. What the
/// server finds of each (the storage there, the directory on another
/// filesystem) it says as it uses the setting, in its log and doctor.
pub fn check(items: &[&str]) -> Result<Option<String>> {
    let mut out: Vec<Want> = Vec::new();
    for i in items.iter().map(|i| i.trim()).filter(|i| !i.is_empty()) {
        let w = Want::parse(i)?;
        if out.iter().any(|o| o.storage == w.storage) {
            return Err(Error::Invalid(format!(
                "storage_cache: storage {} is named twice",
                w.storage
            )));
        }
        if let Some(o) = out
            .iter()
            .find(|o| o.dir.starts_with(&w.dir) || w.dir.starts_with(&o.dir))
        {
            return Err(Error::Invalid(format!(
                "storage_cache: {} and {} share their files: give each storage a directory of its own",
                o.dir.display(),
                w.dir.display()
            )));
        }
        out.push(w);
    }
    let all: Vec<String> = out.iter().map(Want::item).collect();
    Ok((!all.is_empty()).then(|| all.join(", ")))
}

/// `storage_cache` as stored; an error when it does not read (which is
/// not "no cache").
fn wanted(db: &Db) -> Result<Vec<Want>> {
    let stored = crate::auth::keys::get_setting(db, settings::STORAGE_CACHE.name)?;
    Ok(stored
        .map(|t| {
            t.split(',')
                .filter_map(|i| Want::parse(i.trim()).ok())
                .collect()
        })
        .unwrap_or_default())
}

/// What a cached file is: a blob, or a tree file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Class {
    Blob,
    Tree,
}

impl Class {
    fn dir(self) -> &'static str {
        match self {
            Class::Blob => "blobs",
            Class::Tree => "tree",
        }
    }
}

/// A cached file's key, and its name in the cache's directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    class: Class,
    hash: [u8; 32],
}

impl Key {
    /// Its file, under the cache's directory.
    fn rel(&self) -> PathBuf {
        let h = Digest(self.hash).hex();
        Path::new(self.class.dir()).join(&h[..2]).join(h)
    }

    /// A tree file's: of storage `id`, at `real`, of `len` bytes, last
    /// modified at `mtime` (seconds, nanoseconds).
    fn tree(id: &str, real: &Path, len: u64, mtime: (i64, i64)) -> Key {
        use sha2::Digest as _;
        let mut h = Sha256::new();
        h.update(id.as_bytes());
        h.update([0]);
        h.update(real.as_os_str().as_bytes());
        h.update([0]);
        h.update(len.to_be_bytes());
        h.update(mtime.0.to_be_bytes());
        h.update(mtime.1.to_be_bytes());
        Key {
            class: Class::Tree,
            hash: h.finalize().into(),
        }
    }
}

/// What a copy is checked against: a blob's sha256 (its key's), or a
/// tree file's size and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Blob,
    Tree { len: u64, mtime: (i64, i64) },
}

/// A file's size and modification time (seconds, nanoseconds).
fn stat_of(m: &std::fs::Metadata) -> (u64, (i64, i64)) {
    (m.len(), (m.mtime(), m.mtime_nsec()))
}

struct Slot {
    size: u64,
    tick: u64,
    /// Its last use as its copy's modification time says it (unix
    /// seconds): set again by a hit [`STAMP`] after.
    used: i64,
}

/// What a cache holds, by key, and in their order of use.
#[derive(Default)]
struct Index {
    slots: HashMap<Key, Slot>,
    /// Keys by their last use, the oldest first.
    lru: BTreeMap<u64, Key>,
    tick: u64,
    /// The bytes the slots hold, and those copies under way took.
    bytes: u64,
    reserved: u64,
    /// Keys being copied in.
    filling: HashSet<Key>,
    /// Files read once, when.
    seen: HashMap<Key, Instant>,
}

impl Index {
    /// `k`'s copy of `size` bytes, its modification time `used`, the
    /// most recently used.
    fn put(&mut self, k: Key, size: u64, used: i64) {
        self.forget(&k);
        self.tick += 1;
        self.lru.insert(self.tick, k);
        self.slots.insert(
            k,
            Slot {
                size,
                tick: self.tick,
                used,
            },
        );
        self.bytes += size;
    }

    /// `k`'s size, used at `now` (unix seconds); and whether its copy's
    /// time is to be set to now: [`STAMP`] after it was last set, or
    /// set ahead of the clock.
    fn touch(&mut self, k: &Key, now: i64) -> Option<(u64, bool)> {
        let s = self.slots.get_mut(k)?;
        self.lru.remove(&s.tick);
        self.tick += 1;
        s.tick = self.tick;
        self.lru.insert(self.tick, *k);
        let stamp = now < s.used || now - s.used >= STAMP.as_secs() as i64;
        if stamp {
            s.used = now;
        }
        Some((s.size, stamp))
    }

    fn forget(&mut self, k: &Key) -> Option<u64> {
        let s = self.slots.remove(k)?;
        self.lru.remove(&s.tick);
        self.bytes -= s.size;
        Some(s.size)
    }

    /// The least recently used, taken out.
    fn oldest(&mut self) -> Option<Key> {
        let (_, k) = self.lru.pop_first()?;
        if let Some(s) = self.slots.remove(&k) {
            self.bytes -= s.size;
        }
        Some(k)
    }

    /// Whether `k` was read within [`WINDOW`] before `now` (forgotten
    /// then: this read copies it); else it is remembered as read now.
    fn again(&mut self, k: Key, now: Instant) -> bool {
        if let Some(&t) = self.seen.get(&k)
            && now.duration_since(t) <= WINDOW
        {
            self.seen.remove(&k);
            return true;
        }
        if self.seen.len() >= SEEN {
            self.seen.retain(|_, t| now.duration_since(*t) <= WINDOW);
            if self.seen.len() >= SEEN {
                self.seen.clear();
            }
        }
        self.seen.insert(k, now);
        false
    }
}

/// A storage's cache's counts since the server started.
#[derive(Debug, Default)]
struct Counts {
    hits: AtomicU64,
    misses: AtomicU64,
    bytes: AtomicU64,
}

/// One storage's cache, in use.
pub struct Area {
    want: Want,
    /// Its storage's id and directory (as stored).
    id: String,
    root: PathBuf,
    /// Where its storage's blobs and trees are: under its directory as
    /// stored, and as its links resolve.
    store: [PathBuf; 2],
    trees: [PathBuf; 2],
    cap: AtomicU64,
    engine: Weak<Engine>,
    /// What it holds is read ([`Area::load`]).
    ready: AtomicBool,
    /// Not used any more: the setting or its storage changed.
    retired: AtomicBool,
    index: Mutex<Index>,
    counts: Arc<Counts>,
    fs: Reader,
    /// When a failing copy was last told of (seconds).
    said: AtomicU64,
}

fn lock(m: &Mutex<Index>) -> MutexGuard<'_, Index> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Area {
    fn cap(&self) -> u64 {
        self.cap.load(Ordering::Relaxed)
    }

    /// Whether it is used now: what it holds read, its storage online.
    fn usable(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && !self.retired.load(Ordering::Acquire)
            && self
                .engine
                .upgrade()
                .is_some_and(|e| e.offline(&self.want.storage).is_none())
    }

    fn path(&self, k: &Key) -> PathBuf {
        self.want.dir.join(k.rel())
    }

    /// `k`'s copy and its size, if it holds one; used now, which its
    /// copy's modification time keeps for the next start ([`STAMP`]).
    fn lookup(&self, k: &Key) -> Option<(PathBuf, u64)> {
        let (size, stamp) = lock(&self.index).touch(k, pkgpod_base::now())?;
        let p = self.path(k);
        if stamp {
            // A copy gone is found as it is opened.
            let _ =
                std::fs::File::open(&p).and_then(|f| f.set_modified(std::time::SystemTime::now()));
        }
        Some((p, size))
    }

    /// Drops `k`'s copy, with nothing said.
    fn drop_copy(&self, k: &Key) -> PathBuf {
        lock(&self.index).forget(k);
        let p = self.path(k);
        let _ = std::fs::remove_file(&p);
        p
    }

    /// Drops `k`: its copy failed. Told in the log once a minute at most.
    fn failed(&self, k: &Key) {
        let p = self.drop_copy(k);
        let now = pkgpod_base::now() as u64;
        let last = self.said.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 60
            && self
                .said
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                "storage {}: a copy in its read cache did not read ({}); dropped, read from the storage",
                self.want.storage,
                p.display()
            );
        }
    }

    /// Removes the copies of `keys`, dropped from the index.
    fn unlink(&self, keys: &[Key]) {
        for k in keys {
            let _ = std::fs::remove_file(self.path(k));
        }
    }

    /// A file read from the storage, of `size` bytes: copied in when
    /// read again within [`WINDOW`], small, and not past a tenth of the
    /// cache; one copy of it at a time.
    fn missed(self: &Arc<Self>, key: Key, src: &Path, expect: Expect, size: u64, now: Instant) {
        if size == 0 || size > self.cap() / 10 {
            return;
        }
        {
            let mut ix = lock(&self.index);
            if ix.slots.contains_key(&key) || ix.filling.contains(&key) {
                return;
            }
            if size >= SMALL && !ix.again(key, now) {
                return;
            }
            ix.filling.insert(key);
        }
        let job = Job {
            area: self.clone(),
            key,
            src: src.to_path_buf(),
            expect,
            size,
        };
        if !queue(job) {
            lock(&self.index).filling.remove(&key);
        }
    }

    /// The bytes free to the server on its filesystem, and those it is
    /// to leave free; None when it does not read.
    fn room(&self) -> Option<(u64, u64)> {
        let st = (self.fs)(&self.want.dir).ok()?;
        let total = st.blocks.saturating_mul(st.frsize);
        let avail = st.avail.saturating_mul(st.frsize);
        Some((avail, total / 100 * FREE_PERCENT))
    }

    /// Takes room for a copy of `need` bytes: under the cache's size
    /// with the copies under way, and leaving [`FREE_PERCENT`] of the
    /// filesystem free, dropping the least used. False when there is
    /// none to take.
    fn make_room(&self, need: u64) -> bool {
        let cap = self.cap();
        if need > cap / 10 {
            return false;
        }
        loop {
            let mut gone = Vec::new();
            {
                let mut ix = lock(&self.index);
                while ix.bytes + ix.reserved + need > cap {
                    match ix.oldest() {
                        Some(k) => gone.push(k),
                        None => break,
                    }
                }
            }
            self.unlink(&gone);
            let Some((avail, keep)) = self.room() else {
                return false;
            };
            let mut ix = lock(&self.index);
            if ix.bytes + ix.reserved + need <= cap
                && avail >= keep.saturating_add(need).saturating_add(ix.reserved)
            {
                ix.reserved += need;
                return true;
            }
            let Some(k) = ix.oldest() else {
                return false;
            };
            drop(ix);
            self.unlink(&[k]);
        }
    }

    /// Drops the least used until it is under its size and its
    /// filesystem has [`FREE_PERCENT`] free (or it holds nothing).
    fn trim(&self) {
        loop {
            let room = self.room();
            let gone = {
                let mut ix = lock(&self.index);
                let over = (ix.bytes + ix.reserved).saturating_sub(self.cap());
                let short = room.map_or(0, |(avail, keep)| keep.saturating_sub(avail));
                let mut need = over.max(short);
                let mut gone = Vec::new();
                while need > 0 {
                    let Some(&k) = ix.lru.values().next() else {
                        break;
                    };
                    let size = ix.slots.get(&k).map_or(0, |s| s.size);
                    ix.oldest();
                    gone.push(k);
                    need = need.saturating_sub(size.max(1));
                }
                gone
            };
            if gone.is_empty() {
                return;
            }
            self.unlink(&gone);
        }
    }

    /// Copies `job`'s file in, after taking room for it.
    fn fill(&self, job: &Job) {
        let copied = self.usable() && self.make_room(job.size) && {
            let r = self.copy(job);
            let mut ix = lock(&self.index);
            ix.reserved = ix.reserved.saturating_sub(job.size);
            match r {
                Ok(()) => {
                    ix.put(job.key, job.size, pkgpod_base::now());
                    true
                }
                Err(e) => {
                    tracing::debug!(
                        "storage {}: {} not copied into its read cache: {e}",
                        self.want.storage,
                        job.src.display()
                    );
                    false
                }
            }
        };
        let mut ix = lock(&self.index);
        ix.filling.remove(&job.key);
        if copied {
            tracing::trace!(
                "storage {}: {} cached",
                self.want.storage,
                job.src.display()
            );
        }
    }

    /// Copies `job`'s file into `tmp/`, checks it and renames it into
    /// place; nothing is left of a copy that failed.
    fn copy(&self, job: &Job) -> std::io::Result<()> {
        use sha2::Digest as _;
        let tmp = self
            .want
            .dir
            .join("tmp")
            .join(format!("fill-{:016x}.part", rand::random::<u64>()));
        let wrong = |why: &str| std::io::Error::other(why.to_string());
        let r = (|| {
            let mut src = std::fs::File::open(&job.src)?;
            let same = |m: &std::fs::Metadata| match job.expect {
                Expect::Blob => m.len() == job.size,
                Expect::Tree { len, mtime } => stat_of(m) == (len, mtime),
            };
            if !same(&src.metadata()?) {
                return Err(wrong("changed since it was read"));
            }
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            let mut h = Sha256::new();
            let mut buf = vec![0; CHUNK];
            let mut n = 0u64;
            loop {
                if self.retired.load(Ordering::Acquire) {
                    return Err(wrong("its cache is not used any more"));
                }
                let k = src.read(&mut buf)?;
                if k == 0 {
                    break;
                }
                if job.expect == Expect::Blob {
                    h.update(&buf[..k]);
                }
                out.write_all(&buf[..k])?;
                n += k as u64;
                if n > job.size {
                    break;
                }
            }
            if n != job.size {
                return Err(wrong("not of its size"));
            }
            let whole = match job.expect {
                Expect::Blob => <[u8; 32]>::from(h.finalize()) == job.key.hash,
                Expect::Tree { .. } => same(&src.metadata()?),
            };
            if !whole {
                return Err(wrong("not what it was when read"));
            }
            out.sync_data()?;
            let to = self.path(&job.key);
            if let Some(dir) = to.parent() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
            std::fs::rename(&tmp, &to)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    /// Reads what its directory holds into its index, the least
    /// recently used first by the files' modification times (a hit's,
    /// [`STAMP`], else its copy's), after removing what copies left in
    /// `tmp/`; then it is used.
    fn load(&self) {
        if let Ok(rd) = std::fs::read_dir(self.want.dir.join("tmp")) {
            for e in rd.flatten() {
                if is_part(&e.file_name().to_string_lossy()) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let mut found = Vec::new();
        for class in [Class::Blob, Class::Tree] {
            let Ok(rd) = std::fs::read_dir(self.want.dir.join(class.dir())) else {
                continue;
            };
            for d in rd.flatten() {
                let ab = d.file_name().to_string_lossy().into_owned();
                let Ok(files) = std::fs::read_dir(d.path()) else {
                    continue;
                };
                for f in files.flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    let Ok(dg) = name.parse::<Digest>() else {
                        continue;
                    };
                    if dg.hex() != name || !name.starts_with(&ab) || ab.len() != 2 {
                        continue;
                    }
                    let Ok(m) = f.metadata() else {
                        continue;
                    };
                    if m.is_file() {
                        let key = Key { class, hash: dg.0 };
                        found.push(((m.mtime(), m.mtime_nsec()), key, m.len()));
                    }
                }
            }
        }
        found.sort_by_key(|f| f.0);
        {
            let mut ix = lock(&self.index);
            for ((secs, _), k, len) in found {
                ix.put(k, len, secs);
            }
        }
        self.trim();
        self.ready.store(true, Ordering::Release);
    }
}

/// Whether `name` is of a copy under way ([`Area::copy`]).
fn is_part(name: &str) -> bool {
    name.strip_prefix("fill-")
        .and_then(|n| n.strip_suffix(".part"))
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A copy to make.
struct Job {
    area: Arc<Area>,
    key: Key,
    src: PathBuf,
    expect: Expect,
    size: u64,
}

/// The copies waiting, taken by [`FILLERS`] threads of their own (a
/// copy of gigabytes never holds up the runtime, nor its stop).
static FILL: LazyLock<Mutex<SyncSender<Job>>> = LazyLock::new(|| {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Job>(QUEUED);
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..FILLERS {
        let rx = rx.clone();
        let _ = std::thread::Builder::new()
            .name(format!("cache-fill-{i}"))
            .spawn(move || {
                loop {
                    let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(job) = next else {
                        return;
                    };
                    job.area.fill(&job);
                }
            });
    }
    Mutex::new(tx)
});

/// Queues `job`; false when [`QUEUED`] wait already.
fn queue(job: Job) -> bool {
    FILL.lock()
        .unwrap_or_else(|e| e.into_inner())
        .try_send(job)
        .is_ok()
}

/// The caches in use, of every server of the process (one but in
/// tests), found by the paths of their storages' files.
static LIVE: RwLock<Vec<Weak<Area>>> = RwLock::new(Vec::new());

/// The cache in use whose storage holds `p` in what `under` names.
fn area_of(p: &Path, under: fn(&Area) -> &[PathBuf; 2]) -> Option<Arc<Area>> {
    let live = LIVE.read().unwrap_or_else(|e| e.into_inner());
    live.iter()
        .filter_map(Weak::upgrade)
        .find(|a| under(a).iter().any(|d| p.starts_with(d)) && a.usable())
}

/// One read of a storage's file a cache in use may answer.
#[derive(Clone)]
pub struct Read {
    area: Arc<Area>,
    key: Key,
    src: PathBuf,
    expect: Expect,
    hit: Option<PathBuf>,
}

impl Read {
    /// The copy to read in place of the storage's file, if the cache
    /// holds one.
    pub fn hit(&self) -> Option<&Path> {
        self.hit.as_deref()
    }

    /// The copy did not open or read: dropped.
    pub fn failed(&self) {
        self.area.failed(&self.key);
    }

    /// The copy is not to be used (its blob is not in the store any
    /// more, or what read it says why it broke): dropped, with nothing
    /// said here.
    fn dropped(&self) {
        self.area.drop_copy(&self.key);
    }

    /// `n` bytes of the copy were read to answer.
    pub fn served(&self, n: usize) {
        self.area
            .counts
            .bytes
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// The read was answered `st`, from the copy or not; `size` is the
    /// file's (a blob's, from the answer). A GET answered whole or in
    /// part is a hit or a miss; a miss may have the file copied in.
    pub fn answered(&self, get: bool, st: StatusCode, from_copy: bool, size: Option<u64>) {
        if !get || !matches!(st, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
            return;
        }
        let c = &self.area.counts;
        if from_copy {
            c.hits.fetch_add(1, Ordering::Relaxed);
            return;
        }
        c.misses.fetch_add(1, Ordering::Relaxed);
        let size = match self.expect {
            Expect::Tree { len, .. } => Some(len),
            Expect::Blob => size,
        };
        if let Some(size) = size {
            self.area
                .missed(self.key, &self.src, self.expect, size, Instant::now());
        }
    }
}

/// A read of blob file `file` (`<storage>/store/<ab>/<sha256>`), if a
/// cache in use is its storage's.
pub fn blob(file: &Path) -> Option<Read> {
    let name = file.file_name()?.to_str()?;
    let dg = name.parse::<Digest>().ok().filter(|d| d.hex() == name)?;
    let area = area_of(file, |a| &a.store)?;
    let key = Key {
        class: Class::Blob,
        hash: dg.0,
    };
    let hit = area.lookup(&key).map(|(p, _)| p);
    Some(Read {
        area,
        key,
        src: file.to_path_buf(),
        expect: Expect::Blob,
        hit,
    })
}

/// A read of a mirror's tree file at `real` (its links resolved), of
/// metadata `meta`, if a cache in use is its storage's: its copy only
/// of this size and time.
pub fn tree(real: &Path, meta: &std::fs::Metadata) -> Option<Read> {
    if !meta.is_file() {
        return None;
    }
    let area = area_of(real, |a| &a.trees)?;
    let (len, mtime) = stat_of(meta);
    let key = Key::tree(&area.id, real, len, mtime);
    let hit = match area.lookup(&key) {
        Some((p, size)) if size == len => Some(p),
        Some(_) => {
            area.failed(&key);
            None
        }
        None => None,
    };
    Some(Read {
        area,
        key,
        src: real.to_path_buf(),
        expect: Expect::Tree { len, mtime },
        hit,
    })
}

/// `file` as ServeFile answers `req` of it.
async fn plain(file: &Path, req: Request) -> Response {
    match ServeFile::new(file).oneshot(req).await {
        Ok(r) => r.map(Body::new),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The file's size an answer of it says: a 200's length, a 206's
/// Content-Range's whole.
fn size_of(st: StatusCode, h: &HeaderMap) -> Option<u64> {
    let v = |n: header::HeaderName| h.get(n).and_then(|v| v.to_str().ok());
    match st {
        StatusCode::OK => v(header::CONTENT_LENGTH)?.parse().ok(),
        StatusCode::PARTIAL_CONTENT => v(header::CONTENT_RANGE)?.rsplit_once('/')?.1.parse().ok(),
        _ => None,
    }
}

/// How an answer of a blob ended before its end ([`Watched`]).
enum End {
    /// Reading its file failed, so.
    Failed(String),
    /// Its file ended short of the length the answer says.
    Short,
    /// Its client left (the body dropped).
    Left,
}

/// What clients that left answers of blobs (or of a mirror's files) were
/// logged a moment ago, by the store their blob is in (or the mirror's
/// tree) ([`Watched`]).
fn left_marks() -> &'static Marks {
    static M: LazyLock<Marks> = LazyLock::new(Default::default);
    &M
}

/// A blob's bytes as they are sent to its client, which tell the
/// server's log where the answer ends before its end: reading its file
/// fails, its file ends short of the length said (each a warning, with
/// the file and why: a copy in the read cache is dropped then), or its
/// client goes (the body dropped before its end once bytes were asked
/// of it; one dropped once all its length is sent is whole, as the
/// server need not ask a body of a known length for its end), told as
/// info once a minute for each store, or mirror ([`proxy::tell`]), as
/// any client can leave as often as it likes. A copy's bytes are
/// counted as served. A mirror's file is watched so too
/// ([`watch_answer`]).
pub(crate) struct Watched<S> {
    body: S,
    /// What was asked: `GET <path>`.
    what: String,
    /// The file read, and the read of the copy it is, if one.
    file: PathBuf,
    copy: Option<Read>,
    /// The store the blob is in (its directory), or the mirror's tree:
    /// whose clients leaving are told once a minute.
    store: String,
    sent: u64,
    /// The length the answer says, if it says one.
    len: Option<u64>,
    polled: bool,
    over: bool,
}

impl<S> Watched<S> {
    /// It ends here, before its end, as `end` says.
    fn cut(&mut self, end: End) {
        self.over = true;
        let at = match self.len {
            Some(n) => format!("{} of {n} bytes", self.sent),
            None => format!("{} bytes", self.sent),
        };
        if let End::Left = end {
            let now = pkgpod_base::now();
            let Some(untold) = proxy::tell(left_marks(), &self.store, Failure::Unanswered, now)
            else {
                return;
            };
            let more = match untold {
                0 => String::new(),
                n => format!(" ({n} more not logged since the last)"),
            };
            tracing::info!("{}: the client left after {at}{more}", self.what);
            return;
        }
        let (file, dropped) = match &self.copy {
            Some(c) => {
                c.dropped();
                let copy = format!("the read cache's copy {}", self.file.display());
                (copy, "; the copy is dropped")
            }
            None => (self.file.display().to_string(), ""),
        };
        let why = match end {
            End::Failed(e) => format!("reading {file}: {e}"),
            _ => format!("{file} ended short of it"),
        };
        tracing::warn!("{}: the answer ended after {at}: {why}{dropped}", self.what);
    }
}

impl<S, B, E> futures_util::Stream for Watched<S>
where
    S: futures_util::Stream<Item = std::result::Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    E: std::fmt::Display,
{
    type Item = std::result::Result<B, E>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let me = self.get_mut();
        if me.over {
            return std::task::Poll::Ready(None);
        }
        me.polled = true;
        let next = std::task::ready!(me.body.poll_next_unpin(cx));
        match &next {
            Some(Ok(b)) => {
                let n = b.as_ref().len();
                me.sent += n as u64;
                if let Some(c) = &me.copy {
                    c.served(n);
                }
            }
            Some(Err(e)) => me.cut(End::Failed(e.to_string())),
            None if me.len.is_some_and(|n| me.sent < n) => me.cut(End::Short),
            None => me.over = true,
        }
        std::task::Poll::Ready(next)
    }
}

impl<S> Drop for Watched<S> {
    fn drop(&mut self) {
        if self.polled && !self.over && self.len != Some(self.sent) {
            self.cut(End::Left);
        }
    }
}

/// `r`, the answer to `what` (a GET) of blob file `file`, read from it
/// or from the copy `copy` reads: an answer with a body has it
/// [`Watched`].
fn watched(r: Response, what: String, file: &Path, copy: Option<Read>) -> Response {
    // <storage>/store/<ab>/<sha256>
    let store = file
        .ancestors()
        .nth(2)
        .unwrap_or(file)
        .display()
        .to_string();
    let read = copy
        .as_ref()
        .and_then(Read::hit)
        .unwrap_or(file)
        .to_path_buf();
    watch_answer(r, what, read, copy, store)
}

/// `r`, the answer to `what` (a GET) read from file `file` (or from the
/// copy `copy` reads, which is `file` then): an answer with a body has
/// it [`Watched`], its client leaving told once a minute for `store`
/// (a store's directory, a mirror's tree).
pub(crate) fn watch_answer(
    r: Response,
    what: String,
    file: PathBuf,
    copy: Option<Read>,
    store: String,
) -> Response {
    if !matches!(r.status(), StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
        return r;
    }
    let len = r
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    r.map(|b| {
        Body::from_stream(Watched {
            body: b.into_data_stream(),
            what,
            file,
            copy,
            store,
            sent: 0,
            len,
            polled: false,
            over: false,
        })
    })
}

/// ServeFile's answer to `req` of blob file `file`: from its copy in
/// its storage's cache when there is one and the store file is there
/// (the same answer: the caller sets the validators and the type), else
/// from the store; a copy that does not open, or of a blob not in the
/// store any more, is dropped and the store answers (the caller makes
/// its 404 the 500 of a blob lost). A GET answered from the store may
/// have the blob copied in ([`Read::answered`]); one with a body is
/// `Watched`.
pub async fn serve_file(file: &Path, req: Request) -> Response {
    let get = req.method() == Method::GET;
    let what = get.then(|| format!("GET {}", req.uri().path()));
    let watch = |r: Response, copy: Option<Read>| match &what {
        Some(w) => watched(r, w.clone(), file, copy),
        None => r,
    };
    let read = matches!(*req.method(), Method::GET | Method::HEAD)
        .then(|| blob(file))
        .flatten();
    let Some(read) = read else {
        return watch(plain(file, req).await, None);
    };
    let mut req = req;
    if let Some(copy) = read.hit().map(Path::to_path_buf) {
        // A stat of the store's file, which its disk usually has in
        // memory: else the copy would answer for a blob lost from the
        // store, which only a scrub would see.
        if tokio::fs::metadata(file).await.is_err() {
            read.dropped();
        } else {
            let (parts, body) = req.into_parts();
            let again = parts.clone();
            let r = plain(&copy, Request::from_parts(parts, body)).await;
            let st = r.status();
            if st != StatusCode::NOT_FOUND && !st.is_server_error() {
                read.answered(get, st, true, None);
                return watch(r, Some(read));
            }
            read.failed();
            req = Request::from_parts(again, Body::empty());
        }
    }
    let r = plain(file, req).await;
    read.answered(get, r.status(), false, size_of(r.status(), r.headers()));
    watch(r, None)
}

/// A storage's cache as the setting names it: in use, or why not (and
/// what to do).
enum State {
    Off { why: String, remedy: String },
    On(Arc<Area>),
}

struct Part {
    want: Want,
    state: State,
}

impl Part {
    /// Whether it stays as it is for `w` of storage `st`: in use, of the
    /// same directory and storage (its id, its directory), online.
    fn keeps(&self, w: &Want, st: Option<&Storage>) -> bool {
        let State::On(a) = &self.state else {
            return false;
        };
        a.want.storage == w.storage
            && a.want.dir == w.dir
            && !a.retired.load(Ordering::Acquire)
            && st.is_some_and(|s| s.offline.is_none() && s.id == a.id && s.path == a.root)
    }

    fn why(&self) -> Option<&str> {
        match &self.state {
            State::Off { why, .. } => Some(why),
            State::On(_) => None,
        }
    }
}

/// How a storage's cache is, as shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// Not used: why, and what to do.
    Off {
        why: String,
        remedy: String,
    },
    /// What it holds being read.
    Loading,
    Serving,
    /// Its storage is offline (since the setting was last read).
    Offline,
}

/// A storage's cache: as the setting names it, how it is, and its
/// counts since the server started.
#[derive(Debug, Clone)]
pub struct Report {
    pub storage: String,
    pub dir: PathBuf,
    pub cap: u64,
    pub state: Shown,
    pub bytes: u64,
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub served: u64,
}

/// The server's read caches ([`App::read_cache`]): each storage's that
/// `storage_cache` names, as last read ([`ReadCache::configure`]).
#[derive(Default)]
pub struct ReadCache {
    parts: Mutex<Vec<Part>>,
    /// Each storage's counts, kept across changes of the setting.
    counts: Mutex<BTreeMap<String, Arc<Counts>>>,
    /// Reads the filesystem a path is on: a test's own, else statvfs.
    reader: RwLock<Option<Reader>>,
    /// The setting or the storages did not read when last asked (and
    /// that was logged).
    unread: AtomicBool,
}

impl ReadCache {
    fn reader(&self) -> Reader {
        self.reader
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| Arc::new(disk::statvfs))
    }

    /// Reads filesystems with `read` from now on, in place of statvfs.
    #[cfg(test)]
    pub(crate) fn set_reader(&self, read: Reader) {
        *self.reader.write().unwrap_or_else(|e| e.into_inner()) = Some(read);
    }

    fn parts(&self) -> MutexGuard<'_, Vec<Part>> {
        self.parts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads `storage_cache` and the storages again: a cache new or
    /// changed is checked and its directory read (in the background), one
    /// no longer named, or whose storage changed or went offline, is not
    /// used any more. When either does not read, every cache stays as it
    /// was (logged once, until they read again). Blocking.
    pub fn configure(&self, app: &App) {
        let read = match app.engine.storage_list() {
            Ok(s) => wanted(&app.db)
                .map(|w| (w, s))
                .map_err(|e| format!("storage_cache does not read: {e}")),
            Err(e) => Err(format!("the storages do not read: {e}")),
        };
        match read {
            Ok((wants, storages)) => {
                if self.unread.swap(false, Ordering::Relaxed) {
                    tracing::info!("read cache: the setting and the storages read again");
                }
                self.apply(&wants, &storages, &app.engine);
            }
            Err(why) => {
                if !self.unread.swap(true, Ordering::Relaxed) {
                    tracing::warn!("read cache: {why}; each cache is kept as it was");
                }
            }
        }
    }

    fn apply(&self, wants: &[Want], storages: &[Storage], engine: &Arc<Engine>) {
        let mut parts = self.parts();
        let mut old = std::mem::take(&mut *parts);
        for w in wants {
            let st = storages.iter().find(|s| s.name == w.storage);
            if let Some(i) = old.iter().position(|p| p.keeps(w, st)) {
                let p = old.remove(i);
                if let State::On(a) = &p.state {
                    a.cap.store(w.cap(), Ordering::Relaxed);
                }
                parts.push(Part {
                    want: w.clone(),
                    state: p.state,
                });
                continue;
            }
            let state = self.open(w, st, engine);
            let was = old
                .iter()
                .find(|p| p.want.storage == w.storage)
                .and_then(Part::why);
            match &state {
                State::On(_) => tracing::info!(
                    "storage {}: read cache in {} ({} GiB)",
                    w.storage,
                    w.dir.display(),
                    w.gib
                ),
                State::Off { why, .. } if was != Some(why.as_str()) => {
                    tracing::warn!("storage {}: no read cache: {why}", w.storage)
                }
                State::Off { .. } => {}
            }
            parts.push(Part {
                want: w.clone(),
                state,
            });
        }
        for p in old {
            if let State::On(a) = p.state {
                a.retired.store(true, Ordering::Release);
            }
        }
        let mut live = LIVE.write().unwrap_or_else(|e| e.into_inner());
        live.retain(|w| {
            w.upgrade()
                .is_some_and(|a| !a.retired.load(Ordering::Acquire))
        });
        for p in parts.iter() {
            if let State::On(a) = &p.state
                && !live
                    .iter()
                    .any(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(a)))
            {
                live.push(Arc::downgrade(a));
            }
        }
    }

    /// Storage `st`'s cache as `w` names it: checked, its directory made
    /// ready and read in the background; or why not.
    fn open(&self, w: &Want, st: Option<&Storage>, engine: &Arc<Engine>) -> State {
        let dir = w.dir.display();
        let off = |why: String, remedy: String| State::Off { why, remedy };
        let make = format!(
            "make it on the cache's disk, the server's: install -d -o pkgpod -g pkgpod -m 0700 {dir}"
        );
        let Some(st) = st else {
            return off(
                format!("there is no storage {}", w.storage),
                "pkgpod storage list; name a storage there in storage_cache (pkgpod settings set --storage-cache)".into(),
            );
        };
        if st.offline.is_some() {
            return off(
                "its storage is offline".into(),
                format!(
                    "bring storage {} back (pkgpod storage list says why it is offline)",
                    w.storage
                ),
            );
        }
        match std::fs::metadata(&w.dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return off(format!("{dir} is not a directory"), make),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return off(format!("{dir} is not there"), make);
            }
            Err(e) => {
                return off(format!("{dir} does not read ({})", e.kind()), make);
            }
        }
        let read = self.reader();
        match (read(&w.dir), read(&st.path)) {
            (Ok(c), Ok(s)) if c.id == s.id => {
                return off(
                    format!(
                        "{dir} is on the storage's own filesystem: it would read the same disk"
                    ),
                    "name a directory on another disk (an SSD) in storage_cache".into(),
                );
            }
            (Err(e), _) => {
                return off(
                    format!("{dir}: its filesystem does not read ({})", e.kind()),
                    "check that the cache's disk is mounted".into(),
                );
            }
            _ => {}
        }
        let cannot = |e: std::io::Error| {
            off(
                format!("{dir}: the server cannot write there ({})", e.kind()),
                format!("chown pkgpod:pkgpod {dir}; chmod 0700 {dir} (the server's user)"),
            )
        };
        for sub in ["blobs", "tree", "tmp"] {
            if let Err(e) = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(w.dir.join(sub))
            {
                return cannot(e);
            }
        }
        let probe = w
            .dir
            .join("tmp")
            .join(format!("fill-{:016x}.part", rand::random::<u64>()));
        match std::fs::File::create_new(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
            }
            Err(e) => return cannot(e),
        }
        let real = std::fs::canonicalize(&st.path).unwrap_or_else(|_| st.path.clone());
        let counts = self
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(w.storage.clone())
            .or_default()
            .clone();
        let a = Arc::new(Area {
            want: w.clone(),
            id: st.id.clone(),
            root: st.path.clone(),
            store: [st.path.join("store"), real.join("store")],
            trees: [st.path.join("trees"), real.join("trees")],
            cap: AtomicU64::new(w.cap()),
            engine: Arc::downgrade(engine),
            ready: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            index: Mutex::new(Index::default()),
            counts,
            fs: read,
            said: AtomicU64::new(0),
        });
        let loading = a.clone();
        let started = std::thread::Builder::new()
            .name("cache-load".into())
            .spawn(move || loading.load());
        if let Err(e) = started {
            return off(
                format!("what {dir} holds is not read: {e}"),
                "pkgpod job log --level warn".into(),
            );
        }
        State::On(a)
    }

    /// Each cache in use dropping the least used until under its size and
    /// leaving its filesystem's free share. Blocking.
    pub fn trim(&self) {
        let areas: Vec<Arc<Area>> = self
            .parts()
            .iter()
            .filter_map(|p| match &p.state {
                State::On(a) if a.ready.load(Ordering::Acquire) => Some(a.clone()),
                _ => None,
            })
            .collect();
        for a in areas {
            a.trim();
        }
    }

    /// Each storage's cache the setting names, as last read.
    pub fn report(&self) -> Vec<Report> {
        // Locked in the order a change of the setting locks them.
        let parts = self.parts();
        let counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        parts
            .iter()
            .map(|p| {
                let c = counts.get(&p.want.storage);
                let n =
                    |f: fn(&Counts) -> &AtomicU64| c.map_or(0, |c| f(c).load(Ordering::Relaxed));
                let (state, bytes, entries) = match &p.state {
                    State::Off { why, remedy } => (
                        Shown::Off {
                            why: why.clone(),
                            remedy: remedy.clone(),
                        },
                        0,
                        0,
                    ),
                    State::On(a) => {
                        let ix = lock(&a.index);
                        let state = if !a.ready.load(Ordering::Acquire) {
                            Shown::Loading
                        } else if a.usable() {
                            Shown::Serving
                        } else {
                            Shown::Offline
                        };
                        (state, ix.bytes, ix.slots.len())
                    }
                };
                Report {
                    storage: p.want.storage.clone(),
                    dir: p.want.dir.clone(),
                    cap: p.want.cap(),
                    state,
                    bytes,
                    entries,
                    hits: n(|c| &c.hits),
                    misses: n(|c| &c.misses),
                    served: n(|c| &c.bytes),
                }
            })
            .collect()
    }
}

/// Reads `storage_cache` and the storages again every [`EVERY`], and
/// trims each cache.
pub fn watch(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let a = app.clone();
            let _ = tokio::task::spawn_blocking(move || {
                a.read_cache.configure(&a);
                a.read_cache.trim();
            })
            .await;
            tokio::time::sleep(EVERY).await;
        }
    })
}

/// Doctor's findings of the read caches: each storage's that the
/// setting names, used or why not (a warning: its reads go to the
/// storage).
pub fn doctor(app: &App) -> Vec<Item> {
    let all = app.read_cache.report();
    if all.is_empty() {
        return vec![Item::ok("cache", "none (storage_cache is not set)")];
    }
    all.into_iter()
        .map(|r| {
            let dir = r.dir.display();
            let item = match r.state {
                Shown::Serving => {
                    let asked = r.hits + r.misses;
                    let share = match (r.hits * 100).checked_div(asked) {
                        Some(p) => format!("{p}% of {asked} reads from it"),
                        None => "no read yet".to_string(),
                    };
                    Item::ok(
                        "cache",
                        format!(
                            "{dir}: {} of {} in {} files; {share}",
                            crate::serving::human(r.bytes),
                            crate::serving::human(r.cap),
                            r.entries
                        ),
                    )
                }
                Shown::Loading => Item::ok("cache", format!("{dir}: reading what it holds")),
                Shown::Offline => Item::warn(
                    "cache",
                    "not used: its storage is offline",
                    format!("bring storage {} back", r.storage),
                ),
                Shown::Off { why, remedy } => {
                    Item::warn("cache", format!("not used: {why}"), remedy)
                }
            };
            item.of(r.storage)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::disk::Stat;

    #[test]
    fn cache_setting_items_are_read_into_their_form() {
        let ok = |items: &[&str]| check(items).unwrap();
        assert_eq!(ok(&[]), None);
        assert_eq!(ok(&[" ", ""]), None);
        assert_eq!(
            ok(&[" hdd=/var/cache//pkgpod/:500 ", "slow=/srv/c:1"]),
            Some("hdd=/var/cache/pkgpod:500, slow=/srv/c:1".into())
        );
        // The last colon is the size's.
        assert_eq!(
            Want::parse("hdd=/mnt/a:b/c:2").unwrap().dir,
            PathBuf::from("/mnt/a:b/c")
        );
        let bad = |items: &[&str]| check(items).unwrap_err().to_string();
        for (item, said) in [
            ("hdd", "write <storage>=<directory>:<GiB>"),
            ("hdd=/var/cache", "write <storage>=<directory>:<GiB>"),
            ("Hdd=/c:5", "storage name \"Hdd\""),
            ("hdd=cache:5", "an absolute path"),
            ("hdd=/c/../d:5", "without . or .."),
            ("hdd=/:5", "not the root directory"),
            ("hdd=/c:0", "1 to 1048576"),
            ("hdd=/c:1.5", "a whole number of GiB"),
            ("hdd=/c,d:5", "a comma"),
        ] {
            let e = bad(&[item]);
            assert!(e.contains(said), "{item}: {e}");
            assert!(e.starts_with("storage_cache: "), "{item}: {e}");
        }
        assert!(bad(&["hdd=/c:5", "hdd=/d:5"]).contains("storage hdd is named twice"));
        assert!(bad(&["a=/c:5", "b=/c/d:5"]).contains("share their files"));
        assert!(bad(&["a=/c/d:5", "b=/c:5"]).contains("share their files"));
    }

    /// A test's filesystems: the storage's (under `storage`) of id 1,
    /// any other of id 2; 1000 blocks of `frsize` each, `avail` free.
    fn fake(storage: &Path, frsize: u64, avail: Arc<Mutex<u64>>) -> Reader {
        let storage = storage.to_path_buf();
        Arc::new(move |p: &Path| {
            Ok(Stat {
                id: if p.starts_with(&storage) { 1 } else { 2 },
                blocks: 1000,
                avail: *avail.lock().unwrap(),
                frsize,
            })
        })
    }

    struct Fixture {
        _d: tempfile::TempDir,
        app: Arc<App>,
        dir: PathBuf,
        avail: Arc<Mutex<u64>>,
    }

    /// A server's app whose storage main is cached in a directory of
    /// its own, `gib` GiB, its filesystem 1000 blocks of `frsize` bytes
    /// (all free); configured, and what it holds read.
    fn fixture(gib: u64, frsize: u64) -> Fixture {
        let (d, app) = crate::serving::proxy::tests::app();
        app.engine.check_storages().unwrap();
        let dir = d.path().join("cache");
        std::fs::create_dir(&dir).unwrap();
        let avail = Arc::new(Mutex::new(1000));
        let main = app.cfg.default_storage();
        app.read_cache
            .set_reader(fake(&main, frsize, avail.clone()));
        let item = format!("main={}:{gib}", dir.display());
        crate::auth::keys::set_setting(&app.db, "storage_cache", Some(&item)).unwrap();
        app.read_cache.configure(&app);
        let f = Fixture {
            _d: d,
            app,
            dir,
            avail,
        };
        f.wait(|| f.area().ready.load(Ordering::Acquire));
        f
    }

    impl Fixture {
        fn area(&self) -> Arc<Area> {
            match &self.app.read_cache.parts()[0].state {
                State::On(a) => a.clone(),
                State::Off { why, .. } => panic!("off: {why}"),
            }
        }

        fn wait(&self, done: impl Fn() -> bool) {
            let t = Instant::now();
            while !done() {
                assert!(t.elapsed() < Duration::from_secs(10), "not done in time");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// A blob of `data` in main's store: its file.
        fn blob(&self, data: &[u8]) -> PathBuf {
            let store =
                pkgpod_base::store::Store::new(self.app.cfg.default_storage().join("store"));
            let d = Digest::of(data);
            let p = store.path(&d);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, data).unwrap();
            p
        }

        /// A read of blob `file` answered from the store, of its size,
        /// at `now`; waits for the copies asked for.
        fn miss(&self, file: &Path, now: Instant) {
            let r = blob(file).expect("a cache for the blob");
            assert!(r.hit().is_none());
            let size = std::fs::metadata(file).unwrap().len();
            self.area().missed(r.key, &r.src, r.expect, size, now);
            self.wait(|| lock(&self.area().index).filling.is_empty());
        }

        fn held(&self) -> usize {
            lock(&self.area().index).slots.len()
        }

        /// Where the copy of blob `data` is (there or not), not used.
        fn copy_of(&self, data: &[u8]) -> PathBuf {
            let key = Key {
                class: Class::Blob,
                hash: Digest::of(data).0,
            };
            self.dir.join(key.rel())
        }

        /// The cache set up again, as the server starts: what its
        /// directory holds read.
        fn restart(&self) {
            let none: Vec<Want> = Vec::new();
            let storages = self.app.engine.storage_list().unwrap();
            self.app
                .read_cache
                .apply(&none, &storages, &self.app.engine);
            self.app.read_cache.configure(&self.app);
            self.wait(|| self.area().ready.load(Ordering::Acquire));
        }
    }

    /// `p`'s modification time set to `ago` before now.
    fn set_mtime(p: &Path, ago: Duration) {
        let at = std::time::SystemTime::now() - ago;
        std::fs::File::open(p).unwrap().set_modified(at).unwrap();
    }

    fn mtime(p: &Path) -> std::time::SystemTime {
        std::fs::metadata(p).unwrap().modified().unwrap()
    }

    /// The log lines of every level logged on this thread while
    /// [`Logged::on`]'s guard lives, as `Warned` keeps warnings.
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<(tracing::Level, String)>>>);

    impl Logged {
        fn on(&self) -> tracing::subscriber::DefaultGuard {
            use tracing_subscriber::layer::SubscriberExt;
            // Its subscriber kept for good, as Warned's is.
            let _ = crate::serving::proxy::tests::Warned::default();
            tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
        }

        /// The lines that contain `part`.
        fn of(&self, part: &str) -> Vec<(tracing::Level, String)> {
            let all = self.0.lock().unwrap();
            all.iter().filter(|l| l.1.contains(part)).cloned().collect()
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            let mut m = Message(String::new());
            e.record(&mut m);
            self.0.lock().unwrap().push((*e.metadata().level(), m.0));
        }
    }

    /// The answer to `method` of `path`, blob file `file` of `data`, as
    /// a hosted files repository's.
    async fn ask(file: &Path, data: &[u8], method: Method, path: &str) -> Response {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let sha = Digest::of(data);
        crate::serving::serve_blob(file, &sha, "hello.bin", None, true, req).await
    }

    /// `r`'s body read to its end: its bytes, and whether it ended in an
    /// error.
    async fn drain(r: Response) -> (Vec<u8>, bool) {
        let mut body = r.into_body().into_data_stream();
        let mut got = Vec::new();
        while let Some(c) = body.next().await {
            match c {
                Ok(c) => got.extend_from_slice(&c),
                Err(_) => return (got, true),
            }
        }
        (got, false)
    }

    /// A small blob is copied in on its first read, a larger one on its
    /// second within the window (not after it), one past a tenth of the
    /// cache never; each copy is its blob's, in a directory closed to
    /// others; a read of what it holds is a hit.
    #[test]
    fn cache_fills_small_at_once_and_large_on_a_second_read() {
        let f = fixture(1, 1 << 20);
        let small = f.blob(b"hello 1.0.0");
        let t = Instant::now();
        f.miss(&small, t);
        assert_eq!(f.held(), 1);
        let r = blob(&small).unwrap();
        let copy = r.hit().unwrap().to_path_buf();
        assert_eq!(std::fs::read(&copy).unwrap(), b"hello 1.0.0");
        assert!(copy.starts_with(f.dir.join("blobs")));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        let mode = std::fs::metadata(f.dir.join("blobs"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");

        let large = f.blob(&vec![7u8; (SMALL + 1) as usize]);
        f.miss(&large, t);
        assert_eq!(f.held(), 1, "once");
        f.miss(&large, t + WINDOW + Duration::from_secs(1));
        assert_eq!(f.held(), 1, "again past the window: as once");
        f.miss(&large, t + WINDOW + Duration::from_secs(2));
        assert_eq!(f.held(), 2, "again within the window");
        assert!(blob(&large).unwrap().hit().is_some());

        // A tenth of 1 GiB and more: never.
        f.area().cap.store(10 * SMALL, Ordering::Relaxed);
        let huge = f.blob(&vec![8u8; (SMALL + 2) as usize]);
        f.miss(&huge, t);
        f.miss(&huge, t);
        assert_eq!(f.held(), 2);
    }

    /// The least recently used goes first, to stay under the cache's
    /// size, and to leave 5% of its filesystem free; a copy that cannot
    /// have room is not made.
    #[test]
    fn cache_drops_the_least_used_for_its_size_and_the_free_share() {
        // 1 GiB, as 1000 blocks of 4 MiB: 200 MiB free leaves 5%.
        let f = fixture(1, 4 << 20);
        let a = f.area();
        let t = Instant::now();
        let blobs: Vec<PathBuf> = (0..3)
            .map(|i| f.blob(format!("hello {i}").as_bytes()))
            .collect();
        for b in &blobs {
            f.miss(b, t);
        }
        assert_eq!(f.held(), 3);
        // The first used again: the second is the least used.
        assert!(blob(&blobs[0]).unwrap().hit().is_some());
        a.cap.store(18, Ordering::Relaxed);
        f.app.read_cache.trim();
        let held = |b: &Path| blob(b).unwrap().hit().is_some();
        assert!(held(&blobs[0]) && !held(&blobs[1]) && held(&blobs[2]));
        assert!(!a.path(&blob(&blobs[1]).unwrap().key).exists());

        a.cap.store(1 << 30, Ordering::Relaxed);
        // The filesystem short of its 5%: the least used goes until
        // there is (here never), then nothing is copied in.
        *f.avail.lock().unwrap() = 49;
        f.app.read_cache.trim();
        assert_eq!(f.held(), 0);
        f.miss(&blobs[1], t);
        assert_eq!(f.held(), 0);
        *f.avail.lock().unwrap() = 1000;
        f.miss(&blobs[1], t);
        assert_eq!(f.held(), 1);
        assert_eq!(lock(&a.index).reserved, 0);
    }

    /// A copy that does not read is dropped; one whose bytes are not
    /// its blob's is never made; a tree file's copy is only of its size
    /// and time, and one changed before its copy is not copied.
    #[test]
    fn cache_copies_are_checked_and_a_bad_one_dropped() {
        let f = fixture(1, 1 << 20);
        let t = Instant::now();
        let b = f.blob(b"hello 1.0.0");
        f.miss(&b, t);
        let r = blob(&b).unwrap();
        r.failed();
        assert!(!r.hit().unwrap().exists());
        assert_eq!(f.held(), 0);
        // Damaged in the store: its sha256 is not its name's.
        std::fs::write(&b, b"hello 1.0.1").unwrap();
        f.miss(&b, t);
        assert_eq!(f.held(), 0);

        let tree = f.app.cfg.default_storage().join("trees/m");
        std::fs::create_dir_all(&tree).unwrap();
        let file = tree.join("a.txt");
        std::fs::write(&file, "acme 1").unwrap();
        let real = std::fs::canonicalize(&file).unwrap();
        let meta = std::fs::metadata(&real).unwrap();
        let r = tree_of(&real);
        assert!(r.hit().is_none());
        // Changed after the read, before its copy: not copied.
        std::fs::write(&file, "acme 22").unwrap();
        f.area().missed(r.key, &r.src, r.expect, meta.len(), t);
        f.wait(|| lock(&f.area().index).filling.is_empty());
        assert_eq!(f.held(), 0);
        let r = tree_of(&real);
        let len = std::fs::metadata(&real).unwrap().len();
        f.area().missed(r.key, &r.src, r.expect, len, t);
        f.wait(|| lock(&f.area().index).filling.is_empty());
        let r = tree_of(&real);
        assert_eq!(std::fs::read(r.hit().unwrap()).unwrap(), b"acme 22");
        // Another time: another key, no copy.
        let at = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(at)
            .unwrap();
        assert!(tree_of(&real).hit().is_none());
    }

    /// A mirror's file answered from its copy, which fails as it is
    /// read: told once, as the copy's (dropped), its bytes sent counted
    /// once.
    #[tokio::test]
    async fn cache_mirror_copy_that_fails_is_told_once() {
        let f = fixture(1, 1 << 20);
        let log = Logged::default();
        let _on = log.on();
        let tree = f.app.cfg.default_storage().join("trees/m");
        std::fs::create_dir_all(&tree).unwrap();
        let file = tree.join("hello.txt");
        std::fs::write(&file, "hello 1.0.0").unwrap();
        let real = std::fs::canonicalize(&file).unwrap();
        let r = tree_of(&real);
        f.area().missed(r.key, &r.src, r.expect, 11, Instant::now());
        f.wait(|| lock(&f.area().index).filling.is_empty());
        let r = tree_of(&real);
        let copy = r.hit().unwrap().to_path_buf();
        let body = futures_util::stream::iter([
            Ok(axum::body::Bytes::from_static(b"hello")),
            Err(std::io::Error::other("Input/output error")),
        ]);
        let resp = Response::builder()
            .header(header::CONTENT_LENGTH, "11")
            .body(Body::from_stream(body))
            .unwrap();
        let resp = watch_answer(
            resp,
            "GET /m/hello.txt".into(),
            copy.clone(),
            Some(r),
            "m".into(),
        );
        let (got, failed) = drain(resp).await;
        assert_eq!((got.as_slice(), failed), (&b"hello"[..], true));
        let want = format!(
            "GET /m/hello.txt: the answer ended after 5 of 11 bytes: reading the read cache's copy {}: Input/output error; the copy is dropped",
            copy.display()
        );
        assert_eq!(log.of("hello.txt"), [(tracing::Level::WARN, want)]);
        assert!(!copy.exists());
        assert_eq!(f.held(), 0);
        assert_eq!(f.area().counts.bytes.load(Ordering::Relaxed), 5);
    }

    fn tree_of(real: &Path) -> Read {
        tree(real, &std::fs::metadata(real).unwrap()).expect("a cache for the tree")
    }

    /// What the directory holds is read again as the cache is set up
    /// (copies under way left in tmp/ removed, files not its own left);
    /// a storage offline or not named any more has its cache not used.
    #[test]
    fn cache_index_is_read_again_and_offline_storages_are_not_served() {
        let f = fixture(1, 1 << 20);
        let t = Instant::now();
        let b = f.blob(b"hello 1.0.0");
        f.miss(&b, t);
        let part = f.dir.join("tmp/fill-0123456789abcdef.part");
        std::fs::write(&part, "half").unwrap();
        let other = f.dir.join("tmp/notes.txt");
        std::fs::write(&other, "acme").unwrap();
        // Named again elsewhere, then back: read from its directory.
        let none: Vec<Want> = Vec::new();
        let storages = f.app.engine.storage_list().unwrap();
        f.app.read_cache.apply(&none, &storages, &f.app.engine);
        assert!(blob(&b).is_none());
        f.app.read_cache.configure(&f.app);
        f.wait(|| f.area().ready.load(Ordering::Acquire));
        assert_eq!(f.held(), 1);
        assert!(blob(&b).unwrap().hit().is_some());
        assert!(!part.exists() && other.exists());

        // Its storage offline: not used, at once and from the next read
        // of the setting on.
        std::fs::remove_file(f.app.cfg.default_storage().join(pkgpod_engine::MARK)).unwrap();
        f.app.engine.check_storages().unwrap();
        assert!(blob(&b).is_none());
        f.app.read_cache.configure(&f.app);
        let r = &f.app.read_cache.report()[0];
        assert_eq!(
            r.state,
            Shown::Off {
                why: "its storage is offline".into(),
                remedy: "bring storage main back (pkgpod storage list says why it is offline)"
                    .into()
            }
        );
        let items = doctor(&f.app);
        assert_eq!(
            items[0].line(),
            "cache main: not used: its storage is offline"
        );
    }

    /// A cache's directory on its storage's filesystem, not there, or of
    /// a storage not there is not used, and doctor says why.
    #[test]
    fn cache_doctor_tells_why_a_cache_is_not_used() {
        let (d, app) = crate::serving::proxy::tests::app();
        app.engine.check_storages().unwrap();
        let said = |item: &str| {
            crate::auth::keys::set_setting(&app.db, "storage_cache", Some(item)).unwrap();
            app.read_cache.configure(&app);
            doctor(&app)[0].line()
        };
        assert_eq!(
            doctor(&app)[0].line(),
            "cache: none (storage_cache is not set)"
        );
        let inside = app.cfg.default_storage().join("cache");
        std::fs::create_dir(&inside).unwrap();
        assert_eq!(
            said(&format!("main={}:5", inside.display())),
            format!(
                "cache main: not used: {} is on the storage's own filesystem: it would read the same disk",
                inside.display()
            )
        );
        let gone = d.path().join("gone");
        assert_eq!(
            said(&format!("main={}:5", gone.display())),
            format!("cache main: not used: {} is not there", gone.display())
        );
        assert_eq!(
            said("acme=/srv/cache:5"),
            "cache acme: not used: there is no storage acme"
        );
        assert!(
            LIVE.read()
                .unwrap()
                .iter()
                .filter_map(Weak::upgrade)
                .all(|a| !a.root.starts_with(d.path()))
        );
    }

    /// A hit sets its copy's modification time, at most once an hour,
    /// and the cache set up again orders its copies by those times: an
    /// entry read after another one outlives it under eviction after a
    /// restart, though it was copied in before it.
    #[test]
    fn cache_last_use_survives_a_restart() {
        let f = fixture(1, 1 << 20);
        let t = Instant::now();
        let (a, b) = (b"hello 1.0.0", b"hello 2.0.0");
        let (fa, fb) = (f.blob(a), f.blob(b));
        f.miss(&fa, t);
        f.miss(&fb, t);
        let (ca, cb) = (f.copy_of(a), f.copy_of(b));
        let hour = Duration::from_secs(3600);
        set_mtime(&ca, 3 * hour);
        set_mtime(&cb, 2 * hour);
        f.restart();
        // a, copied first, read last: its time is now.
        assert!(blob(&fa).unwrap().hit().is_some());
        let now = std::time::SystemTime::now();
        assert!(mtime(&ca) > now - Duration::from_secs(60));
        // Read again within the hour: nothing written.
        set_mtime(&ca, Duration::from_secs(600));
        let set = mtime(&ca);
        assert!(blob(&fa).unwrap().hit().is_some());
        assert_eq!(mtime(&ca), set);

        f.restart();
        f.area().cap.store(a.len() as u64, Ordering::Relaxed);
        f.app.read_cache.trim();
        assert_eq!(f.held(), 1);
        assert!(ca.exists() && !cb.exists());
        assert!(blob(&fa).unwrap().hit().is_some());
        assert!(blob(&fb).unwrap().hit().is_none());
    }

    /// A blob whose store file is gone is not answered from its copy:
    /// the copy is dropped, and the answer is the 500 of a blob lost
    /// from the store, with its error line, as without a cache.
    #[tokio::test]
    async fn cache_blob_lost_from_the_store_answers_500() {
        let f = fixture(1, 1 << 20);
        let log = Logged::default();
        let _on = log.on();
        let data = b"hello 1.0.0";
        let file = f.blob(data);
        f.miss(&file, Instant::now());
        assert_eq!(f.held(), 1);
        let r = ask(&file, data, Method::GET, "/h/hello.bin").await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(drain(r).await, (data.to_vec(), false));
        assert_eq!(f.app.read_cache.report()[0].hits, 1);

        std::fs::remove_file(&file).unwrap();
        for _ in 0..2 {
            let r = ask(&file, data, Method::GET, "/h/hello.bin").await;
            assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert_eq!(f.held(), 0);
        assert!(!f.copy_of(data).exists());
        let lost = format!("hello.bin: {} is missing from the store", file.display());
        let lines = log.of(&lost);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.0 == tracing::Level::ERROR));
        assert_eq!(log.of("read cache"), []);
    }

    /// A setting that does not read keeps every cache as it was (logged
    /// once, and once that it reads again), not as "no cache".
    #[test]
    fn cache_setting_read_error_keeps_the_caches() {
        let f = fixture(1, 1 << 20);
        let log = Logged::default();
        let _on = log.on();
        let b = f.blob(b"hello 1.0.0");
        f.miss(&b, Instant::now());
        let before = f.area();
        let rename = |from: &str, to: &str| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            f.app
                .db
                .write::<_, rusqlite::Error>(|tx| tx.execute_batch(&sql))
                .unwrap();
        };
        rename("settings", "settings_away");
        for _ in 0..3 {
            f.app.read_cache.configure(&f.app);
        }
        assert!(Arc::ptr_eq(&before, &f.area()));
        assert!(!before.retired.load(Ordering::Acquire));
        assert!(blob(&b).unwrap().hit().is_some());
        let said = log.of("read cache: ");
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, tracing::Level::WARN);
        assert!(
            said[0]
                .1
                .starts_with("read cache: storage_cache does not read: ")
                && said[0].1.ends_with("; each cache is kept as it was"),
            "{}",
            said[0].1
        );

        rename("settings_away", "settings");
        f.app.read_cache.configure(&f.app);
        f.app.read_cache.configure(&f.app);
        assert!(Arc::ptr_eq(&before, &f.area()));
        let said = log.of("read cache: ");
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(
            said[1],
            (
                tracing::Level::INFO,
                "read cache: the setting and the storages read again".into()
            )
        );
    }

    /// Answers of kept blobs that end before their end are logged: one
    /// whose file ends short (the store's, or a copy's, which is
    /// dropped) or does not read as a warning each time, with the file
    /// and why; a client that leaves as info, once a minute for each
    /// store. One read whole, a HEAD, or one never asked for its bytes
    /// is not.
    #[tokio::test]
    async fn cache_kept_blob_answers_that_end_early_are_logged() {
        let f = fixture(1, 1 << 20);
        let log = Logged::default();
        let _on = log.on();
        // None of 2 MiB is copied in.
        f.area().cap.store(10 * SMALL, Ordering::Relaxed);
        let big =
            |i: u32| -> Vec<u8> { (0..(2u32 << 20)).map(|b| ((b + i) % 251) as u8).collect() };
        let n = 2usize << 20;

        let whole = big(0);
        let file = f.blob(&whole);
        let r = ask(&file, &whole, Method::GET, "/h/whole.bin").await;
        assert_eq!(drain(r).await, (whole.clone(), false));
        let r = ask(&file, &whole, Method::HEAD, "/h/whole.bin").await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(drain(r).await, (Vec::new(), false));
        drop(ask(&file, &whole, Method::GET, "/h/whole.bin").await);
        assert_eq!(log.of("/h/whole.bin"), []);

        // The store's file cut short as it is read.
        let short = big(1);
        let file = f.blob(&short);
        let r = ask(&file, &short, Method::GET, "/h/short.bin").await;
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(n as u64 / 2)
            .unwrap();
        let (got, _) = drain(r).await;
        assert_eq!(got.len(), n / 2);
        let want = format!(
            "GET /h/short.bin: the answer ended after {} of {n} bytes: {} ended short of it",
            n / 2,
            file.display()
        );
        assert_eq!(log.of("/h/short.bin"), [(tracing::Level::WARN, want)]);

        // A copy cut short: dropped.
        let small = b"hello 3.0.0".repeat(1000);
        let file = f.blob(&small);
        f.miss(&file, Instant::now());
        let copy = f.copy_of(&small);
        let r = ask(&file, &small, Method::GET, "/h/small.bin").await;
        std::fs::File::options()
            .write(true)
            .open(&copy)
            .unwrap()
            .set_len(100)
            .unwrap();
        let (got, _) = drain(r).await;
        assert_eq!(got.len(), 100);
        let want = format!(
            "GET /h/small.bin: the answer ended after 100 of {} bytes: the read cache's copy {} ended short of it; the copy is dropped",
            small.len(),
            copy.display()
        );
        assert_eq!(log.of("/h/small.bin"), [(tracing::Level::WARN, want)]);
        assert!(!copy.exists());
        assert_eq!(f.held(), 0);

        // A client that leaves, twice: told once.
        let left = big(2);
        let file = f.blob(&left);
        let mut first = 0;
        for _ in 0..2 {
            let r = ask(&file, &left, Method::GET, "/h/left.bin").await;
            let mut body = r.into_body().into_data_stream();
            first = body.next().await.unwrap().unwrap().len();
            assert!(first < n);
        }
        let want = format!("GET /h/left.bin: the client left after {first} of {n} bytes");
        assert_eq!(log.of("/h/left.bin"), [(tracing::Level::INFO, want)]);

        // A read that fails.
        let body = futures_util::stream::iter([
            Ok(axum::body::Bytes::from_static(b"hello")),
            Err(std::io::Error::other("Input/output error")),
        ]);
        let w = Watched {
            body,
            what: "GET /h/failed.bin".into(),
            file: file.clone(),
            copy: None,
            store: "acme".into(),
            sent: 0,
            len: Some(10),
            polled: false,
            over: false,
        };
        let got: Vec<_> = w.collect().await;
        assert_eq!(got.len(), 2);
        let want = format!(
            "GET /h/failed.bin: the answer ended after 5 of 10 bytes: reading {}: Input/output error",
            file.display()
        );
        assert_eq!(log.of("/h/failed.bin"), [(tracing::Level::WARN, want)]);
    }
}
