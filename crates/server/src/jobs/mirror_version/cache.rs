// SPDX-License-Identifier: AGPL-3.0-only

//! The ingest's own hash cache: the sha256 of every file of a versioned
//! mirror's current version, and of those a reading hashed, by path,
//! trusted while the file has the size and time (to the nanosecond) it
//! had then.
//!
//! It lies in the mirror's state, `versions/`: `hashes.tsv`, the whole
//! cache as last written, and `hashes.log`, what changed since (a line
//! per entry put, one per entry dropped), appended at each save: a save
//! writes what changed since the last, never the whole cache, so a first
//! version's reading of a million files writes each line a few times at
//! most, not the whole cache at each save. The log is folded into a new
//! `hashes.tsv` (written whole, then renamed over it) once it holds more
//! lines than that and [`FOLD`] at least, so its size stays within the
//! cache's.
//!
//! As the mirror's own cache ([`pkgpod_mirror::cache::HashCache`]), it
//! never vouches for a file that may not be on the disk: an entry put is
//! trusted in the run at once, but saved only after a flush of the
//! mirror's filesystem went well; once one failed, nothing put in the
//! run is saved. What is appended is flushed before the save returns; a
//! line a crash cut short is left out as it is read, and cut off before
//! the next append. A crash between the fold's rename and the log's
//! removal reads the old log again over the new file: what it puts
//! is there already, and an entry it puts back that was dropped since is
//! trusted only while its file is as it was, as any.
//!
//! An entry is marked as the reading looks at its file
//! ([`IngestCache::mark`]): what a reading did not look at goes at its
//! end ([`IngestCache::retain_marked`]), so the reading holds no list
//! of the tree's files of its own.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use pkgpod_mirror::Error;
use pkgpod_mirror::http::MirrorFs;

/// Lines the log holds at least before it is folded in.
const FOLD: usize = 65_536;

const BASE: &str = "hashes.tsv";
const LOG: &str = "hashes.log";

#[derive(Debug, Clone)]
struct Known {
    size: u64,
    mtime_ns: i128,
    sha256: String,
    /// The reading looked at its file.
    marked: bool,
}

impl Known {
    fn same(&self, o: &Known) -> bool {
        (self.size, self.mtime_ns, &self.sha256) == (o.size, o.mtime_ns, &o.sha256)
    }

    fn line(&self, rel: &str) -> String {
        format!("{}\t{}\t{}\t{rel}\n", self.sha256, self.size, self.mtime_ns)
    }
}

fn stamp(meta: &fs::Metadata) -> i128 {
    meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128
}

/// An entry's line read: `Some(None)` drops `rel`.
fn parse(line: &str) -> Option<(String, Option<Known>)> {
    if let Some(rel) = line.strip_prefix("-\t") {
        return Some((rel.to_string(), None));
    }
    let mut it = line.splitn(4, '\t');
    let (sha, size, mtime, rel) = (it.next()?, it.next()?, it.next()?, it.next()?);
    let k = Known {
        size: size.parse().ok()?,
        mtime_ns: mtime.parse().ok()?,
        sha256: sha.to_string(),
        marked: false,
    };
    Some((rel.to_string(), Some(k)))
}

pub(super) struct IngestCache {
    dir: PathBuf,
    /// Entries whose files are on the disk: read, or put before a flush
    /// that went well.
    entries: HashMap<String, Known>,
    /// Entries put since the last flush: trusted in this run, saved
    /// only once a flush covers them.
    unflushed: HashMap<String, Known>,
    /// Lines not written yet, in order: entries a flush covered, and
    /// entries dropped.
    pending: String,
    pending_lines: usize,
    /// A flush failed in this run: nothing put in it is saved any more.
    flush_failed: bool,
    /// The entries `hashes.tsv` holds.
    base_lines: usize,
    /// The whole lines of `hashes.log`, and their bytes (a line cut
    /// short after them is cut off before the next append).
    log_lines: usize,
    log_len: u64,
}

impl IngestCache {
    /// Reads the cache in `dir`; what is missing or does not read is not
    /// in it (its files are hashed again).
    pub(super) fn load(dir: &Path) -> Self {
        let mut c = IngestCache {
            dir: dir.to_path_buf(),
            entries: HashMap::new(),
            unflushed: HashMap::new(),
            pending: String::new(),
            pending_lines: 0,
            flush_failed: false,
            base_lines: 0,
            log_lines: 0,
            log_len: 0,
        };
        if let Ok(text) = fs::read_to_string(dir.join(BASE)) {
            for line in text.lines() {
                if let Some((rel, Some(k))) = parse(line) {
                    c.entries.insert(rel, k);
                }
            }
            c.base_lines = c.entries.len();
        }
        if let Ok(bytes) = fs::read(dir.join(LOG)) {
            // Up to its last whole line.
            let whole = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            for line in String::from_utf8_lossy(&bytes[..whole]).lines() {
                c.log_lines += 1;
                match parse(line) {
                    Some((rel, Some(k))) => {
                        c.entries.insert(rel, k);
                    }
                    Some((rel, None)) => {
                        c.entries.remove(&rel);
                    }
                    None => {}
                }
            }
            c.log_len = whole as u64;
        }
        c
    }

    /// The recorded sha256 of `rel` if the file at `full` still has the
    /// recorded size and time.
    pub(super) fn get(&self, rel: &str, full: &Path) -> Option<&str> {
        let k = self.unflushed.get(rel).or_else(|| self.entries.get(rel))?;
        let meta = fs::metadata(full).ok()?;
        (meta.len() == k.size && stamp(&meta) == k.mtime_ns).then_some(k.sha256.as_str())
    }

    /// Records `rel`'s sha256 for the file at `full` as it is now,
    /// marked: trusted at once, saved only after a flush that goes well.
    /// A name with a line break is not recorded (it would not read).
    pub(super) fn put(&mut self, rel: &str, full: &Path, sha256: &str) {
        if rel.contains('\n') {
            return;
        }
        let Ok(meta) = fs::metadata(full) else { return };
        let k = Known {
            size: meta.len(),
            mtime_ns: stamp(&meta),
            sha256: sha256.to_string(),
            marked: true,
        };
        match self.entries.get_mut(rel) {
            // Vouched for already, the file unchanged since.
            Some(e) if e.same(&k) => {
                e.marked = true;
                self.unflushed.remove(rel);
            }
            _ => {
                self.unflushed.insert(rel.to_string(), k);
            }
        }
    }

    /// Marks the entry of `rel`: the reading looked at its file.
    pub(super) fn mark(&mut self, rel: &str) {
        if let Some(e) = self.entries.get_mut(rel) {
            e.marked = true;
        }
        if let Some(e) = self.unflushed.get_mut(rel) {
            e.marked = true;
        }
    }

    /// Drops every entry not marked ([`IngestCache::mark`]): the files
    /// the reading did not find.
    pub(super) fn retain_marked(&mut self) {
        let gone: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, k)| !k.marked)
            .map(|(rel, _)| rel.clone())
            .collect();
        for rel in gone {
            self.entries.remove(&rel);
            self.pending.push_str(&format!("-\t{rel}\n"));
            self.pending_lines += 1;
        }
        self.unflushed.retain(|_, k| k.marked);
    }

    /// Flushes the mirror's filesystem through `disk`, the run's handle:
    /// when that goes well, the entries put so far are vouched for and
    /// written at the next save; when it fails, they are forgotten, and
    /// so is every entry put later in the run.
    fn flush(&mut self, disk: &MirrorFs) -> Result<(), Error> {
        let flushed = disk.flush();
        if flushed.is_err() {
            self.flush_failed = true;
        }
        if self.flush_failed {
            self.unflushed.clear();
            return flushed;
        }
        for (rel, k) in self.unflushed.drain() {
            match self.entries.get_mut(&rel) {
                Some(e) if e.same(&k) => e.marked |= k.marked,
                _ => {
                    self.pending.push_str(&k.line(&rel));
                    self.pending_lines += 1;
                    self.entries.insert(rel, k);
                }
            }
        }
        Ok(())
    }

    /// Writes what changed since the last save: the entries put since
    /// (the mirror's filesystem flushed first through `disk`, only when
    /// there are any), and those dropped. When the flush fails, those put
    /// are left out, the rest is written, and the flush's error returned.
    pub(super) fn save(&mut self, disk: &MirrorFs) -> Result<(), Error> {
        let flushed = if self.unflushed.is_empty() || self.flush_failed {
            self.unflushed.clear();
            Ok(())
        } else {
            self.flush(disk)
        };
        let written = self.write();
        flushed.and(written)
    }

    fn write(&mut self) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        if self.log_lines + self.pending_lines > self.base_lines.max(FOLD) {
            return self.fold();
        }
        let path = self.dir.join(LOG);
        let mut f = fs::File::options().create(true).append(true).open(&path)?;
        if f.metadata()?.len() != self.log_len {
            // A line a crash cut short, or more of it.
            f.set_len(self.log_len)?;
        }
        f.write_all(self.pending.as_bytes())?;
        f.sync_data()?;
        self.log_len += self.pending.len() as u64;
        self.log_lines += self.pending_lines;
        self.pending.clear();
        self.pending_lines = 0;
        Ok(())
    }

    /// Writes the whole cache as `hashes.tsv` and drops the log.
    fn fold(&mut self) -> Result<(), Error> {
        let tmp = self.dir.join(".hashes.tsv.tmp");
        let mut f = std::io::BufWriter::new(fs::File::create(&tmp)?);
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort();
        for k in keys {
            f.write_all(self.entries[k].line(k).as_bytes())?;
        }
        f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        fs::rename(&tmp, self.dir.join(BASE))?;
        match fs::remove_file(self.dir.join(LOG)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        self.base_lines = self.entries.len();
        (self.log_lines, self.log_len) = (0, 0);
        self.pending.clear();
        self.pending_lines = 0;
        Ok(())
    }

    /// The paths it holds, sorted.
    #[cfg(test)]
    pub(super) fn paths(&self) -> Vec<String> {
        let mut v: Vec<String> = self.entries.keys().cloned().collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        p
    }

    /// A save appends what changed since the last, never the whole
    /// cache; what it read back is the cache as saved, dropped entries
    /// gone, those not looked at by a reading dropped at its end. A
    /// line cut short is left out and cut off before the next append.
    #[test]
    fn versioned_ingest_cache_appends_what_changed() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().join("tree");
        fs::create_dir_all(&tree).unwrap();
        let disk = MirrorFs::open(&tree).unwrap();
        let state = d.path().join("versions");
        let (a, b, c) = (
            file(&tree, "a", "one"),
            file(&tree, "b", "two"),
            file(&tree, "c", "three"),
        );
        let mut x = IngestCache::load(&state);
        x.put("a", &a, "ha");
        x.put("b", &b, "hb");
        x.save(&disk).unwrap();
        let log = fs::read_to_string(state.join(LOG)).unwrap();
        assert_eq!(log.lines().count(), 2, "{log}");
        assert!(!state.join(BASE).exists());
        // Nothing new: nothing written.
        x.put("a", &a, "ha");
        x.save(&disk).unwrap();
        assert_eq!(fs::read_to_string(state.join(LOG)).unwrap(), log);
        x.put("c", &c, "hc");
        x.save(&disk).unwrap();
        let log = fs::read_to_string(state.join(LOG)).unwrap();
        assert_eq!(log.lines().count(), 3, "{log}");
        assert!(log.ends_with("\tc\n"), "{log}");

        // Read again: a reading that looks at a and c alone drops b.
        let mut x = IngestCache::load(&state);
        assert_eq!(x.paths(), ["a", "b", "c"]);
        assert_eq!(x.get("b", &b), Some("hb"));
        x.mark("a");
        x.mark("c");
        x.retain_marked();
        x.save(&disk).unwrap();
        let log = fs::read_to_string(state.join(LOG)).unwrap();
        assert!(log.ends_with("-\tb\n"), "{log}");
        let x = IngestCache::load(&state);
        assert_eq!(x.paths(), ["a", "c"]);
        // A changed file is not vouched for.
        fs::write(&a, "four").unwrap();
        assert_eq!(x.get("a", &a), None);
        assert_eq!(x.get("c", &c), Some("hc"));

        // A line a crash cut short: left out, then cut off.
        let mut f = fs::File::options()
            .append(true)
            .open(state.join(LOG))
            .unwrap();
        f.write_all(b"hz\t3\t1\tz-half").unwrap();
        drop(f);
        let mut x = IngestCache::load(&state);
        assert_eq!(x.paths(), ["a", "c"]);
        x.put("a", &a, "ha2");
        x.save(&disk).unwrap();
        let log = fs::read_to_string(state.join(LOG)).unwrap();
        assert!(!log.contains("z-half"), "{log}");
        assert!(log.ends_with("\ta\n"), "{log}");
        assert_eq!(IngestCache::load(&state).get("a", &a), Some("ha2"));
    }

    /// The log is folded into hashes.tsv once it holds more lines than
    /// that (and FOLD at least): the cache reads the same after, with no
    /// log.
    #[test]
    fn versioned_ingest_cache_folds_its_log() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().join("tree");
        fs::create_dir_all(&tree).unwrap();
        let disk = MirrorFs::open(&tree).unwrap();
        let state = d.path().join("versions");
        let f = file(&tree, "f", "x");
        let mut x = IngestCache::load(&state);
        for i in 0..FOLD {
            x.put(&format!("f{i:06}"), &f, "h");
        }
        x.save(&disk).unwrap();
        assert!(state.join(LOG).exists() && !state.join(BASE).exists());
        x.put("last", &f, "h");
        x.save(&disk).unwrap();
        assert!(!state.join(LOG).exists());
        let base = fs::read_to_string(state.join(BASE)).unwrap();
        assert_eq!(base.lines().count(), FOLD + 1);
        let x = IngestCache::load(&state);
        assert_eq!(x.paths().len(), FOLD + 1);
        assert_eq!(x.get("last", &f), Some("h"));
    }
}
