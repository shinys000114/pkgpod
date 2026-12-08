// SPDX-License-Identifier: AGPL-3.0-only

//! Known hashes of mirrored files, so a sync does not re-read every pool
//! file: an entry is trusted while the file's size and mtime are unchanged.
//! Kept in the mirror's state directory, outside the served tree. An
//! entry is a file's sha256, and its SHA512 where it was checked by one
//! (an index that lists SHA512 alone): what the store and a mirror's
//! versions take a file by is its sha256 either way.
//!
//! The cache never vouches for a file that may not be on the disk. An
//! entry put in a run is trusted in that run at once, but saved only
//! once a flush of the mirror's filesystem after it went well: the
//! engine's own, before it switches an index in, or the one
//! [`HashCache::save`] makes for entries put since (a run that failed
//! after fetching keeps what it learnt). A flush that fails ends that:
//! what was put since the last good one is forgotten, and nothing put
//! later in the run is saved, since a later flush that goes well says
//! nothing of data an earlier one lost (the kernel reports a write
//! error once). The flushes of a run all go through one handle of the
//! mirror, opened when the run starts ([`MirrorFs`]): a handle opened
//! later is not told of a write error another flush of the filesystem
//! already reported.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::fetch::{Hashed, Sums};
use crate::http::MirrorFs;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Known {
    size: u64,
    mtime_ns: i128,
    sha256: String,
    sha512: Option<String>,
}

pub struct HashCache {
    path: PathBuf,
    /// Entries whose files are on the disk: read from the file, or put
    /// before a flush that went well. Only these are saved.
    entries: HashMap<String, Known>,
    /// Entries put since the last flush: trusted in this run (the files
    /// are there for it), saved only once a flush covers them.
    unflushed: HashMap<String, Known>,
    /// A flush failed in this run: nothing put in it is saved any more.
    flush_failed: bool,
    /// An entry was added, changed or dropped since the file was read or
    /// written: only then is there anything to save.
    changed: bool,
}

fn stamp(meta: &fs::Metadata) -> i128 {
    meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128
}

impl HashCache {
    /// Loads `<state_dir>/hashes.tsv` (a line per file: its sha256, a
    /// comma and its SHA512 where known, its size, its mtime, its path);
    /// a missing or damaged file is an empty cache (everything gets
    /// hashed once).
    pub fn load(state_dir: &Path) -> Self {
        let path = state_dir.join("hashes.tsv");
        let mut entries = HashMap::new();
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                let mut it = line.splitn(4, '\t');
                if let (Some(sums), Some(size), Some(mtime), Some(rel)) =
                    (it.next(), it.next(), it.next(), it.next())
                    && let (Ok(size), Ok(mtime_ns)) = (size.parse(), mtime.parse())
                {
                    let (sha256, sha512) = match sums.split_once(',') {
                        Some((a, b)) => (a, Some(b.to_string())),
                        None => (sums, None),
                    };
                    entries.insert(
                        rel.to_string(),
                        Known {
                            size,
                            mtime_ns,
                            sha256: sha256.to_string(),
                            sha512,
                        },
                    );
                }
            }
        }
        Self {
            path,
            entries,
            unflushed: HashMap::new(),
            flush_failed: false,
            changed: false,
        }
    }

    /// The entry of `rel` if the file at `full` still has the recorded
    /// size and mtime.
    fn known(&self, rel: &str, full: &Path) -> Option<&Known> {
        let k = self.unflushed.get(rel).or_else(|| self.entries.get(rel))?;
        let meta = fs::metadata(full).ok()?;
        (meta.len() == k.size && stamp(&meta) == k.mtime_ns).then_some(k)
    }

    /// The recorded sha256 of `rel` if the file at `full` still has the
    /// recorded size and mtime.
    pub fn get(&self, rel: &str, full: &Path) -> Option<&str> {
        self.known(rel, full).map(|k| k.sha256.as_str())
    }

    /// Whether the file at `full` is known to be what `sums` lists:
    /// unchanged since it was found to have every hash they list (one
    /// recorded without a SHA512 is not known by a SHA512).
    pub fn vouches(&self, rel: &str, full: &Path, sums: &Sums) -> bool {
        self.known(rel, full).is_some_and(|k| {
            sums.matched_by(&Hashed {
                sha256: k.sha256.clone(),
                sha512: k.sha512.clone(),
            })
        })
    }

    /// Records `rel`'s sha256 for the file at `full` as it is now:
    /// trusted at once, saved only after a flush that goes well (see
    /// [`HashCache::flush`]).
    pub fn put(&mut self, rel: &str, full: &Path, sha256: &str) {
        self.put_hashed(
            rel,
            full,
            &Hashed {
                sha256: sha256.to_string(),
                sha512: None,
            },
        );
    }

    /// [`HashCache::put`] of the hashes read of the file, its SHA512 too
    /// where it was read.
    pub fn put_hashed(&mut self, rel: &str, full: &Path, h: &Hashed) {
        if let Ok(meta) = fs::metadata(full) {
            let k = Known {
                size: meta.len(),
                mtime_ns: stamp(&meta),
                sha256: h.sha256.clone(),
                sha512: h.sha512.clone(),
            };
            if self.entries.get(rel) == Some(&k) {
                // Vouched for already, the file unchanged since.
                self.unflushed.remove(rel);
            } else {
                self.unflushed.insert(rel.to_string(), k);
            }
        }
    }

    /// Flushes the filesystem holding the mirror, through `disk`, the
    /// run's handle of it. When that goes well, the files of the
    /// entries put so far are on the disk, and the entries may be
    /// saved; when it fails, they may not be: they are forgotten, and
    /// so is every entry put later in the run (see the module's note).
    pub fn flush(&mut self, disk: &MirrorFs) -> Result<(), Error> {
        let flushed = disk.flush();
        if flushed.is_err() {
            self.flush_failed = true;
        }
        if self.flush_failed {
            self.unflushed.clear();
            return flushed;
        }
        for (rel, k) in self.unflushed.drain() {
            if self.entries.get(&rel) != Some(&k) {
                self.entries.insert(rel, k);
                self.changed = true;
            }
        }
        Ok(())
    }

    /// Keeps only entries `keep` accepts (e.g. files still on disk).
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        let before = self.entries.len();
        self.entries.retain(|k, _| keep(k));
        self.unflushed.retain(|k, _| keep(k));
        self.changed |= self.entries.len() != before;
    }

    /// Writes the cache atomically, when an entry was added, changed or
    /// dropped since it was read or written: otherwise the file (or its
    /// absence, for a cache that never had an entry) already says it, and
    /// a sync that learnt nothing does not rewrite and flush all of it.
    ///
    /// Entries put since the last flush (a run that stopped before its
    /// own, or put more after it) are flushed first, through the run's
    /// `disk`: only when there are any, so a run that learnt nothing
    /// flushes nothing. When that flush fails they are left out, the
    /// rest is written, and the flush's error returned.
    pub fn save(&mut self, disk: &MirrorFs) -> Result<(), Error> {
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
        if !self.changed {
            return Ok(());
        }
        let dir = self.path.parent().expect("has parent");
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".hashes.{}.tmp", std::process::id()));
        let mut f = std::io::BufWriter::new(fs::File::create(&tmp)?);
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort();
        for k in keys {
            let e = &self.entries[k];
            match &e.sha512 {
                Some(h) => writeln!(f, "{},{h}\t{}\t{}\t{k}", e.sha256, e.size, e.mtime_ns)?,
                None => writeln!(f, "{}\t{}\t{}\t{k}", e.sha256, e.size, e.mtime_ns)?,
            }
        }
        f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        self.changed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_while_unchanged() {
        let d = tempfile::tempdir().unwrap();
        let disk = MirrorFs::open(d.path()).unwrap();
        let f = d.path().join("x");
        fs::write(&f, "abc").unwrap();
        let mut c = HashCache::load(&d.path().join("state"));
        assert!(c.get("x", &f).is_none());
        c.put("x", &f, "h1");
        c.save(&disk).unwrap();
        let c = HashCache::load(&d.path().join("state"));
        assert_eq!(c.get("x", &f), Some("h1"));
        fs::write(&f, "abcd").unwrap();
        assert!(c.get("x", &f).is_none(), "size changed");
    }

    /// A file checked by a SHA512 keeps it with its sha256: known by
    /// either, and by both; one recorded by its sha256 alone is not
    /// known by a SHA512.
    #[test]
    fn a_cache_keeps_a_sha512_with_the_sha256() {
        let d = tempfile::tempdir().unwrap();
        let disk = MirrorFs::open(d.path()).unwrap();
        let (x, y) = (d.path().join("x"), d.path().join("y"));
        fs::write(&x, "hello").unwrap();
        fs::write(&y, "acme").unwrap();
        let (a, b) = (Sums::default().hash(b"hello"), "b".repeat(128));
        let sums = |sha256: Option<&str>, sha512: Option<&str>| Sums {
            sha256: sha256.map(String::from),
            sha512: sha512.map(String::from),
        };
        let mut c = HashCache::load(&d.path().join("state"));
        c.put_hashed(
            "x",
            &x,
            &Hashed {
                sha256: a.sha256.clone(),
                sha512: Some(b.clone()),
            },
        );
        c.put("y", &y, "h1");
        c.save(&disk).unwrap();
        let c = HashCache::load(&d.path().join("state"));
        assert_eq!(c.get("x", &x), Some(a.sha256.as_str()));
        assert!(c.vouches("x", &x, &sums(None, Some(&b))));
        assert!(c.vouches("x", &x, &sums(Some(&a.sha256), Some(&b))));
        assert!(c.vouches("x", &x, &sums(Some(&a.sha256), None)));
        assert!(!c.vouches("x", &x, &sums(None, Some(&"c".repeat(128)))));
        assert!(!c.vouches("x", &x, &sums(None, None)));
        assert!(c.vouches("y", &y, &sums(Some("h1"), None)));
        assert!(!c.vouches("y", &y, &sums(Some("h1"), Some(&b))));
    }

    #[test]
    fn an_unchanged_cache_is_not_written() {
        let d = tempfile::tempdir().unwrap();
        let disk = MirrorFs::open(d.path()).unwrap();
        let state = d.path().join("state");
        let file = state.join("hashes.tsv");
        let f = d.path().join("x");
        fs::write(&f, "abc").unwrap();
        // Nothing learnt, as in a sync whose upstream did not answer.
        let mut c = HashCache::load(&state);
        c.retain(|_| true);
        c.save(&disk).unwrap();
        assert!(!file.exists(), "a cache nothing was put in was written");
        c.put("x", &f, "h1");
        c.save(&disk).unwrap();
        // The same entry again and nothing dropped: the file stays (a
        // write renames a new file over it).
        let ino = fs::metadata(&file).unwrap().ino();
        let mut c = HashCache::load(&state);
        c.put("x", &f, "h1");
        c.retain(|_| true);
        c.save(&disk).unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().ino(),
            ino,
            "an unchanged cache was written again"
        );
        // Another hash for it, then the entry dropped: each written.
        c.put("x", &f, "h2");
        c.save(&disk).unwrap();
        assert!(fs::read_to_string(&file).unwrap().starts_with("h2\t"));
        c.retain(|_| false);
        c.save(&disk).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "");
    }

    /// Only entries a flush that went well covered are saved: one put
    /// after the engine's flush is flushed by the save; one a failed
    /// flush was for is left out, and so is every one put after that
    /// failure, also when a later flush goes well.
    #[test]
    fn a_cache_saves_only_entries_a_flush_covered() {
        use crate::testing::{fail_flushes, flushes};
        let d = tempfile::tempdir().unwrap();
        let (state, dest) = (d.path().join("state"), d.path().join("mirror"));
        fs::create_dir_all(&dest).unwrap();
        let file = |name: &str| {
            let f = dest.join(name);
            fs::write(&f, name).unwrap();
            f
        };
        let (x, y, z) = (file("x"), file("y"), file("z"));
        let saved =
            |rel: &str, full: &Path| HashCache::load(&state).get(rel, full).map(String::from);
        fail_flushes(&dest, 0);
        let disk = MirrorFs::open(&dest).unwrap();
        // x flushed by the engine, y by the save.
        let mut c = HashCache::load(&state);
        c.put("x", &x, "hx");
        c.flush(&disk).unwrap();
        c.put("y", &y, "hy");
        let n = flushes(&dest);
        c.save(&disk).unwrap();
        assert_eq!(flushes(&dest), n + 1);
        assert_eq!(saved("x", &x).as_deref(), Some("hx"));
        assert_eq!(saved("y", &y).as_deref(), Some("hy"));
        // Nothing learnt: no flush, and the file stays as it is.
        let file = state.join("hashes.tsv");
        let ino = fs::metadata(&file).unwrap().ino();
        let mut c = HashCache::load(&state);
        c.put("x", &x, "hx");
        c.save(&disk).unwrap();
        assert_eq!(flushes(&dest), n + 1, "a cache that learnt nothing flushed");
        assert_eq!(fs::metadata(&file).unwrap().ino(), ino);
        // The save's flush fails: z left out, the rest written (y
        // dropped), the flush's error returned.
        let mut c = HashCache::load(&state);
        c.put("z", &z, "hz");
        c.retain(|rel| rel != "y");
        fail_flushes(&dest, 1);
        assert!(c.save(&disk).is_err(), "the failed flush is not reported");
        assert_eq!(
            saved("z", &z),
            None,
            "an entry whose flush failed was saved"
        );
        assert_eq!(saved("y", &y), None, "the rest was not written");
        assert_eq!(saved("x", &x).as_deref(), Some("hx"));
        // The engine's flush fails and later ones go well: z, put before
        // the failure, and y, put after it, are trusted in the run but
        // not saved, and the save flushes nothing for them.
        let mut c = HashCache::load(&state);
        c.put("z", &z, "hz");
        fail_flushes(&dest, 1);
        assert!(c.flush(&disk).is_err());
        c.put("y", &y, "hy");
        assert_eq!(c.get("y", &y), Some("hy"), "not trusted in its run");
        c.flush(&disk).unwrap();
        c.put("y", &y, "hy");
        let n = flushes(&dest);
        c.save(&disk).unwrap();
        assert_eq!(flushes(&dest), n, "flushed for entries it cannot save");
        assert_eq!(
            saved("z", &z),
            None,
            "an entry whose flush failed was saved"
        );
        assert_eq!(
            saved("y", &y),
            None,
            "an entry put after a failed flush was saved"
        );
        assert_eq!(saved("x", &x).as_deref(), Some("hx"));
    }
}
