// SPDX-License-Identifier: AGPL-3.0-only

//! A content store: blobs named by their sha256 under
//! `<root>/<first two hex digits>/<sha256>`.
//!
//! Blobs arrive through a temporary file in `<root>/tmp` (same file
//! system), are hashed on the way in and renamed into place, so a blob
//! is either complete or absent.
//!
//! A blob stored again is taken as there when a file of its length is:
//! its bytes are not read again. One found damaged in place (a check
//! that read it through and found other bytes, or found it of another
//! length) is marked so beside it, `<sha256>.damaged`
//! ([`Store::mark_damaged`]): every check after takes it as damaged,
//! and the next write of its content replaces it and drops the mark.
//!
//! A blob's time is when it was stored, or stored again, or kept to be
//! named ([`Store::keep`]): garbage collection's grace period goes by
//! it ([`Store::time`]). A blob with other names (a versioned mirror's
//! file, linked from its received tree) keeps the tree file's time,
//! which the mirror's engines compare with the upstream's: its own is
//! a mark beside it, `<sha256>.kept`, whose time is the later one.
//!
//! A blob may have side files beside it, `<sha256>.<ext>` ([`SIDES`]):
//! what was read of it once and is kept to be read again (the files a
//! Debian package holds). They go when the blob goes, and are never
//! taken for blobs.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::{Digest, Error, Result};

/// The side files a blob may have ([`Store::put_side`]): `files`, the
/// list of the files a package holds (a .deb's data.tar, read at its
/// upload).
pub const SIDES: &[&str] = &["files"];

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

/// A blob being written; [`Store::commit`] names it by its digest.
pub struct Incoming {
    file: tempfile::NamedTempFile,
    hasher: sha2::Sha256,
    len: u64,
}

impl Incoming {
    /// Where its bytes are being written (another reader may follow it).
    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

impl Write for Incoming {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use sha2::Digest as _;
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Store { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self, d: &Digest) -> PathBuf {
        let h = d.hex();
        self.root.join(&h[..2]).join(h)
    }

    pub fn has(&self, d: &Digest) -> bool {
        self.path(d).is_file()
    }

    /// Where blob `d`'s mark of damage is, beside it.
    fn mark_path(&self, d: &Digest) -> PathBuf {
        let h = d.hex();
        self.root.join(&h[..2]).join(format!("{h}.damaged"))
    }

    /// Marks blob `d` damaged: its bytes are not of its sha256, or not
    /// of the length named. The next write of its content replaces the
    /// file, though one of its length is there, and drops the mark.
    pub fn mark_damaged(&self, d: &Digest) -> Result<()> {
        let p = self.mark_path(d);
        fs::write(&p, b"").map_err(|e| Error::io(&p, e))
    }

    /// Whether blob `d` is marked damaged ([`Store::mark_damaged`]).
    pub fn damaged(&self, d: &Digest) -> bool {
        self.mark_path(d).exists()
    }

    /// Drops blob `d`'s mark of damage, if it has one: found whole (a
    /// copy put back), or written again.
    pub fn unmark(&self, d: &Digest) -> Result<()> {
        let p = self.mark_path(d);
        match fs::remove_file(&p) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Error::io(&p, e)),
            _ => Ok(()),
        }
    }

    /// Where blob `d`'s mark of being kept is, beside it: its time is
    /// the blob's, for one with other names ([`Store::time`]).
    fn kept_path(&self, d: &Digest) -> PathBuf {
        let h = d.hex();
        self.root.join(&h[..2]).join(format!("{h}.kept"))
    }

    /// Marks blob `d` as new, so garbage collection keeps it for its
    /// grace period (a change that names it may not be committed yet):
    /// its file's time is set to now, or for one with other names (a
    /// versioned mirror's file, whose time is its tree's) its mark's.
    fn touch(&self, d: &Digest) {
        use std::os::unix::fs::MetadataExt;
        let Ok(f) = fs::File::options().append(true).open(self.path(d)) else {
            return;
        };
        match f.metadata() {
            Ok(m) if m.nlink() == 1 => {
                let _ = f.set_modified(SystemTime::now());
            }
            Ok(_) => {
                let k = self.kept_path(d);
                if let Ok(f) = fs::File::options().create(true).append(true).open(&k) {
                    let _ = f.set_modified(SystemTime::now());
                }
            }
            Err(_) => {}
        }
    }

    /// When blob `d` was last stored, stored again or kept
    /// ([`Store::keep`]), as garbage collection's grace period goes by:
    /// none where it is not there.
    pub fn time(&self, d: &Digest) -> Option<SystemTime> {
        let md = fs::metadata(self.path(d)).ok()?;
        Some(self.time_of(d, &md))
    }

    /// [`Store::time`] of blob `d`, of metadata `md`: its file's time,
    /// or for one with other names its mark's where that is later.
    fn time_of(&self, d: &Digest, md: &fs::Metadata) -> SystemTime {
        use std::os::unix::fs::MetadataExt;
        let t = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if md.nlink() <= 1 {
            return t;
        }
        match fs::metadata(self.kept_path(d)).and_then(|m| m.modified()) {
            Ok(k) => t.max(k),
            Err(_) => t,
        }
    }

    /// Whether blob `d` is there whole as far as the store tells without
    /// reading it: a file of length `len` ([`whole`]) not marked damaged.
    fn there(&self, d: &Digest, len: u64) -> bool {
        whole(&self.path(d), len) && !self.damaged(d)
    }

    /// Whether the store has `d`, not marked damaged; if so, its time is
    /// set to now ([`Store::time`]), so garbage collection's grace period
    /// covers it until it is named by a version (an old blob nothing
    /// names any more, found here and about to be named, is not collected
    /// in between), one linked from a mirror's tree too. One marked
    /// damaged is not there to whoever would copy or fetch it in: the
    /// copy replaces it and drops the mark.
    pub fn keep(&self, d: &Digest) -> bool {
        let p = self.path(d);
        if p.is_file() && !self.damaged(d) {
            self.touch(d);
            true
        } else {
            false
        }
    }

    fn tmp_dir(&self) -> Result<PathBuf> {
        let t = self.root.join("tmp");
        fs::create_dir_all(&t).map_err(|e| Error::io(&t, e))?;
        Ok(t)
    }

    /// Starts a blob; write its bytes, then [`Store::commit`] it.
    pub fn incoming(&self) -> Result<Incoming> {
        let t = self.tmp_dir()?;
        Ok(Incoming {
            file: tempfile::NamedTempFile::new_in(&t).map_err(|e| Error::io(&t, e))?,
            hasher: Default::default(),
            len: 0,
        })
    }

    /// Names a finished blob by its digest. If `expect` is given and does
    /// not match, the blob is dropped and an error returned.
    pub fn commit(&self, mut inc: Incoming, expect: Option<&Digest>) -> Result<(Digest, u64)> {
        use sha2::Digest as _;
        inc.file.flush()?;
        let d = Digest(inc.hasher.finalize().into());
        if let Some(e) = expect
            && *e != d
        {
            return Err(Error::Invalid(format!(
                "content has sha256 {d}, expected {e}"
            )));
        }
        let to = self.path(&d);
        if self.there(&d, inc.len) {
            self.touch(&d);
            return Ok((d, inc.len));
        }
        let dir = to.parent().expect("blob path has a parent");
        fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        set_mode(inc.file.path(), 0o644)?;
        // On the disk before it has its name: the database may name it
        // as soon as this returns, and a crash must not leave the name
        // without the bytes.
        inc.file
            .as_file()
            .sync_all()
            .map_err(|e| Error::io(inc.file.path(), e))?;
        inc.file.persist(&to).map_err(|e| Error::io(&to, e.error))?;
        sync_dir(dir);
        self.unmark(&d)?;
        Ok((d, inc.len))
    }

    pub fn put_bytes(&self, data: &[u8]) -> Result<(Digest, u64)> {
        let d = Digest::of(data);
        if self.there(&d, data.len() as u64) {
            self.touch(&d);
            return Ok((d, data.len() as u64));
        }
        let mut inc = self.incoming()?;
        inc.write_all(data)?;
        self.commit(inc, Some(&d))
    }

    pub fn put_reader(&self, mut r: impl Read) -> Result<(Digest, u64)> {
        let mut inc = self.incoming()?;
        io::copy(&mut r, &mut inc)?;
        self.commit(inc, None)
    }

    pub fn put_file(&self, src: &Path) -> Result<(Digest, u64)> {
        let f = fs::File::open(src).map_err(|e| Error::io(src, e))?;
        self.put_reader(f)
    }

    /// Takes in a copy of `src`, which must be blob `d` (another store's
    /// file of it): one of other bytes is refused, nothing stored.
    pub fn put_copy(&self, src: &Path, d: &Digest) -> Result<u64> {
        let mut f = fs::File::open(src).map_err(|e| Error::io(src, e))?;
        let mut inc = self.incoming()?;
        io::copy(&mut f, &mut inc).map_err(|e| Error::io(src, e))?;
        Ok(self.commit(inc, Some(d))?.1)
    }

    /// Takes in a file nothing else uses (a staged download): moved into
    /// place when the store is on the same file system, copied otherwise;
    /// `src` is gone either way.
    pub fn put_owned(&self, src: &Path) -> Result<(Digest, u64)> {
        use sha2::Digest as _;
        let mut f = fs::File::open(src).map_err(|e| Error::io(src, e))?;
        let mut h = sha2::Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut len = 0u64;
        loop {
            let n = f.read(&mut buf).map_err(|e| Error::io(src, e))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            len += n as u64;
        }
        drop(f);
        let d = Digest(h.finalize().into());
        let to = self.path(&d);
        if self.there(&d, len) {
            self.touch(&d);
            let _ = fs::remove_file(src);
            return Ok((d, len));
        }
        let dir = to.parent().expect("blob path has a parent");
        fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        set_mode(src, 0o644)?;
        // New in the store, whatever time the staged copy has (an
        // upstream's): garbage collection's grace period starts now. Set
        // before the move, so there is no moment with the old time.
        if let Ok(f) = fs::File::options().append(true).open(src) {
            let _ = f.set_modified(SystemTime::now());
        }
        // Its bytes on the disk before it has its name (see commit).
        fs::File::open(src)
            .and_then(|f| f.sync_all())
            .map_err(|e| Error::io(src, e))?;
        if fs::rename(src, &to).is_err() {
            let (d2, n) = self.put_file(src)?;
            if d2 != d {
                return Err(Error::Invalid(format!(
                    "{} changed while it was taken in",
                    src.display()
                )));
            }
            let _ = fs::remove_file(src);
            return Ok((d2, n));
        }
        sync_dir(dir);
        self.unmark(&d)?;
        Ok((d, len))
    }

    pub fn read(&self, d: &Digest) -> Result<Vec<u8>> {
        let p = self.path(d);
        fs::read(&p).map_err(|e| Error::io(&p, e))
    }

    /// Removes blob `d`, its marks (of damage, of being kept) and its
    /// side files.
    pub fn remove(&self, d: &Digest) -> Result<()> {
        let p = self.path(d);
        match fs::remove_file(&p) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Error::io(&p, e)),
            _ => {
                let sides = SIDES.iter().map(|ext| self.side_path(d, ext));
                for s in sides.chain([self.kept_path(d)]) {
                    if let Err(e) = fs::remove_file(&s)
                        && e.kind() != io::ErrorKind::NotFound
                    {
                        return Err(Error::io(&s, e));
                    }
                }
                self.unmark(d)
            }
        }
    }

    /// Where blob `d`'s side file `ext` ([`SIDES`]) is, beside it.
    pub fn side_path(&self, d: &Digest, ext: &str) -> PathBuf {
        let h = d.hex();
        self.root.join(&h[..2]).join(format!("{h}.{ext}"))
    }

    /// Writes blob `d`'s side file `ext` ([`SIDES`]), whole or not at
    /// all.
    pub fn put_side(&self, d: &Digest, ext: &str, data: &[u8]) -> Result<()> {
        debug_assert!(SIDES.contains(&ext), "{ext} is not a side file");
        let to = self.side_path(d, ext);
        let dir = to.parent().expect("blob path has a parent");
        fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        let t = self.tmp_dir()?;
        let mut f = tempfile::NamedTempFile::new_in(&t).map_err(|e| Error::io(&t, e))?;
        f.write_all(data).map_err(|e| Error::io(f.path(), e))?;
        set_mode(f.path(), 0o644)?;
        f.persist(&to).map_err(|e| Error::io(&to, e.error))?;
        Ok(())
    }

    /// Blob `d`'s side file `ext`, if it has one.
    pub fn read_side(&self, d: &Digest, ext: &str) -> Result<Option<Vec<u8>>> {
        let p = self.side_path(d, ext);
        match fs::read(&p) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io(&p, e)),
        }
    }

    /// Every blob in the store with its time ([`Store::time`]; marks and
    /// side files are none).
    pub fn list(&self) -> Result<Vec<(Digest, SystemTime)>> {
        let mut out = Vec::new();
        let rd = match fs::read_dir(&self.root) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(Error::io(&self.root, e)),
        };
        for sub in rd.flatten() {
            let name = sub.file_name();
            let n = name.to_string_lossy();
            if n.len() != 2 || !sub.path().is_dir() {
                continue;
            }
            for f in fs::read_dir(sub.path())
                .map_err(|e| Error::io(&sub.path(), e))?
                .flatten()
            {
                let Ok(d) = f.file_name().to_string_lossy().parse::<Digest>() else {
                    continue;
                };
                let t = match f.metadata() {
                    Ok(md) => self.time_of(&d, &md),
                    Err(_) => SystemTime::UNIX_EPOCH,
                };
                out.push((d, t));
            }
        }
        Ok(out)
    }
}

/// Whether the blob at `p` is there whole: a file of its length (one
/// cut short by a crash is not, and is written again).
fn whole(p: &Path, len: u64) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() == len)
}

/// Makes a name given in `dir` survive a crash. Best effort: some file
/// systems cannot sync a directory, and the bytes are synced already.
fn sync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).map_err(|e| Error::io(p, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let (d, n) = s.put_bytes(b"hello").unwrap();
        assert_eq!(n, 5);
        assert_eq!(s.read(&d).unwrap(), b"hello");
        let (d2, _) = s.put_reader(&b"hello"[..]).unwrap();
        assert_eq!(d, d2);
        assert_eq!(s.list().unwrap().len(), 1);
        s.remove(&d).unwrap();
        assert!(!s.has(&d));
    }

    /// A side file is beside its blob, never listed as one, and goes
    /// with it.
    #[test]
    fn side_files_go_with_their_blob() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let (d, _) = s.put_bytes(b"a package").unwrap();
        assert_eq!(s.read_side(&d, "files").unwrap(), None);
        s.put_side(&d, "files", b"usr/bin/hello\n").unwrap();
        assert_eq!(
            s.read_side(&d, "files").unwrap().as_deref(),
            Some(&b"usr/bin/hello\n"[..])
        );
        assert_eq!(s.list().unwrap().len(), 1);
        s.remove(&d).unwrap();
        assert!(!s.side_path(&d, "files").exists());
    }

    #[test]
    fn owned_files_are_moved_in() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path().join("store"));
        let src = dir.path().join("staged");
        fs::write(&src, b"moved").unwrap();
        let (d, n) = s.put_owned(&src).unwrap();
        assert_eq!((d, n), (Digest::of(b"moved"), 5));
        assert!(!src.exists());
        assert_eq!(s.read(&d).unwrap(), b"moved");
        // Already there: the staged copy just goes.
        fs::write(&src, b"moved").unwrap();
        assert_eq!(s.put_owned(&src).unwrap().0, d);
        assert!(!src.exists());
    }

    #[test]
    fn owned_files_are_new_in_the_store() {
        // A staged download keeps its upstream's time; in the store it
        // is new, or garbage collection's grace period would not cover
        // it until a version names it.
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path().join("store"));
        let src = dir.path().join("staged");
        fs::write(&src, b"old").unwrap();
        let old = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs::File::options()
            .append(true)
            .open(&src)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let (d, _) = s.put_owned(&src).unwrap();
        let t = fs::metadata(s.path(&d)).unwrap().modified().unwrap();
        assert!(t > SystemTime::now() - std::time::Duration::from_secs(60));
    }

    /// A blob linked from a versioned mirror's tree is the tree's file:
    /// stored again or kept, its time (the upstream's, which the
    /// mirror's rsync compares) stays, and its mark's is the blob's for
    /// garbage collection's grace period; the mark goes with the blob.
    #[test]
    fn a_versioned_mirror_linked_blob_keeps_its_time_and_gets_a_grace() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path().join("store"));
        let tree = dir.path().join("tree-file");
        fs::write(&tree, b"mirrored").unwrap();
        let old = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs::File::options()
            .append(true)
            .open(&tree)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let d = Digest::of(b"mirrored");
        fs::create_dir_all(s.path(&d).parent().unwrap()).unwrap();
        fs::hard_link(&tree, s.path(&d)).unwrap();
        let recent = |t: SystemTime| t > SystemTime::now() - std::time::Duration::from_secs(60);
        assert_eq!(s.time(&d), Some(old));
        assert_eq!(s.list().unwrap(), [(d, old)]);
        assert!(s.keep(&d));
        assert_eq!(fs::metadata(&tree).unwrap().modified().unwrap(), old);
        assert!(recent(s.time(&d).unwrap()));
        assert!(recent(s.list().unwrap()[0].1));
        assert_eq!(s.put_bytes(b"mirrored").unwrap().0, d);
        assert_eq!(fs::metadata(&tree).unwrap().modified().unwrap(), old);
        // Alone in the store again (the tree's file replaced), it is
        // touched as any.
        fs::remove_file(&tree).unwrap();
        assert!(s.keep(&d));
        let t = fs::metadata(s.path(&d)).unwrap().modified().unwrap();
        assert!(recent(t));
        assert_eq!(s.time(&d), Some(t));
        s.remove(&d).unwrap();
        assert_eq!(s.time(&d), None);
        assert!(
            fs::read_dir(s.path(&d).parent().unwrap())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_damaged_blob_is_replaced_when_stored_again() {
        // A blob cut short (a crash before its bytes reached the disk) is
        // not taken for the one stored again: each way in writes it anew.
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path().join("store"));
        let (d, _) = s.put_bytes(b"whole").unwrap();
        let cut = |s: &Store| fs::write(s.path(&d), b"").unwrap();
        cut(&s);
        s.put_bytes(b"whole").unwrap();
        assert_eq!(s.read(&d).unwrap(), b"whole");
        cut(&s);
        s.put_reader(&b"whole"[..]).unwrap();
        assert_eq!(s.read(&d).unwrap(), b"whole");
        cut(&s);
        let src = dir.path().join("staged");
        fs::write(&src, b"whole").unwrap();
        s.put_owned(&src).unwrap();
        assert_eq!(s.read(&d).unwrap(), b"whole");
        assert!(!src.exists());
    }

    #[test]
    fn a_blob_marked_damaged_is_replaced_when_stored_again() {
        // Changed in place, its length kept: a file of its length is
        // taken as there, until a check marks it damaged; then each way
        // in writes it anew, and drops the mark.
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path().join("store"));
        let (d, _) = s.put_bytes(b"whole").unwrap();
        let damage = |s: &Store| fs::write(s.path(&d), b"WHOLE").unwrap();
        damage(&s);
        s.put_bytes(b"whole").unwrap();
        assert_eq!(s.read(&d).unwrap(), b"WHOLE", "not read again");
        let src = dir.path().join("staged");
        type Put = Box<dyn Fn(&Store)>;
        let staged = src.clone();
        let ways: [(&str, Put); 3] = [
            (
                "bytes",
                Box::new(|s| assert_eq!(s.put_bytes(b"whole").unwrap().1, 5)),
            ),
            (
                "reader",
                Box::new(|s| assert_eq!(s.put_reader(&b"whole"[..]).unwrap().1, 5)),
            ),
            (
                "owned",
                Box::new(move |s| {
                    fs::write(&staged, b"whole").unwrap();
                    s.put_owned(&staged).unwrap();
                }),
            ),
        ];
        for (way, put) in ways {
            damage(&s);
            s.mark_damaged(&d).unwrap();
            assert!(s.damaged(&d), "{way}");
            put(&s);
            assert_eq!(s.read(&d).unwrap(), b"whole", "{way}");
            assert!(!s.damaged(&d), "{way}");
        }
        assert!(!src.exists());
        // The mark is no blob, and goes with its blob.
        s.mark_damaged(&d).unwrap();
        assert_eq!(s.list().unwrap().len(), 1);
        s.remove(&d).unwrap();
        assert!(!s.damaged(&d));
        assert!(
            fs::read_dir(s.path(&d).parent().unwrap())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_blob_marked_damaged_is_not_kept_and_a_copy_replaces_it() {
        // keep() takes a blob marked damaged as not there, so the caller
        // copies a good one in; put_copy() takes only the bytes of the
        // digest it is given.
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (
            Store::new(dir.path().join("a")),
            Store::new(dir.path().join("b")),
        );
        let (d, _) = a.put_bytes(b"hello 1.0.0").unwrap();
        b.put_bytes(b"hello 1.0.0").unwrap();
        assert!(b.keep(&d));
        fs::write(b.path(&d), b"HELLO 1.0.0").unwrap();
        b.mark_damaged(&d).unwrap();
        assert!(!b.keep(&d));
        assert_eq!(b.put_copy(&a.path(&d), &d).unwrap(), 11);
        assert_eq!(b.read(&d).unwrap(), b"hello 1.0.0");
        assert!(!b.damaged(&d) && b.keep(&d));
        let other = dir.path().join("other");
        fs::write(&other, b"acme 1.0.0").unwrap();
        assert!(b.put_copy(&other, &d).is_err());
        assert_eq!(b.list().unwrap().len(), 1);
    }

    #[test]
    fn wrong_digest_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let mut inc = s.incoming().unwrap();
        inc.write_all(b"x").unwrap();
        assert!(s.commit(inc, Some(&Digest::of(b"y"))).is_err());
        assert!(s.list().unwrap().is_empty());
    }
}
