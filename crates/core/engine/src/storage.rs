// SPDX-License-Identifier: AGPL-3.0-only

//! A storage's mark: the file [`MARK`] in its directory, naming it and
//! holding its id (`storages.id`, kept when its path changes). A
//! directory without this storage's mark (an empty mount point, another
//! server's storage, a disk mounted at another path) is not used: the
//! server finds the storage offline as it starts
//! ([`Engine::check_storages`]), and nothing is written there, no
//! version and no collected blob, until it is mounted again or adopted
//! ([`Engine::adopt_storage`]).
//!
//! The mark is written where nothing else is: by [`Engine::set_storage`]
//! into a directory that is not there or empty (a new data directory's
//! `main` among them; for a storage that holds repositories only when
//! told to start it empty), and by an adoption or a restore whatever is
//! there.

use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::OptionalExtension;
use serde::Serialize;

use crate::{Engine, Error, RepoInfo, Result};

/// The mark's file name.
pub const MARK: &str = ".pkgpod-storage";

/// A storage as the server has it.
#[derive(Debug, Clone, Serialize)]
pub struct Storage {
    pub name: String,
    pub path: PathBuf,
    pub id: String,
    /// Why it is offline, when the server found it so.
    pub offline: Option<String>,
    /// The percent of its filesystem used, as the server last read it
    /// ([`Engine::set_disks`]); None when not read (offline, its
    /// directory not readable, or not yet).
    pub used: Option<u8>,
    /// The bytes free there to the server.
    pub free: Option<u64>,
    /// How full that is, by the server's thresholds.
    pub state: Option<DiskState>,
}

/// How full a filesystem is, by the server's thresholds: under both,
/// at or past the one it warns from, at or past the one it takes no
/// new bytes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskState {
    Ok,
    Warn,
    Refuse,
}

/// What the server last read of a storage's filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disk {
    /// Percent used: 1 - f_bavail/f_blocks, rounded down.
    pub used: u8,
    /// Bytes free to the server (f_bavail).
    pub free: u64,
    pub state: DiskState,
}

fn io_at(p: &Path, e: std::io::Error) -> Error {
    Error::Base(pkgpod_base::Error::io(p, e))
}

/// The id in the mark in `dir`, if there is one.
fn read_mark(dir: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(dir.join(MARK)) {
        Ok(t) => Ok(Some(
            t.lines()
                .find_map(|l| l.strip_prefix("id "))
                .unwrap_or("")
                .trim()
                .to_string(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Writes the mark of storage `name` of id `id` into `dir` (made),
/// whole or not at all.
fn write_mark(dir: &Path, name: &str, id: &str) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| io_at(dir, e))?;
    let tmp = dir.join(format!("{MARK}.tmp"));
    let text = format!(
        "pkgpod storage: the directory of storage {name}; leave this file here\nname {name}\nid {id}\n"
    );
    let mut f = std::fs::File::create(&tmp).map_err(|e| io_at(&tmp, e))?;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| io_at(&tmp, e))?;
    let path = dir.join(MARK);
    std::fs::rename(&tmp, &path).map_err(|e| io_at(&path, e))
}

/// Whether `dir` is not there or holds nothing.
fn empty(dir: &Path) -> std::io::Result<bool> {
    match std::fs::read_dir(dir) {
        Ok(mut rd) => Ok(rd.next().is_none()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

/// Why the storage of id `id` in `dir` is not to be used, if it is not
/// (in words that name no path). Only reads: what the server would
/// find of it, were it started now.
pub fn problem(dir: &Path, id: &str) -> Option<String> {
    match read_mark(dir) {
        Ok(Some(m)) if m == id => None,
        Ok(Some(_)) => Some("its directory holds another storage's mark".into()),
        Ok(None) => Some(match empty(dir) {
            Ok(true) if !dir.exists() => "its directory is not there".into(),
            Ok(true) => "its directory is empty, without its mark (not mounted?)".into(),
            Ok(false) => "its directory holds files and no mark".into(),
            Err(e) => format!("its directory cannot be read ({})", e.kind()),
        }),
        Err(e) => Some(format!("its mark cannot be read ({})", e.kind())),
    }
}

impl Engine {
    /// Every storage: name, directory, id, by name.
    fn storage_rows(&self) -> Result<Vec<(String, PathBuf, String)>> {
        self.db().read(|c| {
            let mut st = c.prepare("SELECT name, path, id FROM storages ORDER BY name")?;
            let v = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        PathBuf::from(r.get::<_, String>(1)?),
                        r.get::<_, String>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(v)
        })
    }

    /// Storage `name`'s directory and id.
    fn storage_row(&self, name: &str) -> Result<(PathBuf, String)> {
        self.db()
            .read(|c| {
                c.query_row(
                    "SELECT path, id FROM storages WHERE name = ?1",
                    [name],
                    |r| Ok((PathBuf::from(r.get::<_, String>(0)?), r.get(1)?)),
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no storage {name}")))
    }

    /// Every storage, with whether it is offline and what the server
    /// last read of its filesystem.
    pub fn storage_list(&self) -> Result<Vec<Storage>> {
        let off = self.offline.read().unwrap_or_else(|e| e.into_inner());
        let disks = self.disks.read().unwrap_or_else(|e| e.into_inner());
        Ok(self
            .storage_rows()?
            .into_iter()
            .map(|(name, path, id)| {
                let d = disks.get(&name);
                Storage {
                    offline: off.get(&name).cloned(),
                    used: d.map(|d| d.used),
                    free: d.map(|d| d.free),
                    state: d.map(|d| d.state),
                    name,
                    path,
                    id,
                }
            })
            .collect())
    }

    /// What the server read of each storage's filesystem, by storage
    /// name, in place of what it read before: a storage not named was
    /// not read. Not a change of the repositories: nothing cached of
    /// them is dropped.
    pub fn set_disks(&self, disks: std::collections::BTreeMap<String, Disk>) {
        *self.disks.write().unwrap_or_else(|e| e.into_inner()) = disks;
    }

    /// What the server last read of storage `name`'s filesystem.
    pub fn disk(&self, name: &str) -> Option<Disk> {
        self.disks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .copied()
    }

    /// Looks at every storage's mark, as the server starts: a storage
    /// whose directory does not hold its mark is offline from now on,
    /// the others online. Returns those offline.
    pub fn check_storages(&self) -> Result<Vec<Storage>> {
        let mut off = std::collections::BTreeMap::new();
        let mut list = Vec::new();
        for (name, path, id) in self.storage_rows()? {
            if let Some(why) = problem(&path, &id) {
                off.insert(name.clone(), why.clone());
                list.push(Storage {
                    name,
                    path,
                    id,
                    offline: Some(why),
                    used: None,
                    free: None,
                    state: None,
                });
            }
        }
        *self.offline.write().unwrap_or_else(|e| e.into_inner()) = off;
        Ok(list)
    }

    /// Looks at storage `name`'s mark again (it was set or adopted):
    /// offline or not as [`Engine::check_storages`] finds it. Returns
    /// why it is offline, if it is.
    pub fn recheck_storage(&self, name: &str) -> Result<Option<String>> {
        let (path, id) = self.storage_row(name)?;
        let why = problem(&path, &id);
        {
            let mut off = self.offline.write().unwrap_or_else(|e| e.into_inner());
            match &why {
                Some(w) => off.insert(name.to_string(), w.clone()),
                None => off.remove(name),
            };
        }
        self.bump();
        Ok(why)
    }

    /// Whether any storage is offline.
    pub fn any_offline(&self) -> bool {
        !self
            .offline
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Why storage `name` is offline, if it is.
    pub fn offline(&self, name: &str) -> Option<String> {
        self.offline
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    /// Refused when storage `name` is offline: nothing is written there.
    pub fn storage_writable(&self, name: &str) -> Result<()> {
        match self.offline(name) {
            Some(why) => Err(Error::Offline(format!("storage {name} is offline: {why}"))),
            None => Ok(()),
        }
    }

    /// [`Engine::storage_writable`] of repository `r`'s storage.
    pub fn writable(&self, r: &RepoInfo) -> Result<()> {
        self.storage_writable(&r.storage)
    }

    /// [`Engine::storage_writable`] of the storage of the repository of
    /// id `repo` (none offline: no query).
    pub(crate) fn writable_id(&self, repo: i64) -> Result<()> {
        if !self.any_offline() {
            return Ok(());
        }
        let storage: Option<String> = self.db().read(|c| {
            c.query_row("SELECT storage FROM repos WHERE id = ?1", [repo], |r| {
                r.get(0)
            })
            .optional()
        })?;
        match storage {
            Some(s) => self.storage_writable(&s),
            None => Ok(()),
        }
    }

    /// Refused when `dir` holds files and not storage `name`'s mark (none
    /// for a storage not made yet): another server's storage, a disk
    /// mounted at the wrong path, files of something else. A directory
    /// not there, empty, or holding the storage's mark (its files moved
    /// there with it) is taken.
    pub fn check_storage_dir(&self, name: &str, dir: &Path) -> Result<()> {
        if empty(dir).map_err(|e| io_at(dir, e))? {
            return Ok(());
        }
        let id = self.storage_row(name).ok().map(|(_, id)| id);
        let mark = read_mark(dir).map_err(|e| io_at(dir, e))?;
        if mark.is_some() && mark == id {
            return Ok(());
        }
        Err(Error::Conflict(format!(
            "{}: holds files and no mark of storage {name} ({MARK}): give an empty directory, \
             or move the storage's files there with its mark",
            dir.display()
        )))
    }

    /// Refused when storage `name` holds repositories and `dir` is not
    /// there or empty, unless `empty` says to start it so: that is a
    /// disk not mounted, whose mark would bring the storage online
    /// without its files (writes going to the disk under it, versions
    /// naming blobs it does not have). A directory that cannot be read
    /// is left to the checks after.
    pub fn check_not_emptied(&self, name: &str, dir: &Path, empty: bool) -> Result<()> {
        if empty || !self::empty(dir).unwrap_or(false) {
            return Ok(());
        }
        let repos: i64 = self.db().read(|c| {
            c.query_row(
                "SELECT count(*) FROM repos WHERE storage = ?1",
                [name],
                |r| r.get(0),
            )
        })?;
        if repos == 0 {
            return Ok(());
        }
        Err(Error::Conflict(format!(
            "storage {name} holds {repos} repositories and {} is not there or empty \
             (its disk not mounted?): mount it, or move the storage's files there with its \
             mark; to start the storage empty, without its files, set it with empty \
             (pkgpod storage set --empty)",
            dir.display()
        )))
    }

    /// Writes storage `name`'s mark into `dir` if the directory is not
    /// there or empty (made then); leaves any other alone.
    pub(crate) fn mark_if_empty(&self, name: &str, dir: &Path) -> Result<()> {
        if !empty(dir).map_err(|e| io_at(dir, e))? {
            return Ok(());
        }
        let (_, id) = self.storage_row(name)?;
        write_mark(dir, name, &id)
    }

    /// Takes the files in storage `name`'s directory for its own: writes
    /// its mark there, in place of none or of another storage's (whose
    /// id is returned), and brings it online. The directory must hold
    /// files: one not there or empty is a disk not mounted, mounted
    /// first (a storage started empty again is set with `empty`, not
    /// adopted).
    pub fn adopt_storage(&self, name: &str) -> Result<Option<String>> {
        let (path, id) = self.storage_row(name)?;
        let was = read_mark(&path).map_err(|e| io_at(&path, e))?;
        if was.as_deref() != Some(id.as_str()) {
            if empty(&path).map_err(|e| io_at(&path, e))? {
                return Err(Error::Invalid(format!(
                    "storage {name}: its directory is not there or empty: mount its disk"
                )));
            }
            write_mark(&path, name, &id)?;
        }
        self.recheck_storage(name)?;
        Ok(was.filter(|w| *w != id))
    }

    /// What to do of a storage offline for `why` ([`problem`]'s words).
    pub fn storage_remedy(name: &str, why: &str) -> String {
        if why.contains("not there") || why.contains("empty") {
            "mount its disk and start the server again".into()
        } else {
            format!(
                "if the files are this storage's, adopt them (pkgpod storage adopt {name}); \
                 else set it where its files are"
            )
        }
    }

    /// Writes every storage's mark, from its id (a restore, whose copies
    /// of the storages hold none), making the directories.
    pub fn mark_storages(&self) -> Result<()> {
        for (name, path, id) in self.storage_rows()? {
            write_mark(&path, &name, &id)?;
        }
        Ok(())
    }
}
