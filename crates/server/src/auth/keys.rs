// SPDX-License-Identifier: AGPL-3.0-only

//! Signing keys, server-wide settings and the server's own markers.
//!
//! An OpenPGP key is kept by pkgpod itself (rpgp, no gpg): its secret
//! key, armored, in `<data_dir>/keys/<name>.asc` (mode 0600), and the
//! passphrase it was imported with, if any, in `<name>.pass`. Keys are
//! generated (Ed25519) or imported (as `gpg --export-secret-keys
//! --armor` writes them). One key is the default; a repository may name
//! another in its `key` setting. The server's RSA key (apk) is
//! [`crate::auth::rsa_key`].
//!
//! A key is rotated to another for some days ([`Keys::rotate`], kept as
//! the server setting `key_rotations`): meanwhile what it signs for
//! deb repositories (InRelease, Release.gpg) is signed by both, and
//! `key.asc` holds both ([`pkgpod_engine::Signer::clearsign_all`]);
//! formats that take one signature stay signed by the old key. When the
//! days are over the next key signs alone, in the old one's place: the
//! republish check makes it the default where the old one was, and the
//! key of each repository that named the old one
//! ([`crate::jobs::republish`]).

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pkgpod_base::db::Db;
use pkgpod_deb::sign::{PgpKey, Signer as _};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::ops::settings::{DEFAULT_KEY, KEY_ROTATIONS};
use crate::{Error, Result};

#[derive(Debug, Clone, Serialize)]
pub struct Key {
    pub name: String,
    pub fingerprint: String,
    pub uid: String,
    pub default: bool,
    /// Its secret key file is not there (to be imported again).
    pub missing: bool,
    /// Its rotation to another key, while one runs.
    pub rotation: Option<Rotation>,
}

/// A rotation of signing key `from` to `to`: until `ends` both sign
/// what `from` signs for deb repositories, after it `to` alone.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Rotation {
    #[serde(skip)]
    pub from: String,
    pub to: String,
    /// When it ends (Unix seconds).
    pub ends: i64,
}

impl Rotation {
    /// An item of the setting: `<key>:<next key>:<end>`.
    fn parse(item: &str) -> Result<Rotation> {
        let bad = || {
            Error::Invalid(format!(
                "key rotation {item:?}: <key>:<next key>:<end, unix seconds>"
            ))
        };
        let mut p = item.trim().split(':');
        let (Some(from), Some(to), Some(ends), None) = (p.next(), p.next(), p.next(), p.next())
        else {
            return Err(bad());
        };
        for n in [from, to] {
            pkgpod_engine::check_name("key", n).map_err(|e| Error::Invalid(e.to_string()))?;
        }
        let ends: i64 = ends.parse().ok().filter(|e| *e > 0).ok_or_else(bad)?;
        if from == to {
            return Err(bad());
        }
        Ok(Rotation {
            from: from.into(),
            to: to.into(),
            ends,
        })
    }

    fn item(&self) -> String {
        format!("{}:{}:{}", self.from, self.to, self.ends)
    }

    /// Whether it names key `name`, as the old key or the next.
    fn names(&self, name: &str) -> bool {
        self.from == name || self.to == name
    }
}

/// Whether a rotation that ends at `ends` is over at `now`.
pub(crate) fn ended(ends: i64, now: i64) -> bool {
    now >= ends
}

/// The setting's items read: rotations, each key in one at most.
fn rotations_of(items: &[&str]) -> Result<Vec<Rotation>> {
    let mut out: Vec<Rotation> = Vec::new();
    for i in items.iter().map(|i| i.trim()).filter(|i| !i.is_empty()) {
        let r = Rotation::parse(i)?;
        if let Some(o) = out.iter().find(|o| o.names(&r.from) || o.names(&r.to)) {
            return Err(Error::Invalid(format!(
                "key rotations {} and {}: a key is in one at most",
                o.item(),
                r.item()
            )));
        }
        out.push(r);
    }
    Ok(out)
}

/// The check of the setting `key_rotations` ([`KEY_ROTATIONS`]).
pub(crate) fn check_rotations(items: &[&str]) -> Result<Option<String>> {
    let list = rotations_of(items)?;
    Ok((!list.is_empty()).then(|| {
        list.iter()
            .map(Rotation::item)
            .collect::<Vec<_>>()
            .join(", ")
    }))
}

/// The most days a rotation runs.
pub const ROTATION_DAYS: i64 = 365;

pub struct Keys {
    db: Arc<Db>,
    /// Where the secret keys are.
    dir: PathBuf,
    /// Where the server's RSA key is (made on first use).
    rsa_dir: PathBuf,
    rsa: Mutex<Option<Arc<crate::auth::rsa_key::RsaKey>>>,
    /// The server's usign key (beside the RSA key, made on first use).
    usign: Mutex<Option<Arc<crate::auth::usign_key::UsignKey>>>,
    /// Keys read, by name, with the fingerprint they were read for.
    loaded: Mutex<HashMap<String, Arc<PgpKey>>>,
}

pub fn get_setting(db: &Db, name: &str) -> Result<Option<String>> {
    Ok(db.read(|c| {
        c.query_row("SELECT value FROM settings WHERE name = ?1", [name], |r| {
            r.get(0)
        })
        .optional()
    })?)
}

pub fn set_setting(db: &Db, name: &str, value: Option<&str>) -> Result<()> {
    db.write(|tx| set_setting_in(tx, name, value))?;
    Ok(())
}

/// [`set_setting`] in a transaction of the caller's.
pub fn set_setting_in(
    tx: &rusqlite::Transaction,
    name: &str,
    value: Option<&str>,
) -> rusqlite::Result<usize> {
    match value {
        Some(v) => tx.execute(
            "INSERT INTO settings (name, value) VALUES (?1, ?2) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![name, v],
        ),
        None => tx.execute("DELETE FROM settings WHERE name = ?1", [name]),
    }
}

/// A marker of the server's own (table `state`): what it has done once,
/// how far it has read. Not a setting: no admin sets one, and no dump
/// carries one.
pub fn get_state(db: &Db, name: &str) -> Result<Option<String>> {
    Ok(db.read(|c| {
        c.query_row("SELECT value FROM state WHERE name = ?1", [name], |r| {
            r.get(0)
        })
        .optional()
    })?)
}

/// Sets a marker of the server's own ([`get_state`]); `None` removes it.
pub fn set_state(db: &Db, name: &str, value: Option<&str>) -> Result<()> {
    db.write(|tx| set_state_in(tx, name, value))?;
    Ok(())
}

/// [`set_state`] in a transaction of the caller's.
pub fn set_state_in(
    tx: &rusqlite::Transaction,
    name: &str,
    value: Option<&str>,
) -> rusqlite::Result<usize> {
    match value {
        Some(v) => tx.execute(
            "INSERT INTO state (name, value) VALUES (?1, ?2) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![name, v],
        ),
        None => tx.execute("DELETE FROM state WHERE name = ?1", [name]),
    }
}

fn io(p: &Path, e: std::io::Error) -> Error {
    Error::Invalid(format!("{}: {e}", p.display()))
}

/// Writes `data` to `path` with mode 0600, whole or not at all.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io(&tmp, e))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| io(path, e))
}

impl Keys {
    /// `dir`: where the OpenPGP keys are; `rsa_dir`: where the RSA key is.
    pub fn new(db: Arc<Db>, dir: &Path, rsa_dir: &Path) -> Keys {
        Keys {
            db,
            dir: dir.to_path_buf(),
            rsa_dir: rsa_dir.to_path_buf(),
            rsa: Mutex::new(None),
            usign: Mutex::new(None),
            loaded: Mutex::new(HashMap::new()),
        }
    }

    /// The server's RSA key, made on first use.
    pub fn rsa_key(&self) -> Result<Arc<crate::auth::rsa_key::RsaKey>> {
        let mut k = self.rsa.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = &*k {
            return Ok(k.clone());
        }
        let made = Arc::new(crate::auth::rsa_key::RsaKey::load_or_make(&self.rsa_dir)?);
        *k = Some(made.clone());
        Ok(made)
    }

    /// The server's secret for signed URLs (32 bytes beside its other
    /// keys, made on first use; backed up with them). Made whole beside
    /// it and linked in only where there is none yet: two that make one
    /// at once (two requests, or the server and a command on the same
    /// data) both use the one that landed.
    pub fn url_secret(&self) -> Result<Vec<u8>> {
        let path = self.rsa_dir.join("server.secret");
        let read = || match std::fs::read(&path) {
            Ok(s) if s.len() == 32 => Ok(Some(s)),
            Ok(_) => Err(Error::Invalid(format!("{}: not 32 bytes", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&path, e)),
        };
        if let Some(s) = read()? {
            return Ok(s);
        }
        std::fs::create_dir_all(&self.rsa_dir).map_err(|e| io(&self.rsa_dir, e))?;
        // A NamedTempFile is made with mode 0600.
        let mut tmp = tempfile::Builder::new()
            .prefix(".server.secret")
            .tempfile_in(&self.rsa_dir)
            .map_err(|e| io(&self.rsa_dir, e))?;
        let s: [u8; 32] = rand::random();
        tmp.write_all(&s)
            .and_then(|()| tmp.as_file().sync_all())
            .map_err(|e| io(tmp.path(), e))?;
        match tmp.persist_noclobber(&path) {
            Ok(_) => Ok(s.to_vec()),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                read()?.ok_or_else(|| io(&path, e.error))
            }
            Err(e) => Err(io(&path, e.error)),
        }
    }

    /// The server's usign key, made on first use.
    pub fn usign_key(&self) -> Result<Arc<crate::auth::usign_key::UsignKey>> {
        let mut k = self.usign.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = &*k {
            return Ok(k.clone());
        }
        let made = Arc::new(crate::auth::usign_key::UsignKey::load_or_make(
            &self.rsa_dir,
        )?);
        *k = Some(made.clone());
        Ok(made)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.asc"))
    }

    fn pass_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.pass"))
    }

    pub fn list(&self) -> Result<Vec<Key>> {
        let def = get_setting(&self.db, DEFAULT_KEY.name)?;
        let rotations = self.rotations()?;
        let rows: Vec<(String, String, String)> = self.db.read(|c| {
            let mut st = c.prepare("SELECT name, fingerprint, uid FROM keys ORDER BY name")?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        Ok(rows
            .into_iter()
            .map(|(name, fingerprint, uid)| Key {
                default: def.as_deref() == Some(name.as_str()),
                missing: !self.file(&name).is_file(),
                rotation: rotations.iter().find(|r| r.from == name).cloned(),
                name,
                fingerprint,
                uid,
            })
            .collect())
    }

    /// The rotations running (or over, not yet ended by the republish
    /// check). A stored value this build does not read is none.
    pub fn rotations(&self) -> Result<Vec<Rotation>> {
        let v = get_setting(&self.db, KEY_ROTATIONS.name)?.unwrap_or_default();
        Ok(rotations_of(&v.split(',').collect::<Vec<_>>()).unwrap_or_default())
    }

    /// Changes the rotations in one transaction: `f` gets them as
    /// stored and changes them, or refuses (nothing is written then).
    fn change_rotations<T>(&self, f: impl FnOnce(&mut Vec<Rotation>) -> Result<T>) -> Result<T> {
        self.db.write(|tx| {
            let v: Option<String> = tx
                .query_row(
                    "SELECT value FROM settings WHERE name = ?1",
                    [KEY_ROTATIONS.name],
                    |r| r.get(0),
                )
                .optional()?;
            let v = v.unwrap_or_default();
            let mut list = rotations_of(&v.split(',').collect::<Vec<_>>()).unwrap_or_default();
            let out = f(&mut list)?;
            let items: Vec<String> = list.iter().map(Rotation::item).collect();
            let joined = items.join(", ");
            let joined = Some(joined.as_str()).filter(|j| !j.is_empty());
            set_setting_in(tx, KEY_ROTATIONS.name, joined)?;
            Ok(out)
        })
    }

    /// Starts rotating key `name` to key `to`: for `days` both sign what
    /// `name` signs for deb repositories (and `key.asc` has both), then
    /// `to` alone in `name`'s place. Neither may be in a rotation.
    pub fn rotate(&self, name: &str, to: &str, days: i64) -> Result<Rotation> {
        if !(1..=ROTATION_DAYS).contains(&days) {
            return Err(Error::Invalid(format!(
                "days: 1 to {ROTATION_DAYS}, the days both keys sign"
            )));
        }
        if name == to {
            return Err(Error::Invalid(format!("key {name} rotates to another key")));
        }
        for n in [name, to] {
            if self.get(n)?.missing {
                return Err(Error::Invalid(format!(
                    "key {n} has no secret key file: import it first"
                )));
            }
        }
        let r = Rotation {
            from: name.into(),
            to: to.into(),
            ends: pkgpod_base::now() + days * 86400,
        };
        let made = r.clone();
        self.change_rotations(move |list| {
            if let Some(o) = list.iter().find(|o| o.names(name) || o.names(to)) {
                return Err(Error::Conflict(format!(
                    "key {} rotates to {} until {}: one rotation of a key at a time (pkgpod key rotate {} --cancel takes it back)",
                    o.from, o.to, o.ends, o.from
                )));
            }
            list.push(made);
            Ok(())
        })?;
        Ok(r)
    }

    /// Takes back the rotation of key `name`: it signs alone again.
    pub fn cancel_rotation(&self, name: &str) -> Result<Rotation> {
        self.change_rotations(|list| {
            let at = list
                .iter()
                .position(|r| r.from == name)
                .ok_or_else(|| Error::NotFound(format!("key {name} is not being rotated")))?;
            Ok(list.remove(at))
        })
    }

    /// Ends the rotation of key `name`, once the next key has its place.
    pub(crate) fn end_rotation(&self, name: &str) -> Result<()> {
        self.change_rotations(|list| {
            list.retain(|r| r.from != name);
            Ok(())
        })
    }

    pub fn get(&self, name: &str) -> Result<Key> {
        self.list()?
            .into_iter()
            .find(|k| k.name == name)
            .ok_or_else(|| Error::NotFound(format!("no key {name}")))
    }

    /// Keeps `key` as `name`. One of that name is replaced only when
    /// asked to, or when its secret key file is gone (to be imported
    /// again). The first key becomes the default.
    fn keep(
        &self,
        name: &str,
        key: &PgpKey,
        passphrase: Option<&str>,
        replace: bool,
    ) -> Result<Key> {
        pkgpod_engine::check_name("key", name).map_err(|e| Error::Invalid(e.to_string()))?;
        if !replace
            && let Ok(k) = self.get(name)
            && !k.missing
        {
            return Err(Error::Conflict(format!(
                "key {name} exists ({}): pick another name, or pass --replace (what it signs \
                 is signed by the new key from the next publish on)",
                k.fingerprint
            )));
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| io(&self.dir, e))?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        let armored = key
            .armored_secret()
            .map_err(|e| Error::Invalid(e.to_string()))?;
        write_private(&self.file(name), armored.as_bytes())?;
        match passphrase {
            Some(p) => write_private(&self.pass_file(name), p.as_bytes())?,
            None => {
                let _ = std::fs::remove_file(self.pass_file(name));
            }
        }
        self.db.write(|tx| {
            tx.execute(
                "INSERT INTO keys (name, fingerprint, uid) VALUES (?1, ?2, ?3)
                 ON CONFLICT(name) DO UPDATE SET fingerprint = excluded.fingerprint, uid = excluded.uid",
                params![name, key.fingerprint(), key.uid()],
            )
        })?;
        self.loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        if get_setting(&self.db, DEFAULT_KEY.name)?.is_none() {
            set_setting(&self.db, DEFAULT_KEY.name, Some(name))?;
        }
        self.get(name)
    }

    /// Imports a secret key (armored or binary), unlocked by
    /// `passphrase` when it has one; `replace`: one of that name.
    pub fn import(
        &self,
        name: &str,
        data: &[u8],
        passphrase: Option<&str>,
        replace: bool,
    ) -> Result<Key> {
        let passphrase = passphrase.filter(|p| !p.is_empty());
        let key =
            PgpKey::from_bytes(data, passphrase).map_err(|e| Error::Invalid(e.to_string()))?;
        self.keep(name, &key, passphrase, replace)
    }

    /// Makes a new Ed25519 signing key without a passphrase as `name`
    /// (`replace`: one of that name).
    pub fn generate(&self, name: &str, uid: &str, replace: bool) -> Result<Key> {
        let key = PgpKey::generate(uid).map_err(|e| Error::Invalid(e.to_string()))?;
        self.keep(name, &key, None, replace)
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        // What it signs is signed by both until the rotation ends, which
        // gives its place to the other.
        if let Some(r) = self.rotations()?.into_iter().find(|r| r.names(name)) {
            return Err(Error::Conflict(format!(
                "key {name} is in a rotation ({} to {}, until {}): wait for its end, or take it back (pkgpod key rotate {} --cancel)",
                r.from, r.to, r.ends, r.from
            )));
        }
        let n = self
            .db
            .write(|tx| tx.execute("DELETE FROM keys WHERE name = ?1", [name]))?;
        if n == 0 {
            return Err(Error::NotFound(format!("no key {name}")));
        }
        let _ = std::fs::remove_file(self.file(name));
        let _ = std::fs::remove_file(self.pass_file(name));
        self.loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        if get_setting(&self.db, DEFAULT_KEY.name)?.as_deref() == Some(name) {
            set_setting(&self.db, DEFAULT_KEY.name, None)?;
        }
        Ok(())
    }

    pub fn set_default(&self, name: &str) -> Result<()> {
        self.get(name)?;
        set_setting(&self.db, DEFAULT_KEY.name, Some(name))
    }

    /// The name of key `name`, the default's when `None`.
    fn named(&self, name: Option<&str>) -> Result<String> {
        match name {
            Some(n) => Ok(n.to_string()),
            None => get_setting(&self.db, DEFAULT_KEY.name)?.ok_or_else(|| {
                Error::Invalid(
                    "no signing key: make one (pkgpod key generate) or import one".into(),
                )
            }),
        }
    }

    /// The key `name` (the default's when `None`), read once.
    fn signer(&self, name: Option<&str>) -> Result<Arc<PgpKey>> {
        let name = self.named(name)?;
        if let Some(k) = self
            .loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name)
        {
            return Ok(k.clone());
        }
        let k = self.get(&name)?;
        let data = std::fs::read(self.file(&name)).map_err(|_| {
            // Keys made before pkgpod kept its own were in <data_dir>/gnupg.
            let gnupg = self.dir.parent().unwrap_or(&self.dir).join("gnupg");
            own_key(format!(
                "key {name} ({}) has no secret key file: import it (gpg --homedir {} --export-secret-keys --armor {} | pkgpod key import {name} -)",
                k.fingerprint,
                gnupg.display(),
                k.fingerprint
            ))
        })?;
        let pass = std::fs::read_to_string(self.pass_file(&name)).ok();
        let key = Arc::new(
            PgpKey::from_bytes(&data, pass.as_deref())
                .map_err(|e| own_key(format!("key {name}: {e}")))?,
        );
        self.loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name, key.clone());
        Ok(key)
    }

    /// The keys that sign for key `name` (the default when `None`) now:
    /// itself; during its rotation itself, then the next key; once the
    /// rotation is over the next key alone.
    pub fn signers(&self, name: Option<&str>) -> Result<Vec<Arc<PgpKey>>> {
        let name = self.named(name)?;
        match self.rotations()?.into_iter().find(|r| r.from == name) {
            Some(r) if ended(r.ends, pkgpod_base::now()) => Ok(vec![self.signer(Some(&r.to))?]),
            Some(r) => Ok(vec![self.signer(Some(&name))?, self.signer(Some(&r.to))?]),
            None => Ok(vec![self.signer(Some(&name))?]),
        }
    }

    /// The first of [`Keys::signers`]: what signs where one signature
    /// is made.
    fn first(&self, name: Option<&str>) -> pkgpod_engine::Result<Arc<PgpKey>> {
        let mut s = self.signers(name).map_err(signer_failed)?;
        Ok(s.swap_remove(0))
    }

    /// The public keys of [`Keys::signers`], in one armored block.
    pub fn public_keys(&self, name: Option<&str>) -> Result<Vec<u8>> {
        pkgpod_deb::sign::armored_public_keys(&self.signers(name)?)
            .map_err(|e| own_key(e.to_string()))
    }

    /// The file key `name`'s secret key is kept in.
    pub fn secret_file(&self, name: &str) -> PathBuf {
        self.file(name)
    }

    /// When key `name` stops signing (Unix seconds; None: never), as its
    /// secret key file says.
    pub fn expires(&self, name: &str) -> Result<Option<i64>> {
        Ok(self.signer(Some(name))?.expires())
    }

    /// The public key, armored (what clients put in their keyring).
    pub fn public_key(&self, name: Option<&str>) -> Result<Vec<u8>> {
        self.signer(name)?
            .armored_public()
            .map_err(|e| own_key(e.to_string()))
    }
}

/// One signature: the first of [`Keys::signers`] (the old key during a
/// rotation, the next once it is over); the `_all` methods, each.
impl pkgpod_engine::Signer for Keys {
    fn clearsign(&self, key: Option<&str>, data: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        Ok(self.first(key)?.clearsign(data)?)
    }
    fn detach_sign(&self, key: Option<&str>, data: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        Ok(self.first(key)?.detach_sign(data)?)
    }
    fn key_id(&self, key: Option<&str>) -> Option<String> {
        self.first(key).ok().map(|s| s.fingerprint())
    }
    fn public_key(&self, key: Option<&str>) -> pkgpod_engine::Result<Vec<u8>> {
        self.first(key)?
            .armored_public()
            .map_err(|e| signer_failed(own_key(e.to_string())))
    }
    fn fingerprints(&self, key: Option<&str>) -> Vec<String> {
        self.signers(key)
            .map(|s| pkgpod_deb::sign::fingerprints(&s))
            .unwrap_or_default()
    }
    fn clearsign_all(&self, key: Option<&str>, data: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        let s = self.signers(key).map_err(signer_failed)?;
        Ok(s.as_slice().clearsign(data)?)
    }
    fn detach_sign_all(&self, key: Option<&str>, data: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        let s = self.signers(key).map_err(signer_failed)?;
        Ok(s.as_slice().detach_sign(data)?)
    }
    fn public_keys(&self, key: Option<&str>) -> pkgpod_engine::Result<Vec<u8>> {
        Keys::public_keys(self, key).map_err(signer_failed)
    }
    fn rsa_sign(&self, data: &[u8]) -> pkgpod_engine::Result<(String, Vec<u8>)> {
        let k = self.rsa_key().map_err(own_key_failed)?;
        let sig = k.sign(data).map_err(own_key_failed)?;
        Ok((k.name.clone(), sig))
    }
    fn rsa_public_key(&self) -> pkgpod_engine::Result<(String, Vec<u8>)> {
        let k = self.rsa_key().map_err(own_key_failed)?;
        Ok((k.name.clone(), k.public_pem.clone().into_bytes()))
    }
    fn usign_sign(&self, data: &[u8]) -> pkgpod_engine::Result<(String, Vec<u8>)> {
        let k = self.usign_key().map_err(own_key_failed)?;
        Ok((k.id(), k.sign(data)))
    }
    fn usign_public_key(&self) -> pkgpod_engine::Result<(String, Vec<u8>)> {
        let k = self.usign_key().map_err(own_key_failed)?;
        Ok((k.id(), k.public_file()))
    }
}

/// A failure of the server's own RSA or usign key (read, made on first
/// use, or signing): the server's, not the client's who asked for what
/// needs it, so it is answered 500 in fixed words, never in its own,
/// which may name a file of the data directory: they are logged where
/// it is answered ([`crate::Error::told`], [`pkgpod_proto::Failed`]).
fn own_key_failed(e: Error) -> pkgpod_engine::Error {
    pkgpod_engine::Error::Base(pkgpod_base::Error::Invalid(e.to_string()))
}

/// A failure of an OpenPGP key the server keeps (its secret key file
/// not there or not read, a passphrase that does not open it), in
/// `said`: the server's, as [`own_key_failed`]; `said` names its file
/// and how to import it again, for the log and the admin commands.
fn own_key(said: String) -> Error {
    Error::Engine(pkgpod_engine::Error::Base(pkgpod_base::Error::Invalid(
        said,
    )))
}

/// [`Keys::signer`]'s failure as the engine's: the server's own as it
/// is ([`own_key`]), the caller's (no signing key, none of that name)
/// a 400 in its words.
fn signer_failed(e: Error) -> pkgpod_engine::Error {
    match e {
        Error::Engine(e) => e,
        e => pkgpod_engine::Error::Invalid(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's RSA and usign keys unread (a directory where their
    /// files go): what needs them fails as the server's own failure, a
    /// 500 in fixed words, its words (with the path) kept for the log.
    #[test]
    fn own_key_failures_are_the_servers() {
        use pkgpod_engine::Signer as _;
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("pkgpod.db")).unwrap());
        let rsa = d.path().join("rsa");
        for f in ["server.rsa", "server.usign"] {
            std::fs::create_dir_all(rsa.join(f)).unwrap();
        }
        let k = Keys::new(db, d.path(), &rsa);
        let errs = [
            k.rsa_sign(b"hello").unwrap_err(),
            k.rsa_public_key().unwrap_err(),
            k.usign_sign(b"hello").unwrap_err(),
            k.usign_public_key().unwrap_err(),
        ];
        let at = rsa.display().to_string();
        for e in errs {
            assert!(!e.is_client(), "{e}");
            assert!(e.to_string().contains(&at), "logged whole: {e}");
            assert!(pkgpod_proto::Failed::of(&e).is_some(), "{e}");
            let e = Error::Engine(e);
            assert_eq!(e.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(e.told(), "internal error");
        }
    }

    /// An OpenPGP key whose secret key file is gone: a publish signed by
    /// it, and a read of its public key, fail as the server's own
    /// failure, a 500 in fixed words, its words (the data directory's
    /// gnupg, how to import it) kept for the log. No signing key, or
    /// none of the name asked for, is the caller's.
    #[test]
    fn own_key_a_secret_key_file_gone_is_the_servers() {
        use pkgpod_engine::Signer as _;
        let (_d, app) = crate::serving::proxy::tests::app();
        let k = &app.keys;
        let e = k.clearsign(None, b"hello").unwrap_err();
        assert!(
            e.is_client() && e.to_string().contains("no signing key"),
            "{e}"
        );
        k.generate("main", "A <a@example.invalid>", false).unwrap();
        std::fs::remove_file(k.secret_file("main")).unwrap();
        let errs = [
            k.clearsign(None, b"hello").unwrap_err(),
            k.detach_sign(Some("main"), b"hello").unwrap_err(),
            pkgpod_engine::Signer::public_key(&**k, None).unwrap_err(),
        ];
        let gnupg = k.dir().parent().unwrap().join("gnupg");
        let gnupg = gnupg.display().to_string();
        for e in errs {
            assert!(!e.is_client(), "{e}");
            assert!(e.to_string().contains(&gnupg), "logged whole: {e}");
            let e = Error::Engine(e);
            assert_eq!(e.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(e.told(), "internal error");
        }
        let e = k.public_key(Some("main")).unwrap_err();
        assert_eq!(e.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(e.told(), "internal error");
        assert!(
            k.detach_sign(Some("nope"), b"hello")
                .unwrap_err()
                .is_client()
        );
        // A file that does not read as a key: the server's too.
        std::fs::write(k.secret_file("main"), "hello").unwrap();
        let e = k.clearsign(None, b"hello").unwrap_err();
        assert!(
            !e.is_client() && e.to_string().starts_with("key main: "),
            "{e}"
        );
    }

    /// The rotations kept as a setting: items read into their normal
    /// form, each key in one at most.
    #[test]
    fn deb_key_rotations_setting_reads_back() {
        assert_eq!(
            check_rotations(&[" a:b:5 ", "c:d:7"]).unwrap().as_deref(),
            Some("a:b:5, c:d:7")
        );
        assert_eq!(check_rotations(&["", " "]).unwrap(), None);
        for bad in ["a:b", "a:b:x", "a:a:5", "A:b:5", "a:b:0", "a:b:5:6"] {
            assert!(check_rotations(&[bad]).is_err(), "{bad}");
        }
        assert!(check_rotations(&["a:b:5", "b:c:6"]).is_err());
        assert!(ended(5, 5) && !ended(5, 4));
    }

    /// The first use of the URL secret by several at once (each with
    /// keys of its own, as two processes on one data directory) makes
    /// one: every caller gets the secret that is kept.
    #[test]
    fn import_addr_url_secret_first_use_makes_one() {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("pkgpod.db")).unwrap());
        let rsa = d.path().join("rsa");
        for _ in 0..20 {
            let _ = std::fs::remove_dir_all(&rsa);
            let start = std::sync::Barrier::new(8);
            let got: Vec<Vec<u8>> = std::thread::scope(|s| {
                let hs: Vec<_> = (0..8)
                    .map(|_| {
                        s.spawn(|| {
                            let k = Keys::new(db.clone(), d.path(), &rsa);
                            start.wait();
                            k.url_secret().unwrap()
                        })
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let kept = std::fs::read(rsa.join("server.secret")).unwrap();
            assert_eq!(kept.len(), 32);
            assert!(got.iter().all(|g| *g == kept));
            // Nothing else is left beside it.
            assert_eq!(std::fs::read_dir(&rsa).unwrap().count(), 1);
        }
        let k = Keys::new(db, d.path(), &rsa);
        std::fs::write(rsa.join("server.secret"), b"short").unwrap();
        assert!(
            k.url_secret()
                .unwrap_err()
                .to_string()
                .contains("not 32 bytes")
        );
    }
}
