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

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pkgpod_base::db::Db;
use pkgpod_deb::sign::{PgpKey, Signer as _};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::ops::settings::DEFAULT_KEY;
use crate::{Error, Result};

#[derive(Debug, Clone, Serialize)]
pub struct Key {
    pub name: String,
    pub fingerprint: String,
    pub uid: String,
    pub default: bool,
    /// Its secret key file is not there (to be imported again).
    pub missing: bool,
}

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
                name,
                fingerprint,
                uid,
            })
            .collect())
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

    /// The key `name` (the default's when `None`), read once.
    fn signer(&self, name: Option<&str>) -> Result<Arc<PgpKey>> {
        let name = match name {
            Some(n) => n.to_string(),
            None => get_setting(&self.db, DEFAULT_KEY.name)?.ok_or_else(|| {
                Error::Invalid(
                    "no signing key: make one (pkgpod key generate) or import one".into(),
                )
            })?,
        };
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

impl pkgpod_engine::Signer for Keys {
    fn clearsign(&self, key: Option<&str>, data: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        let s = self.signer(key).map_err(signer_failed)?;
        Ok(s.clearsign(data)?)
    }
    fn detach_sign(&self, key: Option<&str>, data: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        let s = self.signer(key).map_err(signer_failed)?;
        Ok(s.detach_sign(data)?)
    }
    fn key_id(&self, key: Option<&str>) -> Option<String> {
        self.signer(key).ok().map(|s| s.fingerprint())
    }
    fn public_key(&self, key: Option<&str>) -> pkgpod_engine::Result<Vec<u8>> {
        Keys::public_key(self, key).map_err(signer_failed)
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
