// SPDX-License-Identifier: AGPL-3.0-only

//! Secrets kept sealed: AES-256-GCM under the server's key,
//! `<data_dir>/secrets.key` (32 bytes, mode 0600, made when the first
//! secret is set; a backup copies it, a dump leaves it out, and the
//! secrets too unless made with `--secrets`, which carries them
//! unsealed for the import to seal with its own key). Proxies' upstream
//! secrets, users' authenticator seeds and sign-in integrations'
//! secrets ([`Bound`]). Each value is bound to its row: what names the
//! row (an upstream secret's repository id, origin and kind; a seed's
//! user id; an integration's id) is its associated data, so a sealed
//! value moved to another row does not open.
//!
//! An upstream secret is written, never read back by a caller: nothing
//! here prints one, and an error about one does not quote it.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use pkgpod_base::addr::Origin;
use pkgpod_engine::secrets::{SecretKind, SecretRow};

use crate::{App, Error, Result};

/// The key's file, in the data directory.
pub const KEY_FILE: &str = "secrets.key";

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
/// A user name at most, and a password or a token (bytes).
const MAX_USER: usize = 256;
const MAX_VALUE: usize = 8192;

/// A secret's value: what is sent upstream.
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    Basic { user: String, password: String },
    Bearer { token: String },
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({})", self.kind())
    }
}

/// Refuses what cannot go into a header as it is, without quoting it.
fn check_value(what: &str, v: &str, max: usize, spaces: bool) -> Result<()> {
    if v.is_empty() {
        return Err(Error::Invalid(format!("the {what} is empty")));
    }
    if v.len() > max {
        return Err(Error::Invalid(format!(
            "the {what} is longer than {max} bytes"
        )));
    }
    if v.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(format!(
            "the {what} holds a control character (a line break?)"
        )));
    }
    if !spaces && v.chars().any(char::is_whitespace) {
        return Err(Error::Invalid(format!("the {what} holds whitespace")));
    }
    Ok(())
}

impl Secret {
    /// A secret of `kind`: Basic takes `user` and the password, Bearer
    /// the token alone.
    pub fn new(kind: SecretKind, user: Option<&str>, value: &str) -> Result<Secret> {
        match kind {
            SecretKind::Basic => {
                let user = user.unwrap_or_default();
                if user.is_empty() {
                    return Err(Error::Invalid("a basic secret needs a user".into()));
                }
                check_value("user", user, MAX_USER, true)?;
                if user.contains(':') {
                    return Err(Error::Invalid("a user name holds no ':'".into()));
                }
                check_value("password", value, MAX_VALUE, true)?;
                Ok(Secret::Basic {
                    user: user.into(),
                    password: value.into(),
                })
            }
            SecretKind::Bearer => {
                if user.is_some_and(|u| !u.is_empty()) {
                    return Err(Error::Invalid(
                        "a bearer secret is a token alone, with no user".into(),
                    ));
                }
                check_value("token", value, MAX_VALUE, false)?;
                Ok(Secret::Bearer {
                    token: value.into(),
                })
            }
        }
    }

    pub fn kind(&self) -> SecretKind {
        match self {
            Secret::Basic { .. } => SecretKind::Basic,
            Secret::Bearer { .. } => SecretKind::Bearer,
        }
    }

    /// The `Authorization` header's value.
    pub fn authorization(&self) -> String {
        match self {
            Secret::Basic { user, password } => format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
            ),
            Secret::Bearer { token } => format!("Bearer {token}"),
        }
    }

    /// What is sealed: `user:password` (a user holds no ':'), or the
    /// token.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        match self {
            Secret::Basic { user, password } => format!("{user}:{password}").into_bytes(),
            Secret::Bearer { token } => token.as_bytes().to_vec(),
        }
    }

    pub(crate) fn from_bytes(kind: SecretKind, b: Vec<u8>) -> Result<Secret> {
        let s = String::from_utf8(b).map_err(|_| corrupt("not text"))?;
        match kind {
            SecretKind::Basic => {
                let (user, password) = s.split_once(':').ok_or_else(|| corrupt("no user"))?;
                Ok(Secret::Basic {
                    user: user.into(),
                    password: password.into(),
                })
            }
            SecretKind::Bearer => Ok(Secret::Bearer { token: s }),
        }
    }
}

fn corrupt(why: &str) -> Error {
    Error::Engine(pkgpod_engine::Error::Corrupt(format!(
        "a sealed secret does not open: {why}"
    )))
}

/// What a sealed value is bound to.
fn bound(repo: i64, origin: &str, kind: SecretKind) -> Vec<u8> {
    format!("pkgpod upstream secret\n{repo}\n{origin}\n{kind}").into_bytes()
}

/// The row a sealed secret other than an upstream one is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// The authenticator seed of the user of this id (`user_totp`).
    Seed(i64),
    /// The secret of the sign-in integration of this id (`idps`).
    Idp(i64),
}

impl Bound {
    fn aad(self) -> Vec<u8> {
        match self {
            Bound::Seed(user) => format!("pkgpod totp seed\n{user}").into_bytes(),
            Bound::Idp(id) => format!("pkgpod idp secret\n{id}").into_bytes(),
        }
    }
}

/// The key secrets are sealed with.
pub struct Seal {
    cipher: Aes256Gcm,
}

impl Seal {
    fn of(key: &[u8], path: &Path) -> Result<Seal> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
            pkgpod_engine::Error::Corrupt(format!("{}: not {KEY_LEN} bytes", path.display()))
        })?;
        Ok(Seal { cipher })
    }

    /// The value sealed for the row `b` names, opened with this key: as
    /// [`App::open_for`] opens it, where there is no [`App`] (a sign-in
    /// against an LDAP directory, from [`crate::auth::Auth`]).
    pub fn open_bound(&self, b: Bound, sealed: &[u8]) -> Result<Vec<u8>> {
        self.open_aad(&b.aad(), sealed)
    }

    /// The key in `path`, if it is there.
    pub fn load(path: &Path) -> Result<Option<Seal>> {
        match std::fs::read(path) {
            Ok(k) => Ok(Some(Seal::of(&k, path)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Base(pkgpod_base::Error::io(path, e))),
        }
    }

    /// The key in `path`, made there (mode 0600) if there is none. Made
    /// whole beside it and linked in only where no other is: two that
    /// make one at once use the same.
    pub fn load_or_make(path: &Path) -> Result<Seal> {
        if let Some(s) = Seal::load(path)? {
            return Ok(s);
        }
        let io = |e: std::io::Error| Error::Base(pkgpod_base::Error::io(path, e));
        let dir = path.parent().unwrap_or(Path::new("."));
        // NamedTempFile is made with mode 0600.
        let mut tmp = tempfile::Builder::new()
            .prefix(".secrets.key")
            .tempfile_in(dir)
            .map_err(io)?;
        let key: [u8; KEY_LEN] = rand::random();
        tmp.write_all(&key)
            .and_then(|()| tmp.as_file().sync_all())
            .map_err(io)?;
        match tmp.persist_noclobber(path) {
            Ok(_) => Seal::of(&key, path),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                Seal::load(path)?.ok_or_else(|| io(e.error))
            }
            Err(e) => Err(io(e.error)),
        }
    }

    /// `plain` sealed for repository `repo`'s secret of `kind` for
    /// `origin`: a nonce, then the value and its tag.
    fn seal(&self, repo: i64, origin: &str, kind: SecretKind, plain: &[u8]) -> Result<Vec<u8>> {
        self.seal_aad(&bound(repo, origin, kind), plain)
    }

    fn open(&self, repo: i64, origin: &str, kind: SecretKind, sealed: &[u8]) -> Result<Vec<u8>> {
        self.open_aad(&bound(repo, origin, kind), sealed)
    }

    /// `plain` sealed, bound to `aad`.
    fn seal_aad(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let sealed = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad })
            .map_err(|_| corrupt("not sealed"))?;
        let mut out = nonce.to_vec();
        out.extend(sealed);
        Ok(out)
    }

    fn open_aad(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN {
            return Err(corrupt("too short"));
        }
        let (nonce, msg) = sealed.split_at(NONCE_LEN);
        self.cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg, aad })
            .map_err(|_| corrupt("sealed with another key, or for another row"))
    }
}

impl App {
    /// Where the key upstream secrets are sealed with is.
    pub fn secrets_key(&self) -> PathBuf {
        self.cfg.data_dir.join(KEY_FILE)
    }

    /// The key, made first when `make` (a secret is set) and there is
    /// none; one opening a secret never makes it.
    fn seal(&self, make: bool) -> Result<Arc<Seal>> {
        let mut held = self.seal.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = &*held {
            return Ok(s.clone());
        }
        let path = self.secrets_key();
        let s = if make {
            Seal::load_or_make(&path)?
        } else {
            Seal::load(&path)?.ok_or_else(|| {
                corrupt(&format!(
                    "{} is not there (set the secrets again)",
                    path.display()
                ))
            })?
        };
        let s = Arc::new(s);
        *held = Some(s.clone());
        Ok(s)
    }

    /// Sets repository `repo`'s secret for `origin`, sealed.
    pub fn set_upstream_secret(
        &self,
        repo: i64,
        origin: &Origin,
        secret: &Secret,
        actor: &str,
    ) -> Result<SecretRow> {
        let origin = origin.to_string();
        let kind = secret.kind();
        let sealed = self
            .seal(true)?
            .seal(repo, &origin, kind, &secret.bytes())?;
        Ok(self
            .engine
            .set_upstream_secret(repo, &origin, kind, &sealed, actor)?)
    }

    /// Repository `repo`'s secret for `origin`, opened, if it has one.
    pub fn upstream_secret(&self, repo: i64, origin: &Origin) -> Result<Option<Secret>> {
        let origin = origin.to_string();
        let Some(s) = self.engine.sealed_upstream_secret(repo, &origin)? else {
            return Ok(None);
        };
        let plain = self.seal(false)?.open(repo, &origin, s.kind, &s.sealed)?;
        Secret::from_bytes(s.kind, plain).map(Some)
    }

    /// Repository `repo`'s secret for `origin` (as stored, the origin's
    /// normal form) of `kind` set to `plain` (what [`Secret::bytes`]
    /// gives), sealed: a dump's, unsealed, taken in.
    pub(crate) fn put_upstream_secret(
        &self,
        repo: i64,
        origin: &str,
        kind: SecretKind,
        plain: &[u8],
        actor: &str,
    ) -> Result<SecretRow> {
        let secret = Secret::from_bytes(kind, plain.to_vec())?;
        let sealed = self.seal(true)?.seal(repo, origin, kind, &secret.bytes())?;
        Ok(self
            .engine
            .set_upstream_secret(repo, origin, kind, &sealed, actor)?)
    }

    /// Repository `repo`'s secret for `origin` (as stored), opened to
    /// what [`Secret::bytes`] gives, with its kind: for a dump made
    /// with `--secrets`.
    pub(crate) fn open_upstream_secret(
        &self,
        repo: i64,
        origin: &str,
        kind: SecretKind,
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal(false)?.open(repo, origin, kind, sealed)
    }

    /// `plain` sealed for the row `b` names (the key made first if
    /// there is none).
    pub fn seal_for(&self, b: Bound, plain: &[u8]) -> Result<Vec<u8>> {
        self.seal(true)?.seal_aad(&b.aad(), plain)
    }

    /// The value sealed for the row `b` names, opened; refused when the
    /// key is not there or it was sealed with another key or for
    /// another row.
    pub fn open_for(&self, b: Bound, sealed: &[u8]) -> Result<Vec<u8>> {
        self.seal(false)?.open_aad(&b.aad(), sealed)
    }
}

#[cfg(test)]
mod tests {
    use pkgpod_base::addr::{Address, Use};
    use serde_json::json;

    use super::*;

    fn app(dir: &Path) -> Arc<App> {
        App::open(crate::config::Config {
            data_dir: dir.join("data"),
            ..Default::default()
        })
        .unwrap()
    }

    fn origin(text: &str) -> Origin {
        Address::parse(text, Use::ProxyUpstream { format: "files" })
            .unwrap()
            .origin()
            .unwrap()
    }

    fn proxy(app: &App, name: &str) -> i64 {
        app.engine
            .create_repo(
                pkgpod_engine::NewRepo {
                    name: name.into(),
                    format: "files".into(),
                    kind: pkgpod_engine::Kind::Proxy,
                    storage: None,
                    settings: json!({"upstream": "https://up.example.org/files/"}),
                },
                "admin",
            )
            .unwrap()
            .id
    }

    /// Sealed at rest: the row holds neither the password nor the user,
    /// and opens to them again; the key is made with the first secret,
    /// readable by its owner alone.
    #[test]
    fn secret_sealed_at_rest_and_opened_again() {
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        let id = proxy(&app, "px");
        let up = origin("https://up.example.org/files/");
        assert!(!app.secrets_key().exists());
        assert_eq!(app.upstream_secret(id, &up).unwrap(), None);
        assert!(!app.secrets_key().exists(), "made only when one is set");
        let s = Secret::new(SecretKind::Basic, Some("acme"), "hello-pass").unwrap();
        let row = app.set_upstream_secret(id, &up, &s, "admin").unwrap();
        assert_eq!(row.origin, "https://up.example.org");
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(app.secrets_key()).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
            assert_eq!(m.len(), KEY_LEN as u64);
        }
        let sealed = app
            .engine
            .sealed_upstream_secret(id, &row.origin)
            .unwrap()
            .unwrap();
        let has = |b: &[u8], n: &[u8]| b.windows(n.len()).any(|w| w == n);
        assert!(!has(&sealed.sealed, b"hello-pass") && !has(&sealed.sealed, b"acme"));
        assert_eq!(app.upstream_secret(id, &up).unwrap(), Some(s.clone()));
        assert_eq!(
            s.authorization(),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("acme:hello-pass")
            )
        );
        assert!(!format!("{s:?}").contains("hello-pass"));
        // Another origin has none; a token in place of the password.
        assert_eq!(
            app.upstream_secret(id, &origin("https://up.example.org:8443/"))
                .unwrap(),
            None
        );
        let t = Secret::new(SecretKind::Bearer, None, "hello-token").unwrap();
        app.set_upstream_secret(id, &up, &t, "admin").unwrap();
        assert_eq!(app.upstream_secret(id, &up).unwrap(), Some(t));
    }

    /// A value moved to another row, or opened under another key, does
    /// not open; an error says so without the value.
    #[test]
    fn secret_bound_to_its_row_and_key() {
        let d = tempfile::tempdir().unwrap();
        let app = app(d.path());
        let (a, b) = (proxy(&app, "a"), proxy(&app, "b"));
        let up = origin("https://up.example.org/");
        let s = Secret::new(SecretKind::Bearer, None, "hello-token").unwrap();
        let row = app.set_upstream_secret(a, &up, &s, "admin").unwrap();
        let sealed = app
            .engine
            .sealed_upstream_secret(a, &row.origin)
            .unwrap()
            .unwrap();
        app.engine
            .set_upstream_secret(b, &row.origin, sealed.kind, &sealed.sealed, "x")
            .unwrap();
        let err = app.upstream_secret(b, &up).unwrap_err().to_string();
        assert!(err.contains("does not open"), "{err}");
        assert!(!err.contains("hello-token"), "{err}");
        // Under another kind, the same.
        app.engine
            .set_upstream_secret(a, &row.origin, SecretKind::Basic, &sealed.sealed, "x")
            .unwrap();
        assert!(app.upstream_secret(a, &up).is_err());
        // Under another key.
        app.set_upstream_secret(a, &up, &s, "admin").unwrap();
        let other = tempfile::tempdir().unwrap();
        let key = other.path().join(KEY_FILE);
        let seal = Seal::load_or_make(&key).unwrap();
        let got = app
            .engine
            .sealed_upstream_secret(a, &row.origin)
            .unwrap()
            .unwrap();
        assert!(
            seal.open(a, &row.origin, got.kind, &got.sealed).is_err(),
            "another key"
        );
        // Made once: a second maker reads the first's.
        let again = Seal::load_or_make(&key).unwrap();
        let x = seal.seal(1, "o", SecretKind::Basic, b"x").unwrap();
        assert_eq!(again.open(1, "o", SecretKind::Basic, &x).unwrap(), b"x");
    }

    /// What cannot go into a header, or into `user:password`, is
    /// refused, and the refusal does not quote it.
    #[test]
    fn secret_values_checked_without_echo() {
        for (kind, user, value) in [
            (SecretKind::Basic, None, "hello-pass"),
            (SecretKind::Basic, Some(""), "hello-pass"),
            (SecretKind::Basic, Some("ac:me"), "hello-pass"),
            (SecretKind::Basic, Some("acme"), ""),
            (SecretKind::Basic, Some("acme"), "hello\r\nX-Other: 1"),
            (SecretKind::Bearer, Some("acme"), "hello-token"),
            (SecretKind::Bearer, None, "hello token"),
            (SecretKind::Bearer, None, "hello\ntoken"),
        ] {
            let err = Secret::new(kind, user, value).unwrap_err().to_string();
            assert!(!err.contains("hello"), "{err}");
        }
        let long = "x".repeat(MAX_VALUE + 1);
        assert!(Secret::new(SecretKind::Bearer, None, &long).is_err());
        // A password may hold ':' and spaces.
        let s = Secret::new(SecretKind::Basic, Some("acme"), "a: b").unwrap();
        let back = Secret::from_bytes(SecretKind::Basic, s.bytes()).unwrap();
        assert_eq!(back, s);
    }
}
