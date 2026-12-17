// SPDX-License-Identifier: AGPL-3.0-only
//! Local OpenPGP signing for APT and RPM metadata.
//!
//! Key names are immutable. A single durable, private OpenPGP file is the source
//! of its public certificate and metadata. No signing key is exported by the API.
//! The server account must protect the data directory and its backups.
//!
//! OpenPGP v4 signature configuration follows pkgpod fa6741e,
//! crates/formats/deb/src/sign.rs.

#![forbid(unsafe_code)]

mod verify;
pub use verify::{check_public_certificate, verify_clear, verify_detached};

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, Deserializable, DetachedSignature, KeyType,
    SecretKeyParamsBuilder, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password, Timestamp};
use rsa::rand_core::OsRng;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PublicKey {
    pub id: String,
    pub fingerprint: String,
    pub uid: String,
}

#[derive(Clone)]
pub struct Keyring {
    directory: PathBuf,
}

fn io(e: std::io::Error) -> String {
    format!("key store: {e}")
}

fn sync_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(io)?;
    Ok(())
}

fn info(id: &str, key: &SignedSecretKey) -> Result<PublicKey, String> {
    let uid = key
        .details
        .users
        .first()
        .ok_or("missing signing identity")?;
    Ok(PublicKey {
        id: id.into(),
        fingerprint: key.fingerprint().to_string().to_ascii_uppercase(),
        uid: std::str::from_utf8(uid.id.id())
            .map_err(|_| "invalid signing identity")?
            .into(),
    })
}

impl Keyring {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, String> {
        let root = root.as_ref();
        let directory = root.join("private");
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&directory).map_err(io)?;
        let meta = directory.symlink_metadata().map_err(io)?;
        if !meta.is_dir() {
            return Err("expected a private key directory".into());
        }
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
            return Err("private key directory must be accessible only to its owner".into());
        }
        sync_dir(root)?;
        Ok(Self { directory })
    }

    fn path(&self, id: &str) -> Result<PathBuf, String> {
        if !(1..=64).contains(&id.len())
            || !id.as_bytes()[0].is_ascii_alphanumeric()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("invalid signing key ID".into());
        }
        Ok(self.directory.join(format!("{id}.pgp")))
    }

    pub fn generate(&self, id: &str, uid: &str) -> Result<PublicKey, String> {
        self.create(id, uid, KeyType::Rsa(3072))
    }

    fn create(&self, id: &str, uid: &str, algorithm: KeyType) -> Result<PublicKey, String> {
        let path = self.path(id)?;
        if uid.trim().is_empty() || uid.len() > 512 || uid.chars().any(char::is_control) {
            return Err("expected a non-empty signing identity of at most 512 bytes".into());
        }
        if path.try_exists().map_err(io)? {
            return Err("signing key ID already exists".into());
        }
        let key = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(algorithm)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id(uid.into())
            .build()
            .map_err(|_| "invalid signing key parameters")?
            .generate(OsRng)
            .map_err(|_| "signing key generation failed")?;
        self.persist(id, key)
    }

    /// Register an existing local software signing identity. Never send
    /// key files through the server's HTTP interface.
    pub fn import(&self, id: &str, source: &Path, fingerprint: &str) -> Result<PublicKey, String> {
        let path = self.path(id)?;
        if path.try_exists().map_err(io)? {
            return Err("signing key ID already exists".into());
        }
        let key = load(source)?;
        let public = info(id, &key)?;
        if !public.fingerprint.eq_ignore_ascii_case(fingerprint) {
            return Err("signing key fingerprint does not match".into());
        }
        if key.version() != KeyVersion::V4 || !key.details.revocation_signatures.is_empty() {
            return Err("expected an unrevoked OpenPGP v4 signing key".into());
        }
        if public.uid.trim().is_empty()
            || public.uid.len() > 512
            || public.uid.chars().any(char::is_control)
        {
            return Err("invalid signing identity".into());
        }
        // The signer uses an unencrypted primary key. Confirm it can sign
        // and that the derived certificate verifies the result before storing.
        let probe: &[u8] = b"pkgpod local signing key registration";
        let signature = DetachedSignature::sign_binary_data(
            OsRng,
            &key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha512,
            probe,
        )
        .and_then(|signature| signature.to_bytes())
        .map_err(|_| "expected a usable unencrypted OpenPGP primary signing key")?;
        let cert = key
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .map_err(|_| "cannot encode public key")?;
        verify_detached(&cert, probe, &signature)?;
        self.persist(id, key)
    }

    fn persist(&self, id: &str, key: SignedSecretKey) -> Result<PublicKey, String> {
        let path = self.path(id)?;
        let public = info(id, &key)?;
        // The temporary file lives on the same filesystem, mode 0600 on Unix.
        // Only a complete, reloadable key can win the race for this ID.
        let mut staged = tempfile::NamedTempFile::new_in(&self.directory).map_err(io)?;
        key.to_writer(staged.as_file_mut())
            .map_err(|_| "cannot serialize signing key")?;
        staged.as_file().sync_all().map_err(io)?;
        let loaded = load(staged.path())?;
        if info(id, &loaded)? != public {
            return Err("signing identity changed during staging".into());
        }
        staged
            .persist_noclobber(path)
            .map_err(|e| match e.error.kind() {
                std::io::ErrorKind::AlreadyExists => "signing key ID already exists".into(),
                _ => io(e.error),
            })?;
        sync_dir(&self.directory)?;
        Ok(public)
    }

    pub fn list(&self) -> Result<Vec<PublicKey>, String> {
        let mut keys = Vec::new();
        for item in fs::read_dir(&self.directory).map_err(io)? {
            let name = item.map_err(io)?.file_name();
            if let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".pgp")) {
                keys.push(self.public(id)?);
            }
        }
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(keys)
    }

    pub fn public(&self, id: &str) -> Result<PublicKey, String> {
        info(id, &load(&self.path(id)?)?)
    }

    pub fn armor(&self, id: &str) -> Result<Vec<u8>, String> {
        load(&self.path(id)?)?
            .to_public_key()
            .to_armored_bytes(ArmorOptions::default())
            .map_err(|_| "cannot encode public key".into())
    }

    /// Terraform clients verify binary OpenPGP packets over SHA256SUMS.
    pub fn sign_binary(&self, id: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let secret = load(&self.path(id)?)?;
        DetachedSignature::sign_binary_data(
            OsRng,
            &secret.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha512,
            bytes,
        )
        .and_then(|signature| signature.to_bytes())
        .map_err(|_| "cannot sign checksums".into())
    }

    /// Cleartext for InRelease, armored detached binary signatures for
    /// Release.gpg and repomd.xml.asc.
    pub fn sign(&self, id: &str, bytes: &[u8], clear: bool) -> Result<Vec<u8>, String> {
        let secret = load(&self.path(id)?)?;
        let key = &secret.primary_key;
        let password = Password::empty();
        let opts = ArmorOptions::default();
        if clear {
            let text = std::str::from_utf8(bytes).map_err(|_| "expected UTF-8 Release metadata")?;
            // OpenPGP clearsigned text drops trailing whitespace during verification.
            if text.lines().any(|line| line.ends_with([' ', '\t'])) {
                return Err("trailing whitespace in Release metadata".into());
            }
            let mut cfg =
                SignatureConfig::v4(SignatureType::Text, key.algorithm(), HashAlgorithm::Sha512);
            let packet = |data| Subpacket::regular(data).map_err(|_| "invalid signature subpacket");
            cfg.hashed_subpackets = vec![
                packet(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
                packet(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
            ];
            cfg.unhashed_subpackets =
                vec![packet(SubpacketData::IssuerKeyId(key.legacy_key_id()))?];
            CleartextSignedMessage::new(text, cfg, key, &password)
                .and_then(|msg| msg.to_armored_string(opts))
                .map(String::into_bytes)
                .map_err(|_| "cannot clearsign Release metadata".into())
        } else {
            DetachedSignature::sign_binary_data(OsRng, key, &password, HashAlgorithm::Sha512, bytes)
                .and_then(|sig| sig.to_armored_bytes(opts))
                .map_err(|_| "cannot sign repository metadata".into())
        }
    }
}

fn load(path: &Path) -> Result<SignedSecretKey, String> {
    let meta = path.symlink_metadata().map_err(io)?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return Err("unexpected signing key file".into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
        return Err("signing key file must be accessible only to its owner".into());
    }
    let (mut keys, _) = SignedSecretKey::from_reader_many(File::open(path).map_err(io)?)
        .map_err(|_| "unreadable signing key")?;
    let key = keys
        .next()
        .ok_or("missing signing key")?
        .map_err(|_| "unreadable signing key")?;
    if keys.next().is_some() {
        return Err("provide a single signing key".into());
    }
    key.verify_bindings()
        .map_err(|_| "invalid signing key binding")?;
    Ok(key)
}

#[cfg(test)]
mod tests;
