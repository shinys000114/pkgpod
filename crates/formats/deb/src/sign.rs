// SPDX-License-Identifier: AGPL-3.0-only

//! OpenPGP signing in process (rpgp): clearsigned `InRelease`, detached
//! signatures (armored, as `Release.gpg` and `repomd.xml.asc`, or binary,
//! as pacman's `.sig`), with SHA-512, never SHA-1. A list of keys signs
//! as one ([`Signer`] for `[K]`): each key's signature in the one file,
//! as Debian signs a Release with each archive key in use, so a client
//! that trusts any of them takes it (a key rotation's two).

use std::borrow::Borrow;

use pgp::armor::BlockType;
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, Deserializable, DetachedSignature, KeyType,
    SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Password, SigningKey, Timestamp};

use crate::Error;

/// Produces `InRelease` and `Release.gpg` contents.
pub trait Signer {
    /// Clearsigned `data` (the `InRelease` file).
    fn clearsign(&self, data: &[u8]) -> Result<Vec<u8>, Error>;
    /// Armored detached signature of `data` (`Release.gpg`).
    fn detach_sign(&self, data: &[u8]) -> Result<Vec<u8>, Error>;
}

fn err(m: impl std::fmt::Display) -> Error {
    Error::Sign(m.to_string())
}

/// An OpenPGP secret key and what unlocks it.
#[derive(Clone)]
pub struct PgpKey {
    key: SignedSecretKey,
    passphrase: Option<String>,
}

impl std::fmt::Debug for PgpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PgpKey({})", self.fingerprint())
    }
}

impl PgpKey {
    /// A new Ed25519 key for signing, without a passphrase.
    pub fn generate(uid: &str) -> Result<PgpKey, Error> {
        let mut p = SecretKeyParamsBuilder::default();
        p.key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id(uid.to_string());
        let key = p
            .build()
            .map_err(err)?
            .generate(rsa::rand_core::OsRng)
            .map_err(err)?;
        Ok(PgpKey {
            key,
            passphrase: None,
        })
    }

    /// A secret key as `gpg --export-secret-keys --armor` writes it (or
    /// binary); `passphrase` when it has one. It must be able to sign.
    /// One whose secrets gpg wrote with a leading zero octet is read as
    /// written without it ([`unpadded`]); a refusal says why the armor
    /// (or the binary, as its first octet says it is) did not read.
    pub fn from_bytes(data: &[u8], passphrase: Option<&str>) -> Result<PgpKey, Error> {
        let binary = data
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| b & 0x80 != 0);
        let read = if binary {
            SignedSecretKey::from_bytes(data).or_else(|e| {
                let again = unpadded(data).and_then(|b| SignedSecretKey::from_bytes(&b[..]).ok());
                again.ok_or(e)
            })
        } else {
            SignedSecretKey::from_armor_single(data)
                .map(|(k, _)| k)
                .or_else(|e| {
                    let mut bin = Vec::new();
                    let again =
                        std::io::Read::read_to_end(&mut pgp::armor::Dearmor::new(data), &mut bin)
                            .ok()
                            .and_then(|_| unpadded(&bin))
                            .and_then(|b| SignedSecretKey::from_bytes(&b[..]).ok());
                    again.ok_or(e)
                })
        };
        let key = read.map_err(|e| err(format!("not an OpenPGP secret key: {e}")))?;
        let k = PgpKey {
            key,
            passphrase: passphrase.map(String::from),
        };
        k.detach_sign_binary(b"test")
            .map_err(|e| err(format!("the key cannot sign (a wrong passphrase?): {e}")))?;
        Ok(k)
    }

    /// The secret key, armored (to keep).
    pub fn armored_secret(&self) -> Result<String, Error> {
        self.key
            .to_armored_string(ArmorOptions::default())
            .map_err(err)
    }

    /// The public key, armored (what clients put in their keyring).
    pub fn armored_public(&self) -> Result<Vec<u8>, Error> {
        SignedPublicKey::from(self.key.clone())
            .to_armored_bytes(ArmorOptions::default())
            .map_err(err)
    }

    /// The public key, binary.
    pub fn binary_public(&self) -> Result<Vec<u8>, Error> {
        SignedPublicKey::from(self.key.clone())
            .to_bytes()
            .map_err(err)
    }

    /// The primary key's fingerprint, upper-case hex.
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint().to_string().to_uppercase()
    }

    /// The first user id.
    pub fn uid(&self) -> String {
        self.key
            .details
            .users
            .first()
            .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
            .unwrap_or_default()
    }

    /// When the key stops signing (Unix seconds): the earlier of the
    /// primary key's expiry and its signing subkey's, each its creation
    /// plus the key expiration time of its newest self-signature; None
    /// when neither expires.
    pub fn expires(&self) -> Option<i64> {
        // The newest signature's: a later one (an expiry extended)
        // replaces the earlier.
        let newest = |sigs: &mut dyn Iterator<Item = &pgp::packet::Signature>| {
            sigs.max_by_key(|s| s.created().map_or(0, |t| t.as_secs()))
                .and_then(|s| s.key_expiration_time())
        };
        let at = |created: Timestamp, d: Option<pgp::types::Duration>| {
            d.map(|d| d.as_secs())
                .filter(|d| *d > 0)
                .map(|d| i64::from(created.as_secs()) + i64::from(d))
        };
        let details = &self.key.details;
        let mut own = details
            .users
            .iter()
            .flat_map(|u| &u.signatures)
            .chain(&details.direct_signatures);
        let primary = at(self.key.primary_key.created_at(), newest(&mut own));
        let sub = self
            .key
            .secret_subkeys
            .iter()
            .find(|s| s.signatures.iter().any(|x| x.key_flags().sign()))
            .and_then(|s| at(s.key.created_at(), newest(&mut s.signatures.iter())));
        match (primary, sub) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The key that signs: a signing subkey where there is one (as gpg
    /// picks), else the primary key.
    // rpgp takes a key chosen at run time as Box<&dyn SigningKey>.
    #[allow(clippy::redundant_allocation)]
    fn signing_key(&self) -> Box<&dyn SigningKey> {
        for sub in &self.key.secret_subkeys {
            if sub.signatures.iter().any(|s| s.key_flags().sign()) {
                return Box::new(&sub.key);
            }
        }
        Box::new(&self.key.primary_key)
    }

    fn password(&self) -> Password {
        self.passphrase
            .as_deref()
            .map_or_else(Password::empty, Password::from)
    }

    fn config(&self, typ: SignatureType) -> Result<SignatureConfig, Error> {
        let k = self.signing_key();
        let mut cfg = SignatureConfig::v4(typ, k.algorithm(), HashAlgorithm::Sha512);
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))
                .map_err(err)?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(k.fingerprint())).map_err(err)?,
        ];
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::IssuerKeyId(k.legacy_key_id())).map_err(err)?];
        Ok(cfg)
    }

    /// A binary detached signature of `data`.
    pub fn detach_sign_binary(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        DetachedSignature::new(self.signature(SignatureType::Binary, data)?)
            .to_bytes()
            .map_err(err)
    }

    /// Its signature of `data` (already normalized, for a text one).
    fn signature(&self, typ: SignatureType, data: &[u8]) -> Result<Signature, Error> {
        self.config(typ)?
            .sign(&self.signing_key(), &self.password(), data)
            .map_err(err)
    }
}

/// Packets of a kind written one after the other: what one armored
/// block holds of several signatures, or of several keys.
struct Each<'a, T>(&'a [T]);

impl<T: Serialize> Serialize for Each<'_, T> {
    fn to_writer<W: std::io::Write>(&self, w: &mut W) -> pgp::errors::Result<()> {
        self.0.iter().try_for_each(|x| x.to_writer(w))
    }
    fn write_len(&self) -> usize {
        self.0.iter().map(Serialize::write_len).sum()
    }
}

/// `items` in one armored block of `typ`.
fn armored<T: Serialize>(items: &[T], typ: BlockType) -> Result<Vec<u8>, Error> {
    let opts = ArmorOptions::default();
    let mut out = Vec::new();
    pgp::armor::write(
        &Each(items),
        typ,
        &mut out,
        opts.headers,
        opts.include_checksum,
    )
    .map_err(err)?;
    Ok(out)
}

/// The public keys of `keys`, armored in one block (as `gpg --export
/// --armor` writes several): a keyring clients take whole.
pub fn armored_public_keys<K: Borrow<PgpKey>>(keys: &[K]) -> Result<Vec<u8>, Error> {
    match keys {
        [one] => one.borrow().armored_public(),
        _ => armored(
            &keys
                .iter()
                .map(|k| SignedPublicKey::from(k.borrow().key.clone()))
                .collect::<Vec<_>>(),
            BlockType::PublicKey,
        ),
    }
}

/// An OpenPGP packet: its tag, the packet whole (header and body), and
/// its body.
type Packet<'a> = (u8, &'a [u8], &'a [u8]);

/// OpenPGP packets `data` holds; None where one is not whole or has a
/// partial length (no key packet has).
pub(crate) fn packets(data: &[u8]) -> Option<Vec<Packet<'_>>> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = |at: std::ops::Range<usize>| -> Option<usize> {
        Some(data.get(at)?.iter().fold(0, |n, b| n << 8 | *b as usize))
    };
    while i < data.len() {
        let h = data[i];
        let (tag, len, head) = match (h & 0x80 != 0, h & 0x40 != 0) {
            (false, _) => return None,
            (true, true) => match n(i + 1..i + 2)? {
                l @ 0..=191 => (h & 0x3f, l, 2),
                l @ 192..=223 => (h & 0x3f, ((l - 192) << 8) + n(i + 2..i + 3)? + 192, 3),
                255 => (h & 0x3f, n(i + 2..i + 6)?, 6),
                _ => return None,
            },
            (true, false) => match h & 3 {
                0 => ((h >> 2) & 0x0f, n(i + 1..i + 2)?, 2),
                1 => ((h >> 2) & 0x0f, n(i + 1..i + 3)?, 3),
                2 => ((h >> 2) & 0x0f, n(i + 1..i + 5)?, 5),
                _ => return None,
            },
        };
        let whole = data.get(i..i + head + len)?;
        out.push((tag, whole, &whole[head..]));
        i += head + len;
    }
    Some(out)
}

/// A transferable secret key (binary) with each secret of its v4 ECDH,
/// ECDSA and EdDSA keys unprotected and written with leading zero
/// octets (gpg keeps an Ed25519 secret 32 octets long, one key in 256
/// beginning with a zero) written as rpgp writes it, without them, and
/// its checksum summed again; None where none is so, or a packet does
/// not read. rpgp sums a secret as it would write it and refuses such a
/// key otherwise ("Invalid checksum"). A secret whose checksum is not
/// the one written is left as it is, refused.
fn unpadded(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut changed = false;
    for (tag, whole, body) in packets(data)? {
        match (tag, unpadded_secret(body)) {
            (5 | 7, Some(b)) => {
                changed = true;
                out.push(0xc0 | tag);
                out.push(0xff);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(&b);
            }
            _ => out.extend_from_slice(whole),
        }
    }
    changed.then_some(out)
}

/// A secret key packet's body `b` as [`unpadded`] writes it, where it
/// changes.
fn unpadded_secret(b: &[u8]) -> Option<Vec<u8>> {
    let mpi_len = |at: usize| -> Option<usize> {
        let bits = (*b.get(at)? as usize) << 8 | *b.get(at + 1)? as usize;
        Some(2 + bits.div_ceil(8))
    };
    // Version 4: its time, its algorithm, then its public part (a
    // curve's OID, its point, ECDH's KDF parameters).
    if b.first() != Some(&4) {
        return None;
    }
    let mut i = 7 + *b.get(6)? as usize;
    i += mpi_len(i)?;
    match b.get(5)? {
        18 => i += 1 + *b.get(i)? as usize,
        19 | 22 => {}
        _ => return None,
    }
    // Unprotected (S2K usage 0): its secrets, then their checksum.
    if *b.get(i)? != 0 {
        return None;
    }
    let secrets = b.get(i + 1..b.len().checked_sub(2)?)?;
    let sum = |s: &[u8]| s.iter().fold(0u16, |n, x| n.wrapping_add(*x as u16));
    if sum(secrets).to_be_bytes() != b[b.len() - 2..] {
        return None;
    }
    let (mut out, mut at) = (Vec::new(), 0);
    while at < secrets.len() {
        let bits = (*secrets.get(at)? as usize) << 8 | *secrets.get(at + 1)? as usize;
        let len = bits.div_ceil(8);
        let v = secrets.get(at + 2..at + 2 + len)?;
        let v = &v[v.iter().take_while(|x| **x == 0).count()..];
        let bits = v
            .first()
            .map_or(0, |f| (v.len() - 1) * 8 + 8 - f.leading_zeros() as usize);
        out.extend_from_slice(&(bits as u16).to_be_bytes());
        out.extend_from_slice(v);
        at += 2 + len;
    }
    if out == secrets {
        return None;
    }
    let mut body = b[..=i].to_vec();
    body.extend_from_slice(&out);
    body.extend_from_slice(&sum(&out).to_be_bytes());
    Some(body)
}

/// The primary fingerprints of `keys` (as `Signed-By:` names them).
pub fn fingerprints<K: Borrow<PgpKey>>(keys: &[K]) -> Vec<String> {
    keys.iter().map(|k| k.borrow().fingerprint()).collect()
}

/// Each key of the list signs: one clearsigned message, one detached
/// signature, holding a signature of each, in order.
impl<K: Borrow<PgpKey>> Signer for [K] {
    fn clearsign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let text = std::str::from_utf8(data).map_err(|_| err("clearsigned text must be UTF-8"))?;
        if self.is_empty() {
            return Err(err("no key to sign with"));
        }
        // Each key signs the text as the message normalizes it.
        let msg = CleartextSignedMessage::new_many(text, |normalized| {
            self.iter()
                .map(|k| {
                    k.borrow()
                        .signature(SignatureType::Text, normalized.as_bytes())
                        .map_err(|e| pgp::errors::Error::Message {
                            message: e.to_string(),
                            backtrace: None,
                        })
                })
                .collect()
        })
        .map_err(err)?;
        Ok(msg
            .to_armored_string(ArmorOptions::default())
            .map_err(err)?
            .into_bytes())
    }

    fn detach_sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        if self.is_empty() {
            return Err(err("no key to sign with"));
        }
        let sigs = self
            .iter()
            .map(|k| {
                k.borrow()
                    .signature(SignatureType::Binary, data)
                    .map(DetachedSignature::new)
            })
            .collect::<Result<Vec<_>, _>>()?;
        armored(&sigs, BlockType::Signature)
    }
}

impl Signer for PgpKey {
    fn clearsign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        std::slice::from_ref(self).clearsign(data)
    }

    fn detach_sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        std::slice::from_ref(self).detach_sign(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{Keyring, verify_detached, verify_inrelease};

    #[test]
    fn generate_sign_reload() {
        let k = PgpKey::generate("pkgpod test <t@example.org>").unwrap();
        assert_eq!(k.uid(), "pkgpod test <t@example.org>");
        assert_eq!(k.fingerprint().len(), 40);
        let ring = Keyring::from_bytes(&k.armored_public().unwrap()).unwrap();
        let text = b"Origin: x\n- a dashed line\n";
        let signed = k.clearsign(text).unwrap();
        assert!(signed.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n"));
        assert!(
            verify_inrelease(&ring, &signed).is_ok(),
            "the signature checks"
        );
        let sig = k.detach_sign(text).unwrap();
        assert!(verify_detached(&ring, text, &sig).is_ok());
        assert!(verify_detached(&ring, b"other", &sig).is_err());
        // Kept armored and read back: the same key.
        let again = PgpKey::from_bytes(k.armored_secret().unwrap().as_bytes(), None).unwrap();
        assert_eq!(again.fingerprint(), k.fingerprint());
        assert!(PgpKey::from_bytes(b"not a key", None).is_err());
        // Made here: no expiry.
        assert_eq!(k.expires(), None);
    }

    /// Two keys sign as one: each one's signature in the one InRelease
    /// and the one Release.gpg, so a keyring of either checks them; the
    /// public keys in one block, a keyring of both.
    #[test]
    fn two_keys_sign_as_one_deb() {
        let a = PgpKey::generate("a <a@example.invalid>").unwrap();
        let b = PgpKey::generate("b <b@example.invalid>").unwrap();
        let both = [a.clone(), b.clone()];
        let text = b"Origin: x\n- a dashed line\n";
        let signed = both.clearsign(text).unwrap();
        let sig = both.detach_sign(text).unwrap();
        let (msg, _) =
            CleartextSignedMessage::from_string(std::str::from_utf8(&signed).unwrap()).unwrap();
        assert_eq!(msg.signatures().len(), 2);
        assert_eq!(
            signed
                .windows(13)
                .filter(|w| w == b"Hash: SHA512\n")
                .count(),
            1,
            "{}",
            String::from_utf8_lossy(&signed)
        );
        for k in [&a, &b] {
            let ring = Keyring::from_bytes(&k.armored_public().unwrap()).unwrap();
            assert_eq!(
                verify_inrelease(&ring, &signed).unwrap(),
                "Origin: x\n- a dashed line\n"
            );
            assert!(verify_detached(&ring, text, &sig).is_ok());
            assert!(verify_detached(&ring, b"other", &sig).is_err());
        }
        let other = PgpKey::generate("c <c@example.invalid>").unwrap();
        let ring = Keyring::from_bytes(&other.armored_public().unwrap()).unwrap();
        assert!(verify_inrelease(&ring, &signed).is_err());
        let public = armored_public_keys(&both).unwrap();
        let (keys, _) = SignedPublicKey::from_armor_many(&public[..]).unwrap();
        let fprs: Vec<String> = keys
            .map(|k| k.unwrap().fingerprint().to_string().to_uppercase())
            .collect();
        assert_eq!(fprs, fingerprints(&both));
        assert_eq!(
            armored_public_keys(&[&a]).unwrap(),
            a.armored_public().unwrap()
        );
        let none: [PgpKey; 0] = [];
        assert!(none.clearsign(text).is_err() && none.detach_sign(text).is_err());
    }

    /// Bytes as they are, as a packet would write itself.
    struct Raw<'a>(&'a [u8]);

    impl Serialize for Raw<'_> {
        fn to_writer<W: std::io::Write>(&self, w: &mut W) -> pgp::errors::Result<()> {
            w.write_all(self.0)?;
            Ok(())
        }
        fn write_len(&self) -> usize {
            self.0.len()
        }
    }

    /// Key `bin` (binary) with its primary's Ed25519 secret written as
    /// gpg writes it, 32 octets with the leading zeros it may have, its
    /// checksum summed so; None where it has none (a key in 256 has).
    fn as_gpg_writes(bin: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for (tag, whole, b) in packets(bin)? {
            if tag != 5 {
                out.extend_from_slice(whole);
                continue;
            }
            let mut i = 7 + b[6] as usize;
            i += 2 + ((b[i] as usize) << 8 | b[i + 1] as usize).div_ceil(8);
            let len = ((b[i + 1] as usize) << 8 | b[i + 2] as usize).div_ceil(8);
            if len == 32 {
                return None;
            }
            let mut s = vec![1u8, 0];
            s.resize(2 + 32 - len, 0);
            s.extend_from_slice(&b[i + 3..i + 3 + len]);
            let sum = s.iter().fold(0u16, |n, x| n.wrapping_add(*x as u16));
            let mut body = b[..=i].to_vec();
            body.extend_from_slice(&s);
            body.extend_from_slice(&sum.to_be_bytes());
            out.extend_from_slice(&[0xc5, 0xff]);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(&body);
        }
        Some(out)
    }

    /// gpg keeps an Ed25519 secret 32 octets long, beginning with a zero
    /// in one key of 256, which rpgp alone refuses (it sums the secret as
    /// it would write it, "Invalid checksum"): such a key reads, armored
    /// or binary, as itself. One whose checksum is wrong does not, and
    /// says why.
    #[test]
    fn a_secret_gpg_wrote_beginning_with_a_zero_reads() {
        let (k, bin) = (0..20_000)
            .find_map(|_| {
                let k = PgpKey::generate("acme <acme@example.invalid>").ok()?;
                let bin = as_gpg_writes(&k.key.to_bytes().ok()?)?;
                Some((k, bin))
            })
            .expect("a secret beginning with a zero");
        let rpgp = SignedSecretKey::from_bytes(&bin[..]).unwrap_err();
        assert!(rpgp.to_string().contains("checksum"), "{rpgp}");
        let text = armored(&[Raw(&bin)], BlockType::PrivateKey).unwrap();
        for data in [&bin, &text] {
            let read = PgpKey::from_bytes(data, None).unwrap();
            assert_eq!(read.fingerprint(), k.fingerprint());
            assert_eq!(read.armored_public().unwrap(), k.armored_public().unwrap());
        }
        // Its checksum off by one: refused, the armor's reason said.
        let mut bad = bin.clone();
        let at = packets(&bin).unwrap()[0].1.len() - 1;
        bad[at] ^= 1;
        let bad = armored(&[Raw(&bad)], BlockType::PrivateKey).unwrap();
        let e = PgpKey::from_bytes(&bad, None).unwrap_err().to_string();
        assert!(e.contains("checksum") && !e.contains("header"), "{e}");
    }

    /// The secret octets of key `bin`'s primary (binary, protected as
    /// gpg exports it: S2K usage 254, an iterated and salted S2K), as
    /// passphrase `pass` opens them: its MPI, then their SHA-1.
    fn opened(bin: &[u8], pass: &str) -> Option<Vec<u8>> {
        use pgp::crypto::sym::SymmetricKeyAlgorithm;
        use pgp::types::StringToKey;
        let (_, _, b) = packets(bin)?.into_iter().find(|p| p.0 == 5)?;
        let mut i = 7 + *b.get(6)? as usize;
        i += 2 + ((*b.get(i)? as usize) << 8 | *b.get(i + 1)? as usize).div_ceil(8);
        if b.get(i..i + 3)? != [254, b[i + 1], 3] {
            return None;
        }
        let sym = SymmetricKeyAlgorithm::from(b[i + 1]);
        let s2k = StringToKey::IteratedAndSalted {
            hash_alg: HashAlgorithm::from(*b.get(i + 3)?),
            salt: b.get(i + 4..i + 12)?.try_into().ok()?,
            count: *b.get(i + 12)?,
        };
        let iv = b.get(i + 13..i + 13 + sym.block_size())?;
        let mut data = b.get(i + 13 + sym.block_size()..)?.to_vec();
        let key = s2k.derive_key(pass.as_bytes(), sym.key_size()).ok()?;
        sym.decrypt_with_iv_regular(key.as_ref(), iv, &mut data)
            .ok()?;
        Some(data)
    }

    /// A secret beginning with a zero, under a passphrase as gpg exports
    /// it (S2K usage 254: 32 octets with the zero, then their SHA-1,
    /// encrypted), reads: rpgp checks the SHA-1 over the octets as
    /// written, where it sums an unprotected one as it would write it.
    /// Armored or binary, it signs and reads again as kept; a wrong
    /// passphrase is refused as one.
    #[test]
    fn a_protected_secret_beginning_with_a_zero_reads() {
        let (k, bin) = crate::testutil::zero_led_key();
        let bin = crate::testutil::as_gpg_protects(&bin, "hello").unwrap();
        assert_eq!(opened(&bin, "hello").unwrap()[..3], [1, 0, 0]);
        let text = armored(&[Raw(&bin)], BlockType::PrivateKey).unwrap();
        for data in [&bin, &text] {
            let read = PgpKey::from_bytes(data, Some("hello")).unwrap();
            assert_eq!(read.fingerprint(), k.fingerprint());
            let kept = read.armored_secret().unwrap();
            let again = PgpKey::from_bytes(kept.as_bytes(), Some("hello")).unwrap();
            assert_eq!(again.armored_public().unwrap(), k.armored_public().unwrap());
            let e = PgpKey::from_bytes(data, Some("other")).unwrap_err();
            assert!(e.to_string().contains("wrong passphrase"), "{e}");
        }
    }

    /// gpg itself, given such a key under its passphrase, exports it
    /// again so (its secret still 32 octets, the zero first), and that
    /// reads.
    #[test]
    fn a_protected_secret_gpg_exports_beginning_with_a_zero_reads() {
        if !crate::testutil::have("gpg") {
            return;
        }
        let (k, bin) = crate::testutil::zero_led_key();
        let bin = crate::testutil::as_gpg_protects(&bin, "hello").unwrap();
        let (home, files) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let file = files.path().join("key.gpg");
        std::fs::write(&file, &bin).unwrap();
        let gpg = |args: &[&str]| {
            std::process::Command::new("gpg")
                .env("GNUPGHOME", home.path())
                .args(["--batch", "--pinentry-mode", "loopback"])
                .args(["--passphrase", "hello"])
                .args(args)
                .output()
                .unwrap()
        };
        let imported = gpg(&["--import", file.to_str().unwrap()]);
        assert!(imported.status.success(), "{imported:?}");
        let out = gpg(&["--export-secret-keys", &k.fingerprint()]);
        let _ = std::process::Command::new("gpgconf")
            .env("GNUPGHOME", home.path())
            .args(["--kill", "gpg-agent"])
            .output();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(opened(&out.stdout, "hello").unwrap()[..3], [1, 0, 0]);
        let read = PgpKey::from_bytes(&out.stdout, Some("hello")).unwrap();
        assert_eq!(read.fingerprint(), k.fingerprint());
    }

    /// A key gpg made to expire in a day: its expiry, read from its
    /// self-signature (the primary's, its signing subkey's).
    #[test]
    fn expiry_of_a_key_gpg_made() {
        if !crate::testutil::have("gpg") {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let gpg = |args: &[&str]| {
            std::process::Command::new("gpg")
                .env("GNUPGHOME", home.path())
                .args(["--batch", "--pinentry-mode", "loopback", "--passphrase", ""])
                .args(args)
                .output()
                .unwrap()
        };
        let uid = "acme <acme@example.invalid>";
        let made = gpg(&["--quick-gen-key", uid, "ed25519", "sign", "1d"]);
        assert!(made.status.success(), "{made:?}");
        let out = gpg(&["--armor", "--export-secret-keys", uid]);
        let _ = std::process::Command::new("gpgconf")
            .env("GNUPGHOME", home.path())
            .args(["--kill", "gpg-agent"])
            .output();
        let k = PgpKey::from_bytes(&out.stdout, None).unwrap();
        let now = Timestamp::now().as_secs() as i64;
        let left = k.expires().unwrap() - now;
        assert!((86400 - 120..=86400).contains(&left), "{left}");
    }
}
