// SPDX-License-Identifier: AGPL-3.0-only

//! Verifying upstream `InRelease` / `Release.gpg` signatures in-process
//! (rpgp), against a keyring given as armored or binary OpenPGP data.

use std::path::Path;

use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{Signature, SignatureType, SignatureVersion};
use pgp::types::{KeyDetails, KeyVersion, PublicParams, Timestamp};
use rsa::traits::PublicKeyParts as _;

use crate::Error;

/// Public keys trusted for one source.
#[derive(Debug, Clone)]
pub struct Keyring {
    keys: Vec<SignedPublicKey>,
}

impl Keyring {
    /// Parses one or more public keys (armored or binary).
    pub fn from_bytes(data: &[u8]) -> Result<Self, Error> {
        let (iter, _) = SignedPublicKey::from_reader_many(data)
            .map_err(|e| Error::Verify(format!("reading keyring: {e}")))?;
        let keys = iter
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::Verify(format!("reading keyring: {e}")))?;
        if keys.is_empty() {
            return Err(Error::Verify("keyring contains no public keys".into()));
        }
        Ok(Self { keys })
    }

    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let data = std::fs::read(path).map_err(|e| Error::io(path, e))?;
        Self::from_bytes(&data).map_err(|e| e.context(path))
    }

    /// What of each key apt's signature policy refuses, or will refuse
    /// ([`Weak`]): a key of version 3; the algorithm and size of the
    /// primary key and of each signing subkey; the digest and version of
    /// the newest self-signature on each user ID, on the key itself and
    /// binding each signing subkey. Other keys' certifications are
    /// none of apt's business (distributions' archive keys carry many
    /// old SHA-1 ones), nor are subkeys that do not sign, or that are
    /// revoked or expired at `now` (Unix seconds).
    pub fn apt_policy(&self, now: i64) -> Vec<Weak> {
        self.keys.iter().flat_map(|k| key_policy(k, now)).collect()
    }

    /// True if `primary` or `sub` accepts any key of the ring.
    fn verifies(
        &self,
        primary: impl Fn(&SignedPublicKey) -> bool,
        sub: impl Fn(&SignedPublicSubKey) -> bool,
    ) -> bool {
        self.keys
            .iter()
            .any(|k| primary(k) || k.public_subkeys.iter().any(&sub))
    }
}

/// Verifies a clearsigned `InRelease` and returns the signed text itself
/// (with `\n` line endings), never a separately read file.
pub fn verify_inrelease(keyring: &Keyring, data: &[u8]) -> Result<String, Error> {
    let text =
        std::str::from_utf8(data).map_err(|_| Error::Verify("InRelease is not UTF-8".into()))?;
    let (msg, _) = CleartextSignedMessage::from_string(text)
        .map_err(|e| Error::Verify(format!("not a clearsigned message: {e}")))?;
    if !keyring.verifies(|k| msg.verify(k).is_ok(), |s| msg.verify(s).is_ok()) {
        return Err(Error::Verify("no signature made by a trusted key".into()));
    }
    let mut signed = msg.signed_text().replace("\r\n", "\n");
    if !signed.ends_with('\n') {
        signed.push('\n');
    }
    Ok(signed)
}

/// The signed text of a clearsigned `InRelease` without checking the
/// signature, for sources explicitly configured as insecure.
pub fn inrelease_text_unverified(data: &[u8]) -> Result<String, Error> {
    let text =
        std::str::from_utf8(data).map_err(|_| Error::Verify("InRelease is not UTF-8".into()))?;
    let (msg, _) = CleartextSignedMessage::from_string(text)
        .map_err(|e| Error::Verify(format!("not a clearsigned message: {e}")))?;
    let mut signed = msg.signed_text().replace("\r\n", "\n");
    if !signed.ends_with('\n') {
        signed.push('\n');
    }
    Ok(signed)
}

/// Verifies a detached `Release.gpg` over `data`.
pub fn verify_detached(keyring: &Keyring, data: &[u8], signature: &[u8]) -> Result<(), Error> {
    let (iter, _) = DetachedSignature::from_reader_many(signature)
        .map_err(|e| Error::Verify(format!("reading signature: {e}")))?;
    let sigs = iter
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::Verify(format!("reading signature: {e}")))?;
    let ok = sigs.iter().any(|sig| {
        keyring.verifies(
            |k| sig.verify(k, data).is_ok(),
            |s| sig.verify(s, data).is_ok(),
        )
    });
    if ok {
        Ok(())
    } else {
        Err(Error::Verify("no signature made by a trusted key".into()))
    }
}

/// Something of a key that apt refuses ([`Keyring::apt_policy`]), or
/// will refuse from a date: apt (3.0 and later) checks signatures by
/// Sequoia's policy with its own cut-off dates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weak {
    /// The key's fingerprint, upper-case hex.
    pub key: String,
    /// What is weak, in words: `its self-signature on user ID "a" is
    /// made with SHA-1`.
    pub what: String,
    /// When apt began, or begins, to refuse it (Unix seconds; 0: it
    /// never reads it).
    pub from: i64,
    /// Whether new self-signatures mend it (a digest, a signature's
    /// version); otherwise only another key does (an algorithm, a key's
    /// size or version).
    pub resign: bool,
}

/// apt's cut-off dates (its default Sequoia configuration, with
/// Sequoia's own for what that does not name), in Unix seconds.
mod cutoff {
    /// MD5.
    pub const MD5: i64 = 854_755_200; // 1997-02-01
    /// RIPEMD-160.
    pub const RIPEMD160: i64 = 1_359_676_800; // 2013-02-01
    /// RSA under 2048 bits, ElGamal.
    pub const RSA1024: i64 = 1_391_212_800; // 2014-02-01
    /// DSA of any size.
    pub const DSA: i64 = 1_706_745_600; // 2024-02-01
    /// SHA-1 in self-signatures (second preimage resistance), SHA-224,
    /// version 3 signatures.
    pub const SHA1: i64 = 1_769_904_000; // 2026-02-01
    /// ECDSA on the Brainpool curves.
    pub const BRAINPOOL: i64 = 1_832_976_000; // 2028-02-01
    /// RSA under 3072 bits.
    pub const RSA2048: i64 = 1_896_134_400; // 2030-02-01
}

/// [`Keyring::apt_policy`] of one key.
fn key_policy(k: &SignedPublicKey, now: i64) -> Vec<Weak> {
    let p = &k.primary_key;
    let key = format!("{:X}", p.fingerprint());
    let mut out = Vec::new();
    let mut weak = |what: String, from: i64, resign: bool| {
        out.push(Weak {
            key: key.clone(),
            what,
            from,
            resign,
        })
    };
    if matches!(p.version(), KeyVersion::V2 | KeyVersion::V3) {
        // Its signatures are of version 3 too.
        weak("a version 3 key".into(), 0, false);
        return out;
    }
    if let Some((what, from)) = algorithm(p.public_params()) {
        weak(format!("its primary key is {what}"), from, false);
    }
    // Its own signatures (one that names no issuer is taken for its
    // own): another key's certifications are not apt's concern.
    let own = |s: &&Signature| {
        let (fps, ids) = (s.issuer_fingerprint(), s.issuer_key_id());
        (fps.is_empty() && ids.is_empty())
            || fps.iter().any(|f| **f == p.fingerprint())
            || ids.iter().any(|i| **i == p.legacy_key_id())
    };
    for u in &k.details.users {
        let certs = u
            .signatures
            .iter()
            .filter(own)
            .filter(|s| s.is_certification());
        if let Some(what) = newest(certs).and_then(signature) {
            let uid = String::from_utf8_lossy(u.id.id());
            weak(
                format!("its self-signature on user ID {uid:?} is {what}"),
                what_from(&what),
                true,
            );
        }
    }
    let direct = k.details.direct_signatures.iter().filter(own);
    let direct = direct.filter(|s| s.typ() == Some(SignatureType::Key));
    if let Some(what) = newest(direct).and_then(signature) {
        weak(
            format!("its direct self-signature is {what}"),
            what_from(&what),
            true,
        );
    }
    for sub in &k.public_subkeys {
        let revoked = sub
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation));
        let bindings = sub.signatures.iter().filter(own);
        let bindings = bindings.filter(|s| s.typ() == Some(SignatureType::SubkeyBinding));
        let Some(b) = newest(bindings) else {
            continue;
        };
        if revoked || !b.key_flags().sign() || expired(sub.key.created_at(), b, now) {
            continue;
        }
        let id = format!("{:X}", sub.key.fingerprint());
        if let Some((what, from)) = algorithm(sub.key.public_params()) {
            weak(format!("its signing subkey {id} is {what}"), from, false);
        }
        if let Some(what) = signature(b) {
            weak(
                format!("the binding of its signing subkey {id} is {what}"),
                what_from(&what),
                true,
            );
        }
    }
    out
}

/// The newest of `sigs`, by when each says it was made.
fn newest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| s.created().map_or(0, |t| t.as_secs()))
}

/// Whether the component made at `created` that binding `b` binds has
/// expired by `now`.
fn expired(created: Timestamp, b: &Signature, now: i64) -> bool {
    b.key_expiration_time()
        .map(|d| i64::from(d.as_secs()))
        .filter(|d| *d > 0)
        .is_some_and(|d| i64::from(created.as_secs()) + d <= now)
}

/// What of self-signature `s` apt refuses, in words (`made with
/// SHA-1`, `a version 3 signature`), or None.
fn signature(s: &Signature) -> Option<String> {
    if matches!(s.version(), SignatureVersion::V2 | SignatureVersion::V3) {
        return Some("a version 3 signature".into());
    }
    let h = match s.hash_alg()? {
        HashAlgorithm::Md5 => "MD5",
        HashAlgorithm::Ripemd160 => "RIPEMD-160",
        HashAlgorithm::Sha1 => "SHA-1",
        HashAlgorithm::Sha224 => "SHA-224",
        _ => return None,
    };
    Some(format!("made with {h}"))
}

/// When apt refuses what [`signature`] said.
fn what_from(what: &str) -> i64 {
    match what {
        "made with MD5" => cutoff::MD5,
        "made with RIPEMD-160" => cutoff::RIPEMD160,
        _ => cutoff::SHA1,
    }
}

/// What of a key's algorithm and size apt refuses, and from when: RSA
/// under 3072 bits, DSA, ElGamal, ECDSA on a Brainpool curve.
fn algorithm(p: &PublicParams) -> Option<(String, i64)> {
    match p {
        PublicParams::RSA(r) => {
            let bits = r.key.n().bits();
            let from = match bits {
                b if b < 2048 => cutoff::RSA1024,
                b if b < 3072 => cutoff::RSA2048,
                _ => return None,
            };
            Some((format!("RSA of {bits} bits"), from))
        }
        PublicParams::DSA(_) => Some(("DSA".into(), cutoff::DSA)),
        PublicParams::Elgamal(_) => Some(("ElGamal".into(), cutoff::RSA1024)),
        PublicParams::ECDSA(e) => {
            let c = e.curve();
            let brainpool = matches!(
                c,
                ECCCurve::BrainpoolP256r1 | ECCCurve::BrainpoolP384r1 | ECCCurve::BrainpoolP512r1
            );
            brainpool.then(|| (format!("ECDSA on {}", c.name()), cutoff::BRAINPOOL))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{KeyType, SecretKeyParamsBuilder, SignedSecretKey};
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Password, Tag};

    /// A new secret key of `key_type`, user ID `acme <acme@example.org>`.
    fn key(key_type: KeyType) -> SignedSecretKey {
        let mut p = SecretKeyParamsBuilder::default();
        p.key_type(key_type)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("acme <acme@example.org>".into());
        p.build().unwrap().generate(rsa::rand_core::OsRng).unwrap()
    }

    /// A certification of `signee`'s first user ID by `signer`, with
    /// `hash`, made `at`.
    fn certify(
        signer: &SignedSecretKey,
        signee: &SignedPublicKey,
        hash: HashAlgorithm,
        at: u32,
    ) -> Signature {
        let k = &signer.primary_key;
        let mut cfg = SignatureConfig::v4(SignatureType::CertPositive, k.algorithm(), hash);
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                at,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(k.fingerprint())).unwrap(),
        ];
        let uid = &signee.details.users[0].id;
        cfg.sign_certification_third_party(
            k,
            &Password::empty(),
            &signee.primary_key,
            Tag::UserId,
            uid,
        )
        .unwrap()
    }

    fn ring(keys: Vec<SignedPublicKey>) -> Keyring {
        Keyring { keys }
    }

    /// A key as pkgpod makes one passes; an RSA key of 2048 bits is
    /// refused from 2030; a newest self-signature made with SHA-1 is
    /// refused (a new one mends it), and the SHA-1 certification
    /// another key made is none of apt's concern.
    #[test]
    fn doctor_apt_policy_reads_self_signatures_and_algorithms() {
        // After the keys' own self-signatures, made now.
        let now = i64::from(Timestamp::now().as_secs()) + 60;
        let ed = SignedPublicKey::from(key(KeyType::Ed25519Legacy));
        assert_eq!(ring(vec![ed.clone()]).apt_policy(now), []);

        let sk = key(KeyType::Rsa(2048));
        let mut pk = SignedPublicKey::from(sk.clone());
        let fpr = format!("{:X}", pk.primary_key.fingerprint());
        let rsa = Weak {
            key: fpr.clone(),
            what: "its primary key is RSA of 2048 bits".into(),
            from: cutoff::RSA2048,
            resign: false,
        };
        assert_eq!(
            ring(vec![pk.clone()]).apt_policy(now),
            std::slice::from_ref(&rsa)
        );
        // Another key's SHA-1 certification, the newest: not counted.
        let other = key(KeyType::Rsa(2048));
        let third = certify(&other, &pk, HashAlgorithm::Sha1, now as u32);
        let mut certified = pk.clone();
        certified.details.users[0].signatures.push(third);
        assert_eq!(
            ring(vec![certified]).apt_policy(now),
            std::slice::from_ref(&rsa)
        );
        // Its own, made with SHA-1 after the one it had: refused.
        let sha1 = certify(&sk, &pk, HashAlgorithm::Sha1, now as u32);
        assert_eq!(sha1.hash_alg(), Some(HashAlgorithm::Sha1));
        pk.details.users[0].signatures.push(sha1);
        let found = ring(vec![pk.clone(), ed]).apt_policy(now);
        let weak = Weak {
            key: fpr,
            what: "its self-signature on user ID \"acme <acme@example.org>\" is made with SHA-1"
                .into(),
            from: cutoff::SHA1,
            resign: true,
        };
        assert_eq!(found, [rsa, weak]);
        // Read from its armored form as a mirror's keyring holds it.
        let armored = pk.to_armored_string(Default::default()).unwrap();
        let again = Keyring::from_bytes(armored.as_bytes()).unwrap();
        assert_eq!(again.apt_policy(now), found);
    }

    #[test]
    fn doctor_apt_policy_cutoffs_are_the_first_of_february() {
        for (t, day) in [
            (cutoff::MD5, "1997-02-01"),
            (cutoff::RIPEMD160, "2013-02-01"),
            (cutoff::RSA1024, "2014-02-01"),
            (cutoff::DSA, "2024-02-01"),
            (cutoff::SHA1, "2026-02-01"),
            (cutoff::BRAINPOOL, "2028-02-01"),
            (cutoff::RSA2048, "2030-02-01"),
        ] {
            let d = time::OffsetDateTime::from_unix_timestamp(t).unwrap();
            let shown = d
                .format(time::macros::format_description!("[year]-[month]-[day]"))
                .unwrap();
            assert_eq!(shown, day);
            assert_eq!((d.hour(), d.minute(), d.second()), (0, 0, 0));
        }
    }
}
