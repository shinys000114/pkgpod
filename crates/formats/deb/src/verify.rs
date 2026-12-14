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
    /// primary key; the digest and version of its self-signatures once
    /// apt takes none on any user ID or on the key itself (it falls back
    /// to an older one it takes, unless that has expired); for a primary
    /// key that does not sign, the same of its signing subkeys and their
    /// bindings once apt takes none of them. Other keys' certifications
    /// are none of apt's business (distributions' archive keys carry
    /// many old SHA-1 ones), nor are revocations, subkeys that do not
    /// sign, or keys and subkeys revoked or expired at `now` (Unix
    /// seconds).
    pub fn apt_policy(&self, now: i64) -> Vec<Weak> {
        self.keys
            .iter()
            .flat_map(|k| key_policy(k, now, false))
            .collect()
    }

    /// [`Keyring::apt_policy`] of the server's own keys, whose signing
    /// key is known: the first subkey a signature marks as signing, else
    /// the primary key (as [`crate::sign::PgpKey`] signs). That one
    /// alone is judged, whether or not the primary key or another subkey
    /// could sign; revoked or expired, it is refused from now.
    pub fn apt_policy_own(&self, now: i64) -> Vec<Weak> {
        self.keys
            .iter()
            .flat_map(|k| key_policy(k, now, true))
            .collect()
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

/// What a pkgpod repository's signed state says it is: the document
/// the server signs as an `InRelease` is signed (its `serving::state`),
/// checked here so that a client built without the server checks it.
pub const STATE_TYPE: &str = "pkgpod-state";

/// A state document `doc` checked: signed by a key of `keyring` (armored
/// public keys), of repository `repo`, not expired at `now`, and of a
/// serial at least `serial` where given. What it says, or why not.
pub fn verify_state(
    doc: &[u8],
    keyring: &[u8],
    repo: &str,
    now: i64,
    serial: Option<i64>,
) -> Result<serde_json::Value, String> {
    let kr = Keyring::from_bytes(keyring).map_err(|e| format!("the key does not read: {e}"))?;
    let text = verify_inrelease(&kr, doc)
        .map_err(|e| format!("its signature does not check against the key: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("not a state document: {e}"))?;
    if v["type"] != STATE_TYPE {
        return Err("not a state document".into());
    }
    if v["repo"] != repo {
        return Err(format!("it is the state of {}, not of {repo}", v["repo"]));
    }
    let (Some(s), Some(expires)) = (v["serial"].as_i64(), v["expires"].as_i64()) else {
        return Err("it has no serial or no expiry".into());
    };
    if expires <= now {
        return Err(format!(
            "it expired {} seconds ago: a state held back (the server signs one anew each hour)",
            now - expires
        ));
    }
    if let Some(min) = serial
        && s < min
    {
        return Err(format!(
            "its serial {s} is lower than {min}: an older state served again"
        ));
    }
    Ok(v)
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

/// [`Keyring::apt_policy`] of one key. apt (Sequoia) binds a key, or a
/// subkey, by the newest of its self-signatures that the policy
/// accepts, unless that one has expired: a key holds while one of its
/// user IDs or its direct self-signatures binds it, and signs while it
/// or one of its signing subkeys does. Which of them the upstream signs
/// with is not known here, so the key is refused only once apt refuses
/// every signature it can make; one of the server's own (`ours`), by the
/// key it signs with ([`Keyring::apt_policy_own`]).
fn key_policy(k: &SignedPublicKey, now: i64, ours: bool) -> Vec<Weak> {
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
    let of = |sigs, t| own(k, sigs, t);
    // Revoked, it signs nothing apt takes, whatever its signatures.
    let revoked = of(
        &k.details.revocation_signatures,
        SignatureType::KeyRevocation,
    );
    if !revoked.is_empty() {
        return out;
    }
    // What binds it: its self-signatures on each user ID (revocations
    // bind nothing), and those on the key itself.
    let mut binds = Vec::new();
    for u in &k.details.users {
        let certs = [
            SignatureType::CertGeneric,
            SignatureType::CertPersona,
            SignatureType::CertCasual,
            SignatureType::CertPositive,
        ];
        let certs: Vec<_> = certs
            .into_iter()
            .flat_map(|t| of(&u.signatures, t))
            .collect();
        if !certs.is_empty() {
            let uid = String::from_utf8_lossy(u.id.id());
            binds.push((format!("its self-signature on user ID {uid:?}"), certs));
        }
    }
    let direct = of(&k.details.direct_signatures, SignatureType::Key);
    if !direct.is_empty() {
        binds.push(("its direct self-signature".into(), direct));
    }
    let created = p.created_at();
    let had = !binds.is_empty();
    binds.retain(|(_, b)| newest(b.iter().copied()).is_some_and(|s| !expired(created, s, now)));
    if had && binds.is_empty() {
        // Expired: no matter of policy.
        return out;
    }
    let signs = newest(binds.iter().flat_map(|(_, b)| b.iter().copied()))
        .is_some_and(|s| s.key_flags().sign());
    if let Some((what, from)) = algorithm(p.public_params()) {
        weak(format!("its primary key is {what}"), from, false);
    }
    let refusals: Option<Vec<_>> = binds
        .iter()
        .map(|(it, b)| refused(b, created).map(|(from, what)| (from, format!("{it} is {what}"))))
        .collect();
    let n = binds.len();
    if let Some((from, what)) = refusals.and_then(|r| r.into_iter().max_by_key(|r| r.0)) {
        let what = match n {
            1 => what,
            _ => format!("{what}, and none of its other self-signatures passes either"),
        };
        weak(what, from, true);
    }
    if ours {
        // The subkey it signs with, if any (else the primary, judged).
        let signer = k
            .public_subkeys
            .iter()
            .find(|sub| sub.signatures.iter().any(|s| s.key_flags().sign()));
        if let Some(sub) = signer {
            let id = format!("{:X}", sub.key.fingerprint());
            let b = of(&sub.signatures, SignatureType::SubkeyBinding);
            let created = sub.key.created_at();
            if !of(&sub.signatures, SignatureType::SubkeyRevocation).is_empty() {
                weak(format!("its signing subkey {id} is revoked"), 0, false);
            } else if newest(b.iter().copied()).is_none_or(|l| expired(created, l, now)) {
                let what = format!("the binding of its signing subkey {id} has expired");
                weak(what, 0, true);
            } else {
                if let Some((what, from)) = algorithm(sub.key.public_params()) {
                    weak(format!("its signing subkey {id} is {what}"), from, false);
                }
                if let Some((from, what)) = refused(&b, created) {
                    let what = format!("the binding of its signing subkey {id} is {what}");
                    weak(what, from, true);
                }
            }
        }
        return out;
    }
    if signs {
        return out;
    }
    let mut subs = Vec::new();
    for sub in &k.public_subkeys {
        if !of(&sub.signatures, SignatureType::SubkeyRevocation).is_empty() {
            continue;
        }
        let b = of(&sub.signatures, SignatureType::SubkeyBinding);
        let created = sub.key.created_at();
        let Some(last) = newest(b.iter().copied()) else {
            continue;
        };
        if !last.key_flags().sign() || expired(created, last, now) {
            continue;
        }
        let id = format!("{:X}", sub.key.fingerprint());
        let mut why = Vec::new();
        if let Some((what, from)) = algorithm(sub.key.public_params()) {
            why.push((format!("its signing subkey {id} is {what}"), from, false));
        }
        if let Some((from, what)) = refused(&b, created) {
            let what = format!("the binding of its signing subkey {id} is {what}");
            why.push((what, from, true));
        }
        subs.push(why);
    }
    // Refused once every signing subkey is: told by the last of them.
    let n = subs.len();
    if subs.iter().all(|w| !w.is_empty()) {
        let last = subs.into_iter().max_by_key(|w| w.iter().map(|w| w.1).min());
        for (what, from, resign) in last.unwrap_or_default() {
            let what = match n {
                1 => what,
                _ => format!("{what}, and none of its other signing subkeys passes either"),
            };
            weak(what, from, resign);
        }
    }
    out
}

/// Those of `sigs` of type `t` that `k` made (one that names no issuer
/// is taken for its own): another key's certifications are not apt's
/// concern.
fn own<'a>(k: &SignedPublicKey, sigs: &'a [Signature], t: SignatureType) -> Vec<&'a Signature> {
    let p = &k.primary_key;
    let made = |s: &&Signature| {
        let (fps, ids) = (s.issuer_fingerprint(), s.issuer_key_id());
        (fps.is_empty() && ids.is_empty())
            || fps.iter().any(|f| **f == p.fingerprint())
            || ids.iter().any(|i| **i == p.legacy_key_id())
    };
    let sigs = sigs.iter().filter(|s| s.typ() == Some(t));
    sigs.filter(made).collect()
}

/// When apt comes to refuse what `sigs` bind (a key made at
/// `created`), and the flaw of the best of them then, in words: apt
/// binds it by the newest it accepts, and refuses it once it accepts
/// none or the one it falls back on has expired. None if it never
/// does, or the newest of them has expired by then anyway.
fn refused(sigs: &[&Signature], created: Timestamp) -> Option<(i64, String)> {
    let last = newest(sigs.iter().copied())?;
    let from = |s: &Signature| signature(s).map(|w| what_from(&w));
    let taken = |s: &Signature, t: i64| from(s).is_none_or(|f| f > t);
    let mut times: Vec<i64> = sigs
        .iter()
        .flat_map(|s| [from(s), until(created, s)])
        .flatten()
        .collect();
    times.sort_unstable();
    times.into_iter().find_map(|t| {
        if until(created, last).is_some_and(|u| u <= t) {
            return None;
        }
        let back = newest(sigs.iter().copied().filter(|s| taken(s, t)));
        if back.is_some_and(|s| until(created, s).is_none_or(|u| u > t)) {
            return None;
        }
        let best = sigs
            .iter()
            .filter(|s| !taken(s, t))
            .max_by_key(|s| from(s))?;
        Some((t, signature(best)?))
    })
}

/// The newest of `sigs`, by when each says it was made.
fn newest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| s.created().map_or(0, |t| t.as_secs()))
}

/// When the key made at `created` that binding `b` binds expires, if
/// it says.
fn until(created: Timestamp, b: &Signature) -> Option<i64> {
    b.key_expiration_time()
        .map(|d| i64::from(d.as_secs()))
        .filter(|d| *d > 0)
        .map(|d| i64::from(created.as_secs()) + d)
}

/// Whether the key made at `created` that binding `b` binds has
/// expired by `now`.
fn expired(created: Timestamp, b: &Signature, now: i64) -> bool {
    until(created, b).is_some_and(|u| u <= now)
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
    use pgp::composed::{KeyType, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder};
    use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Duration, Password, SignatureBytes, Tag};

    /// A new secret key of `key_type`, user ID `acme <acme@example.org>`.
    fn key(key_type: KeyType) -> SignedSecretKey {
        let mut p = SecretKeyParamsBuilder::default();
        p.key_type(key_type)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("acme <acme@example.org>".into());
        p.build().unwrap().generate(rsa::rand_core::OsRng).unwrap()
    }

    /// A certification of type `typ` of `signee`'s first user ID by
    /// `signer`, with `hash`, made `at`.
    fn certify(
        signer: &SignedSecretKey,
        signee: &SignedPublicKey,
        typ: SignatureType,
        hash: HashAlgorithm,
        at: u32,
    ) -> Signature {
        let k = &signer.primary_key;
        let mut cfg = SignatureConfig::v4(typ, k.algorithm(), hash);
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

    /// A self-signature of `typ` by `k`, with `hash`, made `at`, with
    /// `more` hashed subpackets. Its signature is made up: the policy
    /// reads the packet alone.
    fn made(
        k: &SignedPublicKey,
        typ: SignatureType,
        hash: HashAlgorithm,
        at: u32,
        more: Vec<SubpacketData>,
    ) -> Signature {
        let p = &k.primary_key;
        let mut cfg = SignatureConfig::v4(typ, p.algorithm(), hash);
        let created = SubpacketData::SignatureCreationTime(Timestamp::from_secs(at));
        let issuer = SubpacketData::IssuerFingerprint(p.fingerprint());
        cfg.hashed_subpackets = [created, issuer]
            .into_iter()
            .chain(more)
            .map(|d| Subpacket::regular(d).unwrap())
            .collect();
        Signature::from_config(cfg, [0, 0], SignatureBytes::Mpis(Vec::new())).unwrap()
    }

    /// Key flags that say a key signs.
    fn signs() -> SubpacketData {
        let mut f = KeyFlags::default();
        f.set_sign(true);
        SubpacketData::KeyFlags(f)
    }

    fn ring(keys: Vec<SignedPublicKey>) -> Keyring {
        Keyring { keys }
    }

    /// A key as pkgpod makes one passes; an RSA key of 2048 bits is
    /// refused from 2030; a self-signature made with SHA-1 is refused
    /// once the user ID has none apt takes (it falls back to an older
    /// one; a new one mends it); a revocation binds nothing, and the
    /// SHA-1 certification another key made is none of apt's concern.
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
        let cert = SignatureType::CertPositive;
        let third = certify(&other, &pk, cert, HashAlgorithm::Sha1, now as u32);
        let mut certified = pk.clone();
        certified.details.users[0].signatures.push(third);
        assert_eq!(
            ring(vec![certified]).apt_policy(now),
            std::slice::from_ref(&rsa)
        );
        // Its own, made with SHA-1 after the one it had: apt takes that
        // one still.
        let sha1 = certify(&sk, &pk, cert, HashAlgorithm::Sha1, now as u32);
        assert_eq!(sha1.hash_alg(), Some(HashAlgorithm::Sha1));
        let mut newer = pk.clone();
        newer.details.users[0].signatures.push(sha1.clone());
        assert_eq!(
            ring(vec![newer]).apt_policy(now),
            std::slice::from_ref(&rsa)
        );
        // Its only one made with SHA-1, a newer SHA-256 revocation
        // besides: refused.
        let revoke = SignatureType::CertRevocation;
        let revoke = certify(&sk, &pk, revoke, HashAlgorithm::Sha256, now as u32 + 1);
        pk.details.users[0].signatures = vec![sha1, revoke];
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

    /// apt takes a key while one of its user IDs is bound by a
    /// self-signature it accepts, and a key whose primary key does not
    /// sign while one of its signing subkeys is; a key revoked or
    /// expired is no matter of policy, and one whose binding apt falls
    /// back on expires is refused from then.
    #[test]
    fn doctor_apt_policy_takes_any_user_id_or_signing_subkey() {
        let now = i64::from(Timestamp::now().as_secs()) + 60;
        let at = now as u32;
        let (sha1, sha256) = (HashAlgorithm::Sha1, HashAlgorithm::Sha256);
        let cert = SignatureType::CertPositive;
        let mut pk = SignedPublicKey::from(key(KeyType::Ed25519Legacy));
        let fpr = format!("{:X}", pk.primary_key.fingerprint());
        let weak = |what: &str, from: i64| Weak {
            key: fpr.clone(),
            what: what.into(),
            from,
            resign: true,
        };
        // A second user ID bound with SHA-1 alone: the first holds it.
        let two = pgp::packet::UserId::from_str(Default::default(), "acme two <two@example.org>");
        let two =
            pgp::types::SignedUser::new(two.unwrap(), vec![made(&pk, cert, sha1, at, vec![])]);
        pk.details.users.push(two);
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), []);
        // Both: refused, told by one.
        pk.details.users[0].signatures = vec![made(&pk, cert, sha1, at, vec![])];
        let both = weak(
            "its self-signature on user ID \"acme two <two@example.org>\" is made with SHA-1, and none of its other self-signatures passes either",
            cutoff::SHA1,
        );
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), [both]);
        // Revoked by itself, or expired: no matter of policy.
        let mut revoked = pk.clone();
        let revocation = made(&pk, SignatureType::KeyRevocation, sha256, at, vec![]);
        revoked.details.revocation_signatures.push(revocation);
        assert_eq!(ring(vec![revoked]).apt_policy(now), []);
        let mut expired = pk.clone();
        let created = i64::from(pk.primary_key.created_at().as_secs());
        let lasts = |until: i64| {
            SubpacketData::KeyExpirationTime(Duration::from_secs((until - created) as u32))
        };
        expired.details.users.truncate(1);
        expired.details.users[0].signatures = vec![made(&pk, cert, sha1, at, vec![lasts(now - 1)])];
        assert_eq!(ring(vec![expired.clone()]).apt_policy(now), []);
        // A SHA-256 one made before it, which expires tomorrow: taken
        // until then.
        let tomorrow = now + 86_400;
        let older = made(&pk, cert, sha256, at - 30, vec![lasts(tomorrow)]);
        expired.details.users[0].signatures = vec![older, made(&pk, cert, sha1, at, vec![])];
        let then = weak(
            "its self-signature on user ID \"acme <acme@example.org>\" is made with SHA-1",
            tomorrow,
        );
        assert_eq!(ring(vec![expired]).apt_policy(now), [then]);

        // Signing subkeys of a primary key that does not.
        let sub = || {
            let mut s = SubkeyParamsBuilder::default();
            s.key_type(KeyType::Ed25519Legacy).can_sign(true);
            s.build().unwrap()
        };
        let mut p = SecretKeyParamsBuilder::default();
        p.key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .primary_user_id("acme <acme@example.org>".into())
            .subkey(sub())
            .subkey(sub());
        let sk = p.build().unwrap().generate(rsa::rand_core::OsRng).unwrap();
        let mut pk = SignedPublicKey::from(sk);
        let fpr = format!("{:X}", pk.primary_key.fingerprint());
        let ids: Vec<String> = (pk.public_subkeys.iter())
            .map(|s| format!("{:X}", s.key.fingerprint()))
            .collect();
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), []);
        let binding = made(&pk, SignatureType::SubkeyBinding, sha1, at, vec![signs()]);
        pk.public_subkeys[0].signatures = vec![binding.clone()];
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), []);
        pk.public_subkeys[1].signatures = vec![binding.clone()];
        let sub = |i: usize, more: &str| Weak {
            key: fpr.clone(),
            what: format!(
                "the binding of its signing subkey {} is made with SHA-1{more}",
                ids[i]
            ),
            from: cutoff::SHA1,
            resign: true,
        };
        let more = ", and none of its other signing subkeys passes either";
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), [sub(1, more)]);
        let revocation = made(&pk, SignatureType::SubkeyRevocation, sha256, at, vec![]);
        pk.public_subkeys[1].signatures.push(revocation);
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), [sub(0, "")]);
        // A primary key that signs signs for it.
        let sign = made(&pk, cert, sha256, at, vec![signs()]);
        pk.details.users[0].signatures.push(sign);
        assert_eq!(ring(vec![pk.clone()]).apt_policy(now), []);
        // The server's own key signs with its first signing subkey
        // alone: its weak binding fails it, whatever else could sign.
        assert_eq!(ring(vec![pk.clone()]).apt_policy_own(now), [sub(0, "")]);
        pk.public_subkeys[0].signatures = vec![made(
            &pk,
            SignatureType::SubkeyBinding,
            sha256,
            at,
            vec![signs()],
        )];
        assert_eq!(ring(vec![pk.clone()]).apt_policy_own(now), []);
        // Revoked, it signs nothing apt takes.
        let revocation = made(&pk, SignatureType::SubkeyRevocation, sha256, at, vec![]);
        pk.public_subkeys[0].signatures.push(revocation);
        let revoked = Weak {
            key: fpr.clone(),
            what: format!("its signing subkey {} is revoked", ids[0]),
            from: 0,
            resign: false,
        };
        assert_eq!(ring(vec![pk]).apt_policy_own(now), [revoked]);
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
