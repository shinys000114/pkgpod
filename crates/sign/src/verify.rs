// SPDX-License-Identifier: AGPL-3.0-only
//! Verify upstream repository metadata using a configured public certificate.
//! OpenPGP parsing and verification use pgp. The signed-text extraction and
//! key-expiration conventions follow pkgpod fa6741e, crates/formats/deb/src/verify.rs.

use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::types::{KeyDetails, Timestamp, VerifyingKey};

const KEY_LIMIT: usize = 1 << 20;
const SIGNATURE_LIMIT: usize = 256 << 10;
const SIGNATURE_COUNT: usize = 8;
const MESSAGE_LIMIT: usize = 16 << 20;
const BEGIN_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END_KEY: &str = "-----END PGP PUBLIC KEY BLOCK-----";

/// Verify a detached Release.gpg or repomd.xml.asc signature over the
/// supplied metadata. Both binary and ASCII-armored signatures are accepted.
/// A signing subkey identifies its parent certificate in the return value.
pub fn verify_detached(armor: &str, bytes: &[u8], signature: &[u8]) -> Result<String, String> {
    if bytes.len() > MESSAGE_LIMIT || signature.len() > SIGNATURE_LIMIT {
        return Err("repository metadata or signature exceeds verification limits".into());
    }
    let (packets, _) =
        DetachedSignature::from_reader_many(signature).map_err(|_| "invalid detached signature")?;
    let signatures = packets
        .take(SIGNATURE_COUNT + 1)
        .map(|packet| packet.map(|s| s.signature))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid detached signature packet")?;
    verify(armor, &signatures, bytes)
}

/// Return only the verified cleartext of an InRelease, with dash escaping
/// removed and OpenPGP CRLF line endings normalized to LF.
pub fn verify_clear(armor: &str, inrelease: &[u8]) -> Result<(String, Vec<u8>), String> {
    if inrelease.len() > MESSAGE_LIMIT
        || !inrelease.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----")
    {
        return Err("expected a clearsigned InRelease within the verification limit".into());
    }
    let (message, _) = CleartextSignedMessage::from_armor(inrelease)
        .map_err(|_| "invalid clearsigned InRelease")?;
    if message
        .signatures()
        .iter()
        .any(|s| s.typ() != Some(SignatureType::Text))
    {
        return Err("InRelease requires text signatures".into());
    }
    let signed = message.signed_text();
    let fingerprint = verify(armor, message.signatures(), signed.as_bytes())?;
    Ok((fingerprint, signed.replace("\r\n", "\n").into_bytes()))
}

/// Validate the public key even when the current upstream has no signatures.
pub fn check_public_certificate(armor: &str) -> Result<(), String> {
    certificate(armor).map(|_| ())
}

fn certificate(armor: &str) -> Result<SignedPublicKey, String> {
    let armor = armor.trim();
    if armor.len() > KEY_LIMIT
        || !armor.starts_with(BEGIN_KEY)
        || !armor.ends_with(END_KEY)
        || armor.matches(BEGIN_KEY).count() != 1
    {
        return Err("expected one ASCII-armored public certificate".into());
    }
    let (mut keys, _) =
        SignedPublicKey::from_string_many(armor).map_err(|_| "invalid public certificate")?;
    let mut key = keys
        .next()
        .ok_or("missing public certificate")?
        .map_err(|_| "invalid public certificate")?;
    if keys.next().is_some() {
        return Err("expected a single primary certificate".into());
    }
    if !key.details.revocation_signatures.is_empty() {
        return Err("the configured public certificate is revoked".into());
    }
    // Debian archive UIDs carry endorsements by other archive keys. pgp's
    // verify_bindings checks every UID certification as a self-signature.
    // Exclude explicit third-party certifications from both that check and
    // self-signature policy selection. Never infer trust from issuer hints.
    let primary = key.fingerprint();
    for uid in &mut key.details.users {
        uid.signatures.retain(|sig| {
            if !matches!(
                sig.typ(),
                Some(
                    SignatureType::CertGeneric
                        | SignatureType::CertPersona
                        | SignatureType::CertCasual
                        | SignatureType::CertPositive
                )
            ) {
                return true;
            }
            let issuers = sig.issuer_fingerprint();
            issuers.is_empty() || issuers.contains(&&primary)
        });
    }
    // Also checks subkey bindings against the primary and the embedded
    // primary-key binding (back signature) of each signing-capable subkey.
    key.verify_bindings()
        .map_err(|_| "invalid public certificate bindings")?;
    Ok(key)
}

fn current(sig: &Signature, now: Timestamp) -> bool {
    let Some(created) = sig.created() else {
        return false;
    };
    created <= now
        && sig.signature_expiration_time().is_none_or(|duration| {
            duration.as_secs() == 0 || now.as_secs() - created.as_secs() < duration.as_secs()
        })
}

fn active(created: Timestamp, binding: &Signature, now: Timestamp) -> bool {
    created <= now
        && current(binding, now)
        && binding.key_expiration_time().is_none_or(|duration| {
            duration.as_secs() == 0 || now.as_secs() - created.as_secs() < duration.as_secs()
        })
}

fn verifies(
    key: &impl VerifyingKey,
    signatures: &[Signature],
    bytes: &[u8],
    now: Timestamp,
) -> bool {
    signatures.iter().any(|s| {
        matches!(
            s.hash_alg(),
            Some(
                HashAlgorithm::Sha256
                    | HashAlgorithm::Sha384
                    | HashAlgorithm::Sha512
                    | HashAlgorithm::Sha3_256
                    | HashAlgorithm::Sha3_512
            )
        ) && current(s, now)
            && s.created()
                .is_some_and(|created| created >= key.created_at())
            && s.verify(key, bytes).is_ok()
    })
}

fn verify(armor: &str, signatures: &[Signature], bytes: &[u8]) -> Result<String, String> {
    if !(1..=SIGNATURE_COUNT).contains(&signatures.len()) {
        return Err("expected one to eight metadata signatures".into());
    }
    let key = certificate(armor)?;
    let now = Timestamp::now();
    let binding = key
        .details
        .direct_signatures
        .iter()
        .chain(
            key.details
                .users
                .iter()
                .flat_map(|uid| uid.signatures.iter()),
        )
        .filter(|s| {
            matches!(
                s.typ(),
                Some(
                    SignatureType::Key
                        | SignatureType::CertGeneric
                        | SignatureType::CertPersona
                        | SignatureType::CertCasual
                        | SignatureType::CertPositive
                )
            )
        })
        .max_by_key(|s| s.created())
        .filter(|s| active(key.created_at(), s, now))
        .ok_or("certificate has no current self-signature")?;
    let primary = binding.key_flags().sign() && verifies(&key.primary_key, signatures, bytes, now);
    let subkey = || {
        key.public_subkeys.iter().any(|sub| {
            !sub.signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
                && sub
                    .signatures
                    .iter()
                    .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding))
                    .max_by_key(|s| s.created())
                    .is_some_and(|s| s.key_flags().sign() && active(sub.key.created_at(), s, now))
                && verifies(&sub.key, signatures, bytes, now)
        })
    };
    if primary || subkey() {
        Ok(key.fingerprint().to_string().to_ascii_uppercase())
    } else {
        Err("repository metadata has no valid signature from the configured key".into())
    }
}
