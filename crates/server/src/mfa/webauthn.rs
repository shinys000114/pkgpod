// SPDX-License-Identifier: AGPL-3.0-only

//! Security keys and passkeys (WebAuthn) as a second factor: the
//! options a page hands to `navigator.credentials.create()` and
//! `.get()`, and the checks of what the browser sends back.
//!
//! Registration (`register`): clientDataJSON of type `webauthn.create`
//! with the challenge given and the console's origin; the attestation
//! object's authenticator data for the server's RP ID, the user present,
//! and a credential with its COSE public key. The server asks for
//! attestation "none", so any format is taken and no attestation
//! statement is checked: who made the key is not known, only that the
//! same key signs later.
//!
//! Assertion (`assert`): clientDataJSON of type `webauthn.get`, the same
//! checks of authenticator data, and the signature of authenticatorData
//! followed by the SHA-256 of clientDataJSON, by the key registered. The
//! signature counter must grow unless the key keeps none (0 both times):
//! a counter that goes back means a copied key.
//!
//! Algorithms: ES256 (-7, P-256, a DER signature), EdDSA (-8, Ed25519)
//! and RS256 (-257, RSA PKCS#1 v1.5 with SHA-256, 2048 bits at least).
//! User verification (a PIN or a fingerprint) is not asked for: the
//! password was the first factor.
//!
//! Binary values in the options are base64url without padding, the
//! form `PublicKeyCredential.parseCreationOptionsFromJSON()` and
//! `parseRequestOptionsFromJSON()` take.

use base64::Engine as _;
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value as Json, json};
use sha2::{Digest as _, Sha256};

use super::cbor::{self, Value};

/// The relying party: the server as the browser knows it, from the
/// console's address. `id` is its host name (`pkgpod.example.org`),
/// `origin` its scheme, host and port as browsers write an origin
/// (`https://pkgpod.example.org`, no path, no slash at the end).
#[derive(Debug, Clone, Copy)]
pub struct Rp<'a> {
    pub id: &'a str,
    pub origin: &'a str,
}

/// A key just registered, to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    /// The credential ID the browser names the key by.
    pub credential: Vec<u8>,
    /// The COSE_Key, as the authenticator sent it.
    pub public_key: Vec<u8>,
    /// Its COSE algorithm: ES256, EDDSA or RS256.
    pub alg: i64,
    pub sign_count: u32,
}

/// A key as stored, to check an assertion with.
#[derive(Debug, Clone, Copy)]
pub struct StoredKey<'a> {
    pub public_key: &'a [u8],
    pub alg: i64,
    pub sign_count: u32,
}

/// COSE algorithm identifiers (IANA's COSE Algorithms registry).
pub const ES256: i64 = -7;
pub const EDDSA: i64 = -8;
pub const RS256: i64 = -257;

/// How long the browser waits for the key, in milliseconds.
const TIMEOUT_MS: u32 = 120_000;
/// The shortest RSA modulus taken, in bytes (2048 bits).
const RSA_MIN: usize = 256;
/// The longest credential ID (WebAuthn Level 3).
const CREDENTIAL_MAX: usize = 1023;

// Flags of authenticator data.
const UP: u8 = 0x01;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// A new challenge: 32 random bytes in base64url.
pub fn challenge() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}

/// Options for `navigator.credentials.create()`: a key for the user
/// `user_handle` (an opaque ID of the user, at most 64 bytes) named
/// `user_name`, not one of the keys in `exclude` (their credential
/// IDs), attestation "none", ES256, EdDSA or RS256.
pub fn creation_options(
    rp_name: &str,
    rp_id: &str,
    user_handle: &[u8],
    user_name: &str,
    challenge: &str,
    exclude: &[Vec<u8>],
) -> Json {
    let params: Vec<Json> = [ES256, EDDSA, RS256]
        .iter()
        .map(|alg| json!({"type": "public-key", "alg": alg}))
        .collect();
    json!({
        "rp": {"name": rp_name, "id": rp_id},
        "user": {"id": B64.encode(user_handle), "name": user_name, "displayName": user_name},
        "challenge": challenge,
        "pubKeyCredParams": params,
        "timeout": TIMEOUT_MS,
        "excludeCredentials": descriptors(exclude),
        "authenticatorSelection": {
            "residentKey": "discouraged",
            "requireResidentKey": false,
            "userVerification": "discouraged",
        },
        "attestation": "none",
    })
}

/// Options for `navigator.credentials.get()`: one of the keys in
/// `allow` (the user's credential IDs).
pub fn request_options(rp_id: &str, challenge: &str, allow: &[Vec<u8>]) -> Json {
    json!({
        "challenge": challenge,
        "rpId": rp_id,
        "allowCredentials": descriptors(allow),
        "timeout": TIMEOUT_MS,
        "userVerification": "discouraged",
    })
}

fn descriptors(ids: &[Vec<u8>]) -> Vec<Json> {
    ids.iter()
        .map(|id| json!({"type": "public-key", "id": B64.encode(id)}))
        .collect()
}

/// Checks a registration (the browser's `response.clientDataJSON` and
/// `response.attestationObject`) against the challenge it answers.
pub fn register(
    rp: &Rp,
    challenge: &str,
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<NewKey, String> {
    client_data(rp, challenge, client_data_json, "webauthn.create")?;
    let att = cbor::read_all(attestation_object)
        .map_err(|e| format!("the attestation object is not CBOR: {e}"))?;
    let text = |k: &str| att.get(&Value::Text(k));
    if text("fmt").and_then(Value::as_text).is_none()
        || !matches!(text("attStmt"), Some(Value::Map(_)))
    {
        return Err("the attestation object lacks its format or statement".into());
    }
    let data = text("authData")
        .and_then(Value::as_bytes)
        .ok_or("the attestation object holds no authenticator data")?;
    let ad = auth_data(rp, data)?;
    let Some((credential, public_key)) = ad.attested else {
        return Err("the security key sent no credential".into());
    };
    let (alg, _) = cose_key(public_key)?;
    Ok(NewKey {
        credential: credential.to_vec(),
        public_key: public_key.to_vec(),
        alg,
        sign_count: ad.sign_count,
    })
}

/// Checks an assertion (the browser's `response.clientDataJSON`,
/// `response.authenticatorData` and `response.signature`) by `key`
/// against the challenge it answers: the key's new signature count.
pub fn assert(
    rp: &Rp,
    challenge: &str,
    key: &StoredKey,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<u32, String> {
    client_data(rp, challenge, client_data_json, "webauthn.get")?;
    let ad = auth_data(rp, authenticator_data)?;
    let (alg, public) = cose_key(key.public_key)?;
    if alg != key.alg {
        return Err(format!(
            "the stored key is of algorithm {alg}, not {}",
            key.alg
        ));
    }
    let mut signed = authenticator_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    if !public.verifies(&signed, signature) {
        return Err("the security key's signature does not match".into());
    }
    if (key.sign_count != 0 || ad.sign_count != 0) && ad.sign_count <= key.sign_count {
        return Err(format!(
            "the security key's counter went back ({} after {}): it may have been copied",
            ad.sign_count, key.sign_count
        ));
    }
    Ok(ad.sign_count)
}

/// Checks clientDataJSON: its type, the challenge and the origin.
fn client_data(rp: &Rp, challenge: &str, json: &[u8], kind: &str) -> Result<(), String> {
    let decode = |s: &str| B64.decode(s.trim_end_matches('=')).ok();
    // An empty or short challenge is none: never match on it.
    let want = decode(challenge)
        .filter(|c| c.len() >= 16)
        .ok_or("no challenge is in flight")?;
    let v: Json =
        serde_json::from_slice(json).map_err(|_| "the client data is not JSON".to_string())?;
    if v["type"].as_str() != Some(kind) {
        return Err(format!("the client data is not of type {kind}"));
    }
    let got = v["challenge"]
        .as_str()
        .and_then(decode)
        .ok_or("the client data holds no challenge")?;
    if !super::same(&got, &want) {
        return Err("the security key answered another challenge".into());
    }
    if v["origin"].as_str() != Some(rp.origin) {
        return Err(format!("the security key was not used on {}", rp.origin));
    }
    if v["crossOrigin"].as_bool() == Some(true) {
        return Err("the security key was used in another site's frame".into());
    }
    Ok(())
}

/// What authenticator data says, checked for the RP: its counter, and
/// the credential ID and COSE key when one is attested.
struct AuthData<'a> {
    sign_count: u32,
    attested: Option<(&'a [u8], &'a [u8])>,
}

fn auth_data<'a>(rp: &Rp, b: &'a [u8]) -> Result<AuthData<'a>, String> {
    const SHORT: &str = "the authenticator data is cut short";
    if b.len() < 37 {
        return Err(SHORT.into());
    }
    if b[..32] != Sha256::digest(rp.id.as_bytes())[..] {
        return Err(format!(
            "the security key answered for another site than {}",
            rp.id
        ));
    }
    let flags = b[32];
    if flags & UP == 0 {
        return Err("the security key was not touched (user not present)".into());
    }
    let sign_count = u32::from_be_bytes([b[33], b[34], b[35], b[36]]);
    let mut rest = &b[37..];
    let mut attested = None;
    if flags & AT != 0 {
        // AAGUID (16 bytes), the credential ID's length, the ID, the key.
        let (len, after) = match rest.get(16..18) {
            Some(l) => (usize::from(u16::from_be_bytes([l[0], l[1]])), &rest[18..]),
            None => return Err(SHORT.into()),
        };
        if len == 0 || len > CREDENTIAL_MAX || after.len() < len {
            return Err("the credential ID is empty, too long or cut short".into());
        }
        let (credential, after) = after.split_at(len);
        let (_, after_key) =
            cbor::read(after).map_err(|e| format!("the credential's key is not CBOR: {e}"))?;
        attested = Some((credential, &after[..after.len() - after_key.len()]));
        rest = after_key;
    }
    if flags & ED != 0 {
        match cbor::read(rest) {
            Ok((Value::Map(_), after)) => rest = after,
            _ => return Err("the authenticator data's extensions are not a CBOR map".into()),
        }
    }
    if !rest.is_empty() {
        return Err(format!(
            "{} bytes follow the authenticator data",
            rest.len()
        ));
    }
    Ok(AuthData {
        sign_count,
        attested,
    })
}

/// A public key that checks signatures.
enum Public {
    Es256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rs256(rsa::RsaPublicKey),
}

impl Public {
    fn verifies(&self, signed: &[u8], sig: &[u8]) -> bool {
        match self {
            Public::Es256(k) => der_signature(sig)
                .and_then(|rs| p256::ecdsa::Signature::from_slice(&rs).ok())
                .is_some_and(|s| k.verify_prehash(&Sha256::digest(signed), &s).is_ok()),
            Public::Ed25519(k) => ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| k.verify_strict(signed, &s).is_ok()),
            Public::Rs256(k) => {
                let scheme = rsa::Pkcs1v15Sign {
                    hash_len: Some(32),
                    prefix: crate::auth::rsa_key::SHA256_PREFIX.into(),
                };
                k.verify(scheme, &Sha256::digest(signed), sig).is_ok()
            }
        }
    }
}

/// A COSE_Key (RFC 9052 and 9053): its algorithm and the key, refused
/// unless it is a well-formed key of an algorithm taken here.
fn cose_key(bytes: &[u8]) -> Result<(i64, Public), String> {
    let key = cbor::read_all(bytes).map_err(|e| format!("the public key is not CBOR: {e}"))?;
    let int = |label: i128| key.get(&Value::Int(label)).and_then(Value::as_int);
    let bytes = |label: i128| key.get(&Value::Int(label)).and_then(Value::as_bytes);
    let bad = |what: &str| format!("the security key's {what} public key is malformed");
    // Labels: 1 kty, 3 alg; -1 crv (or n), -2 x (or e), -3 y.
    let alg = int(3).ok_or("the public key names no algorithm")?;
    let alg = i64::try_from(alg).unwrap_or(i64::MIN);
    let public = match alg {
        ES256 => {
            let (Some(2), Some(1), Some(x), Some(y)) = (int(1), int(-1), bytes(-2), bytes(-3))
            else {
                return Err(bad("ES256"));
            };
            if x.len() != 32 || y.len() != 32 {
                return Err(bad("ES256"));
            }
            let point = p256::EncodedPoint::from_affine_coordinates(
                p256::FieldBytes::from_slice(x),
                p256::FieldBytes::from_slice(y),
                false,
            );
            Public::Es256(
                p256::ecdsa::VerifyingKey::from_encoded_point(&point).map_err(|_| bad("ES256"))?,
            )
        }
        EDDSA => {
            let (Some(1), Some(6), Some(x)) = (int(1), int(-1), bytes(-2)) else {
                return Err(bad("EdDSA"));
            };
            let x: &[u8; 32] = x.try_into().map_err(|_| bad("EdDSA"))?;
            Public::Ed25519(ed25519_dalek::VerifyingKey::from_bytes(x).map_err(|_| bad("EdDSA"))?)
        }
        RS256 => {
            let (Some(3), Some(n), Some(e)) = (int(1), bytes(-1), bytes(-2)) else {
                return Err(bad("RS256"));
            };
            let k = rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(n),
                rsa::BigUint::from_bytes_be(e),
            )
            .map_err(|_| bad("RS256"))?;
            if k.size() < RSA_MIN {
                return Err("the security key's RSA key is shorter than 2048 bits".into());
            }
            Public::Rs256(k)
        }
        _ => {
            return Err(format!(
                "security keys of COSE algorithm {alg} are not supported (ES256, EdDSA and RS256 are)"
            ));
        }
    };
    Ok((alg, public))
}

/// An ECDSA signature in DER (a SEQUENCE of the INTEGERs r and s), as
/// WebAuthn sends ES256's, as the 64 bytes r || s.
fn der_signature(der: &[u8]) -> Option<[u8; 64]> {
    fn integer(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&tag, b) = b.split_first()?;
        let (&len, b) = b.split_first()?;
        let len = usize::from(len);
        if tag != 0x02 || len == 0 || len > b.len() || b[0] & 0x80 != 0 {
            return None;
        }
        let (int, rest) = b.split_at(len);
        let start = int.iter().position(|&x| x != 0).unwrap_or(int.len());
        let int = &int[start..];
        (int.len() <= 32).then_some((int, rest))
    }
    let (&tag, b) = der.split_first()?;
    let (&len, b) = b.split_first()?;
    if tag != 0x30 || usize::from(len) != b.len() {
        return None;
    }
    let (r, b) = integer(b)?;
    let (s, b) = integer(b)?;
    if !b.is_empty() {
        return None;
    }
    let mut out = [0u8; 64];
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use base64::Engine as _;
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;
    use sha2::{Digest as _, Sha256};

    use super::{
        B64, EDDSA, ES256, NewKey, RS256, Rp, StoredKey, assert, challenge, creation_options,
        register, request_options,
    };

    const RP: Rp = Rp {
        id: "pkgpod.example.org",
        origin: "https://pkgpod.example.org",
    };

    // ---- a CBOR writer, for what a fake authenticator sends ----

    enum C {
        Int(i64),
        Bytes(Vec<u8>),
        Text(&'static str),
        Map(Vec<(C, C)>),
    }

    fn head(major: u8, n: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend([m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend((n as u16).to_be_bytes());
            }
            _ => {
                out.push(m | 26);
                out.extend((n as u32).to_be_bytes());
            }
        }
    }

    fn enc(c: &C, out: &mut Vec<u8>) {
        match c {
            C::Int(n) if *n >= 0 => head(0, *n as u64, out),
            C::Int(n) => head(1, (-1 - *n) as u64, out),
            C::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend(b);
            }
            C::Text(t) => {
                head(3, t.len() as u64, out);
                out.extend(t.as_bytes());
            }
            C::Map(pairs) => {
                head(5, pairs.len() as u64, out);
                for (k, v) in pairs {
                    enc(k, out);
                    enc(v, out);
                }
            }
        }
    }

    fn cbor(c: &C) -> Vec<u8> {
        let mut out = Vec::new();
        enc(c, &mut out);
        out
    }

    // ---- a fake authenticator ----

    enum Fake {
        Es(p256::ecdsa::SigningKey),
        Ed(ed25519_dalek::SigningKey),
        Rs(&'static rsa::RsaPrivateKey),
    }

    /// An RSA key of 2048 bits, made once (none is kept in the tree).
    fn rsa_key() -> &'static rsa::RsaPrivateKey {
        static KEY: OnceLock<rsa::RsaPrivateKey> = OnceLock::new();
        KEY.get_or_init(|| {
            rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).expect("a key")
        })
    }

    fn fakes() -> [Fake; 3] {
        [
            Fake::Es(p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap()),
            Fake::Ed(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])),
            Fake::Rs(rsa_key()),
        ]
    }

    /// An ECDSA signature (r || s) in DER.
    fn der(rs: &[u8]) -> Vec<u8> {
        let int = |b: &[u8]| {
            let start = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
            let mut v = b[start..].to_vec();
            if v[0] & 0x80 != 0 {
                v.insert(0, 0);
            }
            let mut out = vec![0x02, v.len() as u8];
            out.extend(v);
            out
        };
        let mut body = int(&rs[..32]);
        body.extend(int(&rs[32..]));
        let mut out = vec![0x30, body.len() as u8];
        out.extend(body);
        out
    }

    impl Fake {
        fn alg(&self) -> i64 {
            match self {
                Fake::Es(_) => ES256,
                Fake::Ed(_) => EDDSA,
                Fake::Rs(_) => RS256,
            }
        }

        fn cose(&self) -> Vec<u8> {
            cbor(&C::Map(match self {
                Fake::Es(k) => {
                    let p = k.verifying_key().to_encoded_point(false);
                    vec![
                        (C::Int(1), C::Int(2)),
                        (C::Int(3), C::Int(ES256)),
                        (C::Int(-1), C::Int(1)),
                        (C::Int(-2), C::Bytes(p.x().unwrap().to_vec())),
                        (C::Int(-3), C::Bytes(p.y().unwrap().to_vec())),
                    ]
                }
                Fake::Ed(k) => vec![
                    (C::Int(1), C::Int(1)),
                    (C::Int(3), C::Int(EDDSA)),
                    (C::Int(-1), C::Int(6)),
                    (C::Int(-2), C::Bytes(k.verifying_key().to_bytes().to_vec())),
                ],
                Fake::Rs(k) => {
                    use rsa::traits::PublicKeyParts as _;
                    vec![
                        (C::Int(1), C::Int(3)),
                        (C::Int(3), C::Int(RS256)),
                        (C::Int(-1), C::Bytes(k.n().to_bytes_be())),
                        (C::Int(-2), C::Bytes(k.e().to_bytes_be())),
                    ]
                }
            }))
        }

        fn sign(&self, msg: &[u8]) -> Vec<u8> {
            match self {
                Fake::Es(k) => {
                    let s: p256::ecdsa::Signature = k.sign_prehash(&Sha256::digest(msg)).unwrap();
                    der(&s.to_bytes())
                }
                Fake::Ed(k) => {
                    use ed25519_dalek::Signer as _;
                    k.sign(msg).to_bytes().to_vec()
                }
                Fake::Rs(k) => {
                    let scheme = rsa::Pkcs1v15Sign {
                        hash_len: Some(32),
                        prefix: crate::auth::rsa_key::SHA256_PREFIX.into(),
                    };
                    k.sign(scheme, &Sha256::digest(msg)).unwrap()
                }
            }
        }
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        )
        .into_bytes()
    }

    const CREDENTIAL: &[u8] = b"hello-credential";

    /// Authenticator data: the RP ID's hash, flags, the counter, and
    /// the credential with its key if given.
    fn auth_data(rp_id: &str, flags: u8, count: u32, key: Option<&[u8]>) -> Vec<u8> {
        let mut b = Sha256::digest(rp_id.as_bytes()).to_vec();
        b.push(flags | if key.is_some() { 0x40 } else { 0 });
        b.extend(count.to_be_bytes());
        if let Some(key) = key {
            b.extend([0u8; 16]);
            b.extend((CREDENTIAL.len() as u16).to_be_bytes());
            b.extend(CREDENTIAL);
            b.extend(key);
        }
        b
    }

    fn attestation(auth_data: Vec<u8>) -> Vec<u8> {
        cbor(&C::Map(vec![
            (C::Text("fmt"), C::Text("none")),
            (C::Text("attStmt"), C::Map(vec![])),
            (C::Text("authData"), C::Bytes(auth_data)),
        ]))
    }

    /// A registration as the browser sends it.
    fn registration(fake: &Fake, ch: &str) -> (Vec<u8>, Vec<u8>) {
        let cd = client_data("webauthn.create", ch, RP.origin);
        let att = attestation(auth_data(RP.id, 0x01, 0, Some(&fake.cose())));
        (cd, att)
    }

    /// An assertion as the browser sends it: client data, authenticator
    /// data, signature.
    fn assertion(fake: &Fake, ch: &str, flags: u8, count: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let cd = client_data("webauthn.get", ch, RP.origin);
        let ad = auth_data(RP.id, flags, count, None);
        let mut signed = ad.clone();
        signed.extend(Sha256::digest(&cd));
        let sig = fake.sign(&signed);
        (cd, ad, sig)
    }

    fn registered(fake: &Fake) -> NewKey {
        let ch = challenge();
        let (cd, att) = registration(fake, &ch);
        register(&RP, &ch, &cd, &att).unwrap()
    }

    fn stored(key: &NewKey) -> StoredKey<'_> {
        StoredKey {
            public_key: &key.public_key,
            alg: key.alg,
            sign_count: key.sign_count,
        }
    }

    #[test]
    fn webauthn_registers_and_asserts_each_algorithm() {
        for fake in fakes() {
            let key = registered(&fake);
            assert_eq!(key.alg, fake.alg());
            assert_eq!(key.credential, CREDENTIAL);
            assert_eq!(key.public_key, fake.cose());
            assert_eq!(key.sign_count, 0);
            let mut k = stored(&key);
            for count in [1, 2, 7] {
                let ch = challenge();
                let (cd, ad, sig) = assertion(&fake, &ch, 0x01, count);
                assert_eq!(
                    assert(&RP, &ch, &k, &cd, &ad, &sig),
                    Ok(count),
                    "{}",
                    fake.alg()
                );
                k.sign_count = count;
            }
            // A key that keeps no counter: 0 each time.
            let k = stored(&key);
            let ch = challenge();
            let (cd, ad, sig) = assertion(&fake, &ch, 0x01, 0);
            assert_eq!(assert(&RP, &ch, &k, &cd, &ad, &sig), Ok(0));
        }
    }

    #[test]
    fn webauthn_refuses_another_challenge() {
        for fake in fakes() {
            let (ch, other) = (challenge(), challenge());
            let (cd, att) = registration(&fake, &other);
            let e = register(&RP, &ch, &cd, &att).unwrap_err();
            assert!(e.contains("another challenge"), "{e}");
            let key = registered(&fake);
            let (cd, ad, sig) = assertion(&fake, &other, 0x01, 1);
            let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
            assert!(e.contains("another challenge"), "{e}");
        }
        // No challenge in flight matches nothing, an empty one included.
        let fake = &fakes()[0];
        let (cd, att) = registration(fake, "");
        assert!(
            register(&RP, "", &cd, &att)
                .unwrap_err()
                .contains("no challenge")
        );
        let (cd, att) = registration(fake, "AAAA");
        assert!(
            register(&RP, "AAAA", &cd, &att)
                .unwrap_err()
                .contains("no challenge")
        );
        // The browser's padding does not matter.
        let ch = challenge();
        let (cd, att) = registration(fake, &format!("{ch}="));
        assert!(register(&RP, &ch, &cd, &att).is_ok());
    }

    #[test]
    fn webauthn_refuses_another_origin_or_type() {
        let fake = &fakes()[0];
        let ch = challenge();
        let att = attestation(auth_data(RP.id, 0x01, 0, Some(&fake.cose())));
        for cd in [
            client_data("webauthn.create", &ch, "https://evil.example.org"),
            client_data("webauthn.create", &ch, "http://pkgpod.example.org"),
        ] {
            let e = register(&RP, &ch, &cd, &att).unwrap_err();
            assert!(e.contains("not used on https://pkgpod.example.org"), "{e}");
        }
        let cd = client_data("webauthn.get", &ch, RP.origin);
        assert!(register(&RP, &ch, &cd, &att).unwrap_err().contains("type"));
        let cd = format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"{}","crossOrigin":true}}"#,
            RP.origin
        );
        let e = register(&RP, &ch, cd.as_bytes(), &att).unwrap_err();
        assert!(e.contains("frame"), "{e}");
        assert!(register(&RP, &ch, b"{", &att).unwrap_err().contains("JSON"));

        let key = registered(fake);
        let (_, ad, _) = assertion(fake, &ch, 0x01, 1);
        let cd = client_data("webauthn.get", &ch, "https://evil.example.org");
        let mut signed = ad.clone();
        signed.extend(Sha256::digest(&cd));
        let sig = fake.sign(&signed);
        let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
        assert!(e.contains("not used on"), "{e}");
        let cd = client_data("webauthn.create", &ch, RP.origin);
        let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
        assert!(e.contains("type"), "{e}");
    }

    #[test]
    fn webauthn_refuses_another_rp_id() {
        let fake = &fakes()[1];
        let ch = challenge();
        let cd = client_data("webauthn.create", &ch, RP.origin);
        let att = attestation(auth_data("example.org", 0x01, 0, Some(&fake.cose())));
        let e = register(&RP, &ch, &cd, &att).unwrap_err();
        assert!(e.contains("another site"), "{e}");

        let key = registered(fake);
        let cd = client_data("webauthn.get", &ch, RP.origin);
        let ad = auth_data("example.org", 0x01, 1, None);
        let mut signed = ad.clone();
        signed.extend(Sha256::digest(&cd));
        let sig = fake.sign(&signed);
        let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
        assert!(e.contains("another site"), "{e}");
    }

    #[test]
    fn webauthn_needs_the_user_present() {
        let fake = &fakes()[0];
        let ch = challenge();
        let cd = client_data("webauthn.create", &ch, RP.origin);
        let att = attestation(auth_data(RP.id, 0x04, 0, Some(&fake.cose())));
        let e = register(&RP, &ch, &cd, &att).unwrap_err();
        assert!(e.contains("not touched"), "{e}");
        let key = registered(fake);
        let (cd, ad, sig) = assertion(fake, &ch, 0x04, 1);
        let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
        assert!(e.contains("not touched"), "{e}");
        // UV as well as UP is fine.
        let (cd, ad, sig) = assertion(fake, &ch, 0x05, 1);
        assert_eq!(assert(&RP, &ch, &stored(&key), &cd, &ad, &sig), Ok(1));
    }

    #[test]
    fn webauthn_refuses_a_bad_signature() {
        let all = fakes();
        for (i, fake) in all.iter().enumerate() {
            let key = registered(fake);
            let ch = challenge();
            let (cd, ad, mut sig) = assertion(fake, &ch, 0x01, 1);
            // A byte changed in the signature, in what was signed, or a
            // signature by another key.
            let last = sig.len() - 2;
            sig[last] ^= 1;
            let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
            assert!(e.contains("signature"), "{e}");
            let (cd, mut ad, sig) = assertion(fake, &ch, 0x01, 1);
            ad[36] = 2;
            let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
            assert!(e.contains("signature"), "{e}");
            let other = &all[(i + 1) % 3];
            let (cd, ad, sig) = assertion(other, &ch, 0x01, 1);
            let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &sig).unwrap_err();
            assert!(e.contains("signature"), "{e}");
            assert!(
                assert(&RP, &ch, &stored(&key), &cd, &ad, &[]).is_err(),
                "an empty signature"
            );
        }
    }

    #[test]
    fn webauthn_refuses_a_counter_going_back() {
        let fake = &fakes()[0];
        let key = registered(fake);
        let mut k = stored(&key);
        k.sign_count = 5;
        for count in [5, 4, 0] {
            let ch = challenge();
            let (cd, ad, sig) = assertion(fake, &ch, 0x01, count);
            let e = assert(&RP, &ch, &k, &cd, &ad, &sig).unwrap_err();
            assert!(e.contains("counter went back"), "{count}: {e}");
        }
        let ch = challenge();
        let (cd, ad, sig) = assertion(fake, &ch, 0x01, 6);
        assert_eq!(assert(&RP, &ch, &k, &cd, &ad, &sig), Ok(6));
    }

    #[test]
    fn webauthn_refuses_other_algorithms_and_bad_keys() {
        let ch = challenge();
        let cd = client_data("webauthn.create", &ch, RP.origin);
        let reg = |cose: Vec<u8>| {
            let att = attestation(auth_data(RP.id, 0x01, 0, Some(&cose)));
            register(&RP, &ch, &cd, &att)
        };
        // ES384 (-35) and RS1 (-65535) are not taken.
        for alg in [-35, -65535] {
            let cose = cbor(&C::Map(vec![
                (C::Int(1), C::Int(2)),
                (C::Int(3), C::Int(alg)),
                (C::Int(-1), C::Int(2)),
                (C::Int(-2), C::Bytes(vec![1; 48])),
                (C::Int(-3), C::Bytes(vec![2; 48])),
            ]));
            let e = reg(cose).unwrap_err();
            assert!(
                e.contains(&format!("algorithm {alg} are not supported")),
                "{e}"
            );
        }
        // No algorithm; an ES256 key off the curve; an Ed25519 key of
        // the wrong length; a key type that does not go with ES256.
        let no_alg = cbor(&C::Map(vec![(C::Int(1), C::Int(2))]));
        assert!(reg(no_alg).unwrap_err().contains("no algorithm"));
        let off_curve = cbor(&C::Map(vec![
            (C::Int(1), C::Int(2)),
            (C::Int(3), C::Int(ES256)),
            (C::Int(-1), C::Int(1)),
            (C::Int(-2), C::Bytes(vec![1; 32])),
            (C::Int(-3), C::Bytes(vec![1; 32])),
        ]));
        assert!(reg(off_curve).unwrap_err().contains("malformed"));
        let short_ed = cbor(&C::Map(vec![
            (C::Int(1), C::Int(1)),
            (C::Int(3), C::Int(EDDSA)),
            (C::Int(-1), C::Int(6)),
            (C::Int(-2), C::Bytes(vec![1; 31])),
        ]));
        assert!(reg(short_ed).unwrap_err().contains("malformed"));
        let mut es = fakes()[0].cose();
        es[2] = 0x01; // kty 2 -> 1
        assert!(reg(es).unwrap_err().contains("malformed"));
        // An RSA key of 1024 bits is too short.
        let small = crate::auth::rsa_key::RsaKey::generate_for_tests();
        let cose = cbor(&C::Map(vec![
            (C::Int(1), C::Int(3)),
            (C::Int(3), C::Int(RS256)),
            (C::Int(-1), C::Bytes(small.n())),
            (C::Int(-2), C::Bytes(small.e())),
        ]));
        assert!(reg(cose).unwrap_err().contains("2048 bits"));

        // A stored key whose algorithm is not its key's.
        let key = registered(&fakes()[0]);
        let mut k = stored(&key);
        k.alg = EDDSA;
        let (cd, ad, sig) = assertion(&fakes()[0], &ch, 0x01, 1);
        assert!(
            assert(&RP, &ch, &k, &cd, &ad, &sig)
                .unwrap_err()
                .contains("algorithm")
        );
    }

    #[test]
    fn webauthn_refuses_garbage() {
        let fake = &fakes()[0];
        let ch = challenge();
        let cd = client_data("webauthn.create", &ch, RP.origin);
        let good = attestation(auth_data(RP.id, 0x01, 0, Some(&fake.cose())));
        let mut trailing = good.clone();
        trailing.push(0);
        let no_data = cbor(&C::Map(vec![
            (C::Text("fmt"), C::Text("none")),
            (C::Text("attStmt"), C::Map(vec![])),
        ]));
        let no_fmt = cbor(&C::Map(vec![
            (C::Text("attStmt"), C::Map(vec![])),
            (
                C::Text("authData"),
                C::Bytes(auth_data(RP.id, 1, 0, Some(&fake.cose()))),
            ),
        ]));
        for att in [
            vec![],
            b"hello".to_vec(),
            good[..good.len() - 1].to_vec(),
            trailing,
            no_data,
            no_fmt,
            vec![0xbf, 0xff],
        ] {
            assert!(register(&RP, &ch, &cd, &att).is_err(), "{att:?}");
        }
        // Authenticator data: cut short, a key that is not CBOR, no
        // credential, bytes after it, an empty credential ID.
        let ad = auth_data(RP.id, 0x01, 0, Some(&fake.cose()));
        let cases = [
            ad[..36].to_vec(),
            ad[..ad.len() - 1].to_vec(),
            auth_data(RP.id, 0x01, 0, Some(&[0xff])),
            auth_data(RP.id, 0x01, 0, None),
            [ad.clone(), vec![0]].concat(),
            {
                let mut b = auth_data(RP.id, 0x41, 0, None);
                b.extend([0u8; 16]);
                b.extend([0, 0]);
                b.extend(fake.cose());
                b
            },
        ];
        for ad in cases {
            assert!(
                register(&RP, &ch, &cd, &attestation(ad.clone())).is_err(),
                "{ad:?}"
            );
        }
        // Extensions (flag ED) are read past; without them, refused.
        let mut ext = auth_data(RP.id, 0x81, 0, Some(&fake.cose()));
        ext.extend(cbor(&C::Map(vec![(C::Text("credProtect"), C::Int(1))])));
        assert!(register(&RP, &ch, &cd, &attestation(ext)).is_ok());
        let ext = auth_data(RP.id, 0x81, 0, Some(&fake.cose()));
        assert!(register(&RP, &ch, &cd, &attestation(ext)).is_err());
        // A stored key that is not CBOR, and a signature that is not DER.
        let key = registered(fake);
        let (cd, ad, sig) = assertion(fake, &ch, 0x01, 1);
        let k = StoredKey {
            public_key: b"hello",
            alg: ES256,
            sign_count: 0,
        };
        assert!(assert(&RP, &ch, &k, &cd, &ad, &sig).is_err());
        let raw = super::der_signature(&sig).unwrap();
        let e = assert(&RP, &ch, &stored(&key), &cd, &ad, &raw).unwrap_err();
        assert!(e.contains("signature"), "{e}");
        assert_eq!(assert(&RP, &ch, &stored(&key), &cd, &ad, &sig), Ok(1));
    }

    /// Authenticators send ES256 signatures with either s (s or n - s):
    /// both are taken, as the key signed both.
    #[test]
    fn webauthn_takes_es256_signatures_with_either_s() {
        let fake = &fakes()[0];
        let Fake::Es(k) = fake else { unreachable!() };
        let key = registered(fake);
        let ch = challenge();
        let cd = client_data("webauthn.get", &ch, RP.origin);
        let ad = auth_data(RP.id, 0x01, 1, None);
        let mut signed = ad.clone();
        signed.extend(Sha256::digest(&cd));
        let sig: p256::ecdsa::Signature = k.sign_prehash(&Sha256::digest(&signed)).unwrap();
        let (r, s) = sig.split_scalars();
        let flipped = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
        assert_ne!(sig, flipped);
        for sig in [sig, flipped] {
            let der = der(&sig.to_bytes());
            assert_eq!(assert(&RP, &ch, &stored(&key), &cd, &ad, &der), Ok(1));
        }
    }

    #[test]
    fn webauthn_options_are_what_browsers_parse() {
        let ch = challenge();
        assert_eq!(ch.len(), 43);
        assert_eq!(B64.decode(&ch).unwrap().len(), 32);
        assert_ne!(ch, challenge());

        let o = creation_options(
            "acme pkgpod",
            "pkgpod.example.org",
            b"user-7",
            "hello",
            &ch,
            &[b"one".to_vec(), b"two".to_vec()],
        );
        assert_eq!(o["rp"]["id"], "pkgpod.example.org");
        assert_eq!(o["rp"]["name"], "acme pkgpod");
        assert_eq!(o["user"]["id"], B64.encode(b"user-7"));
        assert_eq!(o["user"]["name"], "hello");
        assert_eq!(o["user"]["displayName"], "hello");
        assert_eq!(o["challenge"], ch.as_str());
        assert_eq!(o["attestation"], "none");
        let algs: Vec<i64> = o["pubKeyCredParams"]
            .as_array()
            .unwrap()
            .iter()
            .inspect(|p| assert_eq!(p["type"], "public-key"))
            .map(|p| p["alg"].as_i64().unwrap())
            .collect();
        assert_eq!(algs, [-7, -8, -257]);
        assert_eq!(o["excludeCredentials"][1]["id"], B64.encode(b"two"));
        assert_eq!(o["excludeCredentials"][1]["type"], "public-key");
        assert_eq!(
            o["authenticatorSelection"]["userVerification"],
            "discouraged"
        );

        let o = request_options("pkgpod.example.org", &ch, &[b"one".to_vec()]);
        assert_eq!(o["rpId"], "pkgpod.example.org");
        assert_eq!(o["challenge"], ch.as_str());
        assert_eq!(o["allowCredentials"][0]["id"], B64.encode(b"one"));
        assert_eq!(o["allowCredentials"][0]["type"], "public-key");
        assert_eq!(o["userVerification"], "discouraged");
    }
}
