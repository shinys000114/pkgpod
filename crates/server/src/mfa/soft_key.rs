// SPDX-License-Identifier: AGPL-3.0-only

//! A security key in software, for tests: an ES256 key that answers
//! the options the server gives `navigator.credentials.create()` and
//! `.get()` as a browser with a key would, its values in base64url as
//! the console's script sends them. Nothing here checks anything.

use std::cell::Cell;

use base64::Engine as _;
use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// A security key: its signing key, its credential ID and counter.
pub struct SoftKey {
    key: p256::ecdsa::SigningKey,
    credential: Vec<u8>,
    count: Cell<u32>,
}

impl SoftKey {
    /// A key made from `seed` (two keys of one seed are one key).
    pub fn new(seed: u8) -> SoftKey {
        let mut k = [seed; 32];
        k[0] = 1;
        SoftKey {
            key: p256::ecdsa::SigningKey::from_slice(&k).expect("a P-256 key"),
            credential: format!("soft-key-{seed}").into_bytes(),
            count: Cell::new(0),
        }
    }

    /// Its credential ID, in base64url.
    pub fn id(&self) -> String {
        B64.encode(&self.credential)
    }

    /// What a browser sends after `navigator.credentials.create()` with
    /// the server's `options` at `origin`: `client_data_json` and
    /// `attestation_object`.
    pub fn register(&self, options: &Value, origin: &str) -> Value {
        let rp = options["rp"]["id"].as_str().unwrap_or_default();
        let ch = options["challenge"].as_str().unwrap_or_default();
        let cd = client_data("webauthn.create", ch, origin);
        let p = self.key.verifying_key().to_encoded_point(false);
        let mut cose = Vec::new();
        map(5, &mut cose);
        int(1, &mut cose);
        int(2, &mut cose);
        int(3, &mut cose);
        int(-7, &mut cose);
        int(-1, &mut cose);
        int(1, &mut cose);
        int(-2, &mut cose);
        bytes(p.x().expect("x"), &mut cose);
        int(-3, &mut cose);
        bytes(p.y().expect("y"), &mut cose);
        let mut ad = self.auth_data(rp, 0x41);
        ad.extend([0u8; 16]);
        ad.extend((self.credential.len() as u16).to_be_bytes());
        ad.extend(&self.credential);
        ad.extend(cose);
        let mut att = Vec::new();
        map(3, &mut att);
        text("fmt", &mut att);
        text("none", &mut att);
        text("attStmt", &mut att);
        map(0, &mut att);
        text("authData", &mut att);
        bytes(&ad, &mut att);
        json!({
            "client_data_json": B64.encode(cd),
            "attestation_object": B64.encode(att),
        })
    }

    /// What a browser sends after `navigator.credentials.get()` with the
    /// server's `options` at `origin`: `credential_id`,
    /// `client_data_json`, `authenticator_data` and `signature`; the
    /// key's counter one more.
    pub fn assert(&self, options: &Value, origin: &str) -> Value {
        let rp = options["rpId"].as_str().unwrap_or_default();
        let ch = options["challenge"].as_str().unwrap_or_default();
        let cd = client_data("webauthn.get", ch, origin);
        self.count.set(self.count.get() + 1);
        let ad = self.auth_data(rp, 0x01);
        let mut signed = ad.clone();
        signed.extend(Sha256::digest(&cd));
        let sig: p256::ecdsa::Signature = self
            .key
            .sign_prehash(&Sha256::digest(&signed))
            .expect("a signature");
        json!({
            "credential_id": self.id(),
            "client_data_json": B64.encode(cd),
            "authenticator_data": B64.encode(ad),
            "signature": B64.encode(der(&sig.to_bytes())),
        })
    }

    /// Authenticator data for `rp`: its hash, `flags`, the counter.
    fn auth_data(&self, rp: &str, flags: u8) -> Vec<u8> {
        let mut b = Sha256::digest(rp.as_bytes()).to_vec();
        b.push(flags);
        b.extend(self.count.get().to_be_bytes());
        b
    }
}

/// An ECDSA signature (r || s) in DER, as security keys send it.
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

fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
        .to_string()
        .into_bytes()
}

// The CBOR the key writes: small maps, integers, bytes and text.

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        _ => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
    }
}

fn map(n: u64, out: &mut Vec<u8>) {
    head(5, n, out);
}

fn int(n: i64, out: &mut Vec<u8>) {
    if n >= 0 {
        head(0, n as u64, out);
    } else {
        head(1, (-1 - n) as u64, out);
    }
}

fn bytes(b: &[u8], out: &mut Vec<u8>) {
    head(2, b.len() as u64, out);
    out.extend(b);
}

fn text(t: &str, out: &mut Vec<u8>) {
    head(3, t.len() as u64, out);
    out.extend(t.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa::webauthn::{self, Rp, StoredKey};

    /// The server's checks take what the key sends: a registration, then
    /// assertions whose counter grows.
    #[test]
    fn soft_key_is_taken_by_the_checks() {
        let rp = Rp {
            id: "pkgpod.example.org",
            origin: "https://pkgpod.example.org",
        };
        let k = SoftKey::new(3);
        let ch = webauthn::challenge();
        let opts = webauthn::creation_options("pkgpod", rp.id, b"1", "hello", &ch, &[]);
        let r = k.register(&opts, rp.origin);
        let d = |v: &Value| B64.decode(v.as_str().unwrap()).unwrap();
        let new = webauthn::register(
            &rp,
            &ch,
            &d(&r["client_data_json"]),
            &d(&r["attestation_object"]),
        )
        .unwrap();
        assert_eq!(B64.encode(&new.credential), k.id());
        let mut count = new.sign_count;
        for _ in 0..2 {
            let ch = webauthn::challenge();
            let opts = webauthn::request_options(rp.id, &ch, std::slice::from_ref(&new.credential));
            let a = k.assert(&opts, rp.origin);
            let stored = StoredKey {
                public_key: &new.public_key,
                alg: new.alg,
                sign_count: count,
            };
            count = webauthn::assert(
                &rp,
                &ch,
                &stored,
                &d(&a["client_data_json"]),
                &d(&a["authenticator_data"]),
                &d(&a["signature"]),
            )
            .unwrap();
        }
        assert_eq!(count, 2);
    }
}
