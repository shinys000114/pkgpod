// SPDX-License-Identifier: AGPL-3.0-only

//! Second factors as pure functions: one-time codes from an
//! authenticator app (TOTP, with the QR code and the base32 seed of its
//! enrolment) and the HMAC they rest on, and security keys and passkeys
//! (WebAuthn, with the CBOR reader it needs). No database, no sessions
//! and no routes here: the callers store seeds, keys and counters and
//! decide what a match lets through.

pub mod base32;
pub mod cbor;
pub mod hmac;
pub mod qr;
#[cfg(any(test, feature = "testutil"))]
pub mod soft_key;
pub mod totp;
pub mod webauthn;

/// Whether `a` and `b` are equal, in a time that depends on their
/// lengths only (a code or a challenge compared with the one expected).
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn same_compares_whole_values() {
        assert!(super::same(b"123456", b"123456"));
        assert!(!super::same(b"123456", b"123457"));
        assert!(!super::same(b"123456", b"12345"));
        assert!(super::same(b"", b""));
    }
}
