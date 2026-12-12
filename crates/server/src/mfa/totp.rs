// SPDX-License-Identifier: AGPL-3.0-only

//! One-time codes from an authenticator app: TOTP (RFC 6238) as the
//! apps make it, HMAC-SHA1, six digits, 30-second steps, built on HOTP
//! (RFC 4226).
//!
//! Time is Unix seconds (`now`); a step is `now / 30`, rounded down. A
//! code is taken from the step before `now`'s, `now`'s own or the one
//! after, so a phone's clock may be off by up to about a minute.
//! `last_step` is the step of the last code the user gave (what
//! [`verify`] returned then): a code of that step or an earlier one is
//! refused, so each code works once.

use super::{base32, hmac};

/// Seconds a code lasts.
pub const STEP: i64 = 30;
/// Digits in a code.
pub const DIGITS: usize = 6;

/// HOTP (RFC 4226): the `digits`-digit code of `counter` (at most 9).
fn hotp(key: &[u8], counter: u64, digits: u32) -> u32 {
    let h = hmac::sha1(key, &counter.to_be_bytes());
    let at = usize::from(h[19] & 0x0f);
    let bin = u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]) & 0x7fff_ffff;
    bin % 10u32.pow(digits)
}

/// The step `code` matched, of the three around `now`, if it is later
/// than `last_step`; None otherwise, and for anything but six ASCII
/// digits (the caller strips the spaces people type).
pub fn verify(seed: &[u8], code: &str, now: i64, last_step: Option<i64>) -> Option<i64> {
    let code = code.as_bytes();
    if seed.is_empty() || code.len() != DIGITS || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let step = now.div_euclid(STEP);
    let mut found = None;
    // Every step is computed and compared, whichever matches.
    for s in [step - 1, step, step + 1] {
        let Ok(counter) = u64::try_from(s) else {
            continue;
        };
        let want = format!("{:0w$}", hotp(seed, counter, DIGITS as u32), w = DIGITS);
        let matched = super::same(want.as_bytes(), code);
        if matched && found.is_none() && last_step.is_none_or(|l| s > l) {
            found = Some(s);
        }
    }
    found
}

/// The code an authenticator app with `seed` shows at time `now`, as a
/// phone would: what a test types in.
pub fn code(seed: &[u8], now: i64) -> String {
    let step = u64::try_from(now.div_euclid(STEP)).unwrap_or(0);
    format!("{:0w$}", hotp(seed, step, DIGITS as u32), w = DIGITS)
}

/// A new seed: 20 random bytes, the size RFC 4226 recommends.
pub fn new_seed() -> [u8; 20] {
    rand::random()
}

/// The `otpauth://` URI an authenticator app scans (as a QR code):
/// the seed in base32, labelled with the issuer (the server) and the
/// account (the user).
pub fn uri(issuer: &str, account: &str, seed: &[u8]) -> String {
    let secret = base32::encode(seed);
    let mut u = if issuer.is_empty() {
        format!("otpauth://totp/{}?secret={secret}", component(account))
    } else {
        format!(
            "otpauth://totp/{}:{}?secret={secret}&issuer={}",
            component(issuer),
            component(account),
            component(issuer)
        )
    };
    u.push_str("&algorithm=SHA1&digits=6&period=30");
    u
}

/// `s` percent-encoded for a URI's path or query: only unreserved
/// characters and `@` (an account that is an address) stay as they are.
fn component(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{hotp, new_seed, uri, verify};

    /// The seed of the RFCs' vectors.
    const SEED: &[u8] = b"12345678901234567890";

    #[test]
    fn hotp_matches_rfc_4226() {
        let want = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (count, code) in want.iter().enumerate() {
            assert_eq!(hotp(SEED, count as u64, 6), *code, "count {count}");
        }
    }

    /// RFC 6238's SHA-1 vectors: eight digits in the RFC (HOTP's
    /// truncation), six as apps show them (the same code's last six).
    const RFC_6238: [(i64, u32); 6] = [
        (59, 94287082),
        (1111111109, 7081804),
        (1111111111, 14050471),
        (1234567890, 89005924),
        (2000000000, 69279037),
        (20000000000, 65353130),
    ];

    #[test]
    fn totp_matches_rfc_6238() {
        for (time, code) in RFC_6238 {
            assert_eq!(hotp(SEED, (time / 30) as u64, 8), code, "time {time}");
            let six = format!("{:06}", code % 1_000_000);
            assert_eq!(
                verify(SEED, &six, time, None),
                Some(time / 30),
                "time {time}"
            );
            assert_eq!(super::code(SEED, time), six, "time {time}");
        }
    }

    #[test]
    fn totp_takes_one_step_either_side() {
        let now = 1111111111; // step 37037037
        let code = |step: i64| format!("{:06}", hotp(SEED, step as u64, 6));
        assert_eq!(verify(SEED, &code(37037036), now, None), Some(37037036));
        assert_eq!(verify(SEED, &code(37037037), now, None), Some(37037037));
        assert_eq!(verify(SEED, &code(37037038), now, None), Some(37037038));
        assert_eq!(verify(SEED, &code(37037035), now, None), None);
        assert_eq!(verify(SEED, &code(37037039), now, None), None);
        // Another seed's code is not this one's.
        assert_eq!(
            verify(b"another seed of 20 b", &code(37037037), now, None),
            None
        );
    }

    /// A code works once: not again at its own step, nor one of an
    /// earlier step after it.
    #[test]
    fn totp_refuses_a_step_already_used() {
        let now = 1111111111;
        let code = |step: i64| format!("{:06}", hotp(SEED, step as u64, 6));
        let used = verify(SEED, &code(37037037), now, None).unwrap();
        assert_eq!(verify(SEED, &code(37037037), now, Some(used)), None);
        assert_eq!(verify(SEED, &code(37037036), now, Some(used)), None);
        assert_eq!(
            verify(SEED, &code(37037038), now, Some(used)),
            Some(37037038)
        );
        assert_eq!(
            verify(SEED, &code(37037037), now, Some(used - 1)),
            Some(used)
        );
    }

    #[test]
    fn totp_refuses_what_is_not_six_digits() {
        let now = 59;
        assert_eq!(verify(SEED, "287082", now, None), Some(1));
        for bad in [
            "28708", "2870820", "28708a", " 287082", "287082 ", "287 082", "+87082", "",
        ] {
            assert_eq!(verify(SEED, bad, now, None), None, "{bad:?}");
        }
        // Digits of other scripts are not ASCII digits.
        assert_eq!(verify(SEED, "２87082", now, None), None);
        assert_eq!(verify(b"", "287082", now, None), None);
        // Before 1970 there are no steps to match.
        assert_eq!(verify(SEED, "755224", -40, None), None);
    }

    #[test]
    fn seeds_are_new_and_uris_carry_them() {
        assert_ne!(new_seed(), new_seed());
        let seed: Vec<u8> = (0..20).collect();
        let u = uri("acme pkgpod", "hello@example.org", &seed);
        assert_eq!(
            u,
            "otpauth://totp/acme%20pkgpod:hello@example.org?secret=AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT\
             &issuer=acme%20pkgpod&algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(
            super::base32::decode("AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT").unwrap(),
            seed
        );
        // A colon in a name would split the label: it is encoded.
        assert!(uri("a:b", "c", &seed).starts_with("otpauth://totp/a%3Ab:c?"));
        assert!(uri("", "hello", &seed).starts_with("otpauth://totp/hello?secret="));
    }
}
