// SPDX-License-Identifier: AGPL-3.0-only

//! Base32 (RFC 4648, section 6), the form an authenticator app takes a
//! seed in when it is typed rather than scanned.

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `bytes` in base32: upper case, without `=` padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(buf >> bits) as usize & 31]));
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(buf << (5 - bits)) as usize & 31]));
    }
    out
}

/// The bytes of base32 `text`, as people copy it: upper or lower case,
/// with spaces (anywhere) and `=` padding (at the end) or without.
/// None for any other character or a length no encoding gives.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let chars: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let end = chars.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    let body = &chars[..end];
    // 8 characters hold 5 bytes; 1, 3 or 6 left over hold no whole byte.
    if matches!(body.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in body {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    /// The vectors of RFC 4648, section 10, without the padding.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ];

    #[test]
    fn base32_matches_rfc_4648() {
        for (plain, coded) in VECTORS {
            assert_eq!(encode(plain.as_bytes()), coded, "{plain}");
            assert_eq!(decode(coded).as_deref(), Some(plain.as_bytes()), "{coded}");
        }
    }

    #[test]
    fn base32_reads_what_people_paste() {
        // Padded as the RFC writes it, lower case, grouped with spaces.
        assert_eq!(decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(decode("mzxw6ytboi").unwrap(), b"foobar");
        assert_eq!(decode(" mzxw 6ytb oi== ").unwrap(), b"foobar");
        let seed: Vec<u8> = (0..20).collect();
        assert_eq!(decode(&encode(&seed)).unwrap(), seed);
        assert_eq!(encode(&seed).len(), 32);
    }

    #[test]
    fn base32_refuses_what_no_encoding_gives() {
        for bad in ["MZXW6YT1", "MZ=XW", "MZXW6Y-B", "M", "MZX", "MZXW6Y", "é"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }
}
