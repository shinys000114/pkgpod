// SPDX-License-Identifier: AGPL-3.0-only

//! HMAC (RFC 2104) with SHA-1 (one-time codes, RFC 4226 and 6238) and
//! SHA-256 (webhook signatures, signed addresses). A key longer than
//! the hash's block is hashed first, as the RFC says, never cut to the
//! block: two long keys with the same first 64 bytes stay different.

use sha2::Digest;

/// The block of SHA-1 and SHA-256 (the only hashes used here).
const BLOCK: usize = 64;

fn mac<D: Digest>(key: &[u8], msg: &[u8]) -> sha2::digest::Output<D> {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = D::digest(key);
        k[..h.len()].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| k.map(|x| x ^ b);
    let inner = D::new()
        .chain_update(pad(0x36))
        .chain_update(msg)
        .finalize();
    D::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
}

/// HMAC-SHA1 of `msg` with `key`.
pub fn sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    mac::<::sha1::Sha1>(key, msg).into()
}

/// HMAC-SHA256 of `msg` with `key`.
pub fn sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    mac::<sha2::Sha256>(key, msg).into()
}

#[cfg(test)]
mod tests {
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn hmac_sha1_matches_rfc_2202() {
        let key4: Vec<u8> = (1..=25).collect();
        let cases: [(&[u8], &[u8], &str); 7] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                &[0xaa; 20],
                &[0xdd; 50],
                "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            ),
            (
                &key4,
                &[0xcd; 50],
                "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
            ),
            (
                &[0x0c; 20],
                b"Test With Truncation",
                "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
            ),
            // Keys longer than a block: hashed first.
            (
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            ),
            (
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
                "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
            ),
        ];
        for (i, (key, msg, want)) in cases.iter().enumerate() {
            assert_eq!(hex(&super::sha1(key, msg)), *want, "case {}", i + 1);
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        // Test case 2 of RFC 4231.
        assert_eq!(
            hex(&super::sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // A key longer than a block (test case 6).
        assert_eq!(
            hex(&super::sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// Two keys longer than a block that share their first 64 bytes give
    /// different MACs (a key cut to the block would give the same).
    #[test]
    fn long_keys_are_not_cut_to_the_block() {
        let mut a = vec![7u8; 100];
        let b = a.clone();
        a[99] = 8;
        assert_ne!(super::sha256(&a, b"hello"), super::sha256(&b, b"hello"));
        assert_ne!(super::sha1(&a, b"hello"), super::sha1(&b, b"hello"));
    }
}
