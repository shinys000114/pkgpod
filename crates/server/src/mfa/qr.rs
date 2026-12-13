// SPDX-License-Identifier: AGPL-3.0-only

//! A QR code drawn as SVG, for an authenticator app to scan: error
//! correction level M, a quiet zone of four modules, the dark modules
//! as one path coloured by its `fill` attribute (no `style`, which the
//! console's CSP refuses). Lane p (P10e): on a white ground of its own,
//! quiet zone and all, so that a phone's camera reads it wherever it is
//! drawn (a dark page, or the API's `qr` in another program).

use std::fmt::Write as _;

use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};

/// Light modules around the code, as the standard asks.
const QUIET: i32 = 4;

/// `text` as a QR code in SVG; empty if it is too long for one (over
/// about 2,300 bytes at level M).
pub fn svg(text: &str) -> String {
    let segs = QrSegment::make_segments(text);
    // Level M exactly (not raised where the version has room).
    let Ok(qr) = QrCode::encode_segments_advanced(
        &segs,
        QrCodeEcc::Medium,
        Version::MIN,
        Version::MAX,
        None,
        false,
    ) else {
        return String::new();
    };
    let size = qr.size();
    let mut d = String::new();
    for y in 0..size {
        let mut x = 0;
        while x < size {
            if !qr.get_module(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < size && qr.get_module(x, y) {
                x += 1;
            }
            let run = x - start;
            let _ = write!(d, "M{},{}h{run}v1h-{run}z", start + QUIET, y + QUIET);
        }
    }
    let dim = size + 2 * QUIET;
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" \
         shape-rendering=\"crispEdges\"><rect width=\"{dim}\" height=\"{dim}\" fill=\"#fff\"/>\
         <path fill=\"#000\" d=\"{d}\"/></svg>"
    )
}

#[cfg(test)]
mod tests {
    use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};

    #[test]
    fn qr_draws_an_otpauth_uri_without_style() {
        let seed: Vec<u8> = (0..20).collect();
        let text = crate::mfa::totp::uri("acme", "hello", &seed);
        let svg = super::svg(&text);
        assert!(
            svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""),
            "{svg}"
        );
        assert!(svg.ends_with("</svg>"), "{svg}");
        assert!(!svg.contains("style"), "{svg}");
        assert_eq!(svg.matches("<path").count(), 1, "{svg}");
        assert_eq!(svg.matches('<').count(), 4, "{svg}");

        // The size of the code at level M, with four modules each side.
        let segs = QrSegment::make_segments(&text);
        let qr = QrCode::encode_segments_advanced(
            &segs,
            QrCodeEcc::Medium,
            Version::MIN,
            Version::MAX,
            None,
            false,
        )
        .unwrap();
        assert_eq!(qr.error_correction_level(), QrCodeEcc::Medium);
        let dim = qr.size() + 8;
        assert!(
            svg.contains(&format!("viewBox=\"0 0 {dim} {dim}\"")),
            "{svg}"
        );
        // Lane p (P10e): white under it all, the quiet zone too.
        let ground = format!("<rect width=\"{dim}\" height=\"{dim}\" fill=\"#fff\"/><path");
        assert!(svg.contains(&ground), "{svg}");
        // The top-left finder pattern's first row starts inside the
        // quiet zone: seven dark modules at (4, 4).
        assert!(svg.contains("d=\"M4,4h7v1h-7z"), "{svg}");
        // Every dark module is drawn once, none in the quiet zone.
        let mut dark = 0;
        for run in svg
            .split("d=\"")
            .nth(1)
            .unwrap()
            .trim_end_matches("\"/></svg>")
            .split('z')
        {
            let Some(run) = run.strip_prefix('M') else {
                continue;
            };
            let (xy, rest) = run.split_once('h').unwrap();
            let (x, y) = xy.split_once(',').unwrap();
            let (x, y): (i32, i32) = (x.parse().unwrap(), y.parse().unwrap());
            let len: i32 = rest.split_once('v').unwrap().0.parse().unwrap();
            assert!(
                x >= 4 && y >= 4 && x + len <= dim - 4 && y < dim - 4,
                "{run}"
            );
            for i in 0..len {
                assert!(qr.get_module(x - 4 + i, y - 4), "{run}");
            }
            dark += len;
        }
        let want = (0..qr.size())
            .flat_map(|y| (0..qr.size()).map(move |x| (x, y)))
            .filter(|&(x, y)| qr.get_module(x, y))
            .count();
        assert_eq!(dark as usize, want);
    }

    #[test]
    fn qr_of_too_much_text_is_empty() {
        assert_eq!(super::svg(&"x".repeat(5000)), "");
    }
}
