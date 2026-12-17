// SPDX-License-Identifier: AGPL-3.0-only
//! Read signed Debian repository metadata. The caller authenticates the bare
//! Release file and verifies each downloaded index against its declared bytes.
//! Release paths start under dists/SUITE, Filename values at the repository root.

use pkgpod_model::{Entry, valid_path};
use std::io::{BufRead, BufReader, Read};

const MAX_RELEASE: usize = 8 << 20;
const MAX_INDEX: u64 = 128 << 20;
const MAX_LINE: u64 = 1 << 20;
const MAX_ENTRIES: usize = 250_000;

fn entry(path: &str, size: &str, digest: &str) -> Result<Entry, String> {
    let path = path.strip_prefix("./").unwrap_or(path);
    if !valid_path(path)
        || path.contains(['?', '#'])
        || path.split('/').next().is_some_and(|s| s.contains(':'))
    {
        return Err("Expected a repository-relative APT path".into());
    }
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Missing or invalid SHA256 field".into());
    }
    if !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid APT size".into());
    }
    let size = size
        .parse::<u64>()
        .map_err(|_| "Missing or invalid APT size")?;
    Ok(Entry {
        path: path.to_owned(),
        size,
        sha256: digest.to_ascii_lowercase(),
    })
}

fn finish(mut entries: Vec<Entry>) -> Result<Vec<Entry>, String> {
    entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    entries.dedup();
    if entries.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err("Conflicting APT entries for the same path".into());
    }
    Ok(entries)
}

fn variant(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("Packages" | "Packages.gz" | "Packages.xz" | "Packages.zst")
    )
}

/// Return supported binary Packages variants for all components and
/// architectures (including binary-all). Select the requested targets outside
/// this parser. The suite prefix is not part of these paths.
pub fn indexes(release: &[u8]) -> Result<Vec<Entry>, String> {
    if release.len() > MAX_RELEASE {
        return Err("APT Release exceeds 8 MiB".into());
    }
    let text = std::str::from_utf8(release).map_err(|_| "Expected UTF-8 Release metadata")?;
    let mut seen = false;
    let mut inside = false;
    let mut entries = Vec::new();
    for line in text.lines() {
        let value = if line.starts_with([' ', '\t']) {
            if !inside {
                continue;
            }
            line.trim()
        } else {
            inside = false;
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once(':').ok_or("Malformed APT Release field")?;
            if !key.eq_ignore_ascii_case("SHA256") {
                continue;
            }
            if seen {
                return Err("Duplicate SHA256 section in Release".into());
            }
            seen = true;
            inside = true;
            value.trim()
        };
        if value.is_empty() {
            continue;
        }
        let mut fields = value.split_ascii_whitespace();
        let digest = fields.next().ok_or("Missing APT digest")?;
        let size = fields.next().ok_or("Missing APT size")?;
        let path = fields.next().ok_or("Missing APT index path")?;
        if fields.next().is_some() {
            return Err("Invalid APT Release checksum row".into());
        }
        let Some((dir, _)) = path.rsplit_once('/') else {
            continue;
        };
        if !variant(path)
            || !dir
                .rsplit('/')
                .next()
                .is_some_and(|p| p.starts_with("binary-"))
        {
            continue;
        }
        entries.push(entry(path, size, digest)?);
    }
    if entries.is_empty() {
        return Err("No supported SHA256 binary Packages index in Release".into());
    }
    finish(entries)
}

fn decoder<'a>(path: &str, bytes: &'a [u8]) -> std::io::Result<Box<dyn Read + 'a>> {
    if path.ends_with(".gz") {
        Ok(Box::new(flate2::read::MultiGzDecoder::new(bytes)))
    } else if path.ends_with(".xz") {
        let stream =
            liblzma::stream::Stream::new_stream_decoder(128 << 20, liblzma::stream::CONCATENATED)?;
        Ok(Box::new(liblzma::read::XzDecoder::new_stream(
            bytes, stream,
        )))
    } else if path.ends_with(".zst") {
        let mut decoder = zstd::stream::read::Decoder::new(bytes)?;
        decoder.window_log_max(26)?;
        Ok(Box::new(decoder))
    } else {
        Ok(Box::new(bytes))
    }
}

#[derive(Default)]
struct Stanza {
    present: bool,
    path: Option<String>,
    size: Option<String>,
    hash: Option<String>,
}

impl Stanza {
    fn field(&mut self, line: &str) -> Result<(), String> {
        if line.starts_with([' ', '\t']) {
            return if self.present {
                Ok(())
            } else {
                Err("Orphan control continuation".into())
            };
        }
        let (key, value) = line.split_once(':').ok_or("Malformed Packages field")?;
        self.present = true;
        let slot = if key.eq_ignore_ascii_case("Filename") {
            &mut self.path
        } else if key.eq_ignore_ascii_case("Size") {
            &mut self.size
        } else if key.eq_ignore_ascii_case("SHA256") {
            &mut self.hash
        } else {
            return Ok(());
        };
        if slot.replace(value.trim().into()).is_some() {
            return Err("Duplicate package location, size or hash".into());
        }
        Ok(())
    }

    fn flush(&mut self, out: &mut Vec<Entry>) -> Result<(), String> {
        if !self.present {
            return Ok(());
        }
        if out.len() >= MAX_ENTRIES {
            return Err("Too many APT package records".into());
        }
        out.push(entry(
            self.path.as_deref().ok_or("Missing Filename")?,
            self.size.as_deref().ok_or("Missing Size")?,
            self.hash.as_deref().ok_or("Missing SHA256")?,
        )?);
        *self = Self::default();
        Ok(())
    }
}

fn input<'a>(path: &str, bytes: &'a [u8]) -> Result<Box<dyn Read + 'a>, String> {
    if !variant(path) {
        return Err("Unsupported Packages index variant".into());
    }
    if bytes.len() as u64 > MAX_INDEX || (!path.ends_with("Packages") && bytes.len() > 64 << 20) {
        return Err("APT index exceeds its size limit".into());
    }
    decoder(path, bytes).map_err(|e| e.to_string())
}

/// Obtain the exact uncompressed Packages bytes when a repository lists the
/// uncompressed checksum but serves only compressed variants. Verify the
/// result against the signed uncompressed digest and size before publishing.
pub fn unpack(path: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    input(path, bytes)?
        .take(MAX_INDEX + 1)
        .read_to_end(&mut output)
        .map_err(|e| e.to_string())?;
    if output.len() as u64 > MAX_INDEX {
        return Err("Expanded APT index exceeds 128 MiB".into());
    }
    Ok(output)
}

/// Parse one previously verified binary Packages index (plain, gzip, xz or
/// zstd). Empty indices are valid. Reject incomplete records instead of
/// silently omitting their packages.
pub fn packages(path: &str, bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let input = input(path, bytes)?;
    let mut reader = BufReader::new(input.take(MAX_INDEX + 1));
    let mut line = String::new();
    let mut current = Stanza::default();
    let mut entries = Vec::new();
    let mut total = 0u64;
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE + 1)
            .read_line(&mut line)
            .map_err(|e| e.to_string())? as u64;
        if n == 0 {
            break;
        }
        total += n;
        if total > MAX_INDEX || n > MAX_LINE {
            return Err("Packages index or line is too large".into());
        }
        let text = line.trim_end_matches(['\n', '\r']);
        if text.is_empty() {
            current.flush(&mut entries)?;
        } else {
            current.field(text)?;
        }
    }
    current.flush(&mut entries)?;
    finish(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn release_includes_all_binaries_and_ignores_unrelated_tables() {
        let digest = "af".repeat(32);
        let release = format!(
            "Suite: stable\nSHA256:\n {digest} 0 main/binary-all/Packages\n {digest} 10 main/binary-amd64/Packages.gz\n {digest} 20 main/source/Sources.xz\nSHA512:\n unused\n"
        );
        let rows = indexes(release.as_bytes()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].path, "main/binary-all/Packages");
        assert_eq!(rows[1].size, 10);
        assert!(indexes(b"Suite: stable\n").is_err());
    }
    #[test]
    fn all_encodings_match_and_duplicate_records_coalesce() {
        let digest = "BB".repeat(32);
        let record = format!(
            "Package: sample\r\nDescription: example\r\n Filename: continuation\r\nFilename: ./pool/main/sub/x+y.deb\r\nSHA256: {digest}\r\nSize: 23"
        );
        let input = format!("{record}\r\n\r\n{record}");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(input.as_bytes()).unwrap();
        let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(input.as_bytes()).unwrap();
        let zst = zstd::stream::encode_all(input.as_bytes(), 1).unwrap();
        for (path, bytes) in [
            ("Packages", input.as_bytes().to_vec()),
            ("Packages.gz", gz.finish().unwrap()),
            ("Packages.xz", xz.finish().unwrap()),
            ("Packages.zst", zst),
        ] {
            assert_eq!(unpack(path, &bytes).unwrap(), input.as_bytes());
            let entries = packages(path, &bytes).unwrap();
            assert_eq!(
                entries,
                vec![Entry {
                    path: "pool/main/sub/x+y.deb".into(),
                    sha256: digest.to_ascii_lowercase(),
                    size: 23
                }]
            );
        }
    }
    #[test]
    fn invalid_and_conflicting_stanzas_do_not_publish() {
        let entry = format!(
            "Filename: example.deb\nSize: 5\nSHA256: {}",
            "ab".repeat(32)
        );
        let conflict = format!("{entry}\n\n{}", entry.replace("Size: 5", "Size: 6"));
        for bad in [
            "Size: 5",
            &conflict,
            &entry.replace("example.deb", "../other.deb"),
        ] {
            assert!(packages("Packages", bad.as_bytes()).is_err());
        }
        assert!(packages("Packages.gz", b"truncated").is_err());
        assert_eq!(packages("Packages", b"").unwrap(), Vec::new());
    }
}
