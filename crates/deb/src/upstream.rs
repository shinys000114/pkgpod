// SPDX-License-Identifier: AGPL-3.0-only
//! Read signed Debian repository metadata. The caller authenticates the bare
//! Release file and verifies each downloaded index against its declared bytes.
//! Release paths start under dists/SUITE, Filename values at the repository root.

use pkgpod_model::{Entry, valid_path};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, Read, Write};

const MAX_RELEASE: usize = 8 << 20;
const MAX_INDEX: u64 = 128 << 20;
/// The streaming API never allocates a buffer of this size.
pub const MAX_STREAM_INDEX: u64 = 512 << 20;
const MAX_LINE: u64 = 1 << 20;
const MAX_ENTRIES: usize = 250_000;
/// Only the streaming import path accepts distribution-scale indexes.
/// Buffered APT and opkg callers keep the smaller record budget.
pub const MAX_STREAM_RECORDS: usize = 1_000_000;

/// Read the effective priority from an already authenticated Release or
/// InRelease. The armor headers and signature are outside the control data.
pub fn policy(text: &str) -> Result<&'static str, String> {
    let mut lines = text.lines();
    if text.starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
        && !lines.by_ref().any(|line| line.is_empty())
    {
        return Err("Missing signed Release body".into());
    }
    let mut manual = None;
    let mut upgrades = None;
    for line in lines.take_while(|line| *line != "-----BEGIN PGP SIGNATURE-----") {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let slot = if key.eq_ignore_ascii_case("NotAutomatic") {
            &mut manual
        } else if key.eq_ignore_ascii_case("ButAutomaticUpgrades") {
            &mut upgrades
        } else {
            continue;
        };
        let value = match value.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => true,
            "no" | "false" | "0" => false,
            _ => return Err(format!("Invalid upstream {key}")),
        };
        if slot.replace(value).is_some() {
            return Err(format!("Duplicate upstream {key}"));
        }
    }
    Ok(match (manual, upgrades) {
        (Some(true), Some(true)) => "upgrades",
        (Some(true), _) => "manual",
        _ => "automatic",
    })
}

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

fn source(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("Sources" | "Sources.gz" | "Sources.xz" | "Sources.zst")
    )
}

fn variant(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("Packages" | "Packages.gz" | "Packages.xz" | "Packages.zst")
    )
}

/// Return supported Sources and binary Packages variants for all components and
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
        if !(source(path) && dir.ends_with("/source")
            || variant(path)
                && dir
                    .rsplit('/')
                    .next()
                    .is_some_and(|p| p.starts_with("binary-")))
        {
            continue;
        }
        entries.push(entry(path, size, digest)?);
    }
    if entries.is_empty() {
        return Err("No supported SHA256 Packages or Sources index in Release".into());
    }
    finish(entries)
}

fn decoder<'a>(path: &str, bytes: impl Read + 'a) -> std::io::Result<Box<dyn Read + 'a>> {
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
    fn field(&mut self, line: &str, hash_field: &str) -> Result<(), String> {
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
        } else if key.eq_ignore_ascii_case(hash_field) {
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
    if !variant(path) && !source(path) {
        return Err("Unsupported APT index variant".into());
    }
    if bytes.len() as u64 > MAX_INDEX
        || (!path.ends_with("Packages") && !path.ends_with("Sources") && bytes.len() > 64 << 20)
    {
        return Err("APT index exceeds its size limit".into());
    }
    decoder(path, bytes).map_err(|e| e.to_string())
}

/// Obtain the exact uncompressed index bytes when a repository lists the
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

/// Parse uncompressed Sources after checking the listed compressed variants.
pub fn sources(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    if bytes.len() as u64 > MAX_INDEX {
        return Err("Sources index exceeds 128 MiB".into());
    }
    records(bytes, None, MAX_INDEX, MAX_ENTRIES)
}

/// Parse one previously verified binary Packages index (plain, gzip, xz or
/// zstd). Empty indices are valid. Reject incomplete records instead of
/// silently omitting their packages.
pub fn packages(path: &str, bytes: &[u8]) -> Result<Vec<Entry>, String> {
    read_packages(path, bytes, "SHA256")
}

/// opkg uses the same control paragraphs and relative paths, but names
/// its digest field SHA256sum. Keep Debian's own field requirement strict.
pub fn opkg(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    read_packages("Packages", bytes, "SHA256sum")
}

fn read_packages(path: &str, bytes: &[u8], hash_field: &str) -> Result<Vec<Entry>, String> {
    if !variant(path) {
        return Err("Unsupported Packages index variant".into());
    }
    records(
        input(path, bytes)?,
        Some(hash_field),
        MAX_INDEX,
        MAX_ENTRIES,
    )
}

// The in-memory and streaming paths deliberately share one stanza reader.
// For a Sources index, only the current source paragraph needs buffering.
fn records(
    input: impl Read,
    hash_field: Option<&str>,
    limit: u64,
    max_entries: usize,
) -> Result<Vec<Entry>, String> {
    let mut reader = BufReader::with_capacity(64 << 10, input.take(limit + 1));
    let mut line = String::new();
    let mut current = Stanza::default();
    let mut paragraph = String::new();
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut paths = 0usize;
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE + 1)
            .read_line(&mut line)
            .map_err(|e| e.to_string())? as u64;
        total += n;
        if total > limit || n > MAX_LINE {
            return Err("APT index or line is too large".into());
        }
        let text = line.trim_end_matches(['\n', '\r']);
        if text.is_empty() {
            let old = entries.len();
            if hash_field.is_some() {
                current.flush(&mut entries)?;
            } else if !paragraph.is_empty() {
                entries.extend(crate::source::listed(&paragraph)?);
                paragraph.clear();
            }
            paths += entries[old..].iter().map(|e| e.path.len()).sum::<usize>();
            if entries.len() > max_entries || paths > 64 << 20 {
                return Err("Too many APT records or path bytes".into());
            }
            if n == 0 {
                break;
            }
        } else if let Some(hash) = hash_field {
            current.field(text, hash)?;
        } else {
            if paragraph.len() + text.len() > MAX_LINE as usize {
                return Err("Source record exceeds 1 MiB".into());
            }
            paragraph.push_str(text);
            paragraph.push('\n');
        }
    }
    finish(entries)
}

/// Expanded digest and byte count bind all encodings of a target together,
/// even when upstream omits the plain checksum from Release.
pub struct StreamIndex {
    pub files: Vec<Entry>,
    pub size: u64,
    pub sha256: String,
}

struct CopyIndex<R, W> {
    input: R,
    copy: W,
    digest: Sha256,
    size: u64,
    limit: u64,
}

impl<R: Read, W: Write> Read for CopyIndex<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let room = (self.limit - self.size + 1).min(buf.len() as u64) as usize;
        let n = self.input.read(&mut buf[..room])?;
        if self.size + n as u64 > self.limit {
            return Err(io::Error::other(
                "Expanded APT index exceeds its size limit",
            ));
        }
        self.copy.write_all(&buf[..n])?;
        self.digest.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
}

/// Decode a previously size- and digest-verified index. The first variant
/// supplies records and can materialize the signed plain index into `copy`.
/// Later variants need only the expanded size and digest for comparison.
pub fn stream_index(
    path: &str,
    input: impl Read,
    copy: impl Write,
    limit: u64,
    collect: bool,
) -> Result<StreamIndex, String> {
    if !variant(path) && !source(path) {
        return Err("Unsupported APT index variant".into());
    }
    let limit = limit.min(MAX_STREAM_INDEX);
    let mut observed = CopyIndex {
        input: decoder(path, input).map_err(|e| e.to_string())?,
        copy,
        digest: Sha256::new(),
        size: 0,
        limit,
    };
    let files = if collect {
        records(
            &mut observed,
            variant(path).then_some("SHA256"),
            limit,
            MAX_STREAM_RECORDS,
        )?
    } else {
        io::copy(&mut observed, &mut io::sink()).map_err(|e| e.to_string())?;
        Vec::new()
    };
    observed.copy.flush().map_err(|e| e.to_string())?;
    Ok(StreamIndex {
        files,
        size: observed.size,
        sha256: hex::encode(observed.digest.finalize()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn policy_uses_signed_fields_only() {
        assert_eq!(policy("Suite: test\n").unwrap(), "automatic");
        assert_eq!(policy("NotAutomatic: yes\n").unwrap(), "manual");
        let inline = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nNotAutomatic: yes\nButAutomaticUpgrades: yes\n-----BEGIN PGP SIGNATURE-----\nNotAutomatic: no\n";
        assert_eq!(policy(inline).unwrap(), "upgrades");
        assert_eq!(policy(&inline.replace('\n', "\r\n")).unwrap(), "upgrades");
        assert!(policy("NotAutomatic: no\nNotAutomatic: yes").is_err());
        assert!(policy("NotAutomatic: invalid").is_err());
    }

    #[test]
    fn release_includes_all_binaries_and_ignores_unrelated_tables() {
        let digest = "af".repeat(32);
        let release = format!(
            "Suite: stable\nSHA256:\n {digest} 0 main/binary-all/Packages\n {digest} 10 main/binary-amd64/Packages.gz\n {digest} 20 main/source/Sources.xz\nSHA512:\n unused\n"
        );
        let rows = indexes(release.as_bytes()).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].path, "main/source/Sources.xz");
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
            let limit = input.len() as u64;
            let mut copy = Vec::new();
            let streamed = stream_index(path, bytes.as_slice(), &mut copy, limit, true).unwrap();
            assert_eq!(streamed.files, entries);
            assert_eq!(streamed.size, limit);
            assert_eq!(copy, input.as_bytes());
            assert_eq!(
                streamed.sha256,
                hex::encode(Sha256::digest(input.as_bytes()))
            );
            let alternate = stream_index(path, bytes.as_slice(), io::sink(), limit, false).unwrap();
            assert!(alternate.files.is_empty());
            assert_eq!(alternate.sha256, streamed.sha256);
            assert!(stream_index(path, bytes.as_slice(), io::sink(), limit - 1, true).is_err());
            assert!(stream_index(path, bytes.as_slice(), io::sink(), limit - 1, false).is_err());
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
