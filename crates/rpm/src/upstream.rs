// SPDX-License-Identifier: AGPL-3.0-only
//! Read rpm-md from bytes already authenticated by the caller. Only the
//! distribution's own relative locations are valid. No files are fetched.
//! Field mapping follows pkgpod fa6741e, crates/mirror/src/rpm.rs.
use std::{borrow::Cow, io::Read};

use pkgpod_model::{Entry, valid_path};
use quick_xml::{
    Reader, XmlVersion,
    events::{BytesStart, Event},
};

const MAX_REPOMD: usize = 8 << 20;
const MAX_XML: u64 = 128 << 20;
const MAX_RECORDS: usize = 250_000;
type Result<T> = std::result::Result<T, String>;

/// All data files referenced by repomd, including optional sqlite and zchunk
/// records. These can be mirrored as-is without interpreting their contents.
pub fn indexes(release: &[u8]) -> Result<Vec<Entry>> {
    Ok(repomd(release)?.0)
}

/// The XML data file marked type="primary", regardless of its filename.
pub fn primary(release: &[u8]) -> Result<Entry> {
    Ok(repomd(release)?.1)
}

fn repomd(release: &[u8]) -> Result<(Vec<Entry>, Entry)> {
    if release.len() > MAX_REPOMD {
        return Err("repomd.xml exceeds 8 MiB".into());
    }
    let (entries, primary) = parse(
        std::str::from_utf8(release).map_err(|_| "Expected UTF-8 repomd.xml")?,
        true,
    )?;
    Ok((entries, primary.ok_or("Missing primary metadata")?))
}

/// Decode one verified primary XML index. Its locations are repository-root
/// relative decoded paths, suitable for an Entry or a URL path builder.
pub fn packages(path: &str, bytes: &[u8]) -> Result<Vec<Entry>> {
    if bytes.len() > 64 << 20 {
        return Err("RPM primary input exceeds 64 MiB".into());
    }
    let xml = decode(path, bytes).map_err(|e| format!("Invalid primary XML: {e}"))?;
    Ok(parse(&xml, false)?.0)
}

fn decode<'a>(path: &str, bytes: &'a [u8]) -> std::io::Result<Cow<'a, str>> {
    let decoder: Box<dyn Read + '_> = if path.ends_with(".gz") {
        Box::new(flate2::read::MultiGzDecoder::new(bytes))
    } else if path.ends_with(".xz") {
        let stream =
            liblzma::stream::Stream::new_stream_decoder(128 << 20, liblzma::stream::CONCATENATED)?;
        Box::new(liblzma::read::XzDecoder::new_stream(bytes, stream))
    } else if path.ends_with(".zst") {
        let mut decoder = zstd::stream::read::Decoder::new(bytes)?;
        decoder.window_log_max(26)?;
        Box::new(decoder)
    } else {
        return std::str::from_utf8(bytes)
            .map(Cow::Borrowed)
            .map_err(|_| std::io::Error::other("expected plain, gzip, xz or zstd XML"));
    };
    let mut xml = String::new();
    let n = decoder.take(MAX_XML + 1).read_to_string(&mut xml)?;
    if n as u64 > MAX_XML {
        return Err(std::io::Error::other("primary XML exceeds 128 MiB"));
    }
    Ok(Cow::Owned(xml))
}

fn relative(href: &str) -> Result<String> {
    let href = href.strip_prefix("./").unwrap_or(href);
    if href.len() > 3 * 4096 || href.contains(['?', '#']) {
        return Err("Expected a relative rpm-md location".into());
    }
    let mut out = Vec::with_capacity(href.len());
    let mut bytes = href.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut nibble = || {
                bytes
                    .next()
                    .and_then(|d| char::from(d).to_digit(16))
                    .ok_or("Invalid percent escape")
            };
            out.push((nibble()? * 16 + nibble()?) as u8);
        } else {
            out.push(b);
        }
    }
    let path = String::from_utf8(out).map_err(|_| "Expected UTF-8 location")?;
    if !valid_path(&path)
        || path
            .split('/')
            .next()
            .is_some_and(|name| name.contains(':'))
    {
        return Err("Expected a repository-relative RPM path".into());
    }
    Ok(path)
}

fn attribute(element: &BytesStart<'_>, key: &str) -> Result<Option<String>> {
    let mut value = None;
    for (i, attribute) in element.attributes().enumerate() {
        if i >= 128 {
            return Err("Too many XML attributes".into());
        }
        let a = attribute.map_err(|e| e.to_string())?;
        if a.key.as_ref() == "xml:base" {
            return Err("External RPM base locations are unsupported".into());
        }
        if a.key.as_ref() == key {
            if a.value.len() > 16384 {
                return Err("RPM attribute too large".into());
            }
            value = Some(
                a.normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|e| e.to_string())?
                    .into_owned(),
            );
        }
    }
    Ok(value)
}
fn number(value: &str) -> Result<u64> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid RPM size or package count".into());
    }
    value
        .parse()
        .map_err(|_| "Invalid RPM size or package count".into())
}

#[derive(Default)]
struct Record {
    primary: bool,
    path: Option<String>,
    size: Option<u64>,
    digest: Option<String>,
}
impl Record {
    fn finish(self) -> Result<Entry> {
        Ok(Entry {
            path: self.path.ok_or("Missing RPM location")?,
            size: self.size.ok_or("Missing RPM size")?,
            sha256: self.digest.ok_or("Missing RPM checksum")?,
        })
    }

    fn start(&mut self, element: &BytesStart<'_>, index: bool) -> Result<Option<Field>> {
        match element.local_name().as_ref() {
            "checksum" => {
                let kind = attribute(element, "type")?.ok_or("Missing checksum algorithm")?;
                if !kind.eq_ignore_ascii_case("sha256") || self.digest.is_some() {
                    return Err("Expected one SHA256 checksum per RPM entry".into());
                }
                return Ok(Some(Field::Checksum));
            }
            "location" => {
                let href = attribute(element, "href")?.ok_or("Missing RPM href")?;
                if self.path.replace(relative(&href)?).is_some() {
                    return Err("Duplicate RPM location".into());
                }
            }
            "size" => {
                if self.size.is_some() {
                    return Err("Duplicate RPM size".into());
                }
                if index {
                    return Ok(Some(Field::Size));
                }
                self.size = Some(number(
                    &attribute(element, "package")?.ok_or("Missing RPM package size")?,
                )?);
            }
            _ => {}
        }
        Ok(None)
    }

    fn value(&mut self, field: Field, value: &str) -> Result<()> {
        let value = value.trim();
        match field {
            Field::Checksum => {
                if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("Invalid RPM SHA256".into());
                }
                self.digest = Some(value.to_ascii_lowercase());
            }
            Field::Size => self.size = Some(number(value)?),
        }
        Ok(())
    }
}

enum Field {
    Checksum,
    Size,
}

fn parse(xml: &str, index: bool) -> Result<(Vec<Entry>, Option<Entry>)> {
    let (root, item) = if index {
        ("repomd", "data")
    } else {
        ("metadata", "package")
    };
    let mut reader = Reader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut entries = Vec::new();
    let mut primary = None;
    let mut depth = 0usize;
    let mut started = false;
    let mut expected = None;
    let mut current = None;
    let mut field = None;
    let mut text = String::new();
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) => {
                depth += 1;
                if depth > 64 || field.is_some() {
                    return Err("Invalid rpm-md element nesting".into());
                }
                let name = e.local_name();
                match depth {
                    1 => {
                        if started || name.as_ref() != root {
                            return Err(format!("Expected one {root} document"));
                        }
                        started = true;
                        let count = attribute(&e, "packages")?;
                        if !index {
                            expected = count.as_deref().map(number).transpose()?;
                        }
                    }
                    2 if name.as_ref() == item => {
                        let kind = attribute(&e, "type")?;
                        if index && kind.is_none() {
                            return Err("Missing repomd data type".into());
                        }
                        current = Some(Record {
                            primary: index && kind.as_deref() == Some("primary"),
                            ..Default::default()
                        });
                    }
                    3 if let Some(record) = &mut current => {
                        field = record.start(&e, index)?;
                        text.clear();
                    }
                    _ => {}
                }
            }
            Event::Text(t) => {
                if field.is_some() {
                    if text.len() + t.len() > 256 {
                        return Err("Oversized rpm-md checksum or size".into());
                    }
                    text.push_str(&t);
                } else if depth == 0 && !t.trim().is_empty() {
                    return Err("Unexpected text outside the rpm-md root".into());
                }
            }
            Event::End(_) => {
                if depth == 3
                    && let Some(key) = field.take()
                {
                    current
                        .as_mut()
                        .ok_or("Missing RPM record")?
                        .value(key, &text)?;
                }
                if depth == 2
                    && let Some(record) = current.take()
                {
                    if entries.len() >= MAX_RECORDS {
                        return Err("Too many RPM records".into());
                    }
                    let is_primary = record.primary;
                    let entry = record.finish()?;
                    if is_primary && primary.replace(entry.clone()).is_some() {
                        return Err("Ambiguous primary metadata".into());
                    }
                    entries.push(entry);
                }
                depth = depth.checked_sub(1).ok_or("Unexpected closing element")?;
            }
            Event::DocType(_) => return Err("Unexpected XML document type".into()),
            Event::CData(_) | Event::GeneralRef(_) if field.is_some() => {
                return Err("Expected plain checksum or size".into());
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !started || depth != 0 || expected.is_some_and(|n| n != entries.len() as u64) {
        return Err("Incomplete rpm-md document or package count mismatch".into());
    }
    entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    entries.dedup();
    if entries.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err("Conflicting RPM entries for the same path".into());
    }
    Ok((entries, primary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    #[test]
    fn published_empty_index_round_trips() {
        let tree = crate::build(vec![], 123).unwrap();
        let release = &tree["repodata/repomd.xml"];
        let entries = indexes(release).unwrap();
        assert_eq!(entries.len(), 3);
        let selected = primary(release).unwrap();
        assert!(selected.path.ends_with("-primary.xml.gz"));
        for entry in entries {
            let body = &tree[&entry.path];
            assert_eq!(entry.size, body.len() as u64);
            assert_eq!(entry.sha256, hex::encode(Sha256::digest(body)));
        }
        assert!(
            packages(&selected.path, &tree[&selected.path])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn alternate_locations_and_supported_compressions() {
        let checksum = "Aa".repeat(32);
        let body = format!(
            r#"<metadata packages="1">
          <package type="rpm">
            <name>x</name><description>text &amp; text</description>
            <checksum type="sha256" pkgid="YES">{checksum}</checksum>
            <size installed="200" package="37"/>
            <location href="Packages/a%20b+x%5E1.rpm"/>
            <format><location href="ignore"/><size>12</size></format>
          </package>
        </metadata>"#
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(body.as_bytes()).unwrap();
        let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(body.as_bytes()).unwrap();
        let zst = zstd::stream::encode_all(body.as_bytes(), 1).unwrap();
        for (suffix, bytes) in [
            ("", body.into_bytes()),
            (".gz", gz.finish().unwrap()),
            (".xz", xz.finish().unwrap()),
            (".zst", zst),
        ] {
            let href = format!("repodata/custom.xml{suffix}");
            let release = format!(
                r#"<repomd><data type="primary">
              <location href="{href}"/><size>{}</size>
              <checksum type="sha256">{}</checksum>
              <open-size>888</open-size>
            </data></repomd>"#,
                bytes.len(),
                hex::encode(Sha256::digest(&bytes))
            );
            let location = primary(release.as_bytes()).unwrap();
            assert_eq!(location.path, href);
            assert_eq!(
                packages(&location.path, &bytes).unwrap(),
                vec![Entry {
                    path: "Packages/a b+x^1.rpm".into(),
                    sha256: checksum.to_ascii_lowercase(),
                    size: 37
                }]
            );
        }
    }

    #[test]
    fn rejected_indices_do_not_return_partial_package_lists() {
        let valid = format!(
            r#"<metadata packages="1"><package><checksum type="sha256">{}</checksum><size package="42"/><location href="Packages/app.rpm"/></package></metadata>"#,
            "ab".repeat(32)
        );
        for invalid in [
            valid.replace("sha256", "sha1"),
            valid.replace("Packages/app.rpm", "../app.rpm"),
            valid.replace("Packages/app.rpm", "https://other.test/app.rpm"),
            valid.replace("<location", "<location xml:base=\"https://other.test\""),
            valid.replace("packages=\"1\"", "packages=\"2\""),
            valid.replace("</metadata>", ""),
            valid.replace("package=\"42\"", ""),
        ] {
            assert!(packages("primary.xml", invalid.as_bytes()).is_err());
        }
        assert!(packages("primary.xml.gz", b"truncated").is_err());
    }
}
