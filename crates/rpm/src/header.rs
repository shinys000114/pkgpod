// SPDX-License-Identifier: AGPL-3.0-only

use crate::{Result, bad};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;

const MAX_PACKAGE: u64 = 4 << 30;
const MAX_FIELDS: usize = 65536;
const MAX_ELEMENTS: usize = 1 << 18;

pub(crate) struct Rpm {
    pub signature: Header,
    pub header: Header,
    pub source: bool,
    pub start: usize,
    pub end: usize,
    pub sha256: String,
    pub size: u64,
}

struct Field {
    kind: u32,
    offset: usize,
    count: usize,
    width: usize,
}

pub(crate) struct Header {
    raw: Vec<u8>,
    fields: HashMap<u32, Field>,
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().expect("fixed-width RPM field"))
}

impl Header {
    fn read(reader: &mut impl Read, max_bytes: usize) -> Result<Self> {
        let mut preamble = [0; 16];
        reader.read_exact(&mut preamble)?;
        if preamble[..4] != [0x8e, 0xad, 0xe8, 1] {
            return Err(bad("missing header or unsupported header version"));
        }
        let n = word(&preamble[8..]) as usize;
        let size = word(&preamble[12..]) as usize;
        if n > MAX_FIELDS || size > max_bytes {
            return Err(bad("header too large"));
        }
        let store = 16 + n * 16;
        let mut raw = vec![0; store + size];
        raw[..16].copy_from_slice(&preamble);
        reader.read_exact(&mut raw[16..])?;
        let mut fields = HashMap::with_capacity(n);
        for row in raw[16..store].as_chunks::<16>().0 {
            let tag = word(row);
            let kind = word(&row[4..]);
            let offset = word(&row[8..]) as usize;
            let count = word(&row[12..]) as usize;
            let width = match kind {
                3 => 2,
                4 => 4,
                5 => 8,
                0..=2 | 6..=9 => 1,
                _ => return Err(bad(format!("unsupported type {kind} in tag {tag}"))),
            };
            if offset > size
                || count > (size - offset) / width
                || (kind != 7 && count > MAX_ELEMENTS)
            {
                return Err(bad(format!("invalid bounds for tag {tag}")));
            }
            let field = Field {
                kind,
                offset: store + offset,
                count,
                width,
            };
            if fields.insert(tag, field).is_some() {
                return Err(bad(format!("duplicate header tag {tag}")));
            }
        }
        Ok(Self { raw, fields })
    }

    pub fn has(&self, tag: u32) -> bool {
        self.fields.contains_key(&tag)
    }

    fn text(&self, tag: u32, max: usize) -> Result<Vec<&str>> {
        let Some(field) = self.fields.get(&tag) else {
            return Ok(Vec::new());
        };
        let n = match field.kind {
            6 if field.count == 1 => 1,
            8 => field.count,
            9 => field.count.min(1), // default translation
            _ => return Err(bad(format!("invalid string tag {tag}"))),
        }
        .min(max);
        let mut rest = &self.raw[field.offset..];
        let mut strings = Vec::with_capacity(n);
        for _ in 0..n {
            let end = rest
                .iter()
                .position(|&ch| ch == 0)
                .ok_or_else(|| bad(format!("unterminated string in tag {tag}")))?;
            if end > 1 << 20 {
                return Err(bad("oversized single tag string"));
            }
            let text = std::str::from_utf8(&rest[..end])
                .map_err(|_| bad(format!("invalid UTF-8 in tag {tag}")))?;
            if text.chars().any(|c| {
                matches!(c, '\u{fffe}' | '\u{ffff}')
                    || (c < ' ' && !matches!(c, '\n' | '\t' | '\r'))
            }) {
                return Err(bad(format!("invalid XML text in tag {tag}")));
            }
            strings.push(text);
            rest = &rest[end + 1..];
        }
        Ok(strings)
    }

    pub fn strings(&self, tag: u32) -> Result<Vec<&str>> {
        self.text(tag, MAX_ELEMENTS)
    }
    pub fn string(&self, tag: u32) -> Result<&str> {
        Ok(self.text(tag, 1)?.first().copied().unwrap_or_default())
    }

    pub fn numbers(&self, tag: u32) -> Result<Vec<u64>> {
        let Some(f) = self.fields.get(&tag) else {
            return Ok(Vec::new());
        };
        if !(3..=5).contains(&f.kind) {
            return Err(bad(format!("invalid number tag {tag}")));
        }
        Ok(self.raw[f.offset..]
            .chunks_exact(f.width)
            .take(f.count)
            .map(|bytes| {
                bytes
                    .iter()
                    .fold(0u64, |n, &byte| (n << 8) | u64::from(byte))
            })
            .collect())
    }

    pub fn number(&self, tag: u32) -> Result<Option<u64>> {
        if self.fields.get(&tag).is_some_and(|f| f.count != 1) {
            return Err(bad(format!("expected one value for tag {tag}")));
        }
        Ok(self.numbers(tag)?.first().copied())
    }
}

pub(crate) fn read(mut input: impl Read) -> Result<Rpm> {
    let mut lead = [0; 96];
    input.read_exact(&mut lead)?;
    if lead[..4] != [0xed, 0xab, 0xee, 0xdb] {
        return Err(bad("missing RPM lead"));
    }
    let signature = Header::read(&mut input, 4 << 20)?;
    let mut padding = [0; 7];
    let sig_end = lead.len() + signature.raw.len();
    let start = sig_end.next_multiple_of(8);
    let padding = &mut padding[..start - sig_end];
    input.read_exact(padding)?;
    let header = Header::read(&mut input, 32 << 20)?;
    let end = start + header.raw.len();
    if signature.has(273) && signature.string(273)? != hex::encode(Sha256::digest(&header.raw)) {
        return Err(bad("header digest mismatch"));
    }
    let source = lead[6..8] == [0, 1] || header.has(1106);
    let mut hash = Sha256::new();
    hash.update(lead);
    hash.update(&signature.raw);
    hash.update(padding);
    hash.update(&header.raw);

    // The compressed payload is never expanded or accumulated in memory.
    let mut payload = Sha256::new();
    let mut size = end as u64;
    let mut buf = [0; 65536];
    loop {
        let n = match input.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > MAX_PACKAGE {
            return Err(bad("package exceeds 4 GiB"));
        }
        hash.update(&buf[..n]);
        payload.update(&buf[..n]);
    }
    let declared = signature.number(270)?.or(signature.number(1000)?);
    if size == end as u64 || declared.is_some_and(|n| n != size - start as u64) {
        return Err(bad("missing or incorrectly sized RPM payload"));
    }
    if header.number(5093)? == Some(8) && header.string(5092)? != hex::encode(payload.finalize()) {
        return Err(bad("payload digest mismatch"));
    }
    Ok(Rpm {
        header,
        signature,
        source,
        start,
        end,
        size,
        sha256: hex::encode(hash.finalize()),
    })
}
