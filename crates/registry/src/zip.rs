// SPDX-License-Identifier: AGPL-3.0-only

//! Just enough of the zip format to read packages that are zips (Go
//! modules, NuGet packages) and the zips the secret scanner opens: the
//! central directory, zip64's too (its end record, and the sizes and
//! offsets its extra field gives where the directory says 0xffffffff),
//! of a zip with bytes before it too (a jar with a launch script in
//! front); stored and deflated members ([`read`]).
//!
//! An encrypted member is listed ([`Member::encrypted`]) and never
//! read: [`read`] refuses it. A package is refused for one only where
//! it needs that member (its go.mod, its .nuspec).

use std::io::{self, Cursor, Read, Seek, SeekFrom};

/// What is wrong with a zip.
#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the zip: {}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => bad("cut short"),
            _ => bad(e.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A member of the archive, as its central directory says.
#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    /// Its size compressed.
    pub csize: u64,
    pub size: u64,
    /// Where its local header is, from the start of what is read.
    pub header: u64,
    pub flags: u16,
}

impl Member {
    /// Whether it is encrypted: listed, never read.
    pub fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// A central directory, at most.
pub const MAX_DIRECTORY: u64 = 64 << 20;

fn bad(m: impl Into<String>) -> Error {
    Error(m.into())
}

/// The `n` bytes at `at` of `b`, little-endian.
fn le(b: &[u8], at: usize, n: usize) -> Result<u64> {
    let s = b.get(at..at + n).ok_or_else(|| bad("cut short"))?;
    Ok(s.iter().rev().fold(0, |a, &x| (a << 8) | u64::from(x)))
}

/// Whether `r` has `sig` at `at`.
fn starts_with<R: Read + Seek>(r: &mut R, at: u64, sig: &[u8; 4]) -> Result<bool> {
    r.seek(SeekFrom::Start(at))?;
    let mut got = Vec::with_capacity(4);
    (&mut *r).take(4).read_to_end(&mut got)?;
    Ok(got == sig)
}

/// The end of a zip's central directory, as it says: how many members,
/// the directory's size and where it is from the zip's start; and
/// where the end record (zip64's, where there is one) is in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    pub count: u64,
    pub cd_size: u64,
    pub cd_at: u64,
    pub end: u64,
}

/// The end of the zip that ends what `r` reads, `len` bytes, zip64's
/// read where it has one: none where there is no end record (`strict`:
/// none whose comment does not run to the end exactly).
pub fn end<R: Read + Seek>(r: &mut R, len: u64, strict: bool) -> Result<Option<End>> {
    let tail_len = len.min(22 + 0xffff);
    r.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0; tail_len as usize];
    r.read_exact(&mut tail)?;
    let comment_ends = |i: usize| {
        tail.len() >= i + 22 && le(&tail, i + 20, 2).ok() == Some((tail.len() - i - 22) as u64)
    };
    let Some(e) = (0..=tail.len().saturating_sub(22))
        .rev()
        .find(|&i| tail[i..].starts_with(b"PK\x05\x06") && (!strict || comment_ends(i)))
    else {
        return Ok(None);
    };
    let count = le(&tail, e + 10, 2)?;
    let cd_size = le(&tail, e + 12, 4)?;
    let cd_at = le(&tail, e + 16, 4)?;
    let at = len - tail_len + e as u64;
    if count != 0xffff && cd_size != 0xffff_ffff && cd_at != 0xffff_ffff {
        return Ok(Some(End {
            count,
            cd_size,
            cd_at,
            end: at,
        }));
    }
    let l = e
        .checked_sub(20)
        .filter(|&l| tail[l..].starts_with(b"PK\x06\x07"))
        .ok_or_else(|| bad("a zip64 end without its locator"))?;
    // Its record is right before its locator (where it has no data of
    // its own after it), else where the locator says.
    let stated = le(&tail, l + 8, 8)?;
    let rec_at = match (at - 20).checked_sub(56) {
        Some(b) if starts_with(r, b, b"PK\x06\x06")? => b,
        _ => stated,
    };
    r.seek(SeekFrom::Start(rec_at))?;
    let mut rec = [0u8; 56];
    r.read_exact(&mut rec)?;
    if !rec.starts_with(b"PK\x06\x06") {
        return Err(bad("no zip64 end of central directory"));
    }
    Ok(Some(End {
        count: le(&rec, 32, 8)?,
        cd_size: le(&rec, 40, 8)?,
        cd_at: le(&rec, 48, 8)?,
        end: rec_at,
    }))
}

/// The members of the zip that ends what `r` reads, from its central
/// directory (found from the end, zip64's too): at most `max` and one
/// more. A zip with bytes before it (a launch script) is read where its
/// directory is, right before its end, its offsets counted from its
/// own start. Names must be UTF-8 where `utf8` says (a package's), else
/// are read as they are, what is not UTF-8 replaced.
pub fn directory<R: Read + Seek>(r: &mut R, max: u64, utf8: bool) -> Result<Vec<Member>> {
    let len = r.seek(SeekFrom::End(0))?;
    let z = end(r, len, false)?.ok_or_else(|| bad("no end of central directory"))?;
    // Where its offsets count from: the file's start, or the zip's.
    let base = match z
        .end
        .checked_sub(z.cd_size)
        .and_then(|s| s.checked_sub(z.cd_at))
    {
        Some(b) if b > 0 && starts_with(r, b + z.cd_at, b"PK\x01\x02")? => b,
        _ => 0,
    };
    if z.cd_size > MAX_DIRECTORY
        || (base + z.cd_at)
            .checked_add(z.cd_size)
            .is_none_or(|end| end > len)
    {
        return Err(bad("a central directory that is not in the file"));
    }
    r.seek(SeekFrom::Start(base + z.cd_at))?;
    let mut cd = vec![0; z.cd_size as usize];
    r.read_exact(&mut cd)?;
    let mut out = Vec::new();
    let mut at = 0;
    for _ in 0..z.count.min(max.saturating_add(1)) {
        if cd.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(bad("a broken central directory"));
        }
        let flags = le(&cd, at + 8, 2)? as u16;
        let method = le(&cd, at + 10, 2)? as u16;
        let crc = le(&cd, at + 16, 4)? as u32;
        let mut csize = le(&cd, at + 20, 4)?;
        let mut size = le(&cd, at + 24, 4)?;
        let nlen = le(&cd, at + 28, 2)? as usize;
        let elen = le(&cd, at + 30, 2)? as usize;
        let clen = le(&cd, at + 32, 2)? as usize;
        let mut header = le(&cd, at + 42, 4)?;
        let name = cd
            .get(at + 46..at + 46 + nlen)
            .ok_or_else(|| bad("cut short"))?;
        let extra = cd
            .get(at + 46 + nlen..at + 46 + nlen + elen)
            .ok_or_else(|| bad("cut short"))?;
        // zip64's sizes and offset, those that are 0xffffffff above, in
        // this order.
        if let Some(mut z) = zip64_extra(extra) {
            for v in [&mut size, &mut csize, &mut header] {
                if *v == 0xffff_ffff && z.len() >= 8 {
                    *v = le(z, 0, 8)?;
                    z = &z[8..];
                }
            }
        }
        let name = match utf8 {
            true => String::from_utf8(name.to_vec()).map_err(|_| bad("a name not in UTF-8"))?,
            false => String::from_utf8_lossy(name).into_owned(),
        };
        out.push(Member {
            name,
            method,
            crc,
            csize,
            size,
            header: base.saturating_add(header),
            flags,
        });
        at += 46 + nlen + elen + clen;
    }
    Ok(out)
}

/// The data of a zip64 extra field (id 1) in `extra`.
fn zip64_extra(mut extra: &[u8]) -> Option<&[u8]> {
    while extra.len() >= 4 {
        let id = u16::from_le_bytes([extra[0], extra[1]]);
        let n = usize::from(u16::from_le_bytes([extra[2], extra[3]]));
        let data = extra.get(4..4 + n)?;
        if id == 1 {
            return Some(data);
        }
        extra = &extra[4 + n..];
    }
    None
}

/// Where the data of the member whose local header is at `header`
/// starts.
pub fn data_at<R: Read + Seek>(r: &mut R, header: u64) -> Result<u64> {
    r.seek(SeekFrom::Start(header))?;
    let mut h = [0u8; 30];
    r.read_exact(&mut h)?;
    if !h.starts_with(b"PK\x03\x04") {
        return Err(bad("no local header"));
    }
    Ok(header.saturating_add(30 + le(&h, 26, 2)? + le(&h, 28, 2)?))
}

/// The members of a zip held whole in `data`, from its central
/// directory.
pub fn members(data: &[u8]) -> Result<Vec<Member>> {
    directory(&mut Cursor::new(data), u64::MAX, true)
}

/// The content of a member, at most `max` bytes, its CRC checked. An
/// encrypted member is refused.
pub fn read(data: &[u8], m: &Member, max: u64) -> Result<Vec<u8>> {
    if m.encrypted() {
        return Err(bad(format!("{} is encrypted", m.name)));
    }
    if m.size > max {
        return Err(bad(format!("{} is larger than {max} bytes", m.name)));
    }
    let start = data_at(&mut Cursor::new(data), m.header)
        .map_err(|e| bad(format!("{}: {}", m.name, e.0)))?;
    let raw = start
        .checked_add(m.csize)
        .and_then(|end| {
            let (start, end) = (usize::try_from(start).ok()?, usize::try_from(end).ok()?);
            data.get(start..end)
        })
        .ok_or_else(|| bad("cut short"))?;
    let out = match m.method {
        0 if m.csize == m.size => raw.to_vec(),
        0 => return Err(bad("Stored entry size mismatch")),
        8 => {
            // No further than the size it claims (checked against the
            // limit above): a member that inflates to more is refused
            // without being held whole.
            let mut v = Vec::new();
            flate2::read::DeflateDecoder::new(raw)
                .take(m.size.saturating_add(1))
                .read_to_end(&mut v)
                .map_err(|e| bad(format!("{}: {e}", m.name)))?;
            v
        }
        other => {
            return Err(bad(format!(
                "{}: compression method {other} is not supported",
                m.name
            )));
        }
    };
    if out.len() as u64 != m.size || crc32fast::hash(&out) != m.crc {
        return Err(bad(format!("{}: its size or CRC is wrong", m.name)));
    }
    Ok(out)
}

/// A zip of `(name, content, deflate)` members, as zip tools write it.
#[cfg(test)]
pub fn make(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
    make_as(files, false, &[])
}

/// A zip of `(name, content, deflate)` members: in zip64's form where
/// `zip64` says (as `zip -fz` writes it: each member's sizes and offset
/// in zip64 extra fields, the directory's end in a zip64 end record),
/// the members named in `encrypted` marked so (their content as it is).
#[cfg(test)]
pub fn make_as(files: &[(&str, &[u8], bool)], zip64: bool, encrypted: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let u32_or_64 = |n: u64| if zip64 { u32::MAX } else { n as u32 };
    for (name, data, deflate) in files {
        let body = if *deflate {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut e, data).unwrap();
            e.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if *deflate { 8 } else { 0 };
        let flags: u16 = if encrypted.contains(name) { 1 } else { 0 };
        let version: u16 = if zip64 { 45 } else { 20 };
        let crc = crc32fast::hash(data);
        let at = out.len() as u64;
        let (size, csize) = (data.len() as u64, body.len() as u64);
        let mut local_extra = Vec::new();
        let mut extra = Vec::new();
        if zip64 {
            local_extra.extend_from_slice(&1u16.to_le_bytes());
            local_extra.extend_from_slice(&16u16.to_le_bytes());
            local_extra.extend_from_slice(&size.to_le_bytes());
            local_extra.extend_from_slice(&csize.to_le_bytes());
            extra.extend_from_slice(&1u16.to_le_bytes());
            extra.extend_from_slice(&24u16.to_le_bytes());
            extra.extend_from_slice(&size.to_le_bytes());
            extra.extend_from_slice(&csize.to_le_bytes());
            extra.extend_from_slice(&at.to_le_bytes());
        }
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&u32_or_64(csize).to_le_bytes());
        out.extend_from_slice(&u32_or_64(size).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&local_extra);
        out.extend_from_slice(&body);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&version.to_le_bytes());
        central.extend_from_slice(&version.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 4]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&u32_or_64(csize).to_le_bytes());
        central.extend_from_slice(&u32_or_64(size).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 10]);
        central.extend_from_slice(&u32_or_64(at).to_le_bytes());
        central.extend_from_slice(name.as_bytes());
        central.extend_from_slice(&extra);
    }
    let cd_at = out.len() as u64;
    let count = files.len() as u64;
    out.extend_from_slice(&central);
    if zip64 {
        let rec_at = out.len() as u64;
        out.extend_from_slice(b"PK\x06\x06");
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(central.len() as u64).to_le_bytes());
        out.extend_from_slice(&cd_at.to_le_bytes());
        out.extend_from_slice(b"PK\x06\x07");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&rec_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    let count16 = if zip64 { u16::MAX } else { count as u16 };
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count16.to_le_bytes());
    out.extend_from_slice(&count16.to_le_bytes());
    out.extend_from_slice(&u32_or_64(central.len() as u64).to_le_bytes());
    out.extend_from_slice(&u32_or_64(cd_at).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_and_deflated() {
        let z = make(&[
            ("a/x.txt", b"hello", false),
            ("a/y.txt", &[7u8; 5000], true),
        ]);
        let ms = members(&z).unwrap();
        assert_eq!(ms.len(), 2);
        assert_eq!(read(&z, &ms[0], 100).unwrap(), b"hello");
        assert_eq!(read(&z, &ms[1], 10_000).unwrap(), vec![7u8; 5000]);
        assert!(read(&z, &ms[1], 100).is_err(), "over the limit");
        let mut broken = z.clone();
        let i = broken.windows(5).position(|w| w == b"hello").unwrap();
        broken[i] = b'j';
        assert!(
            read(&broken, &members(&broken).unwrap()[0], 100).is_err(),
            "CRC"
        );
        assert!(members(&z[..z.len() - 3]).is_err());
    }

    #[test]
    fn a_member_inflates_no_further_than_its_size() {
        // The directory says 5 bytes; the data inflates to 4 MiB. Reading
        // stops after the size it gave, whatever the caller allows.
        let mut z = make(&[("big", &vec![0u8; 4 << 20], true)]);
        let cd = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[cd + 24..cd + 28].copy_from_slice(&5u32.to_le_bytes());
        let m = &members(&z).unwrap()[0];
        assert_eq!(m.size, 5);
        let e = read(&z, m, u64::MAX).unwrap_err();
        assert!(e.0.contains("size or CRC"), "{e}");
    }

    /// A zip64 archive is read as the same zip in its plain form: its
    /// directory's end from the zip64 end record, each member's sizes
    /// and offset from its zip64 extra field. With bytes before it, its
    /// offsets are counted from its own start.
    #[test]
    fn zip64() {
        let files: &[(&str, &[u8], bool)] = &[
            ("a/x.txt", b"hello", false),
            ("a/y.txt", &[7u8; 5000], true),
        ];
        let z = make_as(files, true, &[]);
        assert!(z.windows(4).any(|w| w == b"PK\x06\x06"));
        let plain = make(files);
        let ms = members(&z).unwrap();
        let shown = |ms: &[Member]| {
            ms.iter()
                .map(|m| (m.name.clone(), m.method, m.crc, m.csize, m.size))
                .collect::<Vec<_>>()
        };
        assert_eq!(shown(&ms), shown(&members(&plain).unwrap()));
        assert_eq!(ms[1].size, 5000);
        assert_eq!(read(&z, &ms[0], 100).unwrap(), b"hello");
        assert_eq!(read(&z, &ms[1], 10_000).unwrap(), vec![7u8; 5000]);
        assert!(read(&z, &ms[1], 100).is_err(), "over the limit");

        let mut behind = b"#!/bin/sh\nexit 0\n".to_vec();
        behind.extend_from_slice(&z);
        let ms = directory(&mut Cursor::new(&behind[..]), u64::MAX, true).unwrap();
        assert_eq!(read(&behind, &ms[1], 10_000).unwrap(), vec![7u8; 5000]);

        // Its end record's locator gone: refused, not read as an empty zip.
        let mut cut = z.clone();
        let l = cut.windows(4).rposition(|w| w == b"PK\x06\x07").unwrap();
        cut[l] = b'X';
        let e = members(&cut).unwrap_err();
        assert!(e.0.contains("locator"), "{e}");
    }

    /// An encrypted member is listed, marked so, and refused when it is
    /// read; the others are read.
    #[test]
    fn an_encrypted_member_beside_readable_ones() {
        let z = make_as(
            &[
                ("a.txt", b"hello", false),
                ("secret.txt", b"hidden", true),
                ("b.txt", b"world", true),
            ],
            false,
            &["secret.txt"],
        );
        let ms = members(&z).unwrap();
        let marked: Vec<(&str, bool)> = ms
            .iter()
            .map(|m| (m.name.as_str(), m.encrypted()))
            .collect();
        assert_eq!(
            marked,
            [("a.txt", false), ("secret.txt", true), ("b.txt", false)]
        );
        assert_eq!(read(&z, &ms[0], 100).unwrap(), b"hello");
        assert_eq!(read(&z, &ms[2], 100).unwrap(), b"world");
        let e = read(&z, &ms[1], 100).unwrap_err();
        assert_eq!(e.to_string(), "the zip: secret.txt is encrypted");
        let z64 = make_as(&[("a", b"x", false), ("b", b"y", false)], true, &["b"]);
        let ms = members(&z64).unwrap();
        assert!(!ms[0].encrypted() && ms[1].encrypted());
    }

    /// Sizes and offsets a zip64 directory gives are any 64-bit value:
    /// one past the data is refused, never an overflow.
    #[test]
    fn sizes_past_the_data_are_refused() {
        let z = make(&[("a", b"hello", false)]);
        let mut m = members(&z).unwrap().remove(0);
        m.csize = u64::MAX;
        assert_eq!(read(&z, &m, u64::MAX).unwrap_err().0, "cut short");
        m.csize = 5;
        m.size = u64::MAX;
        assert!(read(&z, &m, u64::MAX).is_err());
        m.header = u64::MAX - 10;
        assert!(read(&z, &m, u64::MAX).is_err());
        // A directory said to be past the file.
        let mut z64 = make_as(&[("a", b"x", false)], true, &[]);
        let r = z64.windows(4).rposition(|w| w == b"PK\x06\x06").unwrap();
        z64[r + 48..r + 56].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
        let e = members(&z64).unwrap_err();
        assert!(e.0.contains("not in the file"), "{e}");
        // A count larger than the directory holds.
        let mut z64 = make_as(&[("a", b"x", false)], true, &[]);
        z64[r + 32..r + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        let e = members(&z64).unwrap_err();
        assert!(e.0.contains("broken central directory"), "{e}");
    }
}
