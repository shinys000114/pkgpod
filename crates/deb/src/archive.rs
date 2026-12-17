// SPDX-License-Identifier: AGPL-3.0-only
//! Read the short ar member names defined in deb(5). The archive payload
//! passes through the SHA-256 reader once and is never extracted here.
//! Control limits and decoder setup adapted from pkgpod fa6741e,
//! crates/formats/deb/src/{deb,bounded}.rs.

use sha2::{Digest, Sha256};
use std::io::{self, BufReader, Read};

const CONTROL: u64 = 1 << 20;
const CONTROL_TAR: u64 = 64 << 20;
const XZ_MEMORY: u64 = 128 << 20;
const ZSTD_WINDOW_LOG: u32 = 26;
const MAX_MEMBERS: usize = 64;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Hashed<R> {
    inner: R,
    size: u64,
    hash: Sha256,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
}

pub(super) fn inspect(input: impl Read) -> io::Result<(String, String, u64)> {
    let mut input = Hashed {
        inner: BufReader::with_capacity(64 * 1024, input),
        size: 0,
        hash: Sha256::new(),
    };
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    if &magic != b"!<arch>\n" {
        return Err(invalid("expected Debian ar archive"));
    }
    let mut control = None;
    let mut data = false;
    let mut hdr = [0; 60];
    for index in 0..=MAX_MEMBERS {
        if input.read(&mut hdr[..1])? == 0 {
            break;
        }
        if index == MAX_MEMBERS {
            return Err(invalid("too many ar members"));
        }
        input.read_exact(&mut hdr[1..])?;
        if !hdr.ends_with(b"\x60\n") {
            return Err(invalid("bad ar member header"));
        }
        let name = std::str::from_utf8(&hdr[..16])
            .map_err(|_| invalid("bad ar member name"))?
            .trim_end_matches(' ')
            .trim_end_matches('/');
        let size = std::str::from_utf8(&hdr[48..58])
            .map_err(|_| invalid("invalid ar member length"))?
            .trim_end_matches(' ')
            .parse::<u64>()
            .map_err(|_| invalid("invalid ar member length"))?;
        let mut member = input.by_ref().take(size);
        if index == 0 {
            if name != "debian-binary" || size > 64 {
                return Err(invalid("missing debian-binary"));
            }
            let mut version = String::new();
            member.read_to_string(&mut version)?;
            let Some(minor) = version.lines().next().and_then(|v| v.strip_prefix("2.")) else {
                return Err(invalid("unsupported Debian package format"));
            };
            if minor.is_empty() || !minor.bytes().all(|c| c.is_ascii_digit()) {
                return Err(invalid("invalid debian-binary"));
            }
        } else if let Some(ext) = name.strip_prefix("control.tar") {
            if control.is_some() || data || size > CONTROL_TAR {
                return Err(invalid("unexpected or oversized control archive"));
            }
            control = Some(read_control(ext, &mut member)?);
        } else if let Some(ext) = name.strip_prefix("data.tar") {
            if data
                || control.is_none()
                || size == 0
                || !matches!(ext, "" | ".gz" | ".xz" | ".zst" | ".bz2" | ".lzma")
            {
                return Err(invalid("invalid data archive"));
            }
            data = true;
        } else if !name.starts_with('_') && !data {
            return Err(invalid("unsupported Debian archive member"));
        }
        io::copy(&mut member, &mut io::sink())?;
        if member.limit() != 0 {
            return Err(invalid("truncated ar member"));
        }
        if size % 2 == 1 {
            let mut pad = [0];
            input.read_exact(&mut pad)?;
            if pad[0] != b'\n' {
                return Err(invalid("invalid ar padding"));
            }
        }
    }
    if !data {
        return Err(invalid("missing data.tar"));
    }
    Ok((
        control.ok_or_else(|| invalid("missing control.tar"))?,
        hex::encode(input.hash.finalize()),
        input.size,
    ))
}

fn read_control(ext: &str, input: impl Read) -> io::Result<String> {
    match ext {
        "" => from_tar(input),
        ".gz" => from_tar(flate2::read::MultiGzDecoder::new(input)),
        ".xz" => {
            let stream = liblzma::stream::Stream::new_stream_decoder(XZ_MEMORY, 0)?;
            from_tar(liblzma::read::XzDecoder::new_stream(input, stream))
        }
        ".zst" => {
            let mut decoder = zstd::stream::read::Decoder::new(input)?;
            decoder.window_log_max(ZSTD_WINDOW_LOG)?;
            from_tar(decoder)
        }
        _ => Err(invalid("unsupported control.tar compression")),
    }
}

fn from_tar(input: impl Read) -> io::Result<String> {
    let mut archive = tar::Archive::new(input.take(CONTROL_TAR + 1));
    let mut control = None;
    // Raw iteration avoids consuming arbitrarily sized long-name metadata.
    for entry in archive.entries()?.raw(true) {
        let mut entry = entry?;
        let path = entry.path_bytes();
        if !matches!(path.as_ref(), b"control" | b"./control") {
            continue;
        }
        if control.is_some() || !entry.header().entry_type().is_file() {
            return Err(invalid("expected a single regular control file"));
        }
        if entry.size() > CONTROL {
            return Err(invalid("control file exceeds 1 MiB"));
        }
        let mut text = String::new();
        entry.read_to_string(&mut text)?;
        if entry.size() != text.len() as u64 {
            return Err(invalid("truncated control file"));
        }
        control = Some(text);
    }
    // Drain the decoder to check its trailer, including after the control file.
    let mut tail = archive.into_inner();
    io::copy(&mut tail, &mut io::sink())?;
    if tail.limit() == 0 {
        return Err(invalid("expanded control archive exceeds 64 MiB"));
    }
    control.ok_or_else(|| invalid("missing control file"))
}
