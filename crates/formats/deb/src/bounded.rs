// SPDX-License-Identifier: AGPL-3.0-only

//! Reading compressed text that may come from anyone (a package's
//! data.tar, a mirror's indexes and Contents files) within bounds: an
//! xz decoder that takes at most [`XZ_MEMORY`], and lines read to a
//! length, a longer one passed over without being kept.

use std::io::{self, BufRead, Read};

/// The most memory an xz decoder takes: its dictionary, which the file
/// declares (up to 1.5 GiB). `xz -9`'s is 64 MiB, the largest of its
/// presets, which dpkg and Debian's archive use at most.
pub(crate) const XZ_MEMORY: u64 = 128 << 20;

/// An xz decoder of `r` that takes at most [`XZ_MEMORY`] ([`xz_within`]).
pub(crate) fn xz<R: Read>(r: R) -> io::Result<Xz<R>> {
    xz_within(r, XZ_MEMORY)
}

/// An xz decoder of one stream of `r` that takes at most `memory`
/// bytes: a file whose dictionary needs more is not read, and says so.
pub(crate) fn xz_within<R: Read>(r: R, memory: u64) -> io::Result<Xz<R>> {
    let stream = liblzma::stream::Stream::new_stream_decoder(memory, 0)?;
    Ok(Xz {
        inner: liblzma::read::XzDecoder::new_stream(r, stream),
        memory,
    })
}

/// An xz decoder within a memory bound ([`xz_within`]).
pub(crate) struct Xz<R: Read> {
    inner: liblzma::read::XzDecoder<R>,
    memory: u64,
}

impl<R: Read> Read for Xz<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf).map_err(|e| {
            let past = e
                .get_ref()
                .and_then(|x| x.downcast_ref::<liblzma::stream::Error>())
                == Some(&liblzma::stream::Error::MemLimit);
            if !past {
                return e;
            }
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "xz data that needs more than {} MiB of memory to decompress",
                    self.memory >> 20
                ),
            )
        })
    }
}

/// How [`read_line`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Line {
    /// The text ended: nothing was read.
    End,
    /// A line, in the buffer (with its `\n`, but at the end of the text).
    Whole,
    /// A line longer than the bound, read to its end and dropped.
    Long,
    /// `stop` said to stop, inside a long line.
    Stopped,
}

/// Reads the next line of `r` into `buf` (cleared first): at most `max`
/// bytes of it, its `\n` aside. A longer one is read on to its end
/// without being kept, `stop` asked between each piece of it (a line of
/// gigabytes takes seconds).
pub(crate) fn read_line(
    r: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max: usize,
    stop: &mut dyn FnMut() -> bool,
) -> io::Result<Line> {
    buf.clear();
    let n = r.by_ref().take(max as u64 + 1).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(Line::End);
    }
    if buf.last() == Some(&b'\n') || n <= max {
        return Ok(Line::Whole);
    }
    buf.clear();
    loop {
        if stop() {
            return Ok(Line::Stopped);
        }
        let piece = r.fill_buf()?;
        if piece.is_empty() {
            return Ok(Line::Long);
        }
        match piece.iter().position(|b| *b == b'\n') {
            Some(i) => {
                r.consume(i + 1);
                return Ok(Line::Long);
            }
            None => {
                let n = piece.len();
                r.consume(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines up to the bound are read whole; a longer one is passed over
    /// to the next, or stopped inside when asked to.
    #[test]
    fn diff_and_contents_lines_are_read_to_a_bound() {
        let text = format!("short\n{}\nnext\nlast", "x".repeat(100));
        let mut r = io::BufReader::with_capacity(16, text.as_bytes());
        let mut buf = Vec::new();
        let mut never = || false;
        let mut got = Vec::new();
        loop {
            let l = read_line(&mut r, &mut buf, 10, &mut never).unwrap();
            if l == Line::End {
                break;
            }
            got.push((l, String::from_utf8(buf.clone()).unwrap()));
        }
        assert_eq!(
            got,
            [
                (Line::Whole, "short\n".to_string()),
                (Line::Long, String::new()),
                (Line::Whole, "next\n".to_string()),
                (Line::Whole, "last".to_string()),
            ]
        );
        // A line of exactly the bound, and one without an end past it.
        let text = format!("{}\n{}", "y".repeat(10), "z".repeat(30));
        let mut r = io::BufReader::with_capacity(8, text.as_bytes());
        assert_eq!(
            read_line(&mut r, &mut buf, 10, &mut never).unwrap(),
            Line::Whole
        );
        assert_eq!(buf.len(), 11);
        assert_eq!(
            read_line(&mut r, &mut buf, 10, &mut never).unwrap(),
            Line::Long
        );
        assert_eq!(
            read_line(&mut r, &mut buf, 10, &mut never).unwrap(),
            Line::End
        );
        // Told to stop inside the long line.
        let mut r = io::BufReader::with_capacity(8, text.as_bytes());
        let mut asked = 0;
        let mut stop = || {
            asked += 1;
            asked > 1
        };
        read_line(&mut r, &mut buf, 10, &mut stop).unwrap();
        assert_eq!(
            read_line(&mut r, &mut buf, 10, &mut stop).unwrap(),
            Line::Stopped
        );
    }

    /// An xz stream whose dictionary needs more memory than allowed is
    /// not read, and the error says why; within the bound it is.
    #[test]
    fn diff_and_contents_xz_within_a_memory_bound() {
        let packed = liblzma::encode_all(&b"hello\n"[..], 6).unwrap();
        let mut out = String::new();
        xz(&packed[..]).unwrap().read_to_string(&mut out).unwrap();
        assert_eq!(out, "hello\n");
        let err = xz_within(&packed[..], 1 << 20)
            .unwrap()
            .read_to_string(&mut out)
            .unwrap_err();
        assert!(
            err.to_string().contains("more than 1 MiB of memory"),
            "{err}"
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
