// SPDX-License-Identifier: AGPL-3.0-only

//! Opening what is uploaded, to read every file in it with the secret
//! rules ([`super::secrets`]).
//!
//! Each file is told by its first bytes, not its name, and opened when
//! it is one of these, then each file in it the same way:
//!
//! - ar (a deb, with its control.tar.* and data.tar.*);
//! - tar (GNU and POSIX; read on past end-of-archive blocks, so a tar
//!   of several tars joined, as an apk is, is read whole);
//! - zip (a wheel, jar, nupkg or .conda): stored, deflated, bzip2 and
//!   zstd members, zip64 too; found by its first bytes, or by the end
//!   of its central directory at the file's end (a jar with a launch
//!   script in front, whose script is read too);
//! - an rpm: its lead and headers passed over, then its payload, a
//!   newc cpio archive (compressed or not);
//! - a newc cpio archive;
//! - gzip, xz, zstd and bzip2 streams, each of several streams joined
//!   read whole (an apk is gzip streams joined).
//!
//! A file that is none of these is read for secrets as it is.
//!
//! What is read is bounded ([`Limits`]), as an upload may be made to
//! be large when opened: past a limit the scan stops, or passes that
//! file over, and says why in [`Scan::incomplete`]. It never fails:
//! a file that is not what its first bytes say is told there too. A
//! zip whose members cannot be read (a damaged one, an encrypted
//! member, a compression method not read) is told in
//! [`Scan::unreadable`] as well: what it holds was not looked at. The
//! files of one upload are read in one scan ([`scan_files`]), within
//! one budget and, where it is given, a deadline.
//!
//! A level is an archive opened: the members of the file uploaded are
//! one level down, the members of those two, and so on. Compression is
//! no level (a .tar.gz is one archive), but at most three compressions
//! on one another are undone, so a stream that unpacks to itself ends.

use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Instant;

use serde::Serialize;

use super::{Finding, secrets};

/// How much a scan reads at most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Bytes out of decompression, in all (1 GiB).
    pub unpacked: u64,
    /// Members of archives, at every level together (100 000).
    pub entries: u64,
    /// Bytes read of one file (32 MiB): a larger one is read to there.
    /// A zip in an archive is held whole to be read, so one larger is
    /// not opened.
    pub file: u64,
    /// Archives opened one in another (4).
    pub depth: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            unpacked: 1 << 30,
            entries: 100_000,
            file: 32 << 20,
            depth: 4,
        }
    }
}

/// What a scan found, and what it did not read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Scan {
    pub findings: Vec<Finding>,
    /// Why the scan did not see everything, one line each: empty when
    /// it did.
    pub incomplete: Vec<String>,
    /// Of those, the zips not read, or not whole, for their form: a
    /// damaged one, an encrypted member, a compression method not read
    /// (each also in `incomplete`).
    pub unreadable: Vec<String>,
    /// It stopped at its deadline.
    pub late: bool,
    /// Files read for secrets.
    pub files: u64,
    /// Members of archives met.
    pub entries: u64,
    /// Bytes out of decompression.
    pub unpacked: u64,
}

impl Scan {
    /// Whether every file was read whole.
    pub fn complete(&self) -> bool {
        self.incomplete.is_empty()
    }
}

/// Bytes read to tell what a file is: a tar's magic is at 257.
const HEAD: usize = 512;
/// Compressions undone on one another, at most.
const MAX_WRAPS: usize = 3;
/// Reasons told in [`Scan::incomplete`], at most.
const MAX_NOTES: usize = 20;
/// Findings told of one scan, at most.
const MAX_FINDINGS: usize = 1000;
/// The memory an xz decoder may take (its dictionary): `xz -9`'s is
/// 64 MiB.
const XZ_MEMORY: u64 = 128 << 20;
/// A zip's central directory, at most.
const MAX_DIRECTORY: u64 = 64 << 20;
/// A cpio member's name, at most.
const MAX_NAME: u64 = 4096;

/// Scans the file at `path`, called `name` in findings (the path it has
/// in its repository, say).
pub fn scan_file(path: &Path, name: &str, limits: &Limits) -> Scan {
    scan_files(&[(path, name)], limits, None)
}

/// Scans the files at each path, called by its name in findings, as one
/// upload: within one budget of [`Limits`] and, where given, by
/// `deadline` (past it the scan stops, [`Scan::late`]).
pub fn scan_files(files: &[(&Path, &str)], limits: &Limits, deadline: Option<Instant>) -> Scan {
    let budget = Budget {
        used: Cell::new(0),
        max: limits.unpacked,
        deadline,
    };
    let mut w = Walk::new(limits, &budget);
    for (path, name) in files {
        if w.stop || w.late() {
            break;
        }
        w.file(path, name);
    }
    w.done()
}

/// Scans what `r` reads, called `name` in findings. A zip is held
/// whole to be read, so one larger than [`Limits::file`] is not opened.
pub fn scan_reader(mut r: impl Read, name: &str, limits: &Limits) -> Scan {
    let budget = Budget {
        used: Cell::new(0),
        max: limits.unpacked,
        deadline: None,
    };
    let mut w = Walk::new(limits, &budget);
    w.visit(&mut r, name, 0, 0);
    w.done()
}

/// What a file is, by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Gzip,
    Xz,
    Zstd,
    Bzip2,
    Ar,
    Tar,
    Zip,
    Rpm,
    Cpio,
    Plain,
}

fn sniff(h: &[u8]) -> Kind {
    let bzip2 = h.len() >= 10
        && h.starts_with(b"BZh")
        && (b'1'..=b'9').contains(&h[3])
        // A block, or the end of an empty stream.
        && (h[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]
            || h[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90]);
    let cpio = (h.starts_with(b"070701") || h.starts_with(b"070702"))
        && h.len() >= 110
        && h[6..110].iter().all(u8::is_ascii_hexdigit);
    if h.starts_with(&[0x1f, 0x8b]) {
        Kind::Gzip
    } else if h.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Kind::Xz
    } else if h.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Kind::Zstd
    } else if bzip2 {
        Kind::Bzip2
    } else if h.starts_with(b"!<arch>\n") {
        Kind::Ar
    } else if h.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        Kind::Rpm
    } else if h.starts_with(b"PK\x03\x04") || h.starts_with(b"PK\x05\x06") {
        Kind::Zip
    } else if cpio {
        Kind::Cpio
    } else if h.get(257..262) == Some(b"ustar") {
        Kind::Tar
    } else {
        Kind::Plain
    }
}

/// What `f` is, read from where it is, which it is left at.
fn peek_kind<R: Read + Seek>(f: &mut R) -> io::Result<Kind> {
    let at = f.stream_position()?;
    let mut head = Vec::with_capacity(HEAD);
    (&mut *f).take(HEAD as u64).read_to_end(&mut head)?;
    f.seek(SeekFrom::Start(at))?;
    Ok(sniff(&head))
}

/// A reader of a stream from its start again, after its head was read.
type Again<R> = io::Chain<Cursor<Vec<u8>>, R>;

/// What `r` is, and a reader of all of it again.
fn peek<R: Read>(mut r: R) -> io::Result<(Kind, Again<R>)> {
    let mut head = Vec::with_capacity(HEAD);
    (&mut r).take(HEAD as u64).read_to_end(&mut head)?;
    Ok((sniff(&head), Cursor::new(head).chain(r)))
}

/// A decoder of `r`, compressed as `kind` says, reading on through
/// streams joined one after another.
fn decoder<'r, R: Read + 'r>(kind: Kind, r: R) -> io::Result<Box<dyn Read + 'r>> {
    Ok(match kind {
        Kind::Gzip => Box::new(flate2::read::MultiGzDecoder::new(r)),
        Kind::Xz => {
            let s = liblzma::stream::Stream::new_stream_decoder(
                XZ_MEMORY,
                liblzma::stream::CONCATENATED,
            )
            .map_err(io::Error::other)?;
            Box::new(liblzma::read::XzDecoder::new_stream(r, s))
        }
        Kind::Zstd => Box::new(zstd::stream::read::Decoder::new(r)?),
        Kind::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(r)),
        _ => return Err(io::Error::other("not compressed")),
    })
}

/// The bytes out of decompression so far, how many may be, and until
/// when the scan may read.
struct Budget {
    used: Cell<u64>,
    max: u64,
    deadline: Option<Instant>,
}

impl Budget {
    fn over(&self) -> bool {
        self.used.get() > self.max
    }

    fn late(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// A decompressor whose bytes are counted: it fails once past the
/// budget or its time.
struct Counted<'b, R> {
    inner: R,
    budget: &'b Budget,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.budget.over() {
            return Err(io::Error::other("past the unpacked limit"));
        }
        if self.budget.late() {
            return Err(io::Error::other("past its time"));
        }
        let n = self.inner.read(buf)?;
        self.budget.used.set(self.budget.used.get() + n as u64);
        if self.budget.over() {
            return Err(io::Error::other("past the unpacked limit"));
        }
        Ok(n)
    }
}

/// A size as told: whole MiB where it is, else bytes.
fn size(n: u64) -> String {
    if n >= 1 << 20 && n.is_multiple_of(1 << 20) {
        format!("{} MiB", n >> 20)
    } else {
        format!("{n} bytes")
    }
}

/// One scan's walk through archives.
struct Walk<'a> {
    lim: &'a Limits,
    budget: &'a Budget,
    scan: Scan,
    stop: bool,
}

impl<'a> Walk<'a> {
    fn new(lim: &'a Limits, budget: &'a Budget) -> Walk<'a> {
        Walk {
            lim,
            budget,
            scan: Scan::default(),
            stop: false,
        }
    }

    fn done(mut self) -> Scan {
        self.scan.unpacked = self.budget.used.get();
        self.scan
    }

    fn note(&mut self, why: String) {
        let n = &mut self.scan.incomplete;
        if n.len() < MAX_NOTES {
            n.push(why);
        } else if n.len() == MAX_NOTES {
            n.push("more not told".into());
        }
    }

    /// Stops the scan, saying why.
    fn halt(&mut self, why: String) {
        if !self.stop {
            self.stop = true;
            self.note(why);
        }
    }

    /// Notes `why` a zip's content was not read for its form.
    fn unreadable(&mut self, why: String) {
        if self.scan.unreadable.len() < MAX_NOTES {
            self.scan.unreadable.push(why.clone());
        }
        self.note(why);
    }

    /// Whether the scan is past its deadline: then it stops, saying so.
    fn late(&mut self) -> bool {
        if self.budget.late() {
            self.scan.late = true;
            self.halt("past its time: stopped there".into());
        }
        self.scan.late
    }

    /// An error reading `path`: the unpacked limit or the deadline
    /// reached (the scan stops), or what it read is not what it said
    /// it was.
    fn failed(&mut self, path: &str, e: &io::Error) {
        if self.budget.over() {
            self.halt(format!(
                "more than {} unpacked: stopped there",
                size(self.lim.unpacked)
            ));
        } else if !self.late() {
            self.note(format!("{path}: could not be read: {e}"));
        }
    }

    /// Counts an archive member: false (and the scan stopped) past the
    /// limit or the deadline.
    fn entry(&mut self) -> bool {
        self.scan.entries += 1;
        if self.scan.entries > self.lim.entries {
            self.halt(format!(
                "more than {} entries in archives: stopped there",
                self.lim.entries
            ));
        }
        !self.late() && !self.stop
    }

    /// Reads the file at `path`, called `name`: a zip from its end (by
    /// its first bytes, or by the end of its central directory, the
    /// bytes before it read as a file too), else as it is.
    fn file(&mut self, path: &Path, name: &str) {
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) => return self.note(format!("{name}: could not be read: {e}")),
        };
        let mut f = BufReader::with_capacity(64 << 10, f);
        let kind = match peek_kind(&mut f) {
            Ok(k) => k,
            Err(e) => return self.failed(name, &e),
        };
        if self.lim.depth == 0 {
            return self.visit(&mut f, name, 0, 0);
        }
        match kind {
            // A zip is read where its members are, from its end: not
            // held whole, however large.
            Kind::Zip => self.zip(&mut f, name, 0),
            Kind::Plain => match zip_start(&mut f) {
                Ok(Some(start)) => {
                    if start > 0 {
                        if let Err(e) = f.seek(SeekFrom::Start(0)) {
                            return self.failed(name, &e);
                        }
                        self.leaf(&mut (&mut f).take(start), name);
                    }
                    self.zip(&mut f, name, 0);
                }
                Ok(None) => {
                    if let Err(e) = f.seek(SeekFrom::Start(0)) {
                        return self.failed(name, &e);
                    }
                    self.visit(&mut f, name, 0, 0)
                }
                Err(e) => self.unreadable(format!("{name}: could not be read as a zip: {e}")),
            },
            _ => self.visit(&mut f, name, 0, 0),
        }
    }

    /// Reads `r`, the content of `path`, `depth` archives down and
    /// `wraps` compressions into it since its archive.
    fn visit(&mut self, r: &mut dyn Read, path: &str, depth: usize, wraps: usize) {
        if self.stop || self.late() {
            return;
        }
        let (kind, mut r) = match peek(r) {
            Ok(x) => x,
            Err(e) => return self.failed(path, &e),
        };
        match kind {
            Kind::Gzip | Kind::Xz | Kind::Zstd | Kind::Bzip2 => {
                if wraps >= MAX_WRAPS {
                    return self.note(format!(
                        "{path}: compressed more than {MAX_WRAPS} times over: not opened"
                    ));
                }
                let inner = match decoder(kind, r) {
                    Ok(d) => d,
                    Err(e) => return self.failed(path, &e),
                };
                let mut c = Counted {
                    inner,
                    budget: self.budget,
                };
                self.visit(&mut c, path, depth, wraps + 1);
            }
            Kind::Plain if depth < self.lim.depth => self.leaf_or_zip(&mut r, path, depth),
            Kind::Plain => self.leaf(&mut r, path),
            _ if depth >= self.lim.depth => self.note(format!(
                "{path}: archives nested more than {} deep: not opened",
                self.lim.depth
            )),
            Kind::Ar => self.ar(r, path, depth),
            Kind::Tar => self.tar(r, path, depth),
            Kind::Zip => self.zip_inside(r, path, depth),
            Kind::Rpm => self.rpm(r, path, depth),
            Kind::Cpio => self.cpio(r, path, depth),
        }
    }

    /// Reads a file for secrets: its first [`Limits::file`] bytes.
    fn leaf(&mut self, r: &mut dyn Read, path: &str) {
        let data = self.leaf_bytes(r, path);
        self.secrets(&data, path);
    }

    /// A file in an archive, `depth` down: a zip where the end of its
    /// central directory ends it (the bytes before it read as a file),
    /// else read for secrets.
    fn leaf_or_zip(&mut self, r: &mut dyn Read, path: &str, depth: usize) {
        let data = self.leaf_bytes(r, path);
        if data.len() as u64 <= self.lim.file {
            let mut c = Cursor::new(&data[..]);
            match zip_start(&mut c) {
                Ok(Some(start)) => {
                    if start > 0 {
                        self.secrets(&data[..start as usize], path);
                    }
                    return self.zip(&mut c, path, depth);
                }
                Ok(None) => {}
                Err(e) => {
                    return self.unreadable(format!("{path}: could not be read as a zip: {e}"));
                }
            }
        }
        self.secrets(&data, path);
    }

    /// The first [`Limits::file`] bytes of a file (one more where it is
    /// larger, said in a note), counted as a file read.
    fn leaf_bytes(&mut self, r: &mut dyn Read, path: &str) -> Vec<u8> {
        self.scan.files += 1;
        let max = self.lim.file;
        let mut data = Vec::new();
        if let Err(e) = r.take(max.saturating_add(1)).read_to_end(&mut data) {
            // What was read is still read for secrets.
            self.failed(path, &e);
        }
        if data.len() as u64 > max {
            self.note(format!(
                "{path}: larger than {}: only its start read",
                size(max)
            ));
        }
        data
    }

    /// Reads `data`, of the file at `path`, for secrets: its first
    /// [`Limits::file`] bytes.
    fn secrets(&mut self, data: &[u8], path: &str) {
        let data = &data[..data.len().min(self.lim.file as usize)];
        let name = path.rsplit(['!', '/']).next().unwrap_or(path);
        for h in secrets::scan(name, data) {
            if self.scan.findings.len() >= MAX_FINDINGS {
                self.halt(format!("more than {MAX_FINDINGS} findings: stopped there"));
                return;
            }
            self.scan.findings.push(Finding {
                path: path.to_string(),
                line: Some(h.line),
                rule: h.rule.to_string(),
                preview: h.preview,
            });
        }
    }

    fn ar(&mut self, r: impl Read, path: &str, depth: usize) {
        let mut a = ar::Archive::new(r);
        while let Some(e) = a.next_entry() {
            let mut e = match e {
                Ok(e) => e,
                Err(err) => return self.failed(path, &err),
            };
            if !self.entry() {
                return;
            }
            let name = String::from_utf8_lossy(e.header().identifier()).into_owned();
            self.visit(&mut e, &format!("{path}!{name}"), depth + 1, 0);
            if self.stop {
                return;
            }
        }
    }

    fn tar(&mut self, r: impl Read, path: &str, depth: usize) {
        let mut a = tar::Archive::new(r);
        a.set_ignore_zeros(true);
        let entries = match a.entries() {
            Ok(e) => e,
            Err(err) => return self.failed(path, &err),
        };
        for e in entries {
            let mut e = match e {
                Ok(e) => e,
                Err(err) => return self.failed(path, &err),
            };
            if !self.entry() {
                return;
            }
            let t = e.header().entry_type();
            if !(t.is_file() || t.is_contiguous() || t.is_gnu_sparse()) {
                continue;
            }
            let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            self.visit(&mut e, &format!("{path}!{name}"), depth + 1, 0);
            if self.stop {
                return;
            }
        }
    }

    /// A zip met in an archive: held whole (it is read from its end),
    /// so up to [`Limits::file`].
    fn zip_inside(&mut self, r: impl Read, path: &str, depth: usize) {
        let max = self.lim.file;
        let mut data = Vec::new();
        if let Err(e) = r.take(max.saturating_add(1)).read_to_end(&mut data) {
            return self.failed(path, &e);
        }
        if data.len() as u64 > max {
            return self.note(format!(
                "{path}: a zip larger than {} in an archive: not opened",
                size(max)
            ));
        }
        self.zip(&mut Cursor::new(data), path, depth);
    }

    fn zip<R: Read + Seek>(&mut self, r: &mut R, path: &str, depth: usize) {
        let members = match zip_members(r, self.lim.entries) {
            Ok(m) => m,
            Err(e) => return self.unreadable(format!("{path}: could not be read as a zip: {e}")),
        };
        for m in members {
            if !self.entry() {
                return;
            }
            if m.name.ends_with('/') {
                continue;
            }
            let at = format!("{path}!{}", m.name);
            if m.flags & 1 != 0 {
                self.unreadable(format!("{at}: encrypted: not read"));
                continue;
            }
            if let Err(e) = zip_data(r, m.header) {
                self.unreadable(format!("{at}: could not be read: {e}"));
                continue;
            }
            let raw = r.by_ref().take(m.csize);
            let budget = self.budget;
            match m.method {
                0 => self.visit(&mut Counted { inner: raw, budget }, &at, depth + 1, 0),
                8 => {
                    let inner = flate2::read::DeflateDecoder::new(raw);
                    self.visit(&mut Counted { inner, budget }, &at, depth + 1, 0);
                }
                12 => {
                    let inner = bzip2::read::BzDecoder::new(raw);
                    self.visit(&mut Counted { inner, budget }, &at, depth + 1, 0);
                }
                93 => match zstd::stream::read::Decoder::new(raw) {
                    Ok(inner) => self.visit(&mut Counted { inner, budget }, &at, depth + 1, 0),
                    Err(e) => self.unreadable(format!("{at}: could not be read: {e}")),
                },
                other => self.unreadable(format!("{at}: compression method {other}: not read")),
            }
            if self.stop {
                return;
            }
        }
    }

    /// An rpm: its lead and two headers passed over, then its payload,
    /// a cpio archive maybe compressed, read as this rpm's members.
    fn rpm(&mut self, mut r: impl Read, path: &str, depth: usize) {
        if let Err(e) = rpm_headers(&mut r) {
            return self.note(format!("{path}: could not be read as an rpm: {e}"));
        }
        let (kind, r) = match peek(r) {
            Ok(x) => x,
            Err(e) => return self.failed(path, &e),
        };
        match kind {
            Kind::Cpio => self.cpio(r, path, depth),
            Kind::Gzip | Kind::Xz | Kind::Zstd | Kind::Bzip2 => {
                let inner = match decoder(kind, r) {
                    Ok(d) => d,
                    Err(e) => return self.failed(path, &e),
                };
                let c = Counted {
                    inner,
                    budget: self.budget,
                };
                match peek(c) {
                    Ok((Kind::Cpio, r)) => self.cpio(r, path, depth),
                    Ok(_) => self.note(format!("{path}: its payload is not a cpio archive")),
                    Err(e) => self.failed(path, &e),
                }
            }
            _ => self.note(format!("{path}: its payload is in a form not read")),
        }
    }

    /// A newc cpio archive (`070701`, or `070702` with sums).
    fn cpio(&mut self, mut r: impl Read, path: &str, depth: usize) {
        loop {
            let mut h = [0u8; 110];
            match read_full(&mut r, &mut h) {
                Ok(0) => return,
                Ok(110) => {}
                Ok(_) => return self.note(format!("{path}: cut short")),
                Err(e) => return self.failed(path, &e),
            }
            let field = |i: usize| {
                std::str::from_utf8(&h[6 + i * 8..14 + i * 8])
                    .ok()
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
            };
            let (Some(mode), Some(size), Some(nlen)) = (field(1), field(6), field(11)) else {
                return self.note(format!("{path}: a cpio entry with a broken header"));
            };
            if !(h.starts_with(b"070701") || h.starts_with(b"070702")) || nlen > MAX_NAME {
                return self.note(format!("{path}: a cpio entry with a broken header"));
            }
            let mut name = Vec::new();
            if let Err(e) = (&mut r).take(nlen).read_to_end(&mut name) {
                return self.failed(path, &e);
            }
            // The header and name end on 4 bytes, and so does the data.
            if let Err(e) = skip(&mut r, (4 - (110 + nlen) % 4) % 4) {
                return self.failed(path, &e);
            }
            while name.last() == Some(&0) {
                name.pop();
            }
            if name == b"TRAILER!!!" {
                return;
            }
            if !self.entry() {
                return;
            }
            let at = format!("{path}!{}", String::from_utf8_lossy(&name));
            let mut body = (&mut r).take(size);
            if mode & 0o170000 == 0o100000 {
                self.visit(&mut body, &at, depth + 1, 0);
                if self.stop {
                    return;
                }
            }
            match io::copy(&mut body, &mut io::sink()) {
                Err(e) => return self.failed(path, &e),
                Ok(_) if body.limit() > 0 => return self.note(format!("{at}: cut short")),
                Ok(_) => {}
            }
            if let Err(e) = skip(&mut r, (4 - size % 4) % 4) {
                return self.failed(path, &e);
            }
        }
    }
}

/// Reads until `buf` is full or `r` ends: how much it read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Passes over `n` bytes of `r`.
fn skip(r: &mut impl Read, n: u64) -> io::Result<()> {
    if io::copy(&mut r.take(n), &mut io::sink())? < n {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// Passes over an rpm's lead (96 bytes), its signature header, the
/// padding to 8 bytes after it and its header: `r` is left at the
/// payload.
fn rpm_headers(r: &mut impl Read) -> io::Result<()> {
    skip(r, 96)?;
    let sig = rpm_header(r)?;
    skip(r, (8 - sig % 8) % 8)?;
    rpm_header(r)?;
    Ok(())
}

/// Passes over one rpm header: its length.
fn rpm_header(r: &mut impl Read) -> io::Result<u64> {
    let mut h = [0u8; 16];
    r.read_exact(&mut h)?;
    if h[..3] != [0x8e, 0xad, 0xe8] {
        return Err(bad("no header where one belongs"));
    }
    let n = u64::from(u32::from_be_bytes([h[8], h[9], h[10], h[11]]));
    let store = u64::from(u32::from_be_bytes([h[12], h[13], h[14], h[15]]));
    if n > 1 << 16 || store > 256 << 20 {
        return Err(bad("a header too large"));
    }
    skip(r, n * 16 + store)?;
    Ok(16 + n * 16 + store)
}

/// Where a zip that ends `r` starts, found by the end of its central
/// directory alone (a zip whose first bytes are not one's: a jar with a
/// launch script in front): none where no such end ends `r` (its
/// comment runs to the end) or its directory is not right before it.
/// An error for a zip64 end that cannot be read. `r` is left anywhere.
fn zip_start<R: Read + Seek>(r: &mut R) -> io::Result<Option<u64>> {
    let len = r.seek(SeekFrom::End(0))?;
    let Some(z) = zip_end(r, len, true)? else {
        return Ok(None);
    };
    let Some(start) = z.end.checked_sub(z.cd_size) else {
        return Ok(None);
    };
    if z.count > 0 && !starts_with(r, start, b"PK\x01\x02")? {
        return Ok(None);
    }
    Ok(start.checked_sub(z.cd_at))
}

/// Whether `r` has `sig` at `at`.
fn starts_with<R: Read + Seek>(r: &mut R, at: u64, sig: &[u8; 4]) -> io::Result<bool> {
    r.seek(SeekFrom::Start(at))?;
    let mut got = [0u8; 4];
    Ok(read_full(r, &mut got)? == 4 && &got == sig)
}

/// The end of a zip's central directory, as it says: how many members,
/// the directory's size and where it is from the zip's start; and
/// where the end record (zip64's, where there is one) is in the file.
struct ZipEnd {
    count: u64,
    cd_size: u64,
    cd_at: u64,
    end: u64,
}

/// The end of the zip that ends a file of `len` bytes, zip64's read
/// where it has one: none where there is no end record (`strict`: none
/// whose comment runs to the file's end).
fn zip_end<R: Read + Seek>(r: &mut R, len: u64, strict: bool) -> io::Result<Option<ZipEnd>> {
    let tail_len = len.min(22 + 0xffff);
    r.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0; tail_len as usize];
    r.read_exact(&mut tail)?;
    let comment_ends = |i: usize| le(&tail, i + 20, 2).ok() == Some((tail.len() - i - 22) as u64);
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
        return Ok(Some(ZipEnd {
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
    Ok(Some(ZipEnd {
        count: le(&rec, 32, 8)?,
        cd_size: le(&rec, 40, 8)?,
        cd_at: le(&rec, 48, 8)?,
        end: rec_at,
    }))
}

/// A member of a zip, as its central directory says.
struct ZipMember {
    name: String,
    method: u16,
    flags: u16,
    csize: u64,
    header: u64,
}

fn le(b: &[u8], at: usize, n: usize) -> io::Result<u64> {
    let s = b.get(at..at + n).ok_or_else(|| bad("cut short"))?;
    Ok(s.iter().rev().fold(0, |a, &x| (a << 8) | u64::from(x)))
}

/// A zip's members, at most `max` and one more, from its central
/// directory (found from the end, zip64's too). A zip with bytes before
/// it (a launch script) is read where its directory is: right before
/// its end, its offsets counted from its own start.
fn zip_members<R: Read + Seek>(r: &mut R, max: u64) -> io::Result<Vec<ZipMember>> {
    let len = r.seek(SeekFrom::End(0))?;
    let z = zip_end(r, len, false)?.ok_or_else(|| bad("no end of central directory"))?;
    let (count, cd_size, cd_at) = (z.count, z.cd_size, z.cd_at);
    // Where its offsets count from: the file's start, or the zip's.
    let base = match z
        .end
        .checked_sub(cd_size)
        .and_then(|s| s.checked_sub(cd_at))
    {
        Some(b) if b > 0 && starts_with(r, b + cd_at, b"PK\x01\x02")? => b,
        _ => 0,
    };
    if cd_size > MAX_DIRECTORY
        || (base + cd_at)
            .checked_add(cd_size)
            .is_none_or(|end| end > len)
    {
        return Err(bad("a central directory that is not in the file"));
    }
    r.seek(SeekFrom::Start(base + cd_at))?;
    let mut cd = vec![0; cd_size as usize];
    r.read_exact(&mut cd)?;
    let mut out = Vec::new();
    let mut at = 0;
    for _ in 0..count.min(max.saturating_add(1)) {
        if cd.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(bad("a broken central directory"));
        }
        let flags = le(&cd, at + 8, 2)? as u16;
        let method = le(&cd, at + 10, 2)? as u16;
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
        out.push(ZipMember {
            name: String::from_utf8_lossy(name).into_owned(),
            method,
            flags,
            csize,
            header: base.saturating_add(header),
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

/// Leaves `r` at the data of the member whose local header is at
/// `header`.
fn zip_data<R: Read + Seek>(r: &mut R, header: u64) -> io::Result<()> {
    r.seek(SeekFrom::Start(header))?;
    let mut h = [0u8; 30];
    r.read_exact(&mut h)?;
    if !h.starts_with(b"PK\x03\x04") {
        return Err(bad("no local header"));
    }
    let skip = le(&h, 26, 2)? + le(&h, 28, 2)?;
    r.seek(SeekFrom::Current(skip as i64))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::auth::TOKEN_PREFIX;

    /// A file that holds a GitHub token, made now: no file holds one.
    fn secret_text() -> Vec<u8> {
        let part = &crate::auth::new_token()[TOKEN_PREFIX.len()..];
        format!("name = acme\ntoken = ghp_{part}\n").into_bytes()
    }

    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut e = liblzma::write::XzEncoder::new(Vec::new(), 6);
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zst(data: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(data, 3).unwrap()
    }

    fn bz2(data: &[u8]) -> Vec<u8> {
        let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn ar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = ar::Builder::new(Vec::new());
        for (name, data) in files {
            let h = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    /// A newc cpio archive of regular files, as rpm writes its payload.
    fn newc(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut entry = |name: &str, mode: u32, data: &[u8]| {
            let n = name.len() + 1;
            let fields = [
                1,
                mode,
                0,
                0,
                1,
                0,
                data.len() as u32,
                0,
                0,
                0,
                0,
                n as u32,
                0,
            ];
            out.extend_from_slice(b"070701");
            for f in fields {
                out.extend_from_slice(format!("{f:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.resize(out.len().div_ceil(4) * 4, 0);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(4) * 4, 0);
        };
        entry("./usr", 0o040755, b"");
        for (name, data) in files {
            entry(name, 0o100644, data);
        }
        entry("TRAILER!!!", 0, b"");
        out
    }

    /// An rpm: a lead, a signature header of one entry (so padding
    /// follows it), an empty header, then `payload`.
    fn rpm_of(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xed, 0xab, 0xee, 0xdb];
        out.resize(96, 0);
        let header = |n: u32, store: &[u8]| {
            let mut h = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
            h.extend_from_slice(&n.to_be_bytes());
            h.extend_from_slice(&(store.len() as u32).to_be_bytes());
            h.extend_from_slice(&vec![0; 16 * n as usize]);
            h.extend_from_slice(store);
            h
        };
        out.extend(header(1, b"hello"));
        out.resize(out.len().div_ceil(8) * 8, 0);
        out.extend(header(0, b""));
        out.extend_from_slice(payload);
        out
    }

    fn scan(data: &[u8], name: &str) -> Scan {
        scan_reader(data, name, &Limits::default())
    }

    /// The one finding of `s`, whose scan was complete.
    #[track_caller]
    fn one(s: &Scan) -> (&str, u64, &str) {
        assert!(s.complete(), "{:?}", s.incomplete);
        assert_eq!(s.findings.len(), 1, "{:?}", s.findings);
        let f = &s.findings[0];
        (f.path.as_str(), f.line.unwrap(), f.rule.as_str())
    }

    #[test]
    fn a_deb_s_data_tar() {
        let control = gz(&tar_of(&[(
            "./control",
            b"Package: hello\nVersion: 1.0.0\n",
        )]));
        let secret = secret_text();
        let data = xz(&tar_of(&[
            ("./usr/share/doc/hello/README", b"hello"),
            ("./etc/acme/token.conf", &secret),
        ]));
        let deb = ar_of(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control),
            ("data.tar.xz", &data),
        ]);
        let s = scan(&deb, "hello_1.0.0_amd64.deb");
        assert_eq!(
            one(&s),
            (
                "hello_1.0.0_amd64.deb!data.tar.xz!etc/acme/token.conf",
                2,
                "github-token"
            )
        );
        assert_eq!((s.files, s.entries), (4, 6));
    }

    #[test]
    fn tars_compressed_every_way() {
        let secret = secret_text();
        let t = tar_of(&[("package/README", b"hello"), ("package/.env", &secret)]);
        for (name, data) in [
            ("hello-1.0.0.tar", t.clone()),
            ("hello-1.0.0.tgz", gz(&t)),
            ("hello-1.0.0.tar.xz", xz(&t)),
            ("hello-1.0.0.tar.zst", zst(&t)),
            ("hello-1.0.0.tar.bz2", bz2(&t)),
        ] {
            let s = scan(&data, name);
            assert_eq!(
                one(&s),
                (format!("{name}!package/.env").as_str(), 2, "github-token")
            );
        }
    }

    /// An apk is gzip streams joined, each a tar (here each with its
    /// own end-of-archive blocks): the secret is in the last.
    #[test]
    fn an_apk_s_joined_streams() {
        let secret = secret_text();
        let mut apk = gz(&tar_of(&[(".SIGN.RSA.acme.rsa.pub", b"sig")]));
        apk.extend(gz(&tar_of(&[(".PKGINFO", b"pkgname = hello\n")])));
        apk.extend(gz(&tar_of(&[("etc/hello.conf", &secret)])));
        let s = scan(&apk, "hello-1.0.0-r0.apk");
        assert_eq!(
            one(&s),
            ("hello-1.0.0-r0.apk!etc/hello.conf", 2, "github-token")
        );
        assert_eq!(s.files, 3);
    }

    #[test]
    fn zips_and_a_jar_in_a_tgz() {
        let secret = secret_text();
        let wheel = pkgpod_base::zip::make(&[
            ("acme/__init__.py", b"hello", true),
            ("acme/settings.py", &secret, true),
            ("acme-1.0.0.dist-info/METADATA", b"Name: acme\n", false),
        ]);
        let s = scan(&wheel, "acme-1.0.0-py3-none-any.whl");
        assert_eq!(
            one(&s),
            (
                "acme-1.0.0-py3-none-any.whl!acme/settings.py",
                2,
                "github-token"
            )
        );
        let stored = pkgpod_base::zip::make(&[("config.properties", &secret, false)]);
        let tgz = gz(&tar_of(&[("lib/acme.jar", &stored)]));
        let s = scan(&tgz, "acme.tgz");
        assert_eq!(
            one(&s),
            ("acme.tgz!lib/acme.jar!config.properties", 2, "github-token")
        );
        // A .conda: a zip of tar.zst.
        let conda = pkgpod_base::zip::make(&[
            ("metadata.json", b"{}", false),
            (
                "pkg-acme-1.0.0.tar.zst",
                &zst(&tar_of(&[("etc/x", &secret)])),
                false,
            ),
        ]);
        let s = scan(&conda, "acme-1.0.0.conda");
        assert_eq!(one(&s).0, "acme-1.0.0.conda!pkg-acme-1.0.0.tar.zst!etc/x");
    }

    /// A zip uploaded is read from the file, from its end.
    #[test]
    fn a_zip_file_on_disk() {
        let secret = secret_text();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("blob");
        let nupkg = pkgpod_base::zip::make(&[
            ("acme.nuspec", b"<package/>", true),
            ("content/appsettings.json", &secret, true),
        ]);
        std::fs::write(&p, &nupkg).unwrap();
        let s = scan_file(&p, "acme.1.0.0.nupkg", &Limits::default());
        assert_eq!(
            one(&s),
            (
                "acme.1.0.0.nupkg!content/appsettings.json",
                2,
                "github-token"
            )
        );
        // And the rest the same way as from a reader.
        std::fs::write(&p, gz(&tar_of(&[("package/x", &secret)]))).unwrap();
        let s = scan_file(&p, "acme-1.0.0.tgz", &Limits::default());
        assert_eq!(one(&s).0, "acme-1.0.0.tgz!package/x");
        let s = scan_file(&dir.path().join("none"), "gone", &Limits::default());
        assert!(
            s.incomplete[0].starts_with("gone: could not be read"),
            "{s:?}"
        );
    }

    #[test]
    fn an_rpm_s_payload() {
        let secret = secret_text();
        let cpio = newc(&[
            ("./usr/bin/hello", b"\x7fELF"),
            ("./etc/hello.conf", &secret),
        ]);
        for (how, payload) in [
            ("xz", xz(&cpio)),
            ("zstd", zst(&cpio)),
            ("gzip", gz(&cpio)),
            ("none", cpio.clone()),
        ] {
            let s = scan(&rpm_of(&payload), "hello-1.0.0-1.x86_64.rpm");
            assert_eq!(
                one(&s),
                (
                    "hello-1.0.0-1.x86_64.rpm!./etc/hello.conf",
                    2,
                    "github-token"
                ),
                "{how}"
            );
            assert_eq!((s.files, s.entries), (2, 3), "{how}");
        }
        let s = scan(&rpm_of(&gz(b"not a cpio archive")), "x.rpm");
        assert_eq!(s.incomplete, ["x.rpm: its payload is not a cpio archive"]);
    }

    /// An rpm rpmbuild made (zstd), read through.
    #[test]
    fn a_built_rpm() {
        let rpm = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../formats/rpm/tests/fixtures/tool-rpm-0.1-1.x86_64.rpm"
        ))
        .unwrap();
        let s = scan(&rpm, "tool-rpm-0.1-1.x86_64.rpm");
        assert!(s.complete(), "{:?}", s.incomplete);
        assert!(s.findings.is_empty());
        assert!(s.files >= 2 && s.unpacked > 0, "{s:?}");
    }

    #[test]
    fn limits_stop_the_scan_and_say_why() {
        let secret = secret_text();
        let many: Vec<(String, &[u8])> =
            (0..10).map(|i| (format!("f{i}"), &b"hello"[..])).collect();
        let many: Vec<(&str, &[u8])> = many.iter().map(|(n, d)| (n.as_str(), *d)).collect();
        let lim = Limits {
            entries: 5,
            ..Limits::default()
        };
        let s = scan_reader(&tar_of(&many)[..], "t.tar", &lim);
        assert_eq!(
            s.incomplete,
            ["more than 5 entries in archives: stopped there"]
        );
        assert_eq!(s.files, 5);

        let big = gz(&tar_of(&[("a", &[b'x'; 64 << 10][..]), ("b", &secret)]));
        let lim = Limits {
            unpacked: 4096,
            ..Limits::default()
        };
        let s = scan_reader(&big[..], "t.tgz", &lim);
        assert_eq!(
            s.incomplete,
            ["more than 4096 bytes unpacked: stopped there"]
        );
        assert!(s.findings.is_empty());

        // Stored zip members count too.
        let x = [b'x'; 64 << 10];
        let stored = pkgpod_base::zip::make(&[("a", &x[..], false), ("b", &secret, false)]);
        let s = scan_reader(&stored[..], "t.zip", &lim);
        assert_eq!(
            s.incomplete,
            ["more than 4096 bytes unpacked: stopped there"]
        );
        assert!(s.findings.is_empty());

        // A file larger than the limit is read to there.
        let mut long = vec![b' '; 100];
        long.extend_from_slice(&secret);
        let lim = Limits {
            file: 100,
            ..Limits::default()
        };
        let s = scan_reader(
            &tar_of(&[("long", &long), ("short", &secret)])[..],
            "t.tar",
            &lim,
        );
        assert_eq!(
            s.incomplete,
            ["t.tar!long: larger than 100 bytes: only its start read"]
        );
        assert_eq!(s.findings.len(), 1);
        assert_eq!(s.findings[0].path, "t.tar!short");
        // A zip in an archive is held whole: past the limit, not opened.
        let zip = pkgpod_base::zip::make(&[("x", &[b'x'; 200][..], false)]);
        let s = scan_reader(&tar_of(&[("a.jar", &zip)])[..], "t.tar", &lim);
        assert_eq!(
            s.incomplete,
            ["t.tar!a.jar: a zip larger than 100 bytes in an archive: not opened"]
        );
    }

    #[test]
    fn nesting_and_compression_are_bounded() {
        let secret = secret_text();
        let mut t = tar_of(&[("secret", &secret)]);
        for i in 0..4 {
            t = tar_of(&[(&format!("l{i}.tar"), &t)]);
        }
        // Five tars: the secret is five levels down.
        let s = scan(&t, "t.tar");
        assert_eq!(
            s.incomplete,
            ["t.tar!l3.tar!l2.tar!l1.tar!l0.tar: archives nested more than 4 deep: not opened"]
        );
        assert!(s.findings.is_empty());
        let lim = Limits {
            depth: 5,
            ..Limits::default()
        };
        let s = scan_reader(&t[..], "t.tar", &lim);
        assert_eq!(one(&s).0, "t.tar!l3.tar!l2.tar!l1.tar!l0.tar!secret");

        let s = scan(&gz(&gz(&gz(&secret))), "x.gz.gz.gz");
        assert_eq!(one(&s).0, "x.gz.gz.gz");
        let s = scan(&gz(&gz(&gz(&gz(&secret)))), "x");
        assert_eq!(
            s.incomplete,
            ["x: compressed more than 3 times over: not opened"]
        );
    }

    /// What is not what it says is told, and the rest still read.
    #[test]
    fn broken_archives_are_told() {
        let secret = secret_text();
        // Bytes that do not compress, so that cutting the gzip in half
        // cuts b.
        let mut x = 1u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                (x >> 24) as u8
            })
            .collect();
        let t = gz(&tar_of(&[("a", &secret), ("b", &noise)]));
        let s = scan(&t[..t.len() / 2], "cut.tgz");
        assert_eq!(s.findings.len(), 1);
        assert!(
            s.incomplete[0].starts_with("cut.tgz!b: could not be read"),
            "{s:?}"
        );
        let mut zip = pkgpod_base::zip::make(&[("a", &secret, true)]);
        zip.truncate(zip.len() - 30);
        let s = scan(&zip, "cut.zip");
        assert!(
            s.incomplete[0].starts_with("cut.zip: could not be read as a zip"),
            "{s:?}"
        );
        let s = scan(&rpm_of(b"")[..100], "cut.rpm");
        assert!(
            s.incomplete[0].starts_with("cut.rpm: could not be read as an rpm"),
            "{s:?}"
        );
        // Plain text is read as it is.
        let s = scan(&secret, "notes.txt");
        assert_eq!(one(&s), ("notes.txt", 2, "github-token"));
        // A broken zip's content was not looked at: told apart.
        assert_eq!(scan(&zip, "cut.zip").unreadable.len(), 1);
        assert!(scan(&t[..t.len() / 2], "cut.tgz").unreadable.is_empty());
    }

    /// A zip found by the end of its central directory: a jar with a
    /// launch script in front (its offsets from the zip's start, or
    /// from the file's), on disk or in an archive; the script is read
    /// too. Text that holds the end's signature is still text.
    #[test]
    fn a_zip_with_a_script_in_front() {
        let secret = secret_text();
        let jar = pkgpod_base::zip::make(&[
            ("META-INF/MANIFEST.MF", b"Main-Class: acme.Main\n", true),
            ("config.properties", &secret, true),
        ]);
        let script = b"#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n".to_vec();
        let mut launcher = script.clone();
        launcher.extend_from_slice(&jar);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("blob");
        std::fs::write(&p, &launcher).unwrap();
        let s = scan_file(&p, "acme", &Limits::default());
        assert_eq!(one(&s), ("acme!config.properties", 2, "github-token"));
        assert_eq!(s.files, 3, "the script, and the jar's two");
        // Its offsets made the file's (zip -A).
        let mut moved = launcher.clone();
        let n = script.len() as u32;
        let cd = moved.len() - 22;
        let at = u32::from_le_bytes(moved[cd + 16..cd + 20].try_into().unwrap()) + n;
        moved[cd + 16..cd + 20].copy_from_slice(&at.to_le_bytes());
        let mut e = at as usize;
        while moved[e..].starts_with(b"PK\x01\x02") {
            let h = u32::from_le_bytes(moved[e + 42..e + 46].try_into().unwrap()) + n;
            moved[e + 42..e + 46].copy_from_slice(&h.to_le_bytes());
            let len = |i: usize| usize::from(u16::from_le_bytes([moved[e + i], moved[e + i + 1]]));
            e += 46 + len(28) + len(30) + len(32);
        }
        std::fs::write(&p, &moved).unwrap();
        let s = scan_file(&p, "acme", &Limits::default());
        assert_eq!(one(&s).0, "acme!config.properties");
        // The script holding the secret is read too.
        let mut leaky = format!("#!/bin/sh\n{}", String::from_utf8_lossy(&secret)).into_bytes();
        leaky.extend_from_slice(&pkgpod_base::zip::make(&[("a", b"hello", true)]));
        std::fs::write(&p, &leaky).unwrap();
        let s = scan_file(&p, "acme", &Limits::default());
        assert_eq!(one(&s), ("acme", 3, "github-token"));
        // In an archive.
        let s = scan(&tar_of(&[("bin/acme", &launcher)]), "acme.tar");
        assert_eq!(one(&s).0, "acme.tar!bin/acme!config.properties");
        // Text with the signature in it, not at its end as a zip's is.
        let mut text = b"notes\nPK\x05\x06".to_vec();
        text.extend_from_slice(&[0; 30]);
        text.extend_from_slice(&secret);
        std::fs::write(&p, &text).unwrap();
        let s = scan_file(&p, "notes", &Limits::default());
        assert_eq!(one(&s), ("notes", 3, "github-token"));
        assert!(s.unreadable.is_empty());
    }

    /// A zip member it does not read is told as unreadable, apart from
    /// what a limit kept from being read.
    #[test]
    fn zips_not_read_are_unreadable() {
        let mut z = pkgpod_base::zip::make(&[("a.class", b"hello", false)]);
        for at in [8, z.len() - 22 - 46 - 7 + 10] {
            z[at] = 14;
        }
        let s = scan(&z, "acme.jar");
        assert_eq!(
            s.unreadable,
            ["acme.jar!a.class: compression method 14: not read"]
        );
        assert_eq!(s.incomplete, s.unreadable);
        let mut e = pkgpod_base::zip::make(&[("a", b"hello", false)]);
        e[6] = 1;
        let cd = e.len() - 22 - 46 - 1;
        e[cd + 8] = 1;
        let s = scan(&e, "e.zip");
        assert_eq!(s.unreadable, ["e.zip!a: encrypted: not read"]);
        let lim = Limits {
            file: 3,
            ..Limits::default()
        };
        let s = scan_reader(&b"hello"[..], "x", &lim);
        assert!(s.unreadable.is_empty() && !s.incomplete.is_empty());
    }

    /// The files of one upload share one budget, and a deadline.
    #[test]
    fn an_upload_s_files_share_a_budget_and_a_deadline() {
        let secret = secret_text();
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, gz(&[b'x'; 8000])).unwrap();
        std::fs::write(&b, gz(&tar_of(&[("x", &[b'x'; 1000][..]), ("s", &secret)]))).unwrap();
        let lim = Limits {
            unpacked: 8192,
            ..Limits::default()
        };
        // Each alone is within it; together they are not.
        assert!(scan_file(&a, "a.gz", &lim).complete());
        assert_eq!(one(&scan_file(&b, "b.tgz", &lim)).0, "b.tgz!s");
        let s = scan_files(&[(&a, "a.gz"), (&b, "b.tgz")], &lim, None);
        assert_eq!(
            s.incomplete,
            ["more than 8192 bytes unpacked: stopped there"]
        );
        assert!(s.findings.is_empty());
        assert!(!s.late);
        // Past its deadline it stops, and says so.
        let s = scan_files(&[(&a, "a.gz")], &Limits::default(), Some(Instant::now()));
        assert!(s.late, "{s:?}");
        assert_eq!(s.incomplete, ["past its time: stopped there"]);
        let s = scan_files(
            &[(&b, "b.tgz")],
            &Limits::default(),
            Some(Instant::now() + std::time::Duration::from_secs(600)),
        );
        assert_eq!(one(&s).0, "b.tgz!s");
    }
}
