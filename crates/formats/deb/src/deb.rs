// SPDX-License-Identifier: AGPL-3.0-only

//! Reading binary `.deb` packages: the control paragraph and the checksums
//! of the whole file, in a single pass. `data.tar` is streamed through the
//! hasher, never buffered; [`read_deb_listed`] lists its files on the way
//! (the paths Contents files list).

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use crate::Error;
use crate::control::{Paragraph, parse_paragraph};
use crate::hash::{Hashes, HashingReader};

/// What pkgpod needs to know about a `.deb`.
#[derive(Debug, Clone)]
pub struct DebInfo {
    /// The `control` file of the package.
    pub control: Paragraph,
    /// Size and checksums of the `.deb` file itself.
    pub hashes: Hashes,
}

impl DebInfo {
    pub fn name(&self) -> &str {
        self.control.get("Package").unwrap_or_default()
    }
    pub fn version(&self) -> &str {
        self.control.get("Version").unwrap_or_default()
    }
    pub fn architecture(&self) -> &str {
        self.control.get("Architecture").unwrap_or_default()
    }
    /// The source package name (without a version), or the package name.
    pub fn source(&self) -> &str {
        match self.control.get("Source") {
            Some(s) => s.split('(').next().unwrap_or(s).trim(),
            None => self.name(),
        }
    }
    /// `<name>_<version without epoch>_<arch>.deb`.
    pub fn canonical_filename(&self) -> String {
        format!(
            "{}_{}_{}.deb",
            self.name(),
            crate::version::without_epoch(self.version()),
            self.architecture()
        )
    }

    /// Package, Version and Architecture by dpkg's rules. A stanza apt
    /// cannot read fails `apt-get update` for the whole dist, and the
    /// name and version make the pool path. (Not for Yocto's ipk, read
    /// the same way: its architectures have underscores.)
    pub fn check_fields(&self) -> Result<(), Error> {
        let bad = |field: &str, v: &str, why: &str| {
            Err(Error::Format(format!("invalid {field} {v:?}: {why}")))
        };
        // As dpkg-deb --build takes it (dpkg folds letters to lower case).
        let name = self.name();
        if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        {
            return bad(
                "Package",
                name,
                "letters, digits, '+', '-' and '.', starting with a letter or digit",
            );
        }
        if let Some(why) = crate::version::problem(self.version()) {
            return bad("Version", self.version(), why);
        }
        // dpkg's architecture names; dpkg-deb only warns about others,
        // but apt then refuses the dist.
        let arch = self.architecture();
        if !arch.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !arch.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return bad(
                "Architecture",
                arch,
                "one architecture: letters, digits and '-'",
            );
        }
        Ok(())
    }
}

/// Largest control file read: dpkg's own are a few KiB, and one that
/// inflates to gigabytes must not be taken in whole.
const MAX_CONTROL: u64 = 1 << 20;
/// How much of control.tar is read to find the control file: the
/// maintainer scripts and md5sums come with it, a few MiB at most.
const MAX_CONTROL_TAR: u64 = 64 << 20;
/// Largest GNU name table, or BSD long name, of an ar archive taken: ar
/// reads either whole at the size its header claims (up to 9 GiB), and
/// a .deb has neither (dpkg-deb writes short names).
const MAX_AR_NAMES: u64 = 1 << 20;

/// Reads a `.deb` file.
pub fn read_deb(path: &Path) -> Result<DebInfo, Error> {
    let f = File::open(path).map_err(|e| Error::io(path, e))?;
    read_deb_from(BufReader::new(f)).map_err(|e| e.context(path))
}

/// Reads a `.deb` from any reader (consumed to the end).
pub fn read_deb_from<R: Read>(r: R) -> Result<DebInfo, Error> {
    read_deb_inner(r, false).map(|(info, _)| info)
}

/// The files of a package as Contents lists them, or why they were not
/// read (a data.tar of a compression not read, not a tar, past a bound):
/// the paths in its data.tar of what is not a directory, without `./`,
/// sorted.
pub type Listing = std::result::Result<Vec<String>, String>;

/// Reads a `.deb` from any reader (consumed to the end), and lists the
/// files of its data.tar on the way ([`Listing`]). A data.tar not
/// listed is no error: the package is read as [`read_deb_from`] reads
/// it. An error of the reader itself (of the disk under it, which a
/// later read may get past) is the read's, not the list's.
pub fn read_deb_listed<R: Read>(r: R) -> Result<(DebInfo, Listing), Error> {
    let (info, files) = read_deb_inner(r, true)?;
    Ok((
        info,
        files.unwrap_or_else(|| Err("the package has no data.tar".into())),
    ))
}

fn read_deb_inner<R: Read>(r: R, list: bool) -> Result<(DebInfo, Option<Listing>), Error> {
    let mut archive = ar::Archive::new(ArGuard::new(HashingReader::new(r)));
    let mut saw_binary = false;
    let mut control = None;
    let mut files = None;
    while let Some(entry) = archive.next_entry() {
        let mut entry = entry.map_err(|e| Error::Format(format!("not an ar archive: {e}")))?;
        let id = String::from_utf8_lossy(entry.header().identifier()).to_string();
        let id = id.trim_end_matches('/');
        match id {
            "debian-binary" => {
                let mut v = String::new();
                entry.by_ref().take(16).read_to_string(&mut v)?;
                if !v.starts_with("2.") {
                    return Err(Error::Format(format!(
                        "unsupported deb format {:?}",
                        v.trim()
                    )));
                }
                saw_binary = true;
            }
            _ if id == "control.tar" || id.starts_with("control.tar.") => {
                let compression = id.strip_prefix("control.tar").unwrap_or_default();
                control = Some(read_control_tar(decompressor(compression, &mut entry)?)?);
            }
            _ if list && (id == "data.tar" || id.starts_with("data.tar.")) => {
                let compression = id.strip_prefix("data.tar").unwrap_or_default();
                files = Some(match list_data_tar(compression, &mut entry) {
                    Ok(files) => Ok(files),
                    Err(NotListed::Bytes(why)) => Err(why),
                    Err(NotListed::Disk(e)) => return Err(e.into()),
                });
                // What the listing left (it stops at a problem, or at
                // the end of the tar) goes to the hasher.
                io::copy(&mut entry, &mut io::sink())?;
            }
            _ => {
                io::copy(&mut entry, &mut io::sink())?;
            }
        }
    }
    let hashes = archive.into_inner()?.inner.finish()?;
    if !saw_binary {
        return Err(Error::Format("missing debian-binary member".into()));
    }
    let control = control.ok_or_else(|| Error::Format("missing control.tar member".into()))?;
    for field in ["Package", "Version", "Architecture"] {
        if control.get(field).is_none_or(str::is_empty) {
            return Err(Error::Format(format!("control file has no {field}")));
        }
    }
    Ok((DebInfo { control, hashes }, files))
}

/// Passes an ar archive on to ar, checking each member header before its
/// last byte goes out: ar acts on a header as soon as it has it whole. A
/// GNU name table or BSD long name larger than [`MAX_AR_NAMES`] is
/// refused before ar allocates it, and a GNU long name that starts past
/// the end of the name table before ar indexes there (it panics).
struct ArGuard<R> {
    inner: R,
    /// Bytes passed on, and where the next member header starts.
    at: u64,
    next: u64,
    header: [u8; 60],
    /// The size of the name table read, and the variant ar took the
    /// archive for (it reads long names of the other one as names).
    names: u64,
    gnu: bool,
    bsd: bool,
}

impl<R: Read> ArGuard<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            at: 0,
            // After the global header, "!<arch>\n".
            next: 8,
            header: [0; 60],
            names: 0,
            gnu: false,
            bsd: false,
        }
    }

    /// Checks the header just read, as ar reads it, and finds the next.
    fn check(&mut self) -> io::Result<()> {
        let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidData, why.to_string()));
        let num = |b: &[u8]| {
            std::str::from_utf8(b)
                .ok()
                .and_then(|s| s.trim_end().parse::<u64>().ok())
        };
        let Some(size) = num(&self.header[48..58]) else {
            return refuse("bad ar member size");
        };
        let mut id = &self.header[..16];
        while let [rest @ .., b' '] = id {
            id = rest;
        }
        let mut data = size;
        if !self.bsd && id.starts_with(b"/") {
            self.gnu = true;
            if id == b"//" {
                if size > MAX_AR_NAMES {
                    return refuse("the ar name table is larger than 1 MiB");
                }
                self.names = size;
            } else if id != b"/" && num(&id[1..]).is_none_or(|at| at > self.names) {
                return refuse("an ar member's name is outside the name table");
            }
        } else if !self.bsd && id.ends_with(b"/") {
            self.gnu = true;
        } else if !self.gnu
            && let Some(len) = id.strip_prefix(b"#1/")
        {
            self.bsd = true;
            match num(len) {
                Some(len) if len > MAX_AR_NAMES => {
                    return refuse("an ar member's long name is larger than 1 MiB");
                }
                // The name is the start of the member's data; ar pads
                // by the size of the rest.
                Some(len) if len <= size => data = size - len,
                _ => return refuse("bad ar member name length"),
            }
        }
        self.next += 60 + size + data % 2;
        Ok(())
    }
}

impl<R: Read> Read for ArGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let in_header = self.at >= self.next;
        let room = if in_header {
            self.next + 60 - self.at
        } else {
            self.next - self.at
        };
        let want = buf.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        if in_header {
            let off = (self.at - self.next) as usize;
            self.header[off..off + n].copy_from_slice(&buf[..n]);
            if off + n == 60 {
                self.check()?;
            }
        }
        self.at += n as u64;
        Ok(n)
    }
}

fn decompressor<'a, R: Read + 'a>(ext: &str, r: R) -> Result<Box<dyn Read + 'a>, Error> {
    Ok(match ext {
        "" => Box::new(r),
        ".gz" => Box::new(flate2::read::GzDecoder::new(r)),
        ".xz" => Box::new(crate::bounded::xz(r)?),
        ".zst" => Box::new(zstd::stream::read::Decoder::new(r)?),
        other => {
            return Err(Error::Format(format!(
                "unsupported control.tar compression {other:?}"
            )));
        }
    })
}

/// Most bytes of path text a package's list holds ([`list_data_tar`]).
const MAX_LISTED: u64 = 64 << 20;
/// Most files a package's list holds: Debian's packages of the most
/// files have some tens of thousands.
const MAX_FILES: usize = 1_000_000;
/// Most bytes read of a GNU long name or a pax header of data.tar (a
/// path is at most 4096 bytes; a pax header may hold more, its xattrs).
const MAX_EXTENSION: u64 = 1 << 20;
/// Most bytes data.tar is read to, uncompressed: a package that inflates
/// to more is not listed. It is read as it is uploaded, while the
/// repository takes no other change: Debian's largest packages inflate
/// to a few GiB, and reading 8 takes about a minute.
const MAX_DATA_TAR: u64 = 8 << 30;

/// Why data.tar was not listed ([`list_data_tar`]).
#[derive(Debug)]
enum NotListed {
    /// Its bytes: why ([`Listing`]).
    Bytes(String),
    /// The disk under them (an error of the system's), which a later
    /// read may get past.
    Disk(io::Error),
}

impl From<String> for NotListed {
    fn from(why: String) -> Self {
        NotListed::Bytes(why)
    }
}

impl From<&str> for NotListed {
    fn from(why: &str) -> Self {
        NotListed::Bytes(why.to_string())
    }
}

/// The files of data.tar (compressed as `ext` says) as [`Listing`]
/// says, or why not. Its entries are read raw, so that a GNU long name
/// or a pax header is read only so far ([`MAX_EXTENSION`]) whatever size
/// it claims; each names the entry after it.
fn list_data_tar(ext: &str, r: impl Read) -> Result<Vec<String>, NotListed> {
    if !matches!(ext, "" | ".gz" | ".xz" | ".zst") {
        return Err(format!("data.tar{ext} is not read").into());
    }
    let bad = |e: io::Error| match e.raw_os_error() {
        Some(_) => NotListed::Disk(e),
        None => NotListed::Bytes(format!("data.tar: {e}")),
    };
    let r = match decompressor(ext, r) {
        Ok(r) => r,
        Err(Error::Io(e)) => return Err(bad(e)),
        Err(e) => return Err(e.to_string().into()),
    };
    let mut tar = tar::Archive::new(r.take(MAX_DATA_TAR + 1));
    let mut out = Vec::new();
    let mut listed = 0u64;
    // The name the last extension gave the next entry.
    let mut long: Option<Vec<u8>> = None;
    for entry in tar.entries().map_err(bad)?.raw(true) {
        let mut entry = entry.map_err(bad)?;
        let kind = entry.header().entry_type();
        let mut extension = || -> std::result::Result<Vec<u8>, NotListed> {
            let mut v = Vec::new();
            (&mut entry)
                .take(MAX_EXTENSION + 1)
                .read_to_end(&mut v)
                .map_err(bad)?;
            if v.len() as u64 > MAX_EXTENSION {
                return Err("data.tar: an extended header larger than 1 MiB".into());
            }
            Ok(v)
        };
        match kind {
            tar::EntryType::GNULongName => {
                let mut v = extension()?;
                while v.last() == Some(&0) {
                    v.pop();
                }
                long = Some(v);
                continue;
            }
            tar::EntryType::XHeader => {
                let v = extension()?;
                for x in tar::PaxExtensions::new(&v) {
                    let x = x.map_err(bad)?;
                    if x.key_bytes() == b"path" {
                        long = Some(x.value_bytes().to_vec());
                    }
                }
                continue;
            }
            tar::EntryType::GNULongLink | tar::EntryType::XGlobalHeader => continue,
            _ => {}
        }
        let name = long
            .take()
            .unwrap_or_else(|| entry.path_bytes().into_owned());
        let file = kind.is_file()
            || kind.is_hard_link()
            || kind.is_symlink()
            || kind.is_character_special()
            || kind.is_block_special()
            || kind.is_fifo()
            || kind.is_contiguous()
            || kind.is_gnu_sparse();
        if !file || name.ends_with(b"/") {
            continue;
        }
        let name = String::from_utf8_lossy(&name);
        let mut path = name.as_ref();
        while let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix('/')) {
            path = rest;
        }
        // A line of a Contents file each.
        if path.is_empty() || path.contains(['\n', '\r']) {
            continue;
        }
        listed += path.len() as u64 + 1;
        if listed > MAX_LISTED || out.len() >= MAX_FILES {
            return Err(format!(
                "more than {MAX_FILES} files or {} MiB of paths",
                MAX_LISTED >> 20
            )
            .into());
        }
        out.push(path.to_string());
    }
    // Cut at the bound, the tar may seem to end there.
    if tar.into_inner().limit() == 0 {
        return Err(format!("data.tar inflates to more than {} GiB", MAX_DATA_TAR >> 30).into());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The maintainer scripts dpkg runs, debconf's `config` and the
/// `triggers` file, in the order a package page shows them.
pub const SCRIPTS: [&str; 6] = [
    "preinst", "postinst", "prerm", "postrm", "config", "triggers",
];

/// A maintainer script of a package ([`maintainer_scripts`]): its text
/// as far as it is read (bytes not UTF-8 shown as U+FFFD), its whole
/// size, whether it was cut at the cap, and the sha256 of all of it
/// (two told apart past the cap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub name: String,
    pub text: String,
    pub size: u64,
    pub cut: bool,
    pub sha256: pkgpod_base::Digest,
}

/// The maintainer scripts of a `.deb` ([`SCRIPTS`], those it has, in
/// that order), each read up to `cap` bytes. Only the ar members up to
/// control.tar are read, and of control.tar no more than the control
/// file's own bound: what dpkg would run, read when someone looks, not
/// kept.
pub fn maintainer_scripts<R: Read>(r: R, cap: u64) -> Result<Vec<Script>, Error> {
    let mut archive = ar::Archive::new(ArGuard::new(r));
    while let Some(entry) = archive.next_entry() {
        let mut entry = entry.map_err(|e| Error::Format(format!("not an ar archive: {e}")))?;
        let id = String::from_utf8_lossy(entry.header().identifier()).to_string();
        let id = id.trim_end_matches('/');
        if id == "control.tar" || id.starts_with("control.tar.") {
            let compression = id.strip_prefix("control.tar").unwrap_or_default();
            return scripts_of_tar(decompressor(compression, &mut entry)?, cap);
        }
    }
    Err(Error::Format("missing control.tar member".into()))
}

/// The scripts of control.tar `r` ([`maintainer_scripts`]).
fn scripts_of_tar(r: impl Read, cap: u64) -> Result<Vec<Script>, Error> {
    let mut tar = tar::Archive::new(r.take(MAX_CONTROL_TAR));
    let mut found: Vec<Script> = Vec::new();
    // Raw entries, as for the control file: a long name or a pax header
    // is not read whole.
    for entry in tar.entries()?.raw(true) {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().to_string();
        let name = path.trim_start_matches("./");
        if !SCRIPTS.contains(&name) || found.iter().any(|s| s.name == name) {
            continue;
        }
        let size = entry.header().size()?;
        let name = name.to_string();
        let mut bytes = Vec::new();
        entry.by_ref().take(cap).read_to_end(&mut bytes)?;
        // The rest hashed, not kept.
        let (sha256, _) = pkgpod_base::Digest::of_reader(bytes.as_slice().chain(&mut entry))?;
        found.push(Script {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            cut: size > cap,
            size,
            name,
            sha256,
        });
    }
    found.sort_by_key(|s| SCRIPTS.iter().position(|n| *n == s.name));
    Ok(found)
}

/// The control file of control.tar. What follows it is not read: the ar
/// entry passes the rest of its bytes to the hasher when dropped.
fn read_control_tar(r: impl Read) -> Result<Paragraph, Error> {
    let mut tar = tar::Archive::new(r.take(MAX_CONTROL_TAR));
    // Raw entries: tar reads a GNU long name or a pax header whole,
    // whatever size it claims.
    for entry in tar.entries()?.raw(true) {
        let entry = entry?;
        let path = entry.path()?.to_string_lossy().to_string();
        if path.trim_start_matches("./") == "control" {
            let mut text = String::new();
            entry.take(MAX_CONTROL + 1).read_to_string(&mut text)?;
            if text.len() as u64 > MAX_CONTROL {
                return Err(Error::Format("control file larger than 1 MiB".into()));
            }
            return parse_paragraph(&text);
        }
    }
    Err(Error::Format("control.tar has no control file".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{build_deb, have};
    use std::process::Command;

    #[test]
    fn reads_every_control_compression() {
        if !have("dpkg-deb") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        for comp in ["gzip", "xz", "zstd", "none"] {
            let deb = build_deb(
                d.path(),
                "hello-pkgpod",
                "1:2.0-1",
                "arm64",
                comp,
                "Depends: libc6\n",
            );
            let info = read_deb(&deb).unwrap_or_else(|e| panic!("{comp}: {e}"));
            assert_eq!(info.name(), "hello-pkgpod", "{comp}");
            assert_eq!(info.version(), "1:2.0-1");
            assert_eq!(info.architecture(), "arm64");
            assert_eq!(info.control.get("Depends"), Some("libc6"));
            assert_eq!(info.canonical_filename(), "hello-pkgpod_2.0-1_arm64.deb");
            let dpkg = Command::new("dpkg-deb")
                .args(["-f"])
                .arg(&deb)
                .arg("Description")
                .output()
                .unwrap();
            // with a single field, dpkg-deb -f prints only its value
            assert_eq!(
                info.control.get("Description").unwrap(),
                String::from_utf8_lossy(&dpkg.stdout).trim_end()
            );
            let sum = Command::new("sha256sum").arg(&deb).output().unwrap();
            assert!(
                String::from_utf8_lossy(&sum.stdout).starts_with(&info.hashes.sha256),
                "{comp} sha256"
            );
            assert_eq!(info.hashes.size, std::fs::metadata(&deb).unwrap().len());
        }
    }

    /// A tar of `entries` (name, type, data), each header as given.
    fn tar_of(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, kind, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*kind);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn control_tar_extensions_are_not_read() {
        // tar would read a GNU long name whole, whatever size it claims;
        // it is not taken as the next entry's name.
        let t = tar_of(&[
            ("././@LongLink", tar::EntryType::GNULongName, b"./control\0"),
            ("decoy", tar::EntryType::Regular, b"Package: x\n"),
        ]);
        let err = read_control_tar(&t[..]).unwrap_err();
        assert!(err.to_string().contains("no control file"), "{err}");
        // What comes before the control file is read only so far.
        let pad = vec![0u8; (MAX_CONTROL_TAR + 1024) as usize];
        let t = tar_of(&[
            ("./big", tar::EntryType::Regular, &pad),
            ("./control", tar::EntryType::Regular, b"Package: x\n"),
        ]);
        assert!(read_control_tar(&t[..]).is_err());
        let t = tar_of(&[
            ("./small", tar::EntryType::Regular, b"x"),
            ("./control", tar::EntryType::Regular, b"Package: x\n"),
        ]);
        assert_eq!(read_control_tar(&t[..]).unwrap().get("Package"), Some("x"));
    }

    /// An ar archive of `members` (header name, data).
    fn ar_of(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            out.extend(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    0,
                    0,
                    0,
                    100644,
                    data.len()
                )
                .as_bytes(),
            );
            out.extend(*data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    #[test]
    fn ar_names_are_bounded() {
        let control = tar_of(&[(
            "./control",
            tar::EntryType::Regular,
            b"Package: x\nVersion: 1\nArchitecture: all\n",
        )]);
        let binary: (&str, &[u8]) = ("debian-binary", b"2.0\n");
        let read = |members: &[(&str, &[u8])]| read_deb_from(&ar_of(members)[..]);
        // A long name from a small name table is read.
        let info = read(&[("//", b"control.tar/\n"), binary, ("/0", &control)]).unwrap();
        assert_eq!(info.name(), "x");
        // And a BSD one, at the start of its member's data (odd-sized,
        // so padded).
        let named = [&b"a-long-member-name\0\0"[..], b"odd"].concat();
        let info = read(&[binary, ("#1/20", &named), ("control.tar", &control)]).unwrap();
        assert_eq!(info.name(), "x");
        // ar takes in a GNU name table, or a BSD long name, whole at the
        // size its header claims.
        let big = vec![b'n'; (MAX_AR_NAMES + 2) as usize];
        let bsd = format!("#1/{}", big.len());
        for members in [
            [("//", &big[..]), binary, ("control.tar", &control)],
            [binary, ("control.tar", &control), (&bsd, &big)],
        ] {
            let err = read(&members).unwrap_err();
            assert!(err.to_string().contains("larger than 1 MiB"), "{err}");
        }
        // Refused at its header, before ar would allocate 9 GiB for it.
        let mut huge = b"!<arch>\n".to_vec();
        huge.extend(format!("{:<48}{:<10}`\n", "//", 9_999_999_999u64).as_bytes());
        let err = read_deb_from(&huge[..]).unwrap_err();
        assert!(err.to_string().contains("larger than 1 MiB"), "{err}");
        // A long name past the table (ar would index past its end).
        for members in [
            [binary, ("/5", b"x"), ("control.tar", &control)],
            [("//", b"a/\n"), ("/4", b"x"), ("control.tar", &control)],
        ] {
            let err = read(&members).unwrap_err();
            assert!(err.to_string().contains("outside the name table"), "{err}");
        }
    }

    #[test]
    fn contents_listing_of_every_data_compression() {
        if !have("dpkg-deb") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        for comp in ["gzip", "xz", "zstd", "none"] {
            let deb = build_deb(d.path(), "hello", "1.0.0", "amd64", comp, "");
            let f = File::open(&deb).unwrap();
            let (info, files) = read_deb_listed(BufReader::new(f)).unwrap();
            assert_eq!(
                files,
                Ok(vec!["usr/share/hello/marker".to_string()]),
                "{comp}"
            );
            // Listing on the way leaves the sums as they were.
            let sum = Command::new("sha256sum").arg(&deb).output().unwrap();
            assert!(
                String::from_utf8_lossy(&sum.stdout).starts_with(&info.hashes.sha256),
                "{comp} sha256"
            );
            assert_eq!(info.hashes.size, std::fs::metadata(&deb).unwrap().len());
        }
    }

    /// A pax header of `records` (key, value).
    fn pax(records: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, v) in records {
            let rest = format!(" {k}={v}\n");
            // The length counts its own digits.
            let mut n = rest.len() + 1;
            while format!("{n}{rest}").len() != n {
                n += 1;
            }
            out.extend(format!("{n}{rest}").as_bytes());
        }
        out
    }

    #[test]
    fn contents_listing_reads_long_names_and_skips_directories() {
        let deep = format!("./usr/share/doc/{}/file", "d".repeat(120));
        let mut b = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        b.append_data(&mut dir, "./usr/", &[][..]).unwrap();
        // A GNU long name, as the tar crate writes one.
        let mut long = tar::Header::new_gnu();
        long.set_size(1);
        b.append_data(&mut long, &deep, &b"x"[..]).unwrap();
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        b.append_link(&mut link, "./usr/bin/hi", "hello").unwrap();
        let mut data = b.into_inner().unwrap();
        // A pax header naming the next entry.
        let paxed = format!("usr/lib/{}/libhello.so.1", "p".repeat(150));
        let x = pax(&[("mtime", "1"), ("path", &paxed)]);
        let mut t = tar_of(&[
            ("./PaxHeaders/x", tar::EntryType::XHeader, &x),
            ("short", tar::EntryType::Regular, b"y"),
        ]);
        // One archive: the first's end blocks dropped.
        let end = data.len() - data.iter().rev().take_while(|b| **b == 0).count();
        data.truncate(end.div_ceil(512) * 512);
        data.append(&mut t);
        let files = list_data_tar("", &data[..]).unwrap();
        assert_eq!(
            files,
            ["usr/bin/hi", &paxed, deep.trim_start_matches("./")],
            "{files:?}"
        );
        // An extended header too large to be a name, a compression not
        // read: no list, and why.
        let big = vec![b'n'; (MAX_EXTENSION + 2) as usize];
        let t = tar_of(&[("././@LongLink", tar::EntryType::GNULongName, &big)]);
        let why = |r: Result<Vec<String>, NotListed>| match r.unwrap_err() {
            NotListed::Bytes(why) => why,
            NotListed::Disk(e) => panic!("{e}"),
        };
        let err = why(list_data_tar("", &t[..]));
        assert!(err.contains("larger than 1 MiB"), "{err}");
        assert_eq!(
            why(list_data_tar(".bz2", &t[..])),
            "data.tar.bz2 is not read"
        );
        // In a package: listed, or the package read all the same.
        let control = tar_of(&[(
            "./control",
            tar::EntryType::Regular,
            b"Package: x\nVersion: 1\nArchitecture: all\n",
        )]);
        let binary: (&str, &[u8]) = ("debian-binary", b"2.0\n");
        let ar = ar_of(&[binary, ("control.tar", &control), ("data.tar", &data)]);
        let (info, files) = read_deb_listed(&ar[..]).unwrap();
        assert_eq!((info.name(), files.unwrap().len()), ("x", 3));
        let ar = ar_of(&[binary, ("control.tar", &control), ("data.tar.bz2", b"BZh")]);
        let (info, files) = read_deb_listed(&ar[..]).unwrap();
        assert_eq!(info.hashes.size, ar.len() as u64);
        assert_eq!(files.unwrap_err(), "data.tar.bz2 is not read");
    }

    /// A reader that fails as a disk does once `left` bytes are read.
    struct Failing<'a> {
        data: &'a [u8],
        left: usize,
    }

    impl Read for Failing<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.left == 0 {
                return Err(io::Error::from_raw_os_error(5));
            }
            let n = buf.len().min(self.left).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            self.left -= n;
            Ok(n)
        }
    }

    /// A listing that fails on the disk under the package fails the
    /// read (a later one may list it); one that fails on its bytes is
    /// the package's: read, without a list.
    #[test]
    fn contents_listing_fails_on_the_disk_not_on_the_bytes() {
        let control = tar_of(&[(
            "./control",
            tar::EntryType::Regular,
            b"Package: x\nVersion: 1\nArchitecture: all\n",
        )]);
        let data = tar_of(&[("./usr/bin/x", tar::EntryType::Regular, &[b'x'; 4096])]);
        let binary: (&str, &[u8]) = ("debian-binary", b"2.0\n");
        let ar = ar_of(&[binary, ("control.tar", &control), ("data.tar", &data)]);
        let at = ar.len() - 1024;
        let err = read_deb_listed(Failing {
            data: &ar,
            left: at,
        })
        .unwrap_err();
        assert!(
            matches!(&err, Error::Io(e) if e.raw_os_error() == Some(5)),
            "{err}"
        );
        let ar = ar_of(&[binary, ("control.tar", &control), ("data.tar.xz", b"no xz")]);
        let (info, files) = read_deb_listed(&ar[..]).unwrap();
        assert_eq!(info.name(), "x");
        assert!(files.unwrap_err().starts_with("data.tar: "));
    }

    /// The maintainer scripts, in dpkg's order whatever the tar's, each
    /// cut at the cap and said so; nothing else of control.tar, and
    /// nothing past it.
    #[test]
    fn maintainer_scripts_are_read_capped_in_order() {
        let control = tar_of(&[
            ("./control", tar::EntryType::Regular, b"Package: x\n"),
            ("./postrm", tar::EntryType::Regular, b"#!/bin/sh\nexit 0\n"),
            ("./md5sums", tar::EntryType::Regular, b"0  usr/x\n"),
            (
                "./preinst",
                tar::EntryType::Regular,
                b"#!/bin/sh\necho hello\n",
            ),
            ("./config", tar::EntryType::Directory, b""),
        ]);
        let binary = ("debian-binary", &b"2.0\n"[..]);
        let ar = ar_of(&[binary, ("control.tar", &control), ("data.tar.xz", b"no xz")]);
        let s = maintainer_scripts(&ar[..], 1024).unwrap();
        let names: Vec<&str> = s.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["preinst", "postrm"]);
        assert_eq!(s[0].text, "#!/bin/sh\necho hello\n");
        assert_eq!((s[0].size, s[0].cut), (21, false));
        let cut = maintainer_scripts(&ar[..], 4).unwrap();
        assert_eq!((cut[0].text.as_str(), cut[0].cut), ("#!/b", true));
        // The sha256 of the whole script, cut or not.
        let whole = pkgpod_base::Digest::of(b"#!/bin/sh\necho hello\n");
        assert_eq!((s[0].sha256, cut[0].sha256), (whole, whole));
        let none = ar_of(&[binary, ("data.tar", b"")]);
        assert!(maintainer_scripts(&none[..], 4).is_err());
        let gz = {
            use std::io::Write as _;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&control).unwrap();
            e.finish().unwrap()
        };
        let ar = ar_of(&[binary, ("control.tar.gz", &gz)]);
        assert_eq!(maintainer_scripts(&ar[..], 1024).unwrap(), s);
    }

    #[test]
    fn rejects_non_deb() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.deb");
        std::fs::write(&f, b"not an archive at all").unwrap();
        assert!(read_deb(&f).is_err());
    }
}
