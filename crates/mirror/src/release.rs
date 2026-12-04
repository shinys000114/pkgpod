// SPDX-License-Identifier: AGPL-3.0-only

//! Upstream `Release` files: fields and the SHA256 and SHA512 tables,
//! which index files a selection needs, and reading package lists.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use pkgpod_deb::control::{Paragraph, parse_paragraph, parse_paragraphs};
use pkgpod_deb::verify::{Keyring, inrelease_text_unverified, verify_detached, verify_inrelease};
use sha2::Digest as _;

use crate::fetch::sha256_hex;
use crate::{Error, safe_rel};

/// A checksum entry of `Release` (path relative to `dists/<dist>/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub size: u64,
    pub sha256: String,
    /// When Release lists one: apt then asks for the file by this hash.
    pub sha512: Option<String>,
}

impl Entry {
    /// Whether `data` is the file Release lists: its size and every hash
    /// listed that is checked.
    pub fn matches(&self, data: &[u8]) -> bool {
        data.len() as u64 == self.size
            && sha256_hex(data) == self.sha256
            && self.sha512.as_ref().is_none_or(|h| sha512_hex(data) == *h)
    }

    /// [`Entry::matches`] for the file at `path`, read as a stream (an
    /// index may be large: Contents, dep11 icons), `cancel` checked as
    /// it reads.
    pub fn matches_file(&self, path: &Path, cancel: &AtomicBool) -> Result<bool, Error> {
        if std::fs::metadata(path)?.len() != self.size {
            return Ok(false);
        }
        let mut f = std::fs::File::open(path)?;
        let (mut h256, mut h512) = (sha2::Sha256::new(), sha2::Sha512::new());
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Interrupted);
            }
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h256.update(&buf[..n]);
            if self.sha512.is_some() {
                h512.update(&buf[..n]);
            }
        }
        Ok(hex(&h256.finalize()) == self.sha256
            && self
                .sha512
                .as_ref()
                .is_none_or(|h| hex(&h512.finalize()) == *h))
    }

    /// Its by-hash names (`by-hash/<family>/<hash>`, relative to its
    /// directory), one for each hash it is checked by.
    pub fn by_hash(&self) -> Vec<String> {
        let mut out = vec![format!("by-hash/SHA256/{}", self.sha256)];
        if let Some(h) = &self.sha512 {
            out.push(format!("by-hash/SHA512/{h}"));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct Release {
    pub fields: Paragraph,
    pub files: BTreeMap<String, Entry>,
}

impl Release {
    /// Parses verified `Release` text. The SHA256 table says which files
    /// there are; the SHA512 one, when there, adds its hashes to them.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let fields = parse_paragraph(text).map_err(|e| Error::Upstream(format!("Release: {e}")))?;
        let table = fields
            .get("SHA256")
            .ok_or_else(|| Error::Upstream("Release has no SHA256 checksums".into()))?;
        let mut files = BTreeMap::new();
        for (path, size, hash) in hash_table("SHA256", table, 64)? {
            safe_rel(&path)?;
            files.insert(
                path,
                Entry {
                    size,
                    sha256: hash,
                    sha512: None,
                },
            );
        }
        for (path, size, hash) in hash_table("SHA512", fields.get("SHA512").unwrap_or(""), 128)? {
            let Some(e) = files.get_mut(&path) else {
                continue;
            };
            if e.size != size {
                return Err(Error::Upstream(format!(
                    "Release: {path} has two sizes ({} and {size})",
                    e.size
                )));
            }
            e.sha512 = Some(hash);
        }
        Ok(Self { fields, files })
    }

    pub fn list(&self, field: &str) -> Vec<String> {
        self.fields
            .get(field)
            .map(|v| v.split_whitespace().map(String::from).collect())
            .unwrap_or_default()
    }

    /// `Date:` (RFC 2822; apt and others write the zone as UTC or GMT).
    pub fn date(&self) -> Option<time::OffsetDateTime> {
        let d = self.fields.get("Date")?.trim();
        let d = [" UTC", " GMT", " UT"]
            .iter()
            .find_map(|z| d.strip_suffix(z))
            .map_or_else(|| d.to_string(), |b| format!("{b} +0000"));
        time::OffsetDateTime::parse(&d, &time::format_description::well_known::Rfc2822).ok()
    }

    pub fn by_hash(&self) -> bool {
        self.fields
            .get("Acquire-By-Hash")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
    }
}

/// Why a dist's Release files are not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    /// InRelease and Release differ: an update in progress upstream.
    Changed(String),
    /// A signature that does not check, or a Release that cannot be
    /// read.
    Bad(String),
}

/// The Release of a dist from its files as the upstream serves them
/// (each there or not): InRelease's when there is one, else Release.
/// With a `keyring`, the one taken is checked against it (Release by
/// Release.gpg), and Release by Release.gpg as well when both are
/// there; both forms served must list the same files.
pub fn checked_release(
    keyring: Option<&Keyring>,
    inrelease: Option<&[u8]>,
    release: Option<&[u8]>,
    gpg: Option<&[u8]>,
) -> Result<Release, ReleaseError> {
    let sig = |e: pkgpod_deb::Error| ReleaseError::Bad(e.to_string());
    let utf8 = |r: &[u8]| {
        String::from_utf8(r.to_vec()).map_err(|_| ReleaseError::Bad("Release is not UTF-8".into()))
    };
    let text = match (keyring, inrelease, release, gpg) {
        (Some(k), Some(ir), _, _) => verify_inrelease(k, ir).map_err(sig)?,
        (Some(k), None, Some(r), Some(g)) => {
            verify_detached(k, r, g).map_err(sig)?;
            utf8(r)?
        }
        (Some(_), _, _, _) => {
            return Err(ReleaseError::Bad(
                "neither InRelease nor Release + Release.gpg is available".into(),
            ));
        }
        (None, _, Some(r), _) => utf8(r)?,
        (None, Some(ir), None, _) => inrelease_text_unverified(ir).map_err(sig)?,
        (None, None, None, _) => return Err(ReleaseError::Bad("no Release file".into())),
    };
    let rel = Release::parse(&text).map_err(|e| ReleaseError::Bad(e.to_string()))?;
    // Both forms served: they must describe the same files (a mismatch is
    // an update in progress upstream).
    if let (Some(_), Some(r)) = (inrelease, release) {
        if let (Some(k), Some(g)) = (keyring, gpg) {
            verify_detached(k, r, g).map_err(sig)?;
        }
        let other = std::str::from_utf8(r)
            .ok()
            .and_then(|t| Release::parse(t).ok())
            .ok_or_else(|| ReleaseError::Bad("Release cannot be read".into()))?;
        if other.files != rel.files {
            return Err(ReleaseError::Changed("InRelease and Release differ".into()));
        }
    }
    Ok(rel)
}

fn sha512_hex(data: &[u8]) -> String {
    hex(&sha2::Sha512::digest(data))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Which files a dist's Release lists are its index files for the
/// components and architectures chosen (`indexes=all`): every file under
/// a chosen component, and at the dist's root, but one of an
/// architecture not chosen (`binary-<arch>/`, `installer-<arch>/`, or
/// `-<arch>` in its name: `Contents-<arch>`, `dep11/Components-<arch>`,
/// `cnf/Commands-<arch>`), the debian-installer ones without udebs
/// (`debian-installer/`, `installer-<arch>/`, `Contents-udeb-*`), and
/// the source ones without sources (`source/`, `Contents-source`).
/// What is left out is so by name, not by kind: a new kind of index
/// under a component is taken.
pub struct ListedIndexes {
    comps: Vec<String>,
    /// Architectures the dist has that were not chosen.
    foreign: BTreeSet<String>,
    udebs: bool,
    sources: bool,
}

impl ListedIndexes {
    /// For `rel`, the components `comps` and the architectures `archs`
    /// chosen.
    pub fn new(
        rel: &Release,
        comps: &[String],
        archs: &[String],
        udebs: bool,
        sources: bool,
    ) -> Self {
        let mut foreign: BTreeSet<String> = rel.list("Architectures").into_iter().collect();
        for p in rel.files.keys() {
            for seg in p.split('/') {
                if let Some(a) = seg.strip_prefix("binary-") {
                    foreign.insert(a.to_string());
                }
            }
        }
        foreign.retain(|a| a != "all" && a != "source" && !archs.contains(a));
        Self {
            comps: comps.to_vec(),
            foreign,
            udebs,
            sources,
        }
    }

    /// Whether `path` (relative to `dists/<dist>/`) is taken.
    pub fn wants(&self, path: &str) -> bool {
        let rest = match self
            .comps
            .iter()
            .find_map(|c| path.strip_prefix(c.as_str())?.strip_prefix('/'))
        {
            Some(r) => r,
            // At the dist's root (Ubuntu's Contents-<arch>), not under
            // another component.
            None if !path.contains('/') => path,
            None => return false,
        };
        let (dirs, name) = rest.rsplit_once('/').unwrap_or(("", rest));
        for seg in dirs.split('/').filter(|s| !s.is_empty()) {
            let arch = seg
                .strip_prefix("binary-")
                .or_else(|| seg.strip_prefix("installer-"));
            if arch.is_some_and(|a| self.foreign.contains(a))
                || (seg.starts_with("installer-") || seg == "debian-installer") && !self.udebs
                || seg == "source" && !self.sources
            {
                return false;
            }
        }
        // The name's words before its extensions: Contents-udeb-amd64,
        // Components-amd64, icons-64x64@2, Translation-en.
        let stem = name.split('.').next().unwrap_or(name);
        !stem.split('-').any(|w| {
            self.foreign.contains(w) || w == "udeb" && !self.udebs || w == "source" && !self.sources
        })
    }
}

/// The patches a pdiff `Index` (`Packages.diff/Index`) lists for
/// download (`SHA256-Download:`): (file name in its directory, size,
/// sha256). An Index of the older form, which lists none, gives none.
pub fn diff_downloads(text: &str) -> Result<Vec<(String, u64, String)>, Error> {
    let fields = parse_paragraph(text).map_err(|e| Error::Upstream(format!("diff Index: {e}")))?;
    let table = fields.get("SHA256-Download").unwrap_or("");
    let out = hash_table("SHA256-Download", table, 64)?;
    for (name, _, _) in &out {
        if name.contains('/') || name.starts_with('.') {
            return Err(Error::Upstream(format!("diff Index: bad name {name:?}")));
        }
        safe_rel(name)?;
    }
    Ok(out)
}

/// The lines of a checksum table of Release: (path, size, hash in lower
/// case), each hash `hex` digits long.
fn hash_table(name: &str, table: &str, hex: usize) -> Result<Vec<(String, u64, String)>, Error> {
    let mut out = Vec::new();
    for line in table.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut it = line.split_whitespace();
        let (Some(hash), Some(size), Some(path), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(Error::Upstream(format!(
                "Release: bad {name} line {line:?}"
            )));
        };
        let size: u64 = size
            .parse()
            .map_err(|_| Error::Upstream(format!("Release: bad size in {line:?}")))?;
        if hash.len() != hex || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Upstream(format!("Release: bad hash in {line:?}")));
        }
        out.push((path.to_string(), size, hash.to_ascii_lowercase()));
    }
    Ok(out)
}

/// Index base names and their compression variants, best (for parsing)
/// first.
pub const VARIANTS: [&str; 6] = ["xz", "gz", "", "bz2", "lzma", "zst"];

/// Whether a variant can be decompressed for parsing.
pub fn parseable(ext: &str) -> bool {
    matches!(ext, "xz" | "gz" | "")
}

pub fn variant_path(dir: &str, base: &str, ext: &str) -> String {
    if ext.is_empty() {
        format!("{dir}/{base}")
    } else {
        format!("{dir}/{base}.{ext}")
    }
}

pub fn decompress(ext: &str, data: &[u8]) -> Result<String, Error> {
    let mut out = Vec::new();
    match ext {
        "" => out.extend_from_slice(data),
        "gz" => {
            crate::pkgs::read_index(flate2::read::GzDecoder::new(data), &mut out)?;
        }
        "xz" => {
            crate::pkgs::read_index(liblzma::read::XzDecoder::new(data), &mut out)?;
        }
        _ => return Err(Error::Upstream(format!("cannot read .{ext} indices"))),
    }
    String::from_utf8(out).map_err(|_| Error::Upstream("index is not UTF-8".into()))
}

/// A file a package list refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// Files of a `Packages` list (binary or udeb).
pub fn packages_files(text: &str) -> Result<Vec<PoolFile>, Error> {
    let mut out = Vec::new();
    for p in parse_paragraphs(text).map_err(|e| Error::Upstream(format!("Packages: {e}")))? {
        let name = p.get("Package").unwrap_or("?");
        let field = |f: &str| {
            p.get(f)
                .map(str::trim)
                .ok_or_else(|| Error::Upstream(format!("Packages: {name} has no {f}")))
        };
        let path = field("Filename")?;
        safe_rel(path)?;
        let size = field("Size")?
            .parse()
            .map_err(|_| Error::Upstream(format!("Packages: bad Size for {name}")))?;
        out.push(PoolFile {
            path: path.to_string(),
            size,
            sha256: field("SHA256")?.to_ascii_lowercase(),
        });
    }
    Ok(out)
}

/// A binary package as an upstream `Packages` list describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageEntry {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub file: PoolFile,
}

/// Packages of a `Packages` list with their files.
pub fn packages_entries(text: &str) -> Result<Vec<PackageEntry>, Error> {
    let files = packages_files(text)?;
    let paras = parse_paragraphs(text).map_err(|e| Error::Upstream(format!("Packages: {e}")))?;
    let mut out = Vec::with_capacity(files.len());
    for (p, file) in paras.iter().zip(files) {
        let field = |f: &str| {
            p.get(f)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| Error::Upstream(format!("Packages: {} has no {f}", file.path)))
        };
        out.push(PackageEntry {
            name: field("Package")?,
            version: field("Version")?,
            arch: field("Architecture")?,
            file,
        });
    }
    Ok(out)
}

/// Files of a `Sources` list (`Directory` + `Checksums-Sha256`).
pub fn sources_files(text: &str) -> Result<Vec<PoolFile>, Error> {
    let mut out = Vec::new();
    for p in parse_paragraphs(text).map_err(|e| Error::Upstream(format!("Sources: {e}")))? {
        let name = p.get("Package").unwrap_or("?");
        let dir = p
            .get("Directory")
            .map(str::trim)
            .ok_or_else(|| Error::Upstream(format!("Sources: {name} has no Directory")))?;
        let sums = p
            .get("Checksums-Sha256")
            .ok_or_else(|| Error::Upstream(format!("Sources: {name} has no Checksums-Sha256")))?;
        for line in sums.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut it = line.split_whitespace();
            let (Some(hash), Some(size), Some(file)) = (it.next(), it.next(), it.next()) else {
                return Err(Error::Upstream(format!(
                    "Sources: bad line {line:?} for {name}"
                )));
            };
            let path = format!("{dir}/{file}");
            safe_rel(&path)?;
            out.push(PoolFile {
                path,
                size: size
                    .parse()
                    .map_err(|_| Error::Upstream(format!("Sources: bad size for {name}")))?,
                sha256: hash.to_ascii_lowercase(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_table() {
        let h = "a".repeat(64);
        let text = format!(
            "Origin: X\nComponents: main extra\nArchitectures: amd64\nAcquire-By-Hash: yes\nSHA256:\n {h} 12 main/binary-amd64/Packages\n {h}    3 main/binary-amd64/Packages.gz\n"
        );
        let r = Release::parse(&text).unwrap();
        assert_eq!(r.list("Components"), ["main", "extra"]);
        assert!(r.by_hash());
        assert_eq!(r.files["main/binary-amd64/Packages.gz"].size, 3);
        assert!(Release::parse("Origin: X\n").is_err());
        let evil = format!("SHA256:\n {h} 1 ../../etc/passwd\n");
        assert!(Release::parse(&evil).is_err());
    }

    #[test]
    fn sha512_table() {
        let data = b"Package: a\n";
        let h = pkgpod_deb::hash::hash_bytes(data);
        let text = |sha512: &str, size: usize, path: &str| {
            format!(
                "SHA256:\n {} {} Packages\nSHA512:\n {sha512} {size} {path}\n",
                h.sha256,
                data.len()
            )
        };
        let r = Release::parse(&text(&h.sha512, data.len(), "Packages")).unwrap();
        let e = &r.files["Packages"];
        assert!(e.matches(data));
        assert_eq!(
            e.by_hash(),
            [
                format!("by-hash/SHA256/{}", h.sha256),
                format!("by-hash/SHA512/{}", h.sha512)
            ]
        );
        // Checked by it too: the same sha256 with another sha512 is not it.
        let other = Release::parse(&text(&"c".repeat(128), data.len(), "Packages")).unwrap();
        assert!(!other.files["Packages"].matches(data));
        // A file only the SHA512 table lists is not taken.
        let r = Release::parse(&text(&h.sha512, 3, "Sources")).unwrap();
        assert_eq!(r.files["Packages"].sha512, None);
        assert_eq!(r.files["Packages"].by_hash().len(), 1);
        assert!(!r.files.contains_key("Sources"));
        assert!(Release::parse(&text(&h.sha256, data.len(), "Packages")).is_err());
        assert!(Release::parse(&text(&h.sha512, 3, "Packages")).is_err());
    }

    #[test]
    fn release_dates() {
        let date = |d: &str| {
            Release::parse(&format!("Date: {d}\nSHA256:\n"))
                .unwrap()
                .date()
                .map(|t| t.unix_timestamp())
        };
        let t = Some(1_763_457_718);
        assert_eq!(date("Tue, 18 Nov 2025 09:21:58 UTC"), t);
        assert_eq!(date("Tue, 18 Nov 2025 09:21:58 GMT"), t);
        assert_eq!(date("Tue, 18 Nov 2025 09:21:58 +0000"), t);
        assert_eq!(date("Tue, 18 Nov 2025 10:21:58 +0100"), t);
        assert_eq!(date("Sat, 5 Jul 2025 07:00:00 UTC"), Some(1_751_698_800));
        assert_eq!(date("yesterday"), None);
        assert_eq!(Release::parse("SHA256:\n").unwrap().date(), None);
    }

    #[test]
    fn package_lists() {
        let h = "B".repeat(64);
        let p = format!(
            "Package: a\nFilename: pool/main/a/a_1_all.deb\nSize: 10\nSHA256: {h}\n\nPackage: b\nFilename: ../b.deb\nSize: 1\nSHA256: {h}\n"
        );
        assert!(packages_files(&p).is_err());
        let ok = packages_files(p.split("\n\n").next().unwrap()).unwrap();
        assert_eq!(ok[0].sha256, "b".repeat(64));
        let s = format!(
            "Package: a\nDirectory: pool/main/a\nChecksums-Sha256:\n {h} 5 a_1.dsc\n {h} 7 a_1.tar.xz\n"
        );
        let files = sources_files(&s).unwrap();
        assert_eq!(files[1].path, "pool/main/a/a_1.tar.xz");
        assert_eq!(
            decompress("gz", &pkgpod_deb::index::gzip(b"hi").unwrap()).unwrap(),
            "hi"
        );
    }
}
