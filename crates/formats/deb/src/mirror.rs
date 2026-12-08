// SPDX-License-Identifier: AGPL-3.0-only

//! A deb mirror's versions by package: what the indexes a sync's tree
//! holds list (its dists' `Packages` and `Sources`), as a package diff
//! of two of its versions compares them
//! ([`pkgpod_engine::Engine::package_diff`]). A mirror's tree holds the
//! upstream's pool as it is, whose files name no package the catalog
//! reads.
//!
//! Only the indexes that differ are read: of each component a change
//! touches, those the two versions hold other files of, each a stanza
//! at a time (never the whole text), its packages compared with the
//! other version's as sets and dropped before the next is read. An
//! architecture-independent package is listed in each architecture's
//! index and is one package of its component: its versions are compared
//! over the changed indexes of the component together, and one that
//! only some of them list is looked for in those that did not change.
//!
//! An index that gives a package's file by its SHA512 alone (Ubuntu's
//! newest) is compared by that; the file's sha256, which a package of
//! the diff is told by, is then the version's tree's, of the path the
//! index gives.
//!
//! A large archive's indexes are tens of MiB each, so a diff is bounded
//! ([`diff`]): at most [`MAX_DIFFERING`] packages differ, an index lists
//! at most [`MAX_INDEX_PACKAGES`], and it is over within [`DIFF_TIME`];
//! past either it is refused, to be compared by path. What a component's
//! comparison found is kept by its two directories (`FOUND`), as a diff
//! is viewed again and again.

use std::collections::{BTreeSet, HashSet};
use std::io::{BufReader, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::tree::{Entry, Tree};
use pkgpod_engine::{Error, Indexed, Objects, Result};

use crate::bounded::{Line, read_line};

/// The forms of an index, the first one a tree has read (the smallest).
const FORMS: [&str; 3] = [".xz", ".gz", ""];

/// A package as an index lists it, of no place: its name, version,
/// architecture where it names one, and its file's sum (a source
/// package's, its .dsc's).
type Stanza = (String, String, Option<String>, Option<FileSum>);

/// A package's file as an index gives it: its sha256, else its SHA512
/// and the file's path in the tree (its sha256 the tree's).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum FileSum {
    Sha256(Digest),
    Sha512 { sha512: String, path: String },
}

/// The sha256 of the file at a path of a version's tree, where there is
/// one.
type Lookup<'a> = &'a dyn Fn(&str) -> Result<Option<Digest>>;

/// The most packages two versions may differ by, compared so: a diff of
/// more is no list anyone reads through (the API shows the first 2000).
pub const MAX_DIFFERING: usize = 100_000;
/// The most packages an index is read to (Debian's largest list some
/// 70 000), and the most bytes, uncompressed.
pub const MAX_INDEX_PACKAGES: usize = 250_000;
const MAX_INDEX: u64 = 512 << 20;
/// The longest line of an index read: a longer one is passed over.
const MAX_LINE: usize = 1 << 20;
/// How long a diff reads indexes: reading both versions' of a large
/// archive's busiest dists takes seconds of decompression each.
pub const DIFF_TIME: Duration = Duration::from_secs(30);

/// The most bytes the comparisons kept take, about ([`Kept`]).
const KEPT_BYTES: usize = 64 << 20;

/// What two versions of a component compare to: the packages the first
/// lists and the second does not, and the other way round.
type Found = [Vec<Indexed>; 2];

/// A component's comparison: its directory in each version (none: not
/// there), and its path.
type FoundKey = ([Option<Digest>; 2], String);

/// Comparisons made, the last used last ([`Kept`]).
static FOUND: Mutex<Kept> = Mutex::new(Kept::new(KEPT_BYTES));

/// Comparisons of components, by their key, the last used last; the
/// oldest go past `bytes` in all (but the newest).
struct Kept {
    kept: Vec<(FoundKey, Arc<Found>, usize)>,
    bytes: usize,
}

impl Kept {
    const fn new(bytes: usize) -> Kept {
        Kept {
            kept: Vec::new(),
            bytes,
        }
    }

    fn get(&mut self, key: &FoundKey) -> Option<Arc<Found>> {
        let i = self.kept.iter().position(|(k, _, _)| k == key)?;
        let hit = self.kept.remove(i);
        let found = hit.1.clone();
        self.kept.push(hit);
        Some(found)
    }

    fn put(&mut self, key: FoundKey, found: Arc<Found>) {
        if self.get(&key).is_some() {
            return;
        }
        let size = found
            .iter()
            .flatten()
            .map(|p| {
                std::mem::size_of::<Indexed>()
                    + p.place.len()
                    + p.name.len()
                    + p.version.len()
                    + p.arch.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
            + key.1.len();
        self.kept.push((key, found, size));
        while self.kept.len() > 1 && self.kept.iter().map(|(_, _, n)| n).sum::<usize>() > self.bytes
        {
            self.kept.remove(0);
        }
    }
}

/// The component directory a path of a mirror's tree lies in
/// (`dists/<dist>/<component>`, either of which may have a slash): the
/// directory above its `binary-<arch>` or `source` segment under
/// `dists/`. None for a path in no such directory (a dist's Release,
/// its translations, the pool).
fn component_dir(path: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').collect();
    if segs.first() != Some(&"dists") {
        return None;
    }
    let at = (3..segs.len()).find(|&i| segs[i].starts_with("binary-") || segs[i] == "source")?;
    Some(segs[..at].join("/"))
}

/// The bounds of a diff ([`diff`]).
struct Bounds {
    differing: usize,
    index_packages: usize,
    deadline: Instant,
}

impl Bounds {
    /// Refused once the deadline has passed ([`Bounds::late`]).
    fn in_time(&self) -> Result<()> {
        if Instant::now() < self.deadline {
            return Ok(());
        }
        Err(Bounds::late())
    }

    /// Refused: the deadline passed.
    fn late() -> Error {
        Error::Invalid(format!(
            "the mirror's indexes could not be compared by package within {} seconds: \
             compare these versions by path",
            DIFF_TIME.as_secs()
        ))
    }
}

/// The packages the indexes of mirror trees `roots` (their blobs in
/// `store`) list differently, of the components one of `changed` lies
/// in (`component_dir`): those the first lists and the second does not,
/// and the other way round; a binary package at `<dist>/<component>
/// <arch>` (its own architecture, as a hosted repository names it), a
/// source package at `<dist>/<component> source`. Each index is read in
/// the first form its tree has (`FORMS`). Refused
/// ([`Error::Invalid`]) past [`MAX_DIFFERING`], [`MAX_INDEX_PACKAGES`]
/// or [`DIFF_TIME`].
pub fn diff(
    objects: &Objects,
    store: &Store,
    roots: [&Digest; 2],
    changed: &[String],
) -> Result<Found> {
    let bounds = Bounds {
        differing: MAX_DIFFERING,
        index_packages: MAX_INDEX_PACKAGES,
        deadline: Instant::now() + DIFF_TIME,
    };
    diff_within(objects, store, roots, changed, &bounds)
}

/// [`diff`] within `bounds`.
fn diff_within(
    objects: &Objects,
    store: &Store,
    roots: [&Digest; 2],
    changed: &[String],
    bounds: &Bounds,
) -> Result<Found> {
    let dirs: BTreeSet<String> = changed.iter().filter_map(|p| component_dir(p)).collect();
    let mut out: Found = [Vec::new(), Vec::new()];
    for dir in dirs {
        let id = |root: &Digest| -> Result<Option<Digest>> {
            Ok(match objects.resolve(root, &dir)? {
                Some(Entry::Dir { id }) => Some(id),
                _ => None,
            })
        };
        let ids = [id(roots[0])?, id(roots[1])?];
        if ids[0] == ids[1] {
            continue;
        }
        bounds.in_time()?;
        // Kept by the component's directories alone: a file its index
        // gives by SHA512 is that content, whichever tree it is read of.
        let key = (ids, dir.clone());
        let lock = || FOUND.lock().unwrap_or_else(|e| e.into_inner());
        let kept = lock().get(&key);
        let found = match kept {
            Some(f) => f,
            None => {
                let f = Arc::new(component(objects, store, &dir, ids, roots, bounds)?);
                lock().put(key, f.clone());
                f
            }
        };
        for (side, f) in out.iter_mut().zip(found.iter()) {
            side.extend(f.iter().cloned());
        }
        if out[0].len() + out[1].len() > bounds.differing {
            return Err(too_many(bounds));
        }
    }
    Ok(out)
}

/// Refused: more than `bounds` lets differ.
fn too_many(bounds: &Bounds) -> Error {
    Error::Invalid(format!(
        "more than {} packages differ between these versions of the mirror: too many to \
         compare by package; compare them by path, or versions closer together",
        bounds.differing
    ))
}

/// What versions of component `dir` (its directory in each, `ids`; of
/// the trees `roots`) differ by ([`diff`]).
fn component(
    objects: &Objects,
    store: &Store,
    dir: &str,
    ids: [Option<Digest>; 2],
    roots: [&Digest; 2],
    bounds: &Bounds,
) -> Result<Found> {
    let place = dir.strip_prefix("dists/").unwrap_or(dir);
    let sha256_of = |side: usize, path: &str| -> Result<Option<Digest>> {
        bounds.in_time()?;
        Ok(match objects.resolve(roots[side], path)? {
            Some(Entry::Blob { sha256, .. }) => Some(sha256),
            _ => None,
        })
    };
    let (old, new): (Lookup, Lookup) = (&|p| sha256_of(0, p), &|p| sha256_of(1, p));
    let trees: Vec<Option<Arc<Tree>>> = ids
        .iter()
        .map(|id| id.map(|id| objects.get(&id)).transpose())
        .collect::<Result<_>>()?;
    let mut names: BTreeSet<&String> = BTreeSet::new();
    for t in trees.iter().flatten() {
        names.extend(t.iter().filter(|(_, e)| e.is_dir()).map(|(n, _)| n));
    }
    let mut out: Found = [Vec::new(), Vec::new()];
    // Architecture-independent packages of the changed indexes, by
    // version, and the indexes that did not change.
    let mut all: [BTreeSet<Stanza>; 2] = [BTreeSet::new(), BTreeSet::new()];
    let mut same = Vec::new();
    for name in names {
        let file = match name.as_str() {
            "source" => "Sources",
            n if n.starts_with("binary-") => "Packages",
            _ => continue,
        };
        let source = file == "Sources";
        let mut picked = [None, None];
        for (p, id) in picked.iter_mut().zip(ids) {
            let Some(id) = id else { continue };
            for form in FORMS {
                if let Some(Entry::Blob { sha256, .. }) =
                    objects.resolve(&id, &format!("{name}/{file}{form}"))?
                {
                    *p = Some((sha256, form));
                    break;
                }
            }
        }
        if picked[0] == picked[1] {
            if let Some(p) = picked[0].filter(|_| !source) {
                same.push((format!("{dir}/{name}/{file}{}", p.1), p));
            }
            continue;
        }
        bounds.in_time()?;
        let mut sets: [HashSet<Stanza>; 2] = [HashSet::new(), HashSet::new()];
        for (side, p) in picked.iter().enumerate() {
            let Some(p) = p else { continue };
            let path = format!("{dir}/{name}/{file}{}", p.1);
            for s in read_index(store, &path, *p, source, bounds)? {
                if !source && s.2.as_deref() == Some("all") {
                    all[side].insert(s);
                } else {
                    sets[side].insert(s);
                }
            }
            if all[side].len() > bounds.index_packages {
                return Err(too_large(&path, bounds));
            }
        }
        let [a, b] = sets;
        let gone: Vec<Stanza> = a.iter().filter(|s| !b.contains(*s)).cloned().collect();
        let came: Vec<Stanza> = b.iter().filter(|s| !a.contains(*s)).cloned().collect();
        if out[0].len() + out[1].len() + gone.len() + came.len() > bounds.differing {
            return Err(too_many(bounds));
        }
        out[0].extend(listed(place, name, &gone, old)?);
        out[1].extend(listed(place, name, &came, new)?);
    }
    let [a, b] = all;
    let mut gone: BTreeSet<Stanza> = a.difference(&b).cloned().collect();
    let mut came: BTreeSet<Stanza> = b.difference(&a).cloned().collect();
    // What an index that did not change lists, both versions list. One
    // that cannot be read (or is too large) is passed over: it lists
    // the same in both.
    for (path, p) in same {
        if gone.is_empty() && came.is_empty() {
            break;
        }
        bounds.in_time()?;
        let Ok(list) = read_index(store, &path, p, false, bounds) else {
            bounds.in_time()?;
            continue;
        };
        for s in list {
            gone.remove(&s);
            came.remove(&s);
        }
    }
    let gone: Vec<Stanza> = gone.into_iter().collect();
    let came: Vec<Stanza> = came.into_iter().collect();
    if out[0].len() + out[1].len() + gone.len() + came.len() > bounds.differing {
        return Err(too_many(bounds));
    }
    out[0].extend(listed(place, "binary-all", &gone, old)?);
    out[1].extend(listed(place, "binary-all", &came, new)?);
    Ok(out)
}

/// Refused: index `path` lists more than `bounds` lets, or is larger.
fn too_large(path: &str, bounds: &Bounds) -> Error {
    Error::Invalid(format!(
        "{path} lists more than {} packages, or is larger than {} MiB uncompressed: too \
         large to compare by package; compare these versions by path",
        bounds.index_packages,
        MAX_INDEX >> 20
    ))
}

/// The packages index `path` (blob `sha` in `store`, compressed as
/// `form` says) lists (a `Sources` one if `source`), a stanza at a
/// time, within `bounds`.
fn read_index(
    store: &Store,
    path: &str,
    (sha, form): (Digest, &str),
    source: bool,
    bounds: &Bounds,
) -> Result<Vec<Stanza>> {
    let bad = |e: &dyn std::fmt::Display| Error::Invalid(format!("{path}: {e}"));
    let f = std::fs::File::open(store.path(&sha))
        .map_err(|e| pkgpod_base::Error::io(&store.path(&sha), e))?;
    let raw: Box<dyn Read> = match form {
        ".xz" => Box::new(crate::bounded::xz(BufReader::new(f)).map_err(|e| bad(&e))?),
        ".gz" => Box::new(flate2::read::MultiGzDecoder::new(BufReader::new(f))),
        _ => Box::new(f),
    };
    let mut r = BufReader::with_capacity(256 << 10, raw.take(MAX_INDEX + 1));
    let mut out = Vec::new();
    let mut para = Para::default();
    let mut line = Vec::new();
    let mut n = 0u32;
    loop {
        let read = {
            let mut late = || Instant::now() >= bounds.deadline;
            read_line(&mut r, &mut line, MAX_LINE, &mut late).map_err(|e| bad(&e))?
        };
        match read {
            Line::End => break,
            Line::Stopped => return Err(Bounds::late()),
            Line::Long => continue,
            Line::Whole => {}
        }
        n = n.wrapping_add(1);
        if n.is_multiple_of(4096) {
            bounds.in_time()?;
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\n', '\r']);
        if !text.trim().is_empty() {
            para.line(text, source);
            continue;
        }
        out.extend(para.take());
        if out.len() > bounds.index_packages {
            return Err(too_large(path, bounds));
        }
    }
    out.extend(para.take());
    if out.len() > bounds.index_packages || r.into_inner().limit() == 0 {
        return Err(too_large(path, bounds));
    }
    Ok(out)
}

/// The packages `stanzas` of the index of directory `dir`
/// (`binary-<arch>` or `source`) of component `place`
/// (`<dist>/<component>`): a binary one at its own architecture, else
/// the directory's; one the index gives by SHA512 alone with the sha256
/// `sha256_of` its path (of the tree the index is of).
fn listed(place: &str, dir: &str, stanzas: &[Stanza], sha256_of: Lookup) -> Result<Vec<Indexed>> {
    let source = dir == "source";
    let own = dir.strip_prefix("binary-").unwrap_or(dir);
    let mut out = Vec::with_capacity(stanzas.len());
    for (name, version, arch, sum) in stanzas {
        let arch = match arch {
            _ if source => "source".to_string(),
            Some(a) => a.clone(),
            None => own.to_string(),
        };
        let sha256 = match sum {
            Some(FileSum::Sha256(d)) => Some(*d),
            Some(FileSum::Sha512 { path, .. }) => sha256_of(path)?,
            None => None,
        };
        out.push(Indexed {
            place: format!("{place} {arch}"),
            name: name.clone(),
            version: version.clone(),
            arch: Some(arch),
            sha256,
        });
    }
    Ok(out)
}

/// The package a paragraph of an index names, read a line at a time.
#[derive(Default)]
struct Para {
    name: Option<String>,
    version: Option<String>,
    arch: Option<String>,
    sha: Option<Digest>,
    sha512: Option<String>,
    /// Its file (`Filename`; a source package's .dsc, in `Directory`).
    file: Option<String>,
    dir: Option<String>,
    /// Inside a `Sources`' `Checksums-Sha256` (256) or
    /// `Checksums-Sha512` (512).
    sums: Option<u16>,
}

impl Para {
    /// Reads `line` of the paragraph (of a `Sources` if `source`).
    fn line(&mut self, line: &str, source: bool) {
        if line.starts_with([' ', '\t']) {
            let mut w = line.split_whitespace();
            if let Some(sums) = self.sums
                && let (Some(h), Some(_), Some(f)) = (w.next(), w.next(), w.next())
                && f.ends_with(".dsc")
            {
                match sums {
                    256 => self.sha = h.parse::<Digest>().ok(),
                    _ => self.sha512 = Some(h.to_ascii_lowercase()),
                }
                self.file = Some(f.to_string());
            }
            return;
        }
        self.sums = None;
        let Some((k, v)) = line.split_once(':') else {
            return;
        };
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "package" => self.name = Some(v.to_string()),
            "version" => self.version = Some(v.to_string()),
            "architecture" if !source => self.arch = Some(v.to_string()),
            "sha256" if !source => self.sha = v.parse::<Digest>().ok(),
            "sha512" if !source => self.sha512 = Some(v.to_ascii_lowercase()),
            "filename" if !source => self.file = Some(v.to_string()),
            "directory" if source => self.dir = Some(v.to_string()),
            "checksums-sha256" if source => self.sums = Some(256),
            "checksums-sha512" if source => self.sums = Some(512),
            _ => {}
        }
    }

    /// The paragraph's package ([`Stanza`]), the next one started; none
    /// without a name and a version. Its file by its sha256 where the
    /// index gives one, else by its SHA512 and path.
    fn take(&mut self) -> Option<Stanza> {
        let p = std::mem::take(self);
        let path = match p.dir {
            Some(d) => p.file.map(|f| format!("{d}/{f}")),
            None => p.file,
        };
        let sum = match (p.sha, p.sha512, path) {
            (Some(d), _, _) => Some(FileSum::Sha256(d)),
            (None, Some(sha512), Some(path)) => Some(FileSum::Sha512 { sha512, path }),
            _ => None,
        };
        Some((p.name?, p.version?, p.arch, sum))
    }
}

/// The packages packages index `text` lists (a `Sources` one if
/// `source`).
#[cfg(test)]
fn parse(text: &str, source: bool) -> Vec<Stanza> {
    let mut out = Vec::new();
    let mut para = Para::default();
    for line in text.lines() {
        if line.trim().is_empty() {
            out.extend(para.take());
        } else {
            para.line(line, source);
        }
    }
    out.extend(para.take());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A change's component: the directory above its index directory,
    /// a dist or a component with a slash too; none for what lies in
    /// no index directory.
    #[test]
    fn mirror_index_component_dir() {
        let rows = [
            (
                "dists/stable/main/binary-amd64/Packages.xz",
                Some("dists/stable/main"),
            ),
            (
                "dists/stable/main/binary-amd64/by-hash/SHA256/0a",
                Some("dists/stable/main"),
            ),
            (
                "dists/old/updates/main/source/Sources.gz",
                Some("dists/old/updates/main"),
            ),
            (
                "dists/stable/main/debian-installer/binary-arm64/Packages",
                Some("dists/stable/main/debian-installer"),
            ),
            ("dists/stable/Release", None),
            ("dists/stable/main/i18n/Translation-en", None),
            ("dists/binary-amd64/Packages", None),
            ("pool/main/h/hello/hello_1.0_amd64.deb", None),
        ];
        for (path, want) in rows {
            assert_eq!(component_dir(path).as_deref(), want, "{path}");
        }
    }

    /// Comparisons kept are the last used, within their bound of bytes
    /// (the newest is kept, whatever its size).
    #[test]
    fn mirror_diff_comparisons_are_kept_within_bytes() {
        let found = |n: usize| {
            let p = Indexed {
                place: "stable/main amd64".into(),
                name: "acme".into(),
                version: "1.0.0".into(),
                arch: None,
                sha256: None,
            };
            Arc::new([vec![p; n], Vec::new()])
        };
        let size = std::mem::size_of::<Indexed>() + "stable/main amd64acme1.0.0".len();
        let key = |b: u8| ([Some(Digest([b; 32])), None], "d".to_string());
        let mut k = Kept::new(10 * size + 3);
        k.put(key(1), found(4));
        k.put(key(2), found(4));
        assert!(k.get(&key(1)).is_some());
        // Past the bound: the one used longest ago goes.
        k.put(key(3), found(4));
        assert!(k.get(&key(2)).is_none());
        assert!(k.get(&key(1)).is_some() && k.get(&key(3)).is_some());
        k.put(key(9), found(20));
        assert_eq!(k.kept.len(), 1);
        assert!(k.get(&key(9)).is_some());
    }

    /// A tree of `files` (path, text), their blobs in `store`.
    fn tree(objects: &Objects, store: &Store, files: &[(&str, &str)]) -> Digest {
        let mut e = pkgpod_engine::tree::Edit::new(objects, pkgpod_engine::tree::empty());
        for (p, text) in files {
            let (d, n) = store.put_bytes(text.as_bytes()).unwrap();
            e.put(p, Entry::blob(d, n, serde_json::Value::Null))
                .unwrap();
        }
        e.finish().unwrap()
    }

    /// What `diff_within` finds of trees `a` and `b`, a line each.
    fn diffed(
        objects: &Objects,
        store: &Store,
        [a, b]: [&Digest; 2],
        bounds: &Bounds,
    ) -> Result<Vec<String>> {
        let changed: Vec<String> = objects.diff(a, b)?.into_iter().map(|c| c.path).collect();
        let found = diff_within(objects, store, [a, b], &changed, bounds)?;
        let mut out = Vec::new();
        for (sign, side) in ["-", "+"].iter().zip(found.iter()) {
            for p in side {
                out.push(format!("{sign} {} {} {}", p.place, p.name, p.version));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Of two versions, only the indexes that changed are read (one
    /// that cannot be read, the same in both, is not); a package's
    /// versions are compared at its own architecture, an
    /// architecture-independent one over the component, where one that
    /// an index that did not change lists is in both versions (an
    /// architecture added lists those again: none is added).
    #[test]
    fn mirror_diff_reads_the_indexes_that_changed() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(pkgpod_base::db::Db::open(&dir.path().join("t.db")).unwrap());
        pkgpod_engine::schema::migrate(&db).unwrap();
        let objects = Objects::new(db);
        let store = Store::new(dir.path().join("store"));
        let pkgs = |list: &[(&str, &str, &str)]| {
            list.iter()
                .map(|(n, v, a)| format!("Package: {n}\nVersion: {v}\nArchitecture: {a}\n\n"))
                .collect::<String>()
        };
        let amd64 = "dists/stable/main/binary-amd64/Packages";
        let arm64 = "dists/stable/main/binary-arm64/Packages";
        let riscv = "dists/stable/main/binary-riscv64/Packages";
        let broken = "dists/stable/main/binary-i386/Packages.xz";
        let v1_amd64 = pkgs(&[("hello", "1.0", "amd64"), ("doc", "1.0", "all")]);
        let v1_arm64 = pkgs(&[("hello", "1.0", "arm64"), ("doc", "1.0", "all")]);
        let v1 = tree(
            &objects,
            &store,
            &[(amd64, &v1_amd64), (arm64, &v1_arm64), (broken, "no xz")],
        );
        let v2_amd64 = pkgs(&[
            ("hello", "1.1", "amd64"),
            ("doc", "1.0", "all"),
            ("libfoo", "1.0", "amd64"),
        ]);
        let v2 = tree(
            &objects,
            &store,
            &[(amd64, &v2_amd64), (arm64, &v1_arm64), (broken, "no xz")],
        );
        let far = Instant::now() + Duration::from_secs(600);
        let bounds = Bounds {
            differing: 100,
            index_packages: 100,
            deadline: far,
        };
        assert_eq!(
            diffed(&objects, &store, [&v1, &v2], &bounds).unwrap(),
            [
                "+ stable/main amd64 hello 1.1",
                "+ stable/main amd64 libfoo 1.0",
                "- stable/main amd64 hello 1.0",
            ]
        );
        // doc 1.1 in one architecture's index: added, 1.0 still listed.
        let v3_amd64 = pkgs(&[("hello", "1.0", "amd64"), ("doc", "1.1", "all")]);
        let v3 = tree(
            &objects,
            &store,
            &[(amd64, &v3_amd64), (arm64, &v1_arm64), (broken, "no xz")],
        );
        assert_eq!(
            diffed(&objects, &store, [&v1, &v3], &bounds).unwrap(),
            ["+ stable/main all doc 1.1"]
        );
        // An architecture added: its own packages, doc not again.
        let v4_riscv = pkgs(&[("hello", "1.0", "riscv64"), ("doc", "1.0", "all")]);
        let v4 = tree(
            &objects,
            &store,
            &[
                (amd64, &v1_amd64),
                (arm64, &v1_arm64),
                (riscv, &v4_riscv),
                (broken, "no xz"),
            ],
        );
        assert_eq!(
            diffed(&objects, &store, [&v1, &v4], &bounds).unwrap(),
            ["+ stable/main riscv64 hello 1.0"]
        );
        assert_eq!(
            diffed(&objects, &store, [&v4, &v1], &bounds).unwrap(),
            ["- stable/main riscv64 hello 1.0"]
        );
        // The index that cannot be read, once it changed.
        let v5 = tree(
            &objects,
            &store,
            &[
                (amd64, &v1_amd64),
                (arm64, &v1_arm64),
                (broken, "no xz either"),
            ],
        );
        let err = diffed(&objects, &store, [&v1, &v5], &bounds).unwrap_err();
        assert!(
            err.to_string().contains("binary-i386/Packages.xz: "),
            "{err}"
        );
    }

    /// A diff is refused past its bounds: packages differing, packages
    /// of an index, its deadline; each says to compare by path.
    #[test]
    fn mirror_diff_is_refused_past_its_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(pkgpod_base::db::Db::open(&dir.path().join("t.db")).unwrap());
        pkgpod_engine::schema::migrate(&db).unwrap();
        let objects = Objects::new(db);
        let store = Store::new(dir.path().join("store"));
        let path = "dists/bounds/main/binary-amd64/Packages";
        let a = tree(
            &objects,
            &store,
            &[(path, "Package: acme\nVersion: 1.0.0\n")],
        );
        let text = "Package: acme\nVersion: 2.0.0\n\nPackage: acme-dev\nVersion: 2.0.0\n";
        let b = tree(&objects, &store, &[(path, text)]);
        let far = Instant::now() + Duration::from_secs(600);
        let bounds = |differing, index_packages, deadline| Bounds {
            differing,
            index_packages,
            deadline,
        };
        let refused = |x: &Bounds| {
            diffed(&objects, &store, [&a, &b], x)
                .unwrap_err()
                .to_string()
        };
        let e = refused(&bounds(100, 1, far));
        assert!(e.contains("lists more than 1 packages"), "{e}");
        assert!(e.contains("compare these versions by path"), "{e}");
        let e = refused(&bounds(100, 100, Instant::now()));
        assert!(e.contains("within 30 seconds"), "{e}");
        assert_eq!(
            diffed(&objects, &store, [&a, &b], &bounds(3, 100, far))
                .unwrap()
                .len(),
            3
        );
        let e = refused(&bounds(2, 100, far));
        assert!(e.contains("more than 2 packages differ"), "{e}");
    }

    /// Indexes that give files by SHA512 alone (Ubuntu's newest): a
    /// package rebuilt (the same version, another SHA512) differs, its
    /// sha256 each version's tree's of the path the index gives; a
    /// source package's, its .dsc's.
    #[test]
    fn mirror_diff_reads_sha512_only_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(pkgpod_base::db::Db::open(&dir.path().join("t.db")).unwrap());
        pkgpod_engine::schema::migrate(&db).unwrap();
        let objects = Objects::new(db);
        let store = Store::new(dir.path().join("store"));
        let deb = "pool/main/h/hello/hello_1.0.0_amd64.deb";
        let dsc = "pool/main/h/hello/hello_1.0.0.dsc";
        let packages = |body: &str| {
            let h = crate::hash::hash_bytes(body.as_bytes());
            format!(
                "Package: hello\nVersion: 1.0.0\nArchitecture: amd64\nFilename: {deb}\n\
                 Size: {}\nSHA512: {}\n",
                h.size, h.sha512
            )
        };
        let sources = |body: &str| {
            let h = crate::hash::hash_bytes(body.as_bytes());
            format!(
                "Package: hello\nVersion: 1.0.0\nChecksums-Sha512:\n {} {} hello_1.0.0.dsc\n\
                 Directory: pool/main/h/hello\n",
                h.sha512, h.size
            )
        };
        let version = |body: &str| {
            let (p, s) = (packages(body), sources(body));
            let files = [
                ("dists/tenacious/main/binary-amd64/Packages", p.as_str()),
                ("dists/tenacious/main/source/Sources", s.as_str()),
                (deb, body),
                (dsc, body),
            ];
            tree(&objects, &store, &files)
        };
        let (a, b) = (version("hello 1.0.0"), version("hello 1.0.0 rebuilt"));
        let far = Instant::now() + Duration::from_secs(600);
        let bounds = Bounds {
            differing: 100,
            index_packages: 100,
            deadline: far,
        };
        let changed: Vec<String> = objects
            .diff(&a, &b)
            .unwrap()
            .into_iter()
            .map(|c| c.path)
            .collect();
        let [gone, came] = diff_within(&objects, &store, [&a, &b], &changed, &bounds).unwrap();
        let sha = |body: &str| Some(Digest::of(body.as_bytes()));
        let rows = |side: &[Indexed]| {
            let mut v: Vec<(String, Option<Digest>)> =
                side.iter().map(|p| (p.place.clone(), p.sha256)).collect();
            v.sort();
            v
        };
        assert_eq!(
            rows(&gone),
            [
                ("tenacious/main amd64".to_string(), sha("hello 1.0.0")),
                ("tenacious/main source".to_string(), sha("hello 1.0.0")),
            ]
        );
        assert_eq!(
            rows(&came),
            [
                (
                    "tenacious/main amd64".to_string(),
                    sha("hello 1.0.0 rebuilt")
                ),
                (
                    "tenacious/main source".to_string(),
                    sha("hello 1.0.0 rebuilt")
                ),
            ]
        );
        // The same files listed by SHA256 in one and SHA512 in the
        // other: their sha256 the same, the engine's diff says nothing
        // changed.
        let h = crate::hash::hash_bytes(b"hello 1.0.0");
        let by256 = packages("hello 1.0.0").replace(
            &format!("SHA512: {}", h.sha512),
            &format!("SHA256: {}", h.sha256),
        );
        let c = tree(
            &objects,
            &store,
            &[
                ("dists/tenacious/main/binary-amd64/Packages", &by256),
                (deb, "hello 1.0.0"),
            ],
        );
        let d = tree(
            &objects,
            &store,
            &[
                (
                    "dists/tenacious/main/binary-amd64/Packages",
                    &packages("hello 1.0.0"),
                ),
                (deb, "hello 1.0.0"),
            ],
        );
        let changed: Vec<String> = objects
            .diff(&c, &d)
            .unwrap()
            .into_iter()
            .map(|c| c.path)
            .collect();
        let [gone, came] = diff_within(&objects, &store, [&c, &d], &changed, &bounds).unwrap();
        assert_eq!(rows(&gone), rows(&came));
        assert_eq!(gone[0].sha256, sha("hello 1.0.0"));
    }

    /// An index's packages: a binary one at its own architecture (an
    /// `all` one in an architecture's index too), its .deb's sum; a
    /// source one at `source`, its .dsc's; a paragraph without a name or
    /// a version is none.
    #[test]
    fn mirror_index_lists_packages() {
        let sum = "a".repeat(64);
        let packages = format!(
            "Package: hello\nVersion: 1.0\nArchitecture: amd64\nSHA256: {sum}\n\
             Description: hi\n there\n\nPackage: doc\nVersion: 2:1.1\n\
             Architecture: all\n\nPackage: broken\n\n"
        );
        let none: Lookup = &|_| Ok(None);
        let got = listed(
            "stable/main",
            "binary-amd64",
            &parse(&packages, false),
            none,
        )
        .unwrap();
        let want = [
            ("stable/main amd64", "hello", "1.0", "amd64", Some(&sum)),
            ("stable/main all", "doc", "2:1.1", "all", None),
        ];
        assert_eq!(got.len(), want.len(), "{got:?}");
        for (g, (place, name, version, arch, sha)) in got.iter().zip(want) {
            assert_eq!(
                (g.place.as_str(), g.name.as_str(), g.version.as_str()),
                (place, name, version)
            );
            assert_eq!(g.arch.as_deref(), Some(arch));
            assert_eq!(g.sha256.map(|d| d.hex()).as_ref(), sha);
        }
        let dsc = "b".repeat(64);
        let sources = format!(
            "Package: hello\nVersion: 1.0\nArchitecture: any\nChecksums-Sha256:\n \
             {sum} 10 hello_1.0.tar.xz\n {dsc} 20 hello_1.0.dsc\nFormat: 3.0 (native)\n"
        );
        let got = listed("stable/main", "source", &parse(&sources, true), none).unwrap();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            (got[0].place.as_str(), got[0].arch.as_deref()),
            ("stable/main source", Some("source"))
        );
        assert_eq!(got[0].sha256.map(|d| d.hex()), Some(dsc));
    }
}
