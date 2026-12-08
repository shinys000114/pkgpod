// SPDX-License-Identifier: AGPL-3.0-only

//! What files packages hold, and which packages hold a file.
//!
//! A hosted package's files are read from its data.tar as it is
//! uploaded ([`crate::deb::read_deb_listed`]) and kept beside its blob
//! in the store, its side file [`SIDE`] ([`keep`]); not in the tree's
//! entry, which every version and plan carries (a kernel's headers are
//! tens of thousands of paths). A package without one (taken in before,
//! or its list lost) has it read before the next change of its
//! repository takes the locks ([`ready`]); a version published by
//! another way (a plan applied, a republish) reads it as it publishes
//! its dist ([`ensure`]).
//!
//! Each dist publishes `<component>/Contents-<arch>.gz` from them
//! ([`contents_text`]), as Debian's archive does and apt-file reads: a
//! line for each file, its path and then the packages that hold it
//! (`<section>/<name>`, comma-separated), sorted by path.
//!
//! [`Search`] answers which packages hold a path: in a hosted
//! repository's current version, from its packages' side files; in a
//! mirror, from the Contents files its dists' Release files list (the
//! packages' versions from its Packages indexes).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::{Engine, Kind, RepoInfo, Result};
use serde::Serialize;

use crate::bounded::Line;
use crate::deb::Listing;

/// The side file of a package's blob that holds its files: their paths
/// gzipped, a line each; or, where they were not read, `no list:` and
/// why.
pub const SIDE: &str = "files";

/// Keeps `listing`, the files of package blob `sha` or why they were
/// not read, beside it.
pub fn keep(store: &Store, sha: &Digest, listing: &Listing) -> Result<()> {
    let data = match listing {
        Ok(files) => {
            let mut text = String::new();
            for f in files {
                text.push_str(f);
                text.push('\n');
            }
            crate::index::gzip(text.as_bytes())?
        }
        Err(why) => format!("no list: {why}\n").into_bytes(),
    };
    store.put_side(sha, SIDE, &data)?;
    Ok(())
}

/// What a package blob's side file holds ([`read_kept`]).
pub(crate) enum Kept {
    /// Its files, a line each.
    Files(String),
    /// Why they were not read (a `no list:` side file).
    Unlisted(String),
    /// Why the side file cannot be read now, or is none that [`keep`]
    /// wrote (cut short by a crash): it is read from the package again
    /// ([`ensure`], [`for_contents`]).
    Unreadable(String),
}

/// What package blob `sha`'s side file holds; None where it has none.
/// A list that cannot be read now is told by the package's sha256 and
/// the side file's path in the store, not by where the store lies on
/// the disk.
pub(crate) fn read_kept(store: &Store, sha: &Digest) -> Option<Kept> {
    let unread = |e: &dyn std::fmt::Display| {
        let side = store.side_path(sha, SIDE);
        let member = side.strip_prefix(store.root()).unwrap_or(&side);
        Kept::Unreadable(format!(
            "the file list of package {} ({} in the store): {e}",
            sha.hex(),
            member.display()
        ))
    };
    let data = match store.read_side(sha, SIDE) {
        Ok(Some(d)) => d,
        Ok(None) => return None,
        Err(pkgpod_base::Error::IoAt { source, .. }) => return Some(unread(&source)),
        Err(e) => return Some(unread(&e)),
    };
    if !data.starts_with(&[0x1f, 0x8b]) {
        let why = String::from_utf8_lossy(&data);
        return Some(match why.trim().strip_prefix("no list:") {
            Some(why) => Kept::Unlisted(why.trim().to_string()),
            None if data.is_empty() => unread(&"empty"),
            None => unread(&"not a list of files"),
        });
    }
    let mut text = String::new();
    Some(
        match flate2::read::GzDecoder::new(&data[..]).read_to_string(&mut text) {
            Ok(_) => Kept::Files(text),
            Err(e) => unread(&e),
        },
    )
}

/// The files of package blob `sha`, a line each, or why there are none
/// (not read, or not readable now: [`read_kept`]); None where none was
/// kept.
pub(crate) fn text_of(store: &Store, sha: &Digest) -> Option<std::result::Result<String, String>> {
    read_kept(store, sha).map(|k| match k {
        Kept::Files(text) => Ok(text),
        Kept::Unlisted(why) | Kept::Unreadable(why) => Err(why),
    })
}

/// The files of package blob `sha` ([`Listing`]); None where none were
/// kept (a package taken in before pkgpod read them, not published
/// since).
pub fn files_of(store: &Store, sha: &Digest) -> Option<Listing> {
    text_of(store, sha).map(|t| t.map(|t| t.lines().map(String::from).collect()))
}

/// The length of package blob `sha`'s side file, where it has one: an
/// empty one, which a crash may leave of one being written, is none.
pub(crate) fn side_len(store: &Store, sha: &Digest) -> Option<u64> {
    let m = std::fs::metadata(store.side_path(sha, SIDE)).ok()?;
    (!m.is_file() || m.len() > 0).then_some(m.len())
}

/// Makes sure package blob `sha` has its files kept: read from the
/// package in the store where none were (or only an empty side file,
/// which a crash may leave of one being written). Nothing is kept of a
/// blob the store does not have, has marked damaged, or cannot read now
/// (an error of the disk: read again next time); one whose bytes, read
/// through, are not of its sha256 is marked damaged instead (as a check
/// marks it), so that the copy that replaces it is read.
pub fn ensure(store: &Store, sha: &Digest) -> Result<()> {
    if side_len(store, sha).is_some() || store.damaged(sha) {
        return Ok(());
    }
    let path = store.path(sha);
    let Ok(f) = std::fs::File::open(&path) else {
        return Ok(());
    };
    let (listing, got) = match crate::deb::read_deb_listed(BufReader::new(f)) {
        Ok((info, l)) => (l, info.hashes.sha256),
        Err(e) if of_the_disk(&e) => return Ok(()),
        // Not read as a package (a damaged blob often is not): hashed
        // alone.
        Err(e) => {
            let read =
                std::fs::File::open(&path).and_then(|f| Digest::of_reader(BufReader::new(f)));
            let Ok((d, _)) = read else {
                return Ok(());
            };
            (Err(e.to_string()), d.hex())
        }
    };
    if !got.eq_ignore_ascii_case(&sha.hex()) {
        // A store it cannot write to (read only) keeps no mark.
        let _ = store.mark_damaged(sha);
        return Ok(());
    }
    keep(store, sha, &listing)
}

/// Held while a package is read for [`ready`]: one at a time, so that
/// changes made at once (parallel uploads) do not each read the same
/// packages.
static READING: Mutex<()> = Mutex::new(());

/// Reads the files of every package of hosted repository `repo`'s
/// current version that has none kept ([`ensure`]), before a change of
/// it takes the repository's lock and the collection's
/// ([`pkgpod_engine::Format::ready_check`]): the version the change
/// makes publishes its dists from what is kept, never reading a package
/// whole under those locks. A package is looked at again once its turn
/// comes, so that one a change made meanwhile read is not read twice.
/// What cannot be read now is left to the publish.
pub fn ready(engine: &Engine, repo: &RepoInfo) {
    if repo.kind != Kind::Hosted {
        return;
    }
    let Ok(Some(v)) = engine.current(repo) else {
        return;
    };
    let Ok(leaves) = engine.objects().walk(&v.root, "dists") else {
        return;
    };
    let store = repo.store();
    let unlisted: BTreeSet<Digest> = leaves
        .iter()
        .filter(|(p, _)| crate::format::split_pkg_path(p).is_some())
        .filter_map(|(_, e)| crate::format::pkg_meta(e).map(|(sha, _, _)| sha))
        .filter(|sha| side_len(&store, sha).is_none())
        .collect();
    for sha in unlisted {
        let _one = READING.lock().unwrap_or_else(|e| e.into_inner());
        let _ = ensure(&store, &sha);
    }
}

/// Whether reading a package failed on the disk under it (an error of
/// the system's), not on its bytes: a later read may get past it.
fn of_the_disk(e: &crate::Error) -> bool {
    match e {
        crate::Error::Io(e) | crate::Error::IoAt { source: e, .. } => e.raw_os_error().is_some(),
        _ => false,
    }
}

/// The files of package blob `sha` a dist's Contents lists: those kept
/// ([`ensure`]); where its side file cannot be read (cut short by a
/// crash), read from the package again, once. None: it has no list.
pub(crate) fn for_contents(store: &Store, sha: &Digest) -> Result<Option<String>> {
    match read_kept(store, sha) {
        Some(Kept::Files(text)) => return Ok(Some(text)),
        Some(Kept::Unlisted(_)) => return Ok(None),
        Some(Kept::Unreadable(_)) => {
            let side = store.side_path(sha, SIDE);
            if side.is_file() {
                let _ = std::fs::remove_file(&side);
            }
        }
        None => {}
    }
    ensure(store, sha)?;
    Ok(match read_kept(store, sha) {
        Some(Kept::Files(text)) => Some(text),
        _ => None,
    })
}

/// A package's name as a Contents file qualifies it: `<section>/<name>`
/// (a section of another area than main names it, `contrib/utils`), or
/// the name alone where it has no section.
pub fn qualified(section: Option<&str>, name: &str) -> String {
    match section.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => format!("{s}/{name}"),
        None => name.to_string(),
    }
}

/// A Contents file of `packages` (each qualified name with its files, a
/// line each): a line for each path, the packages holding it after it,
/// sorted by path.
pub fn contents_text<'a>(packages: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, files) in packages {
        for f in files.lines().filter(|f| !f.is_empty()) {
            by_path.entry(f).or_default().push(name);
        }
    }
    let mut out = String::new();
    for (path, mut names) in by_path {
        names.sort_unstable();
        names.dedup();
        // As Debian's: the packages from the 60th column, or a space
        // after a longer path.
        out.push_str(&format!("{path:<59} {}\n", names.join(",")));
    }
    out
}

/// A line of a Contents file: its path and its packages (qualified,
/// comma-separated), split at the last run of white space (a path may
/// have spaces). None for a line that is not one.
fn split_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = line.trim_ascii_end();
    let i = line.iter().rposition(u8::is_ascii_whitespace)?;
    let (path, pkgs) = (line[..i].trim_ascii_end(), &line[i + 1..]);
    if path.is_empty() || pkgs.is_empty() || (path == b"FILE" && pkgs == b"LOCATION") {
        return None;
    }
    Some((path, pkgs))
}

/// A package holding a file a search asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub repo: String,
    pub dist: String,
    pub component: String,
    /// The package's architecture (hosted), or the Contents file's
    /// (a mirror's, which lists architecture-independent packages too).
    pub arch: String,
    pub package: String,
    /// Empty where it is not known: a mirror's package its Packages
    /// index for the architecture does not list.
    pub version: String,
    pub path: String,
}

/// A search of the files packages hold: the hits found, at most
/// `limit` of them, until `deadline`.
pub struct Search<'a> {
    matches: &'a dyn Fn(&str) -> bool,
    dist: Option<&'a str>,
    arch: Option<&'a str>,
    limit: usize,
    deadline: Instant,
    pub hits: Vec<Hit>,
    /// More hits were found than the limit.
    pub more: bool,
    /// The deadline passed: what was not looked through yet was not.
    pub late: bool,
}

/// How many lines, or bytes, of a Contents file are read between looks
/// at the clock.
const LINES_PER_LOOK: u32 = 8192;
const BYTES_PER_LOOK: u64 = 4 << 20;
/// The longest line of a Contents file read: a path (4 KiB at most) and
/// the packages that hold it. A longer one is passed over.
const MAX_LINE: usize = 64 << 10;
/// The most of a Contents file read, uncompressed: Debian's largest
/// inflate to around a gigabyte. What follows is not looked through.
const MAX_CONTENTS: u64 = 4 << 30;

impl<'a> Search<'a> {
    /// A search of the paths `matches` takes (relative, as Contents
    /// files have them), in the dists named `dist` and of architecture
    /// `arch` where given.
    pub fn new(
        matches: &'a dyn Fn(&str) -> bool,
        dist: Option<&'a str>,
        arch: Option<&'a str>,
        limit: usize,
        deadline: Instant,
    ) -> Self {
        Search {
            matches,
            dist,
            arch,
            limit,
            deadline,
            hits: Vec::new(),
            more: false,
            late: false,
        }
    }

    /// Whether it is over: the limit reached, or the deadline passed.
    pub fn done(&mut self) -> bool {
        self.is_late() || self.more
    }

    /// Whether the deadline passed ([`Search::late`]).
    fn is_late(&mut self) -> bool {
        if !self.late && Instant::now() >= self.deadline {
            self.late = true;
        }
        self.late
    }

    /// Takes `hit`; false once the limit is reached.
    fn push(&mut self, hit: Hit) -> bool {
        if self.hits.len() >= self.limit {
            self.more = true;
            return false;
        }
        self.hits.push(hit);
        true
    }

    /// The packages of hosted repository `r`'s current version that
    /// hold a file it matches, by their kept files (a package without
    /// them is not found).
    pub fn hosted(&mut self, engine: &Engine, r: &RepoInfo) -> Result<()> {
        let Some(v) = engine.current(r)? else {
            return Ok(());
        };
        let store = r.store();
        let mut texts: HashMap<Digest, Option<String>> = HashMap::new();
        for (path, entry) in engine.objects().walk(&v.root, "dists")? {
            if self.done() {
                return Ok(());
            }
            let Some((d, c, _)) = crate::format::split_pkg_path(&path) else {
                continue;
            };
            if self.dist.is_some_and(|x| x != d) {
                continue;
            }
            let Some((sha, _, m)) = crate::format::pkg_meta(&entry) else {
                continue;
            };
            if self
                .arch
                .is_some_and(|a| m.architecture != a && m.architecture != "all")
            {
                continue;
            }
            let text = texts
                .entry(sha)
                .or_insert_with(|| text_of(&store, &sha).and_then(|t| t.ok()));
            let Some(text) = text else {
                continue;
            };
            for f in text.lines() {
                if !(self.matches)(f) {
                    continue;
                }
                let hit = Hit {
                    repo: r.name.clone(),
                    dist: d.to_string(),
                    component: c.to_string(),
                    arch: m.architecture.clone(),
                    package: m.package.clone(),
                    version: m.version.clone(),
                    path: f.to_string(),
                };
                if !self.push(hit) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The packages of mirror `r` holding a file it matches, by the
    /// Contents files of its dists (those their Release lists and the
    /// tree has: an HTTP mirror keeps them with `indexes=all`), their
    /// versions by its Packages indexes. Dists that are links to
    /// another (Debian's `stable`) are not read again.
    pub fn mirror(&mut self, r: &RepoInfo) -> Result<()> {
        let dists = r.tree_dir().join("dists");
        let mut names: Vec<String> = match std::fs::read_dir(&dists) {
            Ok(rd) => rd
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter_map(|e| e.file_name().to_str().map(String::from))
                .collect(),
            Err(_) => return Ok(()),
        };
        names.sort();
        for d in names {
            if self.dist.is_some_and(|x| x != d) || !crate::deps::safe_rel(&d) {
                continue;
            }
            if self.done() {
                return Ok(());
            }
            let first = self.hits.len();
            self.mirror_dist(r, &d, &dists.join(&d));
            self.versions(r, &d, first);
        }
        Ok(())
    }

    /// The Contents files of mirror `r`'s dist `d` (at `dir`), read.
    fn mirror_dist(&mut self, r: &RepoInfo, d: &str, dir: &Path) {
        let Some(text) = crate::deps::release_of(dir) else {
            return;
        };
        // Each Contents file once, by its name without compression:
        // its component (none: one for the whole dist) and architecture.
        let mut files: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
        for path in crate::deps::release_sums(&text).into_keys() {
            let base = path
                .strip_suffix(".gz")
                .or_else(|| path.strip_suffix(".xz"))
                .unwrap_or(&path);
            let (comp, file) = match base.rsplit_once('/') {
                Some((c, f)) => (Some(c), f),
                None => (None, base),
            };
            let Some(arch) = file.strip_prefix("Contents-") else {
                continue;
            };
            // Installer packages and sources are not looked through.
            if arch.starts_with("udeb-")
                || arch == "source"
                || arch.is_empty()
                || comp.is_some_and(|c| c.contains('/'))
                || !crate::deps::safe_rel(base)
                || self.arch.is_some_and(|a| a != arch)
            {
                continue;
            }
            files.insert(base.to_string(), (comp.map(String::from), arch.to_string()));
        }
        for (base, (comp, arch)) in files {
            let Some((file, ext)) = ["", ".gz", ".xz"]
                .into_iter()
                .map(|ext| (dir.join(format!("{base}{ext}")), ext))
                .find(|(f, _)| f.is_file())
            else {
                continue;
            };
            if !self.contents_file(r, d, comp.as_deref(), &arch, &file, ext) {
                return;
            }
        }
    }

    /// Reads Contents file `file` (compressed as `ext` says) of mirror
    /// `r`'s dist `d`, of component `comp` (None: of every one, each
    /// package's from its qualified name) and architecture `arch`. One
    /// that stops being readable (changed by a sync) is read so far, one
    /// larger than [`MAX_CONTENTS`] up to there; a line longer than
    /// [`MAX_LINE`] is passed over (the clock looked at as it is). False
    /// once the search is done.
    fn contents_file(
        &mut self,
        r: &RepoInfo,
        d: &str,
        comp: Option<&str>,
        arch: &str,
        file: &Path,
        ext: &str,
    ) -> bool {
        let Ok(f) = std::fs::File::open(file) else {
            return true;
        };
        let inner: Box<dyn Read> = match ext {
            ".gz" => Box::new(flate2::read::MultiGzDecoder::new(BufReader::new(f))),
            ".xz" => match crate::bounded::xz(BufReader::new(f)) {
                Ok(x) => Box::new(x),
                Err(_) => return true,
            },
            _ => Box::new(f),
        };
        let mut lines = BufReader::with_capacity(256 << 10, inner.take(MAX_CONTENTS));
        let mut line = Vec::new();
        let (mut n, mut looked) = (0u32, 0u64);
        loop {
            let read = {
                let mut late = || self.is_late();
                crate::bounded::read_line(&mut lines, &mut line, MAX_LINE, &mut late)
            };
            match read {
                Ok(Line::End) | Err(_) => return true,
                Ok(Line::Stopped) => return false,
                Ok(Line::Long) => continue,
                Ok(Line::Whole) => {}
            }
            n += 1;
            let at = MAX_CONTENTS - lines.get_ref().limit();
            if n.is_multiple_of(LINES_PER_LOOK) || at - looked >= BYTES_PER_LOOK {
                looked = at;
                if self.done() {
                    return false;
                }
            }
            let Some((path, pkgs)) = split_line(&line) else {
                continue;
            };
            let Ok(path) = std::str::from_utf8(path) else {
                continue;
            };
            if !(self.matches)(path) {
                continue;
            }
            for q in String::from_utf8_lossy(pkgs).split(',') {
                let parts: Vec<&str> = q.trim().split('/').collect();
                let Some(name) = parts.last().filter(|n| !n.is_empty()) else {
                    continue;
                };
                let component = match comp {
                    Some(c) => c.to_string(),
                    None if parts.len() >= 3 => parts[0].to_string(),
                    None => "main".to_string(),
                };
                let hit = Hit {
                    repo: r.name.clone(),
                    dist: d.to_string(),
                    component,
                    arch: arch.to_string(),
                    package: name.to_string(),
                    version: String::new(),
                    path: path.to_string(),
                };
                if !self.push(hit) {
                    return false;
                }
            }
        }
    }

    /// The versions of the hits from `first` on, of mirror `r`'s dist
    /// `d`: the newest its Packages indexes for their architecture list
    /// (those of its Release, read as dependency checks read them), each
    /// architecture's read while the deadline has not passed (a large
    /// mirror's take seconds); past it, the rest are left unknown.
    fn versions(&mut self, r: &RepoInfo, d: &str, first: usize) {
        let mut archs: Vec<String> = self.hits[first..].iter().map(|h| h.arch.clone()).collect();
        archs.sort();
        archs.dedup();
        for arch in archs {
            if self.is_late() {
                return;
            }
            let read = if arch == "all" {
                Vec::new()
            } else {
                vec![arch.clone()]
            };
            let Ok(idx) = crate::deps::mirror_indexes(r, d, &read) else {
                continue;
            };
            let mut newest: HashMap<&str, &str> = HashMap::new();
            for i in &idx {
                let crate::deps::Idx::Read(pkgs) = i else {
                    continue;
                };
                for p in pkgs.iter() {
                    let v = newest.entry(&p.name).or_insert(&p.version);
                    if crate::version::compare(&p.version, v).is_gt() {
                        *v = &p.version;
                    }
                }
            }
            for h in &mut self.hits[first..] {
                if h.arch == arch
                    && let Some(v) = newest.get(h.package.as_str())
                {
                    h.version = v.to_string();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_lines_are_written_and_read_as_debian_has_them() {
        let text = contents_text([
            (
                "utils/hello",
                "usr/bin/hello\nusr/share/doc/hello/copyright\n",
            ),
            (
                "misc/acme",
                "usr/share/doc/hello/copyright\nusr/share/my file\n",
            ),
        ]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].starts_with("usr/bin/hello "), "{text}");
        assert_eq!(&lines[0][60..], "utils/hello");
        assert!(lines[1].ends_with(" misc/acme,utils/hello"), "{text}");
        let split = |l: &str| {
            split_line(l.as_bytes()).map(|(p, q)| {
                (
                    String::from_utf8(p.to_vec()).unwrap(),
                    String::from_utf8(q.to_vec()).unwrap(),
                )
            })
        };
        assert_eq!(
            split(lines[2]),
            Some(("usr/share/my file".into(), "misc/acme".into()))
        );
        // A path longer than the column, a tab, the old header.
        let long = format!("{} universe/utils/x\n", "a/".repeat(40));
        assert_eq!(split(&long).unwrap().1, "universe/utils/x");
        assert_eq!(
            split("etc/x\tadmin/x\n"),
            Some(("etc/x".into(), "admin/x".into()))
        );
        assert_eq!(split("FILE                    LOCATION\n"), None);
        assert_eq!(split("nothing\n"), None);
        assert_eq!(qualified(Some(" misc "), "x"), "misc/x");
        assert_eq!(qualified(None, "x"), "x");
    }

    #[test]
    fn contents_side_file_keeps_the_list_or_why_not() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (a, _) = store.put_bytes(b"one").unwrap();
        let (b, _) = store.put_bytes(b"two").unwrap();
        assert!(files_of(&store, &a).is_none());
        keep(&store, &a, &Ok(vec!["usr/bin/hello".into()])).unwrap();
        keep(&store, &b, &Err("data.tar.bz2 is not read".into())).unwrap();
        assert_eq!(files_of(&store, &a), Some(Ok(vec!["usr/bin/hello".into()])));
        assert_eq!(
            files_of(&store, &b),
            Some(Err("data.tar.bz2 is not read".into()))
        );
        // A blob that is no package is kept as not read, once.
        let (c, _) = store.put_bytes(b"not a package").unwrap();
        ensure(&store, &c).unwrap();
        assert!(matches!(files_of(&store, &c), Some(Err(_))));
        // A list that cannot be read now (a damaged one, or a side file
        // that is a directory) is told by the package and its side file
        // in the store, not by the store's place on the disk.
        let (d, _) = store.put_bytes(b"three").unwrap();
        store.put_side(&d, SIDE, &[0x1f, 0x8b, 0, 0]).unwrap();
        let (e, _) = store.put_bytes(b"four").unwrap();
        std::fs::create_dir_all(store.side_path(&e, SIDE)).unwrap();
        for sha in [d, e] {
            let Some(Err(why)) = files_of(&store, &sha) else {
                panic!("{sha:?}");
            };
            let (h, at) = (sha.hex(), dir.path().display().to_string());
            let member = format!("({}/{h}.{SIDE} in the store): ", &h[..2]);
            let named = format!("the file list of package {h} {member}");
            assert!(why.starts_with(&named) && !why.contains(&at), "{why}");
        }
    }

    /// A mirror's hits get their versions from its Packages indexes
    /// while the search's deadline has not passed; past it, none are
    /// read, and the search is late.
    #[test]
    fn contents_mirror_versions_are_read_before_the_deadline_only() {
        let dir = tempfile::tempdir().unwrap();
        let r = RepoInfo {
            id: 1,
            name: "debian".into(),
            format: "deb".into(),
            kind: pkgpod_engine::Kind::Mirror,
            storage: "main".into(),
            storage_path: dir.path().into(),
            settings: serde_json::json!({}),
            current: None,
            created: 0,
        };
        let at = r.tree_dir().join("dists/stable");
        std::fs::create_dir_all(at.join("main/binary-amd64")).unwrap();
        let packages = "Package: hello\nVersion: 1.0.0\nArchitecture: amd64\n";
        std::fs::write(at.join("main/binary-amd64/Packages"), packages).unwrap();
        let release = format!(
            "Components: main\nArchitectures: amd64\nSHA256:\n {} {} main/binary-amd64/Packages\n",
            Digest::of(packages.as_bytes()).hex(),
            packages.len()
        );
        std::fs::write(at.join("Release"), release).unwrap();
        let any = |_: &str| true;
        let later = Instant::now() + std::time::Duration::from_secs(60);
        for (deadline, version) in [(later, "1.0.0"), (Instant::now(), "")] {
            let mut s = Search::new(&any, None, None, 10, deadline);
            s.hits.push(Hit {
                repo: "debian".into(),
                dist: "stable".into(),
                component: "main".into(),
                arch: "amd64".into(),
                package: "hello".into(),
                version: String::new(),
                path: "usr/bin/hello".into(),
            });
            s.versions(&r, "stable", 0);
            assert_eq!(s.hits[0].version, version);
            assert_eq!(s.late, version.is_empty());
        }
    }

    /// A mirror's Contents line longer than the bound is passed over, the
    /// lines after it read; a deadline that passes inside it stops the
    /// search there, late.
    #[test]
    fn contents_mirror_lines_past_the_bound_are_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let r = RepoInfo {
            id: 1,
            name: "debian".into(),
            format: "deb".into(),
            kind: pkgpod_engine::Kind::Mirror,
            storage: "main".into(),
            storage_path: dir.path().into(),
            settings: serde_json::json!({}),
            current: None,
            created: 0,
        };
        let at = r.tree_dir().join("dists/stable");
        std::fs::create_dir_all(at.join("main")).unwrap();
        let text = format!(
            "usr/bin/{} misc/acme\nusr/bin/hello utils/hello\n",
            "a".repeat(MAX_LINE)
        );
        let file = at.join("main/Contents-amd64.gz");
        std::fs::write(&file, crate::index::gzip(text.as_bytes()).unwrap()).unwrap();
        let release = "SHA256:\n 00 1 main/Contents-amd64.gz\n";
        std::fs::write(at.join("Release"), release).unwrap();
        let any = |_: &str| true;
        let later = Instant::now() + std::time::Duration::from_secs(60);
        let mut s = Search::new(&any, None, None, 10, later);
        s.mirror(&r).unwrap();
        let paths: Vec<(&str, &str)> = s
            .hits
            .iter()
            .map(|h| (h.path.as_str(), h.package.as_str()))
            .collect();
        assert_eq!(paths, [("usr/bin/hello", "hello")]);
        assert!(!s.late);
        let mut s = Search::new(&any, None, None, 10, Instant::now());
        assert!(!s.contents_file(&r, "stable", Some("main"), "amd64", &file, ".gz"));
        assert!(s.hits.is_empty() && s.late);
    }

    /// ensure() keeps the files of a package whose bytes are of its
    /// sha256. Of a blob whose bytes are not (another package's, or no
    /// package's) it keeps nothing and marks it damaged, so that the
    /// copy that replaces it is read; one marked it does not read.
    #[test]
    fn contents_ensure_reads_only_blobs_of_their_sha256() {
        if !crate::testutil::have("dpkg-deb") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("store"));
        let deb = |name: &str| {
            let p = crate::testutil::build_deb(dir.path(), name, "1.0.0", "amd64", "gzip", "");
            std::fs::read(p).unwrap()
        };
        let (hello, _) = store.put_bytes(&deb("hello")).unwrap();
        ensure(&store, &hello).unwrap();
        let listed = Some(Ok(vec!["usr/share/hello/marker".to_string()]));
        assert_eq!(files_of(&store, &hello), listed);
        assert!(!store.damaged(&hello));
        for (blob, bytes) in [
            (deb("acme"), deb("hello")),
            (b"one".to_vec(), b"two".to_vec()),
        ] {
            let (sha, _) = store.put_bytes(&blob).unwrap();
            std::fs::remove_file(store.path(&sha)).unwrap();
            std::fs::write(store.path(&sha), &bytes).unwrap();
            ensure(&store, &sha).unwrap();
            assert!(files_of(&store, &sha).is_none());
            assert!(store.damaged(&sha));
        }
        // Marked damaged, though whole: not read.
        let (acme, _) = store.put_bytes(&deb("acme")).unwrap();
        store.mark_damaged(&acme).unwrap();
        ensure(&store, &acme).unwrap();
        assert!(files_of(&store, &acme).is_none());
    }
}
