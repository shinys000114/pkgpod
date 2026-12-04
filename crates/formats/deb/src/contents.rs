// SPDX-License-Identifier: AGPL-3.0-only

//! What files packages hold, and which packages hold a file.
//!
//! A hosted package's files are read from its data.tar as it is
//! uploaded ([`crate::deb::read_deb_listed`]) and kept beside its blob
//! in the store, its side file [`SIDE`] ([`keep`]); not in the tree's
//! entry, which every version and plan carries (a kernel's headers are
//! tens of thousands of paths). A package taken in before has none
//! until a version that publishes its dist again reads it ([`ensure`]).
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

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::Instant;

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::{Engine, RepoInfo, Result};
use serde::Serialize;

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

/// The files of package blob `sha`, a line each, or why there are none
/// (not read, or not readable now); None where none was kept.
pub(crate) fn text_of(store: &Store, sha: &Digest) -> Option<std::result::Result<String, String>> {
    let data = match store.read_side(sha, SIDE) {
        Ok(Some(d)) => d,
        Ok(None) => return None,
        Err(e) => return Some(Err(e.to_string())),
    };
    if !data.starts_with(&[0x1f, 0x8b]) {
        let why = String::from_utf8_lossy(&data);
        let why = why.trim();
        return Some(Err(why
            .strip_prefix("no list: ")
            .unwrap_or(why)
            .to_string()));
    }
    let mut text = String::new();
    Some(
        flate2::read::GzDecoder::new(&data[..])
            .read_to_string(&mut text)
            .map(|_| text)
            .map_err(|e| format!("{}: {e}", store.side_path(sha, SIDE).display())),
    )
}

/// The files of package blob `sha` ([`Listing`]); None where none were
/// kept (a package taken in before pkgpod read them, not published
/// since).
pub fn files_of(store: &Store, sha: &Digest) -> Option<Listing> {
    text_of(store, sha).map(|t| t.map(|t| t.lines().map(String::from).collect()))
}

/// Makes sure package blob `sha` has its files kept: read from the
/// package in the store where none were. Nothing is kept of a blob the
/// store does not have.
pub fn ensure(store: &Store, sha: &Digest) -> Result<()> {
    if store.side_path(sha, SIDE).exists() {
        return Ok(());
    }
    let Ok(f) = std::fs::File::open(store.path(sha)) else {
        return Ok(());
    };
    let listing = match crate::deb::read_deb_listed(BufReader::new(f)) {
        Ok((_, l)) => l,
        Err(e) => Err(e.to_string()),
    };
    keep(store, sha, &listing)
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

/// How many lines of a Contents file are read between looks at the
/// clock.
const LINES_PER_LOOK: u32 = 8192;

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
        if !self.late && Instant::now() >= self.deadline {
            self.late = true;
        }
        self.more || self.late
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
    /// that stops being readable (changed by a sync) is read so far.
    /// False once the search is done.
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
            ".xz" => Box::new(liblzma::read::XzDecoder::new(BufReader::new(f))),
            _ => Box::new(f),
        };
        let mut lines = BufReader::with_capacity(256 << 10, inner);
        let mut line = Vec::new();
        let mut n = 0u32;
        loop {
            line.clear();
            match lines.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
            n += 1;
            if n.is_multiple_of(LINES_PER_LOOK) && self.done() {
                return false;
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
    /// (those of its Release, read as dependency checks read them).
    fn versions(&mut self, r: &RepoInfo, d: &str, first: usize) {
        let mut archs: Vec<String> = self.hits[first..].iter().map(|h| h.arch.clone()).collect();
        archs.sort();
        archs.dedup();
        for arch in archs {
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
    }
}
