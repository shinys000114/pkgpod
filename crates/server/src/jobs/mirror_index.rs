// SPDX-License-Identifier: AGPL-3.0-only

//! What the console lists of a mirror with package indexes (deb, RPM,
//! Arch, Alpine), read from its received tree's indexes once: at the end
//! of each sync, and once in the background for a mirror that has none
//! ([`listing`]); never in a request. Per package name, its files
//! (version, architecture, size, file) with the places that list each (a
//! deb dist, component and architecture; another format's index), and
//! of a deb mirror the names whose relations name it, with the relation
//! (Used by); and a deb tree's dists, each with what its Release says of
//! it (How to install), a dist whose directory is a link to another's
//! (`stable` to `trixie`) an alias of that one, its indexes read once.
//! Kept in the mirror's state directory, under the repository's id (a
//! mirror made again under its name lists nothing of the one before),
//! and in memory as it is written there (each name's files and users
//! encoded, read as asked), the listings read last kept up to
//! [`KEPT_BYTES`].

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use pkgpod_engine::{Kind, RepoInfo};

use crate::App;

/// Its file, in the mirror's state directory.
const FILE: &str = "console-packages";
/// Its first bytes: what it is, and the layout's number.
const MAGIC: &[u8] = b"pkgpod mirror listing 2\n";

/// The relations whose names Used by is told of, strongest first.
pub(crate) const RELATIONS: [&str; 4] = ["Pre-Depends", "Depends", "Recommends", "Suggests"];

/// The formats whose mirrors have a listing.
pub(crate) fn listed(r: &RepoInfo) -> bool {
    r.kind == Kind::Mirror && matches!(r.format.as_str(), "deb" | "rpm" | "arch" | "apk")
}

/// A dist of a deb tree, as How to install says it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Dist {
    pub(crate) name: String,
    /// The dist it is another name of (its directory a link to that
    /// one's); empty for one of its own. An alias has no places.
    pub(crate) alias_of: String,
    /// What its Release says of itself (an InRelease's, without one).
    pub(crate) suite: String,
    pub(crate) version: String,
    pub(crate) origin: String,
    pub(crate) label: String,
    pub(crate) valid_until: bool,
    /// Its Release has an Origin or a Label
    /// ([`pkgpod_deb::format::release_named`]).
    pub(crate) named: bool,
}

/// An index of the tree: a deb dist (never an alias), component and
/// architecture; another format's index by name (in `dist`); whether
/// it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) dist: String,
    pub(crate) comp: String,
    pub(crate) arch: String,
    pub(crate) read: bool,
}

/// A file read: its path in the tree (or what a dist's name stands
/// for), when it was written (ns), its size. A listing whose files are
/// all as they were is current.
type Source = (String, u64, u64);

/// A mirror's listing.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub(crate) repo: i64,
    /// When it was read (unix seconds).
    pub(crate) built: i64,
    sources: Vec<Source>,
    pub(crate) dists: Vec<Dist>,
    pub(crate) places: Vec<Place>,
    /// Its file as read ([`Listing::read`]): its strings and its names'
    /// blocks are read from it as asked.
    raw: Box<[u8]>,
    /// Where its strings start in `raw`: every string, the names first,
    /// sorted (name `i` is string `i`); string `i` ends `ends[i]` bytes
    /// on, and starts where the one before ends.
    strs_at: usize,
    ends: Box<[u32]>,
    /// Where its names' blocks start in `raw`: name `i`'s files and
    /// users are `at[i]..at[i + 1]` bytes on ([`encode`] says how).
    blob_at: usize,
    at: Box<[u32]>,
    /// The dists of its own that have places, newest first
    /// ([`Listing::order`]); each place's dist among `dists`.
    rank: Vec<usize>,
    place_dist: Vec<usize>,
}

/// A file of a name, as a listing has it.
pub(crate) struct PkgFile<'a> {
    pub(crate) version: &'a str,
    pub(crate) arch: &'a str,
    pub(crate) size: u64,
    name: &'a str,
    /// Its file: a directory its deb name goes in, else the whole path.
    file: &'a str,
    whole: bool,
    /// The places that list it: `n` numbers.
    places: &'a [u8],
    n: usize,
}

impl PkgFile<'_> {
    /// Its path in the tree.
    pub(crate) fn filename(&self) -> String {
        if self.whole {
            self.file.to_string()
        } else {
            format!(
                "{}{}",
                self.file,
                base_name(self.name, self.version, self.arch)
            )
        }
    }

    /// The places that list it.
    pub(crate) fn places(&self) -> impl Iterator<Item = u16> + '_ {
        let mut c = Cursor::new(self.places);
        (0..self.n).map(move |_| c.u() as u16)
    }

    /// Whether place `p` lists it.
    pub(crate) fn on(&self, p: u16) -> bool {
        self.places().any(|x| x == p)
    }
}

/// Numbers as [`put_u`] writes them, read where a listing was checked
/// whole as it was read ([`Listing::read`]): one past the end is 0.
struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cursor { b, at: 0 }
    }

    fn u(&mut self) -> u64 {
        self.get().unwrap_or(0)
    }

    fn get(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *self.b.get(self.at)?;
            self.at += 1;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
}

impl Listing {
    fn s(&self, id: u32) -> &str {
        let id = id as usize;
        let (Some(&end), start) = (
            self.ends.get(id),
            id.checked_sub(1).map_or(0, |i| self.ends[i]),
        ) else {
            return "";
        };
        let at = self.strs_at;
        // Checked whole as it was read: always UTF-8.
        std::str::from_utf8(&self.raw[at + start as usize..at + end as usize]).unwrap_or("")
    }

    /// How many names it has.
    pub(crate) fn len(&self) -> usize {
        self.at.len().saturating_sub(1)
    }

    pub(crate) fn name(&self, i: usize) -> &str {
        self.s(i as u32)
    }

    /// The index of name `name`.
    pub(crate) fn find(&self, name: &str) -> Option<usize> {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.name(mid).cmp(name) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// The names that hold `part` (any case), in order.
    pub(crate) fn matching<'a>(&'a self, part: &'a str) -> impl Iterator<Item = usize> + 'a {
        let part = part.trim().to_lowercase();
        (0..self.len()).filter(move |i| {
            let n = self.name(*i);
            part.is_empty() || n.contains(&part) || n.to_lowercase().contains(&part)
        })
    }

    fn block(&self, i: usize) -> Cursor<'_> {
        let (a, b) = (self.at[i] as usize, self.at[i + 1] as usize);
        Cursor::new(&self.raw[self.blob_at + a..self.blob_at + b])
    }

    /// Name `i`'s files, newest version first.
    pub(crate) fn files(&self, i: usize) -> impl Iterator<Item = PkgFile<'_>> + '_ {
        let mut c = self.block(i);
        let n = c.u() as usize;
        let name = self.name(i);
        (0..n).map(move |_| {
            let version = self.s(c.u() as u32);
            let arch = self.s(c.u() as u32);
            let file = c.u();
            let size = c.u();
            let n = c.u() as usize;
            let at = c.at;
            for _ in 0..n {
                c.u();
            }
            PkgFile {
                version,
                arch,
                size,
                name,
                file: self.s((file >> 1) as u32),
                whole: file & 1 == 1,
                places: &c.b[at..c.at],
                n,
            }
        })
    }

    /// The dists of its own name `i` is in, newest first.
    pub(crate) fn dists_of(&self, i: usize) -> Vec<&str> {
        let mut on = vec![false; self.dists.len()];
        for f in self.files(i) {
            for p in f.places() {
                let d = self.place_dist.get(p as usize).copied();
                if let Some(o) = d.and_then(|d| on.get_mut(d)) {
                    *o = true;
                }
            }
        }
        self.rank
            .iter()
            .filter(|d| on[**d])
            .map(|d| self.dists[*d].name.as_str())
            .collect()
    }

    /// The names whose relations name name `i`: their index, the
    /// strongest relation that does ([`RELATIONS`]) and how it does
    /// (`hello (>= 1.0)`, its newest version's).
    pub(crate) fn used_by(&self, i: usize) -> Vec<(usize, &'static str, &str)> {
        let mut c = self.block(i);
        for _ in 0..c.u() {
            for _ in 0..4 {
                c.u();
            }
            for _ in 0..c.u() {
                c.u();
            }
        }
        let mut last = 0usize;
        (0..c.u())
            .map(|_| {
                let d = c.u();
                last += (d >> 2) as usize;
                // 0: by its name alone.
                let clause = match c.u() {
                    0 => self.name(i),
                    id => self.s((id - 1) as u32),
                };
                (last, RELATIONS[(d & 3) as usize], clause)
            })
            .collect()
    }

    /// Dist `d` of the tree: one of its own, or the one it is an alias
    /// of.
    pub(crate) fn own_dist(&self, d: &str) -> Option<&Dist> {
        let x = self.dists.iter().find(|x| x.name == d)?;
        match x.alias_of.as_str() {
            "" => Some(x),
            of => self.dists.iter().find(|y| y.name == of),
        }
    }

    /// The place of `dist` (or the dist it is an alias of), `comp`,
    /// `arch`.
    pub(crate) fn place(&self, dist: &str, comp: &str, arch: &str) -> Option<u16> {
        let dist = &self.own_dist(dist)?.name;
        self.places
            .iter()
            .position(|p| p.dist == *dist && p.comp == comp && p.arch == arch)
            .map(|p| p as u16)
    }

    /// The dists of its own it lists packages of, newest first: by the
    /// Version their Release says (a dist without one, `noble-updates`,
    /// by that of the dist its name begins with, `noble`), those
    /// without after; of one version, the one without `-` first; then
    /// by name.
    pub(crate) fn codenames(&self) -> impl Iterator<Item = &Dist> + '_ {
        self.rank.iter().map(|d| &self.dists[*d])
    }

    /// The other names of dist `d` of its own, by name.
    pub(crate) fn aliases(&self, d: &str) -> Vec<&str> {
        let mut v: Vec<&str> = self
            .dists
            .iter()
            .filter(|x| x.alias_of == d)
            .map(|x| x.name.as_str())
            .collect();
        v.sort_unstable();
        v
    }

    /// Its dists clients may name, those of its own first (newest
    /// first), then their aliases (by name).
    pub(crate) fn dist_names(&self) -> Vec<String> {
        let own: Vec<&str> = self.codenames().map(|d| d.name.as_str()).collect();
        let mut aliases: Vec<&str> = self
            .dists
            .iter()
            .filter(|d| own.contains(&d.alias_of.as_str()))
            .map(|d| d.name.as_str())
            .collect();
        aliases.sort_unstable();
        own.into_iter().chain(aliases).map(String::from).collect()
    }

    /// The dist shown first, as clients name it: the first of
    /// `configured` (the mirror's `dists`) it lists packages of, else
    /// `stable`, else its newest codename (of its own, no `-` in its
    /// name), else its first.
    pub(crate) fn default_dist(&self, configured: &[String]) -> Option<&str> {
        let lists = |d: &str| {
            self.own_dist(d)
                .is_some_and(|o| self.codenames().any(|c| c.name == o.name))
        };
        configured
            .iter()
            .map(String::as_str)
            .chain(["stable"])
            .find(|d| lists(d))
            .and_then(|d| self.dists.iter().find(|x| x.name == d))
            .or_else(|| self.codenames().find(|d| !d.name.contains('-')))
            .or_else(|| self.codenames().next())
            .map(|d| d.name.as_str())
    }

    /// The components and architectures it keeps an index of in `dist`
    /// (or the dist it is an alias of), each sorted.
    pub(crate) fn kept_in(&self, dist: &str) -> (Vec<String>, Vec<String>) {
        let Some(own) = self.own_dist(dist) else {
            return (Vec::new(), Vec::new());
        };
        let (mut comps, mut archs) = (Vec::new(), Vec::new());
        for p in self.places.iter().filter(|p| p.dist == own.name) {
            comps.push(p.comp.clone());
            archs.push(p.arch.clone());
        }
        for v in [&mut comps, &mut archs] {
            v.sort();
            v.dedup();
        }
        (comps, archs)
    }

    /// What it holds in memory, in bytes (near enough: its parts'
    /// lengths).
    pub(crate) fn bytes(&self) -> usize {
        let text = |v: &[&String]| v.iter().map(|s| s.len() + 24).sum::<usize>();
        let sources: usize = self.sources.iter().map(|s| s.0.len() + 40).sum();
        let dists: usize = self
            .dists
            .iter()
            .map(|d| {
                text(&[
                    &d.name,
                    &d.alias_of,
                    &d.suite,
                    &d.version,
                    &d.origin,
                    &d.label,
                ]) + 8
            })
            .sum();
        let places: usize = self
            .places
            .iter()
            .map(|p| text(&[&p.dist, &p.comp, &p.arch]) + 8)
            .sum();
        std::mem::size_of::<Self>()
            + sources
            + dists
            + places
            + self.raw.len()
            + self.ends.len() * 4
            + self.at.len() * 4
            + (self.rank.len() + self.place_dist.len()) * 8
    }

    /// Its dists' order ([`Listing::codenames`]) and its places' dists.
    fn order(&mut self) {
        let own: HashMap<&str, usize> = self
            .dists
            .iter()
            .enumerate()
            .filter(|(_, d)| d.alias_of.is_empty())
            .map(|(i, d)| (d.name.as_str(), i))
            .collect();
        // Another format's places are of no dist.
        let place_dist: Vec<usize> = self
            .places
            .iter()
            .map(|p| own.get(p.dist.as_str()).copied().unwrap_or(usize::MAX))
            .collect();
        let mut rank: Vec<usize> = place_dist
            .iter()
            .copied()
            .filter(|d| *d != usize::MAX)
            .collect();
        rank.sort_unstable();
        rank.dedup();
        let version = |d: &Dist| -> String {
            if !d.version.is_empty() {
                return d.version.clone();
            }
            let base = d.name.split('-').next().unwrap_or("");
            own.get(base)
                .map(|i| self.dists[*i].version.clone())
                .unwrap_or_default()
        };
        let keys: HashMap<usize, String> = rank
            .iter()
            .map(|d| (*d, version(&self.dists[*d])))
            .collect();
        rank.sort_by(|a, b| {
            let (va, vb) = (&keys[a], &keys[b]);
            let (a, b) = (&self.dists[*a], &self.dists[*b]);
            va.is_empty()
                .cmp(&vb.is_empty())
                .then_with(|| pkgpod_deb::version::compare(vb, va))
                .then_with(|| a.name.contains('-').cmp(&b.name.contains('-')))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.place_dist = place_dist;
        self.rank = rank;
    }
}

/// A deb file's name as a pool keeps it.
fn base_name(name: &str, version: &str, arch: &str) -> String {
    format!(
        "{name}_{}_{arch}.deb",
        pkgpod_deb::version::without_epoch(version)
    )
}

/// The package names a deb relation field names (`a (>= 1) | b:any`).
pub(crate) fn relation_names(field: &str) -> impl Iterator<Item = &str> {
    field.split([',', '|']).filter_map(|alt| {
        let n = alt
            .trim()
            .split(|c: char| c.is_whitespace() || c == '(' || c == '[' || c == '<')
            .next()?;
        let n = n.split(':').next()?;
        (!n.is_empty()).then_some(n)
    })
}

// ---- reading the tree ----

/// When a file was written (ns) and its size, as its path in `tree`.
fn stamp(tree: &Path, p: &Path) -> Option<Source> {
    let m = std::fs::metadata(p).ok()?;
    let t = m
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_nanos() as u64;
    let rel = p.strip_prefix(tree).ok()?.to_string_lossy().into_owned();
    Some((rel, t, m.len()))
}

/// A deb tree's dists, its indexes and what they were read from as they
/// are now: (dists, places with each one's file, the files' stamps).
/// Dists that are one (a directory, through a link: `stable` to
/// `trixie`; or Releases that say the same Suite and Codename) are one:
/// the one named as its Codename is the dist of its own (else one not a
/// link, else the first by name), the others its aliases, their indexes
/// not read again.
fn deb_now(tree: &Path) -> (Vec<Dist>, Vec<(Place, PathBuf)>, Vec<Source>) {
    use std::os::unix::fs::MetadataExt;
    let mut sources = Vec::new();
    let names = super::mirror_pkgs::dist_names(tree);
    let dir = |d: &str| tree.join("dists").join(d);
    let mut dists = Vec::new();
    // Each one's directory as it is (links followed), whether it is a
    // link, its Release's Codename.
    let mut seen = Vec::new();
    for d in &names {
        let (head, from) = release_head(&dir(d));
        let field = |k: &str| {
            head.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix(':'))
                .map(|v| v.trim().to_string())
                .unwrap_or_default()
        };
        let at = std::fs::metadata(dir(d)).ok().map(|m| (m.dev(), m.ino()));
        let link = std::fs::symlink_metadata(dir(d)).is_ok_and(|m| m.file_type().is_symlink());
        seen.push((at, link, field("Codename"), from));
        dists.push(Dist {
            name: d.clone(),
            alias_of: String::new(),
            suite: field("Suite"),
            version: field("Version"),
            origin: field("Origin"),
            label: field("Label"),
            valid_until: !field("Valid-Until").is_empty(),
            named: pkgpod_deb::format::release_named(head.as_bytes()),
        });
    }
    let said: Vec<(String, String)> = dists
        .iter()
        .zip(&seen)
        .map(|(d, x)| (d.suite.clone(), x.2.clone()))
        .collect();
    let same = |i: usize, j: usize| {
        (seen[i].0.is_some() && seen[i].0 == seen[j].0)
            || (said[i] != (String::new(), String::new()) && said[i] == said[j])
    };
    for i in 0..names.len() {
        let group: Vec<usize> = (0..names.len()).filter(|j| same(i, *j)).collect();
        let own = group
            .iter()
            .find(|j| names[**j] == seen[**j].2)
            .or_else(|| group.iter().find(|j| !seen[**j].1))
            .or(group.first())
            .copied()
            .unwrap_or(i);
        if own != i {
            dists[i].alias_of = names[own].clone();
            // What it stands for, so that a link moved is a change.
            sources.push((format!("dists/{} -> {}", names[i], names[own]), 0, 0));
        }
        sources.extend(seen[i].3.as_deref().and_then(|f| stamp(tree, f)));
    }
    let own: Vec<String> = dists
        .iter()
        .filter(|d| d.alias_of.is_empty())
        .map(|d| d.name.clone())
        .collect();
    let mut places = Vec::new();
    for (d, c, a) in super::mirror_pkgs::kept_indexes(tree, &own) {
        let at = dir(&d).join(&c).join(format!("binary-{a}"));
        let Some(file) = ["Packages.xz", "Packages.gz", "Packages"]
            .iter()
            .map(|f| at.join(f))
            .find(|p| p.is_file())
        else {
            continue;
        };
        sources.extend(stamp(tree, &file));
        let place = Place {
            dist: d,
            comp: c,
            arch: a,
            read: true,
        };
        places.push((place, file));
    }
    sources.sort();
    (dists, places, sources)
}

/// An RPM, Arch or Alpine mirror's indexes and their stamps.
fn others_now(r: &RepoInfo) -> (Vec<(Place, PathBuf)>, Vec<Source>) {
    let tree = r.tree_dir();
    let mut sources = Vec::new();
    let mut places = Vec::new();
    for (name, file) in super::mirror_pkgs::index_places(r) {
        sources.extend(stamp(&tree, &file));
        let place = Place {
            dist: name,
            comp: String::new(),
            arch: String::new(),
            read: true,
        };
        places.push((place, file));
    }
    sources.sort();
    (places, sources)
}

/// The stamps of what mirror `r`'s listing would be read from now.
fn sources_now(r: &RepoInfo) -> Vec<Source> {
    match r.format.as_str() {
        "deb" => deb_now(&r.tree_dir()).2,
        _ => others_now(r).1,
    }
}

/// The first lines of a dist's Release (its InRelease's, without one),
/// and the file they are of.
fn release_head(dist: &Path) -> (String, Option<PathBuf>) {
    use std::io::Read;
    for name in ["Release", "InRelease"] {
        let p = dist.join(name);
        let mut head = Vec::new();
        let read = std::fs::File::open(&p).and_then(|f| f.take(16 << 10).read_to_end(&mut head));
        if read.is_ok() {
            return (String::from_utf8_lossy(&head).into_owned(), Some(p));
        }
    }
    (String::new(), None)
}

/// How a relation names a name by that name alone (`libc6`), in
/// [`Builder::edges`].
const BARE: u32 = u32::MAX;

/// A file as read: (name, version, arch, file, size), strings by id,
/// the file's with [`Builder::file`]'s mark.
type Key = (u32, u32, u32, u64, u64);

/// What a listing is made of, as it is read.
#[derive(Default)]
struct Builder {
    strs: String,
    spans: Vec<(u32, u32)>,
    ids: HashMap<Box<str>, u32>,
    /// A file's places.
    recs: HashMap<Key, Vec<u16>>,
    /// (name named, name naming): the strongest relation, how it names
    /// it, and the version of the naming one that said so.
    edges: HashMap<(u32, u32), (u8, u32, u32)>,
}

impl Builder {
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(id) = self.ids.get(s) {
            return *id;
        }
        let id = self.spans.len() as u32;
        self.spans.push((self.strs.len() as u32, s.len() as u32));
        self.strs.push_str(s);
        self.ids.insert(s.into(), id);
        id
    }

    fn s(&self, id: u32) -> &str {
        let (at, len) = self.spans[id as usize];
        &self.strs[at as usize..(at + len) as usize]
    }

    /// A file's path: a deb pool's directory, where its name is as a
    /// pool names it (low bit clear), else the whole path (set).
    fn file(&mut self, name: &str, version: &str, arch: &str, path: &str, deb: bool) -> u64 {
        match path.rsplit_once('/') {
            Some((dir, base)) if deb && base == base_name(name, version, arch) => {
                u64::from(self.intern(&format!("{dir}/"))) << 1
            }
            _ => (u64::from(self.intern(path)) << 1) | 1,
        }
    }

    /// The paragraphs of a `Packages` index, of place `place`.
    fn read(&mut self, text: &str, place: u16) {
        let mut p = Para::default();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                self.add(&p, place);
                p = Para::default();
                continue;
            }
            if line.starts_with([' ', '\t']) {
                // A folded relation goes on.
                if p.folded
                    && let Some((_, text)) = p.rels.last_mut()
                {
                    text.push(' ');
                    text.push_str(line.trim());
                }
                continue;
            }
            p.folded = false;
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let v = v.trim();
            match k {
                "Package" => p.name = v.to_string(),
                "Version" => p.version = v.to_string(),
                "Architecture" => p.arch = v.to_string(),
                "Size" => p.size = v.parse().unwrap_or(0),
                "Filename" => p.filename = v.to_string(),
                _ => {
                    if let Some(f) = RELATIONS.iter().position(|r| *r == k) {
                        p.rels.push((f as u8, v.to_string()));
                        p.folded = true;
                    }
                }
            }
        }
        self.add(&p, place);
    }

    fn add(&mut self, p: &Para, place: u16) {
        if p.name.is_empty() {
            return;
        }
        let name = self.intern(&p.name);
        let version = self.intern(&p.version);
        let arch = self.intern(&p.arch);
        let file = self.file(&p.name, &p.version, &p.arch, &p.filename, true);
        let on = self
            .recs
            .entry((name, version, arch, file, p.size))
            .or_default();
        if !on.contains(&place) {
            on.push(place);
        }
        for (f, text) in &p.rels {
            for clause in text.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                let mut clause_id = None;
                for n in relation_names(clause) {
                    if n == p.name {
                        continue;
                    }
                    let target = self.intern(n);
                    // By its name alone ([`BARE`]): no string of its own.
                    let c = match clause == n {
                        true => BARE,
                        false => *clause_id.get_or_insert_with(|| self.intern(clause)),
                    };
                    match self.edges.get(&(target, name)).copied() {
                        None => {
                            self.edges.insert((target, name), (*f, c, version));
                        }
                        Some((was, _, by)) => {
                            let newer = by != version
                                && pkgpod_deb::version::compare(&p.version, self.s(by)).is_gt();
                            if *f < was || (*f == was && newer) {
                                self.edges.insert((target, name), (*f, c, version));
                            }
                        }
                    }
                }
            }
        }
    }

    /// A package of another format's index, of place `place`.
    fn add_pkg(&mut self, p: &super::mirror_pkgs::Pkg, place: u16) {
        let name = self.intern(&p.name);
        let version = self.intern(&p.version);
        let arch = self.intern(&p.arch);
        let file = self.file(&p.name, &p.version, &p.arch, &p.filename, false);
        let on = self
            .recs
            .entry((name, version, arch, file, p.size))
            .or_default();
        if !on.contains(&place) {
            on.push(place);
        }
    }

    /// The listing of what was read, as `head` says of it: its strings,
    /// the names first; each name's files and users, as [`encode`]
    /// writes them.
    fn finish(self, deb: bool, head: Listing) -> Option<Listing> {
        let mut names: Vec<u32> = self.recs.keys().map(|k| k.0).collect();
        names.sort_unstable();
        names.dedup();
        names.sort_by(|a, b| self.s(*a).cmp(self.s(*b)));
        let index_of: HashMap<u32, u32> = names
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, i as u32))
            .collect();
        // The strings kept, by their new ids: the names, then the rest
        // as first written.
        let mut ids: HashMap<u32, u32> = index_of.clone();
        let mut order: Vec<u32> = names.clone();
        let mut keep = |id: u32| -> u64 {
            u64::from(*ids.entry(id).or_insert_with(|| {
                order.push(id);
                (order.len() - 1) as u32
            }))
        };
        let mut recs: Vec<(&Key, &Vec<u16>)> = self.recs.iter().collect();
        let version_cmp = |a: &str, b: &str| {
            if deb {
                pkgpod_deb::version::compare(a, b)
            } else {
                a.cmp(b)
            }
        };
        recs.sort_by(|(a, _), (b, _)| {
            index_of[&a.0]
                .cmp(&index_of[&b.0])
                .then_with(|| version_cmp(self.s(b.1), self.s(a.1)))
                .then_with(|| self.s(a.2).cmp(self.s(b.2)))
                .then_with(|| a.3.cmp(&b.3))
        });
        let mut edges: Vec<(u32, u32, u8, u32)> = self
            .edges
            .iter()
            .filter_map(|((t, d), (f, c, _))| Some((*index_of.get(t)?, index_of[d], *f, *c)))
            .collect();
        edges.sort_unstable();
        let mut blob = Vec::new();
        let mut at = vec![0u32];
        let (mut r, mut e) = (0usize, 0usize);
        for i in 0..names.len() as u32 {
            let from = r;
            while r < recs.len() && index_of[&recs[r].0.0] == i {
                r += 1;
            }
            put_u(&mut blob, (r - from) as u64);
            for ((_, version, arch, file, size), on) in &recs[from..r] {
                put_u(&mut blob, keep(*version));
                put_u(&mut blob, keep(*arch));
                put_u(&mut blob, (keep((*file >> 1) as u32) << 1) | (*file & 1));
                put_u(&mut blob, *size);
                let mut on = (*on).clone();
                on.sort_unstable();
                put_u(&mut blob, on.len() as u64);
                for p in on {
                    put_u(&mut blob, u64::from(p));
                }
            }
            let from = e;
            while e < edges.len() && edges[e].0 == i {
                e += 1;
            }
            put_u(&mut blob, (e - from) as u64);
            let mut last = 0u32;
            for (_, user, f, clause) in &edges[from..e] {
                // By the name naming it, in order: the step from the last.
                put_u(&mut blob, (u64::from(user - last) << 2) | u64::from(*f));
                put_u(
                    &mut blob,
                    match *clause {
                        BARE => 0,
                        c => keep(c) + 1,
                    },
                );
                last = *user;
            }
            at.push(blob.len() as u32);
        }
        let mut strs = String::new();
        let mut ends = Vec::with_capacity(order.len());
        for id in &order {
            strs.push_str(self.s(*id));
            ends.push(u32::try_from(strs.len()).ok()?);
        }
        u32::try_from(blob.len()).ok()?;
        Listing::read(encode(&head, &strs, &ends, &at, &blob).into())
    }
}

#[derive(Default)]
struct Para {
    name: String,
    version: String,
    arch: String,
    size: u64,
    filename: String,
    /// Its relation fields, folded lines joined.
    rels: Vec<(u8, String)>,
    /// The last field read is a relation: a folded line goes on it.
    folded: bool,
}

/// Reads an index file whole: decompressed by its name's extension.
fn read_text(file: &Path) -> Result<String, String> {
    let ext = match file.extension().and_then(|e| e.to_str()) {
        Some("xz") => "xz",
        Some("gz") => "gz",
        _ => "",
    };
    std::fs::read(file)
        .map_err(|e| e.to_string())
        .and_then(|d| pkgpod_mirror::release::decompress(ext, &d).map_err(|e| e.to_string()))
}

/// The listing of mirror `r`'s received tree, read now; None once
/// `cancel` is set. An index that does not read is a place not read
/// (its error, which names server paths, logged).
pub(crate) fn build(r: &RepoInfo, cancel: &AtomicBool) -> Option<Listing> {
    let tree = r.tree_dir();
    let deb = r.format == "deb";
    let (dists, found, sources) = if deb {
        deb_now(&tree)
    } else {
        let (places, sources) = others_now(r);
        (Vec::new(), places, sources)
    };
    let mut b = Builder::default();
    let mut places = Vec::new();
    for (i, (mut place, file)) in found.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let read = if deb {
            read_text(&file).map(|text| b.read(&text, i as u16))
        } else {
            super::mirror_pkgs::read_index(&r.format, &tree, &file).map(|pkgs| {
                for p in &pkgs {
                    b.add_pkg(p, i as u16);
                }
            })
        };
        if let Err(e) = read {
            tracing::warn!("{}: {e}", file.display());
            place.read = false;
        }
        places.push(place);
    }
    let head = Listing {
        repo: r.id,
        built: pkgpod_base::now(),
        sources,
        dists,
        places,
        ..Listing::default()
    };
    b.finish(deb, head)
}

// ---- written and read ----

fn put_u(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_s(out: &mut Vec<u8>, s: &str) {
    put_u(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// What [`Listing::write`] wrote, read and checked.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn u(&mut self) -> Option<u64> {
        let mut c = Cursor {
            b: self.b,
            at: self.at,
        };
        let v = c.get()?;
        self.at = c.at;
        Some(v)
    }

    /// A count of things at least a byte each: no more than are left.
    fn n(&mut self) -> Option<usize> {
        let n = self.u()? as usize;
        (n <= self.b.len() - self.at).then_some(n)
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(b)
    }

    fn s(&mut self) -> Option<&'a str> {
        let n = self.n()?;
        std::str::from_utf8(self.bytes(n)?).ok()
    }
}

/// A listing's bytes, of `head`'s header (repository id, when read;
/// sources, dists, places) and its parts: the magic; the header; the
/// strings (their count, the bytes of all, each one's length, then
/// all); the names' count, the bytes of all their blocks, each one's
/// length, then all. A name's block: its files' count, each file's
/// version, arch, file (string id << 1, 1 for a whole path), size,
/// places' count and places; its users' count, each user's step from
/// the one before (<< 2, its relation) and how it names it (0: by its
/// name alone, else a string id + 1). Numbers are LEB128.
fn encode(head: &Listing, strs: &str, ends: &[u32], at: &[u32], blob: &[u8]) -> Vec<u8> {
    let mut o = MAGIC.to_vec();
    put_u(&mut o, head.repo as u64);
    put_u(&mut o, head.built as u64);
    put_u(&mut o, head.sources.len() as u64);
    for (p, t, n) in &head.sources {
        put_s(&mut o, p);
        put_u(&mut o, *t);
        put_u(&mut o, *n);
    }
    put_u(&mut o, head.dists.len() as u64);
    for d in &head.dists {
        for s in [
            &d.name,
            &d.alias_of,
            &d.suite,
            &d.version,
            &d.origin,
            &d.label,
        ] {
            put_s(&mut o, s);
        }
        put_u(&mut o, u64::from(d.valid_until) | (u64::from(d.named) << 1));
    }
    put_u(&mut o, head.places.len() as u64);
    for p in &head.places {
        put_s(&mut o, &p.dist);
        put_s(&mut o, &p.comp);
        put_s(&mut o, &p.arch);
        put_u(&mut o, u64::from(p.read));
    }
    put_u(&mut o, ends.len() as u64);
    put_u(&mut o, strs.len() as u64);
    let mut start = 0;
    for end in ends {
        put_u(&mut o, u64::from(end - start));
        start = *end;
    }
    o.extend_from_slice(strs.as_bytes());
    put_u(&mut o, at.len().saturating_sub(1) as u64);
    put_u(&mut o, blob.len() as u64);
    for w in at.windows(2) {
        put_u(&mut o, u64::from(w[1] - w[0]));
    }
    o.extend_from_slice(blob);
    o
}

impl Listing {
    /// Its bytes, as [`encode`] wrote them.
    fn write(&self) -> &[u8] {
        &self.raw
    }

    /// A listing as [`encode`] wrote it, every part checked; None for
    /// anything else. Kept as it is: its strings and blocks are read
    /// from it.
    fn read(b: Box<[u8]>) -> Option<Listing> {
        let mut r = Reader {
            b: b.strip_prefix(MAGIC)?,
            at: 0,
        };
        let mut x = Listing {
            repo: r.u()? as i64,
            built: r.u()? as i64,
            ..Listing::default()
        };
        for _ in 0..r.n()? {
            x.sources.push((r.s()?.to_string(), r.u()?, r.u()?));
        }
        for _ in 0..r.n()? {
            let mut s = [""; 6];
            for v in &mut s {
                *v = r.s()?;
            }
            let flags = r.u()?;
            let [name, alias_of, suite, version, origin, label] = s.map(String::from);
            x.dists.push(Dist {
                name,
                alias_of,
                suite,
                version,
                origin,
                label,
                valid_until: flags & 1 != 0,
                named: flags & 2 != 0,
            });
        }
        for _ in 0..r.n()? {
            x.places.push(Place {
                dist: r.s()?.to_string(),
                comp: r.s()?.to_string(),
                arch: r.s()?.to_string(),
                read: r.u()? != 0,
            });
        }
        let (count, total) = (r.n()?, r.n()?);
        let mut ends = Vec::with_capacity(count);
        let mut end = 0u64;
        for _ in 0..count {
            end += r.u()?;
            ends.push(u32::try_from(end).ok()?);
        }
        (end == total as u64).then_some(())?;
        let strs_at = MAGIC.len() + r.at;
        let strs = std::str::from_utf8(r.bytes(total)?).ok()?;
        ends.iter()
            .all(|e| strs.is_char_boundary(*e as usize))
            .then_some(())?;
        let (names, size) = (r.n()?, r.n()?);
        (names <= count).then_some(())?;
        let mut at = Vec::with_capacity(names + 1);
        let mut end = 0u64;
        at.push(0);
        for _ in 0..names {
            end += r.u()?;
            at.push(u32::try_from(end).ok()?);
        }
        (end == size as u64).then_some(())?;
        let blob_at = MAGIC.len() + r.at;
        r.bytes(size)?;
        (r.at == r.b.len()).then_some(())?;
        x.strs_at = strs_at;
        x.ends = ends.into_boxed_slice();
        x.blob_at = blob_at;
        x.at = at.into_boxed_slice();
        x.raw = b;
        // Every block whole, every number in its bounds; the names
        // sorted, as they are found by.
        let id = |v: u64| v < count as u64;
        for i in 0..names {
            let mut c = x.block(i);
            for _ in 0..c.get()? {
                let (version, arch, file, _size) = (c.get()?, c.get()?, c.get()?, c.get()?);
                (id(version) && id(arch) && id(file >> 1)).then_some(())?;
                for _ in 0..c.get()? {
                    (c.get()? < x.places.len() as u64).then_some(())?;
                }
            }
            let mut last = 0u64;
            for _ in 0..c.get()? {
                last += c.get()? >> 2;
                let how = c.get()?;
                (last < names as u64 && (how == 0 || id(how - 1))).then_some(())?;
            }
            (c.at == c.b.len()).then_some(())?;
            (i == 0 || x.name(i - 1) < x.name(i)).then_some(())?;
        }
        x.order();
        Some(x)
    }
}

/// Where mirror `r`'s listing is kept.
fn path_of(r: &RepoInfo) -> PathBuf {
    r.storage_path.join("state").join(&r.name).join(FILE)
}

/// Writes `x` where `r`'s listing is kept, whole or not at all.
fn put(r: &RepoInfo, x: &Listing) -> std::io::Result<usize> {
    let path = path_of(r);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let bytes = x.write();
    let tmp = path.with_extension(format!("tmp-{}", pkgpod_base::random_hex(4)));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(bytes.len())
}

// ---- kept in memory, made when needed ----

/// The bytes of the listings kept in memory at most ([`Listing::bytes`],
/// about their files' sizes): the last read are kept while their files
/// are unchanged, those read least lately going past it (the one read
/// last stays, whatever its size). Search and a package page read every
/// listed mirror's at once: a few large distributions' (a debian-sized
/// one is some 20 to 60 MB) fit, so that they are not read again for
/// each search.
const KEPT_BYTES: usize = 192 << 20;

type Stamp = (PathBuf, SystemTime, u64);

/// Listings read, the one read least lately first: (repository id,
/// their file as read, them).
type Kept = Mutex<Vec<(i64, Stamp, Arc<Listing>)>>;

fn kept() -> &'static Kept {
    static C: OnceLock<Kept> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Vec::new()))
}

/// Keeps `x`, mirror `id`'s as read from its file as `st` was, the last
/// read, in `c`, the others within `most` bytes.
fn keep(c: &Kept, id: i64, st: Stamp, x: Arc<Listing>, most: usize) {
    let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|(i, _, _)| *i != id);
    g.push((id, st, x));
    let mut total: usize = g.iter().map(|k| k.2.bytes()).sum();
    while g.len() > 1 && total > most {
        total -= g.remove(0).2.bytes();
    }
}

/// Mirror `id`'s listing kept in `c`, read from its file as `st` is
/// (then the last read).
fn kept_read(c: &Kept, id: i64, st: &Stamp) -> Option<Arc<Listing>> {
    let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
    let i = g.iter().position(|(k, s, _)| *k == id && s == st)?;
    let hit = g.remove(i);
    let x = hit.2.clone();
    g.push(hit);
    Some(x)
}

/// Mirror `r`'s listing as last written, if it has one of its own.
/// Blocking: it reads a file.
fn load(r: &RepoInfo) -> Option<Arc<Listing>> {
    let path = path_of(r);
    let m = std::fs::metadata(&path).ok()?;
    let st = (
        path.clone(),
        m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        m.len(),
    );
    if let Some(x) = kept_read(kept(), r.id, &st) {
        return Some(x);
    }
    let file = std::fs::read(&path).ok()?.into_boxed_slice();
    let x = Listing::read(file).filter(|x| x.repo == r.id)?;
    let x = Arc::new(x);
    keep(kept(), r.id, st, x.clone(), KEPT_BYTES);
    Some(x)
}

/// One listing is read at a time, server-wide: each holds a large
/// index's text while it reads it.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The mirrors whose listing is being made in the background.
fn making() -> &'static Mutex<HashSet<i64>> {
    static M: OnceLock<Mutex<HashSet<i64>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Mirror `r`'s listing; None while it has none: then it is made once,
/// in the background (not while a job runs on it: a sync makes it as
/// it ends; nor while its storage is offline). A listing of nothing
/// (a mirror not synced yet) is made again a minute on, as a tree may
/// be put in place by hand. Blocking: it reads a file.
pub(crate) fn listing(app: &App, r: &RepoInfo) -> Option<Arc<Listing>> {
    if !listed(r) {
        return None;
    }
    let got = load(r);
    let again = match &got {
        None => true,
        Some(x) => x.places.is_empty() && pkgpod_base::now() - x.built > 60,
    };
    if again && app.jobs.running(&r.name).is_none() && app.engine.offline(&r.storage).is_none() {
        prepare(app, r);
    }
    got
}

/// Makes mirror `r`'s listing in the background, unless it is being
/// made; kept only while `r` is there (its delete removes its state
/// directory, which a listing written after would make again).
fn prepare(app: &App, r: &RepoInfo) {
    if !making()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(r.id)
    {
        return;
    }
    let (r2, engine) = (r.clone(), app.engine.clone());
    let made = std::thread::Builder::new()
        .name("mirror-listing".into())
        .spawn(move || {
            {
                let _one = one_at_a_time();
                let never = AtomicBool::new(false);
                let there = || engine.repo(&r2.name).is_ok_and(|x| x.id == r2.id);
                if let Some(x) = build(&r2, &never)
                    && there()
                    && let Err(e) = put(&r2, &x)
                {
                    tracing::warn!("{}: its package listing: {e}", r2.name);
                }
            }
            making()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&r2.id);
        });
    if made.is_err() {
        making()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&r.id);
    }
}

/// At a sync's end, whatever came of it: mirror `r`'s listing read
/// again where the indexes it was read from changed (or it has none).
/// Not once `cancel` is set; never the sync's failure.
pub(crate) fn refresh(r: &RepoInfo, cancel: &AtomicBool, log: &(dyn Fn(&str) + Sync)) {
    if !listed(r) || cancel.load(Ordering::Relaxed) {
        return;
    }
    let _one = one_at_a_time();
    if let Some(x) = load(r)
        && x.sources == sources_now(r)
    {
        return;
    }
    let t = std::time::Instant::now();
    let Some(x) = build(r, cancel) else {
        return;
    };
    match put(r, &x) {
        Ok(bytes) => {
            let unread = x.places.iter().filter(|p| !p.read).count();
            log(&format!(
                "package listing for the console: {} names in {} indexes ({}), read in {:.1}s{}",
                x.len(),
                x.places.len(),
                crate::serving::human(bytes as u64),
                t.elapsed().as_secs_f64(),
                if unread > 0 {
                    format!("; {unread} did not read (the server's log says why)")
                } else {
                    String::new()
                }
            ));
        }
        Err(e) => {
            tracing::warn!("{}: its package listing: {e}", r.name);
            log("package listing for the console not written (the server's log says why)");
        }
    }
}

/// A deb mirror `name` of `visibility` whose tree's one index (stable
/// main amd64) is `packages`, listed as its sync would end.
#[cfg(test)]
pub(crate) fn test_mirror(app: &App, name: &str, visibility: &str, packages: &str) -> RepoInfo {
    let n = pkgpod_engine::NewRepo {
        name: name.into(),
        format: "deb".into(),
        kind: Kind::Mirror,
        storage: None,
        settings: serde_json::json!({
            "source": "http://127.0.0.1:9/",
            "dists": ["stable"],
            "visibility": visibility,
        }),
    };
    let r = app.engine.create_repo(n, "test").unwrap();
    let dir = r.tree_dir().join("dists/stable");
    std::fs::create_dir_all(dir.join("main/binary-amd64")).unwrap();
    let rel = "Origin: Acme\nSuite: stable\nComponents: main\nArchitectures: amd64\n";
    std::fs::write(dir.join("Release"), rel).unwrap();
    std::fs::write(dir.join("main/binary-amd64/Packages"), packages).unwrap();
    refresh(&r, &AtomicBool::new(false), &|_| {});
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(tree: &Path, rel: &str, text: &str) {
        let p = tree.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn para(name: &str, version: &str, arch: &str, extra: &str) -> String {
        let v = pkgpod_deb::version::without_epoch(version);
        format!(
            "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nSize: 4\n{extra}Filename: pool/main/{}/{name}/{name}_{v}_{arch}.deb\nDescription: a\n more\n\n",
            &name[..1]
        )
    }

    /// A mirror of `format` in `storage`, its settings `settings`.
    fn mirror(storage: &Path, format: &str, settings: serde_json::Value) -> RepoInfo {
        RepoInfo {
            id: 7,
            name: "dm".into(),
            format: format.into(),
            kind: Kind::Mirror,
            storage: "main".into(),
            storage_path: storage.to_path_buf(),
            settings,
            current: None,
            created: 0,
        }
    }

    /// A tree of two dists and two architectures: an `all` package and a
    /// version shared between dists are one file, listed at each place.
    fn tree(d: &Path) {
        let rel = "Origin: Acme\nSuite: stable\nVersion: 13.2\nValid-Until: Sat, 01 Jan 2099 00:00:00 UTC\nComponents: main\nArchitectures: amd64 arm64\n";
        write(d, "dists/stable/Release", rel);
        write(
            d,
            "dists/next/Release",
            "Suite: next\nComponents: main\nArchitectures: amd64\n",
        );
        let data = para("hello-data", "1.0.0", "all", "");
        let hello = |a: &str| {
            para(
                "hello",
                "1.0.0",
                a,
                "Depends: libc6 (>= 2.34), hello-data (= 1.0.0)\nSuggests: acme\n",
            )
        };
        let libc = |a: &str| para("libc6", "2.36-9", a, "Pre-Depends: libc-bin\n");
        let tool = |a: &str| {
            para(
                "tool",
                "1:2.0",
                a,
                "Recommends: hello |\n hello-data,\n libc6\n",
            )
        };
        for a in ["amd64", "arm64"] {
            let text = format!("{}{}{}{}", hello(a), data, libc(a), tool(a));
            write(d, &format!("dists/stable/main/binary-{a}/Packages"), &text);
        }
        let next = format!(
            "{}{}{}",
            para("hello", "2.0.0", "amd64", "Depends: libc6\n"),
            data,
            libc("amd64")
        );
        write(d, "dists/next/main/binary-amd64/Packages", &next);
    }

    /// A listing has each name's files with the places listing them,
    /// who names it and how (its newest version's words), and what How
    /// to install needs of each dist; as written, it reads back the
    /// same.
    #[test]
    fn a_listing_has_names_files_places_and_users() {
        let d = tempfile::tempdir().unwrap();
        let r = mirror(d.path(), "deb", serde_json::json!({}));
        tree(&r.tree_dir());
        let never = AtomicBool::new(false);
        let x = build(&r, &never).unwrap();
        let back = Listing::read(x.write().into()).unwrap();
        for x in [&x, &back] {
            assert_eq!(x.repo, 7);
            let places: Vec<String> = x
                .places
                .iter()
                .map(|p| format!("{} {} {}", p.dist, p.comp, p.arch))
                .collect();
            assert_eq!(
                places,
                ["next main amd64", "stable main amd64", "stable main arm64"]
            );
            let names: Vec<&str> = (0..x.len()).map(|i| x.name(i)).collect();
            assert_eq!(names, ["hello", "hello-data", "libc6", "tool"]);
            let hello = x.find("hello").unwrap();
            let files: Vec<(String, String, String, Vec<u16>)> = x
                .files(hello)
                .map(|f| {
                    let (v, a, n) = (f.version.to_string(), f.arch.to_string(), f.filename());
                    (v, a, n, f.places().collect())
                })
                .collect();
            assert_eq!(
                files,
                [
                    (
                        "2.0.0".into(),
                        "amd64".into(),
                        "pool/main/h/hello/hello_2.0.0_amd64.deb".into(),
                        vec![0]
                    ),
                    (
                        "1.0.0".into(),
                        "amd64".into(),
                        "pool/main/h/hello/hello_1.0.0_amd64.deb".into(),
                        vec![1]
                    ),
                    (
                        "1.0.0".into(),
                        "arm64".into(),
                        "pool/main/h/hello/hello_1.0.0_arm64.deb".into(),
                        vec![2]
                    ),
                ]
            );
            let data = x.find("hello-data").unwrap();
            let one: Vec<Vec<u16>> = x.files(data).map(|f| f.places().collect()).collect();
            assert_eq!(one, [vec![0, 1, 2]]);
            assert!(x.files(data).next().unwrap().on(2));
            // Newest first: stable says a Version, next none.
            assert_eq!(x.dists_of(data), ["stable", "next"]);
            let tool = x.find("tool").unwrap();
            assert_eq!(
                x.files(tool).next().unwrap().filename(),
                "pool/main/t/tool/tool_2.0_amd64.deb"
            );
            // Who names each, by the strongest relation, as its newest
            // version does; a folded one read whole; a name it has not
            // (acme, libc-bin) is none.
            let users = |n: &str| -> Vec<(String, &str, String)> {
                x.used_by(x.find(n).unwrap())
                    .into_iter()
                    .map(|(i, rel, how)| (x.name(i).to_string(), rel, how.to_string()))
                    .collect()
            };
            let u = |n: &str, rel: &'static str, how: &str| (n.to_string(), rel, how.to_string());
            assert_eq!(
                users("libc6"),
                [
                    u("hello", "Depends", "libc6"),
                    u("tool", "Recommends", "libc6")
                ]
            );
            assert_eq!(
                users("hello-data"),
                [
                    u("hello", "Depends", "hello-data (= 1.0.0)"),
                    u("tool", "Recommends", "hello | hello-data")
                ]
            );
            assert_eq!(
                users("hello"),
                [u("tool", "Recommends", "hello | hello-data")]
            );
            assert!(users("tool").is_empty());
            assert_eq!(x.find("acme"), None);
            let stable = x.own_dist("stable").unwrap();
            assert_eq!(
                (
                    stable.suite.as_str(),
                    stable.origin.as_str(),
                    stable.label.as_str()
                ),
                ("stable", "Acme", "")
            );
            assert!(stable.valid_until && stable.named);
            assert_eq!(
                x.kept_in("stable"),
                (
                    vec!["main".to_string()],
                    vec!["amd64".into(), "arm64".into()]
                )
            );
            let next = x.own_dist("next").unwrap();
            assert!(!next.named && !next.valid_until);
            let m: Vec<&str> = x.matching("HELLO").map(|i| x.name(i)).collect();
            assert_eq!(m, ["hello", "hello-data"]);
            assert!(x.bytes() > x.raw.len());
        }
    }

    /// A dist whose directory is a link to another's is that one's
    /// alias: its indexes are not read again, a place of it is the
    /// other's, it is named after the dists of their own; a link moved
    /// is a change.
    #[test]
    fn a_listing_folds_a_dist_s_aliases() {
        let d = tempfile::tempdir().unwrap();
        let r = mirror(d.path(), "deb", serde_json::json!({}));
        let t = r.tree_dir();
        tree(&t);
        std::os::unix::fs::symlink("next", t.join("dists/testing")).unwrap();
        let x = build(&r, &AtomicBool::new(false)).unwrap();
        let testing = x.dists.iter().find(|d| d.name == "testing").unwrap();
        assert_eq!(testing.alias_of, "next");
        assert_eq!(x.places.len(), 3);
        assert_eq!(x.place("testing", "main", "amd64"), Some(0));
        assert_eq!(x.own_dist("testing").unwrap().name, "next");
        assert_eq!(x.aliases("next"), ["testing"]);
        assert_eq!(x.dist_names(), ["stable", "next", "testing"]);
        assert_eq!(x.kept_in("testing").1, ["amd64"]);
        // The mirror's first dist, else stable, as named.
        assert_eq!(x.default_dist(&[]), Some("stable"));
        assert_eq!(x.default_dist(&["testing".into()]), Some("testing"));
        assert_eq!(x.default_dist(&["gone".into()]), Some("stable"));
        let was = sources_now(&r);
        std::fs::remove_file(t.join("dists/testing")).unwrap();
        std::os::unix::fs::symlink("stable", t.join("dists/testing")).unwrap();
        assert_ne!(sources_now(&r), was);
    }

    /// Dists of their own newest first: by their Release's Version, a
    /// pocket's by its release's; one without a `-` first; those with
    /// none after. Without `stable`, the newest codename is shown first.
    #[test]
    fn a_listing_orders_dists_newest_first() {
        let dist = |name: &str, version: &str| Dist {
            name: name.into(),
            version: version.into(),
            ..Dist::default()
        };
        let place = |dist: &str| Place {
            dist: dist.into(),
            comp: "main".into(),
            arch: "amd64".into(),
            read: true,
        };
        let mut x = Listing::default();
        for (n, v) in [
            ("bookworm", "12.12"),
            ("bookworm-updates", ""),
            ("bullseye", "11.11"),
            ("forky", ""),
            ("sid", ""),
            ("trixie", "13.2"),
            ("trixie-security", ""),
        ] {
            x.dists.push(dist(n, v));
            x.places.push(place(n));
        }
        x.dists.push(Dist {
            alias_of: "trixie".into(),
            ..dist("Debian13.2", "13.2")
        });
        x.order();
        let names: Vec<&str> = x.codenames().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "trixie",
                "trixie-security",
                "bookworm",
                "bookworm-updates",
                "bullseye",
                "forky",
                "sid"
            ]
        );
        assert_eq!(x.default_dist(&[]), Some("trixie"));
        let mut u = Listing::default();
        for (n, v) in [
            ("jammy", "22.04"),
            ("noble-updates", "24.04"),
            ("noble", "24.04"),
        ] {
            u.dists.push(dist(n, v));
            u.places.push(place(n));
        }
        u.order();
        let names: Vec<&str> = u.codenames().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["noble", "noble-updates", "jammy"]);
        assert_eq!(u.default_dist(&[]), Some("noble"));
    }

    /// An index that does not read is a place not read, the others
    /// listed; a listing written for one repository id, or cut short,
    /// is none.
    #[test]
    fn a_listing_reads_what_it_can_and_only_its_own() {
        let d = tempfile::tempdir().unwrap();
        let r = mirror(d.path(), "deb", serde_json::json!({}));
        let t = r.tree_dir();
        tree(&t);
        std::fs::remove_file(t.join("dists/stable/main/binary-arm64/Packages")).unwrap();
        write(&t, "dists/stable/main/binary-arm64/Packages.xz", "not xz");
        let never = AtomicBool::new(false);
        let x = build(&r, &never).unwrap();
        let read: Vec<bool> = x.places.iter().map(|p| p.read).collect();
        assert_eq!(read, [true, true, false]);
        assert!(x.find("hello").is_some());
        let bytes = x.write();
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            assert!(Listing::read(bytes[..cut].into()).is_none(), "{cut}");
        }
        let stopped = AtomicBool::new(true);
        assert!(build(&r, &stopped).is_none());
    }

    /// A sync's end reads the listing again only where an index it was
    /// read from changed; a mirror made again under the name lists
    /// nothing of the one before.
    #[test]
    fn a_listing_is_read_again_when_its_indexes_change() {
        let d = tempfile::tempdir().unwrap();
        let mut r = mirror(d.path(), "deb", serde_json::json!({}));
        r.id = 3;
        tree(&r.tree_dir());
        let lines = Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let never = AtomicBool::new(false);
        refresh(&r, &never, &log);
        let first = load(&r).unwrap();
        assert_eq!(first.find("hello").map(|i| first.files(i).count()), Some(3));
        refresh(&r, &never, &log);
        assert_eq!(lines.lock().unwrap().len(), 1, "unchanged: not read again");
        assert!(lines.lock().unwrap()[0].starts_with("package listing for the console: 4 names"));
        write(
            &r.tree_dir(),
            "dists/next/main/binary-amd64/Packages",
            &para("other", "1.0.0", "amd64", ""),
        );
        refresh(&r, &never, &log);
        let x = load(&r).unwrap();
        assert_eq!(lines.lock().unwrap().len(), 2);
        assert!(x.find("other").is_some() && x.files(x.find("hello").unwrap()).count() == 2);
        r.id = 4;
        assert!(load(&r).is_none());
    }

    /// An RPM mirror's listing: its index's packages, by the index's
    /// name, their files as paths in the tree.
    #[test]
    fn an_rpm_mirror_is_listed_by_its_index() {
        let d = tempfile::tempdir().unwrap();
        let r = mirror(d.path(), "rpm", serde_json::json!({"repos": ["el"]}));
        let t = r.tree_dir();
        let repomd = r#"<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><checksum type="sha256">aa</checksum><location href="repodata/aa-primary.xml"/></data></repomd>"#;
        let pkg = |n: &str, ver: &str| {
            format!(
                r#"<package type="rpm"><name>{n}</name><arch>x86_64</arch><version epoch="0" ver="{ver}" rel="1"/><checksum type="sha256" pkgid="YES">bb</checksum><size package="5"/><location href="Packages/{n}-{ver}-1.x86_64.rpm"/></package>"#
            )
        };
        let primary = format!(
            r#"<metadata xmlns="http://linux.duke.edu/metadata/common" packages="3">{}{}{}</metadata>"#,
            pkg("tool", "1.0"),
            pkg("tool", "1.2"),
            pkg("hello", "1.0")
        );
        write(&t, "el/repodata/repomd.xml", repomd);
        write(&t, "el/repodata/aa-primary.xml", &primary);
        let x = build(&r, &AtomicBool::new(false)).unwrap();
        assert_eq!(x.places.len(), 1);
        assert_eq!((x.places[0].dist.as_str(), x.places[0].read), ("el", true));
        let tool = x.find("tool").unwrap();
        let files: Vec<(String, String)> = x
            .files(tool)
            .map(|f| (f.version.to_string(), f.filename()))
            .collect();
        assert_eq!(
            files,
            [
                ("1.2-1".into(), "el/Packages/tool-1.2-1.x86_64.rpm".into()),
                ("1.0-1".into(), "el/Packages/tool-1.0-1.x86_64.rpm".into())
            ]
        );
        assert!(x.dists.is_empty() && x.dists_of(tool).is_empty());
    }

    /// Listings are kept in memory up to a number of bytes, the one read
    /// least lately going first; the one read last stays, whatever its
    /// size.
    #[test]
    fn listings_are_kept_up_to_a_number_of_bytes() {
        let c: Kept = Mutex::new(Vec::new());
        let at = |n: u64| (PathBuf::from(format!("l{n}")), SystemTime::UNIX_EPOCH, n);
        let one = |n: usize| {
            Arc::new(Listing {
                raw: vec![0u8; n].into_boxed_slice(),
                ..Listing::default()
            })
        };
        let size = one(1000).bytes();
        for id in 0..3 {
            keep(&c, id, at(id as u64), one(1000), 3 * size);
        }
        assert!(kept_read(&c, 0, &at(0)).is_some());
        keep(&c, 3, at(3), one(1000), 3 * size);
        let ids = |c: &Kept| -> Vec<i64> { c.lock().unwrap().iter().map(|k| k.0).collect() };
        assert_eq!(ids(&c), [2, 0, 3]);
        assert!(kept_read(&c, 1, &at(1)).is_none());
        // Written again: not the one kept.
        assert!(kept_read(&c, 2, &at(9)).is_none());
        keep(&c, 4, at(4), one(10_000), 3 * size);
        assert_eq!(ids(&c), [4]);
    }
}
