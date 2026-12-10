// SPDX-License-Identifier: AGPL-3.0-only

//! What the console lists of a mirror with package indexes (deb, RPM,
//! Arch, Alpine), read from its received tree's indexes once: at the end
//! of each sync, and once in the background for a mirror that has none
//! ([`listing`]); never in a request. Per package name, its files
//! (version, architecture, size, file) with the places that list each (a
//! deb dist, component and architecture; another format's index), and
//! the names whose relations name it, with the relation (Used by: a deb
//! package's relation fields, an RPM, Arch or Alpine package's depends
//! that name a package by its name); and a deb tree's dists, each with
//! what its Release says of it and its components (How to install), a
//! dist whose directory is a link to another's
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
const MAGIC: &[u8] = b"pkgpod mirror listing 3\n";

/// The relations whose names Used by is told of, strongest first. An
/// RPM, Arch or Alpine package's are its Depends ([`dep_name`]).
pub(crate) const RELATIONS: [&str; 4] = ["Pre-Depends", "Depends", "Recommends", "Suggests"];

/// What a package of `format` calls `relation` (of [`RELATIONS`]): an
/// RPM package's Depends are its Requires.
pub(crate) fn relation_word(format: &str, relation: &'static str) -> &'static str {
    match (format, relation) {
        ("rpm", "Depends") => "Requires",
        _ => relation,
    }
}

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
    /// Its components, as its Release names them (`updates/main` as
    /// `main`), else those it has a directory of indexes of, by name:
    /// what clients name of a dist no index of which is kept.
    pub(crate) components: Vec<String>,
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
    /// users are `at[i]..at[i + 1]` bytes on ([`encode_head`] says how).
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

    /// Where name `i` is shown first: the newest dist of its own it is
    /// in ([`Listing::dists_of`]); of another format's, the first index
    /// that lists it.
    pub(crate) fn first_place(&self, i: usize) -> &str {
        if let Some(d) = self.dists_of(i).first() {
            return d;
        }
        self.files(i)
            .filter_map(|f| f.places().min())
            .min()
            .and_then(|p| self.places.get(p as usize))
            .map_or("", |p| p.dist.as_str())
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
    /// first; listing packages of none, every one, by name), then their
    /// aliases (by name).
    pub(crate) fn dist_names(&self) -> Vec<String> {
        let mut own: Vec<&str> = self.codenames().map(|d| d.name.as_str()).collect();
        if own.is_empty() {
            own = self
                .dists
                .iter()
                .filter(|d| d.alias_of.is_empty())
                .map(|d| d.name.as_str())
                .collect();
            own.sort_unstable();
        }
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

    /// The components clients may name of `dist` (or the dist it is an
    /// alias of): those it keeps an index of, else those its Release
    /// names ([`Dist::components`]).
    pub(crate) fn comps_of(&self, dist: &str) -> Vec<String> {
        let kept = self.kept_in(dist).0;
        match self.own_dist(dist) {
            Some(d) if kept.is_empty() => d.components.clone(),
            _ => kept,
        }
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
                ]) + text(&d.components.iter().collect::<Vec<_>>())
                    + 8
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
            components: components_of(&dir(d), &field("Components")),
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

/// What mirror `r`'s listing would be read from now: a deb tree's
/// dists, the indexes (each with its file) and the stamps of what they
/// are read from. Found once (an rsync RPM, Arch or Alpine tree is
/// walked for its indexes), then compared and read.
struct Now {
    dists: Vec<Dist>,
    found: Vec<(Place, PathBuf)>,
    sources: Vec<Source>,
}

fn now_of(r: &RepoInfo) -> Now {
    let (dists, found, sources) = match r.format.as_str() {
        "deb" => deb_now(&r.tree_dir()),
        _ => {
            let (found, sources) = others_now(r);
            (Vec::new(), found, sources)
        }
    };
    Now {
        dists,
        found,
        sources,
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

/// Dist directory `dir`'s components: those `said` (its Release's
/// Components) names, else its directories that hold a `binary-*` or
/// `source` directory, by name.
fn components_of(dir: &Path, said: &str) -> Vec<String> {
    let plain = |x: &str| !x.is_empty() && !x.contains(['\\', '\0']) && x != "." && x != "..";
    let mut out: Vec<String> = Vec::new();
    for c in said.split_whitespace() {
        let c = c.rsplit('/').next().unwrap_or(c);
        if plain(c) && !out.iter().any(|x| x == c) {
            out.push(c.to_string());
        }
    }
    if !out.is_empty() {
        return out;
    }
    let holds_indexes = |p: &Path| {
        std::fs::read_dir(p).is_ok_and(|rd| {
            rd.flatten().any(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                (n == "source" || n.starts_with("binary-")) && e.path().is_dir()
            })
        })
    };
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let Ok(n) = e.file_name().into_string() else {
                continue;
            };
            if plain(&n) && holds_indexes(&e.path()) {
                out.push(n);
            }
        }
    }
    out.sort();
    out
}

/// How a relation names a name by that name alone (`libc6`), in
/// [`Edge::clause`].
const BARE: u32 = u32::MAX;

/// A hash of `words`: FNV-1a over them, mixed as splitmix64 ends.
fn hash_words(words: &[u64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for w in words {
        h = (h ^ w).wrapping_mul(0x0000_0100_0000_01b3);
    }
    mixed(h)
}

fn hash_str(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.as_bytes() {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    mixed(h)
}

fn mixed(mut h: u64) -> u64 {
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Ids by their keys' hash, a slot each (the id + 1; 0: none), looked
/// along from the slot of the hash; a power of two long, at most 7/10
/// full. What finds a builder's strings, files and relations again.
#[derive(Default)]
struct Table {
    slots: Vec<u32>,
    len: usize,
}

impl Table {
    /// Room for one more id: past 7/10 full, the slots twice as many,
    /// every id put again by `hash` (its key's).
    fn room(&mut self, hash: impl Fn(u32) -> u64) {
        if (self.len + 1) * 10 <= self.slots.len() * 7 {
            return;
        }
        let n = (self.slots.len() * 2).max(1024);
        let old = std::mem::replace(&mut self.slots, vec![0; n]);
        for id in old.into_iter().filter(|x| *x != 0) {
            let mut i = hash(id - 1) as usize & (n - 1);
            while self.slots[i] != 0 {
                i = (i + 1) & (n - 1);
            }
            self.slots[i] = id;
        }
    }

    /// The id of the key hashed `h` (`same` tells it apart); else the
    /// slot it goes in. After [`Table::room`].
    fn find(&self, h: u64, same: impl Fn(u32) -> bool) -> Result<u32, usize> {
        let mask = self.slots.len() - 1;
        let mut i = h as usize & mask;
        loop {
            match self.slots[i] {
                0 => return Err(i),
                id if same(id - 1) => return Ok(id - 1),
                _ => i = (i + 1) & mask,
            }
        }
    }

    fn put(&mut self, slot: usize, id: u32) {
        self.slots[slot] = id + 1;
        self.len += 1;
    }
}

/// Strings, each kept once, by id: string `i` ends `ends[i]` bytes into
/// `bytes`, and starts where the one before ends.
#[derive(Default)]
struct Strings {
    bytes: String,
    ends: Vec<u32>,
    at: Table,
    /// More than `u32::MAX` bytes: none of it is listed.
    over: bool,
}

impl Strings {
    fn get(&self, id: u32) -> &str {
        str_of(&self.bytes, &self.ends, id)
    }

    fn intern(&mut self, s: &str) -> u32 {
        let Strings {
            bytes, ends, at, ..
        } = self;
        at.room(|id| hash_str(str_of(bytes, ends, id)));
        match at.find(hash_str(s), |id| str_of(bytes, ends, id) == s) {
            Ok(id) => id,
            Err(slot) => {
                let id = ends.len() as u32;
                bytes.push_str(s);
                self.over |= bytes.len() > u32::MAX as usize;
                ends.push(bytes.len() as u32);
                at.put(slot, id);
                id
            }
        }
    }
}

fn str_of<'a>(bytes: &'a str, ends: &[u32], id: u32) -> &'a str {
    let i = id as usize;
    let start = i.checked_sub(1).map_or(0, |j| ends[j]) as usize;
    bytes.get(start..ends[i] as usize).unwrap_or("")
}

/// A file as read: its name, version and arch (string ids), its file
/// ([`Builder::file`]), its size; the places that list it, the first,
/// the last, and those after the first in [`Builder::more`] from
/// `more` (the last first). Places are read in order: one is listed
/// once.
struct Rec {
    name: u32,
    version: u32,
    arch: u32,
    file: u32,
    size: u64,
    more: u32,
    first: u16,
    last: u16,
}

type RecKey = (u32, u32, u32, u32, u64);

impl Rec {
    fn key(&self) -> RecKey {
        (self.name, self.version, self.arch, self.file, self.size)
    }
}

fn hash_rec(k: RecKey) -> u64 {
    hash_words(&[
        u64::from(k.0),
        u64::from(k.1),
        u64::from(k.2),
        u64::from(k.3),
        k.4,
    ])
}

/// A name naming another: the strongest relation that does (its index
/// in [`RELATIONS`]), how it names it (a string id, or [`BARE`]) and
/// the version of the naming one that said so.
struct Edge {
    target: u32,
    user: u32,
    clause: u32,
    version: u32,
    relation: u8,
}

/// One index's files and relations as read, kept until it has read
/// whole (one that does not is listed nowhere): each file's key and
/// where its relations end, its relations (name named, relation, how).
#[derive(Default)]
struct Staged {
    files: Vec<(RecKey, u32)>,
    rels: Vec<(u32, u8, u32)>,
}

/// How two versions compare.
type Cmp = fn(&str, &str) -> std::cmp::Ordering;

/// How versions of `format` compare, as its clients compare them.
fn version_cmp(format: &str) -> Cmp {
    match format {
        "deb" => pkgpod_deb::version::compare,
        "arch" => pkgpod_arch::vercmp,
        _ => pkgpod_engine::version::cmp,
    }
}

/// The package name a relation of a package of `format` names, where
/// it names one by its name (else none): Arch's `glibc>=2.38`, not a
/// library (`libalpm.so=15-64`); of Alpine's, not `so:`, `cmd:` or
/// other provided names, nor a conflict (`!x`); of RPM's, not a file
/// (`/bin/sh`) or a capability (`libc.so.6()(64bit)`, `(a or b)`).
pub(crate) fn dep_name<'a>(format: &str, clause: &'a str) -> Option<&'a str> {
    let clause = clause.trim();
    let n = match format {
        "arch" if clause.split(['<', '>', '=']).next()?.ends_with(".so") => return None,
        "arch" => clause.split(['<', '>', '=']).next()?,
        "apk" if clause.starts_with('!') => return None,
        "apk" => clause.split(['<', '>', '=', '~']).next()?,
        "rpm" => clause.split_whitespace().next()?,
        _ => return None,
    };
    let any = |c: &[char]| n.contains(c);
    (!n.is_empty() && !n.starts_with('/') && !any(&[':', '(', ')'])).then_some(n)
}

/// What a listing is made of as its indexes are read, each index's
/// parse dropped before the next is read: strings kept once, each file
/// once with its places, each pair of names once with how one names
/// the other. [`Builder::finish`] writes it as a listing.
struct Builder {
    strs: Strings,
    recs: Vec<Rec>,
    rec_at: Table,
    /// Places after a file's first: (place, the one before it + 1).
    more: Vec<(u16, u32)>,
    edges: Vec<Edge>,
    edge_at: Table,
    /// How its format's versions compare.
    cmp: Cmp,
}

impl Builder {
    fn new(format: &str) -> Self {
        Builder {
            strs: Strings::default(),
            recs: Vec::new(),
            rec_at: Table::default(),
            more: Vec::new(),
            edges: Vec::new(),
            edge_at: Table::default(),
            cmp: version_cmp(format),
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        self.strs.intern(s)
    }

    /// A file's path: a deb pool's directory, where its name is as a
    /// pool names it (low bit clear), else the whole path (set).
    fn file(&mut self, name: &str, version: &str, arch: &str, path: &str, deb: bool) -> u32 {
        match path.rsplit_once('/') {
            Some((dir, base)) if deb && base == base_name(name, version, arch) => {
                self.intern(&format!("{dir}/")) << 1
            }
            _ => (self.intern(path) << 1) | 1,
        }
    }

    /// File `k` listed at `place`.
    fn rec(&mut self, k: RecKey, place: u16) {
        let Builder {
            recs, rec_at, more, ..
        } = self;
        rec_at.room(|id| hash_rec(recs[id as usize].key()));
        match rec_at.find(hash_rec(k), |id| recs[id as usize].key() == k) {
            Ok(id) => {
                let r = &mut recs[id as usize];
                if r.last != place {
                    more.push((place, r.more));
                    r.more = more.len() as u32;
                    r.last = place;
                }
            }
            Err(slot) => {
                let id = recs.len() as u32;
                recs.push(Rec {
                    name: k.0,
                    version: k.1,
                    arch: k.2,
                    file: k.3,
                    size: k.4,
                    more: 0,
                    first: place,
                    last: place,
                });
                rec_at.put(slot, id);
            }
        }
    }

    /// `user` at `version` names `target` by `relation`, as `clause`
    /// says: kept where it is the strongest relation of the two, of
    /// those the newest version of `user`.
    fn edge(&mut self, target: u32, user: u32, relation: u8, clause: u32, version: u32) {
        let Builder {
            strs,
            edges,
            edge_at,
            cmp,
            ..
        } = self;
        let key = |e: &Edge| (e.target, e.user);
        let h = |t: u32, u: u32| hash_words(&[u64::from(t), u64::from(u)]);
        edge_at.room(|id| {
            let e = &edges[id as usize];
            h(e.target, e.user)
        });
        match edge_at.find(h(target, user), |id| {
            key(&edges[id as usize]) == (target, user)
        }) {
            Ok(id) => {
                let e = &mut edges[id as usize];
                let newer =
                    e.version != version && cmp(strs.get(version), strs.get(e.version)).is_gt();
                if relation < e.relation || (relation == e.relation && newer) {
                    (e.relation, e.clause, e.version) = (relation, clause, version);
                }
            }
            Err(slot) => {
                let id = edges.len() as u32;
                edges.push(Edge {
                    target,
                    user,
                    clause,
                    version,
                    relation,
                });
                edge_at.put(slot, id);
            }
        }
    }

    /// A `Packages` paragraph read, in `st`: its file, and the names its
    /// relations name (not itself), with how.
    fn stage(&mut self, p: &Para, st: &mut Staged) {
        if p.name.is_empty() {
            return;
        }
        let name = self.intern(&p.name);
        let version = self.intern(&p.version);
        let arch = self.intern(&p.arch);
        let file = self.file(&p.name, &p.version, &p.arch, &p.filename, true);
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
                    st.rels.push((target, *f, c));
                }
            }
        }
        st.files
            .push(((name, version, arch, file, p.size), st.rels.len() as u32));
    }

    /// An index read whole, at `place`: what it staged is listed.
    fn commit(&mut self, st: &Staged, place: u16) {
        let mut from = 0;
        for (k, to) in &st.files {
            self.rec(*k, place);
            for (target, f, c) in &st.rels[from..*to as usize] {
                self.edge(*target, k.0, *f, *c, k.1);
            }
            from = *to as usize;
        }
    }

    /// A package of another format's index, of place `place`, and the
    /// names it depends on (as [`RELATIONS`]' Depends).
    fn add_pkg(&mut self, p: &super::mirror_pkgs::Pkg, place: u16) {
        let name = self.intern(&p.name);
        let version = self.intern(&p.version);
        let arch = self.intern(&p.arch);
        let file = self.file(&p.name, &p.version, &p.arch, &p.filename, false);
        self.rec((name, version, arch, file, p.size), place);
        for (n, clause) in &p.depends {
            if *n == p.name {
                continue;
            }
            let target = self.intern(n);
            let c = if clause == n {
                BARE
            } else {
                self.intern(clause)
            };
            self.edge(target, name, 1, c, version);
        }
    }

    /// The listing of what was read, as `head` says of it: its strings,
    /// the names first; each name's files and users, as [`encode_head`]
    /// says. Written straight into the listing's bytes, what was read
    /// dropped as it goes.
    fn finish(self, head: Listing) -> Option<Listing> {
        // What finds them again goes first.
        let Builder {
            strs,
            recs,
            more,
            mut edges,
            rec_at,
            edge_at,
            cmp,
        } = self;
        drop((rec_at, edge_at));
        let Strings {
            bytes,
            ends,
            at,
            over,
        } = strs;
        drop(at);
        if over {
            return None;
        }
        let s = |id: u32| str_of(&bytes, &ends, id);
        // The names, sorted; each one's index by its string id.
        let mut names: Vec<u32> = recs.iter().map(|r| r.name).collect();
        names.sort_unstable();
        names.dedup();
        names.sort_by(|a, b| s(*a).cmp(s(*b)));
        const NONE: u32 = u32::MAX;
        let mut index_of = vec![NONE; ends.len()];
        for (i, id) in names.iter().enumerate() {
            index_of[*id as usize] = i as u32;
        }
        // Each name's files: newest version first, then by arch, file.
        let mut order: Vec<u32> = (0..recs.len() as u32).collect();
        order.sort_by(|a, b| {
            let (a, b) = (&recs[*a as usize], &recs[*b as usize]);
            index_of[a.name as usize]
                .cmp(&index_of[b.name as usize])
                .then_with(|| cmp(s(b.version), s(a.version)))
                .then_with(|| s(a.arch).cmp(s(b.arch)))
                .then_with(|| a.file.cmp(&b.file))
        });
        // Each name's users, by the name naming it.
        edges.retain(|e| index_of[e.target as usize] != NONE);
        edges.sort_unstable_by_key(|e| (index_of[e.target as usize], index_of[e.user as usize]));
        // The strings kept, by their new ids: the names, then the rest
        // as first written.
        let mut new_id = vec![NONE; ends.len()];
        let mut kept: Vec<u32> = names.clone();
        for (i, id) in names.iter().enumerate() {
            new_id[*id as usize] = i as u32;
        }
        let mut keep = |id: u32| -> u64 {
            let n = &mut new_id[id as usize];
            if *n == NONE {
                *n = kept.len() as u32;
                kept.push(id);
            }
            u64::from(*n)
        };
        // Each name's block, its length once found ([`encode_head`] says
        // what it holds); written below as it was found.
        let block = |i: usize,
                     r: &mut usize,
                     e: &mut usize,
                     keep: &mut dyn FnMut(u32) -> u64,
                     out: &mut Vec<u8>| {
            let from = *r;
            while *r < order.len() && index_of[recs[order[*r] as usize].name as usize] == i as u32 {
                *r += 1;
            }
            put_u(out, (*r - from) as u64);
            let mut on = Vec::new();
            for x in &order[from..*r] {
                let x = &recs[*x as usize];
                put_u(out, keep(x.version));
                put_u(out, keep(x.arch));
                put_u(out, (keep(x.file >> 1) << 1) | u64::from(x.file & 1));
                put_u(out, x.size);
                on.clear();
                on.push(x.first);
                let mut m = x.more;
                while m != 0 {
                    let (p, next) = more[m as usize - 1];
                    on.push(p);
                    m = next;
                }
                on[1..].reverse();
                put_u(out, on.len() as u64);
                for p in &on {
                    put_u(out, u64::from(*p));
                }
            }
            let from = *e;
            while *e < edges.len() && index_of[edges[*e].target as usize] == i as u32 {
                *e += 1;
            }
            put_u(out, (*e - from) as u64);
            let mut last = 0u32;
            for x in &edges[from..*e] {
                let user = index_of[x.user as usize];
                // By the name naming it, in order: the step from the last.
                put_u(out, (u64::from(user - last) << 2) | u64::from(x.relation));
                put_u(
                    out,
                    match x.clause {
                        BARE => 0,
                        c => keep(c) + 1,
                    },
                );
                last = user;
            }
        };
        let (mut r, mut e) = (0, 0);
        let mut lens = Vec::with_capacity(names.len());
        let mut scratch = Vec::new();
        for i in 0..names.len() {
            scratch.clear();
            block(i, &mut r, &mut e, &mut keep, &mut scratch);
            lens.push(u32::try_from(scratch.len()).ok()?);
        }
        drop(scratch);
        // The bytes, each part's size known.
        let mut o = encode_head(&head);
        let total: usize = kept.iter().map(|id| s(*id).len()).sum();
        u32::try_from(total).ok()?;
        let blob: u64 = lens.iter().map(|l| u64::from(*l)).sum();
        u32::try_from(blob).ok()?;
        let mut sizes = Vec::new();
        put_u(&mut sizes, kept.len() as u64);
        put_u(&mut sizes, total as u64);
        for id in &kept {
            put_u(&mut sizes, s(*id).len() as u64);
        }
        let mut names_head = Vec::new();
        put_u(&mut names_head, names.len() as u64);
        put_u(&mut names_head, blob);
        for l in &lens {
            put_u(&mut names_head, u64::from(*l));
        }
        o.reserve_exact(sizes.len() + total + names_head.len() + blob as usize);
        o.extend_from_slice(&sizes);
        drop(sizes);
        for id in &kept {
            o.extend_from_slice(s(*id).as_bytes());
        }
        // The strings written, they go before the blocks are.
        drop((bytes, ends, kept));
        o.extend_from_slice(&names_head);
        drop(names_head);
        let (mut r, mut e) = (0, 0);
        let mut again = |id: u32| u64::from(new_id[id as usize]);
        for i in 0..names.len() {
            block(i, &mut r, &mut e, &mut again, &mut o);
        }
        drop((recs, more, edges, order, index_of, new_id, lens));
        Listing::read(o.into_boxed_slice())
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

impl Para {
    /// A line of a `Packages` index (without its end); false at the
    /// blank line that ends a paragraph.
    fn line(&mut self, line: &str) -> bool {
        if line.is_empty() {
            return false;
        }
        if line.starts_with([' ', '\t']) {
            // A folded relation goes on.
            if self.folded
                && let Some((_, text)) = self.rels.last_mut()
            {
                text.push(' ');
                text.push_str(line.trim());
            }
            return true;
        }
        self.folded = false;
        let Some((k, v)) = line.split_once(':') else {
            return true;
        };
        let v = v.trim();
        match k {
            "Package" => self.name = v.to_string(),
            "Version" => self.version = v.to_string(),
            "Architecture" => self.arch = v.to_string(),
            "Size" => self.size = v.parse().unwrap_or(0),
            "Filename" => self.filename = v.to_string(),
            _ => {
                if let Some(f) = RELATIONS.iter().position(|r| *r == k) {
                    self.rels.push((f as u8, v.to_string()));
                    self.folded = true;
                }
            }
        }
        true
    }
}

/// The longest line of an index read: far more than any real one's.
const MAX_LINE: u64 = 16 << 20;

/// Reads a `Packages` index (decompressed by its name, or its first
/// bytes) a line at a time into `st`, at most
/// [`pkgpod_mirror::pkgs::MAX_INDEX`] bytes of it.
fn read_packages(b: &mut Builder, file: &Path, st: &mut Staged) -> Result<(), String> {
    use std::io::{BufRead, Read};
    let mut r = pkgpod_mirror::rpm::open_decompressed(file).map_err(|e| e.to_string())?;
    let mut line = Vec::new();
    let mut total = 0u64;
    let mut p = Para::default();
    loop {
        line.clear();
        let n = (&mut r)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > pkgpod_mirror::pkgs::MAX_INDEX || n as u64 > MAX_LINE {
            return Err(format!(
                "more than {} bytes when decompressed, or a line of more than {MAX_LINE}",
                pkgpod_mirror::pkgs::MAX_INDEX
            ));
        }
        let l = line.strip_suffix(b"\n").unwrap_or(&line);
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        let l = std::str::from_utf8(l).map_err(|_| "index is not UTF-8".to_string())?;
        if !p.line(l) {
            b.stage(&p, st);
            p = Para::default();
        }
    }
    b.stage(&p, st);
    Ok(())
}

/// The listing of mirror `r`'s received tree, read now; None once
/// `cancel` is set. An index that does not read is a place not read
/// (its error, which names server paths, logged).
pub(crate) fn build(r: &RepoInfo, cancel: &AtomicBool) -> Option<Listing> {
    build_from(r, now_of(r), cancel)
}

/// [`build`], of what `now` found.
fn build_from(r: &RepoInfo, now: Now, cancel: &AtomicBool) -> Option<Listing> {
    let tree = r.tree_dir();
    let deb = r.format == "deb";
    let Now {
        dists,
        found,
        sources,
    } = now;
    let mut b = Builder::new(&r.format);
    let mut places = Vec::new();
    let mut st = Staged::default();
    for (i, (mut place, file)) in found.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let read = if deb {
            st.files.clear();
            st.rels.clear();
            read_packages(&mut b, &file, &mut st).map(|()| b.commit(&st, i as u16))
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
    drop(st);
    let head = Listing {
        repo: r.id,
        built: pkgpod_base::now(),
        sources,
        dists,
        places,
        ..Listing::default()
    };
    b.finish(head)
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

/// A listing's bytes: the magic; `head`'s header (repository id, when
/// read; sources, dists with their components, places); the strings (their count, the bytes
/// of all, each one's length, then all); the names' count, the bytes
/// of all their blocks, each one's length, then all. A name's block:
/// its files' count, each file's version, arch, file (string id << 1,
/// 1 for a whole path), size, places' count and places; its users'
/// count, each user's step from the one before (<< 2, its relation)
/// and how it names it (0: by its name alone, else a string id + 1).
/// Numbers are LEB128. Here the magic and the header;
/// [`Builder::finish`] writes the rest after them.
fn encode_head(head: &Listing) -> Vec<u8> {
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
        put_u(&mut o, d.components.len() as u64);
        for c in &d.components {
            put_s(&mut o, c);
        }
    }
    put_u(&mut o, head.places.len() as u64);
    for p in &head.places {
        put_s(&mut o, &p.dist);
        put_s(&mut o, &p.comp);
        put_s(&mut o, &p.arch);
        put_u(&mut o, u64::from(p.read));
    }
    o
}

impl Listing {
    /// Its bytes, as [`encode_head`] wrote them.
    fn write(&self) -> &[u8] {
        &self.raw
    }

    /// A listing as [`encode_head`] wrote it, every part checked; None for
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
            let mut components = Vec::new();
            for _ in 0..r.n()? {
                components.push(r.s()?.to_string());
            }
            x.dists.push(Dist {
                name,
                alias_of,
                suite,
                version,
                origin,
                label,
                valid_until: flags & 1 != 0,
                named: flags & 2 != 0,
                components,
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

/// The stamps of what mirror `r`'s listing as last written was read
/// from, read from its file's header alone; None where it has none of
/// its own (one whose rest does not read is made again as it is asked
/// for, [`listing`]).
fn sources_kept(r: &RepoInfo) -> Option<Vec<Source>> {
    use std::io::Read;
    let f = std::fs::File::open(path_of(r)).ok()?;
    let size = f.metadata().ok()?.len();
    let mut f = std::io::BufReader::new(f);
    let mut magic = vec![0; MAGIC.len()];
    f.read_exact(&mut magic).ok()?;
    (magic == MAGIC).then_some(())?;
    let mut byte = [0u8];
    let mut u = |f: &mut std::io::BufReader<std::fs::File>| -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            f.read_exact(&mut byte).ok()?;
            v |= u64::from(byte[0] & 0x7f) << shift;
            if byte[0] & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    };
    (u(&mut f)? == r.id as u64).then_some(())?;
    u(&mut f)?;
    let n = u(&mut f)?;
    (n <= size).then_some(())?;
    let mut out = Vec::new();
    for _ in 0..n {
        let len = u(&mut f)?;
        (len <= size).then_some(())?;
        let mut p = vec![0; len as usize];
        f.read_exact(&mut p).ok()?;
        let p = String::from_utf8(p).ok()?;
        out.push((p, u(&mut f)?, u(&mut f)?));
    }
    Some(out)
}

/// Mirror `id`'s listing, kept in memory, is not.
fn forget(id: i64) {
    let mut g = kept().lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|(i, _, _)| *i != id);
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
/// tree's names and files while it reads them.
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
    let now = now_of(r);
    if sources_kept(r).is_some_and(|s| s == now.sources) {
        return;
    }
    // The one kept in memory is not read again, and goes while this
    // one is read (each holds a large tree's names).
    forget(r.id);
    let t = std::time::Instant::now();
    let Some(x) = build_from(r, now, cancel) else {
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
        let was = now_of(&r).sources;
        std::fs::remove_file(t.join("dists/testing")).unwrap();
        std::os::unix::fs::symlink("stable", t.join("dists/testing")).unwrap();
        assert_ne!(now_of(&r).sources, was);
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
    /// listed: nothing of one that breaks off after its first lines; a
    /// listing written for one repository id, or cut short, is none.
    #[test]
    fn a_listing_reads_what_it_can_and_only_its_own() {
        let d = tempfile::tempdir().unwrap();
        let r = mirror(d.path(), "deb", serde_json::json!({}));
        let t = r.tree_dir();
        tree(&t);
        std::fs::remove_file(t.join("dists/stable/main/binary-arm64/Packages")).unwrap();
        write(&t, "dists/stable/main/binary-arm64/Packages.xz", "not xz");
        let next = t.join("dists/next/main/binary-amd64");
        std::fs::remove_file(next.join("Packages")).unwrap();
        let text: String = (0..200)
            .map(|i| para(&format!("partial-{i}"), "1.0", "amd64", ""))
            .collect();
        let gz = pkgpod_apk::gz(text.as_bytes());
        std::fs::write(next.join("Packages.gz"), &gz[..gz.len() * 2 / 3]).unwrap();
        let never = AtomicBool::new(false);
        let x = build(&r, &never).unwrap();
        let read: Vec<bool> = x.places.iter().map(|p| p.read).collect();
        assert_eq!(read, [false, true, false]);
        assert!(x.find("hello").is_some());
        assert_eq!(x.find("partial-0"), None);
        let bytes = x.write();
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            assert!(Listing::read(bytes[..cut].into()).is_none(), "{cut}");
        }
        let stopped = AtomicBool::new(true);
        assert!(build(&r, &stopped).is_none());
    }

    /// A sync's end reads the listing again only where an index it was
    /// read from changed, or it was written in another layout; a mirror
    /// made again under the name lists nothing of the one before.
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
        // The layout before: read again, though its indexes are as
        // they were.
        let file = path_of(&r);
        let mut b = std::fs::read(&file).unwrap();
        b[MAGIC.len() - 2] = b'2';
        std::fs::write(&file, &b).unwrap();
        refresh(&r, &never, &log);
        assert_eq!(lines.lock().unwrap().len(), 3);
        assert!(std::fs::read(&file).unwrap().starts_with(MAGIC));
        r.id = 4;
        assert!(load(&r).is_none());
    }

    /// An RPM mirror's listing: its indexes' packages, by each index's
    /// name, their files as paths in the tree, newest as RPM compares
    /// versions; who requires a name by its name, as the newest says.
    #[test]
    fn an_rpm_mirror_is_listed_by_its_index() {
        let d = tempfile::tempdir().unwrap();
        let r = mirror(d.path(), "rpm", serde_json::json!({"repos": ["el", "ext"]}));
        let t = r.tree_dir();
        let repomd = r#"<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><checksum type="sha256">aa</checksum><location href="repodata/aa-primary.xml"/></data></repomd>"#;
        let pkg = |n: &str, ver: &str, req: &str| {
            format!(
                r#"<package type="rpm"><name>{n}</name><arch>x86_64</arch><version epoch="0" ver="{ver}" rel="1"/><checksum type="sha256" pkgid="YES">bb</checksum><size package="5"/><location href="Packages/{n}-{ver}-1.x86_64.rpm"/><format><rpm:requires>{req}</rpm:requires></format></package>"#
            )
        };
        let entry = |n: &str| format!(r#"<rpm:entry name="{n}" flags="GE" ver="1.0"/>"#);
        let primary = |pkgs: &[String]| {
            format!(
                r#"<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">{}</metadata>"#,
                pkgs.concat()
            )
        };
        let tool = |v: &str| pkg("tool", v, &[entry("hello"), entry("/bin/sh")].concat());
        let el = [tool("1.2"), tool("1.10"), pkg("hello", "1.0", "")];
        let ext = [pkg(
            "acme",
            "1.0",
            r#"<rpm:entry name="tool"/><rpm:entry name="libc.so.6()(64bit)"/>"#,
        )];
        for (repo, pkgs) in [("el", &el[..]), ("ext", &ext[..])] {
            write(&t, &format!("{repo}/repodata/repomd.xml"), repomd);
            write(
                &t,
                &format!("{repo}/repodata/aa-primary.xml"),
                &primary(pkgs),
            );
        }
        let x = build(&r, &AtomicBool::new(false)).unwrap();
        let places: Vec<(&str, bool)> =
            x.places.iter().map(|p| (p.dist.as_str(), p.read)).collect();
        assert_eq!(places, [("el", true), ("ext", true)]);
        let tool = x.find("tool").unwrap();
        let files: Vec<(String, String)> = x
            .files(tool)
            .map(|f| (f.version.to_string(), f.filename()))
            .collect();
        assert_eq!(
            files,
            [
                ("1.10-1".into(), "el/Packages/tool-1.10-1.x86_64.rpm".into()),
                ("1.2-1".into(), "el/Packages/tool-1.2-1.x86_64.rpm".into())
            ]
        );
        assert!(x.dists.is_empty() && x.dists_of(tool).is_empty());
        let users = |n: &str| -> Vec<(String, &str, String)> {
            x.used_by(x.find(n).unwrap())
                .into_iter()
                .map(|(j, rel, how)| (x.name(j).to_string(), rel, how.to_string()))
                .collect()
        };
        assert_eq!(
            users("hello"),
            [("tool".into(), "Depends", "hello >= 1.0".into())]
        );
        assert_eq!(users("tool"), [("acme".into(), "Depends", "tool".into())]);
        assert_eq!(x.find("/bin/sh"), None);
        assert_eq!(
            (x.first_place(tool), x.first_place(x.find("acme").unwrap())),
            ("el", "ext")
        );
    }

    /// What names a package by its name, of each format.
    #[test]
    fn a_dependency_names_a_package_by_its_name() {
        let names = |format: &str, clauses: &[&str]| -> Vec<Option<String>> {
            clauses
                .iter()
                .map(|c| dep_name(format, c).map(String::from))
                .collect()
        };
        let some = |s: &str| Some(s.to_string());
        assert_eq!(
            names(
                "arch",
                &["glibc>=2.38", "sh", "java-runtime=17", "libalpm.so=15-64"]
            ),
            [some("glibc"), some("sh"), some("java-runtime"), None]
        );
        assert_eq!(
            names(
                "apk",
                &[
                    "so:libc.musl-x86_64.so.1",
                    "cmd:sh",
                    "busybox>=1.36",
                    "!acme",
                    "musl~1.2",
                    "/bin/sh"
                ]
            ),
            [None, None, some("busybox"), None, some("musl"), None]
        );
        assert_eq!(
            names(
                "rpm",
                &[
                    "glibc >= 2.34",
                    "/bin/sh",
                    "libc.so.6()(64bit)",
                    "(a or b)",
                    "config(x)"
                ]
            ),
            [some("glibc"), None, None, None, None]
        );
        assert_eq!(names("deb", &["libc6"]), [None]);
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
