// SPDX-License-Identifier: AGPL-3.0-only

//! What the console lists of a deb mirror, read from the `Packages`
//! indexes of its received tree once: at the end of each sync, and once
//! in the background for a mirror that has none ([`listing`]); never in
//! a request. Per package name, its files (version, architecture, size,
//! file) with the dists, components and architectures that list each,
//! and the names whose relations name it (Used by); and each dist's
//! components, architectures and what its Release says of it (How to
//! install). Kept compact in the mirror's state directory, under the
//! repository's id (a mirror made again under its name lists nothing of
//! the one before), the last few read kept in memory.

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
const MAGIC: &[u8] = b"pkgpod deb mirror listing 1\n";

/// The relations whose names Used by is told of, strongest first.
pub(crate) const RELATIONS: [&str; 4] = ["Pre-Depends", "Depends", "Recommends", "Suggests"];

/// A file id naming a whole file name (else a directory, the file
/// being `<name>_<version without epoch>_<arch>.deb` in it).
const WHOLE: u32 = 1 << 31;

/// A dist of the tree, as How to install says it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Dist {
    pub(crate) name: String,
    pub(crate) comps: Vec<String>,
    pub(crate) archs: Vec<String>,
    /// What its Release says of itself (an InRelease's, without one).
    pub(crate) origin: String,
    pub(crate) label: String,
    pub(crate) valid_until: bool,
    /// Its Release has an Origin or a Label
    /// ([`pkgpod_deb::format::release_named`]).
    pub(crate) named: bool,
}

/// An index of the tree: its dist, component and architecture, and
/// whether it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) dist: String,
    pub(crate) comp: String,
    pub(crate) arch: String,
    pub(crate) read: bool,
}

/// A file read: its path in the tree, when it was written (ns), its
/// size. A listing whose files are all as they were is current.
type Source = (String, u64, u64);

#[derive(Debug, Clone, Copy)]
struct Rec {
    size: u64,
    version: u32,
    arch: u32,
    file: u32,
    /// Where its place ids are in `pool`: their count, then them.
    places: u32,
}

/// A deb mirror's listing.
#[derive(Debug, Default)]
pub(crate) struct DebIndex {
    pub(crate) repo: i64,
    /// When it was read (unix seconds).
    pub(crate) built: i64,
    sources: Vec<Source>,
    pub(crate) dists: Vec<Dist>,
    pub(crate) places: Vec<Place>,
    /// Every string, by id.
    strs: String,
    spans: Vec<(u32, u32)>,
    /// The names (string ids), sorted.
    names: Vec<u32>,
    /// Name `i`'s files are `recs[recs_at[i]..recs_at[i + 1]]`.
    recs_at: Vec<u32>,
    recs: Vec<Rec>,
    pool: Vec<u16>,
    /// Name `i`'s users are `deps[deps_at[i]..deps_at[i + 1]]`: a
    /// name's index << 2 | its relation ([`RELATIONS`]).
    deps_at: Vec<u32>,
    deps: Vec<u32>,
}

/// A file of a name, as a listing has it.
pub(crate) struct PkgFile<'a> {
    pub(crate) version: &'a str,
    pub(crate) arch: &'a str,
    pub(crate) size: u64,
    pub(crate) filename: String,
    /// The places that list it.
    pub(crate) places: &'a [u16],
}

impl DebIndex {
    fn s(&self, id: u32) -> &str {
        let (at, len) = self.spans[id as usize];
        &self.strs[at as usize..(at + len) as usize]
    }

    /// How many names it has.
    pub(crate) fn len(&self) -> usize {
        self.names.len()
    }

    pub(crate) fn name(&self, i: usize) -> &str {
        self.s(self.names[i])
    }

    /// The index of name `name`.
    pub(crate) fn find(&self, name: &str) -> Option<usize> {
        self.names.binary_search_by(|id| self.s(*id).cmp(name)).ok()
    }

    /// The names that hold `part` (any case), in order.
    pub(crate) fn matching<'a>(&'a self, part: &'a str) -> impl Iterator<Item = usize> + 'a {
        let part = part.trim().to_lowercase();
        (0..self.len()).filter(move |i| {
            let n = self.name(*i);
            part.is_empty() || n.contains(&part) || n.to_lowercase().contains(&part)
        })
    }

    /// Name `i`'s files, newest version first.
    pub(crate) fn files(&self, i: usize) -> impl Iterator<Item = PkgFile<'_>> + '_ {
        let (a, b) = (self.recs_at[i] as usize, self.recs_at[i + 1] as usize);
        self.recs[a..b].iter().map(move |r| {
            let n = self.pool[r.places as usize] as usize;
            let at = r.places as usize + 1;
            let (version, arch) = (self.s(r.version), self.s(r.arch));
            let filename = if r.file & WHOLE != 0 {
                self.s(r.file & !WHOLE).to_string()
            } else {
                format!(
                    "{}{}",
                    self.s(r.file),
                    base_name(self.name(i), version, arch)
                )
            };
            PkgFile {
                version,
                arch,
                size: r.size,
                filename,
                places: &self.pool[at..at + n],
            }
        })
    }

    /// The dists name `i` is in, in the order of the places.
    pub(crate) fn dists_of(&self, i: usize) -> Vec<&str> {
        let mut on: Vec<u16> = self.files(i).flat_map(|f| f.places.to_vec()).collect();
        on.sort_unstable();
        on.dedup();
        let mut out: Vec<&str> = Vec::new();
        for p in on {
            let d = self.places[p as usize].dist.as_str();
            if !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }

    /// The names whose relations name name `i`: their index and the
    /// strongest relation that does.
    pub(crate) fn used_by(&self, i: usize) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        let (a, b) = (self.deps_at[i] as usize, self.deps_at[i + 1] as usize);
        self.deps[a..b]
            .iter()
            .map(|d| ((d >> 2) as usize, RELATIONS[(d & 3) as usize]))
    }

    /// The place of `dist`, `comp`, `arch`.
    pub(crate) fn place(&self, dist: &str, comp: &str, arch: &str) -> Option<u16> {
        self.places
            .iter()
            .position(|p| p.dist == dist && p.comp == comp && p.arch == arch)
            .map(|p| p as u16)
    }

    /// Dists, components and architectures, as [`super::mirror_pkgs::tree_index`]
    /// reads them from the tree.
    pub(crate) fn tree_index(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut comps: Vec<String> = Vec::new();
        let mut archs: Vec<String> = Vec::new();
        for d in &self.dists {
            for c in &d.comps {
                if !comps.contains(c) {
                    comps.push(c.clone());
                }
            }
            for a in &d.archs {
                if !archs.contains(a) {
                    archs.push(a.clone());
                }
            }
        }
        comps.sort();
        archs.sort();
        let dists = self.dists.iter().map(|d| d.name.clone()).collect();
        (dists, comps, archs)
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

/// The tree's indexes and what they were read from as they are now:
/// (dists, places with each one's file, the files' stamps).
fn tree_now(tree: &Path) -> (Vec<Dist>, Vec<(Place, PathBuf)>, Vec<Source>) {
    let mut sources = Vec::new();
    let stamp = |p: &Path| -> Option<Source> {
        let m = std::fs::metadata(p).ok()?;
        let t = m
            .modified()
            .ok()?
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_nanos() as u64;
        let rel = p.strip_prefix(tree).ok()?.to_string_lossy().into_owned();
        Some((rel, t, m.len()))
    };
    let mut dists = Vec::new();
    for d in super::mirror_pkgs::dist_names(tree) {
        let dir = tree.join("dists").join(&d);
        let (head, from) = release_head(&dir);
        sources.extend(from.as_deref().and_then(stamp));
        let field = |k: &str| {
            head.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix(':'))
                .map(|v| v.trim().to_string())
                .unwrap_or_default()
        };
        let list = |k: &str| -> Vec<String> {
            let mut v: Vec<String> = Vec::new();
            for x in field(k).split_whitespace() {
                // "updates/main" in Debian's security Release: the dir name.
                let x = x.rsplit('/').next().unwrap_or(x).to_string();
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            v
        };
        dists.push(Dist {
            comps: list("Components"),
            archs: list("Architectures"),
            origin: field("Origin"),
            label: field("Label"),
            valid_until: !field("Valid-Until").is_empty(),
            named: pkgpod_deb::format::release_named(head.as_bytes()),
            name: d,
        });
    }
    let mut places = Vec::new();
    for (d, c, a) in super::mirror_pkgs::kept_indexes(tree) {
        let at = tree
            .join("dists")
            .join(&d)
            .join(&c)
            .join(format!("binary-{a}"));
        let Some(file) = ["Packages.xz", "Packages.gz", "Packages"]
            .iter()
            .map(|f| at.join(f))
            .find(|p| p.is_file())
        else {
            continue;
        };
        sources.extend(stamp(&file));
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

/// What a listing is made of, as it is read.
#[derive(Default)]
struct Builder {
    strs: String,
    spans: Vec<(u32, u32)>,
    ids: HashMap<Box<str>, u32>,
    /// A file's (name, version, arch, file, size): its places.
    recs: HashMap<(u32, u32, u32, u32, u64), Vec<u16>>,
    /// (name named, name naming): the strongest relation.
    edges: HashMap<(u32, u32), u8>,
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
                if let Some(f) = p.last_rel {
                    p.rels.push((f, line.to_string()));
                }
                continue;
            }
            p.last_rel = None;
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
                        p.last_rel = Some(f as u8);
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
        let file = match p.filename.rsplit_once('/') {
            Some((dir, base)) if base == base_name(&p.name, &p.version, &p.arch) => {
                self.intern(&format!("{dir}/"))
            }
            _ => self.intern(&p.filename) | WHOLE,
        };
        let on = self
            .recs
            .entry((name, version, arch, file, p.size))
            .or_default();
        if !on.contains(&place) {
            on.push(place);
        }
        for (f, text) in &p.rels {
            for n in relation_names(text) {
                if n == p.name {
                    continue;
                }
                let target = self.intern(n);
                let e = self.edges.entry((target, name)).or_insert(*f);
                *e = (*e).min(*f);
            }
        }
    }

    /// The listing of what was read.
    fn finish(self, dists: Vec<Dist>, places: Vec<Place>, sources: Vec<Source>) -> DebIndex {
        let mut out = DebIndex {
            dists,
            places,
            sources,
            ..DebIndex::default()
        };
        // Its strings anew, only those it keeps.
        let mut ids: HashMap<u32, u32> = HashMap::new();
        let mut keep = |out: &mut DebIndex, b: &Builder, id: u32| -> u32 {
            *ids.entry(id).or_insert_with(|| {
                let s = b.s(id);
                out.spans.push((out.strs.len() as u32, s.len() as u32));
                out.strs.push_str(s);
                (out.spans.len() - 1) as u32
            })
        };
        let mut names: Vec<u32> = self.recs.keys().map(|k| k.0).collect();
        names.sort_unstable();
        names.dedup();
        names.sort_by(|a, b| self.s(*a).cmp(self.s(*b)));
        let index_of: HashMap<u32, u32> = names
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, i as u32))
            .collect();
        let mut recs: Vec<_> = self.recs.iter().collect();
        recs.sort_by(|(a, _), (b, _)| {
            index_of[&a.0]
                .cmp(&index_of[&b.0])
                .then_with(|| pkgpod_deb::version::compare(self.s(b.1), self.s(a.1)))
                .then_with(|| self.s(a.2).cmp(self.s(b.2)))
                .then_with(|| a.3.cmp(&b.3))
        });
        for id in &names {
            let kept = keep(&mut out, &self, *id);
            out.names.push(kept);
        }
        let mut at = 0usize;
        for (i, _) in names.iter().enumerate() {
            out.recs_at.push(out.recs.len() as u32);
            while at < recs.len() && index_of[&recs[at].0.0] as usize == i {
                let ((_, version, arch, file, size), on) = recs[at];
                let mut on = on.clone();
                on.sort_unstable();
                let places = out.pool.len() as u32;
                out.pool.push(on.len() as u16);
                out.pool.extend(on);
                let version = keep(&mut out, &self, *version);
                let arch = keep(&mut out, &self, *arch);
                let file = keep(&mut out, &self, file & !WHOLE) | (file & WHOLE);
                out.recs.push(Rec {
                    size: *size,
                    version,
                    arch,
                    file,
                    places,
                });
                at += 1;
            }
        }
        out.recs_at.push(out.recs.len() as u32);
        // Who names each name: only names it has.
        let mut edges: Vec<(u32, u32, u8)> = self
            .edges
            .iter()
            .filter_map(|((t, d), f)| Some((*index_of.get(t)?, index_of[d], *f)))
            .collect();
        edges.sort_unstable();
        let mut at = 0usize;
        for i in 0..names.len() as u32 {
            out.deps_at.push(out.deps.len() as u32);
            while at < edges.len() && edges[at].0 == i {
                out.deps.push((edges[at].1 << 2) | u32::from(edges[at].2));
                at += 1;
            }
        }
        out.deps_at.push(out.deps.len() as u32);
        out
    }
}

#[derive(Default)]
struct Para {
    name: String,
    version: String,
    arch: String,
    size: u64,
    filename: String,
    rels: Vec<(u8, String)>,
    last_rel: Option<u8>,
}

/// The listing of a deb mirror's received `tree`, read now; None once
/// `cancel` is set. An index that does not read is a place not read
/// (its error, which names server paths, logged).
pub(crate) fn build(repo: i64, tree: &Path, cancel: &AtomicBool) -> Option<DebIndex> {
    let (dists, found, sources) = tree_now(tree);
    let mut b = Builder::default();
    let mut places = Vec::new();
    for (i, (mut place, file)) in found.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let ext = match file.extension().and_then(|e| e.to_str()) {
            Some("xz") => "xz",
            Some("gz") => "gz",
            _ => "",
        };
        let text = std::fs::read(&file)
            .map_err(|e| e.to_string())
            .and_then(|d| pkgpod_mirror::release::decompress(ext, &d).map_err(|e| e.to_string()));
        match text {
            Ok(text) => b.read(&text, i as u16),
            Err(e) => {
                tracing::warn!("{}: {e}", file.display());
                place.read = false;
            }
        }
        places.push(place);
    }
    let mut out = b.finish(dists, places, sources);
    out.repo = repo;
    out.built = pkgpod_base::now();
    Some(out)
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

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn u(&mut self) -> Option<u64> {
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

    /// A count of things at least a byte each: no more than are left.
    fn n(&mut self) -> Option<usize> {
        let n = self.u()? as usize;
        (n <= self.b.len() - self.at).then_some(n)
    }

    fn s(&mut self) -> Option<&'a str> {
        let n = self.n()?;
        let s = std::str::from_utf8(&self.b[self.at..self.at + n]).ok()?;
        self.at += n;
        Some(s)
    }
}

impl DebIndex {
    fn write(&self) -> Vec<u8> {
        let mut o = MAGIC.to_vec();
        put_u(&mut o, self.repo as u64);
        put_u(&mut o, self.built as u64);
        put_u(&mut o, self.sources.len() as u64);
        for (p, t, n) in &self.sources {
            put_s(&mut o, p);
            put_u(&mut o, *t);
            put_u(&mut o, *n);
        }
        put_u(&mut o, self.dists.len() as u64);
        for d in &self.dists {
            put_s(&mut o, &d.name);
            for list in [&d.comps, &d.archs] {
                put_u(&mut o, list.len() as u64);
                for x in list {
                    put_s(&mut o, x);
                }
            }
            put_s(&mut o, &d.origin);
            put_s(&mut o, &d.label);
            put_u(&mut o, u64::from(d.valid_until) | (u64::from(d.named) << 1));
        }
        put_u(&mut o, self.places.len() as u64);
        for p in &self.places {
            put_s(&mut o, &p.dist);
            put_s(&mut o, &p.comp);
            put_s(&mut o, &p.arch);
            put_u(&mut o, u64::from(p.read));
        }
        put_u(&mut o, self.spans.len() as u64);
        for id in 0..self.spans.len() as u32 {
            put_s(&mut o, self.s(id));
        }
        put_u(&mut o, self.names.len() as u64);
        for i in 0..self.names.len() {
            put_u(&mut o, u64::from(self.names[i]));
            let (a, b) = (self.recs_at[i] as usize, self.recs_at[i + 1] as usize);
            put_u(&mut o, (b - a) as u64);
            for r in &self.recs[a..b] {
                put_u(&mut o, u64::from(r.version));
                put_u(&mut o, u64::from(r.arch));
                put_u(&mut o, u64::from(r.file));
                put_u(&mut o, r.size);
                let n = self.pool[r.places as usize] as usize;
                put_u(&mut o, n as u64);
                for p in &self.pool[r.places as usize + 1..][..n] {
                    put_u(&mut o, u64::from(*p));
                }
            }
            let (a, b) = (self.deps_at[i] as usize, self.deps_at[i + 1] as usize);
            put_u(&mut o, (b - a) as u64);
            let mut last = 0u32;
            for d in &self.deps[a..b] {
                // By the name naming it, in order: the step from the last.
                put_u(&mut o, (u64::from((d >> 2) - last) << 2) | u64::from(d & 3));
                last = d >> 2;
            }
        }
        o
    }

    /// A listing as [`DebIndex::write`] wrote it; None for anything else.
    fn read(b: &[u8]) -> Option<DebIndex> {
        let mut r = Reader {
            b: b.strip_prefix(MAGIC)?,
            at: 0,
        };
        let mut x = DebIndex {
            repo: r.u()? as i64,
            built: r.u()? as i64,
            ..DebIndex::default()
        };
        for _ in 0..r.n()? {
            x.sources.push((r.s()?.to_string(), r.u()?, r.u()?));
        }
        for _ in 0..r.n()? {
            let name = r.s()?.to_string();
            let mut lists = [Vec::new(), Vec::new()];
            for l in &mut lists {
                for _ in 0..r.n()? {
                    l.push(r.s()?.to_string());
                }
            }
            let [comps, archs] = lists;
            let (origin, label) = (r.s()?.to_string(), r.s()?.to_string());
            let flags = r.u()?;
            x.dists.push(Dist {
                name,
                comps,
                archs,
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
        let strings = r.n()?;
        for _ in 0..strings {
            let s = r.s()?;
            x.spans.push((x.strs.len() as u32, s.len() as u32));
            x.strs.push_str(s);
        }
        let id = |v: u64| (v < strings as u64).then_some(v as u32);
        let names = r.n()?;
        for _ in 0..names {
            x.names.push(id(r.u()?)?);
            x.recs_at.push(x.recs.len() as u32);
            for _ in 0..r.n()? {
                let (version, arch) = (id(r.u()?)?, id(r.u()?)?);
                let file = r.u()?;
                let file = id(file & !u64::from(WHOLE))? | (file as u32 & WHOLE);
                let size = r.u()?;
                let places = x.pool.len() as u32;
                let n = r.n()?;
                x.pool.push(u16::try_from(n).ok()?);
                for _ in 0..n {
                    let p = r.u()?;
                    (p < x.places.len() as u64).then_some(())?;
                    x.pool.push(p as u16);
                }
                x.recs.push(Rec {
                    size,
                    version,
                    arch,
                    file,
                    places,
                });
            }
            x.deps_at.push(x.deps.len() as u32);
            let mut last = 0u64;
            for _ in 0..r.n()? {
                let d = r.u()?;
                last += d >> 2;
                (last < names as u64).then_some(())?;
                x.deps.push(((last as u32) << 2) | (d & 3) as u32);
            }
        }
        x.recs_at.push(x.recs.len() as u32);
        x.deps_at.push(x.deps.len() as u32);
        // Sorted, as found by name.
        x.names
            .windows(2)
            .all(|w| x.s(w[0]) < x.s(w[1]))
            .then_some(x)
    }
}

/// Where mirror `r`'s listing is kept.
fn path_of(r: &RepoInfo) -> PathBuf {
    r.storage_path.join("state").join(&r.name).join(FILE)
}

/// Writes `x` where `r`'s listing is kept, whole or not at all.
fn put(r: &RepoInfo, x: &DebIndex) -> std::io::Result<usize> {
    let path = path_of(r);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let bytes = x.write();
    let tmp = path.with_extension(format!("tmp-{}", pkgpod_base::random_hex(4)));
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(bytes.len())
}

// ---- kept in memory, made when needed ----

/// Listings read, the last few kept while their files are unchanged:
/// one a mirror, by its id.
const KEPT: usize = 4;

type Stamp = (PathBuf, SystemTime, u64);

/// Listings read: (repository id, their file as read, them).
type Kept = Mutex<Vec<(i64, Stamp, Arc<DebIndex>)>>;

fn kept() -> &'static Kept {
    static C: OnceLock<Kept> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Vec::new()))
}

/// Mirror `r`'s listing as last written, if it has one of its own.
/// Blocking: it reads a file.
fn load(r: &RepoInfo) -> Option<Arc<DebIndex>> {
    let path = path_of(r);
    let m = std::fs::metadata(&path).ok()?;
    let st = (
        path.clone(),
        m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        m.len(),
    );
    {
        let mut g = kept().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = g.iter().position(|(id, s, _)| *id == r.id && *s == st) {
            let hit = g.remove(i);
            let x = hit.2.clone();
            g.push(hit);
            return Some(x);
        }
    }
    let x = DebIndex::read(&std::fs::read(&path).ok()?).filter(|x| x.repo == r.id)?;
    let x = Arc::new(x);
    let mut g = kept().lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|(id, _, _)| *id != r.id);
    if g.len() >= KEPT {
        g.remove(0);
    }
    g.push((r.id, st, x.clone()));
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
pub(crate) fn listing(app: &App, r: &RepoInfo) -> Option<Arc<DebIndex>> {
    if r.kind != Kind::Mirror || r.format != "deb" {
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
                if let Some(x) = build(r2.id, &r2.tree_dir(), &never)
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

/// At a sync's end, whatever came of it: deb mirror `r`'s listing read
/// again where the indexes it was read from changed (or it has none).
/// Not once `cancel` is set; never the sync's failure.
pub(crate) fn refresh(r: &RepoInfo, cancel: &AtomicBool, log: &(dyn Fn(&str) + Sync)) {
    if r.kind != Kind::Mirror || r.format != "deb" || cancel.load(Ordering::Relaxed) {
        return;
    }
    let _one = one_at_a_time();
    let tree = r.tree_dir();
    if let Some(x) = load(r)
        && x.sources == tree_now(&tree).2
    {
        return;
    }
    let t = std::time::Instant::now();
    let Some(x) = build(r.id, &tree, cancel) else {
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

    /// A tree of two dists and two architectures: an `all` package and a
    /// version shared between dists are one file, listed at each place.
    fn tree(d: &Path) {
        let rel = "Origin: Acme\nSuite: stable\nValid-Until: Sat, 01 Jan 2099 00:00:00 UTC\nComponents: main\nArchitectures: amd64 arm64\n";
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
    /// who names it, and what How to install needs of each dist; as
    /// written, it reads back the same.
    #[test]
    fn a_listing_has_names_files_places_and_users() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path());
        let never = AtomicBool::new(false);
        let x = build(7, d.path(), &never).unwrap();
        let back = DebIndex::read(&x.write()).unwrap();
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
                    let (v, a, n) = (f.version.to_string(), f.arch.to_string(), f.filename);
                    (v, a, n, f.places.to_vec())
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
            let one: Vec<Vec<u16>> = x.files(data).map(|f| f.places.to_vec()).collect();
            assert_eq!(one, [vec![0, 1, 2]]);
            assert_eq!(x.dists_of(data), ["next", "stable"]);
            let tool = x.find("tool").unwrap();
            assert_eq!(
                x.files(tool).next().unwrap().filename,
                "pool/main/t/tool/tool_2.0_amd64.deb"
            );
            // Who names each, by the strongest relation; a folded one
            // read whole; a name it has not (acme, libc-bin) is none.
            let users = |n: &str| -> Vec<(String, &str)> {
                x.used_by(x.find(n).unwrap())
                    .map(|(i, rel)| (x.name(i).to_string(), rel))
                    .collect()
            };
            assert_eq!(
                users("libc6"),
                [("hello".into(), "Depends"), ("tool".into(), "Recommends")]
            );
            assert_eq!(
                users("hello-data"),
                [("hello".into(), "Depends"), ("tool".into(), "Recommends")]
            );
            assert_eq!(users("hello"), [("tool".into(), "Recommends")]);
            assert!(users("tool").is_empty());
            assert_eq!(x.find("acme"), None);
            let stable = &x.dists[1];
            assert_eq!(
                (
                    stable.name.as_str(),
                    stable.origin.as_str(),
                    stable.label.as_str()
                ),
                ("stable", "Acme", "")
            );
            assert!(stable.valid_until && stable.named);
            assert_eq!(stable.archs, ["amd64", "arm64"]);
            assert!(!x.dists[0].named && !x.dists[0].valid_until);
            let m: Vec<&str> = x.matching("HELLO").map(|i| x.name(i)).collect();
            assert_eq!(m, ["hello", "hello-data"]);
        }
    }

    /// An index that does not read is a place not read, the others
    /// listed; a listing written for one repository id, or cut short,
    /// is none.
    #[test]
    fn a_listing_reads_what_it_can_and_only_its_own() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path());
        std::fs::remove_file(d.path().join("dists/stable/main/binary-arm64/Packages")).unwrap();
        write(
            d.path(),
            "dists/stable/main/binary-arm64/Packages.xz",
            "not xz",
        );
        let never = AtomicBool::new(false);
        let x = build(7, d.path(), &never).unwrap();
        let read: Vec<bool> = x.places.iter().map(|p| p.read).collect();
        assert_eq!(read, [true, true, false]);
        assert!(x.find("hello").is_some());
        let bytes = x.write();
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            assert!(DebIndex::read(&bytes[..cut]).is_none(), "{cut}");
        }
        let stopped = AtomicBool::new(true);
        assert!(build(7, d.path(), &stopped).is_none());
    }

    /// A sync's end reads the listing again only where an index it was
    /// read from changed; a mirror made again under the name lists
    /// nothing of the one before.
    #[test]
    fn a_listing_is_read_again_when_its_indexes_change() {
        let d = tempfile::tempdir().unwrap();
        let mut r = RepoInfo {
            id: 3,
            name: "dm".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: "main".into(),
            storage_path: d.path().to_path_buf(),
            settings: serde_json::json!({}),
            current: None,
            created: 0,
        };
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
}
