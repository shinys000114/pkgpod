// SPDX-License-Identifier: AGPL-3.0-only

//! Whether the packages of a dist find what they depend on.
//!
//! A change of a hosted repository is checked as it would make a version
//! (its plan, an upload): each dist it touches, the `Depends` and
//! `Pre-Depends` of its binary packages, against the packages of that
//! dist (all its components) and of the dists the setting `deps_from`
//! names (`repo` reads the dist of the same name there, `repo/dist`
//! that one): a mirror's indexes as its Release lists them, a hosted
//! repository's current version. What is found is kept with the version
//! (`checks.deps`); the problems the change adds are warnings, which
//! refuse it with `deps_check=block`.
//!
//! The rules are apt's for one client architecture: an alternative
//! (`a | b`) is met by a package of that name, or one that provides it
//! (an unversioned `Provides` meets only an unversioned need; a
//! versioned one, `= v`, is compared), of the dist's architecture or
//! `all`; `name:any` needs one that is `Multi-Arch: allowed`, and
//! `name:<arch>` one of that architecture. An alternative an
//! architecture list (`[amd64 !arm64]`) leaves out does not count, and a
//! need whose alternatives are all left out is met. An `all` package is
//! met if it is on any of the dist's architectures. Not checked:
//! `Recommends`, `Conflicts`, `Breaks`, source packages' build needs,
//! and whether what meets a need can itself be installed.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::sync::{Arc, Mutex};

use pkgpod_base::Digest;
use pkgpod_engine::tree::Edit;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{CheckCx, Checked, Engine, Error, Kind, RepoInfo, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::version::compare;

/// A version relation of a need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
}

impl Op {
    /// The relation at the start of `s`, and the rest. The old `<` and
    /// `>` mean `<=` and `>=`.
    fn parse(s: &str) -> Option<(Op, &str)> {
        for (t, op) in [
            ("<<", Op::Lt),
            ("<=", Op::Le),
            (">>", Op::Gt),
            (">=", Op::Ge),
            ("=", Op::Eq),
            ("<", Op::Le),
            (">", Op::Ge),
        ] {
            if let Some(rest) = s.strip_prefix(t) {
                return Some((op, rest));
            }
        }
        None
    }

    fn holds(self, o: Ordering) -> bool {
        match self {
            Op::Lt => o == Ordering::Less,
            Op::Le => o != Ordering::Greater,
            Op::Eq => o == Ordering::Equal,
            Op::Ge => o != Ordering::Less,
            Op::Gt => o == Ordering::Greater,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Op::Lt => "<<",
            Op::Le => "<=",
            Op::Eq => "=",
            Op::Ge => ">=",
            Op::Gt => ">>",
        }
    }
}

/// One alternative of a need: `name[:qualifier] [(op version)]
/// [[arch ...]]` (build profiles, `<...>`, are left out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alt {
    pub name: String,
    /// `any`, `native` or an architecture.
    pub qual: Option<String>,
    pub rel: Option<(Op, String)>,
    /// The architectures it is for (`amd64`) or not for (`!arm64`).
    pub archs: Vec<String>,
}

impl Alt {
    /// Whether it counts on architecture `arch` (none: any).
    fn applies(&self, arch: Option<&str>) -> bool {
        let Some(arch) = arch else {
            return true;
        };
        if self.archs.is_empty() {
            return true;
        }
        let (not, yes): (Vec<&String>, Vec<&String>) =
            self.archs.iter().partition(|a| a.starts_with('!'));
        if !yes.is_empty() {
            return yes.iter().any(|a| *a == arch);
        }
        !not.iter().any(|a| &a[1..] == arch)
    }
}

impl std::fmt::Display for Alt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)?;
        if let Some(q) = &self.qual {
            write!(f, ":{q}")?;
        }
        if let Some((op, v)) = &self.rel {
            write!(f, " ({} {v})", op.as_str())?;
        }
        if !self.archs.is_empty() {
            write!(f, " [{}]", self.archs.join(" "))?;
        }
        Ok(())
    }
}

/// A need as written again: its alternatives with ` | `.
pub fn need_text(group: &[Alt]) -> String {
    group
        .iter()
        .map(Alt::to_string)
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The needs of a relation field (`Depends`), each a list of
/// alternatives. What does not read is left out, a need with it: no
/// need is made up.
pub fn parse_relations(text: &str) -> Vec<Vec<Alt>> {
    let mut out = Vec::new();
    for group in text.split(',') {
        if group.trim().is_empty() {
            continue;
        }
        let alts: Option<Vec<Alt>> = group.split('|').map(parse_alt).collect();
        if let Some(alts) = alts.filter(|a| !a.is_empty()) {
            out.push(alts);
        }
    }
    out
}

fn parse_alt(s: &str) -> Option<Alt> {
    let s = s.trim();
    let end = s
        .find(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | '<'))
        .unwrap_or(s.len());
    let (word, mut rest) = (&s[..end], s[end..].trim_start());
    let (name, qual) = match word.split_once(':') {
        Some((n, q)) => (n, Some(q.to_string()).filter(|q| !q.is_empty())),
        None => (word, None),
    };
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_');
    if name.is_empty() || !name.chars().all(ok) {
        return None;
    }
    let mut rel = None;
    if let Some(r) = rest.strip_prefix('(') {
        let close = r.find(')')?;
        let (op, v) = Op::parse(r[..close].trim())?;
        let v = v.trim();
        if v.is_empty() || v.contains(char::is_whitespace) {
            return None;
        }
        rel = Some((op, v.to_string()));
        rest = r[close + 1..].trim_start();
    }
    let mut archs = Vec::new();
    if let Some(r) = rest.strip_prefix('[') {
        let close = r.find(']')?;
        archs = r[..close].split_whitespace().map(String::from).collect();
    }
    Some(Alt {
        name: name.to_string(),
        qual,
        rel,
        archs,
    })
}

/// `Multi-Arch:` as the resolver reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiArch {
    No,
    Same,
    Foreign,
    Allowed,
}

impl MultiArch {
    fn parse(s: &str) -> MultiArch {
        match s.trim() {
            "same" => MultiArch::Same,
            "foreign" => MultiArch::Foreign,
            "allowed" => MultiArch::Allowed,
            _ => MultiArch::No,
        }
    }
}

/// A binary package as the resolver sees it.
#[derive(Debug, Clone)]
pub struct Pkg {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub multi_arch: MultiArch,
    /// What it provides: a name, with a version where it says one
    /// (`= v`).
    pub provides: Vec<(String, Option<String>)>,
    /// `Pre-Depends` and `Depends`, one relation text (empty for a
    /// package of an index read for what it offers).
    pub depends: String,
}

/// The fields of one paragraph that the resolver reads, continuation
/// lines joined.
fn wanted(text: &str, depends: bool) -> Option<Pkg> {
    let mut f: BTreeMap<&str, String> = BTreeMap::new();
    let mut cur: Option<&str> = None;
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(k) = cur
                && let Some(v) = f.get_mut(k)
            {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        cur = None;
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = [
            "Package",
            "Version",
            "Architecture",
            "Multi-Arch",
            "Provides",
            "Depends",
            "Pre-Depends",
        ]
        .into_iter()
        .find(|w| w.eq_ignore_ascii_case(k));
        if let Some(k) = k {
            f.insert(k, v.trim().to_string());
            cur = Some(k);
        }
    }
    let provides = f
        .get("Provides")
        .map(|p| {
            parse_relations(p)
                .into_iter()
                .filter_map(|g| g.into_iter().next())
                .map(|a| {
                    let v = a.rel.filter(|(op, _)| *op == Op::Eq).map(|(_, v)| v);
                    (a.name, v)
                })
                .collect()
        })
        .unwrap_or_default();
    let depends = if depends {
        [f.get("Pre-Depends"), f.get("Depends")]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        String::new()
    };
    Some(Pkg {
        name: f.remove("Package")?,
        version: f.remove("Version")?,
        arch: f.remove("Architecture")?,
        multi_arch: MultiArch::parse(f.get("Multi-Arch").map_or("", |s| s.as_str())),
        provides,
        depends,
    })
}

/// A package's control paragraph, its needs read.
pub fn control_pkg(control: &str) -> Option<Pkg> {
    wanted(control, true)
}

/// The packages of a `Packages` index, for what they offer (their own
/// needs are not read).
pub fn parse_packages(text: &str) -> Vec<Pkg> {
    let mut out = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    // Paragraphs end at an empty line.
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let blank = !at_end && bytes[i] == b'\n' && (i == start || bytes[i - 1] == b'\n');
        if at_end || blank {
            let para = &text[start..i];
            if !para.trim().is_empty()
                && let Some(p) = wanted(para, false)
            {
                out.push(p);
            }
            start = i + 1;
        }
        i += 1;
    }
    out
}

/// One package that may meet a need: a package of that name, or one
/// that provides it.
#[derive(Debug, Clone, Copy)]
struct Cand<'a> {
    /// The package's version, or the version it provides the name at;
    /// none: provided without one.
    version: Option<&'a str>,
    arch: &'a str,
    multi_arch: MultiArch,
}

/// The packages a client of one architecture sees, by the names they
/// meet.
#[derive(Default)]
struct Universe<'a> {
    names: HashMap<&'a str, Vec<Cand<'a>>>,
}

impl<'a> Universe<'a> {
    fn add(&mut self, p: &'a Pkg) {
        self.names.entry(&p.name).or_default().push(Cand {
            version: Some(&p.version),
            arch: &p.arch,
            multi_arch: p.multi_arch,
        });
        for (n, v) in &p.provides {
            self.names.entry(n).or_default().push(Cand {
                version: v.as_deref(),
                arch: &p.arch,
                multi_arch: p.multi_arch,
            });
        }
    }

    /// Whether alternative `a` is met for a package of architecture
    /// `arch` (none: any).
    fn meets(&self, a: &Alt, arch: Option<&str>) -> bool {
        let Some(cands) = self.names.get(a.name.as_str()) else {
            return false;
        };
        cands.iter().any(|c| {
            let version_ok = match (&a.rel, c.version) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some((op, want)), Some(v)) => op.holds(compare(v, want)),
            };
            let arch_ok = match a.qual.as_deref() {
                // Of any architecture, where it says it may be.
                Some("any") => c.multi_arch == MultiArch::Allowed,
                // Of the package's own (or none), or one that says any
                // architecture's will do.
                None | Some("native") => arch.is_none_or(|x| {
                    c.arch == x || c.arch == "all" || c.multi_arch == MultiArch::Foreign
                }),
                Some(q) => c.arch == q || c.arch == "all",
            };
            version_ok && arch_ok
        })
    }
}

/// A need of a package that nothing meets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Missing {
    pub package: String,
    pub version: String,
    pub arch: String,
    /// The need as written again (its alternatives).
    pub needs: String,
}

/// What the check of one dist found, as a version keeps it: how many
/// needs nothing meets, the first [`MAX_KEPT`] of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DistFound {
    /// Its binary packages.
    pub packages: usize,
    /// How many needs nothing meets.
    #[serde(default)]
    pub unmet: usize,
    /// The first of them, in order.
    pub missing: Vec<Missing>,
    /// The dists of `deps_from` read for it (`repo/dist`): who may not
    /// read one is not shown what it meets ([`DistFound::missing`]
    /// says).
    #[serde(default)]
    pub from: Vec<String>,
}

/// Unmet needs a version keeps of each dist at most
/// ([`DistFound::missing`]); the others are counted.
pub const MAX_KEPT: usize = 20;

/// The needs of `pkgs` (of a dist publishing `archs`; empty: of
/// architecture-independent packages alone) that neither they nor
/// `from` (the indexes of the dists `deps_from` names) meet.
pub fn unmet(pkgs: &[Pkg], from: &[Arc<Vec<Pkg>>], archs: &[String]) -> Vec<Missing> {
    let archs: Vec<Option<&str>> = if archs.is_empty() {
        vec![None]
    } else {
        archs.iter().map(|a| Some(a.as_str())).collect()
    };
    // One for every architecture: a need names its package's
    // architecture, or another (`:arm64`, a Multi-Arch: foreign one).
    let mut u = Universe::default();
    for p in pkgs.iter().chain(from.iter().flat_map(|f| f.iter())) {
        u.add(p);
    }
    let mut out = BTreeSet::new();
    for p in pkgs {
        if p.depends.is_empty() {
            continue;
        }
        // An `all` package is met on any of the dist's architectures;
        // another on its own (one the dist does not publish: not
        // published, not checked).
        let on: Vec<Option<&str>> = archs
            .iter()
            .copied()
            .filter(|a| p.arch == "all" || a.is_none_or(|a| a == p.arch))
            .collect();
        if on.is_empty() {
            continue;
        }
        for group in parse_relations(&p.depends) {
            let met = on.iter().any(|a| {
                let alts: Vec<&Alt> = group.iter().filter(|x| x.applies(*a)).collect();
                alts.is_empty() || alts.iter().any(|x| u.meets(x, *a))
            });
            if !met {
                out.insert(Missing {
                    package: p.name.clone(),
                    version: p.version.clone(),
                    arch: p.arch.clone(),
                    needs: need_text(&group),
                });
            }
        }
    }
    out.into_iter().collect()
}

// ---- indexes of other repositories ----

/// Packages held at most by the indexes kept read, all together.
const KEPT_PACKAGES: usize = 500_000;

/// Indexes read, by their sha256 (as a Release lists it, or as a
/// version's tree holds it), the last used last.
static INDEXES: Mutex<Vec<(String, Arc<Vec<Pkg>>)>> = Mutex::new(Vec::new());

/// An index read, or why it was not.
type Got = std::result::Result<Arc<Vec<Pkg>>, String>;

/// The index of sha256 `sha`, read by `read` (its text) unless kept.
fn index(sha: &str, read: impl FnOnce() -> std::result::Result<String, String>) -> Got {
    {
        let mut kept = INDEXES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = kept.iter().position(|(s, _)| s == sha) {
            let hit = kept.remove(i);
            let pkgs = hit.1.clone();
            kept.push(hit);
            return Ok(pkgs);
        }
    }
    let pkgs = Arc::new(parse_packages(&read()?));
    let mut kept = INDEXES.lock().unwrap_or_else(|e| e.into_inner());
    kept.push((sha.to_string(), pkgs.clone()));
    while kept.len() > 1 && kept.iter().map(|(_, p)| p.len()).sum::<usize>() > KEPT_PACKAGES {
        kept.remove(0);
    }
    Ok(pkgs)
}

/// The most an index of another repository is read to, uncompressed:
/// a larger one is not read (the largest of Debian's are some tens of
/// MiB).
const MAX_UNPACKED: u64 = 512 << 20;

/// `bytes`, uncompressed as its name says, [`MAX_UNPACKED`] at most.
pub(crate) fn unpack(name: &str, bytes: Vec<u8>) -> std::result::Result<String, String> {
    unpack_at_most(name, bytes, MAX_UNPACKED)
}

/// [`unpack`], `max` bytes at most.
fn unpack_at_most(name: &str, bytes: Vec<u8>, max: u64) -> std::result::Result<String, String> {
    let big = || format!("{name}: larger than {max} bytes uncompressed");
    let mut out = String::new();
    let r = if name.ends_with(".xz") {
        crate::bounded::xz(&bytes[..])
            .map_err(|e| format!("{name}: {e}"))?
            .take(max + 1)
            .read_to_string(&mut out)
    } else if name.ends_with(".gz") {
        flate2::read::GzDecoder::new(&bytes[..])
            .take(max + 1)
            .read_to_string(&mut out)
    } else if bytes.len() as u64 > max {
        return Err(big());
    } else {
        return String::from_utf8(bytes).map_err(|e| format!("{name}: {e}"));
    };
    r.map_err(|e| format!("{name}: {e}"))?;
    if out.len() as u64 > max {
        return Err(big());
    }
    Ok(out)
}

/// Whether `p`, a path a Release names (a dist, an index under it), is
/// one under its directory: relative, no part of it empty, `.` or `..`.
pub(crate) fn safe_rel(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains(['\\', '\0'])
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// A dist `deps_from` names: `repo`, the checked dist's name there, or
/// `repo/dist`.
fn named(entry: &str, dist: &str) -> (String, String) {
    match entry.split_once('/') {
        Some((r, d)) if !d.is_empty() => (r.to_string(), d.to_string()),
        _ => (entry.trim_end_matches('/').to_string(), dist.to_string()),
    }
}

/// Checks a `deps_from` entry as it is set: `repo` or `repo/dist`, of
/// names a repository and a dist may have.
pub fn check_from(entry: &str) -> Result<()> {
    let (r, d) = named(entry, "x");
    pkgpod_engine::check_name("repository", &r)
        .and_then(|_| crate::format::check_name("dist", &d))
        .map_err(|_| {
            Error::Invalid(format!(
                "deps_from {entry:?}: give a repository (the same dist there) or repository/dist"
            ))
        })
}

/// One index of a dist `deps_from` names, as it was read.
pub(crate) enum Idx {
    Read(Arc<Vec<Pkg>>),
    /// It is there, but could not be read: why.
    Failed(String),
    /// None is there for an architecture the check reads: which.
    Absent(String),
}

impl From<Got> for Idx {
    fn from(g: Got) -> Idx {
        match g {
            Ok(i) => Idx::Read(i),
            Err(why) => Idx::Failed(why),
        }
    }
}

/// The indexes of dist `dist` of repository `r` for client
/// architectures `archs` (none: architecture-independent packages
/// alone, read with the first architecture `r` publishes), each read or
/// why not, and the architectures it has none of (`all` aside, which
/// many have none of); or why there are none.
fn indexes_of(
    engine: &Engine,
    r: &RepoInfo,
    dist: &str,
    archs: &[String],
) -> std::result::Result<Vec<Idx>, String> {
    if r.format != "deb" {
        return Err(format!("{} is a {} repository", r.name, r.format));
    }
    match r.kind {
        Kind::Mirror => mirror_indexes(r, dist, archs),
        Kind::Hosted => hosted_indexes(engine, r, dist, archs),
        k => Err(format!("{} is a {} repository", r.name, k.as_str())),
    }
}

/// The Release of a mirror's dist at `dir`: its Release file, or its
/// InRelease's text (the signature not checked: the sync did).
pub(crate) fn release_of(dir: &std::path::Path) -> Option<String> {
    match std::fs::read_to_string(dir.join("Release")) {
        Ok(t) => Some(t),
        Err(_) => std::fs::read(dir.join("InRelease"))
            .ok()
            .and_then(|ir| crate::verify::inrelease_text_unverified(&ir).ok()),
    }
}

/// The SHA256 lines of a Release, or its SHA512 lines where it has no
/// SHA256 table (Ubuntu's newest list SHA512 alone): path -> (hash,
/// size), the hash's length saying which ([`sum_of`]).
pub(crate) fn release_sums(text: &str) -> BTreeMap<String, (String, u64)> {
    let mut tables: [BTreeMap<String, (String, u64)>; 2] = Default::default();
    let (mut has_sha256, mut inside) = (false, None);
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            inside = ["SHA256:", "SHA512:"]
                .iter()
                .position(|t| line.trim_end() == *t);
            has_sha256 |= inside == Some(0);
            continue;
        }
        let Some(i) = inside else {
            continue;
        };
        let mut w = line.split_whitespace();
        if let (Some(sha), Some(size), Some(path)) = (w.next(), w.next(), w.next()) {
            tables[i].insert(
                path.to_string(),
                (sha.to_ascii_lowercase(), size.parse().unwrap_or(0)),
            );
        }
    }
    let [sha256, sha512] = tables;
    if has_sha256 { sha256 } else { sha512 }
}

/// The hash of `bytes` of the kind `sum` is ([`release_sums`]): its
/// SHA512 where `sum` is one (128 hex digits), else its sha256.
fn sum_of(sum: &str, bytes: &[u8]) -> String {
    use sha2::Digest as _;
    match sum.len() {
        128 => sha2::Sha512::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        _ => Digest::of(bytes).hex(),
    }
}

fn release_list(text: &str, field: &str) -> Vec<String> {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case(field)
        {
            return v.split_whitespace().map(String::from).collect();
        }
    }
    Vec::new()
}

/// The architectures read: `archs` and `all`; none given, the first
/// one `listed` (the Release's) has.
fn read_archs(archs: &[String], listed: &[String]) -> Vec<String> {
    let mut out: Vec<String> = archs.to_vec();
    if out.is_empty()
        && let Some(a) = listed.iter().find(|a| *a != "all" && *a != "source")
    {
        out.push(a.clone());
    }
    out.push("all".into());
    out
}

pub(crate) fn mirror_indexes(
    r: &RepoInfo,
    dist: &str,
    archs: &[String],
) -> std::result::Result<Vec<Idx>, String> {
    if !safe_rel(dist) {
        return Err(format!("{} has no dist {dist}", r.name));
    }
    let dir = r.tree_dir().join("dists").join(dist);
    let text = release_of(&dir).ok_or_else(|| format!("{} has no dist {dist}", r.name))?;
    let sums = release_sums(&text);
    let comps = release_list(&text, "Components");
    let mut out = Vec::new();
    for arch in read_archs(archs, &release_list(&text, "Architectures")) {
        let mut found = false;
        for comp in &comps {
            // The smallest form the Release lists that the tree has.
            for ext in [".xz", ".gz", ""] {
                let path = format!("{comp}/binary-{arch}/Packages{ext}");
                let Some((sha, _)) = sums.get(&path) else {
                    continue;
                };
                if !safe_rel(&path) || arch.contains('/') {
                    out.push(Idx::Failed(format!(
                        "{} {dist}: its Release names {path:?}, not a path under its dist",
                        r.name
                    )));
                    break;
                }
                let file = dir.join(&path);
                if !file.is_file() {
                    continue;
                }
                let read = || {
                    let bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
                    // Read in the middle of a sync: not what the
                    // Release says, so not kept under its sum.
                    if sum_of(sha, &bytes) != *sha {
                        return Err(format!("{path} changed since its Release"));
                    }
                    unpack(&path, bytes)
                };
                let got = index(sha, read).map_err(|e| format!("{} {dist}: {e}", r.name));
                out.push(got.into());
                found = true;
                break;
            }
        }
        if !found && arch != "all" {
            out.push(Idx::Absent(format!(
                "{} {dist} has no Packages for {arch}",
                r.name
            )));
        }
    }
    Ok(out)
}

fn hosted_indexes(
    engine: &Engine,
    r: &RepoInfo,
    dist: &str,
    archs: &[String],
) -> std::result::Result<Vec<Idx>, String> {
    let objs = engine.objects();
    let served = match engine.current(r) {
        Ok(Some(v)) => v.served(),
        _ => return Err(format!("{} has no versions", r.name)),
    };
    let top = format!("dists/{dist}");
    let Ok(Some(t)) = objs.dir(&served, &top) else {
        return Err(format!("{} has no dist {dist}", r.name));
    };
    let mut listed = BTreeSet::new();
    let mut comps = Vec::new();
    for (c, e) in t.iter() {
        if !e.is_dir() || c == "by-hash" {
            continue;
        }
        comps.push(c.clone());
        if let Ok(Some(ct)) = objs.dir(&served, &format!("{top}/{c}")) {
            for b in ct.keys() {
                if let Some(a) = b.strip_prefix("binary-") {
                    listed.insert(a.to_string());
                }
            }
        }
    }
    let listed: Vec<String> = listed.into_iter().collect();
    let store = r.store();
    let mut out = Vec::new();
    for a in read_archs(archs, &listed) {
        if a != "all" && !listed.contains(&a) {
            out.push(Idx::Absent(format!(
                "{} {dist} has no Packages for {a}",
                r.name
            )));
            continue;
        }
        for c in &comps {
            let path = format!("{top}/{c}/binary-{a}/Packages");
            if let Ok(Some(Entry::Blob { sha256, .. })) = objs.resolve(&served, &path) {
                let read =
                    || std::fs::read_to_string(store.path(&sha256)).map_err(|e| e.to_string());
                let got = index(&sha256.hex(), read).map_err(|e| format!("{path}: {e}"));
                out.push(got.into());
            }
        }
    }
    Ok(out)
}

// ---- the check of a change ----

/// The binary packages of dist `d` of state tree `root`.
fn dist_pkgs(cx: &CheckCx, root: &Digest, d: &str) -> Result<Vec<Pkg>> {
    let leaves = cx.engine.objects().walk(root, &format!("dists/{d}"))?;
    Ok(tree_pkgs(leaves).into_iter().map(|(_, _, p)| p).collect())
}

/// The binary packages of `leaves` (of a deb state tree, as a walk
/// gives them), with their paths and entries.
pub fn tree_pkgs(leaves: Vec<(String, Entry)>) -> Vec<(String, Entry, Pkg)> {
    let mut out = Vec::new();
    for (path, e) in leaves {
        if crate::format::split_pkg_path(&path).is_none() {
            continue;
        }
        if let Some((_, _, m)) = crate::format::pkg_meta(&e)
            && let Some(p) = control_pkg(&m.control)
        {
            out.push((path, e, p));
        }
    }
    out
}

/// The architectures dist `d` publishes: those it names, else those of
/// its packages (none: only architecture-independent ones).
fn dist_archs(def: &crate::format::DistDef, pkgs: &[Pkg]) -> Vec<String> {
    if !def.architectures.is_empty() {
        return def.architectures.clone();
    }
    let set: BTreeSet<&str> = pkgs
        .iter()
        .map(|p| p.arch.as_str())
        .filter(|a| *a != "all")
        .collect();
    set.into_iter().map(String::from).collect()
}

/// The dists of state tree `root`.
fn dists_of(cx: &CheckCx, root: Digest) -> Result<BTreeMap<String, crate::format::DistDef>> {
    let mut e = pkgpod_engine::tree::Edit::new(cx.engine.objects(), root);
    crate::format::dists(&mut e)
}

/// The binary packages of dist `d` (as `def` says) of state tree
/// `root`, and the architectures it publishes.
fn dist_view(
    cx: &CheckCx,
    root: &Digest,
    d: &str,
    def: &crate::format::DistDef,
) -> Result<(Vec<Pkg>, Vec<String>)> {
    let pkgs = dist_pkgs(cx, root, d)?;
    let archs = dist_archs(def, &pkgs);
    Ok((pkgs, archs))
}

/// Every need of `pkgs` (dist `d`'s, publishing `archs`) nothing meets
/// there nor in the indexes of `deps_from` (`from`, read once for each
/// set of architectures, what could not be read noted), and the dists
/// of `deps_from` read for it.
fn unmet_with(
    cx: &CheckCx,
    d: &str,
    (pkgs, archs): &(Vec<Pkg>, Vec<String>),
    from: &mut FromRead,
) -> (Vec<Missing>, Vec<String>) {
    let (ext, read) = from.read(cx.engine, cx.repo, d, archs);
    (unmet(pkgs, &ext, archs), read)
}

/// What one `deps_from` entry gave for a dist: its indexes read, and
/// the dist (`repo/dist`) where it was read.
type EntryRead = (Vec<Arc<Vec<Pkg>>>, Option<String>);

/// The dists of `deps_from` read in one check, every one or as who
/// makes the change may read them (`reads`: [`CheckCx::reads`]), and
/// what was not. Each is read once for each set of architectures: the
/// tree before the change and the one it makes are checked with the
/// same (one a sync changes in between would tell needs added that are
/// not).
#[derive(Default)]
struct FromRead<'a> {
    reads: Option<&'a BTreeSet<String>>,
    /// What each entry gave for a dist and architectures.
    kept: HashMap<(String, String, Vec<String>), EntryRead>,
    notes: BTreeSet<String>,
    /// The architectures a dist it names has no index of: told where a
    /// change adds unmet needs (they may be why), kept always.
    absent: BTreeSet<String>,
    /// Something it names could not be read: what is unmet may be met
    /// there, so nothing is refused.
    failed: bool,
    /// The entries left out: who makes the change may not read them.
    left_out: BTreeSet<String>,
}

impl<'a> FromRead<'a> {
    fn new(reads: Option<&'a BTreeSet<String>>) -> FromRead<'a> {
        FromRead {
            reads,
            ..FromRead::default()
        }
    }

    /// The indexes of the dists `deps_from` names for dist `dist` of
    /// `repo`, those of a repository who makes the change may not read
    /// left out (as if not there: no note says what it holds or lacks);
    /// and the dists read (`repo/dist`).
    fn read(
        &mut self,
        engine: &Engine,
        repo: &RepoInfo,
        dist: &str,
        archs: &[String],
    ) -> (Vec<Arc<Vec<Pkg>>>, Vec<String>) {
        let mut out = Vec::new();
        let mut read = Vec::new();
        for entry in repo.setting_list("deps_from") {
            let (name, d) = named(&entry, dist);
            if self.reads.is_some_and(|r| !r.contains(&name)) {
                self.left_out.insert(entry);
                continue;
            }
            let key = (entry.clone(), d.clone(), archs.to_vec());
            if !self.kept.contains_key(&key) {
                let got = self.read_one(engine, &entry, &name, &d, archs);
                self.kept.insert(key.clone(), got);
            }
            let (idx, dist_read) = &self.kept[&key];
            out.extend(idx.iter().cloned());
            read.extend(dist_read.iter().cloned());
        }
        (out, read)
    }

    /// The indexes of dist `d` of repository `name` (entry `entry`) for
    /// architectures `archs`, what could not be read and what is not
    /// there noted; and the dist, where it was read.
    fn read_one(
        &mut self,
        engine: &Engine,
        entry: &str,
        name: &str,
        d: &str,
        archs: &[String],
    ) -> EntryRead {
        let found = engine
            .repo(name)
            .map_err(|_| format!("no repository {name}"))
            .and_then(|r| indexes_of(engine, &r, d, archs));
        let mut out = Vec::new();
        match found {
            Ok(idx) => {
                for x in idx {
                    match x {
                        Idx::Read(i) => out.push(i),
                        Idx::Failed(why) => {
                            self.failed = true;
                            self.notes.insert(format!("deps_from {entry}: {why}"));
                        }
                        Idx::Absent(what) => {
                            self.absent.insert(format!("deps_from {entry}: {what}"));
                        }
                    }
                }
                (out, Some(format!("{name}/{d}")))
            }
            Err(why) => {
                self.failed = true;
                self.notes.insert(format!("deps_from {entry}: {why}"));
                (out, None)
            }
        }
    }

    /// What it left out of what who makes the change is told: how
    /// many, not which.
    fn left_out_told(&self) -> Option<String> {
        match self.left_out.len() {
            0 => None,
            1 => Some(
                "1 deps_from repository was left out of these warnings: you may not read it".into(),
            ),
            n => Some(format!(
                "{n} deps_from repositories were left out of these warnings: you may not read them"
            )),
        }
    }

    /// The notes kept with the version (of every entry, read whole:
    /// [`DistFound::from`] and the notes are shown only as their reader
    /// may read them): what could not be read, what is not there.
    fn kept_notes(&self) -> BTreeSet<String> {
        let mut out = self.notes.clone();
        out.extend(self.absent.iter().cloned());
        out
    }
}

/// Of the needs unmet in a dist now (`now`), those its change adds:
/// that no package of the same name and architecture had unmet before
/// it (`before`). A package's next version that needs what nothing
/// meets, as the one it replaces did, adds nothing.
fn added_needs<'a>(now: &'a [Missing], before: &[Missing]) -> impl Iterator<Item = &'a Missing> {
    let had: BTreeSet<(&str, &str, &str)> = before
        .iter()
        .map(|m| (m.package.as_str(), m.arch.as_str(), m.needs.as_str()))
        .collect();
    now.iter()
        .filter(move |m| !had.contains(&(m.package.as_str(), m.arch.as_str(), m.needs.as_str())))
}

/// Warnings told of a change at most, before one that says how many
/// more.
const MAX_TOLD: usize = 20;

/// The dists a change touches: those under whose path it changes
/// something.
fn touched(changes: &[pkgpod_engine::Change]) -> BTreeSet<String> {
    changes
        .iter()
        .filter_map(|c| {
            let mut s = c.path.strip_prefix("dists/")?.split('/');
            s.next().map(String::from)
        })
        .collect()
}

/// The check of a change of hosted repository `cx.repo`
/// ([`pkgpod_engine::Format::check`]): the dists it touches checked
/// again (all of them where its base was not checked), the others
/// as its base found them. What it adds, the needs unmet now that no
/// package of the same name and architecture had unmet in its base
/// (checked again with what deps_from holds now: `added_needs`), is
/// told, and refuses it with `deps_check=block` unless deps_from could
/// not be read whole (a dist of it could not be read). What is kept,
/// and what block decides, read every deps_from entry: whoever makes
/// the change (a CI publisher's token that reads only its own
/// repositories, too) is refused alike. What it is told says nothing of
/// an entry it may not read: its warnings are found as if that one were
/// not there, and a refusal names no note of it.
pub fn check(cx: &CheckCx) -> Result<Option<Checked>> {
    let mode = cx.repo.setting_str("deps_check");
    if cx.repo.kind != Kind::Hosted || mode == "off" {
        return Ok(None);
    }
    let was: Option<BTreeMap<String, DistFound>> = cx
        .base_checks
        .and_then(|c| serde_json::from_value(c["deps"]["dists"].clone()).ok());
    let now = dists_of(cx, cx.root)?;
    let redo: BTreeSet<String> = match &was {
        Some(_) => touched(cx.changes),
        None => now.keys().cloned().collect(),
    };
    let mut dists: BTreeMap<String, DistFound> = BTreeMap::new();
    if let Some(w) = &was {
        for (d, f) in w {
            if now.contains_key(d) && !redo.contains(d) {
                dists.insert(d.clone(), f.clone());
            }
        }
    }
    // Every entry; and, where who makes the change may not read one, as
    // it may read them, for what it is told.
    let mut whole = FromRead::new(None);
    let unread = cx.reads.filter(|r| {
        cx.repo
            .setting_list("deps_from")
            .iter()
            .any(|e| !r.contains(&named(e, "").0))
    });
    let mut theirs = unread.map(|r| FromRead::new(Some(r)));
    // What the change adds: the base's dist checked again as things are
    // now (deps_from read once for both), not as its version found it.
    let before_dists = dists_of(cx, cx.base)?;
    let mut added: Vec<(String, Missing)> = Vec::new();
    let mut added_told: Vec<(String, Missing)> = Vec::new();
    for (d, def) in now.iter().filter(|(d, _)| redo.contains(*d)) {
        let new = dist_view(cx, &cx.root, d, def)?;
        let old = match before_dists.get(d) {
            Some(old) => Some(dist_view(cx, &cx.base, d, old)?),
            None => None,
        };
        let adds = |from: &mut FromRead, to: &mut Vec<(String, Missing)>| {
            let (missing, read) = unmet_with(cx, d, &new, from);
            let before = match &old {
                Some(o) => unmet_with(cx, d, o, from).0,
                None => Vec::new(),
            };
            to.extend(added_needs(&missing, &before).map(|m| (d.clone(), m.clone())));
            (missing, read)
        };
        let (missing, read) = adds(&mut whole, &mut added);
        if let Some(t) = theirs.as_mut() {
            adds(t, &mut added_told);
        }
        let found = DistFound {
            packages: new.0.len(),
            unmet: missing.len(),
            missing: missing.into_iter().take(MAX_KEPT).collect(),
            from: read,
        };
        dists.insert(d.clone(), found);
    }
    let (told, told_from) = match &theirs {
        Some(t) => (&added_told, t),
        None => (&added, &whole),
    };
    let mut warnings: Vec<String> = told
        .iter()
        .take(MAX_TOLD)
        .map(|(d, m)| {
            format!(
                "{} {} ({}) in {d} needs {}, which neither {d} nor deps_from has",
                m.package, m.version, m.arch, m.needs
            )
        })
        .collect();
    if told.len() > MAX_TOLD {
        warnings.push(format!(
            "and {} more needs nothing meets",
            told.len() - MAX_TOLD
        ));
    }
    warnings.extend(told_from.notes.iter().cloned());
    if !told.is_empty() {
        warnings.extend(told_from.absent.iter().cloned());
    }
    warnings.extend(told_from.left_out_told());
    // What could not be checked whole refuses nothing.
    if mode == "block" && !added.is_empty() && whole.failed {
        warnings.push("not refused (deps_check=block): deps_from was not read whole".into());
    }
    let refuse = (mode == "block" && !added.is_empty() && !whole.failed).then(|| {
        let first = &added[0];
        format!(
            "{} {} ({}) in {} needs {}, which neither {} nor deps_from has{} (deps_check=block)",
            first.1.package,
            first.1.version,
            first.1.arch,
            first.0,
            first.1.needs,
            first.0,
            match added.len() {
                1 => String::new(),
                n => format!(", and {} more needs nothing meets", n - 1),
            }
        ) + &told_from
            .notes
            .iter()
            .chain(&told_from.absent)
            .map(|n| format!("; {n}"))
            .collect::<String>()
    });
    // Every dist's, those kept from its base too.
    let read: BTreeSet<&String> = dists.values().flat_map(|f| &f.from).collect();
    let found = json!({"deps": {
        "dists": dists,
        "from": read,
        "notes": whole.kept_notes(),
    }});
    Ok(Some(Checked {
        found,
        warnings,
        refuse,
    }))
}

/// Reads the indexes of the dists `deps_from` names for the dists of
/// hosted repository `repo` as its current version has them, as
/// [`check`] of a change of it reads them, into the indexes kept read:
/// called before the change takes the repository's lock and the
/// collection's, so that the check, made under them, finds them read
/// rather than unpacks a mirror's lists there. What does not read is
/// left to the check to tell.
pub fn ready(engine: &Engine, repo: &RepoInfo) {
    if repo.kind != Kind::Hosted
        || repo.setting_str("deps_check") == "off"
        || repo.setting_list("deps_from").is_empty()
    {
        return;
    }
    let Ok(Some(v)) = engine.current(repo) else {
        return;
    };
    let mut e = Edit::new(engine.objects(), v.root);
    let Ok(dists) = crate::format::dists(&mut e) else {
        return;
    };
    let mut from = FromRead::new(None);
    for (d, def) in dists {
        let Ok(leaves) = e.walk(&format!("dists/{d}")) else {
            continue;
        };
        let pkgs: Vec<Pkg> = tree_pkgs(leaves).into_iter().map(|(_, _, p)| p).collect();
        from.read(engine, repo, &d, &dist_archs(&def, &pkgs));
    }
}

// ---- what a hotfix pulls ----

/// The needs of the packages of the dists of `e`, a change of hosted
/// repository `repo`, that nothing there nor in its `deps_from` meets
/// (those of `reads`, the repositories who makes it may read; none:
/// all), each with its dist: what a hotfix with its dependencies pulls.
pub fn unmet_in(
    engine: &Engine,
    repo: &RepoInfo,
    e: &mut Edit,
    reads: Option<&BTreeSet<String>>,
) -> Result<Vec<(String, Missing)>> {
    let mut from = FromRead::new(reads);
    let mut out = Vec::new();
    for (d, def) in crate::format::dists(e)? {
        let leaves = e.walk(&format!("dists/{d}"))?;
        let pkgs: Vec<Pkg> = tree_pkgs(leaves).into_iter().map(|(_, _, p)| p).collect();
        let archs = dist_archs(&def, &pkgs);
        let (ext, _) = from.read(engine, repo, &d, &archs);
        out.extend(
            unmet(&pkgs, &ext, &archs)
                .into_iter()
                .map(|m| (d.clone(), m)),
        );
    }
    Ok(out)
}

/// Of `cands`, the newest that meets need `needs` (as [`Missing`] writes
/// it) of a package of architecture `arch` (`all`: of any).
pub fn best<'a, T>(cands: &'a [(T, Pkg)], needs: &str, arch: &str) -> Option<&'a (T, Pkg)> {
    let group = parse_relations(needs).into_iter().next()?;
    let arch = (arch != "all").then_some(arch);
    cands
        .iter()
        .filter(|(_, p)| {
            let mut u = Universe::default();
            u.add(p);
            group.iter().any(|a| a.applies(arch) && u.meets(a, arch))
        })
        .max_by(|a, b| compare(&a.1.version, &b.1.version))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str, arch: &str, extra: &str) -> Pkg {
        control_pkg(&format!(
            "Package: {name}\nVersion: {version}\nArchitecture: {arch}\n{extra}"
        ))
        .unwrap()
    }

    fn needs(pkgs: &[Pkg], archs: &[&str]) -> Vec<String> {
        let archs: Vec<String> = archs.iter().map(|a| a.to_string()).collect();
        unmet(pkgs, &[], &archs)
            .into_iter()
            .map(|m| format!("{}: {}", m.package, m.needs))
            .collect()
    }

    #[test]
    fn deps_relations_read_as_apt_writes_them() {
        let g = parse_relations(
            "libc6 (>= 2.34), libfoo:any (<< 2) | libbar [amd64 !arm64] <!nocheck>, , python3:native",
        );
        assert_eq!(g.len(), 3);
        assert_eq!(need_text(&g[0]), "libc6 (>= 2.34)");
        assert_eq!(
            need_text(&g[1]),
            "libfoo:any (<< 2) | libbar [amd64 !arm64]"
        );
        assert_eq!(g[2][0].qual.as_deref(), Some("native"));
        // The old forms: < is <=, > is >=.
        let old = parse_relations("a (< 1), b (> 2), c (=3)");
        let ops: Vec<Op> = old.iter().map(|g| g[0].rel.as_ref().unwrap().0).collect();
        assert_eq!(ops, [Op::Le, Op::Ge, Op::Eq]);
        // What does not read is no need.
        assert!(parse_relations("a (>= ), (b)").is_empty());
        let p = pkg(
            "hello",
            "1.0.0",
            "amd64",
            "Pre-Depends: dpkg\nDepends: libc6,\n libfoo\nProvides: hi (= 1.0), greeter\nMulti-Arch: foreign\n",
        );
        assert_eq!(p.depends, "dpkg, libc6, libfoo");
        assert_eq!(
            p.provides,
            [
                ("hi".to_string(), Some("1.0".to_string())),
                ("greeter".to_string(), None)
            ]
        );
        assert_eq!(p.multi_arch, MultiArch::Foreign);
    }

    #[test]
    fn deps_versions_alternatives_and_provides() {
        let base = [
            pkg("libfoo", "2.1", "amd64", ""),
            pkg("mail-transport", "1", "all", "Provides: mta\n"),
            pkg("virt", "1", "amd64", "Provides: acme (= 3.0)\n"),
        ];
        let with = |extra: &str| {
            let mut v = base.to_vec();
            v.push(pkg("hello", "1.0.0", "amd64", extra));
            needs(&v, &["amd64"])
        };
        assert!(with("Depends: libfoo (>= 2)\n").is_empty());
        assert_eq!(
            with("Depends: libfoo (>> 2.1)\n"),
            ["hello: libfoo (>> 2.1)"]
        );
        assert!(with("Depends: libnone | libfoo (= 2.1)\n").is_empty());
        // An unversioned Provides meets only an unversioned need.
        assert!(with("Depends: mta\n").is_empty());
        assert_eq!(with("Depends: mta (>= 1)\n"), ["hello: mta (>= 1)"]);
        // A versioned one is compared.
        assert!(with("Depends: acme (>= 2)\n").is_empty());
        assert_eq!(with("Depends: acme (>= 4)\n"), ["hello: acme (>= 4)"]);
        assert_eq!(with("Pre-Depends: libnone\n"), ["hello: libnone"]);
    }

    #[test]
    fn deps_architectures_and_qualifiers() {
        let base = [
            pkg("libarm", "1", "arm64", ""),
            pkg("tool", "1", "arm64", "Multi-Arch: foreign\n"),
            pkg("perl", "5", "amd64", "Multi-Arch: allowed\n"),
            pkg("plain", "1", "amd64", ""),
        ];
        let with = |p: Pkg, archs: &[&str]| {
            let mut v = base.to_vec();
            v.push(p);
            needs(&v, archs)
        };
        // Another architecture's package does not meet an amd64 need.
        let h = pkg("hello", "1", "amd64", "Depends: libarm\n");
        assert_eq!(with(h, &["amd64", "arm64"]), ["hello: libarm"]);
        // :any needs Multi-Arch: allowed.
        let h = pkg("hello", "1", "amd64", "Depends: perl:any, plain:any\n");
        assert_eq!(with(h, &["amd64"]), ["hello: plain:any"]);
        // An explicit architecture, and an architecture list that
        // leaves the alternative out.
        let h = pkg(
            "hello",
            "1",
            "amd64",
            "Depends: libarm:arm64, libnone [arm64]\n",
        );
        assert!(with(h, &["amd64", "arm64"]).is_empty());
        // An all package is met on any of the dist's architectures.
        let h = pkg("hello", "1", "all", "Depends: libarm\n");
        assert!(with(h, &["amd64", "arm64"]).is_empty());
        let h = pkg("hello", "1", "all", "Depends: libnone\n");
        assert_eq!(with(h, &["amd64", "arm64"]), ["hello: libnone"]);
        // Architectures unknown: any package counts.
        let h = pkg("hello", "1", "all", "Depends: libarm\n");
        assert!(with(h, &[]).is_empty());
    }

    #[test]
    fn deps_packages_index_and_its_cache() {
        let text = "Package: libfoo\nVersion: 2.0\nArchitecture: amd64\nDescription: x\n more\n\nPackage: libbar\nVersion: 1.0\nArchitecture: all\nProvides: bar\n";
        let p = parse_packages(text);
        let names: Vec<&str> = p.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["libfoo", "libbar"]);
        // Read once by its sum; kept, not read again.
        let sha = "00ff".repeat(16);
        let one = index(&sha, || Ok(text.to_string())).unwrap();
        let again = index(&sha, || Err("read again".into())).unwrap();
        assert!(Arc::ptr_eq(&one, &again));
        assert_eq!(
            index(&"11".repeat(32), || Err("gone".into()))
                .err()
                .as_deref(),
            Some("gone")
        );
        let hello = pkg("hello", "1", "amd64", "Depends: libfoo (>= 2), bar\n");
        let archs = ["amd64".to_string()];
        assert!(unmet(std::slice::from_ref(&hello), &[one], &archs).is_empty());
    }

    #[test]
    fn deps_best_is_the_newest_that_meets() {
        let cands: Vec<(u8, Pkg)> = vec![
            (1, pkg("libfoo", "1.0", "amd64", "")),
            (2, pkg("libfoo", "2.0", "amd64", "")),
            (3, pkg("libfoo", "3.0", "arm64", "")),
            (4, pkg("virt", "1", "all", "Provides: libvirt\n")),
        ];
        let best_of = |needs: &str, arch: &str| best(&cands, needs, arch).map(|c| c.0);
        assert_eq!(best_of("libfoo (<< 3)", "amd64"), Some(2));
        assert_eq!(best_of("libfoo", "arm64"), Some(3));
        assert_eq!(best_of("libfoo (>= 4)", "amd64"), None);
        assert_eq!(best_of("libnone | libvirt", "amd64"), Some(4));
        // An all package's need: any architecture's.
        assert_eq!(best_of("libfoo (>= 3)", "all"), Some(3));
    }

    #[test]
    fn deps_added_by_package_name_not_version() {
        let m = |package: &str, version: &str, needs: &str| Missing {
            package: package.into(),
            version: version.into(),
            arch: "amd64".into(),
            needs: needs.into(),
        };
        let before = [m("hello", "1.0", "libvendor")];
        let now = [
            // Its next version, the same need: nothing added.
            m("hello", "1.1", "libvendor"),
            // A need it did not have, another package's same need.
            m("hello", "1.1", "libother"),
            m("tool", "1.0", "libvendor"),
        ];
        let added: Vec<String> = added_needs(&now, &before)
            .map(|m| format!("{} {}", m.package, m.needs))
            .collect();
        assert_eq!(added, ["hello libother", "tool libvendor"]);
        // Another architecture's package is another package.
        let mut arm = m("hello", "1.0", "libvendor");
        arm.arch = "arm64".into();
        assert_eq!(added_needs(std::slice::from_ref(&arm), &before).count(), 1);
    }

    #[test]
    fn deps_index_paths_and_sizes_are_bounded() {
        for ok in ["main/binary-amd64/Packages", "updates/main", "stable"] {
            assert!(safe_rel(ok), "{ok}");
        }
        for bad in [
            "",
            "/etc/x",
            "../x",
            "main/../../x",
            "main//binary-amd64",
            "./main",
            "a\\b",
        ] {
            assert!(!safe_rel(bad), "{bad}");
        }
        let text = "Package: a\nVersion: 1\nArchitecture: all\n".repeat(100);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, text.as_bytes()).unwrap();
        let gz = gz.finish().unwrap();
        let n = text.len() as u64;
        assert_eq!(unpack_at_most("Packages.gz", gz.clone(), n).unwrap(), text);
        let err = unpack_at_most("Packages.gz", gz, n - 1).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        let err = unpack_at_most("Packages", text.into_bytes(), n - 1).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
    }

    /// A Release that lists SHA512 alone (Ubuntu's newest): its files
    /// by those lines, each checked by its SHA512; one with both, by its
    /// SHA256 lines.
    #[test]
    fn deps_release_sums_of_a_sha512_only_release() {
        let packages = b"Package: hello\n";
        let h = crate::hash::hash_bytes(packages);
        let rel = format!(
            "Origin: x\nSHA512:\n {} 15 main/binary-amd64/Packages\n",
            h.sha512.to_uppercase()
        );
        let s = release_sums(&rel);
        let (sha, size) = &s["main/binary-amd64/Packages"];
        assert_eq!((sha, *size), (&h.sha512, 15));
        assert_eq!(sum_of(sha, packages), h.sha512);
        assert_ne!(sum_of(sha, b"Package: acme\n"), h.sha512);
        assert_eq!(sum_of(&h.sha256, packages), h.sha256);
        let both = format!("SHA256:\n {} 15 Packages\n{rel}", h.sha256);
        assert_eq!(release_sums(&both)["Packages"].0, h.sha256);
        assert_eq!(release_sums(&both).len(), 1);
    }

    #[test]
    fn deps_release_sums_and_names() {
        let rel = "Origin: x\nComponents: main contrib\nArchitectures: amd64 arm64\nSHA256:\n 0A 10 main/binary-amd64/Packages\n 0b 20 main/binary-amd64/Packages.xz\nMD5Sum:\n cc 1 main/binary-amd64/Packages\n";
        let s = release_sums(rel);
        assert_eq!(s["main/binary-amd64/Packages"], ("0a".to_string(), 10));
        assert_eq!(s.len(), 2);
        assert_eq!(release_list(rel, "Components"), ["main", "contrib"]);
        assert_eq!(
            named("debian", "stable"),
            ("debian".into(), "stable".into())
        );
        assert_eq!(
            named("debian/bookworm", "stable"),
            ("debian".into(), "bookworm".into())
        );
        assert!(check_from("debian/bookworm").is_ok());
        assert!(check_from("de bian").is_err());
        assert_eq!(
            read_archs(&[], &["all".into(), "arm64".into()]),
            ["arm64", "all"]
        );
    }
}
