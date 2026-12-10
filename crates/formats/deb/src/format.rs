// SPDX-License-Identifier: AGPL-3.0-only

//! The deb format of the engine.
//!
//! State tree:
//!
//! ```text
//! dists/<dist>/_dist                      value: suite, codename, components, ...
//! dists/<dist>/<component>/<file>.deb     blob: the package, control data as metadata
//! extra/<path>                             blob: another file, served at <path>
//! ```
//!
//! Each version publishes the tree apt reads:
//!
//! ```text
//! dists/<dist>/{Release,InRelease,Release.gpg}
//! dists/<dist>/<component>/binary-<arch>/{Packages,Packages.gz,Packages.xz,Release}
//! dists/<dist>/<component>/binary-<arch>/by-hash/{SHA256,SHA512}/<hash>
//! dists/<dist>/<component>/Contents-<arch>.gz   the files of its packages
//! pool/<component>/<prefix>/<source>/<file>.deb
//! key.asc                                  the public key (signed repositories)
//! <path>                                   the other files (a README, a keyring)
//! ```
//!
//! A dist whose state and inputs did not change keeps the indexes (and
//! the signature) of the previous version. With `pool_layout=digest` a
//! package's pool directory has one more level, its sha256
//! ([`Layout::Digest`]); `dists/_pool` (a value) keeps the layout the
//! repository was published with, which a later publish holds to.
//!
//! A package's files are read from its data.tar as it is uploaded and
//! kept beside its blob ([`crate::contents`]), not in its entry; a
//! package taken in before has them read when its dist is published
//! again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkgpod_base::Digest;
use pkgpod_base::addr::{Address, Use};
use pkgpod_engine::settings::{Addresses, Field};
use pkgpod_engine::tree::{Edit, Entry};
use pkgpod_engine::{Cx, Error, FormHints, Format, Item, Kind, PublishCx, Result, Upload};
use pkgpod_proto::tree::TreeRules;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::control::parse_paragraph;
use crate::hash::{Hashes, hash_bytes};
use crate::index::{
    IndexFile, IndexPackage, ReleaseMeta, component_release, gzip, gzip_at, packages_text,
    release_text, xz,
};
use crate::pool::{Layout, pool_dir};
use crate::version;

/// Bumped when the published layout changes, so no dist is reused from a
/// version published by an older pkgpod.
const GENERATOR: u32 = 5;

pub struct Deb;

/// What the server serves of a Debian tree beside its files.
pub const TREE: TreeRules = TreeRules {
    cache: CACHE,
    content_named: Some(content_named),
    content_type: Some(content_type),
    ..TreeRules::DEFAULT
};

/// Cache-Control by path, of a mirror's tree: apt indexes are
/// revalidated (they change in place), pool files too (cheap, by ETag):
/// a mirror's sync (of a file upstream rebuilt, by rsync, from another
/// source) puts other content at a pool name, and a cache that kept the
/// old file would fail apt's hash check. A mirror's trace files
/// (project/trace/<host>, written at each sync) are revalidated too.
/// By-hash files are kept a year, hosted or mirrored: their names change
/// with their content ([`content_named`]).
const CACHE: &[(&str, &str)] = &[
    ("dists/**", "no-cache"),
    ("pool/**", "no-cache"),
    ("project/trace/**", "no-cache"),
];

/// What is named by its content: an index's `by-hash/<algorithm>/<hash>`
/// under `dists/` (the algorithms a Release lists: MD5Sum, SHA1, SHA256,
/// SHA512), a name that changes with its content. Nothing else under a
/// directory named by-hash is (the pool directory of a source package
/// named so, an extra file, which is never under `dists/`): a replace or
/// a removal may put other content there.
fn content_named(path: &str) -> bool {
    if !path.starts_with("dists/") {
        return false;
    }
    let mut up = path.rsplit('/');
    let (Some(hash), Some(algo), Some("by-hash")) = (up.next(), up.next(), up.next()) else {
        return false;
    };
    let len = match algo {
        "MD5Sum" => 32,
        "SHA1" => 40,
        "SHA256" => 64,
        "SHA512" => 128,
        _ => return false,
    };
    hash.len() == len && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The content types of a Debian tree's names: its indexes are text,
/// its packages Debian's.
fn content_type(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap_or(path);
    match base.rsplit_once('.').map(|(_, e)| e) {
        _ if matches!(
            base,
            "Release" | "InRelease" | "Packages" | "Sources" | "Contents"
        ) =>
        {
            Some("text/plain; charset=utf-8")
        }
        Some("deb" | "udeb") => Some("application/vnd.debian.binary-package"),
        _ => None,
    }
}

/// Settings of a deb mirror, then what every mirror keeps of its syncs
/// ([`pkgpod_engine::settings::mirror_kept`]).
pub fn mirror_settings() -> Vec<Field> {
    let mut v = vec![
        Field::address(
            "source",
            Use::MirrorSource { format: "deb" },
            "The upstream archive: http(s)://host/debian/ (follows its Release files) or rsync://host/module/ (the whole tree).",
        ),
        Field::list(
            "dists",
            "Dists to mirror (http); empty with rsync: everything.",
        ),
        Field::list("components", "Components; empty: all the Release lists."),
        Field::list(
            "architectures",
            "Architectures; empty: all the Release lists.",
        ),
        Field::bool("sources", false, "Source packages too."),
        Field::bool(
            "udebs",
            false,
            "debian-installer packages too, with their indexes (http).",
        ),
        Field::choice(
            "indexes",
            vec!["all", "packages"],
            "all",
            "Index files kept (http): all, every file the Release lists for the components and architectures (translations, Contents, dep11, cnf, pdiffs, component Release files); packages, the package lists alone.",
        ),
        Field::list(
            "extras",
            "Further files the Release lists to keep beyond indexes (globs under dists/<dist>/, e.g. Contents-* of every architecture).",
        ),
        Field::long(
            "keyring",
            "The upstream's public key(s), armored; the Release signature is checked against them, over http before a dist switches, over rsync after the passes (a sync that fails the check fails). Empty: not checked.",
        ),
        Field::bool(
            "resign",
            false,
            "Serve the Release files signed with our key instead of the upstream's (http sources with a keyring); clients then trust only our key.asc.",
        ),
        Field::text(
            "key",
            "",
            "Signing key when re-signing; empty: the server's default key.",
        ),
        Field::text(
            "schedule",
            "",
            "When to sync, as cron (0 */6 * * *); empty: only when asked.",
        ),
        Field::bool(
            "prune",
            false,
            "Delete files upstream no longer lists (otherwise only reported).",
        ),
        Field::int(
            "max_delete",
            10000,
            "Delete nothing when more files than this would go.",
        ),
        Field::int("bwlimit", 0, "Bandwidth limit in KiB/s; 0: none.").at_most(u32::MAX as i64),
        Field::int("parallel", 8, "Parallel downloads (http).").at_most(1000),
        Field::list(
            "ignore_missing",
            "Pool files the indexes list but upstream does not serve, accepted as missing.",
        ),
        Field::bool(
            "allow_older",
            false,
            "Take an upstream Release older than the one served (an upstream that went back on purpose); otherwise that dist fails (http).",
        ),
    ];
    v.extend(pkgpod_engine::settings::mirror_kept());
    v
}

/// A dist's origin or label that leaves the field out of its Release,
/// the repository's notwithstanding.
pub const NONE: &str = "none";

/// Settings of one dist (`dists/<dist>/_dist`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DistDef {
    /// `Suite:`; empty: the dist's name.
    #[serde(default)]
    pub suite: String,
    /// `Codename:`; empty: the dist's name.
    #[serde(default)]
    pub codename: String,
    pub components: Vec<String>,
    /// Architectures published; empty: those of its packages.
    #[serde(default)]
    pub architectures: Vec<String>,
    /// This dist's `Origin:` / `Label:`; empty: the repository's;
    /// [`NONE`]: no such field (as a source an import took has none).
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub not_automatic: bool,
    #[serde(default)]
    pub but_automatic_upgrades: bool,
}

/// Names of dists, components and architectures: what apt and the pool
/// layout accept.
/// Dists as people write them, a group a line: `focal jammy: rockchip
/// amlogic` (names, then after a colon their components; none: main).
pub fn parse_dist_groups(text: &str) -> Result<Vec<(String, Vec<String>)>> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (names, comps) = line.split_once(':').unwrap_or((line, ""));
        let words = |s: &str| -> Vec<String> {
            s.split([',', ' ', '\t'])
                .filter(|w| !w.is_empty())
                .map(String::from)
                .collect()
        };
        let comps = words(comps);
        for c in &comps {
            check_name("component", c)?;
        }
        let names = words(names);
        if names.is_empty() {
            return Err(Error::Invalid(format!("{line:?} names no dist")));
        }
        for n in names {
            check_name("dist", &n)?;
            if out.iter().any(|(d, _)| *d == n) {
                return Err(Error::Invalid(format!("dist {n} is named twice")));
            }
            out.push((n, comps.clone()));
        }
    }
    Ok(out)
}

pub fn check_name(what: &str, s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 100
        && !s.starts_with(['.', '_', '-'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-._~".contains(c));
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("invalid {what} name {s:?}")))
    }
}

/// A value the signed Release has on one line: a line break would add
/// fields of the writer's choosing, or end the paragraph.
fn check_line(what: &str, s: &str) -> Result<()> {
    if s.contains(char::is_control) {
        return Err(Error::Invalid(format!(
            "{what} {s:?}: one line of text, without control characters"
        )));
    }
    Ok(())
}

fn dist_path(d: &str) -> String {
    format!("dists/{d}/_dist")
}

/// The dists defined in a tree.
pub fn dists(e: &mut Edit) -> Result<BTreeMap<String, DistDef>> {
    let mut out = BTreeMap::new();
    for (name, _) in e.list("dists")? {
        if let Some(Entry::Value { value }) = e.get(&dist_path(&name))? {
            let d: DistDef = serde_json::from_value(value)
                .map_err(|x| Error::Corrupt(format!("dist {name}: {x}")))?;
            out.insert(name, d);
        }
    }
    Ok(out)
}

/// What is kept with a package blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgMeta {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub source: String,
    pub control: String,
    pub md5: String,
    pub sha1: String,
    pub sha512: String,
}

pub(crate) fn pkg_meta(e: &Entry) -> Option<(Digest, u64, PkgMeta)> {
    match e {
        Entry::Blob { sha256, size, meta } => serde_json::from_value(meta.clone())
            .ok()
            .map(|m| (*sha256, *size, m)),
        _ => None,
    }
}

/// `dists/<dist>/<component>/<file>`, split.
pub(crate) fn split_pkg_path(p: &str) -> Option<(&str, &str, &str)> {
    let rest = p.strip_prefix("dists/")?;
    let mut it = rest.split('/');
    let (d, c, f) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || c.starts_with('_') || !f.ends_with(".deb") {
        return None;
    }
    Some((d, c, f))
}

/// Pool files are one per component and name: the same file name in
/// another dist of the same component must have the same content.
/// Returns the paths holding a different content.
fn pool_clashes(e: &mut Edit, comp: &str, file: &str, sha: &Digest) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for (d, _) in e.list("dists")? {
        let p = format!("dists/{d}/{comp}/{file}");
        if let Some(Entry::Blob { sha256, .. }) = e.get(&p)?
            && sha256 != *sha
        {
            out.push(p);
        }
    }
    Ok(out)
}

/// Can the source directory `files` go to `path` (in component
/// `comp`)? Complete, and no pool file of the same name with other
/// content, there or in another directory of the same source.
fn check_source_into(
    e: &mut Edit,
    path: &str,
    comp: &str,
    files: &BTreeMap<String, Entry>,
) -> Result<()> {
    let dir = path.rsplit('/').next().unwrap_or(path);
    if let Some(p) = crate::source::problem(dir, files) {
        return Err(Error::Invalid(p));
    }
    let (_, m) = crate::source::dsc_of(files).expect("checked");
    let there = crate::source::files(e, path)?;
    if !there.is_empty() && there != *files {
        return Err(Error::Conflict(format!(
            "{path} is already there with other content"
        )));
    }
    for (name, x) in files {
        if let Entry::Blob { sha256, .. } = x {
            let cl = crate::source::clashes(e, comp, &m.source, name, sha256, &[path.to_string()])?;
            if !cl.is_empty() {
                return Err(Error::Conflict(format!(
                    "{name} with other content is already in {}",
                    cl.join(", ")
                )));
            }
        }
    }
    Ok(())
}

/// Can `file`, a package of `arch`, go into dist `d`? Only where an
/// index lists it: arch-all ones anywhere, others where the dist
/// publishes their architecture (or names none).
fn check_arch(def: &DistDef, d: &str, file: &str, arch: &str) -> Result<()> {
    if arch != "all"
        && !def.architectures.is_empty()
        && !def.architectures.iter().any(|a| a == arch)
    {
        return Err(Error::Invalid(format!(
            "{file} is {arch}; dist {d} publishes {}",
            def.architectures.join(" ")
        )));
    }
    Ok(())
}

/// Does `file` (`<name>_<version>_<arch>.deb`) match a package spec:
/// `name`, `name_version` or `name_version_arch`?
fn matches(spec: &str, m: &PkgMeta) -> bool {
    let parts: Vec<&str> = spec.splitn(3, '_').collect();
    let ver_ok = |v: &str| v == m.version || v == version::without_epoch(&m.version);
    match parts.as_slice() {
        [n] => *n == m.package,
        [n, v] => *n == m.package && ver_ok(v),
        [n, v, a] => *n == m.package && ver_ok(v) && *a == m.architecture,
        _ => false,
    }
}

/// Does a source package match a spec: `name_version_source`?
fn matches_src(spec: &str, m: &crate::source::SrcMeta) -> bool {
    let parts: Vec<&str> = spec.splitn(3, '_').collect();
    match parts.as_slice() {
        [n, v, "source"] => {
            *n == m.source && (*v == m.version || *v == version::without_epoch(&m.version))
        }
        _ => false,
    }
}

/// Source directories of `e` matching `specs` (all if `specs` is
/// empty), with their leaves: (path, dist, component, dir, leaves).
#[allow(clippy::type_complexity)]
fn pick_sources(
    e: &mut Edit,
    specs: &[String],
    only_d: &[String],
    only_c: &[String],
) -> Result<Vec<(String, String, String, String, BTreeMap<String, Entry>)>> {
    let mut out = Vec::new();
    for (path, d, c, n) in crate::source::dirs(e)? {
        if (!only_d.is_empty() && !only_d.contains(&d))
            || (!only_c.is_empty() && !only_c.contains(&c))
        {
            continue;
        }
        let files = crate::source::files(e, &path)?;
        let Some((_, m)) = crate::source::dsc_of(&files) else {
            continue;
        };
        if specs.is_empty() || specs.iter().any(|s| matches_src(s, &m)) {
            out.push((path, d, c, n, files));
        }
    }
    Ok(out)
}

fn str_list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        Some(Value::String(s)) => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        _ => vec![],
    }
}

/// Where the other files of a repository are kept in its state.
const EXTRA: &str = "extra";

/// A path for another file beside the archive: relative, plain segments
/// (no backslash, which no URL can name), not starting with `@` (that
/// addresses a label), and none of what the archive itself publishes.
fn check_extra(path: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::Invalid(format!("{path:?}: {why}")));
    if path.is_empty() {
        return bad("empty");
    }
    for seg in path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with(".pkgpod")
            || seg.contains('\\')
        {
            return bad("not a plain relative path");
        }
    }
    let first = path.split('/').next().unwrap_or("");
    if first.starts_with('@') {
        return bad("a top-level name starting with @ (that addresses a label)");
    }
    if ["dists", "pool"].contains(&first) || path == "key.asc" {
        return bad("the archive publishes that path itself");
    }
    Ok(())
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bool_of(v: &Value, k: &str) -> bool {
    match v.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.as_str(), "true" | "yes" | "1" | "on"),
        _ => false,
    }
}

impl Deb {
    /// Adds a dist, or changes one: what `p` leaves out keeps its value
    /// (an empty value is the default).
    fn dist_set(&self, p: &Value, e: &mut Edit) -> Result<String> {
        let name = str_of(p, "name");
        check_name("dist", name)?;
        let had = dists(e)?.remove(name);
        let old = had.clone().unwrap_or_default();
        let given = |k: &str| p.get(k).is_some();
        let text = |k: &str, was: &str| {
            if given(k) {
                str_of(p, k).trim().to_string()
            } else {
                was.to_string()
            }
        };
        let mut components = if given("components") || had.is_none() {
            str_list(p, "components")
        } else {
            old.components.clone()
        };
        if components.is_empty() {
            components.push("main".into());
        }
        for c in &components {
            check_name("component", c)?;
        }
        let architectures = if given("architectures") {
            str_list(p, "architectures")
        } else {
            old.architectures.clone()
        };
        for a in &architectures {
            check_name("architecture", a)?;
            if a == "all" {
                return Err(Error::Invalid(
                    "'all' is not an architecture to publish: arch-all packages go into every binary-<arch>".into(),
                ));
            }
        }
        let flag = |k: &str, was: bool| if given(k) { bool_of(p, k) } else { was };
        let def = DistDef {
            suite: text("suite", &old.suite),
            codename: text("codename", &old.codename),
            components: components.clone(),
            architectures,
            origin: text("origin", &old.origin),
            label: text("label", &old.label),
            description: text("description", &old.description),
            not_automatic: flag("not_automatic", old.not_automatic),
            but_automatic_upgrades: flag("but_automatic_upgrades", old.but_automatic_upgrades),
        };
        for (k, v) in [
            ("suite", &def.suite),
            ("codename", &def.codename),
            ("origin", &def.origin),
            ("label", &def.label),
            ("description", &def.description),
        ] {
            check_line(k, v)?;
        }
        // Fewer architectures must not leave packages the dist keeps in
        // no index (as copy and move check them going in).
        if given("architectures") && !def.architectures.is_empty() {
            let mut left = Vec::new();
            for (path, entry) in e.walk(&format!("dists/{name}"))? {
                if let Some((_, c, f)) = split_pkg_path(&path)
                    && components.iter().any(|x| x == c)
                    && let Some((_, _, m)) = pkg_meta(&entry)
                    && m.architecture != "all"
                    && !def.architectures.contains(&m.architecture)
                {
                    left.push(format!("{f} ({})", m.architecture));
                }
            }
            if !left.is_empty() {
                let n = left.len();
                left.truncate(5);
                if n > 5 {
                    left.push(format!("{} more", n - 5));
                }
                return Err(Error::Invalid(format!(
                    "dist {name} holds packages of other architectures: {}; publishing {} would list them in no index",
                    left.join(", "),
                    def.architectures.join(" ")
                )));
            }
        }
        let mut dropped = Vec::new();
        for (c, _) in e.list(&format!("dists/{name}"))? {
            if !c.starts_with('_') && !components.contains(&c) {
                e.remove(&format!("dists/{name}/{c}"))?;
                dropped.push(c);
            }
        }
        e.put(
            &dist_path(name),
            Entry::Value {
                value: serde_json::to_value(&def).expect("dist encodes"),
            },
        )?;
        let Some(old) = had else {
            return Ok(format!("dist {name} added ({})", components.join(", ")));
        };
        let mut what = Vec::new();
        let mut diff = |k: &str, a: String, b: String| {
            if a != b {
                let show = |s: &str| {
                    if s.is_empty() {
                        "-".to_string()
                    } else {
                        s.to_string()
                    }
                };
                what.push(format!("{k} {} -> {}", show(&a), show(&b)));
            }
        };
        diff(
            "components",
            old.components.join(","),
            def.components.join(","),
        );
        diff(
            "architectures",
            old.architectures.join(","),
            def.architectures.join(","),
        );
        diff("suite", old.suite, def.suite);
        diff("codename", old.codename, def.codename);
        diff("origin", old.origin, def.origin);
        diff("label", old.label, def.label);
        diff("description", old.description, def.description);
        diff(
            "not_automatic",
            old.not_automatic.to_string(),
            def.not_automatic.to_string(),
        );
        diff(
            "but_automatic_upgrades",
            old.but_automatic_upgrades.to_string(),
            def.but_automatic_upgrades.to_string(),
        );
        let mut s = if what.is_empty() {
            format!("dist {name} unchanged")
        } else {
            format!("dist {name}: {}", what.join("; "))
        };
        if !dropped.is_empty() {
            s.push_str(&format!(
                "; removed with their packages: {}",
                dropped.join(", ")
            ));
        }
        Ok(s)
    }

    fn remove(&self, p: &Value, e: &mut Edit) -> Result<String> {
        let specs = str_list(p, "packages");
        if specs.is_empty() {
            return Err(Error::Invalid("name the packages to remove".into()));
        }
        let only_d = str_list(p, "dists");
        let only_c = str_list(p, "components");
        let mut gone = Vec::new();
        for (path, entry) in e.walk("dists")? {
            let Some((d, c, _)) = split_pkg_path(&path) else {
                continue;
            };
            if (!only_d.is_empty() && !only_d.iter().any(|x| x == d))
                || (!only_c.is_empty() && !only_c.iter().any(|x| x == c))
            {
                continue;
            }
            if let Some((_, _, m)) = pkg_meta(&entry)
                && specs.iter().any(|s| matches(s, &m))
            {
                gone.push(path);
            }
        }
        let srcs = pick_sources(e, &specs, &only_d, &only_c)?;
        let n_src = srcs.len();
        gone.extend(srcs.into_iter().map(|x| x.0));
        if gone.is_empty() {
            return Err(Error::NotFound("no package matches".into()));
        }
        for g in &gone {
            e.remove(g)?;
        }
        Ok(if n_src == 0 {
            format!("removed {} package(s)", gone.len())
        } else {
            format!(
                "removed {} package(s) and {n_src} source package(s)",
                gone.len() - n_src
            )
        })
    }

    fn copy(&self, p: &Value, e: &mut Edit, mv: bool) -> Result<String> {
        let specs = str_list(p, "packages");
        let (from, to) = (str_of(p, "from"), str_of(p, "to"));
        let comp = str_of(p, "component");
        let defs = dists(e)?;
        let to_def = defs
            .get(to)
            .ok_or_else(|| Error::NotFound(format!("no dist {to}")))?;
        if !defs.contains_key(from) {
            return Err(Error::NotFound(format!("no dist {from}")));
        }
        // A move would put each package at its own path, then remove it.
        if from == to {
            return Err(Error::Invalid(format!(
                "from and to are the same dist ({from})"
            )));
        }
        let mut picked = Vec::new();
        for (path, entry) in e.walk(&format!("dists/{from}"))? {
            let Some((_, c, f)) = split_pkg_path(&path) else {
                continue;
            };
            if !comp.is_empty() && c != comp {
                continue;
            }
            if let Some((_, _, m)) = pkg_meta(&entry)
                && (specs.is_empty() || specs.iter().any(|s| matches(s, &m)))
            {
                if !to_def.components.iter().any(|x| x == c) {
                    return Err(Error::Invalid(format!("dist {to} has no component {c}")));
                }
                check_arch(to_def, to, f, &m.architecture)?;
                picked.push((path.clone(), format!("dists/{to}/{c}/{f}"), entry));
            }
        }
        let only_c: Vec<String> = if comp.is_empty() {
            vec![]
        } else {
            vec![comp.to_string()]
        };
        // Source packages are named name_version_source; with no names,
        // all of them go too.
        let srcs = pick_sources(e, &specs, &[from.to_string()], &only_c)?;
        if picked.is_empty() && srcs.is_empty() {
            return Err(Error::NotFound("no package matches".into()));
        }
        for (old, new, entry) in &picked {
            e.put(new, entry.clone())?;
            if mv {
                e.remove(old)?;
            }
        }
        for (old, _, c, n, files) in &srcs {
            if !to_def.components.iter().any(|x| x == c) {
                return Err(Error::Invalid(format!("dist {to} has no component {c}")));
            }
            let new = format!("dists/{to}/{c}/{n}");
            check_source_into(e, &new, c, files)?;
            e.remove(&new)?;
            for (name, x) in files {
                e.put(&format!("{new}/{name}"), x.clone())?;
            }
            if mv {
                e.remove(old)?;
            }
        }
        let what = match (picked.len(), srcs.len()) {
            (b, 0) => format!("{b} package(s)"),
            (0, s) => format!("{s} source package(s)"),
            (b, s) => format!("{b} package(s) and {s} source package(s)"),
        };
        Ok(format!(
            "{} {what} from {from} to {to}",
            if mv { "moved" } else { "copied" }
        ))
    }

    fn ingest_deb(&self, cx: &Cx, up: &Upload, p: &Value, e: &mut Edit) -> Result<String> {
        use crate::contents::Kept;
        // Its files, beside it in the store (for its dists' Contents and
        // the search of files): listed from its data.tar as it is read,
        // unless kept already (the same package uploaded before).
        let (kept, why_not) = match crate::contents::read_kept(cx.store, &up.sha256) {
            Some(Kept::Files(_)) => (true, None),
            Some(Kept::Unlisted(why)) => (true, Some(why)),
            _ => (false, None),
        };
        // Errors name the upload, not the store's path of it.
        let f = std::io::BufReader::new(std::fs::File::open(cx.store.path(&up.sha256))?);
        let read = if kept {
            crate::deb::read_deb_from(f).map(|i| (i, None))
        } else {
            crate::deb::read_deb_listed(f).map(|(i, l)| (i, Some(l)))
        };
        let (info, listing) = read
            .and_then(|(i, l)| i.check_fields().map(|_| (i, l)))
            .map_err(|x| {
                Error::Invalid(format!(
                    "{}: {x}",
                    up.filename.as_deref().unwrap_or("the upload")
                ))
            })?;

        if info.hashes.sha256 != up.sha256.hex() {
            return Err(Error::Corrupt("uploaded file changed while read".into()));
        }
        if let Some(listing) = &listing {
            crate::contents::keep(cx.store, &up.sha256, listing)?;
        }
        let defs = dists(e)?;
        if defs.is_empty() {
            return Err(Error::Invalid(format!(
                "{} has no dists yet: add one first (operation dist-set)",
                cx.repo.name
            )));
        }
        let mut targets = str_list(p, "dists");
        if targets.is_empty() {
            targets = defs.keys().cloned().collect();
        }
        let replace = bool_of(p, "replace");
        let arch = info.architecture().to_string();
        let filename = info.canonical_filename();
        let source = info.source().to_string();
        pool_dir("main", &source)?;
        let meta = PkgMeta {
            package: info.name().to_string(),
            version: info.version().to_string(),
            architecture: arch.clone(),
            source,
            control: info.control.to_text(),
            md5: info.hashes.md5.clone(),
            sha1: info.hashes.sha1.clone(),
            sha512: info.hashes.sha512.clone(),
        };
        let entry = Entry::blob(
            up.sha256,
            up.size,
            serde_json::to_value(&meta).expect("meta"),
        );
        let mut placed = Vec::new();
        for d in &targets {
            let def = defs
                .get(d)
                .ok_or_else(|| Error::NotFound(format!("{} has no dist {d}", cx.repo.name)))?;
            let comp = match str_of(p, "component") {
                "" if def.components.iter().any(|c| c == "main") => "main".to_string(),
                "" => def.components[0].clone(),
                c => c.to_string(),
            };
            if !def.components.contains(&comp) {
                return Err(Error::Invalid(format!("dist {d} has no component {comp}")));
            }
            check_arch(def, d, &filename, &arch)?;
            let clash = pool_clashes(e, &comp, &filename, &up.sha256)?;
            if !clash.is_empty() {
                if !replace {
                    return Err(Error::Conflict(format!(
                        "{filename} with other content is already in {}; upload with replace to replace it everywhere",
                        clash.join(", ")
                    )));
                }
                for c in clash {
                    e.put(&c, entry.clone())?;
                }
            }
            e.put(&format!("dists/{d}/{comp}/{filename}"), entry.clone())?;
            placed.push(format!("{d}/{comp}"));
        }
        let why_not = match &listing {
            Some(l) => l.as_ref().err().cloned(),
            None => why_not,
        };
        let unlisted = why_not
            .map(|why| format!(" (its files not listed: {why})"))
            .unwrap_or_default();
        Ok(format!(
            "added {} {} ({arch}) to {}{unlisted}",
            meta.package,
            meta.version,
            placed.join(", ")
        ))
    }

    /// Where an upload goes: (dist, component) for each target dist.
    fn targets(&self, cx: &Cx, p: &Value, e: &mut Edit) -> Result<Vec<(String, String)>> {
        let defs = dists(e)?;
        if defs.is_empty() {
            return Err(Error::Invalid(format!(
                "{} has no dists yet: add one first (operation dist-set)",
                cx.repo.name
            )));
        }
        let mut targets = str_list(p, "dists");
        if targets.is_empty() {
            targets = defs.keys().cloned().collect();
        }
        let mut out = Vec::new();
        for d in targets {
            let def = defs
                .get(&d)
                .ok_or_else(|| Error::NotFound(format!("{} has no dist {d}", cx.repo.name)))?;
            let comp = match str_of(p, "component") {
                "" if def.components.iter().any(|c| c == "main") => "main".to_string(),
                "" => def.components[0].clone(),
                c => c.to_string(),
            };
            if !def.components.contains(&comp) {
                return Err(Error::Invalid(format!("dist {d} has no component {comp}")));
            }
            out.push((d, comp));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_dsc(
        &self,
        cx: &Cx,
        up: &Upload,
        d: &crate::dsc::Dsc,
        data: &[u8],
        parts: &[&Upload],
        claimed: &mut BTreeSet<Digest>,
        p: &Value,
        e: &mut Edit,
    ) -> Result<String> {
        use crate::source;
        let replace = bool_of(p, "replace");
        let h = hash_bytes(data);
        let dsc_name = crate::dsc::dsc_name(&d.source, &d.version);
        pool_dir("main", &d.source)?;
        let meta = source::SrcMeta::new(
            d,
            crate::dsc::DscFile {
                name: dsc_name.clone(),
                size: up.size,
                md5: h.md5,
                sha1: h.sha1,
                sha256: up.sha256.hex(),
            },
        );
        let dir = source::dir_name(&d.source, &d.version);
        let mut placed = Vec::new();
        for (dist, comp) in self.targets(cx, p, e)? {
            let mut leaves: BTreeMap<String, Entry> = BTreeMap::new();
            leaves.insert(
                dsc_name.clone(),
                Entry::blob(
                    up.sha256,
                    up.size,
                    serde_json::to_value(&meta).expect("meta"),
                ),
            );
            for f in &d.files {
                let entry = if let Some(u) = parts.iter().find(|u| u.sha256.hex() == f.sha256) {
                    if u.size != f.size {
                        return Err(Error::Invalid(format!(
                            "{}: {} bytes, {dsc_name} says {}",
                            f.name, u.size, f.size
                        )));
                    }
                    claimed.insert(u.sha256);
                    Entry::blob(u.sha256, u.size, Value::Null)
                } else if let Some(x) = source::find_file(e, &comp, &d.source, f)? {
                    x
                } else {
                    return Err(Error::Invalid(format!(
                        "{dsc_name} lists {}, which is neither in this upload nor in {}: upload the .dsc together with its files",
                        f.name, cx.repo.name
                    )));
                };
                leaves.insert(f.name.clone(), entry);
            }
            let path = format!("dists/{dist}/{comp}/{dir}");
            let shas = |m: &BTreeMap<String, Entry>| -> BTreeMap<String, Option<Digest>> {
                m.iter()
                    .map(|(n, x)| {
                        (
                            n.clone(),
                            match x {
                                Entry::Blob { sha256, .. } => Some(*sha256),
                                _ => None,
                            },
                        )
                    })
                    .collect()
            };
            let want = shas(&leaves);
            // The same source version with other content, here or in
            // another dist: replaced everywhere, or refused.
            let mut same = Vec::new();
            for (other, _, c, n) in source::dirs(e)? {
                if c == comp && n == dir && shas(&source::files(e, &other)?) != want {
                    same.push(other);
                }
            }
            if !same.is_empty() && !replace {
                return Err(Error::Conflict(format!(
                    "{dir} with other content is already in {}; upload with replace to replace it everywhere",
                    same.join(", ")
                )));
            }
            let mut skip = same.clone();
            skip.push(path.clone());
            for (name, x) in &leaves {
                if let Entry::Blob { sha256, .. } = x {
                    let cl = source::clashes(e, &comp, &d.source, name, sha256, &skip)?;
                    if !cl.is_empty() {
                        return Err(Error::Conflict(format!(
                            "{name} with other content is already in {} (pool files are one per name)",
                            cl.join(", ")
                        )));
                    }
                }
            }
            if !same.contains(&path) {
                same.push(path);
            }
            for target in &same {
                e.remove(target)?;
                for (name, x) in &leaves {
                    e.put(&format!("{target}/{name}"), x.clone())?;
                }
            }
            placed.push(format!("{dist}/{comp}"));
        }
        Ok(format!(
            "added source {} {} to {}",
            d.source,
            d.version,
            placed.join(", ")
        ))
    }
}

fn pkg_field(name: &'static str, help: &'static str) -> Field {
    Field::list(name, help)
}

impl Format for Deb {
    fn id(&self) -> &'static str {
        "deb"
    }

    fn title(&self) -> &'static str {
        "Debian"
    }

    fn kinds(&self) -> &'static [Kind] {
        &[Kind::Hosted, Kind::Mirror]
    }

    fn check_settings(&self, kind: Kind, settings: &Value, addrs: &Addresses) -> Result<()> {
        for k in ["origin", "label"] {
            check_line(k, str_of(settings, k))?;
        }
        for d in str_list(settings, "deps_from") {
            crate::deps::check_from(&d)?;
        }
        if kind != Kind::Mirror {
            return Ok(());
        }
        // A directory on the server is read as an http source is: by
        // its Release files, their signature checked.
        let http = matches!(
            addrs.get("source"),
            Some(Address::Http(_) | Address::Local(_))
        );
        if http && str_list(settings, "dists").is_empty() {
            return Err(Error::Invalid(
                "an http(s) source or a directory on the server needs the dists to mirror (an rsync one takes the whole tree)"
                    .into(),
            ));
        }
        if settings["resign"] != Value::Bool(true) {
            return Ok(());
        }
        if !http {
            return Err(Error::Invalid(
                "resign needs an http(s) source or a directory on the server: an rsync tree is served as rsync writes it, before its signature is checked".into(),
            ));
        }
        if settings["keyring"].as_str().unwrap_or("").trim().is_empty() {
            return Err(Error::Invalid(
                "resign needs the upstream's keyring: what is signed with our key must be checked first".into(),
            ));
        }
        Ok(())
    }

    fn settings(&self, kind: Kind) -> Vec<Field> {
        if kind == Kind::Mirror {
            return mirror_settings();
        }
        vec![
            pkgpod_engine::settings::replace_field("admin"),
            pkgpod_engine::settings::key_field(),
            Field::text("origin", "", "Origin: field of the Release files."),
            Field::text("label", "", "Label: field of the Release files."),
            Field::bool(
                "sign",
                true,
                "Sign the Release files (InRelease, Release.gpg).",
            ),
            Field::int(
                "valid_days",
                0,
                "Valid-Until this many days after publishing; 0: none.",
            )
            .at_most(pkgpod_engine::settings::DAYS),
            Field::bool(
                "by_hash",
                true,
                "Index files can be fetched by hash (Acquire-By-Hash).",
            ),
            Field::choice(
                "pool_layout",
                Layout::NAMES.to_vec(),
                Layout::NAMES[0],
                "Where the pool puts a package, chosen when the repository is made: name, pool/<component>/<prefix>/<source>/<file> (as Debian); digest, one directory further named by its sha256, so a package rebuilt under the same name gets a new address.",
            ),
            Field::list(
                "deps_from",
                "Where packages' dependencies are found besides their own dist: deb repositories (a mirror of Debian, another hosted one), each repo (the dist of the same name there) or repo/dist.",
            ),
            Field::choice(
                "deps_check",
                vec!["warn", "block", "off"],
                "warn",
                "What a change that leaves a dependency of a package unmet (in its dist and deps_from) does: warn, it is told with the plan or the upload; block, it is refused; off, nothing is checked.",
            ),
        ]
    }

    fn ops(&self) -> Vec<pkgpod_engine::format::OpSpec> {
        use pkgpod_engine::format::OpSpec;
        vec![
            OpSpec {
                name: "dist-set",
                help: "Add a dist or change one; what is left out keeps its value, and components no longer listed are removed with their packages.",
                params: vec![
                    Field::text(
                        "name",
                        "",
                        "The dist (dists/<name>); several, separated by spaces, get the same settings.",
                    ),
                    Field::list("components", "Components; empty: main."),
                    Field::list(
                        "architectures",
                        "Architectures to publish; empty: those of the packages.",
                    ),
                    Field::text("suite", "", "Suite: field; empty: the name."),
                    Field::text("codename", "", "Codename: field; empty: the name."),
                    Field::text(
                        "origin",
                        "",
                        "Origin: for this dist; empty: the repository's; none: no Origin field.",
                    ),
                    Field::text(
                        "label",
                        "",
                        "Label: for this dist; empty: the repository's; none: no Label field.",
                    ),
                    Field::text("description", "", "Description: field."),
                    Field::bool("not_automatic", false, "NotAutomatic: yes."),
                    Field::bool(
                        "but_automatic_upgrades",
                        false,
                        "ButAutomaticUpgrades: yes.",
                    ),
                ],
            },
            OpSpec {
                name: "file-remove",
                help: "Remove a file that is not a package: one uploaded with a path, such as a README or a keyring.",
                params: vec![Field::text("path", "", "Its path, as served.")],
            },
            OpSpec {
                name: "dist-remove",
                help: "Remove a dist with its packages.",
                params: vec![Field::text("name", "", "The dist.")],
            },
            OpSpec {
                name: "remove",
                help: "Remove packages; give each as name, name_version or name_version_arch, a source package as name_version_source.",
                params: vec![
                    pkg_field("packages", "Packages to remove."),
                    Field::list("dists", "Only in these dists; empty: all."),
                    Field::list("components", "Only in these components; empty: all."),
                ],
            },
            OpSpec {
                name: "copy",
                help: "Copy packages from one dist to another; each keeps its component.",
                params: vec![
                    pkg_field("packages", "Packages to copy; empty: all."),
                    Field::text("from", "", "Source dist."),
                    Field::text("to", "", "Target dist."),
                    Field::text("component", "", "Only this component; empty: all."),
                ],
            },
            OpSpec {
                name: "move",
                help: "Move packages from one dist to another; each keeps its component.",
                params: vec![
                    pkg_field("packages", "Packages to move; empty: all."),
                    Field::text("from", "", "Source dist."),
                    Field::text("to", "", "Target dist."),
                    Field::text("component", "", "Only this component; empty: all."),
                ],
            },
        ]
    }

    fn op(&self, _cx: &Cx, op: &str, p: &Value, e: &mut Edit) -> Result<String> {
        match op {
            "dist-set" => {
                // Several names: each gets the same settings.
                let names = str_list(p, "name");
                if names.len() <= 1 {
                    return self.dist_set(p, e);
                }
                let mut done = Vec::new();
                for n in names {
                    let mut q = p.clone();
                    q["name"] = json!(n);
                    done.push(self.dist_set(&q, e)?);
                }
                Ok(done.join("; "))
            }
            "dist-remove" => {
                let name = str_of(p, "name");
                check_name("dist", name)?;
                if !e.remove(&format!("dists/{name}"))? {
                    return Err(Error::NotFound(format!("no dist {name}")));
                }
                Ok(format!("dist {name} removed"))
            }
            "file-remove" => {
                let path = str_of(p, "path").trim().trim_matches('/');
                check_extra(path)?;
                if !e.remove(&format!("{EXTRA}/{path}"))? {
                    return Err(Error::NotFound(format!("no file {path}")));
                }
                Ok(format!("{path} removed"))
            }
            "remove" => self.remove(p, e),
            "copy" => self.copy(p, e, false),
            "move" => self.copy(p, e, true),
            _ => Err(Error::Invalid(format!(
                "deb repositories have no operation {op}"
            ))),
        }
    }

    fn upload_fields(&self, objects: &pkgpod_engine::Objects, root: &Digest) -> Vec<Field> {
        let mut e = Edit::new(objects, *root);
        let defs = dists(&mut e).unwrap_or_default();
        vec![
            Field::multi(
                "dists",
                defs.keys().cloned().collect(),
                "Dists to add the packages to; none: all.",
            ),
            Field::text(
                "component",
                "",
                "Component; empty: main, or the dist's first.",
            ),
            Field::bool(
                "replace",
                false,
                "Replace a package file of the same name with other content, everywhere.",
            ),
            Field::text(
                "path",
                "",
                "Not a package: put the file at this path beside dists/ and pool/ (a README, a keyring).",
            ),
        ]
    }

    fn form_hints(&self, objects: &pkgpod_engine::Objects, root: &Digest) -> FormHints {
        let mut e = Edit::new(objects, *root);
        let defs = dists(&mut e).unwrap_or_default();
        let mut h = FormHints::default();
        let names: Vec<String> = defs.keys().cloned().collect();
        for k in [
            "dist-set.name",
            "dist-remove.name",
            "remove.dists",
            "copy.from",
            "copy.to",
            "move.from",
            "move.to",
        ] {
            h.suggest.insert(k.into(), names.clone());
        }
        let mut comps = std::collections::BTreeSet::new();
        let mut archs = std::collections::BTreeSet::new();
        for d in defs.values() {
            comps.extend(d.components.iter().cloned());
            archs.extend(d.architectures.iter().cloned());
        }
        let mut pkgs = std::collections::BTreeSet::new();
        for (path, entry) in e.walk("dists").unwrap_or_default() {
            if split_pkg_path(&path).is_none() {
                continue;
            }
            if let Some((_, _, m)) = pkg_meta(&entry) {
                if m.architecture != "all" {
                    archs.insert(m.architecture.clone());
                }
                if pkgs.len() < 2000 {
                    pkgs.insert(m.package.clone());
                    pkgs.insert(format!("{}_{}", m.package, m.version));
                }
            }
        }
        let comps: Vec<String> = comps.into_iter().collect();
        for k in [
            "upload.component",
            "remove.components",
            "copy.component",
            "move.component",
            "dist-set.components",
        ] {
            h.suggest.insert(k.into(), comps.clone());
        }
        h.suggest
            .insert("dist-set.architectures".into(), archs.into_iter().collect());
        let pkgs: Vec<String> = pkgs.into_iter().collect();
        for k in ["remove.packages", "copy.packages", "move.packages"] {
            h.suggest.insert(k.into(), pkgs.clone());
        }
        h.prefill.insert(
            "dist-set.name".into(),
            defs.into_iter()
                .map(|(n, d)| (n, serde_json::to_value(&d).expect("dist encodes")))
                .collect(),
        );
        h
    }

    fn ingest(&self, cx: &Cx, up: &Upload, p: &Value, e: &mut Edit) -> Result<String> {
        self.ingest_batch(cx, std::slice::from_ref(up), p, e)
    }

    /// `.deb` files each on their own; a `.dsc` with the files it lists,
    /// from the upload or (an orig tarball shared by revisions) from the
    /// repository; a file no `.dsc` lists is refused.
    fn ingest_batch(&self, cx: &Cx, ups: &[Upload], p: &Value, e: &mut Edit) -> Result<String> {
        let extra = str_of(p, "path").trim().trim_matches('/');
        if !extra.is_empty() {
            check_extra(extra)?;
            let [up] = ups else {
                return Err(Error::Invalid("a path takes one file".into()));
            };
            let at = format!("{EXTRA}/{extra}");
            let same =
                matches!(e.get(&at)?, Some(Entry::Blob { sha256, .. }) if sha256 == up.sha256);
            if same {
                return Ok(format!("{extra} unchanged"));
            }
            e.put(&at, Entry::blob(up.sha256, up.size, Value::Null))?;
            return Ok(format!("{extra} put beside the archive"));
        }
        let mut debs = Vec::new();
        let mut dscs = Vec::new();
        let mut parts = Vec::new();
        for up in ups {
            let path = cx.store.path(&up.sha256);
            let mut head = [0u8; 8];
            let n = {
                use std::io::Read;
                let mut f = std::fs::File::open(&path)?;
                f.read(&mut head).unwrap_or(0)
            };
            if head[..n] == *b"!<arch>\n" {
                debs.push(up);
                continue;
            }
            let named = up.filename.as_deref().is_some_and(|n| n.ends_with(".dsc"));
            if (named || up.filename.is_none()) && up.size < (1 << 20) {
                let data = std::fs::read(&path)?;
                match crate::dsc::parse_dsc(&data) {
                    Ok(d) => {
                        dscs.push((up, d, data));
                        continue;
                    }
                    Err(x) if named => {
                        return Err(Error::Invalid(format!(
                            "{}: {x}",
                            up.filename.as_deref().unwrap_or("")
                        )));
                    }
                    Err(_) => {}
                }
            }
            parts.push(up);
        }
        let mut out = Vec::new();
        for up in debs {
            out.push(self.ingest_deb(cx, up, p, e)?);
        }
        let mut claimed = BTreeSet::new();
        for (up, d, data) in &dscs {
            out.push(self.ingest_dsc(cx, up, d, data, &parts, &mut claimed, p, e)?);
        }
        let left: Vec<String> = parts
            .iter()
            .filter(|u| !claimed.contains(&u.sha256))
            .map(|u| u.filename.clone().unwrap_or_else(|| u.sha256.hex()))
            .collect();
        if !left.is_empty() {
            return Err(Error::Invalid(format!(
                "{}: not a .deb, and no .dsc of this upload lists it",
                left.join(", ")
            )));
        }
        Ok(out.join("; "))
    }

    fn check_copy(&self, e: &mut Edit, paths: &[(String, Entry)]) -> Result<()> {
        let defs = dists(e)?;
        // Source packages go whole: their leaves by directory.
        let mut srcs: BTreeMap<(String, String, String), BTreeMap<String, Entry>> = BTreeMap::new();
        for (p, entry) in paths {
            if let Some((d, c, dir, f)) = crate::source::split_path(p) {
                srcs.entry((d.into(), c.into(), dir.into()))
                    .or_default()
                    .insert(f.into(), entry.clone());
            }
        }
        for ((d, c, dir), files) in &srcs {
            let def = defs
                .get(d)
                .ok_or_else(|| Error::Invalid(format!("the target has no dist {d}")))?;
            if !def.components.iter().any(|x| x == c) {
                return Err(Error::Invalid(format!(
                    "the target's dist {d} has no component {c}"
                )));
            }
            check_source_into(e, &format!("dists/{d}/{c}/{dir}"), c, files).map_err(|x| {
                Error::Invalid(format!(
                    "{x} (a source package is promoted as its whole directory)"
                ))
            })?;
        }
        for (p, entry) in paths {
            if p.ends_with("/_dist") || crate::source::split_path(p).is_some() {
                continue;
            }
            let Some((d, c, f)) = split_pkg_path(p) else {
                return Err(Error::Invalid(format!("{p} is not a package path")));
            };
            let def = defs
                .get(d)
                .ok_or_else(|| Error::Invalid(format!("the target has no dist {d}")))?;
            if !def.components.iter().any(|x| x == c) {
                return Err(Error::Invalid(format!(
                    "the target's dist {d} has no component {c}"
                )));
            }
            if let Some((_, _, m)) = pkg_meta(entry) {
                check_arch(def, d, f, &m.architecture)?;
            }
            if let Entry::Blob { sha256, .. } = entry {
                let clash = pool_clashes(e, c, f, sha256)?;
                if !clash.is_empty() {
                    return Err(Error::Conflict(format!(
                        "{f} with other content is already in {}",
                        clash.join(", ")
                    )));
                }
            }
        }
        Ok(())
    }

    fn version_cmp(&self, a: &str, b: &str) -> std::cmp::Ordering {
        crate::version::compare(a, b)
    }

    fn cleanup(&self) -> bool {
        true
    }

    fn prerelease(&self, v: &str) -> bool {
        v.contains('~')
    }

    /// A dist's component and architecture (or its sources).
    fn cleanup_place(&self, _path: &str, extra: &str) -> String {
        extra.to_string()
    }

    /// A source package is its directory.
    fn remove_version(&self, e: &mut Edit, path: &str) -> Result<()> {
        let p = match crate::source::split_path(path) {
            Some((d, c, dir, _)) => format!("dists/{d}/{c}/{dir}"),
            None => path.to_string(),
        };
        if e.remove(&p)? {
            Ok(())
        } else {
            Err(Error::NotFound(format!("no {p}")))
        }
    }

    fn catalog(&self, path: &str, entry: &Entry) -> Option<Item> {
        if let Some((d, c, _, f)) = crate::source::split_path(path) {
            let m = crate::source::meta(entry).filter(|_| f.ends_with(".dsc"))?;
            return Some(Item {
                name: m.source,
                version: m.version,
                extra: format!("{d}/{c} source"),
            });
        }
        let (d, c, _) = split_pkg_path(path)?;
        let (_, _, m) = pkg_meta(entry)?;
        Some(Item {
            name: m.package,
            version: m.version,
            extra: format!("{d}/{c} {}", m.architecture),
        })
    }

    fn publish(&self, cx: &PublishCx) -> Result<Option<Digest>> {
        publish(cx)
    }

    // Lane w (P9e): what a quarantine of a package version withholds.
    /// A source package's other files (its tarballs), of the version of
    /// the `.dsc` beside them that lists them with their content.
    fn file_of(
        &self,
        path: &str,
        entry: &Entry,
        sibling: &dyn Fn(&str) -> Option<Entry>,
    ) -> Option<Item> {
        let (d, c, dir, f) = crate::source::split_path(path)?;
        let Entry::Blob { sha256, .. } = entry else {
            return None;
        };
        let dsc = format!("{}.dsc", dir.strip_suffix("_source")?);
        let m = crate::source::meta(&sibling(&dsc)?)?;
        let sha = sha256.hex();
        let listed = m.files.iter().any(|x| x.name == f && x.sha256 == sha);
        (listed && crate::source::dir_name(&m.source, &m.version) == dir).then(|| Item {
            name: m.source,
            version: m.version,
            extra: format!("{d}/{c} source"),
        })
    }

    /// A binary package's architecture; `source` for a source package.
    fn package_arch(&self, path: &str, entry: &Entry) -> Option<String> {
        if crate::source::split_path(path).is_some() {
            return Some("source".into());
        }
        pkg_meta(entry).map(|(_, _, m)| m.architecture)
    }

    /// Whether the packages of the dists a change touches find their
    /// dependencies ([`crate::deps`]).
    fn check(&self, cx: &pkgpod_engine::CheckCx) -> Result<Option<pkgpod_engine::Checked>> {
        crate::deps::check(cx)
    }

    /// The indexes of the dists `deps_from` names, and the files of the
    /// packages that have none kept, read before a change takes its
    /// locks ([`crate::deps::ready`], [`crate::contents::ready`]).
    fn ready_check(&self, engine: &pkgpod_engine::Engine, repo: &pkgpod_engine::RepoInfo) {
        crate::contents::ready(engine, repo);
        crate::deps::ready(engine, repo)
    }

    /// A mirror's indexes are its dists': its pool is never compared by
    /// package.
    fn index_dirs(&self) -> &'static [&'static str] {
        &["dists"]
    }

    /// What a mirror's versions list differently in their dists'
    /// Packages and Sources ([`crate::mirror::diff`]).
    fn index_diff(
        &self,
        objects: &pkgpod_engine::Objects,
        store: &pkgpod_base::store::Store,
        roots: [&Digest; 2],
        changed: &[String],
    ) -> Result<Option<[Vec<pkgpod_engine::Indexed>; 2]>> {
        crate::mirror::diff(objects, store, roots, changed).map(Some)
    }
}

/// One source package in a dist being published.
struct Src {
    comp: String,
    source: String,
    version: String,
    stanza: String,
}

/// One package in a dist being published.
struct Pkg {
    comp: String,
    pool: String,
    ip: IndexPackage,
    sha256: Digest,
    size: u64,
    /// Left out of the dist's indexes ([`PublishCx::hidden`]), its file
    /// in the pool still.
    hidden: bool,
}

/// Where the view keeps the pool layout it was published with.
const POOL_MARK: &str = "dists/_pool";

fn publish(cx: &PublishCx) -> Result<Option<Digest>> {
    let objs = cx.objects;
    let mut state = Edit::new(objs, cx.root);
    let defs = dists(&mut state)?;
    let settings = &cx.repo.settings;
    let layout = Layout::parse(str_of(settings, "pool_layout")).unwrap_or(Layout::Name);
    // The layout stays the one the repository was first published with:
    // what clients, caches and mirrors of it were given stays where it
    // was. A change of the setting fails here, and is taken back.
    if let Some(prev) = cx.prev_view
        && let Some(Entry::Value { value }) = objs.resolve(&prev, POOL_MARK)?
        && value != json!(layout.as_str())
    {
        return Err(Error::Invalid(format!(
            "pool_layout is chosen when the repository is made: {} keeps {}",
            cx.repo.name,
            value.as_str().unwrap_or_default()
        )));
    }
    let valid_days = settings
        .get("valid_days")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let snapshots = snapshots(settings);
    // The keys that sign, two during a rotation of the key: read once
    // (the publish's signer is pinned), named by every dist's Release.
    let signed_by = if bool_of(settings, "sign") {
        cx.signer.fingerprints(cx.key())
    } else {
        Vec::new()
    };
    let inputs_of = |dist_state: &Digest| {
        json!({
            "generator": GENERATOR,
            "state": dist_state.hex(),
            "origin": str_of(settings, "origin"),
            "label": str_of(settings, "label"),
            "sign": bool_of(settings, "sign"),
            "by_hash": bool_of(settings, "by_hash"),
            "valid_days": valid_days,
            "key": signed_by.join(","),
            "snapshots": snapshots,
            "pool": layout.as_str(),
        })
    };
    let mut view = Edit::new(objs, pkgpod_engine::tree::empty());
    view.put(
        POOL_MARK,
        Entry::Value {
            value: json!(layout.as_str()),
        },
    )?;
    for (name, def) in &defs {
        let Some(Entry::Dir { id: dist_state }) = state.get(&format!("dists/{name}"))? else {
            continue;
        };
        // Packages and their pool paths; source packages by directory.
        let mut pkgs = Vec::new();
        let mut src_dirs: BTreeMap<(String, String), BTreeMap<String, Entry>> = BTreeMap::new();
        for (path, entry) in objs.walk(&dist_state, "")? {
            let (comp, _file) = match path.split_once('/') {
                Some((c, f)) if !c.starts_with('_') && !f.contains('/') => (c, f),
                Some((c, rest)) if !c.starts_with('_') => {
                    if let Some((dir, f)) = rest.split_once('/')
                        && dir.ends_with("_source")
                        && !f.contains('/')
                    {
                        src_dirs
                            .entry((c.to_string(), dir.to_string()))
                            .or_default()
                            .insert(f.to_string(), entry);
                    }
                    continue;
                }
                _ => continue,
            };
            let Some((sha256, size, m)) = pkg_meta(&entry) else {
                continue;
            };
            let control = parse_paragraph(&m.control)?;
            let pool = format!(
                "{}/{}_{}_{}.deb",
                layout.dir(comp, &m.source, &sha256.hex())?,
                m.package,
                version::without_epoch(&m.version),
                m.architecture
            );
            let hashes = Hashes {
                size,
                md5: m.md5.clone(),
                sha1: m.sha1.clone(),
                sha256: sha256.hex(),
                sha512: m.sha512.clone(),
            };
            pkgs.push(Pkg {
                comp: comp.to_string(),
                pool: pool.clone(),
                ip: IndexPackage {
                    control,
                    filename: pool,
                    hashes,
                },
                sha256,
                size,
                hidden: cx.hidden.hides(&m.package, &m.version),
            });
        }
        for p in &pkgs {
            view.put(&p.pool, Entry::blob(p.sha256, p.size, Value::Null))?;
        }
        // What its indexes leave out, by catalog name and version:
        // indexes made without it are not the ones made with it.
        let mut left_out: Vec<String> = pkgs
            .iter()
            .filter(|p| p.hidden)
            .map(|p| format!("{} {}", p.comp, p.pool))
            .collect();
        pkgs.retain(|p| !p.hidden);
        let mut srcs = Vec::new();
        for ((comp, dir), files) in &src_dirs {
            if let Some(p) = crate::source::problem(dir, files) {
                return Err(Error::Invalid(format!("dist {name}: {p}")));
            }
            let (_, m) = crate::source::dsc_of(files).expect("checked");
            let pool = layout.dir(comp, &m.source, &m.dsc.sha256)?;
            for (f, x) in files {
                if let Entry::Blob { sha256, size, .. } = x {
                    view.put(
                        &format!("{pool}/{f}"),
                        Entry::blob(*sha256, *size, Value::Null),
                    )?;
                }
            }
            if cx.hidden.hides(&m.source, &m.version) {
                left_out.push(format!("{comp} {dir}"));
                continue;
            }
            srcs.push(Src {
                comp: comp.clone(),
                stanza: crate::source::stanza(&m, &pool)?,
                source: m.source,
                version: m.version,
            });
        }
        let mut inputs = inputs_of(&dist_state);
        if !left_out.is_empty() {
            inputs["hidden"] = json!(left_out);
        }
        // Unchanged since the previous version (and no expiry): keep it.
        if valid_days == 0
            && let Some(prev) = cx.prev_view
            && let Some(Entry::Value { value }) =
                objs.resolve(&prev, &format!("dists/{name}/_inputs"))?
            && value == inputs
            && let Some(old @ Entry::Dir { .. }) = objs.resolve(&prev, &format!("dists/{name}"))?
        {
            view.put(&format!("dists/{name}"), old)?;
            continue;
        }
        let (gen_dist, contents) = generate_dist(
            cx, name, def, &pkgs, &srcs, valid_days, &snapshots, &signed_by,
        )?;
        for (rel, data) in gen_dist {
            let (d, n) = cx.store.put_bytes(&data)?;
            view.put(
                &format!("dists/{name}/{rel}"),
                Entry::blob(d, n, Value::Null),
            )?;
        }
        view.put(
            &format!("dists/{name}/_inputs"),
            Entry::Value { value: inputs },
        )?;
        view.put(
            &format!("dists/{name}/{CONTENTS_KEYS}"),
            Entry::Value { value: contents },
        )?;
    }
    // The keys to check the signatures with, next to what they sign.
    if bool_of(settings, "sign")
        && let Ok(k) = cx.signer.public_keys(cx.key())
    {
        let (d, n) = cx.store.put_bytes(&k)?;
        view.put("key.asc", Entry::blob(d, n, Value::Null))?;
    }
    // The other files, where they were put.
    for (path, entry) in state.walk(EXTRA)? {
        if let Some(rel) = path.strip_prefix(&format!("{EXTRA}/")) {
            view.put(rel, entry)?;
        }
    }
    Ok(Some(view.finish()?))
}

/// The origin a hosted repository made now named `name` with
/// `settings` (as read) is given: its name, where it has an address
/// (`urls`, so its Release files have a `Snapshots:` field) and no
/// origin was given. apt 2.8 reads that field only where the Release
/// has an Origin or a Label. Never set on a repository there already
/// (apt may refuse a Release whose Origin changed, until told to take
/// it): [`snapshots_ignored`] warns of those.
pub fn origin_at_create(kind: Kind, name: &str, settings: &Value) -> Option<String> {
    (kind == Kind::Hosted
        && !str_list(settings, "urls").is_empty()
        && str_of(settings, "origin").trim().is_empty())
    .then(|| name.to_string())
}

/// Why apt reads no `Snapshots:` field of repository `name`'s Release
/// files (`settings` as stored, its tree at `tree`; `dists` a hosted
/// one's, as its current version defines them), where it would have
/// one. A hosted one with an address where a dist's Release has neither
/// an Origin nor a Label ([`hosted_snapshots_ignored`]): apt ignores the
/// field. A re-signed deb mirror that keeps its syncs, with an address,
/// where the upstream's Release of a dist it follows has neither an
/// Origin nor a Label ([`unnamed_dists`]): the field is left out of
/// that dist's. None where apt reads it, or it has none.
pub fn snapshots_ignored(
    kind: Kind,
    name: &str,
    settings: &Value,
    tree: &Path,
    dists: &BTreeMap<String, DistDef>,
) -> Option<String> {
    if kind == Kind::Mirror {
        let dists = unnamed_dists(tree, settings);
        return (!dists.is_empty()).then(|| {
            format!(
                "{name}: the upstream's Release of {} has neither Origin nor Label, so its \
                 Release files have no Snapshots: field, which apt would ignore (apt update \
                 --snapshot reads the current sync); pin a sync by its address instead \
                 (@<label>/ or @<time>/ after the mirror's address)",
                dists.join(", ")
            )
        });
    }
    if kind != Kind::Hosted {
        return None;
    }
    let (said, fix) = hosted_snapshots_ignored(name, settings, dists)?;
    Some(format!(
        "{name} has {said} (apt update --snapshot reads the current version); set one \
         ({fix}): clients that read it before may need apt-get update \
         --allow-releaseinfo-change-origin once"
    ))
}

/// Of hosted deb repository `name` (`settings` as stored, `dists` as
/// its current version defines them) with an address (`urls`), whose
/// Release files have a `Snapshots:` field: what has neither an Origin
/// nor a Label, so that apt ignores that field, and the command that
/// gives it one. Each dist's Release is looked at ([`dist_named`]);
/// without a dist, the repository's own fields, which a dist made later
/// takes. None where apt reads every one, or there is no address.
pub fn hosted_snapshots_ignored(
    name: &str,
    settings: &Value,
    dists: &BTreeMap<String, DistDef>,
) -> Option<(String, String)> {
    if str_list(settings, "urls").is_empty() {
        return None;
    }
    let repo_named = ["origin", "label"]
        .iter()
        .any(|k| !str_of(settings, k).trim().is_empty());
    let set_repo = format!("pkgpod repo set {name} origin={name}");
    if dists.is_empty() {
        let said = "urls but neither origin nor label: apt ignores the Snapshots: field of its \
                    Release files";
        return (!repo_named).then(|| (said.to_string(), set_repo));
    }
    let unnamed: Vec<(&String, &DistDef)> = dists
        .iter()
        .filter(|(_, d)| !dist_named(settings, d))
        .collect();
    if unnamed.is_empty() {
        return None;
    }
    let names: Vec<&str> = unnamed.iter().map(|(n, _)| n.as_str()).collect();
    // The repository's origin names every dist that takes it.
    let fix = if !repo_named && unnamed.iter().all(|(_, d)| d.origin.is_empty()) {
        set_repo
    } else if let [one] = names.as_slice() {
        format!("pkgpod op {name} dist-set name={one} origin={name}")
    } else {
        format!(
            "pkgpod op {name} dist-set name=\"{}\" origin={name}",
            names.join(" ")
        )
    };
    let said = format!(
        "urls but the Release files of {} {} have neither Origin nor Label: apt ignores \
         their Snapshots: field",
        if names.len() == 1 { "dist" } else { "dists" },
        names.join(", ")
    );
    Some((said, fix))
}

/// Whether the Release files of a dist defined as `def`, in a hosted
/// repository with `settings` (as stored), have an `Origin` or a `Label`
/// field that is not empty: the dist's own, or the repository's where
/// the dist has none of its own ([`NONE`]: no such field), as they are
/// published.
pub fn dist_named(settings: &Value, def: &DistDef) -> bool {
    let field = |own: &str, repo: &str| match own {
        "" => !str_of(settings, repo).trim().is_empty(),
        NONE => false,
        own => !own.trim().is_empty(),
    };
    field(&def.origin, "origin") || field(&def.label, "label")
}

/// Whether a dist's Release text (its `Release`, or its `InRelease` as
/// signed) has an `Origin` or a `Label` field that is not empty: apt
/// reads its `Snapshots:` field only then, so a re-signed mirror puts
/// one of its own only then.
pub fn release_named(text: &[u8]) -> bool {
    text.split(|b| *b == b'\n').any(line_named)
}

/// Whether a line of a Release is an `Origin` or a `Label` field with a
/// value ([`release_named`]).
fn line_named(l: &[u8]) -> bool {
    ["Origin", "Label"].iter().any(|f| {
        l.len() > f.len()
            && l[..f.len()].eq_ignore_ascii_case(f.as_bytes())
            && l[f.len()] == b':'
            && !l[f.len() + 1..].trim_ascii().is_empty()
    })
}

/// The dists a re-signed deb mirror with `settings` (as stored) that
/// names its snapshots ([`mirror_snapshots`]) follows whose Release in
/// its tree `tree` (`InRelease`, else `Release`, as received) has
/// neither an Origin nor a Label ([`release_named`]): it serves them
/// without a `Snapshots:` field. Empty for another mirror, and for a
/// dist not received yet. Read up to the first field that names it.
pub fn unnamed_dists(tree: &Path, settings: &Value) -> Vec<String> {
    use std::io::BufRead;
    if mirror_snapshots(settings).is_none() {
        return Vec::new();
    }
    // None: not there, or not read whole (not told of).
    let named = |path: &Path| -> Option<bool> {
        let f = std::fs::File::open(path).ok()?;
        for l in std::io::BufReader::new(f).split(b'\n') {
            if line_named(&l.ok()?) {
                return Some(true);
            }
        }
        Some(false)
    };
    str_list(settings, "dists")
        .into_iter()
        .filter(|d| {
            let dir = tree.join("dists").join(d);
            ["InRelease", "Release"]
                .iter()
                .find_map(|f| named(&dir.join(f)))
                .is_some_and(|named| !named)
        })
        .collect()
}

/// The `Snapshots:` field of a repository's Release files: its first
/// address (`urls`), where `@<time>/` serves the version that was
/// current then, with `@SNAPSHOTID@` for apt to fill in. None without
/// an address: apt takes only an absolute one, and a repository served
/// at `/<name>/` of every listener has none of its own.
fn snapshots(settings: &Value) -> Option<String> {
    let first = settings.get("urls")?.as_array()?.first()?.as_str()?;
    let sep = if first.ends_with('/') { "" } else { "/" };
    Some(format!("{first}{sep}@@SNAPSHOTID@/"))
}

/// The `Snapshots:` field a deb mirror with `settings` (as stored)
/// serves in its dists' Release files, which it signs itself: a mirror
/// that keeps its syncs as versions (`versions`), served at `@<time>/`,
/// and re-signs (`resign`: the upstream's signature covers no line of
/// ours) has its first address's, as a hosted repository has. None for
/// another, or one without an address.
pub fn mirror_snapshots(settings: &Value) -> Option<String> {
    (bool_of(settings, "versions") && bool_of(settings, "resign"))
        .then(|| snapshots(settings))
        .flatten()
}

/// The files of a dist, by their paths under it, and what each holds.
type DistFiles = Vec<(String, Vec<u8>)>;

/// The files of `dists/<name>/`, relative to it, and the keys of its
/// Contents files ([`CONTENTS_KEYS`]); `signed_by`: the keys that sign
/// them.
#[allow(clippy::too_many_arguments)]
fn generate_dist(
    cx: &PublishCx,
    name: &str,
    def: &DistDef,
    pkgs: &[Pkg],
    srcs: &[Src],
    valid_days: i64,
    snapshots: &Option<String>,
    signed_by: &[String],
) -> Result<(DistFiles, Value)> {
    let settings = &cx.repo.settings;
    let pick = |own: &str, repo: &str| match own {
        "" => str_of(settings, repo).to_string(),
        NONE => String::new(),
        own => own.to_string(),
    };
    let date =
        OffsetDateTime::from_unix_timestamp(cx.created).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let meta = ReleaseMeta {
        origin: pick(&def.origin, "origin"),
        label: pick(&def.label, "label"),
        suite: if def.suite.is_empty() {
            name.into()
        } else {
            def.suite.clone()
        },
        codename: if def.codename.is_empty() {
            name.into()
        } else {
            def.codename.clone()
        },
        description: Some(def.description.clone()).filter(|d| !d.is_empty()),
        date,
        valid_until: (valid_days > 0).then(|| date + time::Duration::days(valid_days)),
        not_automatic: def.not_automatic,
        but_automatic_upgrades: def.but_automatic_upgrades,
        acquire_by_hash: bool_of(settings, "by_hash"),
        snapshots: snapshots.clone(),
        // During a rotation: the keys that sign it, to take the next one
        // signed by either (the old key's goes when the rotation ends).
        signed_by: if signed_by.len() > 1 {
            signed_by.to_vec()
        } else {
            Vec::new()
        },
    };
    let mut archs: Vec<String> = def.architectures.clone();
    if archs.is_empty() {
        let set: BTreeSet<&str> = pkgs
            .iter()
            .map(|p| p.ip.architecture())
            .filter(|a| *a != "all")
            .collect();
        archs = set.into_iter().map(String::from).collect();
    }
    // Architecture-independent packages also get an index of their own,
    // listed as "all" (as Debian does): apt reads it on any architecture,
    // so a dist of arch:all packages serves arm64 as well as amd64.
    archs.retain(|a| a != "all");
    archs.push("all".into());
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut contents = serde_json::Map::new();
    let mut files = Vec::new();
    let mut add = |out: &mut Vec<(String, Vec<u8>)>,
                   rel: String,
                   data: Vec<u8>,
                   listed: bool,
                   by_hash: bool| {
        let h = hash_bytes(&data);
        if listed {
            files.push(IndexFile {
                path: rel.clone(),
                hashes: h.clone(),
            });
        }
        if by_hash && meta.acquire_by_hash {
            // apt asks by the strongest hash the Release lists (SHA512);
            // SHA256 for the older ones.
            let dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            out.push((format!("{dir}/by-hash/SHA256/{}", h.sha256), data.clone()));
            out.push((format!("{dir}/by-hash/SHA512/{}", h.sha512), data.clone()));
        }
        out.push((rel, data));
    };
    for comp in &def.components {
        let in_comp: Vec<&Pkg> = pkgs.iter().filter(|p| &p.comp == comp).collect();
        for arch in &archs {
            let sel: Vec<&IndexPackage> = in_comp
                .iter()
                .map(|p| &p.ip)
                .filter(|p| p.architecture() == arch || p.architecture() == "all")
                .collect();
            let text = packages_text(&sel);
            let base = format!("{comp}/binary-{arch}");
            add(
                &mut out,
                format!("{base}/Packages"),
                text.clone().into_bytes(),
                true,
                true,
            );
            add(
                &mut out,
                format!("{base}/Packages.gz"),
                gzip(text.as_bytes())?,
                true,
                true,
            );
            add(
                &mut out,
                format!("{base}/Packages.xz"),
                xz(text.as_bytes())?,
                true,
                true,
            );
            add(
                &mut out,
                format!("{base}/Release"),
                component_release(&meta, comp, arch).into_bytes(),
                true,
                false,
            );
        }
        // The files of its packages by architecture, as Packages lists
        // them, for apt-file: those kept at their upload, or read before
        // the change took its locks ([`crate::contents::ready`]); a
        // package still without them (a version published otherwise: a
        // plan applied, a republish) is read now, once. A Contents file
        // of the packages, and lists, the previous version's had is that
        // one again ([`contents_key`]), not built anew.
        let named = |p: &Pkg| crate::contents::qualified(p.ip.control.get("Section"), p.ip.name());
        let key_of = |sel: &[&Pkg]| {
            contents_key(sel.iter().map(|p| {
                (
                    named(p),
                    p.sha256,
                    crate::contents::side_len(cx.store, &p.sha256),
                )
            }))
        };
        for p in &in_comp {
            crate::contents::ensure(cx.store, &p.sha256)?;
        }
        let mut lists: BTreeMap<Digest, Option<String>> = BTreeMap::new();
        for arch in &archs {
            let sel: Vec<&Pkg> = in_comp
                .iter()
                .filter(|p| p.ip.architecture() == arch || p.ip.architecture() == "all")
                .copied()
                .collect();
            let rel = format!("{comp}/Contents-{arch}.gz");
            let mut key = key_of(&sel);
            let data = match prev_contents(cx, name, &rel, &key) {
                Some(data) => data,
                None => {
                    for p in &sel {
                        if let std::collections::btree_map::Entry::Vacant(v) = lists.entry(p.sha256)
                        {
                            v.insert(crate::contents::for_contents(cx.store, &p.sha256)?);
                        }
                    }
                    let texts: Vec<(String, &str)> = sel
                        .iter()
                        .filter_map(|p| Some((named(p), lists.get(&p.sha256)?.as_deref()?)))
                        .collect();
                    let text =
                        crate::contents::contents_text(texts.iter().map(|(n, t)| (n.as_str(), *t)));
                    // A list read again meanwhile has its new length.
                    key = key_of(&sel);
                    gzip_at(text.as_bytes(), CONTENTS_GZIP)?
                }
            };
            contents.insert(rel.clone(), Value::String(key));
            add(&mut out, rel, data, true, true);
        }
    }
    // Sources for every component once the dist has source packages, so
    // a deb-src line for any of them works.
    if !srcs.is_empty() {
        for comp in &def.components {
            let text = crate::source::sources_text(
                srcs.iter()
                    .filter(|s| &s.comp == comp)
                    .map(|s| (s.source.clone(), s.version.clone(), s.stanza.clone()))
                    .collect(),
            );
            let base = format!("{comp}/source");
            add(
                &mut out,
                format!("{base}/Sources"),
                text.clone().into_bytes(),
                true,
                true,
            );
            add(
                &mut out,
                format!("{base}/Sources.gz"),
                gzip(text.as_bytes())?,
                true,
                true,
            );
            add(
                &mut out,
                format!("{base}/Sources.xz"),
                xz(text.as_bytes())?,
                true,
                true,
            );
            add(
                &mut out,
                format!("{base}/Release"),
                component_release(&meta, comp, "source").into_bytes(),
                true,
                false,
            );
        }
    }
    let release = release_text(&meta, &archs, &def.components, &files);
    if bool_of(settings, "sign") {
        let key = cx.key();
        out.push((
            "InRelease".into(),
            cx.signer.clearsign_all(key, release.as_bytes())?,
        ));
        out.push((
            "Release.gpg".into(),
            cx.signer.detach_sign_all(key, release.as_bytes())?,
        ));
    }
    out.push(("Release".into(), release.into_bytes()));
    Ok((out, Value::Object(contents)))
}

/// Where a dist's view keeps the keys of its Contents files
/// ([`contents_key`]), by their paths under the dist.
const CONTENTS_KEYS: &str = "_contents";

/// The gzip level of Contents files: they are large (a dist of some
/// thousands of packages lists millions of paths), and the best level
/// takes several times as long for a few percent.
const CONTENTS_GZIP: u32 = 6;

/// What a Contents file is built of: each package's qualified name, its
/// sha256 and the length of its kept list (none: not listed), whatever
/// their order. A package listed again (one taken in before, a list cut
/// short) changes its key.
fn contents_key(packages: impl IntoIterator<Item = (String, Digest, Option<u64>)>) -> String {
    let mut lines: Vec<String> = packages
        .into_iter()
        .map(|(name, sha, len)| {
            let len = len.map_or("-".to_string(), |n| n.to_string());
            format!("{name} {} {len}\n", sha.hex())
        })
        .collect();
    lines.sort_unstable();
    Digest::of(lines.concat().as_bytes()).hex()
}

/// The Contents file `rel` of dist `name` in the previous version's
/// view, where it was built of what `key` says ([`contents_key`]).
fn prev_contents(cx: &PublishCx, name: &str, rel: &str, key: &str) -> Option<Vec<u8>> {
    let prev = cx.prev_view?;
    let keys = cx
        .objects
        .resolve(&prev, &format!("dists/{name}/{CONTENTS_KEYS}"))
        .ok()??;
    let Entry::Value { value } = keys else {
        return None;
    };
    if value.get(rel)?.as_str()? != key {
        return None;
    }
    let file = cx
        .objects
        .resolve(&prev, &format!("dists/{name}/{rel}"))
        .ok()??;
    let Entry::Blob { sha256, .. } = file else {
        return None;
    };
    cx.store.read(&sha256).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hosted repository made with urls and no origin gets its name
    /// as origin, so apt reads its Snapshots line; one with an origin
    /// given keeps it, one without urls or a mirror gets none. One
    /// stored with urls but neither origin nor label is warned of.
    #[test]
    fn snapshot_origin_at_create_and_warning() {
        let urls = json!({"urls": ["https://pkg.example.org/ppa/"]});
        assert_eq!(
            origin_at_create(Kind::Hosted, "ppa", &urls).as_deref(),
            Some("ppa")
        );
        let given = json!({"urls": ["https://a.example/"], "origin": "acme"});
        assert_eq!(origin_at_create(Kind::Hosted, "ppa", &given), None);
        let blank = json!({"urls": ["https://a.example/"], "origin": " "});
        assert_eq!(
            origin_at_create(Kind::Hosted, "ppa", &blank).as_deref(),
            Some("ppa")
        );
        let labelled = json!({"urls": ["https://a.example/"], "label": "Acme"});
        assert_eq!(
            origin_at_create(Kind::Hosted, "ppa", &labelled).as_deref(),
            Some("ppa")
        );
        assert_eq!(origin_at_create(Kind::Hosted, "ppa", &json!({})), None);
        assert_eq!(origin_at_create(Kind::Mirror, "ppa", &urls), None);
        let tree = Path::new("/nonexistent");
        let none = BTreeMap::new();
        let said = snapshots_ignored(Kind::Hosted, "ppa", &urls, tree, &none).unwrap();
        assert!(said.contains("apt ignores the Snapshots: field"), "{said}");
        for named in [&given, &labelled, &json!({}), &json!({"origin": "a"})] {
            assert_eq!(
                snapshots_ignored(Kind::Hosted, "ppa", named, tree, &none),
                None,
                "{named}"
            );
        }
        assert_eq!(
            snapshots_ignored(Kind::Mirror, "ppa", &urls, tree, &none),
            None
        );
    }

    /// A hosted repository with an address is warned of by each dist's
    /// Release as it is published: a dist's own origin or label, else
    /// the repository's; `none` gives the dist no such field. The fix
    /// sets the repository's origin where every dist warned of takes
    /// it, else those dists' own.
    #[test]
    fn snapshots_ignored_of_a_hosted_dist_by_its_own_fields() {
        let dist = |origin: &str, label: &str| DistDef {
            origin: origin.into(),
            label: label.into(),
            ..DistDef::default()
        };
        let set = |defs: &[(&str, DistDef)]| -> BTreeMap<String, DistDef> {
            defs.iter()
                .map(|(n, d)| (n.to_string(), d.clone()))
                .collect()
        };
        let tree = Path::new("/nonexistent");
        let named = json!({"urls": ["https://pkg.example.org/ppa/"], "origin": "acme"});
        let bare = json!({"urls": ["https://pkg.example.org/ppa/"]});
        let local = json!({"origin": ""});
        for (settings, def, apt_reads) in [
            (&named, dist("", ""), true),
            (&named, dist(NONE, ""), false),
            (&named, dist(NONE, "Acme"), true),
            (&named, dist(NONE, NONE), false),
            (&named, dist(" ", ""), false),
            (&bare, dist("", ""), false),
            (&bare, dist("jammy", NONE), true),
            (&bare, dist(NONE, "Acme"), true),
        ] {
            assert_eq!(dist_named(settings, &def), apt_reads, "{settings} {def:?}");
            let dists = set(&[("jammy", def.clone())]);
            let said = snapshots_ignored(Kind::Hosted, "ppa", settings, tree, &dists);
            assert_eq!(said.is_none(), apt_reads, "{settings} {def:?}: {said:?}");
            let said = snapshots_ignored(Kind::Hosted, "ppa", &local, tree, &dists);
            assert_eq!(said, None, "no address: {def:?}");
        }
        // Named, but a dist that has none.
        let dists = set(&[("jammy", dist("", "")), ("noble", dist(NONE, NONE))]);
        let said = snapshots_ignored(Kind::Hosted, "ppa", &named, tree, &dists).unwrap();
        assert!(
            said.starts_with(
                "ppa has urls but the Release files of dist noble have neither Origin nor Label: \
                 apt ignores their Snapshots: field"
            ),
            "{said}"
        );
        assert!(
            said.contains("(pkgpod op ppa dist-set name=noble origin=ppa)"),
            "{said}"
        );
        // Unnamed, its dists taking its fields: the repository's origin
        // names them all.
        let dists = set(&[("jammy", dist("", "")), ("noble", dist("", NONE))]);
        let (said, fix) = hosted_snapshots_ignored("ppa", &bare, &dists).unwrap();
        assert!(said.contains("of dists jammy, noble have"), "{said}");
        assert_eq!(fix, "pkgpod repo set ppa origin=ppa");
        let dists = set(&[("jammy", dist(NONE, "")), ("noble", dist("", ""))]);
        let (_, fix) = hosted_snapshots_ignored("ppa", &bare, &dists).unwrap();
        assert_eq!(
            fix,
            "pkgpod op ppa dist-set name=\"jammy noble\" origin=ppa"
        );
        // Each dist with its own: none warned of, whatever the
        // repository has.
        let dists = set(&[("jammy", dist("jammy", "")), ("noble", dist(NONE, "Acme"))]);
        assert_eq!(hosted_snapshots_ignored("ppa", &bare, &dists), None);
    }

    /// A mirror's Release files name its snapshots where it keeps its
    /// syncs, signs them itself and has an address; not otherwise.
    #[test]
    fn snapshot_line_of_a_versioned_resigned_mirror() {
        let at = "https://pkg.example.org/debian/@@SNAPSHOTID@/";
        let all =
            json!({"urls": ["https://pkg.example.org/debian/"], "versions": true, "resign": true});
        assert_eq!(mirror_snapshots(&all).as_deref(), Some(at));
        for off in ["versions", "resign"] {
            let mut s = all.clone();
            s[off] = json!(false);
            assert_eq!(mirror_snapshots(&s), None, "{off}");
        }
        let mut s = all.clone();
        s["urls"] = json!([]);
        assert_eq!(mirror_snapshots(&s), None);
    }

    /// A re-signed versioned mirror with an address whose upstream
    /// Release of a dist it follows has neither an Origin nor a Label is
    /// warned of (the doctor and repo show say it), that dist named; one
    /// whose Release has either (as the signed InRelease or the plain
    /// Release), a dist not received yet, or a mirror that names no
    /// snapshots, is not.
    #[test]
    fn doctor_snapshots_ignored_of_a_mirror_upstream_unnamed() {
        assert!(release_named(b"Origin: Debian\nSuite: stable\n"));
        assert!(release_named(b"Suite: stable\nlabel: Debian\n"));
        assert!(!release_named(b"Suite: stable\nOrigin: \nLabel:\n"));
        assert!(!release_named(
            b"Suite: stable\n Origin: Debian\nOrigins: x\n"
        ));
        let d = tempfile::tempdir().unwrap();
        let tree = d.path();
        let write = |dist: &str, file: &str, text: &str| {
            let dir = tree.join("dists").join(dist);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), text).unwrap();
        };
        let signed = |fields: &str| {
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{fields}Suite: x\n\
                 SHA256:\n 0123 10 main/binary-amd64/Packages\n\
                 -----BEGIN PGP SIGNATURE-----\n\nAAEC\n-----END PGP SIGNATURE-----\n"
            )
        };
        write("named", "InRelease", &signed("Origin: Acme\n"));
        write("labelled", "Release", "Label: Acme\nSuite: labelled\n");
        write("bare", "InRelease", &signed(""));
        write("plain", "Release", "Suite: plain\nCodename: plain\n");
        let settings = json!({
            "urls": ["https://pkg.example.org/acme/"], "versions": true, "resign": true,
            "dists": ["named", "labelled", "bare", "plain", "later"],
        });
        let none = BTreeMap::new();
        assert_eq!(unnamed_dists(tree, &settings), ["bare", "plain"]);
        let said = snapshots_ignored(Kind::Mirror, "acme", &settings, tree, &none).unwrap();
        assert!(
            said.starts_with("acme: the upstream's Release of bare, plain has neither"),
            "{said}"
        );
        assert!(said.contains("pin a sync by its address"), "{said}");
        for off in ["versions", "resign", "urls"] {
            let mut s = settings.clone();
            s[off] = json!(false);
            assert!(unnamed_dists(tree, &s).is_empty(), "{off}");
            assert_eq!(
                snapshots_ignored(Kind::Mirror, "acme", &s, tree, &none),
                None
            );
        }
        let mut s = settings.clone();
        s["dists"] = json!(["named", "labelled", "later"]);
        assert_eq!(
            snapshots_ignored(Kind::Mirror, "acme", &s, tree, &none),
            None
        );
    }

    /// A mirror's source is read as its address is: an http(s) one or
    /// a directory on the server is followed through the dists' Release
    /// files (which it needs, and which resign checks), an rsync one is
    /// the whole tree.
    #[test]
    fn addr_setting_deb_mirror_source_rules() {
        let check = |v: Value| {
            let fields = mirror_settings();
            let (s, a) = pkgpod_engine::settings::read(&fields, &v)?;
            Deb.check_settings(Kind::Mirror, &s, &a)
        };
        let key = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
        for src in [
            "HTTPS://Deb.example.org/debian",
            "file:///srv/apt",
            "/srv/apt",
        ] {
            let e = check(json!({"source": src})).unwrap_err().to_string();
            assert!(e.contains("needs the dists"), "{src}: {e}");
            check(json!({"source": src, "dists": ["x"]})).unwrap();
            let resign = json!({"source": src, "dists": ["x"], "resign": true, "keyring": key});
            check(resign).unwrap();
        }
        for src in ["rsync://h.example.org/debian/", "h.example.org::debian", ""] {
            check(json!({"source": src})).unwrap();
            let e = check(json!({"source": src, "resign": true, "keyring": key}))
                .unwrap_err()
                .to_string();
            assert!(e.contains("resign needs an http(s) source"), "{src}: {e}");
        }
        let e = check(json!({"source": "ftp://h.example.org/"})).unwrap_err();
        assert!(e.to_string().contains("setting source"), "{e}");
    }

    /// Only an index's by-hash name under dists/ is named by its
    /// content: a package in the pool directory of a source named
    /// by-hash, or an extra file under such a directory (even one named
    /// as an index's would be), may be replaced or removed.
    #[test]
    fn tree_cache_by_hash_names_only() {
        let (h32, h40, h64) = ("a".repeat(32), "b".repeat(40), "c".repeat(64));
        let h128 = "d".repeat(128);
        let dir = "dists/noble/main/binary-amd64/by-hash";
        for (algo, h) in [
            ("MD5Sum", &h32),
            ("SHA1", &h40),
            ("SHA256", &h64),
            ("SHA512", &h128),
        ] {
            assert!(content_named(&format!("{dir}/{algo}/{h}")), "{algo}");
        }
        for p in [
            "pool/main/b/by-hash/by-hash_1.0_all.deb".to_string(),
            "docs/by-hash/README".into(),
            format!("docs/by-hash/SHA256/{h64}"),
            format!("by-hash/SHA256/{h64}"),
            format!("pool/main/b/by-hash/SHA256/{h64}"),
            format!("x/{dir}/SHA256/{h64}"),
            format!("{dir}/SHA256/{h40}"),
            format!("{dir}/SHA512/{h64}"),
            format!("{dir}/SHA256/{}", "x".repeat(64)),
            format!("{dir}/sha256/{h64}"),
            format!("{dir}/SHA256"),
            format!("{dir}/SHA256/{h64}/x"),
            "dists/noble/InRelease".into(),
        ] {
            assert!(!content_named(&p), "{p}");
        }
    }

    #[test]
    fn extra_paths() {
        for ok in ["README", "docs/a.txt", "x/@y"] {
            check_extra(ok).unwrap();
        }
        // Each is a path no URL can fetch.
        for bad in [
            "",
            "a//b",
            "../x",
            "dists/x",
            "key.asc",
            "a\\b",
            "@x/README",
        ] {
            assert!(check_extra(bad).is_err(), "{bad:?}");
        }
    }

    /// A source package's tarballs are files of the version of the
    /// .dsc beside them that lists them with their content; nothing else
    /// is, a binary package's own row neither.
    #[test]
    fn source_tarballs_are_files_of_their_dsc_version() {
        let file = |name: &str, data: &[u8]| crate::dsc::DscFile {
            name: name.into(),
            size: data.len() as u64,
            md5: String::new(),
            sha1: String::new(),
            sha256: Digest::of(data).hex(),
        };
        let meta = crate::source::SrcMeta {
            source: "hello".into(),
            version: "1:1.0-1".into(),
            stanza: String::new(),
            files: vec![file("hello_1.0.orig.tar.gz", b"orig")],
            dsc: file("hello_1.0-1.dsc", b"dsc"),
        };
        let dsc = Entry::blob(Digest::of(b"dsc"), 3, serde_json::to_value(&meta).unwrap());
        let sibling = |n: &str| (n == "hello_1.0-1.dsc").then(|| dsc.clone());
        let dir = "dists/noble/main/hello_1.0-1_source";
        let orig = |data: &[u8]| Entry::blob(Digest::of(data), 4, Value::Null);
        let it = Deb
            .file_of(
                &format!("{dir}/hello_1.0.orig.tar.gz"),
                &orig(b"orig"),
                &sibling,
            )
            .unwrap();
        assert_eq!(
            (it.name.as_str(), it.version.as_str()),
            ("hello", "1:1.0-1")
        );
        assert_eq!(it.extra, "noble/main source");
        let other = format!("{dir}/hello_1.0.orig.tar.gz");
        assert!(Deb.file_of(&other, &orig(b"other"), &sibling).is_none());
        let unlisted = format!("{dir}/notes.txt");
        assert!(Deb.file_of(&unlisted, &orig(b"orig"), &sibling).is_none());
        let elsewhere = "dists/noble/main/hello_1.0-2_source/hello_1.0.orig.tar.gz";
        assert!(Deb.file_of(elsewhere, &orig(b"orig"), &sibling).is_none());
        let deb = "dists/noble/main/hello_1.0_all.deb";
        assert!(Deb.file_of(deb, &orig(b"orig"), &sibling).is_none());
    }
}
