// SPDX-License-Identifier: AGPL-3.0-only

//! Verbatim mirror over HTTP: upstream index and Release files are kept
//! byte for byte (with their signature), pool files are fetched and
//! checked against the indices, and a dist is switched to its new indices
//! only when every file they reference is in place.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pkgpod_base::addr::Address;
use pkgpod_deb::verify::{Keyring, inrelease_text_unverified};
use serde::Serialize;

use crate::cache::HashCache;
use crate::fetch::{FetchError, Hashed, Http, PART, join_url};
use crate::release::{
    Entry, ListedIndexes, PoolFile, Release, ReleaseError, VARIANTS, checked_release, decompress,
    diff_downloads, packages_files, parseable, sources_files, variant_path,
};
use crate::{Error, retry_fs, safe_rel};

/// What to mirror.
#[derive(Debug, Clone)]
pub struct HttpMirror {
    /// Archive root, e.g. `http://deb.example.org/debian/`.
    pub url: String,
    pub dists: Vec<String>,
    /// Empty: every component the dist's Release lists.
    pub components: Vec<String>,
    /// Empty: every architecture the dist's Release lists.
    pub architectures: Vec<String>,
    /// `debian-installer` indices and their files.
    pub udebs: bool,
    /// Source indices and their files.
    pub sources: bool,
    /// With `sources`: a component whose Release lists no Sources is
    /// taken without (an import of what is there), rather than failed.
    pub sources_if_listed: bool,
    /// Which index files of the Release are kept besides the package
    /// lists.
    pub indexes: Indexes,
    /// Further files of the Release to keep, as globs on paths relative
    /// to `dists/<dist>/` (e.g. `Contents-*` of every architecture).
    pub extras: Vec<String>,
    /// Trusted upstream keys; `None` mirrors without checking signatures.
    pub keyring: Option<Keyring>,
    /// Writes `project/trace/<host>` and `_hierarchy` after a sync that
    /// went well.
    pub trace: Option<crate::trace::Trace>,
    /// Pool paths the indices reference but upstream does not serve
    /// (404/410) that are accepted as missing.
    pub ignore_missing: BTreeSet<String>,
    pub parallel: usize,
    pub retries: u32,
    /// Re-hash every present pool file instead of trusting the cache.
    pub verify_all: bool,
    /// Delete pool files no dist references (otherwise only report them;
    /// the default, so an adopted tree is never cleaned unasked).
    pub prune: bool,
    /// Delete nothing when more than this many files would go.
    pub max_delete: usize,
    /// Take a Release older than the one served (an upstream that went
    /// back on purpose); otherwise that dist fails.
    pub allow_older: bool,
}

impl HttpMirror {
    /// Mirrors the archive at `src`: an http(s) base, or a directory on
    /// the server.
    pub fn at(src: &Address, dists: &[&str]) -> Result<Self, Error> {
        let url = match src {
            Address::Http(a) => a.to_string(),
            Address::Local(d) => reqwest::Url::from_directory_path(d.path())
                .map_err(|()| Error::Config(format!("{d}: not a directory to read")))?
                .to_string(),
            Address::Rsync(_) | Address::Registry(_) => {
                return Err(Error::Config(
                    "an archive is read over http(s) or from a directory on the server".into(),
                ));
            }
        };
        Ok(Self {
            url,
            dists: dists.iter().map(|d| d.to_string()).collect(),
            components: vec![],
            architectures: vec![],
            udebs: false,
            sources: false,
            sources_if_listed: false,
            indexes: Indexes::Packages,
            extras: vec![],
            keyring: None,
            trace: None,
            ignore_missing: BTreeSet::new(),
            parallel: 8,
            retries: 3,
            verify_all: false,
            prune: false,
            max_delete: 10_000,
            allow_older: false,
        })
    }
}

/// Which of the files a dist's Release lists a mirror keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indexes {
    /// Every file it lists for the components and architectures chosen
    /// ([`ListedIndexes`]): translations, Contents, dep11, cnf, pdiffs
    /// (with the patches their Index lists), component Release files;
    /// the debian-installer ones with `udebs`, the source ones with
    /// `sources`.
    All,
    /// The package lists alone (Packages, Sources, their component
    /// Release).
    Packages,
}

impl Indexes {
    pub fn parse(s: &str) -> Result<Indexes, Error> {
        match s {
            "all" => Ok(Indexes::All),
            "packages" => Ok(Indexes::Packages),
            _ => Err(Error::Config(format!("indexes {s:?}: all or packages"))),
        }
    }
}

/// Where and how a sync runs.
pub struct Ctx<'a> {
    pub http: &'a Http,
    /// The mirrored tree (served as is).
    pub dest: &'a Path,
    /// Private state (hash cache), outside the served tree.
    pub state_dir: &'a Path,
    pub cancel: &'a AtomicBool,
    pub log: &'a (dyn Fn(&str) + Sync),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DistReport {
    pub dist: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub indices: usize,
    /// Index files taken over from the current tree (unchanged upstream).
    pub indices_reused: usize,
    pub packages: usize,
    pub restarts: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncReport {
    pub dists: Vec<DistReport>,
    /// Pool files the new indices reference.
    pub pool_files: usize,
    pub downloaded: usize,
    pub downloaded_bytes: u64,
    pub resumed: usize,
    /// Present files whose content did not match and were fetched again.
    pub replaced: usize,
    pub ignored_missing: Vec<String>,
    /// Pool files upstream answered 404 or 410 for (and not on the
    /// ignore list): the dists that need them did not switch.
    pub missing_upstream: Vec<String>,
    pub deleted: usize,
    /// Unreferenced files left in place (prune off, or the brake).
    pub would_delete: usize,
    pub brake: bool,
    pub warnings: Vec<String>,
    /// How many times the run went again because the upstream's Release
    /// files changed while it ran.
    pub reruns: u32,
    /// The upstream's archive serial, as its trace gave it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
}

impl SyncReport {
    pub fn ok(&self) -> bool {
        self.dists.iter().all(|d| d.ok)
    }
}

const STAGING: &str = ".pkgpod-tmp-";
const OLD: &str = ".pkgpod-old-";
/// A pool file's replacement, until its dist switches.
const NEXT: &str = ".pkgpod-next";

/// Mirrors `m` into `ctx.dest`. Returns `Err` only for problems that stop
/// the whole run (configuration, the destination, interruption); a failed
/// dist keeps its previous indices and is reported.
pub fn sync(m: &HttpMirror, ctx: &Ctx) -> Result<SyncReport, Error> {
    let mut m = m.clone();
    m.validate()?;
    fs::create_dir_all(ctx.dest.join("dists"))?;
    let disk = MirrorFs::open(ctx.dest)?;
    clean_staging(&ctx.dest.join("dists"))?;
    let started = time::OffsetDateTime::now_utc();
    let mut cache = HashCache::load(ctx.state_dir);
    let mut report = SyncReport::default();
    let res = run_checked(&m, ctx, &disk, &mut cache, &mut report);
    // Keep what was learnt even when the run failed or was interrupted:
    // what the cache learnt since the run's flush (all of it, on a path
    // that stopped before that) is flushed by the save before the cache
    // vouches for it, and left out if that flush or the run's failed. A
    // cache that learnt and lost nothing is not written (as when no
    // dist staged).
    cache.retain(|rel| ctx.dest.join(rel).is_file());
    let saved = cache.save(&disk);
    res?;
    saved?;
    if report.ok()
        && let Some(t) = &m.trace
    {
        // Best effort: an upstream without traces has no serial.
        let get = |p: &str| {
            let b = ctx
                .http
                .get_retry(&join_url(&m.url, p), m.retries, ctx.cancel);
            b.ok().and_then(|b| String::from_utf8(b).ok())
        };
        report.serial = crate::trace::serial_names(&t.upstream)
            .iter()
            .find_map(|p| crate::trace::serial_of(&get(p)?));
        let hierarchy = get(&format!(
            "{}/{}",
            crate::trace::DIR,
            crate::trace::HIERARCHY
        ));
        t.write(
            ctx.dest,
            started,
            report.serial.as_deref(),
            hierarchy.as_deref(),
        )?;
    }
    Ok(report)
}

/// [`run`], then each dist's Release read from the upstream again: when
/// one changed while the run went, the run goes again, at most
/// [`crate::rsync::RERUNS`] times; a dist that changed after the last
/// fails (it is served as the last run switched it).
fn run_checked(
    m: &HttpMirror,
    ctx: &Ctx,
    disk: &MirrorFs,
    cache: &mut HashCache,
    report: &mut SyncReport,
) -> Result<(), Error> {
    run(m, ctx, disk, cache, report)?;
    for rerun in 1..=crate::rsync::RERUNS + 1 {
        if !report.ok() {
            return Ok(());
        }
        let changed = changed_upstream(m, ctx)?;
        if changed.is_empty() {
            return Ok(());
        }
        if rerun > crate::rsync::RERUNS {
            for d in report
                .dists
                .iter_mut()
                .filter(|d| changed.contains(&d.dist))
            {
                let why = format!(
                    "its Release changed upstream again during the sync, after {} more runs; it is served as the last one switched it",
                    crate::rsync::RERUNS
                );
                (ctx.log)(&format!("{}: FAILED: {why}", d.dist));
                d.ok = false;
                d.error = Some(why);
            }
            return Ok(());
        }
        (ctx.log)(&format!(
            "{}: the upstream's Release changed during the sync; running again ({rerun} of {})",
            changed.join(", "),
            crate::rsync::RERUNS
        ));
        let before = std::mem::take(report);
        run(m, ctx, disk, cache, report)?;
        report.downloaded += before.downloaded;
        report.downloaded_bytes += before.downloaded_bytes;
        report.resumed += before.resumed;
        report.replaced += before.replaced;
        report.deleted += before.deleted;
        report.warnings.splice(0..0, before.warnings);
        report.reruns = rerun;
    }
    Ok(())
}

/// The dists whose Release the upstream serves now is not the one
/// switched in (InRelease, else Release, by [`same_release`]; one it no
/// longer serves, or that cannot be read, too).
fn changed_upstream(m: &HttpMirror, ctx: &Ctx) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    for d in &m.dists {
        let dir = ctx.dest.join("dists").join(d);
        let name = if dir.join("InRelease").is_file() {
            "InRelease"
        } else {
            "Release"
        };
        let url = join_url(&m.url, &format!("dists/{d}/{name}"));
        let now = match ctx.http.get_retry(&url, m.retries, ctx.cancel) {
            Ok(b) => Some(b),
            Err(FetchError::Interrupted) => return Err(Error::Interrupted),
            Err(_) => None,
        };
        let served = fs::read(dir.join(name)).ok();
        let same = match (&served, &now) {
            (Some(a), Some(b)) => same_release(name, a, b),
            _ => false,
        };
        if !same {
            out.push(d.clone());
        }
    }
    Ok(out)
}

/// Whether the Release file `name` (InRelease or Release) `a` is `b`:
/// the same `Date:` and files listed, read from InRelease's signed
/// text (an upstream that signs as it serves gives other bytes of the
/// same Release each time); byte for byte where either cannot be read.
fn same_release(name: &str, a: &[u8], b: &[u8]) -> bool {
    let parse = |data: &[u8]| {
        let text = match name {
            "InRelease" => inrelease_text_unverified(data).ok()?,
            _ => String::from_utf8(data.to_vec()).ok()?,
        };
        Release::parse(&text).ok()
    };
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => x.fields.get("Date") == y.fields.get("Date") && x.files == y.files,
        _ => a == b,
    }
}

impl HttpMirror {
    /// Checks the configuration and normalizes it (URL ends with `/`).
    pub fn validate(&mut self) -> Result<(), Error> {
        check_config(self)
    }
}

fn check_config(m: &mut HttpMirror) -> Result<(), Error> {
    if !(m.url.starts_with("http://")
        || m.url.starts_with("https://")
        || m.url.starts_with("file:///"))
    {
        return Err(Error::Config(format!(
            "{:?} is not an http(s) or file:/// URL",
            m.url
        )));
    }
    if !m.url.ends_with('/') {
        m.url.push('/');
    }
    if m.dists.is_empty() {
        return Err(Error::Config("no dists to mirror".into()));
    }
    for d in &m.dists {
        safe_rel(d).map_err(|_| Error::Config(format!("invalid dist {d:?}")))?;
        if d.split('/').any(|c| c.starts_with('.')) {
            return Err(Error::Config(format!("invalid dist {d:?}")));
        }
    }
    for p in &m.extras {
        glob::Pattern::new(p).map_err(|e| Error::Config(format!("extras pattern {p:?}: {e}")))?;
    }
    if let Some(t) = &m.trace {
        t.validate()?;
    }
    m.parallel = m.parallel.max(1);
    Ok(())
}

/// Removes staging and old dist directories an interrupted run left.
fn clean_staging(dists: &Path) -> Result<(), Error> {
    fn walk(dir: &Path, depth: usize) -> Result<(), Error> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Ok(());
        };
        for e in rd {
            let e = e?;
            let name = e.file_name().to_string_lossy().to_string();
            if !e.file_type()?.is_dir() {
                continue;
            }
            if name.starts_with(STAGING) || name.starts_with(OLD) {
                fs::remove_dir_all(e.path())?;
            } else if depth > 0 && !name.starts_with('.') {
                walk(&e.path(), depth - 1)?;
            }
        }
        Ok(())
    }
    walk(dists, 2)
}

/// A dist whose new indices are staged.
struct Staged {
    dist: String,
    staging: PathBuf,
    files: BTreeMap<String, PoolFile>,
    report: DistReport,
}

pub(crate) enum DistErr {
    /// Upstream changed while we read it: start the dist over.
    Changed(String),
    Fatal(String),
    Interrupted,
}

pub(crate) fn fe(what: &str, e: FetchError) -> DistErr {
    match e {
        FetchError::Interrupted => DistErr::Interrupted,
        e => DistErr::Fatal(format!("{what}: {e}")),
    }
}

fn run(
    m: &HttpMirror,
    ctx: &Ctx,
    disk: &MirrorFs,
    cache: &mut HashCache,
    report: &mut SyncReport,
) -> Result<(), Error> {
    let dists_dir = ctx.dest.join("dists");

    // 1. Release and indices of every dist, into staging directories.
    let mut staged: Vec<Staged> = Vec::new();
    let mut failed: Vec<DistReport> = Vec::new();
    for (n, dist) in m.dists.iter().enumerate() {
        let staging = dists_dir.join(format!(
            "{STAGING}{}-{}-{n}",
            dist.replace('/', "_"),
            std::process::id()
        ));
        let mut restarts = 0;
        loop {
            let _ = fs::remove_dir_all(&staging);
            match stage_dist(m, ctx, cache, dist, &staging) {
                Ok(Staging {
                    files,
                    indices,
                    reused,
                    packages,
                }) => {
                    (ctx.log)(&format!(
                        "{dist}: {indices} index file(s) ({reused} unchanged), {packages} package file(s)"
                    ));
                    staged.push(Staged {
                        dist: dist.clone(),
                        staging: staging.clone(),
                        files,
                        report: DistReport {
                            dist: dist.clone(),
                            ok: true,
                            error: None,
                            indices,
                            indices_reused: reused,
                            packages,
                            restarts,
                        },
                    });
                    break;
                }
                Err(DistErr::Changed(why)) if restarts < 3 => {
                    restarts += 1;
                    (ctx.log)(&format!(
                        "{dist}: upstream changed ({why}); starting the dist over"
                    ));
                }
                Err(DistErr::Interrupted) => {
                    remove_staging(&staged, &staging);
                    return Err(Error::Interrupted);
                }
                Err(DistErr::Changed(why) | DistErr::Fatal(why)) => {
                    let _ = fs::remove_dir_all(&staging);
                    (ctx.log)(&format!("{dist}: FAILED: {why}"));
                    failed.push(DistReport {
                        dist: dist.clone(),
                        ok: false,
                        error: Some(why),
                        restarts,
                        ..Default::default()
                    });
                    break;
                }
            }
        }
    }

    // 2. Pool files of the staged dists. The first dist to list a path
    // decides its content; a dist that disagrees fails. One that lists
    // it by another hash (SHA512 where the first gave SHA256) adds that:
    // the file is checked by both.
    let mut wanted: BTreeMap<String, PoolFile> = BTreeMap::new();
    let mut keep = Vec::new();
    let mut clashed: Vec<String> = Vec::new();
    for s in staged {
        let clash = s
            .files
            .values()
            .find(|f| wanted.get(&f.path).is_some_and(|w| !w.agrees(f)));
        if let Some(f) = clash {
            let why = format!("{} has other content than in an earlier dist", f.path);
            (ctx.log)(&format!("{}: FAILED: {why}", s.dist));
            let _ = fs::remove_dir_all(&s.staging);
            clashed.extend(s.files.keys().cloned());
            failed.push(DistReport {
                ok: false,
                error: Some(why),
                ..s.report
            });
            continue;
        }
        for f in s.files.values() {
            match wanted.get_mut(&f.path) {
                Some(w) => w.sums.merge(&f.sums),
                None => {
                    wanted.insert(f.path.clone(), f.clone());
                }
            }
        }
        keep.push(s);
    }
    let staged = keep;
    report.pool_files = wanted.len();
    let replacements = Replacements::default();
    let failures = match fetch_pool(m, ctx, cache, &wanted, &replacements, report) {
        Ok(f) => f,
        Err(e) => {
            remove_staging(&staged, Path::new(""));
            return Err(e);
        }
    };

    // Files of dists that do not switch stay protected from cleanup: they
    // were (partly) fetched for them and the next run needs them.
    let mut protect: HashSet<String> = clashed.into_iter().collect();

    // New pool files and staged indices must be on disk before any dist
    // points at them (and before the hash cache vouches for them). With
    // no dist staged there are none (the pool files fetched are those
    // the staged dists name) and nothing switches: no flush, which is
    // of the whole filesystem and waits for every other writer's data
    // on it as well.
    if !staged.is_empty()
        && let Err(e) = cache.flush(disk)
    {
        remove_staging(&staged, Path::new(""));
        return Err(e);
    }

    // 3. Switch every dist whose files are all in place.
    for s in staged {
        let bad: Vec<&String> = s
            .files
            .keys()
            .filter(|p| failures.contains_key(*p))
            .collect();
        if !bad.is_empty() {
            let why = format!(
                "{} pool file(s) could not be fetched, e.g. {}: {}",
                bad.len(),
                bad[0],
                failures[bad[0]]
            );
            (ctx.log)(&format!(
                "{}: FAILED: {why}; the previous indices stay",
                s.dist
            ));
            let _ = fs::remove_dir_all(&s.staging);
            protect.extend(s.files.keys().cloned());
            failed.push(DistReport {
                ok: false,
                error: Some(why),
                ..s.report
            });
            continue;
        }
        let target = dists_dir.join(&s.dist);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // Its pool files of new content under an old name, in place only
        // now: until this switch the indices served named the old content.
        for f in s.files.values() {
            if let Some((n, hashed)) = replacements.take(&f.path) {
                let full = ctx.dest.join(&f.path);
                fs::rename(&n, &full).inspect_err(|_| {
                    let _ = fs::remove_file(&n);
                })?;
                cache.put_hashed(&f.path, &full, &hashed);
            }
        }
        crate::swap_dir(&s.staging, &target)?;
        (ctx.log)(&format!("{}: switched to the new indices", s.dist));
        report.dists.push(s.report);
    }
    // Replacements no switched dist lists.
    drop(replacements);
    // A configured dist with neither new nor old indices: what it would
    // reference is unknown (e.g. an adopted tree), so nothing is deleted.
    let unknown: Vec<String> = failed
        .iter()
        .filter(|d| {
            let dir = dists_dir.join(&d.dist);
            !dir.join("Release").is_file() && !dir.join("InRelease").is_file()
        })
        .map(|d| d.dist.clone())
        .collect();
    report.dists.extend(failed);
    let order = |d: &str| m.dists.iter().position(|x| x == d);
    report.dists.sort_by_key(|d| order(&d.dist));

    // 4. Pool files no dist on disk references any more.
    if !unknown.is_empty() {
        let w = format!(
            "pool cleanup skipped: no indices for {} yet",
            unknown.join(", ")
        );
        (ctx.log)(&w);
        report.warnings.push(w);
        return Ok(());
    }
    cleanup(m, ctx, report, &protect)
}

/// The filesystem holding a mirror, opened when a run starts, before
/// it writes anything: every flush of the run goes through this one
/// handle. Linux reports a writeback error of a filesystem to a
/// `syncfs` relative to when the handle was opened, and marks it seen
/// once reported: a handle opened later, after another `syncfs` of
/// that filesystem (another mirror's run, `sync -f`) reported the
/// error, is not told of it, and its flush would say the run's files
/// are on the disk when they may not be.
pub struct MirrorFs {
    dir: PathBuf,
    file: fs::File,
    #[cfg(test)]
    handle: usize,
}

impl MirrorFs {
    /// Opens the mirror `dir`, which exists, for the flushes of a run.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        let file = fs::File::open(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            #[cfg(test)]
            handle: crate::testing::opened(dir),
        })
    }

    /// Flushes the filesystem (one `syncfs`, not an fsync per file):
    /// fails when a write to it failed since the run opened it and no
    /// flush of the run reported that yet.
    pub fn flush(&self) -> Result<(), Error> {
        #[cfg(test)]
        crate::testing::flush(&self.dir, self.handle)?;
        rustix::fs::syncfs(&self.file).map_err(|e| {
            Error::Io(std::io::Error::other(format!(
                "syncfs {}: {e}",
                self.dir.display()
            )))
        })
    }
}

fn remove_staging(staged: &[Staged], extra: &Path) {
    for s in staged {
        let _ = fs::remove_dir_all(&s.staging);
    }
    if !extra.as_os_str().is_empty() {
        let _ = fs::remove_dir_all(extra);
    }
}

/// The upstream Release files as fetched: (name, bytes).
pub(crate) type RawFiles = Vec<(&'static str, Vec<u8>)>;

/// Verified Release text of a dist, and the raw files to keep.
pub(crate) fn release_of(
    m: &HttpMirror,
    ctx: &Ctx,
    base: &str,
) -> Result<(Release, RawFiles), DistErr> {
    let get = |name: &str| match ctx
        .http
        .get_retry(&join_url(base, name), m.retries, ctx.cancel)
    {
        Ok(b) => Ok(Some(b)),
        Err(FetchError::Missing(_)) => Ok(None),
        Err(e) => Err(fe(name, e)),
    };
    let inrelease = get("InRelease")?;
    let release = get("Release")?;
    let gpg = get("Release.gpg")?;
    let rel = checked_release(
        m.keyring.as_ref(),
        inrelease.as_deref(),
        release.as_deref(),
        gpg.as_deref(),
    )
    .map_err(|e| match e {
        ReleaseError::Changed(why) => DistErr::Changed(why),
        ReleaseError::Bad(why) => DistErr::Fatal(why),
    })?;
    let mut raw = Vec::new();
    for (name, data) in [
        ("InRelease", inrelease),
        ("Release", release),
        ("Release.gpg", gpg),
    ] {
        if let Some(d) = data {
            raw.push((name, d));
        }
    }
    Ok((rel, raw))
}

/// An index group: (directory, base name, required).
pub(crate) type IndexGroup = (String, &'static str, bool);

/// The components and architectures of a dist chosen, and its index
/// groups for them.
pub(crate) type Chosen = (Vec<String>, Vec<String>, Vec<IndexGroup>);

/// Index groups of a dist (directory, base name, required) for the
/// selected components and architectures, and those components and
/// architectures.
pub(crate) fn index_groups(m: &HttpMirror, rel: &Release) -> Result<Chosen, DistErr> {
    let pick = |field: &str, want: &[String], what: &str| -> Result<Vec<String>, DistErr> {
        let listed = rel.list(field);
        if want.is_empty() {
            return Ok(listed
                .into_iter()
                .filter(|x| x != "all" && x != "source")
                .collect());
        }
        if let Some(x) = want.iter().find(|x| !listed.contains(x)) {
            return Err(DistErr::Fatal(format!(
                "{what} {x:?} is not in the dist's Release ({})",
                listed.join(" ")
            )));
        }
        Ok(want.to_vec())
    };
    let comps = pick("Components", &m.components, "component")?;
    let archs = pick("Architectures", &m.architectures, "architecture")?;

    // Index groups: (directory, base name, required, kind).
    let mut groups: Vec<(String, &'static str, bool)> = Vec::new();
    for c in &comps {
        for a in &archs {
            groups.push((format!("{c}/binary-{a}"), "Packages", true));
            if m.udebs {
                groups.push((
                    format!("{c}/debian-installer/binary-{a}"),
                    "Packages",
                    false,
                ));
            }
        }
        if rel
            .files
            .keys()
            .any(|p| p.starts_with(&format!("{c}/binary-all/")))
        {
            groups.push((format!("{c}/binary-all"), "Packages", false));
        }
        let listed = rel
            .files
            .keys()
            .any(|p| p.starts_with(&format!("{c}/source/Sources")));
        if m.sources && (listed || !m.sources_if_listed) {
            groups.push((format!("{c}/source"), "Sources", true));
        }
    }
    Ok((comps, archs, groups))
}

/// Fetches Release and the selected indices of `dist` into `staging`;
/// returns the pool files they reference.
fn stage_dist(
    m: &HttpMirror,
    ctx: &Ctx,
    cache: &mut HashCache,
    dist: &str,
    staging: &Path,
) -> Result<Staging, DistErr> {
    let base = join_url(&m.url, &format!("dists/{dist}")) + "/";
    let (rel, raw) = release_of(m, ctx, &base)?;
    let current = ctx.dest.join("dists").join(dist);
    let served = served_release(&current);
    // A validly signed but older Release (a stale upstream mirror, or a
    // replay) would roll the dist back, and prune would then delete the
    // newer packages.
    if !m.allow_older
        && let Some(served) = &served
        && let (Some(new), Some(old)) = (rel.date(), served.date())
        && new < old
    {
        let date = |r: &Release| r.fields.get("Date").unwrap_or("").trim().to_string();
        return Err(DistErr::Fatal(format!(
            "the upstream's Release (Date: {}) is older than the one served ({}); if the upstream went back on purpose, set allow_older=true and sync again",
            date(&rel),
            date(served)
        )));
    }
    let (comps, archs, groups) = index_groups(m, &rel)?;
    let mut todo: BTreeSet<String> = BTreeSet::new();
    for (dir, base_name, _) in &groups {
        for ext in VARIANTS {
            let p = variant_path(dir, base_name, ext);
            if rel.files.contains_key(&p) {
                todo.insert(p);
            }
        }
        let r = format!("{dir}/Release");
        if rel.files.contains_key(&r) {
            todo.insert(r);
        }
    }
    if m.indexes == Indexes::All {
        let all = ListedIndexes::new(&rel, &comps, &archs, m.udebs, m.sources);
        todo.extend(rel.files.keys().filter(|p| all.wants(p)).cloned());
    }
    let patterns: Vec<glob::Pattern> = m
        .extras
        .iter()
        .map(|p| glob::Pattern::new(p).expect("checked"))
        .collect();
    for p in rel.files.keys() {
        if patterns.iter().any(|g| g.matches(p)) {
            todo.insert(p.clone());
        }
    }

    // Fetch them, in parallel; a listed file upstream does not serve is
    // absent. An index the current tree already has with the hash Release
    // lists is linked over instead of fetched again (it is re-hashed, not
    // trusted, but where the hash cache knows it unchanged).
    fs::create_dir_all(staging).map_err(|e| DistErr::Fatal(e.to_string()))?;
    let parse: BTreeSet<String> = groups
        .iter()
        .flat_map(|(dir, base_name, _)| {
            VARIANTS
                .iter()
                .filter(|e| parseable(e))
                .map(move |e| variant_path(dir, base_name, e))
        })
        .collect();
    let at = IndexFetch {
        m,
        ctx,
        base: &base,
        dist,
        current: &current,
        staging,
        by_hash: rel.by_hash(),
        parse: &parse,
        cache: Mutex::new(cache),
    };
    let items: Vec<(String, Entry)> = todo
        .iter()
        .map(|p| (p.clone(), rel.files[p].clone()))
        .collect();
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut got: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut reused = at.fetch(&items, &mut dirs, &mut got)?;
    // The patches each pdiff Index lists, beside it: apt asks for them
    // before the whole index.
    let mut patches: Vec<(String, Entry)> = Vec::new();
    for (path, _) in items.iter().filter(|(p, _)| got.contains_key(p)) {
        let Some(dir) = path.strip_suffix("/Index").filter(|d| d.ends_with(".diff")) else {
            continue;
        };
        let text = fs::read_to_string(staging.join(path))
            .map_err(|e| DistErr::Fatal(format!("{path}: {e}")))?;
        let listed = diff_downloads(&text).map_err(|e| DistErr::Fatal(format!("{path}: {e}")))?;
        patches.extend(
            listed
                .into_iter()
                .map(|(name, entry)| (format!("{dir}/{name}"), entry)),
        );
    }
    // Those the Release lists as well came with it.
    patches.retain(|(p, _)| !todo.contains(p));
    reused += at.fetch(&patches, &mut dirs, &mut got)?;

    // Parse the best variant of every group.
    let mut files: BTreeMap<String, PoolFile> = BTreeMap::new();
    for (dir, base_name, required) in &groups {
        let best = VARIANTS
            .iter()
            .filter(|ext| parseable(ext))
            .find_map(|ext| {
                got.get(&variant_path(dir, base_name, ext))
                    .map(|d| (*ext, d))
            });
        let Some((ext, data)) = best else {
            if *required {
                return Err(DistErr::Fatal(format!(
                    "no usable {dir}/{base_name} index upstream"
                )));
            }
            continue;
        };
        let text = decompress(ext, data).map_err(|e| DistErr::Fatal(format!("{dir}: {e}")))?;
        let list = if *base_name == "Sources" {
            sources_files(&text)
        } else {
            packages_files(&text)
        }
        .map_err(|e| DistErr::Fatal(format!("{dir}: {e}")))?;
        for f in list {
            if f.path.starts_with("dists/") || f.path == "dists" {
                return Err(DistErr::Fatal(format!(
                    "{dir}: {} points into dists/",
                    f.path
                )));
            }
            match files.get_mut(&f.path) {
                Some(old) if !old.agrees(&f) => {
                    return Err(DistErr::Fatal(format!(
                        "{} is listed twice with different content",
                        f.path
                    )));
                }
                Some(old) => old.sums.merge(&f.sums),
                None => {
                    files.insert(f.path.clone(), f);
                }
            }
        }
    }
    // The by-hash files of the Release this one replaces stay until the
    // next switch: a client that read it a moment before asks for them.
    // The same indices again (every run stages the dist anew) keep all
    // there is: the previous generation is not dropped by a sync that
    // brought nothing new.
    if at.by_hash
        && let Some(old) = &served
    {
        let mut kept: Vec<PathBuf> = old
            .files
            .iter()
            .flat_map(|(path, entry)| {
                let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
                let sep = if dir.is_empty() { "" } else { "/" };
                entry
                    .by_hash()
                    .into_iter()
                    .map(move |name| PathBuf::from(format!("{dir}{sep}{name}")))
            })
            .collect();
        if old.files == rel.files {
            let by_hash_dirs = dirs
                .iter()
                .filter(|d| d.parent().is_some_and(|p| p.ends_with("by-hash")));
            for d in by_hash_dirs {
                let Ok(d) = d.strip_prefix(staging) else {
                    continue;
                };
                let Ok(rd) = fs::read_dir(current.join(d)) else {
                    continue;
                };
                kept.extend(rd.flatten().map(|e| d.join(e.file_name())));
            }
        }
        for bh in kept {
            let (from, to) = (current.join(&bh), staging.join(&bh));
            if !from.is_file() || to.exists() || !to.parent().is_some_and(Path::is_dir) {
                continue;
            }
            if fs::hard_link(&from, &to).is_err() {
                fs::copy(&from, &to)
                    .map_err(|e| DistErr::Fatal(format!("{}: {e}", to.display())))?;
            }
        }
    }
    for (name, data) in raw {
        fs::write(staging.join(name), data).map_err(|e| DistErr::Fatal(e.to_string()))?;
    }
    let n = files.len();
    Ok(Staging {
        files,
        indices: got.len(),
        reused,
        packages: n,
    })
}

/// The Release a dist is served with now (in `dir`, `dists/<dist>/`),
/// read without checking its signature again: it was checked when it
/// came.
fn served_release(dir: &Path) -> Option<Release> {
    let text = match fs::read(dir.join("Release")) {
        Ok(b) => String::from_utf8(b).ok()?,
        Err(_) => inrelease_text_unverified(&fs::read(dir.join("InRelease")).ok()?).ok()?,
    };
    Release::parse(&text).ok()
}

/// Where a dist's index files are fetched to, and how.
struct IndexFetch<'a> {
    m: &'a HttpMirror,
    ctx: &'a Ctx<'a>,
    /// The dist's URL.
    base: &'a str,
    dist: &'a str,
    /// The dist as it is served now.
    current: &'a Path,
    staging: &'a Path,
    by_hash: bool,
    /// The package lists, read for their pool files (kept in memory);
    /// the other files are streamed to the disk.
    parse: &'a BTreeSet<String>,
    cache: Mutex<&'a mut HashCache>,
}

impl IndexFetch<'_> {
    /// Fetches `items` (paths under the dist and what they must be) into
    /// the staging directory, in parallel, its directories added to
    /// `dirs`; those upstream serves go into `got`, the package lists
    /// with their bytes. Returns how many were taken over from the
    /// current tree.
    fn fetch(
        &self,
        items: &[(String, Entry)],
        dirs: &mut BTreeSet<PathBuf>,
        got: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<usize, DistErr> {
        // Directories first, one at a time: creating the same directories
        // from several threads at once is racy on some FUSE filesystems
        // (mergerfs).
        let mut new: BTreeSet<PathBuf> = BTreeSet::new();
        for (path, entry) in items {
            let parent = self
                .staging
                .join(path)
                .parent()
                .expect("has parent")
                .to_path_buf();
            if self.by_hash {
                for name in entry.by_hash() {
                    let (family, _) = name.rsplit_once('/').expect("by-hash/<family>/<hash>");
                    new.insert(parent.join(family));
                }
            }
            new.insert(parent);
        }
        for d in new.difference(dirs) {
            retry_fs(|| fs::create_dir_all(d))
                .map_err(|e| DistErr::Fatal(format!("{}: {e}", d.display())))?;
        }
        dirs.extend(new);
        let fetched = par_map(items, self.m.parallel, |(path, entry)| {
            self.one(path, entry)
        });
        let mut reused = 0;
        let mut first_err = None;
        for ((path, _), r) in items.iter().zip(fetched) {
            match r {
                Ok(Some((data, was_reused))) => {
                    reused += usize::from(was_reused);
                    got.insert(path.clone(), data);
                }
                Ok(None) => {}
                // Interrupted wins, then a change upstream (restart), then the rest.
                Err(e) => {
                    let rank = |e: &DistErr| match e {
                        DistErr::Interrupted => 0,
                        DistErr::Changed(_) => 1,
                        DistErr::Fatal(_) => 2,
                    };
                    if first_err.as_ref().is_none_or(|f| rank(&e) < rank(f)) {
                        first_err = Some(e);
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(reused),
        }
    }

    /// One index file into the staging directory: its bytes (a package
    /// list's; none of another) and whether it was taken over from the
    /// current tree, or `None` when upstream does not serve it.
    fn one(&self, path: &str, entry: &Entry) -> Result<Option<(Vec<u8>, bool)>, DistErr> {
        let (m, ctx, staging) = (self.m, self.ctx, self.staging);
        let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
        let sep = if dir.is_empty() { "" } else { "/" };
        let out = staging.join(path);
        let at = |p: &Path, e: std::io::Error| DistErr::Fatal(format!("{}: {e}", p.display()));
        let mkdir = |p: &Path| {
            retry_fs(|| fs::create_dir_all(p.parent().expect("has parent"))).map_err(|e| at(p, e))
        };
        let write = |p: &Path, data: &[u8]| retry_fs(|| fs::write(p, data)).map_err(|e| at(p, e));
        let checked = |r: Result<Option<Hashed>, Error>| match r {
            Ok(h) => Ok(h),
            Err(Error::Interrupted) => Err(DistErr::Interrupted),
            Err(e) => Err(DistErr::Fatal(format!("{path}: {e}"))),
        };
        // Under every hash Release lists and the file was checked by:
        // apt asks for the strongest.
        let by_hash_copy = |data_at: &Path| -> Result<(), DistErr> {
            if self.by_hash {
                for name in entry.by_hash() {
                    let bh = staging.join(format!("{dir}{sep}{name}"));
                    mkdir(&bh)?;
                    if fs::hard_link(data_at, &bh).is_err() {
                        fs::copy(data_at, &bh).map_err(|e| at(&bh, e))?;
                    }
                }
            }
            Ok(())
        };
        // Link big files (no second copy); small ones are just written: a
        // link saves nothing there, and some FUSE filesystems do not
        // really link empty files.
        let take_over = |local: &Path, data: Option<&[u8]>| -> Result<(), DistErr> {
            mkdir(&out)?;
            if entry.size >= (1 << 20) && fs::hard_link(local, &out).is_ok() {
                return Ok(());
            }
            match data {
                Some(d) => write(&out, d),
                None => fs::copy(local, &out).map(drop).map_err(|e| at(&out, e)),
            }
        };
        let mut urls = vec![];
        // By its SHA256 where listed, else its SHA512.
        if self.by_hash
            && let Some(name) = entry.by_hash().first()
        {
            urls.push(join_url(self.base, &format!("{dir}{sep}{name}")));
        }
        urls.push(join_url(self.base, path));
        let local = self.current.join(path);
        let same_size = fs::metadata(&local).is_ok_and(|x| x.len() == entry.size);
        if self.parse.contains(path) {
            if same_size
                && let Ok(data) = fs::read(&local)
                && entry.matches(&data)
            {
                take_over(&local, Some(&data))?;
                by_hash_copy(&out)?;
                return Ok(Some((data, true)));
            }
            let mut data = None;
            for url in &urls {
                match ctx.http.get_retry(url, m.retries, ctx.cancel) {
                    Ok(b) => {
                        data = Some(b);
                        break;
                    }
                    Err(FetchError::Missing(_)) => continue,
                    Err(e) => return Err(fe(path, e)),
                }
            }
            let Some(data) = data else { return Ok(None) };
            if !entry.matches(&data) {
                return Err(DistErr::Changed(format!("{path} does not match Release")));
            }
            mkdir(&out)?;
            write(&out, &data)?;
            by_hash_copy(&out)?;
            return Ok(Some((data, false)));
        }
        // Another index (Contents, dep11 icons may be large): streamed,
        // and a large one the cache knows unchanged is not read again (a
        // small one is copied, not linked, so it is new each run).
        let rel = format!("dists/{}/{path}", self.dist);
        let cached = entry.size >= (1 << 20);
        let known = same_size
            && cached
            && self
                .cache
                .lock()
                .unwrap()
                .vouches(&rel, &local, &entry.sums);
        let read = match same_size && !known {
            true => checked(entry.matches_file(&local, ctx.cancel))?,
            false => None,
        };
        if known || read.is_some() {
            if cached && let Some(h) = &read {
                self.cache.lock().unwrap().put_hashed(&rel, &local, h);
            }
            take_over(&local, None)?;
            by_hash_copy(&out)?;
            return Ok(Some((Vec::new(), true)));
        }
        mkdir(&out)?;
        let mut fetched = false;
        // Checked by every hash Release lists as it comes.
        for url in &urls {
            match ctx
                .http
                .download(url, &out, entry.size, &entry.sums, m.retries, ctx.cancel)
            {
                Ok(_) => {
                    fetched = true;
                    break;
                }
                Err(FetchError::Missing(_)) => continue,
                // Not the size or hash Release lists.
                Err(FetchError::Bad(why)) if !why.starts_with("HTTP ") => {
                    return Err(DistErr::Changed(format!(
                        "{path} does not match Release ({why})"
                    )));
                }
                Err(e) => return Err(fe(path, e)),
            }
        }
        if !fetched {
            return Ok(None);
        }
        by_hash_copy(&out)?;
        Ok(Some((Vec::new(), false)))
    }
}

/// What [`stage_dist`] staged.
struct Staging {
    files: BTreeMap<String, PoolFile>,
    indices: usize,
    reused: usize,
    packages: usize,
}

/// `f` over `items` on up to `n` threads; results in input order.
pub(crate) fn par_map<T: Sync, R: Send>(
    items: &[T],
    n: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..n.clamp(1, items.len().max(1)) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        return;
                    }
                    *out[i].lock().unwrap() = Some(f(&items[i]));
                }
            });
        }
    });
    out.into_iter()
        .map(|m| m.into_inner().unwrap().expect("every item ran"))
        .collect()
}

/// Pool files fetched to replace present ones of other content: kept
/// beside them (`<file>.pkgpod-next`) until a dist that lists them
/// switches, since the indices served until then name the old content;
/// with their hashes, read as they came. Those left are removed when
/// this is dropped (on every return).
#[derive(Default)]
struct Replacements(Mutex<BTreeMap<String, (PathBuf, Hashed)>>);

impl Replacements {
    fn take(&self, rel: &str) -> Option<(PathBuf, Hashed)> {
        self.0.lock().unwrap().remove(rel)
    }
}

impl Drop for Replacements {
    fn drop(&mut self) {
        for (p, _) in self.0.get_mut().unwrap().values() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Brings every wanted pool file in place (a replacement beside it, in
/// `replacements`); returns the ones that failed.
fn fetch_pool(
    m: &HttpMirror,
    ctx: &Ctx,
    cache: &mut HashCache,
    wanted: &BTreeMap<String, PoolFile>,
    replacements: &Replacements,
    report: &mut SyncReport,
) -> Result<BTreeMap<String, String>, Error> {
    enum Outcome {
        Present,
        Downloaded {
            bytes: u64,
            resumed: bool,
            replaced: bool,
        },
        Ignored,
        Failed(String),
        Missing(String),
    }
    let items: Vec<&PoolFile> = wanted.values().collect();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let cache = Mutex::new(cache);
    let results: Mutex<Vec<(String, Outcome)>> = Mutex::new(Vec::new());
    let interrupted = AtomicBool::new(false);
    let fatal: Mutex<Option<Error>> = Mutex::new(None);
    let total = items.len();
    std::thread::scope(|scope| {
        for _ in 0..m.parallel.min(total.max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= total || interrupted.load(Ordering::Relaxed) {
                        return;
                    }
                    let f = items[i];
                    let full = ctx.dest.join(&f.path);
                    let outcome = (|| -> Result<Outcome, Error> {
                        let mut replaced = false;
                        if let Ok(meta) = fs::metadata(&full) {
                            if !m.verify_all
                                && cache.lock().unwrap().vouches(&f.path, &full, &f.sums)
                            {
                                return Ok(Outcome::Present);
                            }
                            if meta.len() == f.size {
                                let h = f.sums.hash_file(&full, ctx.cancel)?;
                                if f.sums.matched_by(&h) {
                                    cache.lock().unwrap().put_hashed(&f.path, &full, &h);
                                    return Ok(Outcome::Present);
                                }
                            }
                            replaced = true;
                        }
                        let url = join_url(&m.url, &f.path);
                        let to = if replaced {
                            let mut n = full.clone().into_os_string();
                            n.push(NEXT);
                            PathBuf::from(n)
                        } else {
                            full.clone()
                        };
                        match ctx
                            .http
                            .download(&url, &to, f.size, &f.sums, m.retries, ctx.cancel)
                        {
                            Ok(d) => {
                                if replaced {
                                    let r = (to, d.hashed.clone());
                                    replacements.0.lock().unwrap().insert(f.path.clone(), r);
                                } else {
                                    cache.lock().unwrap().put_hashed(&f.path, &full, &d.hashed);
                                }
                                Ok(Outcome::Downloaded {
                                    bytes: d.bytes,
                                    resumed: d.resumed,
                                    replaced,
                                })
                            }
                            Err(FetchError::Missing(_)) if m.ignore_missing.contains(&f.path) => {
                                Ok(Outcome::Ignored)
                            }
                            Err(e @ FetchError::Missing(_)) => Ok(Outcome::Missing(e.to_string())),
                            Err(FetchError::Interrupted) => Err(Error::Interrupted),
                            Err(FetchError::Local(m)) => Err(Error::Io(std::io::Error::other(m))),
                            Err(e) => Ok(Outcome::Failed(e.to_string())),
                        }
                    })();
                    match outcome {
                        Ok(o) => {
                            results.lock().unwrap().push((f.path.clone(), o));
                            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                            if n.is_multiple_of(500) || n == total {
                                (ctx.log)(&format!("pool: {n}/{total}"));
                            }
                        }
                        Err(Error::Interrupted) => {
                            interrupted.store(true, Ordering::Relaxed);
                            return;
                        }
                        Err(e) => {
                            *fatal.lock().unwrap() = Some(e);
                            interrupted.store(true, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            });
        }
    });
    if let Some(e) = fatal.into_inner().unwrap() {
        return Err(e);
    }
    if interrupted.load(Ordering::Relaxed) || ctx.cancel.load(Ordering::Relaxed) {
        return Err(Error::Interrupted);
    }
    let mut failures = BTreeMap::new();
    for (path, o) in results.into_inner().unwrap() {
        match o {
            Outcome::Present => {}
            Outcome::Downloaded {
                bytes,
                resumed,
                replaced,
            } => {
                report.downloaded += 1;
                report.downloaded_bytes += bytes;
                report.resumed += usize::from(resumed);
                report.replaced += usize::from(replaced);
            }
            Outcome::Ignored => report.ignored_missing.push(path),
            Outcome::Failed(why) => {
                (ctx.log)(&format!("{path}: {why}"));
                failures.insert(path, why);
            }
            Outcome::Missing(why) => {
                report.missing_upstream.push(path.clone());
                failures.insert(path, why);
            }
        }
    }
    report.ignored_missing.sort();
    report.missing_upstream.sort();
    if !report.missing_upstream.is_empty() {
        (ctx.log)(&format!(
            "{} pool file(s) are gone upstream (HTTP 404 or 410). If the upstream \
             dropped them for good, add them to Missing files allowed \
             (ignore_missing) and sync again; they are:",
            report.missing_upstream.len()
        ));
        for p in &report.missing_upstream {
            (ctx.log)(&format!("  {p}"));
        }
    }
    (ctx.log)(&format!(
        "pool: {} downloaded ({} bytes), {} failed, {} missing and ignored",
        report.downloaded,
        report.downloaded_bytes,
        failures.len(),
        report.ignored_missing.len()
    ));
    Ok(failures)
}

/// Every pool path referenced by the index files under `dists/`, as they
/// are on disk now (new indices of switched dists, old ones of failed
/// dists, and dists this mirror does not manage). `Err` when a set cannot
/// be known; then nothing may be deleted.
pub fn disk_refs(dest: &Path) -> Result<HashSet<String>, String> {
    // (directory, base name) -> variants present
    let mut groups: BTreeMap<(PathBuf, String), Vec<String>> = BTreeMap::new();
    fn walk(
        dir: &Path,
        groups: &mut BTreeMap<(PathBuf, String), Vec<String>>,
    ) -> Result<(), String> {
        let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for e in rd {
            let e = e.map_err(|e| e.to_string())?;
            let name = e.file_name().to_string_lossy().to_string();
            let ft = e.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                if name != "by-hash" && !name.starts_with('.') {
                    walk(&e.path(), groups)?;
                }
                continue;
            }
            for base in ["Packages", "Sources"] {
                if let Some(rest) = name.strip_prefix(base)
                    && (rest.is_empty() || rest.starts_with('.'))
                {
                    let ext = rest.trim_start_matches('.').to_string();
                    groups
                        .entry((dir.to_path_buf(), base.to_string()))
                        .or_default()
                        .push(ext);
                }
            }
        }
        Ok(())
    }
    let dists = dest.join("dists");
    if dists.is_dir() {
        walk(&dists, &mut groups)?;
    }
    let mut refs = HashSet::new();
    for ((dir, base), exts) in groups {
        let ext = VARIANTS
            .iter()
            .find(|e| parseable(e) && exts.iter().any(|x| x == *e))
            .ok_or_else(|| format!("cannot read {}/{base} ({})", dir.display(), exts.join(", ")))?;
        let p = dir.join(variant_path("", &base, ext).trim_start_matches('/'));
        let data = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let text = decompress(ext, &data).map_err(|e| format!("{}: {e}", p.display()))?;
        let list = if base == "Sources" {
            sources_files(&text)
        } else {
            packages_files(&text)
        }
        .map_err(|e| format!("{}: {e}", p.display()))?;
        refs.extend(list.into_iter().map(|f| f.path));
    }
    Ok(refs)
}

fn cleanup(
    m: &HttpMirror,
    ctx: &Ctx,
    report: &mut SyncReport,
    protect: &HashSet<String>,
) -> Result<(), Error> {
    let refs = match disk_refs(ctx.dest) {
        Ok(mut r) => {
            r.extend(protect.iter().cloned());
            r
        }
        Err(why) => {
            let w = format!("pool cleanup skipped: {why}");
            (ctx.log)(&w);
            report.warnings.push(w);
            return Ok(());
        }
    };
    let pool = ctx.dest.join("pool");
    let mut unreferenced = Vec::new();
    let mut stale_parts = Vec::new();
    fn walk(
        dir: &Path,
        root: &Path,
        refs: &HashSet<String>,
        out: &mut Vec<PathBuf>,
        parts: &mut Vec<PathBuf>,
    ) -> Result<(), Error> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Ok(());
        };
        for e in rd {
            let e = e?;
            let p = e.path();
            if e.file_type()?.is_dir() {
                walk(&p, root, refs, out, parts)?;
                continue;
            }
            let rel = p
                .strip_prefix(root)
                .expect("under root")
                .to_string_lossy()
                .to_string();
            if let Some(target) = rel.strip_suffix(PART) {
                // Keep partials of wanted files for resuming.
                if !refs.contains(target) {
                    parts.push(p);
                }
            } else if !refs.contains(&rel) {
                out.push(p);
            }
        }
        Ok(())
    }
    walk(&pool, ctx.dest, &refs, &mut unreferenced, &mut stale_parts)?;
    if unreferenced.is_empty() && stale_parts.is_empty() {
        return Ok(());
    }
    let n = unreferenced.len();
    if !m.prune {
        report.would_delete = n;
        (ctx.log)(&format!(
            "{n} unreferenced pool file(s) left in place (prune is off)"
        ));
        return Ok(());
    }
    if n > m.max_delete {
        report.would_delete = n;
        report.brake = true;
        let w = format!(
            "{n} pool files would be deleted, more than max_delete ({}); nothing deleted",
            m.max_delete
        );
        (ctx.log)(&w);
        report.warnings.push(w);
        return Ok(());
    }
    for p in unreferenced.iter().chain(&stale_parts) {
        fs::remove_file(p)?;
    }
    report.deleted = n;
    remove_empty_dirs(&pool)?;
    if n > 0 {
        (ctx.log)(&format!("deleted {n} unreferenced pool file(s)"));
    }
    Ok(())
}

fn remove_empty_dirs(dir: &Path) -> Result<bool, Error> {
    let mut empty = true;
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(false);
    };
    for e in rd {
        let e = e?;
        if e.file_type()?.is_dir() && remove_empty_dirs(&e.path())? {
            fs::remove_dir(e.path())?;
        } else {
            empty = false;
        }
    }
    Ok(empty)
}

/// Checks each dist's Release (fetch, signature, checksum table) without
/// changing anything: one line per dist.
pub fn probe(m: &HttpMirror, http: &Http) -> Vec<(String, Result<String, String>)> {
    let mut m = m.clone();
    if let Err(e) = m.validate() {
        return vec![("config".into(), Err(e.to_string()))];
    }
    let cancel = AtomicBool::new(false);
    let log = |_: &str| {};
    let ctx = Ctx {
        http,
        dest: Path::new("/"),
        state_dir: Path::new("/"),
        cancel: &cancel,
        log: &log,
    };
    m.dists
        .iter()
        .map(|d| {
            let base = join_url(&m.url, &format!("dists/{d}")) + "/";
            let r = match release_of(&m, &ctx, &base) {
                Ok((rel, raw)) => Ok(format!(
                    "{} {}, {} files listed, Date: {}",
                    if raw.iter().any(|(n, _)| *n == "InRelease") {
                        "InRelease"
                    } else {
                        "Release"
                    },
                    if m.keyring.is_some() {
                        "signature valid"
                    } else {
                        "not verified (insecure)"
                    },
                    rel.files.len(),
                    rel.fields.get("Date").map(str::trim).unwrap_or("?")
                )),
                Err(DistErr::Changed(e) | DistErr::Fatal(e)) => Err(e),
                Err(DistErr::Interrupted) => Err("interrupted".into()),
            };
            (d.clone(), r)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use pkgpod_base::addr::Use;

    use super::*;
    use crate::fetch::{file_path, sha256_hex};
    use crate::testing::Places;

    /// An archive is read from its typed source: an http(s) base as it
    /// is written, a directory as the file:// URL that reads back to it.
    #[test]
    fn an_archive_is_read_from_its_typed_source() {
        let src = |t: &str| Address::parse(t, Use::MirrorSource { format: "deb" }).unwrap();
        let m = HttpMirror::at(&src("HTTPS://Deb.Example.org:443/debian"), &["stable"]).unwrap();
        assert_eq!(m.url, "https://deb.example.org/debian/");
        let m = HttpMirror::at(&src("/srv/a b/#1"), &["stable"]).unwrap();
        assert_eq!(m.url, "file:///srv/a%20b/%231/");
        assert_eq!(file_path(&m.url).unwrap(), Path::new("/srv/a b/#1/"));
        let e = HttpMirror::at(&src("rsync://deb.example.org/debian/"), &["stable"]);
        assert!(matches!(e, Err(Error::Config(_))), "{e:?}");
    }

    /// An unsigned dist `stable` whose one Packages names `pool` with
    /// `content`.
    fn dist(p: &Places, pool: &str, content: &[u8]) {
        p.put(pool, content);
        let packages = format!(
            "Package: hello\nVersion: 1.0\nArchitecture: amd64\nFilename: {pool}\nSize: {}\nSHA256: {}\n",
            content.len(),
            sha256_hex(content)
        );
        p.put(
            "dists/stable/main/binary-amd64/Packages",
            packages.as_bytes(),
        );
        let release = format!(
            "Suite: stable\nComponents: main\nArchitectures: amd64\nSHA256:\n {} {} main/binary-amd64/Packages\n",
            sha256_hex(packages.as_bytes()),
            packages.len()
        );
        p.put("dists/stable/Release", release.as_bytes());
    }

    /// The flush before an apt mirror's switch fails, and the flushes
    /// after it go well (a disk reports a write error once): the cache
    /// vouches for none of the pool files fetched for it.
    #[test]
    fn an_apt_mirror_whose_flush_fails_caches_nothing_it_fetched() {
        let p = Places::new();
        let pool = "pool/main/h/hello/hello_1.0_amd64.deb";
        dist(&p, pool, b"hello 1.0");
        let mut m = HttpMirror::at(&p.local(), &["stable"]).unwrap();
        m.retries = 0;
        p.fail_flushes(1);
        let n = p.flushes();
        let r = sync(&m, &p.ctx());
        assert!(p.dest.join(pool).is_file(), "{r:?}");
        assert_eq!(
            p.vouched(pool),
            None,
            "the cache vouches for {pool}, whose flush failed"
        );
        assert!(r.is_err(), "{r:?}");
        assert!(!p.dest.join("dists/stable/Release").exists());
        assert_eq!(p.flushes(), n + 1, "flushed again after a failed flush");
        // Flushed: switched and vouched for, by the one flush before
        // the switch.
        let n = p.flushes();
        let r = sync(&m, &p.ctx()).unwrap();
        assert!(r.ok(), "{r:#?}");
        assert!(p.dest.join("dists/stable/Release").is_file());
        assert_eq!(p.vouched(pool), Some(sha256_hex(b"hello 1.0")));
        assert_eq!(p.flushes(), n + 1);
        // Rebuilt under its name: the replacement, renamed into place
        // after that flush, is flushed once more before the cache
        // vouches for it.
        dist(&p, pool, b"hello 1.0 rebuilt");
        let n = p.flushes();
        let r = sync(&m, &p.ctx()).unwrap();
        assert_eq!((r.ok(), r.replaced), (true, 1), "{r:#?}");
        assert_eq!(p.vouched(pool), Some(sha256_hex(b"hello 1.0 rebuilt")));
        assert_eq!(p.flushes(), n + 2);
    }

    /// Every flush of an apt mirror's run goes through one handle of the
    /// mirror, opened before the run fetched a byte: a write error of
    /// the run is reported to it even when another syncfs of the same
    /// filesystem saw it first (a handle opened later would not see it).
    #[test]
    fn an_apt_mirror_run_flushes_through_one_handle_opened_first() {
        let p = Places::new();
        let pool = "pool/main/h/hello/hello_1.0_amd64.deb";
        dist(&p, pool, b"hello 1.0");
        let mut m = HttpMirror::at(&p.local(), &["stable"]).unwrap();
        m.retries = 0;
        let mark = p.mark();
        let r = sync(&m, &p.ctx()).unwrap();
        assert!(r.ok(), "{r:#?}");
        p.flushed_through_one_handle(mark, 1);
        // Rebuilt under its name: two flushes, through the one handle.
        dist(&p, pool, b"hello 1.0 rebuilt");
        let mark = p.mark();
        let r = sync(&m, &p.ctx()).unwrap();
        assert_eq!((r.ok(), r.replaced), (true, 1), "{r:#?}");
        p.flushed_through_one_handle(mark, 2);
    }
}
