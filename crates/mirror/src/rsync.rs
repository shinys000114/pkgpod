// SPDX-License-Identifier: AGPL-3.0-only

//! Verbatim mirrors over rsync (daemon sources only).
//!
//! `apt` mode is the two-pass sync Debian mirrors use: pass 1 copies
//! everything but the indices (new pool files land before any index refers
//! to them), pass 2 copies the indices and deletes what upstream dropped.
//! rsync writes in place, so after it the upstream's Release files are
//! read again (they must be those received) and the tree is checked:
//! each dist's Release (its signature, with a keyring), the index files
//! against it, the pool files received against the indices. While they
//! changed meanwhile, or a check fails, pass 2 runs again, at most
//! [`RERUNS`] times. Then, with a trace set,
//! `project/trace/<host>` and `_hierarchy` are written ([`crate::trace`]).
//! What a pass received is read from rsync's itemized output: a file
//! sent (`>f`), or, with `hard_links`, a file made a link of another
//! (`hf`), whose content may be new as well.
//! `tree` mode is one pass with deletes, for plain trees such as cloud
//! images.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pkgpod_base::addr::RsyncAddr;
use pkgpod_deb::verify::Keyring;
use pkgpod_net::RsyncTarget;
use serde::Serialize;

use crate::Error;
use crate::cache::HashCache;
use crate::fetch::Sums;
use crate::files::Excludes;
use crate::http::MirrorFs;
use crate::release::{
    PoolFile, ReleaseError, VARIANTS, checked_release, decompress, packages_files, parseable,
    sources_files,
};
use crate::trace::{self, Trace};

/// How many times pass 2 runs again while the checks after it fail.
pub const RERUNS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Apt,
    /// dnf/yum repositories: packages first, then each `repodata/`.
    Rpm,
    /// Arch Linux repositories: packages first, then the databases.
    Arch,
    /// Alpine repositories: packages first, then each APKINDEX.
    Apk,
    Tree,
}

#[derive(Debug, Clone)]
pub struct RsyncMirror {
    /// The daemon's address as the server's Egress checked it:
    /// `rsync://[user@]address:port/module/path/`.
    source: RsyncTarget,
    pub mode: Mode,
    pub rsync: PathBuf,
    /// Delete what upstream dropped (otherwise only add and update).
    pub delete: bool,
    /// rsync stops deleting beyond this many files (exit 25).
    pub max_delete: usize,
    pub hard_links: bool,
    pub connect_timeout: u32,
    pub io_timeout: u32,
    /// Bandwidth limit in KiB/s (`--bwlimit`).
    pub bwlimit: Option<u32>,
    pub excludes: Vec<String>,
    /// Writes `project/trace/<host>` and `_hierarchy` after an `apt`
    /// sync that went well.
    pub trace: Option<Trace>,
    /// The upstream's keys: an `apt` sync checks each dist's Release
    /// signature against them (None: not checked).
    pub keyring: Option<Keyring>,
    /// The source the log and the report name, in place of the address
    /// rsync is run against and the directory it writes (None: those).
    /// What rsync says of that address is said of the source's host:
    /// an import's log and summary are shown to every reader of its
    /// repository, who is not to learn what the host resolved to here.
    pub shown: Option<RsyncAddr>,
}

impl RsyncMirror {
    /// Mirrors from `target`: the source's address as the server's
    /// Egress checked it, its host written as that address.
    pub fn to(target: &RsyncTarget, mode: Mode) -> Self {
        Self {
            source: target.clone(),
            mode,
            rsync: "rsync".into(),
            delete: true,
            max_delete: 10_000,
            hard_links: true,
            connect_timeout: 30,
            io_timeout: 900,
            bwlimit: None,
            excludes: vec![],
            trace: None,
            keyring: None,
            shown: None,
        }
    }

    /// The daemon's address rsync is run against.
    pub fn source(&self) -> &str {
        self.source.url()
    }

    /// A line rsync wrote, as the log and the report give it: with
    /// [`RsyncMirror::shown`] a name, the address it resolved to is
    /// written as that name.
    fn said(&self, line: String) -> String {
        let Some(name) = self
            .shown
            .as_ref()
            .map(|s| s.host())
            .filter(|h| h.ip().is_none())
        else {
            return line;
        };
        let (ip, name) = (self.source.address(), name.to_string());
        line.replace(&format!("[{ip}]"), &name)
            .replace(&ip.to_string(), &name)
    }

    /// Checks the trace's hosts, and an apt tree's excludes (its checks
    /// leave out what they do). The source is a daemon's by its type: no
    /// `host:path` that would run a remote shell, no leading `-` that
    /// would be an option.
    pub fn validate(&self) -> Result<(), Error> {
        if self.mode == Mode::Apt {
            Excludes::new(&self.excludes)?;
        }
        match &self.trace {
            Some(t) => t.validate(),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Pass {
    pub stage: String,
    pub exit_code: i32,
    pub files_transferred: u64,
    pub bytes_transferred: u64,
    pub files_deleted: u64,
    /// rsync's first error lines, which say why it failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// The files it received (relative to the tree), as rsync itemized
    /// them: sent, or made a hard link of another file.
    #[serde(skip)]
    pub received: Vec<String>,
    /// How many files it asked for rsync said are not there (or
    /// vanished as it sent them).
    #[serde(skip)]
    pub missing: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RsyncReport {
    pub passes: Vec<Pass>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// rsync stopped deleting at max_delete.
    pub brake: bool,
    pub warnings: Vec<String>,
    /// How many times pass 2 ran again after the checks.
    pub reruns: u32,
    /// What the last checks found wrong (none: the tree is checked).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// The upstream's archive serial, as its trace gave it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
}

pub struct Ctx<'a> {
    pub dest: &'a Path,
    /// Private state (the hash cache, a scratch directory), outside the
    /// served tree; None: no cache, scratch in the tree, hidden.
    pub state: Option<&'a Path>,
    pub cancel: &'a AtomicBool,
    pub log: &'a (dyn Fn(&str) + Sync),
}

const INDEX_EXCLUDES: [&str; 4] = ["Packages*", "Sources*", "Release*", "InRelease"];
/// A dnf repository's metadata: it names the packages, so it comes last.
const RPM_INDEX_EXCLUDES: [&str; 1] = ["repodata/"];
/// An Alpine repository's index: last.
const APK_INDEX_EXCLUDES: [&str; 1] = ["APKINDEX.tar.gz"];
/// An Arch repository's databases (and their signatures): last.
const ARCH_INDEX_EXCLUDES: [&str; 7] = [
    "*.db",
    "*.db.sig",
    "*.db.tar.*",
    "*.files",
    "*.files.sig",
    "*.files.tar.*",
    "*.links.tar.*",
];
/// rsync's own files, kept out of every pass, first of its rules (none
/// of the upstream's is taken for one): `--delay-updates`' directory,
/// and the file a receiver writes before it is whole (`.<name>.XXXXXX`,
/// [`rsync_temp`]).
const TEMP_EXCLUDES: [&str; 2] = [".~tmp~", ".*.??????"];

fn exit_meaning(code: i32) -> &'static str {
    match code {
        1 => "syntax or usage error",
        2 => "protocol incompatibility",
        3 => "errors selecting input/output files",
        5 => "error starting the client-server protocol",
        10 => "error in socket I/O",
        11 => "error in file I/O",
        12 => "error in the rsync protocol data stream",
        20 => "killed by a signal",
        23 => "partial transfer due to error",
        25 => "stopped deleting at max_delete",
        30 => "timeout in data send/receive",
        35 => "timeout waiting for daemon connection",
        _ => "error",
    }
}

/// Mirrors `m` into `ctx.dest`. `Err` for configuration problems and
/// interruption; a failed rsync run, or checks that fail, are reported.
pub fn sync(m: &RsyncMirror, ctx: &Ctx) -> Result<RsyncReport, Error> {
    m.validate()?;
    let started = time::OffsetDateTime::now_utc();
    std::fs::create_dir_all(ctx.dest)?;
    // The run's flush goes through a handle opened before rsync writes.
    let disk = MirrorFs::open(ctx.dest)?;
    remove_update_markers(ctx.dest, ctx.log);
    let no_partials = take_no_partials(ctx.state)?;
    let mut report = RsyncReport::default();
    let mut temp: Vec<String> = TEMP_EXCLUDES
        .iter()
        .map(|e| format!("--exclude={e}"))
        .collect();
    if let Some(t) = &m.trace {
        // This mirror's own, in either pass: neither replaced (pass 1
        // copied the upstream's hierarchy over ours, served until the
        // end, and kept by a sync that failed) nor deleted.
        temp.push(format!("--exclude=/{}/{}", trace::DIR, t.host));
        temp.push(format!("--exclude=/{}/{}", trace::DIR, trace::HIERARCHY));
    }
    let passes: Vec<(&str, Vec<String>, bool)> = match m.mode {
        Mode::Tree => vec![("tree", temp.clone(), m.delete)],
        Mode::Apt | Mode::Rpm | Mode::Arch | Mode::Apk => {
            let excludes: &[&str] = match m.mode {
                Mode::Rpm => &RPM_INDEX_EXCLUDES,
                Mode::Arch => &ARCH_INDEX_EXCLUDES,
                Mode::Apk => &APK_INDEX_EXCLUDES,
                _ => &INDEX_EXCLUDES,
            };
            let mut first = temp.clone();
            if m.mode == Mode::Apt {
                // Every other index under dists/ (Translation, Contents,
                // dep11, cnf) comes with the Release that names it;
                // by-hash files, named by their content, may come first.
                // rsync takes the first rule that matches.
                first.extend(
                    [
                        "--include=/dists/**/by-hash/***",
                        "--include=/dists/**/",
                        "--exclude=/dists/**",
                    ]
                    .map(String::from),
                );
            }
            first.extend(excludes.iter().map(|e| format!("--exclude={e}")));
            vec![("payloads", first, false), ("indexes", temp, m.delete)]
        }
    };
    for (stage, extra, delete) in &passes {
        if !pass(m, ctx, &disk, stage, extra, *delete, &mut report)? {
            return Ok(report);
        }
    }
    if m.mode == Mode::Apt {
        let mut cache = ctx.state.map(HashCache::load);
        let (_, again, delete) = &passes[1];
        let checked = checked(m, ctx, &disk, cache.as_mut(), again, *delete, &mut report);
        // What the cache learnt is kept, whatever the checks said.
        let saved = cache.as_mut().map_or(Ok(()), |c| {
            c.retain(|rel| ctx.dest.join(rel).is_file());
            c.save(&disk)
        });
        let upstream_hierarchy = match checked? {
            Checked::Failed => return Ok(report),
            Checked::Ok(h) => h,
        };
        saved?;
        if let Some(t) = &m.trace {
            report.serial = trace::tree_serial(ctx.dest, &t.upstream);
            t.write(
                ctx.dest,
                started,
                report.serial.as_deref(),
                upstream_hierarchy.as_deref(),
            )?;
        }
    }
    // A run that exits 0 leaves no partial-dir of its own (rsync moves
    // each file into place and removes the dir that held it); one cut
    // short leaves them, and a later run leaves those of files it does
    // not send again. The tree is looked through unless it held none
    // before this run and every pass of it exited 0.
    if !no_partials || report.passes.iter().any(|p| p.exit_code != 0) {
        let t = std::time::Instant::now();
        remove_partials(ctx.dest, ctx.log);
        (ctx.log)(&format!(
            "looked for what interrupted transfers left, in {} s",
            t.elapsed().as_secs()
        ));
    }
    put_no_partials(ctx.state);
    remove_update_markers(ctx.dest, ctx.log);
    report.ok = true;
    Ok(report)
}

/// The mark in a mirror's state that its tree holds no partial-dir:
/// kept as a run ends well, taken away before the next one runs rsync.
const NO_PARTIALS: &str = "rsync-no-partials";

/// Whether the state's mark says the tree holds no partial-dir; the
/// mark is taken away for good (on disk) first, so that a run cut
/// short, the server's stop or crash too, leaves none. Without a
/// state, never.
fn take_no_partials(state: Option<&Path>) -> Result<bool, Error> {
    let Some(state) = state else {
        return Ok(false);
    };
    match std::fs::remove_file(state.join(NO_PARTIALS)) {
        Ok(()) => {
            std::fs::File::open(state)?.sync_all()?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Keeps the mark [`take_no_partials`] reads; one not written makes the
/// next run look through the tree.
fn put_no_partials(state: Option<&Path>) {
    let Some(state) = state else { return };
    let _ = std::fs::create_dir_all(state)
        .and_then(|()| std::fs::File::create(state.join(NO_PARTIALS)))
        .and_then(|f| f.sync_all());
}

/// Runs one pass of rsync into the tree and records it in `report`;
/// `Ok(false)` when it failed (the report says why).
fn pass(
    m: &RsyncMirror,
    ctx: &Ctx,
    disk: &MirrorFs,
    stage: &str,
    extra: &[String],
    delete: bool,
    report: &mut RsyncReport,
) -> Result<bool, Error> {
    (ctx.log)(&match &m.shown {
        Some(s) => format!("rsync {stage}: {s}"),
        None => format!("rsync {stage}: {} -> {}", m.source(), ctx.dest.display()),
    });
    let pass = run_pass(m, ctx, stage, extra, delete, ctx.dest, None, None)?;
    let code = pass.exit_code;
    report.passes.push(pass);
    // Pool files on disk before the indices that name them arrive.
    if matches!(code, 0 | 24) && stage == "payloads" {
        disk.flush()?;
    }
    match code {
        0 => {}
        24 => report.warnings.push(format!(
            "{stage}: some source files vanished during the transfer"
        )),
        25 => {
            report.brake = true;
            report.error = Some(format!(
                "{stage}: rsync stopped deleting at max_delete ({}); the tree may hold files upstream dropped",
                m.max_delete
            ));
            return Ok(false);
        }
        c => {
            // The cause is in rsync's first error line ("rsync exited
            // 23" alone does not say which file, or why).
            let why = report
                .passes
                .last()
                .and_then(|p| p.errors.first())
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            report.error = Some(format!(
                "{stage}: rsync exited {c} ({}){why}",
                exit_meaning(c)
            ));
            return Ok(false);
        }
    }
    Ok(true)
}

/// What the checks after an apt sync's passes came to.
enum Checked {
    /// The tree is checked; the upstream's hierarchy, as read again
    /// with its Release files (with a trace set).
    Ok(Option<String>),
    /// They failed, after the reruns: the report says why.
    Failed,
}

/// Reads the upstream's Release files again after an apt tree's passes
/// ([`read_again`]) and checks the tree ([`check_tree`]); while those
/// changed meanwhile or a check fails, runs pass 2 (`again`) once more,
/// at most [`RERUNS`] times. After the last, Release files changed
/// upstream again, and nothing else, do not fail the sync (an upstream
/// that publishes more often than pass 2 takes would fail every one):
/// the tree is checked as received, and passes when it is what its own
/// Release files list, with a warning that names them; the next sync
/// takes the newer. What the mirror's excludes leave out is
/// never received, and not checked; nor, where pass 2 does not `delete`,
/// are Release files the upstream no longer has (a dist it dropped, a
/// Release and Release.gpg it serves no more beside InRelease), or files
/// a check found stale that the rerun did not receive again (an index
/// the Release lists that the upstream no longer ships, an old copy of
/// it here): kept as they are, they are told in a warning. Those files
/// are remembered in the state ([`UNSHIPPED`]): a later sync that finds
/// one of them not as listed again, still as the check marked it (not
/// received since), keeps it at once, without running pass 2 again for
/// it, since its own pass 2 would have received it had the upstream
/// shipped it again. An upstream that has none of the tree's Release
/// files is no dist dropped: that fails after the reruns, and no trace
/// is written.
fn checked(
    m: &RsyncMirror,
    ctx: &Ctx,
    disk: &MirrorFs,
    mut cache: Option<&mut HashCache>,
    again: &[String],
    delete: bool,
    report: &mut RsyncReport,
) -> Result<Checked, Error> {
    let excludes = &Excludes::new(&m.excludes)?;
    // Pool files found good in this run, as they were then: not read
    // again by a rerun's checks while unchanged.
    let mut verified: Verified = HashMap::new();
    // Marked stale by the last round's checks; those of them the rerun
    // after did not receive again, without deletes: gone upstream, kept.
    let mut marked: Vec<String> = Vec::new();
    let mut unshipped: BTreeSet<String> = BTreeSet::new();
    // Kept so by a sync before. With deletes, pass 2 deleted them.
    let was = load_unshipped(ctx.state);
    let mut remembered = if delete { HashMap::new() } else { was.clone() };
    for rerun in 0..=RERUNS {
        if rerun > 0 {
            report.reruns = rerun;
            if !pass(m, ctx, disk, "indexes", again, delete, report)? {
                return Ok(Checked::Failed);
            }
            if !delete {
                let got: HashSet<&str> = report
                    .passes
                    .last()
                    .map(|p| p.received.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                unshipped.extend(marked.drain(..).filter(|f| !got.contains(f.as_str())));
            }
        }
        let received: HashSet<&str> = report
            .passes
            .iter()
            .flat_map(|p| p.received.iter().map(String::as_str))
            .collect();
        // Still as the check that marked them left them.
        remembered.retain(|rel, at| {
            !received.contains(rel.as_str()) && stamp_of(&ctx.dest.join(rel)) == Some(*at)
        });
        // First, while it is quick to: checking a large tree may take
        // long, and an upstream that moved on meanwhile is no fault of
        // the tree.
        let mut files = release_files(ctx.dest);
        files.retain(|f| !excluded(excludes, f));
        let again = read_again(m, ctx, &files)?;
        let mut problems: Vec<String> = again.error.into_iter().collect();
        let mut stale = Vec::new();
        let mut waived = Vec::new();
        for f in again.changed {
            problems.push(format!("{f} changed upstream during the sync"));
            stale.push(f);
        }
        // Gone upstream: pass 2 deleted what was gone when it ran, and
        // the rerun deletes the rest; without deletes, they stay. All of
        // them gone is no dist dropped but an upstream that has none
        // now (its tree emptied or being rebuilt): kept, nothing would
        // be checked, and the tree would pass as following it.
        let mut kept = HashSet::new();
        if !delete && !files.is_empty() && again.gone.len() == files.len() {
            problems.push(format!(
                "the upstream has none of the {} Release file(s) of this tree's dists now (its dists/ is gone or empty)",
                files.len()
            ));
        } else {
            for f in again.gone {
                if delete {
                    problems.push(format!("{f} was removed upstream during the sync"));
                } else {
                    kept.insert(f);
                }
            }
        }
        // After the last rerun, Release files changed upstream again and
        // nothing else: the tree as received is checked all the same.
        let moved_on = rerun == RERUNS && !stale.is_empty() && problems.len() == stale.len();
        if problems.is_empty() || moved_on {
            (ctx.log)("checking the Release files, the indexes and the pool files received");
            let skip = |rel: &str| {
                kept.contains(rel) || unshipped.contains(rel) || excluded(excludes, rel)
            };
            let found = check_tree(
                m,
                ctx,
                &received,
                &skip,
                &|rel| remembered.contains_key(rel),
                cache.as_deref_mut(),
                &mut verified,
            )?;
            let (mut p, mut s) = (found.problems, found.stale);
            if moved_on && p.is_empty() {
                let w = format!(
                    "{} Release file(s) changed upstream again after the index pass ran {RERUNS} more times, and were not received: {}{}; the tree is what its own Release files list, and the next sync takes the newer",
                    stale.len(),
                    stale.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                    if stale.len() > 5 { ", ..." } else { "" }
                );
                (ctx.log)(&w);
                report.warnings.push(w);
            } else {
                // The tree's own problems first, then what changed upstream.
                p.append(&mut problems);
                s.append(&mut stale);
            }
            (problems, stale, waived) = (p, s, found.waived);
        }
        if problems.is_empty() {
            unshipped.extend(waived);
            save_unshipped(ctx, &unshipped, &was);
            let mut kept: Vec<String> = kept.into_iter().collect();
            kept.sort();
            let unshipped: Vec<String> = unshipped.into_iter().collect();
            for (files, what) in [
                (kept, "Release file(s) the upstream no longer has"),
                (
                    unshipped,
                    "file(s) not as listed that the upstream no longer has",
                ),
            ] {
                if files.is_empty() {
                    continue;
                }
                let w = format!(
                    "{} {what} are kept (prune is off) and not checked: {}{}",
                    files.len(),
                    files.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                    if files.len() > 5 { ", ..." } else { "" }
                );
                (ctx.log)(&w);
                report.warnings.push(w);
            }
            (ctx.log)("checked: the tree is what its Release files list");
            report.checks.clear();
            return Ok(Checked::Ok(again.hierarchy));
        }
        for p in problems.iter().take(10) {
            (ctx.log)(&format!("check: {p}"));
        }
        if problems.len() > 10 {
            (ctx.log)(&format!("check: and {} more", problems.len() - 10));
        }
        let first = problems[0].clone();
        report.checks = problems;
        // Received again by the rerun, or by the next sync after one
        // that failed (they are in no later run's files received).
        mark_stale(ctx, &stale);
        marked = stale;
        if rerun == RERUNS {
            report.error = Some(format!(
                "the checks after the sync failed, and again after the index pass ran {RERUNS} more times: {first}"
            ));
            (ctx.log)("no trace written: the tree is not what its Release files list");
            return Ok(Checked::Failed);
        }
        (ctx.log)(&format!(
            "running the index pass again ({} of {RERUNS}): {first}",
            rerun + 1
        ));
    }
    unreachable!("the last rerun returns")
}

/// Marks the files `stale` (relative to the tree) as rsync's quick check
/// takes for changed, so that the next pass receives them again even
/// where size and time are the upstream's, and checks them; they stay in
/// place and served until then. See [`stale_time`].
fn mark_stale(ctx: &Ctx, stale: &[String]) {
    let now = std::time::SystemTime::now();
    let marked = stale
        .iter()
        .filter(|p| {
            let f = std::fs::File::options().write(true).open(ctx.dest.join(p));
            f.and_then(|f| {
                let t = f.metadata()?.modified()?;
                f.set_modified(stale_time(t, now))
            })
            .is_ok()
        })
        .count();
    if marked > 0 {
        (ctx.log)(&format!("{marked} file(s) to be received again"));
    }
}

/// The time a file of time `t` is marked stale with, at `now`: a second
/// earlier (rsync compares whole seconds, and the upstream's copy, as
/// received or newer, is not that old) with the nanoseconds of now. Each
/// marking is so another time to the read cache and ServeDir's ETag
/// (both keyed by length and time), where one fixed time let two files
/// of one length pass for each other; and the file received after it is
/// newer, so a client that took the marked one and asks If-Modified-Since
/// is sent it.
fn stale_time(t: std::time::SystemTime, now: std::time::SystemTime) -> std::time::SystemTime {
    let epoch = std::time::UNIX_EPOCH;
    let secs = t.duration_since(epoch).map_or(0, |d| d.as_secs());
    let nanos = now.duration_since(epoch).map_or(0, |d| d.subsec_nanos());
    // One of 1970's first second or before: a second after it instead.
    let secs = if secs == 0 { 1 } else { secs - 1 };
    epoch + Duration::new(secs, nanos)
}

/// The dists under `dists/`: each directory with an InRelease or a
/// Release (not looked into further: its components' Release files
/// are under it), found up to three levels down; links are not followed
/// (one names a dist found where it points).
fn find_dists(dists: &Path) -> Vec<String> {
    fn walk(dir: &Path, rel: &str, depth: usize, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.')
                || name == "by-hash"
                || !e.file_type().is_ok_and(|t| t.is_dir())
            {
                continue;
            }
            let r = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let p = e.path();
            if p.join("InRelease").is_file() || p.join("Release").is_file() {
                out.push(r);
            } else if depth > 0 {
                walk(&p, &r, depth - 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dists, "", 2, &mut out);
    out.sort();
    out
}

/// Pool files found good in a run: their size and time then.
type Verified = HashMap<String, (u64, Option<std::time::SystemTime>)>;

/// The Release files of the dists in the tree `dest`.
fn release_files(dest: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for d in find_dists(&dest.join("dists")) {
        for name in ["InRelease", "Release", "Release.gpg"] {
            let at = format!("dists/{d}/{name}");
            if dest.join(&at).is_file() {
                out.push(at);
            }
        }
    }
    out
}

/// Whether the excludes `ex` leave `rel` (a file, relative to the tree)
/// out: it, or a directory above it (rsync goes into none it excludes).
fn excluded(ex: &Excludes, rel: &str) -> bool {
    rel.match_indices('/')
        .any(|(i, _)| ex.matches(&rel[..i], true))
        || ex.matches(rel, false)
}

/// What [`check_tree`] found.
struct Found {
    /// What is wrong.
    problems: Vec<String>,
    /// The files that are not what was listed (to receive again).
    stale: Vec<String>,
    /// Index files not as listed that it was told to waive: kept, the
    /// upstream no longer ships them.
    waived: Vec<String>,
}

/// The state file of the files a sync of an apt tree without deletes
/// found not as listed and the upstream no longer ships: a line each,
/// its size, its time in nanoseconds (as the check that marked it stale
/// left it) and its path in the tree, tab-separated.
const UNSHIPPED: &str = "unshipped.tsv";

/// A file's size and time (nanoseconds since 1970).
type Stamp = (u64, i128);

fn stamp_of(p: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok().filter(|m| m.is_file())?;
    Some((
        m.len(),
        i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
    ))
}

/// The files [`UNSHIPPED`] names, with their stamps then; none without
/// a state, or where it cannot be read.
fn load_unshipped(state: Option<&Path>) -> HashMap<String, Stamp> {
    let Some(text) = state.and_then(|s| std::fs::read_to_string(s.join(UNSHIPPED)).ok()) else {
        return HashMap::new();
    };
    text.lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, '\t');
            let (size, time) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?);
            Some((it.next()?.to_string(), (size, time)))
        })
        .collect()
}

/// Writes `files` (relative to the tree), as they are now, to
/// [`UNSHIPPED`] where that is not what it said (`was`); none removes
/// it. A file not written only costs a sync one more index pass: told
/// in the log, not failed.
fn save_unshipped(ctx: &Ctx, files: &BTreeSet<String>, was: &HashMap<String, Stamp>) {
    let Some(state) = ctx.state else {
        return;
    };
    let now: BTreeMap<&str, Stamp> = files
        .iter()
        .filter_map(|f| Some((f.as_str(), stamp_of(&ctx.dest.join(f))?)))
        .collect();
    if now.len() == was.len() && now.iter().all(|(f, at)| was.get(*f) == Some(at)) {
        return;
    }
    let path = state.join(UNSHIPPED);
    let written = if now.is_empty() {
        std::fs::remove_file(&path)
    } else {
        let tmp = state.join(format!(".{UNSHIPPED}.{}.tmp", std::process::id()));
        let text: String = now
            .iter()
            .map(|(f, (size, time))| format!("{size}\t{time}\t{f}\n"))
            .collect();
        std::fs::create_dir_all(state)
            .and_then(|()| std::fs::write(&tmp, text))
            .and_then(|()| std::fs::rename(&tmp, &path))
    };
    if let Err(e) = written {
        (ctx.log)(&format!(
            "the files kept unchecked were not remembered: {e}"
        ));
    }
}

/// Checks an apt tree as rsync left it: each dist's Release files (the
/// signature against the keyring, when there is one; InRelease and
/// Release alike), every index file there that its Release lists, and
/// the files `received` in this run that its package lists name. The
/// files `skip` names are taken as not there (a dist none of whose
/// Release files is left is not checked); an index file not as listed
/// that `waive` names is no problem, but [`Found::waived`].
#[allow(clippy::too_many_arguments)]
fn check_tree(
    m: &RsyncMirror,
    ctx: &Ctx,
    received: &HashSet<&str>,
    skip: &dyn Fn(&str) -> bool,
    waive: &dyn Fn(&str) -> bool,
    cache: Option<&mut HashCache>,
    verified: &mut Verified,
) -> Result<Found, Error> {
    let cache = Mutex::new(cache);
    let verified = Mutex::new(verified);
    // A pool file received: read but where it was found good in this run
    // and is unchanged since (the cache does not keep pool files: an
    // rsync mirror's would hold its whole tree). Checked by every hash
    // its lists give (SHA256, SHA512).
    let pooled = |rel: &str, size: u64, sums: &Sums| -> Result<bool, Error> {
        let full = ctx.dest.join(rel);
        let Ok(meta) = std::fs::metadata(&full) else {
            return Ok(false);
        };
        let stamp = (meta.len(), meta.modified().ok());
        if meta.len() != size {
            return Ok(false);
        }
        if verified.lock().unwrap().get(rel) == Some(&stamp) {
            return Ok(true);
        }
        let ok = sums.matched_by(&sums.hash_file(&full, ctx.cancel)?);
        if ok {
            verified.lock().unwrap().insert(rel.to_string(), stamp);
        }
        Ok(ok)
    };
    // Known unchanged by the cache, else read (and then known).
    let hashed = |rel: &str, size: u64, sums: &Sums| -> Result<bool, Error> {
        let full = ctx.dest.join(rel);
        if std::fs::metadata(&full).map(|x| x.len()).ok() != Some(size) {
            return Ok(false);
        }
        let known = cache
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.vouches(rel, &full, sums));
        if known {
            return Ok(true);
        }
        let h = sums.hash_file(&full, ctx.cancel)?;
        if let Some(c) = cache.lock().unwrap().as_mut() {
            c.put_hashed(rel, &full, &h);
        }
        Ok(sums.matched_by(&h))
    };
    let mut problems = Vec::new();
    let mut stale = Vec::new();
    let mut waived = Vec::new();
    // Package lists checked: (path in the tree, its variant, Sources).
    let mut lists: Vec<(String, &str, bool)> = Vec::new();
    for d in find_dists(&ctx.dest.join("dists")) {
        let dir = ctx.dest.join("dists").join(&d);
        let mut files: [Option<Vec<u8>>; 3] = Default::default();
        let names = ["InRelease", "Release", "Release.gpg"];
        for (i, name) in names.iter().enumerate() {
            if skip(&format!("dists/{d}/{name}")) {
                continue;
            }
            match std::fs::read(dir.join(name)) {
                Ok(b) => files[i] = Some(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if files.iter().all(Option::is_none) {
            continue;
        }
        let [ir, r, gpg] = &files;
        let rel = match checked_release(
            m.keyring.as_ref(),
            ir.as_deref(),
            r.as_deref(),
            gpg.as_deref(),
        ) {
            Ok(rel) => rel,
            Err(ReleaseError::Changed(why) | ReleaseError::Bad(why)) => {
                problems.push(format!("dists/{d}: {why}"));
                let there = names.iter().zip(&files).filter(|(_, f)| f.is_some());
                stale.extend(there.map(|(n, _)| format!("dists/{d}/{n}")));
                continue;
            }
        };
        // (directory, base name) -> the variants checked.
        let mut groups: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for (path, entry) in &rel.files {
            let at = format!("dists/{d}/{path}");
            // A file listed but not shipped (an uncompressed variant).
            if skip(&at) || !ctx.dest.join(&at).is_file() {
                continue;
            }
            // By its SHA512 too where the Release lists one, read each
            // time (not taken from the cache).
            let ok = match entry.sums.sha512 {
                None => hashed(&at, entry.size, &entry.sums)?,
                Some(_) => entry
                    .matches_file(&ctx.dest.join(&at), ctx.cancel)?
                    .is_some(),
            };
            if !ok && waive(&at) {
                waived.push(at);
                continue;
            }
            if !ok {
                problems.push(format!("{at} is not what its Release lists"));
                stale.push(at);
                continue;
            }
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            for base in ["Packages", "Sources"] {
                if let Some(ext) = name
                    .strip_prefix(base)
                    .and_then(|r| r.strip_prefix('.').or(r.is_empty().then_some("")))
                    .filter(|e| parseable(e))
                {
                    groups.entry((dir, base)).or_default().push(ext);
                }
            }
        }
        for ((dir, base), exts) in groups {
            let ext = VARIANTS
                .iter()
                .find(|v| exts.contains(v))
                .expect("a parseable variant");
            let name = if ext.is_empty() {
                base.to_string()
            } else {
                format!("{base}.{ext}")
            };
            let at = if dir.is_empty() {
                format!("dists/{d}/{name}")
            } else {
                format!("dists/{d}/{dir}/{name}")
            };
            lists.push((at, ext, base == "Sources"));
        }
    }
    // The pool files received, as the checked package lists name them
    // (others, which none names, are not checked).
    let pool: HashSet<&str> = received
        .iter()
        .copied()
        .filter(|p| !p.starts_with("dists/") && !skip(p))
        .collect();
    if pool.is_empty() {
        return Ok(Found {
            problems,
            stale,
            waived,
        });
    }
    // By path: what the lists give, the hashes of each (one may list a
    // file by SHA256, another by SHA512).
    let mut want: HashMap<String, PoolFile> = HashMap::new();
    for (at, ext, sources) in &lists {
        let data = std::fs::read(ctx.dest.join(at))?;
        let listed = decompress(ext, &data).and_then(|t| {
            if *sources {
                sources_files(&t)
            } else {
                packages_files(&t)
            }
        });
        let listed = match listed {
            Ok(l) => l,
            Err(e) => {
                problems.push(format!("{at}: {e}"));
                continue;
            }
        };
        for f in listed
            .into_iter()
            .filter(|f| pool.contains(f.path.as_str()))
        {
            match want.get_mut(&f.path) {
                Some(w) if !w.agrees(&f) => {
                    problems.push(format!("{} is listed with other content in {at}", f.path))
                }
                Some(w) => w.sums.merge(&f.sums),
                None => {
                    want.insert(f.path.clone(), f);
                }
            }
        }
    }
    let items: Vec<(&String, &PoolFile)> = want.iter().collect();
    let results = crate::http::par_map(&items, 4, |(p, f)| {
        pooled(p, f.size, &f.sums).map(|ok| (!ok).then_some(*p))
    });
    let mut bad = Vec::new();
    for r in results {
        if let Some(p) = r? {
            bad.push(p.clone());
        }
    }
    bad.sort();
    problems.extend(
        bad.iter()
            .map(|p| format!("{p} is not what its index lists")),
    );
    stale.extend(bad);
    Ok(Found {
        problems,
        stale,
        waived,
    })
}

/// What [`read_again`] found.
#[derive(Default)]
struct Again {
    /// The Release files that differ upstream now.
    changed: Vec<String>,
    /// Those the upstream no longer has.
    gone: Vec<String>,
    /// The upstream's hierarchy (with a trace).
    hierarchy: Option<String>,
    /// Why they could not be read again.
    error: Option<String>,
}

/// Reads the dists' Release files (`files`) from the upstream again
/// into a scratch directory, with its `_hierarchy` when there is a
/// trace.
fn read_again(m: &RsyncMirror, ctx: &Ctx, files: &[String]) -> Result<Again, Error> {
    let hierarchy = format!("{}/{}", trace::DIR, trace::HIERARCHY);
    let mut asked: Vec<&str> = files.iter().map(String::as_str).collect();
    if m.trace.is_some() {
        asked.push(&hierarchy);
    }
    if asked.is_empty() {
        return Ok(Again::default());
    }
    let scratch = ctx
        .state
        .unwrap_or(ctx.dest)
        .join(format!(".pkgpod-tmp-again-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch)?;
    (ctx.log)("rsync again: the upstream's Release files");
    let list: String = asked.iter().map(|p| format!("{p}\n")).collect();
    // The files links name, not the links: Debian's dists keep their
    // Release files in zzz-dists/ and link them from dists/<dist>/, whose
    // targets are not among those asked for.
    let held = Mutex::new(Vec::new());
    let pass = run_pass(
        m,
        ctx,
        "again",
        &["--files-from=-".to_string(), "--copy-links".to_string()],
        false,
        &scratch,
        Some(list),
        Some(&held),
    );
    let read = |p: &str| std::fs::read(scratch.join(p)).ok();
    let absent = asked.iter().filter(|p| !scratch.join(p).is_file()).count();
    // rsync's error lines, as a pass logs them; however it ended. An
    // upstream that publishes no hierarchy (Ubuntu) is said so in a
    // line of its own, where that is all they say and every Release
    // file came.
    let held = held.into_inner().unwrap_or_else(|e| e.into_inner());
    let came = files.iter().all(|f| scratch.join(f).is_file());
    match &pass {
        Ok(p)
            if m.trace.is_some()
                && p.exit_code == 23
                && came
                && !scratch.join(&hierarchy).is_file()
                && lacks_only_hierarchy(&held) =>
        {
            (ctx.log)(&format!("the upstream publishes no {hierarchy}"));
        }
        _ => {
            for l in &held {
                (ctx.log)(&format!("rsync: {l}"));
            }
        }
    }
    let out = pass.map(|pass| match pass.exit_code {
        // 23: one asked for is not there (a hierarchy, often), as rsync
        // said of each; else one could not be read.
        0 | 23 | 24 if absent <= pass.missing => {
            let mut again = Again {
                // Not read at all where it is too long to be one.
                hierarchy: std::fs::metadata(scratch.join(&hierarchy))
                    .is_ok_and(|f| f.len() <= trace::MAX_HIERARCHY)
                    .then(|| read(&hierarchy))
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
                    .filter(|_| m.trace.is_some()),
                ..Default::default()
            };
            for f in files {
                match read(f) {
                    None => again.gone.push(f.clone()),
                    Some(b) if Some(&b) != std::fs::read(ctx.dest.join(f)).ok().as_ref() => {
                        again.changed.push(f.clone())
                    }
                    Some(_) => {}
                }
            }
            again
        }
        // Exited well, but not every file asked for came as a file.
        0 | 23 | 24 => Again {
            error: Some(format!(
                "the upstream's Release files could not be read again: rsync exited {} but {} of them did not come as files ({}, ...)",
                pass.exit_code,
                absent - pass.missing,
                asked
                    .iter()
                    .find(|p| !scratch.join(p).is_file())
                    .unwrap_or(&"")
            )),
            ..Default::default()
        },
        c => Again {
            error: Some(format!(
                "the upstream's Release files could not be read again: rsync exited {c} ({}){}",
                exit_meaning(c),
                pass.errors
                    .first()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default()
            )),
            ..Default::default()
        },
    });
    let _ = std::fs::remove_dir_all(&scratch);
    out
}

/// Whether rsync's error lines `held` (of a pass that asked for the
/// upstream's hierarchy) say only that the source has none: its
/// `link_stat` of that path (as the daemon names it: from its module's
/// root, or below a path of it), and the exit 23 that follows.
fn lacks_only_hierarchy(held: &[String]) -> bool {
    let [stat, end] = held else {
        return false;
    };
    let hierarchy = format!("{}/{}", trace::DIR, trace::HIERARCHY);
    let quoted = stat
        .split_once("link_stat \"")
        .and_then(|(_, rest)| rest.split_once('"'));
    let named = |path: &str| {
        path.strip_suffix(&hierarchy)
            .is_some_and(|before| before.is_empty() || before.ends_with('/'))
    };
    matches!(quoted, Some((path, rest))
        if named(path) && rest.contains("failed: No such file or directory (2)"))
        && end.starts_with("rsync error: ")
        && end.contains("(code 23)")
}

/// Whether a file's `name` is one rsync's receiver writes a file into
/// before it is whole and renames once it is: `.<name>.XXXXXX`, the
/// name its file's (cut short where it is long), the X six letters or
/// digits (mkstemp's). A receiver killed (SIGKILL) leaves it beside
/// the file. No pass brings a file of such a name: [`TEMP_EXCLUDES`]
/// keeps a wider pattern out of each, before any other rule.
fn rsync_temp(name: &[u8]) -> bool {
    let n = name.len();
    n >= 9
        && name[0] == b'.'
        && name[n - 7] == b'.'
        && name[n - 6..].iter().all(u8::is_ascii_alphanumeric)
}

/// Removes what interrupted transfers left under `dest` after a run that
/// completed: rsync's partial-dirs, and its files written before they
/// were whole ([`rsync_temp`]). What a partial-dir holds is of a file
/// that is now whole, or that upstream dropped since; rsync never
/// deletes a partial-dir, nor a file of its own a killed receiver left,
/// and those would stay for good. A walk of the whole tree: [`sync`]
/// runs it only where one may be there.
fn remove_partials(dest: &Path, log: &(dyn Fn(&str) + Sync)) {
    use std::os::unix::ffi::OsStrExt;
    let said = |p: &Path| {
        let shown = p.strip_prefix(dest).unwrap_or(p);
        log(&format!(
            "removed what an interrupted transfer left: {}",
            shown.display()
        ));
    };
    let mut dirs = vec![dest.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            // Not through links: only the tree's own directories and
            // files.
            let Ok(t) = e.file_type() else {
                continue;
            };
            if t.is_file() {
                if rsync_temp(e.file_name().as_bytes()) && std::fs::remove_file(e.path()).is_ok() {
                    said(&e.path());
                }
                continue;
            }
            if !t.is_dir() {
                continue;
            }
            if e.file_name() != ".rsync-partial" {
                dirs.push(e.path());
            } else if std::fs::remove_dir_all(e.path()).is_ok() {
                said(&e.path());
            }
        }
    }
}

fn remove_update_markers(dest: &Path, log: &(dyn Fn(&str) + Sync)) {
    let Ok(rd) = std::fs::read_dir(dest) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with("Archive-Update-in-Progress-")
            && e.file_type().is_ok_and(|t| t.is_file() || t.is_symlink())
            && std::fs::remove_file(e.path()).is_ok()
        {
            log(&format!("removed upstream update marker {name}"));
        }
    }
}

/// Runs rsync from the source into `to` (the tree, or a scratch
/// directory), with `input` on its standard input (`--files-from=-`);
/// what it says on its standard error put in `held` instead of the log,
/// if given (the caller says it).
#[allow(clippy::too_many_arguments)]
fn run_pass(
    m: &RsyncMirror,
    ctx: &Ctx,
    stage: &str,
    extra: &[String],
    delete: bool,
    to: &Path,
    input: Option<String>,
    held: Option<&Mutex<Vec<String>>>,
) -> Result<Pass, Error> {
    // The environment is PATH alone: no RSYNC_PROXY, RSYNC_CONNECT_PROG
    // or RSYNC_RSH takes it elsewhere than its source, no RSYNC_PASSWORD
    // of the server's goes to whoever runs that daemon, and it speaks in
    // the C locale its output is read in.
    let mut cmd = m.source.command(&m.rsync);
    cmd.args([
        "--recursive",
        "--times",
        "--links",
        // Links that point out of the tree (absolute, or up through ..)
        // are not made: the tree is served.
        "--safe-links",
        "--no-perms",
        "--no-owner",
        "--no-group",
        "--chmod=a+rX,u+w",
        "--partial-dir=.rsync-partial",
        "--delay-updates",
        "--no-motd",
        "--outbuf=L",
        // Itemized, as --itemize-changes, but no " => <file>" after the
        // path of a file made a hard link of another: a path that holds
        // those characters could not be told from it.
        "--out-format=%i %n",
        "--info=stats2",
        "--no-human-readable",
    ])
    .arg(format!("--timeout={}", m.io_timeout))
    .arg(format!("--contimeout={}", m.connect_timeout))
    // rsync refuses a number beyond an int (no limit, as imports ask).
    .arg(format!(
        "--max-delete={}",
        m.max_delete.min(i32::MAX as usize)
    ))
    .arg("--exclude=/Archive-Update-in-Progress-*");
    if m.hard_links {
        cmd.arg("--hard-links");
    }
    if let Some(bw) = m.bwlimit {
        cmd.arg(format!("--bwlimit={bw}"));
    }
    if delete {
        cmd.arg("--delete-after");
    }
    for e in &m.excludes {
        cmd.arg(format!("--exclude={e}"));
    }
    cmd.args(extra)
        .arg(m.source())
        .arg(format!("{}/", to.display()))
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own process group: rsync forks a receiver that holds the pipes
    // too, and a cancel has to stop both.
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Config(format!("running {}: {e}", m.rsync.display())))?;
    // A huge sync should be the first thing the OOM killer takes, not the
    // server (best effort; raising the score needs no privilege).
    let _ = std::fs::write(format!("/proc/{}/oom_score_adj", child.id()), "500");
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        // A few lines: written whole before rsync reads its output.
        let _ = stdin.write_all(text.as_bytes());
    }

    let mut pass = Pass {
        stage: stage.into(),
        ..Default::default()
    };
    let stats = Mutex::new(Vec::<String>::new());
    let errors = Mutex::new(Vec::<String>::new());
    let received = Mutex::new(Vec::<String>::new());
    let missing = std::sync::atomic::AtomicUsize::new(0);
    let code = std::thread::scope(|s| -> Result<i32, Error> {
        let pump = |r: Box<dyn Read + Send>, err: bool| {
            let (stats, errors, received, missing) = (&stats, &errors, &received, &missing);
            s.spawn(move || {
                for line in BufReader::new(r).lines().map_while(Result::ok) {
                    if !err && let Some(path) = brought(&line) {
                        received.lock().unwrap().push(path.to_string());
                    }
                    let line = m.said(line);
                    if line.starts_with("Number of ")
                        || line.starts_with("Total transferred file size")
                    {
                        stats.lock().unwrap().push(line.clone());
                    }
                    // "link_stat ... failed: No such file or directory
                    // (2)", "file has vanished: ...": one a file.
                    if err
                        && (line.contains("failed: No such file or directory")
                            || line.contains("file has vanished: "))
                    {
                        missing.fetch_add(1, Ordering::Relaxed);
                    }
                    if err
                        && ["rsync: ", "rsync error:", "@ERROR"]
                            .iter()
                            .any(|p| line.starts_with(p))
                    {
                        let mut e = errors.lock().unwrap();
                        if e.len() < 3 {
                            e.push(line.clone());
                        }
                    }
                    match held {
                        Some(h) if err => h.lock().unwrap().push(line),
                        _ => (ctx.log)(&if err { format!("rsync: {line}") } else { line }),
                    }
                }
            });
        };
        pump(Box::new(child.stdout.take().expect("piped")), false);
        pump(Box::new(child.stderr.take().expect("piped")), true);
        wait(&mut child, ctx.cancel)
    })?;
    pass.exit_code = code;
    pass.errors = errors.into_inner().unwrap();
    pass.received = received.into_inner().unwrap();
    pass.missing = missing.into_inner();
    for line in stats.into_inner().unwrap() {
        let num = |l: &str| -> u64 {
            // "Number of deleted files: 2 (reg: 1, dir: 1)"
            l.split_once(':')
                .and_then(|(_, v)| v.split_whitespace().next())
                .and_then(|v| v.replace(',', "").parse().ok())
                .unwrap_or(0)
        };
        if line.starts_with("Number of regular files transferred") {
            pass.files_transferred = num(&line);
        } else if line.starts_with("Total transferred file size") {
            pass.bytes_transferred = num(&line);
        } else if line.starts_with("Number of deleted files") {
            pass.files_deleted = num(&line);
        }
    }
    Ok(pass)
}

/// The file a line of a pass's itemized output says the pass brought
/// to the tree (relative to it): one received, `>f` and nine more
/// flags, a space, its path; or, with `--hard-links`, one made a link
/// of another file (`hf`): its content is then that file's, which may
/// be new too (the file rsync sent of a group of links, the others
/// linked to it, as Debian's by-hash files are of their indexes).
fn brought(line: &str) -> Option<&str> {
    if !(line.starts_with(">f") || line.starts_with("hf")) || line.get(11..12) != Some(" ") {
        return None;
    }
    line.get(12..).filter(|p| !p.is_empty())
}

/// Waits for rsync; on cancel sends its process group SIGTERM (then
/// SIGKILL) and reports the interruption. Signalling only the process
/// rsync started with leaves its receiver running with the output pipes
/// open, and the job then never ends.
fn wait(child: &mut Child, cancel: &AtomicBool) -> Result<i32, Error> {
    let pid = rustix::process::Pid::from_raw(child.id() as i32);
    let group = |sig| {
        if let Some(pid) = pid {
            let _ = rustix::process::kill_process_group(pid, sig);
        }
    };
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st.code().unwrap_or(20));
        }
        if cancel.load(Ordering::Relaxed) {
            group(rustix::process::Signal::TERM);
            for _ in 0..50 {
                if child.try_wait()?.is_some() {
                    // A receiver that outlived it is not waited for.
                    group(rustix::process::Signal::KILL);
                    return Err(Error::Interrupted);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            group(rustix::process::Signal::KILL);
            let _ = child.wait();
            return Err(Error::Interrupted);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The most [`read_file`] reads of a file: a trace or a Release is a
/// few KiB, a Debian archive's largest some hundreds.
pub const READ_MAX: u64 = 16 << 20;

/// One file of the source, `rel` below it, read for a check between
/// syncs (where the upstream stands): its bytes, or None where the
/// source has no such file; one larger than [`READ_MAX`] is an error,
/// neither received nor read. It goes through `scratch` (made, and the
/// file removed after), rsync held to the mirror's timeouts.
pub fn read_file(m: &RsyncMirror, rel: &str, scratch: &Path) -> Result<Option<Vec<u8>>, Error> {
    crate::safe_rel(rel)?;
    std::fs::create_dir_all(scratch)?;
    let to = scratch.join("read");
    let _ = std::fs::remove_file(&to);
    let source = m.source();
    let sep = if source.ends_with('/') { "" } else { "/" };
    let out = m
        .source
        .command(&m.rsync)
        // The file a link names (Debian links its Release files).
        .args(["--no-motd", "--times", "--no-perms", "--copy-links"])
        .arg(format!("--max-size={READ_MAX}"))
        .arg(format!("--timeout={}", m.io_timeout))
        .arg(format!("--contimeout={}", m.connect_timeout))
        .arg(format!("{source}{sep}{rel}"))
        .arg(&to)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| Error::Config(format!("running {}: {e}", m.rsync.display())))?;
    let larger = || Error::Upstream(format!("{rel} is larger than {} MiB", READ_MAX >> 20));
    let read = match out.status.code() {
        Some(0) => match std::fs::File::open(&to) {
            Ok(f) => {
                let mut b = Vec::new();
                f.take(READ_MAX + 1).read_to_end(&mut b)?;
                if b.len() as u64 > READ_MAX {
                    Err(larger())
                } else {
                    Ok(Some(b))
                }
            }
            // Skipped: larger than the most, or not a file (a directory).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::Upstream(format!(
                "{rel} is not a file of at most {} MiB",
                READ_MAX >> 20
            ))),
            Err(e) => Err(e.into()),
        },
        // No such file (or another file error: told as none).
        Some(23) => Ok(None),
        c => {
            let c = c.unwrap_or(20);
            let said = String::from_utf8_lossy(&out.stderr);
            let first = said.lines().map(|l| m.said(l.to_string())).next();
            Err(Error::Upstream(format!(
                "rsync exited {c} ({}){}",
                exit_meaning(c),
                first.map(|l| format!(": {l}")).unwrap_or_default()
            )))
        }
    };
    let _ = std::fs::remove_file(&to);
    read
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    /// What a pass brought to the tree, from its itemized lines: a file
    /// received, and, with hard links, one made a link of another (its
    /// content may be new, as rsync sends one file of a group of links);
    /// not a directory, a symlink, a deletion or a line of its stats.
    #[test]
    fn mirror_pass_brought_files_received_and_relinked() {
        for (line, path) in [
            (
                ">f+++++++++ pool/main/a/aa_1.0_amd64.deb",
                Some("pool/main/a/aa_1.0_amd64.deb"),
            ),
            (
                ">f.st...... dists/stable/InRelease",
                Some("dists/stable/InRelease"),
            ),
            (
                "hf+++++++++ pool/contrib/a/aa_1.0_amd64.deb",
                Some("pool/contrib/a/aa_1.0_amd64.deb"),
            ),
            (
                "hf..t...... dists/stable/main/binary-amd64/Packages.gz",
                Some("dists/stable/main/binary-amd64/Packages.gz"),
            ),
            ("hf          by => hash", Some("by => hash")),
            (">f+++++++++ a name with spaces", Some("a name with spaces")),
            (".d..t...... dists/stable/", None),
            ("cd+++++++++ pool/new/", None),
            ("cL+++++++++ dists/latest", None),
            ("*deleting   pool/main/o/old_1.0_all.deb", None),
            (".f..t...... unchanged", None),
            (">f+++++++++ ", None),
            (">f", None),
            ("Number of regular files transferred: 2", None),
        ] {
            assert_eq!(brought(line), path, "{line}");
        }
    }

    /// What an interrupted transfer left is removed: rsync's partial-dirs
    /// and the files its receiver writes before they are whole
    /// (`.<name>.XXXXXX`, as one killed leaves them); not a file of
    /// another name, nor through a link.
    #[test]
    fn mirror_partials_and_rsync_temp_files_go() {
        let d = tempfile::tempdir().unwrap();
        let t = d.path().join("tree");
        let put = |rel: &str| {
            let p = t.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "x").unwrap();
        };
        let gone = [
            "pool/main/h/hello/.hello_1.0-1_amd64.deb.2R15P9",
            "dists/stable/.InRelease.a0B1c2",
            ".a.zzzzzz",
        ];
        let kept = [
            "pool/main/h/hello/hello_1.0-1_amd64.deb",
            // Not rsync's: five or seven, a character of another kind,
            // no name, no dot before it.
            "dists/stable/.Release.AbC12",
            "dists/stable/.Release.AbC1234",
            "dists/stable/.Release.AbC-12",
            "..AbC123",
            "hello.AbC123",
            "project/trace/.mirror.example.pkgpod-tmp-42",
        ];
        for f in gone.iter().chain(&kept) {
            put(f);
        }
        put("pool/main/h/hello/.rsync-partial/hello_1.0-1_amd64.deb");
        // A directory of such a name is looked through, not removed; a
        // link to a file of such a name stays, and so does the file.
        let outside = d.path().join(".b.AbC123");
        std::fs::write(&outside, "x").unwrap();
        std::fs::create_dir_all(t.join(".c.AbC123")).unwrap();
        put(".c.AbC123/.d.XyZ789");
        std::os::unix::fs::symlink(&outside, t.join(".e.AbC123")).unwrap();
        let lines = Mutex::new(Vec::new());
        remove_partials(&t, &|l| lines.lock().unwrap().push(l.to_string()));
        for f in gone {
            assert!(!t.join(f).exists(), "{f}");
        }
        for f in kept {
            assert!(t.join(f).is_file(), "{f}");
        }
        assert!(!t.join("pool/main/h/hello/.rsync-partial").exists());
        assert!(!t.join(".c.AbC123/.d.XyZ789").exists() && t.join(".c.AbC123").is_dir());
        assert!(t.join(".e.AbC123").is_symlink() && outside.is_file());
        let lines = lines.into_inner().unwrap();
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(lines.contains(
            &"removed what an interrupted transfer left: pool/main/h/hello/.hello_1.0-1_amd64.deb.2R15P9".to_string()
        ));
    }

    /// The again pass says rsync's lines as they are unless all they say
    /// is that the source has no hierarchy (where the module's path, if
    /// any, goes before it).
    #[test]
    fn mirror_again_pass_tells_a_missing_hierarchy_apart() {
        let stat = |p: &str| {
            format!(
                "rsync: [sender] link_stat \"{p}\" (in ubuntu-ports) failed: No such file or directory (2)"
            )
        };
        let end = "rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1865) [generator=3.2.7]".to_string();
        let old = "rsync: link_stat \"/project/trace/_hierarchy\" (in up) failed: No such file or directory (2)".to_string();
        for (held, only) in [
            (vec![stat("/project/trace/_hierarchy"), end.clone()], true),
            (
                vec![stat("/sub/project/trace/_hierarchy"), end.clone()],
                true,
            ),
            (vec![stat("project/trace/_hierarchy"), end.clone()], true),
            (
                vec![stat("/subproject/trace/_hierarchy"), end.clone()],
                false,
            ),
            (vec![old, end.clone()], true),
            (vec![stat("/dists/stable/InRelease"), end.clone()], false),
            (
                vec![stat("/project/trace/_hierarchy.old"), end.clone()],
                false,
            ),
            (
                vec![
                    stat("/dists/stable/InRelease"),
                    stat("/project/trace/_hierarchy"),
                    end.clone(),
                ],
                false,
            ),
            (vec![stat("/project/trace/_hierarchy")], false),
            (
                vec![
                    stat("/project/trace/_hierarchy"),
                    end.replace("(code 23)", "(code 12)"),
                ],
                false,
            ),
            (vec![], false),
        ] {
            assert_eq!(lacks_only_hierarchy(&held), only, "{held:?}");
        }
    }

    /// A stale file is marked a second before its time, with the
    /// nanoseconds of the marking: two markings of files of one time are
    /// two times, neither the upstream's in whole seconds.
    #[test]
    fn mirror_stale_time_is_a_second_back_with_the_markings_nanoseconds() {
        let t = UNIX_EPOCH + Duration::new(1_577_836_800, 5);
        let now = UNIX_EPOCH + Duration::new(1_800_000_000, 123);
        assert_eq!(
            stale_time(t, now),
            UNIX_EPOCH + Duration::new(1_577_836_799, 123)
        );
        let later = now + Duration::from_nanos(1);
        assert_ne!(stale_time(t, now), stale_time(t, later));
        for t in [UNIX_EPOCH, UNIX_EPOCH - Duration::from_secs(60)] {
            assert_eq!(stale_time(t, now), UNIX_EPOCH + Duration::new(1, 123));
        }
    }
}
