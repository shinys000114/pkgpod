// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's scan for secrets: a job ([`KIND`]) that runs the
//! server's own scanner ([`crate::checks`]) over every file of every
//! version a hosted repository keeps (each served under its `@<n>/`
//! paths), as it would an upload, and changes nothing. Its log names
//! each file with a secret, a line for each one found (where, the rule,
//! the first characters of its value), then every path and version the
//! file is at, and ends with the commands that would redact those files
//! (`pkgpod redaction create`), one a file, for a repository admin to run after a
//! look. Its report holds them as JSON ([`Report`]).
//!
//! A file is read once, whatever paths and versions it is at: under its
//! path in the newest version that has it (a file of no longer the
//! current version as `@<n>/<path>`); one redacted already is not read
//! again. A tree that versions share is walked once. An OCI image's
//! configs and layers are read as files in the first manifest that
//! names them (`<manifest path>!sha256:<hex>`, as the publish gate
//! reads them), redacted by their sha256; a foreign layer is told as
//! not read. It is shown whole only to the repository's admins: the
//! values' first characters are in it (`whole_to()`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pkgpod_base::Digest;
use pkgpod_engine::{Entry, Kind, Objects, RepoInfo};
use serde::Serialize;
use serde_json::Value;

use super::dump::shell;
use crate::checks::{self, Limits};
use crate::{App, Error, Names, Result};

/// A scan's job kind.
pub const KIND: &str = "scan";

/// A progress line is logged each time this many files are read.
pub const PROGRESS_EVERY: usize = 500;

/// A secret a scan found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// The file it is in, as `pkgpod redaction create` takes it: its path in the
    /// current version, else `sha256:<hex>`.
    pub file: String,
    /// Where it is: the file (`@<n>/<path>` where the current version
    /// does not have it), and each archive member it is in after it,
    /// joined by `!` (`hello_1.0.0_amd64.deb!data.tar.xz!./etc/x`).
    pub path: String,
    /// The line, from 1, where it is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// The rule that found it.
    pub rule: String,
    /// The first characters of its value and "…".
    pub preview: String,
    /// The file's sha256.
    pub sha256: String,
    /// Every path of a kept version the file is at, and those versions.
    pub at: Vec<Place>,
}

/// A path a file is at, in the versions that have it there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Place {
    pub path: String,
    /// Their numbers, the newest first.
    pub versions: Vec<i64>,
}

/// What a scan found, its job's report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The versions it read, the newest first.
    pub versions: Vec<i64>,
    /// The repository's files read (each once, whatever paths and
    /// versions it is at).
    pub files: u64,
    /// The files read inside them too (an archive's members).
    pub read: u64,
    pub findings: Vec<Found>,
    /// The files with findings already redacted: not read.
    pub redacted: Vec<String>,
    /// What it could not read whole, one line each.
    pub incomplete: Vec<String>,
    /// The commands that would redact the files with secrets
    /// ([`commands`]).
    pub commands: Vec<String>,
}

/// The command that redacts `file` of repository `repo`, found holding
/// a `rule`.
pub fn redact_command(repo: &str, file: &str, rules: &[&str]) -> String {
    let why = format!("secret found by repo scan: {}", rules.join(", "));
    format!(
        "pkgpod redaction create {} {} --reason {}",
        shell(repo),
        shell(file),
        shell(&why)
    )
}

/// Version numbers `seqs` in short, from the oldest: `1-3, 7`.
pub fn numbers(seqs: &[i64]) -> String {
    let mut v = seqs.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut runs: Vec<(i64, i64)> = Vec::new();
    for n in v {
        match runs.last_mut() {
            Some((_, end)) if *end + 1 == n => *end = n,
            _ => runs.push((n, n)),
        }
    }
    runs.iter()
        .map(|&(a, b)| match a == b {
            true => a.to_string(),
            false => format!("{a}-{b}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// "version 3" or "versions 1-3": of `seqs`.
fn versions_word(seqs: &[i64]) -> String {
    match seqs.len() {
        1 => format!("version {}", numbers(seqs)),
        _ => format!("versions {}", numbers(seqs)),
    }
}

/// Calls `f` with each file (its path, from `prefix`, and sha256) under
/// tree `id` and the trees in it that `walked` has not had, which it
/// gets.
fn each_new(
    objs: &Objects,
    id: &Digest,
    prefix: &str,
    walked: &mut HashSet<Digest>,
    f: &mut dyn FnMut(String, Digest),
) -> pkgpod_engine::Result<()> {
    if !walked.insert(*id) {
        return Ok(());
    }
    for (name, e) in objs.get(id)?.iter() {
        let p = match prefix {
            "" => name.clone(),
            _ => format!("{prefix}/{name}"),
        };
        match e {
            Entry::Dir { id } => each_new(objs, id, &p, walked, f)?,
            Entry::Blob { sha256, .. } => f(p, *sha256),
            _ => {}
        }
    }
    Ok(())
}

/// Where in tree `id` the files `want` are: (path under it, sha256),
/// each tree's answer kept in `memo`, so a tree versions share is
/// walked once.
fn located(
    objs: &Objects,
    id: &Digest,
    want: &HashSet<Digest>,
    memo: &mut HashMap<Digest, Arc<Vec<(String, Digest)>>>,
) -> pkgpod_engine::Result<Arc<Vec<(String, Digest)>>> {
    if let Some(v) = memo.get(id) {
        return Ok(v.clone());
    }
    let mut out = Vec::new();
    for (name, e) in objs.get(id)?.iter() {
        match e {
            Entry::Dir { id } => {
                for (p, d) in located(objs, id, want, memo)?.iter() {
                    out.push((format!("{name}/{p}"), *d));
                }
            }
            Entry::Blob { sha256, .. } if want.contains(sha256) => {
                out.push((name.clone(), *sha256));
            }
            _ => {}
        }
    }
    let out = Arc::new(out);
    memo.insert(*id, out.clone());
    Ok(out)
}

/// The config and layers the OCI manifest stored as `sha` names; none
/// of an index, or where it cannot be read.
fn named_in(store: &pkgpod_base::store::Store, sha: &Digest) -> Vec<pkgpod_oci::Named> {
    let path = store.path(sha);
    match std::fs::metadata(&path) {
        Ok(m) if m.len() <= pkgpod_oci::MAX_MANIFEST as u64 => std::fs::read(&path)
            .map(|b| pkgpod_oci::named_blobs(&b))
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Scans every version `r` keeps with `limits`, logging as it goes:
/// what it found. Stops, with an error, once `cancel` is set.
pub fn run(
    app: &App,
    r: &RepoInfo,
    limits: &Limits,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> std::result::Result<Report, String> {
    let cancelled = || cancel.load(Ordering::Relaxed);
    let kept = app.engine.versions(&r.name).map_err(|e| e.to_string())?;
    if kept.is_empty() {
        return Err(format!("{} has no version to scan", r.name));
    }
    let current = app
        .engine
        .current(r)
        .map_err(|e| e.to_string())?
        .map(|v| v.seq);
    let objs = app.engine.objects();
    let store = r.store();
    let mut out = Report {
        versions: kept.iter().map(|v| v.seq).collect(),
        ..Report::default()
    };
    // Each file once, under its path in the newest version that has it.
    let mut walked = HashSet::new();
    let mut seen = HashSet::new();
    // Each with whether its path is the current version's.
    let mut blobs: Vec<(String, Digest, bool)> = Vec::new();
    for v in &kept {
        if cancelled() {
            return Err("cancelled".into());
        }
        let now = Some(v.seq) == current;
        let at = match now {
            true => String::new(),
            false => format!("@{}/", v.seq),
        };
        each_new(objs, &v.root, "", &mut walked, &mut |path, sha| {
            if seen.insert(sha) {
                blobs.push((format!("{at}{path}"), sha, now));
            }
        })
        .map_err(|e| format!("reading version {}: {e}", v.seq))?;
    }
    // An image's configs and layers, each once, and the manifests that
    // name each (for where it is).
    let mut namers: HashMap<Digest, Vec<Digest>> = HashMap::new();
    if r.format == "oci" {
        for (path, m, _) in blobs.clone() {
            for n in named_in(&store, &m) {
                let by = namers.entry(n.digest).or_default();
                if !by.contains(&m) {
                    by.push(m);
                }
                if !seen.insert(n.digest) {
                    continue;
                }
                let at = pkgpod_oci::blob_label(&path, &n.digest);
                match n.unread {
                    Some(why) => {
                        log(&format!("{at}: {why}"));
                        out.incomplete.push(format!("{at}: {why}"));
                    }
                    None => blobs.push((at, n.digest, false)),
                }
            }
        }
    }
    log(&format!(
        "scanning {} of {}: {} file(s)",
        versions_word(&out.versions),
        r.name,
        blobs.len()
    ));
    let mut found: Vec<(Digest, Vec<Found>)> = Vec::new();
    for (i, (path, sha, now)) in blobs.iter().enumerate() {
        if cancelled() {
            return Err("cancelled".into());
        }
        if i > 0 && i % PROGRESS_EVERY == 0 {
            log(&format!("read {i} of {} file(s)", blobs.len()));
        }
        let redacted = app.engine.redacted(r.id, sha).map_err(|e| e.to_string())?;
        if redacted.is_some() {
            log(&format!("{path}: redacted already, not read"));
            out.redacted.push(path.clone());
            continue;
        }
        let s = checks::scan_file(&store.path(sha), path, limits);
        out.files += 1;
        out.read += s.files;
        for why in &s.incomplete {
            log(&format!("{path}: not read whole: {why}"));
        }
        out.incomplete.extend(s.incomplete);
        if s.findings.is_empty() {
            continue;
        }
        log(&format!("{path}: {} secret(s)", s.findings.len()));
        let mut these = Vec::new();
        for f in s.findings {
            let line = f.line.map(|l| format!(", line {l}")).unwrap_or_default();
            log(&format!("  {} in {}{line}: {}", f.rule, f.path, f.preview));
            these.push(Found {
                // Of the current version, by its path (an npm scope's
                // starts with '@' too); else by its sha256, which
                // `pkgpod redaction create` takes of any version.
                file: match now {
                    true => path.clone(),
                    false => format!("sha256:{}", sha.hex()),
                },
                path: f.path,
                line: f.line,
                rule: f.rule,
                preview: f.preview,
                sha256: sha.to_string(),
                at: Vec::new(),
            });
        }
        found.push((*sha, these));
    }
    // Where each file with a secret is: every path, in every version (a
    // blob a manifest names: in each manifest that names it).
    let mut want: HashSet<Digest> = found.iter().map(|(sha, _)| *sha).collect();
    for (sha, _) in &found {
        want.extend(namers.get(sha).into_iter().flatten().copied());
    }
    let mut places: HashMap<Digest, BTreeMap<String, Vec<i64>>> = HashMap::new();
    if !want.is_empty() {
        let mut memo = HashMap::new();
        for v in &kept {
            if cancelled() {
                return Err("cancelled".into());
            }
            let here = located(objs, &v.root, &want, &mut memo)
                .map_err(|e| format!("reading version {}: {e}", v.seq))?;
            for (path, sha) in here.iter() {
                let p = places.entry(*sha).or_default();
                p.entry(path.clone()).or_default().push(v.seq);
            }
        }
        log("where the files with secrets are:");
    }
    for (sha, these) in found {
        let mut here = places.get(&sha).cloned().unwrap_or_default();
        for m in namers.get(&sha).into_iter().flatten() {
            for (path, versions) in places.get(m).into_iter().flatten() {
                let at = pkgpod_oci::blob_label(path, &sha);
                here.entry(at).or_default().extend(versions);
            }
        }
        let at: Vec<Place> = here
            .into_iter()
            .map(|(path, versions)| Place { path, versions })
            .collect();
        let said: Vec<String> = at
            .iter()
            .map(|p| format!("{} in {}", p.path, versions_word(&p.versions)))
            .collect();
        log(&format!("  {}: {}", these[0].file, said.join("; ")));
        for mut f in these {
            f.at = at.clone();
            out.findings.push(f);
        }
    }
    out.commands = commands(&r.name, &out);
    Ok(out)
}

/// The job's summary of `rep`.
pub fn summary(rep: &Report) -> String {
    let files = |n: usize| if n == 1 { "file" } else { "files" };
    let versions = match rep.versions.len() {
        1 => "1 version".to_string(),
        n => format!("{n} versions"),
    };
    let with: HashSet<&str> = rep.findings.iter().map(|f| f.file.as_str()).collect();
    let mut s = match rep.findings.len() {
        0 => format!(
            "no secrets found in {} {} of {versions}",
            rep.files,
            files(rep.files as usize),
        ),
        n => format!(
            "{n} secret(s) found in {} of {} {} of {versions}",
            with.len(),
            rep.files,
            files(rep.files as usize),
        ),
    };
    if !rep.incomplete.is_empty() {
        s.push_str(&format!("; {} not read whole", rep.incomplete.len()));
    }
    s
}

/// The commands that redact the files of `rep` that hold secrets, one
/// a file, in their order.
pub fn commands(repo: &str, rep: &Report) -> Vec<String> {
    let mut files: Vec<(&str, Vec<&str>)> = Vec::new();
    for f in &rep.findings {
        match files.iter_mut().find(|(p, _)| *p == f.file) {
            Some((_, rules)) if !rules.contains(&f.rule.as_str()) => rules.push(&f.rule),
            Some(_) => {}
            None => files.push((&f.file, vec![&f.rule])),
        }
    }
    files
        .iter()
        .map(|(file, rules)| redact_command(repo, file, rules))
        .collect()
}

/// Starts a scan of hosted repository `repo` by `actor`: its job's id.
pub fn start(app: &Arc<App>, names: &Names, repo: &str, actor: &str) -> Result<i64> {
    let r = app.engine.repo(repo)?;
    if r.kind != Kind::Hosted {
        return Err(Error::Invalid(format!(
            "{repo} is a {}: only a hosted repository's files are scanned",
            r.kind.as_str()
        )));
    }
    if r.current.is_none() {
        return Err(Error::Invalid(format!("{repo} has no version to scan")));
    }
    super::start(
        app,
        names,
        r,
        KIND,
        actor,
        Box::new(|app, r, cancel, log| {
            let rep = run(app, r, &Limits::default(), cancel, log)?;
            if rep.commands.is_empty() {
                log("nothing to redact");
            } else {
                log("to redact the files with secrets (a repository admin, after a look):");
                for l in &rep.commands {
                    log(l);
                }
            }
            let report = serde_json::to_value(&rep).unwrap_or(Value::Null);
            Ok((true, summary(&rep), report))
        }),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// An AWS key pair, built from parts: no scanner of this source
    /// finds it here.
    pub(crate) fn aws_pair() -> String {
        let id = ["AK", "IA", "QWERTY", "ASDFGH", "ZXCV"].concat();
        let secret = ["wJalrXUtnFEMI", "K7MDENGbPxRfi", "CYzZ8a9b0c1d2e"].concat();
        format!("aws_access_key_id = {id}\naws_secret_access_key = {secret}\n")
    }

    fn put(app: &App, repo: &str, files: &[(&str, &str)]) {
        let r = app.engine.repo(repo).unwrap();
        app.engine
            .change(&r, "test", |cx, e| {
                for (path, body) in files {
                    let (sha, size) = cx.store.put_bytes(body.as_bytes())?;
                    e.put(path, Entry::blob(sha, size, Value::Null))?;
                }
                Ok("put".to_string())
            })
            .unwrap();
    }

    /// A scan reads each file of the current version once, logs what it
    /// finds where, and its report and commands name each file with a
    /// secret once; a redacted one is not read. It changes nothing.
    #[test]
    fn repo_scan_finds_secrets_in_the_current_version() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let pair = aws_pair();
        let gone = format!("old\n{pair}");
        put(
            &app,
            "acme",
            &[
                ("hello.txt", "hello 1.0.0\n"),
                ("conf/it's here.ini", &pair),
                ("copy.ini", &pair),
                ("gone.ini", &gone),
            ],
        );
        let r = app.engine.repo("acme").unwrap();
        let sha = pkgpod_base::Digest::of(gone.as_bytes());
        app.engine.redact(r.id, &sha, "a key", "admin").unwrap();
        let before = app.engine.current(&r).unwrap().unwrap().seq;
        let lines = std::sync::Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let rep = run(&app, &r, &Limits::default(), &AtomicBool::new(false), &log).unwrap();
        // The repository's first, empty, version too.
        assert_eq!(rep.versions, [before, before - 1]);
        assert_eq!((rep.files, rep.read), (2, 2), "{rep:?}");
        assert_eq!(rep.redacted, ["gone.ini"]);
        let found: Vec<(&str, &str, Option<u64>, &str)> = rep
            .findings
            .iter()
            .map(|f| (f.file.as_str(), f.path.as_str(), f.line, f.rule.as_str()))
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, "conf/it's here.ini");
        assert_eq!(found[0].1, "conf/it's here.ini");
        assert!(found[0].3.contains("aws"), "{found:?}");
        assert!(rep.findings[0].preview.ends_with('…'));
        // Read once, at its first path; where it is, at each.
        let at = |p: &str| Place {
            path: p.into(),
            versions: vec![before],
        };
        assert_eq!(
            rep.findings[0].at,
            [at("conf/it's here.ini"), at("copy.ini")]
        );
        assert!(!serde_json::to_string(&rep).unwrap().contains(&pair[20..40]));
        let log = lines.lock().unwrap().join("\n");
        assert!(log.contains("conf/it's here.ini: 1 secret(s)"), "{log}");
        assert!(
            log.contains("gone.ini: redacted already, not read"),
            "{log}"
        );
        assert_eq!(rep.commands, commands("acme", &rep));
        assert_eq!(
            commands("acme", &rep),
            [format!(
                "pkgpod redaction create acme 'conf/it'\\''s here.ini' --reason 'secret found by repo scan: {}'",
                found[0].3
            )]
        );
        assert_eq!(
            summary(&rep),
            "1 secret(s) found in 1 of 2 files of 2 versions"
        );
        assert_eq!(app.engine.current(&r).unwrap().unwrap().seq, before);
        let clean = Report {
            versions: vec![3, 2],
            files: 1,
            ..Report::default()
        };
        assert_eq!(summary(&clean), "no secrets found in 1 file of 2 versions");
        assert!(commands("acme", &clean).is_empty());
    }

    /// A file of the current version whose path starts with '@' (an npm
    /// scope's) is named by its path, as any of the current version is.
    #[test]
    fn repo_scan_names_a_scoped_path_of_the_current_version() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        put(&app, "acme", &[("@acme/hello/conf.ini", &aws_pair())]);
        let r = app.engine.repo("acme").unwrap();
        let rep = run(
            &app,
            &r,
            &Limits::default(),
            &AtomicBool::new(false),
            &|_| {},
        )
        .unwrap();
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert_eq!(rep.findings[0].file, "@acme/hello/conf.ini");
        let rule = rep.findings[0].rule.as_str();
        assert_eq!(
            rep.commands,
            [redact_command("acme", "@acme/hello/conf.ini", &[rule])]
        );
    }

    /// A scan reads every version the repository keeps, each file once
    /// (under its path in the newest version that has it, `@<n>/` where
    /// that is not the current one), and says every path and version a
    /// file with a secret is at: one that a version had and the next
    /// removed is found, at the first one's path, and redacted by its
    /// sha256 (the current version has no path of it). A progress line
    /// every [`PROGRESS_EVERY`] files; cancelled, it stops.
    #[test]
    fn repo_scan_reads_every_kept_version() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let pair = aws_pair();
        put(
            &app,
            "acme",
            &[("hello.txt", "hello 1.0.0\n"), ("token.ini", &pair)],
        );
        let r = app.engine.repo("acme").unwrap();
        // After the repository's first, empty, version.
        let v1 = r.current.unwrap();
        assert_eq!(v1, 2);
        app.engine
            .change(&r, "test", |_, e| {
                e.remove("token.ini")?;
                Ok("rm".to_string())
            })
            .unwrap();
        let many: Vec<(String, String)> = (0..PROGRESS_EVERY)
            .map(|i| (format!("many/{i:04}.txt"), format!("file {i}\n")))
            .collect();
        let many: Vec<(&str, &str)> = many.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
        put(&app, "acme", &many);
        let r = app.engine.repo("acme").unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let rep = run(&app, &r, &Limits::default(), &AtomicBool::new(false), &log).unwrap();
        assert_eq!(rep.versions, [4, 3, 2, 1]);
        assert_eq!(rep.files, 2 + PROGRESS_EVERY as u64, "{:?}", rep.incomplete);
        let sha = pkgpod_base::Digest::of(pair.as_bytes());
        let f = &rep.findings[0];
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert_eq!(f.file, format!("sha256:{}", sha.hex()));
        assert_eq!(f.path, format!("@{v1}/token.ini"));
        assert_eq!(
            f.at,
            [Place {
                path: "token.ini".into(),
                versions: vec![v1]
            }]
        );
        let why = format!("secret found by repo scan: {}", f.rule);
        assert_eq!(
            rep.commands,
            [format!(
                "pkgpod redaction create acme sha256:{} --reason '{why}'",
                sha.hex()
            )]
        );
        assert_eq!(
            summary(&rep),
            format!(
                "1 secret(s) found in 1 of {} files of 4 versions",
                rep.files
            )
        );
        let log = lines.lock().unwrap().join("\n");
        let total = 2 + PROGRESS_EVERY;
        for l in [
            format!("scanning versions 1-4 of acme: {total} file(s)"),
            format!("read {PROGRESS_EVERY} of {total} file(s)"),
            format!("@{v1}/token.ini: 1 secret(s)"),
            "where the files with secrets are:".to_string(),
            format!("  sha256:{}: token.ini in version {v1}", sha.hex()),
        ] {
            assert!(log.contains(&l), "{l}: {log}");
        }
        assert_eq!(numbers(&[7, 1, 3, 2, 9, 8]), "1-3, 7-9");
        // Cancelled: it stops, with no report.
        let e = run(
            &app,
            &r,
            &Limits::default(),
            &AtomicBool::new(true),
            &|_| {},
        );
        assert_eq!(e, Err("cancelled".to_string()));
    }

    /// Of an OCI repository, a scan reads each image's config and
    /// layers once, as files in the manifest that names them first,
    /// redacted by their sha256, and says where they are: in each
    /// manifest that names them (each version once, a layer a manifest
    /// lists twice too). A foreign layer is told as not read.
    #[test]
    fn repo_scan_reads_oci_layers() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "img".into(),
            format: "oci".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let pair = aws_pair();
        let r = app.engine.repo("img").unwrap();
        let (layer, foreign) = (Digest::of(pair.as_bytes()), Digest::of(b"elsewhere"));
        let mut manifests = Vec::new();
        app.engine
            .change(&r, "test", |cx, e| {
                let (cfg, _) = cx.store.put_bytes(b"{}")?;
                cx.store.put_bytes(pair.as_bytes())?;
                for (tag, extra) in [("1.0", 1), ("1.1", 2)] {
                    let body = format!(
                        r#"{{"schemaVersion":2,"mediaType":"{}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{}","size":{extra}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{l}","size":1}},{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{l}","size":1}},{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{}","size":1,"urls":["https://example.org/x"]}}]}}"#,
                        pkgpod_oci::OCI_MANIFEST,
                        cfg.hex(),
                        foreign.hex(),
                        l = layer.hex()
                    );
                    let p = pkgpod_oci::parse_manifest(body.as_bytes(), None).unwrap();
                    let (m, size) = cx.store.put_bytes(body.as_bytes())?;
                    let at = pkgpod_oci::manifest_path("app", &m);
                    e.put(&at, Entry::blob(m, size, p.meta()))?;
                    e.put(
                        &pkgpod_oci::tag_path("app", tag),
                        Entry::Ref { target: at.clone() },
                    )?;
                    manifests.push(at);
                }
                Ok("push".to_string())
            })
            .unwrap();
        manifests.sort();
        let r = app.engine.repo("img").unwrap();
        let v = r.current.unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let rep = run(&app, &r, &Limits::default(), &AtomicBool::new(false), &log).unwrap();
        // Two manifests, the config and the layer once.
        assert_eq!(rep.files, 4, "{rep:?}");
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        let f = &rep.findings[0];
        let label = |m: &str| pkgpod_oci::blob_label(m, &layer);
        assert_eq!(f.file, format!("sha256:{}", layer.hex()));
        assert!(manifests.iter().any(|m| f.path == label(m)), "{}", f.path);
        let at: Vec<Place> = manifests
            .iter()
            .map(|m| Place {
                path: label(m),
                versions: vec![v],
            })
            .collect();
        assert_eq!(f.at, at);
        assert_eq!(
            rep.commands,
            [redact_command("img", &f.file, &[f.rule.as_str()])]
        );
        let unread = "a foreign layer, kept elsewhere: not read";
        assert_eq!(rep.incomplete.len(), 1, "{:?}", rep.incomplete);
        assert!(rep.incomplete[0].ends_with(&format!("!sha256:{}: {unread}", foreign.hex())));
        // Redacted, it is not read again.
        app.engine.redact(r.id, &layer, "a key", "admin").unwrap();
        let rep = run(
            &app,
            &r,
            &Limits::default(),
            &AtomicBool::new(false),
            &|_| {},
        )
        .unwrap();
        assert!(rep.findings.is_empty());
        assert_eq!(rep.redacted, std::slice::from_ref(&f.path));
    }
}
