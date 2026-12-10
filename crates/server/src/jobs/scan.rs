// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's scan for secrets: a job ([`KIND`]) that runs the
//! server's own scanner ([`crate::checks`]) over every file of a hosted
//! repository's current version, as it would an upload, and changes
//! nothing. Its log names each file with a secret, a line for each one
//! found (where, the rule, the first characters of its value), and
//! ends with the commands that would redact those files
//! (`pkgpod redact`), for a repository admin to run after a look. Its
//! report holds them as JSON ([`Report`]).
//!
//! A file stored at more than one path is read once, under the first;
//! one redacted already is not read again. It is shown whole only to
//! the repository's admins: the values' first characters are in it
//! ([`super::whole_to`]).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pkgpod_engine::{Entry, Kind, RepoInfo};
use serde::Serialize;
use serde_json::Value;

use super::dump::shell;
use crate::checks::{self, Limits};
use crate::{App, Error, Names, Result};

/// A scan's job kind.
pub const KIND: &str = "scan";

/// A secret a scan found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// The file of the repository it is in, as `pkgpod redact` takes it.
    pub file: String,
    /// Where it is: the file, and each archive member it is in after it,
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
}

/// What a scan found, its job's report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The version it read.
    pub version: i64,
    /// The repository's files read (a file at several paths once).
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
        "pkgpod redact {} {} --reason {}",
        shell(repo),
        shell(file),
        shell(&why)
    )
}

/// Scans the current version of `r` with `limits`, logging as it goes:
/// what it found. Stops, with an error, once `cancel` is set.
pub fn run(
    app: &App,
    r: &RepoInfo,
    limits: &Limits,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> std::result::Result<Report, String> {
    let Some(v) = app.engine.current(r).map_err(|e| e.to_string())? else {
        return Err(format!("{} has no version to scan", r.name));
    };
    let entries = app
        .engine
        .objects()
        .walk(&v.root, "")
        .map_err(|e| format!("reading version {}: {e}", v.seq))?;
    let store = r.store();
    let mut out = Report {
        version: v.seq,
        ..Report::default()
    };
    let mut seen = HashSet::new();
    let blobs: Vec<(String, pkgpod_base::Digest)> = entries
        .into_iter()
        .filter_map(|(path, e)| match e {
            Entry::Blob { sha256, .. } => Some((path, sha256)),
            _ => None,
        })
        .filter(|(_, sha)| seen.insert(*sha))
        .collect();
    log(&format!(
        "scanning version {} of {}: {} file(s)",
        v.seq,
        r.name,
        blobs.len()
    ));
    for (path, sha) in blobs {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let redacted = app.engine.redacted(r.id, &sha).map_err(|e| e.to_string())?;
        if redacted.is_some() {
            log(&format!("{path}: redacted already, not read"));
            out.redacted.push(path);
            continue;
        }
        let s = checks::scan_file(&store.path(&sha), &path, limits);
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
        for f in s.findings {
            let line = f.line.map(|l| format!(", line {l}")).unwrap_or_default();
            log(&format!("  {} in {}{line}: {}", f.rule, f.path, f.preview));
            out.findings.push(Found {
                file: path.clone(),
                path: f.path,
                line: f.line,
                rule: f.rule,
                preview: f.preview,
                sha256: sha.to_string(),
            });
        }
    }
    out.commands = commands(&r.name, &out);
    Ok(out)
}

/// The job's summary of `rep`.
pub fn summary(rep: &Report) -> String {
    let files = |n: usize| if n == 1 { "file" } else { "files" };
    let with: HashSet<&str> = rep.findings.iter().map(|f| f.file.as_str()).collect();
    let mut s = match rep.findings.len() {
        0 => format!(
            "no secrets found in {} {} of version {}",
            rep.files,
            files(rep.files as usize),
            rep.version
        ),
        n => format!(
            "{n} secret(s) found in {} of {} {} of version {}",
            with.len(),
            rep.files,
            files(rep.files as usize),
            rep.version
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
        assert_eq!(rep.version, before);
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
                "pkgpod redact acme 'conf/it'\\''s here.ini' --reason 'secret found by repo scan: {}'",
                found[0].3
            )]
        );
        assert_eq!(
            summary(&rep),
            format!("1 secret(s) found in 1 of 2 files of version {before}")
        );
        assert_eq!(app.engine.current(&r).unwrap().unwrap().seq, before);
        let clean = Report {
            version: 3,
            files: 1,
            ..Report::default()
        };
        assert_eq!(summary(&clean), "no secrets found in 1 file of version 3");
        assert!(commands("acme", &clean).is_empty());
    }
}
