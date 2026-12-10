// SPDX-License-Identifier: AGPL-3.0-only

//! Scan for secrets: a repository's admins start one from its ⋮ menu
//! or its settings (Checks before publishing), and its job's page says
//! what it found ([`crate::jobs::scan`]): each file with a secret, what
//! and where, with Redact… for each and Redact all… (the package page's
//! modals, [`super::states`]). The report is read as JSON as it comes,
//! a field it does not have read as empty.

use pkgpod_base::Digest;

use super::*;

/// A secret found, a line of its file's row.
pub struct FoundLine {
    /// What it is: `GitLab token`.
    pub what: String,
    /// The first characters of its value.
    pub preview: String,
    /// Where in the file: the archive members it is in (empty: the file
    /// itself).
    pub inside: String,
    /// Its line (empty: not known).
    pub line: String,
}

/// A file a scan found secrets in, a row.
pub struct ScanFile {
    pub file: String,
    pub sha256: String,
    pub found: Vec<FoundLine>,
    /// It is redacted now (since the scan, or by another).
    pub redacted: bool,
    /// What Redact… fills its modal with.
    pub fill: String,
}

/// What a scan found, on its job's page.
pub struct ScanView {
    /// What it read: `Read 5 versions, v0 to v4: 12 files, and 30 files
    /// inside them.`
    pub read: String,
    /// What it found: `Found 3 secrets in 2 files.` (empty: none).
    pub found: String,
    pub files: Vec<ScanFile>,
    /// Files not redacted yet (Redact all…), and its button's words.
    pub open: Vec<String>,
    pub all_label: String,
    /// Files redacted before it, not read again; those it could not
    /// read whole, and why.
    pub before: Vec<String>,
    pub incomplete: Vec<String>,
    /// The commands that redact them from a terminal.
    pub commands: String,
    /// The viewer may redact (the repository's admin).
    pub can_redact: bool,
}

/// A scan job's report as its page shows it, to whom it is shown
/// whole; None for another job, or one with no report yet.
pub(crate) fn scan_view(
    app: &App,
    c: &Caller,
    job: &crate::jobs::Job,
    whole: bool,
) -> Option<ScanView> {
    let rep = &job.report;
    if job.kind != crate::jobs::scan::KIND || !whole || !rep["findings"].is_array() {
        return None;
    }
    let r = app.engine.repo(&job.repo).ok()?;
    let can_redact = crate::serving::role(app, c, &r) == Some(Role::Admin);
    let mut files: Vec<ScanFile> = Vec::new();
    let mut rules: Vec<Vec<String>> = Vec::new();
    let mut count = 0;
    for f in rep["findings"].as_array().into_iter().flatten() {
        let (file, path, sha) = (s(&f["file"]), s(&f["path"]), s(&f["sha256"]));
        let rule = s(&f["rule"]);
        let at = match files.iter().position(|x| x.file == file) {
            Some(i) => i,
            None => {
                files.push(ScanFile {
                    file: file.clone(),
                    sha256: sha.clone(),
                    found: Vec::new(),
                    redacted: false,
                    fill: String::new(),
                });
                rules.push(Vec::new());
                files.len() - 1
            }
        };
        count += 1;
        let inner = path
            .strip_prefix(&file)
            .and_then(|p| p.strip_prefix('!'))
            .unwrap_or(if path == file { "" } else { &path });
        files[at].found.push(FoundLine {
            what: rule_words(&rule).to_string(),
            preview: s(&f["preview"]),
            inside: inside(inner),
            line: f["line"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_default(),
        });
        if !rules[at].contains(&rule) {
            rules[at].push(rule);
        }
    }
    for (f, rules) in files.iter_mut().zip(&rules) {
        f.redacted = f
            .sha256
            .parse::<Digest>()
            .ok()
            .and_then(|d| app.engine.redacted(r.id, &d).ok().flatten())
            .is_some();
        f.fill = json!({
            "sha256": f.sha256,
            "what": f.file,
            "reason": format!("secret found by repo scan: {}", rules.join(", ")),
        })
        .to_string();
    }
    let open: Vec<String> = files
        .iter()
        .filter(|f| !f.redacted)
        .map(|f| f.sha256.clone())
        .collect();
    let n_files = rep["files"].as_u64().unwrap_or(0);
    let inner = rep["read"].as_u64().unwrap_or(0);
    // The versions it read, the newest first.
    let vs: Vec<i64> = rep["versions"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let which = match vs.as_slice() {
        [v] => format!("v{v}"),
        [newest, .., oldest] => format!("{} versions, v{oldest} to v{newest}", vs.len()),
        [] => "its versions".to_string(),
    };
    Some(ScanView {
        read: format!(
            "Read {which}: {}, and {} inside them. The scan changes nothing.",
            plural(n_files as usize, "file"),
            plural(inner as usize, "file"),
        ),
        found: match count {
            0 => String::new(),
            n => format!(
                "Found {} in {}.",
                plural(n, "secret"),
                plural(files.len(), "file")
            ),
        },
        all_label: match open.len() {
            2 => "Redact both files…".into(),
            n => format!("Redact all {n} files…"),
        },
        open,
        files,
        before: strs(&rep["redacted"]),
        incomplete: strs(&rep["incomplete"]),
        commands: strs(&rep["commands"]).join("\n"),
        can_redact,
    })
}

/// Scan for secrets: a scan of repository `repo`'s current version
/// started; its job's page next. Refused, said in a toast.
pub(crate) async fn scan_start(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    match api::scan(State(app), v.who(), Path(repo)).await {
        Ok((_, Json(j))) => done_then("Scan started.", &format!("/jobs/{}", s(&j["job"]))),
        Err(e) => {
            let text = format!("Not started: {}", told(e));
            let mut r = msg(false, &text);
            r.headers_mut()
                .insert("HX-Reswap", HeaderValue::from_static("none"));
            triggered(&mut r, json!({ "pkgpod-toast": text }));
            r
        }
    }
}
