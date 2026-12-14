// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): a deb or rpm package's scripts, read from the stored
//! package when its Scripts tab is opened (nothing kept), and two of
//! its versions compared: the files a deb holds, the packages' sizes,
//! and their scripts line by line.

use std::collections::BTreeSet;
use std::io::Read as _;

use super::*;
use pkgpod_engine::{Found, RepoInfo};

/// Largest script shown whole; the rest of a longer one is not read.
const SCRIPT_CAP: u64 = 64 << 10;
/// Most of an rpm read for its headers (they are at its start).
const RPM_HEAD_CAP: u64 = 64 << 20;
/// Largest middle of two scripts compared (lines of one times lines of
/// the other, once the lines they start and end with alike are set
/// aside): past it the diff is not made here.
const DIFF_CELLS: usize = 1 << 20;
/// Lines of context around each change.
const CONTEXT: usize = 3;
/// Most paths listed added, and removed.
const PATHS_SHOWN: usize = 200;

#[derive(Deserialize, Default)]
pub(crate) struct ScriptsQ {
    #[serde(default)]
    name: String,
    #[serde(default)]
    v: String,
    #[serde(default)]
    with: String,
}

/// A script as its tab shows it.
pub(crate) struct ShownScript {
    pub(crate) name: String,
    /// When it runs (`after unpacking`).
    pub(crate) when: &'static str,
    /// What runs it, where the package says (an rpm's).
    pub(crate) prog: String,
    pub(crate) text: String,
    pub(crate) lines: usize,
    pub(crate) size: String,
    pub(crate) cut: bool,
}

/// The Scripts tab of a package page.
#[derive(Template)]
#[template(path = "pkg_scripts.html")]
pub(crate) struct ScriptsPart {
    pub(crate) format: String,
    pub(crate) version: String,
    pub(crate) scripts: Vec<ShownScript>,
    /// The scripts its format has that it has not (deb's).
    pub(crate) missing: String,
    /// Why there is nothing to show (no such version, its file refused
    /// or unreadable).
    pub(crate) none: String,
    pub(crate) cap: String,
}

/// A script of two versions, changed: its unified diff.
pub(crate) struct ScriptDiff {
    pub(crate) name: String,
    pub(crate) added: usize,
    pub(crate) removed: usize,
    pub(crate) hunks: Vec<Hunk>,
    /// Why there is no diff (the scripts too large to compare here).
    pub(crate) none: String,
}

/// The Compare tab's answer.
#[derive(Template)]
#[template(path = "pkg_compare.html")]
pub(crate) struct ComparePart {
    pub(crate) version: String,
    pub(crate) with: String,
    /// Why nothing is compared (no version picked, one not here).
    pub(crate) note: String,
    pub(crate) rpm: bool,
    /// The files of a deb added and removed (at most [`PATHS_SHOWN`]
    /// each), how many in all, and why they are not compared.
    pub(crate) added: Vec<String>,
    pub(crate) removed: Vec<String>,
    pub(crate) added_n: usize,
    pub(crate) removed_n: usize,
    pub(crate) files_none: String,
    /// `1.2 MB → 1.3 MB (+100 kB)`, and whether it grew.
    pub(crate) size: String,
    pub(crate) grew: Option<bool>,
    pub(crate) diffs: Vec<ScriptDiff>,
    /// The scripts alike in both, and those in one only.
    pub(crate) same: String,
    pub(crate) scripts_none: String,
}

/// A hunk of a unified diff: its `@@` line and its lines, each with
/// its sign (' ', '+' or '-').
pub(crate) struct Hunk {
    pub(crate) head: String,
    pub(crate) lines: Vec<(char, String)>,
}

/// The lines of `a` and `b` as a unified diff with [`CONTEXT`] lines
/// around each change, and how many lines were added and removed; None
/// where their differing middle is past [`DIFF_CELLS`]. A longest
/// common subsequence of the middle, the lines alike at the start and
/// end set aside first (most scripts differ in a few lines).
pub(crate) fn unified(a: &str, b: &str) -> Option<(Vec<Hunk>, usize, usize)> {
    let a: Vec<&str> = a.lines().collect();
    let b: Vec<&str> = b.lines().collect();
    let pre = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..]
        .iter()
        .rev()
        .zip(b[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let (n, m) = (am.len(), bm.len());
    if n.saturating_mul(m) > DIFF_CELLS {
        return None;
    }
    // t[i][j]: the longest common subsequence of am[i..] and bm[j..].
    let w = m + 1;
    let mut t = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i * w + j] = if am[i] == bm[j] {
                t[(i + 1) * w + j + 1] + 1
            } else {
                t[(i + 1) * w + j].max(t[i * w + j + 1])
            };
        }
    }
    // Each line with its sign and where it is in a and in b; what is
    // removed before what is added.
    let mut ops: Vec<(char, usize, usize)> = (0..pre).map(|k| (' ', k, k)).collect();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && am[i] == bm[j] {
            ops.push((' ', pre + i, pre + j));
            (i, j) = (i + 1, j + 1);
        } else if i < n && (j == m || t[(i + 1) * w + j] >= t[i * w + j + 1]) {
            ops.push(('-', pre + i, pre + j));
            i += 1;
        } else {
            ops.push(('+', pre + i, pre + j));
            j += 1;
        }
    }
    ops.extend((0..suf).map(|k| (' ', a.len() - suf + k, b.len() - suf + k)));
    let added = ops.iter().filter(|o| o.0 == '+').count();
    let removed = ops.iter().filter(|o| o.0 == '-').count();
    // The ranges of ops shown: each change with its context, those that
    // touch merged.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (k, o) in ops.iter().enumerate() {
        if o.0 == ' ' {
            continue;
        }
        let (s, e) = (k.saturating_sub(CONTEXT), (k + CONTEXT + 1).min(ops.len()));
        match ranges.last_mut() {
            Some(r) if s <= r.1 => r.1 = e,
            _ => ranges.push((s, e)),
        }
    }
    let hunks = ranges
        .into_iter()
        .map(|(s, e)| {
            let part = &ops[s..e];
            let na = part.iter().filter(|o| o.0 != '+').count();
            let nb = part.iter().filter(|o| o.0 != '-').count();
            let start = |at: usize, count: usize| if count == 0 { at } else { at + 1 };
            Hunk {
                head: format!(
                    "@@ -{},{na} +{},{nb} @@",
                    start(part[0].1, na),
                    start(part[0].2, nb)
                ),
                lines: part
                    .iter()
                    .map(|&(sign, ia, ib)| {
                        let line = if sign == '+' { b[ib] } else { a[ia] };
                        (sign, line.to_string())
                    })
                    .collect(),
            }
        })
        .collect();
    Some((hunks, added, removed))
}

/// When a script runs, as its tab says it.
fn when_of(format: &str, name: &str) -> &'static str {
    match (format, name.split(' ').next().unwrap_or("")) {
        ("deb", "preinst") => "before unpacking",
        ("deb", "postinst") => "after unpacking",
        ("deb", "prerm") => "before removing",
        ("deb", "postrm") => "after removing",
        ("deb", "config") => "asks its debconf questions",
        ("deb", "triggers") => "what it reacts to, not run itself",
        (_, "pretrans") => "before the transaction",
        (_, "pre") => "before installing",
        (_, "post") => "after installing",
        (_, "preun") => "before erasing",
        (_, "postun") => "after erasing",
        (_, "posttrans") => "after the transaction",
        (_, "preuntrans") => "before the transaction that erases it",
        (_, "postuntrans") => "after the transaction that erases it",
        (_, "verifyscript") => "on rpm --verify",
        _ => "when the packages it names change",
    }
}

/// A script read: its name, what runs it, its text, whole size, cut,
/// and the sha256 of all of it.
type Read = (String, String, String, u64, bool, pkgpod_base::Digest);

/// The scripts of the package stored at `file`, of `format`; why not
/// where they cannot be read. Blocks.
fn read_scripts(format: &str, file: &std::path::Path) -> std::result::Result<Vec<Read>, String> {
    let unread = |e: &dyn std::fmt::Display| {
        tracing::warn!("the scripts of {}: {e}", file.display());
        "Its scripts could not be read now (the server's log says why).".to_string()
    };
    let f = std::fs::File::open(file).map_err(|e| unread(&e))?;
    match format {
        "deb" => {
            let s = pkgpod_deb::deb::maintainer_scripts(std::io::BufReader::new(f), SCRIPT_CAP)
                .map_err(|e| unread(&e))?;
            Ok(s.into_iter()
                .map(|s| (s.name, String::new(), s.text, s.size, s.cut, s.sha256))
                .collect())
        }
        _ => {
            // The headers are at the start: as much as they take.
            let mut f = f;
            let mut data = Vec::new();
            let mut want: u64 = 256 << 10;
            loop {
                let have = data.len() as u64;
                f.by_ref()
                    .take(want - have)
                    .read_to_end(&mut data)
                    .map_err(|e| unread(&e))?;
                match pkgpod_rpm::scripts::scripts(&data, SCRIPT_CAP as usize) {
                    Ok(s) => {
                        return Ok(s
                            .into_iter()
                            .map(|s| (s.name, s.prog, s.text, s.size, s.cut, s.sha256))
                            .collect());
                    }
                    Err(e) if (data.len() as u64) < want || want >= RPM_HEAD_CAP => {
                        return Err(unread(&e));
                    }
                    Err(_) => want *= 4,
                }
            }
        }
    }
}

/// The file of version `version` of a package (of its catalog rows
/// `files`) in the repository's current version: the one at `like` (a
/// deb's dist, component and arch) where it has one, else its first.
fn file_of(
    app: &App,
    cur: &pkgpod_engine::Version,
    files: &[Found],
    version: &str,
    like: Option<&str>,
) -> Option<(Found, pkgpod_base::Digest)> {
    let objects = app.engine.objects();
    let blob = |f: &Found| match objects.resolve(&cur.root, &f.path) {
        Ok(Some(Entry::Blob { sha256, .. })) => Some((f.clone(), sha256)),
        _ => None,
    };
    let of = files.iter().filter(|f| f.version == version);
    like.and_then(|l| of.clone().filter(|f| f.extra == l).find_map(blob))
        .or_else(|| of.clone().find_map(blob))
}

/// What blocks reading the scripts of a version's file: it refused as
/// its addresses refuse it (quarantined, redacted).
fn refused(
    app: &App,
    r: &RepoInfo,
    name: &str,
    version: &str,
    f: &Found,
    sha: &pkgpod_base::Digest,
) -> Option<String> {
    crate::serving::withheld::check(app, r, &f.path, Some(sha), None, Some((name, version)))
        .map(|(_, why)| why)
}

/// A hosted deb or rpm repository `repo` as `caller` reads it, its
/// current version, and the catalog rows of package `name`. Blocks.
fn package_files(
    app: &App,
    caller: &Caller,
    repo: &str,
    name: &str,
) -> Result<(RepoInfo, pkgpod_engine::Version, Vec<Found>)> {
    let r = app.repo_for(caller, repo, Role::Read)?;
    let nothing = || Error::NotFound(format!("no package {name} in {repo}"));
    if r.kind != Kind::Hosted || !matches!(r.format.as_str(), "deb" | "rpm") {
        return Err(nothing());
    }
    let cur = app.engine.current(&r)?.ok_or_else(nothing)?;
    let files = super::package::named(app, name, &[r.id])?;
    Ok((r, cur, files))
}

fn scripts_of(app: &App, caller: &Caller, repo: &str, q: &ScriptsQ) -> Result<ScriptsPart> {
    let (r, cur, files) = package_files(app, caller, repo, &q.name)?;
    let mut part = ScriptsPart {
        format: r.format.clone(),
        version: q.v.clone(),
        scripts: Vec::new(),
        missing: String::new(),
        none: String::new(),
        cap: crate::serving::human(SCRIPT_CAP),
    };
    let Some((f, sha)) = file_of(app, &cur, &files, &q.v, None) else {
        part.none = format!("No file of {} {} is in the current version.", q.name, q.v);
        return Ok(part);
    };
    if let Some(why) = refused(app, &r, &q.name, &q.v, &f, &sha) {
        part.none = format!("Not shown: {why}");
        return Ok(part);
    }
    let read = match read_scripts(&r.format, &r.store().path(&sha)) {
        Ok(s) => s,
        Err(why) => {
            part.none = why;
            return Ok(part);
        }
    };
    if r.format == "deb" {
        let lacks: Vec<&str> = pkgpod_deb::deb::SCRIPTS
            .iter()
            .filter(|n| !read.iter().any(|s| s.0 == **n))
            .copied()
            .collect();
        part.missing = words_and(&lacks);
    }
    if read.is_empty() {
        part.none = match r.format.as_str() {
            "deb" => "It has no maintainer scripts: dpkg runs nothing of it.".into(),
            _ => "It has no scriptlets: rpm runs nothing of it.".into(),
        };
    }
    part.scripts = read
        .into_iter()
        .map(|(name, prog, text, size, cut, _)| ShownScript {
            when: when_of(&r.format, &name),
            lines: text.lines().count(),
            size: crate::serving::human(size),
            name,
            prog,
            text,
            cut,
        })
        .collect();
    Ok(part)
}

/// `a, b and c`.
fn words_and(xs: &[&str]) -> String {
    match xs {
        [] => String::new(),
        [one] => one.to_string(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// `1.0 MB → 1.1 MB (+100 kB)`, and whether it grew (None: the same).
fn size_change(a: u64, b: u64) -> (String, Option<bool>) {
    let h = crate::serving::human;
    match b.cmp(&a) {
        std::cmp::Ordering::Equal => (format!("{} in both", h(a)), None),
        std::cmp::Ordering::Greater => (format!("{} → {} (+{})", h(a), h(b), h(b - a)), Some(true)),
        std::cmp::Ordering::Less => (format!("{} → {} (−{})", h(a), h(b), h(a - b)), Some(false)),
    }
}

fn compare_of(app: &App, caller: &Caller, repo: &str, q: &ScriptsQ) -> Result<ComparePart> {
    let (r, cur, files) = package_files(app, caller, repo, &q.name)?;
    let mut part = ComparePart {
        version: q.v.clone(),
        with: q.with.clone(),
        note: String::new(),
        rpm: r.format == "rpm",
        added: Vec::new(),
        removed: Vec::new(),
        added_n: 0,
        removed_n: 0,
        files_none: String::new(),
        size: String::new(),
        grew: None,
        diffs: Vec::new(),
        same: String::new(),
        scripts_none: String::new(),
    };
    if q.with.is_empty() || q.with == q.v {
        part.note = "Pick another version to compare this one with.".into();
        return Ok(part);
    }
    let Some((fa, sa)) = file_of(app, &cur, &files, &q.v, None) else {
        part.note = format!("No file of {} {} is in the current version.", q.name, q.v);
        return Ok(part);
    };
    let Some((fb, sb)) = file_of(app, &cur, &files, &q.with, Some(&fa.extra)) else {
        part.note = format!(
            "No file of {} {} is in the current version.",
            q.name, q.with
        );
        return Ok(part);
    };
    // Older first: what changed from the version picked to this one.
    let (old, new) = ((&q.with, &fb, &sb), (&q.v, &fa, &sa));
    (part.size, part.grew) = size_change(old.1.size, new.1.size);
    let store = r.store();
    if r.format == "deb" {
        let logged_in = !caller.is_anonymous();
        match (
            super::package::files_of(&store, old.2, logged_in),
            super::package::files_of(&store, new.2, logged_in),
        ) {
            (Ok(a), Ok(b)) => {
                let (a, b): (BTreeSet<String>, BTreeSet<String>) =
                    (a.into_iter().collect(), b.into_iter().collect());
                let added: Vec<String> = b.difference(&a).cloned().collect();
                let removed: Vec<String> = a.difference(&b).cloned().collect();
                (part.added_n, part.removed_n) = (added.len(), removed.len());
                part.added = added.into_iter().take(PATHS_SHOWN).collect();
                part.removed = removed.into_iter().take(PATHS_SHOWN).collect();
            }
            (Err(why), _) => part.files_none = format!("{}: {why}", old.0),
            (_, Err(why)) => part.files_none = format!("{}: {why}", new.0),
        }
    }
    // Their scripts, where neither file is refused.
    let refusal = refused(app, &r, &q.name, old.0, old.1, old.2)
        .or_else(|| refused(app, &r, &q.name, new.0, new.1, new.2));
    if let Some(why) = refusal {
        part.scripts_none = why;
        return Ok(part);
    }
    let (a, b) = match (
        read_scripts(&r.format, &store.path(old.2)),
        read_scripts(&r.format, &store.path(new.2)),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(why), _) | (_, Err(why)) => {
            part.scripts_none = why;
            return Ok(part);
        }
    };
    let (diffs, same) = compared(&a, &b);
    part.diffs = diffs;
    if a.is_empty() && b.is_empty() {
        part.scripts_none = "Neither has scripts.".into();
    } else if !same.is_empty() {
        part.same = format!("{} the same in both.", words_both(&same));
    }
    Ok(part)
}

/// The scripts of two versions, `a` the older and `b` the newer, by
/// name in the order found: each that changed as a diff, and the names
/// of those the same in both. Lane r (P12b): compared whole, by the
/// sha256 of each whole text: two alike as far as they are read but not
/// after it are said to differ past the cap, never the same.
fn compared<'a>(a: &'a [Read], b: &'a [Read]) -> (Vec<ScriptDiff>, Vec<&'a str>) {
    let mut names: Vec<&str> = a.iter().map(|s| s.0.as_str()).collect();
    for s in b {
        if !names.contains(&s.0.as_str()) {
            names.push(&s.0);
        }
    }
    let (mut diffs, mut same) = (Vec::new(), Vec::new());
    for n in names {
        let of = |l: &'a [Read]| l.iter().find(|s| s.0 == n);
        let (sa, sb) = (of(a), of(b));
        if let (Some(x), Some(y)) = (sa, sb)
            && x.5 == y.5
        {
            same.push(n);
            continue;
        }
        let mut d = ScriptDiff {
            name: n.to_string(),
            added: 0,
            removed: 0,
            hunks: Vec::new(),
            none: String::new(),
        };
        let (ta, tb) = (
            sa.map_or("", |s| s.2.as_str()),
            sb.map_or("", |s| s.2.as_str()),
        );
        if sa.is_some() && sb.is_some() && ta == tb {
            d.none = format!(
                "The same in the first {} KiB, which is all that is read here; \
                 they differ after it.",
                SCRIPT_CAP >> 10
            );
        } else {
            match unified(ta, tb) {
                Some((hunks, added, removed)) => {
                    (d.hunks, d.added, d.removed) = (hunks, added, removed)
                }
                None => d.none = "Too large to compare here.".into(),
            }
        }
        diffs.push(d);
    }
    (diffs, same)
}

/// `preinst is`, `preinst and prerm are`.
fn words_both(xs: &[&str]) -> String {
    match xs {
        [one] => format!("{one} is"),
        [rest @ .., last] => format!("{} and {last} are", rest.join(", ")),
        [] => String::new(),
    }
}

/// GET `/r/{repo}/scripts?name=&v=`: the Scripts tab of a package page.
pub(crate) async fn scripts_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<ScriptsQ>,
) -> Response {
    let (app2, caller) = (app.clone(), v.caller.clone());
    let res = pkgpod_proto::client::spawn_blocking(move || scripts_of(&app2, &caller, &repo, &q))
        .await
        .map_err(|_| Error::Invalid(panicked()))
        .and_then(|x| x);
    match res {
        Ok(p) => render(&p),
        Err(e) => v.part_err(e),
    }
}

/// GET `/r/{repo}/compare?name=&v=&with=`: two versions of a package
/// compared, in its Compare tab.
pub(crate) async fn compare_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<ScriptsQ>,
) -> Response {
    let (app2, caller) = (app.clone(), v.caller.clone());
    let res = pkgpod_proto::client::spawn_blocking(move || compare_of(&app2, &caller, &repo, &q))
        .await
        .map_err(|_| Error::Invalid(panicked()))
        .and_then(|x| x);
    match res {
        Ok(p) => render(&p),
        Err(e) => v.part_err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(h: &[Hunk]) -> String {
        let mut out = String::new();
        for x in h {
            out.push_str(&x.head);
            out.push('\n');
            for (s, l) in &x.lines {
                out.push(*s);
                out.push_str(l);
                out.push('\n');
            }
        }
        out
    }

    /// A unified diff as diff -u writes it: three lines of context,
    /// removed before added, hunks apart where their context does not
    /// meet, an empty side counted from the line before.
    #[test]
    fn console_scripts_line_diff() {
        let a = "#!/bin/sh\nset -e\necho hello 1.0\nexit 0\n";
        let b = "#!/bin/sh\nset -e\necho hello 1.1\necho acme\nexit 0\n";
        let (h, added, removed) = unified(a, b).unwrap();
        assert_eq!((added, removed), (2, 1));
        assert_eq!(
            shown(&h),
            "@@ -1,4 +1,5 @@\n #!/bin/sh\n set -e\n-echo hello 1.0\n+echo hello 1.1\n+echo acme\n exit 0\n"
        );
        let long: String = (0..20).map(|i| format!("l{i}\n")).collect();
        let changed = long.replace("l2\n", "x2\n").replace("l17\n", "x17\n");
        let (h, ..) = unified(&long, &changed).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].head, "@@ -1,6 +1,6 @@");
        assert_eq!(h[1].head, "@@ -15,6 +15,6 @@");
        let (h, added, removed) = unified("", "echo hello\n").unwrap();
        assert_eq!(
            (added, removed, h[0].head.as_str()),
            (1, 0, "@@ -0,0 +1,1 @@")
        );
        let (h, ..) = unified("a\nb\n", "a\nb\n").unwrap();
        assert!(h.is_empty());
        // Past the cap: no diff made.
        let big_a: String = (0..2000).map(|i| format!("a{i}\n")).collect();
        let big_b: String = (0..2000).map(|i| format!("b{i}\n")).collect();
        assert!(unified(&big_a, &big_b).is_none());
        assert_eq!(size_change(1000, 1536).0, "1000 B → 1.5 KiB (+536 B)");
        assert_eq!(words_and(&["config", "triggers"]), "config or triggers");
        assert_eq!(words_both(&["preinst", "prerm"]), "preinst and prerm are");
    }

    /// Lane r (P12b): scripts are compared whole. Two alike in what is
    /// read of them but not after it differ past the cap, never "the
    /// same in both"; one whole alike in both is the same.
    #[test]
    fn console_compare_tells_scripts_apart_past_the_cap() {
        let read = |name: &str, shown: &str, whole: &str| -> Read {
            let cut = shown.len() < whole.len();
            let size = whole.len() as u64;
            let sha = pkgpod_base::Digest::of(whole.as_bytes());
            (name.into(), String::new(), shown.into(), size, cut, sha)
        };
        let a = [
            read("preinst", "exit 0\n", "exit 0\n"),
            read("postinst", "echo hello\n", "echo hello\necho 1.0\n"),
            read("prerm", "echo old\n", "echo old\n"),
        ];
        let b = [
            read("preinst", "exit 0\n", "exit 0\n"),
            read("postinst", "echo hello\n", "echo hello\necho 1.1\n"),
            read("prerm", "echo new\n", "echo new\n"),
            read("postrm", "", ""),
        ];
        let (diffs, same) = compared(&a, &b);
        assert_eq!(same, ["preinst"]);
        let names: Vec<&str> = diffs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["postinst", "prerm", "postrm"]);
        assert!(diffs[0].hunks.is_empty());
        assert_eq!(
            diffs[0].none,
            "The same in the first 64 KiB, which is all that is read here; \
             they differ after it."
        );
        assert_eq!((diffs[1].added, diffs[1].removed), (1, 1));
        assert!(diffs[1].none.is_empty() && diffs[2].none.is_empty());
    }
}
