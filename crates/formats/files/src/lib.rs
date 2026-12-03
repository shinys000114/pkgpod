// SPDX-License-Identifier: AGPL-3.0-only

//! The files format: a plain tree of files, served as it is, with
//! directory listings. Hosted repositories are filled by uploads to a
//! path (every change a version); mirrors follow a file server over
//! rsync or HTTP listings and are served where they are received.
//!
//! The state tree is the file tree: `<path>` -> blob, with the file's
//! modification time (`mtime`, unix seconds) and its download name
//! (`name`, where it was given one) as metadata. There is no separate
//! served tree. Paths the `file_history` rules match keep their files'
//! versions ([`pkgpod_engine::history`]).

use std::collections::BTreeMap;

use pkgpod_base::Digest;
use pkgpod_base::addr::Use;
use pkgpod_engine::format::OpSpec;
use pkgpod_engine::history::{self, Rules};
use pkgpod_engine::settings::{Addresses, Field};
use pkgpod_engine::tree::{Edit, Entry};
use pkgpod_engine::{Cx, Error, FormHints, Format, Item, Kind, Result, Upload};
use pkgpod_proto::tree::TreeRules;
use serde_json::{Value, json};

pub mod rules;

pub struct Files;

/// What the server serves of a files tree beside its files: an upload
/// by PUT goes where its URL says, and the tree is plain files.
pub const TREE: TreeRules = TreeRules {
    put_path: true,
    plain: true,
    ..TreeRules::DEFAULT
};

/// The latest modification time a file may have, unix seconds: the end
/// of the year 9999, the last an HTTP date (its Last-Modified) can say.
pub const MAX_MTIME: i64 = 253_402_300_799;

/// Is `p` a path a file may have: segments that are not empty, `.` or
/// `..`, no control characters or backslashes (no URL can fetch them),
/// a first segment not starting with `@` (`@label` addresses a
/// version), nothing the mirror engines use for themselves.
pub fn check_path(p: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::Invalid(format!("{p:?}: {why}")));
    if p.is_empty() {
        return bad("no path");
    }
    if p.len() > 4096 {
        return bad("too long");
    }
    for (i, seg) in p.split('/').enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." {
            return bad("empty, . or .. segment");
        }
        if seg.len() > 255 {
            return bad("a name is longer than 255 bytes");
        }
        if seg.chars().any(|c| c.is_control()) {
            return bad("control characters");
        }
        if seg.contains('\\') {
            return bad("a backslash (a URL cannot name it)");
        }
        if i == 0 && seg.starts_with('@') {
            return bad("a top-level name starting with @ (that addresses a label)");
        }
        if seg.contains(".pkgpod-") || seg == ".rsync-partial" {
            return bad("a name the mirror engines keep for themselves");
        }
    }
    Ok(())
}

/// Does a mirror engine write `name` into a tree for itself (partial
/// downloads, a pool file's replacement waiting for its dist to switch,
/// rsync's temporary files)? Those are not served.
pub fn engine_name(name: &str) -> bool {
    name.contains(".pkgpod-part")
        || name.contains(".pkgpod-tmp")
        || name.ends_with(".pkgpod-next")
        || name == ".rsync-partial"
        || name == ".~tmp~"
        // rsync's temporary files: .<name>.XXXXXX
        || (name.starts_with('.')
            && name.len() > 8
            && name.as_bytes()[name.len() - 7] == b'.'
            && name[name.len() - 6..].bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bool_of(v: &Value, k: &str) -> bool {
    match v.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.as_str(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

/// Settings of a files mirror.
pub fn mirror_settings() -> Vec<Field> {
    vec![
        Field::address(
            "source",
            Use::MirrorSource { format: "files" },
            "The upstream directory: rsync://host/module/path/, http(s)://host/path/ (its directory listings).",
        ),
        Field::list(
            "excludes",
            "Paths left out, rsync-like: a name at any depth, or /a/path from the top; a trailing / for directories; * within a name, ** across.",
        ),
        Field::text(
            "schedule",
            "",
            "When to sync, as cron (0 */6 * * *); empty: only when asked.",
        ),
        Field::bool(
            "prune",
            true,
            "Delete files upstream no longer has (within max_delete).",
        ),
        Field::int(
            "max_delete",
            10000,
            "Delete nothing when more files than this would go.",
        ),
        Field::int("bwlimit", 0, "Bandwidth limit in KiB/s; 0: none.").at_most(u32::MAX as i64),
        Field::int("parallel", 4, "Listings and downloads at once (http).").at_most(1000),
    ]
}

impl Files {
    /// Where an upload goes: `path` as given, a directory (ending in
    /// `/`) with the file's name, or the file's name at the top.
    fn target(up: &Upload, p: &Value) -> Result<String> {
        let path = str_of(p, "path").trim_start_matches('/');
        let name = up.filename.as_deref().unwrap_or("");
        let name = name.rsplit('/').next().unwrap_or(name);
        let t = if path.is_empty() || path.ends_with('/') {
            if name.is_empty() {
                return Err(Error::Invalid(
                    "say where the file goes: a path, or a file name".into(),
                ));
            }
            format!("{path}{name}")
        } else {
            path.to_string()
        };
        check_path(&t)?;
        Ok(t)
    }

    fn move_op(&self, p: &Value, e: &mut Edit) -> Result<String> {
        let from = str_of(p, "from").trim_matches('/');
        let to = str_of(p, "to").trim_matches('/');
        check_path(from)?;
        check_path(to)?;
        if to == from || to.starts_with(&format!("{from}/")) {
            return Err(Error::Invalid(format!("{to} is inside {from}")));
        }
        if e.get(to)?.is_some() {
            return Err(Error::Conflict(format!("{to} is already there")));
        }
        let leaves = e.walk(from)?;
        if leaves.is_empty() {
            return Err(Error::NotFound(format!("no {from}")));
        }
        for (path, entry) in &leaves {
            let rest = &path[from.len()..];
            e.put(&format!("{to}{rest}"), entry.clone())?;
        }
        e.remove(from)?;
        Ok(format!("moved {from} to {to} ({} file(s))", leaves.len()))
    }
}

/// A file's package name and version: its name, and the nearest
/// directory that looks like a version (tool/1.2/tool.tar.gz,
/// images/2026-11/board.img).
pub fn name_version(path: &str) -> (String, String) {
    let segs: Vec<&str> = path.split('/').collect();
    let Some((name, dirs)) = segs.split_last() else {
        return (String::new(), String::new());
    };
    let looks = |s: &&&str| {
        let s: &str = s;
        let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
        s.as_bytes().first().is_some_and(u8::is_ascii_digit)
    };
    let version = dirs.iter().rev().find(looks).copied().unwrap_or("");
    (name.to_string(), version.to_string())
}

impl Format for Files {
    fn groups(&self) -> bool {
        true
    }

    /// Its every write of a request passes the request's writer.
    fn deploys(&self) -> bool {
        true
    }

    fn proxy(&self) -> bool {
        true
    }

    fn id(&self) -> &'static str {
        "files"
    }

    fn title(&self) -> &'static str {
        "Files"
    }

    fn kinds(&self) -> &'static [Kind] {
        &[Kind::Hosted, Kind::Mirror]
    }

    fn settings(&self, kind: Kind) -> Vec<Field> {
        if kind == Kind::Mirror {
            return mirror_settings();
        }
        vec![
            Field::bool(
                "overwrite",
                false,
                "An upload may replace a file at the same path with other content (otherwise only with replace).",
            ),
            Field::list(
                history::SETTING,
                "Paths that keep their files' versions: <prefix>=<keep> (monthly/=12, status/=1; the longest prefix matching a path wins; keep counts the current file, 0: all). An upload there replaces the file without replace, the one it replaces kept as a version.",
            ),
            Field::list(
                "cleanup_dirs",
                "Cleanup: directories whose subdirectories are builds (master, nightly): the rules below remove old ones, a whole subdirectory at a time.",
            ),
            Field::int(
                "cleanup_keep_last",
                0,
                "Cleanup: keep this many newest subdirectories of each (0: all).",
            ),
            Field::int(
                "cleanup_older_days",
                0,
                "Cleanup: remove subdirectories whose newest file was added more than this many days ago (0: never); the newest subdirectory is always kept, and one a link points at.",
            )
            .at_most(pkgpod_engine::settings::DAYS),
            Field::int(
                "cleanup_max",
                50,
                "Cleanup: when the daily run would remove more subdirectories than this, it removes none; preview and apply such a cleanup by hand.",
            ),
        ]
    }

    fn check_settings(&self, kind: Kind, settings: &Value, _: &Addresses) -> Result<()> {
        if kind == Kind::Hosted {
            let list: Vec<&str> = settings[history::SETTING]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            Rules::parse(&list)?;
        }
        Ok(())
    }

    fn ops(&self) -> Vec<OpSpec> {
        vec![
            OpSpec {
                name: "move",
                help: "Move or rename a file or a directory.",
                params: vec![
                    Field::text("from", "", "The path now."),
                    Field::text("to", "", "The new path (must not exist)."),
                ],
            },
            OpSpec {
                name: "link",
                help: "A link: a path that serves another of this repository (master/latest for the newest build); an empty to removes it.",
                params: vec![
                    Field::text("path", "", "The link's path."),
                    Field::text(
                        "to",
                        "",
                        "The file or directory it serves; empty: remove the link.",
                    ),
                ],
            },
            OpSpec {
                name: "fold-dates",
                help: "Make dated files (hello-20261201.img) versions of one file each: in each directory, files whose names differ only by an 8-digit date (YYYYMMDD) become the file named without it, the newest its current one, the others its versions; their dated names stay their download names and addresses.",
                params: vec![Field::text(
                    "path",
                    "",
                    "The directory whose files (and those under it) are folded; empty: the whole repository.",
                )],
            },
        ]
    }

    fn op(&self, _cx: &Cx, op: &str, p: &Value, e: &mut Edit) -> Result<String> {
        match op {
            "move" => self.move_op(p, e),
            "link" => link(e, str_of(p, "path"), str_of(p, "to")),
            "fold-dates" => fold_dates(e, str_of(p, "path")),
            _ => Err(Error::Invalid(format!(
                "files repositories have no operation {op}"
            ))),
        }
    }

    fn upload_fields(&self, _objects: &pkgpod_engine::Objects, _root: &Digest) -> Vec<Field> {
        vec![
            Field::text(
                "path",
                "",
                "Where: a directory ending in / (the file keeps its name) or the file's whole path; empty: the top.",
            ),
            Field::bool(
                "replace",
                false,
                "Replace a file at the same path with other content.",
            ),
            Field::text(
                "link",
                "",
                "Also point this link at what is uploaded (its directory, for a path ending in /): master/latest.",
            ),
            // Text, not an integer field: that would refuse times before
            // 1970 and give the console's form a 0 to send.
            Field::text(
                "mtime",
                "",
                "The file's modification time, unix seconds; empty: now.",
            ),
            Field::text(
                "name",
                "",
                "Its download name, when not its path's (hello-20261201.img for hello.img): what a browser saves it as, and an address of it in its directory.",
            ),
        ]
    }

    fn form_hints(&self, objects: &pkgpod_engine::Objects, root: &Digest) -> FormHints {
        let mut dirs = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        for (path, _) in objects.walk(root, "").unwrap_or_default() {
            if paths.len() >= 2000 {
                break;
            }
            let mut at = 0;
            while let Some(i) = path[at..].find('/') {
                at += i + 1;
                dirs.insert(path[..at].to_string());
            }
            paths.insert(path);
        }
        let mut h = FormHints::default();
        h.suggest
            .insert("upload.path".into(), dirs.iter().cloned().collect());
        h.suggest.insert(
            "move.from".into(),
            dirs.iter()
                .map(|d| d.trim_end_matches('/').to_string())
                .chain(paths)
                .collect(),
        );
        h.suggest
            .insert("move.to".into(), dirs.into_iter().collect());
        h
    }

    fn ingest(&self, cx: &Cx, up: &Upload, p: &Value, e: &mut Edit) -> Result<String> {
        let t = Self::target(up, p)?;
        let mtime = mtime_of(&t, p)?;
        let name = download_name(&t, p)?;
        // Where its versions are kept, the file it replaces is one.
        let kept = Rules::of(cx.repo).keep(&t).is_some();
        match e.get(&t)? {
            Some(Entry::Blob { sha256, .. }) if sha256 == up.sha256 => {
                return Ok(format!("{t} unchanged"));
            }
            Some(Entry::Blob { .. }) => {
                if !(kept || cx.repo.setting_bool("overwrite") || bool_of(p, "replace")) {
                    return Err(Error::Conflict(format!(
                        "{t} is already there with other content; upload with replace, or allow overwrite"
                    )));
                }
            }
            Some(Entry::Dir { .. }) => {
                return Err(Error::Conflict(format!(
                    "{t} is a directory; name the file's path in it"
                )));
            }
            Some(_) => return Err(Error::Conflict(format!("{t} is already there"))),
            None => {}
        }
        // A file on the way is not a directory to put this in.
        let mut prefix = String::new();
        for seg in t
            .split('/')
            .collect::<Vec<_>>()
            .split_last()
            .map(|x| x.1)
            .unwrap_or(&[])
        {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            match e.get(&prefix)? {
                Some(Entry::Blob { .. }) => {
                    return Err(Error::Conflict(format!(
                        "{prefix} is a file, not a directory"
                    )));
                }
                Some(Entry::Ref { target }) => {
                    return Err(Error::Conflict(format!(
                        "{prefix} is a link (to {target}): upload to where it points"
                    )));
                }
                _ => {}
            }
        }
        let mut meta = json!({"mtime": mtime});
        if let Some(n) = name {
            meta["name"] = json!(n);
        }
        e.put(&t, Entry::blob(up.sha256, up.size, meta))?;
        let to_link = str_of(p, "link");
        if to_link.trim().is_empty() {
            return Ok(format!("added {t}"));
        }
        // The upload's directory when it named one, else the file.
        let path = str_of(p, "path").trim_start_matches('/');
        let target = if path.ends_with('/') {
            path.trim_end_matches('/')
        } else {
            t.as_str()
        };
        if target.is_empty() {
            return Err(Error::Invalid(
                "a link points at a directory or a file, not the top".into(),
            ));
        }
        Ok(format!("added {t}; {}", link(e, to_link, target)?))
    }

    fn check_copy(&self, e: &mut Edit, paths: &[(String, Entry)]) -> Result<()> {
        for (p, _) in paths {
            check_path(p)?;
            if let Some(Entry::Dir { .. }) = e.get(p)? {
                return Err(Error::Conflict(format!("{p} is a directory in the target")));
            }
        }
        Ok(())
    }

    /// Generic packages (`<name>/<version>/<file>`, as Gitea lays them
    /// out) by name and version; other files by name.
    fn catalog(&self, path: &str, entry: &Entry) -> Option<Item> {
        if !matches!(entry, Entry::Blob { .. }) {
            return None;
        }
        let (name, version) = name_version(path);
        Some(Item {
            name,
            version,
            extra: path.to_string(),
        })
    }
}

/// The modification time an upload of `t` gives, unix seconds as a
/// number or as text; none or empty: now. One that is there but does
/// not read as whole seconds (1.5, 1e3, a typo, past i64) is refused:
/// taken as now, the file's own time would be lost without a word.
fn mtime_of(t: &str, p: &Value) -> Result<i64> {
    let mtime = match p.get("mtime") {
        None | Some(Value::Null) => pkgpod_base::now(),
        Some(Value::String(s)) if s.trim().is_empty() => pkgpod_base::now(),
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_str()?.trim().parse().ok())
            .ok_or_else(|| {
                Error::Invalid(format!("{t}: mtime {v}: whole unix seconds, or empty"))
            })?,
    };
    // A later one could not be served (see MAX_MTIME).
    if mtime > MAX_MTIME {
        return Err(Error::Invalid(format!(
            "{t}: mtime {mtime}, at most {MAX_MTIME} (the end of the year 9999)"
        )));
    }
    Ok(mtime)
}

/// The download name an upload of `t` gives (`name`), where it is not
/// the path's own: one file name.
fn download_name(t: &str, p: &Value) -> Result<Option<String>> {
    let n = str_of(p, "name").trim();
    if n.is_empty() || Some(n) == t.rsplit('/').next() {
        return Ok(None);
    }
    if n.contains('/') {
        return Err(Error::Invalid(format!(
            "{t}: name {n:?}: a file's name, without /"
        )));
    }
    check_path(n).map_err(|e| Error::Invalid(format!("{t}: name: {e}")))?;
    Ok(Some(n.to_string()))
}

/// How many skipped groups a fold's summary names at most.
const NAMED: usize = 10;

/// Folds the dated files under directory `dir` (the whole tree when
/// empty): in each directory, the files whose names differ only by
/// their dates ([`history::undated`]) become the file named without
/// it, each a version of it, oldest first (by date, then name), the
/// newest its current file; each keeps its dated name as its download
/// name. A group whose undated name is taken (a file, a link, a
/// directory) is left as it is, and the summary says so.
fn fold_dates(e: &mut Edit, dir: &str) -> Result<String> {
    let dir = dir.trim().trim_matches('/');
    if !dir.is_empty() {
        check_path(dir)?;
    }
    type Dated = (String, String, String, Entry);
    let mut groups: BTreeMap<String, Vec<Dated>> = BTreeMap::new();
    for (path, entry) in e.walk(dir)? {
        if !matches!(entry, Entry::Blob { .. }) {
            continue;
        }
        let (parent, name) = match path.rsplit_once('/') {
            Some((a, b)) => (a, b),
            None => ("", path.as_str()),
        };
        let Some((undated, date)) = history::undated(name) else {
            continue;
        };
        let target = if parent.is_empty() {
            undated
        } else {
            format!("{parent}/{undated}")
        };
        if check_path(&target).is_err() {
            continue;
        }
        let name = name.to_string();
        groups
            .entry(target)
            .or_default()
            .push((date, name, path, entry));
    }
    if groups.is_empty() {
        return Err(Error::NotFound(format!(
            "no file named with a date (YYYYMMDD) under {}",
            if dir.is_empty() { "the top" } else { dir }
        )));
    }
    let (mut files, mut folded, mut left) = (0, 0, Vec::new());
    for (target, mut group) in groups {
        if e.get(&target)?.is_some() {
            left.push(target);
            continue;
        }
        group.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        let mut newest = None;
        for (_, name, path, entry) in group {
            let Entry::Blob { sha256, size, meta } = entry else {
                continue;
            };
            let mut meta = if meta.is_object() { meta } else { json!({}) };
            meta["name"] = json!(name);
            let named = Entry::blob(sha256, size, meta);
            e.add_version(&target, named.clone());
            e.remove(&path)?;
            newest = Some(named);
            files += 1;
        }
        if let Some(n) = newest {
            e.put(&target, n)?;
            folded += 1;
        }
    }
    let mut out = format!("folded {files} dated file(s) into {folded} file(s) with versions");
    if !left.is_empty() {
        let more = left.len().saturating_sub(NAMED);
        left.truncate(NAMED);
        out.push_str(&format!(
            "; left as they were, their undated names taken: {}",
            left.join(", ")
        ));
        if more > 0 {
            out.push_str(&format!(" and {more} more"));
        }
    }
    Ok(out)
}

/// Points the link at `path` to `to` (a path of the same tree), or
/// removes it when `to` is empty. Only a link (or nothing) is at `path`.
fn link(e: &mut Edit, path: &str, to: &str) -> Result<String> {
    let path = path.trim().trim_matches('/');
    let to = to.trim().trim_matches('/');
    check_path(path)?;
    match e.get(path)? {
        Some(Entry::Ref { .. }) | None => {}
        Some(_) => {
            return Err(Error::Conflict(format!(
                "{path} is a file or a directory, not a link"
            )));
        }
    }
    if to.is_empty() {
        return if e.remove(path)? {
            Ok(format!("removed link {path}"))
        } else {
            Err(Error::NotFound(format!("no link {path}")))
        };
    }
    check_path(to)?;
    if to == path || to.starts_with(&format!("{path}/")) {
        return Err(Error::Invalid(format!("{path} cannot point into itself")));
    }
    match e.get(to)? {
        Some(Entry::Blob { .. } | Entry::Dir { .. }) => {}
        Some(Entry::Ref { .. }) => {
            return Err(Error::Invalid(format!(
                "{to} is a link itself: point at what it points at"
            )));
        }
        _ => return Err(Error::NotFound(format!("{to} is not there"))),
    }
    e.put(
        path,
        Entry::Ref {
            target: to.to_string(),
        },
    )?;
    Ok(format!("linked {path} to {to}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_out_of_range_are_refused() {
        // Too many days would overflow the cleanup's cutoff, and every
        // subdirectory would look old enough to go.
        use pkgpod_engine::settings::check;
        let hosted = Files.settings(Kind::Hosted);
        assert!(
            check(
                &hosted,
                &json!({"cleanup_older_days": 1_000_000_000_000_000i64})
            )
            .is_err()
        );
        assert!(check(&hosted, &json!({"cleanup_older_days": 36500})).is_ok());
        let mirror = Files.settings(Kind::Mirror);
        assert!(check(&mirror, &json!({"bwlimit": -1})).is_err());
        assert!(check(&mirror, &json!({"parallel": 1_000_000})).is_err());
    }

    #[test]
    fn mtimes_are_whole_seconds_or_empty() {
        // Empty is now; one that is there but not whole unix seconds is
        // refused, not taken as now (which would lose it without a word).
        let at = |v: Value| mtime_of("d/f.txt", &v);
        for v in [
            json!({}),
            json!({"mtime": null}),
            json!({"mtime": ""}),
            json!({"mtime": " "}),
        ] {
            assert!((at(v).unwrap() - pkgpod_base::now()).abs() < 60);
        }
        assert_eq!(at(json!({"mtime": 1700000000})).unwrap(), 1700000000);
        assert_eq!(at(json!({"mtime": "1700000000"})).unwrap(), 1700000000);
        assert_eq!(at(json!({"mtime": "-5"})).unwrap(), -5);
        for v in [
            json!("abc"),
            json!("1e3"),
            json!("1700000000.5"),
            json!(1.7e9),
            json!(1700000000.5),
            json!("99999999999999999999"),
            json!(u64::MAX),
            json!(true),
            json!(253402300800i64),
        ] {
            let e = at(json!({ "mtime": v })).unwrap_err().to_string();
            assert!(e.contains("d/f.txt: mtime"), "{e}");
        }
    }

    #[test]
    fn paths() {
        for ok in ["a", "a/b.txt", "x/.treeinfo", "dir/@ok", "ünï/çodé"] {
            check_path(ok).unwrap();
        }
        for bad in [
            "",
            "a//b",
            "a/../b",
            "./a",
            "@label/x",
            "a/b\nc",
            "a\\..\\b",
            "dir/a\\b",
            "a/x.pkgpod-part",
            ".rsync-partial/x",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn history_settings_and_download_names() {
        let hosted = Files.settings(Kind::Hosted);
        let ok = pkgpod_engine::settings::check(
            &hosted,
            &json!({"file_history": ["monthly/=12", "status/=1"]}),
        )
        .unwrap();
        Files
            .check_settings(Kind::Hosted, &ok, &Addresses::default())
            .unwrap();
        let bad = pkgpod_engine::settings::check(&hosted, &json!({"file_history": ["monthly/"]}))
            .unwrap();
        let e = Files
            .check_settings(Kind::Hosted, &bad, &Addresses::default())
            .unwrap_err()
            .to_string();
        assert!(e.contains("file_history"), "{e}");
        let n = |t: &str, name: &str| download_name(t, &json!({ "name": name }));
        assert_eq!(n("a/hello.img", "").unwrap(), None);
        assert_eq!(n("a/hello.img", "hello.img").unwrap(), None);
        assert_eq!(
            n("a/hello.img", " hello-20261201.img ").unwrap().as_deref(),
            Some("hello-20261201.img")
        );
        for bad in ["a/b.img", "..", "x\ny", "c\u{7}"] {
            assert!(n("a/hello.img", bad).is_err(), "{bad}");
        }
    }

    /// Dated files of a directory become one file's versions, oldest
    /// first, the newest current, each named as it was; a group whose
    /// undated name is taken is left; links and undated files too.
    #[test]
    fn history_fold_dates_groups_a_directory_s_dated_files() {
        let dir = std::env::temp_dir().join(format!("pkgpod-files-{}", pkgpod_base::random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let db = std::sync::Arc::new(pkgpod_base::db::Db::open(&dir.join("t.db")).unwrap());
        pkgpod_engine::schema::migrate(&db).unwrap();
        let objs = pkgpod_engine::Objects::new(db);
        let blob = |s: &str| {
            Entry::blob(
                Digest::of(s.as_bytes()),
                s.len() as u64,
                json!({"mtime": 1}),
            )
        };
        let mut e = Edit::new(&objs, pkgpod_engine::tree::empty());
        for (p, c) in [
            ("m/hello-20261101.img", "nov"),
            ("m/hello-20261201.img", "dec"),
            ("m/hello-20261001.img", "oct"),
            ("m/hello-20261201.img.sha256", "dec sum"),
            ("m/taken-20261201.img", "t"),
            ("m/taken.img", "there"),
            ("m/plain.img", "p"),
            ("other/x-20260101.txt", "x"),
        ] {
            e.put(p, blob(c)).unwrap();
        }
        e.put(
            "m/link-20261201.img",
            Entry::Ref {
                target: "m/plain.img".into(),
            },
        )
        .unwrap();
        let said = fold_dates(&mut e, "/m/").unwrap();
        assert_eq!(
            said,
            "folded 4 dated file(s) into 2 file(s) with versions; left as they were, their undated names taken: m/taken.img"
        );
        let versions: Vec<(String, String)> = e
            .versions()
            .to_vec()
            .into_iter()
            .map(|(p, en)| match en {
                Entry::Blob { meta, .. } => (p, meta["name"].as_str().unwrap().to_string()),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            versions,
            [
                ("m/hello.img".to_string(), "hello-20261001.img".to_string()),
                ("m/hello.img".into(), "hello-20261101.img".into()),
                ("m/hello.img".into(), "hello-20261201.img".into()),
                (
                    "m/hello.img.sha256".into(),
                    "hello-20261201.img.sha256".into()
                ),
            ]
        );
        match e.get("m/hello.img").unwrap() {
            Some(Entry::Blob { sha256, meta, .. }) => {
                assert_eq!(sha256, Digest::of(b"dec"));
                assert_eq!(meta, json!({"mtime": 1, "name": "hello-20261201.img"}));
            }
            x => panic!("{x:?}"),
        }
        for gone in [
            "m/hello-20261101.img",
            "m/hello-20261201.img",
            "m/hello-20261201.img.sha256",
        ] {
            assert_eq!(e.get(gone).unwrap(), None, "{gone}");
        }
        for kept in [
            "m/taken-20261201.img",
            "m/taken.img",
            "m/plain.img",
            "m/link-20261201.img",
            "other/x-20260101.txt",
        ] {
            assert!(e.get(kept).unwrap().is_some(), "{kept}");
        }
        assert!(fold_dates(&mut e, "m/none").is_err());
        drop(e);
        drop(objs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_names() {
        for n in [
            "x.iso.pkgpod-part",
            "f_1_amd64.deb.pkgpod-next",
            ".rsync-partial",
            ".~tmp~",
            ".big.iso.Ab12Cd",
        ] {
            assert!(engine_name(n), "{n}");
        }
        for n in [".treeinfo", ".htaccess", "a.tar.gz", ".config"] {
            assert!(!engine_name(n), "{n}");
        }
    }
}
