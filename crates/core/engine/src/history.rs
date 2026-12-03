// SPDX-License-Identifier: AGPL-3.0-only

//! Per-file versions, as S3 keeps an object's (a files repository's
//! `file_history` setting): a path its rules match keeps each content
//! it has held, newest last, its current file too. An upload there
//! replaces the file without being told to, the file it replaces kept
//! as a version; a removed file keeps its versions. The rows are
//! written as versions are committed, from what the commit changes (an
//! upload, a removal, a rollback, a promotion alike) and what a change
//! names itself ([`crate::Edit::add_version`]); a path's oldest beyond
//! its rule's count go at each commit and in the daily run. They are
//! kept apart from the repository's versions, which retention takes
//! (so `keep_versions` may stay small), and they keep their blobs from
//! garbage collection.
//!
//! A version is a content and a download name: the same content put
//! there again under another name (a monthly file that did not change,
//! its new dated name) is a version of its own, which its name finds.
//! A version is found by its number (`seq`, from 1 for each path, never
//! given again), by a date (YYYYMMDD) in its download name or of when
//! it came in, and by its download name in its file's directory. One
//! that is not the path's file now may be deleted
//! ([`Engine::delete_file_version`], S3's DeleteObjectVersion).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use pkgpod_base::Digest;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::tree::{Change, Entry};
use crate::{Engine, Error, RepoInfo, Result};

/// The setting that holds a repository's rules.
pub const SETTING: &str = "file_history";

/// The largest count a rule keeps.
pub const MAX_KEEP: u64 = 1_000_000;

/// Which paths keep versions, and how many each: `<prefix>=<keep>`
/// rules (`monthly/=12`), the longest prefix that starts a path its
/// rule; `keep` counts the current file too, 0 keeps all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules(Vec<(String, u64)>);

impl Rules {
    /// The rules of a setting's list; one that does not read is
    /// refused, saying which.
    pub fn parse<S: AsRef<str>>(list: &[S]) -> Result<Rules> {
        let mut v: Vec<(String, u64)> = Vec::new();
        for item in list {
            let item = item.as_ref().trim();
            if item.is_empty() {
                continue;
            }
            let bad = |why: &str| {
                Err(Error::Invalid(format!(
                    "{SETTING} {item:?}: {why}; write <prefix>=<keep>, as monthly/=12"
                )))
            };
            let Some((prefix, keep)) = item.rsplit_once('=') else {
                return bad("no =");
            };
            let prefix = prefix.trim().trim_start_matches('/');
            let Ok(keep) = keep.trim().parse::<u64>() else {
                return bad("the count is not a whole number");
            };
            if keep > MAX_KEEP {
                return bad(&format!("keep at most {MAX_KEEP}"));
            }
            if prefix.chars().any(char::is_control) {
                return bad("control characters");
            }
            if v.iter().any(|(p, _)| p == prefix) {
                return bad("the prefix is there twice");
            }
            v.push((prefix.to_string(), keep));
        }
        Ok(Rules(v))
    }

    /// Repository `r`'s rules (its setting, checked as it was set).
    pub fn of(r: &RepoInfo) -> Rules {
        Rules::of_settings(&r.settings)
    }

    /// The rules of settings `s`; items that do not read are left out.
    pub fn of_settings(s: &Value) -> Rules {
        let list: Vec<&str> = s
            .get(SETTING)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        Rules(
            list.iter()
                .filter_map(|i| Rules::parse(&[i]).ok())
                .flat_map(|r| r.0)
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many versions `path` keeps (0: all), if a rule matches it.
    pub fn keep(&self, path: &str) -> Option<u64> {
        self.0
            .iter()
            .filter(|(p, _)| path.starts_with(p.as_str()))
            .max_by_key(|(p, _)| p.len())
            .map(|(_, k)| *k)
    }
}

/// Where the last date in `name` is: 8 digits (YYYYMMDD, a real day of
/// the years 1900 to 2999) standing alone between separators (anything
/// but an ASCII letter or digit) or the name's ends.
pub fn date_in(name: &str) -> Option<Range<usize>> {
    let b = name.as_bytes();
    let mut found = None;
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i - start == 8 && is_date(&name[start..i]) {
            found = Some(start..i);
        }
    }
    found
}

/// Whether `s` is a day, YYYYMMDD, of the years 1900 to 2999.
pub fn is_date(s: &str) -> bool {
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let n = |r: Range<usize>| s[r].parse::<u32>().unwrap_or(0);
    let (y, m, d) = (n(0..4), n(4..6), n(6..8));
    if !(1900..=2999).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    d <= days
}

/// `name` without its date ([`date_in`]) and the separator before it
/// (at the start, the one after it), and the date: the name the files
/// of one directory that differ only by their dates share. None
/// without a date, or where nothing (or only an extension) is left.
pub fn undated(name: &str) -> Option<(String, String)> {
    let r = date_in(name)?;
    let date = name[r.clone()].to_string();
    let out = match name[..r.start].chars().next_back() {
        Some(c) => format!("{}{}", &name[..r.start - c.len_utf8()], &name[r.end..]),
        None => {
            let after = name[r.end..].chars().next()?;
            if after == '.' {
                return None;
            }
            name[r.end + after.len_utf8()..].to_string()
        }
    };
    if out.is_empty() || out.starts_with('.') && !name.starts_with('.') {
        return None;
    }
    Some((out, date))
}

/// The day of unix time `t` (UTC), YYYYMMDD.
pub fn day_of(t: i64) -> String {
    // Howard Hinnant's days-to-civil.
    let z = t.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}")
}

/// The download name of the file at `path` that `meta` is the entry's
/// metadata of: the name it was given, else the path's own.
pub fn name_of(path: &str, meta: &Value) -> String {
    match meta.get("name").and_then(Value::as_str) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => path.rsplit('/').next().unwrap_or(path).to_string(),
    }
}

/// A version of a file.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileVersion {
    /// Its number among the path's versions (1, 2, ...).
    pub seq: i64,
    pub path: String,
    /// Its download name.
    pub name: String,
    /// The date that finds it: the one in its name, else that of when
    /// it came in (YYYYMMDD).
    pub date: String,
    pub sha256: Digest,
    pub size: u64,
    /// When it came in, unix seconds.
    pub added: i64,
    /// The entry's metadata (its mtime, its name).
    pub meta: Value,
    /// Whether it is the path's file now.
    pub current: bool,
}

impl FileVersion {
    /// Its modification time, if its entry had one.
    pub fn mtime(&self) -> Option<i64> {
        self.meta.get("mtime").and_then(Value::as_i64)
    }

    /// The tree entry it was.
    pub fn entry(&self) -> Entry {
        Entry::blob(self.sha256, self.size, self.meta.clone())
    }
}

type Row = (String, i64, Digest, i64, i64, String, String);

const COLS: &str = "path, seq, sha256, size, added, name, meta";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn version_of((path, seq, sha256, size, added, name, meta): Row) -> FileVersion {
    let date = match date_in(&name) {
        Some(r) => name[r].to_string(),
        None => day_of(added),
    };
    FileVersion {
        seq,
        path,
        date,
        name,
        sha256,
        size: size.max(0) as u64,
        added,
        meta: serde_json::from_str(&meta).unwrap_or(Value::Null),
        current: false,
    }
}

/// What a commit writes of the versions of repository `r`'s files, in
/// its transaction `tx`, before its catalog rows are written: for each
/// path its rules match, or that the change names versions of
/// (`explicit`, in order, by path), what the path held unless it is its
/// newest row already (a file put there before the rule was), those
/// named, then what the change puts there; then the oldest beyond the
/// rule's count go. A version is a content and a download name: the
/// same pair is not written twice in a row, the same content under
/// another name is (two dated files of one content, folded, are two
/// versions). A file the change removes whose content it names as a
/// version of another path (fold-dates' dated files) moved there: its
/// path keeps no row of it.
pub(crate) fn record(
    tx: &Transaction,
    r: &RepoInfo,
    changes: &[Change],
    explicit: &[(String, Entry)],
    created: i64,
) -> Result<()> {
    let rules = Rules::of(r);
    if rules.is_empty() && explicit.is_empty() {
        return Ok(());
    }
    let mut named: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for (p, e) in explicit {
        named.entry(p.as_str()).or_default().push(e);
    }
    let moved: HashSet<Digest> = explicit
        .iter()
        .filter_map(|(_, e)| match e {
            Entry::Blob { sha256, .. } => Some(*sha256),
            _ => None,
        })
        .collect();
    type Sides<'a> = (Option<&'a Entry>, Option<&'a Entry>);
    let mut paths: BTreeMap<&str, Sides> = BTreeMap::new();
    let mut gone = tx
        .prepare_cached("DELETE FROM file_history WHERE repo = ?1 AND path = ?2 AND sha256 = ?3")?;
    for c in changes {
        if let (Some(Entry::Blob { sha256, .. }), None) = (&c.old, &c.new)
            && moved.contains(sha256)
            && !named.contains_key(c.path.as_str())
        {
            gone.execute(params![r.id, c.path, sha256])?;
            continue;
        }
        if rules.keep(&c.path).is_some() || named.contains_key(c.path.as_str()) {
            let s = paths.entry(c.path.as_str()).or_default();
            s.0 = s.0.or(c.old.as_ref());
            s.1 = c.new.as_ref().or(s.1);
        }
    }
    for p in named.keys() {
        paths.entry(p).or_default();
    }
    let mut newest = tx.prepare_cached(
        "SELECT seq, sha256, name FROM file_history WHERE repo = ?1 AND path = ?2
         ORDER BY seq DESC LIMIT 1",
    )?;
    let mut top =
        tx.prepare_cached("SELECT seq FROM file_history_seq WHERE repo = ?1 AND path = ?2")?;
    let mut ins = tx.prepare_cached(
        "INSERT INTO file_history (repo, path, seq, sha256, size, added, name, meta)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    let mut came = tx.prepare_cached("SELECT added FROM catalog WHERE repo = ?1 AND path = ?2")?;
    for (path, (old, new)) in paths {
        let last: Option<(i64, Digest, String)> = newest
            .query_row(params![r.id, path], |x| {
                Ok((x.get(0)?, x.get(1)?, x.get(2)?))
            })
            .optional()?;
        // Numbers on from the highest it had, a deleted newest one's too.
        let gone: i64 = top
            .query_row(params![r.id, path], |x| x.get(0))
            .optional()?
            .unwrap_or(0);
        let (mut next, mut last) = match last {
            Some((seq, sha, name)) => (seq.max(gone) + 1, Some((sha, name))),
            None => (gone + 1, None),
        };
        let ex = named.get(path).map(Vec::as_slice).unwrap_or_default();
        let mut put = |e: &Entry, added: i64, last: &mut Option<Ident>| -> Result<()> {
            let Some(id) = ident(path, e) else {
                return Ok(());
            };
            if last.as_ref() == Some(&id) {
                return Ok(());
            }
            let Entry::Blob { sha256, size, meta } = e else {
                return Ok(());
            };
            let meta = if meta.is_null() {
                json!({})
            } else {
                meta.clone()
            };
            ins.execute(params![
                r.id,
                path,
                next,
                sha256,
                *size as i64,
                added,
                id.1,
                meta.to_string()
            ])?;
            next += 1;
            *last = Some(id);
            Ok(())
        };
        let mtime = |e: &Entry| match e {
            Entry::Blob { meta, .. } => meta.get("mtime").and_then(Value::as_i64),
            _ => None,
        };
        if let Some(e @ Entry::Blob { .. }) = old
            && !ex.iter().any(|x| ident(path, x) == ident(path, e))
        {
            let at: Option<i64> = came
                .query_row(params![r.id, path], |x| x.get(0))
                .optional()?
                .filter(|a: &i64| *a > 0);
            put(e, at.or(mtime(e)).unwrap_or(created), &mut last)?;
        }
        for e in ex {
            put(e, mtime(e).unwrap_or(created), &mut last)?;
        }
        if let Some(e) = new {
            put(e, created, &mut last)?;
        }
        if let Some(keep) = rules.keep(path).filter(|k| *k > 0) {
            trim(tx, r.id, path, keep)?;
        }
    }
    Ok(())
}

/// What tells two versions of a file apart: its content and its
/// download name.
type Ident = (Digest, String);

/// The [`Ident`] of entry `e` at `path`, if it is a file.
fn ident(path: &str, e: &Entry) -> Option<Ident> {
    match e {
        Entry::Blob { sha256, meta, .. } => Some((*sha256, name_of(path, meta))),
        _ => None,
    }
}

/// Deletes the versions of `path` in repository `repo` beyond its
/// newest `keep`.
fn trim(tx: &Transaction, repo: i64, path: &str, keep: u64) -> rusqlite::Result<usize> {
    tx.prepare_cached(
        "DELETE FROM file_history WHERE repo = ?1 AND path = ?2 AND seq NOT IN
           (SELECT seq FROM file_history WHERE repo = ?1 AND path = ?2
            ORDER BY seq DESC LIMIT ?3)",
    )?
    .execute(params![repo, path, keep as i64])
}

impl Engine {
    /// The content and download name of the file at `path` in
    /// repository `r`'s current version, as it is now (none: not a file
    /// there).
    fn current_file(&self, r: &RepoInfo, path: &str) -> Result<Option<Ident>> {
        let root: Option<Digest> = self.db().read(|c| {
            c.query_row(
                "SELECT v.root FROM repos r JOIN versions v ON v.id = r.current
                 WHERE r.id = ?1",
                [r.id],
                |x| x.get(0),
            )
            .optional()
        })?;
        let Some(root) = root else {
            return Ok(None);
        };
        Ok(self
            .objects()
            .resolve(&root, path)?
            .and_then(|e| ident(path, &e)))
    }

    /// Rows of repository `r` matching `cond` (on `h`, with ?1 the
    /// repository and ?2 `arg`), newest first, each marked current
    /// where it is its path's.
    fn history_where(&self, r: &RepoInfo, cond: &str, arg: &str) -> Result<Vec<FileVersion>> {
        let rows: Vec<(Row, bool)> = self.db().read(|c| {
            let mut st = c.prepare_cached(&format!(
                "SELECT {COLS},
                        h.seq = (SELECT max(seq) FROM file_history m
                                 WHERE m.repo = h.repo AND m.path = h.path)
                 FROM file_history h WHERE h.repo = ?1 AND {cond}
                 ORDER BY h.path, h.seq DESC"
            ))?;
            let v = st
                .query_map(params![r.id, arg], |x| Ok((row(x)?, x.get(7)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        let mut now: HashMap<String, Option<Ident>> = HashMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for (row, newest) in rows {
            let mut v = version_of(row);
            // Only a path's newest may be its file now.
            if newest {
                let file = match now.get(&v.path) {
                    Some(s) => s.clone(),
                    None => {
                        let s = self.current_file(r, &v.path)?;
                        now.insert(v.path.clone(), s.clone());
                        s
                    }
                };
                v.current = file.is_some_and(|(sha, name)| sha == v.sha256 && name == v.name);
            }
            out.push(v);
        }
        Ok(out)
    }

    /// The versions of the file at `path` in repository `r`, newest
    /// first; none where it keeps none.
    pub fn file_history(&self, r: &RepoInfo, path: &str) -> Result<Vec<FileVersion>> {
        self.history_where(r, "h.path = ?2", path.trim_matches('/'))
    }

    /// The version of the file at `path` that `v` names: its number, or
    /// a date (YYYYMMDD) in its download name, else of when it came in
    /// (the newest of that day).
    pub fn file_version(&self, r: &RepoInfo, path: &str, v: &str) -> Result<Option<FileVersion>> {
        let v = v.trim();
        let all = self.file_history(r, path)?;
        if is_date(v) {
            let by_name = all
                .iter()
                .find(|x| date_in(&x.name).is_some_and(|d| &x.name[d] == v));
            let by_day = || all.iter().find(|x| day_of(x.added) == v);
            return Ok(by_name.or_else(by_day).cloned());
        }
        let seq: i64 = v.parse().map_err(|_| {
            Error::Invalid(format!(
                "version {v:?}: a version's number, or a date (YYYYMMDD)"
            ))
        })?;
        Ok(all.into_iter().find(|x| x.seq == seq))
    }

    /// Deletes version `seq` of the file at `path` in repository `r`, as
    /// S3 deletes an object's version: not the path's file now, which is
    /// removed or replaced first ([`Error::Conflict`]). Its number is not
    /// given again; its blob is left to garbage collection. Under the
    /// repository's lock, so no commit comes between the check and the
    /// delete. The version it deleted.
    pub fn delete_file_version(&self, r: &RepoInfo, path: &str, seq: i64) -> Result<FileVersion> {
        let path = path.trim_matches('/');
        self.while_there(r, || {
            let all = self.file_history(r, path)?;
            let Some(v) = all.iter().find(|v| v.seq == seq).cloned() else {
                return Err(Error::NotFound(format!(
                    "{} keeps no version {seq} of {path}",
                    r.name
                )));
            };
            if v.current {
                return Err(Error::Conflict(format!(
                    "version {seq} is the file at {path} now: remove or replace the file first"
                )));
            }
            let newest = all.first().is_some_and(|x| x.seq == seq);
            self.db().write(|tx| {
                tx.execute(
                    "DELETE FROM file_history WHERE repo = ?1 AND path = ?2 AND seq = ?3",
                    params![r.id, path, seq],
                )?;
                if newest {
                    tx.execute(
                        "INSERT INTO file_history_seq (repo, path, seq) VALUES (?1, ?2, ?3)
                         ON CONFLICT (repo, path) DO UPDATE SET seq = max(seq, excluded.seq)",
                        params![r.id, path, seq],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })?;
            Ok(v)
        })?
    }

    /// The newest version of a file of directory `dir` (of repository
    /// `r`) whose download name is `name`: an address of it beside its
    /// file (an old dated name).
    pub fn file_alias(&self, r: &RepoInfo, dir: &str, name: &str) -> Result<Option<FileVersion>> {
        let dir = dir.trim_matches('/');
        let mut found: Vec<FileVersion> = self
            .history_where(r, "h.name = ?2", name)?
            .into_iter()
            .filter(|v| v.path.rsplit_once('/').map(|x| x.0).unwrap_or("") == dir)
            .collect();
        // The newest in, of the files with one.
        found.sort_by_key(|v| (v.added, v.seq));
        Ok(found.pop())
    }

    /// How many versions each file of directory `dir` of repository `r`
    /// has, by its name there: those with more than one.
    pub fn history_counts(&self, r: &RepoInfo, dir: &str) -> Result<BTreeMap<String, i64>> {
        let dir = dir.trim_matches('/');
        let (lo, hi) = if dir.is_empty() {
            (String::new(), "\u{10ffff}".to_string())
        } else {
            (format!("{dir}/"), format!("{dir}0"))
        };
        let rows: Vec<(String, i64)> = self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT path, count(*) FROM file_history
                 WHERE repo = ?1 AND path >= ?2 AND path < ?3 GROUP BY path",
            )?;
            let v = st
                .query_map(params![r.id, lo, hi], |x| Ok((x.get(0)?, x.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        Ok(rows
            .into_iter()
            .filter_map(|(p, n)| {
                let rest = p.get(lo.len()..)?;
                (n > 1 && !rest.contains('/')).then(|| (rest.to_string(), n))
            })
            .collect())
    }

    /// Every version of repository `repo`'s files, by path and number
    /// (a dump's).
    pub fn history_rows(&self, repo: &str) -> Result<Vec<FileVersion>> {
        let r = self.repo(repo)?;
        let mut v = self.history_where(&r, "h.path >= ?2", "")?;
        v.sort_by(|a, b| (&a.path, a.seq).cmp(&(&b.path, b.seq)));
        Ok(v)
    }

    /// Puts `rows` in place of the versions repository `repo` keeps of
    /// its files (an import's): its rows from before (those its import's
    /// commit wrote) go.
    pub fn restore_history(&self, repo: &str, rows: &[FileVersion]) -> Result<usize> {
        let r = self.repo(repo)?;
        self.db().write(|tx| {
            tx.execute("DELETE FROM file_history WHERE repo = ?1", [r.id])?;
            tx.execute("DELETE FROM file_history_seq WHERE repo = ?1", [r.id])?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO file_history (repo, path, seq, sha256, size, added, name, meta)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for v in rows {
                let meta = if v.meta.is_null() {
                    json!({})
                } else {
                    v.meta.clone()
                };
                ins.execute(params![
                    r.id,
                    v.path,
                    v.seq,
                    v.sha256,
                    v.size as i64,
                    v.added,
                    v.name,
                    meta.to_string()
                ])?;
            }
            Ok::<_, Error>(rows.len())
        })
    }

    /// Deletes the versions of repository `r`'s files beyond what its
    /// rules keep now; a path no rule matches keeps those it has.
    pub(crate) fn prune_history(&self, r: &RepoInfo) -> Result<usize> {
        let rules = Rules::of(r);
        if rules.is_empty() {
            return Ok(0);
        }
        let counts: Vec<(String, i64)> = self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT path, count(*) FROM file_history WHERE repo = ?1 GROUP BY path",
            )?;
            let v = st
                .query_map([r.id], |x| Ok((x.get(0)?, x.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        let over: Vec<(String, u64)> = counts
            .into_iter()
            .filter_map(|(p, n)| {
                let keep = rules.keep(&p).filter(|k| *k > 0)?;
                (n as u64 > keep).then_some((p, keep))
            })
            .collect();
        if over.is_empty() {
            return Ok(0);
        }
        Ok(self.db().write(|tx| {
            let mut n = 0;
            for (p, keep) in &over {
                n += trim(tx, r.id, p, *keep)?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }

    /// The blobs the versions of files name, with their sizes, by the
    /// storage of their repository.
    pub(crate) fn history_blobs(&self) -> Result<Vec<(String, Digest, u64)>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT DISTINCT r.storage, h.sha256, h.size
                 FROM file_history h JOIN repos r ON r.id = h.repo",
            )?;
            st.query_map([], |x| {
                Ok((x.get(0)?, x.get(1)?, x.get::<_, i64>(2)?.max(0) as u64))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// The versions of repository `repo`'s files (by id) and their
    /// blobs: what a check reads.
    pub(crate) fn history_of(&self, repo: i64) -> Result<Vec<(String, i64, Digest, u64)>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT path, seq, sha256, size FROM file_history WHERE repo = ?1
                 ORDER BY path, seq",
            )?;
            st.query_map([repo], |x| {
                Ok((
                    x.get(0)?,
                    x.get(1)?,
                    x.get(2)?,
                    x.get::<_, i64>(3)?.max(0) as u64,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_rules_take_the_longest_prefix() {
        let r = Rules::parse(&["monthly/=12", " status/ = 1", "=3", "monthly/m1/=0", ""]).unwrap();
        assert_eq!(r.keep("monthly/a/b.img"), Some(12));
        assert_eq!(r.keep("monthly/m1/b.img"), Some(0));
        assert_eq!(r.keep("status/now.json"), Some(1));
        assert_eq!(r.keep("other.txt"), Some(3));
        let r = Rules::parse(&["/monthly/=2"]).unwrap();
        assert_eq!(r.keep("monthly/x"), Some(2));
        assert_eq!(r.keep("status/x"), None);
        for bad in ["monthly/", "monthly/=x", "a/=-1", "a/=2000000", "a/=1,a/=2"] {
            let list: Vec<&str> = bad.split(',').collect();
            let e = Rules::parse(&list).unwrap_err().to_string();
            assert!(e.contains("file_history"), "{bad}: {e}");
        }
        // As a setting: what does not read is left out.
        let s = json!({"file_history": ["a/=1", "nonsense", "b/=0"]});
        assert_eq!(Rules::of_settings(&s).keep("a/x"), Some(1));
        assert_eq!(Rules::of_settings(&s).keep("b/x"), Some(0));
        assert!(Rules::of_settings(&json!({})).is_empty());
    }

    #[test]
    fn history_dates_stand_alone_and_are_days() {
        let d = |n: &str| date_in(n).map(|r| n[r].to_string());
        assert_eq!(
            d("ubuntu-22.04-server-acme-20261201.img.xz").as_deref(),
            Some("20261201")
        );
        assert_eq!(d("20261201_hello.tar").as_deref(), Some("20261201"));
        assert_eq!(
            d("hello-20260101-20261231.tar").as_deref(),
            Some("20261231")
        );
        for none in [
            "hello-202612011.img",
            "hello20261201.img",
            "hello-20261301.img",
            "hello-20260230.img",
            "hello-18991231.img",
            "hello-1.0.0.tar",
        ] {
            assert_eq!(d(none), None, "{none}");
        }
        assert!(is_date("20240229") && !is_date("20230229") && !is_date("21000229"));
        let u = |n: &str| undated(n);
        assert_eq!(
            u("ubuntu-22.04-server-acme-20261201.img.xz"),
            Some(("ubuntu-22.04-server-acme.img.xz".into(), "20261201".into()))
        );
        assert_eq!(
            u("hello-20261201.img.xz.sha256"),
            Some(("hello.img.xz.sha256".into(), "20261201".into()))
        );
        assert_eq!(
            u("20261201-hello.img"),
            Some(("hello.img".into(), "20261201".into()))
        );
        assert_eq!(u("a_20261201_b"), Some(("a_b".into(), "20261201".into())));
        for none in ["20261201", "20261201.img", "-20261201", "hello.img"] {
            assert_eq!(u(none), None, "{none}");
        }
        assert_eq!(day_of(0), "19700101");
        assert_eq!(day_of(1_764_547_200), "20251201");
        assert_eq!(day_of(951_782_400), "20000229");
        assert_eq!(day_of(-1), "19691231");
    }

    #[test]
    fn history_names_default_to_the_path_s() {
        assert_eq!(name_of("a/b/c.img", &json!({"mtime": 1})), "c.img");
        assert_eq!(name_of("c.img", &Value::Null), "c.img");
        assert_eq!(
            name_of("a/c.img", &json!({"name": "c-20261201.img"})),
            "c-20261201.img"
        );
    }
}
