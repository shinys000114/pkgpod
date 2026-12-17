// SPDX-License-Identifier: AGPL-3.0-only
//! Fold dated names in deterministic order. Every source gets its own
//! repository version, preserving both its name and its bytes in history.
use crate::{Database, Head, access, plans, publish, query, standards, storage};
use pkgpod_model::{
    Actor, Entry, Error, FoldInput, FoldMove, FoldPreview, Folds, Result, Version, valid_path,
    valid_request_id,
};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;

const MAX_FILES: usize = 1_000;

fn day(digits: &[u8]) -> Option<u32> {
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let date = digits
        .iter()
        .fold(0u32, |n, b| n * 10 + u32::from(b - b'0'));
    let year = date / 10000;
    if !(1900..=2999).contains(&year) {
        return None;
    }
    let leap = year.is_multiple_of(400) || year.is_multiple_of(4) && !year.is_multiple_of(100);
    let last = match date / 100 % 100 {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    (1..=last).contains(&(date % 100)).then_some(date)
}

// Only consume known delimiters. Unicode letters, combining marks and
// symbols must not lose a code point merely because they are non-ASCII.
fn separator(c: char) -> bool {
    c.is_ascii_punctuation()
        || c.is_whitespace()
        || matches!(c, '‐'..='―' | '·' | '・' | '－' | '＿')
}

// The last standalone YYYYMMDD in the basename wins. Remove its preceding
// separator, or the following separator if the date is the first token.
fn destination(path: &str) -> Option<(String, u32)> {
    let offset = path.rfind('/').map_or(0, |i| i + 1);
    let (directory, name) = path.split_at(offset);
    let bytes = name.as_bytes();
    let (start, date) = bytes.windows(8).enumerate().rev().find_map(|(i, digits)| {
        let date = day(digits)?;
        let before = name[..i].chars().next_back();
        let after = name[i + 8..].chars().next();
        (before.is_none_or(separator) && after.is_none_or(separator)).then_some((i, date))
    })?;
    let suffix = &name[start + 8..];
    let stem = if let Some((separator, _)) = name[..start].char_indices().next_back() {
        format!("{}{suffix}", &name[..separator])
    } else {
        let mut rest = suffix.chars();
        if rest.next()? == '.' {
            return None;
        }
        rest.as_str().to_owned()
    };
    if stem.is_empty() || (stem.starts_with('.') && !name.starts_with('.')) {
        return None;
    }
    let target = format!("{directory}{stem}");
    valid_path(&target).then_some((target, date))
}

fn authorize(db: &Connection, actor: &Actor, repo: &str, input: &FoldInput) -> Result<Head> {
    let (head, rights) = Head::authorized(db, actor, repo)?;
    if !rights.maintain || rights.approval_required {
        return Err(Error::Forbidden);
    }
    if !valid_request_id(&input.request_id) {
        return Err(Error::Invalid("invalid request ID".into()));
    }
    Ok(head)
}

fn prepare(db: &Connection, head: &Head, input: &FoldInput) -> Result<FoldPreview> {
    standards::require_active(db, head.id)?;
    if plans::reserved(db, head.id, &input.request_id)?.is_some() {
        return Err(Error::Reused);
    }
    if input.base != head.number {
        return Err(Error::Conflict(head.number));
    }
    let directory = input.directory.trim_matches('/');
    let prefix = if directory.is_empty() {
        String::new()
    } else if valid_path(directory) {
        format!("{directory}/")
    } else {
        return Err(Error::Invalid("invalid fold directory".into()));
    };
    let mut groups: BTreeMap<String, Vec<(u32, Entry)>> = BTreeMap::new();
    let mut count = 0;
    // current_entry is ordered by repo and path. Stop as soon as the prefix
    // ends, including when a directory name contains literal '%' or '_'.
    let mut scan = db
        .prepare_cached(
            "SELECT path, sha256, size FROM working_entries
         WHERE repo=?1 AND sha256 IS NOT NULL AND path>=?2 ORDER BY path",
        )
        .map_err(storage)?;
    let mut rows = scan.query(params![head.id, prefix]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let path: String = row.get(0).map_err(storage)?;
        if !path.starts_with(&prefix) {
            break;
        }
        let Some((target, date)) = destination(&path) else {
            continue;
        };
        count += 1;
        if count > MAX_FILES {
            return Err(Error::Invalid(
                "Fold up to 1,000 dated files at a time. Select a smaller directory.".into(),
            ));
        }
        let source = Entry {
            path,
            sha256: row.get(1).map_err(storage)?,
            size: row.get(2).map_err(storage)?,
        };
        groups.entry(target).or_default().push((date, source));
    }
    // Detect both existing files and implicit directories in the original
    // snapshot. Never free up a name by applying a different group first.
    let mut occupied = db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM working_entries WHERE repo=?1
                       AND sha256 IS NOT NULL AND path=?2)
             OR EXISTS(SELECT 1 FROM working_entries WHERE repo=?1
                       AND sha256 IS NOT NULL AND path>=?3 AND path<?4)",
        )
        .map_err(storage)?;
    let mut preview = FoldPreview {
        moves: Vec::new(),
        skipped: Vec::new(),
    };
    for (target, mut group) in groups {
        // '0' immediately follows '/' in SQLite's binary path ordering.
        let taken: bool = occupied
            .query_row(
                params![head.id, target, format!("{target}/"), format!("{target}0")],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if taken {
            preview.skipped.push(target);
            continue;
        }
        // Stable sort keeps equal dates in the path order of the scan.
        group.sort_by_key(|(date, _)| *date);
        for (_, source) in group {
            preview.moves.push(FoldMove {
                source,
                target: target.clone(),
                version: head.latest + preview.moves.len() as u64 + 1,
            });
        }
    }
    Ok(preview)
}

impl Folds for Database {
    fn fold_preview(&self, repo: &str, input: &FoldInput) -> Result<FoldPreview> {
        self.read(|db| {
            let head = authorize(db, &self.actor, repo, input)?;
            prepare(db, &head, input)
        })
    }

    fn fold_dates(&self, repo: &str, input: &FoldInput) -> Result<Version> {
        let hash = publish::fingerprint(serde_json::to_vec(&("fold-dates", input)))?;
        self.write(|db| {
            let head = authorize(db, &self.actor, repo, input)?;
            let requester = access::identify(db, &self.actor)?;
            if let Some(job) = query::job(db, head.id, &input.request_id)? {
                if job.requester != requester || job.fingerprint != hash[..] {
                    return Err(Error::Reused);
                }
                return Ok(job.result);
            }
            let preview = prepare(db, &head, input)?;
            let mut stage = db
                .prepare_cached(
                    "INSERT INTO pending(path,sha256,size) VALUES (?1,NULL,NULL),(?2,?3,?4)",
                )
                .map_err(storage)?;
            // One tombstone and one target revision per version preserve
            // the exact source path even for equal consecutive digests.
            let mut move_file = |movement: &FoldMove| {
                let source = &movement.source;
                stage
                    .execute(params![
                        source.path,
                        movement.target,
                        source.sha256,
                        source.size
                    ])
                    .map_err(storage)
            };
            let mut head = head;
            if let Some((last, earlier)) = preview.moves.split_last() {
                let prefix = format!("fold-{}", hex::encode(hash));
                for (index, movement) in earlier.iter().enumerate() {
                    let key = format!("{prefix}-{index}");
                    if query::job(db, head.id, &key)?.is_some()
                        || plans::reserved(db, head.id, &key)?.is_some()
                    {
                        return Err(Error::Reused);
                    }
                    move_file(movement)?;
                    // record() clears pending. The enclosing transaction commits
                    // all versions, audit rows and outbox entries together.
                    let id = head.id;
                    publish::record(db, head, &key, &hash, None, true, &requester)?;
                    head = Head {
                        id,
                        number: movement.version,
                        latest: movement.version,
                    };
                }
                move_file(last)?;
            }
            publish::record(
                db,
                head,
                &input.request_id,
                &hash,
                None,
                !preview.moves.is_empty(),
                &requester,
            )
        })
    }
}
