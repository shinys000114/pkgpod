// SPDX-License-Identifier: AGPL-3.0-only
//! Traverse the active mapping, never repository history or an upstream.
use crate::{Database, Head, storage};
use pkgpod_model::{Error, PublishedItem, PublishedPage, PublishedQuery, Result, valid_path};
use rusqlite::{Connection, OptionalExtension, params};

struct Mount {
    id: i64,
    prefix: String,
    generation: String,
}

fn mount(row: &rusqlite::Row<'_>) -> rusqlite::Result<Mount> {
    Ok(Mount {
        id: row.get(0)?,
        prefix: row.get(1)?,
        generation: row.get(2)?,
    })
}

pub(super) fn managed(db: &Connection, q: &PublishedQuery) -> Result<PublishedPage> {
    let repo = Head::lookup(db, &q.name)?.id;
    let active = db
        .query_row(
            "SELECT id,prefix,generation FROM releases
        WHERE active=1 AND repo=?1 AND json_extract(config,'$.format')!='oci'",
            [repo],
            mount,
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    if q.generation
        .as_ref()
        .is_some_and(|g| g != &active.generation)
    {
        return Err(Error::Invalid(
            "Distribution changed. Reload the directory.".into(),
        ));
    }
    page(db, active, &q.directory, &q.after)
}

impl Database {
    pub fn public_directory(&self, host: &str, path: &str, after: &str) -> Result<PublishedPage> {
        let dir = path.strip_suffix('/').unwrap_or(path);
        if !dir.is_empty() && !valid_path(dir) || path == "/" {
            return Err(Error::NotFound);
        }
        self.read(|db| {
            let request = base(dir);
            let (origin, original, _) = crate::addresses::resolve(db, host, &request)?;
            let active = db
                .query_row(
                    "SELECT d.id,d.prefix,d.generation FROM releases d
                JOIN repository_profiles p ON p.repo=d.repo
                WHERE d.active=1 AND d.host=?1 AND p.browse=1
                AND (d.prefix='' OR instr(?2,d.prefix||'/')=1)
                AND json_extract(d.config,'$.format')!='oci'",
                    params![origin, original],
                    mount,
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::NotFound)?;
            let directory = original
                .strip_prefix(&base(&active.prefix))
                .ok_or(Error::NotFound)?
                .trim_end_matches('/');
            page(db, active, directory, after)
        })
    }
}

fn base(path: &str) -> String {
    if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    }
}

// A directory cursor ends in '/'. Jump over every descendant with one
// indexed seek ('0' follows '/' in binary collation), even on large mirrors.
fn next(path: &str) -> String {
    if let Some(dir) = path.strip_suffix('/') {
        format!("{dir}0")
    } else {
        format!("{path}\0")
    }
}

fn page(db: &Connection, active: Mount, directory: &str, after: &str) -> Result<PublishedPage> {
    let child = after.strip_suffix('/').unwrap_or(after);
    if (!directory.is_empty() && !valid_path(directory))
        || (!after.is_empty() && (!valid_path(child) || child.contains('/')))
    {
        return Err(Error::NotFound);
    }
    let prefix = base(&active.prefix) + &base(directory);
    let end = prefix.strip_suffix('/').map(|s| format!("{s}0"));
    let mut lower = if after.is_empty() {
        prefix.clone()
    } else {
        next(&format!("{prefix}{after}"))
    };
    let mut query=db.prepare_cached("SELECT path,sha256,size FROM release_files
         WHERE release=?1 AND path>=?2 AND path<coalesce(?3,X'FF') AND path<>'' AND NOT shared_key AND key_host IS NULL
         ORDER BY path LIMIT 1").map_err(storage)?;
    let mut items = Vec::new();
    let mut more = false;
    while let Some(mut file) = query
        .query_row(params![active.id, lower, end], |r| {
            Ok(PublishedItem {
                path: r.get(0)?,
                sha256: r.get(1)?,
                size: r.get(2)?,
            })
        })
        .optional()
        .map_err(storage)?
    {
        if items.len() == 100 {
            more = true;
            break;
        }
        let relative = file.path.strip_prefix(&prefix).ok_or(Error::NotFound)?;
        if let Some((folder, _)) = relative.split_once('/') {
            file.path = format!("{folder}/");
            file.size = 0;
            file.sha256.clear();
        } else {
            file.path = relative.to_owned();
        }
        lower = next(&format!("{prefix}{}", file.path));
        items.push(file);
    }
    if items.is_empty() && !directory.is_empty() {
        return Err(Error::NotFound);
    }
    Ok(PublishedPage {
        directory: directory.into(),
        generation: active.generation,
        items,
        more,
    })
}
