// SPDX-License-Identifier: AGPL-3.0-only
//! A fork is editable independently. A merge advances only the direct parent
//! and pins the exact incoming version used to resolve every path.
use std::collections::BTreeMap;

use pkgpod_model::{
    Actor, Entry, Error, MergeEntry, MergeInput, MergePreview, Merges, Result, Version, valid_path,
    valid_repo, valid_request_id,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{Database, Head, access, plans, publish, query, storage};

struct Lineage {
    parent: Head,
    branch: Head,
    fork_point: u64,
    previous: Option<u64>,
}

fn lineage(db: &Connection, actor: &Actor, repo: &str, input: &MergeInput) -> Result<Lineage> {
    let (parent, rights) = Head::authorized(db, actor, repo)?;
    if !rights.maintain || rights.approval_required {
        return Err(Error::Forbidden);
    }
    if !valid_repo(&input.branch) || !valid_request_id(&input.request_id) || input.version == 0 {
        return Err(Error::Invalid(
            "expected a pinned fork and request ID".into(),
        ));
    }
    let (branch, source) = Head::authorized(db, actor, &input.branch)?;
    if source.approval_required {
        return Err(Error::Forbidden);
    }
    let (fork_point, previous) = db
        .query_row(
            "SELECT source_version, (SELECT max(branch_version) FROM merge_parents
                                    WHERE repo=?1 AND branch=?2)
         FROM fork_origins WHERE source=?1 AND repo=?2",
            params![parent.id, branch.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(|| Error::Invalid("expected a direct fork of the target repository".into()))?;
    branch.resolve(db, Some(input.version))?;
    Ok(Lineage {
        parent,
        branch,
        fork_point,
        previous,
    })
}

// Fork version 1 is exactly the parent snapshot at fork_point. The union
// therefore covers both sides, including deletions, without walking untouched
// files. Version columns are local to their respective repositories.
const DELTA: &str = "
WITH affected AS (
    SELECT path FROM entries WHERE repo=?1 AND version>?2 AND version<=?6
    UNION
    SELECT path FROM entries WHERE repo=?3 AND version>?5 AND version<=?4
)
SELECT d.path, a.sha256, a.size, c.sha256, c.size, i.sha256, i.size
FROM affected d
LEFT JOIN entries a ON a.repo=?3 AND a.path=d.path AND a.version<=?5
    AND (a.until IS NULL OR a.until>?5)
LEFT JOIN entries c ON c.repo=?1 AND c.path=d.path AND c.version<=?6 AND (c.until IS NULL OR c.until>?6)
LEFT JOIN entries i ON i.repo=?3 AND i.path=d.path AND i.version<=?4
    AND (i.until IS NULL OR i.until>?4)
WHERE a.sha256 IS NOT c.sha256 OR a.size IS NOT c.size
   OR a.sha256 IS NOT i.sha256 OR a.size IS NOT i.size
ORDER BY d.path";

fn entry(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<Entry>> {
    match row.get(index)? {
        Some(sha256) => Ok(Some(Entry {
            path: row.get(0)?,
            sha256,
            size: row.get(index + 1)?,
        })),
        None => Ok(None),
    }
}

fn compare(db: &Connection, tree: &Lineage, input: &MergeInput) -> Result<MergePreview> {
    if tree.parent.number != input.base {
        return Err(Error::Conflict(tree.parent.number));
    }
    delta(
        db,
        input,
        tree.parent.id,
        tree.branch.id,
        tree.fork_point,
        tree.previous.unwrap_or(1),
        tree.previous.unwrap_or(tree.fork_point),
    )
}

pub(super) fn delta(
    db: &Connection,
    input: &MergeInput,
    destination: i64,
    source: i64,
    fork_point: u64,
    baseline: u64,
    ancestor: u64,
) -> Result<MergePreview> {
    let mut choices = BTreeMap::new();
    for choice in &input.resolutions {
        if !valid_path(&choice.path)
            || !matches!(choice.side.as_str(), "current" | "incoming")
            || choices
                .insert(choice.path.as_str(), choice.side.as_str())
                .is_some()
        {
            return Err(Error::Invalid(
                "invalid or duplicate merge resolution".into(),
            ));
        }
    }
    let mut preview = MergePreview {
        ancestor,
        entries: Vec::new(),
        conflicts: 0,
    };

    if input.version > baseline {
        let mut query = db.prepare_cached(DELTA).map_err(storage)?;
        let rows = query
            .query_map(
                params![
                    destination,
                    fork_point,
                    source,
                    input.version,
                    baseline,
                    input.base
                ],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        entry(r, 1)?,
                        entry(r, 3)?,
                        entry(r, 5)?,
                    ))
                },
            )
            .map_err(storage)?;
        for row in rows {
            let (path, ancestor, current, incoming) = row.map_err(storage)?;
            let side = if current == incoming || incoming == ancestor {
                "current"
            } else if current == ancestor {
                "incoming"
            } else if let Some(side) = choices.remove(path.as_str()) {
                side
            } else {
                preview.conflicts += 1;
                "conflict"
            };
            preview.entries.push(MergeEntry {
                path,
                ancestor,
                current,
                incoming,
                side: side.into(),
            });
        }
    }
    if !choices.is_empty() {
        return Err(Error::Invalid(
            "only conflicting paths can be resolved".into(),
        ));
    }
    Ok(preview)
}

impl Merges for Database {
    fn merge_preview(&self, repo: &str, input: &MergeInput) -> Result<MergePreview> {
        self.read(|db| {
            let tree = lineage(db, &self.actor, repo, input)?;
            compare(db, &tree, input)
        })
    }

    fn merge(&self, repo: &str, input: &MergeInput) -> Result<Version> {
        let hash = publish::fingerprint(serde_json::to_vec(&("merge", input)))?;
        self.write(|db| {
            let tree = lineage(db, &self.actor, repo, input)?;
            let target = tree.parent.id;
            let requester = access::identify(db, &self.actor)?;
            if let Some(job) = query::job(db, target, &input.request_id)? {
                if job.requester != requester || job.fingerprint != hash[..] {
                    return Err(Error::Reused);
                }
                return Ok(job.result);
            }
            if plans::reserved(db, target, &input.request_id)?.is_some() {
                return Err(Error::Reused);
            }
            let preview = compare(db, &tree, input)?;
            if preview.conflicts != 0 {
                return Err(Error::Conflict(tree.parent.number));
            }
            stage(db, preview)?;
            // An explicit choice of the current side still incorporates this
            // lineage. Only a previously incorporated version is a no-op.
            let advance = input.version > tree.previous.unwrap_or(1);
            let result = publish::record(
                db,
                tree.parent,
                &input.request_id,
                &hash,
                None,
                advance,
                &requester,
            )?;
            if advance {
                db.execute(
                    "INSERT INTO merge_parents(repo,version,parent_version,branch,branch_version)
                     VALUES (?1,?2,?3,?4,?5)",
                    params![
                        target,
                        result.version,
                        input.base,
                        tree.branch.id,
                        input.version
                    ],
                )
                .map_err(storage)?;
            }
            Ok(result)
        })
    }
}

pub(super) fn stage(db: &Connection, preview: MergePreview) -> Result<()> {
    // Incoming bodies already belong to a readable pinned snapshot;
    // the client never supplies an arbitrary object key.
    let mut stage = db
        .prepare_cached("INSERT INTO pending(path,sha256,size) VALUES (?1,?2,?3)")
        .map_err(storage)?;
    for change in preview.entries {
        if change.side == "incoming" {
            let object = change.incoming;
            stage
                .execute(params![
                    change.path,
                    object.as_ref().map(|e| &e.sha256),
                    object.as_ref().map(|e| e.size)
                ])
                .map_err(storage)?;
        }
    }
    Ok(())
}
