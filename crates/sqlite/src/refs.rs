// SPDX-License-Identifier: AGPL-3.0-only
//! A branch is a pointer, never a second copy of a repository. Only the
//! current writer sees the selected working head during branch publication.
use super::{
    Database, Head, access, groups, merge, plans, publish, query, sources, standards, storage,
};
use pkgpod_model::BranchSelection;
use pkgpod_model::{
    Access, Actor, BranchMerge, BranchPublish, Branches, Error, MergeInput, MergePreview, RefEdit,
    Reference, References, Result, Version, valid_repo, valid_request_id,
};
use rusqlite::{Connection, OptionalExtension, params};

fn hosted(db: &Connection, actor: &Actor, name: &str) -> Result<(Head, Access)> {
    let (head, rights) = Head::authorized(db, actor, name)?;
    if groups::is_group(db, head.id)? || sources::is_source(db, head.id)? {
        return Err(Error::Invalid("expected a hosted repository".into()));
    }
    Ok((head, rights))
}
fn default_name(db: &Connection, id: i64) -> Result<String> {
    db.query_row(
        "SELECT default_branch FROM repositories WHERE id=?1",
        [id],
        |r| r.get(0),
    )
    .map_err(storage)
}
fn list(db: &Connection, id: i64) -> Result<References> {
    let refs = db
        .prepare_cached("SELECT name,kind,version FROM repo_refs WHERE repo=?1 ORDER BY name")
        .map_err(storage)?
        .query_map([id], |r| {
            Ok(Reference {
                name: r.get(0)?,
                kind: r.get(1)?,
                version: r.get(2)?,
            })
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)?;
    Ok(References {
        default_branch: default_name(db, id)?,
        refs,
    })
}
fn lookup(db: &Connection, id: i64, name: &str) -> Result<(String, u64)> {
    db.query_row(
        "SELECT kind,version FROM repo_refs WHERE repo=?1 AND name=?2",
        params![id, name],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}
fn select(db: &Connection, id: i64, name: &str, version: u64) -> Result<()> {
    db.execute(
        "UPDATE repositories SET default_branch=?2,head=?3 WHERE id=?1",
        params![id, name, version],
    )
    .map_err(storage)?;
    Ok(())
}
fn expect(actual: u64, wanted: u64) -> Result<()> {
    if actual != wanted {
        return Err(Error::Conflict(actual));
    }
    Ok(())
}
pub(super) fn edit(db: &Connection, head: Head, op: &RefEdit, protected: bool) -> Result<()> {
    if !valid_repo(&op.name) {
        return Err(Error::Invalid("invalid reference name".into()));
    }
    let id = head.id;
    standards::require_active(db, id)?;
    head.resolve(db, Some(op.version))?;
    let args = params![id, op.name, op.version];
    match op.action.as_str() {
        "branch" | "label" | "fixed"
            if op.expected == 0 && (op.version > 0 || op.action == "branch") =>
        {
            if db.query_row("SELECT EXISTS(SELECT 1 FROM branch_trash WHERE repo=?1 AND branch=?2 AND restored_at IS NULL)",params![id,op.name],|r|r.get::<_,bool>(0)).map_err(storage)? {
                return Err(Error::Policy("Restore the expired branch first".into()));
            }
            if db
                .execute(
                    "INSERT INTO repo_refs(repo,name,kind,version) VALUES(?1,?2,?3,?4)
                ON CONFLICT(repo,name) DO NOTHING",
                    params![id, op.name, op.action, op.version],
                )
                .map_err(storage)?
                == 0
            {
                return Err(Error::Invalid("reference already exists".into()));
            }
        }
        "default" => {
            if protected {
                return Err(Error::ApprovalRequired);
            }
            let (kind, current) = lookup(db, id, &op.name)?;
            if kind != "branch" {
                return Err(Error::Invalid("expected a branch".into()));
            }
            expect(head.number, op.expected)?;
            expect(current, op.version)?;
            // Evaluate the proposed tree against current publication rules.
            db.execute(
                concat!(
                    "INSERT INTO pending(path,sha256,size)
                SELECT path,new_hash,new_size FROM (",
                    include_str!("diff.sql"),
                    ")"
                ),
                params![id, head.number, current],
            )
            .map_err(storage)?;
            standards::check_publication(db, id)?;
            db.execute("DELETE FROM pending", []).map_err(storage)?;
            select(db, id, &op.name, current)?;
            db.execute(
                "UPDATE repositories SET policy_revision=policy_revision+1 WHERE id=?1",
                [id],
            )
            .map_err(storage)?;
        }
        "delete" | "move" => {
            let (kind, current) = lookup(db, id, &op.name)?;
            expect(current, op.expected)?;
            match op.action.as_str() {
                "move" if kind == "label" && op.version > 0 => {
                    db.execute(
                        "UPDATE repo_refs SET version=?3 WHERE repo=?1 AND name=?2",
                        args,
                    )
                    .map_err(storage)?;
                }
                "delete"
                    if op.version == 0 && kind != "fixed" && default_name(db, id)? != op.name =>
                {
                    db.execute(
                        "DELETE FROM repo_refs WHERE repo=?1 AND name=?2",
                        params![id, op.name],
                    )
                    .map_err(storage)?;
                }
                _ => {
                    return Err(Error::Invalid(
                        "cannot change a fixed label, move a branch or remove the default branch"
                            .into(),
                    ));
                }
            }
        }
        _ => {
            return Err(Error::Invalid(
                "expected a branch or label operation and matching versions".into(),
            ));
        }
    }
    Ok(())
}

// Retain only maximal common ancestors. The parents of every common node
// are themselves common, so one edge suffices to eliminate older bases.
fn ancestor(db: &Connection, id: i64, base: u64, incoming: u64) -> Result<u64> {
    let (count,common):(usize,Option<u64>)=db.query_row(
        "WITH RECURSIVE reach(side,v) AS (
            VALUES(1,?2),(2,?3)
            UNION SELECT side,a.parent FROM reach JOIN ancestry a ON a.repo=?1 AND a.version=v
            UNION SELECT side,a.merged FROM reach JOIN ancestry a ON a.repo=?1 AND a.version=v WHERE a.merged IS NOT NULL
        ), common(v) AS (SELECT v FROM reach GROUP BY v HAVING count(*)=2),
        older(v) AS (
            SELECT a.parent FROM common JOIN ancestry a ON a.repo=?1 AND a.version=v
            UNION SELECT a.merged FROM common JOIN ancestry a ON a.repo=?1 AND a.version=v WHERE a.merged IS NOT NULL
        )
        SELECT count(*),max(v) FROM common WHERE v NOT IN (SELECT v FROM older)",
        params![id,base,incoming],|r|Ok((r.get(0)?,r.get(1)?))).map_err(storage)?;
    common
        .filter(|_| count == 1)
        .ok_or_else(|| Error::Invalid("no unique common ancestor".into()))
}

fn target(db: &Connection, head: &Head, name: &str) -> Result<Head> {
    let (kind, version) = lookup(db, head.id, name)?;
    if kind != "branch" {
        return Err(Error::Invalid("cannot publish to a label".into()));
    }
    Ok(Head {
        id: head.id,
        number: version,
        latest: head.latest,
    })
}
fn compare(db: &Connection, head: &Head, op: &BranchMerge) -> Result<MergePreview> {
    expect(head.number, op.base)?;
    head.resolve(db, Some(op.version))?;
    if op.version == 0 || !valid_request_id(&op.request_id) {
        return Err(Error::Invalid("expected a version and request ID".into()));
    }
    let common = ancestor(db, head.id, head.number, op.version)?;
    let input = MergeInput {
        branch: op.branch.clone(),
        base: op.base,
        version: op.version,
        request_id: op.request_id.clone(),
        resolutions: op.resolutions.clone(),
    };
    merge::delta(db, &input, head.id, head.id, common, common, common)
}
fn allow_merge(rights: &Access) -> Result<()> {
    if !rights.publish || !rights.maintain || rights.approval_required {
        return Err(Error::Forbidden);
    }
    Ok(())
}
fn allow_selection(rights: &Access, op: &BranchSelection) -> Result<()> {
    allow_merge(rights)?;
    if op.action == "hotfix" && !(rights.manage && rights.release) {
        return Err(Error::Forbidden);
    }
    if !matches!(op.action.as_str(), "hotfix" | "promote")
        || !valid_repo(&op.source.branch)
        || !(1..=1000).contains(&op.paths.len())
    {
        return Err(Error::Invalid(
            "expected a promote or hotfix target and 1–1000 changed paths".into(),
        ));
    }
    Ok(())
}

fn selected_head(db: &Connection, original: &Head, op: &BranchSelection) -> Result<Head> {
    let source = &op.source;
    if op.action == "promote" {
        return target(db, original, &source.branch);
    }
    match lookup(db, original.id, &source.branch) {
        Ok(_) => return Err(Error::Invalid("choose an unused fixed label".into())),
        Err(Error::NotFound) => (),
        Err(error) => return Err(error),
    }
    if source.base == 0 {
        return Err(Error::Invalid("choose a published hotfix base".into()));
    }
    original.resolve(db, Some(source.base))?;
    Ok(Head {
        id: original.id,
        number: source.base,
        latest: original.latest,
    })
}

fn selection(db: &Connection, head: &Head, op: &BranchSelection) -> Result<MergePreview> {
    let mut paths = op.paths.iter().collect::<std::collections::HashSet<_>>();
    if paths.len() != op.paths.len()
        || op
            .source
            .resolutions
            .iter()
            .any(|r| !paths.contains(&r.path))
    {
        return Err(Error::Invalid(
            "duplicate path or resolution outside the selection".into(),
        ));
    }
    let mut plan = compare(db, head, &op.source)?;
    plan.entries
        .retain(|entry| entry.incoming != entry.ancestor && paths.remove(&entry.path));
    if !paths.is_empty() {
        return Err(Error::Invalid("select only incoming changes".into()));
    }
    plan.conflicts = plan
        .entries
        .iter()
        .filter(|entry| entry.side == "conflict")
        .count() as u64;
    Ok(plan)
}

enum Action<'a> {
    Pick(&'a BranchSelection),
    Publish(&'a BranchPublish),
    Merge(&'a BranchMerge),
}
fn apply(db: &Connection, actor: &Actor, repo: &str, action: Action<'_>) -> Result<Version> {
    let (original, rights) = hosted(db, actor, repo)?;
    let (branch, id, body) = match action {
        Action::Pick(input) => {
            allow_selection(&rights, input)?;
            (
                &input.source.branch,
                &input.source.request_id,
                serde_json::to_vec(&("selection", input)),
            )
        }
        Action::Publish(input) => {
            if !rights.publish || (!input.change.delete.is_empty() && !rights.maintain) {
                return Err(Error::Forbidden);
            }
            (
                &input.branch,
                &input.change.request_id,
                serde_json::to_vec(&("branch-publish", input)),
            )
        }
        Action::Merge(input) => {
            allow_merge(&rights)?;
            (
                &input.branch,
                &input.request_id,
                serde_json::to_vec(&("branch-merge", input)),
            )
        }
    };
    if !valid_request_id(id) {
        return Err(Error::Invalid("invalid request ID".into()));
    }
    let hash = publish::fingerprint(body)?;
    let owner = access::identify(db, actor)?;
    let key = original.id;
    if let Some(job) = query::job(db, key, id)? {
        if job.fingerprint != hash[..] || job.requester != owner {
            return Err(Error::Reused);
        }
        return Ok(job.result);
    }
    if plans::reserved(db, key, id)?.is_some() {
        return Err(Error::Reused);
    }
    let head = match action {
        Action::Pick(op) => selected_head(db, &original, op)?,
        _ => target(db, &original, branch)?,
    };
    let default = default_name(db, key)?;
    if *branch != default {
        select(db, key, branch, head.number)?
    }
    let (changed, merged) = match action {
        Action::Pick(input) => {
            let preview = selection(db, &head, input)?;
            if preview.conflicts != 0 {
                return Err(Error::Conflict(head.number));
            }
            let changed = preview
                .entries
                .iter()
                .any(|e| e.side == "incoming" && e.incoming != e.current);
            if !changed && input.action == "hotfix" {
                return Err(Error::Invalid("hotfix has no selected changes".into()));
            }
            // Partial transfers deliberately do not become a second parent.
            merge::stage(db, preview)?;
            (changed, None)
        }
        Action::Publish(input) => {
            expect(head.number, input.change.base)?;
            (publish::stage(db, key, &input.change, &owner)?, None)
        }
        Action::Merge(input) => {
            let preview = compare(db, &head, input)?;
            if preview.conflicts > 0 {
                return Err(Error::Conflict(head.number));
            }
            let advance = preview.ancestor != input.version;
            merge::stage(db, preview)?;
            (advance, advance.then_some(input.version))
        }
    };
    let result = publish::record(db, head, id, &hash, None, changed, &owner)?;
    if let Action::Pick(input) = action {
        if input.action == "hotfix" {
            db.execute(
                "INSERT INTO repo_refs(repo,name,kind,version) VALUES (?1,?2,'fixed',?3)",
                params![key, branch, result.version],
            )
            .map_err(storage)?;
        }
        db.execute("INSERT INTO ref_log(repo,actor,action,name,previous,version) VALUES(?1,?2,?3,?4,?5,?6)",
            params![key,owner,input.action,branch,input.source.version,result.version]).map_err(storage)?;
    }
    if let Some(parent) = merged {
        db.execute(
            "UPDATE ancestry SET merged=?3 WHERE repo=?1 AND version=?2",
            params![key, result.version, parent],
        )
        .map_err(storage)?;
    }
    if *branch != default {
        select(db, key, &default, original.number)?
    }
    Ok(result)
}

pub(super) fn edit_in(
    db: &Connection,
    actor: &Actor,
    repo: &str,
    op: &RefEdit,
) -> Result<References> {
    let (head, rights) = hosted(db, actor, repo)?;
    if !rights.manage {
        return Err(Error::Forbidden);
    }
    let id = head.id;
    edit(db, head, op, rights.approval_required)?;
    db.execute(
        "INSERT INTO ref_log(repo,actor,action,name,previous,version) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            id,
            access::identify(db, actor)?,
            op.action,
            op.name,
            op.expected,
            op.version
        ],
    )
    .map_err(storage)?;
    list(db, id)
}

impl Branches for Database {
    fn references(&self, repo: &str) -> Result<References> {
        self.read(|db| list(db, hosted(db, &self.actor, repo)?.0.id))
    }
    fn edit_ref(&self, repo: &str, op: &RefEdit) -> Result<References> {
        self.write(|db| edit_in(db, &self.actor, repo, op))
    }
    fn branch_publish(&self, repo: &str, op: &BranchPublish) -> Result<Version> {
        self.write(|db| apply(db, &self.actor, repo, Action::Publish(op)))
    }
    fn selection_preview(&self, repo: &str, op: &BranchSelection) -> Result<MergePreview> {
        self.read(|db| {
            let (head, rights) = hosted(db, &self.actor, repo)?;
            allow_selection(&rights, op)?;
            selection(db, &selected_head(db, &head, op)?, op)
        })
    }
    fn select_changes(&self, repo: &str, op: &BranchSelection) -> Result<Version> {
        self.write(|db| apply(db, &self.actor, repo, Action::Pick(op)))
    }
    fn branch_preview(&self, repo: &str, op: &BranchMerge) -> Result<MergePreview> {
        self.read(|db| {
            let (head, rights) = hosted(db, &self.actor, repo)?;
            allow_merge(&rights)?;
            compare(db, &target(db, &head, &op.branch)?, op)
        })
    }
    fn branch_merge(&self, repo: &str, op: &BranchMerge) -> Result<Version> {
        self.write(|db| apply(db, &self.actor, repo, Action::Merge(op)))
    }
}
