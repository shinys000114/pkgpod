// SPDX-License-Identifier: AGPL-3.0-only
//! Project the member snapshot without holding a writer while compiling
//! indexes. Recompute the exact pins before committing both publications.
use super::{Head, access, load, publish, publish_in, storage};
use crate::{plans, query};
use pkgpod_model::{Actor, Entry, Error, Group, GroupInput, GroupUpload, Result, Snapshot};
use rusqlite::Connection;
use std::collections::BTreeMap;

fn fingerprint(name: &str, op: &GroupUpload) -> Result<[u8; 32]> {
    publish::fingerprint(serde_json::to_vec(&("group-upload", name, op)))
}

pub(super) fn project(
    db: &Connection,
    actor: &Actor,
    name: &str,
    op: &GroupUpload,
) -> Result<(GroupInput, Option<Snapshot>)> {
    access::require_admin(db, actor)?;
    let group = Head::lookup(db, name)?;
    let base = group.resolve(db, Some(op.expected_version))?;
    let mut input = load(db, group.id, base)?.preview.input;
    if input.write_target.is_empty() {
        return Err(Error::Policy("This group is read-only".into()));
    }
    let change = &op.change;
    if change.put.is_empty()
        || !change.delete.is_empty()
        || !pkgpod_model::valid_request_id(&change.request_id)
    {
        return Err(Error::Invalid(
            "Group uploads require files and a request ID and cannot delete paths".into(),
        ));
    }
    let (head, rights) = Head::authorized(db, actor, &input.write_target)?;
    if !rights.publish || rights.approval_required {
        return Err(Error::Forbidden);
    }
    if let Some(job) = query::job(db, head.id, &change.request_id)? {
        if job.fingerprint != fingerprint(name, op)?
            || job.requester != access::identify(db, actor)?
        {
            return Err(Error::Reused);
        }
        return Ok((input, None));
    }
    if group.number != base {
        return Err(Error::Conflict(group.number));
    }
    if plans::reserved(db, head.id, &change.request_id)?.is_some() {
        return Err(Error::Reused);
    }
    let member = input
        .members
        .iter_mut()
        .find(|m| m.repo == input.write_target)
        .ok_or(Error::NotFound)?;
    if member.version != change.base || head.number != change.base {
        return Err(Error::Policy(
            "Repin the write target to its current head before uploading".into(),
        ));
    }
    let mut files=db.prepare_cached("SELECT path,sha256,size FROM working_entries WHERE repo=?1 AND sha256 IS NOT NULL LIMIT 10001")
      .map_err(storage)?.query_map([head.id],|r|{
         let path:String=r.get(0)?;
         Ok((path.clone(),Entry{path,sha256:r.get(1)?,size:r.get(2)?}))
      }).map_err(storage)?.collect::<rusqlite::Result<BTreeMap<_,_>>>().map_err(storage)?;
    let mut changed = false;
    for file in &change.put {
        if files.insert(file.path.clone(), file.clone()).as_ref() != Some(file) {
            changed = true
        }
    }
    if files.len() > 10_000 {
        return Err(Error::Invalid("Group exceeds 10000 input files".into()));
    }
    if !changed {
        return Err(Error::Policy(
            "Upload would not change the pinned member".into(),
        ));
    }
    input.config.version = base;
    member.version = head.latest + 1;
    Ok((
        input,
        Some(Snapshot {
            version: head.latest + 1,
            files: files.into_values().collect(),
        }),
    ))
}

pub(super) fn commit(
    db: &Connection,
    actor: &Actor,
    group: &Group,
    entries: &[Entry],
    op: &GroupUpload,
) -> Result<Group> {
    let name = &group.preview.input.name;
    let (input, projection) = project(db, actor, name, op)?;
    if projection.is_none() {
        return load(db, Head::lookup(db, name)?.id, op.expected_version + 1);
    }
    if super::canonical(&input) != super::canonical(&group.preview.input) {
        return Err(Error::Policy(
            "Member versions changed while building the index. Retry the upload".into(),
        ));
    }
    let head = Head::lookup(db, &input.write_target)?;
    let requester = access::identify(db, actor)?;
    let changed = publish::stage(db, head.id, &op.change, &requester)?;
    publish::record(
        db,
        head,
        &op.change.request_id,
        &fingerprint(name, op)?,
        None,
        changed,
        &requester,
    )?;
    publish_in(db, actor, group, entries)
}
