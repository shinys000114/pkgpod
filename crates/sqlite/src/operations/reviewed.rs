// SPDX-License-Identifier: AGPL-3.0-only
//! Reviewed changes reuse the normal mutation inside the plan transaction.
use super::*;
use crate::{groups, merge, publish, refs};
use pkgpod_model::{MergeInput, Publish, RefEdit, valid_path};

fn incoming(input: &OperationInput) -> Result<MergeInput> {
    let invalid = || Error::Invalid("Expected a direct fork pinned as name@version".into());
    let (name, pin) = input.subject.split_once('@').ok_or_else(invalid)?;
    let version = pin
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0 && *v < i64::MAX as u64)
        .ok_or_else(invalid)?;
    if !valid_repo(name) {
        return Err(invalid());
    }
    Ok(MergeInput {
        branch: name.into(),
        version,
        base: input.base,
        request_id: input.request_id.clone(),
        resolutions: vec![],
    })
}
fn deletion(input: &OperationInput) -> Publish {
    Publish {
        base: input.base,
        request_id: input.request_id.clone(),
        put: vec![],
        delete: vec![input.subject.clone()],
    }
}
pub(super) fn inspect(
    db: &Connection,
    actor: &Actor,
    preview: &mut OperationPreview,
) -> Result<()> {
    let i = &preview.input;
    let (head, rights) = Head::authorized(db, actor, &i.target)?;
    if !rights.manage || sources::is_source(db, head.id)? {
        return Err(Error::Forbidden);
    }
    groups::require_regular(db, head.id)?;
    standards::require_active(db, head.id)?;
    preview.policy = digest(&(
        head.id,
        access::revision(db, head.id)?,
        standards::settings(db, head.id)?,
    ))?;
    match i.action.as_str() {
        "repository.merge" => {
            let pinned = incoming(i)?;
            let changes = merge::preview_in(db, actor, &i.target, &pinned)?;
            if changes.conflicts != 0 {
                return Err(Error::Policy(
                    "Resolve fork conflicts before applying a merge".into(),
                ));
            }
            preview.summary = format!(
                "Merge {} into {} at v{} with {} compared paths and no conflicts.",
                i.subject,
                i.target,
                i.base,
                changes.entries.len()
            );
            preview.digest = digest(&changes)?;
        }
        "repository.delete_file" => {
            if !valid_path(&i.subject) {
                return Err(Error::Invalid("Expected one file path".into()));
            }
            if !rights.maintain || rights.approval_required {
                return Err(Error::Forbidden);
            }
            if head.number != i.base {
                return Err(Error::Conflict(head.number));
            }
            let sha:String=db.query_row("SELECT sha256 FROM entries WHERE repo=?1 AND path=?2 AND version<=?3 AND (until IS NULL OR until>?3) AND sha256 IS NOT NULL",params![head.id,i.subject,i.base],|r|r.get(0)).optional().map_err(storage)?.ok_or(Error::NotFound)?;
            preview.summary = format!(
                "Remove {:?} from {} at v{}. Previous versions remain available.",
                i.subject, i.target, i.base
            );
            preview.digest = sha;
        }
        "repository.branch" | "repository.label" | "repository.fixed" => {
            if !valid_repo(&i.subject) || (i.base == 0 && i.action != "repository.branch") {
                return Err(Error::Invalid(
                    "Expected a reference name and a pinned version".into(),
                ));
            }
            head.resolve(db, Some(i.base))?;
            if db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM repo_refs WHERE repo=? AND name=?)",
                    params![head.id, i.subject],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(storage)?
            {
                return Err(Error::Exists);
            }
            preview.digest = digest(&(head.id, &i.action, &i.subject, i.base))?;
            preview.summary = format!(
                "Create {} {} on {} at v{}.",
                &i.action[11..],
                i.subject,
                i.target,
                i.base
            );
        }
        _ => return Err(Error::Invalid("Unsupported reviewed change".into())),
    }
    Ok(())
}

pub(super) fn apply(catalog: &Database, db: &Connection, i: &OperationInput) -> Result<u64> {
    match i.action.as_str() {
        "repository.merge" => {
            Ok(merge::merge_in(db, &catalog.actor, &i.target, &incoming(i)?)?.version)
        }
        "repository.delete_file" => Ok(catalog
            .apply_in(db, &i.target, publish::Operation::Publish(&deletion(i)))?
            .version),
        "repository.branch" | "repository.label" | "repository.fixed" => {
            let op = RefEdit {
                action: i.action[11..].into(),
                name: i.subject.clone(),
                expected: 0,
                version: i.base,
            };
            refs::edit_in(db, &catalog.actor, &i.target, &op)?;
            Ok(i.base)
        }
        _ => Err(Error::Invalid("Unsupported reviewed change".into())),
    }
}

pub(super) fn group_input(
    db: &Connection,
    actor: &Actor,
    input: &OperationInput,
) -> Result<pkgpod_model::GroupInput> {
    let head = Head::lookup(db, &input.target)?;
    if head.number != input.base {
        return Err(Error::Conflict(head.number));
    }
    let mut group = groups::load(db, head.id, head.number)?.preview.input;
    let pin = incoming(input)?;
    let member = group
        .members
        .iter_mut()
        .find(|m| m.repo == pin.branch)
        .ok_or_else(|| Error::Invalid("Expected an existing group member".into()))?;
    let (source, rights) = Head::authorized(db, actor, &pin.branch)?;
    if rights.approval_required {
        return Err(Error::Forbidden);
    }
    source.resolve(db, Some(pin.version))?;
    if member.version == pin.version {
        return Err(Error::Invalid("Choose a different member version".into()));
    }
    member.version = pin.version;
    group.config.version = input.base;
    Ok(group)
}
