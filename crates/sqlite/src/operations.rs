// SPDX-License-Identifier: AGPL-3.0-only
//! Instance plans are local to this catalog. Apply re-evaluates the same
//! preview and commits the effect and its receipt together under the writer.
use crate::{Database, Head, access, releases, sources, standards, storage};
use pkgpod_model::{
    Actor, Error, OperationInput, OperationPlan, OperationPreview, OperationResult, Operations,
    PreparedSync, Promotion, Result, SourceInput, TemplateCreate, valid_repo, valid_request_id,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

fn digest(value: &impl serde::Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(value).map_err(storage)?,
    )))
}

mod reviewed;
fn inspect(
    db: &Connection,
    actor: &Actor,
    input: &OperationInput,
) -> Result<(OperationPreview, Option<SourceInput>)> {
    access::require_admin(db, actor)?;
    let OperationInput {
        action,
        target,
        subject,
        base,
        request_id,
    } = input;
    if !valid_repo(target) || !valid_request_id(request_id) || *base >= i64::MAX as u64 {
        return Err(Error::Invalid("Invalid target, base or request ID".into()));
    }
    let mut source = None;
    let mut preview = OperationPreview {
        input: input.clone(),
        previous: String::new(),
        digest: String::new(),
        policy: String::new(),
        summary: String::new(),
    };
    match action.as_str() {
        "repository.branch"
        | "repository.label"
        | "repository.fixed"
        | "repository.delete_file"
        | "repository.merge" => reviewed::inspect(db, actor, &mut preview)?,
        "group.pin" => {
            let pinned = reviewed::group_input(db, actor, input)?;
            preview.digest = digest(&pinned)?;
            preview.summary = format!(
                "Publish {} v{} at {}/{} with {}. Keep all other pins and the current group policy.",
                target,
                base + 1,
                pinned.config.host,
                pinned.config.prefix,
                subject
            );
        }
        "repository.create" | "repository.fork" => {
            if db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM repositories WHERE name=?)",
                    [target],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(storage)?
            {
                return Err(Error::Exists);
            }
            if action == "repository.create" && *base == 0 && subject.is_empty() {
                preview.summary = format!("Create private file repository {target}.");
            } else if action == "repository.fork" && *base > 0 && valid_repo(subject) {
                let head = Head::lookup(db, subject)?;
                head.resolve(db, Some(*base))?;
                if access::effective(db, actor, head.id)?.approval_required {
                    return Err(Error::Forbidden);
                }
                preview.digest = digest(&(head.id, base))?;
                preview.summary =
                    format!("Fork {subject} version {base} into private repository {target}.");
            } else {
                return Err(Error::Invalid(
                    "Use base zero for create or a source and pinned version for fork".into(),
                ));
            }
        }
        "repository.restore" if subject.is_empty() && *base > 0 => {
            let version:u64=db.query_row("SELECT version FROM trash WHERE id=? AND repo=(SELECT id FROM repositories WHERE name=?) AND restored_at IS NULL",params![base,target],|r|r.get(0)).optional().map_err(storage)?.ok_or(Error::NotFound)?;
            preview.summary = format!(
                "Restore {target} from trash entry {base} at version {version} as archived."
            );
        }
        "repository.archive" | "repository.unarchive" | "repository.trash"
            if subject.is_empty() =>
        {
            let head = Head::lookup(db, target)?;
            if head.number != *base {
                return Err(Error::Conflict(head.number));
            }
            let current = standards::settings(db, head.id)?;
            preview.digest = digest(&(head.id, &current))?;
            if action == "repository.trash" {
                crate::recycle::eligible(db, head.id)?;
                preview.summary = format!(
                    "Move {target} at version {base} to trash with a minimum retention of 30 days."
                );
            } else {
                crate::groups::require_regular(db, head.id)?;
                if sources::is_source(db, head.id)?
                    || current.archived == (action == "repository.archive")
                {
                    return Err(Error::Policy(
                        "Expected a hosted repository with a different archive state".into(),
                    ));
                }
                preview.summary = format!(
                    "{} {target} at version {base} without changing publication rules.",
                    if current.archived {
                        "Unarchive"
                    } else {
                        "Archive"
                    }
                );
            }
        }
        "template.create" if valid_repo(subject) && *base > 0 => {
            match Head::lookup(db, target) {
                Err(Error::NotFound) => (),
                Ok(_) => return Err(Error::Exists),
                Err(e) => return Err(e),
            }
            let template = standards::template(db, subject, *base)?;
            if template.retired {
                return Err(Error::Policy("Select an active template version".into()));
            }
            preview.digest = digest(&template.rules)?;
            preview.summary = format!(
                "Create empty repository {target} from {subject} version {base} with {} required paths.",
                template.rules.required_paths.len()
            );
        }
        "mirror.sync" if subject.is_empty() && *base > 0 => {
            let current = sources::load(db, Head::lookup(db, target)?.id)?;
            if current.input.mode != "mirror" {
                return Err(Error::Invalid("Expected a configured mirror".into()));
            }
            if current.version != *base {
                return Err(Error::Conflict(current.version));
            }
            preview.digest = digest(&current.input)?;
            preview.summary = format!(
                "Refresh mirror {target} at version {base} from its configured origin. New files and space requirements are unknown until apply."
            );
            let mut input = current.input;
            input.config.version = *base;
            source = Some(input);
        }
        "channel.promote" | "channel.rollback" if valid_repo(subject) => {
            let current = match releases::channel(db, target, None) {
                Ok(release) => {
                    preview.previous = release.bundle.name;
                    release.generation
                }
                Err(Error::NotFound) => 0,
                Err(e) => return Err(e),
            };
            if current != *base {
                return Err(Error::Conflict(current));
            }
            if action == "channel.rollback" {
                let earlier: bool = db
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM channel_history
                        WHERE name=?1 AND bundle=?2 AND generation<?3)",
                        params![target, subject, base],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                if !earlier {
                    return Err(Error::Invalid(
                        "Choose a bundle from an earlier channel generation".into(),
                    ));
                }
            }
            let bundle = releases::bundle(db, subject)?;
            let members = releases::check_pins(db, actor, &bundle.pins)?;
            let revisions = members
                .iter()
                .map(|&id| access::revision(db, id))
                .collect::<Result<Vec<_>>>()?;
            let checks = crate::gates::require(db, target, &bundle)?;
            preview.policy = if checks.policy == 0 {
                digest(&revisions)?
            } else {
                digest(&(revisions, checks))?
            };
            preview.digest = bundle.digest;
            preview.summary = format!(
                "Move channel {target} from generation {base} to bundle {subject} with {} pinned repositories.",
                members.len()
            );
        }
        _ => return Err(Error::Invalid("Invalid operation, subject or base".into())),
    }
    Ok((preview, source))
}

fn load(db: &Connection, actor: &Actor, id: &str) -> Result<OperationPlan> {
    access::require_admin(db, actor)?;
    let (requester, expires_at, preview, receipt) = db
        .query_row(
            "SELECT requester,expires_at,preview,receipt FROM operation_plans WHERE id=?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    Ok(OperationPlan {
        plan_id: id.to_owned(),
        requester,
        expires_at,
        preview: serde_json::from_str(&preview).map_err(storage)?,
        result: receipt
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(storage)?,
    })
}

fn check(db: &Connection, actor: &Actor, plan: &OperationPlan) -> Result<Option<SourceInput>> {
    if plan.result.is_some() {
        return Ok(None);
    }
    if db
        .query_row("SELECT unixepoch() >= ?1", [plan.expires_at], |r| {
            r.get::<_, bool>(0)
        })
        .map_err(storage)?
    {
        return Err(Error::Expired);
    }
    let (current, source) = inspect(db, actor, &plan.preview.input)?;
    if current != plan.preview {
        return Err(Error::Policy(
            "The reviewed state changed. Create a new plan.".into(),
        ));
    }
    Ok(source)
}

impl Operations for Database {
    fn operation_pending(&self) -> Result<Vec<OperationPlan>> {
        self.read(|db|{
            access::require_admin(db,&self.actor)?;
            let mut q=db.prepare_cached("SELECT id FROM operation_plans WHERE receipt IS NULL AND expires_at>unixepoch() ORDER BY expires_at,id LIMIT 100").map_err(storage)?;
            let ids=q.query_map([],|r|r.get::<_,String>(0)).map_err(storage)?.collect::<rusqlite::Result<Vec<_>>>().map_err(storage)?;
            ids.iter().map(|id|load(db,&self.actor,id)).collect()
        })
    }

    fn operation_reject(&self, id: &str) -> Result<OperationPlan> {
        self.write(|db| {
            let plan = load(db, &self.actor, id)?;
            if !matches!(self.actor, Actor::Session(_) | Actor::Development) {
                return Err(Error::Forbidden);
            }
            if plan.result.is_some() {
                return Err(Error::Policy("Operation already committed".into()));
            }
            // Reserve the request ID so a retry cannot silently recreate a rejected plan.
            db.execute(
                "UPDATE operation_plans SET expires_at=0 WHERE id=? AND receipt IS NULL",
                [id],
            )
            .map_err(storage)?;
            load(db, &self.actor, id)
        })
    }

    fn operation_preview(&self, input: &OperationInput) -> Result<OperationPreview> {
        self.read(|db| inspect(db, &self.actor, input).map(|(preview, _)| preview))
    }

    fn operation_save(&self, input: &OperationInput) -> Result<OperationPlan> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let requester = access::identify(db, &self.actor)?;
            if let Some(id) = db
                .query_row(
                    "SELECT id FROM operation_plans WHERE requester=?1 AND request_id=?2",
                    params![requester, input.request_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?
            {
                let existing = load(db, &self.actor, &id)?;
                if existing.preview.input != *input {
                    return Err(Error::Reused);
                }
                return Ok(existing);
            }
            let (preview, _) = inspect(db, &self.actor, input)?;
            let id: String = db
                .query_row(
                    "INSERT INTO operation_plans(id, requester, request_id, expires_at, preview)
                 VALUES('op-'||lower(hex(randomblob(16))),?1,?2,unixepoch()+3600,?3) RETURNING id",
                    params![
                        requester,
                        input.request_id,
                        serde_json::to_string(&preview).map_err(storage)?
                    ],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            load(db, &self.actor, &id)
        })
    }

    fn operation_plan(&self, id: &str) -> Result<OperationPlan> {
        self.read(|db| load(db, &self.actor, id))
    }

    fn operation_source(&self, id: &str) -> Result<Option<SourceInput>> {
        self.read(|db| check(db, &self.actor, &load(db, &self.actor, id)?))
    }

    fn operation_group(&self, id: &str) -> Result<Option<pkgpod_model::GroupInput>> {
        self.read(|db| {
            let plan = load(db, &self.actor, id)?;
            if plan.result.is_some() || plan.preview.input.action != "group.pin" {
                return Ok(None);
            }
            if !matches!(self.actor, Actor::Session(_) | Actor::Development) {
                return Err(Error::Forbidden);
            }
            check(db, &self.actor, &plan)?;
            reviewed::group_input(db, &self.actor, &plan.preview.input).map(Some)
        })
    }
    fn operation_publish_group(
        &self,
        id: &str,
        group: &pkgpod_model::Group,
        entries: &[pkgpod_model::Entry],
    ) -> Result<OperationPlan> {
        self.finish_operation(id, None, Some((group, entries)))
    }
    fn operation_apply(&self, id: &str, sync: Option<&PreparedSync>) -> Result<OperationPlan> {
        self.finish_operation(id, sync, None)
    }
}
impl Database {
    fn finish_operation(
        &self,
        id: &str,
        sync: Option<&PreparedSync>,
        publication: Option<(&pkgpod_model::Group, &[pkgpod_model::Entry])>,
    ) -> Result<OperationPlan> {
        // Hash potentially large manifests before taking the writer.
        let prepared = sync
            .map(|s| sources::describe(&s.input, &s.release, &s.files, &s.entries))
            .transpose()?;
        self.write(|db| {
            let plan = load(db, &self.actor, id)?;
            if plan.result.is_some() {
                return Ok(plan);
            }
            let expected = check(db, &self.actor, &plan)?;
            if expected.as_ref() != sync.map(|s| &s.input) {
                return Err(Error::Invalid("Unexpected mirror input".into()));
            }
            let input = &plan.preview.input;
            let actor = access::identify(db, &self.actor)?;
            if publication.is_some() != (input.action == "group.pin") {
                return Err(Error::Invalid("Unexpected group input".into()));
            }
            let version = match input.action.as_str() {
                "group.pin" => {
                    if !matches!(self.actor, Actor::Session(_) | Actor::Development) {
                        return Err(Error::Forbidden);
                    }
                    let (group, entries) = publication.ok_or(Error::NotFound)?;
                    if group.preview.input != reviewed::group_input(db, &self.actor, input)? {
                        return Err(Error::Policy(
                            "The group input changed. Review it again.".into(),
                        ));
                    }
                    crate::groups::publish_in(db, &self.actor, group, entries)?
                        .distribution
                        .config
                        .version
                }
                action if action.starts_with("repository.") => {
                    // Repository lifecycle plans are executed only by a signed-in administrator.
                    if !matches!(self.actor, Actor::Session(_) | Actor::Development) {
                        return Err(Error::Forbidden);
                    }
                    let name = &input.target;
                    match action {
                        "repository.branch"
                        | "repository.label"
                        | "repository.fixed"
                        | "repository.delete_file"
                        | "repository.merge" => reviewed::apply(self, db, input)?,
                        "repository.create" => sources::create(db, name)?.number,
                        "repository.fork" => {
                            sources::fork_snapshot(
                                db,
                                &self.actor,
                                &input.subject,
                                &pkgpod_model::ForkInput {
                                    name: name.clone(),
                                    version: input.base,
                                },
                            )?
                            .version
                        }
                        "repository.restore" => {
                            crate::recycle::recover(
                                db,
                                &self.actor,
                                name,
                                &pkgpod_model::RecoverInput { id: input.base },
                            )?
                            .head
                        }
                        "repository.trash" => {
                            crate::recycle::move_to_trash(
                                db,
                                name,
                                &Head::lookup(db, name)?,
                                30,
                                &actor,
                            )?
                            .version
                        }
                        "repository.archive" | "repository.unarchive" => {
                            let saved = standards::settings(db, Head::lookup(db, name)?.id)?;
                            standards::save_settings(
                                db,
                                &self.actor,
                                name,
                                &pkgpod_model::SettingsInput {
                                    base: saved.revision,
                                    archived: action == "repository.archive",
                                    rules: saved.rules,
                                },
                            )?;
                            input.base
                        }
                        _ => return Err(Error::Forbidden),
                    }
                }
                "template.create" => {
                    standards::create(
                        db,
                        &self.actor,
                        &TemplateCreate {
                            name: input.target.clone(),
                            template: input.subject.clone(),
                            version: input.base,
                        },
                    )?
                    .head
                }
                "channel.promote" | "channel.rollback" => {
                    releases::promote(
                        db,
                        &self.actor,
                        &input.target,
                        &Promotion {
                            bundle: input.subject.clone(),
                            base: input.base,
                        },
                    )?
                    .generation
                }
                "mirror.sync" => {
                    let (s, manifest) = sync.zip(prepared).ok_or(Error::NotFound)?;
                    sources::commit_sync(
                        db, &actor, &s.input, &s.release, &s.files, &s.entries, manifest,
                    )?
                    .version
                }
                _ => return Err(Error::Invalid("Unsupported operation".into())),
            };
            let receipt = OperationResult {
                actor,
                version,
                applied_at: db
                    .query_row("SELECT unixepoch()", [], |r| r.get(0))
                    .map_err(storage)?,
            };
            db.execute(
                "UPDATE operation_plans SET receipt=?1 WHERE id=?2",
                params![serde_json::to_string(&receipt).map_err(storage)?, id],
            )
            .map_err(storage)?;
            load(db, &self.actor, id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::{PublishRules, Repository, Standards, TemplateInput};

    #[test]
    fn creation_and_receipt_are_atomic_and_retries_survive_expiry() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("db");
        let catalog = Database::open(&path).unwrap();
        catalog
            .define_template(&TemplateInput {
                name: "basic".into(),
                base: 0,
                description: "Empty project".into(),
                rules: PublishRules {
                    max_file_bytes: 0,
                    immutable: false,
                    required_paths: vec![],
                },
            })
            .unwrap();
        let mut input = OperationInput {
            action: "template.create".into(),
            target: "docs".into(),
            base: 1,
            subject: "basic".into(),
            request_id: "first".into(),
        };
        let db = Connection::open(&path).unwrap();
        let preview = catalog.operation_preview(&input).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM operation_plans", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            0
        );
        let plan = catalog.operation_save(&input).unwrap();
        assert_eq!(plan.preview, preview);
        db.execute_batch(
            "CREATE TRIGGER interrupt BEFORE UPDATE ON operation_plans
                        BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
        assert!(catalog.operation_apply(&plan.plan_id, None).is_err());
        assert!(catalog.repos().unwrap().is_empty());
        assert_eq!(catalog.operation_plan(&plan.plan_id).unwrap(), plan);
        db.execute_batch("DROP TRIGGER interrupt").unwrap();
        let applied = catalog.operation_apply(&plan.plan_id, None).unwrap();
        assert_eq!(applied.result.as_ref().unwrap().version, 0);
        input.target = "another".into();
        input.request_id = "second".into();
        let other = catalog.operation_save(&input).unwrap();
        drop(catalog);
        db.execute_batch("UPDATE operation_plans SET expires_at=0")
            .unwrap();
        let catalog = Database::open(path).unwrap();
        assert!(matches!(
            catalog.operation_apply(&other.plan_id, None),
            Err(Error::Expired)
        ));
        assert_eq!(
            catalog.operation_apply(&plan.plan_id, None).unwrap().result,
            applied.result
        );
        assert_eq!(catalog.repos().unwrap().len(), 1);
    }
}
