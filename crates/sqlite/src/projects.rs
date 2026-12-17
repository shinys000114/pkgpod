// SPDX-License-Identifier: AGPL-3.0-only
//! Commit empty repositories and project bindings together. Group indexing
//! happens outside the transaction and is retried independently by name.
use crate::{Database, Head, access, groups, storage};
use pkgpod_model::{
    Entry, Error, Group, GroupInput, ProjectBinding, ProjectEdit, ProjectInput, ProjectPlan,
    ProjectView, Projects, Result, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeSet, HashSet};

// The submitted plan stays immutable. Keep a separate list of group
// preparation failures alongside it, without retaining error bodies or URLs.
#[derive(serde::Serialize, serde::Deserialize)]
struct SavedPlan {
    input: ProjectInput,
    bindings: Vec<ProjectBinding>,
    #[serde(default)]
    failed: BTreeSet<String>,
}

fn invalid(text: impl Into<String>) -> Error {
    Error::Invalid(text.into())
}
fn labels(project: &str, environment: &str) -> Result<()> {
    if project.trim().is_empty()
        || project.len() > 128
        || environment.len() > 64
        || project
            .chars()
            .chain(environment.chars())
            .any(char::is_control)
    {
        return Err(invalid(
            "Supply a project name and optional environment without control characters",
        ));
    }
    Ok(())
}

fn inspect(db: &Connection, input: &ProjectInput) -> Result<ProjectPlan> {
    labels(&input.project, &input.environment)?;
    if !valid_repo(&input.id) || !(1..=64).contains(&input.targets.len()) {
        return Err(invalid("Choose a project ID and 1–64 targets"));
    }
    let mut names = HashSet::new();
    let mut bindings = Vec::new();
    for target in &input.targets {
        let name = &target.name;
        if !valid_repo(name)
            || !names.insert(name)
            || !matches!(
                target.kind.as_str(),
                "hosted" | "proxy" | "mirror" | "group"
            )
        {
            return Err(invalid(format!("Invalid or duplicate target {name}")));
        }
        if target.action == "exclude" {
            continue;
        }
        let group = target.kind == "group";
        if group && target.action == "create" {
            let mut members = HashSet::new();
            if !(2..=32).contains(&target.members.len())
                || target.members.iter().any(|m| {
                    !members.insert(m)
                        || !input.targets.iter().any(|t| {
                            &t.name == m
                                && t.action != "exclude"
                                && t.kind != "group"
                                && t.format == target.format
                        })
                })
            {
                return Err(invalid(format!(
                    "{name} needs 2–32 distinct included non-group members of the same format"
                )));
            }
        } else if !target.members.is_empty() {
            return Err(invalid("Only new groups take members"));
        }
        let mut binding = ProjectBinding {
            name: name.clone(),
            repo_id: 0,
            version: 0,
            state: "create".into(),
        };
        match target.action.as_str() {
            "create" => {
                if !group && target.kind != "hosted" {
                    return Err(invalid(
                        "Create an upstream separately and link its verified repository",
                    ));
                }
                let occupied: bool = db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM repositories WHERE name=?1)
                   OR EXISTS(SELECT 1 FROM project_targets t JOIN project_views v ON v.id=t.project
                       WHERE t.name=?1 AND t.repo IS NULL AND NOT v.closed)",
                        [name],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                if occupied {
                    return Err(invalid(format!(
                        "{name} already exists or is planned. Review an explicit link"
                    )));
                }
                if group {
                    binding.state = "pending_group".into();
                }
            }
            "link" => {
                let (id, version, kind, format, protected): (
                    u64,
                    u64,
                    String,
                    Option<String>,
                    bool,
                ) = db
                    .query_row(
                        "SELECT r.id, r.head,
                            CASE WHEN r.is_group THEN 'group' ELSE coalesce(s.mode,'hosted') END,
                            json_extract(d.config,'$.format'), r.approval_required
                         FROM repositories r
                         LEFT JOIN sources s ON s.repo=r.id
                         LEFT JOIN releases d ON d.repo=r.id AND d.active
                         WHERE r.name=?1 AND NOT EXISTS(SELECT 1 FROM trash WHERE repo=r.id AND restored_at IS NULL)",
                        [name],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()
                    .map_err(storage)?
                    .ok_or_else(|| invalid(format!("Missing link target {name}")))?;
                if target.kind != kind || format.is_some_and(|f| f != target.format) {
                    return Err(invalid(format!(
                        "Incompatible repository kind or active format for {name}"
                    )));
                }
                if protected
                    && input
                        .targets
                        .iter()
                        .any(|t| t.action == "create" && t.members.contains(name))
                {
                    return Err(invalid(format!("Member {name} requires approval")));
                }
                binding.repo_id = id;
                binding.version = version;
                binding.state = "link".into();
            }
            _ => return Err(invalid("Choose create, link or exclude")),
        }
        bindings.push(binding);
    }
    if bindings.is_empty() {
        return Err(invalid("Include at least one target"));
    }
    Ok(ProjectPlan {
        input: input.clone(),
        bindings,
    })
}

fn load(db: &Connection, id: &str) -> Result<ProjectView> {
    let (plan, project, environment, revision, closed): (String, _, _, _, _) = db
        .query_row(
            "SELECT plan,project,environment,revision,closed FROM project_views WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let SavedPlan {
        input,
        bindings,
        failed,
    } = serde_json::from_str(&plan).map_err(storage)?;
    let plan = ProjectPlan { input, bindings };
    let bindings = db
        .prepare_cached(
            "SELECT t.name, coalesce(t.repo,0), coalesce(r.head,0), coalesce(o.archived,0)
         FROM project_targets t LEFT JOIN repositories r ON r.id=t.repo
         LEFT JOIN repository_settings o ON o.repo=t.repo WHERE t.project=?1 ORDER BY t.name",
        )
        .map_err(storage)?
        .query_map([id], |r| {
            let name = r.get::<_, String>(0)?;
            let repo_id = r.get(1)?;
            let state = if repo_id == 0 {
                if failed.contains(&name) {
                    "failed_group"
                } else {
                    "pending_group"
                }
            } else if r.get::<_, bool>(3)? {
                "archived"
            } else {
                "ready"
            };
            Ok(ProjectBinding {
                name,
                repo_id,
                version: r.get(2)?,
                state: state.into(),
            })
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)?;
    Ok(ProjectView {
        plan,
        project,
        environment,
        revision,
        closed,
        bindings,
    })
}

fn check_group(db: &Connection, id: &str, input: &GroupInput) -> Result<Option<ProjectView>> {
    let view = load(db, id)?;
    if view.closed {
        return Err(invalid("This project view is closed"));
    }
    let target = view
        .plan
        .input
        .targets
        .iter()
        .find(|t| t.name == input.name && t.kind == "group" && t.action == "create")
        .ok_or_else(|| invalid("Expected a planned group"))?;
    let members: HashSet<_> = input.members.iter().map(|m| m.repo.as_str()).collect();
    if input.config.version != 0
        || input.config.format != target.format
        || members.len() != target.members.len()
        || input.members.len() != members.len()
        || target.members.iter().any(|n| !members.contains(n.as_str()))
    {
        return Err(invalid(
            "Group format or members differ from the recorded project",
        ));
    }
    let bound = view
        .bindings
        .iter()
        .find(|b| b.name == input.name)
        .ok_or(Error::NotFound)?;
    if bound.repo_id != 0 {
        let prior = groups::load(db, bound.repo_id as i64, 1)?;
        if groups::canonical(input) != groups::canonical(&prior.preview.input) {
            return Err(Error::Reused);
        }
        return Ok(Some(view));
    }
    if db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM repositories WHERE name=?1)",
            [&input.name],
            |r| r.get::<_, bool>(0),
        )
        .map_err(storage)?
    {
        return Err(Error::Exists);
    }
    for member in &input.members {
        let head = Head::lookup(db, &member.repo)?;
        if member.version == 0
            || !view
                .bindings
                .iter()
                .any(|b| b.name == member.repo && b.repo_id == head.id as u64)
        {
            return Err(invalid("Pin the original project members by version"));
        }
        head.resolve(db, Some(member.version))?;
    }
    Ok(None)
}

impl Projects for Database {
    fn projects(&self) -> Result<Vec<ProjectView>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let ids = db
                .prepare_cached("SELECT id FROM project_views ORDER BY project,environment,id")
                .map_err(storage)?
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(storage)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(storage)?;
            ids.iter().map(|id| load(db, id)).collect()
        })
    }
    fn project(&self, id: &str) -> Result<ProjectView> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            load(db, id)
        })
    }
    fn project_preview(&self, input: &ProjectInput) -> Result<ProjectPlan> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            match load(db, &input.id) {
                Ok(view) if &view.plan.input == input => Ok(view.plan),
                Ok(_) => Err(Error::Reused),
                Err(Error::NotFound) => inspect(db, input),
                Err(e) => Err(e),
            }
        })
    }
    fn project_apply(&self, plan: &ProjectPlan) -> Result<ProjectView> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let input = &plan.input;
            let id = &input.id;
            match load(db, id) {
                Ok(view) if &view.plan == plan => return Ok(view),
                Ok(_) => return Err(Error::Reused),
                Err(Error::NotFound) => (),
                Err(e) => return Err(e),
            }
            if &inspect(db, input)? != plan {
                return Err(Error::Policy(
                    "Project targets changed. Preview again.".into(),
                ));
            }
            db.execute(
                "INSERT INTO project_views(id,project,environment,plan) VALUES(?1,?2,?3,?4)",
                params![
                    id,
                    input.project,
                    input.environment,
                    serde_json::to_string(plan).map_err(storage)?
                ],
            )
            .map_err(storage)?;
            for b in &plan.bindings {
                let repo: Option<u64> = match b.state.as_str() {
                    "link" => Some(b.repo_id),
                    "pending_group" => None,
                    _ => Some(
                        db.query_row(
                            "INSERT INTO repositories(name) VALUES(?1) RETURNING id",
                            [&b.name],
                            |r| r.get(0),
                        )
                        .map_err(storage)?,
                    ),
                };
                db.execute(
                    "INSERT INTO project_targets(project,name,repo) VALUES(?1,?2,?3)",
                    params![id, b.name, repo],
                )
                .map_err(storage)?;
            }
            load(db, id)
        })
    }
    fn project_edit(&self, id: &str, edit: &ProjectEdit) -> Result<ProjectView> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            labels(&edit.project, &edit.environment)?;
            let current = load(db, id)?;
            if current.revision != edit.base {
                return Err(Error::Conflict(current.revision));
            }
            if !edit.closed && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM project_targets p JOIN trash t ON p.repo=t.repo
                 WHERE p.project=?1 AND t.restored_at IS NULL)",[id],|r|r.get::<_,bool>(0)).map_err(storage)? {
                return Err(Error::Policy("Restore discarded repositories before reopening this project".into()))
            }
            db.execute(
                "UPDATE project_views SET project=?2, environment=?3, closed=?4,
                 revision=revision+1 WHERE id=?1",
                params![id, edit.project, edit.environment, edit.closed],
            )
            .map_err(storage)?;
            load(db, id)
        })
    }
    fn project_failed(&self, id: &str, name: &str) -> Result<()> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let view = load(db, id)?;
            if !view.closed
                && view
                    .bindings
                    .iter()
                    .any(|b| b.name == name && b.state == "pending_group")
            {
                let mut failed: BTreeSet<_> = view
                    .bindings
                    .into_iter()
                    .filter(|b| b.state == "failed_group")
                    .map(|b| b.name)
                    .collect();
                failed.insert(name.to_owned());
                let saved = SavedPlan {
                    input: view.plan.input,
                    bindings: view.plan.bindings,
                    failed,
                };
                db.execute(
                    "UPDATE project_views SET plan=?2 WHERE id=?1",
                    params![id, serde_json::to_string(&saved).map_err(storage)?],
                )
                .map_err(storage)?;
            }
            Ok(())
        })
    }
    fn project_group(&self, id: &str, input: &GroupInput) -> Result<Option<ProjectView>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            check_group(db, id, input)
        })
    }
    fn project_finish(&self, id: &str, group: &Group, entries: &[Entry]) -> Result<ProjectView> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let input = &group.preview.input;
            if let Some(view) = check_group(db, id, input)? {
                return Ok(view);
            }
            groups::publish_in(db, &self.actor, group, entries)?;
            let head = Head::lookup(db, &input.name)?;
            db.execute(
                "UPDATE project_targets SET repo=?3 WHERE project=?1 AND name=?2",
                params![id, input.name, head.id],
            )
            .map_err(storage)?;
            load(db, id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::{PROJECT_CATALOG, ProjectCatalog, Repository};

    #[test]
    fn batch_failure_rolls_back_bindings_repositories_and_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("catalog.sqlite")).unwrap();
        let catalog: ProjectCatalog = serde_json::from_str(PROJECT_CATALOG).unwrap();
        let plan = db.project_preview(&catalog.examples[1]).unwrap();
        db.pool
            .writer
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_project BEFORE INSERT ON main.project_targets
             WHEN new.name='pkgpod-rpm' BEGIN SELECT RAISE(ABORT,'stop'); END;",
            )
            .unwrap();
        assert!(db.project_apply(&plan).is_err());
        assert!(db.repos().unwrap().is_empty());
        assert!(db.projects().unwrap().is_empty());
        db.pool
            .writer
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_project")
            .unwrap();
        let applied = db.project_apply(&plan).unwrap();
        assert_eq!(applied.bindings.len(), 4);
        assert_eq!(applied, db.project_apply(&plan).unwrap());
        assert_eq!(db.repos().unwrap().len(), 4);
    }
}
