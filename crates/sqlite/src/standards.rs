// SPDX-License-Identifier: AGPL-3.0-only
//! Hosted repository templates and policy enforcement. A settings revision
//! is independent of the content version and the rollback approval policy.
use std::collections::HashSet;

use crate::{Database, Head, access, groups, sources, storage};
use pkgpod_model::{
    Actor, Error, PublishRules, Repo, Result, Settings, SettingsInput, Standards, Template,
    TemplateCreate, TemplateInput, valid_path, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub(super) fn validate(rules: &PublishRules) -> Result<String> {
    let mut paths = HashSet::new();
    if rules.max_file_bytes > i64::MAX as u64
        || rules.required_paths.len() > 32
        || rules
            .required_paths
            .iter()
            .any(|path| !valid_path(path) || !paths.insert(path))
    {
        return Err(Error::Invalid(
            "expected a supported size limit and up to 32 distinct relative paths".into(),
        ));
    }
    serde_json::to_string(rules).map_err(storage)
}

fn decode(row: &Row<'_>, column: usize) -> rusqlite::Result<PublishRules> {
    let json: String = row.get(column)?;
    serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

const TEMPLATES: &str = "
SELECT t.name,t.version,t.description,t.rules,t.retired,
       (SELECT count(*) FROM repository_settings s
        WHERE s.template=t.name AND s.template_version=t.version)
FROM repository_templates t";

fn template_row(row: &Row<'_>) -> rusqlite::Result<Template> {
    Ok(Template {
        name: row.get(0)?,
        version: row.get(1)?,
        description: row.get(2)?,
        rules: decode(row, 3)?,
        retired: row.get(4)?,
        uses: row.get(5)?,
    })
}

pub(super) fn template(db: &Connection, name: &str, version: u64) -> Result<Template> {
    if version == 0 || version > i64::MAX as u64 {
        return Err(Error::NotFound);
    }
    db.query_row(
        &format!("{TEMPLATES} WHERE t.name=?1 AND t.version=?2"),
        params![name, version],
        template_row,
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}

fn hosted(db: &Connection, actor: &Actor, name: &str, manage: bool) -> Result<i64> {
    let (head, rights) = Head::authorized(db, actor, name)?;
    groups::require_regular(db, head.id)?;
    if (manage && !rights.manage) || sources::is_source(db, head.id)? {
        return Err(Error::Forbidden);
    }
    Ok(head.id)
}

pub(super) fn settings(db: &Connection, repo: i64) -> Result<Settings> {
    let saved = db
        .query_row(
            "SELECT revision,archived,rules,coalesce(template,''),coalesce(template_version,0)
         FROM repository_settings WHERE repo=?1",
            [repo],
            |r| {
                Ok(Settings {
                    revision: r.get(0)?,
                    archived: r.get(1)?,
                    rules: decode(r, 2)?,
                    template: r.get(3)?,
                    template_version: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(storage)?;
    Ok(saved.unwrap_or_else(|| Settings {
        revision: 0,
        archived: false,
        template: String::new(),
        template_version: 0,
        rules: PublishRules {
            max_file_bytes: 0,
            immutable: false,
            required_paths: vec![],
        },
    }))
}

impl Standards for Database {
    fn templates(&self) -> Result<Vec<Template>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            db.prepare_cached(&format!("{TEMPLATES} ORDER BY t.name,t.version DESC"))
                .map_err(storage)?
                .query_map([], template_row)
                .map_err(storage)?
                .collect::<rusqlite::Result<_>>()
                .map_err(storage)
        })
    }

    fn define_template(&self, input: &TemplateInput) -> Result<Template> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            if !valid_repo(&input.name)
                || input.description.trim().is_empty()
                || input.description.len() > 512
            {
                return Err(Error::Invalid(
                    "expected a template name and a description of 1 to 512 bytes".into(),
                ));
            }
            let rules = validate(&input.rules)?;
            let current: u64 = db
                .query_row(
                    "SELECT coalesce(max(version),0) FROM repository_templates WHERE name=?1",
                    [&input.name],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if current != input.base {
                return Err(Error::Conflict(current));
            }
            db.execute(
                "INSERT INTO repository_templates(name,version,description,rules)
                 VALUES(?1,?2,?3,?4)",
                params![input.name, current + 1, input.description, rules],
            )
            .map_err(storage)?;
            template(db, &input.name, current + 1)
        })
    }

    fn retire_template(&self, name: &str, version: u64) -> Result<Template> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let mut saved = template(db, name, version)?;
            if !saved.retired {
                db.execute(
                    "UPDATE repository_templates SET retired=1 WHERE name=?1 AND version=?2",
                    params![name, version],
                )
                .map_err(storage)?;
                saved.retired = true;
            }
            Ok(saved)
        })
    }

    fn create_from_template(&self, input: &TemplateCreate) -> Result<Repo> {
        self.write(|db| create(db, &self.actor, input))
    }

    fn settings(&self, repo: &str) -> Result<Settings> {
        self.read(|db| settings(db, hosted(db, &self.actor, repo, false)?))
    }

    fn set_settings(&self, repo: &str, input: &SettingsInput) -> Result<Settings> {
        self.write(|db| save_settings(db, &self.actor, repo, input))
    }
}

fn active(archived: bool) -> Result<()> {
    if archived {
        return Err(Error::Policy(
            "Unarchive this repository before changing its content or distribution".into(),
        ));
    }
    Ok(())
}

pub(super) fn require_active(db: &Connection, repo: i64) -> Result<()> {
    let archived = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_settings WHERE repo=?1 AND archived=1)",
            [repo],
            |r| r.get(0),
        )
        .map_err(storage)?;
    active(archived)
}

/// Check the writer's pending tree before recording any job, event or
/// snapshot. Unchanged files are not resized or revalidated retroactively.
pub(super) fn check_publication(db: &Connection, repo: i64) -> Result<()> {
    let policy = settings(db, repo)?;
    active(policy.archived)?;
    let rules = policy.rules;
    if rules.max_file_bytes != 0 {
        let large: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pending WHERE size>?1)",
                [rules.max_file_bytes],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if large {
            return Err(Error::Policy(format!(
                "Limit each new or changed file to {} bytes",
                rules.max_file_bytes
            )));
        }
    }
    if rules.immutable {
        let modified: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pending p JOIN working_entries e ON e.path=p.path
             WHERE e.repo=?1 AND e.sha256 IS NOT NULL
               AND (p.sha256 IS NOT e.sha256 OR p.size IS NOT e.size))",
                [repo],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if modified {
            return Err(Error::Policy(
                "Existing files are immutable. Publish changes under new paths".into(),
            ));
        }
    }
    if !rules.required_paths.is_empty() {
        // A pending tombstone shadows a live path. Only absence of a pending
        // row allows a path from the current version to carry forward.
        let mut exists = db
            .prepare_cached(
                "SELECT coalesce(
                (SELECT sha256 IS NOT NULL FROM pending WHERE path=?1),
                (SELECT sha256 IS NOT NULL FROM working_entries
                 WHERE repo=?2 AND path=?1),
                0)",
            )
            .map_err(storage)?;
        for path in rules.required_paths {
            let present: bool = exists
                .query_row(params![path, repo], |r| r.get(0))
                .map_err(storage)?;
            if !present {
                return Err(Error::Policy(format!(
                    "Include the required file {path} in the resulting snapshot"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn create(db: &Connection, actor: &Actor, input: &TemplateCreate) -> Result<Repo> {
    access::require_admin(db, actor)?;
    if !valid_repo(&input.name) {
        return Err(Error::Invalid("invalid repository name".into()));
    }
    let base = template(db, &input.template, input.version)?;
    if base.retired {
        return Err(Error::Policy("Select an active template version".into()));
    }
    let repo: i64 = db
        .query_row(
            "INSERT INTO repositories(name) VALUES(?1)
                 ON CONFLICT(name) DO NOTHING RETURNING id",
            [&input.name],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::Exists)?;
    db.execute(
        "INSERT INTO repository_settings
                     (repo,revision,archived,rules,template,template_version)
                 SELECT ?1,1,0,rules,name,version FROM repository_templates
                 WHERE name=?2 AND version=?3",
        params![repo, base.name, base.version],
    )
    .map_err(storage)?;
    Ok(Repo {
        name: input.name.clone(),
        head: 0,
        group: false,
    })
}

pub(super) fn save_settings(
    db: &Connection,
    actor: &Actor,
    repo: &str,
    input: &SettingsInput,
) -> Result<Settings> {
    let id = hosted(db, actor, repo, true)?;
    let rules = validate(&input.rules)?;
    let saved = settings(db, id)?;
    let current = saved.revision;
    if input.base != current {
        return Err(Error::Conflict(current));
    }
    if saved.rules.immutable
        && !input.rules.immutable
        && !access::effective(db, actor, id)?.unprotect
    {
        return Err(Error::Forbidden);
    }
    db.execute(
        "INSERT INTO repository_settings(repo,revision,archived,rules) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(repo) DO UPDATE SET revision=excluded.revision,
                 archived=excluded.archived,rules=excluded.rules",
        params![id, current + 1, input.archived, rules],
    )
    .map_err(storage)?;
    settings(db, id)
}
