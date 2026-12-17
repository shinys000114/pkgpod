// SPDX-License-Identifier: AGPL-3.0-only
//! The installation ID selects a reviewed GitHub inventory. A refresh can
//! withdraw targets automatically, but can never add a new target or feature.
use super::{Database, Head, access, groups, sources, standards, storage};
use pkgpod_model::{
    Error, GithubApps, GithubConnection, GithubInventory, GithubRefresh, GithubReport,
    GithubSelection, GithubTarget, Result, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;

fn number(n: u64) -> bool {
    (1..=9_007_199_254_740_991).contains(&n)
}

fn validate(input: &mut GithubInventory) -> Result<()> {
    input.account.make_ascii_lowercase();
    if !number(input.installation)
        || !number(input.app_id)
        || !number(input.bot_id)
        || !valid_repo(&input.account)
        || input.repositories.len() > 1000
        || !matches!(input.state.as_str(), "active" | "suspended" | "removed")
        || (input.state == "removed" && !input.repositories.is_empty())
    {
        return Err(Error::Invalid(
            "Invalid GitHub installation or inventory".into(),
        ));
    }
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for repo in &mut input.repositories {
        repo.full_name.make_ascii_lowercase();
        let valid = repo.full_name.split_once('/').is_some_and(|(owner, name)| {
            owner == input.account
                && (1..=100).contains(&name.len())
                && !matches!(name, "." | "..")
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        });
        if !valid
            || !number(repo.id)
            || !ids.insert(repo.id)
            || !names.insert(repo.full_name.clone())
        {
            return Err(Error::Invalid(
                "Expected distinct repositories owned by this account".into(),
            ));
        }
    }
    input.repositories.sort_by_key(|r| r.id);
    Ok(())
}

fn available(db: &Connection, name: &str) -> Result<bool> {
    let head = match Head::lookup(db, name) {
        Err(Error::NotFound) => return Ok(false),
        other => other?,
    };
    Ok(!groups::is_group(db, head.id)?
        && !sources::is_source(db, head.id)?
        && !standards::settings(db, head.id)?.archived)
}

fn current(db: &Connection, id: u64, base: Option<u64>) -> Result<Option<GithubConnection>> {
    if !number(id) {
        return Err(Error::Invalid("Expected an installation ID".into()));
    }
    let raw: Option<String> = db
        .query_row(
            "SELECT connection FROM github_apps WHERE installation=?1",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    let view: Option<GithubConnection> = raw
        .map(|text| serde_json::from_str(&text))
        .transpose()
        .map_err(storage)?;
    let revision = view.as_ref().map_or(0, |view| view.revision);
    if base.is_some_and(|expected| revision != expected) {
        return Err(Error::Conflict(revision));
    }
    Ok(view)
}

fn annotate(db: &Connection, mut view: GithubConnection) -> Result<GithubConnection> {
    view.unavailable.clear();
    for target in &view.targets {
        if !available(db, &target.pkgpod)? && !view.unavailable.contains(&target.pkgpod) {
            view.unavailable.push(target.pkgpod.clone());
        }
    }
    Ok(view)
}

fn now(db: &Connection) -> Result<i64> {
    db.query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(storage)
}

fn save(
    db: &Connection,
    mut view: GithubConnection,
    actor: Option<String>,
) -> Result<GithubConnection> {
    if let Some(actor) = actor {
        view.actor = actor;
        view.updated_at = now(db)?;
        view.revision += 1;
    }
    db.execute(
        "INSERT INTO github_apps(installation,connection) VALUES(?1,?2)
         ON CONFLICT(installation) DO UPDATE SET connection=excluded.connection",
        params![
            view.inventory.installation,
            serde_json::to_string(&view).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    annotate(db, view)
}

fn select(db: &Connection, mut input: GithubSelection, view: &mut GithubConnection) -> Result<()> {
    if input.enabled && (view.inventory.state != "active" || input.targets.is_empty()) {
        return Err(Error::Invalid(
            "Select targets from an active installation".into(),
        ));
    }
    let mut ids = HashSet::new();
    for target in &mut input.targets {
        let features = &mut target.features;
        features.sort();
        if !number(target.workflow_id)
            || !valid_repo(&target.pkgpod)
            || !view
                .inventory
                .repositories
                .iter()
                .any(|r| r.id == target.repository_id)
            || !ids.insert(target.repository_id)
            || features.is_empty()
            || features.windows(2).any(|w| w[0] == w[1])
            || features.iter().any(|f| {
                !matches!(
                    f.as_str(),
                    "checks"
                        | "comment"
                        | "release"
                        | "candidate"
                        | "branch"
                        | "environment"
                        | "deployment"
                )
            })
            || (features.iter().any(|f| f == "comment") && !features.iter().any(|f| f == "checks"))
        {
            return Err(Error::Invalid(
                "Invalid target, workflow or feature selection".into(),
            ));
        }
        if input.enabled && !available(db, &target.pkgpod)? {
            return Err(Error::Policy("Select an active hosted repository".into()));
        }
    }
    input.targets.sort_by_key(|t| t.repository_id);
    retain(view, &input.targets);
    view.enabled = input.enabled;
    view.targets = input.targets;
    Ok(())
}

fn retain(view: &mut GithubConnection, targets: &[GithubTarget]) {
    view.statuses.retain(|status| {
        targets.iter().any(|target| {
            status.repository_id == target.repository_id && view.targets.contains(target)
        })
    });
    if view.statuses.is_empty() {
        view.reported_at = None;
    }
}

impl GithubApps for Database {
    fn github_apps(&self) -> Result<Vec<GithubConnection>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            db.prepare("SELECT connection FROM github_apps ORDER BY installation")
                .map_err(storage)?
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(storage)?
                .map(|row| {
                    annotate(
                        db,
                        serde_json::from_str(&row.map_err(storage)?).map_err(storage)?,
                    )
                })
                .collect()
        })
    }

    fn github_refresh(&self, mut input: GithubRefresh) -> Result<GithubConnection> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            validate(&mut input.inventory)?;
            let fresh = input.inventory;
            let mut view = if let Some(mut old) = current(db, fresh.installation, Some(input.base))?
            {
                if old.inventory.app_id != fresh.app_id
                    || old.inventory.bot_id != fresh.bot_id
                    || old.inventory.account != fresh.account
                    || old.inventory.state == "removed"
                {
                    return Err(Error::Policy("Installation identity is fixed".into()));
                }
                let mut targets = old.targets.clone();
                targets.retain(|target| {
                    fresh.repositories.iter().any(|repo| {
                        repo.id == target.repository_id && old.inventory.repositories.contains(repo)
                    })
                });
                retain(&mut old, &targets);
                old.targets = targets;
                old.inventory = fresh;
                old
            } else {
                GithubConnection {
                    revision: 0,
                    inventory: fresh,
                    enabled: false,
                    targets: vec![],
                    statuses: vec![],
                    unavailable: vec![],
                    updated_at: 0,
                    reported_at: None,
                    actor: String::new(),
                }
            };
            if view.inventory.state != "active" || view.targets.is_empty() {
                view.enabled = false;
            }
            save(db, view, Some(access::identify(db, &self.actor)?))
        })
    }

    fn github_select(&self, input: GithubSelection) -> Result<GithubConnection> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let mut view =
                current(db, input.installation, Some(input.base))?.ok_or(Error::NotFound)?;
            select(db, input, &mut view)?;
            save(db, view, Some(access::identify(db, &self.actor)?))
        })
    }

    fn github_report(&self, input: GithubReport) -> Result<GithubConnection> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let view = current(db, input.installation, Some(input.base))?.ok_or(Error::NotFound)?;
            apply_report(db, view, input)
        })
    }

    fn github_link(
        &self,
        repo: &str,
        installation: u64,
        repository: u64,
        report: Option<GithubReport>,
    ) -> Result<GithubConnection> {
        let writes = report.is_some();
        let action = move |db: &Connection| {
            let (_, rights) = Head::authorized(db, &self.actor, repo)?;
            if !rights.publish || !available(db, repo)? {
                return Err(Error::Forbidden);
            }
            let mut view = current(db, installation, report.as_ref().map(|r| r.base))?
                .ok_or(Error::NotFound)?;
            if !view
                .targets
                .iter()
                .any(|t| t.repository_id == repository && t.pkgpod == repo)
            {
                return Err(Error::NotFound);
            }
            if let Some(input) = report {
                if input.installation != installation
                    || input.updates.iter().any(|u| u.repository_id != repository)
                {
                    return Err(Error::Forbidden);
                }
                view = apply_report(db, view, input)?;
            }
            // A repository-scoped publisher sees only the matching project.
            view.targets.retain(|t| t.repository_id == repository);
            view.inventory.repositories.retain(|r| r.id == repository);
            view.statuses.retain(|s| s.repository_id == repository);
            view.actor.clear();
            view.unavailable.clear();
            if view.statuses.is_empty() {
                view.reported_at = None;
            }
            Ok(view)
        };
        if writes {
            self.write(action)
        } else {
            self.read(action)
        }
    }
}

fn apply_report(
    db: &Connection,
    mut view: GithubConnection,
    input: GithubReport,
) -> Result<GithubConnection> {
    if !view.enabled || !(1..=1000).contains(&input.updates.len()) {
        return Err(Error::Policy(
            "Expected reports for an enabled installation".into(),
        ));
    }
    let mut changed = false;
    for update in input.updates {
        let Some(target) = view
            .targets
            .iter()
            .find(|t| t.repository_id == update.repository_id)
        else {
            return Err(Error::NotFound);
        };
        if !target.features.contains(&update.feature)
            || !number(update.sequence)
            || !matches!(
                update.state.as_str(),
                "ok" | "queued"
                    | "failed"
                    | "blocked"
                    | "rate-limited"
                    | "transport-error"
                    | "pending"
            )
            || !available(db, &target.pkgpod)?
        {
            return Err(Error::Invalid("Unexpected synchronization report".into()));
        }
        if let Some(previous) = view
            .statuses
            .iter_mut()
            .find(|s| s.repository_id == update.repository_id && s.feature == update.feature)
        {
            if previous.sequence > update.sequence || *previous == update {
                continue;
            }
            if previous.sequence == update.sequence {
                return Err(Error::Reused);
            }
            *previous = update;
        } else {
            view.statuses.push(update);
        }
        changed = true;
    }
    if changed {
        view.reported_at = Some(now(db)?);
        save(db, view, None)
    } else {
        annotate(db, view)
    }
}
