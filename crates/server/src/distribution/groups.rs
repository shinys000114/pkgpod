// SPDX-License-Identifier: AGPL-3.0-only
//! Resolve immutable member snapshots before signing. Publishing repeats the
//! preview from pinned inputs, never accepting client-supplied selections.
use super::{Service, admin, guide, prepare, registry, select};
use crate::{
    Params, Payload, body,
    error::{ApiError, ApiResult, bad, internal},
    params,
};
use axum::{Json, extract::Path, http::StatusCode};
use pkgpod_model::{self as m, Error, Group, GroupInput, GroupPreview, Origin};
use std::collections::HashSet;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    version: Option<u64>,
}

pub(crate) async fn list(s: Service) -> ApiResult<Json<Vec<Group>>> {
    s.query(|db| db.groups()).await.map(Json)
}
pub(crate) async fn show(
    s: Service,
    Path(name): Path<String>,
    query: Params<Pin>,
) -> ApiResult<Json<Group>> {
    let pin = params(query)?;
    s.query(move |db| db.group(&name, pin.version))
        .await
        .map(Json)
}

pub(crate) fn validate(input: &mut GroupInput) -> ApiResult<()> {
    if input.config.format == "oci" {
        crate::oci::destination(&input.name, &mut input.config)?;
        for rule in &mut input.preferred {
            if let Some((image, tag)) = rule.package.rsplit_once(':') {
                rule.package = format!("oci/{image}/@/tags/{tag}");
            }
        }
    }
    guide::validate(&input.config)?;
    if !input.config.additional_suites.is_empty() {
        return Err(bad("An APT group publishes one suite at a time"));
    }
    if input.config.apt_policy.as_deref() == Some("inherit") {
        return Err(bad("Groups have no single upstream APT policy"));
    }
    if !m::valid_repo(&input.name) || input.config.version >= i64::MAX as u64 {
        return Err(bad("Expected a group name and a valid base version"));
    }
    input.members.sort_by(|a, b| a.repo.cmp(&b.repo));
    input.preferred.sort_by(|a, b| a.package.cmp(&b.package));
    let mut names = HashSet::new();
    input.validate_membership()?;
    if input.members.iter().any(|m| {
        !m::valid_repo(&m.repo)
            || m.repo == input.name
            || m.version == 0
            || m.version > i64::MAX as u64
            || !names.insert(&m.repo)
    }) {
        return Err(bad(
            "Pin 2–32 distinct source repositories to existing versions",
        ));
    }
    let mut packages = HashSet::new();
    if input.preferred.iter().any(|p| {
        !names.contains(&p.repo) || !m::valid_path(&p.package) || !packages.insert(&p.package)
    }) {
        return Err(bad("Choose at most one member for each package or file"));
    }
    Ok(())
}

async fn resolve(
    s: &Service,
    mut input: GroupInput,
    publish: bool,
    mut projection: Option<m::Snapshot>,
) -> ApiResult<GroupPreview> {
    validate(&mut input)?;
    if input.config.format == "deb" && input.config.apt_policy.is_none() && input.config.version > 0
    {
        let repo = input.name.clone();
        let version = input.config.version;
        let previous = s
            .query(move |db| db.group(&repo, Some(version)))
            .await?
            .distribution
            .config;
        if previous.format == "deb" && previous.suite == input.config.suite {
            input.config.apt_policy = previous.apt_policy;
        }
    }
    let members = input.members.clone();
    let live = input.live_proxy.clone();
    let target = input.write_target.clone();
    let group = input.name.clone();
    let base = input.config.version;
    let apt = input.config.format == "deb";
    let origins = s
        .query(move |db| {
            let actual = match db.group(&group, None) {
                Ok(g) => g.distribution.config.version,
                Err(Error::NotFound) => match db.access(&group) {
                    Ok(_) => return Err(Error::Exists),
                    Err(Error::NotFound) => 0,
                    Err(e) => return Err(e),
                },
                Err(e) => return Err(e),
            };
            if actual != base && !(publish && actual > base) {
                return Err(Error::Conflict(actual));
            }
            if !live.is_empty() {
                if db.access(&live)?.approval_required {
                    return Err(Error::Forbidden);
                }
                let source = db.source(&live)?;
                if source.input.mode != "proxy" || source.input.config.format != "maven" {
                    return Err(Error::Invalid("Expected a Maven proxy".into()));
                }
            }
            let mut origins = Vec::new();
            for member in members {
                if db.access(&member.repo)?.approval_required {
                    return Err(Error::Forbidden);
                }
                match db.group(&member.repo, None) {
                    Ok(_) => return Err(Error::Invalid("Nested groups are not supported".into())),
                    Err(Error::NotFound) => (),
                    Err(e) => return Err(e),
                }
                if member.repo == target && db.settings(&target)?.archived {
                    return Err(Error::Policy("Select an active hosted write target".into()));
                }
                if apt
                    && db
                        .distribution(&member.repo)?
                        .is_some_and(|d| !d.config.additional_suites.is_empty())
                {
                    return Err(Error::Invalid(
                        "Select single-suite APT group members".into(),
                    ));
                }
                let source = if member.repo == target
                    && let Some(projected) = projection.take()
                {
                    projected
                } else {
                    db.snapshot(&member.repo, Some(member.version))?
                };
                if origins.len() + source.files.len() > 10_000 {
                    return Err(Error::Invalid(
                        "A group accepts at most 10000 input files".into(),
                    ));
                }
                origins.extend(source.files.into_iter().map(|file| Origin {
                    repo: member.repo.clone(),
                    version: member.version,
                    file,
                }));
            }
            Ok(origins)
        })
        .await?;
    // A proxy may have only its verified manifest locally. Fetch the exact
    // pinned artifacts before publishing a self-contained group snapshot.
    for origin in &origins {
        s.remote.ensure(&s.store, &origin.file, None).await?;
    }
    if input.config.format == "oci" {
        crate::oci::validate_members(s, &input, &origins).await?;
    }
    select::resolve(s, input, origins).await
}

pub(crate) async fn preview(
    s: Service,
    payload: Payload<GroupInput>,
) -> ApiResult<Json<GroupPreview>> {
    admin(&s).await?;
    let input = body(payload)?;
    let _permit = s.compiling.acquire().await.map_err(internal)?;
    let preview = resolve(&s, input, false, None).await?;
    let config = &preview.input.config;
    // A partial selection can be missing companion files required to build
    // the index. Surface exact-path conflicts first, then validate the whole
    // resolved set, including package identities that span different paths.
    if preview.conflicts == 0 && registry::supports(&config.format) {
        registry::generate(
            &s,
            config,
            selected_files(&preview)?,
            registry::Output::Preview,
        )
        .await?;
    }
    if preview.conflicts == 0
        && config.format == "deb"
        && config.architectures.iter().any(|a| a == "source")
    {
        super::build::preview_sources(&s, config, &selected_files(&preview)?).await?;
    }
    Ok(Json(preview))
}

fn selected_files(preview: &GroupPreview) -> ApiResult<Vec<m::Entry>> {
    preview
        .choices
        .iter()
        .map(|choice| {
            let mut file = choice
                .selected
                .as_ref()
                .ok_or_else(|| internal("Missing selection"))?
                .file
                .clone();
            file.path.clone_from(&choice.path);
            Ok(file)
        })
        .collect()
}

pub(crate) async fn publish(s: Service, payload: Payload<GroupInput>) -> ApiResult<Json<Group>> {
    admin(&s).await?;
    let input = body(payload)?;
    let (group, entries) = compile(&s, input).await?;
    s.query(move |db| db.publish_group(&group, &entries))
        .await
        .map(Json)
}

pub(crate) async fn compile(s: &Service, input: GroupInput) -> ApiResult<(Group, Vec<m::Entry>)> {
    compile_with(s, input, None).await
}

pub(crate) async fn upload(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::GroupUpload>,
) -> ApiResult<Json<Group>> {
    admin(&s).await?;
    let op = body(payload)?;
    let lookup = op.clone();
    let (input, projection) = s.query(move |db| db.project_upload(&name, &lookup)).await?;
    if projection.is_none() {
        return s
            .query(move |db| db.group(&input.name, Some(op.expected_version + 1)))
            .await
            .map(Json);
    }
    crate::files::verify_publish(&s, &input.write_target, &op.change).await?;
    let (group, entries) = compile_with(&s, input, projection).await?;
    s.query(move |db| db.commit_upload(&group, &entries, &op))
        .await
        .map(Json)
}

async fn compile_with(
    s: &Service,
    input: GroupInput,
    projection: Option<m::Snapshot>,
) -> ApiResult<(Group, Vec<m::Entry>)> {
    let _permit = s.compiling.acquire().await.map_err(internal)?;
    let preview = resolve(s, input, true, projection).await?;
    if preview.conflicts > 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "group_conflict",
            format!(
                "{} unresolved conflicts. Preview the group and choose preferred sources.",
                preview.conflicts
            ),
        ));
    }
    let files = selected_files(&preview)?;
    let mut config = preview.input.config.clone();
    config.version += 1;
    let (distribution, entries) = prepare(s, preview.input.name.clone(), config, files).await?;
    let group = Group {
        preview,
        distribution,
    };
    Ok((group, entries))
}
