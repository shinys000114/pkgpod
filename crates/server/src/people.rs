// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    Payload, Service, auth, body,
    error::{ApiResult, internal},
    m,
};
use axum::{Json, extract::Path};

pub(super) async fn context(s: Service) -> ApiResult<Json<m::RequestContext>> {
    s.query(|db| db.request_context()).await.map(Json)
}
pub(super) async fn overview(s: Service) -> ApiResult<Json<m::People>> {
    s.query(|db| db.people()).await.map(Json)
}
pub(super) async fn users(s: Service) -> ApiResult<Json<Vec<m::User>>> {
    s.query(|db| db.users()).await.map(Json)
}
pub(super) async fn create_user(
    s: Service,
    input: Payload<m::NewUser>,
) -> ApiResult<Json<m::User>> {
    let user = body(input)?;
    if !s.query(|db| db.me()).await?.admin {
        return Err(m::Error::Forbidden.into());
    }
    let permit = s.hashing.clone().acquire_owned().await.map_err(internal)?;
    s.query(move |db| {
        let _permit = permit;
        let hash = auth::hash_password(&user.password)?;
        db.create_user(&user.name, &hash, user.admin)
    })
    .await
    .map(Json)
}
pub(super) async fn set_enabled(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Enabled>,
) -> ApiResult<Json<m::User>> {
    let enabled = body(input)?.enabled;
    s.query(move |db| db.set_enabled(&name, enabled))
        .await
        .map(Json)
}
pub(super) async fn teams(s: Service) -> ApiResult<Json<Vec<m::Team>>> {
    s.query(|db| db.teams()).await.map(Json)
}
pub(super) async fn create_team(s: Service, input: Payload<m::Create>) -> ApiResult<Json<m::Team>> {
    let name = body(input)?.name;
    s.query(move |db| db.create_team(&name)).await.map(Json)
}
pub(super) async fn set_members(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Members>,
) -> ApiResult<Json<m::Team>> {
    let members = body(input)?.members;
    s.query(move |db| db.set_members(&name, &members))
        .await
        .map(Json)
}
pub(super) async fn repository_context(
    s: Service,
    Path(name): Path<String>,
) -> ApiResult<Json<m::RepositoryContext>> {
    s.query(move |db| db.repository_context(&name))
        .await
        .map(Json)
}
pub(super) async fn access(s: Service, Path(name): Path<String>) -> ApiResult<Json<m::Access>> {
    s.query(move |db| db.access(&name)).await.map(Json)
}
pub(super) async fn paths(s: Service, Path(name): Path<String>) -> ApiResult<Json<m::PathRules>> {
    s.query(move |db| db.path_rules(&name, None))
        .await
        .map(Json)
}
pub(super) async fn set_paths(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::PathRules>,
) -> ApiResult<Json<m::PathRules>> {
    let input = body(input)?;
    s.query(move |db| db.path_rules(&name, Some(input)))
        .await
        .map(Json)
}
pub(super) async fn grants(s: Service, Path(name): Path<String>) -> ApiResult<Json<Vec<m::Grant>>> {
    s.query(move |db| db.grants(&name)).await.map(Json)
}
pub(super) async fn set_grants(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Grants>,
) -> ApiResult<Json<Vec<m::Grant>>> {
    let grants = body(input)?.grants;
    s.query(move |db| db.set_grants(&name, &grants))
        .await
        .map(Json)
}
pub(super) async fn set_policy(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Policy>,
) -> ApiResult<Json<m::Access>> {
    let required = body(input)?.approval_required;
    s.query(move |db| db.set_policy(&name, required))
        .await
        .map(Json)
}
pub(super) async fn review(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::Review>> {
    s.query(move |db| db.review(&id)).await.map(Json)
}
pub(super) async fn approve(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::Review>> {
    s.query(move |db| db.approve(&id))
        .await
        .map(Json)
        .map_err(crate::plans::review_again)
}

pub(super) async fn links(s: Service) -> ApiResult<Json<Vec<m::DirectoryLink>>> {
    s.query(|db| db.directory_links()).await.map(Json)
}

pub(super) async fn directory_preview(
    s: Service,
    request: Payload<m::DirectoryInput>,
) -> ApiResult<Json<m::DirectoryPreview>> {
    let input = body(request)?;
    s.query(move |db| db.directory_preview(&input))
        .await
        .map(Json)
}

pub(super) async fn directory_apply(
    s: Service,
    request: Payload<m::DirectoryPreview>,
) -> ApiResult<Json<m::DirectoryPreview>> {
    let input = body(request)?;
    s.query(move |db| db.directory_apply(&input))
        .await
        .map(Json)
}
