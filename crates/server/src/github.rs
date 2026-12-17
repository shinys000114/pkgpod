// SPDX-License-Identifier: AGPL-3.0-only
//! Administrators import an inventory and explicitly enable targets.
//! No GitHub traffic or credentials are needed on the server.
use super::{ApiResult, Json, Payload, Service, body, m};

pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<m::GithubConnection>>> {
    s.query(|db| db.github_apps()).await.map(Json)
}
pub(super) async fn refresh(
    s: Service,
    input: Payload<m::GithubRefresh>,
) -> ApiResult<Json<m::GithubConnection>> {
    let input = body(input)?;
    s.query(move |db| db.github_refresh(input)).await.map(Json)
}
pub(super) async fn select(
    s: Service,
    input: Payload<m::GithubSelection>,
) -> ApiResult<Json<m::GithubConnection>> {
    let input = body(input)?;
    s.query(move |db| db.github_select(input)).await.map(Json)
}
pub(super) async fn report(
    s: Service,
    input: Payload<m::GithubReport>,
) -> ApiResult<Json<m::GithubConnection>> {
    let input = body(input)?;
    s.query(move |db| db.github_report(input)).await.map(Json)
}

type Link = super::Path<(String, u64, u64)>;
pub(super) async fn target(
    s: Service,
    super::Path((repo, installation, repository)): Link,
) -> ApiResult<Json<m::GithubConnection>> {
    s.query(move |db| db.github_link(&repo, installation, repository, None))
        .await
        .map(Json)
}
pub(super) async fn notify(
    s: Service,
    super::Path((repo, installation, repository)): Link,
    input: Payload<m::GithubReport>,
) -> ApiResult<Json<m::GithubConnection>> {
    let input = body(input)?;
    s.query(move |db| db.github_link(&repo, installation, repository, Some(input)))
        .await
        .map(Json)
}
