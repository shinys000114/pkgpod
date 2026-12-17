// SPDX-License-Identifier: AGPL-3.0-only
use super::{ApiResult, Json, Path, Payload, Service, bad, body, distribution, internal, m};

pub(super) async fn catalog(s: Service) -> ApiResult<Json<m::ProjectCatalog>> {
    distribution::admin(&s).await?;
    serde_json::from_str(m::PROJECT_CATALOG)
        .map(Json)
        .map_err(internal)
}

pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<m::ProjectView>>> {
    s.query(|db| db.projects()).await.map(Json)
}
pub(super) async fn show(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::ProjectView>> {
    s.query(move |db| db.project(&id)).await.map(Json)
}

fn validate(input: &m::ProjectInput) -> ApiResult<()> {
    for t in &input.targets {
        if !matches!(
            t.format.as_str(),
            "files" | "deb" | "rpm" | "oci" | "terraform"
        ) && !pkgpod_registry::FORMATS.contains(&t.format.as_str())
        {
            return Err(bad(format!("Unsupported format for {}", t.name)));
        }
    }
    Ok(())
}

pub(super) async fn preview(
    s: Service,
    payload: Payload<m::ProjectInput>,
) -> ApiResult<Json<m::ProjectPlan>> {
    let input = body(payload)?;
    validate(&input)?;
    s.query(move |db| db.project_preview(&input))
        .await
        .map(Json)
}
pub(super) async fn apply(
    s: Service,
    payload: Payload<m::ProjectPlan>,
) -> ApiResult<Json<m::ProjectView>> {
    let plan = body(payload)?;
    validate(&plan.input)?;
    s.query(move |db| db.project_apply(&plan)).await.map(Json)
}
pub(super) async fn edit(
    s: Service,
    Path(id): Path<String>,
    payload: Payload<m::ProjectEdit>,
) -> ApiResult<Json<m::ProjectView>> {
    let edit = body(payload)?;
    s.query(move |db| db.project_edit(&id, &edit))
        .await
        .map(Json)
}
pub(super) async fn resume(
    s: Service,
    Path(id): Path<String>,
    payload: Payload<m::ProjectResume>,
) -> ApiResult<Json<m::ProjectView>> {
    let request = body(payload)?;
    if !request.public {
        return Err(bad("Confirm public group publication"));
    }
    let mut group = request.group;
    distribution::groups::validate(&mut group)?;
    let (key, check) = (id.clone(), group.clone());
    if let Some(view) = s.query(move |db| db.project_group(&key, &check)).await? {
        return Ok(Json(view));
    }
    let name = group.name.clone();
    let key = id.clone();
    let result = async {
        let (group, entries) = distribution::groups::compile(&s, group).await?;
        s.query(move |db| db.project_finish(&key, &group, &entries))
            .await
    }
    .await;
    if result.is_err() {
        s.query(move |db| db.project_failed(&id, &name)).await?;
    }
    result.map(Json)
}
