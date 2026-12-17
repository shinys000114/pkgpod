// SPDX-License-Identifier: AGPL-3.0-only
use super::{Image, Result, fail, parse_image, valid_tag};
use crate::Service;
use axum::{
    Json,
    extract::{Query, Request},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use pkgpod_model::{self as m, Entry, Error};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};

pub(super) async fn lookup(
    s: &Service,
    image: &Image,
    hash: &str,
    mount: bool,
) -> Result<Option<Entry>> {
    let image = image.clone();
    let hash = hash.to_owned();
    Ok(s.query(
        move |db| match db.oci_blob(&image.repo, &image.name, &hash) {
            // The registry protocol permits falling back to a normal upload.
            Err(Error::Forbidden | Error::NotFound) if mount => Ok(None),
            result => result,
        },
    )
    .await?)
}

pub(super) async fn snapshot(s: &Service, image: &Image) -> Result<Vec<Entry>> {
    let image = image.clone();
    Ok(
        s.query(move |db| Ok(db.oci_snapshot(&image.repo, &image.name)?.files))
            .await?,
    )
}

pub(super) async fn publish(
    s: &Service,
    image: &Image,
    put: Vec<Entry>,
    delete: Vec<String>,
    checks: Vec<Entry>,
    mount: Option<Image>,
) -> Result<()> {
    commit(s, image, put, delete, checks, false, mount).await
}
pub(super) async fn publish_if_unchanged(
    s: &Service,
    image: &Image,
    put: Vec<Entry>,
    delete: Vec<String>,
    snapshot: Vec<Entry>,
) -> Result<()> {
    commit(s, image, put, delete, snapshot, true, None).await
}

async fn commit(
    s: &Service,
    image: &Image,
    put: Vec<Entry>,
    delete: Vec<String>,
    checks: Vec<Entry>,
    exact: bool,
    mount: Option<Image>,
) -> Result<()> {
    let image = image.clone();
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(crate::error::internal)?;
    let mut op = m::Publish {
        base: 0,
        request_id: format!("oci-{}", hex::encode(random)),
        put,
        delete,
    };
    s.query(move |db| {
        let source = mount.as_ref().map(|m| (m.repo.as_str(), m.name.as_str()));
        for _ in 0..16 {
            let state = db.oci_snapshot(&image.repo, &image.name)?;
            let found: HashMap<_, _> = state.files.iter().map(|e| (&e.path, e)).collect();
            if (exact && checks.len() != found.len())
                || checks.iter().any(|e| found.get(&e.path) != Some(&e))
            {
                return Err(Error::Conflict(state.version));
            }
            op.base = state.version;
            match db.oci_publish(&image.repo, &image.name, &op, source) {
                Ok(_) => return Ok(()),
                Err(Error::Conflict(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict(
            db.oci_snapshot(&image.repo, &image.name)?.version,
        ))
    })
    .await?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct Page {
    n: Option<usize>,
    last: Option<String>,
}
fn page(req: &Request, values: BTreeSet<String>, name: Option<&str>) -> Result<Response> {
    let invalid = || {
        fail(
            StatusCode::BAD_REQUEST,
            "PAGINATION_NUMBER_INVALID",
            "Expected a positive page size",
        )
    };
    let Query(page) = Query::<Page>::try_from_uri(req.uri()).map_err(|_| invalid())?;
    let n = page.n.unwrap_or(1000).min(1000);
    if n == 0 {
        return Err(invalid());
    }
    let mut values = values
        .into_iter()
        .filter(|v| page.last.as_ref().is_none_or(|l| v > l));
    let items: Vec<_> = values.by_ref().take(n).collect();
    let mut response = Json(match name {
        Some(name) => json!({"name":name,"tags":items}),
        None => json!({"repositories":items}),
    })
    .into_response();
    if values.next().is_some()
        && let Some(last) = items.last()
    {
        let link = format!("<{}?n={n}&last={last}>; rel=\"next\"", req.uri().path());
        response
            .headers_mut()
            .insert(header::LINK, link.parse().map_err(|_| invalid())?);
    }
    Ok(response)
}

pub(super) fn tags(entries: &[Entry], image: &Image, req: Request) -> Result<Response> {
    if entries.is_empty() {
        return Err(fail(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "Unknown image"));
    }
    let prefix = image.path("tags/");
    let values = entries
        .iter()
        .filter_map(|e| e.path.strip_prefix(&prefix))
        .filter(|v| valid_tag(v))
        .map(str::to_owned)
        .collect();
    page(
        &req,
        values,
        Some(&format!("{}/{}", image.repo, image.name)),
    )
}
pub(super) async fn list(s: &Service, req: Request) -> Result<Response> {
    let values = s
        .query(|db| db.oci_catalog())
        .await?
        .into_iter()
        .filter(|name| parse_image(name).is_ok())
        .collect();
    page(&req, values, None)
}
