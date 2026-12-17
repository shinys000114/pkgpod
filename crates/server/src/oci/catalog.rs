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
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) async fn lookup(s: &Service, image: &Image, tail: &str) -> Result<Option<Entry>> {
    let repo = image.repo.clone();
    let path = image.path(tail);
    Ok(s.query(move |db| match db.file(&repo, None, &path) {
        Ok(e) => Ok(Some(e)),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    })
    .await?)
}
pub(super) async fn snapshot(s: &Service, image: &Image) -> Result<Vec<Entry>> {
    let repo = image.repo.clone();
    let prefix = image.path("");
    Ok(s.query(move |db| {
        Ok(db
            .snapshot(&repo, None)?
            .files
            .into_iter()
            .filter(|f| f.path.starts_with(&prefix))
            .collect())
    })
    .await?)
}

pub(super) async fn publish(
    s: &Service,
    image: &Image,
    put: Vec<Entry>,
    delete: Vec<String>,
    checks: Vec<Entry>,
) -> Result<()> {
    commit(s, image, put, delete, checks, false).await
}
pub(super) async fn publish_if_unchanged(
    s: &Service,
    image: &Image,
    put: Vec<Entry>,
    delete: Vec<String>,
    snapshot: Vec<Entry>,
) -> Result<()> {
    commit(s, image, put, delete, snapshot, true).await
}

async fn commit(
    s: &Service,
    image: &Image,
    put: Vec<Entry>,
    delete: Vec<String>,
    checks: Vec<Entry>,
    exact: bool,
) -> Result<()> {
    let repo = image.repo.clone();
    let prefix = image.path("");
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(crate::error::internal)?;
    let mut op = m::Publish {
        base: 0,
        request_id: format!("oci-{}", hex::encode(random)),
        put,
        delete,
    };
    s.query(move |db| {
        let mut staged = HashSet::new();
        for entry in &op.put {
            if !entry.path.starts_with(&prefix) || !m::valid_path(&entry.path) {
                return Err(Error::Invalid("Invalid OCI tree path".into()));
            }
            if staged.insert(&entry.sha256) {
                db.stage(&repo, &entry.sha256, entry.size)?;
            }
        }
        if op.delete.iter().any(|p| !p.starts_with(&prefix)) {
            return Err(Error::Invalid("Invalid OCI deletion".into()));
        }
        for _ in 0..16 {
            let state = db.snapshot(&repo, None)?;
            let found: HashMap<_, _> = state
                .files
                .iter()
                .filter(|e| e.path.starts_with(&prefix))
                .map(|e| (&e.path, e))
                .collect();
            if (exact && checks.len() != found.len())
                || checks.iter().any(|e| found.get(&e.path) != Some(&e))
            {
                return Err(Error::Conflict(state.version));
            }
            op.base = state.version;
            match db.publish(&repo, &op) {
                Ok(_) => return Ok(()),
                Err(Error::Conflict(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict(db.snapshot(&repo, None)?.version))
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

pub(super) async fn tags(s: &Service, image: &Image, req: Request) -> Result<Response> {
    let entries = snapshot(s, image).await?;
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
        .query(|db| {
            let mut names = BTreeSet::new();
            for repo in db.repos()? {
                for file in db.snapshot(&repo.name, None)?.files {
                    if let Some((image, _)) = file
                        .path
                        .strip_prefix("oci/")
                        .and_then(|p| p.split_once("/@/manifests/"))
                    {
                        let name = format!("{}/{image}", repo.name);
                        if parse_image(&name).is_ok() {
                            names.insert(name);
                        }
                    }
                }
            }
            Ok(names)
        })
        .await?;
    page(&req, values, None)
}
