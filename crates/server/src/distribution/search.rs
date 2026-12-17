// SPDX-License-Identifier: AGPL-3.0-only
//! Native npm and Cargo queries operate on the same checked release as
//! package downloads. Never treat a failed index read as an empty match.
use super::{ApiResult, bad, internal};
use axum::{
    Json,
    extract::Query,
    http::Uri,
    response::{IntoResponse, Response},
};
use pkgpod_model::Entry;
use pkgpod_registry::nuget::search as nuget;
use pkgpod_registry::search::{CARGO, LIMIT, NPM, Row};
use pkgpod_storage::Store;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Npm,
    Cargo,
}

impl Kind {
    pub(super) fn detect(format: &str, path: &str) -> Option<Self> {
        let matches = |route| {
            path.strip_suffix(route)
                .is_some_and(|p| p.is_empty() || p.ends_with('/'))
        };
        match format {
            "npm" if matches(NPM) => Some(Self::Npm),
            "cargo" if matches(CARGO) => Some(Self::Cargo),
            _ => None,
        }
    }
    fn normalize(self, term: &str) -> String {
        let text = term.to_lowercase();
        match self {
            Self::Npm => text,
            Self::Cargo => text.replace('-', "_"),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Params {
    text: String,
    from: usize,
    size: Option<usize>,
    q: String,
    page: Option<usize>,
    per_page: Option<usize>,
}

impl Params {
    fn page(&self, kind: Kind) -> ApiResult<(&str, usize, usize)> {
        let (term, offset, size) = match kind {
            Kind::Npm => (
                self.text.as_str(),
                self.from,
                self.size.unwrap_or(20).clamp(1, 250),
            ),
            Kind::Cargo => {
                let size = self.per_page.unwrap_or(10).clamp(1, 100);
                let page = self.page.unwrap_or(1).max(1);
                (self.q.as_str(), (page - 1).saturating_mul(size), size)
            }
        };
        if term.len() > 512 || term.split_whitespace().count() > 16 {
            return Err(bad("Search query exceeds 512 bytes or 16 terms"));
        }
        Ok((term, offset, size))
    }
}

fn results(kind: Kind, rows: Vec<Row>, term: &str, offset: usize, size: usize) -> Value {
    let query = kind.normalize(term);
    let terms: Vec<_> = query.split_whitespace().collect();
    let mut total = 0;
    let mut page = Vec::new();
    for row in rows {
        if !terms.is_empty() {
            let haystack = kind.normalize(&format!(
                "{} {} {}",
                row.name,
                row.description,
                row.keywords.join(" ")
            ));
            if !terms.iter().all(|s| haystack.contains(s)) {
                continue;
            }
        }
        if total >= offset && page.len() < size {
            page.push(match kind {
                Kind::Npm => json!({"package":{"name":row.name,"version":row.version,
                    "description":row.description,"keywords":row.keywords,"links":{},
                    "publisher":{"username":""},"maintainers":[]}}),
                Kind::Cargo => json!({"id":row.name,"name":row.name,"max_version":row.version,
                    "description":row.description}),
            });
        }
        total += 1;
    }
    match kind {
        Kind::Npm => json!({"objects":page,"total":total}),
        Kind::Cargo => json!({"crates":page,"meta":{"total":total}}),
    }
}

pub(crate) fn npm_results(raw: &[u8], uri: &Uri) -> ApiResult<Response> {
    let Query(params) =
        Query::<Params>::try_from_uri(uri).map_err(|_| bad("Invalid search pagination"))?;
    let (term, offset, size) = params.page(Kind::Npm)?;
    let rows = serde_json::from_slice(raw).map_err(internal)?;
    Ok(Json(results(Kind::Npm, rows, term, offset, size)).into_response())
}

pub(super) async fn respond(
    store: &Store,
    kind: Kind,
    file: Entry,
    uri: &Uri,
) -> ApiResult<Response> {
    let Query(params) =
        Query::<Params>::try_from_uri(uri).map_err(|_| bad("Invalid search pagination"))?;
    let (term, offset, size) = params.page(kind)?;
    let term = term.to_owned();
    read_index(store, file, move |data| {
        let rows = serde_json::from_slice(data).map_err(internal)?;
        Ok(results(kind, rows, &term, offset, size))
    })
    .await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct NugetQuery {
    q: String,
    skip: usize,
    take: Option<usize>,
    prerelease: Option<String>,
}

pub(super) async fn nuget_query(store: &Store, file: Entry, uri: &Uri) -> ApiResult<Response> {
    let Query(query) =
        Query::<NugetQuery>::try_from_uri(uri).map_err(|_| bad("Invalid NuGet pagination"))?;
    let include = match query.prerelease.as_deref() {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("true") => true,
        Some(value) if value.eq_ignore_ascii_case("false") => false,
        _ => return Err(bad("Expected prerelease=true or false")),
    };
    if query.q.len() > 512 || query.q.split_whitespace().count() > 16 {
        return Err(bad("Search query exceeds 512 bytes or 16 terms"));
    }
    read_index(store, file, move |raw| {
        nuget::results(
            raw,
            &query.q,
            include,
            query.skip,
            query.take.unwrap_or(20).min(1000),
        )
        .map_err(internal)
    })
    .await
}

pub(super) async fn read_index(
    store: &Store,
    file: Entry,
    parse: impl FnOnce(&[u8]) -> ApiResult<Value> + Send + 'static,
) -> ApiResult<Response> {
    if file.size > LIMIT as u64 {
        return Err(internal("Search metadata is too large"));
    }
    static SEARCHES: Semaphore = Semaphore::const_new(4);
    let permit = SEARCHES.acquire().await.map_err(internal)?;
    let mut data = Vec::with_capacity(file.size as usize);
    store
        .read(&file.sha256, file.size, None)
        .await?
        .reader
        .take(file.size + 1)
        .read_to_end(&mut data)
        .await
        .map_err(internal)?;
    let body = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if data.len() as u64 != file.size || hex::encode(Sha256::digest(&data)) != file.sha256 {
            return Err(internal("Search metadata checksum mismatch"));
        }
        parse(&data)
    })
    .await
    .map_err(internal)??;
    Ok(Json(body).into_response())
}
