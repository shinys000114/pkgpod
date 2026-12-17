// SPDX-License-Identifier: AGPL-3.0-only
//! Filter the immutable Galaxy listing before slicing a page. Follow-up
//! links use the published URL, even when a host has several mounts.
use super::{ApiResult, bad, internal, search};
use axum::{extract::Query, http::Uri, response::Response};
use pkgpod_model::Entry;
use pkgpod_storage::Store;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Filter {
    namespace: String,
    name: String,
    version: String,
    limit: Option<usize>,
    offset: Option<usize>,
    page: Option<usize>,
    page_size: Option<usize>,
}
pub(crate) fn listing(path: &str) -> bool {
    let Some((prefix, suffix)) = path.rsplit_once("api/v3/collections/") else {
        return false;
    };
    (prefix.is_empty() || prefix.ends_with('/'))
        && (suffix == "index.html"
            || matches!(
                suffix.split('/').collect::<Vec<_>>().as_slice(),
                [_, _, "versions", "index.html"]
            ))
}

pub(super) async fn respond(store: &Store, file: Entry, uri: &Uri) -> ApiResult<Response> {
    let Query(f) =
        Query::<Filter>::try_from_uri(uri).map_err(|_| bad("Invalid Galaxy pagination"))?;
    let size = f.limit.or(f.page_size).unwrap_or(100);
    if !(1..=1000).contains(&size) || f.page == Some(0) || (f.page.is_some() && f.offset.is_some())
    {
        return Err(bad(
            "Specify a positive page or an offset and a page size of 1–1000",
        ));
    }
    let offset = f
        .offset
        .unwrap_or_else(|| (f.page.unwrap_or(1) - 1).saturating_mul(size));
    search::read_index(store, file, move |bytes| {
        let mut doc: Value = serde_json::from_slice(bytes).map_err(internal)?;
        let mut url = Url::parse(
            doc["links"]["first"]
                .as_str()
                .ok_or_else(|| internal("Missing Galaxy URL"))?,
        )
        .map_err(internal)?;
        let rows = doc
            .get_mut("data")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| internal("Missing Galaxy data"))?;
        let filters = [
            ("namespace", f.namespace),
            ("name", f.name),
            ("version", f.version),
        ];
        for (key, value) in filters {
            if !value.is_empty() {
                rows.retain(|row| row[key] == value);
                url.query_pairs_mut().append_pair(key, &value);
            }
        }
        let count = rows.len();
        url.query_pairs_mut()
            .append_pair("limit", &size.to_string());
        let link = |start: usize| {
            let mut target = url.clone();
            target
                .query_pairs_mut()
                .append_pair("offset", &start.to_string());
            target.to_string()
        };
        let next = offset.saturating_add(size);
        let page: Vec<_> = rows.drain(..).skip(offset).take(size).collect();
        Ok(json!({"meta":{"count":count},"data":page,"links":{
            "first":link(0),"last":link(count.saturating_sub(1)/size*size),
            "previous":(offset>0).then(||link(offset.saturating_sub(size))),
            "next":(next<count).then(||link(next))
        }}))
    })
    .await
}
