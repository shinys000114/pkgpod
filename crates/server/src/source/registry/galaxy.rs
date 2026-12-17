// SPDX-License-Identifier: AGPL-3.0-only
//! Materialize complete Galaxy v3 listings so the hosted pagination and
//! filtering code can serve all client queries from one cached index.
use super::{
    ApiResult, Error, INDEX, Kind, Remote, StatusCode, Url, Value, internal, json, part, upstream,
};

pub(super) fn classify(pieces: &[&str]) -> Option<Kind> {
    if !pieces.iter().all(|p| part(p)) {
        return None;
    }
    match pieces {
        ["index.html"]
        | ["api", "index.html"]
        | ["api", "v3", "index.html"]
        | ["api", "v3", "collections", "index.html"]
        | ["api", "v3", "collections", _, _, "index.html"]
        | ["api", "v3", "collections", _, _, "versions", "index.html"]
        | [
            "api",
            "v3",
            "collections",
            _,
            _,
            "versions",
            _,
            "index.html",
        ] => Some(Kind::Index),
        ["download", file] if file.ends_with(".tar.gz") => Some(Kind::Object),
        _ => None,
    }
}

fn rewrite(origin: &Url, request: &Url, base: &str, item: &mut Value) -> ApiResult<()> {
    for (pointer, kind) in [
        ("/href", Kind::Index),
        ("/collections", Kind::Index),
        ("/versions_url", Kind::Index),
        ("/highest_version/href", Kind::Index),
        ("/collection/href", Kind::Index),
        ("/download_url", Kind::Object),
    ] {
        let Some(value) = item.pointer_mut(pointer) else {
            continue;
        };
        let url = value
            .as_str()
            .and_then(|s| request.join(s).ok())
            .ok_or_else(|| upstream("Missing Galaxy URL"))?;
        let path = url
            .as_str()
            .strip_prefix(origin.as_str())
            .ok_or_else(|| upstream("Galaxy resource outside the configured registry"))?;
        let route = if kind == Kind::Index && path.ends_with('/') {
            format!("{path}index.html")
        } else {
            path.to_owned()
        };
        if super::classify("galaxy", &route) != Some(kind) {
            return Err(upstream("Unsupported Galaxy resource"));
        }
        *value = json!(format!("{base}{path}"));
    }
    Ok(())
}

fn document(origin: &Url, request: &Url, base: &str, path: &str, doc: &mut Value) -> ApiResult<()> {
    if matches!(path, "" | "api/") {
        let v3 = doc["available_versions"]["v3"]
            .as_str()
            .and_then(|s| request.join(s).ok())
            .ok_or_else(|| upstream("Missing Galaxy v3 discovery"))?;
        if v3.as_str().strip_prefix(origin.as_str()) != Some("api/v3/") {
            return Err(upstream("Expected api/v3/ under the Galaxy registry root"));
        }
        doc["available_versions"] = json!({"v3": if path.is_empty() { "api/v3/" } else { "v3/" }});
    } else {
        rewrite(origin, request, base, doc)?;
    }
    Ok(())
}

pub(super) async fn index(
    remote: &Remote,
    origin: Url,
    base: String,
    path: &str,
) -> ApiResult<Vec<u8>> {
    let listing = crate::distribution::galaxy::listing(path);
    let path = path
        .strip_suffix("index.html")
        .ok_or_else(|| upstream("Invalid Galaxy route"))?;
    let url = origin.join(path).map_err(internal)?;
    let mut remaining = INDEX;
    let mut rows = Vec::new();
    let mut total = None;
    let mut seen = std::collections::HashSet::new();
    // Construct every page URL from the configured root. A refresh only
    // replaces the previous cached document after the final page arrives.
    for _ in 0..100 {
        let mut page = url.clone();
        if listing {
            page.query_pairs_mut()
                .append_pair("limit", "1000")
                .append_pair("offset", &rows.len().to_string());
        }
        let response = remote
            .client
            .get(page)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|_| upstream("Galaxy request failed"))?;
        if rows.is_empty() && matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE)
        {
            return Err(Error::NotFound.into());
        }
        if response.status() != StatusCode::OK {
            return Err(upstream("Galaxy index unavailable"));
        }
        let raw = Remote::bytes(response, remaining).await?;
        remaining -= raw.len() as u64;
        let mut doc: Value = tokio::task::spawn_blocking(move || serde_json::from_slice(&raw))
            .await
            .map_err(internal)?
            .map_err(|_| upstream("Expected a Galaxy JSON document"))?;
        if !listing {
            document(&origin, &url, &base, path, &mut doc)?;
            return serde_json::to_vec(&doc).map_err(internal);
        }
        let count = doc["meta"]["count"]
            .as_u64()
            .filter(|n| *n <= 10_000)
            .ok_or_else(|| upstream("Expected a Galaxy listing of up to 10000 rows"))?;
        let data = doc
            .get_mut("data")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| upstream("Missing Galaxy rows"))?;
        if total.get_or_insert(count) != &count
            || rows.len() + data.len() > count as usize
            || (data.is_empty() && count != 0)
        {
            return Err(upstream("Incomplete Galaxy listing"));
        }
        for row in data.iter_mut() {
            rewrite(&origin, &url, &base, row)?;
            let href = row["href"]
                .as_str()
                .ok_or_else(|| upstream("Missing Galaxy row URL"))?;
            if !seen.insert(href.to_owned()) {
                return Err(upstream("Duplicate Galaxy listing row"));
            }
        }
        rows.append(data);
        if rows.len() == count as usize {
            let first = format!("{base}{path}");
            let mut result = json!({"meta":{"count":count},
                "links":{"first":first,"last":first,"next":null,"previous":null}});
            result["data"] = Value::Array(rows);
            return serde_json::to_vec(&result).map_err(internal);
        }
    }
    Err(upstream("Galaxy listing exceeds 100 upstream pages"))
}
