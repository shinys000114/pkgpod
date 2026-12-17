// SPDX-License-Identifier: AGPL-3.0-only
//! Conan 2 uses v1/ping plus revision-addressed v2 recipe and package files.
//! A revision list or latest pointer may change. Revision bodies are pinned.
use super::{ApiResult, Kind, Value, part, upstream};
use axum::{extract::Query, http::Uri};
use pkgpod_model::Error;
use pkgpod_registry::conan::{valid_part, valid_revision as revision};
use sha2::{Digest, Sha256};

fn metadata(path: &[&str]) -> bool {
    matches!(path, ["metadata", names @ ..] if !names.is_empty()
        && names.iter().all(|v| part(v) && !matches!(*v, "." | "..")))
}

fn filename(name: &str, package: bool) -> bool {
    if name == "conanmanifest.txt"
        || name
            == if package {
                "conaninfo.txt"
            } else {
                "conanfile.py"
            }
    {
        return true;
    }
    match name.rsplit_once('.') {
        Some((base, "tgz" | "txz" | "tzst")) => match base {
            "conan_sources" | "conan_export" => !package,
            "conan_package" => package,
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn classify(pieces: &[&str]) -> Option<Kind> {
    use Kind::*;
    if matches!(pieces, ["v1", "ping"] | ["v2", "conans", "search"]) {
        return Some(Index);
    }
    let ["v2", "conans", name, version, user, channel, route @ ..] = pieces else {
        return None;
    };
    if ![name, version, user, channel]
        .into_iter()
        .all(|v| valid_part(v))
    {
        return None;
    }
    match route {
        ["latest" | "search" | "revisions"] | ["revisions", "latest"] => Some(Index),
        ["revisions", rrev, tail @ ..] if revision(rrev) => match tail {
            ["files" | "search"] => Some(Index),
            ["files", file] if filename(file, false) => Some(Object),
            ["files", extra @ ..] if metadata(extra) => Some(Supplement),
            ["packages", pid, rest @ ..] if revision(pid) => match rest {
                ["latest" | "revisions"] | ["revisions", "latest"] => Some(Index),
                ["revisions", prev, "files"] if revision(prev) => Some(Index),
                ["revisions", prev, "files", file] if revision(prev) && filename(file, true) => {
                    Some(Object)
                }
                ["revisions", prev, "files", extra @ ..] if revision(prev) && metadata(extra) => {
                    Some(Supplement)
                }
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Search {
    q: Option<String>,
    ignorecase: Option<String>,
    list_only: Option<String>,
}

type Params = Vec<(&'static str, String)>;

/// Keep differently filtered results separate in the shared registry cache.
/// The key includes a digest of the normalized, protocol-specific parameters.
pub(super) fn search(path: &str, uri: &Uri) -> ApiResult<(String, Params)> {
    let Query(query) = Query::<Search>::try_from_uri(uri).map_err(|_| Error::NotFound)?;
    let mut params = Vec::new();
    if path == "v2/conans/search" {
        if query.list_only.is_some() {
            return Err(Error::NotFound.into());
        }
        if let Some(pattern) = query.q {
            if pattern.len() > 512 || pattern.chars().any(char::is_control) {
                return Err(Error::NotFound.into());
            }
            params.push(("q", pattern));
        }
        if let Some(ignore) = query.ignorecase {
            params.push(("ignorecase", ignore));
        }
    } else {
        if query.q.is_some() || query.ignorecase.is_some() {
            return Err(Error::NotFound.into());
        }
        if let Some(list) = query.list_only {
            params.push(("list_only", list));
        }
    }
    if params.iter().any(|(key, value)| {
        *key != "q" && !matches!(value.as_str(), "True" | "False" | "true" | "false")
    }) {
        return Err(Error::NotFound.into());
    }
    if params.is_empty() {
        return Ok((path.into(), params));
    }
    let tag = hex::encode(Sha256::digest(
        serde_json::to_vec(&params).map_err(super::internal)?,
    ));
    Ok((format!(".pkgpod/queries/{tag}/{path}"), params))
}

pub(super) fn validate(path: &str, value: &Value) -> ApiResult<()> {
    let valid = match path.rsplit('/').next() {
        Some("search") if path == "v2/conans/search" => value["results"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(Value::is_string)),
        Some("search") => value
            .as_object()
            .is_some_and(|packages| packages.keys().all(|id| revision(id))),
        Some("latest") => value["revision"].as_str().is_some_and(revision),
        Some("revisions") => value["revisions"].as_array().is_some_and(|items| {
            items
                .iter()
                .all(|item| item["revision"].as_str().is_some_and(revision))
        }),
        Some("files") => value["files"].as_object().is_some_and(|files| {
            let package = path.split('/').nth(8) == Some("packages");
            files.contains_key("conanmanifest.txt")
                && files.keys().all(|name| {
                    filename(name, package) || metadata(&name.split('/').collect::<Vec<_>>())
                })
        }),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(upstream("Expected Conan 2 revision metadata"))
    }
}
