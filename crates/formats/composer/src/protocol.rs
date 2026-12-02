// SPDX-License-Identifier: AGPL-3.0-only

//! The Composer repository endpoints of a Composer repository:
//! `packages.json` (with `metadata-url` and the package names),
//! `p2/<vendor>/<package>.json` (every version, its dist absolute) and
//! the zips at `files/<vendor>/<package>/<version>.zip`, from the version
//! asked (the current one, or a label's at `<repo>/@<label>/`).
//!
//! The server checks who may read and takes the label, as the
//! repository's routes declare ([`ROUTE`]), says what the repository is
//! at its address, takes uploads, and hands the request here; what it
//! needs of it comes through pkgpod-proto's [`Host`].

use std::collections::BTreeMap;
use std::sync::Arc;

use http::{Method, StatusCode};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Version};
use pkgpod_proto::Need;
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::host::Host;
use pkgpod_proto::route::{Label, Route, Words};
use serde_json::{Value, json};

/// What a read declares to the server's rights gate: read, a leading
/// `@<label>` naming the version, refused in the server's words.
pub const ROUTE: Route = Route::new(Need::READ)
    .label(Label::Leading)
    .words(Words::Server);

/// A document made for request `req` (packages.json, a package's
/// versions): asked for again each time, with a strong ETag of its
/// bytes, an If-None-Match that names it answered 304.
fn reply(req: &Request, v: Value) -> Response {
    let head = req.method() == Method::HEAD;
    pkgpod_proto::reply::document(req.headers(), head, "application/json", v.to_string())
}

fn not_found() -> Response {
    pkgpod_proto::reply::json(
        StatusCode::NOT_FOUND,
        &json!({"status": "error", "message": "not found"}),
    )
}

/// The repository's tree could not be read: not an empty repository.
fn failed(m: String) -> Response {
    pkgpod_proto::reply::json(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({"status": "error", "message": m}),
    )
}

/// Answers a read of `rel` (below the repository, after any label);
/// `base` is the address the client reads the repository at, ending in
/// `/`.
pub async fn read(
    app: Arc<dyn Host>,
    repo: &RepoInfo,
    version: Option<Version>,
    rel: &[String],
    base: &str,
    req: Request,
) -> Response {
    let Some(v) = version else {
        return not_found();
    };
    let r: Vec<&str> = rel.iter().map(String::as_str).collect();
    let (app2, root) = (app.clone(), v.root);
    let leaves = move |prefix: String| {
        let app2 = app2.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                app2.engine()
                    .objects()
                    .walk(&root, &prefix)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    };
    match r.as_slice() {
        ["packages.json"] => {
            let all = match leaves(String::new()).await {
                Ok(all) => all,
                Err(e) => return failed(e),
            };
            let mut names: Vec<String> = all
                .iter()
                .filter_map(|(_, e)| match e {
                    Entry::Blob { meta, .. } => {
                        meta.get("name").and_then(Value::as_str).map(String::from)
                    }
                    _ => None,
                })
                .collect();
            names.dedup();
            let doc = json!({
                "packages": [],
                "metadata-url": format!("{base}p2/%package%.json"),
                "available-packages": names,
            });
            reply(&req, doc)
        }
        ["p2", vendor, file] => {
            let (pkg, dev) = match file.strip_suffix("~dev.json") {
                Some(p) => (p, true),
                None => match file.strip_suffix(".json") {
                    Some(p) => (p, false),
                    None => return not_found(),
                },
            };
            let name = format!("{vendor}/{pkg}");
            if crate::check_name(&name).is_err() {
                return not_found();
            }
            let found = match leaves(name.clone()).await {
                Ok(found) => found,
                Err(e) => return failed(e),
            };
            if found.is_empty() {
                return not_found();
            }
            // Dev versions are not uploaded here: none.
            let mut by: BTreeMap<String, Value> = BTreeMap::new();
            if !dev {
                for (_, e) in &found {
                    if let Entry::Blob { meta, .. } = e {
                        let ver = meta.get("version").and_then(Value::as_str).unwrap_or("");
                        let url = format!("{base}files/{name}/{ver}.zip");
                        let key = meta
                            .get("version_normalized")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        by.insert(key, crate::version_entry(meta, &url));
                    }
                }
            }
            let list: Vec<Value> = by.into_values().rev().collect();
            reply(&req, json!({"packages": {name: list}}))
        }
        ["files", vendor, pkg, file] => {
            let path = format!("{vendor}/{pkg}/{file}");
            match app.engine().objects().resolve(&v.root, &path) {
                Ok(Some(Entry::Blob { sha256, .. })) => {
                    app.serve_counted(
                        &repo.name,
                        &path,
                        repo.store().path(&sha256),
                        sha256,
                        file,
                        req,
                    )
                    .await
                }
                _ => not_found(),
            }
        }
        _ => not_found(),
    }
}
