// SPDX-License-Identifier: AGPL-3.0-only

//! Search across repositories: packages by part of their name, or a
//! file by its sha256 (where and when it appeared); and which packages
//! hold a file of a path (`/search/contents`, the deb repositories'
//! Contents as [`api::contents`] looks through them).

use super::*;

// ---- search ----

#[derive(Template)]
#[template(path = "search.html")]
pub(crate) struct SearchPage {
    pub(crate) s: Shell,
    pub(crate) q: String,
}

pub(crate) async fn search_page(v: Viewer, Query(q): Query<QQ>) -> Response {
    render(&SearchPage {
        s: v.shell("search").await,
        q: q.q,
    })
}

/// A file's sha256 asked for: 64 hex digits, `sha256:` before them
/// taken too.
pub(crate) fn sha256_asked(q: &str) -> Option<String> {
    let q = q.trim();
    let hex = q.strip_prefix("sha256:").unwrap_or(q);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// A path that held a file ([`api::blobs::blob`]).
pub struct BlobRow {
    pub repo: String,
    pub format: String,
    pub path: String,
    /// The version that first held it there, and when it was made.
    pub version: i64,
    pub added: String,
    /// The current version holds it.
    pub current: bool,
    /// The versions kept that hold it, and their labels.
    pub versions: Vec<i64>,
    pub labels: Vec<String>,
}

#[derive(Template)]
#[template(path = "blob.html")]
pub(crate) struct BlobPart {
    pub(crate) sha256: String,
    pub(crate) rows: Vec<BlobRow>,
    /// Paths not listed, past [`api::blobs::PER_REPO`] of a repository:
    /// the repository and how many.
    pub(crate) more: Vec<(String, u64)>,
}

/// Where and when the file of `sha256` appeared, in the repositories
/// the viewer may read; that none of them has held it, said so.
async fn blob_rows(app: Arc<App>, v: &Viewer, sha256: String) -> Response {
    match json_of(api::blobs::blob(State(app), v.who(), Path(sha256.clone())).await) {
        Ok(b) => render(&BlobPart {
            sha256: s(&b["sha256"]),
            rows: b["seen"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| BlobRow {
                    repo: s(&x["repo"]),
                    format: s(&x["format"]),
                    path: s(&x["path"]),
                    version: x["version"].as_i64().unwrap_or(0),
                    added: when(x["added"].as_i64()),
                    current: x["current"] == true,
                    versions: x["versions"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_i64)
                        .collect(),
                    labels: strs(&x["labels"]),
                })
                .collect(),
            more: b["more"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|m| (s(&m["repo"]), m["paths"].as_u64().unwrap_or(0)))
                .collect(),
        }),
        Err(Error::NotFound(_)) => msg(
            true,
            format!("No repository you may read has held a file of sha256:{sha256}."),
        ),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn search_rows(State(app): St, v: Viewer, Query(q): Query<QQ>) -> Response {
    if q.q.trim().is_empty() {
        return msg(true, "Type part of a package name, or a file's sha256.");
    }
    if let Some(sha256) = sha256_asked(&q.q) {
        return blob_rows(app, &v, sha256).await;
    }
    let limit = 300;
    let q = q.q;
    match json_of(
        api::search_list(
            State(app),
            v.who(),
            Query(api::SearchQ {
                q: q.clone(),
                repo: None,
                limit: Some(limit),
            }),
        )
        .await,
    ) {
        Ok(list) => {
            let rows = pkg_rows(&list);
            let total = rows.len();
            render(&PackagesPart {
                limit_hit: total >= limit,
                grouped: false,
                total,
                groups: pkg_groups(rows, false),
                show_repo: true,
                can_write: false,
                repo: String::new(),
                // What was asked: nothing found is not nothing there.
                q,
                at: String::new(),
                wheres: Vec::new(),
                others: Vec::new(),
                title: "Packages",
                cols: ["Name", "Version", "Where"],
                show_version: true,
                show_size: true,
                show_downloads: false,
            })
        }
        Err(e) => err_part(e),
    }
}

// ---- which package holds a file ----

#[derive(Template)]
#[template(path = "contents.html")]
pub(crate) struct ContentsPage {
    pub(crate) s: Shell,
    pub(crate) path: String,
    pub(crate) limit: usize,
}

#[derive(Deserialize, Default)]
pub(crate) struct PathQ {
    #[serde(default)]
    pub(crate) path: String,
}

pub(crate) async fn contents_page(v: Viewer, Query(q): Query<PathQ>) -> Response {
    render(&ContentsPage {
        s: v.shell("search").await,
        path: q.path,
        limit: api::contents::LIMIT,
    })
}

/// A package holding a file asked for.
pub struct ContentsRow {
    pub path: String,
    pub package: String,
    /// Its page: a hosted repository's package's, at its version; else
    /// empty (a mirror's has none).
    pub href: String,
    pub version: String,
    pub repo: String,
    /// `<dist>/<component>`.
    pub place: String,
    pub arch: String,
}

#[derive(Template)]
#[template(path = "contents_rows.html")]
pub(crate) struct ContentsPart {
    pub(crate) path: String,
    pub(crate) rows: Vec<ContentsRow>,
    /// More were found than [`api::contents::LIMIT`].
    pub(crate) more: bool,
    pub(crate) limit: usize,
    /// The repositories not looked through in time.
    pub(crate) unsearched: Vec<String>,
}

/// The packages holding a file of the path (or glob) asked for, in the
/// deb repositories the viewer may read, as the API answers it.
pub(crate) async fn contents_rows(State(app): St, v: Viewer, Query(q): Query<PathQ>) -> Response {
    let path = q.path.trim().to_string();
    if path.is_empty() {
        return msg(
            true,
            "Type a file's path (/usr/bin/hello), or a glob: * for any characters (libhello.so*).",
        );
    }
    let query = match serde_json::from_value(json!({ "path": path })) {
        Ok(q) => q,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    let answer = match api::contents::contents(State(app.clone()), v.who(), Query(query)).await {
        Ok(answer) => answer,
        Err(e) => return err_part(e),
    };
    // Past the searches that may run at once the API answers 503.
    if !answer.status().is_success() {
        return msg(
            false,
            "Too many searches of packages' files run now: ask again in a moment.",
        );
    }
    let found: Value = match axum::body::to_bytes(answer.into_body(), 16 << 20)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(found) => found,
        None => return err_part(Error::Invalid("the search's answer did not read".into())),
    };
    let hosted = api::blocking(&app, |app| {
        Ok(app
            .engine
            .repos()?
            .into_iter()
            .filter(|r| r.kind == Kind::Hosted)
            .map(|r| r.name)
            .collect::<HashSet<String>>())
    })
    .await
    .unwrap_or_default();
    let rows = found["results"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let (repo, package, version) = (s(&h["repo"]), s(&h["package"]), s(&h["version"]));
            let href = if hosted.contains(&repo) {
                let at = if version.is_empty() {
                    String::new()
                } else {
                    format!(
                        "?v={}",
                        crate::serving::percent_encode(&version).replace('+', "%2B")
                    )
                };
                format!("{}{at}", pkg_href(&repo, &package))
            } else {
                String::new()
            };
            ContentsRow {
                path: s(&h["path"]),
                href,
                place: format!("{}/{}", s(&h["dist"]), s(&h["component"])),
                arch: s(&h["arch"]),
                package,
                version,
                repo,
            }
        })
        .collect();
    render(&ContentsPart {
        path: s(&found["path"]),
        rows,
        more: found["more"] == true,
        limit: api::contents::LIMIT,
        unsearched: strs(&found["unsearched"]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_search_knows_a_sha256() {
        let hex = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(sha256_asked(hex).as_deref(), Some(hex));
        let upper = format!(" sha256:{} ", hex.to_uppercase());
        assert_eq!(sha256_asked(&upper).as_deref(), Some(hex));
        for not in [
            "hello",
            &hex[1..],
            &format!("{hex}0"),
            &hex.replace('2', "g"),
        ] {
            assert_eq!(sha256_asked(not), None, "{not}");
        }
    }
}
