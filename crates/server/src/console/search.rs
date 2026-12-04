// SPDX-License-Identifier: AGPL-3.0-only

//! Search across repositories: packages by part of their name, or a
//! file by its sha256 (where and when it appeared).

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
