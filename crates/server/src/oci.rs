// SPDX-License-Identifier: AGPL-3.0-only
//! Hosted OCI distribution. The first name component selects the repository.
//! Store links and tags in its versioned tree so a rollback moves all of them
//! together. The separator cannot occur inside an image name.
mod catalog;
mod manifests;
mod uploads;
use super::{App, auth, error::ApiError, files};
use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use catalog::{lookup, publish, publish_if_unchanged, snapshot};
use pkgpod_model as m;
use serde_json::json;
pub(crate) use uploads::Uploads;

pub(super) use manifests::{check_images, fetch, validate_members};
pub(super) fn destination(
    repo: &str,
    config: &mut pkgpod_model::DistributionInput,
) -> crate::error::ApiResult<()> {
    if !m::valid_oci_component(repo) || (!config.prefix.is_empty() && config.prefix != repo) {
        return Err(crate::error::bad(
            "OCI uses the lower-case repository name as its registry prefix",
        ));
    }
    config.prefix = repo.to_owned();
    Ok(())
}

type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug)]
struct Failure(StatusCode, &'static str, String);
fn fail(status: StatusCode, code: &'static str, message: impl Into<String>) -> Failure {
    Failure(status, code, message.into())
}
impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        let code = match e.0 {
            StatusCode::UNAUTHORIZED => "UNAUTHORIZED",
            StatusCode::FORBIDDEN => "DENIED",
            StatusCode::NOT_FOUND => "NAME_UNKNOWN",
            StatusCode::BAD_REQUEST if e.1 == "upload_interrupted" => "BLOB_UPLOAD_INVALID",
            StatusCode::REQUEST_TIMEOUT => "BLOB_UPLOAD_INVALID",
            StatusCode::PAYLOAD_TOO_LARGE => "SIZE_INVALID",
            _ => "UNKNOWN",
        };
        fail(e.0, code, e.2)
    }
}
impl From<m::Error> for Failure {
    fn from(e: m::Error) -> Self {
        ApiError::from(e).into()
    }
}
impl From<pkgpod_storage::Error> for Failure {
    fn from(e: pkgpod_storage::Error) -> Self {
        ApiError::from(e).into()
    }
}
impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        crate::error::internal(e).into()
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (
            self.0,
            Json(json!({"errors":[{"code":self.1,"message":self.2}]})),
        )
            .into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"pkgpod\""),
            );
        }
        response
    }
}

#[derive(Clone, Debug)]
struct Image {
    repo: String,
    name: String,
}
impl Image {
    fn url(&self) -> String {
        format!("/v2/{}/{}", self.repo, self.name)
    }
    fn path(&self, tail: &str) -> String {
        format!("oci/{}/@/{tail}", self.name)
    }
}
fn digest(value: &str) -> Result<&str> {
    value
        .strip_prefix("sha256:")
        .filter(|v| {
            v.len() == 64
                && v.bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        })
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Expected sha256 digest",
            )
        })
}
fn valid_tag(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !value.starts_with(['.', '-'])
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn parse_image(value: &str) -> Result<Image> {
    if let Some((repo, name)) = value.split_once('/')
        && value.len() <= 255
        && m::valid_repo(repo)
        && value.split('/').all(m::valid_oci_component)
    {
        return Ok(Image {
            repo: repo.into(),
            name: name.into(),
        });
    }
    Err(fail(
        StatusCode::BAD_REQUEST,
        "NAME_INVALID",
        "Expected repository/image in lower case",
    ))
}

pub(super) async fn dispatch(State(app): State<App>, req: Request) -> Response {
    let mut response = match route(app, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    response.headers_mut().insert(
        "docker-distribution-api-version",
        HeaderValue::from_static("registry/2.0"),
    );
    response
}
async fn route(app: App, req: Request) -> Result<Response> {
    let actor = auth::protocol_actor(&app, &req);
    let anonymous = !app.dev && !req.headers().contains_key(header::AUTHORIZATION);
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let path = req
        .uri()
        .path()
        .strip_prefix("/v2")
        .unwrap_or("")
        .strip_prefix('/')
        .unwrap_or("")
        .to_string();
    let read = matches!(*req.method(), Method::GET | Method::HEAD);
    if path.is_empty() && read {
        if anonymous {
            let db = app.database.clone();
            if !tokio::task::spawn_blocking(move || db.has_public_oci(&host))
                .await
                .map_err(crate::error::internal)??
            {
                return Err(m::Error::Unauthenticated.into());
            }
        } else {
            app.service(actor?).query(|db| db.me()).await?;
        }
        return Ok(Json(json!({})).into_response());
    }
    if path == "_catalog" && read {
        return catalog::list(&app.service(actor?), req).await;
    }
    let (name, last) = path
        .rsplit_once('/')
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "No image specified"))?;
    let (image, operation, reference) = if let Some(prefix) = name.strip_suffix("/blobs/uploads") {
        (parse_image(prefix)?, "uploads", last)
    } else if let Some(prefix) = name.strip_suffix("/blobs")
        && last == "uploads"
        && req.method() == Method::POST
    {
        (parse_image(prefix)?, "uploads", "")
    } else {
        let (prefix, action) = name.rsplit_once('/').ok_or_else(|| {
            fail(
                StatusCode::NOT_FOUND,
                "NAME_UNKNOWN",
                "Unknown registry route",
            )
        })?;
        (parse_image(prefix)?, action, last)
    };
    let repo = image.repo.clone();
    if anonymous && read && operation != "uploads" {
        let db = app.database.clone();
        let prefix = image.path("");
        let origin = host.clone();
        let mut entries = tokio::task::spawn_blocking(move || db.public_oci(&host, &repo, &prefix))
            .await
            .map_err(crate::error::internal)??;
        if operation == "manifests" && refresh(&app, &image, reference, &entries).await? {
            let db = app.database.clone();
            let repo = image.repo.clone();
            let prefix = image.path("");
            entries = tokio::task::spawn_blocking(move || db.public_oci(&origin, &repo, &prefix))
                .await
                .map_err(crate::error::internal)??;
        }
        return pull(&app, &image, operation, reference, req, entries).await;
    }
    let s = app.service(actor?);
    let selector = image.name.clone();
    let rights = s.query(move |db| db.oci_access(&repo, &selector)).await?;
    if !rights.read
        || ((!read || operation == "uploads") && !rights.publish)
        || (req.method() == Method::DELETE && operation != "uploads" && !rights.maintain)
    {
        return Err(m::Error::Forbidden.into());
    }
    if read && operation != "uploads" {
        let mut entries = if operation == "blobs" {
            let hash = digest(reference)?;
            lookup(&s, &image, hash, false).await?.into_iter().collect()
        } else {
            snapshot(&s, &image).await?
        };
        if operation == "manifests" && refresh(&app, &image, reference, &entries).await? {
            entries = snapshot(&s, &image).await?;
        }
        return pull(&app, &image, operation, reference, req, entries).await;
    }
    match operation {
        "uploads" => {
            uploads::handle(
                &s,
                &image,
                (!reference.is_empty()).then_some(reference),
                req,
            )
            .await
        }
        "manifests" => manifests::handle(&s, &image, reference, req).await,
        _ => Err(fail(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "Unsupported registry operation",
        )),
    }
}

async fn refresh(app: &App, image: &Image, reference: &str, entries: &[m::Entry]) -> Result<bool> {
    let target = if valid_tag(reference) {
        image.path(&format!("tags/{reference}"))
    } else {
        image.path(&format!("manifests/{}", digest(reference)?))
    };
    let cached = entries.iter().any(|e| e.path == target);
    if cached && reference.contains(':') {
        return Ok(false);
    }
    match crate::source::pull::resolve(app, &image.repo, &image.name, reference, cached).await {
        Ok(value) => Ok(value),
        Err(e) if e.0 == StatusCode::NOT_FOUND => Err(fail(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            "Unknown upstream manifest",
        )),
        Err(e) => Err(e.into()),
    }
}

async fn pull(
    app: &App,
    image: &Image,
    operation: &str,
    reference: &str,
    req: Request,
    entries: Vec<m::Entry>,
) -> Result<Response> {
    match operation {
        "manifests" => manifests::get(&app.store, &entries, image, reference, req).await,
        "referrers" => manifests::referrers(&app.store, &entries, image, reference, req).await,
        "tags" if reference == "list" => catalog::tags(&entries, image, req),
        "blobs" => {
            let hash = digest(reference)?;
            let path = image.path(&format!("blobs/{hash}"));
            let file = entries
                .into_iter()
                .find(|f| f.path == path && f.sha256 == hash)
                .ok_or_else(|| fail(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "Unknown image blob"))?;
            let mut response = files::send(&app.store, &app.remote, file, req.headers()).await?;
            response.headers_mut().insert(
                "docker-content-digest",
                HeaderValue::from_str(reference).expect("validated digest"),
            );
            Ok(response)
        }
        _ => Err(fail(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "Unsupported registry operation",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_have_a_distinct_repository_and_unambiguous_tree() {
        let image = parse_image("builds/tools/base").unwrap();
        assert_eq!(image.repo, "builds");
        assert_eq!(image.name, "tools/base");
        assert_eq!(image.url(), "/v2/builds/tools/base");
        assert_eq!(image.path("tags/v1"), "oci/tools/base/@/tags/v1");
        for name in [
            "builds",
            "builds/",
            "builds//base",
            "Builds/base",
            "builds/base/@/tags",
            "builds/end.",
            "b/_demo",
            "b/demo...rc",
        ] {
            assert!(parse_image(name).is_err(), "{name}");
        }
        for name in ["team/alpine--base", "team/foo__bar", "pkg/1.2", "pkg/a_b.c"] {
            assert!(parse_image(name).is_ok(), "{name}");
        }
    }
    #[test]
    fn tags_and_content_digests() {
        assert!(valid_tag("_v2-rc.1"));
        assert!(!valid_tag("-latest"));
        assert!(!valid_tag(&"a".repeat(129)));
        assert!(digest(&format!("sha256:{}", "ef".repeat(32))).is_ok());
        assert!(digest("sha256:abc").is_err());
    }
}
