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
fn component(value: &str) -> bool {
    let is_word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut bytes = value.bytes().peekable();
    if !bytes.next().is_some_and(is_word) {
        return false;
    }
    while let Some(b) = bytes.next() {
        match b {
            b'_' => {
                bytes.next_if_eq(&b'_');
            }
            b'-' => while bytes.next_if_eq(&b'-').is_some() {},
            b'.' => (),
            c if is_word(c) => continue,
            _ => return false,
        }
        if !bytes.next().is_some_and(is_word) {
            return false;
        }
    }
    true
}
fn parse_image(value: &str) -> Result<Image> {
    if let Some((repo, name)) = value.split_once('/')
        && value.len() <= 255
        && m::valid_repo(repo)
        && value.split('/').all(component)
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
    let s = app.service(auth::protocol_actor(&app, &req)?);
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
        s.query(|db| db.me()).await?;
        return Ok(Json(json!({})).into_response());
    }
    if path == "_catalog" && read {
        return catalog::list(&s, req).await;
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
    let rights = s.query(move |db| db.access(&repo)).await?;
    if !rights.read
        || ((!read || operation == "uploads") && !rights.publish)
        || (req.method() == Method::DELETE && operation != "uploads" && !rights.maintain)
    {
        return Err(m::Error::Forbidden.into());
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
        "referrers" if read => manifests::referrers(&s, &image, reference, req).await,
        "tags" if reference == "list" && read => catalog::tags(&s, &image, req).await,
        "blobs" if read => {
            let hash = digest(reference)?;
            let file = lookup(&s, &image, &format!("blobs/{hash}"))
                .await?
                .filter(|f| f.sha256 == hash)
                .ok_or_else(|| fail(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "Unknown image blob"))?;
            let mut response = files::send(&s.store, &s.remote, file, req.headers()).await?;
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
