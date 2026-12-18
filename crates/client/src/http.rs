// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{Problem, valid_path, valid_repo, valid_request_id};
use reqwest::{
    Client, RequestBuilder, Response, Url,
    header::{AUTHORIZATION, HeaderMap, HeaderValue},
};
use serde::de::DeserializeOwned;
use std::time::Duration;

use crate::Failure;

pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, serde::Serialize)]
pub(crate) struct Error {
    pub(crate) status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    pub(crate) code: String,
    message: String,
    exit_code: u8,
}

impl Error {
    pub(crate) fn retryable_upload(&self) -> bool {
        matches!(self.code.as_str(), "transport" | "upload_interrupted")
            || matches!(self.status, Some(408 | 409 | 502..=504))
    }
    pub(crate) fn not_found(&self) -> bool {
        self.status == Some(404)
    }

    pub(crate) fn wait_timeout() -> Self {
        Self {status:None,retry_after_seconds:None, request_id:None, code:"wait_timeout".into(),exit_code:6,
            message:crate::display::localized("No publication receipt before timeout. Check the repository and request ID using job show.", "시간 내에 게시 결과를 받지 못했습니다. job show 로 저장소와 요청 ID를 확인하세요.").into()}
    }

    pub(crate) fn input(message: impl Into<String>) -> Self {
        Self {
            status: None,
            retry_after_seconds: None,
            request_id: None,
            code: "invalid_input".into(),
            message: message.into(),
            exit_code: 2,
        }
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: None,
            retry_after_seconds: None,
            request_id: None,
            code: "conflict".into(),
            message: message.into(),
            exit_code: 3,
        }
    }

    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        Self {
            status: None,
            retry_after_seconds: None,
            request_id: None,
            code: "invalid_response".into(),
            message: message.into(),
            exit_code: 6,
        }
    }

    fn server(status: u16, problem: Problem) -> Self {
        let exit_code = match status {
            400 if problem.code == "upload_interrupted" => 6,
            400 | 413 | 416 | 422 => 2,
            409 if problem.code == "approval_required" => 8,
            409 | 410 | 412 => 3,
            404 => 4,
            408 | 502..=504 => 6,
            401 | 403 | 429 => 7,
            _ => 1,
        };
        Self {
            status: Some(status),
            retry_after_seconds: None,
            request_id: (!problem.request_id.is_empty()).then_some(problem.request_id),
            code: problem.code,
            message: problem.message,
            exit_code,
        }
    }

    pub(crate) fn report(self, json: bool) -> Failure {
        let message = if json {
            serde_json::json!(self).to_string()
        } else {
            {
                let mut message = format!("{}: {}", self.code, self.message);
                if let Some(seconds) = self.retry_after_seconds {
                    message.push_str(&format!(" Retry after {seconds}s."));
                }
                if let Some(id) = self.request_id {
                    message.push_str(&format!(" [request {id}]"));
                }
                if let Some(hint) = match self.status {
                    Some(401) => Some("Check the selected profile and login or token expiry."),
                    Some(403) => Some(
                        "Check the repository, path and token scope with pkgpod auth can-i --help.",
                    ),
                    Some(409) => {
                        Some("Refresh the pinned version and review the operation before retrying.")
                    }
                    _ => None,
                } {
                    message.push(' ');
                    message.push_str(hint);
                }
                message
            }
        };
        Failure {
            exit_code: self.exit_code,
            message,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self {
            status: None,
            retry_after_seconds: None,
            request_id: None,
            code: "io".into(),
            message: e.to_string(),
            exit_code: 1,
        }
    }
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Self {
            status: None,
            retry_after_seconds: None,
            request_id: None,
            code: "transport".into(),
            message: e.to_string(),
            exit_code: 6,
        }
    }
}

pub(crate) struct Api {
    pub(crate) client: Client,
    pub(crate) root: Url,
    pub(crate) internal: Option<crate::mcp::ManagementRoute>,
}

impl Api {
    pub(crate) fn new(server: &str) -> Result<Self> {
        Self::connect(server, "PKGPOD_TOKEN", 120)
    }

    /// Direct source imports reply only after their atomic publication.
    pub(crate) fn for_source_sync(server: &str) -> Result<Self> {
        Self::connect(server, "PKGPOD_TOKEN", 7 * 86400)
    }

    // Destination credentials must never fall back to the source identity.
    pub(crate) fn destination(server: &str) -> Result<Self> {
        Self::connect(server, "PKGPOD_DEST_TOKEN", 120)
    }

    fn connect(server: &str, credential: &str, read_seconds: u64) -> Result<Self> {
        let mut root =
            Url::parse(server).map_err(|e| Error::input(format!("invalid server URL: {e}")))?;
        if !matches!(root.scheme(), "http" | "https")
            || root.host().is_none()
            || !root.username().is_empty()
            || root.password().is_some()
            || root.query().is_some()
            || root.fragment().is_some()
        {
            return Err(Error::input(
                "expected HTTP(S) server URL without credentials, query or fragment",
            ));
        }
        root.path_segments_mut()
            .map_err(|_| Error::input("expected server URL"))?
            .pop_if_empty()
            .extend(["api", "v1", ""]);
        let mut headers = HeaderMap::new();
        let key = crate::profiles::credential();
        let credential = if credential == "PKGPOD_TOKEN" {
            &key
        } else {
            credential
        };
        if let Some(raw) = std::env::var_os(credential).filter(|s| !s.is_empty()) {
            let invalid = || Error::input(format!("invalid {credential}"));
            let token = raw.to_str().ok_or_else(invalid)?;
            let mut header =
                HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| invalid())?;
            header.set_sensitive(true);
            headers.insert(AUTHORIZATION, header);
        }
        let client = pkgpod_http::builder(root.scheme() == "https")
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(read_seconds))
            .build()?;
        Ok(Self {
            client,
            root,
            internal: None,
        })
    }

    pub(crate) async fn checked(&self, request: RequestBuilder) -> Result<Response> {
        match &self.internal {
            Some(route) => check_response(route(request.build()?).await).await,
            None => checked(request).await,
        }
    }

    pub(crate) async fn read<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        Ok(self.checked(request).await?.json().await?)
    }

    pub(crate) fn repos(&self) -> Url {
        self.root.join("repos").expect("constant relative URL")
    }

    pub(crate) fn plan(&self, id: &str) -> Result<Url> {
        self.item("plans", id)
    }

    pub(crate) fn item(&self, route: &'static str, id: &str) -> Result<Url> {
        if matches!(id, "" | "." | "..") {
            return Err(Error::input("expected a name or ID"));
        }
        let mut url = self.root.join(route).expect("constant relative URL");
        url.path_segments_mut().expect("HTTP URL").push(id);
        Ok(url)
    }

    pub(crate) fn repo(&self, name: &str, action: &str) -> Result<Url> {
        repo_name(name)?;
        let mut url = self.repos();
        url.path_segments_mut()
            .expect("HTTP URL")
            .extend([name, action]);
        Ok(url)
    }
}

pub(crate) fn repo_name(name: &str) -> Result<()> {
    if !valid_repo(name) {
        return Err(Error::input("invalid repository name"));
    }
    Ok(())
}

pub(crate) fn file_path(path: &str) -> Result<()> {
    if !valid_path(path) {
        return Err(Error::input("expected a relative repository file path"));
    }
    Ok(())
}

pub(crate) fn request_id(id: &str) -> Result<()> {
    if !valid_request_id(id) {
        return Err(Error::input(
            "request ID must use 1–80 ASCII letters, digits, '-' or '_'",
        ));
    }
    Ok(())
}

pub(crate) async fn checked(request: RequestBuilder) -> Result<Response> {
    check_response(request.send().await?).await
}

async fn check_response(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let retry = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok()?.parse().ok());
    let problem = response.json::<Problem>().await.unwrap_or_else(|_| {
        Problem::new(status.as_u16(), "http", status.to_string(), String::new())
    });
    let mut err = Error::server(status.as_u16(), problem);
    err.retry_after_seconds = retry;
    Err(err)
}

pub(crate) async fn read<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    Ok(checked(request).await?.json().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn base_url_accepts_prefix_and_encodes_path_query() {
        let api = Api::new("http://localhost/registry/").unwrap();
        assert_eq!(
            api.plan("r-123").unwrap().as_str(),
            "http://localhost/registry/api/v1/plans/r-123"
        );
        let url = api.repo("app", "history").unwrap();
        let request = api
            .client
            .get(url)
            .query(&[("path", "a + #&")])
            .build()
            .unwrap();
        assert_eq!(
            request.url().as_str(),
            "http://localhost/registry/api/v1/repos/app/history?path=a+%2B+%23%26"
        );
    }

    #[test]
    fn upload_errors_distinguish_retry_and_rejection() {
        for (status, code, retry, exit) in [
            (400, "upload_interrupted", true, 6),
            (408, "upload_timeout", true, 6),
            (413, "too_large", false, 2),
            (400, "invalid_input", false, 2),
        ] {
            let err = Error::server(
                status,
                Problem::new(status, code, String::new(), String::new()),
            );
            assert_eq!(err.retryable_upload(), retry);
            assert_eq!(err.report(true).exit_code, exit);
        }
    }

    #[test]
    fn expired_plan_requires_review() {
        let problem = Problem::new(
            410,
            "plan_expired",
            "expired".into(),
            "expired-request".into(),
        );
        let failure = Error::server(410, problem).report(true);
        assert_eq!(failure.exit_code, 3);
        let body: serde_json::Value = serde_json::from_str(&failure.message).unwrap();
        assert_eq!(body["code"], "plan_expired");
    }

    #[test]
    fn errors_keep_their_status_and_exit_code() {
        let problem = Problem::new(409, "stale", "retry".into(), "conflict-request".into());
        let failure = Error::server(409, problem).report(true);
        let body: serde_json::Value = serde_json::from_str(&failure.message).unwrap();
        assert_eq!(failure.exit_code, 3);
        assert_eq!(body["status"], 409);
        assert_eq!(body["code"], "stale");
        assert_eq!(body["request_id"], "conflict-request");
    }
}
