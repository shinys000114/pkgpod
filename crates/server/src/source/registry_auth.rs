// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit pull-only token endpoints and content redirects. Never forward
//! downstream headers, credentials or upstream challenges to a third party.
use super::{ApiError, ApiResult, Remote, bad, upstream};
use reqwest::{Response, StatusCode, Url, header};
use serde::Deserialize;
use std::{path::PathBuf, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registry {
    pub url: String,
    pub tag_ttl: Option<u64>,
    pub max_bytes: Option<u64>,
    token_url: Option<String>,
    service: Option<String>,
    authorization_file: Option<PathBuf>,
    #[serde(default)]
    redirects: Vec<String>,
}
fn trusted(u: &Url) -> bool {
    (u.scheme() == "https"
        || (u.scheme() == "http" && matches!(u.host_str(), Some("127.0.0.1" | "[::1]"))))
        && u.has_host()
        && u.username().is_empty()
        && u.password().is_none()
        && u.fragment().is_none()
}
impl Registry {
    pub(super) fn validate(&self) -> Result<(), String> {
        if !super::base(&self.url).is_some_and(|u| trusted(&u) && u.path().starts_with("/v2/"))
            || self.token_url.is_some() != self.service.is_some()
            || self
                .token_url
                .as_ref()
                .is_some_and(|s| !Url::parse(s).is_ok_and(|u| trusted(&u) && u.query().is_none()))
            || self.tag_ttl.is_some_and(|t| t > 86400)
            || self.max_bytes == Some(0)
            || self
                .redirects
                .iter()
                .any(|s| !super::base(s).is_some_and(|u| trusted(&u)))
        {
            return Err(
                "Invalid registry URL, token service, redirect base or cache budget".into(),
            );
        }
        self.authorization().map_err(|e| e.2)?;
        Ok(())
    }
    fn authorization(&self) -> ApiResult<Option<header::HeaderValue>> {
        let Some(path) = &self.authorization_file else {
            return Ok(None);
        };
        let error = || bad("Expected a private registry authorization file");
        let meta = std::fs::symlink_metadata(path).map_err(|_| error())?;
        if !path.is_absolute() || !meta.is_file() || meta.len() > 16384 {
            return Err(error());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(error());
            }
        }
        let value = std::fs::read_to_string(path).map_err(|_| error())?;
        let value = value.trim();
        if !value.starts_with("Basic ") && !value.starts_with("Bearer ") {
            return Err(error());
        }
        let mut auth = header::HeaderValue::from_str(value).map_err(|_| error())?;
        auth.set_sensitive(true);
        Ok(Some(auth))
    }
    async fn token(&self, remote: &Remote, endpoint: &str, path: &str) -> ApiResult<String> {
        let name = path
            .rsplit_once('/')
            .and_then(|(prefix, _)| prefix.rsplit_once('/'))
            .map(|(name, _)| name)
            .ok_or_else(|| bad("Invalid OCI resource"))?;
        let namespace = Url::parse(&self.url).unwrap();
        let scope = format!(
            "repository:{}{}:pull",
            namespace.path().trim_start_matches("/v2/"),
            name
        );
        let mut request = remote.client.get(endpoint).query(&[
            ("service", self.service.as_deref().unwrap_or_default()),
            ("scope", scope.as_str()),
        ]);
        if let Some(value) = self.authorization()? {
            request = request.header(header::AUTHORIZATION, value);
        }
        let response = request.send().await.map_err(|_| unavailable())?;
        if response.status() != StatusCode::OK {
            return Err(upstream("Registry authorization failed"));
        }
        let payload: serde_json::Value =
            serde_json::from_slice(&Remote::bytes(response, 65536).await?)
                .map_err(|_| upstream("Invalid registry token response"))?;
        payload["token"]
            .as_str()
            .or_else(|| payload["access_token"].as_str())
            .filter(|s| !s.is_empty() && s.len() <= 16384)
            .map(str::to_owned)
            .ok_or_else(|| upstream("Missing registry token"))
    }
}
fn unavailable() -> ApiError {
    ApiError(
        StatusCode::BAD_GATEWAY,
        "registry_unavailable",
        "Registry temporarily unavailable".into(),
    )
}
impl Remote {
    pub(super) async fn registry_response(
        &self,
        base: &str,
        path: &str,
        accept: &str,
        max: u64,
    ) -> ApiResult<Response> {
        let rule = self.policies.registry(base);
        let mut request = self.request(base, path)?.header(header::ACCEPT, accept);
        if max > 256 << 20 && !self.traffic.enabled() {
            request = request.timeout(Duration::from_secs(90 + max.div_ceil(1 << 20)));
        }
        if let Some(policy) = rule {
            if let Some(endpoint) = &policy.token_url {
                request = request.bearer_auth(policy.token(self, endpoint, path).await?);
            } else if let Some(value) = policy.authorization()? {
                request = request.header(header::AUTHORIZATION, value);
            }
        }
        let mut response = request.send().await.map_err(|_| unavailable())?;
        for _ in 0..3 {
            if !response.status().is_redirection() {
                break;
            }
            let target = response
                .headers()
                .get(header::LOCATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|s| response.url().join(s).ok())
                .ok_or_else(|| upstream("Missing registry redirect"))?;
            if !trusted(&target)
                || !rule.is_some_and(|policy| {
                    policy.redirects.iter().any(|prefix| {
                        let root = Url::parse(prefix).unwrap();
                        root.origin() == target.origin() && target.path().starts_with(root.path())
                    })
                })
            {
                return Err(upstream("Registry redirect is outside approved storage"));
            }
            response = self
                .client
                .get(target)
                .send()
                .await
                .map_err(|_| unavailable())?;
        }
        if response.status().is_server_error() || response.status() == StatusCode::TOO_MANY_REQUESTS
        {
            return Err(unavailable());
        }
        Ok(response)
    }
}
