// SPDX-License-Identifier: AGPL-3.0-only
//! Restrict outbound requests to configured base URLs. The archive supplies
//! logical names, never the origin or arbitrary request headers.
use super::{ApiResult, bad, internal, upstream};
use futures_util::TryStreamExt;
use pkgpod_model::{self as m, Entry};
use pkgpod_sqlite::Database;
use pkgpod_storage::{Error, Store};
use reqwest::{Client, Response, StatusCode, Url};
use std::{collections::HashSet, io, time::Duration};
use tokio::sync::{Mutex, Semaphore};

pub(crate) struct Remote {
    pub(super) client: Client,
    pub(super) hints: super::directory::Hints,
    bases: HashSet<Url>,
    pub(super) pulls: super::pull::Cache,
    pub(super) policies: super::policy::Policies,
    database: Database,
    pub(super) locks: [Mutex<()>; 32],
    pub(super) requests: Semaphore,
    pub sync: Semaphore,
    pub(crate) calendar: crate::schedule::Calendar,
    pub(crate) load: std::sync::Arc<crate::load::Load>,
    pub(crate) traffic: crate::traffic::Policy,
}
pub(crate) fn base(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    ((matches!(url.scheme(), "http" | "https") || super::policy::rsync_url(&url, value))
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path().ends_with('/')
        && !value.contains(['\\', '\n', '\r']))
    .then_some(url)
}
impl Remote {
    pub fn new(
        approved: &[String],
        policy: Option<&std::path::Path>,
        traffic: crate::traffic::Policy,
        calendar: crate::schedule::Calendar,
        database: Database,
    ) -> Result<Self, String> {
        let bases = approved
            .iter()
            .map(|v| base(v).ok_or("An upstream must be a base HTTP(S) or rsync URL ending in /"))
            .collect::<Result<HashSet<_>, _>>()?;
        let client =
            pkgpod_http::builder(bases.iter().any(|url| url.scheme() == "https")).no_proxy();
        let client = client.read_timeout(Duration::from_secs(90));
        let client = if traffic.enabled() {
            client
        } else {
            client.timeout(Duration::from_secs(90))
        };
        let client=client.connect_timeout(Duration::from_secs(8))
            .build()
            .map_err(|e| format!("Unable to initialize upstream HTTP client. HTTPS needs system CA certificates. {e}"))?;
        Ok(Self {
            client,
            bases,
            pulls: Default::default(),
            policies: super::policy::Policies::load(policy)?,
            hints: Default::default(),
            load: traffic.load.clone(),
            traffic,
            calendar,
            database,
            locks: std::array::from_fn(|_| Mutex::new(())),
            requests: Semaphore::new(6),
            sync: Semaphore::new(2),
        })
    }
    pub fn approved(&self, value: &str) -> ApiResult<Url> {
        base(value)
            .filter(|v| self.bases.contains(v))
            .ok_or_else(|| bad("Configure this exact base URL with --allow-upstream URL/"))
    }
    /// Terraform registries can delegate archives to an explicitly
    /// approved storage base. Never follow undeclared service origins.
    pub(crate) fn approved_asset(&self, url: &Url) -> bool {
        url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none()
            && !url.path().contains('%')
            && self
                .bases
                .iter()
                .any(|base| url.origin() == base.origin() && url.path().starts_with(base.path()))
    }
    pub(super) fn request(&self, base: &str, path: &str) -> ApiResult<reqwest::RequestBuilder> {
        if !m::valid_path(path) {
            return Err(upstream("Invalid archive path"));
        }
        let mut url = self.approved(base)?;
        url.path_segments_mut()
            .map_err(|_| bad("Invalid base URL"))?
            .pop_if_empty()
            .extend(path.split('/'));
        Ok(self.client.get(url))
    }
    // Chart indexes provide a digest but no size. A proxy pins both
    // before it exposes a route, and fetches the body only on first use.
    pub(super) async fn chart_size(&self, base: &str, path: &str) -> ApiResult<u64> {
        let _permit = self.requests.acquire().await.map_err(internal)?;
        let mut request = self.request(base, path)?.build().map_err(internal)?;
        *request.method_mut() = reqwest::Method::HEAD;
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|_| upstream("Chart HEAD failed"))?;
        if response.status() != StatusCode::OK {
            return Err(upstream("Helm proxy requires HTTP 200 for HEAD"));
        }
        response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .filter(|n| (1..=256u64 << 20).contains(n))
            .ok_or_else(|| upstream("Helm proxy requires chart Content-Length up to 256 MiB"))
    }

    pub(super) async fn response(
        &self,
        base: &str,
        path: &str,
        max: u64,
    ) -> ApiResult<Option<Response>> {
        let mut request = self.request(base, path)?;
        if max > 256 << 20 && !self.traffic.enabled() {
            // Allow one MiB/s per stream even when six fetches share the
            // lowest adaptive cap. The per-read idle timeout still applies.
            request = request.timeout(Duration::from_secs(90 + max.div_ceil(1 << 20)));
        }
        let response = request
            .send()
            .await
            .map_err(|_| upstream("Archive request failed"))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if response.status() != StatusCode::OK || response.content_length().is_some_and(|n| n > max)
        {
            return Err(upstream(format!(
                "Expected a complete response within {max} bytes for {path} (HTTP {})",
                response.status()
            )));
        }
        Ok(Some(response))
    }
    pub async fn metadata(&self, base: &str, path: &str, limit: u64) -> ApiResult<Vec<u8>> {
        self.optional_metadata(base, path, limit)
            .await?
            .ok_or_else(|| upstream(format!("Missing upstream file {path} (HTTP 404)")))
    }
    /// Only a definitive 404 indicates removal. A timeout, a partial
    /// response or any other error must leave the old release intact.
    pub async fn optional_metadata(
        &self,
        base: &str,
        path: &str,
        limit: u64,
    ) -> ApiResult<Option<Vec<u8>>> {
        let _permit = self.requests.acquire().await.map_err(internal)?;
        if base.starts_with("rsync://") {
            return self.policies.metadata(base, path, limit).await;
        }
        let Some(response) = self.response(base, path, limit).await? else {
            return Ok(None);
        };
        Self::bytes(response, limit).await.map(Some)
    }

    pub(crate) async fn registry(
        &self,
        base: &str,
        path: &str,
        accept: &str,
        limit: u64,
        referrers: bool,
    ) -> ApiResult<Option<(Vec<u8>, String)>> {
        let _permit = self.requests.acquire().await.map_err(internal)?;
        let response = self.registry_response(base, path, accept, limit).await?;
        if !referrers && response.status() == StatusCode::NOT_FOUND {
            return Err(super::ApiError(
                StatusCode::NOT_FOUND,
                "manifest_unknown",
                "Unknown registry manifest".into(),
            ));
        }
        if referrers
            && matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            )
        {
            return Ok(None);
        }
        if response.status() != StatusCode::OK
            || response.content_length().is_some_and(|n| n > limit)
        {
            return Err(upstream(format!(
                "Expected a complete OCI response for {path} (HTTP {})",
                response.status()
            )));
        }
        if referrers && response.headers().contains_key("link") {
            return Err(upstream(
                "Paginated OCI referrers exceed the supported selection",
            ));
        }
        let media = response
            .headers()
            .get("content-type")
            .and_then(|m| m.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let digest = response.headers().get("docker-content-digest").cloned();
        let data = Self::bytes(response, limit).await?;
        if let Some(hash) = digest {
            use sha2::{Digest, Sha256};
            if hash != format!("sha256:{}", hex::encode(Sha256::digest(&data))) {
                return Err(upstream("OCI digest header mismatch"));
            }
        }
        Ok(Some((data, media)))
    }

    pub(super) async fn bytes(mut r: Response, limit: u64) -> ApiResult<Vec<u8>> {
        let mut data = Vec::new();
        while let Some(chunk) = r
            .chunk()
            .await
            .map_err(|_| upstream("Incomplete metadata"))?
        {
            if (data.len() + chunk.len()) as u64 > limit {
                return Err(upstream("Metadata size limit exceeded"));
            }
            crate::traffic::receive(chunk.len()).await;
            data.extend_from_slice(&chunk);
        }
        Ok(data)
    }
    pub async fn ensure(&self, store: &Store, file: &Entry, origin: Option<&str>) -> ApiResult<()> {
        let slot = file
            .sha256
            .as_bytes()
            .iter()
            .take(4)
            .fold(0usize, |a, &b| a * 17 + b as usize)
            % self.locks.len();
        let _lock = self.locks[slot].lock().await;
        match store.verify(&file.sha256, file.size).await {
            Ok(()) => return Ok(()),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let (base, path) = if let Some(url) = origin {
            (url.to_owned(), file.path.clone())
        } else {
            let db = self.database.clone();
            let file = file.clone();
            tokio::task::spawn_blocking(move || db.proxy_url(&file))
                .await
                .map_err(internal)??
                .ok_or_else(|| internal("Missing stored object"))?
        };
        let _permit = self.requests.acquire().await.map_err(internal)?;
        if base.starts_with("rsync://") {
            self.approved(&base)?;
            let reader = self
                .policies
                .file(&base, &path)
                .await?
                .ok_or_else(|| upstream("Missing rsync object"))?;
            store.put_verified(reader, file.size, &file.sha256).await?;
            return Ok(());
        }
        let response = if path.ends_with(&format!("/blobs/sha256:{}", file.sha256))
            && self.policies.registry(&base).is_some()
        {
            let response = self
                .registry_response(&base, &path, "*/*", file.size)
                .await?;
            if response.status() != StatusCode::OK
                || response.content_length().is_some_and(|n| n != file.size)
            {
                return Err(upstream("Incomplete registry blob"));
            }
            response
        } else {
            self.response(&base, &path, file.size)
                .await?
                .ok_or_else(|| upstream(format!("Missing upstream file {path} (HTTP 404)")))?
        };
        let reader = tokio_util::io::StreamReader::new(Box::pin(
            response
                .bytes_stream()
                .and_then(crate::traffic::received)
                .map_err(io::Error::other),
        ));
        store
            .put_verified(reader, file.size, &file.sha256)
            .await
            .map_err(|_| upstream(format!("Unable to cache verified content for {path}")))?;
        Ok(())
    }
}
