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
    client: Client,
    bases: HashSet<Url>,
    database: Database,
    locks: [Mutex<()>; 32],
    requests: Semaphore,
    pub sync: Semaphore,
}
fn base(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (matches!(url.scheme(), "http" | "https")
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
    pub fn new(approved: &[String], database: Database) -> Result<Self, String> {
        let bases = approved
            .iter()
            .map(|v| base(v).ok_or("An upstream must be a base HTTP(S) URL ending in /"))
            .collect::<Result<HashSet<_>, _>>()?;
        let client = pkgpod_http::builder(bases.iter().any(|url|url.scheme()=="https"))
            .no_proxy()
            .timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(8))
            .build()
            .map_err(|e| format!("Unable to initialize upstream HTTP client. HTTPS needs system CA certificates. {e}"))?;
        Ok(Self {
            client,
            bases,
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
    async fn response(&self, base: &str, path: &str, max: u64) -> ApiResult<Response> {
        if !m::valid_path(path) {
            return Err(upstream("Invalid archive path"));
        }
        let mut url = self.approved(base)?;
        url.path_segments_mut()
            .map_err(|_| bad("Invalid base URL"))?
            .pop_if_empty()
            .extend(path.split('/'));
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| upstream("Archive request failed"))?;
        if response.status() != StatusCode::OK || response.content_length().is_some_and(|n| n > max)
        {
            return Err(upstream(format!(
                "Expected a complete response within {max} bytes for {path} (HTTP {})",
                response.status()
            )));
        }
        Ok(response)
    }
    pub async fn metadata(&self, base: &str, path: &str, limit: u64) -> ApiResult<Vec<u8>> {
        let _permit = self.requests.acquire().await.map_err(internal)?;
        let mut r = self.response(base, path, limit).await?;
        let mut data = Vec::new();
        while let Some(chunk) = r
            .chunk()
            .await
            .map_err(|_| upstream("Incomplete metadata"))?
        {
            if (data.len() + chunk.len()) as u64 > limit {
                return Err(upstream("Metadata size limit exceeded"));
            }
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
        let response = self.response(&base, &path, file.size).await?;
        let reader =
            tokio_util::io::StreamReader::new(response.bytes_stream().map_err(io::Error::other));
        store
            .put_verified(reader, file.size, &file.sha256)
            .await
            .map_err(|_| upstream(format!("Unable to cache verified content for {path}")))?;
        Ok(())
    }
}
