// SPDX-License-Identifier: AGPL-3.0-only
//! At-least-once delivery to one explicitly configured HTTP endpoint. Receivers
//! should deduplicate by the delivery ID in the signed JSON, also sent as a header.

use std::{fs::File, io::Read, path::Path, time::Duration};

use super::{Params, Payload, Service, body, error::ApiResult, m, params};
use axum::{Json, extract::Path as ApiPath};
use hmac::{Hmac, Mac};
use pkgpod_sqlite::{
    Database,
    webhook::{Delivery, Queue},
};
use reqwest::{Client, Url};
use sha2_10::{Digest, Sha256};
use tokio::{task, time::sleep};

type Signer = Hmac<Sha256>;

fn signer(path: &Path) -> Result<Signer, String> {
    let mut key = Vec::new();
    File::open(path)
        .and_then(|f| f.take(4099).read_to_end(&mut key))
        .map_err(|_| "Cannot read --webhook-key-file")?;
    if key.ends_with(b"\n") {
        key.pop();
        if key.ends_with(b"\r") {
            key.pop();
        }
    }
    if !(16..=4096).contains(&key.len()) {
        return Err("Expected a 16–4096 byte webhook key, excluding one final newline".into());
    }
    Signer::new_from_slice(&key).map_err(|_| "Invalid webhook key".into())
}

pub(crate) fn start(
    db: Database,
    url: Option<&str>,
    key_file: Option<&Path>,
    all_events: bool,
    config: Option<&Path>,
) -> Result<Option<task::JoinHandle<()>>, String> {
    let (url, key_file) = match (url, key_file) {
        (None, None) => {
            Queue::configure(db, None).map_err(|e| e.to_string())?;
            return Ok(None);
        }
        (Some(url), Some(file)) => (url, file),
        _ => return Err("Provide both --webhook-url and --webhook-key-file".into()),
    };
    let url = Url::parse(url).map_err(|_| "Invalid --webhook-url")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("Expected an HTTP(S) webhook URL without credentials or fragment".into());
    }
    let key = signer(key_file)?;
    // The shared client disables redirects. The durable queue owns retries,
    // and each HTTP attempt must finish before its database lease expires.
    let client = pkgpod_http::builder(url.scheme() == "https")
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| "Could not initialize webhook client")?;
    let target = Sha256::digest(url.as_str().as_bytes()).into();
    let queue = match config {
        Some(path) => Queue::selected(db, target, super::WebhookPolicy::load(path)?),
        None => Queue::subscribe(db, Some(target), all_events),
    }
    .map_err(|e| e.to_string())?
    .expect("configured webhook target");
    Ok(Some(task::spawn(worker(queue, client, url, key))))
}

async fn send(client: &Client, url: &Url, key: &Signer, delivery: &Delivery) -> Option<u16> {
    let mut mac = key.clone();
    mac.update(delivery.payload.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    let mut request = client.post(url.clone());
    if let Some(revision) = &delivery.revision {
        request = request.header("X-Pkgpod-Template", revision);
    }
    request
        .header("Content-Type", "application/json")
        .header("X-Pkgpod-Delivery", &delivery.id)
        .header("X-Pkgpod-Attempt", delivery.attempt.to_string())
        .header("X-Pkgpod-Signature-256", format!("sha256={signature}"))
        .body(delivery.payload.clone())
        .send()
        .await
        .ok()
        .map(|response| response.status().as_u16())
}

async fn worker(queue: Queue, client: Client, url: Url, key: Signer) {
    loop {
        let db = queue.clone();
        let event = match task::spawn_blocking(move || db.claim()).await {
            Ok(Ok(Some(event))) => event,
            Ok(Ok(None)) => {
                sleep(Duration::from_millis(500)).await;
                continue;
            }
            _ => {
                eprintln!("Webhook queue unavailable");
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let status = send(&client, &url, &key, &event).await;
        // Do not log the destination, response body or request details.
        if !matches!(status, Some(200..=299)) {
            let outcome = status.map_or_else(|| "transport error".into(), |s| format!("HTTP {s}"));
            eprintln!(
                "Webhook {} attempt {} failed ({outcome})",
                event.id, event.attempt
            );
        }
        let db = queue.clone();
        if !matches!(
            task::spawn_blocking(move || db.finish(&event, status)).await,
            Ok(Ok(()))
        ) {
            eprintln!("Could not save webhook attempt outcome");
            sleep(Duration::from_secs(5)).await;
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page {
    after: Option<u64>,
    limit: Option<u32>,
}

pub(super) async fn list(s: Service, input: Params<Page>) -> ApiResult<Json<Vec<m::WebhookEvent>>> {
    let page = params(input)?;
    s.query(move |db| db.webhook_events(page.after.unwrap_or(0), page.limit.unwrap_or(50)))
        .await
        .map(Json)
}

pub(super) async fn detail(
    s: Service,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<m::WebhookDetail>> {
    s.query(move |db| db.webhook_detail(&id)).await.map(Json)
}

pub(super) async fn retry(
    s: Service,
    ApiPath(id): ApiPath<String>,
    input: Payload<m::WebhookRetry>,
) -> ApiResult<Json<m::WebhookEvent>> {
    let retry = body(input)?;
    s.query(move |db| db.webhook_retry(&id, retry.expected_attempt))
        .await
        .map(Json)
}
