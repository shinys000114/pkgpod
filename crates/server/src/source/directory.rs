// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in Files origins without a pkgpod manifest. An autoindex link only
//! supplies one child name. Every request is rebuilt from the approved base.
use super::{ApiResult, Remote, Service, SourceInput, Store, guide, internal, upstream};
use futures_util::TryStreamExt;
use pkgpod_model::{Entry, MAX_FILE_BYTES, valid_path};
use quick_xml::{Reader, events::Event};
use reqwest::{StatusCode, Url, header};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    io,
};
use tokio::sync::Mutex;

const MAX_LISTING: u64 = 8 << 20;
const MAX_LISTINGS: u64 = 64 << 20;
const MAX_FILES: usize = 100_000;
const MAX_DIRS: usize = 4096;
const MAX_DEPTH: usize = 16;
const MAX_PATH_BYTES: usize = 32 << 20;

#[derive(Clone)]
struct Hint {
    etag: header::HeaderValue,
    sha256: String,
    size: u64,
}

/// Small, expendable process-local hints for conditional GETs. A hint is
/// never sufficient to publish a cached object without checking its bytes.
#[derive(Default)]
pub(super) struct Hints(Mutex<HashMap<[u8; 32], Hint>>);

fn child(href: &str, directory: &Url) -> Option<(String, bool)> {
    if href.contains(['?', '#', '\\']) {
        return None;
    }
    let tail = href
        .strip_prefix(directory.as_str())
        .or_else(|| href.strip_prefix(directory.path()))
        .or_else(|| href.strip_prefix("./"))
        .unwrap_or(href);
    let name = tail.strip_suffix('/').unwrap_or(tail);
    let name = percent_encoding::percent_decode_str(name)
        .decode_utf8()
        .ok()?;
    (valid_path(&name) && !name.contains(['/', ':', '?', '#', '%']))
        .then(|| (name.into_owned(), tail.ends_with('/')))
}

/// Read autoindex anchors, tolerating HTML void elements and case. Do not
/// interpret embedded scripts, base URLs, parent links or sorting controls.
fn children(html: &[u8], directory: &Url) -> ApiResult<BTreeSet<(String, bool)>> {
    let mut reader = Reader::from_reader(html);
    reader.config_mut().check_end_names = false;
    reader.config_mut().allow_unmatched_ends = true;
    let invalid = || upstream("Expected a readable HTTP directory listing");
    let mut children = BTreeSet::new();
    let mut anchors = false;
    loop {
        match reader.read_event().map_err(|_| invalid())? {
            Event::Start(e) | Event::Empty(e) if e.name().as_ref().eq_ignore_ascii_case("a") => {
                for attr in e.html_attributes().with_checks(false) {
                    let attr = attr.map_err(|_| invalid())?;
                    if attr.key.as_ref().eq_ignore_ascii_case("href") {
                        anchors = true;
                        let href =
                            quick_xml::escape::unescape(&attr.value).map_err(|_| invalid())?;
                        if let Some(item) = child(&href, directory) {
                            children.insert(item);
                            if children.len() > MAX_FILES + MAX_DIRS {
                                return Err(upstream("Too many HTTP directory entries"));
                            }
                        }
                        break;
                    }
                }
            }
            Event::Eof => break,
            _ => (),
        }
    }
    // SimpleHTTPRequestHandler renders empty directories as an empty list.
    if !anchors && !html.windows(21).any(|s| s == b"Directory listing for") {
        return Err(invalid());
    }
    Ok(children)
}

async fn listing(remote: &Remote, base: &str, path: &str, limit: u64) -> ApiResult<(Url, Vec<u8>)> {
    let mut url = remote.approved(base)?;
    if !path.is_empty() {
        url.path_segments_mut()
            .map_err(|_| upstream("Invalid directory URL"))?
            .pop_if_empty()
            .extend(path.split('/'))
            .push("");
    }
    let _permit = remote.requests.acquire().await.map_err(internal)?;
    let response = remote
        .client
        .get(url.clone())
        .send()
        .await
        .map_err(|_| upstream("Directory listing request failed"))?;
    if response.status() != StatusCode::OK || response.content_length().is_some_and(|n| n > limit) {
        return Err(upstream(
            "Expected HTTP 200 and a bounded directory listing",
        ));
    }
    Ok((url, Remote::bytes(response, limit).await?))
}

pub(super) async fn mirror(s: &Service, input: &SourceInput) -> ApiResult<Vec<Entry>> {
    let mut queue = VecDeque::from([(String::new(), 0)]);
    let mut directories = 1;
    let mut remaining = MAX_LISTINGS;
    let mut paths = MAX_PATH_BYTES;
    let prefix = guide::prefix(&input.config);
    let mut files = Vec::new();
    while let Some((parent, depth)) = queue.pop_front() {
        let (url, html) =
            listing(&s.remote, &input.url, &parent, remaining.min(MAX_LISTING)).await?;
        remaining -= html.len() as u64;
        let items = tokio::task::spawn_blocking(move || children(&html, &url))
            .await
            .map_err(internal)??;
        for (name, directory) in items {
            let path = if parent.is_empty() {
                name
            } else {
                format!("{parent}/{name}")
            };
            if !valid_path(&path) || !valid_path(&format!("{prefix}{path}")) {
                return Err(upstream("Invalid or overlong HTTP mirror path"));
            }
            paths = paths
                .checked_sub(path.len())
                .ok_or_else(|| upstream("HTTP mirror path budget exceeded"))?;
            if directory {
                directories += 1;
                if directories > MAX_DIRS || depth >= MAX_DEPTH {
                    return Err(upstream("HTTP mirror exceeds 4096 directories or depth 16"));
                }
                queue.push_back((path, depth + 1));
            } else {
                if files.len() >= MAX_FILES {
                    return Err(upstream("HTTP mirror exceeds 100000 files"));
                }
                guide::check_mount(&format!("{prefix}{path}"))?;
                let entry = download(&s.remote, &s.store, &input.url, &path, MAX_FILE_BYTES, true)
                    .await?
                    .ok_or_else(|| upstream(format!("Missing file in HTTP directory: {path}")))?;
                files.push(entry);
            }
        }
    }
    if files.is_empty() {
        return Err(upstream("Directory listing contains no supported files"));
    }
    Ok(files)
}

pub(super) async fn proxy(
    app: &crate::App,
    mount: &pkgpod_sqlite::registry_cache::RegistryMount,
    path: &str,
    stale: bool,
) -> ApiResult<Entry> {
    let id = mount.id;
    let db = app.database.clone();
    let key = path.to_string();
    let budget = tokio::task::spawn_blocking(move || db.files_cache_budget(id, &key))
        .await
        .map_err(internal)??;
    if let Some(file) = download(
        &app.remote,
        &app.store,
        &mount.input.url,
        path,
        budget.min(MAX_FILE_BYTES),
        false,
    )
    .await?
    {
        return Ok(file);
    }
    // Only authoritative removal drops an expired mutable path. Prior
    // checkpoint versions remain available through the versioned Files API.
    if stale {
        let db = app.database.clone();
        let key = path.to_string();
        tokio::task::spawn_blocking(move || db.remove_stale_file(id, &key))
            .await
            .map_err(internal)??;
    }
    Err(pkgpod_model::Error::NotFound.into())
}

async fn download(
    remote: &Remote,
    store: &Store,
    base: &str,
    path: &str,
    limit: u64,
    conditional: bool,
) -> ApiResult<Option<Entry>> {
    let _permit = remote.requests.acquire().await.map_err(internal)?;
    let mut request = remote.request(base, path)?;
    let key: [u8; 32] = Sha256::new()
        .chain_update(base)
        .chain_update([0])
        .chain_update(path)
        .finalize()
        .into();
    let hint = if conditional {
        remote.hints.0.lock().await.get(&key).cloned()
    } else {
        None
    };
    if let Some(previous) = &hint {
        request = request.header(header::IF_NONE_MATCH, &previous.etag);
    }
    if !remote.traffic.enabled() {
        request = request.timeout(std::time::Duration::from_secs(90 + limit.div_ceil(1 << 20)));
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| upstream("HTTP file request failed"))?;
    if response.status() == StatusCode::NOT_MODIFIED
        && let Some(previous) = hint
    {
        match store.verify(&previous.sha256, previous.size).await {
            Ok(()) => {
                return Ok(Some(Entry {
                    path: path.into(),
                    sha256: previous.sha256,
                    size: previous.size,
                }));
            }
            Err(pkgpod_storage::Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                let Some(full) = remote.response(base, path, limit).await? else {
                    return Ok(None);
                };
                response = full;
            }
            Err(e) => return Err(e.into()),
        }
    }
    if matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
        return Ok(None);
    }
    if response.status() != StatusCode::OK
        || response.content_length().is_some_and(|n| n > limit)
        || response.headers().contains_key(header::CONTENT_RANGE)
    {
        return Err(upstream(format!(
            "Expected a complete HTTP file within {limit} bytes"
        )));
    }
    let etag = response
        .headers()
        .get(header::ETAG)
        .filter(|tag| {
            let raw = tag.as_bytes();
            (2..=256).contains(&raw.len()) && raw.starts_with(b"\"") && raw.ends_with(b"\"")
        })
        .cloned();
    let reader = tokio_util::io::StreamReader::new(Box::pin(
        response
            .bytes_stream()
            .and_then(crate::traffic::received)
            .map_err(io::Error::other),
    ));
    let blob = store.put(reader, limit).await.map_err(|e| match e {
        pkgpod_storage::Error::Input(_) | pkgpod_storage::Error::TooLarge => {
            upstream("Incomplete or oversized HTTP file")
        }
        _ => e.into(),
    })?;
    if conditional {
        let mut hints = remote.hints.0.lock().await;
        hints.remove(&key);
        if hints.len() < MAX_FILES
            && let Some(etag) = etag
        {
            hints.insert(
                key,
                Hint {
                    etag,
                    sha256: blob.sha256.clone(),
                    size: blob.size,
                },
            );
        }
    }
    Ok(Some(Entry {
        path: path.into(),
        sha256: blob.sha256,
        size: blob.size,
    }))
}
