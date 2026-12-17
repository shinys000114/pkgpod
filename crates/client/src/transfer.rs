// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{Entry, Publish, UploadInput, UploadStatus, Version};
use reqwest::{Response, StatusCode, header};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, IsTerminal, SeekFrom};
use std::path::Path;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::args::{Commit, Upload};
use crate::display::print_json;
use crate::http::{Api, Error, Result, checked, file_path, read, request_id};

pub(crate) use pkgpod_model::MAX_FILE_BYTES as MAX_UPLOAD;
const CHUNK: u64 = 8 << 20;

fn progress(message: std::fmt::Arguments<'_>) {
    if io::stderr().is_terminal() && io::stdout().is_terminal() {
        eprintln!("{message}");
    }
}

fn validate(cursor: &UploadStatus, expected: &UploadInput) -> Result<()> {
    if cursor.id.len() != 64
        || !cursor
            .id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        || cursor.offset > expected.size
        || cursor.size != expected.size
        || cursor.sha256 != expected.sha256
    {
        return Err(Error::protocol(
            "unexpected upload identity, size or offset",
        ));
    }
    Ok(())
}

pub(crate) async fn describe(file: &mut File, size: u64) -> Result<UploadInput> {
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n]).await?;
        hash.update(&buf[..n]);
        remaining -= n as u64;
    }
    if file.read(&mut buf[..1]).await? != 0 {
        return Err(Error::input("file grew while computing the upload digest"));
    }
    Ok(UploadInput {
        size,
        sha256: hex::encode(hash.finalize()),
    })
}

async fn resume(
    api: &Api,
    name: &str,
    file: &mut File,
    expected: &UploadInput,
) -> Result<UploadInput> {
    let mut url = api.repo(name, "uploads")?;
    let mut cursor: UploadStatus = read(api.client.post(url.clone()).json(expected)).await?;
    validate(&cursor, expected)?;
    url.path_segments_mut().expect("HTTP URL").push(&cursor.id);
    if cursor.offset > 0 {
        progress(format_args!(
            "Resuming at {} / {} B",
            cursor.offset, expected.size
        ));
    }
    file.seek(SeekFrom::Start(cursor.offset)).await?;
    while cursor.offset < expected.size {
        let size = (expected.size - cursor.offset).min(CHUNK);
        let mut data = vec![0; size as usize];
        file.read_exact(&mut data).await?;
        let next: UploadStatus = read(
            api.client
                .put(url.clone())
                .query(&[("offset", cursor.offset)])
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(data),
        )
        .await?;
        validate(&next, expected)?;
        if next.id != cursor.id || next.offset != cursor.offset + size {
            return Err(Error::protocol("unexpected upload acknowledgment"));
        }
        cursor = next;
        progress(format_args!(
            "Stored {} / {} B",
            cursor.offset, expected.size
        ));
    }
    if file.metadata().await?.len() != expected.size {
        return Err(Error::input("file size changed during upload"));
    }
    url.path_segments_mut().expect("HTTP URL").push("finish");
    let result: UploadInput = read(api.client.post(url).json(&serde_json::json!({}))).await?;
    if &result != expected {
        return Err(Error::protocol("staged file differs from requested upload"));
    }
    Ok(result)
}

async fn resumable(api: &Api, name: &str, mut file: File, size: u64) -> Result<UploadInput> {
    let expected = describe(&mut file, size).await?;
    // If the previous response was lost, the server may already have stored
    // the chunk. Reopen by digest instead of blindly resending at a stale offset.
    let mut retries = 0;
    loop {
        match resume(api, name, &mut file, &expected).await {
            Err(e) if retries < 2 && e.retryable_upload() => {
                progress(format_args!(
                    "Rechecking upload checkpoint (retry {}/2)",
                    retries + 1
                ));
                tokio::time::sleep(Duration::from_millis(200 << retries)).await;
                retries += 1;
            }
            result => return result,
        }
    }
}

pub(crate) struct PublishOptions {
    pub collect_dsc: bool,
    pub attributes: Option<std::path::PathBuf>,
}

pub(crate) async fn publish(
    api: &Api,
    name: &str,
    branch: Option<String>,
    commit: Commit,
    mut uploads: Vec<Upload>,
    delete: Vec<String>,
    options: PublishOptions,
) -> Result<Version> {
    let PublishOptions {
        collect_dsc,
        attributes,
    } = options;
    let publish = if let Some(reference) = &branch {
        crate::http::repo_name(reference)?;
        let mut url = api.repo(name, "refs")?;
        url.path_segments_mut().expect("HTTP URL").push("publish");
        url
    } else {
        api.repo(name, "publish")?
    };
    request_id(&commit.request_id)?;
    let fields = attributes
        .as_deref()
        .map(crate::sbom::attributes::prepare)
        .transpose()?;
    if let Some((_, snapshot)) = &fields {
        uploads.push(Upload {
            path: crate::sbom::attributes::PATH.into(),
            local: snapshot.path().to_owned(),
        });
    }
    if uploads.len() + delete.len() > 1000 {
        return Err(Error::input("publish accepts up to 1000 changes"));
    }

    // Check the entire batch before staging any objects.
    let mut paths = HashSet::new();
    for path in uploads.iter().map(|u| &u.path).chain(&delete) {
        file_path(path)?;
        if !paths.insert(path) {
            return Err(Error::input(format!("{path}: duplicate change")));
        }
    }
    let expected = if collect_dsc {
        crate::dsc::collect(api, name, commit.expected_version, &mut uploads, &delete).await?
    } else {
        Default::default()
    };
    for upload in &uploads {
        let info = tokio::fs::metadata(&upload.local)
            .await
            .map_err(|e| Error::input(format!("{}: {e}", upload.local.display())))?;
        if !info.is_file() || info.len() > MAX_UPLOAD {
            return Err(Error::input(format!(
                "{}: expected a regular file of at most 10 GiB",
                upload.local.display()
            )));
        }
    }

    let count = uploads.len();
    let mut put = Vec::with_capacity(count);
    for Upload { path, local } in uploads {
        progress(format_args!("File {} / {}", put.len() + 1, count));
        let blob = stage(api, name, &local).await?;
        let size = blob.size;
        if let Some(file) = expected.get(&path)
            && (size != file.size || blob.sha256 != file.sha256)
        {
            return Err(Error::input(format!(
                "{path}: file changed since descriptor validation"
            )));
        }
        put.push(Entry {
            path,
            sha256: blob.sha256,
            size,
        });
    }
    if let Some((document, _)) = &fields {
        document.check_files(&put)?;
    }
    let change = Publish {
        base: commit.expected_version,
        request_id: commit.request_id,
        put,
        delete,
    };
    let request = api.client.post(publish);
    read(if let Some(branch) = branch {
        request.json(&pkgpod_model::BranchPublish { branch, change })
    } else {
        request.json(&change)
    })
    .await
}

pub(crate) async fn stage(api: &Api, name: &str, local: &Path) -> Result<UploadInput> {
    let blobs = api.root.join("blobs").expect("constant relative URL");
    let file = File::open(local).await?;
    let info = file.metadata().await?;
    let size = info.len();
    if !info.is_file() || size > MAX_UPLOAD {
        return Err(Error::input(format!(
            "{}: file changed after validation",
            local.display()
        )));
    }
    progress(format_args!("Staging {size} B"));
    let blob: UploadInput = if size >= CHUNK {
        resumable(api, name, file, size).await?
    } else {
        read(
            api.client
                .put(blobs)
                .query(&[("repo", name)])
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, size)
                .body(file),
        )
        .await?
    };
    if blob.size != size {
        return Err(Error::protocol(format!(
            "{}: expected {size} bytes, staged {}",
            local.display(),
            blob.size
        )));
    }
    Ok(blob)
}

type Checksum = [u8; 32];

pub(crate) fn expected_digest(value: &str) -> Result<Checksum> {
    let mut digest = [0u8; 32];
    hex::decode_to_slice(value, &mut digest)
        .map_err(|_| Error::input("expected 64 hexadecimal SHA-256 digits"))?;
    Ok(digest)
}

fn response_digest(response: &Response, expected: Option<Checksum>) -> Result<Checksum> {
    let digest = response
        .headers()
        .get(header::ETAG)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix('"')?.strip_suffix('"'))
        .and_then(|v| expected_digest(v).ok())
        .ok_or_else(|| Error::protocol("missing or invalid SHA-256 ETag"))?;
    if expected.is_some_and(|pin| pin != digest) {
        return Err(Error::protocol(
            "selected file does not match the expected SHA-256",
        ));
    }
    Ok(digest)
}

async fn stream(
    mut response: Response,
    out: &mut (impl AsyncWrite + Unpin),
    verify: Option<Checksum>,
) -> Result<u64> {
    let expected = response.content_length();
    let mut size = 0;
    let mut hash = Sha256::new();
    while let Some(chunk) = response.chunk().await? {
        if verify.is_some() {
            hash.update(&chunk);
        }
        out.write_all(&chunk).await?;
        size += chunk.len() as u64;
    }
    out.flush().await?;
    if expected.is_some_and(|len| len != size) {
        return Err(Error::protocol("incomplete download"));
    }
    if let Some(expected) = verify
        && Checksum::from(hash.finalize()) != expected
    {
        return Err(Error::protocol("download SHA-256 mismatch"));
    }
    Ok(size)
}

#[derive(Default)]
pub(crate) struct DownloadOptions<'a> {
    pub range: Option<&'a str>,
    pub expected: Option<Checksum>,
    pub output: Option<&'a Path>,
    pub json: bool,
}

pub(crate) async fn download(
    api: &Api,
    name: &str,
    path: &str,
    version: Option<u64>,
    options: DownloadOptions<'_>,
) -> Result<()> {
    let DownloadOptions {
        range,
        expected,
        output,
        json,
    } = options;
    file_path(path)?;
    if json && output.is_none() {
        return Err(Error::input("--json requires --output FILE for downloads"));
    }
    if json && output.is_some_and(|p| p.to_str().is_none()) {
        return Err(Error::input("--json requires a UTF-8 output path"));
    }
    let mut request = api
        .client
        .get(api.repo(name, "download")?)
        .query(&[("path", path)]);
    if let Some(v) = version {
        request = request.query(&[("version", v)]);
    }
    if let Some(range) = range {
        let spec = range.strip_prefix("bytes=").unwrap_or(range);
        request = request.header(header::RANGE, format!("bytes={spec}"));
    }
    let response = checked(request).await?;
    let expected_status = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    if response.status() != expected_status {
        return Err(Error::protocol(format!(
            "expected {expected_status}, got {}",
            response.status()
        )));
    }
    // Range responses describe the complete object in ETag. A standalone
    // range cannot establish its hash. Resume verifies the assembled file.
    let verify = if range.is_none() {
        Some(response_digest(&response, expected)?)
    } else {
        None
    };
    let Some(output) = output else {
        stream(response, &mut tokio::io::stdout(), verify).await?;
        return Ok(());
    };

    // The destination appears only after receiving the final byte.
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = tempfile::NamedTempFile::new_in(dir)?;
    let mut file = File::from_std(temp.reopen()?);
    let size = stream(response, &mut file, verify).await?;
    file.sync_all().await?;
    drop(file);
    temp.persist_noclobber(output).map_err(|e| {
        std::io::Error::new(e.error.kind(), format!("{}: {}", output.display(), e.error))
    })?;
    if json {
        print_json(&serde_json::json!({"path":path,"output":output,"size":size}))?;
    }
    Ok(())
}

async fn pinned_body(
    api: &Api,
    name: &str,
    version: u64,
    entry: &Entry,
    offset: u64,
) -> Result<Response> {
    let etag = format!("\"{}\"", entry.sha256);
    let mut req = api
        .client
        .get(api.repo(name, "download")?)
        .query(&[("version", version)])
        .query(&[("path", &entry.path)]);
    if offset > 0 {
        req = req
            .header(header::RANGE, format!("bytes={offset}-"))
            .header(header::IF_RANGE, &etag);
    }
    let response = checked(req).await?;
    let status_ok = if offset > 0 {
        let range = format!("bytes {}-{}/{}", offset, entry.size - 1, entry.size);
        response.status() == StatusCode::PARTIAL_CONTENT
            && response
                .headers()
                .get(header::CONTENT_RANGE)
                .is_some_and(|v| v == range.as_str())
    } else {
        response.status() == StatusCode::OK
    };
    if !status_ok
        || response
            .headers()
            .get(header::ETAG)
            .is_none_or(|v| v != etag.as_str())
        || response.content_length() != Some(entry.size - offset)
    {
        return Err(Error::protocol(
            "download does not match the pinned file and byte range",
        ));
    }
    Ok(response)
}

pub(crate) async fn verify_body(api: &Api, name: &str, version: u64, entry: &Entry) -> Result<()> {
    let response = pinned_body(api, name, version, entry, 0).await?;
    let digest = response_digest(&response, None)?;
    stream(response, &mut tokio::io::sink(), Some(digest)).await?;
    Ok(())
}

// For resumed transfers, verify the saved prefix together with the suffix.
// A stale If-Range validator can return a 200, which must never be appended.
pub(crate) async fn receive(
    api: &Api,
    name: &str,
    version: u64,
    entry: &Entry,
    file: &mut File,
) -> Result<u64> {
    let offset = file.seek(SeekFrom::End(0)).await?;
    if offset > entry.size {
        return Err(Error::input(
            "partial file exceeds the selected object size",
        ));
    }
    if offset < entry.size || entry.size == 0 {
        let response = pinned_body(api, name, version, entry, offset).await?;
        stream(response, file, None).await?;
    }
    file.sync_all().await?;
    file.rewind().await?;
    let actual = describe(file, entry.size).await?;
    if actual.sha256 != entry.sha256 {
        return Err(Error::protocol(
            "SHA-256 mismatch, discard the partial file and retry",
        ));
    }
    Ok(offset)
}

pub(crate) async fn resume_download(
    api: &Api,
    name: &str,
    path: &str,
    version: Option<u64>,
    expected: Option<Checksum>,
    output: &Path,
    json: bool,
) -> Result<()> {
    file_path(path)?;
    if output.try_exists()? || output.file_name().is_none() || (json && output.to_str().is_none()) {
        return Err(Error::input("expected a new output file"));
    }
    let state = crate::sync::selected_snapshot(api, name, version, path).await?;
    let entry = state
        .files
        .into_iter()
        .find(|f| f.path == path)
        .ok_or_else(|| Error::input("file missing at the selected version"))?;
    if expected.is_some_and(|pin| hex::encode(pin) != entry.sha256) {
        return Err(Error::protocol(
            "selected file does not match the expected SHA-256",
        ));
    }
    let mut key = Sha256::new();
    key.update(output.file_name().unwrap().as_encoded_bytes());
    key.update(entry.sha256.as_bytes());
    let partial = output.with_file_name(format!(".pkgpod-{}.part", hex::encode(key.finalize())));
    let handle = match std::fs::symlink_metadata(&partial) {
        Ok(meta) if meta.is_file() => std::fs::File::options()
            .read(true)
            .append(true)
            .open(&partial)?,
        Ok(_) => return Err(Error::input("expected a regular partial file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut opts = std::fs::File::options();
            opts.create_new(true).read(true).append(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            opts.open(&partial)?
        }
        Err(e) => return Err(e.into()),
    };
    handle
        .try_lock()
        .map_err(|_| Error::input("partial file is busy"))?;
    let mut file = File::from_std(handle);
    let offset = receive(api, name, state.version, &entry, &mut file).await?;
    std::fs::hard_link(&partial, output)?;
    std::fs::remove_file(&partial)?;
    if json {
        print_json(
            &serde_json::json!({"path":path,"output":output,"size":entry.size,"sha256":entry.sha256,"version":state.version,"resumed_from":offset}),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hashing_requires_the_opened_file_to_match_its_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.bin");
        let data = vec![17; 128 * 1024 + 15];
        std::fs::write(&path, &data).unwrap();
        let size = data.len() as u64;
        let mut file = File::open(&path).await.unwrap();
        let blob = describe(&mut file, size).await.unwrap();
        assert_eq!(blob.size, size);
        assert_eq!(blob.sha256, hex::encode(Sha256::digest(&data)));
        for changed in [size - 1, size + 1] {
            let mut file = File::open(&path).await.unwrap();
            assert!(describe(&mut file, changed).await.is_err());
        }
    }

    #[test]
    fn rejects_inconsistent_resume_metadata() {
        let blob = UploadInput {
            size: CHUNK,
            sha256: "a".repeat(64),
        };
        let mut progress = UploadStatus {
            id: "b".repeat(64),
            size: CHUNK,
            offset: CHUNK,
            sha256: blob.sha256.clone(),
        };
        assert!(validate(&progress, &blob).is_ok());
        progress.offset += 1;
        assert!(validate(&progress, &blob).is_err());
        progress.offset = 0;
        progress.sha256 = "c".repeat(64);
        assert!(validate(&progress, &blob).is_err());
        progress.sha256 = blob.sha256.clone();
        progress.id.clear();
        assert!(validate(&progress, &blob).is_err());
    }

    // Local server which sends a prescribed prefix of a three-byte file.
    async fn server(body: &'static [u8]) -> Api {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nETag: \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            socket.write_all(body).await.unwrap();
        });
        api
    }

    #[tokio::test]
    async fn incomplete_response_does_not_publish_the_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("download");
        let api = server(b"ab").await;
        let error = download(
            &api,
            "builds",
            "x",
            None,
            DownloadOptions {
                output: Some(&path),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.report(false).exit_code, 6);
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }

    #[tokio::test]
    async fn complete_response_does_not_clobber_previous_download() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("download");
        let api = server(b"abc").await;
        download(
            &api,
            "builds",
            "x",
            None,
            DownloadOptions {
                output: Some(&path),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let api = server(b"abc").await;
        assert!(
            download(
                &api,
                "builds",
                "x",
                None,
                DownloadOptions {
                    output: Some(&path),
                    ..Default::default()
                }
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
