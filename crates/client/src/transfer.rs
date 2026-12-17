// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{Entry, Publish, UploadInput, UploadStatus, Version};
use reqwest::{Response, StatusCode, header};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::args::{Commit, Upload};
use crate::display::print_json;
use crate::http::{Api, Error, Result, checked, file_path, read, request_id};

const MAX_UPLOAD: u64 = 256 << 20;
const CHUNK: u64 = 8 << 20;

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

async fn describe(file: &mut File, size: u64) -> Result<UploadInput> {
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
                tokio::time::sleep(Duration::from_millis(200 << retries)).await;
                retries += 1;
            }
            result => return result,
        }
    }
}

pub(crate) async fn publish(
    api: &Api,
    name: &str,
    commit: Commit,
    uploads: Vec<Upload>,
    delete: Vec<String>,
) -> Result<Version> {
    let publish = api.repo(name, "publish")?;
    request_id(&commit.request_id)?;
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
    for upload in &uploads {
        let info = tokio::fs::metadata(&upload.local)
            .await
            .map_err(|e| Error::input(format!("{}: {e}", upload.local.display())))?;
        if !info.is_file() || info.len() > MAX_UPLOAD {
            return Err(Error::input(format!(
                "{}: expected a regular file of at most 256 MiB",
                upload.local.display()
            )));
        }
    }

    let blobs = api.root.join("blobs").expect("constant relative URL");
    let mut put = Vec::with_capacity(uploads.len());
    for Upload { path, local } in uploads {
        let file = File::open(&local).await?;
        let info = file.metadata().await?;
        let size = info.len();
        if !info.is_file() || size > MAX_UPLOAD {
            return Err(Error::input(format!(
                "{}: file changed after validation",
                local.display()
            )));
        }
        let blob: UploadInput = if size >= CHUNK {
            resumable(api, name, file, size).await?
        } else {
            read(
                api.client
                    .put(blobs.clone())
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
        put.push(Entry {
            path,
            sha256: blob.sha256,
            size,
        });
    }
    read(api.client.post(publish).json(&Publish {
        base: commit.expected_version,
        request_id: commit.request_id,
        put,
        delete,
    }))
    .await
}

async fn stream(mut response: Response, out: &mut (impl AsyncWrite + Unpin)) -> Result<u64> {
    let expected = response.content_length();
    let mut size = 0;
    while let Some(chunk) = response.chunk().await? {
        out.write_all(&chunk).await?;
        size += chunk.len() as u64;
    }
    out.flush().await?;
    if expected.is_some_and(|len| len != size) {
        return Err(Error::protocol("incomplete download"));
    }
    Ok(size)
}

pub(crate) async fn download(
    api: &Api,
    name: &str,
    path: &str,
    version: Option<u64>,
    range: Option<&str>,
    output: Option<&Path>,
    json: bool,
) -> Result<()> {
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
    let Some(output) = output else {
        stream(response, &mut tokio::io::stdout()).await?;
        return Ok(());
    };

    // The destination appears only after receiving the final byte.
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = tempfile::NamedTempFile::new_in(dir)?;
    let mut file = File::from_std(temp.reopen()?);
    let size = stream(response, &mut file).await?;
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
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n")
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
        let error = download(&api, "builds", "x", None, None, Some(&path), false)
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
        download(&api, "builds", "x", None, None, Some(&path), false)
            .await
            .unwrap();
        let api = server(b"xyz").await;
        assert!(
            download(&api, "builds", "x", None, None, Some(&path), false)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
