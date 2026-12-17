// SPDX-License-Identifier: AGPL-3.0-only
//! Mirror into a private scratch tree. No upstream may name a destination,
//! command, remote shell, or arbitrary rsync argument.
use super::{ApiResult, Service, SourceInput, policy::Mirror, upstream};
use pkgpod_model::{Entry, MAX_FILE_BYTES, valid_path};
use std::{fs::File, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

async fn transfer(rule: &Mirror, input: &SourceInput, paths: Option<&[u8]>) -> ApiResult<()> {
    let mut cmd = Command::new(
        rule.executable
            .as_deref()
            .unwrap_or(Path::new("/usr/bin/rsync")),
    );
    cmd.kill_on_drop(true)
        .env_clear()
        .args([
            "--times",
            "--checksum",
            "--no-links",
            "--no-devices",
            "--no-specials",
            "--partial-dir=.pkgpod-partial",
            "--timeout=180",
            "--contimeout=20",
            "--no-motd",
            "--max-alloc=256m",
            "--chmod=Du=rwx,Dgo=,Fu=rw,Fgo=",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if rule.bandwidth_kib > 0 {
        cmd.arg(format!("--bwlimit={}", rule.bandwidth_kib));
    }
    if paths.is_some() {
        cmd.args(["--from0", "--files-from=-"])
            .stdin(Stdio::piped());
    } else {
        cmd.args(["--recursive", "--delete-delay", "--delete-excluded"])
            .stdin(Stdio::null());
        if input.config.format == "deb" {
            cmd.arg("--filter=protect /pool/***")
                .arg("--include=/dists/");
            for suite in input.config.apt_suites() {
                cmd.arg(format!("--include=/dists/{suite}/***"));
            }
            cmd.arg("--exclude=*");
        } else {
            for pattern in &rule.include {
                cmd.arg(format!("--include={pattern}"));
            }
            for pattern in &rule.exclude {
                cmd.arg(format!("--exclude={pattern}"));
            }
        }
    }
    cmd.arg("--").arg(&rule.url).arg(rule.root());
    let work = async {
        let mut child = cmd
            .spawn()
            .map_err(|_| upstream("Unable to launch the system rsync client"))?;
        if let Some(paths) = paths {
            let mut writer = child.stdin.take().expect("piped list");
            writer
                .write_all(paths)
                .await
                .map_err(|_| upstream("rsync file selection failed"))?;
        }
        let status = child.wait().await?;
        if !status.success() {
            return Err(upstream(format!("rsync transfer failed ({status})")));
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(86400), work)
        .await
        .map_err(|_| upstream("rsync transfer timed out"))?
}

pub(super) async fn stage(s: &Service, input: &SourceInput) -> ApiResult<File> {
    let rule = s.remote.policies.mirror(&input.url)?;
    if input.mode != "mirror" || !matches!(input.config.format.as_str(), "deb" | "files") {
        return Err(upstream("Unsupported rsync source"));
    }
    if input.config.format == "deb" && (!rule.include.is_empty() || !rule.exclude.is_empty()) {
        return Err(upstream("Use APT selections instead of file filters"));
    }
    let lock = File::open(&rule.staging)?;
    lock.try_lock()
        .map_err(|_| upstream("rsync stage is busy"))?;
    let root = rule.root();
    if !root.try_exists()? {
        std::fs::create_dir(&root)?;
    }
    if !root.is_dir() || root.canonicalize()? != root {
        return Err(upstream("Invalid rsync stage"));
    }
    transfer(rule, input, None).await?;
    Ok(lock)
}

// Download only package names from the verified indexes. Transfer in bounded
// lists and retain completed objects in the store across retries.
pub(super) async fn pool(s: &Service, input: &SourceInput, files: &[Entry]) -> ApiResult<()> {
    let rule = s.remote.policies.mirror(&input.url)?;
    for batch in files.chunks(2048) {
        let mut list = Vec::new();
        for entry in batch {
            if !valid_path(&entry.path) {
                return Err(upstream("Invalid APT pool path"));
            }
            if !s.store.check_present(&entry.sha256, entry.size).await? {
                list.extend_from_slice(entry.path.as_bytes());
                list.push(0);
            }
        }
        if !list.is_empty() {
            transfer(rule, input, Some(&list)).await?;
            for entry in batch {
                s.remote.ensure(&s.store, entry, Some(&input.url)).await?;
                let path = rule.root().join(&entry.path);
                if tokio::fs::try_exists(&path).await?
                    && tokio::fs::canonicalize(&path).await? == path
                {
                    tokio::fs::remove_file(path).await?;
                }
            }
        }
    }
    Ok(())
}

fn inventory(root: &Path) -> ApiResult<Vec<String>> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let (mut dirs, mut bytes) = (0, 0);
    while let Some(dir) = pending.pop() {
        for item in std::fs::read_dir(dir)? {
            let item = item?;
            let path = item.path();
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .filter(|p| valid_path(p))
                .ok_or_else(|| upstream("Invalid file name in rsync source"))?;
            bytes += name.len();
            if bytes > 128 << 20 {
                return Err(upstream("rsync inventory too large"));
            }
            let kind = item.file_type()?;
            if kind.is_dir() {
                if item.file_name() == ".pkgpod-partial" {
                    continue;
                }
                dirs += 1;
                if dirs > 4096 || name.split('/').count() > 16 {
                    return Err(upstream("Too many rsync directories"));
                }
                pending.push(path);
            } else if kind.is_file()
                && files.len() < 100_000
                && item.metadata()?.len() <= MAX_FILE_BYTES
            {
                files.push(name.to_owned());
            } else {
                return Err(upstream("Invalid or excessive rsync files"));
            }
        }
    }
    Ok(files)
}
pub(super) async fn files(s: &Service, input: &SourceInput) -> ApiResult<Vec<Entry>> {
    let root = s.remote.policies.mirror(&input.url)?.root();
    let paths = tokio::task::spawn_blocking(move || inventory(&root))
        .await
        .map_err(super::internal)??;
    let mut out = Vec::new();
    for path in paths {
        let file = s
            .remote
            .policies
            .file(&input.url, &path)
            .await?
            .ok_or_else(|| upstream("rsync file disappeared"))?;
        let blob = s.store.put(file, MAX_FILE_BYTES).await?;
        out.push(Entry {
            path,
            sha256: blob.sha256,
            size: blob.size,
        });
    }
    Ok(out)
}
