// SPDX-License-Identifier: AGPL-3.0-only
//! One queued preparation per child. The scheduler retains the lock and
//! commits only results for its claimed attempt. Object bytes stay on disk.
use super::{Database, Remote, Service, Store, archive, m, prepare_compact};
use crate::{schedule::Calendar, startup::Flags, traffic::Policy};
use serde::{Deserialize, Serialize};
use std::{fs::File, io, path::PathBuf, process::Stdio, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const INPUT: usize = 2 * 1024 * 1024;
// Never serialize a complete large publication into a second contiguous buffer.
const FRAME: usize = 4 << 20;
const BATCH: usize = 256;
const MAX_ROWS: usize = 300_000;
const INVENTORY_BYTES: usize = 512 << 20;
#[derive(Serialize, Deserialize)]
struct Task {
    root: PathBuf,
    volumes: Vec<PathBuf>,
    policy: Option<PathBuf>,
    reserve: u64,
    job: u64,
    generation: u64,
    input: m::SourceInput,
}
#[derive(Serialize, Deserialize)]
struct Reply {
    job: u64,
    generation: u64,
    result: Result<m::PreparedSync, String>,
    files: usize,
    entries: usize,
}

async fn read<T: serde::de::DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> io::Result<T> {
    let len = stream.read_u32().await? as usize;
    if len > limit {
        return Err(io::Error::other("sync worker frame exceeds limit"));
    }
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(io::Error::other)
}
async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    msg: &(impl Serialize + ?Sized),
    limit: usize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(msg).map_err(io::Error::other)?;
    if bytes.len() > limit {
        return Err(io::Error::other("sync worker frame exceeds limit"));
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

async fn receive_entries(
    stream: &mut (impl AsyncRead + Unpin),
    count: usize,
    max_rows: usize,
    budget: &mut usize,
) -> io::Result<Vec<m::Entry>> {
    if count > max_rows {
        return Err(io::Error::other("sync inventory exceeds row limit"));
    }
    let mut entries = Vec::with_capacity(count);
    while entries.len() < count {
        let n = (count - entries.len()).min(BATCH);
        let batch: Vec<m::Entry> = read(stream, FRAME).await?;
        if batch.len() != n {
            return Err(io::Error::other("wrong sync inventory batch size"));
        }
        for entry in &batch {
            *budget = budget
                .checked_sub(entry.path.len() + entry.sha256.len() + 64)
                .ok_or_else(|| io::Error::other("sync inventory exceeds memory limit"))?;
        }
        entries.extend(batch);
    }
    Ok(entries)
}

pub(super) async fn run(
    flags: &Flags,
    run: &pkgpod_sqlite::queue::Run,
) -> io::Result<Result<m::PreparedSync, String>> {
    let (job, generation) = run.attempt();
    let task = Task {
        root: flags.data_dir.clone().expect("validated root"),
        policy: flags.upstream_config.clone(),
        volumes: flags.volume.clone().unwrap_or_default(),
        reserve: flags.reserve_bytes.unwrap_or_default(),
        job,
        generation,
        input: run.input.clone(),
    };
    let mut process = tokio::process::Command::new(std::env::current_exe()?)
        .arg("prepare-sync")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = process.stdin.take().expect("input pipe");
    let mut output = process.stdout.take().expect("output pipe");
    send(&mut input, &task, INPUT).await?;
    let started: (u64, u64) = read(&mut output, 128).await?;
    if started != (job, generation) {
        return Err(io::Error::other("wrong sync worker acknowledgement"));
    }
    let mut reply: Reply = read(&mut output, FRAME).await?;
    if (reply.job, reply.generation) != (job, generation) {
        return Err(io::Error::other("stale sync worker response"));
    }
    if let Ok(sync) = &mut reply.result {
        let mut budget = INVENTORY_BYTES;
        let max_files = if run.input.config.format == "deb" {
            archive::MAX_APT_FILES
        } else {
            MAX_ROWS
        };
        sync.files = receive_entries(&mut output, reply.files, max_files, &mut budget).await?;
        sync.entries = receive_entries(&mut output, reply.entries, MAX_ROWS, &mut budget).await?;
    }
    // Keep stdin open through child exit so the parent-loss monitor cannot
    // race the final flush.
    let status = process.wait().await?;
    drop(input);
    if !status.success() {
        return Err(io::Error::other(
            "sync worker exited or returned a stale attempt",
        ));
    }
    Ok(reply.result)
}

async fn prepare_one(task: Task) -> Result<(), Box<dyn std::error::Error>> {
    let catalog = task.root.join("catalog.sqlite");
    let marker = File::open(&catalog)?;
    let db = Database::open(catalog)?;
    let store = Store::open_reserved(
        &task.root.join("objects"),
        &task.volumes,
        None,
        0,
        task.reserve,
    )?;
    let remote = Remote::new(
        std::slice::from_ref(&task.input.url),
        task.policy.as_deref(),
        Policy::load(None)?,
        Calendar::load(None)?,
        db.clone(),
    )?;
    let service = Service {
        db: Arc::new(db.worker()),
        store,
        remote: Arc::new(remote),
        guard: Some(Arc::new(marker)),
    };
    send(&mut tokio::io::stdout(), &(task.job, task.generation), 128).await?;
    let mut result = prepare_compact(&service, task.input).await.map_err(|e| e.2);
    let (files, entries) = match &mut result {
        Ok(sync) => (
            std::mem::take(&mut sync.files),
            std::mem::take(&mut sync.entries),
        ),
        Err(_) => (Vec::new(), Vec::new()),
    };
    let response = Reply {
        job: task.job,
        generation: task.generation,
        result,
        files: files.len(),
        entries: entries.len(),
    };
    let mut output = tokio::io::stdout();
    send(&mut output, &response, FRAME).await?;
    for list in [files, entries] {
        // Free sent paths as the parent receives them.
        let mut rows = list.into_iter();
        while rows.len() != 0 {
            let batch: Vec<_> = rows.by_ref().take(BATCH).collect();
            send(&mut output, &batch, FRAME).await?;
        }
    }
    Ok(())
}

pub async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = tokio::io::stdin();
    let task = read(&mut input, INPUT).await?;
    // A dedicated thread can be abandoned at process exit. A pending
    // Tokio stdin read would keep the runtime alive if preparation failed.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut [0]);
        let _ = tx.send(());
    });
    tokio::select! {
        result=prepare_one(task)=>result,
        _=rx=>Err("Scheduler pipe closed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inventory_batches_require_exact_counts_and_bounded_memory() {
        let files = vec![
            m::Entry {
                path: "pool/main/a.deb".into(),
                sha256: "a".repeat(64),
                size: 2
            };
            BATCH + 1
        ];
        let mut wire = Vec::new();
        for batch in files.chunks(BATCH) {
            send(&mut wire, batch, FRAME).await.unwrap();
        }
        let mut budget = INVENTORY_BYTES;
        assert_eq!(
            receive_entries(&mut &wire[..], files.len(), MAX_ROWS, &mut budget)
                .await
                .unwrap(),
            files
        );
        assert!(budget < INVENTORY_BYTES);
        assert!(
            receive_entries(&mut &wire[..], BATCH + 2, MAX_ROWS, &mut budget)
                .await
                .is_err()
        );
        assert!(
            receive_entries(&mut &wire[..], MAX_ROWS + 1, MAX_ROWS, &mut budget)
                .await
                .is_err()
        );
        assert!(
            receive_entries(&mut &wire[..], files.len(), MAX_ROWS, &mut 8)
                .await
                .is_err()
        );
        assert!(
            receive_entries(
                &mut &wire[..wire.len() - 1],
                files.len(),
                MAX_ROWS,
                &mut budget
            )
            .await
            .is_err()
        );
    }
}
