// SPDX-License-Identifier: AGPL-3.0-only
//! Standalone scheduling uses the same role and publication check as serve.
use crate::{
    Store,
    source::{Remote, Scheduler},
};
use pkgpod_sqlite::Database;
use std::{
    fs::{File, OpenOptions, TryLockError},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(serde::Serialize)]
pub struct Report {
    pub checked: usize,
    pub failed: usize,
}

// Leave the lock inode in place. The OS releases ownership even on crash.
pub(super) fn lock(root: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join("source-scheduler.lock"))?;
    file.try_lock().map_err(|e|match e{
        TryLockError::WouldBlock=>io::Error::other(
            "source scheduler already running for this data directory. Use serve --external-worker with a single worker"),
        TryLockError::Error(e)=>e,
    })?;
    Ok(file)
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    root: &Path,
    volumes: &[PathBuf],
    upstreams: &[String],
    upstream_config: Option<&Path>,
    reserve_bytes: u64,
    bandwidth: Option<&Path>,
    sync_schedule: Option<&Path>,
    once: bool,
) -> Result<Option<Report>, Box<dyn std::error::Error>> {
    let catalog = root.join("catalog.sqlite");
    if !catalog.is_file() {
        return Err("expected an existing pkgpod catalog in --data-dir".into());
    }
    let guard = lock(root)?;
    let database = Database::open(catalog)?;
    let store = Store::open_reserved(&root.join("objects"), volumes, None, 0, reserve_bytes)?;
    let media = store.clone();
    let database = database.with_publication_check(move || media.check_media())?;
    let remote = Arc::new(Remote::new(
        upstreams,
        upstream_config,
        super::traffic::Policy::load(bandwidth)?,
        super::schedule::Calendar::load(sync_schedule)?,
        database.clone(),
    )?);
    let monitor = remote.load.clone().monitor(database.clone(), store.clone());
    let scheduler = Scheduler::new(database, store, remote, guard);
    if once {
        return Ok(Some(scheduler.tick().await.map_err(|e| e.2)?));
    }
    tokio::select! {
        ()=scheduler.run()=>(),
        ()=monitor=>(),
        stopped=tokio::signal::ctrl_c()=>stopped?,
    }
    Ok(None)
}
