// SPDX-License-Identifier: AGPL-3.0-only
//! Local, explicitly reviewed placement changes. The immutable manifest is
//! the work list. Verified canonical paths act as per-object checkpoints:
//! after a crash the source, both copies, or the destination will exist.
pub mod policy;
use crate::{
    capacity,
    cleanup::Candidate,
    copy_verified, durable, identity, sync_directory, valid_digest,
    volume::{self, Disk},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const JOURNAL: &str = ".pkgpod-placement.json";
const MAX_JOURNAL: u64 = 64 << 20;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Replicate,
    Move,
    Drain,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub mode: Mode,
    pub from: usize,
    pub to: usize,
    pub sha256: Option<String>,
    pub reserve_bytes: u64,
}

pub enum Action {
    Policy(policy::Task, Option<String>),
    Locate(String),
    Plan(Selection),
    Apply {
        selection: Selection,
        digest: String,
        limit: Option<usize>,
    },
    Cancel(String),
}

#[derive(Serialize)]
pub struct Location {
    index: usize,
    root: PathBuf,
    filesystem_index: usize,
    present: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Report {
    Policy(serde_json::Value),
    Locations {
        sha256: String,
        bytes: u64,
        volumes: Vec<Location>,
    },
    Transfer {
        digest: String,
        selection: Selection,
        source: PathBuf,
        destination: PathBuf,
        same_filesystem: bool,
        objects: usize,
        bytes: u64,
        already_present: usize,
        completed: usize,
        applied: bool,
    },
    Cancelled {
        cancelled: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    hash: String,
    size: u64,
    stamp: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    layout: String,
    selection: Selection,
    entries: Vec<Entry>,
    already_present: usize,
}

fn changed() -> io::Error {
    io::Error::other("placement changed or object unavailable, inspect locations and plan again")
}

fn validate(hash: &str) -> io::Result<()> {
    if !valid_digest(hash) {
        return Err(io::Error::other("expected a lowercase SHA-256 digest"));
    }
    Ok(())
}

fn layout(disks: &[Disk]) -> io::Result<String> {
    let mut h = Sha256::new();
    h.update(b"pkgpod-placement-v1\0");
    for disk in disks {
        disk.check()?;
        h.update(Sha256::digest(disk.root.as_os_str().as_encoded_bytes()));
        h.update(Sha256::digest(disk.marker_bytes()));
        let (dev, ino) = identity(&disk.root)?;
        h.update(dev.to_le_bytes());
        h.update(ino.to_le_bytes());
    }
    Ok(hex::encode(h.finalize()))
}

fn locate(disks: &[Disk], sha256: String) -> io::Result<Report> {
    validate(&sha256)?;
    let mut volumes = vec![];
    let mut bytes = None;
    for (index, disk) in disks.iter().enumerate() {
        let copy = Candidate::verified(disk, &sha256)?;
        if let Some(file) = &copy
            && bytes.replace(file.size()).is_some_and(|n| n != file.size())
        {
            return Err(changed());
        }
        volumes.push(Location {
            index,
            root: disk.root.clone(),
            filesystem_index: disks
                .iter()
                .position(|d| d.device_id() == disk.device_id())
                .unwrap_or(index),
            present: copy.is_some(),
        });
    }
    Ok(Report::Locations {
        sha256,
        bytes: bytes.ok_or_else(|| io::Error::other("object not found"))?,
        volumes,
    })
}

fn inventory(disk: &Disk, filter: Option<&str>) -> io::Result<Vec<String>> {
    bounded_inventory(disk, filter, usize::MAX)
}

fn bounded_inventory(disk: &Disk, filter: Option<&str>, limit: usize) -> io::Result<Vec<String>> {
    if let Some(hash) = filter {
        validate(hash)?;
        return Ok(vec![hash.to_owned()]);
    }
    let mut hashes = vec![];
    for bucket in 0..=255 {
        let prefix = format!("{bucket:02x}");
        let shard = disk.root.join(&prefix);
        disk.check()?;
        if !shard.try_exists()? {
            continue;
        }
        if identity(&shard)?.0 != disk.device_id() {
            return Err(changed());
        }
        for name in fs::read_dir(&shard)? {
            let name = name?.file_name();
            if let Some(s) = name
                .to_str()
                .filter(|s| s.starts_with(&prefix) && valid_digest(s))
            {
                if hashes.len() >= limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Too many objects for an online estimate. Choose a SHA-256 digest or use storage --plan.",
                    ));
                }
                hashes.push(s.to_owned());
            }
        }
    }
    hashes.sort_unstable();
    Ok(hashes)
}

/// A bounded, metadata-only observation. Do not return a digest usable by
/// apply. The CLI must still verify bytes and lock the layout for a plan.
#[derive(Serialize)]
pub struct Estimate {
    selection: Selection,
    same_filesystem: bool,
    objects: usize,
    bytes: u64,
    already_present: usize,
    source_missing: usize,
    required_copies: usize,
    minimum_roots_after: usize,
    minimum_filesystems_after: usize,
    below_policy: usize,
    usable_bytes: u64,
    shortfall_bytes: u64,
}

impl crate::Store {
    pub fn estimate_placement(
        &self,
        mode: Mode,
        from: usize,
        to: usize,
        sha256: Option<String>,
    ) -> io::Result<Estimate> {
        let disks = &self.disks;
        if mode == Mode::Drain || from == to || from >= disks.len() || to >= disks.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Select move or replicate and two distinct registered volumes.",
            ));
        }
        if sha256.as_deref().is_some_and(|hash| !valid_digest(hash)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a lowercase SHA-256 digest.",
            ));
        }
        let selection = Selection {
            mode,
            from,
            to,
            sha256,
            reserve_bytes: self.reserve_bytes,
        };
        self.check_media()?;
        policy::validate_target(disks, &selection)?;
        let required_copies = policy::load(disks)?.unwrap_or_default().copies;
        let limit = (50_000 / disks.len()).min(10_000);
        let hashes = bounded_inventory(&disks[from], selection.sha256.as_deref(), limit)?;
        let mut estimate = Estimate {
            selection,
            required_copies,
            same_filesystem: disks[from].device_id() == disks[to].device_id(),
            objects: 0,
            bytes: 0,
            already_present: 0,
            source_missing: 0,
            minimum_roots_after: usize::MAX,
            minimum_filesystems_after: usize::MAX,
            below_policy: 0,
            usable_bytes: 0,
            shortfall_bytes: 0,
        };
        for hash in hashes {
            let Some(source) = disks[from].object(&hash)? else {
                estimate.source_missing += 1;
                continue;
            };
            let size = source.metadata()?.len();
            let mut roots = vec![from];
            for (index, disk) in disks.iter().enumerate() {
                if index != from
                    && let Some(copy) = disk.object(&hash)?
                {
                    if copy.metadata()?.len() != size {
                        return Err(changed());
                    }
                    roots.push(index);
                }
            }
            if roots.contains(&to) {
                // The CLI also keeps both copies even for a move.
                estimate.already_present += 1;
            } else {
                estimate.objects += 1;
                estimate.bytes = estimate.bytes.checked_add(size).ok_or_else(changed)?;
                if mode == Mode::Move {
                    roots.retain(|&i| i != from);
                }
                roots.push(to);
            }
            let devices = roots
                .iter()
                .map(|&i| disks[i].device_id())
                .collect::<std::collections::BTreeSet<_>>();
            estimate.minimum_roots_after = estimate.minimum_roots_after.min(roots.len());
            estimate.minimum_filesystems_after =
                estimate.minimum_filesystems_after.min(devices.len());
            if devices.len() < required_copies {
                estimate.below_policy += 1;
            }
        }
        if estimate.minimum_roots_after == usize::MAX {
            estimate.minimum_roots_after = 0;
            estimate.minimum_filesystems_after = 0;
        }
        let capacity = self.capacity();
        if !capacity[to].online {
            return Err(changed());
        }
        estimate.usable_bytes = capacity[to].usable_bytes;
        estimate.shortfall_bytes = estimate.bytes.saturating_sub(estimate.usable_bytes);
        Ok(estimate)
    }
}

fn preview(disks: &[Disk], selection: Selection) -> io::Result<Manifest> {
    let from = &disks[selection.from];
    let to = &disks[selection.to];
    let mut entries = vec![];
    let mut already_present = 0;
    for hash in inventory(from, selection.sha256.as_deref())? {
        let source = Candidate::verified(from, &hash)?.ok_or_else(changed)?;
        if Candidate::verified(to, &hash)?.is_some() {
            // A move must preserve the existing copy count.
            already_present += 1;
            continue;
        }
        if selection.mode != Mode::Replicate {
            policy::preview_move(disks, &selection, &hash)?;
        }
        entries.push(Entry {
            hash,
            size: source.size(),
            stamp: source.fingerprint(),
        });
    }
    if selection.mode == Mode::Drain && already_present != 0 {
        return Err(io::Error::other(
            "drain destination already holds a copy, select another root",
        ));
    }
    Ok(Manifest {
        layout: layout(disks)?,
        selection,
        entries,
        already_present,
    })
}

fn copy(
    from: &Disk,
    to: &Disk,
    item: &Entry,
    floor: u64,
    permit: &dyn Fn(usize) -> usize,
) -> io::Result<()> {
    to.check()?;
    let mut input = from.object(&item.hash)?.ok_or_else(changed)?;
    install_paced(&mut input, to, item, floor, false, permit)
}

fn install(input: &mut File, to: &Disk, item: &Entry, floor: u64, replace: bool) -> io::Result<()> {
    install_paced(input, to, item, floor, replace, &|n| n)
}

struct Paced<'a> {
    file: &'a mut NamedTempFile,
    permit: &'a dyn Fn(usize) -> usize,
}

impl Write for Paced<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = (self.permit)(bytes.len()).min(bytes.len());
        self.file.write(&bytes[..n])
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn install_paced(
    input: &mut File,
    to: &Disk,
    item: &Entry,
    floor: u64,
    replace: bool,
    permit: &dyn Fn(usize) -> usize,
) -> io::Result<()> {
    to.check()?;
    let _data = capacity::reserve(to, item.size, floor)?;
    let _metadata = capacity::reserve(to, 1, floor)?;
    let mut output = NamedTempFile::new_in(&to.root)?;
    copy_verified(
        input,
        &mut Paced {
            file: &mut output,
            permit,
        },
        &item.hash,
        item.size,
    )
    .map_err(io::Error::other)?;
    output.as_file().sync_all()?;
    to.check()?;
    let path = to.path(&item.hash);
    let shard = path.parent().ok_or_else(changed)?;
    match fs::create_dir(shard) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    if identity(shard)?.0 != to.device_id() {
        return Err(changed());
    }
    to.check()?;
    if replace {
        // Only a confirmed repair can displace damaged bytes. Keep them
        // under an unrelated name in the same volume for inspection.
        let (_, quarantine) = tempfile::Builder::new()
            .prefix(".pkgpod-damaged-")
            .tempfile_in(&to.root)?
            .keep()?;
        fs::rename(&path, quarantine)?;
        sync_directory(&to.root)?;
    }
    match output.persist_noclobber(path) {
        Ok(_) => (),
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.error),
    }
    let stored = Candidate::verified(to, &item.hash)?.ok_or_else(changed)?;
    if stored.size() != item.size {
        return Err(changed());
    }
    durable(to, &item.hash).map_err(io::Error::other)
}

fn apply(
    disks: &[Disk],
    manifest: &Manifest,
    limit: Option<usize>,
    permit: &dyn Fn(usize) -> usize,
) -> io::Result<usize> {
    let s = &manifest.selection;
    let from = &disks[s.from];
    let to = &disks[s.to];
    let mut completed = 0;
    let mut remaining = limit.unwrap_or(usize::MAX);
    for item in &manifest.entries {
        validate(&item.hash)?;
        let source = Candidate::verified(from, &item.hash)?;
        let mut dest = Candidate::verified(to, &item.hash)?;
        if let Some(source) = &source {
            if source.fingerprint() != item.stamp || source.size() != item.size {
                return Err(changed());
            }
        } else if s.mode == Mode::Replicate || dest.is_none() {
            return Err(changed());
        }
        if dest.is_none() || (s.mode != Mode::Replicate && source.is_some()) {
            if remaining == 0 {
                continue;
            }
            remaining -= 1;
            if dest.is_none() {
                let _layout = disks[0].lock(false)?;
                copy(from, to, item, s.reserve_bytes, permit)?;
                dest = Candidate::verified(to, &item.hash)?;
            }
        }
        let verified = dest.ok_or_else(changed)?;
        if verified.size() != item.size {
            return Err(changed());
        }
        // Retry may find a complete target whose directory entry had
        // not been synced before the previous process was interrupted.
        to.object(&item.hash)?.ok_or_else(changed)?.sync_all()?;
        durable(to, &item.hash).map_err(io::Error::other)?;
        verified.check(to)?;
        // Only name retirement needs the exclusive location lock.
        // Existing downloads keep their open handle. New ones will
        // always find at least one complete copy.
        if s.mode != Mode::Replicate
            && let Some(old) = source
        {
            let _switch = disks[0].lock(true)?;
            policy::allow_retirement(disks, s.from, &item.hash)?;
            old.check(from)?;
            verified.check(to)?;
            old.unlink(from, &mut 0)?;
        }
        completed += 1;
    }
    Ok(completed)
}

fn checkpoint(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(meta) if meta.is_file() && meta.len() <= MAX_JOURNAL => fs::read(path).map(Some),
        _ => Err(io::Error::other("invalid placement checkpoint")),
    }
}

fn save(root: &Path, path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = NamedTempFile::new_in(root)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    sync_directory(root)
}

/// Never register volumes or create missing mounts via a maintenance command.
pub fn run(root: &Path, volumes: &[PathBuf], action: Action) -> io::Result<Report> {
    run_paced(root, volumes, action, &|n| n)
}

/// The catalog's exclusive maintenance lock serializes placement copies.
/// Consult the caller before writing each portion of a verified copy.
pub fn run_paced(
    root: &Path,
    volumes: &[PathBuf],
    action: Action,
    permit: &dyn Fn(usize) -> usize,
) -> io::Result<Report> {
    if !cfg!(unix) {
        return Err(io::Error::other("placement requires Unix directory locks"));
    }
    if let Action::Policy(task, token) = action {
        return policy::execute(root, volumes, task, token, permit).map(Report::Policy);
    }
    let catalog = File::open(root.join("catalog.lock"))?;
    catalog.try_lock_shared().map_err(io::Error::other)?;
    let jobs = File::open(root)?;
    jobs.try_lock().map_err(io::Error::other)?;
    let path = root.join(JOURNAL);
    if let Action::Cancel(token) = action {
        let bytes = checkpoint(&path)?.ok_or_else(changed)?;
        if hex::encode(Sha256::digest(&bytes)) != token {
            return Err(changed());
        }
        fs::remove_file(path)?;
        sync_directory(root)?;
        return Ok(Report::Cancelled { cancelled: token });
    }
    let disks = volume::existing(&root.join("objects"), volumes)?;
    let (selection, token, limit) = match action {
        Action::Locate(hash) => return locate(&disks, hash),
        Action::Plan(selection) => (selection, None, None),
        Action::Apply {
            selection,
            digest,
            limit,
        } => (selection, Some(digest), limit),
        Action::Cancel(_) | Action::Policy(_, _) => unreachable!(),
    };
    if selection.from >= disks.len()
        || selection.to >= disks.len()
        || selection.from == selection.to
    {
        return Err(io::Error::other(
            "select two different registered volume indices",
        ));
    }
    policy::validate_target(&disks, &selection)?;
    let prior = checkpoint(&path)?;
    let resuming = prior.is_some();
    if !resuming && selection.mode == Mode::Drain && policy::draining(&disks, selection.from)? {
        return Err(io::Error::other(
            "finish replacement or resume placement before draining again",
        ));
    }
    let (manifest, data) = if let Some(data) = prior {
        let digest = hex::encode(Sha256::digest(&data));
        if token.as_ref() != Some(&digest) {
            return Err(io::Error::other(format!(
                "resume or cancel pending placement {digest}"
            )));
        }
        let m: Manifest = serde_json::from_slice(&data)?;
        if m.selection != selection || m.layout != layout(&disks)? {
            return Err(changed());
        }
        (m, data)
    } else {
        let m = preview(&disks, selection)?;
        let data = serde_json::to_vec(&m)?;
        if data.len() as u64 > MAX_JOURNAL {
            return Err(io::Error::other(
                "placement too large, select individual objects",
            ));
        }
        (m, data)
    };
    let bytes = manifest
        .entries
        .iter()
        .try_fold(0u64, |n, item| n.checked_add(item.size).ok_or_else(changed))?;
    let digest = hex::encode(Sha256::digest(&data));
    let mut completed = 0;
    let objects = manifest.entries.len();
    if let Some(t) = &token {
        if t != &digest {
            return Err(changed());
        }
        if manifest.selection.mode == Mode::Drain {
            let _guard = disks[0].lock(true)?;
            if !resuming {
                // Close the race between preview and inhibiting new placements.
                if inventory(&disks[manifest.selection.from], None)?
                    != manifest
                        .entries
                        .iter()
                        .map(|e| e.hash.clone())
                        .collect::<Vec<_>>()
                {
                    return Err(changed());
                }
                save(root, &path, &data)?;
            }
            policy::begin_drain(&disks, &manifest.selection, &digest)?;
        } else if !resuming {
            save(root, &path, &data)?;
        }
        completed = apply(&disks, &manifest, limit, permit)?;
        if completed == objects {
            if manifest.selection.mode == Mode::Drain {
                // Keep the reviewed inventory until offline replacement.
                // A missing target cannot be detected by scanning an empty
                // source alone.
                fs::rename(path, policy::receipt(root, &digest))?;
            } else {
                fs::remove_file(path)?;
            }
            sync_directory(root)?;
        }
    }
    let s = manifest.selection;
    let from = &disks[s.from];
    let to = &disks[s.to];
    Ok(Report::Transfer {
        digest,
        selection: s,
        source: from.root.clone(),
        destination: to.root.clone(),
        same_filesystem: from.device_id() == to.device_id(),
        objects,
        bytes,
        already_present: manifest.already_present,
        completed,
        applied: token.is_some() && completed == objects,
    })
}
