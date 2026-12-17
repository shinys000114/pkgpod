// SPDX-License-Identifier: AGPL-3.0-only
//! Pool-wide policy uses canonical paths for durable role assignments.
//! Filesystem identity is a necessary, but not sufficient, condition for
//! independence. Never count hard links, staging or cache contents.
use super::{Candidate, Disk, Entry, Mode, Selection, changed, install, inventory, layout};
use crate::{Blob, Error, volume};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Seek},
    path::{Path, PathBuf},
    time::Duration,
};

const CONFIG: &str = ".pkgpod-placement-policy.json";
const READS: &str = ".pkgpod-reads";

#[derive(Serialize)]
pub enum Task {
    Set {
        copies: usize,
        archive: Option<usize>,
        idle_seconds: u64,
        auto_tier: bool,
        reserve_bytes: u64,
    },
    Maintain {
        automatic: bool,
        reserve_bytes: u64,
    },
    Replace {
        from: usize,
    },
    Resume {
        from: usize,
    },
    Status,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Drain {
    destination: PathBuf,
    digest: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub(super) copies: usize,
    archive: Option<PathBuf>,
    idle_seconds: u64,
    auto_tier: bool,
    draining: BTreeMap<PathBuf, Drain>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            copies: 1,
            archive: None,
            idle_seconds: 0,
            auto_tier: false,
            draining: BTreeMap::new(),
        }
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::other(msg.to_owned())
}

pub(crate) fn load(disks: &[Disk]) -> io::Result<Option<Policy>> {
    disks[0].check()?;
    let Some(raw) = volume::optional(&disks[0].root, CONFIG)? else {
        return Ok(None);
    };
    let mut policy: Policy = serde_json::from_slice(&raw)?;
    policy
        .draining
        .retain(|path, _| disks.iter().any(|disk| &disk.root == path));
    if policy.copies == 0 {
        return Err(invalid("expected positive copy count"));
    }
    Ok(Some(policy))
}

fn save(disks: &[Disk], p: &Policy) -> io::Result<()> {
    disks[0].check()?;
    let data = serde_json::to_vec(p)?;
    if data.len() > 256 << 10 {
        return Err(invalid("placement policy too large"));
    }
    volume::save(&disks[0].root, CONFIG, &data, true)
}

struct Copies {
    good: Vec<(usize, Candidate)>,
    bad: Vec<usize>,
    absent: Vec<usize>,
}

impl Copies {
    fn scan(disks: &[Disk], hash: &str, reading: bool) -> io::Result<Self> {
        let mut set = Self {
            good: vec![],
            bad: vec![],
            absent: vec![],
        };
        for (i, disk) in disks.iter().enumerate() {
            match Candidate::verified(disk, hash) {
                Ok(Some(c)) => set.good.push((i, c)),
                Ok(None) => set.absent.push(i),
                Err(e)
                    if matches!(
                        e.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                        Some(Error::Corrupt)
                    ) =>
                {
                    set.bad.push(i)
                }
                Err(_) if reading => (),
                Err(e) => return Err(e),
            }
        }
        Ok(set)
    }

    fn devices(&self, disks: &[Disk]) -> BTreeSet<u64> {
        self.good
            .iter()
            .map(|(i, _)| disks[*i].device_id())
            .collect()
    }

    fn missing(&self, disks: &[Disk], p: &Policy, hash: &str) -> io::Result<Vec<usize>> {
        let mut devices = self.devices(disks);
        let mut targets = vec![];
        let start =
            u64::from_str_radix(&hash[..16], 16).map_err(io::Error::other)? as usize % disks.len();
        for n in 0..disks.len() {
            if devices.len() >= p.copies {
                break;
            }
            let i = (start + n) % disks.len();
            if p.active(&disks[i])
                && self.absent.contains(&i)
                && devices.insert(disks[i].device_id())
            {
                targets.push(i)
            }
        }
        if devices.len() < p.copies {
            return Err(invalid(
                "not enough distinct healthy filesystems for the copy policy",
            ));
        }
        Ok(targets)
    }
}

impl Policy {
    fn active(&self, disk: &Disk) -> bool {
        self.archive.as_ref() != Some(&disk.root) && !self.draining.contains_key(&disk.root)
    }

    fn validate(&self, disks: &[Disk]) -> io::Result<()> {
        let devices: BTreeSet<_> = disks
            .iter()
            .filter(|d| self.active(d))
            .map(Disk::device_id)
            .collect();
        if self.copies == 0 || devices.len() < self.copies {
            return Err(invalid("copy count exceeds active filesystems"));
        }
        if self
            .archive
            .as_ref()
            .is_some_and(|p| !disks.iter().any(|d| &d.root == p) || self.draining.contains_key(p))
        {
            return Err(invalid("archive volume must be present and not draining"));
        }
        Ok(())
    }

    pub(crate) fn publish(
        &self,
        disks: &[Disk],
        blob: &Blob,
        temp: &Path,
        floor: u64,
    ) -> Result<(), Error> {
        let copies = Copies::scan(disks, &blob.sha256, false)?;
        if !copies.bad.is_empty() {
            return Err(Error::Corrupt);
        }
        let entry = Entry {
            hash: blob.sha256.clone(),
            size: blob.size,
            stamp: String::new(),
        };
        for i in copies.missing(disks, self, &blob.sha256)? {
            install(&mut File::open(temp)?, &disks[i], &entry, floor, false)?;
        }
        for (i, c) in copies.good {
            c.check(&disks[i])?;
            crate::durable(&disks[i], &blob.sha256)?;
        }
        Ok(())
    }

    pub(crate) fn open<'a>(
        &self,
        disks: &'a [Disk],
        hash: &str,
        size: u64,
        floor: u64,
        require: bool,
    ) -> Result<(File, &'a Disk), Error> {
        let copies = Copies::scan(disks, hash, true)?;
        let Some((id, good)) = copies.good.first() else {
            if !copies.bad.is_empty() {
                return Err(Error::Corrupt);
            }
            return Err(io::Error::from(io::ErrorKind::NotFound).into());
        };
        if good.size() != size {
            return Err(Error::Corrupt);
        }
        let disk = &disks[*id];
        let mut input = disk.object(hash)?.ok_or_else(changed)?;
        good.check(disk)?;
        // A degraded read still succeeds even when no repair target is
        // mounted. Publication verification must meet the configured count.
        let repair = || -> io::Result<()> {
            let entry = Entry {
                hash: hash.into(),
                size,
                stamp: good.fingerprint(),
            };
            for target in copies.missing(disks, self, hash)? {
                install(
                    &mut disk.object(hash)?.ok_or_else(changed)?,
                    &disks[target],
                    &entry,
                    floor,
                    false,
                )?;
            }
            Ok(())
        };
        if require {
            repair()?
        } else {
            let _ = repair();
            if self.archive.is_some() {
                let _ = note_read(&disks[0], hash, floor);
            }
        }
        input.rewind()?;
        Ok((input, disk))
    }
}

fn note_read(primary: &Disk, hash: &str, floor: u64) -> io::Result<()> {
    let _reservation = crate::capacity::reserve(primary, 1, floor)?;
    primary.check()?;
    let dir = primary.root.join(READS);
    match fs::create_dir(&dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    if crate::identity(&dir)?.0 != primary.device_id() {
        return Err(changed());
    }
    tempfile::NamedTempFile::new_in(&dir)?.persist(dir.join(hash))?;
    Ok(())
}

fn cold(primary: &Disk, source: &Disk, hash: &str, seconds: u64) -> io::Result<bool> {
    let mut latest = source.path(hash).symlink_metadata()?.modified()?;
    let path = primary.root.join(READS).join(hash);
    if path.try_exists()? {
        latest = latest.max(path.symlink_metadata()?.modified()?)
    }
    Ok(latest
        .elapsed()
        .is_ok_and(|age| age >= Duration::from_secs(seconds)))
}

pub(super) fn validate_target(disks: &[Disk], s: &Selection) -> io::Result<()> {
    let p = load(disks)?.unwrap_or_default();
    if p.draining.contains_key(&disks[s.to].root) {
        return Err(invalid("destination is draining"));
    }
    if s.mode == Mode::Drain {
        if s.from == 0 || s.sha256.is_some() || !p.active(&disks[s.to]) {
            return Err(invalid("drain an entire extra volume into an active root"));
        }
        let mut next = p.clone();
        next.draining.insert(
            disks[s.from].root.clone(),
            Drain {
                destination: disks[s.to].root.clone(),
                digest: String::new(),
            },
        );
        next.validate(disks)?;
    }
    Ok(())
}

pub(super) fn receipt(root: &Path, digest: &str) -> PathBuf {
    root.join(format!(".pkgpod-drain-{digest}.json"))
}

pub(super) fn draining(disks: &[Disk], from: usize) -> io::Result<bool> {
    Ok(load(disks)?.is_some_and(|p| p.draining.contains_key(&disks[from].root)))
}

pub(super) fn begin_drain(disks: &[Disk], s: &Selection, digest: &str) -> io::Result<()> {
    let mut p = load(disks)?.unwrap_or_default();
    p.draining.insert(
        disks[s.from].root.clone(),
        Drain {
            destination: disks[s.to].root.clone(),
            digest: digest.to_owned(),
        },
    );
    p.validate(disks)?;
    save(disks, &p)
}

pub(super) fn preview_move(disks: &[Disk], selection: &Selection, hash: &str) -> io::Result<()> {
    let Some(policy) = load(disks)? else {
        return Ok(());
    };
    let mut copies = Copies::scan(disks, hash, false)?;
    copies.good.retain(|(i, _)| *i != selection.from);
    let mut remaining = copies.devices(disks);
    remaining.insert(disks[selection.to].device_id());
    if remaining.len() < policy.copies {
        return Err(invalid(
            "target shares a filesystem with a required replica",
        ));
    }
    Ok(())
}

pub(super) fn allow_retirement(disks: &[Disk], from: usize, hash: &str) -> io::Result<()> {
    let Some(p) = load(disks)? else { return Ok(()) };
    let mut copies = Copies::scan(disks, hash, false)?;
    copies.good.retain(|(i, _)| *i != from);
    if copies.devices(disks).len() < p.copies {
        return Err(invalid("move would violate copy policy"));
    }
    Ok(())
}

#[derive(Serialize)]
struct Work {
    hash: String,
    source: usize,
    size: u64,
    stamp: String,
    repair: Vec<usize>,
    replicate: Vec<usize>,
    tier: Option<usize>,
}

fn jobs(disks: &[Disk], p: &Policy, tiering: bool) -> io::Result<(usize, Vec<Work>)> {
    let mut hashes = BTreeSet::new();
    for disk in disks {
        hashes.extend(inventory(disk, None)?)
    }
    let count = hashes.len();
    let mut work = vec![];
    for hash in hashes {
        let mut set = Copies::scan(disks, &hash, false)?;
        let (source, copy) = set
            .good
            .first()
            .ok_or_else(|| invalid("no verified copy remains; restore from backup"))?;
        let mut item = Work {
            hash: hash.clone(),
            source: *source,
            size: copy.size(),
            stamp: copy.fingerprint(),
            repair: set.bad.clone(),
            replicate: vec![],
            tier: None,
        };
        // Repair corrupt roots in one pass. If the policy still needs
        // another independent device, fill it on the same invocation.
        let mut devices = set.devices(disks);
        for i in &item.repair {
            devices.insert(disks[*i].device_id());
        }
        for &i in &set.absent {
            if devices.len() >= p.copies {
                break;
            }
            if p.active(&disks[i]) && devices.insert(disks[i].device_id()) {
                item.replicate.push(i)
            }
        }
        if devices.len() < p.copies {
            return Err(invalid("insufficient healthy filesystems"));
        }
        if tiering
            && item.repair.is_empty()
            && item.replicate.is_empty()
            && let Some(archive) = &p.archive
            && let Some(dest) = disks.iter().position(|d| &d.root == archive)
            && set.absent.contains(&dest)
        {
            // Prefer moving within a filesystem when the archive shares
            // a device with another volume. Do not reduce redundancy.
            set.good
                .sort_by_key(|(i, _)| disks[*i].device_id() != disks[dest].device_id());
            for (i, good) in &set.good {
                let from = &disks[*i];
                if !p.active(from) || !cold(&disks[0], from, &hash, p.idle_seconds)? {
                    continue;
                }
                let mut after: BTreeSet<_> = set
                    .good
                    .iter()
                    .filter(|(j, _)| j != i)
                    .map(|(j, _)| disks[*j].device_id())
                    .collect();
                after.insert(disks[dest].device_id());
                if after.len() >= devices.len() {
                    item.source = *i;
                    item.stamp = good.fingerprint();
                    item.tier = Some(dest);
                    break;
                }
            }
        }
        if !item.repair.is_empty() || !item.replicate.is_empty() || item.tier.is_some() {
            work.push(item)
        }
    }
    Ok((count, work))
}

fn perform(
    disks: &[Disk],
    work: &[Work],
    floor: u64,
    permit: &dyn Fn(usize) -> usize,
) -> io::Result<()> {
    for task in work {
        let source = &disks[task.source];
        let good = Candidate::verified(source, &task.hash)?.ok_or_else(changed)?;
        if good.fingerprint() != task.stamp {
            return Err(changed());
        }
        let entry = Entry {
            hash: task.hash.clone(),
            size: task.size,
            stamp: task.stamp.clone(),
        };
        for &target in task.repair.iter().chain(&task.replicate).chain(&task.tier) {
            let mut input = source.object(&task.hash)?.ok_or_else(changed)?;
            super::install_paced(
                &mut input,
                &disks[target],
                &entry,
                floor,
                task.repair.contains(&target),
                permit,
            )?;
        }
        if let Some(dest) = task.tier {
            let new = Candidate::verified(&disks[dest], &task.hash)?.ok_or_else(changed)?;
            allow_retirement(disks, task.source, &task.hash)?;
            good.check(source)?;
            new.check(&disks[dest])?;
            good.unlink(source, &mut 0)?;
        }
    }
    Ok(())
}

fn empty(disk: &Disk) -> io::Result<()> {
    disk.check()?;
    for item in fs::read_dir(&disk.root)? {
        let item = item?;
        let name = item.file_name();
        if name == ".pkgpod-volume" {
            continue;
        }
        if item.file_type()?.is_dir()
            && name
                .to_str()
                .is_some_and(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            && fs::read_dir(item.path())?.next().is_none()
        {
            continue;
        }
        return Err(invalid(
            "volume has remaining data; inspect it before replacement",
        ));
    }
    Ok(())
}

pub(super) fn execute(
    root: &Path,
    volumes: &[PathBuf],
    task: Task,
    token: Option<String>,
    permit: &dyn Fn(usize) -> usize,
) -> io::Result<Value> {
    let catalog = File::open(root.join("catalog.lock"))?;
    if matches!(task, Task::Replace { .. }) {
        catalog
            .try_lock()
            .map_err(|_| invalid("stop the server and worker before retiring a volume"))?
    } else {
        catalog.try_lock_shared().map_err(io::Error::other)?
    }
    let jobs_lock = File::open(root)?;
    jobs_lock.try_lock().map_err(io::Error::other)?;
    let disks = volume::existing(&root.join("objects"), volumes)?;
    let automatic = matches!(
        task,
        Task::Maintain {
            automatic: true,
            ..
        }
    );
    let applying = automatic || token.is_some();
    let _guard = disks[0].lock(applying)?;
    let current = load(&disks)?.unwrap_or_default();
    let mut p = current.clone();
    let paths = disks.iter().map(|d| &d.root).collect::<Vec<_>>();
    if matches!(task, Task::Status) {
        return Ok(
            json!({"policy":p,"roots":paths,"pending":root.join(super::JOURNAL).try_exists()?}),
        );
    }
    if root.join(super::JOURNAL).try_exists()? {
        return Err(invalid("complete or cancel the pending transfer first"));
    }
    let mut reserve = 0;
    let mut tier = false;
    let mut retire = None;
    match &task {
        Task::Set {
            copies,
            archive,
            idle_seconds,
            auto_tier,
            reserve_bytes,
        } => {
            p.copies = *copies;
            p.archive = archive
                .map(|idx| {
                    disks
                        .get(idx)
                        .filter(|_| idx != 0)
                        .map(|d| d.root.clone())
                        .ok_or_else(|| invalid("select an extra volume for the archive"))
                })
                .transpose()?;
            p.idle_seconds = *idle_seconds;
            p.auto_tier = *auto_tier;
            reserve = *reserve_bytes;
        }
        Task::Maintain { reserve_bytes, .. } => {
            tier = !automatic || p.auto_tier;
            reserve = *reserve_bytes;
        }
        Task::Resume { from } => {
            let old = disks.get(*from).ok_or_else(changed)?;
            p.draining
                .remove(&old.root)
                .ok_or_else(|| invalid("volume is not draining"))?;
        }
        Task::Replace { from } => {
            let old = disks.get(*from).ok_or_else(changed)?;
            let replacement = p
                .draining
                .get(&old.root)
                .ok_or_else(|| invalid("complete a drain before replacement"))?;
            super::validate(&replacement.digest)?;
            let recorded =
                super::checkpoint(&receipt(root, &replacement.digest))?.ok_or_else(changed)?;
            if hex::encode(Sha256::digest(&recorded)) != replacement.digest {
                return Err(changed());
            }
            let manifest: super::Manifest = serde_json::from_slice(&recorded)?;
            let target = disks.get(manifest.selection.to).ok_or_else(changed)?;
            if manifest.selection.mode != Mode::Drain
                || manifest.selection.from != *from
                || manifest.layout != layout(&disks)?
                || target.root != replacement.destination
            {
                return Err(changed());
            }
            for item in manifest.entries {
                super::validate(&item.hash)?;
                let verified = Candidate::verified(target, &item.hash)?.ok_or_else(changed)?;
                if verified.size() != item.size {
                    return Err(changed());
                }
            }
            empty(old)?;
            retire = Some(old);
        }
        Task::Status => unreachable!(),
    }
    p.validate(&disks)?;
    let (count, work) = jobs(&disks, &p, tier)?;
    if retire.is_some() && !work.is_empty() {
        return Err(invalid(
            "repair incomplete copies before retiring the old volume",
        ));
    }
    let copy_bytes: u128 = work
        .iter()
        .map(|w| {
            u128::from(w.size)
                * (w.replicate.len() + w.repair.len() + usize::from(w.tier.is_some())) as u128
        })
        .sum();
    let review = json!({
        "layout": layout(&disks)?, "task": task, "current": current, "policy": p,
        "roots":paths, "scanned": count, "work": work, "reserve_bytes": reserve,
        "copy_bytes": copy_bytes,
        "active_filesystems": disks.iter().filter(|d|p.active(d)).map(Disk::device_id).collect::<BTreeSet<_>>().len()
    });
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&review)?));
    if applying {
        if !automatic && token.as_deref() != Some(&digest) {
            return Err(invalid("policy or placement plan changed"));
        }
        perform(&disks, &work, reserve, permit)?;
        if let Some(old) = retire {
            empty(old)?;
            volume::retire(&disks[0], old)?;
        } else if !matches!(task, Task::Maintain { .. }) {
            save(&disks, &p)?;
        }
    }
    Ok(json!({"digest":digest,"applied":applying,"review":review}))
}
