// SPDX-License-Identifier: AGPL-3.0-only
//! The primary objects directory records which volume identifiers belong to
//! this store. A configured mount must already exist; never recreate one.
//! Device/inode checks catch in-process replacements. Persistent markers
//! survive reboot and remount, even if a device number changes.
use super::{identity, sync_directory};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MAP: &str = ".pkgpod-volumes.json";
const MARKER: &str = ".pkgpod-volume";
const MAX_MAP: u64 = 256 << 10;

#[derive(Debug)]
pub(super) struct Disk {
    pub root: PathBuf,
    device: (u64, u64),
    pub(super) account: std::sync::Arc<std::sync::Mutex<u64>>,
    marker: Option<Marker>,
}

#[derive(Debug)]
struct Marker {
    name: &'static str,
    expected: Option<Vec<u8>>,
}

fn optional(root: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    let path = root.join(name);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(m) if m.is_file() && m.len() <= MAX_MAP => fs::read(path).map(Some),
        _ => Err(io::Error::other("invalid storage identity file")),
    }
}

impl Disk {
    pub fn device_id(&self) -> u64 {
        self.device.0
    }

    pub fn existing(root: &Path) -> io::Result<Self> {
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(io::Error::other("expected an existing storage directory"));
        }
        let root = fs::canonicalize(root)?;
        let device = identity(&root)?;
        Ok(Self {
            device,
            account: crate::capacity::account(device.0),
            root,
            marker: None,
        })
    }

    pub fn check(&self) -> io::Result<()> {
        let changed = || {
            io::Error::other(format!(
                "storage directory unavailable or replaced: {}",
                self.root.display()
            ))
        };
        if identity(&self.root).map_err(|_| changed())? != self.device {
            return Err(changed());
        }
        if let Some(marker) = &self.marker
            && optional(&self.root, marker.name).map_err(|_| changed())? != marker.expected
        {
            return Err(changed());
        }
        Ok(())
    }

    pub fn path(&self, hash: &str) -> PathBuf {
        self.root.join(&hash[..2]).join(hash)
    }

    pub fn object(&self, hash: &str) -> io::Result<Option<fs::File>> {
        self.check()?;
        let path = self.path(hash);
        let shard = path.parent().expect("object has a shard");
        if !regular(shard, true)? || !regular(&path, false)? {
            return Ok(None);
        }
        let file = fs::File::open(path)?;
        self.check()?;
        Ok(Some(file))
    }

    // Share a directory lock while publishing, exclusive while adding
    // volumes. A process using an obsolete layout cannot place new objects.
    #[cfg(unix)]
    pub fn lock(&self, exclusive: bool) -> io::Result<fs::File> {
        self.check()?;
        let file = fs::File::open(&self.root)?;
        if exclusive {
            file.lock()?
        } else {
            file.lock_shared()?
        }
        self.check()?;
        Ok(file)
    }

    // Directory handles cannot be locked through std on Windows. Serialize
    // local operations and retain marker checks on every platform.
    #[cfg(not(unix))]
    pub fn lock(&self, _exclusive: bool) -> io::Result<std::sync::MutexGuard<'static, ()>> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        self.check()?;
        Ok(guard)
    }
}

fn regular(path: &Path, directory: bool) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if (directory && m.is_dir()) || (!directory && m.is_file()) => Ok(true),
        _ => Err(io::Error::other("expected regular storage path")),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Membership {
    id: String,
    volumes: BTreeMap<PathBuf, String>,
    caches: BTreeMap<PathBuf, String>,
}

fn id() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(hex::encode(bytes))
}

fn save(root: &Path, name: &str, data: &[u8], replace: bool) -> io::Result<()> {
    let mut tmp = NamedTempFile::new_in(root)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    let path = root.join(name);
    if replace {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    sync_directory(root)
}

impl Membership {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_MAP {
            return Err(io::Error::other("storage membership too large"));
        }
        Ok(bytes)
    }

    fn attach(&mut self, disk: &mut Disk, cache: bool) -> io::Result<()> {
        disk.check()?;
        if optional(&disk.root, MAP)?.is_some() {
            return Err(io::Error::other(
                "cannot use another storage primary as a volume",
            ));
        }
        let (role, known) = if cache {
            ("cache", &mut self.caches)
        } else {
            ("objects", &mut self.volumes)
        };
        let prefix = format!("{}:{role}:", self.id);
        let marker = optional(&disk.root, MARKER)?;
        let token = match (known.get(&disk.root), marker) {
            (Some(expected), Some(bytes)) if expected.as_bytes() == bytes => expected.clone(),
            (Some(_), _) => return Err(io::Error::other("configured volume identity changed")),
            (None, None) => {
                let token = format!("{prefix}{}", id()?);
                disk.check()?;
                save(&disk.root, MARKER, token.as_bytes(), false)?;
                token
            }
            // An interrupted initial setup could have synced the marker
            // but not yet updated the membership file.
            (None, Some(bytes))
                if bytes.starts_with(prefix.as_bytes())
                    && !known.values().any(|s| s.as_bytes() == bytes) =>
            {
                String::from_utf8(bytes).map_err(io::Error::other)?
            }
            _ => {
                return Err(io::Error::other(
                    "volume already belongs to another store or role",
                ));
            }
        };
        known.insert(disk.root.clone(), token.clone());
        disk.marker = Some(Marker {
            name: MARKER,
            expected: Some(token.into_bytes()),
        });
        disk.check()
    }
}

pub(super) fn configure(
    root: &Path,
    volumes: &[PathBuf],
    cache: Option<&Path>,
) -> io::Result<(Vec<Disk>, Option<Disk>)> {
    let mut extra = volumes
        .iter()
        .map(|p| Disk::existing(p))
        .collect::<io::Result<Vec<_>>>()?;
    extra.sort_by(|a, b| a.root.cmp(&b.root));
    let mut cache = cache.map(Disk::existing).transpose()?;
    fs::create_dir_all(root)?;
    let mut primary = Disk::existing(root)?;
    if let Some(parent) = primary.root.parent() {
        sync_directory(parent)?
    }
    let _guard = primary.lock(true)?;
    if optional(&primary.root, MARKER)?.is_some() {
        return Err(io::Error::other(
            "cannot use a managed volume as the primary store",
        ));
    }
    let mut roots = vec![&primary];
    for disk in extra.iter().chain(cache.iter()) {
        if roots.iter().any(|d| {
            d.root.starts_with(&disk.root)
                || disk.root.starts_with(&d.root)
                || (cfg!(unix) && disk.device == d.device)
        }) {
            return Err(io::Error::other(
                "storage roots must be distinct and non-overlapping",
            ));
        }
        roots.push(disk);
    }
    let previous = optional(&primary.root, MAP)?;
    if previous.is_none() && extra.is_empty() && cache.is_none() {
        primary.marker = Some(Marker {
            name: MAP,
            expected: None,
        });
        return Ok((vec![primary], None));
    }
    let mut membership: Membership = if let Some(bytes) = &previous {
        serde_json::from_slice(bytes).map_err(io::Error::other)?
    } else {
        let empty = Membership {
            id: id()?,
            volumes: BTreeMap::new(),
            caches: BTreeMap::new(),
        };
        // Record this store's identity before initializing external media.
        save(&primary.root, MAP, &empty.encode()?, false)?;
        empty
    };
    if !membership
        .volumes
        .keys()
        .all(|p| extra.iter().any(|v| &v.root == p))
    {
        return Err(io::Error::other(
            "all registered data volumes must be configured",
        ));
    }
    for disk in &mut extra {
        membership.attach(disk, false)?;
    }
    if let Some(disk) = &mut cache {
        membership.attach(disk, true)?;
    }
    let bytes = membership.encode()?;
    primary.check()?;
    if previous.as_deref() != Some(&bytes) {
        save(&primary.root, MAP, &bytes, true)?
    }
    primary.marker = Some(Marker {
        name: MAP,
        expected: Some(bytes),
    });
    primary.check()?;
    extra.insert(0, primary);
    Ok((extra, cache))
}

// Offline inspection is deliberately separate from configure. In particular
// it must never attach a freshly created mountpoint or recreate a marker.
pub(super) fn existing(root: &Path, volumes: &[PathBuf]) -> io::Result<Vec<Disk>> {
    let invalid =
        || io::Error::other("cleanup requires the registered primary and every data volume");
    let mut primary = Disk::existing(root)?;
    if optional(&primary.root, MARKER)?.is_some() {
        return Err(invalid());
    }
    let bytes = optional(&primary.root, MAP)?;
    let membership = bytes
        .as_deref()
        .map(serde_json::from_slice::<Membership>)
        .transpose()
        .map_err(io::Error::other)?;
    primary.marker = Some(Marker {
        name: MAP,
        expected: bytes,
    });
    let mut disks = vec![primary];
    if let Some(mut map) = membership {
        if map.volumes.len() != volumes.len() {
            return Err(invalid());
        }
        let prefix = format!("{}:objects:", map.id);
        let valid_id = |s: &str| {
            s.len() == 32
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        };
        if !valid_id(&map.id) {
            return Err(invalid());
        }
        for path in volumes {
            let mut disk = Disk::existing(path)?;
            let token = map.volumes.remove(&disk.root).ok_or_else(invalid)?;
            if !token.strip_prefix(&prefix).is_some_and(valid_id)
                || optional(&disk.root, MAP)?.is_some()
                || disks.iter().any(|d| {
                    d.root.starts_with(&disk.root)
                        || disk.root.starts_with(&d.root)
                        || (cfg!(unix) && d.device == disk.device)
                })
            {
                return Err(invalid());
            }
            disk.marker = Some(Marker {
                name: MARKER,
                expected: Some(token.into_bytes()),
            });
            disks.push(disk);
        }
    } else if !volumes.is_empty() {
        return Err(invalid());
    }
    disks[1..].sort_by(|a, b| a.root.cmp(&b.root));
    for disk in &disks {
        disk.check()?
    }
    Ok(disks)
}

impl Disk {
    pub(super) fn marker_bytes(&self) -> &[u8] {
        self.marker
            .as_ref()
            .and_then(|m| m.expected.as_deref())
            .unwrap_or_default()
    }
}
