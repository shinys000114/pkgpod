// SPDX-License-Identifier: AGPL-3.0-only
use super::{Checked, directory, init_directory, new_file, regular, sync_dir};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Stream once, checking the same bytes sent to disk. No hard links to a live
/// store: damage or cleanup on one side must not change the other.
pub(super) fn transfer(src: &Path, dest: Option<&Path>, size: u64) -> Checked<String> {
    if regular(src)? != size {
        return Err(format!("incorrect size: {}", src.display()).into());
    }
    let mut input = File::open(src)?;
    let mut output = dest.map(new_file).transpose()?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let len = remaining.min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..len])?;
        hash.update(&buf[..len]);
        if let Some(f) = output.as_mut() {
            f.write_all(&buf[..len])?;
        }
        remaining -= len as u64;
    }
    if input.read(&mut buf[..1])? != 0 {
        return Err(format!("file grew during copy: {}", src.display()).into());
    }
    if let Some(f) = output {
        f.sync_all()?;
    }
    Ok(hex::encode(hash.finalize()))
}

pub(super) fn keys(
    db: &Connection,
    root: &Path,
    dest: Option<&Path>,
) -> Checked<BTreeMap<String, String>> {
    let mut hashes = BTreeMap::new();
    let keys = root.join("keys");
    let private = keys.join("private");
    let out = dest.map(|d| d.join("keys"));
    if let Some(path) = &out {
        init_directory(path)?;
        init_directory(&path.join("private"))?;
    }
    if keys.try_exists()? || dest.is_none() {
        directory(&keys)?;
        directory(&private)?;
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&private.metadata()?.permissions()) & 0o077 != 0
        {
            return Err("insecure signing key directory permissions".into());
        }
        for child in fs::read_dir(&private)? {
            let child = child?;
            let name = child
                .file_name()
                .into_string()
                .map_err(|_| "invalid key filename")?;
            let Some(id) = name.strip_suffix(".pgp") else {
                if dest.is_some() && name.starts_with('.') {
                    // A key currently being generated is not published yet.
                    continue;
                }
                return Err("unexpected entry in signing key directory".into());
            };
            if !pkgpod_model::valid_repo(id) {
                return Err("invalid signing key identifier".into());
            }
            let src = child.path();
            let size = regular(&src)?;
            if !(1..=65536).contains(&size) {
                return Err(format!("invalid signing key size: {id}").into());
            }
            #[cfg(unix)]
            if std::os::unix::fs::PermissionsExt::mode(&src.metadata()?.permissions()) & 0o077 != 0
            {
                return Err(format!("insecure signing key permissions: {id}").into());
            }
            let path = out.as_ref().map(|dir| dir.join("private").join(&name));
            hashes.insert(id.to_owned(), transfer(&src, path.as_deref(), size)?);
        }
    }
    if let Some(dir) = &out {
        sync_dir(&dir.join("private"))?;
        sync_dir(dir)?;
    }
    let key_dir = out.as_ref().unwrap_or(&keys);
    let ring = pkgpod_sign::Keyring::open(key_dir)?;
    let mut fingerprints = BTreeMap::new();
    for id in hashes.keys() {
        fingerprints.insert(id.clone(), ring.public(id)?.fingerprint);
    }
    // A synchronized index can be signed by an external key. Only local
    // signing identities have a private key in this instance.
    let mut stmt = db.prepare(
        "SELECT DISTINCT json_extract(config,'$.key'),fingerprint FROM releases
         WHERE json_extract(config,'$.key')<>'' AND repo NOT IN (SELECT repo FROM sources)",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let fingerprint: String = row.get(1)?;
        if fingerprints.get(&id) != Some(&fingerprint) {
            return Err(format!("missing or incorrect signing key: {id}").into());
        }
    }
    Ok(hashes)
}

// Sort in SQLite so duplicate references and contradictory sizes are handled
// without a process-wide hash set. Keep a context for historical-only damage.
const INVENTORY: &str = "
    SELECT e.sha256 AS hash,e.size AS bytes,r.name AS repo,e.version AS version,e.path AS path,
           coalesce(s.mode,'repository') AS origin
    FROM entries e JOIN repositories r ON e.repo=r.id LEFT JOIN sources s ON s.repo=r.id
    WHERE e.sha256 IS NOT NULL
    UNION ALL
    SELECT f.sha256,f.size,r.name,coalesce(d.source_version,0),f.path,coalesce(s.mode,'release')
    FROM release_files f JOIN releases d ON d.id=f.release JOIN repositories r ON r.id=d.repo
         LEFT JOIN sources s ON s.repo=r.id
    UNION ALL
    SELECT o.sha256,o.size,r.name,0,'(staged)','staged'
    FROM staged_objects o JOIN repositories r ON o.repo=r.id
    ORDER BY hash,bytes,origin,repo,version,path";

fn object(src: &[PathBuf], dest: Option<&Path>, hash: &str, size: u64) -> Checked<()> {
    let shard = &hash[..2];
    for root in src {
        let dir = root.join(shard);
        let path = dir.join(hash);
        if !dir.try_exists()? {
            continue;
        }
        directory(&dir)?;
        if !path.try_exists()? {
            continue;
        }
        let out = dest.map(|out| out.join(shard).join(hash));
        if let Some(path) = &out {
            let shard = path.parent().expect("has shard");
            if !shard.try_exists()? {
                init_directory(shard)?;
            }
        }
        if transfer(&path, out.as_deref(), size)? != hash {
            return Err("object checksum mismatch".into());
        }
        return Ok(());
    }
    Err("missing object, check source volumes".into())
}

/// A backup archive has an exact inventory. A live store may also contain
/// uploads newer than the snapshot and objects waiting for cleanup.
pub(super) enum Operation<'a> {
    CheckLive,
    VerifyArchive,
    Copy(&'a Path),
}

pub(super) fn objects(
    db: &Connection,
    root: &Path,
    volumes: &[PathBuf],
    operation: Operation<'_>,
) -> Checked<(u64, u64)> {
    let archive = matches!(operation, Operation::VerifyArchive);
    let dest = match operation {
        Operation::Copy(path) => Some(path),
        _ => None,
    };
    let mut roots = vec![root.join("objects")];
    roots.extend_from_slice(volumes);
    for dir in &roots {
        // init creates the catalog before the server creates the object store.
        if dir.try_exists()? || archive || dir != &roots[0] {
            directory(dir)?;
        }
    }
    let out = dest.map(|d| d.join("objects"));
    if let Some(path) = &out {
        init_directory(path)?;
    }
    let mut stmt = db.prepare(INVENTORY)?;
    let mut rows = stmt.query([])?;
    let mut previous = String::new();
    let mut previous_size = 0;
    let mut count = 0;
    let mut bytes = 0u64;
    while let Some(row) = rows.next()? {
        let hash: String = row.get(0)?;
        let size: u64 = row.get(1)?;
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err("invalid object digest in catalog".into());
        }
        if previous == hash {
            if previous_size != size {
                return Err(format!("contradictory sizes for {hash}").into());
            }
            continue;
        }
        if let Err(e) = object(&roots, out.as_deref(), &hash, size) {
            let repo: String = row.get(2)?;
            let version: u64 = row.get(3)?;
            let path: String = row.get(4)?;
            let origin: String = row.get(5)?;
            let advice = if origin == "proxy" {
                ". Fetch this pinned proxy file before backup"
            } else {
                ""
            };
            return Err(format!(
                "{origin} {repo} version {version} path {path:?} ({hash}): {e}{advice}"
            )
            .into());
        }
        previous = hash;
        previous_size = size;
        count += 1;
        bytes = bytes.checked_add(size).ok_or("backup size overflow")?;
    }
    if let Some(out) = out {
        for shard in fs::read_dir(&out)? {
            sync_dir(&shard?.path())?;
        }
        sync_dir(&out)?;
    } else if archive {
        let mut actual = 0u64;
        for shard in fs::read_dir(&roots[0])? {
            let path = shard?.path();
            directory(&path)?;
            for file in fs::read_dir(path)? {
                regular(&file?.path())?;
                actual += 1;
            }
        }
        if actual != count {
            return Err("unexpected files in backup object store".into());
        }
    }
    Ok((count, bytes))
}
