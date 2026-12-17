// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    Checked, Coverage, Mode, Scope, directory, init_directory, new_file, regular, sync_dir,
};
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
fn inventory(schema: i32, scope: &Scope) -> String {
    // Only payloads with a pinned source path can use Remote::ensure.
    // Preserve release metadata, keys, transformed registry cache entries,
    // staged files and pending submissions even on a proxy.
    let eligible = if scope.mode == Mode::ExcludeProxy {
        crate::sources::PROXY_SOURCE
    } else {
        "0"
    };
    let pool = format!(
        "({eligible}) AND (json_extract(s.declaration,'$.config.format') <> 'oci'
                  OR e.path GLOB 'oci/?*/@/blobs/?*')"
    );
    let mounted = if scope.mode == Mode::ExcludeProxy {
        // A mounted entry must actually name a package in the same source.
        // The prefix length is in characters, as is SQLite's substr.
        format!(
            "({eligible}) AND EXISTS(
            SELECT 1 FROM entries e WHERE e.repo=d.repo
              AND e.path=substr(f.path,1+length(CASE WHEN json_extract(d.config,'$.prefix')<>''
                THEN json_extract(d.config,'$.prefix')||'/' ELSE '' END))
              AND e.sha256=f.sha256 AND e.size=f.size AND {pool})"
        )
    } else {
        "0".to_owned()
    };
    let refs = format!("
    SELECT e.sha256 AS hash,e.size AS bytes,r.name AS repo,e.version AS version,e.path AS path,
           coalesce(s.mode,'repository') AS origin, {pool} AS refill
    FROM entries e JOIN repositories r ON e.repo=r.id LEFT JOIN sources s ON s.repo=r.id
    WHERE e.sha256 IS NOT NULL
    UNION ALL
    SELECT f.sha256,f.size,r.name,coalesce(d.source_version,0),f.path,coalesce(s.mode,'release'), {mounted}
    FROM release_files f JOIN releases d ON d.id=f.release JOIN repositories r ON r.id=d.repo
         LEFT JOIN sources s ON s.repo=r.id
    UNION ALL
    SELECT o.sha256,o.size,r.name,0,'(staged)','staged',0
    FROM staged_objects o JOIN repositories r ON o.repo=r.id
    ");
    let cache = if schema >= 13 {
        "UNION ALL
         SELECT c.sha256,c.size,r.name,r.head,c.path,'registry cache',0
         FROM registry_cache c JOIN repositories r ON r.id=c.repo"
    } else {
        ""
    };
    let inbox = if schema >= 29 {
        "UNION ALL SELECT s.sha256,s.size,r.name,0,s.path,'pending submission',0
         FROM submissions s JOIN file_requests f ON f.id=s.request
         JOIN repositories r ON r.id=f.repo WHERE s.state='pending'"
    } else {
        ""
    };
    // The strongest requirement for a shared digest wins, even across
    // repositories, history, different kinds of reference and proxy modes.
    format!(
        "SELECT hash,bytes,repo,version,path,origin,
           CASE WHEN ?1 IS NULL THEN 1
                WHEN ?1 <> '[]' AND repo NOT IN (SELECT value FROM json_each(?1)) THEN 1
                WHEN refill THEN 0 ELSE 2 END AS priority
         FROM ({refs} {cache} {inbox})
         ORDER BY hash,bytes,priority DESC,origin,repo,version,path"
    )
}

fn object(src: &[PathBuf], dest: Option<&Path>, hash: &str, size: u64) -> Checked<bool> {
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
        return Ok(true);
    }
    Ok(false)
}

/// A backup archive has an exact inventory. A live store may also contain
/// uploads newer than the snapshot and objects waiting for cleanup.
pub(super) enum Operation<'a> {
    CheckLive,
    VerifyArchive,
    Copy(&'a Path),
    Restore {
        stage: &'a Path,
        allow_proxy_refetch: bool,
    },
}

pub(super) fn objects(
    db: &Connection,
    root: &Path,
    volumes: &[PathBuf],
    operation: Operation<'_>,
    scope: &Scope,
) -> Checked<(u64, u64, Option<Coverage>)> {
    scope.validate(db)?;
    let restoring = matches!(operation, Operation::Restore { .. });
    let archive = matches!(operation, Operation::VerifyArchive);
    let dest = match operation {
        Operation::Copy(path) | Operation::Restore { stage: path, .. } => Some(path),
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
    // Pin locations throughout a live inventory. Replication may proceed,
    // but a move cannot retire an old name during the scan.
    #[cfg(unix)]
    let _locations = if !archive && !restoring && roots[0].try_exists()? {
        let lock = File::open(&roots[0])?;
        lock.lock_shared()?;
        Some(lock)
    } else {
        None
    };
    let out = dest.map(|d| d.join("objects"));
    if let Some(path) = &out {
        init_directory(path)?;
    }
    let schema: i32 = db.pragma_query_one(None, "user_version")?;
    let inventory = inventory(schema, scope);
    let mut coverage = (!scope.full()).then(|| Coverage {
        scope: scope.clone(),
        ..Default::default()
    });
    let selection = (scope.mode != Mode::Metadata)
        .then(|| serde_json::to_string(&scope.repositories))
        .transpose()?;
    let mut stmt = db.prepare(&inventory)?;
    let mut rows = stmt.query([selection])?;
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
        previous = hash;
        previous_size = size;
        let hash = &previous;
        // Priority 2 is required in the archive. Priority 1 is external,
        // and 0 may be fetched on demand with explicit operator consent.
        let priority: u8 = row.get(6)?;
        let from = match (priority, &operation) {
            (2, Operation::Restore { .. }) => &roots[..1],
            (2, _) | (0, Operation::CheckLive) => &roots[..],
            (1, Operation::Restore { .. })
            | (
                0,
                Operation::Restore {
                    allow_proxy_refetch: false,
                    ..
                },
            ) => volumes,
            _ => {
                coverage
                    .as_mut()
                    .ok_or("unexpected omitted object")?
                    .record(size, priority == 0)?;
                continue;
            }
        };
        let result = match object(from, out.as_deref(), hash, size) {
            Ok(true) => Ok(()),
            Ok(false) if priority == 0 && matches!(operation, Operation::CheckLive) => {
                coverage
                    .as_mut()
                    .ok_or("unexpected proxy omission")?
                    .record(size, true)?;
                continue;
            }
            Ok(false) => Err("missing object, check source volumes".into()),
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            let repo: String = row.get(2)?;
            let version: u64 = row.get(3)?;
            let path: String = row.get(4)?;
            let origin: String = row.get(5)?;
            let advice = if restoring && priority != 2 {
                ". Check the supplemental --object-root directories"
            } else if origin == "proxy" {
                ". Fetch this pinned proxy file before backup"
            } else {
                ""
            };
            return Err(format!(
                "{origin} {repo} version {version} path {path:?} ({hash}): {e}{advice}"
            )
            .into());
        }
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
    Ok((count, bytes, coverage))
}
