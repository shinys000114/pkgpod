// SPDX-License-Identifier: AGPL-3.0-only
//! An OCI selector ends at the image's own @ directory. Ordinary Files
//! prefixes still apply to Files requests, including their descendants.
use crate::{Head, access, paths, permissions, query, storage};
use pkgpod_model::{Access, Actor, Entry, Error, Publish, Result, Snapshot, package_prefix};
use rusqlite::{Connection, OptionalExtension, params};

fn prefix(image: &str) -> Result<String> {
    Ok(format!("{}/", package_prefix("oci", image)?))
}

fn rights(scope: &paths::Scope, directory: &str) -> Access {
    let mut rights = scope.full.clone();
    for (path, write, delete) in &scope.dirs {
        if path == directory {
            rights.read = true;
            rights.publish |= write;
            rights.maintain |= delete;
        }
    }
    rights
}

pub(crate) fn authorize(
    db: &Connection,
    actor: &Actor,
    repo: &str,
    image: &str,
) -> Result<(Head, String, Access)> {
    let directory = prefix(image)?;
    let (head, scope) = paths::scope(db, actor, repo)?;
    let access = rights(&scope, &directory);
    if !access.read {
        return Err(Error::Forbidden);
    }
    Ok((head, directory, access))
}

pub(super) fn catalog(db: &Connection, actor: &Actor) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for repo in access::visible(db, actor)? {
        let (head, scope) = paths::scope(db, actor, &repo.name)?;
        let images = query::rows(
            db,
            "SELECT DISTINCT substr(path,5,instr(path,'/@/manifests/')-5)
             FROM working_entries WHERE repo=?1 AND sha256 IS NOT NULL
             AND substr(path,1,4)='oci/' AND instr(path,'/@/manifests/')>5",
            [head.id],
            |r| r.get::<_, String>(0),
        )?;
        for image in images {
            if let Ok(directory) = prefix(&image)
                && rights(&scope, &directory).read
            {
                names.push(format!("{}/{image}", repo.name));
            }
        }
    }
    Ok(names)
}

pub(super) fn snapshot(
    db: &Connection,
    actor: &Actor,
    repo: &str,
    image: &str,
) -> Result<Snapshot> {
    let (head, directory, _) = authorize(db, actor, repo, image)?;
    let files = query::rows(
        db,
        "SELECT path,sha256,size FROM working_entries WHERE repo=?1
         AND instr(path,?2)=1 AND sha256 IS NOT NULL ORDER BY path",
        params![head.id, directory],
        |r| {
            Ok(Entry {
                path: r.get(0)?,
                sha256: r.get(1)?,
                size: r.get(2)?,
            })
        },
    )?;
    Ok(Snapshot {
        version: head.number,
        files,
    })
}

pub(super) fn blob(
    db: &Connection,
    actor: &Actor,
    repo: &str,
    image: &str,
    hash: &str,
) -> Result<Option<Entry>> {
    let (head, directory, _) = authorize(db, actor, repo, image)?;
    let path = format!("{directory}blobs/{hash}");
    db.query_row(
        "SELECT path,sha256,size FROM working_entries WHERE repo=?1 AND path=?2 AND sha256=?3",
        params![head.id, path, hash],
        |r| {
            Ok(Entry {
                path: r.get(0)?,
                sha256: r.get(1)?,
                size: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(storage)
}

// Check the destination and the optional source link in the same transaction
// as the Files publication, including after a concurrent head change.
pub(crate) fn publication(
    db: &Connection,
    actor: &Actor,
    repo: &str,
    image: &str,
    op: &Publish,
    mount: Option<(&str, &str)>,
) -> Result<(Head, Access)> {
    let (head, directory, rights) = authorize(db, actor, repo, image)?;
    if !rights.publish || (!op.delete.is_empty() && !rights.maintain) {
        return Err(Error::Forbidden);
    }
    if op
        .put
        .iter()
        .map(|e| &e.path)
        .chain(&op.delete)
        .any(|path| !path.starts_with(&directory) || !pkgpod_model::valid_path(path))
    {
        return Err(Error::Invalid("Invalid OCI image path".into()));
    }
    if let Some((source, name)) = mount {
        let [entry] = op.put.as_slice() else {
            return Err(Error::Forbidden);
        };
        if !op.delete.is_empty()
            || entry.path != format!("{directory}blobs/{}", entry.sha256)
            || blob(db, actor, source, name, &entry.sha256)?.is_none_or(|e| e.size != entry.size)
        {
            return Err(Error::Forbidden);
        }
    }
    Ok((head, rights))
}

// OCI has already verified the stored bytes. Stage each digest once, even
// when several paths in the same publication refer to one manifest.
pub(crate) fn receipts(db: &Connection, repo: i64, owner: &str, op: &Publish) -> Result<()> {
    let mut proofs = std::collections::HashSet::new();
    for entry in &op.put {
        if proofs.insert(&entry.sha256) {
            permissions::receipt(db, repo, owner, &entry.sha256, entry.size)?;
        }
    }
    Ok(())
}
