// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only selective extraction. A damaged body can be skipped only in
//! rescue mode, never when the manifest or catalog cannot be checked
//! against the recorded checksums.
use super::{
    Checked, check, checked_catalog, content, directory, init_directory, publish, sync_dir, write,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
pub struct Selection {
    pub repo: Option<String>,
    pub version: Option<u64>,
    pub release: Option<String>,
    pub bundle: Option<String>,
    pub path: String,
    pub rescue: bool,
}

#[derive(Serialize)]
struct Entry {
    path: String,
    sha256: String,
    size: u64,
}

fn entries(db: &Connection, s: &Selection) -> Checked<(Value, Vec<Entry>)> {
    let mut files = vec![];
    let mut pins = vec![];
    let mut provenance = json!({});
    if let Some(bundle) = &s.bundle {
        if s.repo.is_some() || s.version.is_some() || s.release.is_some() || s.path != "/" {
            return Err("select a whole bundle or a repository".into());
        }
        let digest: String =
            db.query_row("SELECT digest FROM bundles WHERE name=?1", [bundle], |r| {
                r.get(0)
            })?;
        provenance["bundle_sha256"] = json!(digest);
        let mut stmt = db.prepare(
            "SELECT r.id,r.name,p.version FROM bundle_pins p
            JOIN repositories r ON p.repo=r.id WHERE p.bundle=?1 ORDER BY r.name",
        )?;
        let rows = stmt.query_map([bundle], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u64>(2)?,
            ))
        })?;
        for row in rows {
            pins.push(row?)
        }
    } else {
        let name = s.repo.as_deref().ok_or("select --repo or --bundle")?;
        let (id, head): (i64, u64) = db.query_row(
            "SELECT id,head FROM repositories WHERE name=?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if let Some(release) = &s.release {
            if s.version.is_some() || s.path != "/" {
                return Err("select the entire release generation".into());
            }
            let (generation,version):(i64,u64)=db.query_row(
                "SELECT id,coalesce(source_version,0) FROM releases WHERE repo=?1 AND generation=?2",
                (id,release),|r|Ok((r.get(0)?,r.get(1)?))
            )?;
            let mut stmt = db.prepare(
                "SELECT path,sha256,size FROM release_files WHERE release=?1 AND path<>'' ORDER BY path",
            )?;
            files = stmt
                .query_map([generation], |r| {
                    Ok(Entry {
                        path: r.get(0)?,
                        sha256: r.get(1)?,
                        size: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            provenance["pins"] = json!([(id, name, version)]);
        } else {
            let version = s.version.unwrap_or(head);
            if version > head {
                return Err("version is newer than the backup".into());
            }
            if version > 0
                && !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM versions WHERE repo=?1 AND version=?2)",
                    rusqlite::params![id, version],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err("version missing from this backup".into());
            }
            pins.push((id, name.to_owned(), version))
        }
    }
    if !pins.is_empty() {
        provenance["pins"] = json!(pins)
    }
    let mut stmt = db.prepare(
        "SELECT path,sha256,size FROM entries
        WHERE repo=?1 AND version<=?2 AND (until IS NULL OR until>?2)
        AND sha256 IS NOT NULL ORDER BY path",
    )?;
    for (repo, name, version) in pins {
        if !pkgpod_model::valid_repo(&name) {
            return Err("invalid repository name".into());
        }
        let mut rows = stmt.query((repo, version))?;
        while let Some(row) = rows.next()? {
            let mut path: String = row.get(0)?;
            if s.path != "/"
                && !(if s.path.ends_with('/') {
                    path.starts_with(&s.path)
                } else {
                    path == s.path
                })
            {
                continue;
            }
            if s.bundle.is_some() {
                path = format!("{name}/{path}")
            }
            files.push(Entry {
                path,
                sha256: row.get(1)?,
                size: row.get(2)?,
            })
        }
    }
    if files.is_empty() {
        return Err("no matching files in backup".into());
    }
    Ok((provenance, files))
}

fn object(input: &Path, e: &Entry) -> Checked<PathBuf> {
    let root = input.join("objects");
    directory(&root)?;
    let shard = root.join(&e.sha256[..2]);
    directory(&shard)?;
    Ok(shard.join(&e.sha256))
}

fn export(input: &Path, output: &Path, s: Selection, apply: Option<&str>) -> Checked<Value> {
    if !s.rescue {
        check(input)?;
    }
    let (manifest, db) = checked_catalog(input)?;
    let (origin, entries) = entries(&db, &s)?;
    if let Some(c) = &manifest.report.coverage
        && !c.scope.repositories.is_empty()
        && origin["pins"].as_array().is_some_and(|pins| {
            pins.iter()
                .any(|p| !c.scope.repositories.iter().any(|name| p[1] == *name))
        })
    {
        return Err("selection is outside the backup repository set".into());
    }
    let out = super::new_destination(output)?;
    if out.starts_with(input.canonicalize()?) {
        return Err("extract outside the backup".into());
    }
    let mut files = vec![];
    let mut missing = vec![];
    let mut bytes = 0u64;
    for e in entries {
        if !pkgpod_model::valid_path(&e.path)
            || !Path::new(&e.path)
                .components()
                .all(|p| matches!(p, std::path::Component::Normal(_)))
            || e.sha256.len() != 64
            || !e
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err("invalid backup entry".into());
        }
        let result = object(input, &e).and_then(|p| content::transfer(&p, None, e.size));
        match result {
            Ok(hash) if hash == e.sha256 => {
                bytes = bytes.checked_add(e.size).ok_or("selection too large")?;
                files.push(e);
            }
            _ if s.rescue => missing.push(e),
            _ => return Err("backup body missing or damaged".into()),
        }
    }
    let mut report = json!({"selection":s,"catalog_sha256":manifest.catalog_sha256,"origin":origin,
        "output":out,"files":files,"bytes":bytes,"missing":missing,"complete":missing.is_empty()});
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&report)?));
    report["digest"] = json!(digest);
    report["applied"] = json!(apply.is_some());
    if let Some(token) = apply {
        if token != digest {
            return Err("extraction plan changed".into());
        }
        publish(&out, |stage| {
            let base = stage.join("files");
            init_directory(&base)?;
            for file in files {
                let dest = base.join(&file.path);
                let mut dir = base.clone();
                for part in file.path.split('/').take(file.path.matches('/').count()) {
                    let child = dir.join(part);
                    if !child.try_exists()? {
                        init_directory(&child)?;
                        sync_dir(&dir)?;
                    }
                    directory(&child)?;
                    dir = child;
                }
                if content::transfer(&object(input, &file)?, Some(&dest), file.size)? != file.sha256
                {
                    return Err("object changed during extraction".into());
                }
                sync_dir(&dir)?;
            }
            write(
                &stage.join("recovery.json"),
                &serde_json::to_vec_pretty(&report)?,
            )?;
            Ok(())
        })?;
    }
    Ok(report)
}

pub fn extract(
    input: &Path,
    output: &Path,
    selection: Selection,
    apply: Option<&str>,
) -> Result<Value, String> {
    export(input, output, selection, apply).map_err(|e| e.to_string())
}

pub fn inspect(input: &Path) -> Result<Value, String> {
    fn run(input: &Path) -> Checked<Value> {
        let (manifest, db) = checked_catalog(input)?;
        let mut repos = db.prepare("SELECT id,name,head FROM repositories ORDER BY name")?;
        let repos = repos
            .query_map([], |r| {
                Ok(json!({
                    "id":r.get::<_,i64>(0)?,
                    "repo":r.get::<_,String>(1)?,
                    "head":r.get::<_,u64>(2)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut releases = db.prepare(
            "SELECT r.name,d.generation FROM releases d
            JOIN repositories r ON d.repo=r.id ORDER BY r.name,d.id",
        )?;
        let releases = releases
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut bundles = db.prepare("SELECT name FROM bundles ORDER BY name")?;
        let bundles = bundles
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(
            json!({"catalog_sha256":manifest.catalog_sha256,"coverage":manifest.report.coverage,"repositories":repos,"releases":releases,"bundles":bundles}),
        )
    }
    run(input).map_err(|e| e.to_string())
}
