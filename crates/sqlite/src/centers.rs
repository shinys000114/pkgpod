// SPDX-License-Identifier: AGPL-3.0-only
//! Resolve pinned members in a single snapshot on each visit. A replacement
//! generation cannot silently take over a previously reviewed public link.
use crate::{Database, Head, access, distribution, releases, storage};
use pkgpod_model::{
    Actor, CenterItem, CenterListing, CenterPage, CenterResource, Centers, Entry, Error, Result,
    valid_path, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, params};

fn invalid(s: &str) -> Error {
    Error::Invalid(s.into())
}

fn overlaps(mount: &str, prefix: &str) -> bool {
    mount == prefix
        || (!mount.is_empty()
            && (prefix.is_empty()
                || mount
                    .strip_prefix(prefix)
                    .is_some_and(|s| s.starts_with('/'))))
}

pub(super) fn check_mount(db: &Connection, host: &str, prefix: &str) -> Result<()> {
    let mut q = db
        .prepare("SELECT mount FROM download_centers WHERE visibility='public' AND host=?1")
        .map_err(storage)?;
    let mut rows = q.query([host]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        if overlaps(&row.get::<_, String>(0).map_err(storage)?, prefix) {
            return Err(invalid("Distribution overlaps an active download page"));
        }
    }
    Ok(())
}

fn check_address(db: &Connection, p: &CenterPage) -> Result<()> {
    if p.visibility != "public" {
        return Ok(());
    }
    if p.host.is_empty()
        || p.host != p.host.to_ascii_lowercase()
        || !matches!(p.mount.as_str(), "" | "downloads") && p.mount != format!("downloads/{}", p.id)
    {
        return Err(invalid("Choose the root, downloads or downloads/PAGE_ID"));
    }
    let used: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM download_centers
        WHERE id<>?1 AND visibility='public' AND host=?2 AND mount=?3)",
            params![p.id, p.host, p.mount],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if used {
        return Err(Error::Exists);
    }
    let mut q = db
        .prepare("SELECT prefix FROM releases WHERE active AND host=?1 UNION SELECT prefix FROM distribution_addresses WHERE host=?1")
        .map_err(storage)?;
    let mut rows = q.query([&p.host]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        if overlaps(&p.mount, &row.get::<_, String>(0).map_err(storage)?) {
            return Err(invalid("Download page overlaps an active distribution"));
        }
    }
    Ok(())
}

fn active(db: &Connection, project: &str) -> Result<bool> {
    db.query_row(
        "SELECT NOT closed FROM project_views WHERE id=?1",
        [project],
        |row| row.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}

fn resolve(
    db: &Connection,
    actor: Option<&Actor>,
    project: &str,
    item: &CenterItem,
) -> Result<CenterResource> {
    let head = Head::lookup(db, &item.repo)?;
    if crate::recycle::hidden(db, head.id)? {
        return Err(Error::NotFound);
    }
    if let Some(actor) = actor
        && !access::effective(db, actor, head.id)?.read
    {
        return Err(Error::NotFound);
    }
    let included: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM project_targets WHERE project=?1 AND repo=?2)",
            params![project, head.id],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !included || item.version == 0 {
        return Err(Error::NotFound);
    }
    head.resolve(db, Some(item.version))?;
    let mut recommended = false;
    if !item.bundle.is_empty() {
        let bundle = releases::bundle(db, &item.bundle)?;
        if !bundle
            .pins
            .iter()
            .any(|p| p.repo == item.repo && p.version == item.version)
        {
            return Err(Error::NotFound);
        }
        if !item.channel.is_empty() {
            let channel = releases::channel(db, &item.channel, None)?;
            recommended = channel.bundle.digest == bundle.digest
                && channel.bundle.name == bundle.name
                && matches!(item.stage.as_str(), "stable" | "preview");
        }
    } else if !item.channel.is_empty() {
        return Err(invalid("Pin a bundle to recommend a channel"));
    }
    let mut release = None;
    let file = if actor.is_none() {
        let mut d = distribution::current(db, head.id)?
            .filter(|d| d.config.version == item.version && d.generation == item.generation)
            .ok_or(Error::NotFound)?;
        let mut entry = if item.path.is_empty() {
            if d.config.format == "files" && item.stage != "withdrawn" {
                return Err(invalid("Select an active public file path"));
            }
            None
        } else {
            if d.config.format == "oci" {
                return Err(invalid("OCI uses the install guide only"));
            }
            Some(
                db.query_row(
                    "SELECT f.path, f.sha256, f.size
                     FROM release_files f JOIN releases d ON f.release=d.id
                     WHERE d.repo=?1 AND d.active AND f.path=?2
                     AND f.key_host IS NULL AND NOT f.shared_key",
                    params![head.id, item.path],
                    |r| {
                        Ok(Entry {
                            path: r.get(0)?,
                            sha256: r.get(1)?,
                            size: r.get(2)?,
                        })
                    },
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::NotFound)?,
            )
        };
        let old = d.config.prefix.clone();
        crate::addresses::prefer(db, head.id, &mut d)?;
        if let Some(f) = entry.as_mut() {
            f.path = crate::addresses::remap(&f.path, &old, &d.config.prefix)?;
        }
        release = Some(d);
        entry
    } else {
        if !item.generation.is_empty() || item.path.is_empty() {
            return Err(invalid(
                "Internal pages require a pinned file and no public generation",
            ));
        }
        Some(
            db.query_row(
                "SELECT path,sha256,size FROM entries WHERE repo=?1 AND path=?2 AND version<=?3
             AND (until IS NULL OR until>?3) AND sha256 IS NOT NULL",
                params![head.id, item.path, item.version],
                |r| {
                    Ok(Entry {
                        path: r.get(0)?,
                        sha256: r.get(1)?,
                        size: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)?,
        )
    };
    Ok(CenterResource {
        item: item.clone(),
        file,
        release,
        recommended,
    })
}

fn listing(db: &Connection, actor: Option<&Actor>, p: CenterPage) -> Result<CenterListing> {
    if !active(db, &p.project)? {
        return Err(Error::NotFound);
    }
    let mut items = Vec::new();
    for item in &p.items {
        match resolve(db, actor, &p.project, item) {
            Ok(v) => items.push(v),
            Err(Error::NotFound | Error::Forbidden) => (),
            Err(e) => return Err(e),
        }
    }
    if actor.is_some() && items.is_empty() {
        return Err(Error::NotFound);
    }
    Ok(CenterListing {
        title: p.title,
        items,
    })
}

fn save(db: &Connection, actor: &Actor, p: &CenterPage) -> Result<CenterPage> {
    access::require_admin(db, actor)?;
    let label =
        |s: &str| !s.trim().is_empty() && s.len() <= 160 && !s.chars().any(char::is_control);
    if !valid_repo(&p.id)
        || !valid_repo(&p.project)
        || !label(&p.title)
        || !matches!(p.visibility.as_str(), "public" | "internal" | "closed")
        || p.items.len() > 64
    {
        return Err(invalid(
            "Choose a page ID, project, title, visibility and up to 64 items",
        ));
    }
    let base: u64 = db
        .query_row(
            "SELECT json_extract(spec,'$.revision') FROM download_centers WHERE id=?1",
            [&p.id],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .unwrap_or(0);
    if base != p.revision {
        return Err(Error::Conflict(base));
    }
    check_address(db, p)?;
    if p.visibility != "closed" {
        if !active(db, &p.project)? {
            return Err(invalid("Reopen the project before applying this page"));
        }
        for item in &p.items {
            if !label(&item.label)
                || !label(&item.platform)
                || !label(&item.architecture)
                || !matches!(
                    item.stage.as_str(),
                    "stable" | "preview" | "previous" | "withdrawn"
                )
                || item.notes.len() > 4096
                || !valid_repo(&item.repo)
                || (!item.path.is_empty() && !valid_path(&item.path))
            {
                return Err(invalid("Invalid release label, platform, stage or path"));
            }
            resolve(
                db,
                (p.visibility == "internal").then_some(actor),
                &p.project,
                item,
            )
            .map_err(|e| {
                if matches!(e, Error::NotFound) {
                    Error::Invalid(format!(
                        "Check project membership, version, generation and path for {}",
                        item.repo
                    ))
                } else {
                    e
                }
            })?;
        }
    }
    let mut updated = p.clone();
    updated.revision += 1;
    db.execute(
        "INSERT INTO download_centers(id,project,visibility,host,mount,spec)
        VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(id) DO UPDATE SET
        project=excluded.project,visibility=excluded.visibility,host=excluded.host,
        mount=excluded.mount,spec=excluded.spec",
        params![
            p.id,
            p.project,
            p.visibility,
            p.host,
            p.mount,
            serde_json::to_string(&updated).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    Ok(updated)
}

impl Centers for Database {
    fn centers(&self) -> Result<Vec<CenterPage>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let mut q = db
                .prepare("SELECT spec FROM download_centers ORDER BY id")
                .map_err(storage)?;
            let mut rows = q.query([]).map_err(storage)?;
            let mut pages = Vec::new();
            while let Some(row) = rows.next().map_err(storage)? {
                let json: String = row.get(0).map_err(storage)?;
                pages.push(serde_json::from_str(&json).map_err(storage)?);
            }
            Ok(pages)
        })
    }
    fn center_save(&self, p: &CenterPage) -> Result<CenterPage> {
        self.write(|db| save(db, &self.actor, p))
    }
    fn internal_center(&self, id: &str) -> Result<CenterListing> {
        self.read(|db| {
            let json: String = db
                .query_row(
                    "SELECT spec FROM download_centers WHERE id=?1 AND visibility='internal'",
                    [id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::NotFound)?;
            listing(
                db,
                Some(&self.actor),
                serde_json::from_str(&json).map_err(storage)?,
            )
        })
    }
    fn public_center(&self, host: &str, mount: &str) -> Result<Option<CenterListing>> {
        self.read(|db|{
            let json:Option<String>=db.query_row(
                "SELECT spec FROM download_centers WHERE host=?1 AND mount=?2 AND visibility='public'",
                params![host,mount],|r|r.get(0)).optional().map_err(storage)?;
            json.map(|s|listing(db,None,serde_json::from_str(&s).map_err(storage)?)).transpose()
        })
    }
}
