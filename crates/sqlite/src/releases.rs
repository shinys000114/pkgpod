// SPDX-License-Identifier: AGPL-3.0-only
//! Temporary file links, immutable multi-repository bundles, and channel history.
use crate::{Database, Head, access, storage};
use pkgpod_model::{
    Actor, Bundle, BundleInput, Channel, Entry, Error, Pin, Promotion, Releases, Result, Share,
    ShareInput, valid_path, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn manager(db: &Connection, actor: &Actor, name: &str, issuing: bool) -> Result<(Head, String)> {
    let owner = access::unscoped(db, actor)?;
    let (head, rights) = Head::authorized(db, actor, name)?;
    if !rights.maintain || (issuing && rights.approval_required) {
        return Err(Error::Forbidden);
    }
    Ok((head, owner))
}

fn load_share(row: &Row<'_>) -> rusqlite::Result<Share> {
    Ok(Share {
        id: row.get(0)?,
        repo: row.get(1)?,
        version: row.get(2)?,
        file: Entry {
            path: row.get(3)?,
            sha256: row.get(4)?,
            size: row.get(5)?,
        },
        owner: row.get(6)?,
        expires_at: row.get(7)?,
    })
}

const SHARES: &str =
    "SELECT s.id,r.name,s.version,s.path,e.sha256,e.size,coalesce(s.owner,'dev'),s.expires_at
    FROM shares s JOIN entries e ON (e.repo,e.path,e.version)=(s.repo,s.path,s.entry_version)
    JOIN repositories r ON r.id=s.repo
    WHERE s.revoked_at IS NULL AND s.expires_at > unixepoch()";

impl Releases for Database {
    fn share(&self, repo: &str, input: &ShareInput, id: &str, digest: &str) -> Result<Share> {
        self.write(|db| {
            let (head, owner) = manager(db, &self.actor, repo, true)?;
            if !(60..=604800).contains(&input.ttl)
                || !valid_path(&input.path)
                || input.version == 0
                || !hex(id, 32)
                || !hex(digest, 64)
            {
                return Err(Error::Invalid("invalid share parameters".into()));
            }
            let version = head.resolve(db, Some(input.version))?;
            let entry_version: u64 = db
                .query_row(
                    "SELECT version FROM entries WHERE repo=?1 AND path=?2 AND version<=?3
                 AND (until IS NULL OR until>?3) AND sha256 IS NOT NULL",
                    params![head.id, input.path, version],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::NotFound)?;
            let inserted = db
                .execute(
                    "INSERT INTO shares(id,digest,repo,version,path,entry_version,owner,expires_at)
                 VALUES(?1,?2,?3,?4,?5,?6,nullif(?7,''),unixepoch()+?8) ON CONFLICT DO NOTHING",
                    params![
                        id,
                        digest,
                        head.id,
                        version,
                        input.path,
                        entry_version,
                        owner,
                        input.ttl
                    ],
                )
                .map_err(storage)?;
            if inserted == 0 {
                return Err(Error::Reused);
            }
            db.query_row(&format!("{SHARES} AND s.id=?1"), [id], load_share)
                .map_err(storage)
        })
    }

    fn shares(&self, repo: &str) -> Result<Vec<Share>> {
        self.read(|db| {
            let (head, _) = manager(db, &self.actor, repo, false)?;
            db.prepare_cached(&format!(
                "{SHARES} AND s.repo=?1 ORDER BY s.expires_at,s.id"
            ))
            .map_err(storage)?
            .query_map([head.id], load_share)
            .map_err(storage)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage)
        })
    }

    fn revoke_share(&self, repo: &str, id: &str) -> Result<()> {
        self.write(|db| {
            let (head, _) = manager(db, &self.actor, repo, false)?;
            let changed = db
                .execute(
                    "UPDATE shares SET revoked_at=unixepoch()
                 WHERE id=?1 AND repo=?2 AND revoked_at IS NULL",
                    params![id, head.id],
                )
                .map_err(storage)?;
            if changed == 0 {
                return Err(Error::NotFound);
            }
            Ok(())
        })
    }

    fn shared_file(&self, digest: &str) -> Result<Entry> {
        self.read(|db| {
            let (repo, owner, file): (i64, Option<String>, Entry) = db
                .query_row(
                    "SELECT s.repo,s.owner,e.path,e.sha256,e.size FROM shares s
                 JOIN entries e ON (e.repo,e.path,e.version)=(s.repo,s.path,s.entry_version)
                 WHERE s.digest=?1 AND s.revoked_at IS NULL AND s.expires_at>unixepoch()",
                    [digest],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            Entry {
                                path: r.get(2)?,
                                sha256: r.get(3)?,
                                size: r.get(4)?,
                            },
                        ))
                    },
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::NotFound)?;
            let rights = match owner {
                Some(name) => access::for_user(db, &name, repo)?,
                None if !access::initialized(db)? => {
                    access::effective(db, &Actor::Development, repo)?
                }
                None => return Err(Error::NotFound),
            };
            if !rights.maintain || rights.approval_required {
                return Err(Error::NotFound);
            }
            Ok(file)
        })
    }

    fn bundle(&self, name: &str) -> Result<Bundle> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            bundle(db, name)
        })
    }

    fn bundles(&self) -> Result<Vec<Bundle>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            load_bundles(db, None)
        })
    }

    fn freeze(&self, input: &BundleInput, digest: &str) -> Result<Bundle> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            if !valid_repo(&input.name) || !hex(digest, 64) || !(1..=32).contains(&input.pins.len())
            {
                return Err(Error::Invalid(
                    "invalid bundle name, digest or member count".into(),
                ));
            }
            let mut pins = input.pins.clone();
            pins.sort_by(|a, b| a.repo.cmp(&b.repo));
            if pins.windows(2).any(|pair| pair[0].repo == pair[1].repo)
                || pins.iter().any(|p| p.version == 0 || !valid_repo(&p.repo))
            {
                return Err(Error::Invalid(
                    "expected distinct repositories pinned to positive versions".into(),
                ));
            }
            let repos = check_pins(db, &self.actor, &pins)?;
            let author = access::identify(db, &self.actor)?;
            let inserted = db
                .execute(
                    "INSERT INTO bundles(name,digest,author,created_at)
                 VALUES (?1,?2,nullif(?3,''),unixepoch()) ON CONFLICT(name) DO NOTHING",
                    params![input.name, digest, author],
                )
                .map_err(storage)?;
            if inserted == 0 {
                let old = bundle(db, &input.name)?;
                if old.digest != digest || old.pins != pins {
                    return Err(Error::Reused);
                }
                return Ok(old);
            }
            let mut insert = db
                .prepare_cached("INSERT INTO bundle_pins(bundle,repo,version) VALUES (?1,?2,?3)")
                .map_err(storage)?;
            for (repo, pin) in repos.into_iter().zip(&pins) {
                insert
                    .execute(params![input.name, repo, pin.version])
                    .map_err(storage)?;
            }
            bundle(db, &input.name)
        })
    }

    fn channels(&self) -> Result<Vec<Channel>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            load_channels(db, None, None)
        })
    }

    fn channel(&self, name: &str, generation: Option<u64>) -> Result<Channel> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            channel(db, name, generation)
        })
    }

    fn promote(&self, name: &str, input: &Promotion) -> Result<Channel> {
        self.write(|db| promote(db, &self.actor, name, input))
    }
}

pub(super) fn check_pins(db: &Connection, actor: &Actor, pins: &[Pin]) -> Result<Vec<i64>> {
    pins.iter()
        .map(|pin| {
            let (head, rights) = Head::authorized(db, actor, &pin.repo)?;
            if rights.approval_required {
                return Err(Error::Forbidden);
            }
            head.resolve(db, Some(pin.version))?;
            Ok(head.id)
        })
        .collect()
}

pub(super) fn bundle(db: &Connection, name: &str) -> Result<Bundle> {
    load_bundles(db, Some(name))?.pop().ok_or(Error::NotFound)
}

pub(super) fn channel(db: &Connection, name: &str, generation: Option<u64>) -> Result<Channel> {
    if generation.is_some_and(|g| g == 0 || g > i64::MAX as u64) {
        return Err(Error::NotFound);
    }
    load_channels(db, Some(name), generation)?
        .pop()
        .ok_or(Error::NotFound)
}

fn load_bundle(row: &Row<'_>) -> rusqlite::Result<Bundle> {
    Ok(Bundle {
        name: row.get(0)?,
        digest: row.get(1)?,
        author: row.get(2)?,
        created_at: row.get(3)?,
        pins: Vec::new(),
    })
}

fn load_pin(row: &Row<'_>) -> rusqlite::Result<Pin> {
    Ok(Pin {
        repo: row.get(4)?,
        version: row.get(5)?,
    })
}

fn load_bundles(db: &Connection, name: Option<&str>) -> Result<Vec<Bundle>> {
    let selection = if name.is_some() {
        "WHERE b.name=?1"
    } else {
        ""
    };
    let mut stmt = db
        .prepare_cached(&format!(
            "SELECT b.name,b.digest,coalesce(b.author,'dev'),b.created_at,r.name,p.version
         FROM bundles b JOIN bundle_pins p ON b.name=p.bundle JOIN repositories r ON r.id=p.repo
         {selection} ORDER BY b.name,r.name"
        ))
        .map_err(storage)?;
    let mut rows = stmt
        .query(rusqlite::params_from_iter(name))
        .map_err(storage)?;
    let mut out = Vec::<Bundle>::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let name: String = row.get(0).map_err(storage)?;
        if out.last().is_none_or(|last| last.name != name) {
            out.push(load_bundle(row).map_err(storage)?);
        }
        out.last_mut()
            .expect("bundle exists")
            .pins
            .push(load_pin(row).map_err(storage)?);
    }
    Ok(out)
}

fn load_channels(
    db: &Connection,
    name: Option<&str>,
    generation: Option<u64>,
) -> Result<Vec<Channel>> {
    // A single lookup resolves one primary key. Listing channels folds the
    // history once, then joins only the latest generation to its bundle.
    let selection = if name.is_some() {
        "WHERE c.name=?1 AND c.generation=coalesce(?2,
            (SELECT max(generation) FROM channel_history WHERE name=?1))"
    } else {
        "JOIN (SELECT name,max(generation) AS generation FROM channel_history GROUP BY name) h
         ON h.name=c.name AND h.generation=c.generation"
    };
    let mut stmt = db
        .prepare_cached(&format!(
            "SELECT b.name,b.digest,coalesce(b.author,'dev'),b.created_at,r.name,p.version,
                c.name,c.generation,coalesce(c.author,'dev'),c.created_at
         FROM channel_history c JOIN bundles b ON b.name=c.bundle
         JOIN bundle_pins p ON b.name=p.bundle JOIN repositories r ON r.id=p.repo
         {selection} ORDER BY c.name,r.name"
        ))
        .map_err(storage)?;
    let mut rows = if let Some(name) = name {
        stmt.query(params![name, generation])
    } else {
        stmt.query([])
    }
    .map_err(storage)?;
    let mut out = Vec::<Channel>::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let channel: String = row.get(6).map_err(storage)?;
        if out.last().is_none_or(|last| last.name != channel) {
            out.push(Channel {
                name: channel,
                generation: row.get(7).map_err(storage)?,
                author: row.get(8).map_err(storage)?,
                created_at: row.get(9).map_err(storage)?,
                bundle: load_bundle(row).map_err(storage)?,
            });
        }
        out.last_mut()
            .expect("channel exists")
            .bundle
            .pins
            .push(load_pin(row).map_err(storage)?);
    }
    Ok(out)
}

pub(super) fn promote(
    db: &Connection,
    actor: &Actor,
    name: &str,
    input: &Promotion,
) -> Result<Channel> {
    access::require_admin(db, actor)?;
    if !valid_repo(name) || !valid_repo(&input.bundle) || input.base >= i64::MAX as u64 {
        return Err(Error::Invalid("invalid channel or bundle name".into()));
    }
    let current: u64 = db
        .query_row(
            "SELECT coalesce(max(generation),0) FROM channel_history WHERE name=?1",
            [name],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if input.base < current {
        let successor: u64 = db
            .query_row(
                "SELECT min(generation) FROM channel_history WHERE name=?1 AND generation>?2
             AND (?2=0 OR EXISTS(SELECT 1 FROM channel_history WHERE name=?1 AND generation=?2))",
                params![name, input.base],
                |r| r.get::<_, Option<u64>>(0),
            )
            .map_err(storage)?
            .ok_or(Error::Conflict(current))?;
        let original = channel(db, name, Some(successor))?;
        if original.bundle.name == input.bundle {
            return Ok(original);
        }
    }
    if input.base != current {
        return Err(Error::Conflict(current));
    }
    let release = bundle(db, &input.bundle)?;
    check_pins(db, actor, &release.pins)?;
    crate::gates::require(db, name, &release)?;
    let author = access::identify(db, actor)?;
    let through:u64=db.query_row("SELECT max(?1,coalesce((SELECT through FROM issuance_limits WHERE kind='channel' AND name=?2),0))",
        params![current,name],|r|r.get(0)).map_err(storage)?;
    db.execute(
        "INSERT INTO channel_history(name,generation,bundle,author,created_at)
                 VALUES (?1,?2,?3,nullif(?4,''),unixepoch())",
        params![name, through + 1, input.bundle, author],
    )
    .map_err(storage)?;
    channel(db, name, Some(through + 1))
}
