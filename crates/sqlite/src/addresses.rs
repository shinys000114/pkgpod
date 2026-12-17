// SPDX-License-Identifier: AGPL-3.0-only
//! A move reserves disjoint namespaces. Aliases follow the active generation
//! by repository ID, never by chasing a sequence of address redirects.
use crate::{Database, Head, access, distribution, storage};
use pkgpod_model::{
    Address, AddressChange, AddressInput, AddressPlan, Addresses, Distribution, DistributionInput,
    Error, Result,
};
use rusqlite::{Connection, OptionalExtension, params};

fn invalid(s: &str) -> Error {
    Error::Invalid(s.into())
}

fn occupied(db: &Connection, t: &AddressInput, skip: i64) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM (
        SELECT prefix FROM distribution_addresses WHERE host=?1
        UNION ALL SELECT prefix FROM releases WHERE active AND host=?1 AND repo<>?3
        UNION ALL SELECT f.path FROM releases d JOIN release_files f ON f.release=d.id
            WHERE d.active AND coalesce(f.key_host,d.host)=?1 AND f.shared_key AND d.repo<>?3
        ) WHERE prefix='' OR ?2='' OR prefix=?2 OR instr(prefix,?2||'/')=1 OR instr(?2,prefix||'/')=1)",
        params![t.host, t.prefix, skip],
        |r| r.get(0),
    )
    .map_err(storage)
}

// Do not let an unrelated release, a shared key or a later publication
// reclaim any part of a reserved namespace, even after retirement.
pub(super) fn check_publish(
    db: &Connection,
    repo: i64,
    id: i64,
    c: &DistributionInput,
) -> Result<()> {
    let blocked: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM distribution_addresses a
        WHERE (a.repo<>?1 AND (
           (a.host=?2 AND (a.prefix='' OR ?3='' OR a.prefix=?3 OR instr(a.prefix,?3||'/')=1 OR instr(?3,a.prefix||'/')=1))
           OR EXISTS(SELECT 1 FROM release_files f WHERE f.release=?4 AND f.path<>'' AND coalesce(f.key_host,?2)=a.host
              AND (a.prefix='' OR f.path=a.prefix OR instr(f.path,a.prefix||'/')=1))))
         OR (a.repo=?1 AND NOT EXISTS(SELECT 1 FROM releases d WHERE d.repo=?1 AND active AND host=?2
              AND prefix=?3 AND json_extract(config,'$.format')=?5)))",
            params![repo, c.host, c.prefix, id, c.format],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if blocked {
        return Err(invalid(
            "Reserved distribution address. Keep publishing to the origin with its original format",
        ));
    }
    let moved: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM distribution_addresses WHERE repo=?1 AND host<>?2)",
            params![repo, c.host],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if moved && c.host_key {
        return Err(invalid("Use a repository or central key across host names"));
    }
    Ok(())
}

fn plan(db: &Connection, t: &AddressInput) -> Result<AddressPlan> {
    let id = Head::lookup(db, &t.repo)?.id;
    let d = distribution::current(db, id)?.ok_or(Error::NotFound)?;
    let c = d.config;
    let origin = AddressInput {
        repo: t.repo.clone(),
        host: c.host.clone(),
        prefix: c.prefix.clone(),
    };
    let origin_required = absolute(&c.format)
        || c.key_paths().iter().any(|(path, shared)| {
            *shared
                && c.key_host(path, *shared) == c.host
                && (c.prefix.is_empty() || path.starts_with(&format!("{}/", c.prefix)))
        });
    let mut revision = 0;
    let mut addresses = Vec::new();
    let mut q = db
        .prepare(
            "WITH routes AS (
       SELECT host,prefix,state,since,revision FROM distribution_addresses WHERE repo=?1
       UNION ALL SELECT ?2,?3,'primary',?4,0 WHERE NOT EXISTS(SELECT 1 FROM distribution_addresses WHERE repo=?1))
       SELECT a.host,a.prefix,a.state,a.since,a.revision,u.last_used,coalesce(u.generation=?5,0)
       FROM routes a LEFT JOIN address_usage u ON u.repo=?1 AND u.host=a.host AND u.prefix=a.prefix
       ORDER BY a.state='primary' DESC,a.revision,a.host,a.prefix",
        )
        .map_err(storage)?;
    let mut rows = q
        .query(params![id, c.host, c.prefix, d.created_at, d.generation])
        .map_err(storage)?;
    while let Some(r) = rows.next().map_err(storage)? {
        revision = revision.max(r.get::<_, u64>(4).map_err(storage)?);
        addresses.push(Address {
            host: r.get(0).map_err(storage)?,
            prefix: r.get(1).map_err(storage)?,
            state: r.get(2).map_err(storage)?,
            since: r.get(3).map_err(storage)?,
            last_used: r.get(5).map_err(storage)?,
            verified: r.get(6).map_err(storage)?,
        });
    }
    let existing = addresses
        .iter()
        .find(|a| a.host == t.host && a.prefix == t.prefix);
    let blocked = if crate::sources::is_source(db, id)? || crate::groups::is_group(db, id)? {
        "Move a hosted publication or a fork. Sources and groups have separate routing."
    } else if matches!(c.format.as_str(), "terraform" | "oci") {
        "This protocol requires its own host discovery or registry namespace."
    } else if existing.is_some_and(|a| a.state == "retired") {
        "Retired paths are permanently reserved."
    } else if existing.is_some() {
        ""
    } else if matches!(t.prefix.as_str(), "api" | "s" | "r") || t.prefix.starts_with("r/") {
        "This path is reserved for another protocol."
    } else if !c.prefix.is_empty() && t.prefix.is_empty() {
        "Keep a prefix when moving a prefixed distribution."
    } else if t.host != c.host && c.host_key {
        "Use a repository or central key before moving between hosts."
    } else if occupied(db, t, -1)?
        || (revision == 0 && occupied(db, &origin, id)?)
        || crate::centers::check_mount(db, &t.host, &t.prefix).is_err()
    {
        "The old and new paths must be disjoint from other distributions, reserved addresses and download pages."
    } else {
        ""
    };
    let mut checks = vec![
        "DNS, TLS certificates and duration of old host service".into(),
        "Client setup, absolute package URLs, lockfiles, CI, shares, pinned Bundles and key URLs".into(),
        "Compare reads, a new publication, pinned versions and resumable downloads before promotion".into(),
        "If the console moves, review RP ID, login callbacks, CLI contexts and CI endpoints separately".into(),
        "Only the latest successful lookup is retained per address since tracking began. Check external logs before retirement".into(),
    ];
    if absolute(&c.format) {
        checks.push("Metadata embeds the origin. Keep it available or build a separate derived publication.".into());
    }
    Ok(AddressPlan {
        target: t.clone(),
        repo_id: id as u64,
        format: c.format,
        version: c.version,
        generation: d.generation,
        revision,
        origin,
        addresses,
        checks,
        origin_required,
        blocked: blocked.into(),
    })
}

fn absolute(format: &str) -> bool {
    !matches!(
        format,
        "files"
            | "rpm"
            | "deb"
            | "apk"
            | "arch"
            | "ipk"
            | "maven"
            | "go"
            | "gems"
            | "helm"
            | "cran"
            | "conda"
            | "conan"
    )
}

impl Addresses for Database {
    fn preview_address(&self, t: &AddressInput) -> Result<AddressPlan> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            plan(db, t)
        })
    }

    fn change_address(&self, c: &AddressChange) -> Result<AddressPlan> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let t = &c.target;
            let p = plan(db, t)?;
            if p.generation != c.generation || p.revision != c.revision {
                return Err(Error::Conflict(p.revision));
            }
            crate::standards::require_active(db, p.repo_id as i64)?;
            if !p.blocked.is_empty() {
                return Err(invalid(&p.blocked));
            }
            let a = p.addresses.iter().find(|a| a.host == t.host && a.prefix == t.prefix);
            let next = p.revision + 1;
            match (c.action.as_str(), a) {
                ("stage", None) => {
                    if p.revision == 0 {
                        db.execute(
                            "INSERT INTO distribution_addresses(repo,host,prefix,state,revision)
                             VALUES(?1,?2,?3,'primary',?4)",
                            params![p.repo_id, p.origin.host, p.origin.prefix, next],
                        )
                        .map_err(storage)?;
                    }
                    db.execute("DELETE FROM address_usage WHERE repo=?1 AND host=?2 AND prefix=?3", params![p.repo_id, t.host, t.prefix])
                        .map_err(storage)?;
                    db.execute(
                        "INSERT INTO distribution_addresses(repo,host,prefix,state,revision)
                         VALUES(?1,?2,?3,'candidate',?4)",
                        params![p.repo_id, t.host, t.prefix, next],
                    )
                    .map_err(storage)?;
                }
                ("promote", Some(a)) if a.state != "primary" && a.verified => {
                    db.execute(
                        "UPDATE distribution_addresses SET state='compatible',revision=?2,
                         since=unixepoch() WHERE repo=?1 AND state='primary'",
                        params![p.repo_id, next],
                    )
                    .map_err(storage)?;
                    db.execute(
                        "UPDATE distribution_addresses SET state='primary',revision=?3,
                         since=unixepoch() WHERE host=?1 AND prefix=?2",
                        params![t.host, t.prefix, next],
                    )
                    .map_err(storage)?;
                }
                ("retire", Some(a)) if a.state != "primary" => {
                    if *t == p.origin && p.origin_required {
                        return Err(invalid("Absolute URLs or shared keys require the original address"));
                    }
                    db.execute(
                        "UPDATE distribution_addresses SET state='retired',revision=?3,
                         since=unixepoch() WHERE host=?1 AND prefix=?2",
                        params![t.host, t.prefix, next],
                    )
                    .map_err(storage)?;
                }
                _ => return Err(invalid("Stage a new address, read the current generation before promoting, or retire a non-primary address")),
            }
            plan(db, t)
        })
    }

    fn recommended(&self, repo: &str) -> Result<Distribution> {
        self.read(|db| {
            // Installation guidance only. Administration, proofs and address
            // management continue to require a server administrator.
            let id = Head::authorized(db, &self.actor, repo)?.0.id;
            let mut d = distribution::current(db, id)?.ok_or(Error::NotFound)?;
            prefer(db, id, &mut d)?;
            Ok(d)
        })
    }
}

pub(super) fn prefer(db: &Connection, id: i64, d: &mut Distribution) -> Result<()> {
    let c = &mut d.config;
    if let Some((host, prefix)) = db
        .query_row(
            "SELECT host,prefix FROM distribution_addresses WHERE repo=?1 AND state='primary'",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(storage)?
    {
        if host != c.host && c.central_key && c.central_host() == c.host {
            c.key_routes
                .get_or_insert_with(Default::default)
                .central_host
                .clone_from(&c.host);
        }
        c.host = host;
        c.prefix = prefix;
    }
    Ok(())
}

pub(super) fn remap(path: &str, from: &str, to: &str) -> Result<String> {
    let relative = if from.is_empty() {
        path
    } else {
        path.strip_prefix(from)
            .and_then(|p| p.strip_prefix('/'))
            .ok_or(Error::NotFound)?
    };
    Ok(if to.is_empty() {
        relative.to_owned()
    } else {
        format!("{to}/{relative}")
    })
}

pub(super) fn resolve(
    db: &Connection,
    host: &str,
    path: &str,
) -> Result<(String, String, Option<String>)> {
    let row = db
        .query_row(
            "SELECT d.host,d.prefix,a.prefix,a.state FROM distribution_addresses a
       JOIN releases d ON d.repo=a.repo AND d.active WHERE a.host=?1 AND (a.prefix='' OR instr(?2,a.prefix||'/')=1)",
            params![host, path],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((name, prefix, address, state)) = row else {
        return Ok((host.into(), path.into(), None));
    };
    if state == "retired" {
        return Err(Error::NotFound);
    }
    Ok((name, remap(path, &address, &prefix)?, Some(address)))
}
