// SPDX-License-Identifier: AGPL-3.0-only
//! Capture a separately retained, backup-bound issuance and delivery ledger.
//! Only the private restore stage can consume it. No remote work is performed.
use super::{
    Checked, DB, Manifest, SCHEMA, catalog, check, new_destination, regular, sync_dir, write,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const MAX_BYTES: u64 = 64 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    kind: String,
    name: String,
    backup: u64,
    issued: u64,
    next: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct External {
    id: String,
    backup: Option<String>,
    observed: Option<String>,
    review: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    format: u32,
    catalog: String,
    captured_at: i64,
    limits: Vec<Limit>,
    external: Vec<External>,
    pending_sync_max: u64,
    access_changed: bool,
    blocked: Vec<String>,
}

fn digest(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// Historical schemas may omit subsystems present in newer catalogs.
fn has_table(db: &Connection, name: &str) -> Checked<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )?)
}

fn states(db: &Connection, schema: &str) -> Checked<BTreeMap<String, String>> {
    let mut sql=format!("SELECT 'delivery/'||delivery_id,
             CASE WHEN delivered_at IS NOT NULL THEN 'delivered'
               WHEN next_attempt IS NULL THEN 'stopped' ELSE 'unconfirmed' END
        FROM {schema}.webhook_deliveries
        UNION ALL SELECT 'sync/'||id,state FROM {schema}.sync_jobs
        UNION ALL SELECT 'operation/'||id,CASE WHEN receipt IS NULL THEN 'unknown' ELSE 'completed' END
        FROM {schema}.operation_plans
        UNION ALL SELECT 'schedule/'||r.name,'scheduled' FROM {schema}.sources s JOIN {schema}.repositories r ON r.id=s.repo WHERE s.interval>0
        UNION ALL SELECT 'expiry/'||id,'scheduled' FROM {schema}.expiry WHERE hold=''
        UNION ALL SELECT 'alert/'||id,'enabled' FROM {schema}.alert_rules WHERE active
        UNION ALL SELECT 'rollback/'||p.plan_id,'pending' FROM {schema}.rollback_plans p
          WHERE NOT EXISTS(SELECT 1 FROM {schema}.jobs j WHERE j.repo=p.repo AND j.request_id=p.request_id)");
    for (table, projection) in [
        (
            "service_accounts",
            "'service/'||name, CASE WHEN enabled THEN 'enabled' ELSE 'disabled' END",
        ),
        ("download_centers", "'download_center/'||id,visibility"),
        (
            "file_requests",
            "'file_request/'||id,CASE WHEN closed_at IS NULL THEN 'open' ELSE 'closed' END",
        ),
        ("submissions", "'submission/'||id,state"),
    ] {
        if has_table(db, table)? {
            sql.push_str(&format!(
                " UNION ALL SELECT {projection} FROM {schema}.{table}"
            ));
        }
    }
    Ok(db
        .prepare(&sql)?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn compare(db: &Connection, manifest: &Manifest) -> Checked<Evidence> {
    // Both catalogs are private, schema-normalized snapshots. Compare immutable
    // job fingerprints and named releases, never login material or payloads.
    let divergent:bool=db.query_row(
       "SELECT EXISTS(SELECT repo,version,request_id,fingerprint FROM old.versions JOIN old.jobs USING(repo,request_id,version)
         EXCEPT SELECT repo,version,request_id,fingerprint FROM main.versions JOIN main.jobs USING(repo,request_id,version))
         OR EXISTS(SELECT c.name,c.generation,c.bundle,b.digest FROM old.channel_history c JOIN old.bundles b ON b.name=c.bundle
         EXCEPT SELECT c.name,c.generation,c.bundle,b.digest FROM main.channel_history c JOIN main.bundles b ON b.name=c.bundle)
         OR EXISTS(SELECT id,name FROM old.repositories EXCEPT SELECT id,name FROM main.repositories)",[],|r|r.get(0))?;
    if divergent {
        return Err("the source does not contain the immutable history of this backup".into());
    }
    let mut blocked = Vec::new();
    let mut limits = Vec::new();
    let mut stmt=db.prepare(
        "WITH names(kind,name) AS (
          SELECT 'repository',name FROM main.repositories
          UNION SELECT 'channel',name FROM main.channel_history
          UNION SELECT kind,name FROM main.issuance_limits
          UNION SELECT kind,name FROM old.issuance_limits
        ), old_numbers(kind,name,n) AS (
          SELECT 'repository',r.name,v.version FROM old.versions v JOIN old.repositories r ON r.id=v.repo
          UNION ALL SELECT 'channel',name,generation FROM old.channel_history
          UNION ALL SELECT kind,name,through FROM old.issuance_limits
        ), new_numbers(kind,name,n) AS (
          SELECT 'repository',r.name,v.version FROM main.versions v JOIN main.repositories r ON r.id=v.repo
          UNION ALL SELECT 'channel',name,generation FROM main.channel_history
          UNION ALL SELECT kind,name,through FROM main.issuance_limits
        )
        SELECT a.kind,a.name,coalesce(o.n,0),coalesce(b.n,0),
               r.id IS NULL,coalesce(r.is_group,0) OR s.repo IS NOT NULL
        FROM names a
        LEFT JOIN (SELECT kind,name,max(n) n FROM old_numbers GROUP BY kind,name) o USING(kind,name)
        LEFT JOIN (SELECT kind,name,max(n) n FROM new_numbers GROUP BY kind,name) b USING(kind,name)
        LEFT JOIN old.repositories r ON r.name=a.name AND a.kind='repository'
        LEFT JOIN old.sources s ON s.repo=r.id ORDER BY a.kind,a.name")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let kind: String = r.get(0)?;
        let name: String = r.get(1)?;
        let backup: u64 = r.get(2)?;
        let issued: u64 = r.get(3)?;
        if issued < backup || issued >= i64::MAX as u64 {
            return Err(format!("invalid issuance bound for {name}").into());
        }
        if kind == "repository" {
            if r.get::<_, bool>(4)? {
                blocked.push(format!("repository {name} was created after the backup"));
            } else if issued > backup && r.get::<_, bool>(5)? {
                blocked.push(format!(
                    "group or source {name} needs a newer recovery point"
                ));
            }
        }
        limits.push(Limit {
            kind,
            name,
            backup,
            issued,
            next: issued + 1,
        });
    }
    let old = states(db, "old")?;
    let live = states(db, "main")?;
    let ids: BTreeSet<_> = old.keys().chain(live.keys()).collect();
    let mut external = Vec::new();
    for id in ids {
        let backup = old.get(id).cloned();
        let observed = live.get(id).cloned();
        let review = backup != observed
            || !matches!(
                observed.as_deref(),
                Some(
                    "delivered"
                        | "completed"
                        | "succeeded"
                        | "cancelled"
                        | "skipped"
                        | "rejected"
                        | "closed"
                        | "disabled"
                        | "approved"
                        | "expired"
                )
            );
        if review {
            external.push(External {
                id: id.clone(),
                backup,
                observed,
                review,
            });
        }
    }
    let pending_sync_max =
        db.query_row("SELECT coalesce(max(id),0) FROM main.sync_jobs", [], |r| {
            r.get(0)
        })?;
    let mut access_changed = false;
    for (table, columns) in [
        ("users", "name,admin,enabled"),
        ("team_members", "team,member"),
        ("repo_grants", "repo,user_name,team_name,role"),
        ("repositories", "id,approval_required,policy_revision"),
        (
            "service_accounts",
            "name,kind,admin_owner,team_owner,repo,role,enabled,expires_at,revision",
        ),
    ] {
        if !has_table(db, table)? {
            continue;
        }
        let sql = format!(
            "SELECT EXISTS(SELECT {columns} FROM old.{table} EXCEPT SELECT {columns} FROM main.{table})
                OR EXISTS(SELECT {columns} FROM main.{table} EXCEPT SELECT {columns} FROM old.{table})"
        );
        access_changed |= db.query_row(&sql, [], |r| r.get::<_, bool>(0))?;
    }
    Ok(Evidence {
        format: 1,
        catalog: manifest.catalog_sha256.clone(),
        captured_at: db.query_row("SELECT unixepoch()", [], |r| r.get(0))?,
        limits,
        external,
        pending_sync_max,
        access_changed,
        blocked,
    })
}

fn capture(input: &Path, data: &Path, output: &Path) -> Checked<Value> {
    let out = new_destination(output)?;
    if out.starts_with(input.canonicalize()?) || out.starts_with(data.canonicalize()?) {
        return Err("store recovery evidence independently of the catalog and backup".into());
    }
    let manifest = check(input)?;
    let scratch = tempfile::Builder::new()
        .prefix("pkgpod-reconcile-")
        .tempdir()?;
    let old = scratch.path().join("old.sqlite");
    let live = scratch.path().join("observed.sqlite");
    catalog::snapshot(&input.join(DB), &old)?;
    catalog::snapshot(&data.join(DB), &live)?;
    let _verified = catalog::inspect(&old, SCHEMA)?;
    let db = catalog::inspect(&live, SCHEMA)?;
    db.execute(
        "ATTACH DATABASE ?1 AS old",
        [old.to_str().ok_or("expected a UTF-8 temporary path")?],
    )?;
    let evidence = compare(&db, &manifest)?;
    let bytes = serde_json::to_vec(&evidence)?;
    let envelope =
        serde_json::to_vec_pretty(&json!({"sha256":digest(&bytes),"evidence":evidence}))?;
    if envelope.len() as u64 > MAX_BYTES {
        return Err("issuance evidence exceeds 64 MiB".into());
    }
    write(&out, &envelope)?;
    sync_dir(out.parent().ok_or("missing parent")?)?;
    Ok(
        json!({"output":out,"catalog":manifest.catalog_sha256,"captured_at":evidence.captured_at,"blocked":evidence.blocked,"evidence_sha256":digest(&bytes)}),
    )
}

pub fn evidence(input: &Path, data: &Path, output: &Path) -> Result<Value, String> {
    capture(input, data, output).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    sha256: String,
    evidence: Evidence,
}

fn read(manifest: &Manifest, path: &Path) -> Checked<Envelope> {
    if regular(path)? > MAX_BYTES {
        return Err("issuance evidence exceeds 64 MiB".into());
    }
    let proof: Envelope = serde_json::from_slice(&fs::read(path)?)?;
    if proof.evidence.format != 1
        || proof.evidence.catalog != manifest.catalog_sha256
        || proof.sha256 != digest(&serde_json::to_vec(&proof.evidence)?)
    {
        return Err("evidence checksum or backup identity does not match".into());
    }
    Ok(proof)
}

pub fn preview(input: &Path, path: &Path) -> Result<Value, String> {
    let manifest = check(input).map_err(|e| e.to_string())?;
    let proof = read(&manifest, path).map_err(|e| e.to_string())?;
    Ok(
        json!({"digest":proof.sha256,"can_restore":proof.evidence.blocked.is_empty(),"review":proof.evidence,
        "actions":["reserve_numbers","end_sessions","revoke_shares","stop_open_plans","pause_webhooks",
        "stop_sync_jobs","pause_source_schedules","pause_alerts","pause_expiry","review_access",
        "suspend_service_accounts_if_present","close_download_centers_if_present","close_file_requests_if_present"]}),
    )
}

pub(super) fn prepare(manifest: &Manifest, path: &Path, apply: &str) -> Checked<Evidence> {
    let proof = read(manifest, path)?;
    if proof.sha256 != apply {
        return Err("evidence changed since review".into());
    }
    if !proof.evidence.blocked.is_empty() {
        return Err("restore blocked, review the reconciliation report".into());
    }
    Ok(proof.evidence)
}

pub(super) fn apply(stage: &Path, proof: &Evidence) -> Checked<()> {
    let path = stage.join(DB);
    let mut db = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    crate::configure(&db)?;
    crate::migrate(&mut db)?;
    let tx = db.transaction()?;
    let hash = digest(&serde_json::to_vec(proof)?);
    for bound in &proof.limits {
        tx.execute("INSERT INTO issuance_limits(kind,name,through,evidence) VALUES(?1,?2,?3,?4)
            ON CONFLICT(kind,name) DO UPDATE SET through=max(through,excluded.through),evidence=excluded.evidence",
            params![bound.kind,bound.name,bound.issued,hash])?;
    }
    // Preserve attempts and receipts. Do not infer delivery success from a
    // job completing locally, or replay an interrupted request on startup.
    tx.execute_batch("DELETE FROM sessions;
        UPDATE webhook_deliveries SET next_attempt=NULL WHERE delivered_at IS NULL;
        UPDATE sync_attempts SET state='interrupted',ended_at=unixepoch() WHERE ended_at IS NULL;
        UPDATE sync_jobs SET state='cancelled',ended_at=unixepoch(),reason='Review after restore' WHERE ended_at IS NULL;
        UPDATE sources SET interval=0,declaration=json_set(declaration,'$.interval',0) WHERE interval>0;
        UPDATE expiry SET hold='Review after restore' WHERE hold='';
        UPDATE alert_rules SET active=0 WHERE active;
        UPDATE operation_plans SET expires_at=0 WHERE receipt IS NULL;
        UPDATE rollback_plans SET expires_at=0 WHERE NOT EXISTS(
          SELECT 1 FROM jobs WHERE jobs.repo=rollback_plans.repo AND jobs.request_id=rollback_plans.request_id);
        UPDATE shares SET revoked_at=unixepoch() WHERE revoked_at IS NULL;")?;
    if has_table(&tx, "service_accounts")? {
        tx.execute(
            "UPDATE service_accounts SET enabled=0,revision=revision+1 WHERE enabled",
            [],
        )?;
    }
    if has_table(&tx, "download_centers")? {
        tx.execute("UPDATE download_centers SET visibility='closed',
            spec=json_set(spec,'$.visibility','closed','$.revision',json_extract(spec,'$.revision')+1)
            WHERE visibility<>'closed'",[])?;
    }
    if has_table(&tx, "file_requests")? {
        tx.execute(
            "UPDATE file_requests SET closed_at=unixepoch() WHERE closed_at IS NULL",
            [],
        )?;
    }
    if proof.pending_sync_max > 0
        && tx.execute(
            "UPDATE sqlite_sequence SET seq=max(seq,?1) WHERE name='sync_jobs'",
            [proof.pending_sync_max],
        )? == 0
    {
        tx.execute(
            "INSERT INTO sqlite_sequence(name,seq) VALUES('sync_jobs',?1)",
            [proof.pending_sync_max],
        )?;
    }
    tx.commit()?;
    drop(db);
    catalog::inspect(&path, SCHEMA)?;
    fs::File::open(path)?.sync_all()?;
    write(
        &stage.join("reconciliation.json"),
        &serde_json::to_vec_pretty(&json!({"digest":hash,"review":proof}))?,
    )?;
    Ok(())
}
