// SPDX-License-Identifier: AGPL-3.0-only
//! A single explicit destination and one local timer tick per invocation.
//! A point has an immutable numeric name. The sidecar is written atomically
//! before work starts and before a verified directory becomes visible.
use super::{
    Checked, Coverage, DB, Scope, catalog, check, create_point, directory, init_directory,
    new_destination, publish, regular, restore_with, sync_dir, write,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::BTreeSet,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const STATE: &str = "recovery.json";
const LOCK: &str = "recovery.lock";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, skip_serializing_if = "Scope::full")]
    pub scope: Scope,
    pub data_dir: PathBuf,
    pub volumes: Vec<PathBuf>,
    pub interval_seconds: u64,
    pub rpo_seconds: u64,
    pub rto_seconds: u64,
    pub start_at: u64,
    #[serde(default)]
    pub utc_offset_minutes: i16,
    pub daily: usize,
    pub weekly: usize,
    pub monthly: usize,
    pub budget_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct State {
    format: u32,
    policy: Policy,
    points: Vec<Point>,
}

#[derive(Serialize, Deserialize)]
struct Point {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    coverage: Option<Coverage>,
    id: usize,
    started_at: u64,
    snapshot_at: Option<u64>,
    finished_at: Option<u64>,
    manifest_sha256: Option<String>,
    protected: bool,
    error: Option<String>,
    drill: Option<Drill>,
}

#[derive(Serialize, Deserialize)]
struct Drill {
    finished_at: u64,
    restore_ms: u64,
    repositories: u64,
}

pub enum Task {
    Configure(Policy),
    Run {
        force: bool,
    },
    Status,
    Protect {
        point: usize,
        protected: bool,
    },
    Retention {
        apply: Option<String>,
    },
    Drill {
        point: usize,
        output: PathBuf,
        object_roots: Vec<PathBuf>,
        allow_proxy_refetch: bool,
    },
}

fn now() -> Checked<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn name(id: usize) -> String {
    format!("point-{id:08}")
}
fn save(dir: &Path, state: &State) -> Checked<()> {
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&serde_json::to_vec_pretty(state)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(STATE))?;
    sync_dir(dir)?;
    Ok(())
}

fn configure(out: &Path, mut policy: Policy) -> Checked<Value> {
    let out = new_destination(out)?;
    if policy.interval_seconds == 0 || policy.rpo_seconds == 0 || policy.rto_seconds == 0 {
        return Err("interval, RPO and RTO must be positive".into());
    }
    if !(-840..=840).contains(&policy.utc_offset_minutes) {
        return Err("UTC offset must be between -840 and +840 minutes".into());
    }
    if policy.start_at == 0 {
        policy.start_at = now()?
    }
    policy.data_dir = policy.data_dir.canonicalize()?;
    regular(&policy.data_dir.join(DB))?;
    if !policy.scope.full() {
        let db = rusqlite::Connection::open_with_flags(
            policy.data_dir.join(DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        policy.scope.validate(&db)?;
    }
    if out.starts_with(&policy.data_dir) {
        return Err("destination must be outside the data directory".into());
    }
    for volume in &mut policy.volumes {
        directory(volume)?;
        *volume = volume.canonicalize()?;
        if out.starts_with(&volume) {
            return Err("destination must be outside object volumes".into());
        }
    }
    let state = State {
        format: 1,
        policy,
        points: vec![],
    };
    publish(&out, |stage| {
        write(&stage.join(LOCK), b"")?;
        write(&stage.join(STATE), &serde_json::to_vec_pretty(&state)?)?;
        init_directory(&stage.join("retired"))?;
        sync_dir(&stage.join("retired"))?;
        Ok(json!({"destination":out,"policy":state.policy}))
    })
}

// Only count regular files under this explicitly configured schedule.
// Independent full backups have no managed cross-point object references.
fn size(dir: &Path) -> Checked<u64> {
    directory(dir)?;
    let mut bytes = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let n = if entry.file_type()?.is_dir() {
            size(&path)?
        } else {
            regular(&path)?
        };
        bytes = bytes.checked_add(n).ok_or("archive size overflow")?;
    }
    Ok(bytes)
}

fn manifest(dir: &Path) -> Checked<String> {
    let path = dir.join(super::COMPLETE);
    if regular(&path)? != 65 {
        return Err("incomplete backup".into());
    }
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

fn valid(dir: &Path, p: &Point) -> Checked<()> {
    if p.manifest_sha256.as_deref() != Some(&manifest(dir)?) {
        return Err("backup identity changed".into());
    }
    check(dir)?;
    Ok(())
}

fn capture(dir: &Path, state: &mut State) -> Checked<()> {
    let id = state.points.len() + 1;
    let path = dir.join(name(id));
    let start = now()?;
    state.points.push(Point {
        coverage: None,
        id,
        started_at: start,
        snapshot_at: None,
        finished_at: None,
        manifest_sha256: None,
        protected: false,
        error: None,
        drill: None,
    });
    save(dir, state)?;
    let pinned = Cell::new(None);
    let result = (|| -> Checked<()> {
        let root = state.policy.data_dir.clone();
        let volumes = state.policy.volumes.clone();
        let _guard = File::open(root.join("catalog.lock"))?;
        _guard.try_lock_shared()?;
        let used = if state.policy.budget_bytes.is_some() {
            size(dir)?
        } else {
            0
        };
        if state.policy.budget_bytes.is_some_and(|limit| used >= limit) {
            return Err("backup budget exceeded".into());
        }
        #[cfg(unix)]
        {
            let space = rustix::fs::statvfs(dir)?;
            if space.f_bavail == 0 {
                return Err("no free space on the destination".into());
            }
        }
        let scope = state.policy.scope.clone();
        create_point(
            &root,
            &path,
            &volumes,
            &scope,
            || {
                pinned.set(Some(now()?));
                Ok(())
            },
            |stage| {
                if let Some(limit) = state.policy.budget_bytes
                    && used.checked_add(size(stage)?).is_none_or(|n| n > limit)
                {
                    return Err("backup budget exceeded".into());
                }
                let verified = check(stage)?;
                let p = &mut state.points[id - 1];
                p.coverage = verified.report.coverage;
                p.snapshot_at = pinned.get();
                p.manifest_sha256 = Some(manifest(stage)?);
                save(dir, state)
            },
        )?;
        Ok(())
    })();
    let p = &mut state.points[id - 1];
    p.snapshot_at = pinned.get();
    p.finished_at = Some(now()?);
    p.error = result.as_ref().err().map(|e| e.to_string());
    save(dir, state)?;
    result
}

fn next_slot(policy: &Policy, latest: Option<u64>) -> u64 {
    let start = policy.start_at;
    let every = policy.interval_seconds;
    match latest {
        Some(t) if t >= start => t.saturating_add(every - (t - start) % every),
        _ => start,
    }
}

fn retained(policy: &Policy, points: &[(usize, u64, bool)]) -> Checked<BTreeSet<usize>> {
    let dates = rusqlite::Connection::open_in_memory()?;
    let mut keep = BTreeSet::new();
    let mut days = BTreeSet::new();
    let mut weeks = BTreeSet::new();
    let mut months = BTreeSet::new();
    for &(id, t, protected) in points.iter().rev() {
        let t = t.saturating_add_signed(i64::from(policy.utc_offset_minutes) * 60);
        let month: String =
            dates.query_row("SELECT strftime('%Y-%m',?1,'unixepoch')", [t], |r| r.get(0))?;
        let day = t / 86400;
        let daily = days.len() < policy.daily && days.insert(day);
        let weekly = weeks.len() < policy.weekly && weeks.insert((day + 3) / 7);
        let monthly = months.len() < policy.monthly && months.insert(month);
        if keep.is_empty() || protected || daily || weekly || monthly {
            keep.insert(id);
        }
    }
    Ok(keep)
}

fn retire(dir: &Path, id: usize) -> Checked<()> {
    let target = dir.join("retired");
    directory(&target)?;
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(
            CWD,
            dir.join(name(id)),
            CWD,
            target.join(name(id)),
            RenameFlags::NOREPLACE,
        )?;
        sync_dir(&target)?;
        sync_dir(dir)?;
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    Err("atomic retirement unavailable".into())
}

fn execute(dir: &Path, task: Task) -> Checked<Value> {
    if let Task::Configure(policy) = task {
        return configure(dir, policy);
    }
    directory(dir)?;
    let dir = &dir.canonicalize()?;
    let lock = File::options()
        .read(true)
        .write(true)
        .open(dir.join(LOCK))?;
    lock.try_lock()?;
    let mut state: State = serde_json::from_reader(File::open(dir.join(STATE))?)?;
    if state.format != 1 || state.policy.interval_seconds == 0 {
        return Err("invalid recovery policy".into());
    }
    let mut healthy = vec![];
    let mut states = vec![];
    for (i, point) in state.points.iter().enumerate() {
        if point.id != i + 1 {
            return Err("invalid recovery history".into());
        }
        let path = dir.join(name(point.id));
        let retired = dir.join("retired").join(name(point.id));
        let result = if retired.try_exists()? {
            "retired"
        } else if point.error.is_some() {
            "failed"
        } else if let Some(t) = point.snapshot_at
            && valid(&path, point).is_ok()
        {
            healthy.push((point.id, t, point.protected));
            "verified"
        } else if point.finished_at.is_none() {
            "interrupted"
        } else {
            "damaged"
        };
        states.push(result);
    }
    let latest = healthy.last().map(|p| p.1);
    let next = next_slot(&state.policy, latest);
    let current = now()?;
    match task {
        Task::Run { force } => {
            let due = force || current >= next;
            if due {
                capture(dir, &mut state)?
            }
            Ok(
                json!({"started":due,"point":if due{state.points.last()}else{None},
                "next_at":next_slot(&state.policy,if due {state.points.last().and_then(|p|p.snapshot_at)}else{latest})}),
            )
        }
        Task::Status => {
            let age = latest.and_then(|t| current.checked_sub(t));
            let drill = healthy
                .iter()
                .filter_map(|(id, _, _)| state.points[id - 1].drill.as_ref())
                .max_by_key(|d| d.finished_at);
            let rto = state.policy.rto_seconds.saturating_mul(1000);
            let points = state
                .points
                .iter()
                .zip(states)
                .map(|(point, status)| {
                    let base = if status == "retired" {
                        dir.join("retired")
                    } else {
                        dir.to_path_buf()
                    };
                    json!({"point":point,"status":status,"path":base.join(name(point.id))})
                })
                .collect::<Vec<_>>();
            Ok(json!({
                "policy": state.policy,
                "points": points,
                "checked_at": current,
                "next_at": next,
                "due": current >= next,
                "snapshot_at": latest,
                "finished_at": healthy.last().and_then(|(id,_,_)|state.points[id-1].finished_at),
                "age_seconds": age,
                "rpo_met": age.is_some_and(|n|n<=state.policy.rpo_seconds),
                "rpo_exceeded_seconds": age.map(|n|n.saturating_sub(state.policy.rpo_seconds)),
                "interval_exceeds_rpo": state.policy.interval_seconds > state.policy.rpo_seconds,
                "last_drill": drill,
                "rto_met": drill.map(|d| d.restore_ms <= rto),
                "rto_exceeded_ms": drill.map(|d|d.restore_ms.saturating_sub(rto))
            }))
        }
        Task::Protect { point, protected } => {
            if !healthy.iter().any(|(id, _, _)| *id == point) {
                return Err("select an active verified point".into());
            }
            state.points[point - 1].protected = protected;
            save(dir, &state)?;
            Ok(json!({"point":point,"protected":protected}))
        }
        Task::Retention { apply } => {
            let keep = retained(&state.policy, &healthy)?;
            let mut expired = vec![];
            for (id, _, _) in healthy {
                if !keep.contains(&id) {
                    expired.push((id, size(&dir.join(name(id)))?));
                }
            }
            let review = json!({"destination":dir,"state":state,"keep":keep,"expire":expired});
            let digest = hex::encode(Sha256::digest(serde_json::to_vec(&review)?));
            if let Some(token) = &apply {
                if &digest != token {
                    return Err("retention plan changed".into());
                }
                for &(id, _) in &expired {
                    valid(&dir.join(name(id)), &state.points[id - 1])?;
                    retire(dir, id)?;
                }
            }
            Ok(
                json!({"digest":digest,"keep":keep,"expire":expired,"applied":apply.is_some(),"reclaimed_bytes":0}),
            )
        }
        Task::Drill {
            point,
            output,
            object_roots,
            allow_proxy_refetch,
        } => {
            if !healthy.iter().any(|(id, _, _)| *id == point) {
                return Err("select an active verified point".into());
            }
            let out = new_destination(&output)?;
            if out.starts_with(dir)
                || out.starts_with(&state.policy.data_dir)
                || state.policy.volumes.iter().any(|v| out.starts_with(v))
            {
                return Err("restore into a new location outside source and backup roots".into());
            }
            let started = Instant::now();
            let report = restore_with(
                &dir.join(name(point)),
                &out,
                None,
                &object_roots,
                allow_proxy_refetch,
            )?;
            let db = catalog::inspect(&out.join(DB), report.schema)?;
            let repositories =
                db.query_row("SELECT count(*) FROM repositories", [], |r| r.get(0))?;
            let drill = Drill {
                finished_at: now()?,
                restore_ms: started.elapsed().as_millis().try_into()?,
                repositories,
            };
            state.points[point - 1].drill = Some(drill);
            save(dir, &state)?;
            Ok(json!({"output":out,"drill":state.points[point-1].drill}))
        }
        Task::Configure(_) => unreachable!(),
    }
}

pub fn run(dir: &Path, task: Task) -> Result<Value, String> {
    execute(dir, task).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            scope: Scope::default(),
            data_dir: PathBuf::new(),
            volumes: vec![],
            rpo_seconds: 600,
            rto_seconds: 120,
            interval_seconds: 3600,
            start_at: 100,
            utc_offset_minutes: 0,
            daily: 2,
            weekly: 2,
            monthly: 2,
            budget_bytes: None,
        }
    }

    #[test]
    fn calendar_buckets_coalesce_and_protection_survives() -> Checked<()> {
        let db = rusqlite::Connection::open_in_memory()?;
        let mut points = vec![];
        for (id, date) in [
            "2024-11-01",
            "2024-11-02",
            "2024-12-30",
            "2025-01-04",
            "2025-01-05",
            "2025-01-06",
        ]
        .into_iter()
        .enumerate()
        {
            let t = db.query_row("SELECT unixepoch(?1)", [date], |r| r.get::<_, u64>(0))?;
            points.push((id + 1, t, id == 0));
        }
        // Monday Jan 6 is the latest daily, weekly and monthly point.
        // Sunday Jan 5 covers both the previous week and day.
        assert_eq!(retained(&policy(), &points)?, BTreeSet::from([1, 3, 5, 6]));
        let mut p = policy();
        p.utc_offset_minutes = -60;
        assert_eq!(retained(&p, &points)?, BTreeSet::from([1, 3, 5, 6]));
        let boundary = [(1, 86400 - 120, false), (2, 86400, false)];
        p.weekly = 0;
        p.monthly = 0;
        assert_eq!(retained(&p, &boundary)?, BTreeSet::from([2]));
        p.utc_offset_minutes = 0;
        assert_eq!(retained(&p, &boundary)?, BTreeSet::from([1, 2]));
        Ok(())
    }

    #[test]
    fn next_tick_keeps_original_anchor_after_missed_intervals() {
        let p = policy();
        assert_eq!(next_slot(&p, None), 100);
        assert_eq!(next_slot(&p, Some(30)), 100);
        assert_eq!(next_slot(&p, Some(100 + 5 * 3600 + 42)), 100 + 6 * 3600);
    }
}
