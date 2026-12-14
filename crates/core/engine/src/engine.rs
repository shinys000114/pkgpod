// SPDX-License-Identifier: AGPL-3.0-only

//! Repositories, versions and labels.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use pkgpod_base::addr::{Address, Use};
use pkgpod_base::db::Db;
use pkgpod_base::{Digest, now};
use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::format::{Cx, Format, PublishCx, RepoInfo, Signer, Upload};
use crate::gate::{GateInput, Verdict};
use crate::group::{self, Leave, Left, Listed};
use crate::settings::{self, Addresses, Field};
use crate::tree::{self, Change, Edit, Entry, Objects};
use crate::{Error, Kind, Result, check_label, check_name};

/// A version of a repository.
#[derive(Debug, Clone, Serialize)]
pub struct Version {
    #[serde(skip)]
    pub id: i64,
    /// Its number in the repository (1, 2, ...).
    pub seq: i64,
    pub root: Digest,
    /// What clients are served, if the format builds it.
    pub view: Option<Digest>,
    /// Number of the version it was made from.
    pub parent: Option<i64>,
    pub created: i64,
    pub actor: String,
    pub summary: String,
    pub labels: Vec<String>,
    /// Where a deploy came from, as the CI's token that made it said it
    /// (its repository, workflow, ref, commit, run); none for a version
    /// no such token made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Value>,
    /// Where it came from: what made it, and what that names.
    pub origin: Origin,
    /// Made beside the line of current ones (a hotfix on a label): it
    /// never was the current version.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub detached: bool,
}

/// Where a version came from ([`Version::origin`]), kept with it as
/// JSON: `{"kind": ...}` and what its kind names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Origin {
    /// The repository's first version, empty, made with it.
    Create,
    /// An upload: through the API, the console or a package client.
    Upload,
    /// An operation of its format, a removal, another change of its
    /// tree.
    Change,
    /// A cleanup by its rules (daily, or asked for).
    Cleanup,
    /// A rollback to the state of its version `version`.
    Rollback { version: i64 },
    /// Paths promoted from repository `repo`: its version `version`, or
    /// a mirror's dist (no version). Neither is shown to a caller who
    /// may not read `repo`.
    Promote {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<i64>,
    },
    /// Published again as it was (a key or a setting changed).
    Republish,
    /// An import: a job's (an archive, a tree, images), judged as its
    /// caller; or a dump's (`dump`: `admin import`), which puts back
    /// what was, whose version was `version` where the dump was made and
    /// came from `was` ([`Origin::from_dump`]).
    Import {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        dump: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        was: Option<Box<Origin>>,
    },
    /// A hotfix on label `label`, which named version `version` (its
    /// parent): made beside the current version, never current. Its
    /// files came from repository `repo` (its version `from`; none from
    /// a mirror's dist), or were uploaded (neither). Neither is shown to
    /// a caller who may not read `repo`.
    Hotfix {
        label: String,
        version: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<i64>,
    },
    /// A mirror's sync, of the upstream's archive serial `serial` where
    /// it says one.
    Sync {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        serial: Option<String>,
    },
}

impl Origin {
    fn json(&self) -> String {
        serde_json::to_string(self).expect("an origin encodes")
    }

    /// Read as stored: one that does not read (a later build's kind)
    /// is a change.
    fn read(s: &str) -> Origin {
        serde_json::from_str(s).unwrap_or(Origin::Change)
    }

    /// Its kind, as it is stored (`upload`, `import`, ...).
    pub fn kind(&self) -> &'static str {
        match self {
            Origin::Create => "create",
            Origin::Upload => "upload",
            Origin::Change => "change",
            Origin::Cleanup => "cleanup",
            Origin::Rollback { .. } => "rollback",
            Origin::Promote { .. } => "promote",
            Origin::Republish => "republish",
            Origin::Import { .. } => "import",
            Origin::Hotfix { .. } => "hotfix",
            Origin::Sync { .. } => "sync",
        }
    }

    /// Whether it is a dump's import (`admin import`), marked so: it
    /// puts back what was, as a rollback does, and is not judged as an
    /// import job is ([`Origin::import_job`]), with a version named or
    /// not.
    pub fn from_dump(&self) -> bool {
        matches!(self, Origin::Import { dump: true, .. })
    }

    /// Whether it is an import job's (an archive, a tree, images): an
    /// import not marked a dump's, judged as its caller, as an upload
    /// is.
    pub fn import_job(&self) -> bool {
        matches!(self, Origin::Import { dump: false, .. })
    }
}

impl Version {
    /// The tree served to clients.
    pub fn served(&self) -> Digest {
        self.view.unwrap_or(self.root)
    }
}

/// Who makes a change: the name its version keeps, and which of the
/// repositories its checks read ([`Format::check`]: a deb repository's
/// `deps_from`) it may read. A name alone (`&str`) reads every one: the
/// server's own changes, a job's. A request's names those its caller
/// may read: what its change's checks tell it is found as if one it may
/// not read were not there, so that it says nothing of that one (what
/// they keep with the version, and refuse, read every one).
#[derive(Debug, Clone, Copy)]
pub struct Actor<'a> {
    pub name: &'a str,
    /// The repositories (by name) it may read; none: every one.
    pub reads: Option<&'a BTreeSet<String>>,
    /// Whether it is an admin of the repository it changes (a server
    /// admin, or one given admin on it), which rules on who may replace
    /// or publish what read; not unless said.
    pub admin: bool,
}

impl<'a> Actor<'a> {
    /// `name`, which may read repositories `reads` and no others.
    pub fn reading(name: &'a str, reads: &'a BTreeSet<String>) -> Actor<'a> {
        Actor {
            name,
            reads: Some(reads),
            admin: false,
        }
    }
}

impl<'a> From<&'a str> for Actor<'a> {
    fn from(name: &'a str) -> Actor<'a> {
        Actor {
            name,
            reads: None,
            admin: false,
        }
    }
}

impl<'a> From<&'a String> for Actor<'a> {
    fn from(name: &'a String) -> Actor<'a> {
        Actor::from(name.as_str())
    }
}

/// A new repository.
#[derive(Debug, Clone)]
pub struct NewRepo {
    pub name: String,
    pub format: String,
    pub kind: Kind,
    /// Storage name; `None`: `main`.
    pub storage: Option<String>,
    pub settings: Value,
}

/// What a repository made, or a change of its settings, makes of the
/// trust in the addresses it fetches from (a mirror's `source`, a
/// proxy's `upstream`): a trusted one's host may be on an internal
/// network. The trust follows who set the address, not who saved the
/// repository last: an address left as it was keeps its trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// A server admin's: an address set is trusted.
    Admin,
    /// Anyone else's: an address set is not.
    Other,
    /// Trusted, or not, whether the address changed or not: a server
    /// admin's mark of the address as it is, a change taken back.
    Set(bool),
}

impl Trust {
    /// The trust after a change of an address that was trusted
    /// (`was`), the address `changed` or not.
    fn after(self, changed: bool, was: bool) -> bool {
        match self {
            Trust::Set(t) => t,
            _ if !changed => was,
            Trust::Admin => true,
            Trust::Other => false,
        }
    }
}

/// Whether `f` holds an address fetched from, whose trust is kept
/// ([`Trust`]): a mirror's source, a proxy's upstream.
fn fetched_from(f: &Field) -> bool {
    matches!(
        f.addr,
        Some(Use::MirrorSource { .. } | Use::ProxyUpstream { .. })
    )
}

/// Keeps what gate `j` warned of with checks `checks` (what a format's
/// checks found), under `gate`.
fn warn_checks(checks: &mut Option<Value>, j: &crate::gate::Judged) {
    let gate = serde_json::json!({
        "verdict": j.verdict,
        "warnings": j.warnings,
        "results": j.results,
    });
    match checks {
        Some(Value::Object(m)) => {
            m.insert("gate".into(), gate);
        }
        Some(other) => {
            *checks = Some(serde_json::json!({"format": other.take(), "gate": gate}));
        }
        None => *checks = Some(serde_json::json!({ "gate": gate })),
    }
}

/// A change computed but not applied: what it would do.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub repo: String,
    /// Number of the version the plan was computed from.
    pub base: Option<i64>,
    pub root: Digest,
    pub summary: String,
    pub changes: Vec<Change>,
    /// What it should be told before it is applied: the links it leaves
    /// pointing at nothing (`dangling`).
    pub warnings: Vec<String>,
    /// The repository it was computed on (its id, when it was made and
    /// its format), so it is not applied to another made since under the
    /// same name (which may get the same id).
    #[serde(skip)]
    pub(crate) made_in: (i64, i64, String),
    /// What the version it makes is written with besides its tree.
    #[serde(skip)]
    pub(crate) made: Made,
}

/// What a version is written with besides its tree.
#[derive(Debug, Clone)]
pub(crate) struct Made {
    /// Where it comes from ([`Edit::set_origin`]).
    pub(crate) origin: Origin,
    /// Versions of files it names ([`Edit::add_version`]), written as it
    /// is committed.
    pub(crate) versions: Vec<(String, Entry)>,
    /// What the checks of its tree found ([`Format::check`]).
    pub(crate) checks: Option<Value>,
    /// Made beside the current version ([`Engine::plan_hotfix`]).
    pub(crate) detach: Option<Detach>,
    /// A re-signed mirror's sync: its Release files that checked against
    /// the keyring ([`Engine::commit_sync`]).
    pub(crate) release_checked: Vec<Digest>,
    /// Made by an admin of the repository ([`Actor::admin`]): what its
    /// `replace` and `publish_rules` settings ask for.
    pub(crate) admin: bool,
    /// The paths it put only because nothing was there
    /// ([`Edit::put_if_none`]).
    pub(crate) if_none: Vec<String>,
}

impl Made {
    fn of(origin: Origin) -> Made {
        Made {
            origin,
            versions: Vec::new(),
            checks: None,
            detach: None,
            release_checked: Vec::new(),
            admin: false,
            if_none: Vec::new(),
        }
    }
}

/// A version made beside the line of current ones: on the version that
/// label `on` names (which it must still name when it is committed),
/// labelled `label` (pinned, with `note`) as it is made. It does not
/// become current, replaces none, and the rolling labels stay.
#[derive(Debug, Clone)]
pub(crate) struct Detach {
    pub(crate) on: String,
    pub(crate) label: String,
    pub(crate) note: String,
}

/// Puts blob `sha256`, which a mirror's version names at `path` (of its
/// received tree), into the mirror's store again ([`Engine::commit_sync`]).
pub type Ensure<'a> = &'a dyn Fn(&str, &Digest) -> Result<()>;

/// What [`Engine::commit_locked`] writes last in a version's
/// transaction, with it.
pub(crate) type Then<'a> = &'a dyn Fn(&rusqlite::Transaction) -> Result<()>;

/// A versioned mirror's sync as [`Engine::commit_sync`] commits it:
/// what puts its blobs back, and which of its paths are recorded.
type SyncWith<'a> = (Ensure<'a>, &'a dyn Fn(&str) -> bool);

/// What an applied change did.
#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    /// The new version; `None` if nothing changed.
    pub version: Option<Version>,
    pub summary: String,
    pub changes: Vec<Change>,
    /// Its plan's warnings. Of a change held for review, the first says
    /// why: `held for review: <why>`.
    pub warnings: Vec<String>,
    /// Held for review, not committed ([`crate::gate`]): the held
    /// change's id ([`Engine::held_one`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held: Option<i64>,
}

/// Lane s (P11a): what a change would do, run up to its commit and
/// committed nowhere ([`Engine::dry_run`]).
#[derive(Debug, Clone)]
pub struct DryRun {
    pub summary: String,
    pub changes: Vec<Change>,
    /// Its plan's warnings, the checks' and the quota's among them.
    pub warnings: Vec<String>,
    /// What the checks before publishing said, where the repository
    /// runs them: the built-in ones alone ([`crate::gate::Gate::dry_check`]).
    pub judged: Option<crate::gate::Judged>,
}

impl Outcome {
    /// Why it was held for review, where it was (see
    /// [`Outcome::warnings`]).
    pub fn held_why(&self) -> Option<&str> {
        self.held?;
        self.warnings.first()?.strip_prefix(HELD_FOR_REVIEW)
    }
}

/// What the first of a held change's warnings starts with.
const HELD_FOR_REVIEW: &str = "held for review: ";

pub struct Engine {
    db: Arc<Db>,
    objects: Objects,
    formats: BTreeMap<&'static str, Arc<dyn Format>>,
    /// The formats' ids in the order they were given (the registry's).
    pub(crate) format_order: Vec<&'static str>,
    signer: RwLock<Arc<dyn Signer>>,
    /// What checks clients' uploads before they are published
    /// ([`Engine::set_gate`]); none: nothing does.
    gate: RwLock<Option<Arc<dyn crate::gate::Gate>>>,
    locks: Mutex<HashMap<i64, Arc<Mutex<()>>>>,
    /// Commits hold it shared; a garbage collection takes it exclusively
    /// for each round of removals, marking the versions committed before
    /// it got it, so no round removes what a commit names whose version
    /// row is not written yet.
    pub(crate) gc_lock: RwLock<()>,
    /// Held by a garbage collection that removes (not a dry run) from its
    /// start to its end: one runs at a time, another waits for it.
    pub(crate) collecting: Mutex<()>,
    /// The changes the gate checks now: garbage collection keeps what
    /// they make ([`Engine::name_checked`]).
    pub(crate) checking: Mutex<crate::gate::CheckedNow>,
    /// Bumped by every change to repositories, versions or labels, so
    /// readers can cache what they looked up.
    generation: AtomicU64,
    /// Proxy cache rows served, not written yet.
    pub(crate) used: Mutex<crate::cache::Used>,
    /// The last place in order given to a fetch ([`Engine::next_seq`]).
    pub(crate) seq: AtomicI64,
    /// Storages found offline, and why ([`Engine::check_storages`]).
    pub(crate) offline: RwLock<BTreeMap<String, String>>,
    /// What the server last read of each storage's filesystem
    /// ([`Engine::set_disks`]).
    pub(crate) disks: RwLock<BTreeMap<String, crate::storage::Disk>>,
    /// What repositories' quotas count since their measures, and what
    /// is told of them ([`crate::quota`]).
    pub(crate) quotas: crate::quota::Quotas,
}

const REPO_COLS: &str =
    "r.id, r.name, r.format, r.kind, r.storage, s.path, r.settings, r.current, r.created";

impl Engine {
    /// Opens the engine on `db`; `default_storage` is where the storage
    /// `main` lives if it is not defined yet.
    pub fn open(
        db: Arc<Db>,
        default_storage: &Path,
        formats: Vec<Arc<dyn Format>>,
        signer: Arc<dyn Signer>,
    ) -> Result<Engine> {
        crate::schema::migrate(&db)?;
        let made = db.write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO storages (name, path) VALUES ('main', ?1)",
                [default_storage.to_string_lossy()],
            )
        })?;
        // After every fetch whose row was kept, whatever the clock says
        // now.
        let seq: i64 =
            db.read(|c| c.query_row("SELECT ifnull(max(seq), 0) FROM cache", [], |r| r.get(0)))?;
        let e = Engine {
            objects: Objects::new(db.clone()),
            db,
            format_order: formats.iter().map(|f| f.id()).collect(),
            formats: formats.into_iter().map(|f| (f.id(), f)).collect(),
            signer: RwLock::new(signer),
            gate: RwLock::new(None),
            locks: Mutex::new(HashMap::new()),
            gc_lock: RwLock::new(()),
            collecting: Mutex::new(()),
            checking: Mutex::new(Default::default()),
            generation: AtomicU64::new(1),
            used: Mutex::new(crate::cache::Used::new()),
            seq: AtomicI64::new(seq),
            offline: RwLock::new(BTreeMap::new()),
            disks: RwLock::new(BTreeMap::new()),
            quotas: Default::default(),
        };
        // A new data directory's storage, marked as it is made.
        if made == 1 {
            e.mark_if_empty("main", default_storage)?;
        }
        Ok(e)
    }

    /// Changes whenever a repository, version or label changes, or a
    /// storage's directory (or whether it is offline).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn bump(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn db(&self) -> &Arc<Db> {
        &self.db
    }

    pub fn objects(&self) -> &Objects {
        &self.objects
    }

    pub fn set_signer(&self, s: Arc<dyn Signer>) {
        *self.signer.write().unwrap_or_else(|e| e.into_inner()) = s;
    }

    /// Sets what checks clients' uploads before they are published
    /// ([`crate::gate`]).
    pub fn set_gate(&self, g: Arc<dyn crate::gate::Gate>) {
        *self.gate.write().unwrap_or_else(|e| e.into_inner()) = Some(g);
    }

    /// The gate a change of repository `r` from `origin` that makes
    /// `changes` (its tree `root`) is checked by, where it is
    /// ([`crate::gate`]), with what its format says the gate reads and
    /// holds of it ([`Format::gate_input`]).
    #[allow(clippy::type_complexity)]
    fn gate_of(
        &self,
        r: &RepoInfo,
        origin: &Origin,
        changes: &[Change],
        root: &Digest,
    ) -> Result<Option<(Arc<dyn crate::gate::Gate>, Option<GateInput>)>> {
        if !crate::gate::gated_origin(origin) || !crate::gate::checks_before(r) {
            return Ok(None);
        }
        let Some(gate) = self.gate.read().unwrap_or_else(|e| e.into_inner()).clone() else {
            return Ok(None);
        };
        let f = self.format(&r.format)?;
        let input = f.gate_input(&r.store(), &self.objects, root, changes)?;
        if !crate::gate::puts_files(GateInput::files(input.as_ref(), changes)) {
            return Ok(None);
        }
        Ok(Some((gate, input)))
    }

    pub fn formats(&self) -> impl Iterator<Item = &Arc<dyn Format>> {
        self.formats.values()
    }

    pub fn format(&self, id: &str) -> Result<&Arc<dyn Format>> {
        self.formats.get(id).ok_or_else(|| {
            let ids: Vec<&str> = self.formats.keys().copied().collect();
            Error::Invalid(format!("unknown format {id:?}: {}", ids.join(", ")))
        })
    }

    /// Common settings and the format's, in that order.
    pub fn fields(&self, format: &str, kind: Kind) -> Result<Vec<Field>> {
        let mut f = settings::common(kind);
        let fmt = self.format(format)?;
        if matches!(kind, Kind::Group | Kind::Proxy) {
            // A group holds nothing: only which repositories it reads; a
            // proxy, where it fetches from (the public registry unless
            // told) and how long it keeps it.
            let read = Use::ProxyUpstream { format: fmt.id() };
            if let Some(u) = f.iter_mut().find(|x| x.name == "fallbacks") {
                u.addr = Some(read);
            }
            if let Some(u) = f.iter_mut().find(|x| x.name == "upstream") {
                u.addr = Some(read);
                // In its normal form, as a value given is kept: the
                // same upstream written either way is one.
                let up = fmt.proxy_upstream();
                u.default = serde_json::json!(
                    Address::parse(up, read).map_or(up.to_string(), |a| a.to_string())
                );
            }
            return Ok(f);
        }
        if kind.versioned() && fmt.cleanup() {
            f.extend(settings::cleanup_fields());
        }
        f.extend(fmt.settings(kind));
        Ok(f)
    }

    pub(crate) fn lock(&self, repo: i64) -> Arc<Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(repo)
            .or_default()
            .clone()
    }

    // ---- storages ----

    pub fn storages(&self) -> Result<Vec<(String, PathBuf)>> {
        self.db.read(|c| {
            let mut st = c.prepare("SELECT name, path FROM storages ORDER BY name")?;
            let v = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        PathBuf::from(r.get::<_, String>(1)?),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(v)
        })
    }

    /// Adds storage `name` in directory `path`, or moves it there. A
    /// directory not there or empty is marked as the storage's: for a
    /// storage that holds repositories only when `empty` says to start
    /// it so ([`Engine::check_not_emptied`]).
    pub fn set_storage(&self, name: &str, path: &Path, empty: bool) -> Result<()> {
        check_name("storage", name)?;
        if !path.is_absolute() {
            return Err(Error::Invalid(format!(
                "storage path {} is not absolute",
                path.display()
            )));
        }
        self.check_not_emptied(name, path, empty)?;
        // Two storages in one directory would each collect the other's
        // blobs as garbage.
        for (other, p) in self.storages()? {
            if other != name && same_dir(&p, path) {
                return Err(Error::Conflict(format!(
                    "storage {other} is in that directory ({})",
                    p.display()
                )));
            }
        }
        self.db.write(|tx| {
            tx.execute(
                "INSERT INTO storages (name, path) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET path = excluded.path",
                params![name, path.to_string_lossy()],
            )
        })?;
        // Its repositories are read again, with the new path.
        self.bump();
        // A directory with files and no mark of this storage's is left
        // as it is: offline at the next start, until it is adopted.
        self.mark_if_empty(name, path)
    }

    pub fn remove_storage(&self, name: &str) -> Result<()> {
        let used: i64 = self.db.read(|c| {
            c.query_row(
                "SELECT count(*) FROM repos WHERE storage = ?1",
                [name],
                |r| r.get(0),
            )
        })?;
        if used > 0 {
            return Err(Error::Conflict(format!(
                "storage {name} holds {used} repositories"
            )));
        }
        if name == "main" {
            return Err(Error::Invalid("the storage main cannot be removed".into()));
        }
        self.db
            .write(|tx| tx.execute("DELETE FROM storages WHERE name = ?1", [name]))?;
        Ok(())
    }

    // ---- repositories ----

    fn repo_row(&self, r: &Row) -> rusqlite::Result<RepoInfo> {
        let kind: String = r.get(3)?;
        let settings: String = r.get(6)?;
        Ok(RepoInfo {
            id: r.get(0)?,
            name: r.get(1)?,
            format: r.get(2)?,
            kind: Kind::parse(&kind).unwrap_or(Kind::Hosted),
            storage: r.get(4)?,
            storage_path: PathBuf::from(r.get::<_, String>(5)?),
            settings: serde_json::from_str(&settings).unwrap_or(Value::Null),
            current: r.get(7)?,
            created: r.get(8)?,
        })
    }

    /// Settings with defaults for fields added since they were stored.
    fn fill(&self, mut r: RepoInfo) -> RepoInfo {
        if let Ok(f) = self.fields(&r.format, r.kind) {
            let known: serde_json::Map<String, Value> = r
                .settings
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter(|(k, _)| f.iter().any(|x| x.name == k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            if let Ok(s) = settings::check(&f, &Value::Object(known)) {
                r.settings = s;
            }
        }
        r
    }

    pub fn repos(&self) -> Result<Vec<RepoInfo>> {
        let v = self.db.read(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {REPO_COLS} FROM repos r JOIN storages s ON s.name = r.storage ORDER BY r.name"
            ))?;
            let v = st
                .query_map([], |r| self.repo_row(r))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        Ok(v.into_iter().map(|r| self.fill(r)).collect())
    }

    pub fn repo(&self, name: &str) -> Result<RepoInfo> {
        let r = self
            .db
            .read(|c| {
                c.query_row(
                    &format!(
                        "SELECT {REPO_COLS} FROM repos r JOIN storages s ON s.name = r.storage WHERE r.name = ?1"
                    ),
                    [name],
                    |r| self.repo_row(r),
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no repository {name}")))?;
        Ok(self.fill(r))
    }

    /// Makes a repository, the addresses it fetches from not trusted
    /// ([`Engine::create_repo_as`]).
    pub fn create_repo(&self, n: NewRepo, actor: &str) -> Result<RepoInfo> {
        self.create_repo_as(n, actor, Trust::Other)
    }

    /// Makes a repository, the addresses it fetches from trusted as
    /// `trust` says. A group's members are checked as a list made now
    /// ([`Engine::check_group`]).
    pub fn create_repo_as(&self, n: NewRepo, actor: &str, trust: Trust) -> Result<RepoInfo> {
        self.make_repo(n, actor, trust, Listed::Changed(&[]))
    }

    /// Makes a repository taken in from a dump (`admin import`), as a
    /// server admin would ([`Engine::create_repo_as`], its addresses
    /// trusted). A group's members are checked as the list a dump
    /// keeps ([`Listed::Imported`]): one not there and their order are
    /// taken, as the group reads them.
    pub fn create_repo_imported(&self, n: NewRepo, actor: &str) -> Result<RepoInfo> {
        self.make_repo(n, actor, Trust::Admin, Listed::Imported)
    }

    fn make_repo(&self, n: NewRepo, actor: &str, trust: Trust, listed: Listed) -> Result<RepoInfo> {
        check_name("repository", &n.name)?;
        if n.name == "v2" {
            // /v2/ is the OCI registry's at a host root.
            return Err(Error::Invalid("v2 is kept for the OCI registry API".into()));
        }
        let f = self.format(&n.format)?.clone();
        if n.kind == Kind::Group {
            // Before the kinds: a format without groups says so, as a
            // change of such a group's settings does.
            let (s, _) = self.read_settings(&n.format, n.kind, &n.settings)?;
            let deploy = group::deploy_setting(&s);
            self.check_group(&n.name, &n.format, listed, &group::listed(&s), deploy)?;
        }
        let group = (n.kind == Kind::Group && f.groups()) || (n.kind == Kind::Proxy && f.proxy());
        if !f.kinds().contains(&n.kind) && !group {
            let mut kinds: Vec<&str> = f.kinds().iter().map(Kind::as_str).collect();
            if f.groups() {
                kinds.push("group");
            }
            if f.proxy() {
                kinds.push("proxy");
            }
            return Err(Error::Invalid(format!(
                "{} repositories cannot be of kind {}: {}",
                f.id(),
                n.kind.as_str(),
                kinds.join(", ")
            )));
        }
        let (settings, addrs) = self.read_settings(&n.format, n.kind, &n.settings)?;
        if !matches!(n.kind, Kind::Group | Kind::Proxy) {
            f.check_settings(n.kind, &settings, &addrs)?;
        }
        crate::protect::check_settings(f.as_ref(), &settings, None)?;
        let storage = n.storage.unwrap_or_else(|| "main".into());
        let exists = self.db.read(|c| {
            c.query_row("SELECT 1 FROM storages WHERE name = ?1", [&storage], |_| {
                Ok(())
            })
            .optional()
        })?;
        if exists.is_none() {
            return Err(Error::Invalid(format!("no storage {storage}")));
        }
        self.storage_writable(&storage)?;
        self.db
            .write(|tx| {
                // Its id is one no repository had (AUTOINCREMENT).
                tx.execute(
                    "INSERT INTO repos (name, format, kind, storage, settings, created,
                                        addr_trusted)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        n.name,
                        n.format,
                        n.kind.as_str(),
                        storage,
                        settings.to_string(),
                        now(),
                        trust.after(true, false)
                    ],
                )
            })
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Error::Conflict(format!("repository {} exists", n.name))
                }
                e => e.into(),
            })?;
        self.bump();
        let repo = self.repo(&n.name)?;
        let made = match repo.kind {
            // The server's own failure (a 500, logged), whose words name
            // its directory: not the client's.
            Kind::Mirror => {
                let dir = repo.tree_dir();
                std::fs::create_dir_all(&dir)
                    .map_err(|e| Error::Base(pkgpod_base::Error::io(&dir, e)))
            }
            Kind::Group | Kind::Proxy => Ok(()),
            Kind::Hosted => self
                .commit(
                    &repo,
                    None,
                    tree::empty(),
                    "repository created",
                    actor,
                    true,
                    &Made::of(Origin::Create),
                )
                .map(|_| ()),
        };
        if let Err(e) = made {
            // Not half there: a repository without its tree or first
            // version is not one.
            self.db
                .write(|tx| tx.execute("DELETE FROM repos WHERE id = ?1", [repo.id]))?;
            self.bump();
            return Err(e);
        }
        self.repo(&n.name)
    }

    /// `settings` of a `kind` repository of `format` checked against its
    /// fields ([`settings::read`]), and the addresses among them, parsed.
    /// `settings` may be a patch merged into what is stored: a mirror's
    /// setting is refused as that where the kind has none.
    pub fn read_settings(
        &self,
        format: &str,
        kind: Kind,
        settings: &Value,
    ) -> Result<(Value, Addresses)> {
        let fields = self.fields(format, kind)?;
        mirror_only(&fields, kind, settings)?;
        settings::read(&fields, settings)
    }

    /// Changes settings: fields in `patch` replace the stored ones. An
    /// address fetched from that changes is not trusted after
    /// ([`Engine::update_settings_as`]).
    pub fn update_settings(&self, name: &str, patch: &Value) -> Result<RepoInfo> {
        self.update_settings_as(name, patch, Trust::Other)
    }

    /// Changes settings: fields in `patch` replace the stored ones. The
    /// addresses fetched from are trusted after as `trust` says, written
    /// with the settings: no fetch sees a new address with the trust of
    /// the one before. A group keeps the names of a member it takes out
    /// ([`Leave::Keep`]).
    pub fn update_settings_as(&self, name: &str, patch: &Value, trust: Trust) -> Result<RepoInfo> {
        self.update_settings_leaving(name, patch, trust, Leave::Keep)
    }

    /// [`Engine::update_settings_as`], where a member a group's change
    /// takes out leaves the group as `leave` says: by default the group
    /// keeps the names it held, copied under the group's id with the
    /// settings, so none of them comes from the group's proxies after.
    pub fn update_settings_leaving(
        &self,
        name: &str,
        patch: &Value,
        trust: Trust,
        leave: Leave,
    ) -> Result<RepoInfo> {
        let r = self.repo(name)?;
        let fields = self.fields(&r.format, r.kind)?;
        mirror_only(&fields, r.kind, patch)?;
        let merged = settings::merge(&r.settings, patch);
        let (mut s, addrs) = settings::read(&fields, &merged)?;
        // Only a label path's first label may be rolling.
        let path: Vec<&str> = s
            .get("label_path")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if path.len() > 1
            && let Some(late) = self
                .labels(name)?
                .into_iter()
                .find(|l| l.kind == LabelKind::Rolling && path[1..].contains(&l.name.as_str()))
        {
            return Err(Error::Invalid(format!(
                "label {} of {name} is rolling: only the first label of label_path may be",
                late.name
            )));
        }
        if r.kind == Kind::Group {
            // A member taken out takes the group's writes no more.
            group::drop_deploy_gone(&r.settings, &mut s);
            let before = r.setting_list("members");
            self.check_group(
                &r.name,
                &r.format,
                Listed::Changed(&before),
                &group::listed(&s),
                group::deploy_setting(&s),
            )?;
        }
        let f = self.format(&r.format)?;
        if !matches!(r.kind, Kind::Group | Kind::Proxy) {
            f.check_settings(r.kind, &s, &addrs)?;
        }
        crate::protect::check_settings(f.as_ref(), &s, Some(&r.settings))?;
        self.db.write(|tx| {
            let (was, trusted): (String, bool) = tx.query_row(
                "SELECT settings, addr_trusted FROM repos WHERE id = ?1",
                [r.id],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )?;
            let was: Value = serde_json::from_str(&was).unwrap_or(Value::Null);
            // Addresses are kept in their normal form: the same address
            // written another way is no change of it.
            let changed = |f: &Field| was.get(f.name) != s.get(f.name);
            // Another upstream: a fetch sent to the one before is not
            // kept after this (see cache_commit). What is kept stays;
            // the caller forgets it.
            if r.kind == Kind::Proxy && was.get("upstream") != s.get("upstream") {
                tx.execute(
                    "UPDATE repos SET upstream_gen = upstream_gen + 1 WHERE id = ?1",
                    [r.id],
                )?;
            }
            let address_changed = fields.iter().any(|f| fetched_from(f) && changed(f));
            // Members taken out, as the stored list had them.
            if r.kind == Kind::Group {
                group::taken_out(tx, r.id, &was, &s, leave)?;
            }
            tx.execute(
                "UPDATE repos SET settings = ?1, addr_trusted = ?2 WHERE id = ?3",
                params![s.to_string(), trust.after(address_changed, trusted), r.id],
            )?;
            // A mirror that keeps its syncs no more has no current
            // version: its versions go as retention lets them, the last
            // one too (labelled ones stay while labelled), and no time
            // after now finds it.
            if r.kind == Kind::Mirror
                && was.get("versions") == Some(&Value::Bool(true))
                && s.get("versions") != Some(&Value::Bool(true))
            {
                tx.execute(
                    "UPDATE versions SET replaced = ?1
                     WHERE id = (SELECT current FROM repos WHERE id = ?2)",
                    params![now(), r.id],
                )?;
                tx.execute("UPDATE repos SET current = NULL WHERE id = ?1", [r.id])?;
            }
            Ok::<_, Error>(())
        })?;
        self.bump();
        self.repo(name)
    }

    /// Deletes a repository and its versions; its blobs go at the next
    /// GC. It leaves every group that lists it, each keeping the names
    /// it held ([`Engine::delete_repo_leaving`]).
    pub fn delete_repo(&self, name: &str) -> Result<Vec<Left>> {
        self.delete_repo_leaving(name, Leave::Keep)
    }

    /// Deletes a repository and its versions, as [`Engine::delete_repo`].
    /// In the same transaction, before its rows go, it is taken out of
    /// every group that lists it, each group keeping the names it held
    /// (copied under the group's id) unless `leave` releases them; the
    /// groups it left are returned.
    pub fn delete_repo_leaving(&self, name: &str, leave: Leave) -> Result<Vec<Left>> {
        let r = self.repo(name)?;
        let l = self.lock(r.id);
        let _g = l.lock().unwrap_or_else(|e| e.into_inner());
        let left = self.db.write(|tx| {
            let left = group::leave_all(tx, &r.name, leave)?;
            tx.execute("DELETE FROM labels WHERE repo = ?1", [r.id])?;
            tx.execute("DELETE FROM repos WHERE id = ?1", [r.id])?;
            Ok::<_, Error>(left)
        })?;
        self.bump();
        Ok(left)
    }

    /// Takes `member` out of every group that lists it, each keeping
    /// what `leave` says of it, in one transaction; the groups it left.
    /// A repository's delete does so itself: this is for a name no
    /// repository has, which a group taken in from a dump may list.
    pub fn leave_groups(&self, member: &str, leave: Leave) -> Result<Vec<Left>> {
        let left = self.db.write(|tx| group::leave_all(tx, member, leave))?;
        if !left.is_empty() {
            self.bump();
        }
        Ok(left)
    }

    // ---- versions ----

    pub(crate) fn versions_where(&self, repo: i64, cond: &str, arg: i64) -> Result<Vec<Version>> {
        let v = self.db.read(|c| {
            let mut st = c.prepare(&format!(
                "SELECT v.id, v.seq, v.root, v.view, p.seq, v.created, v.actor, v.summary,
                        (SELECT group_concat(name, ' ') FROM labels l WHERE l.version = v.id),
                        v.provenance, v.origin, v.detached
                 FROM versions v LEFT JOIN versions p ON p.id = v.parent
                 WHERE v.repo = ?1 AND {cond} ORDER BY v.seq DESC"
            ))?;
            let v = st
                .query_map(params![repo, arg], |r| {
                    let labels: Option<String> = r.get(8)?;
                    let mut labels: Vec<String> = labels
                        .unwrap_or_default()
                        .split(' ')
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                    labels.sort();
                    let provenance: Option<String> = r.get(9)?;
                    Ok(Version {
                        id: r.get(0)?,
                        seq: r.get(1)?,
                        root: r.get(2)?,
                        view: r.get(3)?,
                        parent: r.get(4)?,
                        created: r.get(5)?,
                        actor: r.get(6)?,
                        summary: r.get(7)?,
                        labels,
                        provenance: provenance.and_then(|p| serde_json::from_str(&p).ok()),
                        origin: Origin::read(&r.get::<_, String>(10)?),
                        detached: r.get(11)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        Ok(v)
    }

    /// Versions of a repository, newest first.
    pub fn versions(&self, name: &str) -> Result<Vec<Version>> {
        let r = self.repo(name)?;
        self.versions_where(r.id, "?2 = ?2", 0)
    }

    /// What the checks of the trees of repository `name`'s versions
    /// found ([`Format::check`]), by number: of version `seq`, or of
    /// every one. Read only here (never with a [`Version`], which every
    /// request serves): a version they did not run on has none.
    pub fn checks(&self, name: &str, seq: Option<i64>) -> Result<BTreeMap<i64, Value>> {
        let r = self.repo(name)?;
        let rows: Vec<(i64, String)> = self.db.read(|c| {
            let mut st = c.prepare_cached(
                "SELECT v.seq, k.body FROM versions v JOIN checks k ON k.id = v.checks
                 WHERE v.repo = ?1 AND (?2 IS NULL OR v.seq = ?2)",
            )?;
            st.query_map(params![r.id, seq], |x| Ok((x.get(0)?, x.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        Ok(rows
            .into_iter()
            .filter_map(|(seq, body)| Some((seq, serde_json::from_str(&body).ok()?)))
            .collect())
    }

    /// What the checks of version `id` found, if they ran.
    fn checks_of(&self, id: i64) -> Result<Option<Value>> {
        let body: Option<String> = self.db.read(|c| {
            c.query_row(
                "SELECT k.body FROM versions v JOIN checks k ON k.id = v.checks
                 WHERE v.id = ?1",
                [id],
                |x| x.get(0),
            )
            .optional()
        })?;
        Ok(body.and_then(|b| serde_json::from_str(&b).ok()))
    }

    /// The Release files of version `id`, of a re-signed mirror, that
    /// checked against the mirror's keyring as it was made, by their
    /// sha256 ([`Engine::commit_sync`]): none for another version, or
    /// one whose files did not check then.
    pub fn release_checked(&self, id: i64) -> Result<Vec<Digest>> {
        let list: Option<String> = self.db.read(|c| {
            c.query_row(
                "SELECT release_checked FROM versions WHERE id = ?1",
                [id],
                |x| x.get(0),
            )
            .optional()
            .map(Option::flatten)
        })?;
        let hex: Vec<String> = list
            .and_then(|l| serde_json::from_str(&l).ok())
            .unwrap_or_default();
        Ok(hex.iter().filter_map(|h| h.parse().ok()).collect())
    }

    /// The versions that were current at some time since `since` (unix
    /// seconds), newest first: those made since, and the one that was
    /// current then, however long before it was made; never a detached
    /// one.
    pub fn versions_current_since(&self, name: &str, since: i64) -> Result<Vec<Version>> {
        let r = self.repo(name)?;
        self.versions_where(
            r.id,
            "NOT v.detached
             AND v.seq >= (SELECT coalesce(max(w.seq), 0) FROM versions w
                           WHERE w.repo = ?1 AND w.created < ?2 AND NOT w.detached)",
            since,
        )
    }

    pub fn version(&self, name: &str, seq: i64) -> Result<Version> {
        let r = self.repo(name)?;
        self.versions_where(r.id, "v.seq = ?2", seq)?
            .pop()
            .ok_or_else(|| Error::NotFound(format!("{name} has no version {seq}")))
    }

    pub fn current(&self, r: &RepoInfo) -> Result<Option<Version>> {
        match r.current {
            None => Ok(None),
            Some(id) => Ok(self.versions_where(r.id, "v.id = ?2", id)?.pop()),
        }
    }

    /// The version a label names, or a version number.
    pub fn resolve(&self, name: &str, label_or_seq: &str) -> Result<Version> {
        let r = self.repo(name)?;
        let id: Option<i64> = self.db.read(|c| {
            c.query_row(
                "SELECT version FROM labels WHERE repo = ?1 AND name = ?2",
                params![r.id, label_or_seq],
                |r| r.get(0),
            )
            .optional()
        })?;
        if let Some(id) = id {
            return self
                .versions_where(r.id, "v.id = ?2", id)?
                .pop()
                .ok_or_else(|| Error::Corrupt("label without version".into()));
        }
        if let Ok(seq) = label_or_seq.trim_start_matches('v').parse::<i64>() {
            return self.version(name, seq);
        }
        Err(Error::NotFound(format!(
            "{name} has no label or version {label_or_seq}"
        )))
    }

    /// The version of repository `name` that was current at `at` (unix
    /// seconds; [`crate::time_address`] reads an address's time): the
    /// newest made by then of those that became current (not a
    /// detached one). None (not found) for a time in the future or
    /// before its first version kept, or where the version current then
    /// is kept no longer: retention took it, and the one found by then
    /// was replaced before.
    pub fn resolve_at(&self, name: &str, at: i64) -> Result<Version> {
        let r = self.repo(name)?;
        if at > now() {
            return Err(Error::NotFound(format!(
                "{name}: that time is in the future"
            )));
        }
        let found: Option<(i64, Option<i64>)> = self.db.read(|c| {
            c.query_row(
                "SELECT id, replaced FROM versions
                 WHERE repo = ?1 AND NOT detached AND created <= ?2
                 ORDER BY seq DESC LIMIT 1",
                params![r.id, at],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
            .optional()
        })?;
        match found {
            None => Err(Error::NotFound(format!(
                "{name} keeps no version from that time or before"
            ))),
            Some((_, Some(replaced))) if replaced <= at => Err(Error::NotFound(format!(
                "{name} no longer keeps the version current at that time"
            ))),
            Some((id, _)) => self
                .versions_where(r.id, "v.id = ?2", id)?
                .pop()
                .ok_or_else(|| Error::NotFound(format!("{name} has no such version"))),
        }
    }

    fn current_root(&self, r: &RepoInfo) -> Result<(Option<i64>, Digest)> {
        Ok(match self.current(r)? {
            Some(v) => (Some(v.seq), v.root),
            None => (None, tree::empty()),
        })
    }

    /// Writes a version with state `root`, with what `made` says (where
    /// it came from), if the repository is still at `base` (a version
    /// number). Same root as now: nothing, unless `force` (which
    /// republishes).
    #[allow(clippy::too_many_arguments)]
    fn commit(
        &self,
        r: &RepoInfo,
        base: Option<i64>,
        root: Digest,
        summary: &str,
        actor: &str,
        force: bool,
        made: &Made,
    ) -> Result<Option<Version>> {
        if !r.kind.versioned() {
            return Err(Error::Invalid(format!(
                "{} is a {}: it has no versions",
                r.name,
                r.kind.as_str()
            )));
        }
        self.writable(r)?;
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        let l = self.lock(r.id);
        let g = l.lock().unwrap_or_else(|e| e.into_inner());
        let v = self.commit_locked(
            r, base, root, summary, actor, force, None, None, made, None, None,
        )?;
        drop(g);
        if v.is_some() {
            self.bump();
            self.prune(r)?;
        }
        Ok(v)
    }

    /// Writes a version of versioned mirror `r`
    /// ([`RepoInfo::versioned_mirror`]) with state `root`, the tree its
    /// sync left as an ingest read it (its files' blobs put in its
    /// store, their tree objects stored), if the mirror is still at
    /// `base`: its origin a sync of the upstream's archive `serial`
    /// where it says one. Nothing where `root` is the current version's.
    /// The version is served as it is (no tree of the format's own is
    /// published for it), and no catalog, names or files' versions are
    /// written: a mirror's current files are its received tree's. It
    /// becomes the current version as any does (the one before replaced,
    /// rolling labels following), and retention runs.
    ///
    /// A linked blob keeps the time of the tree's file (an upstream's),
    /// so garbage collection may take one an ingest put in its store
    /// before its version names it: with the lock its removals wait for
    /// held, each blob the change names that the store has not is put
    /// there again by `ensure(path, sha256)`, before the version is
    /// written.
    ///
    /// Of the paths it changed, only those `recorded` takes (the ones
    /// its format names by their content) are recorded (the `seen`
    /// table), in batches as the change is read (never held whole: a
    /// first version changes every file), before the version is written.
    ///
    /// `checked`: of a re-signed mirror, the Release files of its tree
    /// that checked against its keyring as it was made, by their sha256,
    /// kept with the version ([`Engine::release_checked`]).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_sync(
        &self,
        r: &RepoInfo,
        base: Option<i64>,
        root: Digest,
        serial: Option<String>,
        checked: &[Digest],
        summary: &str,
        actor: &str,
        ensure: Ensure<'_>,
        recorded: &dyn Fn(&str) -> bool,
    ) -> Result<Option<Version>> {
        if !r.versioned_mirror() {
            return Err(Error::Invalid(format!(
                "{} is no mirror that keeps versions (versions)",
                r.name
            )));
        }
        self.writable(r)?;
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        let l = self.lock(r.id);
        let g = l.lock().unwrap_or_else(|e| e.into_inner());
        let made = Made {
            release_checked: checked.to_vec(),
            ..Made::of(Origin::Sync { serial })
        };
        let v = self.commit_locked(
            r,
            base,
            root,
            summary,
            actor,
            false,
            None,
            None,
            &made,
            Some((ensure, recorded)),
            None,
        )?;
        drop(g);
        if v.is_some() {
            self.bump();
            self.prune(r)?;
        }
        Ok(v)
    }

    /// [`Engine::commit`] with the repository's lock held; `via`, a
    /// write through a group to its deploy member, guarded
    /// ([`group::Via`]): read with the lock held, checked in the
    /// transaction that writes the version. `provenance` and `made`'s
    /// origin and checks are written with the version
    /// ([`Version::provenance`], [`Version::origin`],
    /// [`Version::checks`]), and the versions of files it makes
    /// ([`crate::history`]), `made`'s versions those it names; the
    /// paths of its served tree that hold a blob they had not held
    /// ([`crate::seen`]); the names and the package versions it holds
    /// first (the names with its origin's kind, [`Engine::first_seen`]).
    /// It becomes the current version: the one before
    /// is replaced, and the rolling labels follow it; one `made` detaches
    /// is made on the version its label names instead, gets its own
    /// label, and changes none of that, nor the catalog. With `sync`
    /// (ensure, recorded), a versioned mirror's sync
    /// ([`Engine::commit_sync`]): the blobs it names are put back where
    /// missing, only the paths `recorded` takes are recorded, and it is
    /// written lean. `then`, what else is written with the version, in
    /// its transaction, last (a held change's end: [`Engine::release`]);
    /// not run where no version is written, nor for a sync.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_locked(
        &self,
        r: &RepoInfo,
        base: Option<i64>,
        root: Digest,
        summary: &str,
        actor: &str,
        force: bool,
        via: Option<&group::Via>,
        provenance: Option<&Value>,
        made: &Made,
        sync: Option<SyncWith<'_>>,
        then: Option<Then<'_>>,
    ) -> Result<Option<Version>> {
        // Re-read under the lock.
        let r = &{
            let now = self.repo(&r.name)?;
            if made_in(&now) != made_in(r) {
                return Err(Error::Conflict(format!(
                    "{} was deleted and made again meanwhile; compute the change again",
                    r.name
                )));
            }
            now
        };
        let ensure = sync.map(|(e, _)| e);
        let recorded = sync.map(|(_, r)| r);
        let sync = sync.is_some();
        if sync && !r.versioned_mirror() {
            return Err(Error::Conflict(format!(
                "{} keeps no versions now (versions)",
                r.name
            )));
        }
        let cur = self.current(r)?;
        // The version it is made on: the current one, or the one a
        // detached version's label names.
        let prev = match &made.detach {
            None => {
                if cur.as_ref().map(|v| v.seq) != base {
                    return Err(Error::Conflict(format!(
                        "{} changed meanwhile (now at version {}); compute the change again",
                        r.name,
                        cur.map(|v| v.seq).unwrap_or(0)
                    )));
                }
                cur.clone()
            }
            Some(d) => match self.labelled(r, &d.on)? {
                Some(v) if Some(v.seq) == base => Some(v),
                Some(v) => {
                    return Err(Error::Conflict(format!(
                        "label {} of {} names version {} now; compute the hotfix again",
                        d.on, r.name, v.seq
                    )));
                }
                None => {
                    return Err(Error::Conflict(format!(
                        "{} has no label {} now; compute the hotfix again",
                        r.name, d.on
                    )));
                }
            },
        };
        let prev_root = prev.as_ref().map(|v| v.root).unwrap_or_else(tree::empty);
        // A sync that leaves an empty tree makes no first version either.
        if !force && (prev.is_some() || sync) && prev_root == root {
            return Ok(None);
        }
        let store = r.store();
        let f = self.format(&r.format)?;
        // A number is never given twice: the next is beyond a detached
        // version too, and beyond those retention took (all of a mirror
        // that keeps no more versions, the last one included).
        let last: i64 = self.db.read(|c| {
            c.query_row(
                "SELECT max(last_seq, ifnull((SELECT max(seq) FROM versions WHERE repo = ?1), 0))
                 FROM repos WHERE id = ?1",
                [r.id],
                |x| x.get(0),
            )
        })?;
        let seq = last + 1;
        let created = now();
        let changes = match ensure.zip(recorded) {
            // Its tree objects were stored by the ingest, a moment ago:
            // only a collection without a grace period takes them first.
            // Its blobs may not all be there. Its change is read as it
            // goes, never held (a first version changes every file of
            // the tree): each blob put back where missing, and its paths
            // recorded a batch at a time before its version, so a large
            // first version holds the writer briefly at a time.
            Some((ensure, recorded)) => {
                if let Some(what) = self.objects.missing(&prev_root, &root, &|_| true)? {
                    return Err(Error::Conflict(format!(
                        "{}: the sync's tree names {what}, which garbage collection has removed since; sync again",
                        r.name
                    )));
                }
                let mut rows: Vec<(String, Digest)> = Vec::new();
                let write = |rows: &mut Vec<(String, Digest)>| -> Result<()> {
                    let batch: Vec<(&str, &Digest)> =
                        rows.iter().map(|(p, d)| (p.as_str(), d)).collect();
                    self.db
                        .write(|tx| crate::seen::record_paths(tx, r.id, seq, created, &batch))?;
                    rows.clear();
                    Ok(())
                };
                self.objects.diff_each(&prev_root, &root, &mut |c| {
                    let Some(Entry::Blob { sha256, .. }) = c.new else {
                        return Ok(());
                    };
                    if !store.has(&sha256) {
                        ensure(&c.path, &sha256)?;
                    }
                    if recorded(&c.path) {
                        rows.push((c.path, sha256));
                        if rows.len() >= crate::seen::BATCH {
                            write(&mut rows)?;
                        }
                    }
                    Ok(())
                })?;
                if !rows.is_empty() {
                    write(&mut rows)?;
                }
                // Nothing after reads a sync's change: it has no tree of
                // its own (`served`), and no catalog.
                Vec::new()
            }
            None => {
                // A plan computed before a garbage collection may name
                // what it has removed since (kept by no version, older
                // than its grace period). Collections remove nothing
                // while this commit runs: what is there stays.
                if let Some(what) = self.objects.missing(&prev_root, &root, &|d| store.has(d))? {
                    return Err(Error::Conflict(format!(
                        "{}: the change names {what}, which garbage collection has removed since; compute the change again",
                        r.name
                    )));
                }
                // And what its new files reference (an OCI manifest's
                // layers): a collection removes in rounds, so a manifest
                // still there may have lost its layers to an earlier
                // round.
                let changes = self.objects.diff(&prev_root, &root)?;
                for c in &changes {
                    let Some(e @ Entry::Blob { .. }) = &c.new else {
                        continue;
                    };
                    if let Some(d) = f.references(e, &store).into_iter().find(|d| !store.has(d)) {
                        return Err(Error::Conflict(format!(
                            "{}: the change names blob {d} ({} references it), which garbage collection has removed since; compute the change again",
                            r.name, c.path
                        )));
                    }
                }
                changes
            }
        };
        let signer = self
            .signer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // A mirror's version is served as its upstream made it.
        let view = if sync {
            None
        } else {
            // The keys that sign read once: every file agrees on them.
            let pinned = signer.pinned();
            // Its indexes leave out the package versions not available
            // now (hidden, quarantined), as their states say.
            let hidden: crate::format::Hidden = self.states(r.id)?.into_keys().collect();
            f.publish(&PublishCx {
                repo: r,
                store: &store,
                objects: &self.objects,
                root,
                seq,
                created,
                signer: pinned.as_deref().unwrap_or(signer.as_ref()),
                prev_view: prev.as_ref().and_then(|v| v.view),
                hidden: &hidden,
            })?
        };
        // A republish that publishes the same as now is no version.
        if let Some(c) = &prev
            && c.root == root
            && c.view == view
        {
            return Ok(None);
        }
        let guard = via.map(|v| self.guard_of(v, r)).transpose()?;
        let provenance = provenance.map(Value::to_string);
        let checks = made.checks.as_ref().map(Value::to_string);
        // What clients are served: where a format builds no tree of its
        // own, the state's changes are its.
        let prev_served = prev
            .as_ref()
            .map(Version::served)
            .unwrap_or_else(tree::empty);
        let served = match (prev.as_ref().and_then(|v| v.view), view) {
            (None, None) => None,
            _ => Some(self.objects.diff(&prev_served, &view.unwrap_or(root))?),
        };
        let id = self.db.write(|tx| {
            // With the writer held, so no delete comes between (one by
            // another process included): the repository is still the
            // one read, by name and id; a mirror's sync, one that still
            // keeps versions (a change of its settings does not wait for
            // the repository's lock).
            let there: Option<String> = tx
                .query_row(
                    "SELECT settings FROM repos WHERE id = ?1 AND name = ?2",
                    params![r.id, r.name],
                    |x| x.get(0),
                )
                .optional()?;
            let Some(settings) = there else {
                return Err(deleted(&r.name));
            };
            if sync {
                let settings: Value = serde_json::from_str(&settings).unwrap_or(Value::Null);
                if settings.get("versions") != Some(&Value::Bool(true)) {
                    return Err(Error::Conflict(format!(
                        "{} keeps no versions now (versions)",
                        r.name
                    )));
                }
            }
            let checks = checks.as_deref().map(|b| checks_row(tx, b)).transpose()?;
            let release_checked = (!made.release_checked.is_empty()).then(|| {
                let hex: Vec<String> = made.release_checked.iter().map(Digest::hex).collect();
                serde_json::to_string(&hex).expect("a list of strings encodes")
            });
            tx.execute(
                "INSERT INTO versions (repo, seq, root, view, parent, created, actor, summary,
                                       provenance, origin, checks, detached, release_checked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    r.id,
                    seq,
                    root,
                    view,
                    prev.as_ref().map(|v| v.id),
                    created,
                    actor,
                    summary,
                    provenance,
                    made.origin.json(),
                    checks,
                    made.detach.is_some(),
                    release_checked
                ],
            )?;
            let id = tx.last_insert_rowid();
            tx.execute(
                "UPDATE repos SET last_seq = max(last_seq, ?1) WHERE id = ?2",
                params![seq, r.id],
            )?;
            match &made.detach {
                None => {
                    tx.execute(
                        "UPDATE repos SET current = ?1 WHERE id = ?2",
                        params![id, r.id],
                    )?;
                    if let Some(c) = &cur {
                        tx.execute(
                            "UPDATE versions SET replaced = ?1 WHERE id = ?2",
                            params![created, c.id],
                        )?;
                    }
                    // In place, their rows kept: the new version's own
                    // event says where they went.
                    tx.execute(
                        "UPDATE labels SET version = ?1, created = ?2
                         WHERE repo = ?3 AND kind = 'rolling'",
                        params![id, created, r.id],
                    )?;
                }
                // Its label with it, or a version retention could take
                // at once.
                Some(d) => {
                    let taken = tx
                        .query_row(
                            "SELECT 1 FROM labels WHERE repo = ?1 AND name = ?2",
                            params![r.id, d.label],
                            |_| Ok(()),
                        )
                        .optional()?;
                    if taken.is_some() {
                        return Err(Error::Conflict(format!(
                            "{} already has a label {}",
                            r.name, d.label
                        )));
                    }
                    tx.execute(
                        "INSERT INTO labels (repo, name, version, created, actor, note, kind)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pinned')",
                        params![r.id, d.label, id, created, actor, d.note],
                    )?;
                }
            }
            // A mirror's catalog, names and files' versions are none of
            // its versions' (its packages are its received tree's), and
            // its paths are recorded already.
            if sync {
                return Ok::<_, Error>(id);
            }
            crate::seen::record(tx, r.id, seq, created, served.as_deref().unwrap_or(&changes))?;
            // The current version's alone: the files kept as versions,
            // and the catalog (what search, cleanup and downloads read).
            let current = made.detach.is_none();
            // Before the catalog rows go: a file kept as a version came
            // in when its row says.
            if current {
                crate::history::record(tx, r, &changes, &made.versions, created)?;
            }
            let mut del = tx.prepare_cached("DELETE FROM catalog WHERE repo = ?1 AND path = ?2")?;
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO catalog (repo, path, name, version, extra, sha256, size, added)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            // Every name it holds, from the first version that has it
            // on, and how it came in: a package removed, rolled back or
            // cleaned up away stays held (see the names table). An
            // upload of one that came in otherwise (an import, a
            // promotion) publishes it here, as its first upload would:
            // its format's proxies leave it to this repository.
            let mut held = tx.prepare_cached(if made.origin == Origin::Upload {
                "INSERT INTO names (repo, name, first, via) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (repo, name) DO UPDATE SET via = 'upload'
                 WHERE via NOT IN ('upload', 'claim')"
            } else {
                "INSERT OR IGNORE INTO names (repo, name, first, via) VALUES (?1, ?2, ?3, ?4)"
            })?;
            // Every package version it holds, from the first version
            // that has it on (a yank or a removal keeps the time).
            let mut first = tx.prepare_cached(
                "INSERT OR IGNORE INTO first_seen (repo, name, version, at, since)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
            )?;
            let via = made.origin.kind();
            // Written through a group: guarded by the package of any
            // file of it, before any package's row is written.
            if let Some(g) = &guard {
                for c in &changes {
                    if let Some(e) = &c.new
                        && let Some(name) = f.package_of(&c.path, e)
                        && let Some(key) = f.name_key(&name).filter(|k| !k.is_empty())
                    {
                        g.check(tx, r.id, &name, &key, f.as_ref())?;
                    }
                }
            }
            // Who may replace, publish a new name, move a tag (its
            // settings), before anything of it is written.
            crate::protect::check_commit(tx, r, f.as_ref(), made, &changes)?;
            for c in &changes {
                if current {
                    del.execute(params![r.id, c.path])?;
                }
                if let Some(e) = &c.new
                    && let Some(it) = f.catalog(&c.path, e)
                {
                    let (sha, size) = match e {
                        Entry::Blob { sha256, size, .. } => (Some(*sha256), *size as i64),
                        _ => (None, 0),
                    };
                    if current {
                        ins.execute(params![
                            r.id, c.path, it.name, it.version, it.extra, sha, size, created
                        ])?;
                    }
                    if let Some(key) = f.name_key(&it.name).filter(|k| !k.is_empty()) {
                        held.execute(params![r.id, key, created, via])?;
                    }
                    first.execute(params![r.id, it.name, it.version, created])?;
                }
            }
            // A hosted repository's package whose last version a cleanup
            // or a removal took: its first sights go with it.
            if current
                && r.kind == Kind::Hosted
                && matches!(made.origin, Origin::Cleanup | Origin::Change)
            {
                let gone: BTreeSet<String> = changes
                    .iter()
                    .filter_map(|c| f.catalog(&c.path, c.old.as_ref()?))
                    .map(|it| it.name)
                    .collect();
                let mut left =
                    tx.prepare_cached("SELECT 1 FROM catalog WHERE repo = ?1 AND name = ?2")?;
                let mut forget =
                    tx.prepare_cached("DELETE FROM first_seen WHERE repo = ?1 AND name = ?2")?;
                for name in gone {
                    if !left.exists(params![r.id, name])? {
                        forget.execute(params![r.id, name])?;
                    }
                }
            }
            if let Some(then) = then {
                then(tx)?;
            }
            Ok::<_, Error>(id)
        })?;
        Ok(self.versions_where(r.id, "v.id = ?2", id)?.pop())
    }

    /// Computes a change without applying it. `f` edits the current tree
    /// and returns a summary.
    pub fn preview<'a>(
        &self,
        name: &str,
        actor: impl Into<Actor<'a>>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
    ) -> Result<Plan> {
        let actor = actor.into();
        self.preview_of(&self.repo(name)?, actor, f)
    }

    /// [`Engine::preview`] of repository `r` as read.
    pub(crate) fn preview_of(
        &self,
        r: &RepoInfo,
        actor: Actor<'_>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
    ) -> Result<Plan> {
        if !r.kind.versioned() {
            return Err(Error::Invalid(format!(
                "{} is a {}: it cannot be changed",
                r.name,
                r.kind.as_str()
            )));
        }
        let cur = self.current(r)?;
        self.plan_on(r, cur, actor, f, None)
    }

    /// The plan of the change `f` makes to version `on` of repository
    /// `r` (none: to the empty tree); with `detach`, of a version made
    /// beside the current one ([`Engine::plan_hotfix`]), whose origin is
    /// a hotfix (where `f` promoted, from what it took).
    fn plan_on(
        &self,
        r: &RepoInfo,
        on: Option<Version>,
        actor: Actor<'_>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
        detach: Option<Detach>,
    ) -> Result<Plan> {
        let base = on.as_ref().map(|v| v.seq);
        let root = on.as_ref().map_or_else(tree::empty, |v| v.root);
        let store = r.store();
        let mut edit = Edit::new(&self.objects, root);
        let summary = f(
            &Cx {
                repo: r,
                store: &store,
                actor: actor.name,
            },
            &mut edit,
        )?;
        let versions = edit.take_versions();
        let if_none = edit.take_if_none();
        let mut origin = edit.take_origin();
        if let (Some(d), Some(seq)) = (&detach, base) {
            let (repo, from) = match origin {
                Origin::Promote { repo, version } => (repo, version),
                _ => (None, None),
            };
            origin = Origin::Hotfix {
                label: d.on.clone(),
                version: seq,
                repo,
                from,
            };
        }
        let mut new = edit.finish()?;
        let mut changes = self.objects.diff(&root, &new)?;
        let mut summary = summary;
        // A tag its immutable_tags name: a cleanup keeps it; a rollback
        // or an import job by an admin of the repository, or a dump's
        // import, may move it, and says so; a writer's rollback is
        // refused here, naming the tags, a writer's import job as it is
        // committed ([`crate::protect::check_commit`]).
        let fmt = self.format(&r.format)?.clone();
        let moved: Vec<(String, Change)> =
            crate::protect::immutable_moved(r, fmt.as_ref(), &changes)
                .into_iter()
                .map(|(t, c)| (t, c.clone()))
                .collect();
        if !moved.is_empty() {
            let tags: Vec<&str> = moved.iter().map(|(t, _)| t.as_str()).collect();
            match origin {
                Origin::Cleanup => {
                    let mut e = Edit::new(&self.objects, new);
                    for (_, c) in &moved {
                        if let Some(old) = &c.old {
                            e.put(&c.path, old.clone())?;
                        }
                    }
                    new = e.finish()?;
                    changes = self.objects.diff(&root, &new)?;
                    summary = format!("{summary}; kept immutable tags {}", tags.join(", "));
                }
                Origin::Rollback { .. } if !actor.admin => {
                    return Err(crate::protect::moves_refused(r, &origin, &tags));
                }
                Origin::Rollback { .. } | Origin::Import { .. } => {
                    summary.push_str(&crate::protect::moved_note(&tags));
                }
                _ => {}
            }
        }
        let mut warnings = dangling(&self.objects, &root, &new, &changes)?;
        let base_checks = match &on {
            Some(v) if !changes.is_empty() => self.checks_of(v.id)?,
            _ => None,
        };
        let checks = self.checked(
            r,
            (root, base_checks.as_ref()),
            new,
            &changes,
            (&origin, actor),
            &mut warnings,
        )?;
        Ok(Plan {
            repo: r.name.clone(),
            base,
            root: new,
            summary,
            changes,
            warnings,
            made_in: made_in(r),
            made: Made {
                origin,
                versions,
                checks,
                detach,
                release_checked: Vec::new(),
                admin: actor.admin,
                if_none,
            },
        })
    }

    /// The version label `label` of repository `r` names, if it has
    /// that label.
    fn labelled(&self, r: &RepoInfo, label: &str) -> Result<Option<Version>> {
        let id: Option<i64> = self.db.read(|c| {
            c.query_row(
                "SELECT version FROM labels WHERE repo = ?1 AND name = ?2",
                params![r.id, label],
                |x| x.get(0),
            )
            .optional()
        })?;
        Ok(match id {
            Some(id) => self.versions_where(r.id, "v.id = ?2", id)?.pop(),
            None => None,
        })
    }

    /// Plans a hotfix of repository `name`: the change `f` makes to the
    /// version label `on` names, applied as a version beside the current
    /// one (detached: never current, the current one and the rolling
    /// labels left as they are) that gets label `label`, pinned, with
    /// `note`. `label` is held to the rules of a label set by hand: a
    /// name it has not, a note where `label_note_required`, not on
    /// `label_path` after its first (that names another label's
    /// version).
    pub fn plan_hotfix<'a>(
        &self,
        name: &str,
        on: &str,
        label: &str,
        note: &str,
        actor: impl Into<Actor<'a>>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
    ) -> Result<Plan> {
        let actor = actor.into();
        let r = self.repo(name)?;
        if !r.kind.versioned() {
            return Err(Error::Invalid(format!(
                "{} is a {}: it has no versions",
                r.name,
                r.kind.as_str()
            )));
        }
        check_label(label)?;
        if r.settings.get("label_note_required") == Some(&Value::Bool(true))
            && note.trim().is_empty()
        {
            return Err(Error::Invalid(format!(
                "{name} needs a note with each label set (label_note_required)"
            )));
        }
        let path = r.setting_list("label_path");
        if let Some(i) = path.iter().position(|l| l == label)
            && i > 0
        {
            return Err(Error::Conflict(format!(
                "label {label} follows {} on {name}'s label_path ({}): a hotfix's version is a new one",
                path[i - 1],
                path.join(",")
            )));
        }
        if self.labelled(&r, label)?.is_some() {
            return Err(Error::Conflict(format!(
                "{name} already has a label {label}"
            )));
        }
        let v = self
            .labelled(&r, on)?
            .ok_or_else(|| Error::NotFound(format!("{name} has no label {on}")))?;
        let seq = v.seq;
        let detach = Detach {
            on: on.to_string(),
            label: label.to_string(),
            note: note.to_string(),
        };
        let mut plan = self.plan_on(&r, Some(v), actor, f, Some(detach))?;
        // A promote's summary keeps its source last, where the server
        // finds it (and names it only to who may read it).
        let said = format!("hotfix {label} on {on} (version {seq})");
        plan.summary = match crate::promoted_from(&plan.summary) {
            Some((at, _)) => format!("{} as {said}{}", &plan.summary[..at], &plan.summary[at..]),
            None => format!("{said}: {}", plan.summary),
        };
        Ok(plan)
    }

    /// What the checks of repository `r`'s format find of `new`, the
    /// tree a change from `base` (its tree, and what its checks found)
    /// makes, `changes`, as `by` may read the repositories they read:
    /// kept with the version it makes. The problems it adds are added
    /// to `warnings`; where its settings say they refuse it, a conflict,
    /// unless it is an import, a rollback or a cleanup (`origin`: what
    /// takes in or goes back to what was, and what removes), whose
    /// version keeps what was found. Nothing where it changes nothing.
    fn checked(
        &self,
        r: &RepoInfo,
        base: (Digest, Option<&Value>),
        new: Digest,
        changes: &[Change],
        (origin, by): (&Origin, Actor<'_>),
        warnings: &mut Vec<String>,
    ) -> Result<Option<Value>> {
        if changes.is_empty() {
            return Ok(None);
        }
        let f = self.format(&r.format)?;
        let cx = crate::format::CheckCx {
            engine: self,
            repo: r,
            base: base.0,
            base_checks: base.1,
            root: new,
            changes,
            reads: by.reads,
        };
        let Some(c) = f.check(&cx)? else {
            return Ok(None);
        };
        if let Some(why) = c.refuse
            && !matches!(
                origin,
                Origin::Import { .. } | Origin::Rollback { .. } | Origin::Cleanup
            )
        {
            return Err(Error::Conflict(why));
        }
        warnings.extend(c.warnings);
        Ok(Some(c.found))
    }

    /// Repository `r` as it is now (its current version and settings),
    /// while it is the one its caller found: the repository of its name
    /// with its id, which the engine gives no other while it runs. Once
    /// that one is deleted, [`Error::Deleted`], though one was made
    /// again under the name: the caller's right was to the deleted one,
    /// and of the new one it learns nothing.
    pub(crate) fn still(&self, r: &RepoInfo) -> Result<RepoInfo> {
        match self.repo(&r.name) {
            Ok(now) if now.id == r.id => Ok(now),
            Ok(_) | Err(Error::NotFound(_)) => Err(deleted(&r.name)),
            Err(e) => Err(e),
        }
    }

    /// Runs `f` while repository `r`, as its caller found it, is there,
    /// holding its lock, which a delete takes: what `f` records of a
    /// change made in `r` comes before `r`'s delete, never after one made
    /// again under its name. Once `r` is deleted, `f` is not run
    /// ([`Error::Deleted`]).
    pub fn while_there<T>(&self, r: &RepoInfo, f: impl FnOnce() -> T) -> Result<T> {
        let l = self.lock(r.id);
        let _g = l.lock().unwrap_or_else(|e| e.into_inner());
        self.still(r)?;
        Ok(f())
    }

    /// Applies a plan, if the repository has not changed since, as
    /// `actor`: its checks, the rules of what it puts (`replace`,
    /// `publish_rules`) and the immutable tags a rollback moves, read
    /// whether the applier administers the repository now, not who made
    /// the plan. The summary of a rollback or an import names the
    /// immutable tags it moves as the repository's settings are now.
    pub fn apply<'a>(&self, plan: &Plan, actor: impl Into<Actor<'a>>) -> Result<Outcome> {
        let by = actor.into();
        let actor = by.name;
        let r = self.repo(&plan.repo)?;
        if made_in(&r) != plan.made_in {
            return Err(Error::Conflict(format!(
                "{} was deleted and made again since the change was computed; compute it again",
                plan.repo
            )));
        }
        // A rollback that moves immutable tags is an admin's, as the
        // repository's settings are now: the one who made it may not be
        // one any more, and one who applies it may not be. What it moves
        // is said as they are now too: its plan, made before the tags
        // were immutable, may name none.
        let mut summary = plan.summary.clone();
        if matches!(
            plan.made.origin,
            Origin::Rollback { .. } | Origin::Import { .. }
        ) {
            let f = self.format(&r.format)?;
            let moved = crate::protect::immutable_moved(&r, f.as_ref(), &plan.changes);
            let tags: Vec<&str> = moved.iter().map(|(t, _)| t.as_str()).collect();
            if !tags.is_empty() && !by.admin && matches!(plan.made.origin, Origin::Rollback { .. })
            {
                return Err(crate::protect::moves_refused(&r, &plan.made.origin, &tags));
            }
            summary = crate::protect::with_moved_note(&plan.summary, &tags);
        }
        let mut warnings = plan.warnings.clone();
        let mut made = plan.made.clone();
        made.admin = by.admin;
        // Its blobs, kept while it is checked, until it is committed.
        let mut _named = None;
        // A client's upload (a hotfix of uploaded files), checked with
        // no lock held as a change of one is.
        if let Some((gate, input)) =
            self.gate_of(&r, &plan.made.origin, &plan.changes, &plan.root)?
        {
            let f = self.format(&r.format)?.clone();
            _named = {
                let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
                Some(self.name_checked(&r, f.as_ref(), &plan.changes, plan.root))
            };
            let items = crate::gate::items_of(f.as_ref(), &plan.changes);
            let files = GateInput::files(input.as_ref(), &plan.changes);
            let judged = gate.check(&r, &items, files, by)?;
            match judged.verdict {
                Verdict::Reject => return Err(crate::gate::refusal(&judged.message)),
                // Its label is made with it: it cannot wait for a review.
                Verdict::Quarantine if made.detach.is_some() => {
                    return Err(Error::Conflict(format!(
                        "a hotfix is not held for review, so it is refused: {}",
                        judged.message
                    )));
                }
                Verdict::Quarantine => {
                    self.protected(&r, &made, &plan.changes)?;
                    let held = GateInput::held(input.as_ref(), &plan.changes);
                    return self.held_back(
                        &r,
                        (plan.base, &held, &items),
                        (actor, &made, None, None),
                        &plan.summary,
                        &plan.warnings,
                        (gate.as_ref(), &judged),
                    );
                }
                Verdict::Warn => {
                    warn_checks(&mut made.checks, &judged);
                    warnings.extend(judged.warnings.iter().cloned());
                }
                Verdict::Pass => {}
            }
        }
        let added = self.quota_gate(&r, &made.origin, &plan.changes, &mut warnings)?;
        let v = self.commit(&r, plan.base, plan.root, &summary, actor, false, &made)?;
        if v.is_some() {
            self.quota_committed(&r, added);
        }
        Ok(Outcome {
            version: v,
            summary,
            changes: plan.changes.clone(),
            warnings,
            held: None,
        })
    }

    /// Computes and applies a change at once, holding the repository's
    /// lock throughout, so concurrent changes (parallel uploads) queue
    /// instead of conflicting. `r` is the repository as its caller found
    /// it (a request, before it read an upload's body): once that one is
    /// deleted, the change is refused ([`Error::Deleted`]), and lands in
    /// no other made again under its name meanwhile.
    pub fn change<'a>(
        &self,
        r: &RepoInfo,
        actor: impl Into<Actor<'a>>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
    ) -> Result<Outcome> {
        let actor = actor.into();
        self.change_via(r, actor, None, None, f)
    }

    /// [`Engine::change`], of a write made through a group to its
    /// deploy member `r` where `via` says so: guarded as it is committed
    /// ([`group::Via`]), refused ([`Error::Conflict`]) where it takes a
    /// name the group has from another member. The version it makes
    /// keeps `provenance`, where a deploy came from
    /// ([`Version::provenance`]).
    pub fn change_via<'a>(
        &self,
        r: &RepoInfo,
        actor: impl Into<Actor<'a>>,
        via: Option<&group::Via>,
        provenance: Option<&Value>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
    ) -> Result<Outcome> {
        let actor = actor.into();
        if !r.kind.versioned() {
            return Err(Error::Invalid(format!(
                "{} is a {}: it cannot be changed",
                r.name,
                r.kind.as_str()
            )));
        }
        self.writable(r)?;
        // What its checks read of other repositories (a deb one's
        // deps_from indexes), read before the locks: the check under
        // them, of the tree the change makes there, finds it read.
        self.format(&r.format)?.ready_check(self, r);
        let gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        let l = self.lock(r.id);
        let g = l.lock().unwrap_or_else(|e| e.into_inner());
        // Read again under the lock, which a delete takes: its current
        // version, the changes queued before this one made.
        let r = &self.still(r)?;
        let mut p = self.preview_of(r, actor, f)?;
        // A client's upload where the repository checks one: checked
        // with no lock held, then committed as the gate says.
        if let Some((gate, input)) = self.gate_of(r, &p.made.origin, &p.changes, &p.root)? {
            // Its blobs, uploaded a moment ago, are kept while it is
            // checked: named before the collection's lock is let go.
            let f = self.format(&r.format)?.clone();
            let named = self.name_checked(r, f.as_ref(), &p.changes, p.root);
            drop(g);
            drop(gc);
            let gate = (gate.as_ref(), input.as_ref());
            return self.gated(r, p, gate, actor, via, provenance, named);
        }
        let added = self.quota_gate(r, &p.made.origin, &p.changes, &mut p.warnings)?;
        let v = self.commit_locked(
            r, p.base, p.root, &p.summary, actor.name, false, via, provenance, &p.made, None, None,
        )?;
        if v.is_some() {
            self.quota_committed(r, added);
        }
        drop(g);
        drop(gc);
        if v.is_some() {
            self.bump();
            self.prune(r)?;
        }
        Ok(Outcome {
            version: v,
            summary: p.summary,
            changes: p.changes,
            warnings: p.warnings,
            held: None,
        })
    }

    /// Lane s (P11a): change `f` of repository `r` by `actor`, through
    /// group `via`, run as [`Engine::change_via`] runs it, up to its
    /// commit, and committed nowhere: the format's parse and its checks
    /// (its plan), the checks before publishing that change nothing
    /// ([`crate::gate::Gate::dry_check`]: no hook is called), the quota,
    /// what the commit refuses (immutable tags, publish_rules, what is
    /// replaced, a group's names). Refused as the change would be; no
    /// version, no row, no held change. The tree objects its plan made
    /// are kept by nothing, as an upload's bytes are: a collection
    /// removes them.
    pub fn dry_run<'a>(
        &self,
        r: &RepoInfo,
        actor: impl Into<Actor<'a>>,
        via: Option<&group::Via>,
        f: impl FnOnce(&Cx, &mut Edit) -> Result<String>,
    ) -> Result<DryRun> {
        let actor = actor.into();
        if !r.kind.versioned() {
            return Err(Error::Invalid(format!(
                "{} is a {}: it cannot be changed",
                r.name,
                r.kind.as_str()
            )));
        }
        self.writable(r)?;
        self.format(&r.format)?.ready_check(self, r);
        let fmt = self.format(&r.format)?.clone();
        let (mut p, gate) = {
            let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
            let l = self.lock(r.id);
            let _g = l.lock().unwrap_or_else(|e| e.into_inner());
            let r = &self.still(r)?;
            let p = self.preview_of(r, actor, f)?;
            let gate = self.gate_of(r, &p.made.origin, &p.changes, &p.root)?;
            (p, gate)
        };
        // The checks first, with no lock held, as a change's are.
        let judged = match gate {
            Some((gate, input)) => {
                let items = crate::gate::items_of(fmt.as_ref(), &p.changes);
                let files = GateInput::files(input.as_ref(), &p.changes);
                Some(gate.dry_check(r, &items, files, actor)?)
            }
            None => None,
        };
        if let Some(j) = &judged {
            match j.verdict {
                Verdict::Reject => return Err(crate::gate::refusal(&j.message)),
                Verdict::Warn => p.warnings.extend(j.warnings.iter().cloned()),
                Verdict::Pass | Verdict::Quarantine => {}
            }
        }
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        let l = self.lock(r.id);
        let _g = l.lock().unwrap_or_else(|e| e.into_inner());
        let r = &self.still(r)?;
        // As a change goes on: one held is checked as it is held (no
        // quota: nothing is added yet), else as its commit checks it.
        if judged
            .as_ref()
            .is_some_and(|j| j.verdict == Verdict::Quarantine)
        {
            self.protected(r, &p.made, &p.changes)?;
            if let Some(v) = via {
                self.guarded(r, v, &p.changes, fmt.as_ref())?;
            }
        } else {
            self.quota_gate(r, &p.made.origin, &p.changes, &mut p.warnings)?;
            if let Some(v) = via {
                self.guarded(r, v, &p.changes, fmt.as_ref())?;
            }
            self.protected(r, &p.made, &p.changes)?;
        }
        Ok(DryRun {
            summary: p.summary,
            changes: p.changes,
            warnings: p.warnings,
            judged,
        })
    }

    /// The rest of change `p` of repository `r` that `gate` checks
    /// ([`crate::gate`]), with what its format says it reads and holds
    /// (`input`), previewed under the locks, which are not held now:
    /// checked, then refused, held back, or committed on the tree as it
    /// is then, as the gate says. A write through a group is guarded
    /// before it is held, and again as it is released.
    #[allow(clippy::too_many_arguments)]
    fn gated(
        &self,
        r: &RepoInfo,
        p: Plan,
        (gate, input): (&dyn crate::gate::Gate, Option<&GateInput>),
        actor: Actor<'_>,
        via: Option<&group::Via>,
        provenance: Option<&Value>,
        _named: crate::gate::Checking<'_>,
    ) -> Result<Outcome> {
        let f = self.format(&r.format)?.clone();
        let items = crate::gate::items_of(f.as_ref(), &p.changes);
        let files = GateInput::files(input, &p.changes);
        let judged = gate.check(r, &items, files, actor)?;
        match judged.verdict {
            Verdict::Reject => return Err(crate::gate::refusal(&judged.message)),
            Verdict::Quarantine => {
                self.protected(r, &p.made, &p.changes)?;
                if let Some(v) = via {
                    self.guarded(r, v, &p.changes, f.as_ref())?;
                }
                let held = GateInput::held(input, &p.changes);
                return self.held_back(
                    r,
                    (p.base, &held, &items),
                    (
                        actor.name,
                        &p.made,
                        provenance,
                        via.map(|v| v.group.name.as_str()),
                    ),
                    &p.summary,
                    &p.warnings,
                    (gate, &judged),
                );
            }
            Verdict::Pass | Verdict::Warn => {}
        }
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        let l = self.lock(r.id);
        let g = l.lock().unwrap_or_else(|e| e.into_inner());
        let r = &self.still(r)?;
        let mut p = self.again(r, p, actor, f.as_ref())?;
        if judged.verdict == Verdict::Warn {
            warn_checks(&mut p.made.checks, &judged);
            p.warnings.extend(judged.warnings.iter().cloned());
        }
        let added = self.quota_gate(r, &p.made.origin, &p.changes, &mut p.warnings)?;
        let v = self.commit_locked(
            r, p.base, p.root, &p.summary, actor.name, false, via, provenance, &p.made, None, None,
        )?;
        if v.is_some() {
            self.quota_committed(r, added);
        }
        drop(g);
        if v.is_some() {
            self.bump();
            self.prune(r)?;
        }
        Ok(Outcome {
            version: v,
            summary: p.summary,
            changes: p.changes,
            warnings: p.warnings,
            held: None,
        })
    }

    /// Plan `p` of repository `r` (read under its lock, which is held)
    /// on its tree as it is now: `p` itself where `r` is still at its
    /// base; else its changes put again on the current tree
    /// ([`crate::held::reapply`]: any path but a pointer changed since
    /// a conflict), with what it makes besides its tree, and checked
    /// again. A pointer (a tag, a link) moved since is moved again by
    /// the upload, as one made now moves it: of two uploads checked at
    /// once, the later moves it last (a held change's release, later and
    /// by another, leaves it). A path the upload put only because
    /// nothing was there ([`Edit::put_if_none`]: npm's first `latest`)
    /// is left to what another change put there since, as an upload
    /// made now would leave it.
    fn again(&self, r: &RepoInfo, p: Plan, actor: Actor<'_>, f: &dyn Format) -> Result<Plan> {
        let cur = self.current(r)?;
        if cur.as_ref().map(|v| v.seq) == p.base {
            return Ok(p);
        }
        let pointer = crate::held::pointers(f, &p.changes);
        let (origin, versions) = (p.made.origin.clone(), p.made.versions.clone());
        let if_none = &p.made.if_none;
        let summary = p.summary.clone();
        let edit = |_: &Cx, e: &mut Edit| {
            e.set_origin(origin);
            for (path, entry) in versions {
                e.add_version(&path, entry);
            }
            let mut rest = Vec::with_capacity(p.changes.len());
            let mut said = summary;
            for c in &p.changes {
                if if_none.contains(&c.path)
                    && e.get(&c.path)?.is_some_and(|x| Some(&x) != c.new.as_ref())
                {
                    // Left as another change put it: not said done.
                    said = f.summary_without(&said, &c.path);
                    continue;
                }
                if pointer(&c.path) {
                    let now = e.get(&c.path)?;
                    if now != c.old && now != c.new {
                        match &c.new {
                            Some(x) => e.put(&c.path, x.clone())?,
                            None => {
                                e.remove(&c.path)?;
                            }
                        }
                        continue;
                    }
                }
                rest.push(c.clone());
            }
            crate::held::reapply(e, &rest, &pointer).map_err(|e| match e {
                Error::Conflict(why) => Error::Conflict(format!(
                    "{}: {}",
                    r.name,
                    why.replace(
                        "changed since the change was held",
                        "changed while the upload was checked"
                    )
                )),
                e => e,
            })?;
            Ok(said)
        };
        self.plan_on(r, cur, actor, edit, None)
    }

    /// Holds change (`base`, `changes`, `items`) of repository `r` back
    /// for review, made by (`actor`, as `made` says: its origin, whether
    /// it administers `r`; `provenance`, through group `via`), as
    /// `gate` `judged` it ([`Engine::hold`]): it goes
    /// after the repository's `held_days`. The group is kept with its
    /// verdicts ([`crate::held::Held::via`]), so its release is guarded
    /// as the write was. The outcome says it is held, why first. A
    /// change held already that puts the same (a client's push again
    /// while it waits) is answered instead, added and told of once
    /// ([`Engine::hold_once`]).
    #[allow(clippy::type_complexity)]
    fn held_back(
        &self,
        r: &RepoInfo,
        (base, changes, items): (Option<i64>, &[Change], &[(String, String)]),
        (actor, made, provenance, via): (&str, &Made, Option<&Value>, Option<&str>),
        summary: &str,
        warnings: &[String],
        (gate, judged): (&dyn crate::gate::Gate, &crate::gate::Judged),
    ) -> Result<Outcome> {
        let expires = now() + crate::gate::held_days(r) * 86_400;
        let mut verdicts = judged.verdicts();
        if let (Some(g), Some(o)) = (via, verdicts.as_object_mut()) {
            o.insert("via".into(), Value::String(g.to_string()));
        }
        let maker = Actor {
            name: actor,
            reads: None,
            admin: made.admin,
        };
        // Lane s (P10c): its bytes count as it is held, refused past a
        // quota that refuses as a commit's are, not at the next measure.
        let mut more = Vec::new();
        let bytes = self.quota_hold(r, &made.origin, changes, &mut more)?;
        let (id, added) = self.hold_once(
            r.id,
            base,
            changes,
            items,
            maker,
            &made.origin,
            provenance,
            &verdicts,
            summary,
            Some(expires),
        )?;
        if added {
            self.quota_committed(r, bytes);
            gate.held(r, id, actor, judged);
        }
        let mut said = vec![format!("{HELD_FOR_REVIEW}{}", judged.message)];
        said.extend(warnings.iter().cloned());
        said.extend(more);
        Ok(Outcome {
            version: None,
            summary: summary.to_string(),
            changes: changes.to_vec(),
            warnings: said,
            held: Some(id),
        })
    }

    /// Refuses ([`Error::Conflict`]) `changes` of `r`, made as `made`
    /// says, where its settings refuse their commit now, as that commit
    /// would ([`crate::protect::check_commit`]): a change about to be
    /// held for review is refused as it would be unheld, never held to
    /// be refused as it is released.
    fn protected(&self, r: &RepoInfo, made: &Made, changes: &[Change]) -> Result<()> {
        let f = self.format(&r.format)?;
        self.db
            .read(|c| crate::protect::check_commit(c, r, f.as_ref(), made, changes))
    }

    /// Refuses ([`Error::Conflict`]) `changes` of `r` written through a
    /// group (`via`) where they take a name the group has from another
    /// member, as their commit would.
    fn guarded(
        &self,
        r: &RepoInfo,
        via: &group::Via,
        changes: &[Change],
        f: &dyn Format,
    ) -> Result<()> {
        let guard = self.guard_of(via, r)?;
        self.db.write(|tx| {
            for c in changes {
                if let Some(e) = &c.new
                    && let Some(name) = f.package_of(&c.path, e)
                    && let Some(key) = f.name_key(&name).filter(|k| !k.is_empty())
                {
                    guard.check(tx, r.id, &name, &key, f)?;
                }
            }
            Ok::<_, Error>(())
        })
    }

    /// Plans (or, with `apply`, applies) a format operation.
    pub fn op<'a>(
        &self,
        name: &str,
        op: &str,
        params: &Value,
        actor: impl Into<Actor<'a>>,
        apply: bool,
    ) -> Result<(Plan, Option<Outcome>)> {
        let actor = actor.into();
        let r = self.repo(name)?;
        let f = self.format(&r.format)?.clone();
        if let Some(spec) = f.ops().into_iter().find(|o| o.name == op) {
            settings::check_params(&format!("the operation {op}"), &spec.params, &[], params)?;
        }
        if apply {
            let out = self.change(&r, actor, |cx, e| f.op(cx, op, params, e))?;
            let plan = Plan {
                repo: name.to_string(),
                base: None,
                root: out
                    .version
                    .as_ref()
                    .map(|v| v.root)
                    .unwrap_or_else(tree::empty),
                summary: out.summary.clone(),
                changes: out.changes.clone(),
                warnings: out.warnings.clone(),
                made_in: made_in(&r),
                made: Made::of(Origin::Change),
            };
            return Ok((plan, Some(out)));
        }
        let plan = self.preview(name, actor, |cx, e| f.op(cx, op, params, e))?;
        Ok((plan, None))
    }

    /// Takes in a file already in the store of repository `r`, as its
    /// caller found it (see [`Engine::change`]).
    pub fn upload<'a>(
        &self,
        r: &RepoInfo,
        up: &Upload,
        params: &Value,
        actor: impl Into<Actor<'a>>,
    ) -> Result<Outcome> {
        let actor = actor.into();
        let f = self.format(&r.format)?.clone();
        self.change(r, actor, |cx, e| {
            e.set_origin(Origin::Upload);
            f.ingest(cx, up, params, e)
        })
    }

    /// Checks a client's upload parameters to repository `r`, as its
    /// caller found it: the format's upload fields and the file's name
    /// (its own protocols pass it others); those under its
    /// [`Format::upload_prefixes`] are the format's to check.
    pub fn check_upload(&self, r: &RepoInfo, params: &Value) -> Result<()> {
        let r = self.still(r)?;
        let f = self.format(&r.format)?;
        let (_, root) = self.current_root(&r)?;
        let prefixes = f.upload_prefixes();
        let mut params = params.clone();
        if let Value::Object(m) = &mut params {
            m.retain(|k, _| !prefixes.iter().any(|p| k.starts_with(p)));
        }
        settings::check_params(
            "an upload",
            &f.upload_fields(&self.objects, &root),
            &["filename"],
            &params,
        )
    }

    /// Plans removing paths (whole subtrees for directories).
    pub fn plan_remove<'a>(
        &self,
        name: &str,
        paths: &[String],
        actor: impl Into<Actor<'a>>,
    ) -> Result<Plan> {
        let actor = actor.into();
        self.preview(name, actor, |_, e| {
            let mut n = 0;
            for p in paths {
                if e.remove(p)? {
                    n += 1;
                } else {
                    return Err(Error::NotFound(format!("{name} has no {p}")));
                }
            }
            Ok(format!("removed {n} path(s)"))
        })
    }

    /// Plans going back to version `seq`: a new version with its state.
    pub fn plan_rollback<'a>(
        &self,
        name: &str,
        seq: i64,
        actor: impl Into<Actor<'a>>,
    ) -> Result<Plan> {
        let actor = actor.into();
        let v = self.version(name, seq)?;
        self.preview(name, actor, |_, e| {
            e.set_origin(Origin::Rollback { version: seq });
            // Replace everything: the old root as the new one.
            for (n, _) in e.list("")? {
                e.remove(&n)?;
            }
            if let Some(t) = e.objects().dir(&v.root, "")? {
                for (n, entry) in t.iter() {
                    e.put(n, entry.clone())?;
                }
            }
            Ok(format!("rollback to version {seq}"))
        })
    }

    /// Republishes the current state (after a key or settings change).
    /// A version written between the read of the current one and the
    /// commit is no reason to fail: what is published again is read
    /// again, a few times.
    pub fn republish(&self, name: &str, actor: &str) -> Result<Option<Version>> {
        self.republish_with(name, actor, "republished")
    }

    /// [`Engine::republish`], the version's summary `summary` (why it
    /// was published again: "hide hello 1.0.0"). None where what is
    /// published is the same as now (a format that builds its indexes
    /// per request, whose versions hold its state tree alone).
    pub fn republish_with(
        &self,
        name: &str,
        actor: &str,
        summary: &str,
    ) -> Result<Option<Version>> {
        let mut r = self.repo(name)?;
        let mut tries = 0;
        loop {
            // The same tree: what its checks found stays true of it.
            let cur = self.current(&r)?;
            let (base, root) = match &cur {
                Some(v) => (Some(v.seq), v.root),
                None => (None, tree::empty()),
            };
            let made = Made {
                checks: cur
                    .as_ref()
                    .map(|v| self.checks_of(v.id))
                    .transpose()?
                    .flatten(),
                ..Made::of(Origin::Republish)
            };
            let res = self.commit(&r, base, root, summary, actor, true, &made);
            if !matches!(res, Err(Error::Conflict(_))) || tries == 3 {
                return res;
            }
            // Read again: the same repository (not one made again under
            // its name), at another version.
            let now = self.repo(name)?;
            if now.id != r.id || now.current == r.current {
                return res;
            }
            r = now;
            tries += 1;
        }
    }

    /// Plans copying `paths` of `from` (at version `seq`, or its current
    /// one) into `to` at the same paths ([`Engine::copy_paths`]).
    pub fn plan_promote<'a>(
        &self,
        from: &str,
        seq: Option<i64>,
        paths: &[String],
        to: &str,
        actor: impl Into<Actor<'a>>,
    ) -> Result<Plan> {
        let actor = actor.into();
        let dst = self.repo(to)?;
        self.preview(to, actor, |_, e| self.copy_paths(e, from, seq, paths, &dst))
    }

    /// Copies `paths` of repository `from` (at version `seq`, or its
    /// current one) into `e`, a change of repository `to` of the same
    /// format, at the same paths (their bytes into `to`'s storage where
    /// it is another), the version it makes a promote's; its summary.
    pub fn copy_paths(
        &self,
        e: &mut Edit,
        from: &str,
        seq: Option<i64>,
        paths: &[String],
        to: &RepoInfo,
    ) -> Result<String> {
        let src = self.repo(from)?;
        if src.format != to.format {
            return Err(Error::Invalid(format!(
                "{from} is {} and {} is {}: promotion stays within a format",
                src.format, to.name, to.format
            )));
        }
        let v = match seq {
            Some(s) => self.version(from, s)?,
            None => self
                .current(&src)?
                .ok_or_else(|| Error::Invalid(format!("{from} has no versions")))?,
        };
        let mut picked = Vec::new();
        for p in paths {
            let found = self.objects.walk(&v.root, p)?;
            if found.is_empty() {
                return Err(Error::NotFound(format!(
                    "{from} has no {p} in version {}",
                    v.seq
                )));
            }
            picked.extend(found);
        }
        e.set_origin(Origin::Promote {
            repo: Some(from.to_string()),
            version: Some(v.seq),
        });
        self.copy_entries(e, &src, &picked, to)?;
        Ok(crate::promoted(
            &format!("{} path(s)", picked.len()),
            from,
            &format!("version {}", v.seq),
        ))
    }

    /// Puts `picked`, entries of repository `src`'s tree at their paths,
    /// into `e`, a change of repository `to` (as its format allows a
    /// copy: [`Format::check_copy`]), their bytes into `to`'s storage
    /// where it is another, with their side files. Refused
    /// ([`Error::Conflict`], naming them) where `src` withholds any:
    /// a blob redacted there (or one it references), a file of a
    /// package version quarantined there ([`Engine::withheld_in`]).
    pub fn copy_entries(
        &self,
        e: &mut Edit,
        src: &RepoInfo,
        picked: &[(String, Entry)],
        to: &RepoInfo,
    ) -> Result<()> {
        let (src_store, dst_store) = (src.store(), to.store());
        let f = self.format(&to.format)?.clone();
        f.check_copy(e, picked)?;
        let withheld = self.withheld_in(src, picked)?;
        if !withheld.is_empty() {
            let n = withheld.len();
            let more = match n > 10 {
                true => format!(" and {} more", n - 10),
                false => String::new(),
            };
            let named: Vec<String> = withheld
                .into_iter()
                .take(10)
                .map(|(p, why)| format!("{p} ({why})"))
                .collect();
            return Err(Error::Conflict(format!(
                "{} does not serve what this copies: {}{more}",
                src.name,
                named.join(", ")
            )));
        }
        // Past a quota that refuses: refused before any byte is copied.
        if crate::quota::refuses(to) {
            let adding = self.bytes_new(to, picked.iter().map(|(_, e)| e))?;
            if adding > 0 {
                self.quota_room(to, adding)?;
            }
        }
        for (p, entry) in picked {
            if let Entry::Blob { sha256, .. } = entry {
                // Another storage: the bytes are copied once, with what
                // the entry references (an image's layers). A copy there
                // marked damaged is replaced by this one, unless this
                // one is marked so too (or is the same file: one
                // storage).
                let mut need = vec![*sha256];
                need.extend(f.references(entry, &src_store));
                for d in need {
                    let kept = dst_store.keep(&d);
                    if src_store.root() == dst_store.root() {
                        continue;
                    }
                    if !kept {
                        if !src_store.has(&d) || src_store.damaged(&d) {
                            continue;
                        }
                        dst_store.put_copy(&src_store.path(&d), &d)?;
                    }
                    copy_sides(&src_store, &dst_store, &d)?;
                }
            }
            e.put(p, entry.clone())?;
        }
        Ok(())
    }

    /// Of `picked`, entries of repository `src`'s tree at their paths,
    /// those `src` does not serve, each with why: a blob redacted there
    /// (or one its format says it references: an image's layers), a
    /// file of a package version quarantined there (as its format's
    /// catalog names it). A hidden version's files are served still.
    pub fn withheld_in(
        &self,
        src: &RepoInfo,
        picked: &[(String, Entry)],
    ) -> Result<Vec<(String, String)>> {
        let f = self.format(&src.format)?.clone();
        let states = self.states(src.id)?;
        let redacted: HashSet<Digest> = self
            .redactions(src.id)?
            .into_iter()
            .map(|x| x.sha256)
            .collect();
        if states.is_empty() && redacted.is_empty() {
            return Ok(Vec::new());
        }
        let store = src.store();
        let mut out = Vec::new();
        for (p, entry) in picked {
            if let Entry::Blob { sha256, .. } = entry {
                let mut need = vec![*sha256];
                need.extend(f.references(entry, &store));
                if need.iter().any(|d| redacted.contains(d)) {
                    out.push((p.clone(), "redacted".to_string()));
                    continue;
                }
            }
            if let Some(it) = f.catalog(p, entry)
                && let Some((crate::State::Quarantined, _)) =
                    states.get(&(it.name.clone(), it.version.clone()))
            {
                out.push((
                    p.clone(),
                    format!("{} {} is quarantined", it.name, it.version),
                ));
            }
        }
        Ok(out)
    }

    /// The differences between two versions.
    pub fn diff(&self, name: &str, a: i64, b: i64) -> Result<Vec<Change>> {
        let (va, vb) = (self.version(name, a)?, self.version(name, b)?);
        self.objects.diff(&va.root, &vb.root)
    }

    /// The differences between two versions by package: for each
    /// package and place its clients pick versions from
    /// ([`Format::cleanup_place`]: a deb dist's component and
    /// architecture), the versions version `a` has and `b` has not, and
    /// the other way round; a version of the same number with other
    /// content (a rebuild) is on both sides. By place, then package. A
    /// mirror's versions (a sync's tree names no package the catalog
    /// reads) by the indexes they hold, where its format reads them
    /// ([`Format::index_diff`]: a deb mirror's Packages), within the
    /// bounds it sets; of such a mirror only the directories its indexes
    /// lie under are compared ([`Format::index_dirs`]), never its pool.
    pub fn package_diff(&self, name: &str, a: i64, b: i64) -> Result<Vec<PackageChange>> {
        let r = self.repo(name)?;
        let f = self.format(&r.format)?.clone();
        let roots = [self.version(name, a)?.root, self.version(name, b)?.root];
        let dirs = match r.kind {
            Kind::Mirror => f.index_dirs(),
            _ => &[],
        };
        let changes = if dirs.is_empty() {
            self.objects.diff(&roots[0], &roots[1])?
        } else {
            let mut out = Vec::new();
            for dir in dirs {
                let at = |root: &Digest| -> Result<Digest> {
                    Ok(match self.objects.resolve(root, dir)? {
                        Some(Entry::Dir { id }) => id,
                        _ => tree::empty(),
                    })
                };
                let found = self.objects.diff(&at(&roots[0])?, &at(&roots[1])?)?;
                out.extend(found.into_iter().map(|c| Change {
                    path: format!("{dir}/{}", c.path),
                    ..c
                }));
            }
            out
        };
        type Side = BTreeMap<String, Option<Digest>>;
        let mut rows: BTreeMap<(String, String), (Option<String>, Side, Side)> = BTreeMap::new();
        if r.kind == Kind::Mirror {
            let changed: Vec<String> = changes.iter().map(|c| c.path.clone()).collect();
            let found =
                f.index_diff(&self.objects, &r.store(), [&roots[0], &roots[1]], &changed)?;
            for (pkgs, new) in found.into_iter().flatten().zip([false, true]) {
                for p in pkgs {
                    let row = rows.entry((p.place, p.name)).or_default();
                    row.0 = row.0.take().or(p.arch);
                    if new { &mut row.2 } else { &mut row.1 }.insert(p.version, p.sha256);
                }
            }
        }
        for c in &changes {
            for (e, new) in [(&c.old, false), (&c.new, true)] {
                let Some(e) = e else {
                    continue;
                };
                let Some(it) = f.catalog(&c.path, e) else {
                    continue;
                };
                let sha = match e {
                    Entry::Blob { sha256, .. } => Some(*sha256),
                    _ => None,
                };
                let key = (f.cleanup_place(&c.path, &it.extra), it.name);
                let row = rows.entry(key).or_default();
                row.0 = row.0.take().or_else(|| f.package_arch(&c.path, e));
                if new { &mut row.2 } else { &mut row.1 }.insert(it.version, sha);
            }
        }
        let mut out = Vec::new();
        for ((place, package), (arch, old, new)) in rows {
            // The same version, the same content: moved, not changed.
            let differs =
                |v: &String, sha: &Option<Digest>, there: &Side| there.get(v) != Some(sha);
            let sorted = |side: &Side, other: &Side| {
                let mut v: Vec<String> = side
                    .iter()
                    .filter(|(v, sha)| differs(v, sha, other))
                    .map(|(v, _)| v.clone())
                    .collect();
                v.sort_by(|a, b| f.version_cmp(a, b));
                v
            };
            let (gone, came) = (sorted(&old, &new), sorted(&new, &old));
            let change = match (gone.is_empty(), came.is_empty()) {
                (true, true) => continue,
                (true, false) => "added",
                (false, true) => "removed",
                (false, false) => "changed",
            };
            out.push(PackageChange {
                place,
                package,
                arch,
                old: gone,
                new: came,
                change,
            });
        }
        Ok(out)
    }

    // ---- labels ----

    /// Names version `seq` (or the current one) `label`, pinned; an
    /// existing label moves only with `force`, and a protected one not
    /// at all ([`Engine::set_label`]).
    pub fn label(
        &self,
        name: &str,
        label: &str,
        seq: Option<i64>,
        note: &str,
        force: bool,
        actor: &str,
    ) -> Result<Version> {
        let how = LabelSet {
            version: seq,
            note,
            force,
            kind: LabelKind::Pinned,
        };
        Ok(self.set_label(name, label, &how, actor)?.0)
    }

    /// Sets label `label` of repository `name` by hand, as `how` says,
    /// and whether that changed anything: a forced move onto the version
    /// the label names already, of the same kind, changes nothing, its
    /// note included. A protected label is refused (a conflict), forced
    /// or not. The repository's settings rule it: with
    /// `label_note_required`, a note is needed; on its `label_path`, a
    /// label after the first names only the version of the one before
    /// it (a conflict otherwise), and only the first may be rolling. A
    /// rolling label names the current version.
    pub fn set_label(
        &self,
        name: &str,
        label: &str,
        how: &LabelSet,
        actor: &str,
    ) -> Result<(Version, bool)> {
        check_label(label)?;
        let r = self.repo(name)?;
        if r.settings.get("label_note_required") == Some(&Value::Bool(true))
            && how.note.trim().is_empty()
        {
            return Err(Error::Invalid(format!(
                "{name} needs a note with each label set (label_note_required)"
            )));
        }
        let path = r.setting_list("label_path");
        let before = match path.iter().position(|l| l == label) {
            Some(0) | None => None,
            Some(_) if how.kind == LabelKind::Rolling => {
                return Err(Error::Invalid(format!(
                    "label {label} is on {name}'s label_path ({}) after its first: only {} may be rolling",
                    path.join(","),
                    path[0]
                )));
            }
            Some(i) => Some(path[i - 1].as_str()),
        };
        let asked = match how.version {
            Some(s) => Some(self.version(name, s)?),
            None => None,
        };
        let (id, changed) = self.db.write(|tx| {
            let current: Option<i64> = tx.query_row(
                "SELECT current FROM repos WHERE id = ?1",
                [r.id],
                |x| x.get(0),
            )?;
            let id = match (&asked, current) {
                (Some(v), Some(c)) if how.kind == LabelKind::Rolling && v.id != c => {
                    return Err(Error::Invalid(format!(
                        "a rolling label names the current version: leave out version {}",
                        v.seq
                    )));
                }
                (Some(v), _) => v.id,
                (None, Some(c)) => c,
                (None, None) => return Err(Error::Invalid(format!("{name} has no versions"))),
            };
            if let Some(b) = before {
                let at: Option<i64> = tx
                    .query_row(
                        "SELECT version FROM labels WHERE repo = ?1 AND name = ?2",
                        params![r.id, b],
                        |x| x.get(0),
                    )
                    .optional()?;
                if at != Some(id) {
                    let on = match at {
                        None => format!("{name} has no label {b}"),
                        Some(at) => format!(
                            "{b} names version {}",
                            tx.query_row("SELECT seq FROM versions WHERE id = ?1", [at], |x| {
                                x.get::<_, i64>(0)
                            })?
                        ),
                    };
                    return Err(Error::Conflict(format!(
                        "label {label} follows {b} on {name}'s label_path ({}): {on}",
                        path.join(",")
                    )));
                }
            }
            let exists: Option<(i64, bool, String)> = tx
                .query_row(
                    "SELECT version, protected, kind FROM labels WHERE repo = ?1 AND name = ?2",
                    params![r.id, label],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            match &exists {
                Some((_, true, _)) => return Err(protected(label)),
                Some(_) if !how.force => {
                    return Err(Error::Conflict(format!(
                        "{name} already has a label {label}"
                    )));
                }
                Some((at, _, kind)) if *at == id && *kind == how.kind.as_str() => {
                    return Ok((id, false));
                }
                _ => {}
            }
            // A row of its own (a new id, never given again): webhooks
            // are sent the labels set since the last they were sent.
            tx.execute(
                "INSERT OR REPLACE INTO labels (repo, name, version, created, actor, note, protected,
                                                kind)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.id,
                    label,
                    id,
                    now(),
                    actor,
                    how.note,
                    exists.is_some_and(|e| e.1),
                    how.kind.as_str()
                ],
            )?;
            Ok::<_, Error>((id, true))
        })?;
        if changed {
            self.bump();
        }
        let v = self
            .versions_where(r.id, "v.id = ?2", id)?
            .pop()
            .ok_or_else(|| Error::Corrupt("label without version".into()))?;
        Ok((v, changed))
    }

    /// Puts label `label` back on repository `name`'s current version as
    /// a dump had it (`admin import`): of its kind, with its note, who
    /// set it and when, protected or not. What rules a label set by
    /// hand (the repository's label settings, [`Engine::set_label`]) is
    /// not asked again; its name is.
    pub fn restore_label(&self, name: &str, label: &Label, actor: &str) -> Result<()> {
        check_label(&label.name)?;
        let r = self.repo(name)?;
        let id = r
            .current
            .ok_or_else(|| Error::Invalid(format!("{name} has no versions")))?;
        self.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO labels (repo, name, version, created, actor, note, protected, kind)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        r.id,
                        label.name,
                        id,
                        label.created,
                        actor,
                        label.note,
                        label.protected,
                        label.kind.as_str()
                    ],
                )
            })
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Error::Conflict(format!("{name} already has a label {}", label.name))
                }
                e => e.into(),
            })?;
        self.bump();
        Ok(())
    }

    /// Removes label `label` of repository `name`; a protected one is
    /// refused (a conflict), and so is one a group pins its member at
    /// (`name@label` in its members, [`crate::group::member_entry`]),
    /// naming the groups: the group reads the member as of that label.
    pub fn unlabel(&self, name: &str, label: &str) -> Result<()> {
        self.unlabel_shown(name, label, &|_| true)
    }

    /// [`Engine::unlabel`] for a caller who is told of the groups
    /// `sees` says it may read: the refusal names those and counts the
    /// others, whose names are not the caller's to learn. `sees` is
    /// asked once the write is over, never under it.
    pub fn unlabel_shown(
        &self,
        name: &str,
        label: &str,
        sees: &dyn Fn(&str) -> bool,
    ) -> Result<()> {
        let r = self.repo(name)?;
        let pinned = self.db.write(|tx| {
            let p: Option<bool> = tx
                .query_row(
                    "SELECT protected FROM labels WHERE repo = ?1 AND name = ?2",
                    params![r.id, label],
                    |r| r.get(0),
                )
                .optional()?;
            match p {
                None => Err(Error::NotFound(format!("{name} has no label {label}"))),
                Some(true) => Err(protected(label)),
                Some(false) => {
                    let groups = group::pinning(tx, &r.name, label)?;
                    if groups.is_empty() {
                        tx.execute(
                            "DELETE FROM labels WHERE repo = ?1 AND name = ?2",
                            params![r.id, label],
                        )?;
                    }
                    Ok(groups)
                }
            }
        })?;
        if !pinned.is_empty() {
            let n = pinned.len();
            let (shown, hidden): (Vec<String>, Vec<String>) =
                pinned.into_iter().partition(|g| sees(g));
            let its = if n == 1 { "its" } else { "their" };
            return Err(Error::Conflict(format!(
                "label {label} of {name} is pinned by {}: take {name}@{label} out of {its} members first",
                group::pinned_by(&shown, hidden.len()),
            )));
        }
        self.bump();
        Ok(())
    }

    /// Sets whether label `label` of repository `name` is protected:
    /// while it is, it is neither moved nor removed. Whether that
    /// changed it.
    pub fn set_label_protected(&self, name: &str, label: &str, protected: bool) -> Result<bool> {
        let r = self.repo(name)?;
        let changed = self.db.write(|tx| {
            let was: Option<bool> = tx
                .query_row(
                    "SELECT protected FROM labels WHERE repo = ?1 AND name = ?2",
                    params![r.id, label],
                    |r| r.get(0),
                )
                .optional()?;
            match was {
                None => Err(Error::NotFound(format!("{name} has no label {label}"))),
                Some(p) if p == protected => Ok(false),
                Some(_) => {
                    tx.execute(
                        "UPDATE labels SET protected = ?3 WHERE repo = ?1 AND name = ?2",
                        params![r.id, label, protected],
                    )?;
                    Ok(true)
                }
            }
        })?;
        if changed {
            self.bump();
        }
        Ok(changed)
    }

    /// The labels of repository `name`, by name.
    pub fn labels(&self, name: &str) -> Result<Vec<Label>> {
        let r = self.repo(name)?;
        Ok(self.db.read(|c| {
            let mut st = c.prepare(
                "SELECT l.name, v.seq, l.note, l.created, l.protected, l.kind
                 FROM labels l JOIN versions v ON v.id = l.version
                 WHERE l.repo = ?1 ORDER BY l.name",
            )?;
            st.query_map([r.id], |r| {
                Ok(Label {
                    name: r.get(0)?,
                    version: r.get(1)?,
                    note: r.get(2)?,
                    created: r.get(3)?,
                    protected: r.get(4)?,
                    kind: LabelKind::parse(&r.get::<_, String>(5)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    // ---- catalog ----

    /// Catalog rows (packages, images' tags, files) of every repository,
    /// by name.
    /// The catalog rows of a repository's current version.
    pub fn catalog_rows(&self, repo: &str) -> Result<Vec<CatalogRow>> {
        Ok(self.db.read(|c| {
            let mut st = c.prepare(
                "SELECT c.path, c.name, c.version, c.extra, c.added FROM catalog c
                 JOIN repos r ON r.id = c.repo WHERE r.name = ?1 ORDER BY c.path",
            )?;
            st.query_map([repo], |r| {
                Ok(CatalogRow {
                    path: r.get(0)?,
                    name: r.get(1)?,
                    version: r.get(2)?,
                    extra: r.get(3)?,
                    added: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Sets when catalog rows came in (a dump's times, taken in again);
    /// returns how many of the paths had a row.
    pub fn set_added(&self, repo: &str, added: &[(String, i64)]) -> Result<usize> {
        let r = self.repo(repo)?;
        Ok(self.db.write(|tx| {
            let mut st =
                tx.prepare_cached("UPDATE catalog SET added = ?3 WHERE repo = ?1 AND path = ?2")?;
            let mut n = 0;
            for (path, t) in added {
                n += st.execute(params![r.id, path, t])?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }

    /// Sets what the checks of version `seq` of repository `repo` found
    /// (a dump's, taken in again with its tree).
    pub fn set_checks(&self, repo: &str, seq: i64, checks: &Value) -> Result<()> {
        let r = self.repo(repo)?;
        let n = self.db.write(|tx| {
            let id = checks_row(tx, &checks.to_string())?;
            tx.execute(
                "UPDATE versions SET checks = ?3 WHERE repo = ?1 AND seq = ?2",
                params![r.id, seq, id],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("{repo} has no version {seq}")));
        }
        Ok(())
    }

    /// Keeps what hook `hook` noted of version `id` (a hook told of it
    /// after it was published) in its checks, under `hooks` by the
    /// hook's name, beside what else they hold: its notes of an answer
    /// before are replaced, and none takes them out. Whether the version
    /// is there (retention may have taken it since).
    pub fn set_hook_notes(&self, id: i64, hook: &str, notes: &[String]) -> Result<bool> {
        Ok(self.db.write(|tx| {
            let found: Option<Option<String>> = tx
                .query_row(
                    "SELECT k.body FROM versions v LEFT JOIN checks k ON k.id = v.checks
                     WHERE v.id = ?1",
                    [id],
                    |x| x.get(0),
                )
                .optional()?;
            let Some(body) = found else {
                return Ok::<_, rusqlite::Error>(false);
            };
            let mut all = match body.as_deref().map(serde_json::from_str::<Value>) {
                None => serde_json::Map::new(),
                Some(Ok(Value::Object(m))) => m,
                // Not a check's: left as it is.
                Some(_) => return Ok(true),
            };
            let mut hooks = match all.remove("hooks") {
                Some(Value::Object(m)) => m,
                _ => serde_json::Map::new(),
            };
            let had = hooks.contains_key(hook);
            if notes.is_empty() {
                if !had {
                    return Ok(true);
                }
                hooks.remove(hook);
            } else {
                hooks.insert(hook.to_string(), serde_json::json!(notes));
            }
            if !hooks.is_empty() {
                all.insert("hooks".into(), Value::Object(hooks));
            }
            let checks = match all.is_empty() {
                true => None,
                false => Some(checks_row(tx, &Value::Object(all).to_string())?),
            };
            tx.execute(
                "UPDATE versions SET checks = ?1 WHERE id = ?2",
                params![checks, id],
            )?;
            Ok(true)
        })?)
    }

    /// Sets when a repository was made (a dump's time, taken in again).
    pub fn set_created(&self, repo: &str, created: i64) -> Result<()> {
        let n = self.db.write(|tx| {
            tx.execute(
                "UPDATE repos SET created = ?2 WHERE name = ?1",
                params![repo, created],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("no repository {repo}")));
        }
        self.bump();
        Ok(())
    }

    /// Whether a server admin set repository `repo`'s upstream (or
    /// source) last, so that address may be on an internal network.
    pub fn addr_trusted(&self, repo: i64) -> Result<bool> {
        self.db
            .read(|c| {
                c.query_row(
                    "SELECT addr_trusted FROM repos WHERE id = ?1",
                    [repo],
                    |r| r.get::<_, bool>(0),
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no repository of id {repo}")))
    }

    /// Repository `repo`'s upstream generation: raised with each change
    /// of its upstream.
    pub fn upstream_gen(&self, repo: i64) -> Result<i64> {
        self.db
            .read(|c| {
                c.query_row(
                    "SELECT upstream_gen FROM repos WHERE id = ?1",
                    [repo],
                    |r| r.get(0),
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no repository of id {repo}")))
    }

    /// Sets a repository's upstream generation (a dump's, taken in
    /// again with the cache rows fetched under it).
    pub fn restore_upstream_gen(&self, repo: &str, upstream_gen: i64) -> Result<()> {
        let n = self.db.write(|tx| {
            tx.execute(
                "UPDATE repos SET upstream_gen = ?2 WHERE name = ?1",
                params![repo, upstream_gen],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("no repository {repo}")));
        }
        self.bump();
        Ok(())
    }

    /// What the server keeps of repository `repo`'s (its id) last good
    /// sync, as it wrote it ([`Engine::set_synced`]); None where none is.
    pub fn synced(&self, repo: i64) -> Result<Option<String>> {
        Ok(self.db.read(|c| {
            c.query_row("SELECT synced FROM repos WHERE id = ?1", [repo], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()
            .map(Option::flatten)
        })?)
    }

    /// Keeps `synced` as repository `repo`'s (its id) last good sync, in
    /// its row: it goes with the repository, and a dump carries it. No
    /// [`RepoInfo`] holds it, so nothing cached of the repositories
    /// changes.
    pub fn set_synced(&self, repo: i64, synced: Option<&str>) -> Result<()> {
        let n = self.db.write(|tx| {
            tx.execute(
                "UPDATE repos SET synced = ?2 WHERE id = ?1",
                params![repo, synced],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("no repository of id {repo}")));
        }
        Ok(())
    }

    /// Records who set a repository's upstream (or source) last: a
    /// server admin (`true`) or not.
    pub fn set_addr_trusted(&self, repo: &str, trusted: bool) -> Result<()> {
        let n = self.db.write(|tx| {
            tx.execute(
                "UPDATE repos SET addr_trusted = ?2 WHERE name = ?1",
                params![repo, trusted],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("no repository {repo}")));
        }
        self.bump();
        Ok(())
    }

    /// Catalog rows of one repository's current version.
    pub fn catalog_count(&self, repo: &str) -> Result<i64> {
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM catalog c JOIN repos r ON r.id = c.repo WHERE r.name = ?1",
                [repo],
                |r| r.get(0),
            )
        })?)
    }

    /// Each repository's packages (names) and files (rows) in the
    /// catalog of its current version, by its name.
    pub fn catalog_counts(&self) -> Result<std::collections::HashMap<String, (i64, i64)>> {
        Ok(self.db.read(|c| {
            let mut st = c.prepare(
                "SELECT r.name, COUNT(DISTINCT c.name), COUNT(c.path) FROM repos r
                 LEFT JOIN catalog c ON c.repo = r.id GROUP BY r.id",
            )?;
            let v = st
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get(2)?)))
                })?
                .collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?)
    }

    /// The package (name, version) the current version's catalog of
    /// repository `repo` (its id) lists at `path`, or for a file with
    /// `sha` (served under another path).
    pub fn catalog_item(
        &self,
        repo: i64,
        path: &str,
        sha: Option<&Digest>,
    ) -> Result<Option<(String, String)>> {
        Ok(self.db.read(|c| {
            let by_path = c
                .query_row(
                    "SELECT name, version FROM catalog WHERE repo = ?1 AND path = ?2",
                    params![repo, path],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match (by_path, sha) {
                (Some(x), _) => Ok(Some(x)),
                (None, Some(sha)) => c
                    .query_row(
                        "SELECT name, version FROM catalog WHERE repo = ?1 AND sha256 = ?2
                         LIMIT 1",
                        params![repo, sha],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional(),
                (None, None) => Ok(None),
            }
        })?)
    }

    /// The versions of package `name` in a repository's current version,
    /// oldest first by the format's order.
    pub fn package_versions(&self, repo: &str, name: &str) -> Result<Vec<String>> {
        let r = self.repo(repo)?;
        let f = self.format(&r.format)?.clone();
        let mut v: Vec<String> = self.db.read(|c| {
            let mut st = c.prepare_cached(
                "SELECT DISTINCT version FROM catalog WHERE repo = ?1 AND name = ?2",
            )?;
            st.query_map(params![r.id, name], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })?;
        v.sort_by(|a, b| f.version_cmp(a, b));
        Ok(v)
    }

    /// Packages whose name contains `q` (all if empty), in one repository
    /// or all.
    pub fn search(&self, q: &str, repo: Option<&str>, limit: usize) -> Result<Vec<Found>> {
        let ids = match repo {
            Some(n) => Some(vec![self.repo(n)?.id]),
            None => None,
        };
        self.search_in(q, ids.as_deref(), limit)
    }

    /// [`search`](Self::search) in the repositories of `ids` only (all
    /// with `None`): those a caller may read, so that the limit, and
    /// whether it cut the list, count nothing of the others.
    pub fn search_in(&self, q: &str, ids: Option<&[i64]>, limit: usize) -> Result<Vec<Found>> {
        let like = like_holding(q);
        let ids = ids.map(|v| serde_json::json!(v).to_string());
        let v = self.db.read(|c| {
            let mut st = c.prepare(
                "SELECT r.name, r.format, c.path, c.name, c.version, c.extra, c.size
                 FROM catalog c JOIN repos r ON r.id = c.repo
                 WHERE c.name LIKE ?1 ESCAPE '\\'
                   AND (?2 IS NULL OR c.repo IN (SELECT value FROM json_each(?2)))
                 ORDER BY c.name, r.name, c.path LIMIT ?3",
            )?;
            let v = st
                .query_map(params![like, ids, limit as i64], |r| {
                    Ok(Found {
                        repo: r.get(0)?,
                        format: r.get(1)?,
                        path: r.get(2)?,
                        name: r.get(3)?,
                        version: r.get(4)?,
                        extra: r.get(5)?,
                        size: r.get::<_, i64>(6)? as u64,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        Ok(v)
    }

    /// Lane l (P12a): page `page` (from 1; past the last, the last) of
    /// `per` rows of the catalog of the repository of id `repo`: the
    /// rows whose name holds `q` as [`search_in`](Self::search_in)
    /// matches it, and whose place (`extra`) is one of `places` where
    /// given; by name and path, as its index has them. Returns the
    /// rows, how many there are in all, and the page read; counted and
    /// read in one snapshot.
    pub fn catalog_page(
        &self,
        repo: i64,
        q: &str,
        places: Option<&[String]>,
        page: usize,
        per: usize,
    ) -> Result<(Vec<Found>, usize, usize)> {
        let like = like_holding(q);
        let places = places.map(|p| serde_json::json!(p).to_string());
        let per = per.max(1);
        Ok(self.db.read(|c| {
            let tx = c.unchecked_transaction()?;
            const WHERE: &str = "c.repo = ?1 AND c.name LIKE ?2 ESCAPE '\\'
                   AND (?3 IS NULL OR c.extra IN (SELECT value FROM json_each(?3)))";
            let total: i64 = tx.query_row(
                &format!("SELECT COUNT(*) FROM catalog c WHERE {WHERE}"),
                params![repo, like, places],
                |r| r.get(0),
            )?;
            let total = total.max(0) as usize;
            let page = page.clamp(1, total.div_ceil(per).max(1));
            let mut st = tx.prepare_cached(&format!(
                "SELECT r.name, r.format, c.path, c.name, c.version, c.extra, c.size
                 FROM catalog c JOIN repos r ON r.id = c.repo
                 WHERE {WHERE}
                 ORDER BY c.name, c.path LIMIT ?4 OFFSET ?5"
            ))?;
            let rows = st
                .query_map(
                    params![repo, like, places, per as i64, ((page - 1) * per) as i64],
                    |r| {
                        Ok(Found {
                            repo: r.get(0)?,
                            format: r.get(1)?,
                            path: r.get(2)?,
                            name: r.get(3)?,
                            version: r.get(4)?,
                            extra: r.get(5)?,
                            size: r.get::<_, i64>(6)? as u64,
                        })
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>((rows, total, page))
        })?)
    }

    /// Lane l (P12a): the places (`extra`) of the catalog rows of the
    /// repository of id `repo` whose name holds `q`
    /// ([`catalog_page`](Self::catalog_page)), each with how many rows
    /// it has, by place; at most `max` of them (a repository whose rows
    /// have more places is not filtered by them).
    pub fn catalog_places(&self, repo: i64, q: &str, max: usize) -> Result<Vec<(String, usize)>> {
        let like = like_holding(q);
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(
                "SELECT extra, COUNT(*) FROM catalog
                 WHERE repo = ?1 AND name LIKE ?2 ESCAPE '\\'
                 GROUP BY extra ORDER BY extra LIMIT ?3",
            )?;
            st.query_map(params![repo, like, max as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as usize))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// [`search_in`](Self::search_in) of version `v` of repository `r`
    /// (one a group pins at a label): the catalog's rows where it is
    /// the current one, else its state tree's, read as the catalog
    /// reads a version's (a name matched as `LIKE` matches it, ASCII
    /// letters in either case), in the catalog's order, at most `limit`.
    pub fn search_version(
        &self,
        r: &RepoInfo,
        v: &Version,
        q: &str,
        limit: usize,
    ) -> Result<Vec<Found>> {
        if r.current == Some(v.id) {
            return self.search_in(q, Some(&[r.id]), limit);
        }
        let f = self.format(&r.format)?.clone();
        let q = q.to_ascii_lowercase();
        let mut out = Vec::new();
        for (path, e) in self.objects.walk(&v.root, "")? {
            let Some(it) = f.catalog(&path, &e) else {
                continue;
            };
            if !it.name.to_ascii_lowercase().contains(&q) {
                continue;
            }
            let size = match e {
                Entry::Blob { size, .. } => size,
                _ => 0,
            };
            out.push(Found {
                repo: r.name.clone(),
                format: r.format.clone(),
                path,
                name: it.name,
                version: it.version,
                extra: it.extra,
                size,
            });
        }
        out.sort_by(|a, b| (&a.name, &a.path).cmp(&(&b.name, &b.path)));
        out.truncate(limit);
        Ok(out)
    }

    // ---- retention ----

    /// Deletes versions retention does not keep: not current, not
    /// labelled, beyond `keep_versions` and older than `keep_days`.
    /// The versions of its files beyond what their rules keep go too
    /// ([`crate::history`]), not counted.
    pub fn prune(&self, r: &RepoInfo) -> Result<usize> {
        let (keep, before) = retention(r);
        let n = self.db.write(|tx| {
            tx.execute(
                &format!("DELETE FROM versions WHERE {PRUNABLE}"),
                params![r.id, before, keep],
            )
        })?;
        self.prune_history(r)?;
        Ok(n)
    }

    /// The ids of the versions [`Engine::prune`] would delete now, by
    /// `r`'s settings (a console's preview gives the ones typed).
    pub fn prunable(&self, r: &RepoInfo) -> Result<Vec<i64>> {
        let (keep, before) = retention(r);
        Ok(self.db.read(|c| {
            let mut st = c.prepare(&format!("SELECT id FROM versions WHERE {PRUNABLE}"))?;
            st.query_map(params![r.id, before, keep], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<i64>>>()
        })?)
    }
}

/// Warnings a plan gives at most, before one that says how many more.
const MAX_WARNINGS: usize = 100;

/// The links a change from tree `old` to `new` (its `changes`) leaves
/// pointing at nothing: a files tree's links, an image's or a package's
/// tags, whose target (followed as a client's request is) is not in
/// `new`, where it was in `old` or the change made the link. The whole
/// tree's links are looked at only where the change removes something.
fn dangling(objs: &Objects, old: &Digest, new: &Digest, changes: &[Change]) -> Result<Vec<String>> {
    let links = if changes.iter().any(|c| c.old.is_some() && c.new.is_none()) {
        objs.links(new)?
    } else {
        changes
            .iter()
            .filter_map(|c| match &c.new {
                Some(Entry::Ref { target }) => Some((c.path.clone(), target.clone())),
                _ => None,
            })
            .collect()
    };
    let mut out = Vec::new();
    let mut more = 0;
    for (path, target) in links {
        if objs.follow(new, &path)?.is_some() {
            continue;
        }
        // Pointing at nothing before too: not this change's doing.
        let same = objs.resolve(old, &path)?
            == Some(Entry::Ref {
                target: target.clone(),
            });
        if same && objs.follow(old, &path)?.is_none() {
            continue;
        }
        if out.len() < MAX_WARNINGS {
            out.push(format!(
                "link {path} points at {target}, which is not there"
            ));
        } else {
            more += 1;
        }
    }
    if more > 0 {
        out.push(format!("and {more} more links whose target is not there"));
    }
    Ok(out)
}

/// Which repository `r` is, beyond its name: see [`Plan`].
/// The row of `checks` that holds `body` (what a version's checks
/// found, as JSON), made unless one holds it already: versions that
/// found the same share it.
fn checks_row(tx: &rusqlite::Transaction, body: &str) -> rusqlite::Result<i64> {
    let sha = Digest::of(body.as_bytes());
    tx.execute(
        "INSERT INTO checks (sha256, body) VALUES (?1, ?2) ON CONFLICT (sha256) DO NOTHING",
        params![sha, body],
    )?;
    tx.query_row("SELECT id FROM checks WHERE sha256 = ?1", [sha], |x| {
        x.get(0)
    })
}

fn made_in(r: &RepoInfo) -> (i64, i64, String) {
    (r.id, r.created, r.format.clone())
}

/// Copies blob `d`'s side files (what was read of it once: a Debian
/// package's files) from store `src` to store `dst`, which has the blob,
/// where `dst` has none of them (or an empty one, which a crash may
/// leave): its format then need not read the blob again. One that
/// cannot be read, or is empty, is left behind.
fn copy_sides(
    src: &pkgpod_base::store::Store,
    dst: &pkgpod_base::store::Store,
    d: &Digest,
) -> Result<()> {
    for ext in pkgpod_base::store::SIDES {
        let there = std::fs::metadata(dst.side_path(d, ext)).is_ok_and(|m| m.len() > 0);
        if there {
            continue;
        }
        if let Some(data) = src.read_side(d, ext).ok().flatten()
            && !data.is_empty()
        {
            dst.put_side(d, ext, &data)?;
        }
    }
    Ok(())
}

/// A write refused: repository `name`, as its caller found it, is
/// deleted (the same whether or not one was made again under the name).
fn deleted(name: &str) -> Error {
    Error::Deleted(format!("{name} was deleted"))
}

/// Versions of repository ?1 that retention does not keep, made before
/// ?2, beyond the newest ?3.
const PRUNABLE: &str = "repo = ?1
   AND id NOT IN (SELECT version FROM labels WHERE repo = ?1)
   AND id IS NOT (SELECT current FROM repos WHERE id = ?1)
   AND created <= ?2
   AND id NOT IN (SELECT id FROM versions WHERE repo = ?1 ORDER BY seq DESC LIMIT ?3)";

/// What retention keeps of a repository: how many newest versions (the
/// current one and `keep_versions` more; a mirror that keeps its syncs
/// no more has no current one), and since when (`keep_days`).
pub(crate) fn retention(r: &RepoInfo) -> (i64, i64) {
    let int = |name: &str, default: i64| {
        r.settings
            .get(name)
            .and_then(Value::as_i64)
            .unwrap_or(default)
            .max(0)
    };
    let current = i64::from(r.makes_versions());
    let keep = int("keep_versions", 50).saturating_add(current);
    let before = now().saturating_sub(int("keep_days", 30).saturating_mul(86400));
    (keep, before)
}

/// A label of a repository.
#[derive(Debug, Clone, Serialize)]
pub struct Label {
    pub name: String,
    /// The number of the version it names.
    pub version: i64,
    pub note: String,
    /// When it was set (a rolling label's: when it last followed).
    pub created: i64,
    /// Neither moved nor removed by hand until a repository admin
    /// unprotects it (a rolling one still follows the current version).
    pub protected: bool,
    pub kind: LabelKind,
}

/// What a label does as versions are made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LabelKind {
    /// Stays on the version it names.
    #[default]
    Pinned,
    /// Follows the current version at each commit; moved by hand, it is
    /// pinned (unless it is set rolling again).
    Rolling,
}

impl LabelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            LabelKind::Pinned => "pinned",
            LabelKind::Rolling => "rolling",
        }
    }

    /// As stored (anything but `rolling` is pinned).
    pub fn parse(s: &str) -> LabelKind {
        if s == "rolling" {
            LabelKind::Rolling
        } else {
            LabelKind::Pinned
        }
    }
}

/// How a label is set by hand ([`Engine::set_label`]).
#[derive(Debug, Clone, Default)]
pub struct LabelSet<'a> {
    /// The number of the version it names; none: the current one.
    pub version: Option<i64>,
    pub note: &'a str,
    /// Moves an existing label.
    pub force: bool,
    pub kind: LabelKind,
}

/// What a move or removal of protected label `label` is answered.
/// A `LIKE` pattern (escaped by a backslash) of what holds `q`.
fn like_holding(q: &str) -> String {
    format!(
        "%{}%",
        q.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

fn protected(label: &str) -> Error {
    Error::Conflict(format!("label {label} is protected"))
}

/// A package's change between two versions ([`Engine::package_diff`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageChange {
    /// Where its clients pick its versions from (deb: a dist's component
    /// and architecture); empty where the format has one place.
    pub place: String,
    pub package: String,
    /// Of its files, where the format says one.
    pub arch: Option<String>,
    /// The versions the first version has and the second has not, the
    /// oldest first.
    pub old: Vec<String>,
    /// The versions the second version has and the first has not.
    pub new: Vec<String>,
    /// added, removed or changed.
    pub change: &'static str,
}

/// A catalog row of a current version.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogRow {
    pub path: String,
    pub name: String,
    pub version: String,
    pub extra: String,
    /// When it came in (seconds).
    pub added: i64,
}

/// A search hit.
#[derive(Debug, Clone, Serialize)]
pub struct Found {
    pub repo: String,
    pub format: String,
    pub path: String,
    pub name: String,
    pub version: String,
    pub extra: String,
    pub size: u64,
}

/// A mirror's setting that a repository of another kind does not have
/// (not one of its `fields`): refused as that, not as an unknown one.
/// One a hosted repository has too (`keep_days`) is no mirror's alone;
/// `lag_alert_hours` is deb mirrors' alone (the lag watch asks only
/// theirs), and said so.
fn mirror_only(fields: &[Field], kind: Kind, given: &Value) -> Result<()> {
    if kind == Kind::Mirror {
        return Ok(());
    }
    let hosted = settings::common(Kind::Hosted);
    let mirrors: Vec<&str> = settings::mirror_common()
        .iter()
        .map(|f| f.name)
        .chain(["source"])
        .filter(|n| !hosted.iter().any(|f| f.name == *n))
        .collect();
    if let Some(k) = given
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .find(|k| mirrors.contains(&k.as_str()) && !fields.iter().any(|f| f.name == k.as_str()))
    {
        let of = if k == "lag_alert_hours" {
            "deb mirrors"
        } else {
            "mirrors"
        };
        return Err(Error::Invalid(format!(
            "{k} is a setting of {of}, not of a {} repository",
            kind.as_str()
        )));
    }
    Ok(())
}

/// Whether two storage paths name one directory: the same directory
/// (also through a link) when both exist, else the same path (a trailing
/// slash or doubled separators aside).
fn same_dir(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => a.components().eq(b.components()),
    }
}
