// SPDX-License-Identifier: AGPL-3.0-only

//! Changes to a hosted repository held back (the `held` table): what a
//! change would do, kept without committing it, until it is released
//! (applied to the repository's tree as it is then), rejected or
//! expired (its row goes, and garbage collection then takes the blobs
//! only it put).
//!
//! A change is kept as its changed paths, each with the entry it held
//! and the one it gets ([`Change`]), never as a tree: the repository
//! goes on changing meanwhile, and a release puts the same changes on
//! what is there then ([`reapply`]). A path another change has left as
//! this one would needs nothing; a path still as this change found it
//! takes it; a path changed since is a conflict, which refuses the whole
//! change, unless its format says it is a pointer (an npm dist-tag, an
//! OCI tag): that one is left as it is now, said. The released change
//! is committed as any change is, its format's checks run again, and
//! who may replace or publish what read as its maker's (whether they
//! administered the repository as they made it), not its releaser's.
//!
//! However it ends (released, rejected, expired), its row goes in the
//! transaction that records the end ([`End`]): with the version a
//! release makes, so no change ends unrecorded, none is recorded that
//! did not end, and none is released twice.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use pkgpod_base::store::Store;
use pkgpod_base::{Digest, now};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::Serialize;
use serde_json::Value;

use crate::tree::{Change, Edit, Entry};
use crate::{Actor, Engine, Error, Format, Origin, Outcome, RepoInfo, Result};

/// A held change.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Held {
    pub id: i64,
    /// Its repository's id.
    pub repo: i64,
    /// The number of the version it was computed on; none where that
    /// is not known (or it was computed on no version).
    pub base: Option<i64>,
    pub changes: Vec<Change>,
    /// The package versions it brings: (name, version).
    pub items: Vec<(String, String)>,
    /// Who made it: the version it makes is theirs.
    pub actor: String,
    /// Where it came from, as the version it makes will say.
    pub origin: Origin,
    /// Where a deploy came from ([`crate::Version::provenance`]).
    pub provenance: Option<Value>,
    /// Whether who made it administered the repository as they made it
    /// ([`Actor::admin`]): its release is checked as theirs.
    pub admin: bool,
    /// What the checks of it said.
    pub verdicts: Value,
    pub summary: String,
    pub created: i64,
    /// When it goes unless released; none: never.
    pub expires: Option<i64>,
}

impl Held {
    /// The group it was written through, to its deploy member: kept with
    /// its verdicts (`via`), so its release is guarded as the write was
    /// ([`crate::Via`]).
    pub fn via(&self) -> Option<&str> {
        self.verdicts.get("via").and_then(Value::as_str)
    }
}

/// What records how a held change ended (released, rejected, expired)
/// in the transaction that deletes its row, given the change: the
/// server's audit row of it. An error undoes the end.
pub type End<'a> = &'a dyn Fn(&Transaction, &Held) -> Result<()>;

/// An [`End`] that records nothing (the engine's own tests).
pub fn unrecorded(_: &Transaction, _: &Held) -> Result<()> {
    Ok(())
}

/// A change re-applied to a tree ([`Engine::reapply`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reapplied {
    /// The tree it makes.
    pub root: Digest,
    /// The pointers left as they were: one line each.
    pub warnings: Vec<String>,
}

const COLS: &str = "id, repo, base, changes, items, actor, origin, provenance, verdicts, summary,
                    created, expires, admin";

fn json<T: serde::de::DeserializeOwned>(id: i64, what: &str, s: &str) -> rusqlite::Result<T> {
    serde_json::from_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(Error::Corrupt(format!("held change {id}: its {what}: {e}"))),
        )
    })
}

/// JSON text of what a held row keeps.
fn text<T: Serialize + ?Sized>(v: &T) -> String {
    serde_json::to_string(v).expect("a held change's part encodes")
}

fn held_row(r: &Row) -> rusqlite::Result<Held> {
    let id: i64 = r.get(0)?;
    let provenance: Option<String> = r.get(7)?;
    Ok(Held {
        id,
        repo: r.get(1)?,
        base: r.get(2)?,
        changes: json(id, "changes", &r.get::<_, String>(3)?)?,
        items: json(id, "items", &r.get::<_, String>(4)?)?,
        actor: r.get(5)?,
        origin: json(id, "origin", &r.get::<_, String>(6)?)?,
        provenance: provenance.map(|p| json(id, "provenance", &p)).transpose()?,
        admin: r.get(12)?,
        verdicts: json(id, "verdicts", &r.get::<_, String>(8)?)?,
        summary: r.get(9)?,
        created: r.get(10)?,
        expires: r.get(11)?,
    })
}

/// What `changes` put at each of their paths, in order of the paths, as
/// a push again of the same puts it: a blob by its content (its
/// metadata may say when it came, as helm's, maven's or go's does),
/// anything else as it is, a removal as none; what they found there
/// aside (the repository may have moved on since).
fn puts(changes: &[Change]) -> Vec<(&str, Option<String>)> {
    let mut out: Vec<(&str, Option<String>)> = changes
        .iter()
        .map(|c| {
            let put = c.new.as_ref().map(|e| match e {
                Entry::Blob { sha256, .. } => sha256.hex(),
                e => text(e),
            });
            (c.path.as_str(), put)
        })
        .collect();
    out.sort();
    out
}

/// Whether a change from `origin` is held: released, it is committed as
/// it came, and one the checks do not refuse (an import, a rollback, a
/// cleanup) or that a label detaches (a hotfix) is not.
fn holdable(r: &RepoInfo, origin: &Origin) -> Result<()> {
    if matches!(
        origin,
        Origin::Upload | Origin::Change | Origin::Promote { .. }
    ) {
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "{}: a change from a {} is not held",
        r.name,
        origin.kind()
    )))
}

/// Puts `changes` on the tree `edit` makes, as it is now: a path
/// already as a change leaves it needs nothing; a path as the change
/// found it (its `old` entry, or none) takes it. A path that `pointer`
/// says is a pointer (a tag), changed, removed or added since, is left
/// as it is, named in the paths returned ([`left_line`] says each); any
/// other path changed since, or one a change adds that holds something
/// else now, is a conflict, which refuses them all (none is put) and
/// names each.
pub fn reapply(
    edit: &mut Edit,
    changes: &[Change],
    pointer: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>> {
    let mut put = Vec::new();
    let mut left = Vec::new();
    let mut conflicts = Vec::new();
    for c in changes {
        let now = edit.get(&c.path)?;
        if now == c.new {
            continue;
        }
        if now == c.old {
            put.push(c);
        } else if pointer(&c.path) {
            left.push(c.path.clone());
        } else {
            conflicts.push(c.path.as_str());
        }
    }
    if !conflicts.is_empty() {
        let n = conflicts.len();
        let more = if n > 10 {
            format!(" and {} more", n - 10)
        } else {
            String::new()
        };
        conflicts.truncate(10);
        return Err(Error::Conflict(format!(
            "changed since the change was held: {}{more}; upload it again",
            conflicts.join(", ")
        )));
    }
    for c in put {
        match &c.new {
            Some(e) => edit.put(&c.path, e.clone())?,
            None => {
                edit.remove(&c.path)?;
            }
        }
    }
    Ok(left)
}

/// The line that says pointer `path` was left by [`reapply`].
pub fn left_line(path: &str) -> String {
    format!("{path} changed since the change was held: left as it is now")
}

/// Which paths of `changes` are pointers to [`reapply`]: those format
/// `f` says are ([`Format::pointer_path`]: npm's dist-tags, OCI's tags),
/// and every path whose entry, before or after the change, is a link
/// ([`Entry::Ref`]: a files repository's `link`), which a later upload
/// moves as a tag.
pub fn pointers<'a>(f: &'a dyn Format, changes: &'a [Change]) -> impl Fn(&str) -> bool + 'a {
    let links: HashSet<&str> = changes
        .iter()
        .filter(|c| {
            matches!(c.old, Some(Entry::Ref { .. })) || matches!(c.new, Some(Entry::Ref { .. }))
        })
        .map(|c| c.path.as_str())
        .collect();
    move |p| f.pointer_path(p) || links.contains(p)
}

impl Engine {
    /// The hosted repository of id `repo`.
    fn hosted_of(&self, repo: i64) -> Result<RepoInfo> {
        let name: Option<String> = self.db().read(|c| {
            c.query_row("SELECT name FROM repos WHERE id = ?1", [repo], |r| r.get(0))
                .optional()
        })?;
        let r = match name {
            Some(n) => self.repo(&n)?,
            None => return Err(Error::NotFound(format!("no repository of id {repo}"))),
        };
        if !r.kind.versioned() {
            return Err(Error::Invalid(format!(
                "{} is a {}: it holds no changes",
                r.name,
                r.kind.as_str()
            )));
        }
        Ok(r)
    }

    /// Holds a change to hosted repository `repo` (by id) back, not
    /// committed: computed on its version `base` (its number), its
    /// `changes` (each path with the entry it held and the one it gets),
    /// the package versions it brings (`items`: name, version), who made
    /// it (`actor`, not an admin of the repository), where it came from
    /// (`origin`, `provenance`), what its checks said (`verdicts`), its
    /// `summary`; it goes at `expires` unless released (none: never).
    /// Its id, never given again. Garbage collection keeps the blobs its
    /// changes put from here on. Only an upload, a change or a
    /// promotion is held.
    #[allow(clippy::too_many_arguments)]
    pub fn hold(
        &self,
        repo: i64,
        base: Option<i64>,
        changes: &[Change],
        items: &[(String, String)],
        actor: &str,
        origin: &Origin,
        provenance: Option<&Value>,
        verdicts: &Value,
        summary: &str,
        expires: Option<i64>,
    ) -> Result<i64> {
        let what = (changes, items, (actor, false), origin, provenance, verdicts);
        self.hold_as(false, repo, base, what, summary, expires)
            .map(|(id, _)| id)
    }

    /// [`Engine::hold`], unless a change held in the repository, not
    /// expired, puts what `changes` put ([`puts`]: a push again of what
    /// was pushed): then that one's id, and nothing is added. Whether it
    /// was added. Looked up and added in one transaction. `actor` says
    /// whether its maker administers the repository ([`Held::admin`]).
    #[allow(clippy::too_many_arguments)]
    pub fn hold_once<'a>(
        &self,
        repo: i64,
        base: Option<i64>,
        changes: &[Change],
        items: &[(String, String)],
        actor: impl Into<Actor<'a>>,
        origin: &Origin,
        provenance: Option<&Value>,
        verdicts: &Value,
        summary: &str,
        expires: Option<i64>,
    ) -> Result<(i64, bool)> {
        let actor = actor.into();
        let what = (
            changes,
            items,
            (actor.name, actor.admin),
            origin,
            provenance,
            verdicts,
        );
        self.hold_as(true, repo, base, what, summary, expires)
    }

    /// [`Engine::hold`]; with `once`, [`Engine::hold_once`].
    #[allow(clippy::type_complexity)]
    fn hold_as(
        &self,
        once: bool,
        repo: i64,
        base: Option<i64>,
        (changes, items, (actor, admin), origin, provenance, verdicts): (
            &[Change],
            &[(String, String)],
            (&str, bool),
            &Origin,
            Option<&Value>,
            &Value,
        ),
        summary: &str,
        expires: Option<i64>,
    ) -> Result<(i64, bool)> {
        let r = self.hosted_of(repo)?;
        holdable(&r, origin)?;
        if changes.is_empty() {
            return Err(Error::Invalid(format!(
                "{}: a held change changes something",
                r.name
            )));
        }
        let created = now();
        // A collection's round marks it, or waits for it: the blobs it
        // puts, uploaded a moment ago, are not taken meanwhile.
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        Ok(self.db().write(|tx| {
            if once {
                let want = puts(changes);
                let mut st = tx.prepare_cached(
                    "SELECT id, changes FROM held
                     WHERE repo = ?1 AND (expires IS NULL OR expires > ?2) ORDER BY id",
                )?;
                let rows = st.query_map(params![r.id, created], |x| {
                    Ok((x.get::<_, i64>(0)?, x.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (id, text) = row?;
                    let theirs: Vec<Change> = json(id, "changes", &text)?;
                    if puts(&theirs) == want {
                        return Ok((id, false));
                    }
                }
            }
            tx.execute(
                "INSERT INTO held (repo, base, changes, items, actor, origin, provenance,
                                   verdicts, summary, created, expires, admin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    r.id,
                    base,
                    text(changes),
                    text(items),
                    actor,
                    text(origin),
                    provenance.map(Value::to_string),
                    verdicts.to_string(),
                    summary,
                    created,
                    expires,
                    admin
                ],
            )?;
            Ok::<_, rusqlite::Error>((tx.last_insert_rowid(), true))
        })?)
    }

    /// Repository `repo`'s held changes (by id), the oldest first.
    pub fn held_changes(&self, repo: i64) -> Result<Vec<Held>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(&format!(
                "SELECT {COLS} FROM held WHERE repo = ?1 ORDER BY id"
            ))?;
            st.query_map([repo], held_row)?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Held change `id`.
    pub fn held_one(&self, id: i64) -> Result<Held> {
        self.db()
            .read(|c| {
                c.query_row(
                    &format!("SELECT {COLS} FROM held WHERE id = ?1"),
                    [id],
                    held_row,
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no held change {id}")))
    }

    /// Rejects held change `id`, said by `actor`: its row goes (the
    /// blobs only it put go with the next collection after their grace
    /// period), and `end` records it in the same transaction (the engine
    /// keeps no record of who rejected it, its caller does). What it
    /// was. With its repository's lock, so a release of it comes first
    /// or finds it gone.
    pub fn reject(&self, id: i64, actor: &str, end: End<'_>) -> Result<Held> {
        if actor.trim().is_empty() {
            return Err(Error::Invalid("a rejection is someone's".into()));
        }
        let h = self.held_one(id)?;
        let l = self.lock(h.repo);
        let _g = l.lock().unwrap_or_else(|e| e.into_inner());
        self.db().write(|tx| {
            if tx.execute("DELETE FROM held WHERE id = ?1", [id])? == 0 {
                return Err(Error::NotFound(format!("no held change {id}")));
            }
            end(tx, &h)
        })?;
        Ok(h)
    }

    /// Removes the held changes that expire at `now` or before, as
    /// [`Engine::reject`] does, each recorded by `end` as its row goes:
    /// those removed.
    pub fn expire_held(&self, now: i64, end: End<'_>) -> Result<Vec<Held>> {
        let due: Vec<Held> = self.db().read(|c| {
            let mut st = c.prepare_cached(&format!(
                "SELECT {COLS} FROM held WHERE expires IS NOT NULL AND expires <= ?1 ORDER BY id"
            ))?;
            st.query_map([now], held_row)?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let mut out = Vec::new();
        for h in due {
            let l = self.lock(h.repo);
            let _g = l.lock().unwrap_or_else(|e| e.into_inner());
            let gone = self.db().write(|tx| {
                let n = tx.execute(
                    "DELETE FROM held WHERE id = ?1 AND expires <= ?2",
                    params![h.id, now],
                )?;
                if n > 0 {
                    end(tx, &h)?;
                }
                Ok::<_, Error>(n > 0)
            })?;
            if gone {
                out.push(h);
            }
        }
        Ok(out)
    }

    /// Puts `changes` on tree `base_root` of repository `repo` (its
    /// name, which a conflict names), as [`reapply`] does: the tree it
    /// makes, and the pointers left as they were.
    pub fn reapply(
        &self,
        repo: &str,
        base_root: Digest,
        changes: &[Change],
        pointer: &dyn Fn(&str) -> bool,
    ) -> Result<Reapplied> {
        let mut e = Edit::new(self.objects(), base_root);
        let left = reapply(&mut e, changes, pointer).map_err(|e| match e {
            Error::Conflict(why) => Error::Conflict(format!("{repo}: {why}")),
            e => e,
        })?;
        Ok(Reapplied {
            root: e.finish()?,
            warnings: left.iter().map(|p| left_line(p)).collect(),
        })
    }

    /// Releases held change `id`: puts its changes on its repository's
    /// tree as it is now ([`reapply`], `pointer` saying which paths are
    /// pointers), then commits that as any change is committed, its
    /// format's checks run again (as `by` reads the repositories they
    /// read), who may replace or publish what as its maker
    /// ([`Held::admin`], not `by`'s). The version is its maker's, with
    /// its origin and provenance; its summary says who released it. The
    /// held row goes, and `end` records it, in the transaction that
    /// writes the version, or in one of their own where the change is
    /// there already (no version). Refused ([`Error::Conflict`]) where a
    /// path changed since, the checks refuse it, or, for a change
    /// written through a group ([`Held::via`]), that group's guard
    /// (`via`, its caller's: the group as it is now) refuses it as it
    /// would the write: the row stays. With the repository's lock
    /// throughout, so a rejection of it, another release of it, and the
    /// changes queued before it, come first or after.
    pub fn release<'a>(
        &self,
        id: i64,
        by: impl Into<Actor<'a>>,
        pointer: impl Fn(&str) -> bool,
        via: Option<&crate::group::Via>,
        end: End<'_>,
    ) -> Result<Outcome> {
        let by = by.into();
        let h = self.held_one(id)?;
        let r = self.hosted_of(h.repo)?;
        // One a dump brought in was not held here.
        holdable(&r, &h.origin)?;
        self.writable(&r)?;
        self.format(&r.format)?.ready_check(self, &r);
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        let l = self.lock(r.id);
        let g = l.lock().unwrap_or_else(|e| e.into_inner());
        let r = &self.still(&r)?;
        // Read again under the lock: still held.
        let h = self.held_one(id)?;
        let actor = Actor {
            name: &h.actor,
            reads: by.reads,
            admin: h.admin,
        };
        let f = self.format(&r.format)?.clone();
        let mut left = Vec::new();
        let p = self.preview_of(r, actor, |_, e| {
            e.set_origin(h.origin.clone());
            let paths = reapply(e, &h.changes, &pointer)?;
            // It says what it does: not the pointers it leaves.
            let said = paths
                .iter()
                .fold(h.summary.clone(), |s, p| f.summary_without(&s, p));
            left = paths.iter().map(|p| left_line(p)).collect();
            Ok(format!(
                "{said} (held change {id}, released by {})",
                by.name
            ))
        })?;
        let ended = Cell::new(false);
        let ends = |tx: &Transaction| -> Result<()> {
            if tx.execute("DELETE FROM held WHERE id = ?1", [id])? == 0 {
                return Err(Error::NotFound(format!("no held change {id}")));
            }
            end(tx, &h)?;
            ended.set(true);
            Ok(())
        };
        let v = self.commit_locked(
            r,
            p.base,
            p.root,
            &p.summary,
            &h.actor,
            false,
            via,
            h.provenance.as_ref(),
            &p.made,
            None,
            Some(&ends),
        )?;
        if !ended.get() {
            self.db().write(|tx| ends(tx))?;
        }
        drop(g);
        if v.is_some() {
            self.bump();
            self.prune(r)?;
        }
        left.extend(p.warnings);
        Ok(Outcome {
            version: v,
            summary: p.summary,
            changes: p.changes,
            warnings: left,
            held: None,
        })
    }

    /// The store of a repository whose held change puts blob `sha256`
    /// (or one that references it), where one does: where a hook, or a
    /// repository admin reviewing it, reads it.
    pub fn held_store(&self, sha256: &Digest) -> Result<Option<Store>> {
        let Some((storage, _)) = self.held_blobs()?.into_iter().find(|(_, d)| d == sha256) else {
            return Ok(None);
        };
        Ok(self
            .storages()?
            .into_iter()
            .find(|(n, _)| *n == storage)
            .map(|(_, path)| Store::new(path.join("store"))))
    }

    /// The blobs held changes put (and what their formats say those
    /// reference), by the storage of their repository: what garbage
    /// collection keeps. A row that cannot be read stops it.
    pub(crate) fn held_blobs(&self) -> Result<Vec<(String, Digest)>> {
        type Line = (i64, String, String, String, String);
        let rows: Vec<Line> = self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT h.id, r.storage, s.path, r.format, h.changes
                 FROM held h JOIN repos r ON r.id = h.repo JOIN storages s ON s.name = r.storage",
            )?;
            st.query_map([], |x| {
                Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let mut stores: HashMap<String, Store> = HashMap::new();
        let mut out = Vec::new();
        for (id, storage, path, format, changes) in rows {
            let changes: Vec<Change> = serde_json::from_str(&changes)
                .map_err(|e| Error::Corrupt(format!("held change {id}: its changes: {e}")))?;
            let store = stores
                .entry(storage.clone())
                .or_insert_with(|| Store::new(std::path::Path::new(&path).join("store")));
            // A format this build has not: its blobs, not what they
            // reference.
            let f = self.format(&format).ok();
            for e in changes.iter().filter_map(|c| c.new.as_ref()) {
                if let Entry::Blob { sha256, .. } = e {
                    out.push((storage.clone(), *sha256));
                    if let Some(f) = f {
                        out.extend(
                            f.references(e, store)
                                .into_iter()
                                .map(|d| (storage.clone(), d)),
                        );
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use pkgpod_base::db::Db;
    use serde_json::json;

    use super::*;
    use crate::format::NoSigner;
    use crate::{CheckCx, Checked, Format, Item, Kind, NewRepo};

    /// Files named `<name>_<version>`; a tree with a file named
    /// `broken...` is refused.
    struct Toy;

    impl Format for Toy {
        fn id(&self) -> &'static str {
            "toy"
        }
        fn title(&self) -> &'static str {
            "Toy"
        }
        fn kinds(&self) -> &'static [Kind] {
            &[Kind::Hosted]
        }
        fn settings(&self, _: Kind) -> Vec<crate::settings::Field> {
            vec![crate::settings::Field::list(
                crate::history::SETTING,
                "Files kept as versions.",
            )]
        }
        fn catalog(&self, path: &str, _: &Entry) -> Option<Item> {
            let (name, version) = path.rsplit('/').next()?.split_once('_')?;
            Some(Item {
                name: name.into(),
                version: version.into(),
                extra: String::new(),
            })
        }
        fn name_key(&self, name: &str) -> Option<String> {
            Some(name.to_ascii_lowercase())
        }
        fn check(&self, cx: &CheckCx) -> Result<Option<Checked>> {
            let broken = cx
                .engine
                .objects()
                .walk(&cx.root, "")?
                .into_iter()
                .any(|(p, _)| p.starts_with("broken"));
            Ok(broken.then(|| Checked {
                found: json!({"broken": true}),
                warnings: Vec::new(),
                refuse: Some("a broken file".into()),
            }))
        }
    }

    fn engine(dir: &std::path::Path) -> Engine {
        let db = Arc::new(Db::open(&dir.join("pkgpod.db")).unwrap());
        Engine::open(
            db,
            &dir.join("main"),
            vec![Arc::new(Toy)],
            Arc::new(NoSigner),
        )
        .unwrap()
    }

    fn hosted(e: &Engine, name: &str) -> RepoInfo {
        let n = NewRepo {
            name: name.into(),
            format: "toy".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        e.create_repo(n, "test").unwrap()
    }

    /// A blob of `body` in `r`'s store, as an entry.
    fn blob(r: &RepoInfo, body: &str) -> Entry {
        let (sha, size) = r.store().put_bytes(body.as_bytes()).unwrap();
        Entry::blob(sha, size, Value::Null)
    }

    fn put(e: &Engine, r: &RepoInfo, path: &str, entry: Entry) {
        e.change(r, "test", |_, ed| {
            ed.put(path, entry)?;
            Ok(format!("put {path}"))
        })
        .unwrap();
    }

    fn root(e: &Engine, r: &RepoInfo) -> Digest {
        e.current(&e.repo(&r.name).unwrap()).unwrap().unwrap().root
    }

    fn at(e: &Engine, r: &RepoInfo, path: &str) -> Option<Entry> {
        e.objects().resolve(&root(e, r), path).unwrap()
    }

    fn change(path: &str, old: Option<&Entry>, new: Option<&Entry>) -> Change {
        Change {
            path: path.into(),
            old: old.cloned(),
            new: new.cloned(),
        }
    }

    fn no_pointer(_: &str) -> bool {
        false
    }

    /// A change held again that puts the same (each blob by its content,
    /// its metadata and what it found aside, in any order) is answered
    /// with the one held already, added once; another blob, another
    /// path or one expired is held anew; [`Engine::hold`] always adds.
    #[test]
    fn a_change_held_again_is_the_one_held() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        let at_noon = match &one {
            Entry::Blob { sha256, size, .. } => Entry::blob(*sha256, *size, json!({"time": 12})),
            _ => unreachable!(),
        };
        let hold = |changes: &[Change], expires: Option<i64>| {
            e.hold_once(
                r.id,
                None,
                changes,
                &[],
                "dev",
                &Origin::Upload,
                None,
                &Value::Null,
                "upload",
                expires,
            )
            .unwrap()
        };
        let first = [
            change("a/hello_1", None, Some(&one)),
            change("tags/latest", None, Some(&two)),
        ];
        let (id, added) = hold(&first, None);
        assert!(added);
        let again = [
            change("tags/latest", Some(&one), Some(&two)),
            change("a/hello_1", None, Some(&at_noon)),
        ];
        assert_eq!(hold(&again, None), (id, false));
        assert_eq!(e.held_changes(r.id).unwrap().len(), 1);
        let other = [change("a/hello_1", None, Some(&two))];
        assert!(hold(&other, None).1);
        let moved = [change("a/hello_2", None, Some(&one))];
        assert!(hold(&moved, None).1);
        // One that has expired is not answered.
        let gone = [change("b/acme_1", None, Some(&one))];
        let (old, _) = hold(&gone, Some(now() - 1));
        let (new, added) = hold(&gone, None);
        assert!(added && new != old);
        let plain = e
            .hold(
                r.id,
                None,
                &first,
                &[],
                "dev",
                &Origin::Upload,
                None,
                &Value::Null,
                "upload",
                None,
            )
            .unwrap();
        assert_ne!(plain, id);
    }

    /// A path a change adds is put where nothing is; where the same
    /// entry is, nothing is to do; a path it changes or removes, as it
    /// found it, takes it.
    #[test]
    fn reapply_a_plain_add_and_the_same_add_twice() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        put(&e, &r, "a/hello_1", one.clone());
        put(&e, &r, "a/old_1", one.clone());
        let changes = [
            change("a/hello_2", None, Some(&two)),
            change("a/hello_1", Some(&one), Some(&two)),
            change("a/old_1", Some(&one), None),
        ];
        let got = e
            .reapply("hello", root(&e, &r), &changes, &no_pointer)
            .unwrap();
        assert!(got.warnings.is_empty());
        let rs = |p: &str| e.objects().resolve(&got.root, p).unwrap();
        assert_eq!(rs("a/hello_2"), Some(two.clone()));
        assert_eq!(rs("a/hello_1"), Some(two.clone()));
        assert_eq!(rs("a/old_1"), None);
        // Again on what it made: nothing to do.
        let again = e.reapply("hello", got.root, &changes, &no_pointer).unwrap();
        assert_eq!(again.root, got.root);
        assert!(again.warnings.is_empty());
    }

    /// A path changed since (one a change adds holding another entry,
    /// one it changes holding another than it found) refuses the whole
    /// change, naming each; nothing is put.
    #[test]
    fn reapply_a_path_changed_since_is_a_conflict() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        let (one, two, three) = (blob(&r, "one"), blob(&r, "two"), blob(&r, "three"));
        put(&e, &r, "a/hello_1", three.clone());
        put(&e, &r, "b/acme_1", three.clone());
        let base = root(&e, &r);
        let changes = [
            change("c/fine_1", None, Some(&two)),
            change("a/hello_1", None, Some(&two)),
            change("b/acme_1", Some(&one), Some(&two)),
        ];
        let err = e.reapply("hello", base, &changes, &no_pointer).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err}");
        assert_eq!(
            err.to_string(),
            "hello: changed since the change was held: a/hello_1, b/acme_1; upload it again"
        );
        let mut ed = Edit::new(e.objects(), base);
        assert!(reapply(&mut ed, &changes, &no_pointer).is_err());
        assert_eq!(ed.get("c/fine_1").unwrap(), None, "none is put");
    }

    /// A pointer changed since (an npm dist-tag moved on) is left as it
    /// is now, said; the rest is put. One a change adds is not a
    /// pointer that moved: it conflicts as any.
    #[test]
    fn reapply_a_pointer_changed_since_is_left_as_it_is() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        let v2 = blob(&r, "2");
        let tag = |t: &str| Entry::Ref { target: t.into() };
        put(&e, &r, "hello/_dist-tags/latest", tag("hello/hello_3"));
        put(&e, &r, "hello/_dist-tags/beta", tag("hello/hello_3"));
        let pointer = |p: &str| p.contains("/_dist-tags/");
        let changes = [
            change("hello/hello_2", None, Some(&v2)),
            change(
                "hello/_dist-tags/latest",
                Some(&tag("hello/hello_1")),
                Some(&tag("hello/hello_2")),
            ),
        ];
        let got = e
            .reapply("hello", root(&e, &r), &changes, &pointer)
            .unwrap();
        assert_eq!(
            got.warnings,
            ["hello/_dist-tags/latest changed since the change was held: left as it is now"]
        );
        let rs = |p: &str| e.objects().resolve(&got.root, p).unwrap();
        assert_eq!(rs("hello/_dist-tags/latest"), Some(tag("hello/hello_3")));
        assert_eq!(rs("hello/hello_2"), Some(v2));
        let added = [change(
            "hello/_dist-tags/beta",
            None,
            Some(&tag("hello/hello_2")),
        )];
        let got = e.reapply("hello", root(&e, &r), &added, &pointer).unwrap();
        assert_eq!(
            got.warnings,
            ["hello/_dist-tags/beta changed since the change was held: left as it is now"]
        );
        let rs = |p: &str| e.objects().resolve(&got.root, p).unwrap();
        assert_eq!(rs("hello/_dist-tags/beta"), Some(tag("hello/hello_3")));
    }

    /// Held, a change is listed with all it was held with, by
    /// repository; read by its id; rejected, it is gone; expired at its
    /// time, it goes, one that does not expire stays. None of a
    /// repository not there, nor empty.
    #[test]
    fn held_kept_listed_rejected_and_expired() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let (r, other) = (hosted(&e, "hello"), hosted(&e, "acme"));
        let one = blob(&r, "one");
        let changes = [change("a/hello_1", None, Some(&one))];
        let items = [("hello".to_string(), "1".to_string())];
        let hold = |repo: i64, expires: Option<i64>| {
            e.hold(
                repo,
                Some(1),
                &changes,
                &items,
                "dev",
                &Origin::Upload,
                Some(&json!({"ref": "main"})),
                &json!({"secrets": "quarantine"}),
                "upload hello_1",
                expires,
            )
        };
        let a = hold(r.id, Some(100)).unwrap();
        let b = hold(r.id, None).unwrap();
        let c = hold(other.id, Some(50)).unwrap();
        assert!(a < b && b < c);
        let h = e.held_one(a).unwrap();
        assert_eq!(
            h,
            Held {
                id: a,
                repo: r.id,
                base: Some(1),
                changes: changes.to_vec(),
                items: items.to_vec(),
                actor: "dev".into(),
                origin: Origin::Upload,
                provenance: Some(json!({"ref": "main"})),
                admin: false,
                verdicts: json!({"secrets": "quarantine"}),
                summary: "upload hello_1".into(),
                created: h.created,
                expires: Some(100),
            }
        );
        let ids = |repo: i64| -> Vec<i64> {
            e.held_changes(repo).unwrap().iter().map(|h| h.id).collect()
        };
        assert_eq!(ids(r.id), [a, b]);
        assert_eq!(ids(other.id), [c]);
        assert!(matches!(
            e.reject(b, " ", &unrecorded),
            Err(Error::Invalid(_))
        ));
        assert_eq!(e.reject(b, "admin", &unrecorded).unwrap().id, b);
        assert!(matches!(
            e.reject(b, "admin", &unrecorded),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(e.held_one(b), Err(Error::NotFound(_))));
        let gone: Vec<i64> = e
            .expire_held(99, &unrecorded)
            .unwrap()
            .iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(gone, [c]);
        let gone: Vec<i64> = e
            .expire_held(100, &unrecorded)
            .unwrap()
            .iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(gone, [a]);
        assert!(ids(r.id).is_empty());
        assert!(matches!(hold(99, None), Err(Error::NotFound(_))));
        // A proxy holds none, nor a mirror or a group.
        crate::state::tests::row(&e, 90, "proxy");
        assert!(matches!(hold(90, None), Err(Error::Invalid(_))));
        // Nor is a change the checks would not refuse held.
        for origin in [
            Origin::Cleanup,
            Origin::Rollback { version: 1 },
            Origin::Import {
                dump: false,
                version: None,
                was: None,
            },
        ] {
            let err = e
                .hold(
                    r.id,
                    None,
                    &changes,
                    &items,
                    "dev",
                    &origin,
                    None,
                    &Value::Null,
                    "",
                    None,
                )
                .unwrap_err();
            assert!(matches!(err, Error::Invalid(_)), "{err}");
        }
        let none = e.hold(
            r.id,
            None,
            &[],
            &[],
            "dev",
            &Origin::Upload,
            None,
            &Value::Null,
            "",
            None,
        );
        assert!(matches!(none, Err(Error::Invalid(_))));
    }

    /// Released, a held change is put on the tree as it is now (another
    /// upload came meanwhile) and committed as its maker's upload, with
    /// its provenance: its names and versions are recorded as uploaded,
    /// and its row goes. One whose path changed since, or that the
    /// checks refuse, is refused, and stays held.
    #[test]
    fn release_puts_a_held_change_on_the_tree_as_it_is_now() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        let (one, two, bad) = (blob(&r, "one"), blob(&r, "two"), blob(&r, "bad"));
        let base = e.current(&r).unwrap().unwrap().seq;
        let hold = |changes: &[Change]| {
            e.hold(
                r.id,
                Some(base),
                changes,
                &[("Hello".into(), "1".into())],
                "dev",
                &Origin::Upload,
                Some(&json!({"ref": "main"})),
                &json!({}),
                "upload Hello_1",
                None,
            )
            .unwrap()
        };
        let id = hold(&[change("a/Hello_1", None, Some(&one))]);
        // Meanwhile.
        put(&e, &r, "a/acme_1", two.clone());
        let out = e
            .release(id, "admin", no_pointer, None, &unrecorded)
            .unwrap();
        let v = out.version.unwrap();
        assert_eq!(v.actor, "dev");
        assert_eq!(v.origin, Origin::Upload);
        assert_eq!(v.provenance, Some(json!({"ref": "main"})));
        assert_eq!(
            v.summary,
            format!("upload Hello_1 (held change {id}, released by admin)")
        );
        assert_eq!(at(&e, &r, "a/Hello_1"), Some(one.clone()));
        assert_eq!(at(&e, &r, "a/acme_1"), Some(two.clone()));
        assert!(matches!(e.held_one(id), Err(Error::NotFound(_))));
        let via: Vec<(String, String)> = e
            .db()
            .read(|c| {
                let mut st =
                    c.prepare("SELECT name, via FROM names WHERE repo = ?1 ORDER BY name")?;
                st.query_map([r.id], |x| Ok((x.get(0)?, x.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        let p = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(via, [p("acme", "change"), p("hello", "upload")]);
        let seen = e.first_seen(r.id, "Hello").unwrap();
        assert_eq!(seen["1"].at, v.created);
        assert_eq!(seen["1"].since, v.created);
        assert!(matches!(
            e.release(id, "admin", no_pointer, None, &unrecorded),
            Err(Error::NotFound(_))
        ));

        // A path changed since: refused, held still.
        let id = hold(&[change("a/acme_1", Some(&one), Some(&bad))]);
        let err = e
            .release(id, "admin", no_pointer, None, &unrecorded)
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err}");
        assert!(err.to_string().contains("a/acme_1"), "{err}");
        assert!(e.held_one(id).is_ok());
        // The checks run again: refused, held still.
        let id = hold(&[change("broken_1", None, Some(&bad))]);
        let err = e
            .release(id, "admin", no_pointer, None, &unrecorded)
            .unwrap_err();
        assert_eq!(err.to_string(), "a broken file");
        assert!(e.held_one(id).is_ok());
        // A row from elsewhere (a dump) with an origin not held here.
        e.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE held SET origin = '{\"kind\":\"cleanup\"}' WHERE id = ?1",
                    [id],
                )
            })
            .unwrap();
        let err = e
            .release(id, "admin", no_pointer, None, &unrecorded)
            .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        // Its change there already: no version, and it is no longer held.
        let id = hold(&[change("a/acme_1", None, Some(&two))]);
        let out = e
            .release(id, "admin", no_pointer, None, &unrecorded)
            .unwrap();
        assert!(out.version.is_none());
        assert!(matches!(e.held_one(id), Err(Error::NotFound(_))));
    }

    /// The blobs held changes put (and what they reference) and
    /// redacted blobs are roots of a collection: they stay though no
    /// version names them and their grace is over; rejected or
    /// unredacted, they go.
    #[test]
    fn gc_keeps_held_and_redacted_blobs() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        let store = r.store();
        let (held, redacted) = (blob(&r, "held"), blob(&r, "secret"));
        let id = e
            .hold(
                r.id,
                None,
                &[change("a/hello_1", None, Some(&held))],
                &[],
                "dev",
                &Origin::Upload,
                None,
                &Value::Null,
                "upload",
                None,
            )
            .unwrap();
        let Entry::Blob { sha256: kept, .. } = held else {
            unreachable!()
        };
        let Entry::Blob { sha256: secret, .. } = redacted else {
            unreachable!()
        };
        e.redact(r.id, &secret, "a key", "admin").unwrap();
        let age = || {
            let old = std::time::SystemTime::now() - Duration::from_secs(7 * 24 * 3600);
            for (d, _) in store.list().unwrap() {
                std::fs::File::options()
                    .append(true)
                    .open(store.path(&d))
                    .unwrap()
                    .set_modified(old)
                    .unwrap();
            }
        };
        age();
        e.gc(Duration::ZERO, false).unwrap();
        assert!(store.has(&kept) && store.has(&secret));
        assert!(e.mirrors_only().unwrap().is_empty());
        e.reject(id, "admin", &unrecorded).unwrap();
        e.unredact(r.id, &secret).unwrap();
        age();
        let rep = e.gc(Duration::ZERO, false).unwrap();
        assert_eq!(rep.blobs, 2);
        assert!(!store.has(&kept) && !store.has(&secret));
    }

    /// A held row whose changes cannot be read stops a collection.
    #[test]
    fn gc_stops_at_a_held_change_it_cannot_read() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        e.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO held (repo, changes, items, actor, origin, verdicts, summary,
                                       created)
                     VALUES (?1, 'not json', '[]', 'dev', '{\"kind\":\"upload\"}', '{}', '', 1)",
                    [r.id],
                )
            })
            .unwrap();
        let err = e.gc(Duration::ZERO, true).unwrap_err();
        assert!(matches!(err, Error::Corrupt(_)), "{err}");
    }

    /// A released change keeps the versions of the files it replaces
    /// where the repository keeps them (file_history), as a direct
    /// upload does.
    #[test]
    fn release_keeps_file_history() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "hello");
        e.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = '{\"file_history\": [\"p/=0\"]}' WHERE id = ?1",
                    [r.id],
                )
            })
            .unwrap();
        let r = e.repo("hello").unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        put(&e, &r, "p/hello_1", one.clone());
        let base = e.current(&r).unwrap().unwrap().seq;
        let id = e
            .hold(
                r.id,
                Some(base),
                &[change("p/hello_1", Some(&one), Some(&two))],
                &[],
                "dev",
                &Origin::Upload,
                None,
                &json!({}),
                "upload hello_1",
                None,
            )
            .unwrap();
        e.release(id, "admin", no_pointer, None, &unrecorded)
            .unwrap();
        let kept: Vec<Digest> = e
            .file_history(&r, "p/hello_1")
            .unwrap()
            .into_iter()
            .map(|v| v.sha256)
            .collect();
        let sha = |x: &Entry| match x {
            Entry::Blob { sha256, .. } => *sha256,
            _ => unreachable!(),
        };
        assert_eq!(kept, [sha(&two), sha(&one)]);
    }

    /// A release is checked as its maker's: a new name publish_rules
    /// give to admins, held from a writer, is refused though an admin
    /// releases it, and stays held; held from an admin, it is released.
    /// Its end is recorded in the transaction that writes the version:
    /// an end that fails undoes the release (no version, still held);
    /// a change there already ends in a transaction of its own; a
    /// rejection's end that fails leaves it held too.
    #[test]
    fn release_is_checked_as_its_makers_and_ends_with_its_version() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        hosted(&e, "hello");
        let rules = json!({"publish_rules": [{"pattern": "acme*", "role": "admin"}]});
        let r = e.update_settings("hello", &rules).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        let seq = || e.current(&e.repo("hello").unwrap()).unwrap().map(|v| v.seq);
        let hold = |path: &str, x: &Entry, admin: bool| {
            let base = seq();
            let by = Actor {
                name: "dev",
                reads: None,
                admin,
            };
            let changes = [change(path, None, Some(x))];
            e.hold_once(
                r.id,
                base,
                &changes,
                &[],
                by,
                &Origin::Upload,
                None,
                &json!({}),
                "upload",
                None,
            )
            .unwrap()
            .0
        };
        let ended = std::cell::RefCell::new(Vec::new());
        let record = |_: &Transaction, h: &Held| {
            ended.borrow_mut().push(h.id);
            Ok(())
        };
        let fail = |_: &Transaction, _: &Held| Err(Error::Invalid("not recorded".into()));

        let writer = hold("a/acme_1", &one, false);
        assert!(!e.held_one(writer).unwrap().admin);
        let err = e
            .release(writer, "admin", no_pointer, None, &record)
            .unwrap_err();
        assert!(err.to_string().contains("publish_rules"), "{err}");
        assert!(e.held_one(writer).is_ok());

        let admin = hold("a/acme_2", &two, true);
        assert!(e.held_one(admin).unwrap().admin);
        let before = seq();
        let err = e.release(admin, "admin", no_pointer, None, &fail);
        assert!(matches!(err, Err(Error::Invalid(_))), "{err:?}");
        assert_eq!(seq(), before);
        assert!(e.held_one(admin).is_ok());
        assert!(ended.borrow().is_empty());
        let out = e
            .release(admin, "admin", no_pointer, None, &record)
            .unwrap();
        assert_eq!(out.version.map(|v| v.seq), seq());
        assert_eq!(*ended.borrow(), [admin]);
        assert!(matches!(e.held_one(admin), Err(Error::NotFound(_))));

        // There already: no version, its end recorded as its row goes.
        let again = hold("a/acme_2", &two, true);
        let out = e
            .release(again, "admin", no_pointer, None, &record)
            .unwrap();
        assert!(out.version.is_none());
        assert_eq!(*ended.borrow(), [admin, again]);
        assert!(matches!(e.held_one(again), Err(Error::NotFound(_))));

        let err = e.reject(writer, "admin", &fail);
        assert!(matches!(err, Err(Error::Invalid(_))), "{err:?}");
        assert!(e.held_one(writer).is_ok());
        e.reject(writer, "admin", &record).unwrap();
        assert_eq!(*ended.borrow(), [admin, again, writer]);
    }
}
