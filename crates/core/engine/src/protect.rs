// SPDX-License-Identifier: AGPL-3.0-only

//! Who may publish what in a hosted repository, as its settings say,
//! checked as a version is committed (in its transaction, before any of
//! it is written), whoever wrote it and through whichever address:
//!
//! - `replace` (never, admin, write; the formats that have it): a change
//!   of a package version's file to other content ([`Format::replaced`])
//!   by an upload, a change, a promotion or an import job is allowed
//!   only as it says. Where uploads and imports ask for a replacement (a
//!   `replace` parameter), they still do: the setting says who may.
//! - `publish_rules` (`[{pattern, role: admin}]`): a new name matching
//!   one is published first by an admin of the repository (an upload's,
//!   a change's, a promotion's or an import job's).
//! - `protect_names` (on by default): a first upload of a name a proxy of
//!   the same format already saw upstream is refused until the name is
//!   claimed ([`Engine::claim_name`]); and the names published here or
//!   claimed are not fetched by proxies of the same format
//!   ([`Engine::published_here`]).
//! - `immutable_tags` (OCI): a tag matching one is not moved or deleted
//!   by an upload, a change or a promotion; a cleanup keeps it, saying
//!   so in its summary; a rollback or an import job by an admin of the
//!   repository may move it, its summary naming the tags moved (a
//!   writer's that would is refused, naming them: a rollback as it is
//!   planned and applied, an import as it is committed). A dump's
//!   import moves one too, saying so.
//!
//! An import job (an archive, a tree, images; [`Origin::import_job`])
//! is judged as its caller, as an upload is; a dump's import (`admin
//! import`, [`Origin::from_dump`]) puts back what was, as a rollback
//! does, and is not.
//!
//! A name a hosted repository has held stays in its names (so proxies
//! do not fetch it) until it is released, once no version of it is
//! left ([`Engine::release_name`]).
//!
//! Names are compared in the format's key ([`Format::name_key`]), as the
//! names table, a proxy's first sights and its states keep them.

use std::collections::HashSet;

use pkgpod_base::now;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::engine::Made;
use crate::format::{Format, RepoInfo};
use crate::tree::{Change, Entry};
use crate::{Engine, Error, Kind, Origin, Result};

/// Whether `name` matches one of `patterns`: one that is `name`, or ends
/// in `*` after a prefix of it.
fn matches(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(pre) => name.starts_with(pre),
        None => name == p,
    })
}

/// Pattern `p` in the form format `f`'s key gives names (a prefix keyed
/// with a letter after it, which is then taken off, so a format that
/// folds separators keeps the one a prefix ends in).
fn canon(f: &dyn Format, p: &str) -> String {
    match p.strip_suffix('*') {
        Some(pre) => {
            let k = f
                .name_key(&format!("{pre}x"))
                .and_then(|k| k.strip_suffix('x').map(str::to_string))
                .unwrap_or_else(|| pre.to_string());
            format!("{k}*")
        }
        None => f.name_key(p).unwrap_or_else(|| p.to_string()),
    }
}

/// The patterns of a repository's `publish_rules` (each of role admin,
/// the only one): refused where one is not `{"pattern": "<name or
/// prefix*>", "role": "admin"}`.
pub(crate) fn publish_rules(settings: &Value) -> Result<Vec<String>> {
    let bad = |why: &str| Error::Invalid(format!("publish_rules: {why}"));
    let items = match settings.get("publish_rules") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(bad("a list of {\"pattern\": ..., \"role\": \"admin\"}")),
    };
    let mut out = Vec::new();
    for it in items {
        let Some(o) = it.as_object() else {
            return Err(bad("each rule is {\"pattern\": ..., \"role\": \"admin\"}"));
        };
        if let Some(k) = o.keys().find(|k| *k != "pattern" && *k != "role") {
            return Err(bad(&format!("a rule has no {k:?}: pattern and role")));
        }
        let p = o
            .get("pattern")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if p.is_empty() || p.trim_end_matches('*').contains('*') {
            return Err(bad(&format!("{p:?}: a name, or a prefix ending in *")));
        }
        match o.get("role").and_then(Value::as_str) {
            Some("admin") => {}
            other => {
                return Err(bad(&format!(
                    "{p}: role {:?}; admin is the only one",
                    other.unwrap_or("")
                )));
            }
        }
        out.push(p.to_string());
    }
    Ok(out)
}

/// Whether format `f` names packages in a key ([`Format::name_key`]):
/// what `protect_names` and `publish_rules` go by. A format without
/// (deb, files, ...) has neither.
pub fn has_names(f: &dyn Format) -> bool {
    f.name_key("hello").is_some_and(|k| !k.is_empty())
}

/// Checks the settings of a repository of format `f` made (`was`
/// none) or changed from `was`: its rules read, and none set where the
/// format has no names. Rules it had before and keeps are let be: a
/// change of another setting saves, and the repository's warnings say
/// they do nothing ([`unused_publish_rules`]).
pub(crate) fn check_settings(f: &dyn Format, settings: &Value, was: Option<&Value>) -> Result<()> {
    let rules = publish_rules(settings)?;
    if rules.is_empty() || has_names(f) {
        return Ok(());
    }
    if was.is_some_and(|w| publish_rules(w).is_ok_and(|kept| kept == rules)) {
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "publish_rules: {} repositories have no package names for a rule to match; leave it empty",
        f.id()
    )))
}

/// What a repository of format `f` with `settings` is told of its
/// `publish_rules` where its format has no names for them to match: a
/// value kept from before, which does nothing.
pub fn unused_publish_rules(f: &dyn Format, settings: &Value) -> Option<String> {
    let set = publish_rules(settings).is_ok_and(|r| !r.is_empty());
    (set && !has_names(f)).then(|| {
        format!(
            "publish_rules: {} repositories have no package names for a rule to match, so they do nothing; clear them (publish_rules=[])",
            f.id()
        )
    })
}

/// What a rollback's or an import's summary says, after it, of the
/// immutable tags it moves ([`moved_note`]).
const MOVES: &str = " (moves immutable tags ";

/// The note of immutable tags `tags` moved, for a rollback's or an
/// import's summary.
pub(crate) fn moved_note(tags: &[&str]) -> String {
    format!("{MOVES}{})", tags.join(", "))
}

/// A rollback's or an import's summary `s` with the note of the
/// immutable tags `tags` it moves, in place of the one it had (its
/// plan's, made while the repository's tags were others); none where it
/// moves none.
pub(crate) fn with_moved_note(s: &str, tags: &[&str]) -> String {
    let base = s.find(MOVES).map_or(s, |at| &s[..at]);
    match tags.is_empty() {
        true => base.to_string(),
        false => format!("{base}{}", moved_note(tags)),
    }
}

/// The refusal of a rollback or an import job (`origin`) of repository
/// `r` that moves its immutable tags `tags` (as `name:tag`), by one who
/// does not administer it.
pub(crate) fn moves_refused(r: &RepoInfo, origin: &Origin, tags: &[&str]) -> Error {
    let (what, does) = match origin {
        Origin::Rollback { .. } => ("rollback", "rolls them back"),
        _ => ("import", "imports over them"),
    };
    Error::Conflict(format!(
        "the {what} moves immutable tags of {} (immutable_tags): {}; only an admin of {} {does}",
        r.name,
        tags.join(", "),
        r.name
    ))
}

/// Whether a version's summary `s` says it moved immutable tags (a
/// rollback's or an import's): who made it is audited saying so.
pub fn moves_immutable(s: &str) -> bool {
    s.contains(MOVES)
}

/// Whether tag `tag` of image (package) `name` matches one of
/// repository `r`'s `immutable_tags`: by the tag, or as `name:tag`.
pub fn immutable_tag(r: &RepoInfo, name: &str, tag: &str) -> bool {
    let tags = r.setting_list("immutable_tags");
    !tags.is_empty() && (matches(&tags, tag) || matches(&tags, &format!("{name}:{tag}")))
}

/// The tags of repository `r` (format `f`) matching its
/// `immutable_tags` that `changes` move or delete, each as `name:tag`
/// with its change, in order.
pub(crate) fn immutable_moved<'c>(
    r: &RepoInfo,
    f: &dyn Format,
    changes: &'c [Change],
) -> Vec<(String, &'c Change)> {
    if r.setting_list("immutable_tags").is_empty() {
        return Vec::new();
    }
    changes
        .iter()
        .filter(|c| f.pointer_path(&c.path))
        .filter_map(|c| {
            let old = c.old.as_ref()?;
            if c.new.as_ref() == Some(old) {
                return None;
            }
            let it = f.catalog(&c.path, old)?;
            immutable_tag(r, &it.name, &it.version)
                .then(|| (format!("{}:{}", it.name, it.version), c))
        })
        .collect()
}

/// Whether repository `r` protects the names it holds ([`protect_names`],
/// on unless turned off).
fn protects(settings: &Value) -> bool {
    settings
        .get("protect_names")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// Whether a proxy of format `format` saw package `key` upstream (its
/// first sights).
fn upstream_first(tx: &Connection, format: &str, key: &str) -> Result<bool> {
    Ok(tx
        .query_row(
            "SELECT 1 FROM repos r
             WHERE r.format = ?1 AND r.kind = 'proxy'
               AND EXISTS (SELECT 1 FROM first_seen f WHERE f.repo = r.id AND f.name = ?2)
             LIMIT 1",
            params![format, key],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Refuses the commit of `changes` to hosted repository `r` (format
/// `f`), made as `made` says, where its settings do not let it: see the
/// module's words. In the commit's transaction `tx`, before any of it
/// is written.
pub(crate) fn check_commit(
    tx: &Connection,
    r: &RepoInfo,
    f: &dyn Format,
    made: &Made,
    changes: &[Change],
) -> Result<()> {
    if r.kind != Kind::Hosted {
        return Ok(());
    }
    // What a client, a promotion or an import job brings in, as its
    // caller; a rollback, a cleanup, a republish, a dump's import or a
    // sync puts back or takes out what was.
    let upload = made.origin == Origin::Upload;
    let import = made.origin.import_job();
    if !(upload || import || matches!(made.origin, Origin::Change | Origin::Promote { .. })) {
        return Ok(());
    }
    let replace = r.setting_str("replace");
    // A tag that is not moved or deleted: an import job by an admin of
    // the repository may move one, as a rollback, its summary naming it
    // (as it is planned).
    let moved = immutable_moved(r, f, changes);
    if let Some((tag, _)) = moved.first() {
        if !import {
            return Err(Error::Conflict(format!(
                "{tag} is an immutable tag of {} (immutable_tags): it is not moved or deleted",
                r.name
            )));
        }
        if !made.admin {
            let tags: Vec<&str> = moved.iter().map(|(t, _)| t.as_str()).collect();
            return Err(moves_refused(r, &made.origin, &tags));
        }
    }
    let rules: Vec<String> = publish_rules(&r.settings)?
        .iter()
        .map(|p| canon(f, p))
        .collect();
    let protect = protects(&r.settings);
    let key_of = |name: &str| f.name_key(name).filter(|k| !k.is_empty());
    let mut new = HashSet::new();
    for c in changes {
        // A package version's file replaced.
        if !replace.is_empty()
            && let (
                Some(old @ Entry::Blob { sha256: a, .. }),
                Some(e @ Entry::Blob { sha256: b, .. }),
            ) = (&c.old, &c.new)
            && a != b
            && f.replaced(&c.path, old, e)
        {
            match replace {
                "write" => {}
                "admin" if made.admin => {}
                "admin" => {
                    return Err(Error::Conflict(format!(
                        "{} is there with other content: only an admin of {} replaces a package version's file (replace=admin)",
                        c.path, r.name
                    )));
                }
                _ => {
                    return Err(Error::Conflict(format!(
                        "{} is there with other content: {} replaces no package version's file (replace=never)",
                        c.path, r.name
                    )));
                }
            }
        }
        // A name it does not hold yet.
        let Some(e) = &c.new else {
            continue;
        };
        let Some(it) = f.catalog(&c.path, e) else {
            continue;
        };
        let Some(key) = key_of(&it.name) else {
            continue;
        };
        if new.contains(&key) {
            continue;
        }
        let held = tx
            .prepare_cached("SELECT 1 FROM names WHERE repo = ?1 AND name = ?2")?
            .exists(params![r.id, key])?;
        if held {
            continue;
        }
        if !made.admin && matches(&rules, &key) {
            return Err(Error::Conflict(format!(
                "{} is a new name in {}, whose publish_rules give it to its admins: an admin publishes it first",
                it.name, r.name
            )));
        }
        // Which proxy is not said: the uploader may not read it. An
        // import's names are not published here to proxies, so it is
        // not asked to claim them.
        if upload && protect && upstream_first(tx, &r.format, &key)? {
            return Err(Error::Conflict(format!(
                "{} came from upstream first (a proxy of {} repositories here has fetched it): to publish it here, claim it first (pkgpod name claim {} {})",
                it.name, r.format, r.name, it.name
            )));
        }
        new.insert(key);
    }
    Ok(())
}

impl Engine {
    /// Claims package `name` for hosted repository `repo`: its names row
    /// says `claim`, so its first upload is let through though a proxy of
    /// its format saw the name upstream, and those proxies fetch it no
    /// more where the repository protects its names. The name in the
    /// format's key, and whether it was not held so already (a name
    /// uploaded here is). `actor` is who claimed it.
    pub fn claim_name(&self, repo: &str, name: &str, actor: &str) -> Result<(String, bool)> {
        let _ = actor;
        let r = self.repo(repo)?;
        if r.kind != Kind::Hosted {
            return Err(Error::Invalid(format!(
                "{repo} is a {}: names are claimed for hosted repositories",
                r.kind.as_str()
            )));
        }
        let f = self.format(&r.format)?;
        let key = f
            .name_key(name.trim())
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "{} names no packages a proxy fetches: nothing to claim",
                    r.format
                ))
            })?;
        let changed = self.db().write(|tx| {
            Ok::<_, Error>(
                tx.execute(
                    "INSERT INTO names (repo, name, first, via) VALUES (?1, ?2, ?3, 'claim')
                 ON CONFLICT (repo, name) DO UPDATE SET via = 'claim'
                 WHERE via NOT IN ('upload', 'claim')",
                    params![r.id, key, now()],
                )? > 0,
            )
        })?;
        Ok((key, changed))
    }

    /// Lets go of package `name` in hosted repository `repo`: its names
    /// row (the name uploaded or claimed there) goes, so proxies of its
    /// format fetch the name again and its next upload here is a first
    /// one. Refused while the repository has a version of it: in its
    /// current version, or in any it keeps (an older one retention
    /// keeps, a labelled one, a hotfix's), which is served still at its
    /// number or label. The name in the format's key.
    pub fn release_name(&self, repo: &str, name: &str) -> Result<String> {
        let r = self.repo(repo)?;
        if r.kind != Kind::Hosted {
            return Err(Error::Invalid(format!(
                "{repo} is a {}: names are released in hosted repositories",
                r.kind.as_str()
            )));
        }
        let f = self.format(&r.format)?;
        let key_of = |n: &str| f.name_key(n.trim()).filter(|k| !k.is_empty());
        let key = key_of(name).ok_or_else(|| {
            Error::Invalid(format!(
                "{} names no packages a proxy fetches: nothing to release",
                r.format
            ))
        })?;
        // Under its lock: no commit brings a version of it meanwhile.
        let l = self.lock(r.id);
        let _g = l.lock().unwrap_or_else(|e| e.into_inner());
        let rows: Vec<(String, String)> = self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT DISTINCT name, version FROM catalog WHERE repo = ?1 ORDER BY name, version",
            )?;
            st.query_map([r.id], |x| Ok((x.get(0)?, x.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let left: Vec<String> = rows
            .into_iter()
            .filter(|(n, _)| key_of(n).as_deref() == Some(key.as_str()))
            .map(|(n, v)| format!("{n} {v}"))
            .collect();
        if !left.is_empty() {
            let more = left.len().saturating_sub(5);
            let mut named = left.into_iter().take(5).collect::<Vec<_>>().join(", ");
            if more > 0 {
                named.push_str(&format!(" and {more} more"));
            }
            return Err(Error::Conflict(format!(
                "{repo} still has {named}: a name is released once its versions are removed"
            )));
        }
        if let Some((seq, labels, it)) = self.kept_with(&r, f.as_ref(), &key)? {
            let labels = match labels.is_empty() {
                true => String::new(),
                false => format!(" (label {})", labels.join(", ")),
            };
            return Err(Error::Conflict(format!(
                "{repo} still has {} {} in version {seq}{labels}: a name is released once no version kept has it (retention: keep_versions, keep_days; a label keeps its version)",
                it.name, it.version
            )));
        }
        let n = self.db().write(|tx| {
            tx.execute(
                "DELETE FROM names WHERE repo = ?1 AND name = ?2",
                params![r.id, key],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!(
                "{repo} holds no name {}",
                name.trim()
            )));
        }
        Ok(key)
    }

    /// A version repository `r` (of format `f`) keeps besides its current
    /// one that has a package of name `key` (in the format's key), the
    /// newest first: its number, its labels and the package version it
    /// has. Each kept tree is read where it is not the current one's.
    fn kept_with(
        &self,
        r: &RepoInfo,
        f: &dyn Format,
        key: &str,
    ) -> Result<Option<(i64, Vec<String>, crate::Item)>> {
        let cur = self.current(r)?.map_or_else(crate::tree::empty, |v| v.root);
        let mut read = HashSet::from([cur]);
        for v in self.versions_where(r.id, "?2 = ?2", 0)? {
            if !read.insert(v.root) {
                continue;
            }
            for c in self.objects().diff(&cur, &v.root)? {
                if let Some(e) = &c.new
                    && let Some(it) = f.catalog(&c.path, e)
                    && f.name_key(&it.name).as_deref() == Some(key)
                {
                    return Ok(Some((v.seq, v.labels, it)));
                }
            }
        }
        Ok(None)
    }

    /// The hosted repositories of format `format` that publish package
    /// `key` (in the format's key) and protect their names: uploaded
    /// there or claimed. A proxy of the format fetches it not.
    pub fn published_here(&self, format: &str, key: &str) -> Result<Vec<String>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT r.name, r.settings FROM names n JOIN repos r ON r.id = n.repo
                 WHERE n.name = ?2 AND n.via IN ('upload', 'claim')
                   AND r.format = ?1 AND r.kind = 'hosted'
                 ORDER BY r.name",
            )?;
            let rows = st.query_map(params![format, key], |x| {
                Ok((x.get::<_, String>(0)?, x.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (name, settings) = row?;
                let s: Value = serde_json::from_str(&settings).unwrap_or(Value::Null);
                if protects(&s) {
                    out.push(name);
                }
            }
            Ok::<_, rusqlite::Error>(out)
        })?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pkgpod_base::db::Db;
    use serde_json::json;

    use super::*;
    use crate::format::NoSigner;
    use crate::settings::Field;
    use crate::{Actor, Item, NewRepo};

    /// Files named `<dir>/<name>_<version>`; those under `tags/` are
    /// pointers.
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
        fn settings(&self, _kind: Kind) -> Vec<Field> {
            vec![
                crate::settings::replace_field("admin"),
                Field::list("immutable_tags", "Tags not moved."),
            ]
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
        fn pointer_path(&self, path: &str) -> bool {
            path.starts_with("tags/")
        }
    }

    /// Files with no package names.
    struct Plain;

    impl Format for Plain {
        fn id(&self) -> &'static str {
            "plain"
        }
        fn title(&self) -> &'static str {
            "Plain"
        }
        fn kinds(&self) -> &'static [Kind] {
            &[Kind::Hosted]
        }
    }

    fn engine(dir: &std::path::Path) -> Engine {
        let db = Arc::new(Db::open(&dir.join("pkgpod.db")).unwrap());
        Engine::open(
            db,
            &dir.join("main"),
            vec![Arc::new(Toy), Arc::new(Plain)],
            Arc::new(NoSigner),
        )
        .unwrap()
    }

    fn hosted(e: &Engine, name: &str, settings: Value) -> Result<RepoInfo> {
        let n = NewRepo {
            name: name.into(),
            format: "toy".into(),
            kind: Kind::Hosted,
            storage: None,
            settings,
        };
        e.create_repo(n, "test")
    }

    fn blob(r: &RepoInfo, body: &str) -> Entry {
        let (sha, size) = r.store().put_bytes(body.as_bytes()).unwrap();
        Entry::blob(sha, size, Value::Null)
    }

    /// Uploads `entry` at `path` (none: removes it) as `admin` or not.
    fn upload(
        e: &Engine,
        r: &RepoInfo,
        path: &str,
        entry: Option<Entry>,
        admin: bool,
    ) -> Result<()> {
        let by = Actor {
            name: "dev",
            reads: None,
            admin,
        };
        e.change(r, by, |_, ed| {
            ed.set_origin(Origin::Upload);
            match entry {
                Some(x) => ed.put(path, x)?,
                None => {
                    ed.remove(path)?;
                }
            }
            Ok(format!("put {path}"))
        })
        .map(|_| ())
    }

    fn conflict(r: Result<()>, says: &str) {
        match r {
            Err(Error::Conflict(m)) => assert!(m.contains(says), "{m}"),
            other => panic!("not a conflict saying {says:?}: {other:?}"),
        }
    }

    /// A package version's file of other content: by an admin only
    /// (admin, the default here), by anyone who writes (write), by none
    /// (never). The same content, or another version, is no
    /// replacement.
    #[test]
    fn replace_as_the_setting_says() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "acme", json!({})).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        upload(&e, &r, "p/hello_1", Some(one.clone()), false).unwrap();
        upload(&e, &r, "p/hello_2", Some(two.clone()), false).unwrap();
        upload(&e, &r, "p/hello_1", Some(one.clone()), false).unwrap();
        conflict(
            upload(&e, &r, "p/hello_1", Some(two.clone()), false),
            "replace=admin",
        );
        upload(&e, &r, "p/hello_1", Some(two.clone()), true).unwrap();

        let w = hosted(&e, "open", json!({"replace": "write"})).unwrap();
        upload(&e, &w, "p/hello_1", Some(one.clone()), false).unwrap();
        upload(&e, &w, "p/hello_1", Some(two.clone()), false).unwrap();

        let n = hosted(&e, "shut", json!({"replace": "never"})).unwrap();
        upload(&e, &n, "p/hello_1", Some(one.clone()), true).unwrap();
        conflict(
            upload(&e, &n, "p/hello_1", Some(two.clone()), true),
            "replace=never",
        );
        // Removed and put back other: not a change of one file.
        upload(&e, &n, "p/hello_1", None, true).unwrap();
        upload(&e, &n, "p/hello_1", Some(two), true).unwrap();
    }

    /// A plan is applied as who applies it is now: a change of a file's
    /// content, which replace=admin leaves to admins, planned by an
    /// admin, is refused as applied by one who administers the
    /// repository no more, and applied by one who does.
    #[test]
    fn a_plan_replaces_as_its_applier_may() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "acme", json!({})).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        upload(&e, &r, "p/hello_1", Some(one), false).unwrap();
        let dev = |admin| Actor {
            name: "dev",
            reads: None,
            admin,
        };
        let plan = e
            .preview("acme", dev(true), |_, ed| {
                ed.put("p/hello_1", two)?;
                Ok("put p/hello_1".into())
            })
            .unwrap();
        conflict(e.apply(&plan, dev(false)).map(drop), "replace=admin");
        assert!(e.apply(&plan, dev(true)).unwrap().version.is_some());
    }

    /// A new name matching a publish rule is published first by an
    /// admin; then anyone who writes publishes its versions. Rules that
    /// do not read are refused.
    #[test]
    fn publish_rules_give_new_names_to_admins() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let rules = json!({"publish_rules": [{"pattern": "Acme-*", "role": "admin"}]});
        let r = hosted(&e, "acme", rules).unwrap();
        let one = blob(&r, "one");
        conflict(
            upload(&e, &r, "p/acme-tool_1", Some(one.clone()), false),
            "publish_rules",
        );
        upload(&e, &r, "p/hello_1", Some(one.clone()), false).unwrap();
        upload(&e, &r, "p/acme-tool_1", Some(one.clone()), true).unwrap();
        upload(&e, &r, "p/acme-tool_2", Some(blob(&r, "two")), false).unwrap();
        for bad in [
            json!([{"pattern": "a*b", "role": "admin"}]),
            json!([{"pattern": "acme", "role": "write"}]),
            json!([{"pattern": "acme", "role": "admin", "who": 1}]),
            json!("acme"),
        ] {
            let got = hosted(&e, "bad", json!({ "publish_rules": bad }));
            assert!(matches!(got, Err(Error::Invalid(_))), "{bad}: {got:?}");
        }
    }

    /// A first upload of a name a proxy of the format saw upstream is
    /// refused until the name is claimed; a repository that protects no
    /// names takes it. What is uploaded or claimed is published here to
    /// the format's proxies, where names are protected.
    #[test]
    fn names_a_proxy_saw_are_claimed_first() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "acme", json!({})).unwrap();
        let open = hosted(&e, "open", json!({"protect_names": false})).unwrap();
        e.db()
            .write(|tx| {
                tx.execute_batch(
                    "INSERT INTO repos (name, format, kind, storage, settings, created)
                       VALUES ('up', 'toy', 'proxy', 'main', '{}', 1);
                     INSERT INTO first_seen (repo, name, version, at, since)
                       VALUES (last_insert_rowid(), 'left-pad', '1', 1, 1);",
                )
            })
            .unwrap();
        let one = blob(&r, "one");
        // Which proxy is not said: the uploader may not read it.
        conflict(
            upload(&e, &r, "p/Left-Pad_1", Some(one.clone()), true),
            "Left-Pad came from upstream first (a proxy of toy repositories here has fetched it): to publish it here, claim it first (pkgpod name claim acme Left-Pad)",
        );
        upload(&e, &open, "p/left-pad_1", Some(one.clone()), false).unwrap();
        assert_eq!(
            e.published_here("toy", "left-pad").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            e.claim_name("acme", "Left-Pad", "admin").unwrap(),
            ("left-pad".into(), true)
        );
        assert_eq!(e.published_here("toy", "left-pad").unwrap(), ["acme"]);
        upload(&e, &r, "p/Left-Pad_1", Some(one.clone()), false).unwrap();
        assert_eq!(
            e.claim_name("acme", "left-pad", "admin").unwrap(),
            ("left-pad".into(), false)
        );
        upload(&e, &r, "p/hello_1", Some(one), false).unwrap();
        assert_eq!(e.published_here("toy", "hello").unwrap(), ["acme"]);
    }

    /// A name that came in by an import (or a promotion) is not
    /// published here to proxies; an upload of it makes it so, as a
    /// first upload would. A claim stays a claim.
    #[test]
    fn an_upload_publishes_a_name_that_came_in_otherwise() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "acme", json!({})).unwrap();
        e.change(&r, "admin", |_, ed| {
            ed.set_origin(Origin::Import {
                dump: false,
                version: None,
                was: None,
            });
            ed.put("p/hello_1", blob(&r, "one"))?;
            ed.put("p/world_1", blob(&r, "world"))?;
            Ok("import".into())
        })
        .unwrap();
        assert!(e.published_here("toy", "hello").unwrap().is_empty());
        upload(&e, &r, "p/hello_2", Some(blob(&r, "two")), false).unwrap();
        assert_eq!(e.published_here("toy", "hello").unwrap(), ["acme"]);
        assert!(e.published_here("toy", "world").unwrap().is_empty());
        e.claim_name("acme", "world", "admin").unwrap();
        upload(&e, &r, "p/world_2", Some(blob(&r, "two")), false).unwrap();
        let via: String = e
            .db()
            .read(|c| {
                c.query_row(
                    "SELECT via FROM names WHERE repo = ?1 AND name = 'world'",
                    [r.id],
                    |x| x.get(0),
                )
            })
            .unwrap();
        assert_eq!(via, "claim");
    }

    /// A tag an immutable_tags pattern matches is not moved or deleted
    /// once there, by an admin either; another tag is.
    #[test]
    fn immutable_tags_stay() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "img", json!({"immutable_tags": ["v*"]})).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        upload(&e, &r, "tags/app_v1", Some(one.clone()), false).unwrap();
        upload(&e, &r, "tags/app_latest", Some(one.clone()), false).unwrap();
        conflict(
            upload(&e, &r, "tags/app_v1", Some(two.clone()), true),
            "immutable tag",
        );
        conflict(upload(&e, &r, "tags/app_v1", None, true), "immutable tag");
        upload(&e, &r, "tags/app_latest", Some(two), true).unwrap();
    }

    /// publish_rules are refused where the format has no package names
    /// for them to match; an empty list is not.
    #[test]
    fn publish_rules_need_package_names() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let plain = |name: &str, settings: Value| {
            let n = NewRepo {
                name: name.into(),
                format: "plain".into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            e.create_repo(n, "test")
        };
        let rules = json!({"publish_rules": [{"pattern": "acme-*", "role": "admin"}]});
        let err = plain("docs", rules.clone()).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        assert!(
            err.to_string()
                .contains("plain repositories have no package names"),
            "{err}"
        );
        plain("docs", json!({"publish_rules": []})).unwrap();
        hosted(&e, "acme", rules.clone()).unwrap();
        assert!(has_names(&Toy) && !has_names(&Plain));
        assert_eq!(unused_publish_rules(&Toy, &rules), None);

        // Rules kept from before (an import) are let be, with a
        // warning: another setting saves; a change that sets them is
        // refused; clearing them saves.
        let kept = json!([{"pattern": "acme-*", "role": "admin"}]);
        e.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = json_set(settings, '$.publish_rules', json(?1))
                     WHERE name = 'docs'",
                    [kept.to_string()],
                )
            })
            .unwrap();
        let docs = e.repo("docs").unwrap();
        let said = unused_publish_rules(&Plain, &docs.settings).unwrap();
        assert!(
            said.contains("plain repositories have no package names"),
            "{said}"
        );
        let r = e
            .update_settings("docs", &json!({"visibility": "public"}))
            .unwrap();
        assert_eq!(r.settings["publish_rules"], kept);
        e.update_settings("docs", &json!({"publish_rules": kept.clone()}))
            .unwrap();
        let other = json!({"publish_rules": [{"pattern": "other", "role": "admin"}]});
        let err = e.update_settings("docs", &other).unwrap_err();
        assert!(err.to_string().contains("no package names"), "{err}");
        let r = e
            .update_settings("docs", &json!({"publish_rules": []}))
            .unwrap();
        assert_eq!(unused_publish_rules(&Plain, &r.settings), None);
    }

    /// A cleanup keeps a tag immutable_tags name, and says so in its
    /// summary; a rollback by an admin of the repository moves one, and
    /// says which; a writer's is refused, naming it, while one that
    /// moves none is a writer's to make. An admin's plan is refused
    /// where it is applied by one who does not administer the
    /// repository (an admin no more), the tag left; an admin applies it.
    #[test]
    fn immutable_tags_kept_by_cleanup_moved_by_rollback() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "img", json!({"immutable_tags": ["v*"]})).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        upload(&e, &r, "tags/app_latest", Some(one.clone()), false).unwrap();
        let now = || e.current(&e.repo("img").unwrap()).unwrap().unwrap();
        let before = now().seq;
        upload(&e, &r, "tags/app_v1", Some(one.clone()), false).unwrap();
        upload(&e, &r, "tags/app_latest", Some(two), true).unwrap();
        let out = e
            .change(&r, "pkgpod", |_, ed| {
                ed.set_origin(Origin::Cleanup);
                ed.remove("tags/app_v1")?;
                ed.remove("tags/app_latest")?;
                Ok("cleanup: removed 2 tags".into())
            })
            .unwrap();
        assert_eq!(
            out.summary,
            "cleanup: removed 2 tags; kept immutable tags app:v1"
        );
        let at = |p: &str| e.objects().resolve(&now().root, p).unwrap();
        assert_eq!(at("tags/app_v1"), Some(one.clone()));
        assert_eq!(at("tags/app_latest"), None);
        conflict(
            e.plan_rollback("img", before, "dev").map(|_| ()),
            "the rollback moves immutable tags of img (immutable_tags): app:v1; only an admin of img rolls them back",
        );
        e.plan_rollback("img", before + 1, "dev").unwrap();
        let admin = Actor {
            name: "admin",
            reads: None,
            admin: true,
        };
        let plan = e.plan_rollback("img", before, admin).unwrap();
        assert_eq!(
            plan.summary,
            format!("rollback to version {before} (moves immutable tags app:v1)")
        );
        assert!(moves_immutable(&plan.summary) && !moves_immutable(&out.summary));
        conflict(
            e.apply(&plan, "admin").map(|_| ()),
            "the rollback moves immutable tags of img (immutable_tags): app:v1; only an admin of img rolls them back",
        );
        assert_eq!(at("tags/app_v1"), Some(one));
        e.apply(&plan, admin).unwrap();
        assert_eq!(at("tags/app_v1"), None);
    }

    /// A rollback planned before its tags were immutable names none it
    /// moves: applied by an admin once they are, its summary and its
    /// version's name those it moves then. One planned while they were,
    /// applied once they are not, names none.
    #[test]
    fn an_applied_rollback_names_the_tags_it_moves_now() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "img", json!({})).unwrap();
        let now = || e.current(&e.repo("img").unwrap()).unwrap().unwrap();
        upload(&e, &r, "tags/app_v1", Some(blob(&r, "one")), true).unwrap();
        let before = now().seq;
        upload(&e, &r, "tags/app_v1", Some(blob(&r, "two")), true).unwrap();
        let admin = Actor {
            name: "admin",
            reads: None,
            admin: true,
        };
        let plan = e.plan_rollback("img", before, admin).unwrap();
        assert_eq!(plan.summary, format!("rollback to version {before}"));
        e.update_settings("img", &json!({"immutable_tags": ["v*"]}))
            .unwrap();
        let out = e.apply(&plan, admin).unwrap();
        let said = format!("rollback to version {before} (moves immutable tags app:v1)");
        assert_eq!(out.summary, said);
        assert!(moves_immutable(&out.summary));
        let v = out.version.unwrap();
        assert_eq!(e.version("img", v.seq).unwrap().summary, said);

        let plan = e.plan_rollback("img", v.seq - 1, admin).unwrap();
        assert!(moves_immutable(&plan.summary), "{}", plan.summary);
        e.update_settings("img", &json!({"immutable_tags": []}))
            .unwrap();
        let out = e.apply(&plan, admin).unwrap();
        let said = format!("rollback to version {}", v.seq - 1);
        assert_eq!(out.summary, said);
        assert_eq!(now().summary, said);
    }

    /// A name is released once the repository has no version of it,
    /// in its current version or any it keeps (an older one, a labelled
    /// one): proxies may fetch it again. Its first sights went with its
    /// last version, as a cleanup's or a removal's; one with versions
    /// left keeps them.
    #[test]
    fn names_released_once_no_version_is_left() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = hosted(&e, "acme", json!({})).unwrap();
        upload(&e, &r, "p/Hello_1", Some(blob(&r, "one")), false).unwrap();
        upload(&e, &r, "p/Hello_2", Some(blob(&r, "two")), false).unwrap();
        assert_eq!(e.published_here("toy", "hello").unwrap(), ["acme"]);
        let remove = |path: &str, origin: Origin| {
            e.change(&r, "dev", |_, ed| {
                ed.set_origin(origin);
                ed.remove(path)?;
                Ok(format!("remove {path}"))
            })
            .unwrap()
        };
        remove("p/Hello_1", Origin::Change);
        let seen = e.first_seen(r.id, "Hello").unwrap();
        assert_eq!(seen.keys().collect::<Vec<_>>(), ["1", "2"]);
        conflict(
            e.release_name("acme", "hello").map(|_| ()),
            "acme still has Hello 2",
        );
        remove("p/Hello_2", Origin::Cleanup);
        assert!(e.first_seen(r.id, "Hello").unwrap().is_empty());
        // Kept versions have it still: the newest of them is named.
        let seq = e.current(&e.repo("acme").unwrap()).unwrap().unwrap().seq;
        conflict(
            e.release_name("acme", "hello").map(|_| ()),
            &format!(
                "acme still has Hello 2 in version {}: a name is released once no version kept has it",
                seq - 1
            ),
        );
        // Retention takes them, but a labelled one.
        e.label("acme", "lts", Some(seq - 2), "", false, "admin")
            .unwrap();
        let none = json!({"keep_versions": 0, "keep_days": 0});
        let r = e.update_settings("acme", &none).unwrap();
        e.prune(&r).unwrap();
        conflict(
            e.release_name("acme", "hello").map(|_| ()),
            &format!("acme still has Hello 1 in version {} (label lts)", seq - 2),
        );
        e.unlabel("acme", "lts").unwrap();
        e.prune(&r).unwrap();
        assert_eq!(e.release_name("acme", "HELLO").unwrap(), "hello");
        assert!(e.published_here("toy", "hello").unwrap().is_empty());
        assert!(matches!(
            e.release_name("acme", "hello"),
            Err(Error::NotFound(_))
        ));
        let plain = NewRepo {
            name: "docs".into(),
            format: "plain".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        e.create_repo(plain, "test").unwrap();
        assert!(matches!(
            e.release_name("docs", "hello"),
            Err(Error::Invalid(_))
        ));
    }

    /// An import job is judged as its caller: a writer's that replaces a
    /// package version's file (replace=admin), brings a name
    /// publish_rules give to admins or moves an immutable tag is refused
    /// (the tags named), an admin's taken in, its summary naming the tags
    /// it moves. A dump's import puts back what was, a writer's too. What
    /// tells the two apart is the dump's mark, not whether a version is
    /// named.
    #[test]
    fn an_import_job_replaces_and_publishes_as_its_caller() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let rules = json!({"publish_rules": [{"pattern": "acme-*", "role": "admin"}]});
        let r = hosted(&e, "acme", rules).unwrap();
        // Its tags' files replaced by whoever writes.
        let tags = json!({"immutable_tags": ["v*"], "replace": "write"});
        let img = hosted(&e, "img", tags).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        upload(&e, &r, "p/hello_1", Some(one.clone()), false).unwrap();
        upload(&e, &img, "tags/app_v1", Some(one.clone()), false).unwrap();
        upload(&e, &img, "tags/app_v2", Some(one.clone()), false).unwrap();
        // Puts `paths` into `r` as an import: a dump's where `dump`, of
        // version 1 where `version`.
        let import_in = |r: &RepoInfo, paths: &[&str], entry: &Entry, admin, how: (bool, bool)| {
            let (dump, version) = how;
            let by = Actor {
                name: "dev",
                reads: None,
                admin,
            };
            e.change(r, by, |_, ed| {
                ed.set_origin(Origin::Import {
                    dump,
                    version: version.then_some(1),
                    was: None,
                });
                for p in paths {
                    ed.put(p, entry.clone())?;
                }
                Ok(format!("imported {}", paths.join(", ")))
            })
        };
        const JOB: (bool, bool) = (false, false);
        const DUMP: (bool, bool) = (true, true);
        let import = |path: &str, entry: &Entry, admin: bool, how: (bool, bool)| {
            import_in(&r, &[path], entry, admin, how)
        };
        let refused = |path: &str, how: (bool, bool), says: &str| {
            conflict(import(path, &two, false, how).map(drop), says);
        };
        refused("p/hello_1", JOB, "replace=admin");
        refused(
            "p/acme-tool_1",
            JOB,
            "acme-tool is a new name in acme, whose publish_rules give it to its admins",
        );
        // A version named is no dump's mark: judged as a job.
        refused("p/hello_1", (false, true), "replace=admin");
        import("p/hello_1", &two, true, JOB).unwrap();
        import("p/acme-tool_1", &two, true, JOB).unwrap();

        let tags = ["tags/app_v1", "tags/app_v2"];
        let at = |p: &str| {
            let v = e.current(&e.repo("img").unwrap()).unwrap().unwrap();
            e.objects().resolve(&v.root, p).unwrap()
        };
        conflict(
            import_in(&img, &tags, &two, false, JOB).map(drop),
            "the import moves immutable tags of img (immutable_tags): app:v1, app:v2; only an admin of img imports over them",
        );
        assert_eq!(at("tags/app_v1"), Some(one.clone()));
        let out = import_in(&img, &tags, &two, true, JOB).unwrap();
        assert_eq!(
            out.summary,
            "imported tags/app_v1, tags/app_v2 (moves immutable tags app:v1, app:v2)"
        );
        assert!(moves_immutable(&out.summary));
        assert_eq!(at("tags/app_v1"), Some(two.clone()));

        // A dump's, a writer's: what was, put back.
        import("p/hello_1", &one, false, DUMP).unwrap();
        import("p/acme-dump_1", &one, false, DUMP).unwrap();
        let out = import_in(&img, &tags[..1], &one, false, DUMP).unwrap();
        assert!(moves_immutable(&out.summary), "{}", out.summary);
        // Marked, with no version named: a dump's still.
        import("p/hello_1", &two, false, (true, false)).unwrap();
        import_in(&img, &tags[..1], &two, false, (true, false)).unwrap();
    }

    /// An import is a dump's by its mark alone, as it is kept: one
    /// without reads as an import job's.
    #[test]
    fn a_dump_import_is_marked() {
        let dump = Origin::Import {
            dump: true,
            version: None,
            was: None,
        };
        let job = Origin::Import {
            dump: false,
            version: Some(3),
            was: None,
        };
        assert!(dump.from_dump() && !dump.import_job());
        assert!(job.import_job() && !job.from_dump());
        assert!(!Origin::Upload.from_dump() && !Origin::Upload.import_job());
        let kept = serde_json::to_string(&dump).unwrap();
        assert_eq!(kept, r#"{"kind":"import","dump":true}"#);
        let read: Origin = serde_json::from_str(r#"{"kind":"import","version":3}"#).unwrap();
        assert_eq!(read, job);
    }

    /// Lane s (P11a): a dry run is refused as its commit would be
    /// (replace, publish_rules, immutable tags), and commits nothing.
    #[test]
    fn a_dry_run_is_refused_as_its_commit() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let rules = json!({
            "replace": "never",
            "immutable_tags": ["v*"],
            "publish_rules": [{"pattern": "acme-*", "role": "admin"}],
        });
        let r = hosted(&e, "acme", rules).unwrap();
        let (one, two) = (blob(&r, "one"), blob(&r, "two"));
        upload(&e, &r, "p/hello_1", Some(one.clone()), true).unwrap();
        upload(&e, &r, "tags/app_v1", Some(one.clone()), true).unwrap();
        let seq = || e.current(&e.repo("acme").unwrap()).unwrap().unwrap().seq;
        let before = seq();
        let dry = |path: &str, entry: &Entry, admin: bool| {
            let by = Actor {
                name: "dev",
                reads: None,
                admin,
            };
            let entry = entry.clone();
            e.dry_run(&r, by, None, |_, ed| {
                ed.set_origin(Origin::Upload);
                ed.put(path, entry)?;
                Ok(format!("put {path}"))
            })
        };
        let ran = dry("p/hello_2", &two, false).unwrap();
        assert_eq!(ran.changes.len(), 1);
        assert_eq!(ran.summary, "put p/hello_2");
        assert!(ran.judged.is_none());
        conflict(dry("p/hello_1", &two, true).map(drop), "replace=never");
        conflict(dry("p/acme-tool_1", &one, false).map(drop), "publish_rules");
        dry("p/acme-tool_1", &one, true).unwrap();
        conflict(dry("tags/app_v1", &two, true).map(drop), "immutable_tags");
        assert_eq!(seq(), before);
    }
}
