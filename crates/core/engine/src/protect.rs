// SPDX-License-Identifier: AGPL-3.0-only

//! Who may publish what in a hosted repository, as its settings say,
//! checked as a version is committed (in its transaction, before any of
//! it is written), whoever wrote it and through whichever address:
//!
//! - `replace` (never, admin, write; the formats that have it): a change
//!   of a package version's file to other content ([`Format::replaced`])
//!   by an upload, a change or a promotion is allowed only as it says.
//!   Where uploads ask for a replacement (a `replace` parameter), they
//!   still do: the setting says who may.
//! - `publish_rules` (`[{pattern, role: admin}]`): a new name matching
//!   one is published first by an admin of the repository.
//! - `protect_names` (on by default): a first upload of a name a proxy of
//!   the same format already saw upstream is refused until the name is
//!   claimed ([`Engine::claim_name`]); and the names published here or
//!   claimed are not fetched by proxies of the same format
//!   ([`Engine::published_here`]).
//! - `immutable_tags` (OCI): a tag matching one is not moved or deleted.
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

/// Checks the settings of a repository made or changed: its rules read.
pub(crate) fn check_settings(settings: &Value) -> Result<()> {
    publish_rules(settings).map(|_| ())
}

/// Whether repository `r` protects the names it holds ([`protect_names`],
/// on unless turned off).
fn protects(settings: &Value) -> bool {
    settings
        .get("protect_names")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// A proxy of format `format` that saw package `key` upstream (its first
/// sights), if one did.
fn upstream_first(tx: &Connection, format: &str, key: &str) -> Result<Option<String>> {
    Ok(tx
        .query_row(
            "SELECT r.name FROM repos r
             WHERE r.format = ?1 AND r.kind = 'proxy'
               AND EXISTS (SELECT 1 FROM first_seen f WHERE f.repo = r.id AND f.name = ?2)
             ORDER BY r.name LIMIT 1",
            params![format, key],
            |x| x.get(0),
        )
        .optional()?)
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
    // What a client or a promotion brings in; a rollback, a cleanup, a
    // republish, an import or a sync puts back or takes out what was.
    let upload = made.origin == Origin::Upload;
    if !(upload || matches!(made.origin, Origin::Change | Origin::Promote { .. })) {
        return Ok(());
    }
    let replace = r.setting_str("replace");
    let tags = r.setting_list("immutable_tags");
    let rules: Vec<String> = publish_rules(&r.settings)?
        .iter()
        .map(|p| canon(f, p))
        .collect();
    let protect = protects(&r.settings);
    let key_of = |name: &str| f.name_key(name).filter(|k| !k.is_empty());
    let mut new = HashSet::new();
    for c in changes {
        // A tag that is not moved or deleted.
        if !tags.is_empty()
            && f.pointer_path(&c.path)
            && let Some(old) = &c.old
            && c.new.as_ref() != Some(old)
            && let Some(it) = f.catalog(&c.path, old)
            && (matches(&tags, &it.version)
                || matches(&tags, &format!("{}:{}", it.name, it.version)))
        {
            return Err(Error::Conflict(format!(
                "{}:{} is an immutable tag of {} (immutable_tags): it is not moved or deleted",
                it.name, it.version, r.name
            )));
        }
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
        if upload
            && protect
            && let Some(proxy) = upstream_first(tx, &r.format, &key)?
        {
            return Err(Error::Conflict(format!(
                "{} came from upstream first ({proxy} has fetched it): to publish it here, claim it first (pkgpod names claim {} {})",
                it.name, r.name, it.name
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
        conflict(
            upload(&e, &r, "p/Left-Pad_1", Some(one.clone()), true),
            "pkgpod names claim acme Left-Pad",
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
}
