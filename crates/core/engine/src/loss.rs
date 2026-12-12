// SPDX-License-Identifier: AGPL-3.0-only

//! What an operation that cannot be undone would lose, read before it
//! is done so that its caller can say so and ask first: deleting a
//! repository ([`Engine::loss_of_delete`]), settings that keep fewer
//! versions (`keep_versions` or `keep_days` lowered, a mirror's
//! `versions` turned off: [`Engine::loss_of_settings`]), and deleting a
//! file's version ([`Engine::loss_of_file_version`]). Each only reads.
//!
//! Bytes are logical, as a measure counts them ([`crate::usage`]): those
//! of the blobs nothing the repository keeps after holds (no version
//! kept, no file's version, no held change), each once; one another
//! repository holds too counts, though its storage keeps it.

use std::collections::HashSet;

use rusqlite::params;
use serde::Serialize;
use serde_json::Value;

use crate::format::RepoInfo;
use crate::usage::{Blobs, Holder};
use crate::{Engine, Error, Kind, Result, settings};

/// The names a loss lists at most.
pub const NAMES: usize = 20;

/// What an operation would lose for good.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Loss {
    /// The repository's versions that go.
    pub versions: u64,
    /// The files that go: the blobs nothing kept after holds (of a
    /// repository deleted, every one it holds; of a proxy, its cached
    /// files); a file's version deleted is one.
    pub files: u64,
    /// Their logical bytes.
    pub bytes: u64,
    /// The held changes that go.
    pub held: u64,
    /// Files and bytes are not counted: a mirror's, whose received tree
    /// its syncs measure, or one on a storage found offline.
    pub unmeasured: bool,
    /// What goes, in words, the first [`NAMES`]: a repository's packages
    /// ("hello 1.0.0"), versions ("version 3: added hello 1.0.0"), a
    /// file's version ("docs/hello.txt version 2").
    pub names: Vec<String>,
}

impl Engine {
    /// What deleting repository `r` loses: its versions, its held
    /// changes, and what it holds, as its last measure found it (one not
    /// measured is measured now, not kept); of a proxy, its cache. Its
    /// packages are named, as its current version holds them (a proxy's,
    /// as it cached them).
    pub fn loss_of_delete(&self, r: &RepoInfo) -> Result<Loss> {
        let (versions, held): (i64, i64) = self.db().read(|c| {
            c.query_row(
                "SELECT (SELECT count(*) FROM versions WHERE repo = ?1),
                        (SELECT count(*) FROM held WHERE repo = ?1)",
                [r.id],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
        })?;
        let mut l = Loss {
            versions: versions.max(0) as u64,
            held: held.max(0) as u64,
            ..Loss::default()
        };
        let names = match r.kind {
            Kind::Hosted => {
                let u = match self.usage(r)? {
                    Some(u) => Some(u),
                    None => match self.walk_usage(r) {
                        Ok(u) => Some(u),
                        Err(Error::Offline(_)) => None,
                        Err(e) => return Err(e),
                    },
                };
                match u {
                    Some(u) => (l.files, l.bytes) = (u.blobs, u.bytes),
                    None => l.unmeasured = true,
                }
                "SELECT DISTINCT name, version FROM catalog WHERE repo = ?1
                 ORDER BY name, version LIMIT ?2"
            }
            Kind::Proxy => {
                (l.files, l.bytes) = self.db().read(|c| {
                    c.query_row(
                        "SELECT count(*), COALESCE(SUM(size), 0) FROM cache
                         WHERE repo = ?1 AND kind = 'file'",
                        [r.id],
                        |x| {
                            Ok((
                                x.get::<_, i64>(0)?.max(0) as u64,
                                x.get::<_, i64>(1)?.max(0) as u64,
                            ))
                        },
                    )
                })?;
                "SELECT DISTINCT name, version FROM cache WHERE repo = ?1 AND name != ''
                 ORDER BY name, version LIMIT ?2"
            }
            Kind::Mirror => {
                l.unmeasured = true;
                "SELECT DISTINCT name, version FROM catalog WHERE repo = ?1
                 ORDER BY name, version LIMIT ?2"
            }
            Kind::Group => return Ok(l),
        };
        l.names = self.db().read(|c| {
            let mut st = c.prepare(names)?;
            st.query_map(params![r.id, NAMES as i64], |x| {
                let (name, version): (String, String) = (x.get(0)?, x.get(1)?);
                Ok(if version.is_empty() {
                    name
                } else {
                    format!("{name} {version}")
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        Ok(l)
    }

    /// What changing repository `r`'s settings by `patch` (as
    /// [`Engine::update_settings`] takes it) loses at once: the versions
    /// retention would let go with them and not now (lower `keep_versions`
    /// or `keep_days`; a mirror's `versions` turned off, which leaves it
    /// without a current version), the files' versions a `file_history`
    /// rule keeping fewer lets go, and the blobs only those name. The
    /// versions retention lets go now already are not counted: they go
    /// at the next commit or collection whatever is set. A patch the
    /// settings refuse is refused here too.
    pub fn loss_of_settings(&self, r: &RepoInfo, patch: &Value) -> Result<Loss> {
        let fields = self.fields(&r.format, r.kind)?;
        let (s, _) = settings::read(&fields, &settings::merge(&r.settings, patch))?;
        let after = RepoInfo {
            settings: s,
            ..r.clone()
        };
        let before: HashSet<i64> = self.prunable(r)?.into_iter().collect();
        let mut then: HashSet<i64> = self.prunable(&after)?.into_iter().collect();
        // A mirror that keeps its syncs no more has no current version
        // (Engine::update_settings): its last goes as retention lets it.
        let uncurrent =
            r.kind == Kind::Mirror && r.setting_bool("versions") && !after.setting_bool("versions");
        if uncurrent
            && let Some(c) = r.current
            && self.prunable_uncurrent(&after, c)?
        {
            then.insert(c);
        }
        let lost: HashSet<i64> = then.difference(&before).copied().collect();
        // Lane d (P10b): the files' versions a rule keeping fewer lets go.
        let trimmed = self.history_trimmed(r, &after)?;
        if lost.is_empty() && trimmed.is_empty() {
            return Ok(Loss::default());
        }
        let (gone, kept): (Vec<_>, Vec<_>) = self
            .version_rows(r.id)?
            .into_iter()
            .filter(|v| lost.contains(&v.id) || !then.contains(&v.id))
            .partition(|v| lost.contains(&v.id));
        let dropped: HashSet<(&str, i64)> = trimmed
            .iter()
            .map(|(p, s, _, _)| (p.as_str(), *s))
            .collect();
        let (mut keep, _) = self.blobs_held_but(r, &kept, &|p, s| dropped.contains(&(p, s)))?;
        keep.sized();
        let mut go = Blobs::new(self.format(&r.format)?.as_ref(), r);
        self.walk_versions(&gone, &mut go, Holder::Version)?;
        for (_, _, sha, size) in &trimmed {
            go.blob(*sha, *size, Holder::History);
        }
        go.sized();
        let mut l = Loss {
            versions: gone.len() as u64,
            names: gone
                .iter()
                .map(|v| format!("version {}: {}", v.seq, v.summary))
                .chain(
                    trimmed
                        .iter()
                        .map(|(p, s, _, _)| format!("{p} version {s}")),
                )
                .take(NAMES)
                .collect(),
            ..Loss::default()
        };
        for (_, size, _) in go.iter().filter(|(d, _, _)| !keep.has(d)) {
            l.files += 1;
            l.bytes += size;
        }
        Ok(l)
    }

    /// The versions of `r`'s files (path, number, blob, size) that rules
    /// of settings `after` keeping fewer than `r`'s let go: those beyond
    /// the newest a path's rule keeps then (0 keeps all; a path no rule
    /// matches keeps what it has).
    fn history_trimmed(
        &self,
        r: &RepoInfo,
        after: &RepoInfo,
    ) -> Result<Vec<(String, i64, pkgpod_base::Digest, u64)>> {
        let (was, rules) = (
            crate::history::Rules::of(r),
            crate::history::Rules::of(after),
        );
        if rules.is_empty() || rules == was {
            return Ok(Vec::new());
        }
        let mut by_path: std::collections::BTreeMap<String, Vec<_>> = Default::default();
        for row in self.history_of(r.id)? {
            by_path.entry(row.0.clone()).or_default().push(row);
        }
        let mut out = Vec::new();
        for (path, mut rows) in by_path {
            let Some(keep) = rules.keep(&path).filter(|k| *k > 0) else {
                continue;
            };
            // Newest first: those past `keep` go.
            rows.sort_by_key(|x| std::cmp::Reverse(x.1));
            out.extend(rows.into_iter().skip(keep as usize));
        }
        Ok(out)
    }

    /// Whether version `c` of `r` (its current one) would be let go by
    /// retention as `r`'s settings say, were it not current.
    fn prunable_uncurrent(&self, r: &RepoInfo, c: i64) -> Result<bool> {
        let (keep, before) = crate::engine::retention(r);
        Ok(self.db().read(|x| {
            x.query_row(
                "SELECT EXISTS (SELECT 1 FROM versions v WHERE v.id = ?1 AND v.repo = ?2
                   AND v.id NOT IN (SELECT version FROM labels WHERE repo = ?2)
                   AND v.created <= ?3
                   AND (SELECT count(*) FROM versions w WHERE w.repo = ?2 AND w.seq > v.seq) >= ?4)",
                params![c, r.id, before, keep],
                |y| y.get(0),
            )
        })?)
    }

    /// What deleting version `seq` of the file at `path` in repository
    /// `r` loses ([`Engine::delete_file_version`]): that version, and its
    /// bytes where nothing else the repository keeps holds its blob.
    /// Refused as the delete is: no such version, or the path's file now.
    pub fn loss_of_file_version(&self, r: &RepoInfo, path: &str, seq: i64) -> Result<Loss> {
        let path = path.trim_matches('/');
        let all = self.file_history(r, path)?;
        let Some(v) = all.into_iter().find(|v| v.seq == seq) else {
            return Err(Error::NotFound(format!(
                "{} keeps no version {seq} of {path}",
                r.name
            )));
        };
        if v.current {
            return Err(Error::Conflict(format!(
                "version {seq} is the file at {path} now: remove or replace the file first"
            )));
        }
        let (mut keep, _) = self.blobs_held(r, &self.version_rows(r.id)?, Some((path, seq)))?;
        keep.sized();
        let own = path.rsplit('/').next() == Some(v.name.as_str());
        Ok(Loss {
            files: 1,
            bytes: if keep.has(&v.sha256) { 0 } else { v.size },
            names: vec![if own {
                format!("{path} version {seq}")
            } else {
                format!("{path} version {seq} ({})", v.name)
            }],
            ..Loss::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::usage::tests::{blob, commit, engine, hold, repo};

    /// Deleting a hosted repository loses its versions, its held changes
    /// and what its last measure found (measured now where it was not);
    /// its packages are named. A mirror's files are not counted.
    #[test]
    fn a_delete_loses_the_versions_held_changes_and_bytes() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(&e, "hello", Kind::Hosted, json!({}));
        let (a, b) = (blob(&r, "aaaa", json!({})), blob(&r, "bb", json!({})));
        commit(&e, &r, &[("a_1.0", Some(&a)), ("b_2.0", Some(&b))]);
        commit(&e, &r, &[("a_1.1", Some(&a))]);
        hold(&e, &r, &[("c_3.0", &blob(&r, "ccc", json!({})))]);
        let versions = e.versions("hello").unwrap().len() as u64;
        let l = e.loss_of_delete(&r).unwrap();
        let want = Loss {
            versions,
            files: 3,
            bytes: 4 + 2 + 3,
            held: 1,
            unmeasured: false,
            names: vec!["a 1.0".into(), "a 1.1".into(), "b 2.0".into()],
        };
        assert_eq!(l, want);
        assert_eq!(e.usage(&r).unwrap(), None, "measured, not kept");
        // Measured: that measure, though it changed since.
        e.measure(&r).unwrap();
        commit(&e, &r, &[("d_4.0", Some(&blob(&r, "dddd", json!({}))))]);
        let l = e.loss_of_delete(&r).unwrap();
        assert_eq!((l.versions, l.files, l.bytes), (versions + 1, 3, 9));
        assert_eq!(l.names.len(), 4);

        let m = repo(&e, "mir", Kind::Mirror, json!({"versions": true}));
        let l = e.loss_of_delete(&m).unwrap();
        assert!(l.unmeasured && l.files == 0 && l.bytes == 0, "{l:?}");
    }

    /// Lowering keep_versions and keep_days loses the versions retention
    /// would let go at once, but labelled ones and those it lets go
    /// already, and the blobs only those name; a blob a held change puts
    /// is not lost. A patch that lowers nothing loses nothing.
    #[test]
    fn lower_retention_loses_what_it_lets_go_at_once() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(&e, "hello", Kind::Hosted, json!({}));
        let (a, b, c) = (
            blob(&r, "aaaa", json!({})),
            blob(&r, "bb", json!({})),
            blob(&r, "ccc", json!({})),
        );
        commit(&e, &r, &[("a_1", Some(&a))]);
        commit(&e, &r, &[("b_1", Some(&b))]);
        commit(&e, &r, &[("b_1", None), ("c_1", Some(&c))]);
        commit(&e, &r, &[("d_1", Some(&blob(&r, "d", json!({}))))]);
        let mut seqs: Vec<i64> = e.versions("hello").unwrap().iter().map(|v| v.seq).collect();
        seqs.sort();
        let n = seqs.len();
        // The one that put a_1 is labelled.
        e.label("hello", "keep", Some(seqs[n - 4]), "", false, "test")
            .unwrap();
        let r = e.repo("hello").unwrap();
        let lower = json!({"keep_versions": 1, "keep_days": 0});
        let l = e.loss_of_settings(&r, &lower).unwrap();
        // Of the versions but the newest two and the labelled one, only
        // the one with b_1 named a blob no other names.
        assert_eq!(l.versions as usize, n - 3, "{l:?}");
        assert_eq!((l.files, l.bytes, l.held), (1, 2, 0), "{l:?}");
        assert_eq!(l.names.len(), n - 3);
        let b_at = seqs[n - 3];
        assert!(
            l.names.contains(&format!("version {b_at}: 1 paths")),
            "{l:?}"
        );
        assert_eq!(
            e.prunable(&RepoInfo {
                settings: settings::merge(&r.settings, &lower),
                ..r.clone()
            })
            .unwrap()
            .len(),
            n - 3
        );
        // Held, b_1's blob is not lost.
        hold(&e, &r, &[("b_9", &b)]);
        let l = e.loss_of_settings(&r, &lower).unwrap();
        assert_eq!((l.files, l.bytes), (0, 0), "{l:?}");
        assert_eq!(l.versions as usize, n - 3);

        // Nothing lowered: nothing lost.
        assert_eq!(
            e.loss_of_settings(&r, &json!({"keep_versions": 60}))
                .unwrap(),
            Loss::default()
        );
        // Lowered already (not yet let go): those go whatever is set.
        e.update_settings("hello", &lower).unwrap();
        let r = e.repo("hello").unwrap();
        assert_eq!(e.prunable(&r).unwrap().len(), n - 3);
        assert_eq!(
            e.loss_of_settings(&r, &json!({"keep_versions": 1}))
                .unwrap(),
            Loss::default()
        );
        // A setting refused is refused here too.
        assert!(e.loss_of_settings(&r, &json!({"keep_days": -1})).is_err());
    }

    /// A mirror whose versions are turned off has no current version:
    /// retention lets its last go too, but a labelled one; kept on, the
    /// current one stays.
    #[test]
    fn a_mirror_turned_unversioned_loses_its_current_version_too() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        repo(
            &e,
            "mir",
            Kind::Mirror,
            json!({"versions": true, "keep_versions": 5, "keep_days": 0}),
        );
        for body in ["m1", "m22"] {
            let m = e.repo("mir").unwrap();
            let mut ed = crate::Edit::new(e.objects(), crate::tree::empty());
            let (d, n) = m.store().put_bytes(body.as_bytes()).unwrap();
            ed.put("a_1", crate::Entry::blob(d, n, Value::Null))
                .unwrap();
            let root = ed.finish().unwrap();
            let base = e.current(&m).unwrap().map(|v| v.seq);
            let ensure = |_: &str, _: &pkgpod_base::Digest| Ok(());
            e.commit_sync(
                &m,
                base,
                root,
                None,
                &[],
                "synced",
                "server",
                &ensure,
                &|_| false,
            )
            .unwrap();
        }
        let m = e.repo("mir").unwrap();
        let all = e.versions("mir").unwrap();
        let current = all.iter().find(|v| Some(v.id) == m.current).unwrap().seq;
        let off = json!({"versions": false});
        assert_eq!(e.loss_of_settings(&m, &off).unwrap(), Loss::default());
        let none = json!({"versions": false, "keep_versions": 0});
        let l = e.loss_of_settings(&m, &none).unwrap();
        assert_eq!(l.versions as usize, all.len(), "{l:?}");
        assert_eq!((l.files, l.bytes), (2, 2 + 3), "{l:?}");
        assert!(
            l.names
                .iter()
                .any(|n| n.starts_with(&format!("version {current}:")))
        );
        // Kept on, its current version stays.
        let l = e
            .loss_of_settings(&m, &json!({"keep_versions": 0}))
            .unwrap();
        assert_eq!(l.versions as usize, all.len() - 1, "{l:?}");
        assert_eq!((l.files, l.bytes), (1, 2), "{l:?}");
        // Labelled, it stays too.
        e.label("mir", "keep", Some(current), "", false, "test")
            .unwrap();
        let m = e.repo("mir").unwrap();
        let l = e.loss_of_settings(&m, &none).unwrap();
        assert_eq!(l.versions as usize, all.len() - 1, "{l:?}");
    }

    /// Deleting a file's version loses it, and its bytes only where
    /// nothing else the repository keeps (a version) holds its blob; the
    /// file now and a version not kept are refused, as the delete
    /// refuses them.
    #[test]
    fn a_file_version_loses_its_bytes_where_nothing_else_holds_them() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(
            &e,
            "hello",
            Kind::Hosted,
            json!({"file_history": ["docs/=0"]}),
        );
        let (x1, x22) = (blob(&r, "x1", json!({})), blob(&r, "x22", json!({})));
        commit(&e, &r, &[("docs/x_1", Some(&x1))]);
        commit(&e, &r, &[("docs/x_1", Some(&x22))]);
        let r = e.repo("hello").unwrap();
        let l = e.loss_of_file_version(&r, "/docs/x_1", 1).unwrap();
        let want = Loss {
            files: 1,
            names: vec!["docs/x_1 version 1".into()],
            ..Loss::default()
        };
        assert_eq!(l, want, "a version still names it");
        e.update_settings("hello", &json!({"keep_versions": 0, "keep_days": 0}))
            .unwrap();
        e.prune(&e.repo("hello").unwrap()).unwrap();
        let l = e.loss_of_file_version(&r, "docs/x_1", 1).unwrap();
        assert_eq!(l, Loss { bytes: 2, ..want });
        assert!(matches!(
            e.loss_of_file_version(&r, "docs/x_1", 2),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            e.loss_of_file_version(&r, "docs/x_1", 9),
            Err(Error::NotFound(_))
        ));
    }

    /// Lane d (P10b): a file_history rule that keeps fewer loses the
    /// files' versions past its count, and the bytes only those name; a
    /// rule keeping as many or more, or none, loses nothing.
    #[test]
    fn a_rule_keeping_fewer_loses_the_files_versions_past_it() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(
            &e,
            "hello",
            Kind::Hosted,
            json!({"file_history": ["docs/=0"], "keep_versions": 0, "keep_days": 0}),
        );
        for body in ["x1", "x22", "x333"] {
            commit(&e, &r, &[("docs/x_1", Some(&blob(&r, body, json!({}))))]);
        }
        let r = e.repo("hello").unwrap();
        let l = e
            .loss_of_settings(&r, &json!({"file_history": ["docs/=2"]}))
            .unwrap();
        let want = Loss {
            files: 1,
            bytes: 2,
            names: vec!["docs/x_1 version 1".into()],
            ..Loss::default()
        };
        assert_eq!(l, want);
        let l = e
            .loss_of_settings(&r, &json!({"file_history": ["docs/=1"]}))
            .unwrap();
        assert_eq!((l.files, l.bytes, l.names.len()), (2, 5, 2), "{l:?}");
        for same in [json!(["docs/=0"]), json!(["docs/=3"]), json!([])] {
            let l = e
                .loss_of_settings(&r, &json!({"file_history": same}))
                .unwrap();
            assert_eq!(l, Loss::default(), "{same}");
        }
    }
}
