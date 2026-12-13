// SPDX-License-Identifier: AGPL-3.0-only

//! A hosted repository's quota: `quota_mib` (0: none) and
//! `quota_refuse` (else uploads past it pass with a warning). What a
//! repository holds is its last measure ([`crate::usage`]) and the
//! bytes the versions committed since added, kept here (in memory: a
//! restart forgets them until the next measure). A change adds the
//! blobs of its new entries the repository did not hold, as its `seen`
//! rows tell (a blob a version of it named once counts as held,
//! though retention let that version go); what its entries reference
//! (an image's layers) is refused before its body as its length tells
//! ([`Engine::quota_room`]), and counted as its upload completes
//! ([`Engine::quota_added`]), sent in chunks or not: a commit that
//! references it adds nothing more, the next measure counts it.
//!
//! An upload ([`gated`]: an upload, a format's operation, a promote, a
//! hotfix, an import job) that adds bytes past a refusing quota is
//! refused ([`Error::Quota`]); one that adds none (a removal, a yank),
//! a rollback, a cleanup or a republish always passes. A repository not
//! measured yet has nothing to go by and passes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use pkgpod_base::Digest;
use rusqlite::params;
use serde::Serialize;

use crate::format::RepoInfo;
use crate::tree::{Change, Entry};
use crate::usage::Usage;
use crate::{Engine, Error, Kind, Origin, Result};

/// A mebibyte, the unit of `quota_mib`.
pub const MIB: u64 = 1 << 20;
/// The share of its quota, in percent, from which a repository is told
/// it is nearly full.
pub const WARN_PERCENT: u64 = 90;

/// How full a repository is of its quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Below [`WARN_PERCENT`].
    Under,
    /// From [`WARN_PERCENT`] up to its quota.
    Warn,
    /// Past its quota.
    Over,
}

impl Level {
    /// The level of `used` bytes of a quota of `quota` bytes.
    pub fn of(used: u64, quota: u64) -> Level {
        if used > quota {
            Level::Over
        } else if u128::from(used) * 100 >= u128::from(quota) * u128::from(WARN_PERCENT) {
            Level::Warn
        } else {
            Level::Under
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Under => "under",
            Level::Warn => "warn",
            Level::Over => "over",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "under" => Some(Level::Under),
            "warn" => Some(Level::Warn),
            "over" => Some(Level::Over),
            _ => None,
        }
    }
}

/// What is told of the quotas of repositories ([`Engine::set_quota_watch`]).
pub trait QuotaWatch: Send + Sync {
    /// A version of `r`, which has a quota, was committed that added
    /// bytes: it holds about `used` now (none: it was never measured).
    /// Called with `r`'s lock held: it must not wait for long.
    fn committed(&self, r: &RepoInfo, used: Option<u64>);
    /// `r` was measured ([`Engine::measure`]) and holds `u.bytes`.
    fn measured(&self, r: &RepoInfo, u: &Usage);
}

/// What the engine keeps of quotas.
#[derive(Default)]
pub(crate) struct Quotas {
    /// By repository id: the bytes the versions committed since its
    /// last measure added (a commit that ends while a measure walks may
    /// be counted by neither: the next measure finds it).
    added: Mutex<HashMap<i64, u64>>,
    watch: RwLock<Option<Arc<dyn QuotaWatch>>>,
}

/// The quota of repository `r` in bytes: a hosted one's `quota_mib`,
/// where it is not 0.
pub fn quota_of(r: &RepoInfo) -> Option<u64> {
    if r.kind != Kind::Hosted {
        return None;
    }
    let mib = r.settings.get("quota_mib").and_then(|v| v.as_u64())?;
    (mib > 0).then(|| mib.saturating_mul(MIB))
}

/// Whether `r` refuses what goes past its quota (`quota_refuse`).
pub fn refuses(r: &RepoInfo) -> bool {
    quota_of(r).is_some() && r.setting_bool("quota_refuse")
}

/// Whether a change from `origin` is held to the quota: what brings
/// bytes in (an upload, a format's operation, a promote, a hotfix, an
/// import job); not a rollback, a cleanup, a republish, a dump's import,
/// a mirror's sync.
pub fn gated(origin: &Origin) -> bool {
    matches!(
        origin,
        Origin::Upload
            | Origin::Change
            | Origin::Promote { .. }
            | Origin::Hotfix { .. }
            | Origin::Import { dump: false, .. }
    )
}

/// `n` bytes in words: `512 B`, `1.5 MiB`.
pub fn human(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else if v.fract() == 0.0 {
        format!("{v:.0} {}", U[i])
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// The refusal of `adding` bytes (0: not known) to `r`, which holds
/// `used` of its quota `quota`: what it holds, and how to make room.
pub fn refusal(r: &RepoInfo, used: u64, adding: u64, quota: u64) -> Error {
    let adds = if adding > 0 {
        format!(", and this adds {}", human(adding))
    } else {
        String::new()
    };
    Error::Quota(format!(
        "{} holds {} of its {} quota{adds}: refused. Make room by removing what it \
         no longer needs (pkgpod rm, a cleanup, fewer kept versions) and measure it \
         again (pkgpod repo usage {} --measure), or ask a server admin for a larger quota_mib.",
        r.name,
        human(used),
        human(quota),
        r.name
    ))
}

/// The warning of an upload that leaves `r` holding `used` of its quota
/// `quota` (which does not refuse), from [`WARN_PERCENT`] on.
pub fn warning(r: &RepoInfo, used: u64, quota: u64) -> Option<String> {
    match Level::of(used, quota) {
        Level::Under => None,
        Level::Warn => Some(format!(
            "{} holds {} of its {} quota ({}%)",
            r.name,
            human(used),
            human(quota),
            u128::from(used) * 100 / u128::from(quota.max(1))
        )),
        Level::Over => Some(format!(
            "{} holds {}, past its {} quota: uploads pass while quota_refuse is off",
            r.name,
            human(used),
            human(quota)
        )),
    }
}

impl Engine {
    /// Sets what is told of quotas ([`QuotaWatch`]).
    pub fn set_quota_watch(&self, w: Arc<dyn QuotaWatch>) {
        *self.quotas.watch.write().unwrap_or_else(|e| e.into_inner()) = Some(w);
    }

    fn quota_watch(&self) -> Option<Arc<dyn QuotaWatch>> {
        self.quotas
            .watch
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// What hosted repository `r` holds as far as the engine knows: its
    /// last measure and what the versions committed since added; none
    /// where it was never measured.
    pub fn quota_used(&self, r: &RepoInfo) -> Result<Option<u64>> {
        let Some(u) = self.usage(r)? else {
            return Ok(None);
        };
        let added = self.quotas.added.lock().unwrap_or_else(|e| e.into_inner());
        let since = added.get(&r.id).copied().unwrap_or(0);
        Ok(Some(u.bytes.saturating_add(since)))
    }

    /// Refuses `adding` bytes more (0: not known) to `r` where its quota
    /// refuses and it would hold more than its quota with them; a
    /// repository not measured yet passes.
    pub fn quota_room(&self, r: &RepoInfo, adding: u64) -> Result<()> {
        let Some(quota) = quota_of(r).filter(|_| refuses(r)) else {
            return Ok(());
        };
        let Some(used) = self.quota_used(r)? else {
            return Ok(());
        };
        if used.saturating_add(adding) > quota {
            return Err(refusal(r, used, adding, quota));
        }
        Ok(())
    }

    /// The bytes of the blobs of `entries` that repository `r` did not
    /// hold (by its `seen` rows), each once.
    pub fn bytes_new<'a>(
        &self,
        r: &RepoInfo,
        entries: impl IntoIterator<Item = &'a Entry>,
    ) -> Result<u64> {
        let mut sizes: HashMap<Digest, u64> = HashMap::new();
        for e in entries {
            if let Entry::Blob { sha256, size, .. } = e {
                sizes.insert(*sha256, *size);
            }
        }
        if sizes.is_empty() {
            return Ok(0);
        }
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM seen WHERE sha256 = ?1 AND repo = ?2)",
            )?;
            let mut n = 0u64;
            for (d, size) in &sizes {
                if !st.query_row(params![d, r.id], |x| x.get::<_, bool>(0))? {
                    n = n.saturating_add(*size);
                }
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }

    /// Holds change `changes` of `r` from `origin` to `r`'s quota: the
    /// bytes it adds, refused past a quota that refuses, else a warning
    /// added to `warnings` from [`WARN_PERCENT`] on. Nothing for a
    /// change not [`gated`], or of a repository without a quota.
    pub(crate) fn quota_gate(
        &self,
        r: &RepoInfo,
        origin: &Origin,
        changes: &[Change],
        warnings: &mut Vec<String>,
    ) -> Result<u64> {
        let Some(quota) = quota_of(r) else {
            return Ok(0);
        };
        if !gated(origin) {
            return Ok(0);
        }
        let added = self.bytes_new(
            r,
            changes
                .iter()
                .filter(|c| c.new != c.old)
                .filter_map(|c| c.new.as_ref()),
        )?;
        if added == 0 {
            return Ok(0);
        }
        let Some(used) = self.quota_used(r)? else {
            return Ok(added);
        };
        let after = used.saturating_add(added);
        if refuses(r) {
            if after > quota {
                return Err(refusal(r, used, added, quota));
            }
        } else if let Some(w) = warning(r, after, quota) {
            warnings.push(w);
        }
        Ok(added)
    }

    /// Lane s (P10c): [`Engine::quota_gate`] of change `changes` about to
    /// be held for review: held, its blobs are the repository's (a
    /// measure counts them, [`Usage::held_bytes`]), so they count now,
    /// as a commit's do, and its release adds nothing. A blob a change
    /// held there already puts (a push again while it waits) adds
    /// nothing either.
    pub(crate) fn quota_hold(
        &self,
        r: &RepoInfo,
        origin: &Origin,
        changes: &[Change],
        warnings: &mut Vec<String>,
    ) -> Result<u64> {
        if quota_of(r).is_none() || !gated(origin) {
            return Ok(0);
        }
        let mut held: std::collections::HashSet<Digest> = std::collections::HashSet::new();
        for h in self.held_changes(r.id)? {
            for e in h.changes.iter().filter_map(|c| c.new.as_ref()) {
                if let Entry::Blob { sha256, .. } = e {
                    held.insert(*sha256);
                }
            }
        }
        let fresh: Vec<Change> = changes
            .iter()
            .filter(
                |c| !matches!(&c.new, Some(Entry::Blob { sha256, .. }) if held.contains(sha256)),
            )
            .cloned()
            .collect();
        self.quota_gate(r, origin, &fresh, warnings)
    }

    /// Counts `added` bytes a version of `r` just committed (with its
    /// lock held), or a change just held, against its quota, and tells
    /// the watch.
    pub(crate) fn quota_committed(&self, r: &RepoInfo, added: u64) {
        if added == 0 || quota_of(r).is_none() {
            return;
        }
        let Ok(Some(u)) = self.usage(r) else {
            // Not measured: the watch measures it.
            if let Some(w) = self.quota_watch() {
                w.committed(r, None);
            }
            return;
        };
        let used = {
            let mut m = self.quotas.added.lock().unwrap_or_else(|e| e.into_inner());
            let n = m.entry(r.id).or_insert(0);
            *n = n.saturating_add(added);
            u.bytes.saturating_add(*n)
        };
        if let Some(w) = self.quota_watch() {
            w.committed(r, Some(used));
        }
    }

    /// Lane c (P10e): counts `added` bytes that hosted repository `r`
    /// took outside a commit (an image's layer uploaded, which no
    /// version references yet) against its quota, as a commit's are,
    /// but without telling the watch: a measure it would have made now
    /// would forget them, as no version references them yet. The commit
    /// that does (the image's manifest) tells it. A measure meanwhile
    /// forgets them till then; a repository not measured has nothing to
    /// add them to.
    pub fn quota_added(&self, r: &RepoInfo, added: u64) {
        if added == 0 || quota_of(r).is_none() || !matches!(self.usage(r), Ok(Some(_))) {
            return;
        }
        let mut m = self.quotas.added.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(r.id).or_insert(0);
        *n = n.saturating_add(added);
    }

    /// `r` was measured as `u`: what was added before is in it.
    pub(crate) fn quota_measured(&self, r: &RepoInfo, u: &Usage) {
        self.quotas
            .added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&r.id);
        if let Some(w) = self.quota_watch() {
            w.measured(r, u);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::usage::tests::{blob, engine, repo};

    /// What `put` (path, body) commits to `r`: the change's warnings.
    fn put(e: &Engine, r: &RepoInfo, files: &[(&str, &str)]) -> Result<Vec<String>> {
        let entries: Vec<(String, Entry)> = files
            .iter()
            .map(|(p, b)| (p.to_string(), blob(r, b, json!({}))))
            .collect();
        e.change(r, "test", |_, ed| {
            ed.set_origin(Origin::Upload);
            for (p, x) in &entries {
                ed.put(p, x.clone())?;
            }
            Ok("put".into())
        })
        .map(|o| o.warnings)
    }

    /// A repository without a measure passes; measured, what commits add
    /// is counted till the next measure: a quota that refuses refuses
    /// what would go past it, a blob it holds adds nothing, a removal
    /// passes over it; one that does not warns from 90%.
    #[test]
    fn a_quota_counts_what_commits_add_and_refuses_past_it() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let mut r = repo(
            &e,
            "hello",
            Kind::Hosted,
            json!({"quota_mib": 1, "quota_refuse": true}),
        );
        assert_eq!(quota_of(&r), Some(MIB));
        let big = "x".repeat(600 * 1024);
        // Not measured: nothing to go by.
        put(&e, &r, &[("a_1", &big)]).unwrap();
        assert_eq!(e.quota_used(&r).unwrap(), None);
        e.measure(&r).unwrap();
        assert_eq!(e.quota_used(&r).unwrap(), Some(600 * 1024));
        // The same bytes again add nothing.
        put(&e, &r, &[("a_2", &big)]).unwrap();
        let more = "y".repeat(300 * 1024);
        put(&e, &r, &[("b_1", &more)]).unwrap();
        assert_eq!(e.quota_used(&r).unwrap(), Some(900 * 1024));
        let err = put(&e, &r, &[("c_1", &"z".repeat(200 * 1024))]).unwrap_err();
        assert!(matches!(err, Error::Quota(_)) && err.full(), "{err}");
        assert!(
            err.to_string().contains("900 KiB of its 1 MiB quota"),
            "{err}"
        );
        assert!(e.quota_room(&r, 200 * 1024).is_err());
        assert!(e.quota_room(&r, 100 * 1024).is_ok());
        // A removal passes, over the quota too.
        e.change(&r, "test", |_, ed| {
            ed.remove("b_1")?;
            Ok("rm".into())
        })
        .unwrap();

        // Warn only: passes, with a warning.
        r = e
            .update_settings("hello", &json!({"quota_refuse": false}))
            .unwrap();
        let w = put(&e, &r, &[("c_1", &"z".repeat(200 * 1024))]).unwrap();
        assert!(
            w.iter().any(|w| w.contains("1.1 MiB, past its 1 MiB")),
            "{w:?}"
        );
        e.measure(&r).unwrap();
        assert_eq!(e.quota_used(&r).unwrap(), Some((600 + 300 + 200) * 1024));
        assert_eq!(Level::of(950, 1000), Level::Warn);
        assert_eq!(Level::of(899, 1000), Level::Under);
        assert_eq!(Level::of(1001, 1000), Level::Over);
    }

    /// Lane c (P10e): bytes taken outside a commit (an image's layer)
    /// count as a commit's do, till the next measure.
    #[test]
    fn bytes_taken_outside_a_commit_count_till_a_measure() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(
            &e,
            "hello",
            Kind::Hosted,
            json!({"quota_mib": 1, "quota_refuse": true}),
        );
        e.measure(&r).unwrap();
        e.quota_added(&r, 700 * 1024);
        assert_eq!(e.quota_used(&r).unwrap(), Some(700 * 1024));
        assert!(e.quota_room(&r, 0).is_ok());
        e.quota_added(&r, 700 * 1024);
        assert!(e.quota_room(&r, 0).is_err());
        e.measure(&r).unwrap();
        assert_eq!(e.quota_used(&r).unwrap(), Some(0));
    }
}
