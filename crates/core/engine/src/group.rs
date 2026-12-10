// SPDX-License-Identifier: AGPL-3.0-only

//! A group's members: what a list of them may be
//! ([`Engine::check_group`]) and how a group reads the list it has
//! ([`read_members`]).
//!
//! The checks of what a member is are the engine's, made wherever a
//! group is made or its settings change, so the API (and the CLI and
//! the console, which go through it), `admin import` and the server's
//! own changes (a member deleted leaves its groups) agree. Who may add
//! which member is the API's to check, before this.
//!
//! A member that leaves a group, taken out by a change of the group's
//! settings or deleted, leaves the names it held with the group
//! ([`Leave`]), in the transaction that takes it out: whoever changes
//! the list, the API, `admin import` or a delete. What the group holds,
//! its hosted members' names and those, keeps a name from its proxies
//! ([`Engine::held`]).
//!
//! A group may have a deploy member (its `deploy`): its first member,
//! hosted, that the writes made through the group go to
//! ([`Engine::deploy_of`]). Such a write is guarded ([`Via`]): it takes
//! no name new to the member that the group has from another member,
//! unless the group reserves or releases it. A member that leaves the
//! group stops being its deploy member.
//!
//! A member is listed by its repository's name, or pinned at one of its
//! labels (`name@label`, [`member_entry`]): a hosted member, or a mirror
//! that keeps its syncs as versions ([`RepoInfo::versioned_mirror`]),
//! of a format whose groups pin ([`crate::Format::pins`]), with that
//! label. The group then reads it as of the version the label names,
//! and follows the label where it is moved; the label is not removed
//! while a group pins it (`pinning`). Whatever reads a member as a
//! repository (its rights, its visibility, its leaving the group) reads
//! the name.

use rusqlite::{Transaction, params};
use serde_json::Value;

use crate::engine::Engine;
use crate::format::{Format, RepoInfo};
use crate::{Error, Kind, Result, check_label};

/// A group's member as its `members` list names it: the repository's
/// name, and the label it is pinned at where the entry is
/// `name@label` (neither a repository's name nor a label holds an `@`).
pub fn member_entry(m: &str) -> (&str, Option<&str>) {
    match m.split_once('@') {
        Some((name, label)) => (name, Some(label)),
        None => (m, None),
    }
}

/// The repository a group's member entry names ([`member_entry`]).
pub fn member_repo(m: &str) -> &str {
    member_entry(m).0
}

/// What a group keeps of a member that leaves it, taken out by a change
/// of its settings or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Leave {
    /// The names it has held (a hosted member's `names` rows), copied
    /// under the group's id, `origin` the member's name: the group
    /// holds them as the member did.
    #[default]
    Keep,
    /// Nothing: the names it held are released for the group
    /// (`--release`).
    Release,
}

/// A group a deleted repository left ([`Engine::delete_repo_leaving`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub id: i64,
    pub name: String,
}

/// Copies the names repository `member` (by its name, its row still
/// there) has held under group `group`'s id, `origin` its name (and
/// how each came in, its rows' `via`); a name the group holds already
/// keeps the row it has.
fn keep_names(tx: &Transaction, group: i64, member: &str) -> rusqlite::Result<usize> {
    tx.execute(
        "INSERT OR IGNORE INTO names (repo, name, first, origin, via)
         SELECT ?1, n.name, n.first, r.name, n.via FROM names n JOIN repos r ON r.id = n.repo
         WHERE r.name = ?2",
        params![group, member],
    )
}

/// What group `group` (its id) keeps of the members a change of its
/// settings from `was` (as stored) to `now` takes out, as `leave` says.
pub(crate) fn taken_out(
    tx: &Transaction,
    group: i64,
    was: &Value,
    now: &Value,
    leave: Leave,
) -> rusqlite::Result<()> {
    if leave == Leave::Release {
        return Ok(());
    }
    // By repository: a member pinned, moved to another label or let go
    // of one stays in the group.
    let now = listed(now);
    let stays = |m: &str| now.iter().any(|n| member_repo(n) == m);
    let was = listed(was);
    for m in was.iter().map(|m| member_repo(m)).filter(|m| !stays(m)) {
        keep_names(tx, group, m)?;
    }
    Ok(())
}

/// Takes repository `member` out of every group that lists it, pinned
/// at a label or not (of any format: one taken in from a dump may),
/// each keeping what `leave` says, in `tx`; the groups it left.
pub(crate) fn leave_all(
    tx: &Transaction,
    member: &str,
    leave: Leave,
) -> rusqlite::Result<Vec<Left>> {
    let groups: Vec<(i64, String, String)> = tx
        .prepare("SELECT id, name, settings FROM repos WHERE kind = 'group' ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut left = Vec::new();
    for (id, name, settings) in groups {
        let mut s: Value = serde_json::from_str(&settings).unwrap_or(Value::Null);
        let members = listed(&s);
        let Some(o) = s.as_object_mut() else {
            continue;
        };
        if !members.iter().any(|m| member_repo(m) == member) {
            continue;
        }
        if leave == Leave::Keep {
            keep_names(tx, id, member)?;
        }
        let kept: Vec<String> = members
            .into_iter()
            .filter(|m| member_repo(m) != member)
            .collect();
        o.insert("members".into(), Value::from(kept));
        // It no longer takes the group's writes.
        if o.get("deploy").and_then(Value::as_str) == Some(member) {
            o.insert("deploy".into(), Value::from(""));
        }
        tx.execute(
            "UPDATE repos SET settings = ?1 WHERE id = ?2",
            params![s.to_string(), id],
        )?;
        left.push(Left { id, name });
    }
    Ok(left)
}

/// The groups that pin a label, as a refusal to remove it names them
/// ([`Engine::unlabel_shown`]): those `shown` by name, the `hidden`
/// others (groups the caller may not read) by their count alone.
pub(crate) fn pinned_by(shown: &[String], hidden: usize) -> String {
    let groups = |n: usize| if n == 1 { "group" } else { "groups" };
    match (shown.len(), hidden) {
        (0, h) => format!("{h} {}", groups(h)),
        (n, 0) => format!("{} {}", groups(n), shown.join(", ")),
        (n, h) => format!(
            "{} {} and {h} other {}",
            groups(n),
            shown.join(", "),
            groups(h)
        ),
    }
}

/// The groups, by name, that pin repository `repo` at its label `label`
/// (list `repo@label`), read in `tx`: while there are any, the label
/// is not removed ([`Engine::unlabel`]).
pub(crate) fn pinning(tx: &Transaction, repo: &str, label: &str) -> rusqlite::Result<Vec<String>> {
    let entry = format!("{repo}@{label}");
    let groups: Vec<(String, String)> = tx
        .prepare("SELECT name, settings FROM repos WHERE kind = 'group' ORDER BY name")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(groups
        .into_iter()
        .filter(|(_, s)| {
            let s: Value = serde_json::from_str(s).unwrap_or(Value::Null);
            listed(&s).contains(&entry)
        })
        .map(|(name, _)| name)
        .collect())
}

/// What a list of members [`Engine::check_group`] checks is.
#[derive(Debug, Clone, Copy)]
pub enum Listed<'a> {
    /// The list a change makes, of the one the group had (none when it
    /// is made). The members the change adds are checked, and the order
    /// it makes; those it keeps, moves or takes out are not checked
    /// again: one deleted since, or a list's order taken in from a dump,
    /// does not stop a change of the group that leaves them as they are.
    Changed(&'a [String]),
    /// A list taken in from a dump (`admin import`), as the server that
    /// wrote it stored it: every member there is checked, but one not
    /// there and the order are taken as reading takes them
    /// ([`read_members`]): skipped, and hosted and mirror members first.
    Imported,
}

impl Engine {
    /// Checks group `group` of `format` as it is to list `members`, as
    /// `listed` says what that list is:
    /// - `format` has groups ([`crate::Format::groups`]);
    /// - a member is not the group itself, is there, is of `format`, is
    ///   not a group and is listed once (a change that adds one listed
    ///   already, pinned or not, is refused);
    /// - a member pinned at a label (`name@label`, [`member_entry`]) is
    ///   hosted or a mirror that keeps its syncs as versions, of a
    ///   format whose groups pin ([`crate::Format::pins`]), and has that
    ///   label (a list taken in from a dump whose label is not there is
    ///   read without it, as a member not there);
    /// - no proxy comes before a hosted or mirror member: such a list
    ///   is refused, naming both, not reordered (a group asks its
    ///   hosted and mirror members first, so a public registry's
    ///   package never answers for a name they have);
    /// - its deploy member (`deploy`, none if empty) is of a format
    ///   whose groups take one ([`crate::Format::deploys`]), its first
    ///   member, there, hosted and not pinned at a label: what is
    ///   published through the group is then what the group answers.
    ///   A list taken in from a dump is not refused for it: one that is
    ///   not so is read as none ([`Engine::deploy_of`]).
    ///
    /// Its name patterns (`reserve`, `block`, `release`) are checked as
    /// its settings are read ([`crate::settings::Pattern`]).
    pub fn check_group(
        &self,
        group: &str,
        format: &str,
        listed: Listed,
        members: &[String],
        deploy: &str,
    ) -> Result<()> {
        if !self.format(format)?.groups() {
            let have: Vec<&str> = self
                .format_order
                .iter()
                .copied()
                .filter(|id| self.format(id).is_ok_and(|f| f.groups()))
                .collect();
            let have = if have.is_empty() {
                String::new()
            } else {
                format!(": {}", have.join(", "))
            };
            return Err(Error::Invalid(format!(
                "{format} repositories have no groups (yet){have}"
            )));
        }
        let before: &[String] = match listed {
            Listed::Changed(b) => b,
            Listed::Imported => &[],
        };
        for entry in members.iter().filter(|m| !before.contains(m)) {
            let (m, label) = member_entry(entry);
            if m == group {
                return Err(Error::Invalid(format!("{group} cannot be its own member")));
            }
            let r = match self.repo(m) {
                Ok(r) => r,
                Err(Error::NotFound(_)) if matches!(listed, Listed::Imported) => continue,
                Err(e) => return Err(e),
            };
            // No article: a format's name takes "an" or "a" as it is
            // spoken (an npm, an rpm, a nuget), not as it is spelt.
            if r.format != format {
                return Err(Error::Invalid(format!(
                    "{m} is of format {}, not {format}",
                    r.format
                )));
            }
            if r.kind == Kind::Group {
                return Err(Error::Invalid(format!(
                    "{m} is a group: groups are not members"
                )));
            }
            if matches!(listed, Listed::Changed(_))
                && members.iter().filter(|o| member_repo(o) == m).count() > 1
            {
                return Err(Error::Invalid(format!(
                    "{m} is listed more than once: list a repository once, pinned at a label or not"
                )));
            }
            let Some(label) = label else {
                continue;
            };
            if !self.format(format)?.pins() {
                return Err(Error::Invalid(format!(
                    "{entry}: {format} groups pin no member at a label (yet): list {m}"
                )));
            }
            if r.kind != Kind::Hosted && !r.versioned_mirror() {
                let what = match r.kind {
                    Kind::Mirror => "a mirror that keeps no versions".to_string(),
                    k => format!("a {} repository", k.as_str()),
                };
                return Err(Error::Invalid(format!(
                    "{entry}: {m} is {what}: only a hosted member, or a mirror with versions=true, is pinned at a label"
                )));
            }
            check_label(label)?;
            if !self.labels(m)?.iter().any(|l| l.name == label) {
                if matches!(listed, Listed::Imported) {
                    continue;
                }
                return Err(Error::NotFound(format!("{m} has no label {label}")));
            }
        }
        if matches!(listed, Listed::Imported) {
            return Ok(());
        }
        // Each member's kind where the group reads it (there, of its
        // format, not a group nor itself): the order is of those.
        let kinds: Vec<Option<Kind>> = members
            .iter()
            .map(|m| {
                let m = member_repo(m);
                let r = self.repo(m).ok()?;
                (r.format == format && r.kind != Kind::Group && m != group).then_some(r.kind)
            })
            .collect();
        // Where the list had a proxy before a hosted or mirror member
        // (taken in from a dump), a change that keeps them so is no
        // change of their order.
        let at = |m: &str| before.iter().position(|b| b == m);
        let had = |p: &str, h: &str| matches!((at(p), at(h)), (Some(i), Some(j)) if i < j);
        for (i, p) in members.iter().enumerate() {
            if kinds[i] != Some(Kind::Proxy) {
                continue;
            }
            for (h, k) in members.iter().zip(&kinds).skip(i + 1) {
                if let Some(k @ (Kind::Hosted | Kind::Mirror)) = k
                    && !had(p, h)
                {
                    return Err(Error::Invalid(format!(
                        "{p} is a proxy, listed before {} repository {h}: list proxies after hosted and mirror members",
                        k.as_str()
                    )));
                }
            }
        }
        self.check_deploy(group, format, before, members, deploy)
    }

    /// Checks `deploy`, the deploy member group `group` of `format`
    /// listing `members` (`before`, as stored) is to have (none if
    /// empty), as [`Engine::check_group`] says. A change that keeps it
    /// and the first member as they are does not check it again: one
    /// taken in from a dump that is not so (read as none) does not stop
    /// a change of the group's other settings.
    fn check_deploy(
        &self,
        group: &str,
        format: &str,
        before: &[String],
        members: &[String],
        deploy: &str,
    ) -> Result<()> {
        if deploy.is_empty() {
            return Ok(());
        }
        let kept = before.first() == members.first()
            && self
                .repo(group)
                .is_ok_and(|g| g.kind == Kind::Group && deploy_setting(&g.settings) == deploy);
        if kept {
            return Ok(());
        }
        if !self.format(format)?.deploys() {
            let have: Vec<&str> = self
                .format_order
                .iter()
                .copied()
                .filter(|id| self.format(id).is_ok_and(|f| f.groups() && f.deploys()))
                .collect();
            return Err(Error::Invalid(format!(
                "deploy: {format} groups have no deploy member, and take no writes (those of {} do)",
                have.join(", ")
            )));
        }
        if let Some((m, Some(label))) = members.first().map(|m| member_entry(m))
            && m == deploy
        {
            return Err(Error::Invalid(format!(
                "deploy: {deploy} is pinned at its label {label}: what is published through the group goes to its current version, which the group does not answer; list it without the label, or set no deploy member"
            )));
        }
        if members.first().map(String::as_str) != Some(deploy) {
            return Err(Error::Invalid(format!(
                "deploy: {deploy} is not the group's first member: list it first, so that what is published through the group is what the group answers"
            )));
        }
        let r = self.repo(deploy)?;
        if r.kind != Kind::Hosted || r.format != format {
            return Err(Error::Invalid(format!(
                "deploy: {deploy} is a {} {} repository: publishes through the group go to a hosted {format} one",
                r.format,
                r.kind.as_str()
            )));
        }
        Ok(())
    }

    /// The deploy member of group `g` (its `deploy`), that the writes
    /// made through it go to: the repository it names, if it is the
    /// first member the group lists, there, hosted, of its format and
    /// that format's groups take one ([`crate::Format::deploys`]). A
    /// group taken in from a dump with one that is not so has none.
    /// Blocks.
    pub fn deploy_of(&self, g: &RepoInfo) -> Option<RepoInfo> {
        if g.kind != Kind::Group {
            return None;
        }
        let members = g.setting_list("members");
        let first = members.first().map(String::as_str);
        self.deploy_among(&g.format, first, deploy_setting(&g.settings))
    }

    /// The deploy member a group of `format` whose first member is
    /// `first` has with `deploy` set ([`Engine::deploy_of`]): the one
    /// its writes go to, if any. A change of the group's settings that
    /// makes one take its writes asks this of the group as it is to be.
    /// Blocks.
    pub fn deploy_among(
        &self,
        format: &str,
        first: Option<&str>,
        deploy: &str,
    ) -> Option<RepoInfo> {
        if deploy.is_empty()
            || first != Some(deploy)
            || !self.format(format).is_ok_and(|f| f.deploys())
        {
            return None;
        }
        self.repo(deploy)
            .ok()
            .filter(|r| r.kind == Kind::Hosted && r.format == format)
    }
}

/// The deploy member group settings `settings` name, as stored (empty:
/// none).
pub fn deploy_setting(settings: &Value) -> &str {
    settings.get("deploy").and_then(Value::as_str).unwrap_or("")
}

/// A change of group settings, from `was` (as stored) to `now`, that
/// takes out its deploy member and sets no other: the group's writes no
/// longer go to it, as a member deleted leaves no deploy behind. One
/// pinned at a label is not taken out: the change is refused for it
/// ([`Engine::check_group`]).
pub(crate) fn drop_deploy_gone(was: &Value, now: &mut Value) {
    let d = deploy_setting(now).to_string();
    if !d.is_empty() && deploy_setting(was) == d && !listed(now).iter().any(|m| member_repo(m) == d)
    {
        now["deploy"] = Value::from("");
    }
}

/// A write made through group `group` to its deploy member
/// ([`Engine::change_via`]): it takes no name, by its canonical key
/// ([`crate::Format::name_key`]), that is new to the member while the
/// group has it from another of its members (another hosted member has
/// held it: its `names` rows; a proxy member has it cached, as other
/// than a miss), unless the group lets it through (`lets`: it reserves
/// or releases it). The group is read again as the write is made: one
/// that has since been deleted, or that no longer deploys to the
/// member, takes the write no more. Only what is written through the
/// group is guarded: a publish to the member itself is not, and the
/// guard asks no upstream.
pub struct Via<'a> {
    /// The group, as the request found it.
    pub group: &'a RepoInfo,
    /// Whether the group, as it is when the write is made (its patterns
    /// in the form its format's keys give names), lets canonical key `k`
    /// be published new through it whatever its other members have: it
    /// reserves or releases `k`.
    pub lets: &'a (dyn Fn(&RepoInfo, &str) -> bool + Sync),
}

/// What a write through a group checks as it is committed
/// ([`Via`]), read as the write is made.
pub(crate) struct Guard<'a> {
    /// The group as it is.
    group: RepoInfo,
    /// Its other hosted members (ids).
    hosted: Vec<i64>,
    /// Its proxy members (ids).
    proxies: Vec<i64>,
    lets: &'a (dyn Fn(&RepoInfo, &str) -> bool + Sync),
}

impl Engine {
    /// The guard of write `via` to `member`, the group's deploy member:
    /// the group read again, with the members it reads now.
    pub(crate) fn guard_of<'a>(&self, via: &Via<'a>, member: &RepoInfo) -> Result<Guard<'a>> {
        let gone = || {
            Error::Conflict(format!(
                "{} no longer publishes to {}: send it again",
                via.group.name, member.name
            ))
        };
        let g = match self.repo(&via.group.name) {
            Ok(g) if g.id == via.group.id => g,
            Ok(_) | Err(Error::NotFound(_)) => return Err(gone()),
            Err(e) => return Err(e),
        };
        if self.deploy_of(&g).map(|d| d.id) != Some(member.id) {
            return Err(gone());
        }
        let ms = read_members(&g, |m, _| self.repo(m).ok(), |r| r);
        Ok(Guard {
            hosted: ms
                .iter()
                .filter(|m| m.kind == Kind::Hosted && m.id != member.id)
                .map(|m| m.id)
                .collect(),
            proxies: ms
                .iter()
                .filter(|m| m.kind == Kind::Proxy)
                .map(|m| m.id)
                .collect(),
            group: g,
            lets: via.lets,
        })
    }
}

impl Guard<'_> {
    /// Checks that `member` (its id) may take package `name`, of
    /// canonical key `key` in format `f`, in transaction `tx`, before
    /// its `names` row is written: a key it has held already is not
    /// new to it.
    pub(crate) fn check(
        &self,
        tx: &Transaction,
        member: i64,
        name: &str,
        key: &str,
        f: &dyn Format,
    ) -> Result<()> {
        let mut has = tx.prepare_cached("SELECT 1 FROM names WHERE repo = ?1 AND name = ?2")?;
        if has.exists(params![member, key])? || (self.lets)(&self.group, key) {
            return Ok(());
        }
        let mut elsewhere = false;
        for h in &self.hosted {
            if has.exists(params![h, key])? {
                elsewhere = true;
                break;
            }
        }
        // A proxy keeps a name as its client asked for it (cargo's, of
        // `-` or `_`): its rows are read by what their names fold to,
        // then by the format's key of each.
        let fold = |n: &str| n.to_ascii_lowercase().replace('-', "_");
        let mut cached = tx.prepare_cached(
            "SELECT name FROM cache WHERE repo = ?1 AND kind != 'miss'
             AND lower(replace(name, '-', '_')) = ?2",
        )?;
        for p in &self.proxies {
            if elsewhere {
                break;
            }
            let names = cached
                .query_map(params![p, fold(key)], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            elsewhere = names.iter().any(|n| f.name_key(n).as_deref() == Some(key));
        }
        if elsewhere {
            let g = &self.group.name;
            return Err(Error::Conflict(format!(
                "{name}: group {g} has this name from another of its members, so a publish through {g} does not take it; {g} lets one through where it reserves or releases the name (its reserve and release settings)"
            )));
        }
        Ok(())
    }
}

impl Engine {
    /// Whether one of repositories `repos` (by id: a group and the
    /// hosted members it lists) holds one of `keys`, canonical keys of
    /// package names ([`crate::Format::name_key`]): a `names` row, of a
    /// name a hosted repository has held or a member that left a group
    /// held.
    pub fn held(&self, repos: &[i64], keys: &[String]) -> Result<bool> {
        if repos.is_empty() || keys.is_empty() {
            return Ok(false);
        }
        self.db().read(|c| {
            let mut st = c.prepare_cached("SELECT 1 FROM names WHERE repo = ?1 AND name = ?2")?;
            for r in repos {
                for k in keys {
                    if st.exists(params![r, k])? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        })
    }
}

/// The members `settings`, a group's checked settings, list.
pub(crate) fn listed(settings: &Value) -> Vec<String> {
    settings
        .get("members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The members group `g` reads, in the order it asks them, of those it
/// lists, each found by `look` of its repository's name and the label
/// it is pinned at ([`member_entry`]; `None` for one not there, or for
/// a label it has not: a pinned member is read as of that label or not
/// at all) and `info` its repository: those there, of its format and
/// not groups, the hosted and mirror ones first, then the proxies, each
/// in the list's order. A change of the list is checked
/// ([`Engine::check_group`]); one taken in from a dump is read so, as
/// is one whose member was deleted.
pub fn read_members<T>(
    g: &RepoInfo,
    look: impl Fn(&str, Option<&str>) -> Option<T>,
    info: impl Fn(&T) -> &RepoInfo,
) -> Vec<T> {
    let mut v: Vec<T> = g
        .setting_list("members")
        .iter()
        .map(|m| member_entry(m))
        .filter(|(m, _)| *m != g.name)
        .filter_map(|(m, label)| look(m, label))
        .filter(|m| {
            let r = info(m);
            r.format == g.format && r.kind != Kind::Group
        })
        .collect();
    // Stable: each class keeps the list's order.
    v.sort_by_key(|m| info(m).kind == Kind::Proxy);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn repo(name: &str, format: &str, kind: Kind) -> RepoInfo {
        RepoInfo {
            id: 0,
            name: name.into(),
            format: format.into(),
            kind,
            storage: "main".into(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// A group reads its members there, of its format and not groups,
    /// hosted and mirror ones first, then proxies, each in the list's
    /// order: a list taken in from a dump with a proxy first, a member
    /// not there, one of another format and a group is read so.
    #[test]
    fn group_check_read_members_puts_proxies_last_and_skips_the_rest() {
        let mut g = repo("g", "files", Kind::Group);
        g.settings = json!({"members": ["p1", "h1", "gone", "npm1", "g2", "g", "m1", "p2", "h2"]});
        let there = [
            repo("p1", "files", Kind::Proxy),
            repo("h1", "files", Kind::Hosted),
            repo("npm1", "npm", Kind::Hosted),
            repo("g2", "files", Kind::Group),
            g.clone(),
            repo("m1", "files", Kind::Mirror),
            repo("p2", "files", Kind::Proxy),
            repo("h2", "files", Kind::Hosted),
        ];
        let look = |m: &str, _: Option<&str>| there.iter().find(|r| r.name == m).cloned();
        let read: Vec<String> = read_members(&g, look, |r| r)
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(read, ["h1", "m1", "h2", "p1", "p2"]);
    }

    /// An entry is a repository's name, pinned at a label after an `@`.
    #[test]
    fn group_check_member_entry_splits_a_pin() {
        assert_eq!(member_entry("hello"), ("hello", None));
        assert_eq!(member_entry("hello@stable"), ("hello", Some("stable")));
        assert_eq!(member_entry("hello@"), ("hello", Some("")));
        assert_eq!(member_repo("hello@stable"), "hello");
    }

    #[test]
    fn group_check_listed_reads_the_stored_list() {
        assert_eq!(listed(&json!({"members": ["a", "b"]})), ["a", "b"]);
        assert!(listed(&json!({})).is_empty());
    }
}
