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

use serde_json::Value;

use crate::engine::Engine;
use crate::format::RepoInfo;
use crate::{Error, Kind, Result};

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
    /// - a member is not the group itself, is there, is of `format` and
    ///   is not a group;
    /// - no proxy comes before a hosted or mirror member: such a list
    ///   is refused, naming both, not reordered (a group asks its
    ///   hosted and mirror members first, so a public registry's
    ///   package never answers for a name they have).
    ///
    /// `deploy` and name patterns are not settings yet.
    pub fn check_group(
        &self,
        group: &str,
        format: &str,
        listed: Listed,
        members: &[String],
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
        for m in members.iter().filter(|m| !before.contains(m)) {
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
        }
        if matches!(listed, Listed::Imported) {
            return Ok(());
        }
        // Each member's kind where the group reads it (there, of its
        // format, not a group nor itself): the order is of those.
        let kinds: Vec<Option<Kind>> = members
            .iter()
            .map(|m| {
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
        Ok(())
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
/// lists, each found by `look` (`None` for one not there) and `info`
/// its repository: those there, of its format and not groups, the
/// hosted and mirror ones first, then the proxies, each in the list's
/// order. A change of the list is checked ([`Engine::check_group`]);
/// one taken in from a dump is read so, as is one whose member was
/// deleted.
pub fn read_members<T>(
    g: &RepoInfo,
    look: impl Fn(&str) -> Option<T>,
    info: impl Fn(&T) -> &RepoInfo,
) -> Vec<T> {
    let mut v: Vec<T> = g
        .setting_list("members")
        .iter()
        .filter(|m| **m != g.name)
        .filter_map(|m| look(m))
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
        let look = |m: &str| there.iter().find(|r| r.name == m).cloned();
        let read: Vec<String> = read_members(&g, look, |r| r)
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(read, ["h1", "m1", "h2", "p1", "p2"]);
    }

    #[test]
    fn group_check_listed_reads_the_stored_list() {
        assert_eq!(listed(&json!({"members": ["a", "b"]})), ["a", "b"]);
        assert!(listed(&json!({})).is_empty());
    }
}
