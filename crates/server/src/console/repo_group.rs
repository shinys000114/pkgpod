// SPDX-License-Identifier: AGPL-3.0-only

//! A group's page: its members as far as the viewer may see them, and
//! its tabs.

use pkgpod_engine::RepoInfo;

use super::*;

#[derive(Template)]
#[template(path = "repo_group.html")]
pub(crate) struct RepoGroupPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
}

/// A group's tabs: it holds nothing, so what it reads, and how.
pub(crate) fn group_tabs(r: &RepoInfo, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let mut v = vec![
        tab("members", "Members", format!("/r/{n}/members")),
        tab("use", "How to use", format!("/r/{n}/use")),
        tab("settings", "Settings", format!("/r/{n}/settings")),
    ];
    if can_admin {
        v.push(tab("access", "Access", format!("/r/{n}/access")));
    }
    v
}

/// A group's numbers: its members as far as the viewer may see them,
/// the rest counted.
pub(crate) fn group_stats(app: &App, c: &Caller, r: &RepoInfo) -> Vec<Stat> {
    let (shown, hidden) = crate::serving::group::shown_members(app, c, r);
    vec![stat(
        "Members",
        crate::serving::group::members_words(&shown, hidden),
        "",
    )]
}
