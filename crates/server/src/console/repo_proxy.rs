// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's page: its numbers (its upstream to who may see it, what
//! it keeps) and its tabs.

use pkgpod_engine::RepoInfo;

use super::*;

#[derive(Template)]
#[template(path = "repo_proxy.html")]
pub(crate) struct RepoProxyPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
}

/// A proxy's tabs: what it keeps, how to use it, its settings.
pub(crate) fn proxy_tabs(r: &RepoInfo, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let mut v = vec![
        tab("cache", "Cache", format!("/r/{n}/cache")),
        tab("use", "How to use", format!("/r/{n}/use")),
        tab("settings", "Settings", format!("/r/{n}/settings")),
    ];
    if can_admin {
        v.push(tab("access", "Access", format!("/r/{n}/access")));
    }
    v
}

/// A proxy's numbers: where it fetches from to who may see that
/// ([`crate::serving::sees_upstream`]), and how much it keeps.
pub(crate) fn proxy_stats(app: &App, c: &Caller, r: &RepoInfo) -> Vec<Stat> {
    let mut stats = Vec::new();
    if crate::serving::sees_upstream(app, c, r) {
        stats.push(stat("Upstream", r.setting_str("upstream").to_string(), ""));
    }
    let (files, _) = app.engine.cache_size(&r.name).unwrap_or_default();
    stats.push(stat("Cached", crate::serving::human(files), ""));
    stats
}
