// SPDX-License-Identifier: AGPL-3.0-only

//! A mirror's page: its numbers (its last sync, its next, its upstream
//! to who may see it) and its tabs.

use pkgpod_engine::RepoInfo;

use super::*;

#[derive(Template)]
#[template(path = "repo_mirror.html")]
pub(crate) struct RepoMirrorPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
}

/// A mirror's tabs: its packages as its indexes list them (a file
/// tree's are only browsed), its syncs kept as versions where it keeps
/// them, how to use it, Sync, and its settings.
pub(crate) fn mirror_tabs(r: &RepoInfo, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let catalog = tab("packages", "Packages", format!("/r/{n}/packages"));
    let browse = tab("browse", "Browse", format!("/r/{n}/tree?path="));
    let listed = matches!(r.format.as_str(), "deb" | "rpm" | "arch" | "apk");
    let mut v = if !listed {
        vec![browse]
    } else {
        vec![catalog, browse]
    };
    if r.versioned_mirror() {
        v.push(tab("versions", "Versions", format!("/r/{n}/versions")));
    }
    v.push(tab("use", "How to use", format!("/r/{n}/use")));
    v.push(tab("actions", "Sync", format!("/r/{n}/actions")));
    v.push(tab("settings", "Settings", format!("/r/{n}/settings")));
    if can_admin {
        v.push(tab("access", "Access", format!("/r/{n}/access")));
    }
    v
}

/// A mirror's numbers: its last sync, its next, and where it syncs
/// from to who may see that ([`crate::serving::sees_upstream`]).
pub(crate) async fn mirror_stats(app: &Arc<App>, c: &Caller, r: &RepoInfo) -> Result<Vec<Stat>> {
    let (app2, id) = (app.clone(), r.id);
    let last = api::blocking(app, move |_| {
        Ok(crate::jobs::list(&app2.db, Some(id), 10)?
            .into_iter()
            .find(|j| j.kind == "sync"))
    })
    .await?;
    let mut stats = vec![match &last {
        Some(j) => stat(
            "Last sync",
            format!("{} · {}", j.state, when(j.finished.or(j.started))),
            match j.state.as_str() {
                "ok" => "ok",
                "running" | "queued" => "run",
                _ => "bad",
            },
        ),
        None => stat("Last sync", "never".into(), ""),
    }];
    stats.push(stat(
        "Next",
        crate::jobs::next_run(app, r).unwrap_or_else(|| {
            if !r.setting_str("schedule").trim().is_empty() && crate::jobs::schedules_paused(app) {
                "schedules paused".into()
            } else {
                "when asked".into()
            }
        }),
        "",
    ));
    if crate::serving::sees_upstream(app, c, r) {
        stats.push(stat("Upstream", r.setting_str("source").to_string(), ""));
    }
    Ok(stats)
}
