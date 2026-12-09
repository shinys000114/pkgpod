// SPDX-License-Identifier: AGPL-3.0-only

//! A hosted repository's page: its numbers (its version, what its
//! catalog holds, its labels) and its tabs.

use pkgpod_engine::RepoInfo;

use super::*;

#[derive(Template)]
#[template(path = "repo_hosted.html")]
pub(crate) struct RepoHostedPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
}

/// A hosted repository's tabs: its catalog and its tree (a files
/// repository's tree first), its versions, how to use it, and what the
/// viewer may do with it.
pub(crate) fn hosted_tabs(r: &RepoInfo, can_write: bool, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let catalog = tab(
        "packages",
        match r.format.as_str() {
            "oci" => "Images",
            "files" => "All files",
            _ => "Packages",
        },
        format!("/r/{n}/packages"),
    );
    let browse = tab("browse", "Browse", format!("/r/{n}/tree?path="));
    let mut v = if r.format == "files" {
        vec![browse, catalog]
    } else {
        vec![catalog, browse]
    };
    v.push(tab("versions", "Versions", format!("/r/{n}/versions")));
    v.push(tab("use", "How to use", format!("/r/{n}/use")));
    if can_write {
        v.push(tab("activity", "Activity", format!("/r/{n}/activity")));
        v.push(tab("actions", "Upload & change", format!("/r/{n}/actions")));
    }
    v.push(tab("settings", "Settings", format!("/r/{n}/settings")));
    if can_admin {
        v.push(tab("access", "Access", format!("/r/{n}/access")));
    }
    v
}

/// A hosted repository's numbers: its current version, what its
/// catalog holds, its labels (the newest version's first).
pub(crate) async fn hosted_stats(app: &Arc<App>, r: &RepoInfo, info: &Value) -> Result<Vec<Stat>> {
    let (app2, name2) = (app.clone(), r.name.clone());
    let (count, labelled) = api::blocking(app, move |_| {
        let count = app2
            .engine
            .catalog_counts()?
            .get(&name2)
            .copied()
            .unwrap_or(0);
        let mut v = app2.engine.versions(&name2).unwrap_or_default();
        v.sort_by_key(|v| std::cmp::Reverse(v.seq));
        let labelled: Vec<(String, i64)> = v
            .into_iter()
            .flat_map(|v| v.labels.into_iter().map(move |l| (l, v.seq)))
            .collect();
        Ok((count, labelled))
    })
    .await?;
    let noun = count_noun(&r.format);
    let mut stats = vec![
        stat(
            "Version",
            format!(
                "{} · {}",
                s(&info["version"]),
                when(info["updated"].as_i64())
            ),
            "",
        ),
        stat(
            &format!("{}{}", noun[..1].to_uppercase(), &noun[1..]),
            count.to_string(),
            "",
        ),
    ];
    if let Some((first, seq)) = labelled.first() {
        stats.push(stat(
            "Labels",
            format!("{} · {first} @{seq}", labelled.len()),
            "",
        ));
    }
    Ok(stats)
}
