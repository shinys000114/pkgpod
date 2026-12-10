// SPDX-License-Identifier: AGPL-3.0-only

//! A hosted repository's page: what it holds and who may install from
//! it, in words; How to install, Upload and More changes in drawers;
//! its address; its tabs (Packages, Versions, Settings to its admins)
//! and, to its writers, a link to what was done to it. The packages
//! picked in the list are copied, moved or removed from a bar under it.

use pkgpod_engine::RepoInfo;

use super::*;

#[derive(Template)]
#[template(path = "repo_hosted.html")]
pub(crate) struct RepoHostedPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
    pub(crate) x: HostedView,
}

/// A tab in the bar.
pub struct BarTab {
    pub id: &'static str,
    pub label: String,
    pub part: String,
    /// What it holds, beside its label (`128`); empty for none.
    pub count: String,
    pub on: bool,
}

/// What a hosted repository's page says beside its [`RepoHead`].
#[derive(Default)]
pub struct HostedView {
    /// Its description and who may install from it, in sentences.
    pub what: String,
    /// What it holds, in a line: `128 packages, 214 versions, 3,744
    /// downloads in 30 days`.
    pub meta: String,
    /// Its current version (0: none yet).
    pub version: i64,
    /// Its first address, to copy.
    pub url: String,
    pub can_write: bool,
    pub can_admin: bool,
    /// Packages are uploaded through the browser (not an image's push or
    /// npm's publish).
    pub browser_upload: bool,
    pub bar: Vec<BarTab>,
    /// Repositories of its format the viewer may write into, to copy
    /// packages to.
    pub others: Vec<String>,
    /// A deb repository's dists, to move packages between.
    pub dists: Vec<String>,
    /// Package names in its catalog, its rows (files), and versions
    /// kept.
    pub names: i64,
    pub files: i64,
    pub versions: i64,
    /// Uploads held for review in it (read for its admins alone).
    pub held: i64,
    /// What its rows are called (one, more).
    pub noun: (&'static str, &'static str),
}

/// A hosted repository's tabs: its packages (a files repository's
/// folders first), its versions, the uploads held for review and
/// Settings to its admins. Those not
/// in the bar are still reached by `?tab=` (an empty label): the list
/// or the folders beside the other, How to install, Upload & change,
/// Activity to its writers, Access and Badges to its admins, and
/// Settings to the others.
pub(crate) fn hosted_tabs(r: &RepoInfo, can_write: bool, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let label = match r.format.as_str() {
        "oci" => "Images",
        "files" => "Files",
        f => catalog_words(f).0,
    };
    let list = format!("/r/{n}/packages");
    let tree = format!("/r/{n}/tree?path=");
    let mut v = if r.format == "files" {
        vec![tab("browse", label, tree), tab("packages", "", list)]
    } else {
        vec![tab("packages", label, list), tab("browse", "", tree)]
    };
    v.push(tab("versions", "Versions", format!("/r/{n}/versions")));
    // In the bar only while something is held ([`hosted_page`]).
    if can_admin {
        v.push(tab("held", "Held for review", format!("/r/{n}/held")));
    }
    let settings = if can_admin { "Settings" } else { "" };
    v.push(tab("settings", settings, format!("/r/{n}/settings")));
    v.push(tab("use", "", format!("/r/{n}/use")));
    v.push(tab("actions", "", format!("/r/{n}/actions")));
    if can_write {
        v.push(tab("activity", "", format!("/r/{n}/activity")));
    }
    if can_admin {
        v.push(tab("access", "", format!("/r/{n}/access")));
        v.push(tab("badges", "", format!("/r/{n}/badges")));
    }
    v
}

/// A hosted repository's numbers: none; its page says what it holds in
/// a line ([`hosted_page`]).
pub(crate) async fn hosted_stats(
    _app: &Arc<App>,
    _r: &RepoInfo,
    _info: &Value,
) -> Result<Vec<Stat>> {
    Ok(Vec::new())
}

/// Who may install from a repository of visibility `vis`, in a
/// sentence.
pub(crate) fn visibility_sentence(vis: &str) -> &'static str {
    match vis {
        "public" => "Public: anyone can install them without logging in.",
        "internal" => "For accounts: anyone who logs in can install them.",
        _ => "Private: only people given access can install them.",
    }
}

/// A description as a sentence: its end stop added where it has none.
pub(crate) fn as_sentence(d: &str) -> String {
    let d = d.trim();
    match d.chars().last() {
        None => String::new(),
        Some('.' | '!' | '?') => d.to_string(),
        Some(_) => format!("{d}."),
    }
}

/// `n` grouped by thousands: `3,744`.
pub(crate) fn thousands(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// `n` things in words, grouped by thousands: `1 package`, `3,744
/// downloads`.
pub(crate) fn many(n: i64, one: &str, more: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { more })
}

/// Hosted repository `r`'s page as caller `c` sees it, its top `h`
/// drawn by the repository page.
pub(crate) async fn hosted_page(
    app: &Arc<App>,
    c: &Caller,
    s: Shell,
    h: RepoHead,
    r: &RepoInfo,
    _tab: &str,
) -> Result<Response> {
    let downloads = h
        .stats
        .iter()
        .find(|x| x.label == "Downloads, 30 days")
        .and_then(|x| x.value.parse::<i64>().ok())
        .unwrap_or(0);
    let (c2, r2) = (c.clone(), r.clone());
    let mut x = api::blocking(app, move |app| Ok(hosted_view(app, &c2, &r2))).await?;
    let held = match r.format.as_str() {
        "files" => many(x.files, "file", "files"),
        "oci" => many(x.names, "image", "images"),
        _ => many(x.names, "package", "packages"),
    };
    x.meta = [
        held,
        many(x.versions, "version", "versions"),
        format!("{} in 30 days", many(downloads, "download", "downloads")),
    ]
    .into_iter()
    .filter(|w| !w.is_empty())
    .collect::<Vec<_>>()
    .join(", ");
    if !h.signed.is_empty() {
        x.meta
            .push_str(&format!("; signed with the key {}", h.signed));
    }
    x.what = [
        as_sentence(&h.description),
        visibility_sentence(h.visibility).to_string(),
    ]
    .into_iter()
    .filter(|w| !w.is_empty())
    .collect::<Vec<_>>()
    .join(" ");
    x.url = h.urls.first().cloned().unwrap_or_default();
    // The tab open, as the repository page found it: Access and Badges
    // are Settings'; the list and the folders are one tab.
    let group = |id: &str| -> &'static str {
        match id {
            "access" | "badges" | "settings" => "settings",
            "browse" | "packages" => "list",
            "versions" => "versions",
            "held" => "held",
            _ => "",
        }
    };
    let open = group(&h.active);
    x.bar = h
        .tabs
        .iter()
        .filter(|t| !t.label.is_empty())
        // Held for review: while something is held, or it is open.
        .filter(|t| t.id != "held" || x.held > 0 || open == "held")
        .map(|t| BarTab {
            id: t.id,
            label: t.label.clone(),
            part: t.part.clone(),
            count: match group(t.id) {
                "versions" => thousands(x.versions),
                "list" if r.format == "files" => thousands(x.files),
                "list" => thousands(x.names),
                "held" if x.held > 0 => thousands(x.held),
                _ => String::new(),
            },
            on: !open.is_empty() && group(t.id) == open,
        })
        .collect();
    Ok(render(&RepoHostedPage { s, h, x }))
}

/// What hosted repository `r`'s page says of it to caller `c`. Blocking.
fn hosted_view(app: &App, c: &Caller, r: &RepoInfo) -> HostedView {
    let role = crate::serving::role(app, c, r);
    let can_write = role >= Some(Role::Write);
    let (names, files): (i64, i64) = app
        .db
        .read(|x| {
            x.query_row(
                "SELECT COUNT(DISTINCT name), COUNT(*) FROM catalog WHERE repo = ?1",
                [r.id],
                |q| Ok((q.get(0)?, q.get(1)?)),
            )
        })
        .unwrap_or((0, 0));
    let versions = app.engine.versions(&r.name).map_or(0, |v| v.len() as i64);
    let cur = app.engine.current(r).ok().flatten();
    let others = if can_write {
        app.engine
            .repos()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| o.format == r.format && o.name != r.name && o.kind.versioned())
            .filter(|o| crate::serving::role(app, c, o) >= Some(Role::Write))
            .map(|o| o.name)
            .collect()
    } else {
        Vec::new()
    };
    let dists = match (&cur, r.format.as_str(), can_write) {
        (Some(v), "deb", true) => {
            let mut e = pkgpod_engine::Edit::new(app.engine.objects(), v.root);
            pkgpod_deb::format::dists(&mut e)
                .unwrap_or_default()
                .into_keys()
                .collect()
        }
        _ => Vec::new(),
    };
    let can_admin = role >= Some(Role::Admin);
    let held = match can_admin {
        true => app
            .db
            .read(|x| {
                x.query_row("SELECT COUNT(*) FROM held WHERE repo = ?1", [r.id], |q| {
                    q.get(0)
                })
            })
            .unwrap_or(0),
        false => 0,
    };
    HostedView {
        version: cur.map_or(0, |v| v.seq),
        can_write,
        can_admin,
        held,
        browser_upload: !matches!(r.format.as_str(), "oci" | "npm"),
        others,
        dists,
        names,
        files,
        versions,
        noun: removed_noun(&r.format),
        ..HostedView::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_hosted_words() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(3744), "3,744");
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(many(1, "package", "packages"), "1 package");
        assert_eq!(many(1204, "download", "downloads"), "1,204 downloads");
        assert_eq!(
            as_sentence("Debian packages our builds publish"),
            "Debian packages our builds publish."
        );
        assert_eq!(as_sentence("Done!"), "Done!");
        assert_eq!(as_sentence(" "), "");
    }
}
