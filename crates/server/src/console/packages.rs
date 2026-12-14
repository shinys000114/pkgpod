// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's packages; a mirror's, from its indexes.

use super::*;

pub struct PkgRow {
    pub repo: String,
    pub name: String,
    pub version: String,
    pub extra: String,
    pub size: String,
    pub bytes: u64,
    /// What removing it removes (a source package's directory).
    pub path: String,
    /// The file itself, in the stored tree.
    pub file: String,
    /// Downloads in the last 30 days, when shown.
    pub downloads: i64,
    /// Its package's page; empty for none (a mirror's).
    pub href: String,
}

/// The files of one package name, shown under one row when it has
/// several (versions, dists, architectures).
pub struct PkgGroup {
    pub name: String,
    /// Its package's page (its first row's).
    pub href: String,
    pub rows: Vec<PkgRow>,
    pub versions: usize,
    pub size: String,
    /// Each version's downloads once (they are counted by version).
    pub downloads: i64,
}

/// Rows by package name, in the order they came; one group per row
/// when `by_name` is off.
pub(crate) fn pkg_groups(rows: Vec<PkgRow>, by_name: bool) -> Vec<PkgGroup> {
    let mut out: Vec<PkgGroup> = Vec::new();
    for r in rows {
        match out.last_mut() {
            Some(g) if by_name && g.name == r.name => g.rows.push(r),
            _ => out.push(PkgGroup {
                name: r.name.clone(),
                href: r.href.clone(),
                rows: vec![r],
                versions: 0,
                size: String::new(),
                downloads: 0,
            }),
        }
    }
    for g in &mut out {
        let mut seen: Vec<&str> = Vec::new();
        for r in &g.rows {
            if !seen.contains(&r.version.as_str()) {
                seen.push(&r.version);
                g.downloads += r.downloads;
            }
        }
        g.versions = seen.len();
        g.size = crate::serving::human(g.rows.iter().map(|r| r.bytes).sum());
    }
    out
}

#[derive(Template)]
#[template(path = "packages.html")]
pub(crate) struct PackagesPart {
    pub(crate) groups: Vec<PkgGroup>,
    /// Some name has several files: they are folded under it (and the
    /// table is not sorted by column).
    pub(crate) grouped: bool,
    /// Rows in all.
    pub(crate) total: usize,
    pub(crate) show_repo: bool,
    pub(crate) can_write: bool,
    pub(crate) repo: String,
    /// The name filter, and the "where" filter with its choices.
    pub(crate) q: String,
    pub(crate) at: String,
    pub(crate) wheres: Vec<(String, bool)>,
    /// Repositories the chosen rows can be promoted into.
    pub(crate) others: Vec<String>,
    pub(crate) limit_hit: bool,
    /// [`READ_ROWS`] when more match than it (the rest not read), else 0.
    pub(crate) capped: usize,
    /// The card's title and the columns' names, by format.
    pub(crate) title: &'static str,
    pub(crate) cols: [&'static str; 3],
    /// Some row has a version (a files repository's often have none).
    pub(crate) show_version: bool,
    pub(crate) show_size: bool,
    /// The rows' downloads in the last 30 days are shown.
    pub(crate) show_downloads: bool,
}

/// What a repository's catalog count counts (a deb package is counted
/// in each dist it is in).
pub(crate) fn count_noun(format: &str) -> &'static str {
    match format {
        "oci" => "tags",
        "files" => "files",
        "deb" => "packages",
        _ => "package versions",
    }
}

/// A catalog count in words: `3 package versions`, `empty`.
pub(crate) fn count_words(format: &str, n: i64) -> String {
    if n == 0 {
        return "empty".into();
    }
    let noun = count_noun(format);
    if n == 1 {
        let one = match format {
            "oci" => "tag",
            "files" => "file",
            "deb" => "package",
            _ => "package version",
        };
        return format!("1 {one}");
    }
    format!("{n} {noun}")
}

/// What a format's catalog rows are called: title, name, version,
/// where; whether sizes mean anything.
pub(crate) fn catalog_words(format: &str) -> (&'static str, [&'static str; 3], bool) {
    match format {
        "oci" => ("Images", ["Image", "Tag", "Digest"], false),
        "files" => ("All files", ["File", "Version", "Path"], true),
        "pypi" => ("Packages", ["Project", "Version", "File"], true),
        "npm" => ("Packages", ["Package", "Version", "Note"], true),
        "cargo" => ("Crates", ["Crate", "Version", "Note"], true),
        "go" => ("Modules", ["Module", "Version", "Note"], true),
        "helm" => ("Charts", ["Chart", "Version", "Note"], true),
        "maven" => ("Artifacts", ["Group:artifact", "Version", "Note"], true),
        "gems" => ("Gems", ["Gem", "Version", "Note"], true),
        "nuget" => ("Packages", ["Package", "Version", "Note"], true),
        "pub" | "composer" | "cran" => ("Packages", ["Package", "Version", "Note"], true),
        "terraform" => ("Providers and modules", ["Name", "Version", "Kind"], true),
        "galaxy" => ("Collections", ["Collection", "Version", "Note"], true),
        "conan" => (
            "Recipes and packages",
            ["Reference", "Revision", "Kind"],
            true,
        ),
        "swift" => ("Packages", ["Package", "Version", "Note"], true),
        "deb" => ("Packages", ["Package", "Version", "Where"], true),
        _ => ("Packages", ["Package", "Version", "Where"], true),
    }
}

/// Catalog rows a repository's Packages tab reads at most, of those whose
/// name matches its filter: its choices (releases, components, places)
/// are of these, and past them it says to filter.
pub(crate) const READ_ROWS: usize = 5000;

/// Repository `name`'s catalog rows whose name holds `q`, [`READ_ROWS`]
/// at most (by name), and [`READ_ROWS`] when more match, else 0.
async fn catalog_read(
    app: &Arc<App>,
    name: &str,
    q: &str,
) -> Result<(Vec<pkgpod_engine::Found>, usize)> {
    let (app2, name, q) = (app.clone(), name.to_string(), q.to_string());
    let mut found = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine.search(&q, Some(&name), READ_ROWS + 1)
    })
    .await
    .map_err(Error::from)??;
    let capped = if found.len() > READ_ROWS {
        READ_ROWS
    } else {
        0
    };
    found.truncate(READ_ROWS);
    Ok((found, capped))
}

pub(crate) fn pkg_rows(v: &Value) -> Vec<PkgRow> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|h| PkgRow {
            repo: s(&h["repo"]),
            name: s(&h["name"]),
            version: s(&h["version"]),
            extra: s(&h["extra"]),
            size: h["size"]
                .as_u64()
                .map(crate::serving::human)
                .unwrap_or_default(),
            bytes: h["size"].as_u64().unwrap_or(0),
            path: package_path(&s(&h["path"])),
            file: s(&h["path"]),
            downloads: 0,
            href: pkg_href(&s(&h["repo"]), &s(&h["name"])),
        })
        .collect()
}

#[derive(Deserialize, Default)]
pub(crate) struct MirrorQ {
    #[serde(default)]
    pub(crate) q: String,
    /// Hosted: only rows of this "where".
    #[serde(default)]
    pub(crate) at: String,
    #[serde(default)]
    pub(crate) dist: String,
    #[serde(default)]
    pub(crate) component: String,
    #[serde(default)]
    pub(crate) arch: String,
    /// RPM, Arch and Alpine mirrors: which index.
    #[serde(default)]
    pub(crate) place: String,
}

#[derive(Template)]
#[template(path = "mirror_index.html")]
pub(crate) struct MirrorIndex {
    pub(crate) repo: String,
    /// Where its files are served, for their links.
    pub(crate) base: String,
    pub(crate) place: String,
    pub(crate) places: Vec<(String, bool)>,
    pub(crate) q: String,
    pub(crate) rows: Vec<PkgRow>,
    pub(crate) total: usize,
    pub(crate) note: String,
    /// It has no listing yet: the tab asks again in a moment.
    pub(crate) preparing: bool,
}

/// What the Packages tab says while a mirror's listing is made.
const PREPARING: &str = "Listing is being prepared: it is read from the mirror's indexes once, after each sync. It shows here when it is ready.";

/// Mirror `r`'s listing, never read in a request
/// ([`crate::jobs::mirror_index::listing`]).
async fn listing_of(
    app: &Arc<App>,
    r: &pkgpod_engine::RepoInfo,
) -> Option<Arc<crate::jobs::mirror_index::Listing>> {
    let (app2, r2) = (app.clone(), r.clone());
    pkgpod_proto::client::spawn_blocking(move || crate::jobs::mirror_index::listing(&app2, &r2))
        .await
        .unwrap_or_default()
}

/// An RPM, Arch or Alpine mirror's packages in the index chosen, from
/// its listing.
pub(crate) async fn mirror_index_packages(
    app: Arc<App>,
    v: Viewer,
    headers: HeaderMap,
    repo: String,
    q: MirrorQ,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return v.part_err(e),
    };
    let urls = r.setting_list("urls");
    let mut out = MirrorIndex {
        base: base_url(&app, &r, &urls, &host_of(&headers)),
        place: q.place.clone(),
        places: Vec::new(),
        q: q.q.clone(),
        rows: Vec::new(),
        total: 0,
        note: String::new(),
        preparing: false,
        repo,
    };
    let Some(x) = listing_of(&app, &r).await else {
        out.preparing = true;
        out.note = PREPARING.into();
        return render(&out);
    };
    // The index asked; a link to a name in it (search, a package's
    // page) names it as its dist.
    let asked = if q.place.is_empty() {
        &q.dist
    } else {
        &q.place
    };
    let chosen = x
        .places
        .iter()
        .position(|p| p.dist == *asked)
        .or((!x.places.is_empty()).then_some(0));
    out.places = x
        .places
        .iter()
        .enumerate()
        .map(|(i, p)| (p.dist.clone(), Some(i) == chosen))
        .collect();
    let Some(chosen) = chosen else {
        out.note = "No index received yet: sync the mirror first.".into();
        return render(&out);
    };
    let place = &x.places[chosen];
    out.place = place.dist.clone();
    if !place.read {
        out.note = format!("This mirror's index of {} could not be read.", place.dist);
        return render(&out);
    }
    for i in x.matching(&q.q) {
        for f in x.files(i).filter(|f| f.on(chosen as u16)) {
            out.total += 1;
            if out.rows.len() >= 500 {
                continue;
            }
            let path = f.filename();
            out.rows.push(PkgRow {
                repo: String::new(),
                name: x.name(i).to_string(),
                version: f.version.to_string(),
                extra: f.arch.to_string(),
                size: crate::serving::human(f.size),
                bytes: f.size,
                // Its address, each segment encoded (gcc-c++).
                file: format!(
                    "{}{}",
                    out.base,
                    path.split('/')
                        .map(crate::serving::percent_encode)
                        .collect::<Vec<_>>()
                        .join("/")
                ),
                path,
                downloads: 0,
                href: String::new(),
            });
        }
    }
    render(&out)
}

#[derive(Template)]
#[template(path = "mirror_packages.html")]
pub(crate) struct MirrorPackages {
    pub(crate) repo: String,
    /// Hosted repositories the viewer may promote into.
    pub(crate) targets: Vec<String>,
    pub(crate) dist: String,
    pub(crate) comp: String,
    pub(crate) arch: String,
    /// Each dist as asked for, as shown (with its other names), and
    /// whether it is the one shown.
    pub(crate) dists: Vec<(String, String, bool)>,
    pub(crate) comps: Vec<(String, bool)>,
    pub(crate) archs: Vec<(String, bool)>,
    pub(crate) q: String,
    pub(crate) rows: Vec<PkgRow>,
    pub(crate) total: usize,
    pub(crate) note: String,
    /// It has no listing yet: the tab asks again in a moment.
    pub(crate) preparing: bool,
}

pub(crate) async fn mirror_packages(
    app: Arc<App>,
    v: Viewer,
    repo: String,
    q: MirrorQ,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return v.part_err(e),
    };
    // Its listing, read from its indexes as a sync ended: never parsed
    // here.
    let listing = listing_of(&app, &r).await;
    let targets = {
        let (app2, caller) = (app.clone(), v.caller.clone());
        pkgpod_proto::client::spawn_blocking(move || -> Vec<String> {
            app2.engine
                .repos()
                .unwrap_or_default()
                .into_iter()
                .filter(|o| o.format == "deb" && o.kind.versioned())
                .filter(|o| crate::serving::role(&app2, &caller, o) >= Some(Role::Write))
                .map(|o| o.name)
                .collect()
        })
        .await
        .unwrap_or_default()
    };
    let mut out = MirrorPackages {
        repo,
        targets,
        dist: String::new(),
        comp: String::new(),
        arch: String::new(),
        dists: Vec::new(),
        comps: Vec::new(),
        archs: Vec::new(),
        q: q.q.clone(),
        rows: vec![],
        total: 0,
        note: String::new(),
        preparing: false,
    };
    let Some(x) = listing else {
        // Asked again as asked.
        (out.dist, out.comp, out.arch) = (q.dist.clone(), q.component.clone(), q.arch.clone());
        out.preparing = true;
        out.note = PREPARING.into();
        return render(&out);
    };
    // Only what it keeps an index of, each choice among those of the
    // one before it: a component of the dist, an architecture of both.
    // A dist is one of its own (`trixie`), its other names (`stable`)
    // with it; the one asked for, else the mirror's first, else
    // `stable`, else the newest.
    let pick = |want: &str, list: &[String], pref: &str| -> String {
        if !want.is_empty() && list.iter().any(|x| x == want) {
            want.to_string()
        } else if list.iter().any(|x| x == pref) {
            pref.to_string()
        } else {
            list.first().cloned().unwrap_or_default()
        }
    };
    let own = |d: &str| x.own_dist(d).map(|o| o.name.clone());
    let wanted = own(&q.dist).filter(|d| x.codenames().any(|c| c.name == *d));
    let d = wanted
        .or_else(|| own(x.default_dist(&r.setting_list("dists"))?))
        .unwrap_or_default();
    out.dists = x
        .codenames()
        .map(|c| {
            let aliases = x.aliases(&c.name);
            let label = if aliases.is_empty() {
                c.name.clone()
            } else {
                format!("{} ({})", c.name, aliases.join(", "))
            };
            (c.name.clone(), label, c.name == d)
        })
        .collect();
    let in_dist = |k: &&crate::jobs::mirror_index::Place| k.dist == d;
    let names = |mut v: Vec<String>| {
        v.sort();
        v.dedup();
        v
    };
    let comps = names(
        x.places
            .iter()
            .filter(in_dist)
            .map(|k| k.comp.clone())
            .collect(),
    );
    let c = pick(&q.component, &comps, "main");
    let archs = names(
        x.places
            .iter()
            .filter(in_dist)
            .filter(|k| k.comp == c)
            .map(|k| k.arch.clone())
            .collect(),
    );
    let a = pick(&q.arch, &archs, "amd64");
    let mark = |list: &[String], sel: &str| list.iter().map(|x| (x.clone(), x == sel)).collect();
    out.comps = mark(&comps, &c);
    out.archs = mark(&archs, &a);
    (out.dist, out.comp, out.arch) = (d.clone(), c.clone(), a.clone());
    let Some(place) = x.place(&d, &c, &a) else {
        out.note = "Nothing received yet: sync the mirror first.".into();
        return render(&out);
    };
    if !x.places[place as usize].read {
        out.note = format!("This mirror's index of {d} {c} {a} could not be read.");
        return render(&out);
    }
    for i in x.matching(&q.q) {
        for f in x.files(i).filter(|f| f.on(place)) {
            out.total += 1;
            if out.rows.len() < 500 {
                let path = f.filename();
                out.rows.push(PkgRow {
                    repo: String::new(),
                    name: x.name(i).to_string(),
                    version: f.version.to_string(),
                    extra: f.arch.to_string(),
                    size: crate::serving::human(f.size),
                    bytes: f.size,
                    file: path.clone(),
                    path,
                    downloads: 0,
                    href: String::new(),
                });
            }
        }
    }
    render(&out)
}

pub(crate) async fn packages_part(
    State(app): St,
    AnonOk(v): AnonOk,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Query(mq): Query<MirrorQ>,
) -> Response {
    // Whether the viewer may read it, before what kind it is: one it
    // may not is not told apart from one that is not there.
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return v.part_err(e),
    };
    match r.kind {
        Kind::Mirror if r.format == "deb" => {
            return mirror_packages(app, v, repo, mq).await;
        }
        Kind::Mirror if crate::jobs::mirror_index::listed(&r) => {
            return mirror_index_packages(app, v, headers, repo, mq).await;
        }
        Kind::Mirror => {
            return msg(false, "A file tree: see Browse.".to_string());
        }
        Kind::Hosted => return hosted_packages(app, v, r, mq).await,
        _ => {}
    }
    let limit = 500;
    let (title, cols, show_size) = catalog_words(&r.format);
    // Filtered before the rows are cut to the limit.
    let at = mq.at.clone();
    let (found, capped) = match catalog_read(&app, &repo, &mq.q).await {
        Ok(f) => f,
        Err(e) => return v.part_err(e),
    };
    let wheres: Vec<(String, bool)> = if cols[2] == "Where" {
        let mut w: Vec<String> = found.iter().map(|f| f.extra.clone()).collect();
        w.sort();
        w.dedup();
        if w.len() > 1 && w.len() <= 80 {
            w.into_iter().map(|x| (x.clone(), x == at)).collect()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let hits: Vec<_> = found
        .into_iter()
        .filter(|f| at.is_empty() || f.extra == at)
        .take(limit)
        .collect();
    let mut rows = pkg_rows(&json!(hits));
    let (app2, name2) = (app.clone(), repo.clone());
    let counts = pkgpod_proto::client::spawn_blocking(move || {
        // As last written: the counts are written every few seconds.
        crate::serving::stats::by_package(&app2, &name2, 30)
    })
    .await
    .ok()
    .and_then(|x| x.ok())
    .unwrap_or_default();
    for row in &mut rows {
        row.downloads = counts
            .get(&(row.name.clone(), row.version.clone()))
            .copied()
            .unwrap_or(0);
    }
    let can_write = !matches!(r.format.as_str(), "npm" | "go" | "maven")
        && r.kind.versioned()
        && crate::serving::role(&app, &v.caller, &r) >= Some(Role::Write);
    if r.format == "oci" {
        // A digest's first 12 hex digits tell images apart.
        for r in &mut rows {
            if r.extra.len() > 19 {
                r.extra = format!("{}…", &r.extra[..19]);
            }
        }
    }
    let others = if can_write {
        app.engine
            .repos()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| o.format == r.format && o.name != r.name && o.kind.versioned())
            .filter(|o| crate::serving::role(&app, &v.caller, o) >= Some(Role::Write))
            .map(|o| o.name)
            .collect()
    } else {
        Vec::new()
    };
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let total = rows.len();
    let show_version = r.format != "files" || rows.iter().any(|x| !x.version.is_empty());
    // Files of one name in two directories are two files, not two
    // versions of one package.
    let groups = pkg_groups(rows, r.format != "files");
    render(&PackagesPart {
        limit_hit: total >= limit,
        capped,
        grouped: groups.iter().any(|g| g.rows.len() > 1),
        total,
        groups,
        show_repo: false,
        can_write,
        repo,
        q: mq.q,
        at: mq.at,
        wheres,
        others,
        title,
        cols,
        show_version,
        show_size,
        show_downloads: true,
    })
}

/// A package file in a hosted repository's list.
pub struct ListRow {
    pub name: String,
    pub href: String,
    pub version: String,
    /// A deb or RPM file's release (dist), component and architecture;
    /// another format's place in its own words (`extra`).
    pub release: String,
    pub component: String,
    pub arch: String,
    pub extra: String,
    pub size: String,
    pub downloads: i64,
    /// What removing it removes; the file itself.
    pub path: String,
    /// A deb package as the dist operations name it
    /// (`name_version_arch`).
    pub spec: String,
}

#[derive(Template)]
#[template(path = "repo_packages.html")]
pub(crate) struct HostedPackages {
    pub(crate) repo: String,
    pub(crate) format: String,
    pub(crate) rows: Vec<ListRow>,
    /// Rows matching, before the list is cut to its limit.
    pub(crate) total: usize,
    pub(crate) limit_hit: bool,
    /// [`READ_ROWS`] when more match than it (the rest not read), else 0.
    pub(crate) capped: usize,
    pub(crate) can_write: bool,
    pub(crate) q: String,
    /// Release and component filters (deb, RPM), each with its choices;
    /// another format's places (`at`).
    pub(crate) dist: String,
    pub(crate) component: String,
    pub(crate) at: String,
    pub(crate) dists: Vec<(String, bool)>,
    pub(crate) comps: Vec<(String, bool)>,
    pub(crate) wheres: Vec<(String, bool)>,
    /// The columns' names, by format; which columns are shown.
    pub(crate) cols: [&'static str; 3],
    pub(crate) show_version: bool,
    pub(crate) show_release: bool,
    pub(crate) show_comp: bool,
    pub(crate) show_arch: bool,
    pub(crate) show_extra: bool,
    pub(crate) show_size: bool,
    /// The toggle's words: the list's and the folders'.
    pub(crate) list_word: &'static str,
    pub(crate) tree_word: &'static str,
}

/// A deb catalog row's place (`noble/main amd64`, `noble/main source`)
/// as release, component and architecture; an RPM one's (`el9
/// (x86_64)`) as release and architecture.
pub(crate) fn place_parts(format: &str, extra: &str) -> (String, String, String) {
    match format {
        "deb" => {
            let (place, arch) = extra.rsplit_once(' ').unwrap_or((extra, ""));
            let (dist, comp) = place.rsplit_once('/').unwrap_or((place, ""));
            (dist.into(), comp.into(), arch.into())
        }
        "rpm" => match extra.rsplit_once(" (") {
            Some((dist, arch)) => (
                dist.into(),
                String::new(),
                arch.trim_end_matches(')').into(),
            ),
            None => (extra.into(), String::new(), String::new()),
        },
        _ => (String::new(), String::new(), String::new()),
    }
}

/// The list's toggle words: what the list is called, what the folders
/// are.
pub(crate) fn toggle_words(format: &str) -> (&'static str, &'static str) {
    match format {
        "files" => ("List", "Folders"),
        "oci" => ("Images", "Files"),
        _ => ("Packages", "Files"),
    }
}

/// A hosted repository's package files, filtered by name and place
/// before they are cut to the list's limit; what each was downloaded in
/// the last 30 days; to its writers, boxes to pick them by.
async fn hosted_packages(
    app: Arc<App>,
    v: Viewer,
    r: pkgpod_engine::RepoInfo,
    mq: MirrorQ,
) -> Response {
    let limit = 500;
    if let Err(e) = app.repo_for(&v.caller, &r.name, Role::Read) {
        return v.part_err(e);
    }
    let (_, cols, show_size) = catalog_words(&r.format);
    let (found, capped) = match catalog_read(&app, &r.name, &mq.q).await {
        Ok(f) => f,
        Err(e) => return v.part_err(e),
    };
    let placed = matches!(r.format.as_str(), "deb" | "rpm");
    let parts: Vec<(String, String, String)> = found
        .iter()
        .map(|f| place_parts(&r.format, &f.extra))
        .collect();
    let choices = |all: Vec<String>, on: &str| -> Vec<(String, bool)> {
        let mut all: Vec<String> = all.into_iter().filter(|x| !x.is_empty()).collect();
        all.sort();
        all.dedup();
        all.into_iter().map(|x| (x.clone(), x == on)).collect()
    };
    let dists = choices(parts.iter().map(|p| p.0.clone()).collect(), &mq.dist);
    let comps = choices(parts.iter().map(|p| p.1.clone()).collect(), &mq.component);
    let wheres = if !placed && cols[2] == "Where" {
        let w = choices(found.iter().map(|f| f.extra.clone()).collect(), &mq.at);
        if w.len() > 1 && w.len() <= 80 {
            w
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let counts = {
        let (app2, name2) = (app.clone(), r.name.clone());
        pkgpod_proto::client::spawn_blocking(move || {
            crate::serving::stats::by_package(&app2, &name2, 30)
        })
        .await
        .ok()
        .and_then(|x| x.ok())
        .unwrap_or_default()
    };
    let mut rows: Vec<ListRow> = found
        .iter()
        .zip(parts)
        .filter(|(_, p)| mq.dist.is_empty() || p.0 == mq.dist)
        .filter(|(_, p)| mq.component.is_empty() || p.1 == mq.component)
        .filter(|(f, _)| mq.at.is_empty() || f.extra == mq.at)
        .map(|(f, (release, component, arch))| ListRow {
            href: pkg_href(&r.name, &f.name),
            spec: match arch.as_str() {
                "" => String::new(),
                a => format!("{}_{}_{a}", f.name, f.version),
            },
            downloads: counts
                .get(&(f.name.clone(), f.version.clone()))
                .copied()
                .unwrap_or(0),
            name: f.name.clone(),
            version: f.version.clone(),
            extra: if r.format == "oci" && f.extra.len() > 19 {
                // A digest's first 12 hex digits tell images apart.
                format!("{}…", &f.extra[..19])
            } else {
                f.extra.clone()
            },
            release,
            component,
            arch,
            size: crate::serving::human(f.size),
            path: package_path(&f.path),
        })
        .collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.release.cmp(&b.release)));
    let total = rows.len();
    rows.truncate(limit);
    let can_write = !matches!(r.format.as_str(), "npm" | "go" | "maven")
        && crate::serving::role(&app, &v.caller, &r) >= Some(Role::Write);
    let (list_word, tree_word) = toggle_words(&r.format);
    render(&HostedPackages {
        limit_hit: total > limit,
        capped,
        total,
        can_write,
        q: mq.q,
        show_version: r.format != "files" || rows.iter().any(|x| !x.version.is_empty()),
        show_release: placed,
        show_comp: placed && comps.len() > 1,
        show_arch: placed,
        show_extra: !placed,
        show_size,
        dist: mq.dist,
        component: mq.component,
        at: mq.at,
        dists: if placed { dists } else { Vec::new() },
        comps: if placed && comps.len() > 1 {
            comps
        } else {
            Vec::new()
        },
        wheres,
        cols,
        rows,
        list_word,
        tree_word,
        format: r.format,
        repo: r.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    /// A deb mirror's Packages tab reads its listing, never its indexes:
    /// while it has none it says so and asks again (the listing made
    /// in the background meanwhile); an index written since is not read
    /// until a sync ends.
    #[tokio::test]
    async fn console_mirror_packages_read_the_listing_never_an_index() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "dm".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "dists": ["stable"]}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        let dir = r.tree_dir().join("dists/stable");
        std::fs::create_dir_all(dir.join("main/binary-amd64")).unwrap();
        let rel = "Suite: stable\nComponents: main\nArchitectures: amd64\n";
        std::fs::write(dir.join("Release"), rel).unwrap();
        let index = dir.join("main/binary-amd64/Packages");
        let hello = "Package: hello\nVersion: 1.0.0\nArchitecture: amd64\nSize: 4\nFilename: pool/main/h/hello/hello_1.0.0_amd64.deb\n\n";
        std::fs::write(&index, hello).unwrap();
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, _) = app.auth.create_session(&u).unwrap();
        let tab = || {
            let req = axum::http::Request::builder()
                .uri("/r/dm/packages?q=hel")
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                let resp = crate::web::router(app).oneshot(req).await.unwrap();
                let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap();
                String::from_utf8_lossy(&b).into_owned()
            }
        };
        let first = tab().await;
        assert!(
            first.contains("Listing is being prepared")
                && first.contains("hx-get=\"/r/dm/packages?q=hel&amp;dist=&amp;component=&amp;arch=\" hx-trigger=\"load delay:3s\"")
                && !first.contains("hello"),
            "{first}"
        );
        let mut page = String::new();
        for _ in 0..100 {
            page = tab().await;
            if !page.contains("Listing is being prepared") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            page.contains("<td class=\"name\">hello</td>")
                && page.contains(
                    "pool/<wbr>main/<wbr>h/<wbr>hello/<wbr>hello_<wbr>1.0.0_<wbr>amd64<wbr>.deb"
                ),
            "{page}"
        );
        std::fs::write(&index, "not an index").unwrap();
        assert!(tab().await.contains("<td class=\"name\">hello</td>"));
    }

    /// What `uri` shows the server admin `sid` is the session of.
    async fn shown(app: &Arc<App>, sid: &str, uri: &str) -> String {
        let req = axum::http::Request::builder()
            .uri(uri)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
            .body(Body::empty())
            .unwrap();
        let resp = crate::web::router(app.clone()).oneshot(req).await.unwrap();
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        String::from_utf8_lossy(&b).into_owned()
    }

    /// A deb mirror's Packages tab shows a dist with its other names
    /// (`trixie (Debian13.2, stable)`), the newest first; at first the
    /// mirror's first dist, else stable, else the newest.
    #[tokio::test]
    async fn console_mirror_packages_show_a_dist_with_its_other_names() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "dm".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "dists": ["bookworm"]}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        let dists = r.tree_dir().join("dists");
        for (d, suite, version) in [
            ("bookworm", "oldstable", "12.12"),
            ("trixie", "stable", "13.2"),
            ("forky", "testing", ""),
        ] {
            let at = dists.join(d).join("main/binary-amd64");
            std::fs::create_dir_all(&at).unwrap();
            let rel = format!(
                "Suite: {suite}\nCodename: {d}\nVersion: {version}\nComponents: main\nArchitectures: amd64\n"
            );
            std::fs::write(dists.join(d).join("Release"), rel).unwrap();
            let pkg = format!("Package: hello-{d}\nVersion: 1.0\nArchitecture: amd64\n\n");
            std::fs::write(at.join("Packages"), pkg).unwrap();
        }
        for alias in ["stable", "Debian13.2"] {
            std::os::unix::fs::symlink("trixie", dists.join(alias)).unwrap();
        }
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::jobs::mirror_index::refresh(&r, &never, &|_| {});
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, _) = app.auth.create_session(&u).unwrap();
        let options = "<option value=\"trixie\">trixie (Debian13.2, stable)</option><option value=\"bookworm\" selected>bookworm</option><option value=\"forky\">forky</option>";
        let first = shown(&app, &sid, "/r/dm/packages").await;
        assert!(
            first.contains(options) && first.contains("hello-<wbr>bookworm"),
            "{first}"
        );
        // Asked by another name: the dist it is.
        let page = shown(&app, &sid, "/r/dm/packages?dist=stable").await;
        assert!(
            page.contains("<option value=\"trixie\" selected>trixie (Debian13.2, stable)")
                && page.contains("hello-<wbr>trixie"),
            "{page}"
        );
        // Not set to sync one: stable.
        let set = json!({"source": "http://127.0.0.1:9/", "dists": []});
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE repos SET settings = ?1 WHERE name = 'dm'",
                    [set.to_string()],
                )
            })
            .unwrap();
        let page = shown(&app, &sid, "/r/dm/packages").await;
        assert!(page.contains("hello-<wbr>trixie"), "{page}");
    }

    /// An RPM mirror's Packages tab reads its listing too, never its
    /// index: while it has none it says so and asks again.
    #[tokio::test]
    async fn console_rpm_mirror_packages_read_the_listing() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "el".into(),
            format: "rpm".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "repos": ["el9"]}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        let repodata = r.tree_dir().join("el9/repodata");
        std::fs::create_dir_all(&repodata).unwrap();
        let repomd = r#"<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><checksum type="sha256">aa</checksum><location href="repodata/aa-primary.xml"/></data></repomd>"#;
        std::fs::write(repodata.join("repomd.xml"), repomd).unwrap();
        let primary = r#"<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1"><package type="rpm"><name>gcc-c++</name><arch>x86_64</arch><version epoch="0" ver="14" rel="1"/><checksum type="sha256" pkgid="YES">bb</checksum><size package="5"/><location href="Packages/gcc-c++-14-1.x86_64.rpm"/></package></metadata>"#;
        std::fs::write(repodata.join("aa-primary.xml"), primary).unwrap();
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, _) = app.auth.create_session(&u).unwrap();
        let first = shown(&app, &sid, "/r/el/packages?q=gcc&place=el9").await;
        assert!(
            first.contains("Listing is being prepared")
                && first.contains(
                    "hx-get=\"/r/el/packages?q=gcc&amp;place=el9\" hx-trigger=\"load delay:3s\""
                ),
            "{first}"
        );
        let mut page = String::new();
        for _ in 0..100 {
            page = shown(&app, &sid, "/r/el/packages?q=gcc").await;
            if !page.contains("Listing is being prepared") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            page.contains("<b>gcc-c++</b>")
                && page.contains("/el/el9/Packages/gcc-c++-14-1.x86_64.rpm\" download>"),
            "{page}"
        );
    }

    /// An Alpine mirror's names are found by a search, a hit opening
    /// the index that lists it; a hosted package's page says what of
    /// the mirror it depends on, and which of its packages depend on its
    /// name there.
    #[tokio::test]
    async fn console_apk_mirror_names_are_searched_and_depended_on() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let repo = |name: &str, kind: Kind, settings: serde_json::Value| {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "apk".into(),
                kind,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap()
        };
        let set = json!({"source": "http://127.0.0.1:9/", "branches": ["v3.21"],
            "repos": ["main", "community"], "architectures": ["x86_64"]});
        let m = repo("alpine", Kind::Mirror, set);
        let stanza =
            |p: &str, d: &str| format!("C:Q1aGVsbG8=\nP:{p}\nV:1.0-r0\nA:x86_64\nS:5\nD:{d}\n\n");
        let musl = "so:libc.musl-x86_64.so.1";
        for (r, text) in [
            ("main", stanza("busybox", musl) + &stanza("hello", musl)),
            ("community", stanza("acme", &format!("hello>=1.0 {musl}"))),
        ] {
            let dir = m.tree_dir().join(format!("v3.21/{r}/x86_64"));
            std::fs::create_dir_all(&dir).unwrap();
            let tar = pkgpod_apk::tar(&[("APKINDEX", text.as_bytes())], 0, false);
            std::fs::write(dir.join("APKINDEX.tar.gz"), pkgpod_apk::gz(&tar)).unwrap();
        }
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::jobs::mirror_index::refresh(&m, &never, &|_| {});
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, _) = app.auth.create_session(&u).unwrap();
        let rows = shown(&app, &sid, "/search/rows?q=acme").await;
        let href = "/r/alpine?tab=packages&#38;q=acme&#38;dist=v3.21%2Fcommunity%2Fx86_64";
        assert!(
            rows.contains(&format!("<a href=\"{href}\">alpine</a>")),
            "{rows}"
        );
        let tab = shown(
            &app,
            &sid,
            "/r/alpine/packages?q=acme&dist=v3.21%2Fcommunity%2Fx86_64",
        )
        .await;
        assert!(tab.contains("<b>acme</b>"), "{tab}");
        // A hosted package, as an upload of it would be kept.
        let r = repo("alp", Kind::Hosted, json!({}));
        app.engine
            .change(&r, "test", |cx, e| {
                let (sha, size) = cx.store.put_bytes(b"hello")?;
                let stanza = format!("P:hello\nV:1.0-r0\nD:busybox>=1.36 {musl}\n");
                e.put(
                    "v3.21/main/x86_64/hello-1.0-r0.apk",
                    Entry::blob(
                        sha,
                        size,
                        json!({"name": "hello", "version": "1.0-r0", "arch": "x86_64", "stanza": stanza}),
                    ),
                )?;
                Ok("hello".into())
            })
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE catalog SET name = 'hello', version = '1.0-r0' WHERE repo = ?1",
                    [r.id],
                )
            })
            .unwrap();
        let admin = Caller {
            user: Some(u),
            scope: None,
        };
        let p = super::super::package::package_of_for_tests(&app, &admin, "alp", "hello");
        let said: Vec<(&str, &str, bool, Vec<&str>)> = p
            .relations
            .iter()
            .map(|x| {
                let found = x.found.iter().map(|f| f.0.as_str()).collect();
                (x.field, x.text.as_str(), x.by_name, found)
            })
            .collect();
        let busybox = "/r/alpine?tab=packages&q=busybox&dist=v3.21%2Fmain%2Fx86_64";
        assert_eq!(
            said,
            [
                ("Depends", "busybox>=1.36", true, vec![busybox]),
                ("Depends", musl, false, vec![]),
            ]
        );
        let used: Vec<(&str, &str, &str)> = p
            .used_by
            .iter()
            .map(|u| (u.name.as_str(), u.relation.as_str(), u.repo.as_str()))
            .collect();
        assert_eq!(used, [("acme", "Depends: hello>=1.0", "alpine")]);
        assert!(p.relations_read && p.used_read && p.used_hosted);
    }

    /// A Packages tab reads [`READ_ROWS`] rows at most, and says when
    /// more match.
    #[tokio::test]
    async fn packages_tab_reads_a_capped_number_of_rows() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        app.engine
            .db()
            .write(|tx| {
                let mut st = tx.prepare(
                    "INSERT INTO catalog (repo, path, name, version, extra, size)
                     VALUES (?1, ?2, ?3, '1.0.0', '', 4)",
                )?;
                for i in 0..=READ_ROWS {
                    let name = if i < 10 { "hello" } else { "other" };
                    st.execute(rusqlite::params![r.id, format!("f/{i}"), name])?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let (all, capped) = catalog_read(&app, "acme", "").await.unwrap();
        assert_eq!((all.len(), capped), (READ_ROWS, READ_ROWS));
        let (some, capped) = catalog_read(&app, "acme", "hello").await.unwrap();
        assert_eq!((some.len(), capped), (10, 0));
    }
}
