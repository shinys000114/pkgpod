// SPDX-License-Identifier: AGPL-3.0-only

//! Search across repositories: packages by part of their name, a row a
//! name with where it is found (a deb mirror's from its listing, read
//! as a sync ended), narrowed by format, kind and repository;
//! a file by its sha256 (straight to it where one file has it, else
//! where and when it appeared); and which packages hold a file of a path
//! (`/search?in=files`, the deb repositories' Contents as
//! [`api::contents`] looks through them).

use super::*;

/// What a search asks: words, its filters (empty: any), and `in=files`
/// for which packages hold a file of that path.
#[derive(Deserialize, Default, Clone)]
pub(crate) struct SearchArgs {
    #[serde(default)]
    pub(crate) q: String,
    #[serde(default)]
    pub(crate) format: String,
    #[serde(default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) repo: String,
    #[serde(default, rename = "in")]
    pub(crate) within: String,
    /// Lane l (P12a): the page of names shown (from 1) and its size, as
    /// text.
    #[serde(default)]
    pub(crate) page: String,
    #[serde(default)]
    pub(crate) per: String,
}

impl SearchArgs {
    fn files(&self) -> bool {
        self.within == "files"
    }

    /// This search's address with `change` made to it, at its first
    /// page (lane l, P12a), of the page size asked.
    fn href(&self, change: impl FnOnce(&mut SearchArgs)) -> String {
        let mut a = self.clone();
        change(&mut a);
        let (_, per) = super::paging::asked("", &a.per);
        let per = match per {
            super::paging::SIZE => String::new(),
            n => n.to_string(),
        };
        let mut parts = Vec::new();
        for (k, v) in [
            ("q", &a.q),
            ("format", &a.format),
            ("kind", &a.kind),
            ("repo", &a.repo),
            ("in", &a.within),
            ("per", &per),
        ] {
            if !v.is_empty() {
                let v = crate::serving::percent_encode(v).replace('+', "%2B");
                parts.push(format!("{k}={v}"));
            }
        }
        format!("/search?{}", parts.join("&"))
    }
}

/// A filter above the results: set (its value, and the address without
/// it), or a menu of the values to pick.
pub struct Chip {
    pub id: &'static str,
    pub label: &'static str,
    pub value: String,
    pub remove: String,
    pub options: Vec<(String, String)>,
}

/// A repository a package is found in: its kind said, how many versions
/// (a mirror's: in how many dists).
pub struct FoundIn {
    pub repo: String,
    pub href: String,
    pub kind: &'static str,
    pub versions: usize,
    pub dists: usize,
}

/// A package name of one format, and where it is found.
pub struct NameRow {
    pub name: String,
    /// Its page in the first hosted repository that has it; else none.
    pub href: String,
    pub format: String,
    pub format_title: String,
    pub newest: String,
    pub found: Vec<FoundIn>,
}

/// The rows of a search by name: a page of them (lane r, P12b).
#[derive(Default)]
pub struct SearchRows {
    /// Something was asked.
    pub asked: bool,
    pub rows: Vec<NameRow>,
    /// How many names match in all, and the page shown (from 1).
    pub total: usize,
    pub page: usize,
    /// The rows are of more than one format.
    pub formats: bool,
    /// A group or a proxy to install a name through (proxies list only
    /// what they fetched); empty: none the viewer reads.
    pub hint: String,
    /// Mirrors not looked through: their listings are being made.
    pub preparing: Vec<String>,
}

#[derive(Template)]
#[template(path = "search.html")]
pub(crate) struct SearchPage {
    pub(crate) s: Shell,
    pub(crate) q: String,
    pub(crate) files: bool,
    /// The address of the other way to search (packages, files).
    pub(crate) toggle: String,
    pub(crate) chips: Vec<Chip>,
    /// The address without any filter; empty: none is set.
    pub(crate) clear: String,
    pub(crate) r: SearchRows,
    /// A sha256's rows, drawn ([`BlobPart`]).
    pub(crate) blob: String,
    /// Where the rows of a search of files come from.
    pub(crate) contents: String,
    pub(crate) limit: usize,
    /// The filters set, kept by the page's own box.
    pub(crate) keep: Vec<(&'static str, String)>,
    /// Lane l (P12a): the names' place in their pages.
    pub(crate) pager: super::paging::Pager,
}

#[derive(Template)]
#[template(path = "search_rows.html")]
pub(crate) struct SearchRowsPart {
    pub(crate) r: SearchRows,
    pub(crate) pager: super::paging::Pager,
}

/// Lane l (P12a): the pager of the page `/search` of the names `r`
/// found, a page of them ([`name_rows`]).
fn paged_rows(r: &SearchRows, a: &SearchArgs) -> super::paging::Pager {
    let (_, per) = super::paging::asked(&a.page, &a.per);
    super::paging::Paged {
        total: r.total,
        page: r.page,
        per,
        page_base: "/search",
        part_base: "",
        params: vec![
            ("q", a.q.trim().to_string()),
            ("format", a.format.clone()),
            ("kind", a.kind.clone()),
            ("repo", a.repo.clone()),
        ],
        id: "search",
        target: "",
        swap: "",
    }
    .pager()
}

pub(crate) async fn search_page(
    State(app): St,
    AnonOk(v): AnonOk,
    Query(mut a): Query<SearchArgs>,
) -> Response {
    // Files inside packages are searched by who has logged in.
    if v.guest() {
        a.within.clear();
    }
    let s = v.shell("search").await;
    page(s.clone(), search_of(app, &v, s, a).await)
}

async fn search_of(app: Arc<App>, v: &Viewer, s: Shell, a: SearchArgs) -> Result<Response> {
    let q = a.q.trim().to_string();
    let mut blob = String::new();
    let mut r = SearchRows::default();
    let mut chips = Vec::new();
    let mut contents = String::new();
    if a.files() {
        if !q.is_empty() {
            let path = crate::serving::percent_encode(&q).replace('+', "%2B");
            contents = format!("/search/contents/rows?path={path}");
        }
    } else if let Some(sha256) = sha256_asked(&q) {
        match json_of(api::blobs::blob(State(app.clone()), v.who(), Path(sha256.clone())).await) {
            Ok(b) => {
                if let Some(to) = blob_target(&app, &b).await {
                    return Ok(Redirect::to(&to).into_response());
                }
                blob = blob_part(&b)
                    .render()
                    .map_err(|e| Error::Invalid(e.to_string()))?;
            }
            Err(Error::NotFound(_)) => {
                blob = no_blob(&sha256)
                    .render()
                    .map_err(|e| Error::Invalid(e.to_string()))?
            }
            Err(e) => return Err(e),
        }
    } else if !q.is_empty() {
        let (c, a2) = (v.caller.clone(), a.clone());
        (r, chips) = api::blocking(&app, move |app| {
            let r = name_rows(app, &c, &a2)?;
            let chips = chips_of(app, &c, &a2)?;
            Ok((r, chips))
        })
        .await?;
    }
    let set = !a.format.is_empty() || !a.kind.is_empty() || !a.repo.is_empty();
    let pager = paged_rows(&r, &a);
    Ok(render(&SearchPage {
        pager,
        s,
        toggle: a.href(|x| {
            x.within = if x.files() { "" } else { "files" }.into();
            x.format.clear();
            x.kind.clear();
            x.repo.clear();
        }),
        clear: if set && !a.files() {
            a.href(|x| {
                x.format.clear();
                x.kind.clear();
                x.repo.clear();
            })
        } else {
            String::new()
        },
        files: a.files(),
        q,
        chips,
        r,
        blob,
        contents,
        limit: api::contents::LIMIT,
        keep: [("format", &a.format), ("kind", &a.kind), ("repo", &a.repo)]
            .into_iter()
            .filter(|(_, x)| !x.is_empty())
            .map(|(k, x)| (k, x.clone()))
            .collect(),
    }))
}

/// A file's sha256 asked for: 64 hex digits, `sha256:` before them
/// taken too.
pub(crate) fn sha256_asked(q: &str) -> Option<String> {
    let q = q.trim();
    let hex = q.strip_prefix("sha256:").unwrap_or(q);
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// The rows of a search by name in the repositories the caller reads
/// (of the format asked): the catalog's (hosted repositories), the
/// proxies' caches and the deb mirrors' listings, a row a name of a
/// format, newest version first found; the groups the caller reads
/// that have a member of the row in it; then only where the kind and
/// repository asked are. Only what may be shown is looked through
/// and counted: what the groups asked read, members the caller does
/// not read and members pinned at a label, are looked through only
/// where groups are shown ([`api::searched_groups`]), and where groups
/// are asked, their members alone. Lane r (P12b): every name that
/// matches is counted and in a page, its versions read for the page
/// asked alone (`page=`, `per=`). Blocking.
fn name_rows(app: &App, c: &Caller, a: &SearchArgs) -> Result<SearchRows> {
    let q = a.q.trim();
    if q.is_empty() {
        return Ok(SearchRows::default());
    }
    let some = |s: &str| Some(s.to_string()).filter(|s| !s.is_empty());
    let ask = api::SearchQ {
        q: q.to_string(),
        repo: some(&a.repo),
        limit: None,
        format: some(&a.format),
        kind: some(&a.kind),
    };
    // A group holds no package: one asked for, or groups, are found
    // through their members alone.
    let (searched, of_groups) = api::searched_groups(app, c, &ask)?;
    let through = api::read_through(app, c, &searched);
    let mut repos = match of_groups {
        true => Vec::new(),
        false => api::searched_repos(app, c, &ask)?,
    };
    // A member read through a group alone is named nowhere, nor one
    // pinned at a label (what it has there, the group alone serves): by
    // its entry (`name@label`).
    let mut hidden: HashSet<String> = HashSet::new();
    for t in &through {
        if t.pinned.is_some() {
            hidden.insert(t.entry.clone());
        } else if !t.reads {
            hidden.insert(t.repo.name.clone());
            repos.push(t.repo.clone());
        } else if of_groups {
            repos.push(t.repo.clone());
        }
    }
    let ids: Vec<i64> = repos
        .iter()
        .filter(|r| r.kind == Kind::Hosted)
        .map(|r| r.id)
        .collect();
    let proxies: Vec<i64> = repos
        .iter()
        .filter(|r| r.kind == Kind::Proxy)
        .map(|r| r.id)
        .collect();
    // Every name that matches and where it is (name, format,
    // repository): the catalogs', the proxies' caches', the mirrors'
    // listings' (one not listed yet said), and what a member pinned at a
    // label has there, by its entry.
    let mut keys = catalog_names(app, q, &ids)?;
    keys.extend(cached_names(app, q, &proxies)?);
    let mut lists: HashMap<String, Arc<crate::jobs::mirror_index::Listing>> = HashMap::new();
    let mut preparing = Vec::new();
    for m in repos
        .iter()
        .filter(|r| crate::jobs::mirror_index::listed(r))
    {
        let Some(x) = crate::jobs::mirror_index::listing(app, m) else {
            preparing.push(m.name.clone());
            continue;
        };
        keys.extend(
            x.matching(q)
                .map(|i| (x.name(i).to_string(), m.format.clone(), m.name.clone())),
        );
        lists.insert(m.name.clone(), x);
    }
    let mut pinned = Vec::new();
    for t in &through {
        let Some(at) = &t.pinned else {
            continue;
        };
        let found = app.engine.search_version(&t.repo, at, q, usize::MAX)?;
        pinned.extend(found.into_iter().map(|h| pkgpod_engine::Found {
            repo: t.entry.clone(),
            ..h
        }));
    }
    pinned.sort_by(|a, b| a.name.cmp(&b.name));
    keys.extend(
        pinned
            .iter()
            .map(|h| (h.name.clone(), h.format.clone(), h.repo.clone())),
    );
    // A member read through a group alone is named nowhere.
    preparing.retain(|m| !hidden.contains(m));
    let kinds: HashMap<&str, Kind> = repos.iter().map(|r| (r.name.as_str(), r.kind)).collect();
    let kind_of = |repo: &str| kinds.get(repo).copied().unwrap_or(Kind::Hosted);
    // By (name, format), in the order found (by name), the repositories
    // it is in.
    let mut rows: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut at: HashMap<(String, String), usize> = HashMap::new();
    for (name, format, repo) in keys {
        let i = *at.entry((name.clone(), format.clone())).or_insert_with(|| {
            rows.push((name, format, Vec::new()));
            rows.len() - 1
        });
        if !rows[i].2.contains(&repo) {
            rows[i].2.push(repo);
        }
    }
    rows.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    // The groups the caller reads, and what they read: each member by
    // its entry, so that one pinned at a label has a name there only
    // where it had at the label.
    let groups: Vec<(String, String, Vec<String>)> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|g| g.kind == Kind::Group && crate::serving::role(app, c, g).is_some())
        .map(|g| {
            let members = g.setting_list("members");
            (g.name, g.format, members)
        })
        .collect();
    // Where a row is found as it is shown: its repositories and the
    // groups that read one of them, only where the kind and the
    // repository asked are, and the caller may be told of.
    let shown_in = |format: &str, found: &[String]| -> Vec<(String, &'static str)> {
        let mut out: Vec<(String, &'static str)> = found
            .iter()
            .map(|r| (r.clone(), kind_said(kind_of(r))))
            .collect();
        for (g, gf, members) in &groups {
            if gf == format && found.iter().any(|r| members.contains(r)) {
                out.push((g.clone(), "Group"));
            }
        }
        out.retain(|(r, k)| {
            (a.kind.is_empty() || k.eq_ignore_ascii_case(&a.kind))
                && (a.repo.is_empty() || *r == a.repo)
                && !hidden.contains(r)
        });
        out
    };
    rows.retain(|(_, format, found)| !shown_in(format, found).is_empty());
    let formats = rows.iter().any(|r| r.1 != rows[0].1);
    // The format a proxy is named for: the one asked, else the rows'
    // one; none for rows of several, or none.
    let format = match (a.format.as_str(), rows.first()) {
        ("", Some(r)) if !formats => r.1.clone(),
        (f, _) => f.to_string(),
    };
    // The page asked, and the versions of its names alone.
    let total = rows.len();
    let (page, per) = super::paging::asked(&a.page, &a.per);
    let (page, window) = super::paging::window(page, per, total);
    let rows: Vec<(String, String, Vec<String>)> = rows.drain(window).collect();
    let names: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();
    let mut versions: HashMap<(String, String), Vec<String>> = HashMap::new();
    let mut add = |name: String, repo: String, version: String| {
        let v = versions.entry((name, repo)).or_default();
        if !v.contains(&version) {
            v.push(version);
        }
    };
    for (name, repo, version) in catalog_named(app, &names, &ids)? {
        add(name, repo, version);
    }
    for (name, repo, version) in cached_named(app, &names, &proxies)? {
        add(name, repo, version);
    }
    for h in pinned {
        if names.contains(&h.name) {
            add(h.name, h.repo, h.version);
        }
    }
    // A mirror's: from its listing, in how many dists, and where first.
    let mut dists: HashMap<(String, String), (usize, String)> = HashMap::new();
    for (name, _, found) in &rows {
        for r in found {
            let Some((x, i)) = lists.get(r).and_then(|x| Some((x, x.find(name)?))) else {
                continue;
            };
            dists.insert(
                (name.clone(), r.clone()),
                (x.dists_of(i).len(), x.first_place(i).to_string()),
            );
            for f in x.files(i) {
                add(name.clone(), r.clone(), f.version.to_string());
            }
        }
    }
    let titles: HashMap<String, String> = app
        .engine
        .formats()
        .map(|f| (f.id().to_string(), f.title().to_string()))
        .collect();
    let mut out = Vec::new();
    for (name, format, found) in rows {
        let f = app.engine.format(&format).ok();
        let of = |r: &str| versions.get(&(name.clone(), r.to_string()));
        let newest = found
            .iter()
            .filter_map(|r| of(r))
            .flatten()
            .filter(|v| !v.is_empty())
            .max_by(|x, y| f.map_or(x.cmp(y), |f| f.version_cmp(x, y)))
            .cloned()
            .unwrap_or_default();
        // Its page in the first hosted repository that has it.
        let href = found
            .iter()
            .find(|r| kind_of(r) == Kind::Hosted && !hidden.contains(*r))
            .map(|r| pkg_href(r, &name))
            .unwrap_or_default();
        let found = shown_in(&format, &found)
            .into_iter()
            .map(|(repo, kind)| {
                let (n, dist) = dists
                    .get(&(name.clone(), repo.clone()))
                    .cloned()
                    .unwrap_or_default();
                FoundIn {
                    href: match kind {
                        "Hosted" => pkg_href(&repo, &name),
                        // Its Packages tab filtered by the name, in the
                        // first dist it is in.
                        "Mirror" => mirror_list_href(&repo, &name, &dist),
                        _ => format!("/r/{}", crate::serving::percent_encode(&repo)),
                    },
                    kind,
                    versions: of(&repo).map_or(0, Vec::len),
                    dists: n,
                    repo,
                }
            })
            .collect();
        out.push(NameRow {
            format_title: titles
                .get(&format)
                .cloned()
                .unwrap_or_else(|| format.clone()),
            name,
            href,
            format,
            newest,
            found,
        });
    }
    Ok(SearchRows {
        asked: true,
        hint: install_through(app, c, &format, &groups)?,
        rows: out,
        total,
        page,
        formats,
        preparing,
    })
}

/// `%q%` as SQLite's LIKE reads it, `\` escaping.
fn holding(q: &str) -> String {
    format!(
        "%{}%",
        q.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

/// What a search asks of the database: rows of three texts.
type Rows3 = Vec<(String, String, String)>;

/// Lane r (P12b): the names in the catalogs of the repositories of ids
/// `ids` that hold `q` (any case), with where each is: (name, format,
/// repository), by name.
fn catalog_names(app: &App, q: &str, ids: &[i64]) -> Result<Rows3> {
    three(
        app,
        "SELECT DISTINCT c.name, r.format, r.name
         FROM catalog c JOIN repos r ON r.id = c.repo
         WHERE c.name LIKE ?1 ESCAPE '\\'
           AND c.repo IN (SELECT value FROM json_each(?2))
         ORDER BY c.name, r.name",
        holding(q),
        ids,
    )
}

/// The names of packages the proxies of ids `ids` keep files of that
/// hold `q`, as [`catalog_names`].
fn cached_names(app: &App, q: &str, ids: &[i64]) -> Result<Rows3> {
    three(
        app,
        "SELECT DISTINCT c.name, r.format, r.name
         FROM cache c JOIN repos r ON r.id = c.repo
         WHERE c.kind = 'file' AND c.name != '' AND c.name LIKE ?1 ESCAPE '\\'
           AND c.repo IN (SELECT value FROM json_each(?2))
         ORDER BY c.name, r.name",
        holding(q),
        ids,
    )
}

/// The versions of packages `names` in the catalogs of the
/// repositories of ids `ids`: (name, repository, version).
fn catalog_named(app: &App, names: &[String], ids: &[i64]) -> Result<Rows3> {
    three(
        app,
        "SELECT c.name, r.name, c.version
         FROM catalog c JOIN repos r ON r.id = c.repo
         WHERE c.name IN (SELECT value FROM json_each(?1))
           AND c.repo IN (SELECT value FROM json_each(?2))
         ORDER BY c.name, r.name, c.path",
        json!(names).to_string(),
        ids,
    )
}

/// The versions of packages `names` the proxies of ids `ids` keep files
/// of, as [`catalog_named`].
fn cached_named(app: &App, names: &[String], ids: &[i64]) -> Result<Rows3> {
    three(
        app,
        "SELECT c.name, r.name, c.version
         FROM cache c JOIN repos r ON r.id = c.repo
         WHERE c.kind = 'file' AND c.name IN (SELECT value FROM json_each(?1))
           AND c.repo IN (SELECT value FROM json_each(?2))
         GROUP BY c.repo, c.name, c.version
         ORDER BY c.name, r.name",
        json!(names).to_string(),
        ids,
    )
}

/// The rows of three texts query `sql` answers to `first` and the ids
/// `ids` (as JSON).
fn three(app: &App, sql: &str, first: String, ids: &[i64]) -> Result<Rows3> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids = json!(ids).to_string();
    Ok(app.engine.db().read(|c| {
        let mut st = c.prepare_cached(sql)?;
        st.query_map(rusqlite::params![first, ids], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?)
}

/// A kind as the rows say it.
fn kind_said(k: Kind) -> &'static str {
    match k {
        Kind::Hosted => "Hosted",
        Kind::Mirror => "Mirror",
        Kind::Proxy => "Proxy",
        Kind::Group => "Group",
    }
}

/// What a name of `format` a proxy has not fetched yet is installed
/// through: a group the caller reads that reads a proxy of it, else a
/// proxy of it the caller reads; empty: none, or no format known, or
/// files (a package's name is no file's path).
fn install_through(
    app: &App,
    c: &Caller,
    format: &str,
    groups: &[(String, String, Vec<String>)],
) -> Result<String> {
    if format.is_empty() || format == "files" {
        return Ok(String::new());
    }
    let proxies: Vec<pkgpod_engine::RepoInfo> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| r.kind == Kind::Proxy && r.format == format)
        .collect();
    let group = groups
        .iter()
        .find(|(_, _, m)| proxies.iter().any(|p| m.contains(&p.name)));
    if let Some((g, ..)) = group {
        return Ok(g.clone());
    }
    Ok(proxies
        .into_iter()
        .find(|p| crate::serving::role(app, c, p).is_some())
        .map(|p| p.name)
        .unwrap_or_default())
}

/// The filters above the rows: format, kind and repository, each set or
/// a menu of the values among the repositories the caller reads (those
/// that list packages: of mirrors, those with a listing).
fn chips_of(app: &App, c: &Caller, a: &SearchArgs) -> Result<Vec<Chip>> {
    let mut repos: Vec<pkgpod_engine::RepoInfo> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| r.kind != Kind::Mirror || crate::jobs::mirror_index::listed(r))
        .filter(|r| crate::serving::role(app, c, r).is_some())
        .collect();
    repos.sort_by(|x, y| x.name.cmp(&y.name));
    let titles: HashMap<String, String> = app
        .engine
        .formats()
        .map(|f| (f.id().to_string(), f.title().to_string()))
        .collect();
    let title = |f: &str| titles.get(f).cloned().unwrap_or_else(|| f.to_string());
    let mut formats: Vec<(String, String)> = Vec::new();
    let mut kinds: Vec<Kind> = Vec::new();
    for r in &repos {
        if !formats.iter().any(|(f, _)| *f == r.format) {
            formats.push((r.format.clone(), title(&r.format)));
        }
        if !kinds.contains(&r.kind) {
            kinds.push(r.kind);
        }
    }
    formats.sort_by_key(|f| f.1.to_lowercase());
    kinds.sort_by_key(|k| kind_rank(k.as_str()));
    let chip = |id, label, value: String, remove: String, options| Chip {
        id,
        label,
        value,
        remove,
        options,
    };
    Ok(vec![
        chip(
            "sf-format",
            "Format",
            if a.format.is_empty() {
                String::new()
            } else {
                title(&a.format)
            },
            a.href(|x| x.format.clear()),
            formats
                .into_iter()
                .map(|(f, t)| (t, a.href(|x| x.format = f)))
                .collect(),
        ),
        chip(
            "sf-kind",
            "Kind",
            Kind::parse(&a.kind)
                .map(|k| kind_said(k).to_string())
                .unwrap_or_default(),
            a.href(|x| x.kind.clear()),
            kinds
                .into_iter()
                .map(|k| {
                    let to = a.href(|x| x.kind = k.as_str().into());
                    (kind_said(k).to_string(), to)
                })
                .collect(),
        ),
        chip(
            "sf-repo",
            "Repository",
            a.repo.clone(),
            a.href(|x| x.repo.clear()),
            repos
                .iter()
                .filter(|r| a.format.is_empty() || r.format == a.format)
                .filter(|r| a.kind.is_empty() || r.kind.as_str() == a.kind)
                .map(|r| (r.name.clone(), a.href(|x| x.repo = r.name.clone())))
                .collect(),
        ),
    ])
}

/// A path that held a file ([`api::blobs::blob`]).
pub struct BlobRow {
    pub repo: String,
    pub format: String,
    pub path: String,
    /// The version that first held it there, and when it was made.
    pub version: i64,
    pub added: String,
    /// The current version holds it.
    pub current: bool,
    /// The versions kept that hold it, and their labels.
    pub versions: Vec<i64>,
    pub labels: Vec<String>,
}

#[derive(Template)]
#[template(path = "blob.html")]
pub(crate) struct BlobPart {
    pub(crate) sha256: String,
    pub(crate) rows: Vec<BlobRow>,
    /// Paths not listed, past [`api::blobs::PER_REPO`] of a repository:
    /// the repository and how many.
    pub(crate) more: Vec<(String, u64)>,
}

/// Where and when a file appeared, as [`api::blobs::blob`] answers.
fn blob_part(b: &Value) -> BlobPart {
    BlobPart {
        sha256: s(&b["sha256"]),
        rows: b["seen"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| BlobRow {
                repo: s(&x["repo"]),
                format: s(&x["format"]),
                path: s(&x["path"]),
                version: x["version"].as_i64().unwrap_or(0),
                added: when(x["added"].as_i64()),
                current: x["current"] == true,
                versions: x["versions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_i64)
                    .collect(),
                labels: strs(&x["labels"]),
            })
            .collect(),
        more: b["more"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|m| (s(&m["repo"]), m["paths"].as_u64().unwrap_or(0)))
            .collect(),
    }
}

/// That no repository the viewer may read has held a file of `sha256`.
fn no_blob(sha256: &str) -> Message {
    Message {
        ok: true,
        lines: vec![format!(
            "No repository you may read has held a file of sha256:{sha256}."
        )],
    }
}

/// Where a search of a sha256 goes when one file has it (one path of
/// one repository the viewer reads, the current version's): its
/// package's page where the catalog lists it there, else the file. None:
/// there are several, or the one is not current (the rows say when it
/// was).
async fn blob_target(app: &Arc<App>, b: &Value) -> Option<String> {
    let seen = b["seen"].as_array()?;
    let more = b["more"].as_array().is_some_and(|m| !m.is_empty());
    let [one] = seen.as_slice() else {
        return None;
    };
    if more || one["current"] != true {
        return None;
    }
    let (repo, path) = (s(&one["repo"]), s(&one["path"]));
    let sha: pkgpod_base::Digest = s(&b["sha256"]).parse().ok()?;
    let (repo2, path2) = (repo.clone(), path.clone());
    let item = api::blocking(app, move |app| {
        let r = app.engine.repo(&repo2)?;
        if r.kind != Kind::Hosted {
            return Ok(None);
        }
        Ok(app.engine.catalog_item(r.id, &path2, Some(&sha))?)
    })
    .await
    .ok()
    .flatten();
    let enc = |v: &str| crate::serving::percent_encode(v).replace('+', "%2B");
    Some(match item {
        Some((name, version)) if version.is_empty() => pkg_href(&repo, &name),
        Some((name, version)) => format!("{}?v={}", pkg_href(&repo, &name), enc(&version)),
        None => format!("/r/{}/file?path={}", enc(&repo), enc(&path)),
    })
}

pub(crate) async fn search_rows(
    State(app): St,
    AnonOk(v): AnonOk,
    Query(a): Query<SearchArgs>,
) -> Response {
    let q = a.q.trim().to_string();
    if q.is_empty() {
        return msg(true, "Type part of a package name, or a file's sha256.");
    }
    if let Some(sha256) = sha256_asked(&q) {
        return match json_of(api::blobs::blob(State(app), v.who(), Path(sha256.clone())).await) {
            Ok(b) => render(&blob_part(&b)),
            Err(Error::NotFound(_)) => render(&no_blob(&sha256)),
            Err(e) => v.part_err(e),
        };
    }
    let c = v.caller.clone();
    let a2 = a.clone();
    match api::blocking(&app, move |app| name_rows(app, &c, &a2)).await {
        Ok(r) => {
            let pager = paged_rows(&r, &a);
            render(&SearchRowsPart { r, pager })
        }
        Err(e) => v.part_err(e),
    }
}

// ---- which package holds a file ----

#[derive(Deserialize, Default)]
pub(crate) struct PathQ {
    #[serde(default)]
    pub(crate) path: String,
}

/// The search of files inside packages, at its address of before.
pub(crate) async fn contents_page(st: St, v: Viewer, Query(q): Query<PathQ>) -> Response {
    let a = SearchArgs {
        q: q.path,
        within: "files".into(),
        ..SearchArgs::default()
    };
    search_page(st, AnonOk(v), Query(a)).await
}

/// A package holding a file asked for.
pub struct ContentsRow {
    pub path: String,
    pub package: String,
    /// Its page: a hosted repository's package's, at its version; else
    /// empty (a mirror's has none).
    pub href: String,
    pub version: String,
    pub repo: String,
    /// `<dist>/<component>`.
    pub place: String,
    pub arch: String,
}

#[derive(Template)]
#[template(path = "contents_rows.html")]
pub(crate) struct ContentsPart {
    pub(crate) path: String,
    pub(crate) rows: Vec<ContentsRow>,
    /// More were found than [`api::contents::LIMIT`].
    pub(crate) more: bool,
    pub(crate) limit: usize,
    /// The repositories not looked through in time.
    pub(crate) unsearched: Vec<String>,
}

/// The packages holding a file of the path (or glob) asked for, in the
/// deb repositories the viewer may read, as the API answers it.
pub(crate) async fn contents_rows(State(app): St, v: Viewer, Query(q): Query<PathQ>) -> Response {
    let path = q.path.trim().to_string();
    if path.is_empty() {
        return msg(
            true,
            "Type a file's path (/usr/bin/hello), or a glob: * for any characters (libhello.so*).",
        );
    }
    let query = match serde_json::from_value(json!({ "path": path })) {
        Ok(q) => q,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    let answer = match api::contents::contents(State(app.clone()), v.who(), Query(query)).await {
        Ok(answer) => answer,
        Err(e) => return err_part(e),
    };
    // Past the searches that may run at once the API answers 503.
    if !answer.status().is_success() {
        return msg(
            false,
            "Too many searches of packages' files run now: ask again in a moment.",
        );
    }
    let found: Value = match axum::body::to_bytes(answer.into_body(), 16 << 20)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(found) => found,
        None => return err_part(Error::Invalid("the search's answer did not read".into())),
    };
    let hosted = api::blocking(&app, |app| {
        Ok(app
            .engine
            .repos()?
            .into_iter()
            .filter(|r| r.kind == Kind::Hosted)
            .map(|r| r.name)
            .collect::<HashSet<String>>())
    })
    .await
    .unwrap_or_default();
    let rows = found["results"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let (repo, package, version) = (s(&h["repo"]), s(&h["package"]), s(&h["version"]));
            let href = if hosted.contains(&repo) {
                let at = if version.is_empty() {
                    String::new()
                } else {
                    format!(
                        "?v={}",
                        crate::serving::percent_encode(&version).replace('+', "%2B")
                    )
                };
                format!("{}{at}", pkg_href(&repo, &package))
            } else {
                String::new()
            };
            ContentsRow {
                path: s(&h["path"]),
                href,
                place: format!("{}/{}", s(&h["dist"]), s(&h["component"])),
                arch: s(&h["arch"]),
                package,
                version,
                repo,
            }
        })
        .collect();
    render(&ContentsPart {
        path: s(&found["path"]),
        rows,
        more: found["more"] == true,
        limit: api::contents::LIMIT,
        unsearched: strs(&found["unsearched"]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A search by name looks through the deb mirrors the caller reads
    /// (their listings), a row a name with the dists it is in; the hint
    /// names a proxy of the format searched (or of the rows found),
    /// never a files proxy, else none.
    #[test]
    fn console_search_looks_in_readable_mirrors() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let pkg = |n: &str, v: &str| format!("Package: {n}\nVersion: {v}\nArchitecture: amd64\n\n");
        let text = format!("{}{}", pkg("bash", "5.2-1"), pkg("bash", "5.1-2"));
        crate::jobs::mirror_index::test_mirror(&app, "debian", "public", &text);
        crate::jobs::mirror_index::test_mirror(&app, "secret", "private", &pkg("bash-x", "1.0"));
        let n = pkgpod_engine::NewRepo {
            name: "images".into(),
            format: "files".into(),
            kind: Kind::Proxy,
            storage: None,
            settings: json!({"upstream": "http://127.0.0.1:9/", "visibility": "public"}),
        };
        app.engine.create_repo(n, "test").unwrap();
        let admin = Caller {
            user: app.auth.users().unwrap().into_iter().next(),
            scope: None,
        };
        let ask = |q: &str, format: &str| SearchArgs {
            q: q.into(),
            format: format.into(),
            ..SearchArgs::default()
        };
        let rows = name_rows(&app, &Caller::anonymous(), &ask("bas", "")).unwrap();
        let names: Vec<&str> = rows.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["bash"]);
        let f = &rows.rows[0].found[0];
        assert_eq!(
            (
                f.repo.as_str(),
                f.kind,
                f.href.as_str(),
                f.dists,
                f.versions
            ),
            (
                "debian",
                "Mirror",
                "/r/debian?tab=packages&q=bash&dist=stable",
                1,
                2
            )
        );
        assert_eq!(rows.rows[0].newest, "5.2-1");
        assert!(rows.hint.is_empty(), "{}", rows.hint);
        let rows = name_rows(&app, &admin, &ask("bas", "")).unwrap();
        let names: Vec<&str> = rows.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["bash", "bash-x"]);
        let by_kind = SearchArgs {
            kind: "hosted".into(),
            ..ask("bas", "")
        };
        assert!(name_rows(&app, &admin, &by_kind).unwrap().rows.is_empty());
        for format in ["", "files", "deb"] {
            let none = name_rows(&app, &admin, &ask("zzz", format)).unwrap();
            assert!(none.rows.is_empty() && none.hint.is_empty(), "{format}");
        }
        let chips = chips_of(&app, &admin, &ask("bas", "")).unwrap();
        let repos: Vec<&str> = chips[2].options.iter().map(|o| o.0.as_str()).collect();
        assert_eq!(repos, ["debian", "images", "secret"]);
    }

    #[test]
    fn console_search_knows_a_sha256() {
        let hex = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(sha256_asked(hex).as_deref(), Some(hex));
        let upper = format!(" sha256:{} ", hex.to_uppercase());
        assert_eq!(sha256_asked(&upper).as_deref(), Some(hex));
        for not in [
            "hello",
            &hex[1..],
            &format!("{hex}0"),
            &hex.replace('2', "g"),
        ] {
            assert_eq!(sha256_asked(not), None, "{not}");
        }
    }
    /// Lane l (P12a): the names found come in pages, the size asked kept
    /// by a filter's address, the page not.
    #[test]
    fn console_search_pages_the_names_found() {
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
                for i in 0..120 {
                    tx.execute(
                        "INSERT INTO catalog (repo, path, name, version, extra, size)
                         VALUES (?1, ?2, ?3, '1.0.0', '', 4)",
                        rusqlite::params![r.id, format!("f/{i}"), format!("hello{i:03}")],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let admin = Caller {
            user: app.auth.users().unwrap().into_iter().next(),
            scope: None,
        };
        let a = SearchArgs {
            q: "hello".into(),
            page: "3".into(),
            per: "50".into(),
            ..SearchArgs::default()
        };
        let rows = name_rows(&app, &admin, &a).unwrap();
        let pager = paged_rows(&rows, &a);
        let names: Vec<&str> = rows.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!((names.len(), names[0]), (20, "hello100"));
        assert_eq!(pager.count, "101–120 of 120");
        assert_eq!(
            a.href(|a| a.kind = "hosted".into()),
            "/search?q=hello&kind=hosted&per=50"
        );
    }

    /// Lane r (P12b): every name that matches is counted and paged, not
    /// those of the first rows read: 2,100 names of three versions each
    /// (6,300 rows), the last page with each name's versions read.
    #[test]
    fn console_search_pages_every_name() {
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
                for i in 0..2100 {
                    for v in ["1.0.0", "1.1.0", "2.0.0"] {
                        tx.execute(
                            "INSERT INTO catalog (repo, path, name, version, extra, size)
                             VALUES (?1, ?2, ?3, ?4, '', 4)",
                            rusqlite::params![
                                r.id,
                                format!("f/{i}/{v}"),
                                format!("hello{i:04}"),
                                v
                            ],
                        )?;
                    }
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        let admin = Caller {
            user: app.auth.users().unwrap().into_iter().next(),
            scope: None,
        };
        let a = SearchArgs {
            q: "hello".into(),
            page: "21".into(),
            ..SearchArgs::default()
        };
        let rows = name_rows(&app, &admin, &a).unwrap();
        assert_eq!(paged_rows(&rows, &a).count, "2,001–2,100 of 2,100");
        let first = &rows.rows[0];
        assert_eq!((first.name.as_str(), rows.rows.len()), ("hello2000", 100));
        assert_eq!(
            (first.newest.as_str(), first.found[0].versions),
            ("2.0.0", 3)
        );
        assert_eq!(first.href, "/r/acme/p/hello2000");
    }
}
