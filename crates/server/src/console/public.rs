// SPDX-License-Identifier: AGPL-3.0-only

//! The pages anyone may see on the serving listeners, in the console's
//! design: their frame ([`frame`]), and a repository's root page: what
//! it is, how to use it, its packages, then its files. They run no
//! script and load nothing (their CSP lets neither): the stylesheet is
//! inlined, the ways to use a repository are tabs of radio buttons.
//!
//! The root page says what any of the repository's readers may know:
//! its usage as one without an account here is told it (no publishing,
//! a public repository's without what asks for a token), the signing
//! key by its fingerprint, the settings its Release files show anyway.

use std::collections::VecDeque;
use std::sync::Mutex;

use super::*;

/// The pages' stylesheet, inlined in each.
pub(crate) const PUBLIC_CSS: &str = include_str!("../../assets/public.css");

/// A page: `title`, the dark bar's contents and the body, both HTML.
pub(crate) fn frame(title: &str, bar: &str, body: &str) -> String {
    frame_as(&Default::default(), None, title, bar, body)
}

/// Lane k (P12a): [`frame`] in the server's accent `b` (a class on the
/// root element), with what a pasted link to it shows (`og`).
pub(crate) fn frame_as(
    b: &crate::ops::brand::Brand,
    og: Option<&super::brand::Og>,
    title: &str,
    bar: &str,
    body: &str,
) -> String {
    let class = match b.accent {
        Some(_) => format!(" class=\"{}\"", b.class()),
        None => String::new(),
    };
    let og = og
        .map(|o| super::brand::og_html(o, &b.name))
        .unwrap_or_default();
    format!(
        "<!doctype html>\n<html lang=\"en\"{class}><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{}</title>\n{og}<style>\n{PUBLIC_CSS}</style></head>\n\
         <body><header class=\"bar\">{bar}</header>\n<main class=\"wrap\">{body}\
         <p class=\"foot-line\">Served by <a href=\"{}\">pkgpod</a></p></main></body></html>\n",
        crate::serving::html(title),
        env!("CARGO_PKG_REPOSITORY"),
    )
}

/// Lane k (P12a): the server's logo in a public page's bar, at this
/// host's own path for it; none where none is set.
pub(crate) fn bar_logo(b: &crate::ops::brand::Brand) -> String {
    match &b.logo {
        Some(v) => format!(
            "<img class=\"logo\" src=\"/{}?v={v}\" alt=\"\">",
            crate::ops::brand::SERVED.join("/")
        ),
        None => String::new(),
    }
}

/// A row of the root page's package table.
pub struct RootPkg {
    pub name: String,
    pub version: String,
    pub place: String,
    pub size: String,
}

/// A repository's root page, but its files.
pub(crate) struct RootPage {
    /// The host page's title, else the server's name where one is set,
    /// else the host's name; the host's name.
    pub site: String,
    /// Lane k (P12a): the server's name, accent and logo; what a pasted
    /// link to a public repository's page shows.
    pub brand: crate::ops::brand::Brand,
    pub og: Option<super::brand::Og>,
    pub host: String,
    /// `/` is another page (the host's, another repository's).
    pub others: bool,
    pub name: String,
    pub format: String,
    /// What a reader is told of who may read it: empty when public.
    pub visibility: String,
    pub version: i64,
    pub updated: String,
    pub description: String,
    /// Signed by these keys (fingerprints, in groups of four).
    pub signed: Vec<String>,
    pub ways: Vec<Method>,
    /// Beside the ways: a deb repository's dists.
    pub aside: Vec<UseLine>,
    /// What its Release files say of it (deb).
    pub tech: Vec<(String, String)>,
    /// The page of its packages shown, of [`ROOT_PKGS`].
    pub pkgs: Arc<Vec<RootPkg>>,
    pub pkg_title: &'static str,
    pub pkg_cols: [&'static str; 3],
    pub show_size: bool,
    /// Its packages in all, and in the place chosen.
    pub pkg_total: usize,
    pub pkg_here: usize,
    /// The first and the last shown, counted from 1 in the place.
    pub pkg_from: usize,
    pub pkg_to: usize,
    /// Links to the page before and after the one shown, if there are.
    pub prev: String,
    pub next: String,
    /// The places to show the packages of (a deb repository's dists):
    /// (link, name, chosen); none for one place.
    pub picks: Vec<(String, String, bool)>,
}

/// At most this many packages in the table: a page of them
/// (`?page=<n>`, from 1).
const ROOT_PKGS: usize = 200;

/// What a version's package table holds in a place (a deb dist; all:
/// empty), as read once ([`shelf`]): how many packages it has in all
/// and in the place, and the pages of the place read.
struct Shelf {
    /// The database it was read from (a test runs several servers), and
    /// the version's id there (never one of another version again).
    db: std::sync::Weak<pkgpod_base::db::Db>,
    version: i64,
    place: String,
    total: usize,
    here: usize,
    pages: VecDeque<(usize, Arc<Vec<RootPkg>>)>,
}

/// The shelves kept, the newest last; at most this many, and this many
/// pages on each: the table of a root page costs a read of the catalog
/// once for a version, a place and a page, whoever asks it again.
static SHELVES: Mutex<VecDeque<Shelf>> = Mutex::new(VecDeque::new());
const KEPT_SHELVES: usize = 32;
const KEPT_PAGES: usize = 8;

/// The part of a root page's package table that its version decides,
/// in `place` at page `page` (from 1, past the last: the last).
struct PkgTable {
    total: usize,
    here: usize,
    page: usize,
    rows: Arc<Vec<RootPkg>>,
}

/// The package table of `version` (current) of hosted repository `r`
/// in `place` at page `page`: from the shelves, else read from the
/// catalog (counted and that page alone) and kept, if `version` was
/// still the current one as it was read. Blocking.
fn shelf(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    version: &pkgpod_engine::Version,
    place: &str,
    page: usize,
) -> PkgTable {
    let ours = |s: &Shelf| {
        std::ptr::eq(s.db.as_ptr(), Arc::as_ptr(&app.db))
            && s.version == version.id
            && s.place == place
    };
    let last = |here: usize| here.div_ceil(ROOT_PKGS).max(1);
    let counts = {
        let kept = SHELVES.lock().unwrap_or_else(|e| e.into_inner());
        kept.iter().find(|s| ours(s)).map(|s| {
            let page = page.min(last(s.here));
            let rows = s.pages.iter().find(|(n, _)| *n == page);
            (s.total, s.here, page, rows.map(|(_, r)| r.clone()))
        })
    };
    if let Some((total, here, page, Some(rows))) = counts {
        return PkgTable {
            total,
            here,
            page,
            rows,
        };
    }
    let prefix = if place.is_empty() {
        String::new()
    } else {
        format!("{place}/")
    };
    let known = counts.map(|(total, here, ..)| (total, here));
    let read = app.db.read(|c| {
        // One snapshot: the version still current, its catalog.
        let tx = c.unchecked_transaction()?;
        let current: Option<i64> =
            tx.query_row("SELECT current FROM repos WHERE id = ?1", [r.id], |x| {
                x.get(0)
            })?;
        let (total, here) = match known {
            Some(k) => k,
            None => tx.query_row(
                "SELECT COUNT(*), COUNT(CASE WHEN substr(extra, 1, length(?2)) = ?2 THEN 1 END)
                 FROM catalog WHERE repo = ?1",
                rusqlite::params![r.id, prefix],
                |x| Ok((x.get::<_, i64>(0)? as usize, x.get::<_, i64>(1)? as usize)),
            )?,
        };
        let page = page.min(last(here));
        let mut st = tx.prepare_cached(
            "SELECT name, version, extra, size FROM catalog
             WHERE repo = ?1 AND substr(extra, 1, length(?2)) = ?2
             ORDER BY name, path LIMIT ?3 OFFSET ?4",
        )?;
        let rows = st
            .query_map(
                rusqlite::params![
                    r.id,
                    prefix,
                    ROOT_PKGS as i64,
                    ((page - 1) * ROOT_PKGS) as i64
                ],
                |x| {
                    Ok(RootPkg {
                        name: x.get(0)?,
                        version: x.get(1)?,
                        place: x.get(2)?,
                        size: crate::serving::human(x.get::<_, i64>(3)?.max(0) as u64),
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, rusqlite::Error>((current == Some(version.id), total, here, page, rows))
    });
    let (still, total, here, page, rows) = match read {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!("{}: its root page's packages: {e}", r.name);
            return PkgTable {
                total: 0,
                here: 0,
                page: 1,
                rows: Arc::default(),
            };
        }
    };
    let rows = Arc::new(rows);
    if still {
        let mut kept = SHELVES.lock().unwrap_or_else(|e| e.into_inner());
        let at = match kept.iter().position(ours) {
            Some(i) => i,
            None => {
                if kept.len() >= KEPT_SHELVES {
                    kept.pop_front();
                }
                kept.push_back(Shelf {
                    db: Arc::downgrade(&app.db),
                    version: version.id,
                    place: place.to_string(),
                    total,
                    here,
                    pages: VecDeque::new(),
                });
                kept.len() - 1
            }
        };
        let s = &mut kept[at];
        if !s.pages.iter().any(|(n, _)| *n == page) {
            if s.pages.len() >= KEPT_PAGES {
                s.pages.pop_front();
            }
            s.pages.push_back((page, rows.clone()));
        }
    }
    PkgTable {
        total,
        here,
        page,
        rows,
    }
}

/// The link to page `page` of the packages in `place` of a root page.
fn page_href(place: &str, page: usize) -> String {
    let dist =
        (!place.is_empty()).then(|| format!("dist={}", crate::serving::percent_encode(place)));
    let page = (page > 1).then(|| format!("page={page}"));
    match [dist, page].into_iter().flatten().collect::<Vec<_>>() {
        q if q.is_empty() => "./".to_string(),
        q => format!("?{}", q.join("&")),
    }
}

/// A fingerprint in groups of four.
pub(crate) fn grouped(fpr: &str) -> String {
    fpr.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The root page of `s` at `raw_path` (a repository's own address,
/// not a label's), with `query` (`dist=`: the place to show), asked at
/// `host`; `None` for another directory or a version a label names.
/// Blocking.
pub(crate) fn root_page(
    app: &App,
    s: &crate::Served,
    version: &pkgpod_engine::Version,
    raw_path: &str,
    query: &str,
    host: &str,
) -> Option<RootPage> {
    let r = &s.repo;
    let labelled = raw_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .is_some_and(|l| l.starts_with('@'));
    let current = s.current.as_ref().map(|c| c.seq);
    if r.kind != Kind::Hosted || labelled || current != Some(version.seq) {
        return None;
    }
    let dist = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("dist="))
        .map(|d| String::from_utf8_lossy(&crate::serving::percent_decode(d)).into_owned())
        .unwrap_or_default();
    let page = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("page="))
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    // Its address on this host first: the commands name it.
    let mut urls = r.setting_list("urls");
    let here = crate::routes::host_name(host).to_ascii_lowercase();
    urls.sort_by_key(|u| {
        !crate::routes::ServedAt::parse(u, &r.name)
            .is_ok_and(|a| crate::routes::host_name(&a.host) == here)
    });
    let places = usage_places(app, r);
    let place = if places.contains(&dist) {
        dist.clone()
    } else {
        String::new()
    };
    let mut lines = reader_lines(app, &Caller::anonymous(), r, &urls, host, &place);
    // Pin a snapshot: to the version current now, by its time.
    if let Some(pin) = default_pin(app, r).filter(|_| r.format == "deb") {
        let snapshot = snapshot_lines(app, r, &urls, host, &place, &pin);
        lines = with_snapshot(lines, snapshot, &pin);
    }
    let (ways, aside) = methods(&r.format, lines);
    let signable = matches!(r.format.as_str(), "deb" | "rpm" | "arch");
    let signed = if signable && r.settings.get("sign").and_then(Value::as_bool) != Some(false) {
        let key = Some(r.setting_str("key")).filter(|k| !k.is_empty());
        app.keys
            .signers(key)
            .map(|v| v.iter().map(|k| grouped(&k.fingerprint())).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut tech = Vec::new();
    if r.format == "deb" {
        let or_none = |k: &str| {
            Some(r.setting_str(k).to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "—".into())
        };
        tech.push(("Origin".to_string(), or_none("origin")));
        tech.push(("Label".to_string(), or_none("label")));
        // Where its Release files say its snapshots are: its first
        // address as stored (the deb format's own rule).
        tech.push((
            "Snapshots".to_string(),
            match r.setting_list("urls").first() {
                Some(u) => format!(
                    "{u}{}@@SNAPSHOTID@/ (every version kept is served at @<number>/, a label's at @<label>/, the version current at a time at @<YYYYMMDDTHHMMSSZ>/)",
                    if u.ends_with('/') { "" } else { "/" }
                ),
                None => "none: it has no address of its own (every version kept is still served under this one at @<number>/, @<label>/ and @<YYYYMMDDTHHMMSSZ>/)".to_string(),
            },
        ));
        let days = r
            .settings
            .get("valid_days")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        tech.push((
            "Valid-Until".to_string(),
            if days > 0 {
                format!("{days} days after each signing")
            } else {
                "none".into()
            },
        ));
        let by_hash = r.settings.get("by_hash").and_then(Value::as_bool) != Some(false);
        tech.push((
            "by-hash".to_string(),
            if by_hash {
                "yes: indexes also by their SHA256".into()
            } else {
                "no".into()
            },
        ));
    }
    let (pkg_title, pkg_cols, show_size) = catalog_words(&r.format);
    // A files repository's are its files, listed below.
    let table = if r.format == "files" {
        PkgTable {
            total: 0,
            here: 0,
            page: 1,
            rows: Arc::default(),
        }
    } else {
        shelf(app, r, version, &place, page)
    };
    let pkg_from = (table.page - 1) * ROOT_PKGS + 1;
    let pkg_to = pkg_from + table.rows.len().max(1) - 1;
    let prev = if table.page > 1 {
        page_href(&place, table.page - 1)
    } else {
        String::new()
    };
    let next = if pkg_to < table.here {
        page_href(&place, table.page + 1)
    } else {
        String::new()
    };
    let picks = if r.format == "deb" && places.len() > 1 {
        std::iter::once(("./".to_string(), "All".to_string(), place.is_empty()))
            .chain(places.iter().map(|p| {
                (
                    format!("?dist={}", crate::serving::percent_encode(p)),
                    p.clone(),
                    *p == place,
                )
            }))
            .collect()
    } else {
        Vec::new()
    };
    let page = crate::serving::hosts::for_request(app, host);
    let brand = crate::ops::brand::Brand::read(&app.db);
    let og = crate::serving::visibility(app, r)
        .is_public()
        .then(|| super::brand::Og {
            title: r.name.clone(),
            description: match r.setting_str("description").trim() {
                "" => format!("A {} repository.", format_title(app, r)),
                d => d.to_string(),
            },
            url: super::usage::base_url(app, r, &urls, host),
        });
    Some(RootPage {
        site: page
            .map(|p| p.title)
            .filter(|t| !t.is_empty())
            .or_else(|| brand.named.then(|| brand.name.clone()))
            .unwrap_or_else(|| crate::routes::host_name(host).to_string()),
        brand,
        og,
        host: crate::routes::host_name(host).to_string(),
        others: raw_path != "/",
        name: r.name.clone(),
        format: app
            .engine
            .format(&r.format)
            .map(|f| f.title().to_string())
            .unwrap_or_else(|_| r.format.clone()),
        visibility: match crate::serving::visibility(app, r) {
            v if v.is_public() => String::new(),
            v => v.to_string(),
        },
        version: version.seq,
        updated: when(Some(version.created)),
        description: r.setting_str("description").to_string(),
        signed,
        ways,
        aside,
        tech,
        pkgs: table.rows,
        pkg_title,
        pkg_cols,
        show_size,
        pkg_total: table.total,
        pkg_here: table.here,
        pkg_from,
        pkg_to,
        prev,
        next,
        picks,
    })
}

/// The root page of `s` at `raw_path`, off the async threads, as
/// [`root_page`].
pub(crate) async fn root_of(
    app: &Arc<App>,
    s: &crate::Served,
    version: &pkgpod_engine::Version,
    rel: &[String],
    raw_path: &str,
    query: &str,
    headers: &HeaderMap,
) -> Option<RootPage> {
    if !rel.is_empty() || !raw_path.ends_with('/') {
        return None;
    }
    let (app, s, version) = (app.clone(), s.clone(), version.clone());
    let (raw_path, query, host) = (raw_path.to_string(), query.to_string(), host_of(headers));
    pkgpod_proto::client::spawn_blocking(move || {
        root_page(&app, &s, &version, &raw_path, &query, &host)
    })
    .await
    .ok()
    .flatten()
}

#[derive(Template)]
#[template(path = "public_repo.html")]
struct PublicRepo<'a> {
    p: &'a RootPage,
    /// The files' table and its summary, and the notes above and below
    /// it: HTML made (and escaped) by the listing.
    files: &'a str,
    summary: &'a str,
    note_head: &'a str,
    note_foot: &'a str,
}

/// The root page `p`, its files' table and notes made by the listing.
pub(crate) fn root_html(
    p: &RootPage,
    files: &str,
    summary: &str,
    note_head: &str,
    note_foot: &str,
) -> String {
    let body = PublicRepo {
        p,
        files,
        summary,
        note_head,
        note_foot,
    }
    .render()
    .unwrap_or_else(|e| {
        tracing::error!("template: {e}");
        String::new()
    });
    let esc = crate::serving::html;
    let bar = format!(
        "{}<span class=\"site\">{}</span><span class=\"where\">{} / <b>{}</b></span>{}",
        bar_logo(&p.brand),
        esc(&p.site),
        esc(&p.host),
        esc(&p.name),
        if p.others {
            "<a class=\"all\" href=\"/\">All repositories on this host</a>"
        } else {
            ""
        }
    );
    frame_as(&p.brand, p.og.as_ref(), &p.name, &bar, &body)
}

/// A repository's format, as its title says it.
fn format_title(app: &App, r: &pkgpod_engine::RepoInfo) -> String {
    app.engine
        .format(&r.format)
        .map(|f| f.title().to_string())
        .unwrap_or_else(|_| r.format.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving::proxy::tests::app;

    fn hosted(app: &App, name: &str, format: &str, settings: Value) -> pkgpod_engine::RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind: Kind::Hosted,
            storage: None,
            settings,
        };
        app.engine.create_repo(n, "test").unwrap()
    }

    fn page_of(
        app: &App,
        r: &pkgpod_engine::RepoInfo,
        raw_path: &str,
        query: &str,
    ) -> Option<RootPage> {
        let current = app.engine.current(r).unwrap();
        let s = crate::Served {
            repo: r.clone(),
            current: current.clone(),
        };
        root_page(
            app,
            &s,
            current.as_ref().unwrap(),
            raw_path,
            query,
            "pkg.example.org",
        )
    }

    /// A public repository's root page: what it is, its description
    /// escaped, how to read it without a token, nothing of publishing,
    /// and only its own address's and its own key's; a label's address
    /// has none.
    #[test]
    fn console_public_root_page_hides_what_readers_need_not_see() {
        let (_d, app) = app();
        let r = hosted(
            &app,
            "hello",
            "files",
            json!({"visibility": "public", "description": "<b>Acme</b> tools"}),
        );
        let p = page_of(&app, &r, "/hello/", "").unwrap();
        let html = root_html(&p, "<table class=\"list\"></table>", "", "", "");
        for want in [
            "<h1>hello</h1>",
            "&#60;b&#62;Acme&#60;/b&#62; tools",
            "<h2>Use this repository</h2>",
            "href=\"/\">All repositories on this host</a>",
            "<table class=\"list\"></table>",
        ] {
            assert!(html.contains(want), "{want}: {html}");
        }
        for not in [
            "<b>Acme</b>",
            "<token>",
            "Upload",
            "curl -u token",
            "<script",
            " src=",
        ] {
            assert!(!html.contains(not), "{not}: {html}");
        }
        assert!(page_of(&app, &r, "/hello/@stable/", "").is_none());
    }

    /// A deb repository's root page says where its Release files name
    /// its snapshots (its first address as stored, whatever this host
    /// is), or that it has no address of its own; Pin a snapshot pins
    /// to the current version's time.
    #[test]
    fn console_public_root_page_snapshots_line() {
        let (_d, app) = app();
        let r = hosted(
            &app,
            "ppa",
            "deb",
            json!({"visibility": "public", "sign": false, "origin": "Acme",
                   "urls": "https://b.example.org/ppa, https://pkg.example.org/ppa/"}),
        );
        let p = page_of(&app, &r, "/ppa/", "").unwrap();
        let snap = |p: &RootPage| {
            p.tech
                .iter()
                .find(|(k, _)| k == "Snapshots")
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert!(
            snap(&p).starts_with("https://b.example.org/ppa/@@SNAPSHOTID@/ ("),
            "{}",
            snap(&p)
        );
        let html = root_html(&p, "", "", "", "");
        let stamp = time_stamp(app.engine.current(&r).unwrap().unwrap().created);
        for want in [
            "<label for=\"way-pin\">Pin a snapshot</label>",
            &format!("sudo apt update --snapshot {stamp}"),
            "<dt>Snapshots</dt><dd>https://b.example.org/ppa/@@SNAPSHOTID@/",
        ] {
            assert!(html.contains(want), "{want}: {html}");
        }
        let r = hosted(
            &app,
            "bsp",
            "deb",
            json!({"visibility": "public", "sign": false}),
        );
        let p = page_of(&app, &r, "/bsp/", "").unwrap();
        assert!(snap(&p).starts_with("none: "), "{}", snap(&p));
        let stamp = time_stamp(app.engine.current(&r).unwrap().unwrap().created);
        let html = root_html(&p, "", "", "", "");
        assert!(html.contains(&format!("/bsp/@{stamp}/ ")), "{html}");
        assert!(!html.contains("--snapshot"), "{html}");
    }

    /// A private repository's page is shown only to who reads it (the
    /// listing's rights); it keeps its token lines, as How to install does,
    /// and is tagged private.
    #[test]
    fn console_private_root_page_is_tagged_and_keeps_its_logins() {
        let (_d, app) = app();
        let r = hosted(
            &app,
            "acme",
            "deb",
            json!({"visibility": "private", "sign": false}),
        );
        let p = page_of(&app, &r, "/acme/", "").unwrap();
        assert_eq!(p.visibility, "private");
        let html = root_html(&p, "", "", "", "");
        assert!(
            html.contains("<span class=\"tag\">private</span>"),
            "{html}"
        );
        assert!(html.contains("machine http"), "the login: {html}");
        assert!(
            p.signed.is_empty() && !html.contains("Signed with"),
            "{html}"
        );
    }

    /// Rows of `r`'s catalog, as its versions would hold them: a package
    /// `pkg-<n>` in `dist` for each of `n`.
    fn catalog(app: &App, r: &pkgpod_engine::RepoInfo, dist: &str, n: std::ops::Range<usize>) {
        app.db
            .write(|tx| {
                for i in n {
                    tx.execute(
                        "INSERT INTO catalog (repo, path, name, version, extra, size)
                         VALUES (?1, ?2, ?3, '1.0', ?4, 2048)",
                        rusqlite::params![
                            r.id,
                            format!("{dist}/main/pkg-{i:03}.deb"),
                            format!("pkg-{i:03}"),
                            format!("{dist}/main all"),
                        ],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
    }

    /// A root page shows a page of the packages of the dist chosen,
    /// counted, with links to the pages before and after it that keep
    /// the dist (a page past the last is the last); what a version
    /// holds is read once for it, a page at a time: a change of the
    /// catalog under the same version is not read again, the next
    /// version's is.
    #[test]
    fn console_public_root_page_pages_its_packages_once_a_version() {
        let (_d, app) = app();
        hosted(
            &app,
            "ppa",
            "deb",
            json!({"visibility": "public", "sign": false}),
        );
        for d in ["noble", "jammy"] {
            let p = json!({"name": d});
            app.engine.op("ppa", "dist-set", &p, "test", true).unwrap();
        }
        let r = app.engine.repo("ppa").unwrap();
        catalog(&app, &r, "noble", 0..450);
        catalog(&app, &r, "jammy", 900..905);
        let names =
            |p: &RootPage| -> Vec<String> { p.pkgs.iter().map(|k| k.name.clone()).collect() };
        let p = page_of(&app, &r, "/ppa/", "").unwrap();
        assert_eq!((p.pkg_total, p.pkg_here, p.pkgs.len()), (455, 455, 200));
        assert_eq!(names(&p)[..2], ["pkg-000", "pkg-001"]);
        assert_eq!((p.prev.as_str(), p.next.as_str()), ("", "?page=2"));
        let html = root_html(&p, "", "", "", "");
        let foot = "455, 1–200 shown<nav class=\"pages\" aria-label=\"Pages\"><a href=\"?page=2\" rel=\"next\">Next</a></nav>";
        assert!(html.contains(foot), "{html}");
        for (query, first, prev, next) in [
            ("page=2", "pkg-200", "./", "?page=3"),
            ("page=3", "pkg-400", "?page=2", ""),
            ("page=9", "pkg-400", "?page=2", ""),
            ("dist=noble", "pkg-000", "", "?dist=noble&page=2"),
            (
                "dist=noble&page=2",
                "pkg-200",
                "?dist=noble",
                "?dist=noble&page=3",
            ),
            ("dist=noble&page=3", "pkg-400", "?dist=noble&page=2", ""),
            ("dist=jammy&page=2", "pkg-900", "", ""),
            ("dist=sid&page=0", "pkg-000", "", "?page=2"),
            ("page=x", "pkg-000", "", "?page=2"),
        ] {
            let p = page_of(&app, &r, "/ppa/", query).unwrap();
            assert_eq!(names(&p)[0], first, "{query}");
            assert_eq!((p.prev.as_str(), p.next.as_str()), (prev, next), "{query}");
        }
        let p = page_of(&app, &r, "/ppa/", "dist=noble&page=3").unwrap();
        let shown = (p.pkg_here, p.pkgs.len(), p.pkg_from, p.pkg_to);
        assert_eq!(shown, (450, 50, 401, 450));
        let html = root_html(&p, "", "", "", "");
        let foot = "450 of 455, 401–450 shown<nav class=\"pages\" aria-label=\"Pages\"><a href=\"?dist=noble&#38;page=2\" rel=\"prev\">Previous</a></nav>";
        assert!(html.contains(foot), "{html}");
        let p = page_of(&app, &r, "/ppa/", "dist=jammy").unwrap();
        let html = root_html(&p, "", "", "", "");
        assert!(html.contains(">5 of 455</div>"), "{html}");
        // The same version: what was read is shown again.
        catalog(&app, &r, "noble", 999..1000);
        let renamed = "UPDATE catalog SET name = 'aaa' WHERE repo = ?1 AND name = 'pkg-999'";
        app.db.write(|tx| tx.execute(renamed, [r.id])).unwrap();
        let p = page_of(&app, &r, "/ppa/", "").unwrap();
        assert_eq!((p.pkg_total, names(&p)[0].as_str()), (455, "pkg-000"));
        // The next one is read.
        let p = json!({"name": "sid"});
        app.engine.op("ppa", "dist-set", &p, "test", true).unwrap();
        let r = app.engine.repo("ppa").unwrap();
        let p = page_of(&app, &r, "/ppa/", "").unwrap();
        assert_eq!((p.pkg_total, names(&p)[0].as_str()), (456, "aaa"));
        assert_eq!(page_href("a b", 1), "?dist=a%20b");
    }
}
