// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's page: what it is a cache of (its upstream's host to who
//! may see it, [`crate::serving::sees_upstream`]), whether its upstream
//! answers (its health, kept in memory: [`crate::serving::health`]),
//! and its tabs: the packages it keeps, its last requests to its
//! upstream, its settings.

use pkgpod_engine::RepoInfo;

use crate::serving::health::{Entry, Outcome};

use super::*;

#[derive(Template)]
#[template(path = "repo_proxy.html")]
pub(crate) struct RepoProxyPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
    /// What it is, in a sentence or two.
    pub(crate) what: String,
    /// What it keeps, and how much it is used.
    pub(crate) meta: String,
    pub(crate) can_admin: bool,
    pub(crate) offline: bool,
    /// Its upstream's host, to who may see it (empty: "the upstream").
    pub(crate) upstream: String,
    /// Since when its upstream fails, and why (none: it does not).
    pub(crate) failing: Option<Failing>,
    /// The viewer sees its requests (the Requests tab).
    pub(crate) sees: bool,
    /// A files proxy: it keeps files, not packages.
    pub(crate) files: bool,
}

/// A failing upstream, in words.
pub(crate) struct Failing {
    /// "12:41".
    pub(crate) since: String,
    /// "timed out, 37 requests".
    pub(crate) why: String,
}

/// A proxy's tabs: the packages it keeps, its requests to its upstream
/// (to who may see it: see [`proxy_page`]) and, to its admins, its
/// settings.
pub(crate) fn proxy_tabs(r: &RepoInfo, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let mut v = vec![
        tab(
            "cache",
            if r.format == "files" {
                "Files"
            } else {
                "Packages"
            },
            format!("/r/{n}/cache"),
        ),
        tab("requests", "Requests", format!("/r/{n}/requests")),
    ];
    // Settings, and who has access in them, for its admins; its
    // parts answer the others as before.
    let settings = if can_admin { "Settings" } else { "" };
    v.push(tab("settings", settings, format!("/r/{n}/settings")));
    if can_admin {
        v.push(tab("access", "", format!("/r/{n}/access")));
    }
    v
}

/// A proxy's numbers: none, as its page says them in words
/// ([`proxy_page`]).
pub(crate) fn proxy_stats(_app: &App, _c: &Caller, _r: &RepoInfo) -> Vec<Stat> {
    vec![]
}

/// Who may read repository `r`, in a sentence, as its visibility is
/// enforced.
pub(crate) fn who_reads(app: &App, r: &RepoInfo) -> &'static str {
    match crate::serving::visibility(app, r).as_str() {
        "public" => "Anyone can read it, without logging in.",
        "internal" => "Anyone with an account can read it.",
        _ => "Only those given access can read it.",
    }
}

/// `n` with its thousands separated: 3,412.
pub(crate) fn with_commas(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Time `t` on the server's clock, as a notice says since when: its
/// hour and minute where that is today, with its day before.
pub(crate) fn clock_words(t: i64, now: i64) -> String {
    let w = when(Some(t));
    match (w.split_once(' '), when(Some(now)).split_once(' ')) {
        (Some((d, hm)), Some((today, _))) if d == today => hm.to_string(),
        _ => w,
    }
}

/// "1 request", "37 requests".
fn requests_words(n: u64) -> String {
    match n {
        1 => "1 request".into(),
        n => format!("{} requests", with_commas(n)),
    }
}

/// Proxy `r`'s upstream failing, as its health says, at `now` (none:
/// it answers, or it is offline, not asked).
pub(crate) fn failing_of(app: &App, r: &RepoInfo, now: i64) -> Option<Failing> {
    if r.setting_bool("offline") {
        return None;
    }
    let st = app.upstreams.state(r.id);
    let since = st.failing_since?;
    let cause = st.cause.map_or("no answer".to_string(), |c| c.words());
    Some(Failing {
        since: clock_words(since, now),
        why: format!("{cause}, {}", requests_words(st.failures)),
    })
}

/// Proxy `r`'s page, its head `h` drawn for `c`. Blocking.
pub(crate) fn proxy_page(
    app: &App,
    c: &Caller,
    s: Shell,
    mut h: RepoHead,
    r: &RepoInfo,
) -> Response {
    let now = pkgpod_base::now();
    let role = crate::serving::role(app, c, r);
    let sees = sees_upstream(app, c, r);
    let upstream = match sees {
        true => crate::serving::proxy::upstream_host(r),
        false => String::new(),
    };
    // Its requests name what was asked of its upstream: to who may see
    // the upstream.
    if !sees {
        h.tabs.retain(|t| t.id != "requests");
        if h.active == "requests" {
            h.active = "cache".into();
            h.active_part = format!("/r/{}/cache", r.name);
        }
    }
    let (n, bytes, _) = app
        .engine
        .cache_counts()
        .ok()
        .and_then(|m| m.get(&r.name).copied())
        .unwrap_or_default();
    let downloads = crate::serving::stats::total(app, &r.name, 30, None).unwrap_or(0);
    let files = match n {
        1 => "1 file kept".to_string(),
        n => format!("{} files kept", with_commas(n)),
    };
    let meta = format!(
        "{files}, {}, {} download{} in 30 days",
        crate::serving::human(bytes),
        with_commas(downloads as u64),
        if downloads == 1 { "" } else { "s" }
    );
    let of = match upstream.as_str() {
        "" => "a public registry",
        host => host,
    };
    let files = r.format == "files";
    let what = format!(
        "A cache of {of}. {} fetched the first time someone asks, then kept here. {}",
        if files { "Files are" } else { "Packages are" },
        who_reads(app, r)
    );
    render(&RepoProxyPage {
        s,
        what,
        meta,
        can_admin: role == Some(Role::Admin),
        offline: r.setting_bool("offline"),
        upstream,
        // Why it fails, in words of its upstream: not to who has not
        // logged in.
        failing: match c.is_anonymous() {
            true => None,
            false => failing_of(app, r, now),
        },
        sees,
        files,
        h,
    })
}

// ---- Packages: what it keeps ----

#[derive(Template)]
#[template(path = "cache.html")]
pub(crate) struct CachePart {
    pub(crate) repo: String,
    /// A path as the format's clients ask for one, for the fetch box
    /// (none: the format's proxy cannot prefetch, an image's).
    pub(crate) example: &'static str,
    pub(crate) q: String,
    pub(crate) can_write: bool,
    pub(crate) total: String,
    pub(crate) pkgs: Vec<CachePkg>,
    /// What a change did, or why it failed (`bad`).
    pub(crate) note: String,
    pub(crate) bad: bool,
    /// A files proxy: its files are listed, by path, without versions.
    pub(crate) files: bool,
    /// Lane l (P12a): the list's place in its pages.
    pub(crate) pager: super::paging::Pager,
}

/// A package it keeps files of.
pub(crate) struct CachePkg {
    pub(crate) name: String,
    /// Its package page (empty: its files name no package).
    pub(crate) href: String,
    /// Its versions kept, tags before digests, as shown (a digest
    /// shortened, `sha256:1db32a7…`) and whole (empty: as shown); the
    /// first [`SHOWN_VERSIONS`] where more are kept.
    pub(crate) versions: Vec<(String, String)>,
    /// How many more are kept.
    pub(crate) more: usize,
    pub(crate) size: String,
    pub(crate) used: String,
    /// One of its files is pinned (kept over the size limit).
    pub(crate) pinned: bool,
    /// Its files' paths, a line each: what a change of it sends.
    pub(crate) paths: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct CacheQ {
    #[serde(default)]
    pub(crate) q: String,
    /// Lane l (P12a): the page (from 1) and its size, as text.
    #[serde(default)]
    pub(crate) page: String,
    #[serde(default)]
    pub(crate) per: String,
}

pub(crate) async fn cache_part(
    State(app): St,
    AnonOk(v): AnonOk,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Query(q): Query<CacheQ>,
) -> Response {
    let (r, href) = cache_view(&app, &v, repo, q, String::new(), false);
    super::paging::addressed(r, &headers, &["cache-q", "cache-per"], &href)
}

/// At most this many versions of a package are listed in its row.
const SHOWN_VERSIONS: usize = 5;

/// The packages cache rows `rows` keep files of, by name (a file of
/// none, by its path), the most recently used first, at `now`.
fn packages_of(repo: &str, rows: Vec<pkgpod_engine::cache::CacheRow>, now: i64) -> Vec<CachePkg> {
    struct P {
        name: String,
        named: bool,
        versions: Vec<String>,
        size: u64,
        used: i64,
        pinned: bool,
        paths: Vec<String>,
    }
    let mut out: Vec<P> = Vec::new();
    for c in rows
        .into_iter()
        .filter(|c| c.kind == pkgpod_engine::cache::CacheKind::File)
    {
        let name = match c.name.as_str() {
            "" => c.path.clone(),
            n => n.to_string(),
        };
        let i = match out.iter().position(|p| p.name == name) {
            Some(i) => i,
            None => {
                out.push(P {
                    named: !c.name.is_empty(),
                    name,
                    versions: vec![],
                    size: 0,
                    used: 0,
                    pinned: false,
                    paths: vec![],
                });
                out.len() - 1
            }
        };
        let p = &mut out[i];
        if !c.version.is_empty() && !p.versions.contains(&c.version) {
            p.versions.push(c.version.clone());
        }
        p.size += c.size;
        p.used = p.used.max(c.used);
        p.pinned |= c.pinned;
        p.paths.push(c.path);
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.used));
    out.into_iter()
        .map(|mut p| {
            // Tags first, in the order first seen; digests after them.
            p.versions.sort_by_key(|v| v.starts_with("sha256:"));
            let shown = match p.versions.len() {
                n if n > SHOWN_VERSIONS + 1 => SHOWN_VERSIONS,
                n => n,
            };
            let more = p.versions.len() - shown;
            let versions = p
                .versions
                .into_iter()
                .take(shown)
                .map(|v| match v.strip_prefix("sha256:") {
                    Some(hex) if hex.len() > 7 => (format!("sha256:{}…", &hex[..7]), v),
                    _ => (v, String::new()),
                })
                .collect();
            CachePkg {
                href: match p.named {
                    true => pkg_href(repo, &p.name),
                    false => String::new(),
                },
                name: p.name,
                versions,
                more,
                size: crate::serving::human(p.size),
                used: since(p.used, now),
                pinned: p.pinned,
                paths: p.paths.join("\n"),
            }
        })
        .collect()
}

/// A proxy's Packages tab, and its page's address (lane l, P12a:
/// none for a refusal).
pub(crate) fn cache_view(
    app: &App,
    v: &Viewer,
    repo: String,
    q: CacheQ,
    note: String,
    bad: bool,
) -> (Response, String) {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return (v.part_err(e), String::new()),
    };
    let (files, _) = app.engine.cache_size(&repo).unwrap_or_default();
    // Lane l (P12a): a page of its packages (by name, a file of none by
    // its path) of the files whose name or path holds what was typed,
    // and how many there are.
    let (page, per) = super::paging::asked(&q.page, &q.per);
    let (rows, total, page) = app
        .engine
        .cache_page(&repo, &q.q, page, per)
        .unwrap_or_default();
    let (page_base, part_base) = (format!("/r/{repo}?tab=cache"), format!("/r/{repo}/cache"));
    let paged = super::paging::Paged {
        total,
        page,
        per,
        page_base: &page_base,
        part_base: &part_base,
        params: vec![("q", q.q.clone())],
        id: "cache",
        target: "#cache",
        swap: "outerHTML",
    };
    let href = paged.href();
    let q = q.q;
    let part = render(&CachePart {
        pager: paged.pager(),
        example: match r.format.as_str() {
            "go" => "example.com/mod/@v/v1.2.3.zip",
            "npm" => "lodash/-/lodash-4.17.21.tgz",
            "pypi" => "simple/requests/",
            "cargo" => "api/v1/crates/serde/1.0.0/download",
            "maven" => "org/example/lib/1.0/lib-1.0.jar",
            "oci" => "",
            _ => "images/latest/disk.qcow2",
        },
        can_write: crate::serving::role(app, &v.caller, &r) >= Some(Role::Write),
        total: crate::serving::human(files),
        pkgs: packages_of(&repo, rows, pkgpod_base::now()),
        files: r.format == "files",
        repo,
        q,
        note,
        bad,
    });
    (part, href)
}

/// Lane r (P12b): the filter, page and size of proxy `repo`'s Packages
/// tab as the address bar shows them (htmx sends it), where it shows
/// that tab: what a change draws again, not the first page unfiltered.
fn shown_at(headers: &HeaderMap, repo: &str) -> Option<CacheQ> {
    let uri: axum::http::Uri = headers.get("hx-current-url")?.to_str().ok()?.parse().ok()?;
    if uri.path() != format!("/r/{}", crate::serving::percent_encode(repo)) {
        return None;
    }
    let Query(mut got) = Query::<HashMap<String, String>>::try_from_uri(&uri).ok()?;
    let mut take = |k: &str| got.remove(k).unwrap_or_default();
    if !matches!(take("tab").as_str(), "" | "cache") {
        return None;
    }
    Some(CacheQ {
        q: take("q"),
        page: take("page"),
        per: take("per"),
    })
}

pub(crate) async fn cache_change(
    State(app): St,
    v: Viewer,
    Path((repo, action)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let paths: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "path")
        .flat_map(|(_, p)| p.lines().map(|l| l.trim().to_string()).collect::<Vec<_>>())
        .filter(|p| !p.is_empty())
        .collect();
    let res = api::cache_change(
        State(app.clone()),
        v.who(),
        Path((repo.clone(), action.clone())),
        Json(api::CacheReq { paths }),
    )
    .await;
    if action == "forget-lists" {
        // Said in a toast: the tab shown stays as it is.
        let (mut r, said) = match res {
            Ok(Json(r)) => {
                let said = match r["changed"].as_u64().unwrap_or(0) {
                    1 => "Forgot 1 cached list; kept files stay.".to_string(),
                    n => format!("Forgot {n} cached lists; kept files stay."),
                };
                (msg(true, said.clone()), said)
            }
            Err(e) => {
                let said = told(e);
                (msg(false, said.clone()), said)
            }
        };
        let trigger = json!({ "pkgpod-toast": said }).to_string();
        if let Ok(h) = HeaderValue::from_str(&trigger) {
            r.headers_mut().insert("HX-Trigger", h);
        }
        return r;
    }
    let (note, bad) = match res {
        Ok(Json(r)) => match r.as_array() {
            Some(a) => (
                a.iter()
                    .map(|x| format!("{}: {}", s(&x["path"]), s(&x["state"])))
                    .collect::<Vec<_>>()
                    .join("; "),
                false,
            ),
            None => {
                let n = r["changed"].as_u64().unwrap_or(0);
                let files = if n == 1 { "file" } else { "files" };
                let done = match action.as_str() {
                    "pin" => "pinned",
                    "unpin" => "unpinned",
                    _ => "removed from the cache",
                };
                (format!("{n} {files} {done}."), false)
            }
        },
        // Said in the part, which the answer replaces: one line in its
        // place would leave no list and no form to try again.
        Err(e) => (told(e), true),
    };
    // The page and filter shown drawn again, and the address said
    // again where that page is no longer there (the last one emptied).
    let at = shown_at(&headers, &repo);
    let again = at.is_some();
    let (mut r, href) = cache_view(&app, &v, repo, at.unwrap_or_default(), note, bad);
    if again
        && !href.is_empty()
        && let Ok(h) = HeaderValue::from_str(&href)
    {
        r.headers_mut().insert("HX-Replace-Url", h);
    }
    r
}

// ---- Requests: its last requests to its upstream ----

#[derive(Template)]
#[template(path = "proxy_requests.html")]
pub(crate) struct RequestsPart {
    /// Who was asked: its upstream's host.
    pub(crate) upstream: String,
    pub(crate) rows: Vec<RequestRow>,
}

pub(crate) struct RequestRow {
    pub(crate) at: String,
    pub(crate) path: String,
    /// ok, warn, bad; empty: none.
    pub(crate) state: &'static str,
    pub(crate) result: String,
    /// What the client got, where that is not what was fetched.
    pub(crate) sub: String,
}

/// Request `e` as a row, at `now`.
fn request_row(e: &Entry, now: i64) -> RequestRow {
    let kept = "Client got 502; nothing kept for this name";
    let (state, result, sub) = match &e.outcome {
        Outcome::Fetched(Some(n)) => (
            "ok",
            format!("Fetched, {}", crate::serving::human(*n)),
            String::new(),
        ),
        Outcome::Fetched(None) => ("ok", "Fetched".to_string(), String::new()),
        Outcome::NotThere => ("", "Not there".to_string(), "Client got 404".to_string()),
        Outcome::Moved => ("", "Moved elsewhere".to_string(), String::new()),
        Outcome::Kept { cause, kept_at } => (
            "warn",
            format!(
                "{}; served what was kept at {}",
                cause.sentence(),
                clock_words(*kept_at, now)
            ),
            String::new(),
        ),
        Outcome::Failed { cause, status } => (
            "bad",
            cause.sentence(),
            kept.replace("502", &status.to_string()),
        ),
        Outcome::Offline { status } => (
            "warn",
            "Not asked: offline".to_string(),
            kept.replace("502", &status.to_string()),
        ),
    };
    RequestRow {
        at: clock_words(e.at, now),
        path: e.path.clone(),
        state,
        result,
        sub,
    }
}

/// A proxy's last requests to its upstream, to who may see its
/// upstream ([`crate::serving::sees_upstream`]): what they asked names
/// it.
pub(crate) async fn requests_part(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    if r.kind != Kind::Proxy {
        return err_part(Error::Invalid(format!("{repo} is not a proxy")));
    }
    if !sees_upstream(&app, &v.caller, &r) {
        return err_part(Error::Forbidden(
            "its requests are shown to those who may see its upstream".into(),
        ));
    }
    let now = pkgpod_base::now();
    let host = crate::serving::proxy::upstream_host(&r);
    render(&RequestsPart {
        upstream: match host.as_str() {
            "" => "the upstream".into(),
            _ => host,
        },
        rows: app
            .upstreams
            .requests(r.id)
            .iter()
            .map(|e| request_row(e, now))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_in_words() {
        assert_eq!(with_commas(0), "0");
        assert_eq!(with_commas(999), "999");
        assert_eq!(with_commas(3412), "3,412");
        assert_eq!(with_commas(1234567), "1,234,567");
        assert_eq!(requests_words(1), "1 request");
        assert_eq!(requests_words(37), "37 requests");
    }

    /// The files a proxy keeps, by package: their versions, size and
    /// paths; its lists are none.
    #[test]
    fn packages_kept_by_name() {
        use pkgpod_engine::cache::{CacheKind, CacheRow};
        let row = |path: &str, kind, name: &str, version: &str, used| CacheRow {
            path: path.into(),
            kind,
            sha256: None,
            size: 10,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: used,
            used,
            pinned: false,
            name: name.into(),
            version: version.into(),
        };
        let rows = vec![
            row("simple/hello/", CacheKind::Meta, "hello", "", 50),
            row("f/hello-1.0.tar.gz", CacheKind::File, "hello", "1.0", 10),
            row("f/hello-2.0.tar.gz", CacheKind::File, "hello", "2.0", 30),
            row("f/acme-1.0.tar.gz", CacheKind::File, "acme", "1.0", 20),
            row("loose.bin", CacheKind::File, "", "", 5),
        ];
        let p = packages_of("px", rows, 100);
        let names: Vec<&str> = p.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["hello", "acme", "loose.bin"]);
        let words = |p: &CachePkg| -> Vec<(String, String)> { p.versions.clone() };
        let plain = |v: &[&str]| -> Vec<(String, String)> {
            v.iter().map(|v| (v.to_string(), String::new())).collect()
        };
        assert_eq!(words(&p[0]), plain(&["1.0", "2.0"]));
        assert_eq!(p[0].size, crate::serving::human(20));
        assert_eq!(p[0].paths, "f/hello-1.0.tar.gz\nf/hello-2.0.tar.gz");
        assert_eq!(p[0].used, "1 min ago");
        // An image's: tags first, digests shortened (whole in a title),
        // past five the rest counted.
        let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let (a, b) = (digest('a'), digest('b'));
        let mut rows: Vec<CacheRow> = [a.as_str(), "3.20", b.as_str(), "latest"]
            .iter()
            .map(|v| row("m", CacheKind::File, "library/alpine", v, 1))
            .collect();
        let p = packages_of("px", rows.clone(), 100);
        let shown: Vec<&str> = p[0].versions.iter().map(|v| v.0.as_str()).collect();
        assert_eq!(
            shown,
            ["3.20", "latest", "sha256:aaaaaaa…", "sha256:bbbbbbb…"]
        );
        assert_eq!((p[0].versions[2].1.as_str(), p[0].more), (a.as_str(), 0));
        for v in ["1", "2", "3"] {
            rows.push(row("m", CacheKind::File, "library/alpine", v, 1));
        }
        let p = packages_of("px", rows, 100);
        assert_eq!((p[0].versions.len(), p[0].more), (5, 2));
    }
    /// Lane l (P12a): a proxy's Packages tab, a page of its packages (a
    /// file of none by its path), the most recently used first, of the
    /// files whose name or path holds what was typed; counted by
    /// package, not by file; its lists none.
    #[tokio::test]
    async fn cache_tab_pages_packages_not_files() {
        use pkgpod_engine::cache::{CacheKind, CacheRow};
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "px".into(),
            format: "pypi".into(),
            kind: Kind::Proxy,
            storage: None,
            settings: json!({"upstream": "http://127.0.0.1:9/"}),
        };
        app.engine.create_repo(n, "test").unwrap();
        let row = |path: String, kind, name: String, version: &str, used| CacheRow {
            path,
            kind,
            sha256: None,
            size: 10,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: used,
            used,
            pinned: false,
            name,
            version: version.into(),
        };
        for i in 0..130i64 {
            let name = format!("hello{i:03}");
            for v in ["1.0.0", "2.0.0"] {
                let path = format!("f/{name}-{v}.tar.gz");
                let r = row(path, CacheKind::File, name.clone(), v, 1000 + i);
                app.engine.cache_put("px", &r).unwrap();
            }
            let meta = row(format!("simple/{name}/"), CacheKind::Meta, name, "", 5000);
            app.engine.cache_put("px", &meta).unwrap();
        }
        let loose = row("loose.bin".into(), CacheKind::File, String::new(), "", 1);
        app.engine.cache_put("px", &loose).unwrap();
        let (rows, total, page) = app.engine.cache_page("px", "", 3, 50).unwrap();
        // 131 packages; the third page of 50 is the oldest 31.
        assert_eq!((rows.len(), total, page), (61, 131, 3));
        assert_eq!(rows[0].name, "hello029");
        assert_eq!(rows.last().unwrap().path, "loose.bin");
        let (rows, total, _) = app.engine.cache_page("px", "HELLO12", 1, 50).unwrap();
        assert_eq!((rows.len(), total), (20, 10));
        let (_, total, page) = app.engine.cache_page("px", "", 9, 100).unwrap();
        assert_eq!((total, page), (131, 2));
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, csrf) = app.auth.create_session(&u).unwrap();
        let req = axum::http::Request::builder()
            .uri("/r/px/cache?per=50&page=2")
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
            .body(axum::body::Body::empty())
            .unwrap();
        use tower::ServiceExt;
        let resp = crate::web::router(app.clone()).oneshot(req).await.unwrap();
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&b);
        assert!(
            page.contains("51–100 of 131")
                && page.contains(">hello079<")
                && !page.contains(">hello080<")
                && page.contains("href=\"/r/px?tab=cache&#38;page=3&#38;per=50\""),
            "{page}"
        );
        // Lane r (P12b): a change draws again the page and filter the
        // address shows; past the last page, the last, said again.
        let pin = |at: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/c/r/px/cache/pin")
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
                .header("x-csrf-token", &csrf)
                .header("hx-request", "true")
                .header("hx-current-url", at)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(axum::body::Body::from("path=f%2Fhello000-1.0.0.tar.gz"))
                .unwrap()
        };
        let at = "http://localhost/r/px?tab=cache&q=hello&page=2&per=50";
        let resp = crate::web::router(app.clone())
            .oneshot(pin(at))
            .await
            .unwrap();
        assert_eq!(
            resp.headers()["hx-replace-url"],
            "/r/px?tab=cache&q=hello&page=2&per=50"
        );
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let part = String::from_utf8_lossy(&b);
        assert!(
            part.contains("1 file pinned.") && part.contains("51–100 of 130"),
            "{part}"
        );
        let at = "http://localhost/r/px?q=hello&page=9&per=50";
        let resp = crate::web::router(app.clone())
            .oneshot(pin(at))
            .await
            .unwrap();
        assert_eq!(
            resp.headers()["hx-replace-url"],
            "/r/px?tab=cache&q=hello&page=3&per=50"
        );
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&b).contains("101–130 of 130"));
        // Another tab's address, or none: the first page, as before.
        let resp = crate::web::router(app.clone())
            .oneshot(pin("http://localhost/r/px?tab=requests&page=2"))
            .await
            .unwrap();
        assert!(!resp.headers().contains_key("hx-replace-url"));
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&b).contains("1–100 of 131"));
    }
}
