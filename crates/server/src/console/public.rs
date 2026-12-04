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

use super::*;

/// The pages' stylesheet, inlined in each.
pub(crate) const PUBLIC_CSS: &str = include_str!("../../assets/public.css");

/// A page: `title`, the dark bar's contents and the body, both HTML.
pub(crate) fn frame(title: &str, bar: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{}</title>\n<style>\n{PUBLIC_CSS}</style></head>\n\
         <body><header class=\"bar\">{bar}</header>\n<main class=\"wrap\">{body}\
         <p class=\"foot-line\">Served by <a href=\"{}\">pkgpod</a></p></main></body></html>\n",
        crate::serving::html(title),
        env!("CARGO_PKG_REPOSITORY"),
    )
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
    /// The host page's title, else the host's name; the host's name.
    pub site: String,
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
    pub pkgs: Vec<RootPkg>,
    pub pkg_title: &'static str,
    pub pkg_cols: [&'static str; 3],
    pub show_size: bool,
    /// Its packages in all, and in the place chosen.
    pub pkg_total: usize,
    pub pkg_here: usize,
    /// The places to show the packages of (a deb repository's dists):
    /// (link, name, chosen); none for one place.
    pub picks: Vec<(String, String, bool)>,
}

/// At most this many packages in the table.
const ROOT_PKGS: usize = 200;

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
    let all = if r.format == "files" {
        Vec::new()
    } else {
        app.engine
            .search("", Some(&r.name), 100_000)
            .unwrap_or_default()
    };
    let in_place =
        |f: &pkgpod_engine::Found| place.is_empty() || f.extra.starts_with(&format!("{place}/"));
    let pkg_here = all.iter().filter(|f| in_place(f)).count();
    let pkgs = all
        .iter()
        .filter(|f| in_place(f))
        .take(ROOT_PKGS)
        .map(|f| RootPkg {
            name: f.name.clone(),
            version: f.version.clone(),
            place: f.extra.clone(),
            size: crate::serving::human(f.size),
        })
        .collect();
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
    Some(RootPage {
        site: page
            .map(|p| p.title)
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| crate::routes::host_name(host).to_string()),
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
        pkgs,
        pkg_title,
        pkg_cols,
        show_size,
        pkg_total: all.len(),
        pkg_here,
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
    tokio::task::spawn_blocking(move || root_page(&app, &s, &version, &raw_path, &query, &host))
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
        "<span class=\"site\">{}</span><span class=\"where\">{} / <b>{}</b></span>{}",
        esc(&p.site),
        esc(&p.host),
        esc(&p.name),
        if p.others {
            "<a class=\"all\" href=\"/\">All repositories on this host</a>"
        } else {
            ""
        }
    );
    frame(&p.name, &bar, &body)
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
    /// listing's rights); it keeps its token lines, as How to use does,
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
}
