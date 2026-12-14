// SPDX-License-Identifier: AGPL-3.0-only

//! Host pages: what a host's root shows when no repository has it (and
//! a shared prefix such as `/team/` shows): its repositories, whatever
//! their format, each with what it is, how it stands and how to use it.
//! A host's root page has a title and Markdown above and below the list,
//! set by server admins (console, API, CLI) and kept in the database.
//!
//! The Markdown is rendered as a files repository's `.HEADER.md` is (no
//! raw HTML, safe links), and the page runs no script.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::{Kind, RepoInfo};
use pkgpod_proto::Visibility;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::Caller;
use crate::routes::Hit;
use crate::{App, Error, Result};

/// The most of a title, header or footer.
pub const MAX: usize = 64 * 1024;

/// A host's page settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Page {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub header: String,
    #[serde(default)]
    pub footer: String,
    #[serde(default)]
    pub updated: i64,
    #[serde(default)]
    pub actor: String,
}

/// A host as pages name it: lower case, with a port only if given.
pub fn normal(host: &str) -> Result<String> {
    let h = host.trim().trim_end_matches('/').to_ascii_lowercase();
    if h.is_empty() || h.contains(['/', ' ', '@', '?', '#']) {
        return Err(Error::Invalid(format!(
            "{host:?}: a host name (with :port if its addresses have one)"
        )));
    }
    Ok(h)
}

fn read(app: &App, host: &str) -> Result<Option<Page>> {
    Ok(app.db.read(|c| {
        c.query_row(
            "SELECT host, title, header, footer, updated, actor FROM host_pages WHERE host = ?1",
            [host],
            |r| {
                Ok(Page {
                    host: r.get(0)?,
                    title: r.get(1)?,
                    header: r.get(2)?,
                    footer: r.get(3)?,
                    updated: r.get(4)?,
                    actor: r.get(5)?,
                })
            },
        )
        .optional()
    })?)
}

/// The page of the host a request came to (its Host, then without the
/// port).
pub fn for_request(app: &App, host: &str) -> Option<Page> {
    let h = host.to_ascii_lowercase();
    read(app, &h)
        .ok()
        .flatten()
        .or_else(|| read(app, crate::routes::host_name(&h)).ok().flatten())
}

/// Sets a host's page (what is left out stays as it was).
pub fn put(
    app: &App,
    host: &str,
    title: Option<String>,
    header: Option<String>,
    footer: Option<String>,
    actor: &str,
) -> Result<Page> {
    let host = normal(host)?;
    let mut p = read(app, &host)?.unwrap_or_default();
    p.host = host.clone();
    if let Some(t) = title {
        p.title = t.trim().to_string();
    }
    if let Some(h) = header {
        p.header = h;
    }
    if let Some(f) = footer {
        p.footer = f;
    }
    for (what, v) in [
        ("title", &p.title),
        ("header", &p.header),
        ("footer", &p.footer),
    ] {
        if v.len() > MAX {
            return Err(Error::Invalid(format!(
                "the {what} is longer than {} KiB",
                MAX >> 10
            )));
        }
    }
    p.updated = pkgpod_base::now();
    p.actor = actor.to_string();
    app.db.write(|tx| {
        tx.execute(
            "INSERT INTO host_pages (host, title, header, footer, updated, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(host) DO UPDATE SET title = ?2, header = ?3, footer = ?4, updated = ?5, actor = ?6",
            params![p.host, p.title, p.header, p.footer, p.updated, p.actor],
        )
    })?;
    Ok(p)
}

pub fn remove(app: &App, host: &str) -> Result<()> {
    let host = normal(host)?;
    let n = app
        .db
        .write(|tx| tx.execute("DELETE FROM host_pages WHERE host = ?1", [&host]))?;
    if n == 0 {
        return Err(Error::NotFound(format!("no page for {host}")));
    }
    Ok(())
}

/// Every host the repositories' addresses name (and any with a page):
/// its address, its repositories, the one that has its root (if any:
/// then that one answers there, not the page), and its page.
pub fn list(app: &App) -> Result<Vec<Value>> {
    let table = app.routes()?;
    let mut hosts: std::collections::BTreeMap<String, (String, Vec<String>, Option<String>)> =
        Default::default();
    for r in &table.routes {
        let e = hosts
            .entry(r.host.clone())
            .or_insert_with(|| (format!("{}://{}/", r.scheme(), r.host), Vec::new(), None));
        if !e.1.contains(&r.repo) {
            e.1.push(r.repo.clone());
        }
        if r.prefix().is_empty() {
            e.2 = Some(r.repo.clone());
        }
    }
    let pages: Vec<Page> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT host, title, header, footer, updated, actor FROM host_pages ORDER BY host",
        )?;
        st.query_map([], |r| {
            Ok(Page {
                host: r.get(0)?,
                title: r.get(1)?,
                header: r.get(2)?,
                footer: r.get(3)?,
                updated: r.get(4)?,
                actor: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    let listeners = crate::ops::listeners::list(&app.db)?;
    let console = crate::ops::cli_dl::console_url(app);
    for p in &pages {
        if hosts.contains_key(&p.host) {
            continue;
        }
        // A host no address names as it is: what its root serves (the
        // repositories without an address, or those of the host without
        // its port), by the scheme of those addresses, or else as it is
        // reached ([`page_scheme`]).
        let scheme = table
            .routes
            .iter()
            .find(|r| r.host == crate::routes::host_name(&p.host))
            .map_or_else(
                || page_scheme(&listeners, console.as_deref(), &p.host),
                |r| r.scheme(),
            );
        let (repos, root) = match table.route(&p.host, &[]) {
            Hit::Repo { repo, .. } => (vec![repo.clone()], Some(repo)),
            Hit::Index(l) => {
                // An admin's list: what the root lists who reads it all.
                let list = if l.here.is_empty() {
                    l.unrouted
                } else {
                    l.here
                };
                let mut v: Vec<String> = list.into_iter().map(|(_, r)| r).collect();
                v.sort();
                v.dedup();
                (v, None)
            }
            Hit::None => (Vec::new(), None),
        };
        hosts.insert(
            p.host.clone(),
            (format!("{scheme}://{}/", p.host), repos, root),
        );
    }
    Ok(hosts
        .into_iter()
        .map(|(host, (url, mut repos, root))| {
            repos.sort();
            let page = pages.iter().find(|p| p.host == host);
            json!({
                "host": host,
                "url": url,
                "repos": repos,
                "root_repo": root,
                "page": page,
            })
        })
        .collect())
}

/// The port an address (`host:port`, `[::1]:port`) names, if any.
fn port_of(s: &str) -> Option<u16> {
    s.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok())
}

/// The scheme a host no address names is reached with (`host`, with
/// its port where it names one). Where no serving listener takes its
/// port itself (443 or 80 where it names none; one on the loopback
/// takes nothing from elsewhere), it is behind a proxy: that of the
/// console where the console's address (`console_url`) names the same
/// port, or neither names one, as it is reached over that scheme. Else
/// the listener's on its port ([`listener_scheme`]).
fn page_scheme(
    listeners: &[crate::ops::listeners::Listener],
    console_url: Option<&str>,
    host: &str,
) -> &'static str {
    let at = port_of(host);
    let takes = |p: u16| {
        listeners.iter().any(|l| {
            let here = crate::console::bound_origin(&l.addr, false);
            l.enabled && port_of(&l.addr) == Some(p) && !here.is_some_and(|(_, here)| here)
        })
    };
    let served = match at {
        Some(p) => takes(p),
        None => takes(443) || takes(80),
    };
    if !served
        && let Some((scheme, rest)) = console_url.and_then(|c| c.split_once("://"))
        && port_of(rest) == at
    {
        return if scheme == "https" { "https" } else { "http" };
    }
    listener_scheme(listeners, host)
}

/// The scheme of a host no address names as its port's listener serves
/// it: TLS if a serving listener on its port (443 when it names none)
/// has a certificate, else plain HTTP.
fn listener_scheme(listeners: &[crate::ops::listeners::Listener], host: &str) -> &'static str {
    let want = port_of(host).unwrap_or(443);
    let tls = listeners
        .iter()
        .any(|l| l.enabled && !l.cert.is_empty() && port_of(&l.addr) == Some(want));
    if tls { "https" } else { "http" }
}

/// One repository on a host page.
struct Row {
    name: String,
    href: String,
    description: String,
    format: String,
    kind: String,
    /// As it is read (a group's least open member's): one that is not
    /// public is tagged.
    visibility: Visibility,
    state: String,
    good: Option<bool>,
    uses: Vec<(String, String)>,
}

/// What a repository is now, in a few words, to `caller`: (words, good
/// or not). A group's members are named as far as the caller may see
/// them ([`crate::serving::group::sees_member`]), the rest counted; a
/// proxy's upstream only to who sees it
/// ([`crate::serving::sees_upstream`]).
fn state(app: &App, caller: &Caller, r: &RepoInfo) -> (String, Option<bool>) {
    let when = |t: Option<i64>| crate::console::when(t);
    match r.kind {
        Kind::Mirror => {
            let Ok(st) = crate::serving::status::status(app, r, None) else {
                return (String::new(), None);
            };
            let ok = st["ok"].as_bool();
            let words = match st["sync"]["state"].as_str() {
                Some("ok") => format!("synced {}", when(st["sync"]["finished"].as_i64())),
                Some("running") => {
                    format!("syncing since {}", when(st["sync"]["started"].as_i64()))
                }
                Some("queued") => "sync queued".to_string(),
                Some(s) => format!("sync {s} {}", when(st["sync"]["finished"].as_i64())),
                // With no sync listed (pruned, or an import's), the
                // status says the one it serves.
                None => "never synced".to_string(),
            };
            (words, ok)
        }
        Kind::Proxy if crate::serving::sees_upstream(app, caller, r) => {
            (format!("proxy of {}", r.setting_str("upstream")), None)
        }
        Kind::Proxy => ("proxy".to_string(), None),
        Kind::Group => {
            let (shown, hidden) = crate::serving::group::shown_members(app, caller, r);
            let words = crate::serving::group::members_words(&shown, hidden);
            (format!("group of {words}"), None)
        }
        _ => match app.engine.current(r).ok().flatten() {
            Some(v) => (
                format!("version {} · {}", v.seq, when(Some(v.created))),
                Some(true),
            ),
            None => ("empty".to_string(), None),
        },
    }
}

/// Whether the caller may read any of the repositories `list` names
/// (path segment, repository), off the async threads: a shared prefix
/// that lists none answers as a path with nothing there.
pub async fn lists_any(app: &Arc<App>, caller: &Caller, list: &[(String, String)]) -> bool {
    let (app, caller) = (app.clone(), caller.clone());
    let repos: Vec<String> = list.iter().map(|(_, r)| r.clone()).collect();
    pkgpod_proto::client::spawn_blocking(move || {
        repos.iter().any(|r| {
            app.served(r)
                .is_ok_and(|s| crate::serving::role(&app, &caller, &s.repo).is_some())
        })
    })
    .await
    .unwrap_or(false)
}

/// The repositories `list` names that the caller may read, as rows.
fn rows(app: &App, caller: &Caller, host: &str, list: &[(String, String)]) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::new();
    for (seg, repo) in list {
        if out.iter().any(|r| &r.name == repo) {
            continue;
        }
        let Ok(s) = app.served(repo) else { continue };
        let r = &s.repo;
        // Listed to who may read it: an internal one to callers with a
        // user, a group as the least open of it and its members.
        let vis = crate::serving::visibility(app, r);
        if app.auth.role(caller, repo, vis).is_none() {
            continue;
        }
        // Its address on this host first: the commands name it.
        let mut urls = r.setting_list("urls");
        let here = crate::routes::host_name(host).to_ascii_lowercase();
        urls.sort_by_key(|u| {
            !crate::routes::ServedAt::parse(u, &r.name)
                .is_ok_and(|a| crate::routes::host_name(&a.host) == here)
        });
        // What a reader does: not publishing; for a public repository,
        // nothing that asks for a token.
        let uses = crate::console::reader_lines(app, caller, r, &urls, host, "")
            .into_iter()
            .map(|l| (l.label, l.text))
            .collect();
        let (state, good) = state(app, caller, r);
        out.push(Row {
            name: repo.clone(),
            // A tree to look into, or a registry its clients use.
            href: if app.registry.browsable(&r.format) {
                format!("{}/", crate::serving::percent_encode(seg))
            } else {
                String::new()
            },
            description: r.setting_str("description").to_string(),
            format: app
                .engine
                .format(&r.format)
                .map(|f| f.title().to_string())
                .unwrap_or_else(|_| r.format.clone()),
            kind: r.kind.as_str().to_string(),
            visibility: vis,
            state,
            good,
            uses,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The page at `raw_path` of `host` listing what of `list` the caller
/// may read: its addresses on the host, and with none of them the
/// repositories without an address (at a host's root), so that the page
/// tells nothing of addresses the caller may not read. A host's root
/// has its title and notes. A HEAD has the GET's headers, its
/// Content-Length too, and no body.
pub async fn index(
    app: &Arc<App>,
    caller: &Caller,
    host: &str,
    raw_path: &str,
    list: crate::routes::Listing,
    head: bool,
) -> Response {
    let (app2, caller2, host2, root) = (
        app.clone(),
        caller.clone(),
        host.to_string(),
        raw_path == "/",
    );
    let built = pkgpod_proto::client::spawn_blocking(move || {
        let page = if root {
            for_request(&app2, &host2)
        } else {
            None
        };
        let mut from = &list.here;
        let mut shown = rows(&app2, &caller2, &host2, from);
        if shown.is_empty() {
            from = &list.unrouted;
            shown = rows(&app2, &caller2, &host2, from);
        }
        let mirrors = mirror_lines(&app2, &caller2, &host2, from);
        // Lane k (P12a): the server's brand; where a pasted link to the
        // host's root goes.
        let brand = crate::ops::brand::Brand::read(&app2.db);
        let listeners = crate::ops::listeners::list(&app2.db).unwrap_or_default();
        let console = crate::ops::cli_dl::console_url(&app2);
        let at = format!(
            "{}://{host2}/",
            page_scheme(&listeners, console.as_deref(), &host2)
        );
        (shown, mirrors, page, (brand, at))
    })
    .await;
    let Ok((rows, mirrors, page, (brand, at))) = built else {
        return crate::serving::status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let og = root.then(|| (brand.clone(), at));
    let body = html(host, raw_path, &rows, &mirrors, page.as_ref(), &brand, og);
    let len = body.len();
    let mut r = (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, crate::serving::LISTING_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        if head {
            Body::empty()
        } else {
            Body::from(body)
        },
    )
        .into_response();
    r.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    // Made per request, of what the repositories are now.
    pkgpod_proto::cache::set(
        r.headers_mut(),
        pkgpod_proto::cache::Class::Index,
        StatusCode::OK,
    );
    // The list is of what the caller may read: another caller asking
    // for the same URL gets another one, so a cache in between keeps
    // it for no one else, whoever asked.
    crate::serving::private(&mut r);
    r
}

fn esc(s: &str) -> String {
    crate::serving::html(s)
}

/// A mirror of a host page's table: its line, and whether its tree has
/// trace files (`project/trace/`, a deb mirror's) to link to.
struct MirrorRow {
    line: crate::console::MirrorStatus,
    trace: bool,
}

/// The mirrors of `list` (what the page lists) that the caller may
/// read, as lines of the page's table, their times in UTC.
fn mirror_lines(
    app: &App,
    caller: &Caller,
    host: &str,
    list: &[(String, String)],
) -> Vec<MirrorRow> {
    crate::serving::mirrors::rows(app, caller, host, list)
        .iter()
        .filter_map(|m| {
            let s = app.served(&m.name).ok()?;
            let trace = s.repo.format == "deb" && s.repo.tree_dir().join("project/trace").is_dir();
            Some(MirrorRow {
                line: crate::console::mirror_line(app, m, &s.repo, utc),
                trace,
            })
        })
        .collect()
}

/// Unix seconds as the page writes a time: UTC, to the minute.
fn utc(t: Option<i64>) -> String {
    t.and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// A repository's name, linked to its tree when it has one to browse.
fn name_of(r: &Row) -> String {
    if r.href.is_empty() {
        format!("<span class=\"name\">{}</span>", esc(&r.name))
    } else {
        format!(
            "<a class=\"name\" href=\"{}\">{}</a>",
            esc(&r.href),
            esc(&r.name)
        )
    }
}

/// A repository's tag of how it is read, when it is not public.
fn vis_of(r: &Row) -> String {
    if r.visibility.is_public() {
        String::new()
    } else {
        format!(" <span class=\"tag\">{}</span>", r.visibility)
    }
}

/// How to install from a repository, folded.
fn uses_of(r: &Row) -> String {
    let uses: String = r
        .uses
        .iter()
        .map(|(l, t)| {
            format!(
                "<div class=\"use\"><span>{}</span><pre>{}</pre></div>",
                esc(l),
                esc(t)
            )
        })
        .collect();
    if uses.is_empty() {
        String::new()
    } else {
        format!("<details><summary>How to install</summary>{uses}</details>")
    }
}

/// A repository of the list: what it is, how it stands, how to use it.
fn article(r: &Row) -> String {
    format!(
        "<article class=\"repo\"><div class=\"top\">{name} \
         <span class=\"tag\">{format}{kind}</span>{vis} <span class=\"state{good}\">{state}</span></div>\
         {desc}{uses}</article>\n",
        name = name_of(r),
        format = esc(&r.format),
        kind = if r.kind == "hosted" {
            String::new()
        } else {
            format!(" {}", esc(&r.kind))
        },
        vis = vis_of(r),
        good = match r.good {
            Some(true) => " ok",
            Some(false) => " bad",
            None => "",
        },
        state = esc(&r.state),
        desc = if r.description.is_empty() {
            String::new()
        } else {
            format!("<p class=\"desc\">{}</p>", esc(&r.description))
        },
        uses = uses_of(r),
    )
}

/// A mirror's row of the Mirrors table: what it holds, its last sync,
/// its last good one, how far its upstream is ahead, its next run, its
/// size, its upstream (its host name alone to who may not write it).
fn mirror_tr(r: &Row, m: &crate::console::MirrorStatus) -> String {
    let meta = |s: &str| {
        if s.is_empty() {
            String::new()
        } else {
            format!("<div class=\"meta\">{}</div>", esc(s))
        }
    };
    let detail = [m.detail.as_str(), r.description.as_str()]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" · ");
    format!(
        "<tr><td class=\"mirror\">{name} <span class=\"tag\">{format}</span>{vis}{detail}{uses}</td>\
         <td><span class=\"state{state}\">{status}</span>{note}</td>\
         <td class=\"nowrap\">{last}</td>\
         <td>{behind}</td>\
         <td class=\"nowrap meta\">{next}</td>\
         <td class=\"num\">{size}</td>\
         <td class=\"mono up\">{upstream}</td></tr>\n",
        name = name_of(r),
        format = esc(&m.format_title),
        vis = vis_of(r),
        detail = meta(&detail),
        uses = uses_of(r),
        state = if m.state.is_empty() {
            String::new()
        } else {
            format!(" {}", m.state)
        },
        status = esc(&m.status),
        note = meta(&m.note),
        last = esc(&m.last_good),
        behind = if m.lag.is_empty() {
            format!("<span class=\"meta\">{}</span>", esc(&m.behind))
        } else {
            format!("<span class=\"lag {}\">{}</span>", m.lag, esc(&m.behind))
        },
        next = esc(&m.next),
        size = esc(&m.size),
        upstream = if m.upstream.is_empty() {
            "—".to_string()
        } else {
            esc(&m.upstream)
        },
    )
}

/// The Mirrors card: a row for each mirror, and below them what the
/// lag's colours say, the status JSON and the trace files.
fn mirror_card(mirrors: &[(&Row, &MirrorRow)]) -> String {
    let trs: String = mirrors.iter().map(|(r, m)| mirror_tr(r, &m.line)).collect();
    let traces: Vec<String> = mirrors
        .iter()
        .filter(|(r, m)| m.trace && !r.href.is_empty())
        .map(|(r, _)| {
            format!(
                "<a class=\"mono\" href=\"{h}project/trace/\">{n}/project/trace/</a>",
                h = esc(&r.href),
                n = esc(&r.name)
            )
        })
        .collect();
    format!(
        "<section class=\"card\"><div class=\"card-head\"><h2>Mirrors</h2>\
         <a class=\"meta\" href=\"/.well-known/pkgpod/mirrors.json\">mirrors.json</a></div>\n\
         <div class=\"table-wrap\"><table class=\"mirrors\"><thead><tr><th>Mirror</th><th>Status</th>\
         <th>Last good sync</th><th>Behind upstream</th><th>Next sync</th><th class=\"num\">Size</th>\
         <th>Upstream</th></tr></thead><tbody>\n{trs}</tbody></table></div>\n\
         <div class=\"card-foot\">Behind upstream, as the hourly lag watch last found: \
         <span class=\"lag ok\">in step</span> with its archive, \
         <span class=\"lag warn\">behind</span> it, \
         <span class=\"lag bad\">behind</span> it longer than the mirror's alert. \
         Times are UTC.{traces}</div></section>\n",
        traces = if traces.is_empty() {
            String::new()
        } else {
            format!(" Trace files: {}.", traces.join(", "))
        },
    )
}

fn html(
    host: &str,
    raw_path: &str,
    rows: &[Row],
    mirrors: &[MirrorRow],
    page: Option<&Page>,
    // Lane k (P12a): the server's brand; at the host's root, where a
    // pasted link to it goes.
    brand: &crate::ops::brand::Brand,
    og: Option<(crate::ops::brand::Brand, String)>,
) -> String {
    let shown = String::from_utf8_lossy(&crate::serving::percent_decode(raw_path)).into_owned();
    let name = crate::routes::host_name(host);
    let title = page
        .map(|p| p.title.as_str())
        .filter(|t| !t.is_empty())
        .map(String::from)
        .or_else(|| (brand.named && shown == "/").then(|| brand.name.clone()))
        .unwrap_or_else(|| {
            if shown == "/" {
                name.to_string()
            } else {
                format!("{name}{shown}")
            }
        });
    let note = |md: Option<&str>, class: &str| {
        md.filter(|m| !m.trim().is_empty())
            .map(|m| {
                format!(
                    "<section class=\"note {class}\">{}</section>",
                    crate::ops::notes::render(m)
                )
            })
            .unwrap_or_default()
    };
    // The mirrors in a table of how they stand, the rest listed below.
    let mirror_of = |r: &Row| {
        mirrors
            .iter()
            .find(|m| r.kind == "mirror" && m.line.name == r.name)
    };
    let table: Vec<(&Row, &MirrorRow)> = rows
        .iter()
        .filter_map(|r| mirror_of(r).map(|m| (r, m)))
        .collect();
    let others: Vec<&Row> = rows.iter().filter(|r| mirror_of(r).is_none()).collect();
    let mut list: String = others.iter().map(|r| article(r)).collect();
    if rows.is_empty() {
        list.push_str("<p class=\"empty\">Nothing here you may read.</p>");
    }
    let listed = if table.is_empty() {
        format!(
            "<section class=\"card\"><div class=\"card-head\"><h2>Repositories</h2></div>\n{list}</section>"
        )
    } else if others.is_empty() {
        mirror_card(&table)
    } else {
        format!(
            "{}<section class=\"card\"><div class=\"card-head\"><h2>Also on this server</h2></div>\n{list}</section>",
            mirror_card(&table)
        )
    };
    let bar = format!(
        "{}<span class=\"site\">{}</span><span class=\"where\">{}</span>",
        crate::console::bar_logo(brand),
        esc(&title),
        esc(&format!("{name}{shown}")),
    );
    let body = format!(
        "<div><h1>{title}</h1><p class=\"meta\">{n} repositor{ies}</p></div>\n{head}{listed}{foot}\n",
        title = esc(&title),
        n = rows.len(),
        ies = if rows.len() == 1 { "y" } else { "ies" },
        head = note(page.map(|p| p.header.as_str()), "head"),
        foot = note(page.map(|p| p.footer.as_str()), "foot"),
    );
    // Lane k (P12a): no repository's name in what a pasted link shows.
    let og = og.map(|(b, url)| crate::console::Og {
        title: title.clone(),
        description: format!("Package repositories on {name}, served by {}.", b.name),
        url,
    });
    crate::console::frame_as(brand, og.as_ref(), &title, &bar, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::User;
    use crate::serving::proxy::tests::app;

    /// A host no address names is reached over https behind a proxy as
    /// the console is (console_url's scheme, at the same port or none);
    /// as its listener serves it where one takes its port itself, or
    /// where the console is elsewhere or not said.
    #[test]
    fn hosts_a_page_host_is_reached_as_the_console_is() {
        let l = |addr: &str, tls: bool| crate::ops::listeners::Listener {
            name: "x".into(),
            addr: addr.into(),
            cert: if tls { "c".into() } else { String::new() },
            key: String::new(),
            enabled: true,
        };
        let behind = [l("127.0.0.1:8091", false)];
        let tls = Some("https://pod.example.org");
        assert_eq!(page_scheme(&behind, tls, "pkg.example.org"), "https");
        assert_eq!(page_scheme(&behind, None, "pkg.example.org"), "http");
        let plain = Some("http://pod.example.org");
        assert_eq!(page_scheme(&behind, plain, "pkg.example.org"), "http");
        // Another port than the console's: its listener's.
        assert_eq!(page_scheme(&behind, tls, "pkg.example.org:8091"), "http");
        let at = Some("https://pod.example.org:8443");
        assert_eq!(page_scheme(&behind, at, "pkg.example.org:8443"), "https");
        assert_eq!(page_scheme(&behind, at, "pkg.example.org"), "http");
        // A listener takes its port itself: as it serves it.
        let open = [l("0.0.0.0:443", true)];
        assert_eq!(page_scheme(&open, plain, "pkg.example.org"), "https");
        let open = [l("[::]:80", false)];
        assert_eq!(page_scheme(&open, tls, "pkg.example.org"), "http");
        let open = [l("192.0.2.7:8443", true)];
        assert_eq!(page_scheme(&open, None, "pkg.example.org:8443"), "https");
    }

    fn repo(app: &App, name: &str, format: &str, kind: Kind, settings: Value) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind,
            storage: None,
            settings,
        };
        app.engine.create_repo(n, "test").unwrap()
    }

    /// The How to install of `name`'s row.
    fn uses<'a>(rows: &'a [Row], name: &str) -> &'a [(String, String)] {
        &rows
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no {name} row"))
            .uses
    }

    fn text<'a>(uses: &'a [(String, String)], label: &str) -> &'a str {
        uses.iter()
            .find(|(l, _)| l == label)
            .map(|(_, t)| t.as_str())
            .unwrap_or_else(|| panic!("no {label:?} line in {uses:#?}"))
    }

    /// Every format's repositories of each kind but a mirror (whose
    /// usage names a token only when it is private): hosted, proxy and
    /// group, named `<format>-<kind><tail>`, as (path segment, name).
    fn of_every_kind(app: &App, tail: &str, public: bool) -> Vec<(String, String)> {
        let mut names = Vec::new();
        for f in crate::registry::get().formats() {
            let id = f.id();
            let mut made = |kind: Kind, mut settings: Value| {
                let name = format!("{id}-{}{tail}", kind.as_str());
                settings["visibility"] = json!(if public { "public" } else { "private" });
                repo(app, &name, id, kind, settings);
                names.push(name.clone());
                name
            };
            let mut members = Vec::new();
            if f.kinds().contains(&Kind::Hosted) {
                members.push(made(Kind::Hosted, json!({})));
            }
            if f.proxy() {
                members.push(made(
                    Kind::Proxy,
                    json!({"upstream": "http://127.0.0.1:9/"}),
                ));
            }
            if f.groups() && !members.is_empty() {
                made(Kind::Group, json!({ "members": members }));
            }
        }
        names.into_iter().map(|n| (n.clone(), n)).collect()
    }

    /// A public repository's readers need no token: its How to install on a
    /// host page has no line that asks for one, in either spelling of
    /// the placeholder, nor what is left of such an instruction (a
    /// login that is given a token, Maven's <server> entry, Terraform's
    /// credentials block), whatever its format and kind. A private
    /// repository is not listed to one who may not read it; to one who
    /// may, its row keeps its token lines.
    #[test]
    fn a_public_repository_s_host_usage_asks_for_no_token() {
        let (_d, app) = app();
        let public = of_every_kind(&app, "", true);
        let private = of_every_kind(&app, "-priv", false);
        let list: Vec<(String, String)> = public.iter().chain(&private).cloned().collect();
        let anon = rows(&app, &Caller::anonymous(), "pkg.example.org", &list);
        let mut names: Vec<&str> = public.iter().map(|(_, n)| n.as_str()).collect();
        names.sort();
        assert_eq!(
            anon.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            names,
            "the private ones are not listed"
        );
        let mut asks = Vec::new();
        for r in &anon {
            for (l, t) in &r.uses {
                for line in t.lines() {
                    let w = line.to_ascii_lowercase();
                    if ["token", "password", "login", "credential"]
                        .iter()
                        .any(|x| w.contains(x))
                    {
                        asks.push(format!("{}: {l}: {line}", r.name));
                    }
                }
            }
        }
        assert!(asks.is_empty(), "for a token:\n{}", asks.join("\n"));
        let labels = |name: &str| -> Vec<&str> {
            uses(&anon, name).iter().map(|(l, _)| l.as_str()).collect()
        };
        // Nothing is left of a use that was only for the token.
        for (name, label) in [
            ("maven-hosted", "~/.m2/settings.xml"),
            ("maven-proxy", "~/.m2/settings.xml"),
            ("terraform-hosted", "~/.terraformrc (or TF_CLI_CONFIG_FILE)"),
            ("cargo-hosted", "Token"),
            ("cargo-proxy", "Token"),
            ("cargo-group", "Token"),
            ("pub-hosted", "Log in"),
        ] {
            assert!(!labels(name).contains(&label), "{name}: {label}");
        }
        // A group's settings.xml is its mirror, whole.
        let xml = text(uses(&anon, "maven-group"), "~/.m2/settings.xml");
        assert!(
            xml.starts_with("<settings>\n  <mirrors>\n    <mirror>\n      <id>maven-group</id>\n")
                && xml.ends_with("    </mirror>\n  </mirrors>\n</settings>")
                && !xml.contains("<server"),
            "{xml}"
        );
        // What else a reader is told stays.
        let gradle = text(uses(&anon, "maven-hosted"), "Gradle");
        assert!(
            gradle.starts_with("repositories {\n    maven {\n        url = uri(\"")
                && gradle.ends_with("\")\n    }\n}"),
            "{gradle}"
        );
        let admin = Caller {
            user: Some(User {
                id: 1,
                name: "admin".into(),
                admin: true,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let all = rows(&app, &admin, "pkg.example.org", &list);
        assert_eq!(all.len(), list.len(), "an admin is shown every one");
        let xml = text(uses(&all, "maven-hosted-priv"), "~/.m2/settings.xml");
        assert!(
            xml.contains(
                "    <server><id>maven-hosted-priv</id><username>token</username><password>&lt;token&gt;</password></server>\n"
            ),
            "{xml}"
        );
        let login = text(uses(&all, "cargo-hosted-priv"), "Token");
        assert!(
            login.starts_with("echo <token> | cargo login --registry cargo-hosted-priv\n"),
            "{login}"
        );
    }

    /// A host page tags a repository that is not public with how it is
    /// read, a group as its least open member, and lists an internal one
    /// to a user, with the line on logging in, not to an anonymous
    /// caller.
    #[test]
    fn visibility_surface_host_index_tags_what_is_not_public() {
        let (_d, app) = app();
        for (name, vis) in [
            ("hello", "public"),
            ("acme", "internal"),
            ("tools", "private"),
        ] {
            repo(
                &app,
                name,
                "files",
                Kind::Hosted,
                json!({"visibility": vis}),
            );
        }
        let g = json!({"members": ["hello", "acme"], "visibility": "public"});
        repo(&app, "pkgs", "files", Kind::Group, g);
        let list: Vec<(String, String)> = ["hello", "acme", "tools", "pkgs"]
            .iter()
            .map(|n| (n.to_string(), n.to_string()))
            .collect();
        let anon = rows(&app, &Caller::anonymous(), "pkg.example.org", &list);
        let names: Vec<&str> = anon.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["hello"]);
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth
            .grant("tools", "user:dev", crate::auth::Role::Read)
            .unwrap();
        let dev = Caller {
            user: Some(dev),
            scope: None,
        };
        let all = rows(&app, &dev, "pkg.example.org", &list);
        let page = html(
            "pkg.example.org",
            "/",
            &all,
            &[],
            None,
            &Default::default(),
            None,
        );
        for (name, tag) in [
            ("hello", None),
            ("acme", Some("internal")),
            ("tools", Some("private")),
            ("pkgs", Some("internal")),
        ] {
            let at = page
                .find(&format!(">{name}<"))
                .unwrap_or_else(|| panic!("{name}"));
            let top = &page[at..at + page[at..].find("</div>").unwrap()];
            let tags: Vec<&str> = top
                .split("<span class=\"tag\">")
                .skip(1)
                .map(|t| &t[..t.find('<').unwrap()])
                .collect();
            let kind = if name == "pkgs" {
                "Files group"
            } else {
                "Files"
            };
            let want: Vec<&str> = [Some(kind), tag].into_iter().flatten().collect();
            assert_eq!(tags, want, "{name}: {top}");
            let login = uses(&all, name)
                .iter()
                .any(|(l, _)| l == "Log in (internal)");
            assert_eq!(login, tag == Some("internal"), "{name}");
        }
    }

    /// A HEAD of a host's page says the length of the GET's, its notes
    /// and all, and sends none of it.
    #[tokio::test]
    async fn a_host_index_head_says_the_get_length() {
        let (_d, app) = app();
        repo(
            &app,
            "tools",
            "files",
            Kind::Hosted,
            json!({"visibility": "public"}),
        );
        repo(
            &app,
            "crates",
            "cargo",
            Kind::Hosted,
            json!({"visibility": "public"}),
        );
        put(
            &app,
            "pkg.example.org",
            Some("Acme packages".into()),
            Some("# Hello\n\nThe *team's* builds.\n".into()),
            Some("Kept by ops.".into()),
            "test",
        )
        .unwrap();
        let list = || crate::routes::Listing {
            here: Vec::new(),
            unrouted: ["crates", "tools"]
                .iter()
                .map(|n| (n.to_string(), n.to_string()))
                .collect(),
        };
        let anon = Caller::anonymous();
        let get = index(&app, &anon, "pkg.example.org", "/", list(), false).await;
        assert_eq!(get.status(), StatusCode::OK);
        let page = axum::body::to_bytes(get.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            std::str::from_utf8(&page)
                .unwrap()
                .contains("<h1>Acme packages</h1>"),
            "the page's notes"
        );
        let head = index(&app, &anon, "pkg.example.org", "/", list(), true).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers()
                .get(header::CONTENT_LENGTH)
                .map(|v| v.to_str().unwrap().to_string()),
            Some(page.len().to_string()),
            "HEAD: the GET's length"
        );
        assert_eq!(
            head.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let body = axum::body::to_bytes(head.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(body.is_empty(), "HEAD: no body");
    }
}
