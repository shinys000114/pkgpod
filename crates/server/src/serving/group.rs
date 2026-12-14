// SPDX-License-Identifier: AGPL-3.0-only

//! Group repositories: one address that reads other repositories of its
//! format (its members) in order, and holds nothing itself.
//!
//! For each package, the first member that has it answers alone: its
//! versions are not merged with a later member's, so a package of the
//! same name further down (a public registry's, through a proxy cache)
//! never adds to or outranks it. Which member that is, is one rule
//! ([`pkgpod_proto::group`]): a name the group blocks answers nothing,
//! and one it holds (a hosted member has held it, or a member that left
//! it did) or reserves never comes from a proxy unless it releases it;
//! then no proxy is asked, so its upstream is not either. Nor is one
//! asked for a name above a package a hosted member has, which no
//! member has itself ([`GroupRules::above`]: go's `example.com/acme`
//! of a module `example.com/acme/tool`): the group has it not. What
//! names no package (a file of a files repository) comes from the first
//! member that has it, a files group's patterns read of its path; directory
//! listings, pypi's project list and npm's and cargo's search show the
//! entries of the members they ask (hosted and mirror members, and a
//! files proxy's upstream listing), the first one's for a name and
//! none for a blocked one, and say how many of those could not be read. Where the member asked could
//! not answer (a proxy whose upstream fails, a member answering 5xx),
//! the group answers 502 in its own words, which name neither the
//! member nor its upstream.
//!
//! A group is read through: its readers read every member through it,
//! and downloads count on the member. It is as open as the least open
//! of it and every member it lists (`crate::serving::visibility`): a
//! public group with an internal member is read as an internal one,
//! with a private one as a private one, so its address answers every
//! caller who may read it alike.
//!
//! Publishing goes to a member: to its deploy member through the group
//! where it has one (`from_write`), with the caller's own rights
//! there and guarded as written through the group; else a write to the
//! group is refused, read through.
//!
//! A hosted member listed `name@label` is pinned at that label: the
//! group reads it as of the version the label names, the label read
//! again as each request is answered, so moving the label moves the
//! group (`members`). A label it has not (none can be removed while
//! pinned; a dump may lack one) leaves the member unread, never read as
//! of its current version. So is a mirror that keeps its syncs as
//! versions: its label's version is read from its store, at the label's
//! address, never from its received tree (`mirror_pin`); one that no
//! longer keeps them is unread.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::group::member_repo;
use pkgpod_engine::{Format, Kind};
use pkgpod_proto::Visibility;
use pkgpod_proto::cache::{self, Class};
use pkgpod_proto::group::{Choice, Member, Policy, Probe, Sought, Step, choose};
use pkgpod_proto::rules::{GroupAsk, GroupRules, Own};
use serde_json::Value;

use crate::auth::Role;
use crate::serving::proxy::Has;
use crate::serving::{At, ListEntry};
use crate::{App, Served};

/// What a request through a group asks for.
#[derive(Debug, PartialEq)]
enum Ask {
    /// Answered by the first member that has this state-tree directory;
    /// one that then fails it (5xx) is answered with the group's own 502.
    Name(String),
    /// By the first member that answers it (not with 404); one that
    /// fails it (5xx) is answered with the group's own 502.
    First,
    /// The group's own note: the address of a format whose clients are
    /// told there how to read through it (npm, pypi, cargo, go).
    Note,
    /// The group's own document, as its format's rules make it
    /// (cargo's index/config.json), asked of no member.
    Own,
    /// A directory listing: the entries of the members it asks.
    Listing,
    /// The address without its slash: the redirect to the listing.
    Slash,
    /// The format's list of packages (pypi's projects): the members'
    /// directories there, merged, as the format's rules answer them.
    Packages,
    /// npm's or cargo's search: the hits of the members it asks.
    Search,
    /// Not through a group (a member's label).
    Nothing,
}

impl From<GroupAsk> for Ask {
    fn from(a: GroupAsk) -> Ask {
        match a {
            GroupAsk::Name(key) => Ask::Name(key),
            GroupAsk::First => Ask::First,
            GroupAsk::Note => Ask::Note,
            GroupAsk::Listing => Ask::Listing,
            GroupAsk::Packages => Ask::Packages,
            GroupAsk::Slash => Ask::Slash,
            GroupAsk::Own => Ask::Own,
            GroupAsk::Search => Ask::Search,
            GroupAsk::Nothing => Ask::Nothing,
        }
    }
}

/// The rules format `format` gives for its groups: none where this
/// module serves none of its groups.
fn rules(format: &str) -> Option<&'static dyn GroupRules> {
    crate::registry::get().group_rules(format)
}

/// The members a caller reads through the group, in the order it asks
/// them ([`pkgpod_engine::read_members`]): every one there, of its
/// format and not a group, hosted and mirror ones before proxies, the
/// same to whoever may read the group (with a read the group grants:
/// see [`from`]). One pinned at a label is served as of the version the
/// label names now, as its current one; without that label, not at all.
fn members(app: &App, at: &At) -> Vec<Served> {
    pkgpod_engine::read_members(&at.served.repo, |m, l| pinned(app, m, l), |s| &s.repo)
}

/// Member `m` as a group reads it: pinned at its label `label` (none:
/// as it is), the version that label names as its current one; `None`
/// where it is not there or has no such label (a label alone, not a
/// version's number, which [`App::labelled`] would take too), or is a
/// mirror that no longer keeps its syncs as versions (whose `@` is a
/// name of its tree again).
pub(crate) fn pinned(app: &App, m: &str, label: Option<&str>) -> Option<Served> {
    let mut s = app.served(m).ok()?;
    if let Some(l) = label {
        if s.repo.kind == Kind::Mirror && !s.repo.versioned_mirror() {
            return None;
        }
        let v = app.labelled(m, l).ok()?;
        if !v.labels.iter().any(|x| x == l) {
            return None;
        }
        s.current = Some(v);
    }
    Some(s)
}

/// Whether caller `c` may see that `m` is a member of group `g` (an
/// entry of its list: one pinned at a label, `name@label`, is seen with
/// its label): the group's admins may (they change the list, which a
/// save sends whole), and so may whoever may read the repository by
/// itself. Anyone else is told only how many members there are. Every
/// place that names a group's members to a caller asks this (see
/// [`shown_members`], [`shown_of`]): the host index, the API's
/// repository, the console's group pages and the group's Activity tab.
pub(crate) fn sees_member(
    app: &App,
    c: &crate::auth::Caller,
    g: &pkgpod_engine::RepoInfo,
    m: &str,
) -> bool {
    crate::serving::role(app, c, g) == Some(Role::Admin)
        || app
            .served(member_repo(m))
            .is_ok_and(|s| crate::serving::role(app, c, &s.repo).is_some())
}

/// The members of group `g` that caller `c` sees ([`sees_member`]), in
/// the group's order, and how many others it lists.
pub(crate) fn shown_members(
    app: &App,
    c: &crate::auth::Caller,
    g: &pkgpod_engine::RepoInfo,
) -> (Vec<String>, usize) {
    shown_of(app, c, g, g.setting_list("members"))
}

/// Of `names`, members of group `g` as its settings or a change to them
/// name them, those caller `c` sees ([`sees_member`]), in order, and
/// how many others there are.
pub(crate) fn shown_of(
    app: &App,
    c: &crate::auth::Caller,
    g: &pkgpod_engine::RepoInfo,
    names: Vec<String>,
) -> (Vec<String>, usize) {
    let n = names.len();
    let shown: Vec<String> = names
        .into_iter()
        .filter(|m| sees_member(app, c, g, m))
        .collect();
    let hidden = n - shown.len();
    (shown, hidden)
}

/// A group's settings of names: what it reserves, blocks and releases.
/// Only its admins see their values (they save the settings form, which
/// sends them whole), as they see every member's name: they say what a
/// team keeps to itself. Every other reader is told how many each holds
/// ([`name_rules_count`]).
pub(crate) const NAME_RULES: [&str; 3] = ["reserve", "block", "release"];

/// Whether caller `c` sees the values of repository `r`'s
/// [`NAME_RULES`]: a group's admins do; a repository of another kind
/// has none.
pub(crate) fn sees_name_rules(
    app: &App,
    c: &crate::auth::Caller,
    r: &pkgpod_engine::RepoInfo,
) -> bool {
    r.kind != Kind::Group || crate::serving::role(app, c, r) == Some(Role::Admin)
}

/// How many patterns or names a value of one of [`NAME_RULES`] holds: a
/// list, or text the engine splits.
pub(crate) fn name_rules_count(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).count(),
        Value::String(t) => pkgpod_engine::settings::list_items(t).len(),
        _ => 0,
    }
}

/// [`shown_members`] in words: their names ("hello, acme"), then how
/// many others there are ("hello and 1 other member"), or how many
/// members when it names none ("2 members"); for no members, nothing.
pub(crate) fn members_words(shown: &[String], hidden: usize) -> String {
    let s = if hidden == 1 { "" } else { "s" };
    match (shown.is_empty(), hidden) {
        (_, 0) => shown.join(", "),
        (true, n) => format!("{n} member{s}"),
        (false, n) => format!("{} and {n} other member{s}", shown.join(", ")),
    }
}

/// The label group `g` pins member `m` at where `m` is a mirror (its
/// entry `name@label`): that label's version is read from its store,
/// at the label's address; its received tree is its current files
/// alone. None for another member, read as it serves itself.
fn mirror_pin(g: &pkgpod_engine::RepoInfo, m: &Served) -> Option<String> {
    if m.repo.kind != Kind::Mirror {
        return None;
    }
    g.setting_list("members")
        .iter()
        .find_map(|e| match pkgpod_engine::group::member_entry(e) {
            (name, Some(label)) if name == m.repo.name => Some(label.to_string()),
            _ => None,
        })
}

/// The entries of directory `rel` of member `m` as group `g` reads it:
/// a mirror it pins, of the version its label names (that version's
/// tree, its links followed, as at the label's address); another as
/// it lists itself ([`crate::serving::dir_entries`]).
fn entries_of(
    app: &App,
    g: &pkgpod_engine::RepoInfo,
    m: &Served,
    rel: &[String],
) -> std::result::Result<Option<Vec<ListEntry>>, String> {
    if mirror_pin(g, m).is_none() {
        return crate::serving::dir_entries(app, m, rel);
    }
    let Some(v) = &m.current else {
        return Ok(None);
    };
    let (objects, root) = (app.engine.objects(), v.served());
    let found =
        |path: &str| crate::serving::resolve_links(objects, &root, path).map_err(|e| e.to_string());
    let Some(pkgpod_engine::Entry::Dir { id }) = found(&rel.join("/"))? else {
        return Ok(None);
    };
    let t = objects.get(&id).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (name, e) in t.iter() {
        let e = match e {
            pkgpod_engine::Entry::Ref { target } => match found(target)? {
                Some(e) => e,
                None => continue,
            },
            e => e.clone(),
        };
        out.push(match e {
            pkgpod_engine::Entry::Dir { .. } => ListEntry {
                name: name.clone(),
                dir: true,
                size: Some(0),
                modified: None,
            },
            pkgpod_engine::Entry::Blob { size, meta, .. } => ListEntry {
                name: name.clone(),
                dir: false,
                size: Some(size),
                modified: meta.get("mtime").and_then(Value::as_i64).map(|t| {
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(t.max(0) as u64)
                }),
            },
            _ => continue,
        });
    }
    Ok(Some(out))
}

/// Whether a member has the package at state-tree directory `key`; a
/// mirror the group pins (`pinned`), in the version its label names.
fn has(app: &App, m: &Served, key: &str, pinned: bool) -> bool {
    if m.repo.kind == Kind::Mirror && pinned {
        return m.current.as_ref().is_some_and(|v| {
            matches!(
                crate::serving::resolve_links(app.engine.objects(), &v.served(), key),
                Ok(Some(pkgpod_engine::Entry::Dir { .. }))
            )
        });
    }
    if m.repo.kind == Kind::Mirror {
        return m.repo.tree_dir().join(key).is_dir();
    }
    // Where the directory alone does not say it, the file or directory
    // its format's rules name does (Maven's metadata: com/acme/tools may
    // be only the way to com.acme.tools:x; go's <module>/@v: a module's
    // path may be only the way to a module nested in it, which makes it
    // a path above that one: see GroupRules::above).
    if let Some(file) = rules(&m.repo.format).and_then(|x| x.name_file(key)) {
        return m.current.as_ref().is_some_and(|v| {
            matches!(
                app.engine.objects().resolve(&v.served(), &file),
                Ok(Some(
                    pkgpod_engine::Entry::Blob { .. } | pkgpod_engine::Entry::Dir { .. }
                ))
            )
        });
    }
    has_dir(app, m, key)
}

/// Whether hosted member `m`'s current version has directory `dir` in
/// its state tree; where that cannot be read, it has not.
fn has_dir(app: &App, m: &Served, dir: &str) -> bool {
    m.current.as_ref().is_some_and(|v| {
        matches!(
            app.engine.objects().resolve(&v.root, dir),
            Ok(Some(pkgpod_engine::Entry::Dir { .. }))
        )
    })
}

/// Whether a hosted member of `ms` has one of directories `dirs` in its
/// tree: those of the packages a name lies inside
/// ([`GroupRules::enclosing`]), or those that say it lies above some
/// ([`GroupRules::above`]). Where that cannot be read, none has, as a
/// member whose tree cannot be read has no package ([`has`]).
async fn hosted_has_dir(app: &Arc<App>, ms: &[Served], dirs: Vec<String>) -> bool {
    let hosted: Vec<Served> = ms
        .iter()
        .filter(|m| m.repo.kind == Kind::Hosted)
        .cloned()
        .collect();
    if dirs.is_empty() || hosted.is_empty() {
        return false;
    }
    let app2 = app.clone();
    pkgpod_proto::client::spawn_blocking(move || {
        hosted
            .iter()
            .any(|m| dirs.iter().any(|d| has_dir(&app2, m, d)))
    })
    .await
    .unwrap_or(false)
}

/// The request again, for one member (reads have no body).
#[derive(Clone)]
struct Again {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    /// Asks a hosted files member for a file its tree has alone, none
    /// of the answers it makes where none is
    /// ([`crate::serving::history::FilesOnly`]).
    files_only: bool,
}

impl Again {
    fn of(req: &Request) -> Again {
        Again {
            method: req.method().clone(),
            uri: req.uri().clone(),
            version: req.version(),
            headers: req.headers().clone(),
            files_only: false,
        }
    }

    fn request(&self) -> Request {
        let mut r = Request::new(Body::empty());
        *r.method_mut() = self.method.clone();
        *r.uri_mut() = self.uri.clone();
        *r.version_mut() = self.version;
        *r.headers_mut() = self.headers.clone();
        if self.files_only {
            r.extensions_mut()
                .insert(crate::serving::history::FilesOnly);
        }
        r
    }
}

/// Asks member `m` as the group's reader; a mirror the group pins, at
/// its label's address ([`mirror_pin`]), where it serves that version.
async fn from(app: &Arc<App>, at: &At, m: Served, again: &Again) -> Response {
    let mut rel = at.rel.clone();
    if let Some(label) = mirror_pin(&at.served.repo, &m) {
        rel.insert(0, format!("@{label}"));
    }
    let sub = At {
        version: m.current.clone(),
        label: None,
        served: m,
        role: Some(Role::Read),
        caller: at.caller.clone(),
        rel,
        base: at.base.clone(),
        route: at.route.clone(),
        host: at.host.clone(),
        raw_path: at.raw_path.clone(),
        via: None,
    };
    crate::serving::serve_repo(app.clone(), sub, again.request()).await
}

/// A write to group `at` that its gate refuses as read through, to a
/// caller who may read the group (`refused`, that answer; an anonymous
/// caller is asked to log in before): relayed into the group's deploy
/// member D ([`pkgpod_engine::Engine::deploy_of`]), the request as it
/// came (its body streamed) at the group's address (its base, route
/// and host), where D's own route takes it as a write. D's protocol
/// then decides, with the caller's own role on D, never one the group
/// gives (a grant or a token's scope on the group is none on D): a
/// label's path is not found first (the group has no labels, and D's
/// take no writes); a caller who may not write D is refused 403 with
/// the token line that writes through the group. What it writes is
/// guarded as written through the group ([`At::via`]). Without a deploy
/// member, or where D takes the request as no write, it is refused as
/// it was.
pub(crate) async fn from_write(app: Arc<App>, at: At, req: Request, refused: Response) -> Response {
    let g = at.served.repo.clone();
    let (app2, g2, c2) = (app.clone(), g.clone(), at.caller.clone());
    let found = pkgpod_proto::client::spawn_blocking(move || {
        let d = app2.engine.deploy_of(&g2)?;
        let d = app2.served(&d.name).ok().filter(|s| s.repo.id == d.id)?;
        let role = crate::serving::role(&app2, &c2, &d.repo);
        Some((d, role))
    })
    .await
    .ok()
    .flatten();
    let Some((d, role)) = found else {
        return crate::serving::drained(req, refused).await;
    };
    let (_, route) = crate::serving::routed(app.registry, &d.repo, req.method(), &at.rel);
    if !route.need.writes() {
        return crate::serving::drained(req, refused).await;
    }
    if route.label == pkgpod_proto::route::Label::Leading
        && at.rel.first().is_some_and(|f| f.starts_with('@'))
    {
        return crate::serving::drained(req, crate::serving::not_found_in(&app, &g)).await;
    }
    let may = role.map(pkgpod_proto::Role::from);
    if may.is_none_or(|r| r < route.need.right) {
        let r = deploy_refused(&g, &d.repo.name);
        return crate::serving::drained(req, r).await;
    }
    let sub = At {
        version: d.current.clone(),
        label: None,
        served: d,
        role,
        caller: at.caller,
        rel: at.rel,
        base: at.base,
        route: at.route,
        host: at.host,
        raw_path: at.raw_path,
        via: Some(g),
    };
    Box::pin(crate::serving::serve_repo(app, sub, req)).await
}

/// The token line that writes through group `g` to its deploy member
/// `d`: a token that may write and names both.
pub(crate) fn deploy_token_line(g: &str, d: &str) -> String {
    format!("pkgpod token create {g}-deploy --repos {g},{d} --write")
}

/// What a caller who may read group `g` but not write its deploy member
/// `d` is told of a write through it: 403, in the group's words (its
/// format's shape where it has one: npm's JSON), naming `d`, as every
/// reader of the group may know it, and the token line that writes
/// through the group. Not kept by a cache.
fn deploy_refused(g: &pkgpod_engine::RepoInfo, d: &str) -> Response {
    let words = format!(
        "{} publishes to {d}, which you may not write: writing through {} needs write on {d}, with a token that names both: {}",
        g.name,
        g.name,
        deploy_token_line(&g.name, d)
    );
    let mut r = match rules(&g.format) {
        Some(x) => x.refused(&words).map(Body::new),
        None => text(StatusCode::FORBIDDEN, words),
    };
    *r.status_mut() = StatusCode::FORBIDDEN;
    cache::set(r.headers_mut(), Class::Error, StatusCode::FORBIDDEN);
    r
}

/// A member's answer for a name, revalidated at the group's address
/// (a 304 too, which a cache takes in place of what it kept): a member
/// before it may come to have the name (a publish to it, a member added
/// or moved up), and the address then names that member's file, while
/// a cache in front would still hand out the one it kept, whose
/// checksum no longer matches. What is named by its content (immutable)
/// is the same from any member.
fn revalidated(mut r: Response) -> Response {
    let h = r.headers_mut();
    let kept = h
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("max-age") && !v.contains("immutable"));
    if kept {
        let st = r.status();
        cache::set(r.headers_mut(), Class::Stored, st);
    }
    r
}

/// The group's own note at its address `base`: what it is, how many
/// members it lists, and how a client reads through it; with deploy
/// member `deploy`, how a client publishes through it, to that member,
/// and the token that does. The same to every caller who may read the
/// group, it names no member but the deploy member, which every reader
/// may know (a member's note named it, a hosted member's told npm users
/// to publish where a group refuses writes, a proxy's showed its
/// upstream). Its go line names nothing after the group: go would ask
/// the public proxy, then the source, for any module the group does not
/// have. pypi's too, whatever member is first: a hosted member answers
/// its address with a redirect to its own project list, which the
/// group's is not.
fn note(g: &pkgpod_engine::RepoInfo, base: &str, deploy: Option<&str>) -> Option<String> {
    let n = g.setting_list("members").len();
    let own = rules(&g.format)?;
    let lines = own.note(&g.name, base)?;
    let what = if n == 1 { "repository" } else { "repositories" };
    let publish = match deploy.and_then(|d| Some((d, own.publish(&g.name, base)?))) {
        Some((d, p)) => format!(
            "Publishing here goes to {d}, its first member, with a token that may write {d} and names both:\n\n{p}  {}\n",
            deploy_token_line(&g.name, d)
        ),
        None => "Publish to a hosted repository.\n".to_string(),
    };
    Some(format!(
        "{}: a group of {n} {} {what}, read through: for each package the first of them that has it answers.\n\n{lines}\n{publish}",
        g.name, g.format
    ))
}

/// The search's answer `body`, the members' hits merged and cut to the
/// caller's page as the format's rules say; revalidated, as a hosted
/// search's is (a publish to a member changes it).
fn search_answer(body: Value) -> Response {
    let mut r = axum::Json(body).into_response();
    cache::set(r.headers_mut(), Class::Index, StatusCode::OK);
    r
}

fn text(st: StatusCode, m: String) -> Response {
    let mut r = Response::new(Body::from(format!("{m}\n")));
    *r.status_mut() = st;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// Of the members a union asked (a listing, pypi's project list, a
/// search), how many could not be read: `failed` of the `of` it asked
/// of those the caller reads through the group (see [`unioned`]). A
/// failing member leaves the others' entries in an answer that says it
/// is incomplete, naming none; when none could be read, the answer is
/// as it was.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Unread {
    failed: usize,
    of: usize,
}

impl Unread {
    fn of(n: usize) -> Unread {
        Unread { failed: 0, of: n }
    }

    /// The words of the answer's Pkgpod-Incomplete header.
    fn words(self) -> Option<String> {
        (self.failed > 0 && self.failed < self.of)
            .then(|| format!("{} of {} members could not be read", self.failed, self.of))
    }

    /// The line an HTML answer shows.
    fn line(self) -> Option<String> {
        self.words().map(|w| format!("Incomplete: {w}."))
    }

    /// `r` with the Pkgpod-Incomplete header, when some member failed.
    fn mark(self, mut r: Response) -> Response {
        if let Some(v) = self.words().and_then(|w| HeaderValue::from_str(&w).ok()) {
            r.headers_mut()
                .insert(HeaderName::from_static("pkgpod-incomplete"), v);
        }
        r
    }
}

/// The members of `ms` that union `a` asks, and its count of those it
/// could not read, of them alone: its hosted and mirror members, and in
/// a listing a files proxy, whose upstream's listing is read. A proxy
/// of another format has no tree to list and takes no search: it is
/// not asked, so a group of a hosted member that fails and such a proxy
/// read no member, and does not say that one of two could not be read.
fn unioned(a: &Ask, ms: Vec<Served>) -> (Vec<Served>, Unread) {
    let ms: Vec<Served> = ms
        .into_iter()
        .filter(|m| {
            m.repo.kind != Kind::Proxy
                || (*a == Ask::Listing && crate::serving::proxy::file_server(&m.repo.format))
        })
        .collect();
    let n = ms.len();
    (ms, Unread::of(n))
}

/// A member's answer to a search: its hits, a document of them; none
/// (a proxy answers a search 404, a hosted registry a query it does not
/// take with a 4xx); or a failure: a 5xx, or a body that is not JSON.
enum Searched {
    Hits(Value),
    Not,
    Failed(String),
}

async fn searched(r: Response) -> Searched {
    let st = r.status();
    if st.is_server_error() {
        return Searched::Failed(format!("it answered {st}"));
    }
    if !st.is_success() {
        return Searched::Not;
    }
    match axum::body::to_bytes(r.into_body(), 64 << 20).await {
        Ok(b) => serde_json::from_slice(&b).map_or_else(
            |e| Searched::Failed(format!("its answer is not JSON: {e}")),
            Searched::Hits,
        ),
        Err(e) => Searched::Failed(format!("its answer could not be read: {e}")),
    }
}

/// What groups' members could not be asked or read a moment ago, and
/// until when: a group's own name marks a member it could not ask (see
/// [`member_failed`]), a [`union_mark`] a member its union could not
/// read.
fn failing() -> &'static Mutex<HashMap<String, i64>> {
    static F: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    F.get_or_init(Default::default)
}

/// Logs that group `g`'s member `member` could not be `what` (asked,
/// listed, searched) for `asked`, as `e` says: once a while for `mark`
/// in [`failing`], as a proxy's slow upstream is told (a caller may
/// send such requests as fast as it likes). `asked` comes from the
/// request (its path, decoded; a search's query) and `e` may quote it
/// or the member's upstream, so both are written with their control
/// characters escaped: a newline in them does not start a line of the
/// log.
fn warn_failed(mark: &str, g: &str, member: &str, what: &str, asked: &str, e: &str) {
    if crate::serving::proxy::once_a_while(failing(), mark, pkgpod_base::now()) {
        tracing::warn!(
            "{g}: its member {member} could not be {what} for {asked:?}: {}",
            e.escape_debug()
        );
    }
}

/// Group `g`'s answer where its member `member` could not be asked for
/// `asked`: its own 502, which names neither the member nor its
/// upstream, the same to every reader. Why (`e`, which may name its
/// upstream) is logged, the operator's, once a while per group (see
/// [`warn_failed`]): a group stops at the first member that fails.
fn member_failed(g: &str, member: &str, asked: &str, e: &str) -> Response {
    warn_failed(g, g, member, "asked", asked, e);
    text(
        StatusCode::BAD_GATEWAY,
        format!("{g}: a member could not be asked"),
    )
}

/// The mark in [`failing`] of group `g`'s member `member` that a union
/// could not read: one per member, beside the group's own. A union goes
/// on past a member it could not read, so several may fail in one
/// request: the group's mark, renewed by each failure, would tell the
/// first alone, and while it failed, no other that came to fail; nor
/// would a member that could not be asked be told while a union failed,
/// or the other way round. Of configured names alone, so a caller
/// asking other paths makes no more of them; the space is in no
/// repository's name, so it is never a group's own mark.
fn union_mark(g: &str, member: &str) -> String {
    format!("{g} {member}")
}

/// Logs that group `g`'s union could not read its member `member`
/// for `asked`, the request in the group, as `e` says (see
/// [`warn_failed`]): once a while per group and member. The answer
/// names no member, as the Name arm's does; it says it is incomplete.
fn union_failed(g: &str, member: &str, what: &str, asked: &str, e: &str) {
    warn_failed(&union_mark(g, member), g, member, what, asked, e);
}

/// Member `member`'s answer `r` to `asked`, the request's path, as
/// group `g`'s: a 5xx is the group's own 502 (see [`member_failed`]),
/// as the member's own words may name it or its upstream (a proxy's
/// say what it asked where); any other answer is the member's,
/// revalidated.
fn relayed(g: &str, member: &str, asked: &str, r: Response) -> Response {
    let st = r.status();
    if st.is_server_error() {
        return member_failed(g, member, asked, &format!("it answered {st}"));
    }
    revalidated(r)
}

/// What group `g` says of names, and its members (`ms`, as it reads
/// them) as [`choose`] asks them, each in its format's key of a name.
struct Chooser {
    policy: Policy,
    members: Vec<Member>,
    format: Option<Arc<dyn Format>>,
}

impl Chooser {
    fn of(app: &App, g: &pkgpod_engine::RepoInfo, ms: &[Served]) -> Chooser {
        let format = app.engine.format(&g.format).ok().cloned();
        let key = |n: &str| format.as_ref().and_then(|f| f.name_key(n));
        Chooser {
            policy: Policy::of(g, &key),
            members: ms.iter().map(|m| Member::of(&m.repo, &key)).collect(),
            format,
        }
    }

    /// Whether package `name` (as a catalog or a search names it) is
    /// blocked.
    fn blocked(&self, name: &str) -> bool {
        let key = self.format.as_ref().and_then(|f| f.name_key(name));
        self.policy.blocked(key.as_deref().unwrap_or(name))
    }
}

/// Whether group `g`, reading members `ms`, holds one of `keys`: a
/// hosted member it lists has held it, or a member that left it did
/// ([`pkgpod_engine::Engine::held`]). Where that cannot be read, it is
/// taken as held, so no proxy is asked for what may be the group's own.
async fn held(
    app: &Arc<App>,
    g: &pkgpod_engine::RepoInfo,
    ms: &[Served],
    keys: Vec<String>,
) -> bool {
    let mut ids = vec![g.id];
    ids.extend(
        ms.iter()
            .filter(|m| m.repo.kind == Kind::Hosted)
            .map(|m| m.repo.id),
    );
    let app2 = app.clone();
    let got = pkgpod_proto::client::spawn_blocking(move || app2.engine.held(&ids, &keys))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
    got.unwrap_or_else(|e| {
        tracing::warn!("{}: what it holds could not be read: {e}", g.name);
        true
    })
}

/// Group `g`'s answer where its policy refuses `name` (`c`, blocked or
/// kept for its own members), in its format's shape where it has one
/// ([`GroupRules::refused`]: go's 403), revalidated: a change of its
/// settings changes it. Its words name no member.
fn refused(own: Option<&dyn GroupRules>, g: &str, name: &str, c: Choice) -> Response {
    let words = match c {
        Choice::Blocked => format!("{g}: {name}: blocked in this group"),
        _ => format!("{g}: {name}: kept for this group's own members; not looked up upstream"),
    };
    let mut r = match own {
        Some(x) => x.refused(&words).map(Body::new),
        None => text(StatusCode::NOT_FOUND, words),
    };
    let st = r.status();
    cache::set(r.headers_mut(), Class::Error, st);
    r
}

/// The path of a directory `rel` of a group whose patterns are paths
/// ([`GroupRules::by_path`]), ending in `/` (the top's is empty), and of
/// an entry `e` in it.
fn dir_key(rel: &[String]) -> String {
    match rel {
        [] => String::new(),
        _ => format!("{}/", rel.join("/")),
    }
}

fn entry_key(dir: &str, e: &ListEntry) -> String {
    format!("{dir}{}{}", e.name, if e.dir { "/" } else { "" })
}

/// A request to group `at`, which its route's rights let on (see
/// [`crate::serving::serve_repo`]): a read by a caller with a role.
/// Every write is refused before, read through, in the group's own
/// words, the same to every caller who may read it (a member's name
/// would tell of a member they may not read), after an anonymous one
/// is asked to log in; or relayed to its deploy member
/// ([`from_write`]).
pub(crate) async fn serve(app: Arc<App>, at: At, req: Request) -> Response {
    let g = at.served.repo.clone();
    // What it has not, in its format's words (npm's JSON at an npm group).
    let not_found = || crate::serving::not_found_in(&app, &g);
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        // Never a write here, which the gate refuses: none is answered
        // as a read. Its body read first: else the connection is closed
        // under a client still sending it.
        let refused = crate::serving::read_through_in(&app, &g);
        return crate::serving::drained(req, refused).await;
    }
    let query = req.uri().query().unwrap_or("").to_string();
    // What the request is, as the format's rules say (a format with
    // none: nothing through a group).
    let own = rules(&g.format);
    let a = own.map_or(Ask::Nothing, |x| {
        x.ask(&at.rel, at.raw_path.ends_with('/')).into()
    });
    let (app2, at2) = (app.clone(), at.clone());
    // Its deploy member is named in its note, only there.
    let noted = a == Ask::Note;
    let (ms, deploy) = pkgpod_proto::client::spawn_blocking(move || {
        let ms = members(&app2, &at2);
        let deploy = noted
            .then(|| app2.engine.deploy_of(&at2.served.repo).map(|d| d.name))
            .flatten();
        (ms, deploy)
    })
    .await
    .unwrap_or_default();
    let again = Again::of(&req);
    let head = method == Method::HEAD;
    match a {
        Ask::Nothing => not_found(),
        // As a hosted repository answers there; a proxy member would
        // answer its own note, naming its upstream (maven's), or its
        // upstream's listing or failure (files').
        Ask::Slash => {
            axum::response::Redirect::permanent(&format!("{}/", at.raw_path)).into_response()
        }
        Ask::Note => {
            let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
            match note(&g, &base, deploy.as_deref()) {
                Some(t) => crate::serving::client_note(StatusCode::OK, t),
                None => crate::serving::status(StatusCode::NOT_FOUND),
            }
        }
        // The group's own, asked of no member (a hosted member answers
        // a HEAD with no body to read): cargo's config.json. It asks a
        // caller to say who it is unless anyone may read the group (it
        // and every member it lists are public).
        Ask::Own => {
            let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
            let open = crate::serving::visibility(&app, &g).is_public();
            let o = Own {
                base: &base,
                auth: !open,
                headers: req.headers(),
                head,
            };
            match own.and_then(|x| x.own(&at.rel, o)) {
                Some(r) => r.map(Body::new),
                None => not_found(),
            }
        }
        Ask::Name(exact) => {
            let Some(rules) = own else {
                return not_found();
            };
            // Which member answers, as the group's one rule says: each
            // asked in turn, a hosted one whether it has the package's
            // directory, a proxy whether its upstream has the name (not
            // asked for one it does not include, or excludes).
            let canon = rules.canon(&exact);
            let c = Chooser::of(&app, &g, &ms);
            let held = held(&app, &g, &ms, rules.held_keys(&canon)).await;
            let sought = Sought {
                key: Some(&canon),
                held,
                pinned: false,
            };
            let mut probed = vec![None; ms.len()];
            let mut why = String::new();
            let mut looked_above = false;
            loop {
                match choose(&c.policy, &c.members, &sought, &probed) {
                    Step::Ask(i) => {
                        let m = &ms[i];
                        // Before the first proxy: a name no member has,
                        // which the group does not keep, but that lies
                        // above a package a hosted member has (go's
                        // example.com/acme of the module
                        // example.com/acme/tool, which go asks on its
                        // way to a package): not here, asked of no
                        // proxy, so no upstream is told the paths of a
                        // team's own packages.
                        if m.repo.kind == Kind::Proxy && !looked_above {
                            looked_above = true;
                            if hosted_has_dir(&app, &ms, rules.above(&canon)).await {
                                return not_found();
                            }
                        }
                        let said = if m.repo.kind == Kind::Proxy {
                            // An upstream that cannot say ends the
                            // search: a later member's package of the
                            // same name is not served instead.
                            match crate::serving::proxy::has_name(&app, m, &exact).await {
                                Has::Yes => Probe::Has,
                                Has::No => Probe::Not,
                                Has::Failed(e) => {
                                    why = e;
                                    Probe::Failed
                                }
                            }
                        } else {
                            let (app2, m2, key2) = (app.clone(), m.clone(), exact.clone());
                            let pin = mirror_pin(&g, m).is_some();
                            let has = pkgpod_proto::client::spawn_blocking(move || {
                                has(&app2, &m2, &key2, pin)
                            })
                            .await
                            .unwrap_or(false);
                            if has { Probe::Has } else { Probe::Not }
                        };
                        probed[i] = Some(said);
                    }
                    Step::Done(Choice::Member(i)) => {
                        // Its answer alone, a failure too: a later
                        // member's package of the same name is not
                        // served instead.
                        let m = ms[i].clone();
                        let member = m.repo.name.clone();
                        let r = from(&app, &at, m, &again).await;
                        return relayed(&g.name, &member, &at.rel.join("/"), r);
                    }
                    Step::Done(Choice::Failed(i)) => {
                        return member_failed(&g.name, &ms[i].repo.name, &exact, &why);
                    }
                    Step::Done(Choice::NotFound) => return not_found(),
                    // Kept, but inside a package a hosted member has
                    // (go's `<module>/sub`, which go asks as a module
                    // on its way to `<module>`): not here, as a name no
                    // member has, still asked of no proxy.
                    Step::Done(kept @ Choice::Kept(_)) => {
                        if hosted_has_dir(&app, &ms, rules.enclosing(&canon)).await {
                            return not_found();
                        }
                        return refused(own, &g.name, &canon, kept);
                    }
                    Step::Done(no) => return refused(own, &g.name, &canon, no),
                }
            }
        }
        Ask::First => {
            // The first member that answers, in the group's order; where
            // the group's patterns are paths (files'), as its rule says
            // of the path: blocked, none; reserved, no proxy. A file a
            // member has comes before what a hosted files member makes
            // where it has none (a sum, a SHA256SUMS, a version's
            // address), which a later member's file of that name would
            // otherwise be shadowed by: those are asked for only once no
            // member has a file there, or the proxy asked failed.
            let path = own.filter(|x| x.by_path()).map(|_| at.rel.join("/"));
            let c = Chooser::of(&app, &g, &ms);
            let sought = Sought {
                key: path.as_deref(),
                held: false,
                pinned: false,
            };
            let files = Again {
                files_only: true,
                ..again.clone()
            };
            let asked = at.rel.join("/");
            let mut probed = vec![None; ms.len()];
            let (done, failed) = loop {
                match choose(&c.policy, &c.members, &sought, &probed) {
                    Step::Ask(i) => {
                        let m = ms[i].clone();
                        let member = m.repo.name.clone();
                        let r = from(&app, &at, m, &files).await;
                        if r.status() == StatusCode::NOT_FOUND {
                            probed[i] = Some(Probe::Not);
                            continue;
                        }
                        if r.status().is_server_error() {
                            break (None, Some((member, r)));
                        }
                        return relayed(&g.name, &member, &asked, r);
                    }
                    Step::Done(Choice::Blocked) => {
                        return refused(
                            own,
                            &g.name,
                            path.as_deref().unwrap_or(""),
                            Choice::Blocked,
                        );
                    }
                    Step::Done(c) => break (Some(c), None),
                }
            };
            for m in ms
                .iter()
                .filter(|m| crate::serving::history::applies(&app, &m.repo))
            {
                let member = m.repo.name.clone();
                let r = from(&app, &at, m.clone(), &again).await;
                if r.status() != StatusCode::NOT_FOUND {
                    return relayed(&g.name, &member, &asked, r);
                }
            }
            match (done, failed) {
                (_, Some((member, r))) => relayed(&g.name, &member, &asked, r),
                (Some(kept @ Choice::Kept(_)), _) => {
                    refused(own, &g.name, path.as_deref().unwrap_or(""), kept)
                }
                _ => not_found(),
            }
        }
        Ask::Listing => {
            // The entries of the members asked, in order; a files
            // proxy's from its upstream.
            let mut out: Vec<ListEntry> = Vec::new();
            let mut any = false;
            let dir = format!("{}/", at.rel.join("/"));
            // Where the group's patterns are paths (files'): a blocked
            // directory is none, a reserved one is listed from no proxy,
            // and a blocked entry is left out.
            let by_path = own.is_some_and(|x| x.by_path());
            let c = Chooser::of(&app, &g, &ms);
            let here = dir_key(&at.rel);
            if by_path && c.policy.blocked(&here) {
                return refused(own, &g.name, &here, Choice::Blocked);
            }
            let reserved = by_path
                && !c.policy.released(&here)
                && pkgpod_proto::group::matches(&c.policy.reserve, &here);
            let ms: Vec<Served> = ms
                .into_iter()
                .filter(|m| !reserved || m.repo.kind != Kind::Proxy)
                .collect();
            let (ms, mut unread) = unioned(&Ask::Listing, ms);
            for m in &ms {
                let es = if m.repo.kind == Kind::Proxy
                    && crate::serving::proxy::file_server(&m.repo.format)
                {
                    crate::serving::proxy::group_entries(&app, m, &at.rel).await
                } else {
                    let (app2, m2, rel) = (app.clone(), m.clone(), at.rel.clone());
                    let g2 = g.clone();
                    pkgpod_proto::client::spawn_blocking(move || entries_of(&app2, &g2, &m2, &rel))
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                };
                match es {
                    Ok(Some(es)) => {
                        any = true;
                        for e in es {
                            if by_path && c.policy.blocked(&entry_key(&here, &e)) {
                                continue;
                            }
                            if !out.iter().any(|o| o.name == e.name) {
                                out.push(e);
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        unread.failed += 1;
                        union_failed(&g.name, &m.repo.name, "listed", &dir, &e);
                    }
                }
            }
            // A directory no member that was read has is not found,
            // incomplete as a listing is when some member failed.
            let r = if any {
                let line = unread.line();
                let asked = req.headers();
                union_listing(&at.raw_path, out, &query, asked, head, line.as_deref()).await
            } else {
                crate::serving::status(StatusCode::NOT_FOUND)
            };
            unread.mark(r)
        }
        Ask::Packages => {
            if !at.raw_path.ends_with('/') {
                return axum::response::Redirect::permanent(&format!("{}/", at.raw_path))
                    .into_response();
            }
            let (app2, rel, g2) = (app.clone(), at.rel.clone(), g.clone());
            let dir = format!("{}/", at.rel.join("/"));
            let (ms, mut unread) = unioned(&Ask::Packages, ms);
            let who: Vec<String> = ms.iter().map(|m| m.repo.name.clone()).collect();
            let read = pkgpod_proto::client::spawn_blocking(move || {
                ms.iter()
                    .map(|m| {
                        let es = entries_of(&app2, &g2, m, &rel);
                        (m.repo.name.clone(), es)
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_else(|e| {
                // None read: the list is empty, as it was.
                let e = e.to_string();
                who.into_iter().map(|m| (m, Err(e.clone()))).collect()
            });
            let mut names: Vec<String> = Vec::new();
            for (m, es) in read {
                match es {
                    Ok(es) => {
                        names.extend(es.into_iter().flatten().filter(|e| e.dir).map(|e| e.name))
                    }
                    Err(e) => {
                        unread.failed += 1;
                        union_failed(&g.name, &m, "listed", &dir, &e);
                    }
                }
            }
            // A blocked name is left out, as the group answers nothing
            // for it.
            if let Some(rules) = own {
                let c = Chooser::of(&app, &g, &[]);
                names.retain(|n| !c.policy.blocked(&rules.canon(n)));
            }
            names.sort();
            names.dedup();
            let line = unread.line();
            let list = own.and_then(|x| x.packages(&names, req.headers(), head, line.as_deref()));
            unread.mark(match list {
                Some(r) => r.map(Body::new),
                None => crate::serving::status(StatusCode::NOT_FOUND),
            })
        }
        Ask::Search => {
            // Each member for its hits from the first, by GET (its
            // body is read, a HEAD's too): the caller's page is cut
            // from the merge, whose count is the total. The query
            // each is asked with, as the format's rules say: the
            // caller's without its paging, from the first hit, as many
            // as the member answers at once.
            let mut parts = again.uri.clone().into_parts();
            let q = own.map_or_else(|| query.clone(), |x| x.member_query(&query));
            parts.path_and_query = format!("{}?{q}", again.uri.path()).parse().ok();
            let asked = Again {
                method: Method::GET,
                uri: Uri::from_parts(parts).unwrap_or_else(|_| again.uri.clone()),
                version: again.version,
                headers: again.headers.clone(),
                files_only: false,
            };
            let mut hits: Vec<Value> = Vec::new();
            let sought = match at.rel.join("/") {
                p if query.is_empty() => p,
                p => format!("{p}?{query}"),
            };
            let c = Chooser::of(&app, &g, &[]);
            let (ms, mut unread) = unioned(&Ask::Search, ms);
            for m in ms {
                let member = m.repo.name.clone();
                let v = match searched(from(&app, &at, m, &asked).await).await {
                    Searched::Hits(v) => v,
                    Searched::Not => continue,
                    Searched::Failed(e) => {
                        unread.failed += 1;
                        union_failed(&g.name, &member, "searched", &sought, &e);
                        continue;
                    }
                };
                // Its hits, as the format's rules read them; of two
                // that the rules name the same, the first member's is
                // kept.
                let found = own.map_or(&[][..], |x| x.hits(&v));
                for h in found {
                    let name = |h| own.map_or(h, |x| x.hit_name(h));
                    // A blocked name is left out, as the group answers
                    // nothing for it.
                    if name(h).as_str().is_some_and(|n| c.blocked(n)) {
                        continue;
                    }
                    if !hits.iter().any(|o| name(o) == name(h)) {
                        hits.push(h.clone());
                    }
                }
            }
            let body = own.map_or(Value::Null, |x| x.search_answer(hits, &query));
            unread.mark(search_answer(body))
        }
    }
}

/// A union's directory listing (see [`crate::serving::listing`]) with
/// an ETag of the page a GET sends, a HEAD's too, answered 304 to an
/// If-None-Match that names it (see [`tag_of`]): the page is merged from
/// the members anew for each request, so a client or a cache in front
/// revalidates it by its tag, as pypi's project list. The page is made
/// once: a HEAD has the GET's headers, with that tag, and no body.
async fn union_listing(
    path: &str,
    entries: Vec<ListEntry>,
    query: &str,
    h: &HeaderMap,
    head: bool,
    incomplete: Option<&str>,
) -> Response {
    let listed =
        crate::serving::listing(path, entries, query, false, &Default::default(), incomplete);
    let (parts, body) = listed.into_parts();
    let page = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let (etag, fresh) = tag_of(&page, h);
    let r = if head || fresh {
        Response::from_parts(parts, Body::empty())
    } else {
        Response::from_parts(parts, Body::from(page))
    };
    let r = tagged(r, &etag);
    if fresh {
        return pkgpod_proto::reply::not_modified(r).map(Body::new);
    }
    r
}

/// The ETag of a document a group builds, of the `body` it sends, and
/// whether the request (its headers `h`) names it in If-None-Match,
/// weakly too, or asks with `*`: then it is answered 304.
fn tag_of(body: &[u8], h: &HeaderMap) -> (String, bool) {
    let etag = format!("\"{}\"", pkgpod_base::Digest::of(body).hex());
    let fresh = h
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crate::serving::inm_matches(v, &etag));
    (etag, fresh)
}

/// `r`, a document a group builds or its 304, revalidated by `etag`.
fn tagged(mut r: Response, etag: &str) -> Response {
    let hd = r.headers_mut();
    cache::set(hd, Class::Index, StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(etag) {
        hd.insert(header::ETAG, v);
    }
    r
}

/// Where a package a group is asked for would come from
/// ([`which`]): the member, by its index in [`Which::members`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// This member has it (a proxy: keeps it, fetched before).
    Has(usize),
    /// This proxy keeps nothing of it: its upstream is asked when
    /// someone installs it, and answers whether it has it.
    Upstream(usize),
    /// This proxy is offline and keeps nothing of it: the group fails.
    Offline(usize),
    /// No member has it.
    NotFound,
    /// The group blocks it.
    Blocked,
    /// The group holds it (a hosted member had it), or reserves it: never
    /// from a proxy, and no hosted or mirror member has it now.
    Held,
    Reserved,
}

/// What [`which`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Which {
    pub(crate) source: Source,
    /// The members the group reads, in the order it asks them: their
    /// names and kinds.
    pub(crate) members: Vec<(String, Kind)>,
    /// The members asked before the one found that have it not.
    pub(crate) not: Vec<usize>,
}

/// The request path a package `name` of `format` is asked at, as a
/// client asks for it, which [`GroupRules::key`] reads its name from:
/// none for a format whose groups answer paths, not names (files, oci).
fn name_rel(format: &str, name: &str) -> Option<Vec<String>> {
    let parts = |s: &str| s.split('/').map(String::from).collect::<Vec<_>>();
    let mut rel = match format {
        "pypi" => vec!["simple".to_string(), name.to_string()],
        "npm" => parts(name),
        "cargo" => ["api", "v1", "crates", name].map(String::from).to_vec(),
        "go" => {
            let mut r = parts(name);
            r.extend(["@v".to_string(), "list".to_string()]);
            r
        }
        "maven" => {
            let (g, a) = name.split_once(':')?;
            let mut r = parts(&g.replace('.', "/"));
            r.extend([a.to_string(), "maven-metadata.xml".to_string()]);
            r
        }
        _ => return None,
    };
    rel.retain(|s| !s.is_empty());
    Some(rel)
}

/// Whether group `g`'s format names packages, so that [`which`] can
/// say where one would come from.
pub(crate) fn names_packages(g: &pkgpod_engine::RepoInfo) -> bool {
    name_rel(&g.format, "x").is_some() && rules(&g.format).is_some()
}

/// Where package `name` would come from through group `g`, as it
/// answers a request for it ([`serve`]'s rule), asking no upstream: a
/// proxy member says what it keeps, else that its upstream is asked.
/// `None` where the format names no packages, or `name` is none.
pub(crate) async fn which(
    app: &Arc<App>,
    g: &pkgpod_engine::RepoInfo,
    name: &str,
) -> Option<Which> {
    let own = rules(&g.format)?;
    let key = own.key(&name_rel(&g.format, name)?, false)?;
    let (app2, g2) = (app.clone(), g.clone());
    let ms: Vec<Served> = pkgpod_proto::client::spawn_blocking(move || {
        pkgpod_engine::read_members(&g2, |m, l| pinned(&app2, m, l), |s| &s.repo)
    })
    .await
    .unwrap_or_default();
    let c = Chooser::of(app, g, &ms);
    let held = held(app, g, &ms, own.held_keys(&key.canon)).await;
    let sought = Sought {
        key: Some(&key.canon),
        held,
        pinned: false,
    };
    let mut probed = vec![None; ms.len()];
    let mut out = Which {
        source: Source::NotFound,
        members: ms
            .iter()
            .map(|m| (m.repo.name.clone(), m.repo.kind))
            .collect(),
        not: vec![],
    };
    let mut looked_above = false;
    out.source = loop {
        match choose(&c.policy, &c.members, &sought, &probed) {
            Step::Ask(i) => {
                let m = &ms[i];
                if m.repo.kind == Kind::Proxy && !looked_above {
                    looked_above = true;
                    if hosted_has_dir(app, &ms, own.above(&key.canon)).await {
                        break Source::NotFound;
                    }
                }
                let said = if m.repo.kind == Kind::Proxy {
                    match crate::serving::proxy::kept_name(app, m, &key.exact).await {
                        crate::serving::proxy::Kept::Has => Probe::Has,
                        crate::serving::proxy::Kept::Not => Probe::Not,
                        crate::serving::proxy::Kept::Unknown if m.repo.setting_bool("offline") => {
                            break Source::Offline(i);
                        }
                        crate::serving::proxy::Kept::Unknown => break Source::Upstream(i),
                    }
                } else {
                    let (app2, m2, key2) = (app.clone(), m.clone(), key.exact.clone());
                    let pin = mirror_pin(g, m).is_some();
                    let has =
                        pkgpod_proto::client::spawn_blocking(move || has(&app2, &m2, &key2, pin))
                            .await
                            .unwrap_or(false);
                    if has { Probe::Has } else { Probe::Not }
                };
                if said == Probe::Not {
                    out.not.push(i);
                }
                probed[i] = Some(said);
            }
            Step::Done(Choice::Member(i)) => break Source::Has(i),
            Step::Done(Choice::Failed(i)) => break Source::Offline(i),
            Step::Done(Choice::NotFound) => break Source::NotFound,
            Step::Done(Choice::Blocked) => break Source::Blocked,
            Step::Done(Choice::Kept(why)) => {
                if hosted_has_dir(app, &ms, own.enclosing(&key.canon)).await {
                    break Source::NotFound;
                }
                break match why {
                    pkgpod_proto::group::Why::Held => Source::Held,
                    pkgpod_proto::group::Why::Reserved => Source::Reserved,
                };
            }
        }
    };
    Some(out)
}

/// Checks the members of a group as `who` makes or changes it, its
/// members read as the engine stores the list: who may add which. A
/// member `who` may not read is refused as one there is not, before
/// anything is said of what it is; then what each member is, as the
/// engine checks it wherever a group is made or changed
/// ([`pkgpod_engine::Engine::check_group`]: its format has groups, a
/// member is there, of its format, not a group nor itself, no proxy
/// before a hosted or mirror member), so one `who` may read is told
/// what it is before it is told it needs admin on it (403): as the
/// group's readers read every member through it, `who` administers
/// each unless anyone may read it (`crate::serving::visibility`): a
/// member's admin consents to its being read through a group. Only the
/// members the change adds are checked: one in `stored`, the group's
/// list before the change (none at create), was checked when it was
/// added, so keeping, moving or taking it out needs no right on it.
/// Then the group's visibility (`check_visibility`). A deploy member
/// the change sets (`deploy`, another than the stored one) needs write
/// on it, and so does one the change makes take the group's writes (a
/// dump's `deploy` kept as none while it is not first, listed first):
/// as its admin consents to its being read through the group, a writer
/// consents to what is written through the group landing in it (a
/// member `who` may not read is not there, as above). The API's
/// create and settings change ask this, and so the CLI and the console;
/// `admin import` asks nothing of a caller, and the engine takes the
/// members a dump lists as the group reads them
/// ([`pkgpod_engine::Listed::Imported`]).
pub fn check_members(
    app: &App,
    who: &crate::auth::Caller,
    group: &str,
    format: &str,
    stored: &[String],
    settings: &Value,
) -> crate::Result<()> {
    // Text is split as the engine splits any list it stores (the CLI's
    // `a b`, the console's one per line); a value that is no list is
    // the engine's to refuse.
    let list: Option<Vec<&str>> = match settings.get("members") {
        Some(Value::Array(a)) => Some(a.iter().filter_map(Value::as_str).collect()),
        Some(Value::String(s)) => Some(pkgpod_engine::settings::list_items(s)),
        Some(_) => return Ok(()),
        None => None,
    };
    // The group itself is the engine's to refuse: at create it is not
    // there yet.
    let added: Vec<&str> = list
        .iter()
        .flatten()
        .copied()
        .filter(|m| !stored.iter().any(|s| s == m) && member_repo(m) != group)
        .collect();
    // "no repository <m>", as everywhere a name is not there or who
    // asks may not read it: what it is is told only to its readers. One
    // pinned at a label is its repository's (whose label is the
    // engine's to check, below).
    let read: Vec<pkgpod_engine::RepoInfo> = added
        .iter()
        .map(|m| app.repo_for(who, member_repo(m), Role::Read))
        .collect::<crate::Result<_>>()?;
    // The deploy member as stored, and the one the change sets; a value
    // that is no text is the engine's to refuse.
    let stored_group = app
        .engine
        .repo(group)
        .ok()
        .filter(|g| g.kind == Kind::Group);
    let was = stored_group
        .as_ref()
        .map(|g| pkgpod_engine::group::deploy_setting(&g.settings).to_string())
        .unwrap_or_default();
    let mut deploy = match settings.get("deploy") {
        Some(Value::String(d)) => d.clone(),
        _ => was.clone(),
    };
    // A member taken out takes the group's writes no more, as the
    // engine makes it (one pinned at a label is not taken out: the
    // engine refuses it as the deploy member).
    if deploy == was
        && list
            .as_ref()
            .is_some_and(|l| !l.iter().any(|m| member_repo(m) == deploy))
    {
        deploy.clear();
    }
    // One kept that took no writes (a dump's, not first) takes them once
    // the change lists it first: that makes it the deploy member too.
    let first = match &list {
        Some(l) => l.first().copied(),
        None => stored.first().map(String::as_str),
    };
    let woken = deploy == was
        && !deploy.is_empty()
        && stored_group
            .as_ref()
            .and_then(|g| app.engine.deploy_of(g))
            .is_none()
        && app.engine.deploy_among(format, first, &deploy).is_some();
    if !deploy.is_empty() && (deploy != was || woken) {
        let d = app.repo_for(who, &deploy, Role::Read)?;
        if crate::serving::role(app, who, &d).is_none_or(|r| r < Role::Write) {
            let what = if woken {
                format!("listing {deploy} first makes it the deploy member, which")
            } else {
                format!("setting deploy to {deploy}")
            };
            return Err(crate::Error::Forbidden(format!(
                "{what} needs write on it: what is published through {group} goes there"
            )));
        }
    }
    if let Some(l) = &list {
        let l: Vec<String> = l.iter().map(|m| m.to_string()).collect();
        let listed = pkgpod_engine::Listed::Changed(stored);
        app.engine.check_group(group, format, listed, &l, &deploy)?;
    }
    for r in &read {
        let m = &r.name;
        if !crate::serving::visibility(app, r).is_public()
            && app
                .auth
                .role(who, m, Visibility::Private)
                .is_none_or(|x| x < Role::Admin)
        {
            return Err(crate::Error::Forbidden(format!(
                "adding {m} needs admin on it: it is not public"
            )));
        }
    }
    let listed: Vec<&str> = match &list {
        Some(l) => l.clone(),
        None => stored.iter().map(String::as_str).collect(),
    };
    check_visibility(app, who, group, &listed, &added, settings)
}

/// Checks a group's visibility as `who` makes or changes it, its
/// change `settings` listing `listed` (the members after the change),
/// of which `added` are new: a group is no more open than any member
/// it lists, so it may not be set more open than one (a member not
/// there counts as private), and a member less open than the group may
/// not be added (400). The members of a change that sets no other
/// visibility are not looked at again: a member made less open later,
/// which is never refused, makes its groups less open at once
/// ([`crate::serving::visibility`]), and a save of the group that keeps
/// its visibility (the console sends every field) is not refused for
/// it. The refusal names the member if `who` may see it
/// ([`sees_member`]), else counts.
fn check_visibility(
    app: &App,
    who: &crate::auth::Caller,
    group: &str,
    listed: &[&str],
    added: &[&str],
    settings: &Value,
) -> crate::Result<()> {
    let stored = app
        .engine
        .repo(group)
        .ok()
        .filter(|g| g.kind == Kind::Group);
    let before = stored.as_ref().map(Visibility::of);
    // A value that is not one the engine refuses.
    let sent = match settings.get("visibility") {
        None => None,
        Some(Value::Null) => Some(Visibility::Private),
        Some(Value::String(v)) => match Visibility::parse(v) {
            Some(v) => Some(v),
            None => return Ok(()),
        },
        Some(_) => return Ok(()),
    };
    let vis = sent.or(before).unwrap_or(Visibility::Private);
    let checked: Vec<&str> = if before.is_none() || sent.is_some_and(|v| Some(v) != before) {
        listed.to_vec()
    } else {
        added.to_vec()
    };
    let below: Vec<(&str, Visibility)> = checked
        .into_iter()
        .map(|m| {
            let v = app
                .served(member_repo(m))
                .map_or(Visibility::Private, |s| Visibility::of(&s.repo));
            (m, v)
        })
        .filter(|(_, v)| *v < vis)
        .collect();
    if below.is_empty() {
        return Ok(());
    }
    let seen = |m: &str| {
        who.is_admin()
            || stored.as_ref().is_some_and(|g| sees_member(app, who, g, m))
            || app
                .served(member_repo(m))
                .is_ok_and(|s| crate::serving::role(app, who, &s.repo).is_some())
    };
    let why = "a group is no more open than any of its members";
    Err(crate::Error::Invalid(
        match below.iter().find(|(m, _)| seen(m)) {
            Some((m, v)) => format!("{group} cannot be {vis}: member {m} is {v} ({why})"),
            None => {
                let n = below.len();
                let (s, are) = if n == 1 { ("", "is") } else { ("s", "are") };
                format!("{group} cannot be {vis}: {n} member{s} {are} less open ({why})")
            }
        },
    ))
}

/// A change `settings` of group `group`'s settings by `who`, who is not
/// its admin, that only takes out members `who` administers: as their
/// admin consented to their being read through the group
/// ([`check_members`]), they may take that back ("leave"). The change
/// names `members` alone, the list as `who` is shown it
/// (`sees_member`) less one or more members it has admin on, in its
/// order: members it is not shown stay where they are, and naming one
/// makes it another change. A token limited to some repositories leaves
/// only a group it names. Returns the group and the change to make, the
/// stored list less those members (and `deploy` emptied where that
/// list would make one a dump kept as none take the group's writes);
/// `None` for any other change, which the caller refuses as it would
/// without this.
pub fn leaving(
    app: &App,
    who: &crate::auth::Caller,
    group: &str,
    settings: &Value,
) -> Option<(pkgpod_engine::RepoInfo, Value)> {
    // A token limited to some repositories changes no group it does
    // not name, a leave as any other change.
    if !who.in_scope(group) {
        return None;
    }
    let s = settings.as_object().filter(|s| s.len() == 1)?;
    // Text is split as the engine splits any list it stores.
    let sent: Vec<&str> = match s.get("members")? {
        Value::Array(a) => a.iter().map(Value::as_str).collect::<Option<_>>()?,
        Value::String(t) => pkgpod_engine::settings::list_items(t),
        _ => return None,
    };
    let g = app
        .engine
        .repo(group)
        .ok()
        .filter(|g| g.kind == Kind::Group)?;
    let stored = g.setting_list("members");
    let shown: Vec<&str> = stored
        .iter()
        .map(String::as_str)
        .filter(|m| sees_member(app, who, &g, m))
        .collect();
    let out: Vec<&str> = shown
        .iter()
        .copied()
        .filter(|m| !sent.contains(m))
        .collect();
    if out.is_empty()
        || out.iter().any(|m| {
            app.auth
                .role(who, member_repo(m), Visibility::Private)
                .is_none_or(|x| x < Role::Admin)
        })
    {
        return None;
    }
    let kept: Vec<&str> = shown.iter().copied().filter(|m| !out.contains(m)).collect();
    if kept != sent {
        return None;
    }
    let members: Vec<&String> = stored
        .iter()
        .filter(|m| !out.contains(&m.as_str()))
        .collect();
    // A leave gives the group no deploy member: a dump's, kept as none
    // while it is not first, that the leave would list first goes
    // (its writers did not consent, nor did the group's admins).
    let d = pkgpod_engine::group::deploy_setting(&g.settings);
    let first = members.first().map(|m| m.as_str());
    if app.engine.deploy_of(&g).is_none() && app.engine.deploy_among(&g.format, first, d).is_some()
    {
        return Some((g, serde_json::json!({ "members": members, "deploy": "" })));
    }
    Some((g, serde_json::json!({ "members": members })))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::serving::proxy::tests::Warned;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// The members a caller sees are named, the rest counted; one who
    /// sees them all is told the list as before, a group of none too.
    #[test]
    fn member_names_are_the_seen_ones_and_a_count() {
        for (shown, hidden, words) in [
            (v(&["hello", "acme"]), 0, "hello, acme"),
            (v(&["hello"]), 1, "hello and 1 other member"),
            (v(&["hello", "acme"]), 2, "hello, acme and 2 other members"),
            (v(&[]), 1, "1 member"),
            (v(&[]), 3, "3 members"),
            (v(&[]), 0, ""),
        ] {
            assert_eq!(members_words(&shown, hidden), words, "{shown:?} {hidden}");
        }
    }

    /// What a request is, for a format, as its rules in the registry
    /// say (a format with none: nothing through a group).
    fn ask(format: &str, rel: &[String], dir_url: bool) -> Ask {
        rules(format).map_or(Ask::Nothing, |rules| rules.ask(rel, dir_url).into())
    }

    /// The query a member's search is asked with, as the format's rules
    /// in the registry say.
    fn member_query(format: &str, query: &str) -> String {
        rules(format).map_or_else(|| query.to_string(), |rules| rules.member_query(query))
    }

    /// The search's answer to `query` of the merged `hits`, as the
    /// format's rules in the registry cut it, as the group sends it.
    fn search_answer(format: &str, hits: Vec<Value>, query: &str) -> Response {
        let body = rules(format).map_or(Value::Null, |rules| rules.search_answer(hits, query));
        super::search_answer(body)
    }

    #[test]
    fn what_requests_ask() {
        assert_eq!(
            ask("npm", &v(&["@team", "lib"]), false),
            Ask::Name("@team/lib".into())
        );
        assert_eq!(
            ask("npm", &v(&["hello", "-", "hello-1.0.0.tgz"]), false),
            Ask::Name("hello".into())
        );
        assert_eq!(ask("npm", &v(&["-", "v1", "search"]), false), Ask::Search);
        assert_eq!(
            ask("npm", &v(&["-", "label", "x", "hello"]), false),
            Ask::Nothing
        );
        assert_eq!(
            ask("pypi", &v(&["simple", "Hello_World"]), true),
            Ask::Name("hello-world".into())
        );
        assert_eq!(ask("pypi", &v(&["simple"]), true), Ask::Packages);
        assert_eq!(
            ask("cargo", &v(&["index", "he", "ll", "Hello_pod"]), false),
            Ask::Name("hello_pod".into())
        );
        assert_eq!(ask("cargo", &v(&["index", "config.json"]), false), Ask::Own);
        // A label's, or another file's that is not config.json, is not
        // the group's.
        assert_eq!(
            ask("cargo", &v(&["@first", "index", "config.json"]), false),
            Ask::Nothing
        );
        // Nor is it a crate's: config.json is no crate name.
        assert_eq!(
            ask("cargo", &v(&["index", "CONFIG.JSON"]), false),
            Ask::Nothing
        );
        // cargo's search, whatever its query (with none the hosted
        // search lists every crate), with its slash or without: every
        // member's hits.
        for dir_url in [false, true] {
            assert_eq!(
                ask("cargo", &v(&["api", "v1", "crates"]), dir_url),
                Ask::Search,
                "cargo search, slash {dir_url}"
            );
        }
        assert_eq!(
            ask(
                "go",
                &v(&["example.com", "greet", "@v", "v1.0.0.info"]),
                false,
            ),
            Ask::Name("example.com/greet".into())
        );
        assert_eq!(
            ask(
                "maven",
                &v(&["org", "ex", "app", "1.0", "app-1.0.jar"]),
                false,
            ),
            Ask::Name("org/ex/app".into())
        );
        assert_eq!(
            ask(
                "maven",
                &v(&["org", "ex", "app", "maven-metadata.xml"]),
                false,
            ),
            Ask::Name("org/ex/app".into())
        );
        assert_eq!(
            ask(
                "maven",
                &v(&[
                    "org",
                    "ex",
                    "app",
                    "1.0-SNAPSHOT",
                    "maven-metadata.xml.sha1"
                ]),
                false,
            ),
            Ask::Name("org/ex/app".into())
        );
        assert_eq!(ask("files", &v(&["a", "b"]), true), Ask::Listing);
        // The address: the group's own note where a client is told how
        // to read through it; files' and maven's a listing, without the
        // slash the redirect to it.
        for f in ["npm", "pypi", "cargo", "go"] {
            for dir_url in [false, true] {
                assert_eq!(ask(f, &[], dir_url), Ask::Note, "{f}");
            }
        }
        for f in ["files", "maven"] {
            assert_eq!(ask(f, &[], true), Ask::Listing, "{f}");
            assert_eq!(ask(f, &[], false), Ask::Slash, "{f}");
        }
        assert_eq!(ask("files", &v(&["@first", "b"]), false), Ask::Nothing);
    }

    /// What a files group asks: a label (a first segment starting with
    /// '@', only the first) is nothing, a directory (its URL ending in
    /// '/') the members' listing, the address without its slash the
    /// redirect to it, any other path the first member's that has it:
    /// empty segments and encoded names as any.
    #[test]
    fn files_group_asks_table() {
        let rows: &[(&[&str], bool, Ask)] = &[
            (&[], true, Ask::Listing),
            (&[], false, Ask::Slash),
            (&["a"], false, Ask::First),
            (&["a"], true, Ask::Listing),
            (&["dir", "b.img"], false, Ask::First),
            (&["a", "b"], true, Ask::Listing),
            (&["a", ""], false, Ask::First),
            (&["a", ""], true, Ask::Listing),
            (&["", "a"], false, Ask::First),
            (&[""], false, Ask::First),
            (&[""], true, Ask::Listing),
            (&["a b"], false, Ask::First),
            (&["a#b"], false, Ask::First),
            (&["%"], false, Ask::First),
            (&["a@b"], false, Ask::First),
            (&["dir", "@x"], false, Ask::First),
            (&["dir", "@x"], true, Ask::Listing),
            (&["@stable", "a.txt"], false, Ask::Nothing),
            (&["@stable"], true, Ask::Nothing),
            (&["@stable"], false, Ask::Nothing),
            (&["@"], false, Ask::Nothing),
            (&["-", "v1", "search"], false, Ask::First),
            (&["simple"], true, Ask::Listing),
        ];
        for (rel, dir_url, want) in rows {
            assert_eq!(ask("files", &v(rel), *dir_url), *want, "{rel:?} {dir_url}");
        }
    }

    /// A cargo name that is not a crate name (one not ASCII, a '?', a
    /// leading digit, a device name) names no crate through a group: its
    /// index file and its api (a download, its owners) are asked of no
    /// member, nor of a proxy member's upstream.
    #[test]
    fn cargo_names_that_are_no_crate_names_ask_no_member() {
        for name in ["éa", "aéb", "éab", "a?b", "he\nllo", "1abc", "nul", "-p"] {
            for rel in [
                &["index", "3", "x", name][..],
                &["api", "v1", "crates", name, "1.0.0", "download"][..],
                &["api", "v1", "crates", name, "owners"][..],
            ] {
                assert_eq!(ask("cargo", &v(rel), false), Ask::Nothing, "{rel:?}");
            }
        }
    }

    /// What each npm request through a group asks: a package's
    /// packument and tarballs, and its dist-tags, of the first member
    /// that has the package (a scoped one's by `@scope/name`); npm's own
    /// endpoints of the first that answers, but its search, the union's,
    /// and a label's, no member's; the address the group's note. A lone
    /// scope names no package. Whether the URL ends in `/` says nothing.
    #[test]
    fn npm_asks_table() {
        let name = |n: &str| Ask::Name(n.into());
        let rows: &[(&[&str], Ask)] = &[
            (&[], Ask::Note),
            (&["hello"], name("hello")),
            (&["hello", "-", "hello-1.0.0.tgz"], name("hello")),
            (&["hello", "1.0.0"], name("hello")),
            (&["@team", "lib"], name("@team/lib")),
            (&["@team", "lib", "-", "lib-1.0.0.tgz"], name("@team/lib")),
            (&["a b"], name("a b")),
            (&[""], name("")),
            (&["@", ""], name("@/")),
            (&["@"], Ask::Nothing),
            (&["@first"], Ask::Nothing),
            (&["-", "v1", "search"], Ask::Search),
            (&["-", "v1", "search", "x"], Ask::First),
            (&["-", "v1"], Ask::First),
            (&["-"], Ask::First),
            (&["-", "ping"], Ask::First),
            (&["-", "whoami"], Ask::First),
            (
                &["-", "npm", "v1", "security", "audits", "quick"],
                Ask::First,
            ),
            (&["-", "label"], Ask::Nothing),
            (&["-", "label", "first"], Ask::Nothing),
            (&["-", "label", "first", "hello"], Ask::Nothing),
            (&["-", "package"], Ask::Nothing),
            (&["-", "package", "hello"], name("hello")),
            (&["-", "package", "hello", "dist-tags"], name("hello")),
            (
                &["-", "package", "hello", "dist-tags", "latest"],
                name("hello"),
            ),
            (
                &["-", "package", "@team", "lib", "dist-tags"],
                name("@team/lib"),
            ),
            (&["-", "package", "@team"], Ask::Nothing),
            (&["-", "package", "-"], name("-")),
            (&["-hello"], name("-hello")),
        ];
        for (rel, want) in rows {
            for dir_url in [false, true] {
                assert_eq!(&ask("npm", &v(rel), dir_url), want, "{rel:?} {dir_url}");
            }
        }
    }

    /// A go module path holds no '@': a label before @v or @latest, at
    /// any place, names no module (no member and no upstream is asked
    /// for "@first/example.com/hello"). npm's dist-tags of a package are
    /// the member's that has it, as its packument is.
    #[test]
    fn names_through_a_group() {
        for p in [
            "@first/example.com/hello/@v/list",
            "@first/example.com/hello/@latest",
            "example.com/@first/hello/@v/list",
            "example.com/hello/@first/@latest",
            "@first/@v/list",
            "@first/@latest",
            "@v/list",
        ] {
            let rel: Vec<&str> = p.split('/').collect();
            assert_eq!(ask("go", &v(&rel), false), Ask::Nothing, "{p}");
        }
        assert_eq!(
            ask("go", &v(&["example.com", "hello", "@v", "@first"]), false),
            Ask::Name("example.com/hello".into())
        );
        assert_eq!(
            ask("npm", &v(&["-", "package", "hello", "dist-tags"]), false),
            Ask::Name("hello".into())
        );
        // @scope%2fname arrives as two segments, as @scope/name does.
        assert_eq!(
            ask(
                "npm",
                &v(&["-", "package", "@team", "lib", "dist-tags"]),
                false,
            ),
            Ask::Name("@team/lib".into())
        );
        assert_eq!(ask("npm", &v(&["-", "package"]), false), Ask::Nothing);
        assert_eq!(
            ask("npm", &v(&["-", "package", "@team"]), false),
            Ask::Nothing
        );
        assert_eq!(ask("npm", &v(&["-", "ping"]), false), Ask::First);
        // A lone scope names no package: no member (nor a proxy
        // member's upstream) is asked for "@first"; a scope and a name
        // are a scoped package's.
        for dir_url in [false, true] {
            for s in ["@first", "@"] {
                assert_eq!(ask("npm", &v(&[s]), dir_url), Ask::Nothing, "{s}");
            }
        }
        assert_eq!(
            ask("npm", &v(&["@first", "hello"]), false),
            Ask::Name("@first/hello".into())
        );
    }

    /// A member's lifetime is dropped at the group's address, but for
    /// what is named by its content, which no member can change.
    #[test]
    fn what_a_group_keeps() {
        for (cc, want) in [
            (Some("public, max-age=3600"), Some("no-cache")),
            (
                Some("public, max-age=31536000, immutable"),
                Some("public, max-age=31536000, immutable"),
            ),
            (Some("no-cache"), Some("no-cache")),
            (Some("no-store"), Some("no-store")),
            (None, None),
        ] {
            let mut r = StatusCode::OK.into_response();
            if let Some(v) = cc {
                r.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static(v));
            }
            let r = revalidated(r);
            let got = r.headers().get(header::CACHE_CONTROL);
            assert_eq!(got.and_then(|v| v.to_str().ok()), want, "{cc:?}");
        }
    }

    /// A search through a group: each member is asked from its first
    /// hit, as many as it answers at once; the caller's page, read as
    /// the hosted search reads it, is cut from the merge.
    #[tokio::test]
    async fn a_group_s_search_pages() {
        for (f, q, want) in [
            ("npm", "", "from=0&size=250"),
            ("npm", "text=a+b&size=2&from=1", "text=a+b&from=0&size=250"),
            ("npm", "si%7Ae=2&text=x&&from", "text=x&from=0&size=250"),
            ("cargo", "q=x&per_page=2&page=3", "q=x&per_page=100"),
            ("cargo", "per_page=0", "per_page=100"),
        ] {
            assert_eq!(member_query(f, q), want, "{f} {q}");
        }
        // The pages are the formats' rules' (pkgpod-npm's and
        // pkgpod-cargo's tests).
        let hits = |k: &str| -> Vec<Value> {
            ["a", "b", "c", "d"]
                .iter()
                .map(|n| {
                    if k == "npm" {
                        json!({"package": {"name": n}})
                    } else {
                        json!({"name": n})
                    }
                })
                .collect()
        };
        let r = search_answer("npm", hits("npm"), "text=x&size=2&from=1");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        let t = v["time"].as_str().unwrap();
        assert!(t.len() == 24 && t.ends_with(".000Z"), "whole seconds: {t}");
        assert_eq!(
            (&v["objects"], &v["total"]),
            (
                &json!([{"package": {"name": "b"}}, {"package": {"name": "c"}}]),
                &json!(4)
            )
        );
        let r = search_answer("cargo", hits("cargo"), "q=x&per_page=3&page=2");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v, json!({"crates": [{"name": "d"}], "meta": {"total": 4}}));
    }

    /// A group reads a search's keys by one rule, the hosted search's:
    /// a part it takes as the caller's page is the one it does not ask
    /// its members. npm's keys are percent-decoded, a part without `=`
    /// one too (as every query read as params); cargo's are as given,
    /// of a part with `=` alone, so `pa%67e=2` or a bare `per_page` is
    /// no paging and is asked on.
    #[test]
    fn a_group_reads_a_search_s_keys_as_the_hosted_search() {
        for (f, q, want) in [
            ("cargo", "pa%67e=2&q=x", "pa%67e=2&q=x&per_page=100"),
            ("cargo", "q=x&page=2&per_page", "q=x&per_page&per_page=100"),
            ("npm", "fro%6D=5&text=x&size", "text=x&from=0&size=250"),
        ] {
            assert_eq!(member_query(f, q), want, "{f} {q}");
        }
    }

    /// A union's listing is made once, for a HEAD too: the HEAD has the
    /// GET's headers (its ETag, Content-Length, the CSP...) and sends
    /// no body, and an If-None-Match naming the tag is answered 304.
    #[tokio::test]
    async fn a_group_s_listing_is_made_once_for_a_head_too() {
        let entries = || {
            vec![
                ListEntry {
                    name: "a.txt".into(),
                    dir: false,
                    size: Some(3),
                    modified: None,
                },
                ListEntry {
                    name: "d".into(),
                    dir: true,
                    size: None,
                    modified: None,
                },
            ]
        };
        let made = || crate::serving::LISTINGS_MADE.with(|n| n.get());
        let mut got = Vec::new();
        for head in [false, true] {
            let before = made();
            let r = union_listing("/g/", entries(), "", &HeaderMap::new(), head, None).await;
            assert_eq!(made() - before, 1, "pages made for head {head}");
            let (parts, body) = r.into_parts();
            let b = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            got.push((parts.status, parts.headers, b));
        }
        let ((st, get, page), (head_st, head, sent)) = (&got[0], &got[1]);
        assert_eq!((st, get), (head_st, head));
        assert!(!page.is_empty() && sent.is_empty(), "{sent:?}");
        for k in [
            header::ETAG,
            header::CONTENT_LENGTH,
            header::CONTENT_SECURITY_POLICY,
            header::CONTENT_TYPE,
        ] {
            assert!(head.contains_key(&k), "{k}");
        }
        assert_eq!(head[header::CONTENT_LENGTH], page.len().to_string());
        let mut inm = HeaderMap::new();
        inm.insert(header::IF_NONE_MATCH, head[header::ETAG].clone());
        for head_asked in [false, true] {
            let r = union_listing("/g/", entries(), "", &inm, head_asked, None).await;
            assert_eq!(
                (r.status(), &r.headers()[header::ETAG]),
                (StatusCode::NOT_MODIFIED, &head[header::ETAG]),
                "head {head_asked}"
            );
        }
    }

    /// pypi's project list of `names` at a group, as its rules answer
    /// it to a request with headers `h`.
    fn pypi_root(
        names: &[String],
        h: &HeaderMap,
        head: bool,
        incomplete: Option<&str>,
    ) -> Response {
        let rules = crate::registry::get().group_rules("pypi").unwrap();
        rules
            .packages(names, h, head, incomplete)
            .unwrap()
            .map(Body::new)
    }

    /// pypi's project list at a group, HTML or JSON as asked: it says
    /// it varies by Accept, has an ETag of the body it sends (answered
    /// 304 to If-None-Match), and a HEAD has the GET's headers.
    #[tokio::test]
    async fn a_group_s_pypi_project_list() {
        let names = v(&["hello-world", "other-pkg"]);
        let h = |r: &Response, k: header::HeaderName| {
            let all: Vec<&str> = r
                .headers()
                .get_all(k)
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            all.join(", ")
        };
        let mut tags = Vec::new();
        for accept in ["text/html", "application/vnd.pypi.simple.v1+json"] {
            let asked = |inm: Option<&str>| {
                let mut m = HeaderMap::new();
                m.insert(header::ACCEPT, HeaderValue::from_static(accept));
                if let Some(t) = inm {
                    m.insert(header::IF_NONE_MATCH, HeaderValue::from_str(t).unwrap());
                }
                m
            };
            let r = pypi_root(&names, &asked(None), false, None);
            let (etag, vary, len) = (
                h(&r, header::ETAG),
                h(&r, header::VARY),
                h(&r, header::CONTENT_LENGTH),
            );
            let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let want = format!("\"{}\"", pkgpod_base::Digest::of(&body).hex());
            assert_eq!(
                (etag.as_str(), vary.as_str(), len),
                (want.as_str(), "Accept", body.len().to_string()),
                "GET {accept}"
            );
            let r = pypi_root(&names, &asked(None), true, None);
            let got = (
                r.status(),
                h(&r, header::ETAG),
                h(&r, header::VARY),
                h(&r, header::CONTENT_LENGTH),
            );
            let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            assert_eq!(
                (got, b.len()),
                (
                    (
                        StatusCode::OK,
                        etag.clone(),
                        "Accept".into(),
                        body.len().to_string()
                    ),
                    0
                ),
                "HEAD {accept}"
            );
            // Its own ETag, or any: not modified; another's: the list.
            for (inm, st) in [
                (etag.as_str(), StatusCode::NOT_MODIFIED),
                ("*", StatusCode::NOT_MODIFIED),
                ("\"other\"", StatusCode::OK),
            ] {
                let r = pypi_root(&names, &asked(Some(inm)), false, None);
                let got = (
                    r.status(),
                    h(&r, header::ETAG),
                    h(&r, header::VARY),
                    h(&r, header::CACHE_CONTROL),
                );
                let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                assert_eq!(
                    (got, b.len()),
                    (
                        (st, etag.clone(), "Accept".into(), "no-cache".into()),
                        if st == StatusCode::OK { body.len() } else { 0 }
                    ),
                    "If-None-Match {inm} {accept}"
                );
            }
            tags.push(etag);
        }
        assert_ne!(tags[0], tags[1], "HTML and JSON are two bodies");
    }

    /// pypi's project list at a group is JSON or HTML by the q-values
    /// of Accept, as a hosted repository's: JSON refused (q=0) or
    /// weighed below HTML is HTML; `*/*` and no Accept are HTML.
    #[tokio::test]
    async fn a_group_s_pypi_project_list_weighs_accept() {
        let names = v(&["hello-world"]);
        let (json, html) = (
            "application/vnd.pypi.simple.v1+json",
            "text/html; charset=utf-8",
        );
        // "": no Accept.
        let html_asked = [
            "",
            "text/html",
            "*/*",
            "application/vnd.pypi.simple.v1+json;q=0, text/html",
            "application/vnd.pypi.simple.v1+json; q=0",
            "application/vnd.pypi.simple.v1+json; q=0.5, text/html",
            "application/vnd.pypi.simple.v1+json; q=0.2, */*; q=0.5",
        ];
        let json_asked = [
            json,
            "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
            "text/html; q=0.5, application/vnd.pypi.simple.v1+json",
        ];
        let cases = html_asked.map(|a| (a, html));
        for (accept, want) in cases.into_iter().chain(json_asked.map(|a| (a, json))) {
            let mut h = HeaderMap::new();
            if !accept.is_empty() {
                h.insert(header::ACCEPT, HeaderValue::from_static(accept));
            }
            let r = pypi_root(&names, &h, false, None);
            let ct = r.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .to_string();
            let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let body = String::from_utf8(b.to_vec()).unwrap();
            assert_eq!(
                (ct.as_str(), body.starts_with('{')),
                (want, want == json),
                "Accept {accept:?}"
            );
        }
    }

    /// pypi's project list at a group weighs every Accept line, as one
    /// list (RFC 9110, 5.3), not the first alone; a line that is not
    /// text is left out.
    #[tokio::test]
    async fn a_group_s_pypi_project_list_reads_every_accept_line() {
        let names = v(&["hello-world"]);
        let json = "application/vnd.pypi.simple.v1+json";
        let cases: [(&[&[u8]], &str); 3] = [
            (&[b"text/html; q=0.5", json.as_bytes()], json),
            (
                &[b"application/vnd.pypi.simple.v1+json; q=0.5", b"text/html"],
                "text/html; charset=utf-8",
            ),
            (&[b"text/html\xff", json.as_bytes()], json),
        ];
        let mut wrong = Vec::new();
        for (lines, want) in cases {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append(header::ACCEPT, HeaderValue::from_bytes(l).unwrap());
            }
            assert_eq!(h.get_all(header::ACCEPT).iter().count(), 2);
            let r = pypi_root(&names, &h, false, None);
            let ct = r.headers()[header::CONTENT_TYPE].to_str().unwrap();
            if ct != want {
                let shown: Vec<_> = lines.iter().map(|l| String::from_utf8_lossy(l)).collect();
                wrong.push(format!("{shown:?}: {ct}, {want} expected"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A union says how many of its members could not be read, in a
    /// header (naming none) and a line of its HTML, when some failed
    /// and not all; a member's search failed when it answered 5xx or
    /// what is not JSON, and searches nothing when it answered a 4xx.
    #[tokio::test]
    async fn a_union_says_it_is_incomplete() {
        let said = |u: Unread| {
            let r = u.mark(StatusCode::OK.into_response());
            let h = r.headers().get("pkgpod-incomplete");
            (h.map(|v| v.to_str().unwrap().to_string()), u.line())
        };
        let words = "1 of 2 members could not be read";
        assert_eq!(
            said(Unread { failed: 1, of: 2 }),
            (Some(words.into()), Some(format!("Incomplete: {words}.")))
        );
        for (failed, of) in [(0, 2), (2, 2), (0, 0)] {
            assert_eq!(
                said(Unread { failed, of }),
                (None, None),
                "{failed} of {of}"
            );
        }
        let answer = |st: StatusCode, body: &'static str| {
            let mut r = Response::new(Body::from(body));
            *r.status_mut() = st;
            r
        };
        for (st, body, want) in [
            (StatusCode::OK, "{\"objects\":[]}", "hits"),
            (StatusCode::NOT_FOUND, "Not Found", "not"),
            (StatusCode::BAD_REQUEST, "{}", "not"),
            (StatusCode::INTERNAL_SERVER_ERROR, "{}", "failed"),
            (StatusCode::BAD_GATEWAY, "", "failed"),
            (StatusCode::OK, "<html>", "failed"),
        ] {
            let got = match searched(answer(st, body)).await {
                Searched::Hits(_) => "hits",
                Searched::Not => "not",
                Searched::Failed(_) => "failed",
            };
            assert_eq!(got, want, "{st} {body}");
        }
        // pypi's project list: the line in its HTML (another ETag), the
        // JSON as it was.
        let names = v(&["hello-world"]);
        let line = format!("Incomplete: {words}.");
        for accept in ["text/html", "application/vnd.pypi.simple.v1+json"] {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT, HeaderValue::from_static(accept));
            let mut got = Vec::new();
            for l in [None, Some(line.as_str())] {
                let r = pypi_root(&names, &h, false, l);
                let etag = r.headers()[header::ETAG].to_str().unwrap().to_string();
                let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                got.push((etag, String::from_utf8(b.to_vec()).unwrap()));
            }
            let html = accept == "text/html";
            assert_eq!(
                got[1].1.replace(&format!("<p>{line}</p>\n"), ""),
                got[0].1,
                "{accept}"
            );
            assert_eq!(got[1].1.contains(&line), html, "{accept}");
            assert_eq!(got[0].0 != got[1].0, html, "{accept}");
        }
    }

    /// What each request through a pypi group asks of its members: its
    /// address the group's note; `simple` the members' project list, with
    /// its slash or without (then redirected); a project's page or file
    /// the member that has the project, by its name normalized (one that
    /// normalizes to nothing too); a label's path nothing; any other the
    /// first member that answers.
    #[test]
    fn pypi_what_a_group_asks() {
        let name = |n: &str| Ask::Name(n.into());
        let rows: &[(&[&str], bool, Ask)] = &[
            (&[], false, Ask::Note),
            (&[], true, Ask::Note),
            (&["simple"], true, Ask::Packages),
            (&["simple"], false, Ask::Packages),
            (&["simple", "Hello_World"], true, name("hello-world")),
            (&["simple", "hello-world"], false, name("hello-world")),
            (&["simple", "Up_Pkg", "x"], true, name("up-pkg")),
            (&["simple", "index.json"], false, name("index-json")),
            (&["simple", "a b"], true, name("a b")),
            (&["simple", "-"], true, name("")),
            (&["simple", ""], true, name("")),
            (
                &["files", "Up_Pkg", "up_pkg-1.0.0-py3-none-any.whl"],
                false,
                name("up-pkg"),
            ),
            (&["files", "-", "x-1.0.tar.gz"], false, name("")),
            (&["files", "acme"], true, name("acme")),
            (&["files"], true, Ask::First),
            (&["legacy"], true, Ask::First),
            (&["x", "@y"], false, Ask::First),
            (&[""], false, Ask::First),
            (&["@x", "simple"], true, Ask::Nothing),
            (&["@first", "simple", "hello"], true, Ask::Nothing),
            (&["@first"], false, Ask::Nothing),
        ];
        for (rel, dir_url, want) in rows {
            assert_eq!(&ask("pypi", &v(rel), *dir_url), want, "{rel:?} {dir_url}");
        }
    }

    /// A group's union asks, and counts among the members it could not
    /// read, its hosted members and in a listing a files proxy (whose
    /// upstream's listing it reads); a proxy of another format has no
    /// tree to list and takes no search, and is not asked. A group of a
    /// hosted member that fails and such a proxy then read no member:
    /// its answer says nothing of being incomplete, as when no member
    /// could be read.
    #[test]
    fn a_group_s_union_counts_the_members_it_asks() {
        use crate::serving::proxy::tests::{app, proxy_repo};
        let (_d, app) = app();
        for (f, a) in [
            ("files", Ask::Listing),
            ("maven", Ask::Listing),
            ("pypi", Ask::Packages),
            ("npm", Ask::Search),
            ("cargo", Ask::Search),
        ] {
            let (p, h) = (format!("grpu-{f}-up"), format!("grpu-{f}"));
            proxy_repo(&app, &p, f, "http://127.0.0.1:9/");
            made(&app, &h, f, true, None);
            let ms = [&p, &h].map(|n| app.served(n).unwrap()).to_vec();
            let (asked, mut unread) = unioned(&a, ms);
            let names: Vec<&str> = asked.iter().map(|m| m.repo.name.as_str()).collect();
            let files = f == "files";
            let want = if files {
                vec![&p[..], &h]
            } else {
                vec![&h[..]]
            };
            let n = want.len();
            assert_eq!((names, unread), (want, Unread::of(n)), "{f}");
            // The member asked first fails: the files proxy, or the
            // hosted member, the only one asked.
            unread.failed = 1;
            let words = files.then(|| "1 of 2 members could not be read".to_string());
            assert_eq!(unread.words(), words, "{f}");
        }
    }

    /// What pypi groups `gs` log, each of a public proxy `<g>-up` whose
    /// upstream answers 503, for GETs of `paths` (each answered 502):
    /// each group's warnings, in order.
    async fn failed_member_warnings(gs: &[&str], paths: &[&str]) -> Vec<Vec<String>> {
        use crate::serving::proxy::tests::{app, get, proxy_repo, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let up = stub(|_, _, c| reply(c, "503 Service Unavailable", b""));
        for g in gs {
            let m = format!("{g}-up");
            proxy_repo(&app, &m, "pypi", &up);
            let n = pkgpod_engine::NewRepo {
                name: g.to_string(),
                format: "pypi".into(),
                kind: Kind::Group,
                storage: None,
                settings: json!({"members": [m], "visibility": "public"}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        for p in paths {
            assert_eq!(get(&app, p).await.0, 502, "{p}");
        }
        let all = w.0.lock().unwrap().clone();
        gs.iter()
            .map(|g| {
                let of = format!("{g}: ");
                all.iter().filter(|m| m.starts_with(&of)).cloned().collect()
            })
            .collect()
    }

    /// A member that could not be asked is logged on one line: the name
    /// asked for comes from the request's path, decoded, and the
    /// member's error may quote it (as the URL it asked for), so a
    /// newline in it is escaped, not written into the log.
    #[tokio::test]
    async fn a_group_logs_a_failed_member_on_one_line() {
        let got = failed_member_warnings(&["grplog-esc"], &["/grplog-esc/simple/hello%0Aforged/"])
            .await
            .remove(0);
        assert_eq!(got.len(), 1, "{got:?}");
        let m = &got[0];
        assert!(!m.contains(['\n', '\r']), "a newline in the line: {m:?}");
        assert!(
            m.starts_with(
                r#"grplog-esc: its member grplog-esc-up could not be asked for "hello\nforged": "#
            ),
            "{m}"
        );
    }

    /// A member that cannot be asked is logged once a while per group,
    /// as a proxy's slow upstream is: not once per request, which a
    /// caller may send as fast as it likes.
    #[tokio::test]
    async fn a_group_logs_a_failed_member_once_a_while() {
        let got = failed_member_warnings(
            &["grplog-once", "grplog-other"],
            &[
                "/grplog-once/simple/hello/",
                "/grplog-once/simple/acme/",
                "/grplog-once/simple/hello/",
                "/grplog-other/simple/hello/",
            ],
        )
        .await;
        assert_eq!(
            got.iter().map(Vec::len).collect::<Vec<_>>(),
            [1, 1],
            "{got:?}"
        );
        // Told again once quiet for as long again after the last time,
        // each group on its own.
        let marks = Mutex::new(HashMap::new());
        let told = |g: &str, now: i64| crate::serving::proxy::once_a_while(&marks, g, now);
        let q = crate::serving::proxy::QUIET_SECS;
        assert!(told("g", 1000));
        assert!(!told("g", 1000 + q / 2));
        assert!(told("h", 1000 + q / 2));
        let last = 1000 + q / 2 + 2 * q - 1;
        assert!(!told("g", last), "renewed at {}", 1000 + q / 2);
        assert!(!told("g", last + 2 * q - 1));
        assert!(told("g", last + 4 * q - 1));
    }

    /// Makes public or private repository `name` of `format`: a group
    /// of `members`, or a hosted one.
    fn made(app: &App, name: &str, format: &str, public: bool, members: Option<&[&str]>) {
        let vis = |p: bool| if p { "public" } else { "private" };
        let (kind, settings) = match members {
            Some(ms) => (
                Kind::Group,
                json!({"members": ms, "visibility": vis(public)}),
            ),
            None => (Kind::Hosted, json!({"visibility": vis(public)})),
        };
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind,
            storage: None,
            settings,
        };
        app.engine.create_repo(n, "test").unwrap();
    }

    /// What the server answers an anonymous `method` of `path`: its
    /// status, Location, Content-Length and body.
    async fn answer(app: &Arc<App>, method: Method, path: &str) -> (u16, String, String, String) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        let r = crate::serving::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        let st = r.status().as_u16();
        let h = |k| {
            r.headers()
                .get(k)
                .map_or(String::new(), |v| v.to_str().unwrap().to_string())
        };
        let (loc, len) = (h(header::LOCATION), h(header::CONTENT_LENGTH));
        let b = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        (st, loc, len, String::from_utf8(b.to_vec()).unwrap())
    }

    /// A member that fails what the group asks it answers no reader of
    /// the group: a files proxy whose upstream answers 500, asked after
    /// a hosted member that has not the file, is not relayed with its
    /// upstream's address, the group answers 502 in its own words (a
    /// HEAD too), and logs the member, once a while.
    #[tokio::test]
    async fn a_group_answers_a_failed_member_in_its_own_words() {
        use crate::serving::proxy::tests::{app, proxy_repo, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let up = stub(|_, p, c| reply(c, "500 Internal Server Error", p.as_bytes()));
        proxy_repo(&app, "grpfirst-up", "files", &up);
        made(&app, "grpfirst-pub", "files", true, None);
        made(
            &app,
            "grpfirst",
            "files",
            true,
            Some(&["grpfirst-pub", "grpfirst-up"]),
        );
        let own = "grpfirst: a member could not be asked\n";
        for m in [Method::GET, Method::HEAD, Method::GET] {
            let (st, _, len, body) = answer(&app, m.clone(), "/grpfirst/dir/a.txt").await;
            let body_sent = if m == Method::HEAD { "" } else { own };
            assert_eq!(
                (st, len, body.as_str()),
                (502, own.len().to_string(), body_sent),
                "{m}"
            );
        }
        let warned: Vec<String> =
            w.0.lock()
                .unwrap()
                .iter()
                .filter(|m| m.starts_with("grpfirst: "))
                .cloned()
                .collect();
        assert_eq!(
            warned,
            [
                r#"grpfirst: its member grpfirst-up could not be asked for "dir/a.txt": it answered 502 Bad Gateway"#
            ],
        );
    }

    /// A member that has the name and then fails what it is asked for
    /// answers no reader of the group either: a maven proxy whose
    /// upstream has the artifact's metadata and answers 500 for its jar
    /// is not relayed with its upstream's address, the group answers
    /// 502 in its own words (a HEAD too), and logs the member, once a
    /// while. The member's other answers for the name, its 200 and its
    /// 404, are the group's as they are.
    #[tokio::test]
    async fn a_group_answers_a_found_member_s_failure_in_its_own_words() {
        use crate::serving::proxy::tests::{app, proxy_repo, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let meta: &[u8] =
            b"<metadata><groupId>org.acme</groupId><artifactId>hello</artifactId></metadata>\n";
        let up = stub(move |_, p, c| match p {
            "/org/acme/hello/maven-metadata.xml" => reply(c, "200 OK", meta),
            "/org/acme/hello/1.0.0/hello-1.0.0.jar" => {
                reply(c, "500 Internal Server Error", p.as_bytes())
            }
            _ => reply(c, "404 Not Found", b""),
        });
        proxy_repo(&app, "grpname-up", "maven", &up);
        made(&app, "grpname", "maven", true, Some(&["grpname-up"]));
        let rel = "org/acme/hello/1.0.0/hello-1.0.0.jar";
        // Asked of the member that has the name, not of the first that
        // answers.
        let segs: Vec<&str> = rel.split('/').collect();
        assert_eq!(
            ask("maven", &v(&segs), false),
            Ask::Name("org/acme/hello".into())
        );
        let own = "grpname: a member could not be asked\n";
        for m in [Method::GET, Method::HEAD, Method::GET] {
            let (st, _, len, body) = answer(&app, m.clone(), &format!("/grpname/{rel}")).await;
            assert!(
                !body.contains("127.0.0.1") && !body.contains("grpname-up"),
                "{m}: {body}"
            );
            let body_sent = if m == Method::HEAD { "" } else { own };
            assert_eq!(
                (st, len, body.as_str()),
                (502, own.len().to_string(), body_sent),
                "{m}"
            );
        }
        let path = "/grpname/org/acme/hello/maven-metadata.xml";
        let (st, _, _, body) = answer(&app, Method::GET, path).await;
        assert_eq!((st, body.as_bytes()), (200, meta));
        let path = "/grpname/org/acme/hello/1.0.0/hello-1.0.0.pom";
        assert_eq!(answer(&app, Method::GET, path).await.0, 404);
        let warned: Vec<String> =
            w.0.lock()
                .unwrap()
                .iter()
                .filter(|m| m.starts_with("grpname: "))
                .cloned()
                .collect();
        assert_eq!(
            warned,
            [
                r#"grpname: its member grpname-up could not be asked for "org/acme/hello/1.0.0/hello-1.0.0.jar": it answered 502 Bad Gateway"#
            ],
        );
    }

    /// The warnings of `w` about group `g`, in order.
    fn warned_of(w: &Warned, g: &str) -> Vec<String> {
        let of = format!("{g}: ");
        let all = w.0.lock().unwrap();
        all.iter().filter(|m| m.starts_with(&of)).cloned().collect()
    }

    /// A member a group's union could not read is logged on one line,
    /// as one that could not be asked is: with what was asked, whose
    /// directory comes from the request's path, decoded, so a newline
    /// in it is escaped, not written into the log.
    #[tokio::test]
    async fn a_group_logs_a_union_s_failed_member_on_one_line() {
        use crate::serving::proxy::tests::{app, proxy_repo, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let up = stub(|_, _, c| reply(c, "500 Internal Server Error", b""));
        proxy_repo(&app, "grpul-esc-up", "files", &up);
        made(&app, "grpul-esc", "files", true, Some(&["grpul-esc-up"]));
        let (st, ..) = answer(&app, Method::GET, "/grpul-esc/hello%0Aforged/").await;
        assert_eq!(st, 404);
        let got = warned_of(&w, "grpul-esc");
        assert_eq!(
            got,
            [format!(
                r#"grpul-esc: its member grpul-esc-up could not be listed for "hello\nforged/": the upstream answered 500 Internal Server Error for {up}hello%0Aforged/"#
            )],
        );
        assert!(!got[0].contains(['\n', '\r']), "{got:?}");
    }

    /// A union's member logged writes its error escaped too, as it may
    /// quote the request or the member's upstream: made up here, as no
    /// member's error holds a control character today (a proxy asks
    /// its upstream for the path percent-encoded). A search is logged
    /// with its query, which the caller wrote.
    #[test]
    fn a_group_logs_a_union_s_member_s_error_escaped() {
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (g, m) = ("grpul-err", "grpul-err-pub");
        let asked = "-/v1/search?text=hello\u{7f}";
        union_failed(g, m, "searched", asked, "it said no\nforged: \u{1b}[2J");
        assert_eq!(
            warned_of(&w, g),
            [
                r#"grpul-err: its member grpul-err-pub could not be searched for "-/v1/search?text=hello\u{7f}": it said no\nforged: \u{1b}[2J"#
            ],
        );
    }

    /// A member a group's union could not read is logged once a while,
    /// as one that could not be asked is, but under a mark of its own
    /// for each member: several fail in one request, as the union goes
    /// on past them, and each is told; a later listing, of the same
    /// directory or another, is not. Neither mark keeps the other's
    /// failure untold.
    #[tokio::test]
    async fn a_group_logs_a_union_s_failed_members_once_a_while() {
        use crate::serving::proxy::tests::{app, proxy_repo, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let up = stub(|_, _, c| reply(c, "500 Internal Server Error", b""));
        for p in ["grpul-once-a", "grpul-once-b", "grpul-other-up"] {
            proxy_repo(&app, p, "files", &up);
        }
        made(&app, "grpul-once-pub", "files", true, None);
        let ms = ["grpul-once-pub", "grpul-once-a", "grpul-once-b"];
        made(&app, "grpul-once", "files", true, Some(&ms));
        made(
            &app,
            "grpul-other",
            "files",
            true,
            Some(&["grpul-other-up"]),
        );
        for p in [
            "/grpul-once/dir/a.txt",
            "/grpul-once/",
            "/grpul-once/dir/",
            "/grpul-once/",
            "/grpul-once/dir/a.txt",
            "/grpul-other/",
            "/grpul-other/",
            "/grpul-other/a.txt",
        ] {
            answer(&app, Method::GET, p).await;
        }
        let listed = |g: &str, m: &str| {
            format!(
                r#"{g}: its member {m} could not be listed for "/": the upstream answered 500 Internal Server Error for {up}"#
            )
        };
        let asked = |g: &str, m: &str, p: &str| {
            format!(
                r#"{g}: its member {m} could not be asked for "{p}": it answered 502 Bad Gateway"#
            )
        };
        assert_eq!(
            warned_of(&w, "grpul-once"),
            [
                asked("grpul-once", "grpul-once-a", "dir/a.txt"),
                listed("grpul-once", "grpul-once-a"),
                listed("grpul-once", "grpul-once-b"),
            ],
        );
        assert_eq!(
            warned_of(&w, "grpul-other"),
            [
                listed("grpul-other", "grpul-other-up"),
                asked("grpul-other", "grpul-other-up", "a.txt"),
            ],
        );
    }

    /// A files group's address without its slash redirects to its
    /// listing, as a maven group's does, whatever its members: a proxy
    /// member's listing or failure is not answered there, nor is a
    /// group of no members not found there.
    #[tokio::test]
    async fn a_files_group_s_address_redirects_to_its_listing() {
        use crate::serving::proxy::tests::{app, proxy_repo, reply, stub};
        let (_d, app) = app();
        let up = stub(|_, p, c| reply(c, "500 Internal Server Error", p.as_bytes()));
        proxy_repo(&app, "grpslash-up", "files", &up);
        made(&app, "grpslash-pub", "files", true, None);
        made(
            &app,
            "grpslash",
            "files",
            true,
            Some(&["grpslash-pub", "grpslash-up"]),
        );
        made(&app, "grpslash-none", "files", true, Some(&[]));
        for (path, to) in [
            ("/grpslash", "/grpslash/"),
            ("/grpslash?sort=size", "/grpslash/"),
            ("/grpslash-none", "/grpslash-none/"),
        ] {
            for m in [Method::GET, Method::HEAD] {
                let got = answer(&app, m.clone(), path).await;
                let want = (308, to.into(), "0".into(), String::new());
                assert_eq!(got, want, "{m} {path}");
            }
        }
    }

    /// A pypi group's address is its own note whatever member is first:
    /// a hosted member's redirect and page are not answered there, as a
    /// proxy member's note is not. A caller who may not read the group
    /// is refused as before.
    #[tokio::test]
    async fn a_pypi_group_s_address_is_its_own_note() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        made(&app, "grpnote-pub", "pypi", true, None);
        made(&app, "grpnote", "pypi", true, Some(&["grpnote-pub"]));
        made(&app, "grpnote-priv", "pypi", false, Some(&["grpnote-pub"]));
        let note = "grpnote: a group of 1 pypi repository, read through: for each package the first of them that has it answers.\n\n  pip install --index-url http://localhost/grpnote/simple/ <project>\n\nPublish to a hosted repository.\n";
        for path in ["/grpnote", "/grpnote/"] {
            for m in [Method::GET, Method::HEAD] {
                let got = answer(&app, m.clone(), path).await;
                let body = if m == Method::HEAD { "" } else { note };
                let want = (200, String::new(), note.len().to_string(), body.into());
                assert_eq!(got, want, "{m} {path}");
            }
        }
        for path in ["/grpnote-priv", "/grpnote-priv/"] {
            assert_eq!(answer(&app, Method::GET, path).await.0, 401, "{path}");
        }
    }

    /// A write to npm's own endpoints (under `-/`) at an npm group or
    /// proxy (a dist-tag's) is a write, which an anonymous caller is
    /// asked to log in for, in npm's JSON with the server's challenge;
    /// one who logged in is answered as a hosted registry answers it:
    /// its 404, in its JSON, of its type and Cache-Control. `npm
    /// audit`'s POSTs are queries, answered so to every caller, as at a
    /// public hosted registry. The proxy's upstream is not asked.
    #[tokio::test]
    async fn a_group_or_proxy_answers_npm_s_own_writes_as_a_hosted_registry() {
        use crate::serving::proxy::tests::{app, proxy_repo};
        use base64::Engine;
        use tower::ServiceExt;
        let (_d, app) = app();
        app.auth.create_user("dev", "dev-password", false).unwrap();
        made(&app, "grpown-pub", "npm", true, None);
        made(&app, "grpown", "npm", true, Some(&["grpown-pub"]));
        proxy_repo(&app, "grpown-up", "npm", "http://127.0.0.1:9/");
        let dev = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("dev:dev-password")
        );
        let asked = |method: Method, path: String, logged_in: bool| {
            let mut req = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "localhost");
            if logged_in {
                req = req.header(header::AUTHORIZATION, dev.as_str());
            }
            let req = req.body(Body::empty()).unwrap();
            let app = app.clone();
            async move {
                let r = crate::serving::router(app).oneshot(req).await.unwrap();
                let h = |k| {
                    r.headers()
                        .get(k)
                        .map_or(String::new(), |v| v.to_str().unwrap().to_string())
                };
                let (st, ct, cc, challenge) = (
                    r.status().as_u16(),
                    h(header::CONTENT_TYPE),
                    h(header::CACHE_CONTROL),
                    h(header::WWW_AUTHENTICATE),
                );
                let b = axum::body::to_bytes(r.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (
                    st,
                    ct,
                    cc,
                    challenge,
                    String::from_utf8(b.to_vec()).unwrap(),
                )
            }
        };
        let audit = "-/npm/v1/security/audits/quick";
        let anon = asked(Method::POST, format!("/grpown-pub/{audit}"), false).await;
        assert_eq!(
            anon,
            (
                404,
                "application/json".into(),
                "no-cache".into(),
                String::new(),
                r#"{"error":"Not found"}"#.into()
            )
        );
        let login = (
            401,
            "application/json".into(),
            "no-cache".into(),
            "Basic realm=\"pkgpod\"".into(),
            r#"{"error":"authentication required"}"#.into(),
        );
        // As a hosted registry answers one who logged in.
        let hosted = asked(Method::POST, format!("/grpown-pub/{audit}"), true).await;
        assert_eq!(hosted.0, 404);
        for r in ["grpown", "grpown-up"] {
            for (m, rel) in [
                (Method::POST, audit),
                (Method::PUT, "-/package/hello/dist-tags/next"),
                (Method::DELETE, "-/package/hello/dist-tags/beta"),
            ] {
                let got = asked(m.clone(), format!("/{r}/{rel}"), true).await;
                assert_eq!(got, hosted, "{m} /{r}/{rel}");
                let want = if m == Method::POST { &anon } else { &login };
                let got = asked(m.clone(), format!("/{r}/{rel}"), false).await;
                assert_eq!(&got, want, "{m} /{r}/{rel} anonymous");
            }
        }
    }

    /// A package of a format as a hosted member holds it and clients ask
    /// for it: the state-tree path of one of its versions and that
    /// entry's meta (what its catalog row is read from), and requests
    /// for it in a group.
    struct Held {
        path: String,
        meta: Value,
        rels: Vec<Vec<String>>,
    }

    /// The canonical key of `h`, a package of `format`, checked to be the
    /// same wherever it is read: the format's `name_key` of its catalog
    /// name, the group's key of each request for it (whose `exact` is
    /// the directory the hosted member keeps it in, and whose `canon` is
    /// that key), and the format's key of the name a proxy asks its
    /// upstream for (some request is a proxy's). A key is its own key.
    fn names_key(format: &str, h: &Held) -> String {
        let reg = crate::registry::get();
        let f = reg
            .formats()
            .into_iter()
            .find(|f| f.id() == format)
            .unwrap();
        let g = rules(format).unwrap();
        let p = reg.proxy_rules(format).unwrap();
        let entry = pkgpod_engine::Entry::blob(pkgpod_base::Digest::of(b"x"), 1, h.meta.clone());
        let item = f.catalog(&h.path, &entry).expect(&h.path);
        let want = f.name_key(&item.name).expect(&item.name);
        let mut proxied = 0;
        for rel in &h.rels {
            let k = g.key(rel, false).unwrap_or_else(|| panic!("{rel:?}"));
            assert_eq!(k.canon, want, "{format} {rel:?} of {}", item.name);
            let dir = format!("{}/", k.exact);
            assert!(
                h.path.starts_with(&dir),
                "{format} {rel:?}: {dir} {}",
                h.path
            );
            if let Some(a) = p.classify(rel) {
                let at = f.name_key(&a.name);
                assert_eq!(at.as_ref(), Some(&want), "{format} {rel:?}: {}", a.name);
                proxied += 1;
            }
        }
        assert!(proxied > 0, "{format} {}: no proxy request", item.name);
        assert_eq!(f.name_key(&want).as_ref(), Some(&want), "{format}");
        want
    }

    /// Path `p`'s segments.
    fn segs(p: &str) -> Vec<String> {
        p.split('/').map(str::to_string).collect()
    }

    /// Whether the keys of the packages `same` are one, and every other's
    /// in `apart` another.
    fn names_apart(format: &str, same: &[Held], apart: &[Held]) {
        let one: Vec<String> = same.iter().map(|h| names_key(format, h)).collect();
        assert!(one.windows(2).all(|w| w[0] == w[1]), "{format}: {one:?}");
        for h in apart {
            let k = names_key(format, h);
            assert_ne!(k, one[0], "{format}: {k}");
        }
    }

    /// npm: a package's name as it is, its scope with it: its packument,
    /// a tarball and its dist-tags name it alike, a scope keeps it apart.
    #[test]
    fn names_npm_key_is_the_package_name_with_its_scope() {
        let held = |name: &str| {
            let file = format!("{}-1.0.0.tgz", name.rsplit('/').next().unwrap());
            let mut tags = segs("-/package");
            tags.extend(segs(name));
            tags.push("dist-tags".into());
            Held {
                path: pkgpod_npm::version_path(name, "1.0.0"),
                meta: json!({"manifest": {}, "shasum": "", "integrity": ""}),
                rels: vec![segs(name), segs(&format!("{name}/-/{file}")), tags],
            }
        };
        assert_eq!(names_key("npm", &held("@acme/hello")), "@acme/hello");
        names_apart(
            "npm",
            &[held("hello")],
            &[held("@acme/hello"), held("@hello/hello"), held("hello-js")],
        );
    }

    /// pypi: a project's PEP 503 name, whatever spelling it was
    /// published with and a client asks for (its page, a file).
    #[test]
    fn names_pypi_key_is_the_pep_503_name() {
        let held = |name: &str, asked: &str| Held {
            path: format!("{}/hello-1.0.tar.gz", pkgpod_pypi::normalize(name)),
            meta: json!({"name": name, "version": "1.0"}),
            rels: vec![
                vec!["simple".into(), asked.into()],
                vec!["files".into(), asked.into(), "hello-1.0.tar.gz".into()],
            ],
        };
        assert_eq!(
            names_key("pypi", &held("Hello_World", "hello-world")),
            "hello-world"
        );
        names_apart(
            "pypi",
            &[
                held("Hello_World", "hello-world"),
                held("hello.world", "Hello_World"),
                held("HELLO-world", "hello__world"),
                held("hello-_-World", "HELLO.WORLD"),
            ],
            &[
                held("helloworld", "helloworld"),
                held("hello-world2", "hello-world2"),
            ],
        );
    }

    /// cargo: a crate's name lower-case with `-` as `_`, as cargo looks
    /// a crate up: its index file and a download name it alike.
    #[test]
    fn names_cargo_key_folds_case_and_dashes() {
        let held = |name: &str| {
            let index = pkgpod_cargo::index_file(name).unwrap();
            Held {
                path: pkgpod_cargo::version_path(name, "1.0.0"),
                meta: json!({"entry": {"name": name, "vers": "1.0.0"}}),
                rels: vec![
                    segs(&format!("index/{index}")),
                    segs(&format!("api/v1/crates/{name}/1.0.0/download")),
                ],
            }
        };
        assert_eq!(names_key("cargo", &held("Hello-World")), "hello_world");
        names_apart(
            "cargo",
            &[
                held("Hello-World"),
                held("hello_world"),
                held("HELLO_world"),
            ],
            &[held("helloworld"), held("hello-world2")],
        );
    }

    /// go: a module's path escaped as its proxy paths are: its version
    /// list, `@latest` and a version's files name it alike; a module
    /// whose path differs by case is another.
    #[test]
    fn names_go_key_is_the_escaped_module_path() {
        let held = |module: &str| {
            let at = pkgpod_go::escape(module);
            Held {
                path: format!("{}.zip", pkgpod_go::version_base(module, "v1.0.0")),
                meta: json!({"module": module, "version": "v1.0.0"}),
                rels: vec![
                    segs(&format!("{at}/@v/list")),
                    segs(&format!("{at}/@latest")),
                    segs(&format!("{at}/@v/v1.0.0.zip")),
                    segs(&format!("{at}/@v/v1.0.0.mod")),
                ],
            }
        };
        assert_eq!(
            names_key("go", &held("example.com/Acme/hello")),
            "example.com/!acme/hello"
        );
        names_apart(
            "go",
            &[held("example.com/acme/hello")],
            &[
                held("example.com/Acme/hello"),
                held("example.com/acme/hello/v2"),
                held("example.com/acme"),
            ],
        );
    }

    /// maven: an artifact's `groupId:artifactId`: its metadata, a
    /// SNAPSHOT's, its files and their checksums name it alike.
    #[test]
    fn names_maven_key_is_group_and_artifact() {
        let held = |group: &str, artifact: &str| {
            let dir = format!("{}/{artifact}", group.replace('.', "/"));
            Held {
                path: format!("{dir}/1.0.0/{artifact}-1.0.0.pom"),
                meta: json!({"group": group, "artifact": artifact, "version": "1.0.0"}),
                rels: vec![
                    segs(&format!("{dir}/maven-metadata.xml")),
                    segs(&format!("{dir}/maven-metadata.xml.sha1")),
                    segs(&format!("{dir}/1.1.0-SNAPSHOT/maven-metadata.xml")),
                    segs(&format!("{dir}/1.0.0/{artifact}-1.0.0.jar")),
                    segs(&format!("{dir}/1.0.0/{artifact}-1.0.0.pom.sha1")),
                ],
            }
        };
        assert_eq!(
            names_key("maven", &held("com.acme", "hello")),
            "com.acme:hello"
        );
        names_apart(
            "maven",
            &[held("com.acme.tools", "hello")],
            &[
                held("com.acme", "hello"),
                held("com.acme.tools.hello", "hello"),
            ],
        );
    }

    /// A group's policy refusal, in each format's shape: go's 403, which
    /// stops a GOPROXY list where a 404 goes on to the next entry (or the
    /// source), npm's JSON error, plain text elsewhere; revalidated, its
    /// words the group's. A go module nested in one the group holds is
    /// held, by any shorter module path of it, and lies inside each
    /// shorter module (a 404 where a hosted member has one); a name of
    /// another format lies inside none.
    #[tokio::test]
    async fn choose_refusals_and_held_keys_by_format() {
        let kept = "g: hello: kept for this group's own members; not looked up upstream";
        for (f, st, ct, body) in [
            ("go", 403, "text/plain; charset=utf-8", format!("{kept}\n")),
            (
                "npm",
                404,
                "application/json",
                json!({ "error": kept }).to_string(),
            ),
            (
                "pypi",
                404,
                "text/plain; charset=utf-8",
                format!("{kept}\n"),
            ),
            (
                "cargo",
                404,
                "text/plain; charset=utf-8",
                format!("{kept}\n"),
            ),
            (
                "maven",
                404,
                "text/plain; charset=utf-8",
                format!("{kept}\n"),
            ),
            (
                "files",
                404,
                "text/plain; charset=utf-8",
                format!("{kept}\n"),
            ),
        ] {
            let c = Choice::Kept(pkgpod_proto::group::Why::Held);
            let r = refused(rules(f), "g", "hello", c);
            let h = |k| r.headers().get(k).unwrap().to_str().unwrap().to_string();
            let got = (
                r.status().as_u16(),
                h(header::CONTENT_TYPE),
                h(header::CACHE_CONTROL),
            );
            assert_eq!(got, (st, ct.to_string(), "no-cache".to_string()), "{f}");
            let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&b), body, "{f}");
        }
        let r = refused(rules("go"), "g", "example.com/evil", Choice::Blocked);
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        assert_eq!(b, "g: example.com/evil: blocked in this group\n");
        let go = rules("go").unwrap();
        assert_eq!(
            go.held_keys("example.com/!acme/hello/sub"),
            [
                "example.com",
                "example.com/!acme",
                "example.com/!acme/hello",
                "example.com/!acme/hello/sub"
            ]
        );
        assert_eq!(
            go.enclosing("example.com/!acme/hello/sub"),
            [
                "example.com/@v",
                "example.com/!acme/@v",
                "example.com/!acme/hello/@v"
            ]
        );
        for f in ["npm", "pypi", "cargo", "maven", "files"] {
            let x = rules(f).unwrap();
            assert!(x.enclosing("a/b").is_empty(), "{f}");
        }
        for f in ["npm", "pypi", "cargo", "maven"] {
            let x = rules(f).unwrap();
            assert_eq!(x.held_keys("a/b"), ["a/b"], "{f}");
            assert!(!x.by_path(), "{f}");
        }
        assert!(rules("files").unwrap().by_path());
    }

    /// The formats a group asks by package name keep names; files, whose
    /// groups ask by path, keeps none, nor does a format without groups.
    #[test]
    fn names_formats_with_names_are_those_whose_groups_ask_by_them() {
        let reg = crate::registry::get();
        for f in reg.formats() {
            let keeps = f.name_key("hello").is_some();
            let named = matches!(f.id(), "npm" | "pypi" | "cargo" | "go" | "maven" | "oci");
            assert_eq!(keeps, named, "{}", f.id());
            if keeps {
                assert!(f.groups(), "{}", f.id());
            }
        }
    }
}
