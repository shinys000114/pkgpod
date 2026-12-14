// SPDX-License-Identifier: AGPL-3.0-only

//! Making a repository (four questions; a format's team set of three),
//! and the words the console says repositories and their syncs in.

use super::*;

// ---- repositories ----

/// Where a repository without an address of its own is reached: an
/// origin (`<origin>/<name>/`) and a word on it (empty, or one of
/// [`HERE_ALONE`], [`HERE_ALONE_FIX`]).
pub(crate) struct Unaddressed {
    pub(crate) origin: String,
    pub(crate) note: &'static str,
}

/// Said after the loopback address a serving listener is bound to.
pub(crate) const HERE_ALONE: &str = "on this machine alone";
/// Said in its place to who can give the repository an address.
pub(crate) const HERE_ALONE_FIX: &str =
    "on this machine alone: behind your proxy, give it its own address";

/// Where repository `name` (a new one: None), without an address of its
/// own, is reached, the console reached at `host`. A host whose page
/// lists such repositories at its root covers it: that host (the one
/// reached first). Else the first serving listener as it is bound: one
/// bound to every address of the machine at the console's host name;
/// one bound to the loopback at that address, with [`HERE_ALONE`] (to
/// who `can_change` its address, [`HERE_ALONE_FIX`]); another at its
/// own address. Every reader is told the same address: it is the one
/// they install from. Not the console's host name with the listener's
/// port where the listener is not on it: behind a proxy, that is no
/// address at all. Every address the console gives such a repository
/// starts so ([`base_url`]).
pub(crate) fn unaddressed(
    app: &App,
    host: &str,
    name: Option<&str>,
    can_change: bool,
) -> Unaddressed {
    Unaddressing::read(app, host).of(name, can_change)
}

/// What [`unaddressed`] reads, read once for a page of many
/// repositories (home's rows).
pub(crate) struct Unaddressing {
    table: Option<Arc<crate::routes::Table>>,
    /// The hosts with a page whose root lists the repositories without
    /// an address (no address of the host takes its root): (host, its
    /// origin), the one the console was reached at first.
    pages: Vec<(String, String)>,
    /// The first serving listener as it is bound ([`bound_origin`]).
    bound: Option<(String, bool)>,
    /// Where that listener is bound to every address: the console's
    /// host name with its port.
    any: String,
}

impl Unaddressing {
    pub(crate) fn read(app: &App, host: &str) -> Unaddressing {
        let here = host.to_ascii_lowercase();
        let mut pages: Vec<(String, String)> = crate::serving::hosts::list(app)
            .unwrap_or_default()
            .iter()
            .filter(|h| !h["page"].is_null() && h["root_repo"].is_null())
            .filter_map(|h| {
                let url = h["url"].as_str()?.trim_end_matches('/').to_string();
                Some((h["host"].as_str()?.to_string(), url))
            })
            .collect();
        pages.sort_by_key(|(h, _)| *h != here);
        let l = crate::ops::listeners::list(&app.db)
            .ok()
            .and_then(|v| v.into_iter().find(|l| l.enabled));
        let bound = l
            .as_ref()
            .and_then(|l| bound_origin(&l.addr, !l.cert.is_empty()));
        Unaddressing {
            table: app.routes().ok(),
            pages,
            any: match bound {
                None => any_origin(l.as_ref(), host),
                Some(_) => String::new(),
            },
            bound,
        }
    }

    /// [`unaddressed`] of `name`.
    pub(crate) fn of(&self, name: Option<&str>, can_change: bool) -> Unaddressed {
        let at = |origin: &str, note| Unaddressed {
            origin: origin.to_string(),
            note,
        };
        // A page's host, unless an address of the host takes `/<name>/`
        // (but `name`'s own).
        let page = self.table.as_ref().and_then(|t| {
            self.pages.iter().find(|(h, _)| {
                name.is_none_or(|n| {
                    !matches!(
                        t.route(h, &[n.to_string()]),
                        crate::routes::Hit::Repo { repo, route: Some(_), .. } if repo != n
                    )
                })
            })
        });
        if let Some((_, o)) = page {
            return at(o, "");
        }
        match &self.bound {
            None => at(&self.any, ""),
            Some((o, true)) if can_change => at(o, HERE_ALONE_FIX),
            Some((o, true)) => at(o, HERE_ALONE),
            Some((o, false)) => at(o, ""),
        }
    }
}

/// Where serving listener `l` (none: the default port), bound to every
/// address of the machine, is reached as the console is reached at
/// `host`: that host name with the listener's scheme and port
/// (`http://pkg.example.org:8080`).
fn any_origin(l: Option<&crate::ops::listeners::Listener>, host: &str) -> String {
    let (scheme, port) = match l {
        Some(l) => (
            if l.cert.is_empty() { "http" } else { "https" },
            l.addr.rsplit_once(':').map_or("8080", |x| x.1),
        ),
        None => ("http", "8080"),
    };
    let name = crate::routes::host_name(host);
    let name = if name.is_empty() { "localhost" } else { name };
    match (scheme, port) {
        ("http", "80") | ("https", "443") => format!("{scheme}://{name}"),
        _ => format!("{scheme}://{name}:{port}"),
    }
}

/// A serving listener's origin as it is bound (`addr`, with TLS or
/// not), and whether that is the loopback; None where it is bound to
/// every address of the machine (`0.0.0.0`, `[::]`, `:8080`).
pub(crate) fn bound_origin(addr: &str, tls: bool) -> Option<(String, bool)> {
    let addr = addr.trim();
    let (h, port, here) = match addr.parse::<std::net::SocketAddr>() {
        Ok(a) if a.ip().is_unspecified() => return None,
        Ok(std::net::SocketAddr::V4(a)) => (a.ip().to_string(), a.port(), a.ip().is_loopback()),
        Ok(std::net::SocketAddr::V6(a)) => {
            (format!("[{}]", a.ip()), a.port(), a.ip().is_loopback())
        }
        Err(_) => {
            let (h, p) = addr.rsplit_once(':')?;
            if h.is_empty() || h == "*" {
                return None;
            }
            let h = h.to_ascii_lowercase();
            let here = h == "localhost";
            (h, p.parse().ok()?, here)
        }
    };
    let scheme = if tls { "https" } else { "http" };
    Some(match (tls, port) {
        (false, 80) | (true, 443) => (format!("{scheme}://{h}"), here),
        _ => (format!("{scheme}://{h}:{port}"), here),
    })
}

/// A sync's state in words, when, and its colour.
pub(crate) fn sync_words(
    state: &str,
    created: i64,
    started: Option<i64>,
    finished: Option<i64>,
) -> (String, String, String) {
    let (words, at, colour) = match state {
        "running" => ("syncing since", started, "run"),
        "queued" => ("sync queued ·", Some(created), "run"),
        "ok" => ("synced ·", finished, "ok"),
        "cancelled" => ("sync cancelled ·", finished, "bad"),
        "stopped" => ("sync stopped with the server ·", finished, "bad"),
        _ => ("sync failed ·", finished, "bad"),
    };
    (words.into(), when(at), colour.into())
}

pub(crate) fn kind_rank(kind: &str) -> u8 {
    match kind {
        "hosted" => 0,
        "mirror" => 2,
        "proxy" => 3,
        _ => 4,
    }
}

/// A kind's tab on the list: `Hosted`, `Proxies`.
pub(crate) fn kind_tab(kind: &str) -> String {
    match kind {
        "hosted" => "Hosted".into(),
        "proxy" => "Proxies".into(),
        k => {
            let mut c = k.chars();
            c.next().map_or(String::new(), |f| {
                format!("{}{}s", f.to_uppercase(), c.as_str())
            })
        }
    }
}

pub(crate) fn when(t: Option<i64>) -> String {
    t.and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map(|t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

pub(crate) fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        v => v.to_string(),
    }
}

pub(crate) fn strs(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().map(s).collect()
}

// ---- a new repository: four questions ----

/// A format to pick: what a repository holds.
pub struct NewFormat {
    pub id: String,
    pub title: String,
    pub blurb: String,
    /// The kinds it may be, in the questions' order, space separated.
    pub kinds: String,
    /// The public registry its proxies fetch from unless told, said
    /// (empty: none, and no team set).
    pub registry: String,
    /// The name the team set gives the cache of that registry.
    pub cache: String,
}

/// An upstream to pick: an archive to mirror or a registry to proxy,
/// with the settings it fills in (the address alone: another one).
pub struct NewUpstream {
    pub format: String,
    pub kind: &'static str,
    pub title: String,
    pub url: String,
    pub dists: String,
    pub components: String,
    pub architectures: String,
    /// The name it suggests for the repository.
    pub name: String,
}

/// A repository a new group may read: name, format, its kind said, and
/// who may read it (a group is no more open than any of its members).
pub struct NewMember {
    pub name: String,
    pub format: String,
    pub kind: &'static str,
    pub readers: &'static str,
}

/// What a repository of a format and kind needs that the questions do
/// not ask: settings it is refused or useless without.
pub struct NewNeed {
    pub format: String,
    pub kind: &'static str,
    pub fields: Vec<FormField>,
    /// A hosted Debian repository's dists (it takes no upload without
    /// one), a group a line.
    pub dists: bool,
    /// The format whose clients check what the server signs, when there
    /// is no key to sign with yet (deb, rpm, arch); else empty.
    pub sign: &'static str,
}

#[derive(Template)]
#[template(path = "new_repo.html")]
pub(crate) struct NewRepoPage {
    pub(crate) s: Shell,
    /// The formats most ask for, then the others.
    pub(crate) main: Vec<NewFormat>,
    pub(crate) more: Vec<NewFormat>,
    /// Some of the others, for the "More formats…" tile.
    pub(crate) more_line: String,
    pub(crate) upstreams: Vec<NewUpstream>,
    pub(crate) members: Vec<NewMember>,
    pub(crate) needs: Vec<NewNeed>,
    pub(crate) storages: Vec<String>,
    /// The user id offered for a first key.
    pub(crate) key_uid: String,
    /// Where a repository's address starts, as the serving listener
    /// is bound or a host page covers it, and a word on it
    /// ([`unaddressed`]).
    pub(crate) origin: String,
    pub(crate) origin_note: &'static str,
    /// What a preset answered: a format, a kind, the team set.
    pub(crate) format: String,
    pub(crate) kind: String,
    pub(crate) team: bool,
}

/// The formats the first question shows as tiles, in order, as people
/// call them, and what they hold.
const MAIN_FORMATS: [(&str, &str, &str); 5] = [
    ("deb", "Debian / Ubuntu", "apt packages"),
    ("pypi", "Python", "pip packages"),
    ("npm", "npm", "JavaScript packages"),
    ("oci", "Containers", "docker and OCI images"),
    ("files", "Files", "images, tarballs, anything"),
];

/// The archives a Debian mirror is made of with a pick: name, address,
/// dists, components, architectures.
const DEB_MIRRORS: [(&str, &str, &str, &str, &str, &str); 3] = [
    (
        "Debian",
        "debian",
        "http://deb.debian.org/debian/",
        "trixie, trixie-updates",
        "main",
        "amd64",
    ),
    (
        "Ubuntu",
        "ubuntu",
        "http://archive.ubuntu.com/ubuntu/",
        "noble, noble-updates, noble-security",
        "main, restricted, universe, multiverse",
        "amd64",
    ),
    (
        "Ubuntu ports",
        "ubuntu-ports",
        "http://ports.ubuntu.com/ubuntu-ports/",
        "noble, noble-updates, noble-security",
        "main, restricted, universe, multiverse",
        "arm64",
    ),
];

/// A format's public registry as people call it, and the name of a
/// cache of it (empty: the format's proxies have none).
pub(crate) fn registry_of(f: &dyn pkgpod_engine::Format) -> (String, String) {
    let up = f.proxy_upstream();
    if !f.proxy() || up.is_empty() {
        return (String::new(), String::new());
    }
    let (title, name) = match f.id() {
        "pypi" => ("pypi.org", "pypi"),
        "npm" => ("registry.npmjs.org", "npmjs"),
        "oci" => ("Docker Hub", "docker-hub"),
        "cargo" => ("crates.io", "crates-io"),
        "go" => ("proxy.golang.org", "golang"),
        "maven" => ("Maven Central", "maven-central"),
        _ => {
            let host = up.split("://").last().unwrap_or(up);
            let host = host.split('/').next().unwrap_or(host);
            return (host.to_string(), format!("{}-proxy", f.id()));
        }
    };
    (title.into(), name.into())
}

/// What a hosted repository of a format holds, for its tile.
fn format_blurb(id: &str) -> &'static str {
    match id {
        "cargo" => "Rust crates for cargo",
        "go" => "Go modules",
        "apk" => "Alpine packages",
        "rpm" => "RPM packages for dnf and yum",
        "helm" => "Helm charts",
        "maven" => "Java artifacts for Maven and Gradle",
        "gems" => "Ruby gems",
        "arch" => "Arch packages for pacman",
        "nuget" => ".NET packages",
        "composer" => "PHP packages for Composer",
        "conda" => "conda packages",
        "cran" => "R packages",
        "pub" => "Dart and Flutter packages",
        "ipk" => "opkg feeds for OpenWrt and Yocto",
        "terraform" => "Terraform providers and modules",
        "galaxy" => "Ansible collections",
        "conan" => "C and C++ packages for Conan",
        "swift" => "Swift packages",
        _ => "",
    }
}

/// The settings of a format and kind a repository is refused or useless
/// without, which the questions do not ask: an http mirror's places
/// (its format checks them when it is made), a hosted Debian
/// repository's dists (taken apart from its settings).
fn needed_fields(format: &str, kind: Kind) -> &'static [&'static str] {
    match (format, kind) {
        ("apk", Kind::Mirror) => &["branches", "repos", "architectures"],
        ("arch", Kind::Mirror) => &["repos", "architectures"],
        _ => &[],
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct NewQ {
    #[serde(default)]
    preset: String,
}

/// A new repository: four questions, some answered by a preset.
pub(crate) async fn new_repo_page(
    st: St,
    v: Viewer,
    headers: HeaderMap,
    Query(q): Query<NewQ>,
) -> Response {
    let s = v.shell("repos").await;
    page(s, new_repo_of(st, v, headers, q).await)
}

async fn new_repo_of(State(app): St, v: Viewer, headers: HeaderMap, q: NewQ) -> Result<Response> {
    app.require_admin(&v.caller)?;
    let host = host_of(&headers);
    let hints = settings_hints(&app);
    let has_key = !app.keys.list()?.is_empty();
    let mut main = Vec::new();
    let mut more = Vec::new();
    let mut upstreams = Vec::new();
    let mut needs = Vec::new();
    for f in app.engine.formats() {
        let mut kinds: Vec<Kind> = f.kinds().to_vec();
        if f.proxy() {
            kinds.push(Kind::Proxy);
        }
        if f.groups() {
            kinds.push(Kind::Group);
        }
        kinds.sort_by_key(|k| kind_rank(k.as_str()));
        kinds.dedup();
        let (registry, cache) = registry_of(f.as_ref());
        for k in &kinds {
            match k {
                Kind::Mirror if f.id() == "deb" => {
                    upstreams.extend(DEB_MIRRORS.iter().map(|(t, n, u, d, c, a)| NewUpstream {
                        format: "deb".into(),
                        kind: "mirror",
                        title: t.to_string(),
                        url: u.to_string(),
                        dists: d.to_string(),
                        components: c.to_string(),
                        architectures: a.to_string(),
                        name: n.to_string(),
                    }));
                }
                Kind::Proxy if !registry.is_empty() => upstreams.push(NewUpstream {
                    format: f.id().into(),
                    kind: "proxy",
                    title: registry.clone(),
                    url: f.proxy_upstream().into(),
                    dists: String::new(),
                    components: String::new(),
                    architectures: String::new(),
                    name: cache.clone(),
                }),
                _ => {}
            }
            if matches!(k, Kind::Mirror | Kind::Proxy) {
                upstreams.push(NewUpstream {
                    format: f.id().into(),
                    kind: if *k == Kind::Mirror {
                        "mirror"
                    } else {
                        "proxy"
                    },
                    title: "Another address…".into(),
                    url: String::new(),
                    dists: String::new(),
                    components: String::new(),
                    architectures: String::new(),
                    name: String::new(),
                });
            }
            let sign = match (f.id(), k) {
                ("deb" | "rpm" | "arch", Kind::Hosted) if !has_key => f.id(),
                _ => "",
            };
            let dists = f.id() == "deb" && *k == Kind::Hosted;
            let wanted = needed_fields(f.id(), *k);
            if sign.is_empty() && !dists && wanted.is_empty() {
                continue;
            }
            let all = app.engine.fields(f.id(), *k)?;
            let fields: Vec<Field> = all
                .into_iter()
                .filter(|x| wanted.contains(&x.name))
                .collect();
            needs.push(NewNeed {
                format: f.id().into(),
                kind: k.as_str(),
                fields: form_fields(&fields, &Value::Null, "settings", &hints),
                dists,
                sign,
            });
        }
        let one = |title: &str, blurb: &str| NewFormat {
            id: f.id().into(),
            title: title.into(),
            blurb: blurb.into(),
            kinds: kinds.iter().map(Kind::as_str).collect::<Vec<_>>().join(" "),
            registry: registry.clone(),
            cache: cache.clone(),
        };
        match MAIN_FORMATS.iter().position(|(id, ..)| *id == f.id()) {
            Some(i) => main.push((i, one(MAIN_FORMATS[i].1, MAIN_FORMATS[i].2))),
            None => more.push(one(f.title(), format_blurb(f.id()))),
        }
    }
    main.sort_by_key(|(i, _)| *i);
    more.sort_by_key(|f| f.title.to_lowercase());
    let mut members: Vec<NewMember> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| r.kind != Kind::Group)
        .map(|r| NewMember {
            kind: match r.kind {
                Kind::Hosted => "Hosted",
                Kind::Mirror => "Mirror",
                _ => "Proxy",
            },
            // As "Who can read it" says it.
            readers: match crate::serving::visibility(&app, &r).as_str() {
                "public" => "anyone",
                "internal" => "anyone with an account",
                _ => "people given access",
            },
            name: r.name,
            format: r.format,
        })
        .collect();
    members.sort_by(|a, b| (member_rank(a.kind), &a.name).cmp(&(member_rank(b.kind), &b.name)));
    let (format, kind, team) = match q.preset.as_str() {
        "hosted" => ("", "hosted", false),
        "mirror" => ("deb", "mirror", false),
        "proxy" => ("pypi", "proxy", false),
        "team" => ("npm", "group", true),
        _ => ("", "", false),
    };
    let storages = app.engine.storages()?.into_iter().map(|(n, _)| n).collect();
    let more_line = more
        .iter()
        .take(5)
        .map(|f| f.title.as_str())
        .collect::<Vec<_>>()
        .join(", ")
        + "…";
    let name = crate::routes::host_name(&host).to_string();
    let at = api::blocking(&app, move |app| Ok(unaddressed(app, &host, None, true))).await?;
    Ok(render(&NewRepoPage {
        s: v.shell("repos").await,
        main: main.into_iter().map(|(_, f)| f).collect(),
        more,
        more_line,
        upstreams,
        members,
        needs,
        storages,
        key_uid: format!(
            "pkgpod packages <packages@{}>",
            if name.is_empty() { "localhost" } else { &name }
        ),
        origin: at.origin,
        origin_note: at.note,
        format: format.into(),
        kind: kind.into(),
        team,
    }))
}

/// Where a member is listed: what a group reads first, first.
fn member_rank(kind: &str) -> u8 {
    match kind {
        "Hosted" => 0,
        "Mirror" => 1,
        _ => 2,
    }
}

/// The console page of the person who sent a form: by the session's
/// cookie and its CSRF token, which htmx sends as a header and a form
/// posted without the console's script in its body (`csrf`).
fn form_viewer(
    app: &Arc<App>,
    h: &HeaderMap,
    form: &[(String, String)],
) -> Result<Viewer, Box<Response>> {
    let sid = api::cookie(h, api::session_cookie(app, h))
        .ok_or_else(|| Box::new(ToLogin.into_response()))?;
    let (user, csrf) = app
        .auth
        .session(&sid)
        .ok_or_else(|| Box::new(ToLogin.into_response()))?;
    let sent = match h.get("x-csrf-token") {
        Some(v) => v.to_str().unwrap_or(""),
        None => form_get(form, "csrf"),
    };
    if sent.is_empty() || sent != csrf {
        let e = Error::Forbidden("missing or wrong X-CSRF-Token; reload the page".into());
        // Posted without the console's script: a page of its own.
        return Err(Box::new(if h.contains_key("x-csrf-token") {
            err_part(e)
        } else {
            page_err(
                Shell {
                    user: user.name.clone(),
                    admin: user.admin,
                    csrf,
                    ..Shell::anon()
                },
                e,
            )
        }));
    }
    Ok(Viewer {
        caller: Caller {
            user: Some(user.clone()),
            scope: None,
        },
        s: Shell {
            user: user.name.clone(),
            admin: user.admin,
            csrf,
            ..Shell::anon()
        },
        app: app.clone(),
        attn: std::sync::OnceLock::new(),
    })
}

/// What was made, where to go, what to say there, and the drawer to
/// open there (empty: none).
struct Made {
    name: String,
    to: String,
    said: String,
    open: &'static str,
}

/// Makes the repository the new-repository page's answers describe (or
/// the three of a team set), then goes to it: by `HX-Redirect` where
/// htmx sent the form (its CSRF token a header), saying what was made
/// on the next page; by a 303 where the form was posted without the
/// console's script (the token in its body), whose errors are a page.
pub(crate) async fn repo_create(
    State(app): St,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let v = match form_viewer(&app, &headers, &form) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let htmx = headers.contains_key("x-csrf-token");
    let made = create_of(&app, &v, &form).await;
    if !htmx {
        return match made {
            Ok(m) => Redirect::to(&m.to).into_response(),
            Err(e) => {
                let s = v.shell("repos").await;
                page_err(s, e)
            }
        };
    }
    match made {
        Ok(m) => {
            // Not shown: the page goes. What made says is the next
            // page's (app.js keeps it over the redirect).
            let mut r = msg(true, format!("created {}", m.name));
            let h = r.headers_mut();
            if let Ok(to) = HeaderValue::from_str(&m.to) {
                h.insert("HX-Redirect", to);
            }
            let said = json!({ "pkgpod-made": { "text": m.said, "open": m.open } }).to_string();
            if let Ok(t) = HeaderValue::from_str(&said) {
                h.insert("HX-Trigger", t);
            }
            r
        }
        Err(e) => err_part(e),
    }
}

/// The answers of the new-repository form, made.
async fn create_of(app: &Arc<App>, v: &Viewer, form: &[(String, String)]) -> Result<Made> {
    app.require_admin(&v.caller)?;
    // What was left empty is not an answer: the setting keeps its
    // default (an input of a question not asked is sent empty).
    let form: Vec<(String, String)> = form
        .iter()
        .filter(|(_, x)| !x.trim().is_empty())
        .cloned()
        .collect();
    let format = form_get(&form, "format").to_string();
    let kind = Kind::parse(form_get(&form, "kind")).map_err(|e| Error::field("kind", e))?;
    let name = form_get(&form, "name").trim().to_string();
    let storage = Some(form_get(&form, "storage").to_string()).filter(|s| !s.is_empty());
    if kind == Kind::Group && matches!(form_get(&form, "team"), "1" | "on" | "true") {
        return team_create(app, v, &form, &format, &name, storage).await;
    }
    let mut settings = form_settings(app, &form, &format, kind).await?;
    if kind == Kind::Group {
        settings["members"] = json!(members_of(app, &form, &format, &[], &[]).await?);
    }
    // A hosted Debian repository's dists, made with it (a group a line).
    let dists = if format == "deb" && kind == Kind::Hosted {
        pkgpod_deb::format::parse_dist_groups(form_get(&form, "dists"))?
    } else {
        Vec::new()
    };
    // Signed dists need a key: none made rather than one without them.
    if !dists.is_empty() && settings["sign"] != json!(false) && app.keys.list()?.is_empty() {
        return Err(Error::Invalid(
            "no signing key yet: make one (Make a signing key, above) first".into(),
        ));
    }
    let req = api::CreateReq {
        name: name.clone(),
        format,
        kind: kind.as_str().to_string(),
        storage,
        settings,
    };
    let (_, Json(r)) = api::repo_create(State(app.clone()), v.who(), Json(req)).await?;
    let name = s(&r["name"]);
    if !dists.is_empty() {
        add_dists(app, &name, &v.caller, dists)
            .await
            .map_err(|e| Error::Invalid(format!("created {name}, but not its dists: {e}")))?;
    }
    let at = format!("/r/{name}");
    Ok(match kind {
        Kind::Hosted => Made {
            to: at,
            said: format!("Made {name}. Add packages, or set up a machine to use it."),
            open: "install",
            name,
        },
        Kind::Mirror => {
            let started = api::sync(State(app.clone()), v.who(), Path(name.clone())).await;
            Made {
                to: at,
                said: match started {
                    Ok(_) => format!("Made {name}. The first sync has started."),
                    Err(e) => format!("Made {name}, but its first sync did not start: {}", told(e)),
                },
                open: "",
                name,
            }
        }
        _ => Made {
            to: at,
            said: format!("Made {name}."),
            open: "",
            name,
        },
    })
}

/// The settings `form` answers for a repository of `format` and `kind`:
/// those it sent alone, by the schema, so that every other keeps its
/// default (a box not sent is not false).
async fn form_settings(
    app: &Arc<App>,
    form: &[(String, String)],
    format: &str,
    kind: Kind,
) -> Result<Value> {
    let fields = app.engine.fields(format, kind)?;
    // Taken apart: a group's members (one a box), a hosted Debian
    // repository's dists (no setting).
    let sent: Vec<(String, String)> = form
        .iter()
        .filter(|(k, _)| k != "members" && !(k == "dists" && kind == Kind::Hosted))
        .cloned()
        .collect();
    form_values(&fields, &sent, true)
}

/// The members a new group of `format` reads, in order: `first` (made
/// with it), the repositories ticked that are no proxy, `then` (made
/// with it), the proxies ticked. One of another format is left out: the
/// boxes of every format are sent where the page's script is not there
/// to leave them out.
async fn members_of(
    app: &Arc<App>,
    form: &[(String, String)],
    format: &str,
    first: &[String],
    then: &[String],
) -> Result<Vec<String>> {
    let ticked: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "members")
        .map(|(_, x)| x.trim().to_string())
        .collect();
    let format = format.to_string();
    let kinds: HashMap<String, Kind> = api::blocking(app, move |app| {
        Ok(app
            .engine
            .repos()?
            .into_iter()
            .filter(|r| r.format == format && r.kind != Kind::Group)
            .map(|r| (r.name, r.kind))
            .collect())
    })
    .await?;
    let mut ticked: Vec<(String, Kind)> = ticked
        .into_iter()
        .filter_map(|m| kinds.get(&m).map(|k| (m, *k)))
        .collect();
    ticked.dedup();
    let (proxies, others): (Vec<_>, Vec<_>) =
        ticked.into_iter().partition(|(_, k)| *k == Kind::Proxy);
    Ok(first
        .iter()
        .cloned()
        .chain(others.into_iter().map(|(m, _)| m))
        .chain(then.iter().cloned())
        .chain(proxies.into_iter().map(|(m, _)| m))
        .collect())
}

/// A hosted Debian repository's first dists, in one version, made by
/// `caller` as a request's change is ([`api::actor_of`]).
async fn add_dists(
    app: &Arc<App>,
    name: &str,
    caller: &Caller,
    dists: Vec<(String, Vec<String>)>,
) -> Result<(), String> {
    let (app2, name2, c) = (app.clone(), name.to_string(), caller.clone());
    let made = pkgpod_proto::client::spawn_blocking(move || {
        let r = app2.engine.repo(&name2)?;
        let f = app2.engine.format(&r.format)?.clone();
        let reads = api::deps_reads(&app2, &c, &r.name);
        let by = api::actor_of(&app2, &c, &r.name, &reads);
        app2.engine.change(&r, by, |cx, e| {
            let mut done = Vec::new();
            for (d, comps) in &dists {
                let p = json!({"name": d, "components": comps});
                done.push(f.op(cx, "dist-set", &p, e)?);
            }
            Ok(done.join("; "))
        })
    })
    .await;
    match made {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(told(e)),
        Err(_) => Err(panicked()),
    }
}

/// A team set: a hosted repository for the team's own packages, a cache
/// of the format's public registry, and the group `name` reading them
/// (the hosted one first, with what else was ticked), all as open as
/// the group is asked to be (a group is read as its least open
/// member). All three or none: the names are checked first, and what
/// was made goes again if a later one fails.
async fn team_create(
    app: &Arc<App>,
    v: &Viewer,
    form: &[(String, String)],
    format: &str,
    name: &str,
    storage: Option<String>,
) -> Result<Made> {
    let f = app.engine.format(format)?.clone();
    let (registry, cache) = registry_of(f.as_ref());
    if registry.is_empty() || !f.groups() {
        return Err(Error::Invalid(format!(
            "{} has no public registry to cache: make the group's members first",
            f.title()
        )));
    }
    let hosted = format!("team-{format}");
    let names = [hosted.clone(), cache.clone(), name.to_string()];
    if names[2] == names[0] || names[2] == names[1] {
        return Err(Error::Invalid(format!(
            "{name} is the name of one of the two it reads: give the group another"
        )));
    }
    let taken: Vec<String> = {
        let names = names.to_vec();
        api::blocking(app, move |app| {
            Ok(names
                .into_iter()
                .filter(|n| app.engine.repo(n).is_ok())
                .collect())
        })
        .await?
    };
    if !taken.is_empty() {
        return Err(Error::Conflict(format!(
            "made none of the three: {} {} there already",
            taken.join(" and "),
            if taken.len() == 1 { "is" } else { "are" }
        )));
    }
    let visibility = form_get(form, "visibility");
    let open = |more: Value| {
        let mut s = json!({});
        if !visibility.is_empty() {
            s["visibility"] = json!(visibility);
        }
        if let (Some(s), Some(m)) = (s.as_object_mut(), more.as_object()) {
            s.extend(m.clone());
        }
        s
    };
    let members = members_of(app, form, format, &names[..1], &names[1..2]).await?;
    // The cache's registry: the public one, unless one is given (the
    // page asks none; a form posted otherwise may).
    let upstream = form_get(form, "upstream");
    let cached = if upstream.is_empty() {
        json!({})
    } else {
        json!({ "upstream": upstream })
    };
    let plan = [
        (Kind::Hosted, open(json!({}))),
        (Kind::Proxy, open(cached)),
        (Kind::Group, open(json!({ "members": members }))),
    ];
    let mut made: Vec<String> = Vec::new();
    for ((kind, settings), n) in plan.into_iter().zip(&names) {
        let req = api::CreateReq {
            name: n.clone(),
            format: format.to_string(),
            kind: kind.as_str().to_string(),
            storage: storage.clone(),
            settings,
        };
        if let Err(e) = api::repo_create(State(app.clone()), v.who(), Json(req)).await {
            let why = told(e);
            let (gone, actor) = (made.clone(), v.caller.name().to_string());
            let undone = api::blocking(app, move |app| {
                for m in gone.iter().rev() {
                    app.delete_repo(m, &actor, true)?;
                }
                Ok(())
            })
            .await;
            return Err(match undone {
                Ok(()) => Error::Invalid(format!("made none of the three: {n} failed: {why}")),
                Err(e) => Error::Invalid(format!(
                    "{n} failed: {why}; and {} could not be deleted again: {}",
                    made.join(" and "),
                    told(e)
                )),
            });
        }
        made.push(n.clone());
    }
    Ok(Made {
        to: format!("/r/{name}"),
        said: format!("Made 3 repositories: {hosted}, {cache} and {name}. Install from {name}."),
        open: "",
        name: name.to_string(),
    })
}

/// A new repository like `repo`: its format, kind, storage and settings
/// (not its addresses, which are its own), and a deb repository's dists.
pub(crate) async fn repo_copy(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let r = match app.engine.repo(&repo) {
        Ok(r) => r,
        Err(e) => return err_part(e.into()),
    };
    let mut settings = r.settings.clone();
    if let Some(o) = settings.as_object_mut() {
        o.remove("urls");
    }
    let name = form_get(&form, "name").trim().to_string();
    let req = api::CreateReq {
        name: name.clone(),
        format: r.format.clone(),
        kind: r.kind.as_str().to_string(),
        storage: Some(r.storage.clone()),
        settings,
    };
    let dists = if r.format == "deb" && r.kind == Kind::Hosted {
        let root = app
            .engine
            .current(&r)
            .ok()
            .flatten()
            .map(|v| v.root)
            .unwrap_or_else(pkgpod_engine::tree::empty);
        let mut e = pkgpod_engine::Edit::new(app.engine.objects(), root);
        pkgpod_deb::format::dists(&mut e).unwrap_or_default()
    } else {
        Default::default()
    };
    if let Err(e) = api::repo_create(State(app.clone()), v.who(), Json(req)).await {
        return err_part(e);
    }
    if !dists.is_empty() {
        let (app2, name2, c) = (app.clone(), name.clone(), v.caller.clone());
        let made = pkgpod_proto::client::spawn_blocking(move || {
            let f = app2.engine.format("deb")?.clone();
            let r = app2.engine.repo(&name2)?;
            // As a request's change: what its checks read, and whether
            // it administers the repository.
            let reads = api::deps_reads(&app2, &c, &r.name);
            let by = api::actor_of(&app2, &c, &r.name, &reads);
            app2.engine.change(&r, by, |cx, e| {
                let mut done = Vec::new();
                for (d, def) in &dists {
                    let mut p = serde_json::to_value(def).expect("dist encodes");
                    p["name"] = json!(d);
                    done.push(f.op(cx, "dist-set", &p, e)?);
                }
                Ok(done.join("; "))
            })
        })
        .await;
        match made {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                let e = told(e);
                return msg(false, format!("created {name}, but not its dists: {e}"));
            }
            Err(_) => return msg(false, panicked()),
        }
    }
    let mut resp = msg(true, format!("created {name} like {repo}"));
    if let Ok(h) = HeaderValue::from_str(&format!("/r/{name}")) {
        resp.headers_mut().insert("HX-Redirect", h);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A serving listener's address as it is bound: one bound to every
    /// address has none; the loopback is said to be this machine alone.
    #[test]
    fn console_listener_bound_origin() {
        let b = |a: &str, tls: bool| bound_origin(a, tls);
        assert_eq!(b("0.0.0.0:8091", false), None);
        assert_eq!(b("[::]:8091", false), None);
        assert_eq!(b(":8091", false), None);
        assert_eq!(b("*:8091", false), None);
        let here = |o: &str| Some((o.to_string(), true));
        let there = |o: &str| Some((o.to_string(), false));
        assert_eq!(b("127.0.0.1:8091", false), here("http://127.0.0.1:8091"));
        assert_eq!(b(" 127.0.0.1:80 ", false), here("http://127.0.0.1"));
        assert_eq!(b("[::1]:443", true), here("https://[::1]"));
        assert_eq!(b("[::1]:8443", true), here("https://[::1]:8443"));
        assert_eq!(b("localhost:8091", false), here("http://localhost:8091"));
        assert_eq!(b("192.0.2.7:80", false), there("http://192.0.2.7"));
        assert_eq!(b("192.0.2.7:443", false), there("http://192.0.2.7:443"));
        assert_eq!(
            b("[2001:db8::7]:8080", false),
            there("http://[2001:db8::7]:8080")
        );
        assert_eq!(
            b("Pkg.Example.org:8080", true),
            there("https://pkg.example.org:8080")
        );
        assert_eq!(b("nonsense", false), None);
    }
}
