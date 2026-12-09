// SPDX-License-Identifier: AGPL-3.0-only

//! Making a repository, and the words the console says repositories
//! and their syncs in.

use super::*;

// ---- repositories ----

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

/// The new-repository choices of one kind.
pub struct KindChoices {
    pub kind: String,
    pub title: &'static str,
    pub hint: &'static str,
    pub formats: Vec<FormatChoice>,
}

pub(crate) fn kind_rank(kind: &str) -> u8 {
    match kind {
        "hosted" => 0,
        "mirror" => 2,
        "proxy" => 3,
        _ => 4,
    }
}

pub(crate) fn kind_words(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "hosted" => (
            "Your own packages",
            "uploaded by you and your CI; every change a version",
        ),
        "mirror" => (
            "Mirrors",
            "follow an upstream archive or file server, served as received",
        ),
        "proxy" => (
            "Proxy caches",
            "fetch from a public registry when asked, and keep it",
        ),
        _ => (
            "Groups",
            "one address that reads other repositories of the format in order",
        ),
    }
}

pub struct FormatChoice {
    pub id: String,
    pub title: String,
    pub kind: String,
    /// What a repository of this format and kind is for.
    pub blurb: String,
    pub fields: Vec<FormField>,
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

#[derive(Template)]
#[template(path = "new_repo.html")]
pub(crate) struct NewRepoPage {
    pub(crate) s: Shell,
    /// The new-repository choices, by kind.
    pub(crate) kinds: Vec<KindChoices>,
    pub(crate) storages: Vec<String>,
    /// A signing key exists (signed Debian repositories need one).
    pub(crate) has_key: bool,
    /// The user id offered for a first key.
    pub(crate) key_uid: String,
}

/// A new repository: what it holds, then its name and settings.
pub(crate) async fn new_repo_page(st: St, v: Viewer, headers: HeaderMap) -> Response {
    let s = v.shell("repos").await;
    page(s, new_repo_of(st, v, headers).await)
}

async fn new_repo_of(State(app): St, v: Viewer, headers: HeaderMap) -> Result<Response> {
    app.require_admin(&v.caller)?;
    let host = host_of(&headers);
    let hints = settings_hints(&app);
    let formats: Vec<FormatChoice> = app
        .engine
        .formats()
        .flat_map(|f| {
            let mut kinds = f.kinds().to_vec();
            if f.groups() {
                kinds.push(Kind::Group);
            }
            if f.proxy() {
                kinds.push(Kind::Proxy);
            }
            kinds
                .into_iter()
                .map(|k| FormatChoice {
                    id: f.id().to_string(),
                    title: f.title().to_string(),
                    kind: k.as_str().to_string(),
                    blurb: match (f.id(), k) {
                        (_, Kind::Group) => {
                            "read other repositories of this format through one address"
                        }
                        ("oci", Kind::Proxy) => {
                            "Docker Hub, ghcr.io, …: images pulled through here and kept"
                        }
                        ("npm", Kind::Proxy) => {
                            "registry.npmjs.org: packages installed through here and kept"
                        }
                        ("pypi", Kind::Proxy) => {
                            "pypi.org: packages installed through here and kept"
                        }
                        ("maven", Kind::Proxy) => {
                            "Maven Central: artifacts resolved through here and kept"
                        }
                        ("go", Kind::Proxy) => {
                            "proxy.golang.org: modules fetched through here and kept"
                        }
                        ("cargo", Kind::Proxy) => "crates.io: crates fetched through here and kept",
                        ("files", Kind::Proxy) => {
                            "a file server (cloud images, ISOs): files fetched through here and kept"
                        }
                        (_, Kind::Proxy) => "fetch from a registry when asked, and keep it",
                        ("deb", Kind::Mirror) => "follow an apt archive; served as received",
                        ("deb", _) => "apt packages you upload, signed per version",
                        ("files", Kind::Mirror) => "follow a file server (rsync, HTTP)",
                        ("rpm", Kind::Mirror) => {
                            "follow dnf repositories (Rocky, Alma, EPEL, Fedora); served as received"
                        }
                        ("apk", Kind::Mirror) => {
                            "follow an Alpine mirror (branches, main, community); served as received"
                        }
                        ("arch", Kind::Mirror) => {
                            "follow an Arch Linux (or Arch Linux ARM) mirror; served as received"
                        }
                        ("files", _) => "any files by path: builds, images, tools",
                        ("oci", _) => "container images for docker and podman",
                        ("pypi", _) => "Python packages for pip, uploaded with twine",
                        ("npm", _) => "JavaScript packages for npm",
                        ("cargo", _) => "Rust crates for cargo (sparse index)",
                        ("go", _) => "Go modules for go (GOPROXY)",
                        ("apk", _) => "Alpine packages for apk, signed per version",
                        ("rpm", _) => "RPM packages for dnf and yum, signed repodata",
                        ("helm", _) => "Helm charts for helm (index.yaml)",
                        ("maven", _) => "Java artifacts for Maven and Gradle",
                        ("gems", _) => "Ruby gems for gem and bundler",
                        ("arch", _) => "Arch packages for pacman, signed",
                        ("nuget", _) => ".NET packages for dotnet and NuGet",
                        ("composer", _) => "PHP packages for Composer",
                        ("conda", _) => "conda packages for conda and mamba",
                        ("cran", _) => "R packages for install.packages",
                        ("pub", _) => "Dart and Flutter packages for dart pub",
                        ("ipk", _) => "opkg feeds for OpenWrt and Yocto, signed",
                        ("terraform", _) => "providers and modules for Terraform and OpenTofu",
                        ("galaxy", _) => "Ansible collections for ansible-galaxy",
                        ("conan", _) => "C and C++ packages for Conan 2",
                        ("swift", _) => "a Swift package registry for SwiftPM",
                        _ => "",
                    }
                    .to_string(),
                    fields: form_fields(
                        &app.engine.fields(f.id(), k).unwrap_or_default(),
                        &Value::Null,
                        "settings",
                        &hints,
                    ),
                })
                .collect::<Vec<_>>()
        })
        .collect();
    // By what a repository does, then the names people read; hosted
    // Debian first chosen.
    let mut formats: Vec<FormatChoice> = formats;
    formats.sort_by(|a, b| {
        (kind_rank(&a.kind), a.title.to_lowercase())
            .cmp(&(kind_rank(&b.kind), b.title.to_lowercase()))
    });
    let mut kinds: Vec<KindChoices> = Vec::new();
    for f in formats {
        match kinds.last_mut() {
            Some(k) if k.kind == f.kind => k.formats.push(f),
            _ => {
                let (title, hint) = kind_words(&f.kind);
                kinds.push(KindChoices {
                    kind: f.kind.clone(),
                    title,
                    hint,
                    formats: vec![f],
                })
            }
        }
    }
    let storages = if v.caller.is_admin() {
        app.engine.storages()?.into_iter().map(|(n, _)| n).collect()
    } else {
        vec![]
    };
    let host = crate::routes::host_name(&host);
    Ok(render(&NewRepoPage {
        s: v.shell("repos").await,
        kinds,
        storages,
        has_key: !app.keys.list()?.is_empty(),
        key_uid: format!(
            "pkgpod packages <packages@{}>",
            if host.is_empty() { "localhost" } else { host }
        ),
    }))
}

pub(crate) async fn repo_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let format = form_get(&form, "format").to_string();
    let kind = Kind::parse(form_get(&form, "kind")).unwrap_or(Kind::Hosted);
    let fields = match app.engine.fields(&format, kind) {
        Ok(f) => f,
        Err(e) => return err_part(e.into()),
    };
    let settings = match form_json(&fields, &form) {
        Ok(s) => s,
        Err(e) => return err_part(e),
    };
    let storage = Some(form_get(&form, "storage").to_string()).filter(|s| !s.is_empty());
    let req = api::CreateReq {
        name: form_get(&form, "name").trim().to_string(),
        format,
        kind: form_get(&form, "kind").to_string(),
        storage,
        settings,
    };
    // A hosted Debian repository's dists, made with it (a group a line).
    let dists = if req.format == "deb" && req.kind == "hosted" {
        match pkgpod_deb::format::parse_dist_groups(form_get(&form, "dists")) {
            Ok(d) => d,
            Err(e) => return err_part(e.into()),
        }
    } else {
        Vec::new()
    };
    let actor = v.caller.name().to_string();
    match api::repo_create(State(app.clone()), v.who(), Json(req)).await {
        Ok((_, Json(r))) => {
            let name = s(&r["name"]);
            // A Debian repository takes uploads once it has a dist; all of
            // them in one version.
            if !dists.is_empty() {
                let (app2, name2) = (app.clone(), name.clone());
                let made = tokio::task::spawn_blocking(move || {
                    let r = app2.engine.repo(&name2)?;
                    let f = app2.engine.format(&r.format)?.clone();
                    app2.engine.change(&r, &actor, |cx, e| {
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
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        let e = told(e);
                        return msg(false, format!("created {name}, but not its dists: {e}"));
                    }
                    Err(_) => return msg(false, panicked()),
                }
            }
            let mut resp = msg(true, format!("created {name}"));
            if let Ok(h) = HeaderValue::from_str(&format!("/r/{name}")) {
                resp.headers_mut().insert("HX-Redirect", h);
            }
            resp
        }
        Err(e) => err_part(e),
    }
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
        let (app2, name2, actor) = (app.clone(), name.clone(), v.caller.name().to_string());
        let made = tokio::task::spawn_blocking(move || {
            let f = app2.engine.format("deb")?.clone();
            let r = app2.engine.repo(&name2)?;
            app2.engine.change(&r, &actor, |cx, e| {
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
