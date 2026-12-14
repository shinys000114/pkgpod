// SPDX-License-Identifier: AGPL-3.0-only

//! A Conan repository as a Conan 2 remote (REST API v2, revisions):
//! ping, logging in (a pkgpod token as the password, given back as the
//! bearer token), search, recipe and package revisions, their files.
//!
//! A revision's files are put one by one and its conanmanifest.txt last
//! (as `conan upload` does): the others wait in [`Staged`], and the
//! manifest brings them in with it as one version. A label is a
//! read-only remote at `<repo>/@<label>/`.
//!
//! The server hands [`handle`] the requests below a Conan repository's
//! address ([`Ask`]) once the rights their routes declare ([`route`])
//! let them on, and words its refusals in the remote's ([`Refusals`]);
//! what the remote needs of the server comes through [`Host`]:
//! pkgpod-proto's, and the one [`Staged`] the server holds.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use http::{HeaderValue, Method, StatusCode, header};
use pkgpod_base::Digest;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Version};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::route::{Credential, Label, Route};
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused};
use serde_json::{Value, json};

/// Files put before their revision's manifest: by repository (its name)
/// and revision directory, with the id of the repository they were put
/// to, each file's digest and size, and when the first came (left over
/// after a day, they go). They are that repository's while it lives:
/// one made again under its name (with a larger id, as the engine
/// gives) does not take them, and drops them.
#[derive(Default)]
pub struct Staged(Mutex<HashMap<(String, String), Staging>>);

/// A revision's files so far, put to repository `repo` (its id) since
/// `since`.
struct Staging {
    repo: i64,
    since: i64,
    files: StagedFiles,
}

/// A revision's files so far: name, digest, size.
type StagedFiles = BTreeMap<String, (Digest, u64)>;

impl Staged {
    /// Puts `file` to `repo` under `dir`, to wait for the manifest.
    /// What a deleted repository of its name left is dropped first;
    /// where a later one's wait (`repo` is deleted), nothing is put.
    fn put(&self, repo: &RepoInfo, dir: &str, file: &str, d: Digest, n: u64) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = pkgpod_base::now();
        m.retain(|(name, _), s| now - s.since < 86400 && !(*name == repo.name && s.repo < repo.id));
        let s = m
            .entry((repo.name.clone(), dir.into()))
            .or_insert_with(|| Staging {
                repo: repo.id,
                since: now,
                files: BTreeMap::new(),
            });
        if s.repo == repo.id {
            s.files.insert(file.into(), (d, n));
        }
    }

    /// The files put to `repo` under `dir`, taken. What a deleted
    /// repository of its name left there is dropped, and not taken;
    /// what a later one put (`repo` is deleted) is left to it. What
    /// waited past a day is left over, as [`Staged::put`] drops it: its
    /// bodies may be garbage collected by now.
    fn take(&self, repo: &RepoInfo, dir: &str) -> StagedFiles {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let key = (repo.name.clone(), dir.to_string());
        match m.remove(&key) {
            Some(s) if s.repo == repo.id && pkgpod_base::now() - s.since < 86400 => s.files,
            Some(s) if s.repo > repo.id => {
                m.insert(key, s);
                StagedFiles::new()
            }
            _ => StagedFiles::new(),
        }
    }
}

fn text(st: StatusCode, m: impl Into<String>) -> Response {
    let mut r = pkgpod_proto::reply::text(st, m);
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    r
}

/// What a request declares to the server's rights gate, by its method
/// (past a label, which every route takes; its token, given as the
/// Basic password, is read by the server for every route): reads, but
/// a write (a PUT or a DELETE).
pub fn route(method: &Method) -> Route {
    let need = if matches!(*method, Method::PUT | Method::DELETE) {
        Need::WRITE
    } else {
        Need::READ
    };
    Route::new(need)
        .label(Label::Leading)
        .credential(Credential::PresentedToken)
}

/// The remote's words for the gate's refusals, in plain text; a 401
/// says how to log in and has no challenge (conan logs in when told
/// so). A caller without a right is not told the remote is there,
/// pinging and logging in too (they would tell a private repository
/// from one that is not there).
pub struct Refusals;

impl Refuse for Refusals {
    fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
        None
    }

    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        match r.why {
            Refusal::Unauthenticated => {
                text(st, "log in: conan remote login <remote> token -p <token>")
            }
            Refusal::Forbidden => text(st, format!("no write access to {}", r.repo.name)),
            Refusal::LabelReadOnly => text(st, "a labelled version is read-only"),
            Refusal::Hidden | Refusal::ReadThrough => pkgpod_proto::refuse::server(r),
        }
    }

    /// Lane c (P10e): a 400 in plain text, which conan shows as it is
    /// and does not send again (a 507 it sends five times more, and
    /// shows urllib3's words).
    fn quota(&self, _repo: &RepoInfo, said: &str, _address: &str) -> Option<Response> {
        Some(text(StatusCode::BAD_REQUEST, format!("{said}\n")))
    }
}

/// An answer about the caller (its token given back, its name): kept by
/// no cache.
fn personal(mut r: Response) -> Response {
    let st = r.status();
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Personal, st);
    r
}

fn reply(v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(StatusCode::OK, &v);
    pkgpod_proto::cache::set(
        r.headers_mut(),
        pkgpod_proto::cache::Class::Index,
        StatusCode::OK,
    );
    r
}

/// What a Conan remote asks of the server it runs in, besides what
/// every format does.
pub trait Host: pkgpod_proto::host::Host {
    /// The files put before their revision's manifest, one for the
    /// server: whoever puts the manifest brings them in.
    fn staged(&self) -> &Staged;
}

/// A request of the remote, as the server found it.
pub struct Ask {
    pub repo: RepoInfo,
    /// The version read: the current one, or a label's.
    pub version: Option<Version>,
    /// The path below the remote's address (a label's taken off).
    pub rel: Vec<String>,
    pub caller: Caller,
    /// The password of a Basic login, when it was a token.
    pub token: Option<String>,
}

/// Revisions under `dir` that are complete (a manifest), newest first
/// (the last uploaded, to the nanosecond): (revision, time).
fn revisions(app: &dyn Host, root: &Digest, dir: &str) -> Vec<(String, i64)> {
    let objects = app.engine().objects();
    let Ok(Some(t)) = objects.dir(root, dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, i64, i64)> = t
        .keys()
        .filter_map(|rev| {
            match objects.resolve(root, &format!("{dir}/{rev}/{}", crate::MANIFEST)) {
                Ok(Some(Entry::Blob { meta, .. })) => Some((
                    rev.clone(),
                    meta.get("time").and_then(Value::as_i64).unwrap_or(0),
                    meta.get("ns").and_then(Value::as_i64).unwrap_or(0),
                )),
                _ => None,
            }
        })
        .collect();
    out.sort_by(|a, b| (b.1, b.2, &b.0).cmp(&(a.1, a.2, &a.0)));
    out.into_iter().map(|(r, t, _)| (r, t)).collect()
}

/// Whether recipe revision `rdir` is complete (its manifest) in `root`.
fn recipe_there(app: &dyn Host, root: &Digest, rdir: &str) -> bool {
    matches!(
        app.engine()
            .objects()
            .resolve(root, &format!("{rdir}/{}", crate::MANIFEST)),
        Ok(Some(Entry::Blob { .. }))
    )
}

/// The files of a revision directory (not its packages).
fn files(app: &dyn Host, root: &Digest, dir: &str) -> Option<BTreeMap<String, Entry>> {
    let t = app.engine().objects().dir(root, dir).ok()??;
    Some(
        t.iter()
            .filter(|(_, e)| matches!(e, Entry::Blob { .. }))
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect(),
    )
}

/// Every complete recipe reference, `name/version[@user/channel]`.
fn references(app: &dyn Host, root: &Digest) -> Vec<String> {
    let mut out = Vec::new();
    let objects = app.engine().objects();
    for (path, _) in objects.walk(root, "").unwrap_or_default() {
        let p: Vec<&str> = path.split('/').collect();
        if p.len() == 6 && p[5] == crate::MANIFEST {
            let r = crate::reference(p[0], p[1], p[2], p[3]);
            if out.last() != Some(&r) {
                out.push(r);
            }
        }
    }
    out.dedup();
    out
}

/// Does `name` match `pattern` (`*` any run)?
fn glob(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let mut at = 0;
    for (i, p) in parts.iter().enumerate() {
        if i == 0 {
            if !name.starts_with(p) {
                return false;
            }
            at = p.len();
        } else if i == parts.len() - 1 {
            return name.len() >= at + p.len() && name[at..].ends_with(p);
        } else {
            match name[at..].find(p) {
                Some(j) => at += j + p.len(),
                None => return false,
            }
        }
    }
    true
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let method = req.method().clone();
    let r: Vec<&str> = a.rel.iter().map(String::as_str).collect();
    // Pinging and logging in come before the rest. Logging in answers
    // who asks (a token given back, or why not) in the remote's own
    // words: a read the gate let on, not a refusal of its rule's.
    match (&method, r.as_slice()) {
        (&Method::GET, ["v1", "ping"]) => {
            let mut resp = pkgpod_proto::reply::status(StatusCode::OK);
            resp.headers_mut().insert(
                "X-Conan-Server-Capabilities",
                HeaderValue::from_static("revisions"),
            );
            return resp;
        }
        (&Method::GET, ["v2", "users", "authenticate"]) => {
            return personal(match (a.caller.anonymous(), &a.token) {
                (false, Some(t)) => text(StatusCode::OK, t.clone()),
                (false, None) => text(
                    StatusCode::UNAUTHORIZED,
                    "log in with a pkgpod token as the password",
                ),
                (true, _) => text(StatusCode::UNAUTHORIZED, "wrong user or token"),
            });
        }
        (&Method::GET, ["v2", "users", "check_credentials"]) => {
            return personal(if a.caller.anonymous() {
                text(StatusCode::UNAUTHORIZED, "not logged in")
            } else {
                text(StatusCode::OK, a.caller.name().to_string())
            });
        }
        _ => {}
    }
    let Some(v) = a.version.clone() else {
        return text(StatusCode::NOT_FOUND, "nothing here yet");
    };
    let root = v.root;
    match (&method, r.as_slice()) {
        (&Method::GET, ["v2", "conans", "search"]) => {
            let q = pkgpod_proto::query::params(req.uri().query().unwrap_or(""));
            let pattern = q
                .get("q")
                .and_then(Value::as_str)
                .unwrap_or("*")
                .to_string();
            let app2 = app.clone();
            let refs = pkgpod_proto::client::spawn_blocking(move || references(&*app2, &root))
                .await
                .unwrap_or_default();
            let hits: Vec<String> = refs
                .into_iter()
                .filter(|x| glob(&pattern, x) || glob(&pattern, x.split('@').next().unwrap_or("")))
                .collect();
            reply(json!({"results": hits}))
        }
        (_, ["v2", "conans", name, version, user, channel, rest @ ..]) => {
            for (what, s) in [
                ("name", name),
                ("version", version),
                ("user", user),
                ("channel", channel),
            ] {
                if crate::check_part(what, s).is_err() {
                    return text(StatusCode::NOT_FOUND, "no such reference");
                }
            }
            let reference = crate::reference(name, version, user, channel);
            let base = format!("{name}/{version}/{user}/{channel}");
            recipe(&app, &a, &method, root, &base, &reference, rest, req).await
        }
        _ => text(StatusCode::NOT_FOUND, "not found"),
    }
}

/// An answer made off the async threads, of the Host.
type Blocking = Box<dyn FnOnce(&dyn Host) -> Response + Send>;

#[allow(clippy::too_many_arguments)]
async fn recipe(
    app: &Arc<dyn Host>,
    a: &Ask,
    method: &Method,
    root: Digest,
    base: &str,
    reference: &str,
    rest: &[&str],
    req: Request,
) -> Response {
    let app2 = app.clone();
    let blocking = |f: Blocking| {
        let app2 = app2.clone();
        async move {
            pkgpod_proto::client::spawn_blocking(move || f(&*app2))
                .await
                .unwrap_or_else(|_| internal())
        }
    };
    let list = |dir: String, what: String| -> Blocking {
        Box::new(move |app| {
            let revs = revisions(app, &root, &dir);
            if revs.is_empty() {
                return text(StatusCode::NOT_FOUND, format!("{what} not found"));
            }
            reply(json!({
                "reference": what,
                "revisions": revs.iter().map(|(r, t)| json!({"revision": r, "time": crate::time(*t)})).collect::<Vec<_>>(),
            }))
        })
    };
    let latest = |dir: String, what: String| -> Blocking {
        Box::new(move |app| match revisions(app, &root, &dir).first() {
            Some((r, t)) => reply(json!({"revision": r, "time": crate::time(*t)})),
            None => text(StatusCode::NOT_FOUND, format!("{what} not found")),
        })
    };
    let file_list = |dir: String, what: String| -> Blocking {
        Box::new(move |app| match files(app, &root, &dir) {
            Some(f) if f.contains_key(crate::MANIFEST) => reply(json!({
                "files": f.keys().map(|k| (k.clone(), json!({}))).collect::<serde_json::Map<String, Value>>(),
            })),
            _ => text(StatusCode::NOT_FOUND, format!("{what} not found")),
        })
    };
    let get = matches!(*method, Method::GET | Method::HEAD);
    match rest {
        ["revisions"] if get => blocking(list(base.into(), reference.into())).await,
        // .../latest, as Conan 2.0 asks it, too.
        ["revisions", "latest"] | ["latest"] if get => {
            blocking(latest(
                base.into(),
                format!("Recipe not found: '{reference}'"),
            ))
            .await
        }
        ["revisions", rrev, tail @ ..] => {
            if crate::check_hex("revision", rrev).is_err() {
                return text(StatusCode::NOT_FOUND, "no such revision");
            }
            let rdir = format!("{base}/{rrev}");
            let rref = format!("{reference}#{rrev}");
            match tail {
                [] if *method == Method::DELETE => remove(app, a, &rdir, &rref).await,
                ["files"] if get => {
                    blocking(file_list(rdir, format!("Recipe not found: '{rref}'"))).await
                }
                // A recipe file is never named as where its packages go.
                ["files", "packages"] => text(StatusCode::NOT_FOUND, "no such file"),
                ["files", file] => file_op(app, a, method, root, &rdir, file, None, req).await,
                ["search"] if get => {
                    let pdir = format!("{rdir}/packages");
                    let (store, rdir, rref) = (a.repo.store(), rdir.clone(), rref.clone());
                    blocking(Box::new(move |app| {
                        if !recipe_there(app, &root, &rdir) {
                            return text(
                                StatusCode::NOT_FOUND,
                                format!("Recipe not found: '{rref}'"),
                            );
                        }
                        let objects = app.engine().objects();
                        let Ok(Some(t)) = objects.dir(&root, &pdir) else {
                            return reply(json!({}));
                        };
                        let mut out = serde_json::Map::new();
                        for pid in t.keys() {
                            let dir = format!("{pdir}/{pid}");
                            // Its newest revision with a conaninfo.txt.
                            let info =
                                revisions(app, &root, &dir)
                                    .into_iter()
                                    .find_map(|(prev, _)| {
                                        match objects
                                            .resolve(&root, &format!("{dir}/{prev}/conaninfo.txt"))
                                        {
                                            Ok(Some(Entry::Blob { sha256, .. })) => Some(sha256),
                                            _ => None,
                                        }
                                    });
                            if let Some(sha256) = info {
                                let info = std::fs::read(store.path(&sha256)).unwrap_or_default();
                                out.insert(
                                    pid.clone(),
                                    crate::parse_info(&String::from_utf8_lossy(&info)),
                                );
                            }
                        }
                        reply(Value::Object(out))
                    }))
                    .await
                }
                ["packages"] if *method == Method::DELETE => {
                    remove(
                        app,
                        a,
                        &format!("{rdir}/packages"),
                        &format!("{rref} packages"),
                    )
                    .await
                }
                ["packages", pid, ptail @ ..] => {
                    if crate::check_hex("package id", pid).is_err() {
                        return text(StatusCode::NOT_FOUND, "no such package");
                    }
                    let pbase = format!("{rdir}/packages/{pid}");
                    let pref = format!("{rref}:{pid}");
                    match ptail {
                        ["revisions"] if get => blocking(list(pbase, pref)).await,
                        ["revisions", "latest"] | ["latest"] if get => {
                            blocking(latest(pbase, format!("Binary package not found: '{pref}'")))
                                .await
                        }
                        ["revisions", prev, ftail @ ..] => {
                            if crate::check_hex("package revision", prev).is_err() {
                                return text(StatusCode::NOT_FOUND, "no such package revision");
                            }
                            let pdir = format!("{pbase}/{prev}");
                            match ftail {
                                [] if *method == Method::DELETE => {
                                    remove(app, a, &pdir, &format!("{pref}#{prev}")).await
                                }
                                ["files"] if get => {
                                    blocking(file_list(
                                        pdir,
                                        format!("Binary package not found: '{pref}#{prev}'"),
                                    ))
                                    .await
                                }
                                ["files", file] => {
                                    let of = (rdir.as_str(), rref.as_str());
                                    file_op(app, a, method, root, &pdir, file, Some(of), req).await
                                }
                                _ => text(StatusCode::NOT_FOUND, "not found"),
                            }
                        }
                        _ => text(StatusCode::NOT_FOUND, "not found"),
                    }
                }
                _ => text(StatusCode::NOT_FOUND, "not found"),
            }
        }
        _ => text(StatusCode::NOT_FOUND, "not found"),
    }
}

/// A file of a revision: fetched, or put (staged; the manifest commits
/// the revision). `recipe` is, for a package revision's file, the
/// recipe revision it is of (its directory and reference).
#[allow(clippy::too_many_arguments)]
async fn file_op(
    app: &Arc<dyn Host>,
    a: &Ask,
    method: &Method,
    root: Digest,
    dir: &str,
    file: &str,
    recipe: Option<(&str, &str)>,
    req: Request,
) -> Response {
    if crate::check_file(file).is_err() {
        return text(StatusCode::NOT_FOUND, "no such file");
    }
    let path = format!("{dir}/{file}");
    if matches!(*method, Method::GET | Method::HEAD) {
        // Only from a complete revision.
        let (app2, p, m) = (
            app.clone(),
            path.clone(),
            format!("{dir}/{}", crate::MANIFEST),
        );
        let found = pkgpod_proto::client::spawn_blocking(move || {
            let o = app2.engine().objects();
            match (o.resolve(&root, &m), o.resolve(&root, &p)) {
                (Ok(Some(_)), Ok(Some(Entry::Blob { sha256, .. }))) => Some(sha256),
                _ => None,
            }
        })
        .await
        .ok()
        .flatten();
        return match found {
            Some(sha) => {
                app.serve_counted(&a.repo, &path, a.repo.store().path(&sha), sha, file, req)
                    .await
            }
            None => text(StatusCode::NOT_FOUND, format!("{path} not found")),
        };
    }
    if *method != Method::PUT {
        return text(StatusCode::METHOD_NOT_ALLOWED, "not allowed");
    }
    // A package of a recipe revision not here is refused before its
    // body is taken (and again when its manifest commits it).
    let recipe_missing =
        |rref: &str| text(StatusCode::NOT_FOUND, format!("Recipe not found: '{rref}'"));
    if let Some((rdir, rref)) = recipe {
        let (app2, rdir2) = (app.clone(), rdir.to_string());
        let there =
            pkgpod_proto::client::spawn_blocking(move || recipe_there(&*app2, &root, &rdir2))
                .await
                .unwrap_or(false);
        if !there {
            return recipe_missing(rref);
        }
    }
    let (sha, size) = match app
        .store_body(a.repo.store(), req.into_body(), crate::MAX_FILE)
        .await
    {
        Ok(x) => x,
        Err(e) => return text(e.status(), e.to_string()),
    };
    if file != crate::MANIFEST {
        app.staged().put(&a.repo, dir, file, sha, size);
        return text(StatusCode::CREATED, "");
    }
    // The manifest: the revision, in one version, with its recipe or
    // package info (a manifest alone, say after a restart lost the
    // files before it, is refused).
    let mut staged = app.staged().take(&a.repo, dir);
    let main = if recipe.is_some() {
        "conaninfo.txt"
    } else {
        "conanfile.py"
    };
    let (app3, d3, m3) = (app.clone(), dir.to_string(), main.to_string());
    let have_main = staged.contains_key(main)
        || pkgpod_proto::client::spawn_blocking(move || {
            matches!(
                app3.engine()
                    .objects()
                    .resolve(&root, &format!("{d3}/{m3}")),
                Ok(Some(Entry::Blob { .. }))
            )
        })
        .await
        .unwrap_or(false);
    if !have_main {
        return text(
            StatusCode::CONFLICT,
            format!(
                "{dir}: {main} was not uploaded before its manifest; upload the revision again"
            ),
        );
    }
    staged.insert(file.into(), (sha, size));
    // Into the repository the request found, not one made again under
    // its name since.
    let (app2, r, actor, dir2) = (
        app.clone(),
        a.repo.clone(),
        a.caller.name().to_string(),
        dir.to_string(),
    );
    let recipe = recipe.map(|(d, r)| (d.to_string(), r.to_string()));
    let who = a.caller.clone();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        app2.engine()
            .change(&r, by, |cx, e| {
                // A client's publish: its version is an upload's.
                e.set_origin(pkgpod_engine::Origin::Upload);
                // A package goes in only with its recipe revision.
                if let Some((rdir, rref)) = &recipe
                    && !matches!(
                        e.get(&format!("{rdir}/{}", crate::MANIFEST))?,
                        Some(Entry::Blob { .. })
                    )
                {
                    return Err(pkgpod_engine::Error::NotFound(format!(
                        "Recipe not found: '{rref}'"
                    )));
                }
                let mut put = 0;
                for (name, (d, n)) in &staged {
                    let p = format!("{dir2}/{name}");
                    match e.get(&p)? {
                        Some(Entry::Blob { sha256, .. }) if sha256 == *d => continue,
                        Some(Entry::Blob { .. }) => {
                            return Err(pkgpod_engine::Error::Conflict(format!(
                                "{p} is already there with other content"
                            )));
                        }
                        // Never a file over a directory (and what is in it).
                        Some(_) => {
                            return Err(pkgpod_engine::Error::Conflict(format!(
                                "{p} is a directory, not a file"
                            )));
                        }
                        None => {}
                    }
                    // A body put before the manifest, gone from the store
                    // since (garbage collected), is not taken in.
                    if !cx.store.path(d).exists() {
                        return Err(pkgpod_engine::Error::Conflict(format!(
                            "{dir2}: {name} is no longer here; upload the revision again"
                        )));
                    }
                    let meta = if name == crate::MANIFEST {
                        // The second, and the nanosecond in it: two
                        // revisions within a second keep their order.
                        let at = jiff::Timestamp::now();
                        json!({"time": at.as_second(), "ns": at.subsec_nanosecond()})
                    } else {
                        Value::Null
                    };
                    e.put(&p, Entry::blob(*d, *n, meta))?;
                    put += 1;
                }
                Ok(format!("uploaded {dir2} ({put} files)"))
            })
            // A revision uploaded again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "upload", &r, &o.summary);
                }
            })
    })
    .await;
    match res {
        Ok(Ok(o)) if o.held.is_some() => pkgpod_proto::reply::held(&a.repo.name, &o).expect("held"),
        Ok(Ok(_)) => text(StatusCode::CREATED, ""),
        Ok(Err(pkgpod_engine::Error::Conflict(m))) => text(StatusCode::CONFLICT, m),
        Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
            text(StatusCode::NOT_FOUND, m)
        }
        Ok(Err(e)) => engine_err(&**app, e),
        Err(_) => internal(),
    }
}

/// Removes a revision (or a package, or all packages), as a version.
async fn remove(app: &Arc<dyn Host>, a: &Ask, dir: &str, what: &str) -> Response {
    let (app2, r, actor, dir2, what2) = (
        app.clone(),
        a.repo.clone(),
        a.caller.name().to_string(),
        dir.to_string(),
        what.to_string(),
    );
    let who = a.caller.clone();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        // As its upload's: whether it administers the repository.
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        app2.engine()
            .change(&r, by, |_cx, e| {
                if !e.remove(&dir2)? {
                    return Err(pkgpod_engine::Error::NotFound(format!("{what2} not found")));
                }
                Ok(format!("removed {what2}"))
            })
            .inspect(|o| app2.audit_in(&actor, "remove", &r, &o.summary))
    })
    .await;
    match res {
        Ok(Ok(_)) => pkgpod_proto::reply::status(StatusCode::OK),
        Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
            text(StatusCode::NOT_FOUND, m)
        }
        Ok(Err(e)) => engine_err(&**app, e),
        Err(_) => internal(),
    }
}

/// An error of the engine not answered by its kind: the server's own
/// failure (its store, its database) in words that name no path
/// ([`Host::failed`]), the client's refused (400) in its words.
fn engine_err(app: &dyn Host, e: pkgpod_engine::Error) -> Response {
    match app.failed(&e) {
        Some(f) => text(f.status(), f.to_string()),
        None => text(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

/// A task that panicked (the server logged it).
fn internal() -> Response {
    let f = pkgpod_proto::Failed::default();
    text(f.status(), f.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn globs() {
        assert!(super::glob("hel*", "hello/1.0"));
        assert!(super::glob("*", "x"));
        assert!(super::glob("hello/1.0", "hello/1.0"));
        assert!(!super::glob("zlib*", "hello/1.0"));
        assert!(super::glob("h*/1.*", "hello/1.0"));
    }

    fn repo(id: i64) -> super::RepoInfo {
        super::RepoInfo {
            id,
            name: "cpp".into(),
            format: "conan".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: "default".into(),
            storage_path: Default::default(),
            settings: serde_json::json!({}),
            current: None,
            created: 0,
        }
    }

    /// Files wait for the repository they were put to while it lives:
    /// one made again under its name (a larger id) neither takes nor
    /// adds to what the deleted one left, and a late put or take for
    /// the deleted one (a request that found it before the delete)
    /// leaves the new one's alone.
    #[test]
    fn staged_files_are_one_repositorys() {
        let s = super::Staged::default();
        let (old, new) = (repo(1), repo(2));
        let (a, b) = (super::Digest::of(b"hello"), super::Digest::of(b"acme"));
        let names = |f: super::StagedFiles| f.into_keys().collect::<Vec<_>>();
        s.put(&old, "r", "conanfile.py", a, 5);
        s.put(&old, "r2", "conanfile.py", a, 5);
        assert_eq!(names(s.take(&new, "r")), Vec::<String>::new());
        assert_eq!(names(s.take(&old, "r")), Vec::<String>::new(), "dropped");
        s.put(&new, "r2", "conan_export.tgz", b, 4);
        s.put(&old, "r2", "conanfile.py", a, 5);
        assert_eq!(names(s.take(&old, "r2")), Vec::<String>::new());
        assert_eq!(names(s.take(&new, "r2")), ["conan_export.tgz"]);
        s.put(&new, "r", "conanfile.py", b, 4);
        assert_eq!(s.take(&new, "r").get("conanfile.py"), Some(&(b, 4)));
    }
}
