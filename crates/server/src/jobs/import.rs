// SPDX-License-Identifier: AGPL-3.0-only

//! Importing an apt repository into a hosted deb repository: the mirror
//! engine fetches the chosen dists (checking the upstream's signature)
//! into a staging tree, then every package is taken in as an upload
//! would be, and the whole import is one version.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pkgpod_base::addr::{Address, RegistryAddr, Use};
use pkgpod_engine::{Actor, RepoInfo, Upload};
use pkgpod_net::Reach;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{Caller, Role};
use crate::jobs::Fetching;
use crate::{App, Error, Result};

/// Where the version an import job makes comes from: an import (its
/// source is in its summary), not a dump's.
const IMPORTED: pkgpod_engine::Origin = pkgpod_engine::Origin::Import {
    dump: false,
    version: None,
    was: None,
};

/// What to import.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportReq {
    /// deb: the archive root (`http(s)://host/debian/`); files: the
    /// directory (rsync or http(s) listings). Both: a directory on the
    /// server (`/srv/apt/`, `file:///srv/apt/`), for server admins.
    pub source: String,
    /// deb: the dists to import.
    #[serde(default)]
    pub dists: Vec<String>,
    /// files: where the tree goes in the repository; empty: the top.
    #[serde(default)]
    pub path: String,
    /// files: paths left out (as a files mirror's excludes).
    #[serde(default)]
    pub excludes: Vec<String>,
    /// oci: the images, `name[:tag]` or `name@sha256:...`, of the
    /// registry `source` (`https://host`, `docker.io`), under its path
    /// there (`https://host/team`: `team/<name>`).
    #[serde(default)]
    pub images: Vec<String>,
    /// oci: only these platforms of multi-platform images
    /// (`linux/amd64`, `linux/arm64/v8`); empty: all.
    #[serde(default)]
    pub platforms: Vec<String>,
    /// oci: credentials for the source registry, if it needs them (not
    /// kept).
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Empty: all the Release lists.
    #[serde(default)]
    pub components: Vec<String>,
    /// Empty: all the Release lists.
    #[serde(default)]
    pub architectures: Vec<String>,
    /// The upstream's armored public key(s); empty: signatures not checked.
    #[serde(default)]
    pub keyring: String,
    /// Replace package files of the same name with other content.
    #[serde(default)]
    pub replace: bool,
    /// Source packages too: by default those the upstream lists.
    #[serde(default = "yes")]
    pub sources: bool,
}

fn yes() -> bool {
    true
}

/// Error `e` of a file in staging directory `staging` (an index read),
/// by its path in the source: where the server keeps it is not said.
fn in_staging(e: String, staging: &std::path::Path) -> String {
    e.replace(&format!("{}/", staging.display()), "")
}

/// A directory on the server, as one that is there: its path resolved.
fn local_dir(p: &std::path::Path) -> Result<std::path::PathBuf> {
    let d = p
        .canonicalize()
        .map_err(|e| Error::Invalid(format!("{}: {e}", p.display())))?;
    if !d.is_dir() {
        return Err(Error::Invalid(format!(
            "{} is not a directory",
            d.display()
        )));
    }
    Ok(d)
}

/// Who an import job acts as: its caller as it started the job, kept
/// for the job's thread ([`By::at_commit`]).
struct By {
    name: String,
    reads: Option<BTreeSet<String>>,
    admin: bool,
    /// The caller itself (its user, its token's limits), whose role is
    /// read again as the job's change is committed.
    caller: Caller,
}

impl By {
    fn of(c: &Caller, a: Actor<'_>) -> By {
        By {
            name: a.name.to_string(),
            reads: a.reads.cloned(),
            admin: a.admin,
            caller: c.clone(),
        }
    }

    /// Who commits the job's change in repository `r`: an admin of it
    /// only while the caller is one still, as an applied plan's role is
    /// its applier's now. A fetch may take hours, and the caller may
    /// have lost the role meanwhile; one it did not have as it started
    /// is not given.
    fn at_commit(&self, app: &App, r: &RepoInfo) -> Actor<'_> {
        Actor {
            name: &self.name,
            reads: self.reads.as_ref(),
            admin: self.admin && self.admin_now(app, r),
        }
    }

    /// Whether the caller administers repository `r` now: its user read
    /// again (one deleted or disabled does not), its token's limits as
    /// they were.
    fn admin_now(&self, app: &App, r: &RepoInfo) -> bool {
        let user = match &self.caller.user {
            Some(was) => match app.auth.user(&was.name) {
                Ok(u) if u.id == was.id && !u.disabled => Some(u),
                _ => return false,
            },
            None => None,
        };
        let now = Caller {
            user,
            scope: self.caller.scope.clone(),
        };
        crate::serving::role(app, &now, r) == Some(Role::Admin)
    }
}

/// Starts an import job into repository `repo`, read with the names
/// held ([`crate::jobs::start`]), for one whose fetches reach `reach`:
/// a server admin ([`Reach::Internal`]), whose import may also read a
/// directory on the server, or anyone else ([`Reach::Public`]: public
/// addresses and what `upstream_allow` lists). The source is read here,
/// once, for the repository's format; the job fetches from that. None
/// starts while the repository's disk, or the data directory's, takes no
/// new bytes ([`crate::ops::disk::Disks::takes`]).
///
/// The job's change is `actor`'s (caller `c`'s), as an upload is: the
/// repository's `replace`, `publish_rules` and `immutable_tags` (an
/// image's tag it moves) read whether it administers the repository
/// ([`Actor::admin`]), as it did when the job was started and does
/// still as its change is committed ([`By::at_commit`]).
/// What it takes in is not checked before (hooks, the scanner): `pkgpod
/// repo scan` reads it.
pub fn start<'a>(
    app: &Arc<App>,
    names: &crate::Names,
    repo: &str,
    req: ImportReq,
    reach: Reach,
    c: &Caller,
    actor: impl Into<Actor<'a>>,
) -> Result<i64> {
    let by = By::of(c, actor.into());
    let actor = by.name.clone();
    let r = app.engine.repo(repo)?;
    app.disk.takes(&r.storage)?;
    // Lane d (P10b): a repository past a quota that refuses.
    crate::ops::quota::room(app, &r, 0)?;
    // The source goes into the job's log and summary and the version's,
    // which every reader of the repository sees (anyone, for a public
    // one): it takes no user or password, and one is not echoed.
    let src = Address::parse(req.source.trim(), Use::Import { format: &r.format })
        .map_err(|e| Error::Invalid(format!("the source: {e}")))?;
    let local = match &src {
        Address::Local(_) if reach == Reach::Public => {
            return Err(Error::Forbidden(
                "reading a directory on the server is for server admins".into(),
            ));
        }
        Address::Local(p) => Some(local_dir(p.path())?),
        _ => None,
    };
    if let Address::Registry(reg) = src {
        if req.images.is_empty() {
            return Err(Error::Invalid("name the images to import".into()));
        }
        for i in &req.images {
            pkgpod_mirror::oci::parse_ref(&reg, i).map_err(|e| Error::Invalid(e.to_string()))?;
        }
        return crate::jobs::start(
            app,
            names,
            r,
            "import",
            &actor,
            Box::new(move |app, r, cancel, log| {
                // The registry's host, checked before anything is asked
                // of it.
                let out = Fetching::new(app.egress(), reach);
                out.check(reg.origin().host())?;
                run_oci(app, r, &req, &reg, &out, &by, cancel, log)
            }),
        );
    }
    if r.format == "files" && r.kind.versioned() {
        let prefix = req.path.trim_matches('/').to_string();
        if !prefix.is_empty() {
            pkgpod_files::check_path(&prefix)?;
        }
        if let Some(dir) = local {
            return crate::jobs::start(
                app,
                names,
                r,
                "import",
                &actor,
                Box::new(move |app, r, cancel, log| {
                    run_files_local(app, r, &req, &src, &dir, &prefix, &by, cancel, log)
                }),
            );
        }
        return crate::jobs::start(
            app,
            names,
            r,
            "import",
            &actor,
            Box::new(move |app, r, cancel, log| {
                let out = Fetching::new(app.egress(), reach);
                run_files(app, r, &req, &src, &out, &prefix, &by, cancel, log)
            }),
        );
    }
    if r.format != "deb" || !r.kind.versioned() {
        return Err(Error::Invalid(format!(
            "{repo} is not a hosted deb repository: imports go into one"
        )));
    }
    if req.dists.is_empty() {
        return Err(Error::Invalid("name the dists to import".into()));
    }
    // A directory is read as an http(s) archive is, through the mirror
    // engine, which checks the signature and every file against its
    // index.
    crate::jobs::start(
        app,
        names,
        r,
        "import",
        &actor,
        Box::new(move |app, r, cancel, log| {
            let out = Fetching::new(app.egress(), reach);
            run(app, r, &req, &src, &out, &by, cancel, log)
        }),
    )
}

/// Where an import of `r` stages what it fetches, and what the fetch
/// keeps between files: by the repository's id, so a repository made
/// again under the name never finds them. Beside mirrors' state, which
/// is named after the mirror: no repository name starts with a '.'.
fn staging(r: &RepoInfo) -> (std::path::PathBuf, std::path::PathBuf) {
    let state = r.storage_path.join("state");
    (
        state.join(format!(".{}.import", r.id)),
        state.join(format!(".{}.import-cache", r.id)),
    )
}

/// Removes what an import of `r` left: the server stopped during it.
pub fn remove_staging(r: &RepoInfo) {
    let (a, b) = staging(r);
    for d in [a, b] {
        if d.is_dir() {
            match std::fs::remove_dir_all(&d) {
                Ok(()) => tracing::info!("removed {}, left by an import", d.display()),
                Err(e) => tracing::warn!("{}: {e}", d.display()),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    app: &App,
    r: &RepoInfo,
    req: &ImportReq,
    src: &Address,
    out: &Fetching,
    by: &By,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let (staging, cache) = staging(r);
    let _ = std::fs::remove_dir_all(&staging);
    // Where on the server is none of the job's readers' business.
    let room = |e: std::io::Error| format!("the import's work directory: {e}");
    std::fs::create_dir_all(&staging).map_err(room)?;
    std::fs::create_dir_all(&cache).map_err(room)?;
    let res = fetch_and_take_in(app, r, req, src, out, by, cancel, log, &staging, &cache);
    let _ = std::fs::remove_dir_all(&staging);
    let _ = std::fs::remove_dir_all(&cache);
    res
}

#[allow(clippy::too_many_arguments)]
fn fetch_and_take_in(
    app: &App,
    r: &RepoInfo,
    req: &ImportReq,
    src: &Address,
    out: &Fetching,
    by: &By,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
    staging: &std::path::Path,
    cache: &std::path::Path,
) -> Result<(bool, String, Value), String> {
    let dists: Vec<&str> = req.dists.iter().map(String::as_str).collect();
    let mut m = pkgpod_mirror::http::HttpMirror::at(src, &dists).map_err(|e| e.to_string())?;
    m.components = req.components.clone();
    m.architectures = req.architectures.clone();
    m.sources = req.sources;
    m.sources_if_listed = true;
    if !req.keyring.trim().is_empty() {
        m.keyring = Some(
            pkgpod_deb::verify::Keyring::from_bytes(req.keyring.trim().as_bytes())
                .map_err(|e| format!("keyring: {e}"))?,
        );
    } else {
        log("no keyring: the upstream's signature is not checked");
    }
    // A directory on the server is read with no request.
    let web = match src {
        Address::Http(a) => {
            out.check(a.host())?;
            Some(a)
        }
        _ => None,
    };
    let http = out.http(web)?;
    let ctx = pkgpod_mirror::http::Ctx {
        http: &http,
        dest: staging,
        state_dir: cache,
        cancel,
        log,
    };
    let rep = pkgpod_mirror::http::sync(&m, &ctx).map_err(|e| e.to_string())?;
    if !rep.ok() {
        let why: Vec<String> = rep
            .dists
            .iter()
            .filter(|d| !d.ok)
            .map(|d| format!("{}: {}", d.dist, d.error.as_deref().unwrap_or("failed")))
            .collect();
        return Err(format!("fetching failed: {}", why.join("; ")));
    }
    log(&format!(
        "fetched {} file(s); taking them in",
        rep.downloaded
    ));
    if cancel.load(Ordering::Relaxed) {
        return Err("interrupted".into());
    }

    // What to take in, per dist: its Release fields and the pool files of
    // each component.
    struct Dist {
        name: String,
        suite: String,
        codename: String,
        /// Its Origin and Label, which a dist made here takes: apt
        /// refuses a Release whose Origin or Label changed ('' to a
        /// value too) until told to take it.
        origin: String,
        label: String,
        description: String,
        components: Vec<String>,
        files: Vec<(String, String)>, // (component, path in staging)
        /// Source packages: (component, the files' paths, .dsc first).
        sources: Vec<(String, Vec<String>)>,
    }
    let mut plan = Vec::new();
    for d in &req.dists {
        let rel_path = staging.join("dists").join(d).join("Release");
        let text =
            std::fs::read_to_string(&rel_path).map_err(|e| format!("dists/{d}/Release: {e}"))?;
        let rel = pkgpod_mirror::release::Release::parse(&text).map_err(|e| e.to_string())?;
        let all_comps: Vec<String> = rel
            .list("Components")
            .into_iter()
            .map(|c| c.rsplit('/').next().unwrap_or(&c).to_string())
            .collect();
        let comps: Vec<String> = all_comps
            .into_iter()
            .filter(|c| req.components.is_empty() || req.components.contains(c))
            .collect();
        let archs: Vec<String> = rel
            .list("Architectures")
            .into_iter()
            .filter(|a| {
                a != "all" && (req.architectures.is_empty() || req.architectures.contains(a))
            })
            .collect();
        let mut files = Vec::new();
        for c in &comps {
            for a in &archs {
                let dir = staging
                    .join("dists")
                    .join(d)
                    .join(c)
                    .join(format!("binary-{a}"));
                let read = crate::jobs::mirror_pkgs::read_packages(&dir);
                let Some(text) = read.map_err(|e| in_staging(e, staging))? else {
                    continue;
                };
                for f in pkgpod_mirror::release::packages_files(&text).map_err(|e| e.to_string())? {
                    files.push((c.clone(), f.path));
                }
            }
        }
        files.sort();
        files.dedup();
        let mut sources = Vec::new();
        if req.sources {
            for c in &comps {
                let dir = staging.join("dists").join(d).join(c).join("source");
                let read = crate::jobs::mirror_pkgs::read_sources(&dir);
                let Some(text) = read.map_err(|e| in_staging(e, staging))? else {
                    continue;
                };
                let at = format!("dists/{d}/{c}/source");
                for p in pkgpod_deb::control::parse_paragraphs(&text)
                    .map_err(|e| format!("{at}: {e}"))?
                {
                    // Listed by Checksums-Sha256, else Checksums-Sha512
                    // (as the sync checked them).
                    let mut names: Vec<String> = pkgpod_mirror::release::source_files(&p)
                        .map_err(|e| format!("{at}: {e}"))?
                        .into_iter()
                        .map(|f| f.path)
                        .collect();
                    // The .dsc first.
                    names.sort_by_key(|n| !n.ends_with(".dsc"));
                    if names.first().is_some_and(|n| n.ends_with(".dsc")) {
                        sources.push((c.clone(), names));
                    }
                }
            }
        }
        let field = |k: &str| rel.fields.get(k).unwrap_or("").trim().to_string();
        plan.push(Dist {
            name: d.clone(),
            suite: field("Suite"),
            codename: field("Codename"),
            origin: field("Origin"),
            label: field("Label"),
            // A dist's description is one line here; an upstream one
            // that goes on is cut at its first line.
            description: field("Description")
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
            components: comps,
            files,
            sources,
        });
    }

    // Into the store first (no lock held), then one change. Staged files
    // are moved in; one several dists list is taken once.
    let store = r.store();
    let mut taken: std::collections::HashMap<String, (pkgpod_base::Digest, u64)> =
        Default::default();
    let mut progress = Progress::new(
        log,
        plan.iter()
            .flat_map(|d| {
                d.files.iter().map(|(_, p)| p.as_str()).chain(
                    d.sources
                        .iter()
                        .flat_map(|(_, ps)| ps.iter().map(String::as_str)),
                )
            })
            .collect::<BTreeSet<_>>()
            .len(),
    );
    let mut take = |path: &str| -> Result<(pkgpod_base::Digest, u64), String> {
        if let Some(t) = taken.get(path) {
            return Ok(*t);
        }
        let t = store
            .put_owned(&staging.join(path))
            .map_err(|e| e.to_string())?;
        taken.insert(path.to_string(), t);
        progress.add(t.1);
        Ok(t)
    };
    let mut uploads: Vec<(String, String, Upload)> = Vec::new();
    for d in &plan {
        for (c, path) in &d.files {
            if cancel.load(Ordering::Relaxed) {
                return Err("interrupted".into());
            }
            let p = staging.join(path);
            let (sha256, size) = take(path)?;
            uploads.push((
                d.name.clone(),
                c.clone(),
                Upload {
                    sha256,
                    size,
                    filename: p.file_name().map(|n| n.to_string_lossy().into_owned()),
                },
            ));
        }
    }
    let mut src_uploads: Vec<(String, String, Vec<Upload>)> = Vec::new();
    for d in &plan {
        for (c, paths) in &d.sources {
            let mut ups = Vec::new();
            for path in paths {
                if cancel.load(Ordering::Relaxed) {
                    return Err("interrupted".into());
                }
                let p = staging.join(path);
                let (sha256, size) = take(path)?;
                ups.push(Upload {
                    sha256,
                    size,
                    filename: p.file_name().map(|n| n.to_string_lossy().into_owned()),
                });
            }
            src_uploads.push((d.name.clone(), c.clone(), ups));
        }
    }
    let n_src = src_uploads.len();
    let f = app
        .engine
        .format(&r.format)
        .map_err(|e| e.to_string())?
        .clone();
    let source = src.to_string();
    let own = (
        r.setting_str("origin").trim().to_string(),
        r.setting_str("label").trim().to_string(),
    );
    let n = uploads.len();
    let out = app
        .engine
        .change(r, by.at_commit(app, r), |cx, e| {
            e.set_origin(IMPORTED);
            let have: BTreeSet<String> = pkgpod_deb::format::dists(e)?.into_keys().collect();
            for d in &plan {
                // The dist as upstream has it (adding to what it has here).
                let existing = pkgpod_deb::format::dists(e)?.remove(&d.name);
                let mut comps = existing.as_ref().map(|x| x.components.clone()).unwrap_or_default();
                for c in &d.components {
                    if !comps.contains(c) {
                        comps.push(c.clone());
                    }
                }
                let mut params = json!({
                    "name": d.name,
                    "components": comps,
                    "architectures": existing.as_ref().map(|x| x.architectures.clone()).unwrap_or_default(),
                    "suite": existing.as_ref().map(|x| x.suite.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| if d.suite == d.name { String::new() } else { d.suite.clone() }),
                    "codename": existing.as_ref().map(|x| x.codename.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| if d.codename == d.name { String::new() } else { d.codename.clone() }),
                    "description": existing.as_ref().map(|x| x.description.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| d.description.clone()),
                });
                match &existing {
                    Some(x) => {
                        params["origin"] = json!(x.origin);
                        params["label"] = json!(x.label);
                        params["not_automatic"] = json!(x.not_automatic);
                        params["but_automatic_upgrades"] = json!(x.but_automatic_upgrades);
                    }
                    // A new dist names itself as the source's did, so
                    // that clients moved over take its Release as they
                    // took the source's: with no field where the
                    // source has none and the repository its own.
                    None => {
                        params["origin"] = json!(as_source(&d.origin, &own.0));
                        params["label"] = json!(as_source(&d.label, &own.1));
                    }
                }
                if existing.is_none() || comps.len() != existing.as_ref().map_or(0, |x| x.components.len()) {
                    f.op(cx, "dist-set", &params, e)?;
                }
            }
            for (d, c, up) in &uploads {
                f.ingest(cx, up, &json!({"dists": [d], "component": c, "replace": req.replace}), e)?;
            }
            for (d, c, ups) in &src_uploads {
                f.ingest_batch(cx, ups, &json!({"dists": [d], "component": c, "replace": req.replace}), e)?;
            }
            // Each new dist, with the Origin and Label it publishes: the
            // source's.
            let new: Vec<String> = plan
                .iter()
                .filter(|d| !have.contains(&d.name))
                .map(|d| new_dist_words(&d.name, [&d.origin, &d.label]))
                .collect();
            Ok(format!(
                "imported {n} package file(s){} from {source} into {}{}",
                if n_src > 0 { format!(" and {n_src} source package(s)") } else { String::new() },
                plan.iter().map(|d| d.name.as_str()).collect::<Vec<_>>().join(", "),
                if new.is_empty() { String::new() } else { format!(" (new: {})", new.join("; ")) }
            ))
        })
        .map_err(|e| e.to_string())?;
    let summary = ended(app, r, &out, log);
    Ok((
        true,
        summary,
        json!({"files": n, "sources": n_src, "changes": out.changes.len()}),
    ))
}

/// The summary of an import job of repository `r` whose change ended as
/// `out`: what it did and the version it made, and how many warnings the
/// change gave, which are written to the job's log as [`warned`] says,
/// as a backup's are.
fn ended(
    app: &App,
    r: &RepoInfo,
    out: &pkgpod_engine::Outcome,
    log: &(dyn Fn(&str) + Sync),
) -> String {
    let did = match &out.version {
        Some(v) => format!("{}: version {}", out.summary, v.seq),
        None => format!("{}: nothing changed", out.summary),
    };
    // As it started, or as the change found it.
    let reads = |r: &RepoInfo| !r.setting_list("deps_from").is_empty();
    let deps = reads(r) || app.engine.repo(&r.name).map_or(true, |now| reads(&now));
    format!("{did}{}", warned(&out.warnings, deps, log))
}

/// Writes `warnings`, what an import's change warned of (a deb
/// repository's dependency check, links it leaves pointing at nothing),
/// to the job's log, and says how many for its summary. The log is shown
/// to every logged-in reader of the repository, not to its caller alone
/// as an upload's answer is: where the repository reads `deps_from`
/// (`deps`), what the check found there, as its caller may read it, may
/// tell of a repository one of them may not read, so the log says how
/// many alone, and the version's checks show them to who may read it.
fn warned(warnings: &[String], deps: bool, log: &(dyn Fn(&str) + Sync)) -> String {
    let n = warnings.len();
    if n == 0 {
        return String::new();
    }
    if deps {
        log(&format!(
            "warning: {n} warning(s), not written here: the repository reads deps_from; its version's checks show them to who may read it"
        ));
        return format!("; {n} warning(s), in the version's checks");
    }
    for w in warnings {
        log(&format!("warning: {w}"));
    }
    format!("; {n} warning(s), in the log")
}

/// A new dist's origin or label, as the source's Release has it
/// (`source`): where that has none and the repository its own (`own`),
/// [`pkgpod_deb::format::NONE`], which leaves the field out.
fn as_source(source: &str, own: &str) -> String {
    match (source, own) {
        ("", "") => String::new(),
        ("", _) => pkgpod_deb::format::NONE.to_string(),
        (source, _) => source.to_string(),
    }
}

/// What an import's summary says of dist `name` it made: the Origin
/// and Label it publishes, those of the source's Release (`source`).
fn new_dist_words(name: &str, source: [&str; 2]) -> String {
    let (mut named, mut none) = (Vec::new(), Vec::new());
    for (k, src) in ["Origin", "Label"].into_iter().zip(source) {
        match src {
            "" => none.push(k),
            src => named.push(format!("{k} {src:?}")),
        }
    }
    match (named.is_empty(), none.is_empty()) {
        (true, _) => format!("{name}, whose source names no Origin or Label"),
        (false, true) => format!("{name} with the source's {}", named.join(" and ")),
        (false, false) => format!(
            "{name} with the source's {} and no {}, as the source",
            named.join(" and "),
            none.join(" or ")
        ),
    }
}

/// Imports a plain tree into a hosted files repository: fetched into a
/// staging directory, then every file taken in under `prefix` with its
/// time, as one version.
#[allow(clippy::too_many_arguments)]
fn run_files(
    app: &App,
    r: &RepoInfo,
    req: &ImportReq,
    src: &Address,
    out: &Fetching,
    prefix: &str,
    by: &By,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let (staging, state) = staging(r);
    let _ = std::fs::remove_dir_all(&staging);
    let res = (|| {
        let (ok, summary, _) = crate::jobs::fetch_tree(
            src,
            out,
            &crate::jobs::TreeOpts {
                excludes: req.excludes.clone(),
                delete: true,
                max_delete: usize::MAX,
                bwlimit: None,
                parallel: 4,
            },
            &staging,
            &state,
            cancel,
            log,
        )?;
        if !ok {
            return Err(format!("fetching failed: {summary}"));
        }
        log(&format!("fetched: {summary}; taking the files in"));
        take_in_tree(app, r, req, src, &staging, None, prefix, by, cancel, log)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    let _ = std::fs::remove_dir_all(&state);
    res
}

/// Imports a directory on the server into a files repository: its files
/// are read where they are (copied into the store, never moved or
/// linked), as one version.
#[allow(clippy::too_many_arguments)]
fn run_files_local(
    app: &App,
    r: &RepoInfo,
    req: &ImportReq,
    src: &Address,
    dir: &std::path::Path,
    prefix: &str,
    by: &By,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let ex = pkgpod_mirror::files::Excludes::new(&req.excludes).map_err(|e| e.to_string())?;
    log(&format!("reading {} on the server", dir.display()));
    take_in_tree(app, r, req, src, dir, Some(&ex), prefix, by, cancel, log)
}

/// Takes every regular file under `root` into a files repository under
/// `prefix`, with its time, as one version. A staging directory's files
/// (`excludes` None: already applied) are moved in; a directory on the
/// server is read and left as it is.
#[allow(clippy::too_many_arguments)]
fn take_in_tree(
    app: &App,
    r: &RepoInfo,
    req: &ImportReq,
    src: &Address,
    root: &std::path::Path,
    excludes: Option<&pkgpod_mirror::files::Excludes>,
    prefix: &str,
    by: &By,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let staged = excludes.is_none();
    // Every regular file, by its path under the root.
    let rel_of = |p: &std::path::Path| -> Result<String, String> {
        Ok(p.strip_prefix(root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned())
    };
    let mut files = Vec::new();
    let mut links = 0usize;
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        // A staging directory's place on the server is not said: what
        // is in it is (the source's paths).
        let at = match dir.strip_prefix(root) {
            Ok(p) if staged && p.as_os_str().is_empty() => "the files fetched".to_string(),
            Ok(p) if staged => format!("{}/", p.display()),
            _ => dir.display().to_string(),
        };
        let rd = std::fs::read_dir(&dir).map_err(|e| format!("{at}: {e}"))?;
        for d in rd {
            let d = d.map_err(|e| format!("{at}: {e}"))?;
            let name = d.file_name().to_string_lossy().into_owned();
            if staged && pkgpod_files::engine_name(&name) {
                continue;
            }
            let ft = d.file_type().map_err(|e| e.to_string())?;
            if let Some(ex) = excludes
                && ex.matches(&rel_of(&d.path())?, ft.is_dir())
            {
                continue;
            }
            if ft.is_dir() {
                todo.push(d.path());
            } else if ft.is_file() {
                files.push(d.path());
            } else if ft.is_symlink() {
                links += 1;
            }
        }
    }
    if links > 0 {
        log(&format!("left out {links} symbolic link(s)"));
    }
    files.sort();
    log(&format!("{} file(s) to take in", files.len()));
    let store = r.store();
    let mut progress = Progress::new(log, files.len());
    let mut ups = Vec::new();
    for p in &files {
        if cancel.load(Ordering::Relaxed) {
            return Err("interrupted".to_string());
        }
        let rel = rel_of(p)?;
        let path = if prefix.is_empty() {
            rel
        } else {
            format!("{prefix}/{rel}")
        };
        if let Err(e) = pkgpod_files::check_path(&path) {
            log(&format!("left out: {e}"));
            continue;
        }
        let mtime = std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs() as i64);
        let (sha256, size) = if staged {
            store.put_owned(p)
        } else {
            store.put_file(p)
        }
        .map_err(|e| e.to_string())?;
        progress.add(size);
        ups.push((
            path,
            mtime,
            Upload {
                sha256,
                size,
                filename: None,
            },
        ));
    }
    let f = app
        .engine
        .format(&r.format)
        .map_err(|e| e.to_string())?
        .clone();
    let n = ups.len();
    let source = src.to_string();
    let out = app
        .engine
        .change(r, by.at_commit(app, r), |cx, e| {
            e.set_origin(IMPORTED);
            for (path, mtime, up) in &ups {
                f.ingest(
                    cx,
                    up,
                    &json!({"path": path, "mtime": mtime, "replace": req.replace}),
                    e,
                )?;
            }
            Ok(format!(
                "imported {n} file(s) from {source}{}",
                if prefix.is_empty() {
                    String::new()
                } else {
                    format!(" into {prefix}/")
                }
            ))
        })
        .map_err(|e| e.to_string())?;
    let summary = ended(app, r, &out, log);
    Ok((
        true,
        summary,
        json!({"files": n, "changes": out.changes.len()}),
    ))
}

/// Says every half minute how far a take-in has come, so moving a large
/// tree into the store is not a long silence in the job's log.
struct Progress<'a> {
    log: &'a (dyn Fn(&str) + Sync),
    total: usize,
    done: usize,
    bytes: u64,
    since: std::time::Instant,
    last: std::time::Instant,
}

impl<'a> Progress<'a> {
    fn new(log: &'a (dyn Fn(&str) + Sync), total: usize) -> Self {
        let now = std::time::Instant::now();
        Progress {
            log,
            total,
            done: 0,
            bytes: 0,
            since: now,
            last: now,
        }
    }

    fn add(&mut self, size: u64) {
        self.done += 1;
        self.bytes += size;
        if self.done < self.total && self.last.elapsed() >= Duration::from_secs(30) {
            self.last = std::time::Instant::now();
            let secs = self.since.elapsed().as_secs().max(1);
            (self.log)(&format!(
                "taken in {} of {} file(s), {} ({}/s)",
                self.done,
                self.total,
                crate::serving::human(self.bytes),
                crate::serving::human(self.bytes / secs),
            ));
        }
    }
}

/// Does a descriptor's platform match `os/arch[/variant]`?
fn platform_matches(desc: &Value, want: &str) -> bool {
    let p = &desc["platform"];
    let mut it = want.split('/');
    let (os, arch, variant) = (it.next(), it.next(), it.next());
    p["os"].as_str() == os
        && p["architecture"].as_str() == arch
        && variant.is_none_or(|v| p["variant"].as_str() == Some(v))
}

/// A manifest fetched for an import, with what it takes.
struct Fetched {
    image: String,
    digest: pkgpod_base::Digest,
    size: u64,
    parsed: pkgpod_oci::Parsed,
}

/// Imports chosen images from a registry into an OCI repository as one
/// version: manifests (an index's children, or only the chosen
/// platforms'), their blobs, and the tags.
#[allow(clippy::too_many_arguments)]
fn run_oci(
    app: &App,
    r: &RepoInfo,
    req: &ImportReq,
    src: &RegistryAddr,
    out: &Fetching,
    by: &By,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    use pkgpod_mirror::oci::{Blocking, Creds, Registry, parse_ref};
    let source = src.to_string();
    let creds = (!req.username.is_empty()).then(|| Creds::Basic {
        user: req.username.clone(),
        password: req.password.clone(),
    });
    // The registry's host at the caller's reach; any other (a token
    // realm, a redirect's) at public reach.
    let client = out.client(Some(src.root()))?;
    let reg = Blocking::new(Registry::new(client, creds)).map_err(|e| e.to_string())?;
    let store = r.store();
    let prefix = req.path.trim_matches('/').to_string();
    let mut manifests: Vec<Fetched> = Vec::new();
    let mut tags: Vec<(String, String, pkgpod_base::Digest)> = Vec::new();
    let mut blobs = 0usize;
    let interrupted = || cancel.load(Ordering::Relaxed);
    // Stores a manifest body and fetches what it names.
    let mut take = |ir: &pkgpod_mirror::oci::ImageRef,
                    image: &str,
                    body: &[u8],
                    mt: &str,
                    manifests: &mut Vec<Fetched>|
     -> Result<pkgpod_base::Digest, String> {
        let parsed = pkgpod_oci::parse_manifest(body, Some(mt)).map_err(|e| e.to_string())?;
        for b in &parsed.blobs {
            if interrupted() {
                return Err("interrupted".into());
            }
            if store.keep(b) {
                continue;
            }
            let d = format!("sha256:{}", b.hex());
            let mut inc = store.incoming().map_err(|e| e.to_string())?;
            // As large as a push may be, read until the job is
            // cancelled.
            let max = pkgpod_oci::protocol::MAX_BLOB;
            let n = reg
                .blob(ir, &d, max, cancel, &mut inc)
                .map_err(|e| e.to_string())?;
            store
                .commit(inc, Some(b))
                .map_err(|e| format!("{d}: {e}"))?;
            log(&format!(
                "{image}: blob {} ({})",
                &d[..19],
                crate::serving::human(n)
            ));
            blobs += 1;
        }
        let (digest, size) = store.put_bytes(body).map_err(|e| e.to_string())?;
        manifests.push(Fetched {
            image: image.to_string(),
            digest,
            size,
            parsed,
        });
        Ok(digest)
    };
    for spec in &req.images {
        let ir = parse_ref(src, spec).map_err(|e| e.to_string())?;
        let image = if prefix.is_empty() {
            ir.image.clone()
        } else {
            format!("{prefix}/{}", ir.image)
        };
        pkgpod_oci::check_name(&image).map_err(|e| e.to_string())?;
        log(&format!(
            "{spec}: {}v2/{}/manifests/{}",
            ir.root, ir.name, ir.reference
        ));
        let (body, mt, _) = reg
            .manifest(&ir, &ir.reference, cancel)
            .map_err(|e| e.to_string())?;
        let top = pkgpod_oci::parse_manifest(&body, Some(&mt)).map_err(|e| e.to_string())?;
        let tagged = if top.is_index() {
            let v: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            let descs: Vec<Value> = v["manifests"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|d| {
                    req.platforms.is_empty() || req.platforms.iter().any(|p| platform_matches(d, p))
                })
                .collect();
            if descs.is_empty() {
                return Err(format!(
                    "{spec}: no manifest for {}",
                    req.platforms.join(", ")
                ));
            }
            let mut kids = Vec::new();
            for d in &descs {
                let cd = d["digest"].as_str().unwrap_or("");
                let (cb, cmt, _) = reg.manifest(&ir, cd, cancel).map_err(|e| e.to_string())?;
                kids.push(take(&ir, &image, &cb, &cmt, &mut manifests)?);
            }
            if req.platforms.is_empty() {
                take(&ir, &image, &body, &mt, &mut manifests)?
            } else if kids.len() == 1 {
                // One platform: its manifest is the image.
                kids[0]
            } else {
                // Several: an index of those (no index with missing
                // children is stored).
                let mut idx = v.clone();
                idx["manifests"] = Value::Array(descs);
                let b = serde_json::to_vec(&idx).map_err(|e| e.to_string())?;
                take(&ir, &image, &b, &mt, &mut manifests)?
            }
        } else {
            take(&ir, &image, &body, &mt, &mut manifests)?
        };
        if !ir.reference.starts_with("sha256:") {
            tags.push((image.clone(), ir.reference.clone(), tagged));
        }
    }
    let (n_img, n_man) = (req.images.len(), manifests.len());
    let out = app
        .engine
        .change(r, by.at_commit(app, r), |_, e| {
            e.set_origin(IMPORTED);
            for m in &manifests {
                e.put(
                    &pkgpod_oci::manifest_path(&m.image, &m.digest),
                    pkgpod_engine::tree::Entry::blob(m.digest, m.size, m.parsed.meta()),
                )?;
            }
            for (image, tag, d) in &tags {
                e.put(
                    &pkgpod_oci::tag_path(image, tag),
                    pkgpod_engine::tree::Entry::Ref {
                        target: pkgpod_oci::manifest_path(image, d),
                    },
                )?;
            }
            Ok(format!(
                "imported {n_img} image(s) from {source} ({n_man} manifest(s))"
            ))
        })
        .map_err(|e| e.to_string())?;
    // Immutable tags an admin's import moved: audited, named, as a
    // rollback's are.
    if out.version.is_some() && pkgpod_engine::moves_immutable(&out.summary) {
        app.auth
            .audit_repo(&by.name, "import", r.id, &r.name, &out.summary);
    }
    let summary = ended(app, r, &out, log);
    Ok((
        true,
        summary,
        json!({"images": n_img, "manifests": n_man, "blobs_fetched": blobs}),
    ))
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::{Kind, NewRepo};

    use super::*;

    /// An index in staging that cannot be read is said by its path in
    /// the source, not where the server keeps it.
    #[test]
    fn import_staging_errors_name_no_server_path() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("dists/noble/main/binary-amd64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Packages.xz"), b"not xz").unwrap();
        let e = crate::jobs::mirror_pkgs::read_packages(&dir).unwrap_err();
        let said = in_staging(e, d.path());
        assert!(
            said.starts_with("dists/noble/main/binary-amd64/Packages.xz: "),
            "{said}"
        );
    }

    /// A new dist publishes the Origin and Label of the source, and no
    /// field the source has none of (the repository's notwithstanding),
    /// as the summary says.
    #[test]
    fn import_summary_names_a_new_dist_s_origin_and_label() {
        let w = new_dist_words;
        assert_eq!(
            w("focal", ["Acme", "Acme tools"]),
            "focal with the source's Origin \"Acme\" and Label \"Acme tools\""
        );
        assert_eq!(
            w("focal", ["", "Acme"]),
            "focal with the source's Label \"Acme\" and no Origin, as the source"
        );
        assert_eq!(
            w("focal", ["", ""]),
            "focal, whose source names no Origin or Label"
        );
        assert_eq!(as_source("Acme", "ppa"), "Acme");
        assert_eq!(as_source("", "ppa"), pkgpod_deb::format::NONE);
        assert_eq!(as_source("", ""), "");
    }

    /// An import job's warnings are written to its log, and its summary
    /// says how many; where its repository reads deps_from, the log
    /// every logged-in reader sees says how many alone.
    #[test]
    fn import_warnings_go_to_the_log_but_of_deps_from() {
        let lines = std::sync::Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        assert_eq!(warned(&[], true, &log), "");
        assert!(lines.lock().unwrap().is_empty());
        let ws = [
            "hello 1.0 (amd64) in stable needs libnone, which neither stable nor deps_from has"
                .to_string(),
            "link current points at builds/b1, which is not there".to_string(),
        ];
        assert_eq!(warned(&ws, false, &log), "; 2 warning(s), in the log");
        let said = std::mem::take(&mut *lines.lock().unwrap());
        assert_eq!(said, ws.clone().map(|w| format!("warning: {w}")));
        let ws = [
            ws[0].clone(),
            "deps_from secret/stable: no dist stable".to_string(),
            "1 deps_from repository was left out of these warnings: you may not read it"
                .to_string(),
        ];
        assert_eq!(
            warned(&ws, true, &log),
            "; 3 warning(s), in the version's checks"
        );
        assert_eq!(
            *lines.lock().unwrap(),
            [
                "warning: 3 warning(s), not written here: the repository reads deps_from; its version's checks show them to who may read it"
            ]
        );
    }

    /// An import job commits as an admin of its repository only while
    /// its caller is one still: one whose grant went, or who is
    /// disabled, does not; a token's role stays its ceiling; a writer
    /// made an admin meanwhile is not one.
    #[test]
    fn import_job_reads_its_caller_s_admin_role_again() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let n = NewRepo {
            name: "k".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: Value::Null,
        };
        let k = app.engine.create_repo(n, "test").unwrap();
        let ann = app.auth.create_user("ann", "ann-password", false).unwrap();
        let grant = |role: &str| {
            app.db
                .write(|tx| {
                    tx.execute("DELETE FROM grants WHERE user = ?1", [ann.id])?;
                    tx.execute(
                        "INSERT INTO grants (user, repo, role) VALUES (?1, ?2, ?3)",
                        rusqlite::params![ann.id, k.id, role],
                    )
                })
                .unwrap();
        };
        let reads = BTreeSet::new();
        let by = |c: &Caller| {
            let admin = crate::serving::role(&app, c, &k) == Some(Role::Admin);
            By::of(
                c,
                Actor {
                    admin,
                    ..Actor::reading("ann", &reads)
                },
            )
        };
        let c = Caller {
            user: Some(ann.clone()),
            scope: None,
        };
        grant("admin");
        let started = by(&c);
        assert!(started.admin && started.at_commit(&app, &k).admin);
        grant("write");
        assert!(!started.at_commit(&app, &k).admin);
        let writer = by(&c);
        grant("admin");
        assert!(started.at_commit(&app, &k).admin);
        assert!(!writer.at_commit(&app, &k).admin);
        app.db
            .write(|tx| tx.execute("UPDATE users SET disabled = 1 WHERE id = ?1", [ann.id]))
            .unwrap();
        assert!(!started.at_commit(&app, &k).admin);
    }

    /// An import stages by its repository's id: one made again under the
    /// name never finds what another left, and removing an import's
    /// leftovers leaves alone what is named after a repository (a
    /// mirror's state).
    #[test]
    fn import_addr_staging_is_by_repository_id() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let make = |name: &str| {
            let n = NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: Value::Null,
            };
            app.engine.create_repo(n, "test").unwrap()
        };
        let old = make("k");
        app.engine.delete_repo("k").unwrap();
        let k = make("k");
        assert_ne!(old.id, k.id);
        let state = k.storage_path.join("state");
        let (a, b) = staging(&k);
        assert_eq!(a, state.join(format!(".{}.import", k.id)));
        assert_eq!(b, state.join(format!(".{}.import-cache", k.id)));
        let (old_a, _) = staging(&old);
        for dir in [&a, &b, &old_a, &state.join("k.import")] {
            std::fs::create_dir_all(dir.join("x")).unwrap();
        }
        remove_staging(&k);
        assert!(!a.exists() && !b.exists());
        assert!(old_a.exists() && state.join("k.import").exists());
    }
}
