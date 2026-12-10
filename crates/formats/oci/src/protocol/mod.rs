// SPDX-License-Identifier: AGPL-3.0-only

//! The OCI registry API (the distribution spec's `/v2/`), for docker,
//! podman, oras and the like, on the serving listeners.
//!
//! `/v2/` belongs to the registry on hosts where an OCI repository is
//! reachable. The image name in a request is split from the right
//! (`.../manifests/<ref>`, `.../blobs/...`, `.../tags/list`,
//! `.../referrers/<digest>`), and the repository is the one whose
//! address is the longest prefix of the name (a host root takes the
//! whole name), else one without addresses named by its first segment.
//!
//! A repository serves a blob only if one of its manifests references
//! it or it was uploaded to it within garbage collection's grace (the
//! registry's state of the repository, keys `uploads/<hex>`, which the
//! server keeps in `format_state`, drops once expired and with the
//! repository), never another repository's by digest. Every manifest
//! pushed is a version.
//! Upload sessions are kept in memory: a restart loses them, and
//! clients start the upload again. A session is its repository's while
//! that lives: one made again under the name does not know it.
//!
//! What it needs of the server it runs in comes through [`Host`] (and a
//! caller's [`Who`], the [`Names`] of the routes); the server decides
//! which requests are the registry's (`/v2/` on a host) and hands them
//! to [`handle`].

// Errors here are the reply itself, built once and returned.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::{Images, Parsed, manifest_path, parse_digest, tag_path};
use futures_util::StreamExt;
use http::{HeaderValue, Method, StatusCode, header};
use pkgpod_base::Digest;
use pkgpod_base::store::Incoming;
use pkgpod_engine::cache::CacheRow;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo};
use pkgpod_proto::body::{self, Request, Response};
use pkgpod_proto::fetch;
use pkgpod_proto::rules::{Expect, Failure};
use serde_json::{Value, json};

pub use pkgpod_proto::{Caller, Who};
use pkgpod_proto::{Gate, Need, Refusal, Role, Visibility};

mod group;
mod lists;
mod manifests;
mod proxy;
mod quarantine;
mod uploads;

use group::*;
use lists::*;
use manifests::*;
use proxy::*;
use quarantine::*;
use uploads::*;

pub use proxy::pin_closure;

/// Largest blob taken: in one upload, and from a proxy's upstream.
pub const MAX_BLOB: u64 = 16 << 30;
/// Upload sessions older than this are dropped.
const SESSION_TTL: i64 = 86400;
/// Upload sessions open at once, per repository and in all.
const MAX_SESSIONS_REPO: usize = 64;
const MAX_SESSIONS: usize = 1024;

/// An OCI error reply.
fn oci_err(st: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    let mut r = pkgpod_proto::reply::json(
        st,
        &json!({"errors": [{"code": code, "message": msg.into(), "detail": null}]}),
    );
    r.headers_mut().insert(
        "Docker-Distribution-API-Version",
        HeaderValue::from_static("registry/2.0"),
    );
    r
}

fn unauthorized() -> Response {
    let mut r = oci_err(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "authentication required",
    );
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"pkgpod\""),
    );
    r
}

fn reply(st: StatusCode) -> Response {
    let mut r = pkgpod_proto::reply::status(st);
    r.headers_mut().insert(
        "Docker-Distribution-API-Version",
        HeaderValue::from_static("registry/2.0"),
    );
    r
}

fn set(r: &mut Response, k: &'static str, v: &str) {
    if let Ok(v) = HeaderValue::from_str(v) {
        r.headers_mut().insert(k, v);
    }
}

/// How long a cache may keep a blob or a manifest, asked for by its
/// digest (`by_digest`) or by a tag: what a digest names never changes,
/// so a year, never asked again; what a tag names is asked again each
/// time, by its ETag. The server makes it private where the answer is
/// not the same to every caller.
fn lifetime(by_digest: bool) -> &'static str {
    if by_digest {
        pkgpod_proto::cache::IMMUTABLE
    } else {
        "no-cache"
    }
}

/// Whether If-None-Match of a request with headers `h` (its lines as
/// one list) names `etag` (quoted), weakly too, or is `*`.
fn inm_names(h: &http::HeaderMap, etag: &str) -> bool {
    let lines: Vec<&str> = h
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    !lines.is_empty() && pkgpod_proto::cache::inm_matches(&lines.join(","), etag)
}

/// What a request asks of an image.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    Manifest(String),
    Blob(String),
    Uploads,
    Upload(String),
    Tags,
    Referrers(String),
}

/// `<name...>/<kind...>`, from the right; `None` if it is none of them.
pub fn parse_target(segs: &[String]) -> Option<(Vec<String>, Target)> {
    let n = segs.len();
    let s = |i: usize| segs[i].as_str();
    if n >= 3 && s(n - 2) == "blobs" && s(n - 1) == "uploads" {
        return Some((segs[..n - 2].to_vec(), Target::Uploads));
    }
    if n >= 4 && s(n - 3) == "blobs" && s(n - 2) == "uploads" {
        return Some((segs[..n - 3].to_vec(), Target::Upload(segs[n - 1].clone())));
    }
    if n >= 3 && s(n - 2) == "tags" && s(n - 1) == "list" {
        return Some((segs[..n - 2].to_vec(), Target::Tags));
    }
    if n >= 3 {
        let (name, last) = (segs[..n - 2].to_vec(), segs[n - 1].clone());
        return match s(n - 2) {
            "manifests" => Some((name, Target::Manifest(last))),
            "blobs" => Some((name, Target::Blob(last))),
            "referrers" => Some((name, Target::Referrers(last))),
            _ => None,
        };
    }
    None
}

/// A proxy's upstream as [`Host::upstream`] gives it: the generation of
/// it, what asks it, and its fallbacks.
pub type Sources = (i64, Arc<dyn fetch::Upstream>, Vec<fetch::Fallback>);

/// Which repository a registry's name is on a host, and the image in it
/// (the rest of the name).
pub trait Names: Send + Sync {
    fn registry(&self, host: &str, name: &[String]) -> Option<(String, String)>;
}

/// What the registry's code asks of the server it runs in, besides what
/// every format does.
pub trait Host: pkgpod_proto::host::Host {
    /// Logs that proxy `repo`'s upstream could not be asked, and why
    /// (`why`, which may name its address; of kind `kind`), for the
    /// operator, once a while for each proxy and kind: its client is
    /// told only that it could not be asked.
    fn upstream_failed(&self, repo: &str, kind: Failure, why: &str);
    /// Logs that proxy `repo`'s answer of a blob it sent as it came
    /// from its upstream ended before its end, as `why` says (which
    /// names the upstream, and may name its address): each time, as
    /// its client is cut off with no word of why; one whose client left
    /// (`left`) less loudly, once a while for each proxy, as any caller
    /// can leave as often as it likes.
    fn answer_cut(&self, repo: &str, why: &str, left: bool);
    /// Proxy `repo`'s upstream as it is now: the generation of it, what
    /// asks it (its registry, as the proxy is logged in there), and its
    /// fallbacks' registries, in order, which a blob or a manifest by
    /// digest may come from where it fails. Blocks.
    fn upstream(&self, repo: i64) -> Result<Sources, fetch::Fault>;
    /// What proxy `repo` keeps at `path` from its upstream now (nothing
    /// kept for an earlier upstream). Blocks.
    fn cached(&self, repo: i64, path: &str) -> Result<Option<CacheRow>, pkgpod_proto::Failed>;
    /// The answer to `want`, through the server's fetch coordinator:
    /// what is kept, or the one fetch of its key, which requests follow
    /// and which goes on when they leave. A file it streams ends once
    /// it is all there and of its digest, as it is stored, not once it
    /// is: what reads it sends it on (or keeps it in memory), and does
    /// not read it from the store after.
    fn lookup(&self, want: fetch::Want) -> futures_util::future::BoxFuture<'_, fetch::Answer>;
    /// Answers a request for blob `sha` at `file` as stored files are
    /// served (ranges, validators).
    fn serve_blob(
        &self,
        file: std::path::PathBuf,
        sha: Digest,
        req: Request,
    ) -> futures_util::future::BoxFuture<'static, Response>;
    /// A whole download of `name` `version` from `repo` was answered
    /// with `status` (counted if it was served).
    fn downloaded(&self, status: StatusCode, repo: &RepoInfo, name: &str, version: &str);
    /// What the registry keeps in memory.
    fn state(&self) -> &State;
    /// A repository by its name.
    fn repo(&self, name: &str) -> Option<RepoInfo>;
}

/// What a version's manifests reference ([`referenced`]): every blob
/// (and manifest), and those its tags reach.
#[derive(Default)]
struct Refs {
    all: HashSet<Digest>,
    /// The manifests its tags reach ([`Images::reachable`], of every
    /// image), and their configs and layers: what no held change is
    /// needed to reach.
    tagged: HashSet<Digest>,
    /// The manifests each image's tags reach, by image.
    reached: HashMap<String, HashSet<Digest>>,
}

/// What a repository's manifests reference, by the version's root.
type Referenced = HashMap<String, (Digest, Arc<Refs>)>;

/// What the registry keeps in memory, one for the server: uploads in
/// progress, what each repository's manifests reference (by the
/// version's root), and what its quarantined tags withhold
/// ([`quarantine`]).
#[derive(Default)]
pub struct State {
    sessions: Mutex<HashMap<String, Session>>,
    referenced: Mutex<Referenced>,
    quarantine: quarantine::Cache,
}

/// Blobs a repository's manifests reference (and the manifests), and
/// those its tags reach, by the version's root.
fn referenced(app: &dyn Host, r: &RepoInfo) -> Arc<Refs> {
    let c = &app.state().referenced;
    let Ok(Some(v)) = app.engine().current(r) else {
        return Arc::new(Refs::default());
    };
    if let Some((root, set)) = c.lock().unwrap_or_else(|e| e.into_inner()).get(&r.name)
        && *root == v.root
    {
        return set.clone();
    }
    let mut refs = Refs::default();
    let leaves = app.engine().objects().walk(&v.root, "").unwrap_or_default();
    for (p, e) in &leaves {
        if let Entry::Blob { sha256, meta, .. } = e
            && crate::split_path(p).is_some()
        {
            refs.all.insert(*sha256);
            refs.all.extend(Parsed::from_meta(meta).blobs);
        }
    }
    let im = Images::of(&leaves);
    for (image, ms) in &im.manifests {
        let reached = im.reachable(image);
        for d in &reached {
            refs.tagged.insert(*d);
            if let Some(p) = ms.get(d) {
                refs.tagged.extend(p.blobs.iter().copied());
            }
        }
        refs.reached
            .insert(image.clone(), reached.into_iter().collect());
    }
    let refs = Arc::new(refs);
    c.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(r.name.clone(), (v.root, refs.clone()));
    refs
}

/// The registry's state of repository `r`, which the server keeps: the
/// blobs uploaded to it (it may serve them before a manifest names
/// them), each at [`upload_key`].
fn uploaded<'a>(app: &'a dyn Host, r: &RepoInfo) -> Box<dyn pkgpod_proto::host::Kv + 'a> {
    app.kv(r)
}

/// Where the registry's state records that blob `d` was uploaded.
fn upload_key(d: &Digest) -> String {
    format!("uploads/{}", d.hex())
}

/// How long an upload is recorded, in seconds: as long as garbage
/// collection keeps a blob nothing names, by when a manifest has named
/// it (or it goes).
const UPLOAD_KEPT: i64 = pkgpod_engine::GRACE.as_secs() as i64;

/// Records, off the async threads, that blob `d` was uploaded to the
/// request's repository, for [`UPLOAD_KEPT`]. If that fails (the
/// repository was deleted meanwhile, say), the reply, in the server's
/// fixed words: the client is not told the blob is there.
async fn record_upload(cx: &Ctx, d: &Digest) -> Result<(), Response> {
    let (app, r, key) = (cx.app.clone(), cx.r.clone(), upload_key(d));
    let until = pkgpod_base::now() + UPLOAD_KEPT;
    let failed = match blocking(move || uploaded(&*app, &r).put(&key, b"", Some(until))).await {
        Some(Ok(())) => return Ok(()),
        Some(Err(f)) => f,
        None => pkgpod_proto::Failed::default(),
    };
    Err(oci_err(failed.status(), "UNKNOWN", failed.to_string()))
}

/// May `r` serve blob `d`: referenced by its manifests or uploaded to
/// it (recorded, not expired), and in its store, not marked damaged?
/// One a check marked damaged is not here (a HEAD of it answers 404),
/// so a push sends it again, which replaces it; nor is it mounted from,
/// nor taken as there for a manifest pushed meanwhile.
fn has_blob(app: &dyn Host, r: &RepoInfo, d: &Digest) -> bool {
    let store = r.store();
    if !store.has(d) || store.damaged(d) {
        return false;
    }
    referenced(app, r).all.contains(d) || uploaded(app, r).has(&upload_key(d))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// The caller's role on `repo`, of effective visibility `vis`, looked up
/// off the async threads (the server's lookup is a query); none if it
/// could not be.
async fn role_of(caller: &Caller, repo: &str, vis: Visibility) -> Option<Role> {
    let (c, repo) = (caller.clone(), repo.to_string());
    blocking(move || c.role(&repo, vis)).await.flatten()
}

/// Repository `r`'s effective visibility: a group's the least open of
/// its own and every member it lists (one not there: private).
fn visibility(app: &dyn Host, r: &RepoInfo) -> Visibility {
    pkgpod_proto::gate::visibility(r, |m| {
        app.repo(m)
            .map_or(Visibility::Private, |m| Visibility::of(&m))
    })
}

/// Handles `/v2/<rest>`, which the server's `claims` said is the
/// registry's.
pub async fn handle(
    app: Arc<dyn Host>,
    caller: Caller,
    host: &str,
    names: Arc<dyn Names>,
    rest: &[String],
    req: Request,
) -> Option<Response> {
    let method = req.method().clone();
    if rest.is_empty() {
        // The version check; docker logs in here.
        return Some(if caller.anonymous() {
            unauthorized()
        } else {
            let mut r = pkgpod_proto::reply::json(StatusCode::OK, &json!({}));
            set(&mut r, "Docker-Distribution-API-Version", "registry/2.0");
            r
        });
    }
    let Some((name_segs, target)) = parse_target(rest) else {
        return Some(oci_err(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            "not a registry path",
        ));
    };
    let name = name_segs.join("/");
    // A name no repository holds, as a private repository is to who has
    // no role on it (the rule's first two): anything else would tell the
    // two apart, and so that the private one is there.
    let Some((repo, image)) = names.registry(host, &name_segs) else {
        return Some(if caller.anonymous() {
            unauthorized()
        } else {
            hidden(&name)
        });
    };
    let r = app.repo(&repo)?;
    // Read as open as it is: a group as its least open member.
    let vis = visibility(&*app, &r);
    let role = role_of(&caller, &repo, vis).await;
    if let Some(refusal) = refused(role, caller.anonymous(), &method, &r, &name) {
        return Some(refusal);
    }
    // A name that is not an image's, only once the rights let the
    // caller through: told before them, it told one without a role that
    // the repository is there, and one who may not write that a write
    // would only be refused for its name.
    if crate::check_name(&image).is_err() {
        return Some(oci_err(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            format!("{image:?} is not an image name"),
        ));
    }
    // The rule refused every write to a proxy or a group: none goes on
    // to be answered as a read.
    if matches!(r.kind, Kind::Proxy | Kind::Group) && need(&method).writes() {
        return Some(read_only(&r.name));
    }
    if r.kind == Kind::Proxy {
        let (uri, headers) = (req.uri().clone(), req.headers().clone());
        return Some(
            proxy(&app, &r, &image, &target, &method, uri, headers)
                .await
                .1,
        );
    }
    if r.kind == Kind::Group {
        return Some(group(app, caller, host, names, r, name, image, target, req).await);
    }
    let cx = Ctx {
        app,
        caller,
        host: host.to_string(),
        names,
        r,
        name,
        image,
    };
    Some(answer(cx, target, req).await)
}

/// The registry's own gate (it declares no routes to the server's):
/// the rule's refusal of `method` at repository `r` (image `name`), by a
/// caller of role `role`, in the registry's words; none if it goes on.
/// The rule is given `r`'s kind: a write to a proxy or a group is read
/// through (405) for any who logged in, after an anonymous caller is
/// asked to log in (docker sends its credentials only after a 401).
/// It is asked before the image's name is looked at.
fn refused(
    role: Option<Role>,
    anonymous: bool,
    method: &Method,
    r: &RepoInfo,
    name: &str,
) -> Option<Response> {
    let gate = Gate {
        role,
        anonymous,
        need: need(method),
        kind: r.kind,
        labelled: false,
    };
    let why = pkgpod_proto::decide(&gate).err()?;
    Some(match why {
        Refusal::Unauthenticated => unauthorized(),
        Refusal::Forbidden => oci_err(
            StatusCode::FORBIDDEN,
            "DENIED",
            format!("no write access to {}", r.name),
        ),
        Refusal::Hidden => hidden(name),
        Refusal::ReadThrough | Refusal::LabelReadOnly => read_only(&r.name),
    })
}

/// What one who logged in is told at image `name` of a repository it
/// has no role on, and at a name no repository holds: the same, whatever
/// the request asks of the image.
fn hidden(name: &str) -> Response {
    oci_err(
        StatusCode::NOT_FOUND,
        "NAME_UNKNOWN",
        format!("no repository holds {name}"),
    )
}

/// What a request needs: a GET or HEAD reads, anything else writes.
fn need(method: &Method) -> Need {
    if matches!(*method, Method::GET | Method::HEAD) {
        Need::READ
    } else {
        Need::WRITE
    }
}

fn read_only(repo: &str) -> Response {
    oci_err(
        StatusCode::METHOD_NOT_ALLOWED,
        "UNSUPPORTED",
        format!("{repo} is read through: push to a hosted repository"),
    )
}

/// A hosted repository's answer.
async fn answer(cx: Ctx, target: Target, req: Request) -> Response {
    let method = req.method().clone();
    match (target, method) {
        (Target::Manifest(re), m) if m == Method::GET || m == Method::HEAD => {
            get_manifest(&cx, &re, m == Method::HEAD, req.headers()).await
        }
        (Target::Manifest(re), Method::PUT) => put_manifest(&cx, &re, req).await,
        (Target::Manifest(re), Method::DELETE) => delete_manifest(&cx, &re).await,
        (Target::Blob(d), m) if m == Method::GET || m == Method::HEAD => {
            get_blob(&cx, &d, req).await
        }
        (Target::Blob(_), Method::DELETE) => oci_err(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "blobs go when no manifest needs them (garbage collection)",
        ),
        (Target::Uploads, Method::POST) => start_upload(&cx, req).await,
        (Target::Upload(id), Method::PATCH) => patch_upload(&cx, &id, req).await,
        (Target::Upload(id), Method::PUT) => finish_upload(&cx, &id, req).await,
        (Target::Upload(id), Method::GET) => upload_status(&cx, &id),
        (Target::Upload(id), Method::DELETE) => {
            // Only this repository's session, as for the other upload
            // requests; one that is not here was not cancelled.
            let mut s = cx
                .app
                .state()
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if session(&mut s, &id, &cx.r).is_some() {
                s.remove(&id);
                reply(StatusCode::NO_CONTENT)
            } else {
                oci_err(StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN", id)
            }
        }
        (Target::Tags, Method::GET) => tags(&cx, req.uri().query().unwrap_or("")).await,
        (Target::Referrers(d), Method::GET) => {
            referrers(&cx, &d, req.uri().query().unwrap_or("")).await
        }
        _ => oci_err(StatusCode::METHOD_NOT_ALLOWED, "UNSUPPORTED", "not here"),
    }
}

struct Ctx {
    app: Arc<dyn Host>,
    caller: Caller,
    /// The host the request came to: a mount's `from` is a name of the
    /// same registry.
    host: String,
    names: Arc<dyn Names>,
    r: RepoInfo,
    /// The name as the client gave it (Location headers).
    name: String,
    /// The image in the repository.
    image: String,
}

fn query(q: &str) -> BTreeMap<String, String> {
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(&pkgpod_base::percent::percent_decode(v)).into_owned(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segs(s: &str) -> Vec<String> {
        s.split('/').map(String::from).collect()
    }

    #[test]
    fn targets_from_the_right() {
        let t = |s: &str| parse_target(&segs(s));
        assert_eq!(
            t("app/manifests/1.0"),
            Some((segs("app"), Target::Manifest("1.0".into())))
        );
        assert_eq!(
            t("a/blobs/b/blobs/sha256:x"),
            Some((segs("a/blobs/b"), Target::Blob("sha256:x".into())))
        );
        assert_eq!(
            t("team/app/blobs/uploads"),
            Some((segs("team/app"), Target::Uploads))
        );
        assert_eq!(
            t("team/app/blobs/uploads/abc"),
            Some((segs("team/app"), Target::Upload("abc".into())))
        );
        assert_eq!(t("tags/tags/list"), Some((segs("tags"), Target::Tags)));
        assert_eq!(
            t("app/referrers/sha256:x"),
            Some((segs("app"), Target::Referrers("sha256:x".into())))
        );
        assert_eq!(t("app/other/x"), None);
        assert_eq!(t("manifests/x"), None);
    }

    fn repo(name: &str, kind: Kind) -> RepoInfo {
        RepoInfo {
            id: 1,
            name: name.into(),
            format: "oci".into(),
            kind,
            storage: String::new(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// A refusal's status, challenge and error code.
    fn seen(r: Response) -> (u16, Option<String>, String) {
        let st = r.status().as_u16();
        let ch = r
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().unwrap().to_string());
        let b = futures_util::FutureExt::now_or_never(body::to_bytes(r.into_body(), 1 << 16))
            .expect("ready")
            .unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        (st, ch, v["errors"][0]["code"].as_str().unwrap().to_string())
    }

    /// The registry's own gate gives the rule its repository's kind
    /// (R6): a write to a proxy or a group asks an anonymous caller to
    /// log in, and tells any who logged in (a trust rule's token too)
    /// and may read it, whatever its role (a reader was refused 403
    /// before), that it is read through, as any that may write; reads
    /// go on. A hosted repository's write by a reader is refused 403.
    #[test]
    fn rights_a_proxy_s_or_group_s_write_is_read_through_after_a_login() {
        let basic = Some("Basic realm=\"pkgpod\"".to_string());
        let (r, w, a) = (Some(Role::Read), Some(Role::Write), Some(Role::Admin));
        let unauthorized = Some((401, basic.clone(), "UNAUTHORIZED".to_string()));
        let read_through = Some((405, None, "UNSUPPORTED".to_string()));
        for kind in [Kind::Proxy, Kind::Group] {
            let at = repo("op", kind);
            for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
                let gate = |role, anonymous| refused(role, anonymous, &m, &at, "op/w").map(seen);
                assert_eq!(gate(r, true), unauthorized, "{kind:?} {m}");
                assert_eq!(gate(None, true), unauthorized, "{kind:?} {m}");
                assert_eq!(
                    gate(None, false),
                    Some((404, None, "NAME_UNKNOWN".into())),
                    "{kind:?} {m}"
                );
                for role in [r, w, a] {
                    assert_eq!(gate(role, false), read_through, "{kind:?} {m} {role:?}");
                }
                assert_eq!(gate(w, true), read_through, "{kind:?} {m} may write");
            }
            for m in [Method::GET, Method::HEAD] {
                assert!(refused(r, true, &m, &at, "op/w").is_none(), "{kind:?} {m}");
            }
        }
        let at = repo("opub", Kind::Hosted);
        let gate =
            |role, anonymous| refused(role, anonymous, &Method::PUT, &at, "opub/w").map(seen);
        assert_eq!(gate(r, false), Some((403, None, "DENIED".into())));
        assert_eq!(gate(r, true), unauthorized);
        assert!(gate(w, false).is_none());
    }
}
