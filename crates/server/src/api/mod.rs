// SPDX-License-Identifier: AGPL-3.0-only

//! The JSON API, `/api/v1`, on the management listener. The CLI uses
//! nothing else; the console calls these handlers for every change, so
//! rights, plans and checks are the same, and has a few views of its
//! own.
//!
//! Authentication: `Authorization: Bearer <token>`, Basic (user and
//! password or token), or the console's session cookie (changes then
//! need the `X-CSRF-Token` header).
//!
//! Changes to a repository's tree are plans: without `apply=1` the call
//! returns what the change would do and a plan id; `POST
//! /api/v1/plans/<id>/apply` applies it if the repository has not
//! changed meanwhile.

pub(crate) mod access;
// Lane s (P11a): a repository's addresses checked.
pub(crate) mod addresses;
// Lane s (P11a): the audit log, asked.
pub(crate) mod audit;
pub(crate) mod blobs;
// Lane k (P12a): the server's logo.
pub(crate) mod brand;
pub(crate) mod contents;
pub(crate) mod device;
pub mod doctor;
// Lane s (P11a): an upload's dry run.
pub(crate) mod dry_run;
pub(crate) mod explain;
pub mod export;
pub(crate) mod held;
pub(crate) mod history;
pub(crate) mod hooks;
pub(crate) mod hotfix;
pub(crate) mod labels;
// Lane s (P11a): the credential a request is made with.
pub(crate) mod lineage;
pub mod logins;
pub(crate) mod me;
pub mod openapi;
pub(crate) mod places;
pub(crate) mod quota;
pub(crate) mod repo_tokens;
pub(crate) mod rotation;
pub mod secrets;
pub(crate) mod sessions;
pub(crate) mod share;
// Lane b (P10b): sign-in integrations, linked accounts.
pub(crate) mod signin;
pub(crate) mod states;
pub(crate) mod storages;
pub mod teams;
pub(crate) mod token_kinds;
pub(crate) mod trust;
pub(crate) mod two_step;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{FromRequest, FromRequestParts, Multipart, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Actor, Kind, Leave, NewRepo, Outcome, Plan, RepoInfo, Trust, Upload};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::lockout::ClientAddr;
use crate::auth::{Caller, Role, TokenKind};
use crate::ops::settings;
use crate::{App, Error, Result};

type St = State<Arc<App>>;

/// The caller of an API request: anonymous (no credentials) only to a
/// GET or a HEAD, a change without them refused at once (401).
pub struct Who(pub Caller);

/// The console session's cookie over plain http.
pub const SESSION_COOKIE: &str = "pkgpod_session";
/// The console session's cookie when the console is served over https:
/// a browser takes a `__Host-` cookie only from a secure page, marked
/// Secure, for the whole host (Path=/) and without a Domain, so no
/// other host and no page over plain http can set or shadow it.
pub const SECURE_SESSION_COOKIE: &str = "__Host-pkgpod_session";

/// The session cookie of a request: [`SECURE_SESSION_COOKIE`] over
/// https (TLS, or a proxy that says so), else [`SESSION_COOKIE`]. Only
/// that one is read: over https a plain one may be anyone's.
pub fn session_cookie(app: &App, h: &axum::http::HeaderMap) -> &'static str {
    if crate::console::login::secure(app, h) {
        SECURE_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    }
}

pub fn cookie(h: &axum::http::HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// Whether a request that changes something comes from another site: a
/// browser sends cached Basic credentials (and cookies) with a form
/// posted from any site, and says where it came from. Clients outside
/// browsers send neither header.
pub fn cross_site_write(method: &Method, h: &axum::http::HeaderMap, host: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    h.get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"cross-site")
        || h.get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|o| o.split_once("://").map(|x| x.1) != Some(host))
}

impl FromRequestParts<Arc<App>> for Who {
    type Rejection = Error;

    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self> {
        let host = p
            .headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(String::from)
            .or_else(|| p.uri.authority().map(|a| a.to_string()))
            .unwrap_or_default();
        if cross_site_write(&p.method, &p.headers, &host) {
            return Err(Error::Forbidden(
                "a change sent from another site is refused".into(),
            ));
        }
        if p.headers.contains_key(header::AUTHORIZATION) {
            let app = app.clone();
            let h = p.headers.clone();
            let peer = crate::auth::lockout::peer_of(&p.extensions);
            let c = pkgpod_proto::client::spawn_blocking(move || {
                crate::serving::basic_caller(&app, &h, "api", peer)
            })
            .await?;
            return match c {
                Ok(c) => {
                    // Lane c (P10b): a token ending soon, said in a header.
                    token_kinds::ends_seen(&p.extensions, &c);
                    Ok(Who(c))
                }
                Err(e) => Err(crate::auth::lockout::after_delay(e).await),
            };
        }
        if let Some(sid) = cookie(&p.headers, session_cookie(app, &p.headers))
            && let Some((user, csrf)) = app.auth.session(&sid)
        {
            let safe = p.method == Method::GET || p.method == Method::HEAD;
            let sent = p.headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
            if !safe && sent != Some(csrf.as_str()) {
                return Err(Error::Forbidden("missing or wrong X-CSRF-Token".into()));
            }
            return Ok(Who(Caller {
                user: Some(user),
                scope: None,
            }));
        }
        // A caller without credentials may change nothing (the OIDC
        // token's exchange asks for none): refused before its body is
        // read, which then holds no place in the limit of requests at
        // once (crate::ops::limit).
        if !matches!(p.method, Method::GET | Method::HEAD) {
            return Err(Error::Unauthorized);
        }
        Ok(Who(Caller::anonymous()))
    }
}

/// Runs blocking engine work off the async threads, carrying the
/// request's client address ([`pkgpod_proto::client`]).
pub async fn blocking<T: Send + 'static>(
    app: &Arc<App>,
    f: impl FnOnce(&App) -> Result<T> + Send + 'static,
) -> Result<T> {
    let app = app.clone();
    pkgpod_proto::client::spawn_blocking(move || f(&app)).await?
}

impl App {
    /// The repository, if `c` has at least `need` on it (read, anyone at
    /// a public repository, every user at an internal one:
    /// `crate::serving::visibility`). An anonymous caller with less is
    /// asked to log in (401), as the serving gate asks it.
    pub fn repo_for(&self, c: &Caller, name: &str, need: Role) -> Result<RepoInfo> {
        let r = self.engine.repo(name).map_err(|e| match e {
            pkgpod_engine::Error::NotFound(_) if c.is_anonymous() => Error::Unauthorized,
            e => e.into(),
        })?;
        match crate::serving::role(self, c, &r) {
            // Nothing is written to a storage found offline (a group's
            // own writes nothing there: its members may be changed).
            Some(role)
                if role >= need
                    && need >= Role::Write
                    && self.engine.offline(&r.storage).is_some() =>
            {
                Err(pkgpod_engine::Error::Offline(format!("{name}: {}", storages::OFFLINE)).into())
            }
            Some(role) if role >= need => {
                #[cfg(test)]
                self.after_check(name);
                Ok(r)
            }
            // As the serving gate: an anonymous caller is asked to log
            // in, whatever it may read.
            Some(_) if c.is_anonymous() => Err(Error::Unauthorized),
            // A token that writes only under some paths, at a write that
            // does not check them (a rollback, a label, a setting).
            Some(_) => Err(Error::Forbidden(match self.fenced_write(c, &r) {
                Some(f) => format!(
                    "this token may write only under {}: by uploads, operations and removals there",
                    f.said()
                ),
                None => format!(
                    "{} may not do that on {name} ({} needed)",
                    c.name(),
                    need.as_str()
                ),
            })),
            None if c.is_anonymous() => Err(Error::Unauthorized),
            None => Err(Error::NotFound(format!("no repository {name}"))),
        }
    }

    /// Where `c` writes repository `r` only under some paths: its token
    /// names it only by `repo:prefix/` entries ([`Caller::fence`]), `r`
    /// is a hosted repository of plain files (a files one), and the
    /// token and its user may write it. None: anywhere its role allows,
    /// or nowhere (another format's prefix gives no write).
    pub fn fenced_write(&self, c: &Caller, r: &RepoInfo) -> Option<crate::auth::Fence> {
        let f = c.fence(&r.name)?;
        if r.kind != Kind::Hosted || !self.registry.tree(&r.format).plain {
            return None;
        }
        let vis = crate::serving::visibility(self, r);
        let role = self.auth.fenced_role(c, &r.name, vis);
        role.is_some_and(|r| r >= Role::Write).then_some(f)
    }

    /// The repository `c` changes by a write that checks its paths (an
    /// upload, an operation, a removal): one it may write
    /// ([`App::repo_for`]), or one it writes only under some paths, with
    /// them ([`App::fenced_write`]), which the write then checks.
    pub fn repo_to_write(
        &self,
        c: &Caller,
        name: &str,
    ) -> Result<(RepoInfo, Option<crate::auth::Fence>)> {
        match self.repo_for(c, name, Role::Write) {
            Ok(r) => Ok((r, None)),
            Err(e @ Error::Forbidden(_)) => {
                let r = self.engine.repo(name)?;
                let f = self.fenced_write(c, &r).ok_or(e)?;
                if self.engine.offline(&r.storage).is_some() {
                    let off = format!("{name}: {}", storages::OFFLINE);
                    return Err(pkgpod_engine::Error::Offline(off).into());
                }
                Ok((r, Some(f)))
            }
            Err(e) => Err(e),
        }
    }

    pub fn require_admin(&self, c: &Caller) -> Result<()> {
        if c.is_admin() {
            Ok(())
        } else if c.is_anonymous() {
            Err(Error::Unauthorized)
        } else {
            Err(Error::Forbidden("server admins only".into()))
        }
    }

    /// The caller's user: an anonymous caller is asked to log in; a
    /// trust rule's token, which logged in as no user, is refused.
    pub fn require_user<'a>(&self, c: &'a Caller) -> Result<&'a crate::auth::User> {
        match &c.user {
            Some(u) => Ok(u),
            None if c.is_anonymous() => Err(Error::Unauthorized),
            None if c.is_repo_token() => Err(Error::Forbidden(format!(
                "{} reads its repository, and does nothing else",
                c.name()
            ))),
            None => Err(Error::Forbidden(format!(
                "{} is a trust rule's token, of no user",
                c.name()
            ))),
        }
    }

    /// Checks addresses against the other repositories', a schedule's
    /// syntax, that a named signing key exists and that the hooks named
    /// after publish do.
    pub fn check_urls(&self, repo: &str, settings: &Value) -> Result<()> {
        crate::hooks::after::check_names(self, settings)?;
        if let Some(k) = settings.get("key").and_then(Value::as_str)
            && !k.trim().is_empty()
        {
            self.keys.get(k.trim()).map_err(|_| {
                Error::Invalid(format!("no signing key {k:?}: add it first (pkgpod key)"))
            })?;
        }
        if let Some(c) = settings.get("schedule").and_then(Value::as_str)
            && !c.trim().is_empty()
        {
            crate::jobs::cron::Cron::parse(c.trim())
                .map_err(|e| Error::Invalid(format!("schedule {e}")))?;
        }
        let Some(urls) = settings.get("urls") else {
            return Ok(());
        };
        let list: Vec<String> = match urls {
            Value::Array(a) => a
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            Value::String(s) => s
                .split([',', ' ', '\n'])
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            _ => vec![],
        };
        let table = self.routes()?;
        for u in &list {
            crate::routes::ServedAt::parse(u, repo)
                .map_err(|e| Error::Invalid(format!("setting urls: {e}")))?;
            if let Some(other) = table.taken(u, repo) {
                return Err(Error::Conflict(format!(
                    "{u} is already the address of {other}"
                )));
            }
        }
        Ok(())
    }

    /// A plan as the API shows it: kept unless applied.
    pub fn plan_reply(&self, c: &Caller, plan: Plan, apply: bool) -> Result<Value> {
        if apply {
            let reads = deps_reads(self, c, &plan.repo);
            let out = self
                .engine
                .apply(&plan, actor_of(self, c, &plan.repo, &reads))?;
            // A plan that changed nothing is no change to record.
            if out.version.is_some() {
                self.auth
                    .audit(c.name(), "change", &plan.repo, &out.summary);
            }
            return Ok(outcome_json(&out));
        }
        let shown = plan_json(&plan);
        let id = self.keep_plan(c.name(), plan);
        let mut v = shown;
        v["plan"] = json!(id);
        Ok(v)
    }
}

/// Changes shown at most in a reply.
const MAX_CHANGES: usize = 2000;

fn change_json(c: &pkgpod_engine::Change) -> Value {
    let kind = match (&c.old, &c.new) {
        (None, Some(_)) => "added",
        (Some(_), None) => "removed",
        _ => "changed",
    };
    let desc = |e: &Option<Entry>| match e {
        Some(Entry::Blob { sha256, size, .. }) => json!({"sha256": sha256, "size": size}),
        Some(Entry::Value { value }) => json!({"value": value}),
        Some(Entry::Ref { target }) => json!({"ref": target}),
        _ => Value::Null,
    };
    json!({"path": c.path, "change": kind, "old": desc(&c.old), "new": desc(&c.new)})
}

pub fn plan_json(p: &Plan) -> Value {
    json!({
        "repo": p.repo,
        "base": p.base,
        "summary": p.summary,
        "changes": p.changes.iter().take(MAX_CHANGES).map(change_json).collect::<Vec<_>>(),
        "total_changes": p.changes.len(),
        "warnings": p.warnings,
    })
}

pub fn outcome_json(o: &Outcome) -> Value {
    json!({
        "applied": true,
        "summary": o.summary,
        "version": o.version.as_ref().map(|v| v.seq),
        "changes": o.changes.iter().take(MAX_CHANGES).map(change_json).collect::<Vec<_>>(),
        "total_changes": o.changes.len(),
        "warnings": o.warnings,
    })
}

/// What [`shown_settings`] left out: how many members, whether an
/// upstream or a source, a group's settings of names, each with how
/// many patterns or names it holds, how many `deps_from` entries, and
/// whether settings of the checks before publishing or of the hooks
/// after it.
#[derive(Default)]
struct Hidden {
    members: usize,
    address: bool,
    rules: Vec<(&'static str, usize)>,
    deps_from: usize,
    gate: bool,
}

/// Settings `s` of repository `r`, all of them or a change to them, as
/// caller `c` is shown them: of the members they name, as a list or as
/// text the engine splits, those the caller may see
/// ([`crate::serving::group::sees_member`]), in order, as a list; a
/// group's reserve, block and release only for its admins
/// ([`crate::serving::group::sees_name_rules`]); a proxy's upstream and
/// a mirror's source only for who sees them
/// ([`crate::serving::sees_upstream`]); a deb repository's `deps_from`,
/// the entries of repositories the caller may read
/// ([`reads_repo`]). A repository's settings and the audit rows of a
/// change to them are shown alike.
fn shown_settings(app: &App, c: &Caller, r: &RepoInfo, s: &mut Value) -> Hidden {
    let mut h = Hidden::default();
    let Some(s) = s.as_object_mut() else {
        return h;
    };
    if let Some(from) = s.get("deps_from").map(setting_items) {
        let shown: Vec<&String> = from
            .iter()
            .filter(|e| reads_repo(app, c, deps_repo(e)))
            .collect();
        h.deps_from = from.len() - shown.len();
        if h.deps_from > 0 {
            s.insert("deps_from".into(), json!(shown));
        }
    }
    let names: Option<Vec<String>> = match s.get("members") {
        Some(Value::Array(a)) => Some(a.iter().filter_map(Value::as_str).map(Into::into).collect()),
        Some(Value::String(t)) => Some(
            pkgpod_engine::settings::list_items(t)
                .into_iter()
                .map(Into::into)
                .collect(),
        ),
        _ => None,
    };
    if let Some(names) = names {
        let (shown, hidden) = crate::serving::group::shown_of(app, c, r, names);
        if hidden > 0 {
            s.insert("members".into(), json!(shown));
        }
        h.members = hidden;
    }
    if !crate::serving::group::sees_name_rules(app, c, r) {
        for key in crate::serving::group::NAME_RULES {
            if let Some(v) = s.remove(key) {
                h.rules
                    .push((key, crate::serving::group::name_rules_count(&v)));
            }
        }
    }
    if !crate::serving::sees_upstream(app, c, r) {
        for key in [Kind::Proxy, Kind::Mirror]
            .into_iter()
            .flat_map(crate::serving::fetched_settings)
        {
            h.address |= s.remove(*key).is_some();
        }
    }
    // The checks before publishing and the hooks told of its versions:
    // its admins' alone.
    if crate::serving::role(app, c, r) != Some(Role::Admin) {
        for key in crate::hooks::GATE_SETTINGS {
            h.gate |= s.remove(key).is_some();
        }
        h.gate |= s.remove(crate::hooks::after::SETTING).is_some();
    }
    h
}

/// A repository as caller `c` is shown it ([`shown_settings`]). A
/// group's `hidden` says how many members its settings leave out, and
/// how many patterns or names its reserve, block and release; a proxy's
/// or a mirror's, whether they leave out its upstream or source.
/// `visibility` is its own setting; a group's `effective_visibility` is
/// how it is read, no more open than its least open member.
fn repo_json(app: &App, r: &RepoInfo, c: &Caller) -> Value {
    let cur = app.engine.current(r).ok().flatten();
    let mut v = json!({
        "name": r.name,
        "format": r.format,
        "kind": r.kind,
        "storage": r.storage,
        "settings": r.settings,
        "created": r.created,
        "version": cur.as_ref().map(|v| v.seq),
        "updated": cur.as_ref().map(|v| v.created),
        // Who made it, to logged-in readers only ([`shown_version`]).
        "updated_by": cur.as_ref().map(|v| if c.is_anonymous() { "" } else { v.actor.as_str() }),
        "visibility": pkgpod_proto::Visibility::of(r).as_str(),
        "role": crate::serving::role(app, c, r),
    });
    // A token that reads it and writes only under some paths.
    if let Some(f) = app.fenced_write(c, r) {
        v["writes_under"] = json!(f.prefixes());
    }
    let h = shown_settings(app, c, r, &mut v["settings"]);
    if r.kind == Kind::Group {
        v["hidden"] = json!({ "members": h.members });
        for key in crate::serving::group::NAME_RULES {
            let n = h.rules.iter().find(|x| x.0 == key).map_or(0, |x| x.1);
            v["hidden"][key] = json!(n);
        }
        v["effective_visibility"] = json!(crate::serving::visibility(app, r).as_str());
    }
    if let Some(key) = crate::serving::address_setting(r.kind) {
        v["hidden"] = json!({ key: h.address });
        // Shown with the address: whether a server admin set it last.
        if !h.address {
            v["address_trusted"] = json!(app.engine.addr_trusted(r.id).unwrap_or(false));
        }
    }
    if r.format == "deb" && r.kind == Kind::Hosted {
        v["hidden"]["deps_from"] = json!(h.deps_from);
    }
    // What clients will not do as its settings would have them.
    let mut warnings: Vec<String> = match r.format.as_str() {
        "deb" => {
            // A hosted one's dists, as its current version has them.
            let dists = match (&cur, r.kind) {
                (Some(v), Kind::Hosted) => {
                    let mut e = pkgpod_engine::Edit::new(app.engine.objects(), v.root);
                    pkgpod_deb::format::dists(&mut e).unwrap_or_default()
                }
                _ => BTreeMap::new(),
            };
            let tree = r.tree_dir();
            pkgpod_deb::format::snapshots_ignored(r.kind, &r.name, &r.settings, &tree, &dists)
                .into_iter()
                .collect()
        }
        _ => Vec::new(),
    };
    // publish_rules kept where its format has no names to match.
    if let Ok(f) = app.engine.format(&r.format)
        && let Some(w) = pkgpod_engine::unused_publish_rules(f.as_ref(), &r.settings)
    {
        warnings.push(w);
    }
    if !warnings.is_empty() {
        v["warnings"] = json!(warnings);
    }
    v
}

/// What was done to repository `r`, newest first, at most `limit` rows,
/// as caller `c` is shown it. A row of a change of its settings names
/// members and addresses as [`shown_settings`] shows them: rows may
/// name a group's members, whatever `r` is now. A member taken out as it was deleted is named
/// only to those who see it; a settings row that reads as neither says
/// nothing. A change's row names a promote's source as its version's
/// summary does ([`shown_summary`]).
pub(crate) fn repo_audit(app: &App, c: &Caller, r: &RepoInfo, limit: usize) -> Result<Vec<Value>> {
    let f = crate::auth::AuditFind {
        limit,
        ..Default::default()
    };
    Ok(audit::repo_find(app, c, r, &f)?.0)
}

/// The audit rows of what the checks before publishing said of an
/// upload: their detail (a hook's words, what a command wrote, why a
/// hook failed) is for the repository's admins.
const GATE_ROWS: [&str; 3] = ["upload held", "upload warned", "upload rejected"];

/// The detail of a row of [`GATE_ROWS`] to others than the repository's
/// admins.
pub(crate) const GATE_ROW_HIDDEN: &str =
    "What the checks said is shown to the repository's admins.";

/// Audit row `a` of repository `r` as caller `c` is shown it
/// ([`repo_audit`]): of what the checks said ([`GATE_ROWS`]), to others
/// than its admins, only that it was said.
fn shown_row(app: &App, c: &Caller, r: &RepoInfo, a: &mut Value) {
    let detail = a["detail"].as_str().unwrap_or_default();
    if a["action"] == "repo settings" {
        a["detail"] = json!(settings_detail(app, c, r, detail));
    } else if a["action"] == "change" {
        a["detail"] = json!(shown_summary(app, c, detail));
    } else if GATE_ROWS.iter().any(|x| a["action"] == *x) && !admin_of(app, c, r) {
        a["detail"] = json!(GATE_ROW_HIDDEN);
    }
}

/// Detail `d` of a "repo settings" row of repository `r` as caller `c`
/// is shown it ([`repo_audit`]): the change as it was sent
/// ([`repo_patch`]) and what it did besides, or a member taken out as
/// it was deleted ([`crate::deleted_member`]).
fn settings_detail(app: &App, c: &Caller, r: &RepoInfo, d: &str) -> String {
    if let Some(m) = crate::deleted_member(d) {
        return if crate::serving::group::sees_member(app, c, r, m) {
            d.to_string()
        } else {
            "a member deleted".to_string()
        };
    }
    let mut sent = serde_json::Deserializer::from_str(d).into_iter::<Value>();
    let mut s = match sent.next() {
        Some(Ok(s)) if s.is_object() => s,
        _ => return String::new(),
    };
    let besides = &d[sent.byte_offset()..];
    let h = shown_settings(app, c, r, &mut s);
    if h.members == 0 && !h.address && h.rules.is_empty() && h.deps_from == 0 && !h.gate {
        return d.to_string();
    }
    let mut out = s.to_string();
    if h.gate {
        out.push_str("; the checks before or after publishing not shown");
    }
    if h.members > 0 {
        let n = h.members;
        out.push_str(&format!(
            "; {n} other member{} not shown",
            if n == 1 { "" } else { "s" }
        ));
    }
    if !h.rules.is_empty() {
        let keys: Vec<&str> = h.rules.iter().map(|x| x.0).collect();
        out.push_str(&format!("; {} not shown", keys.join(", ")));
    }
    if h.address {
        out.push_str("; where it fetches from not shown");
    }
    match h.deps_from {
        0 => {}
        1 => out.push_str("; 1 deps_from repository not shown"),
        n => out.push_str(&format!("; {n} deps_from repositories not shown")),
    }
    out.push_str(besides);
    out
}

/// Version `v` as caller `c` is shown it: its summary as
/// [`shown_summary`] says, and where it came from as
/// [`shown_origin`] says; who made it, where a CI deploy came from and
/// where an import came from to logged-in readers only (an anonymous
/// reader of a public repository is given "", no provenance and an
/// import's summary without its source, [`without_source`]).
pub(crate) fn shown_version(app: &App, c: &Caller, v: &mut pkgpod_engine::Version) {
    v.summary = shown_summary(app, c, &v.summary);
    shown_origin(app, c, &mut v.origin);
    if c.is_anonymous() {
        v.actor = String::new();
        v.provenance = None;
        if matches!(v.origin, pkgpod_engine::Origin::Import { .. }) {
            v.summary = without_source(&v.summary);
        }
    }
}

/// An import's summary without where it came from (`imported 3 file(s)
/// from <source>`, an address or a directory on the server): what a
/// caller who has not logged in is told of it, as of an upstream.
pub(crate) fn without_source(summary: &str) -> String {
    summary
        .split(" from ")
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Whether a caller reads each repository a page's versions' checks
/// name ([`shown_checks`]): each looked up once for the page.
pub(crate) type Reads = BTreeMap<String, bool>;

/// Version `v` in JSON, with what its checks found (`checks`, read
/// apart from it: [`pkgpod_engine::Engine::checks`]) where they ran, as
/// caller `c` is shown them ([`shown_checks`]); `reads` is what the
/// page's earlier versions found of the repositories they name. What
/// its hooks noted (`hooks`) and what the publish gate said (`gate`)
/// may carry internal detail: shown to the repository's admins
/// (`admin`) alone.
pub(crate) fn version_json(
    app: &App,
    c: &Caller,
    v: &pkgpod_engine::Version,
    checks: Option<&Value>,
    reads: &mut Reads,
    admin: bool,
) -> Value {
    let mut j = json!(v);
    if let Some(found) = checks {
        let mut shown = shown_checks(app, c, found.clone(), reads);
        if !admin && let Some(o) = shown.as_object_mut() {
            o.remove("hooks");
            o.remove("gate");
        }
        if shown.as_object().is_none_or(|o| !o.is_empty()) {
            j["checks"] = shown;
        }
    }
    j
}

/// Whether caller `c` administers repository `r`: who is shown what a
/// version's hooks and gate said ([`version_json`]).
pub(crate) fn admin_of(app: &App, c: &Caller, r: &pkgpod_engine::RepoInfo) -> bool {
    crate::serving::role(app, c, r) == Some(Role::Admin)
}

/// What a version's checks found, as caller `c` is shown it: of a deb
/// repository's dependency check (`deps`), the dists of `deps_from`
/// read (`from`, and each dist's) and the notes of those of
/// repositories it may read ([`reads_repo`]), how many others there
/// are (`hidden`); a dist checked with one it may not read does not say
/// what that one met: its unmet needs are left out (`withheld`).
fn shown_checks(app: &App, c: &Caller, mut checks: Value, known: &mut Reads) -> Value {
    let Some(deps) = checks.get_mut("deps").and_then(Value::as_object_mut) else {
        return checks;
    };
    // The repositories these checks name; whether the caller reads each
    // is looked up once for the page.
    let mut named: BTreeSet<String> = BTreeSet::new();
    let mut reads = |entry: &str| -> bool {
        let name = deps_repo(entry);
        named.insert(name.to_string());
        *known
            .entry(name.to_string())
            .or_insert_with(|| reads_repo(app, c, name))
    };
    if let Some(Value::Array(a)) = deps.get_mut("from") {
        a.retain(|e| e.as_str().is_some_and(&mut reads));
    }
    if let Some(Value::Array(a)) = deps.get_mut("notes") {
        a.retain(|n| {
            let entry = n
                .as_str()
                .and_then(|n| n.strip_prefix("deps_from "))
                .and_then(|n| n.split_once(": "));
            entry.is_none_or(|(e, _)| reads(e))
        });
    }
    if let Some(Value::Object(dists)) = deps.get_mut("dists") {
        for f in dists.values_mut().filter_map(Value::as_object_mut) {
            let Some(Value::Array(from)) = f.get_mut("from") else {
                continue;
            };
            let n = from.len();
            from.retain(|e| e.as_str().is_some_and(&mut reads));
            if from.len() < n {
                f.insert("missing".into(), json!([]));
                f.remove("unmet");
                f.insert("withheld".into(), json!(true));
            }
        }
    }
    let hidden = named
        .iter()
        .filter(|n| known.get(*n) == Some(&false))
        .count();
    if hidden > 0 {
        deps.insert("hidden".into(), json!(hidden));
    }
    checks
}

/// Where a version came from, as caller `c` is shown it: a promote's
/// source (a hotfix's, an import's too, from a dump) only to who may
/// read it, as [`shown_summary`] names it; to others, neither the
/// repository nor its version.
pub(crate) fn shown_origin(app: &App, c: &Caller, o: &mut pkgpod_engine::Origin) {
    use pkgpod_engine::Origin;
    let readable = |repo: &Option<String>| {
        c.is_admin()
            || repo.as_deref().is_some_and(|n| {
                app.engine
                    .repo(n)
                    .is_ok_and(|r| crate::serving::role(app, c, &r).is_some())
            })
    };
    match o {
        Origin::Promote { repo, version } if !readable(repo) => {
            *repo = None;
            *version = None;
        }
        Origin::Hotfix { repo, from, .. } if repo.is_some() && !readable(repo) => {
            *repo = None;
            *from = None;
        }
        Origin::Import { was: Some(w), .. } => shown_origin(app, c, w),
        _ => {}
    }
}

/// A version's summary, or the audit row of a change, as caller `c` is
/// shown it: a promote's names its source
/// ([`pkgpod_engine::promoted_from`]) only to who may read the source,
/// as a group's members are named; to others, that it is not shown.
pub(crate) fn shown_summary(app: &App, c: &Caller, summary: &str) -> String {
    match pkgpod_engine::promoted_from(summary) {
        Some((at, from))
            if !c.is_admin()
                && !app
                    .engine
                    .repo(from)
                    .is_ok_and(|r| crate::serving::role(app, c, &r).is_some()) =>
        {
            format!("{} from a repository not shown", &summary[..at])
        }
        _ => summary.to_string(),
    }
}

/// Where version `v`'s deploy came from (its CI job's claims), as caller
/// `c` is shown it: to a caller who logged in, not to an anonymous
/// reader of a public repository.
#[derive(Deserialize, Default)]
pub struct ApplyQ {
    #[serde(default)]
    pub(crate) apply: Option<String>,
}

impl ApplyQ {
    fn yes(&self) -> bool {
        matches!(self.apply.as_deref(), Some("1" | "true" | "yes"))
    }
}

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/v1/status", get(status))
        .route("/api/v1/openapi.json", get(crate::api::openapi::openapi))
        .route("/api/v1/formats", get(formats))
        .route("/api/v1/repos", get(repos).post(repo_create))
        .route(
            "/api/v1/repos/{repo}",
            get(repo_get).patch(repo_patch).delete(repo_delete),
        )
        .route("/api/v1/schedules", get(schedules))
        .route("/api/v1/repos/{repo}/versions", get(versions))
        .route("/api/v1/repos/{repo}/versions/{seq}", get(version))
        .route("/api/v1/repos/{repo}/diff", get(versions_diff))
        .route("/api/v1/repos/{repo}/tree", get(tree))
        .route(
            "/api/v1/repos/{repo}/history",
            get(history::history).delete(history::history_delete),
        )
        .route("/api/v1/repos/{repo}/packages", get(packages))
        .route("/api/v1/repos/{repo}/downloads", get(downloads))
        .route("/api/v1/repos/{repo}/status", get(repo_status))
        .route("/api/v1/repos/{repo}/cache", get(cache_list))
        .route("/api/v1/repos/{repo}/cache/{action}", post(cache_change))
        .route(
            "/api/v1/repos/{repo}/badge-token",
            get(badge_token)
                .post(badge_token_new)
                .delete(badge_token_drop),
        )
        .route("/api/v1/settings", get(settings_get).patch(settings_patch))
        .route("/api/v1/repos/{repo}/ops/{op}", post(op))
        .route(
            "/api/v1/repos/{repo}/upload",
            post(upload).layer(axum::extract::DefaultBodyLimit::max(
                crate::serving::MAX_UPLOAD as usize,
            )),
        )
        .route("/api/v1/repos/{repo}/remove", post(remove))
        .route("/api/v1/repos/{repo}/cleanup", post(cleanup))
        .route("/api/v1/repos/{repo}/rollback", post(rollback))
        .route("/api/v1/repos/{repo}/promote", post(promote))
        .route("/api/v1/repos/{repo}/republish", post(republish))
        .route(
            "/api/v1/repos/{repo}/labels",
            get(labels::labels).post(label),
        )
        .route(
            "/api/v1/repos/{repo}/labels/{label}",
            delete(unlabel).patch(labels::label_patch),
        )
        .route("/api/v1/repos/{repo}/grants", get(grants).put(grant))
        .route("/api/v1/repos/{repo}/grants/{subject}", delete(revoke))
        .route("/api/v1/repos/{repo}/key", get(repo_key))
        .route("/api/v1/plans/{id}", get(plan_get))
        .route("/api/v1/plans/{id}/apply", post(plan_apply))
        .route("/api/v1/search", get(search))
        .route("/api/v1/me", get(me::me))
        .route("/api/v1/me/password", post(my_password))
        .route("/api/v1/login", post(login))
        .route("/api/v1/users", get(users).post(user_create))
        .route(
            "/api/v1/users/{user}",
            axum::routing::patch(user_patch).delete(user_delete),
        )
        .route("/api/v1/users/{user}/locks", delete(logins::user_unlock))
        .route(
            "/api/v1/tokens",
            get(tokens).post(token_kinds::token_create),
        )
        .route("/api/v1/tokens/{id}", delete(token_delete))
        .route("/api/v1/trust", get(trust_rules).post(trust_put))
        .route("/api/v1/trust/{name}", delete(trust_delete))
        .route("/api/v1/oidc/token", post(oidc_token))
        .route("/api/v1/cli", get(crate::ops::cli_dl::cli_info))
        .route("/api/v1/hosts", get(hosts))
        .route("/api/v1/hosts/{host}", put(host_put).delete(host_delete))
        .route("/api/v1/webhooks", get(webhooks).post(webhook_put))
        .route("/api/v1/webhooks/{name}", delete(webhook_delete))
        .route(
            "/api/v1/webhooks/{name}/deliveries",
            get(webhook_deliveries),
        )
        .route("/api/v1/webhooks/{name}/ping", post(webhook_ping))
        .route(
            "/api/v1/webhooks/{name}/deliveries/{id}/retry",
            post(webhook_retry),
        )
        .route("/api/v1/listeners", get(listeners))
        .route(
            "/api/v1/listeners/{name}",
            put(listener_set).delete(listener_delete),
        )
        .route("/api/v1/keys", get(keys))
        .route("/api/v1/keys/{name}", put(key_set).delete(key_delete))
        .route("/api/v1/keys/{name}/generate", post(key_generate))
        .route("/api/v1/keys/{name}/default", post(key_default))
        .route("/api/v1/keys/{name}/public", get(key_public))
        .route("/api/v1/storages", get(storages))
        .route(
            "/api/v1/storages/{name}",
            put(storage_set).delete(storage_delete),
        )
        .route(
            "/api/v1/storages/{name}/adopt",
            post(storages::storage_adopt),
        )
        .route("/api/v1/repos/{repo}/sync", post(sync))
        .route("/api/v1/repos/{repo}/import", post(import))
        .route("/api/v1/repos/{repo}/scan", post(scan))
        .route("/api/v1/repos/{repo}/jobs", get(repo_jobs))
        .route("/api/v1/jobs", get(all_jobs))
        .route("/api/v1/logs", get(logs))
        .route("/api/v1/jobs/{id}", get(job))
        .route("/api/v1/jobs/{id}/log", get(job_log))
        .route("/api/v1/jobs/{id}/cancel", post(job_cancel))
        .route("/api/v1/gc", post(gc))
        .route("/api/v1/check", post(check_all))
        .route("/api/v1/backup", post(backup_start))
        .route("/api/v1/cleanup", post(cleanup_all))
        .route("/api/v1/audit", get(audit::audit))
        .route("/api/v1/blobs/{sha256}", get(blobs::blob))
        .route(
            "/api/v1/keys/{name}/rotate",
            post(rotation::key_rotate).delete(rotation::key_rotate_cancel),
        )
        // Lane p (P12a): a rotation ended now.
        .route(
            "/api/v1/keys/{name}/rotate/end",
            post(rotation::key_rotate_end),
        )
        .route("/api/v1/repos/{repo}/hotfix", post(hotfix::hotfix))
        .route("/api/v1/repos/{repo}/lineage", get(lineage::lineage))
        .route("/api/v1/repos/{repo}/export", get(export::export))
        .route(
            "/api/v1/repos/{repo}/state",
            get(crate::serving::state::repo_state),
        )
        .route("/api/v1/contents", get(contents::contents))
        // Lane g: hooks, held changes.
        .route(
            "/api/v1/hooks",
            get(hooks::hook_list).post(hooks::hook_create),
        )
        .route(
            "/api/v1/hooks/{name}",
            delete(hooks::hook_delete).patch(hooks::hook_patch),
        )
        .route("/api/v1/hooks/{name}/test", post(hooks::hook_test))
        .route("/api/v1/hook-files/{sha256}", get(hooks::hook_file))
        .route("/api/v1/repos/{repo}/held", get(held::held_list))
        .route("/api/v1/repos/{repo}/held/{id}", get(held::held_get))
        .route(
            "/api/v1/repos/{repo}/held/{id}/files/{path}",
            get(held::held_file),
        )
        .route(
            "/api/v1/repos/{repo}/held/{id}/release",
            post(held::held_release),
        )
        .route(
            "/api/v1/repos/{repo}/held/{id}/reject",
            post(held::held_reject),
        )
        // Lane s (P9b): states, redactions.
        .route(
            "/api/v1/repos/{repo}/states",
            get(states::states).put(states::state_set),
        )
        .route(
            "/api/v1/repos/{repo}/redactions",
            get(states::redactions).post(states::redact),
        )
        .route(
            "/api/v1/repos/{repo}/redactions/{sha256}",
            delete(states::unredact),
        )
        .route(
            "/api/v1/repos/{repo}/redactions/{sha256}/file",
            get(states::redacted_file),
        )
        .route("/api/v1/repos/{repo}/names/claim", post(states::name_claim))
        // Lane b (P9c): a name let go.
        .route(
            "/api/v1/repos/{repo}/names/{name}",
            delete(states::name_release),
        )
        // Lane u (P9d): the package named "claim" let go.
        .route(
            "/api/v1/repos/{repo}/names/claim",
            delete(states::claim_release),
        )
        // Lane x (P9c): explain.
        .route("/api/v1/repos/{repo}/explain", get(explain::explain))
        // Lane x (P9c): share links.
        .route(
            "/api/v1/repos/{repo}/share",
            get(share::share_list).post(share::share_create),
        )
        .route(
            "/api/v1/repos/{repo}/share/{id}",
            delete(share::share_revoke),
        )
        // Lane x (P9c): repository tokens.
        .route(
            "/api/v1/repos/{repo}/tokens",
            get(repo_tokens::repo_tokens).post(repo_tokens::repo_token_create),
        )
        .route(
            "/api/v1/repos/{repo}/tokens/{id}",
            delete(repo_tokens::repo_token_revoke),
        )
        // Lane h (P9g): a hook's deliveries after publishing.
        .route(
            "/api/v1/hooks/{name}/deliveries",
            get(hooks::hook_deliveries),
        )
        // Lane h (P9h): one of them sent again.
        .route(
            "/api/v1/hooks/{name}/deliveries/{id}/retry",
            post(hooks::hook_retry),
        )
        // Lane a (P10b): one's own two-step sign-in.
        .route("/api/v1/me/two-step", get(two_step::two_step_get))
        .route(
            "/api/v1/me/totp",
            post(two_step::totp_begin).delete(two_step::totp_delete),
        )
        .route("/api/v1/me/totp/confirm", post(two_step::totp_confirm))
        .route(
            "/api/v1/me/recovery-codes",
            post(two_step::recovery_codes_new),
        )
        .route("/api/v1/me/keys/options", post(two_step::keys_options))
        .route("/api/v1/me/keys", post(two_step::key_add))
        .route(
            "/api/v1/me/keys/{id}",
            axum::routing::patch(two_step::key_rename).delete(two_step::key_delete),
        )
        // Lane a (P10b): one's sessions; a server admin's resets; who a
        // two_factor value would ask.
        .route(
            "/api/v1/me/sessions",
            get(sessions::my_sessions).delete(sessions::my_sessions_end),
        )
        .route("/api/v1/me/sessions/{id}", delete(sessions::my_session_end))
        .route(
            "/api/v1/users/{user}/sessions",
            delete(sessions::user_sessions_end),
        )
        .route(
            "/api/v1/users/{user}/two-step",
            delete(two_step::user_two_step_reset),
        )
        .route(
            "/api/v1/settings/two-factor-preview",
            get(two_step::two_factor_preview),
        )
        // Lane b (P10b): sign-in integrations and their group rules.
        .route(
            "/api/v1/signin",
            get(signin::signins).post(signin::signin_create),
        )
        .route(
            "/api/v1/signin/{name}",
            get(signin::signin_get)
                .patch(signin::signin_patch)
                .delete(signin::signin_delete),
        )
        .route(
            "/api/v1/signin/{name}/groups",
            get(signin::signin_groups).put(signin::signin_groups_put),
        )
        // Lane b (P10b): linked accounts.
        .route("/api/v1/me/identities", get(signin::my_identities))
        .route(
            "/api/v1/me/identities/{id}",
            delete(signin::my_identity_delete),
        )
        .route(
            "/api/v1/users/{user}/identities",
            get(signin::user_identities),
        )
        .route(
            "/api/v1/users/{user}/identities/{id}",
            delete(signin::user_identity_delete),
        )
        // Lane c (P10b): a master token's token for a host; a device's
        // login.
        .route("/api/v1/tokens/host", post(token_kinds::host_token_create))
        .route("/api/v1/device", post(device::device_start))
        .route("/api/v1/device/token", post(device::device_token))
        // Lane c (P10b): tokens' and people's care.
        .route(
            "/api/v1/settings/token-idle-preview",
            get(access::token_idle_preview),
        )
        .route("/api/v1/access-review", get(access::access_review))
        .route(
            "/api/v1/users/{user}/offboard",
            get(access::offboard_get).post(access::offboard_post),
        )
        // Lane d (P10b): what a repository holds, and its quota.
        .route("/api/v1/repos/{repo}/usage", get(quota::repo_usage))
        .route(
            "/api/v1/repos/{repo}/usage/measure",
            post(quota::repo_usage_measure),
        )
        // Lane a (P10c): a challenge for one's security key to answer
        // before a change of one's second steps.
        .route("/api/v1/me/keys/challenge", post(two_step::key_challenge))
        // Lane s (P11a): a repository's audit rows, asked.
        .route("/api/v1/repos/{repo}/audit", get(audit::repo_audit))
        // Lane s (P11a): the token a request is made with, deleted.
        .route("/api/v1/me/token", delete(me::me_token_delete))
        // Lane s (P11a): the upstreams a new repository may start from.
        .route("/api/v1/presets", get(presets))
        // Lane s (P11a): what each server setting is, for a client.
        .route("/api/v1/settings/schema", get(settings_schema))
        // Lane s (P11a): whether a repository's addresses reach it here.
        .route(
            "/api/v1/repos/{repo}/addresses/check",
            post(addresses::addresses_check),
        )
        // Lane k (P12a): the server's logo, set and removed.
        .route(
            "/api/v1/settings/logo",
            put(brand::logo_put).delete(brand::logo_delete).layer(
                axum::extract::DefaultBodyLimit::max(crate::ops::brand::LOGO_MAX + 1),
            ),
        )
}

/// Lane s (P11a): what each setting the API sets is, for a client that
/// builds its options from the server; open as the formats' settings
/// are: they describe this build, not the server's values.
pub(crate) async fn settings_schema() -> Json<Value> {
    Json(json!(
        settings::api()
            .map(settings::Setting::schema)
            .collect::<Vec<_>>()
    ))
}

/// Lane s (P11a): the presets a repository may be made from, of the
/// formats this build has.
pub(crate) async fn presets(State(app): St) -> Json<Value> {
    let v: Vec<Value> = crate::presets::PRESETS
        .iter()
        .filter(|p| app.engine.format(p.format).is_ok())
        .map(crate::presets::Preset::json)
        .collect();
    Json(json!(v))
}

pub(crate) async fn status(Who(c): Who) -> Json<Value> {
    Json(json!({
        "pkgpod": pkgpod_base::version(),
        // Who logged in: a user, or a trust rule's token (trust:<rule>).
        "user": (!c.is_anonymous()).then(|| c.name()),
        "admin": c.is_admin(),
        // When the token sent stops working (none: it does not, or no
        // token was sent).
        "expires": c.scope.as_ref().and_then(|s| s.expires),
    }))
}

pub(crate) async fn formats(State(app): St) -> Json<Value> {
    let v: Vec<Value> = app
        .engine
        .formats()
        .map(|f| {
            let mut kinds = f.kinds().to_vec();
            if f.groups() {
                kinds.push(Kind::Group);
            }
            if f.proxy() {
                kinds.push(Kind::Proxy);
            }
            json!({
                "id": f.id(),
                "title": f.title(),
                "kinds": kinds,
                "settings": kinds.iter().map(|k| (k.as_str(), app.engine.fields(f.id(), *k).unwrap_or_default())).collect::<std::collections::BTreeMap<_, _>>(),
                "ops": f.ops(),
            })
        })
        .collect();
    Json(json!(v))
}

pub(crate) async fn repos(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let v: Vec<Value> = app
            .engine
            .repos()?
            .iter()
            .filter(|r| crate::serving::role(app, &c, r).is_some())
            .map(|r| repo_json(app, r, &c))
            .collect();
        Ok(Json(json!(v)))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateReq {
    /// Left out with a preset: the preset's name.
    #[serde(default)]
    pub(crate) name: String,
    /// Left out with a preset: the preset's.
    #[serde(default)]
    pub(crate) format: String,
    /// Left out: the preset's, else hosted.
    #[serde(default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) storage: Option<String>,
    #[serde(default)]
    pub(crate) settings: Value,
    /// Lane s (P11a): the preset ([`crate::presets`]) it starts from:
    /// its settings, under those given.
    #[serde(default)]
    pub(crate) preset: Option<String>,
}

impl CreateReq {
    /// Lane s (P11a): what is not given taken from preset `name`; a
    /// format or a kind given that is not the preset's is refused.
    fn with_preset(&mut self, name: &str) -> Result<()> {
        let p = crate::presets::find(name).ok_or_else(|| {
            Error::field(
                "preset",
                format!("no preset {name}: one of {}", crate::presets::names()),
            )
        })?;
        for (field, given, its) in [
            ("format", &mut self.format, p.format),
            ("kind", &mut self.kind, p.kind),
        ] {
            if given.is_empty() {
                *given = its.to_string();
            } else if given != its {
                return Err(Error::field(
                    field,
                    format!(
                        "preset {name} is a {} {}, not {field} {given}",
                        p.format, p.kind
                    ),
                ));
            }
        }
        if self.name.is_empty() {
            self.name = p.name.to_string();
        }
        let mut settings = p.settings();
        match &self.settings {
            Value::Null => {}
            Value::Object(given) => {
                for (k, v) in given {
                    settings[k] = v.clone();
                }
            }
            _ => return Err(Error::field("settings", "settings: an object")),
        }
        self.settings = settings;
        Ok(())
    }
}

pub(crate) async fn repo_create(
    State(app): St,
    Who(c): Who,
    Json(mut req): Json<CreateReq>,
) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    if let Some(p) = req.preset.take() {
        req.with_preset(&p)?;
    }
    if req.kind.is_empty() {
        req.kind = "hosted".into();
    }
    for (field, given) in [("name", &req.name), ("format", &req.format)] {
        if given.is_empty() {
            return Err(Error::field(
                field,
                format!("a repository needs a {field}, given or from a preset"),
            ));
        }
    }
    blocking(&app, move |app| {
        // Checked as no repository is made or deleted: the members
        // checked are the group's. Its addresses are a server admin's:
        // trusted.
        let r = app.create_repo_checked(c.name(), Trust::Admin, |app| {
            app.check_urls(&req.name, &req.settings)?;
            crate::hooks::defs::check_picked(app, &req.settings)?;
            if req.kind == "group" {
                // Every member is added at create.
                crate::serving::group::check_members(
                    app,
                    &c,
                    &req.name,
                    &req.format,
                    &[],
                    &req.settings,
                )?;
            }
            if req.format == "deb"
                && let Ok(kind) = Kind::parse(&req.kind)
            {
                let (next, _) = app.engine.read_settings(&req.format, kind, &req.settings)?;
                check_deps_from(app, &c, &[], &[], &next)?;
                // Its name as origin where it has urls and was given
                // none: apt reads the Snapshots line only then.
                if let Some(o) = pkgpod_deb::format::origin_at_create(kind, &req.name, &next)
                    && let Some(m) = req.settings.as_object_mut()
                {
                    m.insert("origin".into(), json!(o));
                }
            }
            if req.kind == "proxy" {
                // Its upstream as the engine will keep it: parsed for
                // the format's proxies, its default if none is given.
                let (_, addrs) =
                    app.engine
                        .read_settings(&req.format, Kind::Proxy, &req.settings)?;
                crate::serving::proxy::check_addresses(&req.format, &addrs)?;
            }
            Ok(NewRepo {
                name: req.name,
                format: req.format,
                kind: Kind::parse(&req.kind).map_err(|e| Error::field("kind", e))?,
                storage: req.storage,
                settings: req.settings,
            })
        })?;
        Ok((StatusCode::CREATED, Json(repo_json(app, &r, &c))))
    })
    .await
}

pub(crate) async fn repo_get(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        Ok(Json(repo_json(app, &r, &c)))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct DownloadsQ {
    #[serde(default)]
    days: Option<i64>,
    #[serde(default)]
    name: Option<String>,
}

/// A repository's downloads: by day and by package.
pub(crate) async fn downloads(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<DownloadsQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        app.repo_for(&c, &repo, Role::Read)?;
        let days = q.days.unwrap_or(30);
        if !(1..=3650).contains(&days) {
            return Err(Error::Invalid("days: 1 to 3650".into()));
        }
        let name = q.name.as_deref().filter(|n| !n.is_empty());
        // What waits in memory too.
        app.stats.flush(app)?;
        Ok(Json(crate::serving::stats::report(
            app, &repo, days, name, 100,
        )?))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct StatusQ {
    #[serde(default)]
    package: Option<String>,
}

/// A repository's state: version, packages, downloads, syncs. A
/// mirror's last sync's summary is shown as its job is
/// ([`crate::jobs::whole_to`]), a version's as [`shown_version`] says.
pub(crate) async fn repo_status(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<StatusQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let p = q.package.as_deref().filter(|p| !p.is_empty());
        app.stats.flush(app)?;
        let mut v = crate::serving::status::status(app, &r, p)?;
        if v["sync"]["summary"].is_string() && !crate::jobs::whole_to(app, &c, &r, "sync") {
            v["sync"]["summary"] = json!(crate::jobs::HIDDEN);
        }
        if let Some(sum) = v["version"]["summary"].as_str() {
            let mut sum = shown_summary(app, &c, sum);
            // An import's source to logged-in readers alone.
            if c.is_anonymous()
                && let Some(cur) = app.engine.current(&r)?
                && matches!(cur.origin, pkgpod_engine::Origin::Import { .. })
            {
                sum = without_source(&sum);
            }
            v["version"]["summary"] = json!(sum);
        }
        Ok(Json(v))
    })
    .await
}

/// A private repository's badge token (repository admins).
pub(crate) async fn badge_token(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        // A secret: the checked repository's, not one's made again.
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Admin)?;
        Ok(Json(
            json!({"token": crate::serving::badge::token(app, &repo)?}),
        ))
    })
    .await
}

pub(crate) async fn badge_token_new(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Admin)?;
        let t = crate::serving::badge::new_token(app, &repo)?;
        app.auth.audit(c.name(), "badge token", &repo, "made");
        Ok(Json(json!({"token": t})))
    })
    .await
}

pub(crate) async fn badge_token_drop(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Admin)?;
        crate::serving::badge::drop_token(app, &repo)?;
        app.auth.audit(c.name(), "badge token", &repo, "removed");
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct CacheQ {
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    limit: Option<usize>,
}

fn proxy_for(app: &App, c: &Caller, repo: &str, role: Role) -> Result<RepoInfo> {
    let r = app.repo_for(c, repo, role)?;
    if r.kind != Kind::Proxy {
        return Err(Error::Invalid(format!(
            "{repo} is not a proxy: it has no cache"
        )));
    }
    Ok(r)
}

/// A proxy's cache: its size, and its rows (most recently used first).
pub(crate) async fn cache_list(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<CacheQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        proxy_for(app, &c, &repo, Role::Read)?;
        let (files, all) = app.engine.cache_size(&repo)?;
        let limit = q.limit.unwrap_or(500).min(5000);
        let mut rows = app.engine.cache_list(&repo, &q.prefix, limit + 1)?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        Ok(Json(json!({
            "files_bytes": files, "bytes": all,
            "rows": rows.iter().map(crate::serving::proxy::row_json).collect::<Vec<_>>(),
            "more": more,
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CacheReq {
    pub(crate) paths: Vec<String>,
}

/// pin, unpin, evict or prefetch cache paths, or forget the lists kept
/// (forget-lists, of the proxy's admins). Its row is the proxy's
/// checked, as every write's: written with the names held through a
/// change of the cache, and while the proxy is there after a prefetch
/// (which waits on the upstream, so holds no names).
pub(crate) async fn cache_change(
    State(app): St,
    Who(c): Who,
    Path((repo, action)): Path<(String, String)>,
    Json(req): Json<CacheReq>,
) -> Result<Json<Value>> {
    let (app2, c2, repo2) = (app.clone(), c.clone(), repo.clone());
    let r = blocking(&app, move |_| proxy_for(&app2, &c2, &repo2, Role::Write)).await?;
    let (what, detail) = (format!("cache {action}"), req.paths.join(" "));
    let out = match action.as_str() {
        "prefetch" => {
            let out = crate::serving::proxy::prefetch(&app, &r, &req.paths).await?;
            blocking(&app, move |app| {
                pkgpod_proto::host::Host::audit_in(app, c.name(), &what, &r, &detail);
                Ok(())
            })
            .await?;
            json!(out)
        }
        "pin" | "unpin" | "evict" => {
            let (paths, a, c2) = (req.paths.clone(), action.clone(), c.clone());
            let n = blocking(&app, move |app| {
                // Checked again with the names held through the change:
                // the cache changed is the proxy's checked.
                let _held = app.hold_names();
                let r = proxy_for(app, &c2, &repo, Role::Write)?;
                // A pin reaches what its paths name, where the format
                // keeps that apart (an image's tag: its manifest, its
                // layers), and those alone; an unpin, what no other pin
                // reaches; an evict, the paths alone.
                let e = &app.engine;
                let n = match (a.as_str(), app.registry.pin_closure(&r.format)) {
                    ("pin", Some(reach)) => {
                        e.cache_pin_exact(&repo, &reach(e, &r, &paths), true)?
                    }
                    ("unpin", Some(reach)) => {
                        let go = unpinned(e, &r, reach, &paths)?;
                        e.cache_pin_exact(&repo, &go, false)?
                    }
                    ("pin", None) => e.cache_pin(&repo, &paths, true)?,
                    ("unpin", None) => e.cache_pin(&repo, &paths, false)?,
                    _ => e.cache_evict(&repo, &paths)?,
                };
                if n > 0 {
                    app.auth.audit(c2.name(), &what, &repo, &detail);
                }
                Ok(n)
            })
            .await?;
            json!({"changed": n})
        }
        "forget-lists" => {
            // The documents kept (version lists, tags) and that names
            // are not there, not pinned: asked again at their next
            // request; the files stay. The proxy's admins'.
            let c2 = c.clone();
            let n = blocking(&app, move |app| {
                let _held = app.hold_names();
                proxy_for(app, &c2, &repo, Role::Admin)?;
                let paths: Vec<String> = app
                    .engine
                    .cache_list(&repo, "", i64::MAX as usize)?
                    .into_iter()
                    .filter(|row| row.kind != pkgpod_engine::cache::CacheKind::File && !row.pinned)
                    .map(|row| row.path)
                    .collect();
                let n = app.engine.cache_evict(&repo, &paths)?;
                if n > 0 {
                    app.auth.audit(c2.name(), &what, &repo, "");
                }
                Ok(n)
            })
            .await?;
            json!({"changed": n})
        }
        _ => {
            return Err(Error::NotFound(format!(
                "no cache action {action}: pin, unpin, evict, prefetch or forget-lists"
            )));
        }
    };
    Ok(Json(out))
}

/// What an unpin of `paths` in proxy `r`'s cache lets go, where `reach`
/// says what a pin reaches: what they reach that no other pinned row
/// does (a layer another pinned tag's image has stays pinned, and so
/// does a manifest another pinned tag names).
fn unpinned(
    e: &pkgpod_engine::Engine,
    r: &RepoInfo,
    reach: crate::registry::PinClosure,
    paths: &[String],
) -> Result<Vec<String>> {
    let unpin = reach(e, r, paths);
    let named: HashSet<&String> = unpin.iter().collect();
    let others: Vec<String> = e
        .cache_pinned(&r.name)?
        .into_iter()
        .filter(|p| !named.contains(p))
        .collect();
    let kept: HashSet<String> = reach(e, r, &others).into_iter().collect();
    Ok(unpin.into_iter().filter(|p| !kept.contains(p)).collect())
}

/// The server's settings the API shows, each as this build reads it.
fn settings_json(app: &App) -> Value {
    Value::Object(
        settings::api()
            .map(|s| (s.name.to_string(), s.shown(&app.db)))
            .collect(),
    )
}

/// The mirrors' schedules the caller may read, and the syncs they start
/// in the next day.
pub(crate) async fn schedules(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let o = crate::jobs::schedules::overview(app, &c)?;
        Ok(Json(json!(o)))
    })
    .await
}

/// The server's settings (admins).
pub(crate) async fn settings_get(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    Ok(Json(settings_json(&app)))
}

/// A refusal of the request's field `field` named so in the answer
/// ([`Error::field`]); the server's own failure as it is.
fn at_field(field: &'static str) -> impl Fn(Error) -> Error {
    move |e| {
        if e.status() == StatusCode::BAD_REQUEST {
            Error::field(field, e)
        } else {
            e
        }
    }
}

/// A change of the server's settings: those named are each checked,
/// then all written in one transaction, each audited.
pub(crate) async fn settings_patch(
    State(app): St,
    Who(c): Who,
    Query(q): Query<crate::destroy::ConfirmQ>,
    Json(req): Json<settings::Change>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        // Every field is checked before any is written: a call that fails
        // changes nothing.
        let mut set = Vec::new();
        for (s, v) in &req.0 {
            set.push((*s, s.input(v).map_err(at_field(s.name))?));
        }
        // Lane d (P10b): days that keep fewer rows, asked first.
        let days: Vec<(&str, i64, i64)> = set
            .iter()
            .filter(|(s, _)| {
                [
                    &settings::DOWNLOADS_DAYS,
                    &settings::JOBS_DAYS,
                    &settings::AUDIT_DAYS,
                ]
                .iter()
                .any(|d| d.name == s.name)
            })
            .map(|(s, v)| (s.name, s.count(&app.db), s.count_given(v.as_deref())))
            .collect();
        let body: serde_json::Map<String, Value> = set
            .iter()
            .map(|(s, v)| (s.name.to_string(), json!(v)))
            .collect();
        let call = crate::destroy::call("PATCH", "/api/v1/settings", &Value::Object(body));
        let fewer = crate::destroy::days_loss(&days);
        let destroys = fewer.is_some();
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.id(),
            || Ok(fewer),
            || match destroys {
                true => crate::destroy::may_server(&c),
                false => Ok(()),
            },
        )?;
        let old_days = crate::serving::stats::days_kept(app);
        app.db.write(|tx| {
            for (s, v) in &set {
                crate::auth::keys::set_setting_in(tx, s.name, v.as_deref())?;
            }
            Ok::<_, rusqlite::Error>(())
        })?;
        settings_written(app, &c, &set, old_days)?;
        Ok(Json(settings_json(app)))
    })
    .await
}

/// What follows a change of the server's settings `set` (each as now
/// stored) by `c`: its audit rows, and what reads them told
/// (`old_days`: the download days kept before it).
fn settings_written(
    app: &App,
    c: &Caller,
    set: &[(&'static settings::Setting, Option<String>)],
    old_days: i64,
) -> Result<()> {
    let sets = |x: &settings::Setting| set.iter().any(|(s, _)| s.name == x.name);
    for (s, v) in set {
        app.auth
            .audit(c.name(), "settings", "", &s.detail(v.as_deref()));
    }
    if sets(&settings::UPSTREAM_ALLOW) || sets(&settings::EGRESS_PROXY) {
        app.egress_changed()?;
    }
    if sets(&settings::TRUSTED_PROXIES) {
        app.auth.trusted_changed();
    }
    if sets(&settings::DOWNLOADS_DAYS) {
        let d = crate::serving::stats::days_kept(app);
        crate::serving::stats::days_changed(app, old_days, d)?;
    }
    // The disks' states by the new thresholds, at once.
    if sets(&settings::DISK_WARN_PERCENT) || sets(&settings::DISK_REFUSE_PERCENT) {
        app.disk.sample(app);
    }
    // Lane s (P12b): the storages' read caches as set, at once, not at
    // the next look ([`crate::ops::cache::watch`]), however it was set.
    if sets(&settings::STORAGE_CACHE) {
        app.read_cache.configure(app);
    }
    Ok(())
}

/// Lane s (P12b): a change by server admin `c` of list setting `s`
/// made from its items as stored now: `edit` changes them (or says why
/// not, and nothing is written) and says what it did. They are read,
/// changed, checked and written in one write transaction, so that a
/// change of them made meanwhile (another admin's, the API's) is
/// changed further, not written over; then audited and taken in as
/// [`settings_patch`]'s are.
pub(crate) fn settings_edit<T>(
    app: &App,
    c: &Caller,
    s: &'static settings::Setting,
    edit: impl FnOnce(&mut Vec<String>) -> Result<T>,
) -> Result<T> {
    app.require_admin(c)?;
    let old_days = crate::serving::stats::days_kept(app);
    let (out, stored) = app.db.write(|tx| {
        let mut items = s.items_read_in(tx)?;
        #[cfg(test)]
        app.before_settings_write("");
        let out = edit(&mut items)?;
        let stored = s
            .input(&settings::Val::Items(items))
            .map_err(at_field(s.name))?;
        crate::auth::keys::set_setting_in(tx, s.name, stored.as_deref())?;
        Ok::<_, Error>((out, stored))
    })?;
    settings_written(app, c, &[(s, stored)], old_days)?;
    Ok(out)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchReq {
    #[serde(default = "no_settings")]
    pub(crate) settings: Value,
    /// A server admin trusts the address the repository fetches from as
    /// it is (a mirror's source, a proxy's upstream), whoever set it, or
    /// (false) takes that trust back; left out, it follows who changes
    /// the address ([`Trust`]).
    #[serde(default)]
    pub(crate) trust_address: Option<bool>,
    /// A group's admin takes members out without the group keeping the
    /// names they held ([`Leave::Release`]).
    #[serde(default)]
    pub(crate) release: bool,
    /// Lane s (P11a): of a group, its members as the client read them
    /// (as it is shown them) before it changed the list: when the
    /// stored list is another, the change is refused (409, with the
    /// list as it is now), nothing changed.
    #[serde(default)]
    pub(crate) expect_members: Option<Vec<String>>,
    /// Lane s (P11a): as [`PatchReq::expect_members`], of the names a
    /// group reserves, blocks and releases (its admins'), each a list
    /// sent whole.
    #[serde(default)]
    pub(crate) expect_reserve: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) expect_block: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) expect_release: Option<Vec<String>>,
}

impl PatchReq {
    /// Lane s (P11a): refuses the change (409, with the list as it is
    /// now) where a list it was made from is not group `g`'s stored
    /// one, as `c` is shown it; refused 400 of a repository that is no
    /// group.
    fn check_expected(&self, app: &App, c: &Caller, g: &RepoInfo) -> Result<()> {
        let lists = [
            ("members", &self.expect_members),
            ("reserve", &self.expect_reserve),
            ("block", &self.expect_block),
            ("release", &self.expect_release),
        ];
        for (k, expected) in lists {
            let Some(want) = expected else {
                continue;
            };
            let field = format!("expect_{k}");
            if g.kind != Kind::Group {
                return Err(Error::field(
                    &field,
                    format!(
                        "{field}: {} is a {} repository, not a group",
                        g.name,
                        g.kind.as_str()
                    ),
                ));
            }
            let mut now = g.setting_list(k);
            if k == "members" {
                now = crate::serving::group::shown_of(app, c, g, now).0;
            }
            if *want != now {
                return Err(Error::Stale {
                    message: format!(
                        "{}'s {k} changed since they were read: read them again and change the list as it is now",
                        g.name
                    ),
                    field,
                    current: now,
                });
            }
        }
        Ok(())
    }
}

fn no_settings() -> Value {
    json!({})
}

pub(crate) async fn repo_patch(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<crate::destroy::ConfirmQ>,
    Json(req): Json<PatchReq>,
) -> Result<Json<Value>> {
    // The address one not a server admin sets, checked before anything
    // is held (a name may take long to resolve).
    let reached = trust::reach_of_patch(&app, &c, &repo, &req.settings).await?;
    blocking(&app, move |app| {
        // Through the change, its republish and its audit row: they are
        // the repository's checked, and so are the members checked.
        let _held = app.hold_names();
        // Before anything the change is computed from is read.
        let _settings = app.hold_settings(&repo);
        patch_held(app, &c, &repo, req, &reached, q.id())
    })
    .await
}

/// The items of a list setting as given: a list, or text the engine
/// splits; none of anything else.
fn setting_items(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).map(Into::into).collect(),
        Value::String(t) => pkgpod_engine::settings::list_items(t)
            .into_iter()
            .map(Into::into)
            .collect(),
        _ => Vec::new(),
    }
}

/// The repository a `deps_from` entry (`repo` or `repo/dist`) names.
fn deps_repo(entry: &str) -> &str {
    entry.split('/').next().unwrap_or(entry)
}

/// Whether caller `c` may read repository `name`: a server admin any
/// name (one gone too), another one that is there and that it has a
/// role on.
pub(crate) fn reads_repo(app: &App, c: &Caller, name: &str) -> bool {
    c.is_admin()
        || app
            .engine
            .repo(name)
            .is_ok_and(|r| crate::serving::role(app, c, &r).is_some())
}

/// [`Actor::reading`] of caller `c` reading `reads`, an admin where it
/// is one of repository `repo` (a server admin, or one given admin on
/// it): a request's actor.
pub(crate) fn actor_of<'a>(
    app: &App,
    c: &'a Caller,
    repo: &str,
    reads: &'a BTreeSet<String>,
) -> Actor<'a> {
    let admin = app
        .engine
        .repo(repo)
        .is_ok_and(|r| crate::serving::role(app, c, &r) == Some(Role::Admin));
    Actor {
        admin,
        ..Actor::reading(c.name(), reads)
    }
}

/// Of the repositories repository `repo`'s `deps_from` names (a deb
/// hosted one's), those caller `c` may read: what the checks of a
/// change it makes tell it of ([`Actor::reading`]). Any other, one
/// named after this was read included, is left out of what it is told
/// (what the checks keep, and refuse, read every one).
pub(crate) fn deps_reads(app: &App, c: &Caller, repo: &str) -> BTreeSet<String> {
    let Ok(r) = app.engine.repo(repo) else {
        return BTreeSet::new();
    };
    r.setting_list("deps_from")
        .iter()
        .map(|e| deps_repo(e))
        .filter(|n| reads_repo(app, c, n))
        .map(String::from)
        .collect()
}

/// Checks the dists a deb repository's settings `next` take
/// dependencies from (`deps_from`): each of a deb repository, hosted or a
/// mirror, that `c` may read. A change's warnings would otherwise tell
/// what one it may not read holds; to it, that one is not there. One
/// stored already (`had`; the console sends every field back) is not
/// checked again where `c` may read it, or did not send it (`sent`: one
/// it may not read is kept as it is, unseen). One it sent and may not
/// read is checked, stored or not, and refused alike: a guess at a name
/// it is not shown tells nothing of what is stored.
pub(crate) fn check_deps_from(
    app: &App,
    c: &Caller,
    had: &[String],
    sent: &[String],
    next: &Value,
) -> Result<()> {
    let list = next
        .get("deps_from")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let checked = |e: &str| {
        !had.iter().any(|h| h == e)
            || (sent.iter().any(|s| s == e) && !reads_repo(app, c, deps_repo(e)))
    };
    for entry in list.filter(|e| checked(e)) {
        pkgpod_deb::deps::check_from(entry).map_err(|e| Error::field("deps_from", e))?;
        let name = entry.split('/').next().unwrap_or(entry);
        let gone = || {
            Error::field(
                "deps_from",
                format!("deps_from {entry}: no repository {name}"),
            )
        };
        let r = app.engine.repo(name).map_err(|_| gone())?;
        if crate::serving::role(app, c, &r).is_none() {
            return Err(gone());
        }
        if r.format != "deb" || !matches!(r.kind, Kind::Hosted | Kind::Mirror) {
            return Err(Error::field(
                "deps_from",
                format!(
                    "deps_from {entry}: {name} is a {} {} repository, not a deb hosted one or mirror",
                    r.format,
                    r.kind.as_str()
                ),
            ));
        }
    }
    Ok(())
}

/// Lane s (P12b): why a change of repository `repo` by `c`, who is not
/// its admin, is refused when it is no leave of a group
/// ([`crate::serving::group::leaving`]): a group's members changed since
/// the list it was made from (`expect`, as a stale page sends it), told
/// as they are to its admins ([`Error::Stale`], the list as `c` is
/// shown it) where `c` may read the group; else `e`, the refusal by
/// rights, as it was.
fn not_left(app: &App, c: &Caller, repo: &str, expect: Option<&Vec<String>>, e: Error) -> Error {
    let Some(want) = expect else {
        return e;
    };
    if c.is_anonymous() || !c.in_scope(repo) {
        return e;
    }
    match app.repo_for(c, repo, Role::Read) {
        Ok(g) if g.kind == Kind::Group => {
            let members = PatchReq {
                expect_members: Some(want.clone()),
                ..Default::default()
            };
            match members.check_expected(app, c, &g) {
                Err(stale @ Error::Stale { .. }) => stale,
                _ => e,
            }
        }
        _ => e,
    }
}

/// [`repo_patch`]'s change of `repo`'s settings by `c`, with the names
/// and `repo`'s settings held by the caller ([`App::hold_names`], then
/// [`App::hold_settings`]), from before it read anything the change is
/// computed from: what is stored is read again here, and the change
/// written, with no other change of them in between. The addresses it
/// fetches from that `c`, not a server admin, changes are to be the ones
/// checked before (`reached`, [`trust::reach_of_patch`]).
pub(crate) fn patch_held(
    app: &App,
    c: &Caller,
    repo: &str,
    req: PatchReq,
    reached: &[String],
    confirm: Option<&str>,
) -> Result<Json<Value>> {
    // A member's admin may take it out of a group whose admin it is
    // not (group::leaving); any other change by one who is not the
    // repository's admin is refused as it was.
    let (r0, mut req, left) = match app.repo_for(c, repo, Role::Admin) {
        Ok(r) => (r, req, false),
        Err(e) => {
            let Some((g, settings)) = crate::serving::group::leaving(app, c, repo, &req.settings)
            else {
                return Err(not_left(app, c, repo, req.expect_members.as_ref(), e));
            };
            // What a group holds of a member that leaves it is the
            // group's: its admins release it, not the member's.
            if req.release {
                return Err(Error::Forbidden(format!(
                    "releasing the names a member held is for {repo}'s admins"
                )));
            }
            let trust_address = req.trust_address;
            (
                g,
                PatchReq {
                    settings,
                    trust_address,
                    release: false,
                    // Lane s (P11a): the list it left from; the names
                    // the group keeps are its admins' alone.
                    expect_members: req.expect_members,
                    ..Default::default()
                },
                true,
            )
        }
    };
    // Lane s (P11a): a list changed whole, from what it was read as.
    req.check_expected(app, c, &r0)?;
    if req.release && r0.kind != Kind::Group {
        return Err(Error::field(
            "release",
            format!(
                "release: {repo} is a {} repository: only a group's members leave it",
                r0.kind.as_str()
            ),
        ));
    }
    // Where it fetches from, if anywhere.
    let address = crate::serving::address_setting(r0.kind);
    if req.trust_address.is_some() {
        if !c.is_admin() {
            return Err(Error::Forbidden(
                "trusting an address is for server admins".into(),
            ));
        }
        if address.is_none() {
            return Err(Error::Invalid(format!(
                "trust_address: a {} repository fetches from no address",
                r0.kind.as_str()
            )));
        }
    }
    // Addresses decide which repository a request reaches, so one
    // could take over another's paths: server admins set them. The
    // ones it has may come back as they are (the console sends every
    // field). Checked before the addresses are, which would name the
    // repository holding one.
    if req.settings.get("urls").is_some() && !c.is_admin() {
        let next = pkgpod_engine::settings::check(
            &app.engine.fields(&r0.format, r0.kind)?,
            &pkgpod_engine::settings::merge(&r0.settings, &req.settings),
        )?;
        let urls: Vec<String> = next["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if urls != r0.setting_list("urls") {
            return Err(Error::Forbidden(
                "addresses are set by server admins".into(),
            ));
        }
    }
    // The signing key names one of the server's keys, any of which a
    // repository could otherwise sign with: server admins choose it. The
    // one it has may come back as it is (the console sends every field).
    if !c.is_admin()
        && let Some(k) = req.settings.get("key")
        && k.as_str().unwrap_or("").trim() != r0.setting_str("key").trim()
    {
        return Err(Error::Forbidden(
            "the signing key is chosen by server admins".into(),
        ));
    }
    // Lane d (P10b): a quota is set by server admins; the one it has may
    // come back as it is (the console sends every field).
    if !c.is_admin() {
        crate::ops::quota::check_patch(app, &r0, &req.settings)?;
    }
    app.check_urls(repo, &req.settings)?;
    crate::hooks::defs::check_picked(app, &req.settings)?;
    // The settings as they would be, their addresses parsed as they
    // would be kept: what is checked is what is used.
    // deps_from entries `c` may not read are not shown to it (the
    // console sends the ones shown back): they stay as they are.
    let sent = req
        .settings
        .get("deps_from")
        .map(setting_items)
        .unwrap_or_default();
    let had = r0.setting_list("deps_from");
    if req.settings.get("deps_from").is_some() {
        let unseen = |e: &String| !reads_repo(app, c, deps_repo(e));
        if had.iter().any(unseen) {
            let mut list: Vec<String> = had
                .iter()
                .filter(|e| unseen(e) || sent.contains(e))
                .cloned()
                .collect();
            list.extend(sent.iter().filter(|e| !had.contains(e)).cloned());
            req.settings["deps_from"] = json!(list);
        }
    }
    let merged = pkgpod_engine::settings::merge(&r0.settings, &req.settings);
    let (next, addrs) = app.engine.read_settings(&r0.format, r0.kind, &merged)?;
    if r0.format == "deb" {
        check_deps_from(app, c, &had, &sent, &next)?;
    }
    // The addresses it fetches from sent back as they are (the console
    // sends every field) keep their trust and are not checked again;
    // where one changed, all are trusted as who changed it is.
    let fetched = crate::serving::fetched_settings(r0.kind);
    if fetched.iter().any(|k| next.get(*k) != r0.settings.get(*k)) {
        trust::checked_change(c, &trust::fetched_from(r0.kind, &addrs), reached)?;
    }
    if r0.kind == Kind::Group {
        // Checked where the change adds members (the console sends
        // the list with every save).
        crate::serving::group::check_members(
            app,
            c,
            repo,
            &r0.format,
            &r0.setting_list("members"),
            &req.settings,
        )?;
    }
    if r0.kind == Kind::Proxy {
        crate::serving::proxy::check_addresses(&r0.format, &addrs)?;
    }
    let trust = match (req.trust_address, c.is_admin()) {
        (Some(t), _) => Trust::Set(t),
        (None, true) => Trust::Admin,
        (None, false) => Trust::Other,
    };
    let was_trusted = app.engine.addr_trusted(r0.id)?;
    // Lane d (P10b): what keeping fewer versions loses, and what a quota
    // that starts refusing refuses, asked first.
    let call = crate::destroy::call(
        "PATCH",
        &format!("/api/v1/repos/{repo}"),
        &json!({"settings": req.settings, "trust_address": req.trust_address, "release": req.release}),
    );
    let after = RepoInfo {
        settings: next.clone(),
        ..r0.clone()
    };
    // Versions lost need the right to destroy; a quota that starts
    // refusing is asked, as a server admin's change.
    let lost = app.engine.loss_of_settings(&r0, &req.settings)?;
    let destroys = lost != pkgpod_engine::loss::Loss::default();
    crate::destroy::confirmed_if(
        app,
        c,
        &call,
        confirm,
        || crate::ops::quota::patch_loss(app, &r0, &after, lost),
        || match destroys {
            true => crate::destroy::may_repo(app, c, repo),
            false => Ok(()),
        },
    )?;
    #[cfg(test)]
    app.before_settings_write(repo);
    let leave = if req.release {
        Leave::Release
    } else {
        Leave::Keep
    };
    let mut r = app
        .engine
        .update_settings_leaving(repo, &req.settings, trust, leave)?;
    // Settings may change what is published (Release fields, key);
    // a republish that fails takes the change back.
    if r.kind.versioned() && r.settings != r0.settings {
        if let Err(e) = app.engine.republish(repo, c.name()) {
            app.engine
                .update_settings_as(repo, &r0.settings, Trust::Set(was_trusted))?;
            return Err(e.into());
        }
        // The reply names the version the republish made.
        r = app.engine.repo(repo)?;
    }
    // What a proxy keeps is what its upstream gave: another upstream
    // is asked afresh, and a fetch from the old one still running is
    // kept nowhere (its generation is not the proxy's now; see
    // proxy::forget_all).
    let mut evicted = 0;
    if r.kind == Kind::Proxy && r.setting_str("upstream") != r0.setting_str("upstream") {
        evicted = crate::serving::proxy::forget_all(app, repo)?;
    }
    let trusted = app.engine.addr_trusted(r.id)?;
    if r.settings != r0.settings || trusted != was_trusted {
        let mut detail = req.settings.to_string();
        if evicted > 0 {
            detail.push_str(&format!("; {evicted} cached paths forgotten"));
        }
        if trusted != was_trusted {
            detail.push_str(if trusted {
                "; address trusted"
            } else {
                "; address no longer trusted"
            });
        }
        // By repository: one pinned at a label stays a member.
        let now = r.setting_list("members");
        let repo_of = pkgpod_engine::group::member_repo;
        let stays = |m: &str| now.iter().any(|n| repo_of(n) == repo_of(m));
        if req.release && r0.setting_list("members").iter().any(|m| !stays(m)) {
            detail.push_str("; the names of members taken out released");
        }
        app.auth.audit(c.name(), "repo settings", repo, &detail);
    }
    // One who left a group it may not read is told no more of it.
    if left && crate::serving::role(app, c, &r).is_none() {
        return Ok(Json(
            json!({"name": r.name, "format": r.format, "kind": r.kind}),
        ));
    }
    let mut v = repo_json(app, &r, c);
    if evicted > 0 {
        v["evicted"] = json!(evicted);
    }
    // Lane d (P10b): a quota set below what it holds is warned of.
    if let Some(w) = crate::ops::quota::below_usage(app, &r0, &r) {
        v["warnings"] = json!([w]);
    }
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
pub(crate) struct DeleteQ {
    /// Also delete a mirror's received tree.
    #[serde(default)]
    pub(crate) remove_tree: Option<String>,
    /// The groups that list it keep none of the names it held
    /// ([`Leave::Release`]).
    #[serde(default)]
    pub(crate) release: Option<String>,
    /// Lane d (P10b): the id the first call answered ([`crate::destroy`]).
    #[serde(default)]
    pub(crate) confirm: Option<String>,
}

pub(crate) async fn repo_delete(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<DeleteQ>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    let yes = |v: &Option<String>| matches!(v.as_deref(), Some("1" | "true" | "yes"));
    let remove_tree = yes(&q.remove_tree);
    let leave = if yes(&q.release) {
        Leave::Release
    } else {
        Leave::Keep
    };
    blocking(&app, move |app| {
        // Lane d (P10b): what it loses, asked first.
        let r = app.engine.repo(&repo)?;
        let release = leave == Leave::Release;
        let call = crate::destroy::call(
            "DELETE",
            &format!("/api/v1/repos/{repo}"),
            &json!({"remove_tree": remove_tree, "release": release}),
        );
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.confirm.as_deref(),
            || {
                let l = app.engine.loss_of_delete(&r)?;
                Ok(Some(crate::destroy::engine_loss(
                    &format!("Deleting {repo}"),
                    &l,
                )))
            },
            || crate::destroy::may_repo(app, &c, &repo),
        )?;
        app.delete_repo_leaving(&repo, c.name(), remove_tree, leave)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(crate) async fn versions(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let admin = admin_of(app, &c, &r);
        let list = app.engine.versions(&repo)?;
        let checks = app.engine.checks(&repo, None)?;
        let mut reads = Reads::new();
        let list: Vec<Value> = list
            .into_iter()
            .map(|mut v| {
                shown_version(app, &c, &mut v);
                version_json(app, &c, &v, checks.get(&v.seq), &mut reads, admin)
            })
            .collect();
        Ok(Json(json!(list)))
    })
    .await
}

pub(crate) async fn version(
    State(app): St,
    Who(c): Who,
    Path((repo, seq)): Path<(String, String)>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let admin = admin_of(app, &c, &r);
        let mut v = app.engine.resolve(&repo, &seq)?;
        let checks = app.engine.checks(&repo, Some(v.seq))?;
        shown_version(app, &c, &mut v);
        let mut reads = Reads::new();
        Ok(Json(version_json(
            app,
            &c,
            &v,
            checks.get(&v.seq),
            &mut reads,
            admin,
        )))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct DiffQ {
    pub(crate) from: String,
    pub(crate) to: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ByQ {
    /// path (the default) or package.
    #[serde(default)]
    by: Option<String>,
}

/// How many diffs by package run at once, whoever asks (one client:
/// half): a mirror's reads its indexes for up to half a minute.
pub(crate) const PACKAGE_DIFFS: usize = 4;
/// How long one answered 503 for [`PACKAGE_DIFFS`] is asked to wait.
const PACKAGE_DIFF_RETRY: &str = "5";
/// The diffs by package running, given back as each ends (it runs on,
/// past a client that left).
static PACKAGE_DIFFING: places::Places = places::Places::new();

/// A place among the diffs by package for caller `c`, if one is free
/// ([`PACKAGE_DIFFS`]): the console's comparisons take theirs here too.
pub(crate) fn package_diff_place(c: &Caller) -> Option<places::Place<'static>> {
    PACKAGE_DIFFING.take(c, PACKAGE_DIFFS)
}

/// [`diff`] by path (the default), or by package (`?by=package`): for
/// each package and the place its clients pick it from, the versions
/// one version has and the other has not ([`pkgpod_engine::Engine::package_diff`]).
/// Past [`PACKAGE_DIFFS`] diffs by package running, or half of them
/// the caller's client's ([`places`]), one more is answered 503 with
/// `Retry-After` at once.
pub(crate) async fn versions_diff(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<DiffQ>,
    Query(by): Query<ByQ>,
) -> Result<Response> {
    match by.by.as_deref() {
        None | Some("path") => Ok(diff(State(app), Who(c), Path(repo), Query(q))
            .await?
            .into_response()),
        Some("package") => {
            let Some(place) = PACKAGE_DIFFING.take(&c, PACKAGE_DIFFS) else {
                let words = format!(
                    "diffs by package run now ({PACKAGE_DIFFS} at once, half for one client): \
                     ask again later, or compare by path"
                );
                return Ok(places::busy(&words, PACKAGE_DIFF_RETRY));
            };
            let found = blocking(&app, move |app| {
                let _place = place;
                let r = app.repo_for(&c, &repo, Role::Read)?;
                let a = app.engine.resolve(&repo, &q.from)?;
                let b = match &q.to {
                    Some(t) => app.engine.resolve(&repo, t)?,
                    None => app
                        .engine
                        .current(&r)?
                        .ok_or_else(|| Error::NotFound("no current version".into()))?,
                };
                let rows = app.engine.package_diff(&repo, a.seq, b.seq)?;
                Ok(Json(json!({
                    "from": a.seq,
                    "to": b.seq,
                    "packages": rows.iter().take(MAX_CHANGES).collect::<Vec<_>>(),
                    "total_packages": rows.len(),
                })))
            })
            .await?;
            Ok(found.into_response())
        }
        Some(_) => Err(Error::field("by", "by: path or package")),
    }
}

pub(crate) async fn diff(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<DiffQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let a = app.engine.resolve(&repo, &q.from)?;
        let b = match &q.to {
            Some(t) => app.engine.resolve(&repo, t)?,
            None => app
                .engine
                .current(&r)?
                .ok_or_else(|| Error::NotFound("no current version".into()))?,
        };
        let ch = app.engine.diff(&repo, a.seq, b.seq)?;
        Ok(Json(json!({
            "from": a.seq,
            "to": b.seq,
            "changes": ch.iter().take(MAX_CHANGES).map(change_json).collect::<Vec<_>>(),
            "total_changes": ch.len(),
        })))
    })
    .await
}

#[derive(Deserialize, Default)]
pub(crate) struct TreeQ {
    #[serde(default)]
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) version: Option<String>,
    #[serde(default)]
    pub(crate) served: Option<String>,
}

/// Entries of a directory: of a version's state (or served) tree, or of
/// a mirror's received tree (unless a version of one that keeps its
/// syncs is asked for).
pub fn tree_entries(
    app: &App,
    r: &RepoInfo,
    path: &str,
    version: Option<&str>,
    served: bool,
) -> Result<Vec<Value>> {
    if r.kind == Kind::Mirror && version.is_none_or(str::is_empty) {
        let segs =
            crate::serving::segments(path).ok_or_else(|| Error::Invalid("bad path".into()))?;
        let tree = r.tree_dir();
        let files = r.format == "files";
        let hidden = |name: &str| crate::serving::mirror_hidden(files, name);
        let none = || Error::NotFound(format!("no directory {path}"));
        if segs.iter().any(|s| hidden(s)) {
            return Err(none());
        }
        // Never out of the tree through a link.
        let dir = crate::serving::inside(&tree, &tree.join(segs.join("/"))).ok_or_else(none)?;
        let mut out = Vec::new();
        let rd = std::fs::read_dir(&dir).map_err(|_| none())?;
        for d in rd.flatten() {
            let Ok(name) = d.file_name().into_string() else {
                continue;
            };
            if hidden(&name) {
                continue;
            }
            if d.file_type().is_ok_and(|t| t.is_symlink())
                && crate::serving::inside(&tree, &d.path()).is_none()
            {
                continue;
            }
            let Ok(md) = std::fs::metadata(d.path()) else {
                continue;
            };
            out.push(json!({
                "name": name,
                "type": if md.is_dir() { "dir" } else { "file" },
                "size": if md.is_dir() { 0 } else { md.len() },
                "mtime": md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()),
            }));
        }
        out.sort_by(|a, b| {
            (a["type"] != "dir", a["name"].as_str()).cmp(&(b["type"] != "dir", b["name"].as_str()))
        });
        return Ok(out);
    }
    let v = match version {
        Some(l) if !l.is_empty() => app.engine.resolve(&r.name, l)?,
        _ => app
            .engine
            .current(r)?
            .ok_or_else(|| Error::NotFound("no current version".into()))?,
    };
    let root = if served { v.served() } else { v.root };
    let t = app
        .engine
        .objects()
        .dir(&root, path)?
        .ok_or_else(|| Error::NotFound(format!("no directory {path}")))?;
    let objs = app.engine.objects();
    let mut out: Vec<Value> = t
        .iter()
        .map(|(name, e)| match e {
            Entry::Dir { .. } => json!({"name": name, "type": "dir"}),
            Entry::Blob { sha256, size, meta } => {
                json!({"name": name, "type": "file", "size": size, "sha256": sha256, "meta": meta})
            }
            Entry::Ref { target } => {
                // Where it leads, in this tree (nothing: a broken link).
                let full = if path.trim_matches('/').is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", path.trim_matches('/'))
                };
                let (to, resolved) = match crate::serving::resolve_links_at(objs, &root, &full) {
                    Ok(Some((at, Entry::Dir { .. }))) => (json!("dir"), json!(at)),
                    Ok(Some((at, Entry::Blob { .. }))) => (json!("file"), json!(at)),
                    _ => (Value::Null, Value::Null),
                };
                json!({"name": name, "type": "ref", "target": target, "to": to, "resolved": resolved})
            }
            Entry::Value { value } => json!({"name": name, "type": "value", "value": value}),
        })
        .collect();
    out.sort_by(|a, b| {
        (a["type"] != "dir", a["name"].as_str()).cmp(&(b["type"] != "dir", b["name"].as_str()))
    });
    Ok(out)
}

pub(crate) async fn tree(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<TreeQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let served = matches!(q.served.as_deref(), Some("1" | "true"));
        let e = tree_entries(app, &r, &q.path, q.version.as_deref(), served)?;
        Ok(Json(json!({"path": q.path, "entries": e})))
    })
    .await
}

#[derive(Deserialize, Default)]
pub(crate) struct SearchQ {
    #[serde(default)]
    pub(crate) q: String,
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
    /// Only repositories of this format, or of this kind.
    #[serde(default)]
    pub(crate) format: Option<String>,
    #[serde(default)]
    pub(crate) kind: Option<String>,
}

/// The header that says a list was cut at its limit: there are more.
pub use pkgpod_base::wire::MORE;

/// A list as JSON, said to be cut when there were more.
fn cut(list: Value, more: bool) -> Response {
    let mut r = Json(list).into_response();
    if more {
        r.headers_mut()
            .insert(MORE, axum::http::HeaderValue::from_static("true"));
    }
    r
}

pub(crate) async fn packages(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<SearchQ>,
) -> Result<Response> {
    blocking(&app, move |app| {
        app.repo_for(&c, &repo, Role::Read)?;
        let limit = q.limit.unwrap_or(500).min(5000);
        let mut hits = app.engine.search(&q.q, Some(&repo), limit + 1)?;
        let more = hits.len() > limit;
        hits.truncate(limit);
        Ok(cut(json!(hits), more))
    })
    .await
}

/// Packages the caller may read, at most `limit` of them, and whether
/// there were more. What it finds through a group ([`read_through`]) is
/// answered as the group's (`repo` the group): what a member it does
/// not read itself has, never named; what a member pinned at a label
/// has there; and, where groups are asked (`kind=group`, or `repo` a
/// group), what every member has. Only what is answered counts to the
/// limit.
fn search_hits(app: &App, c: &Caller, q: &SearchQ) -> Result<(Value, bool)> {
    let limit = q.limit.unwrap_or(200).min(2000);
    let (groups, of_groups) = searched_groups(app, c, q)?;
    let mut ids: Vec<i64> = match of_groups {
        true => Vec::new(),
        false => searched_repos(app, c, q)?.iter().map(|r| r.id).collect(),
    };
    let through: Vec<Through> = read_through(app, c, &groups)
        .into_iter()
        .filter(|t| of_groups || !t.reads || t.pinned.is_some())
        .collect();
    ids.extend(
        through
            .iter()
            .filter(|t| t.pinned.is_none())
            .map(|t| t.repo.id),
    );
    let found = app.engine.search_in(&q.q, Some(&ids), limit + 1)?;
    let mut more = found.len() > limit;
    let as_groups = |t: &Through, h: pkgpod_engine::Found| {
        t.groups
            .iter()
            .map(|g| pkgpod_engine::Found {
                repo: g.clone(),
                ..h.clone()
            })
            .collect::<Vec<_>>()
    };
    let mut v = Vec::new();
    for h in found {
        match through
            .iter()
            .find(|t| t.pinned.is_none() && t.repo.name == h.repo)
        {
            Some(t) => v.extend(as_groups(t, h)),
            None => v.push(h),
        }
    }
    for t in &through {
        let Some(at) = &t.pinned else {
            continue;
        };
        let found = app.engine.search_version(&t.repo, at, &q.q, limit + 1)?;
        more |= found.len() > limit;
        for h in found {
            v.extend(as_groups(t, h));
        }
    }
    v.sort_by(|a, b| (&a.name, &a.repo, &a.path).cmp(&(&b.name, &b.repo, &b.path)));
    v.dedup_by(|a, b| (&a.repo, &a.path) == (&b.repo, &b.path));
    more |= v.len() > limit;
    v.truncate(limit);
    Ok((json!(v), more))
}

/// The groups a search of `q` finds packages through, of those caller
/// `c` reads, and whether it asks for groups alone: the group `repo`
/// names; none where it names another repository, or another kind than
/// `group`; else every one (of the format asked).
pub(crate) fn searched_groups(app: &App, c: &Caller, q: &SearchQ) -> Result<(Vec<RepoInfo>, bool)> {
    if q.kind.as_deref().is_some_and(|k| k != Kind::Group.as_str()) {
        return Ok((Vec::new(), false));
    }
    let format = |g: &RepoInfo| q.format.as_deref().is_none_or(|f| f == g.format);
    if let Some(n) = &q.repo {
        let r = app.repo_for(c, n, Role::Read)?;
        return Ok(match r.kind {
            Kind::Group => (Some(r).into_iter().filter(format).collect(), true),
            _ => (Vec::new(), false),
        });
    }
    let groups = app
        .engine
        .repos()?
        .into_iter()
        .filter(|g| g.kind == Kind::Group && format(g))
        .filter(|g| crate::serving::role(app, c, g).is_some())
        .collect();
    Ok((groups, q.kind.is_some()))
}

/// A repository a group reads, as a search looks through it: its entry
/// in the groups' lists (its name, or `name@label`), the version a label
/// pins it at (none: as it is), whether the caller reads it itself, and
/// the groups searched that list it so.
pub(crate) struct Through {
    pub(crate) repo: RepoInfo,
    pub(crate) entry: String,
    pub(crate) pinned: Option<pkgpod_engine::Version>,
    pub(crate) reads: bool,
    pub(crate) groups: Vec<String>,
}

/// What groups `groups` read as a search looks through them, each entry
/// once: their members there, of the group's format and not groups, as
/// the group reads them ([`crate::serving::group::pinned`]). One pinned
/// at a label is read as of the version it names, a hosted one alone:
/// a mirror's listing is of its newest sync, not of the one pinned.
pub(crate) fn read_through(app: &App, c: &Caller, groups: &[RepoInfo]) -> Vec<Through> {
    let mut out: Vec<Through> = Vec::new();
    for g in groups {
        for e in g.setting_list("members") {
            let (m, label) = pkgpod_engine::group::member_entry(&e);
            if m == g.name {
                continue;
            }
            if let Some(t) = out
                .iter_mut()
                .find(|t| t.entry == e && t.repo.format == g.format)
            {
                if !t.groups.contains(&g.name) {
                    t.groups.push(g.name.clone());
                }
                continue;
            }
            let Some(s) = crate::serving::group::pinned(app, m, label) else {
                continue;
            };
            let r = s.repo;
            if r.kind == Kind::Group
                || r.format != g.format
                || (label.is_some() && r.kind != Kind::Hosted)
            {
                continue;
            }
            out.push(Through {
                reads: crate::serving::role(app, c, &r).is_some(),
                pinned: s.current.filter(|_| label.is_some()),
                entry: e.clone(),
                groups: vec![g.name.clone()],
                repo: r,
            });
        }
    }
    out
}

/// The repositories a search of `q` looks through: those the caller may
/// read, of its format and kind where it names them. Only what the
/// caller may read is looked through: the list, and whether it was cut,
/// then tell nothing of private repositories (one named is answered as
/// one not there).
pub(crate) fn searched_repos(app: &App, c: &Caller, q: &SearchQ) -> Result<Vec<RepoInfo>> {
    let list = match &q.repo {
        Some(n) => vec![app.repo_for(c, n, Role::Read)?],
        None => app
            .engine
            .repos()?
            .into_iter()
            .filter(|r| crate::serving::role(app, c, r).is_some())
            .collect(),
    };
    let wanted = |want: &Option<String>, is: &str| want.as_deref().is_none_or(|w| w == is);
    Ok(list
        .into_iter()
        .filter(|r| wanted(&q.format, &r.format) && wanted(&q.kind, r.kind.as_str()))
        .collect())
}

/// Packages by name, said to be cut when they were.
pub(crate) async fn search(
    State(app): St,
    Who(c): Who,
    Query(q): Query<SearchQ>,
) -> Result<Response> {
    blocking(&app, move |app| {
        let (v, more) = search_hits(app, &c, &q)?;
        Ok(cut(v, more))
    })
    .await
}

pub(crate) async fn op(
    State(app): St,
    Who(c): Who,
    Path((repo, op)): Path<(String, String)>,
    Query(q): Query<ApplyQ>,
    body: Option<Json<Value>>,
) -> Result<Json<Value>> {
    let params = body.map(|b| b.0).unwrap_or(Value::Null);
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let (_, fence) = app.repo_to_write(&c, &repo)?;
        let reads = deps_reads(app, &c, &repo);
        let by = actor_of(app, &c, &repo, &reads);
        let (plan, _) = app.engine.op(&repo, &op, &params, by, false)?;
        fenced(fence.as_ref(), &plan)?;
        Ok(Json(app.plan_reply(&c, plan, q.yes())?))
    })
    .await
}

/// Refuses `plan` where it changes a path `fence` does not cover: every
/// change of an operation, a removal or a plan applied later by a token
/// that writes only under some paths ([`App::repo_to_write`]).
fn fenced(fence: Option<&crate::auth::Fence>, plan: &Plan) -> Result<()> {
    match fence {
        Some(f) => f.check(plan.changes.iter().map(|c| c.path.as_str())),
        None => Ok(()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveReq {
    pub(crate) paths: Vec<String>,
}

pub(crate) async fn remove(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ApplyQ>,
    Json(req): Json<RemoveReq>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let (_, fence) = app.repo_to_write(&c, &repo)?;
        let reads = deps_reads(app, &c, &repo);
        let by = actor_of(app, &c, &repo, &reads);
        let plan = app.engine.plan_remove(&repo, &req.paths, by)?;
        fenced(fence.as_ref(), &plan)?;
        Ok(Json(app.plan_reply(&c, plan, q.yes())?))
    })
    .await
}

/// Plans (or applies) what the repository's cleanup rules remove now.
pub(crate) async fn cleanup(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ApplyQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        // Before the names are held: a flush holds them.
        let _ = app.stats.flush(app);
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Write)?;
        let reads = deps_reads(app, &c, &repo);
        let p = crate::jobs::cleanup::propose(app, &r, actor_of(app, &c, &repo, &reads))?;
        let extra = p.json();
        let mut v = app.plan_reply(&c, p.plan, q.yes())?;
        v["removals"] = extra["removals"].clone();
        v["notes"] = extra["notes"].clone();
        Ok(Json(v))
    })
    .await
}

/// The daily cleanup, now (server admins).
pub(crate) async fn cleanup_all(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        Ok(Json(json!(crate::jobs::cleanup::daily(app))))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RollbackReq {
    pub(crate) version: String,
    /// The console's Undo: only while version `if_current` is the
    /// current one (not over a change made after it).
    #[serde(skip)]
    pub(crate) if_current: Option<i64>,
}

pub(crate) async fn rollback(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ApplyQ>,
    Json(req): Json<RollbackReq>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Write)?;
        let v = app.engine.resolve(&repo, &req.version)?;
        let reads = deps_reads(app, &c, &repo);
        let by = actor_of(app, &c, &repo, &reads);
        let plan = app.engine.plan_rollback(&repo, v.seq, by)?;
        // Applied, it is refused if the current version moves on.
        if let Some(want) = req.if_current
            && plan.base != Some(want)
        {
            return Err(Error::Conflict(format!(
                "{repo} is no longer at version {want}"
            )));
        }
        Ok(Json(app.plan_reply(&c, plan, q.yes())?))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct PromoteReq {
    pub(crate) from: String,
    #[serde(default)]
    pub(crate) version: Option<String>,
    /// From a versioned repository: paths of its state tree.
    #[serde(default)]
    pub(crate) paths: Vec<String>,
    /// From a mirror: what to take (`dist`, `packages`, ...).
    #[serde(flatten)]
    pub(crate) pick: Option<crate::jobs::promote::MirrorPick>,
}

pub(crate) async fn promote(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ApplyQ>,
    Json(req): Json<PromoteReq>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        // The source read is the one checked too.
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Write)?;
        let src = app.repo_for(&c, &req.from, Role::Read)?;
        let reads = deps_reads(app, &c, &repo);
        let by = actor_of(app, &c, &repo, &reads);
        if src.kind == Kind::Mirror {
            let pick = req.pick.ok_or_else(|| {
                Error::Invalid("from a mirror: name its dist and the packages".into())
            })?;
            let plan = crate::jobs::promote::plan(app, &src, &repo, &pick, by)?;
            return Ok(Json(app.plan_reply(&c, plan, q.yes())?));
        }
        if req.paths.is_empty() {
            return Err(Error::Invalid("name the paths to promote".into()));
        }
        let seq = match &req.version {
            Some(v) => Some(app.engine.resolve(&req.from, v)?.seq),
            None => None,
        };
        let plan = app
            .engine
            .plan_promote(&req.from, seq, &req.paths, &repo, by)?;
        Ok(Json(app.plan_reply(&c, plan, q.yes())?))
    })
    .await
}

pub(crate) async fn republish(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Write)?;
        // As the server's would: its key kept, its republishes no
        // longer held.
        let v = crate::jobs::republish::by_hand(app, &r, c.name())?;
        Ok(Json(json!({"version": v.map(|v| v.seq)})))
    })
    .await
}

pub(crate) async fn plan_get(
    State(app): St,
    Who(c): Who,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let p = app.plans.lock().unwrap_or_else(|e| e.into_inner());
    match p.get(&id) {
        Some(k) if k.owner == c.name() => Ok(Json(plan_json(&k.plan))),
        _ => Err(Error::NotFound(format!("no plan {id}"))),
    }
}

pub(crate) async fn plan_apply(
    State(app): St,
    Who(c): Who,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let plan = app.take_plan(&id, c.name())?;
    blocking(&app, move |app| {
        let _held = app.hold_names();
        // Rights may have changed since the plan was made, or it was
        // made by another credential of the same user.
        let (_, fence) = app.repo_to_write(&c, &plan.repo)?;
        fenced(fence.as_ref(), &plan)?;
        let reads = deps_reads(app, &c, &plan.repo);
        let out = app
            .engine
            .apply(&plan, actor_of(app, &c, &plan.repo, &reads))?;
        if out.version.is_some() {
            app.auth.audit(c.name(), "change", &plan.repo, &out.summary);
        }
        Ok(Json(outcome_json(&out)))
    })
    .await
}

/// Takes an upload: a raw body (params in the query) or a multipart form
/// (file fields, other fields as params).
pub(crate) async fn upload(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    req: Request,
) -> Result<Response> {
    // Lane s (P11a): a dry run is told what an upload would get, 200,
    // but a refusal for want of rights.
    let dry = dry_run::asked(req.uri().query());
    let r = match upload_to(&app, &c, &repo).await {
        Ok(r) => r,
        Err(e) if dry && !dry_run::of_rights(&e) => {
            let format = app.engine.repo(&repo).map(|r| r.format).unwrap_or_default();
            let v = dry_run::refused(&repo, &format, &e);
            return Ok(crate::serving::drained(req, Json(v).into_response()).await);
        }
        Err(e) => return Err(e),
    };
    // Lane d (P10b): past a quota that refuses with the bytes it says
    // it sends: refused before its body (a dry run's at its end).
    if crate::ops::quota::refuses_any(&r) && !dry {
        let adding = crate::serving::content_length(req.headers());
        let r2 = r.clone();
        if let Err(e) = blocking(&app, move |app| crate::ops::quota::room(app, &r2, adding)).await {
            return Ok(crate::serving::drained(req, e.into_response()).await);
        }
    }
    let name = r.name.clone();
    let Json(v) = upload_into(app.clone(), c, r, req).await.inspect_err(|e| {
        if crate::ops::quota::is_refusal(e) {
            crate::ops::quota::counted(&app, &name);
        }
    })?;
    // Held for review: 202, its id in X-Pkgpod-Held too.
    Ok(match v[0]["held"].as_i64() {
        Some(id) => {
            let mut r = (StatusCode::ACCEPTED, Json(v)).into_response();
            r.headers_mut().insert(
                pkgpod_proto::reply::HELD_HEADER,
                axum::http::HeaderValue::from(id),
            );
            r
        }
        None => Json(v).into_response(),
    })
}

/// The repository an upload to `repo` by `c` goes to, before its body
/// is read: one `c` may write, or write under some paths
/// ([`App::repo_to_write`], checked by [`upload_into`]), whose disk, and
/// the data directory's, takes new bytes
/// ([`crate::ops::disk::Disks::takes`]: 507 when one is too full).
pub(crate) async fn upload_to(app: &Arc<App>, c: &Caller, repo: &str) -> Result<RepoInfo> {
    let (c2, repo2) = (c.clone(), repo.to_string());
    let (r, _) = blocking(app, move |app| app.repo_to_write(&c2, &repo2)).await?;
    app.disk.takes(&r.storage)?;
    // Lane d (P10b): a repository past a quota that refuses.
    if crate::ops::quota::refuses_any(&r) {
        let r2 = r.clone();
        blocking(app, move |app| crate::ops::quota::room(app, &r2, 0)).await?;
    }
    Ok(r)
}

/// The paths a files upload of files named `names` with `params` writes,
/// as the files format places it: `path` itself, or a directory (`path`
/// ending in `/`, or none) with each file's own name; and its link
/// ([`upload_link`]).
pub(crate) fn upload_paths<'a>(
    params: &Value,
    names: impl IntoIterator<Item = Option<&'a str>>,
) -> Vec<String> {
    let path = params.get("path").and_then(Value::as_str).unwrap_or("");
    let path = path.trim_start_matches('/');
    let mut out: Vec<String> = names
        .into_iter()
        .map(|n| {
            let n = n.unwrap_or("");
            let n = n.rsplit('/').next().unwrap_or(n);
            if path.is_empty() || path.ends_with('/') {
                format!("{path}{n}")
            } else {
                path.to_string()
            }
        })
        .collect();
    out.extend(upload_link(params).map(String::from));
    out
}

/// Where a files upload's `link` puts its link, if it asks for one.
pub(crate) fn upload_link(params: &Value) -> Option<&str> {
    let link = params.get("link").and_then(Value::as_str)?;
    Some(link.trim().trim_matches('/')).filter(|l| !l.is_empty())
}

/// [`upload`] to `r`, as [`upload_to`] found it.
pub(crate) async fn upload_into(
    app: Arc<App>,
    c: Caller,
    r: RepoInfo,
    req: Request,
) -> Result<Json<Value>> {
    let dry = dry_run::asked(req.uri().query());
    let (files, mut params) = match upload_files(&app, &c, &r, req).await {
        Ok(x) => x,
        Err(e) if dry && !dry_run::of_rights(&e) => {
            return Ok(Json(dry_run::refused(&r.name, &r.format, &e)));
        }
        Err(e) => return Err(e),
    };
    // Lane s (P11a): a dry run, asked in the query or the form.
    if dry_run::take(&mut params) || dry {
        let app2 = app.clone();
        return blocking(&app, move |app| {
            let ran = app
                .engine
                .check_upload(&r, &params)
                .map_err(Error::from)
                .and_then(|()| {
                    let f = app.engine.format(&r.format)?.clone();
                    let edits: pkgpod_proto::host::Edits<'_> =
                        Box::new(move |cx, e| f.ingest_batch(cx, &files, &params, e));
                    crate::protocols::write::dry_run(&app2, &r, &c, None, edits)
                        .map_err(Error::from)
                });
            Ok(Json(dry_run::answer(app, &r, ran)))
        })
        .await;
    }
    // The files of one request are one upload: a source package comes
    // with its parts, and several packages make one version, of the
    // repository found above, not one made again under its name since,
    // written as every request's write ([`crate::protocols::writer`]).
    let app2 = app.clone();
    blocking(&app, move |app| {
        app.engine.check_upload(&r, &params)?;
        let f = app.engine.format(&r.format)?.clone();
        let w = crate::protocols::writer(&app2, &r, &c, None);
        let out = w.change(
            "upload",
            Box::new(move |cx, e| f.ingest_batch(cx, &files, &params, e)),
        )?;
        let mut one = json!({
            "summary": out.summary,
            "version": out.version.as_ref().map(|v| v.seq),
            "warnings": out.warnings,
        });
        if let Some(said) = pkgpod_proto::reply::held_text(&r.name, &out) {
            one["held"] = json!(out.held);
            one["message"] = json!(said);
        }
        Ok(Json(json!([one])))
    })
    .await
}

/// The files of an upload to `r` by `c` (a raw body, its params in the
/// query, or a multipart form, its other fields params too), in `r`'s
/// store, and its params: where a token writes `r` only under some
/// paths, those it names checked; its sums and conditions checked.
pub(crate) async fn upload_files(
    app: &App,
    c: &Caller,
    r: &RepoInfo,
    req: Request,
) -> Result<(Vec<Upload>, Value)> {
    let mut params = crate::serving::query_params(req.uri().query().unwrap_or(""));
    // Its sums and conditions are checked once its files are in
    // ([`crate::serving::upload`]).
    let headers = req.headers().clone();
    let multipart = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("multipart/form-data"));
    // A token that writes `r` only under some paths: where a raw body
    // goes is known before it is read, and so is a form's `path` and
    // `link` sent in the query (the form's own fields only add to them);
    // the rest is checked once the form is read.
    let fence = c.fence(&r.name);
    if let Some(f) = &fence {
        if multipart {
            let path = params.get("path").and_then(Value::as_str);
            f.check([path, upload_link(&params)].into_iter().flatten())?;
        } else {
            let name = params.get("filename").and_then(Value::as_str);
            f.check(upload_paths(&params, [name]).iter().map(String::as_str))?;
        }
    }
    let mut files = Vec::new();
    if multipart {
        let mut m = Multipart::from_request(req, &())
            .await
            .map_err(|e| Error::Invalid(e.to_string()))?;
        // The text fields together are bounded like one: repeated or
        // under many names, they are all kept.
        let mut text_len = 0;
        while let Some(field) = m
            .next_field()
            .await
            .map_err(|e| Error::Invalid(e.to_string()))?
        {
            let name = field.name().unwrap_or("").to_string();
            if let Some(fname) = field.file_name().map(String::from) {
                if fname.is_empty() {
                    continue;
                }
                let (sha, size) =
                    crate::serving::stream_to_store(r.store(), field, crate::serving::MAX_UPLOAD)
                        .await?;
                files.push(Upload {
                    sha256: sha,
                    size,
                    filename: Some(fname),
                });
            } else {
                let text = crate::serving::field_capped(field, crate::serving::MAX_FIELD).await?;
                text_len += text.len();
                if text_len > crate::serving::MAX_FIELD {
                    return Err(Error::Invalid(format!(
                        "the form's text fields are larger than {} bytes together",
                        crate::serving::MAX_FIELD
                    )));
                }
                let text = String::from_utf8_lossy(&text).into_owned();
                if !text.is_empty() {
                    // Repeated fields (checked boxes) make a list.
                    let joined = match params.get(&name).and_then(Value::as_str) {
                        Some(prev) => format!("{prev},{text}"),
                        None => text,
                    };
                    params[name] = Value::String(joined);
                }
            }
        }
    } else {
        let (sha, size) =
            crate::serving::body_to_store(r.store(), req.into_body(), crate::serving::MAX_UPLOAD)
                .await?;
        files.push(Upload {
            sha256: sha,
            size,
            filename: params
                .get("filename")
                .and_then(Value::as_str)
                .map(String::from),
        });
    }
    if files.is_empty() {
        return Err(Error::Invalid("no file in the upload".into()));
    }
    if let Some(f) = &fence {
        let names = files.iter().map(|u| u.filename.as_deref());
        f.check(upload_paths(&params, names).iter().map(String::as_str))?;
    }
    use crate::serving::upload;
    let want = upload::sums(&headers, &mut params)?;
    let got: Vec<_> = files.iter().map(|f| f.sha256).collect();
    upload::check_sums(want.as_deref(), &got)?;
    upload::conditions(&headers, app.registry.tree(&r.format).plain, &mut params)?;
    Ok((files, params))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabelReq {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) version: Option<String>,
    #[serde(default)]
    pub(crate) note: String,
    #[serde(default)]
    pub(crate) force: bool,
    /// Follows the current version at each commit.
    #[serde(default)]
    pub(crate) rolling: bool,
}

pub(crate) async fn label(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(req): Json<LabelReq>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Write)?;
        let seq = match &req.version {
            Some(v) => Some(app.engine.resolve(&repo, v)?.seq),
            None => None,
        };
        let kind = if req.rolling {
            pkgpod_engine::LabelKind::Rolling
        } else {
            pkgpod_engine::LabelKind::Pinned
        };
        let how = pkgpod_engine::LabelSet {
            version: seq,
            note: &req.note,
            force: req.force,
            kind,
        };
        let (mut v, changed) = app.engine.set_label(&repo, &req.name, &how, c.name())?;
        // A forced move onto the version it names already: no row.
        if changed {
            let rolling = if req.rolling { " (rolling)" } else { "" };
            app.auth.audit(
                c.name(),
                "label",
                &repo,
                &format!("{} -> {}{rolling}", req.name, v.seq),
            );
        }
        shown_version(app, &c, &mut v);
        Ok(Json(json!(v)))
    })
    .await
}

/// Removes a label. One a group pins is refused, naming the pinning
/// groups the caller may read and counting the others: a writer of the
/// member is not told of a group it has no role on.
pub(crate) async fn unlabel(
    State(app): St,
    Who(c): Who,
    Path((repo, l)): Path<(String, String)>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Write)?;
        let sees = |g: &str| {
            app.served(g)
                .is_ok_and(|s| crate::serving::role(app, &c, &s.repo).is_some())
        };
        let named = app.engine.labels(&repo)?.into_iter().find(|x| x.name == l);
        app.engine.unlabel_shown(&repo, &l, &sees)?;
        app.auth.audit(c.name(), "unlabel", &repo, &l);
        let version = named.map(|x| x.version);
        let told = json!({"label": l, "version": version, "actor": c.name()});
        crate::ops::webhooks::emit_or_log(app, "unlabel", &repo, told);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(crate) async fn grants(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        if repo == "*" {
            app.require_admin(&c)?;
        } else {
            app.repo_for(&c, &repo, Role::Admin)?;
        }
        let mut v = json!(app.auth.grants(Some(&repo))?);
        // Lane d (P10b): whether each admin grant may destroy.
        for g in v.as_array_mut().into_iter().flatten() {
            if g["role"] == "admin" {
                let subject = g["subject"].as_str().unwrap_or_default().to_string();
                g["destroy"] = json!(crate::destroy::grant_destroys(app, &repo, &subject)?);
            }
        }
        Ok(Json(v))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantReq {
    pub(crate) subject: String,
    pub(crate) role: String,
    /// Lane d (P10b): of an admin grant, whether it may destroy
    /// (default: as its maker may).
    #[serde(default)]
    pub(crate) destroy: Option<bool>,
}

pub(crate) async fn grant(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(req): Json<GrantReq>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        if repo == "*" {
            app.require_admin(&c)?;
        } else {
            app.repo_for(&c, &repo, Role::Admin)?;
        }
        let role = Role::parse(&req.role)?;
        // An admin grant may destroy (unless destroy: false), and only
        // one who may destroy there gives that: one who may not is
        // refused, never given a grant quietly without it.
        let may = match repo.as_str() {
            "*" => c.is_admin() && crate::destroy::may_server(&c).is_ok(),
            r => app.auth.may_destroy(&c, r),
        };
        let destroy = role == Role::Admin && req.destroy != Some(false);
        if destroy && !may {
            let r = (repo != "*").then_some(repo.as_str());
            return Err(match (req.destroy, crate::destroy::refused(&c, r)) {
                (None, Error::DestroyRequired(why)) => Error::DestroyRequired(format!(
                    "an admin grant may do what cannot be undone, and {why}; or give it \
                     without that (pkgpod grant set ... --no-destroy, destroy: false)"
                )),
                (_, e) => e,
            });
        }
        app.auth.grant_with(&repo, &req.subject, role, destroy)?;
        let without = if role == Role::Admin && !destroy {
            " (may not destroy)"
        } else {
            ""
        };
        app.auth.audit(
            c.name(),
            "grant",
            &repo,
            &format!("{} {}{without}", req.subject, req.role),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(crate) async fn revoke(
    State(app): St,
    Who(c): Who,
    Path((repo, subject)): Path<(String, String)>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        if repo == "*" {
            app.require_admin(&c)?;
        } else {
            app.repo_for(&c, &repo, Role::Admin)?;
        }
        app.auth.revoke(&repo, &subject)?;
        app.auth.audit(c.name(), "revoke", &repo, &subject);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(crate) async fn repo_key(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Response> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let key = Some(r.setting_str("key")).filter(|k| !k.is_empty());
        // As its key.asc: both keys during a rotation of its key.
        let pk = app.keys.public_keys(key)?;
        Ok(([(header::CONTENT_TYPE, "application/pgp-keys")], pk).into_response())
    })
    .await
}

// ---- people ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasswordReq {
    /// The current password; left out (or empty) by one who has none
    /// (who signs in elsewhere), from a console session.
    #[serde(default)]
    pub(crate) old: String,
    pub(crate) new: String,
    /// Delete every token of the user too (left out: they are kept).
    #[serde(default)]
    pub(crate) revoke_tokens: bool,
    /// Lane p (P10e): one current second step of one who has no
    /// password and signs in in two steps, setting a first one: a code
    /// (the authenticator app's, or a recovery code)...
    #[serde(default)]
    pub(crate) code: String,
    /// ... or a security key's answer to the session's challenge
    /// (`POST /api/v1/me/keys/challenge`).
    #[serde(default)]
    pub(crate) key: Option<two_step::Assertion>,
}

/// The current password of user `name`, as a change of a signed-in
/// person's asks it (their password's, lane a (P10e): their directory
/// entry's linking, which takes it away): a password login's check
/// from `addr`, counted and locked as one is
/// ([`crate::auth::lockout`]). Refused 403 when wrong (once the wait
/// its failures ask for has passed), 429 when locked.
pub(crate) async fn current_password(
    app: &Arc<App>,
    name: &str,
    old: &str,
    addr: &str,
) -> Result<()> {
    use crate::auth::lockout::Refused;
    let (n2, old, addr) = (name.to_string(), old.to_string(), addr.to_string());
    let checked = blocking(app, move |app| {
        Ok(app.auth.sign_in(&n2, &old, "api", &addr))
    })
    .await?;
    match checked {
        Ok((x, _)) if x.scope.is_none() => Ok(()),
        Err(r @ Refused::Locked(_)) => Err(r.into()),
        Err(Refused::Wrong(d)) => {
            tokio::time::sleep(d).await;
            Err(Error::Forbidden("the current password is wrong".into()))
        }
        Ok(_) | Err(Refused::SecondFactor | Refused::Enroll) => {
            Err(Error::Forbidden("the current password is wrong".into()))
        }
    }
}

pub(crate) async fn my_password(
    State(app): St,
    Who(c): Who,
    ClientAddr(addr): ClientAddr,
    headers: axum::http::HeaderMap,
    Json(mut req): Json<PasswordReq>,
) -> Result<StatusCode> {
    let user = app.require_user(&c)?.clone();
    let name = user.name.clone();
    let me = user.clone();
    let (has, two_step, enrol, ldap) = blocking(&app, move |app| {
        let two_step = app.auth.two_step_on(user.id)?;
        Ok((
            app.auth.has_password(user.id)?,
            two_step,
            !two_step && app.auth.policy_covers(&user)?,
            crate::auth::ldap::method(&app.auth, &user) == "ldap",
        ))
    })
    .await?;
    // A directory's user keeps its password there: one set here would
    // sign in without the directory from then on.
    if ldap {
        return Err(Error::Forbidden(
            "this account's password is its directory's (LDAP): change it there".into(),
        ));
    }
    // A token and the password are not the second step: a user who
    // signs in in two steps changes it from a session that took both.
    if two_step && c.scope.is_some() {
        return Err(Error::Forbidden(
            "this account uses two-step sign-in: change its password in the console".into(),
        ));
    }
    // Nor of one the server's two_factor sends to turn it on first: its
    // password signs in nowhere but the console's enrolment (lane x,
    // P10d).
    if enrol && c.scope.is_some() {
        return Err(Error::Forbidden(
            "this server asks this account to turn on two-step sign-in: \
             do it in the console first, then change its password there"
                .into(),
        ));
    }
    if !has && c.scope.is_none() && req.old.is_empty() {
        // One who has no password (who signs in elsewhere) sets one
        // from a session. Lane p (P10e): one who signs in in two steps
        // gives one of them first, as for a change of their steps: a
        // session alone (one stolen too) sets no password.
        if two_step {
            let sid = cookie(&headers, session_cookie(&app, &headers)).unwrap_or_default();
            let step = two_step::StepReq {
                code: std::mem::take(&mut req.code),
                key: req.key.take(),
            };
            let addr = addr.clone();
            let checked = blocking(&app, move |app| {
                app.step_for_change(&me, &sid, &step, &addr)
            })
            .await;
            if let Err(e) = checked {
                return Err(crate::auth::lockout::after_delay(e).await);
            }
        }
    } else {
        // The session took its second step already, so none is asked.
        current_password(&app, &name, &req.old, &addr).await?;
    }
    blocking(&app, move |app| {
        let n = app.auth.set_password(&name, &req.new, req.revoke_tokens)?;
        app.auth.audit(&name, "password", &name, &tokens_gone(n));
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// An audit row's detail of a password change that deleted `n` tokens.
fn tokens_gone(n: usize) -> String {
    match n {
        0 => String::new(),
        1 => "1 token deleted".into(),
        n => format!("{n} tokens deleted"),
    }
}

pub(crate) async fn users(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    Ok(Json(json!(app.auth.users()?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserReq {
    pub(crate) name: String,
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) admin: bool,
}

pub(crate) async fn user_create(
    State(app): St,
    Who(c): Who,
    Json(req): Json<UserReq>,
) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let u = app.auth.create_user(&req.name, &req.password, req.admin)?;
        app.auth.audit(
            c.name(),
            "user create",
            &u.name,
            if u.admin { "admin" } else { "" },
        );
        Ok((StatusCode::CREATED, Json(json!(u))))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserPatch {
    #[serde(default)]
    pub(crate) password: Option<String>,
    #[serde(default)]
    pub(crate) admin: Option<bool>,
    #[serde(default)]
    pub(crate) disabled: Option<bool>,
    /// With a password: keep the user's tokens (left out, they are
    /// deleted, as for a password reset by `pkgpod admin reset-password`).
    #[serde(default)]
    pub(crate) keep_tokens: bool,
}

pub(crate) async fn user_patch(
    State(app): St,
    Who(c): Who,
    Path(user): Path<String>,
    Json(req): Json<UserPatch>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    if req.keep_tokens && req.password.is_none() {
        return Err(Error::field(
            "keep_tokens",
            "keep_tokens goes with a password",
        ));
    }
    blocking(&app, move |app| {
        let mut gone = 0;
        if let Some(p) = &req.password {
            gone = app.auth.set_password(&user, p, !req.keep_tokens)?;
        }
        // Made a server admin: its admin tokens that name no repository
        // go ([`crate::auth::Auth::set_flags`]).
        let (u, admin_gone, unlinked) = app.auth.set_flags(&user, req.admin, req.disabled)?;
        let mut detail = tokens_gone(gone);
        if admin_gone > 0 {
            let s = if admin_gone == 1 { "" } else { "s" };
            let made = format!(
                "made a server admin: {admin_gone} admin token{s} naming no repository deleted"
            );
            detail = if detail.is_empty() {
                made
            } else {
                format!("{detail}; {made}")
            };
        }
        // Lane y (P10d): let back in, its linked accounts went.
        if unlinked > 0 {
            let s = if unlinked == 1 { "" } else { "s" };
            let let_in = format!("let back in: {unlinked} linked account{s} unlinked");
            detail = if detail.is_empty() {
                let_in
            } else {
                format!("{detail}; {let_in}")
            };
        }
        app.auth.audit(c.name(), "user change", &user, &detail);
        let mut v = json!(u);
        v["tokens_deleted"] = json!(gone + admin_gone);
        v["identities_unlinked"] = json!(unlinked);
        // Lane p (P10e): able to sign in, and no way to (let back in
        // with no password: its links went): said, not refused.
        v["no_way_in"] = json!(app.auth.no_way_in(u.id)?);
        Ok(Json(v))
    })
    .await
}

pub(crate) async fn user_delete(
    State(app): St,
    Who(c): Who,
    Path(user): Path<String>,
    Query(q): Query<crate::destroy::ConfirmQ>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        // Lane s (P10c): the right to destroy, then the last admin, both
        // refused before what goes is told: no confirm id is given for
        // a delete that cannot be done.
        crate::destroy::may_server(&c)?;
        let u = app.auth.user(&user)?;
        if u.admin && !u.disabled {
            app.auth.keep_an_admin(&u)?;
        }
        // Lane d (P10b): what goes with the user, asked first.
        let call = crate::destroy::call("DELETE", &format!("/api/v1/users/{user}"), &Value::Null);
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.id(),
            || crate::destroy::user_loss(app, &user).map(Some),
            || crate::destroy::may_server(&c),
        )?;
        app.auth.delete_user(&user)?;
        app.auth.audit(c.name(), "user delete", &user, "");
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[derive(Deserialize, Default)]
pub(crate) struct AllQ {
    #[serde(default)]
    pub(crate) all: Option<String>,
}

/// Whether the caller acts with all its user's rights: a password, a
/// session, or a token limited to nothing. Only such a caller manages its
/// user's tokens.
fn unlimited(app: &App, c: &Caller) -> Result<()> {
    app.require_user(c)?;
    match &c.scope {
        Some(s) if !s.repos.is_empty() || s.role < Role::Write || s.exchanged => {
            Err(Error::Forbidden(
                "a limited token manages no tokens: use a password or an unlimited token".into(),
            ))
        }
        _ => Ok(()),
    }
}

pub(crate) async fn tokens(
    State(app): St,
    Who(c): Who,
    Query(q): Query<AllQ>,
) -> Result<Json<Value>> {
    let u = app.require_user(&c)?;
    unlimited(&app, &c)?;
    if q.all.is_some() {
        app.require_admin(&c)?;
        return Ok(Json(json!(app.auth.tokens(None)?)));
    }
    Ok(Json(json!(app.auth.tokens(Some(&u.name))?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenReq {
    pub(crate) name: String,
    /// Repositories, each whole (`repo`) or by path prefixes
    /// (`repo:prefix/`); none: all the user's.
    #[serde(default)]
    pub(crate) repos: Vec<String>,
    /// The most it may do: read (the default), write, or admin, asked
    /// for: its user's admin where the user is one, and a server admin
    /// only of a server admin's that names no repository.
    #[serde(default)]
    pub(crate) role: Role,
    #[serde(default)]
    pub(crate) expires_days: Option<i64>,
    /// Made by `pkgpod login`.
    #[serde(default)]
    pub(crate) login: bool,
}

pub(crate) async fn token_create(
    State(app): St,
    Who(c): Who,
    Json(req): Json<TokenReq>,
) -> Result<(StatusCode, Json<Value>)> {
    let (token, info) = blocking(&app, move |app| app.make_token(&c, c.name(), req)).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"token": token, "info": info})),
    ))
}

impl App {
    /// Makes the token `req` asks `c` for, of `c`'s user, with an audit
    /// row by `actor`: returns it (shown once) and its record. A token
    /// makes none that does more or lasts longer than itself.
    pub(crate) fn make_token(
        &self,
        c: &Caller,
        actor: &str,
        req: TokenReq,
    ) -> Result<(String, crate::auth::TokenInfo)> {
        self.make_token_with(c, actor, req, token_kinds::Extra::default())
    }

    /// [`App::make_token`], of a master token or of one that may
    /// destroy if `extra` says so ([`token_kinds`]).
    pub(crate) fn make_token_with(
        &self,
        c: &Caller,
        actor: &str,
        mut req: TokenReq,
        extra: token_kinds::Extra,
    ) -> Result<(String, crate::auth::TokenInfo)> {
        let u = self.require_user(c)?.clone();
        extra.check(self, c, &req)?;
        // Each entry as it is kept, once: `repo`, or `repo:prefix/`. A
        // blank one is a mistake, not "every repository".
        let mut repos: Vec<String> = Vec::new();
        for r in &req.repos {
            if r.trim().is_empty() {
                return Err(Error::field(
                    "repos",
                    "an empty entry: name a repository, or repo:prefix/",
                ));
            }
            let e = crate::auth::scope_entry(r)?;
            if !repos.contains(&e) {
                repos.push(e);
            }
        }
        req.repos = repos;
        // A token cannot do more than the one that made it, nor last
        // longer: its entries are some of the maker's, or narrower
        // (a repository's prefix, a longer prefix).
        if let Some(s) = &c.scope {
            if s.exchanged {
                return Err(Error::Forbidden(
                    "a token a trust rule gave makes no token: it would outlast the rule".into(),
                ));
            }
            if req.role > s.role {
                return Err(Error::Forbidden(format!(
                    "a token of role {} cannot make one of role {}",
                    s.role.as_str(),
                    req.role.as_str()
                )));
            }
            if !s.repos.is_empty()
                && (req.repos.is_empty()
                    || req
                        .repos
                        .iter()
                        .any(|r| !crate::auth::entry_within(r, &s.repos)))
            {
                return Err(Error::Forbidden(
                    "a token cannot make one for other repositories".into(),
                ));
            }
        }
        // A login token (`pkgpod login`) is the caller's own, made as it
        // logs in: with its password or a console session, never by
        // another token (which would make itself one that lasts 90 days
        // more). It lasts 90 days at most and by default; its kind tells
        // it apart in the list.
        if req.login && c.scope.is_some() {
            return Err(Error::Forbidden(
                "a login token is made with a password or a session, not with a token".into(),
            ));
        }
        // A login token that may destroy lasts a day ([`token_kinds`]).
        let login_days = if extra.destroy {
            token_kinds::DESTROY_LOGIN_DAYS
        } else {
            crate::auth::LOGIN_DAYS
        };
        let most = if req.login {
            login_days
        } else {
            pkgpod_engine::settings::DAYS
        };
        // Left out, the token never expires (a login token: 90 days). A
        // number counts days: 0 or less is a mistake, not "never" (it
        // was read as that).
        if let Some(d) = req.expires_days
            && !(1..=most).contains(&d)
        {
            let left_out = if req.login {
                login_days.to_string()
            } else {
                "never".into()
            };
            return Err(Error::field(
                "expires_days",
                format!("expires_days {d}: 1 to {most} (left out: {left_out})"),
            ));
        }
        let expires_days = req.expires_days.or(req.login.then_some(login_days));
        // A repository there is not would make a token for nothing; one
        // the user may not read is answered alike.
        for r in &req.repos {
            self.repo_for(c, crate::auth::entry_repo(r), Role::Read)?;
        }
        let mut expires = expires_days.map(|d| pkgpod_base::now() + d * 86400);
        if let Some(until) = c.scope.as_ref().and_then(|s| s.expires) {
            expires = Some(expires.map_or(until, |e| e.min(until)));
        }
        let kind = if req.login {
            TokenKind::Login
        } else if extra.master {
            TokenKind::Master
        } else {
            TokenKind::User
        };
        let (token, info) = self.auth.create_token_with(
            &u.name,
            &req.name,
            &req.repos,
            req.role,
            expires,
            kind,
            extra.destroy,
        )?;
        self.auth
            .audit(actor, "token create", &u.name, &extra.detail(&req.name));
        Ok((token, info))
    }

    /// A token for user `user` made on the server's host (`pkgpod admin
    /// token`), by whoever runs the server's commands there: as the
    /// user would make it with its password (`App::make_token`), of
    /// role admin with `admin`, which only a server admin's may be, else
    /// write at most; `repos` and `expires_days` as the API takes them.
    /// Lane s (P10c): with `destroy`, of role admin only, it may do what
    /// cannot be undone as its user may (in `repos` alone, where they
    /// are named), and lasts a day unless `expires_days` says otherwise.
    /// Its audit row's actor is `host`. Returns it (shown once) and its
    /// record.
    pub fn host_token(
        &self,
        user: &str,
        admin: bool,
        repos: Vec<String>,
        expires_days: Option<i64>,
        name: &str,
        destroy: bool,
    ) -> Result<(String, crate::auth::TokenInfo)> {
        let u = self.auth.user(user)?;
        if u.disabled {
            return Err(Error::Invalid(format!(
                "{user} is disabled: its tokens would not work (pkgpod user set {user} --disabled false)"
            )));
        }
        if admin && !u.admin {
            return Err(Error::Forbidden(format!(
                "{user} is no server admin: --admin makes a server admin's token only"
            )));
        }
        // What cannot be undone is a repository admin's or a server
        // admin's: a token that writes at most never does it.
        if destroy && !admin {
            return Err(Error::Invalid(
                "--destroy goes with --admin: a token that writes at most does nothing that \
                 cannot be undone"
                    .into(),
            ));
        }
        let c = Caller {
            user: Some(u),
            scope: None,
        };
        let req = TokenReq {
            name: name.to_string(),
            repos,
            role: if admin { Role::Admin } else { Role::Write },
            expires_days: expires_days.or(destroy.then_some(token_kinds::DESTROY_LOGIN_DAYS)),
            login: false,
        };
        let extra = token_kinds::Extra {
            master: false,
            destroy,
        };
        self.make_token_with(&c, "host", req, extra)
    }
}

// ---- host pages ----

/// Every host the repositories' addresses name, with its page.
pub(crate) async fn hosts(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    Ok(Json(json!(
        blocking(&app, move |_| crate::serving::hosts::list(&app2)).await?
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostReq {
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) header: Option<String>,
    #[serde(default)]
    pub(crate) footer: Option<String>,
}

/// Sets a host's page: its title and the Markdown above and below its
/// repositories (what is left out stays).
pub(crate) async fn host_put(
    State(app): St,
    Who(c): Who,
    Path(host): Path<String>,
    Json(req): Json<HostReq>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let (app2, who) = (app.clone(), c.name().to_string());
    let p = blocking(&app, move |_| {
        crate::serving::hosts::put(&app2, &host, req.title, req.header, req.footer, &who)
    })
    .await?;
    app.auth.audit(c.name(), "host page", &p.host, "");
    Ok(Json(json!(p)))
}

pub(crate) async fn host_delete(
    State(app): St,
    Who(c): Who,
    Path(host): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    let (app2, h2) = (app.clone(), host.clone());
    blocking(&app, move |_| crate::serving::hosts::remove(&app2, &h2)).await?;
    app.auth.audit(c.name(), "host page remove", &host, "");
    Ok(StatusCode::NO_CONTENT)
}

// ---- webhooks ----

pub(crate) async fn webhooks(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    Ok(Json(json!(
        blocking(&app, move |_| crate::ops::webhooks::hooks(&app2)).await?
    )))
}

/// Adds a webhook, or changes the one of the same name.
pub(crate) async fn webhook_put(
    State(app): St,
    Who(c): Who,
    Json(h): Json<crate::ops::webhooks::Hook>,
) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    let h = blocking(&app, move |_| crate::ops::webhooks::put_hook(&app2, h)).await?;
    app.auth.audit(
        c.name(),
        "webhook",
        &h.name,
        &format!("{} {} on {}", h.kind, h.url, h.events.join(",")),
    );
    Ok((StatusCode::CREATED, Json(json!(h))))
}

pub(crate) async fn webhook_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    let (app2, n2) = (app.clone(), name.clone());
    blocking(&app, move |_| crate::ops::webhooks::remove_hook(&app2, &n2)).await?;
    app.auth.audit(c.name(), "webhook remove", &name, "");
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn webhook_deliveries(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    Ok(Json(json!(
        blocking(&app, move |_| crate::ops::webhooks::deliveries(
            &app2, &name, 50
        ))
        .await?
    )))
}

/// A ping delivery, sent with the next round (within a second).
pub(crate) async fn webhook_ping(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    let id = blocking(&app, move |_| crate::ops::webhooks::ping(&app2, &name)).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"delivery": id}))))
}

pub(crate) async fn webhook_retry(
    State(app): St,
    Who(c): Who,
    Path((name, id)): Path<(String, i64)>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    blocking(&app, move |_| crate::ops::webhooks::retry(&app2, &name, id)).await?;
    Ok(StatusCode::ACCEPTED)
}

// ---- trusted publishing ----

/// Whether the caller admins every one of these repositories.
pub(crate) fn admins_all(app: &App, c: &Caller, repos: &[String]) -> bool {
    !repos.is_empty()
        && repos.iter().all(|r| {
            app.engine
                .repo(r)
                .is_ok_and(|i| crate::serving::role(app, c, &i) == Some(Role::Admin))
        })
}

/// Who may make, change or remove a trust rule: server admins any; a
/// repository's admins one without a user, of GitHub's issuer, for
/// repositories they admin (as it is and as sent). A token a rule gave
/// changes none.
fn may_manage_rule(
    app: &App,
    c: &Caller,
    stored: Option<&crate::auth::oidc::Rule>,
    sent: Option<&crate::auth::oidc::Rule>,
) -> Result<()> {
    if c.scope.as_ref().is_some_and(|s| s.exchanged) {
        return Err(Error::Forbidden(
            "a token a trust rule gave changes no trust rule".into(),
        ));
    }
    if c.is_admin() {
        return Ok(());
    }
    app.require_user(c)?;
    if let Some(s) = stored {
        if !s.user.is_empty() {
            return Err(Error::Forbidden(format!(
                "trust rule {}: its tokens act as a user; server admins change it",
                s.name
            )));
        }
        if !admins_all(app, c, &s.repos) {
            return Err(Error::Forbidden(format!(
                "trust rule {}: it is for repositories you do not admin",
                s.name
            )));
        }
    }
    if let Some(r) = sent {
        if !r.user.trim().is_empty() {
            return Err(Error::Forbidden(
                "a rule whose tokens act as a user is for server admins; leave the user out: \
                 its tokens then write to its repositories only"
                    .into(),
            ));
        }
        if r.issuer.trim().trim_end_matches('/') != crate::auth::oidc::GITHUB {
            return Err(Error::Forbidden(
                "rules for other issuers than GitHub Actions' are for server admins".into(),
            ));
        }
        if !admins_all(app, c, &r.repos) {
            return Err(Error::Forbidden(
                "a rule is for repositories you admin".into(),
            ));
        }
    }
    Ok(())
}

/// Of trust rule `r`'s repositories, those caller `c` may read, in the
/// rule's order, and how many others it names: a server admin is shown
/// all, anyone else no repository they may not read, as a group's
/// members are shown ([`crate::serving::group::shown_of`]).
pub(crate) fn rule_repos(
    app: &App,
    c: &Caller,
    r: &crate::auth::oidc::Rule,
) -> (Vec<String>, usize) {
    let shown: Vec<String> = r
        .repos
        .iter()
        .filter(|x| {
            c.is_admin()
                || app
                    .engine
                    .repo(x)
                    .is_ok_and(|i| crate::serving::role(app, c, &i).is_some())
        })
        .cloned()
        .collect();
    let hidden = r.repos.len() - shown.len();
    (shown, hidden)
}

/// Trust rules: all for server admins; for others, those naming a
/// repository they admin, each with the repositories they may read
/// alone, the others counted in `hidden.repos` ([`rule_repos`]).
pub(crate) async fn trust_rules(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let all = crate::auth::oidc::rules(app)?;
        if !c.is_admin() {
            app.require_user(&c)?;
        }
        let shown: Vec<Value> = all
            .into_iter()
            .filter(|r| {
                c.is_admin()
                    || r.repos
                        .iter()
                        .any(|x| admins_all(app, &c, std::slice::from_ref(x)))
            })
            .map(|r| {
                let (repos, hidden) = rule_repos(app, &c, &r);
                let mut v = json!(r);
                v["repos"] = json!(repos);
                v["hidden"] = json!({ "repos": hidden });
                v
            })
            .collect();
        Ok(Json(json!(shown)))
    })
    .await
}

/// Adds a trust rule, or replaces the one of the same name.
pub(crate) async fn trust_put(
    State(app): St,
    who: Who,
    Json(rule): Json<crate::auth::oidc::Rule>,
) -> Result<(StatusCode, Json<Value>)> {
    trust_save(app, who, rule, false).await
}

/// Adds a trust rule, or with `create_only` refuses one of a name there
/// is, once the caller may make such a rule (no name is confirmed to
/// one who may not).
pub(crate) async fn trust_save(
    app: Arc<App>,
    Who(c): Who,
    rule: crate::auth::oidc::Rule,
    create_only: bool,
) -> Result<(StatusCode, Json<Value>)> {
    let app2 = app.clone();
    let c2 = c.clone();
    let r = blocking(&app, move |_| {
        // The repositories the caller admins are those the rule names.
        let _held = app2.hold_names();
        let stored = crate::auth::oidc::rules(&app2)?
            .into_iter()
            .find(|x| x.name == rule.name.trim());
        if create_only {
            may_manage_rule(&app2, &c2, None, Some(&rule))?;
            if stored.is_some() {
                return Err(Error::Conflict(format!(
                    "there is a trust rule {:?}: change it on the Server page, or pick another name",
                    rule.name.trim()
                )));
            }
        } else {
            may_manage_rule(&app2, &c2, stored.as_ref(), Some(&rule))?;
        }
        crate::auth::oidc::put_rule(&app2, rule)
    })
    .await?;
    app.auth.audit(
        c.name(),
        "trust rule",
        &r.name,
        &format!(
            "{} -> {} on {}",
            r.claims
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" "),
            r.user,
            r.repos.join(",")
        ),
    );
    Ok((StatusCode::CREATED, Json(json!(r))))
}

pub(crate) async fn trust_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    let (app2, n2, c2) = (app.clone(), name.clone(), c.clone());
    blocking(&app, move |_| {
        let _held = app2.hold_names();
        let stored = crate::auth::oidc::rules(&app2)?
            .into_iter()
            .find(|x| x.name == n2);
        match &stored {
            Some(s) => may_manage_rule(&app2, &c2, Some(s), None)?,
            None if !c2.is_admin() => app2.require_user(&c2).map(|_| ())?,
            None => {}
        }
        crate::auth::oidc::remove_rule(&app2, &n2)
    })
    .await?;
    app.auth.audit(c.name(), "trust rule remove", &name, "");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OidcReq {
    /// The CI's OIDC token.
    token: String,
    /// The rule to use when several match.
    #[serde(default)]
    rule: Option<String>,
}

/// A CI's OIDC token for a short-lived pkgpod token: no other
/// credential; the token is the proof. Its body is read before anyone
/// is known: whole within ten seconds and no larger than 64 KiB
/// ([`crate::ops::limit::small_body`]), else 408 or 413.
pub(crate) async fn oidc_token(State(app): St, req: Request) -> Response {
    let told = |st: StatusCode, words: &str| {
        crate::envelope::answer(st, crate::envelope::code_of(st), words, None, words)
    };
    let req = match crate::ops::limit::small_body(req, crate::ops::limit::TOKEN_BODY, told).await {
        Ok(req) => req,
        Err(r) => return *r,
    };
    let req = match Json::<OidcReq>::from_request(req, &()).await {
        Ok(Json(req)) => req,
        Err(e) => return e.into_response(),
    };
    match crate::auth::oidc::exchange(&app, &req.token, req.rule.as_deref()).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// What `POST /api/v1/login` takes: a user's name and password, the
/// second step's code (an authenticator app's or a recovery code) where
/// the user signs in in two steps, the token's name (`cli` left out) and
/// whether it is of role admin (else write).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginReq {
    user: String,
    password: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    admin: bool,
    // Lane c (P10b): a login token that may destroy, for a day.
    #[serde(default)]
    destroy: bool,
}

/// A login token for a user's password, and its second step's code if
/// the user signs in in two steps: what `pkgpod login` gets. Its body,
/// read before anyone is known, is as small and quick as the console's
/// login form ([`crate::ops::limit::small_body`]). A missing or wrong
/// code is a 401 `second_factor` (counted as wrong passwords are); a
/// user who must turn two-step sign-in on first is a 403
/// `second_factor_setup`.
pub(crate) async fn login(State(app): St, ClientAddr(addr): ClientAddr, req: Request) -> Response {
    let told = |st: StatusCode, words: &str| {
        crate::envelope::answer(st, crate::envelope::code_of(st), words, None, words)
    };
    let req = match crate::ops::limit::small_body(req, crate::ops::limit::LOGIN_BODY, told).await {
        Ok(req) => req,
        Err(r) => return *r,
    };
    let req = match Json::<LoginReq>::from_request(req, &()).await {
        Ok(Json(req)) => req,
        Err(e) => return e.into_response(),
    };
    match login_with(&app, req, addr).await {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err(e) => crate::auth::lockout::after_delay(e).await.into_response(),
    }
}

/// [`login`]'s work: the password, the second step, the token.
async fn login_with(app: &Arc<App>, req: LoginReq, addr: String) -> Result<Value> {
    use crate::auth::Step;
    use crate::auth::lockout::Refused;
    // Lane s (P10c): what cannot be undone is an admin's: a login token
    // that writes at most would never do it. Refused before the
    // password is read.
    if req.destroy && !req.admin {
        return Err(Error::field(
            "destroy",
            "destroy goes with admin: a login token that writes at most does nothing that \
             cannot be undone (pkgpod login -u USER --admin --destroy)",
        ));
    }
    let (name, pw, at) = (req.user.clone(), req.password.clone(), addr.clone());
    let (c, step) =
        blocking(app, move |app| Ok(app.auth.sign_in(&name, &pw, "api", &at))).await??;
    // A token makes no login token: a password does.
    let Some(user) = c.user.clone().filter(|_| c.scope.is_none()) else {
        return Err(Error::LoginFailed(Duration::ZERO));
    };
    let method = match step {
        Step::Done => "password",
        Step::Enroll => return Err(Error::SecondFactorSetup),
        Step::Second => {
            let Some(code) = req.code.filter(|c| !c.trim().is_empty()) else {
                return Err(Error::SecondFactor(Duration::ZERO));
            };
            let u = user.clone();
            blocking(app, move |app| Ok(app.second_step(&u, &code, "api", &addr)))
                .await?
                .map_err(|r| match r {
                    Refused::Wrong(d) => Error::SecondFactor(d),
                    r => r.into(),
                })?
        }
    };
    let treq = TokenReq {
        name: req
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| "cli".into()),
        repos: Vec::new(),
        role: if req.admin { Role::Admin } else { Role::Write },
        expires_days: None,
        login: true,
    };
    // Lane c (P10b): a login token that may destroy, for a day.
    let extra = token_kinds::Extra {
        destroy: req.destroy,
        ..Default::default()
    };
    let (token, info) = blocking(app, move |app| {
        app.auth
            .audit(&user.name, "login", &user.name, &format!("api, {method}"));
        app.make_token_with(&c, &user.name, treq, extra)
    })
    .await?;
    Ok(json!({"token": token, "info": info}))
}

pub(crate) async fn token_delete(
    State(app): St,
    Who(c): Who,
    Path(id): Path<i64>,
) -> Result<StatusCode> {
    let u = app.require_user(&c)?;
    unlimited(&app, &c)?;
    let owner = if c.is_admin() {
        None
    } else {
        Some(u.name.as_str())
    };
    // Audited by whose it was: an admin's delete of another's token too.
    let whose = app.auth.delete_token(id, owner)?;
    app.auth
        .audit(c.name(), "token delete", &whose, &id.to_string());
    Ok(StatusCode::NO_CONTENT)
}

// ---- server ----

pub(crate) async fn listeners(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v: Vec<Value> = crate::ops::listeners::list(&app.db)?
        .into_iter()
        .map(|l| {
            json!({
                "name": l.name, "addr": l.addr, "cert": l.cert, "key": l.key, "enabled": l.enabled,
                "running": app.listeners.is_running(&l.name),
                "starting": app.listeners.is_starting(&l.name),
                "error": app.listeners.error(&l.name),
            })
        })
        .collect();
    Ok(Json(json!(v)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListenerReq {
    pub(crate) addr: String,
    #[serde(default)]
    pub(crate) cert: String,
    #[serde(default)]
    pub(crate) key: String,
    #[serde(default = "yes")]
    pub(crate) enabled: bool,
}

fn yes() -> bool {
    true
}

/// The addresses binding `addr` may take: itself, or those a host name
/// resolves to (none if it does not: binding it fails then).
async fn addresses(addr: &str) -> Vec<std::net::SocketAddr> {
    match addr.parse() {
        Ok(a) => vec![a],
        Err(_) => tokio::net::lookup_host(addr)
            .await
            .map(Iterator::collect)
            .unwrap_or_default(),
    }
}

/// Whose address `addr` is, if another's: the management listener's or
/// another listener's. (One another program holds is found when the
/// listener binds it: a listener just moved off it may still be closing
/// its socket.)
async fn address_taken(app: &App, name: &str, addr: &str) -> Result<Option<String>> {
    let want = addresses(addr).await;
    let overlaps = |b: &[std::net::SocketAddr]| {
        want.iter()
            .any(|a| b.iter().any(|b| crate::ops::listeners::clash(*a, *b)))
    };
    if overlaps(&addresses(&app.cfg.listen).await) {
        return Ok(Some(format!("{addr} is the management listener's address")));
    }
    for l in crate::ops::listeners::list(&app.db)? {
        if l.name != name && l.enabled && overlaps(&addresses(&l.addr).await) {
            return Ok(Some(format!(
                "{addr} is the address of listener {}",
                l.name
            )));
        }
    }
    Ok(None)
}

pub(crate) async fn listener_set(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Json(req): Json<ListenerReq>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    if req.enabled
        && let Some(why) = address_taken(&app, &name, req.addr.trim()).await?
    {
        return Err(Error::Conflict(format!("{why}: choose another")));
    }
    crate::ops::listeners::set(
        &app.db,
        &crate::ops::listeners::Listener {
            name: name.clone(),
            addr: req.addr.clone(),
            cert: req.cert,
            key: req.key,
            enabled: req.enabled,
        },
    )?;
    crate::ops::listeners::reconcile(&app);
    app.auth.audit(c.name(), "listener", &name, &req.addr);
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn listener_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    crate::ops::listeners::remove(&app.db, &name)?;
    crate::ops::listeners::reconcile(&app);
    app.auth.audit(c.name(), "listener delete", &name, "");
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn keys(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    Ok(Json(json!(app.keys.list()?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyReq {
    /// The secret key, armored (gpg --export-secret-keys --armor).
    pub(crate) secret_key: String,
    #[serde(default)]
    pub(crate) passphrase: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct ReplaceQ {
    /// Replace a key of that name.
    #[serde(default)]
    pub(crate) replace: Option<String>,
    /// Lane d (P10b): the id the first call answered ([`crate::destroy`]).
    #[serde(default)]
    pub(crate) confirm: Option<String>,
}

#[derive(Deserialize, Default)]
pub(crate) struct ForceQ {
    /// Delete it although repositories sign with it.
    #[serde(default)]
    pub(crate) force: Option<String>,
    /// Lane d (P10b): the id the first call answered ([`crate::destroy`]).
    #[serde(default)]
    pub(crate) confirm: Option<String>,
}

/// Lane d (P10b): whether a rotation names key `name`.
fn in_rotation(app: &App, name: &str) -> Result<bool> {
    Ok(app
        .keys
        .rotations()?
        .iter()
        .any(|r| r.from == name || r.to == name))
}

/// Lane d (P10b): asks first where a key `name` there is would be
/// replaced (`replace`) by `c`'s call at `path` with `body`: the
/// repositories that sign with it.
fn key_replaced(
    app: &App,
    c: &Caller,
    name: &str,
    q: &ReplaceQ,
    path: &str,
    body: &Value,
) -> Result<()> {
    // None there, or one a rotation names (refused as it is).
    if !yes_to(&q.replace) || app.keys.get(name).is_err() || in_rotation(app, name)? {
        return Ok(());
    }
    let call = crate::destroy::call(
        if path.ends_with("/generate") {
            "POST"
        } else {
            "PUT"
        },
        path,
        body,
    );
    crate::destroy::confirmed_if(
        app,
        c,
        &call,
        q.confirm.as_deref(),
        || {
            let users = signing_with(app, name)?;
            Ok(Some(crate::destroy::key_loss("Replacing", name, &users)))
        },
        || crate::destroy::may_server(c),
    )
}

fn yes_to(v: &Option<String>) -> bool {
    matches!(v.as_deref(), Some("1" | "true" | "yes"))
}

pub(crate) async fn key_set(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Query(q): Query<ReplaceQ>,
    Json(req): Json<KeyReq>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let k = blocking(&app, move |app| {
        // Lane d (P10b).
        let at = format!("/api/v1/keys/{name}");
        let body = json!({"secret_key": req.secret_key, "replace": yes_to(&q.replace)});
        key_replaced(app, &c, &name, &q, &at, &body)?;
        let k = app.keys.import(
            &name,
            req.secret_key.as_bytes(),
            Some(req.passphrase.as_str()),
            yes_to(&q.replace),
        )?;
        app.auth
            .audit(c.name(), "key import", &name, &k.fingerprint);
        Ok(Json(json!(k)))
    })
    .await?;
    // What signs with a key replaced, or with the first key, signs anew.
    crate::jobs::republish::soon(&app);
    Ok(k)
}

/// The repositories that sign with key `name`: those naming it, and,
/// when it is the default, those that have a key setting, left empty,
/// and sign (neither `sign` nor a mirror's `resign` is false).
fn signing_with(app: &App, name: &str) -> Result<Vec<String>> {
    let default = app.keys.get(name)?.default;
    let off = |r: &RepoInfo, s: &str| r.settings.get(s) == Some(&Value::Bool(false));
    Ok(app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| match r.settings.get("key").and_then(Value::as_str) {
            Some(k) if k.trim() == name => true,
            Some(k) => default && k.trim().is_empty() && !off(r, "sign") && !off(r, "resign"),
            None => false,
        })
        .map(|r| r.name)
        .collect())
}

pub(crate) async fn key_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Query(q): Query<ForceQ>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        // Without it they could not publish, nor have a setting changed.
        let users = signing_with(app, &name)?;
        if !users.is_empty() && !yes_to(&q.force) {
            return Err(Error::Conflict(format!(
                "{} sign with key {name}: give them another first, or pass --force",
                users.join(", ")
            )));
        }
        // Lane d (P10b): what goes with it, asked first (one a rotation
        // names is refused as it is).
        app.keys.get(&name)?;
        let call = crate::destroy::call(
            "DELETE",
            &format!("/api/v1/keys/{name}"),
            &json!({"force": yes_to(&q.force)}),
        );
        let rotating = in_rotation(app, &name)?;
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.confirm.as_deref(),
            || Ok((!rotating).then(|| crate::destroy::key_loss("Deleting", &name, &users))),
            || crate::destroy::may_server(&c),
        )?;
        app.keys.remove(&name)?;
        app.auth
            .audit(c.name(), "key delete", &name, &users.join(" "));
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GenReq {
    pub(crate) uid: String,
}

pub(crate) async fn key_generate(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Query(q): Query<ReplaceQ>,
    Json(req): Json<GenReq>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let k = blocking(&app, move |app| {
        // Lane d (P10b).
        let at = format!("/api/v1/keys/{name}/generate");
        let body = json!({"uid": req.uid, "replace": yes_to(&q.replace)});
        key_replaced(app, &c, &name, &q, &at, &body)?;
        let k = app.keys.generate(&name, &req.uid, yes_to(&q.replace))?;
        app.auth
            .audit(c.name(), "key generate", &name, &k.fingerprint);
        Ok(Json(json!(k)))
    })
    .await?;
    crate::jobs::republish::soon(&app);
    Ok(k)
}

pub(crate) async fn key_default(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    app.keys.set_default(&name)?;
    app.auth.audit(c.name(), "key default", &name, "");
    // What signs with the default is published again, signed with it.
    crate::jobs::republish::soon(&app);
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn key_public(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Response> {
    app.require_user(&c)?;
    blocking(&app, move |app| {
        let pk = app.keys.public_key(Some(&name))?;
        Ok(([(header::CONTENT_TYPE, "application/pgp-keys")], pk).into_response())
    })
    .await
}

pub(crate) async fn storages(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    // The storages' rows are a query: off the async threads.
    blocking(&app, |app| Ok(Json(json!(app.engine.storage_list()?)))).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageReq {
    pub(crate) path: String,
    /// Mark an empty directory (or one not there) for a storage that
    /// holds repositories: they start without their files.
    #[serde(default)]
    pub(crate) empty: bool,
}

pub(crate) async fn storage_set(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Json(req): Json<StorageReq>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    // Files, the database and the disk's reading: on the blocking pool.
    blocking(&app, move |app| {
        let path = std::path::PathBuf::from(&req.path);
        if path.is_absolute() {
            // An empty mount point is refused before it is made or written.
            app.engine.check_not_emptied(&name, &path, req.empty)?;
            // The server (its user) must be able to keep files there.
            let probe = path.join(format!(".pkgpod-probe-{}", std::process::id()));
            std::fs::create_dir_all(&path)
                .and_then(|_| std::fs::write(&probe, b""))
                .and_then(|_| std::fs::remove_file(&probe))
                .map_err(|e| {
                    Error::Invalid(format!(
                        "{}: the server cannot write there: {e}",
                        path.display()
                    ))
                })?;
            // Files that are not the storage's (another server's storage, a
            // disk mounted at the wrong path) are not taken for its own.
            app.engine.check_storage_dir(&name, &path)?;
        }
        app.engine.set_storage(&name, &path, req.empty)?;
        app.engine.recheck_storage(&name)?;
        app.auth.audit(c.name(), "storage", &name, &req.path);
        // Its disk read at once.
        app.disk.sample(app);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(crate) async fn storage_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        app.engine.remove_storage(&name)?;
        app.auth.audit(c.name(), "storage delete", &name, "");
        app.disk.sample(app);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct GcReq {
    #[serde(default)]
    pub(crate) dry_run: bool,
    #[serde(default)]
    pub(crate) grace_hours: Option<u64>,
}

pub(crate) async fn gc(
    State(app): St,
    Who(c): Who,
    body: Option<Json<GcReq>>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    blocking(&app, move |app| {
        // Too long a grace period is refused as such, not an overflow
        // here.
        let grace = req.grace_hours.map_or(pkgpod_engine::GRACE, |h| {
            Duration::from_secs(h.saturating_mul(3600))
        });
        // Kept as the last run, failed or not ([`crate::ops::runs`]).
        let r = crate::ops::runs::gc(app, c.name(), grace, req.dry_run)?;
        if !req.dry_run {
            crate::protocols::kv::sweep(app);
        }
        Ok(Json(json!(r)))
    })
    .await
}

/// Starts a full check (server admin): every blob of every storage
/// online read through for its sha256, as the daily scrub reads a share
/// of them, its run kept as the scrub's; a job of the server's own
/// ([`crate::jobs::start_server`]), one at a time. Problems found end
/// it failed, with what they are.
pub(crate) async fn check_all(State(app): St, Who(c): Who) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    let id = blocking(&app, move |_| {
        let actor = c.name().to_string();
        crate::jobs::start_server(
            &app2,
            crate::jobs::CHECK,
            c.name(),
            Box::new(move |app, log| {
                log("reading every blob of every storage online through, checking its sha256");
                let run = crate::ops::daily::scrub_all(app, &actor);
                let ok = run.outcome == crate::ops::runs::Outcome::Ok;
                Ok((ok, run.detail.clone(), json!(run)))
            }),
        )
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"job": id}))))
}

/// Starts a backup (server admin) into a new directory of the server's
/// backup directory (`backup_dir`, refused when not set), without the
/// mirrors' received trees: a job of the server's own, one at a time.
pub(crate) async fn backup_start(State(app): St, Who(c): Who) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    let app2 = app.clone();
    let id = blocking(&app, move |app| {
        let root = crate::jobs::backup::backup_dir(app)?;
        crate::jobs::backup::refuse_offline(app, "backed up")?;
        crate::jobs::start_server(
            &app2,
            crate::jobs::BACKUP,
            c.name(),
            Box::new(move |app, log| {
                let mut say = |m: &str| log(m);
                let (to, rep) = crate::jobs::backup::into_dir(app, &root, &mut say)
                    .map_err(|e| e.to_string())?;
                for w in &rep.warnings {
                    log(&format!("warning: {w}"));
                }
                let mut said = format!(
                    "{} files ({}) into {}",
                    rep.files,
                    crate::serving::human(rep.bytes),
                    to.display()
                );
                if !rep.warnings.is_empty() {
                    said += &format!("; {} warning(s), in the log", rep.warnings.len());
                }
                let mut report = json!(rep);
                report["dir"] = json!(to.display().to_string());
                Ok((true, said, report))
            }),
        )
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"job": id}))))
}

// ---- jobs ----

pub(crate) async fn sync(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<(StatusCode, Json<Value>)> {
    let app2 = app.clone();
    let id = blocking(&app, move |app| {
        // Started on the mirror checked: a delete waits for the start,
        // then refuses while the sync runs.
        let held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Write)?;
        let id = crate::jobs::start_sync(&app2, &held, &r, c.name())?;
        app.auth
            .audit(c.name(), "sync start", &repo, &id.to_string());
        Ok(id)
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"job": id}))))
}

#[derive(Deserialize, Default)]
pub(crate) struct PageQ {
    /// Only jobs older than this one (the next page).
    #[serde(default)]
    pub(crate) before: Option<i64>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
}

pub(crate) async fn repo_jobs(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<PageQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        // The jobs of the repository checked, by its id: not those of
        // one made again under its name meanwhile.
        let f = crate::jobs::Filter {
            repo_id: Some(r.id),
            before: q.before,
            ..Default::default()
        };
        let limit = q.limit.unwrap_or(50).clamp(1, 500);
        let jobs: Vec<_> = crate::jobs::find(&app.db, &f, limit)?
            .into_iter()
            .map(|j| j.shown_to(app, &c, &r))
            .collect();
        Ok(Json(json!(jobs)))
    })
    .await
}

#[derive(Deserialize, Default)]
pub(crate) struct LogsQ {
    /// Events after this id (following).
    #[serde(default)]
    pub(crate) after: Option<u64>,
    /// error, warn, info (default), debug, trace: that or more severe.
    #[serde(default)]
    pub(crate) level: Option<String>,
    /// Text the events have (any case).
    #[serde(default)]
    pub(crate) q: Option<String>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
}

/// The server's recent log, since it started (server admins: it names
/// upstreams, paths and errors).
pub(crate) async fn logs(
    State(app): St,
    Who(c): Who,
    Query(q): Query<LogsQ>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let level = q.level.as_deref().unwrap_or("info");
    if !["error", "warn", "info", "debug", "trace"].contains(&level) {
        return Err(Error::Invalid(format!(
            "level {level:?}: error, warn, info, debug or trace"
        )));
    }
    if q.limit == Some(0) {
        return Err(Error::Invalid("limit 0: at least 1".into()));
    }
    let r = crate::ops::logs::read(
        q.after.unwrap_or(0),
        level,
        q.q.as_deref().unwrap_or(""),
        q.limit.unwrap_or(500).min(5000),
    );
    Ok(Json(json!(r)))
}

// Not a flattened Filter: a query's values are all text to serde's
// flatten, and `before` would never read as a number.
#[derive(Deserialize, Default)]
pub(crate) struct JobsQ {
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) kind: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) before: Option<i64>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
}

pub(crate) async fn all_jobs(
    State(app): St,
    Who(c): Who,
    Query(q): Query<JobsQ>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    fn given(v: &Option<String>) -> Option<&str> {
        v.as_deref().map(str::trim).filter(|v| !v.is_empty())
    }
    // A filter nothing can match is a mistake, not an empty list.
    if let Some(k) = given(&q.kind)
        && !["sync", "import", "republish", "scan", "check", "backup"].contains(&k)
    {
        return Err(Error::Invalid(format!(
            "kind {k:?}: sync, import, republish, check or backup"
        )));
    }
    if let Some(st) = given(&q.state)
        && ![
            "queued",
            "running",
            "ok",
            "failed",
            "cancelled",
            "stopped",
            "active",
        ]
        .contains(&st)
    {
        return Err(Error::Invalid(format!(
            "state {st:?}: queued, running, ok, failed, cancelled, stopped or active"
        )));
    }
    let f = crate::jobs::Filter {
        repo: q.repo,
        kind: q.kind,
        state: q.state,
        before: q.before,
        ..Default::default()
    };
    blocking(&app, move |app| {
        let limit = q.limit.unwrap_or(200).clamp(1, 500);
        Ok(Json(json!(crate::jobs::find(&app.db, &f, limit)?)))
    })
    .await
}

/// A job and its repository, for who may do `need` there; what of the
/// job the caller is shown is [`crate::jobs::whole_to`]'s. Ids are
/// sequential, so a job of a repository the caller may not read is
/// answered as an id of no job (`no job N`; to an anonymous caller 401,
/// for both): else its id would name the repository to anyone. A job
/// of the server's own (a full check, a backup: no repository, None)
/// is a server admin's alone, and answered so to anyone else: its log
/// names the server's directories.
pub(crate) fn job_for(
    app: &App,
    c: &Caller,
    id: i64,
    need: Role,
) -> Result<(crate::jobs::Job, Option<RepoInfo>)> {
    let none = |e: Error| match e.status() {
        StatusCode::NOT_FOUND if c.is_anonymous() => Error::Unauthorized,
        StatusCode::NOT_FOUND => Error::NotFound(format!("no job {id}")),
        _ => e,
    };
    let j = crate::jobs::get(&app.db, id).map_err(none)?;
    if j.repo.is_empty() {
        if !c.is_admin() {
            return Err(none(Error::NotFound(String::new())));
        }
        return Ok((j, None));
    }
    let r = app.repo_for(c, &j.repo, need).map_err(none)?;
    Ok((j, Some(r)))
}

#[derive(Deserialize, Default)]
pub(crate) struct JobQ {
    /// The log from this byte on (following it); without, its end.
    #[serde(default)]
    pub(crate) from: Option<u64>,
    /// At most this many bytes of the log.
    #[serde(default)]
    pub(crate) max: Option<u64>,
}

/// A job with a part of its log (a whole log can be gigabytes: it is
/// read in parts, or downloaded from `/log`). A caller not shown the job
/// whole ([`crate::jobs::whole_to`]) is given none of its log.
pub(crate) async fn job(
    State(app): St,
    Who(c): Who,
    Path(id): Path<i64>,
    Query(q): Query<JobQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let (j, r) = job_for(app, &c, id, Role::Read)?;
        let max = q
            .max
            .unwrap_or(crate::jobs::LOG_PART)
            .clamp(1, crate::jobs::LOG_PART);
        let part = match q.from {
            _ if !crate::jobs::whole_of(app, &c, r.as_ref(), &j.kind) => Default::default(),
            Some(from) => crate::jobs::log_from(app, id, from, max),
            None => crate::jobs::log_tail(app, id, max),
        };
        let mut v = json!(j.shown_as(app, &c, r.as_ref()));
        v["log"] = json!(part.text);
        v["log_from"] = json!(part.from);
        v["log_next"] = json!(part.next);
        v["log_size"] = json!(part.size);
        Ok(Json(v))
    })
    .await
}

/// A job's whole log, streamed as text, to who is shown the job whole
/// ([`crate::jobs::whole_to`]).
pub(crate) async fn job_log(State(app): St, Who(c): Who, Path(id): Path<i64>) -> Result<Response> {
    blocking(&app, move |app| {
        let (j, r) = job_for(app, &c, id, Role::Read)?;
        match r {
            // The server's own: to a server admin, whole.
            None => Ok(()),
            Some(_) if crate::jobs::whole_of(app, &c, r.as_ref(), &j.kind) => Ok(()),
            // Another job's log is shown to logged-in readers.
            Some(_) if c.is_anonymous() => Err(Error::Unauthorized),
            Some(r) => Err(Error::Forbidden(format!(
                "job {id}: a sync's log is shown to those who may sync {}",
                r.name
            ))),
        }
    })
    .await?;
    let body = match tokio::fs::File::open(crate::jobs::log_path(&app, id)).await {
        Ok(f) => axum::body::Body::from_stream(crate::ops::cli_dl::file_stream(f)),
        Err(_) => axum::body::Body::empty(),
    };
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "text/plain; charset=utf-8".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"job-{id}.log\""),
            ),
        ],
        body,
    )
        .into_response())
}

pub(crate) async fn job_cancel(
    State(app): St,
    Who(c): Who,
    Path(id): Path<i64>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let (j, r) = job_for(app, &c, id, Role::Write)?;
        // A check or a backup runs to its end.
        let Some(r) = r else {
            return Err(Error::Conflict(format!(
                "job {id} cannot be stopped: a {} runs to its end",
                j.kind
            )));
        };
        // Only a job of the repository checked, and its row that
        // repository's: written while it is there, never in the Activity
        // of one made again under its name.
        let ran = app.jobs.cancel(id, &r)?;
        pkgpod_proto::host::Host::audit_in(app, c.name(), "sync cancel", &ran, &id.to_string());
        Ok(StatusCode::ACCEPTED)
    })
    .await
}

pub(crate) async fn import(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(req): Json<crate::jobs::import::ImportReq>,
) -> Result<(StatusCode, Json<Value>)> {
    let app2 = app.clone();
    let id = blocking(&app, move |app| {
        // Into the repository checked, as a sync.
        let held = app.hold_names();
        app.repo_for(&c, &repo, Role::Write)?;
        // A server admin's import fetches as their addresses do (from
        // an internal network, a directory on the server); anyone
        // else's, from public addresses and what upstream_allow lists.
        let reach = if c.is_admin() {
            pkgpod_net::Reach::Internal
        } else {
            pkgpod_net::Reach::Public
        };
        // Its change is the caller's, as an upload is: who may replace
        // a package's file or publish a name reads whether it
        // administers the repository.
        let reads = deps_reads(app, &c, &repo);
        let by = actor_of(app, &c, &repo, &reads);
        let id = crate::jobs::import::start(&app2, &held, &repo, req, reach, &c, by)?;
        app.auth
            .audit(c.name(), "import start", &repo, &id.to_string());
        Ok(id)
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"job": id}))))
}

/// `POST /api/v1/repos/{repo}/scan`: starts a scan of a hosted
/// repository's current version for secrets, which changes nothing
/// ([`crate::jobs::scan`]; repository admins): its job.
pub(crate) async fn scan(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<(StatusCode, Json<Value>)> {
    let app2 = app.clone();
    let id = blocking(&app, move |app| {
        let held = app.hold_names();
        app.repo_for(&c, &repo, Role::Admin)?;
        let id = crate::jobs::scan::start(&app2, &held, &repo, c.name())?;
        app.auth
            .audit(c.name(), "scan start", &repo, &id.to_string());
        Ok(id)
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"job": id}))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page's versions share what was found of the repositories their
    /// checks name: each is looked up once for the page, and a version
    /// counts as hidden only those it names itself.
    #[test]
    fn shown_checks_look_up_each_repository_once_a_page() {
        let (_d, app) = crate::serving::proxy::tests::app();
        for (name, vis) in [("corp", "private"), ("debian", "public")] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "deb".into(),
                kind: pkgpod_engine::Kind::Hosted,
                storage: None,
                settings: json!({"visibility": vis, "sign": false}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let c = Caller::anonymous();
        let mut reads = Reads::new();
        let both = json!({"deps": {"from": ["corp/stable", "debian"]}});
        let one = shown_checks(&app, &c, both, &mut reads);
        assert_eq!(one["deps"]["from"], json!(["debian"]), "{one}");
        assert_eq!(one["deps"]["hidden"], 1, "{one}");
        let found = Reads::from([("corp".into(), false), ("debian".into(), true)]);
        assert_eq!(reads, found);
        let two = shown_checks(&app, &c, json!({"deps": {"from": ["debian"]}}), &mut reads);
        assert_eq!(two["deps"].get("hidden"), None, "{two}");
        // What the page found is not asked again.
        reads.insert("corp".into(), true);
        let three = shown_checks(&app, &c, json!({"deps": {"from": ["corp"]}}), &mut reads);
        assert_eq!(three["deps"]["from"], json!(["corp"]), "{three}");
    }

    /// What a version's hooks noted and what the publish gate said go
    /// to the repository's admins alone; a version its readers are
    /// shown nothing of the checks of has no checks.
    #[test]
    fn version_checks_of_hooks_and_gate_go_to_admins() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "r".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"visibility": "public"}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        let v = app.engine.current(&r).unwrap().unwrap();
        let c = Caller::anonymous();
        let mut reads = Reads::new();
        let mut shown = |checks: &Value, admin: bool| {
            version_json(&app, &c, &v, Some(checks), &mut reads, admin)
        };
        let all = json!({"hooks": {"notes": ["seen 2"]}, "gate": {"verdict": "warn"},
                         "scan": {"found": 0}});
        assert_eq!(shown(&all, true)["checks"], all);
        assert_eq!(shown(&all, false)["checks"], json!({"scan": {"found": 0}}));
        let hooks = json!({"hooks": {"notes": ["seen 2"]}});
        assert_eq!(shown(&hooks, true)["checks"], hooks);
        assert_eq!(shown(&hooks, false).get("checks"), None);
    }

    /// Diffs by package run four at once, two for one client: past them
    /// one is answered 503 with Retry-After at once, while a diff by path
    /// is not held back; a place given back is taken again.
    #[tokio::test]
    async fn package_diffs_run_four_at_once_two_for_one_client() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "r".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"visibility": "public"}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        for v in ["1.0.0", "1.1.0"] {
            let body = format!("hello {v}");
            let (sha256, size) = r.store().put_bytes(body.as_bytes()).unwrap();
            let up = Upload {
                sha256,
                size,
                filename: None,
            };
            let p = json!({ "path": format!("hello/{v}/hello.txt") });
            app.engine.upload(&r, &up, &p, "test").unwrap();
        }
        let user = |name: &str| Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: name.into(),
                admin: false,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let ask = |c: Caller, by: &str| {
            let q = DiffQ {
                from: "1".into(),
                to: Some("2".into()),
            };
            let by = ByQ {
                by: Some(by.into()),
            };
            versions_diff(
                State(app.clone()),
                Who(c),
                Path("r".into()),
                Query(q),
                Query(by),
            )
        };
        let (alice, bob) = (user("alice"), user("bob"));
        let mine = PACKAGE_DIFFING.take(&alice, PACKAGE_DIFFS).unwrap();
        let ok = ask(alice.clone(), "package").await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let _mine2 = PACKAGE_DIFFING.take(&alice, PACKAGE_DIFFS).unwrap();
        let busy = ask(alice.clone(), "package").await.unwrap();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.headers()[header::RETRY_AFTER], "5");
        let _theirs = [
            PACKAGE_DIFFING.take(&bob, PACKAGE_DIFFS).unwrap(),
            PACKAGE_DIFFING.take(&bob, PACKAGE_DIFFS).unwrap(),
        ];
        let anon = ask(Caller::anonymous(), "package").await.unwrap();
        assert_eq!(anon.status(), StatusCode::SERVICE_UNAVAILABLE, "four held");
        let by_path = ask(Caller::anonymous(), "path").await.unwrap();
        assert_eq!(by_path.status(), StatusCode::OK);
        drop(mine);
        let again = ask(Caller::anonymous(), "package").await.unwrap();
        assert_eq!(again.status(), StatusCode::OK, "one given back");
    }
}
