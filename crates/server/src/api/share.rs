// SPDX-License-Identifier: AGPL-3.0-only

//! Share links: an address that lets whoever has it download one file
//! of a repository without logging in, until it expires and at most so
//! many times (`share_links`). A repository's writers make them (`POST
//! /api/v1/repos/{repo}/share`, `pkgpod share`), list them and revoke
//! them; the link's secret is shown once, and only its sha256 is kept,
//! as a token's is.
//!
//! A link names a path of the repository's current version, read when
//! it is used (the file there then), or of version n (`@<n>/<path>`).
//! `GET /share/<secret>`, on the management listener beside the
//! console, answers the file as an attachment kept by no cache, or 404
//! once the link expired, was used up or revoked, or the path holds no
//! file. What the repository withholds is withheld there too (410 for
//! a redacted file, 403 for a quarantined version's). A use is counted
//! only for a download answered (200): a link answers the whole file,
//! never a part of it.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::{Digest, now};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo, Version};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{App, Error, Result};

/// The shortest life a link is given, in seconds (an hour).
const SHORTEST: i64 = 3_600;
/// The longest (30 days).
const LONGEST: i64 = 30 * 86_400;
/// A link's life unless asked otherwise (7 days).
const DEFAULT_LIFE: i64 = 7 * 86_400;
/// The longest note.
const NOTE: usize = 500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShareReq {
    path: String,
    /// Seconds it works for.
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    max_uses: Option<i64>,
    #[serde(default)]
    note: String,
}

/// The file at a link's `path` in repository `r` (a hosted repository,
/// or a mirror that keeps versions): of its current version, or of
/// version n where the path begins `@<n>/`. The path as a link keeps
/// it, the file's path in that version, the version and the file's
/// entry. Blocks.
fn file_at(app: &App, r: &RepoInfo, path: &str) -> Result<(String, String, Version, Entry)> {
    if !matches!(r.kind, Kind::Hosted | Kind::Mirror) {
        return Err(Error::Invalid(format!(
            "{} is a {}: a link shares a file of a hosted repository (or of a mirror's version)",
            r.name,
            r.kind.as_str()
        )));
    }
    let p = path.trim().trim_start_matches('/');
    let (n, rel) = match p.strip_prefix('@') {
        Some(rest) => {
            let (n, rel) = rest.split_once('/').unwrap_or((rest, ""));
            let n = n.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                Error::field(
                    "path",
                    format!("{path}: @<n>/ names a version by its number"),
                )
            })?;
            (Some(n), rel)
        }
        None => (None, p),
    };
    if rel.is_empty()
        || rel.ends_with('/')
        || crate::serving::segments(&format!("/{rel}")).is_none()
    {
        return Err(Error::field(
            "path",
            format!("{path:?} is not a file's path"),
        ));
    }
    let version = match n {
        Some(n) => app.engine.version(&r.name, n)?,
        None => app
            .engine
            .current(r)?
            .ok_or_else(|| Error::NotFound(format!("{} has no version yet", r.name)))?,
    };
    let links = app.registry.tree(&r.format).plain || r.kind == Kind::Mirror;
    let found = match links {
        true => crate::serving::resolve_links(app.engine.objects(), &version.served(), rel)?,
        false => app.engine.objects().resolve(&version.served(), rel)?,
    };
    match found {
        Some(e @ Entry::Blob { .. }) => {
            let kept = match n {
                Some(n) => format!("@{n}/{rel}"),
                None => rel.to_string(),
            };
            Ok((kept, rel.to_string(), version, e))
        }
        _ => Err(Error::NotFound(format!("{} has no file at {p}", r.name))),
    }
}

/// Where the console and the API are reached: the server's
/// `console_url`, else the address the request was sent to.
fn base(app: &App, h: &HeaderMap) -> String {
    if let Some(u) = crate::ops::cli_dl::console_url(app) {
        return u.trim_end_matches('/').to_string();
    }
    let scheme = if app.cfg.tls_cert.is_some() {
        "https"
    } else {
        "http"
    };
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or(&app.cfg.listen);
    format!("{scheme}://{host}")
}

/// A link's row as the API shows it (never its secret).
fn link_json(row: &rusqlite::Row) -> rusqlite::Result<Value> {
    let expires: i64 = row.get(2)?;
    let max: Option<i64> = row.get(3)?;
    let uses: i64 = row.get(4)?;
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "path": row.get::<_, String>(1)?,
        "expires": expires,
        "max_uses": max,
        "uses": uses,
        "actor": row.get::<_, String>(5)?,
        "created": row.get::<_, i64>(6)?,
        "note": row.get::<_, String>(7)?,
        "works": expires > now() && max.is_none_or(|m| uses < m),
    }))
}

const COLS: &str = "id, path, expires, max_uses, uses, actor, created, note";

/// Makes a link to a file of the repository (a writer of it): its
/// secret and address are answered once.
pub(crate) async fn share_create(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    h: HeaderMap,
    Json(q): Json<ShareReq>,
) -> Result<(StatusCode, Json<Value>)> {
    let out = blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Write)?;
        let life = q.expires_in.unwrap_or(DEFAULT_LIFE);
        if !(SHORTEST..=LONGEST).contains(&life) {
            return Err(Error::field(
                "expires_in",
                format!("{life} seconds: from an hour (3600) to 30 days (2592000)"),
            ));
        }
        if q.max_uses.is_some_and(|m| m < 1) {
            return Err(Error::field(
                "max_uses",
                "one use at least (or none: no count)",
            ));
        }
        let note = q.note.trim().to_string();
        if note.chars().count() > NOTE {
            return Err(Error::field("note", format!("{NOTE} characters at most")));
        }
        let (kept, _, _, _) = file_at(app, &r, &q.path)?;
        let secret = crate::auth::new_token();
        let (created, expires) = (now(), now() + life);
        let uses = match q.max_uses {
            Some(m) => format!("{m} use(s)"),
            None => "uses not counted".into(),
        };
        let detail = format!(
            "{kept} until {}, {uses}",
            crate::serving::cooldown::utc(expires)
        );
        let id = app.db.write(|tx| {
            tx.execute(
                "INSERT INTO share_links (hash, repo, path, expires, max_uses, actor, created, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Digest::of(secret.as_bytes()),
                    r.id,
                    kept,
                    expires,
                    q.max_uses,
                    c.name(),
                    created,
                    note
                ],
            )?;
            let id = tx.last_insert_rowid();
            audited(tx, c.name(), "share", &r, id, &detail)?;
            Ok::<_, rusqlite::Error>(id)
        })?;
        let url = format!("{}/share/{secret}", base(app, &h));
        Ok(json!({
            "id": id,
            "token": secret,
            "url": url,
            "path": kept,
            "expires": expires,
            "max_uses": q.max_uses,
            "uses": 0,
            "actor": c.name(),
            "created": created,
            "note": note,
            "works": true,
        }))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// The repository's links, the oldest first (a writer of it): none's
/// secret, each with whether it works still.
pub(crate) async fn share_list(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Write)?;
        let all = app.db.read(|x| {
            let mut st = x.prepare_cached(&format!(
                "SELECT {COLS} FROM share_links WHERE repo = ?1 ORDER BY id"
            ))?;
            st.query_map([r.id], link_json)?
                .collect::<rusqlite::Result<Vec<Value>>>()
        })?;
        Ok(Json(Value::Array(all)))
    })
    .await
}

/// Revokes link `id` of the repository (a writer of it): it works no
/// more.
pub(crate) async fn share_revoke(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Write)?;
        let path: Option<String> = app.db.write(|tx| {
            let path: Option<String> = tx
                .query_row(
                    "DELETE FROM share_links WHERE id = ?1 AND repo = ?2 RETURNING path",
                    params![id, r.id],
                    |x| x.get(0),
                )
                .optional()?;
            if let Some(p) = &path {
                audited(tx, c.name(), "share revoke", &r, id, p)?;
            }
            Ok::<_, rusqlite::Error>(path)
        })?;
        path.ok_or_else(|| Error::NotFound(format!("no share link {id} in {repo}")))?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Writes in `tx` the audit row of `action` done by `actor` to link
/// `id` of repository `r` (kind "share", target `<repo>/share/<id>`),
/// with the change it is in.
fn audited(
    tx: &rusqlite::Transaction,
    actor: &str,
    action: &str,
    r: &RepoInfo,
    id: i64,
    detail: &str,
) -> rusqlite::Result<i64> {
    let target = format!("{}/share/{id}", r.name);
    crate::auth::audit::append(
        tx,
        now(),
        actor,
        action,
        "share",
        &target,
        Some(r.id),
        detail,
    )
}

/// A link found by its secret's hash, that works now: its id, its
/// repository and its path.
struct Link {
    id: i64,
    repo: RepoInfo,
    path: String,
}

/// The link of secret `secret`, while it works. Blocks.
fn link_of(app: &App, secret: &str) -> Result<Option<Link>> {
    if !crate::auth::well_formed(secret) {
        return Ok(None);
    }
    let found: Option<(i64, String, String)> = app.db.read(|x| {
        x.prepare_cached(
            "SELECT s.id, r.name, s.path FROM share_links s JOIN repos r ON r.id = s.repo
             WHERE s.hash = ?1 AND s.expires > ?2
               AND (s.max_uses IS NULL OR s.uses < s.max_uses)",
        )?
        .query_row(params![Digest::of(secret.as_bytes()), now()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
    })?;
    let Some((id, repo, path)) = found else {
        return Ok(None);
    };
    Ok(Some(Link {
        id,
        repo: app.engine.repo(&repo)?,
        path,
    }))
}

/// Takes one use of link `id`, where it has one left and works: whether
/// it did. In one statement: two downloads at once never take its last
/// use both.
fn take_use(app: &App, id: i64) -> Result<bool> {
    let n = app.db.write(|tx| {
        tx.execute(
            "UPDATE share_links SET uses = uses + 1
             WHERE id = ?1 AND expires > ?2 AND (max_uses IS NULL OR uses < max_uses)",
            params![id, now()],
        )
    })?;
    Ok(n == 1)
}

/// Gives back a use taken of link `id` for a download not answered.
fn give_back(app: &App, id: i64) {
    let r = app.db.write(|tx| {
        tx.execute(
            "UPDATE share_links SET uses = uses - 1 WHERE id = ?1 AND uses > 0",
            [id],
        )
    });
    if let Err(e) = r {
        tracing::warn!("share link {id}: a use not given back: {e}");
    }
}

/// What a link answers before its file is read: 404 (it does not work,
/// its path holds no file), 503 (its storage is offline), 410 or 403
/// (withheld); else the file, its link's id and whether a use was
/// taken.
enum Found {
    No(Response),
    File {
        link: i64,
        repo: RepoInfo,
        rel: String,
        sha: Digest,
        mtime: Option<i64>,
        taken: bool,
    },
}

/// `GET /share/<secret>`: the file a link names, to whoever has it.
pub(crate) async fn share_get(
    State(app): St,
    Path(secret): Path<String>,
    req: Request,
) -> Response {
    let get = req.method() == Method::GET;
    let app2 = app.clone();
    let found = tokio::task::spawn_blocking(move || find(&app2, &secret, get)).await;
    let (link, repo, rel, sha, mtime, taken) = match found {
        Ok(Ok(Found::File {
            link,
            repo,
            rel,
            sha,
            mtime,
            taken,
        })) => (link, repo, rel, sha, mtime, taken),
        Ok(Ok(Found::No(r))) => return r,
        Ok(Err(e)) => return e.into_response(),
        Err(_) => return crate::serving::status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    // The whole file, each time: a part (206) would be a use too, and
    // parts asked for one at a time would each take one.
    let mut req = req;
    req.headers_mut().remove(header::RANGE);
    req.headers_mut().remove(header::IF_RANGE);
    let file = repo.store().path(&sha);
    let mut r =
        crate::serving::serve_counted(&app, &repo, &rel, &file, &sha, &rel, mtime, req).await;
    if taken && r.status() != StatusCode::OK {
        let app2 = app.clone();
        let _ = tokio::task::spawn_blocking(move || give_back(&app2, link)).await;
    }
    attachment(&mut r, &rel);
    r
}

/// [`share_get`]'s look-up, off the async threads: the link of
/// `secret`, its file, the repository's refusal of it; a use taken for
/// a `get` (none for a HEAD).
fn find(app: &Arc<App>, secret: &str, get: bool) -> Result<Found> {
    let no = || Found::No(crate::serving::status(StatusCode::NOT_FOUND));
    let Some(link) = link_of(app, secret)? else {
        return Ok(no());
    };
    if crate::api::storages::offline(app, &link.repo) {
        return Ok(Found::No(crate::api::storages::unavailable()));
    }
    let (_, rel, _, entry) = match file_at(app, &link.repo, &link.path) {
        Ok(f) => f,
        Err(e) if e.status().is_client_error() => return Ok(no()),
        Err(e) => return Err(e),
    };
    let Entry::Blob {
        sha256, ref meta, ..
    } = entry
    else {
        return Ok(no());
    };
    let mtime = meta.get("mtime").and_then(Value::as_i64);
    if let Some(r) =
        crate::serving::withheld::refusal(app, &link.repo, &rel, Some(&sha256), Some(&entry), None)
    {
        return Ok(Found::No(r));
    }
    if get && !take_use(app, link.id)? {
        return Ok(no());
    }
    Ok(Found::File {
        link: link.id,
        repo: link.repo,
        rel,
        sha: sha256,
        mtime,
        taken: get,
    })
}

/// A link's answer `r` of the file at `rel`: a download of bytes, never
/// shown in the console's origin, kept by no cache (the link stops
/// working, and its address is its secret).
fn attachment(r: &mut Response, rel: &str) {
    let h = r.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if !r.status().is_success() {
        return;
    }
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let name: String = rel
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .chars()
        .map(|c| match c {
            '"' | '\\' => '_',
            c if c.is_ascii_graphic() || c == ' ' => c,
            _ => '_',
        })
        .collect();
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
}
