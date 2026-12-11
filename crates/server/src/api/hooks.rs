// SPDX-License-Identifier: AGPL-3.0-only

//! Hooks, the checks repositories run on uploads before publishing
//! ([`crate::hooks`]): server admins define them here
//! (`/api/v1/hooks`), repositories pick them by name (`hooks_before`).
//! `/api/v1/hook-files/{sha256}` is where an HTTP hook downloads a file
//! it is asked about, by the signed address it was given
//! ([`crate::hooks::gate::file_url`]). A hook's deliveries after
//! publishing are listed at `/api/v1/hooks/{name}/deliveries`, and one
//! is sent again at `.../deliveries/{id}/retry`.

use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::hooks::defs::{self, HookChange, HookDef};
use crate::hooks::{Hook, HookFile, HookInput, HookKind, run};
use crate::{Error, Result};

/// Every hook, with the repositories that run each (server admin).
pub(crate) async fn hook_list(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    Ok(Json(json!(blocking(&app, defs::list).await?)))
}

/// Adds a hook (server admin).
pub(crate) async fn hook_create(
    State(app): St,
    Who(c): Who,
    Json(d): Json<HookDef>,
) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    let h = blocking(&app, move |app| defs::create(app, d)).await?;
    app.auth.audit(c.name(), "hook", &h.name, &said(&h));
    Ok((StatusCode::CREATED, Json(json!(h))))
}

/// Changes a hook: what is left out stays (server admin).
pub(crate) async fn hook_patch(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Json(ch): Json<HookChange>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let h = blocking(&app, move |app| defs::change(app, &name, ch)).await?;
    app.auth.audit(c.name(), "hook", &h.name, &said(&h));
    Ok(Json(json!(h)))
}

/// Removes a hook no repository runs (server admin).
pub(crate) async fn hook_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    let n = name.clone();
    blocking(&app, move |app| defs::remove(app, &n)).await?;
    app.auth.audit(c.name(), "hook remove", &name, "");
    Ok(StatusCode::NO_CONTENT)
}

/// A hook's last 50 deliveries after publishing, newest first, as a
/// webhook's are listed (server admin).
pub(crate) async fn hook_deliveries(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        crate::hooks::after::deliveries(app, &name, 50)
    })
    .await?;
    Ok(Json(json!(v)))
}

/// A hook's delivery after publishing sent again, now, whatever its
/// state, as a webhook's is (server admin; not audited, as a webhook's
/// is not).
pub(crate) async fn hook_retry(
    State(app): St,
    Who(c): Who,
    Path((name, id)): Path<(String, i64)>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| crate::hooks::after::retry(app, &name, id)).await?;
    Ok(StatusCode::ACCEPTED)
}

/// A hook as the audit log says it: never its secret.
fn said(h: &HookDef) -> String {
    let what = match (&h.argv, &h.url) {
        (Some(a), _) => format!("command {}", a.join(" ")),
        (_, Some(u)) => format!("http {u}"),
        _ => String::new(),
    };
    format!("{what}, {}s", h.timeout_secs.unwrap_or(defs::TIMEOUT))
}

/// Runs a hook on a sample upload (server admin): one made-up file of
/// a made-up repository. What it said, all of it. An HTTP hook is not
/// tested while the server has no `console_url`, as it is not run.
pub(crate) async fn hook_test(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let n = name.clone();
    let hook = blocking(&app, move |app| {
        let h = defs::load(app, &n)?;
        if let Some(Hook {
            kind: HookKind::Http { .. },
            ..
        }) = &h
        {
            crate::hooks::gate::http_hooks_reach(app)?;
        }
        Ok(h)
    })
    .await?
    .ok_or_else(|| Error::NotFound(format!("no hook {name}")))?;
    let body = b"hello from pkgpod hooks test\n";
    let dir = tempfile::tempdir().map_err(|e| Error::Invalid(format!("a sample file: {e}")))?;
    let file = dir.path().join("hello-1.0.0.txt");
    std::fs::write(&file, body).map_err(|e| Error::Invalid(format!("a sample file: {e}")))?;
    let sha = Digest::of(body);
    let input = HookInput {
        event: "test".into(),
        repo: "hello".into(),
        format: "files".into(),
        actor: c.name().to_string(),
        files: vec![HookFile {
            path: "hello-1.0.0.txt".into(),
            name: "hello".into(),
            version: "1.0.0".into(),
            sha256: sha.hex(),
            size: body.len() as u64,
            read_path: file,
            url: None,
        }],
    };
    let r = run::run(&hook, &input, &app.egress()).await;
    drop(dir);
    Ok(Json(json!(r)))
}

#[derive(Deserialize)]
pub(crate) struct Signed {
    repo: i64,
    exp: i64,
    sig: String,
}

/// A file an HTTP hook is asked about, by the signed address it was
/// given: only one of a change being checked now, or of a held one, of
/// the repository it names; while the address is good.
pub(crate) async fn hook_file(
    State(app): St,
    Path(sha256): Path<String>,
    Query(q): Query<Signed>,
    req: Request,
) -> Result<Response> {
    let d: Digest = sha256
        .parse()
        .map_err(|_| Error::NotFound("no such file".into()))?;
    let found = blocking(&app, move |app| {
        if !crate::hooks::gate::file_signed(app, q.repo, &d, q.exp, &q.sig) {
            return Ok(None);
        }
        crate::hooks::gate::hook_file(app, q.repo, &d)
    })
    .await?;
    let Some(file) = found else {
        return Err(Error::NotFound(
            "no such file, or its address is past its time".into(),
        ));
    };
    let resp = crate::serving::serve_stored(
        &file,
        &d,
        &d.hex(),
        pkgpod_proto::cache::Class::Personal,
        req,
    )
    .await;
    Ok(download(resp, &d.hex()))
}

/// `resp` as a download named `name`: no type a browser would run.
pub(crate) fn download(mut resp: Response, name: &str) -> Response {
    crate::serving::private(&mut resp);
    if resp.status().is_success() {
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_graphic() && c != '"' && c != '\\' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\"")) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
    }
    resp.into_response()
}
