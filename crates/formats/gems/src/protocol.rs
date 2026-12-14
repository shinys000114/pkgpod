// SPDX-License-Identifier: AGPL-3.0-only

//! The RubyGems API of a RubyGems repository: `gem push` (POST
//! /api/v1/gems) and `gem yank` (DELETE /api/v1/gems/yank). What gem and
//! bundler read (the compact index, gems, quick gemspecs) is the served
//! tree.
//!
//! The server asks [`is_api`] of the path as it came (a labelled one is
//! not the API), and hands the request here once the rights its route
//! declares ([`route`]) let it on, its refusals in the API's words
//! ([`Refusals`]); what it needs of the server comes through
//! pkgpod-proto's [`Host`].

use std::sync::Arc;

use http::{Method, StatusCode};
use pkgpod_engine::{RepoInfo, Upload};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::host::Host;
use pkgpod_proto::reply::text;
use pkgpod_proto::route::Route;
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused};

/// Whether `rel` (with `method`) is the API's.
pub fn is_api(method: &Method, rel: &[String]) -> bool {
    let r: Vec<&str> = rel.iter().map(String::as_str).collect();
    matches!(
        (method, r.as_slice()),
        (&Method::POST, ["api", "v1", "gems"]) | (&Method::DELETE, ["api", "v1", "gems", "yank"])
    )
}

/// What the API's requests (`method`) declare to the server's rights
/// gate: each writes; a yank, whose form body only names the version,
/// adds no bytes (it goes on while the disk is too full for a push).
/// Its paths take no label.
pub fn route(method: &Method) -> Route {
    if *method == Method::DELETE {
        Route::new(Need::WRITE).adds_no_bytes()
    } else {
        Route::new(Need::WRITE)
    }
}

/// The API's words for the gate's refusals, in plain text, a 401 with
/// the server's challenge.
pub struct Refusals;

impl Refuse for Refusals {
    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        match r.why {
            Refusal::Unauthenticated => text(st, "authentication required"),
            Refusal::Forbidden => text(st, format!("no write access to {}", r.repo.name)),
            Refusal::Hidden | Refusal::ReadThrough | Refusal::LabelReadOnly => {
                pkgpod_proto::refuse::server(r)
            }
        }
    }
}

/// A request to the API: the repository and who asks.
pub struct Ask {
    pub repo: RepoInfo,
    pub caller: Caller,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let actor = a.caller.name().to_string();
    if req.method() == Method::POST {
        let (sha256, size) = match app
            .store_body(a.repo.store(), req.into_body(), crate::MAX_GEM)
            .await
        {
            Ok(x) => x,
            Err(e) => return text(e.status(), e.to_string()),
        };
        let up = Upload {
            sha256,
            size,
            filename: None,
        };
        // Into the repository the request found, not one made again
        // under its name since.
        let (app2, r, who) = (app.clone(), a.repo.clone(), a.caller.clone());
        let res = pkgpod_proto::client::spawn_blocking(move || {
            let by = pkgpod_engine::Actor {
                name: &actor,
                reads: None,
                admin: who.admin(&r),
            };
            app2.engine()
                .upload(&r, &up, &serde_json::json!({}), by)
                // The same gem again changes nothing: no row.
                .inspect(|o| {
                    if o.version.is_some() {
                        app2.audit_in(&actor, "push", &r, &o.summary);
                    }
                })
        })
        .await;
        return match res {
            Ok(Ok(o)) if o.held.is_some() => {
                pkgpod_proto::reply::held(&a.repo.name, &o).expect("held")
            }
            Ok(Ok(o)) => text(StatusCode::OK, o.summary),
            Ok(Err(e)) => failed(&*app, e),
            Err(_) => internal(),
        };
    }
    // Yank: gem_name, version, platform, in the body or the query. A
    // body that cannot be read whole is refused, not yanked by the query.
    let query = req.uri().query().unwrap_or("").to_string();
    let body = match pkgpod_proto::body::to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(e) => return text(StatusCode::BAD_REQUEST, format!("the yank's body: {e}")),
    };
    let mut p = pkgpod_proto::query::params(&query);
    if let serde_json::Value::Object(b) =
        pkgpod_proto::query::params(&String::from_utf8_lossy(&body))
    {
        p.as_object_mut().expect("object").extend(b);
    }
    let s = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let (gem, version, platform) = (s("gem_name"), s("version"), s("platform"));
    // Each a part of a file name, as a pushed gem's are.
    if !crate::part_ok(&gem)
        || !crate::part_ok(&version)
        || !(platform.is_empty() || crate::part_ok(&platform))
    {
        return text(
            StatusCode::BAD_REQUEST,
            "a yank names a gem_name and a version (and a platform)",
        );
    }
    let full = if platform.is_empty() || platform == "ruby" {
        version.clone()
    } else {
        format!("{version}-{platform}")
    };
    let (app2, r, who) = (app.clone(), a.repo.clone(), a.caller.clone());
    let (g, f) = (gem.clone(), full.clone());
    let res = pkgpod_proto::client::spawn_blocking(move || {
        // As its push's: whether it administers the repository.
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        app2.engine()
            .change(&r, by, |_, e| crate::Gems::yank(e, &g, &f, true))
            // A version yanked before changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "yank", &r, &o.summary);
                }
            })
    })
    .await;
    match res {
        Ok(Ok(_)) => text(
            StatusCode::OK,
            format!("Successfully yanked gem: {gem} ({full})"),
        ),
        Ok(Err(e)) => failed(&*app, e),
        Err(_) => internal(),
    }
}

/// An error of the engine as the API answers it: what was asked is
/// refused (422) or not there (404), or clashes (409); the server's own
/// failures (its store, its database) are a 500 (507 for a full disk)
/// in words that name no path ([`Host::failed`]).
fn failed(app: &dyn Host, e: pkgpod_engine::Error) -> Response {
    use pkgpod_engine::Error as E;
    if let Some(f) = app.failed(&e) {
        return text(f.status(), f.to_string());
    }
    let st = match &e {
        E::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        E::Conflict(_) => StatusCode::CONFLICT,
        _ => StatusCode::NOT_FOUND,
    };
    text(st, e.to_string())
}

/// A task that panicked (the server logged it).
fn internal() -> Response {
    let f = pkgpod_proto::Failed::default();
    text(f.status(), f.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A push may add bytes: the disk guard refuses it while the disk is
    /// too full. A yank only names the version, and goes on.
    #[test]
    fn disk_guard_gems_yank_adds_no_bytes() {
        for (m, adds) in [(Method::POST, true), (Method::DELETE, false)] {
            let r = route(&m);
            assert_eq!((r.need, r.adds_bytes), (Need::WRITE, adds), "{m}");
        }
    }
}
