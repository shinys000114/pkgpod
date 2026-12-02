// SPDX-License-Identifier: AGPL-3.0-only

//! `/metrics` on the management listener, in Prometheus' text format.
//! Each repository's series are there for callers who may read it
//! (anonymous: the public ones), as everywhere else. Counters count since
//! the process started (`pkgpod_start_time_seconds` says when); the rest
//! are gauges.

use std::fmt::Write;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::Kind;

use crate::api::Who;
use crate::{App, Result};

fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Out(String);

impl Out {
    fn help(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    fn line(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        let l: Vec<String> = labels
            .iter()
            .map(|(k, v)| format!("{k}=\"{}\"", label(v)))
            .collect();
        if l.is_empty() {
            let _ = writeln!(self.0, "{name} {v}");
        } else {
            let _ = writeln!(self.0, "{name}{{{}}} {v}", l.join(","));
        }
    }
}

pub fn text(app: &App, caller: &crate::auth::Caller) -> Result<String> {
    let mut o = Out(String::new());
    o.help("pkgpod_info", "gauge", "The running pkgpod.");
    o.line("pkgpod_info", &[("version", pkgpod_base::version())], 1);
    o.help(
        "pkgpod_start_time_seconds",
        "gauge",
        "When this process started (the counters count since).",
    );
    o.line("pkgpod_start_time_seconds", &[], app.started);
    let repos: Vec<_> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| crate::serving::role(app, caller, r).is_some())
        .collect();
    let counts = app.engine.catalog_counts()?;
    let totals = app.stats.totals();
    o.help(
        "pkgpod_repository_info",
        "gauge",
        "A repository: its format, kind and visibility (who may read it).",
    );
    for r in &repos {
        let kind = r.kind.as_str();
        let vis = crate::serving::visibility(app, r);
        o.line(
            "pkgpod_repository_info",
            &[
                ("repo", &r.name),
                ("format", &r.format),
                ("kind", kind),
                ("visibility", vis.as_str()),
            ],
            1,
        );
    }
    o.help(
        "pkgpod_repository_offline",
        "gauge",
        "1 if a repository's storage is offline (or, a group's, one it lists): it answers 503.",
    );
    for r in &repos {
        let off = crate::api::storages::offline(app, r);
        o.line(
            "pkgpod_repository_offline",
            &[("repo", &r.name)],
            u8::from(off),
        );
    }
    if caller.is_admin() {
        o.help(
            "pkgpod_storage_offline",
            "gauge",
            "1 if a storage's directory did not hold its mark as the server started.",
        );
        for s in app.engine.storage_list()? {
            let off = u8::from(s.offline.is_some());
            o.line("pkgpod_storage_offline", &[("storage", &s.name)], off);
        }
        // What the daily run last found of the audit log's hash chain.
        if let Some((at, broken)) = crate::auth::audit::last_check(&app.db) {
            o.help(
                "pkgpod_audit_chain_broken",
                "gauge",
                "1 if the daily check found an audit row changed, or one removed before it (the server's log names it).",
            );
            o.line("pkgpod_audit_chain_broken", &[], u8::from(broken > 0));
            o.help(
                "pkgpod_audit_chain_checked_timestamp_seconds",
                "gauge",
                "When the daily run last checked the audit log's hash chain.",
            );
            o.line("pkgpod_audit_chain_checked_timestamp_seconds", &[], at);
        }
    }
    o.help(
        "pkgpod_repository_packages",
        "gauge",
        "Catalog rows (package versions, files, tags) of the current version.",
    );
    for r in &repos {
        o.line(
            "pkgpod_repository_packages",
            &[("repo", &r.name)],
            counts.get(&r.name).copied().unwrap_or(0),
        );
    }
    o.help(
        "pkgpod_repository_version",
        "gauge",
        "The current version's number.",
    );
    let mut updated = Vec::new();
    for r in repos.iter().filter(|r| r.kind.versioned()) {
        if let Some(v) = app.engine.current(r)? {
            o.line("pkgpod_repository_version", &[("repo", &r.name)], v.seq);
            updated.push((r.name.clone(), v.created));
        }
    }
    o.help(
        "pkgpod_repository_updated_timestamp_seconds",
        "gauge",
        "When the current version was made.",
    );
    for (name, t) in &updated {
        o.line(
            "pkgpod_repository_updated_timestamp_seconds",
            &[("repo", name)],
            t,
        );
    }
    let mut syncs = Vec::new();
    for r in repos.iter().filter(|r| r.kind == Kind::Mirror) {
        let jobs: Vec<_> = crate::jobs::list(&app.db, Some(r.id), 50)?
            .into_iter()
            .filter(|j| j.kind == "sync")
            .collect();
        let ok = jobs.first().map(|j| j.state.as_str());
        let last_ok = jobs
            .iter()
            .find(|j| j.state == "ok")
            .and_then(|j| j.finished);
        syncs.push((r.name.clone(), ok.map(String::from), last_ok));
    }
    o.help(
        "pkgpod_mirror_sync_ok",
        "gauge",
        "1 if a mirror's last finished sync went well.",
    );
    for (name, state, last_ok) in &syncs {
        let good = match state.as_deref() {
            Some("ok") => 1,
            Some("running" | "queued" | "stopped") if last_ok.is_some() => 1,
            _ => 0,
        };
        o.line("pkgpod_mirror_sync_ok", &[("repo", name)], good);
    }
    o.help(
        "pkgpod_mirror_last_success_timestamp_seconds",
        "gauge",
        "When a mirror's last good sync finished.",
    );
    for (name, _, last_ok) in &syncs {
        if let Some(t) = last_ok {
            o.line(
                "pkgpod_mirror_last_success_timestamp_seconds",
                &[("repo", name)],
                t,
            );
        }
    }
    let stops = crate::jobs::stops(&app.db)?;
    o.help(
        "pkgpod_jobs_stopped",
        "gauge",
        "A repository's jobs kept that the server stopped under.",
    );
    for r in &repos {
        let (stopped, _) = stops.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_jobs_stopped", &[("repo", &r.name)], stopped);
    }
    o.help(
        "pkgpod_jobs_retried",
        "gauge",
        "A repository's jobs kept that ran a stopped one again.",
    );
    for r in &repos {
        let (_, retried) = stops.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_jobs_retried", &[("repo", &r.name)], retried);
    }
    o.help(
        "pkgpod_proxy_cache_bytes",
        "gauge",
        "What a proxy keeps of files fetched from its upstream.",
    );
    for r in repos.iter().filter(|r| r.kind == Kind::Proxy) {
        let (files, _) = app.engine.cache_size(&r.name)?;
        o.line("pkgpod_proxy_cache_bytes", &[("repo", &r.name)], files);
    }
    o.help(
        "pkgpod_served_files_total",
        "counter",
        "Files served whole to a GET (indexes too).",
    );
    for r in &repos {
        let (served, _) = totals.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_served_files_total", &[("repo", &r.name)], served);
    }
    o.help(
        "pkgpod_downloads_total",
        "counter",
        "Package downloads counted (written to the statistics).",
    );
    for r in &repos {
        let (_, d) = totals.get(&r.id).copied().unwrap_or_default();
        o.line("pkgpod_downloads_total", &[("repo", &r.name)], d);
    }
    Ok(o.0)
}

pub async fn metrics(State(app): State<Arc<App>>, Who(c): Who) -> Result<Response> {
    let body = crate::api::blocking(&app, move |app| {
        let _ = app.stats.flush(app);
        text(app, &c)
    })
    .await?;
    let mut r = body.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(r)
}
