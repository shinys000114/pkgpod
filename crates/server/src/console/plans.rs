// SPDX-License-Identifier: AGPL-3.0-only

//! Plans: changes previewed, then applied.

use super::*;

// ---- plans ----

#[derive(Template)]
#[template(path = "plan.html")]
pub(crate) struct PlanPart {
    pub(crate) summary: String,
    /// Why (a cleanup's versions and reasons, rules that wait), and
    /// what it leaves pointing at nothing.
    pub(crate) notes: Vec<String>,
    pub(crate) lines: Vec<ChangeLine>,
    pub(crate) more: u64,
    pub(crate) id: String,
    pub(crate) applied: bool,
    pub(crate) version: String,
}

pub(crate) fn plan_part(v: Value) -> Response {
    let (lines, more) = change_lines(&v);
    let applied = v["applied"] == json!(true);
    let mut notes: Vec<String> = v["removals"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let place = s(&r["place"]);
            format!(
                "{} {}{}: {}",
                s(&r["name"]),
                s(&r["version"]),
                if place.is_empty() {
                    String::new()
                } else {
                    format!(" ({place})")
                },
                s(&r["why"])
            )
        })
        .collect();
    notes.extend(v["notes"].as_array().into_iter().flatten().map(s));
    let warnings = v["warnings"].as_array().into_iter().flatten();
    notes.extend(warnings.map(|w| format!("Warning: {}", s(w))));
    render(&PlanPart {
        summary: s(&v["summary"]),
        notes,
        lines,
        more,
        id: s(&v["plan"]),
        applied,
        version: s(&v["version"]),
    })
}

pub(crate) async fn cleanup(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    match api::cleanup(State(app), v.who(), Path(repo), Query(ApplyQ::default())).await {
        Ok(Json(p)) => plan_part(p),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn op(
    State(app): St,
    v: Viewer,
    Path((repo, opname)): Path<(String, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let fields = app
        .engine
        .repo(&repo)
        .ok()
        .and_then(|r| app.engine.format(&r.format).ok().cloned())
        .and_then(|f| f.ops().into_iter().find(|o| o.name == opname))
        .map(|o| o.params)
        .unwrap_or_default();
    // Only what the form sent: the console sends the fields changed.
    let params = match form_values(&fields, &form, true) {
        Ok(p) => p,
        Err(e) => return err_part(e),
    };
    match api::op(
        State(app),
        v.who(),
        Path((repo, opname)),
        Query(ApplyQ::default()),
        Some(Json(params)),
    )
    .await
    {
        Ok(Json(p)) => plan_part(p),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn plan_apply(State(app): St, v: Viewer, Path(id): Path<String>) -> Response {
    match api::plan_apply(State(app), v.who(), Path(id)).await {
        Ok(Json(o)) => plan_part(o),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn upload(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    req: Request,
) -> Response {
    let c = v.who().0;
    // Refused before its body is read (no right, a disk too full): the
    // body read off first, so that the browser shows why, not a
    // connection cut under it.
    let r = match api::upload_to(&app, &c, &repo).await {
        Ok(r) => r,
        // Lane c (P10c): a quota's refusal in plain words.
        Err(e) => {
            return crate::serving::drained(req, super::quota::upload_refused(&repo, e)).await;
        }
    };
    // Form fields are params; unchecked boxes and empty fields dropped by
    // the API's multipart reading.
    let (app2, c2, r2) = (app.clone(), c.clone(), r.clone());
    let list = match api::upload_into(app, c, r, req).await {
        Ok(Json(list)) => list,
        Err(e) => return super::quota::upload_refused(&repo, e),
    };
    let each: Vec<Value> = list.as_array().cloned().unwrap_or_default();
    let lines = each
        .iter()
        .filter(|r| !r["held"].is_i64())
        .map(|r| match r["version"].as_i64() {
            Some(n) => format!("{}: version {n}", s(&r["summary"])),
            None => format!("{}: nothing changed", s(&r["summary"])),
        })
        .collect();
    // Held for review: what and why, and its page to the repository's
    // admins (who alone may open it).
    let ids: Vec<i64> = each.iter().filter_map(|r| r["held"].as_i64()).collect();
    let held = api::blocking(&app2, move |app| {
        let admin = crate::serving::role(app, &c2, &r2) >= Some(Role::Admin);
        Ok(ids
            .iter()
            .map(|id| {
                let h = app.engine.held_one(*id).ok();
                HeldUpload {
                    id: *id,
                    what: h
                        .as_ref()
                        .map(held_what)
                        .unwrap_or_else(|| format!("upload {id}")),
                    why: h.as_ref().map(why_held).map(sentence).unwrap_or_default(),
                    href: match admin {
                        true => {
                            format!("/r/{}/held/{id}", crate::serving::percent_encode(&r2.name))
                        }
                        false => String::new(),
                    },
                }
            })
            .collect())
    })
    .await
    .unwrap_or_default();
    render(&Uploaded { repo, lines, held })
}

/// `s` as a sentence: a full stop after it unless it has one (inside
/// its closing quote too).
fn sentence(s: String) -> String {
    match s.trim_end_matches('”').ends_with(['.', '!', '?']) || s.is_empty() {
        true => s,
        false => s + ".",
    }
}

/// An upload held for review, as the Upload drawer says it.
pub struct HeldUpload {
    pub id: i64,
    pub what: String,
    pub why: String,
    /// Its page (to its repository's admins; empty: none).
    pub href: String,
}

/// What an upload from the Upload drawer did.
#[derive(Template)]
#[template(path = "uploaded.html")]
struct Uploaded {
    repo: String,
    lines: Vec<String>,
    held: Vec<HeldUpload>,
}

pub(crate) async fn remove(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let paths: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "path")
        .map(|(_, p)| p.clone())
        .collect();
    let n = paths.len();
    let apply = applied(&form);
    let res = api::remove(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(apply_q(apply)),
        Json(api::RemoveReq { paths }),
    )
    .await;
    match res {
        Ok(Json(p)) if apply => {
            let format = app.engine.repo(&repo).map(|r| r.format).unwrap_or_default();
            let (one, more) = removed_noun(&format);
            let what = if n == 1 {
                format!("1 {one}")
            } else {
                format!("{n} {more}")
            };
            done_with_undo(&app, &repo, &p, &format!("Removed {what}")).await
        }
        Ok(Json(p)) => plan_part(p),
        Err(e) => err_part(e),
    }
}

/// What a repository of `format` removes, in words (one, more).
pub(crate) fn removed_noun(format: &str) -> (&'static str, &'static str) {
    match format {
        "files" => ("file", "files"),
        "oci" => ("tag", "tags"),
        _ => ("package", "packages"),
    }
}

/// Whether a form asks for its change applied at once (`apply=1`: a
/// confirmed removal, an Undo), not shown as a plan first.
fn applied(form: &[(String, String)]) -> bool {
    matches!(form_get(form, "apply"), "1" | "true" | "yes")
}

fn apply_q(apply: bool) -> ApplyQ {
    ApplyQ {
        apply: apply.then(|| "1".to_string()),
    }
}

/// The answer to a change applied at once (`outcome`, [`api::outcome_json`]):
/// a line saying `done` and the version it made, to the toast, with Undo
/// (going back to the version it was made from, while the one it made is
/// the current one) and the open tab drawn again; a change that made no
/// version says so, without Undo.
async fn done_with_undo(app: &Arc<App>, repo: &str, outcome: &Value, done: &str) -> Response {
    let Some(made) = outcome["version"].as_i64() else {
        return msg(true, "Nothing changed: those were not there.");
    };
    let (app2, name) = (app.clone(), repo.to_string());
    let parent = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine.version(&name, made).ok().and_then(|v| v.parent)
    })
    .await
    .ok()
    .flatten();
    let text = format!("{done}, making v{made}.");
    let toast = match parent {
        Some(back) => json!({
            "text": text,
            "label": "Undo",
            "post": format!("/c/r/{}/rollback", crate::serving::percent_encode(repo)),
            "values": {"version": back.to_string(), "apply": "1", "if_current": made.to_string()},
        }),
        None => json!({ "text": text }),
    };
    let mut r = msg(true, text);
    triggered(
        &mut r,
        json!({ "pkgpod-toast": toast, "pkgpod-reload": true }),
    );
    r
}

/// Adds events to answer `r`'s `HX-Trigger`: its JSON in ASCII (a
/// header is read as Latin-1), anything else escaped.
pub(crate) fn triggered(r: &mut Response, events: Value) {
    let mut text = String::new();
    for c in events.to_string().chars() {
        if c.is_ascii() {
            text.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                text.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    if let Ok(h) = HeaderValue::from_str(&text) {
        r.headers_mut().insert("HX-Trigger", h);
    }
}

pub(crate) async fn rollback(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let back = form_get(&form, "version").to_string();
    // An Undo's: the version it undoes, which must still be the current.
    let if_current = form_get(&form, "if_current").trim().parse::<i64>().ok();
    let req = api::RollbackReq {
        version: back.clone(),
        if_current,
    };
    let apply = applied(&form);
    let res = api::rollback(
        State(app),
        v.who(),
        Path(repo),
        Query(apply_q(apply)),
        Json(req),
    )
    .await;
    match res {
        // An Undo: said in the toast, the open tab drawn again.
        Ok(Json(p)) if apply => {
            let text = match p["version"].as_i64() {
                Some(_) => format!("Back to v{back}."),
                None => format!("Nothing changed: it holds what v{back} held."),
            };
            let mut r = msg(true, text.clone());
            triggered(
                &mut r,
                json!({ "pkgpod-toast": text, "pkgpod-reload": true }),
            );
            r
        }
        Ok(Json(p)) => plan_part(p),
        Err(e) => {
            if apply {
                let text = match if_current {
                    Some(made) if e.status() == StatusCode::CONFLICT => {
                        format!("Not undone: a change came after v{made}.")
                    }
                    _ => told(e),
                };
                let mut r = msg(false, text.clone());
                triggered(&mut r, json!({ "pkgpod-toast": text }));
                return r;
            }
            err_part(e)
        }
    }
}

pub(crate) async fn promote(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let to = form_get(&form, "to").to_string();
    let paths: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "path")
        .map(|(_, p)| p.clone())
        .collect();
    let opt = |k: &str| Some(form_get(&form, k).trim().to_string()).filter(|v| !v.is_empty());
    let pick = opt("dist").map(|dist| crate::jobs::promote::MirrorPick {
        dist,
        components: opt("component").into_iter().collect(),
        architectures: opt("arch").into_iter().collect(),
        packages: form
            .iter()
            .filter(|(k, _)| k == "pkg")
            .map(|(_, p)| p.clone())
            .collect(),
        into: opt("into"),
        component: opt("into_component"),
        replace: form_get(&form, "replace") == "on",
    });
    let req = api::PromoteReq {
        from: repo,
        version: opt("version"),
        paths,
        pick,
    };
    match api::promote(
        State(app),
        v.who(),
        Path(to),
        Query(ApplyQ::default()),
        Json(req),
    )
    .await
    {
        Ok(Json(p)) => plan_part(p),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn republish(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    match api::republish(State(app), v.who(), Path(repo)).await {
        Ok(Json(r)) => msg(true, format!("republished: version {}", s(&r["version"]))),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn label(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::LabelReq {
        name: form_get(&form, "name").trim().to_string(),
        version: Some(form_get(&form, "version").to_string()).filter(|v| !v.is_empty()),
        note: form_get(&form, "note").to_string(),
        force: form_get(&form, "force") == "on",
        rolling: form_get(&form, "rolling") == "on",
    };
    match api::label(State(app.clone()), v.who(), Path(repo.clone()), Json(req)).await {
        // The version labelled, in detail.
        Ok(Json(l)) => {
            let seq = l["seq"].as_i64();
            to_tab(versions_tab(app, &v, repo, &host_of(&headers), seq).await)
        }
        Err(e) => err_part(e),
    }
}

pub(crate) async fn unlabel(
    State(app): St,
    v: Viewer,
    Path((repo, l)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    match api::unlabel(State(app.clone()), v.who(), Path((repo.clone(), l))).await {
        Ok(_) => to_tab(versions_tab(app, &v, repo, &host_of(&headers), None).await),
        Err(e) => err_part(e),
    }
}

/// Protects a label (repository admin): neither moved nor removed until
/// unprotected.
pub(crate) async fn label_protect(
    State(app): St,
    v: Viewer,
    Path((repo, l)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    label_protected(app, v, repo, l, headers, true).await
}

pub(crate) async fn label_unprotect(
    State(app): St,
    v: Viewer,
    Path((repo, l)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    label_protected(app, v, repo, l, headers, false).await
}

async fn label_protected(
    app: Arc<App>,
    v: Viewer,
    repo: String,
    l: String,
    headers: HeaderMap,
    protected: bool,
) -> Response {
    let req = api::labels::LabelPatch { protected };
    let path = Path((repo.clone(), l));
    match api::labels::label_patch(State(app.clone()), v.who(), path, Json(req)).await {
        Ok(_) => to_tab(versions_tab(app, &v, repo, &host_of(&headers), None).await),
        Err(e) => err_part(e),
    }
}
