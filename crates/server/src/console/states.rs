// SPDX-License-Identifier: AGPL-3.0-only

//! What a package page says of a version that is not served as any
//! other is, and how its admins change that: a version's state (Hide…,
//! Quarantine…, Make available…), a file's redaction (Redact…, Serve
//! again…). Readers see each state and why; its admins also see who
//! said so and when, and the menus.
//!
//! Each change asks first, in a modal its row's button fills (app.js,
//! lane c: `data-fill`), then calls the API's handler; the page is drawn
//! again, a toast saying what was done.

use pkgpod_engine::{RepoInfo, State as PkgState, StateRow, States};

use super::*;

/// A version's or a file's state, as a table cell shows it.
pub struct Badge {
    pub word: &'static str,
    /// Its colour: ok, warn or bad.
    pub class: &'static str,
    /// What it means for a client, in a line.
    pub said: String,
    /// Why, quoted (empty: none given).
    pub reason: String,
    /// Who said so and when, to the repository's admins.
    pub who: String,
}

/// An item of a row's menu: what it says, the modal it opens and what
/// fills it; whether it is the file's (Redact…, Serve again…: after a
/// line, and on the Files tab too).
pub struct MenuItem {
    pub label: &'static str,
    pub modal: &'static str,
    pub fill: String,
    pub file: bool,
}

/// The JSON a menu item fills its modal with ([`MenuItem::fill`]).
pub(crate) fn fill(pairs: &[(&str, &str)]) -> String {
    let m: serde_json::Map<String, Value> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect();
    Value::Object(m).to_string()
}

/// Why, as a badge quotes it.
fn quoted(reason: &str) -> String {
    match reason.trim() {
        "" => String::new(),
        r => format!("“{r}”"),
    }
}

/// Who did it and when (`alice, 2 days ago`), to an admin; else none.
fn who_of(admin: bool, actor: &str, at: i64, now: i64) -> String {
    match admin && !actor.is_empty() {
        true => format!("{actor}, {}", since(at, now)),
        false => String::new(),
    }
}

/// A version not available, its badge: hidden or quarantined, why, and
/// (to an admin) who said so and when.
pub(crate) fn state_badge(
    st: &(PkgState, String),
    row: Option<&StateRow>,
    admin: bool,
    now: i64,
) -> Badge {
    let who = row
        .map(|x| who_of(admin, &x.actor, x.at, now))
        .unwrap_or_default();
    match st.0 {
        PkgState::Hidden => Badge {
            word: "Hidden",
            class: "warn",
            said: "Left out of the index; its files are still served.".into(),
            reason: quoted(&st.1),
            who,
        },
        PkgState::Quarantined => Badge {
            word: "Quarantined",
            class: "bad",
            said: "Left out of the index; its files are refused (403).".into(),
            reason: quoted(&st.1),
            who,
        },
    }
}

/// A file redacted, its badge.
pub(crate) fn redacted_badge(x: &pkgpod_engine::Redaction, admin: bool, now: i64) -> Badge {
    Badge {
        word: "File redacted",
        class: "bad",
        said: "Its file answers 410 at every address.".into(),
        reason: quoted(&x.reason),
        who: who_of(admin, &x.actor, x.at, now),
    }
}

/// The states of repository `r`'s versions and the rows they were set
/// in (who, when: read for its admins alone).
pub(crate) fn states_of(app: &App, r: &RepoInfo, admin: bool) -> Result<(States, Vec<StateRow>)> {
    let states = app.engine.states(r.id)?;
    let rows = match admin && !states.is_empty() {
        true => app.engine.state_rows(r.id)?,
        false => Vec::new(),
    };
    Ok((states, rows))
}

/// The menu items that change the state of version `version` of `name`
/// (`what` in words), now `now` (none: available).
pub(crate) fn state_items(
    name: &str,
    version: &str,
    what: &str,
    now: Option<PkgState>,
) -> Vec<MenuItem> {
    let item = |label, to: &str| MenuItem {
        label,
        modal: "m-state",
        fill: fill(&[
            ("name", name),
            ("version", version),
            ("state", to),
            ("for", to),
            ("what", what),
            ("reason", ""),
        ]),
        file: false,
    };
    match now {
        None => vec![item("Hide…", "hidden"), item("Quarantine…", "quarantined")],
        Some(PkgState::Hidden) => vec![
            item("Make available…", "available"),
            item("Quarantine…", "quarantined"),
        ],
        Some(PkgState::Quarantined) => vec![
            item("Make available…", "available"),
            item("Hide…", "hidden"),
        ],
    }
}

/// The menu item that redacts file `sha` (`what` in words), or serves
/// it again where it is redacted.
pub(crate) fn file_item(sha: &str, what: &str, redacted: bool) -> MenuItem {
    match redacted {
        true => MenuItem {
            label: "Serve again…",
            modal: "m-unredact",
            fill: fill(&[("sha256", sha), ("what", what)]),
            file: true,
        },
        false => MenuItem {
            label: "Redact…",
            modal: "m-redact",
            fill: fill(&[("sha256", sha), ("what", what), ("reason", "")]),
            file: true,
        },
    }
}

/// Where an admin downloads redacted file `sha` of `repo` for a look.
pub(crate) fn look_href(repo: &str, sha: &str) -> String {
    format!(
        "/api/v1/repos/{}/redactions/{sha}/file",
        crate::serving::percent_encode(repo)
    )
}

/// A change done: the page drawn again (`HX-Refresh`), where a toast
/// says `text` (app.js keeps it over the reload).
pub(crate) fn done_again(text: &str) -> Response {
    let mut r = msg(true, text);
    r.headers_mut()
        .insert("HX-Refresh", HeaderValue::from_static("true"));
    triggered(&mut r, json!({ "pkgpod-made": { "text": text } }));
    r
}

/// Hide…, Quarantine…, Make available…: a version's state set, why
/// given (`name`, `version`, `state`, `reason`).
pub(crate) async fn state_change(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (name, version) = (form_get(&form, "name"), form_get(&form, "version"));
    let state = form_get(&form, "state");
    let body = json!({
        "name": name,
        "version": version,
        "state": state,
        "reason": form_get(&form, "reason"),
    });
    let q = match serde_json::from_value(body) {
        Ok(q) => q,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    let what = format!("{name} {version}");
    match api::states::state_set(State(app), v.who(), Path(repo), Json(q)).await {
        Ok(Json(out)) if out["changed"] == false => msg(
            false,
            format!("Nothing changed: {what} is {} already.", s(&out["state"])),
        ),
        Ok(Json(out)) => {
            let done = match state {
                "hidden" => format!("Hid {what}"),
                "quarantined" => format!("Quarantined {what}"),
                _ => format!("Made {what} available"),
            };
            done_again(&match out["published"].as_i64() {
                Some(n) => format!("{done}, making v{n}."),
                None => format!("{done}."),
            })
        }
        Err(e) => err_part(e),
    }
}

/// Redact…: files (each `sha256`, or `path`) answer 410 at every
/// address of the repository, `reason` saying why; `what` names them in
/// the toast.
pub(crate) async fn redact_change(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let reason = form_get(&form, "reason");
    let each: Vec<Value> = form
        .iter()
        .filter(|(k, v)| (k == "sha256" || k == "path") && !v.trim().is_empty())
        .map(|(k, v)| json!({ k.as_str(): v.trim(), "reason": reason }))
        .collect();
    if each.is_empty() {
        return err_part(Error::Invalid("name the file to redact".into()));
    }
    let mut done = 0;
    for body in each {
        let q = match serde_json::from_value(body) {
            Ok(q) => q,
            Err(e) => return err_part(Error::Invalid(e.to_string())),
        };
        let res =
            api::states::redact(State(app.clone()), v.who(), Path(repo.clone()), Json(q)).await;
        match res {
            Ok(_) => done += 1,
            Err(e) if done == 0 => return err_part(e),
            Err(e) => {
                return msg(
                    false,
                    format!(
                        "Redacted {}, then stopped: {}",
                        plural(done, "file"),
                        told(e)
                    ),
                );
            }
        }
    }
    let what = form_get(&form, "what");
    done_again(&match (what, done) {
        ("", n) => format!("Redacted {}.", plural(n, "file")),
        (w, _) => format!("Redacted {w}."),
    })
}

/// Claim a name… (a repository's settings, Names and replacing):
/// package `name` claimed for hosted repository `repo`; said in a toast
/// as the modal closes (its form's data-done-close, app.js lane c).
pub(crate) async fn name_claim_c(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let name = form_get(&form, "name").trim().to_string();
    let q = match serde_json::from_value(json!({ "name": name })) {
        Ok(q) => q,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    match api::states::name_claim(State(app), v.who(), Path(repo.clone()), Json(q)).await {
        Ok(Json(r)) if r["changed"] == json!(false) => {
            msg(true, format!("{name} is claimed for {repo} already."))
        }
        Ok(_) => msg(true, format!("Claimed {name} for {repo}.")),
        Err(e) => err_part(e),
    }
}

/// Serve again…: a redacted file (`sha256`) is served again; `what`
/// names it in the toast.
pub(crate) async fn unredact_change(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let sha = form_get(&form, "sha256").trim().to_string();
    match api::states::unredact(State(app), v.who(), Path((repo, sha))).await {
        Ok(_) => done_again(&match form_get(&form, "what") {
            "" => "Serving the file again.".to_string(),
            w => format!("Serving {w} again."),
        }),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row's menu offers the states a version is not in, each filling
    /// the one modal with what it asks; a file's, Redact… or Serve
    /// again….
    #[test]
    fn console_state_menus_offer_the_other_states() {
        let labels = |now| {
            state_items("hello", "1.0.0", "hello 1.0.0", now)
                .iter()
                .map(|i| i.label)
                .collect::<Vec<_>>()
        };
        assert_eq!(labels(None), ["Hide…", "Quarantine…"]);
        assert_eq!(
            labels(Some(PkgState::Hidden)),
            ["Make available…", "Quarantine…"]
        );
        assert_eq!(
            labels(Some(PkgState::Quarantined)),
            ["Make available…", "Hide…"]
        );
        let i = &state_items("hello", "1.0.0", "hello 1.0.0", None)[1];
        let v: Value = serde_json::from_str(&i.fill).unwrap();
        assert_eq!(v["state"], "quarantined");
        assert_eq!(v["for"], "quarantined");
        assert_eq!(v["what"], "hello 1.0.0");
        assert_eq!(file_item("ab", "x", true).modal, "m-unredact");
        assert_eq!(file_item("ab", "x", false).label, "Redact…");
        let b = state_badge(&(PkgState::Hidden, "old".into()), None, false, 0);
        assert_eq!(
            (b.word, b.reason.as_str(), b.who.as_str()),
            ("Hidden", "“old”", "")
        );
    }
}
