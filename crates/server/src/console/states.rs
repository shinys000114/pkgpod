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

/// A line of a package page's "Why is … not served?" box: a reason the
/// explain API gave ([`api::explain`]), as a row of `ul.checks`.
pub struct WhyLine {
    pub word: String,
    pub class: &'static str,
    /// What a client is told, as explain says it.
    pub says: String,
    /// What its admins are also told: why quoted, who and when; or when
    /// a cooldown ends. Empty for none.
    pub more: String,
    /// Where its admins act on it (a held upload's page); empty: none.
    pub href: String,
    pub link: &'static str,
}

/// What explain's answer `x` for package `name` of repository `repo`
/// gives to show: of version `version` alone (a hosted repository's
/// page; what it says of the name is of uploads and of proxies, not of
/// what this repository serves), else of the name and each version (a
/// proxy's). The box's heading and its lines; no line: no reason.
pub(crate) fn why_lines(
    x: &Value,
    repo: &str,
    name: &str,
    version: Option<&str>,
    now: i64,
) -> (String, Vec<WhyLine>) {
    let admin = x["admin"] == true;
    let empty = Vec::new();
    let mut lines = Vec::new();
    if version.is_none() {
        for r in x["about"].as_array().unwrap_or(&empty) {
            lines.push(why_line(r, repo, "", admin, now));
        }
    }
    let about = lines.len();
    let mut each = Vec::new();
    for v in x["versions"].as_array().unwrap_or(&empty) {
        let at = v["version"].as_str().unwrap_or_default();
        if version.is_some_and(|want| want != at) {
            continue;
        }
        let rs = v["reasons"].as_array().unwrap_or(&empty);
        if !rs.is_empty() {
            each.push(at.to_string());
        }
        lines.extend(rs.iter().map(|r| why_line(r, repo, at, admin, now)));
    }
    let head = match (about, &each[..]) {
        (1.., []) => format!("Why does {repo} not fetch {name}?"),
        (0, [v]) => format!("Why is {v} not served?"),
        _ => format!("Why is {name} not served in full?"),
    };
    (head, lines)
}

/// Reason `r` of version `v` (empty: of the name), as a line.
fn why_line(r: &Value, repo: &str, v: &str, admin: bool, now: i64) -> WhyLine {
    let kind = r["kind"].as_str().unwrap_or_default();
    let (word, class) = match kind {
        "hidden" => ("Hidden".to_string(), "warn"),
        "quarantined" => ("Quarantined".into(), "bad"),
        "cooldown" => ("Cooldown".into(), "warn"),
        "redacted" => ("File redacted".into(), "bad"),
        "held" => ("Held for review".into(), "warn"),
        "published_here" => ("Not fetched".into(), ""),
        "not_here" => ("Not here".into(), ""),
        // A kind added since: its own name.
        k => {
            let w = k.replace('_', " ");
            let mut c = w.chars();
            let first = c.next().map(|f| f.to_uppercase().collect::<String>());
            (first.unwrap_or_default() + c.as_str(), "")
        }
    };
    let says = r["says"].as_str().unwrap_or_default();
    // The version named where what explain says does not name it. A
    // cooldown's says until when, in UTC: here what it does to the
    // version, and when it opens below, as the page says times.
    let says = match kind {
        "cooldown" if !v.is_empty() => format!(
            "{v} is left out of the version list, and its file is refused \
             (403), until the cooldown opens it."
        ),
        _ if v.is_empty() || says.contains(v) => says.to_string(),
        _ => format!("{v}: {says}"),
    };
    let int = |k: &str| r[k].as_i64();
    let mut more = Vec::new();
    if let Some(at) = int("opens") {
        more.push(format!(
            "It opens {}, on {}.",
            until(at, now),
            when(Some(at))
        ));
    }
    // Why, who and when, as a file's row says them.
    if admin {
        let why = quoted(r["reason"].as_str().unwrap_or_default());
        let actor = r["actor"].as_str().unwrap_or_default();
        let by = int("at")
            .or(int("created"))
            .filter(|_| !actor.is_empty())
            .map(|t| format!("{actor}, {}", since(t, now)));
        match (why.is_empty(), by) {
            (false, Some(by)) => more.push(format!("{why}, by {by}.")),
            (false, None) => more.push(format!("{why}.")),
            (true, Some(by)) => more.push(format!("By {by}.")),
            (true, None) => {}
        }
    }
    let (href, link) = match (kind, int("id")) {
        ("held", Some(id)) if admin => (
            format!("/r/{}/held/{id}", crate::serving::percent_encode(repo)),
            "Review it",
        ),
        _ => (String::new(), ""),
    };
    WhyLine {
        word,
        class,
        says,
        more: more.join(" "),
        href,
        link,
    }
}

/// Explain's answer for package `name` of `repo` (of version `version`
/// alone, or all), as `v` may be told it ([`api::explain::explain`]):
/// the box's heading and lines. None where it says no reason, or
/// cannot be asked: the page is drawn without it.
pub(crate) async fn why_box(
    app: Arc<App>,
    v: &Viewer,
    repo: &str,
    name: &str,
    version: Option<&str>,
) -> (String, Vec<WhyLine>) {
    let q = json!({ "name": name, "version": version });
    let Ok(q) = serde_json::from_value(q) else {
        return (String::new(), Vec::new());
    };
    let asked = api::explain::explain(State(app), v.who(), Path(repo.to_string()), Query(q));
    match asked.await {
        Ok(Json(x)) => why_lines(&x, repo, name, version, pkgpod_base::now()),
        Err(_) => (String::new(), Vec::new()),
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

/// The menu item that makes version `version` of `name` (`what` in
/// words), which a proxy's cooldown holds back until `opens` (in
/// words), available now: opened early.
pub(crate) fn early_item(name: &str, version: &str, what: &str, opens: &str) -> MenuItem {
    MenuItem {
        label: "Make available…",
        modal: "m-state",
        fill: fill(&[
            ("name", name),
            ("version", version),
            ("state", "available"),
            ("for", "early"),
            ("what", what),
            ("opens", opens),
            ("reason", ""),
        ]),
        file: false,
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
        // A proxy's version its cooldown held back (lane x of P9c).
        Ok(Json(out)) if out["opened_early"] == true => {
            done_again(&format!("Opened {what} early."))
        }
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
        let e = early_item("hello", "2.0.0", "hello 2.0.0", "2026-12-14 09:10");
        let v: Value = serde_json::from_str(&e.fill).unwrap();
        assert_eq!(
            (e.label, &v["state"], &v["for"]),
            ("Make available…", &json!("available"), &json!("early"))
        );
        assert_eq!(v["opens"], "2026-12-14 09:10");
    }

    /// The "Why …" box says explain's reasons: a hosted page's of its
    /// version alone, a proxy's of the name and each version; who, when
    /// and why, and the held upload's page, to admins alone; a kind not
    /// known by its name.
    #[test]
    fn console_why_lines_say_what_explain_says() {
        let now = 1_000_000;
        let x = |admin: bool| {
            json!({
                "admin": admin,
                "about": [{"kind": "published_here", "says": "published here by acme: np does not fetch hello (404)"}],
                "versions": [
                    {"version": "1.0.0", "reasons": [
                        {"kind": "quarantined", "says": "hello 1.0.0 is quarantined: bad", "status": 403,
                         "reason": "bad", "actor": "alice", "at": now - 120},
                        {"kind": "redacted", "says": "hello/a.txt: redacted", "status": 410},
                    ]},
                    {"version": "1.1.0", "reasons": [
                        {"kind": "held", "says": "held change 7 would add it", "id": 7,
                         "actor": "bob", "created": now - 30},
                        {"kind": "name_rules", "says": "something new"},
                    ]},
                    {"version": "1.2.0", "reasons": []},
                ],
            })
        };
        let (head, lines) = why_lines(&x(true), "acme", "hello", Some("1.0.0"), now);
        assert_eq!(head, "Why is 1.0.0 not served?");
        let words: Vec<_> = lines.iter().map(|l| (l.word.as_str(), l.class)).collect();
        assert_eq!(words, [("Quarantined", "bad"), ("File redacted", "bad")]);
        assert_eq!(lines[0].more, "“bad”, by alice, 2 min ago.");
        assert_eq!(lines[1].says, "1.0.0: hello/a.txt: redacted");
        let (_, lines) = why_lines(&x(false), "acme", "hello", Some("1.0.0"), now);
        assert_eq!(lines[0].more, "");
        assert!(
            why_lines(&x(true), "acme", "hello", Some("1.2.0"), now)
                .1
                .is_empty()
        );

        let (head, lines) = why_lines(&x(true), "np", "hello", None, now);
        assert_eq!(head, "Why is hello not served in full?");
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0].word, "Not fetched");
        let held = &lines[3];
        assert_eq!(
            (held.href.as_str(), held.link),
            ("/r/np/held/7", "Review it")
        );
        assert_eq!(held.says, "1.1.0: held change 7 would add it");
        assert_eq!(lines[4].word, "Name rules");
        let (_, lines) = why_lines(&x(false), "np", "hello", None, now);
        assert!(lines[3].href.is_empty());

        let cool = json!({"admin": false, "about": [], "versions": [
            {"version": "2.0.0", "reasons": [{"kind": "cooldown", "says": "hello 2.0.0 opens at 1970-01-13T13:46:40Z (cooldown)", "opens": now + 2 * 86_400}]},
        ]});
        let (head, lines) = why_lines(&cool, "np", "hello", None, now);
        assert_eq!(head, "Why is 2.0.0 not served?");
        let on = when(Some(now + 2 * 86_400));
        assert_eq!(
            (lines[0].word.as_str(), lines[0].more.as_str()),
            ("Cooldown", format!("It opens in 2 days, on {on}.").as_str())
        );
        assert_eq!(
            lines[0].says,
            "2.0.0 is left out of the version list, and its file is refused \
             (403), until the cooldown opens it."
        );
        let named = json!({"admin": false, "about": [{"kind": "published_here", "says": "x"}], "versions": []});
        assert_eq!(
            why_lines(&named, "np", "hello", None, now).0,
            "Why does np not fetch hello?"
        );
    }
}
