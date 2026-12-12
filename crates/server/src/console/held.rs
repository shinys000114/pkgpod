// SPDX-License-Identifier: AGPL-3.0-only

//! Uploads held for review, to a hosted repository's admins: its Held
//! for review tab (`/r/<repo>/held`, in the bar only while something is
//! held), one held change's page (`/r/<repo>/held/<id>`, the address a
//! held upload's 202 names: [`pkgpod_proto::reply::held_text`]) with
//! what its checks found, each check, its files to download, and
//! Release… and Reject…, each asked first.
//!
//! The words: an upload is "held for review", a version's state is
//! "quarantined", and a check's `quarantine` is said "Hold for review".

use pkgpod_engine::RepoInfo;
use pkgpod_engine::held::Held;

use super::*;

/// The built-in secret scanner's name among a held change's checks.
const SCANNER: &str = crate::hooks::gate::SCANNER;

/// A check's name in words: the secret scanner's, else the hook's.
pub(crate) fn check_words(hook: &str) -> String {
    match hook {
        SCANNER => "Secret scan".into(),
        h => h.to_string(),
    }
}

/// What a secret scan rule finds, in words.
pub(crate) fn rule_words(rule: &str) -> &str {
    match rule {
        "pkgpod-token" => "pkgpod token",
        "github-token" | "github-pat" => "GitHub token",
        "npm-token" => "npm token",
        "gitlab-token" => "GitLab token",
        "pypi-token" => "PyPI token",
        "slack-token" => "Slack token",
        "aws-access-key" => "AWS access key",
        "private-key" => "Private key",
        "npmrc-token" => ".npmrc token",
        "pypirc-password" => ".pypirc password",
        "netrc-password" => ".netrc password",
        r => r,
    }
}

/// A path inside archives, as the server joins it (`!`), as the screen
/// shows it.
pub(crate) fn inside(path: &str) -> String {
    path.replace('!', " › ")
}

/// A check's verdict in words, and its state's class: what a hook that
/// failed says instead.
fn verdict_words(verdict: &str, failed: bool) -> (&'static str, &'static str) {
    match (verdict, failed) {
        (_, true) => ("Failed", "bad"),
        ("pass", _) => ("Pass", "ok"),
        ("warn", _) => ("Warned", "warn"),
        ("quarantine", _) => ("Hold for review", "warn"),
        ("reject", _) => ("Refuse", "bad"),
        _ => ("Not known", ""),
    }
}

/// What a held change brings, in words: `hello 1.2.1`, `hello 1.2.1
/// and hello-cli 0.3.0`, `hello 1.2.1 and 2 more`; its summary where it
/// names no package version.
pub(crate) fn held_what(h: &Held) -> String {
    // A name without a version (a file at the top) has no space after.
    let each: Vec<String> = h
        .items
        .iter()
        .map(|(n, v)| format!("{n} {v}").trim_end().to_string())
        .collect();
    match &each[..] {
        [] => h.summary.clone(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, rest @ ..] => format!("{a} and {} more", rest.len()),
    }
}

/// The files a held change puts: how many, and their size.
fn files_of(h: &Held) -> (usize, u64) {
    h.changes
        .iter()
        .filter_map(|c| match &c.new {
            Some(Entry::Blob { size, .. }) => Some(*size),
            _ => None,
        })
        .fold((0, 0), |(n, s), x| (n + 1, s + x))
}

/// What a held change's checks said, each: (hook, verdict, message,
/// failed).
fn results(h: &Held) -> Vec<(String, String, String, Option<String>)> {
    h.verdicts["results"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            (
                s(&r["hook"]),
                s(&r["verdict"]),
                s(&r["message"]),
                r["failed"].as_str().map(String::from),
            )
        })
        .collect()
}

/// A message as a sentence after a name: its first letter small
/// (`Found 2 secrets` → `found 2 secrets`).
fn lower_first(t: &str) -> String {
    let mut c = t.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Why a held change is held, in a line: the check that held it and
/// what it said (the scanner's in its own words, a hook's quoted).
pub(crate) fn why_held(h: &Held) -> String {
    let all = results(h);
    let held = all
        .iter()
        .find(|(_, v, _, f)| v == "quarantine" && f.is_none());
    match held {
        Some((hook, _, m, _)) if hook == SCANNER => {
            format!("{}: {}", check_words(hook), inside(&lower_first(m)))
        }
        Some((hook, _, m, _)) if !m.is_empty() => format!("{hook}: “{m}”"),
        Some((hook, _, _, _)) => format!("{hook} said to hold it for review"),
        None => s(&h.verdicts["message"]),
    }
}

/// Time `t` as a line says when: `today 12:20`, else its day and time.
fn at_words(t: i64, now: i64) -> String {
    let w = super::repo_proxy::clock_words(t, now);
    if w.contains(' ') {
        w
    } else {
        format!("today {w}")
    }
}

/// How long until `t`, rounded up: `in 14 days`, `in 3 h`, `in 20 min`.
pub(crate) fn until(t: i64, now: i64) -> String {
    match t - now {
        d if d <= 0 => "any time now".into(),
        d if d < 3600 => format!("in {} min", (d + 59) / 60),
        d if d < 86400 => format!("in {} h", (d + 3599) / 3600),
        d if d <= 86400 => "in a day".into(),
        d => format!("in {} days", (d + 86399) / 86400),
    }
}

/// A held upload, a row of the Held for review tab.
pub struct HeldRow {
    pub id: i64,
    pub what: String,
    pub files: String,
    pub actor: String,
    pub at: String,
    pub why: String,
    /// When it goes unless released: in words and as a time (empty: it
    /// does not go).
    pub goes: String,
    pub goes_at: String,
}

#[derive(Template)]
#[template(path = "held_list.html")]
pub(crate) struct HeldListPart {
    pub(crate) repo: String,
    pub(crate) days: i64,
    pub(crate) rows: Vec<HeldRow>,
}

/// Hosted repository `repo` as `c` administers it: what its held
/// changes are read of.
fn held_repo(app: &App, c: &Caller, repo: &str) -> Result<RepoInfo> {
    let r = app.repo_for(c, repo, Role::Admin)?;
    if r.kind != Kind::Hosted {
        return Err(Error::NotFound(format!(
            "{repo} holds no uploads: only hosted repositories check them"
        )));
    }
    Ok(r)
}

/// The Held for review tab of a hosted repository (its admins): what is
/// held, the oldest first.
pub(crate) async fn held_part(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let c = v.caller.clone();
    let res = api::blocking(&app, move |app| {
        let r = held_repo(app, &c, &repo)?;
        let now = pkgpod_base::now();
        let rows = app
            .engine
            .held_changes(r.id)?
            .iter()
            .map(|h| {
                let (n, size) = files_of(h);
                HeldRow {
                    id: h.id,
                    what: held_what(h),
                    files: match n {
                        0 => String::new(),
                        1 => format!("1 file, {}", crate::serving::human(size)),
                        n => format!("{n} files, {}", crate::serving::human(size)),
                    },
                    actor: h.actor.clone(),
                    at: at_words(h.created, now),
                    why: why_held(h),
                    goes: h.expires.map(|t| until(t, now)).unwrap_or_default(),
                    goes_at: h.expires.map(|t| when(Some(t))).unwrap_or_default(),
                }
            })
            .collect();
        Ok(HeldListPart {
            days: pkgpod_engine::gate::held_days(&r),
            repo: r.name,
            rows,
        })
    })
    .await;
    match res {
        Ok(p) => render(&p),
        Err(e) => err_part(e),
    }
}

/// What a check found, a row of "What was found".
pub struct FoundRow {
    pub path: String,
    pub line: String,
    pub what: String,
    pub rule: String,
    pub preview: String,
    pub by: String,
}

/// A check, a line of "Each check".
pub struct CheckLine {
    pub name: String,
    pub said: String,
    pub state: &'static str,
    pub class: &'static str,
}

/// A file a held change puts or changes, a row of "Files".
pub struct HeldFile {
    pub path: String,
    /// What it is: the package version it is a file of, the tag it
    /// moves.
    pub what: String,
    pub size: String,
    pub sha: String,
    pub sha_short: String,
    /// Its download (a blob's only).
    pub href: String,
}

#[derive(Template)]
#[template(path = "held.html")]
pub(crate) struct HeldPage {
    pub(crate) s: Shell,
    pub(crate) repo: String,
    pub(crate) id: i64,
    pub(crate) what: String,
    pub(crate) lead: String,
    pub(crate) meta: String,
    /// Why it is held, as the notice says it (`bad`: secrets found).
    pub(crate) notice: String,
    pub(crate) notice_bad: bool,
    pub(crate) found: Vec<FoundRow>,
    pub(crate) checks: Vec<CheckLine>,
    pub(crate) files: Vec<HeldFile>,
    pub(crate) by: String,
    pub(crate) base: String,
    pub(crate) goes: String,
    /// What Release… says it does, and whether a tag it moves may stay.
    pub(crate) release_said: String,
    pub(crate) moves_tags: bool,
    pub(crate) actor: String,
}

/// One held change's page (its repository's admins).
pub(crate) async fn held_page(
    State(app): St,
    v: Viewer,
    Path((repo, id)): Path<(String, i64)>,
) -> Response {
    let s = v.shell("repos").await;
    let c = v.caller.clone();
    let res = api::blocking(&app, move |app| held_view(app, &c, &repo, id)).await;
    match res {
        Ok(mut p) => {
            p.s = s;
            render(&p)
        }
        Err(e) => page_err(s, e),
    }
}

/// Held change `id` of `repo` as its page shows it to `c`. Blocking.
fn held_view(app: &App, c: &Caller, repo: &str, id: i64) -> Result<HeldPage> {
    let r = held_repo(app, c, repo)?;
    let h = match app.engine.held_one(id) {
        Ok(h) if h.repo == r.id => h,
        Ok(_) | Err(pkgpod_engine::Error::NotFound(_)) => {
            return Err(Error::NotFound(format!(
                "no upload held for review as {id} in {repo}: released, rejected or gone"
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let f = app.engine.format(&r.format)?;
    let now = pkgpod_base::now();
    let what = held_what(&h);
    let cur = app.engine.current(&r)?.map(|v| v.seq);
    let all = results(&h);
    let secrets = all
        .iter()
        .find(|(hook, v, _, _)| hook == SCANNER && v == "quarantine")
        .map(|_| {
            h.verdicts["results"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|x| x["hook"] == SCANNER)
                .map(|x| x["findings"].as_array().map_or(0, Vec::len))
                .sum::<usize>()
        });
    let (notice, notice_bad) = match (&secrets, all.iter().find(|x| x.1 == "quarantine")) {
        (Some(n), _) => (
            format!(
                "The secret scan found {}, and {} holds uploads with secrets for review. Releasing publishes {} as {} uploaded, secrets included.",
                plural(*n, "secret"),
                r.name,
                if files_of(&h).0 == 1 {
                    "the file"
                } else {
                    "the files"
                },
                if files_of(&h).0 == 1 {
                    "it was"
                } else {
                    "they were"
                },
            ),
            true,
        ),
        (None, Some((hook, _, m, _))) if !m.is_empty() => (
            format!("{} said to hold it for review: “{m}”", check_words(hook)),
            false,
        ),
        (None, Some((hook, _, _, _))) => (
            format!("{} said to hold it for review.", check_words(hook)),
            false,
        ),
        (None, None) => (String::new(), false),
    };
    let mut found = Vec::new();
    for r in h.verdicts["results"].as_array().into_iter().flatten() {
        for x in r["findings"].as_array().into_iter().flatten() {
            let rule = s(&x["rule"]);
            found.push(FoundRow {
                path: inside(&s(&x["path"])),
                line: x["line"]
                    .as_u64()
                    .map(|l| l.to_string())
                    .unwrap_or_default(),
                what: rule_words(&rule).to_string(),
                preview: s(&x["preview"]),
                by: check_words(&s(&r["hook"])),
                rule,
            });
        }
    }
    let checks = all
        .iter()
        .map(|(hook, v, m, failed)| {
            let (state, class) = verdict_words(v, failed.is_some());
            CheckLine {
                name: check_words(hook),
                said: match (failed, hook.as_str()) {
                    (Some(why), _) => format!("It gave no answer: {why}."),
                    (None, SCANNER) => inside(m),
                    (None, _) if m.is_empty() => String::new(),
                    (None, _) => format!("“{m}”"),
                },
                state,
                class,
            }
        })
        .collect();
    let enc = |p: &str| crate::serving::percent_encode(p).replace('+', "%2B");
    let mut moves_tags = false;
    let files = h
        .changes
        .iter()
        .map(|ch| {
            let item = ch.new.as_ref().and_then(|e| f.catalog(&ch.path, e));
            let pointer = f.pointer_path(&ch.path);
            moves_tags |= pointer;
            let (size, sha, href) = match &ch.new {
                Some(Entry::Blob { sha256, size, .. }) => (
                    crate::serving::human(*size),
                    sha256.hex(),
                    format!(
                        "/api/v1/repos/{}/held/{id}/files/{}",
                        enc(&r.name),
                        enc(&ch.path)
                    ),
                ),
                _ => (String::new(), String::new(), String::new()),
            };
            let what = match (&ch.new, item, pointer) {
                (None, _, _) => "Taken out".to_string(),
                (Some(_), Some(i), true) => format!("Moves a tag to {}", i.version),
                (Some(_), None, true) => "Moves a tag".to_string(),
                (Some(_), Some(i), false) => format!("The package {} {}", i.name, i.version),
                (Some(Entry::Ref { target, .. }), None, false) => format!("Links to {target}"),
                _ => String::new(),
            };
            HeldFile {
                path: ch.path.clone(),
                what,
                size,
                sha_short: match sha.len() {
                    64 => format!("{}…{}", &sha[..4], &sha[60..]),
                    _ => String::new(),
                },
                sha,
                href,
            }
        })
        .collect();
    let at = at_words(h.created, now);
    let at_said = match at.strip_prefix("today ") {
        Some(hm) => format!("today at {hm}"),
        None => format!("on {at}"),
    };
    let days = pkgpod_engine::gate::held_days(&r);
    let goes_said = h
        .expires
        .map(|t| {
            format!(
                " If nobody does, it goes {}, on {}.",
                until(t, now),
                when(Some(t)).split(' ').next().unwrap_or_default()
            )
        })
        .unwrap_or_default();
    let lead = format!(
        "{} uploaded it {at_said}. It is not published: nobody can install it until an admin of {} releases it.{goes_said}",
        h.actor, r.name
    );
    let base = match (h.base, cur) {
        (Some(b), Some(c)) if b == c => format!("v{b}, still the current version"),
        (Some(b), Some(c)) => format!("v{b}; the current version is v{c}"),
        (Some(b), None) => format!("v{b}"),
        (None, _) => "No version: the repository was empty".into(),
    };
    let release_said = format!(
        "It is published as uploaded{}; the checks do not run again. This makes v{}.",
        match secrets {
            Some(n) => format!(", with the {} the scan found", plural(n, "secret")),
            None => String::new(),
        },
        cur.unwrap_or(0) + 1
    );
    Ok(HeldPage {
        s: Shell::anon(),
        repo: r.name.clone(),
        id,
        meta: match h.base {
            Some(b) => format!("Held change {id}, made on top of v{b}"),
            None => format!("Held change {id}"),
        },
        what,
        lead,
        notice,
        notice_bad,
        found,
        checks,
        files,
        by: format!("{}, {}", h.actor, at),
        base,
        goes: h
            .expires
            .map(|t| {
                format!(
                    "{}, after {}'s {}",
                    when(Some(t)),
                    r.name,
                    plural(days as usize, "day")
                )
            })
            .unwrap_or_default(),
        release_said,
        moves_tags,
        actor: h.actor.clone(),
    })
}

/// What a held change brings, read as its repository's admin `c` may:
/// to say what Release… and Reject… did.
async fn held_said(app: &Arc<App>, v: &Viewer, repo: &str, id: i64) -> Result<String> {
    let (c, repo) = (v.caller.clone(), repo.to_string());
    api::blocking(app, move |app| {
        let r = held_repo(app, &c, &repo)?;
        match app.engine.held_one(id) {
            Ok(h) if h.repo == r.id => Ok(held_what(&h)),
            Ok(_) | Err(pkgpod_engine::Error::NotFound(_)) => Err(Error::NotFound(format!(
                "no upload held for review as {id} in {repo}: released, rejected or gone"
            ))),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

/// A change done: the browser goes to `to` (`HX-Redirect`), where a
/// toast says `text` (app.js keeps it over the redirect).
pub(crate) fn done_then(text: &str, to: &str) -> Response {
    let mut r = msg(true, text);
    if let Ok(h) = HeaderValue::from_str(to) {
        r.headers_mut().insert("HX-Redirect", h);
    }
    triggered(&mut r, json!({ "pkgpod-made": { "text": text } }));
    r
}

/// Release…: publishes a held upload as it was uploaded (its checks not
/// run again); then the repository's version it made.
pub(crate) async fn held_release_c(
    State(app): St,
    v: Viewer,
    Path((repo, id)): Path<(String, i64)>,
) -> Response {
    let what = match held_said(&app, &v, &repo, id).await {
        Ok(w) => w,
        Err(e) => return err_part(e),
    };
    let res = api::held::held_release(State(app), v.who(), Path((repo.clone(), id))).await;
    match res {
        Ok(Json(out)) => {
            let (text, to) = match out["version"].as_i64() {
                Some(n) => (
                    format!("Released {what}, making v{n}."),
                    format!(
                        "/r/{}?tab=versions&v={n}",
                        crate::serving::percent_encode(&repo)
                    ),
                ),
                None => (
                    format!("Released {what}: nothing changed."),
                    format!("/r/{}?tab=held", crate::serving::percent_encode(&repo)),
                ),
            };
            done_then(&text, &to)
        }
        Err(e) if e.status() == StatusCode::CONFLICT => {
            msg(false, format!("Not released: {}", told(e)))
        }
        Err(e) => err_part(e),
    }
}

/// Reject…: a held upload goes, never published; why, where given.
pub(crate) async fn held_reject_c(
    State(app): St,
    v: Viewer,
    Path((repo, id)): Path<(String, i64)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let what = match held_said(&app, &v, &repo, id).await {
        Ok(w) => w,
        Err(e) => return err_part(e),
    };
    // Kept in the audit row and the `rejected` webhook.
    let reason = form_get(&form, "reason").trim().to_string();
    let body = match reason.as_str() {
        "" => axum::body::Bytes::new(),
        why => serde_json::to_vec(&serde_json::json!({ "reason": why }))
            .expect("a JSON value")
            .into(),
    };
    let held = Path((repo.clone(), id));
    // Lane d (P10b): what goes, asked first.
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    let at = format!(
        "/c/r/{}/held/{id}/reject",
        crate::serving::percent_encode(&repo)
    );
    match api::held::held_reject(State(app), v.who(), held, Query(q), body).await {
        Ok(_) => done_then(
            &format!("Rejected {what}."),
            &format!("/r/{}?tab=held", crate::serving::percent_encode(&repo)),
        ),
        Err(e) => super::confirm::or_err(e, &at, &form, "Reject"),
    }
}

/// How many uploads are held for review in each hosted repository, and
/// since when (the oldest): one read of the held table, grouped. For
/// what needs the viewer ([`attention()`]), on every page.
pub(crate) fn held_counts(app: &App) -> HashMap<i64, (i64, i64)> {
    app.db
        .read(|c| {
            let mut st =
                c.prepare_cached("SELECT repo, COUNT(*), MIN(created) FROM held GROUP BY repo")?;
            st.query_map([], |x| Ok((x.get(0)?, (x.get(1)?, x.get(2)?))))?
                .collect::<rusqlite::Result<HashMap<i64, (i64, i64)>>>()
        })
        .unwrap_or_default()
}

/// What needs repository `r`'s admin of the `n` uploads held in it, the
/// oldest made at `oldest`: a line of the home page, counted by the
/// bell.
pub(crate) fn held_notice(r: &RepoInfo, n: i64, oldest: i64, now: i64) -> Notice {
    let since = super::repo_proxy::clock_words(oldest, now);
    Notice {
        level: "warn",
        subject: r.name.clone(),
        text: match n {
            1 => format!("has an upload held for review, since {since}."),
            2 => format!("has 2 uploads held for review, the older one since {since}."),
            n => format!("has {n} uploads held for review, the oldest since {since}."),
        },
        href: format!("/r/{}?tab=held", crate::serving::percent_encode(&r.name)),
        action: "Review them",
        wide: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(items: &[(&str, &str)], verdicts: Value) -> Held {
        Held {
            id: 12,
            repo: 1,
            base: Some(44),
            changes: Vec::new(),
            items: items
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            actor: "bob".into(),
            origin: pkgpod_engine::Origin::Upload,
            provenance: None,
            admin: false,
            verdicts,
            summary: "upload".into(),
            created: 0,
            expires: None,
        }
    }

    /// A held upload is said by what it brings and why it is held: the
    /// scanner in its own words (archives' paths with ›), a hook quoted.
    #[test]
    fn console_held_says_what_and_why() {
        let scan = json!({"verdict": "quarantine", "message": "m", "results": [
            {"hook": "secrets", "verdict": "quarantine",
             "message": "Found 2 secrets, the first a gitlab-token in hello.tgz!package/.npmrc, line 2",
             "findings": [], "notes": []},
            {"hook": "license-check", "verdict": "pass", "message": "ok", "findings": [], "notes": []}]});
        let h = held(&[("hello", "1.2.1")], scan);
        assert_eq!(held_what(&h), "hello 1.2.1");
        assert_eq!(
            why_held(&h),
            "Secret scan: found 2 secrets, the first a gitlab-token in hello.tgz › package/.npmrc, line 2"
        );
        let hook = json!({"verdict": "quarantine", "message": "m", "results": [
            {"hook": "license-check", "verdict": "quarantine", "message": "GPL needs a look",
             "findings": [], "notes": []}]});
        let h = held(&[("a", "1"), ("b", "2"), ("c", "3")], hook);
        assert_eq!(held_what(&h), "a 1 and 2 more");
        assert_eq!(why_held(&h), "license-check: “GPL needs a look”");
        assert_eq!(
            held_what(&held(&[("a", "1"), ("b", "2")], json!({}))),
            "a 1 and b 2"
        );
        assert_eq!(held_what(&held(&[], json!({}))), "upload");
        assert_eq!(verdict_words("quarantine", false).0, "Hold for review");
        assert_eq!(verdict_words("pass", true), ("Failed", "bad"));
        assert_eq!(rule_words("gitlab-token"), "GitLab token");
        assert_eq!(rule_words("made-up"), "made-up");
        assert_eq!(until(100 + 14 * 86400, 100), "in 14 days");
        assert_eq!(until(14 * 86400 - 5, 0), "in 14 days");
        assert_eq!(until(100 + 90, 100), "in 2 min");
    }
}
