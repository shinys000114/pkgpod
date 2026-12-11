// SPDX-License-Identifier: AGPL-3.0-only

//! Server → Hooks: the server's hooks ([`crate::hooks::defs`]), checks
//! an upload goes through before it is published and programs told of
//! each new version after, as its admins add, change, test and remove
//! them. Repositories pick theirs in their settings (Checks before
//! publishing, After publishing). Not the webhooks of Webhooks and
//! publishing ([`super::schedules::hook_set`]), which tell other
//! services and cannot stop anything.
//!
//! Add hook and Change… open one drawer, filled by the button that
//! opens it (app.js, lane c: `data-fill`); a command is one argument a
//! line, an HTTP hook an address and a secret, never shown again. A
//! hook's row shows its last deliveries after publishing, as Webhooks
//! shows a webhook's: Send again sends one that did not go again, now.

use crate::hooks::defs::{self, HookDef};

use super::*;

/// A hook, a row of the list.
pub struct HookLine {
    pub name: String,
    /// What it is: `A command on this server`, `An HTTP address,
    /// signed`.
    pub runs: &'static str,
    /// Its command (a space between arguments) or address.
    pub what: String,
    /// How long it may take: `60 s`.
    pub time: String,
    /// The repositories that run it.
    pub used_by: Vec<String>,
    /// Why it cannot be removed ("": it can).
    pub off: String,
    /// What Change… fills the drawer with, and Remove… its modal.
    pub change: String,
    pub remove: String,
    /// Its last deliveries after publishing, newest first.
    pub told: Vec<Told>,
}

/// How many deliveries after publishing a hook's row shows.
const TOLD: usize = 3;

/// A delivery to a hook after publishing, as its row shows it.
pub struct Told {
    /// Its id.
    pub id: i64,
    /// Its colour: ok, run, warn or bad.
    pub class: &'static str,
    /// What came of it: `Told`, `Waiting`, `Trying again`, `Failed`.
    pub word: &'static str,
    /// What it told of: `acme version 2`.
    pub what: String,
    /// When it ended, or was queued.
    pub when: String,
    /// Its tries, and why the last one did not go; when it is tried
    /// again.
    pub more: String,
    /// Whether it did not go (trying again, or failed): Send again.
    pub again: bool,
}

/// Delivery `d` as the API lists it ([`crate::hooks::after::deliveries`]),
/// in words.
fn told_of(d: &Value) -> Told {
    let tries = d["attempts"].as_i64().unwrap_or(0);
    let (class, word) = match (d["state"].as_str().unwrap_or(""), tries) {
        ("ok", _) => ("ok", "Told"),
        ("pending", 0) => ("run", "Waiting"),
        ("pending", _) => ("warn", "Trying again"),
        _ => ("bad", "Failed"),
    };
    let p = &d["payload"];
    let what = match (p["repo"].as_str(), p["version"].as_i64()) {
        (Some(r), Some(n)) => format!("{r} version {n}"),
        _ => s(&d["event"]),
    };
    let mut more = Vec::new();
    if tries > 1 {
        more.push(format!("{tries} tries"));
    }
    let error = s(&d["error"]);
    if !error.is_empty() {
        more.push(error);
    }
    if word == "Trying again" {
        more.push(format!("again at {}", when(d["next_try"].as_i64())));
    }
    Told {
        id: d["id"].as_i64().unwrap_or(0),
        class,
        word,
        what,
        when: when(d["done"].as_i64().or(d["created"].as_i64())),
        more: more.join("; "),
        again: matches!(word, "Trying again" | "Failed"),
    }
}

/// Server → Hooks, drawn into the Server page.
#[derive(Template)]
#[template(path = "server_hooks.html")]
pub(crate) struct HooksPart {
    pub(crate) hooks: Vec<HookLine>,
    /// What Add hook fills the drawer with.
    pub(crate) add: String,
}

/// The hook drawer's values: `mode` add or change, and the rest.
fn fill_of(mode: &str, h: Option<&HookDef>) -> String {
    let kind = match h {
        Some(h) if h.url.is_some() => "http",
        _ => "command",
    };
    json!({
        "for": mode,
        "mode": mode,
        "name": h.map_or("", |h| h.name.as_str()),
        "kind": kind,
        "argv": h.and_then(|h| h.argv.as_ref()).map(|a| a.join("\n")).unwrap_or_default(),
        "url": h.and_then(|h| h.url.clone()).unwrap_or_default(),
        "secret": "",
        "timeout_secs": h.and_then(|h| h.timeout_secs).unwrap_or(defs::TIMEOUT).to_string(),
    })
    .to_string()
}

/// A hook as its row shows it.
fn line_of(h: &HookDef) -> HookLine {
    let (runs, what) = match (&h.argv, &h.url) {
        (Some(a), _) => ("A command on this server", a.join(" ")),
        (_, Some(u)) if h.has_secret => ("An HTTP address, signed", u.clone()),
        (_, Some(u)) => ("An HTTP address", u.clone()),
        _ => ("Not known", String::new()),
    };
    let off = match &h.used_by[..] {
        [] => String::new(),
        [one] => format!("{one} runs it: take it out of {one}'s settings first."),
        more => format!(
            "{} run it: take it out of their settings first.",
            more.join(", ")
        ),
    };
    HookLine {
        name: h.name.clone(),
        runs,
        what,
        time: format!("{} s", h.timeout_secs.unwrap_or(defs::TIMEOUT)),
        used_by: h.used_by.clone(),
        off,
        change: fill_of("change", Some(h)),
        remove: json!({ "name": h.name }).to_string(),
        told: Vec::new(),
    }
}

/// Server → Hooks, drawn (server admins; blocking).
pub(crate) fn hooks_part(app: &App) -> Result<String> {
    let hooks = defs::list(app)?
        .iter()
        .map(|h| {
            let mut l = line_of(h);
            let sent = crate::hooks::after::deliveries(app, &h.name, TOLD)?;
            l.told = sent.iter().map(told_of).collect();
            Ok(l)
        })
        .collect::<Result<_>>()?;
    HooksPart {
        hooks,
        add: fill_of("add", None),
    }
    .render()
    .map_err(|e| Error::Invalid(format!("template: {e}")))
}

/// Add hook and Change…: `mode` (add, change), `name`, `kind`
/// (command, http), `argv` (one argument a line), `url`, `secret` (an
/// HTTP hook's; left empty on a change, the one set stays) and
/// `timeout_secs`.
pub(crate) async fn server_hook_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let has = |k: &str| form.iter().any(|(n, _)| n == k);
    let f = |k: &str| form_get(&form, k).trim().to_string();
    let name = f("name");
    let argv: Option<Vec<String>> = has("argv").then(|| {
        form_get(&form, "argv")
            .lines()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(String::from)
            .collect()
    });
    let url = has("url").then(|| f("url"));
    let secret = Some(f("secret")).filter(|s| !s.is_empty());
    let timeout = match f("timeout_secs") {
        t if t.is_empty() => None,
        t => match t.parse::<i64>() {
            Ok(n) => Some(n),
            Err(_) => {
                return err_part(Error::field(
                    "timeout_secs",
                    "a hook's time is a number of seconds",
                ));
            }
        },
    };
    let mut body = json!({});
    if let Some(a) = argv {
        body["argv"] = json!(a);
    }
    if let Some(u) = url {
        body["url"] = json!(u);
    }
    if let Some(s) = secret {
        body["secret"] = json!(s);
    }
    if let Some(t) = timeout {
        body["timeout_secs"] = json!(t);
    }
    if f("mode") == "change" {
        let ch = match serde_json::from_value(body) {
            Ok(c) => c,
            Err(e) => return err_part(Error::Invalid(e.to_string())),
        };
        return match api::hooks::hook_patch(State(app), v.who(), Path(name.clone()), Json(ch)).await
        {
            Ok(_) => done_again(&format!("Changed hook {name}.")),
            Err(e) => err_part(e),
        };
    }
    body["name"] = json!(name);
    body["kind"] = json!(f("kind"));
    let d = match serde_json::from_value(body) {
        Ok(d) => d,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    match api::hooks::hook_create(State(app), v.who(), Json(d)).await {
        Ok(_) => done_again(&format!("Added hook {name}.")),
        Err(e) => err_part(e),
    }
}

/// Send again: hook `name`'s delivery `id` after publishing, now.
pub(crate) async fn server_hook_retry(
    State(app): St,
    v: Viewer,
    Path((name, id)): Path<(String, i64)>,
) -> Response {
    match api::hooks::hook_retry(State(app), v.who(), Path((name.clone(), id))).await {
        Ok(_) => done_again(&format!("Sending the delivery to {name} again.")),
        Err(e) => err_part(e),
    }
}

/// Remove…: hook `name`, which no repository runs.
pub(crate) async fn server_hook_remove(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let name = form_get(&form, "name").trim().to_string();
    match api::hooks::hook_delete(State(app), v.who(), Path(name.clone())).await {
        Ok(_) => done_again(&format!("Removed hook {name}.")),
        Err(e) => err_part(e),
    }
}

/// What a hook's test said, under the list.
#[derive(Template)]
#[template(path = "hook_tested.html")]
pub(crate) struct HookTested {
    /// Its colour: ok, warn or bad.
    pub(crate) class: &'static str,
    pub(crate) head: String,
    pub(crate) message: String,
    pub(crate) then: &'static str,
}

/// What hook `name` said of a sample upload, in words.
fn tested(name: &str, r: &Value) -> HookTested {
    // Its reason, or what it wrote where it gave none.
    let message = match s(&r["message"]) {
        m if m.is_empty() => s(&r["output"]),
        m => m,
    };
    if let Some(why) = r["failed"].as_str() {
        return HookTested {
            class: "bad",
            head: format!("{name} failed: {why}."),
            message: String::new(),
            then: "A repository that runs it before publishing says whether that refuses the upload or lets it through; after publishing, it is tried again later.",
        };
    }
    let (class, said, then) = match r["verdict"].as_str().unwrap_or("") {
        "pass" => ("ok", "pass", ""),
        "warn" => (
            "warn",
            "warn",
            "An upload it says this of would be published with a warning.",
        ),
        "quarantine" => (
            "warn",
            "hold for review",
            "An upload it says this of would be held.",
        ),
        "reject" => (
            "bad",
            "refuse",
            "An upload it says this of would be refused.",
        ),
        v => ("", v, ""),
    };
    HookTested {
        class,
        head: format!("{name} said {said}"),
        message,
        then,
    }
}

/// Test: hook `name` run on a sample upload (one file,
/// hello-1.0.0.txt); what it said.
pub(crate) async fn server_hook_test(
    State(app): St,
    v: Viewer,
    Path(name): Path<String>,
) -> Response {
    match api::hooks::hook_test(State(app), v.who(), Path(name.clone())).await {
        Ok(Json(r)) => render(&tested(&name, &r)),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hook's row says what it runs, and why it cannot be removed
    /// while a repository runs it; a test what the hook said.
    #[test]
    fn console_hooks_say_what_they_run() {
        let h: HookDef = serde_json::from_value(json!({
            "name": "license-check",
            "argv": ["/usr/bin/true", "--strict"],
            "used_by": ["acme"],
        }))
        .unwrap();
        let l = line_of(&h);
        assert_eq!(l.runs, "A command on this server");
        assert_eq!(l.what, "/usr/bin/true --strict");
        assert_eq!(l.time, "60 s");
        assert_eq!(l.off, "acme runs it: take it out of acme's settings first.");
        let fill: Value = serde_json::from_str(&l.change).unwrap();
        assert_eq!(fill["argv"], "/usr/bin/true\n--strict");
        assert_eq!(fill["for"], "change");
        let t = tested(
            "x",
            &json!({"verdict": "quarantine", "message": "Unknown."}),
        );
        assert_eq!(
            (t.class, t.head.as_str()),
            ("warn", "x said hold for review")
        );
        let t = tested(
            "x",
            &json!({"verdict": "pass", "failed": "timed out after 2 s"}),
        );
        assert_eq!(t.head, "x failed: timed out after 2 s.");
    }

    /// A delivery after publishing says what came of it, what it told
    /// of, its tries and why the last one did not go; one that did not
    /// go may be sent again.
    #[test]
    fn console_hooks_say_what_they_were_told() {
        let d = |state: &str, attempts: i64, error: &str| {
            json!({"id": 7, "state": state, "attempts": attempts, "error": error, "event": "version",
                   "status": null, "created": 0, "next_try": null, "done": null,
                   "payload": {"event": "version", "repo": "acme", "version": 2}})
        };
        let t = told_of(&d("ok", 2, ""));
        assert_eq!(
            (t.class, t.word, t.what.as_str()),
            ("ok", "Told", "acme version 2")
        );
        assert_eq!((t.more.as_str(), t.id, t.again), ("2 tries", 7, false));
        let t = told_of(&d("pending", 0, ""));
        assert_eq!((t.class, t.word, t.more.as_str()), ("run", "Waiting", ""));
        assert!(!t.again);
        let t = told_of(&d("pending", 1, "answered 500: no"));
        assert_eq!((t.class, t.word, t.again), ("warn", "Trying again", true));
        assert!(
            t.more.starts_with("answered 500: no; again at "),
            "{}",
            t.more
        );
        let t = told_of(&d("failed", 5, "exited with 3"));
        assert_eq!((t.class, t.word, t.again), ("bad", "Failed", true));
        assert_eq!(t.more, "5 tries; exited with 3");
    }
}
