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
//! line, an HTTP hook an address and a secret, never shown again.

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
    }
}

/// Server → Hooks, drawn (server admins; blocking).
pub(crate) fn hooks_part(app: &App) -> Result<String> {
    let hooks = defs::list(app)?.iter().map(line_of).collect();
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
}
