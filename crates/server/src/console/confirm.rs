// SPDX-License-Identifier: AGPL-3.0-only

//! Lane d (P10b): a change that cannot be undone, asked first
//! ([`crate::destroy`]): where the API answers 428, the form's result
//! area gets what it loses and a button that sends the same form again
//! with the confirm id (`confirm_id`).
//!
//! Lane c (P10c): drawn as one modal (app.js, lane c's section, lifts it
//! over the page and sends its answer back to the form's result area):
//! the loss's words and names, "This cannot be undone", the repository's
//! name to type where one is deleted, what can be done instead where
//! there is such a thing, and the button. The contract stays: the answer
//! carries `data-confirm="<id>"`, and the button sends the form again
//! with `confirm_id`. One who may not destroy there (403
//! `destroy_required`) is told so in the same modal, "Not saved".

use askama::Template;
use axum::response::Response;
use serde_json::{Map, Value, json};

use super::{err_part, render};
use crate::Error;

/// The form field a confirm id comes back in (`confirm` is the typed
/// name of a repository to delete).
pub(crate) const FIELD: &str = "confirm_id";

/// The names a panel lists at most.
const NAMES: usize = 20;

/// What can be done in place of a change that cannot be undone: a line
/// saying it, and a button that posts `vals` to `post`.
pub struct Instead {
    pub line: String,
    pub label: String,
    pub post: String,
    pub vals: String,
    /// A page to go to instead of a change to post (empty: post).
    pub href: String,
}

#[derive(Template)]
#[template(path = "confirm.html")]
struct Panel {
    id: String,
    title: String,
    said: String,
    names: Vec<String>,
    more: usize,
    path: String,
    vals: String,
    label: String,
    /// The form the button submits again (its fields as they are then,
    /// with the id), in place of `path` and `vals`.
    form: String,
    /// The name to type before the button is on (a repository deleted).
    typed: String,
    /// What follows "This cannot be undone".
    never: String,
    /// Nothing goes for good (a quota that starts refusing).
    lossless: bool,
    instead: Option<Instead>,
    /// One who may not: why, and who may (the modal says "Not saved"
    /// or "Not done" and has no button but Close).
    refused: String,
    hint: String,
}

/// The confirm id `form` sends back, if any.
pub(crate) fn id_of(form: &[(String, String)]) -> Option<String> {
    form.iter()
        .find(|(k, _)| k == FIELD)
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty())
}

/// `form` without its confirm id.
pub(crate) fn without(form: Vec<(String, String)>) -> Vec<(String, String)> {
    form.into_iter().filter(|(k, _)| k != FIELD).collect()
}

/// What a console form at `path`, which sent `form`, shows of error `e`:
/// a 428's loss and a button labelled `label` that sends the form again
/// with its id; any other, as an error beside the form.
pub(crate) fn or_err(e: Error, path: &str, form: &[(String, String)], label: &str) -> Response {
    panel(e, path, form, label, "", "")
}

/// Lane p (P10e): [`or_err`] whose modal is titled `title` (a master
/// token's: "Delete apt-hosts and its 2 host tokens?").
pub(crate) fn or_err_titled(
    e: Error,
    path: &str,
    form: &[(String, String)],
    label: &str,
    title: &str,
) -> Response {
    panel(e, path, form, label, "", title)
}

/// [`or_err`] for a form of the page, `form_id`, whose button submits it
/// again (a sparse form sends what was changed in it then).
pub(crate) fn or_err_form(e: Error, form_id: &str, label: &str) -> Response {
    panel(e, "", &[], label, form_id, "")
}

/// Whether 428 `e` loses nothing for good: a quota that starts refusing
/// is all it says.
pub(crate) fn lossless(e: &Error) -> bool {
    let Error::ConfirmRequired { loss, .. } = e else {
        return false;
    };
    let none = |k: &str| loss[k].as_u64().unwrap_or(0) == 0;
    loss.get("quota").is_some() && none("versions") && none("files") && none("held")
}

/// The modal of a change one may not make in repository `repo` for
/// what it would destroy there: `what` ("Saving these settings") and
/// its title ("Not saved").
pub(crate) fn not_saved(repo: &str, what: &str, title: &str) -> Response {
    render(&Panel {
        title: title.into(),
        refused: format!(
            "{what} deletes from {repo} for good, and what you are given on {repo} does not \
             let you delete for good."
        ),
        hint: format!(
            "A server admin can do it, or can change what you are given on {repo} to Can manage."
        ),
        ..blank()
    })
}

fn blank() -> Panel {
    Panel {
        id: String::new(),
        title: String::new(),
        said: String::new(),
        names: Vec::new(),
        more: 0,
        path: String::new(),
        vals: String::new(),
        label: String::new(),
        form: String::new(),
        typed: String::new(),
        never: String::new(),
        lossless: false,
        instead: None,
        refused: String::new(),
        hint: String::new(),
    }
}

/// The parts of console path `path` (`/c/r/acme/delete`), decoded.
fn parts(path: &str) -> Vec<String> {
    path.trim_matches('/')
        .split('/')
        .map(|p| String::from_utf8_lossy(&pkgpod_base::percent::percent_decode(p)).into_owned())
        .collect()
}

/// What the modal of a change at `path` says beside the loss: its title,
/// what follows "This cannot be undone", the name to type, and what can
/// be done instead.
fn words(path: &str, label: &str) -> (String, String, String, Option<Instead>) {
    let p = parts(path);
    let p: Vec<&str> = p.iter().map(String::as_str).collect();
    let mut title = format!("{label}?");
    let mut never = String::new();
    let mut typed = String::new();
    let mut instead = None;
    match p.as_slice() {
        ["c", "r", repo, "delete"] => {
            title = format!("Delete {repo}?");
            never = format!(". Installs from {repo} fail after this.");
            typed = repo.to_string();
        }
        ["c", "r", _, "held", _, "reject"] => title = "Reject this upload?".into(),
        ["c", "r", _, "settings"] => title = "Save these settings?".into(),
        ["c", "settings"] => title = "Keep fewer days of records?".into(),
        ["c", "keys", key, "delete"] => title = format!("Remove the signing key {key}?"),
        ["c", "users", user, "delete"] => {
            title = format!("Delete {user}?");
            never = ". What they did stays in the audit log.".into();
            // Lock out is the offboard plan (answer 5 of 10c): its page
            // says what goes and applies it.
            instead = Some(Instead {
                line: format!(
                    "To stop {user} signing in and keep that they had an account, lock them \
                     out instead."
                ),
                label: "Lock out instead".into(),
                post: String::new(),
                vals: String::new(),
                href: format!(
                    "/people/{}/offboard",
                    pkgpod_base::percent::percent_encode(user)
                ),
            });
        }
        ["c", "teams", team, "delete"] => title = format!("Delete {team}?"),
        ["c", "signin", name, "delete"] => {
            title = format!("Remove {name}?");
            never = ": adding it again links nobody back.".into();
            instead = Some(Instead {
                line: "To stop sign-ins through it for now, turn it off instead: links and team \
                       places stay."
                    .into(),
                label: "Turn off instead".into(),
                post: path.trim_end_matches("/delete").to_string(),
                vals: json!({"enabled": "false"}).to_string(),
                href: String::new(),
            });
        }
        _ => {}
    }
    (title, never, typed, instead)
}

fn panel(
    e: Error,
    path: &str,
    form: &[(String, String)],
    label: &str,
    form_id: &str,
    titled: &str,
) -> Response {
    let lossless = lossless(&e);
    let (said, loss, confirm) = match e {
        Error::ConfirmRequired {
            loss,
            confirm,
            said,
            ..
        } => (said, loss, confirm),
        // Asked of one who may not destroy there: said in the modal, in
        // the console's words (the API's name the CLI).
        Error::DestroyRequired(_) => {
            let p = parts(path);
            let p: Vec<&str> = p.iter().map(String::as_str).collect();
            return match p.as_slice() {
                ["c", "r", repo, "settings"] => {
                    not_saved(repo, "Saving these settings", "Not saved")
                }
                ["c", "r", repo, "held", _, "reject"] => {
                    not_saved(repo, "Rejecting this upload", "Not rejected")
                }
                ["c", "r", repo, ..] => not_saved(repo, "This", "Not done"),
                _ => err_part(Error::DestroyRequired(
                    "you may not do what cannot be undone".into(),
                )),
            };
        }
        e => return err_part(e),
    };
    let (mut title, never, typed, instead) = words(path, label);
    if lossless {
        title = "Start refusing uploads?".into();
    } else if form_id == "set-form" {
        title = "Save these settings?".into();
    } else if !titled.is_empty() {
        title = titled.into();
    }
    let mut vals = Map::new();
    // The name typed comes from the modal's own box.
    for (k, v) in form
        .iter()
        .filter(|(k, _)| k != FIELD && (typed.is_empty() || k != "confirm"))
    {
        match vals.get_mut(k) {
            Some(Value::Array(a)) => a.push(json!(v)),
            Some(one) => *one = json!([one.clone(), v]),
            None => {
                vals.insert(k.clone(), json!(v));
            }
        }
    }
    vals.insert(FIELD.into(), json!(confirm));
    // A quota's refusal is said once, in the line above the names.
    let all: Vec<String> = loss["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(String::from))
        .filter(|n| loss["quota"].as_str() != Some(n.as_str()))
        .collect();
    let more = all.len().saturating_sub(NAMES);
    render(&Panel {
        id: confirm,
        title,
        said,
        names: all.into_iter().take(NAMES).collect(),
        more,
        path: path.to_string(),
        vals: Value::Object(vals).to_string(),
        label: label.to_string(),
        form: form_id.to_string(),
        typed,
        never,
        lossless,
        instead,
        refused: String::new(),
        hint: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body(r: Response) -> String {
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    fn asked(said: &str, loss: Value) -> Error {
        Error::ConfirmRequired {
            message: said.into(),
            said: said.into(),
            loss: Box::new(loss),
            confirm: "abc123".into(),
        }
    }

    /// The modal keeps the contract (the id in data-confirm, the form
    /// again with confirm_id), lists at most 20 names, asks the typed
    /// name of a repository deleted only, and offers Turn off instead of
    /// removing a sign-in integration.
    #[tokio::test]
    async fn the_modal_keeps_the_contract() {
        let names: Vec<String> = (0..23).map(|i| format!("hello 1.0.{i}")).collect();
        let e = asked("Deleting acme loses 23 versions.", json!({"names": names}));
        let form = vec![("confirm".to_string(), "acme".to_string())];
        let b = body(or_err(e, "/c/r/acme/delete", &form, "Delete acme")).await;
        assert!(b.contains("data-confirm=\"abc123\""), "{b}");
        assert!(
            b.contains("Delete acme?") && b.contains("and 3 more"),
            "{b}"
        );
        assert!(
            b.contains("hello 1.0.19") && !b.contains("hello 1.0.20"),
            "{b}"
        );
        assert!(
            b.contains("data-typed=\"acme\"") && b.contains("disabled"),
            "{b}"
        );
        // The typed name comes from the modal's box, not the first form.
        assert!(!b.contains("&#34;confirm&#34;:&#34;acme&#34;"), "{b}");
        assert!(b.contains("confirm_id"), "{b}");
        let e = asked(
            "Removing sign-in integration sso unlinks 1 account.",
            json!({}),
        );
        let b = body(or_err(e, "/c/signin/sso/delete", &[], "Remove")).await;
        assert!(
            b.contains("Turn off instead") && b.contains("/c/signin/sso"),
            "{b}"
        );
        assert!(!b.contains("data-typed"), "{b}");
        let e = asked("This change loses 2 versions.", json!({}));
        let b = body(or_err_form(e, "set-form", "Save and delete them")).await;
        assert!(
            b.contains("form=\"set-form\"") && b.contains("name=\"confirm_id\""),
            "{b}"
        );
        assert!(b.contains("This cannot be undone"), "{b}");
        assert!(b.contains("<h2>Save these settings?</h2>"), "{b}");
    }

    /// A quota that starts refusing loses nothing: no "cannot be undone";
    /// one who may not destroy is told so in the console's words, with
    /// no id to send again.
    #[tokio::test]
    async fn refusing_loses_nothing_and_a_refusal_is_not_saved() {
        let e = asked(
            "acme holds 2 MiB, past a 1 MiB quota.",
            json!({"versions": 0, "files": 0, "held": 0, "quota": "acme holds 2 MiB"}),
        );
        assert!(lossless(&e));
        let b = body(or_err_form(e, "set-form", "Save and refuse")).await;
        assert!(
            !b.contains("cannot be undone") && b.contains("Nothing is deleted"),
            "{b}"
        );
        let e = Error::DestroyRequired("bob may not do what cannot be undone to acme".into());
        let b = body(or_err(e, "/c/r/acme/settings", &[], "Save")).await;
        assert!(
            b.contains("Not saved") && b.contains("class=\"error\""),
            "{b}"
        );
        assert!(
            b.contains("delete for good") && !b.contains("data-confirm"),
            "{b}"
        );
        assert!(!b.contains("pkgpod grant"), "{b}");
    }
}
