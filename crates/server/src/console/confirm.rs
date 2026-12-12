// SPDX-License-Identifier: AGPL-3.0-only

//! Lane d (P10b): a change that cannot be undone, asked first
//! ([`crate::destroy`]): where the API answers 428, the form's result
//! area shows what it loses and a button that sends the same form again
//! with the confirm id (`confirm_id`).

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

#[derive(Template)]
#[template(path = "confirm.html")]
struct Panel {
    id: String,
    said: String,
    names: Vec<String>,
    more: usize,
    path: String,
    vals: String,
    label: String,
    /// The form the button submits again (its fields as they are then,
    /// with the id), in place of `path` and `vals`.
    form: String,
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
    panel(e, path, form, label, "")
}

/// [`or_err`] for a form of the page, `form_id`, whose button submits it
/// again (a sparse form sends what was changed in it then).
pub(crate) fn or_err_form(e: Error, form_id: &str, label: &str) -> Response {
    panel(e, "", &[], label, form_id)
}

fn panel(e: Error, path: &str, form: &[(String, String)], label: &str, form_id: &str) -> Response {
    let Error::ConfirmRequired {
        loss,
        confirm,
        said,
        ..
    } = e
    else {
        return err_part(e);
    };
    let mut vals = Map::new();
    for (k, v) in form.iter().filter(|(k, _)| k != FIELD) {
        match vals.get_mut(k) {
            Some(Value::Array(a)) => a.push(json!(v)),
            Some(one) => *one = json!([one.clone(), v]),
            None => {
                vals.insert(k.clone(), json!(v));
            }
        }
    }
    vals.insert(FIELD.into(), json!(confirm));
    let all: Vec<String> = loss["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(String::from))
        .collect();
    let more = all.len().saturating_sub(NAMES);
    render(&Panel {
        id: confirm,
        said,
        names: all.into_iter().take(NAMES).collect(),
        more,
        path: path.to_string(),
        vals: Value::Object(vals).to_string(),
        label: label.to_string(),
        form: form_id.to_string(),
    })
}
