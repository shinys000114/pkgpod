// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): an upload's dry run (`dry_run=1`), at
//! `POST /api/v1/repos/{repo}/upload` (a raw body or a form) and at a
//! PUT to a repository's address: run as the upload up to its commit
//! ([`pkgpod_engine::Engine::dry_run`]), committed nowhere, calling no
//! hook. Answered 200 whatever it would do: what each file was read as,
//! and where it would be refused, the status and words of that refusal.
//! A refusal for want of rights is answered as it is.

use pkgpod_engine::gate::Verdict;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{DryRun, RepoInfo};
use serde_json::{Value, json};

use crate::{App, Error};

/// What the answer says of hooks.
pub(crate) const NO_HOOK: &str = "a dry run calls none of the repository's hooks (hooks_before); the built-in secret scanner reads its files as an upload's";

/// Whether query `q` asks for a dry run.
pub(crate) fn asked(q: Option<&str>) -> bool {
    let params = crate::serving::query_params(q.unwrap_or(""));
    yes(params.get("dry_run"))
}

/// Whether an upload's params ask for a dry run; the parameter taken
/// out of them, which the format does not read.
pub(crate) fn take(params: &mut Value) -> bool {
    let v = params.as_object_mut().and_then(|m| m.remove("dry_run"));
    yes(v.as_ref())
}

fn yes(v: Option<&Value>) -> bool {
    matches!(v.and_then(Value::as_str), Some("1" | "true" | "yes"))
}

/// Whether refusal `e` is for want of rights (or of a repository the
/// caller may know of): answered as it is, never as what an upload
/// would get.
pub(crate) fn of_rights(e: &Error) -> bool {
    matches!(e.status().as_u16(), 401 | 403 | 404)
}

/// The answer to a dry run of an upload into repository `repo` (of
/// `format`) that would be refused with `e`.
pub(crate) fn refused(repo: &str, format: &str, e: &Error) -> Value {
    let mut v = head(repo, format);
    v["would"] = json!("refuse");
    v["status"] = json!(e.status().as_u16());
    v["code"] = json!(e.code());
    v["error"] = json!(e.told());
    v["files"] = json!([]);
    v
}

/// The answer to a dry run of an upload into `r`, as it ran.
pub(crate) fn answer(app: &App, r: &RepoInfo, ran: Result<DryRun, Error>) -> Value {
    let d = match ran {
        Ok(d) => d,
        Err(e) => return refused(&r.name, &r.format, &e),
    };
    let mut v = head(&r.name, &r.format);
    let f = app.engine.format(&r.format).ok();
    let files: Vec<Value> = d
        .changes
        .iter()
        .filter_map(|c| {
            let e @ Entry::Blob { size, .. } = c.new.as_ref()? else {
                return None;
            };
            let item = f.and_then(|f| f.catalog(&c.path, e));
            let name = item
                .as_ref()
                .map(|i| i.name.clone())
                .or_else(|| f.and_then(|f| f.package_of(&c.path, e)));
            Some(json!({
                "path": c.path,
                "size": size,
                "name": name,
                "version": item.as_ref().map(|i| i.version.clone()),
                "extra": item.as_ref().map(|i| i.extra.clone()).filter(|x| !x.is_empty()),
                "replaces": c.old.is_some(),
            }))
        })
        .collect();
    let held = d
        .judged
        .as_ref()
        .filter(|j| j.verdict == Verdict::Quarantine);
    v["would"] = json!(match (held, d.changes.is_empty()) {
        (Some(_), _) => "hold",
        (None, true) => "nothing",
        (None, false) => "publish",
    });
    if let Some(j) = held {
        v["message"] = json!(format!("held for review: {}", j.message));
    }
    v["summary"] = json!(d.summary);
    v["warnings"] = json!(d.warnings);
    v["files"] = json!(files);
    v
}

/// What every dry run's answer says.
fn head(repo: &str, format: &str) -> Value {
    json!({
        "dry_run": true,
        "repo": repo,
        "format": format,
        "committed": false,
        "hooks": NO_HOOK,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The flag is read from the query or the params, and taken out of
    /// the params.
    #[test]
    fn dry_run_asked_and_taken() {
        assert!(asked(Some("filename=a.txt&dry_run=1")));
        assert!(asked(Some("dry_run=true")));
        assert!(!asked(Some("dry_run=0")));
        assert!(!asked(None));
        let mut p = json!({"path": "a.txt", "dry_run": "yes"});
        assert!(take(&mut p));
        assert_eq!(p, json!({"path": "a.txt"}));
        assert!(!take(&mut p));
    }

    /// A refusal says its status, code and words.
    #[test]
    fn dry_run_refusal_said() {
        let e = Error::Conflict("hello 1.0.0 is there already".into());
        let v = refused("acme", "files", &e);
        assert_eq!(
            (&v["would"], &v["status"], &v["code"], &v["error"]),
            (
                &json!("refuse"),
                &json!(409),
                &json!("conflict"),
                &json!("hello 1.0.0 is there already")
            )
        );
        assert_eq!(
            (&v["committed"], &v["dry_run"]),
            (&json!(false), &json!(true))
        );
        assert!(of_rights(&Error::Forbidden("no".into())));
        assert!(!of_rights(&e));
    }
}
