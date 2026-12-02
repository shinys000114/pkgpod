// SPDX-License-Identifier: AGPL-3.0-only

//! What a request writes through ([`Writer`]): the one place the
//! versions a request makes in its repository pass, the formats' that
//! may be a group's deploy member (npm, PyPI, cargo, and the tree's
//! uploads of Maven, files and Go).

use std::sync::Arc;

use pkgpod_engine::{Outcome, RepoInfo, Upload};
use pkgpod_proto::host::{Edits, Host, Writer, Writes};
use serde_json::Value;

use crate::App;

/// A request's writes into the repository it found, as its caller.
struct RequestWrites {
    app: Arc<App>,
    repo: RepoInfo,
    caller: crate::auth::Caller,
}

impl Writes for RequestWrites {
    fn repo(&self) -> &RepoInfo {
        &self.repo
    }

    fn change(&self, action: &str, f: Edits<'_>) -> pkgpod_engine::Result<Outcome> {
        let actor = self.caller.name();
        let out = self.app.engine.change(&self.repo, actor, f)?;
        #[cfg(test)]
        self.app.after_change(&self.repo.name);
        // What changed nothing (already there) is no change to record.
        if out.version.is_some() {
            Host::audit_in(&*self.app, actor, action, &self.repo, &out.summary);
        }
        Ok(out)
    }

    fn upload(&self, action: &str, up: &Upload, params: &Value) -> pkgpod_engine::Result<Outcome> {
        let f = self.app.engine.format(&self.repo.format)?.clone();
        self.change(action, Box::new(|cx, e| f.ingest(cx, up, params, e)))
    }
}

/// What `caller`'s request writes into `repo`, the repository it found.
pub fn writer(app: &Arc<App>, repo: &RepoInfo, caller: &crate::auth::Caller) -> Writer {
    Arc::new(RequestWrites {
        app: app.clone(),
        repo: repo.clone(),
        caller: caller.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_engine::{Entry, Kind, NewRepo};
    use serde_json::json;

    /// A request's writes make versions as its caller, each recorded
    /// under the action it was asked as; one that changes nothing makes
    /// no version and writes no row; an upload is taken in as its
    /// format takes one.
    #[test]
    fn write_path_versions_and_rows_are_the_callers() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = NewRepo {
            name: "hello".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.create_repo(n, "test").unwrap();
        let caller = crate::auth::Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: "acme".into(),
                admin: false,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let w = writer(&app, &r, &caller);
        assert_eq!(w.repo().id, r.id);
        let (sha, size) = r.store().put_bytes(b"hello").unwrap();
        let add = || -> Edits<'static> {
            Box::new(move |_, e| {
                e.put("hello.txt", Entry::blob(sha, size, json!({})))?;
                Ok("add hello.txt".into())
            })
        };
        // The rows written since the repository was made, newest first.
        let rows = || {
            let mut v: Vec<_> = app
                .auth
                .audit_for(r.id, 10)
                .unwrap()
                .into_iter()
                .map(|x| {
                    let s = |k: &str| x[k].as_str().unwrap().to_string();
                    (s("actor"), s("action"), s("detail"))
                })
                .collect();
            assert_eq!(v.pop().map(|x| x.1), Some("repo create".to_string()));
            v
        };
        let made = w.change("change", add()).unwrap().version.unwrap();
        let first = made.seq;
        assert_eq!(made.actor, "acme");
        let one = (
            "acme".to_string(),
            "change".to_string(),
            "add hello.txt".to_string(),
        );
        assert_eq!(rows(), std::slice::from_ref(&one));
        // The same again changes nothing: no version, no row.
        assert!(w.change("change", add()).unwrap().version.is_none());
        assert_eq!(rows(), std::slice::from_ref(&one));
        let (sha, size) = r.store().put_bytes(b"hello 1.0.0").unwrap();
        let up = Upload {
            sha256: sha,
            size,
            filename: Some("hello-1.0.0.txt".into()),
        };
        let out = w.upload("upload", &up, &json!({})).unwrap();
        let made = out.version.unwrap();
        assert_eq!((made.seq, made.actor.as_str()), (first + 1, "acme"));
        assert!(matches!(
            app.engine.objects().resolve(&made.root, "hello-1.0.0.txt"),
            Ok(Some(Entry::Blob { sha256, .. })) if sha256 == sha
        ));
        let upload = ("acme".to_string(), "upload".to_string(), out.summary);
        assert_eq!(rows(), [upload, one]);
    }
}
