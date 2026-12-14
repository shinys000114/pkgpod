// SPDX-License-Identifier: AGPL-3.0-only

//! What a request writes through ([`Writer`]): the one place the
//! versions a request makes in its repository pass, the formats' that
//! may be a group's deploy member (npm, PyPI, cargo, and the tree's
//! uploads of Maven, files and Go) and the API's uploads. A write made
//! through a group to its deploy member is guarded there
//! ([`pkgpod_engine::Via`]), and says so in its version's summary, which
//! its audit row and webhooks carry. A version made with a token a trust
//! rule gave keeps where it came from (its CI job's claims).

use std::sync::Arc;

use pkgpod_engine::{Outcome, RepoInfo, Upload, Via};
use pkgpod_proto::host::{Edits, Host, Writer, Writes};
use serde_json::Value;

use crate::App;

/// A request's writes into the repository it found, as its caller.
struct RequestWrites {
    app: Arc<App>,
    repo: RepoInfo,
    caller: crate::auth::Caller,
    /// The group the request was sent to, whose deploy member `repo` is.
    via: Option<RepoInfo>,
}

/// Whether group `g` lets canonical key `key` be published new through
/// it whatever its other members have: it reserves or releases it (its
/// patterns in the form its format's keys give names).
pub(crate) fn lets(app: &App, g: &RepoInfo, key: &str) -> bool {
    let f = app.engine.format(&g.format).ok();
    let canon = |n: &str| f.and_then(|f| f.name_key(n));
    let p = pkgpod_proto::group::Policy::of(g, &canon);
    p.released(key) || pkgpod_proto::group::matches(&p.reserve, key)
}

impl Writes for RequestWrites {
    fn repo(&self) -> &RepoInfo {
        &self.repo
    }

    fn change(&self, action: &str, f: Edits<'_>) -> pkgpod_engine::Result<Outcome> {
        let actor = self.caller.name();
        // What its checks read, as its caller may read it.
        let reads = crate::api::deps_reads(&self.app, &self.caller, &self.repo.name);
        let by = pkgpod_engine::Actor {
            admin: crate::serving::role(&self.app, &self.caller, &self.repo)
                == Some(crate::auth::Role::Admin),
            ..pkgpod_engine::Actor::reading(actor, &reads)
        };
        // A package published, a file put: its version is an upload's.
        let f: Edits<'_> = if matches!(action, "upload" | "publish") {
            Box::new(move |cx, e| {
                e.set_origin(pkgpod_engine::Origin::Upload);
                f(cx, e)
            })
        } else {
            f
        };
        let provenance = self
            .caller
            .scope
            .as_ref()
            .and_then(|s| s.provenance.as_deref());
        let out = match &self.via {
            None => self
                .app
                .engine
                .change_via(&self.repo, by, None, provenance, f)
                .inspect_err(|e| crate::ops::quota::told(&self.app, self.repo.id, actor, e))?,
            Some(g) => {
                let said = format!(" (via {})", g.name);
                let f: Edits<'_> = Box::new(move |cx, e| f(cx, e).map(|s| s + &said));
                let app = &self.app;
                let lets = |g: &RepoInfo, key: &str| lets(app, g, key);
                let via = Via {
                    group: g,
                    lets: &lets,
                };
                app.engine
                    .change_via(&self.repo, by, Some(&via), provenance, f)
                    .inspect_err(|e| crate::ops::quota::told(app, self.repo.id, actor, e))?
            }
        };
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

/// Lane s (P11a): upload `f` by `caller` into `repo`, through group
/// `via`, run as its write would run up to its commit, and committed
/// nowhere ([`pkgpod_engine::Engine::dry_run`]): as its caller, with
/// its checks reading what it may read, as [`Writes::change`] runs it.
pub fn dry_run(
    app: &App,
    repo: &RepoInfo,
    caller: &crate::auth::Caller,
    via: Option<&RepoInfo>,
    f: Edits<'_>,
) -> pkgpod_engine::Result<pkgpod_engine::DryRun> {
    let reads = crate::api::deps_reads(app, caller, &repo.name);
    let by = pkgpod_engine::Actor {
        admin: crate::serving::role(app, caller, repo) == Some(crate::auth::Role::Admin),
        ..pkgpod_engine::Actor::reading(caller.name(), &reads)
    };
    let f: Edits<'_> = Box::new(move |cx, e| {
        e.set_origin(pkgpod_engine::Origin::Upload);
        f(cx, e)
    });
    match via {
        None => app.engine.dry_run(repo, by, None, f),
        Some(g) => {
            let lets = |g: &RepoInfo, key: &str| lets(app, g, key);
            let via = Via {
                group: g,
                lets: &lets,
            };
            app.engine.dry_run(repo, by, Some(&via), f)
        }
    }
}

/// What `caller`'s request writes into `repo`, the repository it found:
/// through group `via` where the request was sent to it, `repo` its
/// deploy member (`crate::serving::group::from_write`).
pub fn writer(
    app: &Arc<App>,
    repo: &RepoInfo,
    caller: &crate::auth::Caller,
    via: Option<&RepoInfo>,
) -> Writer {
    Arc::new(RequestWrites {
        app: app.clone(),
        repo: repo.clone(),
        caller: caller.clone(),
        via: via.cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_engine::{Entry, Kind, NewRepo};
    use serde_json::json;

    /// The formats a group may deploy to write only through the
    /// request's writer: their crates read the engine (its objects, a
    /// format) and nothing else of it, and record no row themselves.
    /// npm, PyPI and cargo take a writer; Maven, files and Go are
    /// written by the tree's PUT, which writes through one too.
    #[test]
    fn write_path_deploy_member_formats_write_only_through_the_writer() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let formats = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats");
        let (mut reads, mut writers) = (0, 0);
        for (format, writes) in [
            ("npm", true),
            ("pypi", true),
            ("cargo", true),
            ("maven", false),
            ("files", false),
            ("go", false),
        ] {
            let mut files = Vec::new();
            walk(&formats.join(format).join("src"), &mut files);
            assert!(!files.is_empty(), "{format}");
            let text: String = files
                .iter()
                .map(|f| std::fs::read_to_string(f).unwrap() + "\n")
                .collect();
            // As one line without spaces: a call split over lines too.
            let s: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            for (i, _) in s.match_indices("engine()") {
                let next = &s[i + "engine()".len()..];
                assert!(
                    next.starts_with(".objects()") || next.starts_with(".format("),
                    "{format}: engine(){}",
                    &next[..next.len().min(40)]
                );
                reads += 1;
            }
            assert!(!s.contains("audit_in("), "{format} records a row itself");
            // The type by its name, not a part of another's (in the text
            // with its spaces: without them words run together).
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            let names_writer = text.match_indices("Writer").any(|(i, w)| {
                !text[..i].ends_with(ident) && !text[i + w.len()..].starts_with(ident)
            });
            assert_eq!(names_writer, writes, "{format}");
            writers += usize::from(writes);
        }
        assert!(reads > 5, "{reads} reads of the engine");
        assert_eq!(writers, 3);
    }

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
        let w = writer(&app, &r, &caller, None);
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

    /// A version written with a token a trust rule gave keeps where it
    /// came from, its CI job's claims, written to the repository itself
    /// or through a group to its deploy member; one written by a caller
    /// without them keeps none.
    #[test]
    fn provenance_of_a_trust_token_is_kept_with_its_versions() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let new = |name: &str, kind: Kind, settings: serde_json::Value| NewRepo {
            name: name.into(),
            format: "files".into(),
            kind,
            storage: None,
            settings,
        };
        let r = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        let settings = json!({"members": ["hello"], "deploy": "hello"});
        let g = app
            .create_repo(new("all", Kind::Group, settings), "test")
            .unwrap();
        let ci = json!({"repository": "acme/hello", "ref": "refs/tags/v1.0.0", "run_id": "7"});
        let publisher = crate::auth::Caller {
            user: None,
            scope: Some(crate::auth::Scope {
                repos: vec!["hello".into()],
                role: crate::auth::Role::Write,
                exchanged: true,
                publisher: Some("trust:ci".into()),
                provenance: Some(Arc::new(ci.clone())),
                ..Default::default()
            }),
        };
        let mut plain = publisher.clone();
        plain.scope.as_mut().unwrap().provenance = None;
        let put = |caller: &crate::auth::Caller, via: Option<&RepoInfo>, path: &str| {
            let (sha, size) = r.store().put_bytes(path.as_bytes()).unwrap();
            let w = writer(&app, &r, caller, via);
            let edit: Edits<'_> = Box::new(move |_, e| {
                e.put(path, Entry::blob(sha, size, json!({})))?;
                Ok(format!("add {path}"))
            });
            let v = w.change("change", edit).unwrap().version.unwrap();
            assert_eq!(v.actor, "trust:ci");
            v.provenance
        };
        assert_eq!(put(&publisher, None, "hello-1.0.0.txt"), Some(ci.clone()));
        assert_eq!(
            put(&publisher, Some(&g), "acme-1.0.0.txt"),
            Some(ci.clone())
        );
        assert_eq!(put(&plain, None, "hello-1.0.1.txt"), None);
        let kept: Vec<_> = app
            .engine
            .versions("hello")
            .unwrap()
            .into_iter()
            .map(|v| v.provenance.is_some())
            .collect();
        assert_eq!(kept, [false, true, true, false]);
    }
}
