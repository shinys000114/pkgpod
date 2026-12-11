// SPDX-License-Identifier: AGPL-3.0-only

//! The engine with a toy format: files at paths, packages named by the
//! file name before the first `_`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use pkgpod_base::Digest;
use pkgpod_base::db::Db;
use pkgpod_engine::cache::{CacheKind, CacheRow, Commit};
use pkgpod_engine::format::{NoSigner, OpSpec};
use pkgpod_engine::secrets::SecretKind;
use pkgpod_engine::settings::Field;
use pkgpod_engine::tree::{Edit, Entry};
use pkgpod_engine::{
    Cx, Engine, Error, Format, Indexed, Item, Kind, LabelKind, LabelSet, MARK, NewRepo, Origin,
    PublishCx, Trust, Upload,
};
use serde_json::{Value, json};

struct Toy;

impl Format for Toy {
    fn id(&self) -> &'static str {
        "toy"
    }
    fn title(&self) -> &'static str {
        "Toy"
    }
    fn kinds(&self) -> &'static [Kind] {
        &[Kind::Hosted, Kind::Mirror]
    }
    fn settings(&self, k: Kind) -> Vec<Field> {
        let mut v = vec![Field::text("greeting", "hello", "A test setting.")];
        if k == Kind::Hosted {
            v.push(Field::list("file_history", "Paths that keep versions."));
        }
        if k == Kind::Mirror {
            v.push(Field::address(
                "source",
                pkgpod_base::addr::Use::MirrorSource { format: "toy" },
                "Where it mirrors from.",
            ));
            v.extend(pkgpod_engine::settings::mirror_kept());
        }
        v
    }
    fn ops(&self) -> Vec<OpSpec> {
        vec![OpSpec {
            name: "mark",
            help: "Put a value at a path.",
            params: vec![
                Field::text("path", "", "Where."),
                Field::bool("loud", false, "In capitals."),
            ],
        }]
    }
    fn op(&self, _: &Cx, op: &str, p: &Value, e: &mut Edit) -> pkgpod_engine::Result<String> {
        assert_eq!(op, "mark");
        let path = p["path"].as_str().unwrap_or("mark");
        e.put(path, Entry::Value { value: json!(1) })?;
        Ok(format!("marked {path}"))
    }
    fn proxy(&self) -> bool {
        true
    }
    fn groups(&self) -> bool {
        true
    }
    fn deploys(&self) -> bool {
        true
    }
    fn upload_fields(&self, _: &pkgpod_engine::Objects, _: &Digest) -> Vec<Field> {
        vec![Field::text("path", "", "Where the file goes.")]
    }
    fn ingest(
        &self,
        _: &Cx,
        up: &Upload,
        params: &Value,
        e: &mut Edit,
    ) -> pkgpod_engine::Result<String> {
        let path = params["path"].as_str().unwrap_or("x").to_string();
        e.put(&path, Entry::blob(up.sha256, up.size, Value::Null))?;
        Ok(format!("added {path}"))
    }
    fn publish(&self, cx: &PublishCx) -> pkgpod_engine::Result<Option<Digest>> {
        // Serve the state plus a generated index of its paths.
        let list: Vec<String> = cx
            .objects
            .walk(&cx.root, "")?
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        let (d, n) = cx.store.put_bytes(list.join("\n").as_bytes())?;
        let mut e = Edit::new(cx.objects, cx.root);
        e.put("_index", Entry::blob(d, n, Value::Null))?;
        Ok(Some(e.finish()?))
    }
    fn catalog(&self, path: &str, _: &Entry) -> Option<Item> {
        let file = path.rsplit('/').next()?;
        let (name, version) = file.split_once('_')?;
        Some(Item {
            name: name.into(),
            version: version.into(),
            extra: path.into(),
        })
    }
    /// A package's name lower-case: `Foo` and `foo` are one package.
    fn name_key(&self, name: &str) -> Option<String> {
        Some(name.to_ascii_lowercase())
    }
    /// Files named `broken...` are a problem: kept with the version,
    /// those a change adds told, and refused where the greeting is
    /// `strict`; a tree that never had one is not checked.
    fn check(
        &self,
        cx: &pkgpod_engine::CheckCx,
    ) -> pkgpod_engine::Result<Option<pkgpod_engine::Checked>> {
        let broken = |root: &Digest| -> pkgpod_engine::Result<Vec<String>> {
            Ok(cx
                .engine
                .objects()
                .walk(root, "")?
                .into_iter()
                .map(|(p, _)| p)
                .filter(|p| p.starts_with("broken"))
                .collect())
        };
        let (was, now) = (broken(&cx.base)?, broken(&cx.root)?);
        if was.is_empty() && now.is_empty() {
            return Ok(None);
        }
        let added: Vec<String> = now.iter().filter(|p| !was.contains(p)).cloned().collect();
        Ok(Some(pkgpod_engine::Checked {
            found: json!({ "broken": now }),
            warnings: added.iter().map(|p| format!("{p} is broken")).collect(),
            refuse: (cx.repo.setting_str("greeting") == "strict" && !added.is_empty())
                .then(|| format!("{} is broken", added[0])),
        }))
    }
    /// The blobs a file's metadata lists as `refs`, as an OCI
    /// manifest's layers.
    fn references(&self, entry: &Entry, _: &pkgpod_base::store::Store) -> Vec<Digest> {
        let Entry::Blob { meta, .. } = entry else {
            return Vec::new();
        };
        let refs = meta.get("refs").and_then(Value::as_array);
        refs.into_iter()
            .flatten()
            .filter_map(|d| d.as_str()?.parse().ok())
            .collect()
    }
    /// A mirror's indexes lie under `idx/`.
    fn index_dirs(&self) -> &'static [&'static str] {
        &["idx"]
    }
    /// The packages its indexes list a line each, `<name> <version>`,
    /// at place `idx`. A path handed that is no index refuses the diff.
    fn index_diff(
        &self,
        objects: &pkgpod_engine::Objects,
        store: &pkgpod_base::store::Store,
        roots: [&Digest; 2],
        changed: &[String],
    ) -> pkgpod_engine::Result<Option<[Vec<Indexed>; 2]>> {
        if let Some(p) = changed.iter().find(|p| !p.starts_with("idx/")) {
            return Err(Error::Invalid(format!("handed {p}, no index")));
        }
        type Listed = BTreeSet<(String, String)>;
        let listed = |root: &Digest| -> pkgpod_engine::Result<Listed> {
            let mut out = BTreeSet::new();
            for p in changed {
                if let Some(Entry::Blob { sha256, .. }) = objects.resolve(root, p)? {
                    let text = String::from_utf8(store.read(&sha256)?).unwrap();
                    let pkgs = text.lines().filter_map(|l| l.split_once(' '));
                    out.extend(pkgs.map(|(n, v)| (n.to_string(), v.to_string())));
                }
            }
            Ok(out)
        };
        let (a, b) = (listed(roots[0])?, listed(roots[1])?);
        let only = |x: &Listed, y: &Listed| -> Vec<Indexed> {
            x.difference(y)
                .map(|(name, version)| Indexed {
                    place: "idx".into(),
                    name: name.clone(),
                    version: version.clone(),
                    arch: None,
                    sha256: None,
                })
                .collect()
        };
        Ok(Some([only(&a, &b), only(&b, &a)]))
    }
}

/// Another format, of hosted repositories that take nothing.
struct Other;

impl Format for Other {
    fn id(&self) -> &'static str {
        "other"
    }
    fn title(&self) -> &'static str {
        "Other"
    }
    fn kinds(&self) -> &'static [Kind] {
        &[Kind::Hosted]
    }
}

fn engine() -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().unwrap();
    let e = engine_in(dir.path());
    (dir, e)
}

/// The engine on the database in `dir`, as a server opens it.
fn engine_in(dir: &std::path::Path) -> Engine {
    let db = Arc::new(Db::open(&dir.join("pkgpod.db")).unwrap());
    Engine::open(
        db,
        &dir.join("main"),
        vec![Arc::new(Toy), Arc::new(Other)],
        Arc::new(NoSigner),
    )
    .unwrap()
}

fn hosted(e: &Engine, name: &str) {
    e.create_repo(
        NewRepo {
            name: name.into(),
            format: "toy".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        },
        "test",
    )
    .unwrap();
}

fn proxy(e: &Engine, name: &str) -> pkgpod_engine::RepoInfo {
    e.create_repo(
        NewRepo {
            name: name.into(),
            format: "toy".into(),
            kind: Kind::Proxy,
            storage: None,
            settings: json!({"upstream": "https://up.example.org/"}),
        },
        "test",
    )
    .unwrap()
}

fn new_repo(name: &str, format: &str, kind: Kind, settings: Value) -> NewRepo {
    NewRepo {
        name: name.into(),
        format: format.into(),
        kind,
        storage: None,
        settings,
    }
}

/// Makes toy group `name` listing `members`.
fn group(e: &Engine, name: &str, members: &[&str]) -> pkgpod_engine::Result<()> {
    let n = new_repo(name, "toy", Kind::Group, json!({ "members": members }));
    e.create_repo(n, "test").map(|_| ())
}

/// Group `name`'s members, as stored.
fn members(e: &Engine, name: &str) -> Vec<String> {
    e.repo(name).unwrap().setting_list("members")
}

fn upload(e: &Engine, repo: &str, path: &str, content: &str) -> Option<i64> {
    let r = e.repo(repo).unwrap();
    let (sha256, size) = r.store().put_bytes(content.as_bytes()).unwrap();
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    e.upload(&r, &up, &json!({"path": path}), "test")
        .unwrap()
        .version
        .map(|v| v.seq)
}

/// Several files of repository `r` (as its caller found it) taken in as
/// one upload and one version, as the server takes a client's: its
/// parameters checked, then one change.
fn upload_batch(
    e: &Engine,
    r: &pkgpod_engine::RepoInfo,
    ups: &[Upload],
    params: &Value,
) -> pkgpod_engine::Result<pkgpod_engine::Outcome> {
    e.check_upload(r, params)?;
    let f = e.format(&r.format)?.clone();
    e.change(r, "t", |cx, ed| f.ingest_batch(cx, ups, params, ed))
}

#[test]
fn versions_labels_rollback_diff() {
    let (_d, e) = engine();
    hosted(&e, "main");
    assert_eq!(e.versions("main").unwrap().len(), 1);
    assert_eq!(e.repo("main").unwrap().settings["greeting"], json!("hello"));

    assert_eq!(upload(&e, "main", "a/foo_1.0", "foo 1"), Some(2));
    assert_eq!(upload(&e, "main", "a/bar_2.0", "bar 2"), Some(3));
    // The same upload again changes nothing.
    assert_eq!(upload(&e, "main", "a/bar_2.0", "bar 2"), None);

    e.label("main", "release-1", Some(2), "first", false, "test")
        .unwrap();
    assert!(matches!(
        e.label("main", "release-1", None, "", false, "test"),
        Err(Error::Conflict(_))
    ));
    assert!(e.label("main", "12", None, "", false, "test").is_err());
    assert_eq!(e.resolve("main", "release-1").unwrap().seq, 2);
    assert_eq!(e.resolve("main", "3").unwrap().seq, 3);

    let d = e.diff("main", 2, 3).unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].path, "a/bar_2.0");

    // The served tree has the generated index.
    let cur = e.current(&e.repo("main").unwrap()).unwrap().unwrap();
    let idx = e
        .objects()
        .resolve(&cur.served(), "_index")
        .unwrap()
        .unwrap();
    let Entry::Blob { sha256, .. } = idx else {
        panic!()
    };
    let text = e.repo("main").unwrap().store().read(&sha256).unwrap();
    assert_eq!(String::from_utf8(text).unwrap(), "a/bar_2.0\na/foo_1.0");

    let plan = e.plan_rollback("main", 2, "test").unwrap();
    assert_eq!(plan.changes.len(), 1);
    let out = e.apply(&plan, "test").unwrap();
    let v = out.version.unwrap();
    assert_eq!(v.seq, 4);
    assert_eq!(v.parent, Some(3));
    assert_eq!(v.root, e.version("main", 2).unwrap().root);

    // A stale plan is refused.
    assert!(matches!(e.apply(&plan, "test"), Err(Error::Conflict(_))));
}

/// A change made with a deploy's provenance keeps it on its version,
/// as given, through every way a version is read; one made without it
/// (an upload, a plan applied) has none, and one that changes nothing
/// makes no version to keep it.
#[test]
fn provenance_is_kept_with_the_version_it_came_with() {
    let (_d, e) = engine();
    hosted(&e, "main");
    let ci = json!({"repository": "acme/hello", "ref": "refs/tags/v1.0.0", "run_id": "42"});
    let put = |path: &str, content: &str, p: Option<&Value>| {
        let r = e.repo("main").unwrap();
        let (sha256, size) = r.store().put_bytes(content.as_bytes()).unwrap();
        e.change_via(&r, "ci", None, p, |_, ed| {
            ed.put(path, Entry::blob(sha256, size, Value::Null))?;
            Ok(format!("added {path}"))
        })
        .unwrap()
        .version
    };
    let made = put("a/hello_1.0", "hello 1.0", Some(&ci)).unwrap();
    assert_eq!(made.provenance.as_ref(), Some(&ci));
    assert_eq!(
        e.version("main", made.seq).unwrap().provenance,
        Some(ci.clone())
    );
    assert_eq!(e.resolve("main", "2").unwrap().provenance, Some(ci.clone()));
    let r = e.repo("main").unwrap();
    assert_eq!(e.current(&r).unwrap().unwrap().provenance, Some(ci.clone()));
    // The same again: no version.
    assert!(put("a/hello_1.0", "hello 1.0", Some(&ci)).is_none());
    assert_eq!(upload(&e, "main", "a/acme_1.0", "acme"), Some(3));
    let plan = e.plan_rollback("main", 2, "test").unwrap();
    e.apply(&plan, "test").unwrap();
    let kept: Vec<_> = e
        .versions("main")
        .unwrap()
        .into_iter()
        .map(|v| (v.seq, v.provenance))
        .collect();
    assert_eq!(kept, [(4, None), (3, None), (2, Some(ci)), (1, None)]);
    // Said only where there is one.
    let shown = serde_json::to_value(e.version("main", 3).unwrap()).unwrap();
    assert!(shown.get("provenance").is_none(), "{shown}");
}

/// The versions current at some time since a moment: those made since,
/// and the one current then, however old (a client may have read it
/// just before the next came).
#[test]
fn versions_current_since_a_moment() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Db::open(&dir.path().join("pkgpod.db")).unwrap());
    let e = Engine::open(
        db.clone(),
        &dir.path().join("main"),
        vec![Arc::new(Toy)],
        Arc::new(NoSigner),
    )
    .unwrap();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "first");
    upload(&e, "r", "f/a_1", "second");
    // Versions 1 and 2 made two days ago, 3 now.
    let now = pkgpod_base::now();
    db.write(|tx| {
        tx.execute(
            "UPDATE versions SET created = ?1 WHERE seq < 3",
            [now - 2 * 86400],
        )
    })
    .unwrap();
    let seqs = |since: i64| -> Vec<i64> {
        let v = e.versions_current_since("r", since).unwrap();
        v.iter().map(|v| v.seq).collect()
    };
    assert_eq!(seqs(now - 86400), [3, 2]);
    assert_eq!(seqs(now - 3 * 86400), [3, 2, 1]);
    assert_eq!(seqs(now + 1), [3]);
}

#[test]
fn catalog_follows_the_current_version() {
    let (_d, e) = engine();
    hosted(&e, "one");
    upload(&e, "one", "p/apt_1", "1");
    upload(&e, "one", "p/aptpod_2", "2");
    upload(&e, "one", "p/curl_7", "3");
    let names: Vec<String> = e
        .search("apt", None, 10)
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["apt", "aptpod"]);
    let plan = e.plan_remove("one", &["p/apt_1".into()], "test").unwrap();
    e.apply(&plan, "test").unwrap();
    assert_eq!(e.search("apt", Some("one"), 10).unwrap().len(), 1);
    assert!(e.search("_", None, 10).unwrap().is_empty());
    // Only in the repositories given: the limit counts only theirs.
    hosted(&e, "two");
    upload(&e, "two", "p/aptz_1", "4");
    let two = e.repo("two").unwrap().id;
    let found = e.search_in("apt", Some(&[two]), 1).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].repo.as_str(), found[0].name.as_str()),
        ("two", "aptz")
    );
    assert!(e.search_in("apt", Some(&[]), 10).unwrap().is_empty());
    assert_eq!(e.search_in("apt", None, 10).unwrap().len(), 2);
}

#[test]
fn promotion_copies_entries_not_bytes() {
    let (_d, e) = engine();
    hosted(&e, "testing");
    hosted(&e, "stable");
    upload(&e, "testing", "x/foo_1", "foo");
    upload(&e, "testing", "x/bar_1", "bar");
    let p = e
        .plan_promote("testing", None, &["x/foo_1".into()], "stable", "test")
        .unwrap();
    assert_eq!(p.changes.len(), 1);
    e.apply(&p, "test").unwrap();
    let s = e.current(&e.repo("stable").unwrap()).unwrap().unwrap();
    assert!(e.objects().resolve(&s.root, "x/foo_1").unwrap().is_some());
    assert!(e.objects().resolve(&s.root, "x/bar_1").unwrap().is_none());
    assert!(
        e.plan_promote("testing", None, &["nope".into()], "stable", "test")
            .is_err()
    );
}

/// A promotion copies nothing its source does not serve: a file
/// redacted there, or one of a package version quarantined there, is
/// refused (409), naming each; a hidden version's file (served still)
/// is copied, as is one quarantined in another repository.
#[test]
fn promotion_refuses_what_its_source_withholds() {
    let (_d, e) = engine();
    hosted(&e, "testing");
    hosted(&e, "stable");
    for (p, body) in [("x/foo_1", "foo"), ("x/bar_1", "bar"), ("x/baz_1", "baz")] {
        upload(&e, "testing", p, body);
    }
    let t = e.repo("testing").unwrap();
    let sha = |body: &str| Digest::of(body.as_bytes());
    e.redact(t.id, &sha("foo"), "holds a key", "admin").unwrap();
    let q = Some(pkgpod_engine::State::Quarantined);
    e.set_state(t.id, "bar", "1", q, "a bad build", "admin")
        .unwrap();
    let hidden = Some(pkgpod_engine::State::Hidden);
    e.set_state(t.id, "baz", "1", hidden, "", "admin").unwrap();
    let stable = e.repo("stable").unwrap();
    e.set_state(stable.id, "baz", "1", q, "", "admin").unwrap();
    let all: Vec<String> = ["x/foo_1", "x/bar_1", "x/baz_1"].map(String::from).into();
    let err = e
        .plan_promote("testing", None, &all, "stable", "test")
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert_eq!(
        err.to_string(),
        "testing does not serve what this copies: x/foo_1 (redacted), x/bar_1 (bar 1 is quarantined)"
    );
    let p = e
        .plan_promote("testing", None, &["x/baz_1".into()], "stable", "test")
        .unwrap();
    assert_eq!(p.changes.len(), 1);
}

/// D16: a plan says which links it leaves pointing at nothing: the
/// target removed (a whole directory too), a lone link promoted, a link
/// made to nothing; never one that still reaches its target (through
/// another link too), nor one that pointed at nothing before; and an
/// applied change carries the warnings.
#[test]
fn d16_a_plan_warns_of_the_links_it_leaves_pointing_at_nothing() {
    let (_d, e) = engine();
    hosted(&e, "b");
    upload(&e, "b", "rel/1.0/app_1", "one");
    upload(&e, "b", "rel/2.0/app_2", "two");
    upload(&e, "b", "notes_1", "notes");
    let link = |path: &str, to: &str| {
        let (path, to) = (path.to_string(), to.to_string());
        e.preview("b", "test", move |_, ed| {
            ed.put(&path, Entry::Ref { target: to })?;
            Ok("linked".into())
        })
        .unwrap()
    };
    let warned = |p: &pkgpod_engine::Plan| p.warnings.clone();
    let stable = link("stable", "rel/1.0");
    assert!(warned(&stable).is_empty(), "{:?}", stable.warnings);
    e.apply(&stable, "test").unwrap();
    e.apply(&link("latest", "rel/2.0/app_2"), "test").unwrap();
    // Through another link: it still reaches a file.
    e.apply(&link("current", "stable/app_1"), "test").unwrap();
    let old = link("old", "rel/0.9");
    assert_eq!(
        warned(&old),
        ["link old points at rel/0.9, which is not there"]
    );
    e.apply(&old, "test").unwrap();
    // Another file removed: no link loses its target; one that pointed
    // at nothing before is not this plan's.
    let p = e.plan_remove("b", &["notes_1".into()], "test").unwrap();
    assert!(warned(&p).is_empty(), "{:?}", p.warnings);
    // The target's directory removed: both links that reached it.
    let p = e.plan_remove("b", &["rel/1.0".into()], "test").unwrap();
    assert_eq!(
        warned(&p),
        [
            "link current points at stable/app_1, which is not there",
            "link stable points at rel/1.0, which is not there",
        ]
    );
    let out = e.apply(&p, "test").unwrap();
    assert_eq!(out.warnings, p.warnings);
    // A lone link promoted: its target is not in the other repository.
    hosted(&e, "c");
    let p = e
        .plan_promote("b", None, &["latest".into()], "c", "test")
        .unwrap();
    assert_eq!(
        warned(&p),
        ["link latest points at rel/2.0/app_2, which is not there"]
    );
    // With its target, nothing to say.
    let both = ["latest".to_string(), "rel/2.0".to_string()];
    let p = e.plan_promote("b", None, &both, "c", "test").unwrap();
    assert!(warned(&p).is_empty(), "{:?}", p.warnings);
}

#[test]
fn settings_are_checked() {
    let (_d, e) = engine();
    hosted(&e, "s");
    let r = e
        .update_settings(
            "s",
            &json!({"visibility": "public", "urls": ["https://pkg.example.org/s/"]}),
        )
        .unwrap();
    assert_eq!(r.settings["visibility"], json!("public"));
    assert!(e.update_settings("s", &json!({"bogus": 1})).is_err());
    assert!(
        e.update_settings("s", &json!({"keep_days": "many"}))
            .is_err()
    );
    assert!(matches!(
        e.create_repo(
            NewRepo {
                name: "s".into(),
                format: "toy".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            },
            "t"
        ),
        Err(Error::Conflict(_))
    ));
    assert!(
        e.create_repo(
            NewRepo {
                name: "Bad Name".into(),
                format: "toy".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            },
            "t"
        )
        .is_err()
    );
}

#[test]
fn mirrors_have_no_versions() {
    let (_d, e) = engine();
    let r = e
        .create_repo(
            NewRepo {
                name: "m".into(),
                format: "toy".into(),
                kind: Kind::Mirror,
                storage: None,
                settings: json!({}),
            },
            "t",
        )
        .unwrap();
    assert!(r.tree_dir().is_dir());
    assert!(e.versions("m").unwrap().is_empty());
    assert!(e.plan_remove("m", &["x".into()], "t").is_err());
}

/// A mirror whose tree cannot be made is not left half there, and
/// create_repo fails as the server's own I/O failure at that directory
/// (a 500, logged), not as the client's (a 400 naming a server path).
#[test]
fn create_repo_of_a_mirror_whose_tree_cannot_be_made_is_not_there() {
    use std::os::unix::fs::PermissionsExt;
    let (d, e) = engine();
    let ro = d.path().join("ro");
    // Marked as it is set, then read-only.
    e.set_storage("ro", &ro, false).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    let err = e
        .create_repo(
            NewRepo {
                name: "m".into(),
                format: "toy".into(),
                kind: Kind::Mirror,
                storage: Some("ro".into()),
                settings: json!({}),
            },
            "t",
        )
        .unwrap_err();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!err.is_client(), "{err}");
    match &err {
        Error::Base(pkgpod_base::Error::IoAt { path, source }) => {
            assert!(path.ends_with("ro/trees/m"), "{path}");
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("not an I/O failure at the tree: {other:?}"),
    }
    assert!(e.repo("m").is_err());
    assert!(e.repos().unwrap().is_empty());
}

#[test]
fn retention_and_gc() {
    let (_d, e) = engine();
    hosted(&e, "r");
    e.update_settings("r", &json!({"keep_versions": 1, "keep_days": 0}))
        .unwrap();
    upload(&e, "r", "f/a_1", "first");
    e.label("r", "keep", None, "", false, "t").unwrap();
    upload(&e, "r", "f/a_1", "second");
    upload(&e, "r", "f/a_1", "third");
    upload(&e, "r", "f/a_1", "fourth");
    let seqs: Vec<i64> = e.versions("r").unwrap().iter().map(|v| v.seq).collect();
    // Current, one more, and the labelled one.
    assert_eq!(seqs, [5, 4, 2]);

    let store = e.repo("r").unwrap().store();
    let third = Digest::of(b"third");
    let first = Digest::of(b"first");
    assert!(store.has(&third));
    let dry = e.gc(Duration::ZERO, true).unwrap();
    assert!(dry.blobs >= 1);
    assert!(store.has(&third));
    let rep = e.gc(Duration::ZERO, false).unwrap();
    assert!(rep.blobs >= 1 && rep.objects >= 1);
    // "second" (version 3) is gone; "third" is in version 4.
    assert!(!store.has(&Digest::of(b"second")));
    assert!(store.has(&third));
    assert!(store.has(&first));
    // Everything kept is still readable.
    for v in e.versions("r").unwrap() {
        e.objects().walk(&v.served(), "").unwrap();
    }
    // With a grace period nothing young goes.
    upload(&e, "r", "f/b_1", "young");
    let p = e.plan_remove("r", &["f/b_1".into()], "t").unwrap();
    e.apply(&p, "t").unwrap();
    e.gc(Duration::from_secs(3600), false).unwrap();
    assert!(store.has(&Digest::of(b"young")));
}

/// The contents of `path` in `repo` its versions hold, newest first,
/// with the current one marked.
fn history(e: &Engine, repo: &str, path: &str) -> Vec<(i64, String, bool)> {
    let r = e.repo(repo).unwrap();
    let store = r.store();
    e.file_history(&r, path)
        .unwrap()
        .into_iter()
        .map(|v| {
            let body = std::fs::read_to_string(store.path(&v.sha256)).unwrap();
            (v.seq, body, v.current)
        })
        .collect()
}

/// A path a `file_history` rule matches keeps each content it held,
/// newest last, the current one too, up to the rule's count; the rows
/// are numbered once and for all, survive the removal of the file and
/// keep their blobs whatever retention and garbage collection take of
/// the repository's versions; a path no rule matches keeps none. A
/// change may name versions itself (fold-dates), written in order
/// before what it puts there.
#[test]
fn history_versions_are_kept_numbered_and_gc_roots() {
    let (_d, e) = engine();
    hosted(&e, "h");
    e.update_settings(
        "h",
        &json!({"keep_versions": 0, "keep_days": 0, "file_history": ["monthly/=3"]}),
    )
    .unwrap();
    for c in ["one", "two", "three", "four"] {
        upload(&e, "h", "monthly/a.img", c);
    }
    upload(&e, "h", "other/x", "a");
    upload(&e, "h", "other/x", "b");
    let t = |x: &[(i64, &str, bool)]| -> Vec<(i64, String, bool)> {
        x.iter().map(|(s, b, c)| (*s, b.to_string(), *c)).collect()
    };
    assert_eq!(
        history(&e, "h", "monthly/a.img"),
        t(&[(4, "four", true), (3, "three", false), (2, "two", false)])
    );
    assert!(history(&e, "h", "other/x").is_empty());
    let r = e.repo("h").unwrap();
    let store = r.store();
    // Only the current version is left, and the oldest content goes,
    // but what the rows name stays.
    e.gc(Duration::ZERO, false).unwrap();
    assert_eq!(e.versions("h").unwrap().len(), 1);
    assert!(!store.has(&Digest::of(b"one")));
    assert!(!store.has(&Digest::of(b"a")));
    for c in ["two", "three", "four"] {
        assert!(store.has(&Digest::of(c.as_bytes())), "{c}");
    }
    // By number, by the day it came in.
    let v = e.file_version(&r, "monthly/a.img", "3").unwrap().unwrap();
    assert_eq!(v.sha256, Digest::of(b"three"));
    let today = pkgpod_engine::history::day_of(pkgpod_base::now());
    let v = e
        .file_version(&r, "monthly/a.img", &today)
        .unwrap()
        .unwrap();
    assert_eq!((v.seq, v.current), (4, true));
    assert!(e.file_version(&r, "monthly/a.img", "1").unwrap().is_none());
    assert!(e.file_version(&r, "monthly/a.img", "x").is_err());
    // Removed, the file keeps its versions, none of them current; put
    // back with what it held last, it is current again, not a new row.
    let p = e.plan_remove("h", &["monthly/a.img".into()], "t").unwrap();
    e.apply(&p, "t").unwrap();
    assert_eq!(
        history(&e, "h", "monthly/a.img"),
        t(&[(4, "four", false), (3, "three", false), (2, "two", false)])
    );
    upload(&e, "h", "monthly/a.img", "four");
    assert_eq!(
        history(&e, "h", "monthly/a.img")[0],
        (4, "four".into(), true)
    );
    upload(&e, "h", "monthly/a.img", "five");
    assert_eq!(
        history(&e, "h", "monthly/a.img"),
        t(&[(5, "five", true), (4, "four", false), (3, "three", false)])
    );
    // A file put before its rule was: kept as a version when replaced.
    upload(&e, "h", "status/s.json", "old");
    e.update_settings("h", &json!({"file_history": ["monthly/=3", "status/=0"]}))
        .unwrap();
    upload(&e, "h", "status/s.json", "new");
    assert_eq!(
        history(&e, "h", "status/s.json"),
        t(&[(2, "new", true), (1, "old", false)])
    );
    // Versions a change names, in order, before what it puts there.
    let r = e.repo("h").unwrap();
    let blob = |c: &str, name: &str| {
        let (d, n) = store.put_bytes(c.as_bytes()).unwrap();
        Entry::blob(d, n, json!({"mtime": 1_700_000_000, "name": name}))
    };
    let (b1, b2, b3) = (
        blob("b1", "b-20261001.img"),
        blob("b2", "b-20261101.img"),
        blob("b3", "b-20261201.img"),
    );
    // One of them a file of its own first, at a path a rule matches:
    // moved, it leaves no version there.
    upload(&e, "h", "monthly/b-20261001.img", "b1");
    assert_eq!(history(&e, "h", "monthly/b-20261001.img").len(), 1);
    let p = e
        .preview("h", "t", |_, ed| {
            ed.add_version("monthly/b.img", b1.clone());
            ed.add_version("monthly/b.img", b2.clone());
            ed.add_version("monthly/b.img", b3.clone());
            ed.remove("monthly/b-20261001.img")?;
            ed.put("monthly/b.img", b3.clone())?;
            Ok("folded".into())
        })
        .unwrap();
    e.apply(&p, "t").unwrap();
    assert!(history(&e, "h", "monthly/b-20261001.img").is_empty());
    assert_eq!(
        history(&e, "h", "monthly/b.img"),
        t(&[(3, "b3", true), (2, "b2", false), (1, "b1", false)])
    );
    let v = e
        .file_version(&r, "monthly/b.img", "20261101")
        .unwrap()
        .unwrap();
    assert_eq!(
        (v.seq, v.name.as_str(), v.added),
        (2, "b-20261101.img", 1_700_000_000)
    );
    let v = e
        .file_alias(&r, "monthly", "b-20261001.img")
        .unwrap()
        .unwrap();
    assert_eq!((v.path.as_str(), v.seq), ("monthly/b.img", 1));
    assert!(e.file_alias(&r, "", "b-20261001.img").unwrap().is_none());
    let counts = e.history_counts(&r, "monthly/").unwrap();
    assert_eq!(counts.get("a.img"), Some(&3));
    assert_eq!(counts.get("b.img"), Some(&3));
    assert!(e.history_counts(&r, "").unwrap().is_empty());
    // A smaller count takes the oldest at the next prune (the daily
    // run's); a path no rule matches any more keeps what it has.
    let all = e.history_rows("h").unwrap();
    assert_eq!(all.len(), 8);
    e.update_settings("h", &json!({"file_history": ["monthly/=1"]}))
        .unwrap();
    e.prune(&e.repo("h").unwrap()).unwrap();
    assert_eq!(history(&e, "h", "monthly/b.img"), t(&[(3, "b3", true)]));
    assert_eq!(history(&e, "h", "status/s.json").len(), 2);
    // A dump's rows put back as they were.
    assert_eq!(e.restore_history("h", &all).unwrap(), 8);
    assert_eq!(e.history_rows("h").unwrap(), all);
}

/// Repository `h` whose paths under m/ keep versions, and puts of a
/// file `same` named as given at `m/a.img`.
fn named_versions() -> (tempfile::TempDir, Engine, Digest, u64) {
    let (d, e) = engine();
    hosted(&e, "h");
    e.update_settings("h", &json!({"file_history": ["m/=0"]}))
        .unwrap();
    let (sha, n) = e.repo("h").unwrap().store().put_bytes(b"same").unwrap();
    (d, e, sha, n)
}

/// Puts `entry` at `path` of `h`.
fn put_at(e: &Engine, path: &str, entry: Entry) {
    let p = e
        .preview("h", "t", |_, ed| {
            ed.put(path, entry)?;
            Ok("put".into())
        })
        .unwrap();
    e.apply(&p, "t").unwrap();
}

/// The versions of `path` in `h`: number, name, current.
fn names_of(e: &Engine, path: &str) -> Vec<(i64, String, bool)> {
    let r = e.repo("h").unwrap();
    e.file_history(&r, path)
        .unwrap()
        .into_iter()
        .map(|v| (v.seq, v.name, v.current))
        .collect()
}

fn named_rows(x: &[(i64, &str, bool)]) -> Vec<(i64, String, bool)> {
    x.iter().map(|(s, n, c)| (*s, n.to_string(), *c)).collect()
}

/// A version is a content and a download name: the same content under
/// another name is a version of its own, named versions of one content
/// too (fold-dates'); the same pair again is none.
#[test]
fn history_versions_are_contents_with_names() {
    let (_d, e, d, n) = named_versions();
    let named = |name: &str| Entry::blob(d, n, json!({"mtime": 1, "name": name}));
    put_at(&e, "m/a.img", named("a-20260803.img"));
    put_at(&e, "m/a.img", named("a-20260901.img"));
    put_at(&e, "m/a.img", named("a-20260901.img"));
    assert_eq!(
        names_of(&e, "m/a.img"),
        named_rows(&[(2, "a-20260901.img", true), (1, "a-20260803.img", false)])
    );
    // Named by a change, one content twice: both kept, in order.
    let p = e
        .preview("h", "t", |_, ed| {
            ed.add_version("m/b.img", named("b-20261001.img"));
            ed.add_version("m/b.img", named("b-20261101.img"));
            ed.put("m/b.img", named("b-20261101.img"))?;
            Ok("folded".into())
        })
        .unwrap();
    e.apply(&p, "t").unwrap();
    assert_eq!(
        names_of(&e, "m/b.img"),
        named_rows(&[(2, "b-20261101.img", true), (1, "b-20261001.img", false)])
    );
    let r = e.repo("h").unwrap();
    assert_eq!(
        e.file_alias(&r, "m", "b-20261001.img")
            .unwrap()
            .unwrap()
            .seq,
        1
    );
}

/// One version is deleted by its number, never the file there now, and
/// its number is not given again.
#[test]
fn history_versions_are_deleted_by_number() {
    let (_d, e, d, n) = named_versions();
    let named = |name: &str| Entry::blob(d, n, json!({"mtime": 1, "name": name}));
    put_at(&e, "m/a.img", named("a-20260803.img"));
    put_at(&e, "m/a.img", named("a-20260901.img"));
    let r = e.repo("h").unwrap();
    let err = e.delete_file_version(&r, "m/a.img", 2).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert!(matches!(
        e.delete_file_version(&r, "m/a.img", 7),
        Err(Error::NotFound(_))
    ));
    let v = e.delete_file_version(&r, "m/a.img", 1).unwrap();
    assert_eq!(v.name, "a-20260803.img");
    assert_eq!(
        names_of(&e, "m/a.img"),
        named_rows(&[(2, "a-20260901.img", true)])
    );
    assert!(e.file_alias(&r, "m", "a-20260803.img").unwrap().is_none());
    // Removed, its newest goes too; the next is numbered on.
    let p = e.plan_remove("h", &["m/a.img".into()], "t").unwrap();
    e.apply(&p, "t").unwrap();
    e.delete_file_version(&r, "m/a.img", 2).unwrap();
    assert!(names_of(&e, "m/a.img").is_empty());
    put_at(&e, "m/a.img", named("a-20261001.img"));
    assert_eq!(
        names_of(&e, "m/a.img"),
        named_rows(&[(3, "a-20261001.img", true)])
    );
}

/// A protected label is neither moved (forced or not) nor removed, and
/// its version stays whatever retention says; unprotected, it moves
/// again, and a move keeps it unprotected.
#[test]
fn labels_protect_refuses_moves_and_removal() {
    let (_d, e) = engine();
    hosted(&e, "r");
    e.update_settings("r", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    upload(&e, "r", "f/a_1", "first");
    e.label("r", "stable", None, "the first", false, "t")
        .unwrap();
    assert!(e.set_label_protected("r", "stable", true).unwrap());
    // Protected already: nothing changes.
    assert!(!e.set_label_protected("r", "stable", true).unwrap());
    let is = |l: &str| -> (i64, bool) {
        let all = e.labels("r").unwrap();
        let x = all.iter().find(|x| x.name == l).unwrap();
        (x.version, x.protected)
    };
    assert_eq!(is("stable"), (2, true));
    upload(&e, "r", "f/a_1", "second");
    upload(&e, "r", "f/a_1", "third");
    let refused = |r: pkgpod_engine::Result<()>| match r {
        Err(Error::Conflict(m)) => assert_eq!(m, "label stable is protected"),
        other => panic!("not refused: {other:?}"),
    };
    refused(e.label("r", "stable", None, "", false, "t").map(|_| ()));
    refused(e.label("r", "stable", None, "", true, "t").map(|_| ()));
    refused(
        e.label("r", "stable", Some(2), "the first", true, "t")
            .map(|_| ()),
    );
    refused(e.unlabel("r", "stable"));
    assert_eq!(is("stable"), (2, true));
    // Retention keeps the labelled version, a collection its files.
    e.gc(Duration::ZERO, false).unwrap();
    let seqs: Vec<i64> = e.versions("r").unwrap().iter().map(|v| v.seq).collect();
    assert_eq!(seqs, [4, 2]);
    assert!(e.repo("r").unwrap().store().has(&Digest::of(b"first")));
    // Unprotected: it moves, and stays unprotected.
    assert!(e.set_label_protected("r", "stable", false).unwrap());
    e.label("r", "stable", None, "", true, "t").unwrap();
    assert_eq!(is("stable"), (4, false));
    e.unlabel("r", "stable").unwrap();
    assert!(e.labels("r").unwrap().is_empty());
    assert!(matches!(
        e.set_label_protected("r", "stable", true),
        Err(Error::NotFound(_))
    ));
}

/// Sets label `label` of `r` by hand: on version `seq` (None: the
/// current one), with `note`, moved where it exists if `force`, of
/// `kind`; the version it names and whether that changed anything.
fn set(
    e: &Engine,
    label: &str,
    seq: Option<i64>,
    note: &str,
    force: bool,
    kind: LabelKind,
) -> pkgpod_engine::Result<(i64, bool)> {
    let how = LabelSet {
        version: seq,
        note,
        force,
        kind,
    };
    e.set_label("r", label, &how, "t").map(|(v, c)| (v.seq, c))
}

/// A forced move onto the version a label names changes nothing, its
/// note included; a move elsewhere is a change, and so is one that
/// makes it rolling.
#[test]
fn labels_protect_same_version_move_changes_nothing() {
    let (_d, e) = engine();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "first");
    let pinned = LabelKind::Pinned;
    assert_eq!(
        set(&e, "rel", None, "a note", false, pinned).unwrap(),
        (2, true)
    );
    assert_eq!(
        set(&e, "rel", None, "a note", true, pinned).unwrap(),
        (2, false)
    );
    assert_eq!(
        set(&e, "rel", Some(2), "", true, pinned).unwrap(),
        (2, false)
    );
    assert_eq!(e.labels("r").unwrap()[0].note, "a note");
    upload(&e, "r", "f/a_1", "second");
    assert_eq!(
        set(&e, "rel", None, "another", true, pinned).unwrap(),
        (3, true)
    );
    let rolling = LabelKind::Rolling;
    assert_eq!(
        set(&e, "rel", None, "another", true, rolling).unwrap(),
        (3, true)
    );
    assert_eq!(e.labels("r").unwrap()[0].kind, rolling);
}

fn hosted_on(e: &Engine, name: &str, storage: &str) {
    e.create_repo(
        NewRepo {
            name: name.into(),
            format: "toy".into(),
            kind: Kind::Hosted,
            storage: Some(storage.into()),
            settings: json!({}),
        },
        "test",
    )
    .unwrap();
}

#[test]
fn gc_keeps_a_subtree_shared_across_storages() {
    // The same directory in repositories on two storages is one tree
    // object; each storage still keeps its own copy of the blobs in it.
    let (d, e) = engine();
    e.set_storage("hdd", &d.path().join("hdd"), false).unwrap();
    hosted(&e, "a");
    hosted_on(&e, "b", "hdd");
    upload(&e, "a", "f/x_1", "shared");
    upload(&e, "b", "f/x_1", "shared");
    let sha = Digest::of(b"shared");
    let (sa, sb) = (e.repo("a").unwrap().store(), e.repo("b").unwrap().store());
    assert!(sa.has(&sha) && sb.has(&sha));
    e.gc(Duration::ZERO, false).unwrap();
    assert!(sa.has(&sha), "main's copy went");
    assert!(sb.has(&sha), "hdd's copy went");
    // And the check looks at each storage's copy.
    std::fs::remove_file(sb.path(&sha)).unwrap();
    let rep = e.check(false).unwrap();
    assert!(
        rep.problems.iter().any(|p| p.starts_with("b ")),
        "{:?}",
        rep.problems
    );
}

/// A promotion to a repository on another storage copies the blob
/// there; a copy there marked damaged is not taken as there: the good
/// one is copied over it and its mark dropped. On one storage there is
/// one file, and nothing is copied.
#[test]
fn scrub_promotion_replaces_a_copy_marked_damaged() {
    let (d, e) = engine();
    e.set_storage("hdd", &d.path().join("hdd"), false).unwrap();
    hosted(&e, "testing");
    hosted(&e, "beta");
    hosted_on(&e, "stable", "hdd");
    upload(&e, "testing", "x/hello_1", "hello 1.0.0");
    let sha = Digest::of(b"hello 1.0.0");
    let (main, hdd) = (
        e.repo("testing").unwrap().store(),
        e.repo("stable").unwrap().store(),
    );
    // On hdd already, changed in place and marked so by a check.
    hdd.put_bytes(b"hello 1.0.0").unwrap();
    std::fs::write(hdd.path(&sha), "HELLO 1.0.0").unwrap();
    hdd.mark_damaged(&sha).unwrap();
    let promote = |to: &str| {
        let p = e
            .plan_promote("testing", None, &["x/hello_1".into()], to, "test")
            .unwrap();
        e.apply(&p, "test").unwrap();
    };
    promote("stable");
    assert_eq!(hdd.read(&sha).unwrap(), b"hello 1.0.0");
    assert!(!hdd.damaged(&sha));
    // On one storage, a file marked damaged is not copied onto itself.
    std::fs::write(main.path(&sha), "HELLO 1.0.0").unwrap();
    main.mark_damaged(&sha).unwrap();
    let blobs = main.list().unwrap().len();
    promote("beta");
    assert!(main.damaged(&sha));
    assert_eq!(main.list().unwrap().len(), blobs);
}

/// A blob copied to another storage (a promotion, a hotfix from another
/// repository) takes its side files along (a deb package's list of
/// files, for its dist's Contents), also where that storage had the
/// blob without them; an empty one (a crash's) is none, not copied, and
/// one there already is kept.
#[test]
fn contents_side_files_go_with_blobs_copied_to_another_storage() {
    let (d, e) = engine();
    e.set_storage("hdd", &d.path().join("hdd"), false).unwrap();
    hosted(&e, "testing");
    hosted_on(&e, "stable", "hdd");
    let (main, hdd) = (
        e.repo("testing").unwrap().store(),
        e.repo("stable").unwrap().store(),
    );
    let mut paths = Vec::new();
    for (name, side) in [
        ("hello", &b"usr/share/hello/marker\n"[..]),
        ("acme", b"usr/share/acme/marker\n"),
        ("world", b""),
        ("tool", b"usr/share/tool/marker\n"),
    ] {
        let path = format!("x/{name}_1");
        upload(&e, "testing", &path, &format!("{name} 1.0.0"));
        let sha = Digest::of(format!("{name} 1.0.0").as_bytes());
        main.put_side(&sha, "files", side).unwrap();
        paths.push(path);
    }
    let sha = |name: &str| Digest::of(format!("{name} 1.0.0").as_bytes());
    // acme on hdd already, without its list; tool with one of its own.
    hdd.put_bytes(b"acme 1.0.0").unwrap();
    hdd.put_bytes(b"tool 1.0.0").unwrap();
    hdd.put_side(&sha("tool"), "files", b"usr/share/tool/other\n")
        .unwrap();
    let p = e
        .plan_promote("testing", None, &paths, "stable", "test")
        .unwrap();
    e.apply(&p, "test").unwrap();
    let side =
        |s: &pkgpod_base::store::Store, name: &str| s.read_side(&sha(name), "files").unwrap();
    for name in ["hello", "acme"] {
        assert!(hdd.has(&sha(name)), "{name}");
        assert_eq!(side(&hdd, name), side(&main, name), "{name}");
    }
    assert!(hdd.has(&sha("world")));
    assert_eq!(side(&hdd, "world"), None);
    assert_eq!(
        side(&hdd, "tool").as_deref(),
        Some(&b"usr/share/tool/other\n"[..])
    );
}

/// A storage's mark: a new data directory's `main` and a storage set
/// on an empty directory are marked with their ids; a directory with
/// other files and no mark of the storage's is refused, one its files
/// moved to with its mark is taken.
#[test]
fn storage_f27_set_marks_an_empty_directory() {
    let (d, e) = engine();
    let id = |name: &str| {
        e.storage_list()
            .unwrap()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap()
            .id
    };
    let mark = |dir: &std::path::Path| std::fs::read_to_string(dir.join(MARK)).unwrap();
    assert!(mark(&d.path().join("main")).contains(&format!("\nid {}\n", id("main"))));
    let hdd = d.path().join("hdd");
    e.set_storage("hdd", &hdd, false).unwrap();
    assert!(mark(&hdd).contains(&format!("\nid {}\n", id("hdd"))));
    assert!(e.check_storages().unwrap().is_empty());
    let other = d.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("hello"), "hello").unwrap();
    for name in ["hdd", "new"] {
        let err = e.check_storage_dir(name, &other).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err}");
    }
    // Another storage's mark is not this one's.
    std::fs::copy(d.path().join("main").join(MARK), other.join(MARK)).unwrap();
    assert!(e.check_storage_dir("hdd", &other).is_err());
    std::fs::copy(hdd.join(MARK), other.join(MARK)).unwrap();
    e.check_storage_dir("hdd", &other).unwrap();
    e.check_storage_dir("hdd", &d.path().join("not-there"))
        .unwrap();
    // Moved: the same id, its mark left as it is.
    e.set_storage("hdd", &other, false).unwrap();
    assert!(mark(&other).contains(&format!("\nid {}\n", id("hdd"))));
}

/// A storage whose directory does not hold its mark as the server
/// starts (its disk not mounted: an empty mount point) is offline:
/// nothing is written there, no repository made there, nothing
/// collected from it; the other storages go on. Adopted, it is online.
#[test]
fn storage_f27_an_offline_storage_is_not_written() {
    let (d, e) = engine();
    let hdd = d.path().join("hdd");
    e.set_storage("hdd", &hdd, false).unwrap();
    hosted(&e, "hello");
    hosted_on(&e, "acme", "hdd");
    upload(&e, "acme", "f/x_1", "kept");
    // Unmounted: the mount point is empty, which is not adopted.
    std::fs::rename(&hdd, d.path().join("hdd.away")).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    let err = e.adopt_storage("hdd").unwrap_err();
    assert!(err.to_string().contains("mount its disk"), "{err}");
    assert!(!hdd.join(MARK).exists());
    // Something in it that GC would take for garbage.
    let stray = e.repo("acme").unwrap().store();
    let (sha, _) = stray.put_bytes(b"stray").unwrap();
    std::fs::remove_file(hdd.join(MARK)).ok();
    let off = e.check_storages().unwrap();
    assert_eq!(off.len(), 1, "{off:?}");
    assert_eq!(off[0].name, "hdd");
    let why = off[0].offline.clone().unwrap();
    assert!(why.contains("no mark"), "{why}");
    assert_eq!(e.offline("hdd"), Some(why));
    let r = e.repo("acme").unwrap();
    let up = Upload {
        sha256: sha,
        size: 5,
        filename: None,
    };
    let err = e
        .upload(&r, &up, &json!({"path": "f/y_1"}), "test")
        .unwrap_err();
    assert!(matches!(err, Error::Offline(_)), "{err}");
    assert!(matches!(e.republish("acme", "t"), Err(Error::Offline(_))));
    let made = e.create_repo(
        NewRepo {
            name: "more".into(),
            format: "toy".into(),
            kind: Kind::Hosted,
            storage: Some("hdd".into()),
            settings: json!({}),
        },
        "test",
    );
    assert!(matches!(made, Err(Error::Offline(_))), "{made:?}");
    e.gc(Duration::ZERO, false).unwrap();
    assert!(stray.has(&sha), "GC swept an offline storage");
    // The others go on.
    assert!(upload(&e, "hello", "f/x_1", "hello").is_some());
    // With files there (the stray blob): adopted, its mark written,
    // online.
    assert_eq!(e.adopt_storage("hdd").unwrap(), None);
    assert!(hdd.join(MARK).is_file());
    assert_eq!(e.offline("hdd"), None);
    assert!(e.check_storages().unwrap().is_empty());
    e.republish("acme", "t").unwrap();
    // Adopting a missing directory is refused.
    std::fs::remove_dir_all(&hdd).unwrap();
    assert!(matches!(e.adopt_storage("hdd"), Err(Error::Invalid(_))));
}

/// A storage that holds repositories is not set on an empty directory,
/// or one not there (its disk not mounted), its own path or another:
/// that would bring it online without its files. Only when told to
/// start it empty. One that holds none is set there as ever.
#[test]
fn storage_f27_set_refuses_an_empty_directory_unless_told() {
    let (d, e) = engine();
    let hdd = d.path().join("hdd");
    e.set_storage("hdd", &hdd, false).unwrap();
    hosted_on(&e, "acme", "hdd");
    upload(&e, "acme", "f/x_1", "kept");
    // Not mounted: the mount point is empty, and the storage offline.
    std::fs::rename(&hdd, d.path().join("hdd.away")).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    assert_eq!(e.check_storages().unwrap().len(), 1);
    let elsewhere = d.path().join("elsewhere");
    for dir in [&hdd, &elsewhere] {
        let err = e.set_storage("hdd", dir, false).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err}");
        assert!(err.to_string().contains("not mounted?"), "{err}");
        assert!(!dir.join(MARK).exists(), "{}", dir.display());
    }
    let path = |name: &str| {
        let all = e.storage_list().unwrap();
        all.into_iter().find(|s| s.name == name).unwrap().path
    };
    assert_eq!(path("hdd"), hdd);
    assert!(e.offline("hdd").is_some());
    // Told to: marked, and online without its files.
    e.set_storage("hdd", &hdd, true).unwrap();
    assert!(hdd.join(MARK).is_file());
    assert_eq!(e.recheck_storage("hdd").unwrap(), None);
    // A storage that holds no repository: as ever.
    e.set_storage("spare", &d.path().join("spare"), false)
        .unwrap();
    e.set_storage("spare", &elsewhere, false).unwrap();
    assert!(elsewhere.join(MARK).is_file());
}

#[test]
fn storages_naming_one_directory() {
    let (d, e) = engine();
    let main = d.path().join("main");
    std::fs::create_dir_all(&main).unwrap();
    // The same directory under another name, also through a link or
    // with a trailing slash, is refused.
    assert!(matches!(
        e.set_storage("again", &main, false),
        Err(Error::Conflict(_))
    ));
    std::os::unix::fs::symlink(&main, d.path().join("link")).unwrap();
    assert!(matches!(
        e.set_storage("link", &d.path().join("link"), false),
        Err(Error::Conflict(_))
    ));
    let mut slash = main.clone().into_os_string();
    slash.push("/");
    assert!(matches!(
        e.set_storage("slash", std::path::Path::new(&slash), false),
        Err(Error::Conflict(_))
    ));
    // One that becomes the same directory later (a mount, a link made
    // afterwards): GC still keeps what the other storage's
    // repositories name.
    e.set_storage("later", &d.path().join("later"), false)
        .unwrap();
    std::fs::remove_dir_all(d.path().join("later")).unwrap();
    std::os::unix::fs::symlink(&main, d.path().join("later")).unwrap();
    hosted(&e, "r");
    upload(&e, "r", "f/x_1", "kept");
    e.gc(Duration::ZERO, false).unwrap();
    assert!(e.repo("r").unwrap().store().has(&Digest::of(b"kept")));
}

#[test]
fn parallel_uploads_queue_instead_of_conflicting() {
    let (_d, e) = engine();
    hosted(&e, "busy");
    std::thread::scope(|s| {
        for i in 0..8 {
            let e = &e;
            s.spawn(move || {
                let v = upload(e, "busy", &format!("p/pkg{i}_1"), &format!("content {i}"));
                assert!(v.is_some());
            });
        }
    });
    let v = e.versions("busy").unwrap();
    assert_eq!(v.len(), 9, "every upload made its own version");
    let cur = &v[0];
    assert_eq!(e.objects().walk(&cur.root, "").unwrap().len(), 8);
    // Republishing what is already published makes no version.
    assert!(e.republish("busy", "t").unwrap().is_none());
}

#[test]
fn a_plan_naming_what_gc_removed_is_stale() {
    let (_d, e) = engine();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "r", "f/a_1", "two");
    let plan = e.plan_rollback("r", 2, "t").unwrap();
    // Retention drops version 2 and the collection what only it named;
    // the plan still names them.
    e.update_settings("r", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    e.gc(Duration::ZERO, false).unwrap();
    assert!(!e.repo("r").unwrap().store().has(&Digest::of(b"one")));
    let err = e.apply(&plan, "t").unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert_eq!(e.versions("r").unwrap()[0].seq, 3);
    // Every version left reads whole.
    let cold = pkgpod_engine::Objects::new(e.db().clone());
    for v in e.versions("r").unwrap() {
        cold.walk(&v.served(), "").unwrap();
    }
}

#[test]
fn a_grace_period_too_long_is_refused() {
    let (_d, e) = engine();
    hosted(&e, "r");
    for g in [Duration::from_secs(u64::MAX), Duration::from_secs(1 << 40)] {
        assert!(matches!(e.gc(g, true), Err(Error::Invalid(_))));
    }
    e.gc(Duration::from_secs(87600 * 3600), true).unwrap();
}

/// Another engine on `e`'s database, as a server started again has: it
/// knows nothing `e` held in memory.
fn engine_again(e: &Engine) -> Engine {
    Engine::open(
        e.db().clone(),
        std::path::Path::new("/nonexistent"),
        vec![Arc::new(Toy), Arc::new(Other)],
        Arc::new(NoSigner),
    )
    .unwrap()
}

#[test]
fn a_plan_does_not_apply_to_a_repository_made_again() {
    let (_d, e) = engine();
    // Repositories made by another engine, as after a restart.
    let again = engine_again(&e);
    hosted(&e, "r");
    let plan = e.plan_rollback("r", 1, "t").unwrap();
    e.delete_repo("r").unwrap();
    // Another repository is made; "r" is made again.
    hosted(&again, "other");
    hosted(&again, "r");
    let err = e.apply(&plan, "t").unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert_eq!(e.versions("r").unwrap().len(), 1);
    // Made again at once, in another format.
    let plan = e.plan_rollback("r", 1, "t").unwrap();
    e.delete_repo("r").unwrap();
    again
        .create_repo(
            NewRepo {
                name: "r".into(),
                format: "other".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            },
            "t",
        )
        .unwrap();
    let err = e.apply(&plan, "t").unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
}

/// A write is of the repository its caller found (a request that found
/// it, then read the upload's body): once that one is deleted, a change,
/// an upload and an upload of several files are refused, alike whether
/// or not one was made again under its name meanwhile, which gets
/// nothing of them.
#[test]
fn a_write_to_a_deleted_repository_lands_in_no_new_one() {
    let (_d, e) = engine();
    hosted(&e, "r");
    let old = e.repo("r").unwrap();
    let (sha256, size) = old.store().put_bytes(b"hello 1.0.0").unwrap();
    let up = Upload {
        sha256,
        size,
        filename: Some("hello_1.0.0".into()),
    };
    e.delete_repo("r").unwrap();
    let p = json!({"path": "f/hello_1.0.0"});
    let refused = |what: &str, res: pkgpod_engine::Result<pkgpod_engine::Outcome>| match res {
        Ok(o) => panic!(
            "{what} for the deleted r landed in the new one: {}",
            o.summary
        ),
        Err(err) => {
            assert!(matches!(err, Error::Deleted(_)), "{what}: {err}");
            assert_eq!(err.to_string(), "r was deleted", "{what}");
        }
    };
    for again in [false, true] {
        if again {
            hosted(&e, "r");
        }
        refused(
            "a change",
            e.change(&old, "t", |_, ed| {
                ed.put("f/hello_1.0.0", Entry::blob(sha256, size, Value::Null))?;
                Ok("put hello".into())
            }),
        );
        refused("an upload", e.upload(&old, &up, &p, "t"));
        refused(
            "an upload of several files",
            upload_batch(&e, &old, std::slice::from_ref(&up), &p),
        );
    }
    let v = e.versions("r").unwrap();
    assert_eq!(v.len(), 1, "the new r has its first version alone");
    assert!(e.objects().walk(&v[0].root, "f").unwrap().is_empty());
    // While it lives, writes with the repository as found once (before
    // others' writes) each go onto its current version.
    let new = e.repo("r").unwrap();
    assert!(e.upload(&new, &up, &p, "t").unwrap().version.is_some());
    let p2 = json!({"path": "f/acme_1.0.0"});
    let v = e.upload(&new, &up, &p2, "t").unwrap().version.unwrap();
    assert_eq!(v.seq, 3);
    assert_eq!(e.objects().walk(&v.root, "f").unwrap().len(), 2);
}

/// An id names one repository for good: one made after the repository
/// with the largest id was deleted does not get its id, nor after the
/// server started again, so what holds an id it looked up (a plan, a
/// format's state of the repository, a proxy's fetch) never finds
/// another. A fetch of a deleted proxy that lands after one is made in
/// its place keeps nothing there, though both are at generation 0.
#[test]
fn repo_ids_never_reused() {
    let (_d, e) = engine();
    hosted(&e, "a");
    let old = proxy(&e, "p");
    let seq = e.next_seq();
    e.delete_repo("p").unwrap();
    let again = engine_again(&e);
    let new = proxy(&again, "q");
    assert!(new.id > old.id, "{} after {}", new.id, old.id);
    assert_eq!(again.upstream_gen(new.id).unwrap(), 0);
    let row = answer("one", CacheKind::Meta, "acme 1.0.0", pkgpod_base::now());
    let landed = again.cache_commit(old.id, 0, seq, &row, &[]).unwrap();
    assert_eq!(landed, Commit::Stale);
    assert!(again.cache_get("q", "one").unwrap().is_none());
    // Made again under the same name, by the same engine.
    again.delete_repo("q").unwrap();
    let q = proxy(&again, "q");
    assert!(q.id > new.id, "{} after {}", q.id, new.id);
    // Nor after a delete of one not the last made.
    again.delete_repo("a").unwrap();
    hosted(&e, "c");
    assert!(e.repo("c").unwrap().id > q.id);
}

#[test]
fn a_dry_run_counts_what_retention_would_remove() {
    let (_d, e) = engine();
    hosted(&e, "r");
    for c in ["one", "two", "three"] {
        upload(&e, "r", "f/a_1", c);
    }
    e.update_settings("r", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    let dry = e.gc(Duration::ZERO, true).unwrap();
    assert_eq!(
        e.versions("r").unwrap().len(),
        4,
        "a dry run removes nothing"
    );
    let real = e.gc(Duration::ZERO, false).unwrap();
    assert_eq!(real.versions, 3);
    assert_eq!(
        (dry.versions, dry.objects, dry.blobs, dry.bytes),
        (real.versions, real.objects, real.blobs, real.bytes)
    );
}

#[test]
fn unknown_parameters_are_refused() {
    // A misspelt parameter is not ignored: left out, it could widen what
    // an operation or an upload does.
    let (_d, e) = engine();
    hosted(&e, "r");
    let mark = |p: Value| e.op("r", "mark", &p, "t", true).map(|_| ());
    mark(json!({"path": "a", "loud": "yes"})).unwrap();
    let err = mark(json!({"paht": "b"})).unwrap_err().to_string();
    assert!(
        err.contains("\"paht\"") && err.contains("path, loud"),
        "{err}"
    );
    assert!(mark(json!({"path": "b", "loud": "maybe"})).is_err());
    let r = e.repo("r").unwrap();
    let (sha256, size) = r.store().put_bytes(b"up").unwrap();
    let ups = [Upload {
        sha256,
        size,
        filename: Some("x_1".into()),
    }];
    let up = |p: Value| upload_batch(&e, &r, &ups, &p).map(|_| ());
    up(json!({"path": "u/x_1", "filename": "x_1"})).unwrap();
    let err = up(json!({"dist": "u/y_1"})).unwrap_err().to_string();
    assert!(err.contains("\"dist\"") && err.contains("path"), "{err}");
    assert!(e.check_upload(&r, &json!({"pth": "z"})).is_err());
    e.check_upload(&r, &json!({"path": "z"})).unwrap();
}

#[test]
fn an_address_with_a_password_is_refused() {
    // Settings are shown to every reader of the repository: a password
    // in a mirror's source would be too.
    let (_d, e) = engine();
    let mirror = |source: &str| {
        e.create_repo(
            NewRepo {
                name: "m".into(),
                format: "toy".into(),
                kind: Kind::Mirror,
                storage: None,
                settings: json!({ "source": source }),
            },
            "t",
        )
    };
    for s in [
        "https://user:secret@deb.example.org/debian",
        "http://user@deb.example.org/",
        "HTTPS://user:secret@deb.example.org",
        "https://user:se#cret@deb.example.org/",
    ] {
        let err = mirror(s).unwrap_err().to_string();
        assert!(
            err.contains("no user or password") && !err.contains("secret"),
            "{err}"
        );
    }
    // An '@' in the path is no user's; a query is no source's.
    let m = mirror("https://deb.example.org/a@b").unwrap();
    assert_eq!(m.setting_str("source"), "https://deb.example.org/a@b/");
    let err = mirror("https://deb.example.org/debian?a@b").unwrap_err();
    assert!(err.to_string().contains("no query"), "{err}");
    let err = e
        .update_settings("m", &json!({"source": "https://u:secret@deb.example.org/"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("no user or password"), "{err}");
    // A proxy's upstream, also one written as a registry named by its
    // host alone (what only OCI's upstreams are).
    let proxy = |upstream: &str| {
        e.create_repo(
            NewRepo {
                name: "px".into(),
                format: "toy".into(),
                kind: Kind::Proxy,
                storage: None,
                settings: json!({ "upstream": upstream }),
            },
            "t",
        )
    };
    for u in [
        "https://u:secret@up.example.org/",
        "u:secret@up.example.org/team",
    ] {
        let err = proxy(u).unwrap_err().to_string();
        assert!(
            err.contains("no user or password") && !err.contains("secret"),
            "{err}"
        );
    }
    let err = proxy("up.example.org/team").unwrap_err().to_string();
    assert!(err.contains("an upstream is http(s)://"), "{err}");
    let px = proxy("HTTPS://Up.example.org:443/team").unwrap();
    assert_eq!(px.setting_str("upstream"), "https://up.example.org/team/");
}

#[test]
fn the_check_counts_every_problem() {
    let (_d, e) = engine();
    hosted(&e, "r");
    let store = e.repo("r").unwrap().store();
    for i in 0..230 {
        let c = format!("content {i}");
        upload(&e, "r", &format!("f/p{i}_1"), &c);
        std::fs::remove_file(store.path(&Digest::of(c.as_bytes()))).unwrap();
    }
    let rep = e.check(false).unwrap();
    assert_eq!(rep.total, 230);
    assert_eq!(rep.problems.len(), 200, "the first ones listed");
    assert!(rep.problems.iter().all(|p| p.contains("missing")));
    assert!(!rep.ok());
}

#[test]
fn a_cache_hit_does_not_wait_for_the_writer() {
    let (_d, e) = engine();
    e.create_repo(
        NewRepo {
            name: "px".into(),
            format: "toy".into(),
            kind: Kind::Proxy,
            storage: None,
            settings: json!({"upstream": "https://up.example.org/"}),
        },
        "t",
    )
    .unwrap();
    let row = CacheRow {
        path: "a".into(),
        kind: CacheKind::File,
        sha256: None,
        size: 1,
        content_type: String::new(),
        etag: String::new(),
        last_modified: String::new(),
        fetched: 1,
        used: 1,
        pinned: false,
        name: String::new(),
        version: String::new(),
    };
    e.cache_put("px", &row).unwrap();
    // A second on from the engine's start, so many rows waiting are due.
    std::thread::sleep(Duration::from_millis(1100));
    // A long write (a sync's, a collection's) holds the database.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| {
            e.db()
                .write(|_| {
                    tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(1500));
                    Ok::<_, rusqlite::Error>(())
                })
                .unwrap();
        });
        rx.recv().unwrap();
        let t = std::time::Instant::now();
        e.cache_used("px", "a").unwrap();
        // Nor one whose turn it is to write the others: they wait.
        for i in 0..10_000 {
            e.cache_used("px", &format!("other{i}")).unwrap();
        }
        assert!(
            t.elapsed() < Duration::from_millis(1000),
            "{:?}",
            t.elapsed()
        );
    });
    // Listing by use writes what was used first.
    let rows = e.cache_list("px", "", 10).unwrap();
    assert!(rows[0].used > 1, "{:?}", rows[0]);
}

#[test]
fn errors_name_what_is_taken() {
    let (_d, e) = engine();
    hosted(&e, "r");
    let err = e.format("foo").err().unwrap().to_string();
    assert!(err.contains("toy"), "{err}");
    let err = Kind::parse("mirrored").unwrap_err().to_string();
    assert!(err.contains("hosted") && err.contains("proxy"), "{err}");
    let err = e
        .create_repo(
            NewRepo {
                name: "p".into(),
                format: "other".into(),
                kind: Kind::Proxy,
                storage: None,
                settings: json!({}),
            },
            "t",
        )
        .unwrap_err()
        .to_string();
    assert!(err.ends_with("cannot be of kind proxy: hosted"), "{err}");
    // A group of a format without groups names those that have them.
    let err = e
        .create_repo(new_repo("g", "other", Kind::Group, json!({})), "t")
        .unwrap_err()
        .to_string();
    assert_eq!(err, "other repositories have no groups (yet): toy");
    // A mirror's setting on a hosted repository says so.
    let err = e
        .update_settings("r", &json!({"schedule": "0 * * * *"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("mirror"), "{err}");
    let err = e
        .update_settings("r", &json!({"greting": "hi"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("greeting"), "{err}");
}

/// Whether a server admin set the address last: not at first, as
/// recorded after. The flag and the upstream secret go with their
/// repository.
#[test]
fn schema_addr_trusted_and_upstream_secret_go_with_the_repository() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    assert!(!e.addr_trusted(r.id).unwrap());
    e.set_addr_trusted("px", true).unwrap();
    assert!(e.addr_trusted(r.id).unwrap());
    e.set_addr_trusted("px", false).unwrap();
    assert!(!e.addr_trusted(r.id).unwrap());
    let origin = "https://up.example.org";
    e.set_upstream_secret(r.id, origin, SecretKind::Basic, b"sealed", "admin")
        .unwrap();
    assert_eq!(e.upstream_secrets(r.id).unwrap().len(), 1);
    e.delete_repo("px").unwrap();
    let left: i64 = e
        .db()
        .read(|c| c.query_row("SELECT count(*) FROM upstream_secrets", [], |x| x.get(0)))
        .unwrap();
    assert_eq!(left, 0);
    assert!(matches!(e.addr_trusted(r.id), Err(Error::NotFound(_))));
    assert!(matches!(
        e.set_addr_trusted("px", true),
        Err(Error::NotFound(_))
    ));
    // Nor are they set for the one deleted, or found on one made again
    // under its name.
    let set = e.set_upstream_secret(r.id, origin, SecretKind::Basic, b"sealed", "admin");
    assert!(matches!(set, Err(Error::NotFound(_))), "{set:?}");
    let again = proxy(&e, "px");
    assert_ne!(again.id, r.id);
    assert!(e.upstream_secrets(again.id).unwrap().is_empty());
    assert_eq!(e.sealed_upstream_secret(again.id, origin).unwrap(), None);
}

/// The trust in an address fetched from follows who set it, written
/// with it: a server admin's is trusted, anyone else's is not, and one
/// left as it was (written another way too, or other settings changed)
/// keeps its trust, whoever saves the repository (A24, A24b). A mark
/// sets it whatever changed.
#[test]
fn addr_trust_follows_who_set_the_address() {
    let (_d, e) = engine();
    let trusted = |name: &str| e.addr_trusted(e.repo(name).unwrap().id).unwrap();
    let new = |name: &str, kind, settings| NewRepo {
        name: name.into(),
        format: "toy".into(),
        kind,
        storage: None,
        settings,
    };
    // Made: as the maker is.
    proxy(&e, "px");
    assert!(!trusted("px"), "the engine's own make trusts nothing");
    let up = json!({"upstream": "https://up.example.org/"});
    e.create_repo_as(new("pa", Kind::Proxy, up), "admin", Trust::Admin)
        .unwrap();
    assert!(trusted("pa"));
    let m = json!({"source": "rsync://mirror.example.org/toy/"});
    e.create_repo_as(new("m", Kind::Mirror, m), "admin", Trust::Admin)
        .unwrap();
    assert!(trusted("m"));

    // pa: (patch, who, trusted after).
    let other = json!({"upstream": "https://other.example.org/"});
    for (patch, who, want) in [
        // Left as it was: kept, whoever saves.
        (json!({"metadata_minutes": 5}), Trust::Other, true),
        (
            json!({"upstream": "HTTPS://Up.Example.org:443"}),
            Trust::Other,
            true,
        ),
        // Changed by anyone else: not trusted.
        (other.clone(), Trust::Other, false),
        // A server admin saves other settings, or the same address: no
        // trust given (A24b).
        (json!({"metadata_minutes": 6}), Trust::Admin, false),
        (other.clone(), Trust::Admin, false),
        // A server admin's mark, the address unchanged.
        (json!({}), Trust::Set(true), true),
        // Changed by anyone else again; then by a server admin.
        (
            json!({"upstream": "https://up.example.org/"}),
            Trust::Other,
            false,
        ),
        (other.clone(), Trust::Admin, true),
        (json!({}), Trust::Set(false), false),
    ] {
        e.update_settings_as("pa", &patch, who).unwrap();
        assert_eq!(trusted("pa"), want, "{patch} by {who:?}");
    }
    // A patch refused changes nothing.
    e.update_settings_as("pa", &json!({}), Trust::Set(true))
        .unwrap();
    let bad = json!({"upstream": "ftp://up.example.org/"});
    e.update_settings_as("pa", &bad, Trust::Other).unwrap_err();
    assert!(trusted("pa"));
    // update_settings is anyone else's.
    e.update_settings("pa", &json!({"upstream": "https://up.example.org/"}))
        .unwrap();
    assert!(!trusted("pa"));

    // A mirror's source alike; its other settings are no address.
    e.update_settings("m", &json!({"greeting": "hi"})).unwrap();
    assert!(trusted("m"));
    let other = json!({"source": "mirror.example.org::toy/b"});
    e.update_settings("m", &other).unwrap();
    assert!(!trusted("m"));
    e.update_settings_as("m", &other, Trust::Admin).unwrap();
    assert!(!trusted("m"));
    let back = json!({"source": "rsync://mirror.example.org/toy/"});
    e.update_settings_as("m", &back, Trust::Admin).unwrap();
    assert!(trusted("m"));
}

/// What fetch `seq` of `body` at `path` brings (`Miss`: a 404).
fn answer(path: &str, kind: CacheKind, body: &str, fetched: i64) -> CacheRow {
    let miss = kind == CacheKind::Miss;
    CacheRow {
        path: path.into(),
        kind,
        sha256: (!miss).then(|| Digest::of(body.as_bytes())),
        size: body.len() as u64,
        content_type: "text/plain".into(),
        etag: format!("\"{body}\""),
        last_modified: String::new(),
        fetched,
        used: fetched,
        pinned: false,
        name: "hello".into(),
        version: String::new(),
    }
}

/// The bytes kept at `path` (`None`: a miss), and when they were fetched.
fn kept(e: &Engine, repo: &str, path: &str) -> (Option<Digest>, i64) {
    let r = e.cache_get(repo, path).unwrap().expect("a row");
    (r.sha256, r.fetched)
}

fn sha(body: &str) -> Option<Digest> {
    Some(Digest::of(body.as_bytes()))
}

/// C4: A is sent, then B; whichever lands first, B's answer is kept.
#[test]
fn schema_c4_the_later_sent_answer_wins_whatever_lands_first() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let t = pkgpod_base::now();
    // B lands first; A, abandoned at its cap, lands after.
    let (a, b) = (e.next_seq(), e.next_seq());
    assert!(a < b);
    let (ra, rb) = (
        answer("one", CacheKind::Meta, "acme 1.0.0", t),
        answer("one", CacheKind::Meta, "acme 1.0.1", t + 1),
    );
    assert_eq!(e.cache_commit(r.id, 0, b, &rb, &[]).unwrap(), Commit::Kept);
    assert_eq!(e.cache_commit(r.id, 0, a, &ra, &[]).unwrap(), Commit::Newer);
    assert_eq!(kept(&e, "px", "one"), (sha("acme 1.0.1"), t + 1));
    // A lands first, then B.
    let (a, b) = (e.next_seq(), e.next_seq());
    let (ra, rb) = (
        answer("two", CacheKind::Meta, "acme 1.0.0", t),
        answer("two", CacheKind::Meta, "acme 1.0.1", t + 1),
    );
    assert_eq!(e.cache_commit(r.id, 0, a, &ra, &[]).unwrap(), Commit::Kept);
    assert_eq!(e.cache_commit(r.id, 0, b, &rb, &[]).unwrap(), Commit::Kept);
    assert_eq!(kept(&e, "px", "two"), (sha("acme 1.0.1"), t + 1));
    // Nor does an answer land twice.
    assert_eq!(e.cache_commit(r.id, 0, b, &rb, &[]).unwrap(), Commit::Newer);
}

/// A proxy's row by its id is of its upstream now: one an earlier
/// upstream's fetch kept is none once the upstream changed, and the
/// latest place in order of the rows kept is known.
#[test]
fn schema_rows_of_the_upstream_now() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    assert_eq!(e.cache_last_seq().unwrap(), 0);
    let s = e.next_seq();
    let row = answer("one", CacheKind::Meta, "acme 1.0.0", 100);
    assert_eq!(e.cache_commit(r.id, 0, s, &row, &[]).unwrap(), Commit::Kept);
    let at = |path: &str, repo: i64| {
        let r = e.cache_row(repo, path).unwrap();
        r.map(|r| (r.path, r.sha256, r.fetched))
    };
    assert_eq!(at("one", r.id), Some(("one".into(), row.sha256, 100)));
    assert_eq!(at("two", r.id), None);
    assert_eq!(at("one", r.id + 1), None);
    assert_eq!(e.cache_last_seq().unwrap(), s);
    e.update_settings("px", &json!({"upstream": "https://other.example.org/"}))
        .unwrap();
    assert_eq!(e.upstream_gen(r.id).unwrap(), 1);
    assert_eq!(at("one", r.id), None);
    assert!(e.cache_get("px", "one").unwrap().is_some());
}

/// What a proxy keeps under a prefix is its rows there alone, by path
/// (not a path beside it that shares the prefix's start), of its
/// upstream now; a prefix that is no directory is refused.
#[test]
fn rows_held_under_a_prefix() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    for (path, kind) in [
        ("app/manifests/latest", CacheKind::Meta),
        ("app/manifests/1.0", CacheKind::Meta),
        ("app/manifests/gone", CacheKind::Miss),
        ("app/manifests0", CacheKind::Meta),
        ("app/manifests", CacheKind::Meta),
        ("app/manifestsx/1.0", CacheKind::Meta),
        ("app/blobs/x", CacheKind::File),
    ] {
        let s = e.next_seq();
        let row = answer(path, kind, path, 100);
        assert_eq!(e.cache_commit(r.id, 0, s, &row, &[]).unwrap(), Commit::Kept);
    }
    let got = e.cache_held_under(r.id, "app/manifests/").unwrap();
    let want = vec![
        (
            "app/manifests/1.0".to_string(),
            CacheKind::Meta,
            sha("app/manifests/1.0"),
        ),
        ("app/manifests/gone".to_string(), CacheKind::Miss, None),
        (
            "app/manifests/latest".to_string(),
            CacheKind::Meta,
            sha("app/manifests/latest"),
        ),
    ];
    assert_eq!(got, want);
    assert!(e.cache_held_under(r.id, "app/manifests").is_err());
    e.update_settings("px", &json!({"upstream": "https://other.example.org/"}))
        .unwrap();
    assert!(
        e.cache_held_under(r.id, "app/manifests/")
            .unwrap()
            .is_empty()
    );
}

/// C5: C4 with both answers fetched in one wall-clock second: the
/// order is the fetches', not their times.
#[test]
fn schema_c5_answers_of_one_second_keep_their_order() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let t = pkgpod_base::now();
    for (path, b_first) in [("one", true), ("two", false)] {
        let (a, b) = (e.next_seq(), e.next_seq());
        assert!(a < b && b - a < 1_000_000, "{a} {b}");
        let ra = answer(path, CacheKind::Meta, "acme 1.0.0", t);
        let rb = answer(path, CacheKind::Meta, "acme 1.0.1", t);
        if b_first {
            assert_eq!(e.cache_commit(r.id, 0, b, &rb, &[]).unwrap(), Commit::Kept);
            assert_eq!(e.cache_commit(r.id, 0, a, &ra, &[]).unwrap(), Commit::Newer);
        } else {
            assert_eq!(e.cache_commit(r.id, 0, a, &ra, &[]).unwrap(), Commit::Kept);
            assert_eq!(e.cache_commit(r.id, 0, b, &rb, &[]).unwrap(), Commit::Kept);
        }
        assert_eq!(kept(&e, "px", path), (sha("acme 1.0.1"), t), "{path}");
    }
}

/// C15: a 404 is kept under the same order: sent before a 200 that
/// lands first, it does not replace it; sent after, it does.
#[test]
fn schema_c15_a_miss_keeps_the_order_of_fetches() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let t = pkgpod_base::now();
    let (a, b) = (e.next_seq(), e.next_seq());
    let found = answer("hello-1.0.0.tgz", CacheKind::File, "hello", t);
    let gone = answer("hello-1.0.0.tgz", CacheKind::Miss, "", t);
    assert_eq!(
        e.cache_commit(r.id, 0, b, &found, &[]).unwrap(),
        Commit::Kept
    );
    assert_eq!(
        e.cache_commit(r.id, 0, a, &gone, &[]).unwrap(),
        Commit::Newer
    );
    assert_eq!(kept(&e, "px", "hello-1.0.0.tgz").0, sha("hello"));
    let c = e.next_seq();
    assert_eq!(
        e.cache_commit(r.id, 0, c, &gone, &[]).unwrap(),
        Commit::Kept
    );
    let row = e.cache_get("px", "hello-1.0.0.tgz").unwrap().unwrap();
    assert_eq!((row.kind, row.sha256), (CacheKind::Miss, None));
}

/// C24: a fetch's place is after every row kept, in the process and
/// after a restart with the clock set back an hour.
#[test]
fn schema_c24_seq_stays_monotonic_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine_in(dir.path());
    let r = proxy(&e, "px");
    let mut last = 0;
    for _ in 0..10_000 {
        let s = e.next_seq();
        assert!(s > last, "{s} after {last}");
        last = s;
    }
    // Kept while the clock was an hour ahead of the one now.
    let s = last + 3_600_000_000;
    let row = answer("one", CacheKind::Meta, "acme 1.0.0", pkgpod_base::now());
    assert_eq!(e.cache_commit(r.id, 0, s, &row, &[]).unwrap(), Commit::Kept);
    assert!(e.next_seq() > s);
    drop(e);
    let e = engine_in(dir.path());
    let n = e.next_seq();
    assert!(n > s, "{n} after {s}");
    assert!(e.next_seq() > n);
    let row = answer("one", CacheKind::Meta, "acme 1.0.1", pkgpod_base::now());
    assert_eq!(e.cache_commit(r.id, 0, n, &row, &[]).unwrap(), Commit::Kept);
}

/// C6: a 304 renews only the row it validated, of its upstream, from
/// an earlier fetch.
#[test]
fn schema_c6_a_304_renews_only_the_row_it_validated() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let (s1, s2, s3) = (e.next_seq(), e.next_seq(), e.next_seq());
    let x = answer("m", CacheKind::Meta, "acme 1.0.0", 100);
    let y = answer("m", CacheKind::Meta, "acme 1.0.1", 101);
    assert_eq!(e.cache_commit(r.id, 0, s1, &x, &[]).unwrap(), Commit::Kept);
    // s2 asks whether x changed; s3 brings y first.
    assert_eq!(e.cache_commit(r.id, 0, s3, &y, &[]).unwrap(), Commit::Kept);
    let renew = |seq, v: &CacheRow, at| {
        e.cache_renew(r.id, 0, seq, "m", v.sha256.as_ref(), at)
            .unwrap()
    };
    assert_eq!(renew(s2, &x, 200), Commit::Newer);
    assert_eq!(kept(&e, "px", "m"), (y.sha256, 101));
    // A later 304 for y: fresh again; one for x's bytes never renews y.
    assert_eq!(renew(e.next_seq(), &y, 300), Commit::Kept);
    assert_eq!(kept(&e, "px", "m"), (y.sha256, 300));
    assert_eq!(renew(e.next_seq(), &x, 400), Commit::Newer);
    assert_eq!(kept(&e, "px", "m"), (y.sha256, 300));
    // Nothing there: nothing renewed.
    let none = e.cache_renew(r.id, 0, e.next_seq(), "n", y.sha256.as_ref(), 500);
    assert_eq!(none.unwrap(), Commit::Newer);
}

/// Another upstream raises the generation, and nothing else does: an
/// answer sent before is neither kept nor renews; what is kept stays
/// (the caller forgets it); the new upstream's answers replace it.
#[test]
fn schema_an_answer_from_an_earlier_upstream_is_not_kept() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let gen_of = |e: &Engine| e.upstream_gen(r.id).unwrap();
    assert_eq!(gen_of(&e), 0);
    let (s1, s2) = (e.next_seq(), e.next_seq());
    let old = answer("m", CacheKind::Meta, "acme 1.0.0", 100);
    assert_eq!(
        e.cache_commit(r.id, 0, s2, &old, &[]).unwrap(),
        Commit::Kept
    );
    e.update_settings("px", &json!({"metadata_minutes": 5}))
        .unwrap();
    assert_eq!(gen_of(&e), 0, "the same upstream");
    let s3 = e.next_seq();
    e.update_settings("px", &json!({"upstream": "https://other.example.org/"}))
        .unwrap();
    assert_eq!(gen_of(&e), 1);
    let late = answer("m", CacheKind::Meta, "acme 2.0.0", 200);
    assert_eq!(
        e.cache_commit(r.id, 0, s3, &late, &[]).unwrap(),
        Commit::Stale
    );
    let renewed = e.cache_renew(r.id, 0, s3, "m", old.sha256.as_ref(), 200);
    assert_eq!(renewed.unwrap(), Commit::Stale);
    assert_eq!(kept(&e, "px", "m"), (old.sha256, 100));
    // The new upstream's answer, though its fetch's place is before the
    // old row's (sent before the old one's answer landed).
    let new = answer("m", CacheKind::Meta, "acme 3.0.0", 300);
    assert_eq!(
        e.cache_commit(r.id, 1, s1, &new, &[]).unwrap(),
        Commit::Kept
    );
    assert_eq!(kept(&e, "px", "m"), (new.sha256, 300));
    // Saved again unchanged: the same generation.
    e.update_settings("px", &json!({"upstream": "https://other.example.org/"}))
        .unwrap();
    assert_eq!(gen_of(&e), 1);
    // A deleted repository keeps nothing.
    e.delete_repo("px").unwrap();
    let s = e.next_seq();
    assert_eq!(
        e.cache_commit(r.id, 1, s, &new, &[]).unwrap(),
        Commit::Stale
    );
}

/// C18 in the engine: the rows an answer names by content commit with
/// it or not at all, and never over other bytes.
#[test]
fn schema_rows_named_by_content_commit_with_their_answer() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let (tag, dig) = ("app/manifests/1.0", "app/manifests/sha256-one");
    let one = answer(tag, CacheKind::Meta, "manifest one", 100);
    let one_dig = answer(dig, CacheKind::File, "manifest one", 100);
    let s = e.next_seq();
    let got = e.cache_commit(r.id, 0, s, &one, std::slice::from_ref(&one_dig));
    assert_eq!(got.unwrap(), Commit::Kept);
    assert_eq!(kept(&e, "px", dig).0, sha("manifest one"));
    // Other bytes at the digest's path: neither row is written.
    let two = answer(tag, CacheKind::Meta, "manifest two", 200);
    let wrong = answer(dig, CacheKind::File, "manifest two", 200);
    let s = e.next_seq();
    assert_eq!(
        e.cache_commit(r.id, 0, s, &two, &[wrong]).unwrap(),
        Commit::Newer
    );
    assert_eq!(kept(&e, "px", tag), (sha("manifest one"), 100));
    assert_eq!(kept(&e, "px", dig), (sha("manifest one"), 100));
    // The digest kept by a later fetch, the same bytes: the tag commits,
    // the digest's row stays the later one's.
    let (s1, s2) = (e.next_seq(), e.next_seq());
    let later = answer(dig, CacheKind::File, "manifest one", 300);
    assert_eq!(
        e.cache_commit(r.id, 0, s2, &later, &[]).unwrap(),
        Commit::Kept
    );
    let again = answer(tag, CacheKind::Meta, "manifest one", 250);
    let got = e.cache_commit(r.id, 0, s1, &again, &[one_dig]);
    assert_eq!(got.unwrap(), Commit::Kept);
    assert_eq!(kept(&e, "px", tag), (sha("manifest one"), 250));
    assert_eq!(kept(&e, "px", dig), (sha("manifest one"), 300));
}

/// An exact pin changes the rows named alone, a file or metadata (an
/// OCI tag, which records the pin), never a miss nor another row of the
/// same name and version, as a pin does (a Go module's files); a pinned
/// tag the upstream no longer has stays a tag, which an unpin clears.
#[test]
fn cache_an_exact_pin_changes_the_rows_named_alone() {
    let (_d, e) = engine();
    proxy(&e, "px");
    let mut rows = vec![
        answer("tag", CacheKind::Meta, "hello", 100),
        answer("old", CacheKind::File, "acme", 100),
        answer("new", CacheKind::File, "hello", 100),
        answer("gone", CacheKind::Miss, "", 100),
    ];
    for r in &mut rows {
        (r.name, r.version) = ("app".into(), "1.0.0".into());
        e.cache_put("px", r).unwrap();
    }
    let paths = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let pinned = |e: &Engine| {
        let mut v = e.cache_pinned("px").unwrap();
        v.sort();
        v
    };
    let named = paths(&["tag", "new", "gone"]);
    assert_eq!(e.cache_pin_exact("px", &named, true).unwrap(), 2);
    assert_eq!(pinned(&e), paths(&["new", "tag"]));
    assert_eq!(e.cache_pin_exact("px", &paths(&["tag"]), false).unwrap(), 1);
    assert_eq!(pinned(&e), paths(&["new"]));
    // A pin reaches the files of the same name and version.
    e.cache_pin("px", &paths(&["new"]), true).unwrap();
    assert_eq!(pinned(&e), paths(&["new", "old"]));
    // A pinned tag the upstream no longer has stays, and is unpinned.
    e.cache_pin_exact("px", &paths(&["tag"]), true).unwrap();
    let r = e.repo("px").unwrap();
    let gone = answer("tag", CacheKind::Miss, "", 200);
    let s = e.next_seq();
    assert_eq!(
        e.cache_commit(r.id, 0, s, &gone, &[]).unwrap(),
        Commit::Newer
    );
    assert_eq!(kept(&e, "px", "tag"), (sha("hello"), 100));
    assert_eq!(pinned(&e), paths(&["new", "old", "tag"]));
    assert_eq!(e.cache_pin_exact("px", &paths(&["tag"]), false).unwrap(), 1);
    assert_eq!(pinned(&e), paths(&["new", "old"]));
}

/// D16: a miss never replaces a pinned file or document of the same
/// upstream (the fetch's commit nor a put), which stays as it was; one
/// not pinned, or no longer, it does. A miss is never pinned: one of a
/// new upstream over a pinned row of the one before is not.
#[test]
fn d16_a_miss_never_replaces_a_pinned_row() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let commit = |row: &CacheRow| e.cache_commit(r.id, 0, e.next_seq(), row, &[]).unwrap();
    let row = |path: &str| e.cache_get("px", path).unwrap().unwrap();
    let file = answer("hello.iso", CacheKind::File, "hello", 100);
    let tag = answer("tag", CacheKind::Meta, "acme", 100);
    assert_eq!(commit(&file), Commit::Kept);
    assert_eq!(commit(&tag), Commit::Kept);
    e.cache_pin("px", &["hello.iso".into()], true).unwrap();
    e.cache_pin_exact("px", &["tag".into()], true).unwrap();
    for (path, body) in [("hello.iso", "hello"), ("tag", "acme")] {
        let gone = answer(path, CacheKind::Miss, "", 200);
        assert_eq!(commit(&gone), Commit::Newer, "{path}");
        e.cache_put("px", &gone).unwrap();
        let kept = row(path);
        assert!(kept.pinned && kept.kind != CacheKind::Miss, "{kept:?}");
        assert_eq!((kept.sha256, kept.fetched), (sha(body), 100), "{path}");
    }
    // Unpinned: the miss replaces it.
    e.cache_pin("px", &["hello.iso".into()], false).unwrap();
    let gone = answer("hello.iso", CacheKind::Miss, "", 300);
    assert_eq!(commit(&gone), Commit::Kept);
    assert_eq!(row("hello.iso").kind, CacheKind::Miss);
    // Another upstream: what the one before kept is no pin of its miss.
    e.update_settings("px", &json!({"upstream": "https://other.example.org/"}))
        .unwrap();
    let gone = answer("tag", CacheKind::Miss, "", 400);
    assert_eq!(
        e.cache_commit(r.id, 1, e.next_seq(), &gone, &[]).unwrap(),
        Commit::Kept
    );
    let kept = row("tag");
    assert_eq!((kept.kind, kept.pinned), (CacheKind::Miss, false));
}

/// Until the fetch coordinator keeps rows, a put is the latest fetch,
/// under the upstream now; a pin stays through either.
#[test]
fn schema_a_put_is_the_latest_fetch() {
    let (_d, e) = engine();
    let r = proxy(&e, "px");
    let gens = |e: &Engine| -> Vec<i64> {
        e.db()
            .read(|c| {
                c.prepare("SELECT gen FROM cache ORDER BY path")?
                    .query_map([], |x| x.get(0))?
                    .collect::<rusqlite::Result<Vec<i64>>>()
            })
            .unwrap()
    };
    let s = e.next_seq();
    e.cache_put("px", &answer("a", CacheKind::File, "hello", 100))
        .unwrap();
    e.cache_pin("px", &["a".into()], true).unwrap();
    let late = answer("a", CacheKind::File, "acme", 200);
    assert_eq!(
        e.cache_commit(r.id, 0, s, &late, &[]).unwrap(),
        Commit::Newer
    );
    let s = e.next_seq();
    assert_eq!(
        e.cache_commit(r.id, 0, s, &late, &[]).unwrap(),
        Commit::Kept
    );
    assert!(e.cache_get("px", "a").unwrap().unwrap().pinned);
    e.update_settings("px", &json!({"upstream": "https://other.example.org/"}))
        .unwrap();
    e.cache_put("px", &answer("b", CacheKind::Meta, "acme", 300))
        .unwrap();
    assert_eq!(gens(&e), [0, 1]);
}

/// Toy hosted repositories h and h2, mirror m, proxy px, group g0 and a
/// hosted repository o of another format.
fn group_engine() -> (tempfile::TempDir, Engine) {
    let (d, e) = engine();
    hosted(&e, "h");
    hosted(&e, "h2");
    let m = new_repo("m", "toy", Kind::Mirror, json!({}));
    e.create_repo(m, "test").unwrap();
    proxy(&e, "px");
    group(&e, "g0", &["h"]).unwrap();
    let o = new_repo("o", "other", Kind::Hosted, json!({}));
    e.create_repo(o, "test").unwrap();
    (d, e)
}

/// A group lists no member that is itself, not there, of another format
/// or a group, when it is made and when a change adds it; the group is
/// not made, or keeps its members.
#[test]
fn group_check_refuses_what_a_group_cannot_list() {
    let (_d, e) = group_engine();
    let refused = [
        ("g", "g cannot be its own member"),
        ("nosuch", "no repository nosuch"),
        ("o", "o is of format other, not toy"),
        ("g0", "g0 is a group: groups are not members"),
    ];
    for (m, want) in refused {
        let err = group(&e, "g", &["h", m]).unwrap_err();
        assert_eq!(err.to_string(), want, "{m}");
        assert!(e.repo("g").is_err(), "{m}");
    }
    let err = group(&e, "g", &["nosuch"]).unwrap_err();
    assert!(matches!(err, Error::NotFound(_)), "{err:?}");
    group(&e, "g", &["h"]).unwrap();
    for (m, want) in refused {
        let err = e
            .update_settings("g", &json!({"members": ["h", m]}))
            .unwrap_err();
        assert_eq!(err.to_string(), want, "{m}");
    }
    assert_eq!(members(&e, "g"), ["h"]);
}

/// No proxy comes before a hosted or mirror member: such a list is
/// refused, naming both, at create and at a change, not reordered. A
/// proxy after them, or before another proxy, is listed as given.
#[test]
fn group_check_refuses_a_proxy_before_a_hosted_or_mirror_member() {
    let (_d, e) = group_engine();
    proxy(&e, "px2");
    let err = group(&e, "g", &["px", "h"]).unwrap_err().to_string();
    let want = "px is a proxy, listed before hosted repository h: \
                list proxies after hosted and mirror members";
    assert_eq!(err, want);
    let err = group(&e, "g", &["h", "px", "m"]).unwrap_err().to_string();
    assert!(err.contains("before mirror repository m"), "{err}");
    assert!(e.repo("g").is_err());
    group(&e, "g", &["h", "m", "px2", "px"]).unwrap();
    for bad in [json!(["px", "h", "m"]), json!(["h", "px", "m", "px2"])] {
        let err = e.update_settings("g", &json!({ "members": bad }));
        assert!(err.unwrap_err().to_string().contains("is a proxy"), "{bad}");
    }
    assert_eq!(members(&e, "g"), ["h", "m", "px2", "px"]);
    e.update_settings("g", &json!({"members": ["m", "h", "px", "px2"]}))
        .unwrap();
    assert_eq!(members(&e, "g"), ["m", "h", "px", "px2"]);
}

/// A list taken in from a dump is taken as the group reads it: a member
/// not there and a proxy before a hosted member are kept, the rest is
/// refused as at create. A change that keeps them so is not refused for
/// them (another setting, a member taken out, as a deleted one leaves,
/// the others moved), one that puts a hosted member after the proxy
/// that was not there is.
#[test]
fn group_check_takes_an_imported_list_as_it_is_read() {
    let (_d, e) = group_engine();
    let imported = |name: &str, ms: &[&str]| {
        let n = new_repo(name, "toy", Kind::Group, json!({ "members": ms }));
        e.create_repo_imported(n, "import").map(|_| ())
    };
    for (m, want) in [
        ("gi", "gi cannot be its own member"),
        ("o", "o is of format other, not toy"),
        ("g0", "g0 is a group: groups are not members"),
    ] {
        let err = imported("gi", &["px", "h", m]).unwrap_err();
        assert_eq!(err.to_string(), want, "{m}");
    }
    imported("gi", &["px", "gone", "h", "m"]).unwrap();
    assert_eq!(members(&e, "gi"), ["px", "gone", "h", "m"]);
    let g = e.repo("gi").unwrap();
    let read: Vec<String> = pkgpod_engine::read_members(&g, |m, _| e.repo(m).ok(), |r| r)
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(read, ["h", "m", "px"]);
    e.update_settings("gi", &json!({"description": "kept"}))
        .unwrap();
    e.update_settings("gi", &json!({"members": ["px", "h", "m"]}))
        .unwrap();
    assert_eq!(members(&e, "gi"), ["px", "h", "m"]);
    e.update_settings("gi", &json!({"members": ["m", "px", "h"]}))
        .unwrap();
    for bad in [json!(["m", "px", "h", "h2"]), json!(["px", "h2", "m", "h"])] {
        let err = e.update_settings("gi", &json!({ "members": bad }));
        let err = err.unwrap_err().to_string();
        assert!(err.contains("before hosted repository h2"), "{bad}: {err}");
    }
    assert_eq!(members(&e, "gi"), ["m", "px", "h"]);
    // Added again, a member not there is refused.
    let err = e.update_settings("gi", &json!({"members": ["h", "m", "px", "gone"]}));
    assert_eq!(err.unwrap_err().to_string(), "no repository gone");
    e.update_settings("gi", &json!({"members": ["h", "m", "px"]}))
        .unwrap();
    // A group of a format without groups is refused as it is made.
    let n = new_repo("og", "other", Kind::Group, json!({"members": ["o"]}));
    let err = e.create_repo_imported(n, "import").unwrap_err().to_string();
    assert_eq!(err, "other repositories have no groups (yet): toy");
}

/// A hosted member is pinned at one of its labels (`h@stable`): one
/// hosted, with that label, listed once, at create and at a change. The
/// label is not removed while a group pins it (409, naming the groups);
/// moved, it stays pinned. A member pinned or let go of its pin is not
/// taken out (it leaves no names with the group); deleted, it leaves
/// the group as any member does. It is no deploy member. A list taken
/// in from a dump with a label not there is read without that member.
#[test]
fn group_check_pins_a_hosted_member_at_its_label() {
    let (_d, e) = group_engine();
    upload(&e, "h", "a/hello_1.0", "hello");
    e.label("h", "stable", None, "", false, "t").unwrap();
    e.label("h2", "stable", None, "", false, "t").unwrap();
    for (ms, want) in [
        (&["h@nosuch"][..], "h has no label nosuch"),
        (&["h@v12"], "label \"v12\" looks like a version number"),
        (
            &["h@"],
            "label \"\": use letters, digits, '.', '_', '-' and '+', starting with a letter or digit",
        ),
        (
            &["m@stable"],
            "m@stable: m is a mirror that keeps no versions: only a hosted member, or a mirror with versions=true, is pinned at a label",
        ),
        (
            &["h", "px@stable"],
            "px@stable: px is a proxy repository: only a hosted member, or a mirror with versions=true, is pinned at a label",
        ),
        (&["nosuch@stable"], "no repository nosuch"),
        (&["g@stable"], "g cannot be its own member"),
        (
            &["h", "h@stable"],
            "h is listed more than once: list a repository once, pinned at a label or not",
        ),
    ] {
        let err = group(&e, "g", ms).unwrap_err().to_string();
        assert_eq!(err, want, "{ms:?}");
        assert!(e.repo("g").is_err(), "{ms:?}");
    }
    group(&e, "g", &["h@stable", "h2", "px"]).unwrap();
    group(&e, "g2", &["h@stable"]).unwrap();
    let err = e.unlabel("h", "stable").unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    let want =
        "label stable of h is pinned by groups g, g2: take h@stable out of their members first";
    assert_eq!(err.to_string(), want);
    // To a caller who may not read some of them: those counted, not
    // named; the label stays.
    for (sees, by) in [
        ("g", "group g and 1 other group"),
        ("", "2 groups"),
        ("g g2", "groups g, g2"),
    ] {
        let seen = |g: &str| sees.split(' ').any(|s| s == g);
        let err = e.unlabel_shown("h", "stable", &seen).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
        let want = format!(
            "label stable of h is pinned by {by}: take h@stable out of their members first"
        );
        assert_eq!(err.to_string(), want);
    }
    assert_eq!(e.resolve("h", "stable").unwrap().seq, 2);
    e.update_settings("g2", &json!({"members": ["h"]})).unwrap();
    let err = e.unlabel_shown("h", "stable", &|_| false).unwrap_err();
    let want = "label stable of h is pinned by 1 group: take h@stable out of its members first";
    assert_eq!(err.to_string(), want);
    let err = e.unlabel("h", "stable").unwrap_err().to_string();
    let want = "label stable of h is pinned by group g: take h@stable out of its members first";
    assert_eq!(err, want);
    // Moved, the pin holds; another repository's label of that name
    // is its own.
    upload(&e, "h", "a/hello_2.0", "hello 2");
    e.label("h", "stable", None, "", true, "t").unwrap();
    e.unlabel("h2", "stable").unwrap();
    // Pinned, moved to another label or let go of: still a member, so
    // the group keeps none of its names as one taken out.
    e.label("h", "old", Some(2), "", false, "t").unwrap();
    for ms in [&["h@old", "px"][..], &["h", "px"], &["h@stable", "px"]] {
        e.update_settings("g2", &json!({ "members": ms })).unwrap();
        assert_eq!(members(&e, "g2"), ms);
    }
    assert!(held(&e, "g2").is_empty());
    let err = e
        .update_settings("g2", &json!({"members": ["h@stable", "h@old"]}))
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("h is listed more than once"), "{err}");
    // No deploy member: what is published through the group would not
    // be what it answers.
    let err = group_deploying(&e, "gd", &["h@stable"], "h")
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("deploy: h is pinned at its label stable: "),
        "{err}"
    );
    group_deploying(&e, "gd", &["h"], "h").unwrap();
    let err = e
        .update_settings("gd", &json!({"members": ["h@stable"]}))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("deploy: h is pinned at its label stable: "),
        "{err}"
    );
    e.update_settings("gd", &json!({"members": ["h@stable"], "deploy": ""}))
        .unwrap();
    // Read as listed, by its name and label.
    let g = e.repo("g").unwrap();
    let read: Vec<(String, Option<String>)> = pkgpod_engine::read_members(
        &g,
        |m, l| Some((e.repo(m).ok()?, l.map(String::from))),
        |(r, _)| r,
    )
    .into_iter()
    .map(|(r, l)| (r.name, l))
    .collect();
    let want = [("h", Some("stable")), ("h2", None), ("px", None)]
        .map(|(m, l)| (m.to_string(), l.map(String::from)));
    assert_eq!(read, want);
    // A dump's label not there: read without it.
    let n = new_repo(
        "gi",
        "toy",
        Kind::Group,
        json!({"members": ["h@gone", "h2"]}),
    );
    e.create_repo_imported(n, "import").unwrap();
    assert_eq!(members(&e, "gi"), ["h@gone", "h2"]);
    let n = new_repo("gm", "toy", Kind::Group, json!({"members": ["m@stable"]}));
    let err = e.create_repo_imported(n, "import").unwrap_err().to_string();
    assert!(
        err.contains("m is a mirror that keeps no versions"),
        "{err}"
    );
    // Deleted, it leaves every group, pinned or not.
    let left: Vec<String> = e
        .delete_repo("h")
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(left, ["g0", "g", "g2", "gd", "gi"]);
    assert_eq!(members(&e, "g"), ["h2", "px"]);
    assert!(members(&e, "gd").is_empty());
}

/// The names rows of repository `repo`: (name, first, origin), by name.
fn names(e: &Engine, repo: &str) -> Vec<(String, i64, String)> {
    let id = e.repo(repo).unwrap().id;
    e.db()
        .read(|c| {
            c.prepare("SELECT name, first, origin FROM names WHERE repo = ?1 ORDER BY name")?
                .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap()
}

/// Its names alone.
fn held(e: &Engine, repo: &str) -> Vec<String> {
    names(e, repo).into_iter().map(|n| n.0).collect()
}

/// Every name a hosted repository's versions hold is recorded, by the
/// format's key of it (`Foo` and `foo` one), from the first version that
/// holds it on: a package removed, and a rollback to before it was
/// there, leave it recorded, its first time kept. A name held again is
/// not recorded again. A proxy and a mirror record none.
#[test]
fn names_a_hosted_repository_keeps_every_name_it_held() {
    let (_d, e) = engine();
    hosted(&e, "h");
    assert!(held(&e, "h").is_empty());
    upload(&e, "h", "a/Foo_1.0", "foo 1");
    upload(&e, "h", "a/bar_1.0", "bar 1");
    let first = names(&e, "h");
    assert_eq!(held(&e, "h"), ["bar", "foo"]);
    assert!(first.iter().all(|n| n.1 > 0 && n.2.is_empty()), "{first:?}");
    // Removed, the name stays held.
    let plan = e.plan_remove("h", &["a/Foo_1.0".into()], "test").unwrap();
    e.apply(&plan, "test").unwrap();
    assert!(e.catalog_rows("h").unwrap().iter().all(|c| c.name != "Foo"));
    assert_eq!(names(&e, "h"), first);
    // Back to before either was there, then foo again, as another
    // spelling: the same name, its first time as it was.
    let plan = e.plan_rollback("h", 1, "test").unwrap();
    e.apply(&plan, "test").unwrap();
    assert!(e.catalog_rows("h").unwrap().is_empty());
    upload(&e, "h", "b/foo_2.0", "foo 2");
    assert_eq!(names(&e, "h"), first);
    // A proxy and a mirror hold none.
    proxy(&e, "px");
    let m = new_repo("m", "toy", Kind::Mirror, json!({}));
    e.create_repo(m, "test").unwrap();
    assert!(held(&e, "px").is_empty() && held(&e, "m").is_empty());
}

/// A member a change of a group's settings takes out leaves the names
/// it held with the group: copied under the group's id, `origin` its
/// name, its first time kept, in the change. One taken out with
/// Leave::Release leaves none, nor does a member that held none (a
/// proxy). A name the group holds already keeps the row it has; the
/// member keeps its own.
#[test]
fn names_a_member_taken_out_leaves_its_names_with_the_group() {
    let (_d, e) = group_engine();
    upload(&e, "h", "a/hello_1.0", "hello");
    upload(&e, "h2", "a/acme_1.0", "acme");
    upload(&e, "h2", "a/Hello_2.0", "hello 2");
    group(&e, "g", &["h", "h2", "px"]).unwrap();
    assert!(held(&e, "g").is_empty());
    let of_h = names(&e, "h");
    e.update_settings("g", &json!({"members": ["h2", "px"]}))
        .unwrap();
    assert_eq!(members(&e, "g"), ["h2", "px"]);
    assert_eq!(
        names(&e, "g"),
        [("hello".to_string(), of_h[0].1, "h".to_string())]
    );
    assert_eq!(names(&e, "h"), of_h);
    // Released: h2's names stay h2's alone; the proxy held none.
    e.update_settings_leaving(
        "g",
        &json!({"members": []}),
        Trust::Other,
        pkgpod_engine::Leave::Release,
    )
    .unwrap();
    assert!(members(&e, "g").is_empty());
    assert_eq!(held(&e, "g"), ["hello"]);
    // h2 added and taken out again: its acme comes, its hello is the
    // group's already (from h).
    e.update_settings("g", &json!({"members": ["h2"]})).unwrap();
    e.update_settings("g", &json!({"members": []})).unwrap();
    assert_eq!(
        names(&e, "g")
            .into_iter()
            .map(|n| (n.0, n.2))
            .collect::<Vec<_>>(),
        [("acme".into(), "h2".into()), ("hello".into(), "h".into())]
    );
    // Another setting changed, or members moved, takes out none.
    e.update_settings("g0", &json!({"members": ["h"], "description": "hi"}))
        .unwrap();
    assert!(held(&e, "g0").is_empty());
}

/// A deleted repository leaves every group that lists it in its delete,
/// each group keeping the names it held, and the groups it left are
/// returned; with Leave::Release they keep none. What the group holds
/// goes with the group. A name no repository has, which a group taken
/// in from a dump may list, leaves the groups that list it too.
#[test]
fn names_a_deleted_member_leaves_its_names_with_each_group() {
    let (_d, e) = group_engine();
    upload(&e, "h", "a/hello_1.0", "hello");
    upload(&e, "h2", "a/acme_1.0", "acme");
    group(&e, "g1", &["h", "h2", "px"]).unwrap();
    group(&e, "g2", &["h2", "h"]).unwrap();
    let left: Vec<String> = e
        .delete_repo("h")
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(left, ["g0", "g1", "g2"]);
    assert!(e.repo("h").is_err());
    assert!(members(&e, "g0").is_empty());
    assert_eq!(members(&e, "g1"), ["h2", "px"]);
    assert_eq!(members(&e, "g2"), ["h2"]);
    for g in ["g0", "g1", "g2"] {
        let n = names(&e, g);
        assert_eq!(n.len(), 1, "{g}: {n:?}");
        assert_eq!((n[0].0.as_str(), n[0].2.as_str()), ("hello", "h"), "{g}");
    }
    let left = e
        .delete_repo_leaving("h2", pkgpod_engine::Leave::Release)
        .unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
    assert_eq!(members(&e, "g1"), ["px"]);
    assert_eq!(held(&e, "g1"), ["hello"]);
    // Deleted, a group's names go with it.
    let id = e.repo("g1").unwrap().id;
    e.delete_repo("g1").unwrap();
    let rows: i64 = e
        .db()
        .read(|c| {
            c.query_row("SELECT count(*) FROM names WHERE repo = ?1", [id], |r| {
                r.get(0)
            })
        })
        .unwrap();
    assert_eq!(rows, 0);
    // A name no repository has leaves a group taken in with it.
    let n = new_repo("gi", "toy", Kind::Group, json!({"members": ["gone", "px"]}));
    e.create_repo_imported(n, "import").unwrap();
    let left = e.leave_groups("gone", pkgpod_engine::Leave::Keep).unwrap();
    assert_eq!(
        left.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(),
        ["gi"]
    );
    assert_eq!(members(&e, "gi"), ["px"]);
    assert!(held(&e, "gi").is_empty());
    assert!(
        e.leave_groups("gone", pkgpod_engine::Leave::Keep)
            .unwrap()
            .is_empty()
    );
}

/// A group holds a name one of its hosted members has held, or a
/// member that left it held: asked by the group's id and its hosted
/// members', by any of several keys.
#[test]
fn choose_held_reads_the_names_of_a_group_and_its_hosted_members() {
    let (_d, e) = group_engine();
    upload(&e, "h", "a/hello_1.0", "hello");
    upload(&e, "h2", "a/acme_1.0", "acme");
    group(&e, "g", &["h", "h2", "px"]).unwrap();
    let id = |r: &str| e.repo(r).unwrap().id;
    let keys = |k: &[&str]| k.iter().map(|k| k.to_string()).collect::<Vec<_>>();
    let (g, h, h2) = (id("g"), id("h"), id("h2"));
    assert!(e.held(&[g, h, h2], &keys(&["hello"])).unwrap());
    assert!(e.held(&[g, h, h2], &keys(&["nothere", "acme"])).unwrap());
    assert!(!e.held(&[g, h], &keys(&["acme"])).unwrap());
    assert!(!e.held(&[g, h, h2], &keys(&["nothere"])).unwrap());
    assert!(!e.held(&[], &keys(&["hello"])).unwrap());
    assert!(!e.held(&[g, h], &[]).unwrap());
    // h2 taken out: the group holds its acme.
    e.update_settings("g", &json!({"members": ["h", "px"]}))
        .unwrap();
    assert!(e.held(&[g, h], &keys(&["acme"])).unwrap());
}

/// A group's `reserve` and `block` and a proxy's `include` and
/// `exclude` take names and prefixes ending in `*`, a group's `release`
/// exact names: anything else is refused where the settings are set,
/// at create and at a change, naming the setting and the item.
#[test]
fn choose_name_patterns_are_checked_where_they_are_set() {
    let (_d, e) = group_engine();
    let ok = json!({
        "members": ["h", "px"], "reserve": "@acme/* com.acme:*",
        "block": ["evil", "bad*"], "release": ["@acme/open"],
    });
    let n = new_repo("gp", "toy", Kind::Group, ok);
    let g = e.create_repo(n, "test").unwrap();
    assert_eq!(g.setting_list("reserve"), ["@acme/*", "com.acme:*"]);
    assert_eq!(g.setting_list("block"), ["evil", "bad*"]);
    assert_eq!(g.setting_list("release"), ["@acme/open"]);
    for (patch, why) in [
        (
            json!({"block": ["a*b"]}),
            r#"setting block: "a*b": a * only at the end, after a prefix"#,
        ),
        (
            json!({"reserve": ["**"]}),
            r#"setting reserve: "**": a * only at the end, after a prefix"#,
        ),
        (
            json!({"release": "hello@acme/*"}),
            r#"setting release: "hello@acme/*": exact names only, no *"#,
        ),
        (
            json!({"block": [""]}),
            r#"setting block: "": a name has no blanks"#,
        ),
        (
            json!({"reserve": ["a b"]}),
            r#"setting reserve: "a b": a name has no blanks"#,
        ),
    ] {
        let err = e.update_settings("gp", &patch).unwrap_err().to_string();
        assert_eq!(err, why, "{patch}");
        let mut s = json!({"members": ["h"]});
        s.as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        let err = e
            .create_repo(new_repo("gq", "toy", Kind::Group, s), "test")
            .unwrap_err()
            .to_string();
        assert_eq!(err, why, "create {patch}");
    }
    e.update_settings("px", &json!({"include": "@vendor/*", "exclude": "x*"}))
        .unwrap();
    let err = e
        .update_settings("px", &json!({"include": ["*@vendor"]}))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        r#"setting include: "*@vendor": a * only at the end, after a prefix"#
    );
    let err = e
        .update_settings("px", &json!({"exclude": ["a*b*"]}))
        .unwrap_err();
    assert!(err.to_string().starts_with("setting exclude:"), "{err}");
    // A hosted repository has none of them.
    let err = e
        .update_settings("h", &json!({"reserve": ["x"]}))
        .unwrap_err();
    assert!(
        err.to_string().starts_with("unknown setting \"reserve\""),
        "{err}"
    );
}

/// Toy group `name` listing `members`, its deploy member `deploy`.
fn group_deploying(
    e: &Engine,
    name: &str,
    members: &[&str],
    deploy: &str,
) -> pkgpod_engine::Result<()> {
    let s = json!({ "members": members, "deploy": deploy });
    e.create_repo(new_repo(name, "toy", Kind::Group, s), "test")
        .map(|_| ())
}

/// The name of group `g`'s deploy member, as it reads it.
fn deploy_of(e: &Engine, g: &str) -> Option<String> {
    e.deploy_of(&e.repo(g).unwrap()).map(|r| r.name)
}

/// A group's deploy member is its first member and hosted, at create
/// and at a change; a member taken out, by a change of the list or
/// deleted, takes the group's writes no more, the setting emptied with
/// the change; a change that keeps it but not first is refused. A group
/// taken in from a dump is not refused for one that is not so: it has
/// none.
#[test]
fn deploy_member_is_the_group_s_first_and_hosted() {
    let (_d, e) = group_engine();
    group_deploying(&e, "g", &["h", "h2", "px"], "h").unwrap();
    assert_eq!(deploy_of(&e, "g").as_deref(), Some("h"));
    for (ms, d, want) in [
        (
            &["h", "h2"][..],
            "h2",
            "deploy: h2 is not the group's first member: list it first, so that what is published through the group is what the group answers",
        ),
        (
            &["m", "h"][..],
            "m",
            "deploy: m is a toy mirror repository: publishes through the group go to a hosted toy one",
        ),
        (
            &["h"][..],
            "nosuch",
            "deploy: nosuch is not the group's first member: list it first, so that what is published through the group is what the group answers",
        ),
    ] {
        let err = group_deploying(&e, "gx", ms, d).unwrap_err().to_string();
        assert_eq!(err, want, "{ms:?} {d}");
        assert!(e.repo("gx").is_err());
    }
    let err = e
        .update_settings("g", &json!({"members": ["h2", "h", "px"]}))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("deploy: h is not the group's first member"),
        "{err}"
    );
    // Taken out: no deploy member, and none set.
    e.update_settings("g", &json!({"members": ["h2", "px"]}))
        .unwrap();
    assert_eq!(deploy_of(&e, "g"), None);
    assert_eq!(e.repo("g").unwrap().settings["deploy"], "");
    e.update_settings("g", &json!({"deploy": "h2"})).unwrap();
    assert_eq!(deploy_of(&e, "g").as_deref(), Some("h2"));
    // Deleted: the same.
    e.delete_repo("h2").unwrap();
    let g = e.repo("g").unwrap();
    assert_eq!(
        (g.setting_list("members"), g.settings["deploy"].as_str()),
        (vec!["px".to_string()], Some(""))
    );
    // Taken in from a dump as it is, and read as none.
    let n = new_repo(
        "gi",
        "toy",
        Kind::Group,
        json!({"members": ["px", "h"], "deploy": "h"}),
    );
    e.create_repo_imported(n, "import").unwrap();
    assert_eq!(deploy_of(&e, "gi"), None);
    assert_eq!(e.repo("gi").unwrap().settings["deploy"], "h");
    // A change that keeps it and the first member is not refused for
    // it; one that moves the first member is checked.
    e.update_settings("gi", &json!({"description": "kept"}))
        .unwrap();
    assert_eq!(e.repo("gi").unwrap().settings["deploy"], "h");
    let err = e
        .update_settings("gi", &json!({"members": ["m", "px", "h"]}))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("deploy: h is not the group's first member"),
        "{err}"
    );
    e.update_settings("gi", &json!({"members": ["h", "m", "px"]}))
        .unwrap();
    assert_eq!(deploy_of(&e, "gi").as_deref(), Some("h"));
}

/// A write made through group g to its deploy member d takes no name
/// new to d that g has from another member: one another hosted member
/// has held, or a proxy member keeps other than as a miss (its row
/// read by the format's key, `Bar-X` as `bar-x`), by the format's key
/// of it (`FOO` as `foo`); refused, it leaves d as it was, and again.
/// What g lets through (its reserve or release), what d has held, and
/// any name written to d itself, not through g, are not refused; nor
/// is a name no member has. Once g deploys elsewhere, a write through
/// it to d is refused.
#[test]
fn deploy_guard_takes_no_name_the_group_has_from_another_member() {
    let (_d, e) = engine();
    hosted(&e, "d");
    hosted(&e, "h");
    proxy(&e, "px");
    group_deploying(&e, "g", &["d", "h", "px"], "d").unwrap();
    upload(&e, "h", "a/foo_1.0", "foo");
    upload(&e, "h", "a/rel_1.0", "rel");
    for (path, kind, name) in [
        ("bar", CacheKind::File, "Bar-X"),
        ("baz", CacheKind::Miss, "baz"),
    ] {
        let mut row = answer(path, kind, name, 1);
        row.name = name.into();
        e.cache_put("px", &row).unwrap();
    }
    let g = e.repo("g").unwrap();
    // As g's release lets through.
    let lets = |g: &pkgpod_engine::RepoInfo, k: &str| g.setting_str("description") == k;
    let via = pkgpod_engine::Via {
        group: &g,
        lets: &lets,
    };
    let put = |path: &str, via: Option<&pkgpod_engine::Via>| {
        let d = e.repo("d").unwrap();
        let (sha256, size) = d.store().put_bytes(path.as_bytes()).unwrap();
        e.change_via(&d, "test", via, None, |_, ed| {
            ed.put(path, Entry::blob(sha256, size, Value::Null))?;
            Ok(format!("added {path}"))
        })
    };
    let at = |e: &Engine| e.repo("d").unwrap().current;
    let before = at(&e);
    for path in ["a/FOO_2.0", "a/FOO_2.0", "a/bar-x_1.0"] {
        let err = put(path, Some(&via)).unwrap_err();
        let Error::Conflict(m) = &err else {
            panic!("{path}: {err:?}");
        };
        let name = path[2..].split('_').next().unwrap();
        let want = format!(
            "{name}: group g has this name from another of its members, so a publish through g does not take it; g lets one through where it reserves or releases the name (its reserve and release settings)"
        );
        assert_eq!(m, &want, "{path}");
        assert_eq!(at(&e), before, "{path}");
        assert_eq!(held(&e, "d"), Vec::<String>::new(), "{path}");
    }
    // A miss, and a name no member has.
    put("a/baz_1.0", Some(&via)).unwrap();
    put("a/new_1.0", Some(&via)).unwrap();
    // What g lets through.
    e.update_settings("g", &json!({"description": "rel"}))
        .unwrap();
    put("a/rel_1.0", Some(&via)).unwrap();
    // Written to d itself, then held there.
    put("a/foo_2.0", None).unwrap();
    put("a/foo_3.0", Some(&via)).unwrap();
    assert_eq!(held(&e, "d"), ["baz", "foo", "new", "rel"]);
    // g deploys to d no more.
    e.update_settings("g", &json!({"deploy": ""})).unwrap();
    let err = put("a/new_2.0", Some(&via)).unwrap_err().to_string();
    assert_eq!(err, "g no longer publishes to d: send it again");
}

/// Makes every tree object, and every blob in `store`, older than any
/// grace period: what a collection does not mark goes.
fn gc_age(e: &Engine, store: &pkgpod_base::store::Store) {
    e.db()
        .write(|tx| tx.execute("UPDATE objects SET created = 0", []))
        .unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(7 * 24 * 3600);
    for (d, _) in store.list().unwrap() {
        std::fs::File::options()
            .append(true)
            .open(store.path(&d))
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
}

/// Commits while a collection with no grace period runs, after it
/// listed what is old and before a round removes it: what they name
/// stays, kept by the versions marked again under the lock (its time
/// keeps nothing). A rollback brings back the trees of a version
/// retention let go; an upload names an old blob that nothing named,
/// without storing it again.
#[test]
fn gc_commits_during_a_collection_keep_what_they_name() {
    let (_d, e) = engine();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "r", "f/a_1", "two");
    let v2 = e.version("r", 2).unwrap();
    let plan = e.plan_rollback("r", 2, "t").unwrap();
    e.update_settings("r", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    let r = e.repo("r").unwrap();
    let store = r.store();
    let (three, size) = store.put_bytes(b"three").unwrap();
    gc_age(&e, &store);
    let (mut rolled_back, mut named) = (false, false);
    e.gc_with(Duration::ZERO, false, &mut |round| {
        if !rolled_back && round.contains(&v2.root) {
            e.apply(&plan, "t").unwrap();
            rolled_back = true;
        }
        if !named && round.contains(&three) {
            let up = Upload {
                sha256: three,
                size,
                filename: None,
            };
            e.upload(&r, &up, &json!({"path": "f/c_1"}), "t").unwrap();
            named = true;
        }
    })
    .unwrap();
    assert!(rolled_back && named, "not listed for removal");
    let cold = pkgpod_engine::Objects::new(e.db().clone());
    let vs = e.versions("r").unwrap();
    assert_eq!(vs[0].seq, 5);
    let files: Vec<String> = cold
        .walk(&vs[0].root, "")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(files, ["f/a_1", "f/c_1"]);
    for v in &vs {
        cold.walk(&v.served(), "").unwrap();
    }
    for b in ["one", "three"] {
        assert!(store.has(&Digest::of(b.as_bytes())), "{b} went");
    }
}

/// A proxy's fetch during a collection with no grace period stores an
/// old blob again and keeps a row naming it, after the collection read
/// the cache's rows (a cache commit takes no lock): the blob stays,
/// kept by its time, which storing it again set.
#[test]
fn gc_a_cache_commit_during_the_sweep_keeps_its_blob() {
    let (_d, e) = engine();
    let p = proxy(&e, "px");
    let store = p.store();
    let (cached, _) = store.put_bytes(b"acme 1.0.0").unwrap();
    gc_age(&e, &store);
    let mut fetched = false;
    e.gc_with(Duration::ZERO, false, &mut |round| {
        if !fetched && round.contains(&cached) {
            store.put_bytes(b"acme 1.0.0").unwrap();
            let row = answer("acme/1.0.0", CacheKind::File, "acme 1.0.0", 1);
            let c = e.cache_commit(p.id, 0, e.next_seq(), &row, &[]).unwrap();
            assert_eq!(c, Commit::Kept);
            fetched = true;
        }
    })
    .unwrap();
    assert!(fetched, "not listed for removal");
    assert!(store.has(&cached), "the cached blob went");
    assert_eq!(kept(&e, "px", "acme/1.0.0").0, Some(cached));
}

/// A collection asked for while another removes (the daily one and
/// one asked for) waits for it to end, then runs; a dry run, which
/// removes nothing, does not wait.
#[test]
fn gc_a_collection_waits_for_the_one_running() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (_d, e) = engine();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "r", "f/a_1", "two");
    e.update_settings("r", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    gc_age(&e, &e.repo("r").unwrap().store());
    let done = AtomicBool::new(false);
    std::thread::scope(|sc| {
        let mut second = None;
        e.gc_with(Duration::ZERO, false, &mut |_| {
            if second.is_some() {
                return;
            }
            second = Some(sc.spawn(|| {
                let r = e.gc(Duration::ZERO, false);
                done.store(true, Ordering::SeqCst);
                r
            }));
            let dry = sc.spawn(|| e.gc(Duration::ZERO, true));
            let t = std::time::Instant::now();
            while !dry.is_finished() {
                assert!(t.elapsed() < Duration::from_secs(20), "the dry run waits");
                std::thread::sleep(Duration::from_millis(10));
            }
            dry.join().unwrap().unwrap();
            // Time enough for it to run, were it not to wait.
            std::thread::sleep(Duration::from_millis(300));
            assert!(!done.load(Ordering::SeqCst), "ran meanwhile");
        })
        .unwrap();
        let second = second.expect("no round");
        let rep = second.join().unwrap().unwrap();
        assert_eq!((rep.objects, rep.blobs), (0, 0), "{rep:?}");
    });
    assert!(done.load(Ordering::SeqCst));
}

/// A plan applied between two rounds of a collection may name a file
/// still there whose references (an OCI manifest's layers) an earlier
/// round removed: refused, as one naming a removed file is, and nothing
/// committed. A rollback to the version that had the manifest, its
/// layer removed since.
#[test]
fn gc_a_change_whose_file_references_a_removed_blob_is_refused() {
    let (_d, e) = engine();
    hosted(&e, "r");
    let r = e.repo("r").unwrap();
    let store = r.store();
    let (layer, _) = store.put_bytes(b"hello layer").unwrap();
    let (manifest, size) = store.put_bytes(b"hello manifest").unwrap();
    let meta = json!({ "refs": [layer.to_string()] });
    let pushed = e.change(&r, "t", |_, ed| {
        ed.put("img/manifest", Entry::blob(manifest, size, meta))?;
        Ok("push".into())
    });
    let pushed = pushed.unwrap().version.unwrap().seq;
    e.change(&r, "t", |_, ed| {
        ed.remove("img/manifest")?;
        Ok("delete".into())
    })
    .unwrap();
    let plan = e.plan_rollback("r", pushed, "t").unwrap();
    let before = e.versions("r").unwrap().len();
    // An earlier round's.
    store.remove(&layer).unwrap();
    let err = e.apply(&plan, "t").unwrap_err();
    let Error::Conflict(m) = &err else {
        panic!("{err:?}");
    };
    let want = format!(
        "r: the change names blob {layer} (img/manifest references it), which garbage collection has removed since; compute the change again"
    );
    assert_eq!(m, &want);
    assert_eq!(e.versions("r").unwrap().len(), before);
    // There again (pushed again): the rollback goes in.
    store.put_bytes(b"hello layer").unwrap();
    e.apply(&plan, "t").unwrap();
    assert_eq!(e.versions("r").unwrap().len(), before + 1);
}

/// A cache row of proxy `px` at `path` naming blob `sha` of `size`.
fn cached(e: &Engine, path: &str, sha: Digest, size: u64) {
    let row = CacheRow {
        path: path.into(),
        kind: CacheKind::File,
        sha256: Some(sha),
        size,
        content_type: String::new(),
        etag: String::new(),
        last_modified: String::new(),
        fetched: 1,
        used: 1,
        pinned: true,
        name: String::new(),
        version: String::new(),
    };
    e.cache_put("px", &row).unwrap();
}

/// A day's share of the blobs' sha256: over its days, every first byte
/// falls in one share exactly; 0 days reads none, 1 day all.
#[test]
fn scrub_share_reads_each_blob_once_over_its_days() {
    use pkgpod_engine::check::Hash;
    for days in [1u64, 2, 7, 30, 255, 256, 365] {
        for b in 0..=255u8 {
            let mut d = Digest::of(b"hello");
            d.0[0] = b;
            let n = (0..days as i64)
                .filter(|day| Hash::of_day(1000 + day, days).takes(&d))
                .count();
            assert_eq!(n, 1, "{days} days, first byte {b}");
        }
    }
    assert_eq!(Hash::of_day(20000, 0), Hash::None);
    assert!(!Hash::None.takes(&Digest::of(b"hello")));
    assert_eq!(Hash::of_day(20000, 1), Hash::All);
    // A day and the same day of the next round: the same share.
    assert_eq!(Hash::of_day(20000, 30), Hash::of_day(20030, 30));
}

/// A storage found offline is skipped and said so: its repositories
/// are not checked, none of its blobs is missing. One whose mark went
/// since is found so when asked.
#[test]
fn scrub_an_offline_storage_is_skipped_and_said() {
    let (d, e) = engine();
    let hdd = d.path().join("hdd");
    e.set_storage("hdd", &hdd, false).unwrap();
    hosted(&e, "hello");
    hosted_on(&e, "acme", "hdd");
    upload(&e, "hello", "f/hello_1", "hello 1.0.0");
    upload(&e, "acme", "f/acme_1", "acme 1.0.0");
    std::fs::rename(&hdd, d.path().join("hdd.away")).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    // Not read yet: every blob of it missing; unless the marks are
    // looked at too, which finds it lost (and leaves it online).
    let rep = e.check(false).unwrap();
    assert!(!rep.ok() && rep.offline.is_empty(), "{rep:?}");
    let marks = pkgpod_engine::check::Options {
        marks: true,
        ..pkgpod_engine::check::Options::deep(false)
    };
    let rep = e.check_with(&marks).unwrap();
    assert!(rep.ok() && rep.offline.is_empty(), "{rep:?}");
    assert_eq!(rep.lost.len(), 1, "{rep:?}");
    assert_eq!(
        (rep.lost[0].storage.as_str(), rep.lost[0].repos),
        ("hdd", 1)
    );
    assert_eq!(e.offline("hdd"), None);
    e.check_storages().unwrap();
    let rep = e.check(true).unwrap();
    assert!(rep.ok(), "{:?}", rep.problems);
    assert_eq!(rep.repos, 1, "{rep:?}");
    assert_eq!(rep.offline.len(), 1, "{rep:?}");
    let off = &rep.offline[0];
    assert_eq!((off.storage.as_str(), off.repos), ("hdd", 1));
    assert!(off.why.contains("not mounted?"), "{off:?}");
}

/// A blob gone is found with what names it, reading no blob again:
/// the proxy caches, the current version, the labelled ones and the 20
/// newest others; the rest counted.
#[test]
fn scrub_a_bad_blob_names_every_version_and_label_that_uses_it() {
    let (_d, e) = engine();
    hosted(&e, "hello");
    hosted(&e, "acme");
    proxy(&e, "px");
    upload(&e, "hello", "f/hello_1", "hello 1.0.0");
    e.label("hello", "prod", None, "", false, "t").unwrap();
    for i in 0..25 {
        upload(&e, "hello", &format!("f/more_{i}"), &format!("more {i}"));
    }
    upload(&e, "acme", "g/hello_1", "hello 1.0.0");
    let sha = Digest::of(b"hello 1.0.0");
    cached(&e, "pkgs/hello.txt", sha, 11);
    let store = e.repo("hello").unwrap().store();
    std::fs::remove_file(store.path(&sha)).unwrap();
    let rep = e.check(false).unwrap();
    assert_eq!(rep.bad_total, 1, "{rep:?}");
    let bad = &rep.bad[0];
    assert_eq!((bad.storage.as_str(), bad.sha256), ("main", sha));
    assert_eq!(bad.damage, pkgpod_engine::check::Damage::Missing);
    assert!(bad.versioned());
    let said: Vec<String> = bad.uses.iter().map(|u| u.said()).collect();
    // acme 2 (current); hello 27 (current), 26..7, 2 (labels prod); px.
    assert_eq!(said[0], "acme version 2 (current): g/hello_1", "{said:?}");
    assert_eq!(said[1], "hello version 27 (current): f/hello_1", "{said:?}");
    assert_eq!(said[2], "hello version 26: f/hello_1", "{said:?}");
    assert_eq!(said[21], "hello version 7: f/hello_1", "{said:?}");
    assert_eq!(said[22], "hello version 2 (labels prod): f/hello_1");
    assert_eq!(said[23], "px cache: pkgs/hello.txt", "{said:?}");
    assert_eq!(said.len(), 24, "{said:?}");
    assert_eq!(bad.more, 4, "versions 6 to 3");
    // The problem says where it was first found.
    assert_eq!(rep.total, 1, "{:?}", rep.problems);
    assert!(rep.problems[0].ends_with(&format!("blob {sha} is missing from the store")));
}

/// A check reads the blobs its share takes, at most at its rate, and
/// rests while it is told to: a blob changed in place, of its size, is
/// found by its day's share only, which marks it damaged; marked, it is
/// damaged to every check, read through or not.
#[test]
fn scrub_hashes_its_share_at_its_rate_and_rests_while_told() {
    use pkgpod_engine::check::{Damage, Hash, Options, REST};
    let (_d, e) = engine();
    hosted(&e, "hello");
    let body = "hello 1.0.0\n".repeat(200);
    upload(&e, "hello", "f/hello_1", &body);
    let sha = Digest::of(body.as_bytes());
    let store = e.repo("hello").unwrap().store();
    std::fs::write(store.path(&sha), body.to_uppercase()).unwrap();
    let share = |part| Hash::Share { part, of: 256 };
    let mine = u64::from(sha.0[0]);
    // Another share does not read it, nor find it.
    let other = Options {
        hash: share((mine + 1) % 256),
        ..Options::deep(false)
    };
    let rep = e.check_with(&other).unwrap();
    assert!(rep.ok() && rep.bad.is_empty(), "{rep:?}");
    assert!(e.check(false).unwrap().ok());
    let paused = std::cell::Cell::new(0);
    let pause = || {
        paused.set(paused.get() + 1);
        paused.get() == 1
    };
    let opt = Options {
        hash: share(mine),
        rate: 4000,
        pause: &pause,
        marks: false,
        mirrors: false,
    };
    let t = std::time::Instant::now();
    let rep = e.check_with(&opt).unwrap();
    let took = t.elapsed();
    assert_eq!(rep.bad.len(), 1, "{rep:?}");
    assert_eq!(rep.bad[0].damage, Damage::Sha256);
    assert!(rep.hashed >= 1 && rep.hashed_bytes >= body.len() as u64);
    assert!(rep.rested >= REST, "{rep:?}");
    // 2400 bytes or more at 4000 a second, after the rest.
    let at_rate = Duration::from_secs_f64(rep.hashed_bytes as f64 / 4000.0);
    assert!(
        took >= REST + at_rate - Duration::from_millis(50),
        "{took:?}"
    );
    assert!(store.damaged(&sha));
    // Marked: found by the other share, and a check reading none.
    for rep in [e.check_with(&other).unwrap(), e.check(false).unwrap()] {
        assert_eq!(rep.hashed, 0, "{rep:?}");
        assert_eq!(rep.bad.len(), 1, "{rep:?}");
        assert_eq!(rep.bad[0].damage, Damage::Marked);
        assert_eq!(
            rep.bad[0].uses[0].said(),
            "hello version 2 (current): f/hello_1"
        );
        let said = format!("hello version 2: blob {sha} is marked damaged by an earlier check");
        assert_eq!(rep.problems, [said]);
    }
    // Put back whole, it stays marked until a check reads it through.
    std::fs::write(store.path(&sha), &body).unwrap();
    assert_eq!(e.check(false).unwrap().bad[0].damage, Damage::Marked);
    assert!(e.check(true).unwrap().ok());
    assert!(!store.damaged(&sha));
    assert!(e.check(false).unwrap().ok());
}

/// A cached blob changed in place is forgotten: its rows (a pin with
/// them); its file, marked damaged by the check, stays for the
/// collection, and a fetch writes it again (a file of the length it
/// expects is otherwise kept as it is). One a version names keeps its
/// file too.
#[test]
fn scrub_forgets_a_bad_cached_blob_so_a_fetch_writes_it_again() {
    let (_d, e) = engine();
    hosted(&e, "hello");
    proxy(&e, "px");
    let store = e.repo("px").unwrap().store();
    let (sha, n) = store.put_bytes(b"hello 1.0.0").unwrap();
    cached(&e, "pkgs/hello.txt", sha, n);
    cached(&e, "pkgs/hello-again.txt", sha, n);
    std::fs::write(store.path(&sha), "HELLO 1.0.0").unwrap();
    // A fetch of it again keeps the damaged file.
    store.put_bytes(b"hello 1.0.0").unwrap();
    assert_eq!(store.read(&sha).unwrap(), b"HELLO 1.0.0");
    let rep = e.check(true).unwrap();
    let bad = &rep.bad[0];
    assert!(!bad.versioned(), "{bad:?}");
    let said: Vec<String> = bad.uses.iter().map(|u| u.said()).collect();
    assert_eq!(said, ["px cache: pkgs/hello-again.txt, pkgs/hello.txt"]);
    let gone = e.cache_forget_blob("main", &sha).unwrap();
    let want = |p: &str| ("px".to_string(), p.to_string());
    assert_eq!(gone, [want("pkgs/hello-again.txt"), want("pkgs/hello.txt")]);
    assert!(e.cache_get("px", "pkgs/hello.txt").unwrap().is_none());
    assert!(store.damaged(&sha) && store.has(&sha));
    assert!(e.check(true).unwrap().ok(), "named by nothing");
    store.put_bytes(b"hello 1.0.0").unwrap();
    assert_eq!(store.read(&sha).unwrap(), b"hello 1.0.0");
    assert!(!store.damaged(&sha));
    // Named by a version too: the rows go, the file stays.
    upload(&e, "hello", "f/hello_1", "hello 1.0.0");
    cached(&e, "pkgs/hello.txt", sha, n);
    std::fs::write(store.path(&sha), "HELLO 1.0.0").unwrap();
    let rep = e.check(true).unwrap();
    assert!(rep.bad[0].versioned(), "{rep:?}");
    assert_eq!(e.cache_forget_blob("main", &sha).unwrap().len(), 1);
    assert!(store.has(&sha));
}

/// A cached blob found damaged that only the cache names, uploaded to
/// a hosted repository before its rows are forgotten: the upload writes
/// it anew (it is marked), and forgetting the rows leaves the file the
/// new version names.
#[test]
fn scrub_forgetting_a_cached_blob_keeps_an_upload_of_it_meanwhile() {
    let (_d, e) = engine();
    hosted(&e, "hello");
    proxy(&e, "px");
    let store = e.repo("px").unwrap().store();
    let (sha, n) = store.put_bytes(b"hello 1.0.0").unwrap();
    cached(&e, "pkgs/hello.txt", sha, n);
    std::fs::write(store.path(&sha), "HELLO 1.0.0").unwrap();
    let rep = e.check(true).unwrap();
    assert!(!rep.bad[0].versioned(), "{rep:?}");
    upload(&e, "hello", "f/hello_1", "hello 1.0.0");
    assert_eq!(e.cache_forget_blob("main", &sha).unwrap().len(), 1);
    assert_eq!(store.read(&sha).unwrap(), b"hello 1.0.0");
    assert!(e.check(true).unwrap().ok());
}

/// A blob of another size than its version names is marked damaged
/// with it, as one of other bytes is: no copy takes it as there.
#[test]
fn scrub_a_blob_of_another_size_is_marked_damaged() {
    use pkgpod_engine::check::Damage;
    let (_d, e) = engine();
    hosted(&e, "hello");
    upload(&e, "hello", "f/hello_1", "hello 1.0.0");
    let sha = Digest::of(b"hello 1.0.0");
    let store = e.repo("hello").unwrap().store();
    std::fs::write(store.path(&sha), "hello").unwrap();
    let rep = e.check(false).unwrap();
    let damage = Damage::Size {
        has: 5,
        expected: 11,
    };
    assert_eq!(rep.bad[0].damage, damage, "{rep:?}");
    assert!(store.damaged(&sha) && !store.keep(&sha));
    upload(&e, "hello", "f/hello_1", "hello 1.0.0");
    assert!(!store.damaged(&sha));
    assert!(e.check(true).unwrap().ok());
}

/// A blob that cannot be read (a link to itself: no read goes through)
/// is told, not marked: a read error is no sign of other bytes.
#[test]
fn scrub_a_blob_that_cannot_be_read_is_told_not_marked() {
    use pkgpod_engine::check::Damage;
    let (_d, e) = engine();
    proxy(&e, "px");
    let store = e.repo("px").unwrap().store();
    let (sha, n) = store.put_bytes(b"hello 1.0.0").unwrap();
    cached(&e, "pkgs/hello.txt", sha, n);
    let file = store.path(&sha);
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&file, &file).unwrap();
    for deep in [false, true] {
        let rep = e.check(deep).unwrap();
        assert_eq!(rep.bad.len(), 1, "{rep:?}");
        assert_eq!(rep.bad[0].damage, Damage::Unreadable);
        let p = &rep.problems[0];
        let said = format!("px: cached blob {sha} could not be read: ");
        assert!(p.starts_with(&said), "{p}");
        assert!(!store.damaged(&sha));
    }
}

/// A version that retention lets go while a check runs, and a
/// collection removes the trees of, is skipped, as the collection
/// skips it: not a version that does not read.
#[test]
fn scrub_a_version_a_collection_removes_meanwhile_is_no_problem() {
    use pkgpod_engine::check::Options;
    let (_d, e) = engine();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "r", "f/a_1", "two");
    upload(&e, "r", "f/a_1", "three");
    e.update_settings("r", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    let store = e.repo("r").unwrap().store();
    // Asked before the current version's blob is checked, the newest
    // first: the collection then lets the others go, their trees too.
    let collected = std::cell::Cell::new(false);
    let pause = || {
        if !collected.replace(true) {
            gc_age(&e, &store);
            let gc = e.gc(Duration::ZERO, false).unwrap();
            assert!(gc.versions >= 2, "{gc:?}");
        }
        false
    };
    let opt = Options {
        pause: &pause,
        ..Options::deep(true)
    };
    let rep = e.check_with(&opt).unwrap();
    assert!(collected.get());
    assert!(rep.ok(), "{:?}", rep.problems);
    // Of the four listed, the two whose trees went are not counted.
    assert!(rep.versions < 4, "{rep:?}");
}

/// Each version keeps where it came from: the repository's making, an
/// upload, an operation, a rollback (to which version), a promotion
/// (from which repository and version); an edit says its own. (A
/// republish of the toy format publishes the same: no version.)
#[test]
fn origin_is_kept_with_each_version() {
    let (_d, e) = engine();
    hosted(&e, "r");
    hosted(&e, "testing");
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "testing", "x/b_1", "b");
    let (plan, _) = e
        .op("r", "mark", &json!({"path": "m"}), "t", false)
        .unwrap();
    e.apply(&plan, "t").unwrap();
    e.apply(&e.plan_rollback("r", 2, "t").unwrap(), "t")
        .unwrap();
    let p = e
        .plan_promote("testing", Some(2), &["x/b_1".into()], "r", "t")
        .unwrap();
    e.apply(&p, "t").unwrap();
    assert!(e.republish("r", "t").unwrap().is_none());
    let r = e.repo("r").unwrap();
    e.change(&r, "t", |_, ed| {
        ed.set_origin(Origin::Import {
            dump: true,
            version: Some(9),
            was: Some(Box::new(Origin::Upload)),
        });
        ed.put("imported", Entry::Value { value: json!(1) })?;
        Ok("imported".into())
    })
    .unwrap();
    let got: Vec<(i64, Origin)> = e
        .versions("r")
        .unwrap()
        .into_iter()
        .map(|v| (v.seq, v.origin))
        .collect();
    let promote = Origin::Promote {
        repo: Some("testing".into()),
        version: Some(2),
    };
    let import = Origin::Import {
        dump: true,
        version: Some(9),
        was: Some(Box::new(Origin::Upload)),
    };
    assert_eq!(
        got,
        [
            (6, import.clone()),
            (5, promote.clone()),
            (4, Origin::Rollback { version: 2 }),
            (3, Origin::Change),
            (2, Origin::Upload),
            (1, Origin::Create),
        ]
    );
    // As JSON: its kind, and what it names.
    let v = serde_json::to_value(e.version("r", 5).unwrap()).unwrap();
    assert_eq!(
        v["origin"],
        json!({"kind": "promote", "repo": "testing", "version": 2})
    );
    assert_eq!(
        serde_json::to_value(&import).unwrap(),
        json!({"kind": "import", "dump": true, "version": 9, "was": {"kind": "upload"}})
    );
    assert_eq!(v.get("detached"), None);
    assert_eq!(v.get("checks"), None);
    // The checks' results, when said.
    e.set_checks("r", 5, &json!({"ok": true})).unwrap();
    assert_eq!(
        e.checks("r", Some(5)).unwrap().get(&5),
        Some(&json!({"ok": true}))
    );
    assert!(e.checks("r", Some(4)).unwrap().is_empty());
    assert!(matches!(
        e.set_checks("r", 99, &json!({})),
        Err(Error::NotFound(_))
    ));
    // What hooks note of a version after it is published: kept beside
    // what its checks found, by hook, an answer again in place of the
    // one before; no notes take a hook's out.
    let notes = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let checks = |seq| e.checks("r", Some(seq)).unwrap().remove(&seq);
    let (five, four) = (e.version("r", 5).unwrap().id, e.version("r", 4).unwrap().id);
    assert!(
        e.set_hook_notes(five, "cve", &notes(&["libfoo: none"]))
            .unwrap()
    );
    assert!(e.set_hook_notes(five, "sbom", &notes(&["kept"])).unwrap());
    assert!(
        e.set_hook_notes(five, "cve", &notes(&["libfoo: 1 old"]))
            .unwrap()
    );
    assert_eq!(
        checks(5),
        Some(json!({"ok": true, "hooks": {"cve": ["libfoo: 1 old"], "sbom": ["kept"]}}))
    );
    assert!(e.set_hook_notes(five, "sbom", &[]).unwrap());
    assert!(e.set_hook_notes(five, "other", &[]).unwrap());
    assert_eq!(
        checks(5),
        Some(json!({"ok": true, "hooks": {"cve": ["libfoo: 1 old"]}}))
    );
    // A version its checks did not run on has them from the notes.
    assert!(e.set_hook_notes(four, "cve", &notes(&["fine"])).unwrap());
    assert_eq!(checks(4), Some(json!({"hooks": {"cve": ["fine"]}})));
    assert!(e.set_hook_notes(four, "cve", &[]).unwrap());
    assert_eq!(checks(4), None);
    assert!(!e.set_hook_notes(i64::MAX, "cve", &notes(&["x"])).unwrap());
}

/// Every path of a served tree that held a blob is kept, from the
/// version that first held it there, after the file goes too; the
/// versions kept that hold it are found.
#[test]
fn seen_keeps_where_and_when_a_blob_appeared() {
    let (_d, e) = engine();
    hosted(&e, "r");
    hosted(&e, "stable");
    let one = Digest::of(b"one");
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "r", "f/b_1", "two");
    upload(&e, "r", "g/a_1", "one");
    let p = e
        .plan_promote("r", None, &["f/a_1".into()], "stable", "t")
        .unwrap();
    e.apply(&p, "t").unwrap();
    e.apply(&e.plan_remove("r", &["f/a_1".into()], "t").unwrap(), "t")
        .unwrap();
    let seen: Vec<(String, String, i64)> = e
        .seen(&one)
        .unwrap()
        .into_iter()
        .map(|s| (s.repo, s.path, s.version))
        .collect();
    let mut want = vec![
        ("r".to_string(), "f/a_1".to_string(), 2),
        ("r".into(), "g/a_1".into(), 4),
        ("stable".into(), "f/a_1".into(), 2),
    ];
    let mut got = seen.clone();
    got.sort();
    want.sort();
    assert_eq!(got, want);
    let r = e.repo("r").unwrap();
    let held: Vec<i64> = e
        .holding(&r, "f/a_1", &one)
        .unwrap()
        .iter()
        .map(|v| v.seq)
        .collect();
    assert_eq!(held, [4, 3, 2]);
    // The served tree's own files too: each index the format made.
    let cur = e.current(&r).unwrap().unwrap();
    let Some(Entry::Blob { sha256, .. }) = e.objects().resolve(&cur.served(), "_index").unwrap()
    else {
        panic!("no index")
    };
    let index = e.seen(&sha256).unwrap();
    assert_eq!(
        (index[0].path.as_str(), index[0].version),
        ("_index", 5),
        "{index:?}"
    );
    // A repository's go with it.
    e.delete_repo("stable").unwrap();
    assert_eq!(e.seen(&one).unwrap().len(), 2);
}

/// A rolling label follows the current version at each commit, through
/// any change; moved by hand it is pinned and stays. A rolling label
/// names the current version, and a protected one follows too.
#[test]
fn labels_rolling_follow_the_current_version_and_pin_when_moved() {
    let (_d, e) = engine();
    hosted(&e, "r");
    upload(&e, "r", "f/a_1", "one");
    let rolling = LabelKind::Rolling;
    assert_eq!(
        set(&e, "edge", None, "", false, rolling).unwrap(),
        (2, true)
    );
    upload(&e, "r", "f/a_1", "two");
    let at = |l: &str| {
        let all = e.labels("r").unwrap();
        let x = all.iter().find(|x| x.name == l).unwrap().clone();
        (x.version, x.kind)
    };
    assert_eq!(at("edge"), (3, rolling));
    e.apply(&e.plan_rollback("r", 2, "t").unwrap(), "t")
        .unwrap();
    assert_eq!(at("edge"), (4, rolling));
    assert_eq!(e.resolve("r", "edge").unwrap().seq, 4);
    // On an older version: refused.
    let e2 = set(&e, "edge", Some(3), "", true, rolling).unwrap_err();
    assert!(e2.to_string().contains("leave out version 3"), "{e2}");
    // Protected, it still follows.
    e.set_label_protected("r", "edge", true).unwrap();
    upload(&e, "r", "f/a_1", "three");
    assert_eq!(at("edge"), (5, rolling));
    e.set_label_protected("r", "edge", false).unwrap();
    // Moved by hand: pinned where it was put.
    assert_eq!(
        set(&e, "edge", Some(3), "", true, LabelKind::Pinned).unwrap(),
        (3, true)
    );
    upload(&e, "r", "f/a_1", "four");
    assert_eq!(at("edge"), (3, LabelKind::Pinned));
    let v = serde_json::to_value(&e.labels("r").unwrap()[0]).unwrap();
    assert_eq!(v["kind"], "pinned");
}

/// A label path: each label after the first names only the version of
/// the one before it, and only the first may be rolling (as set, and
/// as the path is changed); labels off the path go anywhere. A note
/// is needed where the repository says so.
#[test]
fn labels_path_and_required_notes() {
    let (_d, e) = engine();
    hosted(&e, "r");
    e.update_settings("r", &json!({"label_path": "dev, staging,prod"}))
        .unwrap();
    assert_eq!(
        e.repo("r").unwrap().settings["label_path"],
        json!(["dev", "staging", "prod"])
    );
    upload(&e, "r", "f/a_1", "one");
    upload(&e, "r", "f/a_1", "two");
    let pinned = LabelKind::Pinned;
    let refused = |r: pkgpod_engine::Result<(i64, bool)>, why: &str| match r {
        Err(e) => assert!(e.to_string().contains(why), "{e}"),
        Ok(x) => panic!("not refused: {x:?}"),
    };
    refused(
        set(&e, "staging", None, "", false, pinned),
        "label staging follows dev on r's label_path (dev,staging,prod): r has no label dev",
    );
    assert_eq!(
        set(&e, "dev", None, "", false, LabelKind::Rolling).unwrap(),
        (3, true)
    );
    refused(
        set(&e, "prod", None, "", false, pinned),
        "r has no label staging",
    );
    refused(
        set(&e, "staging", Some(2), "", false, pinned),
        "dev names version 3",
    );
    assert_eq!(
        set(&e, "staging", None, "", false, pinned).unwrap(),
        (3, true)
    );
    // dev follows to 4, staging stays.
    upload(&e, "r", "f/a_1", "three");
    refused(
        set(&e, "prod", None, "", false, pinned),
        "staging names version 3",
    );
    assert_eq!(
        set(&e, "prod", Some(3), "", false, pinned).unwrap(),
        (3, true)
    );
    refused(
        set(&e, "staging", None, "", true, LabelKind::Rolling),
        "only dev may be rolling",
    );
    assert!(matches!(
        set(&e, "staging", None, "", true, pinned),
        Ok((4, true))
    ));
    // Off the path: anywhere.
    assert_eq!(
        set(&e, "other", Some(2), "", false, pinned).unwrap(),
        (2, true)
    );
    // A path naming a rolling label after its first is refused, and so
    // is one naming a label twice or a time.
    let e2 = e
        .update_settings("r", &json!({"label_path": ["prod", "dev"]}))
        .unwrap_err();
    assert!(e2.to_string().contains("label dev of r is rolling"), "{e2}");
    for bad in [json!("a,a"), json!("20261101"), json!("12")] {
        assert!(
            e.update_settings("r", &json!({ "label_path": bad }))
                .is_err(),
            "{bad}"
        );
    }
    // Notes required.
    e.update_settings("r", &json!({"label_note_required": true, "label_path": []}))
        .unwrap();
    refused(
        set(&e, "x", None, " ", false, pinned),
        "r needs a note with each label set",
    );
    assert_eq!(set(&e, "x", None, "why", false, pinned).unwrap(), (4, true));
    // Mirrors have neither setting.
    let m = e.fields("toy", Kind::Mirror).unwrap();
    assert!(!m.iter().any(|f| f.name.starts_with("label_")));
}

/// The version current at a time: the newest made by then, unless it
/// was replaced by one retention took since; nothing before the first,
/// in the future, or a detached version.
#[test]
fn resolve_at_finds_the_version_current_then() {
    let (_d, e) = engine();
    hosted(&e, "r");
    for c in ["one", "two", "three"] {
        upload(&e, "r", "f/a_1", c);
    }
    let r = e.repo("r").unwrap();
    // Each replaced as the next was made.
    let replaced = |seq: i64| -> Option<i64> {
        e.db()
            .read(|c| {
                c.query_row(
                    "SELECT replaced FROM versions WHERE repo = ?1 AND seq = ?2",
                    [r.id, seq],
                    |x| x.get(0),
                )
            })
            .unwrap()
    };
    assert!(replaced(3).is_some() && replaced(4).is_none());
    let now = pkgpod_base::now();
    assert_eq!(e.resolve_at("r", now).unwrap().seq, 4);
    // Made at 1000, 2000, 3000 and 4000; version 3 detached.
    e.db()
        .write(|tx| {
            tx.execute_batch(&format!(
                "UPDATE versions SET created = seq * 1000,
                     replaced = CASE seq WHEN 1 THEN 2000 WHEN 2 THEN 4000 END,
                     detached = (seq = 3)
                 WHERE repo = {}",
                r.id
            ))
        })
        .unwrap();
    let at = |t: i64| e.resolve_at("r", t).map(|v| v.seq);
    assert_eq!(at(1000).unwrap(), 1);
    assert_eq!(at(1999).unwrap(), 1);
    assert_eq!(at(2000).unwrap(), 2);
    assert_eq!(at(3500).unwrap(), 2);
    assert_eq!(at(4000).unwrap(), 4);
    assert!(matches!(at(999), Err(Error::NotFound(_))));
    assert!(matches!(at(now + 3600), Err(Error::NotFound(_))));
    // Version 2 gone: what was current from 2000 to 4000 is not known.
    e.db()
        .write(|tx| tx.execute("DELETE FROM versions WHERE repo = ?1 AND seq = 2", [r.id]))
        .unwrap();
    assert_eq!(at(1999).unwrap(), 1);
    let gone = at(3000).unwrap_err().to_string();
    assert!(gone.contains("no longer keeps"), "{gone}");
    assert_eq!(at(4000).unwrap(), 4);
}

/// A file a kept version before the one asked held, found through the
/// record of paths: from the first such version on, never the asked
/// one's or a later one's, a detached one's or one retention took;
/// nothing for a path no version before held.
#[test]
fn held_before_finds_a_snapshot_s_file_through_the_record() {
    let (_d, e) = engine();
    hosted(&e, "r");
    for c in ["one", "two", "three"] {
        upload(&e, "r", "f/a_1", c);
    }
    let r = e.repo("r").unwrap();
    let held = |seq: i64| match e.held_before(&r, "f/a_1", seq).unwrap() {
        Some(Entry::Blob { sha256, .. }) => Some(sha256),
        _ => None,
    };
    let of = |c: &str| Some(Digest::of(c.as_bytes()));
    assert_eq!(held(4), of("one"));
    assert_eq!(held(2), None, "version 1 held none");
    assert_eq!(e.held_before(&r, "f/none", 5).unwrap(), None);
    e.db()
        .write(|tx| tx.execute("DELETE FROM versions WHERE repo = ?1 AND seq = 2", [r.id]))
        .unwrap();
    assert_eq!(held(4), of("two"));
    assert_eq!(held(3), None, "version 2 is gone");
    e.db()
        .write(|tx| {
            tx.execute(
                "UPDATE versions SET detached = 1 WHERE repo = ?1 AND seq = 3",
                [r.id],
            )
        })
        .unwrap();
    assert_eq!(held(4), None, "version 3 is detached");
    assert_eq!(held(5), of("three"));
}

/// A path's earlier file is looked for in the first `HELD_WALK` kept
/// versions from the one that first held it, no further: retention took
/// that one, the path came back after many versions without it, and an
/// asked version past the bound finds nothing (a request costs that many
/// reads at most), one within it the file.
#[test]
fn held_before_looks_in_a_bounded_number_of_versions() {
    let (_d, e) = engine();
    hosted(&e, "r");
    assert_eq!(upload(&e, "r", "f/a_1", "one"), Some(2));
    let back = |seq: i64| {
        let plan = e.plan_rollback("r", seq, "t").unwrap();
        e.apply(&plan, "t").unwrap().version.unwrap().seq
    };
    assert_eq!(back(1), 3);
    let walk = pkgpod_engine::HELD_WALK;
    for i in 0..walk + 5 {
        upload(&e, "r", &format!("g/b_{i}"), "other");
    }
    // The same file at the path again: the record keeps version 2.
    let again = back(2);
    let r = e.repo("r").unwrap();
    e.db()
        .write(|tx| tx.execute("DELETE FROM versions WHERE repo = ?1 AND seq = 2", [r.id]))
        .unwrap();
    let held = |seq: i64| e.held_before(&r, "f/a_1", seq).unwrap().is_some();
    assert!(!held(again + 1), "past the bound");
    // Within it (the path's first holder kept), found at once.
    let r2 = "s";
    hosted(&e, r2);
    upload(&e, r2, "f/a_1", "one");
    for i in 0..walk + 5 {
        upload(&e, r2, &format!("g/b_{i}"), "other");
    }
    let s = e.repo(r2).unwrap();
    assert!(e.held_before(&s, "f/a_1", walk + 10).unwrap().is_some());
}

/// What a format's checks find of a change is kept with its version and
/// told with it, the problems it adds only; where they refuse it, its
/// plan and its upload are refused, an import, a rollback and a cleanup
/// are not.
#[test]
fn plan_checks_are_kept_told_and_refuse_but_not_an_import() {
    let (_d, e) = engine();
    hosted(&e, "main");
    let r = e.repo("main").unwrap();
    let put = |path: &str| {
        let (sha256, size) = r.store().put_bytes(path.as_bytes()).unwrap();
        let up = Upload {
            sha256,
            size,
            filename: None,
        };
        e.upload(
            &e.repo("main").unwrap(),
            &up,
            &json!({ "path": path }),
            "test",
        )
    };
    let checks = || {
        let n = e.versions("main").unwrap()[0].seq;
        e.checks("main", Some(n)).unwrap().remove(&n)
    };
    let out = put("broken_1").unwrap();
    assert_eq!(out.warnings, ["broken_1 is broken"]);
    assert_eq!(checks(), Some(json!({"broken": ["broken_1"]})));
    let out = put("fine_1").unwrap();
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(checks(), Some(json!({"broken": ["broken_1"]})));
    // Found as before: the two versions share what they found, which
    // no version (none it is served with) carries.
    let rows = |q: &str| -> i64 { e.db().read(|c| c.query_row(q, [], |r| r.get(0))).unwrap() };
    assert_eq!(rows("SELECT count(*) FROM checks"), 1);
    assert_eq!(rows("SELECT count(DISTINCT checks) FROM versions"), 1);
    let v = serde_json::to_value(&e.versions("main").unwrap()[0]).unwrap();
    assert_eq!(v.get("checks"), None, "{v}");
    // A plan says it before it is applied, and its version keeps it.
    let plan = e
        .preview("main", "test", |_, ed| {
            ed.put("broken_2", Entry::Value { value: json!(2) })?;
            Ok("broken_2".into())
        })
        .unwrap();
    assert_eq!(plan.warnings, ["broken_2 is broken"]);
    e.apply(&plan, "test").unwrap();
    assert_eq!(checks(), Some(json!({"broken": ["broken_1", "broken_2"]})));
    // Refused: the upload, the plan; no version made.
    e.update_settings("main", &json!({"greeting": "strict"}))
        .unwrap();
    let n = e.versions("main").unwrap().len();
    let err = put("broken_3").unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(m) if m == "broken_3 is broken"),
        "{err}"
    );
    let err = e
        .preview("main", "test", |_, ed| {
            ed.put("broken_4", Entry::Value { value: json!(4) })?;
            Ok("broken_4".into())
        })
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    assert_eq!(e.versions("main").unwrap().len(), n);
    // An import is taken in, told, and keeps what was found.
    let out = e
        .change(&e.repo("main").unwrap(), "test", |_, ed| {
            ed.set_origin(Origin::Import {
                dump: false,
                version: None,
                was: None,
            });
            ed.put("broken_5", Entry::Value { value: json!(5) })?;
            Ok("imported".into())
        })
        .unwrap();
    assert_eq!(out.warnings, ["broken_5 is broken"]);
    assert_eq!(
        checks(),
        Some(json!({"broken": ["broken_1", "broken_2", "broken_5"]}))
    );
    // Nor are a rollback to a version that had one, and a cleanup:
    // told, not refused.
    let imported = e.versions("main").unwrap()[0].seq;
    let removed = e.plan_remove("main", &["broken_5".into()], "test").unwrap();
    e.apply(&removed, "test").unwrap();
    let back = e.plan_rollback("main", imported, "test").unwrap();
    assert_eq!(back.warnings, ["broken_5 is broken"]);
    e.apply(&back, "test").unwrap();
    let out = e
        .change(&e.repo("main").unwrap(), "test", |_, ed| {
            ed.set_origin(Origin::Cleanup);
            ed.put("broken_6", Entry::Value { value: json!(6) })?;
            Ok("cleanup".into())
        })
        .unwrap();
    assert_eq!(out.warnings, ["broken_6 is broken"]);
}

/// A hotfix on a label is a version beside the current one: on the
/// label's version, labelled as asked, never current; the current one,
/// its catalog and the rolling labels stay, and the next number is
/// beyond it.
#[test]
fn hotfix_plan_is_a_detached_version_on_the_label() {
    let (_d, e) = engine();
    hosted(&e, "main");
    let put = |path: &str| {
        let r = e.repo("main").unwrap();
        let (sha256, size) = r.store().put_bytes(path.as_bytes()).unwrap();
        (
            Upload {
                sha256,
                size,
                filename: None,
            },
            sha256,
        )
    };
    assert_eq!(upload(&e, "main", "a_1", "a_1"), Some(2));
    e.label("main", "prod", None, "", false, "test").unwrap();
    assert_eq!(upload(&e, "main", "a_2", "a_2"), Some(3));
    let rolling = LabelSet {
        kind: LabelKind::Rolling,
        ..Default::default()
    };
    e.set_label("main", "edge", &rolling, "test").unwrap();
    let (up, sha) = put("fix_1");
    let f = e.format("toy").unwrap().clone();
    let hotfix = |label: &str| {
        let f = f.clone();
        let up = up.clone();
        e.plan_hotfix("main", "prod", label, "a fix", "test", move |cx, ed| {
            f.ingest(cx, &up, &json!({"path": "fix_1"}), ed)
        })
    };
    let plan = hotfix("prod-1").unwrap();
    assert_eq!(plan.base, Some(2));
    assert_eq!(
        plan.summary,
        "hotfix prod-1 on prod (version 2): added fix_1"
    );
    let paths: Vec<&str> = plan.changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, ["fix_1"]);
    let v = e.apply(&plan, "test").unwrap().version.unwrap();
    assert_eq!((v.seq, v.parent, v.detached), (4, Some(2), true));
    assert_eq!(v.labels, ["prod-1"]);
    assert_eq!(
        v.origin,
        Origin::Hotfix {
            label: "prod".into(),
            version: 2,
            repo: None,
            from: None
        }
    );
    let tree: Vec<String> = e
        .objects()
        .walk(&v.root, "")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(tree, ["a_1", "fix_1"]);
    // The current version, its catalog, its rolling label: as they were.
    let r = e.repo("main").unwrap();
    assert_eq!(e.current(&r).unwrap().unwrap().seq, 3);
    let labels: Vec<(String, i64, LabelKind)> = e
        .labels("main")
        .unwrap()
        .into_iter()
        .map(|l| (l.name, l.version, l.kind))
        .collect();
    assert_eq!(
        labels,
        [
            ("edge".to_string(), 3, LabelKind::Rolling),
            ("prod".to_string(), 2, LabelKind::Pinned),
            ("prod-1".to_string(), 4, LabelKind::Pinned),
        ]
    );
    let rows: Vec<String> = e
        .catalog_rows("main")
        .unwrap()
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert_eq!(rows, ["a_1", "a_2"]);
    assert_eq!(e.resolve_at("main", pkgpod_base::now()).unwrap().seq, 3);
    let current: Vec<i64> = e
        .versions_current_since("main", 0)
        .unwrap()
        .iter()
        .map(|v| v.seq)
        .collect();
    assert_eq!(current, [3, 2, 1]);
    assert_eq!(e.seen(&sha).unwrap()[0].version, 4);
    // The next version is beyond it, made on the current one.
    assert_eq!(upload(&e, "main", "a_3", "a_3"), Some(5));
    let v5 = e.version("main", 5).unwrap();
    assert_eq!((v5.parent, v5.detached), (Some(3), false));
    assert_eq!(e.version("main", 4).unwrap().labels, ["prod-1"]);

    // Refused: a label it has, a label it lacks, a label on the
    // label_path after the first.
    assert!(matches!(hotfix("prod-1"), Err(Error::Conflict(_))));
    let err = e
        .plan_hotfix("main", "none", "x-1", "", "test", |_, _| Ok(String::new()))
        .unwrap_err();
    assert!(
        matches!(&err, Error::NotFound(m) if m == "main has no label none"),
        "{err}"
    );
    e.update_settings("main", &json!({"label_path": ["dev", "prod-2"]}))
        .unwrap();
    let err = hotfix("prod-2").unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(m) if m.contains("label_path")),
        "{err}"
    );
    // Computed, then its label moved: stale.
    let plan = hotfix("prod-3").unwrap();
    e.label("main", "prod", Some(3), "", true, "test").unwrap();
    let err = e.apply(&plan, "test").unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(m) if m.contains("label prod of main names version 3 now")),
        "{err}"
    );
}

/// Toy mirror `name` that keeps its syncs as versions, as `settings`
/// say beyond that.
fn versioned_mirror(e: &Engine, name: &str, settings: Value) -> pkgpod_engine::RepoInfo {
    let mut s = json!({"versions": true});
    s.as_object_mut()
        .unwrap()
        .extend(settings.as_object().unwrap().clone());
    e.create_repo(new_repo(name, "toy", Kind::Mirror, s), "test")
        .unwrap()
}

/// The state tree an ingest of mirror `r`'s received tree would make
/// of `files` (path, content), their blobs in its store.
fn synced(e: &Engine, r: &pkgpod_engine::RepoInfo, files: &[(&str, &str)]) -> Digest {
    let mut ed = Edit::new(e.objects(), pkgpod_engine::tree::empty());
    for (p, body) in files {
        let (d, n) = r.store().put_bytes(body.as_bytes()).unwrap();
        ed.put(p, Entry::blob(d, n, Value::Null)).unwrap();
    }
    ed.finish().unwrap()
}

/// Commits `root` as mirror `name`'s sync on its current version, its
/// missing blobs put back as `ensure` says; the new version's number.
fn sync_version(
    e: &Engine,
    name: &str,
    root: Digest,
    serial: Option<&str>,
    ensure: pkgpod_engine::Ensure<'_>,
) -> pkgpod_engine::Result<Option<i64>> {
    let r = e.repo(name).unwrap();
    let base = e.current(&r).unwrap().map(|v| v.seq);
    let v = e.commit_sync(
        &r,
        base,
        root,
        serial.map(String::from),
        &[],
        "synced",
        "server",
        ensure,
        &|p| p.contains("by-hash/"),
    )?;
    Ok(v.map(|v| v.seq))
}

/// An origin's kind is the one it is stored with.
#[test]
fn origin_kind_is_its_stored_kind() {
    let all = [
        Origin::Create,
        Origin::Upload,
        Origin::Change,
        Origin::Cleanup,
        Origin::Rollback { version: 1 },
        Origin::Promote {
            repo: None,
            version: None,
        },
        Origin::Republish,
        Origin::Import {
            dump: false,
            version: None,
            was: None,
        },
        Origin::Hotfix {
            label: "l".into(),
            version: 1,
            repo: None,
            from: None,
        },
        Origin::Sync { serial: None },
    ];
    for o in all {
        assert_eq!(serde_json::to_value(&o).unwrap()["kind"], o.kind(), "{o:?}");
    }
}

/// A hosted repository's commits record when each package version and
/// name first came in (the name with the kind of commit: an upload's),
/// kept when the file changes, gone with the package's last version
/// (the name stays); a mirror's syncs record neither.
#[test]
fn first_seen_hosted_commits_record_it_mirror_syncs_do_not() {
    let (_d, e) = engine();
    hosted(&e, "h");
    upload(&e, "h", "f/hello_1", "one");
    let id = e.repo("h").unwrap().id;
    let seen = e.first_seen(id, "hello").unwrap();
    assert_eq!(seen.keys().collect::<Vec<_>>(), ["1"]);
    assert_eq!(seen["1"].since, seen["1"].at);
    e.db()
        .write(|tx| tx.execute("UPDATE first_seen SET at = 1, since = 1", []))
        .unwrap();
    upload(&e, "h", "f/hello_1", "two");
    let kept = pkgpod_engine::FirstSeen { at: 1, since: 1 };
    assert_eq!(e.first_seen(id, "hello").unwrap()["1"], kept);
    let p = e.plan_remove("h", &["f/hello_1".into()], "t").unwrap();
    e.apply(&p, "t").unwrap();
    assert!(e.first_seen(id, "hello").unwrap().is_empty());
    let via: String = e
        .db()
        .read(|c| c.query_row("SELECT via FROM names WHERE repo = ?1", [id], |r| r.get(0)))
        .unwrap();
    assert_eq!(via, "upload");

    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let m = versioned_mirror(&e, "m", json!({}));
    let root = synced(&e, &m, &[("f/hello_1", "one")]);
    assert_eq!(sync_version(&e, "m", root, None, none).unwrap(), Some(1));
    assert!(e.first_seen(m.id, "hello").unwrap().is_empty());
    assert!(names(&e, "m").is_empty());
}

/// A mirror that keeps versions makes one of each sync that changed its
/// tree: current as a hosted one's are, from a sync (its upstream's
/// serial), labelled and resolved alike, with no catalog. One that does
/// not keep them is refused. A blob the store lost before the commit
/// (garbage collection took it) is put back by the caller first.
#[test]
fn mirror_syncs_are_versions_where_it_keeps_them() {
    let (_d, e) = engine();
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let plain = e
        .create_repo(new_repo("plain", "toy", Kind::Mirror, json!({})), "test")
        .unwrap();
    let root = synced(&e, &plain, &[("a.txt", "one")]);
    let err = sync_version(&e, "plain", root, None, none).unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err}");
    assert!(e.versions("plain").unwrap().is_empty());

    let m = versioned_mirror(&e, "m", json!({}));
    // An empty tree is no first version; none yet is no problem.
    let empty = pkgpod_engine::tree::empty();
    assert_eq!(sync_version(&e, "m", empty, None, none).unwrap(), None);
    let rep = e.check(false).unwrap();
    assert!(rep.ok(), "{:?}", rep.problems);
    let one = synced(&e, &m, &[("a.txt", "one"), ("d/b.txt", "two")]);
    assert_eq!(
        sync_version(&e, "m", one, Some("2026120401"), none).unwrap(),
        Some(1)
    );
    // Nothing changed: no version.
    assert_eq!(
        sync_version(&e, "m", one, Some("2026120402"), none).unwrap(),
        None
    );
    let two = synced(&e, &m, &[("a.txt", "one"), ("d/b.txt", "three")]);
    assert_eq!(sync_version(&e, "m", two, None, none).unwrap(), Some(2));
    let vs = e.versions("m").unwrap();
    assert_eq!(vs.iter().map(|v| v.seq).collect::<Vec<_>>(), [2, 1]);
    assert_eq!(
        vs[1].origin,
        Origin::Sync {
            serial: Some("2026120401".into())
        }
    );
    assert_eq!(vs[0].origin, Origin::Sync { serial: None });
    assert_eq!((vs[0].parent, vs[0].view), (Some(1), None));
    let m = e.repo("m").unwrap();
    assert_eq!(e.current(&m).unwrap().unwrap().seq, 2);
    assert_eq!(e.catalog_count("m").unwrap(), 0);
    // A time: the version current then; a label pins a sync.
    assert_eq!(e.resolve_at("m", pkgpod_base::now()).unwrap().seq, 2);
    e.label("m", "first", Some(1), "", false, "test").unwrap();
    assert_eq!(e.resolve("m", "first").unwrap().seq, 1);
    let diff = e.diff("m", 1, 2).unwrap();
    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].path, "d/b.txt");
    // Neither changed nor rolled back by hand; checked as any.
    assert!(e.plan_rollback("m", 1, "test").is_err());
    let rep = e.check(true).unwrap();
    assert!(rep.ok() && rep.blobs >= 3, "{rep:?}");

    // A blob the store lost meanwhile: put back before the version is.
    let three = synced(&e, &m, &[("a.txt", "one"), ("d/b.txt", "four")]);
    let four = Digest::of(b"four");
    m.store().remove(&four).unwrap();
    let asked = std::sync::Mutex::new(Vec::new());
    let store = m.store();
    let ensure = |p: &str, d: &Digest| {
        asked.lock().unwrap().push(p.to_string());
        assert_eq!(*d, four);
        store.put_bytes(b"four").map(|_| ()).map_err(Error::from)
    };
    assert_eq!(
        sync_version(&e, "m", three, None, &ensure).unwrap(),
        Some(3)
    );
    assert_eq!(*asked.lock().unwrap(), ["d/b.txt"]);
    assert!(store.has(&four));
    // Told not to keep them: no more versions.
    e.update_settings("m", &json!({"versions": false})).unwrap();
    let five = synced(&e, &m, &[("a.txt", "five")]);
    assert!(sync_version(&e, "m", five, None, none).is_err());
}

/// A mirror's syncs compared by package are compared by the directories
/// its format names for its indexes alone: of two syncs that changed a
/// thousand pool files and one index, the format is handed that index
/// (any other path refuses the diff), and no pool file is a row of its
/// own, though the catalog would name each. By path, every change is
/// there.
#[test]
fn mirror_package_diff_compares_its_index_dirs_alone() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let sync = |build: &str, list: &str| {
        let pool: Vec<(String, String)> = (0..1000)
            .map(|i| (format!("pool/p{i}_{build}"), format!("acme {i} {build}")))
            .collect();
        let mut files: Vec<(&str, &str)> =
            pool.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
        files.push(("idx/list", list));
        files.push(("README", build));
        let root = synced(&e, &m, &files);
        sync_version(&e, "m", root, None, none).unwrap().unwrap()
    };
    let one = sync("1", "hello 1.0.0\nacme 1.0.0\n");
    let two = sync("2", "hello 1.1.0\nacme 1.0.0\nworld 1.0.0\n");
    assert_eq!(e.diff("m", one, two).unwrap().len(), 2002);
    let rows = |a: i64, b: i64| -> Vec<String> {
        e.package_diff("m", a, b)
            .unwrap()
            .iter()
            .map(|p| {
                format!(
                    "{} {} {} {:?} {:?}",
                    p.change, p.place, p.package, p.old, p.new
                )
            })
            .collect()
    };
    assert_eq!(
        rows(one, two),
        [
            r#"changed idx hello ["1.0.0"] ["1.1.0"]"#,
            r#"added idx world [] ["1.0.0"]"#,
        ]
    );
    assert_eq!(
        rows(two, one),
        [
            r#"changed idx hello ["1.1.0"] ["1.0.0"]"#,
            r#"removed idx world ["1.0.0"] []"#,
        ]
    );
    // A sync without the directory: its indexes list nothing.
    let bare = synced(&e, &m, &[("README", "bare")]);
    let three = sync_version(&e, "m", bare, None, none).unwrap().unwrap();
    assert_eq!(rows(three, one).len(), 2, "{:?}", rows(three, one));
    assert!(rows(three, three).is_empty());
}

/// A mirror's versions go by its retention (keep_days alone, labelled
/// and current ones kept), and a collection frees the blobs only the
/// versions it took named: never a file of its received tree, whose
/// blob a version links, which loses only the store's name.
#[test]
fn mirror_retention_and_gc_free_only_old_versions_blobs() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({"keep_days": 0}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let store = m.store();
    // The received tree's file, linked into the store as its blob.
    let tree = m.tree_dir();
    std::fs::write(tree.join("b.txt"), "two").unwrap();
    let two = Digest::of(b"two");
    std::fs::create_dir_all(store.path(&two).parent().unwrap()).unwrap();
    std::fs::hard_link(tree.join("b.txt"), store.path(&two)).unwrap();
    let mut ed = Edit::new(e.objects(), pkgpod_engine::tree::empty());
    let (one, n) = store.put_bytes(b"one").unwrap();
    ed.put("a.txt", Entry::blob(one, n, Value::Null)).unwrap();
    ed.put("b.txt", Entry::blob(two, 3, Value::Null)).unwrap();
    let root = ed.finish().unwrap();
    assert_eq!(sync_version(&e, "m", root, None, none).unwrap(), Some(1));
    let next = synced(&e, &m, &[("a.txt", "one"), ("b.txt", "three")]);
    assert_eq!(sync_version(&e, "m", next, None, none).unwrap(), Some(2));
    let kept = synced(&e, &m, &[("a.txt", "one"), ("b.txt", "four")]);
    assert_eq!(sync_version(&e, "m", kept, None, none).unwrap(), Some(3));
    e.label("m", "pinned", None, "", false, "test").unwrap();
    let last = synced(&e, &m, &[("a.txt", "one"), ("b.txt", "five")]);
    assert_eq!(sync_version(&e, "m", last, None, none).unwrap(), Some(4));
    // Each commit's retention took what it keeps no more.
    let seqs: Vec<i64> = e.versions("m").unwrap().iter().map(|v| v.seq).collect();
    assert_eq!(seqs, [4, 3]);
    gc_age(&e, &store);
    let rep = e.gc(Duration::ZERO, false).unwrap();
    assert!(rep.blobs >= 2, "{rep:?}");
    for (gone, body) in [
        (true, "two"),
        (true, "three"),
        (false, "four"),
        (false, "five"),
    ] {
        let d = Digest::of(body.as_bytes());
        assert_eq!(store.has(&d), !gone, "{body}");
    }
    assert!(store.has(&one));
    // The tree's file stays as it was.
    assert_eq!(std::fs::read_to_string(tree.join("b.txt")).unwrap(), "two");
    for v in e.versions("m").unwrap() {
        e.objects().walk(&v.served(), "").unwrap();
    }
}

/// A mirror set back to versions=false has no current version: its
/// versions go as retention lets them, the last one too, a labelled one
/// while it is labelled, and a collection frees their blobs (a tree
/// file linked into the store loses only the store's name). Set on
/// again, its next sync is a first version again, numbered after the
/// last one it made.
#[test]
fn versioned_mirror_set_back_lets_its_versions_go() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({"keep_days": 0}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let store = m.store();
    let tree = m.tree_dir();
    std::fs::write(tree.join("b.txt"), "two").unwrap();
    let two = Digest::of(b"two");
    std::fs::create_dir_all(store.path(&two).parent().unwrap()).unwrap();
    std::fs::hard_link(tree.join("b.txt"), store.path(&two)).unwrap();
    let mut ed = Edit::new(e.objects(), pkgpod_engine::tree::empty());
    ed.put("b.txt", Entry::blob(two, 3, Value::Null)).unwrap();
    let first = ed.finish().unwrap();
    assert_eq!(sync_version(&e, "m", first, None, none).unwrap(), Some(1));
    e.label("m", "first", Some(1), "", false, "test").unwrap();
    let next = synced(&e, &m, &[("a.txt", "one")]);
    assert_eq!(sync_version(&e, "m", next, None, none).unwrap(), Some(2));
    let last = synced(&e, &m, &[("a.txt", "three")]);
    assert_eq!(sync_version(&e, "m", last, None, none).unwrap(), Some(3));
    let seqs =
        |e: &Engine| -> Vec<i64> { e.versions("m").unwrap().iter().map(|v| v.seq).collect() };
    assert_eq!(seqs(&e), [3, 1]);

    let m = e.update_settings("m", &json!({"versions": false})).unwrap();
    assert_eq!(m.current, None);
    assert!(e.current(&m).unwrap().is_none());
    let err = e.resolve_at("m", pkgpod_base::now()).unwrap_err();
    assert!(err.to_string().contains("no longer keeps"), "{err}");
    gc_age(&e, &store);
    let rep = e.gc(Duration::ZERO, false).unwrap();
    assert_eq!(rep.versions, 1, "{rep:?}");
    assert_eq!(seqs(&e), [1]);
    assert!(!store.has(&Digest::of(b"three")));
    assert!(store.has(&two), "labelled");
    e.unlabel("m", "first").unwrap();
    e.gc(Duration::ZERO, false).unwrap();
    assert!(seqs(&e).is_empty());
    assert!(!store.has(&two));
    assert_eq!(std::fs::read_to_string(tree.join("b.txt")).unwrap(), "two");

    e.update_settings("m", &json!({"versions": true})).unwrap();
    let again = synced(&e, &m, &[("a.txt", "four")]);
    assert_eq!(sync_version(&e, "m", again, None, none).unwrap(), Some(4));
    let m = e.repo("m").unwrap();
    assert_eq!(e.current(&m).unwrap().unwrap().parent, None);
}

/// A mirror set back to versions=false keeps the versions it made
/// until retention takes them, labelled ones until unlabelled: a check
/// still reads their blobs and names the version that holds a bad one.
#[test]
fn versioned_mirror_set_back_keeps_its_versions_checked() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let root = synced(&e, &m, &[("a.txt", "mirror")]);
    assert_eq!(sync_version(&e, "m", root, None, none).unwrap(), Some(1));
    e.label("m", "first", Some(1), "", false, "test").unwrap();
    e.update_settings("m", &json!({"versions": false})).unwrap();
    let mirror = Digest::of(b"mirror");
    std::fs::write(m.store().path(&mirror), b"MIRROR").unwrap();
    let rep = e.check_with_mirrors(true, true).unwrap();
    let bad: Vec<_> = rep
        .bad
        .iter()
        .map(|b| {
            let uses: Vec<_> = b
                .uses
                .iter()
                .map(|u| (u.repo.as_str(), u.version, u.labels.clone()))
                .collect();
            (b.sha256, uses)
        })
        .collect();
    assert_eq!(
        bad,
        [(mirror, vec![("m", Some(1), vec!["first".to_string()])])],
        "{rep:?}"
    );
}

/// A deep check reads through the blobs only versioned mirrors name
/// only when asked (`mirrors`), checking their size otherwise; one a
/// hosted repository names too is read through for that one. A backup
/// leaves out what only the mirrors name.
#[test]
fn versioned_mirror_blobs_are_hashed_with_mirrors_alone() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    hosted(&e, "h");
    upload(&e, "h", "f/a_1", "shared");
    let root = synced(&e, &m, &[("a.txt", "shared"), ("b.txt", "mirror")]);
    assert_eq!(sync_version(&e, "m", root, None, none).unwrap(), Some(1));
    let (shared, mirror) = (Digest::of(b"shared"), Digest::of(b"mirror"));
    assert_eq!(
        e.mirrors_only().unwrap(),
        std::collections::HashSet::from([mirror])
    );
    let store = m.store();
    std::fs::write(store.path(&mirror), b"MIRROR").unwrap();
    std::fs::write(store.path(&shared), b"SHARED").unwrap();
    let rep = e.check(true).unwrap();
    assert_eq!(rep.by_size, 1, "{rep:?}");
    let bad: Vec<Digest> = rep.bad.iter().map(|b| b.sha256).collect();
    assert_eq!(bad, [shared], "{rep:?}");
    let rep = e.check_with_mirrors(true, true).unwrap();
    assert_eq!(rep.by_size, 0, "{rep:?}");
    let mut bad: Vec<Digest> = rep.bad.iter().map(|b| b.sha256).collect();
    bad.sort();
    let mut want = [shared, mirror];
    want.sort();
    assert_eq!(bad, want, "{rep:?}");
}

/// A blob linked from a versioned mirror's tree that a plan finds in
/// the store (an upload, an import, a promote of the same bytes) is
/// kept for the grace period from then, though its time stays the
/// tree file's (an upstream's): a collection meanwhile leaves it.
#[test]
fn versioned_mirror_linked_blob_kept_for_a_plan_outlives_a_collection() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({"keep_days": 0}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let store = m.store();
    let tree = m.tree_dir();
    std::fs::write(tree.join("b.txt"), "two").unwrap();
    let two = Digest::of(b"two");
    std::fs::create_dir_all(store.path(&two).parent().unwrap()).unwrap();
    std::fs::hard_link(tree.join("b.txt"), store.path(&two)).unwrap();
    let mut ed = Edit::new(e.objects(), pkgpod_engine::tree::empty());
    ed.put("b.txt", Entry::blob(two, 3, Value::Null)).unwrap();
    let root = ed.finish().unwrap();
    assert_eq!(sync_version(&e, "m", root, None, none).unwrap(), Some(1));
    let next = synced(&e, &m, &[("b.txt", "three")]);
    assert_eq!(sync_version(&e, "m", next, None, none).unwrap(), Some(2));
    gc_age(&e, &store);
    let old = std::fs::metadata(tree.join("b.txt"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(store.keep(&two));
    e.gc(Duration::from_secs(3600), false).unwrap();
    assert!(store.has(&two), "kept for its grace period");
    assert_eq!(
        std::fs::metadata(tree.join("b.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        old
    );
    e.gc(Duration::ZERO, false).unwrap();
    assert!(!store.has(&two));
    assert_eq!(std::fs::read_to_string(tree.join("b.txt")).unwrap(), "two");
}

/// A versioned mirror's sync records only the paths it is told to (its
/// format's content-named ones, by-hash), in batches: a first version
/// of more than a batch records each. A collection forgets a mirror's
/// rows of the blobs it removes, never a hosted repository's.
#[test]
fn versioned_mirror_records_by_hash_paths_alone_and_gc_forgets_them() {
    let (_d, e) = engine();
    let m = versioned_mirror(&e, "m", json!({"keep_days": 0}));
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let by_hash = |n: usize| format!("dists/x/by-hash/SHA256/{n:05}");
    let n = 4096 + 10;
    // One content but the last's: stored once.
    let mut files: Vec<(String, String)> = (0..n)
        .map(|i| (by_hash(i), String::from("index")))
        .collect();
    files[n - 1].1 = "index last".into();
    files.push(("a.txt".into(), "one".into()));
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_str()))
        .collect();
    let first = synced(&e, &m, &refs);
    assert_eq!(sync_version(&e, "m", first, None, none).unwrap(), Some(1));
    assert!(e.seen(&Digest::of(b"one")).unwrap().is_empty());
    let rows: i64 = e
        .db()
        .read(|c| c.query_row("SELECT count(*) FROM seen", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(rows, n as i64);
    let last = e.seen(&Digest::of(b"index last")).unwrap();
    assert_eq!(
        (
            last[0].repo.as_str(),
            last[0].path.as_str(),
            last[0].version
        ),
        ("m", by_hash(n - 1).as_str(), 1)
    );

    // A hosted repository's row of a blob gone stays.
    hosted(&e, "h");
    e.update_settings("h", &json!({"keep_versions": 0, "keep_days": 0}))
        .unwrap();
    upload(&e, "h", "f/a_1", "hosted one");
    upload(&e, "h", "f/a_1", "hosted two");
    let second = synced(
        &e,
        &m,
        &[
            ("a.txt", "one"),
            ("dists/x/by-hash/SHA256/new", "index new"),
        ],
    );
    assert_eq!(sync_version(&e, "m", second, None, none).unwrap(), Some(2));
    gc_age(&e, &m.store());
    e.gc(Duration::ZERO, false).unwrap();
    assert!(!m.store().has(&Digest::of(b"index")));
    let rows: Vec<(String, String)> = e
        .db()
        .read(|c| {
            let mut st = c.prepare(
                "SELECT r.name, s.path FROM seen s JOIN repos r ON r.id = s.repo ORDER BY 1, 2",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap();
    let want = [
        ("h", "_index"),
        ("h", "_index"),
        ("h", "f/a_1"),
        ("h", "f/a_1"),
        ("m", "dists/x/by-hash/SHA256/new"),
    ]
    .map(|(r, p)| (r.to_string(), p.to_string()));
    assert_eq!(rows, want);
    assert!(!m.store().has(&Digest::of(b"hosted one")));
}

/// A mirror that keeps its syncs as versions is pinned at one of its
/// labels as a hosted member is: listed `vm@stable` once it has that
/// label, read as of the sync it names, and the label is not removed
/// while a group pins it. Taken in from a dump (which holds no mirror's
/// labels), the pin is kept and the member read without it.
#[test]
fn group_check_pins_a_versioned_mirror_member() {
    let (_d, e) = group_engine();
    let none: pkgpod_engine::Ensure<'_> = &|p, _| panic!("{p} was in the store");
    let vm = versioned_mirror(&e, "vm", json!({}));
    let err = group(&e, "g", &["vm@stable"]).unwrap_err().to_string();
    assert_eq!(err, "vm has no label stable");
    let one = synced(&e, &vm, &[("a.txt", "one")]);
    assert_eq!(sync_version(&e, "vm", one, None, none).unwrap(), Some(1));
    e.label("vm", "stable", None, "", false, "t").unwrap();
    group(&e, "g", &["h", "vm@stable", "px"]).unwrap();
    assert_eq!(members(&e, "g"), ["h", "vm@stable", "px"]);
    let err = e.unlabel("vm", "stable").unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    let want = "label stable of vm is pinned by group g: take vm@stable out of its members first";
    assert_eq!(err.to_string(), want);
    let g = e.repo("g").unwrap();
    let read: Vec<(String, Option<String>)> = pkgpod_engine::read_members(
        &g,
        |m, l| Some((e.repo(m).ok()?, l.map(String::from))),
        |(r, _)| r,
    )
    .into_iter()
    .map(|(r, l)| (r.name, l))
    .collect();
    let want = [("h", None), ("vm", Some("stable")), ("px", None)]
        .map(|(m, l)| (m.to_string(), l.map(String::from)));
    assert_eq!(read, want);
    let n = new_repo("gi", "toy", Kind::Group, json!({"members": ["vm@gone"]}));
    e.create_repo_imported(n, "import").unwrap();
    assert_eq!(members(&e, "gi"), ["vm@gone"]);
    // Let go of its pin, the label goes.
    e.update_settings("g", &json!({"members": ["h", "vm", "px"]}))
        .unwrap();
    e.unlabel("vm", "stable").unwrap();
}

// Lane w (P9e): the files of quarantined versions, in every version kept.

/// (name, version) pairs, as quarantined.
fn pairs(of: &[(&str, &str)]) -> std::collections::HashSet<(String, String)> {
    of.iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// A quarantined version's files are found in every version kept (one
/// no longer current, as a label keeps it), with the blobs they
/// reference; not a blob that a version not quarantined holds too, nor
/// one of a version retention took. The marks move with each commit and
/// with retention.
#[test]
fn quarantined_files_in_every_kept_version() {
    let (_d, e) = engine();
    hosted(&e, "r");
    let r = e.repo("r").unwrap();
    let store = r.store();
    let put = |path: &str, content: &str, refs: &[Digest]| {
        let (sha, n) = store.put_bytes(content.as_bytes()).unwrap();
        let refs: Vec<String> = refs.iter().map(Digest::hex).collect();
        let entry = Entry::blob(sha, n, json!({ "refs": refs }));
        let p = e
            .preview("r", "t", |_, ed| {
                ed.put(path, entry)?;
                Ok("put".into())
            })
            .unwrap();
        e.apply(&p, "t").unwrap();
        sha
    };
    let (side, _) = store.put_bytes(b"hello metadata").unwrap();
    let one = put("p/hello_1", "hello one", &[side]);
    let shared = put("p/acme_1", "same", &[]);
    put("q/acme_2", "same", &[]);
    e.label("r", "old", None, "", false, "t").unwrap();
    let before = e.state_marks(r.id).unwrap();
    let p = e.plan_remove("r", &["p/hello_1".into()], "t").unwrap();
    e.apply(&p, "t").unwrap();
    let marks = e.state_marks(r.id).unwrap();
    assert_eq!(marks, (before.0, before.1 + 1, before.2 + 1));

    let hello = ("hello".to_string(), "1".to_string());
    let files = e
        .quarantined_files(&r, &pairs(&[("hello", "1"), ("acme", "1")]))
        .unwrap();
    assert_eq!(files.get(&one), Some(&hello));
    assert_eq!(files.get(&side), Some(&hello));
    assert!(!files.contains_key(&shared), "acme 2 has it too: {files:?}");
    let files = e
        .quarantined_files(&r, &pairs(&[("acme", "1"), ("acme", "2")]))
        .unwrap();
    assert!(files.contains_key(&shared) && !files.contains_key(&one));
    assert!(e.quarantined_files(&r, &pairs(&[])).unwrap().is_empty());

    // Retention takes the versions that held hello 1.
    e.update_settings("r", &json!({"keep_versions": 1, "keep_days": 0}))
        .unwrap();
    e.unlabel("r", "old").unwrap();
    put("p/hello_2", "hello two", &[]);
    let fewer = e.state_marks(r.id).unwrap();
    assert_eq!((fewer.0, fewer.1), (marks.0, marks.1 + 1));
    assert!(fewer.2 < marks.2, "{fewer:?} {marks:?}");
    let files = e.quarantined_files(&r, &pairs(&[("hello", "1")])).unwrap();
    assert!(files.is_empty(), "{files:?}");
    assert!(matches!(e.state_marks(999), Err(Error::NotFound(_))));
}
