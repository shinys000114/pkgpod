// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's state in one document: its version, packages (by
//! name) and files, downloads and, for a mirror, its syncs; for a
//! group, how many repositories it reads. The status API and the badges
//! read it.

use pkgpod_engine::{Kind, RepoInfo};
use serde_json::{Value, json};

use crate::{App, Result};

/// Days the download counts in a status cover.
pub const DAYS: i64 = 30;

/// The status as the counts written so far have it (callers that want
/// the last few seconds' downloads too flush first). Its packages are
/// counted by name, as the console counts them (one package in 22 files
/// is 1), its files apart. A group holds nothing of its own, its
/// members do: it says how many it lists (`members`, not which), and
/// has no version and no counts, where its own catalog would say empty.
pub fn status(app: &App, r: &RepoInfo, package: Option<&str>) -> Result<Value> {
    let group = r.kind == Kind::Group;
    let cur = if group { None } else { app.engine.current(r)? };
    let (packages, files) = if group {
        (Value::Null, Value::Null)
    } else {
        let (names, files): (i64, i64) = app.db.read(|c| {
            c.query_row(
                "SELECT COUNT(DISTINCT c.name), COUNT(*) FROM catalog c
                 JOIN repos r ON r.id = c.repo WHERE r.name = ?1",
                [&r.name],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
        })?;
        (json!(names), json!(files))
    };
    // Who may read it: a group as the least open of it and every member
    // it lists.
    let vis = crate::serving::visibility(app, r);
    let mut v = json!({
        "repo": r.name,
        "format": r.format,
        "kind": r.kind,
        "visibility": vis.as_str(),
        "version": cur.as_ref().map(|v| json!({"seq": v.seq, "created": v.created, "summary": v.summary})),
        "packages": packages,
        "files": files,
        "downloads": crate::serving::stats::total(app, &r.name, DAYS, None)?,
        "sync": Value::Null,
        // On a storage found offline (or, a group, listing one): it
        // answers 503 until the storage is back.
        "offline": crate::api::storages::offline(app, r),
        "ok": true,
    });
    if group {
        v["members"] = json!(r.setting_list("members").len());
    }
    if r.kind == Kind::Mirror {
        // Its last good sync as what it serves says, not its jobs
        // (pruned, and not in a dump): with none listed, that one.
        let st = crate::serving::mirrors::SyncState::of(app, r)?;
        let last_ok = st.good.as_ref().map(|g| g.at);
        // A mirror has no catalog: the pool files its last good sync
        // counted (its indexes list), or nothing when it counts none.
        v["packages"] = Value::Null;
        v["files"] = st
            .good
            .as_ref()
            .and_then(|g| g.files)
            .map_or(Value::Null, |n| json!(n));
        let next = crate::jobs::next_run_at(app, r).map(|t| t.timestamp().as_second());
        v["sync"] = match (&st.last, &st.good) {
            (Some(j), _) => json!({
                "state": j.state,
                "started": j.started,
                "finished": j.finished,
                "summary": j.summary,
                // The sync the server stopped under that it runs again.
                "retry_of": j.retry_of,
                "last_ok": last_ok,
                "next": next,
            }),
            (None, Some(g)) => json!({
                "state": "ok",
                "started": null,
                "finished": g.at,
                "summary": g.summary,
                "retry_of": null,
                "last_ok": last_ok,
                "next": next,
            }),
            (None, None) => json!({
                "state": null,
                "started": null,
                "finished": null,
                "summary": null,
                "retry_of": null,
                "last_ok": null,
                "next": next,
            }),
        };
        v["ok"] = json!(st.ok());
    }
    if v["offline"] == true {
        v["ok"] = json!(false);
    }
    if let Some(name) = package {
        let versions = if group {
            None
        } else {
            Some(app.engine.package_versions(&r.name, name)?)
        };
        v["package"] = json!({
            "name": name,
            "latest": versions.as_ref().and_then(|v| v.last()),
            "versions": versions.as_ref().map(Vec::len),
            "downloads": crate::serving::stats::total(app, &r.name, DAYS, Some(name))?,
        });
    }
    Ok(v)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::serving::proxy::tests::app;
    use pkgpod_engine::NewRepo;

    pub(crate) fn repo(app: &App, name: &str, kind: Kind, settings: Value) -> RepoInfo {
        let n = NewRepo {
            name: name.into(),
            format: "npm".into(),
            kind,
            storage: None,
            settings,
        };
        app.engine.create_repo(n, "test").unwrap()
    }

    /// A group holds nothing of its own: it says what it is and how many
    /// repositories it reads, and counts no version and no packages.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_group_s_status_says_its_members() {
        let (_d, app) = app();
        let a = repo(&app, "a", Kind::Hosted, json!({}));
        repo(&app, "b", Kind::Hosted, json!({}));
        repo(&app, "gone", Kind::Hosted, json!({}));
        let members = json!({"members": ["a", "b", "gone"]});
        let g = repo(&app, "g", Kind::Group, members);
        // Deleted under the engine, still listed.
        app.engine.delete_repo("gone").unwrap();
        let st = status(&app, &g, None).unwrap();
        assert_eq!(
            (&st["kind"], &st["members"]),
            (&json!("group"), &json!(3)),
            "{st}"
        );
        let none = st["version"].is_null() && st["packages"].is_null() && st["files"].is_null();
        assert!(none, "{st}");
        assert_eq!(st["ok"], true, "{st}");
        let st = status(&app, &g, Some("hello")).unwrap();
        let p = &st["package"];
        assert_eq!(p["name"], "hello", "{st}");
        assert!(p["latest"].is_null() && p["versions"].is_null(), "{st}");
        // A hosted repository counts what it holds, and lists no members.
        let st = status(&app, &a, Some("hello")).unwrap();
        assert_eq!(
            (&st["packages"], &st["files"], &st["package"]["versions"]),
            (&json!(0), &json!(0), &json!(0))
        );
        assert!(st.get("members").is_none(), "{st}");
    }
}
