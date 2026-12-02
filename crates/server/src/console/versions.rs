// SPDX-License-Identifier: AGPL-3.0-only

//! Versions, labels, activity and changes.

use super::*;

pub struct VersionRow {
    pub seq: i64,
    pub when: String,
    pub actor: String,
    pub summary: String,
    pub labels: Vec<String>,
    pub current: bool,
    /// Where its deploy came from ([`provenance_line`]); empty for none,
    /// or not shown.
    pub provenance: String,
}

/// A version's provenance, the claims its CI job's token said, as its
/// row shows it: `name value` each, in their order.
fn provenance_line(p: &Value) -> String {
    p.as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{k} {}", s(v)))
        .collect::<Vec<_>>()
        .join(" · ")
}

#[derive(Template)]
#[template(path = "versions.html")]
pub(crate) struct VersionsPart {
    pub(crate) repo: String,
    pub(crate) rows: Vec<VersionRow>,
    pub(crate) can_write: bool,
    /// Whether the viewer may protect and unprotect labels.
    pub(crate) can_admin: bool,
    /// Labels: name, version, the address clients use for it, whether
    /// it is protected.
    pub(crate) labels: Vec<(String, i64, String, bool)>,
    /// The protected labels' names: not removed.
    pub(crate) protected: Vec<String>,
}

pub(crate) async fn versions_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let res = api::versions(State(app.clone()), v.who(), Path(repo.clone())).await;
    let list = match json_of(res) {
        Ok(l) => l,
        Err(e) => return err_part(e),
    };
    let rows: Vec<VersionRow> = list
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, x)| VersionRow {
            seq: x["seq"].as_i64().unwrap_or(0),
            when: when(x["created"].as_i64()),
            actor: s(&x["actor"]),
            summary: s(&x["summary"]),
            labels: strs(&x["labels"]),
            current: i == 0,
            provenance: provenance_line(&x["provenance"]),
        })
        .collect();
    // The viewer's role, the address its labels are at and the labels,
    // read on a blocking thread.
    let (c, name, host) = (v.caller.clone(), repo.clone(), host_of(&headers));
    let read = api::blocking(&app, move |app| {
        let r = app.engine.repo(&name)?;
        let role = crate::serving::role(app, &c, &r);
        let base = base_url(app, &r, &r.setting_list("urls"), &host);
        Ok((role, base, app.engine.labels(&name)?))
    })
    .await;
    let (role, base, labels) = match read {
        Ok(x) => x,
        Err(e) => return err_part(e),
    };
    let (can_write, can_admin) = (role >= Some(Role::Write), role >= Some(Role::Admin));
    let labels: Vec<(String, i64, String, bool)> = labels
        .into_iter()
        .map(|l| {
            let url = format!("{base}@{}/", l.name);
            (l.name, l.version, url, l.protected)
        })
        .collect();
    let protected = labels.iter().filter(|l| l.3).map(|l| l.0.clone()).collect();
    render(&VersionsPart {
        repo,
        rows,
        can_write,
        can_admin,
        labels,
        protected,
    })
}

#[derive(Template)]
#[template(path = "activity.html")]
pub(crate) struct ActivityPart {
    pub(crate) rows: Vec<AuditRow>,
}

/// What was done to a repository (uploads, changes, settings, labels,
/// rights), for those who may change it, as they are shown it
/// ([`api::repo_audit`]): read on a blocking thread.
pub(crate) async fn activity_part(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let c = v.caller.clone();
    let rows = api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Write)?;
        api::repo_audit(app, &c, &r, 300)
    })
    .await;
    match rows {
        Ok(rows) => render(&ActivityPart {
            rows: rows.iter().map(audit_row).collect(),
        }),
        Err(e) => err_part(e),
    }
}

pub struct ChangeLine {
    pub sign: &'static str,
    pub path: String,
}

#[derive(Template)]
#[template(path = "changes.html")]
pub(crate) struct ChangesPart {
    pub(crate) title: String,
    pub(crate) lines: Vec<ChangeLine>,
    pub(crate) more: u64,
}

pub(crate) fn change_lines(v: &Value) -> (Vec<ChangeLine>, u64) {
    let lines: Vec<ChangeLine> = v["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| ChangeLine {
            sign: match c["change"].as_str() {
                Some("added") => "+",
                Some("removed") => "-",
                _ => "~",
            },
            path: s(&c["path"]),
        })
        .collect();
    let more = v["total_changes"]
        .as_u64()
        .unwrap_or(0)
        .saturating_sub(lines.len() as u64);
    (lines, more)
}

#[derive(Deserialize)]
pub(crate) struct DiffForm {
    pub(crate) from: String,
    #[serde(default)]
    pub(crate) to: String,
}

pub(crate) async fn diff_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<DiffForm>,
) -> Response {
    let res = api::diff(
        State(app),
        v.who(),
        Path(repo),
        Query(api::DiffQ {
            from: q.from,
            to: Some(q.to).filter(|t| !t.is_empty()),
        }),
    )
    .await;
    match json_of(res) {
        Ok(d) => {
            let (lines, more) = change_lines(&d);
            render(&ChangesPart {
                title: format!("Version {} → {}", s(&d["from"]), s(&d["to"])),
                lines,
                more,
            })
        }
        Err(e) => err_part(e),
    }
}

/// What version `seq` changed (against the one before it).
pub(crate) async fn changes_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<DiffForm>,
) -> Response {
    let seq: i64 = q.from.parse().unwrap_or(1);
    let res = api::diff(
        State(app),
        v.who(),
        Path(repo),
        Query(api::DiffQ {
            from: (seq - 1).max(1).to_string(),
            to: Some(seq.to_string()),
        }),
    )
    .await;
    match json_of(res) {
        Ok(d) => {
            let (lines, more) = change_lines(&d);
            render(&ChangesPart {
                title: format!("What version {seq} changed"),
                lines,
                more,
            })
        }
        Err(e) => err_part(e),
    }
}
