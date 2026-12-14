// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): a group's members changed in place from its Members
//! tab (added first or last, removed, moved), each change sent with the
//! list it was made from (`expect_members`), so that one made meanwhile
//! is not written over; a member repository's groups, and its admins
//! taking it out of one they do not administer (leaving).

use super::*;
use pkgpod_engine::RepoInfo;
use pkgpod_engine::group::member_repo;

/// Most repositories offered to add at once.
const PICKS: usize = 12;

/// A repository offered to add to a group: its name and what it is;
/// why it cannot join (empty: it can).
pub(crate) struct Pick {
    pub(crate) name: String,
    pub(crate) what: String,
    pub(crate) why: String,
}

/// The repositories `c` may read that group `g` (listing `listed`)
/// does not, whose name holds `q`: those that can join first, then
/// those that cannot, with why. Blocks.
pub(crate) fn picks(app: &App, c: &Caller, g: &RepoInfo, listed: &[String], q: &str) -> Vec<Pick> {
    let q = q.trim().to_ascii_lowercase();
    let g_title = app
        .engine
        .format(&g.format)
        .map(|f| f.title().to_string())
        .unwrap_or_else(|_| g.format.clone());
    let mut out: Vec<Pick> = app
        .engine
        .repos()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.name != g.name && r.name.to_ascii_lowercase().contains(&q))
        .filter(|r| !listed.iter().any(|m| member_repo(m) == r.name))
        .filter(|r| crate::serving::role(app, c, r).is_some())
        .map(|r| {
            let title = app
                .engine
                .format(&r.format)
                .map(|f| f.title().to_string())
                .unwrap_or_else(|_| r.format.clone());
            let why = if r.format != g.format {
                format!(
                    "{} is {title}: a group reads one format, and {} reads {g_title}.",
                    r.name, g.name
                )
            } else if r.kind == Kind::Group {
                format!("{} is a group: groups are not members.", r.name)
            } else if !crate::serving::visibility(app, &r).is_public()
                && crate::serving::role(app, c, &r) < Some(Role::Admin)
            {
                format!("Adding {} needs admin on it: it is not public.", r.name)
            } else {
                String::new()
            };
            let kind = match r.kind {
                Kind::Hosted => "Hosted",
                Kind::Mirror => "Mirror",
                Kind::Proxy => "Proxy",
                Kind::Group => "Group",
            };
            let what = match r.format == g.format {
                true => format!("{kind} · {title}"),
                false => format!("{kind} · {title}: not {g_title}"),
            };
            Pick {
                name: r.name,
                what,
                why,
            }
        })
        .collect();
    out.sort_by_key(|p| !p.why.is_empty());
    out.truncate(PICKS);
    out
}

#[derive(Template)]
#[template(path = "member_pick.html")]
pub(crate) struct PickPart {
    pub(crate) found: Vec<Pick>,
}

#[derive(Deserialize, Default)]
pub(crate) struct PickQ {
    #[serde(default)]
    q: String,
}

/// GET `/r/{repo}/members/pick?q=`: the repositories group `repo`'s
/// admin may add, found by name.
pub(crate) async fn pick_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<PickQ>,
) -> Response {
    let (app2, c) = (app.clone(), v.caller.clone());
    api::blocking(&app, move |_| {
        let g = app2.repo_for(&c, &repo, Role::Admin)?;
        let listed = g.setting_list("members");
        Ok(render(&PickPart {
            found: picks(&app2, &c, &g, &listed, &q.q),
        }))
    })
    .await
    .unwrap_or_else(|e| v.part_err(e))
}

/// A refused change of the members, said above them.
#[derive(Template)]
#[template(path = "member_said.html")]
pub(crate) struct MemberSaid {
    pub(crate) repo: String,
    /// Someone changed the list meanwhile: reload.
    pub(crate) stale: bool,
    pub(crate) text: String,
    /// The same member, added last instead (a proxy refused first).
    pub(crate) last: String,
    pub(crate) expect: String,
}

/// The list `listed` changed by `form` (op add, remove or move), and
/// what the toast says of it; why not where the form names nothing.
pub(crate) fn changed_list(
    listed: &[String],
    form: &[(String, String)],
) -> std::result::Result<(Vec<String>, String), String> {
    let name = form_get(form, "name").trim().to_string();
    let name = match name.is_empty() {
        true => form_get(form, "q").trim().to_string(),
        false => name,
    };
    if name.is_empty() {
        return Err("Name a repository to add.".into());
    }
    let mut to = listed.to_vec();
    let at = listed.iter().position(|m| *m == name);
    match (form_get(form, "op"), at) {
        ("add", Some(_)) => Err(format!("{name} is a member already.")),
        ("add", None) if form_get(form, "at") == "first" => {
            to.insert(0, name.clone());
            Ok((to, format!("Added {name}, read first.")))
        }
        ("add", None) => {
            to.push(name.clone());
            Ok((to, format!("Added {name}, read last.")))
        }
        ("remove", Some(i)) => {
            to.remove(i);
            Ok((to, format!("Took {name} out.")))
        }
        ("move", Some(i)) => {
            let up = form_get(form, "dir") == "up";
            let j = match up {
                true => i.checked_sub(1),
                false => Some(i + 1).filter(|j| *j < to.len()),
            };
            let Some(j) = j else {
                return Err(format!("{name} cannot move further."));
            };
            to.swap(i, j);
            let dir = if up { "up" } else { "down" };
            Ok((to, format!("Moved {name} {dir}.")))
        }
        (_, None) => Err(format!("{name} is not a member.")),
        _ => Err("Add, remove or move a member.".into()),
    }
}

/// The list a form says it was made from (`expect`, comma-separated).
fn expected(form: &[(String, String)]) -> Vec<String> {
    form_get(form, "expect")
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(String::from)
        .collect()
}

/// POST `/c/r/{repo}/members` (`op` add, remove or move; `name`; `at`
/// first or last; `dir` up or down; `expect`, the list as shown): group
/// `repo`'s members changed in place. Done: the Members tab drawn again
/// in its place, with a toast; refused: why, above it.
pub(crate) async fn members_change(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let expect = expected(&form);
    let said = |stale: bool, text: String, last: String| {
        render(&MemberSaid {
            repo: repo.clone(),
            stale,
            text,
            last,
            expect: expect.join(","),
        })
    };
    // Made from the list as it was shown: a change meanwhile is the
    // API's to find (409).
    let (to, toast) = match changed_list(&expect, &form) {
        Ok(x) => x,
        Err(why) => return said(false, why, String::new()),
    };
    let res = api::repo_patch(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(Default::default()),
        Json(api::PatchReq {
            settings: json!({ "members": to }),
            expect_members: Some(expect.clone()),
            ..Default::default()
        }),
    )
    .await;
    match res {
        Ok(_) => {
            let (app2, c, g) = (app.clone(), v.caller.clone(), repo.clone());
            let mut r = api::blocking(&app, move |_| members_view(&app2, &c, &g))
                .await
                .unwrap_or_else(err_part);
            let h = r.headers_mut();
            h.insert("HX-Retarget", HeaderValue::from_static("#members"));
            h.insert("HX-Reswap", HeaderValue::from_static("outerHTML"));
            super::plans::triggered(&mut r, json!({ "pkgpod-toast": toast }));
            r
        }
        Err(Error::Stale { .. }) => said(
            true,
            "Someone changed the members while you were editing. Nothing of yours was saved: reload to see the list as it is, then make your change again.".into(),
            String::new(),
        ),
        Err(e) => {
            let words = told(e);
            let name = form_get(&form, "name");
            if words.contains("is a proxy, listed before") && form_get(&form, "op") == "add" {
                let text = format!("Not added. {OWN_FIRST} {words}");
                return said(false, text, name.to_string());
            }
            let what = match form_get(&form, "op") {
                "add" => "Not added",
                "remove" => "Not taken out",
                _ => "Not moved",
            };
            said(false, format!("{what}. {words}"), String::new())
        }
    }
}

/// A group a repository is in, as its page says it.
pub(crate) struct InGroup {
    pub(crate) name: String,
    /// Where it reads the repository (`read second, after ppa`).
    pub(crate) place: String,
    /// The viewer administers the repository and not the group: it may
    /// leave it; the list it leaves from, as the viewer is shown it.
    pub(crate) may_leave: bool,
    pub(crate) expect: String,
    /// The viewer administers the group: its members change there.
    pub(crate) manages: bool,
}

/// `first`, `second`, … `10th`.
fn ordinal(n: usize) -> String {
    match n {
        1 => "first".into(),
        2 => "second".into(),
        3 => "third".into(),
        4 => "fourth".into(),
        5 => "fifth".into(),
        n => format!("{n}th"),
    }
}

/// The groups `c` may read that read repository `r`, each with where
/// it reads it and what `c` may do there. Blocks.
pub(crate) fn groups_of(app: &App, c: &Caller, r: &RepoInfo) -> Vec<InGroup> {
    if c.is_anonymous() {
        return Vec::new();
    }
    let admin = crate::serving::role(app, c, r) == Some(Role::Admin);
    app.engine
        .repos()
        .unwrap_or_default()
        .into_iter()
        .filter(|g| g.kind == Kind::Group && g.format == r.format)
        .filter_map(|g| {
            let listed = g.setting_list("members");
            let i = listed.iter().position(|m| member_repo(m) == r.name)?;
            let role = crate::serving::role(app, c, &g)?;
            let (shown, _) = crate::serving::group::shown_of(app, c, &g, listed.clone());
            let place = match i {
                0 => "read first".to_string(),
                _ => match shown.iter().position(|m| *m == listed[i]) {
                    Some(k) if k > 0 => {
                        format!(
                            "read {}, after {}",
                            ordinal(i + 1),
                            member_repo(&shown[k - 1])
                        )
                    }
                    _ => format!("read {}", ordinal(i + 1)),
                },
            };
            let manages = role == Role::Admin;
            Some(InGroup {
                place,
                may_leave: admin && !manages,
                expect: shown.join(","),
                manages,
                name: g.name,
            })
        })
        .collect()
}

/// POST `/c/r/{repo}/leave` (`group`; `expect`, its members as shown):
/// repository `repo`'s admin takes it out of a group it does not
/// administer, as the API lets a member's admin.
pub(crate) async fn leave(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let group = form_get(&form, "group").to_string();
    let expect = expected(&form);
    // Only the repository's admins: what the group reads of it is
    // theirs to take back.
    let (app2, c, r2) = (app.clone(), v.caller.clone(), repo.clone());
    let admin = api::blocking(&app, move |_| {
        app2.repo_for(&c, &r2, Role::Admin).map(|_| ())
    })
    .await;
    if let Err(e) = admin {
        return err_part(e);
    }
    let kept: Vec<&String> = expect.iter().filter(|m| member_repo(m) != repo).collect();
    if kept.len() == expect.len() {
        return msg(false, format!("{repo} is not a member of {group}."));
    }
    let res = api::repo_patch(
        State(app.clone()),
        v.who(),
        Path(group.clone()),
        Query(Default::default()),
        Json(api::PatchReq {
            settings: json!({ "members": kept }),
            expect_members: Some(expect.clone()),
            ..Default::default()
        }),
    )
    .await;
    match res {
        Ok(_) => {
            let mut r = msg(true, format!("Left {group}: it reads {repo} no more."));
            super::plans::triggered(
                &mut r,
                json!({ "pkgpod-toast": format!("Left {group}."), "pkgpod-reload": true }),
            );
            r
        }
        Err(Error::Stale { .. }) => msg(
            false,
            format!("{group}'s members changed since this page was shown: reload it, then leave."),
        ),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(kv: &[(&str, &str)]) -> Vec<(String, String)> {
        kv.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Each change of the list made from it as shown: added first or
    /// last (a search's text standing for the name), taken out, moved
    /// one place, or why not.
    #[test]
    fn console_members_list_changes() {
        let l: Vec<String> = ["a", "b", "c"].iter().map(|x| x.to_string()).collect();
        let ok = |kv: &[(&str, &str)]| changed_list(&l, &form(kv)).unwrap();
        assert_eq!(ok(&[("op", "add"), ("name", "d")]).0, ["a", "b", "c", "d"]);
        let (to, said) = ok(&[("op", "add"), ("q", "d"), ("at", "first")]);
        assert_eq!(
            (to, said.as_str()),
            (
                vec!["d".into(), "a".into(), "b".into(), "c".into()],
                "Added d, read first."
            )
        );
        assert_eq!(ok(&[("op", "remove"), ("name", "b")]).0, ["a", "c"]);
        assert_eq!(
            ok(&[("op", "move"), ("name", "b"), ("dir", "up")]).0,
            ["b", "a", "c"]
        );
        assert_eq!(
            ok(&[("op", "move"), ("name", "b"), ("dir", "down")]).0,
            ["a", "c", "b"]
        );
        let no = |kv: &[(&str, &str)]| changed_list(&l, &form(kv)).unwrap_err();
        assert_eq!(
            no(&[("op", "add"), ("name", "a")]),
            "a is a member already."
        );
        assert_eq!(
            no(&[("op", "move"), ("name", "a"), ("dir", "up")]),
            "a cannot move further."
        );
        assert_eq!(no(&[("op", "remove"), ("name", "x")]), "x is not a member.");
        assert_eq!(no(&[("op", "add")]), "Name a repository to add.");
        assert_eq!(ordinal(2), "second");
        assert_eq!(expected(&form(&[("expect", "a, b,")])), ["a", "b"]);
    }
}
