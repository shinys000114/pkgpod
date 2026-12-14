// SPDX-License-Identifier: AGPL-3.0-only

//! A group's page: one address for its members, read in order; its
//! members as far as the viewer may see them
//! ([`crate::serving::group::sees_member`]), their order changed by
//! its admins as the engine lets it, where uploads through it go, and
//! where a package would come from ([`crate::serving::group::which`]).

use pkgpod_engine::RepoInfo;
use pkgpod_engine::group::{deploy_setting, member_repo};

use super::*;

#[derive(Template)]
#[template(path = "repo_group.html")]
pub(crate) struct RepoGroupPage {
    pub(crate) s: Shell,
    pub(crate) h: RepoHead,
    pub(crate) what: String,
    /// How many members it lists.
    pub(crate) count: usize,
    /// Its members that fail, in words (none: none fails).
    pub(crate) failing: Option<GroupFailing>,
}

/// A group's members that fail: who, and what still installs.
pub(crate) struct GroupFailing {
    /// "1 member is failing".
    pub(crate) head: String,
    pub(crate) text: String,
    /// The first failing member, to open (empty: the viewer may not).
    pub(crate) href: String,
    pub(crate) open: String,
}

/// A group's tabs: what it reads, in order, and, to its admins, its
/// settings.
pub(crate) fn group_tabs(r: &RepoInfo, can_admin: bool) -> Vec<TabLink> {
    let n = &r.name;
    let mut v = vec![tab("members", "Members", format!("/r/{n}/members"))];
    // Settings, and who has access in them, for its admins; its
    // parts answer the others as before.
    let settings = if can_admin { "Settings" } else { "" };
    v.push(tab("settings", settings, format!("/r/{n}/settings")));
    if can_admin {
        v.push(tab("access", "", format!("/r/{n}/access")));
    }
    v
}

/// A group's numbers: none, as its page says them in words
/// ([`group_page`]).
pub(crate) fn group_stats(_app: &App, _c: &Caller, _r: &RepoInfo) -> Vec<Stat> {
    vec![]
}

/// Names in a sentence: "a", "a and b", "a, b and c".
pub(crate) fn and_words(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The members group `r` lists, as `c` may see them, in a sentence:
/// "team-pypi and pypi", "team-pypi and 1 other member", "2 members".
fn members_sentence(shown: &[String], hidden: usize) -> String {
    let s = if hidden == 1 { "" } else { "s" };
    match (shown.is_empty(), hidden) {
        (_, 0) => and_words(shown),
        (true, n) => format!("{n} member{s}"),
        (false, n) => format!("{} and {n} other member{s}", shown.join(", ")),
    }
}

/// Group `g`'s proxy members whose upstream fails, in its order.
pub(crate) fn failing_members(app: &App, g: &RepoInfo) -> Vec<RepoInfo> {
    g.setting_list("members")
        .iter()
        .filter_map(|m| app.engine.repo(member_repo(m)).ok())
        .filter(|m| {
            m.kind == Kind::Proxy
                && !m.setting_bool("offline")
                && app.upstreams.state(m.id).failing_since.is_some()
        })
        .collect()
}

/// What group `g`'s failing members mean to `c`: of those it sees
/// ([`crate::serving::group::sees_member`]), as the home page's row
/// counts them; none where it sees none failing.
fn group_failing(app: &App, c: &Caller, g: &RepoInfo) -> Option<GroupFailing> {
    let seen = |m: &str| crate::serving::group::sees_member(app, c, g, m);
    let failing: Vec<RepoInfo> = failing_members(app, g)
        .into_iter()
        .filter(|p| seen(&p.name))
        .collect();
    let n = failing.len();
    let head = match n {
        0 => return None,
        1 => "1 member is failing".to_string(),
        n => format!("{n} members are failing"),
    };
    let reach = |p: &RepoInfo| {
        let host = crate::serving::proxy::upstream_host(p);
        match sees_upstream(app, c, p) && !host.is_empty() {
            true => host,
            false => "its upstream".into(),
        }
    };
    let said: Vec<String> = failing
        .iter()
        .map(|p| format!("{} cannot reach {}", p.name, reach(p)))
        .collect();
    // What still installs: what its own members have, and what the
    // failing ones keep.
    let own: Vec<String> = g
        .setting_list("members")
        .iter()
        .map(|m| member_repo(m).to_string())
        .filter(|m| seen(m))
        .filter(|m| {
            app.engine
                .repo(m)
                .is_ok_and(|r| matches!(r.kind, Kind::Hosted | Kind::Mirror))
        })
        .collect();
    let kept: Vec<String> = failing.iter().map(|p| p.name.clone()).collect();
    let still = match own.is_empty() {
        false => format!(
            "Names found in {} or kept in {} still install.",
            own.join(" or "),
            kept.join(" or ")
        ),
        true => format!("Names kept in {} still install.", kept.join(" or ")),
    };
    let mut first_said = said.join("; ");
    first_said.push_str(". ");
    // Opened: the first it may read itself.
    let open = failing
        .iter()
        .find(|p| crate::serving::role(app, c, p).is_some());
    Some(GroupFailing {
        head,
        text: format!("{first_said}{still}"),
        href: open.map(|p| format!("/r/{}", p.name)).unwrap_or_default(),
        open: open.map(|p| format!("Open {}", p.name)).unwrap_or_default(),
    })
}

/// Group `r`'s page, its head `h` drawn for `c`. Blocking.
pub(crate) fn group_page(app: &App, c: &Caller, s: Shell, h: RepoHead, r: &RepoInfo) -> Response {
    let (shown, hidden) = crate::serving::group::shown_members(app, c, r);
    let count = shown.len() + hidden;
    let what = match count {
        0 => format!(
            "A group with no members yet: one address for the repositories it is to read. {}",
            super::repo_proxy::who_reads(app, r)
        ),
        _ => format!(
            "One address for {}. Looks in this order. Most people install from here. {}",
            members_sentence(&shown, hidden),
            super::repo_proxy::who_reads(app, r)
        ),
    };
    render(&RepoGroupPage {
        s,
        what,
        count,
        // Which members fail, and why: not to who has not logged in.
        failing: match c.is_anonymous() {
            true => None,
            false => group_failing(app, c, r),
        },
        h,
    })
}

// ---- Members: what it reads, in order ----

#[derive(Template)]
#[template(path = "members.html")]
pub(crate) struct MembersPart {
    pub(crate) repo: String,
    /// The members the viewer may see, in the group's order.
    pub(crate) rows: Vec<MemberLine>,
    /// How many others there are, in words (empty: none).
    pub(crate) hidden: String,
    pub(crate) can_admin: bool,
    /// Why moves are off, each once (its id, its words).
    pub(crate) whys: Vec<(String, String)>,
    /// Where uploads through it go: to choose, for its admins (none: the
    /// format's groups take none).
    pub(crate) deploy: Vec<(String, String, bool)>,
    /// Where uploads go, in words, to others (empty: say nothing).
    pub(crate) deploy_said: String,
    /// The format names packages: where one would come from is asked.
    pub(crate) lookup: bool,
    /// Lane p (P12a): the list as shown, which each change is made
    /// from (comma-separated); the repositories offered to add.
    pub(crate) expect: String,
    pub(crate) found: Vec<super::member_edit::Pick>,
}

pub(crate) struct MemberLine {
    pub(crate) ord: usize,
    /// As the group lists it (`name@label` where pinned).
    pub(crate) name: String,
    /// Its page, where the viewer may read it (else empty).
    pub(crate) href: String,
    pub(crate) kind: &'static str,
    pub(crate) state: Sentence,
    pub(crate) up: MemberMove,
    pub(crate) down: MemberMove,
    /// Lane p (P12a): what taking it out sends (hx-vals; empty: not
    /// the viewer's to).
    pub(crate) remove: String,
}

/// A move of a member, one place up or down.
#[derive(Default)]
pub(crate) struct MemberMove {
    /// What the move saves (hx-vals); empty: no such move.
    pub(crate) vals: String,
    /// Why it is off: its reason's id in [`MembersPart::whys`] (empty:
    /// it is not).
    pub(crate) off: String,
    /// The reason, as the button's title.
    pub(crate) why: String,
}

/// The reason given where the engine refuses a proxy before a hosted
/// or mirror member.
pub(crate) const OWN_FIRST: &str =
    "Your own packages come first: a proxy cannot be read before them.";

/// A sentence with no link.
fn said(text: impl Into<String>, state: &'static str) -> Sentence {
    Sentence {
        text: text.into(),
        state,
        href: String::new(),
        link: "",
    }
}

/// A member's kind, as its row says it.
fn kind_title(k: Kind) -> &'static str {
    match k {
        Kind::Hosted => "Hosted",
        Kind::Mirror => "Mirror",
        Kind::Proxy => "Proxy",
        Kind::Group => "Group",
    }
}

/// Member `m`'s state in a sentence, as `c` is shown it, at `now`: a
/// mirror's to who has not logged in as its own page tells them, its
/// last good sync alone ([`synced_sentence`]); a mirror's last good sync
/// as the tree it serves says ([`crate::serving::mirrors::served`]),
/// not its jobs (pruned, and not in a dump).
fn member_state(app: &App, c: &Caller, m: &RepoInfo, now: i64) -> Sentence {
    match m.kind {
        Kind::Mirror if c.is_anonymous() => {
            let good = crate::serving::mirrors::served(app, m).map(|g| g.at);
            synced_sentence(good, None, now)
        }
        Kind::Hosted => match app.engine.current(m).ok().flatten() {
            Some(v) => said(format!("Updated {}", since(v.created, now)), "ok"),
            None => said("Nothing uploaded yet", ""),
        },
        Kind::Mirror => match last_sync(app, m, None) {
            Some(j) if j.state == "failed" => said("Its last sync failed", "bad"),
            Some(j) if j.state == "running" => said("Syncing", "run"),
            // Done, queued, stopped or none listed: the tree it serves.
            _ => match crate::serving::mirrors::served(app, m) {
                Some(g) => said(format!("Synced {}", since(g.at, now)), "ok"),
                None => said("Not synced yet", ""),
            },
        },
        Kind::Proxy => {
            let used = app
                .engine
                .cache_counts()
                .ok()
                .and_then(|x| x.get(&m.name).map(|e| e.2))
                .unwrap_or(0);
            proxy_state(app, c, m, used, now)
        }
        Kind::Group => said("A group: not read", "bad"),
    }
}

pub(crate) async fn members_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
) -> Response {
    let (app2, c) = (app.clone(), v.caller.clone());
    api::blocking(&app, move |_| members_view(&app2, &c, &repo))
        .await
        .unwrap_or_else(|e| v.part_err(e))
}

/// Group `repo`'s Members part, as `c` is shown it. Blocking.
pub(crate) fn members_view(app: &App, c: &Caller, repo: &str) -> Result<Response> {
    let g = app.repo_for(c, repo, Role::Read)?;
    let now = pkgpod_base::now();
    let can_admin = crate::serving::role(app, c, &g) == Some(Role::Admin);
    let listed = g.setting_list("members");
    let deploy = deploy_setting(&g.settings).to_string();
    let mut whys: Vec<(String, String)> = Vec::new();
    // A move: the list with members `i` and `j` swapped, as the engine
    // takes it or why not.
    let mut moved = |i: usize, j: usize, dir: &str| -> MemberMove {
        let mut to = listed.clone();
        to.swap(i, j);
        match app.engine.check_group(
            &g.name,
            &g.format,
            pkgpod_engine::Listed::Changed(&listed),
            &to,
            &deploy,
        ) {
            Ok(()) => MemberMove {
                vals:
                    json!({"op": "move", "name": listed[i], "dir": dir, "expect": listed.join(",")})
                        .to_string(),
                ..MemberMove::default()
            },
            Err(e) => {
                let words = e.to_string();
                let why = if words.contains("is a proxy, listed before") {
                    OWN_FIRST.to_string()
                } else if words.starts_with("deploy:") {
                    format!("Uploads through this address go to {deploy}, so it stays first.")
                } else {
                    words
                };
                let id = match whys.iter().position(|(_, w)| *w == why) {
                    Some(k) => whys[k].0.clone(),
                    None => {
                        let id = format!("members-why-{}", whys.len());
                        whys.push((id.clone(), why.clone()));
                        id
                    }
                };
                MemberMove {
                    off: id,
                    why,
                    ..MemberMove::default()
                }
            }
        }
    };
    let n = listed.len();
    let mut rows = Vec::new();
    let mut hidden = 0;
    for (i, m) in listed.iter().enumerate() {
        if !crate::serving::group::sees_member(app, c, &g, m) {
            hidden += 1;
            continue;
        }
        let info = app.engine.repo(member_repo(m)).ok();
        let readable = info
            .as_ref()
            .is_some_and(|r| crate::serving::role(app, c, r).is_some());
        let (up, down) = match can_admin {
            true => (
                if i > 0 {
                    moved(i, i - 1, "up")
                } else {
                    MemberMove::default()
                },
                if i + 1 < n {
                    moved(i, i + 1, "down")
                } else {
                    MemberMove::default()
                },
            ),
            false => (MemberMove::default(), MemberMove::default()),
        };
        rows.push(MemberLine {
            ord: i + 1,
            name: m.clone(),
            href: match readable {
                true => format!("/r/{}", member_repo(m)),
                false => String::new(),
            },
            kind: info.as_ref().map_or("Not there", |r| kind_title(r.kind)),
            state: match &info {
                Some(r) if readable => member_state(app, c, r, now),
                Some(_) => said("Read through the group only", ""),
                None => said("Not there: the group skips it", "bad"),
            },
            up,
            down,
            remove: match can_admin {
                true => json!({"op": "remove", "name": m, "expect": listed.join(",")}).to_string(),
                false => String::new(),
            },
        });
    }
    let s = if hidden == 1 { "" } else { "s" };
    let hidden_words = match hidden {
        0 => String::new(),
        n if rows.is_empty() => format!("{n} member{s}, not named here"),
        n => format!("And {n} other member{s}, not named here"),
    };
    // Where uploads through it go: its first member, hosted, or nowhere.
    let deploys = app.engine.format(&g.format).is_ok_and(|f| f.deploys());
    let choices = match can_admin {
        true => deploy_choices(app, &g, &listed, &deploy),
        false => Vec::new(),
    };
    let deploy_said = match (can_admin, deploys, app.engine.deploy_of(&g)) {
        (false, true, Some(d)) if crate::serving::group::sees_member(app, c, &g, &d.name) => {
            format!("Uploads through this address go to {}.", d.name)
        }
        (false, true, Some(_)) => "Uploads through this address go to one of its members.".into(),
        (false, true, None) => "This address takes no uploads.".into(),
        _ => String::new(),
    };
    Ok(render(&MembersPart {
        repo: g.name.clone(),
        // Where a name would come from is for who has logged in.
        lookup: !c.is_anonymous() && crate::serving::group::names_packages(&g),
        rows,
        hidden: hidden_words,
        can_admin,
        whys,
        deploy: choices,
        deploy_said,
        expect: listed.join(","),
        found: match can_admin {
            true => super::member_edit::picks(app, c, &g, &listed, ""),
            false => Vec::new(),
        },
    }))
}

/// Where uploads through group `g` may go, as its admin picks it, with
/// its members `listed` and its `deploy` setting: its first member when
/// that is a hosted one, the one set when it is another, or nowhere;
/// each (value, words, chosen). None where its format's groups take no
/// uploads.
pub(crate) fn deploy_choices(
    app: &App,
    g: &RepoInfo,
    listed: &[String],
    deploy: &str,
) -> Vec<(String, String, bool)> {
    if !app.engine.format(&g.format).is_ok_and(|f| f.deploys()) {
        return Vec::new();
    }
    let first = listed.first().map(String::as_str).unwrap_or("");
    let first_hosted =
        !first.contains('@') && app.engine.repo(first).is_ok_and(|r| r.kind == Kind::Hosted);
    let mut choices = Vec::new();
    if first_hosted {
        choices.push((first.to_string(), first.to_string(), deploy == first));
    }
    if !deploy.is_empty() && deploy != first {
        choices.push((
            deploy.to_string(),
            format!("{deploy} (not first: takes none)"),
            true,
        ));
    }
    choices.push((
        String::new(),
        "Nowhere (refuse uploads)".into(),
        deploy.is_empty(),
    ));
    choices
}

// ---- Where a package would come from ----

#[derive(Template)]
#[template(path = "group_which.html")]
pub(crate) struct WhichPart {
    pub(crate) text: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct WhichQ {
    #[serde(default)]
    pub(crate) name: String,
}

/// Where package `name` would come from through a group, in a sentence,
/// asking no upstream ([`crate::serving::group::which`]): its members
/// named as far as the viewer may see them. No name: nothing said.
pub(crate) async fn which_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<WhichQ>,
) -> Response {
    let (app2, c, repo2) = (app.clone(), v.caller.clone(), repo.clone());
    let g = match api::blocking(&app, move |_| app2.repo_for(&c, &repo2, Role::Read)).await {
        Ok(g) => g,
        Err(e) => return err_part(e),
    };
    let name = q.name.trim();
    if g.kind != Kind::Group || name.is_empty() {
        return render(&WhichPart {
            text: String::new(),
        });
    }
    let text = match crate::serving::group::which(&app, &g, name).await {
        None => format!("“{name}” is not a package name here."),
        Some(w) => {
            let (app2, c, g2) = (app.clone(), v.caller.clone(), g.clone());
            let name = name.to_string();
            api::blocking(&app, move |_| Ok(which_words(&app2, &c, &g2, &name, &w)))
                .await
                .unwrap_or_default()
        }
    };
    render(&WhichPart { text })
}

/// Where package `name` would come from, in words for `c`
/// ([`which_part`]): the member, and those before it that have not got
/// it.
fn which_words(
    app: &App,
    c: &Caller,
    g: &RepoInfo,
    name: &str,
    w: &crate::serving::group::Which,
) -> String {
    use crate::serving::group::Source;
    let seen = |i: usize| crate::serving::group::sees_member(app, c, g, &w.members[i].0);
    let named = |i: usize| match seen(i) {
        true => w.members[i].0.clone(),
        false => "a member you may not see".to_string(),
    };
    let not: Vec<String> = w
        .not
        .iter()
        .filter(|i| seen(**i))
        .map(|i| named(*i))
        .collect();
    let rest = match not.len() {
        0 => ".".to_string(),
        1 => format!(": {} has no “{name}”.", not[0]),
        _ => format!(": {} have no “{name}”.", and_words(&not)),
    };
    match w.source {
        Source::Has(i) if w.members[i].1 == Kind::Proxy => {
            format!("{} (kept there){rest}", named(i))
        }
        Source::Has(i) => format!("{}{rest}", named(i)),
        Source::Upstream(i) => format!(
            "{} (asked from the upstream when someone installs it){rest}",
            named(i)
        ),
        Source::Offline(i) => format!(
            "Nowhere now ({} is offline and has not kept it){rest}",
            named(i)
        ),
        Source::NotFound => format!("No member has “{name}”."),
        Source::Blocked => format!("Nowhere: this group blocks “{name}”."),
        Source::Held => format!(
            "Nowhere: “{name}” is one of the group's own, which no hosted member has now; it never comes from a proxy."
        ),
        Source::Reserved => format!(
            "Nowhere: the group keeps “{name}” for its own members; it never comes from a proxy."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_in_a_sentence() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(and_words(&v(&["a"])), "a");
        assert_eq!(and_words(&v(&["a", "b"])), "a and b");
        assert_eq!(and_words(&v(&["a", "b", "c"])), "a, b and c");
        assert_eq!(members_sentence(&v(&["a", "b"]), 0), "a and b");
        assert_eq!(members_sentence(&v(&["a"]), 1), "a and 1 other member");
        assert_eq!(members_sentence(&[], 2), "2 members");
    }
}
