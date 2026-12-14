// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's page: what every kind shows at its top, the kind's
//! own page ([`super::repo_hosted`], [`super::repo_mirror`],
//! [`super::repo_proxy`], [`super::repo_group`]), and Upload & change.

use super::*;

pub struct UseLine {
    pub label: String,
    pub text: String,
}

/// What every kind's page shows at its top: its name and tags, its
/// numbers, its addresses and its tabs. Each kind's page
/// ([`RepoHostedPage`], [`RepoMirrorPage`], [`RepoProxyPage`],
/// [`RepoGroupPage`]) draws it in a template of its own.
pub struct RepoHead {
    pub name: String,
    pub format: String,
    pub format_title: String,
    /// Who may read it, as enforced: public and internal are tagged.
    pub visibility: &'static str,
    pub description: String,
    /// What signs it: the key's name; empty when it is not signed.
    pub signed: String,
    /// Its own page, for a public repository: its address.
    pub public_url: String,
    /// The viewer may upload here: the Upload button.
    pub can_write: bool,
    pub stats: Vec<Stat>,
    pub urls: Vec<String>,
    pub routed_hint: bool,
    pub tabs: Vec<TabLink>,
    pub active: String,
    pub active_part: String,
}

pub struct Stat {
    pub label: String,
    pub value: String,
}

pub struct TabLink {
    pub id: &'static str,
    pub label: String,
    pub part: String,
}

#[derive(Template)]
#[template(path = "use.html")]
pub(crate) struct UsePart {
    pub(crate) repo: String,
    /// The place shown (kept when a token is made).
    pub(crate) place: String,
    /// The way shown first.
    pub(crate) way: &'static str,
    /// What Pin a snapshot pins to (a time or a label; empty: no such
    /// way), the labels to choose from, and why what was asked is not.
    pub(crate) pin_at: String,
    pub(crate) pin_labels: Vec<String>,
    pub(crate) pin_note: String,
    /// The viewer may upload here (a token for it may write).
    pub(crate) can_write: bool,
    /// Set when the commands carry a token just made.
    pub(crate) token_note: String,
    /// What the places are called.
    pub(crate) noun: &'static str,
    /// Dists to show the usage for, the one shown marked.
    pub(crate) dists: Vec<(String, bool)>,
    /// The ways to use it ([`methods`]), and the lines beside them.
    pub(crate) ways: Vec<Method>,
    pub(crate) aside: Vec<UseLine>,
    /// What signs it: the key's name, the fingerprints signing now.
    pub(crate) key: Option<(String, Vec<String>)>,
    pub(crate) key_url: String,
    /// Its own page, for a public repository: its address.
    pub(crate) public_url: String,
    /// The viewer has not logged in: no token to make.
    pub(crate) guest: bool,
    /// Lane k (P12a): the setup.sh One line runs, and its lines (empty:
    /// no One line).
    pub(crate) one_script: String,
    pub(crate) one_lines: usize,
}

#[derive(Template)]
#[template(path = "actions.html")]
pub(crate) struct ActionsPart {
    pub(crate) name: String,
    pub(crate) format: String,
    pub(crate) mirror: bool,
    pub(crate) can_write: bool,
    pub(crate) can_sync: bool,
    pub(crate) next_run: String,
    /// Where a mirror syncs from; empty to who may not see it
    /// ([`crate::serving::sees_upstream`]).
    pub(crate) source: String,
    pub(crate) upload: Vec<FormField>,
    pub(crate) ops: Vec<OpForm>,
    pub(crate) other_repos: Vec<String>,
    /// The part asked for: `upload` (a drawer's), `more` (the rest), or
    /// all of it (empty).
    pub(crate) part: String,
    /// What one upload may hold, in words.
    pub(crate) limit: String,
}

/// Which part of Upload & change: `?part=upload` or `?part=more`.
#[derive(Deserialize, Default)]
pub(crate) struct PartQ {
    #[serde(default)]
    pub(crate) part: String,
}

pub struct OpForm {
    pub name: String,
    /// What it does, in words (the help's first sentence).
    pub title: String,
    pub help: String,
    pub fields: Vec<FormField>,
}

/// An operation's title, from its help: its first clause (to a `. `,
/// `: ` or `; `, or the end: not a `.` inside a word, as in a file
/// name), without a long remark in parentheses that ends it; and the
/// rest.
pub(crate) fn op_title(help: &str) -> (String, String) {
    let end = [". ", ": ", "; "]
        .iter()
        .filter_map(|p| help.find(p))
        .min()
        .unwrap_or_else(|| help.trim_end_matches(['.', ':', ';']).len());
    let clause = &help[..end];
    let cut = match clause.rfind('(') {
        Some(p) if end > 48 && clause.trim_end().ends_with(')') => p,
        _ => end,
    };
    let rest = help[cut..]
        .trim_start_matches(['.', ':', ';'])
        .trim()
        .to_string();
    (help[..cut].trim().to_string(), rest)
}

#[derive(Deserialize, Default)]
pub(crate) struct TabQ {
    #[serde(default)]
    pub(crate) tab: String,
    /// The version the Versions tab shows in detail.
    #[serde(default)]
    pub(crate) v: String,
    /// What the Packages tab is filtered by (a search's link to a
    /// mirror's packages): a name, a dist.
    #[serde(default)]
    pub(crate) q: String,
    #[serde(default)]
    pub(crate) dist: String,
    /// Lane l (P12a): the rest of the Packages and Cache tabs' filters,
    /// and the page they show (from 1) and its size.
    #[serde(default)]
    pub(crate) component: String,
    #[serde(default)]
    pub(crate) arch: String,
    #[serde(default)]
    pub(crate) at: String,
    #[serde(default)]
    pub(crate) place: String,
    #[serde(default)]
    pub(crate) page: String,
    #[serde(default)]
    pub(crate) per: String,
}

/// Whether a viewer who has not logged in may load `part`, a part of
/// repository `repo`'s page: its route is one of [`ANON_OK`].
pub(crate) fn anon_part(repo: &str, part: &str) -> bool {
    let path = part.split('?').next().unwrap_or_default();
    path.strip_prefix(&format!("/r/{repo}"))
        .is_some_and(|rest| ANON_OK.contains(&format!("/r/{{repo}}{rest}").as_str()))
}

pub(crate) fn host_of(h: &HeaderMap) -> String {
    h.get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// A tab of a repository's page: (id, label, fragment).
pub(crate) fn tab(id: &'static str, label: &str, part: String) -> TabLink {
    TabLink {
        id,
        label: label.to_string(),
        part,
    }
}

/// A number about a repository: its label, its value.
pub(crate) fn stat(label: &str, value: String) -> Stat {
    Stat {
        label: label.to_string(),
        value,
    }
}

pub(crate) async fn repo_page(
    st: St,
    AnonOk(v): AnonOk,
    repo: Path<String>,
    q: Query<TabQ>,
    headers: HeaderMap,
) -> Response {
    let s = v.shell("repos").await;
    page(s, repo_page_of(st, v, repo, q, headers).await)
}

/// A repository's page: what every kind shows at its top
/// ([`RepoHead`]), the numbers and tabs of its kind, drawn by its
/// kind's template.
async fn repo_page_of(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<TabQ>,
    headers: HeaderMap,
) -> Result<Response> {
    let info = json_of(api::repo_get(State(app.clone()), v.who(), Path(repo.clone())).await)?;
    let (app2, repo2) = (app.clone(), repo.clone());
    let r = api::blocking(&app, move |_| Ok(app2.engine.repo(&repo2)?)).await?;
    let role = s(&info["role"]);
    let can_write = matches!(role.as_str(), "write" | "admin");
    let role_admin = role == "admin";
    let (mut stats, tabs) = match r.kind {
        Kind::Hosted => (
            hosted_stats(&app, &r, &info).await?,
            hosted_tabs(&r, can_write, role_admin),
        ),
        Kind::Mirror => (
            mirror_stats(&app, &v.caller, &r).await?,
            mirror_tabs(&r, role_admin),
        ),
        Kind::Proxy => (proxy_stats(&app, &v.caller, &r), proxy_tabs(&r, role_admin)),
        Kind::Group => (group_stats(&app, &v.caller, &r), group_tabs(&r, role_admin)),
    };
    // A viewer who has not logged in: the tabs whose parts it may load.
    let tabs: Vec<TabLink> = match v.guest() {
        true => tabs
            .into_iter()
            .filter(|t| anon_part(&r.name, &t.part))
            .collect(),
        false => tabs,
    };
    if tabs.is_empty() {
        return Err(Error::Unauthorized);
    }
    let (app2, name2) = (app.clone(), r.name.clone());
    let downloads = pkgpod_proto::client::spawn_blocking(move || {
        crate::serving::stats::total(&app2, &name2, 30, None).unwrap_or(0)
    })
    .await
    .unwrap_or(0);
    stats.push(stat("Downloads, 30 days", downloads.to_string()));
    if !v.guest() {
        stats.push(stat("Your role", role.clone()));
    }
    let urls = strs(&info["settings"]["urls"]);
    // Where Settings gives it an address of its own: to its admins
    // alone, who have Settings.
    let routed_hint = urls.is_empty() && role_admin;
    let base = base_url(&app, &r, &urls, &host_of(&headers));
    let shown = vec![base.clone()];
    let shown = if urls.is_empty() { shown } else { urls };
    let active = tabs.iter().find(|t| t.id == q.tab).unwrap_or(&tabs[0]);
    let (active_id, mut active_part) = (active.id.to_string(), active.part.clone());
    if let (true, Ok(n)) = (active_id == "versions", q.v.parse::<i64>()) {
        active_part.push_str(&format!("?v={n}"));
    }
    // The Packages tab filtered as asked (lane l, P12a: and a proxy's,
    // at the page asked).
    if active_id == "packages" || active_id == "cache" {
        let enc = |v: &str| crate::serving::percent_encode(v).replace('+', "%2B");
        let asked = [
            ("q", &q.q),
            ("dist", &q.dist),
            ("component", &q.component),
            ("arch", &q.arch),
            ("at", &q.at),
            ("place", &q.place),
            ("page", &q.page),
            ("per", &q.per),
        ]
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect::<Vec<_>>()
        .join("&");
        if !asked.is_empty() {
            let sep = if active_part.contains('?') { '&' } else { '?' };
            active_part.push_str(&format!("{sep}{asked}"));
        }
    }
    let f = app.engine.format(&r.format)?;
    let h = RepoHead {
        name: r.name.clone(),
        format: r.format.clone(),
        format_title: f.title().to_string(),
        visibility: crate::serving::visibility(&app, &r).as_str(),
        description: r.setting_str("description").to_string(),
        signed: signing_key(&app, &r).map(|k| k.0).unwrap_or_default(),
        // Not to who has not logged in: where it leads may be this page.
        public_url: if !v.guest() && crate::serving::visibility(&app, &r).is_public() {
            base
        } else {
            String::new()
        },
        can_write: can_write && r.kind == Kind::Hosted,
        stats,
        urls: shown,
        routed_hint,
        tabs,
        active: active_id,
        active_part,
    };
    let s = super::brand::og_repo(v.shell("repos").await, &v, &app, &headers, &h);
    Ok(match r.kind {
        Kind::Hosted => hosted_page(&app, &v.caller, s, h, &r, &q.tab).await?,
        Kind::Mirror => mirror_page(&app, &v.caller, s, h, &r, &q.tab).await?,
        Kind::Proxy => {
            let c = v.caller.clone();
            api::blocking(&app, move |app| Ok(proxy_page(app, &c, s, h, &r))).await?
        }
        Kind::Group => {
            let c = v.caller.clone();
            api::blocking(&app, move |app| Ok(group_page(app, &c, s, h, &r))).await?
        }
    })
}

pub(crate) async fn actions_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(pq): Query<PartQ>,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let role = crate::serving::role(&app, &v.caller, &r);
    let mirror = r.kind == Kind::Mirror;
    let can_write = role >= Some(Role::Write) && !mirror;
    let (app2, caller, r2) = (app.clone(), v.caller.clone(), r.clone());
    let others: Vec<String> = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine
            .repos()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| o.format == r2.format && o.name != r2.name && o.kind.versioned())
            .filter(|o| crate::serving::role(&app2, &caller, o) >= Some(Role::Write))
            .map(|o| o.name)
            .collect()
    })
    .await
    .unwrap_or_default();
    let f = match app.engine.format(&r.format) {
        Ok(f) => f.clone(),
        Err(e) => return err_part(e.into()),
    };
    let root = app
        .engine
        .current(&r)
        .ok()
        .flatten()
        .map(|v| v.root)
        .unwrap_or_else(pkgpod_engine::tree::empty);
    let hints = if can_write {
        let mut h = f.form_hints(app.engine.objects(), &root);
        catalog_hints(&app, &r.name, &f.ops(), &mut h);
        h
    } else {
        pkgpod_engine::FormHints::default()
    };
    render(&ActionsPart {
        name: r.name.clone(),
        format: r.format.clone(),
        mirror,
        can_write,
        can_sync: mirror && role >= Some(Role::Write),
        next_run: crate::jobs::next_run(&app, &r).unwrap_or_default(),
        // Where it syncs from, to who may write it.
        source: if sees_upstream(&app, &v.caller, &r) {
            r.setting_str("source").to_string()
        } else {
            String::new()
        },
        upload: if can_write {
            form_fields(
                &f.upload_fields(app.engine.objects(), &root),
                &Value::Null,
                "upload",
                &hints,
            )
        } else {
            vec![]
        },
        ops: if can_write {
            f.ops()
                .into_iter()
                .map(|o| {
                    let (title, rest) = op_title(o.help);
                    OpForm {
                        name: o.name.to_string(),
                        title,
                        help: rest,
                        fields: form_fields(&o.params, &Value::Null, o.name, &hints),
                    }
                })
                .collect()
        } else {
            vec![]
        },
        other_repos: if can_write { others } else { vec![] },
        part: match pq.part.as_str() {
            p @ ("upload" | "more") => p.to_string(),
            _ => String::new(),
        },
        limit: crate::serving::human(crate::serving::MAX_UPLOAD),
    })
}
