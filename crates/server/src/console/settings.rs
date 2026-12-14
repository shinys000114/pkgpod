// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's settings and access.

use pkgpod_engine::RepoInfo;
use pkgpod_proto::Visibility;

use super::*;

// ---- settings and rights ----

pub struct GrantRow {
    pub subject: String,
    pub role: String,
}

#[derive(Template)]
#[template(path = "badges.html")]
pub(crate) struct BadgesPart {
    pub(crate) repo: String,
    pub(crate) public: bool,
    pub(crate) can_admin: bool,
    pub(crate) has_token: bool,
    /// The addresses can be shown (public, or with the token).
    pub(crate) shown: bool,
    pub(crate) badges: Vec<BadgeRow>,
    /// The scheme and host the badges are served at.
    pub(crate) root: String,
    /// Why a token change failed.
    pub(crate) error: String,
}

pub(crate) struct BadgeRow {
    pub(crate) kind: String,
    pub(crate) url: String,
    pub(crate) markdown: String,
}

pub(crate) async fn badges_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    badges_view(&app, &v, repo, &headers, String::new())
}

/// The badges card, saying `error` when a token change failed: the
/// answer replaces the card, and one line in its place would leave no
/// buttons to try again.
fn badges_view(
    app: &App,
    v: &Viewer,
    repo: String,
    headers: &HeaderMap,
    error: String,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let public = crate::serving::visibility(app, &r).is_public();
    let can_admin = crate::serving::role(app, &v.caller, &r) == Some(Role::Admin);
    // A private or internal repository's badge token is its admins' (as
    // in the API):
    // it shows the badges to anyone who has it.
    let token = if public || !can_admin {
        None
    } else {
        crate::serving::badge::token(app, &repo).ok().flatten()
    };
    // The serving address's scheme and host.
    let urls = strs(&r.settings["urls"]);
    let base = base_url(app, &r, &urls, &host_of(headers));
    let root = match base.split_once("://") {
        Some((s, rest)) => format!("{s}://{}", rest.split('/').next().unwrap_or("")),
        None => base.clone(),
    };
    let package = app
        .engine
        .search("", Some(&repo), 1)
        .ok()
        .and_then(|f| f.into_iter().next())
        .map(|f| f.name);
    let mut badges = Vec::new();
    for kind in crate::serving::badge::KINDS {
        let mut q: Vec<String> = Vec::new();
        if *kind == "version" {
            match &package {
                Some(p) => q.push(format!(
                    "package={}",
                    crate::serving::percent_encode(p).replace('+', "%2B")
                )),
                None => continue,
            }
        }
        if let Some(t) = &token {
            q.push(format!("token={t}"));
        }
        let url = format!(
            "{root}/{}/{}/{kind}.svg{}{}",
            crate::serving::badge::PREFIX.join("/"),
            crate::serving::percent_encode(&repo),
            if q.is_empty() { "" } else { "?" },
            q.join("&")
        );
        badges.push(BadgeRow {
            kind: kind.to_string(),
            markdown: format!("![{kind}]({url})"),
            url,
        });
    }
    render(&BadgesPart {
        shown: public || token.is_some(),
        has_token: token.is_some(),
        repo,
        public,
        can_admin,
        badges,
        root,
        error,
    })
}

pub(crate) async fn badge_token_new(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let error = match api::badge_token_new(State(app.clone()), v.who(), Path(repo.clone())).await {
        Ok(_) => String::new(),
        Err(e) => told(e),
    };
    badges_view(&app, &v, repo, &headers, error)
}

pub(crate) async fn badge_token_drop(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let error = match api::badge_token_drop(State(app.clone()), v.who(), Path(repo.clone())).await {
        Ok(_) => String::new(),
        Err(e) => told(e),
    };
    badges_view(&app, &v, repo, &headers, error)
}

// ---- the settings screen: sections by kind ----

/// A section of a repository's settings screen, in the screen's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sec {
    Basics,
    Access,
    Upstream,
    Copy,
    Schedule,
    Freshness,
    Cooldown,
    Offline,
    Before,
    After,
    Names,
    Members,
    Keep,
    // Lane c (P10c): a hosted repository's quota.
    Quota,
    Sign,
    Advanced,
    End,
}

impl Sec {
    /// Every section, in the enum's order ([`place`] indexes it).
    pub(crate) const ALL: [Sec; 17] = [
        Sec::Basics,
        Sec::Access,
        Sec::Upstream,
        Sec::Copy,
        Sec::Schedule,
        Sec::Freshness,
        Sec::Cooldown,
        Sec::Offline,
        Sec::Before,
        Sec::After,
        Sec::Names,
        Sec::Members,
        Sec::Keep,
        Sec::Quota,
        Sec::Sign,
        Sec::Advanced,
        Sec::End,
    ];

    /// Its element's id, which the contents link to.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Sec::Basics => "s-basics",
            Sec::Access => "s-access",
            Sec::Upstream => "s-upstream",
            Sec::Copy => "s-copy",
            Sec::Schedule => "s-sched",
            Sec::Freshness => "s-fresh",
            Sec::Cooldown => "s-cool",
            Sec::Offline => "s-offline",
            Sec::Before => "s-before",
            Sec::After => "s-after",
            Sec::Names => "s-names",
            Sec::Members => "s-members",
            Sec::Keep => "s-keep",
            Sec::Quota => "s-quota",
            Sec::Sign => "s-sign",
            Sec::Advanced => "s-adv",
            Sec::End => "s-end",
        }
    }

    pub(crate) fn title(self) -> &'static str {
        match self {
            Sec::Basics => "Basics",
            Sec::Access => "Who can use it",
            Sec::Upstream => "Upstream",
            Sec::Copy => "What to copy",
            Sec::Schedule => "Schedule",
            Sec::Freshness => "Freshness",
            Sec::Cooldown => "Cooldown",
            Sec::Offline => "Offline",
            Sec::Before => "Checks before publishing",
            Sec::After => "After publishing",
            Sec::Names => "Names and replacing",
            Sec::Members => "Members",
            Sec::Keep => "Keeping versions",
            Sec::Quota => "Quota",
            Sec::Sign => "Signing",
            Sec::Advanced => "Advanced",
            Sec::End => "Copy or delete",
        }
    }
}

/// The section setting `name` of a repository of `kind` is in: where it
/// fetches from, what a mirror copies and when, how a proxy keeps what
/// it fetched and holds back, how a hosted one checks uploads, tells
/// hooks of versions and guards its names, what a group reads, which
/// versions are kept, how indexes are signed; anything else, the
/// format's own, in Advanced.
pub(crate) fn place(kind: Kind, name: &str) -> Sec {
    match (kind, name) {
        (_, "description" | "visibility" | "urls") => Sec::Basics,
        (Kind::Proxy, "upstream" | "fallbacks")
        | (Kind::Mirror, "source" | "keyring")
        | (Kind::Proxy | Kind::Mirror, "show_upstream") => Sec::Upstream,
        (
            Kind::Mirror,
            "dists" | "components" | "architectures" | "sources" | "udebs" | "indexes" | "extras"
            | "branches" | "repos" | "excludes",
        ) => Sec::Copy,
        (Kind::Mirror, "schedule") => Sec::Schedule,
        (Kind::Proxy, "metadata_minutes" | "max_mib" | "include" | "exclude") => Sec::Freshness,
        (Kind::Proxy, "offline") => Sec::Offline,
        (Kind::Proxy, "cooldown_days" | "cooldown_exempt") => Sec::Cooldown,
        (
            Kind::Hosted,
            "scan_secrets" | "scan_verdict" | "hooks_before" | "hooks_on_failure" | "held_days",
        ) => Sec::Before,
        (Kind::Hosted, "hooks_after") => Sec::After,
        (Kind::Hosted, "protect_names" | "publish_rules" | "replace" | "immutable_tags") => {
            Sec::Names
        }
        (Kind::Group, "members" | "deploy") => Sec::Members,
        (_, "keep_versions" | "keep_days" | "versions" | "versions_copy" | "file_history") => {
            Sec::Keep
        }
        (_, n) if n.starts_with("cleanup_") => Sec::Keep,
        (Kind::Hosted, "quota_mib" | "quota_refuse") => Sec::Quota,
        (Kind::Hosted, "sign" | "key" | "valid_days" | "origin" | "label") => Sec::Sign,
        _ => Sec::Advanced,
    }
}

/// Whether section `s` draws setting `name` in words of its own (a
/// sentence, choices, a list) rather than as a field of its kind.
fn drawn(s: Sec, name: &str) -> bool {
    matches!(
        (s, name),
        (Sec::Basics, "visibility" | "urls")
            | (Sec::Schedule, "schedule")
            | (Sec::Freshness, "metadata_minutes" | "max_mib")
            | (Sec::Members, "members" | "deploy")
            | (Sec::Keep, "keep_versions" | "keep_days")
            | (Sec::Quota, "quota_mib")
            | (Sec::Sign, "key")
            | (Sec::Cooldown, "cooldown_days")
            | (
                Sec::Before,
                "scan_secrets" | "scan_verdict" | "hooks_before" | "hooks_on_failure" | "held_days"
            )
            | (Sec::After, "hooks_after")
            | (Sec::Names, "protect_names" | "publish_rules" | "replace")
    )
}

/// The sections of settings only a repository's admins are shown (the
/// API shows the checks' and the hooks' to them alone).
const ADMINS_ONLY: [Sec; 4] = [Sec::Cooldown, Sec::Before, Sec::After, Sec::Names];

/// The cleanup rules: under More cleanup rules in Keeping versions.
fn more_rule(name: &str) -> bool {
    name.starts_with("cleanup_") || name == "file_history"
}

/// Where a proxy or a mirror fetches from: first in Upstream, before
/// its password.
fn fetched_from(name: &str) -> bool {
    matches!(name, "upstream" | "fallbacks" | "source")
}

/// A section of the settings screen and its fields.
pub struct SetSection {
    pub sec: Sec,
    pub fields: Vec<FormField>,
}

impl SetSection {
    pub fn id(&self) -> &'static str {
        self.sec.id()
    }

    pub fn title(&self) -> &'static str {
        self.sec.title()
    }

    /// Its field `name`, if it has it.
    pub fn get(&self, name: &str) -> Option<&FormField> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// Its fields drawn as fields, in the engine's order: not those it
    /// says in words of its own ([`drawn`]), where it fetches from
    /// ([`SetSection::fetched`]) nor the cleanup rules
    /// ([`SetSection::rules`]).
    pub fn rest(&self) -> Vec<&FormField> {
        self.fields
            .iter()
            .filter(|f| !drawn(self.sec, &f.name) && !fetched_from(&f.name) && !more_rule(&f.name))
            .collect()
    }

    /// Where it fetches from (Upstream).
    pub fn fetched(&self) -> Vec<&FormField> {
        self.fields
            .iter()
            .filter(|f| fetched_from(&f.name))
            .collect()
    }

    /// The cleanup rules (Keeping versions).
    pub fn rules(&self) -> Vec<&FormField> {
        self.fields.iter().filter(|f| more_rule(&f.name)).collect()
    }
}

/// The screen's sections of a repository of `kind` with `fields`, in
/// order: those with fields, and those of `also` (sections of their own
/// actions) without.
pub(crate) fn sections(kind: Kind, fields: Vec<FormField>, also: &[Sec]) -> Vec<SetSection> {
    let mut all: Vec<SetSection> = Sec::ALL
        .iter()
        .map(|&sec| SetSection {
            sec,
            fields: Vec::new(),
        })
        .collect();
    for f in fields {
        let at = place(kind, &f.name) as usize;
        all[at].fields.push(f);
    }
    all.retain(|s| !s.fields.is_empty() || also.contains(&s.sec));
    all
}

/// A field's name and help in the screen's words, where they are not
/// the engine's: `host`, who a proxy asks (or "the upstream").
fn reword(kind: Kind, f: &mut FormField, host: &str) {
    let (label, help): (String, &str) = match (kind, f.name.as_str()) {
        (_, "description") => ("Description".into(), ""),
        (Kind::Proxy, "upstream") => (
            "Address".into(),
            "The registry it fetches from, as its clients would use it.",
        ),
        (Kind::Mirror, "source") => ("Address".into(), ""),
        (_, "fallbacks") => ("If it fails, files come from".into(), ""),
        (_, "keyring") => (
            "Upstream signing keys".into(),
            "Each sync is checked against them (armored public keys). Empty: not checked.",
        ),
        (_, "show_upstream") => (
            "Show the upstream to readers".into(),
            "Those who may only read it see its address too.",
        ),
        (_, "offline") => (
            format!("Do not ask {host} at all"),
            "Serve only what is kept. Use while the upstream is down or for an air-gapped site.",
        ),
        (_, "include") => ("Only ask for these names".into(), ""),
        (_, "exclude") => ("Never ask for these names".into(), ""),
        (Kind::Mirror, "dists") => ("Releases".into(), ""),
        (Kind::Mirror, "sources") => ("Also copy source packages".into(), ""),
        (Kind::Mirror, "excludes") => ("Files to leave out".into(), ""),
        (Kind::Mirror, "prune") => ("Remove files the upstream removed".into(), ""),
        (_, "versions") => ("Keep each sync as a version".into(), ""),
        (_, "sign") => ("Sign the package lists".into(), ""),
        (_, "valid_days") => ("Signatures valid for (days)".into(), "0: no end."),
        (Kind::Hosted, "origin") => (
            "Origin".into(),
            "apt shows it; changing it makes clients ask.",
        ),
        (Kind::Hosted, "label") => ("Label".into(), ""),
        (_, "label_path") => (
            "Label path".into(),
            "Labels a version must pass through, in order (dev, staging, prod).",
        ),
        (_, "pool_layout") => ("Pool layout".into(), ""),
        (_, "deps_from") => ("Dependencies come from".into(), ""),
        (_, "deps_check") => ("When a dependency is missing".into(), ""),
        // Lane c (P10c).
        (Kind::Hosted, "quota_refuse") => (
            "Refuse uploads past it".into(),
            "Off: they go through, with a warning from 90%.",
        ),
        (_, "scan_secrets") => (
            "Look for secrets in uploads".into(),
            "Tokens, private keys, and .npmrc, .pypirc, .netrc or .env files with a secret, also inside the archives in a package.",
        ),
        (_, "protect_names") => (
            "Keep proxies from fetching names published here".into(),
            "Once a name is uploaded or claimed here, proxies of the same format stop asking their upstream for it, so a package of the same name published upstream is never installed in its place. A name a proxy already saw upstream has to be claimed before its first upload here.",
        ),
        (_, "immutable_tags") => (
            "Tags that never move".into(),
            "Once pushed, a matching tag is not moved or deleted. A * at the end matches the rest; image:tag names one image's tags.",
        ),
        (_, "cooldown_exempt") => (
            "Except these names".into(),
            "Your own packages published upstream. A * at the end matches the rest.",
        ),
        _ => return,
    };
    f.label = label;
    if !help.is_empty() {
        f.help = help.to_string();
    }
}

/// When a mirror syncs, as its admin picks it: every 6 or 12 hours from
/// a time, every day at one, only when asked, or another schedule
/// (cron).
#[derive(Debug, Default, PartialEq)]
pub struct Sched {
    /// 6h, 12h, day, never or custom.
    pub every: &'static str,
    /// HH:MM.
    pub at: String,
    /// The schedule, as cron, when it is another.
    pub custom: String,
    /// In words, to who may not change it.
    pub words: String,
    /// Its next three runs.
    pub next: String,
}

/// Schedule `expr` as [`Sched`] reads it: by when it runs, however
/// written (`0 0,6,12,18 * * *` is every 6 hours from 00:00).
pub(crate) fn sched_of(expr: &str) -> Sched {
    let expr = expr.trim();
    let mut s = Sched {
        every: "custom",
        at: "03:00".into(),
        custom: expr.to_string(),
        words: match expr {
            "" => "Synced only when asked.".into(),
            e => format!("Synced {}.", cron_words(e)),
        },
        next: next_runs(expr),
    };
    if expr.is_empty() {
        s.every = "never";
        s.custom.clear();
        return s;
    }
    if let Some((mins, hours, 0x7f)) = day_times(expr)
        && let [m] = mins[..]
    {
        let every = match (hours.len(), spaced(&hours, 24)) {
            (1, _) => Some("day"),
            (_, Some(6)) => Some("6h"),
            (_, Some(12)) => Some("12h"),
            _ => None,
        };
        if let Some(w) = every {
            s.every = w;
            s.at = format!("{:02}:{m:02}", hours[0]);
        }
    }
    s
}

/// The schedule for `every` (as [`Sched`] names it) from `at` (HH:MM):
/// none for another one.
pub(crate) fn sched_expr(every: &str, at: &str) -> Option<String> {
    let (h, m) = at
        .split_once(':')
        .and_then(|(h, m)| Some((h.trim().parse::<u32>().ok()?, m.trim().parse::<u32>().ok()?)))
        .filter(|(h, m)| *h < 24 && *m < 60)
        .unwrap_or((3, 0));
    let step = |n: u32| match h % n {
        0 => format!("{m} */{n} * * *"),
        a => format!("{m} {a}/{n} * * *"),
    };
    match every {
        "6h" => Some(step(6)),
        "12h" => Some(step(12)),
        "day" => Some(format!("{m} {h} * * *")),
        "never" => Some(String::new()),
        _ => None,
    }
}

/// When schedule `expr` runs next, three times, in a sentence.
fn next_runs(expr: &str) -> String {
    if expr.trim().is_empty() {
        return "Syncs only when asked.".into();
    }
    let now = pkgpod_base::now();
    let tz = jiff::tz::TimeZone::system();
    match crate::jobs::schedules::preview(expr, 3) {
        Ok(t) => {
            let at: Vec<String> = t
                .iter()
                .filter_map(|t| jiff::Timestamp::from_second(*t).ok())
                .map(|t| next_words(&t.to_zoned_datetime(tz.clone()), now))
                .collect();
            format!("Next: {}.", at.join(", "))
        }
        Err(e) => format!("Not a schedule: {e}."),
    }
}

/// How many versions retention would remove now with `keep_versions`
/// and `keep_days` (those of `r`'s settings where none is given), in a
/// sentence.
fn keep_words(app: &App, r: &RepoInfo, versions: Option<i64>, days: Option<i64>) -> String {
    let mut r = r.clone();
    for (k, v) in [("keep_versions", versions), ("keep_days", days)] {
        if let (Some(v), Some(o)) = (v, r.settings.as_object_mut()) {
            o.insert(k.into(), json!(v));
        }
    }
    match app.engine.prunable(&r).map(|v| v.len()) {
        Ok(0) => "With these rules, nothing would go now.".into(),
        Ok(1) => "With these rules, 1 version would go now.".into(),
        Ok(n) => format!(
            "With these rules, {} versions would go now.",
            thousands(n as i64)
        ),
        Err(e) => told(e),
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct KeepQ {
    #[serde(default)]
    pub(crate) keep_versions: Option<String>,
    #[serde(default)]
    pub(crate) keep_days: Option<String>,
}

/// What Keeping versions' rules would remove now, with the numbers
/// typed (none: those saved); nothing saved.
pub(crate) async fn keep_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<KeepQ>,
) -> Response {
    let read = |s: &Option<String>| -> std::result::Result<Option<i64>, ()> {
        match s.as_deref().map(str::trim) {
            None | Some("") => Ok(None),
            Some(t) => t
                .parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)
                .map(Some)
                .ok_or(()),
        }
    };
    let (Ok(versions), Ok(days)) = (read(&q.keep_versions), read(&q.keep_days)) else {
        return Html("<span class=\"err\">Enter whole numbers, such as 30.</span>").into_response();
    };
    let (app2, c) = (app.clone(), v.caller.clone());
    let said = api::blocking(&app, move |_| {
        let r = app2.repo_for(&c, &repo, Role::Read)?;
        Ok(keep_words(&app2, &r, versions, days))
    })
    .await;
    match said {
        Ok(t) => Html(format!("<span>{}</span>", crate::serving::html(&t))).into_response(),
        Err(e) => err_part(e),
    }
}

/// A grant on a repository, as its settings show it.
pub struct Granted {
    pub subject: String,
    pub name: String,
    /// person, team.
    pub kind: &'static str,
    /// read, write, admin.
    pub role: String,
    /// An admin grant that may delete for good (lane c, P10c).
    pub destroy: bool,
    /// What a change of its role sends besides the role.
    pub vals: String,
}

impl Granted {
    /// It gives `role`, as a choice of [`role_choices`] says it
    /// (`admin-destroy`: admin, deleting for good; `admin-keep`: admin,
    /// not).
    pub fn is(&self, role: &str) -> bool {
        match role {
            "admin-destroy" => self.role == "admin" && self.destroy,
            "admin-keep" => self.role == "admin" && !self.destroy,
            r => self.role == r,
        }
    }
}

/// Lane c (P10c): a role a grant gives, as Give access offers it: what
/// the form sends, its words, what it lets one do, and why the viewer
/// may not give it (empty: may).
pub struct RoleChoice {
    pub value: &'static str,
    pub words: &'static str,
    pub about: &'static str,
    pub off: &'static str,
}

/// The roles a grant gives, in words: "Can manage" (which deletes for
/// good) off for a viewer who may not delete for good there, as the
/// server refuses it to them (403).
pub(crate) fn role_choices(may_destroy: bool) -> Vec<RoleChoice> {
    vec![
        RoleChoice {
            value: "read",
            words: "Can read",
            about: "Install and download.",
            off: "",
        },
        RoleChoice {
            value: "write",
            words: "Can upload",
            about: "Also publish, and remove versions: what can be undone.",
            off: "",
        },
        RoleChoice {
            value: "admin-destroy",
            words: "Can manage",
            about: "Also its settings and who can use it, and what cannot be undone: deleting \
                    versions of files and held uploads, keeping fewer versions.",
            off: match may_destroy {
                true => "",
                false => {
                    "Only a server admin, or someone who may delete for good here, can give this."
                }
            },
        },
        RoleChoice {
            value: "admin-keep",
            words: "Can manage, not delete for good",
            about: "All of the above but what cannot be undone: for that they ask a server admin.",
            off: "",
        },
    ]
}

#[derive(Template)]
#[template(path = "settings.html")]
pub(crate) struct SettingsPart {
    pub(crate) repo: String,
    pub(crate) sections: Vec<SetSection>,
    pub(crate) can_admin: bool,
    pub(crate) server_admin: bool,
    /// Cleanup rules apply, and the viewer may preview them.
    pub(crate) cleanup: bool,
    /// It has versions: Republish makes a new one.
    pub(crate) versioned: bool,
    pub(crate) hosted: bool,
    pub(crate) mirror: bool,
    /// The viewer may change it (More changes…).
    pub(crate) can_write: bool,
    /// Where it is without an address of its own (empty where not
    /// shown), and a word on that ([`unaddressed`]).
    pub(crate) path_url: String,
    pub(crate) path_note: &'static str,
    /// The addresses it answers at now, a space between them.
    pub(crate) old_urls: String,
    /// Who can use it, drawn (its admins).
    pub(crate) access: String,
    /// The upstream's password, drawn (the admins of a proxy or a
    /// mirror), and the origins one may be set for.
    pub(crate) secret: String,
    /// Lane p (P12a): whether its address is trusted ([`super::repo_trust`]).
    pub(crate) trust: String,
    pub(crate) origins: Vec<String>,
    pub(crate) sched: Sched,
    /// Who a proxy asks: its upstream's host, or "the upstream".
    pub(crate) host: String,
    pub(crate) keep_said: String,
    /// The signing keys to pick (empty: the server's default), the one
    /// set chosen.
    pub(crate) keys: Vec<(String, bool)>,
    /// A group's members as the viewer may see them, in order, with
    /// their kinds; the others counted; one a line, to change them.
    pub(crate) members: Vec<(String, &'static str)>,
    pub(crate) members_hidden: String,
    pub(crate) members_text: String,
    /// Where uploads through a group may go (its admins), or where they
    /// go in words (the others).
    pub(crate) deploy: Vec<(String, String, bool)>,
    pub(crate) deploy_said: String,
    /// The server's hooks a hosted repository may run before and after
    /// publishing, those it runs ticked (its admins').
    pub(crate) hooks_before: Vec<HookChoice>,
    pub(crate) hooks_after: Vec<HookChoice>,
    /// Uploads held for review in it now (its admins').
    pub(crate) held_now: i64,
    /// Its publish_rules' patterns, a comma between them.
    pub(crate) rules_text: String,
    /// Lane c (P10c): its quota in words, to who may not set it.
    pub(crate) quota_said: String,
    /// Lane k (P12a): what each setting does and costs, hidden, put
    /// beside each by app.js; its saved addresses, to check from here
    /// (its admins'), and how to point a name at the server.
    pub(crate) tips: String,
    pub(crate) checks: Vec<String>,
    pub(crate) point: super::oneline::PointHere,
}

/// A repository's settings screen ([`SettingsPart`]).
pub(crate) async fn settings_part(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
) -> Response {
    let console = crate::ops::cli_dl::console_base(&app, &headers);
    let host = host_of(&headers);
    let (app2, c) = (app.clone(), v.caller.clone());
    api::blocking(&app, move |_| {
        Ok(settings_view(&app2, &c, &repo, &host, &console))
    })
    .await
    .unwrap_or_else(err_part)
}

/// Repository `repo`'s settings screen as caller `c` sees it, reached at
/// `host`, the console at `console`. Blocking.
fn settings_view(app: &App, c: &Caller, repo: &str, host: &str, console: &str) -> Response {
    let r = match app.repo_for(c, repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let role = crate::serving::role(app, c, &r);
    let can_admin = role == Some(Role::Admin);
    let server_admin = c.is_admin();
    let sees = sees_upstream(app, c, &r);
    // A group's members as far as the viewer may see them (its admins,
    // who save the form, see them all).
    let mut settings = r.settings.clone();
    let mut members = Vec::new();
    let mut members_hidden = String::new();
    let mut deploy_said = String::new();
    if r.kind == Kind::Group {
        let (shown, hidden) = crate::serving::group::shown_members(app, c, &r);
        for m in &shown {
            let at = m.split('@').next().unwrap_or(m);
            let kind = match app.engine.repo(at).map(|x| x.kind) {
                Ok(Kind::Hosted) => "Hosted",
                Ok(Kind::Mirror) => "Mirror",
                Ok(Kind::Proxy) => "Proxy",
                Ok(Kind::Group) => "Group",
                Err(_) => "Not there",
            };
            members.push((m.clone(), kind));
        }
        let s = if hidden == 1 { "" } else { "s" };
        members_hidden = match hidden {
            0 => String::new(),
            n if shown.is_empty() => format!("{n} member{s}, not named here."),
            n => format!("And {n} other member{s}, not named here."),
        };
        settings["members"] = json!(shown);
        if !can_admin {
            // What it reserves, blocks and releases, to the others only
            // that it is set; where uploads go, as its Members tab says.
            for key in crate::serving::group::NAME_RULES {
                let n = settings
                    .get(key)
                    .map_or(0, crate::serving::group::name_rules_count);
                let what = if key == "release" { "name" } else { "pattern" };
                let s = if n == 1 { "" } else { "s" };
                settings[key] = match n {
                    0 => json!(""),
                    n => json!(format!(
                        "{n} {what}{s}, shown to the admins of the group only"
                    )),
                };
            }
            settings["deploy"] = json!("");
            if app.engine.format(&r.format).is_ok_and(|f| f.deploys()) {
                deploy_said = match app.engine.deploy_of(&r) {
                    Some(d) if crate::serving::group::sees_member(app, c, &r, &d.name) => {
                        format!("Uploads through this address go to {}.", d.name)
                    }
                    Some(_) => "Uploads through this address go to one of its members.".into(),
                    None => "This address takes no uploads.".into(),
                };
            }
        }
    }
    // The dists dependencies are taken from, of repositories the viewer
    // may read (a save keeps the others as they are).
    let from = r.setting_list("deps_from");
    if !from.is_empty() {
        let shown: Vec<&String> = from
            .iter()
            .filter(|e| api::reads_repo(app, c, e.split('/').next().unwrap_or(e)))
            .collect();
        settings["deps_from"] = json!(shown);
    }
    // Where a proxy or a mirror fetches from, only to who sees it (its
    // admins, who save the form, do): for the others no such field.
    let hidden = match sees {
        true => &[][..],
        false => crate::serving::fetched_settings(r.kind),
    };
    let mut all = app.engine.fields(&r.format, r.kind).unwrap_or_default();
    all.retain(|f| !hidden.contains(&f.name));
    // The checks, the hooks, the names and the cooldown: to its admins
    // alone (the API shows the checks' and the hooks' settings to them
    // alone too). A setting that does nothing in its format is not
    // shown: protect_names and publish_rules where the format has no
    // key of a name, a cooldown where its proxies read no versions.
    let keyed = app
        .engine
        .format(&r.format)
        .is_ok_and(|f| f.name_key("hello").is_some());
    let cools = crate::serving::cooldown::COOLDOWN_FORMATS.contains(&r.format.as_str());
    let gate =
        |n: &str| crate::hooks::GATE_SETTINGS.contains(&n) || n == crate::hooks::after::SETTING;
    all.retain(|f| {
        let sec = place(r.kind, f.name);
        (can_admin || !(ADMINS_ONLY.contains(&sec) || gate(f.name)))
            && (keyed || !matches!(f.name, "protect_names" | "publish_rules"))
            && (cools || sec != Sec::Cooldown)
    });
    let hook_defs = match can_admin && r.kind == Kind::Hosted {
        true => crate::hooks::defs::list(app).unwrap_or_default(),
        false => Vec::new(),
    };
    let hook_choices = |key: &str| -> Vec<HookChoice> {
        let on = r.setting_list(key);
        hook_defs
            .iter()
            .map(|h| HookChoice {
                on: on.contains(&h.name),
                said: hook_said(h),
                name: h.name.clone(),
            })
            .collect()
    };
    let held_now: i64 = match can_admin && r.kind == Kind::Hosted {
        true => app
            .db
            .read(|x| {
                x.query_row("SELECT COUNT(*) FROM held WHERE repo = ?1", [r.id], |q| {
                    q.get(0)
                })
            })
            .unwrap_or(0),
        false => 0,
    };
    let mut fields = form_fields(&all, &settings, "settings", &settings_hints(app));
    let up_host = match (sees, r.kind) {
        (true, Kind::Proxy) => crate::serving::proxy::upstream_host(&r),
        (true, Kind::Mirror) => {
            crate::serving::mirrors::upstream_host(&r, r.setting_str("source").trim())
        }
        _ => String::new(),
    };
    let host_words = match up_host.as_str() {
        "" => "the upstream".to_string(),
        h => h.to_string(),
    };
    for f in &mut fields {
        reword(r.kind, f, &host_words);
        match f.name.as_str() {
            "urls" if !server_admin => f.off = "Server admins change it.".into(),
            "key" if !server_admin => f.off = "Server admins choose it.".into(),
            // Lane d (P10b).
            "quota_mib" | "quota_refuse" if !server_admin => f.off = "Server admins set it.".into(),
            "pool_layout" => f.off = "Set when it was made; it cannot change.".into(),
            _ => {}
        }
    }
    let members_text = match r.kind {
        Kind::Group => members
            .iter()
            .map(|(m, _)| m.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };
    let fetches = matches!(r.kind, Kind::Proxy | Kind::Mirror);
    let mut also = vec![Sec::Advanced];
    if can_admin {
        also.push(Sec::Access);
    }
    if can_admin && fetches {
        also.push(Sec::Upstream);
    }
    // Lane c (P10c): its admins see Copy and Delete off, saying why.
    if can_admin {
        also.push(Sec::End);
    }
    let key_now = r.setting_str("key").to_string();
    let mut keys = vec![(String::new(), key_now.is_empty())];
    for k in app.keys.list().unwrap_or_default() {
        let on = k.name == key_now;
        keys.push((k.name, on));
    }
    if !key_now.is_empty() && !keys.iter().any(|k| k.0 == key_now) {
        keys.push((key_now.clone(), true));
    }
    let access = match can_admin {
        true => access_view(app, c, &r, console)
            .render()
            .unwrap_or_default(),
        false => String::new(),
    };
    let (secret, origins) = match can_admin && fetches {
        true => (
            secret_view(app, &r).render().unwrap_or_default(),
            crate::api::secrets::used_at(&r)
                .iter()
                .map(|o| o.to_string())
                .collect(),
        ),
        false => (String::new(), Vec::new()),
    };
    let deploy = match (r.kind, can_admin) {
        (Kind::Group, true) => {
            let listed = r.setting_list("members");
            let deploy = r.setting_str("deploy").to_string();
            deploy_choices(app, &r, &listed, &deploy)
        }
        _ => Vec::new(),
    };
    // As the serving listener is bound, to every reader as How to
    // install says it; what to do of a loopback one to who may give it
    // an address (server admins).
    let at = unaddressed(app, host, Some(&r.name), server_admin);
    let path_url = match at.origin.is_empty() {
        true => String::new(),
        false => format!("{}/{}/", at.origin, r.name),
    };
    let tips = super::set_help::repo_tips(&r, &fields);
    render(&SettingsPart {
        tips,
        checks: match can_admin {
            true => r.setting_list("urls"),
            false => Vec::new(),
        },
        point: super::oneline::point_here(app, &r),
        cleanup: crate::jobs::cleanup::supported(app, &r) && role >= Some(Role::Write),
        sections: sections(r.kind, fields, &also),
        can_admin,
        server_admin,
        versioned: r.kind.versioned(),
        hosted: r.kind == Kind::Hosted,
        mirror: r.kind == Kind::Mirror,
        can_write: role >= Some(Role::Write),
        path_url,
        path_note: at.note,
        old_urls: r.setting_list("urls").join(" "),
        access,
        secret,
        trust: super::repo_trust::trust_html(app, c, &r),
        origins,
        sched: sched_of(r.setting_str("schedule")),
        host: host_words,
        keep_said: keep_words(app, &r, None, None),
        keys,
        members,
        members_hidden,
        members_text,
        deploy,
        deploy_said,
        hooks_before: hook_choices("hooks_before"),
        hooks_after: hook_choices("hooks_after"),
        held_now,
        rules_text: rules_text(&r.settings),
        quota_said: match pkgpod_engine::quota::quota_of(&r) {
            None => "No quota: it may hold as much as the disk does.".into(),
            Some(q) => format!(
                "At most {}; uploads past it are {}.",
                pkgpod_engine::quota::human(q),
                match pkgpod_engine::quota::refuses(&r) {
                    true => "refused",
                    false => "let through with a warning",
                }
            ),
        },
        repo: r.name.clone(),
    })
}

/// A server hook a repository may pick, as its settings offer it.
pub struct HookChoice {
    pub name: String,
    /// Where it runs and how long it may take, in words.
    pub said: String,
    /// The repository runs it.
    pub on: bool,
}

/// Where hook `h` runs and how long it may take: `Runs on this server;
/// up to 60 s.`
pub(crate) fn hook_said(h: &crate::hooks::defs::HookDef) -> String {
    let t = h.timeout_secs.unwrap_or(crate::hooks::defs::TIMEOUT);
    match h.url {
        Some(_) => format!("Calls an address outside; up to {t} s."),
        None => format!("Runs on this server; up to {t} s."),
    }
}

/// A repository's `publish_rules` as its settings show them: the
/// patterns, a comma between them.
fn rules_text(settings: &Value) -> String {
    settings["publish_rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["pattern"].as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The settings screen's form as the fields read it: publish_rules is
/// typed as patterns. Lane k (P12a): Save and the same change elsewhere
/// read it alike.
pub(crate) fn form_typed(sent: Vec<(String, String)>) -> Vec<(String, String)> {
    sent.into_iter()
        .map(|(k, v)| match k.as_str() {
            "publish_rules" => {
                let v = rules_of(&v);
                (k, v)
            }
            _ => (k, v),
        })
        .collect()
}

/// `publish_rules` as the settings screen sends it (patterns, a comma or
/// a line between them), as the API takes it: a rule giving each to the
/// repository's admins. JSON as it is.
fn rules_of(text: &str) -> String {
    if text.trim_start().starts_with('[') {
        return text.to_string();
    }
    let rules: Vec<Value> = text
        .split([',', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| json!({"pattern": p, "role": "admin"}))
        .collect();
    Value::Array(rules).to_string()
}

#[derive(Template)]
#[template(path = "access.html")]
pub(crate) struct AccessPart {
    pub(crate) repo: String,
    pub(crate) grants: Vec<Granted>,
    pub(crate) roles: Vec<RoleChoice>,
    /// The viewer may delete for good here: may give "Can manage".
    pub(crate) may_destroy: bool,
    pub(crate) group: bool,
    pub(crate) server_admin: bool,
    pub(crate) users: Vec<String>,
    pub(crate) teams: Vec<String>,
    /// Who may do what here, as enforced, and why.
    pub(crate) access: Vec<AccessRow>,
    /// Who may read it, as enforced: public, internal or private.
    pub(crate) visibility: &'static str,
    /// Uploads reach it (hosted, a group's deploy member): it has
    /// trusted publishing.
    pub(crate) publishes: bool,
    /// The trusted publishing rules for it.
    pub(crate) trust: Vec<TrustRow>,
    /// Server admins: the webhooks for it.
    pub(crate) hooks: Vec<HookRow>,
    pub(crate) trust_users: Vec<String>,
    pub(crate) repo_names: Vec<String>,
    pub(crate) fixed_repo: String,
    pub(crate) as_user: bool,
    pub(crate) ci_example: String,
    pub(crate) trust_prefill: String,
    pub(crate) hook_prefill: String,
    /// Its tokens, which read it alone (none of a group's); one just
    /// made, shown once.
    pub(crate) tokens_here: bool,
    pub(crate) repo_tokens: Vec<RepoTokenRow>,
    pub(crate) token_made: Option<Made>,
    /// Its share links (a hosted repository's, a mirror's).
    pub(crate) shares_here: bool,
    pub(crate) links: Vec<ShareRow>,
}

/// Who can use repository `r` (its Access part), as its admin `c` is
/// shown it, the console at `console`. Blocking.
pub(crate) fn access_view(app: &App, c: &Caller, r: &RepoInfo, console: &str) -> AccessPart {
    let repo = r.name.clone();
    let grants = app
        .auth
        .grants(Some(&repo))
        .unwrap_or_default()
        .into_iter()
        .map(|g| {
            let (kind, name) = match g.subject.split_once(':') {
                Some(("team", n)) => ("team", n.to_string()),
                Some((_, n)) => ("person", n.to_string()),
                None => ("person", g.subject.clone()),
            };
            // Lane c (P10c): whether an admin grant deletes for good.
            let destroy = g.role == Role::Admin
                && crate::destroy::grant_destroys(app, &repo, &g.subject).unwrap_or(true);
            Granted {
                vals: json!({ "subject": g.subject }).to_string(),
                subject: g.subject,
                name,
                kind,
                role: g.role.as_str().into(),
                destroy,
            }
        })
        .collect();
    // Server admins may do everything: no grant for them.
    let users = app
        .auth
        .users()
        .unwrap_or_default()
        .into_iter()
        .filter(|u| !u.admin)
        .map(|u| u.name)
        .collect();
    let teams = app
        .auth
        .teams()
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.name)
        .collect();
    let vis = crate::serving::visibility(app, r);
    let server_admin = c.is_admin();
    let hooks = match server_admin {
        true => hook_rows(app, Some(&repo)).unwrap_or_default(),
        false => Vec::new(),
    };
    // Trust rules: for this repository's admins too (those without a
    // user, for repositories they admin, are theirs to change), naming
    // the repositories they may read.
    let mut trust = trust_rows(app, c, Some(&repo)).unwrap_or_default();
    if !server_admin {
        let all = crate::auth::oidc::rules(app).unwrap_or_default();
        for row in &mut trust {
            row.can_change = row.publisher
                && all
                    .iter()
                    .find(|r| r.name == row.name)
                    .is_some_and(|r| api::admins_all(app, c, &r.repos));
        }
    }
    let trust_users = match server_admin {
        true => app
            .auth
            .users()
            .unwrap_or_default()
            .into_iter()
            .map(|u| u.name)
            .collect(),
        false => Vec::new(),
    };
    let may_destroy = app.auth.may_destroy(c, &repo);
    AccessPart {
        grants,
        roles: role_choices(may_destroy),
        may_destroy,
        group: r.kind == Kind::Group,
        server_admin,
        users,
        teams,
        access: access_rows(app, &repo, vis),
        visibility: vis.as_str(),
        publishes: matches!(r.kind, Kind::Hosted | Kind::Group),
        trust,
        hooks,
        trust_users,
        repo_names: Vec::new(),
        fixed_repo: repo.clone(),
        as_user: server_admin,
        ci_example: ci_example(app, console, Some(r)),
        trust_prefill: String::new(),
        hook_prefill: String::new(),
        tokens_here: r.kind != Kind::Group,
        repo_tokens: match r.kind {
            Kind::Group => Vec::new(),
            _ => repo_token_rows(app, &repo),
        },
        token_made: None,
        shares_here: matches!(r.kind, Kind::Hosted | Kind::Mirror),
        links: match r.kind {
            Kind::Hosted | Kind::Mirror => share_rows(app, r),
            _ => Vec::new(),
        },
        repo,
    }
}

/// Who may do what with a repository (its admins): grants, who has
/// access, trusted publishing and webhooks (server admins); the section
/// of its settings, alone.
pub(crate) async fn access_part(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
) -> Response {
    let console = crate::ops::cli_dl::console_base(&app, &headers);
    let (app2, c) = (app.clone(), v.caller.clone());
    api::blocking(&app, move |_| {
        let r = app2.repo_for(&c, &repo, Role::Admin)?;
        Ok(render(&access_view(&app2, &c, &r, &console)))
    })
    .await
    .unwrap_or_else(err_part)
}

/// A change of who can use `repo` done: its section drawn again where
/// it is (whatever asked), said in a toast with `toast`; the page again
/// when the viewer is no longer its admin.
async fn access_again(
    app: Arc<App>,
    v: Viewer,
    headers: HeaderMap,
    repo: String,
    toast: Value,
) -> Response {
    if app.repo_for(&v.caller, &repo, Role::Admin).is_err() {
        return refresh();
    }
    let mut r = access_part(State(app), v, headers, Path(repo)).await;
    let h = r.headers_mut();
    h.insert("HX-Retarget", HeaderValue::from_static("#s-access"));
    h.insert("HX-Reswap", HeaderValue::from_static("outerHTML"));
    h.insert("HX-Reselect", HeaderValue::from_static("#s-access"));
    triggered(&mut r, json!({ "pkgpod-toast": toast }));
    r
}

pub struct AccessRow {
    pub user: String,
    pub role: String,
    pub from: String,
}

/// Each user's role on `repo`, of effective visibility `vis`, as
/// `Auth::role` gives it (what is enforced), with the grants it comes
/// from.
pub(crate) fn access_rows(app: &App, repo: &str, vis: Visibility) -> Vec<AccessRow> {
    let grants: Vec<crate::auth::Grant> = app
        .auth
        .grants(Some(repo))
        .unwrap_or_default()
        .into_iter()
        .chain(app.auth.grants(Some("*")).unwrap_or_default())
        .collect();
    let teams = app.auth.teams().unwrap_or_default();
    let mut out = Vec::new();
    for u in app.auth.users().unwrap_or_default() {
        if u.disabled {
            continue;
        }
        let caller = Caller {
            user: Some(u.clone()),
            scope: None,
        };
        let Some(role) = app.auth.role(&caller, repo, vis) else {
            continue;
        };
        let mut from: Vec<String> = Vec::new();
        if u.admin {
            from.push("server admin".into());
        }
        for g in &grants {
            let on = if g.repo == "*" { "on *" } else { "here" };
            if g.subject == format!("user:{}", u.name) {
                from.push(format!("{} {on}", g.role.as_str()));
            } else if let Some(t) = g.subject.strip_prefix("team:")
                && teams
                    .iter()
                    .any(|x| x.name == t && x.members.contains(&u.name))
            {
                from.push(format!("{} {on}, team {t}", g.role.as_str()));
            }
        }
        if from.is_empty() && vis != Visibility::Private {
            from.push(vis.as_str().into());
        }
        // Lane c (P10c): an admin who may not delete for good, said so.
        let role = match role {
            Role::Admin if !app.auth.may_destroy(&caller, repo) => {
                "admin, not delete for good".to_string()
            }
            r => r.as_str().to_string(),
        };
        out.push(AccessRow {
            user: u.name,
            role,
            from: from.join("; "),
        });
    }
    out
}

// ---- the upstream's password ----

/// A secret a proxy or a mirror logs in to an origin with, as its
/// settings say it: never its value.
pub struct SecretLine {
    pub origin: String,
    /// "a user and password", "a token".
    pub what: &'static str,
    pub by: String,
    pub when: String,
    /// It is sent now (its origin is the upstream's or a fallback's).
    pub used: bool,
}

#[derive(Template)]
#[template(path = "settings_secret.html")]
pub(crate) struct SecretPart {
    pub(crate) repo: String,
    /// The one for its upstream, if set.
    pub(crate) main: Option<SecretLine>,
    /// Those for other origins (fallbacks, or an upstream it had).
    pub(crate) others: Vec<SecretLine>,
    /// Its upstream is at an http(s) origin: one can be set.
    pub(crate) settable: bool,
}

/// The upstream secrets of proxy or mirror `r`, as its admins see
/// them. Blocking.
fn secret_view(app: &App, r: &RepoInfo) -> SecretPart {
    let used = crate::api::secrets::used_at(r);
    let upstream = crate::api::secrets::upstream_origin(r).map(|o| o.to_string());
    let settable = upstream.is_some();
    let now = pkgpod_base::now();
    let mut main = None;
    let mut others = Vec::new();
    for row in app.engine.upstream_secrets(r.id).unwrap_or_default() {
        let main_one = upstream.as_deref() == Some(row.origin.as_str());
        let line = SecretLine {
            what: match row.kind {
                pkgpod_engine::secrets::SecretKind::Basic => "a user and password",
                pkgpod_engine::secrets::SecretKind::Bearer => "a token",
            },
            by: row.actor,
            when: since(row.updated, now),
            used: used.iter().any(|o| o.to_string() == row.origin),
            origin: row.origin,
        };
        if main_one {
            main = Some(line);
        } else {
            others.push(line);
        }
    }
    SecretPart {
        repo: r.name.clone(),
        main,
        others,
        settable,
    }
}

/// The upstream's password part again, after a change said in `toast`.
async fn secret_again(app: Arc<App>, v: &Viewer, repo: String, toast: &str) -> Response {
    let (app2, c) = (app.clone(), v.caller.clone());
    let part = api::blocking(&app, move |_| {
        let r = app2.repo_for(&c, &repo, Role::Admin)?;
        Ok(render(&secret_view(&app2, &r)))
    })
    .await;
    let mut r = part.unwrap_or_else(err_part);
    let h = r.headers_mut();
    h.insert("HX-Retarget", HeaderValue::from_static("#set-secret"));
    h.insert("HX-Reswap", HeaderValue::from_static("outerHTML"));
    triggered(&mut r, json!({ "pkgpod-toast": toast }));
    r
}

/// Sets the password (or token) a proxy or a mirror logs in to its
/// upstream with, through the API's handler (its admins); the value is
/// not shown again.
pub(crate) async fn upstream_secret_set(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let kind = match form_get(&form, "kind") {
        "" => "basic",
        k => k,
    };
    let user = form_get(&form, "user").trim();
    let req = crate::api::secrets::SecretSet {
        kind: kind.to_string(),
        user: (kind == "basic").then(|| user.to_string()),
        secret: form_get(&form, "secret").to_string(),
        origin: Some(form_get(&form, "origin").trim().to_string()).filter(|o| !o.is_empty()),
    };
    // Whether one was there for that origin: Replace said, else Set.
    let wanted = req.origin.clone();
    let had = app.engine.repo(&repo).ok().is_some_and(|r| {
        let at = wanted.or_else(|| crate::api::secrets::upstream_origin(&r).map(|o| o.to_string()));
        app.engine
            .upstream_secrets(r.id)
            .unwrap_or_default()
            .iter()
            .any(|row| Some(&row.origin) == at.as_ref())
    });
    match crate::api::secrets::secret_set(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Json(req),
    )
    .await
    {
        Ok(_) => {
            let said = match had {
                true => "Replaced the password.",
                false => "Set the password.",
            };
            secret_again(app, &v, repo, said).await
        }
        Err(e) => err_part(e),
    }
}

/// Removes the password a proxy or a mirror logs in to an origin with
/// (its upstream's unless another is named), through the API's handler.
pub(crate) async fn upstream_secret_drop(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let q = crate::api::secrets::OriginQ {
        origin: Some(form_get(&form, "origin").trim().to_string()).filter(|o| !o.is_empty()),
    };
    match crate::api::secrets::secret_remove(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(q),
    )
    .await
    {
        Ok(_) => secret_again(app, &v, repo, "Removed the password.").await,
        Err(e) => err_part(e),
    }
}

/// The field of `fields` a refusal of a settings change is about: the
/// API's field, or the engine's words of one (`setting NAME: …`, a
/// form's `NAME: …`).
pub(crate) fn field_of(e: &Error, fields: &[Field]) -> Option<String> {
    let name = match e {
        Error::Field { field, .. } => field.clone(),
        _ if e.status() == StatusCode::BAD_REQUEST => {
            let words = e.to_string();
            let words = words.strip_prefix("setting ").unwrap_or(&words);
            words.split_once(':')?.0.trim().to_string()
        }
        _ => return None,
    };
    fields.iter().any(|f| f.name == name).then_some(name)
}

/// A refused settings change beside its form, marked with the field it
/// is about (`data-field`), where the screen shows it under that field.
fn refused(e: Error, fields: &[Field]) -> Response {
    match field_of(&e, fields) {
        Some(f) => Html(format!(
            "<div class=\"plan\"><p class=\"error\" data-field=\"{}\">{}</p></div>",
            crate::serving::html(&f),
            crate::serving::html(&told(e))
        ))
        .into_response(),
        None => err_part(e),
    }
}

pub(crate) async fn settings_save(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let seq = |app: &App| {
        app.engine
            .repo(&repo)
            .and_then(|r| app.engine.current(&r))
            .ok()
            .flatten()
            .map(|v| v.seq)
    };
    // The right first, as the API checks it: a repository's settings and
    // how its form reads are for its admins, so one there is not, one the
    // caller may not see and one it may not change are answered as the
    // API answers them, whatever the form holds.
    let r = match app.repo_for(&v.caller, &repo, Role::Admin) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let before = seq(&app);
    let fields = match app.engine.fields(&r.format, r.kind) {
        Ok(f) => f,
        Err(e) => return err_part(e.into()),
    };
    // The settings screen, and a page's own switch (a proxy's offline, a
    // group's order), send only what they change, marked `_sparse`: what
    // they do not send is kept, a switch not sent too.
    let sparse = form_get(&form, "_sparse") == "1";
    // Lane d (P10b): the form as sent, to send again confirmed.
    let confirm = super::confirm::id_of(&form);
    let sent = super::confirm::without(form);
    let form = form_typed(sent.clone());
    let mut settings = match form_values(&fields, &form, sparse) {
        Ok(s) => s,
        Err(e) => return refused(e, &fields),
    };
    // Lane d (P10b): the quota is a server admin's, shown to others
    // without a field to change it: what they save keeps it.
    if !v.caller.is_admin()
        && let Some(m) = settings.as_object_mut()
    {
        for f in crate::ops::quota::FIELDS {
            m.remove(f);
        }
    }
    match api::repo_patch(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(crate::destroy::ConfirmQ { confirm }),
        Json(api::PatchReq {
            settings,
            release: false,
            ..Default::default()
        }),
    )
    .await
    {
        // Lane d (P10b): what keeping fewer loses, and the button that
        // saves it so.
        // Lane c (P10c): a quota that starts refusing loses nothing.
        Err(e @ Error::ConfirmRequired { .. }) if form_get(&sent, "_sparse") == "1" => {
            let label = match super::confirm::lossless(&e) {
                true => "Save and refuse",
                false => "Save and delete them",
            };
            super::confirm::or_err_form(e, "set-form", label)
        }
        Err(e @ Error::ConfirmRequired { .. }) => {
            let at = format!("/c/r/{}/settings", crate::serving::percent_encode(&repo));
            super::confirm::or_err(e, &at, &sent, "Save")
        }
        // Lane c (P10c): what it would delete for good is not theirs to.
        Err(Error::DestroyRequired(_)) => {
            super::confirm::not_saved(&repo, "Saving these settings", "Not saved")
        }
        // A new version only when what is published changed. Saved: the
        // form's changes are sent no more, and the page's head (its
        // description, who can read it) is drawn again.
        Ok(_) => {
            let mut r = match seq(&app) {
                Some(n) if Some(n) != before => msg(
                    true,
                    format!("Saved. What is published changed: version {n}."),
                ),
                _ => msg(true, "Saved."),
            };
            triggered(&mut r, json!({ "pkgpod-saved": true }));
            r
        }
        Err(e) => refused(e, &fields),
    }
}

/// What a grant's role says, in the toast: "alice can upload now."
fn role_said(subject: &str, role: &str, destroy: bool) -> String {
    let name = subject.split_once(':').map_or(subject, |(_, n)| n);
    let can = match (role, destroy) {
        ("admin", true) => "can manage it",
        ("admin", false) => "can manage it, not delete for good,",
        ("write", _) => "can upload",
        _ => "can read it",
    };
    format!("{name} {can} now.")
}

pub(crate) async fn grant(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Lane c (P10c): Give access's "Can manage" (admin-destroy) deletes
    // for good (refused to one who may not), "Can manage, not delete for
    // good" (admin-keep) does not. Lane c (P10e): an admin grant whose
    // form says neither does not delete for good.
    let (role, destroy) = match (form_get(&form, "role"), form_get(&form, "destroy")) {
        ("admin-destroy", _) => ("admin", Some(true)),
        ("admin-keep", _) => ("admin", Some(false)),
        (r, "false") => (r, Some(false)),
        (r, "true") => (r, Some(true)),
        ("admin", _) => ("admin", Some(false)),
        (r, _) => (r, None),
    };
    let req = api::GrantReq {
        subject: form_get(&form, "subject").to_string(),
        role: role.to_string(),
        destroy,
    };
    let said = role_said(&req.subject, &req.role, destroy != Some(false));
    match api::grant(State(app.clone()), v.who(), Path(repo.clone()), Json(req)).await {
        // On every repository: from People, which shows it again.
        Ok(_) if repo == "*" => refresh(),
        Ok(_) => access_again(app, v, headers, repo, json!(said)).await,
        Err(e) => err_part(e),
    }
}

pub(crate) async fn revoke(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path((repo, subject)): Path<(String, String)>,
) -> Response {
    // What it gave, for Undo.
    let had = app
        .auth
        .grants(Some(&repo))
        .unwrap_or_default()
        .into_iter()
        .find(|g| g.subject == subject)
        .map(|g| {
            // Undo gives it back as it was, destroy or not.
            let destroy = g.role == Role::Admin
                && crate::destroy::grant_destroys(&app, &repo, &subject).unwrap_or(true);
            (g.role.as_str().to_string(), destroy)
        });
    match api::revoke(
        State(app.clone()),
        v.who(),
        Path((repo.clone(), subject.clone())),
    )
    .await
    {
        Ok(_) if repo == "*" => refresh(),
        Ok(_) => {
            let name = subject.split_once(':').map_or(subject.as_str(), |(_, n)| n);
            let text = format!("Removed {name}.");
            let toast = match had {
                Some((role, destroy)) => json!({
                    "text": text,
                    "label": "Undo",
                    "post": format!("/c/r/{}/grants", crate::serving::percent_encode(&repo)),
                    "values": {"subject": subject, "role": role, "destroy": destroy.to_string()},
                }),
                None => json!(text),
            };
            access_again(app, v, headers, repo, toast).await
        }
        Err(e) => err_part(e),
    }
}

pub(crate) async fn repo_delete(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Lane c (P10c): the first call asks (a Destroy route always answers
    // 428 with what goes); its name is typed in the modal that shows
    // that, and the call with the id deletes only with it.
    let typed = form_get(&form, "confirm");
    let asked = super::confirm::id_of(&form).is_some();
    if typed != repo && (asked || !typed.is_empty()) {
        return msg(false, "Type the repository's name to delete it.");
    }
    let q = api::DeleteQ {
        remove_tree: (form_get(&form, "remove_tree") == "on").then(|| "1".into()),
        release: None,
        confirm: super::confirm::id_of(&form),
    };
    let at = format!("/c/r/{}/delete", crate::serving::percent_encode(&repo));
    let label = format!("Delete {repo}");
    match api::repo_delete(State(app), v.who(), Path(repo), Query(q)).await {
        Ok(_) => {
            let mut r = msg(true, "deleted");
            r.headers_mut()
                .insert("HX-Redirect", HeaderValue::from_static("/repos"));
            r
        }
        // Lane d (P10b): what it loses, and the button that deletes it.
        Err(e) => super::confirm::or_err(e, &at, &form, &label),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use tower::ServiceExt;

    use super::*;
    use crate::registry::probe;

    /// What the console answers to a settings save of `repo` with the
    /// urlencoded `form`, in the session `sid` (whose CSRF token is
    /// `csrf`).
    async fn save(app: &Arc<App>, sid: &str, csrf: &str, repo: &str, form: &str) -> String {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/c/r/{repo}/settings"))
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
            .header("x-csrf-token", csrf)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.to_string()))
            .unwrap();
        let resp = crate::web::router(app.clone()).oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        String::from_utf8(body.unwrap().to_vec()).unwrap()
    }

    /// The console's settings save checks the caller's right before it
    /// reads the form, as the API's change does: a caller who may not
    /// administer a repository, or may not see it, is answered with the
    /// API's refusal even when a JSON setting does not parse; only its
    /// admin is told the value is not JSON.
    #[tokio::test(flavor = "multi_thread")]
    async fn console_settings_save_checks_the_right_before_the_form() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        for name in ["hidden", "seen", "mine"] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: probe::ID.into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let u = app.auth.create_user("u", "u-password", false).unwrap();
        app.auth.grant("seen", "user:u", Role::Read).unwrap();
        app.auth.grant("mine", "user:u", Role::Admin).unwrap();
        let (sid, csrf) = app.auth.create_session(&u).unwrap();
        // The API's answer to u's change of `repo`'s settings.
        let patch = |repo: &str| {
            let caller = Caller {
                user: Some(u.clone()),
                scope: None,
            };
            api::repo_patch(
                State(app.clone()),
                Who(caller),
                Path(repo.to_string()),
                Query(Default::default()),
                Json(api::PatchReq {
                    settings: json!({"layout": {}}),
                    release: false,
                    ..Default::default()
                }),
            )
        };
        // layout={"hello": (cut short: not JSON).
        let bad = "layout=%7B%22hello%22%3A";
        for (repo, refusal) in [
            ("seen", "u may not do that on seen (admin needed)"),
            ("hidden", "no repository hidden"),
        ] {
            let e = patch(repo).await.unwrap_err().to_string();
            assert_eq!(e, refusal);
            let saved = save(&app, &sid, &csrf, repo, bad).await;
            assert!(
                saved.contains(&e) && !saved.contains("not JSON"),
                "{repo}: {saved}"
            );
        }
        // Its admin is told what is wrong with the form.
        let saved = save(&app, &sid, &csrf, "mine", bad).await;
        assert!(saved.contains("layout: not JSON"), "{saved}");
        assert!(!saved.contains("Saved."), "{saved}");
        assert_eq!(
            app.engine.repo("mine").unwrap().settings["layout"],
            json!({})
        );
    }

    /// The settings screen asks who may read a repository with three
    /// choices (public, internal, private: the current one checked), as
    /// the new-repository form does; a save sets it, and a value that is
    /// none of them is refused, said under its field.
    #[tokio::test(flavor = "multi_thread")]
    async fn visibility_surface_settings_screen_has_three_choices() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let n = pkgpod_engine::NewRepo {
            name: "hello".into(),
            format: probe::ID.into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"visibility": "internal"}),
        };
        app.engine.create_repo(n, "test").unwrap();
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, csrf) = app.auth.create_session(&u).unwrap();
        let page = |path: &str| {
            let req = axum::http::Request::builder()
                .uri(path)
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                let resp = crate::web::router(app).oneshot(req).await.unwrap();
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
                String::from_utf8(body.unwrap().to_vec()).unwrap()
            }
        };
        let choice = |v: &str, on: bool| {
            format!(
                "<input type=\"radio\" name=\"visibility\" value=\"{v}\" form=\"set-form\"{}>",
                if on { " checked" } else { "" }
            )
        };
        let form = page("/r/hello/settings").await;
        assert!(!form.contains("name=\"public\""), "{form}");
        assert!(!form.contains("<select name=\"visibility\""), "{form}");
        for (v, on) in [("public", false), ("internal", true), ("private", false)] {
            assert!(form.contains(&choice(v, on)), "{v}: {form}");
        }
        // The new-repository page asks it as three choices, one chosen.
        let new = page("/new").await;
        for v in ["public", "internal", "private"] {
            let choice = format!("name=\"visibility\" value=\"{v}\"");
            assert!(new.contains(&choice), "{v}: {new}");
        }
        assert!(
            new.contains("name=\"visibility\" value=\"internal\" checked"),
            "{new}"
        );
        let saved = save(&app, &sid, &csrf, "hello", "_sparse=1&visibility=public").await;
        assert!(saved.contains("Saved."), "{saved}");
        assert_eq!(
            app.engine.repo("hello").unwrap().settings["visibility"],
            "public"
        );
        let form = page("/r/hello/settings").await;
        assert!(form.contains(&choice("public", true)), "{form}");
        let saved = save(&app, &sid, &csrf, "hello", "_sparse=1&visibility=open").await;
        assert!(!saved.contains("Saved."), "{saved}");
        assert!(saved.contains("data-field=\"visibility\""), "{saved}");
        assert_eq!(
            app.engine.repo("hello").unwrap().settings["visibility"],
            "public"
        );
    }

    /// Every setting of every format and kind is on the settings screen
    /// once, in one section: nothing the engine takes is left out, and
    /// those its sections say in words of their own are where those
    /// sections draw them.
    #[test]
    fn console_settings_every_field_in_one_section() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let mut seen = 0;
        for f in app.engine.formats() {
            for &kind in f.kinds() {
                let all = app.engine.fields(f.id(), kind).unwrap();
                let ff = form_fields(&all, &Value::Null, "settings", &Default::default());
                let secs = sections(kind, ff, &[]);
                let mut names: Vec<(&str, Sec)> = Vec::new();
                for s in &secs {
                    // Each drawn as a field, in a sentence of its own,
                    // where it fetches from, or among the cleanup rules:
                    // one of them.
                    for x in &s.fields {
                        let ways = [
                            drawn(s.sec, &x.name),
                            s.rest().iter().any(|y| y.name == x.name),
                            s.fetched().iter().any(|y| y.name == x.name),
                            s.rules().iter().any(|y| y.name == x.name),
                        ];
                        let n = ways.iter().filter(|w| **w).count();
                        assert_eq!(n, 1, "{} {kind:?} {}: {ways:?}", f.id(), x.name);
                        names.push((&x.name, s.sec));
                    }
                }
                let mut want: Vec<&str> = all.iter().map(|x| x.name).collect();
                let mut got: Vec<&str> = names.iter().map(|x| x.0).collect();
                want.sort_unstable();
                got.sort_unstable();
                assert_eq!(got, want, "{} {kind:?}", f.id());
                for (name, sec) in &names {
                    // A section that draws a field draws it only there.
                    if *name == "schedule" {
                        assert_eq!(*sec, Sec::Schedule, "{} {kind:?}", f.id());
                    }
                    if matches!(*name, "keep_versions" | "keep_days") {
                        assert_eq!(*sec, Sec::Keep, "{} {kind:?}", f.id());
                    }
                    if *name == "members" {
                        assert_eq!(*sec, Sec::Members, "{} {kind:?}", f.id());
                    }
                }
                seen += 1;
            }
        }
        assert!(seen > 20, "{seen}");
        // Kinds alike: a mirror's upstream, a proxy's freshness, a
        // hosted repository's signing.
        assert_eq!(place(Kind::Mirror, "source"), Sec::Upstream);
        assert_eq!(place(Kind::Mirror, "dists"), Sec::Copy);
        assert_eq!(place(Kind::Proxy, "metadata_minutes"), Sec::Freshness);
        assert_eq!(place(Kind::Proxy, "offline"), Sec::Offline);
        assert_eq!(place(Kind::Group, "deploy"), Sec::Members);
        assert_eq!(place(Kind::Group, "reserve"), Sec::Advanced);
        assert_eq!(place(Kind::Hosted, "sign"), Sec::Sign);
        assert_eq!(place(Kind::Mirror, "key"), Sec::Advanced);
        assert_eq!(place(Kind::Hosted, "cleanup_max"), Sec::Keep);
    }

    /// A mirror's schedule as the screen's sentence reads it, and made
    /// from it: every 6 or 12 hours from a time, every day at one, only
    /// when asked; anything else is kept as cron.
    #[test]
    fn console_settings_schedule_sentence() {
        let s = sched_of("15 */6 * * *");
        assert_eq!((s.every, s.at.as_str()), ("6h", "00:15"));
        let s = sched_of("0 4/6 * * *");
        assert_eq!((s.every, s.at.as_str()), ("6h", "04:00"));
        let s = sched_of("30 1/12 * * *");
        assert_eq!((s.every, s.at.as_str()), ("12h", "01:30"));
        let s = sched_of("5 22 * * *");
        assert_eq!((s.every, s.at.as_str()), ("day", "22:05"));
        let s = sched_of("");
        assert_eq!(s.every, "never");
        assert_eq!(s.words, "Synced only when asked.");
        let s = sched_of("0 4 * * 1");
        assert_eq!((s.every, s.custom.as_str()), ("custom", "0 4 * * 1"));
        assert_eq!(s.words, "Synced every Monday at 04:00.");
        // Read by when it runs, however written; said in words.
        let s = sched_of("0 0,6,12,18 * * *");
        assert_eq!((s.every, s.at.as_str()), ("6h", "00:00"));
        assert_eq!(s.words, "Synced every 6 hours: 00, 06, 12, 18.");
        let s = sched_of("30 1,7,13,19 * * *");
        assert_eq!((s.every, s.at.as_str()), ("6h", "01:30"));
        assert_eq!(s.words, "Synced at 01:30, 07:30, 13:30, 19:30.");
        let s = sched_of("0 2 * * *");
        assert_eq!(
            (s.every, s.words.as_str()),
            ("day", "Synced daily at 02:00.")
        );
        let s = sched_of("0 4,5 * * *");
        assert_eq!(
            (s.every, s.words.as_str()),
            ("custom", "Synced at 04:00, 05:00.")
        );
        assert_eq!(sched_expr("6h", "16:00").unwrap(), "0 4/6 * * *");
        assert_eq!(sched_expr("6h", "00:15").unwrap(), "15 */6 * * *");
        assert_eq!(sched_expr("12h", "13:45").unwrap(), "45 1/12 * * *");
        assert_eq!(sched_expr("day", "04:00").unwrap(), "0 4 * * *");
        assert_eq!(sched_expr("never", "04:00").unwrap(), "");
        assert_eq!(sched_expr("custom", "04:00"), None);
        // What it makes reads back as it was asked, and says when.
        for (every, at) in [("6h", "16:20"), ("12h", "07:00"), ("day", "23:59")] {
            let e = sched_expr(every, at).unwrap();
            let s = sched_of(&e);
            assert_eq!(s.every, every, "{e}");
            assert!(s.next.starts_with("Next: "), "{e}: {}", s.next);
            assert!(
                !s.words.contains('*') && !s.words.contains('/'),
                "{e}: {}",
                s.words
            );
        }
    }

    /// A refusal names its field where the engine's words do, and only
    /// a field the repository has.
    #[test]
    fn console_settings_errors_name_their_field() {
        let fields = vec![
            Field::int("keep_days", 30, "days"),
            Field::text("description", "", "what"),
        ];
        let at = |e: Error| field_of(&e, &fields);
        let engine = |t: &str| Error::Engine(pkgpod_engine::Error::Invalid(t.into()));
        assert_eq!(
            at(engine("setting keep_days: expected an integer, got \"x\"")).as_deref(),
            Some("keep_days")
        );
        assert_eq!(
            at(Error::Invalid("description: not JSON".into())).as_deref(),
            Some("description")
        );
        assert_eq!(
            at(Error::field("keep_days", "too many")).as_deref(),
            Some("keep_days")
        );
        assert_eq!(at(engine("setting nope: what")), None);
        assert_eq!(
            at(Error::Forbidden("addresses: server admins".into())),
            None
        );
    }

    /// What a sparse form sends (app.js): a field not sent is kept; a
    /// choice of several sent as one empty value (none ticked) is
    /// emptied, ticked ones are those; a switch sent off is off.
    #[test]
    fn sparse_forms_keep_what_they_do_not_send_and_empty_a_choice() {
        let fields = [
            Field::multi("dists", vec!["main".into(), "next".into()], ""),
            Field::bool("replace", false, ""),
        ];
        let sent = |v: &[(&str, &str)]| -> Value {
            let v: Vec<(String, String)> = v
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            form_values(&fields, &v, true).unwrap()
        };
        assert_eq!(sent(&[]), json!({}));
        assert_eq!(sent(&[("dists", "")]), json!({"dists": []}));
        assert_eq!(
            sent(&[("dists", ""), ("dists", "next")]),
            json!({"dists": ["next"]})
        );
        assert_eq!(sent(&[("replace", "false")]), json!({"replace": false}));
    }
}
