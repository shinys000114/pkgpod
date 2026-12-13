// SPDX-License-Identifier: AGPL-3.0-only

//! People: users, teams and tokens, and what each can do.
//!
//! A server admin sees everyone, every team and every token, and
//! changes them. An admin of a team sees their teams and the people in
//! them, and adds or takes out members; anyone else sees the teams they
//! are in. What someone can do is told per repository, as it is
//! enforced ([`Auth::role`](crate::auth::Auth::role)), and of the
//! repositories the viewer may read alone.

use pkgpod_engine::RepoInfo;
use pkgpod_proto::Visibility;

use super::*;
use crate::auth::{Grant, Scope, Team, TokenInfo, User};

// ---- what someone can do ----

/// Whose rights are asked: a user, a team, or a token (of its user).
#[derive(Debug, Clone)]
pub(crate) enum Subject {
    User(User),
    Team(Team),
    Token(TokenInfo, User),
}

/// What People's drawer answers a viewer who is not a server admin of
/// a subject they are not shown, and of one that is not there, alike:
/// it names nothing, so that neither tells the other apart.
pub(crate) const NOT_SHOWN: &str = "no such person, team or token";

impl Subject {
    /// `user:<name>`, `team:<name>` or `token:<id>`, as it is; a token
    /// looked up among user `of`'s alone where it is given (else
    /// among everyone's).
    pub(crate) fn find(app: &App, key: &str, of: Option<&str>) -> Result<Subject> {
        let bad = || Error::Invalid(format!("no one is {key:?}: user:, team: or token:"));
        let (k, v) = key.split_once(':').ok_or_else(bad)?;
        Ok(match k {
            "user" => Subject::User(app.auth.user(v)?),
            "team" => Subject::Team(app.auth.team(v)?),
            "token" => {
                let id: i64 = v.parse().map_err(|_| bad())?;
                let t = app
                    .auth
                    .tokens(of)?
                    .into_iter()
                    .find(|t| t.id == id)
                    .ok_or_else(|| Error::NotFound(format!("no token {id}")))?;
                let u = app.auth.user(&t.user)?;
                Subject::Token(t, u)
            }
            _ => return Err(bad()),
        })
    }

    fn name(&self) -> &str {
        match self {
            Subject::User(u) => &u.name,
            Subject::Team(t) => &t.name,
            Subject::Token(t, _) => &t.name,
        }
    }
}

/// A repository and what the subject can do there, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct RightRow {
    pub repo: String,
    /// Manage, Upload, Read or Nothing.
    pub can: &'static str,
    /// Where it uploads, when a token writes only under some paths of
    /// a files repository ("monthly/ and status/"); empty: anywhere.
    pub only: String,
    /// Why, in one clause: what decides `can`.
    pub because: String,
}

/// A role in the words People uses.
pub(crate) fn can_words(role: Option<Role>) -> &'static str {
    match role {
        Some(Role::Admin) => "Manage",
        Some(Role::Write) => "Upload",
        Some(Role::Read) => "Read",
        None => "Nothing",
    }
}

/// The repositories a token names, each once, in its order: what it
/// is for.
fn token_repos(entries: &[String]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for e in entries {
        let r = crate::auth::entry_repo(e);
        if !v.iter().any(|x| x == r) {
            v.push(r.to_string());
        }
    }
    v
}

/// What a token is for, in words: "every repository its user may use",
/// or its repositories, those it names by paths with them ("storage
/// (monthly/ and status/), dockerhub and git").
pub(crate) fn token_for_words(entries: &[String]) -> String {
    if entries.is_empty() {
        return "every repository its user may use".into();
    }
    let named: Vec<String> = token_repos(entries)
        .into_iter()
        .map(|r| {
            let paths: Vec<String> = entries
                .iter()
                .filter_map(|e| e.split_once(':'))
                .filter(|(x, _)| *x == r)
                .map(|(_, p)| p.to_string())
                .collect();
            let whole = entries.contains(&r);
            match whole || paths.is_empty() {
                true => r,
                false => format!("{r} ({})", and_words(&paths)),
            }
        })
        .collect();
    and_words(&named)
}

/// What `who` can do on each of `repos` (with their effective
/// visibilities), as it is enforced, and why in one clause: what
/// decides it. [`access_rows`] turned round, from one subject to every
/// repository. A team can do what its grants give its members. A grant
/// through a team names the team where the viewer is shown it
/// (`sees_team`), else says it is another. A token can do what its
/// user can within its limits; where it names a files repository by
/// paths alone, it uploads there (`only`), as a write checks them
/// ([`App::fenced_write`]).
pub(crate) fn rights_of(
    app: &App,
    who: &Subject,
    repos: &[(RepoInfo, Visibility)],
    sees_team: &dyn Fn(&str) -> bool,
) -> Result<Vec<RightRow>> {
    // The grants that give the most first, a repository's own before
    // one on every repository.
    let mut grants = app.auth.grants(None)?;
    grants.sort_by_key(|g| (std::cmp::Reverse(g.role), g.repo == "*"));
    let teams = app.auth.teams()?;
    let (user, scope) = match who {
        Subject::User(u) => (Some(u), None),
        Subject::Token(t, u) => (
            Some(u),
            Some(Scope {
                repos: t.repos.clone(),
                role: t.role,
                exchanged: t.kind == "trust",
                expires: t.expires,
                ..Default::default()
            }),
        ),
        Subject::Team(_) => (None, None),
    };
    let in_teams: Vec<&str> = match user {
        Some(u) => teams
            .iter()
            .filter(|t| t.members.contains(&u.name))
            .map(|t| t.name.as_str())
            .collect(),
        None => Vec::new(),
    };
    let only_for = scope
        .as_ref()
        .map(|s| and_words(&token_repos(&s.repos)))
        .unwrap_or_default();
    let mut out = Vec::new();
    for (r, vis) in repos {
        let here = |g: &&Grant| g.repo == r.name || g.repo == "*";
        // Why the user (or team) itself has `role` here: the grant that
        // gives it, else what anyone has.
        let given = |role: Option<Role>, subject: &str| -> String {
            let Some(role) = role else {
                return String::new();
            };
            for g in grants.iter().filter(here).filter(|g| g.role >= role) {
                if g.subject == subject {
                    return grant_words(g, "");
                }
                if let Some(t) = g.subject.strip_prefix("team:")
                    && in_teams.contains(&t)
                {
                    let to = match sees_team(t) {
                        true => format!("team {t}"),
                        false => "another team of theirs".to_string(),
                    };
                    return grant_words(g, &to);
                }
            }
            match vis {
                v if v.is_public() => "public: anyone can read it".into(),
                Visibility::Internal => "internal: anyone signed in can read it".into(),
                _ => String::new(),
            }
        };
        let (role, only, because) = match (who, user) {
            (Subject::Team(t), _) => {
                let role = grants
                    .iter()
                    .filter(here)
                    .find(|g| g.subject == format!("team:{}", t.name))
                    .map(|g| g.role);
                (
                    role,
                    String::new(),
                    given(role, &format!("team:{}", t.name)),
                )
            }
            (_, Some(u)) if u.disabled => (None, String::new(), "locked out".into()),
            (_, Some(u)) => {
                let me = format!("user:{}", u.name);
                let mine = |role: Option<Role>| match u.admin {
                    true => "server admin".to_string(),
                    false => given(role, &me),
                };
                let alone = Caller {
                    user: Some(u.clone()),
                    scope: None,
                };
                let theirs = app.auth.role(&alone, &r.name, *vis);
                match &scope {
                    None => (theirs, String::new(), mine(theirs)),
                    Some(s) => {
                        let caller = Caller {
                            user: Some(u.clone()),
                            scope: Some(s.clone()),
                        };
                        let role = app.auth.role(&caller, &r.name, *vis);
                        let fenced = app.fenced_write(&caller, r);
                        if !caller.in_scope(&r.name) {
                            let why = match role {
                                Some(_) => "public: anyone can read it".to_string(),
                                None => format!("this token is for {only_for} only"),
                            };
                            (role, String::new(), why)
                        } else if let Some(f) = fenced {
                            let paths: Vec<String> = f.prefixes().to_vec();
                            let why = "this token is for these folders only".to_string();
                            (Some(Role::Write), and_words(&paths), why)
                        } else if caller.fence(&r.name).is_some() && theirs > role {
                            let why = "this token names only some of its paths, so it only reads";
                            (role, String::new(), why.to_string())
                        } else if theirs > role && role.is_some() {
                            let why = match s.role {
                                Role::Read => "this token is limited to reading",
                                _ => "this token is limited to uploading",
                            };
                            (role, String::new(), why.to_string())
                        } else {
                            (role, String::new(), mine(role))
                        }
                    }
                }
            }
            (_, None) => (None, String::new(), String::new()),
        };
        // No one uploads to a proxy or a mirror: what more than reading
        // gives there is said, not "Upload".
        let (can, because) = match (r.kind, role) {
            (pkgpod_engine::Kind::Proxy, Some(Role::Write)) => ("Read", PROXY_WRITE.to_string()),
            (pkgpod_engine::Kind::Mirror, Some(Role::Write)) => {
                let what = match r.versioned_mirror() {
                    true => MIRROR_WRITE_VERSIONS,
                    false => MIRROR_WRITE,
                };
                ("Read", what.to_string())
            }
            _ => (can_words(role), because),
        };
        out.push(RightRow {
            repo: r.name.clone(),
            can,
            only,
            because,
        });
    }
    Ok(out)
}

/// What who may upload elsewhere does to a proxy ([`rights_of`]): its
/// cache's pins, evictions and fetches ahead (the API's cache actions).
pub(crate) const PROXY_WRITE: &str =
    "a proxy takes no uploads; its cached files may be pinned, evicted and fetched ahead";

/// What who may upload elsewhere does to a mirror ([`rights_of`]): sync
/// it now and stop a sync; one that keeps its syncs as versions, label
/// them too.
pub(crate) const MIRROR_WRITE: &str =
    "a mirror takes no uploads; it may be synced now and a sync stopped";

/// [`MIRROR_WRITE`] of a mirror that keeps its syncs as versions.
pub(crate) const MIRROR_WRITE_VERSIONS: &str =
    "a mirror takes no uploads; it may be synced now, a sync stopped and its versions labelled";

/// Why a grant counts, to whom (`to`; empty: the subject itself), and
/// where: "given here", "given to team web on every repository".
fn grant_words(g: &Grant, to: &str) -> String {
    let on = if g.repo == "*" {
        "on every repository"
    } else {
        "here"
    };
    match to {
        "" => format!("given {on}"),
        to => format!("given to {to} {on}"),
    }
}

/// What `rows` come to, in a few words: the most they give and where
/// ("Upload to acme, hello", "Read everything", "Upload to storage
/// (monthly/)"), and how many repositories they give less.
pub(crate) fn can_summary(rows: &[RightRow]) -> String {
    let rank = |c: &str| match c {
        "Manage" => 3,
        "Upload" => 2,
        "Read" => 1,
        _ => 0,
    };
    let Some(top) = rows.iter().map(|r| rank(r.can)).max().filter(|t| *t > 0) else {
        return "Nothing".into();
    };
    let at: Vec<String> = rows
        .iter()
        .filter(|r| rank(r.can) == top)
        .map(|r| match r.only.as_str() {
            "" => r.repo.clone(),
            only => format!("{} ({only})", r.repo),
        })
        .collect();
    let verb = match top {
        3 => "Manage",
        2 => "Upload to",
        _ => "Read",
    };
    let less = rows
        .iter()
        .filter(|r| (1..top).contains(&rank(r.can)))
        .count();
    let what = if at.len() == rows.len() && rows.len() > 2 {
        format!("{verb} everything")
    } else if at.len() <= 2 {
        format!("{verb} {}", at.join(", "))
    } else {
        format!("{verb} {} repositories", at.len())
    };
    match less {
        0 => what,
        n => format!("{what}; read {n} more"),
    }
}

/// The repositories the viewer may read, with their visibilities, by
/// name: what People tells of, so that it names none the viewer is not
/// shown.
fn readable(app: &App, viewer: &Caller) -> Result<Vec<(RepoInfo, Visibility)>> {
    let mut v: Vec<(RepoInfo, Visibility)> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| viewer.is_admin() || crate::serving::role(app, viewer, r).is_some())
        .map(|r| {
            let vis = crate::serving::visibility(app, &r);
            (r, vis)
        })
        .collect();
    v.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    Ok(v)
}

// ---- the page ----

pub struct PersonRow {
    /// person, team or token: the filter's.
    pub kind: &'static str,
    pub name: String,
    pub sub: String,
    pub kind_words: String,
    pub can: String,
    pub seen: String,
    pub note: String,
    /// What opens its drawer (`user:ann`); none when the viewer may
    /// not open it.
    pub subject: String,
    /// Lane b (P10c): how they sign in ("Password, then app"), whether
    /// with no password (an integration alone), the pill when this
    /// server asks a second step they have not set up; told where the
    /// row opens.
    pub signs: String,
    pub no_password: bool,
    pub signs_pill: &'static str,
    /// Where they were last seen from (a server admin's), and pills in
    /// place of the words (idle, never used, never expires).
    pub seen_sub: String,
    pub pills: Vec<String>,
}

#[derive(Template)]
#[template(path = "people.html")]
pub(crate) struct PeoplePage {
    pub(crate) s: Shell,
    pub(crate) rows: Vec<PersonRow>,
    pub(crate) people: usize,
    pub(crate) teams: usize,
    pub(crate) tokens: usize,
    /// Rights on every repository (a server admin's).
    pub(crate) global: Vec<GrantRow>,
    /// Who rights on every repository may be given to.
    pub(crate) grantable: Vec<String>,
    /// Users who may be a new team's first admin.
    pub(crate) users: Vec<String>,
    /// Repositories a new token can be limited to.
    pub(crate) repos: Vec<String>,
    /// Lane b (P10c): the viewer is shown an access review (a server
    /// admin, or an admin of a repository).
    pub(crate) review: bool,
    /// Lane b (P10c): the viewer may delete something for good, and so
    /// may a token of theirs (with Manage).
    pub(crate) may_destroy: bool,
}

/// Users & teams and Teams are People now.
pub(crate) async fn teams_page() -> Redirect {
    Redirect::to("/people")
}

pub(crate) async fn people_page(st: St, v: Viewer) -> Response {
    let s = v.shell("people").await;
    page(s.clone(), people_page_of(st, v, s).await)
}

/// A user's row: what they are, when they last signed in (`seen`, a
/// server admin's), whether the viewer opens it (`open`), and what they
/// can do (of `repos`) where the viewer does: the viewer is not told
/// of the others more than the drawer would tell.
fn person_row(
    app: &App,
    u: &User,
    teams: &[Team],
    repos: &[(RepoInfo, Visibility)],
    seen: String,
    me: &str,
    open: bool,
) -> Result<PersonRow> {
    let theirs: Vec<&str> = teams
        .iter()
        .filter(|t| t.members.contains(&u.name))
        .map(|t| t.name.as_str())
        .collect();
    let mut kind = "Person".to_string();
    if u.admin {
        kind.push_str(", server admin");
    }
    if !theirs.is_empty() {
        kind.push_str(&format!(", in {}", theirs.join(", ")));
    }
    if u.disabled {
        kind.push_str(", locked out");
    }
    Ok(PersonRow {
        kind: "person",
        name: u.name.clone(),
        sub: if u.name == me {
            "you".into()
        } else {
            String::new()
        },
        kind_words: kind,
        can: match (open, u.admin && !u.disabled) {
            (false, _) => String::new(),
            (true, true) => "Everything".into(),
            // Of the teams the viewer is shown: the summary names none.
            (true, false) => {
                can_summary(&rights_of(app, &Subject::User(u.clone()), repos, &|t| {
                    teams.iter().any(|x| x.name == t)
                })?)
            }
        },
        seen,
        note: String::new(),
        subject: if open {
            format!("user:{}", u.name)
        } else {
            String::new()
        },
        signs: String::new(),
        no_password: false,
        signs_pill: "",
        seen_sub: String::new(),
        pills: Vec::new(),
    })
}

/// A token's row (a server admin's).
fn token_row(
    app: &App,
    t: TokenInfo,
    repos: &[(RepoInfo, Visibility)],
    now: i64,
) -> Result<PersonRow> {
    let u = app.auth.user(&t.user)?;
    let (seen, seen_sub, pills) = super::person::token_seen(&t, now);
    let all = u.admin && t.repos.is_empty() && t.role == Role::Admin;
    let can = if all {
        "Everything".into()
    } else {
        can_summary(&rights_of(
            app,
            &Subject::Token(t.clone(), u),
            repos,
            &|_| true,
        )?)
    };
    Ok(PersonRow {
        kind: "token",
        name: t.name.clone(),
        sub: format!("of {}", t.user),
        kind_words: match t.kind.as_str() {
            "login" => "Token, from pkgpod login".into(),
            "trust" => "Token, given to a CI job".into(),
            "master" => match t.hosts.as_ref().map_or(0, Vec::len) {
                1 => "Master token, of 1 host".into(),
                n => format!("Master token, of {n} hosts"),
            },
            _ => "Token".into(),
        },
        can,
        seen,
        note: match t.expires {
            Some(e) if e <= now => "expired".into(),
            Some(e) => format!("expires in {} days", (e - now + 86399) / 86400),
            None => String::new(),
        },
        subject: format!("token:{}", t.id),
        signs: String::new(),
        no_password: false,
        signs_pill: "",
        seen_sub,
        pills: pills.into_iter().map(str::to_string).collect(),
    })
}

/// A repository token's row (a server admin's): what it reads, said
/// so; its rights are not opened (it is no one's, and reads that
/// repository alone).
fn repo_token_row(t: crate::auth::repo_token::RepoToken, now: i64) -> PersonRow {
    PersonRow {
        kind: "token",
        name: t.name,
        sub: format!("of {}", t.repo),
        kind_words: "Repository token".into(),
        can: format!("Read {}", t.repo),
        seen: t.used.map(|u| super::since(u, now)).unwrap_or_default(),
        signs: String::new(),
        no_password: false,
        signs_pill: "",
        seen_sub: String::new(),
        pills: match (t.used, t.expires) {
            (None, None) => vec!["Never used".into(), "Never expires".into()],
            (None, _) => vec!["Never used".into()],
            (_, None) => vec!["Never expires".into()],
            _ => Vec::new(),
        },
        note: match t.expires {
            Some(e) if e <= now => "expired".into(),
            Some(e) => format!("expires in {} days", (e - now + 86399) / 86400),
            None => String::new(),
        },
        subject: String::new(),
    }
}

async fn people_page_of(State(app): St, v: Viewer, s: Shell) -> Result<Response> {
    let c = v.caller.clone();
    let me = s.user.clone();
    let page = api::blocking(&app, move |app| {
        let admin = c.is_admin();
        let now = pkgpod_base::now();
        let repos = readable(app, &c)?;
        // The teams the viewer is shown: all, or those they are in.
        let teams: Vec<Team> = app
            .auth
            .teams()?
            .into_iter()
            .filter(|t| admin || t.members.contains(&me))
            .collect();
        let leads = |name: &str| {
            teams
                .iter()
                .any(|t| t.admins.contains(&me) && t.members.iter().any(|m| m == name))
        };
        let users: Vec<User> = app
            .auth
            .users()?
            .into_iter()
            .filter(|u| admin || u.name == me || teams.iter().any(|t| t.members.contains(&u.name)))
            .collect();
        let names: Vec<&str> = users.iter().map(|u| u.name.as_str()).collect();
        let (seen, act) = if admin {
            (
                app.auth.last_logins(&names)?,
                super::person::last_seen(app)?,
            )
        } else {
            (HashMap::new(), HashMap::new())
        };
        // Lane b (P10c): how each signs in, told where the row opens.
        let ways = super::person::ways(app)?;
        let policy = super::person::two_factor(app);
        let mut rows = Vec::new();
        for u in &users {
            let open = admin || u.name == me || leads(&u.name);
            let mut row = person_row(app, u, &teams, &repos, String::new(), &me, open)?;
            if admin {
                let (words, sub, pill) =
                    super::person::seen_words(seen.get(&u.name).copied(), act.get(&u.name), now);
                row.seen = words;
                row.seen_sub = sub;
                row.pills = Some(pill).filter(|p| !p.is_empty()).into_iter().collect();
            }
            if open && let Some(w) = ways.get(&u.name) {
                let covered = super::person::covers(policy.as_deref(), u.admin);
                let (signs, no_password, pill) = super::person::signs_with(w, covered);
                row.signs = signs;
                row.no_password = no_password;
                row.signs_pill = pill;
            }
            rows.push(row);
        }
        for t in &teams {
            let lead = admin || t.admins.contains(&me);
            rows.push(PersonRow {
                kind: "team",
                name: t.name.clone(),
                sub: match t.admins.len() {
                    0 => String::new(),
                    _ => format!("run by {}", t.admins.join(", ")),
                },
                kind_words: format!(
                    "Team of {}{}",
                    t.members.len(),
                    if t.members.contains(&me) {
                        ", yours"
                    } else {
                        ""
                    }
                ),
                can: if lead {
                    can_summary(&rights_of(app, &Subject::Team(t.clone()), &repos, &|_| {
                        true
                    })?)
                } else {
                    String::new()
                },
                seen: String::new(),
                note: String::new(),
                subject: if lead {
                    format!("team:{}", t.name)
                } else {
                    String::new()
                },
                signs: String::new(),
                no_password: false,
                signs_pill: "",
                seen_sub: String::new(),
                pills: Vec::new(),
            });
        }
        let (mut global, mut grantable, mut pick) = (Vec::new(), Vec::new(), Vec::new());
        if admin {
            for t in app.auth.tokens(None)? {
                rows.push(token_row(app, t, &repos, now)?);
            }
            // A repository's tokens, of no user: they read it alone.
            for t in app.auth.all_repo_tokens()? {
                rows.push(repo_token_row(t, now));
            }
            global = app
                .auth
                .grants(Some("*"))?
                .into_iter()
                .map(|g| GrantRow {
                    subject: g.subject,
                    role: g.role.as_str().into(),
                })
                .collect();
            grantable = users
                .iter()
                .filter(|u| !u.admin)
                .map(|u| format!("user:{}", u.name))
                .chain(teams.iter().map(|t| format!("team:{}", t.name)))
                .collect();
            pick = users.iter().map(|u| u.name.clone()).collect();
        }
        let mine = repos.iter().map(|(r, _)| r.name.clone()).collect();
        let review = admin || !crate::api::access::administered(app, &c)?.is_empty();
        let may_destroy = admin || repos.iter().any(|(r, _)| app.auth.may_destroy(&c, &r.name));
        Ok((rows, global, grantable, pick, mine, (review, may_destroy)))
    })
    .await?;
    let (rows, global, grantable, users, repos, (review, may_destroy)) = page;
    let count = |k: &str| rows.iter().filter(|r: &&PersonRow| r.kind == k).count();
    Ok(render(&PeoplePage {
        people: count("person"),
        teams: count("team"),
        tokens: count("token"),
        s,
        rows,
        global,
        grantable,
        users,
        repos,
        review,
        may_destroy,
    }))
}

// ---- the drawer: what someone can do ----

#[derive(Deserialize)]
pub(crate) struct RightsQ {
    #[serde(default)]
    pub(crate) subject: String,
}

pub struct MemberRow {
    pub name: String,
    pub admin: bool,
    /// Lane b (P10c): the integration whose group rules put them there,
    /// if one did.
    pub source: String,
}

#[derive(Template)]
#[template(path = "people_rights.html")]
pub(crate) struct RightsPart {
    pub(crate) name: String,
    /// user, team or token.
    pub(crate) kind: &'static str,
    pub(crate) lead: String,
    pub(crate) rows: Vec<RightRow>,
    /// Some repositories are left out: the viewer may not read them.
    pub(crate) hidden: bool,
    /// A server admin's: change the person (not themselves).
    pub(crate) manage_user: bool,
    /// The viewer's own: their password and tokens are on My account.
    pub(crate) is_me: bool,
    pub(crate) disabled: bool,
    pub(crate) user_admin: bool,
    /// The person's teams the viewer changes, and whether the person
    /// leads each.
    pub(crate) in_teams: Vec<MemberRow>,
    /// Teams the person may be put in (a server admin's).
    pub(crate) other_teams: Vec<String>,
    /// A team's members.
    pub(crate) members: Vec<MemberRow>,
    /// The viewer is a server admin.
    pub(crate) admin: bool,
    /// Users to put in the team, from a list (a server admin's; a
    /// team's admin names them).
    pub(crate) pick: Vec<String>,
    pub(crate) token_id: i64,
    /// Lane b (P10c): to a server admin, of someone else: how they sign
    /// in, and their tokens (a master's host tokens under it).
    pub(crate) signin: Option<super::person::SigningIn>,
    pub(crate) tokens: Vec<super::person::TokGroup>,
}

/// What a user, a team or a token can do, for People's drawer: to a
/// server admin, of anyone; to anyone else, of themselves, their own
/// tokens, and the teams they lead and the people in them. Anyone
/// else, and anyone not there, is answered alike ([`NOT_SHOWN`]).
pub(crate) async fn rights_part(State(app): St, v: Viewer, Query(q): Query<RightsQ>) -> Response {
    // Lane b (P10c): the person's drawer, as its changes answer it too.
    let c = v.caller.clone();
    let me = v.s.user.clone();
    let part = api::blocking(&app, move |app| rights_part_of(app, &c, &me, &q.subject)).await;
    match part {
        Ok(p) => render(&p),
        Err(e) => err_part(e),
    }
}

pub(crate) fn rights_part_of(app: &App, c: &Caller, me: &str, subject: &str) -> Result<RightsPart> {
    let admin = c.is_admin();
    // Who is not a server admin is told of no one they are not shown,
    // as of one not there: their own tokens alone are looked up, and
    // either is the same answer, naming nothing.
    let none = || Error::NotFound(NOT_SHOWN.into());
    let who = match Subject::find(app, subject, (!admin).then_some(me)) {
        Err(e) if !admin && e.status() == StatusCode::NOT_FOUND => return Err(none()),
        found => found?,
    };
    let teams = app.auth.teams()?;
    let leads = |t: &Team| admin || t.admins.iter().any(|a| a == me);
    // The teams the viewer is shown: all, or those they are in.
    let sees_team = |name: &str| {
        admin
            || teams
                .iter()
                .any(|t| t.name == name && t.members.iter().any(|m| m == me))
    };
    let may = admin
        || match &who {
            Subject::User(u) => {
                u.name == me
                    || teams
                        .iter()
                        .any(|t| leads(t) && t.members.contains(&u.name))
            }
            Subject::Team(t) => leads(t),
            Subject::Token(t, _) => t.user == me,
        };
    if !may {
        return Err(none());
    }
    let repos = readable(app, c)?;
    let hidden = !admin && app.engine.repos()?.len() > repos.len();
    let mut rows = rights_of(app, &who, &repos, &sees_team)?;
    // What gives something first, each by name.
    rows.sort_by_key(|r| r.can == "Nothing");
    let mut part = RightsPart {
        name: who.name().to_string(),
        kind: "user",
        lead: String::new(),
        rows,
        hidden,
        manage_user: false,
        is_me: false,
        disabled: false,
        user_admin: false,
        in_teams: Vec::new(),
        other_teams: Vec::new(),
        members: Vec::new(),
        admin,
        pick: Vec::new(),
        token_id: 0,
        signin: None,
        tokens: Vec::new(),
    };
    match &who {
        Subject::User(u) => {
            part.lead = match (u.admin, u.disabled) {
                (_, true) => "Locked out: they cannot sign in.".into(),
                (true, _) => "A server admin: they can do everything.".into(),
                _ => "A person.".into(),
            };
            part.manage_user = admin && u.name != me;
            part.is_me = u.name == me;
            part.disabled = u.disabled;
            part.user_admin = u.admin;
            // Lane b (P10c): where they were last seen, how they sign
            // in, their tokens; what they manage but may not delete for
            // good.
            let now = pkgpod_base::now();
            if admin {
                let login = app.auth.last_logins(&[u.name.as_str()])?;
                let act = super::person::last_seen(app)?;
                let (words, from, idle) =
                    super::person::seen_words(login.get(&u.name).copied(), act.get(&u.name), now);
                part.lead.push_str(&match (words.as_str(), from.as_str()) {
                    ("never", _) => " Never signed in.".to_string(),
                    ("", _) => format!(" {idle} now."),
                    (w, "") => format!(" Last seen {w}."),
                    (w, f) => format!(" Last seen {w} from {f}."),
                });
            }
            if part.manage_user {
                part.signin = Some(super::person::signing_in(app, u, now)?);
                part.tokens = super::person::token_groups(app, &u.name, now)?;
            }
            let me_too = Caller {
                user: Some(u.clone()),
                scope: None,
            };
            for r in part.rows.iter_mut() {
                if r.can == "Manage" && !app.auth.may_destroy(&me_too, &r.repo) {
                    r.can = "Manage, not delete for good";
                }
            }
            let ruled = super::person::rule_teams(app, u.id)?;
            for t in &teams {
                if t.members.contains(&u.name) {
                    if leads(t) {
                        part.in_teams.push(MemberRow {
                            name: t.name.clone(),
                            admin: t.admins.contains(&u.name),
                            source: ruled.get(&t.name).cloned().unwrap_or_default(),
                        });
                    }
                } else if admin {
                    part.other_teams.push(t.name.clone());
                }
            }
        }
        Subject::Team(t) => {
            part.kind = "team";
            part.lead = format!(
                "A team of {}. Its members can do what it is given.",
                t.members.len()
            );
            part.members = t
                .members
                .iter()
                .map(|m| MemberRow {
                    name: m.clone(),
                    admin: t.admins.contains(m),
                    source: String::new(),
                })
                .collect();
            if admin {
                part.pick = app
                    .auth
                    .users()?
                    .into_iter()
                    .filter(|u| !t.members.contains(&u.name))
                    .map(|u| u.name)
                    .collect();
            }
        }
        Subject::Token(t, _) => {
            part.kind = "token";
            part.token_id = t.id;
            let repos = token_for_words(&t.repos);
            let until = match t.expires {
                Some(e) => format!(", until {}", when(Some(e))),
                None => String::new(),
            };
            part.lead = format!(
                "A token of {}, for {repos}: it can {} at most{until}.",
                t.user,
                can_words(Some(t.role)).to_lowercase(),
            );
        }
    }
    Ok(part)
}

// ---- changes ----

pub(crate) fn refresh() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut()
        .insert("HX-Refresh", HeaderValue::from_static("true"));
    r
}

pub(crate) async fn user_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::UserReq {
        name: form_get(&form, "name").trim().to_string(),
        password: form_get(&form, "password").to_string(),
        admin: form_get(&form, "admin") == "on",
    };
    match api::user_create(State(app), v.who(), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn user_change(
    State(app): St,
    v: Viewer,
    Path(user): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let flag = |k: &str| match form_get(&form, k) {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let req = api::UserPatch {
        password: Some(form_get(&form, "password").to_string()).filter(|p| !p.is_empty()),
        admin: flag("admin"),
        disabled: flag("disabled"),
        // A password set here is a reset: the user's tokens go with
        // the old one, as with `pkgpod admin reset-password`.
        keep_tokens: false,
    };
    match api::user_patch(State(app.clone()), v.who(), Path(user.clone()), Json(req)).await {
        // Lane p (P10e): left with no way to sign in (let back in with
        // no password): said in the drawer, which stays open on the
        // Password to give.
        Ok(Json(done)) if done["no_way_in"] == true => {
            let toast = format!(
                "{user} has no way to sign in: give them a password, then they link their \
                 accounts again."
            );
            super::person::drawer_again(&app, &v, &user, toast).await
        }
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn user_delete(
    State(app): St,
    v: Viewer,
    Path(user): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Lane d (P10b): what goes with them, asked first.
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    let at = format!("/c/users/{}/delete", crate::serving::percent_encode(&user));
    let label = format!("Delete {user}");
    match api::user_delete(State(app), v.who(), Path(user), Query(q)).await {
        Ok(_) => refresh(),
        Err(e) => super::confirm::or_err(e, &at, &form, &label),
    }
}

pub(crate) async fn team_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::teams::TeamReq {
        name: form_get(&form, "name").trim().to_string(),
        admin: Some(form_get(&form, "admin").to_string()),
    };
    match api::teams::team_create(State(app), v.who(), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn team_delete(
    State(app): St,
    v: Viewer,
    Path(team): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Lane d (P10b): what goes with it, asked first.
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    let at = format!("/c/teams/{}/delete", crate::serving::percent_encode(&team));
    let label = format!("Delete the team {team}");
    match api::teams::team_delete(State(app), v.who(), Path(team), Query(q)).await {
        Ok(_) => refresh(),
        Err(e) => super::confirm::or_err(e, &at, &form, &label),
    }
}

/// A change of a team's members: `user` added, taken out (`remove`),
/// or made an admin of it or a member again (`role`).
pub(crate) async fn member(
    State(app): St,
    v: Viewer,
    Path(team): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    use api::teams::{admin_add, admin_remove, member_add, member_remove};
    let user = form_get(&form, "user").trim().to_string();
    let at = Path((team, user));
    let (st, who) = (State(app), v.who());
    let r = match (form_get(&form, "remove"), form_get(&form, "role")) {
        ("1", _) => member_remove(st, who, at).await,
        (_, "admin") => admin_add(st, who, at).await,
        (_, "member") => admin_remove(st, who, at).await,
        _ => member_add(st, who, at).await,
    };
    match r {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use pkgpod_engine::Kind;

    use super::*;
    use crate::auth::{ChangedBy, MemberChange, TokenKind};
    use crate::serving::proxy::tests::app;
    use crate::serving::status::tests::repo;

    type Row = (String, &'static str, String);

    fn want(v: &[(&str, &'static str, &str)]) -> Vec<Row> {
        v.iter()
            .map(|(r, c, b)| (r.to_string(), *c, b.to_string()))
            .collect()
    }

    /// What each can do, per repository, and why, as it is enforced: a
    /// grant here, one on every repository, a team's, a repository's
    /// visibility; a server admin everything, one locked out nothing; a
    /// token what its user can within its own limits; a team what its
    /// grants give. Of the repositories the viewer may read alone, and
    /// only of those they may be told of.
    #[test]
    fn rights_per_repository_and_why() {
        let (_d, app) = app();
        repo(&app, "acme", Kind::Hosted, json!({}));
        repo(&app, "hello", Kind::Hosted, json!({"visibility": "public"}));
        repo(
            &app,
            "inner",
            Kind::Hosted,
            json!({"visibility": "internal"}),
        );
        repo(&app, "secret", Kind::Hosted, json!({}));
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        let ops = app.auth.create_user("ops", "ops-password", true).unwrap();
        let lead = app
            .auth
            .create_user("lead", "lead-password", false)
            .unwrap();
        app.auth.create_team("web", Some("lead")).unwrap();
        let join = MemberChange::Join;
        app.auth
            .change_member("web", "dev", join, ChangedBy::ServerAdmin)
            .unwrap();
        app.auth.grant("acme", "team:web", Role::Write).unwrap();
        app.auth.grant("*", "user:dev", Role::Read).unwrap();
        app.auth.grant("hello", "user:dev", Role::Admin).unwrap();
        app.auth.grant("secret", "user:dev", Role::Write).unwrap();
        let caller = |u: &User| Caller {
            user: Some(u.clone()),
            scope: None,
        };
        let repos = readable(&app, &caller(&ops)).unwrap();
        let rows = |who: &Subject| -> Vec<Row> {
            rights_of(&app, who, &repos, &|_| true)
                .unwrap()
                .into_iter()
                .map(|r| (r.repo, r.can, r.because))
                .collect()
        };
        assert_eq!(
            rows(&Subject::User(dev.clone())),
            want(&[
                ("acme", "Upload", "given to team web here"),
                ("hello", "Manage", "given here"),
                ("inner", "Read", "given on every repository"),
                ("secret", "Upload", "given here"),
            ])
        );
        let all = rows(&Subject::User(ops.clone()));
        assert!(
            all.iter()
                .all(|(_, c, b)| *c == "Manage" && b == "server admin"),
            "{all:?}"
        );
        assert_eq!(
            rows(&Subject::Team(app.auth.team("web").unwrap())),
            want(&[
                ("acme", "Upload", "given here"),
                ("hello", "Nothing", ""),
                ("inner", "Nothing", ""),
                ("secret", "Nothing", ""),
            ])
        );
        // A token for acme alone, read at most.
        let token = |repos: &[&str], role: Role| TokenInfo {
            id: 1,
            user: "dev".into(),
            name: "ci".into(),
            kind: "user".into(),
            repos: repos.iter().map(|r| r.to_string()).collect(),
            role,
            expires: None,
            created: 0,
            used: None,
            ..Default::default()
        };
        let tok = rows(&Subject::Token(token(&["acme"], Role::Read), dev.clone()));
        assert_eq!(
            tok,
            want(&[
                ("acme", "Read", "this token is limited to reading"),
                // hello is public: anyone reads it, a token not for it too.
                ("hello", "Read", "public: anyone can read it"),
                ("inner", "Nothing", "this token is for acme only"),
                ("secret", "Nothing", "this token is for acme only"),
            ])
        );
        let mut locked = dev.clone();
        locked.disabled = true;
        let gone = rows(&Subject::User(locked));
        assert!(
            gone.iter()
                .all(|(_, c, b)| *c == "Nothing" && b.starts_with("locked out")),
            "{gone:?}"
        );
        // The team's admin is told of what dev can do where the admin
        // may read; of the team they lead; of no one else. A team the
        // admin is not in is not named to them: dev is.
        app.auth.create_team("qa", Some("dev")).unwrap();
        app.auth.grant("inner", "team:qa", Role::Write).unwrap();
        let part = rights_part_of(&app, &caller(&lead), "lead", "user:dev").unwrap();
        let shown: Vec<&str> = part.rows.iter().map(|r| r.repo.as_str()).collect();
        assert_eq!(shown, ["acme", "hello", "inner"]);
        assert!(part.hidden);
        assert_eq!(part.rows[0].because, "given to team web here");
        assert_eq!(part.rows[2].can, "Upload");
        assert_eq!(part.rows[2].because, "given to another team of theirs here");
        let own = rights_part_of(&app, &caller(&dev), "dev", "user:dev").unwrap();
        assert_eq!(own.rows[2].because, "given to team qa here");
        assert!(rights_part_of(&app, &caller(&lead), "lead", "team:web").is_ok());
        // Anyone else, a token not theirs and one not there alike.
        let (_, theirs) = app
            .auth
            .create_token(
                "ops",
                "secret upload",
                &[],
                Role::Write,
                None,
                TokenKind::User,
            )
            .unwrap();
        let (_, mine) = app
            .auth
            .create_token("lead", "mine", &[], Role::Read, None, TokenKind::User)
            .unwrap();
        let mine = format!("token:{}", mine.id);
        let part = rights_part_of(&app, &caller(&lead), "lead", &mine).unwrap();
        // A master's delete answers its confirm panel in #tokens-result,
        // so a token's own drawer has one too.
        let html = askama::Template::render(&part).unwrap();
        assert_eq!(html.matches("id=\"tokens-result\"").count(), 1, "{html}");
        let theirs = format!("token:{}", theirs.id);
        for other in [
            "user:ops",
            "user:nobody",
            "team:qa",
            "team:nosuch",
            &theirs,
            "token:999999",
        ] {
            let e = rights_part_of(&app, &caller(&lead), "lead", other).err();
            let e = e.map(|e| (e.status().as_u16(), e.told()));
            assert_eq!(e, Some((404, NOT_SHOWN.to_string())), "{other}");
        }
        let e = rights_part_of(&app, &caller(&dev), "dev", "team:web").err();
        assert_eq!(e.map(|e| e.told()), Some(NOT_SHOWN.to_string()));
        // A server admin is told of anyone, and of one not there by name.
        assert!(rights_part_of(&app, &caller(&ops), "ops", &mine).is_ok());
        let e = rights_part_of(&app, &caller(&ops), "ops", "user:nobody").err();
        assert!(e.is_some_and(|e| e.told().contains("nobody")));
    }

    /// A token that names a files repository by paths alone uploads
    /// there and nowhere else in it, as a write checks them: said with
    /// those paths, and why in one clause; a repository of another
    /// format named by paths it reads; what it is not for, said so.
    #[test]
    fn a_token_for_paths_uploads_there() {
        let (_d, app) = app();
        let files = |name: &str, settings: Value| {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap();
        };
        files("storage", json!({}));
        files("docs", json!({"visibility": "public"}));
        repo(&app, "acme", Kind::Hosted, json!({}));
        repo(&app, "npmx", Kind::Hosted, json!({}));
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        for r in ["storage", "acme", "npmx", "docs"] {
            app.auth.grant(r, "user:dev", Role::Write).unwrap();
        }
        let entries = ["storage:monthly/", "storage:status/", "acme", "npmx:x/"];
        let t = TokenInfo {
            id: 1,
            user: "dev".into(),
            name: "jenkins".into(),
            kind: "user".into(),
            repos: entries.iter().map(|e| e.to_string()).collect(),
            role: Role::Write,
            expires: None,
            created: 0,
            used: None,
            ..Default::default()
        };
        let ops = Caller {
            user: Some(app.auth.create_user("ops", "ops-password", true).unwrap()),
            scope: None,
        };
        let repos = readable(&app, &ops).unwrap();
        let got = rights_of(&app, &Subject::Token(t.clone(), dev), &repos, &|_| true).unwrap();
        let got: Vec<(&str, &str, &str, &str)> = got
            .iter()
            .map(|r| (r.repo.as_str(), r.can, r.only.as_str(), r.because.as_str()))
            .collect();
        let only = "this token is for storage, acme and npmx only";
        assert_eq!(
            got,
            [
                ("acme", "Upload", "", "given here"),
                ("docs", "Read", "", "public: anyone can read it"),
                (
                    "npmx",
                    "Read",
                    "",
                    "this token names only some of its paths, so it only reads"
                ),
                (
                    "storage",
                    "Upload",
                    "monthly/ and status/",
                    "this token is for these folders only"
                ),
            ]
        );
        let rows = rights_of(
            &app,
            &Subject::Token(t.clone(), app.auth.user("dev").unwrap()),
            &repos,
            &|_| true,
        )
        .unwrap();
        assert_eq!(
            can_summary(&rows),
            "Upload to acme, storage (monthly/ and status/); read 2 more"
        );
        assert_eq!(
            token_for_words(&t.repos),
            "storage (monthly/ and status/), acme and npmx (x/)"
        );
        // Not for a private repository: said so.
        repo(&app, "secret", Kind::Hosted, json!({}));
        let repos = readable(&app, &ops).unwrap();
        let rows = rights_of(
            &app,
            &Subject::Token(t, app.auth.user("dev").unwrap()),
            &repos,
            &|_| true,
        )
        .unwrap();
        let secret = rows.iter().find(|r| r.repo == "secret").unwrap();
        assert_eq!((secret.can, secret.because.as_str()), ("Nothing", only));
    }

    /// No one uploads to a proxy or a mirror: a token (or a person) that
    /// may write one reads it, and why says what more it may do there
    /// (a proxy's cache, a mirror's syncs and the labels of the versions
    /// it keeps); one that manages it manages it.
    #[test]
    fn a_proxy_or_a_mirror_is_read_by_who_may_write_it() {
        let (_d, app) = app();
        let up = json!({"upstream": "http://127.0.0.1:9/"});
        repo(&app, "npmjs", Kind::Proxy, up.clone());
        repo(&app, "cache", Kind::Proxy, up);
        for (name, versions) in [("fm", false), ("fv", true)] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Mirror,
                storage: None,
                settings: json!({"source": "https://files.example.org/pub/", "versions": versions}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        for r in ["npmjs", "fm", "fv"] {
            app.auth.grant(r, "user:dev", Role::Write).unwrap();
        }
        app.auth.grant("cache", "user:dev", Role::Admin).unwrap();
        let t = TokenInfo {
            id: 1,
            user: "dev".into(),
            name: "ci".into(),
            kind: "user".into(),
            repos: Vec::new(),
            role: Role::Write,
            expires: None,
            created: 0,
            used: None,
            ..Default::default()
        };
        let ops = Caller {
            user: Some(app.auth.create_user("ops", "ops-password", true).unwrap()),
            scope: None,
        };
        let repos = readable(&app, &ops).unwrap();
        for who in [Subject::Token(t, dev.clone()), Subject::User(dev)] {
            let rows = rights_of(&app, &who, &repos, &|_| true).unwrap();
            let got: Vec<(&str, &str)> = rows.iter().map(|r| (r.can, r.because.as_str())).collect();
            // The token uploads at most: it reads the proxy dev manages.
            let cache = match &who {
                Subject::Token(..) => ("Read", PROXY_WRITE),
                _ => ("Manage", "given here"),
            };
            let want = [
                cache,
                ("Read", MIRROR_WRITE),
                ("Read", MIRROR_WRITE_VERSIONS),
                ("Read", PROXY_WRITE),
            ];
            assert_eq!(got, want, "{who:?}");
        }
    }

    #[test]
    fn what_rights_come_to_in_words() {
        let row = |repo: &str, can: &'static str| RightRow {
            repo: repo.into(),
            can,
            only: String::new(),
            because: String::new(),
        };
        assert_eq!(can_summary(&[]), "Nothing");
        assert_eq!(can_summary(&[row("a", "Nothing")]), "Nothing");
        let v = [row("a", "Upload"), row("b", "Upload"), row("c", "Read")];
        assert_eq!(can_summary(&v), "Upload to a, b; read 1 more");
        let v = [row("a", "Read"), row("b", "Read"), row("c", "Read")];
        assert_eq!(can_summary(&v), "Read everything");
        let v = [
            row("a", "Manage"),
            row("b", "Manage"),
            row("c", "Manage"),
            row("d", "Nothing"),
        ];
        assert_eq!(can_summary(&v), "Manage 3 repositories");
    }
}
