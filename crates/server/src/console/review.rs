// SPDX-License-Identifier: AGPL-3.0-only

//! Lane b (P10c): the access review (`/people/review`): who and what can
//! reach a repository, its last use, and what looks forgotten, as the
//! API's review shows it to the viewer (a server admin every
//! repository's, a repository's admin those it administers); each row's
//! one action in place; the same rows as CSV.

use crate::api::access::{Item, review_for};

use super::*;

/// The page's address, and the CSV's.
pub(crate) const PAGE: &str = "/people/review";

#[derive(Deserialize, Default)]
pub(crate) struct ReviewQ {
    #[serde(default)]
    pub(crate) repo: String,
    /// all: every row; else the flagged alone.
    #[serde(default)]
    pub(crate) show: String,
}

/// A row of the review, as the page shows it.
#[derive(Debug, Clone)]
pub struct ReviewRow {
    /// grant, admin, member, token, host, trust or hook.
    pub kind: &'static str,
    pub name: String,
    pub sub: String,
    /// Where: a repository, "every repository", or none.
    pub at: String,
    pub can: String,
    pub last: String,
    /// Its flags: (pill colour, words).
    pub flags: Vec<(&'static str, &'static str)>,
    /// Its action: token (Delete…), grant (Remove…), open (the
    /// person's drawer), trust (where the rule is) or none.
    pub act: &'static str,
    /// A token's id; a master's host tokens, which go with it.
    pub token: i64,
    pub hosts: usize,
    /// A grant's repository (`*`: every one) and subject.
    pub grant_repo: String,
    pub grant_subject: String,
    /// Where `act` leads, or what it opens.
    pub href: String,
    /// The item as the API has it, for the CSV.
    pub item: Item,
}

/// A master token's rows with its host tokens' (they go together), or
/// one row alone.
pub struct ReviewGroup {
    pub rows: Vec<ReviewRow>,
}

impl ReviewGroup {
    /// Lane p (P10e): the master token whose delete takes host tokens
    /// with it, asked first in the confirm panel: its id (its rows'
    /// tbody is `tok-<id>`), else 0.
    pub fn asked(&self) -> i64 {
        match self.rows.first() {
            Some(r) if r.kind == "token" && r.hosts > 0 => r.token,
            _ => 0,
        }
    }
}

#[derive(Template)]
#[template(path = "people_review.html")]
pub(crate) struct ReviewPage {
    pub(crate) s: Shell,
    pub(crate) groups: Vec<ReviewGroup>,
    pub(crate) all: usize,
    pub(crate) flagged: usize,
    pub(crate) show_all: bool,
    /// The repository asked of, and those the viewer may ask of.
    pub(crate) repo: String,
    pub(crate) repos: Vec<String>,
    pub(crate) csv: String,
}

/// A flag of the API in the page's words, and its colour.
pub(crate) fn flag_words(f: &str) -> (&'static str, &'static str) {
    match f {
        "never_used" => ("warn", "Never used"),
        "unused_90_days" => ("warn", "Unused 90+ days"),
        "no_expiry" => ("warn", "Never expires"),
        "no_two_step" => ("bad", "No second step"),
        _ => ("warn", "Flagged"),
    }
}

/// A role of the API in the page's words.
fn role_words(role: Option<&str>) -> String {
    can_words(role.and_then(|r| Role::parse(r).ok())).to_string()
}

/// The review `c` is shown (of `repo`, or every one it may), as rows:
/// each master token followed by its host tokens (read here: the API
/// counts their uses as the master's), with their own flags.
fn rows_of(app: &App, c: &Caller, repo: &str, now: i64) -> Result<Vec<ReviewGroup>> {
    let items = review_for(app, c, Some(repo), now)?;
    let admin = c.is_admin();
    // The full review (a server admin's) says where each token reaches;
    // a repository's says that repository alone, as the API does.
    let full = admin && repo.trim().is_empty();
    let me = c.name().to_string();
    let mut out = Vec::new();
    for it in items {
        let at = match it.repo.as_deref() {
            None => String::new(),
            Some("*") => "every repository".to_string(),
            Some(r) => r.to_string(),
        };
        let flags = it.flags.iter().map(|f| flag_words(f)).collect();
        let last = it
            .last_used
            .map(|t| super::since(t, now))
            .unwrap_or_else(|| "never".into());
        let mut row = ReviewRow {
            kind: it.kind,
            name: it.subject.clone(),
            sub: String::new(),
            at,
            can: role_words(it.role.as_deref()),
            last,
            flags,
            act: "",
            token: 0,
            hosts: 0,
            grant_repo: String::new(),
            grant_subject: String::new(),
            href: String::new(),
            item: it.clone(),
        };
        let mut hosts = Vec::new();
        match it.kind {
            "admin" => {
                row.name = it.subject.trim_start_matches("user:").to_string();
                row.sub = "Server admin".into();
                row.can = "Everything".into();
                row.at = "every repository".into();
                // People's drawer is a server admin's page alone.
                if admin {
                    row.act = "open";
                    row.href = it.subject.clone();
                }
            }
            "grant" => {
                row.sub = "Grant".into();
                let repo = it.repo.clone().unwrap_or_default();
                if row.can == "Manage"
                    && !crate::destroy::grant_destroys(app, &repo, &it.subject).unwrap_or(true)
                {
                    row.can = "Manage, not delete for good".into();
                }
                if admin || repo != "*" {
                    row.act = "grant";
                    row.grant_repo = repo;
                    row.grant_subject = it.subject.clone();
                }
            }
            "member" => {
                row.sub = format!("Member {}", it.detail);
                if admin {
                    row.act = "open";
                    row.href = format!("user:{}", it.subject);
                }
            }
            "token" => {
                let (id, kind) = it.token.clone().unwrap_or_default();
                row.token = id;
                row.sub = match kind.as_str() {
                    "login" => "Token, from pkgpod login".into(),
                    "master" => "Master token".into(),
                    "repo" => "Repository token".into(),
                    _ => "Token".into(),
                };
                // A person's token: theirs or a server admin's to delete;
                // a repository's is revoked on its page.
                let owner = it.subject.split('/').next().unwrap_or_default();
                if kind != "repo" && (admin || owner == me) {
                    row.act = "token";
                }
                let info = match full || kind == "master" {
                    true => app.auth.token_info(id)?,
                    false => None,
                };
                if full && let Some(t) = &info {
                    row.at = match t.repos.is_empty() {
                        true => "every repository".into(),
                        false => super::people::token_for_words(&t.repos),
                    };
                }
                if kind == "master"
                    && let Some(m) = info
                {
                    for h in m.hosts.unwrap_or_default() {
                        let used = h.used;
                        let mut flags: Vec<(&str, &str)> = Vec::new();
                        match used {
                            None => flags.push(flag_words("never_used")),
                            Some(t) if t < now - crate::api::access::UNUSED_DAYS * 86400 => {
                                flags.push(flag_words("unused_90_days"))
                            }
                            Some(_) => {}
                        }
                        let host = h.host.clone().unwrap_or_default();
                        let mut item = row.item.clone();
                        item.kind = "host";
                        item.subject = format!("{owner}/{host}");
                        item.detail = format!("host token of {}", m.name);
                        item.last_used = used;
                        item.flags = flags
                            .iter()
                            .map(|(_, w)| match *w {
                                "Never used" => "never_used",
                                _ => "unused_90_days",
                            })
                            .collect();
                        item.token = Some((h.id, "host".into()));
                        hosts.push(ReviewRow {
                            kind: "host",
                            name: format!("{owner}/{host}"),
                            sub: format!("Host token of {}", m.name),
                            at: row.at.clone(),
                            can: "Read".into(),
                            last: used
                                .map(|t| super::since(t, now))
                                .unwrap_or_else(|| "never".into()),
                            flags,
                            act: row.act,
                            token: h.id,
                            hosts: 0,
                            grant_repo: String::new(),
                            grant_subject: String::new(),
                            href: String::new(),
                            item,
                        });
                    }
                    row.hosts = hosts.len();
                    row.sub = match hosts.len() {
                        1 => "Master token, of 1 host".into(),
                        n => format!("Master token, of {n} hosts"),
                    };
                }
            }
            "trust" => {
                row.sub = format!("Trust rule, {}", it.detail);
                row.act = "trust";
                row.href = match it.repo.as_deref() {
                    Some(r) if !admin && r != "*" => format!("/r/{}?tab=access", r),
                    _ => "/admin/server/publishing".into(),
                };
            }
            _ => {
                row.sub = it.detail.clone();
            }
        }
        let mut rows = vec![row];
        rows.extend(hosts);
        out.push(ReviewGroup { rows });
    }
    Ok(out)
}

pub(crate) async fn review_page(st: St, v: Viewer, Query(q): Query<ReviewQ>) -> Response {
    let s = v.shell("people").await;
    page(s.clone(), review_page_of(st, v, s, q).await)
}

async fn review_page_of(State(app): St, v: Viewer, s: Shell, q: ReviewQ) -> Result<Response> {
    let c = v.caller.clone();
    let repo = q.repo.trim().to_string();
    let show_all = q.show == "all";
    let asked = repo.clone();
    let (groups, repos) = api::blocking(&app, move |app| {
        let now = pkgpod_base::now();
        let groups = rows_of(app, &c, &asked, now)?;
        let repos: Vec<String> = crate::api::access::administered(app, &c)?
            .into_iter()
            .map(|r| r.name)
            .collect();
        Ok((groups, repos))
    })
    .await?;
    let all = groups.iter().map(|g| g.rows.len()).sum();
    let flagged = groups
        .iter()
        .flat_map(|g| &g.rows)
        .filter(|r| !r.flags.is_empty())
        .count();
    let groups = match show_all {
        true => groups,
        false => groups
            .into_iter()
            .filter_map(|mut g| {
                // A master stays above its flagged host tokens.
                let any = g.rows.iter().any(|r| !r.flags.is_empty());
                let mut first = true;
                g.rows.retain(|r| {
                    let keep = !r.flags.is_empty() || (first && any);
                    first = false;
                    keep
                });
                (!g.rows.is_empty()).then_some(g)
            })
            .collect(),
    };
    let csv = match repo.as_str() {
        "" => format!("{PAGE}.csv"),
        r => format!("{PAGE}.csv?repo={}", crate::serving::percent_encode(r)),
    };
    Ok(render(&ReviewPage {
        s,
        groups,
        all,
        flagged,
        show_all,
        repo,
        repos,
        csv,
    }))
}

/// A cell of a CSV line: quoted where it must be, and one that a
/// spreadsheet would take for a formula (names are chosen by users)
/// made plain text.
pub(crate) fn csv_cell(v: &str) -> String {
    let v = match v.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{v}"),
        _ => v.to_string(),
    };
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

/// The review's rows as CSV, every one (flagged or not), host tokens
/// with their masters. Lane p (P10e): where each reaches in the page's
/// words ("every repository", a token's repositories), not `*`.
pub(crate) async fn review_csv(State(app): St, v: Viewer, Query(q): Query<ReviewQ>) -> Response {
    let c = v.caller.clone();
    let repo = q.repo.trim().to_string();
    let rows = api::blocking(&app, move |app| rows_of(app, &c, &repo, pkgpod_base::now())).await;
    let groups = match rows {
        Ok(g) => g,
        Err(e) => return (e.status(), told(e)).into_response(),
    };
    let mut out = String::from("kind,subject,repository,role,detail,last_used,flags\n");
    for r in groups.iter().flat_map(|g| &g.rows) {
        let it = &r.item;
        let line = [
            it.kind.to_string(),
            it.subject.clone(),
            r.at.clone(),
            it.role.clone().unwrap_or_default(),
            it.detail.clone(),
            it.last_used.map(|t| when(Some(t))).unwrap_or_default(),
            it.flags.join(" "),
        ];
        let cells: Vec<String> = line.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"access-review.csv\"",
            ),
        ],
        out,
    )
        .into_response()
}

/// A grant removed from the review (`repo`, `subject`), as the
/// repository's access tab removes it: its row goes; a refusal is said
/// above the list.
pub(crate) async fn review_revoke(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let repo = form_get(&form, "repo").to_string();
    let subject = form_get(&form, "subject").to_string();
    match api::revoke(State(app), v.who(), Path((repo, subject))).await {
        Ok(_) => StatusCode::OK.into_response(),
        Err(e) => {
            let mut r = err_part(e);
            let h = r.headers_mut();
            h.insert("HX-Retarget", HeaderValue::from_static("#review-result"));
            h.insert("HX-Reswap", HeaderValue::from_static("innerHTML"));
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cell a spreadsheet would run is plain text; one with a comma, a
    /// quote or a line end is quoted.
    #[test]
    fn csv_cells_are_quoted_and_never_formulas() {
        assert_eq!(csv_cell("hello"), "hello");
        assert_eq!(csv_cell("=1+2"), "'=1+2");
        assert_eq!(csv_cell("@sum"), "'@sum");
        assert_eq!(csv_cell("-x"), "'-x");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("+a,b"), "\"'+a,b\"");
    }
}
