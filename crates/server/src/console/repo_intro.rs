// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): what a repository's page says above its tabs, loaded
//! after the page: an empty hosted repository's first steps
//! ([`super::repo_start`]); the groups that read it, with Leave… for
//! its admins who do not administer the group.

use super::member_edit::InGroup;
use super::*;

#[derive(Template)]
#[template(path = "repo_intro.html")]
pub(crate) struct IntroPart {
    pub(crate) repo: String,
    pub(crate) groups: Vec<InGroup>,
    /// An empty hosted repository's steps, drawn ("": none).
    pub(crate) start: String,
}

/// The part above repository `repo`'s tabs, as `c` is shown it.
/// Blocks.
fn intro_of(app: &App, c: &Caller, repo: &str, host: &str) -> Result<IntroPart> {
    let r = app.repo_for(c, repo, Role::Read)?;
    Ok(IntroPart {
        groups: super::member_edit::groups_of(app, c, &r),
        start: super::repo_start::start_html(app, c, &r, host),
        repo: r.name,
    })
}

/// GET `/r/{repo}/intro`: the part above a repository's tabs.
pub(crate) async fn intro_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (app2, c, host) = (app.clone(), v.caller.clone(), host_of(&headers));
    let res = pkgpod_proto::client::spawn_blocking(move || intro_of(&app2, &c, &repo, &host))
        .await
        .map_err(|_| Error::Invalid(panicked()))
        .and_then(|x| x);
    match res {
        Ok(p) => render(&p),
        Err(e) => v.part_err(e),
    }
}
