// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): what a repository's page says above its tabs, loaded
//! after the page: the groups that read it, with Leave… for its admins
//! who do not administer the group.

use super::member_edit::InGroup;
use super::*;

#[derive(Template)]
#[template(path = "repo_intro.html")]
pub(crate) struct IntroPart {
    pub(crate) repo: String,
    pub(crate) groups: Vec<InGroup>,
}

/// The part above repository `repo`'s tabs, as `c` is shown it.
/// Blocks.
fn intro_of(app: &App, c: &Caller, repo: &str) -> Result<IntroPart> {
    let r = app.repo_for(c, repo, Role::Read)?;
    Ok(IntroPart {
        groups: super::member_edit::groups_of(app, c, &r),
        repo: r.name,
    })
}

/// GET `/r/{repo}/intro`: the part above a repository's tabs.
pub(crate) async fn intro_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
) -> Response {
    let (app2, c) = (app.clone(), v.caller.clone());
    let res = pkgpod_proto::client::spawn_blocking(move || intro_of(&app2, &c, &repo))
        .await
        .map_err(|_| Error::Invalid(panicked()))
        .and_then(|x| x);
    match res {
        Ok(p) => render(&p),
        Err(e) => v.part_err(e),
    }
}
