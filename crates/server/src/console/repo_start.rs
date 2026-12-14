// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): the empty screens. An empty hosted repository's
//! three steps above its tabs, to who may upload to it (connect a
//! machine, make a token that may only upload here, upload), gone once
//! a package is in; an empty proxy's Cache tab saying how to fill it;
//! a format's one command that asks a proxy for a package.

use super::*;
use pkgpod_engine::RepoInfo;

/// A command shown with its label.
pub(crate) struct Step {
    pub(crate) label: String,
    pub(crate) text: String,
}

#[derive(Template)]
#[template(path = "repo_start.html")]
pub(crate) struct StartPart {
    pub(crate) repo: String,
    /// The one line that sets a machine up (setup.sh), or the first
    /// lines of How to install.
    pub(crate) connect: Vec<Step>,
    pub(crate) script: bool,
    pub(crate) upload: String,
    /// Files may be dropped here (not an npm or OCI repository).
    pub(crate) drop: bool,
    pub(crate) drop_what: String,
}

/// Whether repository `r` holds no package yet.
fn empty(app: &App, r: &RepoInfo) -> bool {
    app.engine
        .search("", Some(&r.name), 1)
        .map(|v| v.is_empty())
        .unwrap_or(false)
}

/// The first line of a usage text that is a command (not a comment).
fn first_command(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("")
        .to_string()
}

/// Empty hosted repository `r`'s steps, to `c` who may upload to it
/// (None: it holds something, or `c` may not). Blocks.
pub(crate) fn start_of(app: &App, c: &Caller, r: &RepoInfo, host: &str) -> Option<StartPart> {
    if r.kind != Kind::Hosted
        || crate::serving::role(app, c, r) < Some(Role::Write)
        || !empty(app, r)
    {
        return None;
    }
    let urls = r.setting_list("urls");
    let base = base_url(app, r, &urls, host);
    let public = crate::serving::visibility(app, r).is_public();
    let script = crate::serving::setup::script(app, r, None, &base).is_some();
    let connect = match (script, public) {
        (true, true) => vec![Step {
            label: String::new(),
            text: format!("curl -fsSL {base}setup.sh | sudo sh"),
        }],
        (true, false) => vec![Step {
            label: String::new(),
            text: format!(
                "curl -fsSL -u \"token:$TOKEN\" {base}setup.sh | sudo PKGPOD_TOKEN=\"$TOKEN\" sh"
            ),
        }],
        (false, _) => reader_lines(app, c, r, &urls, host, "")
            .into_iter()
            .take(2)
            .map(|l| Step {
                label: l.label,
                text: l.text,
            })
            .collect(),
    };
    let upload = usage(app, r, &urls, host, "")
        .into_iter()
        .find(|l| {
            let w = l.label.to_lowercase();
            w.starts_with("upload") || w.starts_with("publish") || w.starts_with("push")
        })
        .map(|l| first_command(&l.text))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| format!("pkgpod upload {} FILE…", r.name));
    let drop_what = match r.format.as_str() {
        "deb" => ".deb files",
        "rpm" => ".rpm files",
        "apk" => ".apk files",
        "pypi" => "wheels or sdists",
        _ => "files",
    };
    Some(StartPart {
        repo: r.name.clone(),
        connect,
        script,
        upload,
        drop: !matches!(r.format.as_str(), "npm" | "oci"),
        drop_what: drop_what.into(),
    })
}

/// The steps drawn, for the part above the tabs ("": none). Blocks.
pub(crate) fn start_html(app: &App, c: &Caller, r: &RepoInfo, host: &str) -> String {
    start_of(app, c, r, host)
        .and_then(|p| p.render().ok())
        .unwrap_or_default()
}

/// POST `/c/r/{repo}/start-token`: a token that may upload to `repo`
/// and nothing else, shown in place once, made as How to install's
/// token form makes one (the same API call, write, 90 days).
pub(crate) async fn start_token(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = app.repo_for(&v.caller, &repo, Role::Write) {
        return err_part(e);
    }
    let req = api::TokenReq {
        name: format!("{repo} upload ({})", when(Some(pkgpod_base::now()))),
        repos: vec![repo.clone()],
        role: Role::Write,
        expires_days: Some(90),
        login: false,
    };
    match api::token_create(State(app.clone()), v.who(), Json(req)).await {
        Ok((_, Json(t))) => render(&StartToken {
            token: s(&t["token"]),
            base: crate::ops::cli_dl::console_base(&app, &headers),
            repo,
        }),
        Err(e) => err_part(e),
    }
}

#[derive(Template)]
#[template(path = "repo_start_token.html")]
struct StartToken {
    repo: String,
    token: String,
    base: String,
}

/// The format's one command that asks proxy `r` for package `name`
/// through a client ("": none known). Blocks.
pub(crate) fn fetch_line(app: &App, c: &Caller, r: &RepoInfo, host: &str, name: &str) -> String {
    let urls = r.setting_list("urls");
    let line = reader_lines(app, c, r, &urls, host, "")
        .into_iter()
        .find(|l| {
            let w = l.label.to_lowercase();
            w.starts_with("install") || w.starts_with("pull") || w.starts_with("download")
        })
        .map(|l| first_command(&l.text))
        .unwrap_or_default();
    match name.is_empty() {
        true => line,
        false => super::package::with_name(&line, name).replace("<path>", name),
    }
}

#[derive(Template)]
#[template(path = "proxy_empty.html")]
pub(crate) struct ProxyEmpty {
    pub(crate) repo: String,
    pub(crate) line: String,
}

/// GET `/r/{repo}/empty`: what an empty proxy's Cache tab says: how a
/// client fills it ("" where `repo` is not an empty proxy).
pub(crate) async fn proxy_empty(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (app2, c, host) = (app.clone(), v.caller.clone(), host_of(&headers));
    let res = api::blocking(&app, move |_| {
        let r = app2.repo_for(&c, &repo, Role::Read)?;
        if r.kind != Kind::Proxy {
            return Ok(String::new());
        }
        let p = ProxyEmpty {
            line: fetch_line(&app2, &c, &r, &host, ""),
            repo: r.name,
        };
        p.render()
            .map_err(|e| Error::Invalid(format!("template: {e}")))
    })
    .await;
    match res {
        Ok(h) => Html(h).into_response(),
        Err(e) => v.part_err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A usage text's first command, its comments passed over.
    #[test]
    fn console_start_first_command() {
        assert_eq!(
            first_command("# a note\n\npip install x\nmore"),
            "pip install x"
        );
        assert_eq!(first_command("# only a note"), "");
    }
}
