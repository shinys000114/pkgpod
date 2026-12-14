// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): a proxy's package nobody has asked for yet, in place
//! of the error page: its writers fetch it from the upstream now (the
//! API's cache prefetch, as the Cache tab's Fetch paths now), its
//! readers are given the format's command that asks for it once.

use super::*;
use pkgpod_engine::RepoInfo;

#[derive(Template)]
#[template(path = "proxy_miss.html")]
pub(crate) struct ProxyMiss {
    pub(crate) s: Shell,
    pub(crate) repo: String,
    pub(crate) format: String,
    pub(crate) format_title: String,
    pub(crate) name: String,
    /// "In px, a proxy of host" (the upstream to who may see it).
    pub(crate) meta: String,
    /// The viewer may fetch it now (the format's proxy can).
    pub(crate) can_fetch: bool,
    /// The command that asks for it through a client.
    pub(crate) line: String,
}

/// The path that says whether proxy `r`'s upstream has package `name`
/// (a files proxy's: the path itself).
fn doc_of(r: &RepoInfo, name: &str) -> Option<String> {
    match crate::registry::get()
        .proxy_rules(&r.format)?
        .name_doc(name)
    {
        Some(p) => Some(p),
        None if r.format == "files" => Some(name.trim_start_matches('/').to_string()),
        None => None,
    }
}

/// Package `name` of proxy `r` that nobody asked for yet, as `c` is
/// shown it in page frame `s`. Blocks.
pub(crate) fn miss_of(
    app: &App,
    s: Shell,
    c: &Caller,
    r: &RepoInfo,
    name: &str,
    host: &str,
) -> ProxyMiss {
    let format_title = app
        .engine
        .format(&r.format)
        .map(|f| f.title().to_string())
        .unwrap_or_else(|_| r.format.clone());
    let up = match crate::serving::sees_upstream(app, c, r) {
        true => r
            .settings
            .get("upstream")
            .and_then(Value::as_str)
            .and_then(|u| {
                let at = pkgpod_base::addr::Use::ProxyUpstream { format: &r.format };
                pkgpod_base::addr::Address::parse(u, at).ok()
            })
            .and_then(|a| a.origin())
            .map(|o| o.host().to_string())
            .unwrap_or_default(),
        false => String::new(),
    };
    ProxyMiss {
        s,
        repo: r.name.clone(),
        format: r.format.clone(),
        meta: match up.is_empty() {
            true => format!("In {}, a proxy", r.name),
            false => format!("In {}, a proxy of {up}", r.name),
        },
        can_fetch: crate::serving::role(app, c, r) >= Some(Role::Write)
            && doc_of(r, name).is_some(),
        line: super::repo_start::fetch_line(app, c, r, host, name),
        name: name.to_string(),
        format_title,
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct FetchForm {
    #[serde(default)]
    name: String,
}

/// POST `/c/r/{repo}/fetch` (`name`): package `name` asked of proxy
/// `repo`'s upstream now, as a client would; said in a toast: found
/// (the page drawn again with it), not upstream either, or failed.
pub(crate) async fn fetch(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(f): Form<FetchForm>,
) -> Response {
    let name = f.name.trim().to_string();
    let (app2, c, repo2, n2) = (app.clone(), v.caller.clone(), repo.clone(), name.clone());
    let path = api::blocking(&app, move |_| {
        let r = app2.repo_for(&c, &repo2, Role::Write)?;
        doc_of(&r, &n2).ok_or_else(|| {
            Error::Invalid(format!("a {} proxy cannot fetch a name ahead", r.format))
        })
    })
    .await;
    let path = match path {
        Ok(p) => p,
        Err(e) => return err_part(e),
    };
    let res = api::cache_change(
        State(app),
        v.who(),
        Path((repo.clone(), "prefetch".into())),
        Json(api::CacheReq { paths: vec![path] }),
    )
    .await;
    let state = match res {
        Ok(Json(v)) => v[0]["state"].as_str().unwrap_or("").to_string(),
        Err(e) => return err_part(e),
    };
    let (found, toast) = match state.as_str() {
        "not upstream" => (
            false,
            format!("The upstream has no {name} either: nothing was kept; check the name."),
        ),
        s if s.starts_with("failed")
            || s == "excluded"
            || s.starts_with("not a")
            || s.contains("refused") =>
        {
            (false, format!("Not fetched: {s}."))
        }
        "published here" => (true, format!("{name} is published here.")),
        _ => (true, format!("Fetched {name} from the upstream.")),
    };
    let mut r = match found {
        true => refresh(),
        false => msg(false, toast.clone()),
    };
    super::plans::triggered(&mut r, json!({ "pkgpod-toast": toast }));
    r
}
