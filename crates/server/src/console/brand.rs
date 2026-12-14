// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): Server › Branding (the server's name, logo and accent
//! colour, [`crate::ops::brand`]), the logo the console serves to
//! anyone (`/ui/logo`), and what a link to a page anyone may see shows
//! where it is pasted (its Open Graph title, description and address;
//! no image).

use axum::extract::{Multipart, RawQuery};

use super::*;
use crate::ops::brand::{self, BRAND_ACCENT, BRAND_NAME, Brand};
use crate::ops::settings::{Change, Val};

/// What a link to a page shows where it is pasted (its Open Graph
/// tags): set on pages anyone may see, to who has not logged in.
#[derive(Clone, Debug, Default)]
pub struct Og {
    pub title: String,
    pub description: String,
    pub url: String,
}

/// The brand as stored, off the async threads.
pub(crate) async fn brand_of(app: &Arc<App>) -> Brand {
    let app = app.clone();
    pkgpod_proto::client::spawn_blocking(move || Brand::read(&app.db))
        .await
        .unwrap_or_default()
}

/// `GET /ui/logo`: the logo, to anyone.
pub(crate) async fn logo_get(State(app): St, RawQuery(q): RawQuery) -> Response {
    brand::answer(&app, brand::asked_version(q.as_deref())).await
}

#[derive(Template)]
#[template(path = "server_branding.html")]
struct BrandingPage {
    s: Shell,
    tab: &'static str,
    data_dir: String,
    management: String,
    console_url: String,
    /// The name set ("": none).
    name: String,
    /// Each accent: its value, its label, whether it is the one set.
    accents: Vec<(&'static str, String, bool)>,
    /// The preview's class of the accent set ("" for blue).
    accent_class: String,
    /// The logo's version ("": none).
    logo: String,
}

/// Server › Branding (`/admin/server/branding`), with its frame `s`.
pub(crate) async fn branding(app: Arc<App>, v: Viewer, s: Shell) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return page_err(s, e);
    }
    let b = s.brand.clone();
    let set = b.accent.unwrap_or("blue");
    let accents = brand::ACCENTS
        .iter()
        .map(|a| {
            let mut label = a.to_string();
            label[..1].make_ascii_uppercase();
            (*a, label, *a == set)
        })
        .collect();
    render(&BrandingPage {
        tab: "branding",
        data_dir: app.cfg.data_dir.display().to_string(),
        management: app.cfg.listen.clone(),
        console_url: crate::ops::cli_dl::console_url(&app).unwrap_or_default(),
        name: if b.named {
            b.name.clone()
        } else {
            String::new()
        },
        accents,
        accent_class: b.class(),
        logo: b.logo.clone().unwrap_or_default(),
        s,
    })
}

/// Save (the name and the accent colour) and Back to pkgpod's own
/// (`reset`: both cleared, and the logo removed).
pub(crate) async fn branding_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let reset = form_get(&form, "reset") == "1";
    let (name, accent) = match reset {
        true => (String::new(), String::new()),
        false => {
            let a = form_get(&form, "brand_accent").trim();
            let a = if a == "blue" { "" } else { a };
            (
                form_get(&form, "brand_name").trim().to_string(),
                a.to_string(),
            )
        }
    };
    let req = Change(vec![
        (&BRAND_NAME, Val::Text(name)),
        (&BRAND_ACCENT, Val::Text(accent)),
    ]);
    let q = crate::destroy::ConfirmQ {
        confirm: super::confirm::id_of(&form),
    };
    if let Err(e) = api::settings_patch(State(app.clone()), v.who(), Query(q), Json(req)).await {
        return err_part(e);
    }
    if reset {
        let c = v.caller.clone();
        if let Err(e) = api::blocking(&app, move |app| brand::remove_logo(app, &c)).await {
            return err_part(e);
        }
        return super::states::done_again("Back to pkgpod's own name, colour and square.");
    }
    super::states::done_again("Saved: the server name and accent colour.")
}

/// Choose a file… of the logo: its part `file`.
pub(crate) async fn logo_save(State(app): St, v: Viewer, mut m: Multipart) -> Response {
    let mut got = None;
    loop {
        match m.next_field().await {
            Ok(Some(f)) if f.name() == Some("file") => match f.bytes().await {
                Ok(b) => {
                    got = Some(b);
                    break;
                }
                Err(e) => return msg(false, format!("The file did not arrive: {e}")),
            },
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(e) => return msg(false, format!("The file did not arrive: {e}")),
        }
    }
    let Some(b) = got.filter(|b| !b.is_empty()) else {
        return msg(false, "Choose an SVG or a PNG first.");
    };
    let c = v.caller.clone();
    match api::blocking(&app, move |app| brand::set_logo(app, &c, &b)).await {
        Ok(_) => super::states::done_again("Saved: the logo."),
        Err(e) => err_part(e),
    }
}

/// Remove of the logo.
pub(crate) async fn logo_remove(State(app): St, v: Viewer) -> Response {
    let c = v.caller.clone();
    match api::blocking(&app, move |app| brand::remove_logo(app, &c)).await {
        Ok(_) => super::states::done_again("Removed: the logo; the square is shown again."),
        Err(e) => err_part(e),
    }
}

/// `s` with the Open Graph tags of a page at `path` of the console,
/// titled `title`, said in `description`, where the viewer has not
/// logged in (what a pasted link is read as).
fn og_at(
    s: Shell,
    v: &Viewer,
    app: &App,
    headers: &HeaderMap,
    title: String,
    description: String,
    path: &str,
) -> Shell {
    if !v.guest() {
        return s;
    }
    let base = crate::ops::cli_dl::console_base(app, headers);
    let og = Og {
        title,
        description,
        url: format!("{}{path}", base.trim_end_matches('/')),
    };
    Shell { og: Some(og), ..s }
}

/// `s` with the Open Graph tags of repository `h`'s page.
pub(crate) fn og_repo(s: Shell, v: &Viewer, app: &App, headers: &HeaderMap, h: &RepoHead) -> Shell {
    let description = match h.description.trim() {
        "" => format!("A {} repository on {}.", h.format_title, s.brand.name),
        d => d.to_string(),
    };
    let path = format!("/r/{}", crate::serving::percent_encode(&h.name));
    let title = h.name.clone();
    og_at(s, v, app, headers, title, description, &path)
}

/// `s` with the Open Graph tags of package `name`'s page in `repo`.
pub(crate) fn og_package(
    s: Shell,
    v: &Viewer,
    app: &App,
    headers: &HeaderMap,
    repo: &str,
    name: &str,
) -> Shell {
    let enc = crate::serving::percent_encode;
    let path = format!("/r/{}/p/{}", enc(repo), enc(name));
    let description = format!("{name}, a package in {repo} on {}.", s.brand.name);
    let title = format!("{name} · {repo}");
    og_at(s, v, app, headers, title, description, &path)
}

/// The Open Graph tags of a public page here (`og`), as HTML.
pub(crate) fn og_html(og: &Og, site: &str) -> String {
    let esc = crate::serving::html;
    format!(
        "<meta property=\"og:type\" content=\"website\">\n\
         <meta property=\"og:site_name\" content=\"{}\">\n\
         <meta property=\"og:title\" content=\"{}\">\n\
         <meta property=\"og:description\" content=\"{}\">\n\
         <meta property=\"og:url\" content=\"{}\">\n",
        esc(site),
        esc(&og.title),
        esc(&og.description),
        esc(&og.url),
    )
}

#[cfg(test)]
mod tests {
    /// Every console page's title ends in the server's name, the brand
    /// a server admin gave it, not "pkgpod" written in.
    #[test]
    fn page_titles_end_in_the_brand_name() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut bad = Vec::new();
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let t = std::fs::read_to_string(e.path()).unwrap();
            for line in t.lines().filter(|l| l.contains("{% block title %}")) {
                if line.contains("pkgpod{% endblock %}") {
                    bad.push(e.file_name().to_string_lossy().into_owned());
                }
            }
            // Lane s (P12b): a page of its own (no frame) as well.
            if t.lines()
                .any(|l| l.starts_with("<title>") && l.contains("pkgpod"))
            {
                bad.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        assert!(bad.is_empty(), "titles with pkgpod written in: {bad:?}");
    }
}
