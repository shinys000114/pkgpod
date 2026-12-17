// SPDX-License-Identifier: AGPL-3.0-only
//! Serve the embedded UI without accessing the host filesystem.
use super::App;
use axum::{Router, extract::State, http::header, response::Html, routing::get};

#[derive(Clone)]
pub(super) struct Immutable;

#[cfg(bundled_web)]
mod assets;

#[cfg(bundled_web)]
const INDEX: &str = include_str!("../../../web/dist/index.html");
#[cfg(not(bundled_web))]
const INDEX: &str = include_str!("../../../console/index.html");

async fn index(State(app): State<App>) -> super::ApiResult<Html<String>> {
    let brand = super::branding::current(&app).await?;
    let metadata =
        super::branding::escape(&serde_json::to_string(&brand).map_err(super::internal)?);
    Ok(Html(
        INDEX
            .replace(
                "__PKGPOD_PRODUCTION__",
                if app.startup.effective.production == Some(true) {
                    "true"
                } else {
                    "false"
                },
            )
            .replace("__PKGPOD_DISTRIBUTION__", app.startup.distribution_origin())
            .replacen(
                "</head>",
                &format!(
                    "<meta name=instance content=\"{metadata}\">{}</head>",
                    super::branding::icon(&brand)
                ),
                1,
            ),
    ))
}

// Literal include paths keep the build inventory auditable.
#[cfg(not(bundled_web))]
const SCRIPTS: &[(&str, &str)] = &[
    (
        "/workflows.js",
        include_str!("../../../console/workflows.js"),
    ),
    ("/language.js", include_str!("../../../console/language.js")),
    ("/korean.js", include_str!("../../../console/korean.js")),
    ("/app.js", include_str!("../../../console/app.js")),
    (
        "/navigation.js",
        include_str!("../../../console/navigation.js"),
    ),
    ("/identity.js", include_str!("../../../console/identity.js")),
    (
        "/operations.js",
        include_str!("../../../console/operations.js"),
    ),
    ("/sources.js", include_str!("../../../console/sources.js")),
    ("/oci.js", include_str!("../../../console/oci.js")),
    ("/upload.js", include_str!("../../../console/upload.js")),
    (
        "/standards.js",
        include_str!("../../../console/standards.js"),
    ),
    ("/trash.js", include_str!("../../../console/trash.js")),
    ("/passkeys.js", include_str!("../../../console/passkeys.js")),
    ("/merge.js", include_str!("../../../console/merge.js")),
    (
        "/downloads.js",
        include_str!("../../../console/downloads.js"),
    ),
    ("/refs.js", include_str!("../../../console/refs.js")),
    ("/github.js", include_str!("../../../console/github.js")),
    ("/releases.js", include_str!("../../../console/releases.js")),
    ("/groups.js", include_str!("../../../console/groups.js")),
    (
        "/distribution.js",
        include_str!("../../../console/distribution.js"),
    ),
];

#[cfg(bundled_web)]
pub(super) fn router() -> Router<App> {
    assets::router().route("/", get(index))
}

#[cfg(not(bundled_web))]
pub(super) fn router() -> Router<App> {
    let mut router = Router::new();
    for &(path, source) in SCRIPTS {
        router = router.route(
            path,
            get(move || async move {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    source,
                )
            }),
        );
    }
    router.route("/", get(index)).route(
        "/style.css",
        get(|| async {
            (
                [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                include_str!("../../../console/style.css"),
            )
        }),
    )
}
