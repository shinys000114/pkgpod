// SPDX-License-Identifier: AGPL-3.0-only
//! Serve the embedded UI without accessing the host filesystem.
use super::App;
use axum::{Router, extract::State, response::Html, routing::get};

#[derive(Clone)]
pub(super) struct Immutable;

#[cfg(bundled_web)]
mod assets;

#[cfg(bundled_web)]
const INDEX: &str = include_str!("../../../web/dist/index.html");
#[cfg(not(bundled_web))]
const INDEX: &str = "<!doctype html><html lang=en><head><title>pkgpod</title></head><body>Management UI unavailable. Run cargo xtask web-build and rebuild the server.</body></html>";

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

#[cfg(bundled_web)]
pub(super) fn router() -> Router<App> {
    assets::router().route("/", get(index))
}

#[cfg(not(bundled_web))]
pub(super) fn router() -> Router<App> {
    Router::new().route("/", get(index))
}

#[cfg(bundled_web)]
pub(super) const PUBLIC: &str = include_str!("../../../web/dist/public.js");
#[cfg(not(bundled_web))]
pub(super) const PUBLIC: &str =
    "document.body.append('Run cargo xtask web-build and rebuild the server.');";
