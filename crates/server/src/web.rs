// SPDX-License-Identifier: AGPL-3.0-only

//! The management listener: the API, the console and its assets, and
//! whether the server is up and ready.

use std::sync::Arc;

use axum::Router;

use crate::App;

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        // Whether the server is up and ready: outside the limit below.
        .route("/healthz", axum::routing::get(crate::ops::health::healthz))
        .route("/readyz", axum::routing::get(crate::ops::health::readyz))
        .merge(crate::api::router())
        .merge(crate::api::secrets::router())
        .merge(crate::api::teams::router())
        .merge(crate::api::doctor::router())
        .route("/metrics", axum::routing::get(crate::ops::metrics::metrics))
        // The pkgpod command, from the server (of its version): its own
        // platform's, and each platform's client build.
        .route(
            "/cli/pkgpod",
            axum::routing::get(crate::ops::cli_dl::binary),
        )
        .route(
            "/cli/pkgpod-linux-x86_64",
            axum::routing::get(crate::ops::cli_dl::binary_x86_64),
        )
        .route(
            "/cli/pkgpod-linux-aarch64",
            axum::routing::get(crate::ops::cli_dl::binary_aarch64),
        )
        .route(
            "/cli/install.sh",
            axum::routing::get(crate::ops::cli_dl::install_script),
        )
        // A file a share link names, to whoever has the link (no login).
        .route(
            "/share/{token}",
            axum::routing::get(crate::api::share::share_get),
        )
        .merge(crate::console::router())
        .fallback(crate::console::not_found)
        // Lane c (P10b): a token ending soon, told to its client.
        .layer(axum::middleware::from_fn(
            crate::api::token_kinds::token_ends,
        ))
        // An API path's refusals not made by the API's handlers (an
        // extractor's, the router's 405) in the API's envelope.
        .layer(axum::middleware::from_fn(crate::envelope::enveloped))
        // After the fallback, so a path nothing has gets them too.
        .layer(axum::middleware::map_response(
            crate::console::security_headers,
        ))
        // A 507, whoever answered it: the disks read again at once.
        .layer(axum::middleware::map_response_with_state(
            app.clone(),
            crate::ops::disk::answered,
        ))
        // Its own limit of requests at once; a body whose client sends
        // nothing cut.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::ops::limit::management,
        ))
        // A refused request's body read off first, as on the serving
        // listeners (a CLI upload with bad credentials gets its 401),
        // once its place in the limit is given back.
        .layer(axum::middleware::from_fn(crate::serving::drain_refused))
        // Lane s (P11a): the client address its audit rows keep.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::auth::audit::addressed,
        ))
        .with_state(app)
}
