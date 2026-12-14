// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): a CI job's OIDC token, used without a flag: where no
//! token is given and the job has an identity, it is exchanged at the
//! first call that sends a credential (the server picks the trust
//! rule), used for the run and saved as `pkgpod login --oidc` saves it,
//! a line on stderr saying so.

use serde_json::json;

use super::{s, when};
use crate::client::{Client, Saved, save};

/// Whether this runs with a CI identity: `PKGPOD_OIDC_TOKEN`, or
/// GitHub Actions' way of asking for one (`permissions: id-token:
/// write`).
pub(crate) fn present() -> bool {
    let set = |k: &str| std::env::var(k).is_ok_and(|v| !v.trim().is_empty());
    set("PKGPOD_OIDC_TOKEN")
        || (set("ACTIONS_ID_TOKEN_REQUEST_URL") && set("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
}

/// Whether saved login `saved` is a token the CI's OIDC token was
/// exchanged for that has ended: exchanged again where the CI can.
pub(crate) fn ended(saved: &Saved) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    saved.expires.is_some_and(|e| e <= now)
}

/// The CI's OIDC token exchanged at server `url` for a token, saved;
/// none where it cannot be (said why on stderr: the command goes on
/// without one).
pub(crate) fn exchange(url: &str) -> Option<String> {
    let jwt = match super::ci_token(&super::server_audience(url)) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "pkgpod: no token given, and no OIDC token from the CI: {}",
                e.message
            );
            return None;
        }
    };
    let c = Client::new(url, None).ok()?;
    let (st, v) = match c.post_status("/api/v1/oidc/token", &json!({"token": jwt})) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "pkgpod: exchanging the CI's OIDC token at {}: {}",
                c.base, e.message
            );
            return None;
        }
    };
    let Some(token) = v["token"].as_str().filter(|_| (200..300).contains(&st)) else {
        eprintln!(
            "pkgpod: {} did not take the CI's OIDC token ({st}: {}): going on without a token",
            c.base,
            s(&v["error"])
        );
        return None;
    };
    let kept = save(&Saved {
        url: c.base.clone(),
        token: token.to_string(),
        expires: v["expires"].as_i64(),
    });
    let kept = match kept {
        Ok(p) => format!("saved in {}", p.display()),
        Err(e) => format!("not saved: {}", e.message),
    };
    let who = v["user"]
        .as_str()
        .map_or_else(|| format!("trust:{}", s(&v["rule"])), String::from);
    eprintln!(
        "pkgpod: logged in with the CI's OIDC token as {who} by trust rule {} (until {}); token {kept}",
        s(&v["rule"]),
        when(v["expires"].as_i64())
    );
    Some(token.to_string())
}
