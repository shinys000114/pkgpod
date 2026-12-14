// SPDX-License-Identifier: AGPL-3.0-only

//! What each route of the API, and each change the console takes, does
//! to what the server keeps: reads it, changes it, or destroys some of
//! it for good. Nothing acts on the classes yet; a test holds the tables
//! to the routers, so a route added without a class (or a row left for
//! a route taken out) fails it.
//!
//! - [`Class::Read`]: changes nothing kept.
//! - [`Class::Change`]: what it changes can be had back. A version
//!   holds it while retention keeps that version (a removal, a format's
//!   operation, a rollback, a cleanup, a label taken off), a state or a
//!   setting is set back, or what goes is made or fetched again (a
//!   token, a grant, a trust rule, a webhook, a proxy's cache). The
//!   garbage collection is upkeep: it removes only what nothing uses.
//! - [`Class::Destroy`]: loses for good what someone may want back: a
//!   repository, a file's version, a signing key, a held change
//!   rejected, a user, a team.
//!
//! Some changes destroy for some of what they are sent: settings that
//! keep fewer versions or fewer days of records, a signing key
//! replaced. They are of class Change here and listed in
//! [`DESTROYS_WHEN`] with what makes them destroy; what one would lose
//! is read before it is made ([`pkgpod_engine::loss`]).

use axum::http::Method;
use serde::Serialize;

/// What a route does to what the server keeps (see the module's doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Read,
    Change,
    Destroy,
}

use Class::{Change, Destroy, Read};

/// Every route of the API: its method, its path as the router writes
/// it, its class.
pub const API: &[(&str, &str, Class)] = &[
    ("GET", "/api/v1/status", Read),
    ("GET", "/api/v1/openapi.json", Read),
    ("GET", "/api/v1/formats", Read),
    ("GET", "/api/v1/repos", Read),
    ("POST", "/api/v1/repos", Change),
    ("GET", "/api/v1/repos/{repo}", Read),
    ("PATCH", "/api/v1/repos/{repo}", Change),
    ("DELETE", "/api/v1/repos/{repo}", Destroy),
    ("GET", "/api/v1/schedules", Read),
    ("GET", "/api/v1/repos/{repo}/versions", Read),
    ("GET", "/api/v1/repos/{repo}/versions/{seq}", Read),
    ("GET", "/api/v1/repos/{repo}/diff", Read),
    ("GET", "/api/v1/repos/{repo}/tree", Read),
    ("GET", "/api/v1/repos/{repo}/history", Read),
    // A file's version deleted.
    ("DELETE", "/api/v1/repos/{repo}/history", Destroy),
    ("GET", "/api/v1/repos/{repo}/packages", Read),
    ("GET", "/api/v1/repos/{repo}/downloads", Read),
    ("GET", "/api/v1/repos/{repo}/status", Read),
    ("GET", "/api/v1/repos/{repo}/cache", Read),
    // Evicted files are fetched again.
    ("POST", "/api/v1/repos/{repo}/cache/{action}", Change),
    ("GET", "/api/v1/repos/{repo}/badge-token", Read),
    ("POST", "/api/v1/repos/{repo}/badge-token", Change),
    ("DELETE", "/api/v1/repos/{repo}/badge-token", Change),
    ("GET", "/api/v1/settings", Read),
    ("PATCH", "/api/v1/settings", Change),
    ("POST", "/api/v1/repos/{repo}/ops/{op}", Change),
    ("POST", "/api/v1/repos/{repo}/upload", Change),
    ("POST", "/api/v1/repos/{repo}/remove", Change),
    ("POST", "/api/v1/repos/{repo}/cleanup", Change),
    ("POST", "/api/v1/repos/{repo}/rollback", Change),
    ("POST", "/api/v1/repos/{repo}/promote", Change),
    ("POST", "/api/v1/repos/{repo}/republish", Change),
    ("GET", "/api/v1/repos/{repo}/labels", Read),
    ("POST", "/api/v1/repos/{repo}/labels", Change),
    ("PATCH", "/api/v1/repos/{repo}/labels/{label}", Change),
    ("DELETE", "/api/v1/repos/{repo}/labels/{label}", Change),
    ("GET", "/api/v1/repos/{repo}/grants", Read),
    ("PUT", "/api/v1/repos/{repo}/grants", Change),
    ("DELETE", "/api/v1/repos/{repo}/grants/{subject}", Change),
    ("GET", "/api/v1/repos/{repo}/key", Read),
    ("GET", "/api/v1/plans/{id}", Read),
    ("POST", "/api/v1/plans/{id}/apply", Change),
    ("GET", "/api/v1/search", Read),
    ("GET", "/api/v1/me", Read),
    ("POST", "/api/v1/me/password", Change),
    ("GET", "/api/v1/users", Read),
    ("POST", "/api/v1/users", Change),
    ("PATCH", "/api/v1/users/{user}", Change),
    ("DELETE", "/api/v1/users/{user}", Destroy),
    ("DELETE", "/api/v1/users/{user}/locks", Change),
    ("GET", "/api/v1/tokens", Read),
    ("POST", "/api/v1/tokens", Change),
    ("DELETE", "/api/v1/tokens/{id}", Change),
    ("GET", "/api/v1/trust", Read),
    ("POST", "/api/v1/trust", Change),
    ("DELETE", "/api/v1/trust/{name}", Change),
    // Makes a token.
    ("POST", "/api/v1/oidc/token", Change),
    ("POST", "/api/v1/login", Change),
    ("GET", "/api/v1/cli", Read),
    ("GET", "/api/v1/hosts", Read),
    ("PUT", "/api/v1/hosts/{host}", Change),
    ("DELETE", "/api/v1/hosts/{host}", Change),
    ("GET", "/api/v1/webhooks", Read),
    ("POST", "/api/v1/webhooks", Change),
    ("DELETE", "/api/v1/webhooks/{name}", Change),
    ("GET", "/api/v1/webhooks/{name}/deliveries", Read),
    ("POST", "/api/v1/webhooks/{name}/ping", Change),
    (
        "POST",
        "/api/v1/webhooks/{name}/deliveries/{id}/retry",
        Change,
    ),
    ("GET", "/api/v1/listeners", Read),
    ("PUT", "/api/v1/listeners/{name}", Change),
    ("DELETE", "/api/v1/listeners/{name}", Change),
    ("GET", "/api/v1/keys", Read),
    ("PUT", "/api/v1/keys/{name}", Change),
    ("DELETE", "/api/v1/keys/{name}", Destroy),
    ("POST", "/api/v1/keys/{name}/generate", Change),
    ("POST", "/api/v1/keys/{name}/default", Change),
    ("GET", "/api/v1/keys/{name}/public", Read),
    ("GET", "/api/v1/storages", Read),
    // Refused while a repository is on it; its directory is left.
    ("PUT", "/api/v1/storages/{name}", Change),
    ("DELETE", "/api/v1/storages/{name}", Change),
    ("POST", "/api/v1/storages/{name}/adopt", Change),
    ("POST", "/api/v1/repos/{repo}/sync", Change),
    ("POST", "/api/v1/repos/{repo}/import", Change),
    ("POST", "/api/v1/repos/{repo}/scan", Change),
    ("GET", "/api/v1/repos/{repo}/jobs", Read),
    ("GET", "/api/v1/jobs", Read),
    ("GET", "/api/v1/logs", Read),
    ("GET", "/api/v1/jobs/{id}", Read),
    ("GET", "/api/v1/jobs/{id}/log", Read),
    ("POST", "/api/v1/jobs/{id}/cancel", Change),
    // Upkeep: what nothing uses.
    ("POST", "/api/v1/gc", Change),
    ("POST", "/api/v1/check", Change),
    ("POST", "/api/v1/backup", Change),
    ("POST", "/api/v1/cleanup", Change),
    ("GET", "/api/v1/audit", Read),
    ("GET", "/api/v1/blobs/{sha256}", Read),
    ("POST", "/api/v1/keys/{name}/rotate", Change),
    ("DELETE", "/api/v1/keys/{name}/rotate", Change),
    // Lane p (P12a): a rotation ended now.
    ("POST", "/api/v1/keys/{name}/rotate/end", Change),
    ("POST", "/api/v1/repos/{repo}/hotfix", Change),
    ("GET", "/api/v1/repos/{repo}/lineage", Read),
    ("GET", "/api/v1/repos/{repo}/export", Read),
    ("GET", "/api/v1/repos/{repo}/state", Read),
    ("GET", "/api/v1/contents", Read),
    ("GET", "/api/v1/hooks", Read),
    ("POST", "/api/v1/hooks", Change),
    ("PATCH", "/api/v1/hooks/{name}", Change),
    ("DELETE", "/api/v1/hooks/{name}", Change),
    ("POST", "/api/v1/hooks/{name}/test", Change),
    ("GET", "/api/v1/hook-files/{sha256}", Read),
    ("GET", "/api/v1/repos/{repo}/held", Read),
    ("GET", "/api/v1/repos/{repo}/held/{id}", Read),
    ("GET", "/api/v1/repos/{repo}/held/{id}/files/{path}", Read),
    ("POST", "/api/v1/repos/{repo}/held/{id}/release", Change),
    ("POST", "/api/v1/repos/{repo}/held/{id}/reject", Destroy),
    ("GET", "/api/v1/repos/{repo}/states", Read),
    ("PUT", "/api/v1/repos/{repo}/states", Change),
    ("GET", "/api/v1/repos/{repo}/redactions", Read),
    ("POST", "/api/v1/repos/{repo}/redactions", Change),
    ("DELETE", "/api/v1/repos/{repo}/redactions/{sha256}", Change),
    ("GET", "/api/v1/repos/{repo}/redactions/{sha256}/file", Read),
    ("POST", "/api/v1/repos/{repo}/names/claim", Change),
    ("DELETE", "/api/v1/repos/{repo}/names/{name}", Change),
    ("DELETE", "/api/v1/repos/{repo}/names/claim", Change),
    ("GET", "/api/v1/repos/{repo}/explain", Read),
    ("GET", "/api/v1/repos/{repo}/share", Read),
    ("POST", "/api/v1/repos/{repo}/share", Change),
    ("DELETE", "/api/v1/repos/{repo}/share/{id}", Change),
    ("GET", "/api/v1/repos/{repo}/tokens", Read),
    ("POST", "/api/v1/repos/{repo}/tokens", Change),
    ("DELETE", "/api/v1/repos/{repo}/tokens/{id}", Change),
    ("GET", "/api/v1/hooks/{name}/deliveries", Read),
    ("POST", "/api/v1/hooks/{name}/deliveries/{id}/retry", Change),
    ("GET", "/api/v1/repos/{repo}/secrets", Read),
    ("PUT", "/api/v1/repos/{repo}/secrets", Change),
    ("DELETE", "/api/v1/repos/{repo}/secrets", Change),
    ("GET", "/api/v1/teams", Read),
    ("POST", "/api/v1/teams", Change),
    ("GET", "/api/v1/teams/{team}", Read),
    ("DELETE", "/api/v1/teams/{team}", Destroy),
    ("PUT", "/api/v1/teams/{team}/members/{user}", Change),
    ("DELETE", "/api/v1/teams/{team}/members/{user}", Change),
    ("PUT", "/api/v1/teams/{team}/admins/{user}", Change),
    ("DELETE", "/api/v1/teams/{team}/admins/{user}", Change),
    ("GET", "/api/v1/doctor", Read),
    // Lane a (P10b): one's own two-step sign-in.
    ("GET", "/api/v1/me/two-step", Read),
    ("POST", "/api/v1/me/totp", Change),
    ("DELETE", "/api/v1/me/totp", Change),
    ("POST", "/api/v1/me/totp/confirm", Change),
    ("POST", "/api/v1/me/recovery-codes", Change),
    ("POST", "/api/v1/me/keys/options", Change),
    ("POST", "/api/v1/me/keys", Change),
    ("PATCH", "/api/v1/me/keys/{id}", Change),
    ("DELETE", "/api/v1/me/keys/{id}", Change),
    ("GET", "/api/v1/me/sessions", Read),
    ("DELETE", "/api/v1/me/sessions", Change),
    ("DELETE", "/api/v1/me/sessions/{id}", Change),
    ("DELETE", "/api/v1/users/{user}/sessions", Change),
    ("DELETE", "/api/v1/users/{user}/two-step", Change),
    ("GET", "/api/v1/settings/two-factor-preview", Read),
    // Lane b (P10b): sign-in integrations and their group rules. A
    // removal takes its linked accounts (a user left with no password
    // and no other one cannot sign in, and adding it again does not
    // give the account back) and the team members its rules added.
    ("GET", "/api/v1/signin", Read),
    ("POST", "/api/v1/signin", Change),
    ("GET", "/api/v1/signin/{name}", Read),
    ("PATCH", "/api/v1/signin/{name}", Change),
    ("DELETE", "/api/v1/signin/{name}", Destroy),
    ("GET", "/api/v1/signin/{name}/groups", Read),
    ("PUT", "/api/v1/signin/{name}/groups", Change),
    // Lane b (P10b): linked accounts; an unlinked account links again.
    ("GET", "/api/v1/me/identities", Read),
    ("DELETE", "/api/v1/me/identities/{id}", Change),
    ("GET", "/api/v1/users/{user}/identities", Read),
    ("DELETE", "/api/v1/users/{user}/identities/{id}", Change),
    // Lane c (P10b): host tokens, device logins.
    ("POST", "/api/v1/tokens/host", Change),
    ("POST", "/api/v1/device", Change),
    ("POST", "/api/v1/device/token", Change),
    ("GET", "/api/v1/settings/token-idle-preview", Read),
    ("GET", "/api/v1/access-review", Read),
    ("GET", "/api/v1/users/{user}/offboard", Read),
    ("POST", "/api/v1/users/{user}/offboard", Change),
    // Lane d (P10b): what a repository holds, and its quota.
    ("GET", "/api/v1/repos/{repo}/usage", Read),
    ("POST", "/api/v1/repos/{repo}/usage/measure", Change),
    // Lane a (P10c): a challenge for one's key before a change of
    // one's second steps.
    ("POST", "/api/v1/me/keys/challenge", Change),
    // Lane s (P11a): a repository's audit rows.
    ("GET", "/api/v1/repos/{repo}/audit", Read),
    // Lane s (P11a): the token in use, deleted; presets; settings
    // described.
    ("DELETE", "/api/v1/me/token", Change),
    ("GET", "/api/v1/presets", Read),
    ("GET", "/api/v1/settings/schema", Read),
    // Lane s (P11a): a repository's addresses checked.
    ("POST", "/api/v1/repos/{repo}/addresses/check", Change),
    // Lane k (P12a): the server's logo, set and removed (a setting).
    ("PUT", "/api/v1/settings/logo", Change),
    ("DELETE", "/api/v1/settings/logo", Change),
];

/// Every change the console takes (its POST routes, the login form's
/// too): its path as the router writes it, its class. Its pages and
/// parts (GET) only read.
pub const CONSOLE: &[(&str, Class)] = &[
    // A session made, and ended.
    ("/login", Change),
    ("/logout", Change),
    ("/c/r/{repo}/cache/{action}", Change),
    ("/c/r/{repo}/badge-token", Change),
    ("/c/r/{repo}/cleanup", Change),
    ("/c/r/{repo}/badge-token/delete", Change),
    ("/c/r/{repo}/copy", Change),
    ("/c/r/{repo}/held/{id}/release", Change),
    ("/c/r/{repo}/held/{id}/reject", Destroy),
    ("/c/r/{repo}/states", Change),
    ("/c/r/{repo}/redact", Change),
    ("/c/r/{repo}/unredact", Change),
    ("/c/r/{repo}/names/claim", Change),
    ("/c/r/{repo}/scan", Change),
    ("/c/r/{repo}/use-token", Change),
    ("/c/r/{repo}/tokens", Change),
    ("/c/r/{repo}/tokens/{id}/revoke", Change),
    ("/c/r/{repo}/share", Change),
    ("/c/r/{repo}/share/{id}/revoke", Change),
    ("/c/repos", Change),
    ("/c/r/{repo}/ops/{op}", Change),
    ("/c/r/{repo}/upload", Change),
    ("/c/r/{repo}/remove", Change),
    ("/c/r/{repo}/rollback", Change),
    ("/c/r/{repo}/promote", Change),
    ("/c/r/{repo}/republish", Change),
    ("/c/r/{repo}/labels", Change),
    ("/c/r/{repo}/labels/{label}/delete", Change),
    ("/c/r/{repo}/labels/{label}/protect", Change),
    ("/c/r/{repo}/labels/{label}/unprotect", Change),
    ("/c/r/{repo}/settings", Change),
    ("/c/r/{repo}/grants", Change),
    ("/c/r/{repo}/grants/{subject}/delete", Change),
    ("/c/r/{repo}/delete", Destroy),
    ("/c/r/{repo}/secret", Change),
    ("/c/r/{repo}/secret/delete", Change),
    ("/c/plans/{id}/apply", Change),
    ("/c/r/{repo}/sync", Change),
    ("/c/r/{repo}/import", Change),
    ("/c/jobs/{id}/cancel", Change),
    ("/c/jobs/{id}/allow-missing", Change),
    ("/c/password", Change),
    ("/c/tokens", Change),
    ("/c/tokens/{id}/delete", Change),
    ("/c/users", Change),
    ("/c/users/{user}", Change),
    ("/c/users/{user}/delete", Destroy),
    ("/c/teams", Change),
    ("/c/teams/{team}/delete", Destroy),
    ("/c/teams/{team}/members", Change),
    ("/c/schedules/pause", Change),
    ("/c/schedules/{repo}", Change),
    ("/c/hosts/{host}", Change),
    ("/c/hosts/{host}/clear", Change),
    ("/c/hooks", Change),
    ("/c/hooks/remove", Change),
    ("/c/hooks/{name}/test", Change),
    ("/c/hooks/{name}/retry/{id}", Change),
    ("/c/webhooks", Change),
    ("/c/webhooks/{name}/delete", Change),
    ("/c/webhooks/{name}/ping", Change),
    ("/c/webhooks/{name}/retry/{id}", Change),
    ("/c/trust", Change),
    ("/c/trust/{name}/delete", Change),
    ("/c/listeners", Change),
    ("/c/listeners/{name}/delete", Change),
    ("/c/keys/generate", Change),
    ("/c/keys", Change),
    ("/c/keys/{name}/default", Change),
    ("/c/keys/{name}/delete", Destroy),
    ("/c/keys/{name}/rotate/cancel", Change),
    ("/c/storages", Change),
    ("/c/storages/{name}/delete", Change),
    ("/c/gc", Change),
    ("/c/settings", Change),
    ("/c/settings/ci", Change),
    ("/c/check", Change),
    ("/c/backup", Change),
    // Lane a (P10b): the second step of signing in; a session made full.
    ("/login/second", Change),
    ("/login/second/key", Change),
    // Lane c (P10b): a device's login approved or denied.
    ("/device", Change),
    // Lane a (P10c): My account's second steps, linked accounts and
    // sessions.
    // Lane x (P10d): an app set up after one current step.
    ("/c/me/totp/begin", Change),
    ("/c/me/totp/confirm", Change),
    ("/c/me/totp/delete", Change),
    ("/c/me/recovery-codes", Change),
    ("/c/me/keys/{id}/rename", Change),
    ("/c/me/keys/{id}/delete", Change),
    ("/c/me/identities/{id}/delete", Change),
    // Lane a (P10e): one's entry at a directory linked.
    ("/c/me/directory/{name}", Change),
    ("/c/me/sessions/{id}/delete", Change),
    ("/c/me/sessions/delete", Change),
    // Lane b (P10c): a grant removed from the access review.
    ("/c/people/review/revoke", Change),
    // Lane b (P10c): of a person, by a server admin: their second step
    // turned off, their browsers logged out, an account unlinked, the
    // offboard plan applied (not a destroy, as 10b decided).
    ("/c/users/{user}/two-step/delete", Change),
    ("/c/users/{user}/sessions/delete", Change),
    ("/c/users/{user}/identities/{id}/delete", Change),
    ("/c/users/{user}/offboard", Change),
    // Lane b (P10c): a token made from People's drawer.
    ("/c/tokens/make", Change),
    // Lane c (P10c): a repository measured.
    ("/c/r/{repo}/usage/measure", Change),
    // Lane c (P10c): Server → Sign-in.
    ("/c/signin/settings", Change),
    ("/c/signin", Change),
    ("/c/signin/{name}", Change),
    ("/c/signin/{name}/delete", Destroy),
    ("/c/signin/{name}/rules", Change),
    // Lane c (P10e): a version of a file deleted.
    ("/c/r/{repo}/history/delete", Destroy),
    // Lane k (P12a): Server › Branding (settings, set back as they are).
    ("/c/settings/branding", Change),
    ("/c/settings/logo", Change),
    ("/c/settings/logo/delete", Change),
    // Lane k (P12a): the settings screen's change said as a command
    // (reads), a saved address checked (as the API's check).
    ("/c/r/{repo}/settings/cli", Read),
    ("/c/r/{repo}/addresses/check", Change),
    // Lane l (P12a): how long the audit log keeps rows.
    ("/c/settings/audit", Change),
    // Lane p (P12a): a group's members changed in place, a member
    // leaving one, an upstream trusted.
    ("/c/r/{repo}/members", Change),
    ("/c/r/{repo}/leave", Change),
    ("/c/r/{repo}/trust", Change),
    // Lane p (P12a): the server settings the Server tabs add, a key's
    // rotation started or ended now; the setup list hidden, the first
    // admin's password file deleted; an empty repository's token; a
    // proxy's package fetched now.
    ("/c/server/allow", Change),
    ("/c/server/proxy", Change),
    ("/c/server/disk", Change),
    ("/c/server/cache", Change),
    ("/c/server/requests", Change),
    ("/c/keys/rotate", Change),
    ("/c/keys/{name}/rotate/end", Change),
    ("/c/checklist/hide", Change),
    ("/c/checklist/admin-file/delete", Destroy),
    ("/c/r/{repo}/start-token", Change),
    ("/c/r/{repo}/fetch", Change),
];

/// What makes a repository's settings destroy.
const FEWER_VERSIONS: &str = "keep_versions or keep_days lowered, or a mirror's versions turned \
     off, lets versions go at once (Engine::loss_of_settings); a file_history rule that keeps \
     fewer drops the oldest of its files' versions";
/// What makes the server's settings destroy.
const FEWER_DAYS: &str = "audit_days, jobs_days or downloads_days set to fewer days (0 keeps \
     all) drops the older records at the next daily run";
/// What makes a key's change destroy.
const KEY_REPLACED: &str = "replace: the key of that name is replaced, its secret key with it";

/// The routes of class Change that destroy for some of what they are
/// sent (method, path as the router writes it, what does): what one
/// would lose is read before it is made, and a change that loses
/// something is a destroy.
pub const DESTROYS_WHEN: &[(&str, &str, &str)] = &[
    ("PATCH", "/api/v1/repos/{repo}", FEWER_VERSIONS),
    ("POST", "/c/r/{repo}/settings", FEWER_VERSIONS),
    ("PATCH", "/api/v1/settings", FEWER_DAYS),
    ("POST", "/c/settings", FEWER_DAYS),
    // Lane l (P12a).
    ("POST", "/c/settings/audit", FEWER_DAYS),
    ("PUT", "/api/v1/keys/{name}", KEY_REPLACED),
    ("POST", "/api/v1/keys/{name}/generate", KEY_REPLACED),
    ("POST", "/c/keys", KEY_REPLACED),
    ("POST", "/c/keys/generate", KEY_REPLACED),
];

/// The class of the route of `method` at `path`, its path as the router
/// writes it (as axum's `MatchedPath` gives it): of the API's, or of
/// the console's changes; none for a route in neither table (a console
/// page, which only reads, or a route not classed).
pub fn of(method: &Method, path: &str) -> Option<Class> {
    if path.starts_with("/api/") {
        API.iter()
            .find(|(m, p, _)| *m == method.as_str() && *p == path)
            .map(|x| x.2)
    } else if method == Method::POST {
        CONSOLE.iter().find(|(p, _)| *p == path).map(|x| x.1)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

    /// (method, path) of every `.route(..)` in `src`'s `router()` whose
    /// path is written out (the console's assets' are made: GETs).
    fn routes_of(src: &str, out: &mut BTreeSet<(String, String)>) {
        let start = src.find("pub fn router()").expect("router()");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("end of router()")];
        let body: String = body
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for chunk in body.split(".route(").skip(1) {
            let Some(rest) = chunk.trim_start().strip_prefix('"') else {
                continue;
            };
            let path = &rest[..rest.find('"').expect("end of route path")];
            let b = rest.as_bytes();
            let mut found = false;
            for m in METHODS {
                let pat = format!("{m}(");
                let mut from = 0;
                while let Some(i) = rest[from..].find(&pat) {
                    let at = from + i;
                    from = at + pat.len();
                    if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
                        continue;
                    }
                    out.insert((m.to_ascii_uppercase(), path.to_string()));
                    found = true;
                }
            }
            assert!(found, "no method found for route {path}");
        }
    }

    /// Every route of the API's routers and every change the console's
    /// router takes has one class, and every row of the tables is a
    /// route there; what destroys as it is sent is a Change of them.
    #[test]
    fn every_route_has_one_class() {
        let mut api = BTreeSet::new();
        for src in [
            include_str!("api/mod.rs"),
            include_str!("api/secrets.rs"),
            include_str!("api/teams.rs"),
            include_str!("api/doctor.rs"),
        ] {
            routes_of(src, &mut api);
        }
        let mut console = BTreeSet::new();
        routes_of(include_str!("console/mod.rs"), &mut console);
        let console: BTreeSet<(String, String)> =
            console.into_iter().filter(|(m, _)| m == "POST").collect();
        assert!(api.len() > 100 && console.len() > 50, "{api:?} {console:?}");

        let classed: BTreeSet<(String, String)> = API
            .iter()
            .map(|(m, p, _)| (m.to_string(), p.to_string()))
            .collect();
        assert_eq!(classed.len(), API.len(), "a route of API twice");
        let consoled: BTreeSet<(String, String)> = CONSOLE
            .iter()
            .map(|(p, _)| ("POST".to_string(), p.to_string()))
            .collect();
        assert_eq!(consoled.len(), CONSOLE.len(), "a route of CONSOLE twice");

        let mut wrong = Vec::new();
        for (m, p) in api.difference(&classed) {
            let guess = if m == "GET" { "Read" } else { "Change" };
            wrong.push(format!(
                "{m} {p} has no class: add (\"{m}\", \"{p}\", {guess}), to API in \
                 crates/server/src/classes.rs, with Read, Change or Destroy as its doc says"
            ));
        }
        for (_, p) in console.difference(&consoled) {
            wrong.push(format!(
                "POST {p} (console) has no class: add (\"{p}\", Change), to CONSOLE in \
                 crates/server/src/classes.rs, with Read, Change or Destroy as its doc says"
            ));
        }
        for (m, p) in classed
            .difference(&api)
            .chain(consoled.difference(&console))
        {
            wrong.push(format!(
                "{m} {p} is classed in crates/server/src/classes.rs, but no router has it: \
                 take its row out"
            ));
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));

        for (m, p, _) in DESTROYS_WHEN {
            let m = Method::from_bytes(m.as_bytes()).unwrap();
            assert_eq!(of(&m, p), Some(Change), "{m} {p}");
        }
    }

    /// A route is found by its method and its path as the router writes
    /// it; a console page is not classed.
    #[test]
    fn a_route_is_found_by_its_method_and_path() {
        assert_eq!(of(&Method::GET, "/api/v1/repos/{repo}"), Some(Read));
        assert_eq!(of(&Method::PATCH, "/api/v1/repos/{repo}"), Some(Change));
        assert_eq!(of(&Method::DELETE, "/api/v1/repos/{repo}"), Some(Destroy));
        assert_eq!(of(&Method::DELETE, "/api/v1/repos/hello"), None);
        assert_eq!(of(&Method::POST, "/c/r/{repo}/delete"), Some(Destroy));
        assert_eq!(of(&Method::POST, "/login"), Some(Change));
        assert_eq!(of(&Method::GET, "/r/{repo}"), None);
    }
}
