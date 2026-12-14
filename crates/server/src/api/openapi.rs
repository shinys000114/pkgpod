// SPDX-License-Identifier: AGPL-3.0-only

//! The OpenAPI 3.1 description of `/api/v1`, served at
//! `/api/v1/openapi.json`.
//!
//! Written by hand to match what the handlers in [`crate::api`] accept
//! and send: every route with its parameters, request body, success
//! response and the shared error response. A test checks it against
//! the router, and the end-to-end tests check real replies against it.

use axum::Json;
use serde_json::{Map, Value, json};

/// The document.
pub(crate) async fn openapi() -> Json<Value> {
    Json(document())
}

/// A reference to a component schema.
fn sref(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

fn string() -> Value {
    json!({"type": "string"})
}

fn integer() -> Value {
    json!({"type": "integer"})
}

fn boolean() -> Value {
    json!({"type": "boolean"})
}

fn text(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}

fn nullable(t: &str, desc: &str) -> Value {
    json!({"type": [t, "null"], "description": desc})
}

fn or_null(v: Value) -> Value {
    json!({"anyOf": [v, {"type": "null"}]})
}

fn array(items: Value) -> Value {
    json!({"type": "array", "items": items})
}

fn strings() -> Value {
    array(string())
}

/// A list of names, described.
fn text_strings(desc: &str) -> Value {
    json!({"type": "array", "items": string(), "description": desc})
}

/// Anything JSON.
fn any(desc: &str) -> Value {
    json!({"description": desc})
}

/// An object with these properties, of which `required` must be there.
fn object(desc: &str, props: Vec<(&str, Value)>, required: &[&str]) -> Value {
    let mut p = Map::new();
    for (k, v) in props {
        p.insert(k.to_string(), v);
    }
    let mut o = json!({"type": "object", "properties": p, "required": required});
    if !desc.is_empty() {
        o["description"] = json!(desc);
    }
    o
}

/// The server's settings the API shows and sets, from their list.
fn settings_schema() -> Value {
    use crate::ops::settings::{Kind, api};
    let props = api()
        .map(|s| {
            let (mut v, how) = match s.kind {
                Kind::Count { default, max, .. } => (
                    json!({"type": "integer", "minimum": 0, "maximum": max, "default": default}),
                    "",
                ),
                Kind::Flag => (json!({"type": "boolean", "default": false}), ""),
                Kind::Text(_) => (json!({"type": ["string", "null"]}), " \"\" clears it."),
                Kind::Items(_) => (array(string()), " In their normal form; no item clears it."),
            };
            v["description"] = json!(format!("{}{how}", s.about));
            (s.name, v)
        })
        .collect();
    object("The server's settings.", props, &[])
}

fn schemas() -> Value {
    let role = || or_null(sref("Role"));
    let visibility = |desc: &str| json!({"type": "string", "enum": pkgpod_proto::Visibility::NAMES, "description": desc});
    // A group's members, as a list (or, sent, text split at commas).
    let members = |sent: bool| {
        let desc = "A group's: the repositories of its format it reads, hosted and mirror ones before proxies, each kind in the list's order; for each package, the first that has it answers alone.";
        match sent {
            true => {
                json!({"type": ["array", "string"], "items": {"type": "string"}, "description": desc})
            }
            false => json!({"type": "array", "items": {"type": "string"}, "description": desc}),
        }
    };
    let s = vec![
        (
            "Error",
            object(
                "Every error reply of the API, and of the console's JSON: the same envelope whatever refused the request (a handler, or a path, query or body that does not parse).",
                vec![
                    ("error", text("What went wrong, as a sentence.")),
                    (
                        "code",
                        text(
                            "A short snake_case word a script tells the error by: not_found, conflict, unknown_field, ...; quota_exceeded (507, class permanent): new bytes past a repository's quota that refuses them, which removing what it no longer needs and measuring it again (POST usage/measure) makes room for; confirm_required (428): a call that cannot be undone, answered with what it would lose (loss) and an id (confirm) the same call takes as ?confirm= within 10 minutes; destroy_required (403): what cannot be undone, by a caller without the right to it (to a repository: a server admin, or an admin grant that may destroy; a token made with destroy); token_required (401): a password of a user who signs in in two steps, given where a token is to be (HTTP Basic); second_factor (401): the second step's code missing or wrong; second_factor_setup (403): the user must turn two-step sign-in on in the console first.",
                        ),
                    ),
                    (
                        "class",
                        json!({"type": "string", "enum": crate::envelope::CLASSES,
                               "description": "validation: the request is to be fixed; auth: its credentials or rights; rate: too many requests; transient: the server's failure, which may pass; permanent: asking again changes nothing."}),
                    ),
                    (
                        "id",
                        text("This answer's id; the server's log line of it carries it too."),
                    ),
                    (
                        "field",
                        text(
                            "The field of the request at fault, where there is one (settings.x for a nested one).",
                        ),
                    ),
                ],
                &["error", "code", "class", "id"],
            ),
        ),
        (
            "Kind",
            json!({"type": "string", "enum": ["hosted", "mirror", "group", "proxy"],
                   "description": "hosted: uploads, operations and imports; mirror: follows an upstream, no versions; group: reads its members (settings.members), hosted and mirror ones before proxies, each kind in the list's order; proxy: fetches from settings.upstream when asked, and keeps it."}),
        ),
        (
            "Role",
            json!({"type": "string", "enum": ["read", "write", "admin"]}),
        ),
        (
            "Status",
            object(
                "",
                vec![
                    ("pkgpod", text("The server's version.")),
                    (
                        "user",
                        nullable(
                            "string",
                            "The caller (a trust rule's token without a user: trust:<rule>); null: anonymous, no credentials.",
                        ),
                    ),
                    ("admin", boolean()),
                    (
                        "expires",
                        nullable(
                            "integer",
                            "When the token sent stops working (Unix seconds); null: it does not, or none was sent.",
                        ),
                    ),
                ],
                &["pkgpod", "user", "admin", "expires"],
            ),
        ),
        (
            "Doctor",
            object(
                "What doctor found: pkgpod doctor and pkgpod admin doctor print the same items (--json: this).",
                vec![
                    (
                        "status",
                        json!({"type": "string", "enum": ["ok", "warn", "fail"], "description": "The worst level of the items: fail exits 1, warn 0 (1 with --strict)."}),
                    ),
                    (
                        "items",
                        array(object(
                            "One finding.",
                            vec![
                                (
                                    "id",
                                    text(
                                        "What was checked: data_dir, database, schema, integrity, storage, cache, disk, listener, tls, key, open_files, admin_password, clock, gc, scrub, audit, jobs, upstream, webhooks, settings, console_url, trusted_proxies.",
                                    ),
                                ),
                                (
                                    "of",
                                    text(
                                        "Which of them, where there are several (a storage, what a disk holds, a listener, a key, a repository, a job); left out for one of the whole server.",
                                    ),
                                ),
                                (
                                    "level",
                                    json!({"type": "string", "enum": ["ok", "warn", "fail"]}),
                                ),
                                ("said", text("What was found, in words.")),
                                (
                                    "remedy",
                                    text(
                                        "The command, or step, that fixes it; left out when nothing is to be done.",
                                    ),
                                ),
                            ],
                            &["id", "level", "said"],
                        )),
                    ),
                ],
                &["status", "items"],
            ),
        ),
        (
            "Field",
            object(
                "A setting or an operation's parameter.",
                vec![
                    ("name", string()),
                    (
                        "type",
                        json!({"type": "string", "enum": ["text", "bool", "integer", "list", "choice", "multi", "json", "long"]}),
                    ),
                    (
                        "choices",
                        json!({"type": "array", "items": {"type": "string"}, "description": "For choice and multi."}),
                    ),
                    ("help", string()),
                    ("default", any("The value when not given.")),
                    (
                        "min",
                        json!({"type": "integer", "description": "For integer: the least value taken."}),
                    ),
                    (
                        "max",
                        json!({"type": "integer", "description": "For integer: the greatest value taken, if bounded."}),
                    ),
                ],
                &["name", "type", "help", "default"],
            ),
        ),
        (
            "OpSpec",
            object(
                "An operation of a format, for POST .../ops/{op}.",
                vec![
                    ("name", string()),
                    ("help", string()),
                    ("params", array(sref("Field"))),
                ],
                &["name", "help", "params"],
            ),
        ),
        (
            "Format",
            object(
                "",
                vec![
                    ("id", text("Short name (deb).")),
                    ("title", string()),
                    ("kinds", array(sref("Kind"))),
                    (
                        "settings",
                        json!({"type": "object", "description": "The settings of a repository, by kind.",
                               "additionalProperties": array(sref("Field"))}),
                    ),
                    ("ops", array(sref("OpSpec"))),
                ],
                &["id", "title", "kinds", "settings", "ops"],
            ),
        ),
        (
            "Repo",
            object(
                "",
                vec![
                    ("name", string()),
                    ("format", string()),
                    ("kind", sref("Kind")),
                    ("storage", string()),
                    (
                        "settings",
                        json!({"type": "object", "description": "Settings with defaults filled in; a group's members only those the caller may see (it is the group's admin, or may read the member), in the list's order, and its deploy member (deploy) to every reader; a group's reserve, block and release only for its admins; a proxy's upstream and a mirror's source only for a caller who may write it.", "properties": {"visibility": visibility("Its own visibility, as set."), "members": members(false)}}),
                    ),
                    ("created", integer()),
                    (
                        "version",
                        nullable(
                            "integer",
                            "The current version's number; null: none (mirrors).",
                        ),
                    ),
                    (
                        "updated",
                        nullable("integer", "When the current version was made."),
                    ),
                    (
                        "updated_by",
                        nullable(
                            "string",
                            "Who made the current version; \"\" to an anonymous caller.",
                        ),
                    ),
                    (
                        "visibility",
                        visibility(
                            "Its own visibility, as set (settings.visibility): who may read it without a grant.",
                        ),
                    ),
                    (
                        "effective_visibility",
                        visibility(
                            "A group's only: who may read it, as enforced: the least open of its own visibility and every member it lists (one not there: private).",
                        ),
                    ),
                    ("role", {
                        let mut r = role();
                        r["description"] = json!(
                            "The caller's role on it: read for a token that names it only by path prefixes (see writes_under)."
                        );
                        r
                    }),
                    (
                        "writes_under",
                        json!({"type": "array", "items": {"type": "string"}, "description": "A files repository the caller's token names only by repo:prefix/ entries, and may write with its user: the prefixes it uploads, PUTs, runs operations and removes under (each ending in /); elsewhere such a write is 403. Left out otherwise."}),
                    ),
                    (
                        "evicted",
                        json!({"type": "integer", "description": "A proxy's upstream changed: the cached paths it forgot."}),
                    ),
                    (
                        "address_trusted",
                        json!({"type": "boolean", "description": "A proxy's or a mirror's, to a caller who may see its address: whether a server admin set the address last (or trusted it with trust_address), so its host may be on an internal network. One anyone else set may reach public addresses and what the server's upstream_allow lists."}),
                    ),
                    (
                        "warnings",
                        json!({"type": "array", "items": string(), "description": "What clients will not do as its settings would have them: a hosted deb repository with urls where a dist's Release has neither an Origin nor a Label (the dist's own, else the repository's; the repository's while it has no dist), whose Snapshots line apt ignores; a re-signed deb mirror that keeps its syncs as versions, with urls, where the upstream's Release of a dist it follows names neither an Origin nor a Label, so that dist's Release files have no Snapshots line. Left out when there is none."}),
                    ),
                    (
                        "hidden",
                        json!({"type": "object", "description": "What settings leave out, as the caller may not see it: a group's members (how many settings.members leaves out), its reserve, block and release (how many patterns or names each holds, for a caller who is not the group's admin: 0, none set or none left out), a proxy's upstream, a mirror's source (whether left out, for a caller who may not write it), a hosted deb repository's deps_from (how many entries settings.deps_from leaves out: those of repositories the caller may not read).", "properties": {"members": integer(), "reserve": integer(), "block": integer(), "release": integer(), "upstream": boolean(), "source": boolean(), "deps_from": integer()}}),
                    ),
                ],
                &[
                    "name",
                    "format",
                    "kind",
                    "storage",
                    "settings",
                    "created",
                    "version",
                    "updated",
                    "updated_by",
                    "visibility",
                    "role",
                ],
            ),
        ),
        (
            "Version",
            object(
                "",
                vec![
                    ("seq", text_int("Its number in the repository (1, 2, ...).")),
                    ("root", text("Digest of the state tree.")),
                    (
                        "view",
                        nullable(
                            "string",
                            "Digest of the served tree, if the format builds one.",
                        ),
                    ),
                    (
                        "parent",
                        nullable("integer", "Number of the version it was made from."),
                    ),
                    ("created", integer()),
                    (
                        "actor",
                        text("Who made it; empty to an anonymous caller (logged-in readers only)."),
                    ),
                    (
                        "summary",
                        text(
                            "What changed; a promote's names its source only to who may read it (else: from a repository not shown).",
                        ),
                    ),
                    ("labels", strings()),
                    (
                        "provenance",
                        object(
                            "Where a deploy came from, as the CI job's token that made it said (those of its claims it has, as text); there only for a version such a token made, and to a caller who logged in.",
                            vec![
                                ("repository", string()),
                                ("workflow", string()),
                                ("workflow_ref", string()),
                                ("ref", string()),
                                ("sha", string()),
                                ("run_id", string()),
                            ],
                            &[],
                        ),
                    ),
                    ("origin", sref("Origin")),
                    (
                        "detached",
                        text_bool(
                            "Made beside the line of current ones (a hotfix on a label): never the current version; there only when true.",
                        ),
                    ),
                    (
                        "checks",
                        any(
                            "What the checks of its tree found (in the versions list, a version and the lineage); there only once they ran. Of a deb dependency check (deps), the deps_from dists and notes of repositories the caller may not read are left out and counted (hidden), and a dist checked with one leaves out its unmet needs (withheld).",
                        ),
                    ),
                ],
                &[
                    "seq", "root", "view", "parent", "created", "actor", "summary", "labels",
                    "origin",
                ],
            ),
        ),
        (
            "Origin",
            object(
                "Where a version came from: its kind, and what that names.",
                vec![
                    (
                        "kind",
                        json!({"type": "string", "enum": ["create", "upload", "change", "cleanup", "rollback", "promote", "republish", "import", "hotfix", "sync"], "description": "create: the repository's first, empty version; upload: an upload (the API, the console, a package client); change: an operation, a removal; cleanup: its cleanup rules; rollback: to its version `version`; promote: paths of repository `repo`, its version `version` (none from a mirror; neither to a caller who may not read `repo`); republish: published again; import: an import job's, or a dump's (`dump`; the `version` it was there, `was` where that came from); hotfix: on label `label`, which named its version `version`, a version beside the current one, its files from repository `repo`'s version `from` (neither to a caller who may not read `repo`) or uploaded; sync: a mirror's, of the upstream's archive `serial`."}),
                    ),
                    ("repo", string()),
                    ("version", integer()),
                    (
                        "dump",
                        json!({"type": "boolean", "description": "import: a dump's (pkgpod admin import), which puts back what was; left out for an import job's."}),
                    ),
                    ("was", sref("Origin")),
                    ("label", string()),
                    ("from", integer()),
                    ("serial", string()),
                ],
                &["kind"],
            ),
        ),
        (
            "BlobSeen",
            object(
                "Where a blob appeared, in the repositories the caller may read.",
                vec![
                    ("sha256", string()),
                    (
                        "seen",
                        array(object(
                            "A path of a repository's served trees that held it.",
                            vec![
                                ("repo", string()),
                                ("format", string()),
                                ("path", string()),
                                ("version", text_int("The version that first held it there.")),
                                ("added", text_int("When that version was made.")),
                                ("current", text_bool("The current version holds it there.")),
                                (
                                    "versions",
                                    json!({"type": "array", "items": integer(), "description": "The versions kept that hold it there, newest first."}),
                                ),
                                ("labels", text_strings("The labels of those versions.")),
                            ],
                            &[
                                "repo", "format", "path", "version", "added", "current",
                                "versions", "labels",
                            ],
                        )),
                    ),
                    (
                        "more",
                        array(object(
                            "Paths of a repository not listed: past the first 50 of it.",
                            vec![("repo", string()), ("paths", text_int("How many."))],
                            &["repo", "paths"],
                        )),
                    ),
                ],
                &["sha256", "seen", "more"],
            ),
        ),
        (
            "ChangeSide",
            json!({
                "description": "One side of a change: a file, an inline value, a reference, or null (not there).",
                "oneOf": [
                    {"type": "null"},
                    object("A file.", vec![("sha256", string()), ("size", integer())], &["sha256", "size"]),
                    object("An inline value.", vec![("value", any(""))], &["value"]),
                    object("A reference to another path.", vec![("ref", string())], &["ref"]),
                ]
            }),
        ),
        (
            "Change",
            object(
                "",
                vec![
                    ("path", string()),
                    (
                        "change",
                        json!({"type": "string", "enum": ["added", "removed", "changed"]}),
                    ),
                    ("old", sref("ChangeSide")),
                    ("new", sref("ChangeSide")),
                ],
                &["path", "change", "old", "new"],
            ),
        ),
        (
            "Plan",
            object(
                "A change computed but not applied.",
                vec![
                    ("repo", string()),
                    (
                        "base",
                        nullable("integer", "The version it was computed from."),
                    ),
                    ("summary", string()),
                    (
                        "changes",
                        json!({"type": "array", "items": sref("Change"), "description": "At most 2000."}),
                    ),
                    ("total_changes", integer()),
                    (
                        "warnings",
                        json!({"type": "array", "items": string(), "description": "The links it leaves pointing at nothing; a deb package's dependencies it leaves unmet (deps_check), and the deps_from it could not read."}),
                    ),
                ],
                &[
                    "repo",
                    "base",
                    "summary",
                    "changes",
                    "total_changes",
                    "warnings",
                ],
            ),
        ),
        (
            "KeptPlan",
            json!({"allOf": [
                sref("Plan"),
                object(
                    "",
                    vec![("plan", text("Its id for GET /api/v1/plans/{id} and POST /api/v1/plans/{id}/apply; kept for an hour."))],
                    &["plan"],
                ),
            ]}),
        ),
        (
            "Outcome",
            object(
                "What an applied change did.",
                vec![
                    ("applied", json!({"type": "boolean", "enum": [true]})),
                    ("summary", string()),
                    (
                        "version",
                        nullable("integer", "The new version; null: nothing changed."),
                    ),
                    (
                        "changes",
                        json!({"type": "array", "items": sref("Change"), "description": "At most 2000."}),
                    ),
                    ("total_changes", integer()),
                    (
                        "warnings",
                        json!({"type": "array", "items": string(), "description": "The links it leaves pointing at nothing; a deb package's dependencies it leaves unmet (deps_check), and the deps_from it could not read."}),
                    ),
                ],
                &[
                    "applied",
                    "summary",
                    "version",
                    "changes",
                    "total_changes",
                    "warnings",
                ],
            ),
        ),
        (
            "PlanReply",
            json!({
                "description": "Without ?apply=1 the plan (kept, with its id); with it what was done.",
                "oneOf": [sref("KeptPlan"), sref("Outcome")]
            }),
        ),
        (
            "Diff",
            object(
                "",
                vec![
                    ("from", integer()),
                    ("to", integer()),
                    (
                        "changes",
                        json!({"type": "array", "items": sref("Change"), "description": "At most 2000."}),
                    ),
                    ("total_changes", integer()),
                ],
                &["from", "to", "changes", "total_changes"],
            ),
        ),
        (
            "PackageDiff",
            object(
                "",
                vec![
                    ("from", integer()),
                    ("to", integer()),
                    (
                        "packages",
                        json!({"type": "array", "description": "At most 2000, by place, then package.", "items": object(
                            "A package's change.",
                            vec![
                                ("place", text("Where its clients pick its versions from (deb: a dist's component and architecture); empty where the format has one place.")),
                                ("package", string()),
                                ("arch", nullable("string", "The architecture of its files, where the format says one (deb: source for a source package).")),
                                ("old", text_strings("The versions from has and to has not, the oldest first.")),
                                ("new", text_strings("The versions to has and from has not; a version on both sides was rebuilt (other content).")),
                                ("change", json!({"type": "string", "enum": ["added", "removed", "changed"]})),
                            ],
                            &["place", "package", "arch", "old", "new", "change"],
                        )}),
                    ),
                    ("total_packages", integer()),
                ],
                &["from", "to", "packages", "total_packages"],
            ),
        ),
        (
            "Lineage",
            object(
                "A repository's versions kept, with where each came from.",
                vec![
                    ("repo", string()),
                    ("current", nullable("integer", "The current version.")),
                    (
                        "versions",
                        array(json!({"allOf": [sref("Version"), object(
                            "",
                            vec![
                                ("current", text_bool("It is the current version.")),
                                (
                                    "chain",
                                    json!({"type": "array", "description": "Where it came from, step by step, across repositories: a promote's source version, a rollback's or a hotfix's version (or the version its files came from), and on (at most 20); a step into a repository the caller may not read ends it. A mirror's dist names its repository alone, a dump's import what it was (origin), a version kept no more has kept: false.", "items": object(
                                        "A step.",
                                        vec![
                                            ("repo", string()),
                                            ("version", integer()),
                                            ("created", integer()),
                                            ("summary", string()),
                                            ("origin", sref("Origin")),
                                            ("kept", boolean()),
                                        ],
                                        &[],
                                    )}),
                                ),
                            ],
                            &["current", "chain"],
                        )]})),
                    ),
                ],
                &["repo", "current", "versions"],
            ),
        ),
        (
            "TreeEntry",
            object(
                "An entry of a version's tree (file: size, sha256, meta; ref: target; value: value) or of a mirror's received tree (size, mtime).",
                vec![
                    ("name", string()),
                    (
                        "type",
                        json!({"type": "string", "enum": ["dir", "file", "ref", "value"]}),
                    ),
                    ("size", integer()),
                    ("sha256", string()),
                    (
                        "meta",
                        any(
                            "What the format keeps with the file (a .deb's control data; files: mtime, name, content_type, cache_control, meta); may be null.",
                        ),
                    ),
                    ("target", string()),
                    (
                        "to",
                        json!({"type": ["string", "null"], "enum": ["dir", "file", null], "description": "A ref: what its target is, in this tree; null: nothing there (a broken link)."}),
                    ),
                    (
                        "resolved",
                        nullable(
                            "string",
                            "A ref: the path it leads to, links followed (never out of the tree).",
                        ),
                    ),
                    ("value", any("")),
                    ("mtime", nullable("integer", "Mirrors: modification time.")),
                ],
                &["name", "type"],
            ),
        ),
        (
            "Tree",
            object(
                "",
                vec![("path", string()), ("entries", array(sref("TreeEntry")))],
                &["path", "entries"],
            ),
        ),
        (
            "FileVersion",
            object(
                "A version of a file (a path a file_history rule matches).",
                vec![
                    (
                        "seq",
                        text_int(
                            "Its number among the path's versions (1, 2, ...); <path>?version=<seq> serves it.",
                        ),
                    ),
                    ("path", string()),
                    (
                        "name",
                        text(
                            "Its download name (Content-Disposition), an address of it in its directory.",
                        ),
                    ),
                    (
                        "date",
                        text(
                            "YYYYMMDD: the date in its name, else of when it came in; <path>?version=<date> serves it.",
                        ),
                    ),
                    ("sha256", string()),
                    ("size", integer()),
                    ("added", text_int("When it came in, unix seconds.")),
                    (
                        "meta",
                        any(
                            "The entry's metadata (mtime, name, content_type, cache_control, meta: its own keys).",
                        ),
                    ),
                    ("current", text_bool("Whether it is the path's file now.")),
                ],
                &[
                    "seq", "path", "name", "date", "sha256", "size", "added", "meta", "current",
                ],
            ),
        ),
        (
            "Package",
            object(
                "A catalog row.",
                vec![
                    ("repo", string()),
                    ("format", string()),
                    ("path", string()),
                    ("name", string()),
                    ("version", string()),
                    (
                        "extra",
                        text("Format-specific (a deb's dist/component/arch)."),
                    ),
                    ("size", integer()),
                ],
                &["repo", "format", "path", "name", "version", "extra", "size"],
            ),
        ),
        (
            "Downloads",
            object(
                "Downloads over the last days (today included), in UTC days.",
                vec![
                    ("repo", string()),
                    ("days", integer()),
                    ("total", integer()),
                    (
                        "daily",
                        array(object(
                            "One day.",
                            vec![("day", text("YYYY-MM-DD")), ("n", integer())],
                            &["day", "n"],
                        )),
                    ),
                    (
                        "packages",
                        array(object(
                            "A package version, the most downloaded first (at most 100).",
                            vec![
                                ("name", string()),
                                ("version", string()),
                                ("n", integer()),
                                ("last", text("The last day it was downloaded, YYYY-MM-DD.")),
                            ],
                            &["name", "version", "n", "last"],
                        )),
                    ),
                ],
                &["repo", "days", "total", "daily", "packages"],
            ),
        ),
        (
            "RepoStatus",
            object(
                "A repository's state.",
                vec![
                    ("repo", string()),
                    ("format", string()),
                    ("kind", string()),
                    (
                        "visibility",
                        visibility(
                            "Who may read it, as enforced: a group's the least open of its own and every member it lists (one not there: private), as the repository's effective_visibility.",
                        ),
                    ),
                    (
                        "version",
                        json!({"type": ["object", "null"], "description": "The current version: seq, created, summary; null for none (and mirrors and groups).", "properties": {"seq": integer(), "created": integer(), "summary": string()}}),
                    ),
                    (
                        "packages",
                        json!({"type": ["integer", "null"], "description": "Packages of the current version by name, as the console counts them (one package in 22 files is 1); a mirror and a group: null (a group's are its members')."}),
                    ),
                    (
                        "files",
                        json!({"type": ["integer", "null"], "description": "Catalog rows of the current version (package files, files, tags); a mirror: the pool files its last good sync counted, null for none; a group: null."}),
                    ),
                    (
                        "members",
                        json!({"type": "integer", "description": "Groups only: how many repositories it lists."}),
                    ),
                    (
                        "downloads",
                        json!({"type": "integer", "description": "Downloads in the last 30 days."}),
                    ),
                    (
                        "sync",
                        json!({"type": ["object", "null"], "description": "Mirrors: the last sync (state, started, finished, summary: to a caller who may not write the mirror, only that it is shown to those who may sync it; retry_of: the sync the server stopped under that it runs again), or with none listed (pruned, or taken in from a dump) the last good one it serves (state ok, no start; state null: it serves nothing), when one last went well (last_ok), the next scheduled (next).", "properties": {"state": {"type": ["string", "null"]}, "started": {"type": ["integer", "null"]}, "finished": {"type": ["integer", "null"]}, "summary": {"type": ["string", "null"]}, "retry_of": {"type": ["integer", "null"]}, "last_ok": {"type": ["integer", "null"]}, "next": {"type": ["integer", "null"], "description": "Unix seconds."}}}),
                    ),
                    (
                        "offline",
                        json!({"type": "boolean", "description": "On a storage the server found offline (its directory without its mark), or, a group, listing a repository that is: it answers 503."}),
                    ),
                    (
                        "ok",
                        json!({"type": "boolean", "description": "A mirror whose last sync failed is not, nor a repository offline."}),
                    ),
                    (
                        "package",
                        json!({"type": "object", "description": "With ?package=: its latest version (the format's order), how many, downloads in 30 days; a group: no latest version and no count.", "properties": {"name": string(), "latest": {"type": ["string", "null"]}, "versions": {"type": ["integer", "null"]}, "downloads": integer()}}),
                    ),
                ],
                &[
                    "repo",
                    "format",
                    "kind",
                    "visibility",
                    "version",
                    "packages",
                    "files",
                    "downloads",
                    "sync",
                    "offline",
                    "ok",
                ],
            ),
        ),
        (
            "CachePaths",
            object(
                "Paths of a proxy's cache.",
                vec![("paths", array(string()))],
                &["paths"],
            ),
        ),
        (
            "Hook",
            object(
                "A check of uploads before publishing, which repositories pick by name (hooks_before): a command run on the server with no shell (argv), or an HTTP endpoint posted to (url, its requests signed with the secret as a json webhook's are). Either is given the upload as JSON ({event, repo, format, actor, files: [{path, name, version, sha256, size, read_path, url}]}, url a signed address of the file for an HTTP hook) and answers {result: pass, warn, quarantine or reject, message, findings, notes}; a command may answer by its exit code instead (0 pass, 1 reject).",
                vec![
                    ("name", text("Letters, digits, -, _ and ., at most 64.")),
                    (
                        "kind",
                        json!({"type": "string", "enum": ["command", "http"], "description": "Left out: the one argv or url says."}),
                    ),
                    (
                        "argv",
                        text_strings("A command's program and its arguments."),
                    ),
                    (
                        "url",
                        text("An HTTP hook's http(s) address, checked as a webhook's."),
                    ),
                    (
                        "secret",
                        text(
                            "Written only: an HTTP hook's signing key. Left out on a change: kept; empty: removed.",
                        ),
                    ),
                    ("has_secret", boolean()),
                    (
                        "timeout_secs",
                        text_int("How long it may take: 1 to 600 seconds, 60 unless given."),
                    ),
                    ("created", integer()),
                    (
                        "used_by",
                        text_strings(
                            "The repositories that run it: it is not removed while there are any.",
                        ),
                    ),
                ],
                &["name"],
            ),
        ),
        (
            "HookChange",
            object(
                "A change of a hook: what is left out stays. A command's argv, an HTTP hook's url and secret (empty: removed), either's timeout_secs.",
                vec![
                    ("argv", strings()),
                    ("url", string()),
                    ("secret", string()),
                    ("timeout_secs", integer()),
                ],
                &[],
            ),
        ),
        (
            "HookResult",
            object(
                "What a hook said of an upload, or why it said nothing (failed: it timed out, crashed or answered with something else; a repository's hooks_on_failure says what that counts as).",
                vec![
                    ("hook", string()),
                    (
                        "verdict",
                        json!({"type": "string", "enum": ["pass", "warn", "quarantine", "reject"]}),
                    ),
                    ("message", string()),
                    (
                        "output",
                        json!({"type": "string", "description": "What a command that answered by its exit code wrote (its last 2000 characters: stdout, else stderr), for admins; left out when empty."}),
                    ),
                    ("findings", array(sref("Finding"))),
                    ("notes", strings()),
                    ("failed", nullable("string", "Why it gave no verdict.")),
                ],
                &["hook", "verdict", "message", "findings", "notes", "failed"],
            ),
        ),
        (
            "Finding",
            object(
                "What a check found in a file: where, by which rule, the first characters of the value.",
                vec![
                    (
                        "path",
                        text("The file, each archive it was in before it, joined by !."),
                    ),
                    ("line", integer()),
                    ("rule", string()),
                    ("preview", string()),
                    ("hook", text("Of a held change: the hook that found it.")),
                ],
                &[],
            ),
        ),
        (
            "HeldChange",
            object(
                "An upload held for review: what it brings, who uploaded it, what its checks said and found, the files it puts. It goes when it expires unless released.",
                vec![
                    ("id", integer()),
                    ("summary", string()),
                    (
                        "items",
                        array(object(
                            "",
                            vec![("name", string()), ("version", string())],
                            &["name", "version"],
                        )),
                    ),
                    (
                        "actor",
                        text("Who uploaded it: the version it makes is theirs."),
                    ),
                    (
                        "origin",
                        any(
                            "Where it came from, as the version it makes will say ({kind: upload}).",
                        ),
                    ),
                    (
                        "via",
                        nullable(
                            "string",
                            "The group it was written through, whose guard its release passes again; none: written to this repository.",
                        ),
                    ),
                    (
                        "base",
                        nullable("integer", "The version it was checked against."),
                    ),
                    (
                        "verdict",
                        json!({"type": "string", "enum": ["pass", "warn", "quarantine", "reject"]}),
                    ),
                    ("message", text("Why it was held.")),
                    ("verdicts", array(sref("HookResult"))),
                    ("findings", array(sref("Finding"))),
                    (
                        "files",
                        array(object(
                            "A path it changes: a file it puts (sha256, size), a link (link), or removed.",
                            vec![
                                ("path", string()),
                                ("sha256", string()),
                                ("size", integer()),
                                ("link", string()),
                                ("removed", boolean()),
                            ],
                            &["path"],
                        )),
                    ),
                    ("created", integer()),
                    (
                        "expires",
                        nullable("integer", "When it goes unless released."),
                    ),
                ],
                &[
                    "id", "summary", "items", "actor", "verdict", "message", "verdicts",
                    "findings", "files", "created", "expires",
                ],
            ),
        ),
        ("Settings", settings_schema()),
        (
            "Uploaded",
            object(
                "",
                vec![
                    ("summary", string()),
                    (
                        "version",
                        nullable("integer", "The new version; null: nothing changed."),
                    ),
                    (
                        "warnings",
                        json!({"type": "array", "items": string(), "description": "The links it leaves pointing at nothing; a deb package's dependencies it leaves unmet (deps_check)."}),
                    ),
                    (
                        "held",
                        text_int(
                            "Held for review (the answer is then 202): the held change's id (GET /api/v1/repos/{repo}/held/{id}).",
                        ),
                    ),
                    (
                        "message",
                        text(
                            "Held for review: \"held for review: <why>; id <n>; <console path>\".",
                        ),
                    ),
                ],
                &["summary", "version", "warnings"],
            ),
        ),
        (
            "Republished",
            object(
                "",
                vec![(
                    "version",
                    nullable("integer", "The new version; null: none made."),
                )],
                &["version"],
            ),
        ),
        (
            "User",
            object(
                "",
                vec![
                    ("name", string()),
                    ("admin", boolean()),
                    ("disabled", boolean()),
                    ("created", integer()),
                ],
                &["name", "admin", "disabled", "created"],
            ),
        ),
        (
            "UserChanged",
            object(
                "",
                vec![
                    ("name", string()),
                    ("admin", boolean()),
                    ("disabled", boolean()),
                    ("created", integer()),
                    (
                        "tokens_deleted",
                        text_int(
                            "How many of the user's tokens the change deleted: all of them with a new password (unless keep_tokens); made a server admin, those of role admin that name no repository.",
                        ),
                    ),
                    (
                        "identities_unlinked",
                        text_int(
                            "How many linked accounts the change unlinked: let back in (disabled false), a user loses those kept while it was locked out.",
                        ),
                    ),
                    // Lane p (P10e).
                    (
                        "no_way_in",
                        text_bool(
                            "The user may sign in but has no way to: no password, and no account linked at an enabled sign-in integration (as one who had none is once let back in). A warning, not a refusal: give it a password (password), then it links its accounts again.",
                        ),
                    ),
                ],
                &[
                    "name",
                    "admin",
                    "disabled",
                    "created",
                    "tokens_deleted",
                    "identities_unlinked",
                    "no_way_in",
                ],
            ),
        ),
        (
            "Me",
            object(
                "",
                vec![
                    // Lane s (P11a): none for a repository's token, or a
                    // trust rule's of no user.
                    ("user", or_null(sref("User"))),
                    ("token", text_bool("Authenticated with a token.")),
                    // Lane c (P10b).
                    (
                        "expires",
                        nullable(
                            "integer",
                            "When the token sent stops working (Unix time); null: never, or no token. Within 7 days of it (of a token made to last longer), every answer to that token has a pkgpod-token-ends header saying when, which the CLI warns of.",
                        ),
                    ),
                    // Lane s (P11a): what the request was made with.
                    (
                        "kind",
                        json!({"type": "string", "enum": ["session", "password", "user", "login", "trust", "host", "repo", "publisher"], "description": "What the request was made with: a console session, a password, or a token: a user's (token create), a login's (pkgpod login), one a trust rule gave a CI job for its user (trust), a host's (of a master token), a repository's (repo), a trust rule's of no user (publisher, trust:<rule>)."}),
                    ),
                    (
                        "id",
                        nullable(
                            "integer",
                            "The token's id (DELETE /api/v1/tokens/{id}); null for a session, a password or a publisher token.",
                        ),
                    ),
                    (
                        "name",
                        nullable(
                            "string",
                            "The token's name; null for a session, a password or a publisher token.",
                        ),
                    ),
                    (
                        "rule",
                        nullable(
                            "string",
                            "The trust rule that gave the token (trust, publisher).",
                        ),
                    ),
                    (
                        "repo",
                        nullable("string", "The repository a repository's token reads."),
                    ),
                    (
                        "role",
                        json!({"anyOf": [sref("Role"), {"type": "null"}], "description": "The most the token may do, whatever its user may; null: no token, the user's rights alone."}),
                    ),
                    (
                        "repos",
                        text_strings(
                            "The repositories the token is limited to, each repo or repo:prefix/ (it writes only under that path); none: no limit (a publisher token: its rule's).",
                        ),
                    ),
                    (
                        "destroy",
                        nullable(
                            "boolean",
                            "Whether the token may do what cannot be undone, as its user may; null: no token.",
                        ),
                    ),
                ],
                &[
                    "user", "token", "expires", "kind", "id", "name", "rule", "repo", "role",
                    "repos", "destroy",
                ],
            ),
        ),
        (
            "Team",
            object(
                "",
                vec![
                    ("name", string()),
                    (
                        "members",
                        text_strings("Its members, its admins among them."),
                    ),
                    (
                        "admins",
                        text_strings(
                            "Those of its members who manage its members and their roles.",
                        ),
                    ),
                ],
                &["name", "members", "admins"],
            ),
        ),
        (
            "TeamDetail",
            object(
                "A team and what it reaches.",
                vec![
                    ("name", string()),
                    (
                        "members",
                        text_strings("Its members, its admins among them."),
                    ),
                    ("admins", text_strings("Its admins.")),
                    (
                        "grants",
                        array(object(
                            "A role the team has on a repository (* for all), given by its admins.",
                            vec![("repo", string()), ("role", sref("Role"))],
                            &["repo", "role"],
                        )),
                    ),
                ],
                &["name", "members", "admins", "grants"],
            ),
        ),
        (
            "Grant",
            object(
                "",
                vec![
                    ("repo", text("Repository; * for all.")),
                    ("subject", text("user:<name> or team:<name>.")),
                    ("role", sref("Role")),
                    // Lane d (P10b).
                    (
                        "destroy",
                        text_bool(
                            "Of an admin grant: it may do what cannot be undone (delete the repository, a file's version, keep fewer versions).",
                        ),
                    ),
                ],
                &["repo", "subject", "role"],
            ),
        ),
        (
            "Token",
            object(
                "A token's description (never its secret).",
                vec![
                    ("id", integer()),
                    ("user", string()),
                    ("name", string()),
                    (
                        "kind",
                        json!({"type": "string", "enum": ["user", "login", "trust", "repo", "master", "host"], "description": "How it was made: user (token create), login (pkgpod login: login true, or POST /api/v1/login), trust (a trust rule's, for a CI's OIDC token), repo (a repository's, which no person holds), master (one that makes host tokens), host (one a master token made for a host)."}),
                    ),
                    (
                        "repos",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Repositories it may be used for, each whole (repo) or by path prefixes (repo:prefix/: it reads the repository and writes a files repository only under the prefix); empty: all the user's."}),
                    ),
                    (
                        "role",
                        json!({"$ref": "#/components/schemas/Role", "description": "The most it may do on a repository: the least of it and its user's role there; only a server admin's of role admin naming no repository acts as a server admin."}),
                    ),
                    ("expires", nullable("integer", "Unix time; null: never.")),
                    ("created", integer()),
                    ("used", nullable("integer", "Last use.")),
                    // Lane c (P10b): destroy, where it was last used,
                    // a master's hosts.
                    (
                        "destroy",
                        text_bool(
                            "It may do what cannot be undone (delete a repository, a file's version, keep fewer versions), as its user may; only a token made by token create or pkgpod login with destroy.",
                        ),
                    ),
                    (
                        "used_addr",
                        nullable(
                            "string",
                            "The client address of its last use, as login locks count it (null where the server did not know it: trusted_proxies unset).",
                        ),
                    ),
                    ("host", text("A host token's host.")),
                    (
                        "hosts",
                        json!({"type": "array", "items": {"$ref": "#/components/schemas/Token"}, "description": "A master token's host tokens, by host, each with its last use and address."}),
                    ),
                ],
                &[
                    "id",
                    "user",
                    "name",
                    "kind",
                    "repos",
                    "role",
                    "expires",
                    "created",
                    "used",
                    "destroy",
                    "used_addr",
                ],
            ),
        ),
        (
            "TrustRule",
            object(
                "Trusted publishing: a CI job whose OIDC token carries these claims gets a short-lived token of user for repos.",
                vec![
                    ("name", string()),
                    (
                        "issuer",
                        text(
                            "The OIDC issuer (default: GitHub Actions', https://token.actions.githubusercontent.com).",
                        ),
                    ),
                    (
                        "audience",
                        text(
                            "The audience the token must be made for. Left out: the rule's own (a rule changed), else the server's console_url as it is when the rule is made (none set: refused, field audience); kept as it was when console_url changes.",
                        ),
                    ),
                    (
                        "claims",
                        json!({"type": "object", "additionalProperties": {"type": "string"}, "description": "Claim -> pattern (* matches any run of characters); all must match. A GitHub rule without repository_id or repository_owner_id takes them from the first token it accepts (audit row trust pin): a token of other ids is refused from then on; saved again without them, the next pins it again."}),
                    ),
                    (
                        "user",
                        text(
                            "The pkgpod user whose token is given; empty: none, a publisher token that writes (or reads) the rule's repositories only, as trust:<rule>. Rules with a user, or of another issuer than GitHub's, are server admins'; a repository's admins make rules without one for repositories they admin.",
                        ),
                    ),
                    (
                        "repos",
                        json!({"type": "array", "items": string(), "description": "The repositories its tokens are for; to a caller not a server admin, those they may read."}),
                    ),
                    (
                        "hidden",
                        json!({"type": "object", "description": "In a reply: how many repositories repos leaves out, as the caller may not read them (none to a server admin).", "properties": {"repos": integer()}}),
                    ),
                    ("write", boolean()),
                    (
                        "minutes",
                        json!({"type": "integer", "description": "How long a token lasts, 1 to 60 (default 15)."}),
                    ),
                    ("created", integer()),
                    (
                        "used",
                        nullable("integer", "When a token was last given by it."),
                    ),
                ],
                &["name", "claims", "repos"],
            ),
        ),
        (
            "Logs",
            object(
                "Recent events of the server.",
                vec![
                    (
                        "started",
                        text_int(
                            "When it started keeping them (milliseconds since 1970): a follower that sees it change missed a restart.",
                        ),
                    ),
                    (
                        "oldest",
                        text_int(
                            "The oldest event still kept (0: none); older ones are only in the journal.",
                        ),
                    ),
                    (
                        "entries",
                        array(object(
                            "",
                            vec![
                                ("id", text_int("Rising: follow with after=.")),
                                ("time", text_int("Milliseconds since 1970.")),
                                (
                                    "level",
                                    json!({"type": "string", "enum": ["error", "warn", "info", "debug", "trace"]}),
                                ),
                                ("message", string()),
                            ],
                            &["id", "time", "level", "message"],
                        )),
                    ),
                ],
                &["started", "oldest", "entries"],
            ),
        ),
        (
            "Schedules",
            object(
                "The mirrors' schedules (cron, in the server's time zone) and the syncs they start in the next day.",
                vec![
                    ("paused", boolean()),
                    ("time_zone", string()),
                    ("now", integer()),
                    ("syncs_per_storage", integer()),
                    ("mirrors", array(sref("ScheduleRow"))),
                    ("planned", array(sref("PlannedSync"))),
                ],
                &[
                    "paused",
                    "time_zone",
                    "now",
                    "syncs_per_storage",
                    "mirrors",
                    "planned",
                ],
            ),
        ),
        (
            "ScheduleRow",
            object(
                "A mirror the caller may read.",
                vec![
                    ("repo", string()),
                    ("format", string()),
                    ("storage", string()),
                    (
                        "schedule",
                        text("Its schedule setting; empty: syncs only when asked."),
                    ),
                    (
                        "error",
                        nullable("string", "What is wrong with the schedule."),
                    ),
                    (
                        "next",
                        nullable(
                            "integer",
                            "The next scheduled sync; none when the schedule is empty, wrong or paused.",
                        ),
                    ),
                    (
                        "running",
                        nullable("integer", "The sync job running or waiting now."),
                    ),
                    (
                        "last",
                        or_null(object(
                            "The last sync.",
                            vec![
                                ("job", integer()),
                                ("state", string()),
                                ("created", integer()),
                                ("started", nullable("integer", "")),
                                ("finished", nullable("integer", "")),
                                ("summary", text("As the job's (Job).")),
                            ],
                            &["job", "state", "created", "started", "finished", "summary"],
                        )),
                    ),
                    (
                        "synced",
                        nullable(
                            "integer",
                            "When the last good sync ended, as what it serves says (its jobs are pruned, and a dump has none); none where it serves nothing.",
                        ),
                    ),
                    (
                        "took",
                        nullable("integer", "Seconds the last good sync took."),
                    ),
                    (
                        "can_edit",
                        json!({"type": "boolean", "description": "The caller may change the schedule (repository admin)."}),
                    ),
                    (
                        "can_sync",
                        json!({"type": "boolean", "description": "The caller may start a sync (writer)."}),
                    ),
                ],
                &[
                    "repo", "format", "storage", "schedule", "error", "next", "running", "last",
                    "synced", "took", "can_edit", "can_sync",
                ],
            ),
        ),
        (
            "PlannedSync",
            object(
                "A sync a schedule starts.",
                vec![
                    ("at", integer()),
                    ("repo", string()),
                    ("storage", string()),
                    (
                        "until",
                        nullable(
                            "integer",
                            "When it ends, if it takes as long as the last good sync.",
                        ),
                    ),
                    (
                        "meets",
                        json!({"type": ["string", "null"], "enum": ["slot", "busy", null], "description": "slot: the storage's syncs are all taken, it waits; busy: the mirror's sync before still runs, it is skipped."}),
                    ),
                ],
                &["at", "repo", "storage", "until", "meets"],
            ),
        ),
        (
            "HostPage",
            object(
                "A host's front page.",
                vec![
                    ("host", string()),
                    ("title", text("Empty: the host's name.")),
                    ("header", text("Markdown above the repositories.")),
                    ("footer", text("Markdown below them.")),
                    ("updated", integer()),
                    ("actor", string()),
                ],
                &["host", "title", "header", "footer", "updated", "actor"],
            ),
        ),
        (
            "HostPageSet",
            object(
                "",
                vec![
                    ("title", string()),
                    ("header", string()),
                    ("footer", string()),
                ],
                &[],
            ),
        ),
        (
            "Host",
            object(
                "",
                vec![
                    ("host", string()),
                    ("url", text("Its root, as an address names it.")),
                    ("repos", strings()),
                    (
                        "root_repo",
                        nullable(
                            "string",
                            "The repository that has the host's root: it answers there, not the page.",
                        ),
                    ),
                    ("page", or_null(sref("HostPage"))),
                ],
                &["host", "url", "repos", "root_repo", "page"],
            ),
        ),
        (
            "Webhook",
            object(
                "An outgoing webhook: these events, of these repositories (none: all), sent to url.",
                vec![
                    ("name", string()),
                    ("url", string()),
                    (
                        "kind",
                        json!({"type": "string", "enum": ["json", "github", "slack", "template"], "description": "json: the event, signed with the secret (X-Pkgpod-Signature-256: sha256= and the HMAC-SHA256 of \"<X-Pkgpod-Timestamp>.<body>\"); github: a repository_dispatch (url .../repos/<owner>/<name>/dispatches, secret a token); slack: a line of text; template: the hook's template filled in, as its content_type (signed as json is, with a secret)."}),
                    ),
                    (
                        "secret",
                        text(
                            "Written only: json's signing key, github's token. Left out on a change: kept; empty: removed.",
                        ),
                    ),
                    ("has_secret", boolean()),
                    (
                        "template",
                        text(
                            "Kind template: the body sent, with {{event}}, {{repo}}, {{version}}, {{summary}}, {{actor}}, {{time}} (RFC 3339) and {{url}} (the repository's console page, where console_url is set) filled in, JSON-escaped where content_type is JSON; another {{name}} is refused. At most 16 KiB. Empty for the other kinds.",
                        ),
                    ),
                    (
                        "content_type",
                        text(
                            "Kind template: the Content-Type the body is sent as; left out: application/json. Empty for the other kinds.",
                        ),
                    ),
                    (
                        "events",
                        json!({"type": "array", "items": {"type": "string", "enum": ["version", "label", "job", "job-failed", "upstream", "server", "mirror-lag", "unlabel", "delete", "held", "released", "rejected", "state", "redacted", "unredacted", "token", "quota"]}, "description": "version: a new version (detached true for a hotfix's, which is not the current one). label: a label set, and a rolling label that followed a new version (rolling true). unlabel: a label taken off. delete: a repository deleted. held, released, rejected: a change held for review (id), released as a version, or rejected (reason; actor pkgpod when it expired). state: a package version (name, version) hidden, quarantined or available again (state, reason). redacted, unredacted: a file (sha256, path). upstream: a proxy's source (its upstream or a fallback) that its fallbacks rule began to rest (state failing; once an hour at most for each proxy), or that answers again after (recovered); the event names the repository and the origin. server: the server's own alerts, of no repository (subject disk: state warn, refuse or clear, of what is on the filesystem; scrub: problems; gc: failed), each change at once and the same state again once a UTC day at most; a webhook of some repositories cannot take it (400, field repos). mirror-lag: a deb mirror with a schedule whose upstream has been ahead of it for its lag_alert_hours (state behind, with behind and limit in seconds), and once it caught up after (caught-up). token: a user's token (made by token create, pkgpod login, a master) ending 14, 7 and 1 days from now, each told once (id, user, name, kind, expires, days); of no repository, as server. quota: a hosted repository's quota crossed, once each way: state warn (90% of it or more), over (past it) or under (back below 90%), with bytes, quota and refuse."}),
                    ),
                    ("repos", strings()),
                    ("active", boolean()),
                    ("created", integer()),
                    (
                        "last",
                        or_null(any("The last delivery: state, status, time, event.")),
                    ),
                ],
                &["name", "url", "events"],
            ),
        ),
        (
            "Delivery",
            object(
                "",
                vec![
                    ("id", integer()),
                    ("event", string()),
                    (
                        "state",
                        json!({"type": "string", "enum": ["pending", "ok", "failed"]}),
                    ),
                    ("attempts", integer()),
                    ("status", nullable("integer", "The receiver's HTTP status.")),
                    ("error", string()),
                    ("created", integer()),
                    (
                        "next_try",
                        nullable("integer", "When it is tried again (pending)."),
                    ),
                    ("done", nullable("integer", "")),
                    (
                        "payload",
                        any("What was sent (for github, the client_payload)."),
                    ),
                ],
                &[
                    "id", "event", "state", "attempts", "status", "error", "created", "next_try",
                    "done", "payload",
                ],
            ),
        ),
        (
            "Cli",
            object(
                "",
                vec![
                    ("version", string()),
                    (
                        "platform",
                        text("os-arch, as uname -s and -m name them (linux-x86_64)."),
                    ),
                    (
                        "sha256",
                        nullable(
                            "string",
                            "Of the command for the server's own platform; null when it cannot be read.",
                        ),
                    ),
                    ("size", nullable("integer", "")),
                    (
                        "url",
                        text("The command for the server's own platform (GET /cli/pkgpod)."),
                    ),
                    (
                        "install",
                        text(
                            "A command that installs the one for its machine (GET /cli/install.sh, piped to sh).",
                        ),
                    ),
                    (
                        "builds",
                        array(object(
                            "The command for a platform: Linux on x86_64 and aarch64, as the server's package carries them, and the server's own platform, where its own binary is the command when there is none.",
                            vec![
                                ("platform", text("linux-x86_64, linux-aarch64.")),
                                ("sha256", string()),
                                ("size", integer()),
                                (
                                    "url",
                                    text(
                                        "GET /cli/pkgpod-<platform> (GET /cli/pkgpod for a server's own platform of no other).",
                                    ),
                                ),
                                (
                                    "client",
                                    text_bool(
                                        "A client build (built without the server); false: the server's own binary.",
                                    ),
                                ),
                            ],
                            &["platform", "sha256", "size", "url", "client"],
                        )),
                    ),
                ],
                &[
                    "version", "platform", "sha256", "size", "url", "install", "builds",
                ],
            ),
        ),
        (
            "OidcExchange",
            object(
                "",
                vec![
                    ("token", text("The CI's OIDC token (a JWT).")),
                    (
                        "rule",
                        nullable("string", "The rule to use when several match."),
                    ),
                ],
                &["token"],
            ),
        ),
        (
            "OidcToken",
            object(
                "",
                vec![
                    (
                        "token",
                        text("A pkgpod token, as a bearer or Basic password."),
                    ),
                    ("expires", integer()),
                    (
                        "user",
                        nullable(
                            "string",
                            "Whose rights the token has; null: a publisher token (trust:<rule>).",
                        ),
                    ),
                    ("repos", strings()),
                    ("write", boolean()),
                    ("rule", string()),
                ],
                &["token", "expires", "user", "repos", "write", "rule"],
            ),
        ),
        (
            "TokenCreated",
            object(
                "",
                vec![
                    ("token", text("The secret, shown only now.")),
                    ("info", sref("Token")),
                ],
                &["token", "info"],
            ),
        ),
        (
            "Listener",
            object(
                "A serving listener.",
                vec![
                    ("name", string()),
                    ("addr", text("host:port")),
                    (
                        "cert",
                        text("PEM certificate chain file; empty: plain HTTP."),
                    ),
                    ("key", text("PEM key file.")),
                    ("enabled", boolean()),
                    (
                        "running",
                        json!({"type": "boolean", "description": "It listens on its address."}),
                    ),
                    (
                        "starting",
                        json!({"type": "boolean", "description": "Started, but its address is not free yet (it tries for a few seconds)."}),
                    ),
                    (
                        "error",
                        nullable("string", "Why it is not running, if it failed."),
                    ),
                ],
                &[
                    "name", "addr", "cert", "key", "enabled", "running", "starting", "error",
                ],
            ),
        ),
        (
            "Key",
            object(
                "A signing key (OpenPGP, kept by pkgpod).",
                vec![
                    ("name", string()),
                    ("fingerprint", string()),
                    ("uid", text("Its first user id.")),
                    ("default", boolean()),
                    // Its secret key file is not there: to be imported again.
                    ("missing", boolean()),
                    (
                        "rotation",
                        or_null(object(
                            "Its rotation to another key (pkgpod key rotate): until ends both sign its deb repositories' Release files, after it the other alone, in its place.",
                            vec![
                                ("to", text("The key that signs in its place at the end.")),
                                ("ends", text_int("When it ends (Unix seconds).")),
                            ],
                            &["to", "ends"],
                        )),
                    ),
                ],
                &[
                    "name",
                    "fingerprint",
                    "uid",
                    "default",
                    "missing",
                    "rotation",
                ],
            ),
        ),
        (
            "Storage",
            object(
                "",
                vec![
                    ("name", string()),
                    ("path", string()),
                    (
                        "id",
                        text("Its own, kept in the mark (.pkgpod-storage) in its directory."),
                    ),
                    (
                        "offline",
                        nullable(
                            "string",
                            "Why it is offline (its directory did not hold its mark as the server started); null: online.",
                        ),
                    ),
                    (
                        "used",
                        json!({"type": ["integer", "null"], "minimum": 0, "maximum": 100,
                               "description": "The percent of its filesystem used (1 - f_bavail/f_blocks, rounded down), as the server last read it: every 30 seconds, at once after a 507 and when the disk settings or the storages change. Null: not read (offline, its directory not readable)."}),
                    ),
                    (
                        "free",
                        nullable(
                            "integer",
                            "The bytes free there to the server, as last read.",
                        ),
                    ),
                    (
                        "state",
                        json!({"type": ["string", "null"], "enum": ["ok", "warn", "refuse", null],
                               "description": "How full that is: warn at or past disk_warn_percent, refuse at or past disk_refuse_percent (0 turns either off)."}),
                    ),
                ],
                &["name", "path", "id", "offline", "used", "free", "state"],
            ),
        ),
        (
            "GcReport",
            object(
                "What garbage collection removed (or would, with dry_run).",
                vec![
                    ("versions", integer()),
                    ("objects", integer()),
                    ("blobs", integer()),
                    ("bytes", integer()),
                    ("dry_run", boolean()),
                ],
                &["versions", "objects", "blobs", "bytes", "dry_run"],
            ),
        ),
        (
            "AuditEntry",
            object(
                "",
                vec![
                    (
                        "id",
                        text_int("The row's id: before= this asks for the older rows."),
                    ),
                    ("time", integer()),
                    ("actor", string()),
                    ("action", string()),
                    (
                        "kind",
                        json!({"type": "string", "enum": crate::auth::AUDIT_KINDS,
                               "description": "What target names: a repository, a user, a team, a host's page, a webhook, a server hook, a share link, a trust rule, a listener, a key, a storage, or the server (target empty)."}),
                    ),
                    ("target", text("What it was done to, by its name then.")),
                    (
                        "repo",
                        nullable(
                            "string",
                            "The repository it was done to, by its name now; null for a row of something else, or of a repository deleted since (target names it, as one made again under its name is another).",
                        ),
                    ),
                    ("detail", string()),
                    (
                        "addr",
                        nullable(
                            "string",
                            "Lane s (P11a): the client address of the request that wrote it, as failed logins are counted by it (none without trusted_proxies; an IPv6 one by its /64); null for a job's or a scheduled run's row, and a failed login's. To server admins alone (GET /api/v1/audit).",
                        ),
                    ),
                ],
                &[
                    "id", "time", "actor", "action", "kind", "target", "repo", "detail",
                ],
            ),
        ),
        (
            "Job",
            object(
                "A background job (sync, import, republish).",
                vec![
                    ("id", integer()),
                    ("repo", string()),
                    (
                        "kind",
                        text(
                            "sync, import, republish or scan; check or backup for a job of the server's own, whose repo is \"\".",
                        ),
                    ),
                    (
                        "state",
                        json!({"type": "string", "enum": ["queued", "running", "ok", "failed", "cancelled", "stopped"]}),
                    ),
                    (
                        "actor",
                        text(
                            "Who started it; empty to an anonymous caller (logged-in readers only).",
                        ),
                    ),
                    (
                        "retry_of",
                        nullable(
                            "integer",
                            "The job the server stopped under that this one runs again.",
                        ),
                    ),
                    ("created", integer()),
                    ("started", nullable("integer", "")),
                    ("finished", nullable("integer", "")),
                    (
                        "summary",
                        text(
                            "What it did, or why it failed. A sync's can name the mirror's source: to a caller who may not write the mirror, it says only that it is shown to those who may sync it. Another job's to an anonymous caller says only that it is shown to logged-in readers.",
                        ),
                    ),
                    (
                        "report",
                        any(
                            "What the job reports; null: nothing, a sync's to a caller who may not write the mirror, or another job's to an anonymous caller.",
                        ),
                    ),
                ],
                &[
                    "id", "repo", "kind", "state", "actor", "retry_of", "created", "started",
                    "finished", "summary", "report",
                ],
            ),
        ),
        (
            "JobDetail",
            json!({"allOf": [
                sref("Job"),
                object(
                    "",
                    vec![
                        ("log", text("Whole lines of the job's log, at most 256 KiB: from log_from on, or its end; none of a sync's to a caller who may not write the mirror, nor of another job's to an anonymous caller.")),
                        ("log_from", text_int("Where in the log (bytes) the text starts.")),
                        ("log_next", text_int("Where it ends: the next part's from.")),
                        ("log_size", text_int("The log's size in bytes.")),
                    ],
                    &["log", "log_from", "log_next", "log_size"],
                ),
            ]}),
        ),
        (
            "JobStarted",
            object("", vec![("job", text_int("The job's id."))], &["job"]),
        ),
        // Request bodies.
        (
            "RepoCreate",
            object(
                "",
                vec![
                    ("name", text("Left out with a preset: the preset's name.")),
                    (
                        "format",
                        text(
                            "A format's id (GET /api/v1/formats); left out with a preset: the preset's.",
                        ),
                    ),
                    ("kind", {
                        let mut k = sref("Kind");
                        k["default"] = json!("hosted");
                        k["description"] = json!("Left out: the preset's, else hosted.");
                        k
                    }),
                    // Lane s (P11a).
                    (
                        "preset",
                        text(
                            "A preset's name (GET /api/v1/presets): its settings, under the settings given (those win); a format or kind given that is not the preset's is refused.",
                        ),
                    ),
                    ("storage", nullable("string", "Storage name; null: main.")),
                    ("settings", {
                        let mut s = nullable(
                            "object",
                            "Settings (GET /api/v1/formats); missing ones take their defaults.",
                        );
                        s["properties"] = json!({"visibility": visibility("Who may read it without a grant (default: private); a group no more open than any member it lists."), "members": members(true)});
                        s
                    }),
                ],
                &[],
            ),
        ),
        (
            "RepoPatch",
            object(
                "",
                vec![
                    (
                        "settings",
                        json!({"type": "object", "description": "Settings to change; others stay (default: none).", "properties": {"visibility": visibility("Who may read it without a grant; a group no more open than any member it lists."), "members": members(true)}}),
                    ),
                    (
                        "trust_address",
                        json!({"type": "boolean", "description": "Server admins: true trusts the address it fetches from (a mirror's source, a proxy's upstream) as it is, whoever set it; false takes that trust back. Left out, an address changed is trusted as who changed it is, and one sent back as it is keeps its trust."}),
                    ),
                    (
                        "release",
                        json!({"type": "boolean", "default": false, "description": "A group's admins: the group keeps none of the names the members this change takes out held (else it holds them, as they did)."}),
                    ),
                    // Lane s (P11a): lists changed whole, from what they
                    // were read as.
                    (
                        "expect_members",
                        text_strings(
                            "Of a group: its members as the client read them (as it is shown them) before it changed the list; when the stored list is another, nothing is changed and the answer is 409 with field expect_members and the list as it is now (current).",
                        ),
                    ),
                    (
                        "expect_reserve",
                        text_strings(
                            "As expect_members, of the names the group reserves (its admins').",
                        ),
                    ),
                    (
                        "expect_block",
                        text_strings(
                            "As expect_members, of the names the group blocks (its admins').",
                        ),
                    ),
                    (
                        "expect_release",
                        text_strings(
                            "As expect_members, of the names the group releases (its admins').",
                        ),
                    ),
                ],
                &[],
            ),
        ),
        (
            "Remove",
            object(
                "",
                vec![(
                    "paths",
                    json!({"type": "array", "items": {"type": "string"}, "description": "Paths of the state tree; directories with all below."}),
                )],
                &["paths"],
            ),
        ),
        (
            "Rollback",
            object(
                "",
                vec![("version", text("Number or label, as a string."))],
                &["version"],
            ),
        ),
        (
            "Promote",
            object(
                "From a versioned repository: paths (and version). From a mirror: dist and packages, with the other mirror fields.",
                vec![
                    ("from", text("The source repository.")),
                    (
                        "version",
                        nullable(
                            "string",
                            "Versioned source: number or label; null: current.",
                        ),
                    ),
                    (
                        "paths",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Versioned source: paths of its state tree."}),
                    ),
                    ("dist", text("Mirror source: its dist.")),
                    (
                        "components",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Mirror source; empty: all the dist's."}),
                    ),
                    (
                        "architectures",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Mirror source; empty: all the dist's."}),
                    ),
                    (
                        "packages",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Mirror source: name or name=version; names may be globs."}),
                    ),
                    (
                        "into",
                        nullable(
                            "string",
                            "Mirror source: the target's dist; null: the mirror's.",
                        ),
                    ),
                    (
                        "component",
                        nullable(
                            "string",
                            "Mirror source: the target's component; null: the package's.",
                        ),
                    ),
                    ("replace", boolean()),
                ],
                &["from"],
            ),
        ),
        (
            "LabelCreate",
            object(
                "",
                vec![
                    ("name", string()),
                    (
                        "version",
                        nullable("string", "Number or label; null: the current version."),
                    ),
                    ("note", string()),
                    ("force", text_bool("Move an existing label.")),
                    (
                        "rolling",
                        text_bool(
                            "Follow the current version at each commit (it names the current one); a label set without it is pinned.",
                        ),
                    ),
                ],
                &["name"],
            ),
        ),
        (
            "Label",
            object(
                "A label: a name for a version, served at its own address.",
                vec![
                    ("name", string()),
                    ("version", text_int("The number of the version it names.")),
                    ("note", string()),
                    ("created", integer()),
                    (
                        "protected",
                        text_bool(
                            "Neither moved nor removed by hand until a repository admin unprotects it (a rolling one still follows).",
                        ),
                    ),
                    (
                        "kind",
                        json!({"type": "string", "enum": ["pinned", "rolling"], "description": "pinned stays on its version; rolling follows the current one at each commit, until moved by hand."}),
                    ),
                ],
                &["name", "version", "note", "created", "protected", "kind"],
            ),
        ),
        (
            "LabelPatch",
            object(
                "",
                vec![(
                    "protected",
                    text_bool("Protect the label (true) or unprotect it (false)."),
                )],
                &["protected"],
            ),
        ),
        (
            "GrantSet",
            object(
                "",
                vec![
                    ("subject", text("user:<name> or team:<name>.")),
                    ("role", sref("Role")),
                    // Lane d (P10b).
                    (
                        "destroy",
                        text_bool(
                            "Of an admin grant (default true): false gives it all but what cannot be undone. One who may not destroy there gives an admin grant without it (true then refused, 403 destroy_required).",
                        ),
                    ),
                ],
                &["subject", "role"],
            ),
        ),
        (
            "UpstreamSecret",
            object(
                "A proxy's upstream secret (never its value).",
                vec![
                    ("origin", text("scheme://host[:port] it is sent to.")),
                    (
                        "kind",
                        json!({"type": "string", "enum": ["basic", "bearer"]}),
                    ),
                    ("actor", text("Who set it.")),
                    ("updated", integer()),
                    (
                        "used",
                        json!({"type": "boolean", "description": "Whether the upstream is at that origin now."}),
                    ),
                ],
                &["origin", "kind", "actor", "updated", "used"],
            ),
        ),
        (
            "UpstreamSecretSet",
            object(
                "",
                vec![
                    (
                        "kind",
                        json!({"type": "string", "enum": ["basic", "bearer"]}),
                    ),
                    ("user", nullable("string", "Basic's user.")),
                    (
                        "secret",
                        text("Basic's password, or the token; never shown again."),
                    ),
                    (
                        "origin",
                        nullable(
                            "string",
                            "An address whose origin it is for; null: the upstream's.",
                        ),
                    ),
                ],
                &["kind", "secret"],
            ),
        ),
        (
            "PasswordChange",
            object(
                "",
                vec![
                    (
                        "old",
                        text(
                            "The current password; left out by one who has none (who signs in elsewhere), from a console session.",
                        ),
                    ),
                    ("new", string()),
                    (
                        "revoke_tokens",
                        json!({"type": "boolean", "description": "Delete every token of the user too; left out: they are kept."}),
                    ),
                    // Lane p (P10e).
                    (
                        "code",
                        text(
                            "One who has no password and signs in in two steps, setting a first one: a code from the authenticator app, or a recovery code (or key).",
                        ),
                    ),
                    ("key", sref("KeyAssertion")),
                ],
                &["new"],
            ),
        ),
        (
            "Login",
            object(
                "",
                vec![
                    ("user", string()),
                    ("password", string()),
                    (
                        "code",
                        nullable(
                            "string",
                            "The second step: the code from the user's authenticator app, or one of its recovery codes (each works once); asked of a user who signs in in two steps.",
                        ),
                    ),
                    (
                        "name",
                        nullable("string", "The token's name; left out: cli."),
                    ),
                    (
                        "admin",
                        json!({"type": "boolean", "description": "A token of role admin (it does no more than the user may); left out: write."}),
                    ),
                    // Lane c (P10b).
                    (
                        "destroy",
                        json!({"type": "boolean", "description": "A token that may do what cannot be undone, as the user may, for 1 day (left out: not, for 90 days)."}),
                    ),
                ],
                &["user", "password"],
            ),
        ),
        (
            "UserCreate",
            object(
                "",
                vec![
                    ("name", string()),
                    ("password", string()),
                    ("admin", boolean()),
                ],
                &["name", "password"],
            ),
        ),
        (
            "UserPatch",
            object(
                "Only what is given changes.",
                vec![
                    ("password", nullable("string", "")),
                    ("admin", nullable("boolean", "")),
                    ("disabled", nullable("boolean", "")),
                    (
                        "keep_tokens",
                        json!({"type": "boolean", "description": "With a password: keep the user's tokens; left out, they are deleted."}),
                    ),
                ],
                &[],
            ),
        ),
        (
            "TeamCreate",
            object(
                "",
                vec![
                    ("name", string()),
                    (
                        "admin",
                        nullable("string", "Its first admin: a user there is."),
                    ),
                ],
                &["name"],
            ),
        ),
        (
            "TokenCreate",
            object(
                "",
                vec![
                    ("name", string()),
                    (
                        "repos",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Empty: all the user's; else repositories the user may read, each whole (repo) or as repo:prefix/ (kept with one / at the end): the token reads the repository and writes a files repository only under the prefixes it names, a repository of another format not at all. A token makes one of its own entries or narrower ones."}),
                    ),
                    (
                        "role",
                        json!({"$ref": "#/components/schemas/Role", "description": "The most it may do (default read): write, or admin, which is its user's own role where the user is an admin (a server admin's naming no repository acts as one)."}),
                    ),
                    (
                        "login",
                        json!({"type": "boolean", "description": "Made by pkgpod login: only with a password or a console session (never by a token), for the caller itself; it lasts 1 to 90 days (expires_days left out: 90; with destroy: 1 day) and is told apart in the list by its kind."}),
                    ),
                    // Lane c (P10b): a master token, destroy.
                    (
                        "kind",
                        json!({"type": "string", "enum": ["user", "master"], "description": "user (left out), or master: one of role read that only makes host tokens (POST /api/v1/tokens/host), never a login token, never with destroy; every other route refuses it as an unknown token."}),
                    ),
                    (
                        "destroy",
                        json!({"type": "boolean", "description": "It may do what cannot be undone, as its user may (left out: not); with role admin alone (400 otherwise). A token makes one only if it has destroy itself."}),
                    ),
                    (
                        "expires_days",
                        nullable(
                            "integer",
                            &format!(
                                "1 to {}; null: never expires (a login token: 1 to 90, null: 90).",
                                pkgpod_engine::settings::DAYS
                            ),
                        ),
                    ),
                ],
                &["name"],
            ),
        ),
        (
            "ListenerSet",
            object(
                "",
                vec![
                    ("addr", text("host:port")),
                    (
                        "cert",
                        text("PEM certificate chain file; empty: plain HTTP."),
                    ),
                    ("key", text("PEM key file.")),
                    ("enabled", json!({"type": "boolean", "default": true})),
                ],
                &["addr"],
            ),
        ),
        (
            "KeySet",
            object(
                "",
                vec![
                    (
                        "secret_key",
                        text(
                            "The secret key, armored (gpg --export-secret-keys --armor) or binary.",
                        ),
                    ),
                    ("passphrase", text("What unlocks it, if anything.")),
                ],
                &["secret_key"],
            ),
        ),
        (
            "KeyGenerate",
            object("", vec![("uid", text("User id, Name <mail>."))], &["uid"]),
        ),
        (
            "StorageSet",
            object(
                "",
                vec![
                    ("path", string()),
                    (
                        "empty",
                        json!({"type": "boolean", "description": "Take a directory that is empty or not there for a storage that holds repositories: they start without their files. Without it that is refused (409), as a disk not mounted."}),
                    ),
                ],
                &["path"],
            ),
        ),
        (
            "Import",
            object(
                "",
                vec![
                    (
                        "source",
                        text(
                            "deb: the archive root, http(s)://host/debian/; files: the directory (rsync://, host::module, http(s):// listings).",
                        ),
                    ),
                    (
                        "dists",
                        json!({"type": "array", "items": {"type": "string"}, "description": "deb (required there): the dists to import."}),
                    ),
                    (
                        "path",
                        text(
                            "files: where the tree goes; oci: put before the image names; empty: none.",
                        ),
                    ),
                    (
                        "images",
                        json!({"type": "array", "items": {"type": "string"}, "description": "oci (required there): name[:tag] or name@sha256:... of the registry source."}),
                    ),
                    (
                        "platforms",
                        json!({"type": "array", "items": {"type": "string"}, "description": "oci: only these platforms (linux/amd64); empty: all."}),
                    ),
                    ("username", text("oci: a user for the source registry.")),
                    ("password", text("oci: its password; not kept.")),
                    (
                        "excludes",
                        json!({"type": "array", "items": {"type": "string"}, "description": "files: paths left out, rsync-like."}),
                    ),
                    (
                        "components",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Empty: all the Release lists."}),
                    ),
                    (
                        "architectures",
                        json!({"type": "array", "items": {"type": "string"}, "description": "Empty: all the Release lists."}),
                    ),
                    (
                        "keyring",
                        text(
                            "The upstream's armored public key(s); empty: signatures not checked.",
                        ),
                    ),
                    ("replace", boolean()),
                    (
                        "sources",
                        json!({"type": "boolean", "default": true, "description": "Source packages too."}),
                    ),
                ],
                &["source"],
            ),
        ),
        (
            "Gc",
            object(
                "",
                vec![
                    ("dry_run", boolean()),
                    (
                        "grace_hours",
                        nullable("integer", "Keep what is younger; null: 24."),
                    ),
                ],
                &[],
            ),
        ),
        (
            "KeyRotate",
            object(
                "",
                vec![
                    ("to", text("The key that signs in its place at the end.")),
                    (
                        "days",
                        json!({"type": "integer", "minimum": 1, "maximum": crate::auth::keys::ROTATION_DAYS, "default": 30, "description": "The days both keys sign."}),
                    ),
                ],
                &["to"],
            ),
        ),
        // Lane x (P9c).
        ("Explanation", lane_x_explanation()),
        ("ShareCreate", lane_x_share_create()),
        ("ShareLink", lane_x_share_link()),
        ("RepoTokenCreate", lane_x_repo_token_create()),
        ("RepoToken", lane_x_repo_token()),
        // Lane a (P10b): two-step sign-in.
        ("TwoStep", lane_a_two_step()),
        ("TotpEnrolment", lane_a_totp_enrolment()),
        ("Code", lane_a_code()),
        ("RecoveryCodes", lane_a_recovery_codes()),
        ("SecurityKey", lane_a_key()),
        ("KeyAdd", lane_a_key_add()),
        ("KeyName", lane_a_key_name()),
        ("KeyAdded", lane_a_key_added()),
        ("Session", lane_a_session()),
        ("Ended", lane_a_ended()),
        ("TwoStepReset", lane_a_reset()),
        ("TwoFactorPreview", lane_a_preview()),
        // Lane b (P10b): sign-in integrations.
        ("Signin", lane_b_signin()),
        ("SigninCreate", lane_b_signin_create()),
        ("SigninPatch", lane_b_signin_patch()),
        ("SigninConfig", lane_b_signin_config()),
        ("SigninRule", lane_b_signin_rule()),
        ("SigninRules", array(sref("SigninRule"))),
        ("Identity", lane_b_identity()),
        // Lane c (P10b).
        ("HostTokenCreate", lane_c_host_token_create()),
        (
            "DeviceStart",
            object(
                "",
                vec![(
                    "name",
                    text(
                        "The device's name, 1 to 100 characters: its token is named device <name>.",
                    ),
                )],
                &["name"],
            ),
        ),
        (
            "DeviceCodes",
            object(
                "",
                vec![
                    (
                        "device_code",
                        text("The device's secret, sent to POST /api/v1/device/token."),
                    ),
                    (
                        "user_code",
                        text(
                            "What a person types at verification_uri: eight letters, BCDF-GHJK (no vowels).",
                        ),
                    ),
                    (
                        "verification_uri",
                        text("The console's page to type it at: <console_url>/device."),
                    ),
                    (
                        "verification_uri_complete",
                        text("That page with the code filled in."),
                    ),
                    (
                        "expires_in",
                        json!({"type": "integer", "description": "Seconds the codes work (600)."}),
                    ),
                    (
                        "interval",
                        json!({"type": "integer", "description": "Seconds to wait between asks (5)."}),
                    ),
                ],
                &[
                    "device_code",
                    "user_code",
                    "verification_uri",
                    "verification_uri_complete",
                    "expires_in",
                    "interval",
                ],
            ),
        ),
        (
            "DeviceToken",
            object(
                "",
                vec![("device_code", text("As POST /api/v1/device gave it."))],
                &["device_code"],
            ),
        ),
        ("TokenIdlePreview", lane_c_idle_preview()),
        ("AccessReview", lane_c_access_review()),
        ("Offboard", lane_c_offboard()),
        // Lane a (P10c): one current second step, asked before a change
        // of one's second steps.
        ("Step", lane_a_step()),
        ("KeyAssertion", lane_a_key_assertion()),
    ];
    let mut m = Map::new();
    for (k, v) in s {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

fn text_int(desc: &str) -> Value {
    json!({"type": "integer", "description": desc})
}

fn text_bool(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}

/// One operation of the document.
struct Op {
    method: &'static str,
    path: &'static str,
    v: Value,
}

fn op(method: &'static str, path: &'static str, id: &str, summary: &str) -> Op {
    Op {
        method,
        path,
        v: json!({"operationId": id, "summary": summary, "parameters": [], "responses": {}}),
    }
}

/// How true a flag in the query is.
const YES: &str = "1, true or yes";

impl Op {
    fn query(mut self, name: &str, schema: Value, desc: &str) -> Op {
        self.v["parameters"]
            .as_array_mut()
            .expect("parameters")
            .push(json!({"name": name, "in": "query", "description": desc, "schema": schema}));
        self
    }

    fn query_required(mut self, name: &str, desc: &str) -> Op {
        self.v["parameters"].as_array_mut().expect("parameters").push(
            json!({"name": name, "in": "query", "required": true, "description": desc, "schema": string()}),
        );
        self
    }

    fn apply(self) -> Op {
        self.query(
            "apply",
            string(),
            &format!("Apply at once ({YES}); otherwise the plan is kept and returned."),
        )
    }

    fn body(mut self, schema: &str) -> Op {
        self.v["requestBody"] =
            json!({"required": true, "content": {"application/json": {"schema": sref(schema)}}});
        self
    }

    fn optional_body(mut self, schema: Value, desc: &str) -> Op {
        self.v["requestBody"] = json!({"required": false, "description": desc,
            "content": {"application/json": {"schema": schema}}});
        self
    }

    fn reply(mut self, status: u16, desc: &str, schema: Value) -> Op {
        self.v["responses"][status.to_string()] =
            json!({"description": desc, "content": {"application/json": {"schema": schema}}});
        self
    }

    fn reply_as(mut self, status: u16, desc: &str, mime: &str, schema: Value) -> Op {
        self.v["responses"][status.to_string()] =
            json!({"description": desc, "content": {mime: {"schema": schema}}});
        self
    }

    fn empty(mut self, status: u16, desc: &str) -> Op {
        self.v["responses"][status.to_string()] = json!({"description": desc});
        self
    }
}

fn ops() -> Vec<Op> {
    let plan = || sref("PlanReply");
    let pgp = || json!({"type": "string", "description": "An armored OpenPGP public key."});
    vec![
        op("get", "/api/v1/status", "status", "Server version and the caller.")
            .reply(200, "The server and the caller.", sref("Status")),
        op("get", "/api/v1/openapi.json", "openapi", "This description of the API.")
            .reply(200, "An OpenAPI 3.1 document.", json!({"type": "object"})),
        op("get", "/api/v1/formats", "formats", "Formats: kinds, settings and operations (schemas).")
            .reply(200, "The formats compiled in.", array(sref("Format"))),
        op("get", "/api/v1/repos", "repos", "Repositories the caller may read.")
            .reply(200, "The repositories.", array(sref("Repo"))),
        op("post", "/api/v1/repos", "repo_create", "Create a repository {name, format, kind, storage?, settings?, preset?} (server admin; the address it fetches from, a server admin's, is trusted). A preset (GET /api/v1/presets) fills what is left out: name, format, kind and the settings not given.")
            .body("RepoCreate")
            .reply(201, "The new repository.", sref("Repo")),
        op("get", "/api/v1/repos/{repo}", "repo_get", "A repository.")
            .reply(200, "The repository.", sref("Repo")),
        op("patch", "/api/v1/repos/{repo}", "repo_patch", "Change settings {settings?, trust_address?, release?, expect_members?, expect_reserve?, expect_block?, expect_release?} (repository admin; its addresses, urls, server admins only; at a group, a member's admin may take that member out by sending members alone: those of the group's it may read by itself, in order, less that member; a token limited to some repositories must name the group too); republishes. A proxy given another upstream forgets what it cached (evicted). A mirror's source or a proxy's upstream is trusted as who changes it is (address_trusted): a server admin's may be on an internal network; anyone else's is refused (403) if its host is, or resolves only to, an address other than a public one or one upstream_allow lists. One sent back as it is keeps its trust. trust_address: true (server admins) trusts it as it is, false takes that trust back. A member a group's change takes out leaves the names it held with the group, unless release: true (the group's admins), and is its deploy member no more; setting a group's deploy member (deploy, its first member, hosted), or listing first one a dump kept that was not, needs write on it.")
            .body("RepoPatch")
            .reply(200, "The repository as changed; to a member's admin who took it out of a group it may not read, the group's name, format and kind alone.", json!({"anyOf": [
                sref("Repo"),
                object("", vec![("name", string()), ("format", string()), ("kind", sref("Kind"))], &["name", "format", "kind"]),
            ]})),
        op("delete", "/api/v1/repos/{repo}", "repo_delete", "Delete a repository (server admin); a mirror's received tree stays unless ?remove_tree=1. It leaves every group that lists it, each keeping the names it held unless ?release=1.")
            .query("remove_tree", string(), &format!("Also delete a mirror's received tree ({YES}).") )
            .query("release", string(), &format!("The groups that list it keep none of the names it held ({YES})."))
            .empty(204, "Deleted."),
        op("get", "/api/v1/repos/{repo}/versions", "versions", "Versions, newest first.")
            .reply(200, "The versions.", array(sref("Version"))),
        op("get", "/api/v1/repos/{repo}/versions/{seq}", "version", "One version.")
            .reply(200, "The version.", sref("Version")),
        op("get", "/api/v1/repos/{repo}/diff", "versions_diff", "Changes between versions ?from=&to=, by path, or with ?by=package by package. Four diffs by package run at once, two for one client (every caller not logged in is one): another is answered 503 with Retry-After; a diff by path is never held back.")
            .query_required("from", "Number or label.")
            .query("to", string(), "Number or label; default: the current version.")
            .query("by", json!({"type": "string", "enum": ["path", "package"]}), "path (the default): the paths that changed; package: for each package and place, the versions one has and the other has not.")
            .reply(200, "The changes.", json!({"anyOf": [sref("Diff"), sref("PackageDiff")]})),
        op("get", "/api/v1/repos/{repo}/tree", "tree", "Entries at ?path= of ?version= (label or number; served tree with ?served=1).")
            .query("path", string(), "The directory; default: the root.")
            .query("version", string(), "Number or label; default: the current version.")
            .query("served", string(), "The served tree instead of the state tree (1 or true).")
            .reply(200, "The directory's entries, directories first.", sref("Tree")),
        op("get", "/api/v1/repos/{repo}/history", "history", "The versions of a file of a hosted files repository, newest first (its path's file_history rule keeps them); a removed file's too, none current, while they are kept.")
            .query_required("path", "The file.")
            .reply(200, "Its versions; empty for a file that keeps none.", object("", vec![("path", string()), ("versions", array(sref("FileVersion")))], &["path", "versions"])),
        op("delete", "/api/v1/repos/{repo}/history", "history_delete", "Delete one version of a file (S3's DeleteObjectVersion; a repository admin who may destroy there, lane d): not the file at the path now (409: remove or replace it first). Its number is not given again; its blob is left to garbage collection.")
            .query_required("path", "The file.")
            .query_required("version", "The version's number.")
            .reply(200, "The version deleted.", object("", vec![("path", string()), ("deleted", sref("FileVersion"))], &["path", "deleted"])),
        op("get", "/api/v1/repos/{repo}/packages", "packages", "Packages of the current version ?q=; the header x-pkgpod-more: true says there were more than the limit.")
            .query("q", string(), "Name to look for; empty: all.")
            .query("limit", integer(), "At most this many (default 500, at most 5000).")
            .reply(200, "The packages.", array(sref("Package"))),
        op("get", "/api/v1/repos/{repo}/downloads", "downloads", "Downloads by day and by package: files served whole to a GET (not HEAD, not a resumed range), packages only (no indexes); an image is counted when its tag is asked for.")
            .query("days", integer(), "The last this many days, today included (default 30, at most 3650).")
            .query("name", string(), "One package only.")
            .reply(200, "The counts.", sref("Downloads")),
        op("post", "/api/v1/repos/{repo}/cleanup", "cleanup", "Plan (or with ?apply=1 apply) what the repository's cleanup rules remove now (formats that have them).")
            .apply()
            .reply(200, "The plan (kept, with its id: repo, base, changes, warnings, plan) or what was done (applied, version, changes, warnings), with the versions removed and why, and rules that wait.", json!({"allOf": [
                sref("PlanReply"),
                object("", vec![
                    ("removals", array(object("A package version removed.", vec![("name", string()), ("version", string()), ("place", text("Where clients pick it from (a dist's component and architecture).")), ("why", string())], &["name", "version", "place", "why"]))),
                    ("notes", array(string())),
                ], &["removals", "notes"]),
            ]})),
        op("get", "/api/v1/repos/{repo}/cache", "cache_list", "A proxy's cache: what it fetched from its upstream, most recently used first.")
            .query("prefix", string(), "Paths starting with this.")
            .query("limit", integer(), "At most this many (default 500, at most 5000).")
            .reply(200, "Its size and rows.", json!({"type": "object", "properties": {
                "files_bytes": integer(), "bytes": integer(),
                "rows": array(object("A cached path.", vec![
                    ("path", string()), ("kind", text("file, meta (fetched again after metadata_minutes) or miss (not upstream)")),
                    ("size", integer()), ("sha256", json!({"type": ["string", "null"]})),
                    ("fetched", integer()), ("used", integer()), ("pinned", boolean()),
                    ("name", string()), ("version", string()),
                ], &["path", "kind", "size", "sha256", "fetched", "used", "pinned", "name", "version"])),
                "more": {"type": "boolean", "description": "There were more rows than the limit."},
            }, "required": ["files_bytes", "bytes", "rows", "more"]})),
        op("post", "/api/v1/repos/{repo}/cache/{action}", "cache_change", "pin, unpin (pinned files stay over the size limit), evict (forgotten; the blobs go at the next garbage collection) or prefetch (fetched now, as a client asking would) paths of a proxy's cache; forget-lists (the proxy's admins) forgets every document kept that is not pinned (version lists, tags, names not upstream), the paths given none: asked again at their next request, the files staying.")
            .body("CachePaths")
            .reply(200, "pin, unpin, evict, forget-lists: {changed}; prefetch: each path's state.", json!({"oneOf": [
                {"type": "object", "properties": {"changed": integer()}, "required": ["changed"]},
                array(object("A path prefetched.", vec![("path", string()), ("state", string())], &["path", "state"])),
            ]})),
        op("get", "/api/v1/repos/{repo}/status", "repo_status", "A repository's state: version, packages, downloads, a mirror's syncs.")
            .query("package", string(), "A package's latest version and downloads too.")
            .reply(200, "The state.", sref("RepoStatus")),
        op("get", "/api/v1/repos/{repo}/badge-token", "badge_token", "The repository's badge token (repository admin): shows a private repository's badges at /.well-known/pkgpod/badges/<repo>/<kind>.svg?token=, and nothing else.")
            .reply(200, "The token; null for none.", json!({"type": "object", "properties": {"token": {"type": ["string", "null"]}}, "required": ["token"]})),
        op("post", "/api/v1/repos/{repo}/badge-token", "badge_token_new", "Makes the repository a new badge token; the old one stops working.")
            .reply(200, "The new token.", json!({"type": "object", "properties": {"token": string()}, "required": ["token"]})),
        op("delete", "/api/v1/repos/{repo}/badge-token", "badge_token_drop", "Removes the badge token: a private repository's badges are not shown.")
            .empty(204, "Removed."),
        op("get", "/api/v1/settings", "settings_get", "The server's settings (server admin).")
            .reply(200, "The settings.", sref("Settings")),
        op("patch", "/api/v1/settings", "settings_patch", "Changes the server's settings (server admin); fields left out keep their values.")
            .body("Settings")
            .reply(200, "The settings now.", sref("Settings")),
        op("post", "/api/v1/repos/{repo}/ops/{op}", "op", "Plan (or with ?apply=1 apply) a format operation; body: its params.")
            .apply()
            .optional_body(
                json!({"type": "object", "description": "The operation's params (its OpSpec in GET /api/v1/formats)."}),
                "The params; no body: none.",
            )
            .reply(200, "The plan or what was done.", plan()),
        op("post", "/api/v1/repos/{repo}/upload", "upload", "Upload a file (raw body or multipart); query: the format's upload params. Held for review by the repository's checks (scan_secrets, hooks_before): 202 with the same body, held and message set, and X-Pkgpod-Held: <id>; a reject is 409.")
            .query("filename", string(), "Raw body: the file's name.")
            .query("dists", string(), "deb: dists to add the packages to, comma-separated; none: all.")
            .query("component", string(), "deb: component; empty: main, or the dist's first.")
            .query("replace", string(), "deb, files: replace a file of the same name (files: path) with other content (true, yes, 1 or on).")
            .query("path", string(), "files: where the file goes: a directory ending in / (the file keeps its name) or its whole path.")
            .query("mtime", string(), "files: the file's modification time, unix seconds; default: now.")
            .query("link", string(), "files: also point the link at this path to the upload: to the directory path names, else to the file.")
            .query("name", string(), "files: its download name, where not its path's own (Content-Disposition, and an address of it in its directory).")
            .query("content_type", string(), "files: its Content-Type, served as given; empty: by its name.")
            .query("cache_control", string(), "files: its Cache-Control, served as given (max-age, s-maxage, stale-while-revalidate, stale-if-error with seconds; no-cache, no-store, no-transform, must-revalidate, proxy-revalidate, must-understand, immutable); empty: the server's.")
            .query("meta.<key>", string(), "files: metadata of its own, served as X-Pkgpod-Meta-<key>: a key of letters, digits and - (in lower case), a value of printable ASCII; at most 16, 2048 bytes together.")
            .query("sha256", string(), "The sha256 of the file, a comma-separated list of one for each file of a form, in their order: what arrived must be that, else 400 and the repository is unchanged (also as the X-Checksum-Sha256 header).")
            .query("if_absent", string(), "files: store only where nothing is at the path, else 412 (also as If-None-Match: *).")
            .query("if_match", string(), "files: store only where the file at the path is one of these (its sha256, its ETag, or * for any file), replacing it; else 412 (also as If-Match).")
            .query("dry_run", string(), "1, true or yes (also a form field): run the upload up to its commit (its format's parse and name rules, publish_rules, immutable tags, what it replaces, the quota, the built-in secret scanner) and commit nothing, calling no hook: 200 with what it would do (DryRun), a refusal's status and words inside. Also at a PUT to the repository's address; a format's own write refuses it (400).")
            .map(|mut o| {
                for (name, desc) in [
                    ("X-Checksum-Sha256", "The sha256 of the file (or one for each file of a form), as the sha256 parameter."),
                    ("If-None-Match", "files: * alone: store only where nothing is at the path, else 412."),
                    ("If-Match", "files: store only where the file at the path has one of these ETags (its sha256, quoted or not; * any file), replacing it; else 412."),
                ] {
                    o.v["parameters"].as_array_mut().expect("parameters").push(
                        json!({"name": name, "in": "header", "description": desc, "schema": string()}),
                    );
                }
                o
            })
            .map(|mut o| {
                o.v["requestBody"] = json!({
                    "required": true,
                    "description": "The file as the body, or a form: every field with a file name is a file (all are one upload), other fields are params like those of the query.",
                    "content": {
                        "application/octet-stream": {"schema": {"type": "string", "contentMediaType": "application/octet-stream"}},
                        "multipart/form-data": {"schema": {
                            "type": "object",
                            "properties": {"file": {"type": "array", "items": {"type": "string", "contentMediaType": "application/octet-stream"}}},
                            "additionalProperties": {"type": "string"}
                        }}
                    }
                });
                o
            })
            .reply(200, "What the upload did: one item; of a dry run, what it would do.", json!({"oneOf": [array(sref("Uploaded")), lane_s_dry_run()]})),
        op("post", "/api/v1/repos/{repo}/remove", "remove", "Plan removing {paths}.")
            .apply()
            .body("Remove")
            .reply(200, "The plan or what was done.", plan()),
        op("post", "/api/v1/repos/{repo}/rollback", "rollback", "Plan going back to {version}.")
            .apply()
            .body("Rollback")
            .reply(200, "The plan or what was done.", plan()),
        op("post", "/api/v1/repos/{repo}/promote", "promote", "Plan copying {paths} of {from} (at {version}) into this repository.")
            .apply()
            .body("Promote")
            .reply(200, "The plan or what was done.", plan()),
        op("get", "/api/v1/repos/{repo}/lineage", "lineage", "The versions kept (or ?version= alone), newest first, each with its parent, whether it is current, and the chain of where it came from across promotes, rollbacks, hotfixes and imports.")
            .query("version", string(), "Only this version: a number or label.")
            .reply(200, "The lineage.", sref("Lineage")),
        op("post", "/api/v1/repos/{repo}/hotfix", "hotfix", "Plan a hotfix: a version made on the version label ?on= names, beside the current one (detached: the current version and the rolling labels stay), labelled ?as= (pinned, a new label, held to label_path and label_note_required) when applied. Its files: a JSON body {from, version?, paths} (paths of a hosted repository's version, which the caller reads), or uploaded as an upload's (a raw body or a form, with its params). ?with_deps=1 (deb) also pulls the packages that meet what its dists leave unmet, from that version, or for uploaded files from the current one.")
            .apply()
            .query_required("on", "The label whose version it is made on.")
            .query_required("as", "The label it gets.")
            .query("note", string(), "The label's note.")
            .query("with_deps", string(), &format!("Pull the dependencies it leaves unmet (deb; {YES})."))
            .optional_body(object("Where its files come from (else: uploaded, as an upload's body).", vec![
                ("from", string()),
                ("version", text("A number or label; default: its current version.")),
                ("paths", strings()),
            ], &["from", "paths"]), "A JSON body; a raw body or a form uploads the files instead.")
            .reply(200, "The plan or what was done.", plan()),
        op("post", "/api/v1/repos/{repo}/republish", "republish", "Publish the current state again (new version).")
            .reply(200, "The new version.", sref("Republished")),
        op("post", "/api/v1/repos/{repo}/labels", "label", "Label a version {name, version?, note?, force?, rolling?}; a protected label is not moved (409). The repository's label_path (a label after its first names only the version of the one before it: 409; only the first may be rolling) and label_note_required (a note needed) rule it.")
            .body("LabelCreate")
            .reply(200, "The labelled version.", sref("Version")),
        op("delete", "/api/v1/repos/{repo}/labels/{label}", "unlabel", "Remove a label (409 while it is protected).")
            .empty(204, "Removed."),
        op("get", "/api/v1/repos/{repo}/labels", "labels", "The repository's labels, by name.")
            .reply(200, "The labels.", array(sref("Label"))),
        op("patch", "/api/v1/repos/{repo}/labels/{label}", "label_patch", "Protect or unprotect a label {protected} (repository admin): a protected label is neither moved, even forced, nor removed (409).")
            .body("LabelPatch")
            .reply(200, "The label.", sref("Label")),
        op("get", "/api/v1/repos/{repo}/grants", "grants", "Rights on the repository (repository admin; * : those on every repository, server admin).")
            .reply(200, "The grants.", array(sref("Grant"))),
        op("put", "/api/v1/repos/{repo}/grants", "grant", "Give {subject: user:x|team:y, role}.")
            .body("GrantSet")
            .empty(204, "Given."),
        op("delete", "/api/v1/repos/{repo}/grants/{subject}", "revoke", "Take a right away.")
            .empty(204, "Taken away."),
        op("get", "/api/v1/repos/{repo}/secrets", "secrets", "A proxy's upstream secrets, by origin (repository admin).")
            .reply(200, "The secrets, without their values.", array(sref("UpstreamSecret"))),
        op("put", "/api/v1/repos/{repo}/secrets", "secret_set", "Set a proxy's upstream secret {kind: basic|bearer, user?, secret, origin?} (repository admin); in place of one for that origin.")
            .body("UpstreamSecretSet")
            .reply(200, "The secret, without its value.", sref("UpstreamSecret")),
        op("delete", "/api/v1/repos/{repo}/secrets", "secret_remove", "Remove a proxy's upstream secret (repository admin).")
            .query("origin", string(), "An address whose origin's secret goes (default: the upstream's).")
            .empty(204, "Removed."),
        op("get", "/api/v1/repos/{repo}/key", "repo_key", "The public key the repository is signed with.")
            .reply_as(200, "The key.", "application/pgp-keys", pgp()),
        op("get", "/api/v1/plans/{id}", "plan_get", "A kept plan.")
            .reply(200, "The plan.", sref("Plan")),
        op("post", "/api/v1/plans/{id}/apply", "plan_apply", "Apply a kept plan.")
            .reply(200, "What was done.", sref("Outcome")),
        op("get", "/api/v1/search", "search", "Packages by name ?q=&repo=&format=&kind=&limit= (format and kind: only repositories of those); the header x-pkgpod-more: true says there were more than the limit. What a group the caller reads finds through its members is answered with repo the group: what a member the caller does not read has, what a member pinned at a label has there, and with kind=group or repo=<group> what every member has.")
            .query("q", string(), "Name to look for.")
            .query("repo", string(), "Only in this repository.")
            .query("limit", integer(), "At most this many (default 200, at most 2000).")
            .reply(200, "The packages the caller may read.", array(sref("Package"))),
        op("get", "/api/v1/me", "me", "The caller.")
            .reply(200, "The caller.", sref("Me")),
        op("post", "/api/v1/me/password", "my_password", "Change one's password {old, new, revoke_tokens?}: one's console sessions end; one's tokens are kept unless revoke_tokens. The current password is checked alone (no second step); one who has none sets one from a console session without it, giving one of their second steps (code or key) if they sign in in two steps (400 without, 401 a wrong code). A user who signs in in two steps, or whom the server's two_factor asks to turn it on first, changes it from a session, not with a token (403).")
            .body("PasswordChange")
            .empty(204, "Changed."),
        op("post", "/api/v1/login", "login", "A login token (90 days, as pkgpod login makes; with destroy, one that may do what cannot be undone, for 1 day) for a user's password {user, password, code?, name?, admin?, destroy?}; no other credential; destroy only with admin (400). A user who signs in in two steps sends the code from their authenticator app or a recovery code too: without it, or with a wrong one, 401 code second_factor (wrong codes are counted toward a lock as wrong passwords are); a user the server's two_factor asks to turn it on first gets 403 code second_factor_setup. Its body, read before anyone is known, is at most 16 KiB (413) and comes whole within 10 seconds (408).")
            .body("Login")
            .reply(201, "The token and its description.", sref("TokenCreated")),
        op("get", "/api/v1/users", "users", "Users (server admin).")
            .reply(200, "The users.", array(sref("User"))),
        op("post", "/api/v1/users", "user_create", "Create {name, password, admin?} (server admin).")
            .body("UserCreate")
            .reply(201, "The new user.", sref("User")),
        op("patch", "/api/v1/users/{user}", "user_patch", "Change {password?, admin?, disabled?, keep_tokens?} (server admin). A new password ends the user's console sessions and deletes its tokens unless keep_tokens. A user made a server admin loses its tokens of role admin that name no repository (made as a repository admin's, they would act as a server admin's): it makes a new one (pkgpod login --admin). Let back in (disabled false), it loses its linked accounts; no_way_in says when it is left with no way to sign in.")
            .body("UserPatch")
            .reply(200, "The user as changed, and how many of its tokens went.", sref("UserChanged")),
        op("delete", "/api/v1/users/{user}", "user_delete", "Delete a user (server admin).")
            .empty(204, "Deleted."),
        op("delete", "/api/v1/users/{user}/locks", "user_unlock", "Lift the user's login locks, from every address, and clear its counts of failed logins (server admin). Password logins are locked for 15 minutes after more than ten failures in a row (429 with Retry-After).")
            .reply(200, "How many locks were lifted.", json!({"type": "object", "properties": {"user": string(), "unlocked": {"type": "integer"}}, "required": ["user", "unlocked"]})),
        op("get", "/api/v1/teams", "teams", "Teams: all for server admins, the caller's own for others.")
            .reply(200, "The teams.", array(sref("Team"))),
        op("post", "/api/v1/teams", "team_create", "Create {name, admin?} (server admin); admin names its first admin.")
            .body("TeamCreate")
            .empty(201, "Created (no body)."),
        op("get", "/api/v1/teams/{team}", "team_get", "A team with what it reaches, its grants (server admins and the team's admins).")
            .reply(200, "The team.", sref("TeamDetail")),
        op("delete", "/api/v1/teams/{team}", "team_delete", "Delete a team (server admin).")
            .empty(204, "Deleted."),
        op("put", "/api/v1/teams/{team}/members/{user}", "member_add", "Add a user there is as a member (server admins and the team's admins); one in the team keeps their role. A team's admin changes it with a password, a session or a token of role admin naming no repository.")
            .empty(204, "Added, or in it already."),
        op("delete", "/api/v1/teams/{team}/members/{user}", "member_remove", "Take a member out, an admin too (server admins and the team's admins; its last admin: server admins only).")
            .empty(204, "Removed, or not in it."),
        op("put", "/api/v1/teams/{team}/admins/{user}", "admin_add", "Make a user an admin of the team, adding them if not in it (server admins and the team's admins).")
            .empty(204, "An admin of it."),
        op("delete", "/api/v1/teams/{team}/admins/{user}", "admin_remove", "Make an admin of the team a member again (server admins and the team's admins; its last admin: server admins only).")
            .empty(204, "A member of it."),
        op("get", "/api/v1/tokens", "tokens", "The caller's tokens (?all=1: everyone's, server admin); not to a token limited to repositories, of role read, or given by a trust rule.")
            .query("all", string(), "Everyone's tokens (server admin); any value counts.")
            .reply(200, "The tokens.", array(sref("Token"))),
        op("post", "/api/v1/tokens", "token_create", "Create {name, repos?, role?, expires_days?, login?, kind?, destroy?}; the token is shown once. A token makes none that does more or lasts longer than itself, none with destroy unless it has it, and one a trust rule gave or a host token makes none; destroy goes with role admin alone (400 otherwise); any user may ask for role admin, which does no more than the user may. kind master makes a master token, which makes host tokens and nothing else.")
            .body("TokenCreate")
            .reply(201, "The token and its description.", sref("TokenCreated")),
        op("delete", "/api/v1/tokens/{id}", "token_delete", "Delete a token (not with a limited token, as for the list).")
            .empty(204, "Deleted."),
        op("get", "/api/v1/trust", "trust_rules", "Trust rules for CI jobs' OIDC tokens: all (server admin), or those naming a repository the caller admins, with the repositories the caller may read (the others counted in hidden.repos).")
            .reply(200, "The rules.", array(sref("TrustRule"))),
        op("post", "/api/v1/trust", "trust_put", "Add a trust rule, or replace the one of the same name: server admins any; a repository's admins one without a user, of GitHub's issuer, for repositories they admin. Not with a token a rule gave.")
            .body("TrustRule")
            .reply(201, "The rule.", sref("TrustRule")),
        op("delete", "/api/v1/trust/{name}", "trust_delete", "Remove a trust rule: server admins any; a repository's admins one without a user for repositories they admin.")
            .empty(204, "Removed."),
        op("post", "/api/v1/oidc/token", "oidc_token", "A CI job's OIDC token for a short-lived pkgpod token, as a trust rule allows; no other credential. Each token is taken once (remembered until it expires, a restart between or not); one that would live more than an hour more is refused. Its body, read before anyone is known, is at most 64 KiB (413) and comes whole within 10 seconds (408).")
            .body("OidcExchange")
            .reply(200, "The token.", sref("OidcToken")),
        op("get", "/api/v1/cli", "cli_info", "The pkgpod command this server hands out: its version, then for its own platform and for each it has a build of (Linux on x86_64 and aarch64) the SHA-256, size and where to get it; no credentials needed.")
            .reply(200, "The command.", sref("Cli")),
        op("get", "/api/v1/schedules", "schedules", "The mirrors the caller may read with their schedules, next runs and last syncs, and the syncs the schedules start in the next day. A schedule is set as the mirror's schedule setting (PATCH /api/v1/repos/{repo}); all are paused by the settings' schedules_paused.")
            .reply(200, "The schedules.", sref("Schedules")),
        op("get", "/api/v1/hosts", "hosts", "Every host the repositories' addresses name: its repositories, the one that has its root (then it answers there, not the page) and its page (server admin).")
            .reply(200, "The hosts.", array(sref("Host"))),
        op("put", "/api/v1/hosts/{host}", "host_put", "Set a host's page: title, and Markdown above (header) and below (footer) its repositories; what is left out stays (server admin).")
            .body("HostPageSet")
            .reply(200, "The page.", sref("HostPage")),
        op("delete", "/api/v1/hosts/{host}", "host_delete", "Remove a host's page (server admin).")
            .empty(204, "Removed."),
        op("get", "/api/v1/webhooks", "webhooks", "Outgoing webhooks, each with its last delivery (server admin).")
            .reply(200, "The webhooks.", array(sref("Webhook"))),
        op("post", "/api/v1/webhooks", "webhook_put", "Add a webhook, or change the one of the same name (server admin); a secret left out is kept, but not for another origin or kind (400, field secret: give it again, \"\" for none). Deliveries queued before its URL or kind changed fail.")
            .body("Webhook")
            .reply(201, "The webhook.", sref("Webhook")),
        op("delete", "/api/v1/webhooks/{name}", "webhook_delete", "Remove a webhook and its deliveries (server admin).")
            .empty(204, "Removed."),
        op("get", "/api/v1/webhooks/{name}/deliveries", "webhook_deliveries", "A webhook's last 50 deliveries, newest first (server admin).")
            .reply(200, "The deliveries.", array(sref("Delivery"))),
        op("post", "/api/v1/webhooks/{name}/ping", "webhook_ping", "Send a ping delivery (server admin).")
            .reply(202, "Queued; sent within a second.", object("", vec![("delivery", integer())], &["delivery"])),
        op("post", "/api/v1/webhooks/{name}/deliveries/{id}/retry", "webhook_retry", "Send a delivery again, now (server admin).")
            .empty(202, "Queued."),
        op("get", "/api/v1/listeners", "listeners", "Serving listeners (server admin).")
            .reply(200, "The listeners.", array(sref("Listener"))),
        op("put", "/api/v1/listeners/{name}", "listener_set", "Add or change {addr, cert?, key?, enabled?} (server admin); the management listener's address, or another listener's, is refused.")
            .body("ListenerSet")
            .empty(204, "Set; the listeners are restarted as needed."),
        op("delete", "/api/v1/listeners/{name}", "listener_delete", "Remove a listener (server admin).")
            .empty(204, "Removed."),
        op("get", "/api/v1/keys", "keys", "Signing keys (server admin).")
            .reply(200, "The keys.", array(sref("Key"))),
        op("put", "/api/v1/keys/{name}", "key_set", "Import a secret key {secret_key, passphrase?} as this name (server admin); a key of that name is replaced only with ?replace=1 (or when its secret key file is gone).")
            .query("replace", string(), &format!("Replace a key of that name ({YES})."))
            .body("KeySet")
            .reply(200, "The key.", sref("Key")),
        op("delete", "/api/v1/keys/{name}", "key_delete", "Remove a key (server admin); one that repositories sign with (by name, or as the default) only with ?force=1.")
            .query("force", string(), &format!("Remove it although repositories sign with it ({YES})."))
            .empty(204, "Removed."),
        op("post", "/api/v1/keys/{name}/generate", "key_generate", "Make a new Ed25519 key {uid} (server admin); a key of that name is replaced only with ?replace=1.")
            .query("replace", string(), &format!("Replace a key of that name ({YES})."))
            .body("KeyGenerate")
            .reply(200, "The new key.", sref("Key")),
        op("post", "/api/v1/keys/{name}/default", "key_default", "Make it the default key (server admin).")
            .empty(204, "Made the default."),
        op("get", "/api/v1/keys/{name}/public", "key_public", "The public key, armored.")
            .reply_as(200, "The key.", "application/pgp-keys", pgp()),
        op("get", "/api/v1/storages", "storages", "Storages (server admin).")
            .reply(200, "The storages.", array(sref("Storage"))),
        op("put", "/api/v1/storages/{name}", "storage_set", "Add or move {path} (server admin).")
            .body("StorageSet")
            .empty(204, "Set."),
        op("delete", "/api/v1/storages/{name}", "storage_delete", "Remove an unused storage (server admin).")
            .empty(204, "Removed."),
        op("post", "/api/v1/storages/{name}/adopt", "storage_adopt", "Take the files in its directory for its own: write its mark there (in place of none or of another storage's) and bring it online (server admin).")
            .reply(200, "Adopted: {name, replaced}, the id of the mark it replaced or null.", any("The storage and the mark replaced.")),
        op("post", "/api/v1/repos/{repo}/sync", "sync", "Start a sync of a mirror (write); returns the job.")
            .reply(202, "Started.", sref("JobStarted")),
        op("post", "/api/v1/repos/{repo}/import", "import", "Import into a hosted repository as one version (write): an apt archive (deb), a tree (files) or images (oci); returns the job.")
            .body("Import")
            .reply(202, "Started.", sref("JobStarted")),
        op("post", "/api/v1/repos/{repo}/scan", "scan", "Scan every version a hosted repository keeps for secrets with the server's scanner, each file once, changing nothing (admin); returns the job. Its log names each file with a secret, every path and version it is at, and ends with the pkgpod redaction create commands for them (by path in the current version, else by sha256); its report is {versions, files, read, findings: [{file, path, line, rule, preview, sha256, at: [{path, versions}]}], redacted, incomplete, commands}. Its summary, report and log are shown to the repository's admins alone.")
            .reply(202, "Started.", sref("JobStarted")),
        op("get", "/api/v1/repos/{repo}/jobs", "repo_jobs", "Recent jobs of a repository.")
            .query("before", integer(), "Only jobs older than this one (the next page).")
            .query("limit", integer(), "At most this many (1 to 500, default 50).")
            .reply(200, "Newest first.", array(sref("Job"))),
        op("get", "/api/v1/jobs", "all_jobs", "Every repository's jobs, filtered (server admin).")
            .query("repo", string(), "Only this repository's.")
            .query("kind", json!({"type": "string", "enum": ["sync", "import", "republish", "scan", "check", "backup"]}), "Only syncs, imports, republishes, scans, full checks or backups.")
            .query("state", json!({"type": "string", "enum": ["queued", "running", "ok", "failed", "cancelled", "stopped", "active"]}), "Only in this state; active: queued or running.")
            .query("before", integer(), "Only jobs older than this one (the next page).")
            .query("limit", integer(), "At most this many (1 to 500, default 200).")
            .reply(200, "Newest first.", array(sref("Job"))),
        op("get", "/api/v1/logs", "logs", "The server's recent log, kept in memory since it started (server admin); the system journal has all of it.")
            .query("after", integer(), "Only events after this id (to follow).")
            .query("level", json!({"type": "string", "enum": ["error", "warn", "info", "debug", "trace"]}), "This level or more severe (default info).")
            .query("q", string(), "Only events with this text (any case).")
            .query("limit", integer(), "The newest this many (1 to 5000, default 500).")
            .reply(200, "The events, newest last.", sref("Logs")),
        op("get", "/api/v1/jobs/{id}", "job", "A job with a part of its log. A job of a repository the caller may not read is answered as an id of no job (404 no job N; 401 to an anonymous caller), as are its log and cancel.")
            .query("from", integer(), "The log from this byte on (to follow it, the last log_next); without, its end.")
            .query("max", integer(), "At most this many bytes of the log (1 to 262144, the default).")
            .reply(200, "The job.", sref("JobDetail")),
        op("get", "/api/v1/jobs/{id}/log", "job_log", "A job's whole log, as text; a sync's only to those who may write the mirror (403 to others), another job's to logged-in readers (401 to an anonymous caller, for a sync's too).")
            .reply_as(200, "The log so far.", "text/plain", string()),
        op("post", "/api/v1/jobs/{id}/cancel", "job_cancel", "Stop a running job (write).")
            .empty(202, "Asked to stop (no body)."),
        op("post", "/api/v1/gc", "gc", "Collect garbage {dry_run?, grace_hours?} (server admin). One collection runs at a time: asked for while another runs (the daily one), it waits for that one to end; a dry run does not wait.")
            .optional_body(sref("Gc"), "No body: collect, with 24 hours' grace.")
            .reply(200, "What was (or would be) removed.", sref("GcReport")),
        op("post", "/api/v1/check", "check_all", "Start a full check (server admin): a job of the server's own that reads every blob of every storage online through, checking its sha256 (the daily scrub reads a share of them a day), its run kept as the scrub's; problems found end it failed. One at a time (409 while one runs); it runs to its end.")
            .reply(202, "Started.", sref("JobStarted")),
        op("post", "/api/v1/backup", "backup_start", "Start a backup (server admin): a job of the server's own that writes the data, without the mirrors' received trees, into a new directory of backup_dir named by the time, as pkgpod admin backup DIR does (400 when backup_dir is not set, or is in the data directory or a storage; 409 while one runs or a storage is offline); it runs to its end.")
            .reply(202, "Started.", sref("JobStarted")),
        op("post", "/api/v1/cleanup", "cleanup_all", "Runs the daily cleanup now (server admin): ended jobs past jobs_days and their logs removed; the audit log's hash chain checked, and its rows past audit_days pruned once the chain is found whole; every repository with cleanup rules, applied unless more would go than its cleanup_max (then held).")
            .reply(200, "What happened to each: the job logs ((job logs)), the audit log ((audit log)), then each repository.", array(object("A repository's cleanup, or the job logs' or the audit log's.", vec![("repo", text("The repository; (job logs) or (audit log).")), ("state", text("applied, held, nothing, skipped or failed")), ("detail", string())], &["repo", "state", "detail"]))),
        lane_s_audit_filters(op("get", "/api/v1/audit", "audit", "The audit log, newest first, as the filters ask (server admin): each row with its client address (addr).")
            .query("repo", string(), "Rows of this repository (by its name now; a deleted one's by the name they name)."))
            .reply(200, "A page of rows, and the next one's before.", lane_s_audit_page()),
        op("get", "/api/v1/blobs/{sha256}", "blob", "Where and when the file of this sha256 appeared: each path of a repository's served trees that held it, from the version that first did, and the versions kept that hold it, in the repositories the caller may read (404 where none has); 50 paths of a repository at most, `more` counting the others ({repo, paths}).")
            .reply(200, "The paths, the earliest first.", sref("BlobSeen")),
        op("get", "/api/v1/doctor", "doctor", "What is wrong with the running server, each finding with what fixes it; nothing is fixed (server admin). The host and its data as pkgpod admin doctor reads them (the data directory, the database's schema and quick_check, the storages' marks, the disks, the signing keys and their expiry, the TLS files, the limit of open files, the admin-password file, the kernel's clock, the last runs, the settings, the deb repositories whose Snapshots line apt ignores or would: a hosted one with urls where a dist's Release has neither an Origin nor a Label (the dist's own, else the repository's), a re-signed versioned mirror whose upstream Release names neither Origin nor Label), and what only the running server knows: its listeners' errors, jobs running long, whether proxies' and mirrors' upstreams answer a HEAD within 5 seconds (warnings only), password logins through a proxy trusted_proxies does not list, failing webhooks.")
            .reply(200, "The findings.", sref("Doctor")),
        op("post", "/api/v1/keys/{name}/rotate", "key_rotate", "Rotate the key to another {to, days?} (server admin): for days (30) both keys sign the Release files of the deb repositories it signs (key.asc then holds both, the Release names both in Signed-By), then the other alone, as the default where this one was and as the key of the repositories that named this one. Other formats stay signed by this key until the end. A key is in one rotation at a time (409).")
            .body("KeyRotate")
            .reply(200, "The key, its rotation set.", sref("Key")),
        op("delete", "/api/v1/keys/{name}/rotate", "key_rotate_cancel", "Take back the rotation of the key (server admin): it signs alone again.")
            .empty(204, "Taken back."),
        // Lane p (P12a): a rotation ended now.
        op("post", "/api/v1/keys/{name}/rotate/end", "key_rotate_end", "End the rotation of the key now, as its end would (server admin): the next key takes its place, as the default where this one was and as the key of the repositories that named this one, and signs alone; what it signs is published again soon. 404 where the key is not being rotated.")
            .reply(200, "The next key, signing in its place.", sref("Key")),
        op("get", "/api/v1/repos/{repo}/export", "export", "A version as one tar, to serve elsewhere with any web server (read): its served tree as its snapshot address serves it (a hosted deb repository's dists' Release files without Valid-Until, signed by its key as it is now, and key.asc), toc.json first (the version, and each file's path, size and sha256 as the tar holds it). The header x-pkgpod-version says the version's number. 409 for a repository that keeps no versions now (a group, a proxy, a mirror without them). A file of the store not read whole ends the answer in an error. Two exports run at once, one for each client (every caller not logged in is one): another is answered 503 with Retry-After.")
            .query("version", string(), "A label, a version number or a time (YYYYMMDDTHHMMSSZ, YYYYMMDD: the version current then); default: the current version.")
            .reply_as(200, "The tar.", "application/x-tar", json!({"type": "string", "description": "A tar (POSIX, with GNU long names)."})),
        op("get", "/api/v1/repos/{repo}/state", "repo_state", "The repository's signed state (read), as /.well-known/pkgpod/state/<repo> on the serving listeners serves it: JSON {type: pkgpod-state, repo, format, serial, issued, expires, current: {version, root}, labels: {<label>: {version, root}}} in an OpenPGP cleartext signature by the repository's key (both keys during a rotation). The serial grows with each change of the current version or the labels; a state is valid for a day and signed anew each hour. 404 for a repository that keeps no versions (a group, a proxy, a mirror without them); 409 where no key signs.")
            .reply_as(200, "The signed state.", "text/plain", json!({"type": "string", "description": "An OpenPGP cleartext-signed JSON document."})),
        op("get", "/api/v1/contents", "contents", "Which packages hold a file, in the deb repositories the caller may read (as apt-file search): hosted ones by the files read from each package's data.tar at its upload (one uploaded before pkgpod read them has them once its dist is published again), mirrors by the Contents files of their dists (an HTTP mirror keeps them with indexes=all). Read as asked, no index kept: hosted repositories first, then mirrors, each by name; at most 200 hits, and what 20 seconds did not reach is named as not searched. Four searches run at once, two for one client (every caller not logged in is one): another is answered 503 with Retry-After.")
            .query("path", string(), "A file's path (a leading / taken too), or a glob: * any run of characters, / included; without a /, a file of that name in any directory (libhello.so*).")
            .query("repo", string(), "Only this repository (404 where the caller may not read it; 400 where it is not a deb hosted repository or mirror).")
            .query("dist", string(), "Only this dist.")
            .query("arch", string(), "Only this architecture (hosted: its packages and the architecture-independent ones).")
            .reply(200, "The packages, hosted repositories' first.", object(
                "Packages holding a file.",
                vec![
                    ("path", text("The path or glob as matched (relative).")),
                    ("results", array(object(
                        "A package holding a file.",
                        vec![
                            ("repo", string()),
                            ("dist", string()),
                            ("component", string()),
                            ("arch", text("The package's architecture (hosted), or the mirror's Contents file's, which lists architecture-independent packages too.")),
                            ("package", string()),
                            ("version", text("Its version; a mirror's newest its Packages index lists, empty where none does.")),
                            ("path", text("The file, relative to /.")),
                        ],
                        &["repo", "dist", "component", "arch", "package", "version", "path"],
                    ))),
                    ("more", text_bool("There were more than 200: narrow the path, or name a repository, dist or architecture.")),
                    ("unsearched", text_strings("The repositories not looked through whole: the time ran out, or their storage is offline.")),
                ],
                &["path", "results", "more", "unsearched"],
            )),
        // Lane g: hooks, held changes.
        op("get", "/api/v1/hooks", "hook_list", "The hooks repositories may pick to check uploads before publishing (hooks_before), each with the repositories that run it (server admin).")
            .reply(200, "The hooks.", array(sref("Hook"))),
        op("post", "/api/v1/hooks", "hook_create", "Add a hook {name, argv | url, secret?, timeout_secs?} (server admin); a name taken is 409.")
            .body("Hook")
            .reply(201, "The hook.", sref("Hook")),
        op("patch", "/api/v1/hooks/{name}", "hook_patch", "Change a hook: what is left out stays (server admin). Deliveries after publishing queued before its URL changed fail; a new secret alone keeps them.")
            .body("HookChange")
            .reply(200, "The hook.", sref("Hook")),
        op("delete", "/api/v1/hooks/{name}", "hook_delete", "Remove a hook (server admin); one a repository runs is 409, naming them.")
            .empty(204, "Removed."),
        op("post", "/api/v1/hooks/{name}/test", "hook_test", "Run a hook on a sample upload: one made-up file (hello-1.0.0.txt) of a made-up repository hello, event test (server admin).")
            .reply(200, "What it said.", sref("HookResult")),
        op("get", "/api/v1/hook-files/{sha256}", "hook_file", "A file an HTTP hook is asked about, by the signed address it was given (no login): one of an upload being checked now or held, of that repository, while the address is good (the hook's time and a minute more); 404 otherwise.")
            .query_required("repo", "The repository's id, as the address gives it.")
            .query_required("exp", "When the address stops being good (unix seconds).")
            .query_required("sig", "Its signature.")
            .reply_as(200, "The file.", "application/octet-stream", json!({"type": "string"})),
        op("get", "/api/v1/repos/{repo}/held", "held_list", "The repository's uploads held for review, oldest first (repository admin). A client's upload to a hosted repository whose checks (scan_secrets, hooks_before) say quarantine is held: answered 202 with X-Pkgpod-Held: <id>, not published until released.")
            .reply(200, "The held changes.", array(sref("HeldChange"))),
        op("get", "/api/v1/repos/{repo}/held/{id}", "held_get", "A held change (repository admin).")
            .reply(200, "The held change.", sref("HeldChange")),
        op("get", "/api/v1/repos/{repo}/held/{id}/files/{path}", "held_file", "A file a held change puts, as a download (repository admin).")
            .reply_as(200, "The file.", "application/octet-stream", json!({"type": "string"})),
        op("post", "/api/v1/repos/{repo}/held/{id}/release", "held_release", "Publish a held change as it was uploaded, its checks not run again; a tag or link moved since is left as it is now (a warning says so). 409, naming the paths, where a file it puts changed since; 409 too where it came through a group (via) whose guard refuses it now (repository admin).")
            .reply(200, "What was done.", sref("Outcome")),
        op("post", "/api/v1/repos/{repo}/held/{id}/reject", "held_reject", "Reject a held change, with a reason {reason?} or an empty body: it goes, never published (repository admin). The reason is kept in the audit log and told to webhooks (rejected).")
            .map(|mut o| {
                o.v["requestBody"] = json!({"required": false, "content": {"application/json": {"schema": object("", vec![
                    ("reason", text("Why it was rejected.")),
                ], &[])}}});
                o
            })
            .reply(200, "The change rejected.", object("", vec![("rejected", integer()), ("summary", string()), ("reason", string())], &["rejected", "summary"])),
        // Lane s (P9b): states, redactions.
        op("get", "/api/v1/repos/{repo}/states", "states", "The package versions of a hosted repository or a proxy that are not available (repository admin): hidden (left out of the indexes, its files served still, as a yank) or quarantined (left out, its files refused, 403), with why, who said so and when. A hosted repository's name a package as its catalog does; a proxy's in its format's key of a name.")
            .reply(200, "The states, by name and version.", array(lane_s_state())),
        op("put", "/api/v1/repos/{repo}/states", "state_set", "Set a package version's state {name, version, state: hidden|quarantined|available, reason?} (repository admin; audited). A hosted repository is published again (\"hide NAME VERSION\"), its indexes made without the versions not available, where its format makes them as a version is committed; the formats that make theirs per request leave them out at once.")
            .map(|mut o| {
                o.v["requestBody"] = json!({"required": true, "content": {"application/json": {"schema": object("", vec![
                    ("name", text("The package, as the catalog names it (or as the format's clients take it as the same).")),
                    ("version", string()),
                    ("state", json!({"type": "string", "enum": ["hidden", "quarantined", "available"]})),
                    ("reason", text("Why; said to a client refused a quarantined version's file.")),
                ], &["name", "version", "state"])}}});
                o
            })
            .reply(200, "What it is now.", object("", vec![
                ("name", string()),
                ("version", string()),
                ("state", json!({"type": "string", "enum": ["hidden", "quarantined", "available"]})),
                ("changed", boolean()),
                ("published", nullable("integer", "The version published again for it, if one was.")),
                ("republish_failed", text("Where publishing it again failed: what happened (the state is set; a republish of the repository finishes it).")),
                ("opened_early", text_bool("A proxy's version its cooldown held back, made available: opened now.")),
                // Lane g (P9f).
                ("open_failed", text("Where opening a proxy's version early failed after its state was taken off: what happened (it is available; its cooldown holds it until it is made available again).")),
            ], &["name", "version", "state", "changed", "published"])),
        op("get", "/api/v1/repos/{repo}/redactions", "redactions", "The redacted blobs of a hosted repository or a proxy (repository admin), the latest first: each answers 410 at every address of the repository, with why (X-Pkgpod-Why); garbage collection keeps it.")
            .reply(200, "The redactions.", array(lane_s_redaction())),
        op("post", "/api/v1/repos/{repo}/redactions", "redact", "Redact a blob {path | sha256, reason?} (repository admin; audited): by a path of the current version (its state tree, else its served one) or of a proxy's cache, or by the sha256 of a file the repository holds or held.")
            .map(|mut o| {
                o.v["requestBody"] = json!({"required": true, "content": {"application/json": {"schema": object("", vec![
                    ("path", text("A path of the repository.")),
                    ("sha256", text("A blob's sha256 (64 hex digits).")),
                    ("reason", text("Why; said to a client refused it.")),
                ], &[])}}});
                o
            })
            .reply(200, "The redaction; new: whether it was not redacted before.", lane_s_redaction()),
        op("delete", "/api/v1/repos/{repo}/redactions/{sha256}", "unredact", "Serve a redacted blob again (repository admin; audited).")
            .empty(204, "Served again."),
        op("post", "/api/v1/repos/{repo}/names/claim", "name_claim", "Claim a package name {name} for a hosted repository (repository admin; audited): its first upload is let through though a proxy of its format saw the name upstream first (protect_names), and those proxies fetch it no more.")
            .map(|mut o| {
                o.v["requestBody"] = json!({"required": true, "content": {"application/json": {"schema": object("", vec![
                    ("name", text("The package name.")),
                ], &["name"])}}});
                o
            })
            .reply(200, "The name, in its format's key; changed: whether it was not held so already.", object("", vec![
                ("name", string()),
                ("changed", boolean()),
            ], &["name", "changed"])),
        // Lane b (P9c): a name let go.
        op("delete", "/api/v1/repos/{repo}/names/{name}", "name_release", "Release a package name of a hosted repository (repository admin; audited), once no version the repository keeps (by retention or a label) has it: the name is held there no more (uploaded or claimed), so proxies of its format fetch it again. 409, naming the versions, while some are left.")
            .reply(200, "The name released, in its format's key.", object("", vec![
                ("name", string()),
                ("released", boolean()),
            ], &["name", "released"])),
        // Lane u (P9d): the package named "claim" let go.
        op("delete", "/api/v1/repos/{repo}/names/claim", "claim_release", "Release the package name claim, as DELETE /api/v1/repos/{repo}/names/{name} releases another (the path is that of a claim's POST).")
            .reply(200, "The name released, in its format's key.", object("", vec![
                ("name", string()),
                ("released", boolean()),
            ], &["name", "released"])),
        op("get", "/api/v1/repos/{repo}/redactions/{sha256}/file", "redacted_file", "A redacted blob, for the repository's admins to look at: as an attachment, kept by no cache; each download audited.")
            .reply_as(200, "The file.", "application/octet-stream", json!({"type": "string", "format": "binary"})),
        // Lane x (P9c): explain.
        op("get", "/api/v1/repos/{repo}/explain", "explain", "Why the repository does not serve a package's versions, or serves them in part (a reader of it): for each version (or the one asked) its reasons, each a kind and a sentence (what a client is told: a 403's or a 410's words); and of the name, a proxy refusing a name a hosted repository publishes, a claim, publish_rules, a name fetched upstream first. Through a group, which member answers for the name and that member's reasons. Who set a state and when, why a version is hidden, a cooldown's times and held changes only to the repository's admins.")
            .query_required("name", "The package's name, as its clients name it.")
            .query("version", string(), "One version (default: every version the repository knows of).")
            .reply(200, "Why.", sref("Explanation")),
        // Lane x (P9c): share links.
        op("post", "/api/v1/repos/{repo}/share", "share_create", "Make a share link to one file of the repository (a writer of it: a hosted repository, or a mirror that keeps versions): whoever has its address downloads that file at GET /share/<token> on this listener (or, where the repository has an address of its own, at GET /.well-known/pkgpod/share/<token> on that address's host), without logging in, until it expires and at most max_uses times. Its path is a file of the current version, read when the link is used, or of version n (@<n>/<path>); the file is downloaded under the name the format's clients get it by (npm's <name>-<version>.tgz). The token is answered once; only its sha256 is kept. Audited (kind share).")
            .body("ShareCreate")
            .reply(201, "The link, its token and address once.", sref("ShareLink")),
        op("get", "/api/v1/repos/{repo}/share", "share_list", "The repository's share links, the oldest first (a writer of it); none's token.")
            .reply(200, "The links.", array(sref("ShareLink"))),
        op("delete", "/api/v1/repos/{repo}/share/{id}", "share_revoke", "Revoke a share link (a writer of the repository): its address answers 404 from now on. Audited (kind share).")
            .empty(204, "Revoked."),
        // Lane x (P9c): repository tokens.
        op("post", "/api/v1/repos/{repo}/tokens", "repo_token_create", "Make a repository token (its admins; not of a group): a token of no user that reads this repository alone, as anyone given it, whatever is granted (not a group the repository is a member of, never a write, nothing of an admin's), acting as <name> (repo token). A name is the repository's once; it lasts no longer than the token that makes it. The token is shown once. Audited. A dump made with --tokens carries it.")
            .body("RepoTokenCreate")
            .reply(201, "The token and its description.", object("", vec![
                ("token", text("The secret: shown once.")),
                ("info", sref("RepoToken")),
            ], &["token", "info"])),
        op("get", "/api/v1/repos/{repo}/tokens", "repo_tokens", "The repository's tokens, the oldest first (its admins); none's secret.")
            .reply(200, "The tokens.", array(sref("RepoToken"))),
        op("delete", "/api/v1/repos/{repo}/tokens/{id}", "repo_token_revoke", "Revoke a repository token (its admins): it is refused from now on. Audited. Deleting the repository, or making one of its name, revokes them all.")
            .empty(204, "Revoked."),
        // Lane h (P9g): a hook's deliveries after publishing.
        op("get", "/api/v1/hooks/{name}/deliveries", "hook_deliveries", "A hook's last 50 deliveries after publishing (a version of a repository that names it in hooks_after), newest first, as a webhook's are listed: what it was sent, its state, how many tries, the last one's HTTP status (an HTTP hook's) and error, and when (server admin). A failed try is made again after 1, 5, 30 and 120 minutes.")
            .reply(200, "The deliveries.", array(sref("Delivery"))),
        // Lane h (P9h): one of them sent again.
        op("post", "/api/v1/hooks/{name}/deliveries/{id}/retry", "hook_retry", "Send a hook's delivery after publishing again, now, whatever its state, as a webhook's is (server admin): a command run again, an HTTP hook posted where its URL is now. A delivery of another hook, or none, is 404.")
            .empty(202, "Queued."),
        // Lane a (P10b): one's own two-step sign-in, from a console
        // session only.
        op("get", "/api/v1/me/two-step", "two_step_get", "One's own two-step sign-in: whether an authenticator app is on, the security keys, how many recovery codes are left, whether the server's two_factor asks it of one. From a console session only (never a token or a password: 403).")
            .reply(200, "What is on.", sref("TwoStep")),
        op("post", "/api/v1/me/totp", "totp_begin", "Set up an authenticator app: a new seed, kept unconfirmed (in place of one not confirmed) for 10 minutes, for this session alone to confirm (POST /api/v1/me/totp/confirm); refused (409) while one is on. One who has a second step on gives one of them {code or key}, as DELETE /api/v1/me/totp takes it; the first needs none. From a console session, or one that may only turn two-step sign-in on.")
            .body("Step")
            .reply(201, "The seed to scan or type in.", sref("TotpEnrolment")),
        op("post", "/api/v1/me/totp/confirm", "totp_confirm", "Turn the authenticator app this session set up (in the last 10 minutes; 409 otherwise) on by its first code {code}. The first second step turned on also makes 10 recovery codes, answered once; a session that could only turn two-step sign-in on is then a full one (its cookie set again). A code that does not match is 400 with field code.")
            .body("Code")
            .reply(200, "The recovery codes made (none when another second step was on already).", sref("RecoveryCodes")),
        op("delete", "/api/v1/me/totp", "totp_delete", "Turn the authenticator app off {code or key}, with one current step: a code of the app or a recovery code (a wrong one is 401 second_factor, counted as at sign-in), or a security key's answer to POST /api/v1/me/keys/challenge. With the last second step the recovery codes go too; refused (403) first while the server's two_factor asks one of the user and nothing else is on.")
            .body("Step")
            .empty(204, "Turned off."),
        op("post", "/api/v1/me/recovery-codes", "recovery_codes_new", "New recovery codes {code or key}, with one current step (as DELETE /api/v1/me/totp takes it): the old ones stop working. Only while two-step sign-in is on (409 otherwise).")
            .body("Step")
            .reply(200, "The new codes, shown once.", sref("RecoveryCodes")),
        op("post", "/api/v1/me/keys/options", "keys_options", "Options for navigator.credentials.create() to register a security key (binary values in base64url, as PublicKeyCredential.parseCreationOptionsFromJSON takes them); the challenge is kept on the session, for POST /api/v1/me/keys alone. One who has a second step on gives one of them {code or key}, as DELETE /api/v1/me/totp takes it; the first needs none. Refused (409) first without console_url, the keys' relying party. From a console session, or one that may only turn two-step sign-in on.")
            .body("Step")
            .reply(200, "The options.", any("PublicKeyCredentialCreationOptions in JSON.")),
        op("post", "/api/v1/me/keys", "key_add", "Register a security key {name, client_data_json, attestation_object} (base64url) answering the session's challenge (taken, matched or not); a key registered already is refused (409). The first second step turned on also makes 10 recovery codes, answered once; a session that could only turn two-step sign-in on is then a full one.")
            .body("KeyAdd")
            .reply(201, "The key, and the recovery codes made (none when another second step was on already).", sref("KeyAdded")),
        op("patch", "/api/v1/me/keys/{id}", "key_rename", "Rename one's own security key {name}.")
            .body("KeyName")
            .reply(200, "The key.", sref("SecurityKey")),
        op("delete", "/api/v1/me/keys/{id}", "key_delete", "Remove one's own security key {code or key}, with one current step (as DELETE /api/v1/me/totp takes it; the key removed may answer). With the last second step the recovery codes go too; refused (403) first while the server's two_factor asks one of the user and nothing else is on.")
            .body("Step")
            .empty(204, "Removed."),
        // Lane a (P10b): one's sessions; a server admin's resets; who a
        // two_factor value would ask.
        op("get", "/api/v1/me/sessions", "my_sessions", "One's console sessions not expired, the latest first, the one asking marked current (none, asked with a token).")
            .reply(200, "The sessions.", array(sref("Session"))),
        op("delete", "/api/v1/me/sessions", "my_sessions_end", "End one's console sessions but the one asking (asked with a token: all of them). Audited as a logout.")
            .reply(200, "How many ended.", sref("Ended")),
        op("delete", "/api/v1/me/sessions/{id}", "my_session_end", "End one of one's console sessions, by its id from GET /api/v1/me/sessions. Audited as a logout.")
            .empty(204, "Ended."),
        op("delete", "/api/v1/users/{user}/sessions", "user_sessions_end", "End every console session of a user (server admins). Audited as a logout.")
            .reply(200, "How many ended.", sref("Ended")),
        op("delete", "/api/v1/users/{user}/two-step", "user_two_step_reset", "Turn off a user's two-step sign-in (server admins): its authenticator app, security keys and recovery codes, whatever two_factor says. Audited. On the server's machine without the API: pkgpod admin reset-2fa.")
            .reply(200, "What was turned off.", sref("TwoStepReset")),
        op("get", "/api/v1/settings/two-factor-preview", "two_factor_preview", "The users two_factor set to ?value= (off, admins or everyone) would ask to turn two-step sign-in on before their password does anything else: enabled, with a password, without a second step (server admins).")
            .reply(200, "Who.", sref("TwoFactorPreview")),
        // Lane b (P10b): sign-in integrations and their group rules.
        op("get", "/api/v1/signin", "signins", "The sign-in integrations (server admin), by name; none's secret, only whether it is set.")
            .reply(200, "The integrations.", array(sref("Signin"))),
        op("post", "/api/v1/signin", "signin_create", "Add a sign-in integration (server admin): an outside provider people sign in at (google, github, gitea for Gitea and Forgejo, oidc for any OpenID provider), or an LDAP directory that checks passwords (ldap). A provider's needs console_url set first: it sends people back to <console_url>/login/sso/<name>/callback, made of that alone; Google and GitHub need only the client id and secret, Gitea and Forgejo their issuer too, any OpenID provider its issuer (a secret if it gave one). Its addresses are https, or http on the loopback; plain http elsewhere only with allow_http (warned of: its client secret then crosses the network unencrypted). Nothing is fetched as it is set. The secret is kept sealed and never answered. Audited (kind signin).")
            .body("SigninCreate")
            .reply(201, "The integration, with warnings when it has any.", sref("Signin")),
        op("get", "/api/v1/signin/{name}", "signin_get", "A sign-in integration (server admin).")
            .reply(200, "The integration.", sref("Signin")),
        op("patch", "/api/v1/signin/{name}", "signin_patch", "Change a sign-in integration (server admin): config merged into its own (null takes a member out), a new secret (empty: none), auto_signup, allow_http, enabled; what is left out stays. Its kind stays. Checked as when it is added. Audited (kind signin).")
            .body("SigninPatch")
            .reply(200, "The integration, with warnings when it has any.", sref("Signin")),
        op("delete", "/api/v1/signin/{name}", "signin_delete", "Remove a sign-in integration (server admin): its linked accounts and group rules go, and the team members its rules put in teams. Audited (kind signin).")
            .empty(204, "Removed."),
        op("get", "/api/v1/signin/{name}/groups", "signin_groups", "A sign-in integration's group rules (server admin), in order: the outside groups whose members its sign-ins put in a team.")
            .reply(200, "The rules.", array(sref("SigninRule"))),
        op("put", "/api/v1/signin/{name}/groups", "signin_groups_put", "Set a sign-in integration's group rules, in place of those it had (server admin): a list of {pattern, team, role}. At each sign-in through it, a user in an outside group a pattern matches (* any run of characters, letters as written; Gitea, Forgejo and GitHub name groups org and org:team) is put in the team with the higher role of the rules that match, and taken out of the teams it put them in that no rule gives any more; members added by hand are never changed. A sign-in whose provider gives no group list leaves them as they are. Audited (kind signin).")
            .body("SigninRules")
            .reply(200, "The rules as kept.", array(sref("SigninRule"))),
        // Lane b (P10b): linked accounts.
        op("get", "/api/v1/me/identities", "my_identities", "Your linked accounts: your accounts at sign-in integrations' providers you sign in with (linked from the console's My account, or made by a sign-in with auto_signup).")
            .reply(200, "The linked accounts, by integration.", array(sref("Identity"))),
        op("delete", "/api/v1/me/identities/{id}", "my_identity_delete", "Unlink one of your linked accounts: refused (409) when it would leave you no way to sign in (no password, no other linked account), and (403) with a token other than one of role admin that names no repository. Audited (identity unlink).")
            .empty(204, "Unlinked."),
        op("get", "/api/v1/users/{user}/identities", "user_identities", "A user's linked accounts (server admin).")
            .reply(200, "The linked accounts, by integration.", array(sref("Identity"))),
        op("delete", "/api/v1/users/{user}/identities/{id}", "user_identity_delete", "Unlink a user's linked account (server admin), even their only way to sign in: no_way_in then says so. Audited (identity unlink).")
            .reply(200, "Unlinked.", object("", vec![("no_way_in", text_bool("The user may sign in but has no way to: no password, and no account linked at an enabled sign-in integration. A warning, not a refusal: give it a password (password), then it links its accounts again."))], &["no_way_in"])),
        // Lane c (P10b): a master token's token for a host.
        op("post", "/api/v1/tokens/host", "host_token_create", "A host's token {host, expires_days?}, sent with a master token alone (Bearer): role read, the master's repositories, until the master expires at the latest (or expires_days, if sooner). The same host again replaces its token: the one made before is refused from then on. Deleting the master deletes its hosts' tokens. Any other credential is refused as a wrong token (401). Its body, read before anyone is known, is at most 64 KiB (413) and comes whole within 10 seconds (408). Audited.")
            .body("HostTokenCreate")
            .reply(201, "The token and its description.", object("", vec![
                ("token", text("The secret, shown only now.")),
                ("info", sref("Token")),
                ("replaced", text_bool("The host's token made before was revoked.")),
            ], &["token", "info", "replaced"])),
        // Lane c (P10b): a device's login (RFC 8628).
        op("post", "/api/v1/device", "device_start", "A device's login asked for {name}; no credential: the device shows user_code and verification_uri, where someone signed in to the console approves or denies it, and asks POST /api/v1/device/token every interval seconds meanwhile. Only where the server setting device_login is on (else 403) and console_url is set (else 404). Its body, read before anyone is known, is at most 64 KiB (413) and comes whole within 10 seconds (408).")
            .body("DeviceStart")
            .reply(200, "The device's codes.", sref("DeviceCodes")),
        op("post", "/api/v1/device/token", "device_token", "A device's ask for its token {device_code}; no credential. Until someone decides, 400 with code authorization_pending (slow_down: asked again within interval seconds); denied, access_denied; expired or used already, expired_token. Approved, the approver's login token (role write, 90 days, named device <name>), once. As POST /api/v1/device, only where device logins are on.")
            .body("DeviceToken")
            .reply(200, "The token and its description.", sref("TokenCreated")),
        // Lane c (P10b): tokens' and people's care.
        op("get", "/api/v1/settings/token-idle-preview", "token_idle_preview", "The tokens token_idle_days at days would have the daily cleanup revoke now (server admins): of users (token create, pkgpod login), masters (counting their hosts' uses) and hosts, unused for that many days (never used: since made); trust rules' and repositories' tokens are left out.")
            .query_required("days", "1 to 3650.")
            .reply(200, "What it would revoke.", sref("TokenIdlePreview")),
        op("get", "/api/v1/access-review", "access_review", "Who and what reaches the repository repo, or every one: grants, team members, tokens, trust rules and hooks, each with its last use, flagged never_used, unused_90_days, no_expiry (a token) or no_two_step (an admin without two-step sign-in). Server admins see every repository's and the server admins; a repository's admins see their repositories' (without repo: each they administer), naming no other repository. The address a token was last used from is in its detail for server admins alone.")
            .query("repo", string(), "A repository; left out: every one the caller may review.")
            .reply(200, "The review.", sref("AccessReview")),
        op("get", "/api/v1/users/{user}/offboard", "offboard_get", "What offboarding the user would do (server admins): disable it, end its console sessions, revoke its tokens and the device codes it approved, keep its linked accounts until it is let back in, take it out of the teams a sign-in integration put it in; the trust rules acting as it and the repositories it is the only admin of are named and left as they are.")
            .reply(200, "The plan.", sref("Offboard")),
        op("post", "/api/v1/users/{user}/offboard", "offboard_post", "Offboards the user as GET plans it, in one change (server admins); audited. The last server admin is not offboarded (400).")
            .reply(200, "What was done.", sref("Offboard")),
        // Lane d (P10b): what a repository holds, and its quota.
        op("get", "/api/v1/repos/{repo}/usage", "repo_usage", "What the repository holds as last measured (a reader of it): a hosted one's bytes, blobs and versions, with its held uploads and files' versions, when it was measured (null: never yet), and used, the last measure with what was committed since; its quota (quota_mib in bytes, null: none), whether it refuses uploads past it, and level (under, warn from 90%, over). A hosted repository with a quota is measured in the background after a commit, at most once every 10 minutes. Proxies keep max_mib; mirrors are shown, not limited.")
            .reply(200, "What it holds.", lane_d_usage()),
        op("post", "/api/v1/repos/{repo}/usage/measure", "repo_usage_measure", "Measure what the hosted repository holds now (its admins), and answer it as GET usage does. Run after removing packages from a repository past its quota: what is refused is judged by the last measure.")
            .reply(200, "What it holds now.", lane_d_usage()),
        // Lane a (P10c): a challenge for one's security key to answer
        // before a change of one's second steps.
        op("post", "/api/v1/me/keys/challenge", "key_challenge", "Options for navigator.credentials.get() with one's own security keys (binary values in base64url, as PublicKeyCredential.parseRequestOptionsFromJSON takes them), the challenge kept on the session: the answer goes in key of the body of DELETE /api/v1/me/totp, POST /api/v1/me/recovery-codes or DELETE /api/v1/me/keys/{id}. From a full console session; refused (409) without console_url or a key.")
            .reply(200, "The options.", any("PublicKeyCredentialRequestOptions in JSON.")),
        // Lane s (P11a): a repository's audit rows, asked.
        lane_s_audit_filters(op("get", "/api/v1/repos/{repo}/audit", "repo_audit", "What was done to the repository (its uploads, changes, settings, labels, rights, share links), newest first, as the filters ask (its admins): as its Activity tab shows it (what the checks before publishing said, to its admins alone; members and addresses of settings rows as the caller sees them), never with a client address."))
            .reply(200, "A page of rows, and the next one's before.", lane_s_audit_page()),
        // Lane s (P11a): the token a request is made with, deleted.
        op("delete", "/api/v1/me/token", "me_token_delete", "Delete the token this request is made with, whatever its kind (a user's, a login's, a host's, one a trust rule gave, a repository's), audited as its kind's deletes are; it works no more. A console session or a password is no token (400).")
            .empty(204, "Deleted."),
        // Lane s (P11a): the upstreams a new repository may start from.
        op("get", "/api/v1/presets", "presets", "The upstreams a mirror or proxy may be made of (POST /api/v1/repos with preset), each with the settings it fills; no credentials needed.")
            .reply(200, "The presets.", array(lane_s_preset())),
        // Lane s (P11a): what each server setting is.
        op("get", "/api/v1/settings/schema", "settings_schema", "What each setting GET and PATCH /api/v1/settings show and set is, for a client that builds its options from the server; no credentials needed.")
            .reply(200, "The settings, in the order they are shown.", array(lane_s_setting())),
        // Lane s (P11a): whether a repository's addresses reach it here.
        op("post", "/api/v1/repos/{repo}/addresses/check", "addresses_check", "Check each of the repository's addresses (its urls; its admins): what its name resolves to, whether TLS is right (https), and whether a request to it reaches this repository here (a one-time token asked for at <address>.pkgpod-check/<token> through the server's egress, which answers it for that token alone). A refusal by the egress rules (upstream_allow) is a result. Each address is waited for 5 s, the whole check 30 s; one check of a repository at a time (409 while one runs).")
            .reply(200, "Each address, checked.", lane_s_address_check()),
        // Lane k (P12a): the server's logo.
        op("put", "/api/v1/settings/logo", "logo_put", "Set the logo beside the server's name in the console, on public repository pages and on host pages (server admins): an SVG (without a document type) or a PNG of at most 64 KiB, as the body; audited by its version, kind and size. Anyone reads it at /ui/logo of the console and at /.well-known/pkgpod/logo of every serving host, as an image whose scripts never run.")
            .map(|mut o| {
                let image = json!({"schema": {"type": "string", "format": "binary"}});
                o.v["requestBody"] = json!({"required": true, "description": "The logo.",
                    "content": {"image/svg+xml": image, "image/png": image}});
                o
            })
            .reply(200, "The logo set.", lane_k_logo()),
        op("delete", "/api/v1/settings/logo", "logo_delete", "Remove the logo (server admins): pkgpod's own square is shown again; audited.")
            .reply(200, "No logo.", lane_k_logo()),
    ]
}

/// Lane k (P12a): the logo set, or none.
fn lane_k_logo() -> Value {
    object(
        "The server's logo.",
        vec![(
            "logo",
            json!({"oneOf": [{"type": "null"}, object(
                "Its version (the first 12 hex digits of its sha256, as ?v= names it), kind and size.",
                vec![
                    ("version", string()),
                    ("kind", json!({"type": "string", "enum": ["svg", "png"]})),
                    ("bytes", json!({"type": "integer"})),
                ],
                &["version", "kind", "bytes"],
            )]}),
        )],
        &["logo"],
    )
}

/// Lane s (P11a): what a check of a repository's addresses found.
fn lane_s_address_check() -> Value {
    let one = object(
        "",
        vec![
            (
                "address",
                nullable(
                    "string",
                    "The address (urls); null: the line saying the check was stopped.",
                ),
            ),
            (
                "dns",
                json!({"type": ["array", "null"], "items": {"type": "string"}, "description": "What its name resolves to (an address, itself); null: not looked up."}),
            ),
            (
                "tls",
                nullable(
                    "string",
                    "Of an https address: ok, or what is wrong (TLS: ...); null: not https, or not reached.",
                ),
            ),
            (
                "reaches",
                json!({"type": "boolean", "description": "Whether a request to it reaches this repository here."}),
            ),
            (
                "status",
                json!({"type": ["integer", "null"], "description": "The HTTP status its request got."}),
            ),
            (
                "reason",
                text(
                    "Why, in a line: it reaches this repository here; the name points elsewhere; TLS: the certificate is for another name; no answer in 5 s; pkgpod's egress rules refuse it.",
                ),
            ),
        ],
        &["address", "reaches", "reason"],
    );
    object(
        "",
        vec![
            ("repo", string()),
            (
                "ok",
                json!({"type": "boolean", "description": "Every address reaches it (none: false)."}),
            ),
            (
                "note",
                nullable("string", "Said where it has no addresses of its own."),
            ),
            ("addresses", array(one)),
        ],
        &["repo", "ok", "note", "addresses"],
    )
}

/// Lane s (P11a): what an upload's dry run would do.
fn lane_s_dry_run() -> Value {
    let file = object(
        "",
        vec![
            ("path", text("Where it would be in the repository's tree.")),
            ("size", integer()),
            (
                "name",
                nullable("string", "The package it is of, as the format reads it."),
            ),
            (
                "version",
                nullable("string", "Its version, as the format reads it."),
            ),
            (
                "extra",
                nullable(
                    "string",
                    "What else the format says of it (a deb's dist, component and architecture; an rpm's architecture).",
                ),
            ),
            (
                "replaces",
                json!({"type": "boolean", "description": "Whether a file is at its path already."}),
            ),
        ],
        &["path", "size", "name", "version", "extra", "replaces"],
    );
    object(
        "DryRun",
        vec![
            ("dry_run", boolean()),
            ("repo", text("The repository it would go to.")),
            ("format", string()),
            (
                "committed",
                json!({"type": "boolean", "description": "false: nothing was committed."}),
            ),
            (
                "hooks",
                text("That no hook was called, and the built-in secret scanner ran."),
            ),
            (
                "would",
                json!({"type": "string", "enum": ["publish", "hold", "nothing", "refuse"], "description": "publish: a new version; hold: held for review by the repository's checks (message says why); nothing: no change; refuse: refused with status, code and error as the upload would be."}),
            ),
            ("status", integer()),
            ("code", string()),
            ("error", string()),
            ("message", string()),
            ("summary", string()),
            ("warnings", strings()),
            ("files", array(file)),
        ],
        &[
            "dry_run",
            "repo",
            "format",
            "committed",
            "hooks",
            "would",
            "files",
        ],
    )
}

/// Lane s (P11a): a preset.
fn lane_s_preset() -> Value {
    object(
        "",
        vec![
            (
                "name",
                text("Its name, which a repository made from it takes when it is given none."),
            ),
            ("title", text("What people call it.")),
            ("format", string()),
            ("kind", sref("Kind")),
            (
                "settings",
                json!({"type": "object", "description": "The settings it fills (GET /api/v1/formats): a mirror's source and what it mirrors, a proxy's upstream."}),
            ),
        ],
        &["name", "title", "format", "kind", "settings"],
    )
}

/// Lane s (P11a): what a server setting is.
fn lane_s_setting() -> Value {
    object(
        "",
        vec![
            ("name", string()),
            (
                "kind",
                json!({"type": "string", "enum": ["count", "flag", "text", "items"], "description": "A whole number from 0 to max, on or off, a text (an empty one clears it), or a list (none clears it)."}),
            ),
            ("help", text("What it is.")),
            ("default", any("Its value when not set (a text's: null).")),
            ("max", text_int("A count's most.")),
            ("zero", text("What a count's 0 means.")),
            (
                "choices",
                text_strings(
                    "The values a text takes, where they are a few words; none: any its check takes.",
                ),
            ),
            (
                "deprecated",
                nullable("string", "Why it is going away; null for one that stays."),
            ),
        ],
        &["name", "kind", "help", "default", "deprecated"],
    )
}

/// Lane s (P11a): the filters of the audit log's readers.
fn lane_s_audit_filters(o: Op) -> Op {
    o.query("who", string(), "Rows of this actor, as written (a user, trust:<rule>, <name> (repo token)).")
        .query("kind", json!({"type": "string", "enum": crate::auth::AUDIT_KINDS}), "Rows done to this kind of thing.")
        .query("target", string(), "Rows whose target holds this text.")
        .query("since", string(), "Rows written from then: RFC 3339 (2026-12-14T09:30:00Z), or a day (2026-12-14, from its start in UTC).")
        .query("until", string(), "Rows written before then: RFC 3339, or a day (2026-12-14: that day whole, in UTC).")
        .query("before", integer(), "Rows older than this row id: the next of the answer before.")
        .query("limit", integer(), "At most this many rows (default 100, 1 to 500).")
}

/// Lane s (P11a): a page of the audit log.
fn lane_s_audit_page() -> Value {
    object(
        "",
        vec![
            ("rows", array(sref("AuditEntry"))),
            (
                "next",
                nullable(
                    "integer",
                    "The before of the next page; null after the last.",
                ),
            ),
        ],
        &["rows", "next"],
    )
}

/// One current second step (lane a, P10c): a code, or a security key's
/// answer.
fn lane_a_step() -> Value {
    object(
        "One of: code, or key.",
        vec![
            (
                "code",
                text(
                    "A code from the authenticator app (spaces and dashes are left out), or a recovery code.",
                ),
            ),
            ("key", sref("KeyAssertion")),
        ],
        &[],
    )
}

/// A security key's answer to the session's challenge (lane a, P10c).
fn lane_a_key_assertion() -> Value {
    object(
        "What navigator.credentials.get() answered, base64url.",
        vec![
            ("credential_id", text("rawId.")),
            ("client_data_json", text("response.clientDataJSON.")),
            ("authenticator_data", text("response.authenticatorData.")),
            ("signature", text("response.signature.")),
        ],
        &[
            "credential_id",
            "client_data_json",
            "authenticator_data",
            "signature",
        ],
    )
}

/// A linked account (lane b).
fn lane_b_identity() -> Value {
    object(
        "An account at a sign-in integration's provider, linked to a user by the provider's id of it.",
        vec![
            ("id", integer()),
            ("integration", text("The sign-in integration's name.")),
            (
                "kind",
                json!({"type": "string", "enum": ["google", "github", "gitea", "oidc", "ldap"]}),
            ),
            (
                "subject",
                text("The provider's id of the account, which does not change."),
            ),
            (
                "username",
                nullable("string", "Its user name there, as last seen."),
            ),
            ("created", integer()),
            ("used", nullable("integer", "When it last signed in.")),
        ],
        &[
            "id",
            "integration",
            "kind",
            "subject",
            "username",
            "created",
            "used",
        ],
    )
}

/// A sign-in integration as answered (lane b).
fn lane_b_signin() -> Value {
    object(
        "A sign-in integration; never its secret.",
        vec![
            (
                "name",
                text("Its name: in its sign-in page's address, and its users' linked accounts."),
            ),
            (
                "kind",
                json!({"type": "string", "enum": ["google", "github", "gitea", "oidc", "ldap"], "description": "google, github, gitea (Gitea and Forgejo), oidc (any OpenID provider) or ldap."}),
            ),
            ("config", sref("SigninConfig")),
            (
                "secret_set",
                text_bool("Whether its client secret (or LDAP service password) is set."),
            ),
            (
                "auto_signup",
                text_bool(
                    "One who signs in there first, with no account linked, is made a user of that name with no role (refused when the name is taken: an admin links it).",
                ),
            ),
            (
                "allow_http",
                text_bool(
                    "Its addresses may be plain http (its secret then crosses the network unencrypted).",
                ),
            ),
            (
                "enabled",
                text_bool("Offered at the login page, and taken."),
            ),
            ("created", integer()),
            (
                "redirect_uri",
                nullable(
                    "string",
                    "Where a provider sends people back to (register it with the provider): of console_url; null for LDAP or without console_url.",
                ),
            ),
            ("rules", text_int("How many group rules it has.")),
            (
                "warnings",
                text_strings("What to know of it as it was set (plain http)."),
            ),
        ],
        &[
            "name",
            "kind",
            "config",
            "secret_set",
            "auto_signup",
            "allow_http",
            "enabled",
            "created",
            "redirect_uri",
            "rules",
        ],
    )
}

/// A sign-in integration's settings (lane b).
fn lane_b_signin_config() -> Value {
    let ldap = object(
        "An LDAP directory's settings: ldaps://, or ldap:// with StartTLS (plain only on the loopback).",
        vec![
            ("url", text("ldaps://host[:port] or ldap://host[:port].")),
            (
                "plain",
                text_bool("Plain LDAP without StartTLS: a directory on the loopback alone."),
            ),
            (
                "user_dn",
                text("A user's DN, {user} for the name: bound to directly."),
            ),
            (
                "bind_dn",
                text(
                    "A service account's DN, which searches for users (its password is the secret).",
                ),
            ),
            ("base", text("Where users are searched.")),
            (
                "filter",
                text("What users are searched with, {user} for the name; default (uid={user})."),
            ),
            ("username_attr", text("Default uid.")),
            ("email_attr", text("Default mail.")),
            (
                "subject_attr",
                text(
                    "An attribute that stays when the entry moves (entryUUID, objectGUID); default the DN.",
                ),
            ),
            (
                "group_attr",
                text("The attribute naming groups by DN; default memberOf."),
            ),
            ("group_base", text("A group search's base.")),
            (
                "group_filter",
                text("A group search's filter, {dn} and {user} for the user's."),
            ),
            ("group_name_attr", text("A group's name; default cn.")),
            (
                "timeout",
                text_int("Seconds for connecting and each operation; default 10, at most 300."),
            ),
        ],
        &[],
    );
    object(
        "How a sign-in reaches its provider.",
        vec![
            ("client_id", text("The client id the provider gave.")),
            (
                "issuer",
                text("Gitea, Forgejo and any OpenID provider: its issuer."),
            ),
            (
                "enterprise_url",
                text("GitHub Enterprise Server's address; empty: github.com."),
            ),
            (
                "scopes",
                text_strings("Scopes asked for besides the kind's."),
            ),
            (
                "groups_claim",
                text("Any OpenID provider: the claim its groups are in (GitLab: groups_direct)."),
            ),
            ("ldap", ldap),
        ],
        &[],
    )
}

/// A sign-in integration asked for (lane b).
fn lane_b_signin_create() -> Value {
    object(
        "",
        vec![
            ("name", text("Letters, digits, '-', '_', '.', '@'.")),
            (
                "kind",
                json!({"type": "string", "enum": ["google", "github", "gitea", "oidc", "ldap"]}),
            ),
            ("config", sref("SigninConfig")),
            (
                "secret",
                text("Written only: the client secret, or an LDAP service account's password."),
            ),
            ("auto_signup", json!({"type": "boolean", "default": false})),
            ("allow_http", json!({"type": "boolean", "default": false})),
            ("enabled", json!({"type": "boolean", "default": true})),
        ],
        &["name", "kind"],
    )
}

/// A change of a sign-in integration (lane b).
fn lane_b_signin_patch() -> Value {
    object(
        "",
        vec![
            (
                "config",
                json!({"type": "object", "description": "Merged into its config (RFC 7396: null takes a member out)."}),
            ),
            ("secret", text("Written only: a new secret; empty: none.")),
            ("auto_signup", boolean()),
            ("allow_http", boolean()),
            ("enabled", boolean()),
        ],
        &[],
    )
}

/// A group rule (lane b).
fn lane_b_signin_rule() -> Value {
    object(
        "",
        vec![
            (
                "pattern",
                text(
                    "Outside groups (* any run of characters): org, org:team, a directory's group.",
                ),
            ),
            ("team", text("The team they are put in.")),
            (
                "role",
                json!({"type": "string", "enum": ["member", "admin"], "default": "member"}),
            ),
        ],
        &["pattern", "team"],
    )
}

/// What token_idle_days would revoke (lane c, P10b).
fn lane_c_idle_preview() -> Value {
    let idle = object(
        "",
        vec![
            ("id", integer()),
            ("user", string()),
            ("name", text("Its name; a host token's, its host.")),
            ("kind", text("user, login, master or host.")),
            ("created", integer()),
            ("used", nullable("integer", "Its last use; null: never.")),
            ("used_addr", nullable("string", "Where from, where known.")),
            (
                "last",
                text_int(
                    "Its last use, or when it was made if never used; a master's counts its hosts'.",
                ),
            ),
            ("expires", nullable("integer", "Unix time; null: never.")),
        ],
        &[
            "id",
            "user",
            "name",
            "kind",
            "created",
            "used",
            "used_addr",
            "last",
            "expires",
        ],
    );
    object(
        "",
        vec![("days", integer()), ("tokens", array(idle))],
        &["days", "tokens"],
    )
}

/// The access review (lane c, P10b).
fn lane_c_access_review() -> Value {
    let item = object(
        "",
        vec![
            (
                "kind",
                json!({"type": "string", "enum": ["grant", "admin", "member", "token", "trust", "hook"]}),
            ),
            (
                "subject",
                text(
                    "user:NAME or team:NAME (a grant, a server admin), a member's name, a token as USER/NAME, a trust rule's or a hook's name.",
                ),
            ),
            (
                "repo",
                nullable(
                    "string",
                    "The repository it is of (* for every one); null for a server admin.",
                ),
            ),
            ("role", nullable("string", "Its role, where it has one.")),
            ("detail", string()),
            (
                "last_used",
                nullable(
                    "integer",
                    "Its last use (a user's: a token's, a session's or a sign-in identity's; a team's: its members'; a hook's: its last delivery); null: never.",
                ),
            ),
            (
                "flags",
                json!({"type": "array", "items": {"type": "string", "enum": ["never_used", "unused_90_days", "no_expiry", "no_two_step"]}}),
            ),
        ],
        &[
            "kind",
            "subject",
            "repo",
            "role",
            "detail",
            "last_used",
            "flags",
        ],
    );
    object(
        "",
        vec![
            (
                "repo",
                nullable(
                    "string",
                    "The repository asked for; null: every one the caller may review.",
                ),
            ),
            ("items", array(item)),
        ],
        &["repo", "items"],
    )
}

/// A user's offboarding (lane c, P10b).
fn lane_c_offboard() -> Value {
    object(
        "",
        vec![
            ("user", string()),
            (
                "disable",
                text_bool("It is disabled (false: it is already)."),
            ),
            ("sessions", text_int("Console sessions ended.")),
            (
                "tokens",
                text_strings("Its tokens revoked, as NAME (KIND)."),
            ),
            (
                "identities",
                text_strings(
                    "Its linked accounts, as INTEGRATION USERNAME: kept while it is locked out, so that none signs anyone in (nor makes a new user), and unlinked when it is let back in.",
                ),
            ),
            (
                "teams",
                text_strings("Teams a sign-in integration put it in, left."),
            ),
            (
                "trust_rules",
                text_strings(
                    "Trust rules acting as it: left as they are (their tokens fail while it is disabled).",
                ),
            ),
            (
                "only_admin_of",
                text_strings("Repositories it is the only admin of: left as they are."),
            ),
            (
                "refused",
                nullable(
                    "string",
                    "Why it cannot be applied (the last server admin).",
                ),
            ),
            ("summary", string()),
            ("applied", boolean()),
        ],
        &[
            "user",
            "disable",
            "sessions",
            "tokens",
            "identities",
            "teams",
            "trust_rules",
            "only_admin_of",
            "refused",
            "summary",
            "applied",
        ],
    )
}

/// A host's token asked for (lane c, P10b).
fn lane_c_host_token_create() -> Value {
    object(
        "",
        vec![
            (
                "host",
                text("The host's name: letters, digits, '.', '-' and '_' (kept in lower case)."),
            ),
            (
                "expires_days",
                nullable(
                    "integer",
                    "Days it works, if fewer than the master token has left; null: as long as the master.",
                ),
            ),
        ],
        &["host"],
    )
}

/// Lane d (P10b): a route that destroys ([`crate::classes`]: of class
/// Destroy, or in `DESTROYS_WHEN` where its body would) takes `confirm`
/// and first answers 428.
fn lane_d_confirm(method: &str, path: &str, v: &mut Value) {
    let m = method.to_ascii_uppercase();
    let when = crate::classes::DESTROYS_WHEN
        .iter()
        .find(|(dm, dp, _)| *dm == m && *dp == path)
        .map(|(_, _, when)| *when);
    let destroys = crate::classes::API
        .iter()
        .any(|(am, ap, c)| *am == m && *ap == path && *c == crate::classes::Class::Destroy);
    if !destroys && when.is_none() {
        return;
    }
    let first = match when {
        Some(w) => format!("Where it destroys ({w}), the first call"),
        None => "The first call".to_string(),
    };
    let desc = format!(
        "{first} answers 428 (code confirm_required) with what it would lose and an id: the same call with ?confirm=<id>, by the same caller within 10 minutes, does it. A caller without the right to destroy is refused first (403, code destroy_required): in a repository, a server admin or an admin grant that may destroy; a token, only one made with destroy."
    );
    if !v["parameters"].is_array() {
        v["parameters"] = json!([]);
    }
    v["parameters"]
        .as_array_mut()
        .expect("parameters")
        .push(json!({
            "name": "confirm", "in": "query", "description": desc, "schema": string()
        }));
    let loss = object(
        "The Error envelope, with what the call would lose.",
        vec![
            ("error", text("What it would lose, and how to do it.")),
            ("code", text("confirm_required")),
            ("class", text("validation")),
            ("id", text("This answer's id.")),
            (
                "loss",
                json!({"type": "object", "description": "What it would lose: names, its parts in words; and what each kind counts (versions, files, bytes, held; grants, tokens, teams, members; repos that sign with a key; settings with fewer days; quota: what a quota that starts refusing refuses)."}),
            ),
            ("confirm", text("The id the same call takes as ?confirm=.")),
        ],
        &["error", "code", "loss", "confirm"],
    );
    v["responses"]["428"] =
        json!({"description": desc, "content": {"application/json": {"schema": loss}}});
}

/// What a repository holds and its quota (lane d).
fn lane_d_usage() -> Value {
    object(
        "What a repository holds, and its quota.",
        vec![
            ("repo", string()),
            ("kind", string()),
            (
                "quota",
                nullable("integer", "Its quota in bytes; null: none."),
            ),
            (
                "refuse",
                text_bool("Uploads past the quota are refused (507, code quota_exceeded)."),
            ),
            (
                "bytes",
                text_int("Bytes it held when last measured (a hosted repository measured once)."),
            ),
            ("blobs", integer()),
            ("versions", integer()),
            ("held_bytes", integer()),
            ("history_bytes", integer()),
            (
                "measured",
                nullable(
                    "integer",
                    "When it was last measured (unix seconds); null: never.",
                ),
            ),
            (
                "used",
                nullable(
                    "integer",
                    "Its last measure with what was committed since; null: never measured.",
                ),
            ),
            (
                "level",
                text(
                    "under, warn (90% of its quota or more) or over; only with a quota and a measure.",
                ),
            ),
        ],
        &["repo", "kind", "quota", "refuse"],
    )
}

/// A repository token asked for (lane x).
fn lane_x_repo_token_create() -> Value {
    object(
        "",
        vec![
            (
                "name",
                text("Its name: the repository's once, 64 characters at most."),
            ),
            (
                "expires_in",
                json!({"type": ["integer", "null"], "minimum": 1,
                       "description": "Seconds it works for; null or left out: until it is revoked."}),
            ),
        ],
        &["name"],
    )
}

/// A repository token's description (lane x), never its secret.
fn lane_x_repo_token() -> Value {
    object(
        "A repository token (never its secret).",
        vec![
            ("id", integer()),
            ("name", string()),
            ("repo", string()),
            (
                "expires",
                nullable(
                    "integer",
                    "When it stops working (unix seconds); null: never.",
                ),
            ),
            ("created", integer()),
            (
                "used",
                nullable("integer", "When it was last used, to the minute."),
            ),
        ],
        &["id", "name", "repo", "expires", "created", "used"],
    )
}

/// A share link asked for (lane x).
fn lane_x_share_create() -> Value {
    object(
        "",
        vec![
            (
                "path",
                text(
                    "A file's path in the current version, or @<n>/<path> in version n; or the path clients download it at, where the format serves it from another (npm's <name>/-/<name>-<version>.tgz), kept as the file's.",
                ),
            ),
            (
                "expires_in",
                json!({"type": "integer", "minimum": 3600, "maximum": 2592000, "default": 604800,
                       "description": "Seconds the link works for: an hour to 30 days."}),
            ),
            (
                "max_uses",
                json!({"type": ["integer", "null"], "minimum": 1,
                       "description": "Downloads it answers at most; null: not counted."}),
            ),
            ("note", text("What it is for (500 characters at most).")),
        ],
        &["path"],
    )
}

/// A share link (lane x): its token and address only when made.
fn lane_x_share_link() -> Value {
    object(
        "",
        vec![
            ("id", integer()),
            (
                "token",
                text("The link's secret: answered once, when it is made."),
            ),
            (
                "url",
                text(
                    "Its address, answered once: on the host of the repository's first address where it has one (/.well-known/pkgpod/share/<token>), else the console's (console_url, else the address the request was sent to).",
                ),
            ),
            ("path", text("The file, as the link keeps it.")),
            ("expires", text_int("When it stops working (unix seconds).")),
            (
                "max_uses",
                nullable(
                    "integer",
                    "Downloads it answers at most; null: not counted.",
                ),
            ),
            ("uses", text_int("Downloads answered (200) so far.")),
            ("actor", text("Who made it.")),
            ("created", integer()),
            ("note", string()),
            (
                "works",
                text_bool("Whether it works now: not expired, a use left."),
            ),
        ],
        &[
            "id", "path", "expires", "max_uses", "uses", "actor", "created", "note", "works",
        ],
    )
}

/// Why a repository does not serve a package's versions (lane x).
fn lane_x_explanation() -> Value {
    let reason = object(
        "A reason a version is not served, or served in part.",
        vec![
            (
                "kind",
                json!({"type": "string", "enum": ["hidden", "quarantined", "cooldown", "redacted", "held", "not_here"]}),
            ),
            ("says", text("What a client is told, or what is so.")),
            (
                "status",
                text_int(
                    "What a client is answered for a file of it (403, 410), where it is refused.",
                ),
            ),
            ("reason", text("Why it was hidden or quarantined (admins).")),
            (
                "actor",
                text("Who set its state, or made the held change (admins)."),
            ),
            ("at", text_int("When its state was set (admins).")),
            ("opens", text_int("When a cooldown lets it through.")),
            (
                "first_seen",
                text_int("When the proxy first saw it (admins)."),
            ),
            (
                "upstream",
                nullable(
                    "integer",
                    "When the upstream says it was published, where it says (admins).",
                ),
            ),
            ("path", text("A redacted file's path.")),
            ("sha256", text("A redacted file's sha256 (admins).")),
            ("id", text_int("The held change's id.")),
            ("created", text_int("When the held change was made.")),
            (
                "expires",
                nullable("integer", "When the held change goes unless released."),
            ),
        ],
        &["kind", "says"],
    );
    let about = object(
        "What is so of the name.",
        vec![
            (
                "kind",
                json!({"type": "string", "enum": ["published_here", "claimed", "publish_rules", "upstream_first", "group"]}),
            ),
            ("says", string()),
            (
                "status",
                text_int("What a client is answered for it (404), where it is refused."),
            ),
            (
                "member",
                nullable(
                    "string",
                    "Of a group: the member that answers for the name, where the caller may see it.",
                ),
            ),
        ],
        &["kind", "says"],
    );
    object(
        "",
        vec![
            ("repo", string()),
            (
                "kind",
                json!({"type": "string", "enum": ["hosted", "mirror", "proxy", "group"]}),
            ),
            ("format", string()),
            (
                "name",
                text("The package, as the repository names it (a proxy: in its format's key)."),
            ),
            (
                "admin",
                text_bool(
                    "Whether the caller administers the repository (and is told who and when).",
                ),
            ),
            ("about", array(about)),
            (
                "versions",
                array(object(
                    "",
                    vec![("version", string()), ("reasons", array(reason))],
                    &["version", "reasons"],
                )),
            ),
            (
                "members",
                json!({"type": "array", "description": "Of a group: the member that answers for the name, explained.", "items": sref("Explanation")}),
            ),
        ],
        &[
            "repo", "kind", "format", "name", "admin", "about", "versions", "members",
        ],
    )
}

impl Op {
    fn map(self, f: impl FnOnce(Op) -> Op) -> Op {
        f(self)
    }
}

/// A package version not available (lane s).
fn lane_s_state() -> Value {
    object(
        "",
        vec![
            ("name", string()),
            ("version", string()),
            (
                "state",
                json!({"type": "string", "enum": ["hidden", "quarantined"]}),
            ),
            ("reason", string()),
            ("actor", text("Who set it.")),
            ("at", integer()),
        ],
        &["name", "version", "state", "reason", "actor", "at"],
    )
}

/// A redacted blob (lane s).
fn lane_s_redaction() -> Value {
    object(
        "",
        vec![
            ("sha256", string()),
            ("reason", string()),
            ("actor", text("Who redacted it.")),
            ("at", integer()),
            (
                "paths",
                text_strings("Paths the repository held it at, the earliest first (20 at most)."),
            ),
            (
                "new",
                text_bool("Answering a redaction: it was not redacted before."),
            ),
            // Lane s (P9d): what is served beside it, redacted with it.
            (
                "beside",
                array(object(
                    "Answering a redaction: the files served beside it from the same upload (a wheel's .metadata), redacted with it now; unredacting it serves them again, unless another redacted file has them beside it too.",
                    vec![("sha256", string()), ("path", string())],
                    &["sha256", "path"],
                )),
            ),
        ],
        &["sha256", "reason", "actor", "at", "paths"],
    )
}

/// A path parameter: its schema and description.
fn path_param(path: &str, name: &str) -> (Value, &'static str) {
    match name {
        "repo" => (
            string(),
            "Repository name (grants: * for all repositories).",
        ),
        "seq" => (string(), "Version number or label."),
        "op" => (
            string(),
            "Operation name (the format's ops in GET /api/v1/formats).",
        ),
        "label" => (string(), "Label."),
        "sha256" => (
            string(),
            "A file's sha256: 64 hex digits (sha256: before them taken too).",
        ),
        "action" => (
            json!({"type": "string", "enum": ["pin", "unpin", "evict", "prefetch", "forget-lists"]}),
            "What to do with the paths.",
        ),
        "subject" => (string(), "user:<name> or team:<name>."),
        "id" if path.starts_with("/api/v1/plans/") => (string(), "Plan id."),
        "id" if path.starts_with("/api/v1/tokens/") => (integer(), "Token id."),
        "id" if path.starts_with("/api/v1/webhooks/") => (integer(), "Delivery id."),
        "id" if path.contains("/held/") => (integer(), "Held change id."),
        "id" if path.contains("/share/") => (integer(), "Share link id."),
        "id" if path.ends_with("/tokens/{id}") => (integer(), "Token id."),
        "path" if path.contains("/held/") => (
            string(),
            "The file's path in the change, its slashes as %2F.",
        ),
        "name" if path.starts_with("/api/v1/hooks/") => (string(), "Hook name."),
        // Lane b (P10b).
        "name" if path.starts_with("/api/v1/signin/") => (string(), "Sign-in integration name."),
        "id" if path.contains("/identities/") => (integer(), "Linked account id."),
        "id" => (integer(), "Job id."),
        "user" => (string(), "User name."),
        "host" => (
            string(),
            "Host name (with :port if its addresses have one).",
        ),
        "team" => (string(), "Team name."),
        _ => (string(), "Name."),
    }
}

/// The names of a path template's `{parameters}`.
fn path_names(path: &str) -> Vec<&str> {
    path.split('/')
        .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .collect()
}

/// The OpenAPI document of `/api/v1`.
pub fn document() -> Value {
    let mut paths = Map::new();
    for o in ops() {
        let mut v = o.v;
        let mut params: Vec<Value> = path_names(o.path)
            .into_iter()
            .map(|n| {
                let (schema, desc) = path_param(o.path, n);
                json!({"name": n, "in": "path", "required": true, "description": desc, "schema": schema})
            })
            .collect();
        params.extend(v["parameters"].as_array().cloned().unwrap_or_default());
        if params.is_empty() {
            v.as_object_mut().expect("operation").remove("parameters");
        } else {
            v["parameters"] = json!(params);
        }
        v["responses"]["default"] = json!({"$ref": "#/components/responses/Error"});
        // Lane d (P10b).
        lane_d_confirm(o.method, o.path, &mut v);
        let e = paths.entry(o.path.to_string()).or_insert_with(|| json!({}));
        e[o.method] = v;
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "pkgpod",
            "version": pkgpod_base::version(),
            "license": {"name": "GNU Affero General Public License v3.0 only", "identifier": env!("CARGO_PKG_LICENSE")},
            "description": "The management API. Changes to a repository's tree are plans: without ?apply=1 a call returns what it would do and a plan id; POST /api/v1/plans/{id}/apply applies it if the repository has not changed meanwhile. The console's session cookie works too; changes then need the X-CSRF-Token header. Outside /api/v1 and without a login, GET /healthz says the server answers and GET /readyz whether it is ready (503 while the server is stopping or its database cannot be read; 200 ok, or degraded with the reasons' codes, a serving listener not listening among them)."
        },
        "components": {
            "securitySchemes": {
                "basic": {"type": "http", "scheme": "basic", "description": "User and password, or user and token."},
                "bearer": {"type": "http", "scheme": "bearer", "description": "A token."}
            },
            "responses": {
                "Error": {
                    "description": "An error: 400 bad input, 401 authentication required (with WWW-Authenticate; a change without credentials before its body is read), 403 not allowed, 404 not found (or not visible to the caller), 405 a method the path does not take (with Allow), 408 a body read before the caller is known not sent whole within 10 seconds (code timeout), 409 conflict, 413 a body too large, 415 a body that is not JSON, 428 a call that cannot be undone sent without its confirm id (code confirm_required), 422 a JSON body of the wrong shape (an unknown or missing field), 500 server error, 503 unavailable (code unavailable: the server is busy, past its limit of requests at once, with Retry-After: 1, or a repository's storage is offline), 507 no room. Every one is the Error envelope.",
                    "content": {
                        "application/json": {"schema": sref("Error")}
                    }
                }
            },
            "schemas": schemas(),
        },
        // Anonymous callers too: status, formats, public repositories.
        "security": [{"basic": []}, {"bearer": []}, {}],
        "paths": paths,
    })
}

/// One's own two-step sign-in (lane a, P10b).
fn lane_a_two_step() -> Value {
    object(
        "",
        vec![
            ("app", text_bool("An authenticator app is on.")),
            ("keys", array(sref("SecurityKey"))),
            ("recovery_codes", text_int("Recovery codes not used yet.")),
            (
                "required",
                text_bool("The server's two_factor asks two-step sign-in of the user."),
            ),
        ],
        &["app", "keys", "recovery_codes", "required"],
    )
}

/// An authenticator app being set up (lane a, P10b).
fn lane_a_totp_enrolment() -> Value {
    object(
        "",
        vec![
            ("secret", text("The seed in base32, to type into the app.")),
            ("uri", text("The otpauth:// URI the QR code holds.")),
            ("qr", text("The URI as a QR code, an SVG document.")),
        ],
        &["secret", "uri", "qr"],
    )
}

/// A code of a second step (lane a, P10b).
fn lane_a_code() -> Value {
    object(
        "",
        vec![(
            "code",
            text(
                "A code from the authenticator app (spaces and dashes are left out), or a recovery code where one is taken.",
            ),
        )],
        &["code"],
    )
}

/// Recovery codes, shown once (lane a, P10b).
fn lane_a_recovery_codes() -> Value {
    object(
        "",
        vec![(
            "recovery_codes",
            text_strings("Each signs in once in place of a code; only their hashes are kept."),
        )],
        &["recovery_codes"],
    )
}

/// A security key (lane a, P10b).
fn lane_a_key() -> Value {
    object(
        "A security key.",
        vec![
            ("id", integer()),
            ("name", string()),
            ("created", integer()),
            ("used", nullable("integer", "When it last signed in.")),
        ],
        &["id", "name", "created", "used"],
    )
}

/// A security key registered (lane a, P10b).
fn lane_a_key_add() -> Value {
    object(
        "",
        vec![
            (
                "name",
                text("What to call it (one line, 64 characters at most)."),
            ),
            (
                "client_data_json",
                text("response.clientDataJSON, base64url."),
            ),
            (
                "attestation_object",
                text("response.attestationObject, base64url."),
            ),
        ],
        &["name", "client_data_json", "attestation_object"],
    )
}

/// A security key's new name (lane a, P10b).
fn lane_a_key_name() -> Value {
    object("", vec![("name", string())], &["name"])
}

/// A security key just registered (lane a, P10b).
fn lane_a_key_added() -> Value {
    object(
        "",
        vec![
            ("key", sref("SecurityKey")),
            (
                "recovery_codes",
                text_strings("Made with the first second step, shown once; else none."),
            ),
        ],
        &["key", "recovery_codes"],
    )
}

/// A console session (lane a, P10b).
fn lane_a_session() -> Value {
    object(
        "A console session.",
        vec![
            ("id", text("Its id: not its cookie.")),
            ("created", integer()),
            (
                "used",
                nullable("integer", "When it was last used, to the minute."),
            ),
            (
                "addr",
                nullable("string", "The client's address at its start."),
            ),
            ("ua", nullable("string", "Its browser's user agent.")),
            (
                "method",
                text("How it signed in: password, totp, recovery, webauthn, sso, ldap or device."),
            ),
            (
                "state",
                text(
                    "pending (its second step to come), enroll (it may only turn two-step sign-in on) or full.",
                ),
            ),
            ("current", text_bool("The session asking.")),
        ],
        &[
            "id", "created", "used", "addr", "ua", "method", "state", "current",
        ],
    )
}

/// Sessions ended (lane a, P10b).
fn lane_a_ended() -> Value {
    object(
        "",
        vec![
            ("user", string()),
            ("ended", text_int("How many sessions ended.")),
        ],
        &["ended"],
    )
}

/// A two-step reset (lane a, P10b).
fn lane_a_reset() -> Value {
    object(
        "",
        vec![
            ("user", string()),
            ("app", text_bool("An authenticator app was on.")),
            ("keys", text_int("Security keys removed.")),
            (
                "recovery_codes",
                text_int("Recovery codes not used yet, removed."),
            ),
            ("said", text("The same in words.")),
        ],
        &["user", "app", "keys", "recovery_codes", "said"],
    )
}

/// Who a two_factor value would ask (lane a, P10b).
fn lane_a_preview() -> Value {
    object(
        "",
        vec![("value", string()), ("users", text_strings("Their names."))],
        &["value", "users"],
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

    /// (method, path, handler) of every `.route(..)` in the API's
    /// routers.
    fn routed() -> BTreeSet<(String, String, String)> {
        let mut out = BTreeSet::new();
        for src in [
            include_str!("mod.rs"),
            include_str!("secrets.rs"),
            include_str!("teams.rs"),
            include_str!("doctor.rs"),
        ] {
            routes_of(src, &mut out);
        }
        out
    }

    fn routes_of(src: &str, out: &mut BTreeSet<(String, String, String)>) {
        let start = src.find("pub fn router()").expect("router()");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("end of router()")];
        for chunk in body.split(".route(").skip(1) {
            let q = chunk.find('"').expect("route path");
            let rest = &chunk[q + 1..];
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
                    let args = &rest[from..];
                    let handler = args[..args.find(')').expect("handler")].trim();
                    let handler = handler.rsplit("::").next().unwrap_or(handler);
                    out.insert((m.to_string(), path.to_string(), handler.to_string()));
                    found = true;
                }
            }
            assert!(found, "no method found for route {path}");
        }
    }

    fn documented(doc: &Value) -> BTreeSet<(String, String, String)> {
        let mut out = BTreeSet::new();
        for (p, item) in doc["paths"].as_object().expect("paths") {
            for (m, o) in item.as_object().expect("path item") {
                let id = o["operationId"].as_str().expect("operationId");
                out.insert((m.clone(), p.clone(), id.to_string()));
            }
        }
        out
    }

    #[test]
    fn every_route_is_documented_and_nothing_else() {
        let doc = document();
        let r = routed();
        let d = documented(&doc);
        assert!(r.len() > 60, "parsed only {} routes", r.len());
        let missing: Vec<_> = r.difference(&d).collect();
        let extra: Vec<_> = d.difference(&r).collect();
        assert!(missing.is_empty(), "routes not documented: {missing:?}");
        assert!(extra.is_empty(), "documented but not routed: {extra:?}");
    }

    fn refs<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::String(r)) = m.get("$ref") {
                    out.push(r);
                }
                m.values().for_each(|v| refs(v, out));
            }
            Value::Array(a) => a.iter().for_each(|v| refs(v, out)),
            _ => {}
        }
    }

    /// The settings' schema is their list's: a property for each the
    /// API sets, bounded as it is, and nothing else.
    #[test]
    fn settings_schema_is_the_list() {
        use crate::ops::settings::{Kind, api};
        let doc = document();
        let props = doc["components"]["schemas"]["Settings"]["properties"]
            .as_object()
            .expect("properties");
        let names: Vec<&str> = props.keys().map(String::as_str).collect();
        let listed: Vec<&str> = api().map(|s| s.name).collect();
        assert_eq!(names, listed);
        for s in api() {
            let p = &props[s.name];
            assert!(
                p["description"]
                    .as_str()
                    .is_some_and(|d| d.starts_with(s.about))
            );
            if let Kind::Count { default, max, .. } = s.kind {
                assert_eq!(
                    (&p["maximum"], &p["default"]),
                    (&json!(max), &json!(default))
                );
            }
        }
    }

    /// The API is offered over a network: its description says the
    /// licence.
    #[test]
    fn the_licence_is_named() {
        let license = &document()["info"]["license"];
        assert_eq!(license["identifier"], "AGPL-3.0-only");
        assert!(license["name"].is_string());
    }

    #[test]
    fn every_ref_resolves_and_every_schema_is_used() {
        let doc = document();
        let mut all = Vec::new();
        refs(&doc, &mut all);
        assert!(!all.is_empty());
        for r in &all {
            let p = r
                .strip_prefix('#')
                .unwrap_or_else(|| panic!("{r} is not local"));
            assert!(doc.pointer(p).is_some(), "{r} does not resolve");
        }
        for name in doc["components"]["schemas"]
            .as_object()
            .expect("schemas")
            .keys()
        {
            let r = format!("#/components/schemas/{name}");
            assert!(all.contains(&r.as_str()), "schema {name} is not used");
        }
    }

    #[test]
    fn operations_are_complete() {
        let doc = document();
        for (p, item) in doc["paths"].as_object().expect("paths") {
            let names = path_names(p);
            for (m, o) in item.as_object().expect("path item") {
                let at = format!("{m} {p}");
                assert!(o["summary"].as_str().is_some_and(|s| !s.is_empty()), "{at}");
                let params = o["parameters"].as_array().cloned().unwrap_or_default();
                let in_path: Vec<&str> = params
                    .iter()
                    .filter(|x| x["in"] == "path")
                    .map(|x| x["name"].as_str().expect("name"))
                    .collect();
                assert_eq!(in_path, names, "{at}: path parameters");
                for x in &params {
                    assert!(x["schema"].is_object(), "{at}: {x}");
                }
                let rs = o["responses"].as_object().expect("responses");
                assert!(rs.contains_key("default"), "{at}: no error response");
                let ok: Vec<_> = rs.keys().filter(|k| k.starts_with('2')).collect();
                assert_eq!(ok.len(), 1, "{at}: one success status");
                let r = &rs[ok[0]];
                if ok[0] != "204" && r.get("content").is_some() {
                    for c in r["content"].as_object().expect("content").values() {
                        assert!(c["schema"].is_object(), "{at}: response schema");
                    }
                }
                if let Some(b) = o.get("requestBody") {
                    for c in b["content"].as_object().expect("content").values() {
                        assert!(c["schema"].is_object(), "{at}: body schema");
                    }
                }
                if m == "post" || m == "put" || m == "patch" {
                    // Bodies: every handler with a Json extractor.
                    let wants = !matches!(
                        o["operationId"].as_str(),
                        Some(
                            "republish"
                                | "plan_apply"
                                | "member_add"
                                | "admin_add"
                                | "key_default"
                                | "sync"
                                | "scan"
                                | "job_cancel"
                                | "badge_token_new"
                                | "cleanup"
                                | "cleanup_all"
                                | "check_all"
                                | "backup_start"
                                | "webhook_ping"
                                | "webhook_retry"
                                | "hook_test"
                                | "held_release"
                                | "storage_adopt"
                                | "hook_retry"
                                // Lane a (P10c). (Lane x, P10d: no more
                                // totp_begin and keys_options, which take
                                // a current step.)
                                | "key_challenge"
                                // Lane c (P10b).
                                | "offboard_post"
                                // Lane d (P10b).
                                | "repo_usage_measure"
                                // Lane s (P11a).
                                | "addresses_check"
                                // Lane p (P12a).
                                | "key_rotate_end"
                        )
                    );
                    assert_eq!(o.get("requestBody").is_some(), wants, "{at}: request body");
                }
            }
        }
    }

    #[test]
    fn required_properties_exist() {
        let doc = document();
        fn walk(v: &Value, at: &str) {
            match v {
                Value::Object(m) => {
                    if let (Some(Value::Array(req)), Some(props)) =
                        (m.get("required"), m.get("properties"))
                    {
                        for r in req {
                            let r = r.as_str().expect("name");
                            assert!(
                                props.get(r).is_some(),
                                "{at}: required {r} is not a property"
                            );
                        }
                    }
                    for (k, v) in m {
                        walk(v, &format!("{at}/{k}"));
                    }
                }
                Value::Array(a) => a.iter().for_each(|v| walk(v, at)),
                _ => {}
            }
        }
        walk(&doc, "");
    }
}
