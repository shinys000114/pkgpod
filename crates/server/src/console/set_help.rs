// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): what each setting does and what it costs, as the (i)
//! beside it says (a repository's settings and the server's, each looked
//! up by its key), and the same change as a settings screen's, from the
//! command line or the API.
//!
//! A tip says what the server knows: what a setting makes it do, never
//! how many bytes or requests that comes to. `{storage}` in a
//! repository's tip names its storage.

use super::*;
use crate::serving::html;

/// What a setting does and costs, as its (i) says it.
pub(crate) struct Tip {
    /// What it does, in a sentence.
    pub what: &'static str,
    /// What setting it (or more of it) costs.
    pub costs: &'static [&'static str],
    /// What it does not cost, or saves.
    pub free: &'static [&'static str],
}

const fn t(
    what: &'static str,
    costs: &'static [&'static str],
    free: &'static [&'static str],
) -> Tip {
    Tip { what, costs, free }
}

/// A repository setting's tip, by its key: the same for every format
/// and kind that has the key.
pub(crate) fn repo_tip(key: &str) -> Option<&'static Tip> {
    REPO.iter().find(|(k, _)| *k == key).map(|(_, t)| t)
}

/// A server setting's tip, by its key.
pub(crate) fn server_tip(key: &str) -> Option<&'static Tip> {
    SERVER.iter().find(|(k, _)| *k == key).map(|(_, t)| t)
}

const DISK: &str = "Uses disk on {storage} for each one more";
const SYNC_REQS: &str = "More upstream requests at each sync";
const NOTHING: &str = "nothing to fetch or keep: only what is shown changes";

static REPO: &[(&str, Tip)] = &[
    (
        "allow_older",
        t(
            "Takes an upstream that went back to an older Release, instead of failing that dist.",
            &["Clients may be served older indexes than they had"],
            &[],
        ),
    ),
    (
        "architectures",
        t(
            "The machines whose packages get indexes (and, in a mirror, are copied).",
            &[DISK, "Longer syncs and publishes"],
            &[],
        ),
    ),
    (
        "block",
        t(
            "Names no member answers, which listings and searches leave out too.",
            &[],
            &["checking a name adds no request"],
        ),
    ),
    (
        "branches",
        t(
            "The branches copied, each with its own indexes and packages.",
            &[SYNC_REQS, DISK],
            &[],
        ),
    ),
    (
        "bwlimit",
        t(
            "Caps how fast a sync downloads, to leave room on the line for others.",
            &["Slower syncs"],
            &["0 leaves the speed to the network"],
        ),
    ),
    (
        "by_hash",
        t(
            "Lets apt fetch index files by their hash, so an update during a publish never mixes old and new indexes.",
            &["Index files are listed under their hashes too"],
            &["no upstream requests"],
        ),
    ),
    (
        "cleanup_dirs",
        t(
            "Directories whose subdirectories are builds: the cleanup rules remove old builds a whole subdirectory at a time.",
            &["What a cleanup removes can no longer be fetched"],
            &["frees disk on {storage}"],
        ),
    ),
    (
        "cleanup_keep_last",
        t(
            "The daily cleanup keeps this many newest versions of each package; older ones go.",
            &["Older versions can no longer be installed"],
            &["frees disk on {storage}"],
        ),
    ),
    (
        "cleanup_max",
        t(
            "A guard: a daily cleanup that would remove more than this removes nothing, and waits to be previewed and applied by hand.",
            &["A large cleanup waits for a person"],
            &["a rule that matches too much removes nothing on its own"],
        ),
    ),
    (
        "cleanup_older_days",
        t(
            "Removes build subdirectories whose newest file is older than this; the newest one, and any a link points at, stay.",
            &["Old builds can no longer be fetched"],
            &["frees disk on {storage}"],
        ),
    ),
    (
        "cleanup_prerelease_days",
        t(
            "Removes pre-release versions once they are this old.",
            &["Old pre-releases can no longer be installed"],
            &["frees disk on {storage}"],
        ),
    ),
    (
        "cleanup_unused_days",
        t(
            "Removes versions nobody has downloaded for this long.",
            &["Needs download counts kept at least as long (downloads_days)"],
            &["frees disk on {storage}"],
        ),
    ),
    (
        "components",
        t(
            "The parts of each dist that are copied.",
            &[DISK, SYNC_REQS],
            &[],
        ),
    ),
    (
        "cooldown_days",
        t(
            "Holds new upstream versions back for a while: time to catch a malicious release before anyone installs it.",
            &["New versions arrive that much later"],
            &["holding back adds no requests"],
        ),
    ),
    (
        "cooldown_exempt",
        t(
            "Names the cooldown never holds back, such as your own packages published upstream.",
            &["A bad release of these names is not held back"],
            &[],
        ),
    ),
    (
        "deploy",
        t(
            "The hosted member that publishing through the group goes to.",
            &["Publishing through the group needs write on that member"],
            &["clients install from and publish to one address"],
        ),
    ),
    (
        "deps_check",
        t(
            "What a change that leaves a package's dependency unmet does: warn, block, or nothing.",
            &["Each upload and change is checked against its dist and deps_from"],
            &["a broken install is caught before clients see it"],
        ),
    ),
    (
        "deps_from",
        t(
            "More repositories a package's dependencies may be found in, besides its own dist.",
            &["Each check reads their indexes too"],
            &[],
        ),
    ),
    (
        "description",
        t(
            "What the repository is for: shown in lists, on its pages and where a link to it is pasted.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "dists",
        t("The dists that are copied.", &[SYNC_REQS, DISK], &[]),
    ),
    (
        "exclude",
        t(
            "Names the proxy never asks its upstream for, such as your own packages' names.",
            &[],
            &["fewer upstream requests, and your names are not looked up in a public registry"],
        ),
    ),
    (
        "excludes",
        t(
            "Paths a sync leaves out.",
            &[],
            &["what is left out takes no disk and no requests"],
        ),
    ),
    (
        "extras",
        t(
            "More files the Release lists, kept besides the indexes.",
            &[DISK, SYNC_REQS],
            &[],
        ),
    ),
    (
        "fallbacks",
        t(
            "Registries a file is fetched from when the upstream fails; its digest must still match.",
            &["Requests to those registries while the upstream fails"],
            &["nothing more while the upstream answers"],
        ),
    ),
    (
        "file_history",
        t(
            "Paths whose files keep their earlier versions when replaced.",
            &["Uses disk on {storage} for each version kept"],
            &[],
        ),
    ),
    (
        "held_days",
        t(
            "How long an upload held for review waits for an admin, before it goes.",
            &["Held uploads take disk on {storage} while they wait"],
            &[],
        ),
    ),
    (
        "hooks_after",
        t(
            "The server's hooks told of each new version once it is published.",
            &["Each publish calls them; one that fails is tried again"],
            &[],
        ),
    ),
    (
        "hooks_before",
        t(
            "The server's hooks that check each upload before it is published.",
            &["Each upload waits for every hook's verdict"],
            &[],
        ),
    ),
    (
        "hooks_on_failure",
        t(
            "Whether a hook that fails or runs out of time lets the upload through or refuses it.",
            &[
                "pass publishes an upload no hook checked; reject stops every upload while a hook is down",
            ],
            &[],
        ),
    ),
    (
        "ignore_missing",
        t(
            "Takes pool files the indexes list but the upstream does not serve as missing, instead of failing the sync.",
            &["Clients may find a listed package missing"],
            &[],
        ),
    ),
    (
        "immutable_tags",
        t(
            "Tags that are neither moved nor deleted once pushed.",
            &["A wrong push under such a tag stays: push another tag"],
            &["clients that pin a tag always get what they tested"],
        ),
    ),
    (
        "include",
        t(
            "When set, the proxy asks its upstream for these names alone.",
            &["Other names are not found through it"],
            &["fewer upstream requests"],
        ),
    ),
    (
        "indexes",
        t(
            "Which index files a sync keeps: every file the Release lists, or the package lists alone.",
            &["all: more disk on {storage} and more requests per sync"],
            &[],
        ),
    ),
    (
        "keep_days",
        t(
            "Versions younger than this are kept, however many there are.",
            &["Uses disk on {storage}: the longer, the more old files"],
            &["0 keeps by count alone"],
        ),
    ),
    (
        "keep_versions",
        t(
            "How many versions are kept besides labelled ones and the current one.",
            &["Uses disk on {storage}: more versions kept, more old files"],
            &["fewer frees disk at the next prune, but you can go back less far"],
        ),
    ),
    (
        "key",
        t(
            "The key its indexes are signed with; clients trust it through key.asc.",
            &["Another key: every client installs the new key.asc"],
            &[],
        ),
    ),
    (
        "keyring",
        t(
            "The upstream's public keys: each sync checks the Release signature against them before it changes anything.",
            &[],
            &["the check adds no requests"],
        ),
    ),
    (
        "label",
        t(
            "The Label: field of its Release files, which apt pinning may match.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "label_note_required",
        t(
            "A label moves only with a note saying why.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "label_path",
        t(
            "The order labels go through: each takes only the version the one before it holds.",
            &["A version cannot skip a stage"],
            &[],
        ),
    ),
    (
        "lag_alert_hours",
        t(
            "How far behind its upstream a scheduled mirror may fall before it is shown as late.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "layout",
        t(
            "Where each repository sits under the source address.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "max_delete",
        t(
            "A guard: a sync that would delete more files than this deletes none, and says so.",
            &[],
            &["an upstream that lost its files does not empty this one"],
        ),
    ),
    (
        "max_mib",
        t(
            "The most the proxy keeps; the files used least lately go first.",
            &[
                "Uses disk on {storage} up to this",
                "Smaller: more files fetched again from the upstream",
            ],
            &[],
        ),
    ),
    (
        "members",
        t(
            "The repositories the group reads, in order: for each package the first that has it answers.",
            &["Each member more: one more place looked in for a package"],
            &[],
        ),
    ),
    (
        "metadata_minutes",
        t(
            "How long a package's version list is used before the upstream is asked again.",
            &[
                "Shorter: more upstream requests",
                "Longer: new upstream versions show up later",
            ],
            &[],
        ),
    ),
    (
        "offline",
        t(
            "The proxy never asks its upstream, and serves only what it kept.",
            &["Nothing new arrives"],
            &["no upstream requests at all"],
        ),
    ),
    (
        "origin",
        t(
            "The Origin: field of its Release files, which apt pinning may match.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "parallel",
        t(
            "How many files a sync downloads at once.",
            &[
                "More at once: more load on the upstream and the line",
                "Fewer: slower syncs",
            ],
            &[],
        ),
    ),
    (
        "pool_layout",
        t(
            "Where the pool puts a package; chosen when the repository is made.",
            &["It stays as chosen"],
            &[
                "digest: a package rebuilt under the same name gets a new address, so no cache serves the old one",
            ],
        ),
    ),
    (
        "protect_names",
        t(
            "Names published here are not fetched by proxies of the same format, and a name a proxy already saw upstream is claimed before its first upload.",
            &["A name already seen upstream needs pkgpod name claim first"],
            &["a public package cannot take your name"],
        ),
    ),
    (
        "prune",
        t(
            "Deletes the files the upstream no longer lists; otherwise they are only reported.",
            &["Deleted files can no longer be installed from it"],
            &["frees disk on {storage}"],
        ),
    ),
    (
        "publish_rules",
        t(
            "Names whose first version only an admin may publish.",
            &[],
            &["later versions of those names are not affected"],
        ),
    ),
    (
        "quota_mib",
        t(
            "The most it may hold, every version it keeps counted.",
            &["Past it, uploads are refused or warned of (quota_refuse)"],
            &["0: no quota"],
        ),
    ),
    (
        "quota_refuse",
        t(
            "Whether uploads past the quota are refused, or let through with a warning.",
            &["Refused: publishing fails until space is freed"],
            &[],
        ),
    ),
    (
        "release",
        t(
            "Exact names that come from a proxy member again, though the group holds or reserves them.",
            &["Those names may come from a public registry"],
            &[],
        ),
    ),
    (
        "replace",
        t(
            "Who may replace a published version's file with other content.",
            &["A client that installed the old file cannot tell it changed"],
            &[],
        ),
    ),
    (
        "repos",
        t(
            "The repositories under the source that are copied.",
            &[SYNC_REQS, DISK],
            &[],
        ),
    ),
    (
        "reserve",
        t(
            "Names that never come from a proxy member, published here yet or not.",
            &[],
            &["a public package of the same name never takes their place"],
        ),
    ),
    (
        "resign",
        t(
            "Serves the Release files signed with this server's key instead of the upstream's.",
            &["Clients install this server's key.asc and trust it alone"],
            &[],
        ),
    ),
    (
        "scan_secrets",
        t(
            "Looks through each upload for credentials before it is published.",
            &["Uploads take a little longer"],
            &[],
        ),
    ),
    (
        "scan_verdict",
        t(
            "What a credential found does: publish with a warning, hold for review, or refuse.",
            &["hold and refuse stop the upload until someone acts"],
            &[],
        ),
    ),
    (
        "schedule",
        t(
            "When syncs run on their own; each asks the upstream what changed, then fetches only that.",
            &["Each sync fetches the index files again"],
            &["a sync that finds nothing new fetches the index files alone"],
        ),
    ),
    (
        "show_upstream",
        t(
            "Shows the upstream's address to those who may only read it, too.",
            &["Readers see where it fetches from"],
            &[],
        ),
    ),
    (
        "sign",
        t(
            "Signs what it publishes with the repository's key.",
            &["Clients install its key.asc"],
            &["signing adds no requests"],
        ),
    ),
    (
        "source",
        t(
            "Where it copies from.",
            &["A new address: the next sync compares every file again"],
            &[],
        ),
    ),
    (
        "sources",
        t(
            "Copies the source packages too, for apt-get source.",
            &["Uses disk on {storage}", SYNC_REQS],
            &[],
        ),
    ),
    (
        "udebs",
        t(
            "Copies debian-installer packages too, with their indexes.",
            &["Uses disk on {storage}", SYNC_REQS],
            &[],
        ),
    ),
    (
        "upstream",
        t(
            "The registry the proxy fetches from.",
            &["Another registry: packages are fetched from it anew"],
            &[],
        ),
    ),
    (
        "urls",
        t(
            "Addresses of its own; How to install gives the first.",
            &["Each needs a name that points at this server, and a certificate for it"],
            &[],
        ),
    ),
    (
        "valid_days",
        t(
            "Release files say they are valid until this long after publishing; apt refuses them after that.",
            &["Publish again before then, or clients stop updating"],
            &["0: they never expire"],
        ),
    ),
    (
        "versions",
        t(
            "Keeps each sync's tree as a version, to go back to, label and compare.",
            &["Uses disk on {storage} for the files later syncs dropped"],
            &[],
        ),
    ),
    (
        "versions_copy",
        t(
            "Copies into the store the files that cannot be hard-linked there.",
            &["Those files take their space twice on {storage}"],
            &[],
        ),
    ),
    (
        "visibility",
        t(
            "Who may read it without being given access.",
            &["public: anyone who reaches the server can install from it"],
            &[],
        ),
    ),
];

static SERVER: &[(&str, Tip)] = &[
    (
        "downloads_days",
        t(
            "How long download counts are kept; charts and cleanup_unused_days read them.",
            &["Database space for each day kept"],
            &["0 counts nothing"],
        ),
    ),
    (
        "syncs_per_storage",
        t(
            "Mirror syncs that run at once on one storage; the others wait their turn.",
            &["More at once: more load on the disk and the line"],
            &[],
        ),
    ),
    (
        "jobs_days",
        t(
            "How long ended jobs and their logs are kept.",
            &["Database space for each day kept"],
            &["each repository's newest jobs stay whatever their age"],
        ),
    ),
    (
        "audit_days",
        t(
            "How long audit rows are kept, once their hash chain is found whole.",
            &["Rows pruned can no longer be read"],
            &["0 keeps them all"],
        ),
    ),
    (
        "schedules_paused",
        t(
            "No scheduled sync starts; syncs asked for still run.",
            &["Mirrors fall behind until it is turned off"],
            &[],
        ),
    ),
    (
        "console_url",
        t(
            "The address people reach the console and the API at; install scripts and CI examples give it.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "public_pages",
        t(
            "Where a public repository's address sends a browser: its own page here, or the console's.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "two_factor",
        t(
            "Who must turn two-step sign-in on before signing in with a password.",
            &[
                "Until they do, their password works only to turn it on: not for package clients or the API",
            ],
            &[],
        ),
    ),
    (
        "ci_action",
        t(
            "Where the pkgpod GitHub action is, for the CI examples.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "upstream_allow",
        t(
            "Private names and networks every fetch from elsewhere may reach.",
            &["Any repository admin's upstream address may reach them"],
            &[],
        ),
    ),
    (
        "egress_proxy",
        t(
            "The proxy every HTTP fetch from elsewhere goes through.",
            &["Proxies, mirrors and webhooks fail while it is down"],
            &[],
        ),
    ),
    (
        "trusted_proxies",
        t(
            "Reverse proxies whose X-Forwarded-For says who a client is, to count failed logins per client.",
            &["A wrong entry lets clients pick the address they are counted under"],
            &[],
        ),
    ),
    (
        "disk_warn_percent",
        t(
            "Warns when a filesystem that holds a storage or the data fills past this.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "disk_refuse_percent",
        t(
            "Past this a storage takes no new bytes: uploads are refused and syncs do not start.",
            &["Uploads and syncs stop there until space is freed"],
            &["reads, deletes and garbage collection go on"],
        ),
    ),
    (
        "max_requests",
        t(
            "Requests the serving listeners take at once; one more is asked to retry.",
            &[
                "Higher: more memory under load",
                "Lower: clients retry sooner",
            ],
            &[],
        ),
    ),
    (
        "scrub_days",
        t(
            "How many days a read of every stored file takes, checking each one's hash.",
            &["Disk reads each day: the fewer days, the more"],
            &["sizes are still checked daily when it is off"],
        ),
    ),
    (
        "backup_dir",
        t(
            "The directory a backup asked for in the console or the API is written to.",
            &["Each backup takes disk there"],
            &[],
        ),
    ),
    (
        "storage_cache",
        t(
            "A read cache of a storage on a faster disk.",
            &["Disk on the cache's own filesystem, up to its size"],
            &["reads from the storage's own disk drop"],
        ),
    ),
    (
        "default_key",
        t(
            "The key repositories sign with unless they name one.",
            &["Another key: clients install the new key.asc"],
            &[],
        ),
    ),
    (
        "key_rotations",
        t(
            "Keys being rotated: both sign until the end.",
            &["Clients install the next key before the end"],
            &[],
        ),
    ),
    (
        "device_login",
        t(
            "Devices log in with a code someone approves in the console.",
            &["Needs console_url"],
            &[],
        ),
    ),
    (
        "token_idle_days",
        t(
            "People's tokens unused this long are revoked by the daily cleanup.",
            &["A token a job uses rarely may stop working"],
            &["0 revokes none"],
        ),
    ),
    (
        "quota_default_mib",
        t(
            "The quota each new hosted repository starts with.",
            &[],
            &["repositories made before keep theirs"],
        ),
    ),
    (
        "brand_name",
        t(
            "The name in the top bar, the browser tab and where a link is pasted.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "brand_accent",
        t(
            "The colour of links and buttons, here and on the public pages.",
            &[],
            &[NOTHING],
        ),
    ),
    (
        "brand_logo",
        t(
            "The picture beside the name, on every host.",
            &[],
            &[NOTHING],
        ),
    ),
];

/// The tip of `key` as its (i) shows it, hidden until asked for.
fn pop(key: &str, label: &str, t: &Tip, storage: &str) -> String {
    let fill = |s: &str| html(&s.replace("{storage}", storage));
    let mut o = format!(
        "<span class=\"pop tip\" id=\"tip-{k}\" role=\"note\" data-k=\"{k}\" data-label=\"{l}\" hidden><span class=\"tp\">{w}</span><span class=\"costs\">",
        k = html(key),
        l = html(label),
        w = fill(t.what)
    );
    for c in t.costs {
        o.push_str(&format!("<span><b>Costs:</b> {}</span>", fill(c)));
    }
    for f in t.free {
        o.push_str(&format!(
            "<span class=\"free\"><b>Free:</b> {}</span>",
            fill(f)
        ));
    }
    o.push_str("</span></span>");
    o
}

/// The tips of a repository's settings screen (its form's `fields`),
/// hidden: app.js puts each beside its setting.
pub(crate) fn repo_tips(r: &pkgpod_engine::RepoInfo, fields: &[super::forms::FormField]) -> String {
    let mut o = String::from("<div id=\"set-tips\" data-tips hidden>");
    for f in fields {
        if let Some(t) = repo_tip(&f.name) {
            o.push_str(&pop(&f.name, &f.label, t, &r.storage));
        }
    }
    o.push_str("</div>");
    o
}

impl Shell {
    /// The tips of the server's settings, hidden: app.js puts each
    /// beside the control of its key on a Server page.
    pub fn server_tips(&self) -> String {
        if !self.admin {
            return String::new();
        }
        let mut o = String::from("<div id=\"srv-tips\" data-tips hidden>");
        for s in crate::ops::settings::LIST {
            if let Some(t) = server_tip(s.name) {
                o.push_str(&pop(s.name, &s.name.replace('_', " "), t, "the storage"));
            }
        }
        o.push_str("</div>");
        o
    }
}

/// The same change, from the command line and the API.
#[derive(Template)]
#[template(path = "set_cli.html")]
struct CliPart {
    repo: String,
    /// `pkgpod repo set …`; empty: nothing changed.
    sh: String,
    /// The `curl -X PATCH …` that does the same.
    api: String,
    /// Why the form is not yet what the server takes.
    bad: String,
}

/// `s` as sh reads it, quoted where it needs to be.
fn sh_quote(s: &str) -> String {
    let bare = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.,:/=@%+-".contains(c));
    match bare {
        true => s.to_string(),
        false => format!("'{}'", s.replace('\'', r"'\''")),
    }
}

/// The value `pkgpod repo set` takes for `v`: text as it is, a list or
/// an object as JSON (which it sends as JSON).
fn cli_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        x => x.to_string(),
    }
}

/// The command line and the API call that make `settings` of `repo`,
/// the API at `console`.
pub(crate) fn same_change(repo: &str, settings: &Value, console: &str) -> (String, String) {
    let mut sh = format!("pkgpod repo set {}", sh_quote(repo));
    for (k, v) in settings.as_object().into_iter().flatten() {
        sh.push(' ');
        sh.push_str(&sh_quote(&format!("{k}={}", cli_value(v))));
    }
    let body = json!({ "settings": settings }).to_string();
    let api = format!(
        "curl -X PATCH {}/api/v1/repos/{} \\\n  -H 'Authorization: Bearer <token>' \\\n  -H 'Content-Type: application/json' \\\n  -d {}",
        console.trim_end_matches('/'),
        crate::serving::percent_encode(repo),
        sh_quote(&body)
    );
    (sh, api)
}

/// `POST /c/r/{repo}/settings/cli`: the settings screen's form, sent as
/// Save sends it (the fields changed alone), as the same change from the
/// command line and the API. Changes nothing; to the repository's
/// admins, who may save it.
pub(crate) async fn settings_cli(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let console = crate::ops::cli_dl::console_base(&app, &headers);
    let c = v.caller.clone();
    api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let fields = app.engine.fields(&r.format, r.kind)?;
        let form = super::settings::form_typed(super::confirm::without(form));
        let mut part = CliPart {
            repo: r.name.clone(),
            sh: String::new(),
            api: String::new(),
            bad: String::new(),
        };
        let mut settings = match super::forms::form_values(&fields, &form, true) {
            Ok(s) => s,
            Err(e) => {
                part.bad = e.to_string();
                return Ok(render(&part));
            }
        };
        // As Save sends it: the quota is a server admin's.
        if !c.is_admin()
            && let Some(m) = settings.as_object_mut()
        {
            for f in crate::ops::quota::FIELDS {
                m.remove(f);
            }
        }
        if settings.as_object().is_some_and(|m| !m.is_empty()) {
            (part.sh, part.api) = same_change(&r.name, &settings, &console);
        }
        Ok(render(&part))
    })
    .await
    .unwrap_or_else(err_part)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving::proxy::tests::app;
    use pkgpod_engine::Kind;

    /// Every setting a repository of any format and kind has, and every
    /// server setting, has a tip: what it does, then what it costs or
    /// does not; none names a figure the server cannot know.
    #[test]
    fn set_help_every_setting_has_a_tip() {
        let (_d, app) = app();
        let mut missing = Vec::new();
        for f in app.engine.formats() {
            for k in [Kind::Hosted, Kind::Mirror, Kind::Proxy, Kind::Group] {
                let has = f.kinds().contains(&k)
                    || (k == Kind::Proxy && f.proxy())
                    || (k == Kind::Group && f.groups());
                if !has {
                    continue;
                }
                for x in app.engine.fields(f.id(), k).unwrap() {
                    if repo_tip(x.name).is_none() {
                        missing.push(format!("{} ({} {k:?})", x.name, f.id()));
                    }
                }
            }
        }
        for s in crate::ops::settings::LIST {
            if server_tip(s.name).is_none() {
                missing.push(format!("{} (server)", s.name));
            }
        }
        missing.dedup();
        assert!(missing.is_empty(), "no tip: {missing:?}");
        for (k, t) in REPO.iter().chain(SERVER) {
            assert!(t.what.ends_with('.'), "{k}");
            assert!(!t.costs.is_empty() || !t.free.is_empty(), "{k}");
            let all = std::iter::once(t.what).chain(t.costs.iter().copied());
            for line in all.chain(t.free.iter().copied()) {
                let figure = line
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| w.parse::<u64>().is_ok_and(|n| n > 0));
                assert!(!figure, "{k}: {line}");
            }
        }
    }

    /// The command line quotes what sh would split, and gives lists and
    /// objects as JSON; the API call sends the settings as they are.
    #[test]
    fn set_help_the_same_change_elsewhere() {
        let s = json!({
            "description": "Ann's builds",
            "keep_versions": "7",
            "hooks_before": [],
            "publish_rules": [{"pattern": "acme-*", "role": "admin"}],
            "scan_secrets": false,
        });
        let (sh, api) = same_change("web", &s, "http://pkg.test:8080/");
        assert_eq!(
            sh,
            "pkgpod repo set web 'description=Ann'\\''s builds' keep_versions=7 'hooks_before=[]' \
             'publish_rules=[{\"pattern\":\"acme-*\",\"role\":\"admin\"}]' scan_secrets=false"
        );
        assert!(
            api.starts_with("curl -X PATCH http://pkg.test:8080/api/v1/repos/web \\\n"),
            "{api}"
        );
        assert!(api.contains("Bearer <token>"), "{api}");
        let body = api.split("-d '").nth(1).unwrap().trim_end_matches('\'');
        let body: Value = serde_json::from_str(&body.replace(r"'\''", "'")).unwrap();
        assert_eq!(body, json!({ "settings": s }));
    }
}
