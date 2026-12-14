// SPDX-License-Identifier: AGPL-3.0-only

//! Client commands: each one a call (or a plan and its apply) of the API.

use clap::{Args, Subcommand};
use reqwest::Method;
use serde_json::{Value, json};

use crate::Cmd;
use crate::client::{CliError, Client, Saved, enc, load_saved, same_server, save};
use crate::term;

// Lane b (P10b): sign-in integrations.
pub(crate) mod signin;
// Lane c (P10b): host tokens, device login, token hygiene.
mod tokens;
pub(crate) use tokens::warn_token_ends;
// Lane c (P11b): the credential in use, completion, the audit log.
pub(crate) mod audit;
pub(crate) mod completion;
mod me;
// Lane c (P11b): groups' members, presets, addresses, setup, dry runs.
mod addresses;
mod dry_run;
mod members;
mod presets;
mod setup;
// Lane c (P11b): the CI's OIDC token without a flag; credential helpers.
pub(crate) mod credential;
mod oidc;

#[derive(Args)]
pub struct Yes {
    /// Go ahead without asking (needed where no one can be asked).
    #[arg(long, short)]
    yes: bool,
}

/// A plan's choices: apply it at once, show it and apply nothing, or
/// (neither) show it and ask.
#[derive(Args)]
pub struct PlanYes {
    /// Apply without asking (needed where no one can be asked).
    #[arg(long, short)]
    yes: bool,
    /// Print the plan and its id, and apply nothing (pkgpod apply ID
    /// applies it).
    #[arg(long, conflicts_with = "yes")]
    plan: bool,
}

#[derive(Subcommand)]
pub enum RepoCmd {
    /// Repositories you may read.
    List,
    /// One repository, with its settings.
    Show { name: String },
    /// Create a repository.
    ///
    /// pkgpod repo create pypi-cache --preset pypi -s visibility=internal
    Create {
        name: String,
        /// The format: deb, rpm, npm, ... (`pkgpod repo formats` lists
        /// them, with their settings; default: deb, or the preset's).
        #[arg(long)]
        format: Option<String>,
        /// hosted, mirror, proxy (-s upstream=...) or group (-s
        /// members=a,b); default: hosted, or the preset's.
        #[arg(long, short)]
        kind: Option<String>,
        /// The storage its files go to (default: main).
        #[arg(long)]
        storage: Option<String>,
        /// Settings (`urls=https://pkg.example.org/ppa/ visibility=public ...`).
        #[arg(long = "set", short = 's', value_name = "KEY=VALUE")]
        settings: Vec<String>,
        // Lane c (P11b).
        /// A mirror or proxy of a known upstream (pkgpod repo preset
        /// list): its format, kind and settings; -s settings win.
        #[arg(long)]
        preset: Option<String>,
    },
    /// Change settings (`dists=a,b` or `-s dists=a,b`, as create takes
    /// them).
    Set {
        name: String,
        #[arg(value_name = "KEY=VALUE")]
        settings: Vec<String>,
        /// A setting, as create takes it.
        #[arg(long = "set", short = 's', value_name = "KEY=VALUE")]
        set: Vec<String>,
        /// Trust the address it fetches from (a mirror's source, a
        /// proxy's upstream) as it is, whoever set it, so it may be on an
        /// internal network (server admin).
        #[arg(long)]
        trust_address: bool,
        /// Of a group: keep none of the names the members taken out held
        /// (else the group holds them, as they did).
        #[arg(long)]
        release: bool,
        // Lane d (P10b): keeping fewer versions (or a quota that starts
        // refusing) without asking; what goes is shown.
        #[command(flatten)]
        yes: Yes,
    },
    /// Delete a repository (what it loses is shown and asked first).
    Delete {
        name: String,
        /// Also delete a mirror's received files.
        #[arg(long)]
        remove_tree: bool,
        /// The groups that list it keep none of the names it held (else
        /// each holds them, as it did).
        #[arg(long)]
        release: bool,
        #[command(flatten)]
        yes: Yes,
    },
    /// Publish the current state again.
    Republish { name: String },
    /// Scan every version a hosted repository keeps for secrets
    /// (repository admins): a job that changes nothing; its log names
    /// each file with a secret, every path and version it is at, and
    /// ends with the pkgpod redaction create commands for them, its
    /// report (--json on pkgpod job show) lists the findings.
    Scan {
        name: String,
        /// Wait for it and print its log.
        #[arg(long, short)]
        wait: bool,
    },
    /// Packages of the current version.
    Packages {
        name: String,
        #[arg(default_value = "")]
        query: String,
        /// At most this many (the server's default: 500).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Settings and operations each format has.
    Formats,
    /// A proxy's upstream secrets: what it logs in to its upstream with
    /// (repository admins; values are never shown).
    #[command(subcommand)]
    Secret(SecretCmd),
    // Lane x (P9c): repository tokens.
    /// Tokens of no user that read one repository alone (its admins):
    /// for a machine that only downloads from it. Not a group's, never
    /// a write; deleting the repository revokes them.
    #[command(subcommand)]
    Token(RepoTokenCmd),
    // Lane d (P10b): what a repository holds, and its quota.
    /// What a hosted repository holds as last measured, and its quota
    /// (quota_mib; set by server admins with pkgpod repo set).
    Usage {
        name: String,
        /// Measure it now first (its admins): after removing packages
        /// from a repository past its quota.
        #[arg(long)]
        measure: bool,
    },
    // Lane c (P11b).
    /// A group's members one at a time: list, add, remove, move (a
    /// change made by another meanwhile is refused, exit 3).
    #[command(subcommand)]
    Member(members::MemberCmd),
    /// The known upstreams a mirror or proxy is made of (pkgpod repo
    /// create NAME --preset P).
    #[command(subcommand)]
    Preset(presets::PresetCmd),
    /// A repository's addresses (its urls): whether each reaches it.
    #[command(subcommand)]
    Address(addresses::AddressCmd),
    /// The line that sets a machine up to install from a repository
    /// (its setup.sh piped to sh), or with --script the script.
    ///
    /// pkgpod repo setup ppa
    Setup(setup::SetupArgs),
}

/// `pkgpod repo token`.
#[derive(Subcommand)]
pub enum RepoTokenCmd {
    /// Make one: the token is printed once.
    ///
    /// pkgpod repo token create docs build-farm --expires 30d
    Create {
        repo: String,
        /// Its name, the repository's once.
        name: String,
        /// How long it works, as 90m, 12h, 30d (a number alone: days);
        /// default: until it is deleted. It stops when the token that
        /// makes it does, at the latest (a login's, pkgpod login).
        #[arg(long, value_parser = duration)]
        expires: Option<i64>,
    },
    /// The repository's tokens, none's secret.
    List { repo: String },
    /// Delete one, by its id (pkgpod repo token list): it stops working.
    Delete {
        repo: String,
        id: i64,
        #[command(flatten)]
        yes: Yes,
    },
}

#[derive(Subcommand)]
pub enum SecretCmd {
    /// A proxy's secrets, by origin: kind, who set it, when, and
    /// whether the upstream is there now.
    List {
        /// The proxy.
        repo: String,
    },
    /// Set the secret for the upstream's origin (or --origin's), in
    /// place of one there; the password or token is asked for on the
    /// terminal.
    ///
    /// pkgpod repo secret set npm-private basic --user ci
    ///
    /// pkgpod repo secret set ghcr bearer --secret-stdin < token.txt
    Set {
        /// The proxy.
        repo: String,
        /// basic (a user and a password) or bearer (a token).
        kind: String,
        /// The user of a basic secret.
        #[arg(long)]
        user: Option<String>,
        /// An address whose origin it is for (default: the upstream's).
        #[arg(long)]
        origin: Option<String>,
        /// Read the password or token from stdin.
        #[arg(long)]
        secret_stdin: bool,
    },
    /// Delete the secret for the upstream's origin (or --origin's).
    Delete {
        /// The proxy.
        repo: String,
        /// An address whose origin's secret goes (default: the
        /// upstream's).
        #[arg(long)]
        origin: Option<String>,
        #[command(flatten)]
        yes: Yes,
    },
}

#[derive(Subcommand)]
pub enum UserCmd {
    /// Every user.
    List,
    /// Create a user (its password is asked for).
    Create {
        name: String,
        /// A server admin.
        #[arg(long)]
        admin: bool,
        /// Read the password from stdin.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change a user (admin, disabled, password).
    Set {
        name: String,
        /// A server admin (true) or not (false).
        #[arg(long)]
        admin: Option<bool>,
        /// Not able to log in (true) or able again (false).
        #[arg(long)]
        disabled: Option<bool>,
        /// Set a new password (asked on the terminal).
        #[arg(long)]
        password: bool,
        /// Set a new password, read from stdin.
        #[arg(long)]
        password_stdin: bool,
        /// With a new password: keep the user's tokens (else they are
        /// deleted).
        #[arg(long)]
        keep_tokens: bool,
    },
    /// Delete a user (what goes with them is shown and asked first).
    Delete {
        name: String,
        // Lane d (P10b).
        #[command(flatten)]
        yes: Yes,
    },
    /// Turn off a user's two-step sign-in: its authenticator app,
    /// security keys and recovery codes (server admins). On the server's
    /// machine without a login: `pkgpod admin reset-2fa`.
    #[command(name = "reset-2fa")]
    Reset2fa {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
    /// Change your own password; your console sessions end, your
    /// tokens are kept unless --revoke-tokens.
    Passwd {
        /// Read the current and the new password from stdin, a line
        /// each.
        #[arg(long)]
        password_stdin: bool,
        /// Delete every token of yours too (this login's included).
        #[arg(long)]
        revoke_tokens: bool,
    },
    // Lane b (P10b): linked accounts.
    /// Linked accounts (sign-in identities): list a user's (server
    /// admins) or yours, unlink one.
    #[command(subcommand)]
    Identity(IdentityCmd),
    // Lane c (P10b): a user who leaves.
    /// Offboard a user (server admins): disable it, end its sessions,
    /// revoke its tokens, unlink its sign-in identities, take it out of
    /// the teams a sign-in integration put it in. Shows the plan (with
    /// the trust rules acting as it and the repositories it alone
    /// administers, left as they are) and asks first.
    Offboard {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
}

/// `pkgpod user identity`.
#[derive(Subcommand)]
pub enum IdentityCmd {
    /// A user's linked accounts (server admins), or yours without a
    /// name.
    List { name: Option<String> },
    /// Unlink a linked account, by its id: yours, or with --user a
    /// user's (server admins); yours only while you keep a way to sign
    /// in (a password or another linked account).
    Delete {
        id: i64,
        /// The user whose account it is (default: you).
        #[arg(long)]
        user: Option<String>,
        #[command(flatten)]
        yes: Yes,
    },
}

// Lane c (P10b): who reaches what.
#[derive(Subcommand)]
pub enum AccessCmd {
    /// Grants, team members, tokens, trust rules and hooks of a
    /// repository (its admins), or of every one (server admins), each
    /// with its last use; flagged when never used, unused for 90 days,
    /// without expiry, or an admin without two-step sign-in.
    Review { repo: Option<String> },
}

#[derive(Subcommand)]
pub enum TeamCmd {
    /// Teams and their members: all (server admins), or yours.
    List,
    /// A team's members and what it reaches, its grants (server admins
    /// and the team's admins).
    Show { team: String },
    /// Create a team (server admins).
    Create {
        name: String,
        /// Its first admin, a user there is.
        #[arg(long)]
        admin: Option<String>,
    },
    /// Delete a team (server admins; what goes with it is shown and
    /// asked first).
    Delete {
        name: String,
        // Lane d (P10b).
        #[command(flatten)]
        yes: Yes,
    },
    /// Add users there are to a team (server admins and the team's
    /// admins): as members (one in the team keeps their role), or with
    /// --admin as its admins, who add and remove its members.
    Add {
        team: String,
        #[arg(required = true)]
        users: Vec<String>,
        /// To its admins (added to the team if not in it).
        #[arg(long)]
        admin: bool,
    },
    /// Remove users from a team, admins too; with --admin from its
    /// admins only, members still (the last admin: server admins only).
    Remove {
        team: String,
        #[arg(required = true)]
        users: Vec<String>,
        /// From its admins only: they stay members.
        #[arg(long)]
        admin: bool,
    },
}

#[derive(Subcommand)]
pub enum GrantCmd {
    /// Rights on a repository.
    List { repo: String },
    /// Give `user:<name>` or `team:<name>` a role (read, write, admin) on a
    /// repository (or `*`, every one).
    Set {
        repo: String,
        subject: String,
        role: String,
        // Lane d (P10b).
        /// Of role admin: all but what cannot be undone (deleting the
        /// repository, a file's version, keeping fewer versions). An
        /// admin grant may destroy only where its maker may.
        #[arg(long)]
        no_destroy: bool,
    },
    /// Delete `user:<name>`'s or `team:<name>`'s role on a repository.
    Delete {
        repo: String,
        subject: String,
        #[command(flatten)]
        yes: Yes,
    },
}

#[derive(Subcommand)]
pub enum TokenCmd {
    /// Your tokens.
    List {
        /// Every user's (server admins).
        #[arg(long)]
        all: bool,
    },
    /// Make a token; it is printed once.
    ///
    /// pkgpod token create ci --repos 'storage:monthly/,storage:status/' --write
    Create {
        name: String,
        /// Only for these repositories, each whole or as REPO:PREFIX/:
        /// such a token reads REPO and writes it (a files repository)
        /// only under its prefixes.
        #[arg(long, value_delimiter = ',')]
        repos: Vec<String>,
        /// May change repositories (default: read only).
        #[arg(long)]
        write: bool,
        /// Of role admin: it does what you may, as an admin of the
        /// repositories you administer; a server admin's without --repos
        /// acts as one (users, keys, settings). It needs a login with
        /// --admin (or such a token). Otherwise a token writes at most.
        #[arg(long)]
        admin: bool,
        /// How long it works, in whole days: 30d (a number alone: days;
        /// default: never).
        #[arg(long, value_name = "DURATION", value_parser = whole_days)]
        expires: Option<i64>,
        // Lane c (P10b): a master token, destroy.
        /// A master token: it makes host tokens (pkgpod token host) and
        /// nothing else, of role read.
        #[arg(long, conflicts_with_all = ["write", "admin"])]
        master: bool,
        /// With --admin: it may do what cannot be undone (delete a
        /// repository or a file's version, keep fewer versions), as you
        /// may. Only a token with it makes one with it.
        // Lane p (P10e): with --admin, as the server asks.
        #[arg(long, conflicts_with = "master", requires = "admin")]
        destroy: bool,
    },
    /// Delete a token (by the id list shows).
    Delete {
        id: i64,
        #[command(flatten)]
        yes: Yes,
    },
    // Lane c (P10b): a host's token.
    /// A host's token, made by the master token in PKGPOD_TOKEN (or
    /// --token): it reads what the master names, as long as the master
    /// lasts; made again for the host, the one before stops working.
    ///
    /// PKGPOD_TOKEN=<master> pkgpod token host web1 --apt-auth https://pkg.example.org/ppa/
    Host {
        host: String,
        /// Print an apt auth.conf.d file for the repository at this
        /// address (for /etc/apt/auth.conf.d/pkgpod-<repo>.conf, mode
        /// 0600) instead of the token alone.
        #[arg(long, value_name = "REPO_URL")]
        apt_auth: Option<String>,
        /// How long it works, in whole days (30d; a number alone: days),
        /// if less than the master token has left.
        #[arg(long, value_name = "DURATION", value_parser = whole_days)]
        expires: Option<i64>,
    },
}

#[derive(Subcommand)]
pub enum HostCmd {
    /// Every host the repositories' addresses name, and its page.
    List,
    /// Set a host's page; what is left out stays.
    ///
    /// pkgpod host set mirror.example.org --title "Mirrors" --header README.md
    Set {
        host: String,
        /// The page's title.
        #[arg(long)]
        title: Option<String>,
        /// A Markdown file shown above the repositories ("-": stdin;
        /// an empty file removes it).
        #[arg(long)]
        header: Option<std::path::PathBuf>,
        /// A Markdown file shown below them.
        #[arg(long)]
        footer: Option<std::path::PathBuf>,
    },
    /// Show a host's page settings (its Markdown as written).
    Show { host: String },
    /// Delete a host's page (the list of repositories stays).
    Delete {
        host: String,
        #[command(flatten)]
        yes: Yes,
    },
}

#[derive(Subcommand)]
pub enum ScheduleCmd {
    /// Every mirror's schedule, next run and last sync; with --plan the
    /// syncs of the next day, and which wait for a slot or are skipped.
    List {
        /// The syncs of the next day instead.
        #[arg(long)]
        plan: bool,
    },
    /// Set a mirror's schedule (cron, in the server's time zone: "0 */6 * * *",
    /// @daily); "" syncs it only when asked.
    Set { repo: String, schedule: String },
    /// No scheduled sync starts (server admins); the schedules stay.
    Pause,
    /// Scheduled syncs start again.
    Resume,
}

#[derive(Subcommand)]
pub enum WebhookCmd {
    /// Webhooks and their last delivery.
    List,
    /// Create a webhook, or change the one of the same name.
    ///
    /// `pkgpod webhook create deploy https://api.github.com/repos/org/app/dispatches
    ///   --kind github --secret-stdin --events version --repos ppa`
    ///
    /// `pkgpod webhook create chat https://chat.example.org/hooks/ID
    ///   --kind template --template body.json --events version,job-failed`
    Create {
        name: String,
        /// Where deliveries are sent.
        #[arg(value_name = "URL")]
        address: String,
        /// json (signed with the secret), github (repository_dispatch;
        /// the secret is a token), slack, or template (--template).
        #[arg(long, default_value = "json")]
        kind: String,
        /// Kind template: a file of the body sent ("-": stdin), with
        /// {{event}}, {{repo}}, {{version}}, {{summary}}, {{actor}},
        /// {{time}}, {{url}} filled in.
        #[arg(long, value_name = "FILE")]
        template: Option<std::path::PathBuf>,
        /// Kind template: what the body is sent as (default
        /// application/json, whose values are JSON-escaped).
        #[arg(long, value_name = "TYPE")]
        content_type: Option<String>,
        /// version, label, job, job-failed, upstream (a proxy's source
        /// failing, or answering again), server (a disk filling, a
        /// failed garbage collection, a scrub's problems; not with
        /// --repos), mirror-lag (a mirror behind its upstream past its
        /// lag_alert_hours, and caught up after), unlabel, delete (a
        /// repository), held, released, rejected (a change held for
        /// review), state (a package version hidden, quarantined or
        /// available again), redacted, unredacted (a file).
        #[arg(long, value_delimiter = ',', required = true)]
        events: Vec<String>,
        /// Only these repositories (default: all).
        #[arg(long, value_delimiter = ',')]
        repos: Vec<String>,
        /// Read the secret from stdin (kept if left out on a change).
        #[arg(long)]
        secret_stdin: bool,
        /// Kept, but nothing sent.
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a webhook.
    Delete {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
    /// The last deliveries, newest first.
    Deliveries { name: String },
    /// Send a ping.
    Ping { name: String },
    /// Send a delivery again.
    Retry { name: String, id: i64 },
}

#[derive(Subcommand)]
pub enum HookCmd {
    /// Hooks, with the repositories that run each.
    List,
    /// Create a hook: a command run on the server with no shell, or an
    /// HTTP endpoint posted to (--http: --url names the server).
    /// --command takes the rest of the line.
    ///
    /// `pkgpod hook create lint --timeout 30 --command /usr/local/bin/lint --strict`
    ///
    /// `pkgpod hook create scan --http https://scan.example.org/hook --secret-file scan.key`
    Create {
        name: String,
        /// The program and its arguments: the rest of the line.
        #[arg(
            long,
            value_name = "ARG",
            num_args = 1..,
            allow_hyphen_values = true,
            conflicts_with = "http",
            required_unless_present = "http"
        )]
        command: Vec<String>,
        /// An http(s) address the upload is posted to.
        #[arg(long, value_name = "URL")]
        http: Option<String>,
        /// A file whose first line signs the HTTP hook's requests.
        #[arg(long, value_name = "FILE", requires = "http")]
        secret_file: Option<std::path::PathBuf>,
        /// How long it may take, in seconds (1 to 600; default 60).
        #[arg(long, value_name = "S")]
        timeout: Option<i64>,
    },
    /// Delete a hook no repository runs.
    Delete {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
    /// Run a hook on a sample upload (one made-up file) and say what it
    /// said.
    Test { name: String },
    /// The last deliveries to a hook after publishing (a new version of
    /// a repository that names it in hooks_after), newest first: each
    /// one's state, tries, the last one's status and error.
    Deliveries { name: String },
    /// Send a delivery after publishing again, now (its ID as
    /// `pkgpod hook deliveries NAME` lists it).
    Retry { name: String, id: i64 },
}

/// `pkgpod held`: each its own word, so no repository's name (release,
/// say) is read as one.
#[derive(Args)]
pub struct HeldArgs {
    #[command(subcommand)]
    pub cmd: HeldCmd,
}

#[derive(Subcommand)]
pub enum HeldCmd {
    /// A repository's held changes.
    List { repo: String },
    /// A held change: what it brings, its checks' findings, its files.
    Show { repo: String, id: i64 },
    /// Publish a held change as it was uploaded (its checks are not run
    /// again; one written through a group is guarded by it again).
    Release { repo: String, id: i64 },
    /// Reject a held change: it goes, never published (what it brings
    /// is shown and asked first).
    Reject {
        repo: String,
        id: i64,
        /// Why: kept in the audit log, told to webhooks.
        #[arg(long, default_value = "")]
        reason: String,
        // Lane d (P10b).
        #[command(flatten)]
        yes: Yes,
    },
}

/// A held change in a line: id, what, who, why, until when.
fn held_line(h: &Value) -> Vec<String> {
    vec![
        s(&h["id"]),
        s(&h["summary"]),
        s(&h["actor"]),
        s(&h["message"]),
        when(h["created"].as_i64()),
        h["expires"]
            .as_i64()
            .map_or_else(|| "never".into(), |t| when(Some(t))),
    ]
}

// Parsed once per run: the size of its largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub enum TrustCmd {
    /// Trust rules.
    List,
    /// Create a trust rule, or replace the one of the same name.
    ///
    /// pkgpod trust create release --github org/repo --ref 'refs/tags/v*'
    ///   --workflow release.yml --user ci --repos ppa
    Create {
        name: String,
        /// A GitHub Actions repository (owner/name): the issuer is GitHub's.
        #[arg(long)]
        github: Option<String>,
        /// The git ref the job runs for (refs/heads/master, refs/tags/v*).
        #[arg(long = "ref")]
        git_ref: Option<String>,
        /// The workflow file the job runs in (release.yml), GitHub only.
        #[arg(long, requires = "github")]
        workflow: Option<String>,
        /// The deployment environment the job runs in.
        #[arg(long)]
        environment: Option<String>,
        /// Any claim the token must carry (claim=pattern; * matches any run).
        #[arg(long = "claim", value_name = "CLAIM=PATTERN")]
        claims: Vec<String>,
        /// Another issuer than GitHub's (its https URL).
        #[arg(long)]
        issuer: Option<String>,
        /// The audience the CI's token must be for (default: the
        /// server's console_url; a changed rule keeps its own).
        #[arg(long)]
        audience: Option<String>,
        /// The pkgpod user whose token is given (server admins). Without
        /// one, the token writes to the rule's repositories and nothing
        /// else (as `trust:<rule>`): what a repository's admins may make.
        #[arg(long)]
        user: Option<String>,
        /// The repositories the token is for.
        #[arg(long, value_delimiter = ',', required = true)]
        repos: Vec<String>,
        /// A token that only reads.
        #[arg(long)]
        read_only: bool,
        /// How long the token lasts, in whole minutes: 15m, 1h (1 to 60
        /// minutes).
        #[arg(long, value_name = "DURATION", default_value = "15m", value_parser = whole_minutes)]
        expires: i64,
    },
    /// Delete a trust rule.
    Delete {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
}

#[derive(Subcommand)]
pub enum ListenerCmd {
    /// Listeners and their state.
    List,
    /// Add or change a listener.
    Set {
        name: String,
        addr: String,
        /// A PEM certificate chain file: HTTPS (with --key).
        #[arg(long, default_value = "")]
        cert: String,
        /// The certificate's PEM key file.
        #[arg(long, default_value = "")]
        key: String,
        /// Kept, but not listening.
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a listener.
    Delete {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
}

#[derive(Subcommand)]
pub enum KeyCmd {
    /// Signing keys.
    List,
    /// Import a secret key (as gpg --export-secret-keys --armor writes
    /// it; `-` for standard input).
    Import {
        name: String,
        file: String,
        /// A file holding the key's passphrase, if it has one.
        #[arg(long, default_value = "")]
        passphrase_file: String,
        /// Replace the key of that name (what signs with it is shown
        /// and asked first).
        #[arg(long)]
        replace: bool,
        // Lane d (P10b).
        #[command(flatten)]
        yes: Yes,
    },
    /// Make a new Ed25519 key.
    Generate {
        name: String,
        uid: String,
        /// Replace the key of that name (what signs with it is shown
        /// and asked first).
        #[arg(long)]
        replace: bool,
        // Lane d (P10b).
        #[command(flatten)]
        yes: Yes,
    },
    /// Make a key the one that signs for repositories naming none.
    Default { name: String },
    /// Delete a key (what signs with it is shown and asked first).
    Delete {
        name: String,
        /// Delete it although repositories sign with it.
        #[arg(long)]
        force: bool,
        // Lane d (P10b).
        #[command(flatten)]
        yes: Yes,
    },
    /// Print the public key.
    Public { name: String },
    /// Rotate a key to another: for some days both sign the Release
    /// files of the deb repositories it signs (key.asc holds both), then
    /// the other alone, in its place (the default where it was, the key
    /// of the repositories that named it).
    Rotate {
        name: String,
        /// The key that signs in its place at the end.
        #[arg(long, required_unless_present_any = ["cancel", "end"])]
        to: Option<String>,
        /// The days both sign.
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// Take the rotation back: the key signs alone again.
        #[arg(long, conflicts_with_all = ["to", "end"])]
        cancel: bool,
        /// End the rotation now: the next key signs alone in its place.
        #[arg(long, conflicts_with = "to")]
        end: bool,
    },
}

#[derive(Subcommand)]
pub enum StorageCmd {
    /// Storages, their directories, how full their disks are (used,
    /// free, ok, warn or refuse) and whether they are offline.
    List,
    /// Add a storage, or change its directory (an empty one, or one
    /// with the storage's mark).
    Set {
        name: String,
        path: String,
        /// Take an empty directory (or one not there) for a storage that
        /// holds repositories: they start without their files. Without
        /// it that is refused, as a disk not mounted.
        #[arg(long)]
        empty: bool,
    },
    /// Take the files in a storage's directory for its own: write its
    /// mark there, and bring it online.
    Adopt { name: String },
    /// Delete a storage no repository uses.
    Delete {
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
}

/// `pkgpod label`.
#[derive(Subcommand)]
pub enum LabelCmd {
    /// The labels of a repository.
    List { repo: String },
    /// Name a version (default: the current one); --force moves a label
    /// there is.
    Set {
        repo: String,
        name: String,
        /// The version to name: a number or label (default: the current one).
        #[arg(long, short)]
        version: Option<String>,
        /// A note kept with the label.
        #[arg(long, default_value = "")]
        note: String,
        /// Move an existing label.
        #[arg(long)]
        force: bool,
        /// Follow the current version at each commit (moved by hand
        /// later without --rolling, it stays where it is put).
        #[arg(long)]
        rolling: bool,
    },
    /// Delete a label (not a protected one).
    Delete {
        repo: String,
        name: String,
        #[command(flatten)]
        yes: Yes,
    },
    /// Protect a label (repository admins): it is neither moved nor
    /// deleted until it is unprotected.
    Protect { repo: String, name: String },
    /// Unprotect a protected label (repository admins).
    Unprotect { repo: String, name: String },
}

/// `pkgpod history`.
#[derive(Subcommand)]
pub enum HistoryCmd {
    /// The versions a files repository keeps of a file, newest first.
    List { repo: String, path: String },
    /// Delete version N of a file (its number), not the file there now:
    /// S3's DeleteObjectVersion. Its blob goes at the next gc.
    Rm {
        repo: String,
        path: String,
        /// The version's number (pkgpod history list).
        #[arg(value_name = "N")]
        version: u64,
        #[command(flatten)]
        yes: Yes,
    },
}

/// `pkgpod job`.
#[derive(Subcommand)]
pub enum JobCmd {
    /// Recent jobs (of one repository, or all).
    List {
        repo: Option<String>,
        /// Only those in this state: queued, running, ok, failed,
        /// cancelled, stopped, or active (queued or running); server
        /// admins.
        #[arg(long)]
        state: Option<String>,
        /// Only syncs, imports, republishes, scans, full checks or
        /// backups (check, backup: the server's own); server admins.
        #[arg(long)]
        kind: Option<String>,
        /// At most this many, the newest first.
        #[arg(short = 'n', long)]
        limit: Option<usize>,
        /// Only jobs older than this one (the next page).
        #[arg(long)]
        before: Option<i64>,
    },
    /// A job and its log.
    Show { id: i64 },
    /// Stop a job.
    Cancel { id: i64 },
    /// The server's recent log since it started, what its jobs and
    /// requests logged (server admins).
    Log {
        /// error, warn, info, debug, trace: that or more severe.
        #[arg(long, default_value = "info")]
        level: String,
        /// Only events with this text.
        #[arg(long)]
        grep: Option<String>,
        /// How many of the newest.
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
        /// Keep printing new events as they come.
        #[arg(short, long)]
        follow: bool,
    },
}

/// `pkgpod cache`.
#[derive(Subcommand)]
pub enum CacheCmd {
    /// What a proxy's cache holds, by path prefix.
    List {
        repo: String,
        /// Only paths that start with it.
        #[arg(default_value = "")]
        prefix: String,
    },
    /// Pin paths: they stay over the cache's size limit.
    Pin {
        repo: String,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Unpin paths.
    Unpin {
        repo: String,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Evict paths: forgotten, fetched again when asked (their files go
    /// at the next garbage collection).
    Evict {
        repo: String,
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        yes: Yes,
    },
    /// Fetch paths now, as a client asking would.
    Prefetch {
        repo: String,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Forget the lists kept (version lists, tags; the proxy's admins):
    /// asked again at their next request, the files staying.
    ForgetLists { repo: String },
}

/// `pkgpod badge`.
#[derive(Subcommand)]
pub enum BadgeCmd {
    /// A repository's badge token and its address.
    Show { repo: String },
    /// Make a new badge token (the one before stops working: asked
    /// first where there is one).
    Create {
        repo: String,
        #[command(flatten)]
        yes: Yes,
    },
    /// Delete the badge token: the badges are not shown.
    Delete {
        repo: String,
        #[command(flatten)]
        yes: Yes,
    },
}

/// `pkgpod state`.
#[derive(Subcommand)]
pub enum StateCmd {
    /// The package versions of a repository that are not available.
    List { repo: String },
    /// Set a package version's state: hidden, left out of the indexes,
    /// its files served still (as a yank); quarantined, left out, and
    /// its files refused (403); available, neither. A hosted repository
    /// is published again.
    ///
    /// pkgpod state set ppa hello@1.0.0 quarantined --reason "a bad build"
    Set {
        repo: String,
        /// The package version, NAME@VERSION (the last @ splits them).
        package: String,
        /// hidden, quarantined or available.
        #[arg(value_parser = ["hidden", "quarantined", "available"])]
        state: String,
        /// Why: said to a client refused a quarantined version's file.
        #[arg(long, default_value = "")]
        reason: String,
    },
}

/// `pkgpod redaction`.
#[derive(Subcommand)]
pub enum RedactionCmd {
    /// The redacted files of a hosted repository or a proxy.
    List { repo: String },
    /// Redact a file: every address of the repository answers it 410
    /// Gone, with why; its admins can still fetch it.
    ///
    /// pkgpod redaction create ppa pool/main/h/hello/hello_1.0_amd64.deb --reason "holds a key"
    Create {
        repo: String,
        /// The file's path in the current version (or a proxy's cache),
        /// or sha256:<hex>.
        path: String,
        /// Why: said to a client refused the file.
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Serve a redacted file again.
    Delete {
        repo: String,
        /// A path a redacted file was at (as pkgpod redaction list
        /// lists it), or sha256:<hex>.
        path: String,
        #[command(flatten)]
        yes: Yes,
    },
}

/// `key=value` pairs as a JSON object; lists comma-separated stay text
/// (the server reads them by the schema).
fn kv(pairs: &[String]) -> Result<Value, CliError> {
    let mut m = serde_json::Map::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .ok_or_else(|| CliError::usage(format!("{p:?}: expected KEY=VALUE")))?;
        m.insert(k.to_string(), Value::String(v.to_string()));
    }
    Ok(Value::Object(m))
}

/// Settings as [`kv`] gives them, a value that is a JSON list or object
/// (`publish_rules=[]`, `cooldown_exempt=["acme-*"]`) sent as JSON.
fn settings_kv(pairs: &[String]) -> Result<Value, CliError> {
    let mut m = kv(pairs)?;
    for v in m.as_object_mut().into_iter().flat_map(|m| m.values_mut()) {
        let t = v.as_str().unwrap_or_default().trim();
        if t.starts_with(['[', '{'])
            && let Ok(j @ (Value::Array(_) | Value::Object(_))) = serde_json::from_str(t)
        {
            *v = j;
        }
    }
    Ok(m)
}

fn query(pairs: &[String]) -> Result<String, CliError> {
    let mut q = Vec::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .ok_or_else(|| CliError::usage(format!("{p:?}: expected KEY=VALUE")))?;
        q.push(format!("{}={}", enc(k), enc(v)));
    }
    Ok(q.join("&"))
}

/// The download name an upload of file `fname` gives where the CLI
/// says it: into a files repository (`repo`, as the API shows it), to a
/// path (`path=`, not a directory) whose name is not the file's, unless
/// `name=` is given.
fn download_name(repo: &Value, params: &[String], fname: &str) -> Option<String> {
    if repo["format"] != "files" || fname.is_empty() {
        return None;
    }
    let get = |k: &str| {
        params
            .iter()
            .rev()
            .find_map(|p| p.split_once('=').filter(|(a, _)| *a == k).map(|x| x.1))
    };
    if get("name").is_some() {
        return None;
    }
    let path = get("path")?.trim();
    if path.ends_with('/') {
        return None;
    }
    let target = path.rsplit('/').next().unwrap_or(path);
    (!target.is_empty() && target != fname).then(|| fname.to_string())
}

/// The sha256 of file `f`, read through (an image may be gigabytes).
fn sha256_of(f: &std::path::Path) -> Result<String, CliError> {
    let failed = |e: std::io::Error| CliError::other(format!("{}: {e}", f.display()));
    let file = std::fs::File::open(f).map_err(failed)?;
    let (d, _) = pkgpod_base::Digest::of_reader(file).map_err(failed)?;
    Ok(d.hex())
}

/// A files entry's metadata (`meta`) as the upload parameters that gave
/// it: `content_type=... cache_control=... meta.<key>=...`.
fn meta_text(meta: &Value) -> String {
    let mut out = Vec::new();
    for k in ["content_type", "cache_control"] {
        if let Some(v) = meta[k].as_str() {
            out.push(format!("{k}={v}"));
        }
    }
    for (k, v) in meta["meta"].as_object().into_iter().flatten() {
        out.push(format!("meta.{k}={}", s(v)));
    }
    out.join(" ")
}

fn when(t: Option<i64>) -> String {
    t.and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map(|t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "-".into())
}

fn table(rows: Vec<Vec<String>>) {
    let n = rows.iter().map(Vec::len).max().unwrap_or(0);
    let w: Vec<usize> = (0..n)
        .map(|i| {
            rows.iter()
                .map(|r| r.get(i).map_or(0, |s| s.chars().count()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    for r in rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            if i + 1 == r.len() {
                line.push_str(c);
            } else {
                line.push_str(&format!("{c:<w$}  ", w = w[i]));
            }
        }
        println!("{}", line.trim_end());
    }
}

/// The strings of a JSON list (none if it is not one).
fn strs(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().map(s).collect()
}

/// `m` of each of `users` in team `team`'s `list` (members, admins).
fn team_change(
    c: &Client,
    m: Method,
    list: &str,
    team: &str,
    users: &[String],
) -> Result<(), CliError> {
    for u in users {
        c.send(
            m.clone(),
            &format!("/api/v1/teams/{}/{list}/{}", enc(team), enc(u)),
            &Value::Null,
        )?;
    }
    Ok(())
}

fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".into(),
        v => v.to_string(),
    }
}

/// A count in words: `1 package`, `2 packages`.
fn count(n: &Value, one: &str) -> String {
    format!("{} {one}{}", s(n), if *n == 1 { "" } else { "s" })
}

struct Ctx {
    c: Client,
    json: bool,
    /// -q: a list prints a name or id a line, the rest nothing but a
    /// one-time value (a token, a link).
    quiet: bool,
    /// Lane c (P11b): where the token sent came from.
    from: me::Source,
}

/// The JSON a command prints with --json.
fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).expect("json"));
}

/// A list to print: see [`Ctx::rows`].
struct Rows<'a> {
    x: &'a Ctx,
    rows: &'a str,
    key: fn(&Value) -> String,
}

impl Rows<'_> {
    fn print(&self, v: &Value, human: impl FnOnce(&Value)) {
        if !self.x.quiet || self.x.json {
            return self.x.print(v, human);
        }
        let list = if self.rows.is_empty() {
            v
        } else {
            &v[self.rows]
        };
        for r in list.as_array().into_iter().flatten() {
            println!("{}", (self.key)(r));
        }
    }
}

/// What `pkgpod ls -q` prints of an entry: its name, a directory's
/// with a `/`.
fn ls_key(e: &Value) -> String {
    match e["type"].as_str() {
        Some("dir") => format!("{}/", s(&e["name"])),
        _ => s(&e["name"]),
    }
}

/// --json and -q, for the commands that run before a [`Ctx`] (login).
#[derive(Clone, Copy)]
pub(crate) struct Out {
    json: bool,
    quiet: bool,
}

impl Out {
    /// Prints `v` (who is logged in, never the token) with --json; true
    /// where nothing more is to be printed (--json or -q).
    pub(crate) fn logged_in(self, v: &Value) -> bool {
        if self.json {
            print_json(v);
        }
        self.json || self.quiet
    }

    /// Neither --json nor -q: lines for a person.
    pub(crate) fn plain(self) -> bool {
        !self.json && !self.quiet
    }
}

impl Ctx {
    /// Lane c (P11b): where the token sent came from.
    fn from(&self) -> me::Source {
        self.from
    }

    /// The reply: its JSON with --json, nothing with -q, else `human`;
    /// what it warns of on stderr whatever the mode ([`Ctx::warn`]).
    fn print(&self, v: &Value, human: impl FnOnce(&Value)) {
        if self.json {
            print_json(v);
        } else if !self.quiet {
            human(v);
        }
        self.warn(v);
    }

    // Lane c (P11b): warnings on stderr in every mode, so that -q hides
    // only the normal output.
    /// What reply `v` warns of, on stderr in every mode: its warnings,
    /// or those of each outcome a list of them holds (an upload's); with
    /// -q, a change held for review, which the normal output tells.
    fn warn(&self, v: &Value) {
        let each: Vec<&Value> = match v {
            Value::Array(a) => a.iter().filter(|r| r["summary"].is_string()).collect(),
            v => vec![v],
        };
        for r in each {
            show_warnings(r);
            if self.quiet && !self.json && r["held"].is_i64() {
                eprintln!("{}: {}", s(&r["summary"]), s(&r["message"]));
            }
        }
    }

    /// A list: the reply, or its array `rows`; with -q `key` of each
    /// entry, a line each.
    fn rows<'a>(&'a self, rows: &'a str, key: fn(&Value) -> String) -> Rows<'a> {
        Rows { x: self, rows, key }
    }

    /// A reply that holds what is shown once (a token, a link): printed
    /// with -q too.
    fn show(&self, v: &Value, human: impl FnOnce(&Value)) {
        if self.json {
            print_json(v);
        } else {
            human(v);
        }
        self.warn(v);
    }

    /// A command with nothing to list, done: with --json the reply, or
    /// `what` where the reply holds nothing; with -q nothing; else `text`
    /// (none where empty).
    fn done(&self, reply: &Value, what: Value, text: &str) {
        if self.json {
            let empty = reply.is_null() || reply.as_object().is_some_and(|o| o.is_empty());
            print_json(if empty { &what } else { reply });
        } else if !self.quiet && !text.is_empty() {
            println!("{text}");
        }
        self.warn(reply);
    }

    /// Shows a plan, asks, applies.
    fn plan(&self, path: &str, body: &Value, yes: &PlanYes) -> Result<(), CliError> {
        self.plan_with(path, body, yes, |_| {})
    }

    /// [`Ctx::plan`], `first` printing more of the reply before the plan.
    fn plan_with(
        &self,
        path: &str,
        body: &Value,
        yes: &PlanYes,
        first: impl Fn(&Value),
    ) -> Result<(), CliError> {
        self.plan_by(path, yes, first, |p| self.c.post(p, body))
    }

    /// [`Ctx::plan_with`], the plan asked for by `send` (of the path,
    /// with `apply=1` in its query to apply at once).
    fn plan_by(
        &self,
        path: &str,
        yes: &PlanYes,
        first: impl Fn(&Value),
        send: impl Fn(&str) -> Result<Value, CliError>,
    ) -> Result<(), CliError> {
        if yes.yes {
            let sep = if path.contains('?') { '&' } else { '?' };
            let out = send(&format!("{path}{sep}apply=1"))?;
            self.print(&out, |v| {
                first(v);
                show_outcome(v)
            });
            return Ok(());
        }
        let p = send(path)?;
        if self.json {
            // The plan, for a script to apply (pkgpod apply <plan>).
            print_json(&p);
            show_warnings(&p);
            return Ok(());
        }
        let id = p["plan"].as_str().unwrap_or_default();
        let none = p["total_changes"].as_u64() == Some(0);
        // With -q too where it is asked about: no one applies it unseen.
        if !self.quiet || (!none && !yes.plan && term::interactive()) {
            first(&p);
            show_plan(&p);
        }
        show_warnings(&p);
        if none {
            if !self.quiet {
                println!("nothing to change");
            }
            return Ok(());
        }
        if yes.plan {
            // With -q the id alone, for `pkgpod apply`.
            match self.quiet {
                true => println!("{id}"),
                false => println!("plan {id}: apply it with pkgpod apply {id} (kept for an hour)"),
            }
            return Ok(());
        }
        if !term::interactive() {
            return Err(CliError::usage(format!(
                "plan {id} not applied: no terminal to ask on (apply it with pkgpod apply \
                 {id}, or run again with -y)"
            )));
        }
        if term::confirm("Apply?") {
            let out = self
                .c
                .post(&format!("/api/v1/plans/{id}/apply"), &Value::Null)?;
            self.print(&out, show_outcome);
        } else if !self.quiet {
            println!("not applied (plan {id} is kept for an hour)");
        }
        Ok(())
    }
}

fn show_changes(v: &Value) {
    for c in v["changes"].as_array().into_iter().flatten() {
        let mark = match c["change"].as_str() {
            Some("added") => "+",
            Some("removed") => "-",
            _ => "~",
        };
        println!("  {mark} {}", s(&c["path"]));
    }
    let total = v["total_changes"].as_u64().unwrap_or(0);
    let shown = v["changes"].as_array().map_or(0, Vec::len) as u64;
    if total > shown {
        println!("  ... and {} more", total - shown);
    }
}

fn show_plan(v: &Value) {
    println!("{} (from version {})", s(&v["summary"]), s(&v["base"]));
    show_changes(v);
}

fn show_outcome(v: &Value) {
    match v["version"].as_i64() {
        Some(n) => println!("{}: version {n}", s(&v["summary"])),
        // Held for review: why, its id, where to see it.
        None if v["held"].is_i64() => println!("{}: {}", s(&v["summary"]), s(&v["message"])),
        None => println!("{}: nothing changed", s(&v["summary"])),
    }
}

/// Lane c (P11b): the warning that user `name` was left with no way to
/// sign in (reply `v` of a change of it says so), on stderr.
pub(crate) fn no_way_in(v: &Value, name: &str) {
    if v["no_way_in"] == true {
        eprintln!(
            "warning: {name} has no way to sign in: no password, and no linked account; give \
             it a password (pkgpod user set {name} --password), then it links its accounts again"
        );
    }
}

/// What a reply warns of (a plan: links it leaves pointing at nothing),
/// on stderr.
fn show_warnings(v: &Value) {
    for w in v["warnings"].as_array().into_iter().flatten() {
        eprintln!("warning: {}", s(w));
    }
}

pub fn run(
    url: Option<String>,
    token: Option<String>,
    json: bool,
    quiet: bool,
    cmd: Cmd,
) -> Result<(), CliError> {
    let saved = load_saved();
    let url = url
        .or_else(|| saved.as_ref().map(|s| s.url.clone()))
        .unwrap_or_else(|| "http://127.0.0.1:8090".into());
    if let Cmd::Login {
        user,
        password_stdin,
        admin,
        oidc,
        audience,
        rule,
        destroy,
        device,
    } = &cmd
    {
        let out = Out { json, quiet };
        if *oidc {
            return login_oidc(&url, audience.as_deref(), rule.as_deref(), out);
        }
        // Lane c (P10b): a device's login.
        if *device {
            return tokens::login_device(&url, out);
        }
        return match user {
            Some(user) => login(&url, user, *password_stdin, *admin, *destroy, out),
            None => login_with_token(&url, *password_stdin, out),
        };
    }
    // Lane c (P11b): what asks no server.
    if let Cmd::Completion { shell } = &cmd {
        return completion::print(shell);
    }
    let given = token.clone();
    // Lane c (P11b): a token the CI's OIDC token was exchanged for that
    // has ended is exchanged again, where the CI can.
    let ci = oidc::present();
    let saved = saved.filter(|s| !(ci && oidc::ended(s)));
    // The saved token goes only to the server it was made by: another
    // --url or PKGPOD_URL may be anyone's.
    let token = match (token, saved) {
        (Some(t), _) => Some(t),
        (None, Some(s)) if !s.token.is_empty() && !same_server(&s.url, &url) => {
            eprintln!(
                "pkgpod: the saved login is for {}, not {url}: its token is not sent \
                 (log in there, or give --token)",
                s.url
            );
            None
        }
        (None, s) => s.map(|s| s.token),
    }
    .filter(|t| !t.is_empty());
    // Lane c (P11b): none given, a CI identity here: the CI's OIDC
    // token exchanged at the first call that sends a credential.
    let lazy = token.is_none() && ci && !matches!(cmd, Cmd::Logout);
    let from = match lazy {
        true => me::Source::Oidc,
        false => me::Source::of(given.as_deref(), token.as_deref()),
    };
    let mut c = Client::new(&url, token.map(|t| (t, None)))?;
    if lazy {
        let at = c.base.clone();
        c = c.with_lazy_token(move || oidc::exchange(&at));
    }
    let x = Ctx {
        c,
        json,
        quiet,
        from,
    };
    let c = &x.c;
    match cmd {
        #[cfg(feature = "server")]
        Cmd::Serve(_) | Cmd::Admin { .. } => unreachable!("handled before"),
        Cmd::Login { .. } => unreachable!("handled before"),
        Cmd::Status {
            repo: Some(repo),
            package,
        } => {
            let q = package
                .as_deref()
                .map(|p| format!("?package={}", enc(p)))
                .unwrap_or_default();
            let v = c.get(&format!("/api/v1/repos/{}/status{q}", enc(&repo)))?;
            x.print(&v, |v| {
                println!(
                    "{} ({} {}, {}): {}",
                    s(&v["repo"]),
                    s(&v["format"]),
                    s(&v["kind"]),
                    s(&v["visibility"]),
                    if v["ok"] == json!(true) {
                        "ok"
                    } else {
                        "failing"
                    }
                );
                if v["members"].is_number() {
                    // A group holds nothing of its own: what it serves,
                    // and the downloads, are its members'.
                    println!("group of {}", s(&v["members"]));
                    return;
                }
                if v["version"].is_object() {
                    println!(
                        "version {}: {}",
                        s(&v["version"]["seq"]),
                        s(&v["version"]["summary"])
                    );
                }
                if v["sync"].is_object() {
                    match (
                        v["sync"]["state"].as_str(),
                        v["sync"]["summary"].as_str().unwrap_or(""),
                    ) {
                        (None, _) => println!("never synced"),
                        (Some(st), "") => println!("last sync {st}"),
                        (Some(st), sum) => println!("last sync {st}: {sum}"),
                    }
                }
                // Packages by name; a files repository's files, and a
                // mirror's (its pool files).
                let held = match (s(&v["format"]).as_str(), v["packages"].is_number()) {
                    ("files", _) | (_, false) => count(&v["files"], "file"),
                    ("oci", true) => count(&v["packages"], "image"),
                    _ => count(&v["packages"], "package"),
                };
                println!(
                    "{held}, {} in {} days",
                    count(&v["downloads"], "download"),
                    30
                );
                if v["package"].is_object() {
                    println!(
                        "{}: latest {}, {}, {}",
                        s(&v["package"]["name"]),
                        s(&v["package"]["latest"]),
                        count(&v["package"]["versions"], "version"),
                        count(&v["package"]["downloads"], "download")
                    );
                }
            });
        }
        Cmd::Doctor(d) => crate::doctor::client(c, json, quiet, d.strict)?,
        Cmd::Status { repo: None, .. } => {
            let v = c.get("/api/v1/status")?;
            x.print(&v, |v| {
                println!("server {} at {}", s(&v["pkgpod"]), c.base);
                match v["user"].as_str() {
                    Some(u) => println!(
                        "logged in as {u}{}",
                        if v["admin"] == json!(true) {
                            " (admin)"
                        } else {
                            ""
                        }
                    ),
                    None => println!("not logged in"),
                }
            });
        }
        Cmd::Repo(r) => repo(&x, r)?,
        Cmd::Upload {
            repo,
            files,
            params,
            if_absent,
            if_match,
            dry_run,
        } => {
            let mut q = query(&params)?;
            // Lane c (P11b): run up to the commit, nothing committed.
            if dry_run {
                q = dry_run::query(q);
            }
            let mut conds = Vec::new();
            if if_absent {
                conds.push(("if-none-match", "*".to_string()));
            }
            if let Some(m) = if_match {
                if files.len() > 1 {
                    return Err(CliError::usage(
                        "--if-match names one file's content: upload that file alone",
                    ));
                }
                let m = m.trim();
                let tag = if m == "*" || m.starts_with('"') || m.starts_with("W/") {
                    m.to_string()
                } else {
                    format!("\"{m}\"")
                };
                conds.push(("if-match", tag));
            }
            // The sha256 of each file, which the server checks what
            // arrived against; one given with -s is sent as it is.
            let given = params.iter().any(|p| p.starts_with("sha256="));
            // A source package goes with the files its .dsc lists (found
            // next to it; those the repository has already may be left
            // out), as one upload.
            let mut files = files;
            let mut parts = Vec::new();
            for f in files
                .iter()
                .filter(|f| f.extension().is_some_and(|e| e == "dsc"))
            {
                let data = std::fs::read(f)
                    .map_err(|e| CliError::other(format!("{}: {e}", f.display())))?;
                let d = pkgpod_deb::dsc::parse_dsc(&data)
                    .map_err(|e| CliError::other(format!("{}: {e}", f.display())))?;
                let dir = f.parent().unwrap_or(std::path::Path::new("."));
                for part in d.files {
                    let p = dir.join(&part.name);
                    if p.is_file() && !files.contains(&p) && !parts.contains(&p) {
                        parts.push(p);
                    }
                }
            }
            let info = c.may_upload(&repo)?;
            if !parts.is_empty() || files.len() > 1 {
                files.extend(parts);
                let mut q = q;
                if !given {
                    let sums = files
                        .iter()
                        .map(|f| sha256_of(f))
                        .collect::<Result<Vec<_>, _>>()?;
                    let sep = if q.is_empty() { "" } else { "&" };
                    q.push_str(&format!("{sep}sha256={}", sums.join(",")));
                }
                let v = c.upload_many(&repo, &q, &files, &conds)?;
                if dry_run {
                    let names: Vec<String> =
                        files.iter().map(|f| f.display().to_string()).collect();
                    return dry_run::report(&x, vec![(names.join(", "), v)]);
                }
                x.print(&v, |v| {
                    for r in v.as_array().into_iter().flatten() {
                        show_outcome(r);
                    }
                });
                return Ok(());
            }
            let mut dry = Vec::new();
            for f in files {
                let fname = f
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let sep = if q.is_empty() { "" } else { "&" };
                let mut q = format!("{q}{sep}filename={}", enc(&fname));
                // Into a files repository's path of another name: the
                // file's own name is its download name (and an address
                // of it, its dated name kept).
                if let Some(n) = download_name(&info, &params, &fname) {
                    q.push_str(&format!("&name={}", enc(&n)));
                }
                if !given {
                    q.push_str(&format!("&sha256={}", sha256_of(&f)?));
                }
                let v = c.upload(&repo, &q, &f, &conds)?;
                if dry_run {
                    dry.push((f.display().to_string(), v));
                    continue;
                }
                x.print(&v, |v| {
                    for r in v.as_array().into_iter().flatten() {
                        show_outcome(r);
                    }
                });
            }
            if dry_run {
                dry_run::report(&x, dry)?;
            }
        }
        Cmd::Op {
            repo,
            op,
            params,
            yes,
        } => {
            x.plan(
                &format!("/api/v1/repos/{}/ops/{}", enc(&repo), enc(&op)),
                &kv(&params)?,
                &yes,
            )?;
        }
        Cmd::Ls {
            repo,
            path,
            version,
            served,
        } => {
            let mut q = format!("path={}", enc(&path));
            if let Some(v) = version {
                q.push_str(&format!("&version={}", enc(&v)));
            }
            if served {
                q.push_str("&served=1");
            }
            let v = c.get(&format!("/api/v1/repos/{}/tree?{q}", enc(&repo)))?;
            x.rows("entries", ls_key).print(&v, |v| {
                let mut rows = Vec::new();
                for e in v["entries"].as_array().into_iter().flatten() {
                    let name = s(&e["name"]);
                    rows.push(match e["type"].as_str() {
                        Some("dir") => vec![format!("{name}/"), String::new()],
                        Some("file") => vec![name, s(&e["size"]), meta_text(&e["meta"])],
                        Some("value") => vec![name, e["value"].to_string()],
                        _ => vec![name, s(&e["target"])],
                    });
                }
                table(rows);
            });
        }
        Cmd::History(HistoryCmd::Rm {
            repo,
            path,
            version: n,
            yes,
        }) => {
            let v = crate::confirm::send(
                c,
                Method::DELETE,
                &format!(
                    "/api/v1/repos/{}/history?path={}&version={n}",
                    enc(&repo),
                    enc(&path)
                ),
                &Value::Null,
                yes.yes,
                &format!("Delete version {n} of {path}?"),
                "not deleted",
            )?;
            x.print(&v, |v| {
                let d = &v["deleted"];
                println!(
                    "deleted version {} of {} ({}, sha256 {})",
                    s(&d["seq"]),
                    s(&v["path"]),
                    s(&d["name"]),
                    s(&d["sha256"])
                );
            });
        }
        Cmd::History(HistoryCmd::List { repo, path }) => {
            let v = c.get(&format!(
                "/api/v1/repos/{}/history?path={}",
                enc(&repo),
                enc(&path)
            ))?;
            x.rows("versions", |r| s(&r["seq"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "VERSION".into(),
                    "DATE".into(),
                    "NAME".into(),
                    "SIZE".into(),
                    "ADDED".into(),
                    "SHA256".into(),
                    "METADATA".into(),
                ]];
                for e in v["versions"].as_array().into_iter().flatten() {
                    let mut seq = s(&e["seq"]);
                    if e["current"] == true {
                        seq.push_str(" *");
                    }
                    rows.push(vec![
                        seq,
                        s(&e["date"]),
                        s(&e["name"]),
                        s(&e["size"]),
                        when(e["added"].as_i64()),
                        s(&e["sha256"]),
                        meta_text(&e["meta"]),
                    ]);
                }
                if rows.len() == 1 {
                    println!("{}: no versions kept", s(&v["path"]));
                } else {
                    table(rows);
                }
            });
        }
        Cmd::Versions { repo, graph: true } => {
            let v = c.get(&format!("/api/v1/repos/{}/lineage", enc(&repo)))?;
            x.print(&v, |v| {
                for line in graph_lines(&v["versions"]) {
                    println!("{line}");
                }
            });
        }
        Cmd::Versions { repo, graph: false } => {
            let v = c.get(&format!("/api/v1/repos/{}/versions", enc(&repo)))?;
            x.rows("", |r| s(&r["seq"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "VERSION".into(),
                    "WHEN".into(),
                    "BY".into(),
                    "ORIGIN".into(),
                    "LABELS".into(),
                    "SUMMARY".into(),
                ]];
                for e in v.as_array().into_iter().flatten() {
                    let labels: Vec<String> = e["labels"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(s)
                        .collect();
                    // Beside the current line: never current.
                    let mut seq = s(&e["seq"]);
                    if e["detached"] == true {
                        seq.push_str(" (detached)");
                    }
                    rows.push(vec![
                        seq,
                        when(e["created"].as_i64()),
                        s(&e["actor"]),
                        origin_text(&e["origin"]),
                        labels.join(" "),
                        s(&e["summary"]),
                    ]);
                }
                table(rows);
            });
        }
        Cmd::Diff {
            repo,
            from,
            to,
            packages: true,
        } => {
            let mut q = format!("from={}&by=package", enc(&from));
            if let Some(t) = to {
                q.push_str(&format!("&to={}", enc(&t)));
            }
            let v = c.get(&format!("/api/v1/repos/{}/diff?{q}", enc(&repo)))?;
            x.print(&v, |v| {
                println!("version {} -> {}", s(&v["from"]), s(&v["to"]));
                let mut rows = vec![vec![
                    "CHANGE".into(),
                    "ARCH".into(),
                    "PACKAGE".into(),
                    "OLD".into(),
                    "NEW".into(),
                    "WHERE".into(),
                ]];
                let list = |a: &Value| strs(a).join(" ");
                for p in v["packages"].as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&p["change"]),
                        p["arch"].as_str().unwrap_or("").into(),
                        s(&p["package"]),
                        list(&p["old"]),
                        list(&p["new"]),
                        s(&p["place"]),
                    ]);
                }
                if rows.len() == 1 {
                    println!("no package changed");
                    return;
                }
                table(rows);
                let total = v["total_packages"].as_u64().unwrap_or(0);
                let shown = v["packages"].as_array().map_or(0, Vec::len) as u64;
                if total > shown {
                    println!("... and {} more", total - shown);
                }
            });
        }
        Cmd::Diff {
            repo,
            from,
            to,
            packages: false,
        } => {
            let mut q = format!("from={}", enc(&from));
            if let Some(t) = to {
                q.push_str(&format!("&to={}", enc(&t)));
            }
            let v = c.get(&format!("/api/v1/repos/{}/diff?{q}", enc(&repo)))?;
            x.print(&v, |v| {
                println!("version {} -> {}", s(&v["from"]), s(&v["to"]));
                show_changes(v);
            });
        }
        Cmd::Label(l @ (LabelCmd::Protect { .. } | LabelCmd::Unprotect { .. })) => {
            let protect = matches!(l, LabelCmd::Protect { .. });
            let (LabelCmd::Protect { repo, name } | LabelCmd::Unprotect { repo, name }) = l else {
                unreachable!("matched above")
            };
            let v = c.send(
                Method::PATCH,
                &format!("/api/v1/repos/{}/labels/{}", enc(&repo), enc(&name)),
                &json!({"protected": protect}),
            )?;
            x.print(&v, |v| {
                let state = if v["protected"] == true {
                    "protected"
                } else {
                    "not protected"
                };
                println!("{name} -> version {}, {state}", s(&v["version"]))
            });
        }
        Cmd::Label(LabelCmd::Set {
            repo,
            name,
            version,
            note,
            force,
            rolling,
        }) => {
            let v = c.post(
                &format!("/api/v1/repos/{}/labels", enc(&repo)),
                &json!({"name": name, "version": version, "note": note, "force": force,
                        "rolling": rolling}),
            )?;
            let kind = if rolling { ", rolling" } else { "" };
            x.print(&v, |v| println!("{name} -> version {}{kind}", s(&v["seq"])));
        }
        Cmd::Label(LabelCmd::List { repo }) => {
            let v = c.get(&format!("/api/v1/repos/{}/labels", enc(&repo)))?;
            x.rows("", |r| s(&r["name"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "LABEL".into(),
                    "VERSION".into(),
                    "KIND".into(),
                    "WHEN".into(),
                    "PROTECTED".into(),
                    "NOTE".into(),
                ]];
                for e in v.as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&e["name"]),
                        s(&e["version"]),
                        s(&e["kind"]),
                        when(e["created"].as_i64()),
                        if e["protected"] == true { "yes" } else { "" }.into(),
                        s(&e["note"]),
                    ]);
                }
                table(rows);
            });
        }
        Cmd::Label(LabelCmd::Delete { repo, name, yes }) => {
            term::ask(
                yes.yes,
                &format!("Delete label {name} of {repo}?"),
                "not deleted",
            )?;
            let r = c.send(
                Method::DELETE,
                &format!("/api/v1/repos/{}/labels/{}", enc(&repo), enc(&name)),
                &Value::Null,
            )?;
            x.done(
                &r,
                json!({"repo": repo, "deleted": name}),
                &format!("label {name} of {repo} deleted"),
            );
        }
        Cmd::Rollback { repo, version, yes } => {
            x.plan(
                &format!("/api/v1/repos/{}/rollback", enc(&repo)),
                &json!({"version": version}),
                &yes,
            )?;
        }
        Cmd::Promote {
            from,
            to,
            paths,
            version,
            dist,
            components,
            architectures,
            into,
            component,
            replace,
            yes,
        } => {
            let body = match dist {
                Some(dist) => json!({
                    "from": from, "dist": dist, "packages": paths,
                    "components": components, "architectures": architectures,
                    "into": into, "component": component, "replace": replace,
                }),
                None => json!({"from": from, "version": version, "paths": paths}),
            };
            x.plan(&format!("/api/v1/repos/{}/promote", enc(&to)), &body, &yes)?;
        }
        Cmd::Rm { repo, paths, yes } => {
            x.plan(
                &format!("/api/v1/repos/{}/remove", enc(&repo)),
                &json!({"paths": paths}),
                &yes,
            )?;
        }
        Cmd::Search { query, repo, limit } => {
            let mut q = format!("q={}", enc(&query));
            if let Some(r) = repo {
                q.push_str(&format!("&repo={}", enc(&r)));
            }
            if let Some(n) = limit {
                q.push_str(&format!("&limit={n}"));
            }
            let (v, more) = c.get_list(&format!("/api/v1/search?{q}"))?;
            x.rows("", |r| s(&r["name"]))
                .print(&v, |v| print_packages(v, more));
        }
        Cmd::Apply { plan } => {
            let v = c.post(&format!("/api/v1/plans/{}/apply", enc(&plan)), &Value::Null)?;
            x.print(&v, show_outcome);
        }
        Cmd::User(u) => user(&x, u)?,
        // Lane c (P10b): who reaches what.
        Cmd::Access(AccessCmd::Review { repo }) => tokens::review(&x, repo.as_deref())?,
        Cmd::Team(t) => match t {
            TeamCmd::List => {
                let v = c.get("/api/v1/teams")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let mut rows = vec![vec!["NAME".into(), "ADMINS".into(), "MEMBERS".into()]];
                    for t in v.as_array().into_iter().flatten() {
                        let admins = strs(&t["admins"]);
                        let others: Vec<String> = strs(&t["members"])
                            .into_iter()
                            .filter(|m| !admins.contains(m))
                            .collect();
                        rows.push(vec![s(&t["name"]), admins.join(" "), others.join(" ")]);
                    }
                    table(rows);
                });
            }
            TeamCmd::Show { team } => {
                let v = c.get(&format!("/api/v1/teams/{}", enc(&team)))?;
                x.print(&v, |v| {
                    let admins = strs(&v["admins"]);
                    let mut rows = vec![vec!["MEMBER".into(), "ROLE".into()]];
                    for m in strs(&v["members"]) {
                        let role = if admins.contains(&m) {
                            "admin"
                        } else {
                            "member"
                        };
                        rows.push(vec![m, role.into()]);
                    }
                    table(rows);
                    println!();
                    let mut rows = vec![vec!["REPOSITORY".into(), "ROLE".into()]];
                    for g in v["grants"].as_array().into_iter().flatten() {
                        rows.push(vec![s(&g["repo"]), s(&g["role"])]);
                    }
                    table(rows);
                });
            }
            TeamCmd::Create { name, admin } => {
                let r = c.post("/api/v1/teams", &json!({"name": name, "admin": admin}))?;
                x.done(
                    &r,
                    json!({"created": name}),
                    &format!("team {name} created"),
                );
            }
            TeamCmd::Delete { name, yes } => {
                let r = crate::confirm::send(
                    c,
                    Method::DELETE,
                    &format!("/api/v1/teams/{}", enc(&name)),
                    &Value::Null,
                    yes.yes,
                    &format!("Delete team {name}?"),
                    "not deleted",
                )?;
                x.done(
                    &r,
                    json!({"deleted": name}),
                    &format!("team {name} deleted"),
                );
            }
            TeamCmd::Add { team, users, admin } => {
                let list = if admin { "admins" } else { "members" };
                team_change(c, Method::PUT, list, &team, &users)?;
                let to = if admin { "the admins of " } else { "" };
                let text = format!("{} added to {to}{team}", users.join(", "));
                x.done(&Value::Null, json!({"team": team, list: users}), &text);
            }
            TeamCmd::Remove { team, users, admin } => {
                let list = if admin { "admins" } else { "members" };
                team_change(c, Method::DELETE, list, &team, &users)?;
                let of = if admin { "the admins of " } else { "" };
                let text = format!("{} removed from {of}{team}", users.join(", "));
                x.done(&Value::Null, json!({"team": team, "removed": users}), &text);
            }
        },
        Cmd::Grant(g) => match g {
            GrantCmd::List { repo } => {
                let v = c.get(&format!("/api/v1/repos/{}/grants", enc(&repo)))?;
                x.rows("", |r| s(&r["subject"])).print(&v, |v| {
                    let mut rows = vec![vec!["SUBJECT".into(), "ROLE".into()]];
                    for g in v.as_array().into_iter().flatten() {
                        // Lane d (P10b): an admin grant that may not destroy.
                        let role = match g["destroy"].as_bool() {
                            Some(false) => format!("{} (no destroy)", s(&g["role"])),
                            _ => s(&g["role"]),
                        };
                        rows.push(vec![s(&g["subject"]), role]);
                    }
                    table(rows);
                });
            }
            GrantCmd::Set {
                repo,
                subject,
                role,
                no_destroy,
            } => {
                let mut body = json!({"subject": subject, "role": role});
                if no_destroy {
                    body["destroy"] = json!(false);
                }
                let r = c.send(
                    Method::PUT,
                    &format!("/api/v1/repos/{}/grants", enc(&repo)),
                    &body,
                )?;
                let text = format!(
                    "{subject} has role {role} on {repo}{}",
                    if no_destroy { ", without destroy" } else { "" }
                );
                x.done(&r, json!({"repo": repo, "grant": body}), &text);
            }
            GrantCmd::Delete { repo, subject, yes } => {
                let q = format!("Delete the role of {subject} on {repo}?");
                term::ask(yes.yes, &q, "not deleted")?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/repos/{}/grants/{}", enc(&repo), enc(&subject)),
                    &Value::Null,
                )?;
                let text = format!("the role of {subject} on {repo} deleted");
                x.done(&r, json!({"repo": repo, "deleted": subject}), &text);
            }
        },
        Cmd::Token(t) => match t {
            TokenCmd::List { all } => {
                let v = c.get(if all {
                    "/api/v1/tokens?all=1"
                } else {
                    "/api/v1/tokens"
                })?;
                x.rows("", |r| s(&r["id"])).print(&v, tokens::list);
            }
            TokenCmd::Create {
                name,
                repos,
                write,
                admin,
                expires,
                master,
                destroy,
            } => {
                let role = match (admin, write) {
                    (true, _) => "admin",
                    (false, true) => "write",
                    _ => "read",
                };
                let mut body =
                    json!({"name": name, "repos": repos, "role": role, "expires_days": expires});
                // Lane c (P10b): a master token, destroy.
                tokens::create_body(&mut body, master, destroy);
                let v = c.post("/api/v1/tokens", &body)?;
                x.show(&v, |v| println!("{}", s(&v["token"])));
            }
            // Lane c (P10b): a host's token.
            TokenCmd::Host {
                host,
                apt_auth,
                expires,
            } => tokens::host(&x, &host, apt_auth.as_deref(), expires)?,
            TokenCmd::Delete { id, yes } => {
                term::ask(yes.yes, &format!("Delete token {id}?"), "not deleted")?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/tokens/{id}"),
                    &Value::Null,
                )?;
                x.done(&r, json!({"deleted": id}), &format!("token {id} deleted"));
            }
        },
        Cmd::Schedule(sc) => match sc {
            ScheduleCmd::List { plan } => {
                let v = c.get("/api/v1/schedules")?;
                x.rows(if plan { "planned" } else { "mirrors" }, |r| s(&r["repo"]))
                    .print(&v, |v| {
                        if v["paused"] == true {
                            println!("schedules are paused: no scheduled sync starts");
                        }
                        println!("time zone: {}", s(&v["time_zone"]));
                        if plan {
                            let mut rows = vec![vec![
                                "STARTS".into(),
                                "MIRROR".into(),
                                "STORAGE".into(),
                                "UNTIL".into(),
                                "".into(),
                            ]];
                            for p in v["planned"].as_array().into_iter().flatten() {
                                rows.push(vec![
                                    when(p["at"].as_i64()),
                                    s(&p["repo"]),
                                    s(&p["storage"]),
                                    match p["until"].as_i64() {
                                        Some(_) => when(p["until"].as_i64()),
                                        None => "-".into(),
                                    },
                                    match p["meets"].as_str() {
                                        Some("slot") => "waits for a slot".into(),
                                        Some("busy") => "skipped: still syncing".into(),
                                        _ => String::new(),
                                    },
                                ]);
                            }
                            table(rows);
                            return;
                        }
                        let mut rows = vec![vec![
                            "MIRROR".into(),
                            "STORAGE".into(),
                            "SCHEDULE".into(),
                            "NEXT".into(),
                            "LAST SYNC".into(),
                        ]];
                        for m in v["mirrors"].as_array().into_iter().flatten() {
                            let sched = s(&m["schedule"]);
                            rows.push(vec![
                                s(&m["repo"]),
                                s(&m["storage"]),
                                match (sched.is_empty(), m["error"].as_str()) {
                                    (true, _) => "-".into(),
                                    (false, Some(e)) => format!("{sched} (not valid: {e})"),
                                    (false, None) => sched,
                                },
                                match m["next"].as_i64() {
                                    Some(t) => when(Some(t)),
                                    None => "-".into(),
                                },
                                // None listed (pruned, or taken in from a
                                // dump): the last good one it serves.
                                match (m["last"].as_object(), m["synced"].as_i64()) {
                                    (Some(l), _) => format!(
                                        "{} {}",
                                        s(&l["state"]),
                                        when(l["finished"].as_i64().or(l["started"].as_i64()))
                                    ),
                                    (None, Some(t)) => format!("ok {}", when(Some(t))),
                                    (None, None) => "never".into(),
                                },
                            ]);
                        }
                        table(rows);
                    });
            }
            ScheduleCmd::Set { repo, schedule } => {
                let v = c.send(
                    Method::PATCH,
                    &format!("/api/v1/repos/{}", enc(&repo)),
                    &json!({"settings": {"schedule": schedule.trim()}}),
                )?;
                x.print(&v, |v| match v["settings"]["schedule"].as_str() {
                    Some(e) if !e.is_empty() => println!("{}: {e}", s(&v["name"])),
                    _ => println!("{}: syncs only when asked", s(&v["name"])),
                });
            }
            ScheduleCmd::Pause | ScheduleCmd::Resume => {
                let paused = matches!(sc, ScheduleCmd::Pause);
                let v = c.send(
                    Method::PATCH,
                    "/api/v1/settings",
                    &json!({ "schedules_paused": paused }),
                )?;
                x.print(&v, |_| {
                    println!(
                        "{}",
                        if paused {
                            "schedules paused"
                        } else {
                            "schedules resumed"
                        }
                    )
                });
            }
        },
        Cmd::Host(h) => match h {
            HostCmd::List => {
                let v = c.get("/api/v1/hosts")?;
                x.rows("", |r| s(&r["host"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "HOST".into(),
                        "ROOT".into(),
                        "REPOS".into(),
                        "PAGE".into(),
                    ]];
                    for h in v.as_array().into_iter().flatten() {
                        let repos: Vec<String> =
                            h["repos"].as_array().into_iter().flatten().map(s).collect();
                        rows.push(vec![
                            s(&h["host"]),
                            match h["root_repo"].as_str() {
                                Some(r) => format!("repository {r}"),
                                None => "page".into(),
                            },
                            repos.len().to_string(),
                            if h["page"].is_object() {
                                let p = &h["page"];
                                let t = p["title"].as_str().unwrap_or("");
                                format!(
                                    "{}{}{}",
                                    if t.is_empty() { "-" } else { t },
                                    if p["header"].as_str().is_some_and(|x| !x.is_empty()) {
                                        ", header"
                                    } else {
                                        ""
                                    },
                                    if p["footer"].as_str().is_some_and(|x| !x.is_empty()) {
                                        ", footer"
                                    } else {
                                        ""
                                    }
                                )
                            } else {
                                "-".into()
                            },
                        ]);
                    }
                    table(rows);
                });
            }
            HostCmd::Set {
                host,
                title,
                header,
                footer,
            } => {
                let read = |p: &std::path::Path| -> Result<String, CliError> {
                    if p.as_os_str() == "-" {
                        let mut t = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)
                            .map_err(|e| CliError::other(format!("reading stdin: {e}")))?;
                        Ok(t)
                    } else {
                        std::fs::read_to_string(p)
                            .map_err(|e| CliError::other(format!("{}: {e}", p.display())))
                    }
                };
                let mut b = serde_json::Map::new();
                if let Some(t) = title {
                    b.insert("title".into(), json!(t));
                }
                if let Some(p) = header {
                    b.insert("header".into(), json!(read(&p)?));
                }
                if let Some(p) = footer {
                    b.insert("footer".into(), json!(read(&p)?));
                }
                let v = c.send(
                    Method::PUT,
                    &format!("/api/v1/hosts/{}", enc(&host)),
                    &Value::Object(b),
                )?;
                x.print(&v, |v| println!("page of {} set", s(&v["host"])));
            }
            HostCmd::Show { host } => {
                let v = c.get("/api/v1/hosts")?;
                let h = v
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|h| h["host"].as_str() == Some(host.to_ascii_lowercase().as_str()))
                    .cloned()
                    .ok_or_else(|| CliError::other(format!("no host {host}")))?;
                x.print(&h, |h| {
                    println!("{} ({})", s(&h["host"]), s(&h["url"]));
                    if let Some(r) = h["root_repo"].as_str() {
                        println!("its root is repository {r}: that answers there, not the page");
                    }
                    let p = &h["page"];
                    println!("title: {}", p["title"].as_str().unwrap_or(""));
                    for k in ["header", "footer"] {
                        let t = p[k].as_str().unwrap_or("");
                        if !t.is_empty() {
                            println!("--- {k}\n{}", t.trim_end());
                        }
                    }
                });
            }
            HostCmd::Delete { host, yes } => {
                term::ask(
                    yes.yes,
                    &format!("Delete the page of {host}?"),
                    "not deleted",
                )?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/hosts/{}", enc(&host)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"deleted": host}),
                    &format!("the page of {host} deleted"),
                );
            }
        },
        Cmd::Hook(h) => match h {
            HookCmd::List => {
                let v = c.get("/api/v1/hooks")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "NAME".into(),
                        "KIND".into(),
                        "RUNS".into(),
                        "TIMEOUT".into(),
                        "USED BY".into(),
                    ]];
                    for h in v.as_array().into_iter().flatten() {
                        let runs = match h["argv"].as_array() {
                            Some(a) => a.iter().map(s).collect::<Vec<_>>().join(" "),
                            None => format!(
                                "{}{}",
                                s(&h["url"]),
                                if h["has_secret"] == json!(true) {
                                    " (with a secret)"
                                } else {
                                    ""
                                }
                            ),
                        };
                        let used: Vec<String> = h["used_by"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(s)
                            .collect();
                        rows.push(vec![
                            s(&h["name"]),
                            s(&h["kind"]),
                            runs,
                            format!("{}s", s(&h["timeout_secs"])),
                            if used.is_empty() {
                                "-".into()
                            } else {
                                used.join(",")
                            },
                        ]);
                    }
                    table(rows);
                });
            }
            HookCmd::Create {
                name,
                command,
                http,
                secret_file,
                timeout,
            } => {
                let mut body = json!({"name": name});
                if command.is_empty() {
                    body["url"] = json!(http);
                } else {
                    body["argv"] = json!(command);
                }
                if let Some(p) = secret_file {
                    let t = std::fs::read_to_string(&p)
                        .map_err(|e| CliError::usage(format!("{}: {e}", p.display())))?;
                    body["secret"] = json!(t.lines().next().unwrap_or("").trim());
                }
                if let Some(t) = timeout {
                    body["timeout_secs"] = json!(t);
                }
                let v = c.post("/api/v1/hooks", &body)?;
                x.print(&v, |v| {
                    println!(
                        "hook {}: {}, {}s",
                        s(&v["name"]),
                        s(&v["kind"]),
                        s(&v["timeout_secs"])
                    )
                });
            }
            HookCmd::Delete { name, yes } => {
                term::ask(yes.yes, &format!("Delete hook {name}?"), "not deleted")?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/hooks/{}", enc(&name)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"deleted": name}),
                    &format!("hook {name} deleted"),
                );
            }
            HookCmd::Test { name } => {
                let v = c.post(&format!("/api/v1/hooks/{}/test", enc(&name)), &Value::Null)?;
                x.print(&v, |v| {
                    match v["failed"].as_str() {
                        Some(why) => println!("{}: failed: {why}", s(&v["hook"])),
                        None => println!("{}: {}", s(&v["hook"]), s(&v["verdict"])),
                    }
                    if !s(&v["message"]).is_empty() {
                        println!("  {}", s(&v["message"]));
                    }
                    // What a command answering by its exit code wrote.
                    if !s(&v["output"]).is_empty() {
                        println!("  {}", s(&v["output"]));
                    }
                    for f in v["findings"].as_array().into_iter().flatten() {
                        println!("  found {} in {}", s(&f["rule"]), s(&f["path"]));
                    }
                });
            }
            HookCmd::Deliveries { name } => {
                let v = c.get(&format!("/api/v1/hooks/{}/deliveries", enc(&name)))?;
                x.rows("", |r| s(&r["id"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "ID".into(),
                        "VERSION".into(),
                        "STATE".into(),
                        "TRIES".into(),
                        "STATUS".into(),
                        "WHEN".into(),
                        "ERROR".into(),
                    ]];
                    for d in v.as_array().into_iter().flatten() {
                        let p = &d["payload"];
                        let version = match (p["repo"].as_str(), p["version"].as_i64()) {
                            (Some(r), Some(n)) => format!("{r} {n}"),
                            _ => s(&d["event"]),
                        };
                        rows.push(vec![
                            s(&d["id"]),
                            version,
                            s(&d["state"]),
                            s(&d["attempts"]),
                            if d["status"].is_null() {
                                "-".into()
                            } else {
                                s(&d["status"])
                            },
                            when(d["done"].as_i64().or(d["created"].as_i64())),
                            s(&d["error"]),
                        ]);
                    }
                    table(rows);
                });
            }
            HookCmd::Retry { name, id } => {
                let r = c.post(
                    &format!("/api/v1/hooks/{}/deliveries/{id}/retry", enc(&name)),
                    &Value::Null,
                )?;
                let text = format!("delivery {id} of hook {name} queued again");
                x.done(&r, json!({"hook": name, "retried": id}), &text);
            }
        },
        Cmd::Held(h) => match h.cmd {
            HeldCmd::Release { repo, id } => {
                let v = c.post(
                    &format!("/api/v1/repos/{}/held/{id}/release", enc(&repo)),
                    &Value::Null,
                )?;
                x.print(&v, show_outcome);
            }
            HeldCmd::Reject {
                repo,
                id,
                reason,
                yes,
            } => {
                let body = match reason.trim() {
                    "" => Value::Null,
                    why => json!({"reason": why}),
                };
                let v = crate::confirm::send(
                    c,
                    Method::POST,
                    &format!("/api/v1/repos/{}/held/{id}/reject", enc(&repo)),
                    &body,
                    yes.yes,
                    &format!("Reject held change {id}?"),
                    "not rejected",
                )?;
                x.print(&v, |v| {
                    println!("held change {id} rejected: {}", s(&v["summary"]))
                });
            }
            HeldCmd::List { repo } => {
                let v = c.get(&format!("/api/v1/repos/{}/held", enc(&repo)))?;
                x.rows("", |r| s(&r["id"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "ID".into(),
                        "WHAT".into(),
                        "BY".into(),
                        "WHY".into(),
                        "WHEN".into(),
                        "EXPIRES".into(),
                    ]];
                    rows.extend(v.as_array().into_iter().flatten().map(held_line));
                    table(rows);
                });
            }
            HeldCmd::Show { repo, id } => {
                let v = c.get(&format!("/api/v1/repos/{}/held/{id}", enc(&repo)))?;
                x.print(&v, |v| {
                    println!("held change {}: {}", s(&v["id"]), s(&v["summary"]));
                    println!("by {}, {}", s(&v["actor"]), when(v["created"].as_i64()));
                    println!("{}: {}", s(&v["verdict"]), s(&v["message"]));
                    if let Some(t) = v["expires"].as_i64() {
                        println!("expires {}", when(Some(t)));
                    }
                    for r in v["verdicts"].as_array().into_iter().flatten() {
                        match r["failed"].as_str() {
                            Some(why) => println!("  {}: failed: {why}", s(&r["hook"])),
                            None => println!(
                                "  {}: {} {}",
                                s(&r["hook"]),
                                s(&r["verdict"]),
                                s(&r["message"])
                            ),
                        }
                    }
                    for f in v["findings"].as_array().into_iter().flatten() {
                        println!(
                            "  found {} in {} ({})",
                            s(&f["rule"]),
                            s(&f["path"]),
                            s(&f["preview"])
                        );
                    }
                    for f in v["files"].as_array().into_iter().flatten() {
                        println!("  file {} {}", s(&f["path"]), s(&f["sha256"]));
                    }
                });
            }
        },
        Cmd::Webhook(w) => match w {
            WebhookCmd::List => {
                let v = c.get("/api/v1/webhooks")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "NAME".into(),
                        "KIND".into(),
                        "URL".into(),
                        "EVENTS".into(),
                        "REPOS".into(),
                        "LAST".into(),
                    ]];
                    for h in v.as_array().into_iter().flatten() {
                        let list = |k: &str| {
                            h[k].as_array()
                                .into_iter()
                                .flatten()
                                .map(s)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        let repos = list("repos");
                        rows.push(vec![
                            format!(
                                "{}{}",
                                s(&h["name"]),
                                if h["active"] == json!(false) {
                                    " (off)"
                                } else {
                                    ""
                                }
                            ),
                            s(&h["kind"]),
                            s(&h["url"]),
                            list("events"),
                            if repos.is_empty() { "*".into() } else { repos },
                            if h["last"].is_object() {
                                format!(
                                    "{} {} {}",
                                    s(&h["last"]["event"]),
                                    s(&h["last"]["state"]),
                                    when(h["last"]["time"].as_i64())
                                )
                            } else {
                                "-".into()
                            },
                        ]);
                    }
                    table(rows);
                });
            }
            WebhookCmd::Create {
                name,
                address,
                kind,
                template,
                content_type,
                events,
                repos,
                secret_stdin,
                disabled,
            } => {
                let mut body = json!({
                    "name": name, "url": address, "kind": kind, "events": events,
                    "repos": repos, "active": !disabled,
                });
                if let Some(p) = template {
                    let t = if p.as_os_str() == "-" {
                        if secret_stdin {
                            return Err(CliError::usage(
                                "--template - and --secret-stdin both read stdin: give the template as a file",
                            ));
                        }
                        let mut t = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)
                            .map_err(|e| CliError::other(format!("reading stdin: {e}")))?;
                        t
                    } else {
                        std::fs::read_to_string(&p)
                            .map_err(|e| CliError::usage(format!("{}: {e}", p.display())))?
                    };
                    body["template"] = json!(t);
                }
                if let Some(ct) = content_type {
                    body["content_type"] = json!(ct);
                }
                if secret_stdin {
                    let sec = term::read_stdin_line()
                        .map_err(|e| CliError::other(format!("reading the secret: {e}")))?;
                    body["secret"] = json!(sec.trim());
                }
                let v = c.post("/api/v1/webhooks", &body)?;
                x.print(&v, |v| {
                    println!(
                        "webhook {}: {} to {}{}",
                        s(&v["name"]),
                        v["events"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(s)
                            .collect::<Vec<_>>()
                            .join(", "),
                        s(&v["url"]),
                        if v["has_secret"] == json!(true) {
                            " (with a secret)"
                        } else {
                            ""
                        }
                    )
                });
            }
            WebhookCmd::Delete { name, yes } => {
                term::ask(yes.yes, &format!("Delete webhook {name}?"), "not deleted")?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/webhooks/{}", enc(&name)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"deleted": name}),
                    &format!("webhook {name} deleted"),
                );
            }
            WebhookCmd::Deliveries { name } => {
                let v = c.get(&format!("/api/v1/webhooks/{}/deliveries", enc(&name)))?;
                x.rows("", |r| s(&r["id"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "ID".into(),
                        "EVENT".into(),
                        "STATE".into(),
                        "TRIES".into(),
                        "STATUS".into(),
                        "WHEN".into(),
                        "ERROR".into(),
                    ]];
                    for d in v.as_array().into_iter().flatten() {
                        rows.push(vec![
                            s(&d["id"]),
                            s(&d["event"]),
                            s(&d["state"]),
                            s(&d["attempts"]),
                            if d["status"].is_null() {
                                "-".into()
                            } else {
                                s(&d["status"])
                            },
                            when(d["done"].as_i64().or(d["created"].as_i64())),
                            s(&d["error"]),
                        ]);
                    }
                    table(rows);
                });
            }
            WebhookCmd::Ping { name } => {
                let v = c.post(
                    &format!("/api/v1/webhooks/{}/ping", enc(&name)),
                    &Value::Null,
                )?;
                x.print(&v, |v| {
                    println!("ping queued (delivery {})", s(&v["delivery"]))
                });
            }
            WebhookCmd::Retry { name, id } => {
                let r = c.post(
                    &format!("/api/v1/webhooks/{}/deliveries/{id}/retry", enc(&name)),
                    &Value::Null,
                )?;
                let text = format!("delivery {id} of webhook {name} queued again");
                x.done(&r, json!({"webhook": name, "retried": id}), &text);
            }
        },
        Cmd::Trust(t) => match t {
            TrustCmd::List => {
                let v = c.get("/api/v1/trust")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "NAME".into(),
                        "TRUSTS".into(),
                        "USER".into(),
                        "REPOS".into(),
                        "TOKEN".into(),
                        "USED".into(),
                    ]];
                    for r in v.as_array().into_iter().flatten() {
                        let claims: Vec<String> = r["claims"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .map(|(k, v)| format!("{k}={}", s(v)))
                            .collect();
                        let issuer = s(&r["issuer"]);
                        rows.push(vec![
                            s(&r["name"]),
                            format!(
                                "{}{}",
                                if issuer == GITHUB_ISSUER {
                                    String::new()
                                } else {
                                    format!("{issuer} ")
                                },
                                claims.join(" ")
                            ),
                            match r["user"].as_str() {
                                Some(u) if !u.is_empty() => u.to_string(),
                                _ => "-".to_string(),
                            },
                            {
                                let list = r["repos"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .map(s)
                                    .collect::<Vec<_>>()
                                    .join(",");
                                // Those the caller may not read, counted.
                                match r["hidden"]["repos"].as_u64() {
                                    Some(n) if n > 0 => format!("{list} (+{n} not shown)"),
                                    _ => list,
                                }
                            },
                            format!(
                                "{} min{}",
                                s(&r["minutes"]),
                                if r["write"] == json!(true) {
                                    ""
                                } else {
                                    ", read"
                                }
                            ),
                            when(r["used"].as_i64()),
                        ]);
                    }
                    table(rows);
                });
            }
            TrustCmd::Create {
                name,
                github,
                git_ref,
                workflow,
                environment,
                claims,
                issuer,
                audience,
                user,
                repos,
                read_only,
                expires,
            } => {
                let mut m = serde_json::Map::new();
                if let Some(g) = &github {
                    m.insert("repository".into(), json!(g));
                    if let Some(w) = &workflow {
                        // The file in .github/workflows, at any ref.
                        let w = w.trim_start_matches(".github/workflows/");
                        m.insert(
                            "workflow_ref".into(),
                            json!(format!("{g}/.github/workflows/{w}@*")),
                        );
                    }
                }
                if let Some(r) = git_ref {
                    m.insert("ref".into(), json!(r));
                }
                if let Some(e) = environment {
                    m.insert("environment".into(), json!(e));
                }
                for kv in &claims {
                    let (k, v) = kv.split_once('=').ok_or_else(|| {
                        CliError::usage(format!("{kv:?}: a claim is CLAIM=PATTERN"))
                    })?;
                    m.insert(k.trim().into(), json!(v.trim()));
                }
                let issuer = match (issuer, &github) {
                    (Some(i), _) => i,
                    (None, _) => GITHUB_ISSUER.to_string(),
                };
                let mut rule = json!({
                    "name": name, "issuer": issuer, "claims": m,
                    "user": user.unwrap_or_default(), "repos": repos, "write": !read_only, "minutes": expires,
                });
                if let Some(a) = audience {
                    rule["audience"] = json!(a);
                }
                let v = c.post("/api/v1/trust", &rule)?;
                x.print(&v, |v| {
                    println!(
                        "trust rule {}: {} gets a {}-minute token of {} for {}",
                        s(&v["name"]),
                        v["claims"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .map(|(k, v)| format!("{k}={}", s(v)))
                            .collect::<Vec<_>>()
                            .join(" "),
                        s(&v["minutes"]),
                        match v["user"].as_str() {
                            Some(u) if !u.is_empty() => u.to_string(),
                            _ => format!("trust:{}", s(&v["name"])),
                        },
                        v["repos"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(s)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                });
            }
            TrustCmd::Delete { name, yes } => {
                term::ask(
                    yes.yes,
                    &format!("Delete trust rule {name}?"),
                    "not deleted",
                )?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/trust/{}", enc(&name)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"deleted": name}),
                    &format!("trust rule {name} deleted"),
                );
            }
        },
        Cmd::Listener(l) => match l {
            ListenerCmd::List => {
                let v = c.get("/api/v1/listeners")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let mut rows = vec![vec![
                        "NAME".into(),
                        "ADDRESS".into(),
                        "SERVES".into(),
                        "STATE".into(),
                    ]];
                    for l in v.as_array().into_iter().flatten() {
                        let state = if l["running"] == json!(true) {
                            "running".to_string()
                        } else if l["starting"] == json!(true) {
                            "starting".into()
                        } else if let Some(e) = l["error"].as_str() {
                            format!("failed: {e}")
                        } else if l["enabled"] == json!(false) {
                            "disabled".into()
                        } else {
                            "stopped".into()
                        };
                        rows.push(vec![
                            s(&l["name"]),
                            s(&l["addr"]),
                            if l["cert"] == json!("") {
                                "http".into()
                            } else {
                                "https".into()
                            },
                            state,
                        ]);
                    }
                    table(rows);
                });
            }
            ListenerCmd::Set {
                name,
                addr,
                cert,
                key,
                disabled,
            } => {
                let body = json!({"addr": addr, "cert": cert, "key": key, "enabled": !disabled});
                let r = c.send(
                    Method::PUT,
                    &format!("/api/v1/listeners/{}", enc(&name)),
                    &body,
                )?;
                let text = format!(
                    "listener {name} set to {addr}{}",
                    if disabled { " (disabled)" } else { "" }
                );
                x.done(&r, json!({"listener": name, "set": body}), &text);
            }
            ListenerCmd::Delete { name, yes } => {
                term::ask(yes.yes, &format!("Delete listener {name}?"), "not deleted")?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/listeners/{}", enc(&name)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"deleted": name}),
                    &format!("listener {name} deleted"),
                );
            }
        },
        Cmd::Key(k) => match k {
            KeyCmd::List => {
                let v = c.get("/api/v1/keys")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let mut rows = vec![vec!["NAME".into(), "FINGERPRINT".into(), "".into()]];
                    for k in v.as_array().into_iter().flatten() {
                        rows.push(vec![
                            s(&k["name"]),
                            s(&k["fingerprint"]),
                            match (k["default"] == json!(true), k["missing"] == json!(true)) {
                                (_, true) => "no secret key: import it".into(),
                                (true, _) => "default".into(),
                                _ => String::new(),
                            } + &match k["rotation"].as_object() {
                                Some(r) => format!(
                                    " rotating to {} until {}",
                                    s(&r["to"]),
                                    when(r["ends"].as_i64())
                                ),
                                None => String::new(),
                            },
                        ]);
                    }
                    table(rows);
                    // What clients of formats signed by one key do.
                    for k in v.as_array().into_iter().flatten() {
                        if let Some(r) = k["rotation"].as_object() {
                            println!(
                                "{} and {} sign deb and terraform repositories until {}; rpm and arch \
                                 ones stay signed by {} until then: rpm and arch clients import key.asc \
                                 again before (it holds both keys now)",
                                s(&k["name"]),
                                s(&r["to"]),
                                when(r["ends"].as_i64()),
                                s(&k["name"])
                            );
                        }
                    }
                });
            }
            KeyCmd::Import {
                name,
                file,
                passphrase_file,
                replace,
                yes,
            } => {
                let read = |f: &str| -> Result<String, CliError> {
                    if f == "-" {
                        let mut s = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                            .map_err(|e| CliError::usage(format!("standard input: {e}")))?;
                        Ok(s)
                    } else {
                        std::fs::read_to_string(f).map_err(|e| CliError::usage(format!("{f}: {e}")))
                    }
                };
                let secret_key = read(&file)?;
                let passphrase = if passphrase_file.is_empty() {
                    String::new()
                } else {
                    read(&passphrase_file)?
                        .trim_end_matches(['\n', '\r'])
                        .to_string()
                };
                let v = crate::confirm::send(
                    c,
                    Method::PUT,
                    &format!(
                        "/api/v1/keys/{}{}",
                        enc(&name),
                        if replace { "?replace=1" } else { "" }
                    ),
                    &json!({"secret_key": secret_key, "passphrase": passphrase}),
                    yes.yes,
                    &format!("Replace key {name}?"),
                    "not replaced",
                )?;
                x.print(&v, |v| {
                    println!(
                        "{} {} {}",
                        s(&v["name"]),
                        s(&v["fingerprint"]),
                        s(&v["uid"])
                    )
                });
            }
            KeyCmd::Generate {
                name,
                uid,
                replace,
                yes,
            } => {
                let v = crate::confirm::send(
                    c,
                    Method::POST,
                    &format!(
                        "/api/v1/keys/{}/generate{}",
                        enc(&name),
                        if replace { "?replace=1" } else { "" }
                    ),
                    &json!({"uid": uid}),
                    yes.yes,
                    &format!("Replace key {name}?"),
                    "not replaced",
                )?;
                x.print(&v, |v| {
                    println!("{} {}", s(&v["name"]), s(&v["fingerprint"]))
                });
            }
            KeyCmd::Default { name } => {
                let r = c.post(
                    &format!("/api/v1/keys/{}/default", enc(&name)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"default": name}),
                    &format!("key {name} is the default"),
                );
            }
            KeyCmd::Delete { name, force, yes } => {
                let r = crate::confirm::send(
                    c,
                    Method::DELETE,
                    &format!(
                        "/api/v1/keys/{}{}",
                        enc(&name),
                        if force { "?force=1" } else { "" }
                    ),
                    &Value::Null,
                    yes.yes,
                    &format!("Delete key {name}?"),
                    "not deleted",
                )?;
                x.done(&r, json!({"deleted": name}), &format!("key {name} deleted"));
            }
            KeyCmd::Public { name } => {
                // The key itself: with -q too.
                let key = c.get_text(&format!("/api/v1/keys/{}/public", enc(&name)))?;
                match x.json {
                    true => print_json(&json!({"key": name, "public": key})),
                    false => print!("{key}"),
                }
            }
            KeyCmd::Rotate {
                name,
                to,
                days,
                cancel,
                end,
            } => {
                let at = format!("/api/v1/keys/{}/rotate", enc(&name));
                if end {
                    let v = c.post(&format!("{at}/end"), &Value::Null)?;
                    x.print(&v, |v| {
                        println!("key {} signs alone in the place of {name}", s(&v["name"]))
                    });
                } else if cancel {
                    let r = c.send(Method::DELETE, &at, &Value::Null)?;
                    let text = format!("key {name} signs alone again");
                    x.done(&r, json!({"key": name, "rotation": "cancelled"}), &text);
                } else {
                    let v = c.post(&at, &json!({"to": to, "days": days}))?;
                    x.print(&v, |v| {
                        let r = &v["rotation"];
                        println!(
                            "key {name} and {} sign until {}, then {} alone",
                            s(&r["to"]),
                            when(r["ends"].as_i64()),
                            s(&r["to"])
                        )
                    });
                }
            }
        },
        Cmd::Storage(st) => match st {
            StorageCmd::List => {
                let v = c.get("/api/v1/storages")?;
                x.rows("", |r| s(&r["name"])).print(&v, |v| {
                    let head = ["NAME", "PATH", "USED", "FREE", "DISK", "STATE"];
                    let mut rows = vec![head.map(String::from).to_vec()];
                    for st in v.as_array().into_iter().flatten() {
                        let state = match st["offline"].as_str() {
                            Some(why) => format!("offline: {why}"),
                            None => "online".into(),
                        };
                        // Its filesystem as the server last read it; `-`
                        // where it did not (offline, not readable).
                        let read = |o: Option<String>| o.unwrap_or_else(|| "-".into());
                        rows.push(vec![
                            s(&st["name"]),
                            s(&st["path"]),
                            read(st["used"].as_u64().map(|u| format!("{u}%"))),
                            read(st["free"].as_u64().map(pkgpod_base::wire::human)),
                            read(st["state"].as_str().map(String::from)),
                            state,
                        ]);
                    }
                    table(rows);
                });
            }
            StorageCmd::Set { name, path, empty } => {
                let body = json!({"path": path, "empty": empty});
                let r = c.send(
                    Method::PUT,
                    &format!("/api/v1/storages/{}", enc(&name)),
                    &body,
                )?;
                let text = format!("storage {name} set to {path}");
                x.done(&r, json!({"storage": name, "set": body}), &text);
            }
            StorageCmd::Delete { name, yes } => {
                term::ask(yes.yes, &format!("Delete storage {name}?"), "not deleted")?;
                let r = c.send(
                    Method::DELETE,
                    &format!("/api/v1/storages/{}", enc(&name)),
                    &Value::Null,
                )?;
                x.done(
                    &r,
                    json!({"deleted": name}),
                    &format!("storage {name} deleted"),
                );
            }
            StorageCmd::Adopt { name } => {
                let v = c.post(
                    &format!("/api/v1/storages/{}/adopt", enc(&name)),
                    &Value::Null,
                )?;
                x.print(&v, |v| match v["replaced"].as_str() {
                    Some(id) => {
                        println!("storage {name} adopted, in place of the mark of storage id {id}")
                    }
                    None => println!("storage {name} adopted"),
                });
            }
        },
        Cmd::Sync { repo, wait } => {
            let v = c.post(&format!("/api/v1/repos/{}/sync", enc(&repo)), &Value::Null)?;
            follow(&x, &v, wait)?;
        }
        Cmd::Import {
            repo,
            source,
            dists,
            path,
            excludes,
            images,
            platforms,
            username,
            components,
            architectures,
            keyring,
            replace,
            no_sources,
            wait,
        } => {
            let password = match &username {
                Some(_) => {
                    let mut p = String::new();
                    std::io::stdin()
                        .read_line(&mut p)
                        .map_err(|e| CliError::usage(format!("reading the password: {e}")))?;
                    p.trim_end_matches(['\r', '\n']).to_string()
                }
                None => String::new(),
            };
            let keyring = match keyring {
                Some(p) => std::fs::read_to_string(&p)
                    .map_err(|e| CliError::usage(format!("{}: {e}", p.display())))?,
                None => String::new(),
            };
            let v = c.post(
                &format!("/api/v1/repos/{}/import", enc(&repo)),
                &json!({"source": source, "dists": dists, "components": components,
                        "architectures": architectures, "keyring": keyring, "replace": replace,
                        "sources": !no_sources, "path": path.unwrap_or_default(),
                        "excludes": excludes, "images": images, "platforms": platforms,
                        "username": username.clone().unwrap_or_default(), "password": password}),
            )?;
            follow(&x, &v, wait)?;
        }
        Cmd::Job(JobCmd::Log {
            level,
            grep,
            lines,
            follow,
        }) => {
            let q = |after: u64, limit: usize| {
                let mut p = format!("/api/v1/logs?level={}&limit={limit}", enc(&level));
                if after > 0 {
                    p.push_str(&format!("&after={after}"));
                }
                if let Some(g) = &grep {
                    p.push_str(&format!("&q={}", enc(g)));
                }
                p
            };
            let line = |e: &Value| {
                let t = e["time"]
                    .as_i64()
                    .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
                    .map(|t| {
                        t.to_zoned_datetime(jiff::tz::TimeZone::system())
                            .strftime("%Y-%m-%d %H:%M:%S")
                            .to_string()
                    })
                    .unwrap_or_default();
                format!(
                    "{t} {:>5} {}",
                    s(&e["level"]).to_uppercase(),
                    s(&e["message"])
                )
            };
            let v = c.get(&q(0, lines))?;
            if !follow {
                x.rows("entries", |e| s(&e["message"])).print(&v, |v| {
                    for e in v["entries"].as_array().into_iter().flatten() {
                        println!("{}", line(e));
                    }
                });
                return Ok(());
            }
            // Followed: a line an entry, with --json its JSON on one line,
            // with -q its message alone.
            let emit = |e: &Value| match (x.json, x.quiet) {
                (true, _) => println!("{e}"),
                (false, true) => println!("{}", s(&e["message"])),
                _ => println!("{}", line(e)),
            };
            let mut started = v["started"].as_i64();
            let mut last = 0;
            for e in v["entries"].as_array().into_iter().flatten() {
                emit(e);
                last = e["id"].as_u64().unwrap_or(last);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let v = match c.get(&q(last, 5000)) {
                    Ok(v) => v,
                    // Restarting (no connection, a proxy's 502): try again.
                    Err(e) if e.code == 1 => continue,
                    // Refused (the token deleted, the right taken away):
                    // asking again does not change that.
                    Err(e) => return Err(e),
                };
                if v["started"].as_i64() != started {
                    if !x.json && !x.quiet {
                        println!("-- the server started again --");
                    }
                    started = v["started"].as_i64();
                    last = 0;
                    continue;
                }
                for e in v["entries"].as_array().into_iter().flatten() {
                    emit(e);
                    last = e["id"].as_u64().unwrap_or(last);
                }
            }
        }
        Cmd::Job(JobCmd::List {
            repo,
            state,
            kind,
            limit,
            before,
        }) => {
            let mut page = vec![];
            for (k, v) in [("limit", limit.map(|n| n as i64)), ("before", before)] {
                if let Some(v) = v {
                    page.push(format!("{k}={v}"));
                }
            }
            let v = if state.is_none() && kind.is_none() {
                match repo {
                    Some(r) => c.get(&format!(
                        "/api/v1/repos/{}/jobs?{}",
                        enc(&r),
                        page.join("&")
                    ))?,
                    None => c.get(&format!("/api/v1/jobs?{}", page.join("&")))?,
                }
            } else {
                let mut p = page;
                for (k, v) in [("repo", &repo), ("state", &state), ("kind", &kind)] {
                    if let Some(v) = v {
                        p.push(format!("{k}={}", enc(v)));
                    }
                }
                c.get(&format!("/api/v1/jobs?{}", p.join("&")))?
            };
            x.rows("", |r| s(&r["id"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "JOB".into(),
                    "KIND".into(),
                    "REPO".into(),
                    "STATE".into(),
                    "STARTED".into(),
                    "FINISHED".into(),
                    "SUMMARY".into(),
                ]];
                for j in v.as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&j["id"]),
                        s(&j["kind"]),
                        s(&j["repo"]),
                        s(&j["state"]),
                        when(j["started"].as_i64()),
                        when(j["finished"].as_i64()),
                        s(&j["summary"]),
                    ]);
                }
                table(rows);
            });
        }
        Cmd::Job(JobCmd::Cancel { id }) => {
            let r = c.post(&format!("/api/v1/jobs/{id}/cancel"), &Value::Null)?;
            x.done(
                &r,
                json!({"job": id, "cancel": true}),
                &format!("asked job {id} to stop"),
            );
        }
        Cmd::Job(JobCmd::Show { id }) => {
            let j = c.get(&format!("/api/v1/jobs/{id}"))?;
            x.print(&j, |j| {
                println!(
                    "job {} ({} of {}): {} {}",
                    s(&j["id"]),
                    s(&j["kind"]),
                    s(&j["repo"]),
                    s(&j["state"]),
                    s(&j["summary"])
                );
                if let Some(r) = j["retry_of"].as_i64() {
                    println!("(it runs job {r} again, which the server stopped under)");
                }
                if j["log_from"].as_u64().is_some_and(|n| n > 0) {
                    println!(
                        "(the log's end; all of it: GET /api/v1/jobs/{}/log)",
                        s(&j["id"])
                    );
                }
                print!("{}", j["log"].as_str().unwrap_or(""));
            });
        }
        Cmd::Cleanup { repo: None, .. } => {
            let v = c.post("/api/v1/cleanup", &Value::Null)?;
            x.print(&v, |v| {
                for r in v.as_array().into_iter().flatten() {
                    println!("{}: {} {}", s(&r["repo"]), s(&r["state"]), s(&r["detail"]));
                }
            });
        }
        Cmd::Cleanup {
            repo: Some(repo),
            yes,
        } => {
            let path = format!("/api/v1/repos/{}/cleanup", enc(&repo));
            // Why each goes, and the rules that wait, before the plan.
            x.plan_with(&path, &Value::Null, &yes, |p| {
                for r in p["removals"].as_array().into_iter().flatten() {
                    println!(
                        "{} {} ({}): {}",
                        s(&r["name"]),
                        s(&r["version"]),
                        s(&r["place"]),
                        s(&r["why"])
                    );
                }
                for n in p["notes"].as_array().into_iter().flatten() {
                    println!("note: {}", s(n));
                }
            })?;
        }
        Cmd::Cache(CacheCmd::List { repo, prefix }) => {
            let v = c.get(&format!(
                "/api/v1/repos/{}/cache?prefix={}",
                enc(&repo),
                enc(&prefix)
            ))?;
            x.rows("rows", |r| s(&r["path"])).print(&v, |v| {
                println!("{} bytes of files cached", s(&v["files_bytes"]));
                let mut rows = vec![vec![
                    "PATH".into(),
                    "KIND".into(),
                    "SIZE".into(),
                    "PINNED".into(),
                ]];
                for r in v["rows"].as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&r["path"]),
                        s(&r["kind"]),
                        s(&r["size"]),
                        if r["pinned"] == json!(true) {
                            "yes"
                        } else {
                            ""
                        }
                        .into(),
                    ]);
                }
                table(rows);
            });
        }
        Cmd::Cache(a) => {
            let (action, repo, paths) = match a {
                CacheCmd::List { .. } => unreachable!("handled above"),
                CacheCmd::Pin { repo, paths } => ("pin", repo, paths),
                CacheCmd::Unpin { repo, paths } => ("unpin", repo, paths),
                CacheCmd::Evict { repo, paths, yes } => {
                    let q = format!("Evict {} path(s) from {repo}'s cache?", paths.len());
                    term::ask(yes.yes, &q, "not evicted")?;
                    ("evict", repo, paths)
                }
                CacheCmd::Prefetch { repo, paths } => ("prefetch", repo, paths),
                CacheCmd::ForgetLists { repo } => ("forget-lists", repo, Vec::new()),
            };
            let v = c.post(
                &format!("/api/v1/repos/{}/cache/{action}", enc(&repo)),
                &json!({"paths": paths}),
            )?;
            x.print(&v, |v| {
                if let Some(a) = v.as_array() {
                    for r in a {
                        println!("{}: {}", s(&r["path"]), s(&r["state"]));
                    }
                } else {
                    println!("{} changed", s(&v["changed"]));
                }
            });
        }
        Cmd::Downloads { repo, days, name } => {
            let v = c.get(&format!(
                "/api/v1/repos/{}/downloads?days={days}&name={}",
                enc(&repo),
                enc(&name)
            ))?;
            x.print(&v, |v| {
                println!(
                    "{} in {}",
                    count(&v["total"], "download"),
                    count(&v["days"], "day")
                );
                let mut rows = vec![vec![
                    "NAME".into(),
                    "VERSION".into(),
                    "DOWNLOADS".into(),
                    "LAST".into(),
                ]];
                for p in v["packages"].as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&p["name"]),
                        s(&p["version"]),
                        s(&p["n"]),
                        s(&p["last"]),
                    ]);
                }
                table(rows);
            });
        }
        Cmd::Badge(BadgeCmd::Delete { repo, yes }) => {
            let q = format!("Delete the badge token of {repo}? Its badges stop showing.");
            term::ask(yes.yes, &q, "not deleted")?;
            let path = format!("/api/v1/repos/{}/badge-token", enc(&repo));
            let r = c.send(Method::DELETE, &path, &Value::Null)?;
            let text = format!("the badge token of {repo} deleted");
            x.done(&r, json!({"repo": repo, "badge_token": "deleted"}), &text);
        }
        Cmd::Badge(b @ (BadgeCmd::Show { .. } | BadgeCmd::Create { .. })) => {
            let (repo, new) = match b {
                BadgeCmd::Show { repo } => (repo, None),
                BadgeCmd::Create { repo, yes } => (repo, Some(yes.yes)),
                BadgeCmd::Delete { .. } => unreachable!("matched above"),
            };
            let path = format!("/api/v1/repos/{}/badge-token", enc(&repo));
            let mut v = c.get(&path)?;
            if let Some(yes) = new {
                if v["token"].is_string() {
                    let q =
                        format!("Replace the badge token of {repo}? The one before stops working.");
                    term::ask(yes, &q, "not replaced")?;
                }
                v = c.post(&path, &Value::Null)?;
            }
            x.show(&v, |v| match v["token"].as_str() {
                Some(t) if x.quiet => println!("{t}"),
                Some(t) => println!(
                    "{t}\n  <serving address>/.well-known/pkgpod/badges/{repo}/status.svg?token={t}"
                ),
                None if x.quiet => {}
                None => println!("no badge token (make one with pkgpod badge create {repo})"),
            });
        }
        Cmd::Settings(cmd) => {
            let (mut json, mut quiet) = (x.json, x.quiet);
            let v = if let crate::settings::SettingsCmd::Set { args } = cmd {
                // The flags are the server's (its settings' schema).
                let a = crate::settings::parse(c, &args)?;
                (json, quiet) = (json || a.json, quiet || a.quiet);
                // Who a two_factor value would ask to turn two-step
                // sign-in on, and the tokens token_idle_days would
                // revoke, said first (not with --json: stdout is the
                // answer's).
                let yes = a.yes;
                let body = a.body;
                if !json {
                    if let Some(v) = body["two_factor"].as_str() {
                        crate::two_factor::print_two_factor_preview(c, v).ok();
                    }
                    if let Some(d) = body["token_idle_days"].as_i64().filter(|d| *d > 0) {
                        tokens::idle_preview(c, d).ok();
                    }
                }
                // Lane d (P10b): fewer days kept, shown and asked first.
                crate::confirm::send(
                    c,
                    Method::PATCH,
                    "/api/v1/settings",
                    &body,
                    yes,
                    "Keep fewer days?",
                    "not changed",
                )?
            } else {
                c.get("/api/v1/settings")?
            };
            if json {
                print_json(&v);
            } else if !quiet {
                crate::settings::print(&v);
            }
        }
        Cmd::Gc {
            dry_run,
            grace_hours,
        } => {
            let v = c.post(
                "/api/v1/gc",
                &json!({"dry_run": dry_run, "grace_hours": grace_hours}),
            )?;
            x.print(&v, |v| {
                println!(
                    "{}{}, {}, {} ({})",
                    if dry_run { "would remove " } else { "removed " },
                    count(&v["versions"], "version"),
                    count(&v["objects"], "tree object"),
                    count(&v["blobs"], "blob"),
                    count(&v["bytes"], "byte")
                )
            });
        }
        Cmd::Blob { sha256 } => {
            let v = c.get(&format!("/api/v1/blobs/{}", enc(&sha256)))?;
            x.print(&v, |v| {
                println!("sha256:{}", s(&v["sha256"]));
                let mut rows = vec![vec![
                    "REPO".into(),
                    "PATH".into(),
                    "FIRST".into(),
                    "WHEN".into(),
                    "NOW".into(),
                    "KEPT IN".into(),
                    "LABELS".into(),
                ]];
                let list = |a: &Value| -> String {
                    let v: Vec<String> = a.as_array().into_iter().flatten().map(s).collect();
                    v.join(" ")
                };
                for e in v["seen"].as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&e["repo"]),
                        s(&e["path"]),
                        s(&e["version"]),
                        when(e["added"].as_i64()),
                        if e["current"] == true { "yes" } else { "" }.into(),
                        list(&e["versions"]),
                        list(&e["labels"]),
                    ]);
                }
                table(rows);
                for m in v["more"].as_array().into_iter().flatten() {
                    println!("and {} more paths in {}", m["paths"], s(&m["repo"]));
                }
            });
        }
        Cmd::Hotfix {
            repo,
            on,
            label,
            items,
            from,
            version,
            with_deps,
            note,
            params,
            yes,
        } => {
            let mut q = format!("on={}&as={}", enc(&on), enc(&label));
            if !note.is_empty() {
                q.push_str(&format!("&note={}", enc(&note)));
            }
            if with_deps {
                q.push_str("&with_deps=1");
            }
            let at = |q: &str| format!("/api/v1/repos/{}/hotfix?{q}", enc(&repo));
            match from {
                Some(from) => x.plan(
                    &at(&q),
                    &json!({"from": from, "version": version, "paths": items}),
                    &yes,
                )?,
                None => {
                    c.may_upload(&repo)?;
                    let files: Vec<std::path::PathBuf> = items.iter().map(Into::into).collect();
                    let extra = query(&params)?;
                    if !extra.is_empty() {
                        q.push_str(&format!("&{extra}"));
                    }
                    if !params.iter().any(|p| p.starts_with("sha256=")) {
                        let sums = files
                            .iter()
                            .map(|f| sha256_of(f))
                            .collect::<Result<Vec<_>, _>>()?;
                        q.push_str(&format!("&sha256={}", sums.join(",")));
                    }
                    x.plan_by(&at(&q), &yes, |_| {}, |p| c.post_files(&repo, p, &files))?;
                }
            }
        }
        Cmd::Export { repo, output } => export(&x, &repo, &output)?,
        Cmd::VerifyState {
            repo,
            key,
            serial,
            file,
        } => verify_state(&x, &repo, &key, serial, file.as_deref())?,
        Cmd::Contents {
            path,
            repo,
            dist,
            arch,
        } => {
            let mut q = format!("path={}", enc(&path));
            for (k, v) in [("repo", repo), ("dist", dist), ("arch", arch)] {
                if let Some(v) = v {
                    q.push_str(&format!("&{k}={}", enc(&v)));
                }
            }
            let v = c.get(&format!("/api/v1/contents?{q}"))?;
            x.print(&v, print_contents);
        }
        // Lane s (P9b): states, redactions, names.
        Cmd::State(StateCmd::List { repo }) => state_cmd(&x, &repo, None, "", "")?,
        Cmd::State(StateCmd::Set {
            repo,
            package,
            state,
            reason,
        }) => state_cmd(&x, &repo, Some(&package), &state, &reason)?,
        Cmd::Redaction(RedactionCmd::Create { repo, path, reason }) => {
            let body = match path.strip_prefix("sha256:") {
                Some(h) => json!({"sha256": h, "reason": reason}),
                None => json!({"path": path, "reason": reason}),
            };
            let v = c.post(&format!("/api/v1/repos/{}/redactions", enc(&repo)), &body)?;
            x.print(&v, |v| {
                let again = if v["new"] == json!(true) {
                    ""
                } else {
                    " (again)"
                };
                println!("redacted sha256:{}{again}", s(&v["sha256"]));
                // Lane s (P9d): what is served beside it.
                for b in v["beside"].as_array().into_iter().flatten() {
                    println!(
                        "redacted sha256:{} with it ({})",
                        s(&b["sha256"]),
                        s(&b["path"])
                    );
                }
            });
        }
        Cmd::Redaction(RedactionCmd::Delete { repo, path, yes }) => {
            let q = format!("Delete the redaction of {path} in {repo}? It is served again.");
            term::ask(yes.yes, &q, "not deleted")?;
            let at = format!("/api/v1/repos/{}/redactions", enc(&repo));
            let sha = match path.strip_prefix("sha256:") {
                Some(h) => h.to_string(),
                None => {
                    let want = path.trim_matches('/');
                    let all = c.get(&at)?;
                    let found = all.as_array().into_iter().flatten().find(|x| {
                        x["paths"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|p| p.as_str() == Some(want))
                    });
                    match found {
                        Some(x) => s(&x["sha256"]),
                        None => {
                            return Err(CliError::other(format!(
                                "no redacted file of {repo} was at {want} (pkgpod redaction list {repo})"
                            )));
                        }
                    }
                }
            };
            let r = c.send(Method::DELETE, &format!("{at}/{}", enc(&sha)), &Value::Null)?;
            let text = format!("sha256:{sha} served again");
            x.done(
                &r,
                json!({"repo": repo, "deleted": format!("sha256:{sha}")}),
                &text,
            );
        }
        Cmd::Name(crate::NameCmd::Claim { repo, name }) => {
            let at = format!("/api/v1/repos/{}/names/claim", enc(&repo));
            let v = c.post(&at, &json!({ "name": name }))?;
            x.print(&v, |v| {
                let again = if v["changed"] == json!(true) {
                    ""
                } else {
                    " (already)"
                };
                println!("{} claimed for {repo}{again}", s(&v["name"]));
            });
        }
        Cmd::Name(crate::NameCmd::Release { repo, name }) => {
            let at = format!("/api/v1/repos/{}/names/{}", enc(&repo), enc(&name));
            let v = c.send(Method::DELETE, &at, &Value::Null)?;
            x.print(&v, |v| println!("{} released by {repo}", s(&v["name"])));
        }
        Cmd::Redaction(RedactionCmd::List { repo }) => {
            let v = c.get(&format!("/api/v1/repos/{}/redactions", enc(&repo)))?;
            x.rows("", |r| format!("sha256:{}", s(&r["sha256"])))
                .print(&v, |v| {
                    let mut rows = vec![vec![
                        "SHA256".into(),
                        "WHEN".into(),
                        "BY".into(),
                        "REASON".into(),
                        "PATHS".into(),
                    ]];
                    for e in v.as_array().into_iter().flatten() {
                        let paths: Vec<String> =
                            e["paths"].as_array().into_iter().flatten().map(s).collect();
                        rows.push(vec![
                            s(&e["sha256"]),
                            when(e["at"].as_i64()),
                            s(&e["actor"]),
                            s(&e["reason"]),
                            paths.join(" "),
                        ]);
                    }
                    table(rows);
                });
        }
        // Lane x (P9c): explain.
        Cmd::Explain { repo, package } => {
            let (name, version) = match package.rsplit_once('@') {
                Some((n, v)) if !n.is_empty() && !v.is_empty() => (n, Some(v)),
                _ => (package.as_str(), None),
            };
            let mut at = format!("/api/v1/repos/{}/explain?name={}", enc(&repo), enc(name));
            if let Some(v) = version {
                at.push_str(&format!("&version={}", enc(v)));
            }
            let v = c.get(&at)?;
            x.print(&v, |v| print_explained(v, 0));
        }
        Cmd::Share(a) => share_cmd(c, &x, a)?,
        // Lane b (P10b): sign-in integrations.
        Cmd::Signin(a) => signin::run(&x, a)?,
        // Lane c (P11b).
        Cmd::Whoami => me::whoami(&x)?,
        Cmd::Logout => me::logout(&x)?,
        Cmd::Audit(a) => audit::run(&x, a)?,
        Cmd::Completion { .. } => unreachable!("handled before"),
        Cmd::Credential(cmd) => credential::run(&x, cmd)?,
    }
    Ok(())
}

/// A duration as `--expires` takes it everywhere: minutes, hours or
/// days (90m, 12h, 30d), a number alone days; in seconds.
pub(crate) fn duration(s: &str) -> Result<i64, String> {
    let t = s.trim();
    let (n, k) = match t.char_indices().last() {
        Some((i, 'm')) => (&t[..i], 60),
        Some((i, 'h')) => (&t[..i], 3_600),
        Some((i, 'd')) => (&t[..i], 86_400),
        _ => (t, 86_400),
    };
    let n: i64 = n
        .parse()
        .ok()
        .filter(|n| *n >= 0)
        .ok_or_else(|| format!("{s}: a duration, as 90m, 12h, 30d (a number alone: days)"))?;
    n.checked_mul(k).ok_or_else(|| format!("{s}: too long"))
}

/// [`duration`] in whole days, for what the server takes in days (an
/// API token's life): a part of a day is refused, not rounded.
pub(crate) fn whole_days(s: &str) -> Result<i64, String> {
    match duration(s)? {
        t if t % 86_400 == 0 => Ok(t / 86_400),
        _ => Err(format!(
            "{s}: whole days here, as 30d (the server takes this in days)"
        )),
    }
}

/// [`duration`] in whole minutes, for what the server takes in minutes
/// (a trust rule's token).
pub(crate) fn whole_minutes(s: &str) -> Result<i64, String> {
    match duration(s)? {
        t if t % 60 == 0 => Ok(t / 60),
        _ => Err(format!("{s}: whole minutes here, as 15m")),
    }
}

/// `pkgpod share`.
fn share_cmd(c: &Client, x: &Ctx, a: crate::ShareCmd) -> Result<(), CliError> {
    let at = |repo: &str| format!("/api/v1/repos/{}/share", enc(repo));
    let uses = |v: &Value| match v["max_uses"].as_i64() {
        Some(m) => format!("{}/{m}", v["uses"]),
        None => format!("{}", v["uses"]),
    };
    match a {
        crate::ShareCmd::List { repo } => {
            let v = c.get(&at(&repo))?;
            x.rows("", |r| s(&r["id"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "ID".into(),
                    "PATH".into(),
                    "EXPIRES".into(),
                    "USES".into(),
                    "BY".into(),
                    "NOTE".into(),
                ]];
                for l in v.as_array().into_iter().flatten() {
                    let ends = match l["works"].as_bool() {
                        Some(true) => when(l["expires"].as_i64()),
                        _ => format!("{} (no more)", when(l["expires"].as_i64())),
                    };
                    rows.push(vec![
                        l["id"].to_string(),
                        s(&l["path"]),
                        ends,
                        uses(l),
                        s(&l["actor"]),
                        s(&l["note"]),
                    ]);
                }
                table(rows);
            });
        }
        crate::ShareCmd::Delete { repo, id, yes } => {
            term::ask(
                yes.yes,
                &format!("Delete share link {id} of {repo}?"),
                "not deleted",
            )?;
            let r = c.send(Method::DELETE, &format!("{}/{id}", at(&repo)), &Value::Null)?;
            let text = format!("share link {id} of {repo} deleted");
            x.done(&r, json!({"repo": repo, "deleted": id}), &text);
        }
        crate::ShareCmd::Create {
            repo,
            path,
            expires,
            uses,
            note,
        } => {
            let mut body = json!({"path": path, "expires_in": expires, "note": note});
            if let Some(n) = uses {
                body["max_uses"] = json!(n);
            }
            let v = c.post(&at(&repo), &body)?;
            x.show(&v, |v| {
                println!("{}", s(&v["url"]));
                if x.quiet {
                    return;
                }
                let most = match v["max_uses"].as_i64() {
                    Some(m) => format!(", {m} download(s) at most"),
                    None => String::new(),
                };
                eprintln!(
                    "share link {} to {}/{}: until {}{most}; its address is shown once",
                    v["id"],
                    repo,
                    s(&v["path"]),
                    when(v["expires"].as_i64())
                );
            });
        }
    }
    Ok(())
}

/// `pkgpod explain`'s answer, `depth` deep in a group's: the name's
/// reasons, then each version's (one line each, who and when after
/// it where the server says), then the member answering for it.
fn print_explained(v: &Value, depth: usize) {
    let pad = "  ".repeat(depth);
    println!(
        "{pad}{} in {} ({} {})",
        s(&v["name"]),
        s(&v["repo"]),
        s(&v["format"]),
        s(&v["kind"])
    );
    for a in v["about"].as_array().into_iter().flatten() {
        println!("{pad}  {}", s(&a["says"]));
    }
    let versions = v["versions"].as_array().cloned().unwrap_or_default();
    let mut served = Vec::new();
    for x in &versions {
        let rs = x["reasons"].as_array().cloned().unwrap_or_default();
        if rs.is_empty() {
            served.push(s(&x["version"]));
        }
        for r in &rs {
            let mut more = Vec::new();
            if let Some(a) = r["actor"].as_str() {
                more.push(format!("by {a}"));
            }
            if let Some(t) = r["at"].as_i64().or(r["created"].as_i64()) {
                more.push(when(Some(t)));
            }
            if let Some(t) = r["first_seen"].as_i64() {
                more.push(format!("first seen {}", when(Some(t))));
            }
            if let Some(t) = r["upstream"].as_i64() {
                more.push(format!("published upstream {}", when(Some(t))));
            }
            if let Some(why) = r["reason"].as_str().filter(|w| !w.is_empty())
                && r["kind"] == "hidden"
            {
                more.push(why.to_string());
            }
            let more = match more.is_empty() {
                true => String::new(),
                false => format!(" ({})", more.join(", ")),
            };
            println!(
                "{pad}  {}  {}: {}{more}",
                s(&x["version"]),
                s(&r["kind"]),
                s(&r["says"])
            );
        }
    }
    match (served.len(), versions.len()) {
        (0, _) => {}
        (1, 1) => println!("{pad}  {} {} is served", s(&v["name"]), served[0]),
        (n, _) => println!("{pad}  {n} other version(s) served"),
    }
    if versions.is_empty() && v["kind"] != "group" {
        println!("{pad}  no version of it is known here");
    }
    for m in v["members"].as_array().into_iter().flatten() {
        print_explained(m, depth + 1);
    }
}

/// `pkgpod state`: set a package version's state, or list those not
/// available.
fn state_cmd(
    x: &Ctx,
    repo: &str,
    package: Option<&str>,
    state: &str,
    reason: &str,
) -> Result<(), CliError> {
    let at = format!("/api/v1/repos/{}/states", enc(repo));
    let Some(package) = package else {
        let v = x.c.get(&at)?;
        x.rows("", |r| s(&r["name"])).print(&v, |v| {
            let mut rows = vec![vec![
                "NAME".into(),
                "VERSION".into(),
                "STATE".into(),
                "WHEN".into(),
                "BY".into(),
                "REASON".into(),
            ]];
            for e in v.as_array().into_iter().flatten() {
                rows.push(vec![
                    s(&e["name"]),
                    s(&e["version"]),
                    s(&e["state"]),
                    when(e["at"].as_i64()),
                    s(&e["actor"]),
                    s(&e["reason"]),
                ]);
            }
            table(rows);
        });
        return Ok(());
    };
    let (name, version) = match package.rsplit_once('@') {
        Some((n, v)) if !n.is_empty() && !v.is_empty() => (n, v),
        _ => {
            return Err(CliError::usage(format!(
                "{package}: NAME@VERSION (the last @ splits them)"
            )));
        }
    };
    let body = json!({"name": name, "version": version, "state": state, "reason": reason});
    let v = x.c.send(Method::PUT, &at, &body)?;
    x.print(&v, |v| {
        let what = format!("{} {}: {}", s(&v["name"]), s(&v["version"]), s(&v["state"]));
        match (v["changed"] == json!(true), v["published"].as_i64()) {
            // Lane x (P9c).
            _ if v["opened_early"] == json!(true) => {
                println!("{what} (opened before its cooldown ended)")
            }
            (false, _) => println!("{what} (already)"),
            (true, Some(n)) => println!("{what} (version {n} published)"),
            (true, None) => println!("{what}"),
        }
    });
    // Lane c (P11b): with -q and --json too.
    if let Some(f) = v["republish_failed"].as_str() {
        eprintln!("warning: {f}");
    }
    // Lane g (P9f).
    if let Some(f) = v["open_failed"].as_str() {
        eprintln!("warning: {f}");
    }
    Ok(())
}

/// `pkgpod verify-state`: the state of `repo` (from `file`, else the
/// API) checked against the keys in `key`, and a serial floor.
fn verify_state(
    x: &Ctx,
    repo: &str,
    key: &std::path::Path,
    serial: Option<i64>,
    file: Option<&std::path::Path>,
) -> Result<(), CliError> {
    let read = |p: &std::path::Path| -> Result<Vec<u8>, CliError> {
        if p.as_os_str() == "-" {
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut b)
                .map_err(|e| CliError::other(format!("standard input: {e}")))?;
            return Ok(b);
        }
        std::fs::read(p).map_err(|e| CliError::usage(format!("{}: {e}", p.display())))
    };
    let keyring = read(key)?;
    let doc = match file {
        Some(f) => read(f)?,
        None => {
            x.c.get_text(&format!("/api/v1/repos/{}/state", enc(repo)))?
                .into_bytes()
        }
    };
    let now = pkgpod_base::now();
    let v = pkgpod_deb::verify::verify_state(&doc, &keyring, repo, now, serial)
        .map_err(|e| CliError::other(format!("the state of {repo} does not check: {e}")))?;
    x.print(&v, |v| {
        println!(
            "{}: state {}, signed {}, valid until {}",
            s(&v["repo"]),
            s(&v["serial"]),
            when(v["issued"].as_i64()),
            when(v["expires"].as_i64())
        );
        let root = |x: &Value| {
            x["root"]
                .as_str()
                .map_or("-".into(), |r| r[..12.min(r.len())].to_string())
        };
        match v["current"].as_object() {
            Some(_) => println!(
                "current: version {} (tree {})",
                s(&v["current"]["version"]),
                root(&v["current"])
            ),
            None => println!("current: none"),
        }
        let mut rows = vec![vec!["LABEL".into(), "VERSION".into(), "TREE".into()]];
        for (name, l) in v["labels"].as_object().into_iter().flatten() {
            rows.push(vec![name.clone(), s(&l["version"]), root(l)]);
        }
        if rows.len() > 1 {
            table(rows);
        }
    });
    Ok(())
}

/// `pkgpod export`: the tar of `spec` (`REPO`, `REPO@VERSION`) into
/// `output` (`-`: standard output), through `<output>.part`, renamed
/// once it came whole.
fn export(x: &Ctx, spec: &str, output: &std::path::Path) -> Result<(), CliError> {
    let (repo, version) = match spec.split_once('@') {
        Some((r, v)) => (r, Some(v)),
        None => (spec, None),
    };
    let mut path = format!("/api/v1/repos/{}/export", enc(repo));
    if let Some(v) = version {
        path.push_str(&format!("?version={}", enc(v)));
    }
    if output.as_os_str() == "-" {
        let mut out = std::io::stdout().lock();
        x.c.download(&path, &mut out)?;
        return Ok(());
    }
    let part = std::path::PathBuf::from(format!("{}.part", output.display()));
    let fail = |e: std::io::Error| CliError::other(format!("{}: {e}", part.display()));
    let got = std::fs::File::create(&part)
        .map_err(fail)
        .and_then(|mut f| {
            let got = x.c.download(&path, &mut f)?;
            f.sync_all().map_err(fail)?;
            Ok(got)
        });
    let (bytes, headers) = match got {
        Ok(g) => g,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    };
    std::fs::rename(&part, output)
        .map_err(|e| CliError::other(format!("{}: {e}", output.display())))?;
    let seq = headers
        .get(pkgpod_base::wire::VERSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<i64>().ok());
    let v =
        json!({"repo": repo, "version": seq, "file": output.display().to_string(), "bytes": bytes});
    x.print(&v, |v| {
        println!(
            "{} version {} exported into {} ({} bytes)",
            s(&v["repo"]),
            s(&v["version"]),
            s(&v["file"]),
            s(&v["bytes"])
        )
    });
    Ok(())
}

/// The lines of a graph of `versions` (a lineage's, newest first): a
/// column for each line of versions, `*` on the version, `|` on the
/// others, `/` where one joins the version it was made from; each
/// version with its labels, where it came from step by step and its
/// summary.
fn graph_lines(versions: &Value) -> Vec<String> {
    let list = versions.as_array().cloned().unwrap_or_default();
    let kept: std::collections::HashSet<i64> =
        list.iter().filter_map(|v| v["seq"].as_i64()).collect();
    // What each column waits for: the version its line goes on to.
    let mut cols: Vec<Option<i64>> = Vec::new();
    let mut out = Vec::new();
    let bar = |cols: &[Option<i64>], at: usize| -> String {
        cols.iter()
            .enumerate()
            .map(|(i, c)| match (i == at, c) {
                (true, _) => "* ",
                (false, Some(_)) => "| ",
                (false, None) => "  ",
            })
            .collect()
    };
    for v in &list {
        let seq = v["seq"].as_i64().unwrap_or(0);
        let waiting: Vec<usize> = (0..cols.len()).filter(|i| cols[*i] == Some(seq)).collect();
        let at = match waiting.first() {
            Some(i) => *i,
            None => match cols.iter().position(Option::is_none) {
                Some(i) => i,
                None => {
                    cols.push(None);
                    cols.len() - 1
                }
            },
        };
        // The other lines that go on to it join it here.
        if waiting.len() > 1 {
            let mut line: Vec<char> = bar(&cols, usize::MAX).chars().collect();
            for i in &waiting[1..] {
                line[2 * i] = ' ';
                line[2 * i - 1] = '/';
                cols[*i] = None;
            }
            out.push(line.into_iter().collect::<String>().trim_end().to_string());
            while cols.last() == Some(&None) {
                cols.pop();
            }
        }
        cols[at] = Some(seq);
        let mut text = format!("{seq}");
        let labels = strs(&v["labels"]);
        if !labels.is_empty() {
            text.push_str(&format!(" [{}]", labels.join(" ")));
        }
        if v["current"] == true {
            text.push_str(" (current)");
        }
        if v["detached"] == true {
            text.push_str(" (detached)");
        }
        text.push_str(&format!(" {}", origin_text(&v["origin"])));
        for step in v["chain"].as_array().into_iter().flatten() {
            text.push_str(" <- ");
            text.push_str(
                &match (step["version"].as_i64(), step["origin"].is_object()) {
                    (Some(n), _) if step["kept"] == false => {
                        format!("{}@{n} (not kept)", s(&step["repo"]))
                    }
                    (Some(n), true) => {
                        format!("{}@{n} {}", s(&step["repo"]), origin_text(&step["origin"]))
                    }
                    (None, true) => format!("before the dump: {}", origin_text(&step["origin"])),
                    _ => s(&step["repo"]),
                },
            );
        }
        text.push_str(&format!(": {}", s(&v["summary"])));
        out.push(format!("{}{text}", bar(&cols, at)));
        // On to the version it was made from, where it is kept.
        cols[at] = v["parent"].as_i64().filter(|p| kept.contains(p));
        while cols.last() == Some(&None) {
            cols.pop();
        }
    }
    out
}

/// Where a version came from, in a few words: its origin's kind and
/// what that names (`promote from acme@3`, `rollback to 2`).
fn origin_text(o: &Value) -> String {
    let kind = s(&o["kind"]);
    let at = |repo: &Value, v: &Value| match (repo.as_str(), v.as_i64()) {
        (Some(r), Some(n)) => format!("{r}@{n}"),
        (Some(r), None) => r.to_string(),
        (None, _) => "a repository not shown".into(),
    };
    match kind.as_str() {
        "rollback" => format!("rollback to {}", s(&o["version"])),
        "promote" => format!("promote from {}", at(&o["repo"], &o["version"])),
        "import" if o["dump"] == true => match o["version"].as_i64() {
            Some(n) => format!("import of a dump (was {n})"),
            None => "import of a dump".into(),
        },
        "hotfix" => {
            let on = format!("hotfix on {} ({})", s(&o["label"]), s(&o["version"]));
            match o["repo"].is_string() {
                true => format!("{on} from {}", at(&o["repo"], &o["from"])),
                false => on,
            }
        }
        "sync" if o["serial"].is_string() => format!("sync (serial {})", s(&o["serial"])),
        _ => kind,
    }
}

/// Prints a started job, or waits for it and prints its log.
fn follow(x: &Ctx, v: &Value, wait: bool) -> Result<(), CliError> {
    let id = v["job"].as_i64().unwrap_or(0);
    if !wait {
        x.print(v, |_| {
            println!("job {id} started; follow it with: pkgpod job show {id}")
        });
        return Ok(());
    }
    // The log in parts, each from where the last ended; with --json
    // the job as it ended (its log not in it), with -q nothing.
    let mut from = 0;
    loop {
        let mut j = x.c.get(&format!("/api/v1/jobs/{id}?from={from}"))?;
        if !x.json && !x.quiet {
            print!("{}", j["log"].as_str().unwrap_or(""));
        }
        let next = j["log_next"].as_u64().unwrap_or(from);
        let more = next > from && next < j["log_size"].as_u64().unwrap_or(0);
        from = next;
        let state = j["state"].as_str().map(String::from);
        if !more && !matches!(state.as_deref(), Some("running" | "queued")) && x.json {
            if let Some(o) = j.as_object_mut() {
                o.remove("log");
            }
            print_json(&j);
        }
        match state.as_deref() {
            _ if more => {}
            Some("running" | "queued") => std::thread::sleep(std::time::Duration::from_secs(1)),
            Some("ok") => return Ok(()),
            _ => return Err(CliError::other(format!("job {id}: {}", s(&j["summary"])))),
        }
    }
}

/// Packages as a table; `more`: the server had more than these.
/// What `pkgpod contents` found: a row for each package and file.
fn print_contents(v: &Value) {
    let mut rows = vec![
        [
            "REPO",
            "DIST",
            "COMPONENT",
            "ARCH",
            "PACKAGE",
            "VERSION",
            "PATH",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let hits = v["results"].as_array().cloned().unwrap_or_default();
    for h in &hits {
        rows.push(
            [
                "repo",
                "dist",
                "component",
                "arch",
                "package",
                "version",
                "path",
            ]
            .map(|k| s(&h[k]))
            .to_vec(),
        );
    }
    if hits.is_empty() {
        println!("no package holds {}", s(&v["path"]));
    } else {
        table(rows);
    }
    if v["more"] == true {
        println!("... and more: narrow the path, or give --repo, --dist or --arch");
    }
    let left = strs(&v["unsearched"]);
    if !left.is_empty() {
        println!("not searched (out of time, or offline): {}", left.join(" "));
    }
}

fn print_packages(v: &Value, more: bool) {
    let mut rows = vec![vec![
        "REPO".into(),
        "NAME".into(),
        "VERSION".into(),
        "WHERE".into(),
    ]];
    for h in v.as_array().into_iter().flatten() {
        rows.push(vec![
            s(&h["repo"]),
            s(&h["name"]),
            s(&h["version"]),
            s(&h["extra"]),
        ]);
    }
    table(rows);
    if more {
        println!("... and more: --limit shows more");
    }
}

fn repo(x: &Ctx, cmd: RepoCmd) -> Result<(), CliError> {
    let c = &x.c;
    match cmd {
        RepoCmd::List => {
            let v = c.get("/api/v1/repos")?;
            x.rows("", |r| s(&r["name"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "NAME".into(),
                    "FORMAT".into(),
                    "KIND".into(),
                    "VERSION".into(),
                    "UPDATED".into(),
                    "ADDRESSES".into(),
                ]];
                for r in v.as_array().into_iter().flatten() {
                    let urls: Vec<String> = r["settings"]["urls"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(s)
                        .collect();
                    rows.push(vec![
                        s(&r["name"]),
                        s(&r["format"]),
                        s(&r["kind"]),
                        s(&r["version"]),
                        when(r["updated"].as_i64()),
                        if urls.is_empty() {
                            format!("/{}/", s(&r["name"]))
                        } else {
                            urls.join(" ")
                        },
                    ]);
                }
                table(rows);
            });
        }
        RepoCmd::Show { name } => {
            let v = c.get(&format!("/api/v1/repos/{}", enc(&name)))?;
            x.print(&v, |v| {
                println!(
                    "{} ({} {}), storage {}, version {}",
                    s(&v["name"]),
                    s(&v["format"]),
                    s(&v["kind"]),
                    s(&v["storage"]),
                    s(&v["version"])
                );
                // A group is read no more open than its least open member.
                let (own, read) = (&v["visibility"], &v["effective_visibility"]);
                if read.is_string() && read != own {
                    println!(
                        "visibility {}, read as {} (a member is less open)",
                        s(own),
                        s(read)
                    );
                } else {
                    println!("visibility {}", s(own));
                }
                if let Some(m) = v["settings"].as_object() {
                    for (k, val) in m {
                        println!("  {k} = {val}");
                    }
                }
            });
        }
        RepoCmd::Create {
            name,
            format,
            kind,
            storage,
            settings,
            preset,
        } => {
            let settings = settings_kv(&settings)?;
            let body = presets::create_body(&name, format, kind, storage, settings, preset);
            let v = c.post("/api/v1/repos", &body)?;
            x.print(&v, |v| {
                println!(
                    "created {} ({} {})",
                    s(&v["name"]),
                    s(&v["format"]),
                    s(&v["kind"])
                )
            });
        }
        RepoCmd::Set {
            name,
            mut settings,
            set,
            trust_address,
            release,
            yes,
        } => {
            settings.extend(set);
            if settings.is_empty() && !trust_address {
                return Err(CliError::usage(format!(
                    "nothing to change: give settings as KEY=VALUE (see pkgpod repo show {name})"
                )));
            }
            let mut body = json!({"settings": settings_kv(&settings)?});
            if trust_address {
                body["trust_address"] = json!(true);
            }
            if release {
                body["release"] = json!(true);
            }
            // Lane c (P11b): names taken out of a group's release list.
            if let Some(was) = members::release_check(c, &name, &body["settings"], yes.yes)? {
                body["expect_release"] = json!(was);
            }
            let v = crate::confirm::send(
                c,
                Method::PATCH,
                &format!("/api/v1/repos/{}", enc(&name)),
                &body,
                yes.yes,
                &format!("Change the settings of {name}?"),
                "not changed",
            )?;
            x.print(&v, |_| match (settings.is_empty(), trust_address) {
                (true, _) => println!("the address of {name} is trusted"),
                (false, true) => println!("settings of {name} changed; its address is trusted"),
                (false, false) => println!("settings of {name} changed"),
            });
        }
        RepoCmd::Delete {
            name,
            remove_tree,
            release,
            yes,
        } => {
            let mut q: Vec<&str> = Vec::new();
            if remove_tree {
                q.push("remove_tree=1");
            }
            if release {
                q.push("release=1");
            }
            let q = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            // Lane d (P10b): what it loses, shown and asked first.
            let r = crate::confirm::send(
                c,
                Method::DELETE,
                &format!("/api/v1/repos/{}{q}", enc(&name)),
                &Value::Null,
                yes.yes,
                &format!("Delete {name} with all its versions?"),
                "not deleted",
            )?;
            x.done(&r, json!({"deleted": name}), &format!("deleted {name}"));
        }
        RepoCmd::Republish { name } => {
            let v = c.post(
                &format!("/api/v1/repos/{}/republish", enc(&name)),
                &Value::Null,
            )?;
            x.print(&v, |v| println!("version {}", s(&v["version"])));
        }
        RepoCmd::Scan { name, wait } => {
            let v = c.post(&format!("/api/v1/repos/{}/scan", enc(&name)), &Value::Null)?;
            follow(x, &v, wait)?;
        }
        RepoCmd::Packages { name, query, limit } => {
            let (v, more) = c.get_list(&format!(
                "/api/v1/repos/{}/packages?q={}{}",
                enc(&name),
                enc(&query),
                limit.map(|n| format!("&limit={n}")).unwrap_or_default()
            ))?;
            x.rows("", |r| s(&r["name"]))
                .print(&v, |v| print_packages(v, more));
        }
        RepoCmd::Secret(cmd) => secret(x, cmd)?,
        RepoCmd::Token(t) => repo_token_cmd(x, t)?,
        // Lane d (P10b).
        RepoCmd::Usage { name, measure } => repo_usage(x, &name, measure)?,
        RepoCmd::Member(m) => members::run(x, m)?,
        RepoCmd::Preset(p) => presets::run(x, p)?,
        RepoCmd::Address(a) => addresses::run(x, a)?,
        RepoCmd::Setup(a) => setup::run(x, a)?,
        RepoCmd::Formats => {
            let v = c.get("/api/v1/formats")?;
            x.print(&v, |v| {
                for f in v.as_array().into_iter().flatten() {
                    let kinds: Vec<String> =
                        f["kinds"].as_array().into_iter().flatten().map(s).collect();
                    println!("{} ({}): {}", s(&f["id"]), s(&f["title"]), kinds.join(", "));
                    // Settings by kind: a mirror's are not a hosted one's.
                    let settings: Vec<(&String, Vec<&Value>)> = f["settings"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(k, l)| (k, l.as_array().into_iter().flatten().collect()))
                        .collect();
                    // Columns as wide as this format's longest entry.
                    let width = |vs: &mut dyn Iterator<Item = &Value>| {
                        vs.map(|v| s(v).chars().count()).max().unwrap_or(0)
                    };
                    let all = || settings.iter().flat_map(|(_, l)| l.iter());
                    let nw = width(&mut all().map(|st| &st["name"]));
                    let tw = width(&mut all().map(|st| &st["type"]));
                    for (kind, list) in &settings {
                        println!("  settings ({kind}):");
                        for st in list {
                            println!(
                                "    {:<nw$} {:<tw$} {}",
                                s(&st["name"]),
                                s(&st["type"]),
                                s(&st["help"])
                            );
                        }
                    }
                    let ops: Vec<&Value> = f["ops"].as_array().into_iter().flatten().collect();
                    if ops.is_empty() {
                        continue;
                    }
                    let ow = width(&mut ops.iter().map(|o| &o["name"]));
                    println!("  operations:");
                    for o in ops {
                        let ps: Vec<String> = o["params"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|p| s(&p["name"]))
                            .collect();
                        println!(
                            "    {:<ow$} {} ({})",
                            s(&o["name"]),
                            s(&o["help"]),
                            ps.join(", ")
                        );
                    }
                }
            });
        }
    }
    Ok(())
}

/// `pkgpod repo token`.
fn repo_token_cmd(x: &Ctx, cmd: RepoTokenCmd) -> Result<(), CliError> {
    let c = &x.c;
    let at = |repo: &str| format!("/api/v1/repos/{}/tokens", enc(repo));
    match cmd {
        RepoTokenCmd::Create {
            repo,
            name,
            expires,
        } => {
            let v = c.post(&at(&repo), &json!({"name": name, "expires_in": expires}))?;
            x.show(&v, |v| {
                println!("{}", s(&v["token"]));
                if x.quiet {
                    return;
                }
                let i = &v["info"];
                let until = match i["expires"].as_i64() {
                    Some(e) => format!("until {}", when(Some(e))),
                    None => "until it is deleted".into(),
                };
                eprintln!(
                    "token {} ({}) reads {repo} alone, {until}; it is shown once",
                    i["id"],
                    s(&i["name"])
                );
            });
        }
        RepoTokenCmd::List { repo } => {
            let v = c.get(&at(&repo))?;
            x.rows("", |r| s(&r["id"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "ID".into(),
                    "NAME".into(),
                    "EXPIRES".into(),
                    "CREATED".into(),
                    "USED".into(),
                ]];
                for t in v.as_array().into_iter().flatten() {
                    rows.push(vec![
                        t["id"].to_string(),
                        s(&t["name"]),
                        when(t["expires"].as_i64()),
                        when(t["created"].as_i64()),
                        when(t["used"].as_i64()),
                    ]);
                }
                table(rows);
            });
        }
        RepoTokenCmd::Delete { repo, id, yes } => {
            term::ask(
                yes.yes,
                &format!("Delete token {id} of {repo}?"),
                "not deleted",
            )?;
            let r = c.send(Method::DELETE, &format!("{}/{id}", at(&repo)), &Value::Null)?;
            let text = format!("token {id} of {repo} deleted");
            x.done(&r, json!({"repo": repo, "deleted": id}), &text);
        }
    }
    Ok(())
}

fn secret(x: &Ctx, cmd: SecretCmd) -> Result<(), CliError> {
    let c = &x.c;
    let at = |repo: &str| format!("/api/v1/repos/{}/secrets", enc(repo));
    match cmd {
        SecretCmd::List { repo } => {
            let at = at(&repo);
            let v = c.get(&at)?;
            x.rows("", |r| s(&r["origin"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "ORIGIN".into(),
                    "KIND".into(),
                    "SET BY".into(),
                    "UPDATED".into(),
                    "USED".into(),
                ]];
                for r in v.as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&r["origin"]),
                        s(&r["kind"]),
                        s(&r["actor"]),
                        when(r["updated"].as_i64()),
                        if r["used"] == json!(true) {
                            "yes".into()
                        } else {
                            "no (not the upstream's origin)".into()
                        },
                    ]);
                }
                table(rows);
            });
        }
        SecretCmd::Set {
            repo,
            kind,
            user,
            origin,
            secret_stdin,
        } => {
            let at = at(&repo);
            // Refused before the value is asked for.
            let what = match (kind.as_str(), &user) {
                ("basic", Some(_)) => "password",
                ("basic", None) => {
                    return Err(CliError::usage("a basic secret needs --user"));
                }
                ("bearer", _) => "token",
                _ => {
                    return Err(CliError::usage(format!(
                        "{kind:?}: a secret is basic or bearer"
                    )));
                }
            };
            let value = if secret_stdin {
                term::read_stdin_line()
                    .map_err(|e| CliError::other(format!("reading the {what}: {e}")))?
            } else {
                term::secret(
                    &format!("The {what} for {repo}'s upstream: "),
                    "--secret-stdin",
                    what,
                )?
            };
            let body = json!({"kind": kind, "user": user, "secret": value, "origin": origin});
            let v = c.send(Method::PUT, &at, &body)?;
            x.print(&v, |v| {
                println!(
                    "{repo}: {} secret set for {}",
                    s(&v["kind"]),
                    s(&v["origin"])
                );
                if v["used"] != json!(true) {
                    println!(
                        "not the upstream's origin: it is not sent until the upstream is there"
                    );
                }
            });
        }
        SecretCmd::Delete { repo, origin, yes } => {
            term::ask(
                yes.yes,
                &format!("Delete a secret of {repo}?"),
                "not deleted",
            )?;
            let q = origin
                .as_ref()
                .map(|o| format!("?origin={}", enc(o)))
                .unwrap_or_default();
            let r = c.send(Method::DELETE, &format!("{}{q}", at(&repo)), &Value::Null)?;
            let text = format!("{repo}: secret deleted");
            x.done(&r, json!({"repo": repo, "deleted": origin}), &text);
        }
    }
    Ok(())
}

fn user(x: &Ctx, cmd: UserCmd) -> Result<(), CliError> {
    let c = &x.c;
    let read_pw = |stdin: bool, prompt: &str| {
        if stdin {
            term::read_stdin_line()
                .map_err(|e| CliError::other(format!("reading the password: {e}")))
        } else {
            term::secret(prompt, "--password-stdin", "password")
        }
    };
    match cmd {
        UserCmd::List => {
            let v = c.get("/api/v1/users")?;
            x.rows("", |r| s(&r["name"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "NAME".into(),
                    "ADMIN".into(),
                    "DISABLED".into(),
                    "CREATED".into(),
                ]];
                for u in v.as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&u["name"]),
                        s(&u["admin"]),
                        s(&u["disabled"]),
                        when(u["created"].as_i64()),
                    ]);
                }
                table(rows);
            });
        }
        UserCmd::Create {
            name,
            admin,
            password_stdin,
        } => {
            let pw = read_pw(password_stdin, &format!("Password for {name}: "))?;
            let r = c.post(
                "/api/v1/users",
                &json!({"name": name, "password": pw, "admin": admin}),
            )?;
            let text = format!("user {name} created");
            x.done(&r, json!({"created": name, "admin": admin}), &text);
        }
        UserCmd::Set {
            name,
            admin,
            disabled,
            password,
            password_stdin,
            keep_tokens,
        } => {
            if admin.is_none() && disabled.is_none() && !password && !password_stdin {
                return Err(CliError::usage(
                    "nothing to change: give --admin, --disabled, --password or --password-stdin",
                ));
            }
            if keep_tokens && !password && !password_stdin {
                return Err(CliError::usage(
                    "--keep-tokens goes with --password or --password-stdin",
                ));
            }
            let pw = if password || password_stdin {
                Some(read_pw(
                    password_stdin,
                    &format!("New password for {name}: "),
                )?)
            } else {
                None
            };
            let reset = pw.is_some();
            let v = c.send(
                Method::PATCH,
                &format!("/api/v1/users/{}", enc(&name)),
                &json!({"admin": admin, "disabled": disabled, "password": pw, "keep_tokens": keep_tokens}),
            )?;
            // Made a server admin, its admin tokens made before go.
            x.print(&v, |v| {
                match v["tokens_deleted"].as_u64().unwrap_or(0) {
                    0 => {}
                    n if reset => println!("{n} token(s) of {name} deleted"),
                    n => println!(
                        "{n} admin token(s) of {name} deleted: made before it was a server \
                         admin, they would act as one; it makes a new one with pkgpod login --admin"
                    ),
                }
                // Let back in: the accounts kept while locked out go.
                if let Some(n) = v["identities_unlinked"].as_u64().filter(|n| *n > 0) {
                    println!("{n} linked account(s) of {name} unlinked: it links them again");
                }
            });
            // Lane p (P10e): left with no way to sign in (a warning).
            no_way_in(&v, &name);
        }
        UserCmd::Delete { name, yes } => {
            let r = crate::confirm::send(
                c,
                Method::DELETE,
                &format!("/api/v1/users/{}", enc(&name)),
                &Value::Null,
                yes.yes,
                &format!("Delete user {name}?"),
                "not deleted",
            )?;
            x.done(
                &r,
                json!({"deleted": name}),
                &format!("user {name} deleted"),
            );
        }
        UserCmd::Reset2fa { name, yes } => {
            let q = format!(
                "Turn off the two-step sign-in of {name}? Its authenticator app, security \
                 keys and recovery codes are deleted."
            );
            term::ask(yes.yes, &q, "not turned off")?;
            let v = c.send(
                Method::DELETE,
                &format!("/api/v1/users/{}/two-step", enc(&name)),
                &Value::Null,
            )?;
            let text = format!("two-step sign-in of {name} turned off: {}", s(&v["said"]));
            x.done(&v, json!({"user": name, "two_step": false}), &text);
        }
        // Lane c (P10b): a user who leaves.
        UserCmd::Offboard { name, yes } => tokens::offboard(x, &name, yes.yes)?,
        UserCmd::Passwd {
            password_stdin,
            revoke_tokens,
        } => {
            let old = read_pw(password_stdin, "Current password: ")?;
            let new = read_pw(password_stdin, "New password: ")?;
            let r = c.post(
                "/api/v1/me/password",
                &json!({"old": old, "new": new, "revoke_tokens": revoke_tokens}),
            )?;
            let text = match revoke_tokens {
                true => "password changed; your tokens are deleted (log in again)",
                false => "password changed",
            };
            x.done(
                &r,
                json!({"password": "changed", "tokens_deleted": revoke_tokens}),
                text,
            );
        }
        // Lane b (P10b): linked accounts.
        UserCmd::Identity(IdentityCmd::List { name }) => signin::identities(x, name, None)?,
        UserCmd::Identity(IdentityCmd::Delete { id, user, yes }) => {
            term::ask(
                yes.yes,
                &format!("Unlink linked account {id}?"),
                "not unlinked",
            )?;
            signin::identities(x, user, Some(id))?
        }
    }
    Ok(())
}

const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// The CI's OIDC token: `$PKGPOD_OIDC_TOKEN`, or one GitHub Actions
/// makes for `audience`.
fn ci_token(audience: &str) -> Result<String, CliError> {
    if let Ok(t) = std::env::var("PKGPOD_OIDC_TOKEN")
        && !t.trim().is_empty()
    {
        return Ok(t.trim().to_string());
    }
    let (Ok(url), Ok(bearer)) = (
        std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL"),
        std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
    ) else {
        return Err(CliError::usage(
            "no OIDC token: in GitHub Actions the job needs `permissions: id-token: write`; \
             elsewhere put the CI's token in PKGPOD_OIDC_TOKEN",
        ));
    };
    let sep = if url.contains('?') { '&' } else { '?' };
    let enc: String = audience
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    let v: Value = reqwest::blocking::Client::new()
        .get(format!("{url}{sep}audience={enc}"))
        .bearer_auth(bearer)
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.json())
        .map_err(|e| CliError::other(format!("asking GitHub Actions for an OIDC token: {e}")))?;
    v["value"]
        .as_str()
        .map(String::from)
        .ok_or_else(|| CliError::other("GitHub Actions gave no OIDC token"))
}

/// The audience the CI's token is asked for by default: the server's
/// address `url`, as the server's console_url is written (a trust rule
/// made without an audience takes that).
fn server_audience(url: &str) -> String {
    pkgpod_base::wire::check_console_url(url)
        .unwrap_or_else(|_| url.trim().trim_end_matches('/').to_string())
}

/// Logs in with the CI's OIDC token, as a trust rule allows.
fn login_oidc(
    url: &str,
    audience: Option<&str>,
    rule: Option<&str>,
    out: Out,
) -> Result<(), CliError> {
    let audience = audience.map_or_else(|| server_audience(url), String::from);
    let jwt = ci_token(&audience)?;
    let c = Client::new(url, None)?;
    let v = c.post("/api/v1/oidc/token", &json!({"token": jwt, "rule": rule}))?;
    let token = v["token"]
        .as_str()
        .ok_or_else(|| CliError::other("no token in the reply"))?;
    let p = save(&Saved {
        url: c.base.clone(),
        token: token.to_string(),
        expires: v["expires"].as_i64(),
    })?;
    if out.logged_in(&json!({
        "user": v["user"], "rule": v["rule"], "repos": v["repos"],
        "expires": v["expires"], "saved_in": p,
    })) {
        return Ok(());
    }
    println!(
        "logged in as {} by trust rule {} (for {}; until {}); token saved in {}",
        v["user"]
            .as_str()
            .map_or_else(|| format!("trust:{}", s(&v["rule"])), String::from),
        s(&v["rule"]),
        v["repos"]
            .as_array()
            .into_iter()
            .flatten()
            .map(s)
            .collect::<Vec<_>>()
            .join(", "),
        when(v["expires"].as_i64()),
        p.display()
    );
    Ok(())
}

/// Logs in with a user's password (and the code of its second step,
/// asked for when the server says the account uses two-step sign-in:
/// from $PKGPOD_OTP with --password-stdin), and saves the login token
/// the server makes (with destroy, for a day, with --destroy).
fn login(
    url: &str,
    user: &str,
    stdin: bool,
    admin: bool,
    destroy: bool,
    out: Out,
) -> Result<(), CliError> {
    let pw = if stdin {
        term::read_stdin_line()
            .map_err(|e| CliError::other(format!("reading the password: {e}")))?
    } else {
        term::secret(
            &format!("Password for {user} at {url}: "),
            "--password-stdin",
            "password",
        )?
    };
    let c = Client::new(url, None)?;
    let mut body = json!({
        "user": user,
        "password": pw,
        "name": token_name(),
        "admin": admin,
        // Lane c (P10b): destroy, for a day.
        "destroy": destroy,
    });
    let (mut st, mut v) = c.post_status("/api/v1/login", &body)?;
    if st == 401 && v["code"] == "second_factor" {
        let code = match std::env::var("PKGPOD_OTP") {
            Ok(code) if !code.trim().is_empty() => code,
            _ if stdin => {
                return Err(CliError::usage(
                    "this account uses two-step sign-in: put the code from its authenticator \
                     app (or a recovery code) in PKGPOD_OTP",
                ));
            }
            _ => term::secret(
                "Code from your authenticator app (or a recovery code): ",
                "--password-stdin and PKGPOD_OTP",
                "code",
            )?,
        };
        body["code"] = json!(code.trim());
        (st, v) = c.post_status("/api/v1/login", &body)?;
    }
    if st != 201 {
        return Err(c.refusal(st, &v));
    }
    let token = v["token"]
        .as_str()
        .ok_or_else(|| CliError::other("no token in the reply"))?;
    let p = save(&Saved {
        url: c.base.clone(),
        token: token.to_string(),
        expires: None,
    })?;
    if out.logged_in(&json!({
        "user": user, "role": if admin { "admin" } else { "user" }, "destroy": destroy,
        "expires": v["info"]["expires"], "saved_in": p,
    })) {
        return Ok(());
    }
    println!(
        "logged in as {user}{}{} until {}; token saved in {}",
        if admin { " (role admin)" } else { "" },
        if destroy { " (may destroy)" } else { "" },
        when(v["info"]["expires"].as_i64()),
        p.display()
    );
    Ok(())
}

/// The name of the login token `pkgpod login` makes: `cli` and the
/// machine's host name, so a token list says where each was made.
fn token_name() -> String {
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_default();
    match host.trim() {
        "" => "cli".to_string(),
        h => format!("cli {h}"),
    }
}

/// Logs in with a token made in the console, pasted (from stdin with
/// --password-stdin): checked with the server, then saved.
fn login_with_token(url: &str, stdin: bool, out: Out) -> Result<(), CliError> {
    let base = Client::new(url, None)?.base;
    let token = if stdin {
        term::read_stdin_line().map_err(|e| CliError::other(format!("reading the token: {e}")))?
    } else {
        eprintln!("Make a token in the console, under My account: {base}/account#tokens");
        term::secret("Paste the token: ", "--password-stdin", "token")?
    };
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err(CliError::usage("no token given"));
    }
    let c = Client::new(url, Some((token.clone(), None)))?;
    let me = c.get("/api/v1/me")?;
    let p = save(&Saved {
        url: c.base.clone(),
        token,
        expires: None,
    })?;
    if out.logged_in(&json!({"user": me["user"]["name"], "saved_in": p})) {
        return Ok(());
    }
    println!(
        "logged in as {} with a token; saved in {}",
        s(&me["user"]["name"]),
        p.display()
    );
    Ok(())
}

// == lane d (P10b): quota ==

/// `pkgpod repo usage`: what `name` holds and its quota, measured now
/// first with `measure`.
fn repo_usage(x: &Ctx, name: &str, measure: bool) -> Result<(), CliError> {
    let at = format!("/api/v1/repos/{}/usage", enc(name));
    let v = if measure {
        x.c.post(&format!("{at}/measure"), &Value::Null)?
    } else {
        x.c.get(&at)?
    };
    x.print(&v, |v| {
        let human = pkgpod_base::wire::human;
        if v["kind"] != json!("hosted") {
            println!("{name}: a {} repository is not measured", s(&v["kind"]));
            return;
        }
        let used = match v["used"].as_u64() {
            Some(n) => human(n),
            None => "not measured yet".to_string(),
        };
        let quota = match v["quota"].as_u64() {
            Some(q) => format!(
                "of a {} quota ({})",
                human(q),
                if v["refuse"] == json!(true) {
                    "uploads past it are refused"
                } else {
                    "uploads past it pass with a warning"
                }
            ),
            None => "no quota".to_string(),
        };
        println!("{name}: {used}, {quota}");
        if let Some(t) = v["measured"].as_i64() {
            println!(
                "measured {}: {} in {} files, {} versions; held uploads {}, files' versions {}",
                when(Some(t)),
                human(v["bytes"].as_u64().unwrap_or(0)),
                v["blobs"].as_u64().unwrap_or(0),
                v["versions"].as_u64().unwrap_or(0),
                human(v["held_bytes"].as_u64().unwrap_or(0)),
                human(v["history_bytes"].as_u64().unwrap_or(0)),
            );
        }
        if v["level"] == json!("over") {
            println!(
                "Past its quota: remove what it no longer needs, then pkgpod repo usage {name} --measure."
            );
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The audience a CI's token is asked for by default is the server's
    /// address as the server writes its console_url, which a trust rule
    /// made without one takes: the two compare equal.
    #[test]
    fn oidc_d7_default_audience_is_the_server_url() {
        for (url, aud) in [
            ("https://Pkg.Example.org/", "https://pkg.example.org"),
            ("https://pkg.example.org:443", "https://pkg.example.org"),
            ("http://127.0.0.1:8090", "http://127.0.0.1:8090"),
            (
                "https://pkg.example.org/sub/",
                "https://pkg.example.org/sub",
            ),
        ] {
            assert_eq!(server_audience(url), aud, "{url}");
        }
    }

    /// An upload into a files repository's path of another name gives
    /// the file's own name as its download name; to a directory, under
    /// its own name, with a name given, or into another format, none.
    #[test]
    fn history_upload_names_the_file_by_its_own_name() {
        let files = json!({"format": "files"});
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let f = "hello-20261201.img";
        assert_eq!(
            download_name(&files, &p(&["path=m/hello.img"]), f).as_deref(),
            Some(f)
        );
        for params in [
            p(&["path=m/"]),
            p(&["path=m/hello-20261201.img"]),
            p(&["path=m/hello.img", "name=other.img"]),
            p(&[]),
        ] {
            assert_eq!(download_name(&files, &params, f), None, "{params:?}");
        }
        let deb = json!({"format": "deb"});
        assert_eq!(download_name(&deb, &p(&["path=m/hello.img"]), f), None);
    }

    /// A dump's import is told by its mark, with the version it was or
    /// without; an import job's is an import, whatever it names.
    #[test]
    fn origin_text_tells_a_dump_by_its_mark() {
        let dump = json!({"kind": "import", "dump": true, "version": 4});
        assert_eq!(origin_text(&dump), "import of a dump (was 4)");
        let dump = json!({"kind": "import", "dump": true});
        assert_eq!(origin_text(&dump), "import of a dump");
        assert_eq!(origin_text(&json!({"kind": "import"})), "import");
        let job = json!({"kind": "import", "version": 4});
        assert_eq!(origin_text(&job), "import");
    }

    /// A graph's lines: a hotfix beside the current line joins the
    /// version it was made on; a version whose parent is kept no more
    /// ends its line; each says where it came from, step by step.
    #[test]
    fn plan_graph_lines_of_a_lineage() {
        let v = |seq: i64, parent: Option<i64>, extra: Value| {
            let mut v = json!({"seq": seq, "parent": parent, "labels": [], "summary": "s",
                               "origin": {"kind": "upload"}, "chain": []});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        let list = json!([
            v(
                6,
                Some(3),
                json!({"detached": true, "labels": ["prod-fix1"],
                "origin": {"kind": "hotfix", "label": "prod", "version": 3},
                "chain": [{"repo": "acme", "version": 3, "origin": {"kind": "upload"}}]})
            ),
            v(
                5,
                Some(4),
                json!({"current": true,
                "origin": {"kind": "promote", "repo": "dev", "version": 2},
                "chain": [{"repo": "dev", "version": 2, "origin": {"kind": "upload"}}]})
            ),
            v(4, Some(3), json!({})),
            v(3, Some(1), json!({"labels": ["prod"]})),
        ]);
        assert_eq!(
            graph_lines(&list),
            [
                "* 6 [prod-fix1] (detached) hotfix on prod (3) <- acme@3 upload: s",
                "| * 5 (current) promote from dev@2 <- dev@2 upload: s",
                "| * 4 upload: s",
                "|/",
                "* 3 [prod] upload: s",
            ]
        );
    }
}
