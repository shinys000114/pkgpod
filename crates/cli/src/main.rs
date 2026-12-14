// SPDX-License-Identifier: AGPL-3.0-only

//! `pkgpod`: the server (`pkgpod serve`) and the command line client of
//! its API. Built without the `server` feature (`--no-default-features`),
//! the client alone: no `serve`, no `admin`.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod client;
mod cmd;
// Lane d (P10b).
mod confirm;
mod doctor;
mod settings;
mod term;
// Lane a (P10b): who two_factor would ask, for `settings set`.
mod two_factor;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(name = "pkgpod", version = pkgpod_base::version())]
#[cfg_attr(
    feature = "server",
    command(about = "A team package server and its client")
)]
#[cfg_attr(
    not(feature = "server"),
    command(about = "The command line client of a pkgpod server")
)]
struct Cli {
    /// Server API URL (default: the saved login, else http://127.0.0.1:8090).
    #[arg(long, global = true, env = "PKGPOD_URL", help_heading = "Server")]
    url: Option<String>,
    /// API token (default: the saved login's, for its server only).
    #[arg(
        long,
        global = true,
        env = "PKGPOD_TOKEN",
        hide_env_values = true,
        help_heading = "Server"
    )]
    token: Option<String>,
    /// Print the API's JSON instead of tables.
    #[arg(long, global = true)]
    json: bool,
    /// Print less: a list a name or id a line, any other command nothing
    /// when it succeeds but a token or link it made (--json wins).
    #[arg(long, short, global = true)]
    quiet: bool,
    /// Ask nothing (no password, code or confirmation): what would need
    /// an answer exits 2 saying what to give instead (-y,
    /// --password-stdin, PKGPOD_OTP). Without a terminal it is so too.
    #[arg(
        long,
        global = true,
        env = "PKGPOD_NO_INPUT",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    no_input: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[cfg(feature = "server")]
#[derive(Args)]
pub(crate) struct ServerArgs {
    /// Configuration file.
    #[arg(long, short, global = true, default_value = pkgpod_server::config::DEFAULT_PATH, env = "PKGPOD_CONFIG")]
    config: PathBuf,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Run the server.
    #[cfg(feature = "server")]
    Serve(ServerArgs),
    /// Server commands that work on the database directly (no server
    /// needed): set a password, back up, export and import.
    #[cfg(feature = "server")]
    Admin {
        #[command(flatten)]
        server: ServerArgs,
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// Log in and save a token for later commands.
    ///
    /// Without --user, paste a token made in the console (My account,
    /// Tokens): it is checked, then saved.
    ///
    /// With --user, the password is asked for (and, where the account
    /// uses two-step sign-in, the code from its authenticator app or a
    /// recovery code); the token made writes at most and lasts 90 days.
    /// With `--admin` it is of role admin, as long: a repository's admin
    /// changes its settings and grants with it, a server admin acts as
    /// one (users, keys, listeners, settings).
    ///
    /// In a CI job, `--oidc` logs in with the CI's OIDC token instead of
    /// a password (GitHub Actions: `permissions: id-token: write`), as a
    /// trust rule on the server allows; the token saved lasts minutes.
    Login {
        /// The user to log in as (the password is asked for); left out,
        /// a token made in the console is asked for instead (or, with
        /// --device, a code is shown for someone to approve).
        #[arg(long, short)]
        user: Option<String>,
        /// Read the password from stdin (without --user, the token);
        /// the code of a two-step sign-in then comes from $PKGPOD_OTP.
        #[arg(long)]
        password_stdin: bool,
        /// A token of role admin: you as you are, an admin of the
        /// repositories you administer (a server admin: of the server).
        /// Without it the token writes at most. Either lasts 90 days.
        #[arg(long, requires = "user")]
        admin: bool,
        /// Exchange the CI's OIDC token (GitHub Actions', or the one in
        /// $PKGPOD_OIDC_TOKEN) for a short-lived token.
        #[arg(long, conflicts_with_all = ["user", "password_stdin", "admin"])]
        oidc: bool,
        /// The audience to ask the CI's token for, as the trust rule
        /// says (default: the server's address, as --url gives it).
        #[arg(long, requires = "oidc")]
        audience: Option<String>,
        /// The trust rule to use when several match.
        #[arg(long, requires = "oidc")]
        rule: Option<String>,
        // Lane c (P10b): a login token that may destroy.
        /// With --admin: a token that may also do what cannot be undone
        /// (delete a repository or a file's version, keep fewer
        /// versions), as you may; it lasts 1 day.
        // Lane s (P10c): with --admin, as only an admin's token does it.
        #[arg(long, requires = "admin")]
        destroy: bool,
        // Lane c (P10b): a device's login.
        /// Log in by a code that you (or someone) approve in the
        /// console, signed in there (its /device page): for a host with
        /// no browser, without typing a password on it. The token writes
        /// and lasts 90 days. The server's device_login is to be on.
        #[arg(long, conflicts_with_all = ["oidc", "user", "password_stdin", "admin", "destroy"])]
        device: bool,
    },
    /// Server version and who you are; with a repository, its state.
    Status {
        repo: Option<String>,
        /// A package's latest version and downloads too.
        #[arg(long)]
        package: Option<String>,
    },
    /// Repositories.
    #[command(subcommand)]
    Repo(cmd::RepoCmd),
    /// Upload files into a repository.
    Upload {
        repo: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Upload parameters (deb: dists=a,b component=main replace=true;
        /// path=README.md puts a file beside dists/ instead; files:
        /// path=dir/name, the file's own name its download name
        /// where it differs, or name=...; content_type=...,
        /// cache_control=..., `meta.<key>=...` served with it).
        #[arg(long = "set", short = 's', value_name = "KEY=VALUE")]
        params: Vec<String>,
        /// files: store only where nothing is at the path yet
        /// (If-None-Match: *); otherwise refused, exit code 3.
        #[arg(long)]
        if_absent: bool,
        /// files: store only where the file at the path has this sha256
        /// (If-Match), replacing it; otherwise refused, exit code 3.
        #[arg(long, value_name = "SHA256")]
        if_match: Option<String>,
        // Lane c (P11b).
        /// Upload nothing: say what each file is read as, and whether it
        /// would go in or why not (exit 0 where all would, else the
        /// refusal's exit code); no hook is called.
        #[arg(long)]
        dry_run: bool,
    },
    /// Run an operation of the repository's format (deb: dist-set,
    /// dist-remove, remove, copy, move, file-remove; `pkgpod repo
    /// formats` lists them all); shows the plan first.
    Op {
        repo: String,
        op: String,
        /// Parameters (lists comma-separated).
        params: Vec<String>,
        #[command(flatten)]
        yes: cmd::PlanYes,
    },
    /// List a directory of a repository.
    Ls {
        repo: String,
        #[arg(default_value = "")]
        path: String,
        /// A version number or label.
        #[arg(long, short)]
        version: Option<String>,
        /// The tree clients are served (deb: dists/ and pool/).
        #[arg(long)]
        served: bool,
    },
    /// Versions of a repository.
    Versions {
        repo: String,
        /// As a graph: each version on the one it was made from (a
        /// hotfix beside the current line), with where it came from,
        /// step by step across repositories (promotes, rollbacks,
        /// hotfixes, imports).
        #[arg(long)]
        graph: bool,
    },
    /// The versions a files repository keeps of a file (where a
    /// file_history rule matches its path): list them, delete one.
    #[command(subcommand)]
    History(cmd::HistoryCmd),
    /// What changed between two versions (to: the current one).
    Diff {
        repo: String,
        from: String,
        to: Option<String>,
        /// By package: for each package (and dist, component and
        /// architecture), the versions one has and the other has not.
        #[arg(long)]
        packages: bool,
    },
    /// Labels: names of versions (set, list, delete, protect, unprotect).
    #[command(subcommand)]
    Label(cmd::LabelCmd),
    /// Make a new version with the state of an old one.
    Rollback {
        repo: String,
        version: String,
        #[command(flatten)]
        yes: cmd::PlanYes,
    },
    /// Copy paths of one repository into another of the same format; from
    /// a deb mirror, packages (name or name=version) of one of its dists.
    Promote {
        from: String,
        to: String,
        /// Paths; with --dist (from a mirror), packages.
        #[arg(required = true)]
        paths: Vec<String>,
        /// The source's version: a number or label (default: the current
        /// one); not with --dist.
        #[arg(long, short)]
        version: Option<String>,
        /// From a mirror: its dist.
        #[arg(long)]
        dist: Option<String>,
        /// From a mirror: only these components.
        #[arg(long, value_delimiter = ',')]
        components: Vec<String>,
        /// From a mirror: only these architectures.
        #[arg(long, value_delimiter = ',')]
        architectures: Vec<String>,
        /// The target's dist (default: the mirror's).
        #[arg(long)]
        into: Option<String>,
        /// The target's component (default: the package's).
        #[arg(long)]
        component: Option<String>,
        /// Replace package files of the same name with other content.
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        yes: cmd::PlanYes,
    },
    /// Remove paths from a repository.
    Rm {
        repo: String,
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        yes: cmd::PlanYes,
    },
    /// Search packages by name.
    Search {
        query: String,
        /// Only in this repository.
        #[arg(long, short)]
        repo: Option<String>,
        /// At most this many (the server's default: 200).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Apply a plan shown earlier.
    Apply { plan: String },
    /// Users.
    #[command(subcommand)]
    User(cmd::UserCmd),
    /// Teams.
    #[command(subcommand)]
    Team(cmd::TeamCmd),
    /// Rights on repositories.
    #[command(subcommand)]
    Grant(cmd::GrantCmd),
    /// API tokens.
    #[command(subcommand)]
    Token(cmd::TokenCmd),
    // Lane c (P10b): who reaches what.
    /// Who and what reaches the repositories: the access review.
    #[command(subcommand)]
    Access(cmd::AccessCmd),
    /// Trusted publishing: which CI jobs (by their OIDC token's claims)
    /// get a short-lived token of which user (server admins).
    #[command(subcommand)]
    Trust(cmd::TrustCmd),
    /// Mirror schedules: each mirror's, when it runs next, and the syncs
    /// of the next day.
    #[command(subcommand)]
    Schedule(cmd::ScheduleCmd),
    /// Host pages: what a host's root shows (its repositories, with a
    /// title and Markdown above and below them; server admins).
    #[command(subcommand)]
    Host(cmd::HostCmd),
    /// Outgoing webhooks: new versions, labels, jobs and proxies'
    /// failing upstreams sent to other services (server admins).
    #[command(subcommand)]
    Webhook(cmd::WebhookCmd),
    /// Hooks: checks a repository runs on uploads before publishing
    /// (its setting hooks_before; server admins).
    #[command(subcommand)]
    Hook(cmd::HookCmd),
    /// Uploads held for review by a repository's checks: list them,
    /// show one, release or reject it (repository admins).
    ///
    /// `pkgpod held list REPO`, `pkgpod held show REPO ID`,
    /// `pkgpod held release REPO ID`, `pkgpod held reject REPO ID [--reason T]`
    Held(cmd::HeldArgs),
    /// Serving listeners.
    #[command(subcommand)]
    Listener(cmd::ListenerCmd),
    /// Signing keys.
    #[command(subcommand)]
    Key(cmd::KeyCmd),
    /// Storages.
    #[command(subcommand)]
    Storage(cmd::StorageCmd),
    /// Start a sync of a mirror.
    Sync {
        repo: String,
        /// Wait for it and print its log.
        #[arg(long, short)]
        wait: bool,
    },
    /// Import into a hosted repository, as one version: an apt archive
    /// (deb), a tree (files) or images (oci).
    Import {
        repo: String,
        /// deb: the archive root (http(s)://host/debian/); files: the
        /// directory (rsync://, http(s):// listings). Both: a directory
        /// on the server (/srv/apt/), read where it is; server admins only.
        source: String,
        /// deb: the dists to import.
        #[arg(long, value_delimiter = ',')]
        dists: Vec<String>,
        /// files: where the tree goes; oci: put before the image names;
        /// default: the top.
        #[arg(long)]
        path: Option<String>,
        /// files: paths left out (rsync-like patterns).
        #[arg(long = "exclude", value_delimiter = ',')]
        excludes: Vec<String>,
        /// oci: images of the registry SOURCE (https://host, docker.io):
        /// `name[:tag]` or `name@sha256:...`
        #[arg(long = "image", value_delimiter = ',')]
        images: Vec<String>,
        /// oci: only these platforms (linux/amd64, linux/arm64/v8).
        #[arg(long = "platform", value_delimiter = ',')]
        platforms: Vec<String>,
        /// oci: a user for the source registry; the password is read
        /// from standard input.
        #[arg(long)]
        username: Option<String>,
        /// deb: only these components.
        #[arg(long, value_delimiter = ',')]
        components: Vec<String>,
        /// deb: only these architectures.
        #[arg(long, value_delimiter = ',')]
        architectures: Vec<String>,
        /// The upstream's public key (armored file) to check signatures.
        #[arg(long)]
        keyring: Option<PathBuf>,
        /// Replace package files of the same name with other content.
        #[arg(long)]
        replace: bool,
        /// Leave out the source packages the upstream lists.
        #[arg(long)]
        no_sources: bool,
        /// Wait for it and print its log.
        #[arg(long, short)]
        wait: bool,
    },
    /// Jobs: list them, show one with its log, cancel one; and the
    /// server's own log.
    #[command(subcommand)]
    Job(cmd::JobCmd),
    /// What a repository's cleanup rules remove now (a plan; -y
    /// applies); without one, the daily cleanup of every repository, now
    /// (server admin).
    Cleanup {
        repo: Option<String>,
        #[command(flatten)]
        yes: cmd::PlanYes,
    },
    /// A proxy's cache: list it (by path prefix), pin, unpin, evict or
    /// prefetch paths, or forget its cached lists (kept files stay).
    #[command(subcommand)]
    Cache(cmd::CacheCmd),
    /// Downloads of a repository, by day and by package.
    Downloads {
        repo: String,
        /// The last this many days, today included.
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// One package only.
        #[arg(long, default_value = "")]
        name: String,
    },
    /// A private repository's badge token (repository admins): it shows
    /// its badges at `/.well-known/pkgpod/badges/<repo>/<kind>.svg?token=`.
    #[command(subcommand)]
    Badge(cmd::BadgeCmd),
    /// The server's settings: show them, or change some (server admins).
    #[command(subcommand)]
    Settings(settings::SettingsCmd),
    /// What is wrong, each finding with the command that fixes it;
    /// nothing is fixed. From any host: the server reached (and its
    /// TLS), the CLI's and the server's versions, the token's expiry, the
    /// clocks' difference; to a server admin, the running server's own
    /// checks too (GET /api/v1/doctor). Exits 1 on a failure, 0 with
    /// warnings only. On the server's host, pkgpod admin doctor reads
    /// the data itself.
    Doctor(DoctorArgs),
    /// Collect garbage.
    Gc {
        /// Only count what would be removed.
        #[arg(long)]
        dry_run: bool,
        /// Keep what is younger than this.
        #[arg(long, default_value_t = 24)]
        grace_hours: u64,
    },
    /// Where and when a file (by its sha256) appeared: each path of the
    /// repositories you may read that held it, from which version, and
    /// the versions kept that hold it.
    Blob {
        /// 64 hex digits (sha256: before them taken too).
        sha256: String,
    },
    /// A hotfix on a label: a new version made on the version the label
    /// names, beside the current one (which stays, with the rolling
    /// labels), labelled anew; shows the plan first. Its files are
    /// uploaded, or with --from paths of a hosted repository's version.
    ///
    /// pkgpod hotfix ppa --on prod --as prod-fix1 hello_1.0.1_amd64.deb
    Hotfix {
        repo: String,
        /// The label whose version it is made on.
        #[arg(long)]
        on: String,
        /// The label the new version gets (pinned).
        #[arg(long = "as", value_name = "LABEL")]
        label: String,
        /// Files to upload; with --from, paths of that repository.
        #[arg(required = true)]
        items: Vec<String>,
        /// Take these paths of a hosted repository of the same format
        /// instead of uploading files.
        #[arg(long)]
        from: Option<String>,
        /// --from's version: a number or label (default: its current one).
        #[arg(long, short, requires = "from")]
        version: Option<String>,
        /// deb: also pull the packages that meet the dependencies it
        /// leaves unmet, from --from's version (else the current one).
        #[arg(long)]
        with_deps: bool,
        /// A note kept with the new label.
        #[arg(long, default_value = "")]
        note: String,
        /// Upload parameters, as upload takes them (deb: dists=,
        /// component=).
        #[arg(
            long = "set",
            short = 's',
            value_name = "KEY=VALUE",
            conflicts_with = "from"
        )]
        params: Vec<String>,
        #[command(flatten)]
        yes: cmd::PlanYes,
    },
    /// A version of a repository as one tar, to serve elsewhere with any
    /// web server (offline): its served tree as its snapshot address
    /// serves it (deb: the dists' Release files signed by the key as it
    /// is now, without Valid-Until, and key.asc), toc.json first (each
    /// file's path, size and sha256). Unpack it where the web server
    /// serves from. Read on the repository is needed.
    ///
    /// pkgpod export ppa@prod -o ppa-prod.tar
    Export {
        /// REPO, REPO@LABEL or REPO@N (a version number; or a time,
        /// REPO@20261101T000000Z); REPO alone: the current version.
        repo: String,
        /// The file written (whole or not at all; - for standard
        /// output).
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Check a repository's signed state, the version each label names
    /// and the current one under a serial that grows with each change:
    /// its signature against a key you trust, that it is the
    /// repository's, that it has not expired (a state is valid a day),
    /// and with --serial that it is not older than one seen before.
    /// Prints what it says; exits 1 where it does not check.
    ///
    /// pkgpod verify-state ppa --key ppa.asc --serial 1764835200
    VerifyState {
        repo: String,
        /// The armored public key(s) to check its signature with: the
        /// repository's key.asc, or what pkgpod key public printed, as
        /// kept before (- for standard input).
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// The serial of a state seen before: an older one is refused.
        #[arg(long, value_name = "N")]
        serial: Option<i64>,
        /// Check this document, as a serving listener gave it
        /// (`/.well-known/pkgpod/state/<repo>`; `-` for standard input),
        /// instead of asking the server's API.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Which packages hold a file, as apt-file search answers, in the deb
    /// repositories you may read: hosted ones by the files read from
    /// their packages as they were uploaded, mirrors by their Contents
    /// files. At most 200, in 20 seconds (a large mirror takes some).
    ///
    /// pkgpod contents usr/bin/hello
    /// pkgpod contents 'libhello.so*' --repo ppa
    Contents {
        /// A file's path, or a glob (* any characters); without a /, a
        /// file of that name in any directory.
        path: String,
        /// Only in this repository.
        #[arg(long, short)]
        repo: Option<String>,
        /// Only in this dist.
        #[arg(long)]
        dist: Option<String>,
        /// Only of this architecture.
        #[arg(long)]
        arch: Option<String>,
    },
    // Lane s (P9b): states, redactions, names.
    /// Package versions' states in a hosted repository or a proxy
    /// (repository admins): hidden, quarantined or available.
    #[command(subcommand)]
    State(cmd::StateCmd),
    /// Redacted files of a hosted repository or a proxy (repository
    /// admins): every address of the repository answers one 410 Gone,
    /// with why; its admins can still fetch it.
    #[command(subcommand)]
    Redaction(cmd::RedactionCmd),
    /// Package names of a hosted repository.
    #[command(subcommand)]
    Name(NameCmd),
    // Lane x (P9c): explain.
    /// Why a repository does not serve a package's versions, or serves
    /// them in part: for each version (or the one asked) its state,
    /// a proxy's cooldown, its redacted files, the held changes that
    /// would add it; a name a proxy refuses, claims and publish_rules;
    /// through a group, the member that answers and its reasons. Who
    /// and when only to the repository's admins.
    ///
    /// pkgpod explain npm-proxy left-pad@1.3.0
    Explain {
        repo: String,
        /// The package, NAME or NAME@VERSION (the last @ splits them).
        package: String,
    },
    // Lane x (P9c): share links.
    /// Share one file of a repository (its writers): a link whoever has
    /// it downloads the file by, without logging in, until it expires
    /// and at most --uses times; list and delete the repository's links.
    ///
    /// pkgpod share create docs manual/install.pdf --expires 2d --uses 5
    #[command(subcommand)]
    Share(ShareCmd),
    // Lane b (P10b): sign-in integrations.
    /// Sign-in integrations (server admins): outside providers people
    /// sign in at from the console's login page (Google, GitHub, Gitea
    /// and Forgejo, any OpenID provider), LDAP directories that check
    /// passwords, and the teams their groups put people in.
    ///
    /// pkgpod signin create corp --kind gitea --client-id pkgpod --issuer https://git.example.org
    #[command(subcommand)]
    Signin(cmd::signin::SigninCmd),
    // Lane c (P11b): the credential in use, completion, the audit log.
    /// Who the credential in use stands for: its user (or the
    /// repository or trust rule), the token's id, kind and role, the
    /// repositories it is limited to, when it ends, whether it may
    /// destroy; the server, and where the credential came from
    /// (--token, PKGPOD_TOKEN, the saved login).
    Whoami,
    /// Log out: delete the token in use on the server and forget the
    /// saved one (a token the server knows no more is forgotten too).
    /// A token given in PKGPOD_TOKEN or with --token is deleted on the
    /// server alone.
    Logout,
    /// Print the completion script of a shell (bash, zsh or fish).
    ///
    /// pkgpod completion bash > ~/.local/share/bash-completion/completions/pkgpod
    Completion {
        /// bash, zsh or fish.
        #[arg(value_parser = cmd::completion::SHELLS)]
        shell: String,
    },
    /// The audit log, newest first: the server's (server admins, with
    /// each row's client address), or with --repo a repository's (its
    /// admins), a page at a time.
    ///
    /// pkgpod audit --who alice --since 2026-12-01
    /// pkgpod audit --repo ppa --kind repo --limit 20
    Audit(cmd::audit::AuditArgs),
    /// Docker's credential helper and cargo's credential provider, and
    /// setting either up to ask pkgpod for this server's credentials
    /// (no OS keyring: the token pkgpod has).
    ///
    /// pkgpod credential install docker
    #[command(subcommand)]
    Credential(cmd::credential::CredentialCmd),
}

/// `pkgpod share create|list|delete`.
#[derive(Subcommand)]
pub(crate) enum ShareCmd {
    /// Make a link to a file: its address is printed once. The file is
    /// a path of the current version as `pkgpod ls --served` shows it,
    /// read when the link is used, or @N/PATH of version N; or the path
    /// clients download it at where that differs (npm's
    /// NAME/-/NAME-VERSION.tgz).
    ///
    /// pkgpod share create docs manual/install.pdf --expires 2d --uses 5
    Create {
        repo: String,
        /// The file: a path of the current version, or @N/PATH.
        path: String,
        /// How long it works: an hour to 30 days, as 90m, 12h, 7d (a
        /// number alone: days).
        #[arg(long, default_value = "7d", value_parser = crate::cmd::duration)]
        expires: i64,
        /// Downloads it answers at most (default: not counted).
        #[arg(long)]
        uses: Option<i64>,
        /// What it is for, kept with it.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// A repository's share links (its writers), none's address.
    List { repo: String },
    /// Delete a share link, by its id (pkgpod share list): it stops
    /// working.
    Delete {
        repo: String,
        id: i64,
        #[command(flatten)]
        yes: cmd::Yes,
    },
}

/// `pkgpod name`.
#[derive(Subcommand)]
pub(crate) enum NameCmd {
    /// Claim a package name for a hosted repository (repository
    /// admins): its first upload is let through though a proxy of its
    /// format fetched the name upstream first (protect_names), and those
    /// proxies fetch it no more.
    ///
    /// pkgpod name claim js acme-tool
    Claim { repo: String, name: String },
    /// Release a package name of a hosted repository (repository
    /// admins) once no version it keeps (by retention or a label) has
    /// it: proxies of its format fetch the name again.
    ///
    /// pkgpod name release js acme-tool
    Release { repo: String, name: String },
}

#[derive(Args)]
pub(crate) struct DoctorArgs {
    /// Exit 1 on warnings too.
    #[arg(long)]
    strict: bool,
}

#[cfg(feature = "server")]
#[derive(Subcommand)]
enum AdminCmd {
    /// Set a user's password (creating the user as an admin if missing)
    /// and lift its login locks. Its console sessions end, and its
    /// tokens are deleted unless --keep-tokens. Audited, its actor
    /// `host`.
    ResetPassword {
        user: String,
        /// Read the password from stdin.
        #[arg(long)]
        password_stdin: bool,
        /// Keep the user's tokens.
        #[arg(long)]
        keep_tokens: bool,
    },
    /// Lift a user's login locks (from every address) and clear its
    /// counts of failed logins: more than ten wrong passwords in a row
    /// lock its password logins for 15 minutes. Audited, its actor
    /// `host`.
    Unlock { user: String },
    /// Turn off a user's two-step sign-in (its authenticator app,
    /// security keys and recovery codes), whatever the server's
    /// `two_factor` says: for one who lost them, a server admin's
    /// included. Audited, its actor `host`.
    #[command(name = "reset-2fa")]
    Reset2fa { user: String },
    /// Make a token for a user there is, the server running or not, for
    /// an operator who has the host but not the user's password (after
    /// an import): printed once on stdout, made as the API makes the
    /// user's own, its audit row's actor `host`. It writes at most; with
    /// --admin, of a server admin only, it is of role admin; with
    /// --destroy too, it may do what cannot be undone, for a day.
    ///
    /// sudo -u pkgpod pkgpod admin token --user admin --admin --expires 1d
    Token {
        /// The user it acts for.
        #[arg(long)]
        user: String,
        /// Of role admin (a server admin's only): without --repos it
        /// acts as a server admin.
        #[arg(long)]
        admin: bool,
        /// Only for these repositories, each whole or as REPO:PREFIX/
        /// (it reads REPO and writes it, a files repository, only under
        /// its prefixes).
        #[arg(long, value_delimiter = ',')]
        repos: Vec<String>,
        /// How long it works, in whole days: 30d (a number alone: days),
        /// 1 to 36500 days (default: never; a day with --destroy).
        #[arg(long, value_name = "DURATION", value_parser = crate::cmd::whole_days)]
        expires: Option<i64>,
        /// Its name in the token list.
        #[arg(long, default_value = "host")]
        name: String,
        /// With --admin: it may also do what cannot be undone (delete a
        /// repository, a user, versions for good), as its user may, in
        /// the --repos alone where they are named. It lasts a day unless
        /// --expires says otherwise.
        #[arg(long)]
        destroy: bool,
    },
    /// Back up the data into an empty directory: the database, the
    /// signing keys, the content stores (hard links on the same
    /// filesystem), with --mirrors the mirrors' trees. Safe while the
    /// server runs; refused while a storage is offline (its disk not
    /// mounted).
    Backup {
        to: PathBuf,
        /// The mirrors' received trees too.
        #[arg(long)]
        mirrors: bool,
    },
    /// Restore a backup into the configured data directory, which must
    /// be empty (the server not running on it).
    Restore { from: PathBuf },
    /// Write a portable dump of the data into an empty directory: what
    /// a pkgpod with another database schema can import (a backup only
    /// restores into the same schema). Users, rights, pages, settings,
    /// keys, each repository's settings and current tree, proxies'
    /// caches; not sessions, jobs, older versions. Safe while the server
    /// runs; exits 1 if blobs it names are missing (still written).
    /// Refused while a storage is offline (its disk not mounted).
    Export {
        /// A new or empty directory (mode 0700).
        to: PathBuf,
        /// The blobs named: none (the default: the import takes them from
        /// this server's stores, which it is given with --blobs-from),
        /// link (hard links, same filesystem only) or copy.
        #[arg(long, default_value = "none", value_parser = ["none", "link", "copy"])]
        blobs: String,
        /// API tokens (their hashes) too.
        #[arg(long)]
        tokens: bool,
        /// The secrets the server keeps sealed too, unsealed: users'
        /// authenticator seeds, sign-in integrations' secrets, proxies'
        /// upstream secrets (the import seals them with its own key).
        /// Without it they are left out: authenticator apps are turned
        /// on again, the others set again.
        #[arg(long)]
        secrets: bool,
        /// Download counts too.
        #[arg(long)]
        downloads: bool,
        /// The audit log too (kept with the dump, not imported).
        #[arg(long)]
        audit: bool,
        /// Leave out protected labels on versions before the current
        /// one, which a dump does not hold; without it they stop the
        /// export.
        #[arg(long)]
        drop_protected_labels: bool,
    },
    /// Take a dump (from admin export) into a new data directory: the
    /// configured one, with no database yet, the server not running on
    /// it. Repositories are taken in whole or not at all, then the API
    /// tokens the dump has (export --tokens); trust rules, and API
    /// tokens otherwise, are made again (it prints what to make). Exits
    /// 1 if a repository could not be taken in or the check after it
    /// finds problems.
    Import {
        /// The dump's directory.
        from: PathBuf,
        /// A store directory (a storage's store/) to take blobs from that
        /// the dump does not hold (hard links where they can be); may be
        /// given more than once. A dump made with --blobs none (export's
        /// default) holds no blobs: name the old server's stores here
        /// (<old data directory>/storages/main/store, and others').
        #[arg(long = "blobs-from", value_name = "DIR")]
        blobs_from: Vec<PathBuf>,
        /// A storage somewhere else than the dump says (the storage main
        /// is always the new data directory's).
        #[arg(long = "storage", value_name = "NAME=PATH")]
        storages: Vec<String>,
        /// Keep the new data directory's listener rather than the dump's.
        #[arg(long)]
        keep_listeners: bool,
    },
    /// Check that every version can be read whole and every blob it or
    /// a proxy's cache names is in the store with its size (with
    /// --deep, with its sha256), and that the audit log's hash chain
    /// holds (its first row changed, or after one removed); a blob
    /// damaged or missing is named with the versions (their labels) and
    /// caches it affects. A storage offline (its disk not mounted) is
    /// skipped and named. Exits 1 on problems. Safe while the server
    /// runs.
    Check {
        /// Each blob's sha256 too (reads them all, but those only
        /// versioned mirrors' versions name: their size alone).
        #[arg(long)]
        deep: bool,
        /// Only with --deep: the sha256 of the blobs only versioned
        /// mirrors' versions name too (a large archive's every file).
        #[arg(long, requires = "deep")]
        mirrors: bool,
    },
    /// What is wrong, each finding with the command that fixes it;
    /// nothing is fixed. The server stopped or running: the
    /// configuration file, the data directory (owner, modes), the
    /// database (it opens, its schema is this build's, quick_check), the
    /// storages' marks, the disks, the signing keys and their expiry,
    /// the TLS files, the listeners' addresses (tried while the server
    /// is stopped), the limit of open files, the admin-password file,
    /// the kernel's clock, the last collections and checks, the
    /// settings. Run as the data directory's owner. Exits 1 on a
    /// failure, 0 with warnings only.
    Doctor(DoctorArgs),
}

fn main() -> ExitCode {
    // Lane c (P11b): run as docker-credential-pkgpod, docker's helper.
    let cli = Cli::parse_from(cmd::credential::argv());
    term::set_no_input(cli.no_input);
    #[cfg(feature = "server")]
    let serving = matches!(cli.cmd, Cmd::Serve(_));
    #[cfg(not(feature = "server"))]
    let serving = false;
    if !serving {
        quiet_when_output_is_cut();
    }
    #[cfg(feature = "server")]
    if matches!(cli.cmd, Cmd::Serve(_) | Cmd::Admin { .. }) {
        // The database, keys and stores are the server's and its group's.
        // SAFETY: plain libc call before any thread starts.
        unsafe {
            libc::umask(0o027);
        }
    }
    let r = match cli.cmd {
        #[cfg(feature = "server")]
        Cmd::Serve(a) => serve(&a),
        // Before the configuration is read and the data opened: what
        // does not read is a finding, and nothing is made.
        #[cfg(feature = "server")]
        Cmd::Admin {
            server,
            cmd: AdminCmd::Doctor(d),
        } => doctor::admin(&server.config, cli.json, cli.quiet, d.strict),
        #[cfg(feature = "server")]
        Cmd::Admin { server, cmd } => admin(&server, cmd, Out::new(cli.json, cli.quiet)),
        cmd => cmd::run(cli.url, cli.token, cli.json, cli.quiet, cmd),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pkgpod: {}", e.message);
            ExitCode::from(e.code)
        }
    }
}

/// Output piped into `head`: end quietly when the reader goes away.
/// (Not by SIGPIPE's default action: that ends the process on any
/// closed pipe or socket without a word, a server on a client that gave
/// up on a download, the CLI on an upload the server refused.)
fn quiet_when_output_is_cut() {
    let next = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let p = info.payload();
        let msg = p
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| p.downcast_ref::<&str>().copied())
            .unwrap_or("");
        if msg.starts_with("failed printing to stdout") && msg.contains("Broken pipe") {
            std::process::exit(0);
        }
        next(info);
    }));
}

#[cfg(feature = "server")]
fn load(a: &ServerArgs) -> Result<pkgpod_server::config::Config, client::CliError> {
    pkgpod_server::config::Config::load(&a.config).map_err(client::CliError::usage)
}

#[cfg(feature = "server")]
fn serve(a: &ServerArgs) -> Result<(), client::CliError> {
    let cfg = load(a)?;
    // To stdout (the journal), and the recent events kept for the
    // console's Logs page. Colours only on a terminal (not in a file or
    // the journal), and no time of our own where the journal stamps
    // each line.
    use std::io::IsTerminal;
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let ansi = std::io::stdout().is_terminal();
    let journal = stdout_is_journal();
    let out = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(ansi);
    let out = if journal {
        out.without_time().boxed()
    } else {
        out.boxed()
    };
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_env("PKGPOD_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cfg.log)),
        )
        .with(out)
        .with(pkgpod_server::ops::logs::layer())
        .init();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| client::CliError::other(e.to_string()))?;
    let r = rt.block_on(async {
        let app =
            pkgpod_server::App::open(cfg).map_err(|e| client::CliError::other(e.to_string()))?;
        pkgpod_server::run(app)
            .await
            .map_err(client::CliError::other)
    });
    // Blocking work still running (a GC pass, a long upload's ingest)
    // does not hold the exit up once the requests have been answered.
    rt.shutdown_timeout(std::time::Duration::from_secs(5));
    r
}

/// Whether stdout is the journal: the stream systemd names in
/// JOURNAL_STREAM (`"<dev>:<ino>"`). The variable alone is not enough:
/// whatever a service starts inherits it, a shell in a terminal too.
#[cfg(feature = "server")]
fn stdout_is_journal() -> bool {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let Some(j) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    let m = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata());
    m.is_ok_and(|m| j.to_str() == Some(&format!("{}:{}", m.dev(), m.ino())))
}

/// What an offline command prints: lines for a person, the JSON of
/// the outcome with --json, nothing but warnings (on stderr) with -q.
#[cfg(feature = "server")]
#[derive(Clone, Copy)]
struct Out {
    json: bool,
    quiet: bool,
}

#[cfg(feature = "server")]
impl Out {
    fn new(json: bool, quiet: bool) -> Self {
        Self { json, quiet }
    }

    /// A line for a person.
    fn line(self, t: impl std::fmt::Display) {
        if !self.json && !self.quiet {
            println!("{t}");
        }
    }

    /// A warning or a problem: on stderr when stdout is JSON or quiet.
    fn note(self, t: impl std::fmt::Display) {
        match self.json || self.quiet {
            true => eprintln!("{t}"),
            false => println!("{t}"),
        }
    }

    /// The outcome, with --json.
    fn json(self, v: serde_json::Value) {
        if self.json {
            println!("{}", serde_json::to_string_pretty(&v).expect("json"));
        }
    }
}

#[cfg(feature = "server")]
fn admin(a: &ServerArgs, cmd: AdminCmd, out: Out) -> Result<(), client::CliError> {
    use serde_json::json;
    let cfg = load(a)?;
    let err = |e: pkgpod_server::Error| client::CliError::other(e.to_string());
    let show = |rep: &pkgpod_server::jobs::backup::Report, done: &str, to: &std::path::Path| {
        out.line(format!(
            "{} file(s) ({} linked, {} bytes copied)",
            rep.files, rep.linked, rep.bytes
        ));
        for w in &rep.warnings {
            out.note(format!("warning: {w}"));
        }
        out.line(format!("{done} {}", to.display()));
        out.json(json!({
            "into": to, "files": rep.files, "linked": rep.linked,
            "bytes": rep.bytes, "warnings": rep.warnings,
        }));
    };
    if let AdminCmd::Restore { from } = &cmd {
        // Before the server's data is opened, which would make it.
        let rep = pkgpod_server::jobs::backup::restore(from, &cfg.data_dir, &mut |m| out.line(m))
            .map_err(err)?;
        show(&rep, "restored into", &cfg.data_dir);
        return Ok(());
    }
    if let AdminCmd::Import {
        from,
        blobs_from,
        storages,
        keep_listeners,
    } = &cmd
    {
        return import(cfg, from, blobs_from, storages, *keep_listeners, out);
    }
    if matches!(cmd, AdminCmd::Export { .. } | AdminCmd::Token { .. }) && !cfg.db_path().is_file() {
        // Opening would make a new, empty data directory to export, or
        // with no user to make a token for.
        return Err(client::CliError::other(format!(
            "no pkgpod data in {}",
            cfg.data_dir.display()
        )));
    }
    let app = pkgpod_server::App::open(cfg).map_err(err)?;
    if matches!(
        cmd,
        AdminCmd::Check { .. } | AdminCmd::Export { .. } | AdminCmd::Backup { .. }
    ) {
        // The storages' marks first, as the server reads them as it
        // starts: an empty mount point is a storage offline, not every
        // blob of it missing (and no backup or dump is made of it).
        app.engine
            .check_storages()
            .map_err(|e| client::CliError::other(format!("reading the storages' marks: {e}")))?;
    }
    match cmd {
        AdminCmd::ResetPassword {
            user,
            password_stdin,
            keep_tokens,
        } => {
            let pw = if password_stdin {
                term::read_stdin_line()
                    .map_err(|e| client::CliError::other(format!("reading the password: {e}")))?
            } else {
                term::secret(
                    &format!("New password for {user}: "),
                    "--password-stdin",
                    "password",
                )?
            };
            if app.auth.user(&user).is_ok() {
                let n = app
                    .auth
                    .set_password(&user, &pw, !keep_tokens)
                    .map_err(err)?;
                let locks = app.auth.unlock(&user).map_err(err)?;
                let said = if keep_tokens {
                    "its tokens kept".to_string()
                } else {
                    format!("{n} token(s) of it deleted")
                };
                app.auth.audit(
                    "host",
                    "password",
                    &user,
                    &format!("reset on the server's machine; {said}; {locks} lock(s) lifted"),
                );
                out.line(format!(
                    "password of {user} changed; {said}; {locks} lock(s) lifted"
                ));
                out.json(json!({
                    "user": user, "created": false, "tokens_kept": keep_tokens,
                    "tokens_deleted": n, "locks_lifted": locks,
                }));
            } else {
                app.auth.create_user(&user, &pw, true).map_err(err)?;
                app.auth.audit(
                    "host",
                    "user create",
                    &user,
                    "admin, on the server's machine",
                );
                out.line(format!("admin {user} created"));
                out.json(json!({"user": user, "created": true, "admin": true}));
            }
        }
        AdminCmd::Reset2fa { user } => {
            let u = app.auth.user(&user).map_err(err)?;
            let said = app.auth.reset_two_step(u.id).map_err(err)?.said();
            app.auth.audit(
                "host",
                "two-step reset",
                &user,
                &format!("{said}; on the server's machine"),
            );
            out.line(format!("two-step sign-in of {user} turned off: {said}"));
            out.json(json!({"user": user, "two_step": false, "said": said}));
        }
        AdminCmd::Token {
            user,
            admin,
            repos,
            expires,
            name,
            destroy,
        } => {
            let (token, info) = app
                .host_token(&user, admin, repos, expires, &name, destroy)
                .map_err(err)?;
            // The token alone on stdout, for a file or a variable.
            let reach = match info.repos.join(",") {
                r if r.is_empty() => "every repository".to_string(),
                r => r,
            };
            let may = if info.destroy { ", may destroy" } else { "" };
            let ends = info
                .expires
                .and_then(|t| jiff::Timestamp::from_second(t).ok())
                .map(|t| {
                    let at = t.to_zoned_datetime(jiff::tz::TimeZone::system());
                    format!(", until {}", at.strftime("%Y-%m-%d %H:%M"))
                })
                .unwrap_or_default();
            if out.json {
                out.json(json!({
                    "token": token, "id": info.id, "name": info.name, "user": user,
                    "role": info.role.as_str(), "repos": info.repos,
                    "destroy": info.destroy, "expires": info.expires,
                }));
                return Ok(());
            }
            if !out.quiet {
                eprintln!(
                    "token {} ({}) of {user}, role {}{may}, for {reach}{ends}: shown once",
                    info.id,
                    info.name,
                    info.role.as_str()
                );
            }
            println!("{token}");
        }
        AdminCmd::Unlock { user } => {
            let n = app.auth.unlock(&user).map_err(err)?;
            app.auth.audit(
                "host",
                "login unlock",
                &user,
                &format!("{n} lock(s), on the server's machine"),
            );
            out.line(match n {
                0 => format!("{user} was not locked; its count of failed logins is cleared"),
                1 => format!("{user} unlocked (1 lock lifted)"),
                n => format!("{user} unlocked ({n} locks lifted)"),
            });
            out.json(json!({"user": user, "locks_lifted": n}));
        }
        AdminCmd::Backup { to, mirrors } => {
            let rep = pkgpod_server::jobs::backup::backup(&app, &to, mirrors, &mut |m| out.line(m))
                .map_err(err)?;
            show(&rep, "backed up into", &to);
        }
        AdminCmd::Restore { .. } | AdminCmd::Import { .. } | AdminCmd::Doctor(_) => {
            unreachable!("handled above")
        }
        AdminCmd::Export {
            to,
            blobs,
            tokens,
            secrets,
            downloads,
            audit,
            drop_protected_labels,
        } => {
            use pkgpod_server::jobs::dump;
            let opt = dump::ExportOptions {
                blobs: dump::Blobs::parse(&blobs).map_err(err)?,
                tokens,
                secrets,
                downloads,
                audit,
                drop_protected_labels,
            };
            let rep = dump::export(&app, &to, opt, &mut |m| out.line(m)).map_err(err)?;
            out.line(format!(
                "{} blob(s) named, {} bytes; {} linked, {} copied into the dump",
                rep.blobs, rep.bytes, rep.linked, rep.copied
            ));
            for w in &rep.warnings {
                out.note(format!("warning: {w}"));
            }
            for m in &rep.missing {
                out.note(format!(
                    "missing: {} {} {}: {}",
                    m.repo, m.path, m.sha256, m.problem
                ));
            }
            out.line(format!("exported into {}", to.display()));
            out.json(json!({
                "into": to, "blobs": rep.blobs, "bytes": rep.bytes, "linked": rep.linked,
                "copied": rep.copied, "warnings": rep.warnings,
                "missing": rep.missing.iter().map(|m| json!({
                    "repo": m.repo, "path": m.path, "sha256": m.sha256, "problem": m.problem,
                })).collect::<Vec<_>>(),
            }));
            if !rep.missing.is_empty() {
                return Err(client::CliError::other(format!(
                    "{} blob(s) the dump names are missing (listed in DUMP.json)",
                    rep.missing.len()
                )));
            }
        }
        AdminCmd::Check { deep, mirrors } => {
            let rep = app
                .engine
                .check_with_mirrors(deep, mirrors)
                .map_err(|e| client::CliError::other(e.to_string()))?;
            let audit = pkgpod_server::auth::audit::verify(&app.db).map_err(err)?;
            let hashed = match (deep, rep.by_size) {
                (false, _) => String::new(),
                (true, 0) => " (hashed)".into(),
                (true, n) => format!(
                    " (hashed; {n} of versioned mirrors by their size alone: --mirrors hashes them)"
                ),
            };
            out.line(format!(
                "{} repositories, {} versions, {} tree objects, {} blobs{hashed}; {} audit rows",
                rep.repos, rep.versions, rep.objects, rep.blobs, audit.rows
            ));
            // Skipped, not every file of it missing.
            for o in &rep.offline {
                out.note(format!("not checked: {}", o.said()));
            }
            for p in &rep.problems {
                out.note(format!("problem: {p}"));
            }
            if rep.more() > 0 {
                out.note(format!("... and {} more", rep.more()));
            }
            // What each blob damaged or missing affects: the versions,
            // with their labels, and the proxies' caches that name it.
            for b in &rep.bad {
                out.note(format!(
                    "blob {} on storage {} {}, named by:",
                    b.sha256,
                    b.storage,
                    b.damage.said()
                ));
                for u in &b.uses {
                    out.note(format!("  {}", u.said()));
                }
                if b.more > 0 {
                    out.note(format!("  ... and {} more versions", b.more));
                }
            }
            if rep.bad_total > rep.bad.len() {
                let more = rep.bad_total - rep.bad.len();
                out.note(format!("... and {more} more blobs damaged or missing"));
            }
            // The audit log's hash chain: its first row that does not
            // follow from the one before.
            if audit.broken.is_some() {
                out.note(format!("problem: {}", audit.said()));
            }
            let total = rep.total + usize::from(audit.broken.is_some());
            out.json(json!({
                "repositories": rep.repos, "versions": rep.versions, "objects": rep.objects,
                "blobs": rep.blobs, "audit_rows": audit.rows, "problems": total,
                "not_checked": rep.offline.iter().map(|o| o.said()).collect::<Vec<_>>(),
            }));
            if total > 0 {
                return Err(client::CliError::other(format!("{total} problem(s) found")));
            }
            out.line(match rep.offline.len() {
                0 => "ok".to_string(),
                n => format!("ok, but for {n} storage(s) offline, not checked"),
            });
        }
    }
    Ok(())
}

/// `admin import`: into a new data directory, held locked.
#[cfg(feature = "server")]
fn import(
    cfg: pkgpod_server::config::Config,
    from: &std::path::Path,
    blobs_from: &[PathBuf],
    storages: &[String],
    keep_listeners: bool,
    out: Out,
) -> Result<(), client::CliError> {
    use pkgpod_server::jobs::dump;
    if !from.join("DUMP.json").is_file() {
        return Err(client::CliError::usage(format!(
            "{}: not a whole dump (no DUMP.json)",
            from.display()
        )));
    }
    if let Some(b) = blobs_from.iter().find(|b| !b.is_dir()) {
        return Err(client::CliError::usage(format!(
            "--blobs-from {}: not a directory (a storage's store/)",
            b.display()
        )));
    }
    let mut opt = dump::ImportOptions {
        blobs_from: blobs_from.to_vec(),
        storages: Vec::new(),
        keep_listeners,
    };
    for s in storages {
        let Some((name, path)) = s.split_once('=') else {
            return Err(client::CliError::usage(format!("--storage {s}: NAME=PATH")));
        };
        opt.storages.push((name.to_string(), PathBuf::from(path)));
    }
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(&cfg.data_dir)
            .map_err(|e| client::CliError::other(format!("{}: {e}", cfg.data_dir.display())))?;
    }
    // Held to the end: no server starts on the data meanwhile.
    let _lock = pkgpod_server::lock_data_dir(&cfg.data_dir).map_err(client::CliError::usage)?;
    if cfg.db_path().exists() {
        return Err(client::CliError::usage(format!(
            "{} has a database already: an import goes into a new data directory",
            cfg.data_dir.display()
        )));
    }
    // From here on a failure leaves the data half made: a rerun refuses
    // it, so say so.
    let dir = cfg.data_dir.clone();
    let half = move |e: pkgpod_server::Error| {
        client::CliError::other(format!(
            "{e}\n{} is half made now: remove it before importing again",
            dir.display()
        ))
    };
    let app = pkgpod_server::App::open(cfg).map_err(&half)?;
    let rep = dump::import(&app, from, &opt, &mut |m| out.line(m)).map_err(&half)?;
    for r in &rep.repos {
        let mut line = format!("{} ({})", r.name, r.kind);
        if r.kind == "hosted" {
            line.push_str(&format!(
                ": {} entries; blobs {} there, {} linked, {} copied",
                r.entries, r.present, r.linked, r.copied
            ));
        }
        if r.kind == "proxy" {
            line.push_str(&format!(
                ": {} cache rows ({} left out)",
                r.cache_rows, r.cache_skipped
            ));
        }
        match r.same_root {
            Some(true) => line.push_str("; the tree exported"),
            Some(false) => line.push_str("; a tree other than the one exported"),
            None => {}
        }
        out.line(line);
    }
    for l in &rep.internal {
        out.note(format!("on an internal network, trusted as imported: {l}"));
    }
    for (n, why) in &rep.failed {
        out.note(format!("not taken in: {n}: {why}"));
    }
    for w in &rep.warnings {
        out.note(format!("warning: {w}"));
    }
    for p in &rep.problems {
        out.note(format!("problem: {p}"));
    }
    for m in &rep.remake {
        out.note(format!("to make again: {m}"));
    }
    // Taken over in place: offline as the server starts, until adopted.
    for o in &rep.offline {
        out.note(o.said());
    }
    out.json(serde_json::json!({
        "repositories": rep.repos.iter().map(|r| &r.name).collect::<Vec<_>>(),
        "not_taken_in": rep.failed.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        "problems": rep.problems.len(),
    }));
    if !rep.failed.is_empty() || !rep.problems.is_empty() {
        return Err(client::CliError::other(format!(
            "{} repositories not taken in, {} problem(s) found",
            rep.failed.len(),
            rep.problems.len()
        )));
    }
    out.line(format!("imported {} repositories", rep.repos.len()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// Every command and option says in its help what it is.
    #[test]
    fn help_describes_every_command_and_option() {
        Cli::command().debug_assert();
        fn walk(c: &clap::Command, at: &str, missing: &mut Vec<String>) {
            for a in c.get_arguments() {
                // clap's own --help and --version, by what they do: an
                // option of ours may be called version too.
                let own = matches!(
                    a.get_action(),
                    clap::ArgAction::Help
                        | clap::ArgAction::HelpShort
                        | clap::ArgAction::HelpLong
                        | clap::ArgAction::Version
                );
                if !a.is_positional() && a.get_help().is_none() && !own {
                    missing.push(format!("{at} --{}", a.get_id()));
                }
            }
            for sub in c.get_subcommands() {
                let at = format!("{at} {}", sub.get_name());
                if sub.get_about().is_none() {
                    missing.push(at.clone());
                }
                walk(sub, &at, missing);
            }
        }
        let mut missing = Vec::new();
        walk(&Cli::command(), "pkgpod", &mut missing);
        assert!(missing.is_empty(), "no help: {missing:#?}");
    }

    /// The server's commands are there when it is built in, and only
    /// then: the client alone (`--no-default-features`) has neither.
    #[test]
    fn server_commands_only_with_the_server() {
        let c = Cli::command();
        for name in ["serve", "admin"] {
            let there = c.find_subcommand(name).is_some();
            assert_eq!(there, cfg!(feature = "server"), "{name}");
        }
        assert!(c.find_subcommand("doctor").is_some());
        assert!(c.find_subcommand("settings").is_some());
    }

    /// `admin -c` before or after its subcommand.
    #[cfg(feature = "server")]
    #[test]
    fn admin_config_anywhere() {
        for args in [
            ["pkgpod", "admin", "-c", "/x.toml", "check"],
            ["pkgpod", "admin", "check", "-c", "/x.toml"],
        ] {
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Admin { server, .. } => {
                    assert_eq!(server.config, PathBuf::from("/x.toml"), "{args:?}")
                }
                _ => panic!("{args:?}"),
            }
        }
    }
}
