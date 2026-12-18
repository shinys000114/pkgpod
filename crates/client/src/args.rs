// SPDX-License-Identifier: AGPL-3.0-only

use crate::access_args::{Identity, Permissions};
use crate::distribution::{DistributionCommand, Key};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage local server profiles and isolated token environments.
    #[command(subcommand)]
    Profile(crate::profiles::Profile),
    /// Diagnose the active catalog, storage, tokens or published versions (admin).
    Doctor(crate::inspect::Doctor),
    /// Show the latest publication, token, sync and trash activity (admin).
    Events {
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        user: Option<String>,
    },
    /// Explain delegated token permissions.
    #[command(subcommand)]
    Auth(crate::delegation::Auth),
    /// Offline first steps, format requirements and examples. Try guide apt or guide formats.
    Guide { topic: Option<String> },
    /// Search active server settings and compare restart values. Requires server admin.
    #[command(subcommand)]
    Settings(crate::workflows::Settings),
    /// Find package files or upload a package as a new version.
    #[command(subcommand)]
    Package(crate::workflows::Package),
    /// Preview, apply and unlink external team memberships as an administrator.
    #[command(subcommand)]
    Directory(crate::directory::Command),
    /// Show this server's active and next-start settings as an administrator.
    Startup,
    /// Show the session or inspect a repository's current package files.
    Status {
        repo: Option<String>,
        /// Match an exact file path or filename in this repository.
        #[arg(long, requires = "repo", value_name = "PATH")]
        package: Option<String>,
    },
    /// Verify, export and retain the server's publication history.
    #[command(subcommand)]
    Audit(crate::audit::Command),
    /// Configure release checks or submit pinned evidence.
    #[command(subcommand)]
    Gate(crate::gates::Gate),
    #[command(flatten)]
    Releases(crate::releases::Releases),
    /// Connect an MCP client to this server. Read-only unless explicitly scoped.
    Mcp(crate::mcp::Mcp),
    #[command(flatten)]
    Identity(Identity),
    /// Preview and create sets of repositories, or browse built-in presets.
    #[command(subcommand)]
    Project(crate::projects::Project),
    /// Define, export and retire versioned repository templates.
    #[command(subcommand)]
    Template(crate::standards::Templates),
    /// Manage the server's public signing identities.
    #[command(subcommand)]
    Key(Key),
    /// Publish and inspect public repository snapshots.
    #[command(subcommand)]
    Distribution(DistributionCommand),
    /// Combine pinned repositories into a read-only group.
    #[command(subcommand)]
    Group(crate::group::GroupCommand),
    /// Manage mirrors and on-demand proxy repositories.
    #[command(subcommand)]
    Source(crate::source::SourceCommand),
    /// Schedule, review and inspect durable mirror or proxy refreshes.
    #[command(subcommand)]
    Queue(crate::queue::Queue),
    /// Manage branches and merge versions in a repository.
    #[command(subcommand)]
    Branch(crate::refs::Branch),
    /// Name repository versions with movable or fixed labels.
    #[command(subcommand)]
    Label(crate::refs::Label),
    /// Schedule and recover temporary repositories and branches.
    #[command(subcommand)]
    Expiry(crate::expiry::Timer),
    /// Preview and configure version or file history retention.
    #[command(subcommand)]
    Retention(crate::expiry::Retention),
    /// List and restore trashed repositories as an instance administrator.
    #[command(subcommand)]
    Trash(crate::trash::Trash),
    /// Create, configure, archive, trash, fork and merge repositories.
    #[command(subcommand)]
    Repo(Repo),
    /// Publish and retrieve repository files.
    #[command(subcommand)]
    File(File),
    /// Inspect or restore repository versions.
    #[command(subcommand)]
    Version(Version),
    /// Inspect or apply a saved rollback or administrative plan.
    #[command(subcommand)]
    Plan(Plan),
    /// Look up publications or browse repository jobs.
    #[command(subcommand, visible_alias = "job")]
    Operation(Operation),
    /// Test and manage operational alerts as an administrator.
    #[command(subcommand)]
    Alert(crate::alerts::Alert),
    /// Inspect and retry webhook deliveries as an administrator.
    #[command(subcommand)]
    Webhook(Webhook),
}

#[derive(Debug, Subcommand)]
pub enum Webhook {
    /// Read events by ascending sequence, starting after the supplied cursor.
    List {
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t=50, value_parser=clap::value_parser!(u32).range(1..=200))]
        limit: u32,
    },
    /// Inspect the original payload and all delivery attempts.
    Show { id: String },
    /// Queue a failed delivery again with the same ID and bytes.
    Retry {
        id: String,
        #[arg(long)]
        expected_attempt: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum Repo {
    #[command(flatten)]
    Permissions(Permissions),
    #[command(flatten)]
    Standards(crate::standards::Repository),
    /// Copy a pinned snapshot into a new editable repository without tracking upstream.
    Fork {
        source: String,
        /// Name of the new repository.
        #[arg(long)]
        to: String,
        #[arg(long, visible_alias = "repo-version")]
        version: u64,
    },
    /// Merge a pinned fork into its direct parent or preview the result.
    #[command(
        after_help = "Example: pkgpod repo merge builds --branch candidate --version 2 \
        --expected-version 7 --request-id merge-42 --dry-run\n\n\
        Resolve conflicting paths with --resolve 'bin/app=current' or --resolve 'bin/app=incoming'. \
        Review again with --dry-run, then omit it to apply."
    )]
    Merge(crate::merge::Merge),
    /// Move a hosted repository or fork to the trash as an instance administrator.
    Trash(crate::trash::Move),
    /// Show repository names and current versions.
    List,
}

#[derive(Debug, Args)]
pub struct Commit {
    /// Required current repository version (0 for a new repository).
    #[arg(long, visible_alias = "base")]
    pub expected_version: u64,
    /// Unique per repository. Reuse only to retry the same request.
    #[arg(long)]
    pub request_id: String,
}

#[derive(Debug, Args, serde::Serialize)]
pub struct Page {
    /// Start before this version or sequence (exclusive).
    #[arg(long)]
    pub before: Option<u64>,
    /// Maximum number of entries to return.
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct ReadPin {
    /// Resolve a branch or label to an exact version before reading.
    #[arg(long="ref",conflicts_with_all=["repo_version","bundle","channel"])]
    pub reference: Option<String>,
    /// Pin to an exact version. Defaults to the current version without a selector.
    #[arg(long, conflicts_with_all=["bundle", "channel"])]
    pub repo_version: Option<u64>,
    /// Use this repository's immutable version in a named release bundle.
    #[arg(long, conflicts_with = "channel")]
    pub bundle: Option<String>,
    /// Resolve a release channel once before reading the selected repository.
    #[arg(long)]
    pub channel: Option<String>,
    /// Pin a historical channel generation instead of its latest promotion.
    #[arg(long, requires = "channel")]
    pub generation: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum File {
    /// Manage upload-only links and review submissions.
    #[command(subcommand)]
    Request(crate::requests::Command),
    /// List the source archives in a Debian descriptor without connecting to a server.
    InspectDsc {
        local: PathBuf,
        /// Require an offline signature check with gpg and this exported binary public keyring.
        #[arg(long)]
        keyring: Option<PathBuf>,
    },
    #[command(flatten)]
    Sync(crate::sync::Command),
    #[command(flatten)]
    Exchange(crate::sync::exchange::Command),
    /// Turn dated files into versions of the undated path, oldest first.
    #[command(
        group(clap::ArgGroup::new("mode").args(["plan", "apply"]).required(true)),
        after_help = "Example: pkgpod file fold-dates builds --directory reports \
                      --expected-version 4 --request-id reports-1 --plan\n\n\
                      Review the proposed moves, then replace --plan with --apply. \
                      Each move creates a new repository version."
    )]
    FoldDates {
        name: String,
        /// Limit the operation to this directory and its descendants. Defaults to the entire repository.
        #[arg(long, value_name = "DIR", default_value = "")]
        directory: String,
        /// Preview moves and skipped targets without making changes.
        #[arg(long, visible_alias = "dry-run")]
        plan: bool,
        /// Commit the moves at the specified repository version.
        #[arg(long)]
        apply: bool,
        #[command(flatten)]
        commit: Commit,
    },
    /// Publish additions, replacements and deletions together as one version.
    #[command(
        group(clap::ArgGroup::new("changes").args(["put", "delete", "attributes"]).required(true).multiple(true)),
        after_help = "Example: pkgpod file publish builds --expected-version 0 --request-id build-1 \
                      --put bin/app=./app --put README=README.md"
    )]
    Publish {
        name: String,
        /// Update this branch instead of the repository default.
        #[arg(long)]
        branch: Option<String>,
        /// Validate and publish pkgpod.attributes.json in this version.
        #[arg(long, value_name = "JSON")]
        attributes: Option<PathBuf>,
        /// Upload .dsc files alone without automatically collecting listed source files.
        #[arg(long)]
        no_dsc: bool,
        /// Add or replace a file. A Debian .dsc also includes adjacent source files.
        #[arg(long, value_name = "PATH=LOCAL", value_parser = parse_put)]
        put: Vec<Upload>,
        /// Delete a repository file in this version. Repeat for more files.
        #[arg(long, value_name = "PATH")]
        delete: Vec<String>,
        #[command(flatten)]
        commit: Commit,
    },
    /// List the files and hashes in one repository version.
    List {
        name: String,
        /// Return up to this many visible paths. Omit for the full inventory.
        #[arg(long,value_parser=clap::value_parser!(u16).range(1..=1000))]
        limit: Option<u16>,
        /// Continue after the last path. Pin the original version with --repo-version.
        #[arg(long,requires_all=["limit","repo_version"])]
        after: Option<String>,
        /// Match a literal, case-sensitive path prefix.
        #[arg(long)]
        prefix: Option<String>,
        #[command(flatten)]
        pin: ReadPin,
    },
    /// Download to stdout or a new local file.
    Download {
        name: String,
        path: String,
        #[command(flatten)]
        pin: ReadPin,
        /// Single byte range, e.g. 0-99, 100- or -100.
        #[arg(long, allow_hyphen_values = true)]
        range: Option<String>,
        /// Require this trusted SHA-256 in addition to verifying the server's ETag.
        #[arg(long, conflicts_with = "range", value_name = "HEX")]
        sha256: Option<String>,
        /// Resume a full download from a digest-specific partial file and verify SHA-256.
        #[arg(long, requires = "output", conflicts_with = "range")]
        resume: bool,
        /// Write to a new file without overwriting. Required with --json.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Show changes to a path, including deletions.
    History {
        name: String,
        path: String,
        #[command(flatten)]
        page: Page,
    },
}

#[derive(Debug, Clone)]
pub struct Upload {
    pub path: String,
    pub local: PathBuf,
}

pub(crate) fn parse_put(value: &str) -> Result<Upload, String> {
    let (path, local) = value
        .split_once('=')
        .filter(|(path, local)| !path.is_empty() && !local.is_empty())
        .ok_or("expected PATH=LOCAL, for example bin/app=./app")?;
    Ok(Upload {
        path: path.into(),
        local: local.into(),
    })
}

#[derive(Debug, Subcommand)]
pub enum Version {
    /// List repository versions, newest first.
    List {
        name: String,
        #[command(flatten)]
        page: Page,
    },
    /// Compare two pinned versions.
    Diff {
        name: String,
        #[arg(long)]
        from: u64,
        #[arg(long)]
        to: u64,
    },
    /// Restore a previous snapshot now, or preview the changes first.
    Rollback {
        name: String,
        #[arg(long)]
        to_version: u64,
        /// Show changes without saving a plan or changing the repository.
        #[arg(long, conflicts_with = "save_plan")]
        dry_run: bool,
        /// Save the proposed changes for one hour. Reusing the request ID keeps the original expiry.
        #[arg(long)]
        save_plan: bool,
        #[command(flatten)]
        commit: Commit,
    },
}

#[derive(Debug, Subcommand)]
pub enum Plan {
    /// List up to 100 pending administrative plans in expiry order.
    Pending,
    /// Invalidate a pending administrative plan and reserve its request ID.
    Reject { id: String },
    /// Review the required approvals and active approvers.
    Review { id: String },
    /// Approve a rollback requested by another user.
    Approve { id: String },
    /// Show a saved plan, its expiry and any committed result.
    Show { id: String },
    /// Apply a saved plan or return its existing receipt, even after expiry.
    /// For an expired or stale unapplied plan, review again and use a new request ID.
    Apply { id: String },
}

#[derive(Debug, Subcommand)]
pub enum Operation {
    /// List repository jobs by kind as an administrator.
    List {
        name: String,
        #[arg(long, default_value = pkgpod_model::JobKind::default().name(), value_parser = clap::builder::PossibleValuesParser::new(pkgpod_model::JobKind::names()))]
        kind: String,
        #[command(flatten)]
        page: Page,
    },
    /// Wait for a publication receipt, without repeating the original write.
    #[command(visible_alias = "watch")]
    Wait {
        name: String,
        request_id: String,
        /// Stop waiting after this many seconds.
        #[arg(long, default_value_t=60, value_parser=clap::value_parser!(u64).range(1..=86400))]
        timeout: u64,
    },
    /// Show the committed version for a request ID.
    Show { name: String, request_id: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[test]
    fn publish_needs_changes_and_keeps_local_equals() {
        let mut args = vec![
            "pkgpod",
            "file",
            "publish",
            "builds",
            "--base",
            "4",
            "--request-id",
            "test",
        ];
        assert!(Cli::try_parse_from(&args).is_err());
        args.extend(["--put", "dir/path=local=a", "--delete", "old"]);
        let Command::File(File::Publish { put, delete, .. }) = Cli::parse_from(args).command else {
            panic!()
        };
        assert_eq!(put[0].local, PathBuf::from("local=a"));
        assert_eq!(delete, ["old"]);
    }

    #[test]
    fn branch_and_label_commands_require_their_pins() {
        let parse = |args: &str| {
            Cli::try_parse_from(std::iter::once("pkgpod").chain(args.split_ascii_whitespace()))
        };
        for good in [
            "branch create project empty --version 0",
            "label create project tag --version 3 --fixed",
            "label move project nightly --expected-version 2 --version 3",
            "branch default project stable --expected-version 1 --version 2",
            "branch merge project --branch main --version 4 --base 2 --request-id job --dry-run",
            "repo merge project --branch fork --version 1 --base 3 --request-id job",
            "file publish project --branch dev --base 1 --request-id job --delete file",
            "file list project --ref dev",
            "file download project file --ref tag",
        ] {
            parse(good).unwrap();
        }
        for bad in [
            "label create project tag --version 0",
            "label move project nightly --version 3",
            "branch default project stable --expected-version 1",
            "branch merge project --branch main --version 4 --request-id job",
            "file list project --ref dev --repo-version 1",
            "file download project file --ref tag --channel stable",
            "file download project file --ref tag --bundle staged",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fold_dates_requires_exactly_one_mode() {
        let mut args = vec![
            "pkgpod",
            "file",
            "fold-dates",
            "builds",
            "--expected-version",
            "3",
            "--request-id",
            "reports",
        ];
        let err = Cli::try_parse_from(&args).err().expect("missing mode");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        args.push("--plan");
        let Command::File(File::FoldDates {
            plan,
            apply,
            directory,
            ..
        }) = Cli::parse_from(&args).command
        else {
            panic!()
        };
        assert!(plan && !apply && directory.is_empty());
        args.push("--apply");
        let err = Cli::try_parse_from(&args).err().expect("conflicting modes");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        args.remove(args.len() - 2);
        assert!(Cli::try_parse_from(&args).is_ok());
    }

    #[test]
    fn rollback_modes_are_exclusive() {
        let mut args = vec![
            "pkgpod",
            "version",
            "rollback",
            "builds",
            "--to-version",
            "1",
            "--expected-version",
            "3",
            "--request-id",
            "restore",
        ];
        assert!(Cli::try_parse_from(&args).is_ok());
        args.push("--dry-run");
        assert!(Cli::try_parse_from(&args).is_ok());
        args.push("--save-plan");
        let err = Cli::try_parse_from(&args).err().expect("conflicting flags");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        args.remove(args.len() - 2);
        assert!(Cli::try_parse_from(&args).is_ok());
    }

    #[test]
    fn accepts_suffix_and_rejects_excessive_page_size() {
        assert!(
            Cli::try_parse_from([
                "pkgpod", "file", "download", "builds", "app", "--range", "-100"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["pkgpod", "version", "list", "builds", "--limit", "201"]).is_err()
        );
    }
}
