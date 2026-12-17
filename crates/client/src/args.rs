// SPDX-License-Identifier: AGPL-3.0-only

use crate::access_args::{Identity, Permissions};
use crate::distribution::{DistributionCommand, Key};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(flatten)]
    Releases(crate::releases::Releases),
    /// Connect an MCP client to this server. Read-only unless explicitly scoped.
    Mcp(crate::mcp::Mcp),
    #[command(flatten)]
    Identity(Identity),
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
    /// Create, configure, archive, fork and merge repositories.
    #[command(subcommand)]
    Repo(Repo),
    /// Publish and retrieve repository files.
    #[command(subcommand)]
    File(File),
    /// Inspect or restore repository versions.
    #[command(subcommand)]
    Version(Version),
    /// Inspect or apply a saved rollback plan.
    #[command(subcommand)]
    Plan(Plan),
    /// Look up a completed publication or rollback.
    #[command(subcommand, visible_alias = "job")]
    Operation(Operation),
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
    /// Start before this version (exclusive).
    #[arg(long)]
    pub before: Option<u64>,
    /// Maximum number of versions to return.
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct ReadPin {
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
        group(clap::ArgGroup::new("changes").args(["put", "delete"]).required(true).multiple(true)),
        after_help = "Example: pkgpod file publish builds --expected-version 0 --request-id build-1 \
                      --put bin/app=./app --put README=README.md"
    )]
    Publish {
        name: String,
        /// Add or replace a repository file. Repeat for more files.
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

fn parse_put(value: &str) -> Result<Upload, String> {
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
        /// Save the proposed changes for a later `plan apply`.
        #[arg(long)]
        save_plan: bool,
        #[command(flatten)]
        commit: Commit,
    },
}

#[derive(Debug, Subcommand)]
pub enum Plan {
    /// Review the required approvals and active approvers.
    Review { id: String },
    /// Approve a rollback requested by another user.
    Approve { id: String },
    /// Show a saved plan, its expiry and any committed result.
    Show { id: String },
    /// Apply a saved plan if unexpired and still based on the current version.
    Apply { id: String },
}

#[derive(Debug, Subcommand)]
pub enum Operation {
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
