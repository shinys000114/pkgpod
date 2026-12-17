// SPDX-License-Identifier: AGPL-3.0-only

use clap::Subcommand;
use pkgpod_model::{Grant, PathGrant};

#[derive(Debug, Subcommand)]
pub enum Identity {
    /// Read a password from stdin and print the issued session token once.
    Login {
        #[arg(long)]
        name: String,
        /// Read one UTF-8 line from a pipe or redirected input.
        #[arg(long, required = true)]
        password_stdin: bool,
    },
    /// Report the current session.
    Whoami {
        /// Show the account role, live request role and token ceiling.
        /// A path_ role is limited to Files directories. Use repo paths
        /// to inspect the current scope. Rights describe the whole repository.
        #[arg(long)]
        details: bool,
    },
    /// Review direct and team grants, role capabilities and repository restrictions.
    ///
    /// Direct upload applies to hosted repositories. A ready group routes
    /// administrator uploads to its write target with group upload.
    People {
        /// Include this account and its teams only.
        #[arg(long, conflicts_with = "team")]
        user: Option<String>,
        /// Include this team and its members only.
        #[arg(long)]
        team: Option<String>,
    },
    /// Revoke the current session or token.
    Logout,
    /// Manage service accounts and short-lived CI access.
    #[command(subcommand, visible_alias = "service-account")]
    Service(crate::services::Account),
    /// Manage local users.
    #[command(subcommand)]
    User(User),
    /// Manage teams of users.
    #[command(subcommand)]
    Team(Team),
    /// Issue and revoke repository-scoped tokens.
    #[command(subcommand)]
    Token(Token),
}

#[derive(Debug, Subcommand)]
pub enum User {
    /// Show local users.
    List,
    /// Create a user, optionally with server administrator privileges.
    Create {
        name: String,
        /// Read one UTF-8 line from a pipe or redirected input.
        #[arg(long, required = true)]
        password_stdin: bool,
        #[arg(long)]
        admin: bool,
    },
    /// Enable or disable a user. Review people --user NAME first.
    /// Disabling ends sessions and tokens. Team membership, direct roles
    /// and registered passkeys remain for a later reactivation. External
    /// links and synced teams remain too. To remove a link before enabling,
    /// preview directory unlink and commit it with directory apply.
    SetEnabled {
        name: String,
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Team {
    /// Show teams and manually assigned members. Use people --team NAME
    /// for all membership sources and each assigned role's permissions.
    List,
    /// Create an empty team.
    Create { name: String },
    /// Replace manual members only. Repeat --member for each user.
    #[command(group(clap::ArgGroup::new("selection").args(["member","clear"]).required(true)))]
    SetMembers {
        name: String,
        #[arg(long, value_name = "USER")]
        member: Vec<String>,
        /// Explicitly remove all manual members.
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Token {
    /// Issue a least-privilege API, package or MCP credential. Start with --preview.
    Delegate(Box<crate::delegation::Policy>),
    /// List delegated credentials separately from legacy tokens.
    Delegated,
    /// Show effective decisions for a delegation.
    Permissions { id: String },
    /// Show recent use and lifecycle events.
    History { id: String },
    /// Issue a replacement with the same scope. Retire the old value after 0–3600 seconds.
    Rotate {
        id: String,
        #[arg(long, default_value_t = 0)]
        grace_seconds: u32,
    },
    /// Remove specific grants immediately. To expand access, issue a new credential.
    Restrict {
        id: String,
        #[arg(long = "remove-action")]
        actions: Vec<String>,
        #[arg(long = "remove-tool")]
        tools: Vec<String>,
        #[arg(long = "remove-repo")]
        repos: Vec<String>,
    },
    /// Immediately revoke a delegated token, including a service delegation.
    Retire {
        id: String,
        /// Revoke all linked replacements and predecessors belonging to the same owner.
        #[arg(long)]
        family: bool,
    },
    /// List your tokens without revealing their values.
    List,
    /// Issue a token and print its value once.
    Create {
        repo: String,
        #[arg(long, value_parser = ["reader", "publisher", "maintainer", "release_manager"])]
        role: String,
        /// Token lifetime, from one minute to 30 days.
        #[arg(long, value_parser = clap::value_parser!(u32).range(60..=2592000))]
        ttl_seconds: u32,
    },
    /// Revoke a token by its ID.
    Revoke { id: String },
}

#[derive(Debug, Subcommand)]
pub enum Permissions {
    /// Show your effective permissions on a repository.
    Access { name: String },
    /// Show all explicit repository grants.
    Grants {
        name: String,
        /// Show each grant's contribution as in people --team, including
        /// unprotect and the reserved permanent deletion permission.
        #[arg(long)]
        details: bool,
    },
    /// Show effective directory and package prefixes and their revision as JSON.
    Paths { name: String },
    /// Replace all directory and package grants at the reviewed revision.
    ///
    /// Repeat or combine both grant options. Choose user or team as the
    /// subject and reader, publisher or maintainer as the Files role.
    /// The returned JSON shows the stored directory prefixes.
    #[command(
        group(clap::ArgGroup::new("path_selection")
            .args(["grant", "package_grant", "clear"]).required(true).multiple(true)),
        after_help = "Package selectors and stored prefixes:\n  \
            oci:tools/base    oci/tools/base/@\n  \
            npm:@acme         private/npm/@acme\n  \
            npm:@acme/widget  private/npm/@acme/widget\n  \
            npm:widget        private/npm/widget\n  \
            maven:com.example private/maven/com/example/@"
    )]
    SetPaths {
        name: String,
        #[arg(long)]
        revision: u64,
        #[arg(long, value_name = "user|team:NAME:ROLE:DIRECTORY", value_parser = parse_path_grant)]
        grant: Vec<PathGrant>,
        /// Select one OCI image, npm scope or package, or Maven groupId.
        #[arg(long, value_name = "user|team:NAME:ROLE:FORMAT:SELECTOR", value_parser = parse_package_grant)]
        package_grant: Vec<PathGrant>,
        /// Explicitly remove all directory and package grants.
        #[arg(long, conflicts_with_all = ["grant", "package_grant"])]
        clear: bool,
    },
    /// Replace all grants. Repeat --grant for each user or team and role.
    ///
    /// Grant unprotect separately to allow removing rollback approval or,
    /// with manage rights, file immutability. permanent_delete is reserved.
    /// All roles include read access.
    #[command(group(clap::ArgGroup::new("selection").args(["grant","clear"]).required(true)))]
    SetGrants {
        name: String,
        #[arg(long, value_name = "user|team:NAME:ROLE", value_parser = parse_grant)]
        grant: Vec<Grant>,
        /// Explicitly remove all grants.
        #[arg(long)]
        clear: bool,
    },
    /// Require or disable independent review for rollbacks.
    SetPolicy {
        name: String,
        #[arg(long, action = clap::ArgAction::Set, required = true)]
        approval_required: bool,
    },
}

fn parse_path_grant(text: &str) -> Result<PathGrant, String> {
    parse_scoped_grant(text, "DIRECTORY", |prefix| {
        if pkgpod_model::valid_path(prefix) {
            Ok(prefix.into())
        } else {
            Err("expected a directory without a trailing slash".into())
        }
    })
}

fn parse_package_grant(text: &str) -> Result<PathGrant, String> {
    parse_scoped_grant(text, "FORMAT:SELECTOR", |package| {
        let (format, selector) = package
            .split_once(':')
            .ok_or("expected oci:IMAGE, npm:SCOPE, npm:PACKAGE or maven:GROUP_ID")?;
        pkgpod_model::package_prefix(format, selector).map_err(|e| e.to_string())
    })
}

fn parse_scoped_grant(
    text: &str,
    syntax: &str,
    prefix: impl FnOnce(&str) -> Result<String, String>,
) -> Result<PathGrant, String> {
    let mut parts = text.splitn(4, ':');
    let (
        Some(subject @ ("user" | "team")),
        Some(name),
        Some(role @ ("reader" | "publisher" | "maintainer")),
        Some(selector),
    ) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("expected user|team:NAME:ROLE:{syntax}"));
    };
    if name.is_empty() {
        return Err("expected a user or team name".into());
    }
    Ok(PathGrant {
        subject: subject.into(),
        name: name.into(),
        role: role.into(),
        prefix: prefix(selector)?,
    })
}

fn parse_grant(text: &str) -> Result<Grant, String> {
    let mut parts = text.split(':');
    let (Some(subject @ ("user" | "team")), Some(name), Some(role), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("expected user:NAME:ROLE or team:NAME:ROLE".into());
    };
    if name.is_empty() || role.is_empty() {
        return Err("expected a name and role".into());
    }
    Ok(Grant {
        subject: subject.into(),
        name: name.into(),
        role: role.into(),
    })
}

#[cfg(test)]
mod tests {
    use crate::Command;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[test]
    fn password_input_is_explicit() {
        assert!(Cli::try_parse_from(["pkgpod", "login", "--name", "dev"]).is_err());
        assert!(
            Cli::try_parse_from(["pkgpod", "login", "--name", "dev", "--password-stdin"]).is_ok()
        );
        assert!(Cli::try_parse_from(["pkgpod", "user", "create", "dev"]).is_err());
        assert!(
            Cli::try_parse_from(["pkgpod", "user", "create", "dev", "--password-stdin"]).is_ok()
        );
    }

    #[test]
    fn replacement_requires_values_or_explicit_clear() {
        for (action, command, flag, item) in [
            ("team", "set-members", "--member", "user"),
            ("repo", "set-grants", "--grant", "team:dev:reader"),
        ] {
            let args = ["pkgpod", action, command, "dev"];
            assert!(Cli::try_parse_from(args).is_err());
            assert!(Cli::try_parse_from(args.into_iter().chain(["--clear"])).is_ok());
            assert!(Cli::try_parse_from(args.into_iter().chain([flag, item, flag, item])).is_ok());
            assert!(Cli::try_parse_from(args.into_iter().chain([flag, item, "--clear"])).is_err());
        }
    }

    #[test]
    fn directory_and_package_options_can_be_combined_and_repeated() {
        let cli = Cli::try_parse_from([
            "pkgpod",
            "repo",
            "set-paths",
            "builds",
            "--revision",
            "4",
            "--grant",
            "team:qa:reader:reports",
            "--package-grant",
            "team:qa:reader:oci:tools/base",
            "--package-grant",
            "user:alex:publisher:npm:@acme/widget",
            "--grant",
            "user:alex:maintainer:reports/daily",
            "--package-grant",
            "user:alex:maintainer:maven:com.example",
        ])
        .unwrap();
        let Command::Repo(crate::args::Repo::Permissions(super::Permissions::SetPaths {
            revision,
            grant,
            package_grant,
            clear,
            ..
        })) = cli.command
        else {
            panic!("expected repo set-paths")
        };
        assert_eq!(revision, 4);
        assert!(!clear);
        assert_eq!(grant.len(), 2);
        assert_eq!(grant[1].prefix, "reports/daily");
        assert_eq!(package_grant.len(), 3);
        assert_eq!(package_grant[0].prefix, "oci/tools/base/@");
        assert_eq!(
            package_grant[1],
            pkgpod_model::PathGrant {
                subject: "user".into(),
                name: "alex".into(),
                role: "publisher".into(),
                prefix: "private/npm/@acme/widget".into(),
            }
        );
        assert_eq!(package_grant[2].prefix, "private/maven/com/example/@");
    }

    #[test]
    fn replacing_path_rules_requires_a_revision_and_either_grants_or_clear() {
        let cmd = ["pkgpod", "repo", "set-paths", "builds"];
        let args = cmd.into_iter().chain(["--revision", "0"]);
        assert!(Cli::try_parse_from(args.clone()).is_err());
        assert!(Cli::try_parse_from(args.clone().chain(["--clear"])).is_ok());
        for option in [
            ["--grant", "user:alex:reader:reports"],
            ["--package-grant", "team:qa:reader:npm:@acme"],
        ] {
            assert!(Cli::try_parse_from(cmd.into_iter().chain(option)).is_err());
            assert!(Cli::try_parse_from(args.clone().chain(option)).is_ok());
            assert!(Cli::try_parse_from(args.clone().chain(option).chain(["--clear"])).is_err());
        }
        for value in [
            "user:alex:reader:widget",
            "team:qa:reader:npm:acme/widget",
            "team:qa:reader:oci:org/widget:latest",
            "team:qa:reader:maven:com/example",
            "team:qa:approver:npm:widget",
        ] {
            assert!(Cli::try_parse_from(args.clone().chain(["--package-grant", value])).is_err());
        }
    }

    #[test]
    fn explicit_boolean_values() {
        for value in ["true", "false"] {
            assert!(Cli::try_parse_from(["pkgpod", "user", "set-enabled", "dev", value]).is_ok());
            assert!(
                Cli::try_parse_from([
                    "pkgpod",
                    "repo",
                    "set-policy",
                    "builds",
                    "--approval-required",
                    value
                ])
                .is_ok()
            );
        }
        assert!(Cli::try_parse_from(["pkgpod", "repo", "set-policy", "builds"]).is_err());
        assert!(Cli::try_parse_from(["pkgpod", "user", "set-enabled", "dev"]).is_err());
    }
}
