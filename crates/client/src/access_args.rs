// SPDX-License-Identifier: AGPL-3.0-only

use clap::Subcommand;
use pkgpod_model::Grant;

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
    Whoami,
    /// Revoke the current session or token.
    Logout,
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
    /// Enable or disable a user.
    SetEnabled {
        name: String,
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Team {
    /// Show teams and their members.
    List,
    /// Create an empty team.
    Create { name: String },
    /// Replace all members. Repeat --member for each user.
    #[command(group(clap::ArgGroup::new("selection").args(["member","clear"]).required(true)))]
    SetMembers {
        name: String,
        #[arg(long, value_name = "USER")]
        member: Vec<String>,
        /// Explicitly remove all members.
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Token {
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
    Grants { name: String },
    /// Replace all grants. Repeat --grant for each user or team and role.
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
