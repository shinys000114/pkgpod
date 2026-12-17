// SPDX-License-Identifier: AGPL-3.0-only
//! Instance administrators can recover a specific trash entry. The name
//! alone cannot distinguish a stale confirmation from a later deletion.
use crate::{
    display::{Row, print},
    http::{Api, Result, read, repo_name},
};
use clap::{Args, Subcommand};
use pkgpod_model::{RecoverInput, Repo, TrashInput, TrashItem};
use std::io::{self, Write};

#[derive(Debug, Args)]
pub struct Move {
    name: String,
    /// Current repository head, including zero for an empty repository.
    #[arg(long, visible_alias = "base")]
    expected_version: u64,
    /// Minimum retention period in days. No automatic purge is performed.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=3650))]
    days: u32,
}

#[derive(Debug, Subcommand)]
pub enum Trash {
    /// List recoverable repositories and their trash IDs.
    List,
    /// Restore an exact entry as an archived, read-only repository.
    Restore {
        name: String,
        /// Current trash entry ID from 'pkgpod trash list'.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        id: u64,
    },
}

pub(crate) async fn move_repo(api: &Api, args: Move, json: bool) -> Result<()> {
    let request = api
        .client
        .post(api.repo(&args.name, "trash")?)
        .json(&TrashInput {
            expected_version: args.expected_version,
            days: args.days,
        });
    print(&read::<TrashItem>(request).await?, json)
}

pub(crate) async fn run(api: &Api, action: Trash, json: bool) -> Result<()> {
    match action {
        Trash::List => {
            let url = api.root.join("trash").expect("constant relative URL");
            print(&read::<Vec<TrashItem>>(api.client.get(url)).await?, json)
        }
        Trash::Restore { name, id } => {
            repo_name(&name)?;
            let mut url = api.item("trash", &name)?;
            url.path_segments_mut().expect("HTTP URL").push("restore");
            let request = api.client.post(url).json(&RecoverInput { id });
            print(&read::<Repo>(request).await?, json)?;
            if !json {
                eprintln!(
                    "Restored as read-only. Check 'pkgpod repo settings {name}' before running 'pkgpod repo unarchive {name} --expected-revision REVISION'."
                );
            }
            Ok(())
        }
    }
}

impl Row for TrashItem {
    const HEADER: &'static str = "ID\tREPOSITORY\tVERSION\tDELETED_UNIX\tELIGIBLE_UNIX\tACTOR";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.id, self.repo, self.version, self.deleted_at, self.eligible_at, self.actor
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{Command, args};
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[test]
    fn require_matching_head_and_recovery_id() {
        assert!(Cli::try_parse_from(["pkgpod", "repo", "trash", "demo"]).is_err());
        let mut argv = vec!["pkgpod", "repo", "trash", "demo", "--expected-version", "0"];
        let Command::Repo(args::Repo::Trash(input)) = Cli::parse_from(&argv).command else {
            panic!()
        };
        assert_eq!(input.days, 30);
        argv.push("--days");
        for days in ["0", "3651", "-1"] {
            assert!(Cli::try_parse_from(argv.iter().copied().chain([days])).is_err());
        }
        let mut restore = vec!["pkgpod", "trash", "restore", "demo"];
        assert!(Cli::try_parse_from(&restore).is_err());
        restore.extend(["--id", "0"]);
        assert!(Cli::try_parse_from(&restore).is_err());
    }
}
