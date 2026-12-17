// SPDX-License-Identifier: AGPL-3.0-only
//! Mutable branches and movable or fixed labels in a single repository.
use std::io::{self, Write};

use clap::{Args, Subcommand};
use pkgpod_model::{RefEdit, References};

use crate::{
    display::{DisplayRows, print},
    http::{Api, Error, Result, read, repo_name},
};

#[derive(Debug, Subcommand)]
pub enum Branch {
    /// Show all branches and labels with the default branch.
    List { repo: String },
    /// Start a branch at an exact version. Use 0 for an empty branch.
    Create {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        version: u64,
    },
    /// Select a default branch, checking the old and new branch heads.
    Default {
        #[command(flatten)]
        target: Target,
        /// Current version of the default branch.
        #[arg(long)]
        expected_version: u64,
        /// Current version of the branch to select.
        #[arg(long)]
        version: u64,
    },
    /// Remove a non-default branch without erasing its versions.
    Delete(Delete),
    /// Compare or merge a pinned repository version into a named branch.
    Merge(crate::merge::BranchMerge),
    /// Copy only the named changes to an existing branch.
    Promote(crate::merge::Selection),
    /// Apply named changes over a pinned base as a new fixed label.
    Hotfix(crate::merge::Selection),
}

#[derive(Debug, Subcommand)]
pub enum Label {
    /// Show all branches and labels with their versions.
    List { repo: String },
    /// Name an existing version, optionally fixing that name permanently.
    Create {
        #[command(flatten)]
        target: Target,
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
        version: u64,
        /// Prevent this label from being moved or deleted.
        #[arg(long)]
        fixed: bool,
    },
    /// Repoint a movable label.
    Move {
        #[command(flatten)]
        target: Target,
        /// Current version of this label.
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
        expected_version: u64,
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
        version: u64,
    },
    /// Remove a movable label without erasing the version.
    Delete(Delete),
}

#[derive(Debug, Args)]
pub struct Target {
    repo: String,
    name: String,
}

#[derive(Debug, Args)]
pub struct Delete {
    #[command(flatten)]
    target: Target,
    /// Version currently named by this reference.
    #[arg(long)]
    expected_version: u64,
}

pub(crate) async fn list(api: &Api, repo: &str) -> Result<References> {
    read(api.client.get(api.repo(repo, "refs")?)).await
}

async fn edit(
    api: &Api,
    target: Target,
    action: &str,
    expected: u64,
    version: u64,
) -> Result<References> {
    repo_name(&target.name)?;
    read(
        api.client
            .post(api.repo(&target.repo, "refs")?)
            .json(&RefEdit {
                action: action.into(),
                name: target.name,
                expected,
                version,
            }),
    )
    .await
}

async fn delete(api: &Api, input: Delete, kind: &str) -> Result<References> {
    let target = input.target;
    repo_name(&target.name)?;
    if !list(api, &target.repo)
        .await?
        .refs
        .iter()
        .any(|item| item.name == target.name && item.kind == kind)
    {
        return Err(Error::input(format!(
            "{} is not a removable {kind}",
            target.name
        )));
    }
    edit(api, target, "delete", input.expected_version, 0).await
}

pub(crate) async fn branch(api: &Api, action: Branch, json: bool) -> Result<()> {
    let refs = match action {
        Branch::List { repo } => list(api, &repo).await?,
        Branch::Create { target, version } => edit(api, target, "branch", 0, version).await?,
        Branch::Default {
            target,
            version,
            expected_version,
        } => edit(api, target, "default", expected_version, version).await?,
        Branch::Delete(input) => delete(api, input, "branch").await?,
        Branch::Promote(input) => {
            return crate::merge::selection(api, input, "promote", json).await;
        }
        Branch::Hotfix(input) => return crate::merge::selection(api, input, "hotfix", json).await,
        Branch::Merge(input) => return crate::merge::branch(api, input, json).await,
    };
    print(&refs, json)
}

pub(crate) async fn label(api: &Api, action: Label, json: bool) -> Result<()> {
    let refs = match action {
        Label::List { repo } => list(api, &repo).await?,
        Label::Create {
            target,
            version,
            fixed,
        } => {
            edit(
                api,
                target,
                if fixed { "fixed" } else { "label" },
                0,
                version,
            )
            .await?
        }
        Label::Move {
            target,
            version,
            expected_version,
        } => edit(api, target, "move", expected_version, version).await?,
        Label::Delete(input) => delete(api, input, "label").await?,
    };
    print(&refs, json)
}

impl DisplayRows for References {
    fn header(&self) -> String {
        format!(
            "Default branch {}\nKIND\tVERSION\tNAME",
            self.default_branch
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for item in &self.refs {
            writeln!(out, "{}\t{}\t{}", item.kind, item.version, item.name)?;
        }
        Ok(())
    }
}
