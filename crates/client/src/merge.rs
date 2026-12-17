// SPDX-License-Identifier: AGPL-3.0-only
//! Three-way merges from a fork or an immutable repository version.
use std::io::{self, Write};

use clap::Args;
use pkgpod_model::{Entry, MergeInput, MergePreview, Resolution, Version, valid_path};

use crate::{
    args::Commit,
    display::{DisplayRows, print},
    http::{Api, Error, Result, read, repo_name, request_id},
};

#[derive(Debug, Args)]
pub struct Merge {
    /// Direct parent repository to update.
    target: String,
    /// Editable fork created from the target.
    #[arg(long)]
    branch: String,
    /// Exact incoming fork version. Newer edits are ignored.
    #[arg(long,visible_alias="branch-version",value_parser=clap::value_parser!(u64).range(1..))]
    version: u64,
    #[command(flatten)]
    options: Options,
}

#[derive(Debug, Args)]
pub struct BranchMerge {
    /// Repository containing both sides.
    repo: String,
    /// Destination branch to update.
    #[arg(long)]
    branch: String,
    /// Exact incoming repository version.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    version: u64,
    #[command(flatten)]
    options: Options,
}

#[derive(Debug, Args)]
struct Options {
    #[command(flatten)]
    commit: Commit,
    /// Choose the current or incoming file, including deletions.
    #[arg(long,value_name="PATH=SIDE",value_parser=resolution)]
    resolve: Vec<Resolution>,
    /// Show the three-way comparison and unresolved conflicts without writing.
    #[arg(long)]
    dry_run: bool,
}

fn resolution(value: &str) -> std::result::Result<Resolution, String> {
    let (path, side) = value
        .rsplit_once('=')
        .filter(|(path, side)| valid_path(path) && matches!(*side, "current" | "incoming"))
        .ok_or("expected PATH=current or PATH=incoming")?;
    Ok(Resolution {
        path: path.into(),
        side: side.into(),
    })
}

impl Options {
    fn prepare(&mut self) -> Result<()> {
        request_id(&self.commit.request_id)?;
        // Order of equivalent choices must not change a replay's fingerprint.
        self.resolve.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        if self
            .resolve
            .windows(2)
            .any(|pair| pair[0].path == pair[1].path)
        {
            return Err(Error::input("select one side per conflict"));
        }
        Ok(())
    }
}

async fn submit(
    api: &Api,
    mut url: reqwest::Url,
    body: impl serde::Serialize,
    dry_run: bool,
    json: bool,
) -> Result<()> {
    if dry_run {
        url.path_segments_mut().expect("HTTP URL").push("preview");
    }
    let request = api.client.post(url).json(&body);
    if dry_run {
        print(&read::<MergePreview>(request).await?, json)
    } else {
        print(&read::<Version>(request).await?, json)
    }
}

pub(crate) async fn run(api: &Api, mut args: Merge, json: bool) -> Result<()> {
    repo_name(&args.branch)?;
    args.options.prepare()?;
    let input = MergeInput {
        branch: args.branch,
        version: args.version,
        base: args.options.commit.expected_version,
        request_id: args.options.commit.request_id,
        resolutions: args.options.resolve,
    };
    submit(
        api,
        api.repo(&args.target, "merge")?,
        input,
        args.options.dry_run,
        json,
    )
    .await
}

pub(crate) async fn branch(api: &Api, mut args: BranchMerge, json: bool) -> Result<()> {
    repo_name(&args.branch)?;
    args.options.prepare()?;
    let mut url = api.repo(&args.repo, "refs")?;
    url.path_segments_mut().expect("HTTP URL").push("merge");
    let input = pkgpod_model::BranchMerge {
        branch: args.branch,
        version: args.version,
        base: args.options.commit.expected_version,
        request_id: args.options.commit.request_id,
        resolutions: args.options.resolve,
    };
    submit(api, url, input, args.options.dry_run, json).await
}

#[derive(Debug, Args)]
pub struct Selection {
    repo: String,
    /// Destination branch for promote or new fixed label for hotfix.
    #[arg(long)]
    target: String,
    /// Pinned source version containing the changes.
    #[arg(long)]
    version: u64,
    /// Exact changed file or package path. Repeat for multiple changes.
    #[arg(long, required = true)]
    path: Vec<String>,
    #[command(flatten)]
    options: Options,
}
pub(crate) async fn selection(
    api: &Api,
    mut args: Selection,
    action: &str,
    json: bool,
) -> Result<()> {
    repo_name(&args.target)?;
    args.options.prepare()?;
    args.path.sort_unstable();
    if args.path.iter().any(|p| !valid_path(p))
        || args.path.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(Error::input("choose unique file paths"));
    }
    let mut url = api.repo(&args.repo, "refs")?;
    url.path_segments_mut().expect("HTTP URL").push("selection");
    let input = pkgpod_model::BranchSelection {
        action: action.into(),
        paths: args.path,
        source: pkgpod_model::BranchMerge {
            branch: args.target,
            version: args.version,
            base: args.options.commit.expected_version,
            request_id: args.options.commit.request_id,
            resolutions: args.options.resolve,
        },
    };
    submit(api, url, input, args.options.dry_run, json).await
}

fn digest(file: &Option<Entry>) -> &str {
    file.as_ref().map_or("-", |entry| entry.sha256.as_str())
}

impl DisplayRows for MergePreview {
    fn header(&self) -> String {
        format!(
            "Ancestor version {} · {} unresolved conflicts · - means absent\nSIDE\tANCESTOR\tCURRENT\tINCOMING\tPATH",
            self.ancestor, self.conflicts
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for item in &self.entries {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}",
                item.side,
                digest(&item.ancestor),
                digest(&item.current),
                digest(&item.incoming),
                item.path
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_preserves_path_before_the_last_equals_sign() {
        let choice = resolution("dist/file = active=incoming").unwrap();
        assert_eq!(choice.path, "dist/file = active");
        assert_eq!(choice.side, "incoming");
        assert!(resolution("a=auto").is_err());
        assert!(resolution("=current").is_err());
    }
}
