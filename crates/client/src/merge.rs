// SPDX-License-Identifier: AGPL-3.0-only
//! Three-way merge of an explicit fork version into its parent.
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
    commit: Commit,
    /// Choose the parent's current or the fork's incoming file, including deletions.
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

pub(crate) async fn run(api: &Api, mut args: Merge, json: bool) -> Result<()> {
    repo_name(&args.branch)?;
    request_id(&args.commit.request_id)?;
    let mut url = api.repo(&args.target, "merge")?;
    if args.dry_run {
        url.path_segments_mut().expect("HTTP URL").push("preview");
    }
    // Order of equivalent choices must not change a replay's fingerprint.
    args.resolve.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    if args
        .resolve
        .windows(2)
        .any(|pair| pair[0].path == pair[1].path)
    {
        return Err(Error::input("select one side per conflict"));
    }
    let request = api.client.post(url).json(&MergeInput {
        branch: args.branch,
        version: args.version,
        base: args.commit.expected_version,
        request_id: args.commit.request_id,
        resolutions: args.resolve,
    });
    if args.dry_run {
        print(&read::<MergePreview>(request).await?, json)
    } else {
        print(&read::<Version>(request).await?, json)
    }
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
