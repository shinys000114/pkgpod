// SPDX-License-Identifier: AGPL-3.0-only
//! Client-mediated replication of a single immutable release bundle.
use crate::{
    http::{Api, Error, Result},
    offline,
};
use std::collections::HashSet;

#[derive(Debug, clap::Args)]
pub struct Replicate {
    /// Frozen source bundle to copy.
    name: String,
    /// Destination management URL. Authentication uses PKGPOD_DEST_TOKEN only.
    #[arg(long, value_name = "URL")]
    to: String,
    /// Create PREFIX-REPO repositories and a PREFIX-BUNDLE bundle.
    #[arg(long)]
    prefix: String,
    /// Require the original bundle digest to match this independently obtained SHA-256.
    #[arg(long)]
    digest: Option<String>,
    /// Limit temporary space for unique object data, in bytes (default 1 GiB).
    #[arg(long,default_value_t=1_073_741_824,value_parser=clap::value_parser!(u64).range(1..))]
    max_bytes: u64,
}

pub(crate) async fn run(source: &Api, args: Replicate, json: bool) -> Result<()> {
    let destination = Api::destination(&args.to)?;
    let (manifest, count) = offline::pinned(source, &args.name).await?;
    if args
        .digest
        .as_ref()
        .is_some_and(|digest| digest != &manifest.digest)
    {
        return Err(Error::input("source bundle digest mismatch"));
    }
    let mut unique = HashSet::new();
    let mut remaining = args.max_bytes;
    for member in &manifest.members {
        for file in &member.files {
            if unique.insert(&file.sha256) {
                remaining = remaining
                    .checked_sub(file.size)
                    .ok_or_else(|| Error::input("unique bundle objects exceed --max-bytes"))?;
            }
        }
    }
    // All destination checks and local object verification precede the first
    // write. No source address, account, or upstream setting is copied.
    let plan = offline::prepare(&destination, &manifest, &args.prefix).await?;
    let stage = tempfile::Builder::new()
        .prefix("pkgpod-replica-")
        .tempdir()?;
    offline::download_objects(source, &manifest, stage.path()).await?;
    offline::restore(&destination, stage.path(), &manifest, count, plan, json).await
}
