// SPDX-License-Identifier: AGPL-3.0-only
//! A group can merge tags only after every member forms a complete OCI
//! graph on its own. Reconstruct the reverse links rather than trusting
//! arbitrary Files paths or letting one member repair another's omissions.
use super::{Document, Files, prepare, stored, stored_type, valid_tag};
use crate::{
    Service,
    error::{ApiResult, bad},
    oci::parse_image,
};
use pkgpod_model::{GroupInput, Origin};
use std::collections::{HashMap, HashSet};

pub(crate) async fn validate_members(
    s: &Service,
    input: &GroupInput,
    origins: &[Origin],
) -> ApiResult<()> {
    let mut types = HashMap::new();
    let mut tags = HashSet::new();
    for member in &input.members {
        let files: Files = origins
            .iter()
            .filter(|o| o.repo == member.repo)
            .map(|o| (o.file.path.as_str(), &o.file))
            .collect();
        let mut valid = HashSet::new();
        for (&path, &entry) in &files {
            let Some((name, tail)) = path.strip_prefix("oci/").and_then(|p| p.split_once("/@/"))
            else {
                return Err(bad(
                    "OCI groups require repositories containing only OCI images",
                ));
            };
            let image = parse_image(&format!("{}/{name}", input.name)).map_err(|e| bad(e.2))?;
            let sha = &entry.sha256;
            if let Some(tag) = tail.strip_prefix("tags/") {
                let manifest = image.path(&format!("manifests/{sha}"));
                if !valid_tag(tag)
                    || !files
                        .get(manifest.as_str())
                        .is_some_and(|e| e.size == entry.size && e.sha256 == *sha)
                {
                    return Err(bad("Invalid tag or missing manifest"));
                }
                valid.insert(path.to_owned());
                tags.insert(path);
            } else if tail.starts_with("manifests/") {
                let media = stored_type(&files, &image, sha)
                    .ok_or_else(|| bad("Missing OCI media type"))?;
                if types.insert(path, media).is_some_and(|old| old != media) {
                    return Err(bad("Conflicting media types for an OCI digest"));
                }
                let data = stored(&s.store, entry).await.map_err(|e| bad(e.2))?;
                let (doc, media) = Document::parse(&data, Some(media)).map_err(|e| bad(e.2))?;
                let (links, checks) = prepare(
                    &image,
                    &format!("sha256:{sha}"),
                    sha,
                    entry.size,
                    &doc,
                    media,
                    &files,
                )
                .map_err(|e| bad(e.2))?;
                for link in links.into_iter().chain(checks) {
                    if files.get(link.path.as_str()) != Some(&&link) {
                        return Err(bad("Incomplete OCI manifest graph"));
                    }
                    valid.insert(link.path);
                }
            }
        }
        if files.is_empty() || valid.len() != files.len() {
            return Err(bad(format!(
                "Select a complete OCI version of {} without unrelated files or unreferenced blobs",
                member.repo
            )));
        }
    }
    if input
        .preferred
        .iter()
        .any(|p| !tags.contains(p.package.as_str()))
    {
        return Err(bad("OCI preferences must name an existing image tag"));
    }
    Ok(())
}
