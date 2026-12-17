// SPDX-License-Identifier: AGPL-3.0-only
//! Keep both original pacman indexes and their optional detached signatures
//! in release_files. They switch together with all package bodies at commit.
use super::{ApiResult, Archive, MAX_FILES, Service, SourceInput, parse, save, upstream};
use pkgpod_registry::arch_source;

pub(super) async fn read(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let name = if input.config.suite.is_empty() {
        "pkgpod"
    } else {
        &input.config.suite
    };
    let mut indexes = Vec::new();
    for suffix in ["db", "files"] {
        let path = format!("{name}.{suffix}");
        let data = s.remote.metadata(&input.url, &path, 16 << 20).await?;
        let signature = s
            .remote
            .optional_metadata(&input.url, &format!("{path}.sig"), 256 << 10)
            .await?;
        indexes.push((path, data, signature));
    }
    let key = input.key_armor.clone();
    let (indexes, packages, fingerprint) = parse(move || {
        let mut fingerprint = String::new();
        for (_, data, signature) in &indexes {
            if let Some(sig) = signature {
                if key.is_empty() {
                    return Err("A signed Arch database requires the upstream public key".into());
                }
                fingerprint = pkgpod_sign::verify_detached(&key, data, sig)?;
            }
        }
        if indexes[0].2.is_some() != indexes[1].2.is_some() {
            return Err("Missing one of the Arch database signatures".into());
        }
        if fingerprint.is_empty() && !key.is_empty() {
            pkgpod_sign::check_public_certificate(&key)?;
        }
        let packages = arch_source::packages(&indexes[0].1, &indexes[1].1)?;
        Ok((indexes, packages, fingerprint))
    })
    .await?;
    let mut out = Archive {
        fingerprint,
        ..Archive::default()
    };
    for (path, data, signature) in indexes {
        if let Some(sig) = signature {
            out.entries
                .push(save(s, format!("{path}.sig"), &sig).await?);
        }
        out.entries.push(save(s, path, &data).await?);
    }
    // repo-add may embed a package signature, publish it beside the
    // package, or both. Preserve it for pacman and editable forks.
    for package in packages {
        let path = format!("{}.sig", package.entry.path);
        let detached = s
            .remote
            .optional_metadata(&input.url, &path, 16 << 10)
            .await?;
        if let Some(sig) = detached.as_ref().or(package.signature.as_ref()) {
            if sig.is_empty()
                || package
                    .signature
                    .as_ref()
                    .is_some_and(|embedded| embedded != sig)
            {
                return Err(upstream(format!("Inconsistent Arch signature for {path}")));
            }
            out.files.push(save(s, path, sig).await?);
        }
        out.files.push(package.entry);
        if out.files.len() > MAX_FILES {
            return Err(upstream("Arch mirror exceeds 10000 files"));
        }
    }
    Ok(out)
}
