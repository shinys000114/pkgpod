// SPDX-License-Identifier: AGPL-3.0-only
//! Export the exact signed APT Release and its original signer. Neither
//! verification nor export needs today's public routes or a signing key.
use super::{ApiResult, Json, Path, Service, internal};
use pkgpod_model::{AptProof, AptSigner, Entry};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

#[derive(serde::Deserialize)]
pub(crate) struct Selection {
    suite: Option<String>,
}

pub(crate) async fn history(
    s: Service,
    Path(repo): Path<String>,
    input: crate::Params<Selection>,
) -> ApiResult<Json<Vec<AptSigner>>> {
    let suite = crate::params(input)?.suite;
    s.query(move |db| db.apt_history_for(&repo, suite.as_deref()))
        .await
        .map(Json)
}

pub(super) async fn text(s: &Service, entry: Entry, limit: u64) -> ApiResult<String> {
    if entry.size > limit {
        return Err(internal("Stored verification material exceeds limits"));
    }
    let mut bytes = Vec::with_capacity(entry.size as usize);
    s.store
        .read(&entry.sha256, entry.size, None)
        .await?
        .reader
        .take(entry.size + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(internal)?;
    if bytes.len() as u64 != entry.size || hex::encode(Sha256::digest(&bytes)) != entry.sha256 {
        return Err(internal(
            "Stored verification material does not match the release",
        ));
    }
    String::from_utf8(bytes).map_err(internal)
}

pub(crate) async fn export(
    s: Service,
    Path((repo, generation)): Path<(String, String)>,
    input: crate::Params<Selection>,
) -> ApiResult<Json<AptProof>> {
    let suite = crate::params(input)?.suite;
    let (index, cert) = s
        .query(move |db| db.apt_proof_for(&repo, &generation, suite.as_deref()))
        .await?;
    Ok(Json(AptProof {
        inrelease: text(&s, index, 16 << 20).await?,
        certificate: text(&s, cert, 1 << 20).await?,
    }))
}

/// Bind the original signed bytes to independently obtained expectations.
/// Local repository names and version numbers are not part of InRelease.
pub fn verify_apt_proof(
    file: &std::path::Path,
    fingerprint: &str,
    sha256: &str,
) -> Result<(), String> {
    use std::io::Read;
    let input = std::fs::File::open(file).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    input
        .take((32 << 20) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 32 << 20 {
        return Err("Expected a verification file up to 32 MiB".into());
    }
    let proof: AptProof =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid APT verification file")?;
    let index = proof.inrelease.as_bytes();
    if !hex::encode(Sha256::digest(index)).eq_ignore_ascii_case(sha256) {
        return Err("InRelease SHA-256 does not match".into());
    }
    let (actual, _) = pkgpod_sign::verify_clear(&proof.certificate, index)?;
    if !actual.eq_ignore_ascii_case(fingerprint) {
        return Err("APT signer fingerprint does not match".into());
    }
    Ok(())
}
