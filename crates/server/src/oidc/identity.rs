// SPDX-License-Identifier: AGPL-3.0-only
//! RS256 ID tokens for an explicitly configured issuer and client.
use super::{Provider, fetch};
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pkgpod_model::{Error, Result};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    crit: Option<Vec<String>>,
}
#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    r#use: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    nonce: String,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
}

fn decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Error::Unauthenticated)
}

pub(super) async fn subject(
    provider: &Provider,
    jwks_uri: &str,
    id_token: &str,
    nonce: &str,
) -> Result<String> {
    let invalid = || Error::Unauthenticated;
    let (signed, signature) = id_token.rsplit_once('.').ok_or_else(invalid)?;
    let (header, payload) = signed.split_once('.').ok_or_else(invalid)?;
    let header: Header = serde_json::from_slice(&decode(header)?).map_err(|_| invalid())?;
    if header.alg != "RS256" || header.kid.is_empty() || header.crit.is_some() {
        return Err(invalid());
    }
    let set: Jwks = fetch(provider.client.get(jwks_uri)).await?;
    let mut candidates = set.keys.iter().filter(|key| {
        key.kid.as_ref() == Some(&header.kid)
            && key.kty == "RSA"
            && key.alg.as_deref().is_none_or(|a| a == "RS256")
            && key.r#use.as_deref().is_none_or(|u| u == "sig")
            && key
                .key_ops
                .as_ref()
                .is_none_or(|ops| ops.iter().any(|op| op == "verify"))
    });
    let key = candidates.next().ok_or_else(invalid)?;
    if candidates.next().is_some() {
        return Err(invalid());
    }
    let public = RsaPublicKeyComponents {
        n: decode(key.n.as_deref().ok_or_else(invalid)?)?,
        e: decode(key.e.as_deref().ok_or_else(invalid)?)?,
    };
    public
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &decode(signature)?,
        )
        .map_err(|_| invalid())?;
    let claims: Claims = serde_json::from_slice(&decode(payload)?).map_err(|_| invalid())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs();
    let client = &provider.settings.client_id;
    let audience = match &claims.aud {
        Audience::One(aud) => aud == client,
        Audience::Many(aud) => aud.contains(client) && (aud.len() == 1 || claims.azp.is_some()),
    };
    if !audience
        || claims.azp.as_ref().is_some_and(|v| v != client)
        || claims.iss != provider.settings.issuer
        || claims.sub.is_empty()
        || claims.nonce != nonce
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.iat > now + 60
        || claims.nbf.is_some_and(|t| t > now + 60)
    {
        return Err(invalid());
    }
    Ok(claims.sub)
}
