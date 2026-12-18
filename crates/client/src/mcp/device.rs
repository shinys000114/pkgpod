// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use sha2::Digest;
use std::time::{Duration, Instant};

pub(super) async fn pair(api: &Api, repo: &str) -> Result<Api> {
    repo_name(repo)?;
    let base = api.root.join("../../mcp/device/").expect("device");
    let tls = base.scheme() == "https";
    if !tls && !matches!(base.host_str(), Some("127.0.0.1" | "[::1]")) {
        return Err(Error::input(
            "Device pairing requires HTTPS or numeric loopback",
        ));
    }
    let client = pkgpod_http::builder(tls)
        .timeout(Duration::from_secs(10))
        .build()?;
    let start = Instant::now();
    let out: Value = crate::http::read(
        client
            .post(base.join("start").unwrap())
            .json(&json!({"repo":repo})),
    )
    .await?;
    let invalid = || Error::protocol("Invalid pairing response");
    let code = out["user_code"]
        .as_str()
        .filter(|s| s.len() == 12 && s.bytes().all(|x| x.is_ascii_hexdigit()))
        .ok_or_else(invalid)?;
    let token = out["credential"]
        .as_str()
        .filter(|s| {
            s.len() == 68 && s.starts_with("ppd_") && s[4..].bytes().all(|x| x.is_ascii_hexdigit())
        })
        .ok_or_else(invalid)?;
    eprintln!(
        "{}  {}  {}  (read-only, 1h)",
        base.join("../../#/@/tokens/mcp").unwrap(),
        repo,
        code
    );
    while start.elapsed() < Duration::from_secs(300) {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let out: Value = crate::http::read(
            client
                .post(base.join("status").unwrap())
                .json(&json!({"code":code,"digest":hex::encode(sha2::Sha256::digest(token))})),
        )
        .await?;
        match out["status"].as_str() {
            Some("pending" | "approving") => continue,
            Some("approved") => {
                let mut auth =
                    HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| invalid())?;
                auth.set_sensitive(true);
                let mut headers = HeaderMap::new();
                headers.insert(AUTHORIZATION, auth);
                let client = pkgpod_http::builder(tls)
                    .default_headers(headers)
                    .timeout(Duration::from_secs(120))
                    .build()?;
                return Ok(Api {
                    client,
                    root: api.root.clone(),
                    internal: None,
                });
            }
            _ => return Err(Error::input("Device pairing was declined")),
        }
    }
    Err(Error::input(
        "Device code expired. Start a new pairing request.",
    ))
}
