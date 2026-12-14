// SPDX-License-Identifier: AGPL-3.0-only

//! The registry protocols (providers and modules, v1) of a Terraform
//! repository, made per request from the version asked: their URLs are
//! absolute. Service discovery (`/.well-known/terraform.json` at a host's
//! root) names the repository serving that host; a label is a read-only
//! registry at `<repo>/@<label>/`, reached through a CLI configuration's
//! `host` block.
//!
//! The server finds the registry a host's service discovery names
//! ([`discovery`] is its document), checks who may read (a role, or a
//! signed URL: [`signed_ok`]) and takes the label, as the registry's
//! routes declare ([`ROUTE`]), and hands the request to [`read`]; what
//! it needs of the server comes through [`Host`].

use std::sync::Arc;

use http::{HeaderValue, StatusCode};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Version};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::route::{Credential, Label, Route, Words};
use pkgpod_proto::{Failed, Need};
use serde_json::{Value, json};

/// What a read declares to the server's rights gate: read, or a signed
/// URL ([`signed_ok`], over the path with its label), a leading
/// `@<label>` naming the version, refused in the server's words.
pub const ROUTE: Route = Route::new(Need::READ)
    .label(Label::Leading)
    .credential(Credential::Signed)
    .words(Words::Server);

/// What Terraform's registry asks of the server it runs in, besides what
/// every format does.
pub trait Host: pkgpod_proto::host::Host {
    /// The secret signed URLs are made with (`None`: there is none, and
    /// no URL is signed).
    fn url_secret(&self) -> Option<Vec<u8>>;
}

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Answer, st);
    r
}

fn not_found() -> Response {
    reply(StatusCode::NOT_FOUND, json!({"errors": ["not found"]}))
}

/// How long a signed download URL is good for.
const SIGNED_FOR: i64 = 300;

/// HMAC-SHA256 (RFC 2104) of `msg` with `key`: one longer than a block
/// (64 bytes) is hashed first, as the RFC says.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let hashed;
    let key = if key.len() > 64 {
        hashed = sha2::Sha256::digest(key);
        &hashed[..]
    } else {
        key
    };
    let mut k = [0u8; 64];
    k[..key.len()].copy_from_slice(key);
    let pad = |b: u8| k.iter().map(|x| x ^ b).collect::<Vec<u8>>();
    let inner = sha2::Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(msg)
        .finalize();
    sha2::Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .to_vec()
}

fn mac(app: &dyn Host, repo: &str, path: &str, until: i64) -> Option<String> {
    let secret = app.url_secret()?;
    Some(
        hmac_sha256(&secret, format!("{repo}\n{path}\n{until}").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// A query that lets `path` of `repo` be fetched without credentials for
/// a few minutes: module archives are fetched by go-getter, which sends
/// no token (as registries hand out signed storage URLs).
pub fn signed_query(app: &dyn Host, repo: &str, path: &str) -> String {
    let until = pkgpod_base::now() + SIGNED_FOR;
    match mac(app, repo, path, until) {
        Some(m) => format!("?sig={until}.{m}"),
        None => String::new(),
    }
}

/// Whether `query` holds a signature, still good, for `path` of `repo`.
pub fn signed_ok(app: &dyn Host, repo: &str, path: &str, query: &str) -> bool {
    let Some(sig) = query.split('&').find_map(|kv| kv.strip_prefix("sig=")) else {
        return false;
    };
    let Some((until, m)) = sig.split_once('.') else {
        return false;
    };
    let Ok(until) = until.parse::<i64>() else {
        return false;
    };
    until >= pkgpod_base::now()
        && mac(app, repo, path, until).is_some_and(|want| {
            // Compared whole, in constant time.
            want.len() == m.len()
                && want
                    .bytes()
                    .zip(m.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        })
}

/// `@<label>/` when `base` ends in a label's segment (the path signed
/// is the request's path in the repository, label and all).
fn label_of(base: &str) -> String {
    base.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| s.starts_with('@'))
        .map(|l| format!("{l}/"))
        .unwrap_or_default()
}

/// The service discovery document for a registry whose path on its host
/// is `prefix` (`/` or `/<segments>/`).
pub fn discovery(prefix: &str) -> Response {
    reply(
        StatusCode::OK,
        json!({
            "providers.v1": format!("{prefix}v1/providers/"),
            "modules.v1": format!("{prefix}v1/modules/"),
        }),
    )
}

pub async fn read(
    app: Arc<dyn Host>,
    repo: &RepoInfo,
    version: Option<Version>,
    rel: &[String],
    base: &str,
    req: Request,
) -> Response {
    let Some(v) = version else {
        return not_found();
    };
    let r: Vec<&str> = rel.iter().map(String::as_str).collect();
    let (app2, root) = (app.clone(), v.root);
    // A path that cannot be a tree's holds nothing; a tree that cannot
    // be read is an error, not a registry without the package, told in
    // words that name no path.
    let leaves = move |prefix: String| {
        let app2 = app2.clone();
        async move {
            pkgpod_proto::client::spawn_blocking(move || {
                match app2.engine().objects().walk(&root, &prefix) {
                    Err(pkgpod_engine::Error::Invalid(_)) => Ok(Vec::new()),
                    r => r.map_err(|e| app2.failed(&e).unwrap_or_default()),
                }
            })
            .await
            .unwrap_or_else(|_| Err(Failed::default()))
        }
    };
    let failed = |f: Failed| reply(f.status(), json!({"errors": [f.to_string()]}));
    let s = |m: &Value, k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    match r.as_slice() {
        ["v1", "providers", ns, typ, "versions"] => {
            let found = match leaves(format!("providers/{ns}/{typ}")).await {
                Ok(f) => f,
                Err(e) => return failed(e),
            };
            if found.is_empty() {
                return not_found();
            }
            let entries: Vec<(String, String, String, Vec<String>)> = found
                .iter()
                .filter_map(|(_, e)| match e {
                    Entry::Blob { meta, .. } => Some((
                        s(meta, "version"),
                        s(meta, "os"),
                        s(meta, "arch"),
                        meta["protocols"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    )),
                    _ => None,
                })
                .collect();
            reply(StatusCode::OK, crate::provider_versions(&entries))
        }
        ["v1", "providers", ns, typ, ver, "download", os, arch] => {
            let file = crate::provider_file(typ, ver, os, arch);
            let dir = format!("providers/{ns}/{typ}/{ver}");
            let found = match leaves(format!("{dir}/{file}")).await {
                Ok(f) => f,
                Err(e) => return failed(e),
            };
            let Some((_, Entry::Blob { sha256, meta, .. })) = found.into_iter().next() else {
                return not_found();
            };
            // The clients fetch these with no token: signed URLs.
            let signed = |p: &str| {
                format!(
                    "{base}{p}{}",
                    signed_query(&*app, &repo.name, &format!("{}{p}", label_of(base)))
                )
            };
            // The keys that signed this version's sums, kept with it
            // ([`crate::KEYS`]; both during a rotation of the key, the
            // client checking the sums with the one it finds), not
            // those that sign now: a label's version signed before a
            // rotation ended, or before its key was deleted, is
            // checked with its own.
            let (app2, view) = (app.clone(), v.served());
            let at = format!("{dir}/{}", crate::KEYS);
            let kept = pkgpod_proto::client::spawn_blocking(move || {
                match app2.engine().objects().resolve(&view, &at) {
                    Ok(Some(Entry::Value { value })) if value.is_array() => Ok(value),
                    Ok(_) => {
                        let why = pkgpod_engine::Error::Corrupt(format!("{at}: no keys kept"));
                        Err(app2.failed(&why).unwrap_or_default())
                    }
                    Err(e) => Err(app2.failed(&e).unwrap_or_default()),
                }
            })
            .await
            .unwrap_or_else(|_| Err(Failed::default()));
            let keys = match kept {
                Ok(k) => k,
                Err(e) => return failed(e),
            };
            reply(
                StatusCode::OK,
                json!({
                    "protocols": meta["protocols"],
                    "os": os, "arch": arch,
                    "filename": file,
                    "download_url": signed(&format!("{dir}/{file}")),
                    "shasums_url": signed(&format!("{dir}/SHA256SUMS")),
                    "shasums_signature_url": signed(&format!("{dir}/SHA256SUMS.sig")),
                    "shasum": sha256.hex(),
                    "signing_keys": {"gpg_public_keys": keys},
                }),
            )
        }
        ["v1", "modules", ns, name, system, "versions"] => {
            let found = match leaves(format!("modules/{ns}/{name}/{system}")).await {
                Ok(f) => f,
                Err(e) => return failed(e),
            };
            if found.is_empty() {
                return not_found();
            }
            let versions: Vec<String> = found
                .iter()
                .filter_map(|(_, e)| match e {
                    Entry::Blob { meta, .. } => Some(s(meta, "version")),
                    _ => None,
                })
                .collect();
            reply(StatusCode::OK, crate::module_versions(&versions))
        }
        ["v1", "modules", ns, name, system, ver, "download"] => {
            let path = format!("modules/{ns}/{name}/{system}/{ver}.tar.gz");
            match leaves(path.clone()).await {
                Ok(f) if f.is_empty() => return not_found(),
                Ok(_) => {}
                Err(e) => return failed(e),
            }
            // go-getter takes the archive's type from its extension; it
            // sends no token: a signed URL.
            let q = signed_query(&*app, &repo.name, &format!("{}{path}", label_of(base)));
            let mut r = pkgpod_proto::reply::status(StatusCode::NO_CONTENT);
            if let Ok(h) = HeaderValue::from_str(&format!("{base}{path}{q}")) {
                r.headers_mut().insert("X-Terraform-Get", h);
            }
            r
        }
        _ => {
            // The packages, sums and signatures: from the served tree.
            let path = rel.join("/");
            let (app2, view) = (app.clone(), v.served());
            let found = pkgpod_proto::client::spawn_blocking(move || {
                match app2.engine().objects().resolve(&view, &path) {
                    Err(pkgpod_engine::Error::Invalid(_)) => Ok(None),
                    r => r.map_err(|e| app2.failed(&e).unwrap_or_default()),
                }
            })
            .await
            .unwrap_or_else(|_| Err(Failed::default()));
            let found = match found {
                Ok(f) => f,
                Err(e) => return failed(e),
            };
            match found {
                Some(Entry::Blob { sha256, .. }) if !rel.iter().any(|x| x.starts_with('_')) => {
                    // A provider version's sums, made beside its
                    // packages: refused with them, as files of that
                    // version (the packages are, by their blobs).
                    if let Some((n, ver)) = crate::sums_of(&rel.join("/")) {
                        let (app2, r2) = (app.clone(), repo.clone());
                        let no = pkgpod_proto::client::spawn_blocking(move || {
                            app2.withheld(&r2, Some(&sha256), Some((&n, &ver)))
                        })
                        .await
                        .unwrap_or_else(|_| Some(failed(Failed::default())));
                        if let Some(no) = no {
                            return no;
                        }
                    }
                    let name = rel.last().cloned().unwrap_or_default();
                    app.serve_counted(repo, "", repo.store().path(&sha256), sha256, &name, req)
                        .await
                }
                _ => not_found(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hmac_rfc4231_case_2() {
        let m = super::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// A key longer than a block is hashed first (RFC 4231, case 6).
    #[test]
    fn hmac_rfc4231_case_6() {
        let m = super::hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}
