// SPDX-License-Identifier: AGPL-3.0-only

//! The CLI from the server: the management listener hands out the
//! `pkgpod` command for Linux on x86_64 and aarch64 ([`PLATFORMS`]),
//! each with its SHA-256, and an install script that picks the one for
//! its machine. The builds are the client alone (built without the
//! server), which the server's package puts in `cli_dir`; where the
//! server's own platform has none there (a development build, a binary
//! copied by hand), the running binary is the command too. A CI job gets
//! a CLI of the server's own version in one line, nothing else to fetch:
//!
//! ```sh
//! curl -fsSL https://pkg.example.org/cli/install.sh | sh
//! ```

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::App;

/// The platforms a client is handed out for, as `uname -s`/`uname -m`
/// name them in lower case: the paths `/cli/pkgpod-<platform>` and the
/// files `<cli_dir>/pkgpod-<platform>`. Never a name a request gives.
pub const PLATFORMS: [&str; 2] = ["linux-x86_64", "linux-aarch64"];

/// The running binary: `/proc/self/exe` stays the running file even
/// after the one at its path has been replaced.
fn exe() -> PathBuf {
    let proc = PathBuf::from("/proc/self/exe");
    if proc.exists() {
        proc
    } else {
        std::env::current_exe().unwrap_or(proc)
    }
}

/// `linux-x86_64`, as `uname -s`/`uname -m` name it in lower case.
pub fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// The server's own platform, kept.
fn own() -> &'static str {
    static OWN: OnceLock<String> = OnceLock::new();
    OWN.get_or_init(platform)
}

/// The platforms handed out: [`PLATFORMS`], and the server's own where
/// it is another (its own binary is the command there).
fn platforms() -> Vec<&'static str> {
    let mut v = PLATFORMS.to_vec();
    if !v.contains(&own()) {
        v.push(own());
    }
    v
}

/// Where the command for `platform` is fetched from `b` (the console's
/// address): `/cli/pkgpod-<platform>`, or for a server's own platform
/// that is not one of [`PLATFORMS`], `/cli/pkgpod`.
fn url_of(b: &str, platform: &str) -> String {
    match PLATFORMS.contains(&platform) {
        true => format!("{b}/cli/pkgpod-{platform}"),
        false => format!("{b}/cli/pkgpod"),
    }
}

/// The command handed out for a platform, opened: a client build of
/// `cli_dir`, or the server's own binary.
struct Build {
    platform: &'static str,
    /// A client build (else the server's own binary).
    client: bool,
    file: std::fs::File,
    sha256: String,
    size: u64,
}

/// The command for `platform` (one of [`platforms`]) as `cli_dir` has
/// it, else for the server's own platform its own binary; None where
/// neither is there (or reads).
fn build(cli_dir: &Path, platform: &'static str) -> Option<Build> {
    let (path, client) = match cli_dir.join(format!("pkgpod-{platform}")) {
        p if p.is_file() => (p, true),
        _ if platform == own() => (exe(), false),
        _ => return None,
    };
    let mut file = std::fs::File::open(path).ok()?;
    let (sha256, size) = digest(&mut file).ok()?;
    Some(Build {
        platform,
        client,
        file,
        sha256,
        size,
    })
}

/// Every platform's command, in the order of [`platforms`].
fn builds(cli_dir: &Path) -> Vec<Build> {
    platforms()
        .into_iter()
        .filter_map(|p| build(cli_dir, p))
        .collect()
}

/// The SHA-256 and size of open file `f`, which is read again only when
/// it is another file than the last time (the files of `cli_dir` are
/// replaced with the server running: by inode, size and time); `f` is
/// left at its start.
fn digest(f: &mut std::fs::File) -> std::io::Result<(String, u64)> {
    use std::io::{Read, Seek};
    use std::os::unix::fs::MetadataExt;
    type Key = (u64, u64, u64, i64, i64);
    static SEEN: Mutex<Option<HashMap<Key, String>>> = Mutex::new(None);
    let m = f.metadata()?;
    let key = (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
    let seen = |k: &Key| SEEN.lock().ok()?.as_ref()?.get(k).cloned();
    if let Some(sha) = seen(&key) {
        return Ok((sha, m.len()));
    }
    let mut h = sha2::Sha256::new();
    let (mut buf, mut n) = (vec![0u8; 1 << 20], 0u64);
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    f.rewind()?;
    let sha: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if let Ok(mut s) = SEEN.lock() {
        s.get_or_insert_with(HashMap::new).insert(key, sha.clone());
    }
    Ok((sha, n))
}

/// The server setting `console_url`: the console's and API's public
/// address (`https://pkg.example.org`), used in what the server hands out
/// instead of the address a request names.
pub fn console_url(app: &App) -> Option<String> {
    crate::ops::settings::CONSOLE_URL.text(&app.db)
}

/// The server setting `ci_action`: where the pkgpod GitHub action is
/// (owner/repository@ref), for the CI examples.
pub fn ci_action(app: &App) -> Option<String> {
    crate::ops::settings::CI_ACTION.text(&app.db)
}

/// A console address as set: http(s), a host, no path, query or user.
/// As the install script names it, the host is a plain one.
pub fn check_console_url(v: &str) -> crate::Result<String> {
    pkgpod_base::wire::check_console_url(v).map_err(crate::Error::Invalid)
}

/// An action's place as set: owner/repository[/path]@ref.
pub fn check_ci_action(v: &str) -> crate::Result<String> {
    let v = v.trim();
    let ok_part = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    };
    match v.split_once('@') {
        Some((place, r)) if ok_part(place) && ok_part(r) && place.matches('/').count() >= 1 => {
            Ok(v.to_string())
        }
        _ => Err(crate::Error::Invalid(format!(
            "ci_action {v:?}: owner/repository@ref (owner/pkgpod@master)"
        ))),
    }
}

/// The console's address in what the server hands out: as set, or as
/// the request names it.
pub fn console_base(app: &App, h: &HeaderMap) -> String {
    console_url(app).unwrap_or_else(|| base(h))
}

/// The address the request came to, as the client sees it (behind a
/// proxy, its scheme). A Host that is not a plain host[:port] goes
/// into no script: `localhost` instead.
pub(crate) fn base(h: &HeaderMap) -> String {
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| pkgpod_base::wire::plain_host(h))
        .unwrap_or("localhost");
    let scheme = h
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|s| *s == "https" || *s == "http")
        .unwrap_or("http");
    format!("{scheme}://{host}")
}

/// What CLI the server hands out, and where: the command for the
/// server's own platform (`/cli/pkgpod`) and the install script, then
/// each platform's (`builds`).
pub(crate) async fn cli_info(State(app): State<Arc<App>>, h: HeaderMap) -> Response {
    let b = console_base(&app, &h);
    let dir = app.cfg.cli_dir.clone();
    let all = tokio::task::spawn_blocking(move || builds(&dir))
        .await
        .unwrap_or_default();
    let mine = all.iter().find(|x| x.platform == own());
    let v: Value = json!({
        "version": pkgpod_base::version(),
        "platform": own(),
        "sha256": mine.map(|x| x.sha256.clone()),
        "size": mine.map(|x| x.size),
        "url": format!("{b}/cli/pkgpod"),
        "install": format!("curl -fsSL {b}/cli/install.sh | sh"),
        "builds": all.iter().map(|x| json!({
            "platform": x.platform,
            "sha256": x.sha256,
            "size": x.size,
            "url": url_of(&b, x.platform),
            "client": x.client,
        })).collect::<Vec<_>>(),
    });
    let mut r = axum::Json(v).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `/cli/pkgpod`: the command for the server's own platform.
pub(crate) async fn binary(State(app): State<Arc<App>>) -> Response {
    send(&app, own()).await
}

/// `/cli/pkgpod-linux-x86_64`.
pub(crate) async fn binary_x86_64(State(app): State<Arc<App>>) -> Response {
    send(&app, PLATFORMS[0]).await
}

/// `/cli/pkgpod-linux-aarch64`.
pub(crate) async fn binary_aarch64(State(app): State<Arc<App>>) -> Response {
    send(&app, PLATFORMS[1]).await
}

/// The command for `platform`, or 404 saying it is not here.
async fn send(app: &App, platform: &'static str) -> Response {
    let dir = app.cfg.cli_dir.clone();
    match tokio::task::spawn_blocking(move || build(&dir, platform)).await {
        Ok(Some(b)) => stream(b),
        _ => (
            StatusCode::NOT_FOUND,
            format!("this server has no pkgpod command for {platform}"),
        )
            .into_response(),
    }
}

/// The answer of build `b`: its bytes as a download.
fn stream(b: Build) -> Response {
    let name = format!("pkgpod-{}", b.platform);
    let f = tokio::fs::File::from_std(b.file);
    let mut r = Response::new(Body::from_stream(file_stream(f)));
    let hs = r.headers_mut();
    hs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    hs.insert(header::CONTENT_LENGTH, HeaderValue::from(b.size));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        hs.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("\"{}\"", b.sha256)) {
        hs.insert(header::ETAG, v);
    }
    r
}

/// A file as a stream of chunks.
pub(crate) fn file_stream(
    f: tokio::fs::File,
) -> impl futures_util::Stream<Item = std::io::Result<axum::body::Bytes>> {
    use tokio::io::AsyncReadExt;
    futures_util::stream::unfold(f, |mut f| async move {
        let mut buf = vec![0u8; 256 << 10];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(axum::body::Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    })
}

/// A shell script that fetches the command for its machine's platform,
/// checks its SHA-256 and puts it in `$PKGPOD_BIN` (default
/// `~/.local/bin`).
pub(crate) async fn install_script(State(app): State<Arc<App>>, h: HeaderMap) -> Response {
    let b = console_base(&app, &h);
    let dir = app.cfg.cli_dir.clone();
    let all = tokio::task::spawn_blocking(move || builds(&dir))
        .await
        .unwrap_or_default();
    (
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            // It names an address: no cache keeps one for others.
            (header::CACHE_CONTROL, "no-store"),
        ],
        script(&b, &all),
    )
        .into_response()
}

/// The install script from `b` (the console's address) of the commands
/// `all`.
fn script(b: &str, all: &[Build]) -> String {
    let have: Vec<&str> = all.iter().map(|x| x.platform).collect();
    let cases: String = all
        .iter()
        .map(|x| {
            format!(
                "  {p}) sha={sha}; url=\"{url}\" ;;\n",
                p = x.platform,
                sha = x.sha256,
                url = url_of(b, x.platform),
            )
        })
        .collect();
    format!(
        r#"#!/bin/sh
# Installs the pkgpod command (version {version}) from {b}.
# PKGPOD_BIN: where (default ~/.local/bin).
set -eu
os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
[ "$arch" = arm64 ] && arch=aarch64
case "$os-$arch" in
{cases}  *)
    echo "pkgpod: this server hands out the command for {have}, not $os-$arch" >&2
    exit 1 ;;
esac
dir="${{PKGPOD_BIN:-$HOME/.local/bin}}"
mkdir -p "$dir"
tmp=$(mktemp "$dir/.pkgpod.XXXXXX")
trap 'rm -f "$tmp"' EXIT
curl -fsSL "$url" -o "$tmp"
echo "$sha  $tmp" | sha256sum -c - >/dev/null || {{
  echo "pkgpod: the download does not have the SHA-256 the server gave" >&2
  exit 1
}}
chmod 0755 "$tmp"
mv -f "$tmp" "$dir/pkgpod"
trap - EXIT
echo "pkgpod {version} installed as $dir/pkgpod"
case ":$PATH:" in *":$dir:"*) ;; *) echo "(add $dir to PATH)" ;; esac
"#,
        version = pkgpod_base::version(),
        have = if have.is_empty() {
            "no platform".to_string()
        } else {
            have.join(", ")
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_address_goes_into_the_script() {
        let base_of = |host: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
            base(&h)
        };
        for ok in [
            "pkg.example.org",
            "pkg.example.org:8090",
            "127.0.0.1:8090",
            "[::1]:8090",
            "pkgpod_server:8090",
        ] {
            assert_eq!(base_of(ok), format!("http://{ok}"));
        }
        for bad in [
            "x\"; touch /tmp/pwn; \"",
            "x$(id)",
            "x`id`",
            "x:80/y",
            "x:port",
            "[::1",
            "[x]:1",
            "-x",
            "",
        ] {
            assert_eq!(base_of(bad), "http://localhost", "{bad:?}");
        }
        assert_eq!(
            check_console_url("https://Pkg.Example.org:8443/").unwrap(),
            "https://pkg.example.org:8443"
        );
        assert_eq!(
            check_console_url("http://[::1]:8090").unwrap(),
            "http://[::1]:8090"
        );
        for bad in [
            "https://a$(id).example",
            "https://a'b.example",
            "https://x#y",
            "https://:pw@x.example",
            "https://x.example/path",
        ] {
            assert!(check_console_url(bad).is_err(), "{bad:?}");
        }
    }

    /// The client builds of `cli_dir`, each with its digest, read again
    /// once replaced; the server's own platform without one gets the
    /// running binary; the script picks by platform.
    #[test]
    fn client_builds_of_the_cli_dir() {
        let d = tempfile::tempdir().unwrap();
        let sha = |b: &[u8]| -> String {
            sha2::Sha256::digest(b)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect()
        };
        let none = builds(d.path());
        assert_eq!(none.len(), 1, "the running binary alone");
        assert!(none[0].platform == own() && !none[0].client);
        let own_sha = none[0].sha256.clone();

        for p in PLATFORMS {
            std::fs::write(d.path().join(format!("pkgpod-{p}")), format!("hello {p}")).unwrap();
        }
        let all = builds(d.path());
        for p in PLATFORMS {
            let b = all.iter().find(|b| b.platform == p).unwrap();
            assert!(b.client, "{p}");
            assert_eq!(b.sha256, sha(format!("hello {p}").as_bytes()), "{p}");
        }
        let sh = script("https://pkg.example.org", &all);
        let case = format!(
            "  linux-aarch64) sha={}; url=\"https://pkg.example.org/cli/pkgpod-linux-aarch64\" ;;",
            sha(b"hello linux-aarch64")
        );
        assert!(sh.contains(&case), "{sh}");
        assert!(sh.contains("hands out the command for linux-x86_64, linux-aarch64"));

        // Replaced (renamed over, as a package upgrade does): read again.
        let x86 = d.path().join("pkgpod-linux-x86_64");
        std::fs::write(d.path().join("new"), "acme").unwrap();
        std::fs::rename(d.path().join("new"), &x86).unwrap();
        let b = build(d.path(), PLATFORMS[0]).unwrap();
        assert_eq!((b.sha256, b.size), (sha(b"acme"), 4));
        std::fs::remove_file(&x86).unwrap();
        let b = build(d.path(), PLATFORMS[0]);
        match own() == PLATFORMS[0] {
            true => assert!(b.is_some_and(|b| !b.client && b.sha256 == own_sha)),
            false => assert!(b.is_none()),
        }
    }
}
