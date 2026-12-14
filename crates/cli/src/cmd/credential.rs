// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): pkgpod as docker's credential helper
//! (`docker-credential-pkgpod`, the docker-credential-helpers
//! protocol) and cargo's credential provider (protocol 1): each hands
//! out the credential pkgpod has for this server (`--token`,
//! `PKGPOD_TOKEN`, the saved login) to an address of the server's, and
//! keeps one docker or cargo logs in with as the saved login. No OS
//! keyring. `pkgpod credential install docker|cargo` sets docker or
//! cargo up to ask, keeping what their files hold; `uninstall` undoes
//! it.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use reqwest::Method;
use serde_json::{Map, Value, json};

use super::{Ctx, s, strs};
use crate::client::{CliError, Client, Saved, enc, load_saved, same_server, save};

/// What docker's helpers print where they hold nothing for an address,
/// as docker reads it.
const NOT_FOUND: &str = "credentials not found in native keychain";

/// The name docker runs a helper called pkgpod by.
const DOCKER_HELPER: &str = "docker-credential-pkgpod";

/// `pkgpod credential`.
#[derive(Subcommand)]
pub(crate) enum CredentialCmd {
    /// Docker's credential helper, as docker runs it (also as
    /// docker-credential-pkgpod): get, store, erase or list, the
    /// address or the credentials on standard input.
    Docker {
        #[arg(value_parser = ["get", "store", "erase", "list"])]
        action: String,
    },
    /// Cargo's credential provider (protocol 1), as cargo runs it: the
    /// token for this server's registries; cargo login and logout keep
    /// and forget the saved one.
    Cargo {
        /// Added by cargo when it runs a provider.
        #[arg(long, hide = true)]
        cargo_plugin: bool,
    },
    /// Make docker (credHelpers in ~/.docker/config.json, and
    /// docker-credential-pkgpod next to pkgpod or in ~/.local/bin) or
    /// cargo ([registries.<repo>] credential-provider in
    /// ~/.cargo/config.toml) ask pkgpod for this server's credentials.
    ///
    /// pkgpod credential install cargo --repo crates
    Install {
        #[arg(value_parser = ["docker", "cargo"])]
        tool: String,
        /// For this repository alone (default: every one of the tool's
        /// format you may read).
        #[arg(long, short)]
        repo: Option<String>,
    },
    /// Undo pkgpod credential install: docker's or cargo's entries that
    /// name pkgpod go, the rest stays.
    Uninstall {
        #[arg(value_parser = ["docker", "cargo"])]
        tool: String,
        /// For this repository alone (default: every one).
        #[arg(long, short)]
        repo: Option<String>,
    },
}

/// The arguments pkgpod runs with: run as docker-credential-pkgpod,
/// those of `pkgpod credential docker`; run by cargo as a provider
/// (`pkgpod --cargo-plugin`: the provider's other words come in its
/// requests), those of `pkgpod credential cargo`.
pub(crate) fn argv() -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "--cargo-plugin") {
        args.splice(
            1..2,
            ["credential", "cargo", "--cargo-plugin"].map(Into::into),
        );
    }
    let called = args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .is_some_and(|n| n == DOCKER_HELPER);
    if called {
        args.splice(0..1, ["pkgpod", "credential", "docker"].map(Into::into));
    }
    args
}

/// `pkgpod credential`.
pub(super) fn run(x: &Ctx, cmd: CredentialCmd) -> Result<(), CliError> {
    match cmd {
        CredentialCmd::Docker { action } => docker(x, &action),
        CredentialCmd::Cargo { .. } => cargo(x),
        CredentialCmd::Install { tool, repo } => match tool.as_str() {
            "docker" => docker_install(x, repo.as_deref()),
            _ => cargo_install(x, repo.as_deref()),
        },
        CredentialCmd::Uninstall { tool, repo } => match tool.as_str() {
            "docker" => docker_uninstall(x, repo.as_deref()),
            _ => cargo_uninstall(x, repo.as_deref()),
        },
    }
}

// == which addresses are the server's ==

/// The host of address `a` (a scheme taken as https where it has
/// none), in lower case.
fn host_of(a: &str) -> Option<String> {
    let a = a.trim().trim_start_matches("sparse+");
    let u = match a.contains("://") {
        true => reqwest::Url::parse(a),
        false => reqwest::Url::parse(&format!("https://{a}")),
    };
    u.ok()?.host_str().map(str::to_ascii_lowercase)
}

/// `host[:port]` of address `a`, as docker names a registry.
fn docker_key(a: &str) -> Option<String> {
    let u = reqwest::Url::parse(a.trim()).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

/// The repositories `x` may read, of `format` where given.
fn repos_of(x: &Ctx, format: Option<&str>) -> Result<Vec<Value>, CliError> {
    let v = x.c.get("/api/v1/repos")?;
    Ok(v.as_array()
        .into_iter()
        .flatten()
        .filter(|r| format.is_none_or(|f| r["format"] == f))
        .cloned()
        .collect())
}

/// Whether `host` is the server's: its API's, or of a repository's
/// address (urls) the credential may read.
fn ours(x: &Ctx, host: &str) -> bool {
    if host_of(&x.c.base).as_deref() == Some(host) {
        return true;
    }
    let Ok(repos) = repos_of(x, None) else {
        return false;
    };
    repos
        .iter()
        .flat_map(|r| strs(&r["settings"]["urls"]))
        .any(|u| host_of(&u).as_deref() == Some(host))
}

/// Whether `token` works at the server (`GET /api/v1/me`).
fn works(x: &Ctx, token: &str) -> Result<bool, CliError> {
    let c = Client::new(&x.c.base, Some((token.to_string(), None)))?;
    let (st, _) = c.send_status(Method::GET, "/api/v1/me", &Value::Null)?;
    Ok(st == 200)
}

/// Keeps `token` as the saved login of the server.
fn keep(x: &Ctx, token: &str) -> Result<PathBuf, CliError> {
    save(&Saved {
        url: x.c.base.clone(),
        token: token.to_string(),
        expires: None,
    })
}

/// Forgets the saved login of the server: whether there was one.
fn forget(x: &Ctx) -> Result<bool, CliError> {
    match load_saved() {
        Some(s) if same_server(&s.url, &x.c.base) && !s.token.is_empty() => {
            save(&Saved {
                url: s.url,
                token: String::new(),
                expires: None,
            })?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn stdin_all() -> Result<String, CliError> {
    let mut t = String::new();
    std::io::stdin()
        .read_to_string(&mut t)
        .map_err(|e| CliError::other(format!("reading standard input: {e}")))?;
    Ok(t)
}

// == docker ==

/// Docker's helper: `action` with what docker writes to it.
fn docker(x: &Ctx, action: &str) -> Result<(), CliError> {
    let not_found = |what: &str| {
        println!("{NOT_FOUND}");
        CliError::other(format!("pkgpod has no credential for {what}"))
    };
    match action {
        "get" => {
            let addr = stdin_all()?.trim().to_string();
            let host = host_of(&addr).ok_or_else(|| not_found(&addr))?;
            let token = x.c.token().map(String::from);
            match token {
                Some(t) if ours(x, &host) => {
                    let v = json!({"ServerURL": addr, "Username": "token", "Secret": t});
                    println!("{v}");
                    Ok(())
                }
                _ => Err(not_found(&addr)),
            }
        }
        "store" => {
            let v: Value = serde_json::from_str(&stdin_all()?)
                .map_err(|e| CliError::usage(format!("credentials docker sent: {e}")))?;
            let addr = s(&v["ServerURL"]);
            let (user, secret) = (s(&v["Username"]), s(&v["Secret"]));
            if !host_of(&addr).is_some_and(|h| ours(x, &h)) {
                return Err(CliError::other(format!(
                    "{addr} is no address of {}: pkgpod keeps credentials for it alone",
                    x.c.base
                )));
            }
            // A token as the password; else a user's password, logged
            // in with for a token, as pkgpod login does.
            let token = match works(x, &secret)? {
                true => secret,
                false => login_token(x, &user, &secret)?,
            };
            let p = keep(x, &token)?;
            eprintln!("pkgpod: the token for {addr} saved in {}", p.display());
            Ok(())
        }
        "erase" => {
            let addr = stdin_all()?.trim().to_string();
            match host_of(&addr).is_some_and(|h| ours(x, &h)) && forget(x)? {
                true => {
                    eprintln!(
                        "pkgpod: the saved token for {addr} forgotten (it still works on the server: pkgpod logout deletes it there)"
                    );
                    Ok(())
                }
                false => Err(not_found(&addr)),
            }
        }
        _ => {
            let mut m = Map::new();
            if x.c.token().is_some()
                && let Some(k) = docker_key(&x.c.base)
            {
                m.insert(k, json!("token"));
            }
            println!("{}", Value::Object(m));
            Ok(())
        }
    }
}

/// A login token of `user` by `password` (docker login with a user's
/// password): made as pkgpod login makes one.
fn login_token(x: &Ctx, user: &str, password: &str) -> Result<String, CliError> {
    let c = Client::new(&x.c.base, None)?;
    let body = json!({"user": user, "password": password, "name": super::token_name()});
    let (st, v) = c.post_status("/api/v1/login", &body)?;
    match v["token"].as_str() {
        Some(t) if (200..300).contains(&st) => Ok(t.to_string()),
        _ if v["code"] == "second_factor" => Err(CliError {
            code: 7,
            message: format!(
                "{user} signs in in two steps: log in with pkgpod login, or give docker a token"
            ),
        }),
        _ => Err(c.refusal(st, &v)),
    }
}

/// Docker's config.json: `$DOCKER_CONFIG/config.json`, or
/// `~/.docker/config.json`.
fn docker_config() -> Result<PathBuf, CliError> {
    if let Some(d) = std::env::var_os("DOCKER_CONFIG") {
        return Ok(PathBuf::from(d).join("config.json"));
    }
    Ok(home()?.join(".docker/config.json"))
}

fn home() -> Result<PathBuf, CliError> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| CliError::other("HOME is not set"))
}

/// The JSON object of file `p` (empty where there is none).
fn read_object(p: &Path) -> Result<Map<String, Value>, CliError> {
    let text = match std::fs::read_to_string(p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(e) => return Err(CliError::other(format!("{}: {e}", p.display()))),
    };
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str(&text) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(CliError::other(format!(
            "{}: not a JSON object",
            p.display()
        ))),
        Err(e) => Err(CliError::other(format!("{}: {e}", p.display()))),
    }
}

/// Writes `text` to `p` (where it links to, if a link), its directory
/// made (mode 0700): a new file of mode 0600, an existing one keeping
/// its mode. Written beside it and renamed over it, so a failure leaves
/// the old file whole.
fn write_file(p: &Path, text: &str) -> Result<(), CliError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let err = |e: std::io::Error| CliError::other(format!("{}: {e}", p.display()));
    if let Some(dir) = p.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(err)?;
    }
    let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mode = std::fs::metadata(&p)
        .map(|m| m.permissions().mode() & 0o7777)
        .unwrap_or(0o600);
    let mut tmp = p.clone().into_os_string();
    tmp.push(format!(".pkgpod-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        std::fs::rename(&tmp, &p)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        err(e)
    })
}

/// The registries docker is to ask pkgpod for: repository `repo`'s
/// (its addresses; the server's where it has none), or the server's
/// and every OCI repository's addresses.
fn docker_keys(x: &Ctx, repo: Option<&str>) -> Result<Vec<String>, CliError> {
    let mut keys = Vec::new();
    let urls = match repo {
        Some(r) => {
            let v = x.c.get(&format!("/api/v1/repos/{}", enc(r)))?;
            if v["format"] != "oci" {
                return Err(CliError::usage(format!(
                    "{r} is a {} repository: docker reads oci ones",
                    s(&v["format"])
                )));
            }
            strs(&v["settings"]["urls"])
        }
        None => repos_of(x, Some("oci"))?
            .iter()
            .flat_map(|r| strs(&r["settings"]["urls"]))
            .collect(),
    };
    if repo.is_none() || urls.is_empty() {
        keys.extend(docker_key(&x.c.base));
    }
    for k in urls.iter().filter_map(|u| docker_key(u)) {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    Ok(keys)
}

/// Where docker-credential-pkgpod goes: ~/.local/bin where it is on
/// PATH, else next to pkgpod, else ~/.local/bin.
fn link_dirs() -> Result<Vec<PathBuf>, CliError> {
    let local = home()?.join(".local/bin");
    let on_path =
        std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d == local));
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    let mut dirs = Vec::new();
    if on_path {
        dirs.push(local.clone());
    }
    dirs.extend(exe_dir);
    dirs.push(local);
    Ok(dirs)
}

/// Whether `p` is a link to a pkgpod binary.
fn our_link(p: &Path) -> bool {
    std::fs::read_link(p)
        .ok()
        .is_some_and(|t| t.file_name().is_some_and(|n| n == "pkgpod"))
}

/// Makes docker-credential-pkgpod, a link to this binary: where it is.
fn make_link() -> Result<PathBuf, CliError> {
    let exe =
        std::env::current_exe().map_err(|e| CliError::other(format!("where pkgpod is: {e}")))?;
    let mut last = None;
    for dir in link_dirs()? {
        let p = dir.join(DOCKER_HELPER);
        if our_link(&p) || p.exists() {
            if !our_link(&p) {
                eprintln!("pkgpod: {} is there already: left as it is", p.display());
            }
            return Ok(p);
        }
        let made = std::fs::create_dir_all(&dir).and_then(|_| std::os::unix::fs::symlink(&exe, &p));
        match made {
            Ok(()) => return Ok(p),
            Err(e) => last = Some(format!("{}: {e}", p.display())),
        }
    }
    Err(CliError::other(
        last.unwrap_or_else(|| "no place for the link".into()),
    ))
}

fn docker_install(x: &Ctx, repo: Option<&str>) -> Result<(), CliError> {
    let keys = docker_keys(x, repo)?;
    let p = docker_config()?;
    let mut cfg = read_object(&p)?;
    let helpers = cfg
        .entry("credHelpers")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(helpers) = helpers else {
        return Err(CliError::other(format!(
            "{}: credHelpers is not an object",
            p.display()
        )));
    };
    for k in &keys {
        helpers.insert(k.clone(), json!("pkgpod"));
    }
    // The helper first: a config naming a helper not there would break
    // docker's pulls from these registries.
    let link = make_link()?;
    let text = serde_json::to_string_pretty(&Value::Object(cfg)).expect("json") + "\n";
    write_file(&p, &text)?;
    let on_path = link.parent().is_some_and(|d| {
        std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|e| e == d))
    });
    let v = json!({"tool": "docker", "config": p, "registries": keys, "helper": link, "on_path": on_path});
    x.print(&v, |_| {
        println!(
            "docker asks pkgpod for {} ({}); its helper is {}",
            keys.join(", "),
            p.display(),
            link.display()
        )
    });
    if !on_path {
        eprintln!(
            "warning: {} is not on PATH: docker finds the helper there only once it is",
            link.parent().unwrap_or(Path::new("")).display()
        );
    }
    Ok(())
}

fn docker_uninstall(x: &Ctx, repo: Option<&str>) -> Result<(), CliError> {
    let only = match repo {
        Some(_) => Some(docker_keys(x, repo)?),
        None => None,
    };
    let p = docker_config()?;
    let mut cfg = read_object(&p)?;
    let mut gone = Vec::new();
    if let Some(Value::Object(helpers)) = cfg.get_mut("credHelpers") {
        helpers.retain(|k, v| {
            let ours = v == "pkgpod" && only.as_ref().is_none_or(|o| o.contains(k));
            if ours {
                gone.push(k.clone());
            }
            !ours
        });
        if helpers.is_empty() {
            cfg.remove("credHelpers");
        }
    }
    if !gone.is_empty() {
        let text = serde_json::to_string_pretty(&Value::Object(cfg)).expect("json") + "\n";
        write_file(&p, &text)?;
    }
    // The helper goes with the last registry that names it.
    let mut unlinked = Vec::new();
    let left = read_object(&p)?;
    let named = left
        .get("credHelpers")
        .and_then(Value::as_object)
        .is_some_and(|h| h.values().any(|v| v == "pkgpod"));
    if !named {
        for dir in link_dirs()? {
            let l = dir.join(DOCKER_HELPER);
            if our_link(&l) && !unlinked.contains(&l) && std::fs::remove_file(&l).is_ok() {
                unlinked.push(l);
            }
        }
    }
    let v = json!({"tool": "docker", "config": p, "registries": gone, "unlinked": unlinked});
    x.print(&v, |_| match gone.is_empty() {
        true => println!("docker asked pkgpod for nothing ({})", p.display()),
        false => println!(
            "docker asks pkgpod no more for {} ({})",
            gone.join(", "),
            p.display()
        ),
    });
    Ok(())
}

// == cargo ==

/// A cargo provider's error answer.
fn cargo_err(kind: &str, message: Option<String>) -> Value {
    let mut e = json!({"kind": kind});
    if let Some(m) = message {
        e["message"] = json!(m);
    }
    json!({"Err": e})
}

/// Cargo's provider: the hello, then an answer to each request.
fn cargo(x: &Ctx) -> Result<(), CliError> {
    let io = |e: std::io::Error| CliError::other(format!("talking to cargo: {e}"));
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", json!({"v": [1]})).map_err(io)?;
    out.flush().map_err(io)?;
    // What a login or logout in this run made the token.
    let mut now = None;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(io)?;
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(r) if r["v"] == 1 => cargo_answer(x, &r, &mut now),
            Ok(r) => cargo_err(
                "other",
                Some(format!("unsupported protocol version {}", r["v"])),
            ),
            Err(e) => cargo_err("other", Some(format!("a request pkgpod cannot read: {e}"))),
        };
        writeln!(out, "{answer}").map_err(io)?;
        out.flush().map_err(io)?;
    }
    Ok(())
}

/// The answer to cargo's request `r`; `now` the token a login or a
/// logout of this run left (none of them: the one pkgpod has).
fn cargo_answer(x: &Ctx, r: &Value, now: &mut Option<Option<String>>) -> Value {
    let index = s(&r["registry"]["index-url"]);
    if !host_of(&index).is_some_and(|h| ours(x, &h)) {
        return cargo_err("url-not-supported", None);
    }
    match r["kind"].as_str() {
        Some("get") => match now.clone().unwrap_or_else(|| x.c.token().map(String::from)) {
            Some(t) => json!({"Ok": {
                "kind": "get", "token": t, "cache": "session", "operation_independent": true,
            }}),
            None => cargo_err("not-found", None),
        },
        Some("login") => {
            let Some(token) = r["token"].as_str().filter(|t| !t.trim().is_empty()) else {
                return cargo_err(
                    "other",
                    Some("give the token: cargo login --registry <name> <token>".into()),
                );
            };
            match works(x, token.trim()) {
                Ok(true) => match keep(x, token.trim()) {
                    Ok(_) => {
                        *now = Some(Some(token.trim().to_string()));
                        json!({"Ok": {"kind": "login"}})
                    }
                    Err(e) => cargo_err("other", Some(e.message)),
                },
                Ok(false) => cargo_err(
                    "other",
                    Some(format!("the token is not taken at {}", x.c.base)),
                ),
                Err(e) => cargo_err("other", Some(e.message)),
            }
        }
        Some("logout") => match forget(x) {
            Ok(true) => {
                *now = Some(None);
                json!({"Ok": {"kind": "logout"}})
            }
            Ok(false) => cargo_err("not-found", None),
            Err(e) => cargo_err("other", Some(e.message)),
        },
        _ => cargo_err("operation-not-supported", None),
    }
}

/// Cargo's config.toml: `$CARGO_HOME/config.toml`, or
/// `~/.cargo/config.toml`.
fn cargo_config() -> Result<PathBuf, CliError> {
    if let Some(d) = std::env::var_os("CARGO_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d).join("config.toml"));
    }
    Ok(home()?.join(".cargo/config.toml"))
}

/// A TOML basic string of `t`.
fn toml_str(t: &str) -> String {
    let mut o = String::from("\"");
    for c in t.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if c.is_control() => o.push_str(&format!("\\u{:04X}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// The table name of header line `l` (`[a.b]`), none for another line.
fn header(l: &str) -> Option<String> {
    let t = l.trim();
    let t = t.split_once('#').map_or(t, |(h, _)| h).trim();
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    if inner.starts_with('[') {
        return Some(String::new());
    }
    let parts: Vec<String> = inner
        .split('.')
        .map(|p| p.trim().trim_matches('"').to_string())
        .collect();
    Some(parts.join("."))
}

/// The lines of table `[registries.<name>]` in `lines`: its header's
/// index and the end of its lines.
fn table(lines: &[String], name: &str) -> Option<(usize, usize)> {
    let want = format!("registries.{name}");
    let at = lines
        .iter()
        .position(|l| header(l).as_deref() == Some(&want))?;
    let end = lines[at + 1..]
        .iter()
        .position(|l| header(l).is_some())
        .map_or(lines.len(), |i| at + 1 + i);
    Some((at, end))
}

/// Whether `lines` set registry `name` in a shape other than its own
/// table (dotted keys, an inline table): not edited.
fn other_shape(lines: &[String], name: &str) -> bool {
    let mut current = String::new();
    for l in lines {
        if let Some(h) = header(l) {
            current = h;
            continue;
        }
        let key = l.trim().split(['=', '.']).next().unwrap_or("").trim();
        let key = key.trim_matches('"');
        let dotted = |k: &str| l.trim().trim_start_matches('"').starts_with(k);
        match current.as_str() {
            "" if key == "registries" => return true,
            "registries" if key == name || dotted(name) => return true,
            _ => {}
        }
    }
    false
}

/// The key of line `l` in a table, none for another line.
fn key_of(l: &str) -> Option<&str> {
    let (k, _) = l.split_once('=')?;
    Some(k.trim().trim_matches('"'))
}

fn cargo_install(x: &Ctx, repo: Option<&str>) -> Result<(), CliError> {
    let repos = match repo {
        Some(r) => {
            let v = x.c.get(&format!("/api/v1/repos/{}", enc(r)))?;
            if v["format"] != "cargo" {
                return Err(CliError::usage(format!(
                    "{r} is a {} repository: cargo reads cargo ones",
                    s(&v["format"])
                )));
            }
            vec![v]
        }
        None => repos_of(x, Some("cargo"))?,
    };
    let exe =
        std::env::current_exe().map_err(|e| CliError::other(format!("where pkgpod is: {e}")))?;
    let provider = format!(
        "credential-provider = [{}, \"credential\", \"cargo\"]",
        toml_str(&exe.to_string_lossy())
    );
    let p = cargo_config()?;
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(CliError::other(format!("{}: {e}", p.display()))),
    };
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let (mut done, mut skipped) = (Vec::new(), Vec::new());
    for r in &repos {
        let name = s(&r["name"]);
        let index = strs(&r["settings"]["urls"]).first().map(|u| {
            let u = if u.ends_with('/') {
                u.clone()
            } else {
                format!("{u}/")
            };
            format!("index = {}", toml_str(&format!("sparse+{u}index/")))
        });
        if other_shape(&lines, &name) {
            let lines = [
                Some(format!("[registries.{name}]")),
                index.clone(),
                Some(provider.clone()),
            ];
            let lines: Vec<String> = lines.into_iter().flatten().collect();
            return Err(CliError::other(format!(
                "{}: registry {name} is set in a way pkgpod does not edit; put these there:\n{}",
                p.display(),
                lines.join("\n")
            )));
        }
        match table(&lines, &name) {
            Some((at, end)) => {
                let has = (at + 1..end).find(|&i| key_of(&lines[i]) == Some("credential-provider"));
                match has {
                    Some(i) => lines[i] = provider.clone(),
                    None => lines.insert(at + 1, provider.clone()),
                }
                done.push(name);
            }
            None => match index {
                Some(index) => {
                    if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                        lines.push(String::new());
                    }
                    lines.push(format!("[registries.{name}]"));
                    lines.push(index);
                    lines.push(provider.clone());
                    done.push(name);
                }
                None => skipped.push(name),
            },
        }
    }
    if let (Some(r), true) = (repo, done.is_empty()) {
        return Err(CliError::usage(format!(
            "{r} has no urls, and {} has no [registries.{r}]: give it urls (pkgpod repo set {r} urls=...) or add its index there",
            p.display()
        )));
    }
    if !done.is_empty() {
        write_file(&p, &(lines.join("\n") + "\n"))?;
    }
    let v = json!({"tool": "cargo", "config": p, "registries": done, "skipped": skipped});
    x.print(&v, |_| {
        match done.is_empty() {
            true => println!("cargo asks pkgpod for nothing new ({})", p.display()),
            false => println!(
                "cargo asks pkgpod for {} ({})",
                done.join(", "),
                p.display()
            ),
        }
        if !skipped.is_empty() {
            println!(
                "left out, without urls: {} (give them urls, or their index in {})",
                skipped.join(", "),
                p.display()
            );
        }
    });
    Ok(())
}

fn cargo_uninstall(x: &Ctx, repo: Option<&str>) -> Result<(), CliError> {
    let p = cargo_config()?;
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(CliError::other(format!("{}: {e}", p.display()))),
    };
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut gone = Vec::new();
    let mut current = None;
    let mut i = 0;
    while i < lines.len() {
        if let Some(h) = header(&lines[i]) {
            current = h.strip_prefix("registries.").map(String::from);
        } else if let Some(name) = &current {
            let ours = key_of(&lines[i]) == Some("credential-provider")
                && lines[i].contains("\"credential\", \"cargo\"")
                && repo.is_none_or(|r| r == name);
            if ours {
                lines.remove(i);
                gone.push(name.clone());
                continue;
            }
        }
        i += 1;
    }
    if !gone.is_empty() {
        write_file(&p, &(lines.join("\n") + "\n"))?;
    }
    let v = json!({"tool": "cargo", "config": p, "registries": gone});
    x.print(&v, |_| match gone.is_empty() {
        true => println!("cargo asked pkgpod for nothing ({})", p.display()),
        false => println!(
            "cargo asks pkgpod no more for {} ({})",
            gone.join(", "),
            p.display()
        ),
    });
    Ok(())
}
