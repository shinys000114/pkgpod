// SPDX-License-Identifier: AGPL-3.0-only
//! Local endpoint preferences. Secrets are supplied separately for each profile.
use crate::http::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, fs, io::Write, path::PathBuf};
use tempfile::NamedTempFile;

tokio::task_local! {pub(crate) static TOKEN_NAME:String;}
pub(crate) fn credential() -> String {
    TOKEN_NAME
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "PKGPOD_TOKEN".into())
}
#[derive(Debug, clap::Subcommand)]
pub enum Profile {
    /// Save an HTTP(S) endpoint without credentials. Use PKGPOD_TOKEN_NAME for the selected NAME.
    Add { name: String, url: String },
    /// Select a saved profile. A server URL from --server or PKGPOD_SERVER overrides it.
    Use { name: String },
    /// List endpoints and the current default. Never displays token values.
    List,
    /// Stop selecting the current profile.
    Clear,
    /// Remove a saved endpoint.
    Remove { name: String },
}
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    active: Option<String>,
    endpoints: BTreeMap<String, String>,
}
fn file() -> Result<PathBuf> {
    if let Some(p) = env::var_os("PKGPOD_PROFILES") {
        return Ok(p.into());
    }
    let dir = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
        .ok_or_else(|| Error::input("Set PKGPOD_PROFILES"))?;
    Ok(dir.join("pkgpod/profiles.json"))
}
fn check(name: &str, url: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::input(
            "Profile names use 1–48 lowercase letters, digits or underscores",
        ));
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| Error::input("Invalid profile URL"))?;
    if !matches!(parsed.scheme(), "https" | "http")
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || url.chars().any(char::is_control)
    {
        return Err(Error::input(
            "Use an HTTP(S) endpoint without credentials, query or fragment",
        ));
    }
    Ok(())
}
fn load() -> Result<Profiles> {
    let data = match fs::read(file()?) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Profiles::default()),
        Err(e) => return Err(e.into()),
    };
    let parsed: Profiles =
        serde_json::from_slice(&data).map_err(|_| Error::input("Invalid profiles file"))?;
    for (k, v) in &parsed.endpoints {
        check(k, v)?;
    }
    Ok(parsed)
}
pub fn run(cmd: Profile, json: bool) -> Result<()> {
    let mut config = load()?;
    let mut save = true;
    match cmd {
        Profile::Add { name, url } => {
            check(&name, &url)?;
            if config.endpoints.insert(name, url).is_some() {
                return Err(Error::conflict(
                    "Profile exists. Remove it before changing its endpoint.",
                ));
            }
        }
        Profile::Use { name } => {
            if !config.endpoints.contains_key(&name) {
                return Err(Error::input("Unknown profile"));
            }
            config.active = Some(name);
        }
        Profile::List => save = false,
        Profile::Clear => config.active = None,
        Profile::Remove { name } => {
            if config.endpoints.remove(&name).is_none() {
                return Err(Error::input("Unknown profile"));
            }
            if config.active.as_ref() == Some(&name) {
                config.active = None
            }
        }
    }
    if save {
        let path = file()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        writeln!(tmp, "{}", serde_json::json!(&config))?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| Error::from(e.error))?;
    }
    if json {
        return crate::display::print_json(&config);
    }
    for (key, url) in config.endpoints {
        println!(
            "{} {key}\t{url}\tPKGPOD_TOKEN_{}",
            if config.active.as_ref() == Some(&key) {
                "*"
            } else {
                " "
            },
            key.to_ascii_uppercase()
        );
    }
    Ok(())
}
pub fn resolve(selected: Option<String>) -> Result<Option<(String, String)>> {
    if selected.is_none() && env::var_os("PKGPOD_PROFILES").is_none() && file().is_err() {
        return Ok(None);
    }
    let mut p = load()?;
    let Some(name) = selected.or(p.active) else {
        return Ok(None);
    };
    let url = p
        .endpoints
        .remove(&name)
        .ok_or_else(|| Error::input("Unknown profile"))?;
    let key = format!("PKGPOD_TOKEN_{}", name.to_ascii_uppercase());
    if env::var_os("PKGPOD_TOKEN").is_some_and(|t| !t.is_empty()) && env::var_os(&key).is_none() {
        return Err(Error::input(format!(
            "Set {key} for this profile or unset PKGPOD_TOKEN"
        )));
    }
    Ok(Some((url, key)))
}
