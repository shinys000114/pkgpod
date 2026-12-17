// SPDX-License-Identifier: AGPL-3.0-only
//! Startup inputs are independent of repository configuration. Only the named
//! file is re-read for a preview. Flag and environment overrides stay fixed.
use super::{App, Service, distribution, error::ApiResult, passkeys, source, tls};
use axum::{Json, extract::State};
use pkgpod_model::{StartupEntry, StartupReport};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Read},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
};

const DEFAULT_PATH: &str = "/etc/pkgpod/pkgpod.toml";
const MAX_CONFIG: u64 = 256 * 1024;

#[derive(Clone, Default, clap::Args, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Flags {
    /// Explicit TOML file. Otherwise PKGPOD_CONFIG or /etc/pkgpod/pkgpod.toml.
    #[arg(long)]
    #[serde(skip)]
    pub config: Option<PathBuf>,
    /// New or existing local data directory.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// Require distinct HTTPS origins, separate listeners and an initialized catalog.
    #[arg(long, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub production: Option<bool>,
    /// Canonical external HTTPS origin of the production console and API.
    #[arg(long)]
    pub management_origin: Option<String>,
    /// Management listener (default 127.0.0.1:9090).
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// Bind both 127.0.0.1 and ::1 on each configured listener port.
    #[arg(long, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub dual_stack: Option<bool>,
    /// Wait up to this many seconds for HTTP requests after a stop signal (1–3600).
    #[arg(long)]
    pub shutdown_seconds: Option<u64>,
    /// Separate package, share, WebDAV and OCI listener.
    #[arg(long)]
    pub distribution_listen: Option<SocketAddr>,
    /// Public origin of the separate distribution listener, used for share links.
    #[arg(long)]
    pub distribution_origin: Option<String>,
    /// Startup messages: info or warn.
    #[arg(long)]
    pub log: Option<String>,
    /// Optional OIDC browser sign-in configuration file.
    #[arg(long)]
    pub oidc_config: Option<PathBuf>,
    /// Browser origin for passkey sign-in.
    #[arg(long)]
    pub passkey_origin: Option<String>,
    /// Prepare queued refreshes in a short-lived child before committing them.
    #[arg(long, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub isolate_sync: Option<bool>,
    /// Leave scheduled refreshes to a separate pkgpod worker.
    #[arg(long, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub external_worker: Option<bool>,
    /// Space to leave free on each object volume in bytes.
    #[arg(long)]
    pub reserve_bytes: Option<u64>,
    /// Additional pre-mounted object root. Repeat for multiple volumes.
    #[arg(long)]
    pub volume: Option<Vec<PathBuf>>,
    /// Existing SSD directory for verified read-through copies.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,
    /// Maximum cached payload bytes.
    #[arg(long)]
    pub cache_bytes: Option<u64>,
    /// TOML limits shared by matching downloads, uploads and upstream reads.
    #[arg(long)]
    pub bandwidth: Option<PathBuf>,
    /// Optional TOML calendar for named source refreshes.
    #[arg(long)]
    pub sync_schedule: Option<PathBuf>,
    /// Server-local policy for rsync staging and registry access.
    #[arg(long)]
    pub upstream_config: Option<PathBuf>,
    /// Approved base URL ending in /. Repeat as needed.
    #[arg(long)]
    pub allow_upstream: Option<Vec<String>>,
    /// Advertise HTTPS behind a proxy preserving Host.
    #[arg(long, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub public_https: Option<bool>,
    /// PEM certificate chain for direct HTTPS.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key file for direct HTTPS.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    /// Check this DNS name or IP against the default TLS certificate.
    #[arg(long)]
    pub tls_name: Option<String>,
    /// Additional exact DNS name and PEM files. Repeat for more names.
    #[arg(long, value_name = "NAME=CERT,KEY")]
    pub tls_sni: Option<Vec<String>>,
    /// Recheck PEM files for new connections at this interval (1-86400 seconds).
    /// Existing connections stay open. Name and path changes require restart.
    #[arg(long)]
    pub tls_reload_seconds: Option<u64>,
    /// Comma-separated expiry warning thresholds in days (default 30,14,7,1).
    #[arg(long)]
    pub tls_warn_days: Option<String>,
}

#[derive(Clone)]
pub struct Startup {
    input: Flags,
    pub effective: Flags,
    pub report: StartupReport,
}

fn kind(key: &str) -> &'static str {
    match key {
        "listen" | "distribution_listen" => "IP:port (external binding requires production TLS)",
        "reserve_bytes" => "bytes >= 0",
        "shutdown_seconds" => "seconds (1-3600)",
        "cache_bytes" => "bytes > 0",
        "production" | "dual_stack" | "external_worker" | "isolate_sync" | "public_https" => {
            "true or false"
        }
        "log" => "info or warn",
        "volume" => "array of directory paths",
        "tls_sni" => "array of NAME=CERT,KEY strings",
        "tls_name" => "default certificate DNS name or IP",
        "tls_reload_seconds" => "interval in seconds (1-86400)",
        "tls_warn_days" => "comma-separated positive days",
        "allow_upstream" => "array of HTTP(S) or rsync base URLs ending in /",
        "passkey_origin" | "management_origin" | "distribution_origin" => "HTTP(S) origin",
        _ => "nonempty filesystem path",
    }
}

fn environment(key: &str, value: String) -> Option<Value> {
    if value.trim().is_empty() {
        return None;
    }
    match key {
        "tls_reload_seconds" | "shutdown_seconds" | "reserve_bytes" | "cache_bytes" => {
            value.parse::<u64>().ok().map(Value::from)
        }
        "dual_stack" | "public_https" | "isolate_sync" | "external_worker" => {
            value.parse::<bool>().ok().map(Value::from)
        }
        "volume" | "allow_upstream" | "tls_sni" => serde_json::from_str::<Vec<String>>(&value)
            .ok()
            .map(Value::from),
        _ => Some(Value::from(value)),
    }
}

fn valid(key: &str, value: &Value) -> bool {
    let text = value.as_str().unwrap_or_default();
    let nonempty = |s: &str| !s.trim().is_empty() && !s.chars().any(char::is_control);
    match key {
        "listen" | "distribution_listen" => text.parse::<SocketAddr>().is_ok(),
        "log" => matches!(text, "info" | "warn"),
        "reserve_bytes" => value.is_u64(),
        "shutdown_seconds" => value.as_u64().is_some_and(|n| (1..=3600).contains(&n)),
        "cache_bytes" => value.as_u64().is_some_and(|v| v > 0),
        "production" | "dual_stack" | "external_worker" | "isolate_sync" | "public_https" => {
            value.is_boolean()
        }
        "tls_reload_seconds" => value.as_u64().is_some_and(|v| (1..=86400).contains(&v)),
        "tls_name" => tls::valid_name(text),
        "tls_warn_days" => tls::warning_days(text).is_ok(),
        "tls_sni" => value.as_array().is_some_and(|items| {
            items.iter().all(|v| {
                v.as_str()
                    .is_some_and(|s| nonempty(s) && tls::sni_name(s).is_some())
            })
        }),
        "volume" | "allow_upstream" => value.as_array().is_some_and(|items| {
            items.iter().all(|v| {
                v.as_str()
                    .is_some_and(|s| nonempty(s) && (key == "volume" || source::base(s).is_some()))
            })
        }),
        "passkey_origin" => passkeys::Provider::new(text).is_ok(),
        "management_origin" | "distribution_origin" => reqwest::Url::parse(text).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == text
        }),
        _ => nonempty(text),
    }
}

fn display(key: &str, value: &Value) -> Option<String> {
    if value.is_null() {
        return None;
    }
    Some(match key {
        "allow_upstream" => format!("{} URL(s)", value.as_array()?.len()),
        "tls_key" => "[file]".into(),
        "tls_sni" => value
            .as_array()?
            .iter()
            .filter_map(|v| tls::sni_name(v.as_str()?))
            .collect::<Vec<_>>()
            .join(", "),
        _ => value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string()),
    })
}

fn file(path: &Path, required: bool, known: &Value) -> Result<Option<Value>, String> {
    let name = path.display();
    let mut text = String::new();
    let f = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if !required && e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{name}: cannot read configuration file ({e})")),
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!("{name}: expected a regular configuration file"));
    }
    f.take(MAX_CONFIG + 1)
        .read_to_string(&mut text)
        .map_err(|_| format!("{name}: expected UTF-8 TOML"))?;
    if text.len() as u64 > MAX_CONFIG {
        return Err(format!("{name}: limit configuration to 256 KiB"));
    }
    // TOML parse errors can quote user-supplied credentials. Report a location
    // and remediation without reproducing source lines or values.
    let line = |at: usize| {
        text.as_bytes()[..at.min(text.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    };
    let mut table = toml::from_str::<toml::Table>(&text).map_err(|e| {
        format!(
            "{name}:{}: invalid TOML, check syntax and duplicate keys",
            line(e.span().map_or(0, |s| s.start))
        )
    })?;
    if table
        .remove("version")
        .is_some_and(|v| v.as_integer() != Some(1))
    {
        return Err(format!("{name}: unsupported version, specify version = 1"));
    }
    for (key, value) in &table {
        let at = text
            .lines()
            .position(|s| s.trim_start().starts_with(key))
            .map_or(1, |i| i + 1);
        if known.get(key).is_none() {
            return Err(format!(
                "{name}:{at}: remove unknown key {key:?}, see pkgpod config show --help"
            ));
        }
        // Check TOML types before converting to JSON. In particular, NaN
        // and infinity become null in JSON and could be mistaken for omission.
        let supported = match value {
            toml::Value::Array(items) => items.iter().all(|v| v.is_str()),
            toml::Value::Integer(_) | toml::Value::String(_) | toml::Value::Boolean(_) => true,
            _ => false,
        };
        if !supported {
            return Err(format!("{name}:{at}: {key} requires {}", kind(key)));
        }
    }
    serde_json::to_value(table)
        .map(Some)
        .map_err(|_| format!("{name}: invalid TOML value"))
}

impl Flags {
    pub fn load(self) -> Result<Startup, String> {
        let (path, origin) = if let Some(path) = &self.config {
            (path.clone(), "cli")
        } else if let Some(path) = env::var_os("PKGPOD_CONFIG") {
            (PathBuf::from(path), "environment")
        } else {
            (PathBuf::from(DEFAULT_PATH), "default")
        };
        let cli = serde_json::to_value(&self).map_err(|_| "Use UTF-8 startup paths")?;
        let saved = file(&path, origin != "default", &cli)?;
        let mut report = StartupReport {
            config: path.display().to_string(),
            config_source: origin.into(),
            present: saved.is_some(),
            check: "syntax".into(),
            error: None,
            settings: vec![],
            management: None,
            distribution: None,
        };
        let defaults = json!({"production":false,"listen":"127.0.0.1:9090","dual_stack":false,"shutdown_seconds":30,"reserve_bytes":0,"log":"info",
            "external_worker":false,"isolate_sync":false,"public_https":false,"volume":[],"allow_upstream":[]});
        let mut merged = json!({});
        for (key, explicit) in cli.as_object().expect("flags object") {
            let variable = format!("PKGPOD_{}", key.to_ascii_uppercase());
            let invalid = || format!("{variable} requires {}", kind(key));
            let supplied = env::var_os(&variable)
                .map(|s| {
                    environment(key, s.into_string().map_err(|_| invalid())?).ok_or_else(invalid)
                })
                .transpose()?;
            let stored = saved
                .as_ref()
                .and_then(|v| v.get(key))
                .unwrap_or(&Value::Null);
            let mut chosen = &Value::Null;
            let mut source = "unset";
            let mut overridden = vec![];
            for (label, value) in [
                ("cli", explicit),
                ("environment", supplied.as_ref().unwrap_or(&Value::Null)),
                ("file", stored),
                ("default", &defaults[key]),
            ] {
                if value.is_null() {
                    continue;
                }
                if !valid(key, value) {
                    let location = match label {
                        "file" => report.config.as_str(),
                        "environment" => &variable,
                        _ => label,
                    };
                    return Err(format!("{location}: {key} requires {}", kind(key)));
                }
                if source == "unset" {
                    chosen = value;
                    source = label;
                } else if label != "default" {
                    overridden.push(format!(
                        "{label}={}",
                        display(key, value).unwrap_or_default()
                    ));
                }
            }
            merged[key] = chosen.clone();
            report.settings.push(StartupEntry {
                name: key.clone(),
                format: kind(key).into(),
                environment: variable,
                saved: display(key, stored),
                active: None,
                next: display(key, chosen),
                source: source.into(),
                active_source: None,
                changed: false,
                overridden,
                applies: "restart".into(),
            });
        }
        let effective: Flags =
            serde_json::from_value(merged).map_err(|_| "Invalid startup configuration")?;
        effective.validate()?;
        Ok(Startup {
            input: self,
            effective,
            report,
        })
    }

    fn validate_deployment(&self) -> Result<(), String> {
        let external = self
            .listen
            .into_iter()
            .chain(self.distribution_listen)
            .any(|a| !a.ip().is_loopback());
        let production = self.production == Some(true);
        if external && (!production || self.tls_cert.is_none()) {
            return Err("Non-loopback listeners require --production and direct TLS".into());
        }
        if !production {
            if self.management_origin.is_some() {
                return Err("--management-origin requires --production".into());
            }
            return Ok(());
        }
        if self.public_https != Some(true) && self.tls_cert.is_none() {
            return Err(
                "Production requires direct TLS or a loopback HTTPS reverse proxy (--public-https)"
                    .into(),
            );
        }
        let origin = |raw: Option<&str>| {
            raw.and_then(|v| reqwest::Url::parse(v).ok())
                .filter(|u| u.scheme() == "https" && u.host().is_some() && u.port() != Some(0))
                .ok_or("Production requires HTTPS --management-origin and --distribution-origin")
        };
        let admin = origin(self.management_origin.as_deref())?;
        let public = origin(self.distribution_origin.as_deref())?;
        if self.distribution_listen.is_none() || admin.host() == public.host() {
            return Err("Use separate production listeners and distinct hostnames".into());
        }
        if self
            .passkey_origin
            .as_ref()
            .is_some_and(|o| o != admin.origin().ascii_serialization().as_str())
        {
            return Err("Passkey origin must match the management origin".into());
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        if self.data_dir.is_none() {
            return Err("Specify --data-dir, PKGPOD_DATA_DIR or data_dir in TOML".into());
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err("Specify both --tls-cert and --tls-key".into());
        }
        if self.public_https == Some(true) && self.tls_cert.is_some() {
            return Err("Choose either --public-https or direct TLS".into());
        }
        if self.isolate_sync == Some(true)
            && (self.external_worker == Some(true) || self.bandwidth.is_some())
        {
            return Err(
                "Isolated sync requires the built-in scheduler and no shared bandwidth policy"
                    .into(),
            );
        }
        self.validate_deployment()?;
        source::policy::Policies::load(self.upstream_config.as_deref())?;
        tls::validate(self)?;
        super::schedule::Calendar::load(self.sync_schedule.as_deref())?;
        super::traffic::Policy::load(self.bandwidth.as_deref())?;
        if self.cache_dir.is_some() != self.cache_bytes.is_some() {
            return Err("Specify both --cache-dir and --cache-bytes".into());
        }
        if self.dual_stack == Some(true) {
            for addr in self.listen.into_iter().chain(self.distribution_listen) {
                super::endpoints::peer(addr).map_err(|e| e.to_string())?;
            }
        }
        if let Some(addr) = self.distribution_listen {
            if addr.port() != 0
                && self.listen.is_some_and(|main| {
                    main == addr || (self.dual_stack == Some(true) && main.port() == addr.port())
                })
            {
                return Err("Choose distinct management and distribution listeners".into());
            }
        } else if self.distribution_origin.is_some() {
            return Err("Specify --distribution-listen for --distribution-origin".into());
        }
        Ok(())
    }
}

impl Startup {
    pub fn check_host(&mut self) -> Result<(), String> {
        let f = &self.effective;
        let data = f.data_dir.as_ref().expect("validated data directory");
        pkgpod_storage::check_layout(
            data,
            f.volume.as_deref().unwrap_or_default(),
            f.cache_dir.as_deref(),
        )
        .map_err(|e| format!("{}: {e}", data.display()))?;
        let mut sockets = vec![];
        for addr in f.listen.into_iter().chain(f.distribution_listen) {
            let socket = TcpListener::bind(addr).map_err(|e| format!("Cannot bind {addr}: {e}"))?;
            if f.dual_stack == Some(true) {
                let other = socket
                    .local_addr()
                    .and_then(super::endpoints::peer)
                    .map_err(|e| e.to_string())?;
                sockets.push(
                    TcpListener::bind(other).map_err(|e| format!("Cannot bind {other}: {e}"))?,
                );
            }
            sockets.push(socket);
        }
        if let Some(summary) = tls::check(f)?
            && let Some(row) = self
                .report
                .settings
                .iter_mut()
                .find(|r| r.name == "tls_cert")
        {
            row.next = Some(format!(
                "{} ({summary})",
                row.next.as_deref().unwrap_or_default()
            ));
        }
        self.report.check = "host".into();
        Ok(())
    }

    pub(super) fn distribution_origin(&self) -> &str {
        self.effective
            .distribution_origin
            .as_deref()
            .or(self.report.distribution.as_deref())
            .unwrap_or_default()
    }

    fn current(&self) -> StartupReport {
        let mut report = match self.input.clone().load() {
            Ok(mut new) => {
                // Compare the actual settings before redaction. Changing a
                // private key reference or a URL can leave its label unchanged.
                let active = json!(self.effective);
                let next = json!(new.effective);
                for row in &mut new.report.settings {
                    row.changed = active[&row.name] != next[&row.name];
                }
                new.report
            }
            Err(error) => {
                let mut report = self.report.clone();
                report.error = Some(error);
                for row in &mut report.settings {
                    row.saved = None;
                    row.next = None;
                    row.source = "invalid".into();
                    row.overridden.clear();
                }
                report
            }
        };
        for row in &mut report.settings {
            if let Some(old) = self.report.settings.iter().find(|old| old.name == row.name) {
                row.active = old.next.clone();
                row.active_source = Some(old.source.clone());
            }
        }
        report.check = "running".into();
        report.management = self.report.management.clone();
        report.distribution = self.report.distribution.clone();
        report
    }
}

pub(super) async fn running(s: Service, State(app): State<App>) -> ApiResult<Json<StartupReport>> {
    distribution::admin(&s).await?;
    tokio::task::spawn_blocking(move || Json(app.startup.current()))
        .await
        .map_err(super::internal)
}
