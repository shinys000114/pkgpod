// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]
mod creation;
mod discovery;
#[cfg(feature = "server")]
mod recovery;
#[cfg(feature = "server")]
mod storage;
use clap::{Parser, Subcommand};
use std::process::ExitCode;

fn build_version() -> &'static str {
    option_env!("PKGPOD_LONG_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[derive(Parser)]
#[command(
    version,
    long_version = build_version(),
    about = "Versioned files and package repositories",
    before_help = "Start here: pkgpod guide  |  pkgpod --lang ko guide  |  pkgpod guide apt",
    after_help = "Publish     repo create → package upload → distribution preview → distribution publish
Browse      repo show · file list · distribution files · distribution install
Admin       settings list · repo access · job list · source create --help
Automation  --json · PKGPOD_SERVER · PKGPOD_TOKEN"
)]
struct Options {
    /// Base URL for management commands.
    #[arg(long, global = true, conflicts_with = "profile")]
    server: Option<String>,
    /// Use a saved endpoint and its PKGPOD_TOKEN_NAME credential.
    #[arg(long, global = true)]
    profile: Option<String>,
    /// Language for guides and localized output (en or ko).
    #[arg(long,global=true,value_parser=["en","ko"])]
    lang: Option<String>,
    /// Print machine-readable responses.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Action,
}

#[cfg(feature = "server")]
#[derive(Subcommand)]
enum Config {
    /// Check syntax, optionally testing local paths, TLS files and ports.
    Check {
        #[arg(long)]
        host: bool,
        #[command(flatten)]
        flags: Box<pkgpod_server::startup::Flags>,
    },
    /// Show the local settings and the precedence of their sources.
    Show {
        #[command(flatten)]
        flags: Box<pkgpod_server::startup::Flags>,
    },
}

#[cfg(feature = "server")]
fn config_error(message: String, json: bool) -> ExitCode {
    if json {
        eprintln!(
            "{}",
            serde_json::json!({"code":"invalid_config","message":message})
        );
    } else {
        eprintln!("pkgpod: {message}");
    }
    ExitCode::from(2)
}

#[derive(Subcommand)]
enum Action {
    /// Write shell completion code for commands and their immediate subcommands.
    Completion {
        #[arg(value_parser=["bash","zsh","fish","powershell"])]
        shell: String,
    },
    /// Schedule local backups, rehearse recovery and extract selected files.
    #[cfg(feature = "server")]
    Recovery(recovery::Recovery),
    /// Inspect local startup configuration without opening a catalog.
    #[cfg(feature = "server")]
    #[command(subcommand)]
    Config(Config),
    /// Locate, replicate or move verified objects on registered local volumes.
    #[cfg(feature = "server")]
    Storage(storage::Storage),
    /// Initialize the first administrator of a local catalog.
    #[cfg(feature = "server")]
    Init {
        #[arg(long)]
        config: Option<std::path::PathBuf>,
        #[arg(long)]
        data_dir: Option<std::path::PathBuf>,
        #[arg(long)]
        admin: String,
        /// Read the password as one line from standard input.
        #[arg(long, required = true)]
        password_stdin: bool,
    },
    /// Estimate a mirror from a local copy of signed APT indexes without fetching packages.
    #[cfg(feature = "server")]
    InspectApt(pkgpod_server::InspectApt),
    /// Verify exported APT metadata offline against independently recorded values.
    #[cfg(feature = "server")]
    VerifyAptProof {
        #[arg(long)]
        input: std::path::PathBuf,
        #[arg(long)]
        fingerprint: String,
        /// Expected SHA-256 of the original InRelease file.
        #[arg(long)]
        sha256: String,
    },
    /// Register one existing local, unencrypted OpenPGP v4 primary signing key.
    #[cfg(feature = "server")]
    ImportSigningKey {
        #[arg(long)]
        data_dir: std::path::PathBuf,
        /// New key ID. Existing IDs are never replaced.
        #[arg(long)]
        id: String,
        /// Binary or ASCII-armored key file, accessible to the owner only.
        #[arg(long)]
        file: std::path::PathBuf,
        /// Full expected fingerprint in hexadecimal without spaces.
        #[arg(long)]
        fingerprint: String,
    },
    /// Preview or confirm offline removal of unreferenced objects at least 24 hours old.
    #[cfg(feature = "server")]
    Cleanup {
        #[arg(long)]
        data_dir: std::path::PathBuf,
        #[arg(long)]
        volume: Vec<std::path::PathBuf>,
        /// Inspect only. The server and worker must be stopped.
        #[arg(long, required_unless_present = "apply", conflicts_with = "apply")]
        plan: bool,
        /// Recheck and confirm exactly this preview digest.
        #[arg(long, value_name = "DIGEST", required_unless_present = "plan")]
        apply: Option<String>,
    },
    /// Verify a running or stopped catalog, its signing keys and every referenced object.
    #[cfg(feature = "server")]
    Check {
        /// Count missing refetchable proxy objects separately. Verify cached copies.
        #[arg(long)]
        allow_proxy_refetch: bool,
        #[arg(long)]
        data_dir: std::path::PathBuf,
        #[arg(long)]
        volume: Vec<std::path::PathBuf>,
    },
    /// Back up the entire catalog and signing keys, with configurable object coverage.
    #[cfg(feature = "server")]
    Backup {
        #[command(flatten)]
        selection: recovery::BackupSelection,
        #[arg(long)]
        data_dir: std::path::PathBuf,
        #[arg(long)]
        output: std::path::PathBuf,
        /// Additional canonical object roots used by the source server.
        #[arg(long)]
        volume: Vec<std::path::PathBuf>,
    },
    /// Verify a backup before using it for restoration.
    #[cfg(feature = "server")]
    VerifyBackup {
        #[arg(long)]
        input: std::path::PathBuf,
    },
    /// Restore a verified backup into a new data directory.
    #[cfg(feature = "server")]
    Restore {
        #[command(flatten)]
        supplement: recovery::Supplement,
        /// Independent final issuance and delivery ledger from recovery evidence.
        #[arg(long, requires = "apply")]
        evidence: Option<std::path::PathBuf>,
        /// Confirm the exact digest printed by recovery reconcile.
        #[arg(long, value_name = "DIGEST", requires = "evidence")]
        apply: Option<String>,
        #[arg(long)]
        input: std::path::PathBuf,
        #[arg(long)]
        data_dir: std::path::PathBuf,
    },
    #[cfg(feature = "server")]
    #[command(hide = true)]
    PrepareSync,
    /// Run scheduled mirror and proxy refreshes without an HTTP listener.
    #[cfg(feature = "server")]
    Worker {
        /// Existing data directory shared with serve --external-worker.
        #[arg(long)]
        data_dir: std::path::PathBuf,
        /// Additional pre-mounted object root. Repeat for every data volume.
        #[arg(long)]
        volume: Vec<std::path::PathBuf>,
        /// Permit this exact upstream base URL, including trailing slash. Repeat as needed.
        #[arg(long)]
        allow_upstream: Vec<String>,
        /// Policy shared with the server.
        #[arg(long)]
        upstream_config: Option<std::path::PathBuf>,
        /// Leave this many bytes free on each object volume.
        #[arg(long, default_value_t = 0)]
        reserve_bytes: u64,
        /// TOML bandwidth limits for this worker process.
        #[arg(long)]
        bandwidth: Option<std::path::PathBuf>,
        /// Optional TOML calendar shared with the server.
        #[arg(long)]
        sync_schedule: Option<std::path::PathBuf>,
        /// Process all currently due sources and exit. Any failed refresh returns an error.
        #[arg(long)]
        once: bool,
    },
    /// Render a webhook policy against one local JSON event without sending it.
    #[cfg(feature = "server")]
    WebhookPreview {
        #[arg(long)]
        config: std::path::PathBuf,
        #[arg(long)]
        sample: std::path::PathBuf,
    },
    /// Start the server (loopback by default, external binding requires production TLS).
    #[cfg(feature = "server")]
    Serve {
        #[command(flatten)]
        flags: Box<pkgpod_server::startup::Flags>,
        /// Use a disposable uninitialized catalog without accounts for local tests.
        #[arg(long)]
        dev: bool,
        /// Enable Streamable HTTP MCP on the management listener with OAuth resource settings.
        #[arg(long, conflicts_with = "dev", value_name = "TOML")]
        mcp_config: Option<std::path::PathBuf>,
        /// Send signed repository version events to this endpoint.
        #[arg(long, requires = "webhook_key_file")]
        webhook_url: Option<String>,
        /// File containing the webhook signing key.
        #[arg(long, requires = "webhook_url")]
        webhook_key_file: Option<std::path::PathBuf>,
        /// Include reference, channel, job and operation events alongside versions.
        #[arg(long, requires = "webhook_url")]
        webhook_all_events: bool,
        /// Select events and render custom JSON at enqueue time.
        #[arg(long, requires = "webhook_url", conflicts_with = "webhook_all_events")]
        webhook_config: Option<std::path::PathBuf>,
    },
    #[command(flatten)]
    Client(Box<pkgpod_client::Command>),
}

#[cfg(feature = "server")]
fn report(result: Result<pkgpod_server::backup::Report, String>, json: bool) -> ExitCode {
    match result {
        Ok(value) => {
            if json {
                println!("{}", serde_json::json!(value));
            } else {
                println!(
                    "Verified schema {}, {} objects ({} bytes), {} signing keys",
                    value.schema, value.objects, value.object_bytes, value.keys
                );
                if let Some(c) = &value.coverage {
                    println!(
                        "Coverage {:?}, selected repositories {:?}. Entire catalog and key set included.",
                        c.scope.mode, c.scope.repositories
                    );
                    println!(
                        "Omitted: {} external objects ({} bytes), {} refetchable proxy objects ({} bytes)",
                        c.external_objects,
                        c.external_bytes,
                        c.refetchable_objects,
                        c.refetchable_bytes
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({"code":"verification_failed","message":e})
                );
            } else {
                eprintln!("pkgpod: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = discovery::parse(creation::route(std::env::args_os().collect()));
    if let Some(lang) = args.lang.as_deref() {
        pkgpod_client::set_language(lang);
    }
    match args.cmd {
        Action::Completion { shell } => {
            return match discovery::completion(&shell) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("pkgpod: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(feature = "server")]
        Action::InspectApt(plan) => {
            return plan.run(args.json);
        }
        #[cfg(feature = "server")]
        Action::PrepareSync => {
            return match pkgpod_server::prepare_sync().await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("sync preparation failed: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(feature = "server")]
        Action::Recovery(recovery) => return recovery.run(args.json),
        #[cfg(feature = "server")]
        Action::Storage(storage) => return storage.run(args.json),
        #[cfg(feature = "server")]
        Action::Cleanup {
            data_dir,
            volume,
            apply,
            ..
        } => {
            return match pkgpod_server::cleanup::run(&data_dir, &volume, apply.as_deref()) {
                Ok(r) => {
                    if args.json {
                        println!("{}", serde_json::json!(r));
                    } else {
                        println!(
                            "{} {} objects, {} bytes. Plan digest {}",
                            if r.applied { "Removed" } else { "Eligible" },
                            r.objects,
                            r.bytes,
                            r.digest
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if args.json {
                        eprintln!("{}", serde_json::json!(e));
                    } else {
                        eprintln!("pkgpod: {} ({} removed)", e.message, e.removed);
                    }
                    ExitCode::from(match e.code {
                        "plan_changed" => 3,
                        "partial_cleanup" => 9,
                        _ => 1,
                    })
                }
            };
        }
        #[cfg(feature = "server")]
        Action::Check {
            data_dir,
            volume,
            allow_proxy_refetch,
        } => {
            return report(
                pkgpod_server::backup::check_live_with(&data_dir, &volume, allow_proxy_refetch),
                args.json,
            );
        }
        #[cfg(feature = "server")]
        Action::Backup {
            selection,
            data_dir,
            output,
            volume,
        } => {
            return report(
                pkgpod_server::backup::create_scoped(
                    &data_dir,
                    &output,
                    &volume,
                    &selection.scope(),
                ),
                args.json,
            );
        }
        #[cfg(feature = "server")]
        Action::VerifyBackup { input } => {
            return report(pkgpod_server::backup::verify(&input), args.json);
        }
        #[cfg(feature = "server")]
        Action::Restore {
            supplement,
            input,
            data_dir,
            evidence,
            apply,
        } => {
            let review = evidence.as_deref().zip(apply.as_deref());
            if review.is_none() && !args.json {
                eprintln!(
                    "Restoring an isolated copy without issuance evidence. Reconcile a final ledger before reusing existing version addresses."
                );
            }
            return report(
                pkgpod_server::backup::restore_with(
                    &input,
                    &data_dir,
                    review,
                    &supplement.object_root,
                    supplement.allow_proxy_refetch,
                ),
                args.json,
            );
        }
        #[cfg(feature = "server")]
        Action::VerifyAptProof {
            input,
            fingerprint,
            sha256,
        } => match pkgpod_server::verify_apt_proof(&input, &fingerprint, &sha256) {
            Ok(()) if args.json => println!(
                "{}",
                serde_json::json!({"verified":true,"fingerprint":fingerprint,"sha256":sha256})
            ),
            Ok(()) => println!("Verified InRelease {sha256} signed by {fingerprint}"),
            Err(error) => {
                if args.json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"code":"verification_failed","message":error})
                    );
                } else {
                    eprintln!("pkgpod: {error}");
                }
                return ExitCode::FAILURE;
            }
        },
        #[cfg(feature = "server")]
        Action::ImportSigningKey {
            data_dir,
            id,
            file,
            fingerprint,
        } => match pkgpod_server::import_signing_key(&data_dir, &id, &file, &fingerprint) {
            Ok(key) if args.json => println!("{}", serde_json::json!(key)),
            Ok(key) => println!("Registered {} {}", key.id, key.fingerprint),
            Err(error) => {
                if args.json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"code":"key_import_failed","message":error})
                    );
                } else {
                    eprintln!("pkgpod: {error}");
                }
                return ExitCode::FAILURE;
            }
        },
        #[cfg(feature = "server")]
        Action::Config(config) => {
            let (flags, host) = match config {
                Config::Check { flags, host } => (flags, host),
                Config::Show { flags } => (flags, false),
            };
            let mut startup = match flags.load() {
                Ok(s) => s,
                Err(e) => return config_error(e, args.json),
            };
            if host && let Err(e) = startup.check_host() {
                return config_error(e, args.json);
            }
            if let Err(e) = pkgpod_client::print_startup(&startup.report, args.json) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        #[cfg(feature = "server")]
        Action::Init {
            config,
            data_dir,
            admin,
            password_stdin: _,
        } => {
            let input = pkgpod_server::startup::Flags {
                config,
                data_dir,
                ..Default::default()
            };
            let data_dir = match input.load() {
                Ok(s) => s.effective.data_dir.expect("validated directory"),
                Err(e) => return config_error(e, args.json),
            };
            let result = pkgpod_client::read_password()
                .and_then(|password| pkgpod_server::initialize(&data_dir, &admin, &password));
            if let Err(e) = result {
                eprintln!("pkgpod: {e}");
                return ExitCode::FAILURE;
            }
            if args.json {
                println!("{{\"ok\":true}}")
            } else {
                println!("Initialized {admin}")
            };
        }
        #[cfg(feature = "server")]
        Action::Worker {
            data_dir,
            volume,
            allow_upstream,
            upstream_config,
            reserve_bytes,
            bandwidth,
            sync_schedule,
            once,
        } => {
            match pkgpod_server::worker::run(
                &data_dir,
                &volume,
                &allow_upstream,
                upstream_config.as_deref(),
                reserve_bytes,
                bandwidth.as_deref(),
                sync_schedule.as_deref(),
                once,
            )
            .await
            {
                Ok(Some(report)) => {
                    if args.json {
                        println!("{}", serde_json::json!(report));
                    } else {
                        println!(
                            "Checked {} scheduled sources, {} failed",
                            report.checked, report.failed
                        );
                    }
                    if report.failed > 0 {
                        return ExitCode::FAILURE;
                    }
                }
                Ok(None) => (),
                Err(e) => {
                    eprintln!("pkgpod: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        #[cfg(feature = "server")]
        Action::WebhookPreview { config, sample } => {
            match pkgpod_server::WebhookPolicy::load(&config).and_then(|p| p.preview(&sample)) {
                Ok(output) => println!("{output}"),
                Err(e) => return config_error(e, args.json),
            }
        }
        #[cfg(feature = "server")]
        Action::Serve {
            flags,
            dev,
            mcp_config,
            webhook_url,
            webhook_key_file,
            webhook_all_events,
            webhook_config,
        } => {
            let startup = match flags.load() {
                Ok(s) => s,
                Err(e) => return config_error(e, args.json),
            };
            if let Err(e) = pkgpod_server::serve(
                dev,
                pkgpod_server::ServeOptions {
                    startup,
                    mcp_config,
                    webhook_url,
                    webhook_key_file,
                    webhook_all_events,
                    webhook_config,
                },
            )
            .await
            {
                eprintln!("pkgpod: {e}");
                return ExitCode::FAILURE;
            }
        }
        Action::Client(command) => {
            if let Err(e) = pkgpod_client::run_selected(
                *command,
                args.server.or_else(|| {
                    if args.profile.is_none() {
                        std::env::var("PKGPOD_SERVER").ok()
                    } else {
                        None
                    }
                }),
                args.profile,
                args.json,
            )
            .await
            {
                eprintln!("{e}");
                return ExitCode::from(e.exit_code);
            }
        }
    }
    ExitCode::SUCCESS
}
