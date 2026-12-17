// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about = "Versioned files and package repositories")]
struct Options {
    /// Base URL for management commands.
    #[arg(
        long,
        global = true,
        env = "PKGPOD_SERVER",
        default_value = "http://127.0.0.1:9090"
    )]
    server: String,
    /// Print machine-readable responses.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Initialize the first administrator of a local catalog.
    #[cfg(feature = "server")]
    Init {
        #[arg(long)]
        data_dir: std::path::PathBuf,
        #[arg(long)]
        admin: String,
        /// Read the password as one line from standard input.
        #[arg(long, required = true)]
        password_stdin: bool,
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
        #[arg(long)]
        data_dir: std::path::PathBuf,
        #[arg(long)]
        volume: Vec<std::path::PathBuf>,
    },
    /// Back up an existing catalog, all historical objects and signing keys.
    #[cfg(feature = "server")]
    Backup {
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
        #[arg(long)]
        input: std::path::PathBuf,
        #[arg(long)]
        data_dir: std::path::PathBuf,
    },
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
        /// Leave this many bytes free on each object volume.
        #[arg(long, default_value_t = 0)]
        reserve_bytes: u64,
        /// Process all currently due sources and exit. Any failed refresh returns an error.
        #[arg(long)]
        once: bool,
    },
    /// Start the local server on a loopback address.
    #[cfg(feature = "server")]
    Serve {
        /// Browser origin for optional passkey sign-in, e.g. https://packages.example.org.
        #[arg(long)]
        passkey_origin: Option<String>,
        /// Leave scheduled mirror and proxy refreshes to a separate pkgpod worker.
        #[arg(long)]
        external_worker: bool,
        /// Leave this many bytes free on each object volume (0 disables the check).
        #[arg(long, default_value_t = 0)]
        reserve_bytes: u64,
        /// Send signed repository version events to this endpoint.
        #[arg(long, requires = "webhook_key_file")]
        webhook_url: Option<String>,
        /// File containing the webhook signing key.
        #[arg(long, requires = "webhook_url")]
        webhook_key_file: Option<std::path::PathBuf>,
        /// Additional pre-mounted object root. Repeat for multiple volumes.
        #[arg(long)]
        volume: Vec<std::path::PathBuf>,
        /// Existing SSD directory for verified read-through copies.
        #[arg(long, requires = "cache_bytes")]
        cache_dir: Option<std::path::PathBuf>,
        /// Maximum cached payload bytes.
        #[arg(long, requires = "cache_dir")]
        cache_bytes: Option<u64>,
        /// Use a disposable uninitialized catalog without accounts for local tests.
        #[arg(long)]
        dev: bool,
        /// Permit this exact upstream base URL, including trailing slash. Repeat as needed.
        #[arg(long)]
        allow_upstream: Vec<String>,
        /// Advertise HTTPS URLs and secure cookies behind an HTTPS reverse proxy.
        /// The local HTTP listener still requires the proxy to preserve Host.
        #[arg(long, conflicts_with = "tls_cert")]
        public_https: bool,
        /// PEM certificate chain for a direct HTTPS listener.
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<std::path::PathBuf>,
        /// PEM private key for the HTTPS listener.
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<std::path::PathBuf>,
        #[arg(long, default_value = "127.0.0.1:9090")]
        listen: std::net::SocketAddr,
        /// New or existing data directory belonging to the rewrite.
        #[arg(long)]
        data_dir: std::path::PathBuf,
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
    let args = Options::parse();
    match args.cmd {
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
        Action::Check { data_dir, volume } => {
            return report(
                pkgpod_server::backup::check_live(&data_dir, &volume),
                args.json,
            );
        }
        #[cfg(feature = "server")]
        Action::Backup {
            data_dir,
            output,
            volume,
        } => {
            return report(
                pkgpod_server::backup::create(&data_dir, &output, &volume),
                args.json,
            );
        }
        #[cfg(feature = "server")]
        Action::VerifyBackup { input } => {
            return report(pkgpod_server::backup::verify(&input), args.json);
        }
        #[cfg(feature = "server")]
        Action::Restore { input, data_dir } => {
            return report(pkgpod_server::backup::restore(&input, &data_dir), args.json);
        }
        #[cfg(feature = "server")]
        Action::Init {
            data_dir,
            admin,
            password_stdin: _,
        } => {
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
            reserve_bytes,
            once,
        } => {
            match pkgpod_server::worker::run(
                &data_dir,
                &volume,
                &allow_upstream,
                reserve_bytes,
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
        Action::Serve {
            passkey_origin,
            external_worker,
            reserve_bytes,
            webhook_url,
            webhook_key_file,
            listen,
            data_dir,
            volume,
            cache_dir,
            cache_bytes,
            dev,
            allow_upstream,
            public_https,
            tls_cert,
            tls_key,
        } => {
            if let Err(e) = pkgpod_server::serve(
                listen,
                &data_dir,
                dev,
                pkgpod_server::ServeOptions {
                    passkey_origin,
                    external_worker,
                    reserve_bytes,
                    webhook_url,
                    webhook_key_file,
                    upstreams: allow_upstream,
                    public_https,
                    https: tls_cert.zip(tls_key),
                    volumes: volume,
                    cache: cache_dir,
                    cache_bytes: cache_bytes.unwrap_or(0),
                },
            )
            .await
            {
                eprintln!("pkgpod: {e}");
                return ExitCode::FAILURE;
            }
        }
        Action::Client(command) => {
            if let Err(e) = pkgpod_client::run(*command, &args.server, args.json).await {
                eprintln!("{e}");
                return ExitCode::from(e.exit_code);
            }
        }
    }
    ExitCode::SUCCESS
}
