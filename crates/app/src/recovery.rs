// SPDX-License-Identifier: AGPL-3.0-only
use clap::{Args, Subcommand};
use pkgpod_server::backup::{
    Mode, Scope, reconcile,
    recover::{self, Selection},
    schedule::{self, Policy, Task},
};
use std::{path::PathBuf, process::ExitCode};

#[derive(Clone, Copy, clap::ValueEnum)]
enum BackupMode {
    /// Copy every selected object, including pinned proxy bodies.
    Full,
    /// Keep the entire catalog and all signing keys without object bodies.
    Metadata,
    /// Omit only proxy payloads with a pinned origin. Keep indexes and shared bodies.
    ExcludeProxy,
}

#[derive(Args)]
pub struct BackupSelection {
    #[arg(long, value_enum, default_value = "full")]
    mode: BackupMode,
    /// Limit bodies to this repository's history. Repeatable. Catalog and keys remain global.
    #[arg(long, value_name = "NAME")]
    repo: Vec<String>,
}

impl BackupSelection {
    pub fn scope(self) -> Scope {
        Scope {
            mode: match self.mode {
                BackupMode::Full => Mode::Full,
                BackupMode::Metadata => Mode::Metadata,
                BackupMode::ExcludeProxy => Mode::ExcludeProxy,
            },
            repositories: self.repo,
        }
    }
}

#[derive(Args)]
pub struct Supplement {
    /// Root of a preserved object store containing omitted bodies. Repeatable.
    #[arg(long, value_name = "PATH")]
    pub object_root: Vec<PathBuf>,
    /// Leave omitted refetchable proxy objects for verified download on demand.
    #[arg(long)]
    pub allow_proxy_refetch: bool,
}

#[derive(Args)]
pub struct Recovery {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Review {
    /// Preview without creating or changing a destination.
    #[arg(long, required_unless_present = "apply", conflicts_with = "apply")]
    plan: bool,
    /// Confirm the exact preview digest.
    #[arg(long, value_name = "DIGEST", required_unless_present = "plan")]
    apply: Option<String>,
}

#[derive(Args)]
struct Extract {
    /// Completed backup directory.
    #[arg(long)]
    input: PathBuf,
    /// Publish files/ and recovery.json together under this new directory.
    #[arg(long)]
    output: PathBuf,
    #[arg(long, required_unless_present = "bundle", conflicts_with = "bundle")]
    repo: Option<String>,
    /// Historical version, defaulting to the head in the backup.
    #[arg(long, requires = "repo", conflicts_with = "release")]
    version: Option<u64>,
    /// Select one file or an entire directory ending in /.
    #[arg(long, default_value = "/")]
    path: String,
    /// Select a complete distribution generation with generated files.
    #[arg(long, requires = "repo")]
    release: Option<String>,
    /// Extract every repository at its pinned bundle version.
    #[arg(long)]
    bundle: Option<String>,
    #[command(flatten)]
    review: Review,
}

#[derive(Subcommand)]
enum Command {
    /// Capture final issuance bounds and external job states while the original catalog is available.
    Evidence {
        /// Checked backup to bind to the observation.
        #[arg(long)]
        input: PathBuf,
        /// Original catalog. Stop writes before capturing the final evidence.
        #[arg(long)]
        data_dir: PathBuf,
        /// New independent evidence file outside both directories.
        #[arg(long)]
        output: PathBuf,
    },
    /// Review the post-backup gap, outstanding external work and expected restore actions.
    Reconcile {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        evidence: PathBuf,
    },
    /// Initialize an explicit new schedule directory. Times are UTC.
    Configure {
        #[command(flatten)]
        selection: BackupSelection,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        volume: Vec<PathBuf>,
        /// Maximum acceptable age of the newest valid snapshot.
        #[arg(long)]
        rpo_seconds: u64,
        /// Target duration for an isolated local restore and catalog read.
        #[arg(long)]
        rto_seconds: u64,
        #[arg(long, default_value_t = 86400)]
        interval_seconds: u64,
        /// Unix epoch seconds. Zero makes the first run due immediately.
        #[arg(long, default_value_t = 0)]
        start_at: u64,
        /// Fixed UTC offset in minutes for retention calendar boundaries.
        #[arg(long, default_value_t = 0, allow_negative_numbers = true)]
        utc_offset_minutes: i16,
        #[arg(long, default_value_t = 7)]
        daily: usize,
        #[arg(long, default_value_t = 4)]
        weekly: usize,
        #[arg(long, default_value_t = 3)]
        monthly: usize,
        /// Ceiling for the existing directory plus the new archive.
        #[arg(long)]
        budget_bytes: Option<u64>,
    },
    /// Run one due backup, combining missed intervals into one point.
    Run {
        #[arg(long)]
        destination: PathBuf,
        /// Make an additional point even if the timer is not due.
        #[arg(long)]
        force: bool,
    },
    /// Recheck active points and compare current measurements to targets.
    Status {
        #[arg(long)]
        destination: PathBuf,
    },
    /// Keep a point regardless of calendar rotation.
    Protect {
        #[arg(long)]
        destination: PathBuf,
        #[arg(long)]
        point: usize,
        /// Remove the explicit protection.
        #[arg(long)]
        release: bool,
    },
    /// Move expired points to retired/ without deleting their contents.
    Retention {
        #[arg(long)]
        destination: PathBuf,
        #[command(flatten)]
        review: Review,
    },
    /// Restore to a new isolated path and measure local catalog readiness.
    Drill {
        #[command(flatten)]
        supplement: Supplement,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long)]
        point: usize,
        #[arg(long)]
        output: PathBuf,
    },
    /// List repositories, distribution generations and bundles in a checked catalog.
    Inspect {
        #[arg(long)]
        input: PathBuf,
    },
    /// Extract selected files from a fully verified backup.
    Extract(Extract),
    /// Skip damaged bodies and list omissions in recovery.json. Partial success exits 9.
    Rescue(Extract),
}

impl Extract {
    fn run(self, rescue: bool) -> Result<serde_json::Value, String> {
        let selection = Selection {
            repo: self.repo,
            version: self.version,
            release: self.release,
            bundle: self.bundle,
            path: self.path,
            rescue,
        };
        recover::extract(
            &self.input,
            &self.output,
            selection,
            self.review.apply.as_deref(),
        )
    }
}

impl Recovery {
    pub fn run(self, json: bool) -> ExitCode {
        let result = match self.command {
            Command::Evidence {
                input,
                data_dir,
                output,
            } => reconcile::evidence(&input, &data_dir, &output),
            Command::Reconcile { input, evidence } => reconcile::preview(&input, &evidence),
            Command::Configure {
                selection,
                destination,
                data_dir,
                volume,
                rpo_seconds,
                rto_seconds,
                interval_seconds,
                start_at,
                utc_offset_minutes,
                daily,
                weekly,
                monthly,
                budget_bytes,
            } => schedule::run(
                &destination,
                Task::Configure(Policy {
                    scope: selection.scope(),
                    data_dir,
                    volumes: volume,
                    rpo_seconds,
                    rto_seconds,
                    interval_seconds,
                    start_at,
                    utc_offset_minutes,
                    daily,
                    weekly,
                    monthly,
                    budget_bytes,
                }),
            ),
            Command::Run { destination, force } => schedule::run(&destination, Task::Run { force }),
            Command::Status { destination } => schedule::run(&destination, Task::Status),
            Command::Protect {
                destination,
                point,
                release,
            } => schedule::run(
                &destination,
                Task::Protect {
                    point,
                    protected: !release,
                },
            ),
            Command::Retention {
                destination,
                review,
            } => schedule::run(
                &destination,
                Task::Retention {
                    apply: review.apply,
                },
            ),
            Command::Drill {
                supplement,
                destination,
                point,
                output,
            } => schedule::run(
                &destination,
                Task::Drill {
                    point,
                    output,
                    object_roots: supplement.object_root,
                    allow_proxy_refetch: supplement.allow_proxy_refetch,
                },
            ),
            Command::Inspect { input } => recover::inspect(&input),
            Command::Extract(options) => options.run(false),
            Command::Rescue(options) => options.run(true),
        };
        match result {
            Ok(out) => {
                if json {
                    println!("{out}")
                } else {
                    println!("{out:#}")
                }
                if out["applied"] == true && out["complete"] == false {
                    ExitCode::from(9)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(message) => {
                if json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"code":"recovery_failed","message":message})
                    )
                } else {
                    eprintln!("pkgpod: {message}")
                }
                ExitCode::FAILURE
            }
        }
    }
}
