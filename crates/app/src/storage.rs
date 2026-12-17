// SPDX-License-Identifier: AGPL-3.0-only
use clap::{Args, Subcommand};
use pkgpod_server::placement::policy::Task;
use pkgpod_server::placement::{self, Action, Mode, Selection};
use std::{path::PathBuf, process::ExitCode};

#[derive(Args)]
pub struct Storage {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Supply every registered extra object root, excluding the cache.
    #[arg(long, global = true)]
    volume: Vec<PathBuf>,
    /// Optional TOML copy limits for maintenance and placement.
    #[arg(long, global = true)]
    bandwidth: Option<PathBuf>,
    #[command(subcommand)]
    action: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show configured root indices, placement policy and pending transfer status.
    Status,
    /// Set the minimum distinct filesystem count and optional cold storage.
    Policy {
        #[arg(long)]
        copies: usize,
        /// Index of an extra volume reserved for cold data.
        #[arg(long)]
        archive: Option<usize>,
        /// Minimum age of the copy and its last recorded read.
        #[arg(long, default_value_t = 86400)]
        idle_seconds: u64,
        /// Allow a scheduled maintenance run to move cold data.
        #[arg(long, requires = "archive")]
        auto_tier: bool,
        #[arg(long, default_value_t = 0)]
        reserve_bytes: u64,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Verify replicas, repair damaged or missing copies and tier cold objects.
    Maintain {
        #[arg(long,required_unless_present_any=["apply","run"],conflicts_with_all=["apply","run"])]
        plan: bool,
        #[arg(long,required_unless_present_any=["plan","run"],conflicts_with="run")]
        apply: Option<String>,
        /// One timer tick. Moves require an explicit auto-tier policy.
        #[arg(long)]
        run: bool,
        #[arg(long, default_value_t = 0)]
        reserve_bytes: u64,
    },
    /// Inhibit new placements on an extra root and move its contents. Use --all.
    Drain(Transfer),
    /// Restore placement eligibility after completing or cancelling a drain.
    Resume {
        #[arg(long)]
        from: usize,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Offline switch after a drain to an already registered replacement.
    Replace {
        #[arg(long)]
        from: usize,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Verify a SHA-256 object and show its canonical roots and indices.
    Locate {
        #[arg(long)]
        sha256: String,
    },
    /// Make additional verified copies without retiring source files.
    Replicate(Transfer),
    /// Copy and verify before retiring old names. Existing replicas are retained.
    Move(Transfer),
    /// Forget the pending transfer without undoing any completed copies or moves.
    Cancel {
        #[arg(long)]
        digest: String,
    },
}

#[derive(Args)]
struct Confirm {
    #[arg(long, required_unless_present = "apply", conflicts_with = "apply")]
    plan: bool,
    #[arg(long, required_unless_present = "plan", value_name = "DIGEST")]
    apply: Option<String>,
}

#[derive(Args)]
struct Transfer {
    /// Primary is 0. Additional roots are sorted by canonical path.
    #[arg(long)]
    from: usize,
    #[arg(long)]
    to: usize,
    /// Select all existing objects on the source volume.
    #[arg(long, required_unless_present = "sha256", conflicts_with = "sha256")]
    all: bool,
    #[arg(long, required_unless_present = "all")]
    sha256: Option<String>,
    /// Leave at least this many bytes free on the destination.
    #[arg(long, default_value_t = 0)]
    reserve_bytes: u64,
    /// Preview without changing objects or creating a checkpoint.
    #[arg(long, required_unless_present = "apply", conflicts_with = "apply")]
    plan: bool,
    /// Confirm the reviewed digest or resume that transfer.
    #[arg(long, value_name = "DIGEST", required_unless_present = "plan")]
    apply: Option<String>,
    /// Pause after processing this many additional objects.
    #[arg(long, requires = "apply")]
    max_objects: Option<std::num::NonZeroUsize>,
}

impl Transfer {
    fn action(self, mode: Mode) -> Action {
        let selection = Selection {
            mode,
            from: self.from,
            to: self.to,
            sha256: self.sha256,
            reserve_bytes: self.reserve_bytes,
        };
        match self.apply {
            Some(digest) => Action::Apply {
                selection,
                digest,
                limit: self.max_objects.map(usize::from),
            },
            None => Action::Plan(selection),
        }
    }
}

impl Storage {
    pub fn run(self, json: bool) -> ExitCode {
        let action = match self.action {
            Command::Status => Action::Policy(Task::Status, None),
            Command::Policy {
                copies,
                archive,
                idle_seconds,
                auto_tier,
                reserve_bytes,
                confirm,
            } => Action::Policy(
                Task::Set {
                    copies,
                    archive,
                    idle_seconds,
                    auto_tier,
                    reserve_bytes,
                },
                confirm.apply,
            ),
            Command::Maintain {
                run,
                apply,
                reserve_bytes,
                ..
            } => Action::Policy(
                Task::Maintain {
                    automatic: run,
                    reserve_bytes,
                },
                apply,
            ),
            Command::Drain(args) => args.action(Mode::Drain),
            Command::Resume { from, confirm } => {
                Action::Policy(Task::Resume { from }, confirm.apply)
            }
            Command::Replace { from, confirm } => {
                Action::Policy(Task::Replace { from }, confirm.apply)
            }
            Command::Locate { sha256 } => Action::Locate(sha256),
            Command::Replicate(args) => args.action(Mode::Replicate),
            Command::Move(args) => args.action(Mode::Move),
            Command::Cancel { digest } => Action::Cancel(digest),
        };
        let result = self
            .data_dir
            .ok_or_else(|| std::io::Error::other("--data-dir is required"))
            .and_then(|root| {
                let permit = pkgpod_server::copy_pacing(self.bandwidth.as_deref())?;
                placement::run_paced(&root, &self.volume, action, &permit)
            });
        match result {
            Ok(value) => {
                let out = serde_json::json!(value);
                if json {
                    println!("{out}")
                } else {
                    println!("{out:#}")
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"code":"placement_failed","message":e.to_string()})
                    );
                } else {
                    eprintln!("pkgpod: {e}")
                }
                ExitCode::FAILURE
            }
        }
    }
}
