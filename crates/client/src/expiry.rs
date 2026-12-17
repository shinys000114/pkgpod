// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    display::{Row, print},
    http::{Api, Result, read},
};
use clap::{Args, Subcommand};
use pkgpod_model::{Expiry, ExpiryInput, RetentionDecision, RetentionRule};
use std::io::{self, Write};

#[derive(Debug, Args)]
pub struct Schedule {
    repo: String,
    /// Omit to apply to the entire repository.
    #[arg(long, default_value = "")]
    branch: String,
    /// Current version, or starting version for a new branch. Use 0 for a new repository.
    #[arg(long)]
    expected_version: u64,
    /// Absolute expiry as future Unix seconds.
    #[arg(long)]
    expires_at: i64,
}
#[derive(Debug, Subcommand)]
pub enum Timer {
    /// Show schedule IDs, holds and recoverable branches.
    List,
    /// Atomically create a temporary hosted repository or branch.
    Create(Schedule),
    /// Assign an expiry to an existing permanent repository or branch.
    Set(Schedule),
    /// Postpone expiry. Each change returns a new schedule ID.
    Extend {
        id: u64,
        #[arg(long)]
        expires_at: i64,
    },
    /// Postpone automatic removal until manually resumed.
    Hold {
        id: u64,
        #[arg(long)]
        reason: String,
    },
    /// Release a manual hold. Overdue items can expire immediately.
    Resume { id: u64 },
    /// Cancel expiry and keep the repository or branch permanently.
    Convert { id: u64 },
    /// Recover an expired branch by ID. For repositories use 'trash restore'.
    Restore { id: u64 },
    /// Process all due schedules now, subject to the usual holds.
    Run,
}

pub(crate) async fn expiry(api: &Api, action: Timer, json: bool) -> Result<()> {
    let url = api.root.join("expiry").expect("constant relative URL");
    let mut input = ExpiryInput {
        action: String::new(),
        repo: String::new(),
        branch: String::new(),
        expected_version: 0,
        expires_at: 0,
        id: 0,
        reason: String::new(),
    };
    let create = matches!(action, Timer::Create(_));
    input.action = match action {
        Timer::List => return print(&read::<Vec<Expiry>>(api.client.get(url)).await?, json),
        Timer::Set(x) | Timer::Create(x) => {
            input.repo = x.repo;
            input.branch = x.branch;
            input.expected_version = x.expected_version;
            input.expires_at = x.expires_at;
            if create { "create" } else { "set" }
        }
        Timer::Extend { id, expires_at } => {
            input.id = id;
            input.expires_at = expires_at;
            "extend"
        }
        Timer::Hold { id, reason } => {
            input.id = id;
            input.reason = reason;
            "hold"
        }
        Timer::Resume { id } => {
            input.id = id;
            "resume"
        }
        Timer::Convert { id } => {
            input.id = id;
            "convert"
        }
        Timer::Restore { id } => {
            input.id = id;
            "restore"
        }
        Timer::Run => "run",
    }
    .into();
    print(
        &read::<Vec<Expiry>>(api.client.post(url).json(&input)).await?,
        json,
    )
}

#[derive(Debug, Args)]
pub struct Rule {
    repo: String,
    #[arg(long)]
    branch: String,
    /// An exact file path. Omit to control whole versions.
    #[arg(long, default_value = "")]
    path: String,
    /// Most recent versions or edits. Both windows zero means keep all.
    #[arg(long, default_value_t = 0)]
    keep_last: u64,
    /// Also keep anything within this time window.
    #[arg(long, default_value_t = 0)]
    keep_days: u64,
}
#[derive(Debug, Subcommand)]
pub enum Retention {
    /// List the saved policies for this repository.
    List { repo: String },
    /// Save an advisory policy. Use revision 0 for a new rule.
    Set {
        #[command(flatten)]
        rule: Rule,
        #[arg(long)]
        expected_revision: u64,
    },
    /// Evaluate a proposed policy without changing settings or data.
    Preview(Rule),
    /// Evaluate a saved rule, preserving all history if no rule exists.
    Show {
        repo: String,
        #[arg(long)]
        branch: String,
        #[arg(long, default_value = "")]
        path: String,
    },
}

pub(crate) async fn retention(api: &Api, action: Retention, json: bool) -> Result<()> {
    let (repo, input, save) = match action {
        Retention::List { repo } => {
            return print(
                &read::<Vec<RetentionRule>>(api.client.get(api.repo(&repo, "retention")?)).await?,
                json,
            );
        }
        Retention::Show { repo, branch, path } => {
            let saved =
                read::<Vec<RetentionRule>>(api.client.get(api.repo(&repo, "retention")?)).await?;
            let input = saved
                .into_iter()
                .find(|r| r.branch == branch && r.path == path)
                .unwrap_or(RetentionRule {
                    branch,
                    path,
                    revision: 0,
                    keep_last: 0,
                    keep_days: 0,
                });
            (repo, input, false)
        }
        Retention::Preview(rule) => (
            rule.repo,
            RetentionRule {
                branch: rule.branch,
                path: rule.path,
                keep_last: rule.keep_last,
                keep_days: rule.keep_days,
                revision: 0,
            },
            false,
        ),
        Retention::Set {
            rule,
            expected_revision,
        } => (
            rule.repo,
            RetentionRule {
                branch: rule.branch,
                path: rule.path,
                keep_last: rule.keep_last,
                keep_days: rule.keep_days,
                revision: expected_revision,
            },
            true,
        ),
    };
    let mut url = api.repo(&repo, "retention")?;
    if save {
        return print(
            &read::<RetentionRule>(api.client.put(url).json(&input)).await?,
            json,
        );
    }
    url.path_segments_mut().expect("HTTP URL").push("preview");
    print(
        &read::<Vec<RetentionDecision>>(api.client.post(url).json(&input)).await?,
        json,
    )
}

impl Row for Expiry {
    const HEADER: &'static str =
        "ID\tREPO\tBRANCH\tVERSION\tEXPIRES_UNIX\tSTATE\tELIGIBLE_UNIX\tHOLD";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.repo,
            self.branch,
            self.version,
            self.expires_at,
            self.state,
            self.eligible_at,
            self.reason
        )
    }
}
impl Row for RetentionRule {
    const HEADER: &'static str = "BRANCH\tPATH\tLAST\tDAYS\tREVISION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.branch, self.path, self.keep_last, self.keep_days, self.revision
        )
    }
}
impl Row for RetentionDecision {
    const HEADER: &'static str = "VERSION\tCREATED_UNIX\tKEEP\tREASON\tBODY_REQUIRED";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.version, self.created_at, self.keep, self.reason, self.body_required
        )
    }
}
