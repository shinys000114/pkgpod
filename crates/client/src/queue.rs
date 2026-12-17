// SPDX-License-Identifier: AGPL-3.0-only

use crate::display::{Row, print};
use crate::http::{Api, Result, read, repo_name, request_id};
use clap::Subcommand;
use pkgpod_model::{QueueDecision, QueueInput, SyncEdge, SyncJob};
use std::io::{self, Write};

fn edge(raw: &str) -> std::result::Result<SyncEdge, String> {
    let (id, on) = raw
        .split_once(':')
        .ok_or("Expected ID:success, ID:failure or ID:finished")?;
    if !matches!(on, "success" | "failure" | "finished") {
        return Err("Unknown dependency condition".into());
    }
    Ok(SyncEdge {
        id: id.parse().map_err(|_| "Expected a job ID")?,
        on: on.into(),
    })
}

#[derive(Debug, Subcommand)]
pub enum Queue {
    /// List jobs in acceptance order, including terminal jobs.
    List {
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t = 50)]
        limit: u64,
    },
    /// Inspect a job and its execution attempts.
    Show { id: u64 },
    /// Resubmit a failed job with the same pinned base, prerequisites and approval policy.
    Retry {
        id: u64,
        #[arg(long)]
        request_id: String,
    },
    /// Request a refresh at a pinned local source version.
    Sync {
        repo: String,
        #[arg(long)]
        expected_version: u64,
        #[arg(long = "request-id")]
        key: String,
        /// Priority from 0 (highest) through 4 (lowest).
        #[arg(long, default_value_t = 2)]
        priority: u64,
        /// Require approval by a second administrator.
        #[arg(long)]
        approval_required: bool,
        /// Require an outcome of an earlier job. Repeat for each prerequisite.
        #[arg(long,value_parser=edge,value_name="ID:success|failure|finished")]
        after: Vec<SyncEdge>,
    },
    /// Approve or reject a waiting job, or cancel before execution.
    Decide {
        id: u64,
        #[arg(value_parser=["approve","reject","cancel"])]
        action: String,
    },
}

pub(crate) async fn run(api: &Api, command: Queue, json: bool) -> Result<()> {
    let client = &api.client;
    let url = api.root.join("queue").expect("constant relative URL");
    let request = match command {
        Queue::List { after, limit } => {
            return print(
                &read::<Vec<SyncJob>>(client.get(url).query(&[("after", after), ("limit", limit)]))
                    .await?,
                json,
            );
        }
        Queue::Show { id } => client.get(api.item("queue", &id.to_string())?),
        Queue::Retry {
            id,
            request_id: key,
        } => {
            request_id(&key)?;
            let job: SyncJob = read(client.get(api.item("queue", &id.to_string())?)).await?;
            if job.state != "failed" || key == job.input.request_id {
                return Err(crate::http::Error::input(
                    "Retry a failed job with a new request ID",
                ));
            }
            client.post(url).json(&QueueInput {
                request_id: key,
                ..job.input
            })
        }
        Queue::Sync {
            repo,
            expected_version,
            key,
            priority,
            approval_required,
            after,
        } => {
            repo_name(&repo)?;
            request_id(&key)?;
            client.post(url).json(&QueueInput {
                repo,
                version: expected_version,
                request_id: key,
                priority,
                approval_required,
                after,
            })
        }
        Queue::Decide { id, action } => {
            let mut url = api.item("queue", &id.to_string())?;
            url.path_segments_mut().expect("HTTP URL").push("decision");
            client.post(url).json(&QueueDecision { action })
        }
    };
    print(&read::<SyncJob>(request).await?, json)
}

impl Row for SyncJob {
    const HEADER: &'static str =
        "ID\tREPO\tBASE\tPRIORITY\tSTATE\tGENERATION\tRESULT\tAFTER\tREASON";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let after = self
            .input
            .after
            .iter()
            .map(|e| format!("{}:{}", e.id, e.on))
            .collect::<Vec<_>>()
            .join(",");
        writeln!(
            out,
            "{}\t{}\t{}\tP{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.input.repo,
            self.input.version,
            self.input.priority,
            self.state,
            self.generation,
            self.result_version
                .map(|n| n.to_string())
                .unwrap_or_default(),
            after,
            self.reason
        )
    }
}
