// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    display::print_json,
    http::{Api, Result, read, repo_name},
    standards::read_document,
};
use pkgpod_model::{CheckRecord, CheckStatus, GatePolicy, GateReport, GateTarget};
use std::path::PathBuf;

#[derive(Debug, clap::Subcommand)]
pub enum Gate {
    /// Read the active check policy on a channel.
    Show { channel: String },
    /// Apply a JSON or TOML policy with the current revision.
    Configure { file: PathBuf },
    /// Evaluate a frozen bundle against current check results.
    Status { channel: String, bundle: String },
    /// Submit JSON or TOML evidence for this exact policy and bundle digest.
    Record { file: PathBuf },
    /// Read the original submitted evidence by sequence.
    Result { sequence: u64 },
}

pub(crate) async fn run(api: &Api, gate: Gate) -> Result<()> {
    let url = |path| api.root.join(path).expect("constant relative URL");
    let c = &api.client;
    match gate {
        Gate::Show { channel } => {
            repo_name(&channel)?;
            print_json(&read::<GatePolicy>(c.get(api.item("gates/policies", &channel)?)).await?)
        }
        Gate::Configure { file } => {
            let policy: GatePolicy = read_document(&file, "channel, revision and tools").await?;
            print_json(&read::<GatePolicy>(c.post(url("gates/policies")).json(&policy)).await?)
        }
        Gate::Status { channel, bundle } => print_json(
            &read::<GateReport>(
                c.post(url("gates/evaluate"))
                    .json(&GateTarget { channel, bundle }),
            )
            .await?,
        ),
        Gate::Result { sequence } => print_json(
            &read::<CheckRecord>(c.get(api.item("gates/results", &sequence.to_string())?)).await?,
        ),
        Gate::Record { file } => {
            let result: CheckRecord = read_document(&file, "a complete check result").await?;
            print_json(&read::<CheckStatus>(c.post(url("gates/results")).json(&result)).await?)
        }
    }
}
