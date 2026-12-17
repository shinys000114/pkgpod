// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    display::print_json,
    http::{Api, Result, read},
    standards::read_document,
};
use clap::Subcommand;
use pkgpod_model::{AlertControl, AlertReport, AlertRule, AlertStatus, AlertTrial};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Alert {
    /// Show rules and the 100 most recent notices as JSON.
    List,
    /// Save a JSON or TOML rule. Use revision 0 for the first revision.
    Save { file: PathBuf },
    /// Replay numeric samples without saving, notifying or executing tasks.
    Trial {
        file: PathBuf,
        #[arg(long, value_delimiter = ',', required = true)]
        samples: Vec<u64>,
        #[arg(long, default_value_t = 0)]
        elapsed: u64,
    },
    /// Drain a batch of committed observations and evaluate timers now.
    Process,
    /// Acknowledge, assign or mute an incident. Resolution requires a recovered signal.
    Control {
        id: String,
        #[arg(value_parser=["ack","assign","mute","unmute","note","reviewed"])]
        action: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        incident: u64,
        #[arg(long, default_value = "")]
        owner: String,
        #[arg(long, default_value = "")]
        note: String,
        /// End of a mute in Unix seconds. A note explaining it is required.
        #[arg(long, default_value_t = 0)]
        until: i64,
    },
}

pub(crate) async fn run(api: &Api, action: Alert) -> Result<()> {
    let url = |path: &str| api.root.join(path).expect("static alert route");
    let client = &api.client;
    match action {
        Alert::List => print_json(&read::<AlertReport>(client.get(url("alerts"))).await?),
        Alert::Process => {
            print_json(&read::<AlertReport>(client.post(url("alerts/process"))).await?)
        }
        Alert::Save { file } => {
            let rule: AlertRule = read_document(&file, "an AlertRule").await?;
            print_json(&read::<AlertStatus>(client.post(url("alerts/rules")).json(&rule)).await?)
        }
        Alert::Trial {
            file,
            samples,
            elapsed,
        } => {
            let rule = read_document(&file, "an AlertRule").await?;
            let input = AlertTrial {
                rule,
                samples,
                elapsed,
            };
            print_json(&read::<AlertReport>(client.post(url("alerts/trial")).json(&input)).await?)
        }
        Alert::Control {
            id,
            action,
            revision,
            incident,
            owner,
            note,
            until,
        } => {
            let input = AlertControl {
                id,
                action,
                revision,
                incident,
                owner,
                note,
                until,
            };
            print_json(&read::<AlertStatus>(client.post(url("alerts/control")).json(&input)).await?)
        }
    }
}
