// SPDX-License-Identifier: AGPL-3.0-only

//! Running the server: its settings, listeners, how full its disks are,
//! its daily run and the last runs of its collections and checks,
//! recent log, metrics, outgoing webhooks, what fetches from elsewhere
//! go out by, the CLI it hands out, and Markdown notes.

pub mod cli_dl;
pub mod daily;
pub mod disk;
pub mod egress;
pub mod listeners;
pub mod logs;
pub mod metrics;
pub mod notes;
pub mod runs;
pub mod settings;
pub mod webhooks;
