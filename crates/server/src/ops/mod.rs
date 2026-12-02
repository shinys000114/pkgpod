// SPDX-License-Identifier: AGPL-3.0-only

//! Running the server: its listeners, recent log, metrics, outgoing
//! webhooks, what fetches from elsewhere go out by, the CLI it hands
//! out, and Markdown notes.

pub mod cli_dl;
pub mod egress;
pub mod listeners;
pub mod logs;
pub mod metrics;
pub mod notes;
pub mod webhooks;
