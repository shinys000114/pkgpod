// SPDX-License-Identifier: AGPL-3.0-only

//! Running the server: its settings, listeners, how many requests they
//! take at once, whether it is up and ready, how full its disks are,
//! the read caches of its storages, its daily run and the last runs of its collections and checks,
//! recent log, metrics, outgoing webhooks, what fetches from elsewhere
//! go out by, the CLI it hands out, Markdown notes, and what is wrong
//! with it (doctor), and the held changes past their time.

// Lane k (P12a): the server's name, accent and logo.
pub mod brand;
pub mod cache;
pub mod cli_dl;
pub mod daily;
pub mod disk;
pub mod doctor;
pub mod egress;
pub mod health;
pub mod held_expiry;
pub mod limit;
pub mod listeners;
pub mod logs;
pub mod metrics;
pub mod notes;
pub mod quota;
pub mod runs;
pub mod settings;
// Lane c (P10b): tokens ending, and unused.
pub mod token_care;
pub mod webhooks;
