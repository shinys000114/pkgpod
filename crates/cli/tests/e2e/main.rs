// SPDX-License-Identifier: AGPL-3.0-only

//! The server binary driven by the CLI and real clients (apt), in one
//! test binary: a module per area or format, the harness in `common`.

mod common;

mod api;
// Lane s (P11a).
mod api_p11;
mod caching;
mod cargo;
mod cli;
// Lane c (P11b).
mod cli_p11b;
mod composer;
mod conan;
mod conda;
mod console;
mod console_admin;
mod console_anon;
mod console_checks;
mod console_home;
mod console_new;
// Lane b (P10c).
mod console_people;
mod console_proxy;
mod console_repo;
mod console_settings;
mod cran;
mod dart;
mod deb;
mod deleted;
mod distros;
mod explain;
mod export;
mod files;
mod formats;
mod galaxy;
mod gems;
mod go;
mod groups;
mod held;
mod helm;
mod jobs;
mod labels;
mod logins;
mod maven;
mod names;
mod npm;
mod nuget;
mod oci;
mod ops;
mod proxies;
mod pypi;
// Lane d (P10b).
mod quota;
mod repo_tokens;
mod rights;
mod server;
mod serving;
mod share;
mod signin;
mod supply;
mod supply_clients;
mod swift;
mod teams;
mod terraform;
mod twostep;
// Lane c (P10b).
mod tokens_hygiene;
mod withheld;
// Lane e (P10c).
mod password_table;
mod quota_clients;
mod signin_more;
mod twostep_dump;
// Lane c (P10c).
mod console_signin_tab;
mod console_usage;
// Lane k (P12a).
mod console_frame_k;
// Lane p (P12a).
mod console_p12p;
