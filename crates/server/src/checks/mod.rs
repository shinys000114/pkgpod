// SPDX-License-Identifier: AGPL-3.0-only

//! The server's own checks of what is uploaded: a secret scanner that
//! opens the packages it is given ([`unpack`]) and reads every file in
//! them for credentials ([`secrets`]).
//!
//! A finding names where the secret is (the nested path, as
//! `hello_1.0.0_amd64.deb!data.tar.xz!./etc/acme/.npmrc`), its line and
//! the rule that found it, and shows the first 4 characters of the
//! value only: never the whole of it, so a finding may be stored and
//! shown where the secret must not be.

pub mod secrets;
pub mod unpack;

use serde::{Deserialize, Serialize};

pub use unpack::{Limits, Scan, scan_file, scan_files, scan_reader};

/// A secret found: where, by which rule, and the start of its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// The file it is in, each archive it was in before it, joined by
    /// `!`: `outer.deb!data.tar.xz!./etc/x`.
    #[serde(default)]
    pub path: String,
    /// The line in that file, from 1, where it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// The rule that found it ([`secrets::RULES`]).
    #[serde(default)]
    pub rule: String,
    /// The first 4 characters of the value and "…".
    #[serde(default, alias = "message")]
    pub preview: String,
}
