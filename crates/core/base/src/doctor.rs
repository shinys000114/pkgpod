// SPDX-License-Identifier: AGPL-3.0-only

//! A doctor's findings: what was checked, how bad it is and what fixes
//! it. The server makes them (`pkgpod admin doctor`, `GET
//! /api/v1/doctor`, the console's health), and `pkgpod doctor` adds its
//! own host's and prints them all, the server built in or not.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    /// Works, but not as it should: exits 0, 1 with `--strict`.
    Warn,
    /// Broken: exits 1.
    Fail,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// What was checked: `database`, `storage`, `disk`, `key`, ...
    pub id: String,
    /// Which of them, where there are several (a storage's name, what a
    /// disk holds); empty for one of the whole server.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub of: String,
    pub level: Level,
    /// What was found, in words.
    pub said: String,
    /// The command, or step, that fixes it; none when nothing is to be
    /// done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

impl Item {
    fn new(id: &str, level: Level, said: impl Into<String>, remedy: Option<String>) -> Item {
        Item {
            id: id.to_string(),
            of: String::new(),
            level,
            said: said.into(),
            remedy,
        }
    }

    pub fn ok(id: &str, said: impl Into<String>) -> Item {
        Item::new(id, Level::Ok, said, None)
    }

    pub fn warn(id: &str, said: impl Into<String>, remedy: impl Into<String>) -> Item {
        Item::new(id, Level::Warn, said, Some(remedy.into()))
    }

    pub fn fail(id: &str, said: impl Into<String>, remedy: impl Into<String>) -> Item {
        Item::new(id, Level::Fail, said, Some(remedy.into()))
    }

    /// The item, of `of`.
    pub fn of(mut self, of: impl Into<String>) -> Item {
        self.of = of.into();
        self
    }

    /// What it says on a line: `storage big: its directory is empty`.
    pub fn line(&self) -> String {
        match self.of.as_str() {
            "" => format!("{}: {}", self.id, self.said),
            of => format!("{} {of}: {}", self.id, self.said),
        }
    }
}

/// The worst level of `items` (ok for none).
pub fn worst(items: &[Item]) -> Level {
    items.iter().map(|i| i.level).max().unwrap_or(Level::Ok)
}

/// A report of `items` as JSON: its worst level as `status`, and the
/// items.
pub fn report(items: &[Item]) -> Value {
    json!({"status": worst(items), "items": items})
}
