// SPDX-License-Identifier: AGPL-3.0-only
//! Stable per-kind cursors keep job summaries independent of check bodies.
use super::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default)]
pub enum JobKind {
    #[default]
    Publish,
    Rollback,
    Sync,
    Scan,
}

impl JobKind {
    const ALL: [Self; 4] = [Self::Publish, Self::Rollback, Self::Sync, Self::Scan];

    pub fn name(self) -> &'static str {
        match self {
            Self::Publish => "publish",
            Self::Rollback => "rollback",
            Self::Sync => "sync",
            Self::Scan => "scan",
        }
    }

    pub fn names() -> [&'static str; 4] {
        Self::ALL.map(Self::name)
    }

    pub fn parse(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name() == value)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "Expected one of the following job kinds: {}",
                    Self::names().join(", ")
                ))
            })
    }
}

record!(JobSummary {
    sequence: u64,
    version: u64,
    created_at: i64,
    request_id: Option<String>,
    state: String,
    channel: Option<String>,
    bundle: Option<String>,
    tool: Option<String>
});
record!(JobPage {
    kinds: Vec<String>,
    kind: String,
    jobs: Vec<JobSummary>
});
