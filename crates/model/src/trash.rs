// SPDX-License-Identifier: AGPL-3.0-only
use super::{Repo, Result};
use serde::{Deserialize, Serialize};

record!(TrashItem {
    repo: String,
    version: u64,
    deleted_at: i64,
    eligible_at: i64,
    actor: String,
    id: u64
});
record!(TrashInput {
    expected_version: u64,
    days: u32
});
record!(RecoverInput { id: u64 });

pub trait Recycle: Send + Sync {
    fn trash(&self) -> Result<Vec<TrashItem>>;
    fn discard(&self, repo: &str, input: &TrashInput) -> Result<TrashItem>;
    fn recover(&self, repo: &str, input: &RecoverInput) -> Result<Repo>;
}
