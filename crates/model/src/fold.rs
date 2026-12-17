// SPDX-License-Identifier: AGPL-3.0-only
use super::{Entry, Result, Version};
use serde::{Deserialize, Serialize};
record!(FoldInput {
    base: u64,
    request_id: String,
    directory: String
});
record!(FoldMove {
    source: Entry,
    target: String,
    version: u64
});
record!(FoldPreview {moves:Vec<FoldMove>,skipped:Vec<String>});
pub trait Folds: Send + Sync {
    fn fold_preview(&self, repo: &str, input: &FoldInput) -> Result<FoldPreview>;
    fn fold_dates(&self, repo: &str, input: &FoldInput) -> Result<Version>;
}
