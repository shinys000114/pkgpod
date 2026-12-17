// SPDX-License-Identifier: AGPL-3.0-only
//! Public read aliases never change the target of a publication.
use super::{Distribution, Result};
use serde::{Deserialize, Serialize};

record!(AddressInput {
    repo: String,
    host: String,
    prefix: String
});
record!(AddressChange {
    target: AddressInput,
    action: String,
    generation: String,
    revision: u64
});
record!(Address {
    host: String,
    prefix: String,
    state: String,
    since: i64,
    last_used: Option<i64>,
    verified: bool
});
record!(AddressPlan {
    target: AddressInput,
    repo_id: u64,
    format: String,
    version: u64,
    generation: String,
    revision: u64,
    origin: AddressInput,
    addresses: Vec<Address>,
    checks: Vec<String>,
    origin_required: bool,
    blocked: String
});

pub trait Addresses: Send + Sync {
    fn preview_address(&self, target: &AddressInput) -> Result<AddressPlan>;
    fn change_address(&self, change: &AddressChange) -> Result<AddressPlan>;
    fn recommended(&self, repo: &str) -> Result<Distribution>;
}
