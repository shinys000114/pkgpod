// SPDX-License-Identifier: AGPL-3.0-only
use pkgpod_sqlite::inventory::Inventory;
use std::path::{Path, PathBuf};

#[derive(serde::Serialize)]
pub struct Report {
    pub digest: String,
    pub objects: u64,
    pub bytes: u64,
    pub applied: bool,
}

#[derive(serde::Serialize)]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
    pub removed: u64,
}
fn failed(e: impl std::fmt::Display) -> Failure {
    Failure {
        code: "inventory_failed",
        message: e.to_string(),
        removed: 0,
    }
}
pub fn run(root: &Path, volumes: &[PathBuf], apply: Option<&str>) -> Result<Report, Failure> {
    let inventory = Inventory::offline(root).map_err(failed)?;
    let plan = pkgpod_storage::cleanup::scan(&root.join("objects"), volumes, |hash| {
        inventory.contains(hash)
    })
    .map_err(failed)?;
    let report = Report {
        digest: plan.digest.clone(),
        objects: plan.objects,
        bytes: plan.bytes,
        applied: apply.is_some(),
    };
    if let Some(token) = apply {
        if token != plan.digest {
            return Err(Failure {
                code: "plan_changed",
                message: "Cleanup plan changed. Run cleanup --plan again.".into(),
                removed: 0,
            });
        }
        let mut removed = 0;
        plan.apply_counted(&mut removed).map_err(|e| Failure {
            code: if removed == 0 {
                "apply_failed"
            } else {
                "partial_cleanup"
            },
            message: e.to_string(),
            removed,
        })?;
    }
    Ok(report)
}
