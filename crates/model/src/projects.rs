// SPDX-License-Identifier: AGPL-3.0-only
//! A project is a saved view, not a repository namespace or access policy.
use super::{Entry, Group, GroupInput, Result};
use serde::{Deserialize, Serialize};

record!(ProjectInput {
    id:String, project:String, environment:String, targets:Vec<ProjectTarget>
});
record!(ProjectTarget {
    name:String, kind:String, format:String, action:String, members:Vec<String>
});
record!(ProjectBinding {
    name: String,
    repo_id: u64,
    version: u64,
    state: String
});
record!(ProjectPlan {input:ProjectInput,bindings:Vec<ProjectBinding>});
record!(ProjectView {
    plan:ProjectPlan, project:String, environment:String, revision:u64,
    closed:bool, bindings:Vec<ProjectBinding>
});
record!(ProjectEdit {
    base: u64,
    project: String,
    environment: String,
    closed: bool
});
record!(ProjectResume {
    public: bool,
    group: GroupInput
});
record!(UpstreamPreset {
    id:String,revision:u64,operator:String,url:String,format:String,
    modes:Vec<String>,suites:Vec<String>,components:Vec<String>,architectures:Vec<String>,
    moving:Vec<String>,scope:String,verification:String,checked_at:Option<String>
});
record!(ProjectCatalog {presets:Vec<UpstreamPreset>,examples:Vec<ProjectInput>});

pub const PROJECT_CATALOG: &str = include_str!("project_catalog.json");

pub trait Projects: Send + Sync {
    fn projects(&self) -> Result<Vec<ProjectView>>;
    fn project(&self, id: &str) -> Result<ProjectView>;
    fn project_preview(&self, input: &ProjectInput) -> Result<ProjectPlan>;
    fn project_apply(&self, plan: &ProjectPlan) -> Result<ProjectView>;
    fn project_edit(&self, id: &str, edit: &ProjectEdit) -> Result<ProjectView>;
    fn project_group(&self, id: &str, input: &GroupInput) -> Result<Option<ProjectView>>;
    fn project_failed(&self, id: &str, name: &str) -> Result<()>;
    fn project_finish(&self, id: &str, group: &Group, entries: &[Entry]) -> Result<ProjectView>;
}
