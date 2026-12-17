// SPDX-License-Identifier: AGPL-3.0-only
use super::{Repo, Result};
use serde::{Deserialize, Serialize};
record!(PublishRules {
    max_file_bytes: u64,
    immutable: bool,
    required_paths: Vec<String>
});
record!(TemplateInput {
    name: String,
    base: u64,
    description: String,
    rules: PublishRules
});
record!(Template {
    name: String,
    version: u64,
    description: String,
    rules: PublishRules,
    retired: bool,
    uses: u64
});
record!(TemplateCreate {
    name: String,
    template: String,
    version: u64
});
record!(SettingsInput {
    base: u64,
    archived: bool,
    rules: PublishRules
});
record!(Settings {
    revision: u64,
    archived: bool,
    rules: PublishRules,
    template: String,
    template_version: u64
});
pub trait Standards: Send + Sync {
    fn templates(&self) -> Result<Vec<Template>>;
    fn define_template(&self, input: &TemplateInput) -> Result<Template>;
    fn retire_template(&self, name: &str, version: u64) -> Result<Template>;
    fn create_from_template(&self, input: &TemplateCreate) -> Result<Repo>;
    fn settings(&self, repo: &str) -> Result<Settings>;
    fn set_settings(&self, repo: &str, input: &SettingsInput) -> Result<Settings>;
}
