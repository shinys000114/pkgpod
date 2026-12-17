// SPDX-License-Identifier: AGPL-3.0-only
//! A distribution publishes one immutable catalog version with a generated
//! client index. It is separate from the working repository head.
use super::{Entry, Result};
use serde::{Deserialize, Serialize};
record!(DistributionInput {
    version:u64,
    format:String,
    suite:String,
    components:Vec<String>,
    architectures:Vec<String>,
    key:String,
    host:String,
    prefix:String,
    host_key:bool,
    repo_key:bool,
    central_key:bool
});
record!(Distribution {
    repo: String,
    config: DistributionInput,
    fingerprint: String,
    created_at: i64,
    generation: String
});
record!(KeyInput {
    id: String,
    uid: String
});
record!(KeyInfo {
    id: String,
    fingerprint: String,
    uid: String
});
record!(InstallGuide {distribution:Distribution, key_url:Option<String>, commands:Vec<String>});

pub trait Distributions: Groups + Send + Sync {
    fn publish_distribution(
        &self,
        release: &Distribution,
        entries: &[Entry],
        previous: Option<&str>,
    ) -> Result<Distribution>;
    fn distribution(&self, repo: &str) -> Result<Option<Distribution>>;
    fn distributions(&self) -> Result<Vec<Distribution>>;
    fn public_file(&self, host: &str, path: &str) -> Result<Entry> {
        self.public_resource(host, path).map(|(e, _)| e)
    }
    fn public_resource(&self, host: &str, path: &str) -> Result<(Entry, String)>;
}

record!(GroupMember {
    repo: String,
    version: u64
});
record!(Preference {
    package: String,
    repo: String
});
record!(GroupInput { name:String, members:Vec<GroupMember>, preferred:Vec<Preference>, config:DistributionInput });
record!(Origin {
    repo: String,
    version: u64,
    file: Entry
});
record!(Selection { package:String, version:String, architecture:String, candidates:Vec<Origin>, preferred:Option<String>, selected:Option<Origin>, path:String });
record!(GroupPreview { input:GroupInput, choices:Vec<Selection>, conflicts:u64 });
record!(Group {
    preview: GroupPreview,
    distribution: Distribution
});

pub trait Groups: Send + Sync {
    fn publish_group(&self, group: &Group, entries: &[Entry]) -> Result<Group>;
    fn group(&self, name: &str, version: Option<u64>) -> Result<Group>;
    fn groups(&self) -> Result<Vec<Group>>;
}
