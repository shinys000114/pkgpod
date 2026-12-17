// SPDX-License-Identifier: AGPL-3.0-only
//! A distribution publishes one immutable catalog version with a generated
//! client index. It is separate from the working repository head.
use super::{Entry, Publish, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DistributionInput {
    pub version: u64,
    pub format: String,
    pub suite: String,
    /// Optional APT suites in the same signed publication as the primary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_suites: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apt_selections: Vec<AptSelection>,
    /// automatic, manual, upgrades, or inherit on a fork's publication request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apt_policy: Option<String>,
    pub components: Vec<String>,
    pub architectures: Vec<String>,
    pub key: String,
    pub host: String,
    pub prefix: String,
    pub host_key: bool,
    pub repo_key: bool,
    pub central_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_routes: Option<KeyRoutes>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AptSelection {
    pub suite: String,
    pub components: Vec<String>,
    pub architectures: Vec<String>,
}

fn apt_label(s: &str) -> bool {
    s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+._-".contains(&c))
}

impl AptSelection {
    fn valid(&self) -> bool {
        fn labels(list: &[String]) -> bool {
            let mut seen = std::collections::HashSet::new();
            !list.is_empty() && list.iter().all(|v| apt_label(v) && seen.insert(v))
        }

        apt_label(&self.suite) && labels(&self.components) && labels(&self.architectures)
    }
}

impl std::str::FromStr for AptSelection {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let mut fields = text.split(':');
        let (Some(suite), Some(components), Some(architectures), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(
                "Expected SUITE:COMPONENTS:ARCHES, e.g. noble:main,universe:amd64,arm64".into(),
            );
        };
        let selection = Self {
            suite: suite.to_owned(),
            components: components.split(',').map(str::to_owned).collect(),
            architectures: architectures.split(',').map(str::to_owned).collect(),
        };
        if !selection.valid() {
            return Err("Expected a suite with distinct components and architectures".into());
        }
        Ok(selection)
    }
}

/// A route is a file name relative to its scope, never an arbitrary URL.
/// Disabled scopes retain their settings without claiming any paths.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct KeyRoutes {
    pub host_name: String,
    pub repo_name: String,
    pub central_name: String,
    pub central_host: String,
    pub pinned_keys: Vec<String>,
    pub host_aliases: Vec<String>,
    pub repo_aliases: Vec<String>,
    pub central_aliases: Vec<String>,
    pub preferred: String,
    pub manual: String,
    pub extra_key: String,
    pub transition_until: String,
}

impl DistributionInput {
    pub fn apt_suites(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.suite.as_str())
            .chain(self.additional_suites.iter().map(String::as_str))
    }

    /// A selection replaces both defaults for exactly one upstream suite.
    pub fn apt_selection(&self, suite: &str) -> (&[String], &[String]) {
        match self.apt_selections.iter().find(|v| v.suite == suite) {
            Some(v) => (&v.components, &v.architectures),
            None => (&self.components, &self.architectures),
        }
    }

    pub fn validate_hosted_suites(&self) -> Result<()> {
        if !self.apt_selections.is_empty() || self.additional_suites.len() > 15 {
            return Err(crate::Error::Invalid(
                "Hosted APT supports up to 16 suites with shared components and architectures"
                    .into(),
            ));
        }
        self.validate_suites()
    }

    pub fn validate_suites(&self) -> Result<()> {
        if self.additional_suites.is_empty() && self.apt_selections.is_empty() {
            return Ok(());
        }
        let mut unique = std::collections::HashSet::new();
        if self.format != "deb"
            || self.additional_suites.len() > 127
            || !self.apt_suites().all(|s| apt_label(s) && unique.insert(s))
        {
            return Err(crate::Error::Invalid(
                "Choose up to 128 distinct APT suites".into(),
            ));
        }
        let mut selected = std::collections::HashSet::new();
        if self
            .apt_selections
            .iter()
            .any(|v| !unique.contains(v.suite.as_str()) || !selected.insert(&v.suite) || !v.valid())
        {
            return Err(crate::Error::Invalid(
                "Select each configured suite at most once with distinct components and architectures".into()
            ));
        }
        let targets = self.apt_suites().fold(0usize, |count, suite| {
            let (components, arches) = self.apt_selection(suite);
            count.saturating_add(components.len().saturating_mul(arches.len()))
        });
        if targets > 4096 {
            return Err(crate::Error::Invalid(
                "More than 4096 APT index targets".into(),
            ));
        }
        Ok(())
    }

    pub fn central_host(&self) -> &str {
        self.key_routes
            .as_ref()
            .map(|r| r.central_host.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.host)
    }

    pub fn key_host(&self, path: &str, shared: bool) -> &str {
        if shared && path.starts_with("keys/") {
            self.central_host()
        } else {
            &self.host
        }
    }

    /// Retained signer certificates are for historical verification only.
    /// Do not use one as the current installation keyring.
    pub fn pinned_keys(&self) -> impl Iterator<Item = (&str, String)> {
        self.key_routes
            .iter()
            .filter(|_| self.central_key)
            .flat_map(|r| r.pinned_keys.iter())
            .map(|fp| (fp.as_str(), format!("keys/by-fingerprint/{fp}.asc")))
    }

    /// In guide preference order, paired with whether other distributions
    /// may share this path when the full certificate bytes match.
    pub fn key_paths(&self) -> Vec<(String, bool)> {
        let defaults = KeyRoutes::default();
        let r = self.key_routes.as_ref().unwrap_or(&defaults);
        let prefix = if self.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.prefix)
        };
        let central = format!("keys/{}/", self.key);
        let mut scopes = [
            (
                "host",
                self.host_key,
                "",
                &r.host_name,
                "_key.asc",
                &r.host_aliases,
            ),
            (
                "repo",
                self.repo_key,
                &prefix,
                &r.repo_name,
                "key.asc",
                &r.repo_aliases,
            ),
            (
                "central",
                self.central_key,
                &central,
                &r.central_name,
                "key.asc",
                &r.central_aliases,
            ),
        ];
        scopes.sort_by_key(|(scope, ..)| *scope != r.preferred);
        let mut paths = Vec::new();
        for (scope, enabled, base, name, fallback, aliases) in scopes {
            if enabled {
                let primary = if name.is_empty() { fallback } else { name };
                for file in std::iter::once(primary).chain(aliases.iter().map(String::as_str)) {
                    paths.push((format!("{base}{file}"), scope != "repo"));
                }
            }
        }
        paths
    }

    pub fn validate_key_routes(&self) -> Result<()> {
        use crate::Error;
        let Some(r) = &self.key_routes else {
            return Ok(());
        };
        if self.key.is_empty()
            || !matches!(
                r.preferred.as_str(),
                "" | "auto" | "host" | "repo" | "central"
            )
        {
            return Err(Error::Invalid(
                "Choose a key and a valid preferred address".into(),
            ));
        }
        for (name, aliases) in [
            (&r.host_name, &r.host_aliases),
            (&r.repo_name, &r.repo_aliases),
            (&r.central_name, &r.central_aliases),
        ] {
            if aliases.len() > 8
                || aliases
                    .iter()
                    .chain((!name.is_empty()).then_some(name))
                    .any(|v| {
                        v.len() > 128
                            || !v.ends_with(".asc")
                            || !v
                                .as_bytes()
                                .first()
                                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            || !v
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    })
            {
                return Err(Error::Invalid(
                    "Use one .asc filename and up to eight .asc aliases per scope".into(),
                ));
            }
        }
        if r.manual.len() > 1024 || r.manual.chars().any(char::is_control) {
            return Err(Error::Invalid(
                "Manual key registration instructions must fit on one line (1024 bytes)".into(),
            ));
        }
        if r.extra_key.is_empty() != r.transition_until.is_empty()
            || (!r.extra_key.is_empty()
                && (self.format != "deb"
                    || !crate::valid_repo(&r.extra_key)
                    || r.extra_key == self.key
                    || !valid_date(&r.transition_until)))
        {
            return Err(Error::Invalid(
                "For APT rotation, supply a distinct additional key and a YYYY-MM-DD deadline"
                    .into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        if r.pinned_keys.len() > 8
            || r.pinned_keys.iter().any(|fp| {
                self.format != "deb"
                    || !matches!(fp.len(), 40 | 64)
                    || !fp
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'A'..=b'F'))
                    || !seen.insert(format!("keys/by-fingerprint/{fp}.asc"))
            })
        {
            return Err(Error::Invalid(
                "Choose up to eight distinct uppercase APT signer fingerprints".into(),
            ));
        }
        for (path, _) in self.key_paths() {
            if !crate::valid_path(&path) || !seen.insert(path.clone()) {
                return Err(Error::Invalid(format!(
                    "Invalid or overlapping public key path /{path}. Choose a different .asc name"
                )));
            }
        }
        Ok(())
    }
}

fn valid_date(date: &str) -> bool {
    let mut fields = date.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    if year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || !date.bytes().all(|c| c == b'-' || c.is_ascii_digit())
    {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (year.parse::<u16>(), month.parse::<u8>(), day.parse::<u8>())
    else {
        return false;
    };
    let last = match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    y > 0 && (1..=last).contains(&d)
}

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
pub type AptCommands = std::collections::BTreeMap<String, Vec<String>>;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstallGuide {
    pub distribution: Distribution,
    pub key_url: Option<String>,
    pub key_urls: Vec<String>,
    pub extra_fingerprint: String,
    pub commands: Vec<String>,
    #[serde(default, skip_serializing_if = "AptCommands::is_empty")]
    pub apt_commands: AptCommands,
    #[serde(default, skip_serializing_if = "AptCommands::is_empty")]
    pub apt_deb822: AptCommands,
}

record!(AptSigner {
    generation: String,
    version: u64,
    fingerprint: String,
    created_at: i64,
    active: bool,
    available: bool,
    sha256: String
});
record!(AptProof {
    certificate: String,
    inrelease: String
});

pub trait Distributions: Groups + Send + Sync {
    /// Internal build input. Never expose the complete snapshot to a path-scoped client.
    fn apt_refresh_input(&self, repo: &str, version: u64) -> Result<(Distribution, Vec<Entry>)>;
    fn publish_distribution(
        &self,
        release: &Distribution,
        entries: &[Entry],
        previous: Option<&str>,
    ) -> Result<Distribution>;
    /// Original authenticated Release pinned when the repository was forked.
    fn apt_origin(&self, repo: &str) -> Result<Option<Entry>>;
    fn distribution(&self, repo: &str) -> Result<Option<Distribution>>;
    fn distributions(&self) -> Result<Vec<Distribution>>;
    fn check_key_paths(
        &self,
        repo: &str,
        config: &DistributionInput,
        digest: &str,
        signer: (&str, &str),
    ) -> Result<()>;
    fn apt_history(&self, repo: &str) -> Result<Vec<AptSigner>> {
        self.apt_history_for(repo, None)
    }
    fn apt_history_for(&self, repo: &str, suite: Option<&str>) -> Result<Vec<AptSigner>>;
    fn apt_proof(&self, repo: &str, generation: &str) -> Result<(Entry, Entry)> {
        self.apt_proof_for(repo, generation, None)
    }
    fn apt_proof_for(
        &self,
        repo: &str,
        generation: &str,
        suite: Option<&str>,
    ) -> Result<(Entry, Entry)>;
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
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupInput {
    pub name: String,
    pub members: Vec<GroupMember>,
    pub preferred: Vec<Preference>,
    pub config: DistributionInput,
    /// An explicit Maven fallback. Never resolve pinned members as live sources.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub live_proxy: String,
    /// Explicit hosted destination for atomic uploads. Empty means read-only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub write_target: String,
}

impl GroupInput {
    pub fn validate_membership(&self) -> Result<()> {
        if !self.write_target.is_empty()
            && (matches!(self.config.format.as_str(), "deb" | "rpm")
                || !self.members.iter().any(|m| m.repo == self.write_target))
        {
            return Err(super::Error::Invalid(
                "Choose a pinned hosted member. APT and RPM groups are read-only".into(),
            ));
        }
        if self.live_proxy.is_empty() {
            if !(2..=32).contains(&self.members.len()) {
                return Err(super::Error::Invalid(
                    "Pin 2–32 distinct source repositories to existing versions".into(),
                ));
            }
        } else if self.config.format != "maven"
            || self.members.len() > 31
            || !super::valid_repo(&self.live_proxy)
            || self.live_proxy == self.name
            || self.members.iter().any(|m| m.repo == self.live_proxy)
        {
            return Err(super::Error::Invalid(
                "Choose one separate live Maven proxy and up to 31 pinned members".into(),
            ));
        }
        Ok(())
    }
}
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

record!(GroupUpload {
    expected_version: u64,
    change: Publish
});

pub trait Groups: Send + Sync {
    fn project_upload(
        &self,
        name: &str,
        op: &GroupUpload,
    ) -> Result<(GroupInput, Option<super::Snapshot>)>;
    fn commit_upload(&self, group: &Group, entries: &[Entry], op: &GroupUpload) -> Result<Group>;
    fn publish_group(&self, group: &Group, entries: &[Entry]) -> Result<Group>;
    fn group(&self, name: &str, version: Option<u64>) -> Result<Group>;
    fn groups(&self) -> Result<Vec<Group>>;
}
