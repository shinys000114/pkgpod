// SPDX-License-Identifier: AGPL-3.0-only
//! Keep withdrawal decisions in the pinned repository snapshot. Version
//! rules must apply on every rebuild, including files added after the yank.
use crate::{Artifact, pypi};
use serde::Deserialize;
use std::collections::BTreeMap;

pub(crate) const PATH: &str = "pkgpod-yanks.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    version: String,
    filename: Option<String>,
    #[serde(default)]
    reason: String,
}

type Key = (String, String, Option<String>);

#[derive(Default)]
pub(crate) struct Yanks(BTreeMap<Key, (String, bool)>);

impl Yanks {
    pub(crate) fn read(files: &[Artifact], python: bool) -> Result<Self, String> {
        let mut yanks = Self::default();
        let Some(file) = files.iter().find(|f| f.entry.path == PATH) else {
            return Ok(yanks);
        };
        if file.data.len() > 1 << 20 {
            return Err(format!("{PATH} exceeds 1 MiB"));
        }
        let rules: Vec<Rule> =
            serde_json::from_slice(&file.data).map_err(|e| format!("{PATH}: {e}"))?;
        if rules.len() > 1000 {
            return Err(format!("{PATH} exceeds 1000 withdrawals"));
        }
        for rule in rules {
            if !python && rule.filename.is_some() {
                return Err("Dart pub only supports retracting an entire version".into());
            }
            if rule.reason.len() > 512 || rule.reason.chars().any(char::is_control) {
                return Err("Expected a single-line withdrawal reason of at most 512 bytes".into());
            }
            let name = if python {
                pypi::normalized(&rule.name)?
            } else {
                rule.name
            };
            let key = (name, rule.version, rule.filename);
            if yanks.0.insert(key, (rule.reason, false)).is_some() {
                return Err(format!("Duplicate withdrawal in {PATH}"));
            }
        }
        Ok(yanks)
    }

    pub(crate) fn reason(&mut self, name: &str, version: &str, file: Option<&str>) -> Option<&str> {
        let all = (name.to_owned(), version.to_owned(), None);
        let single = (name.to_owned(), version.to_owned(), file.map(str::to_owned));
        let mut key = None;
        if let Some((_, seen)) = self.0.get_mut(&single) {
            *seen = true;
            key = Some(single);
        }
        if let Some((_, seen)) = self.0.get_mut(&all) {
            *seen = true;
            key = Some(all);
        }
        key.map(|k| self.0[&k].0.as_str())
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        if let Some(((name, version, _), _)) = self.0.iter().find(|(_, (_, seen))| !seen) {
            return Err(format!("{PATH}: no matching artifact for {name} {version}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::Entry;
    use serde_json::json;

    fn policy(value: serde_json::Value) -> Artifact {
        let data = serde_json::to_vec(&value).unwrap();
        Artifact {
            entry: Entry {
                path: PATH.into(),
                size: data.len() as u64,
                sha256: String::new(),
            },
            data,
        }
    }

    #[test]
    fn check_targets_before_publication() {
        let all = json!({"name":"Test_Pkg","version":"1.0","reason":"whole version"});
        let single = json!({"name":"test-pkg","version":"1.0","filename":"a.whl","reason":"file"});
        assert!(Yanks::read(&[policy(json!([all, all]))], true).is_err());
        assert!(Yanks::read(&[policy(json!([single]))], false).is_err());
        let mut yanks = Yanks::read(&[policy(json!([all, single]))], true).unwrap();
        assert_eq!(yanks.reason("test-pkg", "1.1", Some("a.whl")), None);
        assert_eq!(
            yanks.reason("test-pkg", "1.0", Some("b.whl")),
            Some("whole version")
        );
        assert!(yanks.check().is_err());
        assert_eq!(
            yanks.reason("test-pkg", "1.0", Some("a.whl")),
            Some("whole version")
        );
        yanks.check().unwrap();
    }
}
