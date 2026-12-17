// SPDX-License-Identifier: AGPL-3.0-only
//! One version-ordered group per case-insensitive NuGet package identifier.
//! The search data and registration pages are emitted by the same build.
use super::{Index, Nuspec, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const ROUTE: &str = "query";

#[derive(Serialize, Deserialize)]
pub(super) struct Release {
    id: String,
    version: String,
    title: String,
    description: String,
    authors: Vec<String>,
    tags: Vec<String>,
    registration: String,
    leaf: String,
}

impl Release {
    pub(super) fn new(spec: &Nuspec, version: &str, registration: String, leaf: String) -> Self {
        Self {
            id: spec.id.clone(),
            version: version.into(),
            title: spec.title.chars().take(256).collect(),
            description: spec.description.chars().take(1024).collect(),
            authors: spec
                .authors
                .split(',')
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .take(16)
                .map(|a| a.chars().take(128).collect())
                .collect(),
            tags: spec
                .tags
                .split_whitespace()
                .take(32)
                .map(|s| s.chars().take(64).collect())
                .collect(),
            registration,
            leaf,
        }
    }

    fn matches(&self, terms: &[&str]) -> bool {
        let text = format!(
            "{} {} {} {} {}",
            self.id,
            self.title,
            self.description,
            self.authors.join(" "),
            self.tags.join(" ")
        )
        .to_lowercase();
        terms
            .iter()
            .all(|term| match term.strip_prefix("packageid:") {
                Some(id) => self.id.eq_ignore_ascii_case(id),
                None => text.contains(*term),
            })
    }
}

pub(super) fn save(index: &mut Index, rows: Vec<Vec<Release>>) -> Result<()> {
    let data = serde_json::to_vec(&rows).map_err(|e| e.to_string())?;
    if data.len() > crate::search::LIMIT {
        return Err("NuGet search metadata exceeds 16 MiB".into());
    }
    index.assets.insert(ROUTE.into(), data);
    Ok(())
}

pub fn results(
    bytes: &[u8],
    query: &str,
    prerelease: bool,
    skip: usize,
    take: usize,
) -> Result<Value> {
    let rows: Vec<Vec<Release>> = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let query = query.to_lowercase();
    let terms: Vec<_> = query.split_whitespace().collect();
    let mut total = 0;
    let mut data = Vec::new();
    for mut versions in rows {
        if versions.is_empty() {
            return Err("Empty NuGet package record".into());
        }
        if !prerelease {
            versions.retain(|r| !r.version.contains('-'));
        }
        let Some(latest) = versions.last().filter(|r| r.matches(&terms)) else {
            continue;
        };
        total += 1;
        if total <= skip || data.len() >= take {
            continue;
        }
        let history: Vec<_> = versions
            .iter()
            .map(|r| {
                json!({
                    "@id":r.leaf,"version":r.version,"downloads":0
                })
            })
            .collect();
        data.push(json!({
            "@id":latest.leaf,"registration":latest.registration,
            "id":latest.id,"version":latest.version,"title":latest.title,
            "description":latest.description,"authors":latest.authors,"tags":latest.tags,
            "totalDownloads":0,"verified":false,"versions":history
        }));
    }
    Ok(json!({"totalHits":total,"data":data}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_query_page_is_not_a_decode_error() {
        assert_eq!(
            results(b"[]", "", false, 0, 20).unwrap(),
            json!({"totalHits":0,"data":[]})
        );
        for bad in [b"[".as_slice(), b"{}", b"[[]]", b"[[{}]]"] {
            assert!(results(bad, "absent", false, 0, 20).is_err());
        }
    }
}
