// SPDX-License-Identifier: AGPL-3.0-only
//! Reuse the hosted parser and version comparison rules for classic releases.
use super::{chart, chart_version, convert, parse};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub struct Selected {
    pub name: String,
    pub label: String,
    pub metadata: Value,
}

pub fn select(raw: &[u8], selectors: &[String]) -> Result<Vec<Selected>, String> {
    let doc = convert(&parse(raw)?, "");
    if doc["apiVersion"] != "v1" {
        return Err("Expected a classic v1 chart repository".into());
    }
    let mut selected = BTreeMap::new();
    let mut matched = BTreeSet::new();
    for selector in selectors {
        let (name, exact) = selector
            .split_once('@')
            .map_or((selector.as_str(), None), |(n, v)| (n, Some(v)));
        let entries = doc["entries"][name]
            .as_array()
            .ok_or_else(|| format!("No chart named {name}"))?;
        for entry in entries {
            let label = entry["version"]
                .as_str()
                .ok_or("Expected a chart version")?;
            if exact.is_some_and(|v| v != label) {
                continue;
            }
            if label.len() > 128
                || entry["name"] != name
                || !matches!(entry["apiVersion"].as_str(), Some("v1" | "v2"))
            {
                return Err("Invalid chart identity in index".into());
            }
            matched.insert(selector);
            let key = (name.to_owned(), chart_version(label)?);
            if selected
                .insert(
                    key,
                    Selected {
                        name: name.into(),
                        label: label.into(),
                        metadata: entry.clone(),
                    },
                )
                .is_some()
            {
                return Err(format!(
                    "Overlapping selection or duplicate chart {name} {label}"
                ));
            }
            if selected.len() > 128 {
                return Err("Select at most 128 chart versions".into());
            }
        }
    }
    if matched.len() != selectors.len() || selected.is_empty() {
        return Err("A selected chart version is missing".into());
    }
    Ok(selected.into_values().rev().collect())
}

pub fn verify(data: &[u8], name: &str, label: &str) -> Result<(), String> {
    let (_, _, meta) = chart(data, &mut (128 << 20), &mut (512 << 10))?;
    if meta["name"] != name || meta["version"] != label {
        return Err("Chart archive disagrees with index.yaml".into());
    }
    Ok(())
}

pub fn index(entries: BTreeMap<String, Vec<Value>>) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&json!({"apiVersion":"v1","entries":entries})).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_versions_remain_distinct_from_unrequested_charts() {
        let raw = b"apiVersion: v1\nentries:\n  demo:\n  - {apiVersion: v2, name: demo, version: 1.2.3}\n  - {apiVersion: v2, name: demo, version: '1.2'}\n";
        let selected = select(raw, &["demo@1.2".into()]).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].label, "1.2");
        assert_eq!(select(raw, &["demo".into()]).unwrap().len(), 2);
        assert!(select(raw, &["demo@1.2.0".into()]).is_err());
        assert!(select(raw, &["demo".into(), "demo@1.2".into()]).is_err());
    }
}
