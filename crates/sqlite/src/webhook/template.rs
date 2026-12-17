// SPDX-License-Identifier: AGPL-3.0-only
//! Strict, local JSON configuration. Placeholders never contribute syntax.
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};

const EVENTS: &[&str] = &[
    "repository.version",
    "job.completed",
    "label.changed",
    "reference.changed",
    "channel.changed",
    "operation.completed",
];
fn defaults() -> Vec<String> {
    vec!["repository.version".into()]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "defaults")]
    events: Vec<String>,
    #[serde(default)]
    repositories: Vec<String>,
    #[serde(default)]
    channels: Vec<String>,
    preset: Option<String>,
    template: Option<Value>,
    url: Option<String>,
    #[serde(skip)]
    revision: String,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(65537).read_to_end(&mut bytes))
        .map_err(|_| "Cannot read local webhook JSON file")?;
    if bytes.len() > 65536 {
        return Err("Webhook JSON exceeds 64 KiB".into());
    }
    Ok(bytes)
}

fn variable(name: &str, event: &Value) -> Result<Value, String> {
    match name {
        "event" | "repo" | "delivery_id" | "created_at" | "request_id" | "version"
        | "rollback_from" | "channel" | "generation" | "bundle" | "digest" | "plan_id"
        | "action" | "target" | "ref_seq" | "name" | "previous" | "summary" | "url" => {
            Ok(event[name].clone())
        }
        _ => Err(format!("Unknown webhook variable: {name}")),
    }
}

fn interpolate(text: &str, event: &Value, count: &mut usize) -> Result<Value, String> {
    let mut rest = text;
    let mut out = String::new();
    while let Some((before, tail)) = rest.split_once("{{") {
        if before.contains("}}") {
            return Err("Unmatched webhook placeholder".into());
        }
        let (name, after) = tail
            .split_once("}}")
            .ok_or("Incomplete webhook placeholder")?;
        *count += 1;
        if *count > 64 {
            return Err("At most 64 webhook substitutions".into());
        }
        let value = variable(name, event)?;
        if rest == text && before.is_empty() && after.is_empty() {
            return Ok(value);
        }
        out.push_str(before);
        match value {
            Value::Null => (),
            Value::String(s) => out.push_str(&s),
            v => out.push_str(&v.to_string()),
        }
        rest = after;
    }
    if rest.contains("}}") {
        return Err("Unmatched webhook placeholder".into());
    }
    out.push_str(rest);
    Ok(Value::String(out))
}

fn render(value: &mut Value, event: &Value, count: &mut usize) -> Result<(), String> {
    match value {
        Value::Array(items) => {
            for child in items {
                render(child, event, count)?;
            }
        }
        Value::Object(fields) => {
            for (name, child) in fields {
                if name.contains("{{") || name.contains("}}") {
                    return Err("Webhook placeholders are only allowed in values".into());
                }
                render(child, event, count)?;
            }
        }
        Value::String(s) => *value = interpolate(s, event, count)?,
        _ => (),
    }
    Ok(())
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read(path)?;
        let mut p: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid webhook config: {e}"))?;
        if p.events.is_empty() || p.events.iter().any(|s| !EVENTS.contains(&s.as_str())) {
            return Err(format!("Choose webhook events from {}", EVENTS.join(", ")));
        }
        if p.repositories
            .iter()
            .chain(&p.channels)
            .any(|n| !pkgpod_model::valid_repo(n))
        {
            return Err("Invalid webhook repository or channel name".into());
        }
        match (p.preset.as_deref(), &p.template) {
            (None, None) | (Some("json"), None) => (),
            (Some("messenger"), None) => p.template = Some(json!({"text":"{{summary}}"})),
            (Some("github"), None) => {
                p.template = Some(json!({
                "event_type":"{{event}}","client_payload":{"repo":"{{repo}}","version":"{{version}}",
                "delivery_id":"{{delivery_id}}","summary":"{{summary}}","url":"{{url}}"}}))
            }
            (None, Some(Value::Object(_))) => (),
            _ => {
                return Err(
                    "Choose one JSON object template or preset json, messenger or github".into(),
                );
            }
        }
        p.revision = hex::encode(Sha256::digest(&bytes));
        if let Some(template) = &p.template {
            render(&mut template.clone(), &Value::Null, &mut 0)?;
        }
        Ok(p)
    }

    pub(super) fn extended(&self) -> bool {
        self.events.iter().any(|e| e != "repository.version")
    }

    pub(super) fn accepts(&self, event: &Value) -> bool {
        let matches = |filter: &[String], key: &str| {
            filter
                .iter()
                .any(|name| event[key].as_str() == Some(name.as_str()))
        };
        self.events
            .iter()
            .any(|name| event["event"].as_str() == Some(name.as_str()))
            && ((self.repositories.is_empty() && self.channels.is_empty())
                || matches(&self.repositories, "repo")
                || matches(&self.channels, "channel"))
    }

    pub(super) fn body(&self, event: &Value) -> Result<Option<String>, String> {
        let Some(mut body) = self.template.clone() else {
            return Ok(None);
        };
        let mut values = event.clone();
        if values["summary"].is_null() {
            let label = ["repo", "channel", "target"]
                .iter()
                .find_map(|k| event[*k].as_str())
                .unwrap_or("");
            let number = event["version"]
                .as_u64()
                .or_else(|| event["generation"].as_u64());
            let suffix = number.map_or_else(String::new, |n| format!(" #{n}"));
            values["summary"] = json!(format!(
                "{} {label}{suffix}",
                event["event"].as_str().unwrap_or("")
            ));
        }
        if let Some(url) = &self.url {
            values["url"] = json!(url);
        }
        render(&mut body, &values, &mut 0)?;
        Ok(Some(body.to_string()))
    }

    pub(super) fn revision(&self) -> &str {
        &self.revision
    }

    pub fn preview(&self, path: &Path) -> Result<Value, String> {
        let sample: Value = serde_json::from_slice(&read(path)?).map_err(|e| e.to_string())?;
        if !sample["event"]
            .as_str()
            .is_some_and(|e| EVENTS.contains(&e))
        {
            return Err("Expected a sample with a supported event name".into());
        }
        let body = match self.body(&sample)? {
            Some(data) => serde_json::from_str(&data).map_err(|e| e.to_string())?,
            None => sample.clone(),
        };
        Ok(json!({"selected":self.accepts(&sample),"revision":self.revision,"body":body}))
    }
}
