// SPDX-License-Identifier: AGPL-3.0-only
//! The sidecar is a normal pinned entry, covered by the bundle digest and
//! carried unchanged through offline export. It grants no system privileges.
use super::*;
use tempfile::NamedTempFile;

pub(crate) const PATH: &str = "pkgpod.attributes.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    schema_version: u32,
    custom_fields: Vec<Field>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    key: String,
    title: String,
    revision: u32,
    target: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    searchable: bool,
    #[serde(default)]
    values: Vec<String>,
    value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

fn text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

impl Field {
    fn valid(&self) -> bool {
        let field = self.key.strip_prefix("org.").unwrap_or_default();
        let choices = matches!(self.kind.as_str(), "enum" | "multi_enum");
        if field.is_empty()
            || field.len() > 80
            || !field
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || !text(&self.title)
            || self.revision == 0
            || self.values.len() > 128
            || choices == self.values.is_empty()
            || !self.values.iter().all(|s| text(s))
            || self.values.iter().collect::<HashSet<_>>().len() != self.values.len()
        {
            return false;
        }
        match self.target.as_str() {
            "file_version"
                if self
                    .path
                    .as_deref()
                    .is_some_and(|p| p != PATH && pkgpod_model::valid_path(p))
                    && self.sha256.is_some() => {}
            "bundle" | "repository_version" if self.path.is_none() && self.sha256.is_none() => {}
            _ => return false,
        }
        let choice = |v: &Value| {
            v.as_str()
                .is_some_and(|s| self.values.iter().any(|item| item == s))
        };
        match self.kind.as_str() {
            "string" => self.value.as_str().is_some_and(text),
            "boolean" => self.value.is_boolean(),
            "integer" => self.value.is_i64(),
            "date" => self.value.as_str().is_some_and(|s| {
                s.len() == 10
                    && s.parse::<toml::value::Datetime>()
                        .is_ok_and(|d| d.date.is_some() && d.time.is_none())
            }),
            "enum" => choice(&self.value),
            "multi_enum" => self.value.as_array().is_some_and(|items| {
                !items.is_empty()
                    && items.len() <= self.values.len()
                    && items.iter().all(choice)
                    && items.iter().collect::<HashSet<_>>().len() == items.len()
            }),
            _ => false,
        }
    }

    fn matches(&self, key: &str, value: &str) -> bool {
        let same = |v: &Value| match v {
            Value::Bool(b) => value.parse::<bool>().ok() == Some(*b),
            Value::Number(n) => value.parse::<i64>().ok() == n.as_i64(),
            _ => v.as_str() == Some(value),
        };
        self.searchable
            && self.key == key
            && match self.value.as_array() {
                Some(values) => values.iter().any(same),
                None => same(&self.value),
            }
    }
}

impl Document {
    fn validate(&self) -> Result<()> {
        let mut targets = HashSet::new();
        if self.schema_version != 1
            || !(1..=256).contains(&self.custom_fields.len())
            || self
                .custom_fields
                .iter()
                .any(|f| !f.valid() || !targets.insert((&f.key, &f.target, &f.path)))
        {
            return Err(Error::input(
                "expected 1–256 distinct, typed org.* fields with positive revisions in schema version 1",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_files(&self, entries: &[Entry]) -> Result<()> {
        for field in &self.custom_fields {
            if let Some(path) = &field.path
                && !entries
                    .iter()
                    .any(|e| e.path == *path && Some(&e.sha256) == field.sha256.as_ref())
            {
                return Err(Error::input(format!(
                    "{} must reference a matching file and SHA-256 in the same publication: {path}",
                    field.key
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn prepare(path: &Path) -> Result<(Document, NamedTempFile)> {
    let fields: Document = local_json(path)?;
    fields.validate()?;
    // Stage the exact validated values even if the input changes later.
    let mut snapshot = NamedTempFile::new()?;
    serde_json::to_writer(&mut snapshot, &fields).map_err(io::Error::other)?;
    snapshot.flush()?;
    if snapshot.as_file().metadata()?.len() > MAX_DOCUMENT {
        return Err(Error::input("attributes exceed 4 MiB"));
    }
    Ok((fields, snapshot))
}

pub(crate) async fn report(api: &Api, name: &str, filter: Option<&str>, json: bool) -> Result<()> {
    let filter = filter
        .map(|term| {
            term.split_once('=')
                .filter(|(key, value)| !key.is_empty() && !value.is_empty())
                .ok_or_else(|| Error::input("expected KEY=VALUE"))
        })
        .transpose()?;
    let (manifest, _) = offline::pinned(api, name).await?;
    let mut sources = vec![];
    let mut missing = vec![];
    for member in manifest.members {
        let Some(entry) = member.files.iter().find(|e| e.path == PATH) else {
            missing.push(member.pin);
            continue;
        };
        if entry.size > MAX_DOCUMENT {
            return Err(Error::input("attributes exceed 4 MiB"));
        }
        let mut fields: Document =
            serde_json::from_slice(&document(api, &member.pin, entry).await?)
                .map_err(|_| Error::input("invalid pinned attributes"))?;
        fields.validate()?;
        fields.check_files(&member.files)?;
        if let Some((key, value)) = filter {
            fields.custom_fields.retain(|f| f.matches(key, value));
            if fields.custom_fields.is_empty() {
                continue;
            }
        }
        sources.push(json!({"pin":member.pin,"sha256":entry.sha256,"document":fields}));
    }
    let report =
        json!({"bundle":name,"digest":manifest.digest,"sources":sources,"missing":missing});
    details(&report, json)
}
