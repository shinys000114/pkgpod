// SPDX-License-Identifier: AGPL-3.0-only
//! Template versions and per-repository settings revisions are independent
//! of repository content versions. The JSON from show can be edited directly.

use crate::{
    display::{Row, print},
    http::{Api, Error, Result, read, repo_name},
};
use clap::{Args, Subcommand};
use pkgpod_model::{
    Create, PublishRules, Repo, Settings, SettingsInput, Template, TemplateCreate, TemplateInput,
};
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};
use tokio::io::AsyncReadExt;

#[derive(Debug, Subcommand)]
pub enum Templates {
    /// List all versions, including retired templates and their usage counts.
    List,
    /// Export a version with --json. Defaults to the newest, even if retired.
    Show {
        name: String,
        #[arg(long, value_parser=clap::value_parser!(u64).range(1..))]
        version: Option<u64>,
    },
    /// Write a new template version from JSON or TOML. Use base = 0 to create.
    #[command(
        after_help = "Example template.toml\n\nname = \"builds\"\nbase = 0\ndescription = \"Pinned builds\"\n[rules]\nmax_file_bytes = 0\nimmutable = true\nrequired_paths = [\"manifest.json\"]\n\nEdit the result of 'template show NAME --json' to add the next version."
    )]
    Define {
        /// Template input or edited JSON export. The exported version becomes the base.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Retire a version without altering repositories already created from it.
    Retire {
        name: String,
        #[arg(long, value_parser=clap::value_parser!(u64).range(1..))]
        version: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum Repository {
    /// Create an empty repository, optionally with rules from one template version.
    #[command(
        after_help = "Example: pkgpod repo create builds --template stable --template-version 2"
    )]
    Create {
        name: String,
        #[arg(long, requires = "template_version")]
        template: Option<String>,
        #[arg(long, requires="template", value_parser=clap::value_parser!(u64).range(1..))]
        template_version: Option<u64>,
    },
    /// Show publication rules and archive status. Use --json to export for editing.
    Settings { name: String },
    /// Replace archive status and publication rules from a JSON or TOML file.
    #[command(
        after_help = "Example settings.toml\n\nbase = 0\narchived = false\n[rules]\nmax_file_bytes = 1048576\nimmutable = false\nrequired_paths = []\n\nUse the current settings revision as base. Zero max_file_bytes disables the extra size limit."
    )]
    SetSettings {
        name: String,
        /// Settings input or edited JSON export. The exported revision becomes the base.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Make a repository read-only, retaining its publication rules.
    Archive(Archive),
    /// Resume publication with the existing rules.
    Unarchive(Archive),
}

#[derive(Debug, Args)]
pub struct Archive {
    name: String,
    /// Current settings revision from 'repo settings', independent of the file version.
    #[arg(long, visible_alias = "base")]
    expected_revision: u64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Document<I, E> {
    Input(I),
    Export(E),
}

async fn document<I: DeserializeOwned, E: DeserializeOwned>(
    path: &Path,
    fields: &str,
) -> Result<Document<I, E>> {
    read_document(path, fields).await
}

pub(crate) async fn read_document<T: DeserializeOwned>(path: &Path, fields: &str) -> Result<T> {
    const LIMIT: u64 = 1 << 20;
    let meta = tokio::fs::metadata(path).await?;
    let invalid = || {
        Error::input(format!(
            "{}: expected a regular file up to 1 MiB",
            path.display()
        ))
    };
    if !meta.is_file() || meta.len() > LIMIT {
        return Err(invalid());
    }
    let f = tokio::fs::File::open(path).await?;
    let mut text = String::new();
    f.take(LIMIT + 1).read_to_string(&mut text).await?;
    if text.len() as u64 > LIMIT {
        return Err(invalid());
    }
    let fail = |kind: &str, reason: String| {
        Error::input(format!(
            "{}: invalid {kind} ({reason}). Expected {fields} or a --json export",
            path.display()
        ))
    };
    if path
        .extension()
        .is_some_and(|v| v.eq_ignore_ascii_case("toml"))
    {
        toml::from_str(&text).map_err(|e| fail("TOML", e.message().into()))
    } else {
        serde_json::from_str(&text).map_err(|e| fail("JSON", e.to_string()))
    }
}

pub(crate) async fn templates(api: &Api, action: Templates, json: bool) -> Result<()> {
    let url = api.root.join("templates").expect("constant relative URL");
    let template: Template = match action {
        Templates::List => return print(&read::<Vec<Template>>(api.client.get(url)).await?, json),
        Templates::Show { name, version } => {
            repo_name(&name)?;
            let versions: Vec<Template> = read(api.client.get(url)).await?;
            versions
                .into_iter()
                .filter(|v| v.name == name && version.is_none_or(|n| n == v.version))
                .max_by_key(|v| v.version)
                .ok_or_else(|| Error::input("no matching template version"))?
        }
        Templates::Define { file } => {
            let input = match document::<TemplateInput, Template>(
                &file,
                "name, base, description and rules",
            )
            .await?
            {
                Document::Input(v) => v,
                Document::Export(v) => TemplateInput {
                    name: v.name,
                    base: v.version,
                    description: v.description,
                    rules: v.rules,
                },
            };
            repo_name(&input.name)?;
            read(api.client.post(url).json(&input)).await?
        }
        Templates::Retire { name, version } => {
            repo_name(&name)?;
            let mut url = api.item("templates", &name)?;
            url.path_segments_mut()
                .expect("HTTP URL")
                .push(&version.to_string());
            read(api.client.delete(url)).await?
        }
    };
    print(&template, json)
}

pub(crate) async fn repository(api: &Api, action: Repository, json: bool) -> Result<()> {
    let (name, input) = match action {
        Repository::Create {
            name,
            template,
            template_version,
        } => {
            repo_name(&name)?;
            let request = match (template, template_version) {
                (None, None) => api.client.post(api.repos()).json(&Create { name }),
                (Some(template), Some(version)) => {
                    repo_name(&template)?;
                    let url = api
                        .root
                        .join("templates/create")
                        .expect("constant relative URL");
                    api.client.post(url).json(&TemplateCreate {
                        name,
                        template,
                        version,
                    })
                }
                _ => {
                    return Err(Error::input(
                        "use --template and --template-version together",
                    ));
                }
            };
            return print(&read::<Repo>(request).await?, json);
        }
        Repository::Settings { name } => {
            let request = api.client.get(api.repo(&name, "settings")?);
            return print(&read::<Settings>(request).await?, json);
        }
        Repository::SetSettings { name, file } => {
            let input = match document::<SettingsInput, Settings>(&file, "base, archived and rules")
                .await?
            {
                Document::Input(v) => v,
                Document::Export(v) => SettingsInput {
                    base: v.revision,
                    archived: v.archived,
                    rules: v.rules,
                },
            };
            (name, input)
        }
        Repository::Archive(ref args) | Repository::Unarchive(ref args) => {
            let url = api.repo(&args.name, "settings")?;
            let settings: Settings = read(api.client.get(url)).await?;
            // Never submit rules read from an earlier revision with a future
            // base. Another writer could advance to that base before the PUT.
            if args.expected_revision > settings.revision {
                return Err(Error::input(format!(
                    "current settings revision is {}",
                    settings.revision
                )));
            }
            // Keep the caller's expected revision so racing edits are rejected.
            (
                args.name.clone(),
                SettingsInput {
                    base: args.expected_revision,
                    archived: matches!(action, Repository::Archive(_)),
                    rules: settings.rules,
                },
            )
        }
    };
    let url = api.repo(&name, "settings")?;
    print(
        &read::<Settings>(api.client.put(url).json(&input)).await?,
        json,
    )
}

fn rules(out: &mut impl Write, rules: &PublishRules) -> io::Result<()> {
    write!(
        out,
        "{}\t{}\t{}",
        rules.max_file_bytes,
        rules.immutable,
        serde_json::json!(rules.required_paths)
    )
}

impl Row for Template {
    const HEADER: &'static str =
        "NAME\tVERSION\tRETIRED\tUSES\tMAX_FILE_BYTES\tIMMUTABLE\tREQUIRED_PATHS\tDESCRIPTION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        write!(
            out,
            "{}\t{}\t{}\t{}\t",
            self.name, self.version, self.retired, self.uses
        )?;
        rules(out, &self.rules)?;
        writeln!(out, "\t{}", serde_json::json!(self.description))
    }
}

impl Row for Settings {
    const HEADER: &'static str =
        "REVISION\tARCHIVED\tTEMPLATE\tMAX_FILE_BYTES\tIMMUTABLE\tREQUIRED_PATHS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        write!(out, "{}\t{}\t", self.revision, self.archived)?;
        if self.template.is_empty() {
            write!(out, "-\t")?;
        } else {
            write!(out, "{}@{}\t", self.template, self.template_version)?;
        }
        rules(out, &self.rules)?;
        writeln!(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: crate::Command,
    }

    #[test]
    fn template_creation_pins_an_explicit_positive_version() {
        let mut args = vec!["pkgpod", "repo", "create", "builds"];
        assert!(Cli::try_parse_from(&args).is_ok());
        args.extend(["--template", "stable"]);
        assert!(Cli::try_parse_from(&args).is_err());
        args.extend(["--template-version", "0"]);
        assert!(Cli::try_parse_from(&args).is_err());
        args.pop();
        args.push("1");
        assert!(Cli::try_parse_from(&args).is_ok());
        assert!(Cli::try_parse_from(["pkgpod", "repo", "archive", "builds"]).is_err());
    }

    #[tokio::test]
    async fn input_files_are_bounded_and_reject_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(&path,br#"{"base":0,"archived":false,"rules":{"required_paths":[],"immutable":true,"max_file_bytes":0,"unknown":1}}"#).unwrap();
        assert!(
            document::<SettingsInput, Settings>(&path, "settings")
                .await
                .is_err()
        );
        std::fs::File::create(&path)
            .unwrap()
            .set_len((1 << 20) + 1)
            .unwrap();
        assert!(
            document::<SettingsInput, Settings>(&path, "settings")
                .await
                .is_err()
        );
    }
}
