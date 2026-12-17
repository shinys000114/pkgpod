// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, Write};

use clap::{Args, Subcommand};
use pkgpod_model::{Distribution, DistributionInput, InstallGuide, KeyInfo, KeyInput};

use crate::display::{DisplayRows, Row, print};
use crate::http::{Api, Error, Result, file_path, read};

const SHARED_FORMATS: &[&str] = &["files", "deb", "rpm"];
const REGISTRY_FORMATS: &[&str] = &[
    "apk",
    "arch",
    "ipk",
    "pypi",
    "npm",
    "cargo",
    "maven",
    "go",
    "gems",
    "nuget",
    "composer",
    "pub",
    "cran",
    "conda",
    "helm",
    "terraform",
    "galaxy",
    "conan",
    "swift",
];

fn formats(source: bool) -> clap::builder::PossibleValuesParser {
    let extra: &[&str] = if source { &["apk"] } else { REGISTRY_FORMATS };
    clap::builder::PossibleValuesParser::new(SHARED_FORMATS.iter().chain(extra).copied())
}

#[derive(Debug, Subcommand)]
pub enum Key {
    /// List public signing identities and fingerprints.
    List,
    /// Generate an OpenPGP signing key on the server.
    Create {
        id: String,
        /// Identity to include in the public key.
        #[arg(long)]
        uid: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DistributionCommand {
    /// List all public snapshots.
    List,
    /// Show the current public snapshot for a repository.
    Show { repo: String },
    /// Publish an immutable version at a public address.
    Publish(Publish),
    /// Print the server's client setup instructions, without running them.
    Install { repo: String },
}

#[derive(Debug, Args)]
pub struct Publish {
    repo: String,
    /// A specific repository version, never a moving label.
    #[arg(long, visible_alias = "repo-version")]
    version: u64,
    /// Acknowledge that this snapshot will be downloadable without login.
    #[arg(long, required = true)]
    public: bool,
    #[command(flatten)]
    destination: Destination,
}

#[derive(Debug, Args)]
pub(crate) struct Destination<const SOURCE: bool = false> {
    #[arg(long, value_parser = formats(SOURCE))]
    format: String,
    /// Public host with optional port, without a URL scheme.
    #[arg(long)]
    host: String,
    /// Relative public path. Omit for the host root.
    #[arg(long, default_value = "")]
    prefix: String,
    #[arg(long, required_if_eq_any([("format","deb"), ("format","rpm")]),
          help = if SOURCE {
              "Upstream public key label for deb and rpm."
          } else {
              "Signing key ID for deb, rpm and Terraform providers. Optional for Terraform modules."
          })]
    key: Option<String>,
    /// Expose the public key at the host's /_key.asc.
    #[arg(long)]
    host_key: bool,
    /// Expose key.asc under the repository prefix.
    #[arg(long)]
    repo_key: bool,
    /// Expose the public key under /keys/ID/key.asc.
    #[arg(long)]
    central_key: bool,
    /// Debian suite (default stable).
    #[arg(long)]
    suite: Option<String>,
    /// Debian component (repeatable, default main).
    #[arg(long)]
    component: Vec<String>,
    /// APT architecture (default amd64) or APK mirror architecture (default x86_64). Repeatable.
    #[arg(long)]
    architecture: Vec<String>,
}

impl Publish {
    fn into_input(self) -> Result<DistributionInput> {
        if !self.public {
            return Err(Error::input("public distribution requires --public"));
        }
        self.destination.into_input(self.version)
    }
}

impl<const SOURCE: bool> Destination<SOURCE> {
    pub(crate) fn into_input(mut self, version: u64) -> Result<DistributionInput> {
        if !self.prefix.is_empty() {
            file_path(&self.prefix)?;
        }
        let expose_key = self.host_key || self.repo_key || self.central_key;
        match self.format.as_str() {
            "terraform" if self.key.is_none() && !expose_key => {}
            "deb" | "rpm" | "terraform" => {
                if !self.key.as_deref().is_some_and(pkgpod_model::valid_repo) {
                    return Err(Error::input("expected a signing key ID with --key"));
                }
            }
            _ if self.key.is_some() || expose_key => {
                return Err(Error::input("this format does not use signing key options"));
            }
            _ => {}
        }
        if self.format == "deb" {
            self.suite.get_or_insert_with(|| "stable".into());
            if self.component.is_empty() {
                self.component.push("main".into());
            }
            if self.architecture.is_empty() {
                self.architecture.push("amd64".into());
            }
        } else if SOURCE
            && self.format == "apk"
            && self.suite.is_none()
            && self.component.is_empty()
        {
            if self.architecture.is_empty() {
                self.architecture.push("x86_64".into())
            }
        } else if self.suite.is_some()
            || !self.component.is_empty()
            || !self.architecture.is_empty()
        {
            return Err(Error::input(
                "suite, component and architecture options require deb",
            ));
        }
        Ok(DistributionInput {
            version,
            format: self.format,
            host: self.host,
            prefix: self.prefix,
            suite: self.suite.unwrap_or_default(),
            components: self.component,
            architectures: self.architecture,
            key: self.key.unwrap_or_default(),
            host_key: self.host_key,
            repo_key: self.repo_key,
            central_key: self.central_key,
        })
    }
}

pub(crate) async fn key(api: &Api, cmd: Key, json: bool) -> Result<()> {
    let url = api.root.join("keys").expect("constant relative URL");
    match cmd {
        Key::List => print(&read::<Vec<KeyInfo>>(api.client.get(url)).await?, json),
        Key::Create { id, uid } => {
            if !pkgpod_model::valid_repo(&id) {
                return Err(Error::input("invalid signing key ID"));
            }
            let request = api.client.post(url).json(&KeyInput { id, uid });
            print(&read::<KeyInfo>(request).await?, json)
        }
    }
}

pub(crate) async fn run(api: &Api, cmd: DistributionCommand, json: bool) -> Result<()> {
    let client = &api.client;
    match cmd {
        DistributionCommand::List => {
            let url = api
                .root
                .join("distributions")
                .expect("constant relative URL");
            print(&read::<Vec<Distribution>>(client.get(url)).await?, json)
        }
        DistributionCommand::Show { repo } => {
            let url = api.repo(&repo, "distribution")?;
            print(&read::<Distribution>(client.get(url)).await?, json)
        }
        DistributionCommand::Publish(args) => {
            let url = api.repo(&args.repo, "distribution")?;
            let request = client.post(url).json(&args.into_input()?);
            print(&read::<Distribution>(request).await?, json)
        }
        DistributionCommand::Install { repo } => {
            let url = api.repo(&repo, "install")?;
            print(&read::<InstallGuide>(client.get(url)).await?, json)
        }
    }
}

impl Row for KeyInfo {
    const HEADER: &'static str = "ID\tFINGERPRINT\tUID";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}\t{}\t{}", self.id, self.fingerprint, self.uid)
    }
}

impl Row for Distribution {
    const HEADER: &'static str = "REPO\tVERSION\tFORMAT\tADDRESS\tKEY\tFINGERPRINT\tGENERATION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let c = &self.config;
        writeln!(
            out,
            "{}\t{}\t{}\t{}/{}\t{}\t{}\t{}",
            self.repo,
            c.version,
            c.format,
            c.host,
            c.prefix,
            c.key,
            self.fingerprint,
            self.generation
        )
    }
}

impl DisplayRows for InstallGuide {
    fn header(&self) -> String {
        let d = &self.distribution;
        format!(
            "# {} version {} ({})",
            d.repo, d.config.version, d.config.format
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        if !self.distribution.fingerprint.is_empty() {
            writeln!(
                out,
                "# OpenPGP fingerprint {}",
                self.distribution.fingerprint
            )?;
            if let Some(url) = &self.key_url {
                writeln!(out, "# Public key {url}")?;
            } else {
                writeln!(
                    out,
                    "# Obtain the public key separately and verify its fingerprint."
                )?;
            }
        }
        for command in &self.commands {
            writeln!(out, "{command}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;
    use clap::{CommandFactory, Parser};

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    fn parse(args: &[&str]) -> Option<Publish> {
        let cli = Cli::try_parse_from(
            [
                "pkgpod",
                "distribution",
                "publish",
                "archive",
                "--version",
                "4",
                "--host",
                "example.test:9020",
            ]
            .into_iter()
            .chain(args.iter().copied()),
        )
        .ok()?;
        let Command::Distribution(DistributionCommand::Publish(body)) = cli.command else {
            panic!()
        };
        Some(body)
    }

    #[test]
    fn hosted_and_group_formats_are_distinct_from_upstream_source_formats() {
        for format in REGISTRY_FORMATS {
            let args = ["--format", format, "--public"];
            let input = parse(&args).unwrap().into_input().unwrap();
            assert_eq!(input.format, *format);
            assert!(input.key.is_empty() && input.suite.is_empty());
            let mut args = args.to_vec();
            args.push("--host-key");
            assert!(parse(&args).unwrap().into_input().is_err());
            args.extend(["--key", "signing", "--repo-key", "--central-key"]);
            let result = parse(&args).unwrap().into_input();
            if *format == "terraform" {
                let signed = result.unwrap();
                assert_eq!(signed.key, "signing");
                assert!(signed.host_key && signed.repo_key && signed.central_key);
            } else {
                assert!(result.is_err());
            }
        }
        let cli = Cli::command();
        for (kind, action) in [
            ("group", "preview"),
            ("group", "publish"),
            ("source", "create"),
        ] {
            let command = cli
                .find_subcommand(kind)
                .unwrap()
                .find_subcommand(action)
                .unwrap();
            let format = command
                .get_arguments()
                .find(|a| a.get_id() == "format")
                .unwrap();
            let choices = format.get_possible_values();
            let extra: &[&str] = if kind == "source" {
                &["apk"]
            } else {
                REGISTRY_FORMATS
            };
            assert!(
                choices
                    .iter()
                    .map(|v| v.get_name())
                    .eq(SHARED_FORMATS.iter().chain(extra).copied())
            );
        }
    }

    #[test]
    fn publishing_is_explicit_and_format_specific() {
        assert!(parse(&["--format", "files"]).is_none());
        assert!(parse(&["--format", "rpm", "--public"]).is_none());
        let files = parse(&["--format", "files", "--public"])
            .unwrap()
            .into_input()
            .unwrap();
        assert!(
            files.suite.is_empty() && files.components.is_empty() && files.architectures.is_empty()
        );
        assert!(!files.host_key && !files.repo_key && !files.central_key);
        assert!(
            parse(&["--format", "files", "--public", "--host-key"])
                .unwrap()
                .into_input()
                .is_err()
        );
        let rpm = parse(&[
            "--format",
            "rpm",
            "--key",
            "signing",
            "--public",
            "--central-key",
        ])
        .unwrap()
        .into_input()
        .unwrap();
        assert!(rpm.central_key && !rpm.repo_key && !rpm.host_key);
    }

    #[test]
    fn apt_defaults_can_be_replaced() {
        let base = [
            "--format",
            "deb",
            "--public",
            "--key",
            "signing",
            "--repo-key",
        ];
        let apt = parse(&base).unwrap().into_input().unwrap();
        assert_eq!(apt.suite, "stable");
        assert_eq!(apt.components, ["main"]);
        assert_eq!(apt.architectures, ["amd64"]);
        let mut args = base.to_vec();
        args.extend([
            "--suite",
            "noble",
            "--architecture",
            "arm64",
            "--architecture",
            "armhf",
            "--component",
            "extra",
        ]);
        let apt = parse(&args).unwrap().into_input().unwrap();
        assert_eq!(apt.suite, "noble");
        assert_eq!(apt.components, ["extra"]);
        assert_eq!(apt.architectures, ["arm64", "armhf"]);
    }
}
