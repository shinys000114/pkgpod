// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, Write};

use clap::{Args, Subcommand};
use pkgpod_model::{
    AptProof, AptSigner, Distribution, DistributionInput, InstallGuide, KeyInfo, KeyInput,
};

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

fn formats(source: bool, group: bool) -> clap::builder::PossibleValuesParser {
    clap::builder::PossibleValuesParser::new(
        SHARED_FORMATS
            .iter()
            .chain(REGISTRY_FORMATS)
            .copied()
            .chain((group || source).then_some("oci")),
    )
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
    /// Compare HEAD to the public snapshot. Probe public HTTPS endpoints from this machine only with --external.
    Check {
        repo: String,
        #[arg(long)]
        external: bool,
    },
    /// Browse generated indexes and public files, 100 children at a time (admin).
    #[command(visible_alias = "list-files")]
    Files {
        repo: String,
        #[arg(default_value = "")]
        directory: String,
        #[arg(long, requires = "generation")]
        after: Option<String>,
        #[arg(long)]
        generation: Option<String>,
    },
    /// Preview and manage public read addresses. Always prints JSON.
    Address {
        repo: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "")]
        prefix: String,
        /// Apply a reviewed action at the previewed generation and revision.
        #[arg(long,value_parser=["stage","promote","retire"],requires_all=["generation","revision"])]
        action: Option<String>,
        #[arg(long, requires = "action")]
        generation: Option<String>,
        #[arg(long, requires = "action")]
        revision: Option<u64>,
    },
    /// List all public snapshots.
    List,
    /// Show the current public snapshot for a repository.
    Show { repo: String },
    /// Publish an immutable version at a public address.
    Publish(Publish),
    /// Show the proposed installation instructions and check public key routes without publishing.
    Preview {
        repo: String,
        #[arg(long, visible_alias = "repo-version")]
        version: u64,
        #[command(flatten)]
        destination: Destination,
    },
    /// List APT signing generations, fingerprints and signed index hashes.
    History {
        repo: String,
        /// Select one suite across generations. Defaults to each generation's primary suite.
        #[arg(long)]
        suite: Option<String>,
    },
    /// Save an original InRelease and signer certificate for offline verification.
    ExportProof {
        repo: String,
        /// Select a published suite. Defaults to this generation's primary suite.
        #[arg(long)]
        suite: Option<String>,
        #[arg(long)]
        generation: String,
        #[arg(long)]
        output: std::path::PathBuf,
    },
    /// Print the server's client setup instructions, without running them.
    #[command(visible_alias = "install-guide")]
    Install {
        repo: String,
        /// Print APT deb822 .sources setup instead of the legacy .list form.
        #[arg(long)]
        deb822: bool,
        /// Show the instructions for this APT suite instead of the primary.
        #[arg(long)]
        suite: Option<String>,
    },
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
pub struct Destination<const SOURCE: bool = false, const GROUP: bool = false> {
    #[arg(long, value_parser = formats(SOURCE, GROUP))]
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
    /// Replace the default host public key filename.
    #[arg(long, default_value = "")]
    host_key_name: String,
    /// Add a host public key alias (repeatable).
    #[arg(long)]
    host_key_alias: Vec<String>,
    /// Replace the default repo public key filename.
    #[arg(long, default_value = "")]
    repo_key_name: String,
    /// Add a repo public key alias (repeatable).
    #[arg(long)]
    repo_key_alias: Vec<String>,
    /// Publish central key files on this host[:port] instead of the repository host.
    #[arg(long, default_value = "")]
    central_key_host: String,
    /// Publish a current or earlier APT signer by full fingerprint (repeatable).
    #[arg(long)]
    pin_key: Vec<String>,
    /// Replace the default central public key filename.
    #[arg(long, default_value = "")]
    central_key_name: String,
    /// Add a central public key alias (repeatable).
    #[arg(long)]
    central_key_alias: Vec<String>,
    /// Prefer this scope when enabled, otherwise use the first active address.
    #[arg(long, value_parser=["auto","host","repo","central"])]
    prefer_key: Option<String>,
    /// Plain text for users who need to register the public key separately.
    #[arg(long, default_value = "")]
    manual_key: String,
    /// Also distribute this public certificate during APT signing key rotation.
    #[arg(long, default_value = "")]
    extra_key: String,
    /// Informational APT keyring update deadline (YYYY-MM-DD).
    #[arg(long, default_value = "")]
    transition_until: String,
    /// APT priority. Omit to preserve the suite or inherit on first fork publication.
    #[arg(long,value_parser=["automatic","manual","upgrades","inherit"])]
    apt_policy: Option<String>,
    /// Debian suite (default stable) or Arch mirror database name (default pkgpod).
    #[arg(long)]
    suite: Option<String>,
    /// Also publish or import this APT suite. Repeat up to 15 times for hosted or 127 times for sources.
    #[arg(long)]
    additional_suite: Vec<String>,
    /// Debian component (default main) or Helm/CRAN NAME[@VERSION]. Repeatable.
    #[arg(long)]
    component: Vec<String>,
    /// APT architecture (default amd64, source for deb-src), APK source (x86_64), or Conda subdirectory (linux-64 plus noarch). Repeatable.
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

impl<const SOURCE: bool, const GROUP: bool> Destination<SOURCE, GROUP> {
    pub(crate) fn into_input(mut self, version: u64) -> Result<DistributionInput> {
        if !self.prefix.is_empty() {
            file_path(&self.prefix)?;
        }
        let expose_key = self.host_key || self.repo_key || self.central_key;
        match self.format.as_str() {
            "terraform" if SOURCE && (self.key.is_some() || expose_key) => {
                return Err(Error::input(
                    "Terraform proxies preserve upstream provider signatures",
                ));
            }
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
        } else if SOURCE && matches!(self.format.as_str(), "helm" | "cran") {
            if !(1..=64).contains(&self.component.len())
                || self.suite.is_some()
                || !self.architecture.is_empty()
            {
                return Err(Error::input(
                    "Select 1–64 packages with --component NAME[@VERSION]",
                ));
            }
        } else if SOURCE && self.format == "arch" {
            if self
                .suite
                .as_deref()
                .is_some_and(|db| !pkgpod_model::valid_repo(db))
                || !self.component.is_empty()
                || !self.architecture.is_empty()
            {
                return Err(Error::input("use --suite NAME for an Arch mirror database"));
            }
        } else if SOURCE
            && matches!(self.format.as_str(), "apk" | "conda")
            && self.suite.is_none()
            && self.component.is_empty()
        {
            if self.architecture.is_empty() {
                self.architecture.push(
                    if self.format == "conda" {
                        "linux-64"
                    } else {
                        "x86_64"
                    }
                    .into(),
                )
            }
        } else if self.suite.is_some()
            || !self.component.is_empty()
            || !self.architecture.is_empty()
        {
            return Err(Error::input(
                "suite, component and architecture options require deb",
            ));
        }
        let routes = pkgpod_model::KeyRoutes {
            host_name: self.host_key_name,
            repo_name: self.repo_key_name,
            central_name: self.central_key_name,
            central_host: self.central_key_host,
            pinned_keys: self
                .pin_key
                .iter()
                .map(|s| s.to_ascii_uppercase())
                .collect(),
            host_aliases: self.host_key_alias,
            repo_aliases: self.repo_key_alias,
            central_aliases: self.central_key_alias,
            preferred: self.prefer_key.unwrap_or_default(),
            manual: self.manual_key,
            extra_key: self.extra_key,
            transition_until: self.transition_until,
        };
        if SOURCE && !routes.extra_key.is_empty() {
            return Err(Error::input("Sources retain their upstream key"));
        }
        if self.apt_policy.is_some()
            && (self.format != "deb"
                || SOURCE
                || GROUP && self.apt_policy.as_deref() == Some("inherit"))
        {
            return Err(Error::input(
                "APT policy requires a hosted APT distribution. Only forks can inherit.",
            ));
        }
        if GROUP && !self.additional_suite.is_empty() {
            return Err(Error::input("APT groups accept a single suite"));
        }
        let input = DistributionInput {
            apt_selections: Vec::new(),
            additional_suites: self.additional_suite,
            apt_policy: self.apt_policy,
            key_routes: (routes != Default::default()).then_some(routes),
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
        };
        // Source overrides may reduce the total number of targets. Count them
        // in Create::into_input once all of the overrides have been applied.
        if !SOURCE {
            input
                .validate_hosted_suites()
                .map_err(|e| Error::input(e.to_string()))?;
        }
        input
            .validate_key_routes()
            .map_err(|e| Error::input(e.to_string()))?;
        Ok(input)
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
        DistributionCommand::Check { repo, external } => {
            crate::inspect::doctor(
                api,
                crate::inspect::Doctor {
                    area: "repo".into(),
                    repo: Some(repo),
                },
                external,
                json,
            )
            .await
        }
        DistributionCommand::Address {
            repo,
            host,
            prefix,
            action,
            generation,
            revision,
        } => {
            let target = pkgpod_model::AddressInput { repo, host, prefix };
            let req = if let Some(action) = action {
                client
                    .post(api.root.join("addresses").expect("constant URL"))
                    .json(&pkgpod_model::AddressChange {
                        target,
                        action,
                        generation: generation.expect("required"),
                        revision: revision.expect("required"),
                    })
            } else {
                client
                    .post(api.root.join("addresses/preview").expect("constant URL"))
                    .json(&target)
            };
            crate::display::print_json(&read::<pkgpod_model::AddressPlan>(req).await?)
        }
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
        DistributionCommand::Preview {
            repo,
            version,
            destination,
        } => {
            let url = api.repo(&repo, "install")?;
            let req = api.client.post(url).json(&destination.into_input(version)?);
            print(&read::<InstallGuide>(req).await?, json)
        }
        DistributionCommand::History { repo, suite } => {
            let mut url = api.repo(&repo, "distribution")?;
            url.path_segments_mut().expect("HTTP URL").push("history");
            if let Some(suite) = suite {
                url.query_pairs_mut().append_pair("suite", &suite);
            }
            print(&read::<Vec<AptSigner>>(client.get(url)).await?, json)
        }
        DistributionCommand::ExportProof {
            repo,
            suite,
            generation,
            output,
        } => {
            let mut url = api.repo(&repo, "distribution")?;
            url.path_segments_mut()
                .expect("HTTP URL")
                .extend(["proof", &generation]);
            if let Some(suite) = suite {
                url.query_pairs_mut().append_pair("suite", &suite);
            }
            let proof: AptProof = read(client.get(url)).await?;
            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer(&mut tmp, &proof).map_err(|e| Error::input(e.to_string()))?;
            tmp.as_file().sync_all()?;
            tmp.persist_noclobber(&output).map_err(|e| e.error)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"output":output,"generation":generation})
                );
            } else {
                println!("Saved APT verification material to {}", output.display());
            }
            Ok(())
        }
        DistributionCommand::Files {
            repo,
            directory,
            after,
            generation,
        } => crate::workflows::published(api, repo, directory, after, generation, json).await,
        DistributionCommand::Install {
            repo,
            suite,
            deb822,
        } => {
            let url = api.repo(&repo, "install")?;
            let mut guide = read::<InstallGuide>(client.get(url)).await?;
            let cfg = &guide.distribution.config;
            if deb822 || suite.is_some() {
                let suite = suite.as_deref().unwrap_or(&cfg.suite);
                if cfg.format != "deb" || !cfg.apt_suites().any(|s| s == suite) {
                    return Err(Error::input("Choose a published APT suite"));
                }
                if deb822 {
                    guide.commands = guide.apt_deb822.get(suite).cloned().ok_or_else(|| {
                        Error::input(
                            "APT deb822 instructions require a public key URL and server support",
                        )
                    })?;
                } else if suite != cfg.suite {
                    guide.commands =
                        guide.apt_commands.get(suite).cloned().ok_or_else(|| {
                            Error::input("APT installation instructions unavailable")
                        })?;
                }
            }
            print(&guide, json)
        }
    }
}

impl Row for AptSigner {
    const HEADER: &'static str =
        "GENERATION\tVERSION\tACTIVE\tAVAILABLE\tFINGERPRINT\tINRELEASE_SHA256";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.generation,
            self.version,
            self.active,
            self.available,
            self.fingerprint,
            self.sha256
        )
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
        if let Some(policy) = &self.distribution.config.apt_policy {
            writeln!(out, "# APT policy {policy}")?;
        }
        if !self.distribution.fingerprint.is_empty() {
            writeln!(
                out,
                "# OpenPGP fingerprint {}",
                self.distribution.fingerprint
            )?;
            if let Some(r) = &self.distribution.config.key_routes {
                if !self.extra_fingerprint.is_empty() {
                    writeln!(
                        out,
                        "# Update the local keyring by {}. Additional fingerprint {}",
                        r.transition_until, self.extra_fingerprint
                    )?;
                }
                if self.key_url.is_none() && !r.manual.is_empty() {
                    writeln!(out, "# {}", r.manual)?;
                }
            }
            let cfg = &self.distribution.config;
            if let Some((scheme, _)) = self.key_url.as_ref().and_then(|url| url.split_once("://")) {
                for (_, path) in cfg.pinned_keys() {
                    writeln!(
                        out,
                        "# Historical verification only: {scheme}://{}/{path}",
                        cfg.central_host()
                    )?;
                }
            }
            for url in self.key_urls.iter().skip(1) {
                writeln!(out, "# Alternative key URL {url}")?;
            }
            if let Some(url) = &self.key_url {
                writeln!(out, "# Public key {url}")?;
            } else {
                writeln!(
                    out,
                    "# Obtain the public key separately and verify its fingerprint."
                )?;
            }
        }
        if !self.apt_commands.is_empty() {
            writeln!(
                out,
                "# Available APT suites (--suite): {}",
                self.distribution
                    .config
                    .apt_suites()
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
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
            assert!(
                choices.iter().map(|v| v.get_name()).eq(SHARED_FORMATS
                    .iter()
                    .chain(REGISTRY_FORMATS)
                    .copied()
                    .chain(Some("oci")))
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
