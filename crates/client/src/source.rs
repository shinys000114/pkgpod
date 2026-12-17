// SPDX-License-Identifier: AGPL-3.0-only
//! Public mirror/proxy sources and editable snapshot forks.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pkgpod_model::{ForkInput, Forked, Source, SourceInput, SyncInput};
use reqwest::Url;

use crate::display::{Row, print};
use crate::distribution::Destination;
use crate::http::{Api, Error, Result, read, repo_name};

#[derive(Debug, Subcommand)]
pub enum SourceCommand {
    /// List upstream sources and their latest sync status.
    List,
    /// Inspect one upstream source.
    Show { name: String },
    /// Sync a new mirror or proxy and publish it for public downloads.
    Create(Box<Create>),
    /// Refresh a source from its configured upstream.
    Sync {
        name: String,
        /// Current local version from source show.
        #[arg(long, visible_alias = "base")]
        expected_version: u64,
    },
}

#[derive(Debug, Args)]
pub struct Create {
    name: String,
    /// Mirror fetches files immediately. Proxy loads file bodies on demand.
    #[arg(long, value_parser = ["mirror", "proxy"])]
    mode: String,
    /// Server-allowed upstream HTTP(S) base ending with a slash.
    #[arg(long)]
    url: String,
    /// Seconds between syncs. Use 0 for manual sync or 60–604800 for scheduled syncs.
    #[arg(long, default_value_t = 0)]
    interval: u64,
    /// Upstream OpenPGP public key file for deb or rpm. --key sets its label.
    #[arg(long, value_name = "FILE", required_if_eq_any([("format","deb"), ("format","rpm")]))]
    key_armor: Option<PathBuf>,
    /// Acknowledge that this source will be downloadable without login.
    #[arg(long, required = true)]
    public: bool,
    #[command(flatten)]
    destination: Destination<true>,
}

impl Create {
    async fn into_input(self) -> Result<SourceInput> {
        if !self.public {
            return Err(Error::input("source publication requires --public"));
        }
        repo_name(&self.name)?;
        if !matches!(self.interval, 0 | 60..=604800) {
            return Err(Error::input("expected --interval 0 or 60–604800 seconds"));
        }
        let url = Url::parse(&self.url).map_err(|_| Error::input("expected an upstream URL"))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !self.url.ends_with('/')
        {
            return Err(Error::input(
                "expected an HTTP(S) base ending in / without credentials, query or fragment",
            ));
        }
        let config = self.destination.into_input(0)?;
        if config.format == "apk" && self.mode != "mirror" {
            return Err(Error::input("APK sources require --mode mirror"));
        }
        let key_armor = match self.key_armor {
            Some(_) if matches!(config.format.as_str(), "files" | "apk") => {
                return Err(Error::input("Files and APK sources do not use --key-armor"));
            }
            Some(path) => {
                let key = tokio::fs::read_to_string(&path).await?;
                if !key
                    .trim_start()
                    .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
                    || !key
                        .trim_end()
                        .ends_with("-----END PGP PUBLIC KEY BLOCK-----")
                    || key.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
                {
                    return Err(Error::input("expected an ASCII-armored OpenPGP public key"));
                }
                key
            }
            None => String::new(),
        };
        Ok(SourceInput {
            name: self.name,
            mode: self.mode,
            url: self.url,
            key_armor,
            interval: self.interval,
            config,
        })
    }
}

pub(crate) async fn run(api: &Api, command: SourceCommand, json: bool) -> Result<()> {
    let client = &api.client;
    let url = api.root.join("sources").expect("constant relative URL");
    let request = match command {
        SourceCommand::List => return print(&read::<Vec<Source>>(client.get(url)).await?, json),
        SourceCommand::Show { name } => {
            repo_name(&name)?;
            client.get(api.item("sources", &name)?)
        }
        SourceCommand::Create(input) => client.post(url).json(&input.into_input().await?),
        SourceCommand::Sync {
            name,
            expected_version,
        } => {
            repo_name(&name)?;
            let mut source = api.item("sources", &name)?;
            source.path_segments_mut().expect("HTTP URL").push("sync");
            client.post(source).json(&SyncInput {
                version: expected_version,
            })
        }
    };
    print(&read::<Source>(request).await?, json)
}

pub(crate) async fn fork(
    api: &Api,
    source: String,
    to: String,
    version: u64,
    json: bool,
) -> Result<()> {
    repo_name(&to)?;
    let request = api
        .client
        .post(api.repo(&source, "fork")?)
        .json(&ForkInput { name: to, version });
    print(&read::<Forked>(request).await?, json)
}

impl Row for Source {
    const HEADER: &'static str =
        "NAME\tMODE\tFORMAT\tVERSION\tFILES\tBYTES\tINTERVAL_S\tCHECKED_UNIX\tUPSTREAM\tLAST_ERROR";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.input.name,
            self.input.mode,
            self.input.config.format,
            self.version,
            self.files,
            self.bytes,
            self.input.interval,
            self.checked_at,
            self.input.url,
            self.last_error
        )
    }
}

impl Row for Forked {
    const HEADER: &'static str = "REPO\tVERSION\tSOURCE\tSOURCE_VERSION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            self.name, self.version, self.source, self.source_version
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    fn create(extra: &[&str]) -> Option<Create> {
        let cli = Cli::try_parse_from(
            [
                "pkgpod",
                "source",
                "create",
                "desktop",
                "--mode",
                "proxy",
                "--url",
                "http://example.test/files/",
                "--host",
                "pkg.test",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
        .ok()?;
        let Command::Source(SourceCommand::Create(input)) = cli.command else {
            panic!()
        };
        Some(*input)
    }

    #[tokio::test]
    async fn initial_source_requires_explicit_publication() {
        assert!(create(&["--format", "files"]).is_none());
        assert!(create(&["--format", "deb", "--key", "ubuntu", "--public"]).is_none());
        let args = create(&["--format", "files", "--public"]).unwrap();
        let input = args.into_input().await.unwrap();
        assert_eq!(input.config.version, 0);
        assert_eq!(input.mode, "proxy");
        assert!(input.key_armor.is_empty());
        assert_eq!(input.interval, 0);
    }

    #[tokio::test]
    async fn source_interval_and_origin_are_explicit() {
        let input = create(&["--format", "files", "--public", "--interval", "59"]).unwrap();
        assert!(input.into_input().await.is_err());
        let mut input = create(&["--format", "files", "--public", "--interval", "60"]).unwrap();
        input.url.pop();
        assert!(input.into_input().await.is_err());
    }
}
