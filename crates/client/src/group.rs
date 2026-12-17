// SPDX-License-Identifier: AGPL-3.0-only
//! Members stay pinned. A Maven proxy fallback requires an explicit choice.

use std::collections::HashSet;
use std::io::{self, Write};

use clap::{Args, Subcommand};
use pkgpod_model::{Group, GroupInput, GroupMember, GroupPreview, Preference, valid_repo};

use crate::display::{DisplayRows, Row, print};
use crate::distribution::Destination;
use crate::http::{Api, Error, Result, read, repo_name};

#[derive(Debug, Subcommand)]
pub enum GroupCommand {
    /// Publish through the configured hosted member and rebuild the public group.
    Upload {
        name: String,
        /// Reviewed group version, not the member version.
        #[arg(long)]
        expected_version: u64,
        #[arg(long)]
        request_id: String,
        /// Include a local file. Repeat to commit several files together.
        #[arg(long,required=true,value_name="PATH=LOCAL",value_parser=crate::args::parse_put)]
        put: Vec<crate::args::Upload>,
        /// Confirm public access to the resulting snapshot.
        #[arg(long, required = true)]
        public: bool,
    },
    /// List the current publications.
    List,
    /// Show selected packages, sources and the group version.
    Show {
        name: String,
        /// Omit for the latest publication.
        #[arg(long)]
        version: Option<u64>,
    },
    /// Inspect matching packages and unresolved conflicts without publishing.
    Preview(GroupArgs),
    /// Publish a new group version after resolving all conflicts.
    Publish {
        #[command(flatten)]
        input: GroupArgs,
        /// Acknowledge that the group will be downloadable without login.
        #[arg(long, required = true)]
        public: bool,
    },
}

#[derive(Debug, Args)]
pub struct GroupArgs {
    name: String,
    /// Current group version, or 0 for a new group.
    #[arg(long, visible_alias = "base")]
    expected_version: u64,
    /// Pin a repository version. Repeat for each member.
    #[arg(long,required_unless_present="live_proxy",value_name="REPO@VERSION",value_parser=parse_member)]
    member: Vec<GroupMember>,
    /// Read missing Maven paths from this proxy. Live results are not part of the group snapshot.
    #[arg(long, value_name = "REPO")]
    live_proxy: Option<String>,
    /// Route group uploads to this pinned hosted member. Not available for APT/RPM.
    #[arg(long, value_name = "REPO")]
    write_target: Option<String>,
    /// Resolve by package name for deb and rpm, IMAGE:TAG for OCI, or exact input path.
    #[arg(long,value_name="PACKAGE_OR_PATH=REPO",value_parser=parse_preference)]
    prefer: Vec<Preference>,
    #[command(flatten)]
    destination: Destination<false, true>,
}

fn parse_member(text: &str) -> std::result::Result<GroupMember, String> {
    let (repo, version) = text.split_once('@').ok_or("expected REPO@VERSION")?;
    let version = version
        .parse::<u64>()
        .map_err(|_| "expected a positive repository version")?;
    if !valid_repo(repo) || version == 0 {
        return Err("expected a repository name and a positive version".into());
    }
    Ok(GroupMember {
        repo: repo.into(),
        version,
    })
}

fn parse_preference(text: &str) -> std::result::Result<Preference, String> {
    let (package, repo) = text
        .rsplit_once('=')
        .ok_or("expected PACKAGE_OR_PATH=REPO")?;
    if package.is_empty() || !valid_repo(repo) {
        return Err("expected a package name or file path and a repository name".into());
    }
    Ok(Preference {
        package: package.into(),
        repo: repo.into(),
    })
}

impl GroupArgs {
    fn build(self) -> Result<GroupInput> {
        repo_name(&self.name)?;
        let sources: HashSet<_> = self.member.iter().map(|m| m.repo.as_str()).collect();
        if self.member.len() != sources.len() {
            return Err(Error::input("use 2–32 distinct repositories as members"));
        }
        let mut packages = HashSet::new();
        for preferred in &self.prefer {
            if !sources.contains(preferred.repo.as_str()) || !packages.insert(&preferred.package) {
                return Err(Error::input(
                    "choose one group member per package or input path",
                ));
            }
        }
        let input = GroupInput {
            name: self.name,
            live_proxy: self.live_proxy.unwrap_or_default(),
            write_target: self.write_target.unwrap_or_default(),
            members: self.member,
            preferred: self.prefer,
            config: self.destination.into_input(self.expected_version)?,
        };
        input
            .validate_membership()
            .map_err(|e| Error::input(e.to_string()))?;
        Ok(input)
    }
}

pub(crate) async fn run(api: &Api, action: GroupCommand, json: bool) -> Result<()> {
    let client = &api.client;
    let url = api.root.join("groups").expect("constant relative URL");
    match action {
        GroupCommand::Upload {
            name,
            expected_version,
            request_id,
            put,
            public: _,
        } => {
            crate::http::request_id(&request_id)?;
            repo_name(&name)?;
            let mut endpoint = api.item("groups", &name)?;
            let current: Group = read(
                client
                    .get(endpoint.clone())
                    .query(&[("version", expected_version)]),
            )
            .await?;
            let pins = current.preview.input;
            let target = &pins.write_target;
            let member = pins
                .members
                .iter()
                .find(|m| m.repo == *target)
                .ok_or_else(|| Error::input("this group is read-only"))?;
            let mut paths = HashSet::new();
            for item in &put {
                crate::http::file_path(&item.path)?;
                if !paths.insert(&item.path) || put.len() > 1000 {
                    return Err(Error::input("expected up to 1000 distinct paths"));
                }
            }
            let mut files = Vec::new();
            for item in put {
                let blob = crate::transfer::stage(api, target, &item.local).await?;
                files.push(pkgpod_model::Entry {
                    path: item.path,
                    sha256: blob.sha256,
                    size: blob.size,
                });
            }
            let input = pkgpod_model::GroupUpload {
                expected_version,
                change: pkgpod_model::Publish {
                    base: member.version,
                    request_id,
                    put: files,
                    delete: vec![],
                },
            };
            endpoint
                .path_segments_mut()
                .expect("HTTP URL")
                .push("upload");
            show(&read(client.post(endpoint).json(&input)).await?, json)
        }
        GroupCommand::List => print(&read::<Vec<Group>>(client.get(url)).await?, json),
        GroupCommand::Show { name, version } => {
            repo_name(&name)?;
            let mut request = client.get(api.item("groups", &name)?);
            if let Some(version) = version {
                request = request.query(&[("version", version)]);
            }
            show(&read(request).await?, json)
        }
        GroupCommand::Preview(input) => {
            let endpoint = api
                .root
                .join("groups/preview")
                .expect("constant relative URL");
            let request = client.post(endpoint).json(&input.build()?);
            print(&read::<GroupPreview>(request).await?, json)
        }
        GroupCommand::Publish { input, public } => {
            if !public {
                return Err(Error::input("group publication requires --public"));
            }
            let request = client.post(url).json(&input.build()?);
            show(&read(request).await?, json)
        }
    }
}

fn show(group: &Group, json: bool) -> Result<()> {
    print(group, json)?;
    if !json {
        print(&group.preview, false)?;
    }
    Ok(())
}

impl Row for Group {
    const HEADER: &'static str = "GROUP\tVERSION\tFORMAT\tMEMBERS\tADDRESS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let config = &self.distribution.config;
        let members = self
            .preview
            .input
            .members
            .iter()
            .map(|m| format!("{}@{}", m.repo, m.version))
            .chain(
                (!self.preview.input.live_proxy.is_empty())
                    .then(|| format!("{}@live", self.preview.input.live_proxy)),
            )
            .collect::<Vec<_>>();
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}/{}",
            self.distribution.repo,
            config.version,
            config.format,
            members.join(", "),
            config.host,
            config.prefix
        )
    }
}

impl DisplayRows for GroupPreview {
    fn header(&self) -> String {
        let target = if self.input.write_target.is_empty() {
            String::new()
        } else {
            format!("Hosted upload target: {}\n", self.input.write_target)
        };
        let live = if self.input.live_proxy.is_empty() {
            String::new()
        } else {
            format!(
                "Live Maven proxy for missing paths: {} (outside the snapshot)\n",
                self.input.live_proxy
            )
        };
        format!(
            "{target}{live}{} choices, {} unresolved conflicts\nPACKAGE\tVERSION\tARCH\tSELECTED\tORIGIN\tSHA256\tPATH",
            self.choices.len(),
            self.conflicts
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for choice in &self.choices {
            for origin in &choice.candidates {
                let status = match choice.selected.as_ref() {
                    None => "unresolved",
                    Some(selected) if selected == origin => "yes",
                    Some(_) => "no",
                };
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}@{}\t{}\t{}",
                    choice.package,
                    choice.version,
                    choice.architecture,
                    status,
                    origin.repo,
                    origin.version,
                    origin.file.sha256,
                    origin.file.path
                )?;
            }
        }
        Ok(())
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

    fn args(action: &str) -> Vec<&str> {
        vec![
            "pkgpod",
            "group",
            action,
            "all",
            "--member",
            "first@2",
            "--member",
            "second@1",
            "--expected-version",
            "3",
            "--host",
            "pkg.test",
            "--format",
            "files",
        ]
    }

    #[test]
    fn preview_pins_members_and_preserves_file_names() {
        let mut argv = args("preview");
        argv.extend(["--prefer", "pkg=a.bin=second"]);
        let Command::Group(GroupCommand::Preview(cmd)) = Cli::parse_from(argv).command else {
            panic!()
        };
        let input = cmd.build().unwrap();
        assert_eq!(input.config.version, 3);
        assert_eq!(input.members[0].version, 2);
        assert_eq!(input.preferred[0].package, "pkg=a.bin");
        assert_eq!(input.preferred[0].repo, "second");
    }

    #[test]
    fn terraform_group_accepts_modules_and_signed_providers() {
        let mut argv = args("preview");
        *argv.last_mut().unwrap() = "terraform";
        let Command::Group(GroupCommand::Preview(cmd)) = Cli::parse_from(&argv).command else {
            panic!()
        };
        assert!(cmd.build().unwrap().config.key.is_empty());
        argv.extend([
            "--key",
            "signing",
            "--repo-key",
            "--prefer",
            "pool/x=y.zip=first",
        ]);
        let Command::Group(GroupCommand::Preview(cmd)) = Cli::parse_from(argv).command else {
            panic!()
        };
        let input = cmd.build().unwrap();
        assert_eq!(input.config.key, "signing");
        assert!(input.config.repo_key);
        assert_eq!(input.preferred[0].package, "pool/x=y.zip");
    }

    #[test]
    fn publication_requires_acknowledgement_and_distinct_members() {
        let mut argv = args("publish");
        assert!(Cli::try_parse_from(&argv).is_err());
        argv.push("--public");
        assert!(Cli::try_parse_from(&argv).is_ok());
        argv.extend(["--member", "first@3"]);
        let Command::Group(GroupCommand::Publish { input, .. }) = Cli::parse_from(argv).command
        else {
            panic!()
        };
        assert!(input.build().is_err());
        assert!(parse_member("first@0").is_err());
    }
}
