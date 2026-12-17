// SPDX-License-Identifier: AGPL-3.0-only
//! Search, temporary download links and immutable release selections.
use clap::Subcommand;
use pkgpod_model::{
    Bundle, BundleInput, Channel, Hit, NewShare, OkResult, Pin, Promotion, Share, ShareInput,
    valid_repo,
};
use std::{
    collections::HashSet,
    io::{self, Write},
};

use crate::{
    display::{Row, print, print_json},
    http::{Api, Error, Result, file_path, read, repo_name},
};

impl crate::args::ReadPin {
    pub(crate) async fn resolve(&self, api: &Api, repo: &str) -> Result<Option<u64>> {
        repo_name(repo)?;
        if let Some(name) = &self.reference {
            repo_name(name)?;
            return crate::refs::list(api, repo)
                .await?
                .refs
                .iter()
                .find(|item| &item.name == name)
                .map(|item| Some(item.version))
                .ok_or_else(|| Error::input(format!("Unknown reference {name} in {repo}")));
        }
        let bundle: Bundle = if let Some(name) = &self.bundle {
            repo_name(name)?;
            read(api.client.get(api.item("bundles", name)?)).await?
        } else if let Some(name) = &self.channel {
            repo_name(name)?;
            let mut request = api.client.get(api.item("channels", name)?);
            if let Some(generation) = self.generation {
                request = request.query(&[("generation", generation)]);
            }
            read::<Channel>(request).await?.bundle
        } else {
            return Ok(self.repo_version);
        };
        // A missing member must never fall through to the repository head.
        bundle
            .pins
            .iter()
            .find(|p| p.repo == repo)
            .map(|p| Some(p.version))
            .ok_or_else(|| Error::input(format!("Bundle {} does not include {repo}", bundle.name)))
    }
}

#[derive(Debug, Subcommand)]
pub enum Releases {
    /// Search visible repositories by file path or SHA-256 prefix.
    #[command(after_help = "Example: pkgpod search 'linux amd64' --repo builds --version 3")]
    Search {
        query: String,
        /// Exact and prefix match case-sensitive repository-relative paths.
        #[arg(long, default_value="contains", value_parser=["contains","exact","prefix"])]
        mode: String,
        /// Limit results to one repository.
        #[arg(long)]
        repo: Option<String>,
        /// Search a specific snapshot instead of the current head.
        #[arg(long, visible_alias = "repo-version", requires = "repo")]
        version: Option<u64>,
        #[arg(long,default_value_t=100,value_parser=clap::value_parser!(u32).range(1..=500))]
        limit: u32,
    },
    /// Issue or revoke temporary download links to pinned files.
    #[command(subcommand)]
    Share(ShareCommand),
    /// Freeze repository versions into an immutable release bundle.
    #[command(subcommand)]
    Bundle(BundleCommand),
    /// Promote bundles to a named channel and inspect previous generations.
    #[command(subcommand)]
    Channel(ChannelCommand),
}

#[derive(Debug, Subcommand)]
pub enum ShareCommand {
    /// Create a public download link. Its secret URL is printed once.
    #[command(
        after_help = "Example: pkgpod share create builds 'bin/app v1' --version 3 --ttl-seconds 900"
    )]
    Create {
        repo: String,
        path: String,
        /// Pin the file to this repository version.
        #[arg(long,visible_alias="repo-version",value_parser=clap::value_parser!(u64).range(1..))]
        version: u64,
        /// Link lifetime in seconds, from one minute to seven days.
        #[arg(long,visible_alias="ttl",value_parser=clap::value_parser!(u64).range(60..=604800))]
        ttl_seconds: u64,
    },
    /// List link IDs and expiration times without disclosing URLs.
    List { repo: String },
    /// Revoke a link using the ID shown by share list.
    Revoke { repo: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Copy only the selected bundle's files into new repositories on another server.
    #[command(
        after_help = "Example: pkgpod bundle replicate release-3 --to https://backup.example.org --prefix demo\n\n\
        Set PKGPOD_TOKEN for the source and PKGPOD_DEST_TOKEN for the destination. \
        Use the same prefix to retry an identical copy. Never pass tokens in URLs. \
        Existing unrelated repositories are not overwritten."
    )]
    Replicate(crate::replicate::Replicate),
    /// Generate a CycloneDX 1.6 JSON inventory from a pinned bundle.
    #[command(
        after_help = "Example: pkgpod bundle sbom release-3 --output release-3.cdx.json\n\n\
        Hashes each file. Reads Cargo.lock, packages.lock.json and package.json. \
        Does not inspect archives or infer installed dependencies."
    )]
    Sbom {
        name: String,
        /// Write to a new file. The default is JSON on stdout.
        #[arg(short, long, value_name = "FILE")]
        output: Option<std::path::PathBuf>,
    },
    /// Inspect declared and locked dependencies in a pinned bundle.
    #[command(
        after_help = "Example: pkgpod bundle dependencies release-3 --json\n\n\
        Only explicit declarations and lockfile references are reported. \
        A missing record does not imply a dependency-free artifact."
    )]
    Dependencies { name: String },
    /// Review declarations, collect license texts and optionally write a notice draft.
    Licenses {
        name: String,
        /// Intended distribution context.
        #[arg(long,default_value="internal",value_parser=["internal","external","source"])]
        usage: String,
        /// Human decisions bound to this bundle digest and specific manifests.
        #[arg(long, value_name = "JSON")]
        review: Option<std::path::PathBuf>,
        /// Write a new UTF-8 notice draft with the original document text.
        #[arg(long, short, value_name = "FILE")]
        output: Option<std::path::PathBuf>,
    },
    /// Find direct reverse dependencies or exact file references.
    #[command(group(clap::ArgGroup::new("target").args(["dependency","sha256"]).required(true)))]
    Impact {
        name: String,
        /// Direct dependency name. Declarations are not installation evidence.
        #[arg(long)]
        dependency: Option<String>,
        /// Match this exact SHA-256 across visible pinned versions and channels.
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long,requires="dependency",value_parser=["npm","cargo","nuget"])]
        ecosystem: Option<String>,
        /// Limit to lock references with this resolved version.
        #[arg(long, requires = "dependency")]
        resolved_version: Option<String>,
    },
    /// Inspect pinned custom field definitions, revisions and values.
    Attributes {
        name: String,
        /// Filter on searchable fields by exact value or a multi-select member.
        #[arg(long, value_name = "KEY=VALUE")]
        filter: Option<String>,
    },
    /// Write a bundle manifest and unique objects to a new directory.
    #[command(after_help = "Example: pkgpod bundle export release-3 --output release-3.offline")]
    Export {
        name: String,
        #[arg(short, long, value_name = "DIR")]
        output: std::path::PathBuf,
    },
    /// Verify all offline objects without a server, optionally against a trusted digest.
    #[command(after_help = "Example: pkgpod bundle verify release-3.offline --digest SHA256")]
    Verify {
        directory: std::path::PathBuf,
        #[arg(long)]
        digest: Option<String>,
    },
    /// Restore to PREFIX-REPO Files repositories and freeze PREFIX-BUNDLE.
    #[command(
        after_help = "Example: pkgpod bundle import release-3.offline --prefix demo --digest SHA256"
    )]
    Import {
        directory: std::path::PathBuf,
        #[arg(long)]
        prefix: String,
        /// Compare the original bundle digest with a value received independently.
        #[arg(long)]
        digest: Option<String>,
    },
    /// Create an immutable set of 1–32 pinned repository versions.
    #[command(after_help = "Example: pkgpod bundle create release-3 --pin builds@3 --pin docs@2")]
    Create {
        name: String,
        /// Repeat for each distinct repository.
        #[arg(long,visible_alias="member",required=true,value_name="REPO@VERSION",value_parser=parse_pin)]
        pin: Vec<Pin>,
    },
    /// List bundles and their content digests.
    List,
    /// Show a bundle including each pinned repository version.
    Show { name: String },
}

#[derive(Debug, Subcommand)]
pub enum ChannelCommand {
    /// Select a bundle as the new channel head.
    #[command(
        after_help = "Example: pkgpod channel promote stable --bundle release-3 --expected-generation 0"
    )]
    Promote {
        name: String,
        /// Existing immutable bundle.
        #[arg(long)]
        bundle: String,
        /// Current channel generation. Use 0 when creating the channel.
        #[arg(long, visible_alias = "base")]
        expected_generation: u64,
    },
    /// List current channel generations.
    List,
    /// Show a channel generation and its pinned repositories.
    Show {
        name: String,
        /// Omit to see the latest generation.
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
        generation: Option<u64>,
    },
}

fn parse_pin(text: &str) -> std::result::Result<Pin, String> {
    let (repo, raw) = text.split_once('@').ok_or("expected REPO@VERSION")?;
    let version = raw
        .parse::<u64>()
        .map_err(|_| "expected a positive repository version")?;
    if !valid_repo(repo) || version == 0 {
        return Err("expected a repository name and a positive version".into());
    }
    Ok(Pin {
        repo: repo.into(),
        version,
    })
}

pub(crate) async fn run(api: &Api, action: Releases, json: bool) -> Result<()> {
    let client = &api.client;
    let route = |path: &str| api.root.join(path).expect("constant relative URL");
    match action {
        Releases::Search {
            query,
            mode,
            repo,
            version,
            limit,
        } => {
            if query.is_empty() || (mode == "contains" && query.trim().is_empty()) {
                return Err(Error::input("provide a nonempty search query"));
            }
            let mut request = client
                .get(route("search"))
                .query(&[("q", query)])
                .query(&[("limit", limit)]);
            if mode != "contains" {
                request = request.query(&[("mode", mode)]);
            }
            if let Some(repo) = repo {
                repo_name(&repo)?;
                request = request.query(&[("repo", repo)]);
            }
            if let Some(version) = version {
                request = request.query(&[("version", version)]);
            }
            print(&read::<Vec<Hit>>(request).await?, json)
        }
        Releases::Share(action) => share(api, action, json).await,
        Releases::Bundle(BundleCommand::Replicate(input)) => {
            crate::replicate::run(api, input, json).await
        }
        Releases::Bundle(BundleCommand::Sbom { name, output }) => {
            crate::sbom::run(api, &name, crate::sbom::Mode::CycloneDx(output), json).await
        }
        Releases::Bundle(BundleCommand::Dependencies { name }) => {
            crate::sbom::run(api, &name, crate::sbom::Mode::Dependencies, json).await
        }
        Releases::Bundle(BundleCommand::Licenses {
            name,
            usage,
            review,
            output,
        }) => {
            crate::sbom::licenses::report(
                api,
                &name,
                &usage,
                review.as_deref(),
                output.as_deref(),
                json,
            )
            .await
        }
        Releases::Bundle(BundleCommand::Impact {
            name,
            dependency,
            sha256,
            ecosystem,
            resolved_version,
        }) => {
            crate::sbom::impact::report(
                api,
                &name,
                dependency,
                sha256,
                ecosystem,
                resolved_version,
                json,
            )
            .await
        }
        Releases::Bundle(BundleCommand::Attributes { name, filter }) => {
            crate::sbom::attributes::report(api, &name, filter.as_deref(), json).await
        }
        Releases::Bundle(BundleCommand::Export { name, output }) => {
            crate::offline::export(api, &name, &output, json).await
        }
        Releases::Bundle(BundleCommand::Import {
            directory,
            prefix,
            digest,
        }) => crate::offline::import(api, &directory, &prefix, digest.as_deref(), json).await,
        Releases::Bundle(BundleCommand::Verify { directory, digest }) => {
            crate::offline::verify(&directory, digest.as_deref(), json)
        }
        Releases::Bundle(BundleCommand::Create { name, pin: pins }) => {
            repo_name(&name)?;
            let repos: HashSet<_> = pins.iter().map(|p| p.repo.as_str()).collect();
            if !(1..=32).contains(&pins.len()) || repos.len() != pins.len() {
                return Err(Error::input("use 1–32 distinct repositories as pins"));
            }
            let request = client
                .post(route("bundles"))
                .json(&BundleInput { name, pins });
            print(&read::<Bundle>(request).await?, json)
        }
        Releases::Bundle(BundleCommand::List) => print(
            &read::<Vec<Bundle>>(client.get(route("bundles"))).await?,
            json,
        ),
        Releases::Bundle(BundleCommand::Show { name }) => {
            repo_name(&name)?;
            print(
                &read::<Bundle>(client.get(api.item("bundles", &name)?)).await?,
                json,
            )
        }
        Releases::Channel(ChannelCommand::Promote {
            name,
            bundle,
            expected_generation: base,
        }) => {
            repo_name(&name)?;
            repo_name(&bundle)?;
            let request = client
                .put(api.item("channels", &name)?)
                .json(&Promotion { bundle, base });
            print(&read::<Channel>(request).await?, json)
        }
        Releases::Channel(ChannelCommand::List) => print(
            &read::<Vec<Channel>>(client.get(route("channels"))).await?,
            json,
        ),
        Releases::Channel(ChannelCommand::Show { name, generation }) => {
            repo_name(&name)?;
            let mut request = client.get(api.item("channels", &name)?);
            if let Some(generation) = generation {
                request = request.query(&[("generation", generation)]);
            }
            print(&read::<Channel>(request).await?, json)
        }
    }
}

async fn share(api: &Api, action: ShareCommand, json: bool) -> Result<()> {
    let client = &api.client;
    match action {
        ShareCommand::Create {
            repo,
            path,
            version,
            ttl_seconds: ttl,
        } => {
            file_path(&path)?;
            let request =
                client
                    .post(api.repo(&repo, "shares")?)
                    .json(&ShareInput { version, path, ttl });
            let link: NewShare = read(request).await?;
            if json {
                return print_json(&link);
            }
            // A split listener issues an absolute URL. Combined listeners
            // keep the reverse proxy prefix preceding the management API.
            if let Ok(url) = reqwest::Url::parse(&link.path)
                && matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url
                    .path()
                    .strip_prefix("/s/")
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                writeln!(io::stdout().lock(), "{url}")?;
                return Ok(());
            }
            let path = link
                .path
                .strip_prefix("/s/")
                .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or_else(|| Error::protocol("unexpected share link response"))?;
            let url = api
                .root
                .join(&format!("../../s/{path}"))
                .map_err(|_| Error::protocol("invalid share link"))?;
            writeln!(io::stdout().lock(), "{url}")?;
            Ok(())
        }
        ShareCommand::List { repo } => print(
            &read::<Vec<Share>>(client.get(api.repo(&repo, "shares")?)).await?,
            json,
        ),
        ShareCommand::Revoke { repo, id } => {
            if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::input(
                    "use the 32-digit hexadecimal ID from share list",
                ));
            }
            let mut url = api.repo(&repo, "shares")?;
            url.path_segments_mut().expect("HTTP URL").push(&id);
            print(&read::<OkResult>(client.delete(url)).await?, json)
        }
    }
}

impl Row for Hit {
    const HEADER: &'static str = "REPO\tVERSION\tSIZE\tSHA256\tPATH";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.repo, self.version, self.file.size, self.file.sha256, self.file.path
        )
    }
}

impl Row for Share {
    const HEADER: &'static str = "ID\tOWNER\tEXPIRES_UNIX\tREPO\tVERSION\tPATH";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.id, self.owner, self.expires_at, self.repo, self.version, self.file.path
        )
    }
}

fn pins(bundle: &Bundle) -> String {
    bundle
        .pins
        .iter()
        .map(|p| format!("{}@{}", p.repo, p.version))
        .collect::<Vec<_>>()
        .join(", ")
}

impl Row for Bundle {
    const HEADER: &'static str = "NAME\tAUTHOR\tCREATED_UNIX\tSHA256\tPINS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.name,
            self.author,
            self.created_at,
            self.digest,
            pins(self)
        )
    }
}

impl Row for Channel {
    const HEADER: &'static str = "NAME\tGENERATION\tBUNDLE\tAUTHOR\tCREATED_UNIX\tSHA256\tPINS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.name,
            self.generation,
            self.bundle.name,
            self.author,
            self.created_at,
            self.bundle.digest,
            pins(&self.bundle)
        )
    }
}
