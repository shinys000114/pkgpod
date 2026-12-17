// SPDX-License-Identifier: AGPL-3.0-only
//! Command-line client for the pkgpod Files API. Uses the same wire models as the server.
#![forbid(unsafe_code)]

mod access;
mod access_args;
mod access_display;
mod args;
mod display;
mod distribution;
mod group;
mod http;
mod mcp;
mod merge;
mod offline;
mod releases;
mod replicate;
mod sbom;
mod source;
mod standards;
mod transfer;

pub use access::read_password;
pub use args::Command;
use args::{File, Operation, Plan, Repo, Version};
use display::print;
use http::{Api, Result, file_path, read, repo_name, request_id};
use pkgpod_model as model;

#[derive(Debug)]
pub struct Failure {
    pub exit_code: u8,
    pub message: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

/// Execute a client command. MCP owns stdout for the duration of the session.
pub async fn run(command: Command, server: &str, json: bool) -> std::result::Result<(), Failure> {
    execute(command, server, json)
        .await
        .map_err(|err| err.report(json))
}

async fn execute(command: Command, server: &str, json: bool) -> Result<()> {
    if let Command::Releases(releases::Releases::Bundle(releases::BundleCommand::Verify {
        directory,
        digest,
    })) = &command
    {
        return offline::verify(directory, digest.as_deref(), json);
    }
    let api = Api::new(server)?;
    let client = &api.client;
    match command {
        Command::Releases(action) => releases::run(&api, action, json).await,
        Command::Mcp(scope) => mcp::run(&api, scope).await,
        Command::Template(action) => standards::templates(&api, action, json).await,
        Command::Repo(Repo::Standards(action)) => standards::repository(&api, action, json).await,
        Command::Source(action) => source::run(&api, action, json).await,
        Command::Repo(Repo::Merge(input)) => merge::run(&api, input, json).await,
        Command::Repo(Repo::Fork {
            source: repo,
            to,
            version,
        }) => source::fork(&api, repo, to, version, json).await,
        Command::Group(action) => group::run(&api, action, json).await,
        Command::Key(action) => distribution::key(&api, action, json).await,
        Command::Distribution(action) => distribution::run(&api, action, json).await,
        Command::Identity(action) => access::identity(&api, action, json).await,
        Command::Repo(Repo::Permissions(action)) => access::permissions(&api, action, json).await,
        Command::Repo(Repo::List) => {
            let repos: Vec<model::Repo> = read(client.get(api.repos())).await?;
            print(&repos, json)
        }
        Command::File(File::FoldDates {
            name,
            directory,
            plan,
            apply,
            commit,
        }) => {
            if plan == apply {
                return Err(http::Error::input("choose either --plan or --apply"));
            }
            request_id(&commit.request_id)?;
            let relative = directory.trim_matches('/');
            if !relative.is_empty() {
                file_path(relative)?;
            }
            let input = model::FoldInput {
                base: commit.expected_version,
                request_id: commit.request_id,
                directory,
            };
            let mut url = api.repo(&name, "fold-dates")?;
            if plan {
                url.path_segments_mut().expect("HTTP URL").push("preview");
                let preview: model::FoldPreview = read(client.post(url).json(&input)).await?;
                return print(&preview, json);
            }
            let version: model::Version = read(client.post(url).json(&input)).await?;
            print(&version, json)
        }
        Command::File(File::Publish {
            name,
            delete,
            put,
            commit,
        }) => {
            let version = transfer::publish(&api, &name, commit, put, delete).await?;
            print(&version, json)
        }
        Command::File(File::List { name, pin }) => {
            let mut request = client.get(api.repo(&name, "files")?);
            if let Some(v) = pin.resolve(&api, &name).await? {
                request = request.query(&[("version", v)]);
            }
            let snapshot: model::Snapshot = read(request).await?;
            print(&snapshot, json)
        }
        Command::File(File::Download {
            name,
            path,
            pin,
            range,
            output,
        }) => {
            transfer::download(
                &api,
                &name,
                &path,
                pin.resolve(&api, &name).await?,
                range.as_deref(),
                output.as_deref(),
                json,
            )
            .await
        }
        Command::File(File::History { name, path, page }) => {
            file_path(&path)?;
            let request = client
                .get(api.repo(&name, "history")?)
                .query(&[("path", &path)])
                .query(&page);
            let revisions: Vec<model::Revision> = read(request).await?;
            print(&revisions, json)
        }
        Command::Version(Version::List { name, page }) => {
            let versions: Vec<model::Version> =
                read(client.get(api.repo(&name, "versions")?).query(&page)).await?;
            print(&versions, json)
        }
        Command::Version(Version::Diff { name, from, to }) => {
            let request = client
                .get(api.repo(&name, "diff")?)
                .query(&[("from", from), ("to", to)]);
            let diff: Vec<model::Change> = read(request).await?;
            print(&diff, json)
        }
        Command::Version(Version::Rollback {
            name,
            to_version,
            commit,
            dry_run,
            save_plan,
        }) => {
            repo_name(&name)?;
            request_id(&commit.request_id)?;
            if dry_run || save_plan {
                let input = model::PlanInput {
                    repo: name,
                    base: commit.expected_version,
                    target: to_version,
                    request_id: commit.request_id,
                };
                if dry_run {
                    let url = api.root.join("previews").expect("constant relative URL");
                    let preview: model::Preview = read(client.post(url).json(&input)).await?;
                    return print(&preview, json);
                }
                let url = api.root.join("plans").expect("constant relative URL");
                let plan: model::Plan = read(client.post(url).json(&input)).await?;
                return print(&plan, json);
            }
            let rollback = model::Rollback {
                base: commit.expected_version,
                target: to_version,
                request_id: commit.request_id,
            };
            let version: model::Version =
                read(client.post(api.repo(&name, "rollback")?).json(&rollback)).await?;
            print(&version, json)
        }
        Command::Plan(Plan::Review { id }) => {
            let mut url = api.plan(&id)?;
            url.path_segments_mut().expect("HTTP URL").push("review");
            let result: model::Review = read(client.get(url)).await?;
            print(&result, json)
        }
        Command::Plan(Plan::Approve { id }) => {
            let mut url = api.plan(&id)?;
            url.path_segments_mut().expect("HTTP URL").push("approve");
            let result: model::Review = read(client.post(url).json(&serde_json::json!({}))).await?;
            print(&result, json)
        }
        Command::Plan(Plan::Show { id }) => {
            let plan: model::Plan = read(client.get(api.plan(&id)?)).await?;
            print(&plan, json)
        }
        Command::Plan(Plan::Apply { id }) => {
            let mut url = api.plan(&id)?;
            url.path_segments_mut().expect("HTTP URL").push("apply");
            let result: model::Version = read(client.post(url)).await?;
            print(&result, json)
        }
        Command::Operation(Operation::Show {
            name,
            request_id: id,
        }) => {
            request_id(&id)?;
            let mut url = api.repo(&name, "jobs")?;
            url.path_segments_mut().expect("HTTP URL").push(&id);
            let version: model::Version = read(client.get(url)).await?;
            print(&version, json)
        }
    }
}
