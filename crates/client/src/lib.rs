// SPDX-License-Identifier: AGPL-3.0-only
//! Command-line client for the pkgpod Files API. Uses the same wire models as the server.
#![forbid(unsafe_code)]

mod access;
mod access_args;
mod access_display;
mod alerts;
mod args;
mod audit;
mod delegation;
mod directory;
mod display;
mod distribution;
mod dsc;
mod expiry;
mod gates;
mod group;
mod http;
mod inspect;
pub mod mcp;
mod merge;
mod offline;
mod profiles;
mod projects;
mod workflows;
pub fn canonical_format(input: &str) -> Option<String> {
    workflows::format_id(input).ok()
}
pub use display::set_language;
pub fn korean() -> bool {
    display::localized("en", "ko") == "ko"
}
mod queue;
mod refs;
mod releases;
mod replicate;
mod requests;
mod sbom;
mod services;
mod source;
mod standards;
mod sync;
mod transfer;
mod trash;

pub use access::read_password;
pub use args::Command;
use args::{File, Operation, Plan, Repo, Version};
use display::print;
pub use display::print_startup;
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

pub async fn run_selected(
    command: Command,
    server: Option<String>,
    profile: Option<String>,
    json: bool,
) -> std::result::Result<(), Failure> {
    if let Command::Profile(cmd) = command {
        return profiles::run(cmd, json).map_err(|e| e.report(json));
    }
    if let Some(url) = server {
        return run(command, &url, json).await;
    }
    if let Some((url, key)) = profiles::resolve(profile).map_err(|e| e.report(json))? {
        return profiles::TOKEN_NAME
            .scope(key, run(command, &url, json))
            .await;
    }
    run(command, "http://127.0.0.1:9090", json).await
}
async fn execute(command: Command, server: &str, json: bool) -> Result<()> {
    if let Command::Releases(releases::Releases::Bundle(releases::BundleCommand::Verify {
        directory,
        digest,
    })) = &command
    {
        return offline::verify(directory, digest.as_deref(), json);
    }
    if let Command::Project(action) = &command
        && let Some(result) = projects::offline(action, json)
    {
        return result;
    }
    if let Command::File(File::InspectDsc { local, keyring }) = &command {
        return dsc::inspect(local, keyring.as_deref(), json).await;
    }
    if let Command::Audit(audit::Command::Verify { file: Some(file) }) = &command {
        return audit::offline(file, json);
    }
    if let Command::Guide { topic } = &command {
        return workflows::guide(topic.as_deref(), json);
    }
    let api = match &command {
        Command::Source(source::SourceCommand::Create(_) | source::SourceCommand::Sync { .. }) => {
            Api::for_source_sync(server)?
        }
        _ => Api::new(server)?,
    };
    let client = &api.client;
    match command {
        Command::Profile(cmd) => profiles::run(cmd, json),
        Command::Doctor(cmd) => inspect::doctor(&api, cmd, false, json).await,
        Command::Events { repo, user } => inspect::show(
            &inspect::report(
                &api,
                "events",
                &inspect::Filter {
                    repo,
                    user,
                    ..Default::default()
                },
            )
            .await?,
            json,
        ),
        Command::Directory(action) => directory::run(&api, action, json).await,
        Command::Guide { .. } => unreachable!("offline guide"),
        Command::Settings(action) => workflows::settings(&api, action, json).await,
        Command::Package(action) => workflows::package(&api, action, json).await,
        Command::Startup => {
            let url = api.root.join("startup").expect("constant relative URL");
            let report: model::StartupReport = read(client.get(url)).await?;
            print(&report, json)
        }
        Command::File(File::InspectDsc { .. }) => unreachable!("local command"),
        Command::Status { repo: None, .. } => {
            access::identity(&api, access_args::Identity::Whoami { details: false }, json).await
        }
        Command::Status {
            repo: Some(name),
            package,
        } => {
            if let Some(path) = &package {
                file_path(path)?;
            }
            let mut snapshot: model::Snapshot = read(client.get(api.repo(&name, "files")?)).await?;
            if let Some(path) = package {
                snapshot
                    .files
                    .retain(|f| f.path == path || f.path.rsplit('/').next() == Some(path.as_str()));
            }
            print(&snapshot, json)
        }
        Command::Releases(action) => releases::run(&api, action, json).await,
        Command::Audit(command) => audit::run(&api, command, json).await,
        Command::Gate(gate) => gates::run(&api, gate).await,
        Command::Mcp(scope) => mcp::run(&api, scope, json).await,
        Command::Project(action) => projects::run(&api, action, json).await,
        Command::Template(action) => standards::templates(&api, action, json).await,
        Command::Repo(Repo::Standards(action)) => standards::repository(&api, action, json).await,
        Command::Queue(action) => queue::run(&api, action, json).await,
        Command::Source(action) => source::run(&api, action, json).await,
        Command::Branch(action) => refs::branch(&api, action, json).await,
        Command::Label(action) => refs::label(&api, action, json).await,
        Command::Repo(Repo::Merge(input)) => merge::run(&api, input, json).await,
        Command::Repo(Repo::Fork {
            source: repo,
            to,
            version,
        }) => source::fork(&api, repo, to, version, json).await,
        Command::Group(action) => group::run(&api, action, json).await,
        Command::Key(action) => distribution::key(&api, action, json).await,
        Command::Distribution(action) => distribution::run(&api, action, json).await,
        Command::Auth(command) => delegation::check(&api, command, json).await,
        Command::Identity(action) => access::identity(&api, action, json).await,
        Command::Repo(Repo::Permissions(action)) => access::permissions(&api, action, json).await,
        Command::Expiry(action) => expiry::expiry(&api, action, json).await,
        Command::Retention(action) => expiry::retention(&api, action, json).await,
        Command::Trash(action) => trash::run(&api, action, json).await,
        Command::Repo(Repo::Trash(input)) => trash::move_repo(&api, input, json).await,
        Command::Repo(Repo::List) => {
            let repos: Vec<model::Repo> = read(client.get(api.repos())).await?;
            print(&repos, json)
        }
        Command::File(File::Request(action)) => requests::run(&api, action, json).await,
        Command::File(File::Exchange(action)) => sync::exchange::run(&api, action, json).await,
        Command::File(File::Sync(action)) => sync::run(&api, action, json).await,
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
            no_dsc,
            branch,
            delete,
            put,
            attributes,
            commit,
        }) => {
            let version = transfer::publish(
                &api,
                &name,
                branch,
                commit,
                put,
                delete,
                transfer::PublishOptions {
                    collect_dsc: !no_dsc,
                    attributes,
                },
            )
            .await?;
            print(&version, json)
        }
        Command::File(File::List {
            name,
            pin,
            limit,
            after,
            prefix,
        }) => {
            let mut request = client.get(api.repo(&name, "files")?);
            if let Some(n) = limit {
                request = request.query(&[("limit", n)]);
            }
            if let Some(key) = after {
                request = request.query(&[("after", key)]);
            }
            if let Some(q) = prefix {
                request = request.query(&[("mode", "prefix"), ("q", &q)]);
            }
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
            sha256,
            resume,
            output,
        }) => {
            let expected = sha256
                .as_deref()
                .map(transfer::expected_digest)
                .transpose()?;
            if resume {
                return transfer::resume_download(
                    &api,
                    &name,
                    &path,
                    pin.resolve(&api, &name).await?,
                    expected,
                    output
                        .as_deref()
                        .ok_or_else(|| http::Error::input("missing --output"))?,
                    json,
                )
                .await;
            }
            transfer::download(
                &api,
                &name,
                &path,
                pin.resolve(&api, &name).await?,
                transfer::DownloadOptions {
                    range: range.as_deref(),
                    expected,
                    output: output.as_deref(),
                    json,
                },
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
        Command::Plan(Plan::Pending) => {
            let plans: Vec<model::OperationPlan> = api
                .read(client.get(api.root.join("operations/plans").unwrap()))
                .await?;
            display::print_json(&plans)
        }
        Command::Plan(Plan::Reject { id }) => {
            let mut url = api.item("operations/plans", &id)?;
            url.path_segments_mut().unwrap().push("reject");
            let plan: model::OperationPlan = api.read(client.post(url)).await?;
            display::print_json(&plan)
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
        Command::Plan(Plan::Show { ref id } | Plan::Apply { ref id }) if id.starts_with("op-") => {
            let plan = mcp::operation(
                &api,
                id,
                matches!(command, Command::Plan(Plan::Apply { .. })),
            )
            .await?;
            print(&plan, json)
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
        Command::Alert(action) => alerts::run(&api, action).await,
        Command::Webhook(args::Webhook::List { after, limit }) => {
            let url = api.root.join("webhooks").expect("constant relative URL");
            let events: Vec<model::WebhookEvent> = read(
                client
                    .get(url)
                    .query(&[("after", after), ("limit", u64::from(limit))]),
            )
            .await?;
            print(&events, json)
        }
        Command::Webhook(args::Webhook::Show { id }) => {
            let event: model::WebhookDetail = read(client.get(api.item("webhooks", &id)?)).await?;
            print(&event, json)
        }
        Command::Webhook(args::Webhook::Retry {
            id,
            expected_attempt,
        }) => {
            let mut url = api.item("webhooks", &id)?;
            url.path_segments_mut().expect("HTTP URL").push("retry");
            let event: model::WebhookEvent = read(
                client
                    .post(url)
                    .json(&model::WebhookRetry { expected_attempt }),
            )
            .await?;
            print(&event, json)
        }
        Command::Operation(Operation::List { name, kind, page }) => {
            let result: model::JobPage = read(
                client
                    .get(api.repo(&name, "jobs")?)
                    .query(&page)
                    .query(&[("kind", kind)]),
            )
            .await?;
            if json {
                display::print_json(&result)
            } else {
                print(&result.jobs, false)
            }
        }
        Command::Operation(Operation::Wait {
            name,
            request_id: id,
            timeout,
        }) => {
            use std::time::Duration;
            request_id(&id)?;
            let mut url = api.repo(&name, "jobs")?;
            url.path_segments_mut().expect("HTTP URL").push(&id);
            let receipt = tokio::time::timeout(Duration::from_secs(timeout), async {
                let mut delay = 1;
                loop {
                    match read::<model::Version>(client.get(url.clone())).await {
                        Err(e) if e.not_found() => {
                            tokio::time::sleep(Duration::from_secs(delay)).await;
                            delay = (delay * 2).min(8);
                        }
                        result => return result,
                    }
                }
            })
            .await
            .map_err(|_| http::Error::wait_timeout())??;
            print(&receipt, json)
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
