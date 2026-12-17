// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    display::{Row, print, print_json},
    http::{Api, Error, Result, read},
    standards::read_document,
};
use clap::Subcommand;
use pkgpod_model::{
    CenterPage, GroupInput, ProjectCatalog, ProjectEdit, ProjectInput, ProjectPlan, ProjectResume,
    ProjectView,
};
use std::{
    io::{self, Write},
    path::PathBuf,
};

#[derive(Debug, Subcommand)]
pub enum Project {
    /// Show configured download pages and their revisions.
    Centers,
    /// Create or update a download page from an explicit CenterPage JSON or TOML specification.
    Center { file: PathBuf },
    /// Search the embedded upstream catalog without contacting a server.
    Presets { search: Option<String> },
    /// Print a starter JSON document for preview.
    Example {
        #[arg(value_parser=["python","release"])]
        name: String,
    },
    /// Resolve repository identities and versions. Print the review document as JSON.
    Preview { file: PathBuf },
    /// Apply the exact saved preview as an atomic configuration.
    Apply { file: PathBuf },
    /// List the repositories in each saved project view.
    List {
        #[arg(long)]
        environment: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        closed: bool,
    },
    /// Read a saved project, including pending groups.
    Show { id: String },
    /// Change labels or close a view without modifying its repositories.
    Edit {
        id: String,
        #[arg(long)]
        base: u64,
        #[arg(long)]
        project: String,
        #[arg(long)]
        environment: String,
        #[arg(long)]
        closed: bool,
    },
    /// Publish a pending group using a reviewed GroupInput document with pinned versions.
    Resume {
        id: String,
        file: PathBuf,
        #[arg(long, required = true)]
        public: bool,
    },
}

pub(crate) fn offline(action: &Project, json: bool) -> Option<Result<()>> {
    let catalog = || {
        serde_json::from_str::<ProjectCatalog>(pkgpod_model::PROJECT_CATALOG)
            .expect("embedded project catalog")
    };
    match action {
        Project::Presets { search } => {
            let mut presets = catalog().presets;
            if let Some(q) = search {
                let needle = q.to_lowercase();
                presets.retain(|p| {
                    format!(
                        "{} {} {} {} {}",
                        p.id,
                        p.operator,
                        p.format,
                        p.suites.join(" "),
                        p.architectures.join(" ")
                    )
                    .to_lowercase()
                    .contains(&needle)
                });
            }
            Some(print(&presets, json))
        }
        Project::Example { name } => Some(print_json(
            &catalog()
                .examples
                .into_iter()
                .find(|p| &p.id == name)
                .expect("built-in example"),
        )),
        _ => None,
    }
}

pub(crate) async fn run(api: &Api, action: Project, json: bool) -> Result<()> {
    let url = api.root.join("projects").expect("constant URL");
    let client = &api.client;
    let view: ProjectView = match action {
        Project::Presets { .. } | Project::Example { .. } => unreachable!(),
        Project::Centers => {
            let url = api.root.join("centers").expect("constant URL");
            return print_json(&read::<Vec<CenterPage>>(client.get(url)).await?);
        }
        Project::Center { file } => {
            let input: CenterPage = read_document(&file, "a CenterPage").await?;
            let url = api.root.join("centers").expect("constant URL");
            return print_json(&read::<CenterPage>(client.post(url).json(&input)).await?);
        }
        Project::Preview { file } => {
            let input: ProjectInput = read_document(&file, "a ProjectInput").await?;
            let url = api.root.join("project-preview").expect("constant URL");
            return print_json(&read::<ProjectPlan>(client.post(url).json(&input)).await?);
        }
        Project::Apply { file } => {
            let plan: ProjectPlan = read_document(&file, "a saved ProjectPlan").await?;
            read(client.post(url).json(&plan)).await?
        }
        Project::List {
            project,
            environment,
            closed,
        } => {
            let mut views: Vec<ProjectView> = read(client.get(url)).await?;
            views.retain(|v| {
                v.closed == closed
                    && project.as_ref().is_none_or(|s| s == &v.project)
                    && environment.as_ref().is_none_or(|s| s == &v.environment)
            });
            return print(&views, json);
        }
        Project::Show { id } => read(client.get(api.item("projects", &id)?)).await?,
        Project::Edit {
            id,
            base,
            project,
            environment,
            closed,
        } => {
            read(client.put(api.item("projects", &id)?).json(&ProjectEdit {
                base,
                project,
                environment,
                closed,
            }))
            .await?
        }
        Project::Resume { id, file, public } => {
            if !public {
                return Err(Error::input("Confirm group publication with --public"));
            }
            let group: GroupInput = read_document(&file, "a GroupInput").await?;
            let mut path = api.item("projects", &id)?;
            path.path_segments_mut().expect("HTTP URL").push("resume");
            read(client.post(path).json(&ProjectResume { public, group })).await?
        }
    };
    print(&view, json)
}

impl Row for pkgpod_model::UpstreamPreset {
    const HEADER: &'static str = "ID\tREV\tOPERATOR\tFORMAT\tMODES\tBASE_URL\tVERIFICATION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.revision,
            self.operator,
            self.format,
            self.modes.join(","),
            self.url,
            self.verification
        )
    }
}
impl Row for ProjectView {
    const HEADER: &'static str = "ID\tPROJECT\tENVIRONMENT\tREV\tCLOSED\tREPO\tID\tVERSION\tSTATE";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        for b in &self.bindings {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                self.plan.input.id,
                self.project,
                self.environment,
                self.revision,
                self.closed,
                b.name,
                b.repo_id,
                b.version,
                b.state
            )?;
        }
        Ok(())
    }
}
