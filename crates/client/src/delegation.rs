// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    display::{Row, localized, print},
    http::{Api, Error, Result, read},
};
use clap::{Args, Subcommand};
use pkgpod_model as m;
use std::io::{self, Write};

#[derive(Debug, Args)]
pub struct Policy {
    /// Human-readable purpose, shown in the token list.
    #[arg(long)]
    name: String,
    /// Limit to the live grants of this team. Requires membership for personal use.
    #[arg(long)]
    team: Option<String>,
    /// Issue for an existing service account (administrator only). Include its team if team-owned.
    #[arg(long)]
    service: Option<String>,
    /// Repeat to allow multiple repositories.
    #[arg(long, required = true)]
    repo: Vec<String>,
    /// Directory without trailing slash. Repeat for more paths.
    #[arg(long)]
    prefix: Vec<String>,
    /// Existing package grant selector, e.g. oci:tools/base, npm:@org/pkg, maven:org.example.
    #[arg(long)]
    package: Vec<String>,
    /// Require a matching package on each new upload (deb:name[:arch], rpm:name[:arch], pypi:name, cargo:name, helm:name). Use --prefix to limit reads.
    #[arg(long)]
    publish_package: Vec<String>,
    #[arg(long="type",default_value="api",value_parser=["api","package","mcp"])]
    audience: String,
    /// Start from a task preset. Explicit --tool replaces the preset tool list.
    #[arg(long,value_parser=["observer","historian","analyst","operator-assistant","approved-rollback","downloader","new-publisher"])]
    preset: Option<String>,
    /// Additional actions. Metadata read is always included.
    #[arg(long,value_parser=clap::builder::PossibleValuesParser::new(m::ACTIONS.iter().copied()))]
    allow: Vec<String>,
    /// Exact MCP tool name. Without this option MCP is limited to discovery and search.
    #[arg(long)]
    tool: Vec<String>,
    /// Permit this direct peer CIDR. Repeat for multiple networks.
    #[arg(long)]
    network: Vec<String>,
    #[arg(long, default_value_t = 3600)]
    ttl_seconds: u32,
    #[arg(long, default_value_t = 0)]
    idle_seconds: u32,
    #[arg(long, default_value_t = 0)]
    requests_per_minute: u32,
    /// Allowed UTC hour (0-23). Repeat to allow more hours. Default all.
    #[arg(long,value_parser=clap::value_parser!(u8).range(0..=23))]
    mcp_utc_hour: Vec<u8>,
    /// Simultaneous MCP tool requests allowed per token on this server.
    #[arg(long,value_parser=clap::value_parser!(u8).range(1..=32))]
    mcp_concurrency: Option<u8>,
    /// Cumulative logical bytes published by this token. Zero disables the limit.
    #[arg(long, default_value_t = 0)]
    upload_bytes: u64,
    /// Print the server's decisions without creating a credential.
    #[arg(long)]
    preview: bool,
}

pub async fn issue(api: &Api, mut p: Policy, json: bool) -> Result<()> {
    if let Some(preset) = p.preset.as_deref() {
        let mut actions = vec![];
        let mut tools = vec![
            "repository_list",
            "repository_get",
            "artifact_search",
            "artifact_get",
        ];
        match preset {
            "new-publisher" => actions.push(m::CREATE),
            "downloader" => actions.push(m::DOWNLOAD),
            "observer" => (),
            "historian" => tools.extend(["version_list", "artifact_history"]),
            _ => {
                actions.push(m::COMPARE);
                tools.push("version_diff");
                if preset != "analyst" {
                    actions.push(m::PLAN);
                    tools.extend(["change_preview", "plan_create", "plan_get"]);
                }
                if preset == "approved-rollback" {
                    actions.push(m::APPLY);
                    tools.push("plan_apply");
                }
            }
        }
        if p.tool.is_empty() && p.audience == "mcp" {
            p.tool = tools.into_iter().map(String::from).collect()
        }
        for op in actions {
            if !p.allow.iter().any(|a| a == op) {
                p.allow.push(op.into())
            }
        }
    }
    if !p.allow.iter().any(|a| a == m::READ) {
        p.allow.push(m::READ.into());
    }
    if p.audience == "package" && !p.allow.iter().any(|a| a == m::DOWNLOAD) {
        p.allow.push(m::DOWNLOAD.into());
    }
    if p.audience == "mcp" && p.tool.is_empty() {
        p.tool = vec!["repository_list".into(), "artifact_search".into()];
    }
    let input = m::Delegation {
        name: p.name,
        audience: p.audience,
        team: p.team,
        service: p.service,
        repos: p.repo,
        prefixes: p.prefix,
        packages: p.package,
        publish_packages: p.publish_package,
        actions: p.allow,
        tools: p.tool,
        ttl_seconds: p.ttl_seconds,
        networks: p.network,
        requests_per_minute: p.requests_per_minute,
        mcp_utc_hours: p.mcp_utc_hour,
        mcp_concurrency: p.mcp_concurrency,
        idle_seconds: p.idle_seconds,
        upload_bytes: p.upload_bytes,
    };
    let url = api
        .root
        .join(if p.preview {
            "delegations/preview"
        } else {
            "delegations"
        })
        .expect("constant route");
    let req = api.client.post(url).json(&input);
    if p.preview {
        print(&read::<Vec<m::Decision>>(req).await?, json)
    } else {
        crate::access::issued(req, json).await
    }
}
#[derive(Debug, Subcommand)]
pub enum Auth {
    /// Explain direct and inherited roles, including an optional file path (admin).
    Explain(crate::inspect::Filter),
    /// Simulate removing a team without changing membership (admin).
    Impact(crate::inspect::Filter),
    /// Explain a delegated token's current scope without using the secret.
    CanI {
        action: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        token_id: String,
        /// A file path is required for directory-scoped grants.
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        explain: bool,
    },
}
pub async fn check(api: &Api, cmd: Auth, json: bool) -> Result<()> {
    let (action, repo, token_id, path, explain) = match cmd {
        Auth::Explain(f) => return crate::inspect::explain(api, f, json).await,
        Auth::Impact(f) => {
            if f.remove_team.is_none() {
                return Err(Error::input("Choose --user and --remove-team"));
            }
            return crate::inspect::explain(api, f, json).await;
        }
        Auth::CanI {
            action,
            repo,
            token_id,
            path,
            explain,
        } => (action, repo, token_id, path, explain),
    };
    let mut url = api.item("delegations", &token_id)?;
    url.path_segments_mut().unwrap().push("permissions");
    let rows: Vec<m::Decision> = api.read(api.client.get(url)).await?;
    if !m::ACTIONS.contains(&action.as_str()) {
        return Err(Error::input("Unknown action"));
    }
    if path.as_deref().is_some_and(|s| !m::valid_path(s)) {
        return Err(Error::input("Use a relative file path"));
    }
    let matched = rows
        .iter()
        .filter(|r| {
            r.repo == repo
                && r.action == action
                && r.path.as_deref().is_none_or(|prefix| {
                    path.as_deref().is_some_and(|s| {
                        s.strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                    })
                })
        })
        .max_by_key(|r| r.allowed);
    let allowed = matched.is_some_and(|r| r.allowed);
    let reason = matched.map_or("outside_scope", |r| r.reason.as_str());
    if json {
        return crate::display::print_json(
            &serde_json::json!({"allowed":allowed,"reason":reason,"repo":repo,"path":path,"action":action}),
        );
    }
    let verdict = if allowed {
        localized("ALLOWED", "허용")
    } else {
        localized("DENIED", "거부")
    };
    if explain {
        writeln!(io::stdout().lock(), "{verdict}  {repo}  {action}  {reason}")?;
    } else {
        writeln!(io::stdout().lock(), "{verdict}")?;
    }
    Ok(())
}
impl Row for m::Decision {
    const HEADER: &'static str = "REPOSITORY\tDIRECTORY\tACTION\tDECISION";
    fn row(&self, w: &mut impl Write) -> io::Result<()> {
        writeln!(
            w,
            "{}\t{}\t{}\t{}",
            self.repo,
            self.path.as_deref().unwrap_or("/"),
            self.action,
            self.reason
        )
    }
}
impl Row for m::DelegationInfo {
    const HEADER: &'static str = "ID\tNAME\tOWNER\tTYPE\tREPOSITORIES\tEXPIRES\tLAST IP";
    fn row(&self, w: &mut impl Write) -> io::Result<()> {
        writeln!(
            w,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.policy.name,
            self.owner,
            self.policy.audience,
            self.policy.repos.join(","),
            self.expires_at,
            self.last_ip.as_deref().unwrap_or("-")
        )
    }
}
impl Row for m::DelegationEvent {
    const HEADER: &'static str = "TIME\tEVENT\tPEER\tOPERATION";
    fn row(&self, w: &mut impl Write) -> io::Result<()> {
        writeln!(
            w,
            "{}\t{}\t{}\t{}",
            self.at, self.event, self.peer, self.operation
        )
    }
}
