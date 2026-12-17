// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    access::issued,
    display::{Row, print},
    http::{Api, Error, Result, read, repo_name},
};
use clap::Subcommand;
use pkgpod_model::{
    OkResult, ServiceAccount, ServiceDisable, ServiceInput, ServiceIssue, TokenInfo,
};
use std::io::{self, Write};

#[derive(Debug, Subcommand)]
pub enum Account {
    /// Inspect current scopes, owners and account state.
    List {
        /// Only list accounts assigned to this administrator.
        #[arg(long, conflicts_with = "team")]
        admin: Option<String>,
        /// Only list accounts assigned to this team.
        #[arg(long)]
        team: Option<String>,
    },
    /// Define or replace an account. A change revokes all existing tokens.
    Set {
        name: String,
        #[arg(long,value_parser=["service","ci"])]
        kind: String,
        /// Administrator or team responsible for the automation.
        #[arg(long,value_parser=["admin","team"])]
        owner_type: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        repo: String,
        #[arg(long,value_parser=["reader","publisher","maintainer","release_manager"])]
        role: String,
        /// Absolute account expiry in Unix seconds.
        #[arg(long)]
        expires_at: i64,
        /// Use 0 for creation or the exact current revision to replace or reactivate.
        #[arg(long)]
        expected_revision: u64,
        /// Save the definition without enabling token issuance.
        #[arg(long)]
        disabled: bool,
    },
    /// Suspend issuance and revoke all outstanding tokens immediately.
    Disable {
        name: String,
        #[arg(long)]
        expected_revision: u64,
    },
    /// List active token IDs without displaying token values.
    Tokens { name: String },
    /// Issue a scoped token and print it once. CI tokens last at most one hour.
    Issue {
        name: String,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long,value_parser=clap::value_parser!(u32).range(60..=2592000))]
        ttl_seconds: u32,
    },
    /// Revoke one token by ID.
    Revoke { name: String, id: String },
}

pub(crate) async fn run(api: &Api, action: Account, json: bool) -> Result<()> {
    let client = &api.client;
    let account = |name: &str| {
        repo_name(name)?;
        api.item("service-accounts", name)
    };
    let endpoint = |name: &str, part: &str| -> Result<_> {
        let mut url = account(name)?;
        url.path_segments_mut().expect("HTTP URL").push(part);
        Ok(url)
    };
    match action {
        Account::List { admin, team } => {
            let url = api
                .root
                .join("service-accounts")
                .expect("constant relative URL");
            let mut services = read::<Vec<ServiceAccount>>(client.get(url)).await?;
            if let Some((kind, owner)) = admin
                .map(|a| ("admin", a))
                .or_else(|| team.map(|t| ("team", t)))
            {
                services.retain(|s| s.config.owner_type == kind && s.config.owner == owner);
            }
            print(&services, json)
        }
        Account::Set {
            name,
            kind,
            owner_type,
            owner,
            repo,
            role,
            expires_at,
            expected_revision,
            disabled,
        } => {
            let input = ServiceInput {
                kind,
                owner_type,
                owner,
                repo,
                role,
                expires_at,
                revision: expected_revision,
                enabled: !disabled,
            };
            print(
                &read::<ServiceAccount>(client.put(account(&name)?).json(&input)).await?,
                json,
            )
        }
        Account::Disable {
            name,
            expected_revision,
        } => {
            let input = ServiceDisable {
                revision: expected_revision,
            };
            print(
                &read::<ServiceAccount>(client.post(endpoint(&name, "disable")?).json(&input))
                    .await?,
                json,
            )
        }
        Account::Tokens { name } => print(
            &read::<Vec<TokenInfo>>(client.get(endpoint(&name, "tokens")?)).await?,
            json,
        ),
        Account::Issue {
            name,
            expected_revision,
            ttl_seconds,
        } => {
            let input = ServiceIssue {
                revision: expected_revision,
                ttl_seconds,
            };
            issued(client.post(endpoint(&name, "tokens")?).json(&input), json).await
        }
        Account::Revoke { name, id } => {
            if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::input("expected a service token ID"));
            }
            let mut url = endpoint(&name, "tokens")?;
            url.path_segments_mut().expect("HTTP URL").push(&id);
            print(&read::<OkResult>(client.delete(url)).await?, json)
        }
    }
}

impl Row for ServiceAccount {
    const HEADER: &'static str =
        "ACCOUNT\tKIND\tOWNER\tREPO\tROLE\tEXPIRES_UNIX\tSTATE\tREVISION\tCREATED_BY\tUPDATED_BY";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let c = &self.config;
        writeln!(
            out,
            "{}\t{}\t{}/{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.name,
            c.kind,
            c.owner_type,
            c.owner,
            c.repo,
            c.role,
            c.expires_at,
            self.state,
            c.revision,
            self.created_by,
            self.updated_by
        )
    }
}
