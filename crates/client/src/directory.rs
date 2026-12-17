// SPDX-License-Identifier: AGPL-3.0-only
//! Import a complete external group snapshot into an administrator review.
//! The provider client has no pkgpod authentication headers.
use crate::display::{DisplayRows, Row, print};
use crate::http::{Api, Error, Result, read};
use pkgpod_model::{DirectoryInput, DirectoryLink, DirectoryPreview};
use reqwest::{RequestBuilder, Url};
use serde::de::DeserializeOwned;
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// List linked subjects and their provider-managed team memberships.
    List,
    /// Preview a full snapshot from a JSON file. Use --json to save the plan.
    Preview { file: PathBuf },
    /// Preview OIDC UserInfo groups using this subject's access token from stdin.
    Oidc {
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        user: String,
        /// JSON array of external group to local team rules.
        #[arg(long)]
        rules: PathBuf,
        #[arg(long, required = true)]
        token_stdin: bool,
    },
    /// Preview unlinking without changing the account. Only directory apply
    /// removes this link and its synced memberships and ends its OIDC sessions.
    /// Manual assignments, other links and local sessions remain.
    Unlink {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        user: String,
    },
    /// Apply the reviewed JSON plan if membership and grants still match.
    Apply { file: PathBuf },
}

impl Row for DirectoryLink {
    const HEADER: &'static str = "USER\tPROVIDER\tSUBJECT\tSYNCED_UNIX\tTEAMS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.user,
            self.provider,
            self.subject,
            self.synced_at,
            self.teams.join(", ")
        )
    }
}

impl DisplayRows for DirectoryPreview {
    fn header(&self) -> String {
        format!(
            "{} {} via {} ({}) · enabled={} admin={}",
            self.input.action,
            self.input.user,
            self.input.provider,
            self.input.subject,
            self.enabled,
            self.admin
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for (label, teams) in [
            ("MANUAL", &self.manual),
            ("MANAGED", &self.managed),
            ("ADD", &self.added),
            ("REMOVE", &self.removed),
            ("KEEP", &self.retained),
            ("SUSPEND SERVICES", &self.suspended),
        ] {
            writeln!(out, "{label}\t{}", teams.join(", "))?;
        }
        for scope in &self.scopes {
            writeln!(
                out,
                "{}\t{} -> {}",
                scope.repo,
                scope.before.join(", "),
                scope.after.join(", ")
            )?;
        }
        Ok(())
    }
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let mut data = Vec::new();
    File::open(path)?.take(2_097_153).read_to_end(&mut data)?;
    if data.len() > 2_097_152 {
        return Err(Error::input("Expected a JSON file of at most 2 MiB"));
    }
    serde_json::from_slice(&data).map_err(|e| Error::input(e.to_string()))
}

#[derive(serde::Deserialize)]
struct Discovery {
    issuer: String,
    userinfo_endpoint: String,
}
#[derive(serde::Deserialize)]
struct Claims {
    sub: String,
    // No default: an omitted or unavailable claim cannot clear a membership.
    groups: Vec<String>,
}
async fn provider<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    let mut response = request
        .send()
        .await
        .map_err(|_| Error::protocol("OIDC provider unavailable"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(Error::protocol(
            "OIDC provider did not return a complete response",
        ));
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if data.len() + chunk.len() > 1_048_576 {
            return Err(Error::protocol("OIDC response exceeds 1 MiB"));
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data)
        .map_err(|_| Error::protocol("Incomplete OIDC metadata or missing sub/groups claim"))
}

fn oidc_url(value: &str) -> Result<Url> {
    let invalid = || Error::input("Expected HTTPS or a loopback OIDC endpoint");
    let url = Url::parse(value).map_err(|_| invalid())?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    if (url.scheme() != "https" && !(local && url.scheme() == "http"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url)
}

fn token() -> Result<String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(Error::input("Pipe the provider access token to stdin"));
    }
    let mut data = Vec::new();
    stdin.lock().take(16_385).read_to_end(&mut data)?;
    let text = std::str::from_utf8(&data)
        .map_err(|_| Error::input("Invalid provider token"))?
        .trim_end_matches(['\r', '\n']);
    if text.is_empty() || data.len() > 16384 || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::input("Expected a single provider access token"));
    }
    Ok(text.into())
}

async fn groups(issuer: &str, subject: &str) -> Result<Vec<String>> {
    let url = oidc_url(issuer)?;
    let provider_client = pkgpod_http::builder(url.scheme() == "https")
        .timeout(Duration::from_secs(20))
        .build()?;
    let metadata: Discovery = provider(provider_client.get(format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )))
    .await?;
    let endpoint = oidc_url(&metadata.userinfo_endpoint)?;
    if metadata.issuer != issuer || endpoint.origin() != url.origin() {
        return Err(Error::protocol(
            "Expected the configured issuer and a same-origin UserInfo endpoint",
        ));
    }
    let claims: Claims = provider(provider_client.get(endpoint).bearer_auth(token()?)).await?;
    if claims.sub != subject {
        return Err(Error::protocol(
            "OIDC subject differs from the selected account",
        ));
    }
    Ok(claims.groups)
}

pub(crate) async fn run(api: &Api, action: Command, json: bool) -> Result<()> {
    let root = api.root.join("directory").expect("fixed API route");
    let input = match action {
        Command::List => {
            let links: Vec<DirectoryLink> = read(api.client.get(root)).await?;
            return print(&links, json);
        }
        Command::Apply { file } => {
            let plan: DirectoryPreview = load(&file)?;
            let result: DirectoryPreview =
                read(api.client.post(api.item("directory", "apply")?).json(&plan)).await?;
            return print(&result, json);
        }
        Command::Preview { file } => load::<DirectoryInput>(&file)?,
        Command::Oidc {
            issuer,
            subject,
            user,
            rules,
            ..
        } => DirectoryInput {
            action: "sync".into(),
            rules: load(&rules)?,
            groups: groups(&issuer, &subject).await?,
            user,
            subject,
            provider: issuer,
        },
        Command::Unlink {
            provider,
            subject,
            user,
        } => DirectoryInput {
            action: "unlink".into(),
            user,
            provider,
            subject,
            rules: Vec::new(),
            groups: Vec::new(),
        },
    };
    let plan: DirectoryPreview = read(
        api.client
            .post(api.item("directory", "preview")?)
            .json(&input),
    )
    .await?;
    print(&plan, json)
}
