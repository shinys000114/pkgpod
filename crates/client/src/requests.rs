// SPDX-License-Identifier: AGPL-3.0-only
//! File request management. Only the issue response contains the upload link.
use crate::args::Commit;
use crate::display::{Row, print};
use crate::http::{Api, Error, Result, read, request_id};
use pkgpod_model::{
    FileDecision, FileRequest, FileRequestInput, Inbox, IssuedRequest, ReviewFiles,
};
use std::io::{self, Write};

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Issue an upload link. Save the returned path now, it cannot be listed again.
    Issue {
        repo: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Publish approved submissions under this repository-relative directory.
        #[arg(long)]
        directory: String,
        /// Require this signed-in user instead of accepting any link holder.
        #[arg(long)]
        recipient: Option<String>,
        /// Link lifetime in seconds.
        #[arg(long, default_value_t = 86400)]
        ttl: u64,
        #[arg(long, default_value_t = 10)]
        max_files: u64,
        #[arg(long, default_value_t = 16777216)]
        max_file_bytes: u64,
        #[arg(long, default_value_t = 268435456)]
        max_total_bytes: u64,
        /// Keep pending submissions for this many seconds after closure or expiry.
        #[arg(long, default_value_t = 604800)]
        retain_seconds: u64,
    },
    /// List links without their private upload paths.
    List { repo: String },
    /// Inspect the repository version, pending paths, checksums and conflicts.
    Inbox { repo: String, id: String },
    /// Stop accepting submissions without discarding the review queue.
    Close { repo: String, id: String },
    /// Apply one decision to the selected receipt IDs at the reviewed version.
    Review {
        repo: String,
        id: String,
        #[arg(value_enum)]
        decision: Decision,
        #[arg(required = true)]
        receipts: Vec<String>,
        #[command(flatten)]
        commit: Commit,
    },
}

#[derive(Debug, Clone, clap::ValueEnum)]
pub enum Decision {
    Approve,
    Reject,
}

impl Row for FileRequest {
    const HEADER: &'static str = "ID\tOPEN\tEXPIRES\tPENDING\tDIRECTORY\tTITLE";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.accepting,
            self.expires_at,
            self.pending,
            self.input.directory,
            self.input.title
        )
    }
}
impl Row for IssuedRequest {
    const HEADER: &'static str = "ID\tPRIVATE UPLOAD PATH";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}\t{}", self.request.id, self.path)
    }
}
impl crate::display::DisplayRows for Inbox {
    fn header(&self) -> String {
        format!(
            "{} at version {}\nRECEIPT\tSTATE\tBYTES\tSHA256\tCONFLICT\tPOLICY\tPATH",
            self.request.id, self.head
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for item in &self.submissions {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                item.id,
                item.state,
                item.file.size,
                item.file.sha256,
                item.conflict,
                item.policy,
                item.file.path
            )?;
        }
        Ok(())
    }
}
impl Row for FileDecision {
    const HEADER: &'static str = "COUNT\tPUBLISHED VERSION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let version = self
            .version
            .as_ref()
            .map(|v| v.version.to_string())
            .unwrap_or_else(|| "-".into());
        writeln!(out, "{}\t{}", self.count, version)
    }
}

pub(crate) async fn run(api: &Api, action: Command, json: bool) -> Result<()> {
    let link = |repo: &str, id: &str| -> Result<reqwest::Url> {
        if id.len() != 32 || !id.bytes().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(Error::input("Expected a file request ID"));
        }
        let mut url = api.repo(repo, "requests")?;
        url.path_segments_mut().expect("HTTP URL").push(id);
        Ok(url)
    };
    match action {
        Command::Issue {
            repo,
            title,
            description,
            directory,
            recipient,
            ttl,
            max_files,
            max_file_bytes,
            max_total_bytes,
            retain_seconds,
        } => {
            let input = FileRequestInput {
                title,
                description,
                directory,
                recipient,
                ttl,
                max_files,
                max_file_bytes,
                max_total_bytes,
                retain_seconds,
            };
            let issued: IssuedRequest =
                read(api.client.post(api.repo(&repo, "requests")?).json(&input)).await?;
            print(&issued, json)
        }
        Command::List { repo } => {
            let rows: Vec<FileRequest> = read(api.client.get(api.repo(&repo, "requests")?)).await?;
            print(&rows, json)
        }
        Command::Inbox { repo, id } => {
            let inbox: Inbox = read(api.client.get(link(&repo, &id)?)).await?;
            print(&inbox, json)
        }
        Command::Close { repo, id } => {
            let mut url = link(&repo, &id)?;
            url.path_segments_mut().expect("HTTP URL").push("close");
            let closed: FileRequest = read(api.client.post(url)).await?;
            print(&closed, json)
        }
        Command::Review {
            repo,
            id,
            decision,
            receipts,
            commit,
        } => {
            request_id(&commit.request_id)?;
            let mut url = link(&repo, &id)?;
            url.path_segments_mut().expect("HTTP URL").push("review");
            let review = ReviewFiles {
                request_id: commit.request_id,
                base: commit.expected_version,
                approve: matches!(decision, Decision::Approve),
                ids: receipts,
            };
            let result: FileDecision = read(api.client.post(url).json(&review)).await?;
            print(&result, json)
        }
    }
}
