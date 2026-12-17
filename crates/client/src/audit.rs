// SPDX-License-Identifier: AGPL-3.0-only
//! The first JSON line pins both ends of the exported chain. Publish the
//! local file only after every record and both endpoints agree.
use crate::display::{Row, print};
use crate::http::{Api, Error, Result, read};
use pkgpod_model::{AuditEntry, AuditPage, AuditPoint, AuditPolicy, AuditPreview, AuditReport};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Check all retained records on the server or an exported file offline.
    Verify {
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Export an independently checkable JSON Lines file without replacing existing files.
    Export {
        #[arg(long)]
        output: PathBuf,
    },
    /// Preview daily retention in days (0 keeps forever) or apply the saved JSON preview.
    Retention {
        #[arg(long,requires="dry_run",value_parser=clap::value_parser!(u64).range(0..=36500))]
        keep_days: Option<u64>,
        #[arg(
            long,
            requires = "keep_days",
            required_unless_present = "apply",
            conflicts_with = "apply"
        )]
        dry_run: bool,
        #[arg(long, value_name = "PREVIEW.json", conflicts_with = "keep_days")]
        apply: Option<PathBuf>,
    },
}

impl Row for AuditReport {
    const HEADER: &'static str = "PRUNED_THROUGH\tHEAD\tKEEP_DAYS\tHEAD_SHA256";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            self.anchor.seq, self.head.seq, self.keep_days, self.head.digest
        )
    }
}
impl Row for AuditPreview {
    const HEADER: &'static str = "PREVIOUS_DAYS\tKEEP_DAYS\tREMOVE\tTHROUGH\tSHA256";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.previous_days,
            self.keep_days,
            self.through.seq.saturating_sub(self.anchor.seq),
            self.through.seq,
            self.through.digest
        )
    }
}

fn initial(report: &AuditReport) -> Result<AuditPoint> {
    let start = &report.anchor;
    if start.seq > report.head.seq
        || start.digest.len() != 64
        || !start.digest.bytes().all(|b| b.is_ascii_hexdigit())
        || (start.seq == 0 && start.digest != "0".repeat(64))
    {
        return Err(Error::input("Invalid publication audit anchor"));
    }
    Ok(start.clone())
}
fn verify_entry(current: &mut AuditPoint, row: &AuditEntry) -> Result<()> {
    current
        .advance(row)
        .map_err(|e| Error::input(e.to_string()))
}
fn complete(report: &AuditReport, current: &AuditPoint) -> Result<()> {
    if &report.head != current {
        return Err(Error::input("Audit export and expected head differ"));
    }
    Ok(())
}

fn line(out: &mut impl Write, row: &impl serde::Serialize) -> Result<()> {
    serde_json::to_writer(&mut *out, row).map_err(io::Error::other)?;
    writeln!(out)?;
    Ok(())
}
async fn export(api: &Api, file: &Path, report: &AuditReport) -> Result<()> {
    let parent = file.parent().unwrap_or_else(|| Path::new("."));
    let mut out = NamedTempFile::new_in(parent)?;
    let mut current = initial(report)?;
    line(&mut out, report)?;
    while current.seq < report.head.seq {
        let page: AuditPage = read(api.client.get(api.root.join("audit").unwrap()).query(&[
            ("after", current.seq),
            ("through", report.head.seq),
            ("limit", 256),
        ]))
        .await?;
        if page.entries.is_empty() {
            return Err(Error::protocol("Incomplete publication audit page"));
        }
        for entry in page.entries {
            verify_entry(&mut current, &entry)?;
            line(&mut out, &entry)?;
        }
    }
    complete(report, &current)?;
    out.as_file().sync_all()?;
    out.persist_noclobber(file).map_err(|e| e.error)?;
    Ok(())
}

pub(crate) fn offline(path: &Path, json: bool) -> Result<()> {
    let mut lines = BufReader::new(File::open(path)?).lines();
    let header = lines
        .next()
        .ok_or_else(|| Error::input("Missing audit report"))??;
    let report: AuditReport =
        serde_json::from_str(&header).map_err(|e| Error::input(e.to_string()))?;
    let mut current = initial(&report)?;
    for line in lines {
        let row: AuditEntry =
            serde_json::from_str(&line?).map_err(|e| Error::input(e.to_string()))?;
        verify_entry(&mut current, &row)?;
    }
    complete(&report, &current)?;
    print(&report, json)
}

pub(crate) async fn run(api: &Api, cmd: Command, json: bool) -> Result<()> {
    match cmd {
        Command::Retention {
            apply: Some(path), ..
        } => {
            let mut data = Vec::new();
            File::open(path)?.take(8193).read_to_end(&mut data)?;
            if data.len() > 8192 {
                return Err(Error::input(
                    "Expected a saved audit preview up to 8192 bytes",
                ));
            }
            let preview: AuditPreview =
                serde_json::from_slice(&data).map_err(|e| Error::input(e.to_string()))?;
            let report: AuditReport = read(
                api.client
                    .post(api.root.join("audit/retention").unwrap())
                    .json(&preview),
            )
            .await?;
            print(&report, json)
        }
        Command::Retention { keep_days, .. } => {
            let policy = AuditPolicy {
                keep_days: keep_days.ok_or_else(|| Error::input("Missing --keep-days"))?,
            };
            let preview: AuditPreview = read(
                api.client
                    .post(api.root.join("audit/retention/preview").unwrap())
                    .json(&policy),
            )
            .await?;
            print(&preview, json)
        }
        _ => {
            let report: AuditReport =
                read(api.client.get(api.root.join("audit/verify").unwrap())).await?;
            if let Command::Export { output } = cmd {
                export(api, &output, &report).await?
            }
            print(&report, json)
        }
    }
}
