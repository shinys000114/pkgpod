// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{Change, Entry, Plan, Preview, Repo, Revision, Snapshot, Version};
use std::io::{self, Write};

use crate::http::Result;

pub(crate) fn print_json(value: &impl serde::Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value).map_err(io::Error::other)?;
    writeln!(out)?;
    Ok(())
}

pub(crate) fn print(value: &(impl DisplayRows + serde::Serialize), json: bool) -> Result<()> {
    if json {
        return print_json(value);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "{}", value.header())?;
    value.rows(&mut out)?;
    Ok(())
}

pub(crate) trait DisplayRows {
    fn header(&self) -> String;
    fn rows(&self, out: &mut impl Write) -> io::Result<()>;
}

pub(crate) trait Row {
    const HEADER: &'static str;
    fn row(&self, out: &mut impl Write) -> io::Result<()>;
}

impl<T: Row> DisplayRows for Vec<T> {
    fn header(&self) -> String {
        T::HEADER.into()
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for item in self {
            item.row(out)?;
        }
        Ok(())
    }
}

impl<T: Row> DisplayRows for T {
    fn header(&self) -> String {
        T::HEADER.into()
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        self.row(out)
    }
}

static LANGUAGE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
pub fn set_language(lang: &str) {
    let _ = LANGUAGE.set(lang == "ko");
}

pub(crate) fn localized(en: &'static str, ko: &'static str) -> &'static str {
    if let Some(korean) = LANGUAGE.get() {
        return if *korean { ko } else { en };
    }
    let lang = ["PKGPOD_LANG", "LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    if lang.split(['_', '-', '.']).next() == Some("ko") {
        ko
    } else {
        en
    }
}

impl DisplayRows for pkgpod_model::StartupReport {
    fn header(&self) -> String {
        format!(
            "{} ({})\n{}",
            self.config,
            self.check,
            localized(
                "SETTING\tSAVED\tACTIVE\tACTIVE_SOURCE\tNEXT\tNEXT_SOURCE\tAPPLIES",
                "설정\t저장값\t현재값\t현재 출처\t예정값\t예정 출처\t적용"
            )
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        if let Some(message) = &self.error {
            writeln!(out, "{message}")?;
        }
        for row in &self.settings {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                row.name,
                row.saved.as_deref().unwrap_or("-"),
                row.active.as_deref().unwrap_or("-"),
                row.active_source.as_deref().unwrap_or("-"),
                row.next.as_deref().unwrap_or("-"),
                row.source,
                row.applies
            )?;
            if row.changed {
                writeln!(
                    out,
                    "  {}",
                    localized("changed on restart", "재시작 후 변경")
                )?;
            }
            if !row.overridden.is_empty() {
                writeln!(out, "  overridden: {}", row.overridden.join(", "))?;
            }
        }
        Ok(())
    }
}

pub fn print_startup(
    report: &pkgpod_model::StartupReport,
    json: bool,
) -> std::result::Result<(), crate::Failure> {
    print(report, json).map_err(|e| e.report(json))
}

impl Row for Repo {
    const HEADER: &'static str = "HEAD\tKIND\tNAME";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let kind = if self.group { "group" } else { "repo" };
        writeln!(out, "{}\t{}\t{}", self.head, kind, self.name)
    }
}

impl Row for pkgpod_model::JobSummary {
    const HEADER: &'static str =
        "SEQUENCE\tVERSION\tCREATED_UNIX\tSTATE\tREQUEST_ID\tCHANNEL\tBUNDLE\tTOOL";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.sequence,
            self.version,
            self.created_at,
            self.state,
            self.request_id.as_deref().unwrap_or("-"),
            self.channel.as_deref().unwrap_or("-"),
            self.bundle.as_deref().unwrap_or("-"),
            self.tool.as_deref().unwrap_or("-")
        )
    }
}

impl Row for Version {
    const HEADER: &'static str = "VERSION\tCREATED_UNIX\tRESTORED_VERSION\tREQUEST_ID";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let rollback = self
            .rollback_from
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            self.version, self.created_at, rollback, self.request_id
        )
    }
}

impl DisplayRows for Snapshot {
    fn header(&self) -> String {
        format!("Version {}\nSIZE\tSHA256\tPATH", self.version)
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for entry in &self.files {
            writeln!(out, "{}\t{}\t{}", entry.size, entry.sha256, entry.path)?;
        }
        Ok(())
    }
}

impl Row for Revision {
    const HEADER: &'static str = "VERSION\tSIZE\tSHA256";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        match &self.entry {
            Some(entry) => writeln!(out, "{}\t{}\t{}", self.version, entry.size, entry.sha256),
            None => writeln!(out, "{}\t-\t(deleted)", self.version),
        }
    }
}

fn digest(entry: &Option<Entry>) -> &str {
    entry.as_ref().map_or("-", |e| e.sha256.as_str())
}

impl Row for Change {
    const HEADER: &'static str = "BEFORE\tAFTER\tPATH";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}",
            digest(&self.before),
            digest(&self.after),
            self.path
        )
    }
}

impl DisplayRows for pkgpod_model::FoldPreview {
    fn header(&self) -> String {
        format!(
            "Preview only ({} moves, {} skipped)\nVERSION\tSOURCE\tTARGET",
            self.moves.len(),
            self.skipped.len()
        )
    }

    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for item in &self.moves {
            writeln!(
                out,
                "{}\t{}\t{}",
                item.version, item.source.path, item.target
            )?;
        }
        for target in &self.skipped {
            writeln!(out, "-\t(skipped)\t{target}")?;
        }
        Ok(())
    }
}

impl DisplayRows for Preview {
    fn header(&self) -> String {
        format!(
            "Rollback {} from version {} to {} (request {})\n{}",
            self.repo,
            self.base,
            self.target,
            self.request_id,
            self.changes.header()
        )
    }

    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        self.changes.rows(out)
    }
}

impl DisplayRows for Plan {
    fn header(&self) -> String {
        let state = match &self.result {
            Some(result) => format!("Applied as version {}", result.version),
            None => format!("Not applied (expires at Unix time {})", self.expires_at),
        };
        format!(
            "Plan {}\n{}\n{}",
            self.plan_id,
            state,
            self.preview.header()
        )
    }

    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        self.preview.rows(out)
    }
}

impl DisplayRows for pkgpod_model::OperationPlan {
    fn header(&self) -> String {
        format!(
            "Plan {} by {} (expires {})",
            self.plan_id, self.requester, self.expires_at
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}", self.preview.summary)?;
        writeln!(out, "Digest {}", self.preview.digest)?;
        match &self.result {
            Some(r) => writeln!(
                out,
                "Applied by {} at {}. Resulting version or generation {}",
                r.actor, r.applied_at, r.version
            ),
            None => writeln!(out, "No receipt yet"),
        }
    }
}

impl Row for pkgpod_model::WebhookEvent {
    const HEADER: &'static str = "SEQ\tDELIVERY_ID\tEVENT\tSTATE\tATTEMPTS\tCREATED_UNIX";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.seq, self.delivery_id, self.event, self.state, self.attempts, self.created_at
        )
    }
}

impl DisplayRows for pkgpod_model::WebhookDetail {
    fn header(&self) -> String {
        self.delivery.header()
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        self.delivery.row(out)?;
        writeln!(
            out,
            "{}\nATTEMPT\tSTARTED_UNIX\tFINISHED_UNIX\tHTTP",
            self.payload
        )?;
        for attempt in &self.history {
            writeln!(
                out,
                "{}\t{}\t{}\t{}",
                attempt.attempt,
                attempt.started_at,
                attempt
                    .finished_at
                    .map_or_else(|| "-".into(), |n| n.to_string()),
                attempt.status.map_or_else(|| "-".into(), |n| n.to_string())
            )?;
        }
        Ok(())
    }
}
