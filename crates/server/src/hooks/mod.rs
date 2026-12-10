// SPDX-License-Identifier: AGPL-3.0-only

//! Hooks: checks of an upload before it is published, each answering
//! with a [`Verdict`]. Server admins define them ([`Hook`]); a
//! repository picks those it runs. Three kinds:
//!
//! - a command, run on this host with no shell, given the upload as
//!   JSON on its standard input ([`run::command`]);
//! - an HTTP endpoint, posted the same JSON, signed
//!   ([`run::http`]);
//! - the built-in secret scanner ([`run::scanner`], [`crate::checks`]).
//!
//! A hook answers with JSON, `{"result", "message", "findings",
//! "notes"}`, where `result` is `pass`, `warn`, `quarantine` or
//! `reject`. A command may answer by its exit code instead: 0 passes,
//! 1 rejects. A command's JSON is all its stdout, or (exiting with 0)
//! its last line; exiting with 1 it rejects, whatever its JSON says,
//! which gives only the reason, findings and notes. A hook that cannot
//! answer (it timed out, it crashed, it said something else) has
//! [`HookResult::failed`] set: the repository says what a failure
//! counts as ([`HookResult::verdict_or`]).
//!
//! The client whose upload a hook refused is told which hook, and the
//! reason the hook gave as its answer's `message` (its first line):
//! never what a command wrote to stdout or stderr, an HTTP hook's
//! answer or why a hook failed, which only admins see.
//!
//! A repository may also name hooks told of each new version once it
//! is published ([`after`]): what they note is kept with the version.

pub mod after;
pub mod defs;
pub mod gate;
pub mod run;

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::checks::{Finding, Limits};

/// A repository's settings of its checks before publishing: shown to
/// its admins alone.
pub const GATE_SETTINGS: [&str; 5] = [
    "scan_secrets",
    "scan_verdict",
    "hooks_before",
    "hooks_on_failure",
    "held_days",
];

/// What a hook says of an upload, from the lightest. Of several, the
/// heaviest holds ([`Verdict::heaviest`]).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Published.
    #[default]
    Pass,
    /// Published, with the hook's message kept with the version.
    Warn,
    /// Held for review, not published.
    Quarantine,
    /// Refused.
    Reject,
}

impl Verdict {
    pub const ALL: [Verdict; 4] = [
        Verdict::Pass,
        Verdict::Warn,
        Verdict::Quarantine,
        Verdict::Reject,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Warn => "warn",
            Verdict::Quarantine => "quarantine",
            Verdict::Reject => "reject",
        }
    }

    pub fn parse(s: &str) -> Option<Verdict> {
        Verdict::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// The heaviest of `verdicts`: [`Verdict::Pass`] of none.
    pub fn heaviest(verdicts: impl IntoIterator<Item = Verdict>) -> Verdict {
        verdicts.into_iter().max().unwrap_or_default()
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a hook is given: the upload, as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInput {
    /// What happens: `upload`, say.
    pub event: String,
    pub repo: String,
    pub format: String,
    /// Who uploaded it.
    pub actor: String,
    pub files: Vec<HookFile>,
}

/// One file of an upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookFile {
    /// Where it goes in the repository.
    pub path: String,
    /// The package it is of, where the format tells one ("" if not).
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    /// Where a hook on this host reads it.
    pub read_path: PathBuf,
    /// Where a hook elsewhere downloads it, for a while.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// What a hook said, or why it said nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookResult {
    /// The hook's name.
    pub hook: String,
    /// Its verdict: [`Verdict::Pass`] where it failed, unless it found
    /// something before (the scanner, past its time): no lighter than
    /// that counts ([`HookResult::verdict_or`]).
    pub verdict: Verdict,
    /// The reason it gave for its verdict: a JSON answer's `message`,
    /// the scanner's line. The first line of it is what a client whose
    /// upload it refused or held is told.
    pub message: String,
    /// What a command that answered by its exit code wrote: the end of
    /// its stdout, or of its stderr where stdout had nothing. For
    /// admins alone.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
    pub findings: Vec<Finding>,
    /// What it asks to be kept with the version.
    pub notes: Vec<String>,
    /// Why it gave no verdict: a timeout, an exit code other than 0 or
    /// 1 (with the end of what it wrote to stderr), an answer that is
    /// not one. For admins alone: a client is told that it failed.
    pub failed: Option<String>,
}

impl HookResult {
    /// A hook that gave no verdict, and why.
    pub fn failure(hook: &str, why: impl Into<String>) -> HookResult {
        HookResult {
            hook: hook.to_string(),
            verdict: Verdict::Pass,
            message: String::new(),
            output: String::new(),
            findings: Vec::new(),
            notes: Vec::new(),
            failed: Some(why.into()),
        }
    }

    /// The verdict to act on: the hook's, or where it failed
    /// `on_failure` (the repository's choice, pass or reject), never
    /// lighter than what it found before it failed.
    pub fn verdict_or(&self, on_failure: Verdict) -> Verdict {
        match self.failed {
            Some(_) => self.verdict.max(on_failure),
            None => self.verdict,
        }
    }

    /// What the client whose upload it decided is told of it, in a
    /// line: that it failed, that it refused the upload, or what it
    /// said, with the first line of the reason it gave
    /// ([`HookResult::message`]) and nothing it wrote besides.
    pub fn told(&self, on_failure: Verdict) -> String {
        let reason = self.message.lines().next().unwrap_or("").trim();
        let reason: String = reason.chars().take(MAX_TOLD).collect();
        let with = |s: String| match reason.is_empty() {
            true => s,
            false => format!("{s}: {reason}"),
        };
        match (&self.failed, self.verdict_or(on_failure)) {
            (Some(_), v) if v > self.verdict => format!("{} failed", self.hook),
            (_, Verdict::Reject) => with(format!("{} refused it", self.hook)),
            _ if reason.is_empty() => format!("{} says {}", self.hook, self.verdict),
            _ => format!("{}: {reason}", self.hook),
        }
    }

    /// What admins are told of it, in a line: why it failed, the reason
    /// it gave, or what it wrote.
    pub fn detail(&self) -> String {
        let said = match (&self.failed, self.message.as_str(), self.output.as_str()) {
            (Some(why), ..) => return format!("{} failed: {why}", self.hook),
            (None, "", "") => return format!("{} says {}", self.hook, self.verdict),
            (None, "", out) => out,
            (None, m, _) => m,
        };
        match self.verdict {
            Verdict::Reject => format!("{} refused it: {said}", self.hook),
            _ => format!("{}: {said}", self.hook),
        }
    }
}

/// The most of a hook's reason a client is told, in characters.
const MAX_TOLD: usize = 300;

/// The verdict of several hooks: the heaviest, a failed one counted as
/// `on_failure`.
pub fn verdict_of(results: &[HookResult], on_failure: Verdict) -> Verdict {
    Verdict::heaviest(results.iter().map(|r| r.verdict_or(on_failure)))
}

/// A hook, as a server admin defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    pub name: String,
    pub kind: HookKind,
    /// How long it may take (a command is killed then). The scanner
    /// is bounded by its limits instead.
    pub timeout: Duration,
}

/// How a hook is run.
#[derive(Clone, PartialEq, Eq)]
pub enum HookKind {
    /// A program and its arguments, run with no shell.
    Command { argv: Vec<String> },
    /// An http(s) URL posted to, and the secret its requests are signed
    /// with ("" for none).
    Http { url: String, secret: String },
    /// The built-in secret scanner, and what its findings count as.
    Scanner { verdict: Verdict, limits: Limits },
}

/// Never the secret, wherever a hook is logged.
impl fmt::Debug for HookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HookKind::Command { argv } => f.debug_struct("Command").field("argv", argv).finish(),
            HookKind::Http { url, secret } => f
                .debug_struct("Http")
                .field("url", url)
                .field("has_secret", &!secret.is_empty())
                .finish(),
            HookKind::Scanner { verdict, limits } => f
                .debug_struct("Scanner")
                .field("verdict", verdict)
                .field("limits", limits)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_heaviest_verdict_holds() {
        use Verdict::*;
        assert!(Pass < Warn && Warn < Quarantine && Quarantine < Reject);
        assert_eq!(Verdict::heaviest([]), Pass);
        assert_eq!(
            Verdict::heaviest([Warn, Pass, Quarantine, Warn]),
            Quarantine
        );
        assert_eq!(Verdict::heaviest([Reject, Quarantine]), Reject);
        for v in Verdict::ALL {
            assert_eq!(Verdict::parse(v.as_str()), Some(v));
            assert_eq!(serde_json::to_value(v).unwrap(), v.as_str());
        }
        assert_eq!(Verdict::parse("Pass"), None);
    }

    /// A failed hook counts as the repository says, not as its own.
    #[test]
    fn a_failure_counts_as_the_repository_says() {
        let warned = HookResult {
            verdict: Verdict::Warn,
            failed: None,
            ..HookResult::failure("a", "")
        };
        let failed = HookResult::failure("b", "timed out after 60 s");
        assert_eq!(failed.verdict_or(Verdict::Reject), Verdict::Reject);
        assert_eq!(warned.verdict_or(Verdict::Reject), Verdict::Warn);
        let both = [warned, failed];
        assert_eq!(verdict_of(&both, Verdict::Pass), Verdict::Warn);
        assert_eq!(verdict_of(&both, Verdict::Reject), Verdict::Reject);
    }

    /// A client is told which hook refused or failed, and the first line
    /// of the reason it gave; admins what it wrote and why it failed. A
    /// failure counts as the repository says, but never lighter than
    /// what the hook found before it.
    #[test]
    fn clients_are_told_the_hook_and_its_reason() {
        let said = |verdict, message: &str, output: &str| HookResult {
            verdict,
            message: message.into(),
            output: output.into(),
            failed: None,
            ..HookResult::failure("lic", "")
        };
        let r = said(Verdict::Reject, "a licence not allowed\nsee /srv/x", "");
        assert_eq!(
            r.told(Verdict::Pass),
            "lic refused it: a licence not allowed"
        );
        let r = said(Verdict::Reject, "", "Traceback: /srv/hooks/lic.py");
        assert_eq!(r.told(Verdict::Pass), "lic refused it");
        assert_eq!(r.detail(), "lic refused it: Traceback: /srv/hooks/lic.py");
        let r = said(Verdict::Warn, "an old dependency", "");
        assert_eq!(r.told(Verdict::Reject), "lic: an old dependency");
        assert_eq!(
            said(Verdict::Quarantine, "", "").told(Verdict::Reject),
            "lic says quarantine"
        );
        let failed = HookResult::failure("lic", "exited with 3: /srv/db: no such file");
        assert_eq!(failed.told(Verdict::Reject), "lic failed");
        assert_eq!(
            failed.detail(),
            "lic failed: exited with 3: /srv/db: no such file"
        );
        let late = HookResult {
            verdict: Verdict::Quarantine,
            message: "Found a github-token in .env".into(),
            ..HookResult::failure("secrets", "timed out after 600 s")
        };
        assert_eq!(late.verdict_or(Verdict::Pass), Verdict::Quarantine);
        assert_eq!(late.verdict_or(Verdict::Reject), Verdict::Reject);
        assert_eq!(
            late.told(Verdict::Pass),
            "secrets: Found a github-token in .env"
        );
        assert_eq!(late.told(Verdict::Reject), "secrets failed");
    }

    #[test]
    fn a_hook_s_secret_is_never_shown() {
        let k = HookKind::Http {
            url: "https://hooks.example.org/check".into(),
            secret: "s3cret".into(),
        };
        let shown = format!("{k:?}");
        assert!(
            !shown.contains("s3cret") && shown.contains("has_secret: true"),
            "{shown}"
        );
    }
}
