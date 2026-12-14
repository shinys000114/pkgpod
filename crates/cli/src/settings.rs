// SPDX-License-Identifier: AGPL-3.0-only

//! `pkgpod settings`: a flag for each setting the server's API sets,
//! from the server's list of them, and a line for each it shows.

use clap::{Arg, ArgMatches, Args, Command, FromArgMatches};
use pkgpod_server::ops::settings::{Kind, Setting, api};
use serde_json::{Map, Value, json};

/// `pkgpod settings show|set`.
#[derive(clap::Subcommand)]
pub(crate) enum SettingsCmd {
    /// The server's settings, a line each.
    Show,
    /// Change settings, each given as its flag: --jobs-days 30.
    Set(SettingsArgs),
}

/// The settings named on the command line, each with its value as the
/// API takes it.
pub(crate) struct SettingsArgs(
    pub(crate) Vec<(&'static Setting, Value)>,
    /// Lane d (P10b): --yes, fewer days kept without asking.
    pub(crate) bool,
);

impl SettingsArgs {
    /// The API's body that sets them.
    pub(crate) fn body(self) -> Value {
        Value::Object(
            self.0
                .into_iter()
                .map(|(s, v)| (s.name.to_string(), v))
                .collect::<Map<_, _>>(),
        )
    }
}

/// The flag of setting `name`: `--jobs-days` for `jobs_days`.
fn flag(name: &str) -> &'static str {
    // Made once, as the command line is read.
    Box::leak(name.replace('_', "-").into_boxed_str())
}

impl Args for SettingsArgs {
    fn augment_args(cmd: Command) -> Command {
        // Lane d (P10b).
        let cmd = cmd.arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(clap::ArgAction::SetTrue)
                .help("Keep fewer days of records without asking (what goes is shown)."),
        );
        api().fold(cmd, |cmd, s| {
            let a = Arg::new(s.name).long(flag(s.name));
            let a = match s.kind {
                Kind::Count { max, .. } => a
                    .value_name("N")
                    .value_parser(clap::value_parser!(i64))
                    .help(format!("{} At most {max}.", s.about)),
                Kind::Flag => a
                    .value_name("BOOL")
                    .value_parser(clap::value_parser!(bool))
                    .help(s.about),
                Kind::Text(_) => a
                    .value_name("TEXT")
                    .help(format!("{} \"\" clears it.", s.about)),
                Kind::Items(_) => a
                    .value_name("LIST")
                    .help(format!("{} Comma-separated; \"\" clears it.", s.about)),
            };
            cmd.arg(a)
        })
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for SettingsArgs {
    fn from_arg_matches(m: &ArgMatches) -> Result<Self, clap::Error> {
        let mut out = Vec::new();
        for s in api() {
            let v = match s.kind {
                Kind::Count { .. } => m.get_one::<i64>(s.name).map(|n| json!(n)),
                Kind::Flag => m.get_one::<bool>(s.name).map(|b| json!(b)),
                Kind::Text(_) => m.get_one::<String>(s.name).map(|t| json!(t)),
                Kind::Items(_) => m.get_one::<String>(s.name).map(|t| {
                    let items: Vec<&str> = t
                        .split(',')
                        .map(str::trim)
                        .filter(|i| !i.is_empty())
                        .collect();
                    json!(items)
                }),
            };
            if let Some(v) = v {
                out.push((s, v));
            }
        }
        Ok(SettingsArgs(out, m.get_flag("yes")))
    }

    fn update_from_arg_matches(&mut self, m: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(m)?;
        Ok(())
    }
}

/// The settings `v` (the API's answer), a line each: `name = value`.
pub(crate) fn print(v: &Value) {
    for s in api() {
        let x = &v[s.name];
        let shown = match s.kind {
            Kind::Count { .. } => match x {
                Value::Null => "-".to_string(),
                x => x.to_string(),
            },
            Kind::Flag => (*x == true).to_string(),
            Kind::Text(_) => x.as_str().unwrap_or("").to_string(),
            Kind::Items(_) => x
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", "),
        };
        println!("{} = {shown}", s.name);
    }
}
