// SPDX-License-Identifier: AGPL-3.0-only

//! `pkgpod settings`: the server's settings, a line each, and a change
//! of some. The flags of `settings set` are the server's, made as the
//! command runs from what it describes (`GET /api/v1/settings/schema`):
//! a CLI older or newer than its server offers that server's settings.
//! A server without that route (a pkgpod before it) has them made from
//! its settings' values instead (`GET /api/v1/settings`): each name, its
//! kind as its value shows it, no help.

use clap::{Arg, ArgAction, Command};
use serde_json::{Map, Value, json};

use crate::client::{CliError, Client};

/// `pkgpod settings show|set`.
#[derive(clap::Subcommand)]
pub(crate) enum SettingsCmd {
    /// The server's settings, a line each.
    Show,
    /// Change settings, each as its flag or as NAME=VALUE.
    ///
    /// --jobs-days 30 or jobs_days=30; -y keeps fewer days of records
    /// without asking. The flags are the server's: `pkgpod settings set
    /// --help` asks it which there are.
    #[command(disable_help_flag = true)]
    Set {
        /// Each setting as --NAME VALUE or NAME=VALUE; -y; --help.
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "SETTING"
        )]
        args: Vec<String>,
    },
}

/// A change of settings as the command line gives it.
pub(crate) struct Change {
    /// The API's body: each setting with its value as the API takes it.
    pub(crate) body: Value,
    /// -y: fewer days kept without asking.
    pub(crate) yes: bool,
    /// --json or -q given after `set` (where the command line goes on as
    /// this command's).
    pub(crate) json: bool,
    pub(crate) quiet: bool,
}

/// What a setting holds, as the server describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Count,
    Flag,
    Text,
    Items,
}

/// A setting of the server's.
#[derive(Debug)]
struct Setting {
    name: &'static str,
    kind: Kind,
    help: String,
}

/// The options of ours: a setting's flag of the same name is left out
/// (NAME=VALUE still sets it).
const OURS: [&str; 7] = ["yes", "help", "json", "quiet", "no-input", "url", "token"];

/// Whether setting `s` has a flag (one of [`OURS`] has not).
fn has_flag(s: &Setting) -> bool {
    !OURS.contains(&s.name.replace('_', "-").as_str())
}

/// Made once, as the command line is read.
fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// The settings `v` (`GET /api/v1/settings/schema`) describes. A kind
/// this CLI does not know is taken as text: the server checks it.
fn described(v: &Value) -> Vec<Setting> {
    let list = v.as_array().into_iter().flatten();
    list.filter_map(|s| {
        let name = leak(s["name"].as_str()?.to_string());
        let kind = match s["kind"].as_str() {
            Some("count") => Kind::Count,
            Some("flag") => Kind::Flag,
            Some("items") => Kind::Items,
            _ => Kind::Text,
        };
        let mut help = s["help"].as_str().unwrap_or("").to_string();
        let mut more = |t: String| {
            if !help.is_empty() {
                help.push(' ');
            }
            help.push_str(&t);
        };
        match kind {
            Kind::Count => {
                if let Some(max) = s["max"].as_i64() {
                    more(format!("At most {max}."));
                }
            }
            Kind::Flag => {}
            Kind::Text => {
                let choices: Vec<&str> = s["choices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if !choices.is_empty() {
                    more(format!("One of: {}.", choices.join(", ")));
                }
                more("\"\" clears it.".into());
            }
            Kind::Items => more("Comma-separated; \"\" clears it.".into()),
        }
        if let Some(d) = s["deprecated"].as_str() {
            more(format!("Going away: {d}"));
        }
        Some(Setting { name, kind, help })
    })
    .collect()
}

/// The settings of the values `v` (`GET /api/v1/settings`), each of
/// the kind its value shows: a count is always a number, a flag true or
/// false, items a list; a text a string, or null where none is set.
fn of_values(v: &Value) -> Vec<Setting> {
    let list = v.as_object().into_iter().flatten();
    list.map(|(name, x)| Setting {
        name: leak(name.clone()),
        kind: match x {
            Value::Number(_) => Kind::Count,
            Value::Bool(_) => Kind::Flag,
            Value::Array(_) => Kind::Items,
            _ => Kind::Text,
        },
        help: String::new(),
    })
    .collect()
}

/// The server's settings, and whether it described them (else they are
/// made from its values: a server before the schema route).
fn settings_of(c: &Client) -> Result<(Vec<Setting>, bool), CliError> {
    match c.get("/api/v1/settings/schema") {
        Ok(v) => Ok((described(&v), true)),
        Err(e) if e.code == 4 => Ok((of_values(&c.get("/api/v1/settings")?), false)),
        Err(e) => Err(e),
    }
}

/// `pkgpod settings set` for the settings `list`, `about` said first.
fn command(list: &[Setting], about: String) -> Command {
    let flag = |a: Arg| a.action(ArgAction::SetTrue).hide(true);
    let cmd = Command::new("set")
        .bin_name("pkgpod settings set")
        .about(about)
        .arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .help("Keep fewer days of records without asking (what goes is shown)."),
        )
        .arg(
            Arg::new("pairs")
                .value_name("NAME=VALUE")
                .num_args(0..)
                .help("A setting and its value, as its flag gives it: jobs_days=30."),
        )
        // The command line's own, taken here where they come after
        // `set` (--url and --token are to come before it).
        .arg(flag(Arg::new("json").long("json")))
        .arg(flag(Arg::new("quiet").long("quiet").short('q')))
        .arg(flag(Arg::new("no-input").long("no-input")))
        .arg(Arg::new("url").long("url").hide(true))
        .arg(Arg::new("token").long("token").hide(true));
    list.iter().filter(|s| has_flag(s)).fold(cmd, |cmd, s| {
        let a = Arg::new(s.name)
            .long(leak(s.name.replace('_', "-")))
            .help(s.help.clone());
        cmd.arg(match s.kind {
            Kind::Count => a
                .value_name("N")
                .value_parser(clap::value_parser!(i64))
                .allow_negative_numbers(true),
            Kind::Flag => a.value_name("BOOL").value_parser(clap::value_parser!(bool)),
            Kind::Text => a.value_name("TEXT"),
            Kind::Items => a.value_name("LIST"),
        })
    })
}

/// Value `text` of setting `s`, as the API takes it.
fn value(s: &Setting, text: &str) -> Result<Value, CliError> {
    Ok(match s.kind {
        Kind::Count => json!(text.trim().parse::<i64>().map_err(|_| {
            CliError::usage(format!("{}: a whole number, not {text:?}", s.name))
        })?),
        Kind::Flag => json!(text.trim().parse::<bool>().map_err(|_| {
            CliError::usage(format!("{}: true or false, not {text:?}", s.name))
        })?),
        Kind::Text => json!(text),
        Kind::Items => {
            let items: Vec<&str> = text
                .split(',')
                .map(str::trim)
                .filter(|i| !i.is_empty())
                .collect();
            json!(items)
        }
    })
}

/// The change `args` (what follows `pkgpod settings set`) says, with
/// the flags of the settings of the server of `c`. `--help` prints them
/// and exits, as a refusal of the command line does (2).
pub(crate) fn parse(c: &Client, args: &[String]) -> Result<Change, CliError> {
    if args.is_empty() {
        return Err(CliError::usage(
            "nothing to change: give a setting as its flag or as NAME=VALUE (pkgpod settings set --help)",
        ));
    }
    let help = args.iter().any(|a| a == "--help" || a == "-h");
    let base = "Change the server's settings (server admins): each as its flag \
                (--jobs-days 30) or as NAME=VALUE (jobs_days=30).";
    let (list, about) = match settings_of(c) {
        Ok((list, true)) => (list, base.to_string()),
        Ok((list, false)) => (
            list,
            format!(
                "{base}\n\nThis server does not describe its settings (a pkgpod older \
                 than this command): the flags are its settings' names, without help."
            ),
        ),
        Err(e) if help => (
            Vec::new(),
            format!(
                "{base}\n\nThe server at {} did not say which settings it has: {}",
                c.base, e.message
            ),
        ),
        Err(e) => return Err(e),
    };
    let m = command(&list, about)
        .try_get_matches_from(std::iter::once("set").chain(args.iter().map(String::as_str)))
        .unwrap_or_else(|e| e.exit());
    if m.contains_id("url") || m.contains_id("token") {
        return Err(CliError::usage(
            "give --url and --token before `settings set`, not among the settings",
        ));
    }
    if m.get_flag("no-input") {
        crate::term::set_no_input(true);
    }
    let mut body = Map::new();
    let mut put = |s: &Setting, v: Value| -> Result<(), CliError> {
        match body.insert(s.name.to_string(), v) {
            Some(_) => Err(CliError::usage(format!("{}: given twice", s.name))),
            None => Ok(()),
        }
    };
    for s in list.iter().filter(|s| has_flag(s)) {
        let given = match s.kind {
            Kind::Count => m
                .try_get_one::<i64>(s.name)
                .ok()
                .flatten()
                .map(|n| json!(n)),
            Kind::Flag => m
                .try_get_one::<bool>(s.name)
                .ok()
                .flatten()
                .map(|b| json!(b)),
            Kind::Text | Kind::Items => match m.try_get_one::<String>(s.name).ok().flatten() {
                Some(t) => Some(value(s, t)?),
                None => None,
            },
        };
        if let Some(v) = given {
            put(s, v)?;
        }
    }
    for pair in m.get_many::<String>("pairs").into_iter().flatten() {
        let Some((name, text)) = pair.split_once('=') else {
            return Err(CliError::usage(format!(
                "{pair}: not a setting (--NAME VALUE or NAME=VALUE)"
            )));
        };
        let name = name.trim().replace('-', "_");
        let Some(s) = list.iter().find(|s| s.name == name) else {
            return Err(CliError::usage(format!(
                "no setting {name} on this server (pkgpod settings set --help lists them)"
            )));
        };
        put(s, value(s, text)?)?;
    }
    if body.is_empty() {
        return Err(CliError::usage(
            "nothing to change: give a setting as its flag or as NAME=VALUE (pkgpod settings set --help)",
        ));
    }
    Ok(Change {
        body: Value::Object(body),
        yes: m.get_flag("yes"),
        json: m.get_flag("json"),
        quiet: m.get_flag("quiet"),
    })
}

/// The settings `v` (the API's answer), a line each, in its order:
/// `name = value`; a text not set shows nothing.
pub(crate) fn print(v: &Value) {
    for (name, x) in v.as_object().into_iter().flatten() {
        let shown = match x {
            Value::Null => String::new(),
            Value::String(t) => t.clone(),
            Value::Array(items) => items
                .iter()
                .map(|i| i.as_str().map_or_else(|| i.to_string(), String::from))
                .collect::<Vec<_>>()
                .join(", "),
            x => x.to_string(),
        };
        println!("{name} = {shown}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's description: each kind's flag and help, an unknown
    /// kind as text; NAME=VALUE typed by the kind.
    #[test]
    fn settings_from_the_schema() {
        let v = json!([
            {"name": "jobs_days", "kind": "count", "help": "Days kept.", "max": 3650},
            {"name": "device_login", "kind": "flag", "help": "Devices."},
            {"name": "two_factor", "kind": "text", "help": "Who.", "choices": ["off", "admins"]},
            {"name": "trusted_proxies", "kind": "items", "help": "Proxies."},
            {"name": "acme", "kind": "colour", "help": "New.", "deprecated": "use hello"},
        ]);
        let list = described(&v);
        let kinds: Vec<Kind> = list.iter().map(|s| s.kind).collect();
        use Kind::*;
        assert_eq!(kinds, [Count, Flag, Text, Items, Text]);
        assert_eq!(list[0].help, "Days kept. At most 3650.");
        assert_eq!(list[2].help, "Who. One of: off, admins. \"\" clears it.");
        assert!(
            list[4].help.ends_with("Going away: use hello"),
            "{}",
            list[4].help
        );
        let cmd = command(&list, String::new());
        let m = cmd
            .try_get_matches_from(["set", "--jobs-days", "5", "--device-login", "true", "-y"])
            .unwrap();
        assert_eq!(m.get_one::<i64>("jobs_days"), Some(&5));
        assert!(m.get_flag("yes"));
        assert_eq!(value(&list[3], "a, ,b").unwrap(), json!(["a", "b"]));
        assert_eq!(value(&list[1], "false").unwrap(), json!(false));
        assert!(value(&list[0], "five").is_err());
        assert_eq!(value(&list[2], "").unwrap(), json!(""));
    }

    /// A server without the schema: the kinds its values show.
    #[test]
    fn settings_from_an_older_servers_values() {
        let v = json!({"jobs_days": 90, "device_login": false, "console_url": null,
                       "public_pages": "own", "trusted_proxies": []});
        let kinds: Vec<(&str, Kind)> = of_values(&v).iter().map(|s| (s.name, s.kind)).collect();
        use Kind::*;
        let want = [
            ("jobs_days", Count),
            ("device_login", Flag),
            ("console_url", Text),
            ("public_pages", Text),
            ("trusted_proxies", Items),
        ];
        assert_eq!(kinds, want);
    }
}
