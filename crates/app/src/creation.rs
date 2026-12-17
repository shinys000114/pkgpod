// SPDX-License-Identifier: AGPL-3.0-only
//! Route the common creation entry point to the native commands. All validation,
//! including the explicit --public option, remains with the chosen subcommand.
use std::ffi::OsString;

pub fn route(mut args: Vec<OsString>) -> Vec<OsString> {
    let mut index = 1;
    while let Some(word) = args.get(index).and_then(|s| s.to_str()) {
        match word {
            "--lang" | "--server" | "--profile" => index += 2,
            "--json" => index += 1,
            v if v.starts_with("--profile=")
                || v.starts_with("--lang=")
                || v.starts_with("--server=") =>
            {
                index += 1
            }
            _ => break,
        }
    }
    if args.get(index).is_some_and(|s| s == "config")
        && args
            .get(index + 1)
            .is_some_and(|s| s == "export" || s == "import")
    {
        args[index] = "settings".into();
        return args;
    }
    if args.get(index).is_none_or(|w| w != "repo")
        || args.get(index + 1).is_none_or(|w| w != "create")
    {
        return args;
    }
    let start = index + 2;
    let Some(at) = (start..args.len())
        .take_while(|i| args[*i] != "--")
        .find(|i| args[*i] == "--mode" || args[*i].to_string_lossy().starts_with("--mode="))
    else {
        return args;
    };
    let len = if args[at] == "--mode" { 2 } else { 1 };
    let Some(mode) = args.get(at + len - 1).and_then(|v| v.to_str()) else {
        return args;
    };
    match if len == 1 { &mode[7..] } else { mode } {
        "mirror" | "proxy" => args[index] = "source".into(),
        "group" => {
            args.drain(at..at + len);
            args[index] = "group".into();
            args[index + 1] = if args[start..].iter().any(|v| v == "--public") {
                "publish"
            } else {
                "preview"
            }
            .into();
            args.splice(start..start, ["--expected-version".into(), "0".into()]);
        }
        "fork" => {
            // The target is positional in the wizard. The native command
            // takes the parent first and the target as --to.
            let Some(from) = (start..args.len()).find(|i| args[*i] == "--from") else {
                return args;
            };
            if from <= start
                || from + 1 >= args.len()
                || args[start].to_string_lossy().starts_with('-')
            {
                return args;
            }
            args[index + 1] = "fork".into();
            args.swap(start, from + 1);
            args[from] = "--to".into();
            args.drain(at..at + len);
            return args;
        }
        _ => return args,
    }
    for i in start..args.len() {
        if args[i] == "--" {
            break;
        }
        if args[i] == "--format" {
            if let Some(value) = args.get_mut(i + 1)
                && let Some(id) = value.to_str().and_then(pkgpod_client::canonical_format)
            {
                *value = id.into();
            }
        } else if let Some(id) = args[i]
            .to_str()
            .and_then(|s| s.strip_prefix("--format="))
            .and_then(pkgpod_client::canonical_format)
        {
            args[i] = format!("--format={id}").into();
        }
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Options;
    use clap::Parser;

    fn parse(line: &str) -> bool {
        Options::try_parse_from(route(line.split_whitespace().map(OsString::from).collect()))
            .is_ok()
    }
    #[test]
    fn route_to_existing_checks() {
        let cmd = "pkgpod --json repo create test --mode mirror --url https://example.test/ --host example.org --format files";
        assert!(!parse(cmd));
        assert!(parse(&format!("{cmd} --public")));
        assert!(!parse(&format!("{cmd} --public --dry-run")));
        assert!(parse(
            "pkgpod repo create group --mode=group --member demo@1 --format files --host example.org"
        ));
        assert!(parse(
            "pkgpod repo create copy --mode fork --from base --version 1"
        ));
        assert!(!parse("pkgpod repo create copy --mode fork --from"));
        assert!(parse("pkgpod repo create own --format apt"));
    }
}
