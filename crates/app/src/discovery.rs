// SPDX-License-Identifier: AGPL-3.0-only
//! Render a task index and shell suggestions from the installed command tree.
use crate::Options;
use clap::{Command, CommandFactory, FromArgMatches};
use std::{
    ffi::OsString,
    io::{self, Write},
};

const TASKS: &[(&str, &str, &str)] = &[
    (
        "First steps",
        "처음 시작",
        "guide login whoami status logout",
    ),
    (
        "Browse and publish",
        "탐색 및 게시",
        "repo package file distribution key search share",
    ),
    (
        "Upstreams and groups",
        "외부 저장소와 그룹",
        "source queue group project template",
    ),
    (
        "History and releases",
        "버전과 릴리스",
        "version branch label bundle channel gate plan trash expiry retention",
    ),
    (
        "Users and access",
        "사용자와 권한",
        "people user team directory service token auth",
    ),
    (
        "Server administration",
        "서버 관리",
        "profile doctor events settings startup operation alert webhook audit mcp completion",
    ),
    (
        "Local server",
        "서버 호스트 전용",
        "config init serve worker storage check cleanup backup verify-backup restore recovery inspect-apt verify-apt-proof import-signing-key webhook-preview",
    ),
];

fn index(cmd: &Command, ko: bool) -> String {
    let mut text = if ko {
        "pkgpod · 파일 및 패키지 저장소\n\n사용법  pkgpod [--server URL] [--json] [--lang ko|en] 명령 [옵션]\n\n  pkgpod guide                 작업별 시작 안내\n  pkgpod guide formats         지원 형식과 경로 예시\n  pkgpod repo create           대화형 저장소 만들기\n  pkgpod settings list         서버 설정 조회\n  pkgpod 명령 --help           세부 옵션\n".to_owned()
    } else {
        "pkgpod · Versioned files and package repositories\n\nUsage: pkgpod [--server URL] [--json] [--lang en|ko] <COMMAND> [OPTIONS]\n\n  pkgpod guide                 Choose a task\n  pkgpod guide formats         Formats and path examples\n  pkgpod repo create           Guided creation in a terminal\n  pkgpod settings list         Inspect server settings\n  pkgpod COMMAND --help        Command options\n".to_owned()
    };
    for (en, kr, names) in TASKS {
        let visible = names
            .split_whitespace()
            .filter(|n| cmd.find_subcommand(n).is_some_and(|c| !c.is_hide_set()))
            .collect::<Vec<_>>();
        if !visible.is_empty() {
            text += &format!("\n{}\n  {}\n", if ko { kr } else { en }, visible.join("  "));
        }
    }
    text.push_str(if ko {
        "\n환경 변수  PKGPOD_SERVER  PKGPOD_TOKEN  PKGPOD_LANG\n버전  --version    전체 명령 설명  pkgpod help\n"
    } else {
        "\nEnvironment: PKGPOD_SERVER  PKGPOD_TOKEN  PKGPOD_LANG\nVersion: --version    Full command descriptions: pkgpod help\n"
    });
    text
}

pub fn parse(args: Vec<OsString>) -> Options {
    let mut cmd = Options::command();
    // Only replace the short top-level help. Keep the generated reference
    // and validation for every subcommand and for 'pkgpod help'.
    let mut words = args.iter().skip(1);
    let mut ko = pkgpod_client::korean();
    let mut summary = args.len() == 1;
    while let Some(word) = words.next() {
        match word.to_str() {
            Some("--lang") => ko = words.next().is_some_and(|s| s == "ko"),
            Some("--server" | "--profile") => {
                words.next();
            }
            Some("--json") => (),
            Some("--lang=ko") => ko = true,
            Some("--lang=en") => ko = false,
            Some(v) if v.starts_with("--server=") => (),
            Some("--help" | "-h") => {
                summary = true;
                break;
            }
            _ => break,
        }
    }
    if summary {
        let text = index(&cmd, ko);
        cmd = cmd.override_help(text);
    }
    let mut matches = cmd.get_matches_from(args);
    Options::from_arg_matches_mut(&mut matches).unwrap_or_else(|e| e.exit())
}

fn names(cmd: &Command) -> String {
    cmd.get_subcommands()
        .filter(|c| !c.is_hide_set())
        .map(Command::get_name)
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn completion(shell: &str) -> io::Result<()> {
    let cmd = Options::command();
    let root = names(&cmd);
    let mut out = io::stdout().lock();
    let children = cmd
        .get_subcommands()
        .filter(|c| !c.is_hide_set() && !names(c).is_empty());
    match shell {
        "fish" => {
            writeln!(
                out,
                "complete -c pkgpod -f -n '__fish_use_subcommand' -a '{root}'"
            )?;
            for c in children {
                writeln!(
                    out,
                    "complete -c pkgpod -f -n '__fish_seen_subcommand_from {}' -a '{}'",
                    c.get_name(),
                    names(c)
                )?;
            }
        }
        "powershell" => {
            writeln!(
                out,
                "Register-ArgumentCompleter -Native -CommandName pkgpod -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $choices = '{root}'\n  if ($commandAst.CommandElements.Count -gt 1) {{\n    switch ($commandAst.CommandElements[1].Extent.Text) {{"
            )?;
            for c in children {
                writeln!(
                    out,
                    "      '{}' {{ $choices = '{}' }}",
                    c.get_name(),
                    names(c)
                )?;
            }
            writeln!(
                out,
                "    }}\n  }}\n  $choices.Split(' ') | Where-Object {{ $_.StartsWith($wordToComplete) }}\n}}"
            )?;
        }
        _ => {
            let zsh = shell == "zsh";
            let (word, pos) = if zsh {
                ("${words[2]}", "CURRENT == 2")
            } else {
                ("${COMP_WORDS[1]}", "COMP_CWORD == 1")
            };
            writeln!(
                out,
                "_pkgpod_commands() {{\n  local choices=''\n  if (( {pos} )); then choices='{root}'\n  else\n    case \"{word}\" in"
            )?;
            for c in children {
                writeln!(out, "      {}) choices='{}' ;;", c.get_name(), names(c))?;
            }
            writeln!(out, "    esac\n  fi")?;
            if zsh {
                writeln!(
                    out,
                    "  compadd -- ${{=choices}}\n}}\ncompdef _pkgpod_commands pkgpod"
                )?;
            } else {
                writeln!(
                    out,
                    "  COMPREPLY=( $(compgen -W \"$choices\" -- \"${{COMP_WORDS[COMP_CWORD]}}\") )\n}}\ncomplete -F _pkgpod_commands pkgpod"
                )?;
            }
        }
    }
    Ok(())
}

#[test]
fn all_commands_are_discoverable() {
    let cmd = Options::command();
    let text = index(&cmd, true);
    for child in cmd.get_subcommands() {
        assert_eq!(
            text.split_whitespace().any(|s| s == child.get_name()),
            !child.is_hide_set(),
            "{}",
            child.get_name()
        );
    }
}
