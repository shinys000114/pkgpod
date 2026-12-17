// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    env,
    path::Path,
    process::{Command, ExitCode},
};

fn run(dir: &Path, tool: &str, args: &[&str]) -> Result<(), String> {
    let result = Command::new(tool)
        .args(args)
        .current_dir(dir)
        .status()
        .map_err(|e| format!("{tool}: {e}"))?;
    if result.success() {
        Ok(())
    } else {
        Err(format!("{tool} {args:?} failed ({result})"))
    }
}

fn task() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let web = |args: &[&str]| run(&root.join("web"), "pnpm", args);
    let cargo = |args: &[&str]| run(root, "cargo", args);
    let args = env::args().skip(1).collect::<Vec<_>>();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        ["web-dev"] => return web(&["run", "dev"]),
        ["web-install"] => return web(&["install", "--frozen-lockfile", "--ignore-scripts"]),
        ["web-build"] | ["build"] | ["build", "--release"] | ["test"] => (),
        _ => {
            return Err(
                "usage: cargo xtask web-install | web-dev | web-build | build [--release] | test"
                    .into(),
            );
        }
    }
    if args == ["test"] {
        web(&["run", "check"])?;
        web(&["run", "test"])?;
    }
    web(&["run", "build"])?;
    match args.as_slice() {
        ["build", "--release"] => cargo(&["build", "--locked", "--release", "-p", "pkgpod"]),
        ["build"] => cargo(&["build", "--locked", "-p", "pkgpod"]),
        ["test"] => cargo(&["test", "--locked", "--workspace"]),
        _ => Ok(()),
    }
}

fn main() -> ExitCode {
    match task() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
