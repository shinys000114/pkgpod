#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pin the local Linux build tools and bind them to both tested binaries offline."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

from candidate import ROOT, digest, git, require

PINS = ROOT / "tools/build-pins.toml"
WORKFLOW = ROOT / ".github/workflows/verify.yml"


def check_workflow(source, pins):
    """Validate the repository's block-style uses steps and their release comments."""
    versions = re.findall(r"^\s*RUST_TOOLCHAIN:\s*(\S+)", source, re.MULTILINE)
    require(versions and set(versions) == {pins["rust"]}, "unexpected workflow Rust version")
    require(re.fullmatch(r"\d+\.\d+\.\d+", pins["rust"]), "expected exact Rust release")
    actions = {}
    for step in re.findall(r"^\s*(?:-\s+)?uses:\s*(.+)$", source, re.MULTILINE):
        ref, _, label = step.partition("#")
        ref = ref.strip().strip("'\"")
        if ref.startswith("./"):
            continue
        name, _, oid = ref.partition("@")
        require(re.fullmatch(r"[0-9a-f]{40}", oid), f"expected full Action commit for {name}")
        require(label.strip(), f"missing version for {name}")
        entry = {"commit": oid, "version": label.strip()}
        require(pins["actions"].get(name) == entry, f"unexpected Action revision for {name}")
        actions[name] = entry
    require(actions == pins["actions"], "workflow and Action pins differ")
    return actions


def version(*args):
    return subprocess.check_output(args, text=True, env=dict(os.environ, LC_ALL="C"),
                                   timeout=20).strip()


def executable(command, *flags):
    path = shutil.which(command)
    require(path, f"build tool is unavailable: {command}")
    # Hash Rust's selected tool rather than the rustup shim.
    if command in ("rustc", "cargo") and shutil.which("rustup"):
        path = version("rustup", "which", command)
    return {"version": version(command, *flags).splitlines()[0], "sha256": digest(Path(path))}


def collect(target):
    pins = tomllib.loads(PINS.read_text())
    composites = [ROOT / "action.yml", *(ROOT / ".github/actions").glob("*/action.yml")]
    actions = check_workflow("\n".join(path.read_text() for path in [WORKFLOW, *composites]), pins)
    defaults = tomllib.loads((ROOT / "crates/app/Cargo.toml").read_text())["features"]["default"]
    rust = version("rustc", "-vV")
    host = next(line[6:] for line in rust.splitlines() if line.startswith("host: "))
    target = target or host
    tools = {tool: executable(tool, "--version") for tool in ("rustc", "cargo", "ld", "ar")}
    for tool in ("rustc", "cargo"):
        require(tools[tool]["version"].split()[1] == pins["rust"], f"unexpected {tool} release")
    tools["python"] = executable(sys.executable, "--version")
    for key, default in (("CC", "cc"), ("CXX", "c++")):
        command = os.getenv(key + "_" + target.replace("-", "_")) or os.getenv(key, default)
        tools[key] = executable(command, "--version")
    cmake = os.getenv("CMAKE", "cmake")
    if shutil.which(cmake):
        tools["cmake"] = executable(cmake, "--version")
    if target.endswith("-linux-musl") and shutil.which("dpkg-query"):
        installed = version("dpkg-query", "-W", "-f=${Package}=${Version}\\n",
                            "musl-tools", "musl-dev", "binutils", "dpkg")
        tools["packages"] = sorted(installed.splitlines())
    return {"format": 1, "commit": git("rev-parse", "HEAD").decode().strip(),
            "web_sha256": {p.relative_to(ROOT).as_posix(): digest(p)
                           for p in sorted((ROOT / "web/dist").rglob("*")) if p.is_file()},
            "cargo_lock_sha256": digest(ROOT / "Cargo.lock"), "target": target, "host": host,
            "workflow_sha256": digest(WORKFLOW), "pins_sha256": digest(PINS), "actions": actions,
            "composite_sha256": {str(p.relative_to(ROOT)): digest(p) for p in sorted(composites)},
            "tools": tools, "features": {"server": defaults, "cli": []}}


def compare(current, expected, same_build):
    fields = ("format", "host", "target", "actions", "tools", "pins_sha256")
    if same_build:
        fields += ("commit", "web_sha256", "cargo_lock_sha256", "workflow_sha256", "composite_sha256", "features")
    changed = [key for key in fields if expected.get(key) != current[key]]
    require(not changed, "build inputs changed: " + ", ".join(changed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--before", type=Path, help="save the input lock before building")
    mode.add_argument("--after", type=Path, help="recheck input lock and hash tested binaries")
    parser.add_argument("--target", help="Rust target, defaults to rustc host")
    parser.add_argument("--require", type=Path, help="also enforce a prior reviewed tool lock")
    parser.add_argument("--server-bin", type=Path)
    parser.add_argument("--client-bin", type=Path)
    args = parser.parse_args()
    current = collect(args.target)
    if args.require:
        compare(current, json.loads(args.require.read_bytes()), False)
    if args.before:
        require(not args.server_bin and not args.client_bin, "use --after for binary evidence")
        with args.before.open("x") as file:
            json.dump(current, file, indent=2, sort_keys=True)
            file.write("\n")
    else:
        require(args.server_bin and args.client_bin, "both tested binaries are required")
        compare(current, json.loads(args.after.read_bytes()), True)
        current["binary_sha256"] = {"server": digest(args.server_bin), "cli": digest(args.client_bin)}
        require(len(set(current["binary_sha256"].values())) == 2, "expected distinct binaries")
    print(json.dumps(current, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"build inputs: {error}")
