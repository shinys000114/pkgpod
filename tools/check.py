#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run Files checks with separate output paths for both binary variants."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd):
    subprocess.run(cmd, check=True, cwd=ROOT)


def main():
    if any(arg.split(".")[0] not in ("Files", "Plans", "Identity") for arg in sys.argv[1:]):
        sys.exit("Expected a Files, Plans or Identity test selector")
    manifest = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
    )
    binary = Path(json.loads(manifest)["target_directory"]) / "debug/pkgpod"
    with tempfile.TemporaryDirectory(prefix="pkgpod-check-") as temp:
        client = Path(temp) / "pkgpod-client"
        run("cargo", "build", "--locked", "-p", "pkgpod", "--no-default-features")
        shutil.copy2(binary, client)
        run("cargo", "build", "--locked", "-p", "pkgpod")
        selectors = sys.argv[1:]
        for variant in (client, binary):
            if not selectors:
                for suite in ("file_tools", "trash"):
                    run(sys.executable, f"tests/{suite}.py", "--bin", binary, "--client-bin", variant)
            for suite, path in (("Files", "tests/files.py"), ("Plans", "tests/plans.py"),
                                ("Identity", "tests/identity.py")):
                selected = [arg for arg in selectors if arg.split(".")[0] == suite]
                if selectors and not selected:
                    continue
                run(sys.executable, path, "--bin", binary,
                    "--client-bin", variant, *selected)
        if lock := os.getenv("PKGPOD_BUILD_INPUTS"):
            run(sys.executable, "-B", "tools/build_inputs.py", "--after", lock,
                "--server-bin", binary, "--client-bin", client)


if __name__ == "__main__":
    main()
