#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the numbered regression catalog against disposable local fixtures."""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "tests/regressions.md"
COUNTS = {1: 4, 2: 6, 3: 6, 4: 4, 5: 3, 6: 6, 7: 5, 8: 5, 9: 9, 10: 4, 12: 7}
BLOCKERS = set("01-1 01-2 02-1 08-1 08-2 09-1 09-2 09-3 10-1 12-1".split())
SPECIAL = {"browser": "Console OK:", "openapi": "All documented operations returned the expected responses"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def catalog(text):
    cases = {}
    for line in text.splitlines():
        if not re.match(r"^\|\s*\d", line):
            continue
        item, level, result, names, pending = (s.strip() for s in line.strip("|").split("|"))
        checks = names.split()
        if (item in cases or not checks or not result or level not in ("blocker", "recommended", "minor")
                or any(not re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)?", name) for name in checks)):
            raise ValueError(f"Invalid or repeated case {item}")
        cases[item] = dict(level=level, expected=result, checks=checks, pending=pending)
    expected = {f"{group:02}-{i}" for group, count in COUNTS.items() for i in range(1, count+1)}
    if set(cases) != expected:
        raise ValueError(f"Wrong case identifiers: {sorted(set(cases) ^ expected)}")
    if {item for item in cases if cases[item]["level"] == "blocker"} != BLOCKERS:
        raise ValueError("Wrong release blockers")
    return cases


def suites(cases):
    selected = {}
    for case in cases.values():
        for check in case["checks"]:
            suite, _, method = check.partition(".")
            selected.setdefault(suite, set()).add(method)
    return selected


def validate(cases):
    for suite, methods in suites(cases).items():
        if suite == "rust":
            if "" in methods:
                raise ValueError("Rust cases must name their test")
            continue
        script = ROOT / ("web/tests/smoke.py" if suite == "browser" else f"tests/{suite}.py")
        tree = ast.parse(script.read_text(), filename=str(script))
        defined = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
        # TLS variants can bind an existing test method to a second name.
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in defined:
                defined.update(target.id for target in node.targets if isinstance(target, ast.Name))
        missing = methods - defined - {""}
        if missing:
            raise ValueError(f"{suite} lacks {sorted(missing)}")


def command(suite, methods, args):
    if suite == "rust":
        return ["cargo", "test", "--workspace", "--locked"]
    base = [sys.executable, "-B", f"tests/{suite}.py"]
    if suite in ("build_inputs", "layers"):
        return base
    if suite == "supply":
        return base + ["--target", args.target]
    if suite == "candidate":
        return base + ["--server-bin", args.bin, "--client-bin", args.client_bin, "--target", args.target]
    if suite == "browser":
        return [sys.executable, "-B", "web/tests/smoke.py", "--bin", args.bin, "--signing"]
    base.extend(["--bin", args.bin])
    if suite == "volumes" and args.physical_volume:
        base.extend(["--physical-volume", args.physical_volume])
    if suite == "file_tools" and args.client_bin:
        base.extend(["--client-bin", args.client_bin])
    if suite.startswith("registry_") and "" not in methods:
        base.extend(sorted(methods))
    return base


def observed(suite, output):
    if suite == "rust":
        return set(re.findall(r"^test (?:\w+::)*(\w+) \.\.\. ok$", output, re.M))
    if suite == "browser" and not re.search(r"^06-1 dialog callers verified: ([1-9]\d*) of \1$", output, re.M):
        return set()
    if suite in SPECIAL:
        return {""} if SPECIAL[suite] in output else set()
    if not re.search(r"^Ran [1-9]\d* tests? in ", output, re.M) or not re.search(r"^OK$", output, re.M):
        return set()
    return {""} | set(re.findall(r"^(test_\w+) \(", output, re.M))


def execute(suite, methods, args):
    if suite == "registry_dart" and not shutil.which("dart"):
        return dict(status="not_run", reason="Dart SDK required for pub get")
    cmd = command(suite, methods, args)
    if None in cmd:
        return dict(status="not_run", reason="Missing --client-bin or --target")
    cmd = list(map(str, cmd))
    log = args.output / f"{suite}.log"
    try:
        with log.open("xb") as stream:
            result = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
    except OSError as exc:
        return dict(status="not_run", reason=str(exc), command=cmd)
    found = observed(suite, log.read_text(errors="replace"))
    return dict(status="failed" if result.returncode else "ran", code=result.returncode,
                command=cmd, log=log.name, sha256=digest(log), observed=sorted(found & methods))


def judge(case, runs):
    missing = []
    failed = []
    for name in case["checks"]:
        suite, _, method = name.partition(".")
        info = runs.get(suite, {})
        if info.get("status") == "failed":
            failed.append(name)
        elif method not in info.get("observed", []):
            missing.append(name)
    status = "test_failed" if failed else "unverified" if missing else "partial" if case["pending"] else "passed"
    return dict(case, status=status, failed_suites=failed, missing=missing)


MAINTENANCE = {"09-8": "backup", "09-9": "cleanup"}


def load_evidence(case, scenario, run):
    # The underlying checks remain mandatory. Only a successful opted-in
    # run with a new measurements file can satisfy the pending column.
    evidence = f"maintenance_{scenario}"
    pending = case["pending"]
    if run.get("status") == "ran" and run.get("measurements_sha256"):
        pending = ""
    return dict(case, checks=[*case["checks"], evidence], pending=pending)


def measure(args, before, scenario):
    output = args.output / f"{scenario}.json"
    log = args.output / f"maintenance_{scenario}.log"
    cmd = [sys.executable, "-B", "tools/maintenance_load.py", scenario, "--run-local",
           "--environment", args.maintenance_load, "--commit", before["commit"],
           "--bin", str(args.bin), "--output", str(output.resolve()),
           "--writers", "8", "--seconds", "16"]
    with log.open("xb") as stream:
        status = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT).returncode
    run = dict(status="failed", code=status, command=cmd, log=log.name, sha256=digest(log))
    if not status and output.is_file():
        data = json.loads(output.read_text())
        if (data["identity"]["sha256"] == before["server"]
                and data["identity"]["commit"] == before["commit"]
                and data["config"]["scenario"] == scenario):
            run.update(status="ran", observed=[""], measurements=output.name,
                       measurements_sha256=digest(output))
    return run


def snapshot(args):
    def git(*argv):
        return subprocess.check_output(["git", *argv], cwd=ROOT, text=True).strip()
    return dict(commit=git("rev-parse", "HEAD"), tracked_changes=bool(git("status", "--porcelain", "-uno")),
                catalog=digest(CATALOG), server=digest(args.bin),
                client=digest(args.client_bin) if args.client_bin else None, target=args.target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="check the catalog without launching any tests")
    parser.add_argument("--case", action="append", default=[], dest="selected", help="repeatable, e.g. 08-1")
    parser.add_argument("--bin", type=Path)
    parser.add_argument("--client-bin", type=Path)
    parser.add_argument("--target", help="Rust target triple for archive and notice checks")
    parser.add_argument("--output", type=Path, help="new directory for local logs and report.json")
    parser.add_argument("--strict", action="store_true", help="also fail on outstanding manual checks")
    parser.add_argument("--physical-volume", type=Path, help="09-3 interactive test on a dedicated USB mount")
    parser.add_argument("--linux-notices", type=Path,
                        help="10-1 paired reports from the trusted native jobs for this commit")
    parser.add_argument("--maintenance-load", metavar="ENVIRONMENT",
                        help="opt in to Linux loopback load for 09-8/09-9 and describe the host and build")
    args = parser.parse_args()
    cases = catalog(CATALOG.read_text())
    validate(cases)
    if set(args.selected) - cases.keys():
        parser.error("Unknown case identifier")
    if args.selected:
        cases = {k: v for k, v in cases.items() if k in args.selected}
    if args.list:
        for key, row in cases.items():
            print(key, row["level"], row["expected"], *row["checks"])
        return 0
    if not args.bin or not args.output:
        parser.error("--bin and --output are required to run")
    args.bin = args.bin.resolve(strict=True)
    if args.client_bin:
        args.client_bin = args.client_bin.resolve(strict=True)
    if args.physical_volume:
        if "09-3" not in cases or not sys.stdin.isatty():
            parser.error("--physical-volume requires case 09-3 and a local terminal")
        args.physical_volume = args.physical_volume.resolve(strict=True)
        case = cases["09-3"]
        cases["09-3"] = dict(case, checks=[*case["checks"], "volumes.test_physical_volume"], pending="")
    before = snapshot(args)
    if before["tracked_changes"]:
        parser.error("Commit tracked source changes before recording results")
    runs = {}
    if args.linux_notices:
        if "10-1" not in cases:
            parser.error("--linux-notices requires case 10-1")
        import linux_notices
        try:
            content = args.linux_notices.read_bytes()
            evidence = json.loads(content)
            linux_notices.compare(evidence, before["commit"], digest(ROOT / "Cargo.lock"))
            for native in evidence.values():
                if before["target"] == native["target"]:
                    for key, field in (("server", "server"), ("cli", "client")):
                        if before[field] != native["products"][key]["binary"]:
                            parser.error("native binaries differ from 10-1 evidence")
        except (OSError, KeyError, TypeError, ValueError) as error:
            parser.error(f"invalid Linux notices: {error}")
        runs["linux_notices"] = dict(status="ran", observed=[""], reports=evidence,
                                     sha256=hashlib.sha256(content).hexdigest())
    args.output.mkdir(mode=0o700, parents=True)
    for suite, methods in suites(cases).items():
        print(f"Running {suite}", flush=True)
        runs[suite] = execute(suite, methods, args)
    if args.linux_notices:
        case = cases["10-1"]
        cases["10-1"] = dict(case, checks=[*case["checks"], "linux_notices"], pending="")
    if args.maintenance_load:
        for key, scenario in MAINTENANCE.items():
            if key in cases:
                print(f"Measuring {scenario}", flush=True)
                run = measure(args, before, scenario)
                runs[f"maintenance_{scenario}"] = run
                cases[key] = load_evidence(cases[key], scenario, run)
    if before != snapshot(args):
        parser.error("Revision, catalog or binaries changed while testing")
    rows = {key: judge(case, runs) for key, case in cases.items()}
    report = dict(version=1, **before, finished=datetime.now(timezone.utc).isoformat(), runs=runs, cases=rows)
    (args.output / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    for key, row in rows.items():
        print(key, row["level"], row["status"], row["expected"], row["pending"])
    if any(row["status"] in ("test_failed", "unverified") for row in rows.values()):
        return 1
    return int(args.strict and any(row["pending"] for row in rows.values()))


if __name__ == "__main__":
    raise SystemExit(main())
