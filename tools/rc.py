#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare or verify a local Linux rehearsal candidate. Never publish or approve a release."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import candidate
from candidate import digest, require
import linux_notices
import regressions as reg


def check_file(folder, filename, expected):
    path = folder / filename
    require(not path.is_symlink() and path.is_file() and digest(path) == expected,
            f"missing or changed evidence: {filename}")
    return path


def check_results(folder, report, cases):
    """Recompute the decisions using test output, including optional physical evidence."""
    runs = report["runs"]
    require(report["version"] == 1 and set(report["cases"]) == set(cases), "need the complete catalog")
    evidence = {}
    for suite, methods in reg.suites(cases).items():
        run = runs[suite]
        require(run["status"] == "ran" and run["code"] == 0, f"unsuccessful suite: {suite}")
        log = check_file(folder, suite + ".log", run["sha256"])
        found = reg.observed(suite, log.read_text(errors="replace"))
        if suite == "volumes" and "test_physical_volume" in found:
            methods.add("test_physical_volume")
            cases["09-3"] = dict(cases["09-3"], pending="",
                                 checks=[*cases["09-3"]["checks"], "volumes.test_physical_volume"])
        require(methods <= found and set(run["observed"]) == methods, f"missing result: {suite}")
        evidence[suite] = dict(status="ran", observed=found)

    for key, scenario in reg.MAINTENANCE.items():
        suite = "maintenance_" + scenario
        run = runs[suite]
        require(run["status"] == "ran" and run["code"] == 0, f"failed load check: {scenario}")
        check_file(folder, suite + ".log", run["sha256"])
        path = check_file(folder, scenario + ".json", run["measurements_sha256"])
        data = json.loads(path.read_bytes())
        require(data["identity"]["commit"] == report["commit"]
                and data["identity"]["sha256"] == report["server"]
                and data["config"]["scenario"] == scenario, f"wrong load evidence: {scenario}")
        cases[key] = reg.load_evidence(cases[key], scenario, run)
        evidence[suite] = run

    cases["10-1"] = dict(cases["10-1"], pending="", checks=[*cases["10-1"]["checks"], "linux_notices"])
    evidence["linux_notices"] = runs["linux_notices"]
    require(set(evidence) == set(runs), "unexpected test suite")
    pending = []
    for key, case in cases.items():
        row = reg.judge(case, evidence)
        require(row == report["cases"][key], f"result differs from logs: {key}")
        if key == "09-3" and row["status"] == "partial":
            pending.append(key)
        else:
            require(row["status"] == "passed", f"incomplete result: {key}")
    return pending


def check_native(report, content):
    saved = report["runs"]["linux_notices"]
    pair = json.loads(content)
    require(saved["status"] == "ran" and sha256(content).hexdigest() == saved["sha256"]
            and pair == saved["reports"], "different Linux job output")
    linux_notices.compare(pair, report["commit"], digest(reg.ROOT / "Cargo.lock"))
    for native in pair.values():
        for variant, field in (("server", "server"), ("cli", "client")):
            product = native["products"][variant]
            require(not product["holds"], f"pending Linux notice review: {variant}")
            if report["target"] == native["target"]:
                require(report[field] == product["binary"], "wrong native binary")
    return pair


def prepare(args):
    before = reg.snapshot(args)
    require(not before["tracked_changes"], "commit tracked changes first")
    raw = (args.results / "report.json").read_bytes()
    report = json.loads(raw)
    require(all(report[k] == v for k, v in before.items()), "different source, target or binaries")
    pair = check_native(report, args.linux_notices.read_bytes())
    pending = check_results(args.results, report, reg.catalog(reg.CATALOG.read_text()))
    if args.verify:
        require(not args.output.is_symlink() and {p.name for p in args.output.iterdir()} == {"dist", "RC.json"},
                "unexpected candidate directory")
    else:
        args.output.mkdir(mode=0o700, parents=True)
    dist = args.output / "dist"
    candidate.package(SimpleNamespace(output=dist, verify=args.verify, target=args.target,
                                      commit=before["commit"], server_bin=args.bin, client_bin=args.client_bin))
    files = {p.name: digest(p) for p in dist.iterdir()}
    for variant, field in (("server", "server"), ("cli", "client")):
        stem = f"pkgpod-{before['commit'][:12]}-{variant}-{args.target}"
        with tarfile.open(dist / (stem + ".tar.gz")) as archive:
            review = json.load(archive.extractfile(stem + "/REVIEW.json"))
            require(review["binary_sha256"] == before[field] and review["commit"] == before["commit"]
                    and not review["review"]["AGPL-3.0-only"]["known_holds"], f"check local {variant} notices")
    require(before == reg.snapshot(args), "inputs changed during packaging")
    manifest = dict(version=1, purpose="local-rehearsal", release_approved=False,
                    commit=before["commit"], target=args.target, cargo_lock_sha256=digest(reg.ROOT / "Cargo.lock"),
                    binaries={"server": before["server"], "cli": before["client"]}, artifacts=files,
                    report_sha256=sha256(raw).hexdigest(), catalog_sha256=before["catalog"],
                    passed=len(report["cases"]) - len(pending), deferred_to_cutover=pending,
                    linux_notices_sha256=report["runs"]["linux_notices"]["sha256"], native_linux=pair)
    data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    if args.verify:
        check_file(args.output, "RC.json", sha256(data).hexdigest())
    else:
        with (args.output / "RC.json").open("xb") as stream:
            stream.write(data)
    print("Local rehearsal only. Passed", manifest["passed"], "Deferred to cutover", pending)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("bin", "client-bin", "linux-notices", "results", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--verify", action="store_true", help="reproduce an existing candidate from the inputs")
    try:
        prepare(parser.parse_args())
    except (KeyError, TypeError, ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        sys.exit(f"rc: {exc}")
