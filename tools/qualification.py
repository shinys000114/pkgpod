#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline plans and judgments. Live mode owns disposable loopback servers only."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import qualification_targets as targets
from qualification_results import (AXES, CHUNK, PAYLOAD, PROFILES, SCENARIOS, descriptor, entry,
                                   fingerprint, judge, order, profile, require, revision_blob,
                                   scenario, small)

ROOT = "/api/v1"
HOST = "127.0.0.1"
MAX_BODY = 2 << 20


def port(line):
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})/?", line.strip())
    require(match and int(match[1]) <= 65535, "expected the child server's loopback address")
    return int(match[1])


def remaining(end):
    value = end - time.monotonic()
    if value <= 0:
        raise TimeoutError("local run budget exhausted")
    return value


@contextlib.contextmanager
def server(binary, end, *, with_process=False):
    with catalog(binary, end) as (child_port, process, _):
        yield (child_port, process) if with_process else child_port


@contextlib.contextmanager
def catalog(binary, end):
    """The caller may stop its child early for offline checks inside the temporary root."""
    with tempfile.TemporaryDirectory(prefix="pkgpod-local-") as root:
        with _serve(binary, end, Path(root)) as child:
            yield child


@contextlib.contextmanager
def _serve(binary, end, root):
    binary = binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "expected a local executable")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PKGPOD_")}
    process = subprocess.Popen([str(binary), "serve", "--dev", "--listen", HOST + ":0",
                                "--data-dir", str(root / "data")],
                               cwd=root, stdout=subprocess.PIPE, env=env, text=True)
    watchdog = threading.Timer(max(0, end - time.monotonic()), process.kill)
    watchdog.daemon = True
    watchdog.start()
    try:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
        try:
            child_port = port(ready.get(timeout=min(30, remaining(end))))
        except queue.Empty as exc:
            raise TimeoutError("local server startup failed") from exc
        require(process.poll() is None, "server exited at startup")
        yield child_port, process, root
    finally:
        watchdog.cancel()
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        process.stdout.close()


def connection(child_port, end):
    # http.client never follows redirects or consults proxy environment variables.
    return http.client.HTTPConnection(HOST, child_port, timeout=min(30, remaining(end)))


def setup_request(conn, end, method, path, data=None):
    remaining(end)
    binary = isinstance(data, bytes)
    body = data if binary or data is None else json.dumps(data).encode()
    content = "application/octet-stream" if binary else "application/json"
    conn.request(method, ROOT + path, body, {"Content-Type": content})
    response = conn.getresponse()
    require(response.status in (200, 201), f"setup returned HTTP {response.status}")
    raw = response.read(MAX_BODY + 1)
    require(len(raw) <= MAX_BODY, "oversized setup response")
    return json.loads(raw)


def smoke(binary):
    """One functional request against an empty catalog. No performance samples."""
    end = time.monotonic() + 30
    with server(binary, end) as child_port:
        with contextlib.closing(connection(child_port, end)) as conn:
            require(setup_request(conn, end, "GET", "/repos") == [], "expected an empty catalog")
    return {"smoke": "ok", "requests": 1, "performance_samples": 0}


def seed(conn, end, fixture):
    def upload(data):
        blob = setup_request(conn, end, "PUT", "/blobs", data)
        require(blob == descriptor(data), "staged blob does not match input")
        return blob

    base = upload(small(0))
    download = upload(PAYLOAD)
    for index, count in enumerate(fixture["paths_per_repo"]):
        repo = f"/repos/r{index:03d}"
        setup_request(conn, end, "POST", "/repos", {"name": repo.split("/")[-1]})

        def publish(version, entries):
            result = setup_request(conn, end, "POST", repo + "/publish",
                                   {"base": version, "request_id": f"seed-{index}-{version}",
                                    "put": entries, "delete": []})
            require(result["version"] == version + 1, "unexpected published version")

        for start in range(0, count, CHUNK):
            batch = [entry(i, base) for i in range(start, min(start + CHUNK, count))]
            if index == 0 and start == 0:
                batch[0] = {"path": "local.bin", **download}
            publish(start // CHUNK, batch)
        if index == 0:
            for update in range(1, fixture["history_updates"] + 1):
                blob = upload(revision_blob(fixture, update))
                publish(math.ceil(count / CHUNK) + update - 1, [entry(1, blob)])


def observe(conn, end, request, session, sequence, anchor=0, interval=0):
    path, expected = request
    row = {"session": session, "sequence": sequence, "first_ns": 0, "elapsed_ns": 0,
           "bytes": 0, "retries": 0, "outcome": "unsent", "verified": False}
    if interval and sequence:
        row["planned_ns"] = (sequence - 1) * interval
        due = anchor + row["planned_ns"]
        delay = due - time.monotonic_ns()
        if delay > 0:
            time.sleep(min(delay / 1e9, remaining(end)))
        row["lag_ns"] = max(0, time.monotonic_ns() - due)
        # Drop a missed slot instead of sending a burst of catch-up requests.
        if row["lag_ns"] >= interval:
            return row
    if time.monotonic() >= end:
        return row
    start = time.perf_counter_ns()
    try:
        conn.request("GET", ROOT + path)
        response = conn.getresponse()
        first = response.read(1)
        row["first_ns"] = time.perf_counter_ns() - start if first else 0
        raw = first + response.read(MAX_BODY)
        row["elapsed_ns"] = time.perf_counter_ns() - start
        row["bytes"] = len(raw)
        if response.status in (429, 503):
            row["outcome"] = "rejected"
        elif response.status != 200:
            row["outcome"] = "mismatch" if response.status == 404 else "error"
        elif len(raw) > MAX_BODY:
            row["outcome"] = "mismatch"
        else:
            value = raw if isinstance(expected, bytes) else json.loads(raw)
            row["sha256"] = fingerprint(value)
            if value == expected:
                row.update(outcome="ok", verified=True)
            else:
                row["outcome"] = "mismatch"
    except (OSError, http.client.HTTPException, ValueError) as exc:
        row["elapsed_ns"] = time.perf_counter_ns() - start
        row["outcome"] = ("timeout" if isinstance(exc, TimeoutError)
                          else "mismatch" if isinstance(exc, ValueError) else "error")
    if row["outcome"] != "ok":
        conn.close()
    return row


def run_once(binary, cfg, end):
    sessions = cfg["sessions"]
    with server(binary, end) as child_port, contextlib.ExitStack() as stack:
        with contextlib.closing(connection(child_port, end)) as setup:
            seed(setup, end, cfg["fixture"])
        pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=sessions))
        groups = {}
        for name in SCENARIOS:
            request = scenario(cfg["fixture"], name)
            rows = []
            with contextlib.ExitStack() as clients:
                conns = [clients.enter_context(contextlib.closing(connection(child_port, end)))
                         for _ in range(sessions)]
                anchor = 0
                interval = cfg["interval_ms"] * 1_000_000
                for sequence in range(1 + cfg["samples"] // sessions):
                    if sequence == 1 and interval:
                        anchor = time.monotonic_ns()
                    batch = [pool.submit(observe, conn, end, request, i, sequence, anchor, interval)
                             for i, conn in enumerate(conns)]
                    rows.extend(item.result() for item in batch)
                    remaining(end)
            groups[name] = rows
        return groups


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def save(report, output):
    with output.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, allow_nan=False)
        handle.write("\n")


def run_idle(args):
    require(sys.platform == "linux" and Path("/proc/self/status").is_file(),
            "idle sampling needs Linux procfs")
    require(not args.output.exists(), "output already exists")
    binary = args.bin.resolve(strict=True)
    report = {"format": targets.IDLE, "origin": "local", "size": "S",
              "environment": args.environment, "commit": args.commit, "sha256": file_hash(binary)}
    targets.identity(report, ("local",))
    end = time.monotonic() + targets.WARMUP + targets.WINDOW + 45
    with server(binary, end, with_process=True) as (_, process):
        report["samples"] = targets.observe_idle(process)
    require(file_hash(binary) == report["sha256"], "binary changed during measurement")
    result = targets.idle(report)
    save(report, args.output)
    return result


def evaluate(report):
    if report["format"] == targets.IDLE:
        return targets.idle(report)
    if report["format"] == targets.PAIRED:
        return targets.paired(report)
    return judge(report)


def fixture_plan(args):
    overrides = {key: getattr(args, key) for key in AXES if getattr(args, key) is not None}
    return profile(args.size, args.layout, args.history, overrides)


def run(args):
    require(args.samples % args.sessions == 0, "samples must divide evenly among sessions")
    for key in ("cores", "memory_mib"):
        require(int(getattr(args, key)) > 0, "expected positive allocation for " + key)
    for role in order(0):
        executable = getattr(args, role)
        require(executable.is_file() and os.access(executable, os.X_OK), "expected local executables")
    require(not args.output.exists(), "output already exists")
    end = time.monotonic() + args.budget_seconds
    fixture = fixture_plan(args)
    require(shutil.disk_usage(tempfile.gettempdir()).free >= 512 * (1 << 20) + fixture["paths"] * 4096,
            "insufficient free temporary space for this profile")
    env = {"os": platform.platform(), "arch": platform.machine(), "client": "python " + platform.python_version(),
           "cache": "one warmup per session; OS and application caches not separated",
           "transport": "loopback HTTP/1.1 dev, integrated worker, local SQLite",
           **{key: getattr(args, key) for key in ("cpu", "cores", "memory_mib", "storage",
                                                 "filesystem", "runtime", "build_flags")}}
    cfg = {"fixture": fixture, "pairs": args.pairs, "samples": args.samples, "sessions": args.sessions,
           "deadline_ms": args.deadline_ms, "interval_ms": args.interval_ms, "environment": env}
    builds = {}
    for role in order(0):
        commit = getattr(args, role + "_commit")
        require(re.fullmatch(r"[0-9a-f]{40}", commit), "expected a full Git commit ID")
        builds[role] = {"commit": commit, "sha256": file_hash(getattr(args, role))}
    require(builds["baseline"]["sha256"] != builds["candidate"]["sha256"], "expected distinct binaries")
    report = {"format": "pkgpod-local-files-v1", "origin": "local", "builds": builds,
              "config": cfg, "runs": []}
    for pair in range(cfg["pairs"]):
        for role in order(pair):
            remaining(end)
            binary = getattr(args, role)
            require(file_hash(binary) == builds[role]["sha256"], "binary changed during comparison")
            groups = run_once(binary, cfg, end)
            report["runs"].append({"pair": pair, "role": role, "sha256": builds[role]["sha256"],
                                   "scenarios": groups})
    result = judge(report)
    save(report, args.output)
    return result


def bounded(low, high):
    def parse(text):
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"expected {low} to {high}")
        return value
    return parse


def parser():
    app = argparse.ArgumentParser(description=__doc__)
    modes = app.add_subparsers(dest="mode", required=True)
    modes.add_parser("smoke", help="one empty-list request").add_argument("--bin", required=True, type=Path)
    modes.add_parser("judge", help="recompute decisions from raw observations").add_argument("input", type=Path)
    idle = modes.add_parser("idle", help="sample an empty local Linux server after 10 minutes idle")
    idle.add_argument("--run-local", action="store_true", required=True)
    idle.add_argument("--bin", required=True, type=Path)
    idle.add_argument("--commit", required=True)
    idle.add_argument("--environment", required=True, help="hardware, OS, storage and build options")
    idle.add_argument("--output", required=True, type=Path)
    plan = modes.add_parser("plan", help="print a fixture without running a server")
    live = modes.add_parser("run", help="paired local measurements with disposable catalogs")
    for sub in (plan, live):
        sub.add_argument("--size", required=True, choices=PROFILES)
        sub.add_argument("--layout", choices=("even", "hot"), default="even")
        sub.add_argument("--history", choices=("reuse", "growth"), default="reuse")
        for key, bounds in AXES.items():
            sub.add_argument("--" + key, type=bounded(*bounds), help=(
                "planned install processes only" if key == "installers" else "override profile " + key))
    live.add_argument("--run-local", action="store_true", required=True)
    for role in order(0):
        live.add_argument("--" + role, type=Path, required=True)
        live.add_argument("--" + role + "-commit", required=True)
    for key in ("cpu", "cores", "memory-mib", "storage", "filesystem", "runtime", "build-flags"):
        live.add_argument("--" + key, required=True)
    live.add_argument("--pairs", type=int, choices=(2, 4, 6), default=4)
    live.add_argument("--samples", type=bounded(20, 100), default=20)
    live.add_argument("--sessions", type=bounded(1, 10), default=1)
    live.add_argument("--interval-ms", type=bounded(0, 60_000), default=0,
                      help="fixed spacing per session, 0 waits for each batch to finish")
    live.add_argument("--deadline-ms", type=bounded(1, 60_000), default=5000)
    live.add_argument("--budget-seconds", type=bounded(1, 3600), required=True)
    live.add_argument("--output", type=Path, required=True)
    return app


def main():
    app = parser()
    args = app.parse_args()
    try:
        if args.mode == "plan":
            result = fixture_plan(args)
        elif args.mode == "judge":
            require(args.input.stat().st_size <= 16 << 20, "expected a report up to 16 MiB")
            result = evaluate(json.loads(args.input.read_bytes()))
        elif args.mode == "idle":
            result = run_idle(args)
        elif args.mode == "smoke":
            result = smoke(args.bin)
        else:
            result = run(args)
        print(json.dumps(result, indent=2, allow_nan=False))
        return {"defect": 4, "investigate": 3, "inconclusive": 5}.get(result.get("verdict"), 0)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, http.client.HTTPException) as exc:
        app.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
