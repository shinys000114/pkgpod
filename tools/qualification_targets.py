# SPDX-License-Identifier: AGPL-3.0-only
"""Check independent measurements. Do not extrapolate from loopback Files runs."""
import re
from pathlib import Path
import time

from qualification_results import OUTCOMES, require, stats

MIB = 1 << 20
WARMUP = 600
WINDOW = 300
IDLE = "pkgpod-local-idle-v1"
PAIRED = "pkgpod-paired-target-v1"


def read_rss(process):
    require(process.poll() is None, "server exited before the end of the idle window")
    status = Path(f"/proc/{process.pid}/status").read_text()
    found = re.search(r"^VmRSS:\s+([0-9]+) kB$", status, re.MULTILINE)
    require(found, "expected Linux VmRSS")
    return int(found[1]) * 1024


def observe_idle(process):
    # Read the process only. A health probe would disturb the idle period.
    start = time.monotonic_ns()
    rows = []
    for second in range(WARMUP, WARMUP + WINDOW + 1):
        target = start + second * 10**9
        time.sleep(max(0, target - time.monotonic_ns()) / 1e9)
        rss = read_rss(process)
        rows.append({"elapsed_ns": time.monotonic_ns() - start, "rss_bytes": rss})
    return rows


def require_digest(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "expected SHA-256")


def identity(report, origins):
    require(report["origin"] in origins, "invalid result origin")
    require(re.fullmatch("[0-9a-f]{40}", report["commit"]), "invalid commit")
    require_digest(report["sha256"])
    require(isinstance(report["environment"], str) and report["environment"].strip(),
            "missing environment and build details")


def number(value, *, allow_zero=False):
    minimum = 0 if allow_zero else 1
    require(type(value) is int and minimum <= value < 2**63, "invalid sample value")
    return value


def result(report, verdict, **details):
    return {"format": report["format"], "origin": report["origin"], "verdict": verdict,
            "commit": report["commit"], "qualification": "unverified", **details}


def idle(report):
    require(report["format"] == IDLE and report["size"] == "S", "expected an S idle report")
    identity(report, ("local", "synthetic"))
    rows = report["samples"]
    require(len(rows) == WINDOW + 1, "idle window is incomplete")
    for second, row in enumerate(rows, start=WARMUP):
        delay = number(row["elapsed_ns"]) - second * 10**9
        require(0 <= delay <= 500_000_000, "missing or late RSS sample")
    high = max(number(row["rss_bytes"]) for row in rows)
    return result(report, "within_threshold" if high <= 128 * MIB else "investigate",
                  peak_bytes=high, limit_bytes=128 * MIB, samples=len(rows),
                  scope="Empty local dev server, Linux process RSS after 600 seconds at rest")


def stream(report):
    """A missing simple HTTPS measurement permits a raw rate but no ratio."""
    measurements = {}
    for name in ("pkgpod", "reference"):
        row = report.get(name)
        if name == "reference" and row is None:
            return result(report, "inconclusive", rates_Bps=measurements, ratio=None)
        require(row["transport"] == "https" and row["cache"] == "cold" and
                number(row["sessions"]) == 1, "expected a cold single HTTPS transfer")
        require_digest(row["body_sha256"])
        require_digest(row["conditions_sha256"])
        if name == "reference":
            for field in ("conditions_sha256", "bytes", "body_sha256"):
                require(row[field] == report["pkgpod"][field], "different transfer " + field)
        measurements[name] = number(row["bytes"]) * 10**9 / number(row["elapsed_ns"])
    size = report["pkgpod"]["bytes"]
    if size not in (1 << 30, 10 << 30):
        return result(report, "inconclusive", rates_Bps=measurements, ratio=None)
    ratio = report["reference"]["elapsed_ns"] / report["pkgpod"]["elapsed_ns"]
    return result(report, "within_threshold" if ratio >= 0.8 else "investigate",
                  rates_Bps=measurements, ratio=ratio, minimum=0.8)


def mixed(report):
    """Pair isolated and mixed installation attempts by input and planned time."""
    require(report["size"] == "M", "expected the M install profile")
    summaries = {}
    failed = False
    mismatch = False
    planned = None
    for mode, syncs in (("alone", 0), ("mixed", 1)):
        case = report[mode]
        require(number(case["scheduled_syncs"], allow_zero=True) == syncs, "incorrect sync count")
        rows = case["attempts"]
        require(len(rows) == 10, "expected ten installation processes per case")
        schedule = {}
        durations = []
        counts = dict.fromkeys(OUTCOMES, 0)
        for row in rows:
            slot = number(row["slot"], allow_zero=True)
            require(slot < 10 and slot not in schedule, "invalid or duplicate installer slot")
            require_digest(row["input_sha256"])
            schedule[slot] = (row["input_sha256"], number(row["planned_ns"], allow_zero=True))
            outcome = row["outcome"]
            require(outcome in OUTCOMES, "unknown installer outcome")
            counts[outcome] += 1
            elapsed = number(row["elapsed_ns"], allow_zero=outcome != "ok")
            if outcome == "ok":
                require(row["verified"] is True, "unverified installation")
                durations.append(elapsed)
            else:
                require(row["verified"] is False, "failed installation marked verified")
                mismatch |= outcome == "mismatch"
                failed = True
        require(planned is None or planned == schedule, "different install inputs or schedule")
        require(len({ns for _, ns in schedule.values()}) == 1, "expected a simultaneous planned start")
        planned = schedule
        summaries[mode] = {"completion": stats(durations), "counts": counts,
                           "success_rate": counts["ok"] / len(rows)}
    if failed:
        return result(report, "defect" if mismatch else "investigate", runs=summaries, increase=None)
    before, after = (summaries[k]["completion"]["p95_ms"] for k in ("alone", "mixed"))
    return result(report, "within_threshold" if after <= before * 1.3 else "investigate",
                  runs=summaries, increase=(after - before) / before, maximum=0.3)


LATENCY_TARGETS = {"repository_page": 200, "path_page": 200, "package_exact": 300,
                   "package_prefix": 300, "hot_download": 100}


def latency(report):
    """Score one authenticated M scenario at a time, after warmup."""
    name = report["case"]
    require(name in LATENCY_TARGETS and report["size"] == "M", "expected a known M scenario")
    require(report["conditions"] == {
        "transport": "wired-lan-https", "connections": "warm", "authenticated": True,
        "worker": "integrated", "database": "local-sqlite-wal-full", "cache": "hot",
        "sessions": 10, "outstanding_per_session": 1}, "different latency conditions")
    require_digest(report["input_sha256"])
    deadline = number(report["deadline_ms"]) * 1_000_000
    rows = report["attempts"]
    require(len(rows) >= 20 and len(rows) % 10 == 0, "expected balanced samples for ten sessions")
    counts = dict.fromkeys(OUTCOMES, 0)
    completed, first_bytes = [], []
    retries = 0
    on_time = 0
    expected_sequence = [1] * 10
    for row in rows:
        session = number(row["session"], allow_zero=True)
        require(session < 10 and number(row["sequence"]) == expected_sequence[session],
                "missing or duplicate session sample")
        expected_sequence[session] += 1
        outcome = row["outcome"]
        require(outcome in OUTCOMES, "unknown request outcome")
        counts[outcome] += 1
        retries += number(row["retries"], allow_zero=True)
        elapsed = number(row["elapsed_ns"], allow_zero=outcome != "ok")
        first = number(row["first_ns"], allow_zero=outcome != "ok")
        require(first <= elapsed, "first byte after completion")
        if outcome != "ok":
            require(row["verified"] is False, "failed request marked verified")
            continue
        require(row["verified"] is True, "unverified response")
        if name == "hot_download":
            require(number(row["bytes"]) == MIB, "expected 1 MiB")
        else:
            require(number(row["limit"]) == 50, "expected a first page of up to 50 results")
        completed.append(elapsed)
        first_bytes.append(first)
        on_time += elapsed <= deadline
    require(len(set(expected_sequence)) == 1, "unbalanced session counts")
    metric = stats(first_bytes if name == "hot_download" else completed)
    if counts["mismatch"]:
        verdict = "defect"
    elif on_time < len(rows) or metric["p95_ms"] > LATENCY_TARGETS[name]:
        verdict = "investigate"
    else:
        verdict = "within_threshold"
    return result(report, verdict, case=name, attempts=len(rows), counts=counts,
                  target_ms=LATENCY_TARGETS[name], success_rate=counts["ok"] / len(rows),
                  on_time_rate=on_time / len(rows), retries=retries,
                  completion=stats(completed), first_byte=stats(first_bytes))


def paired(report):
    require(report["format"] == PAIRED, "expected a paired target report")
    identity(report, ("imported", "synthetic"))
    if report["scenario"] == "latency":
        return latency(report)
    require(report["scenario"] in ("https", "mixed_install"), "unknown paired scenario")
    return stream(report) if report["scenario"] == "https" else mixed(report)
