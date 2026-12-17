# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic local Files profiles and offline regression decisions."""
import hashlib
import json
import math
import re
import statistics

# The last column counts planned installation processes. It is deliberately
# independent of HTTP sessions and no package manager is launched here.
PROFILES = {
    "S": (10, 10_000, 10, 2),
    "M": (100, 100_000, 100, 10),
    "L": (500, 1_000_000, 1_000, 30),
}
AXES = {"repositories": (1, 500), "paths": (51, 1_000_000),
        "versions": (1, 1000), "installers": (1, 30)}
CHUNK = 1_000
PAYLOAD = bytes(range(256)) * 4096
SCENARIOS = ("repositories", "path_exact", "path_prefix", "download")
OUTCOMES = ("ok", "error", "timeout", "rejected", "mismatch", "unsent")
ROLES = ("baseline", "candidate")
ENVIRONMENT = ("os", "arch", "cpu", "cores", "memory_mib", "storage", "runtime",
               "filesystem", "build_flags", "client", "cache", "transport")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def profile(size, layout, history, overrides=None):
    require(size in PROFILES and layout in ("even", "hot") and history in ("reuse", "growth"),
            "unknown fixture")
    values = dict(zip(AXES, PROFILES[size], strict=True))
    if overrides is not None:
        require(isinstance(overrides, dict) and overrides.keys() <= AXES.keys(), "unknown profile axis")
        for key, value in overrides.items():
            low, high = AXES[key]
            require(type(value) is int and low <= value <= high, "invalid " + key)
            values[key] = value
    repos, paths, versions, installers = values.values()
    first = paths // (2 if layout == "hot" and repos > 1 else repos)
    require(first >= 51 and paths - first >= repos - 1, "need 51 paths in r000 and at least one in every other repository")
    count, remainder = divmod(paths - first, max(1, repos - 1))
    distribution = [first] + [count + int(i < remainder) for i in range(repos - 1)]
    updates = versions - math.ceil(first / CHUNK)
    require(updates >= 0, "not enough representative versions to publish the requested paths")
    small = updates + 1 if history == "growth" else min(updates + 1, 2)
    return {
        **({"overrides": overrides.copy()} if overrides else {}),
        "size": size, "layout": layout, "history": history, "repositories": repos,
        "paths": paths, "paths_per_repo": distribution, "representative_versions": versions,
        "heads": [versions] + [math.ceil(n / CHUNK) for n in distribution[1:]],
        "history_updates": updates, "entry_changes": paths + updates, "unique_blobs": small + 1,
        "unique_bytes": small * 32 + len(PAYLOAD), "package_versions": 0,
        "planned_installers": installers, "actual_installers": 0,
    }


def small(index):
    return hashlib.sha256(f"fixture-{index}".encode()).digest()


def descriptor(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def entry(index, blob):
    return {"path": f"pkg-{index:07d}.dat", **blob}


def revision_blob(fixture, update):
    return small(update if fixture["history"] == "growth" else update % 2)


def scenario(fixture, name):
    version = fixture["representative_versions"]
    if name == "repositories":
        expected = [{"name": f"r{i:03d}", "head": head, "group": False}
                    for i, head in enumerate(fixture["heads"])]
        return "/repos", expected
    if name == "download":
        return f"/repos/r000/download?version={version}&path=local.bin", PAYLOAD
    exact = name == "path_exact"
    term = "pkg-0000002.dat" if exact else "pkg-"
    changed = descriptor(revision_blob(fixture, fixture["history_updates"]))
    ordinary = descriptor(small(0))
    expected = [{"repo": "r000", "version": version,
                 "file": entry(i, changed if i == 1 else ordinary)}
                for i in ([2] if exact else range(1, 51))]
    return f"/search?q={term}&repo=r000&version={version}&limit=50", expected


def fingerprint(value):
    raw = value if isinstance(value, bytes) else json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def order(round_number):
    return ROLES if round_number % 2 == 0 else ROLES[::-1]


def validate(report):
    """Validate raw observations only. Never accept precomputed percentiles."""
    require(report["format"] == "pkgpod-local-files-v1", "unknown result format")
    require(report["origin"] in ("synthetic", "local"), "unknown result origin")
    cfg = report["config"]
    fixture = cfg["fixture"]
    require(fixture == profile(fixture["size"], fixture["layout"], fixture["history"], fixture.get("overrides")),
            "fixture does not match the selected profile")
    for field, allowed in (("pairs", (2, 4, 6)), ("samples", range(20, 101)),
                           ("sessions", range(1, 11)), ("deadline_ms", range(1, 60_001))):
        require(type(cfg[field]) is int and cfg[field] in allowed, "invalid " + field)
    cadence = cfg.get("interval_ms", 0)
    require(type(cadence) is int and 0 <= cadence <= 60_000, "invalid interval")
    require(cfg["samples"] % cfg["sessions"] == 0, "unequal requests per session")
    for field in ENVIRONMENT:
        require(isinstance(cfg["environment"][field], str) and cfg["environment"][field].strip(),
                "missing environment field " + field)
    for role in ROLES:
        build = report["builds"][role]
        require(re.fullmatch(r"[0-9a-f]{40}", build["commit"])
                and re.fullmatch(r"[0-9a-f]{64}", build["sha256"]), "invalid build identity")
    require(report["builds"]["baseline"]["sha256"] != report["builds"]["candidate"]["sha256"],
            "expected two distinct executables")
    require(len(report["runs"]) == 2 * cfg["pairs"], "missing run")
    expected = {name: fingerprint(scenario(fixture, name)[1]) for name in SCENARIOS}
    for index, run in enumerate(report["runs"]):
        pair, pos = divmod(index, 2)
        role = order(pair)[pos]
        require(run["pair"] == pair and run["role"] == role, "wrong pair or run order")
        require(run["sha256"] == report["builds"][role]["sha256"], "run binary differs")
        require(set(run["scenarios"]) == set(SCENARIOS), "missing or unexpected scenario")
        for name, observations in run["scenarios"].items():
            # A single verified warmup per session is not part of the sample.
            require(len(observations) == cfg["samples"] + cfg["sessions"], "incomplete observations")
            for i, row in enumerate(observations):
                require(row["session"] == i % cfg["sessions"] and row["sequence"] == i // cfg["sessions"],
                        "out-of-order or duplicated observation")
                require(row["outcome"] in OUTCOMES, "unknown outcome")
                if cadence and row["sequence"]:
                    spacing = cadence * 1_000_000
                    require(row["planned_ns"] == (row["sequence"] - 1) * spacing, "different request schedule")
                    require(type(row["lag_ns"]) is int and 0 <= row["lag_ns"] < 2**63, "invalid client lag")
                    require((row["outcome"] == "unsent") == (row["lag_ns"] >= spacing),
                            "inconsistent missed slot")
                else:
                    require("lag_ns" not in row and "planned_ns" not in row, "unexpected schedule")
                for key in ("first_ns", "elapsed_ns", "bytes", "retries"):
                    require(type(row[key]) is int and 0 <= row[key] < 2**63, "invalid " + key)
                require(row["first_ns"] <= row["elapsed_ns"], "first byte after completion")
                if row["outcome"] == "ok":
                    require(row["bytes"] and row["first_ns"] and row["verified"] is True,
                            "unverified success")
                    require(row["sha256"] == expected[name], "incorrect successful response")
                    if name == "download":
                        require(row["bytes"] == len(PAYLOAD), "incorrect successful download length")
                else:
                    require(row["verified"] is False, "failure marked verified")


def stats(numbers):
    if not numbers:
        return None
    values = sorted(numbers)
    return {f"p{p}_ms": values[math.ceil(len(values) * p / 100) - 1] / 1e6 for p in (50, 95, 99)} | {
        "max_ms": values[-1] / 1e6, "n": len(values)}


def summarize(name, rows, cfg):
    warmups, requests = rows[:cfg["sessions"]], rows[cfg["sessions"]:]
    counts = {status: sum(r["outcome"] == status for r in requests) for status in OUTCOMES}
    success = [r for r in requests if r["outcome"] == "ok"]
    deadline = cfg["deadline_ms"] * 1_000_000
    result = {
        "attempts": len(requests), "counts": counts,
        "warmup_failures": sum(r["outcome"] != "ok" for r in warmups),
        "warmup_completion": stats([r["elapsed_ns"] for r in warmups if r["outcome"] == "ok"]),
        "retries": sum(r["retries"] for r in requests),
        "success_rate": len(success) / len(requests),
        "on_time_rate": sum(r["elapsed_ns"] + r.get("lag_ns", 0) <= deadline for r in success) / len(requests),
        "completion": stats([r["elapsed_ns"] for r in success]),
        "first_byte": stats([r["first_ns"] for r in success]),
    }
    if cfg.get("interval_ms"):
        result["client_lag"] = stats([r["lag_ns"] for r in requests])
    if name == "download" and success:
        # Summing transfer times is only valid for a single session.
        if cfg["sessions"] == 1:
            result["goodput_Bps"] = sum(r["bytes"] for r in success) * 1e9 / sum(
                r["elapsed_ns"] for r in success)
        result["first_byte_within_100ms"] = result["first_byte"]["p95_ms"] <= 100
    return result


def contrast(before, after, throughput=False):
    """A change inside either build's full run-to-run range is inconclusive."""
    a, b = statistics.median(before), statistics.median(after)
    spread = max(max(before) - min(before), max(after) - min(after))
    threshold = -10 if throughput else 15
    delta = (b - a) * 100 / a
    investigate = delta <= threshold if throughput else delta >= threshold
    if math.isclose(delta, threshold, abs_tol=1e-9):
        investigate = True
    if spread and abs(b - a) <= spread:
        verdict = "inconclusive"
    elif investigate:
        verdict = "investigate"
    else:
        verdict = "within_threshold"
    return dict(baseline=before, candidate=after, baseline_median=a, candidate_median=b,
                max_range=spread, change_percent=delta, threshold_percent=threshold, verdict=verdict)


def judge(report):
    validate(report)
    cfg = report["config"]
    summaries = {}
    flags = set()
    for name in SCENARIOS:
        runs = {role: [] for role in ROLES}
        invalid = False
        for run in report["runs"]:
            rows = run["scenarios"][name]
            summary = summarize(name, rows, cfg)
            runs[run["role"]].append(summary)
            if any(r["outcome"] == "mismatch" for r in rows):
                flags.add("defect")
            if summary["warmup_failures"] or summary["on_time_rate"] < 1:
                flags.add("investigate")
                invalid = True
        comparisons = {}
        if not invalid:
            for metric in (("completion", "first_byte") if name == "download" else ("completion",)):
                comparisons[metric + "_p95_ms"] = contrast(
                    *([item[metric]["p95_ms"] for item in runs[role]] for role in ROLES))
            if name == "download" and cfg["sessions"] == 1:
                comparisons["goodput_Bps"] = contrast(
                    *([item["goodput_Bps"] for item in runs[role]] for role in ROLES), throughput=True)
            flags.update(value["verdict"] for value in comparisons.values())
        summaries[name] = {"runs": runs, "comparisons": comparisons}
    verdict = next(v for v in ("defect", "investigate", "inconclusive", "within_threshold") if v in flags)
    return {"origin": report["origin"], "verdict": verdict, "scenarios": summaries,
            "qualification": "unverified",
            "reference_only": {"paged_list_50_p95_ms": 200, "package_search_50_p95_ms": 300,
                               "hot_mib_first_byte_p95_ms": 100, "https_goodput_ratio_min": 0.8,
                               "mixed_install_p95_increase_max": 0.3, "S_idle_peak_mib": 128},
            "scope": "Local Files diagnostics only. Separate authenticated LAN, HTTPS, install, mixed workload and idle RSS results are required."}
