#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic regression examples only. Never start a child server or time a workload."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import qualification as cli
import qualification_results as results
import qualification_targets as targets


def example(sessions=1):
    fixture = results.profile("S", "even", "reuse")
    sample = {
        "format": "pkgpod-local-files-v1", "origin": "synthetic",
        "config": {"fixture": fixture, "samples": 20, "sessions": sessions,
                   "pairs": 4, "deadline_ms": 500,
                   "environment": {field: "example" for field in results.ENVIRONMENT}},
        "builds": {name: {"sha256": key * 64, "commit": key * 40}
                   for name, key in (("baseline", "a"), ("candidate", "b"))},
        "runs": [],
    }
    for pair in range(sample["config"]["pairs"]):
        for role in results.order(pair):
            scenarios = {}
            for name in results.SCENARIOS:
                _, value = results.scenario(fixture, name)
                sha = results.fingerprint(value)
                size = len(value if isinstance(value, bytes) else json.dumps(value).encode())
                scenarios[name] = [
                    {"session": i % sessions, "sequence": i // sessions,
                     "elapsed_ns": 100_000_000, "first_ns": 10_000_000,
                     "outcome": "ok", "verified": True, "retries": 0,
                     "bytes": size, "sha256": sha}
                    for i in range(20 + sessions)]
            sample["runs"].append({"pair": pair, "role": role, "scenarios": scenarios,
                                   "sha256": sample["builds"][role]["sha256"]})
    return sample


class Qualification(unittest.TestCase):
    def test_profiles_describe_totals_without_multiplying_versions(self):
        for size, expected in (("S", (10, 10_000, 10, 2)), ("M", (100, 100_000, 100, 10)),
                               ("L", (500, 1_000_000, 1_000, 30))):
            for layout in ("hot", "even"):
                plan = results.profile(size, layout, "reuse")
                self.assertEqual((len(plan["heads"]), sum(plan["paths_per_repo"]), plan["heads"][0],
                                  plan["planned_installers"]), expected)
                self.assertEqual(plan["actual_installers"], 0)
                self.assertEqual(plan["unique_blobs"], 3)
                self.assertLess(plan["entry_changes"], expected[1] + expected[2])
                self.assertGreater(results.profile(size, layout, "growth")["unique_bytes"],
                                   plan["unique_bytes"])

    def test_profile_axes_and_chunk_boundaries(self):
        args = cli.parser().parse_args(["plan", "--size", "S", "--repositories", "1",
                                        "--paths", "51", "--versions", "1", "--installers", "3"])
        plan = cli.fixture_plan(args)
        self.assertEqual(plan["heads"], [1])
        self.assertEqual(plan["unique_blobs"], 2)
        self.assertEqual(plan["history_updates"], 0)
        self.assertEqual(plan["planned_installers"], 3)
        for overrides in ({"repositories": 0}, {"paths": 50}, {"paths": 50_001, "versions": 1},
                          {"installers": 31}, {"unknown": 1}, {"versions": False}):
            with self.assertRaises(ValueError):
                results.profile("S", "even", "reuse", overrides)
        sample = example()
        sample["config"]["fixture"] = results.profile("S", "even", "reuse", {"installers": 5})
        self.assertEqual(cli.evaluate(sample)["verdict"], "within_threshold")

    def test_frozen_scenarios_match_virtual_publications(self):
        # Model the writes without any server, clock, or network access.
        fixture = results.profile("S", "hot", "growth")
        objects, versions, heads = {}, {}, {}

        def respond(_conn, _end, method, path, data):
            if method == "PUT":
                item = results.descriptor(data)
                objects[item["sha256"]] = len(data)
                return item
            if path == "/repos":
                versions[data["name"]] = 0
                return {}
            repo = path.split("/")[2]
            self.assertEqual(data["base"], versions[repo])
            versions[repo] += 1
            heads.setdefault(repo, {}).update({e["path"]: e for e in data["put"]})
            return {"version": versions[repo]}

        with patch.object(cli, "setup_request", respond):
            cli.seed(None, None, fixture)
        self.assertEqual(len(objects), fixture["unique_blobs"])
        self.assertEqual(sum(objects.values()), fixture["unique_bytes"])
        self.assertEqual(sum(map(len, heads.values())), fixture["paths"])
        self.assertEqual(list(versions.values()), fixture["heads"])
        for name in ("path_exact", "path_prefix"):
            path, expected = results.scenario(fixture, name)
            term = path.split("q=")[1].split("&")[0]
            names = [key for key in sorted(heads["r000"]) if term in key][:50]
            self.assertEqual([r["file"] for r in expected], [heads["r000"][key] for key in names])

    def test_nearest_rank_thresholds_and_noise(self):
        self.assertEqual(results.stats(range(1_000_000, 21_000_000, 1_000_000)),
                         {"p50_ms": 10, "p95_ms": 19, "p99_ms": 20, "max_ms": 20, "n": 20})
        self.assertEqual(results.contrast([100], [115])["verdict"], "investigate")
        self.assertEqual(results.contrast([100], [90], throughput=True)["verdict"], "investigate")
        self.assertEqual(results.contrast([90, 110], [114, 116])["verdict"], "inconclusive")
        self.assertEqual(results.contrast([100], [114])["verdict"], "within_threshold")

    def test_verified_pair_and_slow_transfer(self):
        sample = example()
        clean = results.judge(sample)
        self.assertEqual(clean["verdict"], "within_threshold")
        self.assertEqual(clean["qualification"], "unverified")
        self.assertEqual([r["role"] for r in sample["runs"][:4]],
                         ["baseline", "candidate", "candidate", "baseline"])
        for run in sample["runs"]:
            if run["role"] == "candidate":
                for row in run["scenarios"]["download"]:
                    row["elapsed_ns"] = 112_000_000
        summary = results.judge(sample)
        comparisons = summary["scenarios"]["download"]["comparisons"]
        self.assertEqual(comparisons["completion_p95_ms"]["verdict"], "within_threshold")
        self.assertEqual(comparisons["goodput_Bps"]["verdict"], "investigate")
        self.assertEqual(summary["verdict"], "investigate")

    def test_failed_requests_and_late_successes_stay_in_denominator(self):
        sample = example(sessions=2)
        rows = sample["runs"][1]["scenarios"]["path_exact"]
        rows[0].update(verified=False, outcome="timeout")
        for row, outcome in zip(rows[2:], ("error", "rejected", "timeout", "unsent")):
            row.update(verified=False, outcome=outcome)
        rows[6].update(elapsed_ns=501_000_000, retries=2)
        summary = results.judge(sample)
        self.assertEqual(summary["verdict"], "investigate")
        case = summary["scenarios"]["path_exact"]
        self.assertEqual(case["comparisons"], {})
        first = case["runs"]["candidate"][0]
        self.assertEqual((first["attempts"], first["warmup_failures"], first["retries"]), (20, 1, 2))
        self.assertEqual((first["success_rate"], first["on_time_rate"]), (16/20, 15/20))
        self.assertNotIn("goodput_Bps", summary["scenarios"]["download"]["comparisons"])
        rows[3]["outcome"] = "mismatch"
        self.assertEqual(results.judge(sample)["verdict"], "defect")

    def test_reject_unpaired_or_corrupt_observations(self):
        for field, value in (("first_ns", 123_000_000), ("verified", False), ("sha256", "0"*64),
                             ("bytes", 1), ("sequence", 2), ("elapsed_ns", -1)):
            sample = example()
            sample["runs"][0]["scenarios"]["download"][0][field] = value
            with self.assertRaises(ValueError):
                results.judge(sample)
        for alter in (lambda x: x["runs"].pop(), lambda x: x["runs"].reverse(),
                      lambda x: x["runs"][0]["scenarios"]["path_exact"].pop(),
                      lambda x: x["config"]["fixture"].update(paths=9000),
                      lambda x: x["runs"][1].update(sha256="e"*64)):
            sample = example()
            alter(sample)
            with self.assertRaises(ValueError):
                results.judge(sample)

    def test_replay_schedule_and_missed_slots(self):
        sample = example()
        sample["config"]["interval_ms"] = 500
        for run in sample["runs"]:
            for rows in run["scenarios"].values():
                for i, row in enumerate(rows[1:]):
                    row.update(planned_ns=i * 500_000_000, lag_ns=50_000_000)
        with patch.object(cli.time, "monotonic_ns", return_value=1_600_000_000):
            missed = cli.observe(None, None, (None, None), 0, 1, 1_000_000_000, 500_000_000)
        self.assertEqual(missed["outcome"], "unsent")
        rows = sample["runs"][1]["scenarios"]["download"]
        rows[1] = missed
        rows[2]["lag_ns"] = 401_000_000
        case = cli.evaluate(sample)["scenarios"]["download"]["runs"]["candidate"][0]
        self.assertEqual(case["counts"]["unsent"], 1)
        self.assertEqual(case["on_time_rate"], 18/20)
        self.assertEqual(case["client_lag"]["max_ms"], 600)
        self.assertEqual(case["warmup_completion"]["n"], 1)
        rows[3]["planned_ns"] += 1
        with self.assertRaises(ValueError):
            cli.evaluate(sample)

    def test_local_only_and_bounded(self):
        self.assertEqual(cli.port("http://127.0.0.1:5050/\n"), 5050)
        for line in ("http://example.invalid:80", "http://127.0.0.1:99999", "http://127.0.0.1:0"):
            with self.assertRaises(ValueError):
                cli.port(line)
        for argv in (["smoke", "--bin", "test", "--url", "http://example.invalid"],
                     ["run", "--budget-seconds", "3601"], ["run", "--sessions", "11"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                cli.parser().parse_args(argv)

    def test_offline_cli_never_starts_a_server(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, "server") as launch:
            path = Path(tmp) / "observations.json"
            path.write_text(json.dumps(example()))
            with patch.object(sys, "argv", ["qualification", "judge", str(path)]), redirect_stdout(StringIO()) as out:
                self.assertEqual(cli.main(), 0)
            self.assertEqual(json.loads(out.getvalue())["origin"], "synthetic")
            launch.assert_not_called()


def target_example(scenario):
    return {"format": targets.PAIRED, "origin": "synthetic", "scenario": scenario,
            "commit": "a" * 40, "sha256": "b" * 64, "environment": "synthetic test data"}


class Targets(unittest.TestCase):
    def test_idle_window_and_peak(self):
        sample = dict(target_example("idle"), format=targets.IDLE, size="S")
        clock = [0]

        def advance(seconds):
            clock[0] += int(seconds * 1e9)

        with patch.object(targets.time, "sleep", advance), \
                patch.object(targets.time, "monotonic_ns", lambda: clock[0]), \
                patch.object(targets, "read_rss", return_value=128 << 20):
            sample["samples"] = targets.observe_idle(None)
        self.assertEqual(clock[0], 900 * 10**9)
        self.assertEqual(len(sample["samples"]), 301)
        self.assertEqual(cli.evaluate(sample)["verdict"], "within_threshold")
        sample["samples"][100]["rss_bytes"] += 1
        self.assertEqual(cli.evaluate(sample)["verdict"], "investigate")
        sample["samples"][22]["elapsed_ns"] += 600_000_000
        with self.assertRaises(ValueError):
            cli.evaluate(sample)

    def test_idle_command_preserves_samples_without_running_a_server(self):
        samples = [{"elapsed_ns": n * 10**9, "rss_bytes": 90 << 20} for n in range(600, 901)]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "observations.json"
            args = cli.parser().parse_args(["idle", "--run-local", "--bin", sys.executable,
                                            "--commit", "f" * 40, "--environment", "test",
                                            "--output", str(dest)])
            with patch.object(cli, "server") as launch, \
                    patch.object(targets, "observe_idle", return_value=samples), \
                    patch.object(sys, "platform", "linux"), patch.object(Path, "is_file", return_value=True):
                launch.return_value.__enter__.return_value = (None, None)
                first = cli.run_idle(args)
                with self.assertRaises(ValueError):
                    cli.run_idle(args)
                launch.assert_called_once()
                self.assertTrue(launch.call_args.kwargs["with_process"])
            data = json.loads(dest.read_text())
            self.assertEqual(samples, data["samples"])
            self.assertEqual(first, cli.evaluate(data))

    def test_https_needs_a_matching_measurement(self):
        sample = target_example("https")
        sample["pkgpod"] = {"transport": "https", "cache": "cold", "sessions": 1,
                            "conditions_sha256": "e"*64, "body_sha256": "f"*64,
                            "bytes": 1 << 30, "elapsed_ns": 10_000_000_000}
        self.assertIsNone(cli.evaluate(sample)["ratio"])
        sample["reference"] = dict(sample["pkgpod"], elapsed_ns=8_000_000_000)
        self.assertEqual(cli.evaluate(sample)["verdict"], "within_threshold")
        sample["reference"]["elapsed_ns"] -= 1
        self.assertEqual(cli.evaluate(sample)["verdict"], "investigate")
        sample["reference"]["bytes"] = sample["pkgpod"]["bytes"] = 1 << 20
        self.assertEqual(cli.evaluate(sample)["verdict"], "inconclusive")
        sample["reference"]["conditions_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            cli.evaluate(sample)

    def test_authenticated_latency_distinguishes_first_byte_and_completion(self):
        conditions = {"transport": "wired-lan-https", "connections": "warm",
                      "authenticated": True, "worker": "integrated", "cache": "hot",
                      "database": "local-sqlite-wal-full", "sessions": 10,
                      "outstanding_per_session": 1}
        sample = dict(target_example("latency"), case="hot_download", size="M",
                      conditions=conditions, input_sha256="d"*64, deadline_ms=1000,
                      attempts=[dict(session=i%10, sequence=i//10+1, retries=0, bytes=1 << 20,
                                     first_ns=100_000_000, elapsed_ns=300_000_000,
                                     limit=50, outcome="ok", verified=True) for i in range(20)])
        for case in ("hot_download", "package_exact", "package_prefix"):
            sample["case"] = case
            self.assertEqual(cli.evaluate(sample)["verdict"], "within_threshold")
        for case in ("repository_page", "path_page"):
            sample["case"] = case
            self.assertEqual(cli.evaluate(sample)["verdict"], "investigate")
        sample["attempts"][0].update(outcome="mismatch", verified=False)
        self.assertEqual(cli.evaluate(sample)["verdict"], "defect")
        conditions["authenticated"] = False
        with self.assertRaises(ValueError):
            cli.evaluate(sample)

    def test_mixed_installation_checks_inputs_and_attempts(self):
        sample = dict(target_example("mixed_install"), size="M")
        for mode, syncs in (("alone", 0), ("mixed", 1)):
            sample[mode] = {"scheduled_syncs": syncs, "attempts": [
                {"slot": i, "input_sha256": f"{i:064x}", "planned_ns": 0,
                 "elapsed_ns": (1000 + syncs * 300) * 1_000_000,
                 "verified": True, "outcome": "ok"} for i in range(10)]}
        self.assertEqual(cli.evaluate(sample)["verdict"], "within_threshold")
        row = sample["mixed"]["attempts"][4]
        row["elapsed_ns"] += 1
        self.assertEqual(cli.evaluate(sample)["verdict"], "investigate")
        row.update(outcome="unsent", elapsed_ns=0, verified=False)
        self.assertIsNone(cli.evaluate(sample)["increase"])
        row.update(outcome="mismatch")
        self.assertEqual(cli.evaluate(sample)["verdict"], "defect")
        row["planned_ns"] += 1
        with self.assertRaises(ValueError):
            cli.evaluate(sample)


if __name__ == "__main__":
    unittest.main()
