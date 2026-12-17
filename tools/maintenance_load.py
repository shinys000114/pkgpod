#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in Linux load trials on private loopback catalogs. No external server or data path."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time

import qualification as q
from qualification_results import require, stats

MIB = 1 << 20
clock = time.monotonic_ns


def memory(process):
    try:
        fields = Path(f"/proc/{process.pid}/status").read_text().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        return 0
    return next((int(s.split()[1]) * 1024 for s in fields if s.startswith("VmHWM:")), 0)


def local(binary, end, *args, code=0):
    """Measure child wall time and sampled process high water mark, including CLI startup."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PKGPOD_")}
    with tempfile.TemporaryFile() as stream:
        start = clock()
        peak = 0
        with subprocess.Popen([binary, "--json", *args], stdout=stream, stderr=stream, env=env) as p:
            try:
                while p.poll() is None:
                    q.remaining(end)
                    peak = max(peak, memory(p))
                    time.sleep(0.002)
                elapsed = clock() - start
            finally:
                if p.poll() is None:
                    p.kill()
        stream.seek(0)
        data = stream.read(65536)
        require(p.returncode == code, f"{args[0]} returned {p.returncode}: {data[:300]!r}")
        # An offline restore may also emit a separate operator warning.
        payload = json.loads(next(line for line in data.splitlines() if line.startswith(b"{")))
        return dict(result=payload, elapsed_ns=elapsed, sampled_peak_bytes=peak)


def publish(conn, end, name, base, items):
    receipt = q.setup_request(conn, end, "POST", f"/repos/{name}/publish", {
        "base": base, "request_id": f"trial-{base}", "put": items, "delete": []})
    require(receipt["version"] == base + 1, "missing or out-of-order commit")


def prepare(conn, end, fixture, writers):
    q.seed(conn, end, fixture)
    for index in range(writers):
        q.setup_request(conn, end, "POST", "/repos", {"name": f"writer{index}"})
    return [q.setup_request(conn, end, "PUT", "/blobs", body) for body in (b"even", b"odd")]


def heads(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return dict(db.execute("SELECT name,head FROM repositories WHERE name GLOB 'writer*'"))


def phase(args, end, catalog, fixture, blobs, versions, copy):
    port, process, root = catalog
    data = root / "data"
    initial = dict(versions)
    workers = args.writers + args.readers
    abort = threading.Event()
    barrier = threading.Barrier(workers + 1, timeout=30)
    snapshots = []
    waits = []
    start = stop = 0

    def session(i):
        writer = i < args.writers
        name = f"writer{i}"
        kind = "publish" if writer else ("path_exact", "path_prefix", "download")[i % 3]
        request = None if writer else q.scenario(fixture, kind)
        with closing(q.connection(port, end)) as conn:
            q.setup_request(conn, end, "GET", "/repos")
            barrier.wait()
            barrier.wait()
            records = []
            try:
                while not abort.is_set() and clock() < stop:
                    begin = clock()
                    if writer:
                        base = versions[name]
                        publish(conn, end, name, base, [dict(path="moving", **blobs[base % 2])])
                        elapsed = clock() - begin
                        versions[name] = base + 1
                    else:
                        row = q.observe(conn, end, request, i, len(records)+1)
                        require(row["outcome"] == "ok", f"{kind}: {row['outcome']}")
                        elapsed = row["elapsed_ns"]
                    records.append((begin - start, elapsed))
                return kind, records
            except Exception:
                abort.set()
                raise

    def backups():
        # Only the last copy is retained for the full restore. Check the
        # catalog cut of every other completed backup before recycling it.
        with tempfile.TemporaryDirectory(dir=root) as scratch:
            dest = Path(scratch) / "point"
            while not abort.is_set():
                before = dict(versions)
                offset = clock() - start
                run = local(args.bin, end, "backup", "--data-dir", data, "--output", dest)
                after = dict(versions)
                cut = heads(dest / "catalog.sqlite")
                # A response can be in flight at either boundary. A single
                # session per repository makes that ambiguity at most one.
                require(set(cut) == set(before) and all(
                    before[k] <= v <= after[k] + 1 for k, v in cut.items()), "invalid backup cut")
                snapshots.append(dict(run, start_ns=offset, before=before, cut=cut, after=after))
                if clock() >= stop:
                    dest.rename(root / "saved")
                    return
                shutil.rmtree(dest)

    with ThreadPoolExecutor(max_workers=workers + 1) as pool, closing(q.connection(port, end)) as conn:
        tasks = [pool.submit(session, i) for i in range(workers)]
        barrier.wait()
        start = clock()
        stop = start + args.seconds * 10**9
        barrier.wait()
        copying = pool.submit(backups) if copy else None
        while clock() < stop and not abort.is_set():
            time.sleep(min(1, max(0, (stop - clock()) / 1e9)))
            if clock() - start >= 6 * 10**9:
                sample = q.setup_request(conn, end, "GET", "/diagnostics")["scheduler"]
                waits.append([clock() - start, sample["writer_wait_ms"]])
        samples = [task.result() for task in tasks]
        if copying:
            copying.result()
    finish = clock()
    result = dict(backup=copy, window_ns=stop-start, drained_ns=finish-start, initial=initial,
                  final=dict(versions), samples=samples, backups=snapshots,
                  scheduler_wait_ms=waits, server_peak_bytes=memory(process))
    result["latency"] = {
        name: stats([latency for kind, rows in samples if name == kind for _, latency in rows])
        for name in sorted({kind for kind, _ in samples})}
    require(all(result["latency"].values()) and waits, "missing observations")
    require(all(len(rows) for _, rows in samples), "idle session")
    require(all(versions[k] > initial[k] for k in initial), "writer made no progress")
    if copy:
        point = root / "saved"
        require(snapshots and point.exists(), "no complete backup in window")
        require(any(s["before"] != s["after"] for s in snapshots), "no overlapping publication")
        with tempfile.TemporaryDirectory(dir=root) as temp:
            restored = Path(temp) / "restored"
            result["restore"] = local(args.bin, end, "restore", "--input", point, "--data-dir", restored)
            require(heads(restored / "catalog.sqlite") == snapshots[-1]["cut"], "restored heads differ")
            local(args.bin, end, "check", "--data-dir", restored)
        shutil.rmtree(point)
    require(heads(data / "catalog.sqlite") == versions, "live heads differ from receipts")
    print("backup" if copy else "alone", result["latency"], "copies", len(snapshots), flush=True)
    return result


def backup_trial(args, end, fixture):
    with q.catalog(args.bin, end) as catalog:
        port, _, root = catalog
        with closing(q.connection(port, end)) as conn:
            blobs = prepare(conn, end, fixture, args.writers)
        versions = {f"writer{i}": 0 for i in range(args.writers)}
        phases = [phase(args, end, catalog, fixture, blobs, versions, copy)
                  for copy in (False, True, True, False)]
        local(args.bin, end, "check", "--data-dir", root / "data")
        return dict(phases=phases)


def cleanup_trial(args, end, fixture):
    with q.catalog(args.bin, end) as (port, process, root):
        data = root / "data"
        command = ("cleanup", "--data-dir", data)

        def cleanup(*flags, code=0):
            return local(args.bin, end, *command, *flags, code=code)

        with closing(q.connection(port, end)) as conn:
            q.seed(conn, end, fixture)
            for i in range(args.writers):
                q.setup_request(conn, end, "POST", "/repos", {"name": f"owner{i}"})
        process.terminate()
        process.wait(timeout=10)
        # Materialize deterministic old, unreferenced objects directly in this
        # stopped test store. The fixture generator is outside all timed scans.
        objects = data / "objects"

        def stage(i, old=True):
            body = hashlib.sha256(f"orphan-{i}".encode()).digest() * 4
            entry = q.descriptor(body)
            digest = entry["sha256"]
            path = objects / digest[:2] / digest
            path.parent.mkdir(exist_ok=True)
            with path.open("xb") as out:
                out.write(body)
            if old:
                os.utime(path, (10, 10))
            return path, entry

        keep = {}
        for i in range(args.objects):
            if i % 1000 == 0:
                q.remaining(end)
            path, item = stage(i)
            if i < args.writers:
                keep[i] = path, item
        young, young_entry = stage(args.objects, old=False)
        original = cleanup("--plan")
        require(original["result"]["objects"] == args.objects, "wrong initial count")
        token = original["result"]["digest"]
        with q._serve(args.bin, end, root) as (port, _, _):
            gate = threading.Barrier(args.writers + 1, timeout=30)

            def register(i):
                with closing(q.connection(port, end)) as conn:
                    gate.wait()
                    publish(conn, end, f"owner{i}", 0, [dict(keep[i][1], path="kept")])

            with ThreadPoolExecutor(max_workers=args.writers) as pool:
                tasks = [pool.submit(register, i) for i in keep]
                gate.wait()
                busy = cleanup("--apply", token, code=1)
                for task in tasks:
                    task.result()
            require(busy["result"]["code"] == "inventory_failed"
                    and busy["result"]["removed"] == 0, "server lock failed")
        stale = cleanup("--apply", token, code=3)
        require(stale["result"]["code"] == "plan_changed" and stale["result"]["removed"] == 0,
                "stale plan accepted")
        preview = cleanup("--plan")
        plan = preview["result"]
        require(plan["objects"] == args.objects - args.writers and plan["bytes"] == 128 * plan["objects"],
                "newly referenced objects not excluded")
        applied = cleanup("--apply", plan["digest"])
        require(applied["result"] == dict(plan, applied=True), "incomplete collection")
        require(cleanup("--plan")["result"]["objects"] == 0, "leftover garbage")
        for path, item in [*keep.values(), (young, young_entry)]:
            require(q.file_hash(path) == item["sha256"], "lost retained object")
        checked = local(args.bin, end, "check", "--data-dir", data)
        print("reclaimed", plan["objects"], "retained", len(keep), flush=True)
        return dict(original=original, busy=busy, stale=stale, preview=preview,
                    applied=applied, checked=checked)


def reads_trial(args, end, fixture):
    def run(i):
        with closing(q.connection(port, end)) as conn:
            warmup = q.observe(conn, end, request, i, 0)
            require(warmup["outcome"] == "ok", f"warmup failed for {name}")
            gate.wait()
            return [q.observe(conn, end, request, i, n+1) for n in range(args.samples)]

    groups = {}
    with q.catalog(args.bin, end) as (port, process, _), ThreadPoolExecutor(args.readers) as pool:
        with closing(q.connection(port, end)) as conn:
            q.seed(conn, end, fixture)
        for name in (*q.SCENARIOS, "indexed_exact", "indexed_prefix"):
            if name.startswith("indexed_"):
                route, expected = q.scenario(fixture, "path_exact")
                request = (route + "&mode=" + name.removeprefix("indexed_"), expected)
            else:
                request = q.scenario(fixture, name)
            start_times = []
            gate = threading.Barrier(args.readers, action=lambda: start_times.append(clock()), timeout=40)
            tasks = [pool.submit(run, i) for i in range(args.readers)]
            rows = [row for task in tasks for row in task.result()]
            elapsed = clock() - start_times[0]
            require(all(r["outcome"] == "ok" for r in rows), f"{name} response failure")
            result = dict(elapsed_ns=elapsed, samples=rows, server_peak_bytes=memory(process),
                          latency=stats([r["elapsed_ns"] for r in rows]),
                          first_byte=stats([r["first_ns"] for r in rows]))
            groups[name] = result
            print(name, result["latency"], flush=True)
    return groups


def large_trial(args, end, fixture):
    """Resume across a restart, retry publication, then read during backup and after restore."""
    size, chunk = fixture["bytes"], 8 * MIB
    prefix = "/repos/large"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PKGPOD_")}
    env["NO_PROXY"] = env["no_proxy"] = q.HOST

    def cli(port, *command):
        result = subprocess.run([args.bin, "--json", "--server", f"http://{q.HOST}:{port}", *command],
                                env=env, timeout=q.remaining(end), capture_output=True)
        require(result.returncode == 0, f"client failed: {result.stderr[:300]!r}")
        return json.loads(result.stdout)

    def verify(port, gate=None):
        with closing(q.connection(port, end)) as conn:
            if gate:
                gate.wait(timeout=q.remaining(end))
            start = clock()
            conn.request("GET", q.ROOT + prefix + "/download?version=1&path=large.bin")
            response = conn.getresponse()
            require(response.status == 200 and int(response.getheader("Content-Length")) == size,
                    "unexpected pinned response")
            digest = hashlib.sha256()
            count = 0
            while block := response.read(MIB):
                q.remaining(end)
                digest.update(block)
                count += len(block)
            require(count == size and digest.hexdigest() == desc["sha256"], "large object mismatch")
            return clock() - start

    with tempfile.TemporaryDirectory(prefix="pkgpod-large-") as folder:
        root = Path(folder)
        path = root / "source.bin"
        data, backup = root / "data", root / "backup"
        digest = hashlib.sha256()
        with path.open("xb") as stream:
            for i in range(size // chunk):
                q.remaining(end)
                block = hashlib.sha256(str(i).encode()).digest() * (chunk // 32)
                digest.update(block)
                stream.write(block)
        desc = dict(size=size, sha256=digest.hexdigest())
        with q._serve(args.bin, end, root) as (port, _, _), closing(q.connection(port, end)) as conn:
            q.setup_request(conn, end, "POST", "/repos", {"name": "large"})
            uploads = prefix + "/uploads"
            session = q.setup_request(conn, end, "POST", uploads, desc)
            with path.open("rb") as stream:
                for offset in range(0, size // 2, chunk):
                    url = f"{uploads}/{session['id']}?offset={offset}"
                    ack = q.setup_request(conn, end, "PUT", url, stream.read(chunk))
                    require(ack["offset"] == offset + chunk, "incorrect durable offset")

        with q._serve(args.bin, end, root) as (port, process, _):
            with closing(q.connection(port, end)) as conn:
                resumed = q.setup_request(conn, end, "POST", uploads, desc)
                require(resumed == ack, "checkpoint changed after restart")
            publish_args = ("file", "publish", "large", "--expected-version", "0",
                            "--put", f"large.bin={path}", "--request-id", "large-resume")
            start = clock()
            receipt = cli(port, *publish_args)
            result = dict(resumed_at=resumed["offset"], resume_publish_ns=clock()-start, **desc)
            require(receipt["version"] == 1 and cli(port, *publish_args) == receipt,
                    "publication replay mismatch")
            gate = threading.Barrier(3)
            with ThreadPoolExecutor(2) as pool:
                reads = [pool.submit(verify, port, gate) for _ in range(2)]
                gate.wait(timeout=q.remaining(end))
                result["backup"] = local(args.bin, end, "backup", "--data-dir", data, "--output", backup)
                result["concurrent_read_ns"] = [task.result() for task in reads]
            result["server_peak_bytes"] = memory(process)
        path.unlink()
        restored = root / "restored"
        restored.mkdir()
        result["restore"] = local(args.bin, end, "restore", "--input", backup, "--data-dir", restored / "data")
        with q._serve(args.bin, end, restored) as (port, _, _):
            result["restored_read_ns"] = verify(port)
            require(cli(port, "version", "list", "large") == [receipt], "unexpected restored history")
        print("verified restart, replay, two pinned reads, backup and restore", desc, flush=True)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=["backup", "cleanup", "reads", "large-file"])
    parser.add_argument("--run-local", action="store_true", required=True)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--size", choices=q.PROFILES, default="M")
    parser.add_argument("--layout", choices=["even", "hot"], default="even")
    parser.add_argument("--readers", type=q.bounded(1, 32), default=10)
    parser.add_argument("--writers", type=q.bounded(1, 16), default=6)
    parser.add_argument("--seconds", type=q.bounded(8, 60), default=15)
    parser.add_argument("--objects", type=q.bounded(100, 100000), default=10000)
    parser.add_argument("--samples", type=q.bounded(10, 1000), default=100)
    parser.add_argument("--budget-seconds", type=q.bounded(30, 3600), default=900)
    args = parser.parse_args()
    require(platform.system() == "Linux" and Path("/proc/self/status").exists(), "requires Linux procfs")
    require(not args.output.exists(), "choose a new output")
    require(args.environment.strip(), "describe the test environment")
    require(len(args.commit) == 40 and all(c in "0123456789abcdef" for c in args.commit), "expected full commit")
    fixture = q.profile(args.size, args.layout, "growth")
    estimate = 512 * MIB + 4096 * fixture["paths"]
    if args.scenario == "large-file":
        fixture = {"bytes": 1040 * MIB}
        estimate = 5 << 30
    if args.scenario == "cleanup":
        estimate += 8192 * args.objects
    require(shutil.disk_usage(tempfile.gettempdir()).free > estimate, "insufficient temporary space")
    identity = dict(commit=args.commit, sha256=q.file_hash(args.bin), environment=args.environment,
                    system=platform.platform(), python=platform.python_version())
    settings = {k: v for k, v in vars(args).items() if k not in ("bin", "output")}
    end = time.monotonic() + args.budget_seconds
    trial = {"backup": backup_trial, "cleanup": cleanup_trial, "reads": reads_trial,
             "large-file": large_trial}[args.scenario]
    result = trial(args, end, fixture)
    require(identity["sha256"] == q.file_hash(args.bin), "executable changed")
    q.save(dict(format="pkgpod-local-maintenance-v1", identity=identity, config=settings,
                fixture=fixture, result=result), args.output)


if __name__ == "__main__":
    main()
