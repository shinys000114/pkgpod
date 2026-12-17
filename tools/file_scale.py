#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Measure inventory reads on a disposable Linux loopback server."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
import json
from math import ceil
from pathlib import Path
from statistics import median
from time import monotonic
from urllib.parse import urlencode

from qualification import catalog


def timings(samples):
    values = sorted(samples)
    return dict(median_ms=round(median(values), 3),
                p95_ms=round(values[ceil(len(values)*.95)-1], 3),
                p99_ms=round(values[ceil(len(values)*.99)-1], 3),
                max_ms=round(max(values), 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--files", type=int, default=100000)
    parser.add_argument("--revisions", type=int, default=100)
    parser.add_argument("--readers", type=int, default=4)
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--full", action="store_true", help="fetch complete inventories for comparison")
    options = parser.parse_args()
    if not (1000 <= options.files <= 1000000 and 1 <= options.readers <= 16
            and 1 <= options.samples <= 100 and 1 <= options.revisions <= 10000):
        parser.error("unsupported fixture size")
    binary = options.bin.resolve(strict=True)
    with catalog(binary, monotonic() + 1800) as (port, process, _):
        def call(method, endpoint, value=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=120)
            try:
                raw = isinstance(value, bytes)
                body = value if raw or value is None else json.dumps(value).encode()
                media = "application/octet-stream" if raw else "application/json"
                conn.request(method, "/api/v1/" + endpoint, body, {"Content-Type": media})
                response = conn.getresponse()
                data = response.read()
                if not 200 <= response.status < 300:
                    raise RuntimeError((response.status, data[:200]))
                return data
            finally:
                conn.close()

        repo = "repos/scale/"
        call("POST", "repos", {"name": "scale"})
        objects = [json.loads(call("PUT", "blobs?repo=scale", body)) for body in (b"a", b"b")]

        def path(i):
            return f"packages/{i:08d}/release.tar"

        def publish(base, entries):
            data = call("POST", repo + "publish", dict(base=base, request_id=f"batch-{base}", put=entries, delete=[]))
            if json.loads(data)["version"] != base + 1:
                raise ValueError("unexpected version")
            return base + 1

        start = monotonic()
        head = 0
        for i in range(0, options.files, 1000):
            head = publish(head, [dict(objects[0], path=path(k)) for k in range(i, min(i+1000, options.files))])
        pin = head
        for i in range(options.revisions):
            head = publish(head, [dict(objects[1-i % 2], path=path(0))])
        result = dict(transport="loopback HTTP dev", window=100, files=options.files, revisions=options.revisions, readers=options.readers,
                      samples=options.samples, full=options.full, setup_s=round(monotonic()-start, 3),
                      server=sha256(binary.read_bytes()).hexdigest())

        def measure(version, offset):
            params = dict(version=version)
            if not options.full:
                params["limit"] = 100
                if offset:
                    params["after"] = path(offset-1)
            begin = monotonic()
            raw = call("GET", repo + "files?" + urlencode(params))
            elapsed = (monotonic()-begin)*1000
            snapshot = json.loads(raw)
            entries = snapshot["files"]
            if options.full:
                entries = entries[offset:offset+100]
            expected = [dict(objects[0], path=path(i)) for i in range(offset, offset+100)]
            if version == head and not offset and options.revisions % 2:
                expected[0] = dict(objects[1], path=path(0))
            if snapshot["version"] != version or entries != expected:
                raise ValueError("wrong window or content")
            return len(raw), elapsed

        for name, version, offset in (("first", head, 0), ("tail", head, options.files-100),
                                      ("historic_tail", pin, options.files-100)):
            size, _ = measure(version, offset)
            times = [measure(version, offset)[1] for _ in range(options.samples)]
            result[name] = dict(response_bytes=size, **timings(times))
        with ThreadPoolExecutor(options.readers) as pool:
            start = monotonic()
            list(pool.map(lambda _: measure(head, options.files-100), range(options.readers)))
            result["parallel_ms"] = round((monotonic()-start)*1000, 3)
        status = Path(f"/proc/{process.pid}/status").read_text().splitlines()
        result["server_peak_kib"] = int(next(line for line in status if line.startswith("VmHWM:")).split()[1])
        print(json.dumps(result))


if __name__ == "__main__":
    main()
