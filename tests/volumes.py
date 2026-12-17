#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify object placement, SSD copies and volume identity on loopback."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import selectors
import subprocess
import tempfile
import time
import unittest
from urllib.parse import urlsplit

import files


def removable(mount):
    """Require a separately mounted Linux block filesystem on removable or USB media."""
    if not mount.is_mount() or mount == Path("/"):
        raise ValueError("Specify a dedicated test mount.")
    dev = mount.stat().st_dev
    node = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}")
    if not node.exists():
        raise ValueError("A block-backed file system is required.")
    device = node.resolve(strict=True)
    disk = device.parent if (device / "partition").exists() else device
    if not ((disk / "removable").read_text().strip() == "1"
            or any(p.name.startswith("usb") for p in disk.parents)):
        raise ValueError("Use a removable or USB test device.")
    return disk


class Volumes(files.Files):
    def command(self, volumes):
        return [options.bin, "serve", "--dev", "--listen", "127.0.0.1:0",
                "--data-dir", self.root / "data",
                *[arg for disk in volumes for arg in ("--volume", disk)],
                "--reserve-bytes", str(getattr(self, "reserve", 1048576)),
                "--cache-dir", self.cache, "--cache-bytes", "3"]

    def start(self):
        if not hasattr(self, "volumes"):
            self.volumes = [self.root / "disk-a", self.root / "disk-b"]
            self.cache = self.root / "ssd"
            for path in [*self.volumes, self.cache]:
                path.mkdir()
        self.process = subprocess.Popen(self.command(self.volumes), stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, self.process)
        with selectors.DefaultSelector() as ready:
            ready.register(self.process.stdout, selectors.EVENT_READ)
            self.assertTrue(ready.select(files.TIMEOUT), "timed out at startup")
            self.url = self.process.stdout.readline().strip()
        address = urlsplit(self.url)
        self.assertEqual((address.scheme, address.hostname), ("http", "127.0.0.1"))
        self.assertTrue(address.port)
        self.port = address.port

    def test_movement_preview(self):
        # All three roots are ordinary directories sharing one filesystem.
        body = b"preview only"
        digest = sha256(body).hexdigest()
        self.upload(body)
        data = self.root / "data"
        roots = [data / "objects", *self.volumes]
        paths = [root / digest[:2] / digest for root in roots]
        source, = [i for i, path in enumerate(paths) if path.is_file()]
        target = (source + 1) % len(roots)

        def inventory():
            return {path: (path.read_bytes(), path.stat().st_mtime_ns)
                    for root in [*roots, self.cache] for path in root.rglob("*") if path.is_file()}

        def preview(mode, sha=None, to=target, expected=200):
            path = f"/api/v1/diagnostics/placement?mode={mode}&from={source}&to={to}"
            if sha:
                path += "&sha256=" + sha
            status, _, result = self.request("GET", path)
            self.assertEqual(status, expected, result)
            self.assertNotIn(str(self.root).encode(), result)
            return json.loads(result)

        before = inventory()
        for mode, copies in [("replicate", 2), ("move", 1)]:
            plan = self.cli("storage", mode, "--from", str(source), "--to", str(target),
                            "--data-dir", data, "--volume", self.volumes[1], "--volume", self.volumes[0],
                            "--plan", "--all", "--reserve-bytes", "1048576")
            estimate = preview(mode)
            for key in ["selection", "same_filesystem", "objects", "bytes", "already_present"]:
                self.assertEqual(estimate[key], plan[key])
            self.assertEqual(estimate["bytes"], len(body))
            self.assertEqual(estimate["minimum_roots_after"], copies)
            self.assertEqual(estimate["minimum_filesystems_after"], 1)
            self.assertEqual((estimate["shortfall_bytes"], estimate["below_policy"]), (0, 0))
            self.assertNotIn("digest", estimate)
            self.assertNotIn("applied", estimate)
        self.assertEqual(preview("move", digest)["objects"], 1)
        missing = preview("move", "0" * 64)
        self.assertEqual((missing["objects"], missing["source_missing"], missing["bytes"]), (0, 1, 0))
        preview("move", to=source, expected=400)
        preview("replicate", to=10, expected=400)
        preview("drain", expected=400)
        preview("move", "short", expected=400)
        self.assertEqual(inventory(), before)
        self.assertFalse((data / ".pkgpod-placement.json").exists())

        # Model a capacity shortfall through the reserve, without filling a disk.
        self.reserve = 1 << 50
        self.restart()
        restricted = preview("replicate", digest)
        self.assertEqual(restricted["selection"]["reserve_bytes"], self.reserve)
        self.assertEqual((restricted["usable_bytes"], restricted["shortfall_bytes"]), (0, len(body)))

        # Seed a second temporary copy, then check the skip path without applying a plan.
        paths[target].parent.mkdir(exist_ok=True)
        paths[target].write_bytes(body)
        before = inventory()
        skip = preview("move", digest)
        self.assertEqual((skip["objects"], skip["already_present"], skip["bytes"]), (0, 1, 0))
        self.assertEqual(skip["minimum_roots_after"], 2)
        self.assertEqual(inventory(), before)
        self.assertFalse((data / ".pkgpod-placement.json").exists())

    def add_temporary_filesystem(self):
        if not Path("/dev/shm").is_dir() or not os.access("/dev/shm", os.W_OK):
            self.skipTest("needs a writable temporary filesystem at /dev/shm")
        memory = tempfile.TemporaryDirectory(dir="/dev/shm", prefix="pkgpod-detach-")
        self.addCleanup(memory.cleanup)
        mounted = Path(memory.name) / "mounted"
        disk = mounted / "objects"
        disk.mkdir(parents=True)
        primary = self.root / "data/objects"
        if disk.stat().st_dev == primary.stat().st_dev:
            self.skipTest("temporary directories share one filesystem")
        self.stop(self.process)
        self.volumes.append(disk)
        self.start()
        return disk

    def begin_staged_upload(self, incoming):
        primary = self.root / "data/objects"
        existing = set(primary.iterdir())
        # Pause a small ordinary upload after the primary has staged its first bytes.
        conn = HTTPConnection("127.0.0.1", self.port, timeout=files.TIMEOUT)
        self.addCleanup(conn.close)
        conn.putrequest("PUT", "/api/v1/blobs")
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(len(incoming)))
        conn.endheaders(incoming[:4])
        deadline = time.monotonic() + files.TIMEOUT
        while not any(p.is_file() and p not in existing and p.stat().st_size == 4
                      for p in primary.iterdir()):
            if time.monotonic() >= deadline:
                self.fail("upload did not reach the staging directory")
            time.sleep(0.01)
        return conn

    @contextmanager
    def expose_lower_tree(self, disk, lower):
        mounted = disk.parent
        parked = mounted.with_name("parked")
        mounted.rename(parked)
        try:
            self.assertFalse(mounted.exists())
            mounted.symlink_to(lower, target_is_directory=True)
            self.assertNotEqual(disk.stat().st_dev, parked.stat().st_dev)
            self.assertEqual(disk.stat().st_dev, lower.stat().st_dev)
            yield parked / disk.name
        finally:
            if mounted.is_symlink():
                mounted.unlink()
            parked.rename(mounted)

    def test_cross_filesystem_detach_and_reattach(self):
        # 09-3. Expose another filesystem at an ancestor of the object root.
        # This exercises real st_dev changes without a mount or physical unplug.
        disk = self.add_temporary_filesystem()
        primary = self.root / "data/objects"
        server_pid = self.process.pid
        roots = [primary, *sorted(v.resolve() for v in self.volumes)]
        index = roots.index(disk.resolve())
        identity = (disk.stat().st_dev, disk.stat().st_ino)

        def volume():
            status, _, data = self.request("GET", "/api/v1/diagnostics")
            self.assertEqual(status, 200)
            return json.loads(data)["volumes"][index]

        def payload(name, bucket):
            for n in range(256):
                data = f"{name}-{n}".encode()
                if int(sha256(data).hexdigest()[:16], 16) % len(roots) == bucket:
                    return data
            self.fail("no matching placement bucket")

        def inventory(root):
            # Include empty shards and directory times to catch transient writes.
            return {p.relative_to(root): (p.stat().st_ino, p.stat().st_mtime_ns,
                                         p.read_bytes() if p.is_file() else None)
                    for p in root.rglob("*")}

        self.assertEqual(volume()["filesystem_index"], index)
        self.assertTrue(volume()["attached"])
        self.cli("repo", "create", files.REPO)
        old = payload("history", index)
        current = payload("current", 0)
        staged = payload("staged", 0)
        incoming = payload("incoming", index)
        for base, body in enumerate([old, current]):
            self.upload(body)
            status, version = self.publish({"base": base, "request_id": f"v{base+1}",
                                            "put": [files.entry("record", body)], "delete": []})
            self.assertEqual((status, version["version"]), (200, base + 1))
        self.upload(staged)
        change = {"base": 2, "request_id": "after-reattach",
                  "put": [files.entry("queued", staged)], "delete": ["record"]}
        audit = self.cli("audit", "verify")
        history = self.cli("file", "history", files.REPO, "record")
        self.assertEqual(history, [{"version": 2, "entry": files.entry("record", current)},
                                   {"version": 1, "entry": files.entry("record", old)}])

        # An old lower tree can carry the same marker and a valid historical
        # object. Neither makes it a substitute for the registered device.
        lower = self.root / "lower"
        digest = sha256(old).hexdigest()
        obj = Path("objects") / digest[:2] / digest
        self.assertEqual((disk.parent / obj).read_bytes(), old)
        (lower / obj).parent.mkdir(parents=True)
        (lower / obj).write_bytes(old)
        (lower / "objects/.pkgpod-volume").write_bytes((disk / ".pkgpod-volume").read_bytes())
        lower_before = inventory(lower)
        before = [inventory(root) for root in roots]

        conn = self.begin_staged_upload(incoming)
        with self.expose_lower_tree(disk, lower) as detached:
            observed = volume()
            self.assertFalse(observed["attached"] or observed["online"])
            self.assertEqual(observed["filesystem_index"], index)
            self.assertEqual(observed["usable_bytes"], 0)

            conn.send(incoming[4:])
            response = conn.getresponse()
            self.assertEqual(response.status, 500, response.read())
            conn.close()
            self.download("record", 1, expected_status=500)
            self.assertEqual(self.download("record", 2)[0], current)
            status, _, _ = self.request("PUT", "/api/v1/blobs", payload("new", 0),
                                        {"Content-Type": "application/octet-stream"})
            self.assertEqual(status, 500)
            # The proposed edit depends only on a previously staged healthy
            # object. The catalog must still refuse the version at commit.
            self.assertEqual(self.publish(change)[0], 500)
            self.assertEqual(self.request("GET", files.BASE + "/jobs/after-reattach")[0], 404)
            self.assertEqual(self.cli("file", "list", files.REPO)["version"], 2)
            self.assertEqual(self.cli("file", "history", files.REPO, "record"), history)
            self.assertEqual(self.cli("audit", "verify"), audit)
            self.assertEqual(inventory(lower), lower_before)
            self.assertEqual(inventory(detached), before[index])

        self.assertEqual((disk.stat().st_dev, disk.stat().st_ino), identity)
        self.assertEqual([inventory(root) for root in roots], before)
        self.assertTrue(volume()["online"])
        self.assertEqual(self.process.pid, server_pid)
        self.check_snapshot(1, {"record": old})
        self.check_snapshot(2, {"record": current})
        self.upload(incoming)
        digest = sha256(incoming).hexdigest()
        self.assertEqual((disk / digest[:2] / digest).read_bytes(), incoming)
        status, receipt = self.publish(change)
        self.assertEqual((status, receipt["version"]), (200, 3))
        committed = self.cli("audit", "verify")
        self.assertEqual(committed["head"]["seq"], audit["head"]["seq"] + 1)
        # The startup check must not register the lower directory as a new volume.
        self.stop(self.process)
        membership = (primary / ".pkgpod-volumes.json").read_bytes()
        with self.expose_lower_tree(disk, lower):
            refused = subprocess.run(self.command(self.volumes), capture_output=True, timeout=files.TIMEOUT)
            self.assertEqual(refused.returncode, 1)
            self.assertIn(b"all registered data volumes must be configured", refused.stderr)
        self.assertEqual((primary / ".pkgpod-volumes.json").read_bytes(), membership)
        self.start()
        self.assertEqual(self.publish(change), (200, receipt))
        self.assertEqual(self.cli("audit", "verify"), committed)
        self.assertEqual([v["version"] for v in self.cli("version", "list", files.REPO)], [3, 2, 1])
        self.check_snapshot(1, {"record": old})
        self.check_snapshot(2, {"record": current})
        self.check_snapshot(3, {"queued": staged})
        self.assertEqual(inventory(lower), lower_before)

    def test_cutover_directory(self):
        # Exercise an isolated object root on the selected filesystem. Only
        # rename the newly created child, never an existing directory or mount.
        base = options.cutover_dir.resolve(strict=True)
        self.stop(self.process)
        with tempfile.TemporaryDirectory(prefix="pkgpod-cutover-", dir=base) as tmp:
            disk = Path(tmp) / "objects"
            parked = Path(tmp) / "offline"
            disk.mkdir()
            device = disk.stat().st_dev
            self.volumes.append(disk)
            self.start()
            try:
                self.verify_media_cycle(disk, lambda: disk.rename(parked), lambda: parked.rename(disk))
                self.assertEqual(base.stat().st_dev, device)
            finally:
                self.stop(self.process)
        print(f"Cutover directory OK: {base} device {os.major(device)}:{os.minor(device)} "
              "(path simulation only, no unmount)")

    def test_physical_volume(self):
        # Opt-in only. The operator manages mounting. Never operate on raw devices.
        mount = options.physical_volume.resolve(strict=True)
        device = removable(mount)
        self.assertNotEqual(mount.stat().st_dev, self.root.stat().st_dev)
        with open("/dev/tty", "r") as reader, open("/dev/tty", "w") as terminal:
            def confirm(prompt):
                print(prompt, file=terminal, flush=True)
                self.assertEqual(reader.readline().strip(), "YES")

            confirm(f"Type YES to create a temporary test directory at {mount}.")
            root = Path(tempfile.mkdtemp(prefix="pkgpod-physical-", dir=mount))
            print(f"Test path {root}", file=terminal, flush=True)
            disk = root / "objects"
            disk.mkdir()
            self.stop(self.process)
            self.volumes.append(disk)
            self.start()
            marker = (disk / ".pkgpod-volume").read_bytes()
            self.assertTrue(marker)

            def detach():
                confirm("Cleanly unmount and disconnect the test device, then type YES.")
                self.assertFalse(mount.is_mount())
                self.assertFalse(device.exists())
                self.assertFalse(root.exists())

            def attach():
                confirm(f"Remount the same device at {mount}, then type YES.")
                removable(mount)
                self.assertEqual((disk / ".pkgpod-volume").read_bytes(), marker)

            self.verify_media_cycle(disk, detach, attach)
            self.stop(self.process)
            print(f"Test complete. Files remain in {root}.", file=terminal, flush=True)

    def verify_media_cycle(self, disk, detach, attach):
        primary = self.root / "data/objects"
        roots = [primary, *sorted(v.resolve() for v in self.volumes)]
        index = roots.index(disk.resolve())
        self.cli("repo", "create", files.REPO)
        bodies = (f"history-{i}".encode() for i in range(1024))
        old = next(body for body in bodies if int(sha256(body).hexdigest()[:16], 16) % len(roots) == index)
        self.upload(old)
        sha = sha256(old).hexdigest()
        self.assertEqual((disk / sha[:2] / sha).read_bytes(), old)
        self.assertEqual(self.publish({"base": 0, "request_id": "before",
                                      "put": [files.entry("record", old)], "delete": []})[0], 200)
        change = {"base": 1, "request_id": "after", "put": [], "delete": ["record"]}
        audit = self.cli("audit", "verify")
        detach()
        status, _, data = self.request("GET", "/api/v1/diagnostics")
        self.assertEqual(status, 200)
        state = json.loads(data)["volumes"][index]
        self.assertFalse(state["attached"] or state["online"])
        self.assertEqual(state["usable_bytes"], 0)
        self.download("record", 1, expected_status=500)
        self.assertEqual(self.request("PUT", "/api/v1/blobs", b"unavailable",
                                     {"Content-Type": "application/octet-stream"})[0], 500)
        self.assertEqual(self.publish(change)[0], 500)
        self.assertEqual(self.cli("audit", "verify"), audit)
        self.assertEqual(self.cli("file", "list", files.REPO)["version"], 1)
        self.assertFalse(disk.exists())
        attach()
        # A remount can change the kernel's device number. Reopen by persistent marker.
        self.restart()
        self.check_snapshot(1, {"record": old})
        status, receipt = self.publish(change)
        self.assertEqual((status, receipt["version"]), (200, 2))
        self.assertEqual(self.publish(change), (status, receipt))
        self.check_snapshot(1, {"record": old})
        self.check_snapshot(2, {})

    def test_media_cycle_fixture(self):
        disk = self.add_temporary_filesystem()
        parked = disk.parent / "offline"
        self.verify_media_cycle(disk, lambda: disk.rename(parked), lambda: parked.rename(disk))
        with self.assertRaises(ValueError):
            removable(disk)

    def test_volumes(self):
        self.cli("repo", "create", files.REPO)
        status, _, body = self.request("GET", "/metrics")
        self.assertEqual(status, 200)
        def diagnostics():
            status, _, data = self.request("GET", "/api/v1/diagnostics")
            self.assertEqual(status, 200)
            return json.loads(data)
        initial = diagnostics()
        self.assertEqual([v["filesystem_index"] for v in initial["volumes"]], [0, 0, 0])
        self.assertTrue(all(v["attached"] and v["online"] and not v["reserve_blocked"]
                            for v in initial["volumes"]))
        self.assertEqual(initial["cache"], dict(online=True, limit_bytes=3, hits=0, misses=0, fallbacks=0))
        self.assertIn(b"pkgpod_cache_limit_bytes 3", body)
        for index in range(3):
            self.assertIn(f'pkgpod_volume_reserve_bytes{{index="{index}"}} 1048576'.encode(), body)
        # These payloads fall into the three distinct SHA-256 placement buckets.
        values = {"one": b"abc", "two": b"foo", "three": b"xyz"}
        publish = ["file", "publish", files.REPO, "--expected-version", "0",
                   "--request-id", "first"]
        for name, payload in values.items():
            local = self.root / name
            local.write_bytes(payload)
            publish.extend(["--put", f"{name}={local}"])
        self.assertEqual(self.cli(*publish)["version"], 1)
        hashes = {k: sha256(v).hexdigest() for k, v in values.items()}
        roots = [self.root / "data/objects", *self.volumes]

        def check_placement():
            locations = []
            for name, digest in hashes.items():
                paths = [disk / digest[:2] / digest for disk in roots]
                copies = [path for path in paths if path.is_file()]
                self.assertEqual(len(copies), 1)
                self.assertEqual(copies[0].read_bytes(), values[name])
                locations.append(copies[0].parent.parent)
            self.assertCountEqual(locations, roots)
            return locations

        before = check_placement()
        cdir = self.cache / ".pkgpod-cache"
        self.assertFalse(list(cdir.iterdir()))
        self.assertEqual(self.download("two", 1, "1-1", 206)[0], b"o")
        cached = cdir / hashes["two"]
        self.assertEqual(cached.read_bytes(), b"foo")
        self.volumes.reverse()
        self.restart()
        self.assertEqual(check_placement(), before)
        self.assertEqual(self.download("two", 1)[0], b"foo")
        cached.write_bytes(b"bad")
        self.assertEqual(self.download("two", 1)[0], b"foo")
        self.assertEqual(cached.read_bytes(), b"foo")
        self.assertEqual(self.download("three", 1)[0], b"xyz")
        self.assertFalse(cached.exists())
        self.assertEqual((cdir / hashes["three"]).read_bytes(), b"xyz")
        self.assertEqual(sum(p.stat().st_size for p in cdir.iterdir()), 3)
        self.assertEqual(diagnostics()["cache"], dict(online=True, limit_bytes=3, hits=1, misses=2, fallbacks=0))
        detached = self.root / "detached-cache"
        self.cache.rename(detached)
        self.assertEqual(self.download("two", 1)[0], b"foo")
        self.assertEqual(diagnostics()["cache"], dict(online=False, limit_bytes=3, hits=1, misses=2, fallbacks=1))
        detached.rename(self.cache)
        self.upload(values["two"])
        self.assertEqual(check_placement(), before)

        # Online backup collects all three roots and excludes SSD copies.
        backup = self.root / "backup"
        report = subprocess.check_output([
            options.bin, "--json", "backup", "--data-dir", self.root / "data", "--output", backup,
            *[arg for disk in self.volumes for arg in ("--volume", disk)]], timeout=files.TIMEOUT)
        result = json.loads(report)
        self.assertEqual((result["objects"], result["object_bytes"]), (3, 9))
        verified = subprocess.check_output([options.bin, "--json", "verify-backup", "--input", backup],
                                           timeout=files.TIMEOUT)
        self.assertEqual(json.loads(verified), result)

        # Delete-only operations have no new blob writes. The catalog must
        # still reject the version and its job if any canonical root changed.
        disk = self.volumes[0]
        parked = self.root / "parked"
        disk.rename(parked)
        disk.mkdir()
        absent = [v for v in diagnostics()["volumes"] if not v["online"]]
        self.assertEqual(len(absent), 1)
        self.assertFalse(absent[0]["attached"])
        # The missing mountpoint now looks like an empty, writable directory.
        # Ingest must not install an object there or register a new identity.
        status, _, _ = self.request("PUT", "/api/v1/blobs", b"during-replacement",
                                    {"Content-Type": "application/octet-stream"})
        self.assertEqual(status, 500)
        self.assertFalse(list(disk.iterdir()))
        change = {"request_id": "remove-one", "base": 1, "put": [], "delete": ["one"]}
        def remove_one():
            return self.request("POST", f"/api/v1/repos/{files.REPO}/publish",
                                json.dumps(change), {"Content-Type": "application/json"})
        self.assertEqual(remove_one()[0], 500)
        self.assertEqual(self.request("GET", f"/api/v1/repos/{files.REPO}/jobs/remove-one")[0], 404)
        self.assertFalse(list(disk.iterdir()))
        disk.rmdir()
        parked.rename(disk)
        self.assertEqual(json.loads(remove_one()[2])["version"], 2)
        self.assertEqual(self.download("one", 1)[0], values["one"])

        # Only use disposable data. An empty replacement directory must not
        # become the configured storage root, even across a server restart.
        self.stop(self.process)
        disk = self.volumes[0]
        parked = self.root / "parked"
        disk.rename(parked)
        for enabled in (self.volumes, self.volumes[1:]):
            result = subprocess.run(self.command(enabled), capture_output=True, timeout=files.TIMEOUT)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(disk.exists())
        disk.mkdir()
        result = subprocess.run(self.command(self.volumes), capture_output=True, timeout=files.TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(disk.iterdir()))
        disk.rmdir()
        parked.rename(disk)
        self.start()
        for name, data in values.items():
            self.assertEqual(self.download(name, 1)[0], data)

        # Offline GC traverses canonical volumes once. A missing cache
        # must neither block collection nor affect its reference set.
        for data in [b"unreferenced-a", b"unreferenced-b"]:
            self.upload(data)
            digest = sha256(data).hexdigest()
            paths = [v / digest[:2] / digest for v in roots]
            orphan, = [path for path in paths if path.exists()]
            os.utime(orphan, (10, 10))
        self.stop(self.process)
        before = {p.name: p.read_bytes() for p in cdir.iterdir()}
        self.assertTrue(before)
        self.cache.rename(detached)
        command = [options.bin, "--json", "cleanup", "--data-dir", self.root / "data",
                   *[arg for disk in self.volumes for arg in ("--volume", disk)]]
        plan = json.loads(subprocess.check_output([*command, "--plan"], timeout=files.TIMEOUT))
        self.assertEqual(plan["objects"], 2)
        subprocess.check_call([*command, "--apply", plan["digest"]], timeout=files.TIMEOUT,
                              stdout=subprocess.DEVNULL)
        self.assertFalse(self.cache.exists())
        detached.rename(self.cache)
        self.assertEqual(before, {p.name: p.read_bytes() for p in cdir.iterdir()})
        check_placement()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    media = parser.add_mutually_exclusive_group()
    media.add_argument("--physical-volume", type=Path,
                       help="interactive check on a dedicated, mounted USB test disk")
    media.add_argument("--cutover-dir", type=Path,
                       help="run only the short isolated directory test on a mounted filesystem")
    options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    if options.client_bin:
        options.client_bin = options.client_bin.resolve(strict=True)
    files.options = options
    if options.cutover_dir:
        if not options.cutover_dir.is_dir():
            parser.error("--cutover-dir requires an existing scratch directory")
        tests = unittest.TestSuite([Volumes("test_cutover_directory")])
    else:
        tests = unittest.TestSuite([Volumes("test_volumes"), Volumes("test_movement_preview"),
                                    Volumes("test_cross_filesystem_detach_and_reattach"),
                                    Volumes("test_media_cycle_fixture")])
    if options.physical_volume:
        tests.addTest(Volumes("test_physical_volume"))
    # Keep system startup settings and saved CLI profiles out of disposable servers.
    with tempfile.TemporaryDirectory(prefix="pkgpod-volume-settings-") as home:
        config = Path(home) / "startup.toml"
        config.write_text("version = 1\n")
        for key in list(os.environ):
            if key.startswith("PKGPOD_"):
                del os.environ[key]
        os.environ.update(HOME=home, XDG_CONFIG_HOME=home, PKGPOD_CONFIG=str(config))
        if not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful():
            raise SystemExit(1)
