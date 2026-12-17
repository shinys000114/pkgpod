#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Mirror many signed APT paths on loopback, with actual HTTP request accounting.

Vary --records and --suites to exercise larger catalogs. The bulk index
reuses one real .deb across many paths, so this measures metadata and
recovery, not network throughput or a full distribution's footprint.
"""
import argparse
from email.utils import formatdate
import gzip
from hashlib import sha256
import io
import json
import lzma
import os
from pathlib import Path
import subprocess
import time
import unittest
from urllib.parse import urlsplit

import apt
import apt_all
import files


class LargeMirror(apt_all.AptAll):
    def timing(self, phase, start):
        report = f"{phase} {time.monotonic() - start:.2f}s"
        try:
            status = Path(f"/proc/{self.process.pid}/status").read_text()
        except OSError:
            pass
        else:
            for line in status.splitlines():
                if line.startswith("VmHWM:"):
                    report += f", server peak RSS {line.split(':')[1].strip()}"
        print(report, flush=True)

    def package_record(self, name, component="main", arch=None):
        arch = arch or self.native
        path = f"pool/{component}/{name}_1.0-1_{arch}.deb"
        payload = apt.package(self.root, name, arch, arch)
        self.content[path] = payload
        record = (f"Package: {name}\nVersion: 1.0-1\nArchitecture: {arch}\n"
                  f"Filename: {path}\nSize: {len(payload)}\n"
                  f"SHA256: {sha256(payload).hexdigest()}\n\n")
        return path, record.encode()

    def bulk_index(self, count, padding):
        data = apt.package(self.root, "pkgpod-bulk", self.native, "bulk")
        digest = sha256(data).hexdigest()
        description = b"Description: " + b"x" * padding + b"\n\n"
        index = io.BytesIO()
        for n in range(count):
            path = f"pool/bulk/{n:06}.deb"
            self.content[path] = data
            index.write((f"Package: pkgpod-bulk\nVersion: 1.0-1\nArchitecture: {self.native}\n"
                         f"Filename: {path}\nSize: {len(data)}\nSHA256: {digest}\n").encode())
            index.write(description)
        return index.getvalue()

    def sign(self, suite, indexes, inconsistent=False):
        components = " ".join(sorted({c for c, _ in indexes}))
        arches = " ".join(sorted({a for _, a in indexes}))
        release = (f"Date: {formatdate(usegmt=True)}\nSuite: {suite}\nComponents: {components}\nArchitectures: {arches}\n"
                   "Acquire-By-Hash: yes\nSHA256:\n")
        for (component, arch), plain in indexes.items():
            directory = f"{component}/binary-{arch}"
            # Sign all three checksums. Serve only the immutable compressed
            # paths. Clients must receive the correct reconstructed plain file.
            alternate = plain.replace(b"1.0-1", b"1.0-2", 1) if inconsistent else plain
            variants = {"": plain, ".gz": gzip.compress(plain, mtime=0),
                        ".xz": lzma.compress(alternate, preset=1)}
            for ext, body in variants.items():
                digest = sha256(body).hexdigest()
                release += f" {digest} {len(body)} {directory}/Packages{ext}\n"
                if ext:
                    self.content[f"dists/{suite}/{directory}/by-hash/SHA256/{digest}"] = body
        self.content[f"dists/{suite}/InRelease"] = subprocess.check_output(
            [*self.gpg, "--clearsign"], input=release.encode(), timeout=30)

    def indexes_requested(self):
        return [p for p in self.requests if "/by-hash/" in p or "/Packages" in p]

    def packages_requested(self):
        return [p for p in self.requests if p.endswith(".deb")]

    def cli_selection(self, host, selected):
        key = self.root / "upstream.asc"
        key.write_text(self.armor)
        # A proxy may carry a package larger than the historical 256 MiB
        # object cap without transferring its payload during registration.
        size = 257 << 20
        h = sha256()
        block = bytes(1 << 20)
        for _ in range(257):
            h.update(block)
        descriptor = (f"Package: pkgpod-jumbo\nVersion: 1.0-1\nArchitecture: {self.native}\n"
                      f"Filename: pool/main/jumbo.deb\nSize: {size}\nSHA256: {h.hexdigest()}\n\n")
        self.sign("jumbo", {("main", self.native): descriptor.encode()})
        self.requests.clear()
        result = self.cli("source", "create", "small", "--mode", "proxy", "--public",
                          "--url", self.upstreams[0], "--format", "deb", "--prefix", "small",
                          "--host", host, "--key", "origin", "--key-armor", key, "--repo-key",
                          "--suite", "stable", "--architecture", self.native,
                          "--component", "main", "--additional-suite", "noble",
                          "--additional-suite", "jumbo",
                          "--apt-selection", "noble:main,universe:amd64,arm64")
        self.assertGreater(result["bytes"], size)
        self.assertEqual(self.packages_requested(), [])
        self.assertEqual(result["input"]["config"]["apt_selections"], [selected])
        guide = self.cli("distribution", "install", "small", "--suite", "noble", "--deb822")
        instructions = "\n".join(guide["commands"])
        self.assertIn("Components: main universe\n", instructions)
        self.assertIn("Architectures: amd64 arm64\n", instructions)
        legacy = "\n".join(guide["apt_commands"]["noble"])
        self.assertIn(" arch=amd64,arm64]", legacy)
        self.assertIn(" noble main universe", legacy)

        root = self.root / "selected"
        config = apt.apt_config(root)
        keyring = root / "key.asc"
        keyring.write_bytes(self.public("/small/key.asc"))
        stanza = instructions.split("<<'EOF'\n", 1)[1].split("\nEOF", 1)[0]
        (root / "etc/sources.list.d/selected.sources").write_text(
            stanza.replace("/etc/apt/keyrings/pkgpod-small.asc", str(keyring)) + "\n")
        env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C", NO_PROXY="127.0.0.1",
                   no_proxy="127.0.0.1")
        name = f"pkgpod-universe-{self.native}"
        for args in [["update"], ["download", name + "=1.0-1"]]:
            run = subprocess.run(["apt-get", *args], cwd=root, env=env, timeout=60,
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(run.returncode, 0, run.stdout)
            self.assertNotIn("Failed to fetch", run.stdout)
        filename = f"{name}_1.0-1_{self.native}.deb"
        self.assertEqual((root / filename).read_bytes(), self.content["pool/universe/" + filename])

    def test_large_mirror(self):
        count, suites, padding = files.options.records, files.options.suites, files.options.padding
        host = urlsplit(self.url).netloc
        others = ["noble", "bulk", *[f"archive-{n}" for n in range(suites - 3)]]
        native = ("main", self.native)
        path, first = self.package_record("pkgpod-first")
        for suite in ["stable", *others[2:]]:
            self.sign(suite, {native: first})
        selected = dict(suite="noble", components=["main", "universe"],
                        architectures=["amd64", "arm64"])
        noble = {(c, a): self.package_record(f"pkgpod-{c}-{a}", c, a)[1]
                 for c in selected["components"] for a in selected["architectures"]}
        # Neither the extra component nor the extra architecture is selected.
        extra_path, noble["extras", "amd64"] = self.package_record("pkgpod-extras", "extras", "amd64")
        other_arch, noble["main", "riscv64"] = self.package_record("pkgpod-other", arch="riscv64")
        self.sign("noble", noble)
        bulk = self.bulk_index(count, padding)
        self.sign("bulk", {native: bulk})
        config = dict(version=0, format="deb", suite="stable", additional_suites=others,
                      components=["main"], architectures=[self.native], apt_selections=[selected],
                      key="origin", host=host, prefix="large", host_key=False, repo_key=True,
                      central_key=False)
        source = dict(name="large", mode="mirror", url=self.upstreams[0],
                      interval=0, key_armor=self.armor, config=config)
        for invalid in ([selected, selected], [dict(selected, suite="unknown")],
                        [dict(selected, components=[])], [dict(selected, architectures=[])]):
            self.api("sources", dict(source, config=dict(config, apt_selections=invalid)),
                     statuses=(400,))
        too_many = ["noble", *[f"extras-{n}" for n in range(127)]]
        self.api("sources", dict(source, config=dict(config, additional_suites=too_many)),
                 statuses=(400,))
        self.assertFalse(self.requests)
        started = time.monotonic()
        imported = self.api("sources", source)
        self.timing("Cold import", started)
        self.assertEqual((imported["version"], imported["files"]), (1, count + 5))
        self.assertEqual(len(self.packages_requested()), 6)
        requested = self.indexes_requested()
        self.assertFalse(any("/extras/" in p or "/binary-riscv64/" in p for p in requested))
        big = [p for p in requested if p.startswith("dists/bulk/")]
        self.assertEqual(len(big), 2)
        self.assertTrue(all("/by-hash/SHA256/" in p for p in big))
        for p in big:
            self.assertEqual(self.public("/large/" + p), self.content[p])
        actual = self.public(f"/large/dists/bulk/main/binary-{self.native}/Packages")
        self.assertEqual(sha256(actual).digest(), sha256(bulk).digest())
        print(f"APT mirror: {suites} suites, {count + 5} paths, {len(bulk)} expanded index bytes, "
              "6 package downloads", flush=True)
        del actual, bulk
        last = f"pool/bulk/{count - 1:06}.deb"
        self.assertEqual(self.public("/large/" + last), self.content[last])
        for excluded in (extra_path, other_arch):
            self.assertEqual(self.request("GET", "/large/" + excluded)[0], 404)
        self.shared_key = self.public("/large/key.asc")
        publication = self.api("repos/large/distribution")
        self.check_clients("client", {"large": "repo"}, {"large": publication},
                           {"large": {Path(path).name: self.content[path]}})
        self.cli_selection(host, selected)

        # Revalidate signed releases, but do not download unchanged indexes or blobs.
        self.requests.clear()
        route = "sources/large/sync"
        started = time.monotonic()
        self.assertEqual(self.api(route, {"version": 1})["version"], 1)
        self.timing("Unchanged sync", started)
        self.assertEqual(sum(p.endswith("/InRelease") for p in self.requests), suites)
        self.assertEqual(self.indexes_requested() + self.packages_requested(), [])
        self.assertEqual(self.api("repos/large/distribution"), publication)

        # Differing compressed variants must not expose even a partial update.
        old = self.public("/large/dists/stable/InRelease")
        saved, extra = self.package_record("pkgpod-saved")
        missing, tail = self.package_record("pkgpod-z-last")
        update = {native: first + extra + tail}
        self.sign("stable", update, inconsistent=True)
        self.api(route, {"version": 1}, statuses=(502,))
        self.assertEqual(self.public("/large/dists/stable/InRelease"), old)
        self.assertFalse(self.packages_requested())

        # Simulate an incomplete upload at the origin. Restart the local server
        # before retrying and require reuse of persisted objects and indexes.
        self.sign("stable", update)
        payload = self.content.pop(missing)
        self.requests.clear()
        self.api(route, {"version": 1}, statuses=(502,))
        self.assertCountEqual(self.packages_requested(), [saved, missing])
        self.assertEqual(self.public("/large/dists/stable/InRelease"), old)
        self.assertEqual(self.request("GET", "/large/" + saved)[0], 404)
        self.assertEqual(self.api("sources/large")["version"], 1)
        self.content[missing] = payload
        self.stop(self.process)
        self.start(port=self.port, isolate_sync=True)
        self.requests.clear()
        started = time.monotonic()
        # The scheduler must publish the exact same mount as a direct sync.
        # Exercise the child inventory pipe, including the old 300k row boundary.
        job = self.cli("queue", "sync", "large", "--expected-version", "1",
                       "--request-id", "resume")
        while job["state"] in ("queued", "running"):
            self.assertLess(time.monotonic() - started, 240, job)
            time.sleep(.5)
            job = self.cli("queue", "show", str(job["id"]))
        self.assertEqual(job["state"], "succeeded", job)
        self.assertEqual(job["result_version"], 2)
        self.assertEqual(len(job["attempts"]), 1)
        updated = self.api("sources/large")
        self.timing("Isolated resume after restart", started)
        self.assertEqual((updated["version"], updated["files"], updated["last_error"]),
                         (2, count + 7, ""))
        self.assertEqual(self.packages_requested(), [missing])
        self.assertEqual(self.indexes_requested(), [])
        for p in ("dists/stable/InRelease", saved, missing, last):
            status, _, data = self.request("GET", "/large/" + p, headers={"Host": host})
            self.assertEqual(status, 200, p)
            self.assertEqual(data, self.content[p])
        # Source identity must survive switching back from a child to direct sync.
        self.assertEqual(self.api(route, {"version": 2})["version"], 2)
        if count == 999993:
            # Cross the aggregate limit by exactly one path in a different index.
            overflow, record = self.package_record("pkgpod-overflow")
            self.sign("stable", {native: first + extra + tail + record})
            self.requests.clear()
            failure = self.api(route, {"version": 2}, statuses=(502,))
            self.assertIn("1000000", failure["message"])
            self.assertFalse(self.packages_requested())
            self.assertEqual(self.api("sources/large")["version"], 2)
            self.assertEqual(self.request("GET", "/large/" + overflow)[0], 404)
            self.assertEqual(self.public("/large/" + last), self.content[last])
            # Offline sizing must still report the complete over-limit selection.
            snapshot = self.root / "snapshot"
            for name, data in self.content.items():
                if name.startswith("dists/"):
                    target = snapshot / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            key = self.root / "snapshot.asc"
            key.write_text(self.armor)
            command = [files.options.bin, "--json", "inspect-apt", "--tree", snapshot,
                       "--key-armor", key, "--prefix", "large"]
            for suite in ["stable", *others]:
                spec = "main,universe:amd64,arm64" if suite == "noble" else f"main:{self.native}"
                command.extend(["--apt-selection", f"{suite}:{spec}"])
            result = subprocess.run(command, capture_output=True, timeout=240)
            self.assertEqual(result.returncode, 3, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["files"], 1_000_001)
            self.assertEqual(report["limit_exceeded"], ["file_count"])
            print("1,000,000 paths committed, 1,000,001 counted offline and refused online")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--client-bin", type=Path)
    parser.add_argument("--records", type=int, default=10001)
    parser.add_argument("--suites", type=int, default=17)
    parser.add_argument("--padding", type=int, default=0, help="extra bytes per bulk description")
    files.options = parser.parse_args()
    if not 1 <= files.options.records <= 999993 or not 3 <= files.options.suites <= 128:
        parser.error("choose 1–999993 bulk records and 3–128 suites")
    if (not 0 <= files.options.padding <= 4096
            or files.options.records * (files.options.padding + 256) > 512 << 20):
        parser.error("limit bulk metadata to 512 MiB and padding to 0–4096 bytes")
    result = unittest.TextTestRunner(verbosity=2).run(LargeMirror("test_large_mirror"))
    raise SystemExit(not result.wasSuccessful())
