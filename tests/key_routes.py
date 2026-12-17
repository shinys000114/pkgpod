#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise route changes and a two-certificate rotation in a disposable archive."""
import argparse
import json
from hashlib import sha256
import os
from pathlib import Path
import shlex
import subprocess
import unittest
from urllib.parse import urlsplit

import apt
import files


class KeyRoutes(files.Files):
    api = apt.Apt.api
    publish = apt.Apt.publish
    public = apt.Apt.public

    def fingerprints(self, ring):
        home = self.root / "gnupg"
        home.mkdir(mode=0o700, exist_ok=True)
        listing = subprocess.check_output(
            ["gpg", "--homedir", home, "--batch", "--no-options", "--with-colons", "--show-keys"],
            input=ring, timeout=15,
        )
        return [line.split(":")[9] for line in listing.decode().splitlines() if line.startswith("fpr:")]

    def refresh(self, phase, guide, ring):
        expected = [guide["distribution"]["fingerprint"]]
        if guide["extra_fingerprint"]:
            expected.append(guide["extra_fingerprint"])
        self.assertCountEqual(self.fingerprints(ring), expected)
        root = self.root / phase
        config = apt.apt_config(root)
        target = root / "local.asc"
        target.write_bytes(ring)
        stanza, = [shlex.split(cmd)[1] for cmd in guide["commands"] if cmd.startswith("echo ")]
        repo = guide["distribution"]["repo"]
        keyring = f"/etc/apt/keyrings/pkgpod-{repo}.asc"
        self.assertIn(keyring, stanza)
        stanza = stanza.replace(keyring, str(target))
        (root / "etc/sources.list").write_text(stanza + "\n")
        env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C", NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        for args in (["update"], ["download", "pkgpod-route=1.0-1"]):
            subprocess.run(["apt-get", *args], cwd=root, env=env, timeout=60, check=True)
        self.assertEqual((root / self.filename).read_bytes(), self.package)

    def check_defaults(self, cfg, keys):
        paths = ["/_key.asc", "/key.asc", "/keys/first/key.asc"]
        for mask in range(8):
            config = dict(cfg, host_key=bool(mask & 1), repo_key=bool(mask & 2),
                          central_key=bool(mask & 4), key_routes=None)
            self.api("repos/archive/distribution", config)
            guide = self.api("repos/archive/install")
            urls = []
            for i, path in enumerate(paths):
                status, _, data = self.request("GET", path)
                if mask & (1 << i):
                    self.assertEqual(status, 200)
                    self.assertEqual(self.fingerprints(data), [keys[0]["fingerprint"]])
                    urls.append(self.url + path)
                else:
                    self.assertEqual(status, 404)
            self.assertEqual(guide["key_urls"], urls)
            self.assertEqual(guide["key_url"], urls[0] if urls else None)
            self.assertEqual(bool(guide["commands"]), bool(urls))

        # A second signer on this host cannot use the first signer's common route.
        config.update(key="second", prefix="child", host_key=False)
        for expected in ["/child/key.asc", "/keys/second/key.asc", None]:
            self.api("repos/child/distribution", config)
            guide = self.api("repos/child/install")
            self.assertEqual(guide["distribution"]["fingerprint"], keys[1]["fingerprint"])
            self.assertEqual(guide["key_url"], self.url + expected if expected else None)
            self.assertEqual(self.fingerprints(self.public("/_key.asc")), [keys[0]["fingerprint"]])
            if expected:
                self.refresh("child-" + expected.split("/")[1], guide, self.public(expected))
            else:
                self.assertEqual(guide["commands"], [])
            if config["repo_key"]:
                config["repo_key"] = False
            else:
                config["central_key"] = False

    def check_history(self, snapshots):
        history = self.cli("distribution", "history", "archive")
        self.assertEqual(history, self.api("repos/archive/distribution/history"))
        self.assertEqual([row["active"] for row in history], [True]+[False]*(len(history)-1))
        self.assertTrue(all(row["available"] for row in history))
        proofs = []
        for release, index, ring in snapshots:
            gen = release["generation"]
            row, = [r for r in history if r["generation"] == gen]
            self.assertEqual(row["version"], release["config"]["version"])
            self.assertEqual(row["fingerprint"], release["fingerprint"])
            self.assertEqual(row["sha256"], sha256(index).hexdigest())
            output = self.root / (gen + ".json")
            self.cli("distribution", "export-proof", "archive", "--generation", gen, "--output", output)
            proof = json.loads(output.read_bytes())
            self.assertEqual(proof, {"certificate": ring.decode(), "inrelease": index.decode()})
            proofs.append((row, output))
        return proofs

    def check_retired_suite(self, release, index, ring):
        generation = release["generation"]
        suite = "stable-backports"
        history = self.cli("distribution", "history", "archive", "--suite", suite)
        self.assertEqual(history, self.api("repos/archive/distribution/history?suite=" + suite))
        row, = history
        self.assertEqual(row["generation"], generation)
        self.assertFalse(row["active"])
        self.assertEqual(row["fingerprint"], release["fingerprint"])
        self.assertEqual(row["sha256"], sha256(index).hexdigest())
        output = self.root / (generation + "-backports.json")
        self.cli("distribution", "export-proof", "archive", "--generation", generation,
                 "--suite", suite, "--output", output)
        proof = json.loads(output.read_bytes())
        self.assertEqual(proof, {"certificate": ring.decode(), "inrelease": index.decode()})
        self.assertEqual(proof, self.api(f"repos/archive/distribution/proof/{generation}?suite={suite}"))
        return row, output

    def verify_offline(self, proofs):
        # The server is stopped. Verify the old bytes with two independent clients.
        for row, output in proofs:
            proof = json.loads(output.read_bytes())
            verify = ["verify-apt-proof", "--input", output, "--fingerprint", row["fingerprint"], "--sha256"]
            self.assertTrue(self.cli(*verify, row["sha256"])["verified"])
            self.cli(*verify, "0"*64, status=1)
            self.cli(*verify[:-2], "0"*40, "--sha256", row["sha256"], status=1)
            home = self.root / "gnupg"
            keyring = subprocess.check_output(["gpg", "--homedir", home, "--batch", "--dearmor"],
                                              input=proof["certificate"].encode(), timeout=15)
            path = self.root / "verify.gpg"
            path.write_bytes(keyring)
            status = subprocess.check_output(["gpg", "--homedir", home, "--batch", "--no-options",
                                              "--no-default-keyring", "--keyring", path,
                                              "--status-fd", "1", "--verify", "-"], input=proof["inrelease"].encode(),
                                             timeout=15)
            self.assertIn(("VALIDSIG " + row["fingerprint"]).encode(), status)
            proof["inrelease"] = proof["inrelease"].replace("stable", "changed")
            output.write_text(json.dumps(proof))
            # A recomputed transport checksum cannot replace the signature.
            self.cli(*verify, sha256(proof["inrelease"].encode()).hexdigest(), status=1)

    def test_rotation(self):
        pub = "repos/archive/distribution"
        install = "repos/archive/install"
        ids = ["first", "second"]
        keys = [self.api("keys", {"id": name, "uid": name + " <local@example.test>"}) for name in ids]
        self.api("repos", {"name": "archive"})
        arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
        self.filename = f"pkgpod-route_1.0-1_{arch}.deb"
        self.package = apt.package(self.root, "pkgpod-route", arch, "test")
        self.publish("archive", {"stable/" + self.filename: self.package}, 0)
        host = urlsplit(self.url).netloc
        args = ["archive", "--version", "1", "--format", "deb", "--architecture", arch,
                "--key", "first", "--host", host, "--repo-key", "--host-key", "--central-key",
                "--host-key-name", "host.asc", "--host-key-alias", "legacy.asc",
                "--repo-key-name", "local.asc", "--central-key-alias", "old.asc", "--prefer-key", "repo"]
        preview = self.cli("distribution", "preview", *args)
        self.assertEqual(self.api("distributions"), [])
        self.assertEqual(preview["key_url"], self.url + "/local.asc")
        first = self.cli("distribution", "publish", *args, "--public")
        guide = self.cli("distribution", "install", "archive")
        self.assertEqual(preview["commands"], guide["commands"])
        config = first["config"]
        self.assertEqual(len(guide["key_urls"]), 5)
        ring = self.public("/legacy.asc")
        for path in guide["key_urls"]:
            status, headers, body = self.request("GET", urlsplit(path).path)
            self.assertEqual((status, body), (200, ring))
            self.assertEqual(headers["Content-Type"], "application/pgp-keys")
            self.assertEqual(headers["Cache-Control"], "no-store")
        self.refresh("before", guide, ring)
        signed = "/dists/stable/InRelease"
        snapshots = [(first, self.public(signed), ring)]
        routes = config["key_routes"]
        self.api(pub, dict(config, key_routes=dict(routes, repo_name="legacy.asc")), statuses=(400,))
        self.assertEqual(self.api(pub), first)
        self.api("repos", {"name": "child"})
        self.publish("child", {self.filename: self.package}, 0)
        other = dict(config, key="second", prefix="child")
        for action in ("install", "distribution"):
            issue = self.api("repos/child/" + action, other, statuses=(400,))
            self.assertIn("archive", issue["detail"])
        self.assertEqual(self.api(pub), first)
        self.check_defaults(config, keys)
        # One generation includes a second suite. Keep both original indexes
        # for comparison after its route and original signing key are retired.
        multi = self.api(pub, dict(config, additional_suites=["stable-backports"]))
        snapshots.append((multi, self.public(signed), ring))
        backports = self.public("/dists/stable-backports/InRelease")
        self.assertNotEqual(backports, snapshots[-1][1])
        routes.update(extra_key="second", transition_until="2030-01-15")
        self.api(pub, config)
        snapshots.append((self.api(pub), self.public(signed), ring))
        both = self.public("/legacy.asc")
        self.assertEqual(both.count(b"BEGIN PGP PUBLIC KEY BLOCK"), 2)
        self.assertEqual(both, self.public("/local.asc"))
        self.assertEqual(self.api(install)["extra_fingerprint"], keys[1]["fingerprint"])
        self.refresh("overlap", self.api(install), both)
        config["key"] = "second"
        routes["extra_key"] = "first"
        self.api(pub, config)
        self.assertEqual(self.public("/host.asc"), both)
        self.refresh("switched", self.api(install), both)
        routes.update(extra_key="", transition_until="")
        config.update(repo_key=False)
        self.api(pub, config)
        self.assertEqual(self.api(install)["key_url"], self.url + "/host.asc")
        self.assertEqual(self.request("GET", "/local.asc")[0], 404)
        new = self.public("/legacy.asc")
        self.assertNotEqual(new, ring)
        self.assertEqual(new.count(b"BEGIN PGP PUBLIC KEY BLOCK"), 1)
        self.refresh("after", self.api(install), new)
        config.update(host_key=False)
        self.api(pub, config)
        self.assertEqual(self.api(install)["key_url"], self.url + "/keys/second/key.asc")
        # The archive and the key directory may have distinct authorities.
        central = "localhost:" + str(self.port)
        pin = "/keys/by-fingerprint/" + keys[0]["fingerprint"] + ".asc"
        routes.update(central_host=central, pinned_keys=[k["fingerprint"] for k in keys])
        self.api(install, dict(config, key_routes=dict(routes, central_host="invalid/path")), statuses=(400,))
        self.api(install, dict(config, key_routes=dict(routes, pinned_keys=["1"*40])), statuses=(400,))
        preview = self.api(install, config)
        self.assertEqual(preview["key_url"], "http://" + central + "/keys/second/key.asc")
        self.api(pub, config)
        guide = self.api(install)
        self.assertEqual(guide["key_url"], preview["key_url"])
        self.assertNotIn(pin, " ".join(guide["commands"]))
        for path, expected in [(pin, ring), ("/keys/second/key.asc", new), ("/keys/second/old.asc", new)]:
            self.assertEqual(self.request("GET", path)[0], 404)
            status, headers, body = self.request("GET", path, headers={"Host": central})
            self.assertEqual((status, body), (200, expected))
            self.assertEqual(headers["Content-Type"], "application/pgp-keys")
        self.assertEqual(self.request("GET", signed, headers={"Host": central})[0], 404)
        self.refresh("independent", guide, body)
        config.update(central_key=False)
        routes.update(manual="Collect the keyring from the release desk.")
        self.api(pub, config)
        for path in (pin, "/keys/second/key.asc"):
            self.assertEqual(self.request("GET", path, headers={"Host": central})[0], 404)
        snapshots.append((self.api(pub), self.public(signed), new))
        proofs = self.check_history(snapshots)
        proofs.append(self.check_retired_suite(multi, backports, ring))
        # Only use the newly generated test identity inside this temporary catalog.
        self.stop(self.process)
        self.verify_offline(proofs)
        data = self.root / "data"
        source = data / "keys/private/first.pgp"
        command = [files.options.bin, "--json", "import-signing-key", "--data-dir", data,
                   "--id", "restored", "--file", source, "--fingerprint"]
        for key, code in [(1, 1), (0, 0), (0, 1)]:
            result = subprocess.run([*command, keys[key]["fingerprint"]], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, code)
            if code == 0:
                self.assertEqual(json.loads(result.stdout), dict(keys[0], id="restored"))
            else:
                self.assertEqual(json.loads(result.stderr)["code"], "key_import_failed")
        self.start()
        self.assertIn(dict(keys[0], id="restored"), self.api("keys"))
        guide = self.api(install)
        self.assertEqual(guide["distribution"]["config"], config)
        self.assertEqual(guide["distribution"]["fingerprint"], keys[1]["fingerprint"])
        self.assertIsNone(guide["key_url"])
        self.assertEqual(guide["commands"], [])
        for path in ("/legacy.asc", "/host.asc", "/keys/second/old.asc", "/local.asc"):
            self.assertEqual(self.request("GET", path, headers={"Host": host})[0], 404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options = parser.parse_args()
    files.options.client_bin = None
    result = unittest.TextTestRunner(verbosity=2).run(KeyRoutes("test_rotation"))
    raise SystemExit(not result.wasSuccessful())
