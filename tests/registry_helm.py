#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Package a signed Helm chart and verify a fresh repository download."""

import json
import registry
import files


class Helm(registry.Fixture):
    def test_classic(self):
        chart = self.root / "sample"
        chart.mkdir()
        gpg_home = self.root / "gpg"
        gpg_home.mkdir(mode=0o700)
        uid = "Fixture <helm@example.test>"
        gpg = ("gpg", "--batch", "--homedir", gpg_home)
        self.run_tool(*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                      "--quick-generate-key", uid, "rsa2048", "sign", "1d")
        self.run_tool(*gpg, "--output", "private.gpg", "--export-secret-keys", uid)
        self.run_tool(*gpg, "--output", "public.gpg", "--export", uid)
        versions = {"1.2.3": "1.2.3", "1.2": "1.2.0", "1": "1.0.0"}
        content = {}
        for label in versions:
            (chart / "Chart.yaml").write_text(
                f"apiVersion: v2\nname: sample\nversion: '{label}'\nappVersion: '1.10'\n"
            )
            self.run_tool("helm", "package", chart, "--sign", "--key", "Fixture",
                          "--keyring", "private.gpg")
            for ext in ("", ".prov"):
                name = f"sample-{label}.tgz{ext}"
                content[name] = (self.root / name).read_bytes()
        url = self.distribute("helm", {"staging/" + k: v for k, v in content.items()})
        status, _, body = self.request("GET", "/helm/index.yaml")
        self.assertEqual(status, 200)
        entries = json.loads(body)["entries"]["sample"]
        if not (files.options.group or files.options.proxy):
            (chart / "Chart.yaml").write_text("apiVersion: v2\nname: sample\nversion: 1.2.0\n")
            self.run_tool("helm", "package", chart)
            name = "sample-1.2.0.tgz"
            self.reject_revision("helm", "staging/" + name, (self.root / name).read_bytes(),
                                 "Duplicate chart version for sample")
            self.assertEqual(self.request("GET", "/helm/index.yaml")[2], body)
        self.assertEqual([(e["version"], e["urls"]) for e in entries],
                         [(v, [f"charts/sample-{v}.tgz"]) for v in versions])
        self.run_tool("helm", "repo", "add", "local", url)
        self.run_tool("helm", "repo", "update")
        results = json.loads(self.run_tool("helm", "search", "repo", "local/sample", "-o", "json"))
        self.assertEqual((results[0]["version"], results[0]["app_version"]), ("1.2.3", "1.10"))
        target = self.root / "received"
        target.mkdir()
        for version in versions.values():
            self.run_tool("helm", "pull", "local/sample", "--version", version, "--verify",
                          "--prov", "--keyring", "public.gpg", "--destination", target)
        for path, expected in content.items():
            self.assertEqual((target / path).read_bytes(), expected)


if __name__ == "__main__":
    registry.main(Helm)
