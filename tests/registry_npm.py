#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Use npm pack, view and install against a loopback-only registry."""
import base64
import hashlib
import json

import registry


class Npm(registry.Fixture):
    def test_npm(self):
        work = self.root / "work"
        work.mkdir()
        env = {"npm_config_update_notifier": "false", "npm_config_fetch_retries": "0",
               "npm_config_cache": str(self.root / "cache"), "npm_config_ignore_scripts": "true",
               "npm_config_audit": "false", "npm_config_fund": "false"}
        tarballs = {}
        for name, version, dependencies in [
            ("@demo/lib", "1.2.0", {}),
            ("@demo/lib", "1.3.0", {}),
            ("@demo/lib", "2.0.0-beta.1", {}),
            ("sample-client", "1.0.0", {"@demo/lib": "^1.2.0"}),
        ]:
            doc = {"name": name, "version": version, "dependencies": dependencies}
            (work / "package.json").write_text(json.dumps(doc))
            packed = self.run_tool("npm", "pack", "--offline", "--json", cwd=work, env=env)
            path = work / json.loads(packed)[0]["filename"]
            tarballs["uploads/" + path.name] = path.read_bytes()
            path.unlink()

        url = self.distribute("npm", tarballs)
        env["npm_config_registry"] = url
        consumer = self.root / "consumer"
        consumer.mkdir()
        (consumer / "package.json").write_text('{"name":"consumer","private":true}')
        result = self.run_tool("npm", "search", "demo", "--json", cwd=consumer, env=env)
        terminal = self.run_tool("npm", "search", "demo", cwd=consumer, env=env)
        self.assertIn("@demo/lib", terminal)
        package, = json.loads(result)
        self.assertEqual((package["name"], package["version"]), ("@demo/lib", "1.3.0"))
        latest = self.run_tool("npm", "view", "@demo/lib", "version", "--json",
                               cwd=consumer, env=env)
        self.assertEqual(json.loads(latest), "1.3.0")
        self.run_tool("npm", "install", "sample-client", cwd=consumer, env=env)
        modules = consumer / "node_modules"
        doc = json.loads((modules / "@demo/lib/package.json").read_text())
        self.assertEqual(doc["version"], "1.3.0")
        record = json.loads((consumer / "package-lock.json").read_text())["packages"]
        for name, filename in [("@demo/lib", "demo-lib-1.3.0.tgz"),
                               ("sample-client", "sample-client-1.0.0.tgz")]:
            installed = record["node_modules/" + name]
            self.assertTrue(installed["resolved"].startswith(url))
            sha = hashlib.sha512(tarballs["uploads/" + filename]).digest()
            self.assertEqual(installed["integrity"], "sha512-" + base64.b64encode(sha).decode())


if __name__ == "__main__":
    registry.main(Npm)
