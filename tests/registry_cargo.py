#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Package a tiny crate, then resolve and compile it via a local sparse index."""
import os
from pathlib import Path

import registry


class Cargo(registry.Fixture):
    def test_sparse_registry(self):
        self.sparse("cargo")

    def test_host_root(self):
        self.sparse("")

    def sparse(self, prefix):
        home = self.root / "cargo-home"
        env = {"CARGO_HOME": str(home), "CARGO_NET_RETRY": "0",
               "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
               "CARGO_TARGET_DIR": str(self.root / "target"), "CARGO_NET_OFFLINE": "false"}
        library = self.root / "library"
        (library / "src").mkdir(parents=True)
        (library / "Cargo.toml").write_text(
            '[package]\nname = "pod-fixture"\nversion = "1.2.3"\nedition = "2021"\n'
            '[features]\nclient = []\n'
        )
        (library / "src/lib.rs").write_text(
            '#[cfg(feature = "client")]\npub fn message() -> &\'static str { "from pkgpod" }\n'
        )
        self.run_tool("cargo", "package", "--offline", "--no-verify", "--allow-dirty",
                      cwd=library, env=env)
        raw = (self.root / "target/package/pod-fixture-1.2.3.crate").read_bytes()
        base = self.distribute("cargo", {"inbox/library.crate": raw}, prefix=prefix)
        consumer = self.root / "consumer"
        (consumer / ".cargo").mkdir(parents=True)
        # Copy the whole install snippet, as the console copy button does.
        snippet = "\n".join(self.api("repos/cargo/install")["commands"])
        self.assertIn(f'index = "sparse+{base}"', snippet)
        self.assertIn("cargo search --registry pkgpod", snippet)
        (consumer / ".cargo/config.toml").write_text(snippet)
        (consumer / "Cargo.toml").write_text(
            '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2021"\n'
            '[dependencies]\n'
            'pod-fixture = { version = "1", registry = "pkgpod", features = ["client"] }\n'
        )
        (consumer / "src").mkdir()
        (consumer / "src/main.rs").write_text('fn main() { println!("{}", pod_fixture::message()); }\n')
        output = self.run_tool("cargo", "search", "--registry", "pkgpod", "pod_fixture",
                               cwd=consumer, env=env)
        self.assertIn('pod-fixture = "1.2.3"', output)
        self.assertEqual(self.run_tool("cargo", "run", "--quiet", cwd=consumer, env=env).strip(),
                         "from pkgpod")
        cached, = home.glob("registry/cache/*/pod-fixture-1.2.3.crate")
        self.assertEqual(cached.read_bytes(), raw)


if __name__ == "__main__":
    registry.main(Cargo)
