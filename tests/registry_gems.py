# SPDX-License-Identifier: AGPL-3.0-only
"""Real RubyGems and Bundler resolve a local pair of gems."""
import shutil

import registry


class Gems(registry.Fixture):
    def test_install(self):
        files = {}
        for name in ("pod-core", "pod-wrapper"):
            (self.root / f"{name}.rb").write_text(f"# {name}\n")
            dependency = "" if name == "pod-core" else "s.add_runtime_dependency 'pod-core', '= 1.2.0'"
            (self.root / "input.gemspec").write_text(f"""
Gem::Specification.new do |s|
  s.name = '{name}'
  s.version = '1.2.0'
  s.summary = 'pkgpod fixture'
  s.authors = ['Fixture']
  s.files = ['{name}.rb']
  s.license = 'MIT'
  {dependency}
end
""")
            self.run_tool("gem", "build", "input.gemspec")
            archive = self.root / f"{name}-1.2.0.gem"
            files[archive.name] = archive.read_bytes()
            archive.unlink()

        base = self.distribute("gems", files)
        (self.root / "Gemfile").write_text(f"source '{base}'\ngem 'pod-wrapper', '1.2.0'\n")
        command = (["bundle"] if shutil.which("bundle") else
                   ["ruby", "-rbundler", "-rbundler/cli", "-e", "Bundler::CLI.start(ARGV)", "--"])
        self.run_tool(*command, "lock", env={"BUNDLE_DISABLE_VERSION_CHECK": "true",
                                            "BUNDLE_USER_HOME": str(self.root / "bundler")})
        self.assertIn("pod-core (= 1.2.0)", (self.root / "Gemfile.lock").read_text())
        self.run_tool("gem", "install", "--remote", "--clear-sources", "--source", base,
                      "--no-document", "--install-dir", "installed", "pod-wrapper")
        for filename, raw in files.items():
            self.assertEqual((self.root / "installed/cache" / filename).read_bytes(), raw)


if __name__ == "__main__":
    registry.main(Gems)
