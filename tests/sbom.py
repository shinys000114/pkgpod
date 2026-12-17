# SPDX-License-Identifier: AGPL-3.0-only
"""Bundle SBOM and dependency evidence. CYCLONEDX_SCHEMA optionally points to
the official local bom-1.6.schema.json for a jsonschema validation pass.
"""
from hashlib import sha256
import json
import os
from pathlib import Path

import files
import registry


CARGO = b"""
version = 4
[[package]]
name = "cli"
version = "1.0.0"
dependencies = ["helper 2.0.0", "other"]
[[package]]
name = "helper"
version = "1.0.0"
[[package]]
name = "helper"
version = "2.0.0"
[[package]]
name = "other"
version = "3.0.0"
"""
NUGET = {"version": 1, "dependencies": {
    "net8.0": {
        "App": {"type": "Direct", "resolved": "2.0.0", "dependencies": {"Lib": "[1.0, 2.0)"}},
        "Lib": {"type": "Transitive", "resolved": "1.5.1"},
    },
    "net9.0": {"Lib": {"type": "Direct", "resolved": "2.0.1"}},
}}
NPM = {"name": "site", "version": "4.0.0", "dependencies": {"helper": "^1.0.0"},
       "devDependencies": {"compiler": "1.2.3"}}


class Sbom(registry.Fixture):
    def publish_files(self, values, base):
        args = []
        for i, (path, value) in enumerate(values.items()):
            item = self.root / f"input-{i}"
            item.write_bytes(value)
            args.extend(["--put", f"{path}={item}"])
        self.cli("file", "publish", "builds", "--expected-version", str(base),
                 "--request-id", f"build-{base}", *args)

    def setUp(self):
        super().setUp()
        self.cli("repo", "create", "builds")

    def test_pinned_evidence_and_export(self):
        content = {"rust/Cargo.lock": CARGO, "web/package.json": json.dumps(NPM).encode(),
                   "dotnet/packages.lock.json": json.dumps(NUGET).encode(),
                   "shared/tool.bin": b"uninspected content"}
        self.publish_files(content, 0)
        bundle = self.cli("bundle", "create", "release", "--pin", "builds@1")
        self.publish_files({"web/package.json": b'{"name":"other-version"}'}, 1)

        bom = self.cli("bundle", "sbom", "release")
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        if os.getenv("CYCLONEDX_SCHEMA"):
            import jsonschema
            jsonschema.validate(bom, json.loads(Path(os.environ["CYCLONEDX_SCHEMA"]).read_bytes()))
        props = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
        self.assertEqual(props["pkgpod:bundle-sha256"], bundle["digest"])
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        nodes = {c["bom-ref"]: c for c in bom["components"]}
        self.assertEqual(len(nodes), len(bom["components"]))
        found = {c["name"]: c["hashes"][0]["content"] for c in nodes.values() if c["type"] == "file"}
        self.assertEqual(found, {k: sha256(v).hexdigest() for k, v in content.items()})
        edges = {(nodes[e["ref"]]["name"], nodes[ref]["name"], nodes[ref].get("version"))
                 for e in bom["dependencies"] for ref in e["dependsOn"]}
        self.assertEqual(edges, {("cli", "helper", "2.0.0"), ("cli", "other", "3.0.0"),
                                 ("App", "Lib", "1.5.1"), ("site", "helper", None),
                                 ("site", "compiler", None)})
        report = self.cli("bundle", "dependencies", "release")
        self.assertEqual(report["digest"], bundle["digest"])
        self.assertEqual(len(report["relations"]), 5)
        dep = next(d for d in report["relations"] if d["kind"] == "devDependencies")
        self.assertEqual((dep["state"], dep["requirement"], dep["resolved_version"]),
                         ("declared", "1.2.3", None))
        summary = self.run_tool(files.options.bin, "--server", self.url,
                                "bundle", "dependencies", "release")
        self.assertIn("web/package.json", summary)
        self.assertIn("declared", summary)

        target = self.root / "test report.cdx.json"
        receipt = self.cli("bundle", "sbom", "release", "-o", target)
        self.assertEqual(receipt["digest"], bundle["digest"])
        self.assertEqual(json.loads(target.read_bytes()), bom)
        self.cli("bundle", "sbom", "release", "-o", target, status=2)
        self.assertEqual(json.loads(target.read_bytes()), bom)

    def test_reverse_dependencies_and_references(self):
        self.publish_files({"Cargo.lock": CARGO, "package.json": json.dumps(NPM).encode(),
                            "packages.lock.json": json.dumps(NUGET).encode()}, 0)
        self.cli("bundle", "create", "first", "--pin", "builds@1")
        self.publish_files({"package.json": b'{"name":"new"}'}, 1)
        self.cli("bundle", "create", "second", "--pin", "builds@2")
        self.cli("channel", "promote", "stable", "--bundle", "second", "--expected-generation", "0")
        impact = self.cli("bundle", "impact", "first", "--dependency", "helper")
        self.assertEqual(impact["locked"][0]["resolved_version"], "2.0.0")
        self.assertEqual(impact["locked"][0]["manifest_sha256"], sha256(CARGO).hexdigest())
        self.assertEqual(impact["declared_candidates"][0]["requirement"], "^1.0.0")
        selected = self.cli("bundle", "impact", "first", "--dependency", "lib",
                            "--ecosystem", "nuget", "--resolved-version", "1.5.1")
        self.assertEqual(selected["locked"][0]["from"], "App")
        refs = self.cli("bundle", "impact", "first", "--sha256", sha256(CARGO).hexdigest())
        self.assertEqual({(row["bundle"], row["pin"]["version"]) for row in refs["references"]},
                         {("first", 1), ("second", 2)})
        self.assertEqual(refs["channels"], [{"channel": "stable", "bundle": "second", "generation": 1}])
        self.assertEqual(refs["unchecked_pins"], 0)

    def test_license_evidence_review_and_draft(self):
        pkg = json.dumps(dict(NPM, license="MIT OR Apache-2.0")).encode()
        published = {"web/package.json": pkg, "web/LICENSE-MIT": b"Copyright Example",
                     "web/NOTICE.txt": "공급자 고지".encode(),
                     "Cargo.toml": b'[package]\nname="tool"\nlicense="MIT AND BSD-3-Clause"',
                     "pyproject.toml": b'[project]\nname="app"\nlicense="GPL-2.0-only WITH Classpath-exception-2.0"',
                     "unknown/package.json": b'{"name":"unknown"}', "app.bin": b"binary"}
        self.publish_files(published, 0)
        frozen = self.cli("bundle", "create", "first", "--pin", "builds@1")
        self.publish_files({"web/LICENSE-MIT": b"changed"}, 1)
        review = self.root / "review.json"
        review.write_text(json.dumps({"digest": frozen["digest"], "usage": "external", "decisions": [
            {"repo": "builds", "path": "web/package.json", "sha256": sha256(pkg).hexdigest(),
             "reviewer": "Maintainer", "conclusion": "MIT", "basis": "Selected per web/LICENSE-MIT"}]}))
        draft = self.root / "draft.txt"
        args = ["bundle", "licenses", "first", "--usage", "external", "--review", review, "-o", draft]
        report = self.cli(*args)
        by_path = {item["path"]: item for item in report["declarations"]}
        self.assertEqual((report["unknown"], report["awaiting_review"], report["other_files"]), (1, 3, 1))
        self.assertEqual(by_path["web/package.json"]["review"]["conclusion"], "MIT")
        self.assertEqual(by_path["web/package.json"]["expression"]["operator"], "OR")
        self.assertEqual(by_path["Cargo.toml"]["expression"]["operator"], "AND")
        self.assertEqual(by_path["pyproject.toml"]["expression"]["operator"], "WITH")
        self.assertEqual(report["license_counts"]["MIT OR Apache-2.0"], 1)
        self.assertIn("Copyright Example", draft.read_text())
        self.assertIn("공급자 고지", draft.read_text())
        self.assertIn(frozen["digest"], draft.read_text())
        self.cli(*args, status=2)
        self.cli("bundle", "licenses", "first", "--review", review, status=2)
        self.cli("bundle", "create", "second", "--pin", "builds@2")
        self.cli("bundle", "licenses", "second", "--usage", "external", "--review", review, status=2)

    def test_custom_field_revisions_are_pinned(self):
        fields = self.root / "fields.json"
        app = self.root / "demo"
        app.write_bytes(b"published")
        product = {"key": "org.product", "target": "bundle", "title": "제품", "revision": 1,
                   "type": "enum", "values": ["alpha", "beta"], "value": "alpha", "searchable": True}
        devices = {"key": "org.models", "target": "file_version", "title": "장비", "revision": 1,
                   "type": "multi_enum", "values": ["a", "b"], "value": ["a"], "searchable": True,
                   "path": "bin/app", "sha256": sha256(app.read_bytes()).hexdigest()}
        date = {"key": "org.until", "target": "repository_version", "title": "지원", "revision": 1,
                "type": "date", "value": "2028-02-29"}
        enabled = dict(date, key="org.enabled", type="boolean", value=True, searchable=True)
        count = dict(date, key="org.count", type="integer", value=37, searchable=True)
        text = dict(date, key="org.ticket", type="string", value="REL-12")
        values = [product, devices, date, enabled, count, text]
        fields.write_text(json.dumps({"schema_version": 1, "custom_fields": values}))
        self.cli("file", "publish", "builds", "--expected-version", "0", "--request-id", "one",
                 "--attributes", fields, "--put", f"bin/app={app}")
        before = self.cli("bundle", "create", "one", "--pin", "builds@1")
        product.update(revision=2, value="beta")
        fields.write_text(json.dumps({"schema_version": 1, "custom_fields": [product]}))
        self.cli("file", "publish", "builds", "--expected-version", "1", "--request-id", "two",
                 "--attributes", fields)
        self.cli("bundle", "create", "two", "--pin", "builds@2")
        first = self.cli("bundle", "attributes", "one")
        second = self.cli("bundle", "attributes", "two")
        offline = self.root / "offline"
        self.cli("bundle", "export", "one", "--output", offline)
        self.cli("bundle", "verify", offline, "--digest", before["digest"])
        obj = offline / "objects" / first["sources"][0]["sha256"]
        self.assertEqual(json.loads(obj.read_bytes()), first["sources"][0]["document"])
        self.assertEqual(first["digest"], before["digest"])
        self.assertNotEqual(first["sources"][0]["sha256"], second["sources"][0]["sha256"])
        original = first["sources"][0]["document"]["custom_fields"][0]
        self.assertEqual((original["revision"], original["value"]), (1, "alpha"))
        self.assertEqual(second["sources"][0]["document"]["custom_fields"][0], product)
        self.assertEqual(self.cli("bundle", "attributes", "two", "--filter", "org.product=alpha")["sources"], [])
        matches = self.cli("bundle", "attributes", "one", "--filter", "org.models=a")["sources"]
        self.assertEqual(matches[0]["document"]["custom_fields"], [devices])
        for term in ("org.enabled=true", "org.count=37"):
            match = self.cli("bundle", "attributes", "one", "--filter", term)["sources"]
            self.assertEqual(len(match), 1)
        self.assertEqual(self.cli("bundle", "attributes", "one", "--filter", "org.ticket=REL-12")["sources"], [])
        for bad in (dict(product, value="other"), dict(product, revision=0), dict(product, key="system.status"),
                    dict(date, value="2027-02-29"), dict(devices, value=["a", "a"]), devices):
            fields.write_text(json.dumps({"schema_version": 1, "custom_fields": [bad]}))
            self.cli("file", "publish", "builds", "--expected-version", "2", "--request-id", "bad",
                     "--attributes", fields, status=2)
        self.assertEqual(self.cli("file", "list", "builds")["version"], 2)

    def test_unresolved_lock_and_malformed_manifest(self):
        self.publish_files({"Cargo.lock": CARGO.replace(b"helper 2.0.0", b"helper")}, 0)
        self.cli("bundle", "create", "ambiguous", "--pin", "builds@1")
        relations = self.cli("bundle", "dependencies", "ambiguous")["relations"]
        unresolved = next(d for d in relations if d["dependency"] == "helper")
        self.assertEqual(unresolved["state"], "unresolved")
        self.assertIsNone(unresolved["resolved_version"])
        impact = self.cli("bundle", "impact", "ambiguous", "--dependency", "helper")
        self.assertEqual(impact["unresolved"], [unresolved])
        self.assertEqual(impact["locked"], [])
        bom = self.cli("bundle", "sbom", "ambiguous")
        self.assertEqual(sum(len(edge["dependsOn"]) for edge in bom["dependencies"]), 1)
        self.publish_files({"package.json": b'{"dependencies":'}, 1)
        self.cli("bundle", "create", "broken", "--pin", "builds@2")
        target = self.root / "partial.cdx.json"
        self.cli("bundle", "sbom", "broken", "-o", target, status=2)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    registry.main(Sbom)
