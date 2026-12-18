#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline product inventory, SPDX 2.3 and dependency review for one locked build."""

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
from urllib.parse import quote

import notices
from candidate import digest, require

ROOT = notices.ROOT
CRATES = "registry+https://github.com/rust-lang/crates.io-index"
# Source roots in the published crates, not an assertion of static linkage.
NATIVE = {"libsqlite3-sys": "sqlite3", "aws-lc-sys": "aws-lc",
          "liblzma-sys": "xz", "zstd-sys": "zstd"}


def choice(pkg):
    declared = pkg["license"]
    require(declared, f"review undeclared licence: {pkg['name']}")
    if pkg["name"] == "cx448":
        return {"selected": "BSD-3-Clause", "basis": "Cargo.toml and source-checked supplement for 0.1.1",
                "additional_terms": ["MIT", "BSD-3-Clause"]}
    if (pkg["name"], pkg["version"], declared) == ("crc24", "0.1.6", "MIT/Apache-2.0"):
        return {"selected": "MIT", "basis": "notices/crc24-0.1.6.txt"}
    if " OR " in declared or "/" in declared:
        return {"selected": None, "basis": "review alternatives in the original texts"}
    return {"selected": declared, "basis": "all declared terms apply"}


def inventory(target, client_only):
    graph = notices.build_graph(target, client_only)
    lock = ROOT / "Cargo.lock"
    checksums = {(p["name"], p["version"], p["source"]): p.get("checksum")
                 for p in tomllib.loads(lock.read_text())["package"] if "source" in p}
    packages, versions, holds = {}, {}, []
    for ident, node in graph.items():
        pkg = node["package"]
        name, version = pkg["name"], pkg["version"]
        item = packages[ident] = {
            "name": name, "version": version, "workspace": node["workspace"],
            "via": sorted(node["via"]), "example_path": node["path"],
            "direct": any(graph[p]["workspace"] for p in node["via"]),
            "features": sorted(node["features"]), "links": pkg["links"],
            "declared": pkg["license"], "choice": choice(pkg),
            "source": pkg["source"] or "workspace", "repository": pkg["repository"],
            "build_script": any("custom-build" in t["kind"] for t in pkg["targets"]),
        }
        if node["workspace"]:
            continue
        require(pkg["source"] == CRATES, f"{ident}: review new source {pkg['source']}")
        checksum = checksums[name, version, pkg["source"]]
        require(checksum, f"{ident}: missing checksum")
        item["sha256"] = checksum
        versions.setdefault(name, []).append(version)
        item["notices"] = {p.as_posix(): hashlib.sha256(b).hexdigest()
                           for p, b in notices.texts(pkg)}
        if name in NATIVE:
            source = Path(pkg["manifest_path"]).parent / NATIVE[name]
            require(source.is_dir(), f"{ident}: review native sources")
            item["native_sources"] = NATIVE[name]
        if name == "cx448":
            require(version == "0.1.1" and item["declared"] == "BSD-3-Clause"
                    and checksum == notices.CX448["crate_sha256"],
                    f"{ident}: review crate against upstream sources")
            item["upstream_review"] = dict(notices.CX448)
            # Only the pinned source and all five reviewed texts resolve the
            # attribution hold. This does not grant release approval.
            expected = {"cx448-0.1.1.txt": notices.CX448["supplement_sha256"],
                        **notices.CX448["additional_texts"]}
            if item["notices"] != {"notices/" + k: v for k, v in expected.items()}:
                holds.append(f"{ident}: incomplete or changed derivative notices")
    assets = {}
    if not client_only:
        for module in (ROOT / "crates/server/src").rglob("*.rs"):
            for path in re.findall(r'include_(?:str|bytes)!\s*\(\s*"(?:\.\./)+(web/src/public/[^"]+)"',
                                   module.read_text()):
                assets[path] = digest(ROOT / path)
        for path in sorted((ROOT / "web/dist").rglob("*")):
            if path.is_file():
                assets[path.relative_to(ROOT).as_posix()] = digest(path)
        assets["web/pnpm-lock.yaml"] = digest(ROOT / "web/pnpm-lock.yaml")
        assets["notices/aptly.txt"] = digest(ROOT / "notices/aptly.txt")
    for package in packages.values():
        # Include features, incoming paths, provenance and the complete notice map.
        evidence = json.dumps(package, sort_keys=True, separators=(",", ":")).encode()
        package["evidence_sha256"] = hashlib.sha256(evidence).hexdigest()
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]
    return {
        "format": 1, "variant": "cli" if client_only else "server", "target": target,
        "cargo_lock_sha256": digest(lock), "project": workspace["repository"],
        "root": "pkgpod v" + workspace["version"], "packages": packages,
        "assets": assets, "parallel_versions": {k: v for k, v in versions.items() if len(v) > 1},
        "scope": "Cargo normal edges excluding proc macros; verify native linkage, runtime and assets separately",
        "review": {
            "AGPL-3.0-only": {"status": "pending", "known_holds": holds,
                              "check": "corresponding source, notices, rights and network source offer"},
            "GPL-3.0-only": {"status": "future", "check": "contributor permissions and GPL compatibility"},
            "Apache-2.0": {"status": "future", "check": "permissions, patents and retained third-party terms",
                           "separate_terms": [k for k, p in packages.items() if p["declared"] == "MPL-2.0"]},
        },
    }


def changes(old, new):
    for field in ("format", "target", "variant"):
        require(old[field] == new[field], f"incompatible baseline: {field}")
    result = {}
    if old["cargo_lock_sha256"] != new["cargo_lock_sha256"]:
        result["cargo_lock_sha256"] = [old["cargo_lock_sha256"], new["cargo_lock_sha256"]]
    for category in ("packages", "assets", "parallel_versions"):
        before, after = old[category], new[category]
        changed = {}
        for key in sorted(before.keys() | after.keys()):
            if key not in before:
                changed[key] = {"added": after[key]}
            elif key not in after:
                changed[key] = {"removed": before[key]}
            elif before[key] != after[key]:
                if category == "packages":
                    a, b = before[key], after[key]
                    changed[key] = {k: [a.get(k), b.get(k)] for k in sorted(a.keys() | b.keys())
                                    if a.get(k) != b.get(k)}
                else:
                    changed[key] = {"before": before[key], "after": after[key]}
        if changed:
            result[category] = changed
    return result


def exceptions(records, data, today):
    require(isinstance(records, list), "expected list of exceptions")
    result = []
    for record in records:
        for field in ("package", "target", "variant", "reviewer", "reason", "evidence",
                      "reviewed", "expires", "exit_condition"):
            require(isinstance(record.get(field), str) and record[field].strip(),
                    f"missing exception field: {field}")
        require(all(record[k] == data[k] for k in ("target", "variant")), "wrong exception scope")
        require(record["package"] in data["packages"], "unknown or obsolete exception")
        reviewed = date.fromisoformat(record["reviewed"])
        expires = date.fromisoformat(record["expires"])
        review_on = date.fromisoformat(record.get("review_on", record["expires"]))
        require(reviewed <= today and reviewed < review_on <= expires, "invalid exception dates")
        item = data["packages"][record["package"]]
        stale = [key for key, expected in (("cargo_lock_sha256", data["cargo_lock_sha256"]),
                                           ("evidence_sha256", item["evidence_sha256"]))
                 if record.get(key) != expected]
        days = (expires - today).days
        remaining = (review_on - today).days
        if days <= 0:
            state = "expired"
        elif stale:
            state = "stale"
        elif remaining <= 0:
            state = "review_required"
        elif remaining <= 30:
            state = "due"
        else:
            state = "active"
        result.append(dict(record, days_left=days, review_on=review_on.isoformat(),
                           days_to_review=remaining, stale_fields=stale, state=state))
    return result


def decisions(records, data, today):
    """Bind human findings to the reviewed graph and notice bytes."""
    require(isinstance(records, list), "expected list of decisions")
    seen = set()
    for row in records:
        for key in ("target", "variant", "cargo_lock_sha256"):
            require(data[key] == row[key], f"stale review: {key}")
        package = row["package"]
        require(package in data["packages"] and package not in seen, "unknown or duplicate decision")
        seen.add(package)
        item = data["packages"][package]
        require(row["evidence_sha256"] == item["evidence_sha256"], f"changed evidence: {package}")
        require(date.fromisoformat(row["reviewed"]) <= today, "future review")
        require(row["decision"] in ("accept", "hold"), "expected accept or hold")
        for key in ("purpose", "maintenance", "reviewer", "tests", "basis", "terms",
                    "AGPL-3.0-only", "GPL-3.0-only", "Apache-2.0"):
            require(isinstance(row.get(key), str) and row[key].strip(), f"missing review field: {key}")
        if item["name"] in data["parallel_versions"]:
            require(isinstance(row.get("parallel_cost"), str) and row["parallel_cost"].strip(),
                    "review duplicate versions")
    return records


def spdx(data, binary_sha, commit, epoch):
    packages = data["packages"]
    ids = {key: f"SPDXRef-Package-{i}" for i, key in enumerate(sorted(packages))}
    title = f"pkgpod-{data['variant']}-{data['target']}-{commit}"
    created = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": title, "documentNamespace": f"{data['project']}/sbom/{title}/{binary_sha}",
        "creationInfo": {"creators": ["Tool: pkgpod-supply-1"], "created": created},
        "comment": data["scope"], "packages": [],
        "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                           "relatedSpdxElement": ids[data["root"]]}],
    }
    for key in sorted(packages):
        item = packages[key]
        name, version = item["name"], item["version"]
        declared = item["declared"]
        if "/" in declared:
            require(declared == "MIT/Apache-2.0", f"review legacy expression: {declared}")
            declared = "MIT OR Apache-2.0"
        pkg = {
            "SPDXID": ids[key], "name": name, "versionInfo": version,
            "licenseDeclared": declared, "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION", "filesAnalyzed": False,
            "downloadLocation": "NOASSERTION",
        }
        sha = item.get("sha256")
        if key == data["root"]:
            sha = binary_sha
            pkg["sourceInfo"] = f"{data['project']}/tree/{commit}"
            pkg["primaryPackagePurpose"] = "APPLICATION"
        elif item["workspace"]:
            pkg["downloadLocation"] = f"{data['project']}/tree/{commit}"
        else:
            pkg["downloadLocation"] = f"https://crates.io/api/v1/crates/{name}/{version}/download"
            pkg["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER",
                                    "referenceType": "purl", "referenceLocator": f"pkg:cargo/{name}@{quote(version)}"}]
        if sha:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha}]
        doc["packages"].append(pkg)
        for parent in item["via"]:
            doc["relationships"].append({"spdxElementId": ids[parent], "relationshipType": "DEPENDS_ON",
                                         "relatedSpdxElement": ids[key]})
    return doc


def write(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, sort_keys=True, ensure_ascii=False)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--client-only", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--exceptions", type=Path)
    parser.add_argument("--decisions", type=Path)
    parser.add_argument("--as-of", type=date.fromisoformat, default=date.today())
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--epoch", type=int)
    args = parser.parse_args()
    data = inventory(args.target, args.client_only)
    reports = {"REVIEW.json": data}
    if args.binary or args.commit or args.epoch is not None:
        require(args.binary and args.epoch is not None and
                re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", args.commit or ""),
                "SPDX requires --binary, --commit and --epoch")
        data.update(commit=args.commit, binary_sha256=digest(args.binary))
        reports["SPDX.json"] = spdx(data, data["binary_sha256"], args.commit, args.epoch)
    if args.baseline:
        reports["CHANGES.json"] = changes(json.loads(args.baseline.read_bytes()), data)
    if args.decisions:
        reports["DECISIONS.json"] = decisions(json.loads(args.decisions.read_bytes()), data, args.as_of)
    if args.exceptions:
        rows = exceptions(json.loads(args.exceptions.read_bytes()), data, args.as_of)
        reports["EXCEPTIONS.json"] = rows
        for row in rows:
            print(row["package"], row["state"], row["review_on"], row["expires"],
                  ",".join(row["stale_fields"]), row["exit_condition"])
    args.output.mkdir(parents=True, exist_ok=True)
    for name, report in reports.items():
        write(args.output / name, report)
    require(not any(r["decision"] == "hold" for r in reports.get("DECISIONS.json", [])),
            "dependency review on hold")
    require(all(r["state"] in ("active", "due") for r in reports.get("EXCEPTIONS.json", [])),
            "expired, stale or overdue dependency exceptions require review")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as error:
        sys.exit(f"supply: {error}")
