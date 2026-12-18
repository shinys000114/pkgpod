#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check declared HTTP routes and JSON models. With --bin, also call every operation."""

import argparse
from contextlib import contextmanager
from functools import partial
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from io import BytesIO
import json
import keyword
from pathlib import Path
import re
import secrets
import select
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SPEC = json.loads((ROOT / "api/openapi.json").read_text(encoding="utf-8"))


def resolve(node):
    """Only in-document references are used by this API."""
    if "$ref" not in node:
        return node
    ref = node["$ref"]
    assert ref.startswith("#/components/"), ref
    result = SPEC
    for key in ref[2:].split("/"):
        result = result[key]
    return result


def check_references(node):
    if isinstance(node, dict):
        resolve(node)
        for item in node.values():
            check_references(item)
    elif isinstance(node, list):
        for item in node:
            check_references(item)


def rust_type(schema):
    if "anyOf" in schema and "type" not in schema:
        value, null = schema["anyOf"]
        assert null == {"type": "null"}
        return f"Option<{rust_type(value)}>"
    kind = resolve(schema)["type"]
    if kind == "array":
        return f"Vec<{rust_type(schema['items'])}>"
    if kind == "object":
        return schema["$ref"].split("/")[-1]
    if kind == "boolean":
        return "bool"
    if kind == "integer":
        if schema.get("format") == "uint8":
            return "u8"
        if schema.get("format") == "uint32":
            return "u32"
        if schema.get("format") == "uint64":
            return "u64"
        if "maximum" in schema and schema["maximum"] < 2**32:
            return "u16" if schema["maximum"] < 2**16 else "u32"
        return "i64" if schema.get("format") == "int64" else "u64"
    assert kind == "string", schema
    return "String"


def check_models():
    # Parse the model's record! declarations rather than keeping a third list of fields.
    model = (ROOT / "crates/model/src/lib.rs").read_text()
    model += (ROOT / "crates/model/src/branding.rs").read_text()
    model += (ROOT / "crates/model/src/github.rs").read_text()
    model += (ROOT / "crates/model/src/projects.rs").read_text()
    model += (ROOT / "crates/model/src/centers.rs").read_text().split("pub struct CenterListing")[0]
    model += (ROOT / "crates/model/src/downloads.rs").read_text()
    model += (ROOT / "crates/model/src/identity.rs").read_text()
    model += (ROOT / "crates/model/src/delegation.rs").read_text()
    model += (ROOT / "crates/model/src/directory.rs").read_text()
    model += (ROOT / "crates/model/src/addresses.rs").read_text()
    model += (ROOT / "crates/model/src/distribution.rs").read_text()
    model += (ROOT / "crates/model/src/queue.rs").read_text()
    model += (ROOT / "crates/model/src/source.rs").read_text()
    model += (ROOT / "crates/model/src/requests.rs").read_text()
    model += (ROOT / "crates/model/src/releases.rs").read_text()
    model += (ROOT / "crates/model/src/merge.rs").read_text()
    model += (ROOT / "crates/model/src/refs.rs").read_text()
    model += (ROOT / "crates/model/src/standards.rs").read_text()
    model += (ROOT / "crates/model/src/trash.rs").read_text()
    model += (ROOT / "crates/model/src/gates.rs").read_text()
    model += (ROOT / "crates/model/src/jobs.rs").read_text()
    model += (ROOT / "crates/model/src/audit.rs").read_text()
    model += (ROOT / "crates/model/src/expiry.rs").read_text()
    model += (ROOT / "crates/model/src/fold.rs").read_text()
    model += (ROOT / "crates/model/src/alerts.rs").read_text()
    model += (ROOT / "crates/model/src/operations.rs").read_text().split("pub struct PreparedSync")[0]
    records = re.findall(r"record!\(\s*(\w+)\s*\{([^}]+)\}", model)
    assert records, "model record format changed"
    records += re.findall(r"pub struct (\w+)\s*\{([^}]+)\}", model)
    storage = (ROOT / "crates/storage/src/lib.rs").read_text()
    records += [("Blob", re.search(r"pub struct Blob\s*\{([^}]+)\}", storage)[1])]
    for name, body in records:
        actual = dict(re.findall(r"(\w+)\s*:\s*([\w<>]+)", body))
        schema = SPEC["components"]["schemas"][name]
        expected = {k: rust_type(v) for k, v in schema["properties"].items()}
        assert actual == expected, (name, actual, expected)
        optional = {"Delegation": {"team", "service", "prefixes", "packages", "publish_packages", "tools", "networks", "requests_per_minute", "mcp_concurrency", "mcp_utc_hours", "idle_seconds", "upload_bytes"}, "GroupInput": {"live_proxy", "write_target"}, "SourceInput": {"images", "files_mode"}, "DistributionInput": {"key_routes","apt_policy","additional_suites","apt_selections"}, "InstallGuide": {"apt_commands", "apt_deb822"}, "KeyRoutes": set(actual)}.get(name, set())
        assert set(schema.get("required", [])) == actual.keys() - optional, name
        assert schema["additionalProperties"] is False, name


REPOSITORY_TOKEN_OPS = set("""getInstallGuide listRepositoryProfiles searchFiles listReferences listRepositories getSettings listFiles fileHistory diffVersions
getUploadLimits getDownloadList previewFile downloadTar previewSelection selectChanges
downloadFile publishFiles beginUpload appendUpload finishUpload stageBlob previewBranchMerge
mergeBranch publishBranch rollback getOperation previewRollback saveRollback getPlan getReview
getGithubTarget reportGithubTarget applyPlan getAccess getRepositoryContext currentUser currentRequestContext logout listVersions foldDates previewFoldDates""".split())


def method_name(op):
    """Map camelCase operation IDs to Python methods, keeping acronyms together."""
    words = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", op)
    method = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", words).lower()
    assert method.isidentifier() and not keyword.iskeyword(method), op
    return method


def check_client_names(routes):
    # Some generators preserve case, others normalize it before emitting code.
    for normalize in (str.casefold, method_name):
        names = {}
        for op in routes:
            key = normalize(op)
            assert key not in names, f"{op} and {names[key]} both generate {key}"
            names[key] = op
    # New operations are additive. Keep the names and routes used by old clients.
    for line in (ROOT / "tests/openapi_ids.txt").read_text().splitlines():
        if line.startswith("#"):
            continue
        op, method, verb, path = line.split()
        assert op in routes and routes[op][:2] == (verb, path), line
        assert method_name(op) == method, line


def operations():
    schemes = SPEC["components"]["securitySchemes"]
    assert set(schemes) == {"session", "bearer", "repositoryToken"}
    cookie = schemes["session"]
    assert (cookie["type"], cookie["in"], cookie["name"]) == ("apiKey", "cookie", "pkgpod_session")
    for key in ("bearer", "repositoryToken"):
        assert (schemes[key]["type"], schemes[key]["scheme"]) == ("http", "bearer")
    # Extract explicit HTTP methods. Axum automatically handles HEAD on GET routes.
    source = (ROOT / "crates/server/src/lib.rs").read_text()
    prefix = re.search(r'\.nest\(\s*"([^"]+)"\s*,\s*api\b', source)[1]
    router = (ROOT / "crates/server/src/routes.rs").read_text()
    actual = set()
    for part in router.split(".route(")[1:]:
        path = re.match(r'\s*"([^"]+)"', part)[1]
        methods = re.findall(r"\b(get|post|put|patch|delete|head|options)\s*\(", part)
        assert methods, path
        for method in methods:
            assert (method, prefix + path) not in actual, (method, path)
            actual.add((method, prefix + path))
    # Public link endpoints live outside /api/v1. Exclude the submission HTML form.
    for path, method in re.findall(r'\.route\(\s*"(/(?:s/|r/[^"]+/)[^"]+)"\s*,\s*(\w+)\(', source):
        actual.add((method, path))
        if path.startswith("/r/"):
            actual.add((method, prefix + path))
    declared = {}
    for path, verbs in SPEC["paths"].items():
        for method, item in verbs.items():
            op = item["operationId"]
            if op.removesuffix("OnManagement") in {"getInvitation", "beginSubmission", "appendSubmission", "finishSubmission", "getSubmissionStatus"}:
                assert item["security"] == [{}, {"session": []}, {"bearer": []}], op
            elif op in {"health", "openapi", "login", "loginCli", "downloadShare", "oidcConfig", "startOidc", "finishOidc", "passkeyConfig", "startPasskeyLogin", "finishPasskeyLogin"}:
                assert item["security"] == [], op
            else:
                alternatives = [{"session": []}] if op == "decideDevice" else [{"session": []}, {"bearer": []}]
                if op in REPOSITORY_TOKEN_OPS:
                    alternatives.append({"repositoryToken": []})
                assert item.get("security", SPEC["security"]) == alternatives, op
                assert {"401", "403"} <= item["responses"].keys(), op
            if "requestBody" in item:
                body = item["requestBody"]
                assert body["required"] == (op not in {"logout", "approvePlan"}), op
                binary = op in {"stageBlob", "appendUpload", "appendSubmission", "appendSubmissionOnManagement"}
                assert set(body["content"]) == {"application/octet-stream" if binary else "application/json"}, op
            for response in item["responses"].values():
                for header in resolve(response).get("headers", {}).values():
                    assert resolve(header)["required"], op
            assert op not in declared, f"duplicate operationId {op}"
            parameters = [resolve(p) for p in item.get("parameters", [])]
            parameter_ids = {(p["in"], p["name"]) for p in parameters}
            assert len(parameter_ids) == len(parameters), f"duplicate parameter in {op}"
            headers = {p["name"]: p["required"] for p in parameters if p["in"] == "header"}
            ranges = op in {"downloadFile", "downloadShare", "inspectSubmission"}
            assert headers == ({"Range": False, "If-Range": False} if ranges else {}), op
            required = {p["name"] for p in parameters if p["in"] == "path" and p["required"]}
            assert set(re.findall(r"\{(\w+)\}", path)) == required, path
            declared[op] = (method, path, item)
    documented = {(method, path) for method, path, _ in declared.values()}
    assert actual == documented, f"missing {actual - documented}, extra {documented - actual}"
    assert REPOSITORY_TOKEN_OPS <= declared.keys()
    check_client_names(declared)
    return declared


def check_value(schema, value):
    """Check wire types, required fields and the constraints used in the examples below."""
    # OpenAPI 3.1 permits a schema to further constrain properties next to a $ref.
    if "$ref" in schema and "properties" in schema:
        check_value({"type": "object", "properties": schema["properties"]}, value)
    schema = resolve(schema)
    if "anyOf" in schema and "type" not in schema:
        return check_value(schema["anyOf"][int(value is None)], value)
    kind = schema["type"]
    types = {"object": dict, "array": list, "string": str, "integer": int,
             "null": type(None), "boolean": bool}
    assert type(value) is types[kind], (kind, type(value))
    if "enum" in schema:
        assert value in schema["enum"]
    if "not" in schema:
        assert value not in schema["not"]["enum"]
    if "const" in schema:
        assert value == schema["const"]
    if kind == "object":
        props = schema.get("properties", {})
        assert set(schema.get("required", [])) <= value.keys()
        if schema.get("additionalProperties") is False:
            assert value.keys() <= props.keys()
        for key in props.keys() & value.keys():
            check_value(props[key], value[key])
        if "oneOf" in schema:
            assert sum(accepts(branch, value) for branch in schema["oneOf"]) == 1
    if kind == "array":
        assert schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value))
        for entry in value:
            check_value(schema["items"], entry)
    if "pattern" in schema:
        assert re.fullmatch(schema["pattern"], value)
    if kind == "integer":
        assert schema.get("minimum", value) <= value <= schema.get("maximum", value)
        if "oneOf" in schema:
            def matches(rule):
                return rule.get("const", value) == value and (
                    rule.get("minimum", value) <= value <= rule.get("maximum", value)
                )
            assert sum(matches(rule) for rule in schema["oneOf"]) == 1


def accepts(schema, value):
    try:
        check_value(schema, value)
    except AssertionError:
        return False
    return True


def check_formats():
    def formats(path, constant):
        source = (ROOT / path).read_text()
        block = re.search(rf"const {constant}: &\[&str\] = &\[(.*?)\];", source, re.S)[1]
        return set(re.findall(r'"(\w+)"', block))

    schemas = SPEC["components"]["schemas"]
    hosted = schemas["DistributionInput"]
    shared = {"files", "deb", "rpm"}
    extra = formats("crates/registry/src/lib.rs", "FORMATS") | {"terraform"}
    cli = "crates/client/src/distribution.rs"
    assert formats(cli, "SHARED_FORMATS") == shared
    assert formats(cli, "REGISTRY_FORMATS") == extra
    assert set(hosted["properties"]["format"]["enum"]) == shared | extra | {"oci"}
    available = shared | extra | {"oci"}
    assert formats("crates/model/src/lib.rs", "REPOSITORY_FORMATS") == available
    # Keep the support matrix tied to the actual registry and test files.
    table = (ROOT / "tests/clients.md").read_text().splitlines()
    rows = [[part.strip() for part in row.split("|")[1:-1]]
            for row in table if re.match(r"^\| [a-z]+ \|", row)]
    assert len(rows) == len(available) and {r[0] for r in rows} == available
    source = (ROOT / "crates/model/src/source.rs").read_text().split("pub fn registry_proxy(")[1].split("\n}")[0]
    lazy = set(re.findall(r'"([a-z]+)"', source))
    picker = (ROOT / "web/src/views/distribution.js").read_text().split("const registryProxies = [")[1].split("]")[0]
    assert lazy == set(re.findall(r"'([a-z]+)'", picker))
    for row in rows:
        assert row[1:3] == ["yes", "yes"] and row[3] in ("yes", "conditional"), row
        assert (row[4] == "no") == (row[0] in lazy), row
        assert (ROOT / "tests" / row[-1]).is_file(), row
    for kind in available:
        settings = {
            "version": 1, "format": kind, "host": "example.test", "prefix": "packages",
            "suite": "", "components": [], "architectures": [], "key": "",
            "host_key": False, "repo_key": False, "central_key": False,
        }
        if kind == "deb":
            settings.update(suite="stable", components=["main"], architectures=["amd64"])
        signed = dict(settings, key="archive", repo_key=True)
        assert accepts(hosted, settings) == (kind not in {"deb", "rpm"}), kind
        assert accepts(hosted, signed) == (kind in {"deb", "rpm", "terraform"}), kind
        assert not accepts(hosted, dict(settings, host_key=True)), kind
        for model in ["GroupInput", "SourceInput"]:
            config = schemas[model]["properties"]["config"]
            valid = signed if kind in {"deb", "rpm"} else settings
            assert accepts(config, dict(valid, version=0)), (model, kind)
            if model == "GroupInput":
                assert accepts(config, dict(signed, version=0)) == (kind in {"deb", "rpm", "terraform"}), kind


class Client:
    """A single principal using the documented routes of a local test instance."""

    def __init__(self, port, routes, visited):
        self.port, self.routes, self.visited = port, routes, visited
        self.session = {}
        self.scheme = None

    def __call__(self, op, body=None, expected=200, **arguments):
        method, path, item = self.routes[op]
        headers, query = self.session.copy(), {}
        for parameter in map(resolve, item.get("parameters", [])):
            key = parameter["name"]
            if key not in arguments:
                assert not parameter["required"], (op, key)
                continue
            value = arguments.pop(key)
            check_value(parameter["schema"], value)
            if parameter["in"] == "path":
                path = path.replace("{" + key + "}", str(value))
            elif parameter["in"] == "query":
                query[key] = str(value).lower() if isinstance(value, bool) else value
            else:
                headers[key] = value
        assert not arguments, (op, arguments)
        if query:
            path += "?" + urlencode(query)
        if body is not None:
            content = item["requestBody"]["content"]
            headers["Content-Type"] = next(iter(content))
            if not isinstance(body, bytes):
                check_value(content["application/json"]["schema"], body)
                body = json.dumps(body).encode()
        # OpenAPI represents Authorization through security schemes and
        # Content-Type through requestBody, never as ordinary parameters.
        alternatives = item.get("security", SPEC["security"])
        if alternatives and {} not in alternatives and expected != 401:
            assert {self.scheme: []} in alternatives, op
            if self.scheme == "session":
                assert headers["Cookie"].startswith("pkgpod_session="), op
            else:
                assert headers["Authorization"].startswith("Bearer "), op
        if item.get("requestBody", {}).get("required"):
            assert headers["Content-Type"] in item["requestBody"]["content"], op
        conn = HTTPConnection("127.0.0.1", self.port, timeout=240 if op == "generateKey" else 10)
        try:
            conn.request(method.upper(), path, body, headers)
            response = conn.getresponse()
            data = response.read()
            assert response.status == expected, (op, response.status, expected)
            documented = resolve(item["responses"][str(expected)])
            for name, spec in documented.get("headers", {}).items():
                value = response.getheader(name)
                assert value is not None, (op, name)
                schema = resolve(spec)["schema"]
                if "const" in schema:
                    assert value == str(schema["const"]), (op, name, value)
            if op == "downloadShare" and expected in {200, 206}:
                assert response.getheader("Referrer-Policy") == "no-referrer"
                if expected == 206:
                    assert response.getheader("Content-Range") == "bytes 1-2/3"
            if op == "downloadTar" and expected == 200:
                assert response.getheader("X-Checksum-SHA256") == sha256(data).hexdigest()
            mime = response.headers.get_content_type()
            schema = documented["content"][mime]["schema"]
            self.visited.add(op)
            if op == "login":
                cookie = SimpleCookie(response.getheader("Set-Cookie"))["pkgpod_session"]
                assert cookie["httponly"]
                self.scheme = "session"
                self.session["Cookie"] = cookie.OutputString(attrs=[])
            if op == "logout":
                self.scheme = None
                self.session.clear()
            if mime in ("application/json", "application/problem+json"):
                data = json.loads(data)
                check_value(schema, data)
                if op == "loginCli":
                    self.scheme = "bearer"
                    self.session["Authorization"] = "Bearer " + data["token"]
                if mime == "application/problem+json":
                    assert data["status"] == response.status, data
                    assert data["request_id"] and data["code"], data
                    assert data["request_id"] == response.getheader("X-Request-Id"), data
            return data
        finally:
            conn.close()


def check_clients(port, routes, admin):
    """Call the same API through browser, CLI and repository client methods."""
    def generate(token=None):
        client = Client(port, routes, set())
        if token:
            client.scheme = "repositoryToken"
            client.session["Authorization"] = "Bearer " + token
        return SimpleNamespace(**{method_name(op): partial(client, op) for op in routes})

    browser, cli = generate(), generate()
    browser.login(admin)
    cli.login_cli(admin)
    repo = {"name": "method-check"}
    browser.create_repository(repo)
    assert {**repo, "head": 0, "group": False} in cli.list_repositories()
    issue = {"repo": repo["name"], "ttl_seconds": 600}
    publisher = generate(cli.issue_token(dict(issue, role="publisher"))["token"])
    reader = generate(browser.issue_token(dict(issue, role="reader"))["token"])
    entry = {"path": "file.txt", **publisher.stage_blob(b"abc", repo=repo["name"])}
    batch = {"base": 0, "request_id": "client-1", "put": [entry], "delete": []}
    assert publisher.publish_files(batch, **repo)["version"] == 1
    for client in (browser, cli, reader):
        assert client.list_files(version=1, **repo)["files"] == [entry]
        assert client.download_file(version=1, path=entry["path"], **repo) == b"abc"
    cli.logout({})
    browser.logout({})


def check_github_apps(call, repo):
    inventory = dict(installation=22, app_id=355, bot_id=77, account="example",
                     events=False, state="active", repositories=[
                         dict(id=34, full_name="example/build", private=True)])
    saved = call("refreshGithubApp", dict(base=0, inventory=inventory))
    assert not saved["enabled"] and not saved["targets"]
    selected = call("selectGithubTargets", dict(base=1, installation=22, enabled=True,
                    targets=[dict(repository_id=34, pkgpod=repo["name"], workflow_id=45,
                                  features=["checks"])]))
    assert selected["revision"] == 2
    status = dict(repository_id=34, feature="checks", state="ok", sequence=1)
    report = call("reportGithubStatus", dict(base=2, installation=22, updates=[status]))
    assert report["statuses"] == [status] and call("listGithubApps") == [report]
    path = dict(**repo, installation="22", repository="34")
    assert call("getGithubTarget", **path)["targets"] == report["targets"]
    update = dict(status, sequence=2, state="queued")
    receipt = call("reportGithubTarget", dict(base=2, installation=22, updates=[update]), **path)
    assert receipt["statuses"] == [update]


def check_requests(call, repo, owner):
    rule = dict(title="Diagnostics", description="Test", directory="reports", recipient=None,
                ttl=300, max_files=1, max_file_bytes=8, max_total_bytes=8, retain_seconds=86400)
    created = call("issueFileRequest", rule, **repo)
    target = {**repo, "id": created["request"]["id"]}
    assert call("listFileRequests", **repo) == [created["request"]]
    public = Client(call.port, call.routes, call.visited)
    secret = created["path"].removeprefix("/r/")
    assert public("getInvitation", secret=secret)["title"] == "Diagnostics"
    spec = dict(key=secrets.token_hex(32), name="log", sha256=sha256(b"abc").hexdigest(), size=3)
    receipt = public("beginSubmission", spec, secret=secret)
    link = dict(secret=secret, id=receipt["id"])
    assert public("appendSubmission", b"abc", offset=0, **link)["offset"] == 3
    pending = public("finishSubmission", expected=202, **link)
    assert pending == {**receipt, "state": "pending", "offset": 3}
    assert public("getSubmissionStatus", **link) == {"id": receipt["id"], "state": "pending"}
    inbox = call("getInbox", **target)
    assert inbox["request"]["pending"] == 1
    assert call("inspectSubmission", receipt=receipt["id"], **target) == b"abc"
    review = dict(request_id="decline", ids=[receipt["id"]], approve=False, base=inbox["head"])
    assert call("reviewSubmissions", review, **target)["count"] == 1
    assert public("finishSubmission", **link) == {**pending, "state": "rejected"}
    assert public("getSubmissionStatus", **link) == {"id": receipt["id"], "state": "rejected"}
    assert not call("closeFileRequest", **target)["accepting"]
    named = call("issueFileRequest", dict(rule, recipient=owner), **repo)
    secret = named["path"].removeprefix("/api/v1/r/")
    public("getInvitationOnManagement", secret=secret, expected=401)
    assert call("getInvitationOnManagement", secret=secret)["title"] == "Diagnostics"
    receipt = call("beginSubmissionOnManagement", spec, secret=secret)
    link = dict(secret=secret, id=receipt["id"])
    call("appendSubmissionOnManagement", b"abc", offset=0, **link)
    assert call("finishSubmissionOnManagement", expected=202, **link)["state"] == "pending"
    assert call("getSubmissionStatusOnManagement", **link) == {"id": receipt["id"], "state": "pending"}
    call("closeFileRequest", id=named["request"]["id"], **repo)


def check_releases(call, repo, entry):
    # The head is empty after rollback. Search and sharing still resolve v1.
    pin = {"repo": repo["name"], "version": 1}
    hit = {**pin, "file": entry}
    assert call("searchFiles", q="APP+1") == []
    assert call("searchFiles", q="APP+1", limit=1, **pin) == [hit]
    assert call("searchFiles", q=entry["sha256"][:12], **pin) == [hit]
    assert call("searchFiles", q=entry["path"], mode="exact", **pin) == [hit]
    assert call("searchFiles", q=entry["path"][:-1], mode="prefix", **pin) == [hit]
    assert call("searchFiles", q=entry["path"][:-1], mode="exact", **pin) == []
    call("searchFiles", q="app", version=1, expected=400)

    created = call("createShare", {"version": 1, "path": entry["path"], "ttl": 600}, **repo)
    share = created["share"]
    assert {k: share[k] for k in hit} == hit
    assert call("listShares", **repo) == [share]
    public = Client(call.port, call.routes, call.visited)
    secret = created["path"].removeprefix("/s/")
    assert public("downloadShare", secret=secret) == b"abc"
    assert public("downloadShare", secret=secret, Range="bytes=1-2", expected=206) == b"bc"
    public("downloadShare", secret=secret, Range="bytes=3-", expected=416)
    conn = HTTPConnection("127.0.0.1", call.port, timeout=10)
    try:
        conn.request("HEAD", created["path"])
        response = conn.getresponse()
        assert response.status == 200 and response.getheader("Content-Length") == "3"
        assert response.read() == b""
    finally:
        conn.close()
    assert call("revokeShare", **repo, id=share["id"]) == {"ok": True}
    assert call("listShares", **repo) == []
    public("downloadShare", secret=secret, expected=404)

    # A bundle is immutable. A channel may advance without rewriting its history.
    initial = {"name": "release-1", "pins": [pin]}
    first = call("createBundle", initial)
    assert first["pins"] == [pin] and first["name"] == initial["name"]
    canonical = {k: entry[k] for k in ("path", "sha256", "size")}
    encoded = json.dumps([pin, [canonical]], separators=(",", ":")).encode()
    assert first["digest"] == sha256(b"pkgpod-bundle-v1\n" + encoded + b"\n").hexdigest()
    assert call("getBundle", name=initial["name"]) == first
    assert call("createBundle", initial) == first
    assert call("listBundles") == [first]
    changed = {"pins": [{**pin, "version": 2}]}
    call("createBundle", {**initial, **changed}, expected=409)
    second = call("createBundle", {"name": "release-2", **changed})
    assert first["digest"] != second["digest"]

    channel = {"name": "stable"}
    request = {"bundle": first["name"], "base": 0}
    original = call("promoteChannel", request, **channel)
    assert original["generation"] == 1 and original["bundle"] == first
    assert call("promoteChannel", request, **channel) == original
    update = {"bundle": second["name"], "base": 1}
    call("promoteChannel", {**update, "base": 0}, **channel, expected=409)
    current = call("promoteChannel", update, **channel)
    assert current["generation"] == 2 and current["bundle"] == second
    assert call("promoteChannel", update, **channel) == current
    assert call("promoteChannel", request, **channel) == original
    assert call("getChannel", **channel) == current
    assert call("getChannel", generation=1, **channel) == original
    assert call("listChannels") == [current]
    assert call("getGate", **channel)["revision"] == 0
    tool = dict(name="install", kind="ci", revision=1, ttl=3600)
    policy = call("configureGate", dict(channel="stable", revision=0, tools=[tool]))
    subject = dict(channel="stable", bundle=first["name"])
    pending = call("evaluateGate", subject)
    assert pending["decision"] == "hold" and pending["checks"][0]["outcome"] == "missing"
    rollback = {"bundle": first["name"], "base": 2}
    call("promoteChannel", rollback, **channel, expected=409)
    result = dict(subject, digest=first["digest"], policy=policy["revision"], tool="install",
                  revision=1, previous=0, request_id="check-1", outcome="error", detail="offline")
    call("submitCheck", dict(result, digest=second["digest"]), expected=409)
    failure = call("submitCheck", result)
    assert call("getCheckResult", sequence=failure["sequence"]) == result
    page = call("listJobs", kind="scan", limit=1, **repo)
    assert page["kind"] == "scan" and page["jobs"][0]["sequence"] == failure["sequence"]
    params = SPEC["paths"]["/api/v1/repos/{name}/jobs"]["get"]["parameters"]
    assert page["kinds"] == params[1]["schema"]["enum"]
    assert call("evaluateGate", subject)["checks"][0]["outcome"] == "error"
    call("promoteChannel", rollback, **channel, expected=409)
    rejected = call("submitCheck", dict(result, request_id="check-2", previous=failure["sequence"],
                                        outcome="reject", detail="missing file"))
    assert call("evaluateGate", subject)["decision"] == "reject"
    call("submitCheck", dict(result, request_id="late", previous=failure["sequence"]), expected=409)
    success = dict(result, previous=rejected["sequence"], request_id="check-3", outcome="pass", detail="")
    assert call("submitCheck", success) == call("submitCheck", success)
    assert call("evaluateGate", subject)["decision"] == "pass"
    assert call("promoteChannel", rollback, **channel)["generation"] == 3
    assert call("configureGate", policy)["revision"] == 2
    assert call("evaluateGate", subject)["decision"] == "hold"
    call("submitCheck", success, expected=409)


def check_distribution(call, repo):
    key = call("generateKey", {"id": "archive", "uid": "Example Archive <apt@example.test>"})
    assert key["fingerprint"] and key in call("listKeys")
    call("getDistribution", **repo, expected=404)
    settings = {
        "version": 1, "format": "files", "suite": "", "components": [], "architectures": [],
        "host": f"127.0.0.1:{call.port}", "prefix": "downloads", "key": "",
        "host_key": False, "repo_key": False, "central_key": False,
    }
    preview = call("previewInstallGuide", settings, **repo)
    assert not preview["distribution"]["generation"] and not preview["key_urls"]
    call("getDistribution", **repo, expected=404)
    published = call("publishDistribution", settings, **repo)
    call("refreshApt", {"version": 1}, **repo, expected=403)
    assert published["config"] == settings
    assert call("getDistribution", **repo) == published
    page = call("publishedDirectory", dict(**repo, directory="", after="", generation=None))
    assert page["generation"] == published["generation"] and page["items"]
    assert published in call("listDistributions")
    assert call("aptSignerHistory", **repo) == []
    call("exportAptProof", **repo, generation=published["generation"], expected=404)
    assert call("aptSignerHistory", **repo, suite="stable") == []
    call("exportAptProof", **repo, generation=published["generation"], suite="stable", expected=404)
    guide = call("getInstallGuide", **repo)
    assert guide["key_url"] is None and guide["distribution"] == published

    target = dict(repo=repo["name"], host=settings["host"], prefix="alternate")
    proposal = call("previewAddress", target)
    assert not proposal["blocked"] and proposal["revision"] == 0
    edit = dict(target=target, action="stage", generation=proposal["generation"], revision=0)
    staged = call("changeAddress", edit)
    assert staged["revision"] == 1 and staged["addresses"][1]["state"] == "candidate"
    call("changeAddress", edit, expected=409)

    # The working repository is now empty. Its published v1 is still readable.
    conn = HTTPConnection("127.0.0.1", call.port, timeout=10)
    try:
        conn.request("GET", "/downloads/day%201/app%2B1", headers={"Range": "bytes=1-"})
        response = conn.getresponse()
        assert response.status == 206 and response.read() == b"bc"
    finally:
        conn.close()


def check_refs(call):
    repo = {"name": "named"}
    call("createRepository", repo)
    current = call("listReferences", **repo)
    assert current["default_branch"] == "main"
    item = {"path": "release", **call("stageBlob", b"v1", repo="named")}
    call("publishFiles", dict(base=0, request_id="initial", put=[item], delete=[]), **repo)
    refs = call("editReference", dict(action="branch", name="work", expected=0, version=1), **repo)
    assert dict(name="work", version=1, kind="branch") in refs["refs"]
    change = dict(base=1, request_id="prune", put=[], delete=["release"])
    version = call("publishBranch", dict(branch="work", change=change), **repo)
    assert version["version"] == 2
    merge = dict(branch="main", version=2, base=1, request_id="finish", resolutions=[])
    preview = call("previewBranchMerge", merge, **repo)
    assert preview["ancestor"] == 1 and preview["conflicts"] == 0
    pick = dict(action="hotfix", paths=["release"], source=dict(merge, branch="fix", request_id="hotfix"))
    assert call("previewSelection", pick, **repo)["conflicts"] == 0
    result = call("selectChanges", pick, **repo)
    assert result["version"] == 3 and call("selectChanges", pick, **repo) == result
    merged = call("mergeBranch", merge, **repo)
    assert merged["version"] == 4 and call("mergeBranch", merge, **repo) == merged


def check_npm(call):
    # Exercise a generated registry index using only the Python standard library.
    name = "npm-demo"
    call("createRepository", {"name": name})
    data = BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        manifest = b'{"name":"demo","version":"1.0.0"}'
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(manifest)
        archive.addfile(entry, BytesIO(manifest))
    blob = call("stageBlob", data.getvalue(), repo=name)
    call("publishFiles", {
        "request_id": "npm1", "base": 0, "put": [{"path": "demo-1.0.0.tgz", **blob}], "delete": [],
    }, name=name)
    settings = {
        "version": 1, "format": "npm", "suite": "", "components": [], "architectures": [],
        "host": f"127.0.0.1:{call.port}", "prefix": "npm", "key": "",
        "host_key": False, "repo_key": False, "central_key": False,
    }
    published = call("publishDistribution", settings, name=name)
    assert published["config"] == settings
    assert call("getDistribution", name=name) == published
    guide = call("getInstallGuide", name=name)
    assert guide["key_url"] is None and guide["distribution"] == published
    conn = HTTPConnection("127.0.0.1", call.port, timeout=10)
    try:
        conn.request("GET", "/npm/demo")
        response = conn.getresponse()
        assert response.status == 200
        metadata = json.loads(response.read())
        assert metadata["dist-tags"]["latest"] == "1.0.0"
        url = urlsplit(metadata["versions"]["1.0.0"]["dist"]["tarball"])
        assert url.netloc == settings["host"] and url.path.startswith("/npm/")
        conn.request("GET", url.path)
        response = conn.getresponse()
        assert response.status == 200 and response.read() == data.getvalue()
    finally:
        conn.close()


def check_group(call):
    # Two independent sources publish a shared file and one conflicting path.
    repos = ["left", "right"]
    for name in repos:
        call("createRepository", {"name": name})
        entries = [{"path": path, **call("stageBlob", data, repo=name)}
                   for path, data in (("same", b"identical"), ("choice", name.encode()))]
        request = {"request_id": "initial", "base": 0, "put": entries, "delete": []}
        call("publishFiles", request, name=name)

    rule = dict(id="left-size", revision=0, enabled=True, event="repository.bytes",
                target="left", threshold=4, recover=2, delay=0, repeat=0,
                severity="warning", action="review", owner="operations")
    trial = call("trialAlert", dict(rule=rule, samples=[4, 9, 3, 2], elapsed=0))
    assert [n["action"] for n in trial["history"]] == ["opened", "resolved"]
    assert call("listAlerts") == {"rules": [], "history": [], "reviews": []}
    assert call("saveAlert", rule)["rule"]["revision"] == 1
    call("saveAlert", rule, expected=409)
    opened, = call("processAlerts")["rules"]
    assert opened["state"] == "open" and opened["metric"] == 13
    control = dict(id=rule["id"], revision=1, incident=1, action="ack",
                   owner="", note="Review in progress", until=0)
    assert call("controlAlert", control)["state"] == "acknowledged"
    results = call("processAlerts")
    assert len(results["history"]) == 3 and len(results["reviews"]) == 1
    call("controlAlert", dict(control, action="reviewed", note="Checked"))
    assert not call("listAlerts")["reviews"]

    target = {"name": "combined"}
    source = {
        **target, "members": [{"repo": name, "version": 1} for name in repos],
        "preferred": [],
        "config": {
            "version": 0, "format": "files", "suite": "", "components": [], "architectures": [],
            "host": f"127.0.0.1:{call.port}", "prefix": "combined", "key": "",
            "host_key": False, "repo_key": False, "central_key": False,
        },
    }
    decisions = call("previewGroup", source)
    choices = {c["package"]: c for c in decisions["choices"]}
    assert decisions["conflicts"] == 1 and choices["choice"]["selected"] is None
    assert choices["choice"]["path"] == ""
    assert choices["same"]["path"] == "same"
    assert {c["repo"] for c in choices["same"]["candidates"]} == set(repos)
    assert call("publishGroup", source, expected=409)["code"] == "group_conflict"
    call("getGroup", **target, expected=404)

    def download_choice():
        conn = HTTPConnection("127.0.0.1", call.port, timeout=10)
        try:
            conn.request("GET", "/combined/choice")
            response = conn.getresponse()
            assert response.status == 200
            return response.read()
        finally:
            conn.close()

    original = {**source, "config": dict(source["config"]),
                "preferred": [{"package": "choice", "repo": "right"}]}
    first = call("publishGroup", original)
    context = call("getRepositoryContext", **target)
    assert context["repo"]["group"] and context["settings"] is None
    group, = [r for r in call("peopleOverview")["repositories"] if r["repo"] == target["name"]]
    assert group["group_upload"] == "read_only" and not group["write_target"]
    assert first["distribution"]["config"]["version"] == 1
    assert first["preview"]["conflicts"] == 0
    assert {**target, "head": 1, "group": True} in call("listRepositories")
    assert download_choice() == b"right"
    call("publishGroup", {**source, "preferred": [{"package": "choice", "repo": "left"}]}, expected=409)
    source["config"]["version"] = 1
    source["members"].reverse()
    assert call("publishGroup", source, expected=409)["code"] == "group_conflict"
    assert call("getGroup", **target) == first and download_choice() == b"right"
    second = call("publishGroup", {**source, "write_target":"left", "preferred": [{"package": "choice", "repo": "left"}]})
    assert second["distribution"]["config"]["version"] == 2 and download_choice() == b"left"
    # Retrying the initial write returns its original receipt, leaving v2 as the head.
    assert call("publishGroup", original) == first
    assert call("getGroup", **target, version=1) == first
    assert call("getGroup", **target) == second and second in call("listGroups")
    assert call("getInstallGuide", **target)["distribution"] == second["distribution"]
    group, = [r for r in call("peopleOverview")["repositories"] if r["repo"] == target["name"]]
    assert group["kind"] == "group" and not group["direct_upload"] and not group["grants"]
    assert group["write_target"] == "left" and group["group_upload"] == "ready"
    catalog = call("projectCatalog")
    assert len(catalog["presets"]) >= 14 and len(catalog["examples"]) == 2
    targets = [dict(name=n, kind="hosted", action="link", format="files", members=[]) for n in repos]
    targets += [dict(name="upload", kind="hosted", action="create", format="files", members=[]),
                dict(name="aggregate", kind="group", action="create", format="files", members=repos)]
    spec = dict(id="sample", project="Demo", environment="test", targets=targets)
    plan = call("previewProject", spec)
    assert not call("listProjects")
    project = call("applyProject", plan)
    assert project == call("getProject", id="sample") == call("applyProject", plan)
    publish = dict(original, name="aggregate", preferred=[], members=list(reversed(source["members"])),
                   config=dict(original["config"], prefix="aggregate"))
    call("resumeProject", dict(public=True, group=publish), id="sample", expected=409)
    after = call("getProject", id="sample")
    assert after["plan"] == project["plan"]
    assert [b["name"] for b in after["bindings"] if b["state"] == "failed_group"] == ["aggregate"]
    publish["preferred"] = original["preferred"]
    resumed = call("resumeProject", dict(public=True, group=publish), id="sample")
    assert all(b["state"] == "ready" for b in resumed["bindings"])
    assert resumed == call("resumeProject", dict(public=True, group=publish), id="sample")
    item = dict(label="Example", stage="stable", platform="Linux", architecture="amd64",
                notes="Test notes", repo="left", version=1, generation="", path="choice", bundle="", channel="")
    page = dict(id="private", revision=0, project="sample", title="Example page",
                visibility="internal", host="", mount="", items=[item])
    created = call("saveCenter", page)
    assert [created] == call("listCenters")
    assert b"Example page" in call("internalCenter", id="private")
    call("saveCenter", page, expected=409)
    edit = dict(base=1, project="Renamed", environment="prod", closed=True)
    assert call("editProject", edit, id="sample")["closed"]
    call("internalCenter", id="private", expected=404)
    assert call("getGroup", name="aggregate")["distribution"]["config"]["version"] == 1

    change = dict(base=1, request_id="write-through", delete=[], put=[])
    upload = dict(expected_version=2, change=change)
    change["put"] = [dict(path="same", **call("stageBlob", b"different", repo="left"))]
    call("uploadGroup", upload, **target, expected=409)
    assert call("listFiles", name="left")["version"] == 1
    assert call("getGroup", **target) == second
    change["put"] = [dict(path="choice", **call("stageBlob", b"third", repo="left"))]
    third = call("uploadGroup", upload, **target)
    assert third["distribution"]["config"]["version"] == 3 and download_choice() == b"third"
    assert call("uploadGroup", upload, **target) == third
    assert call("listFiles", name="left")["version"] == 2
    assert call("getGroup", **target, version=2) == second
    assert call("downloadFile", name="combined", version=2, path="choice") == b"left"
    change["request_id"] = "concurrent"
    call("uploadGroup", upload, **target, expected=409)


class FixtureHandler(BaseHTTPRequestHandler):
    """A one-file upstream. Only responds with synthetic in-memory records."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = self.server.artifact
        if body is None:
            self.send_error(503)
            return
        if self.path == "/manifest.json":
            entry = {"path": self.server.artifact_path, "sha256": sha256(body).hexdigest(),
                     "size": getattr(self.server, "declared_size", len(body))}
            body = json.dumps({"files": [entry]}).encode()
            media = "application/json"
        elif self.path == "/" + self.server.artifact_path:
            self.server.downloads += 1
            media = "application/octet-stream"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def files_upstream():
    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler) as server:
        server.url = f"http://127.0.0.1:{server.server_port}/"
        server.artifact, server.downloads = None, 0
        server.artifact_path = "bundle.bin"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def check_sources(call, upstream):
    def config(mode):
        return {
            "name": f"src-{mode}", "mode": mode, "url": upstream.url, "interval": 0,
            "key_armor": "", "config": {
                "version": 0, "format": "files", "host": f"127.0.0.1:{call.port}",
                "prefix": f"src-{mode}", "suite": "", "components": [], "architectures": [],
                "key": "", "host_key": False, "repo_key": False, "central_key": False,
            },
        }

    mirror = config("mirror")
    name = mirror["name"]
    # A failed first fetch must not reserve a partially initialized source.
    assert call("createSource", mirror, expected=502)["code"] == "upstream"
    assert call("listSources") == []
    upstream.artifact = b"mirror-v1"
    first = call("createSource", mirror)
    context = call("getRepositoryContext", name=name)
    assert context["profile"]["mode"] == "mirror" and context["settings"] is None
    assert first["version"] == 1 and upstream.downloads == 1
    assert first["input"] == mirror and first["files"] == 1
    assert first["bytes"] == len(upstream.artifact)
    assert call("getSource", name=name) == first and first in call("listSources")
    pending = {"repo": name, "version": 1, "request_id": "fixture", "priority": 2,
               "approval_required": True, "after": []}
    job = call("enqueueSync", pending)
    assert job["state"] == "waiting" and job["input"] == pending
    assert call("getSyncJob", id=job["id"]) == job and job in call("listSyncJobs")
    queued, = call("listJobs", name=name, kind="sync")["jobs"]
    assert (queued["state"], queued["sequence"]) == ("waiting", job["id"])
    assert call("decideSync", {"action": "cancel"}, id=job["id"])["state"] == "cancelled"
    upstream.artifact = b"mirror-v2"
    second = call("syncSource", {"version": 1}, name=name)
    assert second["version"] == 2 and second["input"]["config"]["version"] == 0
    call("syncSource", {"version": 1}, name=name, expected=409)
    upstream.artifact = None
    assert call("syncSource", {"version": 2}, name=name, expected=502)["code"] == "upstream"
    assert call("getSource", name=name)["version"] == 2
    assert call("downloadFile", name=name, path="bundle.bin") == b"mirror-v2"

    forked = call("forkRepository", {"name": "editable", "version": 1}, name=name)
    assert forked == {"name": "editable", "source": name, "source_version": 1, "version": 1}
    assert call("downloadFile", name="editable", path="bundle.bin") == b"mirror-v1"
    change = {"request_id": "local", "base": 1, "put": [], "delete": ["bundle.bin"]}
    assert call("publishFiles", change, name="editable")["version"] == 2
    assert call("downloadFile", name=name, path="bundle.bin", version=1) == b"mirror-v1"

    # Use new bytes to avoid a mirror cache hit. Forking hydrates an unfetched proxy file.
    upstream.artifact = b"only-on-proxy"
    before = upstream.downloads
    proxy = config("proxy")
    assert call("createSource", proxy)["version"] == 1 and upstream.downloads == before
    pin = {"version": 1, "paths": ["bundle.bin"]}
    call("getDownloadList", pin, name=proxy["name"])
    assert call("previewFile", {"version": 1, "path": "bundle.bin", "member": ""},
                name=proxy["name"])["kind"] == "not_cached"
    call("downloadTar", pin, name=proxy["name"], expected=409)
    assert upstream.downloads == before
    call("forkRepository", {"name": "offline", "version": 1}, name=proxy["name"])
    assert upstream.downloads == before + 1
    upstream.artifact = None
    assert call("downloadFile", name="offline", path="bundle.bin") == b"only-on-proxy"


def exercise(port, routes, admin, upstream):
    visited = set()
    call = Client(port, routes, visited)
    assert call("openapi") == SPEC
    call("health")
    call("getRepositoryContext", name="missing", expected=401)
    call("currentUser", expected=401)
    call("getDiagnostics", expected=401)
    placement = {"from": 0, "to": 1, "mode": "move"}
    call("previewStoragePlacement", expected=401, **placement)
    call("getStartup", expected=401)
    call("listWebhookEvents", expected=401)
    call("login", admin)
    call("decideDevice", dict(repo="test", code="000000000000", approve=False), expected=403)
    assert call("listWebhookEvents", after=0, limit=2) == []
    call("getWebhookEvent", id="0"*32, expected=404)
    call("retryWebhookEvent", {"expected_attempt": 1}, id="0"*32, expected=404)
    assert call("getStartup")["check"] == "running"
    brand = call("getBranding")
    assert brand["name"] == "pkgpod" and brand["revision"] == 0
    call("setBranding", dict(brand, color="url(remote)"), expected=400)
    call("setBranding", dict(brand, logo="PHN2Zz4="), expected=400)
    updated = call("setBranding", dict(brand, name="Example <Lab>", mode="dark"))
    assert updated["revision"] == 1 and updated == call("getBranding")
    call("setBranding", brand, expected=409)
    call("setBranding", dict(brand, revision=1))
    assert call("inspectInstance")["security"]["authentication"] == 1
    assert not call("importConfiguration", {"manifest":call("inspectInstance",view="configuration"),"apply":False})["applied"]
    assert "events" in call("inspectInstance", view="events")
    assert "unique_bytes" in call("inspectInstance", view="usage")
    snapshot = call("getDiagnostics")
    # No destination is configured on this single-volume server.
    call("previewStoragePlacement", expected=400, **placement)
    assert snapshot["volumes"][0]["online"] and snapshot["cache"] is None
    assert call("currentUser")["admin"]
    context = call("currentRequestContext")
    assert context["account_role"] == context["request_role"] == "administrator"
    assert context["token_role"] is None and context["rights"] is None
    # Browser responses with real credentials are exercised by tests/passkey.py.
    assert call("passkeyConfig") == {"origin": "http://localhost"}
    assert call("oidcConfig") == {"origin": "", "issuer": ""}
    assert call("oidcAccount") == []
    call("startOidc", expected=404)
    call("finishOidc", expected=404)
    assert call("listPasskeys") == []
    call("startPasskeyLogin", {"name": admin["name"]}, expected=401)
    proof = {"password": admin["password"]}
    challenge = call("startRegistration", {**proof, "label": "Work laptop"})
    assert challenge["options"]["publicKey"]["rp"]["id"] == "localhost"
    for finish in ("finishRegistration", "finishPasskeyLogin"):
        call(finish, {"id": challenge["id"], "credential": {}}, expected=422)
    call("removePasskey", proof, id="0"*64, expected=404)

    reviewer = {"name": "reviewer", "password": secrets.token_urlsafe(20)}
    user = call("createUser", {**reviewer, "admin": False})
    assert user in call("listUsers")
    call("setUserEnabled", {"enabled": True}, name=reviewer["name"])
    team = {"name": "reviewers"}
    call("createTeam", team)
    members = {"members": [reviewer["name"]]}
    assert call("setTeamMembers", members, **team) in call("listTeams")
    repo = {"name": "files.test"}
    call("createRepository", repo)
    call("createRepository", repo, expected=409)
    assert call("listRepositories") == [{**repo, "head": 0, "group": False}]
    initial, = call("listRepositoryProfiles")
    assert initial["revision"] == 0 and not initial["browse"]
    preference = dict(**repo, format="deb", expected_revision=0, browse=False)
    assert call("saveRepositoryProfile", preference)["revision"] == 1
    call("saveRepositoryProfile", preference, expected=409)
    call("saveRepositoryProfile", dict(preference, expected_revision=None), expected=409)
    rights = call("getAccess", **repo)
    call("getRepositoryContext", name="missing", expected=404)
    assert call("getRepositoryContext", **repo) == dict(
        session=call("currentUser"), repo=call("listRepositories")[0],
        profile=call("listRepositoryProfiles")[0], access=rights,
        settings=call("getSettings", **repo), paths=None)
    assert rights["manage"] and rights["unprotect"] and not rights["permanent_delete"]
    extra = [{"subject": "team", "role": "unprotect", **team},
             {"subject": "user", "role": "permanent_delete", "name": reviewer["name"]}]
    call("setGrants", {"grants": extra}, **repo)
    row, = call("peopleOverview")["repositories"]
    details = {item["grant"]["role"]: item for item in row["grants"]}
    assert [item["grant"] for item in row["grants"]] == call("listGrants", **repo)
    assert details["permanent_delete"]["permanent_delete"]
    assert not details["permanent_delete"]["change_approval"]
    assert details["unprotect"]["change_approval"]
    assert not details["unprotect"]["permanent_delete"]
    grants = [{"subject": "team", "role": "approver", **team}]
    assert call("setGrants", {"grants": grants}, **repo) == grants
    assert call("listGrants", **repo) == grants
    paths = call("listPathGrants", **repo)
    assert paths == dict(revision=0, grants=[])
    rules = dict(revision=0, grants=[dict(subject="team", role="reader", prefix="docs", **team)])
    assert call("setPathGrants", rules, **repo) == dict(rules,revision=1)
    call("setPathGrants", rules, **repo,expected=409)
    # The same session must immediately lose repository-wide metadata.
    member = Client(port, routes, visited)
    member("login", reviewer)
    membership = member("getRepositoryContext", **repo)
    assert membership["access"]["approve"] and membership["settings"] == member("getSettings", **repo)
    assert member("listRepositoryProfiles", readable=True) == [membership["profile"]]
    call("setGrants", {"grants": []}, **repo)
    assert member("listRepositoryProfiles", readable=True) == []
    assert member("getRepositoryContext", **repo) == dict(
        session=member("currentUser"), repo=member("listRepositories")[0],
        profile=None, access=None, settings=None,
        paths=[dict(subject="user", role="reader", prefix="docs", name=reviewer["name"])])
    call("setPathGrants", dict(revision=1,grants=[]), **repo)
    member("getRepositoryContext", expected=403, **repo)
    member("logout")
    call("setGrants", {"grants": grants}, **repo)
    source = dict(user="reviewer", provider="example", subject="staff-1", action="sync",
                  groups=["review"], rules=[dict(group="review", team="reviewers")])
    preview = call("previewDirectory", source)
    assert preview["manual"] == preview["retained"] == preview["managed"] == ["reviewers"]
    assert preview["scopes"] == [dict(repo="files.test", before=["approver"], after=["approver"])]
    assert call("listDirectory") == []
    assert call("applyDirectory", preview) == preview
    membership, = call("listDirectory")
    assert membership["teams"] == ["reviewers"]
    unlink = call("previewDirectory", dict(source, action="unlink", groups=[], rules=[]))
    assert unlink["previous"] == membership and unlink["removed"] == []
    assert call("applyDirectory", unlink) == unlink
    assert call("listDirectory") == []
    assert call("listTeams") == [{**team, **members}]
    people = call("peopleOverview")
    rights, = people["repositories"]
    assert rights["direct_upload"] and rights["kind"] == "hosted"
    assert rights["grants"][0]["grant"] == grants[0]
    assert rights["grants"][0]["rights"]["approve"]
    policy = dict(name="metadata", repos=[repo["name"]], audience="api", actions=["artifact.read","artifact.download"], ttl_seconds=600)
    decisions = call("previewDelegation", policy)
    delegated = Client(port, routes, visited)
    delegated.scheme = "bearer"
    delegated.session["Authorization"] = "Bearer " + call("issueDelegation", policy)["token"]
    delegation, = call("listDelegations")
    token_id = delegation["id"]
    assert call("delegationPermissions", id=token_id) == decisions
    assert call("delegationHistory", id=token_id)[0]["event"] == "issued"
    delegated("getRepositoryContext", expected=403, **repo)
    reduced = call("restrictDelegation", dict(actions=["artifact.download"], tools=[], repos=[]), id=token_id)
    assert sum(d["allowed"] for d in reduced) == 1
    call("rotateDelegation", {"grace_seconds": 0}, id=token_id)
    replacement, = call("listDelegations")
    call("revokeDelegation", id=replacement["id"])
    issued = call("issueToken", {"repo": repo["name"], "role": "reader", "ttl_seconds": 600})
    reader = Client(port, routes, visited)
    reader.scheme = "repositoryToken"
    reader.session["Authorization"] = "Bearer " + issued["token"]
    assert reader("listRepositories") == [{**repo, "head": 0, "group": False}]
    limited = reader("getRepositoryContext", **repo)
    assert not limited["session"]["admin"] and limited["access"] == reader("getAccess", **repo)
    assert limited["settings"] == reader("getSettings", **repo)
    assert reader("listRepositoryProfiles", readable=True) == [limited["profile"]]
    assert reader("listFiles", **repo)["files"] == []
    config = dict(kind="ci", owner_type="team", owner=team["name"], repo=repo["name"],
                  role="reader", expires_at=4102444800, enabled=True, revision=0)
    ci = {"name": "automation"}
    principal = call("setServiceAccount", config, **ci)
    assert call("listServiceAccounts") == [principal]
    assert principal["config"] == dict(config, revision=1)
    short = call("issueServiceToken", {"revision": 1, "ttl_seconds": 600}, **ci)
    automation = Client(port, routes, visited)
    automation.scheme = "repositoryToken"
    automation.session["Authorization"] = "Bearer " + short["token"]
    assert automation("currentRequestContext")["account_role"] == "ci"
    service_token, = call("listServiceTokens", **ci)
    call("revokeServiceToken", id=service_token["id"], **ci)
    assert call("disableServiceAccount", {"revision": 1}, **ci)["state"] == "disabled"
    token, = call("listTokens")
    call("revokeToken", id=token["id"])

    entry = {"path": "day 1/app+1", **call("stageBlob", b"abc", repo=repo["name"])}
    data = {"sha256": entry["sha256"], "size": 3}
    limits = call("getUploadLimits", **repo)
    assert limits["file_bytes"] == limits["object_bytes"] == 10 << 30
    assert limits["changes"] == 1000 and limits["publish_json_bytes"] == 2 << 20
    assert limits["chunk_bytes"] == 8 << 20 and limits["registry_bytes"] == 128 << 20
    assert {"npm", "cargo"} < set(limits["registry_formats"])
    assert limits["oci_layer_bytes"] == 4 << 30 and limits["oci_manifest_bytes"] == 4 << 20
    assert limits["idle_seconds"] < limits["checkpoint_seconds"] == 86400
    upload = call("beginUpload", data, **repo)
    args = {**repo, "id": upload["id"]}
    assert upload["offset"] == 0
    assert call("appendUpload", b"a", offset=0, **args)["offset"] == 1
    call("appendUpload", b"a", offset=0, expected=409, **args)
    assert call("beginUpload", data, **repo)["offset"] == 1
    call("appendUpload", b"bc", offset=1, **args)
    assert call("finishUpload", {}, **args) == data
    request = {"request_id": "run1", "base": 0, "put": [entry], "delete": []}
    first = call("publishFiles", request, **repo)
    assert call("getOperation", **repo, id="run1") == first
    assert call("listFiles", **repo, version=1)["files"] == [entry]
    assert call("listFiles", **repo, version=1, limit=1, q=entry["path"], mode="exact")["files"] == [entry]
    assert call("listFiles", **repo, version=1, limit=1, after=entry["path"])["files"] == []
    file = {**repo, "path": entry["path"]}
    assert call("downloadFile", **file, version=1) == b"abc"
    assert call("downloadFile", **file, Range="bytes=1-", expected=206) == b"bc"
    call("downloadFile", **file, Range="bytes=3-", expected=416)
    assert call("downloadFile", **file, Range="bytes=1-", **{"If-Range": '"old"'}) == b"abc"
    restored = call("restoreFiles", {"request_id": "same-tree", "base": 1, "target": 1,
                                     "path": "day 1/", "delete": False}, **repo)
    assert restored["version"] == 1
    call("rollback", {"request_id": "run2", "base": 1, "target": 0}, **repo)
    assert call("listVersions", **repo, before=2, limit=1) == [first]
    assert call("fileHistory", **file, before=3, limit=1)[0]["entry"] is None
    assert call("diffVersions", **repo, **{"from": 1, "to": 2})[0]["before"] == entry
    call("downloadFile", **file, expected=404)
    # Read the earlier pin after rollback, even though the head is now empty.
    pick = {"version": 1, "paths": [entry["path"]]}
    item = call("previewFile", {"version": 1, "path": entry["path"], "member": ""}, **repo)
    assert item["kind"] == "text" and item["content"] == "abc" and item["file"] == entry
    manifest = call("getDownloadList", pick, **repo)
    assert manifest["items"][0]["file"] == entry and manifest["size"] == 3
    assert manifest["items"][0]["url"].endswith("?version=1&path=day%201%2Fapp%2B1")
    raw = call("downloadTar", pick, **repo)
    assert raw == call("downloadTar", pick, **repo)
    with tarfile.open(fileobj=BytesIO(raw), mode="r:") as archive:
        assert json.load(archive.extractfile("MANIFEST.json")) == manifest
        assert archive.extractfile("files/" + entry["path"]).read() == b"abc"
    call("getDownloadList", dict(pick, version=2), expected=404, **repo)
    check_github_apps(call, repo)
    check_requests(call, repo, admin["name"])
    check_releases(call, repo, entry)
    check_distribution(call, repo)
    call("setPolicy", {"approval_required": True}, **repo)
    rollback = {"repo": repo["name"], "base": 2, "target": 1, "request_id": "run3"}
    preview = call("previewRollback", rollback)
    assert preview["changes"][0]["after"] == entry
    plan = call("saveRollback", rollback)
    assert plan["preview"] == preview and plan["result"] is None
    assert call("getPlan", id=plan["plan_id"]) == plan
    assert call("saveRollback", rollback) == plan
    stale = call("saveRollback", {**rollback, "request_id": "stale"})
    assert call("listRepositories") == [{**repo, "head": 2, "group": False}]
    assert call("getReview", id=plan["plan_id"])["required"]
    assert call("applyPlan", id=plan["plan_id"], expected=409)["code"] == "approval_required"
    # Approve as a different user, then finish with the original browser session.
    approver = Client(port, routes, visited)
    approver("loginCli", reviewer)
    approver("listExpiries", expected=403)
    approver("listRetention", expected=403, **repo)
    approver("listServiceAccounts", expected=403)
    approver("listTrash", expected=403)
    approver("trashRepository", {"expected_version": 2, "days": 30}, expected=403, **repo)
    approver("restoreRepository", {"id": 1}, expected=403, **repo)
    approver("listWebhookEvents", expected=403)
    approver("getWebhookEvent", id="0"*32, expected=403)
    approver("retryWebhookEvent", {"expected_attempt": 1}, id="0"*32, expected=403)
    approver("getStartup", expected=403)
    approver("getBranding", expected=403)
    approver("setBranding", dict(brand, revision=2), expected=403)
    for pending in (plan, stale):
        assert approver("approvePlan", {}, id=pending["plan_id"])["approved"]
    approver("logout", {})
    version = call("applyPlan", id=plan["plan_id"])
    assert version["version"] == 3 and version["rollback_from"] == 1
    assert call("applyPlan", id=plan["plan_id"]) == version
    assert call("getPlan", id=plan["plan_id"])["result"] == version
    assert call("applyPlan", id=stale["plan_id"], expected=409)["code"] == "version_conflict"
    history = call("verifyAudit")
    assert history["keep_days"] == history["anchor"]["seq"] == 0
    head = history["head"]["seq"]
    result = call("listAudit", after=head - 1, through=head, limit=1)
    assert result["report"] == history
    receipt, = result["entries"]
    assert receipt["requester"] == admin["name"] and receipt["approvers"] == ["reviewer"]
    assert receipt["plan_id"] == plan["plan_id"] and receipt["request_id"] == rollback["request_id"]
    assert (receipt["previous"], receipt["version"], receipt["rollback_from"]) == (2, 3, 1)
    assert receipt["event_id"] and receipt["digest"] == history["head"]["digest"]
    policy = call("previewAuditRetention", {"keep_days": 30})
    assert policy["through"] == policy["anchor"] and call("verifyAudit") == history
    assert call("applyAuditRetention", policy) == dict(history, keep_days=30)
    parent = {"name": "stable"}
    call("createRepository", parent)
    call("publishFiles", {**request, "put": [{**entry, **call("stageBlob", b"abc", repo="stable")}]}, **parent)
    call("forkRepository", {"name": "testing", "version": 1}, **parent)
    call("publishFiles", {"request_id": "prune", "base": 1, "put": [], "delete": [entry["path"]]}, name="testing")
    merge = {"branch": "testing", "version": 2, "base": 1, "request_id": "import", "resolutions": []}
    preview = call("previewMerge", merge, **parent)
    assert preview["conflicts"] == 0 and preview["entries"][0]["incoming"] is None
    merged = call("mergeFork", merge, **parent)
    assert merged["version"] == 2 and call("mergeFork", merge, **parent) == merged
    rules = {"immutable": True, "max_file_bytes": 1000, "required_paths": ["NOTICE"]}
    defined = call("defineTemplate", {"name": "stable", "base": 0, "description": "Tagged builds", "rules": rules})
    assert call("listTemplates") == [defined]
    call("createFromTemplate", {"name": "tagged", "template": "stable", "version": 1})
    operation = dict(action="template.create", target="planned", subject="stable", base=1, request_id="template-1")
    preview = call("previewOperation", operation)
    saved = call("saveOperationPlan", operation)
    assert saved["preview"] == preview and saved["result"] is None
    assert call("getOperationPlan", id=saved["plan_id"]) == saved
    assert saved in call("listPendingOperations")
    declined = call("saveOperationPlan", dict(operation, target="declined", request_id="decline-1"))
    assert call("rejectOperationPlan", id=declined["plan_id"])["expires_at"] == 0
    call("applyOperationPlan", id=declined["plan_id"], expected=410)
    applied = call("applyOperationPlan", id=saved["plan_id"])
    assert applied["result"]["version"] == 0
    assert call("applyOperationPlan", id=saved["plan_id"]) == applied
    retired = call("retireTemplate", name="stable", version="1")
    assert retired["uses"] == 2 and retired["retired"]
    settings = call("getSettings", name="tagged")
    assert settings["revision"] == 1 and settings["rules"] == rules
    assert call("getUploadLimits", name="tagged")["file_bytes"] == rules["max_file_bytes"]
    edit = {"base": 1, "rules": rules, "archived": True}
    assert call("setSettings", edit, name="tagged")["revision"] == 2
    call("setSettings", edit, name="tagged", expected=409)
    call("createRepository", {"name": "weekly"})
    change = {"path": "build-20261001.zip", **call("stageBlob", b"abc", repo="weekly")}
    call("publishFiles", {"request_id": "ship", "put": [change], "delete": [], "base": 0}, name="weekly")
    fold = {"base": 1, "request_id": "fold", "directory": ""}
    preview = call("previewFoldDates", fold, name="weekly")
    assert preview["moves"][0]["target"] == "build.zip"
    folded = call("foldDates", fold, name="weekly")
    assert folded["version"] == 2 and call("foldDates", fold, name="weekly") == folded
    for path, version in [(change["path"], 1), ("build.zip", 2)]:
        assert call("downloadFile", name="weekly", path=path, version=version) == b"abc"
    check_refs(call)
    check_npm(call)
    check_group(call)
    check_sources(call, upstream)
    temporary = dict(action="create", repo="temporary", branch="", expected_version=0,
                     expires_at=4102444800, id=0, reason="")
    schedule, = call("updateExpiry", temporary)
    assert call("listExpiries") == [schedule]
    rule = dict(branch="main", path="", keep_last=2, keep_days=5, revision=0)
    assert call("previewRetention", rule, name="temporary") == []
    saved = call("setRetention", rule, name="temporary")
    assert call("listRetention", name="temporary") == [dict(rule, revision=1)] == [saved]
    assert call("updateExpiry", dict(temporary, action="convert", id=schedule["id"],
                                     repo="", expires_at=0)) == []
    recoverable = {"name": "recoverable"}
    call("createRepository", recoverable)
    item = call("trashRepository", {"expected_version": 0, "days": 30}, **recoverable)
    assert call("listTrash") == [item]
    restored = call("restoreRepository", {"id": item["id"]}, **recoverable)
    assert restored == {**recoverable, "head": 0, "group": False}
    assert call("getSettings", **recoverable)["archived"]
    assert call("listTrash") == []
    call("logout", {})
    assert visited == routes.keys(), f"untested operations {routes.keys() - visited}"


def run_server(binary, routes, clients_only=False):
    with TemporaryDirectory(prefix="pkgpod-openapi-") as root, files_upstream() as upstream:
        admin = {"name": "operator", "password": secrets.token_urlsafe(20)}
        init = [binary, "init", "--data-dir", root, "--admin", admin["name"], "--password-stdin"]
        subprocess.run(init, input=admin["password"] + "\n", text=True, check=True,
                       stdout=subprocess.DEVNULL, timeout=30)
        args = [binary, "serve", "--listen", "127.0.0.1:0", "--data-dir", root,
                "--passkey-origin", "http://localhost", "--allow-upstream", upstream.url]
        with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as server:
            try:
                assert select.select([server.stdout], [], [], 15)[0], "startup timeout"
                addr = urlsplit(server.stdout.readline().strip())
                assert addr.hostname == "127.0.0.1" and addr.port, addr
                if not clients_only:
                    exercise(addr.port, routes, admin, upstream)
                check_clients(addr.port, routes, admin)
            finally:
                server.terminate()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run OpenAPI checks without python -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, help="Run against this server in a temporary directory")
    parser.add_argument("--clients-only", action="store_true",
                        help="With --bin, run just the generated client workflow")
    options = parser.parse_args()
    if options.clients_only and not options.bin:
        parser.error("--clients-only requires --bin")
    assert SPEC["openapi"].startswith("3.1.")
    check_models()
    check_formats()
    check_references(SPEC)
    routes = operations()
    print(f"OpenAPI models, references and {len(routes)} operations match")
    if options.bin:
        run_server(options.bin.resolve(), routes, options.clients_only)
        print("Generated clients published and downloaded the same file")
        if not options.clients_only:
            print("All documented operations returned the expected responses")
