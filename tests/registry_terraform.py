# SPDX-License-Identifier: AGPL-3.0-only
"""Direct and reverse-proxied HTTPS service discovery, native Terraform module plans and provider checksums.

Requires openssl and terraform on PATH (or TERRAFORM=/path/to/terraform).
The test process owns its TLS certificate, local CLI configuration and server.
"""
import hashlib
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import os
import queue
import ssl
import subprocess
import tarfile
import threading
from urllib.parse import urljoin, urlsplit
from zipfile import ZipFile

import files
import registry


def module_archive(marker, *, mixed=False):
    raw = BytesIO()
    value = "${local.marker}" if mixed else marker
    files = {"main.tf.json": json.dumps({"output": {"marker": {"value": value}}}).encode()}
    if mixed:
        files["locals.tf"] = f'locals {{ marker = "{marker}" }}\n'.encode()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for path, content in files.items():
            member = tarfile.TarInfo(path)
            member.size = len(content)
            archive.addfile(member, BytesIO(content))
    return raw.getvalue()


def tls_proxy(backend, cert, key):
    class Handler(BaseHTTPRequestHandler):
        def forward(self):
            conn = HTTPConnection("127.0.0.1", backend, timeout=240)
            try:
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                conn.request(self.command, self.path, body, dict(self.headers))
                response = conn.getresponse()
                self.send_response(response.status)
                for name, value in response.getheaders():
                    if name.lower() not in {"transfer-encoding", "connection", "date", "server"}:
                        self.send_header(name, value)
                self.end_headers()
                self.wfile.write(response.read())
            finally:
                conn.close()

        do_GET = do_POST = do_PUT = forward

        def log_message(self, *_):
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    proxy.socket = context.wrap_socket(proxy.socket, server_side=True)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    return proxy


class Terraform(registry.Fixture):
    def start(self):
        cert = self.root / "localhost.pem"
        key = self.root / "localhost.key"
        self.run_tool("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                      "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                      "-keyout", key, "-out", cert)
        self.context = ssl.create_default_context(cafile=str(cert))
        proxied = self._testMethodName.startswith("test_proxy_")
        flags = ["--public-https"] if proxied else ["--tls-cert", cert, "--tls-key", key]
        if files.options.proxy:
            self.origin = registry.Fixture()
            self.addCleanup(self.origin.doCleanups)
            self.origin.setUp()
            self.source_url = self.origin.url + "/"
            flags.extend(["--allow-upstream", self.source_url])
        self.process = subprocess.Popen(
            [files.options.bin, "serve", "--dev", "--listen", "127.0.0.1:0",
             "--data-dir", self.root / "data", *flags],
            stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(self.stop, self.process)
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(self.process.stdout.readline()),
                         daemon=True).start()
        self.url = ready.get(timeout=files.TIMEOUT).strip().rstrip("/")
        address = urlsplit(self.url)
        if proxied:
            self.assertEqual(address.scheme, "http")
            proxy = tls_proxy(address.port, cert, key)
            self.addCleanup(proxy.server_close)
            self.addCleanup(proxy.shutdown)
            self.url = f"https://127.0.0.1:{proxy.server_port}"
            address = urlsplit(self.url)
        self.assertEqual((address.scheme, address.hostname), ("https", "127.0.0.1"), self.url)
        self.assertTrue(address.port)
        self.port = address.port
        self.host = address.netloc
        config = self.root / "terraform.rc"
        config.write_text("disable_checkpoint = true\n")
        self.env = {"SSL_CERT_FILE": str(cert), "CHECKPOINT_DISABLE": "1", "TF_IN_AUTOMATION": "1",
                    "TF_CLI_CONFIG_FILE": str(config), "TF_DATA_DIR": str(self.root / "tf-data")}
        self.project = self.root / "project"
        self.project.mkdir()

    def request(self, method, url, data=None, headers=None):
        connection = HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=240)
        try:
            connection.request(method, url, data, headers or {})
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        finally:
            connection.close()

    def terraform(self, *args):
        return self.run_tool(os.getenv("TERRAFORM", "terraform"), *args, env=self.env,
                             cwd=self.project)

    def get(self, path):
        status, _, data = self.request("GET", path)
        self.assertEqual(status, 200, (path, data[:500]))
        return data

    def discovery(self, kind):
        path = "/.well-known/terraform.json"
        response = json.loads(self.get(path))
        target = urljoin(self.url + path, response[kind + ".v1"])
        self.assertEqual(target, f"{self.url}/infra/v1/{kind}/")

    def connect(self):
        self.proxy_name = "terraform"
        result = self.api("sources", {
            "name": self.proxy_name, "mode": "proxy", "url": self.source_url,
            "key_armor": "", "interval": 0,
            "config": {
                "format": "terraform", "version": 0, "suite": "", "components": [],
                "architectures": [], "key": "", "host": self.host, "prefix": "infra",
                "host_key": False, "repo_key": False, "central_key": False,
            },
        })
        self.assertEqual(result["files"], 0)

    def test_module(self):
        releases = {"modules/fixture/hello/local/1.0.0.tar.gz": module_archive("old", mixed=True),
                    "modules/fixture/hello/local/1.1.0.tar.gz": module_archive("ready")}
        if files.options.proxy:
            self.origin.publish_inputs("modules", releases.items())
            self.origin.api("repos/modules/distribution", {
                "format": "terraform", "version": 1, "suite": "", "components": [],
                "architectures": [], "key": "", "host": urlsplit(self.origin.url).netloc,
                "prefix": "upstream", "host_key": False, "repo_key": False, "central_key": False,
            })
            self.connect()
            base = self.url + "/infra/"
        else:
            base = self.distribute("terraform", releases, prefix="infra")
        self.discovery("modules")
        for version in ("1.0.0", "1.1.0"):
            route = f"/infra/v1/modules/fixture/hello/local/{version}/download"
            status, headers, _ = self.request("GET", route)
            self.assertIn(status, (200, 204))
            target = urljoin(self.url + route, headers["X-Terraform-Get"])
            path = f"modules/fixture/hello/local/{version}.tar.gz"
            self.assertEqual(target.split("?", 1)[0], base + path)
            self.assertEqual(self.get(urlsplit(target).path), releases[path])

        if files.options.proxy:
            self.get("/infra/v1/modules/fixture/hello/local/versions")
            self.origin.stop(self.origin.process)
            for path, content in releases.items():
                self.assertEqual(self.get("/infra/" + path), content)
        (self.project / "main.tf").write_text(f"""
module "demo" {{
  source  = "{self.host}/fixture/hello/local"
  version = "~> 1.0"
}}
output "result" {{ value = module.demo.marker }}
module "mixed" {{
  source  = "{self.host}/fixture/hello/local"
  version = "1.0.0"
}}
output "mixed" {{ value = module.mixed.marker }}
""")
        self.terraform("init", "-input=false", "-no-color", "-backend=false")
        self.assertTrue(json.loads(self.terraform("validate", "-json"))["valid"])
        self.terraform("plan", "-input=false", "-refresh=false", "-no-color", "-out=plan")
        plan = json.loads(self.terraform("show", "-json", "plan"))
        self.assertEqual(plan["planned_values"]["outputs"]["result"]["value"], "ready")
        self.assertEqual(plan["planned_values"]["outputs"]["mixed"]["value"], "old")
        self.assertFalse(plan.get("resource_changes"))

    def test_provider(self):
        # This archive is deliberately inert. Terraform's lock command only
        # downloads and verifies it; no provider process is started.
        name = "terraform-provider-sample_1.2.0_linux_amd64.zip"
        path = "providers/fixture/sample/1.2.0/" + name
        raw = BytesIO()
        with ZipFile(raw, "w") as archive:
            archive.writestr("terraform-provider-sample_v1.2.0", "static provider fixture")
        package = raw.getvalue()
        digest = hashlib.sha256(package).hexdigest()
        upstream = self.origin if files.options.proxy else self
        key = upstream.api("keys", {"id": "signer", "uid": "Test Archive <terraform@example.test>"})
        if files.options.proxy:
            upstream.publish_inputs("providers", [(path, package)])
            upstream.api("repos/providers/distribution", {
                "format": "terraform", "version": 1, "suite": "", "components": [], "architectures": [],
                "key": key["id"], "host": urlsplit(upstream.url).netloc, "prefix": "remote",
                "host_key": False, "repo_key": False, "central_key": False,
            })
            self.connect()
        else:
            self.distribute("terraform", {path: package}, name="providers", prefix="infra", key=key["id"])
        self.discovery("providers")
        route = "/infra/v1/providers/fixture/sample/"
        versions = json.loads(self.get(route + "versions"))
        self.assertEqual(versions["versions"][0]["version"], "1.2.0")
        download = json.loads(self.get(route + "1.2.0/download/linux/amd64"))
        self.assertEqual(download["filename"], name)
        self.assertEqual(download["shasum"], digest)
        self.assertEqual(download["download_url"], self.url + "/infra/" + path)
        self.assertEqual(self.get("/infra/" + path), package)
        for field in ("shasums_url", "shasums_signature_url"):
            self.assertTrue(download[field].startswith(self.url + "/infra/"), download[field])
            body = self.get(urlsplit(download[field]).path)
            self.assertTrue(body)
            if field == "shasums_url":
                self.assertIn([digest, name], [line.split() for line in body.decode().splitlines()])
        if files.options.proxy:
            self.origin.stop(self.origin.process)
        signing = download["signing_keys"]["gpg_public_keys"][0]
        self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", signing["ascii_armor"])
        (self.project / "main.tf").write_text(f"""
terraform {{
  required_providers {{
    sample = {{
      source  = "{self.host}/fixture/sample"
      version = "1.2.0"
    }}
  }}
}}
""")
        self.terraform("providers", "lock", "-no-color", "-platform=linux_amd64")
        lock = (self.project / ".terraform.lock.hcl").read_text()
        self.assertIn(self.host + "/fixture/sample", lock)
        self.assertIn("zh:" + digest, lock)


    test_proxy_module = test_module
    test_proxy_provider = test_provider


if __name__ == "__main__":
    # Local development key generation may take longer than ordinary file I/O.
    files.TIMEOUT = 240
    registry.main(Terraform)
