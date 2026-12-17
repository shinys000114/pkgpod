#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise startup precedence, live previews and independent loopback listeners."""

import argparse
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPSConnection
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import urlsplit


def entries(report):
    return {row["name"]: row for row in report["settings"]}


def get(url, path, cert=None):
    parsed = urlsplit(url)
    if parsed.scheme == "https":
        context = ssl.create_default_context(cafile=str(cert))
        conn = HTTPSConnection(parsed.hostname, parsed.port, timeout=10, context=context)
    else:
        conn = HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


class Startup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="pkgpod-config-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.path = self.root / "pkgpod.toml"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
        self.env["NO_PROXY"] = "127.0.0.1"
        self.env["PKGPOD_CONFIG"] = str(self.path)
        self.base = f'version=1\ndata_dir={json.dumps(str(self.data))}\nlisten="127.0.0.1:0"\n'
        self.split = self.base + 'distribution_listen="127.0.0.1:0"\n'
        self.path.write_text(self.base)

    def cli(self, *args, fails=False, stdin=None):
        result = subprocess.run([binary, "--json", *args], text=True, input=stdin, timeout=30,
                                capture_output=True, env=self.env)
        if fails:
            self.assertNotEqual(result.returncode, 0)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    @contextmanager
    def serve(self, split=True, dev=True, stderr=None):
        args = [binary, "serve", *(["--dev"] if dev else [])]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=stderr, text=True, env=self.env) as child:
            addresses = queue.Queue()

            def read_addresses():
                for _ in range(2 if split else 1):
                    addresses.put(child.stdout.readline().strip())

            threading.Thread(target=read_addresses, daemon=True).start()
            try:
                management = addresses.get(timeout=15)
                self.assertEqual(urlsplit(management).hostname, "127.0.0.1")
                distribution = addresses.get(timeout=15) if split else management
                self.assertEqual(urlsplit(distribution).hostname, "127.0.0.1")
                self.env["PKGPOD_SERVER"] = management
                yield management, distribution
            finally:
                child.terminate()
                child.wait(timeout=10)

    def test_precedence(self):
        self.path.write_text(self.base + "reserve_bytes=123\nexternal_worker=true\n")
        self.env.update(PKGPOD_RESERVE_BYTES="234", PKGPOD_TOKEN="unused-test-value")
        file = entries(self.cli("config", "show"))
        self.assertEqual(file["reserve_bytes"]["source"], "environment")
        self.assertEqual(file["reserve_bytes"]["next"], "234")
        self.assertEqual(file["external_worker"]["source"], "file")
        self.assertEqual(file["public_https"]["source"], "default")
        self.env["PKGPOD_CONFIG"] = str(self.root / "missing.toml")
        self.assertIn("missing.toml", self.cli("config", "check", fails=True))
        report = self.cli("config", "check", "--config", self.path, "--reserve-bytes", "0",
                          "--external-worker=false")
        self.assertNotIn("unused-test-value", json.dumps(report))
        self.assertEqual(report["config_source"], "cli")
        row = entries(report)["reserve_bytes"]
        self.assertEqual((row["next"], row["overridden"]), ("0", ["environment=234", "file=123"]))
        self.assertEqual(entries(report)["external_worker"]["next"], "false")
        self.assertEqual(list(self.data.iterdir()), [])

    def test_validation(self):
        for extra, hint in [('unknown_key="hidden-value"', "unknown_key"),
                            ('reserve_bytes="hidden-value"', "reserve_bytes"),
                            ('data_dir="hidden-value"', "TOML"),
                            ('tls_key="hidden-value"', "tls-cert"),
                            ('cache_bytes=0', "cache_bytes"),
                            ('reserve_bytes=nan', "reserve_bytes"),
                            ('volume=[""]', "volume")]:
            self.path.write_text(self.base + extra)
            error = self.cli("config", "check", fails=True)
            self.assertIn(hint, error)
            self.assertNotIn("hidden-value", error)
        self.path.write_text(self.base.replace("version=1", "version=2"))
        self.assertIn("version = 1", self.cli("config", "check", fails=True))
        self.path.write_text(self.base)
        self.env["PKGPOD_LISTEN"] = ""
        self.assertIn("PKGPOD_LISTEN", self.cli("config", "show", fails=True))

    def test_host(self):
        missing = self.root / "missing"
        self.cli("config", "check", "--volume", missing)
        self.cli("config", "check", "--host", "--volume", missing, fails=True)
        self.assertFalse(missing.exists())
        self.assertEqual(self.cli("config", "check", "--host")["check"], "host")
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            addr = "127.0.0.1:" + str(busy.getsockname()[1])
            self.cli("config", "check", "--distribution-listen", addr)
            self.cli("config", "check", "--host", "--distribution-listen", addr, fails=True)
            self.cli("serve", "--dev", "--distribution-listen", addr, fails=True)
            self.cli("config", "check", "--listen", addr, "--distribution-listen", addr, fails=True)
        self.assertEqual(list(self.data.iterdir()), [])

    def test_dual_stack(self):
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            self.skipTest("IPv6 loopback is unavailable")
        self.path.write_text(self.split + "dual_stack=true\nshutdown_seconds=5\n")
        self.cli("config", "check", "--host")
        with self.serve() as (admin, public):
            for scheme in ("127.0.0.1", "[::1]"):
                management = admin.replace("127.0.0.1", scheme)
                distribution = public.replace("127.0.0.1", scheme)
                self.assertEqual(get(management, "/api/v1/health")[0], 200)
                self.assertEqual(get(distribution, "/v2/")[0], 200)
                self.assertEqual(get(management, "/v2/")[0], 404)
                self.assertEqual(get(distribution, "/api/v1/health")[0], 404)
        self.cli("config", "check", "--listen", "[::1]:9090",
                 "--distribution-listen", "127.0.0.1:9090", fails=True)
        self.cli("config", "check", "--listen", "127.0.0.2:0", fails=True)
        self.cli("config", "check", "--shutdown-seconds", "0", fails=True)
        with socket.socket(socket.AF_INET6) as busy:
            busy.bind(("::1", 0))
            busy.listen()
            addr = f"127.0.0.1:{busy.getsockname()[1]}"
            self.cli("config", "check", "--host", "--listen", addr, fails=True)
            self.cli("serve", "--dev", "--listen", addr, fails=True)

    @unittest.skipUnless(os.name == "posix", "requires SIGTERM")
    def test_shutdown_at_readiness(self):
        # A supervisor can stop the server as soon as it prints its first
        # address, even before the second listener has been announced.
        for config in (self.base, self.split):
            self.path.write_text(config)
            with subprocess.Popen([binary, "serve", "--dev", "--shutdown-seconds", "5"],
                                  stdout=subprocess.PIPE, text=True, env=self.env) as child:
                try:
                    address = child.stdout.readline()
                    child.terminate()
                    self.assertEqual(urlsplit(address.strip()).hostname, "127.0.0.1")
                    self.assertEqual(child.wait(timeout=10), 0)
                finally:
                    if child.poll() is None:
                        child.kill()

    @unittest.skipUnless(os.name == "posix", "requires SIGTERM")
    def test_drain_active_publication(self):
        # The server acknowledges the headers before shutdown. Complete the
        # same in-flight operation and verify the commit after reopening.
        with subprocess.Popen([binary, "serve", "--dev", "--shutdown-seconds", "5"],
                              stdout=subprocess.PIPE, text=True, env=self.env) as child:
            try:
                port = urlsplit(child.stdout.readline().strip()).port
                with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
                    with conn.makefile("rb") as response:
                        body = b'{"name":"drained"}'
                        conn.sendall(b"POST /api/v1/repos HTTP/1.1\r\nHost: localhost\r\n"
                                     b"Expect: 100-continue\r\nContent-Type: application/json\r\n"
                                     + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
                        self.assertIn(b"100 Continue", response.readline())
                        self.assertEqual(response.readline(), b"\r\n")
                        child.terminate()
                        conn.sendall(body)
                        self.assertIn(b"200 OK", response.readline())
                self.assertEqual(child.wait(timeout=10), 0)
            finally:
                if child.poll() is None:
                    child.kill()
        with self.serve(split=False) as (admin, _):
            self.assertIn(b"drained", get(admin, "/api/v1/repos")[1])

    def test_registered_media(self):
        extra = self.root / "extra"
        extra.mkdir()
        self.path.write_text(self.base + f'volume=[{json.dumps(str(extra))}]\n')
        self.cli("config", "check", "--host")
        self.assertEqual(list(extra.iterdir()), [])
        with self.serve(split=False):
            pass
        self.cli("config", "check", "--host")
        extra.rename(self.root / "disconnected")
        extra.mkdir()
        self.assertIn("identity changed", self.cli("config", "check", "--host", fails=True))
        self.assertEqual(list(extra.iterdir()), [])

    def test_production(self):
        origins = 'management_origin="https://admin.example.test"\ndistribution_origin="https://packages.example.test"\n'
        valid = self.split + origins + 'production=true\npublic_https=true\n'
        for invalid in (valid.replace('production=true', 'production=false'),
                        valid.replace('public_https=true', 'public_https=false'),
                        valid.replace('packages.example.test', 'admin.example.test:8443'),
                        valid.replace('127.0.0.1', '0.0.0.0'),
                        valid.replace('https://packages', 'http://packages'),
                        self.split.replace('127.0.0.1', '0.0.0.0')):
            self.path.write_text(invalid)
            self.cli("config", "check", fails=True)
        self.path.write_text(valid)
        self.cli("config", "check", "--host")
        self.cli("serve", "--dev", fails=True)
        self.cli("init", "--admin", "operator", "--password-stdin", stdin=secrets.token_hex(20)+"\n")
        with self.serve(dev=False) as (admin, public):
            for url, host, expected in ((admin, "admin.example.test", 200),
                                        (admin, "packages.example.test", 421),
                                        (public, "admin.example.test:443", 421),
                                        (public, "packages.example.test", 404)):
                conn = HTTPConnection("127.0.0.1", urlsplit(url).port, timeout=5)
                conn.request("GET", "/api/v1/health", headers={"Host":host,"X-Forwarded-Host":"admin.example.test"})
                reply = conn.getresponse()
                self.assertEqual(reply.status, expected)
                if expected == 200:
                    self.assertIn("max-age", reply.getheader("Strict-Transport-Security"))
                conn.close()

    def test_public_origin(self):
        self.path.write_text(self.split + 'public_https=true\ndistribution_origin="https://packages.example.test"\n')
        with self.serve() as (admin, _):
            self.assertIn(b"https://packages.example.test", get(admin, "/")[1])

    def test_live(self):
        self.path.write_text(self.split + "reserve_bytes=11\n")
        with self.serve() as (admin, public):
            self.assertNotEqual(admin, public)
            report = self.cli("startup")
            self.assertEqual((report["management"], report["distribution"]), (admin, public))
            self.path.write_text(self.split + "reserve_bytes=22\n")
            row = entries(self.cli("startup"))["reserve_bytes"]
            self.assertTrue(row["changed"])
            self.assertEqual(row["active_source"], "file")
            self.assertEqual((row["saved"], row["active"], row["next"], row["applies"]),
                             ("22", "11", "22", "restart"))
            self.path.write_text(self.split + "reserve_bytes=\n")
            broken = self.cli("startup")
            self.assertIn("invalid TOML", broken["error"])
            self.assertEqual(entries(broken)["reserve_bytes"]["active"], "11")
            self.assertIsNone(entries(broken)["reserve_bytes"]["next"])
            self.path.write_text(self.split + "reserve_bytes=22\n")
            self.assertEqual(get(admin, "/api/v1/health")[0], 200)
            self.assertEqual(get(admin, "/")[0], 200)
            self.assertIn(public.encode(), get(admin, "/")[1])
            for path in ("/", "/api/v1/health", "/api/v1/startup", "/metrics", "/app.js"):
                self.assertEqual(get(public, path)[0], 404, path)
            self.assertEqual(get(admin, "/v2/")[0], 404)
            self.assertEqual(get(public, "/v2/")[0], 200)
            artifact = self.root / "artifact"
            artifact.write_bytes(b"package")
            self.cli("repo", "create", "builds")
            self.cli("file", "publish", "builds", "--expected-version", "0",
                     "--request-id", "publish", "--put", f"pkg={artifact}")
            self.cli("distribution", "publish", "builds", "--version", "1",
                     "--host", urlsplit(public).netloc, "--format", "files", "--prefix", "downloads",
                     "--public")
            self.assertEqual(get(public, "/downloads/pkg"), (200, b"package"))
            self.assertEqual(get(public, "/dav/builds/latest/pkg"), (200, b"package"))
            self.assertEqual(get(admin, "/dav/builds/latest/pkg")[0], 404)
            link = self.cli("share", "create", "builds", "pkg", "--version", "1", "--ttl-seconds", "600")
            self.assertTrue(link["path"].startswith(public + "/s/"))
            path = urlsplit(link["path"]).path
            self.assertEqual(get(public, path), (200, b"package"))
            for item in (path, "/downloads/pkg"):
                self.assertEqual(get(admin, item)[0], 404)
        with self.serve():
            self.assertEqual(entries(self.cli("startup"))["reserve_bytes"]["active"], "22")

    def test_init_and_combined_listener(self):
        self.cli("init", "--admin", "operator", "--password-stdin", stdin=secrets.token_hex(20)+"\n")
        with self.serve(split=False, dev=False) as (admin, _):
            self.assertEqual(get(admin, "/api/v1/health")[0], 200)
            self.assertEqual(get(admin, "/api/v1/startup")[0], 401)
            self.assertEqual(get(admin, "/v2/")[0], 401)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_split_tls(self):
        cert, key = self.root / "test.crt", self.root / "test.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=IP:127.0.0.1"], capture_output=True, check=True)
        self.path.write_text(self.split + f'tls_cert={json.dumps(str(cert))}\ntls_key={json.dumps(str(key))}\n')
        checked = self.cli("config", "check", "--host")
        self.assertNotIn(str(key), json.dumps(checked))
        with self.serve() as (admin, public):
            self.assertTrue(admin.startswith("https://") and public.startswith("https://"))
            self.assertEqual(get(admin, "/api/v1/health", cert)[0], 200)
            self.assertEqual(get(public, "/v2/", cert)[0], 200)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_tls_names_and_rotation(self):
        def pair(stem, san):
            cert = self.root / (stem + ".pem")
            key = self.root / (stem + ".key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                            "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=test",
                            "-addext", "subjectAltName=" + san], capture_output=True, check=True)
            return cert, key

        name = "packages.example.test"
        primary = pair("primary", "IP:127.0.0.1")
        named = pair("named", "DNS:" + name)
        other = pair("other", "DNS:other.example.test")
        replacement = pair("next", "DNS:" + name)
        fallback = pair("next-default", "IP:127.0.0.1")
        names = [f"{name}={named[0]},{named[1]}",
                 f"other.example.test={other[0]},{other[1]}"]
        self.path.write_text(self.split +
            f'tls_cert={json.dumps(str(primary[0]))}\ntls_key={json.dumps(str(primary[1]))}\n'
            'tls_name="127.0.0.1"\ntls_reload_seconds=1\ntls_warn_days="3,1"\n'
            f'tls_sni={json.dumps(names)}\n')
        checked = self.cli("config", "check", "--host", "--tls-sni", names[0], "--tls-sni", names[1])
        by_name = entries(checked)
        self.assertIn(name, by_name["tls_sni"]["next"])
        self.assertIn("valid until", by_name["tls_cert"]["next"])
        self.assertIn("new connections", by_name["tls_cert"]["next"])
        for key in (primary[1], named[1], other[1]):
            self.assertNotIn(str(key), json.dumps(checked))
        self.assertIn("does not cover", self.cli("config", "check", "--host",
                                                "--tls-name", "wrong.example.test", fails=True))
        self.assertIn("Duplicate TLS", self.cli("config", "check", "--tls-sni", names[0],
                                              "--tls-sni", names[0], fails=True))
        options = subprocess.run(["openssl", "x509", "-help"], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, check=True).stdout
        if "-not_before" in options:
            expired = self.root / "expired.pem"
            subprocess.run(["openssl", "x509", "-in", primary[0], "-signkey", primary[1],
                            "-out", expired, "-not_before", "200101000000Z",
                            "-not_after", "200102000000Z"], capture_output=True, check=True)
            self.assertIn("expired", self.cli("config", "check", "--host", "--tls-cert",
                                              expired, fails=True))
        self.env["PKGPOD_TLS_SNI"] = json.dumps(names)
        self.assertEqual(entries(self.cli("config", "show"))["tls_sni"]["source"], "environment")

        def connect(url, dns, cert):
            port = urlsplit(url).port
            ctx = ssl.create_default_context(cafile=str(cert))
            conn = HTTPConnection("127.0.0.1", port, timeout=10)
            conn.connect()
            conn.sock = ctx.wrap_socket(conn.sock, server_hostname=dns)
            self.addCleanup(conn.close)
            self.assertEqual(conn.sock.getpeercert(binary_form=True),
                             ssl.PEM_cert_to_DER_cert(cert.read_text()))
            return conn

        def health(conn):
            conn.request("GET", "/api/v1/health")
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 200)

        log = self.root / "tls.log"

        def await_log(message):
            until = time.monotonic() + 10
            while time.monotonic() < until:
                if message in log.read_text():
                    return
                time.sleep(0.1)
            self.fail(log.read_text())

        with log.open("wb") as output, self.serve(stderr=output) as (admin, public):
            await_log("expires within 3 day(s)")
            old = connect(admin, name, named[0])
            health(old)
            sock = old.sock
            connect(public, "other.example.test", other[0]).close()
            # One incomplete pair keeps even the other names on the previous set.
            old_default = self.root / "old-default.pem"
            old_named = self.root / "old-named.pem"
            shutil.copy(primary[0], old_default)
            shutil.copy(named[0], old_named)
            shutil.copy(replacement[0], named[0])
            for source, target in zip(fallback, primary):
                shutil.copy(source, target)
            await_log("TLS reload failed")
            connect(admin, name, old_named).close()
            connect(admin, "127.0.0.1", old_default).close()
            connect(public, "127.0.0.1", old_default).close()
            shutil.copy(replacement[1], named[1])
            await_log("TLS certificates replaced")
            connect(admin, name, replacement[0]).close()
            connect(public, name, replacement[0]).close()
            connect(public, "127.0.0.1", fallback[0]).close()
            health(old)
            self.assertIsNotNone(sock)
            self.assertIs(old.sock, sock)
            old.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    binary = parser.parse_args().bin.resolve(strict=True)
    unittest.main(argv=["startup"], verbosity=2)
