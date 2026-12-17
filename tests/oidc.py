#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Sign in through a disposable loopback OIDC issuer using Chromium and OpenSSL."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from playwright.sync_api import expect, sync_playwright


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def encoded_json(**data):
    return encode(json.dumps(data).encode())


@contextmanager
def issuer(root, origin):
    key = root / "fixture.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                    "-pkeyopt", "rsa_keygen_pubexp:65537", "-out", key],
                   check=True, capture_output=True, timeout=20)
    modulus = subprocess.check_output(["openssl", "rsa", "-in", key, "-noout", "-modulus"],
                                      text=True, timeout=10).strip().split("=")[1]
    jwk = dict(kid="fixture", kty="RSA", use="sig", alg="RS256",
               n=encode(bytes.fromhex(modulus)), e="AQAB")
    grants = {}
    callback = origin + "/api/v1/auth/oidc/callback"

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            route = urlsplit(self.path)
            if route.path == "/tenant/.well-known/openid-configuration":
                self.respond(dict(issuer=base, authorization_endpoint=base + "/authorize",
                                  token_endpoint=base + "/token", jwks_uri=base + "/keys",
                                  response_types_supported=["code"], subject_types_supported=["public"],
                                  id_token_signing_alg_values_supported=["RS256"]))
            elif route.path == "/tenant/keys":
                self.respond(dict(keys=[jwk]))
            elif route.path == "/tenant/authorize":
                query = parse_qs(route.query, strict_parsing=True)
                assert query["client_id"] == ["demo"] and query["redirect_uri"] == [callback]
                assert query["response_type"] == ["code"] and query["scope"] == ["openid"]
                assert query["code_challenge_method"] == ["S256"]
                code = secrets.token_urlsafe(32)
                grants[code] = query
                params = urlencode(dict(code=code, state=query["state"][0], iss=base))
                self.send_response(303)
                self.send_header("Location", callback + "?" + params)
                self.end_headers()
            else:
                self.send_error(404)

        def do_POST(self):
            assert self.path == "/tenant/token"
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            assert form["grant_type"] == ["authorization_code"] and form["client_id"] == ["demo"]
            assert form["redirect_uri"] == [callback]
            query = grants.pop(form["code"][0])
            proof = hashlib.sha256(form["code_verifier"][0].encode()).digest()
            assert query["code_challenge"] == [encode(proof)]
            now = int(time.time())
            header = encoded_json(alg="RS256", typ="JWT", kid="fixture")
            claims = encoded_json(iss=base, aud="demo", sub="staff-1", iat=now, exp=now+120,
                                  nonce=query["nonce"][0])
            signed = (header + "." + claims).encode()
            signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", key],
                                                input=signed, timeout=10)
            self.respond(dict(id_token=signed.decode() + "." + encode(signature),
                              token_type="Bearer", access_token="local-fixture", expires_in=120))

    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        base = f"http://127.0.0.1:{server.server_port}/tenant"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield base
        finally:
            server.shutdown()


@contextmanager
def instance(binary, root, origin, provider):
    config = root / "oidc.toml"
    config.write_text(f'origin = "{origin}"\nissuer = "{provider}"\nclient_id = "demo"\n')
    env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
    env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    password = secrets.token_urlsafe(24)
    data = root / "data"
    subprocess.run([binary, "init", "--admin", "owner", "--data-dir", data, "--password-stdin"],
                   text=True, input=password+"\n", env=env, timeout=30, check=True)
    server = subprocess.Popen([binary, "serve", "--data-dir", data, "--listen", urlsplit(origin).netloc,
                               "--oidc-config", config], stdout=subprocess.PIPE, text=True, env=env)
    try:
        assert server.stdout.readline().strip().rstrip("/") == origin
        yield password
    finally:
        server.terminate()
        server.wait(timeout=15)
        server.stdout.close()


def exercise(browser, origin, provider, password):
    local = browser.new_page(locale="ko-KR")
    page = browser.new_page(locale="ko-KR")
    api = origin + "/api/v1"

    def post(route, data):
        response = local.request.post(api + route, data=data, headers={"Origin": origin})
        assert response.ok, (route, response.status)
        return response.json()

    def apply(snapshot):
        review = post("/directory/preview", snapshot)
        assert post("/directory/apply", review) == review

    post("/auth/login", dict(name="owner", password=password))
    post("/teams", dict(name="build"))
    source = dict(action="sync", provider=provider, user="owner", subject="staff-1",
                  groups=["staff"], rules=[dict(group="staff", team="build")])
    apply(source)
    before, = local.request.get(api + "/auth/oidc/account").json()
    assert before == dict(issuer=provider, subject="staff-1", last_login=None)

    page.goto(origin)
    external = page.get_by_role("button", name="외부 계정으로 로그인", exact=True)
    external.click()
    expect(page.locator("#account")).to_have_text("owner", timeout=20000)
    assert page.url == origin + "/"
    page.get_by_role("button", name="내 계정").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("staff-1 · 마지막 로그인")
    after, = page.request.get(api + "/auth/oidc/account").json()
    assert after["last_login"] and after == dict(before, last_login=after["last_login"])

    apply(dict(source, groups=[]))
    assert page.request.get(api + "/auth/oidc/account").json() == [after]
    apply(dict(source, action="unlink", groups=[], rules=[]))
    page.reload()
    expect(external).to_be_visible()
    assert local.request.get(api + "/auth/me").json()["name"] == "owner"
    assert local.request.get(api + "/auth/oidc/account").json() == []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
    with tempfile.TemporaryDirectory() as folder, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM") or shutil.which("chromium"))
        try:
            root = Path(folder)
            with issuer(root, origin) as provider:
                with instance(args.bin.resolve(), root, origin, provider) as password:
                    exercise(browser, origin, provider, password)
        finally:
            browser.close()
    print("OIDC browser login, resync, unlink and independent local session OK")


if __name__ == "__main__":
    main()
