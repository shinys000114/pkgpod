#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse a direct RC1 upgrade and a separate RC1 recovery on loopback."""
import argparse
import contextlib
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
from urllib.parse import urlsplit
from urllib.request import urlopen

from openapi import files_upstream


def schema(root):
    with contextlib.closing(sqlite3.connect((root / "catalog.sqlite").as_uri()+"?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        return db.execute("PRAGMA user_version").fetchone()[0]


@contextlib.contextmanager
def start(binary, data, origin, port=0):
    process = subprocess.Popen([binary, "serve", "--listen", f"127.0.0.1:{port}", "--data-dir", data,
                                "--allow-upstream", origin], stdout=subprocess.PIPE, text=True, env=env)
    try:
        address = process.stdout.readline().strip().rstrip("/")
        assert urlsplit(address).hostname == "127.0.0.1"
        yield address
    finally:
        process.terminate()
        process.wait(timeout=30)


def run(binary, token, *args, password=None):
    p = subprocess.run([binary, "--json", "--server", url, *args], text=True, capture_output=True,
                       env=dict(env, PKGPOD_TOKEN=token), timeout=80, input=password)
    assert not p.returncode, (args[0:2], p.returncode, p.stderr[:160])
    return json.loads(p.stdout)


def offline(binary, *args):
    subprocess.run([binary, *args], env=env, check=True, stdout=subprocess.DEVNULL, timeout=60)


def check(binary):
    assert run(binary, legacy, "repo", "list")[0]["head"] == 3
    assert run(binary, legacy, "file", "list", "hosted")["files"][0]["sha256"] == sha256(b"first").hexdigest()
    assert run(binary, owner, "key", "list") == keys
    for path, expected in [("/hosted/item", b"first"), ("/mirror/bundle.bin", b"remote"), ("/proxy/bundle.bin", b"remote")]:
        with urlopen(url + path, timeout=15) as response:
            assert response.read() == expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-bin", type=Path, required=True)
    parser.add_argument("--bin", type=Path, required=True)
    options = parser.parse_args()
    old, new = options.old_bin.resolve(), options.bin.resolve()
    env = {k:v for k,v in os.environ.items() if not k.startswith("PKGPOD_")}
    env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    assert subprocess.check_output([old, "-V"], text=True).strip() == "pkgpod 1.0.0-rc1"
    with tempfile.TemporaryDirectory() as tmp, files_upstream() as origin:
        origin.artifact = b"remote"
        data, backup, recovery, body = [Path(tmp)/name for name in ("data", "backup", "recovery", "input")]
        pwd = secrets.token_urlsafe(24)+"\n"
        subprocess.run([old, "init", "--admin", "owner", "--data-dir", data, "--password-stdin"],
                       input=pwd, text=True, check=True, env=env)
        with start(old, data, origin.url) as url:
            host, port = urlsplit(url).netloc, urlsplit(url).port
            owner = run(old, "", "login", "--name", "owner", "--password-stdin", password=pwd)["token"]
            def admin(*args, **kw):
                return run(old, owner, *args, **kw)
            admin("user", "create", "reader", "--password-stdin", password=pwd)
            admin("team", "create", "operators")
            admin("team", "set-members", "operators", "--member", "reader")
            admin("repo", "create", "hosted")
            admin("repo", "set-grants", "hosted", "--grant", "team:operators:reader")
            user = run(old, "", "login", "--name", "reader", "--password-stdin", password=pwd)["token"]
            legacy = run(old, user, "token", "create", "hosted", "--role", "reader", "--ttl-seconds", "900")["token"]
            for n, value in enumerate(("first", "second")):
                body.write_text(value)
                admin("file", "publish", "hosted", "--expected-version", str(n), "--put", f"item={body}",
                      "--request-id", value)
            admin("version", "rollback", "hosted", "--to-version", "1", "--expected-version", "2", "--request-id", "restore")
            admin("key", "create", "archive", "--uid", "Test Archive <archive@example.test>")
            keys = admin("key", "list")
            admin("distribution", "publish", "hosted", "--version", "3", "--host", host, "--prefix", "hosted",
                  "--public", "--format", "files")
            for mode in ("mirror", "proxy"):
                admin("source", "create", mode, "--mode", mode, "--url", origin.url, "--format", "files",
                      "--public", "--host", host, "--prefix", mode, "--interval", "0")
            check(old)
            assert schema(data) == 35
        offline(old, "backup", "--data-dir", data, "--output", backup)
        offline(new, "verify-backup", "--input", backup)
        with start(new, data, origin.url, port) as url:
            assert schema(data) >= 37
            check(new)
            check(old)
            token = run(new, owner, "token", "delegate", "--repo", "hosted", "--name", "upgrade")["token"]
            assert run(new, token, "repo", "list")[0]["name"] == "hosted"
        offline(old, "restore", "--input", backup, "--data-dir", recovery)
        with start(old, recovery, origin.url, port) as url:
            assert schema(recovery) == 35
            check(old)
        print("RC1 catalog, identity, releases, keys, mirror, proxy, upgrade and isolated rollback OK")
