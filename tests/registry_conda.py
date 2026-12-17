#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate both Conda package layouts. Use only a temporary loopback channel."""
import bz2
import hashlib
import io
import json
import shutil
import subprocess
import tarfile
import zipfile

import registry


def archive(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return raw.getvalue()


def package(name, modern, subdir='noarch'):
    def zstd(data):
        return subprocess.check_output(["zstd", "-q", "-c"], input=data, timeout=15)

    path = "share/" + name + ".txt"
    body = name.encode()
    index = dict(name=name, version="1.0", build="0", build_number=0,
                 subdir=subdir, depends=[], license="MIT")
    if subdir == "noarch":
        index["noarch"] = "generic"
    record = dict(_path=path, path_type="hardlink", size_in_bytes=len(body),
                  sha256=hashlib.sha256(body).hexdigest())
    info = {
        "info/index.json": json.dumps(index).encode(),
        "info/files": (path + "\n").encode(),
        "info/paths.json": json.dumps(dict(paths_version=1, paths=[record])).encode(),
    }
    if not modern:
        return bz2.compress(archive({**info, path: body}))
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, mode="w") as z:
        z.writestr("metadata.json", '{"conda_pkg_format_version":2}')
        z.writestr(f"pkg-{name}-1.0-0.tar.zst", zstd(archive({path: body})))
        z.writestr(f"info-{name}-1.0-0.tar.zst", zstd(archive(info)))
    return raw.getvalue()


class Conda(registry.Fixture):
    def test_native_archive_installation(self):
        packages = {"podclassic": ("tar.bz2", package("podclassic", False))}
        if shutil.which("zstd"):
            packages["podmodern"] = ("conda", package("podmodern", True))
        files = {f"incoming/{name}.{ext}": data for name, (ext, data) in packages.items()}
        base = self.distribute("conda", files)
        status, _, data = self.request("GET", "/conda/noarch/repodata.json")
        self.assertEqual(status, 200)
        channel = json.loads(data)
        self.assertEqual(channel["info"]["subdir"], "noarch")
        for name, (ext, payload) in packages.items():
            filename = f"{name}-1.0-0.{ext}"
            key = "packages.conda" if ext == "conda" else "packages"
            record = channel[key][filename]
            self.assertEqual(record["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(record["md5"], hashlib.md5(payload).hexdigest())
            self.assertEqual(record["size"], len(payload))
            self.assertEqual(self.request("GET", "/conda/noarch/" + filename)[2], payload)

        if shutil.which("micromamba"):
            prefix = self.root / "environment"
            self.run_tool("micromamba", "create", "--no-rc", "--override-channels",
                          "--yes", "--channel", base, "--prefix", prefix, *packages,
                          env={"MAMBA_ROOT_PREFIX": str(self.root / "mamba")})
            for name in packages:
                self.assertEqual((prefix / "share" / (name + ".txt")).read_text(), name)


if __name__ == "__main__":
    registry.main(Conda)
